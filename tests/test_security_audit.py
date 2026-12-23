import base64
import gc
import json
import os
import socket
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from hypothesis import given, settings
from hypothesis import strategies as st

from obsidian.core.antiforensics import (
    AirGapViolationError,
    SecureShredder,
    _is_loopback_address,
    disable_airgap,
    enable_airgap,
)
from obsidian.core.config import KdfConfig, ObsidianConfig, save_config
from obsidian.core.memory import SecureBuffer, active_buffer_count
from obsidian.core.processor import STANDALONE_MAGIC, BackupOptions, ObsidianProcessor
from obsidian.crypto.engines import (
    AesGcmEngine,
    AesGcmSivEngine,
    CamelliaCbcHmacEngine,
    ChaCha20Poly1305Engine,
)
from obsidian.crypto.kdf import KeyDerivationManager
from obsidian.crypto.pqc import IdentityManager
from obsidian.storage.gdrive import GoogleDriveStorageBackend
from obsidian.storage.local import LocalStorageBackend
from obsidian.web.server import create_app

FAST_KDF = KdfConfig(memory_cost_kib=16 * 1024, time_cost=1, parallelism=1)

ALL_ENGINES = [
    ChaCha20Poly1305Engine(),
    AesGcmEngine(),
    CamelliaCbcHmacEngine(),
    AesGcmSivEngine(),
]


# =============================================================================
#  M-1 & L-7: Hypothesis Fuzzing for all 4 AEAD Engines (including 0-byte b"")
# =============================================================================


@settings(max_examples=40, deadline=None)
@given(
    plaintext=st.binary(min_size=0, max_size=4096),
    aad=st.binary(min_size=0, max_size=128),
)
def test_hypothesis_all_engines_roundtrip_and_tamper(plaintext: bytes, aad: bytes) -> None:
    key = b"\x42" * 32
    for engine in ALL_ENGINES:
        ct = engine.encrypt(plaintext, key, aad=aad)
        assert engine.decrypt(ct, key, aad=aad) == plaintext

        # Bit-flip tamper detection
        tampered = bytearray(ct)
        tampered[-1] ^= 0x01
        with pytest.raises(ValueError):
            engine.decrypt(bytes(tampered), key, aad=aad)


def test_aes_gcm_siv_empty_plaintext() -> None:
    eng = AesGcmSivEngine()
    key = b"\x11" * 32
    ct = eng.encrypt(b"", key, aad=b"empty-test")
    assert eng.decrypt(ct, key, aad=b"empty-test") == b""


# =============================================================================
#  C-1: PQC Signature Stripping Attack Prevention
# =============================================================================


def test_c1_pqc_signature_stripping_blocked(tmp_path: Path) -> None:
    id_dir = tmp_path / "ids"
    src = tmp_path / "doc.txt"
    src.write_text("classified", encoding="utf-8")
    vault_dir = tmp_path / "vault"
    storage = LocalStorageBackend(vault_dir)
    proc = ObsidianProcessor()

    with SecureBuffer("StrongPass!123") as pwd:
        _, _, key_path = IdentityManager.generate_identity(
            "signer", pwd, output_dir=id_dir, kdf_config=FAST_KDF
        )
        with IdentityManager.unlock_private_identity(key_path, pwd) as priv:
            opts = BackupOptions(mode="hybrid_pqc", kdf=FAST_KDF)
            snap = proc.backup_to_storage(
                src, storage, password=pwd, options=opts, private_identity=priv
            )

            # Tamper: strip pqc_signature_b64 from the header
            hdr_key = f"snapshots/{snap.snapshot_id}.obshdr"
            hdr = json.loads(storage.get_bytes(hdr_key).decode("utf-8"))
            assert "pqc_signature_b64" in hdr
            del hdr["pqc_signature_b64"]
            storage.put_bytes(hdr_key, json.dumps(hdr).encode("utf-8"))

            with pytest.raises(ValueError, match="signature stripping|missing"):
                proc.verify_snapshot(storage, snap.snapshot_id, password=pwd, private_identity=priv)


# =============================================================================
#  C-2: Zip-Slip / Path Traversal Prevention
# =============================================================================


def test_c2_path_traversal_validation_blocks_escape(tmp_path: Path) -> None:
    base = tmp_path / "restore_root"
    base.mkdir()

    for bad_rel in (
        "../../ESCAPED.txt",
        "../outside",
        "/etc/passwd",
        "\\Windows\\System32\\evil.dll",
        "a/../../b",
        "C:/evil.txt",
        "bad\x00name.txt",
    ):
        with pytest.raises(ValueError, match="SECURITY ALERT"):
            ObsidianProcessor._safe_join(base, bad_rel)

    for bad_root in ("..", ".", "a/b", "a\\b", "C:evil", ""):
        with pytest.raises(ValueError, match="SECURITY ALERT"):
            ObsidianProcessor._validate_root_name(bad_root)

    safe = ObsidianProcessor._safe_join(base, "sub/dir/file.txt")
    assert safe == (base / "sub" / "dir" / "file.txt").resolve()


# =============================================================================
#  C-3: Public Key / Fingerprint Mismatch Detection in .obskey / .obspub
# =============================================================================


def test_c3_obskey_public_key_substitution_detected(tmp_path: Path) -> None:
    id_dir = tmp_path / "ids"
    with SecureBuffer("PassOne!123") as pwd:
        _, _, key1_path = IdentityManager.generate_identity(
            "victim", pwd, output_dir=id_dir, kdf_config=FAST_KDF
        )
        pub2, _, _ = IdentityManager.generate_identity(
            "attacker", pwd, output_dir=id_dir, kdf_config=FAST_KDF
        )

        # Substitute victim's kem_public_key_b64 with attacker's public key
        doc = json.loads(key1_path.read_text(encoding="utf-8"))
        doc["public"]["kem_public_key_b64"] = base64.b64encode(pub2.kem_public_key).decode("ascii")
        key1_path.write_text(json.dumps(doc), encoding="utf-8")

        with pytest.raises(ValueError, match="fingerprint"):
            IdentityManager.unlock_private_identity(key1_path, pwd)


# =============================================================================
#  C-4: SecureShredder Symlink Following Prevention
# =============================================================================


def test_c4_secure_shredder_does_not_follow_symlinks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    external_file = tmp_path / "do_not_touch.txt"
    external_file.write_text("CRITICAL_DATA", encoding="utf-8")

    target_dir = tmp_path / "to_shred"
    target_dir.mkdir()
    regular = target_dir / "temp.txt"
    regular.write_text("shred me", encoding="utf-8")
    link = target_dir / "link_to_external.txt"
    try:
        os.symlink(external_file, link)
    except OSError:
        # Fallback for Windows without SeCreateSymbolicLinkPrivilege: simulate symlink check
        link.write_text("placeholder", encoding="utf-8")
        orig_is_symlink = Path.is_symlink

        def _fake_is_symlink(self: Path) -> bool:
            if self == link:
                return True
            return orig_is_symlink(self)

        monkeypatch.setattr(Path, "is_symlink", _fake_is_symlink)

    SecureShredder.shred_path(target_dir, passes=1)
    assert not link.exists()
    assert not regular.exists()
    assert external_file.exists()
    assert external_file.read_text(encoding="utf-8") == "CRITICAL_DATA"


# =============================================================================
#  H-1: Air-Gap Loopback Prefix Bug & Additional Socket Hooks
# =============================================================================


def test_h1_airgap_blocks_spoofed_127_domain_and_dns_and_udp() -> None:
    assert _is_loopback_address(("127.0.0.1", 8765)) is True
    assert _is_loopback_address(("::1", 8765)) is True
    assert _is_loopback_address(("localhost", 8765)) is True
    assert _is_loopback_address(("127.evil.com", 80)) is False
    assert _is_loopback_address(("8.8.8.8", 53)) is False

    enable_airgap()
    try:
        with pytest.raises(AirGapViolationError):
            socket.getaddrinfo("127.evil.com", 80)
        with pytest.raises(AirGapViolationError):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.sendto(b"ping", ("8.8.8.8", 53))
            finally:
                sock.close()
        with pytest.raises(AirGapViolationError):
            sock2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock2.connect_ex(("1.1.1.1", 443))
            finally:
                sock2.close()
    finally:
        disable_airgap()


# =============================================================================
#  H-4, H-6, H-7, M-5, M-7, M-9, L-1, L-6
# =============================================================================


def test_h4_manifest_key_separation() -> None:
    with SecureBuffer("KeySepPass!123") as pwd:
        salt = KeyDerivationManager.generate_salt(32)
        with KeyDerivationManager.derive_pipeline_keys(
            password=pwd,
            salt=salt,
            pipeline=["ChaCha20-Poly1305"],
            kdf_params={"memory_cost_kib": 16384, "time_cost": 1, "parallelism": 1},
        ) as bundle:
            assert bundle.manifest_chacha_key is not None
            assert bundle.manifest_aes_key is not None
            assert bundle.manifest_chacha_key.value != bundle.manifest_aes_key.value


def test_h6_identity_overwrite_protection(tmp_path: Path) -> None:
    id_dir = tmp_path / "ids"
    with SecureBuffer("IdPass!1234") as pwd:
        IdentityManager.generate_identity("dup", pwd, output_dir=id_dir, kdf_config=FAST_KDF)
        with pytest.raises(FileExistsError):
            IdentityManager.generate_identity("dup", pwd, output_dir=id_dir, kdf_config=FAST_KDF)
        # Explicit overwrite succeeds
        IdentityManager.generate_identity(
            "dup", pwd, output_dir=id_dir, kdf_config=FAST_KDF, overwrite=True
        )


def test_h7_kdf_and_standalone_header_bounds(tmp_path: Path) -> None:
    with SecureBuffer("BoundPass!1") as pwd:
        with pytest.raises(ValueError, match="memory_cost_kib"):
            KeyDerivationManager.derive_pipeline_keys(
                password=pwd,
                salt=b"\x00" * 32,
                pipeline=["AES-256-GCM"],
                kdf_params={"memory_cost_kib": 100_000_000, "time_cost": 1, "parallelism": 1},
            )

    # Oversized standalone header_len rejected before reading
    bad_vault = tmp_path / "huge_hdr.obsvault"
    bad_vault.write_bytes(STANDALONE_MAGIC + (100 * 1024 * 1024).to_bytes(4, "big"))
    proc = ObsidianProcessor()
    with SecureBuffer("BoundPass!1") as pwd:
        with pytest.raises(ValueError, match="header size"):
            proc.decrypt_standalone(bad_vault, tmp_path / "out", password=pwd)


def test_m5_invalid_mode_rejected(tmp_path: Path) -> None:
    src = tmp_path / "f.txt"
    src.write_text("hi", encoding="utf-8")
    proc = ObsidianProcessor()
    with SecureBuffer("Pass!123") as pwd:
        with pytest.raises(ValueError, match="Unsupported encryption mode"):
            proc.encrypt_standalone(
                src,
                tmp_path / "out.obsvault",
                password=pwd,
                options=BackupOptions(mode="bogus_mode", kdf=FAST_KDF),
            )


def test_m7_identity_name_traversal_blocked(tmp_path: Path) -> None:
    with SecureBuffer("Pass!123") as pwd:
        with pytest.raises(ValueError, match="Invalid identity name"):
            IdentityManager.load_public_identity(
                "../secret", identities_dir=tmp_path, allow_file_path=False
            )
        with pytest.raises(ValueError, match="Invalid identity name"):
            IdentityManager.unlock_private_identity(
                "../../etc/passwd", pwd, identities_dir=tmp_path, allow_file_path=False
            )


def test_m9_gdrive_key_encoding_and_query_escaping() -> None:
    key = "snapshots/snap__with__underscores_100%.obshdr"
    encoded = GoogleDriveStorageBackend._encode_key_name(key)
    assert "/" not in encoded
    assert GoogleDriveStorageBackend._decode_key_name(encoded) == key

    escaped = GoogleDriveStorageBackend._escape_drive_query_literal("Vault\\'s\\")
    assert escaped == "Vault\\\\\\'s\\\\"


def test_l1_empty_secure_buffer_wiped_and_weakref_gc() -> None:
    empty = SecureBuffer(b"")
    empty.close()
    assert empty.is_wiped is True

    before = active_buffer_count()
    _leaked = SecureBuffer(b"temporary-secret")
    assert active_buffer_count() == before + 1
    del _leaked
    gc.collect()
    assert active_buffer_count() == before


def test_l6_self_encryption_blocked(tmp_path: Path) -> None:
    src_dir = tmp_path / "folder"
    src_dir.mkdir()
    (src_dir / "a.txt").write_text("data", encoding="utf-8")
    proc = ObsidianProcessor()
    with SecureBuffer("Pass!123") as pwd:
        with pytest.raises(ValueError, match="inside the source directory"):
            proc.encrypt_standalone(
                src_dir,
                src_dir / "inside.obsvault",
                password=pwd,
                options=BackupOptions(mode="password_only", kdf=FAST_KDF),
            )


# =============================================================================
#  H-8, M-2, M-3, M-5: Web UI Hardening Tests
# =============================================================================


def test_web_ui_hardening_dns_rebinding_onetime_token_autolock_and_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OBSIDIAN_HOME", str(tmp_path / "obs_home"))
    cfg_path = tmp_path / "obs_home" / "config.yaml"
    save_config(ObsidianConfig(kdf=FAST_KDF), cfg_path)

    token = "one-time-bootstrap-token-xyz"
    app = create_app(session_token=token, config_path=cfg_path)
    client = TestClient(app, base_url="http://127.0.0.1")

    # H-8: DNS Rebinding host rejected
    bad_host_res = client.get("/", headers={"Host": "evil.attacker.com"})
    assert bad_host_res.status_code == 400

    # H-8: Cross-origin POST rejected
    bad_origin_res = client.post(
        "/api/security/panic",
        headers={"X-Obsidian-Token": token, "Origin": "https://evil.attacker.com"},
    )
    assert bad_origin_res.status_code == 403

    # H-8: Frontend app.js has zero innerHTML sinks
    app_js = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "obsidian"
        / "web"
        / "static"
        / "app.js"
    ).read_text(encoding="utf-8")
    assert ".innerHTML" not in app_js

    # M-2: First redemption of bootstrap token succeeds and sets HttpOnly cookie
    first = client.get(f"/?token={token}")
    assert first.status_code == 200
    assert "obsidian_session" in client.cookies

    # M-2: Second redemption from a fresh client without cookie is rejected (401)
    second_client = TestClient(app, base_url="http://127.0.0.1")
    assert second_client.get(f"/?token={token}").status_code == 401

    # M-3: Unauthenticated 401 request does NOT refresh last_activity
    app.state.last_activity = 100.0
    assert second_client.get("/api/status").status_code == 401
    assert app.state.last_activity == 100.0

    # M-5: PUT /api/config rejects invalid values
    headers = {"X-Obsidian-Token": token}
    assert (
        client.put("/api/config", json={"compression": "invalid_algo"}, headers=headers).status_code
        == 400
    )
    assert (
        client.put("/api/config", json={"default_mode": "no_encryption"}, headers=headers).status_code
        == 400
    )


# =============================================================================
#  N-1 .. N-7: Deep Security Audit Findings
# =============================================================================


def test_n1_zip_bomb_decompression_blocked() -> None:
    import zlib

    from obsidian.utils.io_streams import FileStreamer

    # 2 MiB of zeros compresses to ~2 KiB; cap at 64 KiB to simulate zip bomb
    bomb = zlib.compress(b"\x00" * (2 * 1024 * 1024), level=9)
    with pytest.raises(ValueError, match="zip-bomb"):
        FileStreamer.decompress_chunk(bomb, mode="zlib", max_output_bytes=64 * 1024)


def test_n2_corrupted_restore_leaves_no_partial_plaintext(tmp_path: Path) -> None:
    src = tmp_path / "secret.bin"
    src.write_bytes(os.urandom(32 * 1024))
    vault_dir = tmp_path / "vault"
    storage = LocalStorageBackend(vault_dir)
    proc = ObsidianProcessor()

    with SecureBuffer("AtomicPass!123") as pwd:
        opts = BackupOptions(
            mode="password_only",
            chunk_size_bytes=8 * 1024,
            kdf=FAST_KDF,
        )
        snap = proc.backup_to_storage(src, storage, password=pwd, options=opts)
        # Corrupt one blob in storage
        blobs = storage.list_keys(prefix="blobs/")
        assert len(blobs) >= 2
        corrupted = bytearray(storage.get_bytes(blobs[-1]))
        corrupted[-1] ^= 0xFF
        storage.put_bytes(blobs[-1], bytes(corrupted))

        restore_out = tmp_path / "restored_atomic"
        with pytest.raises(ValueError, match="CORRUPTION DETECTED"):
            proc.restore_from_storage(
                storage, restore_out, snapshot_id=snap.snapshot_id, password=pwd
            )
        # Neither target file nor temp file should remain on disk
        if restore_out.exists():
            assert list(restore_out.rglob("*")) == []


def test_n3_snapshot_id_traversal_blocked(tmp_path: Path) -> None:
    storage = LocalStorageBackend(tmp_path / "vault")
    proc = ObsidianProcessor()
    with pytest.raises(ValueError, match="Invalid snapshot_id"):
        proc.inspect_snapshot(storage, "../blobs/evil")


def test_n5_gdrive_invalid_profile_returns_400(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OBSIDIAN_HOME", str(tmp_path / "obs_home"))
    cfg_path = tmp_path / "obs_home" / "config.yaml"
    save_config(ObsidianConfig(kdf=FAST_KDF), cfg_path)
    token = "tok-n5-test"
    app = create_app(session_token=token, config_path=cfg_path)
    client = TestClient(app, base_url="http://127.0.0.1")

    res = client.post(
        "/api/gdrive/credentials",
        json={
            "profile_name": "../evil",
            "client_config_json": '{"installed": {}}',
            "password": "StrongPassword!123",
            "run_oauth": False,
        },
        headers={"X-Obsidian-Token": token},
    )
    assert res.status_code == 400


def test_n7_config_ignores_unknown_keys() -> None:
    cfg = ObsidianConfig.from_dict(
        {
            "version": "2.0",
            "kdf": {"memory_cost_kib": 16384, "future_unknown_field": 999},
            "security": {"air_gapped": True, "extra_flag": "ignored"},
        }
    )
    assert cfg.kdf.memory_cost_kib == 16384
    assert cfg.security.air_gapped is True
