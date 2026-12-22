import json
import os
import socket
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from obsidian.core.antiforensics import (
    AirGapViolationError,
    SecureShredder,
    disable_airgap,
    enable_airgap,
)
from obsidian.core.config import KdfConfig, ObsidianConfig, load_config, save_config
from obsidian.core.memory import SecureBuffer, active_buffer_count, wipe_all_buffers
from obsidian.core.processor import BackupOptions, ObsidianProcessor
from obsidian.crypto.engines import (
    AesGcmEngine,
    AesGcmSivEngine,
    CamelliaCtrHmacEngine,
    ChaCha20Poly1305Engine,
)
from obsidian.crypto.interfaces import ICryptoEngine
from obsidian.crypto.pqc import IdentityManager, PostQuantumEngine
from obsidian.crypto.registry import AlgorithmRegistry
from obsidian.storage.gdrive import EncryptedCredentialVault, GoogleDriveStorageBackend
from obsidian.storage.local import LocalStorageBackend
from obsidian.web.server import create_app

FAST_KDF = KdfConfig(memory_cost_kib=16 * 1024, time_cost=1, parallelism=1)


def test_all_four_standard_engines_and_aad():
    plaintext = b"Top-secret Obsidian Vault payload 1234567890"
    key = b"K" * 32
    aad = b"chunk-42-context"

    for eng in (
        ChaCha20Poly1305Engine(),
        AesGcmEngine(),
        CamelliaCtrHmacEngine(),
        AesGcmSivEngine(),
    ):
        ct = eng.encrypt(plaintext, key, aad=aad)
        assert ct != plaintext
        assert eng.decrypt(ct, key, aad=aad) == plaintext
        with pytest.raises(ValueError):
            eng.decrypt(ct, key, aad=b"wrong-aad")


def test_pluggable_algorithm_registry_add_and_remove():
    class DummyXorPlugin(ICryptoEngine):
        @property
        def algorithm_name(self) -> str:
            return "Test-Custom-Plugin"

        def encrypt(self, data: bytes, key: bytes, aad: bytes = b"") -> bytes:
            return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

        def decrypt(self, encrypted_data: bytes, key: bytes, aad: bytes = b"") -> bytes:
            return self.encrypt(encrypted_data, key, aad)

    reg = AlgorithmRegistry()
    reg.register(DummyXorPlugin)
    assert reg.has("Test-Custom-Plugin")
    pipe = reg.build_pipeline(["ChaCha20-Poly1305", "Test-Custom-Plugin", "AES-256-GCM"])
    assert len(pipe) == 3

    assert reg.unregister("Test-Custom-Plugin") is True
    assert not reg.has("Test-Custom-Plugin")


def test_pqc_identity_lifecycle_and_hybrid_directory_snapshots(tmp_path: Path):
    id_dir = tmp_path / "identities"
    pwd = SecureBuffer("UltraStrongPqcPass!2026")
    try:
        pub, pub_path, key_path = IdentityManager.generate_identity(
            "alpha", pwd, output_dir=id_dir, kdf_config=FAST_KDF
        )
        assert pub_path.exists() and key_path.exists()
        # Private key file must NOT contain plaintext secret key
        raw_obskey = key_path.read_text(encoding="utf-8")
        assert "kem_secret_key_b64" not in raw_obskey

        # Wrong password must fail unlocking private key
        with SecureBuffer("WrongPassword!") as bad_pwd:
            with pytest.raises(ValueError):
                IdentityManager.unlock_private_identity(key_path, bad_pwd)

        # Prepare a multi-file directory
        src_dir = tmp_path / "my_secret_docs"
        (src_dir / "nested").mkdir(parents=True)
        (src_dir / "notes.txt").write_text("classified note alpha", encoding="utf-8")
        (src_dir / "nested" / "blueprint.bin").write_bytes(os.urandom(4096))

        vault_dir = tmp_path / "local_vault"
        storage = LocalStorageBackend(vault_dir)
        proc = ObsidianProcessor()

        opts = BackupOptions(
            pipeline=["ChaCha20-Poly1305", "AES-256-GCM", "Camellia-256-CBC-HMAC"],
            mode="hybrid_pqc",
            enable_padding=True,
            padding_block_size=8192,
            snapshot_mode="full",
            kdf=FAST_KDF,
        )

        with IdentityManager.unlock_private_identity(key_path, pwd) as priv:
            snap1 = proc.backup_to_storage(
                src_dir, storage, password=pwd, options=opts, private_identity=priv
            )
            assert snap1.file_count == 2
            assert snap1.pqc_signed is True

            # Zero-knowledge metadata check: filenames must NOT appear in plaintext header
            hdr_text = storage.get_bytes(f"snapshots/{snap1.snapshot_id}.obshdr").decode("utf-8")
            assert "notes.txt" not in hdr_text
            assert "blueprint.bin" not in hdr_text

            # Incremental snapshot after modifying only 1 file
            (src_dir / "notes.txt").write_text("classified note beta v2", encoding="utf-8")
            opts_inc = BackupOptions(
                pipeline=opts.pipeline,
                mode="hybrid_pqc",
                enable_padding=True,
                padding_block_size=8192,
                snapshot_mode="incremental",
                kdf=FAST_KDF,
            )
            snap2 = proc.backup_to_storage(
                src_dir, storage, password=pwd, options=opts_inc, private_identity=priv
            )
            assert snap2.reused_files == 1
            assert snap2.parent_snapshot_id == snap1.snapshot_id

            # Verify snapshot 2 integrity + ML-DSA-87 signature
            verify_res = proc.verify_snapshot(
                storage, snap2.snapshot_id, password=pwd, private_identity=priv
            )
            assert verify_res["status"] == "verified"
            assert verify_res["pqc_signed"] is True

            # Restore snapshot 2 and verify exact contents
            restore_dir = tmp_path / "restored"
            restored_root = proc.restore_from_storage(
                storage, restore_dir, snapshot_id=snap2.snapshot_id, password=pwd, private_identity=priv
            )
            assert (restored_root / "notes.txt").read_text(encoding="utf-8") == "classified note beta v2"
            assert (restored_root / "nested" / "blueprint.bin").read_bytes() == (
                src_dir / "nested" / "blueprint.bin"
            ).read_bytes()
    finally:
        pwd.close()


def test_standalone_container_and_secure_shredding(tmp_path: Path):
    src = tmp_path / "classified.txt"
    secret_bytes = b"Zero-knowledge standalone container content!" * 100
    src.write_bytes(secret_bytes)

    out_vault = tmp_path / "package.obsvault"
    proc = ObsidianProcessor()

    with SecureBuffer("StandalonePass!999") as pwd:
        opts = BackupOptions(
            pipeline=["ChaCha20-Poly1305", "AES-256-GCM", "AES-256-GCM-SIV"],
            mode="password_only",
            enable_padding=True,
            padding_block_size=4096,
            shred_source=True,
            shred_passes=2,
            kdf=FAST_KDF,
        )
        summary = proc.encrypt_standalone(src, out_vault, password=pwd, options=opts)
        assert summary.file_count == 1
        assert not src.exists()  # Shredded!
        assert out_vault.exists()

        restore_dir = tmp_path / "unpacked"
        restored = proc.decrypt_standalone(out_vault, restore_dir, password=pwd)
        assert restored.read_bytes() == secret_bytes


def test_airgap_guard_and_encrypted_gdrive_credentials(tmp_path: Path):
    cred_dir = tmp_path / "creds"
    with SecureBuffer("DriveVaultPass!42") as pwd:
        EncryptedCredentialVault.save_credentials(
            "my-drive",
            {"client_config": {"installed": {"client_id": "abc"}}, "token": {"refresh_token": "xyz"}},
            pwd,
            cred_dir=cred_dir,
            kdf_config=FAST_KDF,
        )
        raw = (cred_dir / "my-drive.obscred").read_text(encoding="utf-8")
        assert "refresh_token" not in raw
        assert "xyz" not in raw

        loaded = EncryptedCredentialVault.load_credentials("my-drive", pwd, cred_dir=cred_dir)
        assert loaded["token"]["refresh_token"] == "xyz"

        # Air-Gap enforcement
        enable_airgap()
        try:
            gd = GoogleDriveStorageBackend("my-drive", password=pwd, cred_dir=cred_dir)
            with pytest.raises(AirGapViolationError):
                gd.list_keys()
            with pytest.raises(AirGapViolationError):
                socket.create_connection(("8.8.8.8", 53), timeout=1)
        finally:
            disable_airgap()


def test_web_ui_security_headers_auth_and_panic(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("OBSIDIAN_HOME", str(tmp_path / "obs_home"))
    cfg_path = tmp_path / "obs_home" / "config.yaml"
    cfg = ObsidianConfig(kdf=FAST_KDF)
    save_config(cfg, cfg_path)

    token = "test-ephemeral-token-12345"
    app = create_app(session_token=token, config_path=cfg_path)
    client = TestClient(app)

    # Unauthorized without token
    assert client.get("/").status_code == 401
    assert client.get("/api/status").status_code == 401

    # Authorized HTML & security headers
    res = client.get(f"/?token={token}")
    assert res.status_code == 200
    assert "Content-Security-Policy" in res.headers
    assert "default-src 'self'" in res.headers["Content-Security-Policy"]
    assert res.headers["X-Frame-Options"] == "DENY"

    headers = {"X-Obsidian-Token": token}
    st = client.get("/api/status", headers=headers)
    assert st.status_code == 200
    body = st.json()
    assert len(body["algorithms"]) == 4

    # Panic wipe clears active SecureBuffers
    b = SecureBuffer("sensitive-key-in-ram")
    assert active_buffer_count() >= 1
    panic = client.post("/api/security/panic", headers=headers)
    assert panic.status_code == 200
    assert panic.json()["wiped_buffers"] >= 1
    assert b.is_wiped is True
