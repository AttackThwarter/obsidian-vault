import base64
import contextlib
import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from obsidian.core.antiforensics import SecureShredder
from obsidian.core.config import KdfConfig
from obsidian.core.memory import SecureBuffer
from obsidian.crypto.engines import AesGcmEngine, ChaCha20Poly1305Engine
from obsidian.crypto.kdf import KeyDerivationManager, PipelineKeyBundle
from obsidian.crypto.pqc import (
    PostQuantumEngine,
    PublicIdentity,
    UnlockedPrivateIdentity,
)
from obsidian.crypto.registry import AlgorithmRegistry, default_registry
from obsidian.storage.interfaces import IStorageBackend
from obsidian.storage.local import LocalStorageBackend
from obsidian.utils.io_streams import FileStreamer

STANDALONE_MAGIC = b"OBSIDIAN2"
MAX_STANDALONE_HEADER_BYTES = 64 * 1024 * 1024  # 64 MiB
MAX_STANDALONE_CHUNK_BYTES = 256 * 1024 * 1024  # 256 MiB
VALID_MODES = ("hybrid_pqc", "password_only")
VALID_SNAPSHOT_MODES = ("full", "incremental")
VALID_COMPRESSIONS = ("zlib", "none")

ProgressCallback = Callable[[str, int, int], None]


@dataclass
class BackupOptions:
    pipeline: List[str] = field(
        default_factory=lambda: [
            "ChaCha20-Poly1305",
            "AES-256-GCM",
            "Camellia-256-CBC-HMAC",
        ]
    )
    mode: str = "password_only"  # "hybrid_pqc" or "password_only"
    compression: str = "zlib"  # "zlib" or "none"
    enable_padding: bool = True
    padding_block_size: int = 65536
    chunk_size_bytes: int = 16 * 1024 * 1024
    snapshot_mode: str = "full"  # "full" or "incremental"
    shred_source: bool = False
    shred_passes: int = 3
    kdf: KdfConfig = field(default_factory=KdfConfig)


@dataclass
class SnapshotSummary:
    snapshot_id: str
    mode: str
    pipeline: List[str]
    created_at: float
    source_type: str
    root_name: str
    file_count: int
    total_original_bytes: int
    uploaded_chunks: int
    reused_files: int
    parent_snapshot_id: Optional[str] = None
    pqc_signed: bool = False


class ObsidianProcessor:
    """
    Zero-Knowledge, Quantum-Resistant Vault & Standalone Encryption Processor.
    Features:
    - Multi-layer cascade AEAD encryption via pluggable AlgorithmRegistry
    - Hybrid Post-Quantum mode (Argon2id + ML-KEM-1024 + ML-DSA-87) or Password-Only mode
    - Zero-Knowledge encrypted manifest + HMAC-SHA512 & ML-DSA-87 header verification
    - Random blob filenames (no metadata leakage) + optional size-obfuscating padding
    - Full & Incremental Snapshots across any IStorageBackend (Local, Google Drive, etc.)
    - Single-file Standalone (.obsvault) encryption & optional Secure Shredding
    """

    def __init__(self, registry: Optional[AlgorithmRegistry] = None) -> None:
        self.registry = registry or default_registry

    @staticmethod
    def _validate_options(opts: BackupOptions) -> None:
        if opts.mode not in VALID_MODES:
            raise ValueError(
                f"Unsupported encryption mode '{opts.mode}'. Expected one of {VALID_MODES}."
            )
        if opts.snapshot_mode not in VALID_SNAPSHOT_MODES:
            raise ValueError(
                f"Unsupported snapshot_mode '{opts.snapshot_mode}'. "
                f"Expected one of {VALID_SNAPSHOT_MODES}."
            )
        if opts.compression not in VALID_COMPRESSIONS:
            raise ValueError(
                f"Unsupported compression '{opts.compression}'. "
                f"Expected one of {VALID_COMPRESSIONS}."
            )

    @staticmethod
    def _validate_snapshot_id(snapshot_id: str) -> str:
        if (
            not snapshot_id
            or "/" in snapshot_id
            or "\\" in snapshot_id
            or ".." in snapshot_id
            or "\x00" in snapshot_id
        ):
            raise ValueError(f"SECURITY ALERT: Invalid snapshot_id: {snapshot_id!r}")
        if not all(c.isalnum() or c in ("-", "_") for c in snapshot_id):
            raise ValueError(f"SECURITY ALERT: Unsafe characters in snapshot_id: {snapshot_id!r}")
        return snapshot_id

    @staticmethod
    def _validate_root_name(root_name: str) -> str:
        if (
            not root_name
            or root_name in (".", "..")
            or "/" in root_name
            or "\\" in root_name
            or "\x00" in root_name
            or ":" in root_name
        ):
            raise ValueError(f"SECURITY ALERT: Invalid root_name in manifest: {root_name!r}")
        return root_name

    @staticmethod
    def _safe_join(base_dir: Path, rel_path: str) -> Path:
        if not rel_path or "\x00" in rel_path:
            raise ValueError(f"SECURITY ALERT: Invalid empty/null rel_path: {rel_path!r}")
        normalized = rel_path.replace("\\", "/")
        if normalized.startswith("/") or Path(normalized).is_absolute():
            raise ValueError(
                f"SECURITY ALERT: Absolute path blocked in manifest: {rel_path!r}"
            )
        parts = normalized.split("/")
        if any(p in ("..", "") for p in parts) or (parts and ":" in parts[0]):
            raise ValueError(
                f"SECURITY ALERT: Path traversal blocked in manifest: {rel_path!r}"
            )
        resolved_base = base_dir.resolve()
        target = (resolved_base / Path(*parts)).resolve()
        try:
            target.relative_to(resolved_base)
        except ValueError as exc:
            raise ValueError(
                f"SECURITY ALERT: Path traversal escape blocked for '{rel_path}'"
            ) from exc
        return target

    @staticmethod
    def _sha256_file(path: Path) -> str:
        hasher = hashlib.sha256()
        with open(path, "rb") as f:
            while block := f.read(1024 * 1024):
                hasher.update(block)
        return hasher.hexdigest()

    @staticmethod
    def _canonical_header_bytes(header: Dict[str, Any]) -> bytes:
        signable = {
            k: v
            for k, v in header.items()
            if k not in ("header_hmac_hex", "pqc_signature_b64")
        }
        return json.dumps(signable, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @staticmethod
    def _compute_header_hmac(header: Dict[str, Any], hmac_key: bytes) -> str:
        payload = ObsidianProcessor._canonical_header_bytes(header)
        return hmac.new(hmac_key, payload, hashlib.sha512).hexdigest()

    @staticmethod
    def _encrypt_manifest(
        manifest_dict: Dict[str, Any],
        chacha_key: bytes,
        aes_key: bytes,
        aad: bytes,
    ) -> str:
        raw = json.dumps(manifest_dict, separators=(",", ":")).encode("utf-8")
        step1 = ChaCha20Poly1305Engine().encrypt(raw, chacha_key, aad=aad)
        step2 = AesGcmEngine().encrypt(step1, aes_key, aad=aad)
        return base64.b64encode(step2).decode("ascii")

    @staticmethod
    def _decrypt_manifest(
        encrypted_b64: str,
        chacha_key: bytes,
        aes_key: bytes,
        aad: bytes,
    ) -> Dict[str, Any]:
        blob = base64.b64decode(encrypted_b64)
        step1 = AesGcmEngine().decrypt(blob, aes_key, aad=aad)
        raw = ChaCha20Poly1305Engine().decrypt(step1, chacha_key, aad=aad)
        return dict(json.loads(raw.decode("utf-8")))

    def _derive_keys_for_header(
        self,
        header: Dict[str, Any],
        password: Optional[SecureBuffer],
        private_identity: Optional[UnlockedPrivateIdentity],
    ) -> Tuple[PipelineKeyBundle, Optional[SecureBuffer]]:
        mode = header.get("mode")
        if mode not in VALID_MODES:
            raise ValueError(f"Unsupported vault header mode: {mode!r}")

        salt = bytes.fromhex(header["kdf_salt_hex"])
        kdf_params = header["kdf_params"]
        pipeline = list(header["pipeline"])

        pqc_ss: Optional[SecureBuffer] = None
        if mode == "hybrid_pqc":
            if private_identity is None:
                raise ValueError(
                    "This vault/file uses Hybrid Post-Quantum encryption; "
                    "an unlocked private identity (.obskey) is required."
                )
            kem_ct = base64.b64decode(header["pqc_kem_ciphertext_b64"])
            pqc_ss = PostQuantumEngine.decapsulate(private_identity, kem_ct)

        bundle = KeyDerivationManager.derive_pipeline_keys(
            password=password,
            salt=salt,
            pipeline=pipeline,
            pqc_shared_secret=pqc_ss,
            kdf_params=kdf_params,
        )
        return bundle, pqc_ss

    def _verify_and_decrypt_header(
        self,
        header: Dict[str, Any],
        password: Optional[SecureBuffer],
        private_identity: Optional[UnlockedPrivateIdentity],
        public_identity: Optional[PublicIdentity] = None,
    ) -> Tuple[Dict[str, Any], PipelineKeyBundle, Optional[SecureBuffer]]:
        if header.get("format") != "obsidian-vault-v2":
            raise ValueError(f"Unsupported vault header format: {header.get('format')}")

        # Enforce PQC ML-DSA-87 signature verification (prevents signature stripping)
        sig_algo = header.get("pqc_sig_algorithm")
        sig_b64 = header.get("pqc_signature_b64")
        verify_pub = public_identity or (private_identity.public if private_identity else None)

        if sig_algo is not None and not sig_b64:
            raise ValueError(
                "SECURITY ALERT: Header declares a PQC signature algorithm but "
                "pqc_signature_b64 is missing (possible signature stripping attack)!"
            )
        if public_identity is not None and not sig_b64:
            raise ValueError(
                "SECURITY ALERT: A public identity was provided for signature verification, "
                "but pqc_signature_b64 is missing from the header!"
            )
        if sig_b64:
            if verify_pub is None:
                raise ValueError(
                    "SECURITY ALERT: Header is PQC-signed; a public or private identity "
                    "is required to verify the ML-DSA-87 signature."
                )
            claimed_fp = header.get("pqc_identity_fingerprint")
            if claimed_fp is not None and not hmac.compare_digest(
                str(claimed_fp), verify_pub.fingerprint
            ):
                raise ValueError(
                    "SECURITY ALERT: Header identity fingerprint does not match verifying identity!"
                )
            sig_bytes = base64.b64decode(sig_b64)
            canonical = self._canonical_header_bytes(header)
            if not PostQuantumEngine.verify(verify_pub, canonical, sig_bytes):
                raise ValueError(
                    "SECURITY ALERT: Post-Quantum ML-DSA-87 header signature invalid!"
                )

        bundle, pqc_ss = self._derive_keys_for_header(header, password, private_identity)
        try:
            if bundle.header_hmac_key is None:
                raise RuntimeError("Derived key bundle is missing header_hmac_key.")
            expected_hmac = self._compute_header_hmac(header, bundle.header_hmac_key.value)
            if not hmac.compare_digest(expected_hmac, str(header.get("header_hmac_hex", ""))):
                raise ValueError(
                    "SECURITY ALERT: Header HMAC verification failed "
                    "(wrong password/key or tampered header)."
                )

            aad = f"obsidian-manifest-v2:{header['snapshot_id']}".encode("utf-8")
            if header.get("manifest_kdf_version", 1) >= 2:
                if bundle.manifest_chacha_key is None or bundle.manifest_aes_key is None:
                    raise RuntimeError("Derived key bundle is missing split manifest keys.")
                chacha_key = bundle.manifest_chacha_key.value
                aes_key = bundle.manifest_aes_key.value
            else:
                if bundle.manifest_key is None:
                    raise RuntimeError("Derived key bundle is missing legacy manifest_key.")
                chacha_key = bundle.manifest_key.value
                aes_key = bundle.manifest_key.value

            manifest = self._decrypt_manifest(
                header["encrypted_manifest_b64"], chacha_key, aes_key, aad=aad
            )
            return manifest, bundle, pqc_ss
        except Exception:
            bundle.wipe()
            if pqc_ss is not None:
                pqc_ss.close()
            raise

    # =========================================================================
    #  Vault Snapshot Backup (Local or Cloud via IStorageBackend)
    # =========================================================================

    def list_snapshot_ids(self, storage: IStorageBackend) -> List[str]:
        keys = storage.list_keys(prefix="snapshots/")
        ids: List[str] = []
        for k in keys:
            if k.endswith(".obshdr"):
                ids.append(Path(k).stem)
        return sorted(ids)

    def inspect_snapshot(
        self,
        storage: IStorageBackend,
        snapshot_id: str,
        password: Optional[SecureBuffer] = None,
        private_identity: Optional[UnlockedPrivateIdentity] = None,
        public_identity: Optional[PublicIdentity] = None,
    ) -> Dict[str, Any]:
        safe_sid = self._validate_snapshot_id(snapshot_id)
        header = json.loads(storage.get_bytes(f"snapshots/{safe_sid}.obshdr").decode("utf-8"))
        manifest, bundle, pqc_ss = self._verify_and_decrypt_header(
            header, password, private_identity, public_identity
        )
        bundle.wipe()
        if pqc_ss is not None:
            pqc_ss.close()
        return {
            "header": {
                "snapshot_id": header["snapshot_id"],
                "mode": header["mode"],
                "pipeline": header["pipeline"],
                "pqc_signed": bool(header.get("pqc_signature_b64")),
                "pqc_identity_fingerprint": header.get("pqc_identity_fingerprint"),
            },
            "manifest": manifest,
        }

    def backup_to_storage(
        self,
        source_path: str | Path,
        storage: IStorageBackend,
        password: Optional[SecureBuffer] = None,
        options: Optional[BackupOptions] = None,
        public_identity: Optional[PublicIdentity] = None,
        private_identity: Optional[UnlockedPrivateIdentity] = None,
        progress: Optional[ProgressCallback] = None,
    ) -> SnapshotSummary:
        opts = options or BackupOptions()
        self._validate_options(opts)
        engines = self.registry.build_pipeline(opts.pipeline)

        if opts.mode == "hybrid_pqc":
            pub_for_kem = public_identity or (
                private_identity.public if private_identity else None
            )
            if pub_for_kem is None:
                raise ValueError(
                    "Hybrid PQC mode requires a PublicIdentity or UnlockedPrivateIdentity."
                )
        else:
            pub_for_kem = None
            if password is None:
                raise ValueError("Password-only mode requires a password SecureBuffer.")

        source_type, root_name, scanned = FileStreamer.scan_source(source_path)
        self._validate_root_name(root_name)
        snapshot_id = f"{time.time_ns() // 1_000}_{secrets.token_hex(4)}"

        # Optional incremental lookup from most recent snapshot
        parent_snapshot_id: Optional[str] = None
        prev_file_index: Dict[Tuple[str, str, int], Dict[str, Any]] = {}
        if opts.snapshot_mode == "incremental":
            existing_ids = self.list_snapshot_ids(storage)
            if existing_ids:
                latest_id = existing_ids[-1]
                try:
                    prev_info = self.inspect_snapshot(
                        storage,
                        latest_id,
                        password=password,
                        private_identity=private_identity,
                        public_identity=pub_for_kem,
                    )
                    parent_snapshot_id = latest_id
                    for entry in prev_info["manifest"].get("entries", []):
                        if not entry.get("is_dir") and entry.get("chunks"):
                            key_tuple = (
                                str(entry["rel_path"]),
                                str(entry["sha256"]),
                                int(entry["original_size"]),
                            )
                            prev_file_index[key_tuple] = {
                                "source_snapshot": entry.get("reused_from_snapshot") or latest_id,
                                "chunks": entry["chunks"],
                            }
                except Exception:
                    # Fallback to full snapshot if previous snapshot cannot be unlocked
                    parent_snapshot_id = None

        salt = KeyDerivationManager.generate_salt(32)
        kdf_params = {
            "memory_cost_kib": opts.kdf.memory_cost_kib,
            "time_cost": opts.kdf.time_cost,
            "parallelism": opts.kdf.parallelism,
        }

        pqc_ss: Optional[SecureBuffer] = None
        kem_ct_b64: Optional[str] = None
        if opts.mode == "hybrid_pqc" and pub_for_kem is not None:
            pqc_ss, kem_ct = PostQuantumEngine.encapsulate(pub_for_kem)
            kem_ct_b64 = base64.b64encode(kem_ct).decode("ascii")

        total_files = sum(1 for _, _, is_dir in scanned if not is_dir)
        processed_files = 0
        total_original_bytes = 0
        uploaded_chunks = 0
        reused_files = 0
        manifest_entries: List[Dict[str, Any]] = []

        try:
            with KeyDerivationManager.derive_pipeline_keys(
                password=password,
                salt=salt,
                pipeline=opts.pipeline,
                pqc_shared_secret=pqc_ss,
                kdf_params=kdf_params,
            ) as keys:
                for rel_path, abs_path, is_dir in scanned:
                    if is_dir:
                        manifest_entries.append(
                            {
                                "rel_path": rel_path,
                                "is_dir": True,
                                "original_size": 0,
                                "chunks": [],
                            }
                        )
                        continue

                    processed_files += 1
                    file_size = abs_path.stat().st_size
                    file_sha256 = self._sha256_file(abs_path)
                    total_original_bytes += file_size

                    if progress:
                        progress(f"Processing {rel_path}", processed_files, max(1, total_files))

                    reuse_key = (rel_path, file_sha256, file_size)
                    if reuse_key in prev_file_index:
                        reused = prev_file_index[reuse_key]
                        # Confirm all referenced blobs still exist in storage
                        if all(storage.exists(c["blob_key"]) for c in reused["chunks"]):
                            manifest_entries.append(
                                {
                                    "rel_path": rel_path,
                                    "is_dir": False,
                                    "original_size": file_size,
                                    "sha256": file_sha256,
                                    "reused_from_snapshot": reused["source_snapshot"],
                                    "chunks": reused["chunks"],
                                }
                            )
                            reused_files += 1
                            continue

                    chunk_metas: List[Dict[str, Any]] = []
                    chunk_index = 0
                    for raw_chunk in FileStreamer.file_chunk_generator(
                        abs_path, chunk_size=opts.chunk_size_bytes
                    ):
                        chunk_index += 1
                        payload = FileStreamer.compress_chunk(raw_chunk, opts.compression)
                        if opts.enable_padding:
                            payload = FileStreamer.pad_chunk(payload, opts.padding_block_size)

                        blob_key = f"blobs/{secrets.token_hex(16)}.obs"
                        aad = (
                            f"obsidian-chunk-v2:{snapshot_id}:{blob_key}:{chunk_index}"
                        ).encode("utf-8")

                        current_data = payload
                        for engine, kbuf in zip(engines, keys.layer_keys):
                            current_data = engine.encrypt(current_data, kbuf.value, aad=aad)

                        storage.put_bytes(blob_key, current_data)
                        uploaded_chunks += 1
                        chunk_metas.append(
                            {
                                "index": chunk_index,
                                "blob_key": blob_key,
                                "original_size": len(raw_chunk),
                                "encrypted_size": len(current_data),
                                "sha256": hashlib.sha256(current_data).hexdigest(),
                            }
                        )

                    # Handle 0-byte empty file cleanly
                    manifest_entries.append(
                        {
                            "rel_path": rel_path,
                            "is_dir": False,
                            "original_size": file_size,
                            "sha256": file_sha256,
                            "reused_from_snapshot": None,
                            "chunks": chunk_metas,
                        }
                    )

                created_at = time.time()
                manifest_dict = {
                    "snapshot_id": snapshot_id,
                    "parent_snapshot_id": parent_snapshot_id,
                    "created_at": created_at,
                    "source_type": source_type,
                    "root_name": root_name,
                    "compression": opts.compression,
                    "enable_padding": opts.enable_padding,
                    "padding_block_size": opts.padding_block_size,
                    "file_count": total_files,
                    "total_original_bytes": total_original_bytes,
                    "entries": manifest_entries,
                }

                if (
                    keys.manifest_chacha_key is None
                    or keys.manifest_aes_key is None
                    or keys.header_hmac_key is None
                ):
                    raise RuntimeError("Derived key bundle is missing manifest/HMAC keys.")
                manifest_aad = f"obsidian-manifest-v2:{snapshot_id}".encode("utf-8")
                enc_manifest_b64 = self._encrypt_manifest(
                    manifest_dict,
                    keys.manifest_chacha_key.value,
                    keys.manifest_aes_key.value,
                    aad=manifest_aad,
                )

                header: Dict[str, Any] = {
                    "format": "obsidian-vault-v2",
                    "manifest_kdf_version": 2,
                    "snapshot_id": snapshot_id,
                    "mode": opts.mode,
                    "kdf_salt_hex": salt.hex(),
                    "kdf_params": kdf_params,
                    "pipeline": list(opts.pipeline),
                    "pqc_kem_algorithm": (
                        PostQuantumEngine.KEM_ALGORITHM if opts.mode == "hybrid_pqc" else None
                    ),
                    "pqc_sig_algorithm": (
                        PostQuantumEngine.SIG_ALGORITHM if private_identity else None
                    ),
                    "pqc_identity_fingerprint": pub_for_kem.fingerprint if pub_for_kem else None,
                    "pqc_kem_ciphertext_b64": kem_ct_b64,
                    "encrypted_manifest_b64": enc_manifest_b64,
                }
                header["header_hmac_hex"] = self._compute_header_hmac(
                    header, keys.header_hmac_key.value
                )
                pqc_signed = False
                if private_identity is not None:
                    sig = PostQuantumEngine.sign(
                        private_identity, self._canonical_header_bytes(header)
                    )
                    header["pqc_signature_b64"] = base64.b64encode(sig).decode("ascii")
                    pqc_signed = True

                storage.put_bytes(
                    f"snapshots/{snapshot_id}.obshdr",
                    json.dumps(header, indent=2).encode("utf-8"),
                )
        finally:
            if pqc_ss is not None:
                pqc_ss.close()

        if opts.shred_source:
            SecureShredder.shred_path(source_path, passes=opts.shred_passes)

        return SnapshotSummary(
            snapshot_id=snapshot_id,
            mode=opts.mode,
            pipeline=list(opts.pipeline),
            created_at=created_at,
            source_type=source_type,
            root_name=root_name,
            file_count=total_files,
            total_original_bytes=total_original_bytes,
            uploaded_chunks=uploaded_chunks,
            reused_files=reused_files,
            parent_snapshot_id=parent_snapshot_id,
            pqc_signed=pqc_signed,
        )

    def restore_from_storage(
        self,
        storage: IStorageBackend,
        output_path: str | Path,
        snapshot_id: Optional[str] = None,
        password: Optional[SecureBuffer] = None,
        private_identity: Optional[UnlockedPrivateIdentity] = None,
        public_identity: Optional[PublicIdentity] = None,
        progress: Optional[ProgressCallback] = None,
    ) -> Path:
        target_id = snapshot_id
        if target_id is None:
            all_ids = self.list_snapshot_ids(storage)
            if not all_ids:
                raise FileNotFoundError("No snapshots found in storage.")
            target_id = all_ids[-1]

        header_cache: Dict[
            str, Tuple[Dict[str, Any], Dict[str, Any], PipelineKeyBundle, Optional[SecureBuffer]]
        ] = {}

        def _load_snapshot_ctx(sid: str) -> Tuple[Dict[str, Any], Dict[str, Any], PipelineKeyBundle]:
            safe_sid = self._validate_snapshot_id(sid)
            if safe_sid not in header_cache:
                hdr = json.loads(storage.get_bytes(f"snapshots/{safe_sid}.obshdr").decode("utf-8"))
                man, bdl, ss = self._verify_and_decrypt_header(
                    hdr, password, private_identity, public_identity
                )
                header_cache[safe_sid] = (hdr, man, bdl, ss)
            h, m, b, _ = header_cache[safe_sid]
            return h, m, b

        try:
            _, manifest, _ = _load_snapshot_ctx(target_id)
            out = Path(output_path).expanduser().resolve()
            source_type = manifest["source_type"]
            root_name = self._validate_root_name(str(manifest["root_name"]))

            if source_type == "file":
                if out.exists() and out.is_dir():
                    final_root = self._safe_join(out, root_name)
                else:
                    out.parent.mkdir(parents=True, exist_ok=True)
                    final_root = out
            else:
                out.mkdir(parents=True, exist_ok=True)
                final_root = self._safe_join(out, root_name)
                final_root.mkdir(parents=True, exist_ok=True)

            entries = manifest["entries"]
            total_files = max(1, sum(1 for e in entries if not e.get("is_dir")))
            restored_files = 0

            for entry in entries:
                rel_path = str(entry["rel_path"])
                if entry.get("is_dir"):
                    safe_dir = self._safe_join(final_root, rel_path)
                    safe_dir.mkdir(parents=True, exist_ok=True)
                    continue

                restored_files += 1
                if progress:
                    progress(f"Restoring {rel_path}", restored_files, total_files)

                dest_file = (
                    final_root
                    if source_type == "file"
                    else self._safe_join(final_root, rel_path)
                )
                dest_file.parent.mkdir(parents=True, exist_ok=True)

                chunk_owner_sid = entry.get("reused_from_snapshot") or target_id
                owner_hdr, owner_man, owner_keys = _load_snapshot_ctx(chunk_owner_sid)
                owner_engines = self.registry.build_pipeline(owner_hdr["pipeline"])
                compression = owner_man.get("compression", "none")
                padded = bool(owner_man.get("enable_padding", False))

                hasher = hashlib.sha256()
                tmp_dest = dest_file.with_name(
                    f".{dest_file.name}.{secrets.token_hex(6)}.obsrestore.tmp"
                )
                try:
                    with open(tmp_dest, "wb") as f_out:
                        for cmeta in sorted(entry["chunks"], key=lambda x: x["index"]):
                            blob_key = cmeta["blob_key"]
                            encrypted_data = storage.get_bytes(blob_key)

                            if hashlib.sha256(encrypted_data).hexdigest() != cmeta["sha256"]:
                                raise ValueError(
                                    f"CORRUPTION DETECTED in blob {blob_key} "
                                    f"(chunk {cmeta['index']})!"
                                )

                            aad = (
                                f"obsidian-chunk-v2:{chunk_owner_sid}:{blob_key}:{cmeta['index']}"
                            ).encode("utf-8")
                            current_data = encrypted_data
                            for engine, kbuf in zip(
                                reversed(owner_engines), reversed(owner_keys.layer_keys)
                            ):
                                current_data = engine.decrypt(current_data, kbuf.value, aad=aad)

                            if padded:
                                current_data = FileStreamer.unpad_chunk(current_data)
                            current_data = FileStreamer.decompress_chunk(current_data, compression)
                            f_out.write(current_data)
                            hasher.update(current_data)

                    if hasher.hexdigest() != entry["sha256"]:
                        raise ValueError(f"Restored file SHA-256 mismatch for: {rel_path}")
                    os.replace(tmp_dest, dest_file)
                except Exception:
                    with contextlib.suppress(OSError):
                        if tmp_dest.exists():
                            tmp_dest.unlink()
                    raise

            return final_root
        finally:
            for _, _, bdl, ss in header_cache.values():
                bdl.wipe()
                if ss is not None:
                    ss.close()

    def verify_snapshot(
        self,
        storage: IStorageBackend,
        snapshot_id: str,
        password: Optional[SecureBuffer] = None,
        private_identity: Optional[UnlockedPrivateIdentity] = None,
        public_identity: Optional[PublicIdentity] = None,
    ) -> Dict[str, Any]:
        """Verifies header HMAC, ML-DSA-87 signature, encrypted manifest, and every blob's SHA-256."""
        info = self.inspect_snapshot(
            storage, snapshot_id, password, private_identity, public_identity
        )
        manifest = info["manifest"]
        checked_blobs = 0
        for entry in manifest["entries"]:
            if entry.get("is_dir"):
                continue
            for cmeta in entry["chunks"]:
                blob = storage.get_bytes(cmeta["blob_key"])
                if hashlib.sha256(blob).hexdigest() != cmeta["sha256"]:
                    raise ValueError(f"Blob corruption detected: {cmeta['blob_key']}")
                checked_blobs += 1
        return {
            "status": "verified",
            "snapshot_id": snapshot_id,
            "file_count": manifest["file_count"],
            "checked_blobs": checked_blobs,
            "pqc_signed": info["header"]["pqc_signed"],
        }

    # =========================================================================
    #  Standalone Single-File (.obsvault) Encryption / Decryption
    # =========================================================================

    def encrypt_standalone(
        self,
        source_path: str | Path,
        output_file: str | Path,
        password: Optional[SecureBuffer] = None,
        options: Optional[BackupOptions] = None,
        public_identity: Optional[PublicIdentity] = None,
        private_identity: Optional[UnlockedPrivateIdentity] = None,
        progress: Optional[ProgressCallback] = None,
    ) -> SnapshotSummary:
        """
        Encrypts a single file or entire directory into ONE self-contained
        zero-knowledge .obsvault container file.
        """
        opts = options or BackupOptions()
        self._validate_options(opts)
        engines = self.registry.build_pipeline(opts.pipeline)
        pub_for_kem = (
            public_identity or (private_identity.public if private_identity else None)
            if opts.mode == "hybrid_pqc"
            else None
        )
        if opts.mode == "hybrid_pqc" and pub_for_kem is None:
            raise ValueError("Hybrid PQC mode requires a PublicIdentity or UnlockedPrivateIdentity.")
        if opts.mode != "hybrid_pqc" and password is None:
            raise ValueError("Password-only mode requires a password SecureBuffer.")

        src_resolved = Path(source_path).expanduser().resolve()
        out_path = Path(output_file).expanduser().resolve()
        if out_path == src_resolved:
            raise ValueError("Output file cannot be the same as the source path.")
        if src_resolved.is_dir() and out_path.is_relative_to(src_resolved):
            raise ValueError(
                "Output file cannot be located inside the source directory being encrypted."
            )

        source_type, root_name, scanned = FileStreamer.scan_source(src_resolved)
        self._validate_root_name(root_name)
        snapshot_id = f"standalone_{time.time_ns() // 1_000}_{secrets.token_hex(4)}"
        salt = KeyDerivationManager.generate_salt(32)
        kdf_params = {
            "memory_cost_kib": opts.kdf.memory_cost_kib,
            "time_cost": opts.kdf.time_cost,
            "parallelism": opts.kdf.parallelism,
        }

        pqc_ss: Optional[SecureBuffer] = None
        kem_ct_b64: Optional[str] = None
        if opts.mode == "hybrid_pqc" and pub_for_kem is not None:
            pqc_ss, kem_ct = PostQuantumEngine.encapsulate(pub_for_kem)
            kem_ct_b64 = base64.b64encode(kem_ct).decode("ascii")

        out_path.parent.mkdir(parents=True, exist_ok=True)
        chunks_tmp_path = out_path.with_suffix(out_path.suffix + ".chunks.tmp")

        total_files = sum(1 for _, _, is_dir in scanned if not is_dir)
        processed_files = 0
        total_original_bytes = 0
        uploaded_chunks = 0
        manifest_entries: List[Dict[str, Any]] = []

        try:
            with KeyDerivationManager.derive_pipeline_keys(
                password=password,
                salt=salt,
                pipeline=opts.pipeline,
                pqc_shared_secret=pqc_ss,
                kdf_params=kdf_params,
            ) as keys:
                with open(chunks_tmp_path, "wb") as f_chunks:
                    for rel_path, abs_path, is_dir in scanned:
                        if is_dir:
                            manifest_entries.append(
                                {
                                    "rel_path": rel_path,
                                    "is_dir": True,
                                    "original_size": 0,
                                    "chunks": [],
                                }
                            )
                            continue
                        processed_files += 1
                        file_size = abs_path.stat().st_size
                        file_sha256 = self._sha256_file(abs_path)
                        total_original_bytes += file_size
                        if progress:
                            progress(f"Encrypting {rel_path}", processed_files, max(1, total_files))

                        chunk_metas: List[Dict[str, Any]] = []
                        chunk_index = 0
                        for raw_chunk in FileStreamer.file_chunk_generator(
                            abs_path, chunk_size=opts.chunk_size_bytes
                        ):
                            chunk_index += 1
                            payload = FileStreamer.compress_chunk(raw_chunk, opts.compression)
                            if opts.enable_padding:
                                payload = FileStreamer.pad_chunk(payload, opts.padding_block_size)

                            blob_id = secrets.token_hex(16)
                            aad = (
                                f"obsidian-standalone-v2:{snapshot_id}:{blob_id}:{chunk_index}"
                            ).encode("utf-8")
                            current_data = payload
                            for engine, kbuf in zip(engines, keys.layer_keys):
                                current_data = engine.encrypt(current_data, kbuf.value, aad=aad)

                            f_chunks.write(len(current_data).to_bytes(8, "big"))
                            f_chunks.write(current_data)
                            uploaded_chunks += 1
                            chunk_metas.append(
                                {
                                    "index": chunk_index,
                                    "blob_id": blob_id,
                                    "encrypted_size": len(current_data),
                                    "sha256": hashlib.sha256(current_data).hexdigest(),
                                }
                            )

                        manifest_entries.append(
                            {
                                "rel_path": rel_path,
                                "is_dir": False,
                                "original_size": file_size,
                                "sha256": file_sha256,
                                "chunks": chunk_metas,
                            }
                        )

                created_at = time.time()
                manifest_dict = {
                    "snapshot_id": snapshot_id,
                    "created_at": created_at,
                    "source_type": source_type,
                    "root_name": root_name,
                    "compression": opts.compression,
                    "enable_padding": opts.enable_padding,
                    "padding_block_size": opts.padding_block_size,
                    "file_count": total_files,
                    "total_original_bytes": total_original_bytes,
                    "entries": manifest_entries,
                }
                if (
                    keys.manifest_chacha_key is None
                    or keys.manifest_aes_key is None
                    or keys.header_hmac_key is None
                ):
                    raise RuntimeError("Derived key bundle is missing manifest/HMAC keys.")
                manifest_aad = f"obsidian-manifest-v2:{snapshot_id}".encode("utf-8")
                enc_manifest_b64 = self._encrypt_manifest(
                    manifest_dict,
                    keys.manifest_chacha_key.value,
                    keys.manifest_aes_key.value,
                    aad=manifest_aad,
                )
                header: Dict[str, Any] = {
                    "format": "obsidian-vault-v2",
                    "manifest_kdf_version": 2,
                    "container": "standalone",
                    "snapshot_id": snapshot_id,
                    "mode": opts.mode,
                    "kdf_salt_hex": salt.hex(),
                    "kdf_params": kdf_params,
                    "pipeline": list(opts.pipeline),
                    "pqc_kem_algorithm": (
                        PostQuantumEngine.KEM_ALGORITHM if opts.mode == "hybrid_pqc" else None
                    ),
                    "pqc_sig_algorithm": (
                        PostQuantumEngine.SIG_ALGORITHM if private_identity else None
                    ),
                    "pqc_identity_fingerprint": pub_for_kem.fingerprint if pub_for_kem else None,
                    "pqc_kem_ciphertext_b64": kem_ct_b64,
                    "encrypted_manifest_b64": enc_manifest_b64,
                }
                header["header_hmac_hex"] = self._compute_header_hmac(
                    header, keys.header_hmac_key.value
                )
                pqc_signed = False
                if private_identity is not None:
                    sig = PostQuantumEngine.sign(
                        private_identity, self._canonical_header_bytes(header)
                    )
                    header["pqc_signature_b64"] = base64.b64encode(sig).decode("ascii")
                    pqc_signed = True

                header_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
                with open(out_path, "wb") as f_final:
                    f_final.write(STANDALONE_MAGIC)
                    f_final.write(len(header_bytes).to_bytes(4, "big"))
                    f_final.write(header_bytes)
                    with open(chunks_tmp_path, "rb") as f_src:
                        while buf := f_src.read(1024 * 1024):
                            f_final.write(buf)
        finally:
            if pqc_ss is not None:
                pqc_ss.close()
            if chunks_tmp_path.exists():
                with contextlib.suppress(OSError):
                    chunks_tmp_path.unlink()

        if opts.shred_source:
            SecureShredder.shred_path(src_resolved, passes=opts.shred_passes)

        return SnapshotSummary(
            snapshot_id=snapshot_id,
            mode=opts.mode,
            pipeline=list(opts.pipeline),
            created_at=created_at,
            source_type=source_type,
            root_name=root_name,
            file_count=total_files,
            total_original_bytes=total_original_bytes,
            uploaded_chunks=uploaded_chunks,
            reused_files=0,
            pqc_signed=pqc_signed,
        )

    def decrypt_standalone(
        self,
        vault_file: str | Path,
        output_path: str | Path,
        password: Optional[SecureBuffer] = None,
        private_identity: Optional[UnlockedPrivateIdentity] = None,
        public_identity: Optional[PublicIdentity] = None,
        progress: Optional[ProgressCallback] = None,
    ) -> Path:
        vpath = Path(vault_file).expanduser().resolve()
        if not vpath.exists():
            raise FileNotFoundError(f"Encrypted container not found: {vpath}")

        with open(vpath, "rb") as f_in:
            magic = f_in.read(len(STANDALONE_MAGIC))
            if magic != STANDALONE_MAGIC:
                raise ValueError("Invalid file format: missing OBSIDIAN2 magic header.")

            header_len_bytes = f_in.read(4)
            if len(header_len_bytes) != 4:
                raise ValueError("Truncated standalone container header length.")
            header_len = int.from_bytes(header_len_bytes, "big")
            if header_len <= 0 or header_len > MAX_STANDALONE_HEADER_BYTES:
                raise ValueError(
                    f"SECURITY ALERT: Invalid standalone header size ({header_len} bytes)."
                )
            raw_header = f_in.read(header_len)
            if len(raw_header) != header_len:
                raise ValueError("Unexpected EOF reading standalone container header.")
            header = json.loads(raw_header.decode("utf-8"))

            manifest, keys, pqc_ss = self._verify_and_decrypt_header(
                header, password, private_identity, public_identity
            )
            try:
                engines = self.registry.build_pipeline(header["pipeline"])
                snapshot_id = header["snapshot_id"]
                compression = manifest.get("compression", "none")
                padded = bool(manifest.get("enable_padding", False))
                source_type = manifest["source_type"]
                root_name = self._validate_root_name(str(manifest["root_name"]))

                out = Path(output_path).expanduser().resolve()
                if source_type == "file":
                    if out.exists() and out.is_dir():
                        final_root = self._safe_join(out, root_name)
                    else:
                        out.parent.mkdir(parents=True, exist_ok=True)
                        final_root = out
                else:
                    out.mkdir(parents=True, exist_ok=True)
                    final_root = self._safe_join(out, root_name)
                    final_root.mkdir(parents=True, exist_ok=True)

                entries = manifest["entries"]
                total_files = max(1, sum(1 for e in entries if not e.get("is_dir")))
                restored_files = 0

                for entry in entries:
                    rel_path = str(entry["rel_path"])
                    if entry.get("is_dir"):
                        safe_dir = self._safe_join(final_root, rel_path)
                        safe_dir.mkdir(parents=True, exist_ok=True)
                        continue
                    restored_files += 1
                    if progress:
                        progress(f"Decrypting {rel_path}", restored_files, total_files)

                    dest_file = (
                        final_root
                        if source_type == "file"
                        else self._safe_join(final_root, rel_path)
                    )
                    dest_file.parent.mkdir(parents=True, exist_ok=True)
                    hasher = hashlib.sha256()
                    tmp_dest = dest_file.with_name(
                        f".{dest_file.name}.{secrets.token_hex(6)}.obsdecrypt.tmp"
                    )
                    try:
                        with open(tmp_dest, "wb") as f_out:
                            for cmeta in entry["chunks"]:
                                clen_bytes = f_in.read(8)
                                if len(clen_bytes) != 8:
                                    raise ValueError("Unexpected EOF reading chunk length.")
                                clen = int.from_bytes(clen_bytes, "big")
                                if clen <= 0 or clen > MAX_STANDALONE_CHUNK_BYTES:
                                    raise ValueError(
                                        f"SECURITY ALERT: Invalid standalone chunk size "
                                        f"({clen} bytes)."
                                    )
                                encrypted_data = f_in.read(clen)
                                if len(encrypted_data) != clen:
                                    raise ValueError("Unexpected EOF reading encrypted chunk.")

                                if hashlib.sha256(encrypted_data).hexdigest() != cmeta["sha256"]:
                                    raise ValueError(
                                        f"CORRUPTION DETECTED in standalone chunk {cmeta['index']}!"
                                    )

                                aad = (
                                    f"obsidian-standalone-v2:{snapshot_id}:"
                                    f"{cmeta['blob_id']}:{cmeta['index']}"
                                ).encode("utf-8")
                                current_data = encrypted_data
                                for engine, kbuf in zip(
                                    reversed(engines), reversed(keys.layer_keys)
                                ):
                                    current_data = engine.decrypt(
                                        current_data, kbuf.value, aad=aad
                                    )
                                if padded:
                                    current_data = FileStreamer.unpad_chunk(current_data)
                                current_data = FileStreamer.decompress_chunk(
                                    current_data, compression
                                )
                                f_out.write(current_data)
                                hasher.update(current_data)

                        if hasher.hexdigest() != entry["sha256"]:
                            raise ValueError(f"Decrypted file SHA-256 mismatch for: {rel_path}")
                        os.replace(tmp_dest, dest_file)
                    except Exception:
                        with contextlib.suppress(OSError):
                            if tmp_dest.exists():
                                tmp_dest.unlink()
                        raise
                return final_root
            finally:
                keys.wipe()
                if pqc_ss is not None:
                    pqc_ss.close()

    # =========================================================================
    #  Backward-Compatible Wrappers (v1 API)
    # =========================================================================

    def encrypt_file(
        self, file_path: str, password: SecureBuffer, output_dir: str
    ) -> SnapshotSummary:
        storage = LocalStorageBackend(output_dir)
        return self.backup_to_storage(
            source_path=file_path,
            storage=storage,
            password=password,
            options=BackupOptions(mode="password_only"),
        )

    def decrypt_file(self, backup_dir: str, password: SecureBuffer, output_path: str) -> Path:
        storage = LocalStorageBackend(backup_dir)
        return self.restore_from_storage(
            storage=storage,
            output_path=output_path,
            password=password,
        )
