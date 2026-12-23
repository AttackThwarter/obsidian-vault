import base64
import contextlib
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import Any, Dict, List, Literal, Optional, Tuple, Type

from dilithium_py.ml_dsa import ML_DSA_87
from kyber_py.ml_kem import ML_KEM_1024

from obsidian.core.config import KdfConfig, get_identities_dir
from obsidian.core.memory import SecureBuffer
from obsidian.crypto.kdf import KeyDerivationManager
from obsidian.crypto.registry import default_registry


def write_restricted_file(path: Path, content: str) -> None:
    """Writes sensitive key/credential material with owner-only (0o600) permissions."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(str(path), flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
    except Exception:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)


@dataclass
class PublicIdentity:
    """Public Post-Quantum identity (.obspub): safe to share or use for encrypt-only."""

    name: str
    fingerprint: str
    created_at: float
    kem_algorithm: str
    sig_algorithm: str
    kem_public_key: bytes
    sig_public_key: bytes

    def to_dict(self) -> Dict[str, Any]:
        return {
            "format": "obsidian-pqc-public-v2",
            "name": self.name,
            "fingerprint": self.fingerprint,
            "created_at": self.created_at,
            "kem_algorithm": self.kem_algorithm,
            "sig_algorithm": self.sig_algorithm,
            "kem_public_key_b64": base64.b64encode(self.kem_public_key).decode("ascii"),
            "sig_public_key_b64": base64.b64encode(self.sig_public_key).decode("ascii"),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PublicIdentity":
        kem_pk = base64.b64decode(str(data["kem_public_key_b64"]))
        sig_pk = base64.b64decode(str(data["sig_public_key_b64"]))
        claimed_fp = str(data["fingerprint"])
        computed_fp = PostQuantumEngine.compute_fingerprint(kem_pk, sig_pk)
        if not hmac.compare_digest(claimed_fp, computed_fp):
            raise ValueError(
                "SECURITY ALERT: Public identity fingerprint does not match its public keys!"
            )

        return cls(
            name=str(data["name"]),
            fingerprint=claimed_fp,
            created_at=float(data["created_at"]),
            kem_algorithm=str(data.get("kem_algorithm", "ML-KEM-1024")),
            sig_algorithm=str(data.get("sig_algorithm", "ML-DSA-87")),
            kem_public_key=kem_pk,
            sig_public_key=sig_pk,
        )


@dataclass
class UnlockedPrivateIdentity:
    """
    Unlocked Post-Quantum private identity held in memory-locked SecureBuffers.
    Always use as a context manager (`with ...`) or call `.wipe()` when done.
    """

    public: PublicIdentity
    kem_secret_key: SecureBuffer
    sig_secret_key: SecureBuffer

    def wipe(self) -> None:
        self.kem_secret_key.close()
        self.sig_secret_key.close()

    def __enter__(self) -> "UnlockedPrivateIdentity":
        return self

    def __exit__(
        self,
        exc_type: Optional[Type[BaseException]],
        exc_val: Optional[BaseException],
        exc_tb: Optional[TracebackType],
    ) -> Literal[False]:
        self.wipe()
        return False


class PostQuantumEngine:
    """
    NIST Post-Quantum Cryptography primitives:
    - ML-KEM-1024 (FIPS 203, Category 5 quantum security) for key encapsulation
    - ML-DSA-87 (FIPS 204, Category 5 quantum security) for digital signatures

    Security Notice:
    The default `kyber-py` and `dilithium-py` backends are pure-Python reference
    implementations and are not constant-time. For side-channel-hardened production
    deployments, prefer a C-backed FIPS 203/204 provider such as liboqs.
    """

    KEM_ALGORITHM = "ML-KEM-1024"
    SIG_ALGORITHM = "ML-DSA-87"

    @classmethod
    def compute_fingerprint(cls, kem_pk: bytes, sig_pk: bytes) -> str:
        digest = hashlib.sha256(b"obsidian-pqc-fp:" + kem_pk + sig_pk).hexdigest()
        return digest[:32]

    @classmethod
    def encapsulate(cls, public_identity: PublicIdentity) -> Tuple[SecureBuffer, bytes]:
        """Generates a 32-byte shared secret (in SecureBuffer) and its ML-KEM-1024 ciphertext."""
        shared_secret, ciphertext = ML_KEM_1024.encaps(public_identity.kem_public_key)
        return SecureBuffer(shared_secret), bytes(ciphertext)

    @classmethod
    def decapsulate(
        cls, private_identity: UnlockedPrivateIdentity, ciphertext: bytes
    ) -> SecureBuffer:
        """Recovers the 32-byte shared secret (in SecureBuffer) from ML-KEM-1024 ciphertext."""
        shared_secret = ML_KEM_1024.decaps(private_identity.kem_secret_key.value, ciphertext)
        return SecureBuffer(shared_secret)

    @classmethod
    def sign(cls, private_identity: UnlockedPrivateIdentity, message: bytes) -> bytes:
        """Produces a Post-Quantum ML-DSA-87 signature over message."""
        return bytes(ML_DSA_87.sign(private_identity.sig_secret_key.value, message))

    @classmethod
    def verify(
        cls, public_identity: PublicIdentity, message: bytes, signature: bytes
    ) -> bool:
        """Verifies an ML-DSA-87 signature against the public identity."""
        try:
            return bool(ML_DSA_87.verify(public_identity.sig_public_key, message, signature))
        except Exception:
            return False


class IdentityManager:
    """
    Manages creation, encrypted storage (.obskey), and public export (.obspub)
    of Post-Quantum Vault Identities.
    Private keys are NEVER written in plaintext to disk — always double-encrypted
    with Argon2id + ChaCha20-Poly1305 -> AES-256-GCM and stored with 0o600 permissions.
    """

    DEFAULT_PROTECTION_PIPELINE = ["ChaCha20-Poly1305", "AES-256-GCM"]

    @staticmethod
    def _sanitize_name(name: str) -> str:
        stripped = name.strip()
        if not stripped or "/" in stripped or "\\" in stripped or ".." in stripped:
            raise ValueError("Invalid identity name: path separators and '..' are forbidden.")
        safe = "".join(c for c in stripped if c.isalnum() or c in ("-", "_"))
        if safe != stripped or not safe:
            raise ValueError(
                "Identity name must contain only alphanumeric characters, hyphens, or underscores."
            )
        return safe

    @classmethod
    def _resolve_identity_file(
        cls,
        name_or_path: str | Path,
        extensions: Tuple[str, ...],
        identities_dir: Optional[Path] = None,
        allow_file_path: bool = True,
    ) -> Path:
        if allow_file_path:
            candidate = Path(name_or_path)
            if candidate.exists() and candidate.is_file():
                return candidate

        if isinstance(name_or_path, Path) and not allow_file_path:
            raw_name = name_or_path.name
        else:
            raw_name = str(name_or_path)

        safe_name = cls._sanitize_name(raw_name)
        base = (identities_dir or get_identities_dir()).resolve()
        for ext in extensions:
            target = (base / f"{safe_name}{ext}").resolve()
            try:
                target.relative_to(base)
            except ValueError as exc:
                raise ValueError(f"Path traversal blocked for identity: {name_or_path}") from exc
            if target.exists() and target.is_file():
                return target

        raise FileNotFoundError(f"Identity not found: {name_or_path}")

    @classmethod
    def generate_identity(
        cls,
        name: str,
        password: SecureBuffer,
        output_dir: Optional[Path] = None,
        kdf_config: Optional[KdfConfig] = None,
        overwrite: bool = False,
    ) -> Tuple[PublicIdentity, Path, Path]:
        safe_name = cls._sanitize_name(name)
        base_dir = output_dir or get_identities_dir()
        base_dir.mkdir(parents=True, exist_ok=True)

        pub_path = base_dir / f"{safe_name}.obspub"
        key_path = base_dir / f"{safe_name}.obskey"
        if not overwrite and (pub_path.exists() or key_path.exists()):
            raise FileExistsError(
                f"Identity '{safe_name}' already exists. Refusing to overwrite existing keys."
            )

        kem_pk, kem_sk = ML_KEM_1024.keygen()
        sig_pk, sig_sk = ML_DSA_87.keygen()
        fingerprint = PostQuantumEngine.compute_fingerprint(bytes(kem_pk), bytes(sig_pk))

        pub_id = PublicIdentity(
            name=safe_name,
            fingerprint=fingerprint,
            created_at=time.time(),
            kem_algorithm=PostQuantumEngine.KEM_ALGORITHM,
            sig_algorithm=PostQuantumEngine.SIG_ALGORITHM,
            kem_public_key=bytes(kem_pk),
            sig_public_key=bytes(sig_pk),
        )

        # Encrypt private keys with Argon2id + 2-layer AEAD
        kdf = kdf_config or KdfConfig()
        salt = KeyDerivationManager.generate_salt(32)
        kdf_params = {
            "memory_cost_kib": kdf.memory_cost_kib,
            "time_cost": kdf.time_cost,
            "parallelism": kdf.parallelism,
        }
        secret_payload = json.dumps(
            {
                "kem_secret_key_b64": base64.b64encode(bytes(kem_sk)).decode("ascii"),
                "sig_secret_key_b64": base64.b64encode(bytes(sig_sk)).decode("ascii"),
            }
        ).encode("utf-8")

        pipeline_names = list(cls.DEFAULT_PROTECTION_PIPELINE)
        engines = default_registry.build_pipeline(pipeline_names)

        with KeyDerivationManager.derive_pipeline_keys(
            password=password,
            salt=salt,
            pipeline=pipeline_names,
            kdf_params=kdf_params,
        ) as keys:
            aad = f"obsidian-obskey-v2:{safe_name}:{fingerprint}".encode("utf-8")
            encrypted = secret_payload
            for engine, kbuf in zip(engines, keys.layer_keys):
                encrypted = engine.encrypt(encrypted, kbuf.value, aad=aad)

        with open(pub_path, "w", encoding="utf-8") as f:
            json.dump(pub_id.to_dict(), f, indent=2)

        obskey_doc = {
            "format": "obsidian-pqc-private-v2",
            "public": pub_id.to_dict(),
            "kdf_salt_hex": salt.hex(),
            "kdf_params": kdf_params,
            "protection_pipeline": pipeline_names,
            "encrypted_secrets_b64": base64.b64encode(encrypted).decode("ascii"),
        }
        write_restricted_file(key_path, json.dumps(obskey_doc, indent=2))

        return pub_id, pub_path, key_path

    @classmethod
    def load_public_identity(
        cls,
        name_or_path: str | Path,
        identities_dir: Optional[Path] = None,
        allow_file_path: bool = True,
    ) -> PublicIdentity:
        candidate = cls._resolve_identity_file(
            name_or_path,
            extensions=(".obspub", ".obskey"),
            identities_dir=identities_dir,
            allow_file_path=allow_file_path,
        )

        with open(candidate, "r", encoding="utf-8") as f:
            doc = json.load(f)

        if doc.get("format") == "obsidian-pqc-private-v2":
            return PublicIdentity.from_dict(doc["public"])
        return PublicIdentity.from_dict(doc)

    @classmethod
    def unlock_private_identity(
        cls,
        name_or_path: str | Path,
        password: SecureBuffer,
        identities_dir: Optional[Path] = None,
        allow_file_path: bool = True,
    ) -> UnlockedPrivateIdentity:
        candidate = cls._resolve_identity_file(
            name_or_path,
            extensions=(".obskey",),
            identities_dir=identities_dir,
            allow_file_path=allow_file_path,
        )

        with open(candidate, "r", encoding="utf-8") as f:
            doc = json.load(f)

        if doc.get("format") != "obsidian-pqc-private-v2":
            raise ValueError(f"Unsupported private identity format: {doc.get('format')!r}")

        pub = PublicIdentity.from_dict(doc["public"])
        salt = bytes.fromhex(doc["kdf_salt_hex"])
        kdf_params = doc["kdf_params"]
        pipeline_names = list(doc["protection_pipeline"])
        encrypted = base64.b64decode(doc["encrypted_secrets_b64"])

        engines = default_registry.build_pipeline(pipeline_names)
        aad = f"obsidian-obskey-v2:{pub.name}:{pub.fingerprint}".encode("utf-8")

        with KeyDerivationManager.derive_pipeline_keys(
            password=password,
            salt=salt,
            pipeline=pipeline_names,
            kdf_params=kdf_params,
        ) as keys:
            if len(engines) != len(keys.layer_keys):
                raise ValueError("Protection pipeline engine count does not match derived keys.")
            data = encrypted
            for engine, kbuf in zip(reversed(engines), reversed(keys.layer_keys)):
                data = engine.decrypt(data, kbuf.value, aad=aad)

        secrets_obj = json.loads(data.decode("utf-8"))
        kem_sk = SecureBuffer(base64.b64decode(secrets_obj["kem_secret_key_b64"]))
        sig_sk = SecureBuffer(base64.b64decode(secrets_obj["sig_secret_key_b64"]))
        return UnlockedPrivateIdentity(public=pub, kem_secret_key=kem_sk, sig_secret_key=sig_sk)

    @classmethod
    def list_identities(cls, identities_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
        base = identities_dir or get_identities_dir()
        if not base.exists():
            return []

        found: Dict[str, Dict[str, Any]] = {}
        for pub_file in sorted(base.glob("*.obspub")):
            with contextlib.suppress(Exception):
                pub = cls.load_public_identity(pub_file)
                found[pub.name] = {
                    "name": pub.name,
                    "fingerprint": pub.fingerprint,
                    "created_at": pub.created_at,
                    "kem_algorithm": pub.kem_algorithm,
                    "sig_algorithm": pub.sig_algorithm,
                    "has_private_key": (base / f"{pub.name}.obskey").exists(),
                    "public_path": str(pub_file),
                    "private_path": str(base / f"{pub.name}.obskey"),
                }

        for key_file in sorted(base.glob("*.obskey")):
            name = key_file.stem
            if name not in found:
                with contextlib.suppress(Exception):
                    pub = cls.load_public_identity(key_file)
                    found[pub.name] = {
                        "name": pub.name,
                        "fingerprint": pub.fingerprint,
                        "created_at": pub.created_at,
                        "kem_algorithm": pub.kem_algorithm,
                        "sig_algorithm": pub.sig_algorithm,
                        "has_private_key": True,
                        "public_path": str(base / f"{pub.name}.obspub"),
                        "private_path": str(key_file),
                    }

        return list(found.values())
