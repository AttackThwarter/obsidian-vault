import base64
import hashlib
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from dilithium_py.ml_dsa import ML_DSA_87
from kyber_py.ml_kem import ML_KEM_1024

from obsidian.core.config import KdfConfig, get_identities_dir
from obsidian.core.memory import SecureBuffer
from obsidian.crypto.engines import AesGcmEngine, ChaCha20Poly1305Engine
from obsidian.crypto.kdf import KeyDerivationManager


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

    def to_dict(self) -> Dict[str, object]:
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
    def from_dict(cls, data: Dict[str, object]) -> "PublicIdentity":
        return cls(
            name=str(data["name"]),
            fingerprint=str(data["fingerprint"]),
            created_at=float(data["created_at"]),  # type: ignore[arg-type]
            kem_algorithm=str(data.get("kem_algorithm", "ML-KEM-1024")),
            sig_algorithm=str(data.get("sig_algorithm", "ML-DSA-87")),
            kem_public_key=base64.b64decode(str(data["kem_public_key_b64"])),
            sig_public_key=base64.b64decode(str(data["sig_public_key_b64"])),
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

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        self.wipe()
        return False


class PostQuantumEngine:
    """
    NIST Post-Quantum Cryptography primitives:
    - ML-KEM-1024 (FIPS 203, Category 5 quantum security) for key encapsulation
    - ML-DSA-87 (FIPS 204, Category 5 quantum security) for digital signatures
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
    with Argon2id + ChaCha20-Poly1305 -> AES-256-GCM.
    """

    @staticmethod
    def _sanitize_name(name: str) -> str:
        safe = "".join(c for c in name.strip() if c.isalnum() or c in ("-", "_"))
        if not safe:
            raise ValueError("Identity name must contain alphanumeric characters.")
        return safe

    @classmethod
    def generate_identity(
        cls,
        name: str,
        password: SecureBuffer,
        output_dir: Optional[Path] = None,
        kdf_config: Optional[KdfConfig] = None,
    ) -> Tuple[PublicIdentity, Path, Path]:
        safe_name = cls._sanitize_name(name)
        base_dir = output_dir or get_identities_dir()
        base_dir.mkdir(parents=True, exist_ok=True)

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

        engines = [ChaCha20Poly1305Engine(), AesGcmEngine()]
        pipeline_names = [e.algorithm_name for e in engines]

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

        pub_path = base_dir / f"{safe_name}.obspub"
        key_path = base_dir / f"{safe_name}.obskey"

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
        with open(key_path, "w", encoding="utf-8") as f:
            json.dump(obskey_doc, f, indent=2)

        return pub_id, pub_path, key_path

    @classmethod
    def load_public_identity(
        cls, name_or_path: str | Path, identities_dir: Optional[Path] = None
    ) -> PublicIdentity:
        candidate = Path(name_or_path)
        if not candidate.exists():
            base = identities_dir or get_identities_dir()
            pub_candidate = base / f"{name_or_path}.obspub"
            key_candidate = base / f"{name_or_path}.obskey"
            if pub_candidate.exists():
                candidate = pub_candidate
            elif key_candidate.exists():
                candidate = key_candidate
            else:
                raise FileNotFoundError(f"Public identity not found: {name_or_path}")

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
    ) -> UnlockedPrivateIdentity:
        candidate = Path(name_or_path)
        if not candidate.exists():
            base = identities_dir or get_identities_dir()
            candidate = base / f"{name_or_path}.obskey"
        if not candidate.exists():
            raise FileNotFoundError(f"Private identity (.obskey) not found: {name_or_path}")

        with open(candidate, "r", encoding="utf-8") as f:
            doc = json.load(f)

        pub = PublicIdentity.from_dict(doc["public"])
        salt = bytes.fromhex(doc["kdf_salt_hex"])
        kdf_params = doc["kdf_params"]
        pipeline_names = doc["protection_pipeline"]
        encrypted = base64.b64decode(doc["encrypted_secrets_b64"])

        engines = [ChaCha20Poly1305Engine(), AesGcmEngine()]
        aad = f"obsidian-obskey-v2:{pub.name}:{pub.fingerprint}".encode("utf-8")

        with KeyDerivationManager.derive_pipeline_keys(
            password=password,
            salt=salt,
            pipeline=pipeline_names,
            kdf_params=kdf_params,
        ) as keys:
            data = encrypted
            for engine, kbuf in zip(reversed(engines), reversed(keys.layer_keys)):
                data = engine.decrypt(data, kbuf.value, aad=aad)

        secrets_obj = json.loads(data.decode("utf-8"))
        kem_sk = SecureBuffer(base64.b64decode(secrets_obj["kem_secret_key_b64"]))
        sig_sk = SecureBuffer(base64.b64decode(secrets_obj["sig_secret_key_b64"]))
        return UnlockedPrivateIdentity(public=pub, kem_secret_key=kem_sk, sig_secret_key=sig_sk)

    @classmethod
    def list_identities(cls, identities_dir: Optional[Path] = None) -> List[Dict[str, object]]:
        base = identities_dir or get_identities_dir()
        if not base.exists():
            return []

        found: Dict[str, Dict[str, object]] = {}
        for pub_file in sorted(base.glob("*.obspub")):
            try:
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
            except Exception:
                continue

        for key_file in sorted(base.glob("*.obskey")):
            name = key_file.stem
            if name not in found:
                try:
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
                except Exception:
                    continue

        return list(found.values())
