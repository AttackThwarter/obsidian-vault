import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional

import argon2
from argon2 import Type
from Cryptodome.Hash import SHA512
from Cryptodome.Protocol.KDF import HKDF

from obsidian.core.memory import SecureBuffer


@dataclass
class DerivedKeys:
    """
    Legacy-compatible container of derived keys backed by SecureBuffer.
    Supports context manager protocol to zero-out all keys after use.
    """

    _key_serpent: SecureBuffer
    _key_twofish: SecureBuffer
    _key_aes: SecureBuffer
    _key_hmac: SecureBuffer

    @property
    def key_serpent(self) -> bytes:
        return self._key_serpent.value

    @property
    def key_twofish(self) -> bytes:
        return self._key_twofish.value

    @property
    def key_aes(self) -> bytes:
        return self._key_aes.value

    @property
    def key_hmac(self) -> bytes:
        return self._key_hmac.value

    def wipe(self) -> None:
        for buf in (self._key_serpent, self._key_twofish, self._key_aes, self._key_hmac):
            buf.close()

    def __enter__(self) -> "DerivedKeys":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        self.wipe()
        return False


@dataclass
class PipelineKeyBundle:
    """
    Dynamic key bundle for arbitrary multi-layer cascades + manifest encryption + HMAC.
    All key material is held in memory-locked SecureBuffers and wiped on exit.
    """

    layer_keys: List[SecureBuffer] = field(default_factory=list)
    manifest_key: Optional[SecureBuffer] = None
    header_hmac_key: Optional[SecureBuffer] = None

    def wipe(self) -> None:
        for buf in self.layer_keys:
            buf.close()
        self.layer_keys.clear()
        if self.manifest_key is not None:
            self.manifest_key.close()
        if self.header_hmac_key is not None:
            self.header_hmac_key.close()

    def __enter__(self) -> "PipelineKeyBundle":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        self.wipe()
        return False


class KeyDerivationManager:
    """
    Converts a plaintext password (and optional Post-Quantum ML-KEM shared secret)
    into isolated 256-bit keys using Argon2id + HKDF-SHA512 with Context Binding.
    """

    # Default paranoid settings (overridable via KdfConfig / manifest header)
    ARGON_MEMORY_COST = 256 * 1024  # 256 MiB
    ARGON_TIME_COST = 4
    ARGON_PARALLELISM = 4
    ARGON_HASH_LEN = 64

    @staticmethod
    def generate_salt(length: int = 32) -> bytes:
        """Generates a cryptographically secure random salt."""
        return os.urandom(length)

    @classmethod
    def _argon2_hash(
        cls,
        password: SecureBuffer,
        salt: bytes,
        memory_cost: Optional[int] = None,
        time_cost: Optional[int] = None,
        parallelism: Optional[int] = None,
        hash_len: Optional[int] = None,
    ) -> SecureBuffer:
        raw = argon2.low_level.hash_secret_raw(
            secret=password.value,
            salt=salt,
            time_cost=time_cost or cls.ARGON_TIME_COST,
            memory_cost=memory_cost or cls.ARGON_MEMORY_COST,
            parallelism=parallelism or cls.ARGON_PARALLELISM,
            hash_len=hash_len or cls.ARGON_HASH_LEN,
            type=Type.ID,
        )
        return SecureBuffer(raw)

    @classmethod
    def derive_keys(
        cls,
        password: SecureBuffer,
        salt: bytes,
        memory_cost: Optional[int] = None,
        time_cost: Optional[int] = None,
        parallelism: Optional[int] = None,
    ) -> DerivedKeys:
        """
        Backward-compatible key derivation:
        Password + Salt -> Argon2id -> HKDF-SHA512 -> [Serpent, Twofish, AES, HMAC]
        """
        with cls._argon2_hash(
            password,
            salt,
            memory_cost=memory_cost,
            time_cost=time_cost,
            parallelism=parallelism,
        ) as main_secret:
            k_serpent = SecureBuffer(
                HKDF(
                    master=main_secret.value,
                    key_len=32,
                    salt=salt,
                    hashmod=SHA512,
                    context=b"obsidian-v1-serpent",
                )
            )
            k_twofish = SecureBuffer(
                HKDF(
                    master=main_secret.value,
                    key_len=32,
                    salt=salt,
                    hashmod=SHA512,
                    context=b"obsidian-v1-twofish",
                )
            )
            k_aes = SecureBuffer(
                HKDF(
                    master=main_secret.value,
                    key_len=32,
                    salt=salt,
                    hashmod=SHA512,
                    context=b"obsidian-v1-aes",
                )
            )
            k_hmac = SecureBuffer(
                HKDF(
                    master=main_secret.value,
                    key_len=32,
                    salt=salt,
                    hashmod=SHA512,
                    context=b"obsidian-v1-manifest-hmac",
                )
            )

        return DerivedKeys(
            _key_serpent=k_serpent,
            _key_twofish=k_twofish,
            _key_aes=k_aes,
            _key_hmac=k_hmac,
        )

    @classmethod
    def derive_pipeline_keys(
        cls,
        password: Optional[SecureBuffer],
        salt: bytes,
        pipeline: List[str],
        pqc_shared_secret: Optional[SecureBuffer] = None,
        kdf_params: Optional[Dict[str, int]] = None,
    ) -> PipelineKeyBundle:
        """
        Hybrid Key Combiner (v2):
        Combines Argon2id(password, salt) and/or Post-Quantum ML-KEM-1024 shared secret
        using HKDF-SHA512, then derives an independent 256-bit SecureBuffer key per layer
        plus dedicated manifest encryption and header HMAC keys.
        """
        if password is None and pqc_shared_secret is None:
            raise ValueError("At least a password or a Post-Quantum shared secret is required.")

        params = kdf_params or {}
        ikm_parts: List[bytes] = []
        argon_buf: Optional[SecureBuffer] = None

        try:
            if password is not None:
                argon_buf = cls._argon2_hash(
                    password,
                    salt,
                    memory_cost=params.get("memory_cost_kib", params.get("memory")),
                    time_cost=params.get("time_cost", params.get("time")),
                    parallelism=params.get("parallelism", params.get("threads")),
                )
                ikm_parts.append(b"PWD:" + argon_buf.value)

            if pqc_shared_secret is not None:
                ikm_parts.append(b"PQC-MLKEM1024:" + pqc_shared_secret.value)

            combined_ikm = b"|".join(ikm_parts)
            with SecureBuffer(combined_ikm) as master_buf:
                layer_keys: List[SecureBuffer] = []
                for idx, algo_name in enumerate(pipeline):
                    ctx = f"obsidian-v2-layer-{idx}-{algo_name}".encode("utf-8")
                    derived = HKDF(
                        master=master_buf.value,
                        key_len=32,
                        salt=salt,
                        hashmod=SHA512,
                        context=ctx,
                    )
                    layer_keys.append(SecureBuffer(derived))

                manifest_key = SecureBuffer(
                    HKDF(
                        master=master_buf.value,
                        key_len=32,
                        salt=salt,
                        hashmod=SHA512,
                        context=b"obsidian-v2-manifest-aead",
                    )
                )
                header_hmac_key = SecureBuffer(
                    HKDF(
                        master=master_buf.value,
                        key_len=32,
                        salt=salt,
                        hashmod=SHA512,
                        context=b"obsidian-v2-header-hmac",
                    )
                )

            return PipelineKeyBundle(
                layer_keys=layer_keys,
                manifest_key=manifest_key,
                header_hmac_key=header_hmac_key,
            )
        finally:
            if argon_buf is not None:
                argon_buf.close()