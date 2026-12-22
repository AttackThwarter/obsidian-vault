from abc import ABC, abstractmethod


class ICryptoEngine(ABC):
    """
    Interface (Contract) for all symmetric encryption algorithms.
    Any new algorithm (AES, ChaCha20, Camellia, Serpent, custom plugins) MUST implement this.
    """

    @property
    @abstractmethod
    def algorithm_name(self) -> str:
        """Unique canonical name of the algorithm (e.g., 'AES-256-GCM')."""

    @property
    def standard(self) -> str:
        """Standards reference for this cipher."""
        return "Custom"

    @property
    def description(self) -> str:
        """Human-readable description of the cipher."""
        return self.algorithm_name

    @property
    def key_size(self) -> int:
        """Required key size in bytes (default: 32 bytes / 256 bits)."""
        return 32

    @abstractmethod
    def encrypt(self, data: bytes, key: bytes, aad: bytes = b"") -> bytes:
        """
        Encrypts data using authenticated encryption (AEAD).
        :param data: Raw plaintext bytes.
        :param key: 32-byte secure key.
        :param aad: Optional Associated Authenticated Data bound to the tag.
        :return: Encrypted bundle (Nonce/IV + Tag + Ciphertext).
        """

    @abstractmethod
    def decrypt(self, encrypted_data: bytes, key: bytes, aad: bytes = b"") -> bytes:
        """
        Decrypts and verifies authenticated ciphertext.
        :param encrypted_data: Ciphertext bundle.
        :param key: 32-byte secure key.
        :param aad: Optional Associated Authenticated Data that must match encryption.
        :return: Raw plaintext bytes.
        :raises: ValueError if decryption or authentication fails.
        """