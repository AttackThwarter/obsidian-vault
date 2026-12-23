import hashlib
import hmac
from typing import cast

from Cryptodome.Cipher import AES, ChaCha20_Poly1305
from Cryptodome.Hash import SHA512
from Cryptodome.Protocol.KDF import HKDF
from Cryptodome.Random import get_random_bytes
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV

from obsidian.crypto.interfaces import ICryptoEngine


class AesGcmEngine(ICryptoEngine):
    """
    AES-256-GCM (NIST FIPS 197 / SP 800-38D).
    Hardware-accelerated AEAD cipher with 256-bit key and 96-bit nonce.
    """

    @property
    def algorithm_name(self) -> str:
        return "AES-256-GCM"

    @property
    def standard(self) -> str:
        return "NIST FIPS 197 / SP 800-38D"

    @property
    def description(self) -> str:
        return "AES-256 in Galois/Counter Mode (AEAD, 96-bit nonce, 128-bit tag)."

    def encrypt(self, data: bytes, key: bytes, aad: bytes = b"") -> bytes:
        if len(key) != 32:
            raise ValueError("AES-256-GCM requires a 32-byte key.")

        nonce = get_random_bytes(12)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        if aad:
            cipher.update(aad)
        ciphertext, tag = cipher.encrypt_and_digest(data)
        return nonce + tag + ciphertext

    def decrypt(self, encrypted_data: bytes, key: bytes, aad: bytes = b"") -> bytes:
        if len(key) != 32:
            raise ValueError("AES-256-GCM requires a 32-byte key.")
        if len(encrypted_data) < 28:
            raise ValueError("Data too short to be AES-GCM encrypted.")

        nonce = encrypted_data[:12]
        tag = encrypted_data[12:28]
        ciphertext = encrypted_data[28:]

        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        if aad:
            cipher.update(aad)
        try:
            return cipher.decrypt_and_verify(ciphertext, tag)
        except ValueError as exc:
            raise ValueError(
                "AES-256-GCM decryption failed: integrity error or wrong key."
            ) from exc


class ChaCha20Poly1305Engine(ICryptoEngine):
    """
    ChaCha20-Poly1305 (RFC 8439).
    ARX stream cipher immune to cache-timing attacks with full AEAD.
    """

    @property
    def algorithm_name(self) -> str:
        return "ChaCha20-Poly1305"

    @property
    def standard(self) -> str:
        return "IETF RFC 8439"

    @property
    def description(self) -> str:
        return "ChaCha20-Poly1305 ARX AEAD cipher (96-bit nonce, 128-bit Poly1305 tag)."

    def encrypt(self, data: bytes, key: bytes, aad: bytes = b"") -> bytes:
        if len(key) != 32:
            raise ValueError("ChaCha20-Poly1305 requires a 32-byte key.")

        nonce = get_random_bytes(12)
        cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
        if aad:
            cipher.update(aad)
        ciphertext, tag = cipher.encrypt_and_digest(data)
        return nonce + tag + ciphertext

    def decrypt(self, encrypted_data: bytes, key: bytes, aad: bytes = b"") -> bytes:
        if len(key) != 32:
            raise ValueError("ChaCha20-Poly1305 requires a 32-byte key.")
        if len(encrypted_data) < 28:
            raise ValueError("Data too short to be ChaCha20-Poly1305 encrypted.")

        nonce = encrypted_data[:12]
        tag = encrypted_data[12:28]
        ciphertext = encrypted_data[28:]

        cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
        if aad:
            cipher.update(aad)
        try:
            return cipher.decrypt_and_verify(ciphertext, tag)
        except ValueError as exc:
            raise ValueError(
                "ChaCha20-Poly1305 decryption failed: integrity error or wrong key."
            ) from exc


class CamelliaCbcHmacEngine(ICryptoEngine):
    """
    Camellia-256-CBC + PKCS7 + HMAC-SHA512-256 (Encrypt-then-MAC).
    ISO/IEC 18033-3, NESSIE & CRYPTREC vetted Feistel block cipher providing
    true structural diversity alongside AES (SPN) and ChaCha20 (ARX).
    """

    @property
    def algorithm_name(self) -> str:
        return "Camellia-256-CBC-HMAC"

    @property
    def standard(self) -> str:
        return "ISO/IEC 18033-3 / RFC 2104"

    @property
    def description(self) -> str:
        return "Camellia-256-CBC with Encrypt-then-MAC HMAC-SHA512 (independent Feistel design)."

    @staticmethod
    def _split_subkeys(master_key: bytes, iv: bytes) -> tuple[bytes, bytes]:
        enc_key = cast(
            bytes,
            HKDF(
                master=master_key,
                key_len=32,
                salt=iv,
                hashmod=SHA512,
                context=b"obsidian-camellia256-cbc-enc",
            ),
        )
        mac_key = cast(
            bytes,
            HKDF(
                master=master_key,
                key_len=32,
                salt=iv,
                hashmod=SHA512,
                context=b"obsidian-camellia256-cbc-mac",
            ),
        )
        return enc_key, mac_key

    def encrypt(self, data: bytes, key: bytes, aad: bytes = b"") -> bytes:
        if len(key) != 32:
            raise ValueError("Camellia-256-CBC-HMAC requires a 32-byte key.")

        iv = get_random_bytes(16)
        enc_key, mac_key = self._split_subkeys(key, iv)

        padder = sym_padding.PKCS7(128).padder()
        padded = padder.update(data) + padder.finalize()

        cipher = Cipher(algorithms.Camellia(enc_key), modes.CBC(iv))
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(padded) + encryptor.finalize()

        mac = hmac.new(mac_key, digestmod=hashlib.sha512)
        mac.update(iv)
        mac.update(len(aad).to_bytes(8, "big"))
        mac.update(aad)
        mac.update(ciphertext)
        tag = mac.digest()[:32]

        return iv + tag + ciphertext

    def decrypt(self, encrypted_data: bytes, key: bytes, aad: bytes = b"") -> bytes:
        if len(key) != 32:
            raise ValueError("Camellia-256-CBC-HMAC requires a 32-byte key.")
        if len(encrypted_data) < 48:  # 16 IV + 32 Tag
            raise ValueError("Data too short to be Camellia-256-CBC-HMAC encrypted.")

        iv = encrypted_data[:16]
        tag = encrypted_data[16:48]
        ciphertext = encrypted_data[48:]

        enc_key, mac_key = self._split_subkeys(key, iv)

        mac = hmac.new(mac_key, digestmod=hashlib.sha512)
        mac.update(iv)
        mac.update(len(aad).to_bytes(8, "big"))
        mac.update(aad)
        mac.update(ciphertext)
        expected_tag = mac.digest()[:32]

        if not hmac.compare_digest(tag, expected_tag):
            raise ValueError(
                "Camellia-256-CBC-HMAC decryption failed: integrity error or wrong key."
            )

        cipher = Cipher(algorithms.Camellia(enc_key), modes.CBC(iv))
        decryptor = cipher.decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = sym_padding.PKCS7(128).unpadder()
        try:
            return unpadder.update(padded) + unpadder.finalize()
        except ValueError as exc:
            raise ValueError(
                "Camellia-256-CBC-HMAC decryption failed: invalid padding."
            ) from exc


# Backward-compatible alias for legacy imports
CamelliaCtrHmacEngine = CamelliaCbcHmacEngine


class AesGcmSivEngine(ICryptoEngine):
    """
    AES-256-GCM-SIV (RFC 8452).
    Nonce-misuse-resistant authenticated encryption.
    Uses a 1-byte non-empty framing prefix so 0-byte plaintexts are supported cleanly
    across all cryptography/OpenSSL versions.
    """

    _FRAME_PREFIX = b"\x01"

    @property
    def algorithm_name(self) -> str:
        return "AES-256-GCM-SIV"

    @property
    def standard(self) -> str:
        return "IETF RFC 8452"

    @property
    def description(self) -> str:
        return "AES-256-GCM-SIV nonce-misuse-resistant AEAD cipher."

    def encrypt(self, data: bytes, key: bytes, aad: bytes = b"") -> bytes:
        if len(key) != 32:
            raise ValueError("AES-256-GCM-SIV requires a 32-byte key.")

        nonce = get_random_bytes(12)
        aead = AESGCMSIV(key)
        framed = self._FRAME_PREFIX + data
        ct_and_tag = aead.encrypt(nonce, framed, aad or None)
        return nonce + ct_and_tag

    def decrypt(self, encrypted_data: bytes, key: bytes, aad: bytes = b"") -> bytes:
        if len(key) != 32:
            raise ValueError("AES-256-GCM-SIV requires a 32-byte key.")
        if len(encrypted_data) < 29:  # 12 nonce + 16 tag + 1 frame prefix
            raise ValueError("Data too short to be AES-256-GCM-SIV encrypted.")

        nonce = encrypted_data[:12]
        ct_and_tag = encrypted_data[12:]
        aead = AESGCMSIV(key)
        try:
            framed = aead.decrypt(nonce, ct_and_tag, aad or None)
        except Exception as exc:
            raise ValueError(
                "AES-256-GCM-SIV decryption failed: integrity error or wrong key."
            ) from exc

        if not framed.startswith(self._FRAME_PREFIX):
            raise ValueError("AES-256-GCM-SIV decryption failed: invalid frame marker.")
        return framed[1:]
