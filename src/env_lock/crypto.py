import base64
import os
from collections.abc import Mapping
from typing import TypedDict

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from env_lock.exceptions import EnvLockError

HKDF_INFO: bytes = b"env-lock AES-256-GCM v1 key"
SALT_SIZE: int = 32
IV_SIZE: int = 12


class CryptoError(EnvLockError):
    """Base exception for cryptographic operations."""


class InvalidPayloadError(CryptoError):
    """Exception raised when an encrypted payload is invalid or malformed."""


class EncryptedPayload(TypedDict, total=False):
    version: int
    cipher: str
    salt: str
    iv: str
    ciphertext: str
    credential_id: str


def derive_key(hmac_secret_bytes: bytes, salt: bytes) -> bytes:
    """Derive a 256-bit AES key from raw YubiKey HMAC-secret using HKDF-SHA256."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=SALT_SIZE,
        salt=salt,
        info=HKDF_INFO,
    )
    return hkdf.derive(hmac_secret_bytes)


def encrypt_secrets(
    plaintext: str,
    aes_key: bytes,
    salt: bytes,
    credential_id: bytes | None = None,
) -> EncryptedPayload:
    """Encrypt plaintext string using AES-256-GCM into a structured EncryptedPayload."""
    if len(aes_key) != 32:
        raise CryptoError(f"Invalid AES key length: {len(aes_key)} (expected 32)")

    iv = os.urandom(IV_SIZE)
    aesgcm = AESGCM(aes_key)
    ciphertext = aesgcm.encrypt(iv, plaintext.encode("utf-8"), None)

    payload: EncryptedPayload = {
        "version": 1,
        "cipher": "AES-256-GCM",
        "salt": base64.b64encode(salt).decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }

    if credential_id:
        payload["credential_id"] = base64.b64encode(credential_id).decode("ascii")

    return payload


def decrypt_secrets(payload: Mapping[str, object], aes_key: bytes) -> str:
    """Decrypt structured payload into secrets string using AES-256-GCM."""
    if len(aes_key) != 32:
        raise CryptoError(f"Invalid AES key length: {len(aes_key)} (expected 32)")

    match payload:
        case {
            "version": 1,
            "cipher": "AES-256-GCM",
            "salt": _,
            "iv": str(iv_b64),
            "ciphertext": str(cipher_b64),
        }:
            try:
                iv = base64.b64decode(iv_b64)
                ciphertext = base64.b64decode(cipher_b64)
                aesgcm = AESGCM(aes_key)
                decrypted_bytes = aesgcm.decrypt(iv, ciphertext, None)
                return decrypted_bytes.decode("utf-8")
            except (InvalidTag, ValueError, TypeError) as exc:
                raise CryptoError(f"Decryption failed: {exc}") from exc
        case {"version": int(v)} if v != 1:
            raise InvalidPayloadError(f"Unsupported payload version: {v}")
        case {"cipher": str(c)} if c != "AES-256-GCM":
            raise InvalidPayloadError(f"Unsupported cipher algorithm: {c}")
        case _:
            raise InvalidPayloadError("Invalid encrypted payload format")
