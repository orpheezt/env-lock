import os

import pytest

from env_lock.crypto import CryptoError, decrypt_secrets, derive_key, encrypt_secrets


def test_crypto_key_derivation_and_gcm() -> None:
    hmac_secret = os.urandom(32)
    salt = os.urandom(32)
    aes_key = derive_key(hmac_secret, salt)
    assert len(aes_key) == 32

    plaintext = (
        "DATABASE_URL=postgres://user:pass@localhost:5432/db\nAPI_KEY=sk_test_123456789"
    )
    cred_id = b"test-credential-id-123"

    payload = encrypt_secrets(
        plaintext=plaintext,
        aes_key=aes_key,
        salt=salt,
        credential_id=cred_id,
    )

    assert payload["version"] == 1
    assert payload["cipher"] == "AES-256-GCM"
    assert "salt" in payload
    assert "iv" in payload
    assert "ciphertext" in payload
    assert "credential_id" in payload

    restored_plaintext = decrypt_secrets(payload, aes_key)
    assert restored_plaintext == plaintext


def test_crypto_invalid_payload() -> None:
    aes_key = os.urandom(32)
    with pytest.raises(CryptoError, match="Unsupported payload version"):
        decrypt_secrets({"version": 99, "cipher": "AES-256-GCM"}, aes_key)

    with pytest.raises(CryptoError, match="Unsupported cipher algorithm"):
        decrypt_secrets({"version": 1, "cipher": "DES"}, aes_key)

    with pytest.raises(CryptoError, match="Invalid encrypted payload format"):
        decrypt_secrets({"invalid": "data"}, aes_key)


def test_crypto_invalid_key_length() -> None:
    with pytest.raises(CryptoError, match="Invalid AES key length"):
        encrypt_secrets("FOO=bar", b"short_key", os.urandom(32))

    with pytest.raises(CryptoError, match="Invalid AES key length"):
        decrypt_secrets({"version": 1, "cipher": "AES-256-GCM"}, b"short_key")
