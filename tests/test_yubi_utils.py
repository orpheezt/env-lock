from fido2.utils import websafe_encode

from env_lock.yubi.utils import _extract_hmac_bytes, _to_bytes


def test_to_bytes_conversion() -> None:
    raw = b"12345678901234567890123456789012"
    assert _to_bytes(raw) == raw

    b64_str = websafe_encode(raw)
    assert _to_bytes(b64_str) == raw

    assert _to_bytes(12345) is None


def test_extract_hmac_bytes_formats() -> None:
    secret_32 = b"A" * 32

    # Direct 32 bytes under hmacGetSecret
    assert _extract_hmac_bytes({"hmacGetSecret": secret_32}) == secret_32

    # Dict format output1 with websafe base64 string
    b64_secret = websafe_encode(secret_32)
    assert _extract_hmac_bytes({"prf": {"output1": b64_secret}}) == secret_32

    # Empty / None
    assert _extract_hmac_bytes(None) is None
    assert _extract_hmac_bytes({}) is None
