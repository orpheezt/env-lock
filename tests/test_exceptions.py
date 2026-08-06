import pytest

from env_lock import EnvLockError
from env_lock.crypto import CryptoError, InvalidPayloadError
from env_lock.runner import RunnerError
from env_lock.yubi import YubiKeyError


def test_exception_hierarchy() -> None:
    """Verify all domain exceptions inherit from base EnvLockError."""
    assert issubclass(CryptoError, EnvLockError)
    assert issubclass(InvalidPayloadError, CryptoError)
    assert issubclass(InvalidPayloadError, EnvLockError)
    assert issubclass(YubiKeyError, EnvLockError)
    assert issubclass(RunnerError, EnvLockError)


def test_exception_catch_by_base_class() -> None:
    """Verify high-level code can catch specialized errors with EnvLockError."""
    with pytest.raises(EnvLockError):
        raise CryptoError("Crypto failure")

    with pytest.raises(EnvLockError):
        raise InvalidPayloadError("Payload format invalid")

    with pytest.raises(EnvLockError):
        raise YubiKeyError("YubiKey disconnected")

    with pytest.raises(EnvLockError):
        raise RunnerError("Binary not found")
