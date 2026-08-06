from env_lock.exceptions import EnvLockError


class YubiKeyError(EnvLockError):
    """Base exception for YubiKey hardware operations."""
