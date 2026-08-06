from importlib.metadata import version

from env_lock.exceptions import EnvLockError

assert __package__ is not None
__version__ = version(__package__)

__all__ = ["EnvLockError", "__version__"]
