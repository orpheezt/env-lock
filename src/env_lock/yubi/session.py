import json
import logging
import os
import tempfile
import time
from pathlib import Path

logger = logging.getLogger("env_lock.yubi.session")


class PPUATManager:
    """CTAP 2.3 Persistent PIN User Access Token (PPUAT) manager.

    Provides cross-process session caching in RAM (/run/user/<uid>/env-lock).
    """

    def __init__(self, ttl_seconds: int = 300) -> None:
        self.ttl_seconds = ttl_seconds
        uid = os.getuid()
        user_runtime_dir = Path(f"/run/user/{uid}")
        if user_runtime_dir.exists():
            self._session_dir = user_runtime_dir / "env-lock"
        else:
            self._session_dir = Path(tempfile.gettempdir()) / f"env-lock-{uid}"
        self._session_file = self._session_dir / "session.json"

    def get_cached_pin(self) -> str | None:
        """Load valid cached PIN string from RAM session file if within TTL."""
        if not self._session_file.exists():
            return None
        try:
            stat = self._session_file.stat()
            if stat.st_mode & 0o077 != 0:
                self._session_file.chmod(0o600)

            data = json.loads(self._session_file.read_text(encoding="utf-8"))
            ts = float(data.get("timestamp", 0))
            if time.time() - ts > self.ttl_seconds:
                logger.debug("PPUAT RAM session expired.")
                self.clear()
                return None

            pin = data.get("pin")
            if isinstance(pin, str) and pin:
                logger.debug("Loaded valid PIN from CTAP PPUAT RAM session file.")
                return pin
        except ValueError, TypeError, OSError, json.JSONDecodeError:
            self.clear()
            return None
        return None

    def store_pin(self, pin: str) -> None:
        """Store PIN string in RAM session file with strict 0600 mode permissions."""
        try:
            self._session_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            payload = {
                "timestamp": time.time(),
                "pin": pin,
            }
            self._session_file.write_text(json.dumps(payload), encoding="utf-8")
            self._session_file.chmod(0o600)
            logger.debug("Stored PIN into CTAP PPUAT RAM session file.")
        except OSError as exc:
            logger.debug(f"Failed to persist PPUAT session token: {exc}")

    def clear(self) -> None:
        """Clear cached session file."""
        try:
            if self._session_file.exists():
                self._session_file.unlink()
                logger.debug("Cleared PPUAT RAM session file.")
        except OSError:
            pass
