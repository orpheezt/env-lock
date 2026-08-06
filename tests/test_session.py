import time
from pathlib import Path

from env_lock.yubi.session import PPUATManager


def test_ppuat_store_get_and_clear(tmp_path: Path) -> None:
    mgr = PPUATManager(ttl_seconds=300)
    # Override session file path to use tmp_path
    mgr._session_dir = tmp_path
    mgr._session_file = tmp_path / "session.json"

    assert mgr.get_cached_pin() is None

    mgr.store_pin("123456")
    assert mgr.get_cached_pin() == "123456"

    stat = mgr._session_file.stat()
    assert (stat.st_mode & 0o777) == 0o600

    mgr.clear()
    assert mgr.get_cached_pin() is None


def test_ppuat_ttl_expiration(tmp_path: Path) -> None:
    mgr = PPUATManager(ttl_seconds=1)
    mgr._session_dir = tmp_path
    mgr._session_file = tmp_path / "session.json"

    mgr.store_pin("123456")
    assert mgr.get_cached_pin() == "123456"

    time.sleep(1.1)
    assert mgr.get_cached_pin() is None
