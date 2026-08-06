import base64
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from env_lock.cli import LoadedPayload, _load_encrypted_payload, app
from env_lock.crypto import CryptoError

runner = CliRunner()


def test_cli_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "env-lock version" in result.output


def test_cli_no_args_shows_help() -> None:
    result = runner.invoke(app, [])
    assert result.exit_code == 2
    assert "Usage:" in result.output


def test_load_encrypted_payload_dataclass(tmp_path: Path) -> None:
    salt = b"0" * 32
    cred_id = b"credential-123"
    payload_data = {
        "version": 1,
        "cipher": "AES-256-GCM",
        "salt": base64.b64encode(salt).decode("ascii"),
        "credential_id": base64.b64encode(cred_id).decode("ascii"),
    }
    file_path = tmp_path / ".env.enc"
    file_path.write_text(json.dumps(payload_data), encoding="utf-8")

    loaded = _load_encrypted_payload(file_path)
    assert isinstance(loaded, LoadedPayload)
    assert loaded.salt == salt
    assert loaded.credential_id == cred_id
    assert loaded.payload["version"] == 1


def test_load_encrypted_payload_invalid_salt(tmp_path: Path) -> None:
    file_path = tmp_path / ".env.enc"
    file_path.write_text(json.dumps({"version": 1}), encoding="utf-8")

    with pytest.raises(CryptoError, match="missing or invalid 'salt' field"):
        _load_encrypted_payload(file_path)
