import subprocess

import pytest

from env_lock.runner import RunnerError, execute_with_env, parse_env_secrets


def test_runner_parse_env_secrets() -> None:
    raw_env = "FOO=bar\nBAZ=qux\n# Comment line\nEMPTY_KEY="
    parsed = parse_env_secrets(raw_env)
    assert parsed == {"FOO": "bar", "BAZ": "qux", "EMPTY_KEY": ""}


def test_runner_execute_with_env() -> None:
    target_cmd = (
        "['python', '-c', 'import os; print(os.environ.get(\"INJECTED_TEST_SECRET\"))']"
    )
    code = (
        "import os; "
        "from env_lock.runner import execute_with_env; "
        f"execute_with_env({target_cmd}, 'INJECTED_TEST_SECRET=hello_from_memory')"
    )
    res = subprocess.run(
        ["uv", "run", "python", "-c", code],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0
    assert "hello_from_memory" in res.stdout


def test_runner_missing_command() -> None:
    with pytest.raises(RunnerError, match="No executable command provided"):
        execute_with_env([], "FOO=bar")


def test_runner_binary_not_found() -> None:
    with pytest.raises(RunnerError, match="Command binary not found"):
        execute_with_env(["non_existent_binary_xyz_123"], "FOO=bar")
