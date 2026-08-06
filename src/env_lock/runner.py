import io
import os
import subprocess
from collections.abc import Mapping

from dotenv import dotenv_values
from rich.console import Console

from env_lock.exceptions import EnvLockError

console = Console(stderr=True)


class RunnerError(EnvLockError):
    """Base exception for runner execution errors."""


def parse_env_secrets(secrets_raw: str) -> dict[str, str]:
    """Parse key-value environment pairs from in-memory raw .env string."""
    raw_dict: Mapping[str, str | None] = dotenv_values(stream=io.StringIO(secrets_raw))
    return {
        str(k): str(v) for k, v in raw_dict.items() if k is not None and v is not None
    }


def execute_with_env(command: list[str], secrets_raw: str) -> int:
    """Inject decrypted secrets into child subprocess environment without disk."""
    if not command:
        raise RunnerError("No executable command provided.")

    parsed_secrets = parse_env_secrets(secrets_raw)

    env = os.environ.copy()
    env.update(parsed_secrets)

    cmd_str = " ".join(command)
    console.print(
        f"[bold green]🚀 Executing subprocess with {len(parsed_secrets)} "
        f"injected secret(s):[/bold green] [dim]{cmd_str}[/dim]"
    )

    try:
        result = subprocess.run(command, env=env, check=False)
        match result.returncode:
            case 0:
                console.print(
                    "[bold green]✅ Command completed successfully "
                    "(exit code 0).[/bold green]"
                )
                return 0
            case code if code > 0:
                console.print(
                    f"[bold yellow]⚠️ Command exited with non-zero exit status: "
                    f"{code}[/bold yellow]"
                )
                return code
            case code:
                console.print(
                    f"[bold red]❌ Command terminated unexpectedly "
                    f"(code {code}).[/bold red]"
                )
                return code
    except FileNotFoundError as fnf_err:
        raise RunnerError(f"Command binary not found: '{command[0]}'") from fnf_err
    except (subprocess.SubprocessError, OSError) as exc:
        raise RunnerError(f"Subprocess execution failed: {exc}") from exc
