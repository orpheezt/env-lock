import base64
import json
import logging
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import wraps
from pathlib import Path
from typing import Annotated, ParamSpec, TypeVar

import typer
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax

from env_lock import __version__
from env_lock.crypto import CryptoError, decrypt_secrets, derive_key, encrypt_secrets
from env_lock.exceptions import EnvLockError
from env_lock.runner import execute_with_env
from env_lock.yubi import YubiKeyManager

console = Console()
err_console = Console(stderr=True)
logger = logging.getLogger("env_lock.cli")

P = ParamSpec("P")
R = TypeVar("R")


def handle_cli_errors(
    error_label: str, title: str
) -> Callable[[Callable[P, R]], Callable[P, R]]:
    """Decorator to handle CLI command exceptions and render Rich error panels."""

    def decorator(func: Callable[P, R]) -> Callable[P, R]:
        @wraps(func)
        def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            try:
                return func(*args, **kwargs)
            except typer.Exit:
                raise
            except (EnvLockError, json.JSONDecodeError, OSError) as err:
                err_console.print(
                    Panel(
                        f"[bold red]{error_label}:[/bold red] {err}",
                        title=title,
                        border_style="red",
                    )
                )
                raise typer.Exit(code=1) from err
            except Exception as err:
                logger.exception(
                    f"Unexpected CLI error during {getattr(func, '__name__', str(func))}"
                )

                err_console.print(
                    Panel(
                        f"[bold red]{error_label}:[/bold red] {err}",
                        title=title,
                        border_style="red",
                    )
                )
                raise typer.Exit(code=1) from err

        return wrapper

    return decorator


@dataclass(frozen=True)
class LoadedPayload:
    """Decoded encrypted payload metadata and cryptographic parameters."""

    payload: Mapping[str, object]
    salt: bytes
    credential_id: bytes | None = None


app = typer.Typer(
    name="env-lock",
    help=(
        "Production-grade terminal tool for YubiKey 5.8 (CTAP 2.3) "
        "hardware-backed secret encryption and in-memory execution."
    ),
    add_completion=False,
    no_args_is_help=True,
)


def version_callback(value: bool) -> None:
    if value:
        console.print(
            f"[bold cyan]env-lock[/bold cyan] version "
            f"[bold green]{__version__}[/bold green]"
        )
        raise typer.Exit()


@app.callback()
def main_callback(
    _version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-v",
            help="Show env-lock version and exit.",
            callback=version_callback,
            is_eager=True,
        ),
    ] = False,
    debug: Annotated[
        bool,
        typer.Option(
            "--debug",
            "-d",
            help="Enable debug logging output.",
        ),
    ] = False,
) -> None:
    """env-lock: Hardware-backed local environment secrets manager."""
    if debug:
        logging.basicConfig(
            level=logging.DEBUG,
            format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        )
        logging.getLogger("fido2.hid").setLevel(logging.INFO)


def _load_encrypted_payload(file_path: Path) -> LoadedPayload:
    """Parse JSON encrypted payload and decode salt & optional credential_id."""
    raw_json = file_path.read_text(encoding="utf-8")
    payload: Mapping[str, object] = json.loads(raw_json)

    match payload:
        case {"salt": str(salt_b64), **rest}:
            salt = base64.b64decode(salt_b64)
            cred_id_b64 = rest.get("credential_id")
            credential_id = (
                base64.b64decode(cred_id_b64) if isinstance(cred_id_b64, str) else None
            )
            return LoadedPayload(
                payload=payload,
                salt=salt,
                credential_id=credential_id,
            )
        case _:
            raise CryptoError("Encrypted payload missing or invalid 'salt' field.")


@app.command()
@handle_cli_errors(error_label="Encryption Error", title="❌ Operation Failed")
def encrypt(
    input_file: Annotated[
        Path,
        typer.Argument(
            help="Path to the unencrypted environment file.",
            exists=True,
            file_okay=True,
            dir_okay=False,
            readable=True,
        ),
    ] = Path(".env"),
    output_file: Annotated[
        Path,
        typer.Option(
            "-o",
            "--output",
            help="Path to write the encrypted structured JSON output.",
        ),
    ] = Path(".env.enc"),
) -> None:
    """Encrypt environment secrets using YubiKey CTAP 2.3 key derivation."""
    plaintext_secrets = input_file.read_text(encoding="utf-8")
    if not plaintext_secrets.strip():
        err_console.print(
            Panel(
                f"[bold yellow]Warning:[/bold yellow] Input file '{input_file}' "
                "is empty.",
                title="⚠️ Empty File",
                border_style="yellow",
            )
        )

    salt = os.urandom(32)
    yubi_mgr = YubiKeyManager()

    hw_res = yubi_mgr.derive_hardware_secret(salt=salt)

    aes_key = derive_key(hw_res.hmac_secret, salt)
    payload = encrypt_secrets(
        plaintext=plaintext_secrets,
        aes_key=aes_key,
        salt=salt,
        credential_id=hw_res.credential_id,
    )

    output_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    cred_id_prefix = base64.b64encode(hw_res.credential_id).decode("ascii")[:16]
    console.print(
        Panel(
            f"[bold green]Secrets successfully encrypted![/bold green]\n\n"
            f"• [bold]Input File:[/bold] {input_file}\n"
            f"• [bold]Encrypted Payload:[/bold] {output_file}\n"
            f"• [bold]Cipher:[/bold] AES-256-GCM\n"
            f"• [bold]Credential ID:[/bold] {cred_id_prefix}...",
            title="🔒 Encryption Complete",
            border_style="green",
        )
    )


@app.command()
@handle_cli_errors(error_label="Decryption Error", title="❌ Decryption Failed")
def decrypt(
    input_file: Annotated[
        Path,
        typer.Argument(
            help="Path to the encrypted structured JSON file.",
            exists=True,
            file_okay=True,
            dir_okay=False,
            readable=True,
        ),
    ] = Path(".env.enc"),
) -> None:
    """Authenticate via YubiKey and print decrypted secrets to stdout."""
    loaded = _load_encrypted_payload(input_file)
    yubi_mgr = YubiKeyManager()

    hw_res = yubi_mgr.derive_hardware_secret(
        salt=loaded.salt, credential_id=loaded.credential_id
    )

    aes_key = derive_key(hw_res.hmac_secret, loaded.salt)
    decrypted_text = decrypt_secrets(payload=loaded.payload, aes_key=aes_key)

    syntax = Syntax(decrypted_text, "bash", theme="monokai", line_numbers=False)
    console.print(syntax)


@app.command(
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True}
)
@handle_cli_errors(
    error_label="Execution Error", title="❌ Subprocess Execution Failed"
)
def run(
    ctx: typer.Context,
    command: Annotated[
        list[str] | None,
        typer.Argument(help="Command and arguments to execute with injected secrets."),
    ] = None,
    file: Annotated[
        Path,
        typer.Option(
            "-f",
            "--file",
            help="Path to the encrypted secrets file.",
            exists=True,
            file_okay=True,
            dir_okay=False,
            readable=True,
        ),
    ] = Path(".env.enc"),
) -> None:
    """Authenticate via YubiKey, decrypt secrets, and run child process."""
    full_command = (command or []) + ctx.args
    if not full_command:
        err_console.print(
            Panel(
                "[bold red]Error:[/bold red] No command specified for execution.\n\n"
                "[bold]Usage:[/bold] env-lock run -- <COMMAND>",
                title="❌ Missing Command",
                border_style="red",
            )
        )
        raise typer.Exit(code=1)

    loaded = _load_encrypted_payload(file)
    yubi_mgr = YubiKeyManager()

    hw_res = yubi_mgr.derive_hardware_secret(
        salt=loaded.salt, credential_id=loaded.credential_id
    )

    aes_key = derive_key(hw_res.hmac_secret, loaded.salt)
    decrypted_secrets = decrypt_secrets(payload=loaded.payload, aes_key=aes_key)

    exit_code = execute_with_env(command=full_command, secrets_raw=decrypted_secrets)
    raise typer.Exit(code=exit_code)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
