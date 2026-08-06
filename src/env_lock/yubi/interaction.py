import logging

from fido2.client import UserInteraction
from fido2.ctap2.pin import ClientPin
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt, PromptError

from env_lock.yubi.constants import RP_ID
from env_lock.yubi.session import PPUATManager

console = Console(stderr=True)
logger = logging.getLogger("env_lock.yubi.interaction")


class RichUserInteraction(UserInteraction):
    """Rich terminal interactive prompt handler.

    Handles YubiKey PIN entry and physical touch verification.
    """

    def __init__(self, ppuat_manager: PPUATManager | None = None) -> None:
        super().__init__()
        self._cached_pin: str | None = None
        self._ppuats = ppuat_manager or PPUATManager()

    def clear_pin(self) -> None:
        """Clear cached PIN from memory and disk session."""
        self._cached_pin = None
        self._ppuats.clear()

    def prompt_up(self) -> None:
        """Called when physical YubiKey touch presence check is required."""
        console.print(
            Panel(
                "[bold yellow]Press the glowing contact button on your YubiKey "
                "to confirm presence...[/bold yellow]",
                title="👆 User Presence Check Required",
                border_style="yellow",
            )
        )

    def request_pin(
        self, permissions: ClientPin.PERMISSION, rp_id: str | None
    ) -> str | None:
        """Prompt user for YubiKey PIN via Rich masked prompt.

        Caches PIN for the duration of CLI command and cross-command RAM session.
        """
        if self._cached_pin is not None:
            logger.debug("Using cached PIN from in-memory session.")
            return self._cached_pin

        session_pin = self._ppuats.get_cached_pin()
        if session_pin is not None:
            self._cached_pin = session_pin
            return session_pin

        console.print(
            Panel(
                f"[bold cyan]Please enter your YubiKey PIN for "
                f"[white]{rp_id or RP_ID}[/white]:[/bold cyan]",
                title="🔐 YubiKey PIN Required",
                border_style="cyan",
            )
        )
        try:
            pin = Prompt.ask("[bold yellow]YubiKey PIN[/bold yellow]", password=True)
            if pin:
                self._cached_pin = pin
                self._ppuats.store_pin(pin)
            return pin
        except PromptError, KeyboardInterrupt, OSError:
            return None

    def request_uv(self, permissions: ClientPin.PERMISSION, rp_id: str | None) -> bool:
        """Prompt for User Verification (Biometric / PIN)."""
        console.print("[bold cyan]👤 User Verification (UV) requested...[/bold cyan]")
        return True
