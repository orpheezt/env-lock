import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass

from fido2.client import (
    ClientError,
    DefaultClientDataCollector,
    Fido2Client,
)
from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2
from fido2.ctap2.extensions import HmacSecretExtension
from fido2.ctap2.pin import ClientPin
from fido2.hid import CtapHidDevice
from fido2.webauthn import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialCreationOptions,
    PublicKeyCredentialDescriptor,
    PublicKeyCredentialParameters,
    PublicKeyCredentialRequestOptions,
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialType,
    PublicKeyCredentialUserEntity,
    UserVerificationRequirement,
)

from env_lock.yubi.constants import RP_ID, RP_NAME, USER_ID, USER_NAME
from env_lock.yubi.exceptions import YubiKeyError
from env_lock.yubi.interaction import RichUserInteraction
from env_lock.yubi.session import PPUATManager
from env_lock.yubi.utils import _extract_hmac_bytes

logger = logging.getLogger("env_lock.yubi.manager")


@dataclass
class HardwareDerivationResult:
    hmac_secret: bytes
    credential_id: bytes
    salt: bytes


class YubiKeyManager:
    """CTAP 2.3 YubiKey hardware interface manager.

    Handles PRF / hmac-secret key derivation.
    """

    def __init__(self) -> None:
        self.ppuats = PPUATManager()

    def _get_device(self) -> CtapHidDevice:
        devices = list(CtapHidDevice.list_devices())
        if not devices:
            raise YubiKeyError(
                "No FIDO2/CTAP device found. Please insert your YubiKey 5.8."
            )
        logger.debug(f"Found CTAP device: {devices[0]}")
        return devices[0]

    def _format_ctap_error(
        self,
        ctap_err: CtapError,
        device: CtapHidDevice | None = None,
        interaction: RichUserInteraction | None = None,
    ) -> YubiKeyError:
        """Map CTAP error status codes using structural pattern matching."""
        if interaction:
            interaction.clear_pin()
        else:
            self.ppuats.clear()

        logger.debug(f"Mapping CTAP error code 0x{ctap_err.code:02X}: {ctap_err}")
        match ctap_err.code:
            case CtapError.ERR.PIN_INVALID | CtapError.ERR.PIN_AUTH_INVALID:
                retries_str = ""
                if device:
                    try:
                        ctap2 = Ctap2(device)
                        cp = ClientPin(ctap2)
                        retries, _ = cp.get_pin_retries()
                        retries_str = f" ({retries} retries remaining)"
                    except CtapError, ClientError, OSError:
                        retries_str = ""
                return YubiKeyError(f"Invalid YubiKey PIN entered{retries_str}.")
            case CtapError.ERR.PIN_BLOCKED:
                return YubiKeyError(
                    "YubiKey PIN is permanently blocked due to excessive failed "
                    "attempts. Reset required."
                )
            case CtapError.ERR.PIN_AUTH_BLOCKED:
                return YubiKeyError(
                    "YubiKey PIN authentication temporarily blocked. "
                    "Please unplug and re-insert your YubiKey."
                )
            case (
                CtapError.ERR.ACTION_TIMEOUT
                | CtapError.ERR.USER_ACTION_TIMEOUT
                | CtapError.ERR.TIMEOUT
            ):
                return YubiKeyError(
                    "Operation timed out waiting for YubiKey touch verification."
                )
            case CtapError.ERR.KEEPALIVE_CANCEL:
                return YubiKeyError("YubiKey interaction was cancelled.")
            case CtapError.ERR.NO_CREDENTIALS:
                return YubiKeyError(
                    "No matching credential found on YubiKey for decryption."
                )
            case CtapError.ERR.PUAT_REQUIRED | CtapError.ERR.UNAUTHORIZED_PERMISSION:
                self.ppuats.clear()
                return YubiKeyError(
                    "CTAP 2.3 PIN User Access Token (PPUAT) permission error. "
                    "Please retry."
                )
            case CtapError.ERR.UV_BLOCKED:
                return YubiKeyError("User verification blocked. PIN or touch required.")
            case code:
                return YubiKeyError(f"CTAP hardware error (0x{code:02X}): {ctap_err}")

    def derive_hardware_secret(
        self,
        salt: bytes,
        credential_id: bytes | None = None,
    ) -> HardwareDerivationResult:
        """Derive 32-byte hardware HMAC secret using CTAP 2.3 hmac-secret."""
        device = self._get_device()
        ctap2 = Ctap2(device)

        info = ctap2.get_info()
        logger.debug(f"Device info extensions: {info.extensions}")
        if "hmac-secret" not in info.extensions:
            raise YubiKeyError(
                "YubiKey does not support the CTAP hmac-secret extension."
            )

        client_data_collector = DefaultClientDataCollector("https://" + RP_ID)
        extensions = [HmacSecretExtension(allow_hmac_secret=True)]

        interaction = RichUserInteraction(ppuat_manager=self.ppuats)
        client = Fido2Client(
            device,
            client_data_collector,
            user_interaction=interaction,
            extensions=extensions,
        )

        def _build_request_options(cred_id: bytes) -> PublicKeyCredentialRequestOptions:
            return PublicKeyCredentialRequestOptions(
                challenge=os.urandom(32),
                rp_id=RP_ID,
                user_verification=UserVerificationRequirement.REQUIRED,
                allow_credentials=[
                    PublicKeyCredentialDescriptor(
                        type=PublicKeyCredentialType.PUBLIC_KEY,
                        id=cred_id,
                    )
                ],
                extensions={
                    "hmacGetSecret": {"salt1": salt},
                    "prf": {"eval": {"first": salt}},
                },
            )

        try:
            if credential_id:
                logger.debug(
                    f"Getting assertion for credential ID {credential_id.hex()[:16]}..."
                )
                req_options = _build_request_options(credential_id)
                assertion_selection = client.get_assertion(req_options)
                auth_response = assertion_selection.get_response(0)
                outputs: Mapping[str, object] = (
                    auth_response.client_extension_results or {}
                )

                hmac_bytes = _extract_hmac_bytes(outputs)
                if not hmac_bytes:
                    raise YubiKeyError(
                        "YubiKey did not return expected hmac-secret output."
                    )

                return HardwareDerivationResult(
                    hmac_secret=hmac_bytes,
                    credential_id=auth_response.raw_id,
                    salt=salt,
                )

            logger.debug("Creating new WebAuthn credential for key derivation...")
            rp = PublicKeyCredentialRpEntity(name=RP_NAME, id=RP_ID)
            user = PublicKeyCredentialUserEntity(name=USER_NAME, id=USER_ID)
            pub_key_params = [
                PublicKeyCredentialParameters(
                    type=PublicKeyCredentialType.PUBLIC_KEY, alg=-7
                )
            ]

            auth_selection = AuthenticatorSelectionCriteria(
                user_verification=UserVerificationRequirement.REQUIRED
            )

            create_options = PublicKeyCredentialCreationOptions(
                rp=rp,
                user=user,
                challenge=os.urandom(32),
                pub_key_cred_params=pub_key_params,
                authenticator_selection=auth_selection,
                extensions={
                    "hmacCreateSecret": True,
                    "hmacGetSecret": {"salt1": salt},
                    "prf": {"eval": {"first": salt}},
                },
            )
            reg_response = client.make_credential(create_options)
            new_cred_id: bytes = reg_response.raw_id

            ext_outputs: Mapping[str, object] = (
                reg_response.client_extension_results or {}
            )
            logger.debug(f"make_credential extension outputs: {ext_outputs}")
            hmac_bytes = _extract_hmac_bytes(ext_outputs)

            if not hmac_bytes:
                logger.debug(
                    "make_credential did not return secret directly, "
                    "attempting get_assertion..."
                )
                req_options = _build_request_options(new_cred_id)
                assertion_selection = client.get_assertion(req_options)
                auth_response = assertion_selection.get_response(0)
                outputs = auth_response.client_extension_results or {}
                logger.debug(f"get_assertion extension outputs: {outputs}")
                hmac_bytes = _extract_hmac_bytes(outputs)

            if not hmac_bytes:
                raise YubiKeyError("Failed to derive HMAC secret from YubiKey.")

            return HardwareDerivationResult(
                hmac_secret=hmac_bytes,
                credential_id=new_cred_id,
                salt=salt,
            )

        except CtapError as ctap_err:
            raise self._format_ctap_error(ctap_err, device, interaction) from ctap_err
        except ClientError as client_err:
            cause = getattr(client_err, "cause", None)
            if isinstance(cause, CtapError):
                raise self._format_ctap_error(
                    cause, device, interaction
                ) from client_err
            raise YubiKeyError(f"FIDO2 client error: {client_err}") from client_err
