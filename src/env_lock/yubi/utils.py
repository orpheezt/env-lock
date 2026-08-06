import logging
from collections.abc import Mapping

from fido2.utils import websafe_decode

logger = logging.getLogger("env_lock.yubi.utils")


def _to_bytes(val: object) -> bytes | None:
    """Safely convert bytes, base64url websafe string, or hex string into raw bytes."""
    match val:
        case bytes():
            return val
        case str():
            for decoder in (websafe_decode, bytes.fromhex):
                try:
                    return decoder(val)
                except ValueError, TypeError:
                    pass
    return None


def _extract_hmac_bytes(outputs: Mapping[str, object] | None) -> bytes | None:
    """Extract raw 32-byte HMAC secret from extension results.

    Handles object attributes, dicts, bytes, and websafe base64 strings.
    """
    if not outputs:
        logger.debug("No extension outputs returned.")
        return None

    logger.debug(f"Parsing extension outputs keys: {list(outputs.keys())}")
    for key in ("hmacGetSecret", "prf", "hmacCreateSecret"):
        val = outputs.get(key)
        if val is None:
            continue

        logger.debug(f"Examining extension key '{key}' of type {type(val).__name__}")
        match _to_bytes(val):
            case bytes() as b if len(b) == 32:
                return b
            case _:
                pass

        match val:
            case dict() as d:
                for sub_key in ("output1", "first", 1):
                    if (b := _to_bytes(d.get(sub_key))) and len(b) == 32:
                        return b
                if (
                    isinstance(res_dict := d.get("results"), dict)
                    and (b := _to_bytes(res_dict.get("first")))
                    and len(b) == 32
                ):
                    return b
            case obj if hasattr(obj, "output1"):
                if (b := _to_bytes(obj.output1)) and len(b) == 32:
                    return b
            case obj if hasattr(obj, "results"):
                res = obj.results
                if (
                    res
                    and (b := _to_bytes(getattr(res, "first", None)))
                    and len(b) == 32
                ):
                    return b
    return None
