# Sigilus/backend/sigilus_middleware.py

import time
import json
import hmac
from quart import request, Response
from functools import wraps

from .phantom_cache import is_phantom_used, burn_phantom, clean_burn_cache
from .phantom_core import (
    now_ms,
    generate_sigilus,
    validate_oblivion_sig
)
from .sigilus_config import SIGIL_TTL

# Default configuration values for the guard
DEFAULT_MAX_DRIFT_MS = int(SIGIL_TTL.total_seconds() * 1000)
DEFAULT_PAYLOAD_CHECK = True
DEFAULT_ENABLE_LOGGING = True

# Reusable Validation Logic
async def validate_sigilus_request(max_drift_ms=DEFAULT_MAX_DRIFT_MS, payload_check=DEFAULT_PAYLOAD_CHECK) -> (bool, str):
    """
    Core validation logic for a Sigilus-protected request.
    Returns a tuple of (is_valid, reason_string).
    """
    clean_burn_cache()

    headers = request.headers
    request_path = request.path

    phantom = headers.get("PhantomID")
    sigilus = headers.get("Sigilus")
    chrono = headers.get("ChronoMark")
    oblivion = headers.get("OblivionSig")

    if not all([phantom, sigilus, chrono, oblivion]):
        return False, "Missing required headers"

    try:
        drift = abs(now_ms() - int(chrono))
        if drift > max_drift_ms:
            return False, f"Timestamp drift too large ({drift}ms > {max_drift_ms}ms)"
    except (ValueError, TypeError):
        return False, "Invalid chrono format"

    if is_phantom_used(phantom):
        return False, "Phantom reuse detected"

    expected_sigilus = generate_sigilus(request_path, phantom, chrono)
    if not hmac.compare_digest(sigilus, expected_sigilus):
        return False, "Invalid Sigilus signature (path/chrono mismatch)"

    if payload_check:
        try:
            raw_payload_bytes = await request.get_data()
            parsed_actual_payload = json.loads(raw_payload_bytes or b"{}")
            if not validate_oblivion_sig(oblivion, parsed_actual_payload, phantom):
                return False, "Payload mismatch (OblivionSig invalid)"
        except json.JSONDecodeError:
            return False, "Invalid JSON payload for OblivionSig check"
        except Exception as e:
            return False, f"OblivionSig check failed: {e}"

    burn_phantom(phantom)
    return True, "Validation successful"

# Custom Reject Function
def reject(reason: str, enable_logging: bool) -> Response:
    """Helper to return a standardized rejection response."""
    if enable_logging:
        print(f"[SIGILUS] Rejected: {reason}")
    return Response(json.dumps({"error": "Unauthorized", "reason": reason}), status=403, content_type='application/json')

def sigilus_guard(max_drift_ms=DEFAULT_MAX_DRIFT_MS, payload_check=DEFAULT_PAYLOAD_CHECK, enable_logging=DEFAULT_ENABLE_LOGGING):
    """
    Quart middleware decorator to validate Sigilus stack.
    Usage: @sigilus_guard() or @sigilus_guard(payload_check=False)
    """
    def decorator(fn):
        @wraps(fn)
        async def wrapped(*args, **kwargs):
            is_valid, reason = await validate_sigilus_request(max_drift_ms, payload_check)
            if not is_valid:
                return reject(reason, enable_logging)
            return await fn(*args, **kwargs)
        return wrapped
    return decorator
