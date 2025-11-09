# Sigilus/backend/sigilus_vm_validator.py

import base64
import hmac
import hashlib
import time

from .sigilus_config import GENESIS_KEY_I, SIGIL_TTL
from .phantom_cache import is_woven_sigil_used, burn_woven_sigil

GENESIS_KEY = GENESIS_KEY_I

def _reverse_string(s: str) -> str:
    """Helper to reverse a string, matching the C++ VM's TEMPORAL_TWIST."""
    return s[::-1]

def validate_woven_sigil(headers: dict, essences: list) -> bool:
    """
    Simulates the Loom of Secrets VM logic on the server to validate the client's Sigil.
    This function must perfectly mirror the bytecode execution path.
    Also implements replay protection for the X-Sigilus-Dynamic-Key.
    """
    try:
        # Extract the necessary data from the incoming request.
        submitted_sigil = headers.get("X-Sigilus-Dynamic-Key")
        client_chrono_str = headers.get("X-Sigilus-Chrono")
        client_phantom = headers.get("X-Sigilus-Phantom")

        # Basic validation: Ensure all parts are present.
        if not all([submitted_sigil, client_chrono_str, client_phantom]):
            return False

        # ChronoMark Time-Drift Validation for /sigilus/meta
        try:
            client_chrono_ms = int(client_chrono_str)
            now_ms = int(time.time() * 1000)
            max_drift_ms = int(SIGIL_TTL.total_seconds() * 1000)

            if abs(now_ms - client_chrono_ms) > max_drift_ms:
                print(f"[SIGILUS] - SIGIL VALIDATION FAILED - ChronoMark drift too large for /sigilus/meta. "
                      f"Drift: {abs(now_ms - client_chrono_ms)}ms > {max_drift_ms}ms")
                return False
        except (ValueError, TypeError):
            print("[SIGILUS] - SIGIL VALIDATION FAILED - Invalid ChronoMark format for /sigilus/meta.")
            return False

        # Replay Protection for the woven Sigil itself.
        if is_woven_sigil_used(submitted_sigil):
            print(f"[SIGILUS] - VALIDATION FAILED - Replay detected for woven Sigil: {submitted_sigil}")
            return False

        # Ensure the submitted essences match the headers.
        # Use the string form of client_chrono for essence comparison
        if not essences or len(essences) < 2 or \
           essences[0] != client_chrono_str or \
           essences[1] != client_phantom:
            return False

        # Reconstruct the message exactly as the VM does.
        message = f"{client_chrono_str}:{client_phantom}" # Use string form for message

        # Conditional logic for the optional JWT part.
        if len(essences) > 2:
            jwt_part = essences[2]
            message += f":{_reverse_string(jwt_part)}"

        # Perform the final crypto operations.
        expected_digest = hmac.new(GENESIS_KEY.encode(), message.encode(), hashlib.sha256).digest()
        expected_sigil = base64.b64encode(expected_digest).decode()

        # Compare the submitted Sigil with the calculated expected Sigil.
        # NOTE: This is used for debugging!
        if not hmac.compare_digest(submitted_sigil, expected_sigil):
            print("[SIGILUS] SIGIL VALIDATION FAILED")
            print(f"Submitted Sigil: {submitted_sigil}")
            print(f"Expected Sigil : {expected_sigil}")
            print(f"Message Sent to HMAC: '{message}'")
            print("---------------------------------")
            return False

        # If validation succeeds, burn the woven Sigil to prevent replay.
        burn_woven_sigil(submitted_sigil)
        return True

    except Exception as e:
        print(f"[SIGILUS] Sigil validation failed with exception: {e}")
        return False
