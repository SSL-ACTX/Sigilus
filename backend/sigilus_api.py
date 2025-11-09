# Sigilus/backend/sigilus_api.py

import os
import json
from quart import Blueprint
try:
    from importlib.resources import files
except ImportError:
    from importlib_resources import files

from .phantom_core import generate_phantom_id, chrono_mark

sigilus_api = Blueprint("sigilus", __name__)

def _get_runeset_meta():
    """
    Reads the metadata from runeset.json, accessing it as a package resource.
    """
    try:
        # Get a traversable object for the resource
        runeset_path_obj = files('Sigilus.frontend').joinpath('wasm', 'runeset.json')

        # Check for existence using the object's method
        if not runeset_path_obj.is_file():
            raise FileNotFoundError()

        # Read and parse the file using the object's methods
        runeset_content = runeset_path_obj.read_text(encoding="utf-8")
        return json.loads(runeset_content)

    except FileNotFoundError:
        raise FileNotFoundError(
            "[SIGILUS API] FATAL: 'runeset.json' not found as a package resource. "
            "Ensure the project was built correctly and the file exists in "
            "'Sigilus/frontend/wasm/'."
        )
    except Exception as e:
        print(f"[SIGILUS API] ERROR reading runeset.json: {e}")
        return None

def get_sigilus_provisioning_data(client_ip: str, user_agent: str) -> dict:
    """
    Generates provisioning data. The rune_seed is not included as it's
    now bundled securely inside the encrypted WASM frame.
    """
    phantom_id = generate_phantom_id(client_ip, user_agent)
    chrono = chrono_mark()

    runeset_meta = _get_runeset_meta()

    payload = {
        "phantom": phantom_id,
        "chrono": chrono,
        "vm_meta": runeset_meta
    }
    return payload
