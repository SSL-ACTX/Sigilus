# Sigilus/backend/wasm_packer.py

import os
import json
import hashlib
import secrets
import base64
from datetime import datetime, timezone
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
try:
    from importlib.resources import files
except ImportError:
    from importlib_resources import files

from .sigilus_config import SIGILUS_SEED


def derive_key(date_str: str, salt: str) -> bytes:
    """Derives an AES key using PBKDF2-SHA256 to match the Web Crypto API."""
    seed = f"{date_str}:{salt}".encode()
    static_salt = b"sigilus-key-derivation"
    return hashlib.pbkdf2_hmac('sha256', seed, static_salt, 150000, 32)

def aes_encrypt(data: bytes, key: bytes) -> bytes:
    """Encrypts data using AES-CBC with a random IV and PKCS#7 padding."""
    iv = secrets.token_bytes(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded_data = pad(data, AES.block_size)
    encrypted = cipher.encrypt(padded_data)
    return iv + encrypted

def pack_frame():
    """
    Creates a JSON payload with WASM and the rune seed,
    then encrypts this entire payload using paths from the PathManager.
    """
    frontend_pkg = files('Sigilus.frontend')
    backend_pkg = files('Sigilus.backend')

    # Build the paths using .joinpath()
    WASM_INPUT_FILE = backend_pkg.joinpath('vm', 'wasm_dist', 'sigilus_vm.wasm')
    FRAME_OUTPUT = frontend_pkg.joinpath('wasm', 'frame.enc')
    RUNE_OUTPUT = frontend_pkg.joinpath('wasm', 'runeset.json')

    if not os.path.exists(WASM_INPUT_FILE):
        raise FileNotFoundError(f"WASM input file not found at: {WASM_INPUT_FILE}. "
                              "Please run the build_wasm.sh script in backend/vm/ first.")

    if not SIGILUS_SEED:
        raise ValueError("SIGILUS_SEED is not set in your .env file. It's required for packing.")

    os.makedirs(os.path.dirname(FRAME_OUTPUT), exist_ok=True)

    salt = secrets.token_hex(8)
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    key = derive_key(today, salt)

    with open(WASM_INPUT_FILE, "rb") as f:
        raw_wasm = f.read()

    # Base64-encode the WASM binary so it can be safely stored in JSON.
    wasm_b64 = base64.b64encode(raw_wasm).decode('utf-8')
    frame_payload = {
        "wasm_b64": wasm_b64,
        "rune_seed": SIGILUS_SEED
    }
    frame_payload_bytes = json.dumps(frame_payload).encode('utf-8')

    # Encrypt the JSON payload bytes
    encrypted = aes_encrypt(frame_payload_bytes, key)

    with open(FRAME_OUTPUT, "wb") as f:
        f.write(encrypted)

    metadata = {
        "day": today,
        "salt": salt,
        "length": len(encrypted),
        "vm_hash": hashlib.sha256(raw_wasm).hexdigest()
    }

    with open(RUNE_OUTPUT, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    print(f"[SIGILUS] WASM frame and rune_seed packed & encrypted: {FRAME_OUTPUT}")
    print(f"[SIGILUS] Runeset metadata updated: {RUNE_OUTPUT}")

if __name__ == "__main__":
    pack_frame()
