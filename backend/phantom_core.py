# Sigilus/backend/phantom_core.py

import os
import time
import hmac
import base64
import hashlib
import secrets
import json
from typing import Optional
from Crypto.Cipher import AES
from .sigilus_config import SIGILUS_SEED, SIGILUS_KEY

SIGILUS_SECRET_KEY = SIGILUS_KEY
SIGILUS_RUNE_SEED = SIGILUS_SEED
SIGILUS_EXPIRY_MS = 5000  # Signature lifetime in ms

# Utility Functions
def now_ms() -> int:
    return int(time.time() * 1000)

def entropy(n=16) -> str:
    return secrets.token_hex(n)

def chrono_mark() -> str:
    return str(now_ms())

def base64_urlsafe_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip('=')

def base64_urlsafe_decode(data: str) -> bytes:
    padding = '=' * (4 - len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)

# PhantomID (per device/session fingerprint)
def generate_phantom_id(ip: str, user_agent: str) -> str:
    salt = entropy(8)
    fingerprint = f"{ip}:{user_agent}:{salt}:{now_ms()}"
    hashed = hmac.new(SIGILUS_SECRET_KEY.encode(), fingerprint.encode(), hashlib.sha256).digest()
    return base64_urlsafe_encode(hashed)

# Sigilus (short 16-char volatile signature)
def generate_sigilus(path: str, phantom_id: str, chrono: str) -> str:
    raw = f"{path}:{phantom_id}:{chrono}"
    digest = hmac.new(SIGILUS_RUNE_SEED.encode(), raw.encode(), hashlib.sha256).digest()
    return base64_urlsafe_encode(digest)[:16]

# === OblivionSig (long payload-bound AES-GCM signature) ===

def generate_oblivion_sig(payload: dict, phantom_id: str) -> str:
    """Generates a tamper-proof encrypted signature using AES-GCM."""
    key = hashlib.sha256(f"{phantom_id}".encode()).digest()
    nonce = secrets.token_bytes(12) # GCM standard nonce size is 12 bytes
    payload_bytes = json.dumps(payload, separators=(',', ':'), sort_keys=True).encode()

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    encrypted, tag = cipher.encrypt_and_digest(payload_bytes)

    # Final output is nonce (12 bytes) + auth tag (16 bytes) + ciphertext
    final = nonce + tag + encrypted
    return base64_urlsafe_encode(final)

def validate_oblivion_sig(oblivion_sig_b64: str, actual_request_payload_dict: dict, phantom_id: str) -> bool:
    """Validates the AES-GCM encrypted OblivionSig against the request payload."""
    try:
        full_encrypted_data = base64_urlsafe_decode(oblivion_sig_b64)

        if len(full_encrypted_data) < 28: # nonce (12) + tag (16)
            return False

        nonce = full_encrypted_data[:12]
        tag = full_encrypted_data[12:28]
        ciphertext = full_encrypted_data[28:]

        key = hashlib.sha256(f"{phantom_id}".encode()).digest()

        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        decrypted_payload_bytes = cipher.decrypt_and_verify(ciphertext, tag)

        expected_canonical_payload_bytes = json.dumps(
            actual_request_payload_dict,
            separators=(',', ':'),
            sort_keys=True
        ).encode('utf-8')

        return hmac.compare_digest(decrypted_payload_bytes, expected_canonical_payload_bytes)

    except (ValueError, KeyError, Exception) as e:
        print(f"[OblivionSig Validation] GCM verification failed: {e}")
        return False

# Sigilus Packager
def build_sigilus_bundle(path: str, ip: str, ua: str, payload: dict) -> dict:
    phantom = generate_phantom_id(ip, ua)
    chrono = chrono_mark()
    sigilus = generate_sigilus(path, phantom, chrono)
    oblivion = generate_oblivion_sig(payload, phantom)

    return {
        "PhantomID": phantom,
        "ChronoMark": chrono,
        "Sigilus": sigilus,
        "OblivionSig": oblivion
    }
