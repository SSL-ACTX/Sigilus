import os
from datetime import timedelta
from dotenv import load_dotenv

load_dotenv()

SIGILUS_KEY = os.getenv("SIGILUS_KEY")
SIGILUS_SEED = os.getenv("SIGILUS_SEED")
SIGILUS_API_KEY = os.getenv("SIGILUS_API_KEY")
TURNSTILE_SECRET_KEY = os.getenv("TURNSTILE_SECRET_KEY")

GENESIS_KEY_I = os.getenv("SIGILUS_SEED")

REDIS_URL_URI = os.getenv("REDIS_URL_URI")

# Sigilus Settings
SIGIL_TTL = timedelta(seconds=10)  # Time drift tolerance for main Sigilus/Chrono

# Client Side Custom VM TTL
WOVEN_SIGIL_TTL_SECONDS = 10
PHANTOM_TTL_SECONDS = 6
META_PHANTOM_TTL_SECONDS = 10

# Redis Connection Settings
REDIS_RETRY_ATTEMPTS = 5
REDIS_RETRY_DELAY_SECONDS = 2

# === Cron Configuration
AUTO_REPACK_INTERVAL_MINUTES = 30  # How often to auto-rotate VM encryption

