import asyncio
import time
import signal
import sys
from datetime import datetime, timezone
from . import wasm_packer
from .sigilus_config import AUTO_REPACK_INTERVAL_MINUTES

running = True

def log(msg: str):
    now = datetime.now(timezone.utc).isoformat()
    print(f"[⏱️] {now} — {msg}", flush=True)

def handle_shutdown(signum, frame):
    global running
    log("🛑 Shutdown signal received. Exiting...")
    running = False

async def auto_rotate():
    log("🔄 Sigilus auto-rotation started.")
    while running:
        try:
            wasm_packer.pack_frame()
            log("✅ Encrypted frame updated.")
        except Exception as e:
            log(f"❌ Rotation failed: {repr(e)}")
        await asyncio.sleep(AUTO_REPACK_INTERVAL_MINUTES * 60)
    log("🧹 Auto-rotation gracefully stopped.")

def start_cron():
    signal.signal(signal.SIGINT, handle_shutdown)
    signal.signal(signal.SIGTERM, handle_shutdown)

    try:
        asyncio.run(auto_rotate())
    except KeyboardInterrupt:
        log("⌨️ Manual interrupt. Bye.")

if __name__ == "__main__":
    start_cron()
