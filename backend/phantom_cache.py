# Sigilus/backend/phantom_cache.py
"""
This module provides a caching mechanism for Sigilus PhantomIDs and Woven Sigils
to prevent replay attacks. It supports both Redis (for distributed, production
environments) and an in-memory fallback (for development or single-process setups).
"""

import time
import redis
from threading import Lock
from typing import Dict, Union, Optional

# Import configuration values from sigilus_config
from .sigilus_config import (
    REDIS_URL_URI,
    PHANTOM_TTL_SECONDS, # For main session PhantomIDs
    WOVEN_SIGIL_TTL_SECONDS, # For X-Sigilus-Dynamic-Key
    META_PHANTOM_TTL_SECONDS, # For the ephemeral PhantomID in /sigilus/meta
    REDIS_RETRY_ATTEMPTS,
    REDIS_RETRY_DELAY_SECONDS
)

# --- Cache Singleton Management ---
_cache: Optional[Union["RedisCache", "InMemoryCache"]] = None
_cache_lock = Lock()


class RedisCache:
    """
    A cache implementation using Redis for distributed, persistent replay protection.
    It leverages Redis's built-in TTL (Time-To-Live) functionality for automatic expiration.
    """
    def __init__(self, client: redis.Redis):
        """
        Initializes the RedisCache with a connected Redis client.
        Args:
            client (redis.Redis): An active Redis client instance.
        """
        self.client = client
        print("[SIGILUS CACHE] Successfully connected to Redis. Using Redis for PhantomID burn cache.")

    def store(self, key: str, ttl: int) -> None:
        """
        Stores a key in Redis with a specified TTL.
        Args:
            key (str): The key to store (e.g., PhantomID, Woven Sigil).
            ttl (int): The time-to-live for the key in seconds.
        """
        try:
            self.client.setex(key, ttl, "1") # Value '1' is arbitrary, only existence matters
        except redis.exceptions.ConnectionError as e:
            print(f"[SIGILUS CACHE] Redis connection error on 'store' for key '{key}': {e}. This key might be re-used.")

    def exists(self, key: str) -> bool:
        """
        Checks if a key exists in Redis.
        Args:
            key (str): The key to check.
        Returns:
            bool: True if the key exists, False otherwise. Returns True on Redis connection error
                  to prevent potential replay during outages (fail-safe).
        """
        try:
            return self.client.exists(key) > 0
        except redis.exceptions.ConnectionError as e:
            print(f"[SIGILUS CACHE] Redis connection error on 'exists' for key '{key}': {e}. Returning True to prevent potential replay.")
            # Returning True is a "safe" default to prevent replay during connection issues.
            return True

    def cleanup(self) -> None:
        """
        No-operation for RedisCache, as Redis handles TTL expiration automatically.
        This method exists for interface compatibility with InMemoryCache.
        """
        pass


class InMemoryCache:
    """
    A fallback in-memory cache for development or single-process environments.
    WARNING: This is not suitable for multi-worker or multi-server production environments
             as each process will have its own independent cache, leading to replay vulnerabilities.
    """
    def __init__(self):
        """Initializes the in-memory cache store."""
        self._store: Dict[str, float] = {} # Stores key -> expiration_timestamp
        self._lock = Lock()
        print("[SIGILUS CACHE] WARNING: Using in-memory burn cache. This is not suitable for multi-worker or multi-server production environments.")

    def store(self, key: str, ttl: int) -> None:
        """
        Stores a key in the in-memory cache with a specified TTL.
        Args:
            key (str): The key to store.
            ttl (int): The time-to-live for the key in seconds.
        """
        with self._lock:
            self._store[key] = time.time() + ttl

    def exists(self, key: str) -> bool:
        """
        Checks if a key exists and is still valid in the in-memory cache.
        Expired keys are removed upon lookup.
        Args:
            key (str): The key to check.
        Returns:
            bool: True if the key exists and is not expired, False otherwise.
        """
        with self._lock:
            expiration_time = self._store.get(key)
            if not expiration_time:
                return False

            # Check if current time has passed the expiration time
            if time.time() > expiration_time:
                del self._store[key]
                return False

            return True

    def cleanup(self) -> None:
        """
        Removes all expired entries from the in-memory cache.
        This is a periodic maintenance task to prevent memory accumulation.
        """
        with self._lock:
            now = time.time()
            # Create a list of keys to delete to avoid modifying dict while iterating
            expired_keys = [k for k, v in self._store.items() if now > v]
            for key in expired_keys:
                del self._store[key]


def _initialize_cache_with_retry() -> Union[RedisCache, InMemoryCache]:
    """
    Attempts to connect to Redis with retries. If all attempts fail,
    it falls back to an InMemoryCache instance.
    Returns:
        Union[RedisCache, InMemoryCache]: An initialized cache instance.
    """
    if not REDIS_URL_URI:
        print("[SIGILUS CACHE] REDIS_URL_URI not set. Falling back to in-memory cache.")
        return InMemoryCache()

    for attempt in range(1, REDIS_RETRY_ATTEMPTS + 1):
        try:
            print(f"[SIGILUS CACHE] Attempting to connect to Redis (Attempt {attempt}/{REDIS_RETRY_ATTEMPTS})...")
            r = redis.from_url(REDIS_URL_URI, decode_responses=True, socket_connect_timeout=2)
            r.ping()
            return RedisCache(r)
        except redis.exceptions.ConnectionError as e:
            print(f"[SIGILUS CACHE] Redis connection failed: {e}")
            if attempt < REDIS_RETRY_ATTEMPTS:
                print(f"[SIGILUS CACHE] Retrying in {REDIS_RETRY_DELAY_SECONDS} seconds...")
                time.sleep(REDIS_RETRY_DELAY_SECONDS)
            else:
                print(f"[SIGILUS CACHE] ERROR: Could not connect to Redis after {REDIS_RETRY_ATTEMPTS} attempts. Falling back to in-memory cache.")
                return InMemoryCache()

    return InMemoryCache()


def get_cache() -> Union[RedisCache, InMemoryCache]:
    """
    Lazily initializes and returns the singleton cache instance.
    The cache (Redis or in-memory) is initialized only on the first call.
    This function is thread-safe.
    Returns:
        Union[RedisCache, InMemoryCache]: The singleton cache instance.
    """
    global _cache
    # Fast path: if cache is already initialized, just return it.
    if _cache is not None:
        return _cache

    # Slow path: acquire lock and initialize
    with _cache_lock:
        if _cache is None:
            _cache = _initialize_cache_with_retry()
        return _cache


# --- Public Functions for Middleware ---

def burn_phantom(phantom_id: str) -> None:
    """
    Stores a used PhantomID in the cache to prevent replay.
    The PhantomID will expire after PHANTOM_TTL_SECONDS.
    Args:
        phantom_id (str): The PhantomID to burn.
    """
    cache = get_cache()
    cache.store(phantom_id, PHANTOM_TTL_SECONDS)

def is_phantom_used(phantom_id: str) -> bool:
    """
    Checks if a PhantomID has already been used (is present in the burn cache).
    Args:
        phantom_id (str): The PhantomID to check.
    Returns:
        bool: True if the PhantomID has been used, False otherwise.
    """
    cache = get_cache()
    return cache.exists(phantom_id)

def burn_woven_sigil(sigil: str) -> None:
    """
    Stores a used woven Sigil (from X-Sigilus-Dynamic-Key) in the cache.
    The woven Sigil will expire after WOVEN_SIGIL_TTL_SECONDS.
    Args:
        sigil (str): The woven Sigil to burn.
    """
    cache = get_cache()
    cache.store(sigil, WOVEN_SIGIL_TTL_SECONDS)

def is_woven_sigil_used(sigil: str) -> bool:
    """
    Checks if a woven Sigil (from X-Sigilus-Dynamic-Key) has already been used.
    Args:
        sigil (str): The woven Sigil to check.
    Returns:
        bool: True if the woven Sigil has been used, False otherwise.
    """
    cache = get_cache()
    return cache.exists(sigil)

def burn_meta_phantom(phantom_id: str) -> None:
    """
    Stores the ephemeral PhantomID used in the /sigilus/meta request in the cache.
    This prevents replay of the entire /sigilus/meta request with the same ephemeral ID.
    Args:
        phantom_id (str): The ephemeral PhantomID from X-Sigilus-Phantom header of /sigilus/meta.
    """
    cache = get_cache()
    cache.store(phantom_id, META_PHANTOM_TTL_SECONDS)

def is_meta_phantom_used(phantom_id: str) -> bool:
    """
    Checks if an ephemeral PhantomID from a /sigilus/meta request has already been used.
    Args:
        phantom_id (str): The ephemeral PhantomID to check.
    Returns:
        bool: True if the ephemeral PhantomID has been used, False otherwise.
    """
    cache = get_cache()
    return cache.exists(phantom_id)

def clean_burn_cache() -> None:
    """
    Triggers a cleanup of expired entries in the cache.
    """
    cache = get_cache()
    cache.cleanup()
