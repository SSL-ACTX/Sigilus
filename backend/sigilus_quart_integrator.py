import asyncio
import os
import hmac
import time
import gzip
import brotli
from functools import wraps
from quart import Blueprint, request, jsonify, url_for, Response, send_from_directory
try:
    from importlib.resources import files
except ImportError:
    from importlib_resources import files

from .phantom_cache import is_phantom_used, burn_phantom, clean_burn_cache
from .phantom_core import now_ms, generate_sigilus, validate_oblivion_sig
from .sigilus_api import get_sigilus_provisioning_data
from .sigilus_config import AUTO_REPACK_INTERVAL_MINUTES, SIGIL_TTL
from .sigilus_vm_validator import validate_woven_sigil
from . import wasm_packer

class SigilusQuartIntegrator:
    """
    A class to simplify integration of the Sigilus security system into a Quart application.
    It manages the Sigilus middleware decorator, the /sigilus/meta provisioning endpoint,
    rate limiting, and optionally, the background WASM VM rotation job.
    """
    def __init__(self, app=None,
                 protect_all_routes: bool = True,
                 exclude_routes: list = None,
                 payload_check: bool = True,
                 enable_logging: bool = True,
                 enable_auto_rotation: bool = True,
                 auto_repack_interval_minutes: int = AUTO_REPACK_INTERVAL_MINUTES,
                 enable_rate_limiter: bool = True,
                 rate_limit_count: int = 40,
                 rate_limit_period_seconds: int = 50):

        self.protect_all_routes = protect_all_routes
        self.exclude_routes = exclude_routes or []
        self.payload_check = payload_check
        self.enable_logging = enable_logging
        self.enable_auto_rotation = enable_auto_rotation
        self.auto_repack_interval_minutes = auto_repack_interval_minutes

        self.enable_rate_limiter = enable_rate_limiter
        self.rate_limit_count = rate_limit_count
        self.rate_limit_period_seconds = rate_limit_period_seconds
        self.rate_limit_cache = {}
        self.rate_limit_lock = asyncio.Lock() # for Quart

        # Asset management properties
        self.bundle_filename = 'phantom.bundle.min.js'
        self.js_bundle_subdir = 'js'
        self.wasm_frame_name = 'wasm/frame.enc' # Main encrypted VM
        self.loom_wasm_name = 'los.wasm'      # The key-gen VM

        # URL and Blueprint configuration
        self.blueprint_name = 'sigilus_assets'
        self.assets_url_prefix = '/sigilus-assets'
        self.dynamic_js_endpoint = '/sigilus.js'
        self.loom_wasm_endpoint = f'/vm/{self.loom_wasm_name}'

        if app:
            self.init_app(app)

    @property
    def js_boot_url(self) -> str:
        """Property to get the URL for the dynamic JS bootstrapper."""
        return self.dynamic_js_endpoint

    @property
    def loom_wasm_url(self) -> str:
        """The URL for the Loom of Secrets WASM file."""
        return url_for(f'{self.blueprint_name}.serve_los_wasm')

    @property
    def wasm_frame_url(self) -> str:
        """Property to get the URL for the encrypted WASM frame."""
        return url_for(f'{self.blueprint_name}.static', filename=self.wasm_frame_name)

    async def _rate_limit_check(self) -> (bool, str):
        """
        Checks if the current request is allowed. Implements a fixed-window penalty
        to block users for a set duration once they exceed the limit. Async for Quart.
        """
        if not self.enable_rate_limiter:
            return True, "Rate limiter disabled"

        client_ip = request.headers.get("X-Forwarded-For", request.remote_addr)
        now = time.time()

        async with self.rate_limit_lock:
            user_data = self.rate_limit_cache.get(client_ip, {
                "timestamps": [],
                "blocked_until": 0
            })

            if now < user_data["blocked_until"]:
                return False, "Rate limit exceeded (in penalty period)"

            valid_timestamps = [t for t in user_data["timestamps"] if now - t < self.rate_limit_period_seconds]

            if len(valid_timestamps) >= self.rate_limit_count:
                user_data["blocked_until"] = now + self.rate_limit_period_seconds
                user_data["timestamps"] = []
                self.rate_limit_cache[client_ip] = user_data
                return False, "Rate limit exceeded"

            valid_timestamps.append(now)
            user_data["timestamps"] = valid_timestamps
            self.rate_limit_cache[client_ip] = user_data
            return True, "OK"

    async def _rate_limit_and_reject(self):
        """Checks rate limit and returns a 429 response tuple if exceeded, otherwise None."""
        is_allowed, reason = await self._rate_limit_check()
        if not is_allowed:
            if self.enable_logging:
                client_ip = request.headers.get("X-Forwarded-For", request.remote_addr)
                print(f"[SIGILUS] Rate limit exceeded for IP {client_ip}. Rejecting with 429. Reason: {reason}")

            response_body = jsonify({"error": "Too Many Requests", "reason": "Rate limit exceeded"})
            response_body.headers["Retry-After"] = str(self.rate_limit_period_seconds)
            return response_body, 429
        return None

    # Core Logic Methods
    async def _validate_request(self, use_payload_check: bool) -> (bool, str):
        is_allowed, reason = await self._rate_limit_check() # Reuse the rate limit check
        if not is_allowed: return False, reason
        clean_burn_cache()
        headers = request.headers
        phantom, sigilus, chrono, oblivion = (headers.get(h) for h in ["PhantomID", "Sigilus", "ChronoMark", "OblivionSig"])
        if not all([phantom, sigilus, chrono, oblivion]): return False, "Missing required headers"
        try:
            drift = abs(now_ms() - int(chrono)); max_drift_ms = SIGIL_TTL.total_seconds() * 1000
            if drift > max_drift_ms: return False, f"Timestamp drift too large ({drift}ms > {max_drift_ms}ms)"
        except (ValueError, TypeError): return False, "Invalid chrono format"
        if is_phantom_used(phantom): return False, "Phantom reuse detected"
        expected_sigilus = generate_sigilus(request.path, phantom, chrono)
        if not hmac.compare_digest(sigilus, expected_sigilus): return False, "Invalid Sigilus signature (path/chrono mismatch)"

        if use_payload_check and request.method in ["POST", "PUT", "PATCH"]:
            try:
                actual_payload = await request.get_json(silent=True) or {};
                if not validate_oblivion_sig(oblivion, actual_payload, phantom): return False, "Payload mismatch (OblivionSig invalid)"
            except Exception as e: return False, f"OblivionSig check failed: {e}"

        burn_phantom(phantom); return True, "Validation successful"

    async def _reject(self, reason: str):
        if self.enable_logging: print(f"[SIGILUS] Rejected: {reason}")
        return jsonify({"error": "Unauthorized", "reason": reason}), 403

    def sigilus_guard(self, _fn=None, *, payload_check: bool = None):
        """
        Decorator to protect specific Quart routes with Sigilus validation and rate limiting.
        Can be used as @app.sigilus_guard or @app.sigilus_guard(payload_check=False).
        """
        final_payload_check = self.payload_check if payload_check is None else payload_check

        def decorator(fn):
            @wraps(fn)
            async def wrapped(*args, **kwargs):
                is_valid, reason = await self._validate_request(use_payload_check=final_payload_check)
                if not is_valid:
                    if "Rate limit exceeded" in reason: # Handle rate limit specific rejection
                        if self.enable_logging: print(f"[SIGILUS] Rejected: {reason}")
                        response = jsonify({"error": "Too Many Requests", "reason": "Rate limit exceeded"})
                        response.headers["Retry-After"] = str(self.rate_limit_period_seconds)
                        return response, 429
                    return await self._reject(reason)
                return await fn(*args, **kwargs)
            return wrapped

        if callable(_fn):
            return decorator(_fn)
        else:
            return decorator

    def init_app(self, app):
        """
        Initializes the Sigilus system for the given Quart application.
        """
        app.sigilus_guard = self.sigilus_guard
        app.sigilus_integrator = self
        integrator_self = self

        try:
            frontend_path_obj = files('Sigilus.frontend')
            frontend_path = str(frontend_path_obj)
            vm_dist_path = str(files('Sigilus.backend').joinpath('vm', 'wasm_dist'))
        except Exception as e:
            print(f"[SIGILUS CRITICAL ERROR] Could not locate package data directories: {e}")
            return

        sigilus_assets_bp = Blueprint(self.blueprint_name, __name__,
                                      static_folder=frontend_path,
                                      static_url_path=self.assets_url_prefix)

        # route to serve los.wasm
        @sigilus_assets_bp.route(self.loom_wasm_endpoint)
        async def serve_los_wasm():
            return await send_from_directory(
                vm_dist_path,
                self.loom_wasm_name,
                mimetype='application/wasm'
            )

        app.register_blueprint(sigilus_assets_bp)

        if self.protect_all_routes:
            auto_excluded = ["/sigilus/meta", self.dynamic_js_endpoint, self.loom_wasm_endpoint]
            if self.exclude_routes: auto_excluded.extend(self.exclude_routes)

            @app.before_request
            async def sigilus_auto_protector():
                if request.endpoint == f"{self.blueprint_name}.static" or \
                   request.path in auto_excluded or \
                   request.method == 'OPTIONS':
                    return

                # Rate limit check for all protected routes
                rejection = await integrator_self._rate_limit_and_reject()
                if rejection:
                    return rejection

                # Sigilus validation
                is_valid, reason = await integrator_self._validate_request(use_payload_check=integrator_self.payload_check)
                if not is_valid:
                    return await integrator_self._reject(reason)

            if self.enable_logging:
                print(f"[SIGILUS] Auto-protection enabled. Excluding: {auto_excluded} and asset endpoint '{self.blueprint_name}.static'")

        if self.enable_logging:
             print(f"[SIGILUS] Serving assets from '{self.assets_url_prefix}'. Use `sigilus.js_boot_url` in templates.")


        @app.route(self.dynamic_js_endpoint, methods=["GET"])
        async def sigilus_dynamic_js():
            rejection = await integrator_self._rate_limit_and_reject()
            if rejection:
                return rejection
            try:
                js_bundle_dir = files('Sigilus.frontend').joinpath(integrator_self.js_bundle_subdir)
                bootstrap_js = (
                    f"window.SIGILUS_CONFIG = {{ "
                    f'loomWasmUrl: "{integrator_self.loom_wasm_url}"'
                    f" }};"
                )
                accept_encoding = request.headers.get('Accept-Encoding', '').lower()

                # Priority 1: Brotli
                if 'br' in accept_encoding:
                    br_path = js_bundle_dir.joinpath(integrator_self.bundle_filename + '.br')
                    if br_path.is_file():
                        compressed_bundle = br_path.read_bytes()
                        decompressed_bundle_js = brotli.decompress(compressed_bundle).decode('utf-8')
                        full_js_payload = bootstrap_js + decompressed_bundle_js
                        final_payload = brotli.compress(full_js_payload.encode('utf-8'))

                        response = Response(final_payload, mimetype='application/javascript')
                        response.headers['Content-Encoding'] = 'br'
                        response.headers['Vary'] = 'Accept-Encoding'
                        return response

                # Priority 2: Gzip
                if 'gzip' in accept_encoding:
                    gz_path = js_bundle_dir.joinpath(integrator_self.bundle_filename + '.gz')
                    if gz_path.is_file():
                        compressed_bundle = gz_path.read_bytes()
                        decompressed_bundle_js = gzip.decompress(compressed_bundle).decode('utf-8')
                        full_js_payload = bootstrap_js + decompressed_bundle_js
                        final_payload = gzip.compress(full_js_payload.encode('utf-8'))

                        response = Response(final_payload, mimetype='application/javascript')
                        response.headers['Content-Encoding'] = 'gzip'
                        response.headers['Vary'] = 'Accept-Encoding'
                        return response

                # Fallback: No compression
                js_file_path = js_bundle_dir.joinpath(integrator_self.bundle_filename)
                if js_file_path.is_file():
                    bundle_content = js_file_path.read_text(encoding="utf-8")
                    final_js = bootstrap_js + bundle_content
                    return Response(final_js, mimetype='application/javascript')
                else:
                    raise FileNotFoundError("Could not find the base JS bundle file.")

            except Exception as e:
                err_msg = f"[SIGILUS] Critical error: Failed to serve dynamic JS bundle. Reason: {e}"
                print(err_msg)
                return Response('console.error("[SIGILUS] Server failed to build JS bundle.");', mimetype='application/javascript', status=500)

        # route for provisioning (/sigilus/meta)
        @app.route("/sigilus/meta", methods=["POST"])
        async def sigilus_meta_endpoint():
            rejection = await integrator_self._rate_limit_and_reject()
            if rejection:
                return rejection

            request_data = await request.get_json(silent=True)
            if not request_data or 'essences' not in request_data:
                return await integrator_self._reject("Proof of execution payload missing.")

            is_valid_sigil = validate_woven_sigil(request.headers, request_data['essences'])
            if not is_valid_sigil:
                if integrator_self.enable_logging:
                    print("[SIGILUS] Rejected /sigilus/meta call: Invalid woven Sigil (proof of execution failed).")
                return await integrator_self._reject("Proof of execution failed.")

            if integrator_self.enable_logging:
                print("✅ [SIGILUS] Proof of execution successful. Provisioning main VM.")

            client_ip = request.headers.get("X-Forwarded-For", request.remote_addr)
            user_agent = request.headers.get("User-Agent", "Unknown")
            data = get_sigilus_provisioning_data(client_ip, user_agent)

            if data.get('vm_meta'):
                data['vm_meta']['url'] = integrator_self.wasm_frame_url

            return jsonify(data), 200

        # bg task for key rot
        if self.enable_auto_rotation:
            @app.before_serving
            async def start_sigilus_cron_task():
                print(f"🔄 Sigilus auto-rotation scheduled every {integrator_self.auto_repack_interval_minutes} mins.")
                async def _run_auto_rotate_task():
                    while True:
                        try:
                            wasm_packer.pack_frame()
                        except Exception as e:
                            print(f"[SIGILUS ROTATION ERROR] {e}")
                        await asyncio.sleep(integrator_self.auto_repack_interval_minutes * 60)
                app.add_background_task(_run_auto_rotate_task)
