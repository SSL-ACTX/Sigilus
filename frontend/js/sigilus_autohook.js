/**
 * Sigilus Auto-Hook Module
 *
 * This module automatically intercepts `fetch` and `XMLHttpRequest` calls
 * to inject Sigilus headers into outgoing requests to configured origins.
 * This provides a "drop-in" integration, removing the need for developers
 * to manually call `buildHeaders` for each request.
 */
class SigilusAutoHook {
    constructor(sigilusClient) {
        if (!sigilusClient) {
            throw new Error("SigilusAutoHook requires a SigilusClient instance.");
        }
        this.client = sigilusClient;
        this.originalFetch = window.fetch;
        this.originalXhrOpen = window.XMLHttpRequest.prototype.open;
        this.originalXhrSend = window.XMLHttpRequest.prototype.send;
        this.isInstalled = false;
    }

    install(options = {}) {
        if (this.isInstalled) {
            console.warn("SigilusAutoHook is already installed.");
            return;
        }

        const protectedOrigins = options.protectedOrigins || [window.location.origin];
        const excludedPaths = options.excludedPaths || [];

        const shouldProtect = (urlString) => {
            try {
                const url = new URL(urlString, window.location.origin);
                const isProtectedOrigin = protectedOrigins.includes(url.origin);
                const isExcludedPath = excludedPaths.some(path => url.pathname.startsWith(path));
                return isProtectedOrigin && !isExcludedPath;
            } catch (e) {
                return false;
            }
        };

        this._patchFetch(shouldProtect);
        this._patchXHR(shouldProtect);

        this.isInstalled = true;
        console.log("🛡️ Sigilus Auto-Hook installed. Protecting origins:", protectedOrigins);
    }

    _patchFetch(shouldProtect) {
        const self = this;
        window.fetch = async function (input, init = {}) {
            const urlString = (typeof input === 'string') ? input : input.url;

            if (!shouldProtect(urlString)) {
                return self.originalFetch.apply(this, arguments);
            }

            const payload = init.body ? JSON.parse(init.body) : {};
            const sigilusHeaders = await self.client.buildHeaders(new URL(urlString, window.location.origin).pathname, payload);

            init.headers = {
                ...init.headers,
                ...sigilusHeaders
            };

            return self.originalFetch.apply(this, [input, init]);
        };
    }

    _patchXHR(shouldProtect) {
        const self = this;
        const xhrData = new WeakMap();

        window.XMLHttpRequest.prototype.open = function (method, url) {
            if (shouldProtect(url)) {
                 xhrData.set(this, { url, method });
            }
            return self.originalXhrOpen.apply(this, arguments);
        };

        window.XMLHttpRequest.prototype.send = function (body) {
            const data = xhrData.get(this);
            if (!data) {
                return self.originalXhrSend.apply(this, arguments);
            }

            // We use a promise to handle the async header generation
            // and then call the original send.
            const originalSend = self.originalXhrSend.bind(this);
            const originalSetRequestHeader = this.setRequestHeader.bind(this);

            (async () => {
                try {
                    const payload = body ? JSON.parse(body) : {};
                    const headers = await self.client.buildHeaders(new URL(data.url, window.location.origin).pathname, payload);
                    for (const key in headers) {
                        originalSetRequestHeader(key, headers[key]);
                    }
                } catch (e) {
                    console.error("SigilusAutoHook failed to set XHR headers:", e);
                } finally {
                    originalSend(body);
                }
            })();
            return;
        };
    }
}


// Expose the SigilusAutoHook class to the global scope so it can be used in other scripts.
window.SigilusAutoHook = SigilusAutoHook;
