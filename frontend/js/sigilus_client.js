/**
 * =================================================================================
 * SigilusClient: The core client-side component for Sigilus security.
 * =================================================================================
 * This class uses a singleton pattern to manage a single, consistent state for
 * security operations across the application. It provides a promise-based
 * initialization flow to prevent race conditions with early network requests.
 *
 * It handles:
 * 1. Providing a `ready()` promise that resolves upon successful initialization.
 * 2. Initializing the Loom (key-generation) WebAssembly VM.
 * 3. Generating a dynamic proof-of-execution (woven Sigil) via the Loom VM.
 * 4. Fetching the main request-signing WebAssembly VM and its associated
 *    secret (runeSeed) from the server's /sigilus/meta endpoint.
 * 5. Storing the server-provided authoritative PhantomID for the client session.
 * 6. Building security headers for outgoing requests via `buildHeaders`.
 * 7. Automatically installing hooks to inject these headers into fetch/XHR calls.
 */
class SigilusClient {
    // Singleton and State Management
    static instance = null;
    static isInitialized = false;
    static isInitializing = false;
    // Private static property to hold the one and only initialization promise.
    static #initPromise = null;

    /**
     * Gets the singleton instance of the SigilusClient, creating it if it doesn't exist.
     * @returns {SigilusClient} The singleton instance.
     */
    static getInstance() {
        if (SigilusClient.instance === null) {
            SigilusClient.instance = new SigilusClient();
        }
        return SigilusClient.instance;
    }

    constructor() {
        if (SigilusClient.instance) {
            throw new Error("SigilusClient is a singleton. Use SigilusClient.getInstance() to get the instance.");
        }
        // Internal state for the instance.
        this.runtime = {
            loomModule: null,
            loomVM_instance: null,
            mainVM_meta: null,
            mainVM_instance: null,
            mainVM_runeSeed: null,
            mainVM_phantomId: null,
        };
        // This is a temporary phantom ID used only for the initial /sigilus/meta proof-of-execution.
        this.client_phantomId_for_meta = this.generateEphemeralPhantomId();
    }

    /**
     * Public static method to get a promise that resolves when Sigilus is ready.
     * This is the recommended entry point for application code that needs to wait for Sigilus.
     * @returns {Promise<void>} A promise that resolves when initialization is complete.
     */
    static ready() {
        // `initialize()` is idempotent and will create the promise on first call
        // and return the existing one on subsequent calls.
        return SigilusClient.initialize();
    }

    /**
     * The primary entry point. Initializes the entire security system.
     * This method is idempotent: it will only run the initialization logic once.
     * @returns {Promise<void>} A promise that resolves upon successful initialization or rejects on failure.
     */
    static initialize() {
        if (!SigilusClient.#initPromise) {
            SigilusClient.#initPromise = (async () => {
                if (SigilusClient.isInitialized || SigilusClient.isInitializing) {
                    return;
                }
                SigilusClient.isInitializing = true;
                console.log("🛡️ Sigilus: Starting initialization process...");

                const client = SigilusClient.getInstance();

                try {
                    await client.initLoomVM();
                    const dynamicKeyPayload = await client.weaveDynamicKey();
                    const provisioningData = await client.fetchProvisioningData(dynamicKeyPayload);
                    await client.initMainVM(provisioningData);

                    SigilusClient.isInitialized = true;
                    console.log("✅ Sigilus Client initialized successfully. Active PhantomID:", client.runtime.mainVM_phantomId);

                    client.installHooks();

                } catch (error) {
                    console.error("❌ Sigilus Client Initialization Failed:", error);
                    SigilusClient.isInitialized = false;
                    // Reset promise on failure to allow for a potential retry.
                    SigilusClient.#initPromise = null;
                    throw error;
                } finally {
                    SigilusClient.isInitializing = false;
                }
            })();
        }
        return SigilusClient.#initPromise;
    }

    /**
     * Initializes the "Loom of Secrets" (los.wasm) key-generation VM.
     * @throws {Error} If required globals or config are missing, or WASM loading fails.
     */
    async initLoomVM() {
        if (typeof window.createLoomModule !== 'function') {
            throw new Error("Loom of Secrets module loader (`createLoomModule`) not found. Ensure los.js is loaded.");
        }
        if (typeof window.SIGILUS_CONFIG?.loomWasmUrl !== 'string') {
            throw new Error("Sigilus config with `loomWasmUrl` not found. Ensure Flask/Quart integrator exposes it.");
        }

        const config = { locateFile: (path) => path.endsWith('.wasm') ? window.SIGILUS_CONFIG.loomWasmUrl : path };
        this.runtime.loomModule = await window.createLoomModule(config);
        this.runtime.loomVM_instance = new this.runtime.loomModule.LoomOfSecrets();
        console.log("🔮 Loom of Secrets VM (los.wasm) is ready.");
    }

    /**
     * Executes bytecode in the Loom VM to generate the proof-of-execution.
     * @returns {object} An object containing essences and headers for the /sigilus/meta request.
     * @throws {Error} If Loom VM is not initialized or bytecode is missing.
     */
    async weaveDynamicKey() {
        const { loomModule, loomVM_instance } = this.runtime;
        if (!loomModule || !loomVM_instance) throw new Error("Loom VM not initialized. Cannot weave dynamic key.");
        if (typeof window.SigilusRunePattern === 'undefined') throw new Error("Rune Pattern (bytecode) not found.");

        const patternVector = new loomModule.VectorUChar();
        window.SigilusRunePattern.forEach(byte => patternVector.push_back(byte));

        const essencesVector = new loomModule.VectorString();
        const chrono = String(Date.now());
        const phantomIdForLoom = this.client_phantomId_for_meta;
        const jwtPart = this.getJwtPart();
        const essences = [chrono, phantomIdForLoom, jwtPart];
        essences.forEach(essence => essencesVector.push_back(essence));

        const dynamicKey = loomVM_instance.weave(patternVector, essencesVector);

        patternVector.delete();
        essencesVector.delete();

        if (!dynamicKey || dynamicKey.startsWith("weave_failed")) {
            throw new Error("Failed to weave dynamic key from Loom VM.");
        }
        console.log("✨ X-Sigilus-Dynamic-Key (Woven Sigil) generated successfully.");

        return {
            essences,
            headers: {
                'X-Sigilus-Chrono': chrono,
                'X-Sigilus-Phantom': phantomIdForLoom,
                'X-Sigilus-Dynamic-Key': dynamicKey
            }
        };
    }

    /**
     * Fetches the main WASM VM's configuration from the server.
     * @param {object} payload - The payload from `weaveDynamicKey`.
     * @returns {Promise<object>} The JSON response from the server.
     * @throws {Error} If the server response is not OK.
     */
    async fetchProvisioningData(payload) {
        console.log("📡 Fetching main VM provisioning data from /sigilus/meta...");
        const response = await fetch('/sigilus/meta', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', ...payload.headers },
            body: JSON.stringify({ essences: payload.essences })
        });

        if (!response.ok) {
            const errorData = await response.json().catch(() => ({}));
            throw new Error(`Failed to provision main VM (HTTP ${response.status}): ${errorData.reason || response.statusText}`);
        }
        console.log("✅ Main VM provisioning data received.");
        return response.json();
    }

    /**
     * Initializes the main request-signing WebAssembly VM (sigilus_vm.wasm).
     * @param {object} provisioningData - The data received from the /sigilus/meta endpoint.
     * @throws {Error} If metadata is missing or WASM loading fails.
     */
    async initMainVM(provisioningData) {
        if (!provisioningData.vm_meta || !provisioningData.phantom) {
            throw new Error("Invalid provisioning response from server.");
        }

        this.runtime.mainVM_phantomId = provisioningData.phantom;
        this.runtime.mainVM_meta = provisioningData.vm_meta;

        if (typeof window.loadAndDecryptWasmFrame !== 'function') {
            throw new Error("`loadAndDecryptWasmFrame` function not found. Ensure aes_decrypt.js is bundled.");
        }
        const frameData = await window.loadAndDecryptWasmFrame(this.runtime.mainVM_meta);

        if (typeof window.SigilusModule !== 'function') {
            throw new Error("`SigilusModule` function not found. Ensure sigilus_vm.js is bundled.");
        }
        this.runtime.mainVM_instance = await window.SigilusModule({ wasmBinary: frameData.wasmBuffer });
        this.runtime.mainVM_runeSeed = frameData.runeSeed;

        if (!this.runtime.mainVM_instance?.generateSigilusCpp || !this.runtime.mainVM_instance?.forgeOblivionSigCpp) {
            throw new Error("Main WASM instance is invalid or missing required functions.");
        }
        console.log("🧿 Main Sigilus VM (sigilus_vm.wasm) is ready.");
    }

    /**
     * Builds the final Sigilus security headers for an API request.
     * This is called internally by the auto-hook.
     * @param {string} path - The URL path of the request.
     * @param {object} [payload={}] - The request body payload.
     * @returns {object|null} An object containing the required Sigilus headers, or null if not ready.
     */
    buildHeaders(path, payload = {}) {
        if (!SigilusClient.isInitialized) {
            console.warn("SigilusClient not initialized. Cannot build headers.");
            return null;
        }
        if (!this.runtime.mainVM_phantomId || !this.runtime.mainVM_instance || !this.runtime.mainVM_runeSeed) {
            console.error("SigilusClient missing critical runtime components. Cannot build headers.");
            return null;
        }

        const chrono = String(Date.now());
        const canonPayload = JSON.stringify(payload, Object.keys(payload).sort());

        const sigilus = this.runtime.mainVM_instance.generateSigilusCpp(path, this.runtime.mainVM_phantomId, chrono, this.runtime.mainVM_runeSeed);
        const oblivion = this.runtime.mainVM_instance.forgeOblivionSigCpp(canonPayload, this.runtime.mainVM_phantomId);

        return {
            'PhantomID': this.runtime.mainVM_phantomId,
            'ChronoMark': chrono,
            'Sigilus': sigilus,
            'OblivionSig': oblivion
        };
    }

    /**
     * Installs the network request hooks (fetch and XMLHttpRequest).
     */
    installHooks() {
        if (typeof window.SigilusAutoHook === 'undefined') {
            console.error("SigilusAutoHook class not found. Ensure sigilus_autohook.js is loaded.");
            return;
        }
        try {
            new window.SigilusAutoHook(this).install();
        } catch (error) {
            console.error("❌ Sigilus failed to install network hooks:", error);
        }
    }

    // Helper Methods

    getJwtPart() {
        try {
            const token = localStorage.getItem('jwt_token');
            if (!token) return "";
            const payloadB64 = token.split('.')[1];
            return JSON.parse(atob(payloadB64)).jti || "";
        } catch (e) {
            return "";
        }
    }

    generateEphemeralPhantomId() {
        return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => {
            const r = Math.random() * 16 | 0;
            const v = c === 'x' ? r : (r & 0x3 | 0x8);
            return v.toString(16);
        });
    }

    /**
     * Static method to initiate auto-initialization when the script loads.
     */
    static autoInit() {
        setTimeout(() => SigilusClient.initialize(), 10);
    }
}

// Expose to global scope and kick off initialization
if (typeof window !== 'undefined') {
    window.SigilusClient = SigilusClient;
    SigilusClient.autoInit();
}
