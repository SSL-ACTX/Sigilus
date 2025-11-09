// Helper to decode Base64 string to ArrayBuffer
function base64ToArrayBuffer(base64) {
    const binaryString = window.atob(base64);
    const len = binaryString.length;
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
        bytes[i] = binaryString.charCodeAt(i);
    }
    return bytes.buffer;
}

/**
 * Fetches, decrypts, and then PARSES the frame payload.
 * @param {object} vmMeta - The vm_meta object from the /sigilus/meta endpoint.
 * @returns {Promise<object>} A promise that resolves to an object: { wasmBuffer: ArrayBuffer, runeSeed: string }
 */
async function loadAndDecryptWasmFrame(vmMeta) {
    if (!vmMeta || !vmMeta.url || !vmMeta.day || !vmMeta.salt) {
        throw new Error("VM metadata is incomplete. Cannot load WASM frame.");
    }

    try {
        // Step 1: Fetch the encrypted frame
        const response = await fetch(vmMeta.url);
        if (!response.ok) {
            throw new Error(`Failed to fetch WASM frame: ${response.status} ${response.statusText}`);
        }
        const encryptedFrame = await response.arrayBuffer();

        // Step 2: Derive the decryption key
        const decryptionKey = await deriveKey(vmMeta.day, vmMeta.salt);

        // Step 3: Decrypt the frame to get the JSON payload bytes
        const decryptedPayloadBytes = await aesCbcDecrypt(encryptedFrame, decryptionKey);

        // Step 4: Decode the bytes to a JSON string and parse it
        const decoder = new TextDecoder();
        const framePayloadJson = decoder.decode(decryptedPayloadBytes);
        const framePayload = JSON.parse(framePayloadJson);

        if (!framePayload.wasm_b64 || !framePayload.rune_seed) {
            throw new Error("Decrypted frame payload is invalid or missing required keys.");
        }

        // Step 5: Decode the base64 WASM string into an ArrayBuffer
        const wasmBuffer = base64ToArrayBuffer(framePayload.wasm_b64);

        return {
            wasmBuffer: wasmBuffer,
            runeSeed: framePayload.rune_seed
        };

    } catch (error) {
        console.error("Error during WASM frame loading/decryption:", error);
        throw error;
    }
}
