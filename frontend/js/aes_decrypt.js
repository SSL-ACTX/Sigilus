/**
 * Derives an AES key using PBKDF2, matching the Python server's implementation.
 * @param {string} dateStr - The date string (e.g., "2025-07-02") from runeset.json.
 * @param {string} saltHex - The salt hex string from runeset.json.
 * @returns {Promise<CryptoKey>} A promise that resolves to an AES key.
 */
async function deriveKey(dateStr, saltHex) {
    const encoder = new TextEncoder();
    const password = encoder.encode(`${dateStr}:${saltHex}`);
    const salt = encoder.encode("sigilus-key-derivation"); // Must match the static salt on the server

    // Import the password as a base key for PBKDF2
    const baseKey = await window.crypto.subtle.importKey(
        "raw",
        password,
        { name: "PBKDF2" },
        false,
        ["deriveKey"]
    );

    // Derive the AES key
    const aesKey = await window.crypto.subtle.deriveKey(
        {
            name: "PBKDF2",
            salt: salt,
            iterations: 150000, // Must match the server's iteration count
            hash: "SHA-256",
        },
        baseKey,
        { name: "AES-CBC", length: 256 }, // Key for AES-CBC with a 256-bit length
        true, // Key is extractable (not strictly necessary here, but good practice)
        ["decrypt"]
    );

    return aesKey;
}

/**
 * Decrypts data using AES-CBC. Assumes the first 16 bytes are the IV.
 * @param {ArrayBuffer} encryptedData - The data to decrypt, with IV prepended.
 * @param {CryptoKey} key - The AES key to use for decryption.
 * @returns {Promise<ArrayBuffer>} A promise that resolves to the decrypted data.
 */
async function aesCbcDecrypt(encryptedData, key) {
    const iv = encryptedData.slice(0, 16); // The first 16 bytes are the IV
    const ciphertext = encryptedData.slice(16); // The rest is the ciphertext

    const decryptedData = await window.crypto.subtle.decrypt(
        {
            name: "AES-CBC",
            iv: iv,
        },
        key,
        ciphertext
    );

    return decryptedData;
}
