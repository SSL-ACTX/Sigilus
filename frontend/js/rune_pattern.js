// Sigilus/frontend/js/rune_pattern.js

/**
 * The Runic Pattern for the Loom of Secrets.
 * This bytecode generates the dynamic API key (Sigil).
 *
 * Logic: base64(hmac(secret, chrono + ":" + phantomId + ":" + reverse(jwt_part)))
 */
const runePattern = [
    // 1. Start building the message string: chrono + ":" + phantomId
    0x2B, 0x00,       // IMBUE 0 (push chrono)
    0x1A, 0x01,       // DESCEND 1 (push ":")
    0x4D,             // FUSE (chrono + ":")
    0x2B, 0x01,       // IMBUE 1 (push phantomId)
    0x4D,             // FUSE (chrono + ":" + phantomId)

    // 2. Zig-Zag: Check if the JWT essence (Essence #2) exists.
    // If it does not exist, jump forward 9 bytes.
    0x8B, 0x02, 9,    // JUMP_IF_VOID 2, offset 9

    // 3. This block ONLY runs if the JWT exists.
    0xAD,             // FADE (decoy)
    0x1A, 0x01,       // DESCEND 1 (push ":")
    0x4D,             // FUSE -> adds ":" to the message
    0x2B, 0x02,       // IMBUE 2 (push jwt_part)
    0x7A,             // TEMPORAL_TWIST (reverse the jwt_part)
    0x4D,             // FUSE -> adds reversed jwt_part

    // 4. End of the conditional block. The jump target is here.
    // Now, perform the core crypto with the anti-tamper trap.
    0x1A, 0x00,       // DESCEND 0 (push the REAL secret seed)
    0x55,             // VERIFY_GENESIS (check if the real seed was used)
    0xEE,             // SWAP (get message and key in correct order)
    0x5E,             // SHADOW_MELD (HMAC the message with the seed)
    0x6F,             // ASTRAL_PROJECT (Base64 encode the result)
];

// In a real module system you'd use export, here we'll attach to a global
// if one exists, or just have it available in the bundle scope.
if (window) {
    window.SigilusRunePattern = runePattern;
}
