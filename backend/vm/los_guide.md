```cpp
std::vector<unsigned char> pattern = {
    // 1. Start building the message string: chrono + ":" + phantomId
    0x2B, 0x00,       // IMBUE 0 (push chrono)
    0x1A, 0x01,       // DESCEND 1 (push ":")
    0x4D,             // FUSE (chrono + ":")
    0x2B, 0x01,       // IMBUE 1 (push phantomId)
    0x4D,             // FUSE (chrono + ":" + phantomId)

    // 2. Zig-Zag: Check if the JWT essence exists.
    // If Essence #2 (JWT) does not exist, jump forward 8 bytes.
    0x8B, 0x02, 8,    // JUMP_IF_VOID 2, offset 8

    // 3. This block ONLY runs if the JWT exists.
    0xAD,             // FADE (decoy)
    0x1A, 0x01,       // DESCEND 1 (push ":")
    0x4D,             // FUSE -> adds ":" to the message
    0x2B, 0x02,       // IMBUE 2 (push jwt_part)
    0x7A,             // TEMPORAL_TWIST (reverse the jwt_part)
    0x4D,             // FUSE -> adds reversed jwt_part

    // 4. End of the conditional block. The jump target is here.
    // Now perform the core crypto.
    0x9C, 0xFF,       // ECHO 255 (another decoy)
    0x1A, 0x00,       // DESCEND 0 (push secret seed)
    0x5E,             // SHADOW_MELD (HMAC the message with the seed)
    0x6F,             // ASTRAL_PROJECT (Base64 encode the result)
};
```
