#include <emscripten/emscripten.h>
#include <emscripten/bind.h>
#include <string>
#include <vector>
#include <sstream>
#include <iomanip>
#include <mbedtls/md.h>
#include <mbedtls/base64.h>
#include <mbedtls/sha256.h>
#include <mbedtls/gcm.h>
#include <random>

// HMAC-SHA256
std::vector<unsigned char> hmac_sha256(const std::string& key, const std::string& message) {
    std::vector<unsigned char> mac(32); // SHA256 = 32 bytes
    const mbedtls_md_info_t* md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    mbedtls_md_setup(&ctx, md_info, 1); // HMAC mode
    mbedtls_md_hmac_starts(&ctx, reinterpret_cast<const unsigned char*>(key.data()), key.size());
    mbedtls_md_hmac_update(&ctx, reinterpret_cast<const unsigned char*>(message.data()), message.size());
    mbedtls_md_hmac_finish(&ctx, mac.data());
    mbedtls_md_free(&ctx);

    return mac;
}

// Base64 URL-safe Encoding
std::string base64_urlsafe_encode(const std::vector<unsigned char>& input) {
    size_t olen = 0;
    // Pre-calculate required buffer size for base64 encoding
    size_t required_size = 0;
    mbedtls_base64_encode(NULL, 0, &required_size, input.data(), input.size());

    std::vector<unsigned char> out(required_size + 1, 0); // +1 for null terminator
    mbedtls_base64_encode(out.data(), out.size(), &olen, input.data(), input.size());
    std::string base64_str(out.begin(), out.begin() + olen);

    // make it URL-safe
    for (auto& c : base64_str) {
        if (c == '+') c = '-';
        else if (c == '/') c = '_';
    }

    // Strip any trailing '='
    size_t padding = base64_str.find('=');
    if (padding != std::string::npos) {
        base64_str = base64_str.substr(0, padding);
    }

    return base64_str;
}


// Final Sigilus Generator
std::string generateSigilusCpp(const std::string& path, const std::string& phantomId, const std::string& chrono, const std::string& runeSeed) {
    std::string seed_data = path + ":" + phantomId + ":" + chrono;
    auto hmac = hmac_sha256(runeSeed, seed_data); // Use the provided runeSeed
    std::string encoded = base64_urlsafe_encode(hmac);
    return encoded.substr(0, 16); // truncate to 16 characters
}

// OblivionSig (AES-GCM ENCRYPTION)
std::string forgeOblivionSigCpp(const std::string& canonicalPayload, const std::string& phantomId) {
    // Derive Key from PhantomID (SHA256)
    unsigned char key[32]; // 256 bits
    mbedtls_sha256_ret(reinterpret_cast<const unsigned char*>(phantomId.c_str()), phantomId.length(), key, 0);

    // Generate a random 12-byte Nonce
    unsigned char nonce[12];
    // We use a simple random generator for WASM environment
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<> distrib(0, 255);
    for(int i=0; i<12; ++i) nonce[i] = distrib(gen);

    // Encrypt with AES-GCM
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 256);

    std::vector<unsigned char> ciphertext(canonicalPayload.length());
    unsigned char tag[16]; // GCM authentication tag is 16 bytes

    mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, canonicalPayload.length(),
                              nonce, 12,
                              NULL, 0,
                              reinterpret_cast<const unsigned char*>(canonicalPayload.c_str()),
                              ciphertext.data(),
                              16, tag);
    mbedtls_gcm_free(&ctx);

    // Concatenate: nonce + tag + ciphertext
    std::vector<unsigned char> final_output;
    final_output.insert(final_output.end(), nonce, nonce + 12);
    final_output.insert(final_output.end(), tag, tag + 16);
    final_output.insert(final_output.end(), ciphertext.begin(), ciphertext.end());

    // Base64 URL-safe encode the result
    return base64_urlsafe_encode(final_output);
}


// Phantom ID Generator
std::string generatePhantomIdCpp() {
    std::ostringstream oss;
    std::random_device rd;
    std::mt19937 mt(rd());
    for (int i = 0; i < 4; ++i) {
        oss << std::hex << std::setw(8) << std::setfill('0') << (mt() & 0xFFFFFFFF);
    }
    return oss.str().substr(0, 32);
}

// JS Bindings
EMSCRIPTEN_BINDINGS(sigilus_vm_module) {
    emscripten::function("generateSigilusCpp", &generateSigilusCpp);
    emscripten::function("forgeOblivionSigCpp", &forgeOblivionSigCpp);
    emscripten::function("generatePhantomIdCpp", &generatePhantomIdCpp);
}

int main() {
    EM_ASM({ console.log("🧿 Sigilus WASM loaded (GCM-enabled)."); });
    return 0;
}
