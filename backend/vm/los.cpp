#include <emscripten/bind.h>
#include <emscripten/emscripten.h>
#include <vector>
#include <string>
#include <stack>
#include <cstdint>
#include <algorithm>
#include <mbedtls/md.h>
#include <mbedtls/base64.h>

struct SpindleData {
    bool is_binary;
    std::string text_data;
    std::vector<unsigned char> binary_data;
};

// Helper Function Declarations
std::vector<unsigned char> perform_shadow_meld(const std::string& key, const std::string& message);
std::string perform_astral_projection(const std::vector<unsigned char>& input);
std::string perform_temporal_twist(std::string input);

// The LOS
class LoomOfSecrets {
private:
    std::stack<SpindleData> spindle;
    std::vector<std::string> glyphs;
    std::vector<std::string> essences;
    bool genesis_intact;

public:
    std::string weave(const std::vector<unsigned char>& pattern,
                      const std::vector<std::string>& provided_essences) {
        this->genesis_intact = true;
        this->spindle = {};
        this->essences = provided_essences;

        this->glyphs = {
            "aetherius_prime_umbra_key_9a4f",
            ":",
            "aetherius_prime_dawn_key_8b2e",
            "aetherius_minor_umbra_key_1c7d",
            "aetherius_prime_umbra_lock_9a4f"
        };

        size_t pc = 0;
        while (pc < pattern.size()) {
            unsigned char opcode = pattern[pc++];

            switch (opcode) {
                case 0x1A: { // DESCEND (Push Glyph)
                    uint8_t index = pattern[pc++];
                    if (index < glyphs.size())
                        spindle.push({false, glyphs[index], {}});
                    break;
                }
                case 0x2B: { // IMBUE (Push Essence)
                    uint8_t index = pattern[pc++];
                    std::string val = (index < essences.size() ? essences[index] : "");
                    spindle.push({false, val, {}});
                    break;
                }
                case 0x3C: { // ASCEND (Pop)
                    if (!spindle.empty()) spindle.pop();
                    break;
                }
                case 0x4D: { // FUSE (Concat)
                    if (spindle.size() >= 2) {
                        SpindleData b = spindle.top(); spindle.pop();
                        SpindleData a = spindle.top(); spindle.pop();
                        if (!a.is_binary && !b.is_binary) {
                            spindle.push({false, a.text_data + b.text_data, {}});
                        } else {
                            // Ignore or push error
                            spindle.push({false, "fuse_invalid", {}});
                        }
                    }
                    break;
                }
                case 0x5E: { // SHADOW_MELD (HMAC)
                    if (spindle.size() >= 2) {
                        SpindleData msg = spindle.top(); spindle.pop();
                        SpindleData key = spindle.top(); spindle.pop();
                        if (!key.is_binary && !msg.is_binary) {
                            std::vector<unsigned char> hmac = perform_shadow_meld(key.text_data, msg.text_data);
                            spindle.push({true, "", hmac});
                        }
                    }
                    break;
                }
                case 0x6F: { // ASTRAL_PROJECT (Base64)
                    if (!spindle.empty()) {
                        SpindleData top = spindle.top(); spindle.pop();
                        if (top.is_binary) {
                            std::string encoded = perform_astral_projection(top.binary_data);
                            spindle.push({false, encoded, {}});
                        }
                    }
                    break;
                }
                case 0x7A: { // TEMPORAL_TWIST (Reverse string)
                    if (!spindle.empty()) {
                        SpindleData top = spindle.top(); spindle.pop();
                        if (!top.is_binary) {
                            spindle.push({false, perform_temporal_twist(top.text_data), {}});
                        }
                    }
                    break;
                }
                case 0x8B: { // CHOOSE (Conditional jump)
                    uint8_t index = pattern[pc++];
                    int8_t offset = static_cast<int8_t>(pattern[pc++]);
                    if (index >= essences.size()) pc += offset;
                    break;
                }
                case 0x55: { // VERIFY_GENESIS
                    if (!spindle.empty()) {
                        SpindleData top = spindle.top();
                        if (top.is_binary || top.text_data != glyphs[0]) {
                            this->genesis_intact = false;
                        }
                    } else {
                        this->genesis_intact = false;
                    }
                    break;
                }
                case 0xEE: { // ECHO (Swap top two)
                    if (spindle.size() >= 2) {
                        SpindleData b = spindle.top(); spindle.pop();
                        SpindleData a = spindle.top(); spindle.pop();
                        spindle.push(b);
                        spindle.push(a);
                    }
                    break;
                }
                case 0x9C: pc++; break; // NO-OP (decoy)
                case 0xAD: break;       // NOP (decoy)
                default: pc = pattern.size(); break; // terminate on unknown
            }
        }

        if (!this->genesis_intact) {
            std::string fake = "tamper_detected:" + (glyphs.size() > 2 ? glyphs[2] : "decoy");
            auto tampered = perform_shadow_meld("fake_seed_on_fail", fake);
            return perform_astral_projection(tampered);
        }

        return spindle.empty() || spindle.top().is_binary ? "weave_failed_binary_result" : spindle.top().text_data;
    }
};

std::vector<unsigned char> perform_shadow_meld(const std::string& key, const std::string& message) {
    std::vector<unsigned char> mac_result(32);
    const mbedtls_md_info_t* md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    mbedtls_md_hmac(md_info,
                    reinterpret_cast<const unsigned char*>(key.data()), key.length(),
                    reinterpret_cast<const unsigned char*>(message.data()), message.length(),
                    mac_result.data());
    return mac_result;
}

std::string perform_astral_projection(const std::vector<unsigned char>& input) {
    size_t out_len = 0;
    mbedtls_base64_encode(nullptr, 0, &out_len, input.data(), input.size());
    std::string out(out_len, '\0');
    mbedtls_base64_encode(reinterpret_cast<unsigned char*>(&out[0]), out.size(), &out_len,
                          input.data(), input.size());
    out.resize(out_len);
    return out;
}

std::string perform_temporal_twist(std::string input) {
    std::reverse(input.begin(), input.end());
    return input;
}

// JS Bindings
EMSCRIPTEN_BINDINGS(loom_of_secrets_module) {
    emscripten::register_vector<unsigned char>("VectorUChar");
    emscripten::register_vector<std::string>("VectorString");

    emscripten::class_<LoomOfSecrets>("LoomOfSecrets")
        .constructor<>()
        .function("weave", &LoomOfSecrets::weave, emscripten::allow_raw_pointers());
}
