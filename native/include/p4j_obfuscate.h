#pragma once

#include <cstdint>
#include <string>

// Auto-generated per build by scripts/build.ps1 or scripts/build-linux.sh
#include "p4j_build_secrets.h"

namespace p4j {

/**
 * Compile-time C++17 constexpr rolling-XOR + affine string obfuscator.
 * Ensures sensitive string literals never appear in plaintext inside PE/ELF .rdata/.rodata sections.
 */
template <size_t N, uint8_t Seed>
class ObfuscatedLiteral {
public:
    constexpr ObfuscatedLiteral(const char (&plain)[N]) {
        for (size_t i = 0; i < N; ++i) {
            uint8_t k = static_cast<uint8_t>(((Seed + static_cast<uint8_t>(i) * 0x5Du) ^ 0xA7u) + 0x19u);
            data_[i] = static_cast<char>(static_cast<uint8_t>(plain[i]) ^ k);
        }
    }

    std::string decrypt() const {
        std::string out(N - 1, '\0');
        for (size_t i = 0; i < N - 1; ++i) {
            uint8_t k = static_cast<uint8_t>(((Seed + static_cast<uint8_t>(i) * 0x5Du) ^ 0xA7u) + 0x19u);
            out[i] = static_cast<char>(static_cast<uint8_t>(data_[i]) ^ k);
        }
        return out;
    }

private:
    char data_[N]{};
};

inline constexpr uint8_t rotl8(uint8_t v, unsigned int shift) {
    shift &= 7u;
    return static_cast<uint8_t>((v << shift) | (v >> ((8u - shift) & 7u)));
}

inline void unmaskEmbeddedShareB(uint8_t out[32]) {
    for (size_t i = 0; i < 32; ++i) {
        uint8_t a = static_cast<uint8_t>(detail::EMBED_S0[i] ^ detail::EMBED_S1[i]);
        uint8_t b = static_cast<uint8_t>(detail::EMBED_S2[i] + detail::EMBED_S3[i]);
        out[i] = static_cast<uint8_t>(rotl8(a, 3) ^ b);
    }
}

inline bool unmaskPinnedJvmSha256(uint8_t out[32]) {
    if (!detail::JVM_PIN_ACTIVE) {
        return false;
    }
    for (size_t i = 0; i < 32; ++i) {
        out[i] = static_cast<uint8_t>(detail::JVM_HASH_M0[i] ^ detail::JVM_HASH_M1[i]);
    }
    return true;
}

} // namespace p4j

#define P4J_OBF(literal) ([]() -> ::std::string { \
    constexpr ::p4j::ObfuscatedLiteral<sizeof(literal), static_cast<uint8_t>((__LINE__ * 73u + 0x3Du) & 0xFFu)> _obf(literal); \
    return _obf.decrypt(); \
}())
