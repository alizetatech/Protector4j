#pragma once

#include "p4j_platform.h"

#ifdef _WIN32
#include <bcrypt.h>
#endif

#include <cstdint>
#include <string>
#include <vector>

namespace p4j {

class SecureBuffer {
public:
    SecureBuffer() = default;
    explicit SecureBuffer(size_t size) : buf_(size, 0) {}

    ~SecureBuffer() {
        wipe();
    }

    SecureBuffer(const SecureBuffer&) = delete;
    SecureBuffer& operator=(const SecureBuffer&) = delete;

    SecureBuffer(SecureBuffer&& other) noexcept : buf_(std::move(other.buf_)) {}
    SecureBuffer& operator=(SecureBuffer&& other) noexcept {
        if (this != &other) {
            wipe();
            buf_ = std::move(other.buf_);
        }
        return *this;
    }

    void resize(size_t n) {
        wipe();
        buf_.assign(n, 0);
    }

    uint8_t* data() { return buf_.data(); }
    const uint8_t* data() const { return buf_.data(); }
    size_t size() const { return buf_.size(); }
    bool empty() const { return buf_.empty(); }

    void wipe() {
        if (!buf_.empty()) {
            p4j::secureZero(buf_.data(), buf_.size());
            buf_.clear();
        }
    }

private:
    std::vector<uint8_t> buf_;
};

class CryptoEngine {
public:
    CryptoEngine();
    ~CryptoEngine();

    CryptoEngine(const CryptoEngine&) = delete;
    CryptoEngine& operator=(const CryptoEngine&) = delete;

    void initializeFromShares(
        const uint8_t shareA[32],
        const uint8_t shareB[32],
        const uint8_t salt[16],
        uint32_t iterations
    );

    void decryptAes256Gcm(
        const uint8_t* ciphertext,
        size_t ciphertextLen,
        const uint8_t iv[12],
        const uint8_t tag[16],
        const uint8_t* aad,
        size_t aadLen,
        SecureBuffer& plaintextOut
    ) const;

#ifdef _WIN32
    static void sha256File(const std::wstring& filePath, uint8_t outDigest[32]);
#else
    static void sha256File(const std::string& filePath, uint8_t outDigest[32]);
#endif

    static bool constantTimeEquals(const uint8_t* a, const uint8_t* b, size_t len);
    static void randomBytes(uint8_t* out, size_t len);
    void destroyKeys();

private:
#ifdef _WIN32
    BCRYPT_ALG_HANDLE hAesAlg_ = nullptr;
#endif
    uint8_t* lockedKeyPage_ = nullptr;
    bool initialized_ = false;
};

} // namespace p4j
