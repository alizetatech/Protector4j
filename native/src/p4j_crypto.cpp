#include "p4j_crypto.h"

#include <fstream>
#include <stdexcept>

#ifdef _WIN32
#pragma comment(lib, "bcrypt.lib")
#else
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <sys/mman.h>
#endif

namespace p4j {

namespace {
constexpr char HEX_CHARS[16] = {
    '0', '1', '2', '3', '4', '5', '6', '7',
    '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'
};
} // namespace

CryptoEngine::CryptoEngine() = default;

CryptoEngine::~CryptoEngine() {
    destroyKeys();
}

void CryptoEngine::initializeFromShares(
    const uint8_t shareA[32],
    const uint8_t shareB[32],
    const uint8_t salt[16],
    uint32_t iterations
) {
    destroyKeys();

#ifdef _WIN32
    lockedKeyPage_ = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
    );
    if (!lockedKeyPage_) {
        throw std::runtime_error("VirtualAlloc failed for native key page");
    }
    VirtualLock(lockedKeyPage_, 4096);
#else
    void* mem = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        throw std::runtime_error("mmap failed for native key page");
    }
    lockedKeyPage_ = static_cast<uint8_t*>(mem);
    mlock(lockedKeyPage_, 4096);
#endif

    uint8_t combined[32];
    char hexAscii[64];
    for (size_t i = 0; i < 32; ++i) {
        combined[i] = static_cast<uint8_t>(shareA[i] ^ shareB[i]);
        hexAscii[i * 2] = HEX_CHARS[(combined[i] >> 4) & 0x0F];
        hexAscii[i * 2 + 1] = HEX_CHARS[combined[i] & 0x0F];
    }
    p4j::secureZero(combined, sizeof(combined));

#ifdef _WIN32
    BCRYPT_ALG_HANDLE hPrf = nullptr;
    NTSTATUS status = BCryptOpenAlgorithmProvider(
        &hPrf,
        BCRYPT_SHA256_ALGORITHM,
        nullptr,
        BCRYPT_ALG_HANDLE_HMAC_FLAG
    );
    if (status < 0 || !hPrf) {
        p4j::secureZero(hexAscii, sizeof(hexAscii));
        destroyKeys();
        throw std::runtime_error("HMAC-SHA256 provider init failed");
    }

    status = BCryptDeriveKeyPBKDF2(
        hPrf,
        reinterpret_cast<PUCHAR>(hexAscii),
        static_cast<ULONG>(sizeof(hexAscii)),
        const_cast<PUCHAR>(salt),
        16,
        iterations,
        lockedKeyPage_,
        32,
        0
    );
    BCryptCloseAlgorithmProvider(hPrf, 0);
    p4j::secureZero(hexAscii, sizeof(hexAscii));

    if (status < 0) {
        destroyKeys();
        throw std::runtime_error("PBKDF2 key derivation failed");
    }

    status = BCryptOpenAlgorithmProvider(&hAesAlg_, BCRYPT_AES_ALGORITHM, nullptr, 0);
    if (status < 0 || !hAesAlg_) {
        destroyKeys();
        throw std::runtime_error("AES provider init failed");
    }

    status = BCryptSetProperty(
        hAesAlg_,
        BCRYPT_CHAINING_MODE,
        reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
        sizeof(BCRYPT_CHAIN_MODE_GCM),
        0
    );
    if (status < 0) {
        destroyKeys();
        throw std::runtime_error("GCM mode configuration failed");
    }
#else
    int ok = PKCS5_PBKDF2_HMAC(
        hexAscii,
        static_cast<int>(sizeof(hexAscii)),
        salt,
        16,
        static_cast<int>(iterations),
        EVP_sha256(),
        32,
        lockedKeyPage_
    );
    p4j::secureZero(hexAscii, sizeof(hexAscii));
    if (ok != 1) {
        destroyKeys();
        throw std::runtime_error("OpenSSL PBKDF2-HMAC-SHA256 failed");
    }
#endif

    initialized_ = true;
}

void CryptoEngine::decryptAes256Gcm(
    const uint8_t* ciphertext,
    size_t ciphertextLen,
    const uint8_t iv[12],
    const uint8_t tag[16],
    const uint8_t* aad,
    size_t aadLen,
    SecureBuffer& plaintextOut
) const {
    if (!initialized_ || !lockedKeyPage_) {
        throw std::runtime_error("CryptoEngine is not initialized");
    }

#ifdef _WIN32
    if (!hAesAlg_) {
        throw std::runtime_error("CryptoEngine AES handle missing");
    }
    BCRYPT_KEY_HANDLE hKey = nullptr;
    NTSTATUS status = BCryptGenerateSymmetricKey(
        hAesAlg_,
        &hKey,
        nullptr,
        0,
        lockedKeyPage_,
        32,
        0
    );
    if (status < 0 || !hKey) {
        throw std::runtime_error("Symmetric key handle creation failed");
    }

    plaintextOut.resize(ciphertextLen);
    uint8_t dummyIn = 0;
    uint8_t dummyOut = 0;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce = const_cast<PUCHAR>(iv);
    authInfo.cbNonce = 12;
    authInfo.pbAuthData = aadLen > 0 ? const_cast<PUCHAR>(aad) : nullptr;
    authInfo.cbAuthData = static_cast<ULONG>(aadLen);
    authInfo.pbTag = const_cast<PUCHAR>(tag);
    authInfo.cbTag = 16;

    ULONG cbResult = 0;
    status = BCryptDecrypt(
        hKey,
        ciphertextLen > 0 ? const_cast<PUCHAR>(ciphertext) : &dummyIn,
        static_cast<ULONG>(ciphertextLen),
        &authInfo,
        nullptr,
        0,
        ciphertextLen > 0 ? plaintextOut.data() : &dummyOut,
        static_cast<ULONG>(ciphertextLen),
        &cbResult,
        0
    );

    BCryptDestroyKey(hKey);

    if (status < 0 || cbResult != ciphertextLen) {
        plaintextOut.wipe();
        throw std::runtime_error("AES-256-GCM authentication failed: integrity violation or wrong key");
    }
#else
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    }

    plaintextOut.resize(ciphertextLen);
    int outLen = 0;
    int finalLen = 0;

    bool ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1
           && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1
           && EVP_DecryptInit_ex(ctx, nullptr, nullptr, lockedKeyPage_, iv) == 1;

    if (ok && aad && aadLen > 0) {
        int aadOut = 0;
        ok = EVP_DecryptUpdate(ctx, nullptr, &aadOut, aad, static_cast<int>(aadLen)) == 1;
    }

    if (ok && ciphertextLen > 0) {
        ok = EVP_DecryptUpdate(ctx, plaintextOut.data(), &outLen, ciphertext, static_cast<int>(ciphertextLen)) == 1;
    }

    if (ok) {
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, const_cast<uint8_t*>(tag)) == 1
          && EVP_DecryptFinal_ex(ctx, plaintextOut.data() + outLen, &finalLen) == 1;
    }

    EVP_CIPHER_CTX_free(ctx);

    if (!ok || static_cast<size_t>(outLen + finalLen) != ciphertextLen) {
        plaintextOut.wipe();
        throw std::runtime_error("AES-256-GCM authentication failed: integrity violation or wrong key");
    }
#endif
}

#ifdef _WIN32
void CryptoEngine::sha256File(const std::wstring& filePath, uint8_t outDigest[32]) {
    std::ifstream in(filePath, std::ios::binary);
    if (!in) {
        throw std::runtime_error("Unable to open binary for SHA-256 verification");
    }

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0 || !hAlg) {
        throw std::runtime_error("SHA-256 provider init failed");
    }

    if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) < 0 || !hHash) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        throw std::runtime_error("SHA-256 hash handle creation failed");
    }

    std::vector<uint8_t> chunk(64 * 1024);
    while (in) {
        in.read(reinterpret_cast<char*>(chunk.data()), static_cast<std::streamsize>(chunk.size()));
        std::streamsize got = in.gcount();
        if (got > 0) {
            if (BCryptHashData(hHash, chunk.data(), static_cast<ULONG>(got), 0) < 0) {
                BCryptDestroyHash(hHash);
                BCryptCloseAlgorithmProvider(hAlg, 0);
                throw std::runtime_error("SHA-256 stream hashing failed");
            }
        }
    }

    NTSTATUS st = BCryptFinishHash(hHash, outDigest, 32, 0);
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    if (st < 0) {
        throw std::runtime_error("SHA-256 finalization failed");
    }
}
#else
void CryptoEngine::sha256File(const std::string& filePath, uint8_t outDigest[32]) {
    std::ifstream in(filePath, std::ios::binary);
    if (!in) {
        throw std::runtime_error("Unable to open binary for SHA-256 verification");
    }

    EVP_MD_CTX* mdCtx = EVP_MD_CTX_new();
    if (!mdCtx || EVP_DigestInit_ex(mdCtx, EVP_sha256(), nullptr) != 1) {
        if (mdCtx) EVP_MD_CTX_free(mdCtx);
        throw std::runtime_error("OpenSSL SHA-256 init failed");
    }

    std::vector<uint8_t> chunk(64 * 1024);
    while (in) {
        in.read(reinterpret_cast<char*>(chunk.data()), static_cast<std::streamsize>(chunk.size()));
        std::streamsize got = in.gcount();
        if (got > 0) {
            if (EVP_DigestUpdate(mdCtx, chunk.data(), static_cast<size_t>(got)) != 1) {
                EVP_MD_CTX_free(mdCtx);
                throw std::runtime_error("OpenSSL SHA-256 update failed");
            }
        }
    }

    unsigned int digestLen = 0;
    int ok = EVP_DigestFinal_ex(mdCtx, outDigest, &digestLen);
    EVP_MD_CTX_free(mdCtx);
    if (ok != 1 || digestLen != 32) {
        throw std::runtime_error("OpenSSL SHA-256 finalization failed");
    }
}
#endif

bool CryptoEngine::constantTimeEquals(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

void CryptoEngine::randomBytes(uint8_t* out, size_t len) {
    if (len == 0) {
        return;
    }
#ifdef _WIN32
    NTSTATUS status = BCryptGenRandom(
        nullptr,
        out,
        static_cast<ULONG>(len),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG
    );
    if (status < 0) {
        throw std::runtime_error("CSPRNG failure");
    }
#else
    if (RAND_bytes(out, static_cast<int>(len)) != 1) {
        throw std::runtime_error("OpenSSL RAND_bytes failure");
    }
#endif
}

void CryptoEngine::destroyKeys() {
    initialized_ = false;
#ifdef _WIN32
    if (hAesAlg_) {
        BCryptCloseAlgorithmProvider(hAesAlg_, 0);
        hAesAlg_ = nullptr;
    }
    if (lockedKeyPage_) {
        p4j::secureZero(lockedKeyPage_, 4096);
        VirtualUnlock(lockedKeyPage_, 4096);
        VirtualFree(lockedKeyPage_, 0, MEM_RELEASE);
        lockedKeyPage_ = nullptr;
    }
#else
    if (lockedKeyPage_) {
        p4j::secureZero(lockedKeyPage_, 4096);
        munlock(lockedKeyPage_, 4096);
        munmap(lockedKeyPage_, 4096);
        lockedKeyPage_ = nullptr;
    }
#endif
}

} // namespace p4j
