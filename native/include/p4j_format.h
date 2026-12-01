#pragma once

#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

namespace p4j {

constexpr uint8_t P4JX_MAGIC[4] = {'P', '4', 'J', 'X'};
constexpr uint8_t P4JK_MAGIC[4] = {'P', '4', 'J', 'K'};
constexpr uint8_t P4JT_MAGIC[4] = {'P', '4', 'J', 'T'};

constexpr uint16_t P4JX_VERSION = 2;
constexpr uint16_t FLAG_ANTIDEBUG = 0x0001;
constexpr uint16_t FLAG_METHOD_HOLLOWING = 0x0002;
constexpr uint16_t FLAG_PINNED_JVM = 0x0004;
constexpr uint16_t FLAG_EMBEDDED_KEY = 0x0008;

constexpr size_t OUTER_HEADER_SIZE = 60;
constexpr size_t GCM_IV_SIZE = 12;
constexpr size_t GCM_TAG_SIZE = 16;
constexpr size_t SHA256_SIZE = 32;
constexpr size_t HOLLOW_ATTR_TOTAL_REPLACE_LEN = 4 + 14; // u4 attr_len (14) + 14-byte hollow Code body
constexpr size_t P4JT_TOKEN_SIZE = 28;

struct EncryptedSliceMeta {
    uint8_t iv[GCM_IV_SIZE];
    uint8_t tag[GCM_TAG_SIZE];
    uint64_t blobOffset;
    uint32_t blobLength;
};

struct ClassRecord {
    std::string internalName;
    EncryptedSliceMeta slice;
};

struct MethodVaultRecord {
    std::string ownerInternalName;
    std::string methodName;
    std::string methodDesc;
    uint32_t hollowAttrLenOffset;
    EncryptedSliceMeta slice;
};

struct ResourceRecord {
    std::string path;
    EncryptedSliceMeta slice;
};

class BigEndianReader {
public:
    BigEndianReader(const uint8_t* data, size_t size)
        : data_(data), size_(size), pos_(0) {}

    size_t position() const { return pos_; }
    size_t remaining() const { return size_ - pos_; }

    void require(size_t bytes) const {
        if (bytes > remaining()) {
            throw std::runtime_error("Corrupt or truncated P4JX stream");
        }
    }

    uint8_t readU8() {
        require(1);
        return data_[pos_++];
    }

    uint16_t readU16() {
        require(2);
        uint16_t v = (static_cast<uint16_t>(data_[pos_]) << 8) |
                     static_cast<uint16_t>(data_[pos_ + 1]);
        pos_ += 2;
        return v;
    }

    uint32_t readU32() {
        require(4);
        uint32_t v = (static_cast<uint32_t>(data_[pos_]) << 24) |
                     (static_cast<uint32_t>(data_[pos_ + 1]) << 16) |
                     (static_cast<uint32_t>(data_[pos_ + 2]) << 8) |
                     static_cast<uint32_t>(data_[pos_ + 3]);
        pos_ += 4;
        return v;
    }

    uint64_t readU64() {
        uint64_t hi = readU32();
        uint64_t lo = readU32();
        return (hi << 32) | lo;
    }

    void readBytes(uint8_t* out, size_t len) {
        require(len);
        if (len > 0) {
            std::memcpy(out, data_ + pos_, len);
            pos_ += len;
        }
    }

    std::string readUtf8() {
        uint16_t len = readU16();
        require(len);
        std::string s(reinterpret_cast<const char*>(data_ + pos_), len);
        pos_ += len;
        return s;
    }

private:
    const uint8_t* data_;
    size_t size_;
    size_t pos_;
};

} // namespace p4j
