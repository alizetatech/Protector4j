#include "p4j_antidebug.h"
#include "p4j_crypto.h"
#include "p4j_format.h"
#include "p4j_obfuscate.h"
#include "p4j_platform.h"

#include <jni.h>
#include <jvmti.h>

#ifndef _WIN32
#include <dlfcn.h>
#include <link.h>
#endif

#include <algorithm>
#include <atomic>
#include <fstream>
#include <iostream>
#include <mutex>
#include <thread>
#include <unordered_map>

namespace {

constexpr uint64_t EPHEMERAL_LEASE_MS = 60;

struct ClassRuntimeState {
    jclass globalRef = nullptr;
};

struct ActiveVault {
    JavaVM* jvm = nullptr;
    uint16_t flags = 0;
    std::string mainClass;

    std::vector<p4j::ClassRecord> classes;
    std::unordered_map<std::string, size_t> classByName;
    std::unordered_map<std::string, ClassRuntimeState> classRuntime;

    std::vector<p4j::MethodVaultRecord> methods;
    std::unordered_map<std::string, size_t> methodByKey;
    std::unordered_map<std::string, std::vector<size_t>> methodsByClass;
    std::vector<uint32_t> activeCallers;
    std::vector<uint8_t> materialized;
    std::vector<uint64_t> lastExitTickMs;

    std::vector<p4j::ResourceRecord> resources;
    std::unordered_map<std::string, std::vector<size_t>> resourcesByPath;

    std::vector<uint8_t> encryptedBlobArena;
    p4j::CryptoEngine crypto;

    uint8_t sessionTokenSecret[16] = {0};
    std::mutex redefineMutex;
    std::atomic<long long> remaskCount{0};
    std::atomic<bool> shuttingDown{false};
    bool syncRemaskMode = false;
    bool active = false;
};

ActiveVault g_vault;
jvmtiEnv* g_jvmti = nullptr;
thread_local bool t_authorizedRedefineInProgress = false;

bool hexToBytes32(const std::string& hex, uint8_t out[32]) {
    if (hex.size() != 64) {
        return false;
    }
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < 32; ++i) {
        int hi = nibble(hex[i * 2]);
        int lo = nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

std::vector<uint8_t> readAllBytes(const std::string& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) {
        throw std::runtime_error("Cannot open file: " + path);
    }
    std::streamsize sz = in.tellg();
    if (sz < 0) {
        throw std::runtime_error("Failed reading file size: " + path);
    }
    in.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    if (sz > 0 && !in.read(reinterpret_cast<char*>(buf.data()), sz)) {
        throw std::runtime_error("Failed reading file contents: " + path);
    }
    return buf;
}

void verifyLoadedJvmIntegrity(const uint8_t expectedSha256[32]) {
#ifdef _WIN32
    HMODULE hJvm = GetModuleHandleW(L"jvm.dll");
    if (!hJvm) {
        throw std::runtime_error("Loaded jvm.dll module handle not found");
    }
    wchar_t modPath[MAX_PATH * 4] = {0};
    DWORD len = GetModuleFileNameW(hJvm, modPath, static_cast<DWORD>(std::size(modPath) - 1));
    if (len == 0) {
        throw std::runtime_error("GetModuleFileNameW failed for jvm.dll");
    }
    uint8_t actualSha256[32] = {0};
    p4j::CryptoEngine::sha256File(std::wstring(modPath, len), actualSha256);
#else
    std::string libJvmPath;
    dl_iterate_phdr([](struct dl_phdr_info* info, size_t, void* data) -> int {
        if (info->dlpi_name && std::string(info->dlpi_name).find("libjvm.so") != std::string::npos) {
            *static_cast<std::string*>(data) = info->dlpi_name;
            return 1;
        }
        return 0;
    }, &libJvmPath);
    if (libJvmPath.empty()) {
        throw std::runtime_error("Loaded libjvm.so path not found");
    }
    uint8_t actualSha256[32] = {0};
    p4j::CryptoEngine::sha256File(libJvmPath, actualSha256);
#endif
    if (!p4j::CryptoEngine::constantTimeEquals(expectedSha256, actualSha256, 32)) {
        throw std::runtime_error("JVM integrity violation: loaded JVM SHA-256 mismatch");
    }
}

void decryptSliceFromArena(
    const p4j::EncryptedSliceMeta& slice,
    const std::string& aadStr,
    p4j::SecureBuffer& outPlain
) {
    uint64_t endPos = slice.blobOffset + static_cast<uint64_t>(slice.blobLength);
    if (endPos > g_vault.encryptedBlobArena.size()) {
        throw std::runtime_error("Encrypted slice out of bounds in Blob Arena");
    }
    const uint8_t* cipherPtr = g_vault.encryptedBlobArena.data() + slice.blobOffset;
    g_vault.crypto.decryptAes256Gcm(
        cipherPtr,
        slice.blobLength,
        slice.iv,
        slice.tag,
        reinterpret_cast<const uint8_t*>(aadStr.data()),
        aadStr.size(),
        outPlain
    );
}

void loadAndAuthenticateContainer(const std::string& p4jxPath, const std::string& keyPath) {
    std::ifstream in(p4jxPath, std::ios::binary | std::ios::ate);
    if (!in) {
        throw std::runtime_error("Cannot open container: " + p4jxPath);
    }
    std::streamsize totalFileSize = in.tellg();
    const size_t minHeaderBytes = p4j::OUTER_HEADER_SIZE + p4j::GCM_IV_SIZE + p4j::GCM_TAG_SIZE + 4;
    if (totalFileSize < static_cast<std::streamsize>(minHeaderBytes)) {
        throw std::runtime_error("File too small to be a valid .p4jx container");
    }

    in.seekg(0, std::ios::beg);
    uint8_t preamble[minHeaderBytes];
    if (!in.read(reinterpret_cast<char*>(preamble), static_cast<std::streamsize>(minHeaderBytes))) {
        throw std::runtime_error("Failed reading P4JX preamble");
    }

    p4j::BigEndianReader preReader(preamble, minHeaderBytes);
    uint8_t magic[4];
    preReader.readBytes(magic, 4);
    if (std::memcmp(magic, p4j::P4JX_MAGIC, 4) != 0) {
        throw std::runtime_error("Invalid P4JX magic header");
    }

    uint16_t version = preReader.readU16();
    if (version != 1 && version != p4j::P4JX_VERSION) {
        throw std::runtime_error("Unsupported P4JX container version");
    }

    g_vault.flags = preReader.readU16();
    if ((g_vault.flags & p4j::FLAG_ANTIDEBUG) != 0) {
        if (p4j::AntiDebugGuard::isNativeDebuggerAttached()) {
            throw std::runtime_error("Native debugger detected on protected P4JX container");
        }
        p4j::AntiDebugGuard::startWatchdogThread();
    }

    uint8_t salt[16];
    uint8_t shareA[32];
    preReader.readBytes(salt, 16);
    uint32_t iterations = preReader.readU32();
    preReader.readBytes(shareA, 32);

    uint8_t shareB[32] = {0};
    std::string envKeyName = P4J_OBF("P4J_SECRET_KEY");
    std::string envHex;
    if (p4j::getEnvVar(envKeyName.c_str(), envHex)) {
        bool ok = hexToBytes32(envHex, shareB);
        p4j::secureZero(envHex.data(), envHex.size());
        if (!ok) {
            throw std::runtime_error("P4J_SECRET_KEY must be 64 hex characters");
        }
    } else if ((g_vault.flags & p4j::FLAG_EMBEDDED_KEY) != 0) {
        p4j::unmaskEmbeddedShareB(shareB);
    } else {
        std::vector<uint8_t> keyFile = readAllBytes(keyPath);
        if (keyFile.size() != 36 || std::memcmp(keyFile.data(), p4j::P4JK_MAGIC, 4) != 0) {
            throw std::runtime_error("Invalid or missing .p4jk key share file");
        }
        std::memcpy(shareB, keyFile.data() + 4, 32);
        p4j::secureZero(keyFile.data(), keyFile.size());
    }

    g_vault.crypto.initializeFromShares(shareA, shareB, salt, iterations);
    p4j::secureZero(shareA, sizeof(shareA));
    p4j::secureZero(shareB, sizeof(shareB));

    uint8_t indexIv[p4j::GCM_IV_SIZE];
    uint8_t indexTag[p4j::GCM_TAG_SIZE];
    preReader.readBytes(indexIv, p4j::GCM_IV_SIZE);
    preReader.readBytes(indexTag, p4j::GCM_TAG_SIZE);
    uint32_t indexCipherLen = preReader.readU32();

    size_t arenaStart = minHeaderBytes + static_cast<size_t>(indexCipherLen);
    if (arenaStart > static_cast<size_t>(totalFileSize)) {
        throw std::runtime_error("Truncated P4JX index payload");
    }

    std::vector<uint8_t> indexCipherBuf(indexCipherLen);
    if (indexCipherLen > 0 &&
        !in.read(reinterpret_cast<char*>(indexCipherBuf.data()), static_cast<std::streamsize>(indexCipherLen))) {
        throw std::runtime_error("Failed reading P4JX encrypted index");
    }

    p4j::SecureBuffer indexPlain;
    g_vault.crypto.decryptAes256Gcm(
        indexCipherBuf.data(),
        indexCipherLen,
        indexIv,
        indexTag,
        preamble,
        p4j::OUTER_HEADER_SIZE,
        indexPlain
    );
    indexCipherBuf.clear();
    indexCipherBuf.shrink_to_fit();

    size_t arenaSize = static_cast<size_t>(totalFileSize) - arenaStart;
    g_vault.encryptedBlobArena.resize(arenaSize);
    if (arenaSize > 0 &&
        !in.read(reinterpret_cast<char*>(g_vault.encryptedBlobArena.data()), static_cast<std::streamsize>(arenaSize))) {
        throw std::runtime_error("Failed reading P4JX encrypted blob arena");
    }
    in.close();

    p4j::BigEndianReader idxReader(indexPlain.data(), indexPlain.size());
    g_vault.mainClass = idxReader.readUtf8();

    if (version >= 2) {
        uint8_t hasPinnedJvm = idxReader.readU8();
        if (hasPinnedJvm == 1) {
            uint8_t expectedJvmSha[32];
            idxReader.readBytes(expectedJvmSha, 32);
            verifyLoadedJvmIntegrity(expectedJvmSha);
        }
    }

    uint32_t classCount = idxReader.readU32();
    g_vault.classes.reserve(classCount);
    for (uint32_t i = 0; i < classCount; ++i) {
        p4j::ClassRecord rec;
        rec.internalName = idxReader.readUtf8();
        idxReader.readBytes(rec.slice.iv, p4j::GCM_IV_SIZE);
        idxReader.readBytes(rec.slice.tag, p4j::GCM_TAG_SIZE);
        rec.slice.blobOffset = idxReader.readU64();
        rec.slice.blobLength = idxReader.readU32();
        g_vault.classByName[rec.internalName] = g_vault.classes.size();
        g_vault.classes.push_back(std::move(rec));
    }

    uint32_t methodCount = idxReader.readU32();
    g_vault.methods.reserve(methodCount);
    g_vault.activeCallers.assign(methodCount, 0);
    g_vault.materialized.assign(methodCount, 0);
    g_vault.lastExitTickMs.assign(methodCount, 0);
    for (uint32_t i = 0; i < methodCount; ++i) {
        p4j::MethodVaultRecord mrec;
        mrec.ownerInternalName = idxReader.readUtf8();
        mrec.methodName = idxReader.readUtf8();
        mrec.methodDesc = idxReader.readUtf8();
        mrec.hollowAttrLenOffset = idxReader.readU32();
        idxReader.readBytes(mrec.slice.iv, p4j::GCM_IV_SIZE);
        idxReader.readBytes(mrec.slice.tag, p4j::GCM_TAG_SIZE);
        mrec.slice.blobOffset = idxReader.readU64();
        mrec.slice.blobLength = idxReader.readU32();

        size_t mIdx = g_vault.methods.size();
        std::string key = mrec.ownerInternalName + "#" + mrec.methodName + mrec.methodDesc;
        g_vault.methodByKey[key] = mIdx;
        g_vault.methodsByClass[mrec.ownerInternalName].push_back(mIdx);
        g_vault.methods.push_back(std::move(mrec));
    }

    uint32_t resourceCount = idxReader.readU32();
    g_vault.resources.reserve(resourceCount);
    for (uint32_t i = 0; i < resourceCount; ++i) {
        p4j::ResourceRecord rrec;
        rrec.path = idxReader.readUtf8();
        idxReader.readBytes(rrec.slice.iv, p4j::GCM_IV_SIZE);
        idxReader.readBytes(rrec.slice.tag, p4j::GCM_TAG_SIZE);
        rrec.slice.blobOffset = idxReader.readU64();
        rrec.slice.blobLength = idxReader.readU32();
        g_vault.resourcesByPath[rrec.path].push_back(g_vault.resources.size());
        g_vault.resources.push_back(std::move(rrec));
    }

    indexPlain.wipe();

    std::string syncModeVal;
    if (p4j::getEnvVar("P4J_SYNC_REMASK", syncModeVal) && !syncModeVal.empty() && syncModeVal[0] == '1') {
        g_vault.syncRemaskMode = true;
    }

    p4j::CryptoEngine::randomBytes(g_vault.sessionTokenSecret, sizeof(g_vault.sessionTokenSecret));
    g_vault.active = true;
}

std::string jstringToUtf8(JNIEnv* env, jstring jstr) {
    if (!jstr) return {};
    const char* chars = env->GetStringUTFChars(jstr, nullptr);
    if (!chars) return {};
    std::string res(chars);
    env->ReleaseStringUTFChars(jstr, chars);
    return res;
}

void throwJavaSecurityException(JNIEnv* env, const std::string& msg) {
    jclass exCls = env->FindClass(P4J_OBF("java/lang/SecurityException").c_str());
    if (exCls) {
        env->ThrowNew(exCls, msg.c_str());
    }
}

bool rebuildAndRedefineClassLocked(JNIEnv* env, jclass targetClass, const std::string& internalClassName) {
    auto clsIt = g_vault.classByName.find(internalClassName);
    if (clsIt == g_vault.classByName.end() || !targetClass) {
        return false;
    }

    const p4j::ClassRecord& clsRec = g_vault.classes[clsIt->second];
    p4j::SecureBuffer hollowSkeleton;
    decryptSliceFromArena(clsRec.slice, P4J_OBF("P4JX-CLS:") + clsRec.internalName, hollowSkeleton);

    std::vector<size_t> activeMethodIndices;
    auto mListIt = g_vault.methodsByClass.find(internalClassName);
    if (mListIt != g_vault.methodsByClass.end()) {
        for (size_t mIdx : mListIt->second) {
            if (g_vault.materialized[mIdx] != 0) {
                activeMethodIndices.push_back(mIdx);
            }
        }
    }

    std::sort(activeMethodIndices.begin(), activeMethodIndices.end(), [](size_t a, size_t b) {
        return g_vault.methods[a].hollowAttrLenOffset < g_vault.methods[b].hollowAttrLenOffset;
    });

    std::vector<uint8_t> assembled;
    assembled.reserve(hollowSkeleton.size() + 4096);

    const std::string mtdPrefix = P4J_OBF("P4JX-MTD:");
    size_t cursor = 0;
    for (size_t mIdx : activeMethodIndices) {
        const p4j::MethodVaultRecord& mrec = g_vault.methods[mIdx];
        if (mrec.hollowAttrLenOffset < cursor ||
            mrec.hollowAttrLenOffset + p4j::HOLLOW_ATTR_TOTAL_REPLACE_LEN > hollowSkeleton.size()) {
            p4j::secureZero(assembled.data(), assembled.size());
            return false;
        }

        assembled.insert(
            assembled.end(),
            hollowSkeleton.data() + cursor,
            hollowSkeleton.data() + mrec.hollowAttrLenOffset
        );

        p4j::SecureBuffer methodBody;
        std::string aad = mtdPrefix + mrec.ownerInternalName + "#" + mrec.methodName + mrec.methodDesc;
        decryptSliceFromArena(mrec.slice, aad, methodBody);

        uint32_t bodyLen = static_cast<uint32_t>(methodBody.size());
        assembled.push_back(static_cast<uint8_t>((bodyLen >> 24) & 0xFF));
        assembled.push_back(static_cast<uint8_t>((bodyLen >> 16) & 0xFF));
        assembled.push_back(static_cast<uint8_t>((bodyLen >> 8) & 0xFF));
        assembled.push_back(static_cast<uint8_t>(bodyLen & 0xFF));

        assembled.insert(assembled.end(), methodBody.data(), methodBody.data() + methodBody.size());
        methodBody.wipe();

        cursor = mrec.hollowAttrLenOffset + p4j::HOLLOW_ATTR_TOTAL_REPLACE_LEN;
    }

    assembled.insert(
        assembled.end(),
        hollowSkeleton.data() + cursor,
        hollowSkeleton.data() + hollowSkeleton.size()
    );
    hollowSkeleton.wipe();

    jvmtiClassDefinition def{};
    def.klass = targetClass;
    def.class_byte_count = static_cast<jint>(assembled.size());
    def.class_bytes = assembled.data();

    t_authorizedRedefineInProgress = true;
    jvmtiError err = g_jvmti->RedefineClasses(1, &def);
    t_authorizedRedefineInProgress = false;

    p4j::secureZero(assembled.data(), assembled.size());

    if (err != JVMTI_ERROR_NONE) {
        if (env) {
            throwJavaSecurityException(
                env,
                "P4J: JVMTI RedefineClasses failed (" + std::to_string(static_cast<int>(err)) + ")"
            );
        }
        return false;
    }
    return true;
}

void metaspaceScrubberLoop() {
    JNIEnv* env = nullptr;
    bool attached = false;

    while (!g_vault.shuttingDown.load(std::memory_order_relaxed)) {
        p4j::sleepMs(25);
        if (g_vault.shuttingDown.load(std::memory_order_relaxed) || !g_vault.jvm) {
            break;
        }

        uint64_t now = p4j::getTickMs();
        std::lock_guard<std::mutex> lock(g_vault.redefineMutex);
        if (g_vault.shuttingDown.load(std::memory_order_relaxed)) {
            break;
        }

        for (auto& kv : g_vault.methodsByClass) {
            const std::string& clsName = kv.first;
            const std::vector<size_t>& mIndices = kv.second;

            size_t expiredCount = 0;
            for (size_t mIdx : mIndices) {
                if (g_vault.materialized[mIdx] != 0 &&
                    g_vault.activeCallers[mIdx] == 0 &&
                    (now - g_vault.lastExitTickMs[mIdx]) >= EPHEMERAL_LEASE_MS) {
                    g_vault.materialized[mIdx] = 0;
                    expiredCount++;
                }
            }

            if (expiredCount > 0) {
                auto rtIt = g_vault.classRuntime.find(clsName);
                if (rtIt != g_vault.classRuntime.end() && rtIt->second.globalRef != nullptr) {
                    if (!attached) {
                        if (g_vault.jvm->AttachCurrentThreadAsDaemon(reinterpret_cast<void**>(&env), nullptr) == JNI_OK && env) {
                            attached = true;
                        }
                    }
                    if (attached && env) {
                        try {
                            if (rebuildAndRedefineClassLocked(nullptr, rtIt->second.globalRef, clsName)) {
                                g_vault.remaskCount.fetch_add(static_cast<long long>(expiredCount), std::memory_order_relaxed);
                            }
                        } catch (...) {
                        }
                        if (env->ExceptionCheck()) {
                            env->ExceptionClear();
                        }
                    }
                }
            }
        }
    }

    if (attached && g_vault.jvm) {
        g_vault.jvm->DetachCurrentThread();
    }
}

jbyteArray JNICALL jniMintClassToken(JNIEnv* env, jclass, jstring jInternalName) {
    std::string internalName = jstringToUtf8(env, jInternalName);
    auto it = g_vault.classByName.find(internalName);
    if (it == g_vault.classByName.end()) {
        return nullptr;
    }

    uint32_t clsIdx = static_cast<uint32_t>(it->second);

    uint8_t token[p4j::P4JT_TOKEN_SIZE];
    token[0] = 0xCA;
    token[1] = 0xFE;
    token[2] = 0xBA;
    token[3] = 0xBE;
    std::memcpy(token + 4, p4j::P4JT_MAGIC, 4);
    std::memcpy(token + 8, g_vault.sessionTokenSecret, 16);
    token[24] = static_cast<uint8_t>((clsIdx >> 24) & 0xFF);
    token[25] = static_cast<uint8_t>((clsIdx >> 16) & 0xFF);
    token[26] = static_cast<uint8_t>((clsIdx >> 8) & 0xFF);
    token[27] = static_cast<uint8_t>(clsIdx & 0xFF);

    jbyteArray arr = env->NewByteArray(static_cast<jsize>(p4j::P4JT_TOKEN_SIZE));
    if (arr) {
        env->SetByteArrayRegion(
            arr,
            0,
            static_cast<jsize>(p4j::P4JT_TOKEN_SIZE),
            reinterpret_cast<const jbyte*>(token)
        );
    }
    p4j::secureZero(token, sizeof(token));
    return arr;
}

jboolean JNICALL jniHasProtectedClass(JNIEnv* env, jclass, jstring jInternalName) {
    std::string internalName = jstringToUtf8(env, jInternalName);
    return g_vault.classByName.find(internalName) != g_vault.classByName.end() ? JNI_TRUE : JNI_FALSE;
}

jboolean JNICALL jniHasPackagePrefix(JNIEnv* env, jclass, jstring jPrefix) {
    std::string prefix = jstringToUtf8(env, jPrefix);
    while (!prefix.empty() && prefix.back() == '/') {
        prefix.pop_back();
    }
    if (prefix.empty()) {
        return g_vault.classes.empty() ? JNI_FALSE : JNI_TRUE;
    }
    std::string dirPrefix = prefix + "/";
    for (const auto& rec : g_vault.classes) {
        if (rec.internalName.rfind(dirPrefix, 0) == 0) {
            return JNI_TRUE;
        }
    }
    return JNI_FALSE;
}

jbyteArray JNICALL jniListAllClassPaths(JNIEnv* env, jclass) {
    std::string joined;
    joined.reserve(g_vault.classes.size() * 48);
    for (const auto& rec : g_vault.classes) {
        joined.append(rec.internalName);
        joined.append(".class\n");
    }
    jbyteArray arr = env->NewByteArray(static_cast<jsize>(joined.size()));
    if (arr && !joined.empty()) {
        env->SetByteArrayRegion(
            arr,
            0,
            static_cast<jsize>(joined.size()),
            reinterpret_cast<const jbyte*>(joined.data())
        );
    }
    return arr;
}

jbyteArray JNICALL jniReadClassSkeleton(JNIEnv* env, jclass, jstring jInternalName) {
    std::string internalName = jstringToUtf8(env, jInternalName);
    auto it = g_vault.classByName.find(internalName);
    if (it == g_vault.classByName.end()) {
        return nullptr;
    }

    try {
        const p4j::ClassRecord& rec = g_vault.classes[it->second];
        p4j::SecureBuffer skeleton;
        decryptSliceFromArena(rec.slice, P4J_OBF("P4JX-CLS:") + rec.internalName, skeleton);

        jbyteArray arr = env->NewByteArray(static_cast<jsize>(skeleton.size()));
        if (arr && !skeleton.empty()) {
            env->SetByteArrayRegion(
                arr,
                0,
                static_cast<jsize>(skeleton.size()),
                reinterpret_cast<const jbyte*>(skeleton.data())
            );
        }
        skeleton.wipe();
        return arr;
    } catch (const std::exception& ex) {
        throwJavaSecurityException(env, ex.what());
        return nullptr;
    }
}

jint JNICALL jniGetResourceCount(JNIEnv* env, jclass, jstring jPath) {
    std::string path = jstringToUtf8(env, jPath);
    if (!path.empty() && path[0] == '/') {
        path.erase(0, 1);
    }
    auto it = g_vault.resourcesByPath.find(path);
    if (it == g_vault.resourcesByPath.end()) {
        return 0;
    }
    return static_cast<jint>(it->second.size());
}

jbyteArray JNICALL jniReadEncryptedResourceAt(JNIEnv* env, jclass, jstring jPath, jint index) {
    std::string path = jstringToUtf8(env, jPath);
    if (!path.empty() && path[0] == '/') {
        path.erase(0, 1);
    }
    auto it = g_vault.resourcesByPath.find(path);
    if (it == g_vault.resourcesByPath.end() || index < 0 || static_cast<size_t>(index) >= it->second.size()) {
        return nullptr;
    }

    try {
        size_t resGlobalIdx = it->second[static_cast<size_t>(index)];
        const p4j::ResourceRecord& rrec = g_vault.resources[resGlobalIdx];
        p4j::SecureBuffer plain;
        decryptSliceFromArena(rrec.slice, P4J_OBF("P4JX-RES:") + rrec.path, plain);

        jbyteArray arr = env->NewByteArray(static_cast<jsize>(plain.size()));
        if (arr && !plain.empty()) {
            env->SetByteArrayRegion(
                arr,
                0,
                static_cast<jsize>(plain.size()),
                reinterpret_cast<const jbyte*>(plain.data())
            );
        }
        plain.wipe();
        return arr;
    } catch (const std::exception& ex) {
        throwJavaSecurityException(env, ex.what());
        return nullptr;
    }
}

jboolean JNICALL jniIsNativeAgentActive(JNIEnv*, jclass) {
    return g_vault.active ? JNI_TRUE : JNI_FALSE;
}

void JNICALL jniAcquireMethod(
    JNIEnv* env,
    jclass,
    jclass targetClass,
    jstring jInternalClassName,
    jstring jMethodName,
    jstring jDesc
) {
    if ((g_vault.flags & p4j::FLAG_ANTIDEBUG) != 0 && p4j::AntiDebugGuard::isNativeDebuggerAttached()) {
        g_vault.crypto.destroyKeys();
        p4j::abortProcess();
    }

    std::string clsName = jstringToUtf8(env, jInternalClassName);
    std::string mName = jstringToUtf8(env, jMethodName);
    std::string mDesc = jstringToUtf8(env, jDesc);
    std::string key = clsName + "#" + mName + mDesc;

    std::lock_guard<std::mutex> lock(g_vault.redefineMutex);
    auto it = g_vault.methodByKey.find(key);
    if (it == g_vault.methodByKey.end()) {
        throwJavaSecurityException(env, "P4J: Method missing in protected vault: " + key);
        return;
    }

    size_t idx = it->second;
    g_vault.activeCallers[idx]++;

    if (g_vault.materialized[idx] != 0) {
        return;
    }

    ClassRuntimeState& rtState = g_vault.classRuntime[clsName];
    if (rtState.globalRef == nullptr && targetClass != nullptr) {
        rtState.globalRef = static_cast<jclass>(env->NewGlobalRef(targetClass));
    }

    g_vault.materialized[idx] = 1;
    try {
        rebuildAndRedefineClassLocked(env, targetClass, clsName);
    } catch (const std::exception& ex) {
        g_vault.materialized[idx] = 0;
        g_vault.activeCallers[idx]--;
        throwJavaSecurityException(env, ex.what());
    }
}

void JNICALL jniReleaseMethod(
    JNIEnv* env,
    jclass,
    jclass targetClass,
    jstring jInternalClassName,
    jstring jMethodName,
    jstring jDesc
) {
    std::string clsName = jstringToUtf8(env, jInternalClassName);
    std::string mName = jstringToUtf8(env, jMethodName);
    std::string mDesc = jstringToUtf8(env, jDesc);
    std::string key = clsName + "#" + mName + mDesc;

    std::lock_guard<std::mutex> lock(g_vault.redefineMutex);
    auto it = g_vault.methodByKey.find(key);
    if (it == g_vault.methodByKey.end()) {
        return;
    }

    size_t idx = it->second;
    if (g_vault.activeCallers[idx] > 0) {
        g_vault.activeCallers[idx]--;
        if (g_vault.activeCallers[idx] == 0) {
            if (g_vault.syncRemaskMode) {
                g_vault.materialized[idx] = 0;
                try {
                    if (rebuildAndRedefineClassLocked(env, targetClass, clsName)) {
                        g_vault.remaskCount.fetch_add(1, std::memory_order_relaxed);
                    }
                } catch (const std::exception& ex) {
                    throwJavaSecurityException(env, ex.what());
                }
            } else {
                g_vault.lastExitTickMs[idx] = p4j::getTickMs();
            }
        }
    }
}

jlong JNICALL jniGetRemaskCount(JNIEnv*, jclass) {
    return static_cast<jlong>(g_vault.remaskCount.load(std::memory_order_relaxed));
}

void JNICALL onClassFileLoadHook(
    jvmtiEnv* jvmti_env,
    JNIEnv* /*jni_env*/,
    jclass class_being_redefined,
    jobject /*loader*/,
    const char* name,
    jobject /*protection_domain*/,
    jint class_data_len,
    const unsigned char* class_data,
    jint* new_class_data_len,
    unsigned char** new_class_data
) {
    if (!g_vault.active || !class_data) {
        return;
    }

    if (class_being_redefined != nullptr && !t_authorizedRedefineInProgress && name != nullptr) {
        auto it = g_vault.classByName.find(name);
        if (it != g_vault.classByName.end()) {
            try {
                const p4j::ClassRecord& rec = g_vault.classes[it->second];
                p4j::SecureBuffer hollow;
                decryptSliceFromArena(rec.slice, P4J_OBF("P4JX-CLS:") + rec.internalName, hollow);

                unsigned char* jvmtiBuf = nullptr;
                if (jvmti_env->Allocate(static_cast<jlong>(hollow.size()), &jvmtiBuf) == JVMTI_ERROR_NONE) {
                    std::memcpy(jvmtiBuf, hollow.data(), hollow.size());
                    *new_class_data = jvmtiBuf;
                    *new_class_data_len = static_cast<jint>(hollow.size());
                }
                hollow.wipe();
            } catch (...) {
                p4j::abortProcess();
            }
        }
        return;
    }

    if (class_being_redefined == nullptr &&
        static_cast<size_t>(class_data_len) == p4j::P4JT_TOKEN_SIZE &&
        class_data[0] == 0xCA && class_data[1] == 0xFE &&
        class_data[2] == 0xBA && class_data[3] == 0xBE &&
        std::memcmp(class_data + 4, p4j::P4JT_MAGIC, 4) == 0 &&
        p4j::CryptoEngine::constantTimeEquals(class_data + 8, g_vault.sessionTokenSecret, 16)) {

        uint32_t clsIdx = (static_cast<uint32_t>(class_data[24]) << 24) |
                          (static_cast<uint32_t>(class_data[25]) << 16) |
                          (static_cast<uint32_t>(class_data[26]) << 8) |
                          static_cast<uint32_t>(class_data[27]);

        if (clsIdx >= g_vault.classes.size()) {
            return;
        }

        try {
            const p4j::ClassRecord& rec = g_vault.classes[clsIdx];
            p4j::SecureBuffer plainSkeleton;
            decryptSliceFromArena(rec.slice, P4J_OBF("P4JX-CLS:") + rec.internalName, plainSkeleton);

            unsigned char* jvmtiBuf = nullptr;
            if (jvmti_env->Allocate(static_cast<jlong>(plainSkeleton.size()), &jvmtiBuf) == JVMTI_ERROR_NONE) {
                std::memcpy(jvmtiBuf, plainSkeleton.data(), plainSkeleton.size());
                *new_class_data = jvmtiBuf;
                *new_class_data_len = static_cast<jint>(plainSkeleton.size());
            }
            plainSkeleton.wipe();
        } catch (const std::exception& ex) {
            std::cerr << P4J_OBF("[P4J-SECURITY] Class decryption failed: ") << ex.what() << "\n";
            p4j::abortProcess();
        }
    }
}

void JNICALL onVmInit(jvmtiEnv* /*jvmti_env*/, JNIEnv* jni_env, jthread /*thread*/) {
    std::string loaderClsName = P4J_OBF("io/p4j/runtime/P4JClassLoader");
    jclass loaderCls = jni_env->FindClass(loaderClsName.c_str());
    if (!loaderCls) {
        p4j::abortProcess();
    }

    std::string mMintName = P4J_OBF("nativeMintClassToken");
    std::string mMintSig  = P4J_OBF("(Ljava/lang/String;)[B");
    std::string mHasName  = P4J_OBF("nativeHasProtectedClass");
    std::string mHasSig   = P4J_OBF("(Ljava/lang/String;)Z");
    std::string mPkgName  = P4J_OBF("nativeHasPackagePrefix");
    std::string mPkgSig   = P4J_OBF("(Ljava/lang/String;)Z");
    std::string mListName = P4J_OBF("nativeListAllClassPaths");
    std::string mListSig  = P4J_OBF("()[B");
    std::string mSkelName = P4J_OBF("nativeReadClassSkeleton");
    std::string mSkelSig  = P4J_OBF("(Ljava/lang/String;)[B");
    std::string mCntName  = P4J_OBF("nativeGetResourceCount");
    std::string mCntSig   = P4J_OBF("(Ljava/lang/String;)I");
    std::string mResName  = P4J_OBF("nativeReadEncryptedResourceAt");
    std::string mResSig   = P4J_OBF("(Ljava/lang/String;I)[B");

    JNINativeMethod loaderMethods[] = {
        {const_cast<char*>(mMintName.c_str()), const_cast<char*>(mMintSig.c_str()), reinterpret_cast<void*>(jniMintClassToken)},
        {const_cast<char*>(mHasName.c_str()),  const_cast<char*>(mHasSig.c_str()),  reinterpret_cast<void*>(jniHasProtectedClass)},
        {const_cast<char*>(mPkgName.c_str()),  const_cast<char*>(mPkgSig.c_str()),  reinterpret_cast<void*>(jniHasPackagePrefix)},
        {const_cast<char*>(mListName.c_str()), const_cast<char*>(mListSig.c_str()), reinterpret_cast<void*>(jniListAllClassPaths)},
        {const_cast<char*>(mSkelName.c_str()), const_cast<char*>(mSkelSig.c_str()), reinterpret_cast<void*>(jniReadClassSkeleton)},
        {const_cast<char*>(mCntName.c_str()),  const_cast<char*>(mCntSig.c_str()),  reinterpret_cast<void*>(jniGetResourceCount)},
        {const_cast<char*>(mResName.c_str()),  const_cast<char*>(mResSig.c_str()),  reinterpret_cast<void*>(jniReadEncryptedResourceAt)}
    };
    if (jni_env->RegisterNatives(loaderCls, loaderMethods, 7) != 0) {
        p4j::abortProcess();
    }

    std::string guardClsName = P4J_OBF("io/p4j/runtime/P4JGuard");
    jclass guardCls = jni_env->FindClass(guardClsName.c_str());
    if (!guardCls) {
        p4j::abortProcess();
    }

    std::string gActName = P4J_OBF("isNativeAgentActive");
    std::string gActSig  = P4J_OBF("()Z");
    std::string gAcqName = P4J_OBF("nativeAcquireMethod");
    std::string gAcqSig  = P4J_OBF("(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V");
    std::string gRelName = P4J_OBF("nativeReleaseMethod");
    std::string gRelSig  = P4J_OBF("(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V");
    std::string gCntName = P4J_OBF("nativeGetRemaskCount");
    std::string gCntSig  = P4J_OBF("()J");

    JNINativeMethod guardMethods[] = {
        {const_cast<char*>(gActName.c_str()), const_cast<char*>(gActSig.c_str()), reinterpret_cast<void*>(jniIsNativeAgentActive)},
        {const_cast<char*>(gAcqName.c_str()), const_cast<char*>(gAcqSig.c_str()), reinterpret_cast<void*>(jniAcquireMethod)},
        {const_cast<char*>(gRelName.c_str()), const_cast<char*>(gRelSig.c_str()), reinterpret_cast<void*>(jniReleaseMethod)},
        {const_cast<char*>(gCntName.c_str()), const_cast<char*>(gCntSig.c_str()), reinterpret_cast<void*>(jniGetRemaskCount)}
    };
    if (jni_env->RegisterNatives(guardCls, guardMethods, 4) != 0) {
        p4j::abortProcess();
    }

    if (!g_vault.syncRemaskMode) {
        std::thread(metaspaceScrubberLoop).detach();
    }
}

void JNICALL onVmDeath(jvmtiEnv* /*jvmti_env*/, JNIEnv* /*jni_env*/) {
    g_vault.shuttingDown.store(true, std::memory_order_relaxed);
}

} // namespace

extern "C" JNIEXPORT jint JNICALL Agent_OnLoad(JavaVM* vm, char* options, void* /*reserved*/) {
    if (!options || options[0] == '\0') {
        return JNI_ERR;
    }

    g_vault.jvm = vm;

    std::string optsStr(options);
    size_t sep = optsStr.find('|');
    std::string p4jxPath = (sep == std::string::npos) ? optsStr : optsStr.substr(0, sep);
    std::string keyPath  = (sep == std::string::npos) ? "" : optsStr.substr(sep + 1);

    try {
        loadAndAuthenticateContainer(p4jxPath, keyPath);
    } catch (const std::exception& ex) {
        std::cerr << P4J_OBF("[P4J-SECURITY] Container authentication failed: ") << ex.what() << "\n";
        return JNI_ERR;
    }

    if (vm->GetEnv(reinterpret_cast<void**>(&g_jvmti), JVMTI_VERSION_1_2) != JNI_OK || !g_jvmti) {
        return JNI_ERR;
    }

    jvmtiCapabilities caps{};
    caps.can_generate_all_class_hook_events = 1;
    caps.can_redefine_classes = 1;
    if (g_jvmti->AddCapabilities(&caps) != JVMTI_ERROR_NONE) {
        return JNI_ERR;
    }

    jvmtiEventCallbacks callbacks{};
    callbacks.ClassFileLoadHook = onClassFileLoadHook;
    callbacks.VMInit = onVmInit;
    callbacks.VMDeath = onVmDeath;

    if (g_jvmti->SetEventCallbacks(&callbacks, sizeof(callbacks)) != JVMTI_ERROR_NONE) {
        return JNI_ERR;
    }

    g_jvmti->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
    g_jvmti->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_VM_INIT, nullptr);
    g_jvmti->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_VM_DEATH, nullptr);

    return JNI_OK;
}

extern "C" JNIEXPORT jint JNICALL Agent_OnAttach(JavaVM*, char*, void*) {
    return JNI_ERR;
}

extern "C" P4J_EXPORT int P4J_LaunchProtectedMain(JNIEnv* env, int appArgc, char** appArgv) {
    if (!g_vault.active) {
        return 1;
    }

    jclass clClass = env->FindClass(P4J_OBF("java/lang/ClassLoader").c_str());
    jmethodID getSysLoaderMid = env->GetStaticMethodID(
        clClass,
        P4J_OBF("getSystemClassLoader").c_str(),
        P4J_OBF("()Ljava/lang/ClassLoader;").c_str()
    );
    jobject sysLoader = env->CallStaticObjectMethod(clClass, getSysLoaderMid);

    jclass p4jLoaderCls = env->FindClass(P4J_OBF("io/p4j/runtime/P4JClassLoader").c_str());
    jmethodID p4jCtor = env->GetMethodID(p4jLoaderCls, "<init>", P4J_OBF("(Ljava/lang/ClassLoader;)V").c_str());
    jobject p4jLoader = env->NewObject(p4jLoaderCls, p4jCtor, sysLoader);
    if (!p4jLoader || env->ExceptionCheck()) {
        env->ExceptionDescribe();
        return 1;
    }

    jclass threadCls = env->FindClass(P4J_OBF("java/lang/Thread").c_str());
    jmethodID curThreadMid = env->GetStaticMethodID(threadCls, "currentThread", P4J_OBF("()Ljava/lang/Thread;").c_str());
    jobject curThread = env->CallStaticObjectMethod(threadCls, curThreadMid);
    jmethodID setCtxClMid = env->GetMethodID(threadCls, "setContextClassLoader", P4J_OBF("(Ljava/lang/ClassLoader;)V").c_str());
    env->CallVoidMethod(curThread, setCtxClMid, p4jLoader);

    jmethodID loadClassMid = env->GetMethodID(p4jLoaderCls, "loadClass", P4J_OBF("(Ljava/lang/String;)Ljava/lang/Class;").c_str());
    jstring jMainName = env->NewStringUTF(g_vault.mainClass.c_str());
    jclass mainCls = static_cast<jclass>(env->CallObjectMethod(p4jLoader, loadClassMid, jMainName));
    if (!mainCls || env->ExceptionCheck()) {
        env->ExceptionDescribe();
        return 1;
    }

    jmethodID mainMid = env->GetStaticMethodID(mainCls, "main", P4J_OBF("([Ljava/lang/String;)V").c_str());
    if (!mainMid || env->ExceptionCheck()) {
        env->ExceptionDescribe();
        return 1;
    }

    jclass stringCls = env->FindClass("java/lang/String");
    jobjectArray jArgs = env->NewObjectArray(appArgc, stringCls, nullptr);
    for (int i = 0; i < appArgc; ++i) {
        jstring argStr = env->NewStringUTF(appArgv[i] ? appArgv[i] : "");
        env->SetObjectArrayElement(jArgs, i, argStr);
        env->DeleteLocalRef(argStr);
    }

    env->CallStaticVoidMethod(mainCls, mainMid, jArgs);
    if (env->ExceptionCheck()) {
        env->ExceptionDescribe();
        return 1;
    }
    return 0;
}
