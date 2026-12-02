#include "p4j_antidebug.h"
#include "p4j_crypto.h"
#include "p4j_obfuscate.h"
#include "p4j_platform.h"

#include <jni.h>

#ifndef _WIN32
#include <dlfcn.h>
#include <limits.h>
#include <unistd.h>
#endif

#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

using CreateJavaVM_t = jint(JNICALL*)(JavaVM**, void**, void*);
using LaunchProtectedMain_t = int (*)(JNIEnv*, int, char**);

fs::path getExecutableDir() {
#ifdef _WIN32
    wchar_t buf[MAX_PATH * 4] = {0};
    DWORD len = GetModuleFileNameW(nullptr, buf, static_cast<DWORD>(std::size(buf) - 1));
    return fs::path(std::wstring(buf, len)).parent_path();
#else
    char buf[PATH_MAX] = {0};
    ssize_t len = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (len > 0) {
        return fs::path(std::string(buf, static_cast<size_t>(len))).parent_path();
    }
    return fs::current_path();
#endif
}

fs::path locateJvmBinary(const fs::path& exeDir) {
#ifdef _WIN32
    const fs::path rel = fs::path("bin") / "server" / "jvm.dll";
    const char* envVars[] = {"P4J_JAVA_HOME", "JAVA_HOME"};
    const fs::path roots[] = {
        L"C:\\Program Files\\Eclipse Adoptium",
        L"C:\\Program Files\\Java"
    };
#else
    const fs::path rel = fs::path("lib") / "server" / "libjvm.so";
    const char* envVars[] = {"P4J_JAVA_HOME", "JAVA_HOME"};
    const fs::path roots[] = {
        "/usr/lib/jvm",
        "/opt/java"
    };
#endif

    fs::path bundled = exeDir / "runtime" / rel;
    if (fs::exists(bundled)) {
        return bundled;
    }

    for (const char* varName : envVars) {
        std::string val;
        if (p4j::getEnvVar(varName, val)) {
            fs::path candidate = fs::path(val) / rel;
            if (fs::exists(candidate)) {
                return candidate;
            }
        }
    }

    for (const auto& root : roots) {
        std::error_code ec;
        if (fs::exists(root, ec)) {
            for (const auto& entry : fs::directory_iterator(root, ec)) {
                if (entry.is_directory()) {
                    fs::path candidate = entry.path() / rel;
                    if (fs::exists(candidate, ec)) {
                        return candidate;
                    }
                }
            }
        }
    }

    return {};
}

} // namespace

int main(int argc, char** argv) {
    // 1. Scrub & verify environment variables BEFORE loading JVM
    std::string violation;
    if (!p4j::AntiDebugGuard::verifyAndScrubEnvironment(violation)) {
        std::cerr << P4J_OBF("[P4J-SECURITY] Startup blocked: ") << violation << "\n";
        return 90;
    }

    fs::path exeDir = getExecutableDir();
    fs::path archivePath = exeDir / "app.p4jx";
    fs::path keyPath;
    fs::path jvmOverridePath;
    fs::path sdkJarPath = exeDir / "p4j-sdk.jar";
#ifdef _WIN32
    fs::path agentLibPath = exeDir / "p4j_core.dll";
#else
    fs::path agentLibPath = exeDir / "libp4j_core.so";
#endif

    std::vector<std::string> userJvmOpts;
    std::vector<char*> appArgs;

    bool passThrough = false;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (passThrough) {
            appArgs.push_back(argv[i]);
            continue;
        }
        if (arg == "--") {
            passThrough = true;
            continue;
        }
        if (arg == "--archive" && i + 1 < argc) {
            archivePath = fs::path(argv[++i]);
            continue;
        }
        if (arg == "--key" && i + 1 < argc) {
            keyPath = fs::path(argv[++i]);
            continue;
        }
        if (arg == "--jvm-dll" && i + 1 < argc) {
            jvmOverridePath = fs::path(argv[++i]);
            continue;
        }
        if (arg.rfind("-J", 0) == 0 && arg.size() > 2) {
            std::string jvmOpt = arg.substr(2);
            if (!p4j::AntiDebugGuard::validateUserJvmOption(jvmOpt, violation)) {
                std::cerr << P4J_OBF("[P4J-SECURITY] Startup blocked: ") << violation << "\n";
                return 91;
            }
            userJvmOpts.push_back(jvmOpt);
            continue;
        }
        if (!p4j::AntiDebugGuard::validateUserJvmOption(arg, violation)) {
            std::cerr << P4J_OBF("[P4J-SECURITY] Startup blocked: ") << violation << "\n";
            return 91;
        }
        appArgs.push_back(argv[i]);
    }

    if (!fs::exists(agentLibPath) || !fs::exists(sdkJarPath) || !fs::exists(archivePath)) {
        std::cerr << P4J_OBF("[P4J-FATAL] Missing required runtime components in distribution directory.\n");
        return 2;
    }

    fs::path jvmBinPath = jvmOverridePath.empty() ? locateJvmBinary(exeDir) : jvmOverridePath;
    if (jvmBinPath.empty() || !fs::exists(jvmBinPath)) {
        std::cerr << P4J_OBF("[P4J-FATAL] Could not locate JVM shared library.\n");
        return 3;
    }

    // 2. Cryptographic SHA-256 verification of jvm.dll / libjvm.so BEFORE dynamic load!
    uint8_t expectedJvmHash[32] = {0};
    if (p4j::unmaskPinnedJvmSha256(expectedJvmHash)) {
        uint8_t actualJvmHash[32] = {0};
        try {
#ifdef _WIN32
            p4j::CryptoEngine::sha256File(jvmBinPath.wstring(), actualJvmHash);
#else
            p4j::CryptoEngine::sha256File(jvmBinPath.string(), actualJvmHash);
#endif
        } catch (const std::exception& ex) {
            std::cerr << P4J_OBF("[P4J-SECURITY] Failed hashing JVM binary: ") << ex.what() << "\n";
            return 93;
        }
        if (!p4j::CryptoEngine::constantTimeEquals(expectedJvmHash, actualJvmHash, 32)) {
            std::cerr << P4J_OBF("[P4J-SECURITY] Startup blocked: jvm.dll SHA-256 integrity mismatch (tampered or unauthorized JVM binary)!\n");
            return 93;
        }
    }

#ifdef _WIN32
    fs::path jdkBinDir = jvmBinPath.parent_path().parent_path();
    SetDllDirectoryW(jdkBinDir.wstring().c_str());

    HMODULE hJvm = LoadLibraryW(jvmBinPath.wstring().c_str());
    if (!hJvm) {
        std::cerr << P4J_OBF("[P4J-FATAL] LoadLibraryW failed for jvm.dll.\n");
        return 4;
    }

    std::string createVmSym = P4J_OBF("JNI_CreateJavaVM");
    auto createJavaVM = reinterpret_cast<CreateJavaVM_t>(GetProcAddress(hJvm, createVmSym.c_str()));
#else
    void* hJvm = dlopen(jvmBinPath.c_str(), RTLD_NOW | RTLD_GLOBAL);
    if (!hJvm) {
        std::cerr << P4J_OBF("[P4J-FATAL] dlopen failed for libjvm.so: ") << dlerror() << "\n";
        return 4;
    }

    std::string createVmSym = P4J_OBF("JNI_CreateJavaVM");
    auto createJavaVM = reinterpret_cast<CreateJavaVM_t>(dlsym(hJvm, createVmSym.c_str()));
#endif

    if (!createJavaVM) {
        return 4;
    }

    std::string resolvedKeyArg = keyPath.empty() ? "" : fs::absolute(keyPath).string();
    std::string absArchive = fs::absolute(archivePath).string();
    std::string optAgent = P4J_OBF("-agentpath:") + fs::absolute(agentLibPath).string() + "=" +
                           absArchive + "|" + resolvedKeyArg;
    std::string optClassPath = P4J_OBF("-Djava.class.path=") + fs::absolute(sdkJarPath).string();
    std::string optArchiveProp = P4J_OBF("-Dp4j.archive.path=") + absArchive;
    std::string optDisableAttach = P4J_OBF("-XX:+DisableAttachMechanism");
    std::string optAddExports = P4J_OBF("--add-exports=java.base/sun.net.www.protocol.jar=ALL-UNNAMED");
    std::string optAddOpens = P4J_OBF("--add-opens=java.base/java.net=ALL-UNNAMED");

    std::vector<std::string> allOpts;
    allOpts.push_back(optDisableAttach);
    allOpts.push_back(optAddExports);
    allOpts.push_back(optAddOpens);
    allOpts.push_back(optClassPath);
    allOpts.push_back(optArchiveProp);
    allOpts.push_back(optAgent);
    for (const auto& uo : userJvmOpts) {
        allOpts.push_back(uo);
    }

    std::vector<JavaVMOption> vmOptions(allOpts.size());
    for (size_t i = 0; i < allOpts.size(); ++i) {
        vmOptions[i].optionString = const_cast<char*>(allOpts[i].c_str());
        vmOptions[i].extraInfo = nullptr;
    }

    JavaVMInitArgs vmArgs{};
    vmArgs.version = JNI_VERSION_10;
    vmArgs.nOptions = static_cast<jint>(vmOptions.size());
    vmArgs.options = vmOptions.data();
    vmArgs.ignoreUnrecognized = JNI_FALSE;

    JavaVM* jvm = nullptr;
    JNIEnv* env = nullptr;
    jint res = createJavaVM(&jvm, reinterpret_cast<void**>(&env), &vmArgs);
    if (res != JNI_OK || !jvm || !env) {
        return 92;
    }

    std::string launchSym = P4J_OBF("P4J_LaunchProtectedMain");
#ifdef _WIN32
    HMODULE hCore = GetModuleHandleW(L"p4j_core.dll");
    if (!hCore) {
        jvm->DestroyJavaVM();
        return 5;
    }
    auto launchMain = reinterpret_cast<LaunchProtectedMain_t>(
        GetProcAddress(hCore, launchSym.c_str())
    );
#else
    void* hCore = dlopen(fs::absolute(agentLibPath).c_str(), RTLD_NOLOAD | RTLD_NOW);
    if (!hCore) {
        jvm->DestroyJavaVM();
        return 5;
    }
    auto launchMain = reinterpret_cast<LaunchProtectedMain_t>(
        dlsym(hCore, launchSym.c_str())
    );
#endif

    if (!launchMain) {
        jvm->DestroyJavaVM();
        return 5;
    }

    int exitCode = launchMain(env, static_cast<int>(appArgs.size()), appArgs.data());
    jvm->DestroyJavaVM();
    return exitCode;
}
