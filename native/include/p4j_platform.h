#pragma once

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#define P4J_EXPORT __declspec(dllexport)
#else
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <unistd.h>
#define P4J_EXPORT __attribute__((visibility("default")))
#endif

#include <chrono>
#include <cstdint>
#include <string>
#include <thread>

namespace p4j {

inline void secureZero(void* ptr, size_t len) {
    if (!ptr || len == 0) {
        return;
    }
#ifdef _WIN32
    SecureZeroMemory(ptr, len);
#elif defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))
    explicit_bzero(ptr, len);
#else
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (len--) {
        *p++ = 0;
    }
#endif
}

inline void sleepMs(uint32_t ms) {
    std::this_thread::sleep_for(std::chrono::milliseconds(ms));
}

inline uint64_t getTickMs() {
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000ULL);
#endif
}

[[noreturn]] inline void abortProcess() {
#ifdef _WIN32
    TerminateProcess(GetCurrentProcess(), 0xC0000409);
    ExitProcess(0xC0000409);
#else
    _exit(134);
#endif
}

inline bool getEnvVar(const char* name, std::string& outVal) {
#ifdef _WIN32
    char buf[4096] = {0};
    DWORD len = GetEnvironmentVariableA(name, buf, sizeof(buf) - 1);
    if (len > 0 && len < sizeof(buf)) {
        outVal.assign(buf, len);
        secureZero(buf, sizeof(buf));
        return true;
    }
    secureZero(buf, sizeof(buf));
    return false;
#else
    const char* val = std::getenv(name);
    if (val && val[0] != '\0') {
        outVal = val;
        return true;
    }
    return false;
#endif
}

inline void unsetEnvVar(const char* name) {
#ifdef _WIN32
    SetEnvironmentVariableA(name, nullptr);
    _putenv_s(name, "");
#else
    unsetenv(name);
#endif
}

} // namespace p4j
