#include "p4j_antidebug.h"
#include "p4j_obfuscate.h"
#include "p4j_platform.h"

#ifdef _WIN32
#include <intrin.h>
#else
#include <fstream>
#include <sys/prctl.h>
#endif

#include <algorithm>
#include <cctype>
#include <iostream>
#include <thread>
#include <vector>

namespace p4j {

namespace {

std::string toLowerAscii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

bool containsBlockedFlag(const std::string& raw, std::string& matchedToken) {
    const std::string lower = toLowerAscii(raw);

    const std::vector<std::string> patterns = {
        P4J_OBF("-javaagent"),
        P4J_OBF("-agentlib"),
        P4J_OBF("-agentpath"),
        P4J_OBF("-xrunjdwp"),
        P4J_OBF("jdwp"),
        P4J_OBF("-xdebug"),
        P4J_OBF("dumploadedclasslist"),
        P4J_OBF("unlockdiagnosticvmoptions"),
        P4J_OBF("-xbootclasspath"),
        P4J_OBF("--patch-module"),
        P4J_OBF("jvmti"),
        P4J_OBF("startflightrecording")
    };

    for (const std::string& pat : patterns) {
        if (lower.find(pat) != std::string::npos) {
            matchedToken = pat;
            return true;
        }
    }
    return false;
}

void watchdogLoop() {
    for (;;) {
        if (AntiDebugGuard::isNativeDebuggerAttached()) {
            std::cerr << P4J_OBF("\n[P4J-SECURITY] Runtime debugger detected. Aborting.\n");
            p4j::abortProcess();
        }
        p4j::sleepMs(250);
    }
}

} // namespace

bool AntiDebugGuard::isNativeDebuggerAttached() {
#ifdef _WIN32
    if (IsDebuggerPresent()) {
        return true;
    }

    BOOL remoteDebugger = FALSE;
    if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &remoteDebugger) && remoteDebugger) {
        return true;
    }

#if defined(_M_X64)
    const uint8_t* peb = reinterpret_cast<const uint8_t*>(__readgsqword(0x60));
    if (peb && peb[2] != 0) {
        return true;
    }
#endif
    return false;
#else
    // Parse TracerPid from /proc/self/status
    std::ifstream statusFile("/proc/self/status");
    std::string line;
    while (std::getline(statusFile, line)) {
        if (line.rfind("TracerPid:", 0) == 0) {
            long pid = std::stol(line.substr(10));
            if (pid > 0) {
                return true;
            }
            break;
        }
    }
    return false;
#endif
}

bool AntiDebugGuard::verifyAndScrubEnvironment(std::string& violationReason) {
#ifndef _WIN32
    // Harden Linux process against gcore, gdb attach, and /proc/<pid>/mem dumps
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif

    const std::vector<std::string> envVars = {
        P4J_OBF("JAVA_TOOL_OPTIONS"),
        P4J_OBF("_JAVA_OPTIONS"),
        P4J_OBF("JDK_JAVA_OPTIONS"),
        P4J_OBF("IBM_JAVA_OPTIONS")
    };

    for (const std::string& varName : envVars) {
        std::string val;
        if (p4j::getEnvVar(varName.c_str(), val)) {
            std::string matched;
            if (containsBlockedFlag(val, matched)) {
                violationReason = P4J_OBF("Blocked instrumentation via environment variable ") +
                                  varName + P4J_OBF(" (matched '") + matched + "')";
                return false;
            }
        }
        p4j::unsetEnvVar(varName.c_str());
    }

    return true;
}

bool AntiDebugGuard::validateUserJvmOption(const std::string& opt, std::string& violationReason) {
    std::string matched;
    if (containsBlockedFlag(opt, matched)) {
        violationReason = P4J_OBF("Blocked forbidden JVM argument '") + opt +
                          P4J_OBF("' (matched '") + matched + "')";
        return false;
    }
    return true;
}

void AntiDebugGuard::startWatchdogThread() {
#ifndef _WIN32
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
    std::thread(watchdogLoop).detach();
}

} // namespace p4j
