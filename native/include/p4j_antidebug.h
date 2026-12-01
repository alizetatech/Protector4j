#pragma once

#include <string>
#include <vector>

namespace p4j {

/**
 * Native runtime integrity, anti-debugging, and JVM attachment/agent firewall.
 */
class AntiDebugGuard {
public:
    // Checks OS-level native debuggers (IsDebuggerPresent, CheckRemoteDebuggerPresent, PEB).
    // Returns true if an active debugger is attached.
    static bool isNativeDebuggerAttached();

    // Inspects process environment variables (JAVA_TOOL_OPTIONS, _JAVA_OPTIONS, JDK_JAVA_OPTIONS)
    // and fails closed if unauthorized agent/debugger injection is attempted, then scrubs them.
    static bool verifyAndScrubEnvironment(std::string& violationReason);

    // Inspects command-line JVM options passed to the native launcher and blocks JDWP, javaagent,
    // external agentpath/agentlib, class-dumping flags, or bootclasspath tampering.
    static bool validateUserJvmOption(const std::string& opt, std::string& violationReason);

    // Starts a lightweight background native watchdog thread that periodically checks for
    // late-attached native debuggers and wipes keys / terminates if tampering occurs.
    static void startWatchdogThread();
};

} // namespace p4j
