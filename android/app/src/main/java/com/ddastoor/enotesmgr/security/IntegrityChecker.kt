package com.ddastoor.enotesmgr.security

import android.os.Build
import android.os.Debug
import java.io.File

/**
 * Summary of device runtime integrity heuristics (root, debugger, hooking frameworks).
 */
data class IntegrityReport(
    val isRooted: Boolean,
    val isDebuggerAttached: Boolean,
    val hasHookingFramework: Boolean,
    val findings: List<String>,
) {
    val isCompromised: Boolean
        get() = isRooted || isDebuggerAttached || hasHookingFramework
}

/**
 * Lightweight runtime device integrity inspector checking for test-keys builds,
 * common root/su/Magisk/KernelSU paths, active debuggers, and hooking libraries in `/proc/self/maps`.
 */
object IntegrityChecker {

    val ROOT_INDICATOR_PATHS: List<String> = listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/data/local/bin/su",
        "/data/local/xbin/su",
        "/sbin/.magisk",
        "/data/adb/magisk",
        "/data/adb/ksu",
        "/system/app/Superuser.apk",
    )

    val HOOKING_INDICATORS: List<String> = listOf(
        "frida",
        "xposed",
        "lsposed",
        "substrate",
    )

    /**
     * Pure deterministic evaluator for device integrity inputs (suitable for JVM unit testing).
     */
    fun evaluateIntegrity(
        buildTags: String?,
        existingPaths: Set<String>,
        procMapsContent: String,
        debuggerConnected: Boolean,
    ): IntegrityReport {
        val findings = mutableListOf<String>()
        var isRooted = false
        var hasHookingFramework = false

        if (!buildTags.isNullOrBlank() && buildTags.contains("test-keys", ignoreCase = true)) {
            isRooted = true
            findings.add("Build tags contain test-keys")
        }

        for (path in ROOT_INDICATOR_PATHS) {
            if (path in existingPaths) {
                isRooted = true
                findings.add("Root artifact detected: $path")
            }
        }

        if (debuggerConnected) {
            findings.add("Debugger attached or waiting")
        }

        if (procMapsContent.isNotEmpty()) {
            for (indicator in HOOKING_INDICATORS) {
                if (procMapsContent.contains(indicator, ignoreCase = true)) {
                    hasHookingFramework = true
                    findings.add("Hooking framework indicator in /proc/self/maps: $indicator")
                }
            }
        }

        return IntegrityReport(
            isRooted = isRooted,
            isDebuggerAttached = debuggerConnected,
            hasHookingFramework = hasHookingFramework,
            findings = findings.toList(),
        )
    }

    /**
     * Inspects the running Android device and returns an [IntegrityReport].
     */
    fun checkDevice(): IntegrityReport {
        val existingPaths = ROOT_INDICATOR_PATHS.filterTo(mutableSetOf()) { path ->
            runCatching { File(path).exists() }.getOrDefault(false)
        }
        val procMapsContent = runCatching {
            File("/proc/self/maps").readText()
        }.getOrDefault("")
        val debuggerConnected = Debug.isDebuggerConnected() || Debug.waitingForDebugger()

        return evaluateIntegrity(
            buildTags = Build.TAGS,
            existingPaths = existingPaths,
            procMapsContent = procMapsContent,
            debuggerConnected = debuggerConnected,
        )
    }
}
