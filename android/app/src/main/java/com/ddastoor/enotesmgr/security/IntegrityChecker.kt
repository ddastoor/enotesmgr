package com.ddastoor.enotesmgr.security

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import android.os.Debug
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import java.io.BufferedReader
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
 * Classification of a runtime security finding:
 * - [HARD_BLOCK]: Active tampering / instrumentation (debugger, ptrace/TracerPid, Frida, Xposed)
 *   that ALWAYS blocks access regardless of user preference.
 * - [WARN_OR_BLOCK]: Elevated device risk (root, Magisk/KernelSU, test-keys, USB debugging,
 *   third-party window-reading accessibility overlays) that warns by default and hard-blocks
 *   when strict root/USB blocking is enabled.
 */
enum class ThreatSeverity {
    HARD_BLOCK,
    WARN_OR_BLOCK,
}

/**
 * Graduated enforcement action derived from [ThreatSignals] and strictness policy.
 */
enum class ThreatAction {
    ALLOW,
    WARN,
    HARD_BLOCK,
}

/**
 * Structured device integrity or overlay threat finding.
 */
data class ThreatFinding(
    val code: String,
    val title: String,
    val detail: String,
    val severity: ThreatSeverity,
)

/**
 * Raw runtime security signals evaluated by [IntegrityChecker.evaluateThreatPolicy].
 */
data class ThreatSignals(
    val debuggerAttached: Boolean = false,
    val tracerPidActive: Boolean = false,
    val fridaDetected: Boolean = false,
    val xposedDetected: Boolean = false,
    val rootBinaryFound: Boolean = false,
    val magiskOrKernelSuDetected: Boolean = false,
    val testKeysBuild: Boolean = false,
    val usbDebuggingEnabled: Boolean = false,
    val suspiciousAccessibilityOverlays: List<String> = emptyList(),
)

/**
 * Graduated threat assessment separating unconditional hard-block tampering threats from
 * environment warnings (which escalate to [ThreatAction.HARD_BLOCK] under strict policy).
 */
data class GraduatedThreatAssessment(
    val action: ThreatAction,
    val findings: List<ThreatFinding>,
    val hardBlockFindings: List<ThreatFinding>,
    val warnFindings: List<ThreatFinding>,
    val summary: String?,
) {
    val isClean: Boolean
        get() = action == ThreatAction.ALLOW

    val isHardBlocked: Boolean
        get() = action == ThreatAction.HARD_BLOCK

    val hasWarnings: Boolean
        get() = findings.isNotEmpty()

    val findingMessages: List<String>
        get() = findings.map { "${it.title}: ${it.detail}" }

    fun toLegacyIntegrityReport(): IntegrityReport {
        val isRooted = findings.any {
            it.code == IntegrityChecker.CODE_ROOT_BINARY ||
                it.code == IntegrityChecker.CODE_MAGISK_KERNELSU ||
                it.code == IntegrityChecker.CODE_TEST_KEYS_BUILD
        }
        val isDebuggerAttached = findings.any {
            it.code == IntegrityChecker.CODE_DEBUGGER_ATTACHED ||
                it.code == IntegrityChecker.CODE_TRACER_PID_ACTIVE
        }
        val hasHookingFramework = findings.any {
            it.code == IntegrityChecker.CODE_FRIDA_DETECTED ||
                it.code == IntegrityChecker.CODE_XPOSED_DETECTED
        }
        return IntegrityReport(
            isRooted = isRooted,
            isDebuggerAttached = isDebuggerAttached,
            hasHookingFramework = hasHookingFramework,
            findings = findingMessages,
        )
    }
}

/**
 * Result of a single-pass streaming scan of `/proc/self/maps` for unconditional
 * hooking-framework tampering indicators (Frida and Xposed/LSPosed/Substrate).
 */
internal data class ProcMapsHardTamperScan(
    val fridaDetected: Boolean,
    val xposedDetected: Boolean,
)

/**
 * Runtime device integrity & anti-tampering inspector checking for test-keys builds,
 * root/su/Magisk/KernelSU artifacts, active debuggers, `/proc/self/status` TracerPid,
 * Frida/Xposed/LSPosed/Substrate hooking frameworks, ADB USB debugging, and third-party
 * accessibility services requesting window-content inspection.
 */
object IntegrityChecker {

    const val CODE_DEBUGGER_ATTACHED: String = "DEBUGGER_ATTACHED"
    const val CODE_TRACER_PID_ACTIVE: String = "TRACER_PID_ACTIVE"
    const val CODE_FRIDA_DETECTED: String = "FRIDA_DETECTED"
    const val CODE_XPOSED_DETECTED: String = "XPOSED_DETECTED"
    const val CODE_ROOT_BINARY: String = "ROOT_BINARY"
    const val CODE_MAGISK_KERNELSU: String = "MAGISK_KERNELSU"
    const val CODE_TEST_KEYS_BUILD: String = "TEST_KEYS_BUILD"
    const val CODE_USB_DEBUGGING_ENABLED: String = "USB_DEBUGGING_ENABLED"
    const val CODE_ACCESSIBILITY_OVERLAY: String = "ACCESSIBILITY_OVERLAY"
    const val FAST_HARD_TAMPER_CACHE_TTL_MS: Long = 5_000L

    private val fastCacheLock = Any()
    private var cachedFastAssessment: GraduatedThreatAssessment? = null
    private var cachedFastAssessmentTimestampMs: Long = Long.MIN_VALUE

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

    val MAGISK_KSU_PATHS: Set<String> = setOf(
        "/sbin/.magisk",
        "/data/adb/magisk",
        "/data/adb/ksu",
    )

    val ROOT_BINARY_PATHS: List<String> = ROOT_INDICATOR_PATHS.filterNot { it in MAGISK_KSU_PATHS }

    val HOOKING_INDICATORS: List<String> = listOf(
        "frida",
        "xposed",
        "lsposed",
        "substrate",
    )

    val FRIDA_ARTIFACT_PATHS: List<String> = listOf(
        "/data/local/tmp/frida-server",
        "/data/local/tmp/re.frida.server",
    )

    val XPOSED_MAP_INDICATORS: List<String> = listOf(
        "xposed",
        "lsposed",
        "edxposed",
        "substrate",
    )

    private const val MAX_ACCESSIBILITY_LABEL_LEN = 80
    private const val MAX_ACCESSIBILITY_NAMES_IN_DETAIL = 5

    /**
     * Pure deterministic evaluator for legacy [IntegrityReport] inputs (suitable for JVM unit testing).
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
     * Pure deterministic Beyond-Bitwarden graduated threat policy evaluator.
     *
     * Rules:
     * - ALWAYS returns [ThreatAction.HARD_BLOCK] (even when [hardBlockRootAndUsb] is `false`)
     *   if any active tampering/instrumentation signal is present: debugger attached,
     *   TracerPid active, Frida detected, or Xposed/hooking framework detected.
     * - Returns [ThreatAction.HARD_BLOCK] when [hardBlockRootAndUsb] is `true`, otherwise
     *   [ThreatAction.WARN], if any environment risk signal is present: root binary,
     *   Magisk/KernelSU, test-keys build, USB debugging enabled, or suspicious third-party
     *   accessibility services with window-content read capability.
     * - Returns [ThreatAction.ALLOW] when clean.
     */
    fun evaluateThreatPolicy(
        signals: ThreatSignals,
        hardBlockRootAndUsb: Boolean = false,
    ): GraduatedThreatAssessment {
        val findings = mutableListOf<ThreatFinding>()

        if (signals.debuggerAttached) {
            findings.add(
                ThreatFinding(
                    code = CODE_DEBUGGER_ATTACHED,
                    title = "Active Debugger Detected",
                    detail = "An active or waiting debugger is attached to the eNotesMgr process.",
                    severity = ThreatSeverity.HARD_BLOCK,
                ),
            )
        }

        if (signals.tracerPidActive) {
            findings.add(
                ThreatFinding(
                    code = CODE_TRACER_PID_ACTIVE,
                    title = "Process Tracing Detected",
                    detail = "An external ptrace/native tracer is attached to eNotesMgr (TracerPid active).",
                    severity = ThreatSeverity.HARD_BLOCK,
                ),
            )
        }

        if (signals.fridaDetected) {
            findings.add(
                ThreatFinding(
                    code = CODE_FRIDA_DETECTED,
                    title = "Frida Instrumentation Detected",
                    detail = "Frida dynamic instrumentation libraries or server artifacts were detected.",
                    severity = ThreatSeverity.HARD_BLOCK,
                ),
            )
        }

        if (signals.xposedDetected) {
            findings.add(
                ThreatFinding(
                    code = CODE_XPOSED_DETECTED,
                    title = "Hooking Framework Detected",
                    detail = "Xposed, LSPosed, or Substrate hooking framework artifacts were detected.",
                    severity = ThreatSeverity.HARD_BLOCK,
                ),
            )
        }

        if (signals.rootBinaryFound) {
            findings.add(
                ThreatFinding(
                    code = CODE_ROOT_BINARY,
                    title = "Root Binary Detected",
                    detail = "Superuser (su) binaries or root management artifacts were found on this device.",
                    severity = ThreatSeverity.WARN_OR_BLOCK,
                ),
            )
        }

        if (signals.magiskOrKernelSuDetected) {
            findings.add(
                ThreatFinding(
                    code = CODE_MAGISK_KERNELSU,
                    title = "Root Framework Detected",
                    detail = "Magisk or KernelSU root framework artifacts were detected on this device.",
                    severity = ThreatSeverity.WARN_OR_BLOCK,
                ),
            )
        }

        if (signals.testKeysBuild) {
            findings.add(
                ThreatFinding(
                    code = CODE_TEST_KEYS_BUILD,
                    title = "Unofficial OS Build",
                    detail = "Device build tags report test-keys instead of official release-keys.",
                    severity = ThreatSeverity.WARN_OR_BLOCK,
                ),
            )
        }

        if (signals.usbDebuggingEnabled) {
            findings.add(
                ThreatFinding(
                    code = CODE_USB_DEBUGGING_ENABLED,
                    title = "USB Debugging Enabled",
                    detail = "Android Debug Bridge (ADB) USB debugging is currently enabled.",
                    severity = ThreatSeverity.WARN_OR_BLOCK,
                ),
            )
        }

        val cleanOverlays = signals.suspiciousAccessibilityOverlays
            .map { sanitizeOverlayLabel(it) }
            .filter { it.isNotEmpty() }
            .distinct()

        if (cleanOverlays.isNotEmpty()) {
            val preview = if (cleanOverlays.size > MAX_ACCESSIBILITY_NAMES_IN_DETAIL) {
                val head = cleanOverlays.take(MAX_ACCESSIBILITY_NAMES_IN_DETAIL).joinToString(", ")
                "$head (+${cleanOverlays.size - MAX_ACCESSIBILITY_NAMES_IN_DETAIL} more)"
            } else {
                cleanOverlays.joinToString(", ")
            }
            findings.add(
                ThreatFinding(
                    code = CODE_ACCESSIBILITY_OVERLAY,
                    title = "Screen-Reading Accessibility Service",
                    detail = "Third-party accessibility service with window-content access: $preview",
                    severity = ThreatSeverity.WARN_OR_BLOCK,
                ),
            )
        }

        val hardBlockFindings = findings.filter { it.severity == ThreatSeverity.HARD_BLOCK }
        val warnFindings = findings.filter { it.severity == ThreatSeverity.WARN_OR_BLOCK }

        val action = when {
            hardBlockFindings.isNotEmpty() -> ThreatAction.HARD_BLOCK
            warnFindings.isNotEmpty() && hardBlockRootAndUsb -> ThreatAction.HARD_BLOCK
            warnFindings.isNotEmpty() -> ThreatAction.WARN
            else -> ThreatAction.ALLOW
        }

        val summary = when (action) {
            ThreatAction.ALLOW -> null
            ThreatAction.HARD_BLOCK -> {
                if (hardBlockFindings.isNotEmpty()) {
                    val primary = hardBlockFindings.joinToString(", ") { it.title }
                    if (warnFindings.isNotEmpty()) {
                        val secondary = warnFindings.joinToString(", ") { it.title }
                        "eNotesMgr blocked access due to active tampering ($primary) and environment warnings ($secondary)."
                    } else {
                        "eNotesMgr blocked access due to active tampering or instrumentation ($primary)."
                    }
                } else {
                    val strictReasons = warnFindings.joinToString(", ") { it.title }
                    "eNotesMgr blocked access under strict device security policy ($strictReasons)."
                }
            }

            ThreatAction.WARN -> {
                val warnings = warnFindings.joinToString(", ") { it.title }
                "Security environment warning: $warnings."
            }
        }

        return GraduatedThreatAssessment(
            action = action,
            findings = findings.toList(),
            hardBlockFindings = hardBlockFindings,
            warnFindings = warnFindings,
            summary = summary,
        )
    }

    /**
     * Parses `TracerPid:` from Linux `/proc/self/status` contents.
     * Returns `0` when absent, malformed, or not traced.
     */
    fun parseTracerPid(procStatusContent: String): Int {
        if (procStatusContent.isBlank()) return 0
        for (rawLine in procStatusContent.lineSequence()) {
            val line = rawLine.trim()
            if (line.startsWith("TracerPid:", ignoreCase = true)) {
                val valueStr = line.substringAfter(':').trim()
                val parsed = valueStr.toIntOrNull() ?: 0
                return parsed.coerceAtLeast(0)
            }
        }
        return 0
    }

    /**
     * Returns `true` if `/proc/self/status` indicates a non-zero `TracerPid` (active ptrace).
     */
    fun isTracerPidActive(procStatusContent: String): Boolean = parseTracerPid(procStatusContent) > 0

    /**
     * Streams `/proc/self/maps` line-by-line (zero multi-MB `readText()` allocation) to detect
     * Frida and Xposed/LSPosed/EdXposed/Substrate indicators case-insensitively.
     *
     * When [earlyExitOnFirstMatch] is `true`, stops scanning as soon as either Frida or Xposed is
     * detected. When `false`, stops as soon as both flags are `true` (or at EOF).
     */
    internal fun scanProcMapsForHardTamper(
        reader: BufferedReader,
        earlyExitOnFirstMatch: Boolean = true,
    ): ProcMapsHardTamperScan {
        var fridaDetected = false
        var xposedDetected = false
        while (true) {
            val line = reader.readLine() ?: break
            if (!fridaDetected && line.contains("frida", ignoreCase = true)) {
                fridaDetected = true
            }
            if (!xposedDetected && XPOSED_MAP_INDICATORS.any { line.contains(it, ignoreCase = true) }) {
                xposedDetected = true
            }
            if (earlyExitOnFirstMatch) {
                if (fridaDetected || xposedDetected) break
            } else if (fridaDetected && xposedDetected) {
                break
            }
        }
        return ProcMapsHardTamperScan(
            fridaDetected = fridaDetected,
            xposedDetected = xposedDetected,
        )
    }

    /**
     * Streams `/proc/self/status` line-by-line and exits immediately upon encountering the
     * `TracerPid:` line, returning `true` iff the parsed tracer PID is strictly positive.
     */
    internal fun scanProcStatusTracerPidActive(reader: BufferedReader): Boolean {
        while (true) {
            val rawLine = reader.readLine() ?: break
            val line = rawLine.trim()
            if (line.startsWith("TracerPid:", ignoreCase = true)) {
                val valueStr = line.substringAfter(':').trim()
                val parsed = valueStr.toIntOrNull() ?: 0
                return parsed > 0
            }
        }
        return false
    }

    /**
     * Pure deterministic mapper converting raw system inspection inputs into [ThreatSignals].
     */
    fun collectThreatSignalsFromInputs(
        buildTags: String?,
        existingPaths: Set<String>,
        procMapsContent: String,
        procStatusContent: String,
        debuggerConnected: Boolean,
        xposedClassLoaded: Boolean = false,
        usbDebuggingEnabled: Boolean = false,
        suspiciousAccessibilityOverlays: List<String> = emptyList(),
    ): ThreatSignals {
        val fridaDetected = procMapsContent.contains("frida", ignoreCase = true) ||
            FRIDA_ARTIFACT_PATHS.any { it in existingPaths }
        val xposedDetected = xposedClassLoaded ||
            XPOSED_MAP_INDICATORS.any { procMapsContent.contains(it, ignoreCase = true) }
        val rootBinaryFound = ROOT_BINARY_PATHS.any { it in existingPaths }
        val magiskOrKernelSuDetected = MAGISK_KSU_PATHS.any { it in existingPaths }
        val testKeysBuild = !buildTags.isNullOrBlank() &&
            buildTags.contains("test-keys", ignoreCase = true)

        return ThreatSignals(
            debuggerAttached = debuggerConnected,
            tracerPidActive = isTracerPidActive(procStatusContent),
            fridaDetected = fridaDetected,
            xposedDetected = xposedDetected,
            rootBinaryFound = rootBinaryFound,
            magiskOrKernelSuDetected = magiskOrKernelSuDetected,
            testKeysBuild = testKeysBuild,
            usbDebuggingEnabled = usbDebuggingEnabled,
            suspiciousAccessibilityOverlays = suspiciousAccessibilityOverlays,
        )
    }

    /**
     * Inspects the running Android device and returns a legacy [IntegrityReport].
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

    /**
     * Context-accepting compatibility alias returning the legacy [IntegrityReport].
     */
    @Suppress("UNUSED_PARAMETER")
    fun assess(context: Context): IntegrityReport = checkDevice()

    /**
     * Detects whether Android Debug Bridge (ADB) USB debugging is currently enabled.
     */
    fun detectUsbDebugging(context: Context): Boolean {
        return runCatching {
            Settings.Global.getInt(
                context.contentResolver,
                Settings.Global.ADB_ENABLED,
                0,
            ) == 1
        }.getOrDefault(false)
    }

    /**
     * Audits enabled Android Accessibility Services and returns sanitized display names for
     * third-party (non-system) services that request [AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT].
     *
     * Stock system accessibility services (`FLAG_SYSTEM` or `FLAG_UPDATED_SYSTEM_APP`, such as
     * Android TalkBack and Switch Access) are excluded to avoid false positives.
     */
    fun detectSuspiciousAccessibilityServices(context: Context): List<String> {
        return runCatching {
            val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
                ?: return@runCatching emptyList()
            val enabledServices = am.getEnabledAccessibilityServiceList(
                AccessibilityServiceInfo.FEEDBACK_ALL_MASK,
            ).orEmpty()
            val packageManager = context.packageManager
            val ownPackage = context.packageName

            enabledServices.mapNotNull { info ->
                val resolveInfo = info.resolveInfo
                val serviceInfo = resolveInfo?.serviceInfo
                val appFlags = serviceInfo?.applicationInfo?.flags ?: 0
                val pkg = serviceInfo?.packageName

                if (!isSuspiciousAccessibilityService(
                        capabilities = info.capabilities,
                        applicationFlags = appFlags,
                        packageName = pkg,
                        ownPackageName = ownPackage,
                    )
                ) {
                    return@mapNotNull null
                }

                val label = runCatching {
                    resolveInfo?.loadLabel(packageManager)?.toString()
                }.getOrNull()

                formatAccessibilityServiceDisplayName(
                    label = label,
                    packageName = pkg,
                    serviceId = info.id,
                )
            }.distinct()
        }.getOrDefault(emptyList())
    }

    /**
     * Low-latency, binder-free hard-tamper check designed for latency-critical hot paths such as
     * Android Autofill `onFillRequest` / `AutofillAuthActivity`.
     *
     * Skips root path enumeration, `Settings.Global` IPC, and `AccessibilityManager` /
     * `PackageManager.loadLabel` IPC, evaluating ONLY the 4 unconditional hard-tamper signals
     * (debugger attached, streaming `/proc/self/status` `TracerPid > 0`, streaming
     * `/proc/self/maps` Frida/Xposed + `FRIDA_ARTIFACT_PATHS`, and `XposedBridge` class probe)
     * with a thread-safe [FAST_HARD_TAMPER_CACHE_TTL_MS] monotonic TTL cache.
     */
    @Suppress("UNUSED_PARAMETER")
    fun assessHardTamperFast(context: Context? = null): GraduatedThreatAssessment {
        return assessHardTamperFastInternal()
    }

    internal fun clearFastCacheForTesting() {
        synchronized(fastCacheLock) {
            cachedFastAssessment = null
            cachedFastAssessmentTimestampMs = Long.MIN_VALUE
        }
    }

    internal fun assessHardTamperFastInternal(
        nowMs: Long = monotonicNowMs(),
        debuggerProbe: () -> Boolean = ::probeDebuggerAttached,
        tracerPidProbe: () -> Boolean = ::probeProcStatusTracerPidActive,
        procMapsProbe: () -> ProcMapsHardTamperScan = { probeProcMapsForHardTamper(earlyExitOnFirstMatch = true) },
        fridaPathExistsProbe: (String) -> Boolean = ::probePathExists,
        xposedClassProbe: () -> Boolean = ::isXposedBridgeLoaded,
    ): GraduatedThreatAssessment {
        synchronized(fastCacheLock) {
            val cached = cachedFastAssessment
            if (cached != null) {
                val ageMs = nowMs - cachedFastAssessmentTimestampMs
                if (ageMs in 0L until FAST_HARD_TAMPER_CACHE_TTL_MS) {
                    return cached
                }
            }

            val debuggerAttached = runCatching { debuggerProbe() }.getOrDefault(false)
            val tracerPidActive = runCatching { tracerPidProbe() }.getOrDefault(false)
            val mapsScan = runCatching { procMapsProbe() }
                .getOrDefault(ProcMapsHardTamperScan(fridaDetected = false, xposedDetected = false))
            val fridaDetected = mapsScan.fridaDetected || FRIDA_ARTIFACT_PATHS.any { path ->
                runCatching { fridaPathExistsProbe(path) }.getOrDefault(false)
            }
            val xposedDetected = mapsScan.xposedDetected ||
                runCatching { xposedClassProbe() }.getOrDefault(false)

            val signals = ThreatSignals(
                debuggerAttached = debuggerAttached,
                tracerPidActive = tracerPidActive,
                fridaDetected = fridaDetected,
                xposedDetected = xposedDetected,
            )
            val assessment = evaluateThreatPolicy(
                signals = signals,
                hardBlockRootAndUsb = false,
            )
            cachedFastAssessment = assessment
            cachedFastAssessmentTimestampMs = nowMs
            return assessment
        }
    }

    /**
     * Runs the full Beyond-Bitwarden graduated runtime threat inspection on Android.
     */
    fun assessGraduated(
        context: Context,
        hardBlockRootAndUsb: Boolean = false,
    ): GraduatedThreatAssessment {
        val pathsToProbe = ROOT_INDICATOR_PATHS + FRIDA_ARTIFACT_PATHS
        val existingPaths = pathsToProbe.filterTo(mutableSetOf()) { path ->
            probePathExists(path)
        }
        val mapsScan = probeProcMapsForHardTamper(earlyExitOnFirstMatch = false)
        val tracerPidActive = probeProcStatusTracerPidActive()
        val debuggerConnected = probeDebuggerAttached()
        val fridaDetected = mapsScan.fridaDetected || FRIDA_ARTIFACT_PATHS.any { it in existingPaths }
        val xposedDetected = mapsScan.xposedDetected || isXposedBridgeLoaded()
        val rootBinaryFound = ROOT_BINARY_PATHS.any { it in existingPaths }
        val magiskOrKernelSuDetected = MAGISK_KSU_PATHS.any { it in existingPaths }
        val buildTags: String? = Build.TAGS
        val testKeysBuild = !buildTags.isNullOrBlank() &&
            buildTags.contains("test-keys", ignoreCase = true)
        val usbDebuggingEnabled = detectUsbDebugging(context)
        val suspiciousOverlays = detectSuspiciousAccessibilityServices(context)

        val signals = ThreatSignals(
            debuggerAttached = debuggerConnected,
            tracerPidActive = tracerPidActive,
            fridaDetected = fridaDetected,
            xposedDetected = xposedDetected,
            rootBinaryFound = rootBinaryFound,
            magiskOrKernelSuDetected = magiskOrKernelSuDetected,
            testKeysBuild = testKeysBuild,
            usbDebuggingEnabled = usbDebuggingEnabled,
            suspiciousAccessibilityOverlays = suspiciousOverlays,
        )

        return evaluateThreatPolicy(
            signals = signals,
            hardBlockRootAndUsb = hardBlockRootAndUsb,
        )
    }

    internal fun isSuspiciousAccessibilityService(
        capabilities: Int,
        applicationFlags: Int,
        packageName: String?,
        ownPackageName: String?,
    ): Boolean {
        val canReadWindowContent =
            (capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT) != 0
        if (!canReadWindowContent) return false

        val isSystemApp =
            (applicationFlags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0
        if (isSystemApp) return false

        if (!packageName.isNullOrBlank() && packageName == ownPackageName) return false

        return true
    }

    internal fun formatAccessibilityServiceDisplayName(
        label: String?,
        packageName: String?,
        serviceId: String?,
    ): String {
        val cleanLabel = sanitizeOverlayLabel(label.orEmpty())
        val cleanPkg = sanitizeOverlayLabel(packageName.orEmpty())
        val cleanId = sanitizeOverlayLabel(serviceId.orEmpty())

        return when {
            cleanLabel.isNotEmpty() && cleanPkg.isNotEmpty() && !cleanLabel.equals(cleanPkg, ignoreCase = true) ->
                "$cleanLabel ($cleanPkg)"
            cleanLabel.isNotEmpty() -> cleanLabel
            cleanPkg.isNotEmpty() -> cleanPkg
            cleanId.isNotEmpty() -> cleanId
            else -> "Unknown Accessibility Service"
        }
    }

    private fun sanitizeOverlayLabel(raw: String): String {
        if (raw.isBlank()) return ""
        val normalized = buildString(raw.length.coerceAtMost(MAX_ACCESSIBILITY_LABEL_LEN)) {
            var lastWasSpace = false
            for (ch in raw) {
                if (length >= MAX_ACCESSIBILITY_LABEL_LEN) break
                val safeChar = when {
                    ch.isISOControl() || ch == '\u202E' || ch == '\u202D' || ch == '\u200E' || ch == '\u200F' -> ' '
                    else -> ch
                }
                if (safeChar.isWhitespace()) {
                    if (isNotEmpty() && !lastWasSpace) {
                        append(' ')
                        lastWasSpace = true
                    }
                } else {
                    append(safeChar)
                    lastWasSpace = false
                }
            }
        }
        return normalized.trim()
    }

    private fun probeProcMapsForHardTamper(earlyExitOnFirstMatch: Boolean): ProcMapsHardTamperScan {
        return runCatching {
            File("/proc/self/maps").bufferedReader().use { reader ->
                scanProcMapsForHardTamper(reader, earlyExitOnFirstMatch = earlyExitOnFirstMatch)
            }
        }.getOrDefault(ProcMapsHardTamperScan(fridaDetected = false, xposedDetected = false))
    }

    private fun probeProcStatusTracerPidActive(): Boolean {
        return runCatching {
            File("/proc/self/status").bufferedReader().use { reader ->
                scanProcStatusTracerPidActive(reader)
            }
        }.getOrDefault(false)
    }

    private fun probeDebuggerAttached(): Boolean {
        return runCatching {
            Debug.isDebuggerConnected() || Debug.waitingForDebugger()
        }.getOrDefault(false)
    }

    private fun probePathExists(path: String): Boolean {
        return runCatching { File(path).exists() }.getOrDefault(false)
    }

    private fun monotonicNowMs(): Long = System.nanoTime() / 1_000_000L

    private fun isXposedBridgeLoaded(): Boolean {
        return runCatching {
            Class.forName(
                "de.robv.android.xposed.XposedBridge",
                false,
                IntegrityChecker::class.java.classLoader,
            )
            true
        }.getOrDefault(false)
    }
}

