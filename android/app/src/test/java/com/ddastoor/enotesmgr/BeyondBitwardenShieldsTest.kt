package com.ddastoor.enotesmgr

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.pm.ApplicationInfo
import android.view.Display
import com.ddastoor.enotesmgr.security.IntegrityChecker
import com.ddastoor.enotesmgr.security.ScreenProtectionMonitor
import com.ddastoor.enotesmgr.security.ScreenProtectionPolicy
import com.ddastoor.enotesmgr.security.SessionSecurityController
import com.ddastoor.enotesmgr.security.ThreatAction
import com.ddastoor.enotesmgr.security.ThreatSeverity
import com.ddastoor.enotesmgr.security.ThreatSignals
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class BeyondBitwardenShieldsTest {

    // -------------------------------------------------------------------------
    // Part 1: ScreenProtectionPolicy (pure deterministic engine)
    // -------------------------------------------------------------------------

    @Test
    fun screenProtectionPolicy_defaultState_enforcesFlagSecureWithoutCurtain() {
        val state = ScreenProtectionPolicy.computeState(
            isRecording = false,
            hasExternalCastDisplay = false,
            tempAllowedUntilMs = 0L,
            nowMs = 10_000L,
        )

        assertFalse(state.isScreenCaptured)
        assertNull(state.captureReason)
        assertEquals(0L, state.tempScreenshotsAllowedUntilMs)
        assertEquals(0, state.remainingTempScreenshotSeconds)
        assertTrue(state.shouldFlagSecure)
        assertFalse(state.shouldForcePrivacyCurtain)
        assertFalse(state.isTempScreenshotsActive)
    }

    @Test
    fun screenProtectionPolicy_tempAllowanceCountdown_roundsCeilingAndAutoExpiresAtZero() {
        val now = 100_000L
        val deadline = ScreenProtectionPolicy.computeTempAllowanceDeadlineMs(
            durationSeconds = ScreenProtectionPolicy.DEFAULT_TEMP_SCREENSHOT_SECONDS,
            nowMs = now,
            isRecording = false,
            hasExternalCastDisplay = false,
        )
        assertEquals(now + 300_000L, deadline)

        // Start of 5-minute window: 300s remaining, FLAG_SECURE disabled.
        val atStart = ScreenProtectionPolicy.computeState(
            isRecording = false,
            hasExternalCastDisplay = false,
            tempAllowedUntilMs = deadline!!,
            nowMs = now,
        )
        assertFalse(atStart.shouldFlagSecure)
        assertFalse(atStart.shouldForcePrivacyCurtain)
        assertTrue(atStart.isTempScreenshotsActive)
        assertEquals(300, atStart.remainingTempScreenshotSeconds)
        assertEquals(deadline, atStart.tempScreenshotsAllowedUntilMs)

        // Sub-second ceiling boundaries: 299,001ms -> 300s, 299,000ms -> 299s, 1ms -> 1s.
        assertEquals(
            300,
            ScreenProtectionPolicy.computeState(false, false, deadline, now + 999L)
                .remainingTempScreenshotSeconds,
        )
        assertEquals(
            299,
            ScreenProtectionPolicy.computeState(false, false, deadline, now + 1_000L)
                .remainingTempScreenshotSeconds,
        )
        assertEquals(
            2,
            ScreenProtectionPolicy.computeState(false, false, deadline, deadline - 1_001L)
                .remainingTempScreenshotSeconds,
        )
        assertEquals(
            1,
            ScreenProtectionPolicy.computeState(false, false, deadline, deadline - 1_000L)
                .remainingTempScreenshotSeconds,
        )
        val finalMs = ScreenProtectionPolicy.computeState(false, false, deadline, deadline - 1L)
        assertEquals(1, finalMs.remainingTempScreenshotSeconds)
        assertFalse(finalMs.shouldFlagSecure)

        // Exact expiry (nowMs == deadline): FLAG_SECURE immediately restored.
        val atExpiry = ScreenProtectionPolicy.computeState(false, false, deadline, deadline)
        assertTrue(atExpiry.shouldFlagSecure)
        assertFalse(atExpiry.shouldForcePrivacyCurtain)
        assertEquals(0, atExpiry.remainingTempScreenshotSeconds)
        assertEquals(0L, atExpiry.tempScreenshotsAllowedUntilMs)

        // Past expiry: stays locked down.
        val pastExpiry = ScreenProtectionPolicy.computeState(false, false, deadline, deadline + 50_000L)
        assertTrue(pastExpiry.shouldFlagSecure)
        assertEquals(0, pastExpiry.remainingTempScreenshotSeconds)
        assertEquals(0L, pastExpiry.tempScreenshotsAllowedUntilMs)
    }

    @Test
    fun screenProtectionPolicy_clampsOverMaxDurationAndRejectsNonPositive() {
        val now = 50_000L

        // Reject <= 0 seconds.
        assertNull(ScreenProtectionPolicy.computeTempAllowanceDeadlineMs(0, now, false, false))
        assertNull(ScreenProtectionPolicy.computeTempAllowanceDeadlineMs(-1, now, false, false))
        assertNull(ScreenProtectionPolicy.computeTempAllowanceDeadlineMs(-300, now, false, false))
        assertNull(ScreenProtectionPolicy.computeTempAllowanceDeadlineMs(Int.MIN_VALUE, now, false, false))

        // Clamp > 300 seconds to exactly 300 seconds.
        assertEquals(
            now + 300_000L,
            ScreenProtectionPolicy.computeTempAllowanceDeadlineMs(301, now, false, false),
        )
        assertEquals(
            now + 300_000L,
            ScreenProtectionPolicy.computeTempAllowanceDeadlineMs(3600, now, false, false),
        )
        assertEquals(
            now + 300_000L,
            ScreenProtectionPolicy.computeTempAllowanceDeadlineMs(Int.MAX_VALUE, now, false, false),
        )

        // Even if computeState is handed an arbitrary far-future timestamp, remaining caps at 300s.
        val cappedState = ScreenProtectionPolicy.computeState(
            isRecording = false,
            hasExternalCastDisplay = false,
            tempAllowedUntilMs = now + 9_999_000L,
            nowMs = now,
        )
        assertEquals(ScreenProtectionPolicy.MAX_TEMP_SCREENSHOT_SECONDS, cappedState.remainingTempScreenshotSeconds)
        assertEquals(now + 300_000L, cappedState.tempScreenshotsAllowedUntilMs)
        assertFalse(cappedState.shouldFlagSecure)

        // Extreme clock overflow guard does not wrap negative.
        val nearMaxClock = Long.MAX_VALUE - 5_000L
        assertEquals(
            Long.MAX_VALUE,
            ScreenProtectionPolicy.computeTempAllowanceDeadlineMs(60, nearMaxClock, false, false),
        )
    }

    @Test
    fun screenProtectionPolicy_activeRecordingOrExternalDisplay_overridesTempAllowanceAndForcesCurtain() {
        val now = 20_000L
        val activeDeadline = now + 240_000L

        // Active screen recording overrides temp allowance.
        val recordingState = ScreenProtectionPolicy.computeState(
            isRecording = true,
            hasExternalCastDisplay = false,
            tempAllowedUntilMs = activeDeadline,
            nowMs = now,
        )
        assertTrue(recordingState.isScreenCaptured)
        assertEquals(ScreenProtectionPolicy.REASON_SCREEN_RECORDING, recordingState.captureReason)
        assertEquals(0L, recordingState.tempScreenshotsAllowedUntilMs)
        assertEquals(0, recordingState.remainingTempScreenshotSeconds)
        assertTrue(recordingState.shouldFlagSecure)
        assertTrue(recordingState.shouldForcePrivacyCurtain)
        assertFalse(recordingState.isTempScreenshotsActive)

        // External / virtual cast display overrides temp allowance.
        val castState = ScreenProtectionPolicy.computeState(
            isRecording = false,
            hasExternalCastDisplay = true,
            tempAllowedUntilMs = activeDeadline,
            nowMs = now,
        )
        assertTrue(castState.isScreenCaptured)
        assertEquals(ScreenProtectionPolicy.REASON_EXTERNAL_CAST_DISPLAY, castState.captureReason)
        assertEquals(0L, castState.tempScreenshotsAllowedUntilMs)
        assertEquals(0, castState.remainingTempScreenshotSeconds)
        assertTrue(castState.shouldFlagSecure)
        assertTrue(castState.shouldForcePrivacyCurtain)

        // Both active simultaneously.
        val bothState = ScreenProtectionPolicy.computeState(
            isRecording = true,
            hasExternalCastDisplay = true,
            tempAllowedUntilMs = activeDeadline,
            nowMs = now,
        )
        assertTrue(bothState.isScreenCaptured)
        assertEquals(ScreenProtectionPolicy.REASON_RECORDING_AND_CAST, bothState.captureReason)
        assertTrue(bothState.shouldFlagSecure)
        assertTrue(bothState.shouldForcePrivacyCurtain)

        // New temporary allowances refused while captured.
        assertNull(ScreenProtectionPolicy.computeTempAllowanceDeadlineMs(300, now, isRecording = true, hasExternalCastDisplay = false))
        assertNull(ScreenProtectionPolicy.computeTempAllowanceDeadlineMs(300, now, isRecording = false, hasExternalCastDisplay = true))
    }

    @Test
    fun screenProtectionPolicy_secondaryDisplayClassifier_ignoresDefaultAndOffDisplays() {
        assertFalse(
            ScreenProtectionPolicy.isActiveSecondaryDisplay(
                displayId = Display.DEFAULT_DISPLAY,
                displayState = Display.STATE_ON,
            ),
        )
        assertFalse(
            ScreenProtectionPolicy.isActiveSecondaryDisplay(
                displayId = 2,
                displayState = Display.STATE_OFF,
            ),
        )
        assertTrue(
            ScreenProtectionPolicy.isActiveSecondaryDisplay(
                displayId = 2,
                displayState = Display.STATE_ON,
            ),
        )
        assertTrue(
            ScreenProtectionPolicy.isActiveSecondaryDisplay(
                displayId = 7,
                displayState = Display.STATE_UNKNOWN,
            ),
        )
    }

    // -------------------------------------------------------------------------
    // Part 2: ScreenProtectionMonitor (runtime state machine & 1s ticker)
    // -------------------------------------------------------------------------

    @Test
    fun screenProtectionMonitor_tempScreenshotTicker_countsDownAndRestoresFlagSecureAtZero() = runTest {
        val monitor = ScreenProtectionMonitor(
            appContext = null,
            clockMs = { testScheduler.currentTime },
        )

        // Default fail-closed state.
        assertTrue(monitor.state.value.shouldFlagSecure)
        assertFalse(monitor.state.value.shouldForcePrivacyCurtain)

        // Reject invalid durations.
        assertFalse(monitor.enableTemporaryScreenshots(durationSeconds = 0, scope = backgroundScope))
        assertFalse(monitor.enableTemporaryScreenshots(durationSeconds = -10, scope = backgroundScope))
        assertTrue(monitor.state.value.shouldFlagSecure)

        // Enable 3-second temporary window and verify 1s ticks.
        assertTrue(monitor.enableTemporaryScreenshots(durationSeconds = 3, scope = backgroundScope))
        assertFalse(monitor.state.value.shouldFlagSecure)
        assertEquals(3, monitor.state.value.remainingTempScreenshotSeconds)

        advanceTimeBy(1_000L)
        runCurrent()
        assertFalse(monitor.state.value.shouldFlagSecure)
        assertEquals(2, monitor.state.value.remainingTempScreenshotSeconds)

        advanceTimeBy(1_000L)
        runCurrent()
        assertFalse(monitor.state.value.shouldFlagSecure)
        assertEquals(1, monitor.state.value.remainingTempScreenshotSeconds)

        advanceTimeBy(1_000L)
        runCurrent()
        assertTrue(monitor.state.value.shouldFlagSecure)
        assertEquals(0, monitor.state.value.remainingTempScreenshotSeconds)
        assertEquals(0L, monitor.state.value.tempScreenshotsAllowedUntilMs)
    }

    @Test
    fun screenProtectionMonitor_clampsDurationAndHandlesReplacementAndImmediateRevoke() = runTest {
        val monitor = ScreenProtectionMonitor(
            appContext = null,
            clockMs = { testScheduler.currentTime },
        )

        // Request 900s -> clamped to 300s.
        assertTrue(monitor.enableTemporaryScreenshots(durationSeconds = 900, scope = backgroundScope))
        assertEquals(300, monitor.state.value.remainingTempScreenshotSeconds)
        assertFalse(monitor.state.value.shouldFlagSecure)

        // Replace with shorter 5s window before advancing -> old timer must not interfere.
        advanceTimeBy(2_000L)
        runCurrent()
        assertTrue(monitor.enableTemporaryScreenshots(durationSeconds = 5, scope = backgroundScope))
        assertEquals(5, monitor.state.value.remainingTempScreenshotSeconds)

        // Immediate revoke cancels ticker and immediately restores FLAG_SECURE.
        monitor.revokeTemporaryScreenshots()
        assertTrue(monitor.state.value.shouldFlagSecure)
        assertEquals(0, monitor.state.value.remainingTempScreenshotSeconds)
        assertEquals(0L, monitor.state.value.tempScreenshotsAllowedUntilMs)

        // Advancing time afterwards keeps FLAG_SECURE enabled.
        advanceTimeBy(10_000L)
        runCurrent()
        assertTrue(monitor.state.value.shouldFlagSecure)
    }

    @Test
    fun screenProtectionMonitor_captureDetection_permanentlyRevokesTempWindowAndNotifiesListener() = runTest {
        val monitor = ScreenProtectionMonitor(
            appContext = null,
            clockMs = { testScheduler.currentTime },
        )
        val captureTransitions = mutableListOf<Boolean>()
        monitor.setOnCaptureStateChanged { captureTransitions.add(it) }

        assertTrue(monitor.enableTemporaryScreenshots(durationSeconds = 300, scope = backgroundScope))
        assertFalse(monitor.state.value.shouldFlagSecure)

        // Screen recording starts mid-window -> immediately forces FLAG_SECURE + Privacy Curtain.
        monitor.updateScreenRecordingActive(true)
        assertTrue(monitor.state.value.isScreenCaptured)
        assertTrue(monitor.state.value.shouldFlagSecure)
        assertTrue(monitor.state.value.shouldForcePrivacyCurtain)
        assertEquals(0L, monitor.state.value.tempScreenshotsAllowedUntilMs)
        assertEquals(listOf(true), captureTransitions)

        // Refuses temporary screenshots while recording is active.
        assertFalse(monitor.enableTemporaryScreenshots(durationSeconds = 60, scope = backgroundScope))

        // External display attaches while already recording -> no duplicate true transition, reason updates.
        monitor.updateExternalDisplayActive(true)
        assertEquals(ScreenProtectionPolicy.REASON_RECORDING_AND_CAST, monitor.state.value.captureReason)
        assertEquals(listOf(true), captureTransitions)

        // Recording stops, but external cast display still active -> capture stays ON!
        monitor.updateScreenRecordingActive(false)
        assertTrue(monitor.state.value.isScreenCaptured)
        assertEquals(ScreenProtectionPolicy.REASON_EXTERNAL_CAST_DISPLAY, monitor.state.value.captureReason)
        assertFalse(monitor.enableTemporaryScreenshots(durationSeconds = 60, scope = backgroundScope))

        // External display disconnects -> capture ends, listener receives false,
        // and previously revoked temporary window stays PERMANENTLY revoked (never resurrects!).
        monitor.updateExternalDisplayActive(false)
        assertFalse(monitor.state.value.isScreenCaptured)
        assertFalse(monitor.state.value.shouldForcePrivacyCurtain)
        assertTrue(monitor.state.value.shouldFlagSecure)
        assertEquals(0, monitor.state.value.remainingTempScreenshotSeconds)
        assertEquals(listOf(true, false), captureTransitions)
    }

    @Test
    fun screenProtectionMonitor_wallClockJumpPastExpiry_restoresFlagSecureImmediatelyOnTick() = runTest {
        var wallClockMs = 10_000L
        val monitor = ScreenProtectionMonitor(
            appContext = null,
            clockMs = { wallClockMs },
        )

        assertTrue(monitor.enableTemporaryScreenshots(durationSeconds = 120, scope = backgroundScope))
        runCurrent()
        assertFalse(monitor.state.value.shouldFlagSecure)

        // Simulate Doze/sleep wall-clock jump past the 120s deadline while ticker is suspended.
        wallClockMs += 150_000L
        advanceTimeBy(1_000L)
        runCurrent()

        assertTrue(monitor.state.value.shouldFlagSecure)
        assertEquals(0, monitor.state.value.remainingTempScreenshotSeconds)
    }

    // -------------------------------------------------------------------------
    // Part 3: IntegrityChecker Graduated Threat Shields & Detectors
    // -------------------------------------------------------------------------

    @Test
    fun integrityPolicy_cleanDevice_allowsAccessWithNoFindings() {
        val assessmentDefault = IntegrityChecker.evaluateThreatPolicy(
            signals = ThreatSignals(),
            hardBlockRootAndUsb = false,
        )
        assertEquals(ThreatAction.ALLOW, assessmentDefault.action)
        assertTrue(assessmentDefault.isClean)
        assertFalse(assessmentDefault.isHardBlocked)
        assertTrue(assessmentDefault.findings.isEmpty())
        assertTrue(assessmentDefault.hardBlockFindings.isEmpty())
        assertTrue(assessmentDefault.warnFindings.isEmpty())
        assertNull(assessmentDefault.summary)

        val assessmentStrict = IntegrityChecker.evaluateThreatPolicy(
            signals = ThreatSignals(),
            hardBlockRootAndUsb = true,
        )
        assertEquals(ThreatAction.ALLOW, assessmentStrict.action)
        assertNull(assessmentStrict.summary)
    }

    @Test
    fun integrityPolicy_activeTamperingSignals_alwaysHardBlockEvenWhenStrictPolicyDisabled() {
        val tamperingCases = listOf(
            ThreatSignals(debuggerAttached = true) to IntegrityChecker.CODE_DEBUGGER_ATTACHED,
            ThreatSignals(tracerPidActive = true) to IntegrityChecker.CODE_TRACER_PID_ACTIVE,
            ThreatSignals(fridaDetected = true) to IntegrityChecker.CODE_FRIDA_DETECTED,
            ThreatSignals(xposedDetected = true) to IntegrityChecker.CODE_XPOSED_DETECTED,
        )

        for ((signals, expectedCode) in tamperingCases) {
            val assessment = IntegrityChecker.evaluateThreatPolicy(
                signals = signals,
                hardBlockRootAndUsb = false,
            )
            assertEquals("Expected HARD_BLOCK for $expectedCode", ThreatAction.HARD_BLOCK, assessment.action)
            assertTrue(assessment.isHardBlocked)
            assertEquals(1, assessment.findings.size)
            assertEquals(1, assessment.hardBlockFindings.size)
            assertTrue(assessment.warnFindings.isEmpty())
            assertEquals(expectedCode, assessment.hardBlockFindings.first().code)
            assertEquals(ThreatSeverity.HARD_BLOCK, assessment.hardBlockFindings.first().severity)
            assertNotNull(assessment.summary)
            assertTrue(assessment.summary!!.contains("eNotesMgr"))
        }
    }

    @Test
    fun integrityPolicy_environmentRiskSignals_warnByDefaultAndHardBlockWhenStrictEnabled() {
        val warningCases = listOf(
            ThreatSignals(rootBinaryFound = true) to IntegrityChecker.CODE_ROOT_BINARY,
            ThreatSignals(magiskOrKernelSuDetected = true) to IntegrityChecker.CODE_MAGISK_KERNELSU,
            ThreatSignals(testKeysBuild = true) to IntegrityChecker.CODE_TEST_KEYS_BUILD,
            ThreatSignals(usbDebuggingEnabled = true) to IntegrityChecker.CODE_USB_DEBUGGING_ENABLED,
            ThreatSignals(
                suspiciousAccessibilityOverlays = listOf("SpyTapper (com.evil.spytap)"),
            ) to IntegrityChecker.CODE_ACCESSIBILITY_OVERLAY,
        )

        for ((signals, expectedCode) in warningCases) {
            val warnAssessment = IntegrityChecker.evaluateThreatPolicy(
                signals = signals,
                hardBlockRootAndUsb = false,
            )
            assertEquals("Expected WARN for $expectedCode", ThreatAction.WARN, warnAssessment.action)
            assertFalse(warnAssessment.isHardBlocked)
            assertTrue(warnAssessment.hardBlockFindings.isEmpty())
            assertEquals(1, warnAssessment.warnFindings.size)
            assertEquals(expectedCode, warnAssessment.warnFindings.first().code)
            assertEquals(ThreatSeverity.WARN_OR_BLOCK, warnAssessment.warnFindings.first().severity)
            assertNotNull(warnAssessment.summary)

            val strictAssessment = IntegrityChecker.evaluateThreatPolicy(
                signals = signals,
                hardBlockRootAndUsb = true,
            )
            assertEquals("Expected HARD_BLOCK under strict mode for $expectedCode", ThreatAction.HARD_BLOCK, strictAssessment.action)
            assertTrue(strictAssessment.isHardBlocked)
            assertTrue(strictAssessment.hardBlockFindings.isEmpty())
            assertEquals(1, strictAssessment.warnFindings.size)
            assertEquals(expectedCode, strictAssessment.warnFindings.first().code)
            assertNotNull(strictAssessment.summary)
            assertTrue(strictAssessment.summary!!.contains("eNotesMgr"))
        }
    }

    @Test
    fun integrityPolicy_combinedFridaAndRoot_hardBlocksAndPartitionsFindingsAccurately() {
        val assessment = IntegrityChecker.evaluateThreatPolicy(
            signals = ThreatSignals(
                fridaDetected = true,
                rootBinaryFound = true,
                usbDebuggingEnabled = true,
                suspiciousAccessibilityOverlays = listOf("OverlaySpy (com.evil.overlay)"),
            ),
            hardBlockRootAndUsb = false,
        )

        assertEquals(ThreatAction.HARD_BLOCK, assessment.action)
        assertEquals(4, assessment.findings.size)
        assertEquals(1, assessment.hardBlockFindings.size)
        assertEquals(IntegrityChecker.CODE_FRIDA_DETECTED, assessment.hardBlockFindings.single().code)
        assertEquals(3, assessment.warnFindings.size)
        assertEquals(
            setOf(
                IntegrityChecker.CODE_ROOT_BINARY,
                IntegrityChecker.CODE_USB_DEBUGGING_ENABLED,
                IntegrityChecker.CODE_ACCESSIBILITY_OVERLAY,
            ),
            assessment.warnFindings.map { it.code }.toSet(),
        )
        assertNotNull(assessment.summary)
        assertTrue(assessment.summary!!.contains("Frida"))

        // Legacy IntegrityReport bridge stays consistent.
        val legacy = assessment.toLegacyIntegrityReport()
        assertTrue(legacy.isCompromised)
        assertTrue(legacy.hasHookingFramework)
        assertTrue(legacy.isRooted)
        assertFalse(legacy.isDebuggerAttached)
        assertEquals(4, legacy.findings.size)
    }

    @Test
    fun integrityPolicy_blankAndAdversarialOverlayNames_sanitizedDeduplicatedAndBounded() {
        // Blank-only list must not trigger a false positive.
        val blankOnly = IntegrityChecker.evaluateThreatPolicy(
            signals = ThreatSignals(suspiciousAccessibilityOverlays = listOf("", "   ", "\n\t")),
            hardBlockRootAndUsb = true,
        )
        assertEquals(ThreatAction.ALLOW, blankOnly.action)
        assertTrue(blankOnly.findings.isEmpty())

        // Duplicate, control-char, BiDi override, and overflow (>5) list is sanitized cleanly.
        val adversarialList = listOf(
            "Evil\nApp\u202E(com.evil.one)",
            "Evil App (com.evil.one)",
            "App2 (com.evil.two)",
            "App3 (com.evil.three)",
            "App4 (com.evil.four)",
            "App5 (com.evil.five)",
            "App6 (com.evil.six)",
        )
        val assessment = IntegrityChecker.evaluateThreatPolicy(
            signals = ThreatSignals(suspiciousAccessibilityOverlays = adversarialList),
            hardBlockRootAndUsb = false,
        )
        assertEquals(ThreatAction.WARN, assessment.action)
        val detail = assessment.warnFindings.single().detail
        assertFalse(detail.contains('\n'))
        assertFalse(detail.contains('\u202E'))
        assertTrue(detail.contains("(+1 more)"))
    }

    @Test
    fun integrityChecker_tracerPidParser_handlesValidTracedAndMalformedProcStatus() {
        val cleanStatus = """
            Name:   enotesmgr
            State:  R (running)
            Tgid:   4200
            Pid:    4200
            TracerPid:	0
            Uid:    10240   10240   10240   10240
        """.trimIndent()
        assertEquals(0, IntegrityChecker.parseTracerPid(cleanStatus))
        assertFalse(IntegrityChecker.isTracerPidActive(cleanStatus))

        val tracedStatus = "Name:\tenotesmgr\r\nTracerPid:\t18423\r\nFDSize:\t128\r\n"
        assertEquals(18423, IntegrityChecker.parseTracerPid(tracedStatus))
        assertTrue(IntegrityChecker.isTracerPidActive(tracedStatus))

        // Malformed / empty / negative / garbage inputs never crash and fail safe to 0.
        assertEquals(0, IntegrityChecker.parseTracerPid(""))
        assertEquals(0, IntegrityChecker.parseTracerPid("   \n\t  "))
        assertEquals(0, IntegrityChecker.parseTracerPid("TracerPid: not_a_number"))
        assertEquals(0, IntegrityChecker.parseTracerPid("TracerPid: -42"))
        assertEquals(0, IntegrityChecker.parseTracerPid("FakeTracerPid: 9999"))
        assertFalse(IntegrityChecker.isTracerPidActive("corrupted binary \u0000 payload"))
    }

    @Test
    fun integrityChecker_accessibilityServiceAudit_flagsThirdPartyWindowReadersAndIgnoresSystemServices() {
        val canReadWindow = AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT

        // Third-party service with window content retrieval -> FLAGGED.
        assertTrue(
            IntegrityChecker.isSuspiciousAccessibilityService(
                capabilities = canReadWindow,
                applicationFlags = 0,
                packageName = "com.malicious.keylogger",
                ownPackageName = "com.ddastoor.enotesmgr",
            ),
        )

        // Stock Android system TalkBack (FLAG_SYSTEM) -> IGNORED (no false positive).
        assertFalse(
            IntegrityChecker.isSuspiciousAccessibilityService(
                capabilities = canReadWindow,
                applicationFlags = ApplicationInfo.FLAG_SYSTEM,
                packageName = "com.google.android.marvin.talkback",
                ownPackageName = "com.ddastoor.enotesmgr",
            ),
        )

        // Play-Store-updated system SwitchAccess / Accessibility Suite (FLAG_UPDATED_SYSTEM_APP) -> IGNORED.
        assertFalse(
            IntegrityChecker.isSuspiciousAccessibilityService(
                capabilities = canReadWindow,
                applicationFlags = ApplicationInfo.FLAG_UPDATED_SYSTEM_APP,
                packageName = "com.google.android.marvin.talkback",
                ownPackageName = "com.ddastoor.enotesmgr",
            ),
        )

        // Third-party service WITHOUT window-content read capability -> IGNORED.
        assertFalse(
            IntegrityChecker.isSuspiciousAccessibilityService(
                capabilities = 0,
                applicationFlags = 0,
                packageName = "com.benign.gesturehelper",
                ownPackageName = "com.ddastoor.enotesmgr",
            ),
        )

        // Own package excluded defensively.
        assertFalse(
            IntegrityChecker.isSuspiciousAccessibilityService(
                capabilities = canReadWindow,
                applicationFlags = 0,
                packageName = "com.ddastoor.enotesmgr",
                ownPackageName = "com.ddastoor.enotesmgr",
            ),
        )

        // Label formatting & adversarial truncation.
        assertEquals(
            "Tap Spy (com.evil.tap)",
            IntegrityChecker.formatAccessibilityServiceDisplayName("Tap\nSpy", "com.evil.tap", null),
        )
        assertEquals(
            "com.evil.tap",
            IntegrityChecker.formatAccessibilityServiceDisplayName("com.evil.tap", "com.evil.tap", null),
        )
        assertEquals(
            "com.evil.tap/.SpyService",
            IntegrityChecker.formatAccessibilityServiceDisplayName(null, null, "com.evil.tap/.SpyService"),
        )
        assertEquals(
            "Unknown Accessibility Service",
            IntegrityChecker.formatAccessibilityServiceDisplayName("  ", "", null),
        )
        val hugeLabel = "A".repeat(5_000)
        val formattedHuge = IntegrityChecker.formatAccessibilityServiceDisplayName(hugeLabel, "com.evil.huge", null)
        assertTrue(formattedHuge.length < 120)
    }

    @Test
    fun integrityChecker_collectSignalsFromInputs_separatesRootMagiskFridaXposedAndTracerPid() {
        val signals = IntegrityChecker.collectThreatSignalsFromInputs(
            buildTags = "release-keys,test-keys",
            existingPaths = setOf("/system/xbin/su", "/data/adb/ksu", "/data/local/tmp/frida-server"),
            procMapsContent = "7a200000-7a210000 r-xp 00000000 fd:01 5678 /data/adb/lspd/LSPosed.so\n",
            procStatusContent = "Name:\tenotesmgr\nTracerPid:\t777\n",
            debuggerConnected = false,
            xposedClassLoaded = false,
            usbDebuggingEnabled = true,
            suspiciousAccessibilityOverlays = listOf("ClickAssist (com.thirdparty.click)"),
        )

        assertFalse(signals.debuggerAttached)
        assertTrue(signals.tracerPidActive)
        assertTrue(signals.fridaDetected)
        assertTrue(signals.xposedDetected)
        assertTrue(signals.rootBinaryFound)
        assertTrue(signals.magiskOrKernelSuDetected)
        assertTrue(signals.testKeysBuild)
        assertTrue(signals.usbDebuggingEnabled)
        assertEquals(listOf("ClickAssist (com.thirdparty.click)"), signals.suspiciousAccessibilityOverlays)

        val assessment = IntegrityChecker.evaluateThreatPolicy(signals, hardBlockRootAndUsb = false)
        assertEquals(ThreatAction.HARD_BLOCK, assessment.action)
        assertEquals(3, assessment.hardBlockFindings.size) // TracerPid, Frida, Xposed
        assertEquals(5, assessment.warnFindings.size) // Root, Magisk/KSU, Test-Keys, USB, Accessibility
    }

    // -------------------------------------------------------------------------
    // Part 4: SessionSecurityController Beyond-Bitwarden Shield Enhancements
    // -------------------------------------------------------------------------

    @Test
    fun sessionController_externalScreenCapture_forcesCurtainAcrossForegroundAndSuspendUntilCleared() = runTest {
        var nowMs = 1_000L
        val controller = SessionSecurityController(
            scope = backgroundScope,
            onLockVault = {},
            clockMs = { nowMs },
            sessionTimeoutSeconds = 300,
            backgroundLockSeconds = null,
        )

        // Even BEFORE session starts (locked/unlock screen), external capture forces Privacy Curtain ON.
        assertFalse(controller.isPrivacyCurtainVisible.value)
        controller.setExternalScreenCaptureActive(true)
        assertTrue(controller.isExternalScreenCaptureActive())
        assertTrue(controller.isPrivacyCurtainVisible.value)

        // Starting session does NOT clear Privacy Curtain while capture is active.
        controller.startSession()
        assertTrue(controller.isPrivacyCurtainVisible.value)

        // Suspending timers (OAuth / SAF picker) does NOT clear Privacy Curtain while capture is active.
        controller.suspendTimers()
        assertTrue(controller.isPrivacyCurtainVisible.value)
        controller.resumeTimers()
        assertTrue(controller.isPrivacyCurtainVisible.value)

        // Backgrounding and foregrounding does NOT clear Privacy Curtain while capture is active.
        controller.onAppBackgrounded()
        assertTrue(controller.isPrivacyCurtainVisible.value)
        nowMs += 5_000L
        controller.onAppForegrounded()
        assertTrue(controller.isPrivacyCurtainVisible.value)

        // Stopping session does NOT clear Privacy Curtain while capture is active.
        controller.stopSession()
        assertTrue(controller.isPrivacyCurtainVisible.value)

        // Clearing external capture while in foreground hides Privacy Curtain cleanly.
        controller.setExternalScreenCaptureActive(false)
        assertFalse(controller.isExternalScreenCaptureActive())
        assertFalse(controller.isPrivacyCurtainVisible.value)

        // Edge case: capture clears while app is STILL backgrounded -> curtain MUST stay ON until foregrounded!
        controller.startSession()
        controller.onAppBackgrounded()
        controller.setExternalScreenCaptureActive(true)
        assertTrue(controller.isPrivacyCurtainVisible.value)

        controller.setExternalScreenCaptureActive(false)
        assertTrue(controller.isPrivacyCurtainVisible.value)

        nowMs += 2_000L
        controller.onAppForegrounded()
        assertFalse(controller.isPrivacyCurtainVisible.value)
    }

    @Test
    fun sessionController_revokesTemporaryScreenshotsOnBackgroundLockAndLogout() = runTest {
        var constructorClearedCount = 0
        var registeredRevokerCount = 0
        var lockCount = 0

        val controller = SessionSecurityController(
            scope = backgroundScope,
            onLockVault = { lockCount++ },
            clockMs = { testScheduler.currentTime },
            sessionTimeoutSeconds = 60,
            backgroundLockSeconds = 30,
            onSecurityStateCleared = { constructorClearedCount++ },
        )
        controller.registerTempScreenshotRevoker { registeredRevokerCount++ }

        // Backgrounding even before session starts revokes any temporary screenshot allowance.
        controller.onAppBackgrounded()
        assertEquals(1, constructorClearedCount)
        assertEquals(1, registeredRevokerCount)

        // Start session and background while timers are suspended (SAF/OAuth) -> STILL revokes temp screenshots!
        controller.startSession()
        controller.suspendTimers()
        controller.onAppBackgrounded()
        assertEquals(2, constructorClearedCount)
        assertEquals(2, registeredRevokerCount)
        assertEquals(0, lockCount)
        controller.resumeTimers()

        // Normal backgrounding revokes temp screenshots; delayed background lock also invokes revoker.
        controller.onAppBackgrounded()
        assertEquals(3, constructorClearedCount)
        assertEquals(3, registeredRevokerCount)
        advanceTimeBy(30_000L)
        runCurrent()
        assertEquals(1, lockCount)
        assertEquals(4, constructorClearedCount)
        assertEquals(4, registeredRevokerCount)

        // Inactivity timeout lock invokes revoker.
        controller.onAppForegrounded()
        controller.startSession()
        advanceTimeBy(60_000L)
        runCurrent()
        assertEquals(2, lockCount)
        assertEquals(5, constructorClearedCount)
        assertEquals(5, registeredRevokerCount)

        // Manual stopSession (logout / Lock button) invokes revoker.
        controller.startSession()
        controller.stopSession()
        assertEquals(6, constructorClearedCount)
        assertEquals(6, registeredRevokerCount)
    }

    @Test
    fun endToEnd_screenProtectionMonitorAndSessionSecurityController_coordinateShieldsCleanly() = runTest {
        val monitor = ScreenProtectionMonitor(
            appContext = null,
            clockMs = { testScheduler.currentTime },
        )
        val session = SessionSecurityController(
            scope = backgroundScope,
            onLockVault = {},
            clockMs = { testScheduler.currentTime },
            sessionTimeoutSeconds = 300,
            backgroundLockSeconds = null,
        )

        // Wire bidirectional Beyond-Bitwarden shields (same hook pattern Wave 1C uses in AppContainer).
        session.registerTempScreenshotRevoker { monitor.revokeTemporaryScreenshots() }
        monitor.setOnCaptureStateChanged { captured ->
            session.setExternalScreenCaptureActive(captured)
        }

        session.startSession()

        // 1. User enables temporary 5-minute screenshots -> FLAG_SECURE turns off.
        assertTrue(monitor.enableTemporaryScreenshots(scope = backgroundScope))
        assertFalse(monitor.state.value.shouldFlagSecure)
        assertFalse(session.isPrivacyCurtainVisible.value)

        // 2. User backgrounds app -> revoker immediately re-enables FLAG_SECURE and Privacy Curtain shows.
        session.onAppBackgrounded()
        assertTrue(monitor.state.value.shouldFlagSecure)
        assertEquals(0, monitor.state.value.remainingTempScreenshotSeconds)
        assertTrue(session.isPrivacyCurtainVisible.value)

        // 3. User returns to foreground -> Privacy Curtain hides, FLAG_SECURE stays ON.
        session.onAppForegrounded()
        assertFalse(session.isPrivacyCurtainVisible.value)
        assertTrue(monitor.state.value.shouldFlagSecure)

        // 4. User enables temporary screenshots again, then screen recording starts!
        assertTrue(monitor.enableTemporaryScreenshots(durationSeconds = 300, scope = backgroundScope))
        assertFalse(monitor.state.value.shouldFlagSecure)

        monitor.updateScreenRecordingActive(true)
        assertTrue(monitor.state.value.shouldFlagSecure)
        assertTrue(monitor.state.value.shouldForcePrivacyCurtain)
        assertTrue(session.isPrivacyCurtainVisible.value)

        // 5. Foreground resume while recording is still active CANNOT dismiss Privacy Curtain!
        session.onAppBackgrounded()
        session.onAppForegrounded()
        assertTrue(session.isPrivacyCurtainVisible.value)

        // 6. Screen recording stops -> Privacy Curtain lifts, and FLAG_SECURE remains permanently ON.
        monitor.updateScreenRecordingActive(false)
        assertFalse(session.isPrivacyCurtainVisible.value)
        assertTrue(monitor.state.value.shouldFlagSecure)
        assertEquals(0L, monitor.state.value.tempScreenshotsAllowedUntilMs)
    }
}
