package com.ddastoor.enotesmgr

import com.ddastoor.enotesmgr.security.AndroidKeystoreManager
import com.ddastoor.enotesmgr.security.IntegrityChecker
import com.ddastoor.enotesmgr.security.SessionSecurityController
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class SecurityLayerTest {

    // -------------------------------------------------------------------------
    // IntegrityChecker.evaluateIntegrity
    // -------------------------------------------------------------------------

    @Test
    fun integrityChecker_cleanDevice_reportsNotCompromised() {
        val report = IntegrityChecker.evaluateIntegrity(
            buildTags = "release-keys",
            existingPaths = emptySet(),
            procMapsContent = "7f8b000000-7f8b010000 r-xp 00000000 00:00 0 /system/lib64/libc.so\n",
            debuggerConnected = false,
        )

        assertFalse(report.isRooted)
        assertFalse(report.isDebuggerAttached)
        assertFalse(report.hasHookingFramework)
        assertFalse(report.isCompromised)
        assertTrue(report.findings.isEmpty())
    }

    @Test
    fun integrityChecker_rootPaths_reportsRooted() {
        val report = IntegrityChecker.evaluateIntegrity(
            buildTags = "release-keys",
            existingPaths = setOf("/system/xbin/su", "/data/adb/magisk", "/data/adb/ksu"),
            procMapsContent = "",
            debuggerConnected = false,
        )

        assertTrue(report.isRooted)
        assertFalse(report.isDebuggerAttached)
        assertFalse(report.hasHookingFramework)
        assertTrue(report.isCompromised)
        assertEquals(3, report.findings.size)
        assertTrue(report.findings.any { it.contains("/system/xbin/su") })
        assertTrue(report.findings.any { it.contains("/data/adb/magisk") })
        assertTrue(report.findings.any { it.contains("/data/adb/ksu") })
    }

    @Test
    fun integrityChecker_testKeysBuildTags_reportsRooted() {
        val report = IntegrityChecker.evaluateIntegrity(
            buildTags = "dev-keys,test-keys",
            existingPaths = emptySet(),
            procMapsContent = "",
            debuggerConnected = false,
        )

        assertTrue(report.isRooted)
        assertFalse(report.isDebuggerAttached)
        assertFalse(report.hasHookingFramework)
        assertTrue(report.isCompromised)
        assertTrue(report.findings.any { it.contains("test-keys", ignoreCase = true) })
    }

    @Test
    fun integrityChecker_fridaAndXposedInProcMaps_reportsHookingFrameworkCaseInsensitively() {
        val procMaps = """
            7a100000-7a120000 r-xp 00000000 fd:01 1234 /data/local/tmp/libFrida-gadget.so
            7a200000-7a210000 r-xp 00000000 fd:01 5678 /system/framework/XposedBridge.jar
            7a300000-7a310000 r-xp 00000000 fd:01 9012 /data/adb/lspd/LSPosed.so
            7a400000-7a410000 r-xp 00000000 fd:01 3456 /vendor/lib64/libsubstrate.so
        """.trimIndent()

        val report = IntegrityChecker.evaluateIntegrity(
            buildTags = "release-keys",
            existingPaths = emptySet(),
            procMapsContent = procMaps,
            debuggerConnected = false,
        )

        assertFalse(report.isRooted)
        assertFalse(report.isDebuggerAttached)
        assertTrue(report.hasHookingFramework)
        assertTrue(report.isCompromised)
        assertEquals(4, report.findings.size)
        assertTrue(report.findings.any { it.contains("frida", ignoreCase = true) })
        assertTrue(report.findings.any { it.contains("xposed", ignoreCase = true) })
        assertTrue(report.findings.any { it.contains("lsposed", ignoreCase = true) })
        assertTrue(report.findings.any { it.contains("substrate", ignoreCase = true) })
    }

    @Test
    fun integrityChecker_debuggerAttached_reportsDebugger() {
        val report = IntegrityChecker.evaluateIntegrity(
            buildTags = "release-keys",
            existingPaths = emptySet(),
            procMapsContent = "",
            debuggerConnected = true,
        )

        assertFalse(report.isRooted)
        assertTrue(report.isDebuggerAttached)
        assertFalse(report.hasHookingFramework)
        assertTrue(report.isCompromised)
        assertEquals(1, report.findings.size)
    }

    // -------------------------------------------------------------------------
    // AndroidKeystoreManager wire format & passthrough
    // -------------------------------------------------------------------------

    @Test
    fun keystoreManager_unwrappedPassthroughAndCodecRoundTrip() {
        val manager = AndroidKeystoreManager()
        val legacyPlaintext = """{"version":1,"notes":[]}"""
        assertEquals(legacyPlaintext, manager.unwrap(legacyPlaintext))

        val iv = ByteArray(12) { (it + 1).toByte() }
        val ciphertext = ByteArray(32) { (0xA0 + it).toByte() }
        val encoded = AndroidKeystoreManager.encodeWrappedBlob(iv, ciphertext)
        assertTrue(encoded.startsWith(AndroidKeystoreManager.WRAPPED_PREFIX))

        val decoded = AndroidKeystoreManager.decodeWrappedBlob(encoded)
        assertNotNull(decoded)
        assertArrayEquals(iv, decoded!!.first)
        assertArrayEquals(ciphertext, decoded.second)
        assertNull(AndroidKeystoreManager.decodeWrappedBlob("not-prefixed"))

        try {
            AndroidKeystoreManager.decodeWrappedBlob("${AndroidKeystoreManager.WRAPPED_PREFIX}malformed")
            fail("Expected IllegalArgumentException for malformed aksv1 payload")
        } catch (_: IllegalArgumentException) {
            // Expected
        }
    }

    // -------------------------------------------------------------------------
    // SessionSecurityController
    // -------------------------------------------------------------------------

    @Test
    fun sessionController_clampsSessionTimeoutBounds() = runTest {
        val controller = SessionSecurityController(
            scope = backgroundScope,
            onLockVault = {},
            clockMs = { testScheduler.currentTime },
            sessionTimeoutSeconds = 10,
        )
        assertEquals(60, controller.sessionTimeoutSeconds)

        controller.sessionTimeoutSeconds = 9999
        assertEquals(3600, controller.sessionTimeoutSeconds)

        controller.sessionTimeoutSeconds = 300
        assertEquals(300, controller.sessionTimeoutSeconds)
    }

    @Test
    fun sessionController_wallClockInactivityTimeout_locksOnTimerAndOnSleepWake() = runTest {
        // Case 1: Active timer expires after configured inactivity timeout.
        var lockCount = 0
        val timerController = SessionSecurityController(
            scope = backgroundScope,
            onLockVault = { lockCount++ },
            clockMs = { testScheduler.currentTime },
            sessionTimeoutSeconds = 120,
        )

        timerController.startSession()
        advanceTimeBy(119_000L)
        runCurrent()
        assertEquals(0, lockCount)

        // User activity resets the countdown.
        timerController.recordActivity()
        advanceTimeBy(119_000L)
        runCurrent()
        assertEquals(0, lockCount)

        advanceTimeBy(1_000L)
        runCurrent()
        assertEquals(1, lockCount)

        // Case 2: Wall clock jumps past timeout while coroutine timers are frozen (device Doze/sleep).
        var wallClockMs = 10_000L
        var sleepLockCount = 0
        val wallController = SessionSecurityController(
            scope = backgroundScope,
            onLockVault = { sleepLockCount++ },
            clockMs = { wallClockMs },
            sessionTimeoutSeconds = 60,
        )

        wallController.startSession()
        wallClockMs += 60_000L // Elapsed 60s wall-clock without advancing virtual coroutine time
        wallController.recordActivity() // Must lock immediately instead of resetting timer
        assertEquals(1, sleepLockCount)

        // Case 3: Wall-clock inactivity timeout enforced on foreground return.
        var fgLockCount = 0
        val fgController = SessionSecurityController(
            scope = backgroundScope,
            onLockVault = { fgLockCount++ },
            clockMs = { wallClockMs },
            sessionTimeoutSeconds = 60,
            backgroundLockSeconds = null,
        )
        fgController.startSession()
        fgController.onAppBackgrounded()
        wallClockMs += 61_000L
        fgController.onAppForegrounded()
        assertEquals(1, fgLockCount)
    }

    @Test
    fun sessionController_backgroundLockImmediate_locksRightAwayOnBackground() = runTest {
        var nowMs = 1_000L
        var lockCount = 0
        val controller = SessionSecurityController(
            scope = backgroundScope,
            onLockVault = { lockCount++ },
            clockMs = { nowMs },
            backgroundLockSeconds = 0,
        )

        controller.startSession()
        assertEquals(0, lockCount)

        controller.onAppBackgrounded()
        assertEquals(1, lockCount)
        assertTrue(controller.isPrivacyCurtainVisible.value)

        // Foregrounding clears curtain and does not double-lock.
        nowMs += 5_000L
        controller.onAppForegrounded()
        assertFalse(controller.isPrivacyCurtainVisible.value)
        assertEquals(1, lockCount)
    }

    @Test
    fun sessionController_backgroundLock30s_allowsQuickReturnAndLocksAfter30s() = runTest {
        var nowMs = 5_000L
        var lockCount = 0
        val controller = SessionSecurityController(
            scope = backgroundScope,
            onLockVault = { lockCount++ },
            clockMs = { nowMs },
            sessionTimeoutSeconds = 300,
            backgroundLockSeconds = 30,
        )

        controller.startSession()

        // Return after 29s -> remains unlocked.
        controller.onAppBackgrounded()
        nowMs += 29_000L
        controller.onAppForegrounded()
        assertEquals(0, lockCount)

        // Return after 30s (wall-clock jump) -> locks vault.
        controller.onAppBackgrounded()
        nowMs += 30_000L
        controller.onAppForegrounded()
        assertEquals(1, lockCount)

        // Also verify background coroutine timer triggers at 30s while remaining backgrounded.
        var timerLockCount = 0
        val timedController = SessionSecurityController(
            scope = backgroundScope,
            onLockVault = { timerLockCount++ },
            clockMs = { testScheduler.currentTime },
            sessionTimeoutSeconds = 300,
            backgroundLockSeconds = 30,
        )
        timedController.startSession()
        timedController.onAppBackgrounded()
        advanceTimeBy(29_999L)
        runCurrent()
        assertEquals(0, timerLockCount)

        advanceTimeBy(1L)
        runCurrent()
        assertEquals(1, timerLockCount)

        // Returning to foreground does not double-lock.
        timedController.onAppForegrounded()
        assertEquals(1, timerLockCount)
    }

    @Test
    fun sessionController_sensitiveAutoRelock30s_relocksNoteOnlyLeavingVaultUnlocked() = runTest {
        var nowMs = 10_000L
        var vaultLocks = 0
        var sensitiveRelocks = 0

        val controller = SessionSecurityController(
            scope = backgroundScope,
            onLockVault = { vaultLocks++ },
            onRelockSensitiveNote = { sensitiveRelocks++ },
            clockMs = { nowMs },
            sessionTimeoutSeconds = 300,
            backgroundLockSeconds = null,
            sensitiveRelockSeconds = 30,
        )

        controller.startSession()
        controller.setSensitiveNoteOpen(true)

        // Brief 15s background trip -> neither vault nor sensitive note locks.
        controller.onAppBackgrounded()
        nowMs += 15_000L
        controller.onAppForegrounded()
        assertEquals(0, vaultLocks)
        assertEquals(0, sensitiveRelocks)

        // 30s background trip -> sensitive note auto-relocks, main vault stays unlocked.
        controller.onAppBackgrounded()
        nowMs += 30_000L
        controller.onAppForegrounded()
        assertEquals(0, vaultLocks)
        assertEquals(1, sensitiveRelocks)

        // Subsequent background trip after sensitive note already closed does not re-fire relock.
        controller.onAppBackgrounded()
        nowMs += 45_000L
        controller.onAppForegrounded()
        assertEquals(0, vaultLocks)
        assertEquals(1, sensitiveRelocks)

        // When sensitiveRelockSeconds == 0 (Off), sensitive note stays open across backgrounding.
        controller.sensitiveRelockSeconds = 0
        controller.setSensitiveNoteOpen(true)
        controller.onAppBackgrounded()
        nowMs += 60_000L
        controller.onAppForegrounded()
        assertEquals(0, vaultLocks)
        assertEquals(1, sensitiveRelocks)
    }

    @Test
    fun sessionController_suspendTimers_preventsFalseLockDuringOAuthOrSafPicker() = runTest {
        var nowMs = 1_000L
        var vaultLocks = 0
        var sensitiveRelocks = 0

        val controller = SessionSecurityController(
            scope = backgroundScope,
            onLockVault = { vaultLocks++ },
            onRelockSensitiveNote = { sensitiveRelocks++ },
            clockMs = { nowMs },
            sessionTimeoutSeconds = 60,
            backgroundLockSeconds = 0, // Strictest setting: Immediate lock on background
            sensitiveRelockSeconds = 15,
        )

        controller.startSession()
        controller.setSensitiveNoteOpen(true)
        assertFalse(controller.isSuspended())

        // Suspend timers before launching OAuth consent / SAF file picker.
        controller.suspendTimers()
        assertTrue(controller.isSuspended())

        // Nested suspension supported cleanly.
        controller.suspendTimers()
        controller.onAppBackgrounded()
        assertFalse(controller.isPrivacyCurtainVisible.value)
        assertEquals(0, vaultLocks)
        assertEquals(0, sensitiveRelocks)

        // Spend 10 minutes outside the app inside the system picker / OAuth flow.
        nowMs += 600_000L
        advanceTimeBy(600_000L)
        runCurrent()

        controller.onAppForegrounded()
        assertEquals(0, vaultLocks)
        assertEquals(0, sensitiveRelocks)

        // First resume still suspended (nested count 2 -> 1).
        controller.resumeTimers()
        assertTrue(controller.isSuspended())

        // Second resume restores full session timeout window cleanly.
        controller.resumeTimers()
        assertFalse(controller.isSuspended())
        assertEquals(0, vaultLocks)
        assertEquals(0, sensitiveRelocks)

        // After resuming, backgrounding now enforces Immediate lock again.
        controller.onAppBackgrounded()
        assertEquals(1, vaultLocks)
    }

    @Test
    fun sessionController_privacyCurtainVisibilityLifecycle() = runTest {
        var nowMs = 1_000L
        val controller = SessionSecurityController(
            scope = backgroundScope,
            onLockVault = {},
            clockMs = { nowMs },
            sessionTimeoutSeconds = 300,
            backgroundLockSeconds = null,
        )

        // Before session starts (vault locked), curtain stays hidden even if backgrounded.
        assertFalse(controller.isPrivacyCurtainVisible.value)
        controller.onAppBackgrounded()
        assertFalse(controller.isPrivacyCurtainVisible.value)

        // Active session: background shows curtain, foreground hides it.
        controller.startSession()
        assertFalse(controller.isPrivacyCurtainVisible.value)

        controller.onAppBackgrounded()
        assertTrue(controller.isPrivacyCurtainVisible.value)

        nowMs += 5_000L
        controller.onAppForegrounded()
        assertFalse(controller.isPrivacyCurtainVisible.value)

        // Stopping session while backgrounded also clears privacy curtain.
        controller.onAppBackgrounded()
        assertTrue(controller.isPrivacyCurtainVisible.value)
        controller.stopSession()
        assertFalse(controller.isPrivacyCurtainVisible.value)
    }
}
