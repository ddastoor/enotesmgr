package com.ddastoor.enotesmgr.security

import android.os.SystemClock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * Wall-clock session security controller enforcing:
 * - Inactivity auto-lock (`60..3600` seconds, default `300`)
 * - Lock-on-background (`null` = Normal, `0` = Immediate, or positive delay e.g. `30`/`60`)
 * - Sensitive note auto-re-lock (`0` = Off, `15`, `30` default, `60`) leaving the main vault unlocked
 * - Privacy Curtain visibility when backgrounded OR while external screen capture/casting is active
 * - Immediate security-state cleanup callbacks (e.g. revoking temporary screenshot windows) on
 *   background, lock, or logout
 * - Reference-counted timer suspension (`suspendTimers` / `resumeTimers`) for OAuth / SAF pickers
 *
 * Uses wall-clock timestamps ([clockMs]) so sleep/Doze pauses never leave sessions unlocked past expiry.
 */
class SessionSecurityController(
    private val scope: CoroutineScope,
    private val onLockVault: () -> Unit,
    private val onRelockSensitiveNote: () -> Unit = {},
    private val clockMs: () -> Long = { SystemClock.elapsedRealtime() },
    sessionTimeoutSeconds: Int = DEFAULT_SESSION_TIMEOUT_SECONDS,
    backgroundLockSeconds: Int? = null,
    sensitiveRelockSeconds: Int = DEFAULT_SENSITIVE_RELOCK_SECONDS,
    private val onSecurityStateCleared: (() -> Unit)? = null,
) {
    private val lock = Any()

    private val _isPrivacyCurtainVisible = MutableStateFlow(false)
    val isPrivacyCurtainVisible: StateFlow<Boolean> = _isPrivacyCurtainVisible.asStateFlow()

    private var _sessionTimeoutSeconds: Int = clampSessionTimeout(sessionTimeoutSeconds)
    var sessionTimeoutSeconds: Int
        get() = synchronized(lock) { _sessionTimeoutSeconds }
        set(value) {
            var shouldLock = false
            var revoker: (() -> Unit)? = null
            synchronized(lock) {
                _sessionTimeoutSeconds = clampSessionTimeout(value)
                if (sessionActive && !isSuspendedLocked()) {
                    val now = clockMs()
                    if (isInactivityExpiredLocked(now)) {
                        clearActiveSessionForLockLocked()
                        shouldLock = true
                        revoker = tempScreenshotRevoker
                    } else {
                        scheduleInactivityTimerLocked(now)
                    }
                }
            }
            if (shouldLock) {
                notifySecurityStateCleared(revoker)
                onLockVault()
            }
        }

    private var _backgroundLockSeconds: Int? = normalizeBackgroundLock(backgroundLockSeconds)
    var backgroundLockSeconds: Int?
        get() = synchronized(lock) { _backgroundLockSeconds }
        set(value) {
            var shouldLock = false
            var revoker: (() -> Unit)? = null
            synchronized(lock) {
                _backgroundLockSeconds = normalizeBackgroundLock(value)
                if (sessionActive && isBackgrounded && !isSuspendedLocked()) {
                    bgLockJob?.cancel()
                    bgLockJob = null
                    val now = clockMs()
                    val bgSec = _backgroundLockSeconds
                    val hiddenAt = hiddenSinceMs
                    if (bgSec != null && hiddenAt != null) {
                        val graceRemainingMs = graceRemainingMsLocked(now)
                        val effectiveRemainingMs = maxOf(bgSec * 1000L - (now - hiddenAt), graceRemainingMs)
                        if (effectiveRemainingMs <= 0L) {
                            clearActiveSessionForLockLocked()
                            shouldLock = true
                            revoker = tempScreenshotRevoker
                        } else {
                            scheduleBackgroundLockTimerLocked(now, effectiveRemainingMs)
                        }
                    }
                }
            }
            if (shouldLock) {
                notifySecurityStateCleared(revoker)
                onLockVault()
            }
        }

    private var _sensitiveRelockSeconds: Int = sensitiveRelockSeconds.coerceAtLeast(0)
    var sensitiveRelockSeconds: Int
        get() = synchronized(lock) { _sensitiveRelockSeconds }
        set(value) {
            var shouldRelock = false
            synchronized(lock) {
                _sensitiveRelockSeconds = value.coerceAtLeast(0)
                if (sessionActive && isBackgrounded && sensitiveNoteOpen && !isSuspendedLocked()) {
                    sensitiveRelockJob?.cancel()
                    sensitiveRelockJob = null
                    val now = clockMs()
                    val relockSec = _sensitiveRelockSeconds
                    val hiddenAt = sensitiveHiddenSinceMs
                    if (relockSec > 0 && hiddenAt != null) {
                        val remainingMs = relockSec * 1000L - (now - hiddenAt)
                        if (remainingMs <= 0L) {
                            sensitiveNoteOpen = false
                            sensitiveHiddenSinceMs = null
                            shouldRelock = true
                        } else {
                            scheduleSensitiveRelockTimerLocked(now, remainingMs)
                        }
                    }
                }
            }
            if (shouldRelock) {
                onRelockSensitiveNote()
            }
        }

    private var sessionActive: Boolean = false
    private var isBackgrounded: Boolean = false
    private var backgroundCurtainRequested: Boolean = false
    private var externalScreenCaptureActive: Boolean = false
    private var sensitiveNoteOpen: Boolean = false
    private var suspendCount: Int = 0
    private var lastActivityMs: Long = 0L
    private var hiddenSinceMs: Long? = null
    private var sensitiveHiddenSinceMs: Long? = null
    private var autofillGraceUntilMs: Long = 0L

    private var tempScreenshotRevoker: (() -> Unit)? = null

    private var inactivityJob: Job? = null
    private var bgLockJob: Job? = null
    private var sensitiveRelockJob: Job? = null

    /**
     * Registers (or clears) a revoker callback invoked whenever the app moves to the background,
     * locks the vault, or logs out/stops the session (e.g., to immediately revoke temporary
     * screenshot allowances and restore `FLAG_SECURE`).
     */
    fun registerTempScreenshotRevoker(revoker: (() -> Unit)?) {
        synchronized(lock) {
            tempScreenshotRevoker = revoker
        }
    }

    /**
     * Forces the Privacy Curtain ON whenever external screen recording or cast/external-display
     * mirroring is active, independent of app focus, foreground transitions, or timer suspension.
     * The curtain cannot be cleared while [active] remains `true`.
     */
    fun setExternalScreenCaptureActive(active: Boolean) {
        synchronized(lock) {
            externalScreenCaptureActive = active
            updatePrivacyCurtainLocked()
        }
    }

    fun isExternalScreenCaptureActive(): Boolean = synchronized(lock) { externalScreenCaptureActive }

    /**
     * Grants a short wall-clock grace window so returning from `AutofillAuthActivity` to a target
     * app does not synchronously wipe the active autofill bridge when [backgroundLockSeconds] is
     * `0` (Immediate).
     *
     * Privacy Curtain and temporary screenshot revocation still activate immediately when
     * backgrounded, and explicit lock/logout ([stopSession]) always clears the grace window.
     */
    fun grantAutofillReturnGraceWindow(durationMs: Long = DEFAULT_AUTOFILL_RETURN_GRACE_MS) {
        synchronized(lock) {
            val clamped = durationMs.coerceIn(
                MIN_AUTOFILL_RETURN_GRACE_MS,
                MAX_AUTOFILL_RETURN_GRACE_MS,
            )
            val now = clockMs()
            val deadline = if (Long.MAX_VALUE - clamped < now) {
                Long.MAX_VALUE
            } else {
                now + clamped
            }
            autofillGraceUntilMs = maxOf(autofillGraceUntilMs, deadline)
        }
    }

    /**
     * Clears any active autofill-return grace window immediately.
     */
    fun clearAutofillReturnGraceWindow() {
        synchronized(lock) {
            autofillGraceUntilMs = 0L
        }
    }

    fun startSession() {
        var shouldLock = false
        var revoker: (() -> Unit)? = null
        synchronized(lock) {
            val now = clockMs()
            if (!sessionActive) {
                sessionActive = true
                isBackgrounded = false
                lastActivityMs = now
                hiddenSinceMs = null
                sensitiveHiddenSinceMs = null
                backgroundCurtainRequested = false
                updatePrivacyCurtainLocked()
            }
            if (!isSuspendedLocked()) {
                if (isInactivityExpiredLocked(now)) {
                    clearActiveSessionForLockLocked()
                    shouldLock = true
                    revoker = tempScreenshotRevoker
                } else {
                    scheduleInactivityTimerLocked(now)
                }
            }
        }
        if (shouldLock) {
            notifySecurityStateCleared(revoker)
            onLockVault()
        }
    }

    fun stopSession() {
        val revoker: (() -> Unit)? = synchronized(lock) {
            cancelAllJobsLocked()
            sessionActive = false
            isBackgrounded = false
            sensitiveNoteOpen = false
            suspendCount = 0
            hiddenSinceMs = null
            sensitiveHiddenSinceMs = null
            autofillGraceUntilMs = 0L
            backgroundCurtainRequested = false
            updatePrivacyCurtainLocked()
            tempScreenshotRevoker
        }
        notifySecurityStateCleared(revoker)
    }

    fun recordActivity() {
        var shouldLock = false
        var revoker: (() -> Unit)? = null
        synchronized(lock) {
            if (!sessionActive) return
            val now = clockMs()
            if (!isSuspendedLocked() && isInactivityExpiredLocked(now)) {
                clearActiveSessionForLockLocked()
                shouldLock = true
                revoker = tempScreenshotRevoker
            } else {
                lastActivityMs = now
                if (!isSuspendedLocked()) {
                    scheduleInactivityTimerLocked(now)
                }
            }
        }
        if (shouldLock) {
            notifySecurityStateCleared(revoker)
            onLockVault()
        }
    }

    fun suspendTimers() {
        synchronized(lock) {
            suspendCount++
            cancelAllJobsLocked()
            hiddenSinceMs = null
            sensitiveHiddenSinceMs = null
            backgroundCurtainRequested = false
            updatePrivacyCurtainLocked()
        }
    }

    fun resumeTimers() {
        synchronized(lock) {
            suspendCount = (suspendCount - 1).coerceAtLeast(0)
            if (suspendCount == 0 && sessionActive) {
                val now = clockMs()
                lastActivityMs = now
                scheduleInactivityTimerLocked(now)
            }
        }
    }

    fun isSuspended(): Boolean = synchronized(lock) { isSuspendedLocked() }

    fun setSensitiveNoteOpen(open: Boolean) {
        synchronized(lock) {
            sensitiveNoteOpen = open
            if (!open) {
                sensitiveHiddenSinceMs = null
                sensitiveRelockJob?.cancel()
                sensitiveRelockJob = null
            } else if (sessionActive && isBackgrounded && !isSuspendedLocked()) {
                val now = clockMs()
                sensitiveHiddenSinceMs = now
                val relockSec = _sensitiveRelockSeconds
                if (relockSec > 0) {
                    scheduleSensitiveRelockTimerLocked(now, relockSec * 1000L)
                }
            }
        }
    }

    fun onAppBackgrounded() {
        var shouldLock = false
        val revoker: (() -> Unit)? = synchronized(lock) {
            val currentRevoker = tempScreenshotRevoker
            if (!sessionActive || isSuspendedLocked()) {
                return@synchronized currentRevoker
            }

            isBackgrounded = true
            backgroundCurtainRequested = true
            updatePrivacyCurtainLocked()

            val now = clockMs()
            hiddenSinceMs = now
            cancelBackgroundJobsLocked()

            val bgSec = _backgroundLockSeconds
            val graceRemainingMs = graceRemainingMsLocked(now)
            if (bgSec == 0 && graceRemainingMs == 0L) {
                clearActiveSessionForLockLocked()
                shouldLock = true
            } else {
                if (bgSec == 0) {
                    scheduleBackgroundLockTimerLocked(now, graceRemainingMs)
                } else if (bgSec != null && bgSec > 0) {
                    scheduleBackgroundLockTimerLocked(now, maxOf(bgSec * 1000L, graceRemainingMs))
                }
                if (sensitiveNoteOpen) {
                    sensitiveHiddenSinceMs = now
                    val relockSec = _sensitiveRelockSeconds
                    if (relockSec > 0) {
                        scheduleSensitiveRelockTimerLocked(now, relockSec * 1000L)
                    }
                }
            }
            currentRevoker
        }

        notifySecurityStateCleared(revoker)
        if (shouldLock) {
            onLockVault()
        }
    }

    fun onAppForegrounded() {
        var shouldLock = false
        var shouldRelockSensitive = false
        var revoker: (() -> Unit)? = null

        synchronized(lock) {
            isBackgrounded = false
            backgroundCurtainRequested = false
            updatePrivacyCurtainLocked()
            cancelBackgroundJobsLocked()

            val hiddenAt = hiddenSinceMs
            hiddenSinceMs = null
            val sensitiveHiddenAt = sensitiveHiddenSinceMs
            sensitiveHiddenSinceMs = null

            if (!sessionActive || isSuspendedLocked()) {
                return
            }

            val now = clockMs()

            if (isInactivityExpiredLocked(now)) {
                clearActiveSessionForLockLocked()
                shouldLock = true
                revoker = tempScreenshotRevoker
            } else {
                val bgSec = _backgroundLockSeconds
                val inAutofillGrace = now < autofillGraceUntilMs
                if (!inAutofillGrace && hiddenAt != null && bgSec != null && (now - hiddenAt) >= bgSec * 1000L) {
                    clearActiveSessionForLockLocked()
                    shouldLock = true
                    revoker = tempScreenshotRevoker
                } else {
                    val relockSec = _sensitiveRelockSeconds
                    if (
                        sensitiveNoteOpen &&
                        sensitiveHiddenAt != null &&
                        relockSec > 0 &&
                        (now - sensitiveHiddenAt) >= relockSec * 1000L
                    ) {
                        sensitiveNoteOpen = false
                        shouldRelockSensitive = true
                    }
                    scheduleInactivityTimerLocked(now)
                }
            }
        }

        if (shouldLock) {
            notifySecurityStateCleared(revoker)
            onLockVault()
        } else if (shouldRelockSensitive) {
            onRelockSensitiveNote()
        }
    }

    private fun updatePrivacyCurtainLocked() {
        _isPrivacyCurtainVisible.value = backgroundCurtainRequested || externalScreenCaptureActive
    }

    private fun notifySecurityStateCleared(revoker: (() -> Unit)?) {
        onSecurityStateCleared?.invoke()
        revoker?.invoke()
    }

    private fun isSuspendedLocked(): Boolean = suspendCount > 0

    private fun isInactivityExpiredLocked(nowMs: Long): Boolean {
        return (nowMs - lastActivityMs) >= _sessionTimeoutSeconds * 1000L
    }

    private fun clearActiveSessionForLockLocked() {
        cancelAllJobsLocked()
        sessionActive = false
        hiddenSinceMs = null
        sensitiveHiddenSinceMs = null
        sensitiveNoteOpen = false
        autofillGraceUntilMs = 0L
    }

    private fun graceRemainingMsLocked(nowMs: Long): Long {
        val until = autofillGraceUntilMs
        if (until <= nowMs) return 0L
        val diff = until - nowMs
        return if (diff < 0L) Long.MAX_VALUE else diff
    }

    private fun cancelBackgroundJobsLocked() {
        bgLockJob?.cancel()
        bgLockJob = null
        sensitiveRelockJob?.cancel()
        sensitiveRelockJob = null
    }

    private fun cancelAllJobsLocked() {
        inactivityJob?.cancel()
        inactivityJob = null
        cancelBackgroundJobsLocked()
    }

    private fun scheduleInactivityTimerLocked(nowMs: Long) {
        inactivityJob?.cancel()
        inactivityJob = null
        if (!sessionActive || isSuspendedLocked()) return

        val remainingMs = (_sessionTimeoutSeconds * 1000L - (nowMs - lastActivityMs)).coerceAtLeast(0L)
        inactivityJob = scope.launch {
            delay(remainingMs)
            onInactivityTimerFired(scheduledAtClockMs = nowMs)
        }
    }

    private fun onInactivityTimerFired(scheduledAtClockMs: Long) {
        var shouldLock = false
        var revoker: (() -> Unit)? = null
        synchronized(lock) {
            if (!sessionActive || isSuspendedLocked()) return
            val now = clockMs()
            if (isInactivityExpiredLocked(now)) {
                clearActiveSessionForLockLocked()
                shouldLock = true
                revoker = tempScreenshotRevoker
            } else if (now > scheduledAtClockMs) {
                scheduleInactivityTimerLocked(now)
            }
        }
        if (shouldLock) {
            notifySecurityStateCleared(revoker)
            onLockVault()
        }
    }

    private fun scheduleBackgroundLockTimerLocked(nowMs: Long, delayMs: Long) {
        bgLockJob?.cancel()
        bgLockJob = scope.launch {
            delay(delayMs.coerceAtLeast(0L))
            onBackgroundLockTimerFired(scheduledAtClockMs = nowMs)
        }
    }

    private fun onBackgroundLockTimerFired(scheduledAtClockMs: Long) {
        var shouldLock = false
        var revoker: (() -> Unit)? = null
        synchronized(lock) {
            if (!sessionActive || isSuspendedLocked() || !isBackgrounded) return
            val hiddenAt = hiddenSinceMs ?: return
            val bgSec = _backgroundLockSeconds ?: return
            val now = clockMs()
            val graceRemainingMs = graceRemainingMsLocked(now)
            val effectiveRemainingMs = maxOf(bgSec * 1000L - (now - hiddenAt), graceRemainingMs)
            if (effectiveRemainingMs <= 0L) {
                clearActiveSessionForLockLocked()
                shouldLock = true
                revoker = tempScreenshotRevoker
            } else if (now > scheduledAtClockMs || graceRemainingMs > 0L) {
                scheduleBackgroundLockTimerLocked(now, effectiveRemainingMs)
            }
        }
        if (shouldLock) {
            notifySecurityStateCleared(revoker)
            onLockVault()
        }
    }

    private fun scheduleSensitiveRelockTimerLocked(nowMs: Long, delayMs: Long) {
        sensitiveRelockJob?.cancel()
        sensitiveRelockJob = scope.launch {
            delay(delayMs.coerceAtLeast(0L))
            onSensitiveRelockTimerFired(scheduledAtClockMs = nowMs)
        }
    }

    private fun onSensitiveRelockTimerFired(scheduledAtClockMs: Long) {
        var shouldRelock = false
        synchronized(lock) {
            if (!sessionActive || isSuspendedLocked() || !isBackgrounded || !sensitiveNoteOpen) return
            val hiddenAt = sensitiveHiddenSinceMs ?: return
            val relockSec = _sensitiveRelockSeconds
            if (relockSec <= 0) return
            val now = clockMs()
            val remainingMs = relockSec * 1000L - (now - hiddenAt)
            if (remainingMs <= 0L) {
                sensitiveNoteOpen = false
                sensitiveHiddenSinceMs = null
                shouldRelock = true
            } else if (now > scheduledAtClockMs) {
                scheduleSensitiveRelockTimerLocked(now, remainingMs)
            }
        }
        if (shouldRelock) {
            onRelockSensitiveNote()
        }
    }

    companion object {
        const val MIN_SESSION_TIMEOUT_SECONDS = 60
        const val MAX_SESSION_TIMEOUT_SECONDS = 3600
        const val DEFAULT_SESSION_TIMEOUT_SECONDS = 300
        const val DEFAULT_SENSITIVE_RELOCK_SECONDS = 30
        const val DEFAULT_AUTOFILL_RETURN_GRACE_MS: Long = 5_000L
        const val MIN_AUTOFILL_RETURN_GRACE_MS: Long = 1_000L
        const val MAX_AUTOFILL_RETURN_GRACE_MS: Long = 15_000L

        private fun clampSessionTimeout(seconds: Int): Int =
            seconds.coerceIn(MIN_SESSION_TIMEOUT_SECONDS, MAX_SESSION_TIMEOUT_SECONDS)

        private fun normalizeBackgroundLock(seconds: Int?): Int? =
            seconds?.coerceAtLeast(0)
    }
}
