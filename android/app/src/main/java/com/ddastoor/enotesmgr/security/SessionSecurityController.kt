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
 * - Privacy Curtain visibility when backgrounded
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
) {
    private val lock = Any()

    private val _isPrivacyCurtainVisible = MutableStateFlow(false)
    val isPrivacyCurtainVisible: StateFlow<Boolean> = _isPrivacyCurtainVisible.asStateFlow()

    private var _sessionTimeoutSeconds: Int = clampSessionTimeout(sessionTimeoutSeconds)
    var sessionTimeoutSeconds: Int
        get() = synchronized(lock) { _sessionTimeoutSeconds }
        set(value) {
            var shouldLock = false
            synchronized(lock) {
                _sessionTimeoutSeconds = clampSessionTimeout(value)
                if (sessionActive && !isSuspendedLocked()) {
                    val now = clockMs()
                    if (isInactivityExpiredLocked(now)) {
                        clearActiveSessionForLockLocked()
                        shouldLock = true
                    } else {
                        scheduleInactivityTimerLocked(now)
                    }
                }
            }
            if (shouldLock) {
                onLockVault()
            }
        }

    private var _backgroundLockSeconds: Int? = normalizeBackgroundLock(backgroundLockSeconds)
    var backgroundLockSeconds: Int?
        get() = synchronized(lock) { _backgroundLockSeconds }
        set(value) {
            var shouldLock = false
            synchronized(lock) {
                _backgroundLockSeconds = normalizeBackgroundLock(value)
                if (sessionActive && isBackgrounded && !isSuspendedLocked()) {
                    bgLockJob?.cancel()
                    bgLockJob = null
                    val now = clockMs()
                    val bgSec = _backgroundLockSeconds
                    val hiddenAt = hiddenSinceMs
                    if (bgSec != null && hiddenAt != null) {
                        val remainingMs = bgSec * 1000L - (now - hiddenAt)
                        if (remainingMs <= 0L) {
                            clearActiveSessionForLockLocked()
                            shouldLock = true
                        } else {
                            scheduleBackgroundLockTimerLocked(now, remainingMs)
                        }
                    }
                }
            }
            if (shouldLock) {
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
    private var sensitiveNoteOpen: Boolean = false
    private var suspendCount: Int = 0
    private var lastActivityMs: Long = 0L
    private var hiddenSinceMs: Long? = null
    private var sensitiveHiddenSinceMs: Long? = null

    private var inactivityJob: Job? = null
    private var bgLockJob: Job? = null
    private var sensitiveRelockJob: Job? = null

    fun startSession() {
        var shouldLock = false
        synchronized(lock) {
            val now = clockMs()
            if (!sessionActive) {
                sessionActive = true
                isBackgrounded = false
                lastActivityMs = now
                hiddenSinceMs = null
                sensitiveHiddenSinceMs = null
                _isPrivacyCurtainVisible.value = false
            }
            if (!isSuspendedLocked()) {
                if (isInactivityExpiredLocked(now)) {
                    clearActiveSessionForLockLocked()
                    shouldLock = true
                } else {
                    scheduleInactivityTimerLocked(now)
                }
            }
        }
        if (shouldLock) {
            onLockVault()
        }
    }

    fun stopSession() {
        synchronized(lock) {
            cancelAllJobsLocked()
            sessionActive = false
            isBackgrounded = false
            sensitiveNoteOpen = false
            suspendCount = 0
            hiddenSinceMs = null
            sensitiveHiddenSinceMs = null
            _isPrivacyCurtainVisible.value = false
        }
    }

    fun recordActivity() {
        var shouldLock = false
        synchronized(lock) {
            if (!sessionActive) return
            val now = clockMs()
            if (!isSuspendedLocked() && isInactivityExpiredLocked(now)) {
                clearActiveSessionForLockLocked()
                shouldLock = true
            } else {
                lastActivityMs = now
                if (!isSuspendedLocked()) {
                    scheduleInactivityTimerLocked(now)
                }
            }
        }
        if (shouldLock) {
            onLockVault()
        }
    }

    fun suspendTimers() {
        synchronized(lock) {
            suspendCount++
            cancelAllJobsLocked()
            hiddenSinceMs = null
            sensitiveHiddenSinceMs = null
            _isPrivacyCurtainVisible.value = false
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
        synchronized(lock) {
            if (!sessionActive || isSuspendedLocked()) return

            isBackgrounded = true
            _isPrivacyCurtainVisible.value = true

            val now = clockMs()
            hiddenSinceMs = now
            cancelBackgroundJobsLocked()

            val bgSec = _backgroundLockSeconds
            if (bgSec == 0) {
                clearActiveSessionForLockLocked()
                shouldLock = true
            } else {
                if (bgSec != null && bgSec > 0) {
                    scheduleBackgroundLockTimerLocked(now, bgSec * 1000L)
                }
                if (sensitiveNoteOpen) {
                    sensitiveHiddenSinceMs = now
                    val relockSec = _sensitiveRelockSeconds
                    if (relockSec > 0) {
                        scheduleSensitiveRelockTimerLocked(now, relockSec * 1000L)
                    }
                }
            }
        }
        if (shouldLock) {
            onLockVault()
        }
    }

    fun onAppForegrounded() {
        var shouldLock = false
        var shouldRelockSensitive = false

        synchronized(lock) {
            isBackgrounded = false
            _isPrivacyCurtainVisible.value = false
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
            } else {
                val bgSec = _backgroundLockSeconds
                if (hiddenAt != null && bgSec != null && (now - hiddenAt) >= bgSec * 1000L) {
                    clearActiveSessionForLockLocked()
                    shouldLock = true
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
            onLockVault()
        } else if (shouldRelockSensitive) {
            onRelockSensitiveNote()
        }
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
        synchronized(lock) {
            if (!sessionActive || isSuspendedLocked()) return
            val now = clockMs()
            if (isInactivityExpiredLocked(now)) {
                clearActiveSessionForLockLocked()
                shouldLock = true
            } else if (now > scheduledAtClockMs) {
                scheduleInactivityTimerLocked(now)
            }
        }
        if (shouldLock) {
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
        synchronized(lock) {
            if (!sessionActive || isSuspendedLocked() || !isBackgrounded) return
            val hiddenAt = hiddenSinceMs ?: return
            val bgSec = _backgroundLockSeconds ?: return
            val now = clockMs()
            val remainingMs = bgSec * 1000L - (now - hiddenAt)
            if (remainingMs <= 0L) {
                clearActiveSessionForLockLocked()
                shouldLock = true
            } else if (now > scheduledAtClockMs) {
                scheduleBackgroundLockTimerLocked(now, remainingMs)
            }
        }
        if (shouldLock) {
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

        private fun clampSessionTimeout(seconds: Int): Int =
            seconds.coerceIn(MIN_SESSION_TIMEOUT_SECONDS, MAX_SESSION_TIMEOUT_SECONDS)

        private fun normalizeBackgroundLock(seconds: Int?): Int? =
            seconds?.coerceAtLeast(0)
    }
}
