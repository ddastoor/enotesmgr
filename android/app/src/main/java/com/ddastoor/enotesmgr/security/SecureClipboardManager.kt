package com.ddastoor.enotesmgr.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import android.os.SystemClock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Active auto-wipe countdown state for a secret copied to the Android clipboard.
 */
data class ClipboardCountdown(
    val label: String,
    val secondsRemaining: Int,
    val expiresAtElapsedMs: Long,
)

/**
 * Clipboard manager for sensitive secrets that marks clips as `EXTRA_IS_SENSITIVE` on Android 13+,
 * tracks a wall-clock countdown via [SystemClock.elapsedRealtime], and auto-clears on expiry or lock.
 */
class SecureClipboardManager(
    context: Context,
    private val scope: CoroutineScope,
    private val clockMs: () -> Long = { SystemClock.elapsedRealtime() },
) {
    private val appContext: Context = context.applicationContext ?: context
    private val lock = Any()

    private val _countdown = MutableStateFlow<ClipboardCountdown?>(null)
    val countdown: StateFlow<ClipboardCountdown?> = _countdown.asStateFlow()

    private var countdownJob: Job? = null
    private var generation: Long = 0L

    @Volatile
    internal var testClipboardWriter: ((String) -> Boolean)? = null

    @Volatile
    internal var testClipboardClearer: (() -> Unit)? = null

    /**
     * Copies [text] to the system clipboard flagged as sensitive and starts a wall-clock
     * auto-clear timer for [seconds]. Returns true if the clipboard write succeeded.
     */
    fun copySecret(text: String, label: String = "Copied", seconds: Int = 30): Boolean {
        val delegate = testClipboardWriter
        if (delegate != null) {
            if (!delegate(text)) return false
        } else {
            val clipboard = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                ?: return false

            val clip = ClipData.newPlainText(CLIP_LABEL, text)
            val extras = PersistableBundle().apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                } else {
                    putBoolean(COMPAT_EXTRA_IS_SENSITIVE, true)
                }
            }
            clip.description.extras = extras

            try {
                clipboard.setPrimaryClip(clip)
            } catch (_: Throwable) {
                return false
            }
        }

        val safeSeconds = seconds.coerceAtLeast(1)
        val expiresAt = clockMs() + safeSeconds * 1000L

        synchronized(lock) {
            countdownJob?.cancel()
            generation++
            val myGeneration = generation
            _countdown.value = ClipboardCountdown(
                label = label,
                secondsRemaining = safeSeconds,
                expiresAtElapsedMs = expiresAt,
            )

            countdownJob = scope.launch {
                while (isActive) {
                    val remainingMs = expiresAt - clockMs()
                    if (remainingMs <= 0L) {
                        var shouldWipe = false
                        synchronized(lock) {
                            if (generation == myGeneration) {
                                countdownJob = null
                                _countdown.value = null
                                shouldWipe = true
                            }
                        }
                        if (shouldWipe) {
                            clearSystemClipboard()
                        }
                        break
                    }

                    val remainingSeconds = ((remainingMs + 999L) / 1000L).toInt().coerceAtLeast(1)
                    synchronized(lock) {
                        if (generation != myGeneration) return@launch
                        _countdown.value = ClipboardCountdown(
                            label = label,
                            secondsRemaining = remainingSeconds,
                            expiresAtElapsedMs = expiresAt,
                        )
                    }

                    delay(remainingMs.coerceAtMost(TICK_INTERVAL_MS))
                }
            }
        }

        return true
    }

    /**
     * Immediately cancels any active countdown and wipes the system clipboard.
     */
    fun clearNow() {
        synchronized(lock) {
            generation++
            countdownJob?.cancel()
            countdownJob = null
            _countdown.value = null
        }
        clearSystemClipboard()
    }

    /**
     * Dismisses the countdown and cancels auto-wipe while leaving the clipboard content intact.
     */
    fun keep() {
        synchronized(lock) {
            generation++
            countdownJob?.cancel()
            countdownJob = null
            _countdown.value = null
        }
    }

    /**
     * If a secret countdown is currently active, cancels it and immediately wipes the clipboard.
     * Leaves unrelated clipboard contents untouched when no secret timer is active.
     */
    fun clearOnLock() {
        val hadActiveSecret = synchronized(lock) {
            val active = countdownJob != null || _countdown.value != null
            if (active) {
                generation++
                countdownJob?.cancel()
                countdownJob = null
                _countdown.value = null
            }
            active
        }
        if (hadActiveSecret) {
            clearSystemClipboard()
        }
    }

    private fun clearSystemClipboard() {
        val delegate = testClipboardClearer
        if (delegate != null) {
            delegate()
            return
        }
        val clipboard = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            ?: return
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                clipboard.clearPrimaryClip()
            } else {
                clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
            }
        } catch (_: Throwable) {
            // Best-effort clipboard wipe; ignore platform background restriction failures.
        }
    }

    companion object {
        private const val CLIP_LABEL = "eNotesMgr"
        private const val COMPAT_EXTRA_IS_SENSITIVE = "android.content.extra.IS_SENSITIVE"
        private const val TICK_INTERVAL_MS = 1000L
    }
}
