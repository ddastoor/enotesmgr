package com.ddastoor.enotesmgr.security

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.display.DisplayManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.view.Display
import android.view.Window
import android.view.WindowManager
import androidx.annotation.RequiresApi
import java.lang.ref.WeakReference
import java.util.function.Consumer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Immutable snapshot of screen-capture / external-display / temporary-screenshot protection state.
 *
 * Security invariants:
 * - [shouldFlagSecure] is ALWAYS `true` whenever [isScreenCaptured] is `true` (active screen
 *   recording or external/cast display), regardless of [blockScreenshots] or temporary windows.
 * - When [blockScreenshots] is `true` and no capture is active, [shouldFlagSecure] is `true`
 *   and ONLY becomes `false` during an active temporary screenshot window.
 * - When [blockScreenshots] is `false` (temporary default during UI testing), static screenshots
 *   are permitted while no capture is active, while live recording and external/cast displays
 *   still force both [shouldFlagSecure] and [shouldForcePrivacyCurtain].
 * - [shouldForcePrivacyCurtain] is `true` whenever screen recording or external/cast mirroring
 *   is active, regardless of app focus or screenshot settings.
 */
data class ScreenProtectionState(
    val isScreenCaptured: Boolean = false,
    val captureReason: String? = null,
    val tempScreenshotsAllowedUntilMs: Long = 0L,
    val remainingTempScreenshotSeconds: Int = 0,
    val blockScreenshots: Boolean = ScreenProtectionPolicy.DEFAULT_BLOCK_SCREENSHOTS,
) {
    val shouldFlagSecure: Boolean
        get() = isScreenCaptured || (blockScreenshots && remainingTempScreenshotSeconds <= 0)

    val shouldForcePrivacyCurtain: Boolean
        get() = isScreenCaptured

    val isTempScreenshotsActive: Boolean
        get() = !isScreenCaptured && blockScreenshots && remainingTempScreenshotSeconds > 0
}

/**
 * Pure deterministic policy engine for [ScreenProtectionMonitor].
 * Fully unit-testable on the JVM without Android framework dependencies.
 */
object ScreenProtectionPolicy {

    /**
     * Temporarily `false` while the user tests UI flows and sends feedback screenshots.
     * Flipping this single constant back to `true` restores strict `FLAG_SECURE` screenshot
     * blocking by default across all Activities. Live screen recording and external/cast display
     * shields remain unconditionally enforced regardless of this setting.
     */
    const val DEFAULT_BLOCK_SCREENSHOTS: Boolean = false

    const val DEFAULT_TEMP_SCREENSHOT_SECONDS: Int = 300
    const val MAX_TEMP_SCREENSHOT_SECONDS: Int = 300

    const val REASON_SCREEN_RECORDING: String = "Active screen recording detected"
    const val REASON_EXTERNAL_CAST_DISPLAY: String = "External / cast display detected"
    const val REASON_RECORDING_AND_CAST: String =
        "Active screen recording and external / cast display detected"

    private const val MAX_TEMP_SCREENSHOT_MS: Long = MAX_TEMP_SCREENSHOT_SECONDS * 1000L

    /**
     * Computes the deadline timestamp for a temporary screenshot allowance, or `null` if rejected.
     *
     * Rejects non-positive durations (`<= 0`) and refuses whenever screen recording or an
     * external/cast display is active. Clamps durations exceeding [MAX_TEMP_SCREENSHOT_SECONDS]
     * to [MAX_TEMP_SCREENSHOT_SECONDS].
     */
    fun computeTempAllowanceDeadlineMs(
        durationSeconds: Int,
        nowMs: Long,
        isRecording: Boolean,
        hasExternalCastDisplay: Boolean,
    ): Long? {
        if (durationSeconds <= 0) return null
        if (isRecording || hasExternalCastDisplay) return null

        val clampedSeconds = durationSeconds.coerceAtMost(MAX_TEMP_SCREENSHOT_SECONDS)
        val durationMs = clampedSeconds.toLong() * 1000L
        return if (Long.MAX_VALUE - durationMs < nowMs) {
            Long.MAX_VALUE
        } else {
            nowMs + durationMs
        }
    }

    /**
     * Computes the effective [ScreenProtectionState] from capture flags, [blockScreenshots],
     * and temporary allowance deadline at [nowMs].
     *
     * Guarantees:
     * 1. Active screen recording or external/cast display: immediately overrides [blockScreenshots]
     *    and any temporary allowance, zeroes `tempScreenshotsAllowedUntilMs`, forces
     *    `shouldFlagSecure = true`, and forces `shouldForcePrivacyCurtain = true`.
     * 2. Static screenshots allowed (`blockScreenshots = false`, no capture):
     *    `shouldFlagSecure = false`, `shouldForcePrivacyCurtain = false`,
     *    `isTempScreenshotsActive = false`.
     * 3. Strict blocking (`blockScreenshots = true`, `tempAllowedUntilMs <= 0`, no capture):
     *    `shouldFlagSecure = true`, `shouldForcePrivacyCurtain = false`.
     * 4. Strict blocking with active temporary allowance (`blockScreenshots = true`,
     *    `nowMs < tempAllowedUntilMs`, no capture): `shouldFlagSecure = false`,
     *    `isTempScreenshotsActive = true`, `remainingTempScreenshotSeconds = ceil(remainingMs / 1000)`
     *    clamped to `1..MAX_TEMP_SCREENSHOT_SECONDS`.
     * 5. Countdown expired (`blockScreenshots = true`, `nowMs >= tempAllowedUntilMs`):
     *    `shouldFlagSecure = true`, `remainingTempScreenshotSeconds = 0`,
     *    `tempScreenshotsAllowedUntilMs = 0L`.
     */
    fun computeState(
        isRecording: Boolean,
        hasExternalCastDisplay: Boolean,
        tempAllowedUntilMs: Long,
        nowMs: Long,
        blockScreenshots: Boolean = DEFAULT_BLOCK_SCREENSHOTS,
    ): ScreenProtectionState {
        if (isRecording || hasExternalCastDisplay) {
            val reason = when {
                isRecording && hasExternalCastDisplay -> REASON_RECORDING_AND_CAST
                isRecording -> REASON_SCREEN_RECORDING
                else -> REASON_EXTERNAL_CAST_DISPLAY
            }
            return ScreenProtectionState(
                isScreenCaptured = true,
                captureReason = reason,
                tempScreenshotsAllowedUntilMs = 0L,
                remainingTempScreenshotSeconds = 0,
                blockScreenshots = blockScreenshots,
            )
        }

        if (!blockScreenshots || tempAllowedUntilMs <= 0L || nowMs >= tempAllowedUntilMs) {
            return ScreenProtectionState(
                isScreenCaptured = false,
                captureReason = null,
                tempScreenshotsAllowedUntilMs = 0L,
                remainingTempScreenshotSeconds = 0,
                blockScreenshots = blockScreenshots,
            )
        }

        val rawRemainingMs = tempAllowedUntilMs - nowMs
        val clampedRemainingMs = rawRemainingMs.coerceAtMost(MAX_TEMP_SCREENSHOT_MS)
        val effectiveUntilMs = if (rawRemainingMs > MAX_TEMP_SCREENSHOT_MS) {
            if (Long.MAX_VALUE - MAX_TEMP_SCREENSHOT_MS < nowMs) {
                Long.MAX_VALUE
            } else {
                nowMs + MAX_TEMP_SCREENSHOT_MS
            }
        } else {
            tempAllowedUntilMs
        }
        val remainingSeconds = ((clampedRemainingMs + 999L) / 1000L)
            .toInt()
            .coerceIn(1, MAX_TEMP_SCREENSHOT_SECONDS)

        return ScreenProtectionState(
            isScreenCaptured = false,
            captureReason = null,
            tempScreenshotsAllowedUntilMs = effectiveUntilMs,
            remainingTempScreenshotSeconds = remainingSeconds,
            blockScreenshots = true,
        )
    }

    /**
     * Pure display classifier matching active secondary presentation, cast, or virtual displays.
     */
    internal fun isActiveSecondaryDisplay(
        displayId: Int,
        displayState: Int,
        defaultDisplayId: Int = Display.DEFAULT_DISPLAY,
        stateOff: Int = Display.STATE_OFF,
    ): Boolean {
        return displayId != defaultDisplayId && displayState != stateOff
    }
}

/**
 * Android runtime screen-capture, casting, and temporary-screenshot protection controller.
 *
 * Monitors:
 * - Active secondary / presentation / virtual / cast displays via [DisplayManager.DisplayListener].
 * - Active screen recording on Android 15+ (API 35+) via [WindowManager.addScreenRecordingCallback].
 * - Time-bounded temporary screenshot allowances (default and max 5 minutes) with a 1-second
 *   wall-clock ticker that automatically re-enables `FLAG_SECURE` at `0s` and immediately revokes
 *   on background, lock, logout, or capture detection.
 */
class ScreenProtectionMonitor(
    appContext: Context?,
    private val clockMs: () -> Long = System::currentTimeMillis,
) {
    private val appContext: Context? = appContext?.applicationContext ?: appContext

    private val lock = Any()

    private val _state = MutableStateFlow(
        ScreenProtectionState(blockScreenshots = ScreenProtectionPolicy.DEFAULT_BLOCK_SCREENSHOTS),
    )
    val state: StateFlow<ScreenProtectionState> = _state.asStateFlow()

    private var isRecording: Boolean = false
    private var hasExternalCastDisplay: Boolean = false
    private var blockScreenshots: Boolean = ScreenProtectionPolicy.DEFAULT_BLOCK_SCREENSHOTS
    private var tempAllowedUntilMs: Long = 0L

    private var countdownJob: Job? = null
    private var countdownGeneration: Long = 0L

    private var displayMonitoringStarted: Boolean = false
    private var displayListener: DisplayManager.DisplayListener? = null

    private var attachedActivityRef: WeakReference<Activity>? = null
    private var screenRecordingCallback: Consumer<Int>? = null

    private var onCaptureStateChanged: ((Boolean) -> Unit)? = null

    /**
     * Registers an optional listener invoked whenever [ScreenProtectionState.isScreenCaptured]
     * transitions between `false` and `true` (e.g., to bridge directly into
     * [SessionSecurityController.setExternalScreenCaptureActive]).
     */
    fun setOnCaptureStateChanged(listener: ((Boolean) -> Unit)?) {
        val currentCaptured: Boolean
        synchronized(lock) {
            onCaptureStateChanged = listener
            currentCaptured = _state.value.isScreenCaptured
        }
        if (listener != null && currentCaptured) {
            listener.invoke(true)
        }
    }

    /**
     * Starts observing secondary / presentation / virtual / cast displays via [DisplayManager].
     * Idempotent: calling multiple times refreshes the current display state without duplicating
     * listeners.
     */
    fun startDisplayMonitoring() {
        val displayManager = appContext?.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
            ?: return

        val shouldRegister = synchronized(lock) {
            if (displayMonitoringStarted) {
                false
            } else {
                displayMonitoringStarted = true
                true
            }
        }

        if (shouldRegister) {
            val listener = object : DisplayManager.DisplayListener {
                override fun onDisplayAdded(displayId: Int) {
                    refreshDisplayState(displayManager)
                }

                override fun onDisplayRemoved(displayId: Int) {
                    refreshDisplayState(displayManager)
                }

                override fun onDisplayChanged(displayId: Int) {
                    refreshDisplayState(displayManager)
                }
            }
            val registered = runCatching {
                displayManager.registerDisplayListener(listener, Handler(Looper.getMainLooper()))
                true
            }.getOrDefault(false)

            synchronized(lock) {
                if (registered) {
                    displayListener = listener
                } else {
                    displayMonitoringStarted = false
                }
            }
        }

        refreshDisplayState(displayManager)
    }

    /**
     * Unregisters the [DisplayManager.DisplayListener] if active.
     */
    fun stopDisplayMonitoring() {
        val listenerToRemove: DisplayManager.DisplayListener? = synchronized(lock) {
            val existing = displayListener
            displayListener = null
            displayMonitoringStarted = false
            existing
        }
        if (listenerToRemove != null) {
            val displayManager =
                appContext?.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
            runCatching {
                displayManager?.unregisterDisplayListener(listenerToRemove)
            }
        }
    }

    /**
     * Re-scans attached displays immediately and updates [state].
     */
    fun refreshDisplayState() {
        val displayManager = appContext?.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
            ?: return
        refreshDisplayState(displayManager)
    }

    private fun refreshDisplayState(displayManager: DisplayManager) {
        val hasExternal = runCatching {
            val displays: Array<Display>? = displayManager.displays
            displays?.any { display ->
                ScreenProtectionPolicy.isActiveSecondaryDisplay(
                    displayId = display.displayId,
                    displayState = display.state,
                )
            } == true
        }.getOrDefault(false)
        updateExternalDisplayActive(hasExternal)
    }

    /**
     * Attaches an [Activity] to enforce [WindowManager.LayoutParams.FLAG_SECURE] and, on
     * Android 15+ (API 35+), register [WindowManager.addScreenRecordingCallback].
     */
    fun attachActivity(activity: Activity) {
        val currentState = synchronized(lock) {
            recomputeStateLocked(clockMs())
        }
        runCatching { applyWindowFlagSecure(activity.window, currentState) }
        refreshDisplayState()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            attachScreenRecordingCallbackApi35(activity)
        }
    }

    /**
     * Detaches a previously attached [Activity] and unregisters its Android 15+ screen-recording
     * callback cleanly to avoid leaks.
     */
    fun detachActivity(activity: Activity) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            detachScreenRecordingCallbackApi35(activity)
        }
    }

    @RequiresApi(Build.VERSION_CODES.VANILLA_ICE_CREAM)
    private fun attachScreenRecordingCallbackApi35(activity: Activity) {
        val previousActivity = synchronized(lock) { attachedActivityRef?.get() }
        if (previousActivity != null && previousActivity !== activity) {
            detachScreenRecordingCallbackApi35(previousActivity)
        }

        val alreadyAttached = synchronized(lock) {
            attachedActivityRef?.get() === activity && screenRecordingCallback != null
        }
        if (alreadyAttached) return

        if (activity.checkSelfPermission(Manifest.permission.DETECT_SCREEN_RECORDING) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            return
        }

        val consumer = Consumer<Int> { recordingState ->
            val active = recordingState == WindowManager.SCREEN_RECORDING_STATE_VISIBLE
            updateScreenRecordingActive(active)
        }

        val initialState = runCatching {
            activity.windowManager.addScreenRecordingCallback(activity.mainExecutor, consumer)
        }.getOrNull() ?: return

        synchronized(lock) {
            attachedActivityRef = WeakReference(activity)
            screenRecordingCallback = consumer
        }

        updateScreenRecordingActive(initialState == WindowManager.SCREEN_RECORDING_STATE_VISIBLE)
    }

    @RequiresApi(Build.VERSION_CODES.VANILLA_ICE_CREAM)
    private fun detachScreenRecordingCallbackApi35(activity: Activity) {
        val callbackToRemove: Consumer<Int>? = synchronized(lock) {
            val currentActivity = attachedActivityRef?.get()
            if (currentActivity == null || currentActivity === activity) {
                val callback = screenRecordingCallback
                screenRecordingCallback = null
                attachedActivityRef = null
                callback
            } else {
                null
            }
        }
        if (callbackToRemove != null) {
            runCatching {
                activity.windowManager.removeScreenRecordingCallback(callbackToRemove)
            }
        }
    }

    /**
     * Updates whether static screenshots are blocked (`FLAG_SECURE`) when no screen recording or
     * external/cast display is active.
     *
     * - Switching to `false` clears any active temporary screenshot timer so screenshots are
     *   permitted while not captured.
     * - Switching from `false` to `true` immediately clears any residual timer and engages
     *   `FLAG_SECURE` unless a fresh 5-minute temporary window is subsequently requested.
     * - Active screen recording and external/cast displays ALWAYS force `FLAG_SECURE` and the
     *   Privacy Curtain regardless of [enabled].
     */
    fun setBlockScreenshots(enabled: Boolean) {
        synchronized(lock) {
            val changed = blockScreenshots != enabled
            blockScreenshots = enabled
            if (!enabled || changed) {
                countdownGeneration++
                countdownJob?.cancel()
                countdownJob = null
                tempAllowedUntilMs = 0L
            }
            recomputeStateLocked(clockMs())
        }
    }

    /**
     * Temporarily allows screenshots by disabling `FLAG_SECURE` for up to
     * [MAX_TEMP_SCREENSHOT_SECONDS] (5 minutes) with an automatic 1-second countdown ticker.
     *
     * Returns `false` and makes no state change if:
     * - [durationSeconds] is `<= 0`, OR
     * - screen recording or an external/cast display is currently active.
     */
    fun enableTemporaryScreenshots(
        durationSeconds: Int = DEFAULT_TEMP_SCREENSHOT_SECONDS,
        scope: CoroutineScope,
    ): Boolean {
        synchronized(lock) {
            val now = clockMs()
            val deadlineMs = ScreenProtectionPolicy.computeTempAllowanceDeadlineMs(
                durationSeconds = durationSeconds,
                nowMs = now,
                isRecording = isRecording,
                hasExternalCastDisplay = hasExternalCastDisplay,
            ) ?: return false

            if (!blockScreenshots) {
                countdownGeneration++
                countdownJob?.cancel()
                countdownJob = null
                tempAllowedUntilMs = 0L
                recomputeStateLocked(now)
                return true
            }

            countdownJob?.cancel()
            countdownGeneration++
            val myGeneration = countdownGeneration
            tempAllowedUntilMs = deadlineMs
            recomputeStateLocked(now)

            countdownJob = scope.launch {
                while (isActive) {
                    val tickNow = clockMs()
                    val nextDelayMs: Long? = synchronized(lock) {
                        if (countdownGeneration != myGeneration) {
                            return@launch
                        }
                        val computed = recomputeStateLocked(tickNow)
                        if (computed.isScreenCaptured || !computed.blockScreenshots || computed.remainingTempScreenshotSeconds <= 0) {
                            tempAllowedUntilMs = 0L
                            countdownJob = null
                            null
                        } else {
                            val remainingMs = (tempAllowedUntilMs - tickNow).coerceAtLeast(0L)
                            if (remainingMs <= 0L) {
                                tempAllowedUntilMs = 0L
                                recomputeStateLocked(tickNow)
                                countdownJob = null
                                null
                            } else {
                                val remainderInSecond = remainingMs % TICK_INTERVAL_MS
                                if (remainderInSecond in 1L until TICK_INTERVAL_MS) {
                                    remainderInSecond
                                } else {
                                    remainingMs.coerceAtMost(TICK_INTERVAL_MS)
                                }
                            }
                        }
                    }
                    if (nextDelayMs == null) break
                    delay(nextDelayMs)
                }
            }
        }
        return true
    }

    /**
     * Immediately cancels any active temporary screenshot window and restores `FLAG_SECURE`
     * when [ScreenProtectionState.blockScreenshots] or screen capture is active.
     * Safe to invoke from background, lock, logout, or capture-detection callbacks.
     */
    fun revokeTemporaryScreenshots() {
        synchronized(lock) {
            countdownGeneration++
            countdownJob?.cancel()
            countdownJob = null
            tempAllowedUntilMs = 0L
            recomputeStateLocked(clockMs())
        }
    }

    /**
     * Applies or clears [WindowManager.LayoutParams.FLAG_SECURE] on [window] strictly according
     * to [ScreenProtectionState.shouldFlagSecure].
     */
    fun applyWindowFlagSecure(window: Window, state: ScreenProtectionState) {
        if (state.shouldFlagSecure) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    internal fun updateScreenRecordingActive(recording: Boolean) {
        var captureTransition: Boolean? = null
        var listenerToNotify: ((Boolean) -> Unit)? = null
        synchronized(lock) {
            val wasCaptured = _state.value.isScreenCaptured
            isRecording = recording
            if (recording) {
                countdownGeneration++
                countdownJob?.cancel()
                countdownJob = null
                tempAllowedUntilMs = 0L
            }
            val updated = recomputeStateLocked(clockMs())
            if (updated.isScreenCaptured != wasCaptured) {
                captureTransition = updated.isScreenCaptured
                listenerToNotify = onCaptureStateChanged
            }
        }
        val transitioned = captureTransition
        if (transitioned != null) {
            listenerToNotify?.invoke(transitioned)
        }
    }

    internal fun updateExternalDisplayActive(hasExternalDisplay: Boolean) {
        var captureTransition: Boolean? = null
        var listenerToNotify: ((Boolean) -> Unit)? = null
        synchronized(lock) {
            val wasCaptured = _state.value.isScreenCaptured
            hasExternalCastDisplay = hasExternalDisplay
            if (hasExternalDisplay) {
                countdownGeneration++
                countdownJob?.cancel()
                countdownJob = null
                tempAllowedUntilMs = 0L
            }
            val updated = recomputeStateLocked(clockMs())
            if (updated.isScreenCaptured != wasCaptured) {
                captureTransition = updated.isScreenCaptured
                listenerToNotify = onCaptureStateChanged
            }
        }
        val transitioned = captureTransition
        if (transitioned != null) {
            listenerToNotify?.invoke(transitioned)
        }
    }

    private fun recomputeStateLocked(nowMs: Long): ScreenProtectionState {
        val next = ScreenProtectionPolicy.computeState(
            isRecording = isRecording,
            hasExternalCastDisplay = hasExternalCastDisplay,
            tempAllowedUntilMs = tempAllowedUntilMs,
            nowMs = nowMs,
            blockScreenshots = blockScreenshots,
        )
        if (next.tempScreenshotsAllowedUntilMs == 0L) {
            tempAllowedUntilMs = 0L
        }
        _state.value = next
        return next
    }

    companion object {
        const val DEFAULT_BLOCK_SCREENSHOTS: Boolean =
            ScreenProtectionPolicy.DEFAULT_BLOCK_SCREENSHOTS
        const val DEFAULT_TEMP_SCREENSHOT_SECONDS: Int =
            ScreenProtectionPolicy.DEFAULT_TEMP_SCREENSHOT_SECONDS
        const val MAX_TEMP_SCREENSHOT_SECONDS: Int =
            ScreenProtectionPolicy.MAX_TEMP_SCREENSHOT_SECONDS

        private const val TICK_INTERVAL_MS: Long = 1000L
    }
}
