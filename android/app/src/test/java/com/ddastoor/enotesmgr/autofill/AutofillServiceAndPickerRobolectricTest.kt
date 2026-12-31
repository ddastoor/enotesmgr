package com.ddastoor.enotesmgr.autofill

import android.app.Application
import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Intent
import android.content.IntentSender
import android.os.Bundle
import android.os.CancellationSignal
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillContext
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.view.inputmethod.InlineSuggestionsRequest
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Surface
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.test.core.app.ApplicationProvider
import com.ddastoor.enotesmgr.AppContainer
import com.ddastoor.enotesmgr.MainActivity
import com.ddastoor.enotesmgr.core.share.ShareIntentParser
import com.ddastoor.enotesmgr.security.GraduatedThreatAssessment
import com.ddastoor.enotesmgr.security.ThreatAction
import com.ddastoor.enotesmgr.ui.theme.ENotesMgrTheme
import com.ddastoor.enotesmgr.ui.theme.LocalENotesExtendedColors
import java.lang.reflect.Proxy
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Real-Android Robolectric + real-Skia Compose UI verification suite for [ENotesMgrAutofillService]
 * and [AutofillCandidatePickerBody]:
 * - Category 1: Non-blocking `< 50 ms` caller-thread latency for `onFillRequest` & `onSaveRequest`
 *   even with artificially delayed tamper checking, structure parsing, and repository preference loads.
 * - Category 2: 20-request rapid burst stability, cooperative mid-traversal [CancellationSignal] abort,
 *   strict `< 2.5s` deadline watchdog on an uncooperative blocking parser, and clean lifecycle
 *   cancellation on `onDisconnected()` & `onDestroy()`.
 * - Category 5: API 28+ BAL-safe `SaveCallback.onSuccess(IntentSender)` (zero direct `startActivity`),
 *   API 26-27 fallback launcher path, and narrow-phone (`360dp x 640dp`, `1.3x` font scale) real-Skia
 *   duplicate-key & hydration banner layout verification on [AutofillCandidatePickerBody].
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], application = Application::class, qualifiers = "w360dp-h640dp-xxhdpi")
class AutofillServiceAndPickerRobolectricTest {

    @get:Rule
    val composeRule = createComposeRule()

    private val viewportWidthPx: Float
        get() = ApplicationProvider.getApplicationContext<Application>()
            .resources.displayMetrics.widthPixels.toFloat()

    @Before
    fun warmUpCoroutinesAndDispatchers() {
        val warmupScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val latch = CountDownLatch(2)
            val job1 = warmupScope.launch(Dispatchers.Default, start = CoroutineStart.LAZY) {
                delay(1)
                latch.countDown()
            }
            val job2 = warmupScope.launch(Dispatchers.IO, start = CoroutineStart.LAZY) {
                latch.countDown()
            }
            job1.start()
            job2.start()
            assertTrue("Coroutine dispatcher warmup timed out", latch.await(5, TimeUnit.SECONDS))
        } finally {
            warmupScope.cancel()
        }
    }

    // -------------------------------------------------------------------------
    // Category 1 — Real ENotesMgrAutofillService Main-Thread Latency (< 50 ms)
    // -------------------------------------------------------------------------

    @Test
    fun onFillRequest_withDelayedLoaders_returnsUnder50MsAndDeliversMatchingDataset() {
        val service = Robolectric.buildService(ENotesMgrAutofillService::class.java).create().get()
        try {
            val bridge = createUnlockedInstagramBridge()
            val container = createTestAppContainer(bridge)
            val userId = createAutofillId(101)
            val passId = createAutofillId(102)
            val tamperCalled = AtomicBoolean(false)
            val parserCalled = AtomicBoolean(false)
            val saveLoaderCalled = AtomicBoolean(false)

            service.containerProvider = { container }
            service.tamperChecker = {
                tamperCalled.set(true)
                Thread.sleep(150)
                cleanThreatAssessment()
            }
            service.structureParser = { _, _, _ ->
                parserCalled.set(true)
                Thread.sleep(150)
                instagramLiveParseResult(userId = userId, passId = passId)
            }
            service.savePromptLoader = {
                saveLoaderCalled.set(true)
                delay(250)
                true
            }

            val fillRequest = createFillRequest(requestId = 1, focusedId = userId)
            val cancellationSignal = CancellationSignal()
            val recorder = RecordingFillCallback(requestId = 1)

            val startNs = System.nanoTime()
            service.onFillRequest(fillRequest, cancellationSignal, recorder.callback)
            val callerElapsedMs = (System.nanoTime() - startNs) / 1_000_000L

            assertTrue(
                "onFillRequest must return immediately on caller thread (< 50 ms), took ${callerElapsedMs} ms",
                callerElapsedMs < 50L,
            )

            assertTrue(
                "onFillRequest callback did not complete within 5s",
                recorder.latch.await(5, TimeUnit.SECONDS),
            )
            assertTrue("Expected delayed tamperChecker to execute", tamperCalled.get())
            assertTrue("Expected delayed structureParser to execute", parserCalled.get())
            assertTrue("Expected delayed savePromptLoader to execute", saveLoaderCalled.get())
            assertEquals(1, recorder.successCount.get())
            assertEquals(0, recorder.failureCount.get())

            val response = recorder.lastResponse.get()
            assertNotNull("Expected non-null FillResponse for unlocked Instagram match", response)
            val datasets = extractDatasets(response!!)
            assertEquals("Expected 1 direct-fill dataset for Instagram login", 1, datasets.size)
            val values = extractFieldValues(datasets[0]).mapNotNull { it?.textValue?.toString() }
            assertTrue("Expected matched username in dataset values: $values", "dastoor@example.com" in values)
            assertTrue("Expected matched password in dataset values: $values", "IgSecret!2026" in values)
        } finally {
            service.onDestroy()
        }
    }

    @Test
    fun onSaveRequest_withDelayedLoaders_returnsUnder50MsAndStagesCandidate() {
        val service = Robolectric.buildService(ENotesMgrAutofillService::class.java).create().get()
        try {
            val bridge = AutofillSessionBridge()
            val container = createTestAppContainer(bridge)
            val userId = createAutofillId(201)
            val passId = createAutofillId(202)
            val tamperCalled = AtomicBoolean(false)
            val parserCalled = AtomicBoolean(false)
            val saveLoaderCalled = AtomicBoolean(false)

            service.containerProvider = { container }
            service.sdkIntProvider = { 34 }
            service.tamperChecker = {
                tamperCalled.set(true)
                Thread.sleep(150)
                cleanThreatAssessment()
            }
            service.savePromptLoader = {
                saveLoaderCalled.set(true)
                delay(250)
                true
            }
            service.structureParser = { _, _, _ ->
                parserCalled.set(true)
                Thread.sleep(150)
                instagramLiveParseResult(
                    userId = userId,
                    passId = passId,
                    usernameText = "dastoor",
                    passwordText = "IgSecret!2026",
                )
            }
            service.saveIntentSenderFactory = { ctx, intent ->
                PendingIntent.getActivity(
                    ctx,
                    ENotesMgrAutofillService.REQ_CODE_SAVE_PROMPT,
                    intent,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                ).intentSender
            }

            val saveRequest = createSaveRequest(requestId = 2, focusedId = passId)
            val saveRecorder = RecordingSaveCallback()

            val startNs = System.nanoTime()
            service.onSaveRequest(saveRequest, saveRecorder.callback)
            val callerElapsedMs = (System.nanoTime() - startNs) / 1_000_000L

            assertTrue(
                "onSaveRequest must return immediately on caller thread (< 50 ms), took ${callerElapsedMs} ms",
                callerElapsedMs < 50L,
            )

            assertTrue(
                "onSaveRequest callback did not complete within 5s",
                saveRecorder.latch.await(5, TimeUnit.SECONDS),
            )
            assertTrue("Expected delayed tamperChecker to execute", tamperCalled.get())
            assertTrue("Expected delayed savePromptLoader to execute", saveLoaderCalled.get())
            assertTrue("Expected delayed structureParser to execute", parserCalled.get())
            assertEquals(1, saveRecorder.successCount.get())
            assertEquals(0, saveRecorder.failureCount.get())
            assertNotNull("Expected IntentSender on API 34 save request", saveRecorder.receivedIntentSender.get())

            val staged = bridge.peekPendingSave()
            assertNotNull("Expected sanitized candidate staged in AutofillSessionBridge RAM", staged)
            assertEquals("com.instagram.android", staged!!.targetPackage)
            assertEquals("https://instagram.com", staged.websiteDisplay)
            assertEquals("dastoor", staged.username)
            assertEquals("IgSecret!2026", staged.password)
        } finally {
            service.onDestroy()
        }
    }

    // -------------------------------------------------------------------------
    // Category 2 — 20-Request Burst, CancellationSignal, < 2.5s Timeout & Lifecycle
    // -------------------------------------------------------------------------

    @Test
    fun onFillRequest_20RequestRapidBurst_invokesEveryCallbackExactlyOnceWithoutDeadlock() {
        val service = Robolectric.buildService(ENotesMgrAutofillService::class.java).create().get()
        try {
            val bridge = createUnlockedInstagramBridge()
            bridge.setCachedSavePromptEnabled(true)
            val container = createTestAppContainer(bridge)
            val idCounter = AtomicInteger(1000)

            service.containerProvider = { container }
            service.tamperChecker = { cleanThreatAssessment() }
            service.savePromptLoader = { true }
            service.structureParser = { _, _, _ ->
                val uid = createAutofillId(idCounter.incrementAndGet())
                val pid = createAutofillId(idCounter.incrementAndGet())
                instagramLiveParseResult(userId = uid, passId = pid)
            }

            val burstSize = 20
            val requests = List(burstSize) { idx ->
                createFillRequest(requestId = idx + 1, focusedId = createAutofillId(500 + idx))
            }
            val signals = List(burstSize) { CancellationSignal() }
            val recorders = List(burstSize) { idx -> RecordingFillCallback(requestId = idx + 1) }

            for (i in 0 until burstSize) {
                service.onFillRequest(requests[i], signals[i], recorders[i].callback)
            }

            for (i in 0 until burstSize) {
                assertTrue(
                    "Burst request #$i timed out without invoking FillCallback",
                    recorders[i].latch.await(10, TimeUnit.SECONDS),
                )
            }
            Thread.sleep(60)

            val totalSuccesses = recorders.sumOf { it.successCount.get() }
            assertEquals("All 20 burst requests must succeed exactly once", burstSize, totalSuccesses)
            for (i in 0 until burstSize) {
                assertEquals("Burst request #$i must fire onSuccess once", 1, recorders[i].successCount.get())
                assertEquals("Burst request #$i must not fire onFailure", 0, recorders[i].failureCount.get())
                assertEquals("Burst request #$i total callbacks must equal 1", 1, recorders[i].totalCalls.get())
                val response = recorders[i].lastResponse.get()
                assertNotNull("Burst request #$i must return a non-null FillResponse", response)
                assertTrue(
                    "Burst request #$i FillResponse must contain matching dataset",
                    extractDatasets(response!!).isNotEmpty(),
                )
            }
        } finally {
            service.onDestroy()
        }
    }

    @Test
    fun onFillRequest_cancellationSignalMidTraversal_abortsCooperativelyAndNeverDoubleFires() {
        val service = Robolectric.buildService(ENotesMgrAutofillService::class.java).create().get()
        try {
            val bridge = createUnlockedInstagramBridge()
            bridge.setCachedSavePromptEnabled(true)
            val container = createTestAppContainer(bridge)
            val userId = createAutofillId(301)
            val passId = createAutofillId(302)

            val parserEnteredLatch = CountDownLatch(1)
            val parserExitedLatch = CountDownLatch(1)
            val abortedBySignal = AtomicBoolean(false)

            service.containerProvider = { container }
            service.tamperChecker = { cleanThreatAssessment() }
            service.savePromptLoader = { true }
            service.structureParser = { _, _, isCancelled ->
                parserEnteredLatch.countDown()
                val loopDeadlineNs = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                while (System.nanoTime() < loopDeadlineNs) {
                    if (isCancelled()) {
                        abortedBySignal.set(true)
                        break
                    }
                    try {
                        Thread.sleep(5)
                    } catch (_: InterruptedException) {
                        if (isCancelled()) {
                            abortedBySignal.set(true)
                            break
                        }
                    }
                }
                parserExitedLatch.countDown()
                instagramLiveParseResult(userId = userId, passId = passId)
            }

            val fillRequest = createFillRequest(requestId = 41, focusedId = userId)
            val cancellationSignal = CancellationSignal()
            val recorder = RecordingFillCallback(requestId = 41)

            service.onFillRequest(fillRequest, cancellationSignal, recorder.callback)

            assertTrue("structureParser did not start within 3s", parserEnteredLatch.await(3, TimeUnit.SECONDS))
            cancellationSignal.cancel()

            assertTrue("structureParser did not exit promptly after cancel()", parserExitedLatch.await(3, TimeUnit.SECONDS))
            assertTrue("FillCallback did not complete within 3s", recorder.latch.await(3, TimeUnit.SECONDS))
            Thread.sleep(60)

            assertTrue(
                "structureParser must observe isCancelled() == true and abort cooperatively",
                abortedBySignal.get(),
            )
            assertTrue(
                "FillCallback must be invoked at most once (got ${recorder.totalCalls.get()})",
                recorder.totalCalls.get() <= 1,
            )
            assertEquals("Cancelled request must deliver a single null FillResponse callback", 1, recorder.successCount.get())
            assertEquals(0, recorder.failureCount.get())
            assertNull("Cancelled fill request must deliver null FillResponse", recorder.lastResponse.get())
        } finally {
            service.onDestroy()
        }
    }

    @Test
    fun onFillRequest_strictDeadlineTimeout_completesNullPromptlyEvenOnHungParser() {
        assertTrue(
            "Production FILL_DEADLINE_MS (${ENotesMgrAutofillService.FILL_DEADLINE_MS}) must be strictly < 2500 ms",
            ENotesMgrAutofillService.FILL_DEADLINE_MS < 2_500L,
        )
        assertTrue(
            "Production SAVE_DEADLINE_MS (${ENotesMgrAutofillService.SAVE_DEADLINE_MS}) must be strictly < 2500 ms",
            ENotesMgrAutofillService.SAVE_DEADLINE_MS < 2_500L,
        )

        val service = Robolectric.buildService(ENotesMgrAutofillService::class.java).create().get()
        val releaseHungParserLatch = CountDownLatch(1)
        val parserFinishedLatch = CountDownLatch(1)
        try {
            val bridge = createUnlockedInstagramBridge()
            bridge.setCachedSavePromptEnabled(true)
            val container = createTestAppContainer(bridge)
            val userId = createAutofillId(401)
            val passId = createAutofillId(402)

            service.containerProvider = { container }
            service.fillDeadlineMs = 200L
            service.tamperChecker = { cleanThreatAssessment() }
            service.savePromptLoader = { true }
            service.structureParser = { _, _, _ ->
                // Deliberately ignore isCancelled() and interrupts to simulate a hung OS/parser call.
                val blockUntilNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(1_500L)
                while (System.nanoTime() < blockUntilNs) {
                    val remainingMs = TimeUnit.NANOSECONDS.toMillis(blockUntilNs - System.nanoTime())
                    if (remainingMs <= 0L) break
                    try {
                        if (releaseHungParserLatch.await(remainingMs, TimeUnit.MILLISECONDS)) {
                            break
                        }
                    } catch (_: InterruptedException) {
                        // Ignore interruption to model an uncooperative blocking binder call.
                    }
                }
                parserFinishedLatch.countDown()
                instagramLiveParseResult(userId = userId, passId = passId)
            }

            val fillRequest = createFillRequest(requestId = 51, focusedId = userId)
            val cancellationSignal = CancellationSignal()
            val recorder = RecordingFillCallback(requestId = 51)

            val startNs = System.nanoTime()
            service.onFillRequest(fillRequest, cancellationSignal, recorder.callback)

            assertTrue(
                "Deadline watchdog must invoke callback promptly (< 1000 ms)",
                recorder.latch.await(1_000, TimeUnit.MILLISECONDS),
            )
            val callbackElapsedMs = (System.nanoTime() - startNs) / 1_000_000L
            assertTrue(
                "Deadline timeout callback must fire well under 1000 ms (took ${callbackElapsedMs} ms)",
                callbackElapsedMs < 1_000L,
            )
            assertNull("Timed-out fill request must return null FillResponse", recorder.lastResponse.get())
            assertEquals(1, recorder.successCount.get())
            assertEquals(1, recorder.totalCalls.get())

            // Unblock the hung parser and confirm its eventual return NEVER triggers a second callback.
            releaseHungParserLatch.countDown()
            assertTrue("Hung parser thread failed to exit cleanly", parserFinishedLatch.await(2, TimeUnit.SECONDS))
            Thread.sleep(50)
            assertEquals("Callback must fire EXACTLY ONCE even after hung parser finishes", 1, recorder.totalCalls.get())
            assertEquals(1, recorder.successCount.get())
            assertEquals(0, recorder.failureCount.get())
        } finally {
            releaseHungParserLatch.countDown()
            service.onDestroy()
        }
    }

    @Test
    fun onDisconnected_cancelsInFlightRequestCleanlyWithoutHanging() {
        val service = Robolectric.buildService(ENotesMgrAutofillService::class.java).create().get()
        try {
            val bridge = createUnlockedInstagramBridge()
            bridge.setCachedSavePromptEnabled(true)
            val container = createTestAppContainer(bridge)
            val userId = createAutofillId(501)
            val passId = createAutofillId(502)

            val workerEnteredLatch = CountDownLatch(1)
            val workerExitedLatch = CountDownLatch(1)
            val cancelledByDisconnect = AtomicBoolean(false)

            service.containerProvider = { container }
            service.fillDeadlineMs = 5_000L
            service.tamperChecker = { cleanThreatAssessment() }
            service.savePromptLoader = { true }
            service.structureParser = { _, _, isCancelled ->
                workerEnteredLatch.countDown()
                val waitEndNs = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                while (System.nanoTime() < waitEndNs) {
                    if (isCancelled()) {
                        cancelledByDisconnect.set(true)
                        break
                    }
                    try {
                        Thread.sleep(5)
                    } catch (_: InterruptedException) {
                        if (isCancelled()) {
                            cancelledByDisconnect.set(true)
                            break
                        }
                    }
                }
                workerExitedLatch.countDown()
                instagramLiveParseResult(userId = userId, passId = passId)
            }

            val recorder = RecordingFillCallback(requestId = 61)
            service.onFillRequest(
                createFillRequest(requestId = 61, focusedId = userId),
                CancellationSignal(),
                recorder.callback,
            )

            assertTrue("In-flight worker did not start within 3s", workerEnteredLatch.await(3, TimeUnit.SECONDS))
            service.onDisconnected()

            assertTrue("In-flight worker did not cancel promptly on onDisconnected()", workerExitedLatch.await(2, TimeUnit.SECONDS))
            assertTrue("Expected in-flight worker to observe cancellation on onDisconnected()", cancelledByDisconnect.get())
            assertTrue("In-flight callback did not complete after onDisconnected()", recorder.latch.await(2, TimeUnit.SECONDS))
            assertEquals(1, recorder.totalCalls.get())
            assertNull("Disconnected request must complete with null FillResponse", recorder.lastResponse.get())

            // Verify serviceScope remains alive after onDisconnected() for subsequent connections.
            service.structureParser = { _, _, _ -> instagramLiveParseResult(userId = userId, passId = passId) }
            val nextRecorder = RecordingFillCallback(requestId = 62)
            service.onFillRequest(
                createFillRequest(requestId = 62, focusedId = userId),
                CancellationSignal(),
                nextRecorder.callback,
            )
            assertTrue("Subsequent request after onDisconnected() timed out", nextRecorder.latch.await(3, TimeUnit.SECONDS))
            assertNotNull("Subsequent request after onDisconnected() should succeed", nextRecorder.lastResponse.get())
        } finally {
            service.onDestroy()
        }
    }

    @Test
    fun onDestroy_cancelsInFlightRequestAndShutsDownCleanly() {
        val service = Robolectric.buildService(ENotesMgrAutofillService::class.java).create().get()
        var destroyed = false
        try {
            val bridge = createUnlockedInstagramBridge()
            bridge.setCachedSavePromptEnabled(true)
            val container = createTestAppContainer(bridge)
            val userId = createAutofillId(601)
            val passId = createAutofillId(602)

            val workerEnteredLatch = CountDownLatch(1)
            val workerExitedLatch = CountDownLatch(1)
            val cancelledByDestroy = AtomicBoolean(false)

            service.containerProvider = { container }
            service.fillDeadlineMs = 5_000L
            service.tamperChecker = { cleanThreatAssessment() }
            service.savePromptLoader = { true }
            service.structureParser = { _, _, isCancelled ->
                workerEnteredLatch.countDown()
                val waitEndNs = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                while (System.nanoTime() < waitEndNs) {
                    if (isCancelled()) {
                        cancelledByDestroy.set(true)
                        break
                    }
                    try {
                        Thread.sleep(5)
                    } catch (_: InterruptedException) {
                        if (isCancelled()) {
                            cancelledByDestroy.set(true)
                            break
                        }
                    }
                }
                workerExitedLatch.countDown()
                instagramLiveParseResult(userId = userId, passId = passId)
            }

            val recorder = RecordingFillCallback(requestId = 71)
            service.onFillRequest(
                createFillRequest(requestId = 71, focusedId = userId),
                CancellationSignal(),
                recorder.callback,
            )

            assertTrue("In-flight worker did not start within 3s", workerEnteredLatch.await(3, TimeUnit.SECONDS))
            service.onDestroy()
            destroyed = true

            assertTrue("In-flight worker did not cancel promptly on onDestroy()", workerExitedLatch.await(2, TimeUnit.SECONDS))
            assertTrue("Expected in-flight worker to observe cancellation on onDestroy()", cancelledByDestroy.get())
            assertTrue("In-flight callback did not complete after onDestroy()", recorder.latch.await(2, TimeUnit.SECONDS))
            assertEquals(1, recorder.totalCalls.get())
            assertNull("Destroyed request must complete with null FillResponse", recorder.lastResponse.get())

            // Calling onFillRequest after onDestroy() must fail closed immediately without throwing.
            val postDestroyRecorder = RecordingFillCallback(requestId = 72)
            service.onFillRequest(
                createFillRequest(requestId = 72, focusedId = userId),
                CancellationSignal(),
                postDestroyRecorder.callback,
            )
            assertTrue("Post-destroy request must complete immediately", postDestroyRecorder.latch.await(1, TimeUnit.SECONDS))
            assertEquals(1, postDestroyRecorder.successCount.get())
            assertNull(postDestroyRecorder.lastResponse.get())
        } finally {
            if (!destroyed) {
                service.onDestroy()
            }
        }
    }

    // -------------------------------------------------------------------------
    // Category 5 — API 28+ BAL-Safe onSaveRequest IntentSender & API 26-27 Fallback
    // -------------------------------------------------------------------------

    @Test
    fun onSaveRequest_api28Plus_deliversBalSafeIntentSenderWithoutDirectStartActivity() {
        val service = Robolectric.buildService(ENotesMgrAutofillService::class.java).create().get()
        try {
            val bridge = AutofillSessionBridge()
            bridge.setCachedSavePromptEnabled(true)
            val container = createTestAppContainer(bridge)
            val userId = createAutofillId(701)
            val passId = createAutofillId(702)
            val fallbackActivityStarterCalls = AtomicInteger(0)
            val capturedIntent = AtomicReference<Intent?>(null)
            val expectedIntentSender = AtomicReference<IntentSender?>(null)

            service.containerProvider = { container }
            service.sdkIntProvider = { 34 }
            service.tamperChecker = { cleanThreatAssessment() }
            service.savePromptLoader = { true }
            service.structureParser = { _, _, _ ->
                instagramLiveParseResult(
                    userId = userId,
                    passId = passId,
                    usernameText = "dastoor",
                    passwordText = "IgSecret!2026",
                )
            }
            service.saveIntentSenderFactory = { ctx, intent ->
                capturedIntent.set(intent)
                val sender = PendingIntent.getActivity(
                    ctx,
                    ENotesMgrAutofillService.REQ_CODE_SAVE_PROMPT,
                    intent,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                ).intentSender
                expectedIntentSender.set(sender)
                sender
            }
            service.fallbackActivityStarter = {
                fallbackActivityStarterCalls.incrementAndGet()
            }

            val saveRecorder = RecordingSaveCallback()
            service.onSaveRequest(createSaveRequest(requestId = 81, focusedId = passId), saveRecorder.callback)

            assertTrue("API 28+ onSaveRequest did not complete within 5s", saveRecorder.latch.await(5, TimeUnit.SECONDS))
            assertEquals(1, saveRecorder.successCount.get())
            assertEquals(0, saveRecorder.failureCount.get())
            assertNotNull(
                "API 28+ SaveCallback.onSuccess(IntentSender) must receive a non-null IntentSender",
                saveRecorder.receivedIntentSender.get(),
            )
            assertEquals(expectedIntentSender.get(), saveRecorder.receivedIntentSender.get())
            assertEquals(
                "API 28+ must NEVER call direct startActivity (BAL-unsafe)",
                0,
                fallbackActivityStarterCalls.get(),
            )

            val launchIntent = capturedIntent.get()
            assertNotNull("Expected launch Intent passed to saveIntentSenderFactory", launchIntent)
            assertEquals(ShareIntentParser.ACTION_AUTOFILL_SAVE_PROMPT, launchIntent!!.action)
            assertEquals(MainActivity::class.java.name, launchIntent.component?.className)
            assertFalse(
                "Raw password must NEVER be serialized into save launch Intent",
                launchIntent.toUri(0).contains("IgSecret!2026"),
            )
            val extras = launchIntent.extras
            assertTrue(
                "Save launch Intent must not carry raw credential extras",
                extras == null || extras.isEmpty,
            )

            val staged = bridge.peekPendingSave()
            assertNotNull("Expected sanitized AutofillSaveCandidate staged in bridge RAM", staged)
            assertEquals("com.instagram.android", staged!!.targetPackage)
            assertEquals("https://instagram.com", staged.websiteDisplay)
            assertEquals("dastoor", staged.username)
            assertEquals("IgSecret!2026", staged.password)
            assertTrue("Suggested title should not be blank", staged.suggestedTitle.isNotBlank())
        } finally {
            service.onDestroy()
        }
    }

    @Test
    fun onSaveRequest_api26To27Fallback_startsActivityViaFallbackAndCompletesCallback() {
        val service = Robolectric.buildService(ENotesMgrAutofillService::class.java).create().get()
        try {
            val bridge = AutofillSessionBridge()
            bridge.setCachedSavePromptEnabled(true)
            val container = createTestAppContainer(bridge)
            val userId = createAutofillId(801)
            val passId = createAutofillId(802)
            val fallbackActivityStarterCalls = AtomicInteger(0)
            val intentSenderFactoryCalls = AtomicInteger(0)
            val capturedFallbackIntent = AtomicReference<Intent?>(null)

            service.containerProvider = { container }
            service.sdkIntProvider = { 27 }
            service.tamperChecker = { cleanThreatAssessment() }
            service.savePromptLoader = { true }
            service.structureParser = { _, _, _ ->
                instagramLiveParseResult(
                    userId = userId,
                    passId = passId,
                    usernameText = "dastoor",
                    passwordText = "IgSecret!2026",
                )
            }
            service.saveIntentSenderFactory = { _, _ ->
                intentSenderFactoryCalls.incrementAndGet()
                null
            }
            service.fallbackActivityStarter = { intent ->
                capturedFallbackIntent.set(intent)
                fallbackActivityStarterCalls.incrementAndGet()
            }

            val saveRecorder = RecordingSaveCallback()
            service.onSaveRequest(createSaveRequest(requestId = 82, focusedId = passId), saveRecorder.callback)

            assertTrue("API 27 fallback onSaveRequest did not complete within 5s", saveRecorder.latch.await(5, TimeUnit.SECONDS))
            assertEquals("API 27 must invoke fallbackActivityStarter exactly once", 1, fallbackActivityStarterCalls.get())
            assertEquals("API 27 must not invoke API 28+ saveIntentSenderFactory", 0, intentSenderFactoryCalls.get())
            assertEquals(1, saveRecorder.successCount.get())
            assertEquals(0, saveRecorder.failureCount.get())
            assertNull(
                "API 27 fallback must invoke no-arg SaveCallback.onSuccess() (null IntentSender)",
                saveRecorder.receivedIntentSender.get(),
            )
            assertEquals(ShareIntentParser.ACTION_AUTOFILL_SAVE_PROMPT, capturedFallbackIntent.get()?.action)

            val staged = bridge.peekPendingSave()
            assertNotNull("Expected candidate staged in bridge RAM on API 27 fallback", staged)
            assertEquals("com.instagram.android", staged!!.targetPackage)
            assertEquals("dastoor", staged.username)
            assertEquals("IgSecret!2026", staged.password)
        } finally {
            service.onDestroy()
        }
    }

    // -------------------------------------------------------------------------
    // Category 5 — Real-Skia Robolectric Compose UI Duplicate-Key Picker Test
    // -------------------------------------------------------------------------

    @Test
    fun autofillCandidatePickerBody_duplicateKeysAndHydrationBanner_renderUnclippedAt130PercentFontScale() {
        val dupMatch1 = AutofillMatchCandidate(
            entryId = "note_ig",
            entryName = "Instagram",
            username = "dastoor@example.com",
            password = "IgPassword#1",
            matchedDomain = "instagram.com",
            strength = AutofillMatchStrength.CURATED_PACKAGE_DOMAIN,
            requiresOriginVerification = false,
            displayTitle = "Instagram",
            displaySubtitle = "dastoor@example.com",
        )
        val dupMatch2 = dupMatch1.copy(password = "IgPassword#2")
        val dupMatch3 = dupMatch1.copy(password = "IgPassword#3")

        val dupAll1 = AutofillMatchCandidate(
            entryId = "note_gh",
            entryName = "GitHub",
            username = "dastoor@example.com",
            password = "GhPassword#1",
            matchedDomain = "github.com",
            strength = AutofillMatchStrength.EXACT_ORIGIN,
            requiresOriginVerification = false,
            displayTitle = "GitHub",
            displaySubtitle = "dastoor@example.com",
        )
        val dupAll2 = dupAll1.copy(password = "GhPassword#2")
        val dupAll3 = dupAll1.copy(password = "GhPassword#3")

        val holder = AutofillAuthHolder().apply {
            stage = AutofillAuthStage.PICKER
            targetLabel = "instagram.com"
            matchedCandidates = listOf(dupMatch1, dupMatch2, dupMatch3)
            allLogins = listOf(dupAll1, dupAll2, dupAll3)
            showAllVaultLogins = false
            isHydratingRemaining = true
            hydrationStatusText = "Unlocking matching logins… 3/42"
        }

        var selectedCandidate: AutofillMatchCandidate? = null
        var dismissClicks = 0

        composeRule.setContent {
            val baseDensity = LocalDensity.current
            CompositionLocalProvider(
                LocalDensity provides Density(density = baseDensity.density, fontScale = 1.3f),
            ) {
                ENotesMgrTheme(darkTheme = false) {
                    Surface(modifier = Modifier.fillMaxSize()) {
                        val extended = LocalENotesExtendedColors.current
                        Box(
                            modifier = Modifier
                                .fillMaxSize()
                                .padding(16.dp),
                        ) {
                            AutofillCandidatePickerBody(
                                holder = holder,
                                warningTint = extended.sensitive,
                                onSelectCandidate = { selectedCandidate = it },
                                onDismiss = { dismissClicks++ },
                            )
                        }
                    }
                }
            }
        }
        composeRule.waitForIdle()

        // 1. All 3 duplicate matched candidate rows render cleanly without duplicate-key crash.
        val matchedRows = composeRule.onAllNodesWithText("Instagram")
        matchedRows.assertCountEquals(3)
        for (idx in 0 until 3) {
            matchedRows[idx].assertIsDisplayed()
        }

        // 2. Clicking the 2nd duplicate row triggers onSelectCandidate with that exact 2nd candidate.
        matchedRows[1].performClick()
        composeRule.waitForIdle()
        assertEquals(dupMatch2, selectedCandidate)
        assertEquals("IgPassword#2", selectedCandidate?.password)

        // 3. Hydration progress banner is displayed and completely unclipped at 1.3x font scale on 360dp.
        assertTextNodeUnclipped("Unlocking matching logins… 3/42", requireSingleLine = true)
        assertTextNodeUnclipped("Search All", requireSingleLine = true)
        assertTextNodeUnclipped("Cancel", requireSingleLine = true)

        // 4. Toggling "Search All" renders duplicate rows in allLogins cleanly without duplicate-key crash.
        composeRule.onNodeWithText("Search All").performClick()
        composeRule.waitForIdle()

        assertTextNodeUnclipped("Show Matches", requireSingleLine = true)
        val allLoginRows = composeRule.onAllNodesWithText("GitHub")
        allLoginRows.assertCountEquals(3)
        for (idx in 0 until 3) {
            allLoginRows[idx].assertIsDisplayed()
        }

        allLoginRows[2].performClick()
        composeRule.waitForIdle()
        assertEquals(dupAll3, selectedCandidate)
        assertEquals("GhPassword#3", selectedCandidate?.password)
        assertEquals(0, dismissClicks)
    }

    // -------------------------------------------------------------------------
    // Helpers: Real Android Autofill Framework Builders & Layout Assertions
    // -------------------------------------------------------------------------

    private fun createUnlockedInstagramBridge(): AutofillSessionBridge {
        val bridge = AutofillSessionBridge()
        bridge.updateUnlockedSession(
            accountKey = "primary",
            entries = listOf(
                AutofillVaultEntry(
                    entryId = "note_ig",
                    entryName = "Instagram",
                    plaintextContent = """
                        <h3>Instagram</h3>
                        <div><strong>Website:</strong> https://www.instagram.com</div>
                        <div><strong>Username:</strong> dastoor@example.com</div>
                        <div><strong>Password:</strong> IgSecret!2026</div>
                    """.trimIndent(),
                ),
            ),
        )
        return bridge
    }

    private fun instagramLiveParseResult(
        userId: AutofillId,
        passId: AutofillId,
        usernameText: String? = null,
        passwordText: String? = null,
    ): LiveAutofillParseResult {
        val userField = ParsedAutofillField(
            idKey = "user_field",
            kind = AutofillFieldKind.USERNAME,
            currentText = usernameText,
            score = 100,
            isFocused = true,
        )
        val passField = ParsedAutofillField(
            idKey = "pass_field",
            kind = AutofillFieldKind.PASSWORD,
            currentText = passwordText,
            score = 100,
            isFocused = false,
        )
        val parsed = ParsedAutofillRequest(
            isSupported = true,
            packageName = "com.instagram.android",
            isVerifiedBrowser = false,
            targetIdentifier = "androidapp://com.instagram.android",
            formType = AutofillFormType.USERNAME_AND_PASSWORD,
            usernameField = userField,
            passwordField = passField,
            allUsernameFields = listOf(userField),
            allPasswordFields = listOf(passField),
        )
        return LiveAutofillParseResult(
            parsed = parsed,
            idMap = mapOf(
                "user_field" to userId,
                "pass_field" to passId,
            ),
        )
    }

    private fun cleanThreatAssessment(): GraduatedThreatAssessment = GraduatedThreatAssessment(
        action = ThreatAction.ALLOW,
        findings = emptyList(),
        hardBlockFindings = emptyList(),
        warnFindings = emptyList(),
        summary = null,
    )

    private fun createTestAppContainer(bridge: AutofillSessionBridge): AppContainer {
        val container = allocateWithoutConstructor(AppContainer::class.java)
        setField(container, "autofillSessionBridge", bridge)
        return container
    }

    private fun createAutofillId(viewId: Int): AutofillId =
        AutofillId::class.java
            .getDeclaredConstructor(Int::class.java)
            .apply { isAccessible = true }
            .newInstance(viewId)

    private fun createFillContext(
        requestId: Int,
        structure: AssistStructure,
        focusedId: AutofillId,
    ): FillContext =
        FillContext::class.java
            .getDeclaredConstructor(
                Int::class.java,
                AssistStructure::class.java,
                AutofillId::class.java,
            )
            .apply { isAccessible = true }
            .newInstance(requestId, structure, focusedId)

    private fun createFillRequest(
        requestId: Int,
        focusedId: AutofillId,
    ): FillRequest {
        val fillContext = createFillContext(
            requestId = requestId,
            structure = AssistStructure(),
            focusedId = focusedId,
        )
        return FillRequest::class.java
            .getDeclaredConstructor(
                Int::class.java,
                List::class.java,
                List::class.java,
                Bundle::class.java,
                Int::class.java,
                InlineSuggestionsRequest::class.java,
                IntentSender::class.java,
            )
            .apply { isAccessible = true }
            .newInstance(
                requestId,
                listOf(fillContext),
                emptyList<String>(),
                null,
                0,
                null,
                null,
            )
    }

    private fun createSaveRequest(
        requestId: Int,
        focusedId: AutofillId,
    ): SaveRequest {
        val fillContext = createFillContext(
            requestId = requestId,
            structure = AssistStructure(),
            focusedId = focusedId,
        )
        return SaveRequest::class.java
            .getDeclaredConstructor(
                ArrayList::class.java,
                Bundle::class.java,
                ArrayList::class.java,
            )
            .apply { isAccessible = true }
            .newInstance(arrayListOf(fillContext), null, null)
    }

    @Suppress("UNCHECKED_CAST")
    private fun extractDatasets(response: FillResponse): List<Dataset> {
        val method = FillResponse::class.java.getMethod("getDatasets")
        return (method.invoke(response) as? List<Dataset>).orEmpty()
    }

    @Suppress("UNCHECKED_CAST")
    private fun extractFieldValues(dataset: Dataset): List<AutofillValue?> {
        val method = Dataset::class.java.getMethod("getFieldValues")
        return (method.invoke(dataset) as? List<AutofillValue?>).orEmpty()
    }

    private fun assertTextNodeUnclipped(
        text: String,
        requireSingleLine: Boolean = false,
    ) {
        val nodes = composeRule.onAllNodesWithText(text, useUnmergedTree = true)
        val count = nodes.fetchSemanticsNodes().size
        assertTrue("Expected at least one text node matching \"$text\" but found 0", count > 0)
        val interaction = nodes[0]
        interaction.assertIsDisplayed()

        val node = interaction.fetchSemanticsNode()
        val bounds = node.boundsInRoot
        var topNode = node
        while (topNode.parent != null) {
            topNode = topNode.parent!!
        }
        val rootBounds = topNode.boundsInRoot

        assertTrue("\"$text\" rendered with non-positive bounds: $bounds", bounds.width > 0f && bounds.height > 0f)
        assertTrue("\"$text\" clipped off left edge: left=${bounds.left}", bounds.left >= -1f)
        assertTrue(
            "\"$text\" overflowed viewport right edge: right=${bounds.right}, viewport=$viewportWidthPx",
            bounds.right <= viewportWidthPx + 1f,
        )
        if (rootBounds.width > 0f) {
            assertTrue(
                "\"$text\" overflowed container right edge: right=${bounds.right}, rootRight=${rootBounds.right}",
                bounds.right <= rootBounds.right + 1f,
            )
        }

        val getLayoutAction = node.config[SemanticsActions.GetTextLayoutResult].action
        val layouts = mutableListOf<TextLayoutResult>()
        val invoked = getLayoutAction?.invoke(layouts) == true
        assertTrue("Expected GetTextLayoutResult action on \"$text\"", invoked && layouts.isNotEmpty())

        val layout = layouts.first()
        val fullText = layout.layoutInput.text.text
        val lastLine = (layout.lineCount - 1).coerceAtLeast(0)
        val visibleEnd = if (layout.lineCount > 0) layout.getLineEnd(lastLine, visibleEnd = true) else 0
        val maxDrawnLineWidth = (0 until layout.lineCount).maxOfOrNull { line ->
            layout.getLineRight(line) - layout.getLineLeft(line)
        } ?: 0f
        val anyEllipsized = (0 until layout.lineCount).any { line -> layout.isLineEllipsized(line) }
        val detail = "text=\"$fullText\", size=${layout.size}, maxLineW=$maxDrawnLineWidth, " +
            "visibleEnd=$visibleEnd/${fullText.length}, ellipsized=$anyEllipsized, " +
            "didOverflowH=${layout.didOverflowHeight}, lines=${layout.lineCount}, bounds=$bounds"

        assertTrue("\"$text\" rendered 0 lines ($detail)", layout.lineCount > 0)
        assertFalse("\"$text\" was ellipsized ($detail)", anyEllipsized)
        assertTrue("\"$text\" drawn glyphs exceeded box width ($detail)", maxDrawnLineWidth <= layout.size.width + 1.5f)
        assertTrue("\"$text\" had clipped characters ($detail)", visibleEnd >= fullText.trimEnd().length)
        assertFalse("\"$text\" overflowed height ($detail)", layout.didOverflowHeight)
        if (requireSingleLine) {
            assertEquals("\"$text\" must stay on a single line ($detail)", 1, layout.lineCount)
        }
    }

    private class RecordingFillCallback(requestId: Int = 1) {
        val successCount = AtomicInteger(0)
        val failureCount = AtomicInteger(0)
        val totalCalls = AtomicInteger(0)
        val lastResponse = AtomicReference<FillResponse?>(null)
        val lastFailure = AtomicReference<CharSequence?>(null)
        val latch = CountDownLatch(1)

        val callback: FillCallback = run {
            val loader = FillCallback::class.java.classLoader!!
            val iface = loader.loadClass("android.service.autofill.IFillCallback")
            val proxy = Proxy.newProxyInstance(loader, arrayOf(iface)) { proxyObj, method, args ->
                when (method.name) {
                    "onSuccess" -> {
                        lastResponse.set(args?.getOrNull(0) as? FillResponse)
                        successCount.incrementAndGet()
                        totalCalls.incrementAndGet()
                        latch.countDown()
                        null
                    }
                    "onFailure" -> {
                        lastFailure.set(args?.getOrNull(1) as? CharSequence)
                        failureCount.incrementAndGet()
                        totalCalls.incrementAndGet()
                        latch.countDown()
                        null
                    }
                    "onCancellable", "asBinder" -> null
                    "toString" -> "RecordingIFillCallback"
                    "hashCode" -> System.identityHashCode(this)
                    "equals" -> proxyObj === args?.getOrNull(0)
                    else -> null
                }
            }
            FillCallback::class.java
                .getDeclaredConstructor(iface, Int::class.java)
                .apply { isAccessible = true }
                .newInstance(proxy, requestId)
        }
    }

    private class RecordingSaveCallback {
        val successCount = AtomicInteger(0)
        val failureCount = AtomicInteger(0)
        val totalCalls = AtomicInteger(0)
        val receivedIntentSender = AtomicReference<IntentSender?>(null)
        val lastFailure = AtomicReference<CharSequence?>(null)
        val latch = CountDownLatch(1)

        val callback: SaveCallback = run {
            val loader = SaveCallback::class.java.classLoader!!
            val iface = loader.loadClass("android.service.autofill.ISaveCallback")
            val proxy = Proxy.newProxyInstance(loader, arrayOf(iface)) { proxyObj, method, args ->
                when (method.name) {
                    "onSuccess" -> {
                        receivedIntentSender.set(args?.getOrNull(0) as? IntentSender)
                        successCount.incrementAndGet()
                        totalCalls.incrementAndGet()
                        latch.countDown()
                        null
                    }
                    "onFailure" -> {
                        lastFailure.set(args?.getOrNull(0) as? CharSequence)
                        failureCount.incrementAndGet()
                        totalCalls.incrementAndGet()
                        latch.countDown()
                        null
                    }
                    "asBinder" -> null
                    "toString" -> "RecordingISaveCallback"
                    "hashCode" -> System.identityHashCode(this)
                    "equals" -> proxyObj === args?.getOrNull(0)
                    else -> null
                }
            }
            SaveCallback::class.java
                .getDeclaredConstructor(iface)
                .apply { isAccessible = true }
                .newInstance(proxy)
        }
    }

    companion object {
        private val unsafeInstance: Any by lazy {
            val cls = Class.forName("sun.misc.Unsafe")
            val field = cls.getDeclaredField("theUnsafe")
            field.isAccessible = true
            field.get(null)!!
        }

        @Suppress("UNCHECKED_CAST")
        private fun <T> allocateWithoutConstructor(clazz: Class<T>): T {
            val method = unsafeInstance.javaClass.getMethod("allocateInstance", Class::class.java)
            return method.invoke(unsafeInstance, clazz) as T
        }

        private fun setField(target: Any, name: String, value: Any?) {
            var cls: Class<*>? = target.javaClass
            while (cls != null) {
                try {
                    val f = cls.getDeclaredField(name)
                    f.isAccessible = true
                    f.set(target, value)
                    return
                } catch (_: NoSuchFieldException) {
                    cls = cls.superclass
                }
            }
            error("Field '$name' not found on ${target.javaClass.name}")
        }
    }
}
