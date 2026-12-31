package com.ddastoor.enotesmgr

import com.ddastoor.enotesmgr.core.crypto.SodiumCryptoEngine
import com.ddastoor.enotesmgr.data.drive.DriveApiClient
import com.ddastoor.enotesmgr.data.drive.DriveApiException
import com.ddastoor.enotesmgr.data.local.InMemoryVaultMetadataStore
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.data.model.SettingsJson
import com.ddastoor.enotesmgr.security.BlobProtector
import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okhttp3.mockwebserver.SocketPolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.IOException
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class ParallelSyncFaultTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    companion object {
        private val crypto: SodiumCryptoEngine by lazy {
            SodiumCryptoEngine(LazySodiumJava(SodiumJava()))
        }
    }

    private class FakeBlobProtector : BlobProtector {
        override fun wrap(plaintext: String): String {
            val encoded = Base64.getEncoder().encodeToString(plaintext.toByteArray(Charsets.UTF_8))
            return "fakewrap:v1:$encoded"
        }

        override fun unwrap(wrapped: String): String {
            require(wrapped.startsWith("fakewrap:v1:"))
            val decoded = Base64.getDecoder().decode(wrapped.removePrefix("fakewrap:v1:"))
            return String(decoded, Charsets.UTF_8)
        }

        override fun destroyAllKeys() {}

        override fun hardwareBackingDescription(): String = "Test Fake Keystore"
    }

    @Test
    fun eighteenNoteConcurrentSyncHitsBoundedParallelismExactOrderAndMonotonicProgress() = runBlocking {
        val store = InMemoryVaultMetadataStore()
        val blobDir = tempFolder.newFolder("blobs_18_parallel")
        val repo = LocalVaultRepository(store, blobDir, FakeBlobProtector(), crypto)
        val filePwd = "Parallel!Key123".toCharArray()

        val entries = (0 until 18).map { i ->
            DriveFileEntry(
                id = "note-$i",
                name = "Note $i.txt",
                modifiedTime = "2026-12-01T00:00:${"%02d".format(i)}Z",
                size = 512L,
                md5Checksum = "md5-$i",
            )
        }

        val active = AtomicInteger(0)
        val peak = AtomicInteger(0)
        val progressDoneSeq = CopyOnWriteArrayList<Int>()

        val startMs = System.nanoTime() / 1_000_000L
        val result = repo.syncVaultFromDrive(
            filePassword = filePwd,
            configCipher = "cfg-cipher",
            accountEmail = "alice@example.com",
            username = "alice",
            fullName = "Alice",
            entriesList = entries,
            downloadFn = { id, _ ->
                withContext(Dispatchers.IO) {
                    val cur = active.incrementAndGet()
                    peak.accumulateAndGet(cur) { prev, next -> maxOf(prev, next) }
                    try {
                        delay(70L)
                        "CIPHER_PAYLOAD_FOR_$id"
                    } finally {
                        active.decrementAndGet()
                    }
                }
            },
            onProgress = { progress ->
                progressDoneSeq.add(progress.done)
            },
        )
        val elapsedMs = (System.nanoTime() / 1_000_000L) - startMs

        assertEquals(18, result.syncedCount)
        assertEquals(18, result.downloadedCount)
        assertEquals(0, result.partialFailures)
        assertTrue(
            "Expected bounded parallel peak in 4..6, got ${peak.get()}",
            peak.get() in 4..LocalVaultRepository.SYNC_MAX_CONCURRENCY,
        )
        // Serial 18 * 70ms = 1260ms; bounded parallel (6 slots) runs in ~210-450ms
        assertTrue("Expected faster than serial (< 1000ms), took ${elapsedMs}ms", elapsedMs < 1_000L)

        // Exact manifest order preserved despite concurrent downloads
        assertEquals(entries.map { it.id }, result.manifest.entries.map { it.id })
        // Strictly monotonic progress 1..18
        assertEquals((1..18).toList(), progressDoneSeq.toList())
        // Every blob readable and matches exact ciphertext
        for (entry in result.manifest.entries) {
            assertTrue(entry.cached)
            assertNotNull(entry.localKey)
            assertEquals("CIPHER_PAYLOAD_FOR_${entry.id}", repo.readCachedEntryCipher(entry.localKey!!))
        }
    }

    @Test
    fun largeBlobExclusiveSlotRamBudgetAndSingle18MiBNonDeadlock() = runBlocking {
        val store = InMemoryVaultMetadataStore()
        val blobDir = tempFolder.newFolder("blobs_size_aware")
        val repo = LocalVaultRepository(store, blobDir, FakeBlobProtector(), crypto)
        val filePwd = "SizeAware!Key456".toCharArray()

        // Part A: > 4 MiB exclusive slot + 1-4 MiB medium cap (<= 2) + 14 MiB RAM cap
        val mixedEntries = listOf(
            DriveFileEntry(id = "small-1", name = "S1", size = 100_000L, modifiedTime = "2026-12-01T00:00:01Z"),
            DriveFileEntry(id = "small-2", name = "S2", size = 100_000L, modifiedTime = "2026-12-01T00:00:02Z"),
            DriveFileEntry(id = "large-5mb", name = "L5", size = 5L * 1024 * 1024, modifiedTime = "2026-12-01T00:00:03Z"),
            DriveFileEntry(id = "med-1", name = "M1", size = 3L * 1024 * 1024, modifiedTime = "2026-12-01T00:00:04Z"),
            DriveFileEntry(id = "med-2", name = "M2", size = 3L * 1024 * 1024, modifiedTime = "2026-12-01T00:00:05Z"),
            DriveFileEntry(id = "med-3", name = "M3", size = 3L * 1024 * 1024, modifiedTime = "2026-12-01T00:00:06Z"),
            DriveFileEntry(id = "small-3", name = "S3", size = 100_000L, modifiedTime = "2026-12-01T00:00:07Z"),
        )

        val totalActive = AtomicInteger(0)
        val medActive = AtomicInteger(0)
        val peakMedActive = AtomicInteger(0)
        val activeDuringLarge = AtomicInteger(0)
        val largeRunning = AtomicBoolean(false)
        val overlapWithLarge = AtomicBoolean(false)

        val mixedResult = repo.syncVaultFromDrive(
            filePassword = filePwd,
            configCipher = "cfg-cipher",
            settingsJson = SettingsJson(offline_max_file_mb = 0),
            accountEmail = "alice@example.com",
            username = "alice",
            fullName = "Alice",
            entriesList = mixedEntries,
            maxFileBytes = 0L,
            downloadFn = { id, entry ->
                withContext(Dispatchers.IO) {
                    val nowActive = totalActive.incrementAndGet()
                    val isLarge = (entry.size ?: 0L) > LocalVaultRepository.SYNC_LARGE_BYTES
                    val isMedium = !isLarge && (entry.size ?: 0L) > LocalVaultRepository.SYNC_MEDIUM_BYTES
                    if (isLarge) {
                        largeRunning.set(true)
                        activeDuringLarge.accumulateAndGet(nowActive) { a, b -> maxOf(a, b) }
                    } else if (largeRunning.get()) {
                        overlapWithLarge.set(true)
                    }
                    if (isMedium) {
                        val m = medActive.incrementAndGet()
                        peakMedActive.accumulateAndGet(m) { a, b -> maxOf(a, b) }
                    }
                    try {
                        delay(50L)
                        if (largeRunning.get() && !isLarge) {
                            overlapWithLarge.set(true)
                        }
                        if (isLarge) {
                            activeDuringLarge.accumulateAndGet(totalActive.get()) { a, b -> maxOf(a, b) }
                        }
                        "BLOB_$id"
                    } finally {
                        if (isMedium) medActive.decrementAndGet()
                        if (isLarge) largeRunning.set(false)
                        totalActive.decrementAndGet()
                    }
                }
            },
        )

        assertEquals(7, mixedResult.syncedCount)
        assertEquals(1, activeDuringLarge.get())
        assertFalse("No other worker may overlap with a > 4 MiB exclusive download", overlapWithLarge.get())
        assertTrue(
            "Medium 1-4 MiB downloads must stay <= ${LocalVaultRepository.SYNC_MEDIUM_CONCURRENCY}, got ${peakMedActive.get()}",
            peakMedActive.get() <= LocalVaultRepository.SYNC_MEDIUM_CONCURRENCY,
        )

        // Part B: Single 18 MiB blob (> 14 MiB SYNC_MAX_INFLIGHT_BYTES) must NOT deadlock
        val singleHugeEntry = listOf(
            DriveFileEntry(
                id = "huge-18mb",
                name = "VideoAttachment.txt",
                size = 18L * 1024 * 1024,
                modifiedTime = "2026-12-02T00:00:00Z",
            ),
        )
        val hugeResult = repo.syncVaultFromDrive(
            filePassword = filePwd,
            configCipher = "cfg-cipher",
            settingsJson = SettingsJson(offline_max_file_mb = 0),
            accountEmail = "alice@example.com",
            username = "alice",
            fullName = "Alice",
            entriesList = singleHugeEntry,
            maxFileBytes = 0L,
            maxInFlightBytes = LocalVaultRepository.SYNC_MAX_INFLIGHT_BYTES,
            downloadFn = { id, _ ->
                withContext(Dispatchers.IO) {
                    delay(20L)
                    "HUGE_CIPHER_$id"
                }
            },
        )
        assertEquals(1, hugeResult.syncedCount)
        assertEquals(1, hugeResult.downloadedCount)
        assertTrue(hugeResult.manifest.entries.single().cached)
        assertEquals("HUGE_CIPHER_huge-18mb", repo.readCachedEntryCipher(hugeResult.manifest.entries.single().localKey!!))

        // Part C: Strict 14 MiB RAM budget prevents 6 x 3 MiB (= 18 MiB > 14 MiB) simultaneous in-flight reservations
        val ramEntries = (0 until 6).map { i ->
            DriveFileEntry(id = "ram-$i", name = "Ram $i", size = 3L * 1024 * 1024, modifiedTime = "2026-12-03T00:00:0${i}Z")
        }
        val activeRamBytes = AtomicLong(0L)
        val peakRamBytes = AtomicLong(0L)
        val ramResult = repo.syncVaultFromDrive(
            filePassword = filePwd,
            configCipher = "cfg-cipher",
            settingsJson = SettingsJson(offline_max_file_mb = 0),
            accountEmail = "alice@example.com",
            username = "alice",
            fullName = "Alice",
            entriesList = ramEntries,
            maxFileBytes = 0L,
            maxInFlightBytes = LocalVaultRepository.SYNC_MAX_INFLIGHT_BYTES,
            downloadFn = { id, entry ->
                withContext(Dispatchers.IO) {
                    val cur = activeRamBytes.addAndGet(entry.size ?: 0L)
                    peakRamBytes.accumulateAndGet(cur) { a, b -> maxOf(a, b) }
                    try {
                        delay(40L)
                        "RAM_$id"
                    } finally {
                        activeRamBytes.addAndGet(-(entry.size ?: 0L))
                    }
                }
            },
        )
        assertEquals(6, ramResult.syncedCount)
        assertTrue(
            "Peak reserved RAM bytes (${peakRamBytes.get()}) must stay <= ${LocalVaultRepository.SYNC_MAX_INFLIGHT_BYTES}",
            peakRamBytes.get() <= LocalVaultRepository.SYNC_MAX_INFLIGHT_BYTES,
        )
    }

    @Test
    fun adaptive429RetryAfterConcurrencyDropRampUpAndDriveRateLimitGate() = runBlocking {
        // 1. Unit verify DriveApiClient.parseRetryAfterMs & computeDriveBodyTimeoutMs
        assertEquals(2_000L, DriveApiClient.parseRetryAfterMs("2"))
        assertEquals(250L, DriveApiClient.parseRetryAfterMs("0"))
        assertEquals(15_000L, DriveApiClient.parseRetryAfterMs("120"))
        assertEquals(
            5_000L,
            DriveApiClient.parseRetryAfterMs(
                headerValue = "Tue, 29 Dec 2026 10:00:05 GMT",
                nowMs = java.time.Instant.parse("2026-12-29T10:00:00Z").toEpochMilli(),
            ),
        )
        assertNull(DriveApiClient.parseRetryAfterMs("not-a-date"))
        assertEquals(45_000L, DriveApiClient.computeDriveBodyTimeoutMs(null))
        assertEquals(50_000L, DriveApiClient.computeDriveBodyTimeoutMs(1024L * 1024L))
        assertEquals(120_000L, DriveApiClient.computeDriveBodyTimeoutMs(50L * 1024L * 1024L))

        // 2. Adaptive 429 concurrency drop (6 -> 3) & ramp-up after 6 clean post-limit successes
        val store = InMemoryVaultMetadataStore()
        val blobDir = tempFolder.newFolder("blobs_429_adapt")
        val repo = LocalVaultRepository(store, blobDir, FakeBlobProtector(), crypto)
        val filePwd = "Throttle!Key789".toCharArray()

        val entries = (0 until 20).map { i ->
            DriveFileEntry(id = "rl-$i", name = "RL $i", size = 512L, modifiedTime = "2026-12-01T00:00:${"%02d".format(i)}Z")
        }

        val triggered429 = AtomicBoolean(false)
        val active = AtomicInteger(0)
        val peakDuringThrottledWindow = AtomicInteger(0)
        val peakAfterRampUp = AtomicInteger(0)

        val result = repo.syncVaultFromDrive(
            filePassword = filePwd,
            configCipher = "cfg-cipher",
            accountEmail = "alice@example.com",
            username = "alice",
            fullName = "Alice",
            entriesList = entries,
            downloadFn = { id, _ ->
                withContext(Dispatchers.IO) {
                    if (id == "rl-0" && triggered429.compareAndSet(false, true)) {
                        // 160ms cooldown ensures pre-limit wave (rl-1..rl-5 at 35ms) finishes cleanly
                        // before throttled post-limit waves begin at concurrency = 3.
                        throw DriveApiException(
                            statusCode = 429,
                            responseBody = "Rate limit exceeded",
                            retryAfterMs = 160L,
                            retriesExhausted = false,
                        )
                    }
                    val idx = id.removePrefix("rl-").toInt()
                    val cur = active.incrementAndGet()
                    // Wave 2a/2b after cooldown: rl-0 (re-queued), rl-6..rl-10 (6 clean post-limit items -> ramp to 4)
                    if (idx in 6..10) {
                        peakDuringThrottledWindow.accumulateAndGet(cur) { a, b -> maxOf(a, b) }
                    }
                    // Wave 3+: rl-11..rl-19 run after 6 clean post-limit successes -> concurrency ramps 3 -> 4
                    if (idx >= 11) {
                        peakAfterRampUp.accumulateAndGet(cur) { a, b -> maxOf(a, b) }
                    }
                    try {
                        delay(if (idx in 1..5) 35L else 60L)
                        "OK_$id"
                    } finally {
                        active.decrementAndGet()
                    }
                }
            },
        )

        assertEquals(20, result.syncedCount)
        assertEquals(20, result.downloadedCount)
        assertEquals(0, result.partialFailures)
        assertTrue(
            "Concurrency during throttled window must stay <= 3, saw ${peakDuringThrottledWindow.get()}",
            peakDuringThrottledWindow.get() in 1..3,
        )
        assertTrue(
            "Concurrency should ramp back up (>= 4) after 6 clean post-limit successes, saw ${peakAfterRampUp.get()}",
            peakAfterRampUp.get() >= 4,
        )

        // 3. DriveApiClient shared Retry-After rate-limit gate via MockWebServer
        MockWebServer().use { server ->
            val attempts = AtomicInteger(0)
            server.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse {
                    return if (attempts.incrementAndGet() == 1) {
                        MockResponse()
                            .setResponseCode(429)
                            .addHeader("Retry-After", "0.3")
                            .setBody("""{"error":"rateLimitExceeded"}""")
                    } else {
                        MockResponse().setResponseCode(200).setBody("AFTER_RATE_LIMIT_OK")
                    }
                }
            }
            server.start()

            val drive = DriveApiClient(
                baseUrl = server.url("/drive/v3").toString(),
                retryDelaysMs = longArrayOf(20L, 40L, 80L),
            )
            drive.accessToken = "tok-rl"
            val notifiedRateLimitMs = AtomicLong(0L)

            val text = drive.downloadTextWithSizeHint("note-rl") { waitMs ->
                notifiedRateLimitMs.set(waitMs)
            }
            assertEquals("AFTER_RATE_LIMIT_OK", text)
            assertEquals(2, attempts.get())
            assertTrue("Expected onRateLimit notification >= 250ms, got ${notifiedRateLimitMs.get()}", notifiedRateLimitMs.get() >= 250L)
            assertTrue(drive.currentRateLimitUntilMs() > 0L)
        }
    }

    @Test
    fun mockWebServerHungSocketTimeoutAbortsCleanlyAndRetriesToRecovery() = runBlocking {
        // Part A: First attempt stalls (NO_RESPONSE), second attempt succeeds
        MockWebServer().use { server ->
            val calls = AtomicInteger(0)
            server.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse {
                    return if (calls.incrementAndGet() == 1) {
                        MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE)
                    } else {
                        MockResponse().setResponseCode(200).setBody("RECOVERED_AFTER_TIMEOUT")
                    }
                }
            }
            server.start()

            val drive = DriveApiClient(
                baseUrl = server.url("/drive/v3").toString(),
                headerTimeoutMs = 250L,
                defaultBodyTimeoutMs = 250L,
                retryDelaysMs = longArrayOf(25L, 50L, 100L),
            )
            drive.accessToken = "tok-timeout"

            val body = drive.downloadTextWithSizeHint("note-hung")
            assertEquals("RECOVERED_AFTER_TIMEOUT", body)
            assertEquals(2, calls.get())
        }

        // Part B: Persistent hung socket aborts cleanly after exhausting retries (1 initial + 2 retries = 3)
        MockWebServer().use { server ->
            val calls = AtomicInteger(0)
            server.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse {
                    calls.incrementAndGet()
                    return MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE)
                }
            }
            server.start()

            val drive = DriveApiClient(
                baseUrl = server.url("/drive/v3").toString(),
                headerTimeoutMs = 150L,
                defaultBodyTimeoutMs = 150L,
                retryDelaysMs = longArrayOf(20L, 40L),
            )
            drive.accessToken = "tok-timeout-fail"

            var caughtIo = false
            try {
                drive.downloadTextWithSizeHint("note-forever-hung")
                fail("Expected IOException after hung-socket retries exhausted")
            } catch (_: IOException) {
                caughtIo = true
            }
            assertTrue(caughtIo)
            assertEquals(3, calls.get())
        }
    }

    @Test
    fun outOfOrderPartialFailuresReportDeterministicallyAndCheckpointSuccesses() = runBlocking {
        val store = InMemoryVaultMetadataStore()
        val blobDir = tempFolder.newFolder("blobs_partial_failures")
        val repo = LocalVaultRepository(store, blobDir, FakeBlobProtector(), crypto)
        val filePwd = "Partial!Key111".toCharArray()

        val entries = (0 until 8).map { i ->
            DriveFileEntry(
                id = "note-$i",
                name = "Confidential Title $i",
                modifiedTime = "2026-12-01T00:00:0${i}Z",
                size = 256L,
                md5Checksum = "md5-$i",
            )
        }

        // note-6 fails quickly (5ms, HTTP 500), note-1 fails slowly (100ms, HTTP 404), others succeed
        val sync1 = repo.syncVaultFromDrive(
            filePassword = filePwd,
            configCipher = "cfg-cipher",
            accountEmail = "alice@example.com",
            username = "alice",
            fullName = "Alice",
            entriesList = entries,
            downloadFn = { id, _ ->
                withContext(Dispatchers.IO) {
                    when (id) {
                        "note-6" -> {
                            delay(5L)
                            throw DriveApiException(500, "INTERNAL_RAW_SECRET_LEAK")
                        }
                        "note-1" -> {
                            delay(100L)
                            throw DriveApiException(404, "NOT_FOUND_RAW_BODY")
                        }
                        else -> {
                            delay(25L)
                            "CIPHER_$id"
                        }
                    }
                }
            },
        )

        assertEquals(6, sync1.syncedCount)
        assertEquals(6, sync1.downloadedCount)
        assertEquals(2, sync1.partialFailures)
        // Deterministic index order: note-1 MUST come before note-6 despite failing 95ms later!
        assertEquals(listOf("note-1", "note-6"), sync1.failedEntryIds)
        assertNotNull(sync1.lastFailureReason)
        assertTrue(sync1.lastFailureReason!!.contains("HTTP 404"))
        assertFalse(sync1.lastFailureReason!!.contains("Confidential Title"))
        assertFalse(sync1.lastFailureReason!!.contains("NOT_FOUND_RAW_BODY"))
        assertEquals(entries.map { it.id }, sync1.manifest.entries.map { it.id })
        assertEquals(LocalVaultRepository.SKIP_REASON_DOWNLOAD_FAILED, sync1.manifest.entries[1].skipReason)
        assertEquals(LocalVaultRepository.SKIP_REASON_DOWNLOAD_FAILED, sync1.manifest.entries[6].skipReason)

        // Next sync leverages partial checkpoint and ONLY downloads the 2 previously failed notes!
        val retriedIds = CopyOnWriteArrayList<String>()
        val sync2 = repo.syncVaultFromDrive(
            filePassword = filePwd,
            configCipher = "cfg-cipher",
            accountEmail = "alice@example.com",
            username = "alice",
            fullName = "Alice",
            entriesList = entries,
            downloadFn = { id, _ ->
                retriedIds.add(id)
                "RECOVERED_CIPHER_$id"
            },
        )
        assertEquals(listOf("note-1", "note-6"), retriedIds.toList())
        assertEquals(8, sync2.syncedCount)
        assertEquals(2, sync2.downloadedCount)
        assertEquals(0, sync2.partialFailures)
        assertTrue(sync2.manifest.entries.all { it.cached && it.localKey != null })
    }

    @Test
    fun selectiveOfflineCachingEvictsExcludedBlobsAcrossAllPinnedSelectedTransitions() = runBlocking {
        val store = InMemoryVaultMetadataStore()
        val blobDir = tempFolder.newFolder("blobs_selective_scope")
        val repo = LocalVaultRepository(store, blobDir, FakeBlobProtector(), crypto)
        val filePwd = "Scope!Key999".toCharArray()

        val entries = listOf(
            DriveFileEntry(id = "n1", name = "Note 1", modifiedTime = "2026-12-01T00:00:01Z", md5Checksum = "m1"),
            DriveFileEntry(id = "n2", name = "Note 2", modifiedTime = "2026-12-01T00:00:02Z", md5Checksum = "m2"),
            DriveFileEntry(id = "n3", name = "Note 3", modifiedTime = "2026-12-01T00:00:03Z", md5Checksum = "m3"),
            DriveFileEntry(id = "n4", name = "Note 4", modifiedTime = "2026-12-01T00:00:04Z", md5Checksum = "m4"),
        )

        // Phase 1: scope = "all" -> all 4 cached
        val resAll = repo.syncVaultFromDrive(
            filePassword = filePwd,
            configCipher = "cfg",
            settingsJson = SettingsJson(offlineCacheScope = "all"),
            accountEmail = "alice@example.com",
            username = "alice",
            fullName = "Alice",
            entriesList = entries,
            downloadFn = { id, _ -> "CIPHER_$id" },
        )
        assertEquals(4, resAll.syncedCount)
        assertEquals(0, resAll.skippedScopeCount)
        assertEquals(4, blobDir.listFiles()?.size)

        // Phase 2: scope = "pinned" (n2, n4) -> n1 & n3 excluded and their blob files evicted immediately!
        val pinnedSettings = SettingsJson(
            offlineCacheScope = "pinned",
            pinned_ids = listOf("n2", "n4"),
        )
        val resPinned = repo.syncVaultFromDrive(
            filePassword = filePwd,
            configCipher = "cfg",
            settingsJson = pinnedSettings,
            accountEmail = "alice@example.com",
            username = "alice",
            fullName = "Alice",
            entriesList = entries,
            downloadFn = { id, _ -> error("Should not re-download unchanged pinned note $id") },
        )
        assertEquals(2, resPinned.syncedCount)
        assertEquals(2, resPinned.skippedScopeCount)
        assertEquals(2, blobDir.listFiles()?.size)
        assertEquals(LocalVaultRepository.SKIP_REASON_SCOPE_EXCLUDED, resPinned.manifest.entries[0].skipReason)
        assertFalse(resPinned.manifest.entries[0].cached)
        assertNull(resPinned.manifest.entries[0].localKey)
        assertTrue(resPinned.manifest.entries[1].cached)
        assertEquals(LocalVaultRepository.SKIP_REASON_SCOPE_EXCLUDED, resPinned.manifest.entries[2].skipReason)
        assertTrue(resPinned.manifest.entries[3].cached)

        // Phase 3: scope = "selected" (only n1) -> downloads n1, evicts n2 & n4 blobs cleanly!
        val selectedSettings = SettingsJson(
            offlineCacheScope = "selected",
            offlineSelectedIds = listOf("n1"),
        )
        val resSelected = repo.syncVaultFromDrive(
            filePassword = filePwd,
            configCipher = "cfg",
            settingsJson = selectedSettings,
            accountEmail = "alice@example.com",
            username = "alice",
            fullName = "Alice",
            entriesList = entries,
            downloadFn = { id, _ -> "CIPHER_RE_$id" },
        )
        assertEquals(1, resSelected.syncedCount)
        assertEquals(1, resSelected.downloadedCount)
        assertEquals(3, resSelected.skippedScopeCount)
        assertEquals(1, blobDir.listFiles()?.size)
        assertTrue(resSelected.manifest.entries[0].cached)
        assertEquals("CIPHER_RE_n1", repo.readCachedEntryCipher(resSelected.manifest.entries[0].localKey!!))
        assertEquals(1, repo.getCachedVaultStats().cachedEntryCount)

        // Incremental cacheUpsertedNote also respects selective offline scope
        val skippedUpsert = repo.cacheUpsertedNote(
            filePassword = filePwd,
            entry = DriveFileEntry(id = "n99", name = "Online Only Note"),
            cipher = "SHOULD_NOT_CACHE",
            settingsJson = selectedSettings,
        )
        assertNotNull(skippedUpsert)
        assertFalse(skippedUpsert!!.cached)
        assertEquals(LocalVaultRepository.SKIP_REASON_SCOPE_EXCLUDED, skippedUpsert.skipReason)
        assertNull(skippedUpsert.localKey)
        assertEquals(1, blobDir.listFiles()?.size)
    }

    @Test
    fun fatalErrorMidSyncRollsBackWithZeroOrphanBlobFiles() = runBlocking {
        val store = InMemoryVaultMetadataStore()
        val blobDir = tempFolder.newFolder("blobs_fatal_rollback")
        val repo = LocalVaultRepository(store, blobDir, FakeBlobProtector(), crypto)
        val filePwd = "Rollback!Key555".toCharArray()

        // Baseline sync with 2 notes
        val baseline = listOf(
            DriveFileEntry(id = "base-1", name = "Base 1", modifiedTime = "2026-12-01T00:00:01Z", md5Checksum = "b1"),
            DriveFileEntry(id = "base-2", name = "Base 2", modifiedTime = "2026-12-01T00:00:02Z", md5Checksum = "b2"),
        )
        val baseRes = repo.syncVaultFromDrive(
            filePassword = filePwd,
            configCipher = "cfg",
            accountEmail = "alice@example.com",
            username = "alice",
            fullName = "Alice",
            entriesList = baseline,
            downloadFn = { id, _ -> "BASE_$id" },
        )
        val baselineKeys = baseRes.manifest.entries.mapNotNull { it.localKey }.toSet()
        assertEquals(2, baselineKeys.size)
        assertEquals(baselineKeys, blobDir.listFiles()?.map { it.name }?.toSet())

        // Second sync writes batches of 2 blobs to disk, then hits fatal HTTP 401 on the last note!
        val expanded = baseline + (0 until 6).map { i ->
            DriveFileEntry(id = "new-$i", name = "New $i", modifiedTime = "2026-12-02T00:00:0${i}Z", md5Checksum = "n$i")
        }

        var caught401 = false
        try {
            repo.syncVaultFromDrive(
                filePassword = filePwd,
                configCipher = "cfg",
                accountEmail = "alice@example.com",
                username = "alice",
                fullName = "Alice",
                entriesList = expanded,
                batchMaxCount = 2,
                downloadFn = { id, _ ->
                    withContext(Dispatchers.IO) {
                        if (id == "new-5") {
                            delay(80L)
                            throw DriveApiException(401, "Session expired")
                        }
                        delay(10L)
                        "NEW_BLOB_$id"
                    }
                },
            )
            fail("Expected fatal DriveApiException(401)")
        } catch (e: DriveApiException) {
            caught401 = e.statusCode == 401
        }
        assertTrue(caught401)

        // ZERO orphan blob files on disk: ONLY the exact 2 baseline keys remain!
        val filesAfterRollback = blobDir.listFiles()?.map { it.name }?.toSet().orEmpty()
        assertEquals("Fatal error must roll back all newly written blobs with zero orphans", baselineKeys, filesAfterRollback)

        // Prior manifest and baseline blobs remain completely intact
        val intactManifest = repo.readDecryptedManifest(filePwd)!!
        assertEquals(listOf("base-1", "base-2"), intactManifest.entries.map { it.id })
        assertEquals("BASE_base-1", repo.readCachedEntryCipher(intactManifest.entries[0].localKey!!))
        assertEquals("BASE_base-2", repo.readCachedEntryCipher(intactManifest.entries[1].localKey!!))
    }
}
