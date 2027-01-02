package com.ddastoor.enotesmgr

import android.content.Context
import android.content.ContextWrapper
import androidx.lifecycle.viewModelScope
import com.ddastoor.enotesmgr.core.crypto.SodiumCryptoEngine
import com.ddastoor.enotesmgr.core.expiry.ExpiryNotificationPolicy
import com.ddastoor.enotesmgr.core.expiry.ExpiryScheduleEntry
import com.ddastoor.enotesmgr.core.expiry.ExpirySource
import com.ddastoor.enotesmgr.core.expiry.ExpiryStatus
import com.ddastoor.enotesmgr.core.expiry.VaultExpiryItem
import com.ddastoor.enotesmgr.core.media.MediaCaptureHelper
import com.ddastoor.enotesmgr.core.media.MultiPagePdfScanner
import com.ddastoor.enotesmgr.core.media.ScannedPdfPage
import com.ddastoor.enotesmgr.core.richtext.HtmlCodec
import com.ddastoor.enotesmgr.core.richtext.NoteBlock
import com.ddastoor.enotesmgr.core.richtext.StyledSegment
import com.ddastoor.enotesmgr.core.share.LauncherShortcutAction
import com.ddastoor.enotesmgr.core.share.ShareIntentParser
import com.ddastoor.enotesmgr.core.shortcuts.PinnedNoteShortcutManager
import com.ddastoor.enotesmgr.core.totp.QrTotpScanner
import com.ddastoor.enotesmgr.core.totp.TotpQrResult
import com.ddastoor.enotesmgr.core.update.ApkDownloadResult
import com.ddastoor.enotesmgr.core.update.AppUpdateChecker
import com.ddastoor.enotesmgr.core.update.UpdateCheckResult
import com.ddastoor.enotesmgr.data.auth.GoogleDriveAuthManager
import com.ddastoor.enotesmgr.data.drive.DriveApiClient
import com.ddastoor.enotesmgr.data.local.DeviceMetaEntity
import com.ddastoor.enotesmgr.data.local.ExpiryScheduleEntity
import com.ddastoor.enotesmgr.data.local.InMemoryVaultMetadataStore
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import com.ddastoor.enotesmgr.data.model.LocalSecurityPrefs
import com.ddastoor.enotesmgr.data.model.VaultJson
import com.ddastoor.enotesmgr.data.network.NetworkMonitor
import com.ddastoor.enotesmgr.security.AndroidKeystoreManager
import com.ddastoor.enotesmgr.security.BlobProtector
import com.ddastoor.enotesmgr.security.ClipboardCountdown
import com.ddastoor.enotesmgr.security.IntegrityChecker
import com.ddastoor.enotesmgr.security.ScreenProtectionMonitor
import com.ddastoor.enotesmgr.security.SecureClipboardManager
import com.ddastoor.enotesmgr.security.SessionSecurityController
import com.ddastoor.enotesmgr.tiles.ScratchpadQuickTileService
import com.ddastoor.enotesmgr.viewmodel.VaultScreen
import com.ddastoor.enotesmgr.viewmodel.VaultViewModel
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okio.Buffer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Instant
import java.time.LocalDate
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration.Companion.seconds

/**
 * Comprehensive Phase 6 Wave C unit + MockWebServer + `VaultViewModel` integration tests:
 * - #1 In-App Signed APK Updater (`AppUpdateChecker`)
 * - #2 Multi-Page Camera Scan -> Single Encrypted PDF (`MultiPagePdfScanner`)
 * - #3 Zero-Secret Expiry Radar Notifications (`ExpiryNotificationPolicy` + Room schedule)
 * - #4 Android Quick Settings Tiles (`ScratchpadQuickTileService` + `AppContainer.lockVaultNow()`)
 * - #13 Single-Note Hand-Over / Guest Lock Mode
 * - #14 Camera 2FA QR Code Scanner (`QrTotpScanner` via pure-Java ZXing)
 * - #16 Pinned Note Home-Screen Shortcuts (`PinnedNoteShortcutManager`)
 */
@OptIn(ExperimentalCoroutinesApi::class)
class WaveCPowerToolsTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    companion object {
        private val sharedCrypto: SodiumCryptoEngine by lazy {
            SodiumCryptoEngine(LazySodiumJava(SodiumJava()))
        }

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

        @Suppress("UNCHECKED_CAST")
        private fun <T> getField(target: Any, name: String): T {
            var cls: Class<*>? = target.javaClass
            while (cls != null) {
                try {
                    val f = cls.getDeclaredField(name)
                    f.isAccessible = true
                    return f.get(target) as T
                } catch (_: NoSuchFieldException) {
                    cls = cls.superclass
                }
            }
            error("Field '$name' not found on ${target.javaClass.name}")
        }

        private const val RFC6238_SECRET_BASE32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        private const val TINY_PNG_DATA_URL =
            "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
    }

    // =========================================================================
    // 1. #1 In-App Signed APK Updater — Pure & MockWebServer Verification
    // =========================================================================

    @Test
    fun appUpdateChecker_semverComparisonAndReleaseJsonParsing() {
        assertTrue(AppUpdateChecker.compareSemver("1.0.15", "v1.0.16") < 0)
        assertTrue(AppUpdateChecker.compareSemver("1.0.15", "eNotesMgr Android v1.0.16") < 0)
        assertEquals(0, AppUpdateChecker.compareSemver("v1.0.16", "1.0.16"))
        assertTrue(AppUpdateChecker.compareSemver("1.0.17", "1.0.16") > 0)
        assertTrue(AppUpdateChecker.compareSemver("1.2.9", "1.10.0") < 0)

        val releaseJson = """
            {
              "tag_name": "android-latest",
              "name": "eNotesMgr Android v1.0.16",
              "body": "Wave C power tools release",
              "assets": [
                {
                  "name": "eNotesMgr-release.apk",
                  "browser_download_url": "https://github.com/ddastoor/enotesmgr/releases/download/android-latest/eNotesMgr-release.apk"
                },
                {
                  "name": "eNotesMgr-release.apk.sha256",
                  "browser_download_url": "https://github.com/ddastoor/enotesmgr/releases/download/android-latest/eNotesMgr-release.apk.sha256"
                }
              ]
            }
        """.trimIndent()

        val parsed = AppUpdateChecker.parseGitHubReleaseJson(releaseJson)
        assertNotNull(parsed)
        assertEquals("android-latest", parsed!!.tagName)
        assertEquals("eNotesMgr Android v1.0.16", parsed.releaseName)
        assertEquals("1.0.16", parsed.versionName)
        assertTrue(parsed.apkDownloadUrl.endsWith("/eNotesMgr-release.apk"))
        assertTrue(parsed.sha256AssetUrl!!.endsWith("/eNotesMgr-release.apk.sha256"))
        assertEquals("Wave C power tools release", parsed.changelog)

        // Rejects insecure plain http:// assets in production mode
        val insecureJson = releaseJson.replace("https://", "http://")
        assertNull(AppUpdateChecker.parseGitHubReleaseJson(insecureJson, allowLocalhostHttp = false))
    }

    @Test
    fun appUpdateChecker_sha256AndSigningCertVerification() {
        val sampleBytes = "PK\u0003\u0004fake-signed-apk-content-v1.0.16".toByteArray(StandardCharsets.UTF_8)
        val validDigest = AppUpdateChecker.computeSha256Hex(sampleBytes)

        assertTrue(AppUpdateChecker.verifySha256Hex(sampleBytes, "$validDigest  eNotesMgr-release.apk\n"))
        assertTrue(AppUpdateChecker.verifySha256Hex(sampleBytes, validDigest.uppercase()))
        assertFalse(AppUpdateChecker.verifySha256Hex(sampleBytes + byteArrayOf(0x01), "$validDigest  eNotesMgr-release.apk"))
        assertFalse(AppUpdateChecker.verifySha256Hex(sampleBytes, "not-a-valid-sha256"))

        val pinned = AppUpdateChecker.PINNED_RELEASE_SIGNING_CERT_SHA256
        val colonFormatted = pinned.chunked(2).joinToString(":").uppercase()
        assertTrue(AppUpdateChecker.verifyApkSigningCertMatches(pinned, pinned))
        assertTrue(AppUpdateChecker.verifyApkSigningCertMatches(colonFormatted, pinned))

        val spoofedCert = "0".repeat(64)
        assertFalse(AppUpdateChecker.verifyApkSigningCertMatches(spoofedCert, pinned))
        assertFalse(AppUpdateChecker.verifyApkSigningCertMatches("short", pinned))
    }

    @Test
    fun appUpdateChecker_mockWebServerDownloadAcceptsValidAndDeletesTamperedOrSpoofedApk() {
        val apkBytes = "PK\u0003\u0004verified-apk-binary-payload-1.0.16".toByteArray(StandardCharsets.UTF_8)
        val validSha = AppUpdateChecker.computeSha256Hex(apkBytes)
        val tamperedSha = "f".repeat(64)
        val server = MockWebServer()
        server.start()
        try {
            val baseUrl = server.url("").toString().trimEnd('/')
            val apkUrl = server.url("/downloads/eNotesMgr-release.apk").toString()
            val shaUrl = server.url("/downloads/eNotesMgr-release.apk.sha256").toString()
            val badShaUrl = server.url("/downloads/tampered.sha256").toString()

            server.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse {
                    return when (request.path) {
                        AppUpdateChecker.RELEASE_TAG_PATH -> MockResponse()
                            .setResponseCode(200)
                            .setBody(
                                """
                                {
                                  "tag_name": "android-latest",
                                  "name": "eNotesMgr Android v1.0.16",
                                  "body": "Wave C",
                                  "assets": [
                                    {"name": "eNotesMgr-release.apk", "browser_download_url": "$apkUrl"},
                                    {"name": "eNotesMgr-release.apk.sha256", "browser_download_url": "$shaUrl"}
                                  ]
                                }
                                """.trimIndent(),
                            )
                        "/downloads/eNotesMgr-release.apk" -> MockResponse()
                            .setResponseCode(200)
                            .setBody(Buffer().write(apkBytes))
                        "/downloads/eNotesMgr-release.apk.sha256" -> MockResponse()
                            .setResponseCode(200)
                            .setBody("$validSha  eNotesMgr-release.apk\n")
                        "/downloads/tampered.sha256" -> MockResponse()
                            .setResponseCode(200)
                            .setBody("$tamperedSha  eNotesMgr-release.apk\n")
                        else -> MockResponse().setResponseCode(404)
                    }
                }
            }

            // 1. Check for update detects 1.0.15 -> 1.0.16
            val check = AppUpdateChecker.checkForUpdate(
                apiBaseUrl = baseUrl,
                currentVersion = "1.0.15",
                allowLocalhostHttp = true,
            )
            assertTrue(check is UpdateCheckResult.UpdateAvailable)
            assertEquals("1.0.16", (check as UpdateCheckResult.UpdateAvailable).release.versionName)

            val upToDate = AppUpdateChecker.checkForUpdate(
                apiBaseUrl = baseUrl,
                currentVersion = "1.0.16",
                allowLocalhostHttp = true,
            )
            assertTrue(upToDate is UpdateCheckResult.UpToDate)

            // 2. Valid SHA-256 + matching signing certificate succeeds
            val targetDir = tempFolder.newFolder("ephemeral_apk_ok")
            val okResult = AppUpdateChecker.downloadAndVerifySignedApk(
                apkUrl = apkUrl,
                sha256Url = shaUrl,
                targetDir = targetDir,
                expectedCertSha256 = AppUpdateChecker.PINNED_RELEASE_SIGNING_CERT_SHA256,
                apkCertExtractor = { AppUpdateChecker.PINNED_RELEASE_SIGNING_CERT_SHA256 },
                allowLocalhostHttp = true,
            )
            assertTrue(okResult is ApkDownloadResult.Verified)
            val verified = okResult as ApkDownloadResult.Verified
            assertTrue(verified.apkFile.isFile)
            assertEquals(validSha, verified.sha256Hex)

            // 3. Tampered SHA-256 rejects AND deletes APK immediately
            val tamperDir = tempFolder.newFolder("ephemeral_apk_tamper")
            val tamperResult = AppUpdateChecker.downloadAndVerifySignedApk(
                apkUrl = apkUrl,
                sha256Url = badShaUrl,
                targetDir = tamperDir,
                expectedCertSha256 = AppUpdateChecker.PINNED_RELEASE_SIGNING_CERT_SHA256,
                apkCertExtractor = { AppUpdateChecker.PINNED_RELEASE_SIGNING_CERT_SHA256 },
                allowLocalhostHttp = true,
            )
            assertTrue(tamperResult is ApkDownloadResult.Rejected)
            assertFalse(File(tamperDir, AppUpdateChecker.UPDATE_APK_FILE_NAME).exists())

            // 4. Spoofed signing certificate rejects AND deletes APK immediately
            val spoofDir = tempFolder.newFolder("ephemeral_apk_spoof")
            val spoofResult = AppUpdateChecker.downloadAndVerifySignedApk(
                apkUrl = apkUrl,
                sha256Url = shaUrl,
                targetDir = spoofDir,
                expectedCertSha256 = AppUpdateChecker.PINNED_RELEASE_SIGNING_CERT_SHA256,
                apkCertExtractor = { "a".repeat(64) },
                allowLocalhostHttp = true,
            )
            assertTrue(spoofResult is ApkDownloadResult.Rejected)
            assertFalse(File(spoofDir, AppUpdateChecker.UPDATE_APK_FILE_NAME).exists())
        } finally {
            server.shutdown()
        }
    }

    // =========================================================================
    // 2. #2 Multi-Page Camera Scan -> Single Encrypted PDF
    // =========================================================================

    @Test
    fun multiPagePdfScanner_pageCapReorderDeletePlacementAndFilenameNormalization() {
        var pages = emptyList<ScannedPdfPage>()
        for (i in 1..MultiPagePdfScanner.MAX_PAGES) {
            val res = MultiPagePdfScanner.addPage(
                pages,
                ScannedPdfPage(
                    id = "p-$i",
                    jpegDataUrl = TINY_PNG_DATA_URL,
                    width = 1200,
                    height = 1600,
                    sizeBytes = 50_000,
                ),
            )
            assertTrue(res.isSuccess)
            pages = res.getOrThrow()
        }
        assertEquals(10, pages.size)

        // 11th page MUST be rejected
        val overflow = MultiPagePdfScanner.addPage(
            pages,
            ScannedPdfPage(id = "p-11", jpegDataUrl = TINY_PNG_DATA_URL, width = 800, height = 600, sizeBytes = 10_000),
        )
        assertTrue(overflow.isFailure)

        // Reorder up & down
        val movedUp = MultiPagePdfScanner.movePageUp(pages, 2)
        assertEquals("p-3", movedUp[1].id)
        assertEquals("p-2", movedUp[2].id)

        val movedDown = MultiPagePdfScanner.movePageDown(movedUp, 0)
        assertEquals("p-3", movedDown[0].id)
        assertEquals("p-1", movedDown[1].id)

        // Delete page
        val removed = MultiPagePdfScanner.removePage(movedDown, "p-3")
        assertEquals(9, removed.size)
        assertTrue(removed.none { it.id == "p-3" })

        // Filename defaults & sanitization
        val sampleDate = LocalDate.of(2027, 1, 2)
        assertEquals("Scan-2027-01-02.pdf", MultiPagePdfScanner.defaultPdfFileName(sampleDate))
        assertEquals("Passport_Copy.pdf", MultiPagePdfScanner.normalizePdfFileName("Passport/Copy", sampleDate))
        assertEquals("Receipt.pdf", MultiPagePdfScanner.normalizePdfFileName("Receipt.PDF", sampleDate))
        assertEquals("Scan-2027-01-02.pdf", MultiPagePdfScanner.normalizePdfFileName("   ", sampleDate))

        // Portrait & landscape A4 placement fit inside margins cleanly
        val portrait = MultiPagePdfScanner.computeA4Placement(imgWidth = 1000, imgHeight = 1600)
        assertEquals(MultiPagePdfScanner.A4_WIDTH_PT, portrait.pageWidthPt)
        assertEquals(MultiPagePdfScanner.A4_HEIGHT_PT, portrait.pageHeightPt)
        assertTrue(portrait.left >= MultiPagePdfScanner.PAGE_MARGIN_PT)
        assertTrue(portrait.top >= MultiPagePdfScanner.PAGE_MARGIN_PT)

        val landscape = MultiPagePdfScanner.computeA4Placement(imgWidth = 1600, imgHeight = 900)
        assertEquals(MultiPagePdfScanner.A4_HEIGHT_PT, landscape.pageWidthPt)
        assertEquals(MultiPagePdfScanner.A4_WIDTH_PT, landscape.pageHeightPt)
    }

    // =========================================================================
    // 3. #3 Zero-Secret Expiry Radar Notifications & LocalVaultRepository
    // =========================================================================

    @Test
    fun expiryNotificationPolicy_zeroSecretScheduleAndLeadDayTriggers() {
        val today = LocalDate.of(2027, 1, 10)
        val todayEpoch = today.toEpochDay()

        val items = listOf(
            VaultExpiryItem("id-secret-1", "Swiss Passport #9921", "2027-01-10", "Passport Expiry", ExpirySource.EXPLICIT, ExpiryStatus.URGENT_30_DAYS, 0),
            VaultExpiryItem("id-secret-2", "Credit Card Visa", "2027-01-17", "Card Exp", ExpirySource.EXTRACTED, ExpiryStatus.URGENT_30_DAYS, 7),
            VaultExpiryItem("id-secret-3", "Home Insurance", "2027-01-17", "Renewal", ExpirySource.EXPLICIT, ExpiryStatus.URGENT_30_DAYS, 7),
            VaultExpiryItem("id-secret-4", "Car Registration", "2027-01-24", "Reg", ExpirySource.EXPLICIT, ExpiryStatus.URGENT_30_DAYS, 14),
            VaultExpiryItem("id-secret-5", "Old Expired", "2027-01-05", "Past", ExpirySource.EXPLICIT, ExpiryStatus.EXPIRED, -5),
        )

        val schedule = ExpiryNotificationPolicy.buildZeroSecretSchedule(items, todayEpoch)
        // Past item dropped; same-day items aggregated into itemCount=2
        assertEquals(3, schedule.size)
        assertEquals(ExpiryScheduleEntry(todayEpoch, 1), schedule[0])
        assertEquals(ExpiryScheduleEntry(todayEpoch + 7, 2), schedule[1])
        assertEquals(ExpiryScheduleEntry(todayEpoch + 14, 1), schedule[2])

        // Day 0 -> matches today (1) + 7d (2) + 14d (1) = 4 items!
        val msgToday = ExpiryNotificationPolicy.computeNotificationMessage(schedule, todayEpoch)
        assertEquals("eNotesMgr: 4 items expiring soon — open to review", msgToday)
        // Strictly zero note titles, labels, or IDs!
        assertFalse(msgToday!!.contains("Passport"))
        assertFalse(msgToday.contains("Visa"))
        assertFalse(msgToday.contains("id-secret"))

        // Single lead-day trigger at 30, 14, 7, 1, 0 days away; silent on non-lead days!
        val singleDue = listOf(ExpiryScheduleEntry(todayEpoch + 30, 1))
        assertEquals(
            "eNotesMgr: 1 item expiring soon — open to review",
            ExpiryNotificationPolicy.computeNotificationMessage(singleDue, todayEpoch),
        )
        assertNull(ExpiryNotificationPolicy.computeNotificationMessage(singleDue, todayEpoch + 1)) // 29d away -> silent
        assertNull(ExpiryNotificationPolicy.computeNotificationMessage(singleDue, todayEpoch + 15)) // 15d away -> silent
        assertNotNull(ExpiryNotificationPolicy.computeNotificationMessage(singleDue, todayEpoch + 16)) // 14d away -> fires
        assertNull(ExpiryNotificationPolicy.computeNotificationMessage(singleDue, todayEpoch + 22)) // 8d away -> silent
        assertNotNull(ExpiryNotificationPolicy.computeNotificationMessage(singleDue, todayEpoch + 23)) // 7d away -> fires
        assertNull(ExpiryNotificationPolicy.computeNotificationMessage(singleDue, todayEpoch + 28)) // 2d away -> silent
        assertNotNull(ExpiryNotificationPolicy.computeNotificationMessage(singleDue, todayEpoch + 29)) // 1d away -> fires
        assertNotNull(ExpiryNotificationPolicy.computeNotificationMessage(singleDue, todayEpoch + 30)) // 0d away -> fires
        assertNull(ExpiryNotificationPolicy.computeNotificationMessage(singleDue, todayEpoch + 31)) // past -> silent
    }

    @Test
    fun localVaultRepository_persistsWaveCPrefsAndWipesExpiryScheduleOnForgetDevice() = runTest {
        val store = InMemoryVaultMetadataStore()
        val blobDir = tempFolder.newFolder("blobs_expiry_${System.nanoTime()}")
        val repo = LocalVaultRepository(
            store = store,
            blobDir = blobDir,
            blobProtector = FakeBlobProtector(),
            crypto = sharedCrypto,
        )

        // Persist Wave C prefs
        val prefs = LocalSecurityPrefs(
            expiryNotificationsEnabled = true,
            dailyUpdateCheckEnabled = true,
            lastUpdateCheckAtMs = 1_760_000_123L,
            latestKnownReleaseTag = "android-latest",
            latestKnownReleaseVersion = "1.0.16",
        )
        repo.saveLocalSecurityPrefs(prefs)
        val loaded = repo.getLocalSecurityPrefs()
        assertTrue(loaded.expiryNotificationsEnabled)
        assertTrue(loaded.dailyUpdateCheckEnabled)
        assertEquals(1_760_000_123L, loaded.lastUpdateCheckAtMs)
        assertEquals("android-latest", loaded.latestKnownReleaseTag)
        assertEquals("1.0.16", loaded.latestKnownReleaseVersion)

        // Seed trusted device meta + expiry schedule
        store.saveDeviceMeta(
            DeviceMetaEntity(
                id = LocalVaultRepository.PRIMARY_ACCOUNT_KEY,
                accountEmail = "wavec@example.com",
                username = "wavec",
                fullName = "Wave C",
                lastSyncAt = 1_000L,
                ttlDays = 30,
                maxFileMb = 25,
                deviceEpoch = 0,
                failedMasterAttempts = 0,
                failedTotpAttempts = 0,
                totpEnabledHint = false,
                wrappedConfigCipher = "fakewrap:v1:e30=",
                wrappedSettingsCipher = null,
                biometricWrappedFilePassword = null,
                biometricIv = null,
                updatedAt = 1_000L,
            ),
        )
        repo.replaceExpiryNotificationSchedule(
            listOf(
                ExpiryScheduleEntity(dueDateEpochDay = 20_800L, itemCount = 2),
                ExpiryScheduleEntity(dueDateEpochDay = 20_815L, itemCount = 1),
            ),
        )
        assertEquals(2, repo.getExpiryNotificationSchedule().size)

        // Removing the last trusted device via forgetDevice MUST wipe expiry_notification_schedule!
        repo.forgetDevice(LocalVaultRepository.PRIMARY_ACCOUNT_KEY)
        assertTrue(repo.getExpiryNotificationSchedule().isEmpty())
    }

    // =========================================================================
    // 4. #14 Camera 2FA QR Code Scanner — Real ZXing QR Encode/Decode Round-Trip
    // =========================================================================

    @Test
    fun qrTotpScanner_realZxingEncodeDecodeRoundTripAndMaliciousPayloadRejection() {
        val validUri =
            "otpauth://totp/GitHub:alice@example.com?secret=$RFC6238_SECRET_BASE32&issuer=GitHub&digits=6&period=30"

        // Generate a real QR code matrix via ZXing QRCodeWriter into ARGB IntArray
        val width = 240
        val height = 240
        val bitMatrix = QRCodeWriter().encode(validUri, BarcodeFormat.QR_CODE, width, height)
        val pixels = IntArray(width * height) { idx ->
            val x = idx % width
            val y = idx / width
            if (bitMatrix.get(x, y)) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
        }

        val decoded = QrTotpScanner.decodeQrFromLuminance(pixels, width, height)
        assertEquals(validUri, decoded)

        val validated = QrTotpScanner.extractValidatedTotpUri(decoded)
        assertTrue(validated is TotpQrResult.Valid)
        val valid = validated as TotpQrResult.Valid
        assertEquals("GitHub", valid.displayIssuer)
        assertEquals("alice@example.com", valid.displayAccount)
        assertEquals(RFC6238_SECRET_BASE32, valid.spec.secret)
        assertEquals("2FA: $validUri", QrTotpScanner.formatTotpLineForNote(valid.uri))

        // Strictly reject malicious / non-TOTP QR payloads!
        assertTrue(QrTotpScanner.extractValidatedTotpUri("https://evil.example.com/phish") is TotpQrResult.Invalid)
        assertTrue(QrTotpScanner.extractValidatedTotpUri("javascript:alert(1)") is TotpQrResult.Invalid)
        assertTrue(QrTotpScanner.extractValidatedTotpUri("otpauth://hotp/GitHub:alice?secret=$RFC6238_SECRET_BASE32") is TotpQrResult.Invalid)
        assertTrue(QrTotpScanner.extractValidatedTotpUri("otpauth://totp/GitHub:alice?secret=NOT!BASE32!!") is TotpQrResult.Invalid)
        assertTrue(QrTotpScanner.extractValidatedTotpUri("") is TotpQrResult.Invalid)
    }

    // =========================================================================
    // 5. #16 Pinned Note Home-Screen Shortcuts — Pure Validation
    // =========================================================================

    @Test
    fun pinnedNoteShortcutManager_labelSanitizationAndDeterministicId() {
        assertEquals("Quick Note", PinnedNoteShortcutManager.sanitizeShortcutLabel("   "))
        assertEquals("Travel Doc", PinnedNoteShortcutManager.sanitizeShortcutLabel("Travel\nDoc\u0000"))
        assertEquals(24, PinnedNoteShortcutManager.sanitizeShortcutLabel("A".repeat(40)).length)
        assertEquals("pinned_note_drive_file-123", PinnedNoteShortcutManager.buildShortcutId("drive/file-123"))
    }

    // =========================================================================
    // 6. End-to-End VaultViewModel Integration — #1, #2, #3, #4, #13, #14, #16
    // =========================================================================

    @Test
    fun vaultViewModel_waveCPowerToolsEndToEnd() = runVmTest { _, harness, awaitUntil ->
        val vm = harness.vm
        val masterPwd = "WaveCMaster#2027"

        // Track WorkManager scheduler hooks without needing real Android WorkManager runtime
        var lastExpiryWorkerState: Boolean? = null
        var lastUpdateWorkerState: Boolean? = null
        vm.expiryScheduleWorkerSyncer = { enabled -> lastExpiryWorkerState = enabled }
        vm.updateCheckWorkerSyncer = { enabled -> lastUpdateWorkerState = enabled }

        // Boot & complete initial setup (trusted device enabled so local configCipher exists!)
        vm.initialize()
        awaitUntil { vm.uiState.value.screen == VaultScreen.LOGIN && !vm.uiState.value.isInitializing }
        vm.onGoogleTokenAcquired("tok-wavec")
        awaitUntil { vm.uiState.value.screen == VaultScreen.SETUP && vm.uiState.value.busyMessage == null }
        vm.completeSetup(masterPassword = masterPwd, confirmPassword = masterPwd, trustDevice = true)
        awaitUntil { vm.uiState.value.recoveryCodesFlow != null }
        vm.confirmRecoveryCodesSaved()
        awaitUntil { vm.uiState.value.screen == VaultScreen.MAIN && vm.uiState.value.busyMessage == null }

        // Create two notes: Bank Login (with masked secret & expiry) + Travel Passport
        vm.createNewNote(name = "Bank Login", sensitive = false)
        awaitUntil { vm.uiState.value.openNote?.name == "Bank Login" && vm.uiState.value.busyMessage == null }
        val bankNoteId = vm.uiState.value.openNote!!.id
        vm.updateBlocks(
            listOf(
                NoteBlock.ParagraphBlock(
                    id = "b1",
                    segments = listOf(
                        StyledSegment("PIN: "),
                        StyledSegment("4829", secret = true),
                    ),
                ),
            ),
        )
        vm.saveCurrentNote()
        awaitUntil { vm.uiState.value.busyMessage == null && vm.uiState.value.openNote?.isDirty == false }
        vm.exitEditModeImmediatelyForTest()

        val futureExpiryIso = LocalDate.now().plusDays(7).toString()
        vm.setNoteExpiry(bankNoteId, futureExpiryIso, "Bank Card")
        awaitUntil { vm.uiState.value.settings.noteExpiries.containsKey(bankNoteId) }

        vm.createNewNote(name = "Travel Passport", sensitive = false)
        awaitUntil { vm.uiState.value.openNote?.name == "Travel Passport" && vm.uiState.value.busyMessage == null }
        val passportNoteId = vm.uiState.value.openNote!!.id
        vm.saveCurrentNote()
        awaitUntil { vm.uiState.value.busyMessage == null }
        vm.exitEditModeImmediatelyForTest()

        // --- Feature #3: Zero-Secret Expiry Notifications toggle ON/OFF ---
        vm.setExpiryNotificationsEnabled(true)
        awaitUntil { vm.uiState.value.localSecurityPrefs.expiryNotificationsEnabled && lastExpiryWorkerState == true }
        val syncedRows = harness.localVault.getExpiryNotificationSchedule()
        assertEquals(1, syncedRows.size)
        assertEquals(LocalDate.parse(futureExpiryIso).toEpochDay(), syncedRows.first().dueDateEpochDay)
        assertEquals(1, syncedRows.first().itemCount)

        vm.setExpiryNotificationsEnabled(false)
        awaitUntil { !vm.uiState.value.localSecurityPrefs.expiryNotificationsEnabled && lastExpiryWorkerState == false }
        assertTrue(harness.localVault.getExpiryNotificationSchedule().isEmpty())

        // --- Feature #14: Scan 2FA QR -> Insert into current note + Create New Login Note ---
        val qrUri = "otpauth://totp/Cloudflare:ops@corp.io?secret=$RFC6238_SECRET_BASE32&issuer=Cloudflare"
        val validQr = QrTotpScanner.extractValidatedTotpUri(qrUri) as TotpQrResult.Valid
        vm.openQrScanDialog()
        vm.onQrScanResult(validQr)
        assertTrue(vm.uiState.value.qrScanState.isOpen)
        assertEquals(validQr, vm.uiState.value.qrScanState.result)

        vm.insertScannedTotpIntoCurrentNote(validQr)
        awaitUntil {
            vm.uiState.value.busyMessage == null &&
                !vm.uiState.value.qrScanState.isOpen &&
                HtmlCodec.extractPlainText(HtmlCodec.serializeBlocksToHtml(vm.uiState.value.openNote?.blocks.orEmpty())).contains(qrUri)
        }

        vm.createLoginNoteFromScannedTotp(validQr)
        awaitUntil {
            vm.uiState.value.busyMessage == null &&
                vm.uiState.value.openNote?.name == "Cloudflare Login"
        }
        assertTrue(
            HtmlCodec.extractPlainText(HtmlCodec.serializeBlocksToHtml(vm.uiState.value.openNote!!.blocks)).contains(qrUri),
        )

        // --- Feature #2: Multi-Page Scan staging in ViewModel ---
        vm.openMultiPageScanDialog()
        assertTrue(vm.uiState.value.multiPageScanState.isOpen)
        vm.addMultiPageScanPage(ScannedPdfPage(id = "pg1", jpegDataUrl = TINY_PNG_DATA_URL, width = 800, height = 1000, sizeBytes = 4000))
        vm.addMultiPageScanPage(ScannedPdfPage(id = "pg2", jpegDataUrl = TINY_PNG_DATA_URL, width = 800, height = 1000, sizeBytes = 4000))
        assertEquals(listOf("pg1", "pg2"), vm.uiState.value.multiPageScanState.pages.map { it.id })
        vm.moveMultiPageScanPageUp(1)
        assertEquals(listOf("pg2", "pg1"), vm.uiState.value.multiPageScanState.pages.map { it.id })
        vm.removeMultiPageScanPage("pg2")
        assertEquals(listOf("pg1"), vm.uiState.value.multiPageScanState.pages.map { it.id })
        vm.closeMultiPageScanDialog()
        assertFalse(vm.uiState.value.multiPageScanState.isOpen)

        // --- Feature #1: In-App Signed APK Updater via MockWebServer ---
        val updateServer = MockWebServer()
        val fakeApkBytes = "PK\u0003\u0004signed-enotesmgr-9.9.9".toByteArray(StandardCharsets.UTF_8)
        val fakeApkSha = AppUpdateChecker.computeSha256Hex(fakeApkBytes)
        updateServer.start()
        try {
            val uBase = updateServer.url("").toString().trimEnd('/')
            val uApkUrl = updateServer.url("/eNotesMgr-release.apk").toString()
            val uShaUrl = updateServer.url("/eNotesMgr-release.apk.sha256").toString()
            updateServer.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse = when (request.path) {
                    AppUpdateChecker.RELEASE_TAG_PATH -> MockResponse().setResponseCode(200).setBody(
                        """
                        {
                          "tag_name": "android-latest",
                          "name": "eNotesMgr Android v9.9.9",
                          "body": "Test update",
                          "assets": [
                            {"name": "eNotesMgr-release.apk", "browser_download_url": "$uApkUrl"},
                            {"name": "eNotesMgr-release.apk.sha256", "browser_download_url": "$uShaUrl"}
                          ]
                        }
                        """.trimIndent(),
                    )
                    "/eNotesMgr-release.apk" -> MockResponse().setResponseCode(200).setBody(Buffer().write(fakeApkBytes))
                    "/eNotesMgr-release.apk.sha256" -> MockResponse().setResponseCode(200).setBody("$fakeApkSha  eNotesMgr-release.apk")
                    else -> MockResponse().setResponseCode(404)
                }
            }
            vm.updateCheckBaseUrl = uBase
            vm.updateAllowLocalhostHttp = true
            vm.updateExpectedCertSha256Override = AppUpdateChecker.PINNED_RELEASE_SIGNING_CERT_SHA256
            vm.updateApkCertExtractorOverride = { AppUpdateChecker.PINNED_RELEASE_SIGNING_CERT_SHA256 }

            vm.setDailyUpdateCheckEnabled(true)
            awaitUntil { vm.uiState.value.localSecurityPrefs.dailyUpdateCheckEnabled && lastUpdateWorkerState == true }

            vm.checkForAppUpdate()
            awaitUntil { !vm.uiState.value.updateCheckInProgress && vm.uiState.value.availableUpdate != null }
            assertEquals("9.9.9", vm.uiState.value.availableUpdate!!.versionName)

            vm.downloadAndInstallUpdate()
            awaitUntil { !vm.uiState.value.isDownloadingUpdate && vm.uiState.value.pendingInstallApkEvent != null }
            val apkFile = vm.uiState.value.pendingInstallApkEvent!!
            assertTrue(apkFile.isFile)
            vm.consumePendingInstallApkEvent()
            assertNull(vm.uiState.value.pendingInstallApkEvent)
        } finally {
            updateServer.shutdown()
        }

        // --- Feature #13: Single-Note Hand-Over / Guest Lock Mode ---
        val bankEntry = vm.uiState.value.entries.first { it.id == bankNoteId }
        vm.selectNote(bankEntry)
        awaitUntil { vm.uiState.value.openNote?.id == bankNoteId && vm.uiState.value.busyMessage == null }
        vm.revealSecretTemporarily("b1:1")
        assertTrue(vm.uiState.value.openNote!!.revealedSecretKeys.contains("b1:1"))

        vm.enterGuestLockMode()
        assertEquals(bankNoteId, vm.uiState.value.guestLockNoteId)
        assertTrue(vm.uiState.value.isGuestLockActive)
        assertTrue("Entering Guest Lock must immediately clear revealed secrets", vm.uiState.value.openNote!!.revealedSecretKeys.isEmpty())

        // Navigation blocked while Guest Lock is active!
        vm.returnToHomeDashboard()
        assertEquals(bankNoteId, vm.uiState.value.openNote?.id)
        vm.navigateToSettings()
        assertEquals(VaultScreen.MAIN, vm.uiState.value.screen)

        // Wrong Master Password rejected & keeps Guest Lock active!
        vm.requestExitGuestLock()
        assertTrue(vm.uiState.value.showGuestLockExitPrompt)
        vm.verifyMasterPasswordForGuestExit("WrongPassword#123")
        awaitUntil { !vm.uiState.value.guestLockExitError.isNullOrBlank() }
        assertTrue(vm.uiState.value.isGuestLockActive)

        // Correct Master Password exits cleanly!
        vm.verifyMasterPasswordForGuestExit(masterPwd)
        awaitUntil { vm.uiState.value.guestLockNoteId == null && !vm.uiState.value.showGuestLockExitPrompt }
        assertFalse(vm.uiState.value.isGuestLockActive)

        // Re-enter Guest Lock and verify Feature #4 Lock Tile (`AppContainer.lockVaultNow()`)
        // immediately locks vault, clears Guest Lock, and sweeps ephemeral_apk/!
        vm.enterGuestLockMode()
        assertTrue(vm.uiState.value.isGuestLockActive)
        val lockedViaTile = harness.container.lockVaultNow()
        assertTrue(lockedViaTile)
        awaitUntil { vm.uiState.value.screen == VaultScreen.UNLOCK }
        assertNull(vm.uiState.value.guestLockNoteId)
        assertFalse(File(MediaCaptureHelper.getEphemeralApkDir(harness.context), AppUpdateChecker.UPDATE_APK_FILE_NAME).exists())

        // --- Feature #4: Scratchpad Quick Tile action parsing ---
        assertEquals(
            LauncherShortcutAction.QUICK_SCRATCHPAD,
            ShareIntentParser.parseShortcutAction(ScratchpadQuickTileService.ACTION_OPEN_SCRATCHPAD),
        )

        // --- Feature #16: Pinned Note Shortcut strictly waits for unlock (NEVER bypasses!) ---
        vm.handlePinnedNoteShortcut(passportNoteId)
        // Still on UNLOCK screen — note MUST NOT be opened!
        assertEquals(VaultScreen.UNLOCK, vm.uiState.value.screen)
        assertNull(vm.uiState.value.openNote)

        // Unlock with Master Password -> automatically opens the queued pinned note!
        vm.unlockWithMasterPassword(masterPwd, trustDevice = true)
        awaitUntil {
            vm.uiState.value.screen == VaultScreen.MAIN &&
                vm.uiState.value.openNote?.id == passportNoteId &&
                vm.uiState.value.busyMessage == null
        }
        assertEquals("Travel Passport", vm.uiState.value.openNote?.name)
    }

    // Helper extension to exit edit mode cleanly in tests
    private fun VaultViewModel.exitEditModeImmediatelyForTest() {
        if (uiState.value.openNote?.editMode == true) {
            toggleEditMode()
        }
    }

    // =========================================================================
    // Test Harness (TempDirContext + FakeDriveServer + WaveCHarness)
    // =========================================================================

    private class TempDirContext(
        private val fakeCacheDir: File,
        private val fakeNoBackupDir: File,
        private val fakeFilesDir: File,
    ) : ContextWrapper(null) {
        override fun getApplicationContext(): Context = this
        override fun getSystemService(name: String): Any? = null
        override fun getCacheDir(): File = fakeCacheDir
        override fun getNoBackupFilesDir(): File = fakeNoBackupDir
        override fun getFilesDir(): File = fakeFilesDir
    }

    private class FakeBlobProtector : BlobProtector {
        override fun wrap(plaintext: String): String {
            val encoded = Base64.getEncoder().encodeToString(plaintext.toByteArray(StandardCharsets.UTF_8))
            return "fakewrap:v1:$encoded"
        }

        override fun unwrap(wrapped: String): String {
            require(wrapped.startsWith("fakewrap:v1:")) { "Blob was not wrapped with BlobProtector" }
            val decoded = Base64.getDecoder().decode(wrapped.removePrefix("fakewrap:v1:"))
            return String(decoded, StandardCharsets.UTF_8)
        }

        override fun destroyAllKeys() {}
        override fun hardwareBackingDescription(): String = "Test Fake Keystore"
    }

    private data class StoredRevision(
        val id: String,
        val content: String,
        val modifiedTime: String,
        val size: Long,
    )

    private class StoredDriveItem(
        val id: String,
        var name: String,
        var parentId: String,
        val mimeType: String,
        val appProperties: MutableMap<String, String> = LinkedHashMap(),
        var content: String = "",
        var modifiedTime: String = Instant.now().toString(),
        var md5Checksum: String? = null,
        val revisions: MutableList<StoredRevision> = mutableListOf(),
    ) {
        val size: Long
            get() = content.toByteArray(StandardCharsets.UTF_8).size.toLong()
    }

    private class FakeDriveServer(
        var userEmail: String = "wavec@example.com",
        var displayName: String = "Wave C User",
    ) : AutoCloseable {
        val server = MockWebServer()
        private val lock = Any()
        private val items = LinkedHashMap<String, StoredDriveItem>()
        private val idSeq = AtomicInteger(1)
        private val revClockSeq = AtomicInteger(1)

        init {
            server.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse = handleRequest(request)
            }
            server.start()
        }

        val apiBaseUrl: String get() = server.url("/drive/v3").toString()
        val uploadBaseUrl: String get() = server.url("/upload/drive/v3").toString()

        override fun close() {
            server.shutdown()
        }

        private fun handleRequest(request: RecordedRequest): MockResponse {
            val auth = request.getHeader("Authorization").orEmpty()
            if (!auth.startsWith("Bearer ") || auth.removePrefix("Bearer ").isBlank()) {
                return MockResponse().setResponseCode(401).setBody("""{"error":{"code":401}}""")
            }
            val url = request.requestUrl ?: return MockResponse().setResponseCode(400)
            val path = url.encodedPath
            val method = request.method.orEmpty()

            if (method == "GET" && path.endsWith("/about")) {
                val payload = buildJsonObject {
                    putJsonObject("user") {
                        put("emailAddress", userEmail)
                        put("displayName", displayName)
                    }
                }
                return jsonResponse(VaultJson.encodeToString(JsonObject.serializer(), payload))
            }

            if (method == "GET" && path.endsWith("/files")) {
                val q = url.queryParameter("q").orEmpty()
                val parentFilter = extractQueryParent(q)
                val nameFilter = extractQueryName(q)
                val folderOnly = q.contains("mimeType='${DriveApiClient.FOLDER_MIME}'")
                val matched = synchronized(lock) {
                    items.values.filter { item ->
                        (parentFilter == null || item.parentId == parentFilter) &&
                            (nameFilter == null || item.name == nameFilter) &&
                            (!folderOnly || item.mimeType == DriveApiClient.FOLDER_MIME)
                    }
                }
                val payload = buildJsonObject {
                    putJsonArray("files") { matched.forEach { add(encodeDriveFile(it)) } }
                }
                return jsonResponse(VaultJson.encodeToString(JsonObject.serializer(), payload))
            }

            if (method == "POST" && path.endsWith("/files")) {
                val uploadType = url.queryParameter("uploadType")
                val rawBody = request.body.readUtf8()
                return if (uploadType == "multipart") {
                    val contentType = request.getHeader("Content-Type").orEmpty()
                    val (metaObj, fileContent) = parseMultipartRelated(contentType, rawBody)
                    val name = (metaObj["name"] as? JsonPrimitive)?.content.orEmpty()
                    val parentId = ((metaObj["parents"] as? JsonArray)?.firstOrNull() as? JsonPrimitive)?.content.orEmpty()
                    val mimeType = (metaObj["mimeType"] as? JsonPrimitive)?.content ?: DriveApiClient.TEXT_PLAIN_MIME
                    val appProps = extractAppProperties(metaObj)
                    val created = synchronized(lock) {
                        val id = "file-${idSeq.getAndIncrement()}"
                        val ts = nextTimestamp()
                        val item = StoredDriveItem(
                            id = id,
                            name = name,
                            parentId = parentId,
                            mimeType = mimeType,
                            appProperties = LinkedHashMap(appProps),
                            content = fileContent,
                            modifiedTime = ts,
                            md5Checksum = md5Hex(fileContent),
                        )
                        item.revisions.add(StoredRevision("rev-1", fileContent, ts, item.size))
                        items[id] = item
                        item
                    }
                    jsonResponse(VaultJson.encodeToString(JsonObject.serializer(), encodeIdName(created)))
                } else {
                    val metaObj = VaultJson.parseToJsonElement(rawBody).jsonObject
                    val name = (metaObj["name"] as? JsonPrimitive)?.content.orEmpty()
                    val parentId = ((metaObj["parents"] as? JsonArray)?.firstOrNull() as? JsonPrimitive)?.content.orEmpty()
                    val mimeType = (metaObj["mimeType"] as? JsonPrimitive)?.content ?: DriveApiClient.FOLDER_MIME
                    val created = synchronized(lock) {
                        val id = "folder-${idSeq.getAndIncrement()}"
                        val item = StoredDriveItem(id, name, parentId, mimeType, modifiedTime = nextTimestamp())
                        items[id] = item
                        item
                    }
                    jsonResponse(VaultJson.encodeToString(JsonObject.serializer(), encodeIdName(created)))
                }
            }

            val fileMatch = Regex(".*/files/([^/]+)$").matchEntire(path)
            if (fileMatch != null) {
                val fileId = fileMatch.groupValues[1]
                when (method) {
                    "GET" -> {
                        if (url.queryParameter("alt") == "media") {
                            val content = synchronized(lock) { items[fileId]?.content }
                                ?: return MockResponse().setResponseCode(404)
                            return MockResponse().setResponseCode(200).addHeader("Content-Type", "text/plain").setBody(content)
                        }
                        val item = synchronized(lock) { items[fileId] } ?: return MockResponse().setResponseCode(404)
                        return jsonResponse(VaultJson.encodeToString(JsonObject.serializer(), encodeDriveFile(item)))
                    }
                    "PATCH" -> {
                        val uploadType = url.queryParameter("uploadType")
                        val rawBody = request.body.readUtf8()
                        val updated = synchronized(lock) {
                            val item = items[fileId] ?: return@synchronized null
                            when (uploadType) {
                                "multipart" -> {
                                    val contentType = request.getHeader("Content-Type").orEmpty()
                                    val (metaObj, newContent) = parseMultipartRelated(contentType, rawBody)
                                    item.appProperties.putAll(extractAppProperties(metaObj))
                                    val ts = nextTimestamp()
                                    item.content = newContent
                                    item.modifiedTime = ts
                                    item.md5Checksum = md5Hex(newContent)
                                    item.revisions.add(StoredRevision("rev-${item.revisions.size + 1}", newContent, ts, item.size))
                                }
                                "media" -> {
                                    val ts = nextTimestamp()
                                    item.content = rawBody
                                    item.modifiedTime = ts
                                    item.md5Checksum = md5Hex(rawBody)
                                    item.revisions.add(StoredRevision("rev-${item.revisions.size + 1}", rawBody, ts, item.size))
                                }
                                else -> {
                                    if (rawBody.isNotBlank()) {
                                        val metaObj = VaultJson.parseToJsonElement(rawBody).jsonObject
                                        (metaObj["name"] as? JsonPrimitive)?.content?.let { item.name = it }
                                        val props = extractAppProperties(metaObj)
                                        if (props.isNotEmpty()) item.appProperties.putAll(props)
                                    }
                                    item.modifiedTime = nextTimestamp()
                                }
                            }
                            item
                        } ?: return MockResponse().setResponseCode(404)
                        return jsonResponse(VaultJson.encodeToString(JsonObject.serializer(), encodeDriveFile(updated)))
                    }
                    "DELETE" -> {
                        synchronized(lock) { items.remove(fileId) } ?: return MockResponse().setResponseCode(404)
                        return MockResponse().setResponseCode(204)
                    }
                }
            }

            return MockResponse().setResponseCode(404)
        }

        private fun encodeIdName(item: StoredDriveItem): JsonObject = buildJsonObject {
            put("id", item.id)
            put("name", item.name)
        }

        private fun encodeDriveFile(item: StoredDriveItem): JsonObject = buildJsonObject {
            put("id", item.id)
            put("name", item.name)
            put("mimeType", item.mimeType)
            put("modifiedTime", item.modifiedTime)
            putJsonArray("parents") { add(JsonPrimitive(item.parentId)) }
            if (item.mimeType != DriveApiClient.FOLDER_MIME) {
                put("size", item.size.toString())
                item.md5Checksum?.let { put("md5Checksum", it) }
            }
            if (item.appProperties.isNotEmpty()) {
                putJsonObject("appProperties") {
                    item.appProperties.forEach { (k, v) -> put(k, v) }
                }
            }
        }

        private fun nextTimestamp(): String {
            val seq = revClockSeq.getAndIncrement()
            return Instant.ofEpochSecond(1_760_000_000L + seq * 60L).toString()
        }

        private fun parseMultipartRelated(contentType: String, rawBody: String): Pair<JsonObject, String> {
            val boundary = Regex("boundary=([^;\\s]+)").find(contentType)?.groupValues?.get(1)
                ?: error("Missing boundary")
            val parts = rawBody.split("--$boundary")
            val metaPart = stripPartHeaders(parts[1])
            val contentPart = stripPartHeaders(parts[2])
            return VaultJson.parseToJsonElement(metaPart).jsonObject to contentPart
        }

        private fun stripPartHeaders(section: String): String {
            val sepIdx = section.indexOf("\r\n\r\n")
            val after = section.substring(sepIdx + 4)
            return if (after.endsWith("\r\n")) after.substring(0, after.length - 2) else after
        }

        private fun extractAppProperties(metaObj: JsonObject): Map<String, String> {
            val propsObj = metaObj["appProperties"] as? JsonObject ?: return emptyMap()
            return buildMap {
                propsObj.forEach { (k, v) -> (v as? JsonPrimitive)?.content?.let { put(k, it) } }
            }
        }

        private fun extractQueryParent(q: String): String? =
            Regex("""'((?:[^'\\]|\\.)*)'\s+in\s+parents""").find(q)?.groupValues?.get(1)
                ?.replace("\\'", "'")?.replace("\\\\", "\\")

        private fun extractQueryName(q: String): String? =
            Regex("""name='((?:[^'\\]|\\.)*)'""").find(q)?.groupValues?.get(1)
                ?.replace("\\'", "'")?.replace("\\\\", "\\")

        private fun md5Hex(content: String): String {
            val digest = MessageDigest.getInstance("MD5").digest(content.toByteArray(StandardCharsets.UTF_8))
            return digest.joinToString("") { "%02x".format(it) }
        }

        private fun jsonResponse(body: String): MockResponse =
            MockResponse().setResponseCode(200).addHeader("Content-Type", "application/json; charset=utf-8").setBody(body)
    }

    private inner class WaveCHarness(
        val driveServer: FakeDriveServer,
        val cacheDir: File,
        val noBackupDir: File,
        val blobDir: File,
    ) : AutoCloseable {
        val context: Context = TempDirContext(cacheDir, noBackupDir, blobDir.parentFile ?: blobDir)
        val store = InMemoryVaultMetadataStore()
        val blobProtector = FakeBlobProtector()
        var sessionClockMs: Long = 1_000L
        val sessionScheduler = TestCoroutineScheduler()
        val sessionScope = CoroutineScope(SupervisorJob() + StandardTestDispatcher(sessionScheduler))
        val driveApi = DriveApiClient(baseUrl = driveServer.apiBaseUrl, uploadBaseUrl = driveServer.uploadBaseUrl)
        val localVault = LocalVaultRepository(store = store, blobDir = blobDir, blobProtector = blobProtector, crypto = sharedCrypto)
        val networkOnlineFlow = MutableStateFlow(true)
        val unexpectedErrors = CopyOnWriteArrayList<Throwable>()

        val screenProtectionMonitor: ScreenProtectionMonitor
        val sessionSecurity: SessionSecurityController
        val container: AppContainer
        val vm: VaultViewModel

        init {
            val networkMonitor = allocateWithoutConstructor(NetworkMonitor::class.java)
            setField(networkMonitor, "_isOnline", networkOnlineFlow)
            setField(networkMonitor, "isOnline", networkOnlineFlow.asStateFlow())
            setField(networkMonitor, "registered", AtomicBoolean(false))

            val clipboardCountdown = MutableStateFlow<ClipboardCountdown?>(null)
            val clipboard = allocateWithoutConstructor(SecureClipboardManager::class.java)
            setField(clipboard, "appContext", context)
            setField(clipboard, "scope", sessionScope)
            setField(clipboard, "clockMs", { sessionClockMs })
            setField(clipboard, "lock", Any())
            setField(clipboard, "_countdown", clipboardCountdown)
            setField(clipboard, "countdown", clipboardCountdown.asStateFlow())
            clipboard.testClipboardWriter = { true }
            clipboard.testClipboardClearer = {}

            screenProtectionMonitor = ScreenProtectionMonitor(appContext = null, clockMs = { sessionClockMs })
            container = allocateWithoutConstructor(AppContainer::class.java)
            sessionSecurity = SessionSecurityController(
                scope = sessionScope,
                onLockVault = { getField<(() -> Unit)?>(container, "onLockVaultCallback")?.invoke() },
                onRelockSensitiveNote = { getField<(() -> Unit)?>(container, "onRelockSensitiveNoteCallback")?.invoke() },
                clockMs = { sessionClockMs },
            )
            sessionSecurity.registerTempScreenshotRevoker { screenProtectionMonitor.revokeTemporaryScreenshots() }

            setField(container, "appContext", context)
            setField(container, "appScope", sessionScope)
            setField(container, "cryptoEngine", sharedCrypto)
            setField(container, "keystoreManager", AndroidKeystoreManager())
            setField(container, "driveApiClient", driveApi)
            setField(container, "googleDriveAuthManager", GoogleDriveAuthManager())
            setField(container, "localVaultRepository", localVault)
            setField(container, "clipboardManager", clipboard)
            setField(container, "networkMonitor", networkMonitor)
            setField(container, "integrityChecker", IntegrityChecker)
            setField(container, "screenProtectionMonitor", screenProtectionMonitor)
            setField(container, "autofillSessionBridge", com.ddastoor.enotesmgr.autofill.AutofillSessionBridge())
            setField(container, "sessionSecurity", sessionSecurity)

            vm = VaultViewModel(container)
            val handler = CoroutineExceptionHandler { _, throwable ->
                val isExpectedAndroidStub = throwable is RuntimeException &&
                    throwable.message?.contains("not mocked", ignoreCase = true) == true
                if (!isExpectedAndroidStub) unexpectedErrors.add(throwable)
            }
            val vmScope = vm.viewModelScope
            setField(vmScope, "coroutineContext", vmScope.coroutineContext + handler)
        }

        fun assertNoErrors() {
            if (unexpectedErrors.isNotEmpty()) {
                throw AssertionError("Unexpected coroutine error(s): $unexpectedErrors", unexpectedErrors.first())
            }
        }

        override fun close() {
            runCatching {
                val clearMethod = androidx.lifecycle.ViewModel::class.java
                    .getDeclaredMethod("clear\$lifecycle_viewmodel_release")
                clearMethod.isAccessible = true
                clearMethod.invoke(vm)
            }
            runCatching { vm.viewModelScope.cancel() }
            sessionScope.cancel()
        }
    }

    private fun runVmTest(
        block: suspend TestScope.(FakeDriveServer, WaveCHarness, suspend (predicate: suspend () -> Boolean) -> Unit) -> Unit,
    ) = runTest(timeout = 60.seconds) {
        val mainDispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(mainDispatcher)
        val server = FakeDriveServer()
        val cacheDir = tempFolder.newFolder("cache_${System.nanoTime()}")
        val noBackupDir = tempFolder.newFolder("nobackup_${System.nanoTime()}")
        val blobDir = tempFolder.newFolder("blobs_${System.nanoTime()}")
        val harness = WaveCHarness(server, cacheDir, noBackupDir, blobDir)
        try {
            val awaitUntil: suspend (predicate: suspend () -> Boolean) -> Unit = { predicate ->
                val deadlineNs = System.nanoTime() + 25_000L * 1_000_000L
                while (!predicate() && System.nanoTime() < deadlineNs) {
                    testScheduler.advanceTimeBy(50L)
                    testScheduler.runCurrent()
                    harness.sessionScheduler.advanceTimeBy(50L)
                    harness.sessionScheduler.runCurrent()
                    Thread.sleep(10L)
                }
                assertTrue(
                    "Timed out waiting for condition; screen=${harness.vm.uiState.value.screen}, busy=${harness.vm.uiState.value.busyMessage}, error=${harness.vm.uiState.value.inlineError}, toast=${harness.vm.uiState.value.toastMessage}",
                    predicate(),
                )
            }
            block(server, harness, awaitUntil)
            harness.assertNoErrors()
        } finally {
            harness.close()
            server.close()
            Dispatchers.resetMain()
        }
    }
}
