package com.ddastoor.enotesmgr

import android.content.Context
import android.content.ContextWrapper
import androidx.lifecycle.viewModelScope
import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.crypto.SodiumCryptoEngine
import com.ddastoor.enotesmgr.core.deaddrop.DeadDropBuilder
import com.ddastoor.enotesmgr.core.deaddrop.EMERGENCY_BINDER_FORMAT
import com.ddastoor.enotesmgr.core.deaddrop.EmergencyBinderBuilder
import com.ddastoor.enotesmgr.core.deaddrop.WasmDeadDropAssets
import com.ddastoor.enotesmgr.core.media.EMBEDDED_IMAGE_COMPRESS_THRESHOLD_BYTES
import com.ddastoor.enotesmgr.core.media.StorageCategory
import com.ddastoor.enotesmgr.core.media.VaultStorageAnalyzer
import com.ddastoor.enotesmgr.core.richtext.HtmlCodec
import com.ddastoor.enotesmgr.core.richtext.NoteBlock
import com.ddastoor.enotesmgr.core.richtext.StyledSegment
import com.ddastoor.enotesmgr.core.smart.ChecklistProgress
import com.ddastoor.enotesmgr.core.smart.HomeDashboardPolicy
import com.ddastoor.enotesmgr.core.smart.NoteFilterPolicy
import com.ddastoor.enotesmgr.core.smart.SmartNoteFilter
import com.ddastoor.enotesmgr.core.smart.SmartNoteParser
import com.ddastoor.enotesmgr.core.totp.ActiveUnlockedNoteSnapshot
import com.ddastoor.enotesmgr.core.totp.AuthenticatorHub
import com.ddastoor.enotesmgr.data.auth.GoogleDriveAuthManager
import com.ddastoor.enotesmgr.data.drive.DriveApiClient
import com.ddastoor.enotesmgr.data.local.InMemoryVaultMetadataStore
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.data.model.NoteExpiryEntry
import com.ddastoor.enotesmgr.data.model.NoteExpiryMeta
import com.ddastoor.enotesmgr.data.model.SettingsJson
import com.ddastoor.enotesmgr.data.model.VaultJson
import com.ddastoor.enotesmgr.data.network.NetworkMonitor
import com.ddastoor.enotesmgr.security.AndroidKeystoreManager
import com.ddastoor.enotesmgr.security.BlobProtector
import com.ddastoor.enotesmgr.security.ClipboardCountdown
import com.ddastoor.enotesmgr.security.IntegrityChecker
import com.ddastoor.enotesmgr.security.ScreenProtectionMonitor
import com.ddastoor.enotesmgr.security.SecureClipboardManager
import com.ddastoor.enotesmgr.security.SessionSecurityController
import com.ddastoor.enotesmgr.viewmodel.UnsavedChoice
import com.ddastoor.enotesmgr.viewmodel.VaultScreen
import com.ddastoor.enotesmgr.viewmodel.VaultViewModel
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
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Instant
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration.Companion.seconds

/**
 * Comprehensive Phase 6 Wave A unit + end-to-end `VaultViewModel` + `FakeDriveServer` tests:
 * - #10 2FA Authenticator Hub
 * - #11 Smart Filter Pills
 * - #21 Home / Landing Dashboard & Shoulder-Surfing Masking
 * - #24 Reusable Checklists
 * - #23 Vault Storage Analyzer & One-Tap Media Compressor
 * - #22 Multi-Note Encrypted Emergency Family Binder
 */
@OptIn(ExperimentalCoroutinesApi::class)
class WaveAProductivityTest {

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
    // 1. Pure Unit Tests — #10 2FA Authenticator Hub
    // =========================================================================

    @Test
    fun authenticatorHub_collectsNormalAndUnlockedSensitive_excludesLockedSensitive_dedupsAndComputesRfc6238() {
        val normalEntry = DriveFileEntry(id = "n-gh", name = "GitHub Account")
        val dupEntry = DriveFileEntry(id = "n-aws", name = "AWS Console")
        val lockedSensEntry = DriveFileEntry(
            id = "s-locked",
            name = "Locked Bank Vault",
            appProperties = mapOf("Sensitive" to "yes"),
        )
        val unlockedSensEntry = DriveFileEntry(
            id = "s-unlocked",
            name = "Unlocked Crypto Vault",
            appProperties = mapOf("Sensitive" to "yes"),
        )
        val disguisedSensEntry = DriveFileEntry(
            id = "n-disguised-sens",
            name = "Disguised Sensitive",
        )

        val ghUri = "otpauth://totp/GitHub:alice@example.com?secret=$RFC6238_SECRET_BASE32&issuer=GitHub&digits=6&period=30"
        val awsUri = "otpauth://totp/AWS:ops@corp.io?secret=JBSWY3DPEHPK3PXP&issuer=AWS&digits=6&period=30"
        val lockedUri = "otpauth://totp/SecretBank:bob?secret=MFRGGZDFMZTWQ2LK&issuer=SecretBank"
        val unlockedSensUri = "otpauth://totp/Kraken:alice?secret=NB2W45DFOIZA2222&issuer=Kraken"

        val wrappedEnvelope = SensitiveNote.wrapSensitive("fake-inner-cipher-blob")

        val decryptedMap = mapOf(
            "n-gh" to "<div>$ghUri</div><div>Duplicate: $ghUri</div>",
            "n-aws" to "<div>$awsUri</div>",
            // Even if caller mistakenly passed plaintext for a Sensitive==yes note, it MUST be skipped!
            "s-locked" to "<div>$lockedUri</div>",
            "n-disguised-sens" to wrappedEnvelope,
        )

        val entries = listOf(normalEntry, dupEntry, lockedSensEntry, unlockedSensEntry, disguisedSensEntry)

        // A) Active snapshot with isUnlocked=false MUST be rejected!
        val rejectedLockedSnap = ActiveUnlockedNoteSnapshot(
            noteId = "s-unlocked",
            noteName = "Unlocked Crypto Vault",
            html = "<div>$unlockedSensUri</div>",
            isSensitive = true,
            isUnlocked = false,
        )
        val withoutUnlocked = AuthenticatorHub.collectAuthenticatorEntries(
            entries = entries,
            decryptedNormalNotes = decryptedMap,
            activeUnlockedNote = rejectedLockedSnap,
        )
        assertEquals(2, withoutUnlocked.size)
        assertEquals(listOf("AWS", "GitHub"), withoutUnlocked.map { it.issuer })
        assertTrue(withoutUnlocked.none { it.noteId == "s-locked" || it.noteId == "s-unlocked" })

        // B) Active snapshot with Sensitive envelope content MUST also be rejected even if isUnlocked=true!
        val rejectedEnvelopeSnap = ActiveUnlockedNoteSnapshot(
            noteId = "s-unlocked",
            noteName = "Unlocked Crypto Vault",
            html = wrappedEnvelope,
            isSensitive = true,
            isUnlocked = true,
        )
        assertEquals(
            2,
            AuthenticatorHub.collectAuthenticatorEntries(entries, decryptedMap, rejectedEnvelopeSnap).size,
        )

        // C) Valid unlocked Sensitive Note snapshot IS included with isFromSensitive=true!
        val validUnlockedSnap = ActiveUnlockedNoteSnapshot(
            noteId = "s-unlocked",
            noteName = "Unlocked Crypto Vault",
            html = "<div>$unlockedSensUri</div>",
            isSensitive = true,
            isUnlocked = true,
        )
        val withUnlocked = AuthenticatorHub.collectAuthenticatorEntries(
            entries = entries,
            decryptedNormalNotes = decryptedMap,
            activeUnlockedNote = validUnlockedSnap,
        )
        assertEquals(3, withUnlocked.size)
        assertEquals(listOf("AWS", "GitHub", "Kraken"), withUnlocked.map { it.issuer })
        assertTrue(withUnlocked.first { it.issuer == "Kraken" }.isFromSensitive)
        assertFalse(withUnlocked.first { it.issuer == "GitHub" }.isFromSensitive)

        // D) Search filter
        val ghFiltered = AuthenticatorHub.filterEntries(withUnlocked, "github alice")
        assertEquals(1, ghFiltered.size)
        assertEquals("GitHub", ghFiltered.first().issuer)

        // E) RFC 6238 test vector for SHA1 secret "12345678901234567890" at T = 59s -> 287082 (6 digits)
        val ghItem = withUnlocked.first { it.issuer == "GitHub" }
        val live = AuthenticatorHub.computeLiveCode(ghItem, nowMs = 59_000L)
        assertEquals("287082", live.code)
        assertEquals("287 082", live.formattedCode)
        assertEquals(1, live.remainingSeconds)
    }

    // =========================================================================
    // 2. Pure Unit Tests — #11 Smart Filter Pills
    // =========================================================================

    @Test
    fun noteFilterPolicy_classifiesAllSixCategories_withoutLockedSensitiveLeakage() {
        val loginNote = DriveFileEntry(id = "n-login", name = "GitHub Login")
        val totpNote = DriveFileEntry(id = "n-totp", name = "Cloudflare 2FA")
        val plainNote = DriveFileEntry(id = "n-plain", name = "Grocery List")
        val pdfFile = DriveFileEntry(id = "n-pdf", name = "Passport.pdf", appProperties = mapOf("FileType" to "pdf"))
        val lockedSens = DriveFileEntry(
            id = "s-locked",
            name = "Bank Master Keys",
            appProperties = mapOf("Sensitive" to "yes"),
        )
        val entries = listOf(loginNote, totpNote, plainNote, pdfFile, lockedSens)
        val pinnedIds = setOf("n-login", "n-plain")

        val decryptedNormal = mapOf(
            "n-login" to "<div>Website: https://github.com</div><div>Username: alice@example.com</div><div>Password: SuperSecret!99</div>",
            "n-totp" to "<div>2FA: otpauth://totp/Cloudflare:alice?secret=JBSWY3DPEHPK3PXP&issuer=Cloudflare</div>",
            "n-plain" to "<div>Milk, eggs, bread</div>",
            // Even if someone erroneously populated a map entry for a locked sensitive note, it MUST NOT leak!
            "s-locked" to "<div>Website: https://secretbank.com</div><div>Username: bob</div><div>Password: BankPass!1</div><div>otpauth://totp/Bank:bob?secret=JBSWY3DPEHPK3PXP</div>",
        )

        val counts = NoteFilterPolicy.countByFilter(entries, pinnedIds, decryptedNormal)
        assertEquals(5, counts[SmartNoteFilter.ALL])
        assertEquals(2, counts[SmartNoteFilter.PINNED])
        assertEquals(1, counts[SmartNoteFilter.LOGINS])
        assertEquals(1, counts[SmartNoteFilter.TOTP])
        assertEquals(1, counts[SmartNoteFilter.FILES])
        assertEquals(1, counts[SmartNoteFilter.SENSITIVE])

        assertEquals(
            listOf("n-login"),
            NoteFilterPolicy.filterEntries(entries, SmartNoteFilter.LOGINS, pinnedIds, decryptedNormal).map { it.id },
        )
        assertEquals(
            listOf("n-totp"),
            NoteFilterPolicy.filterEntries(entries, SmartNoteFilter.TOTP, pinnedIds, decryptedNormal).map { it.id },
        )
        assertEquals(
            listOf("n-pdf"),
            NoteFilterPolicy.filterEntries(entries, SmartNoteFilter.FILES, pinnedIds, decryptedNormal).map { it.id },
        )
        assertEquals(
            listOf("s-locked"),
            NoteFilterPolicy.filterEntries(entries, SmartNoteFilter.SENSITIVE, pinnedIds, decryptedNormal).map { it.id },
        )
    }

    // =========================================================================
    // 3. Pure Unit Tests — #21 Home Dashboard Policy & Shoulder-Surfing Masking
    // =========================================================================

    @Test
    fun homeDashboardPolicy_capsPinnedAndRecentAt6_filtersExpiring30d_andMasksInShoulderSurfing() {
        val entries = (1..8).map { i ->
            DriveFileEntry(
                id = "n-$i",
                name = if (i == 8) "Scratchpad" else "Note $i",
                modifiedTime = "2027-01-0${i}T10:00:00Z",
            )
        }
        val settings = SettingsJson(
            pinned_ids = (1..7).map { "n-$it" },
            note_tags = mapOf("n-1" to listOf("Finance")),
            scratchpadNoteId = "n-8",
            noteExpiries = mapOf(
                "n-1" to NoteExpiryMeta(entries = listOf(NoteExpiryEntry(date = "2026-12-20", label = "Expired Card"))),
                "n-2" to NoteExpiryMeta(entries = listOf(NoteExpiryEntry(date = "2027-01-15", label = "Passport"))),
                "n-3" to NoteExpiryMeta(entries = listOf(NoteExpiryEntry(date = "2027-06-01", label = "Far Renewal"))),
            ),
        )
        val decrypted = mapOf(
            "n-1" to "<div>otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub</div>",
        )

        val normalModel = HomeDashboardPolicy.buildDashboardModel(
            entries = entries,
            settings = settings,
            recentNoteIds = listOf("n-5", "n-2"),
            decryptedNormalNotes = decrypted,
            shoulderSurfing = false,
            todayIso = "2027-01-02",
        )
        assertEquals(8, normalModel.totalNotes)
        assertEquals(6, normalModel.pinnedNotes.size)
        assertEquals(6, normalModel.recentNotes.size)
        assertEquals(listOf("n-5", "n-2"), normalModel.recentNotes.take(2).map { it.noteId })
        assertEquals(2, normalModel.expiringSoon.size)
        assertEquals(1, normalModel.totpCount)
        assertEquals("n-8", normalModel.scratchpadEntry?.id)
        assertEquals("Note 1", normalModel.pinnedNotes.first().displayTitle)
        assertEquals(listOf("Finance"), normalModel.pinnedNotes.first().tags)

        // Shoulder-Surfing Mode masks ALL titles & tags cleanly
        val maskedModel = HomeDashboardPolicy.buildDashboardModel(
            entries = entries,
            settings = settings,
            recentNoteIds = listOf("n-5", "n-2"),
            decryptedNormalNotes = decrypted,
            shoulderSurfing = true,
            todayIso = "2027-01-02",
        )
        assertTrue(maskedModel.shoulderSurfing)
        assertTrue(maskedModel.pinnedNotes.all { it.displayTitle == HomeDashboardPolicy.MASKED_TITLE && it.tags.isEmpty() })
        assertTrue(maskedModel.recentNotes.all { it.displayTitle == HomeDashboardPolicy.MASKED_TITLE && it.tags.isEmpty() })
        assertTrue(maskedModel.expiringSoon.all { it.noteName == HomeDashboardPolicy.MASKED_TITLE })
    }

    // =========================================================================
    // 4. Pure Unit Tests — #24 Reusable Checklists
    // =========================================================================

    @Test
    fun smartNoteParser_reusableChecklists_countsProgressAndUnchecksLosslessly() {
        val secretSeg = StyledSegment(text = "PIN-4920", secret = true, pipeSecret = true)
        val blocks = listOf(
            NoteBlock.ParagraphBlock(id = "p1", segments = listOf(StyledSegment("Travel Checklist", bold = true)), headingLevel = 2),
            NoteBlock.ChecklistBlock(id = "c1", checked = true, segments = listOf(StyledSegment("Pack passport ", bold = true), secretSeg)),
            NoteBlock.ChecklistBlock(id = "c2", checked = false, segments = listOf(StyledSegment("Pack charger"))),
            NoteBlock.ChecklistBlock(id = "c3", checked = true, segments = listOf(StyledSegment("Lock doors", italic = true))),
            NoteBlock.ImageEmbedBlock(id = "img1", dataUrl = TINY_PNG_DATA_URL, alt = "Ticket"),
        )

        val progress = SmartNoteParser.countChecklistProgress(blocks)
        assertEquals(ChecklistProgress(done = 2, total = 3), progress)
        assertEquals(66, progress.percent)
        assertTrue(progress.hasItems)

        val reset = SmartNoteParser.uncheckAllChecklists(blocks)
        assertEquals(ChecklistProgress(done = 0, total = 3), SmartNoteParser.countChecklistProgress(reset))
        // Preserve 100% of IDs, formatting, secrets, and non-checklist blocks!
        assertEquals(blocks.map { it.id }, reset.map { it.id })
        val c1After = reset[1] as NoteBlock.ChecklistBlock
        assertFalse(c1After.checked)
        assertEquals((blocks[1] as NoteBlock.ChecklistBlock).segments, c1After.segments)
        assertEquals(blocks[0], reset[0])
        assertEquals(blocks[4], reset[4])
    }

    // =========================================================================
    // 5. Pure Unit Tests — #23 Vault Storage Analyzer & Media Compressor
    // =========================================================================

    @Test
    fun vaultStorageAnalyzer_computesBreakdownAndCompressesOnlyWhenStrictlySmaller() {
        val oversizedDataUrl = "data:image/png;base64," + "A".repeat(EMBEDDED_IMAGE_COMPRESS_THRESHOLD_BYTES + 40_000)
        val smallDataUrl = TINY_PNG_DATA_URL
        val htmlWithBigAndSmall =
            """<div>Receipts</div><span class="media-embed"><img src="$oversizedDataUrl" alt="Big"></span>""" +
                """<span class="media-embed"><img src="$smallDataUrl" alt="Small"></span>"""

        val entries = listOf(
            DriveFileEntry(id = "n-big", name = "Travel Receipts", size = 450_000L),
            DriveFileEntry(id = "n-pdf", name = "Lease.pdf", size = 200_000L, appProperties = mapOf("FileType" to "pdf")),
            DriveFileEntry(id = "s-vault", name = "Private Vault", size = 120_000L, appProperties = mapOf("Sensitive" to "yes")),
        )
        val decrypted = mapOf(
            "n-big" to htmlWithBigAndSmall,
            // Even if passed for a sensitive note, it MUST never be flagged as compressible!
            "s-vault" to htmlWithBigAndSmall,
        )

        val report = VaultStorageAnalyzer.analyzeVaultStorage(entries, decrypted)
        assertEquals(770_000L, report.totalBytes)
        assertEquals(450_000L, report.richTextBytes)
        assertEquals(200_000L, report.mediaBytes)
        assertEquals(120_000L, report.sensitiveBytes)
        assertEquals(listOf("n-big", "n-pdf", "s-vault"), report.largestNotes.map { it.noteId })
        assertEquals(StorageCategory.RICH_TEXT, report.largestNotes[0].category)
        assertEquals(StorageCategory.MEDIA, report.largestNotes[1].category)
        assertEquals(StorageCategory.SENSITIVE, report.largestNotes[2].category)
        assertEquals(1, report.compressibleEntries.size)
        assertEquals("n-big", report.compressibleEntries.first().noteId)
        assertEquals(1, report.compressibleEntries.first().oversizedImageCount)

        // Pure compressor replaces ONLY oversized images when compressed output is strictly smaller!
        val smallerJpeg = "data:image/jpeg;base64," + "B".repeat(50_000)
        val compressed = VaultStorageAnalyzer.compressOversizedImagesInHtml(
            html = htmlWithBigAndSmall,
            compressDataUrl = { smallerJpeg },
        )
        assertEquals(1, compressed.imagesCompressed)
        assertTrue(compressed.savedBytes > 250_000L)
        assertTrue(compressed.afterBytes < compressed.beforeBytes)
        assertTrue(compressed.html.contains(smallerJpeg))
        assertTrue(compressed.html.contains(smallDataUrl))
        assertFalse(compressed.html.contains(oversizedDataUrl))

        // If compressor returns a LARGER data URL, original MUST be kept untouched!
        val largerAttempt = "data:image/jpeg;base64," + "C".repeat(EMBEDDED_IMAGE_COMPRESS_THRESHOLD_BYTES + 80_000)
        val noOp = VaultStorageAnalyzer.compressOversizedImagesInHtml(
            html = htmlWithBigAndSmall,
            compressDataUrl = { largerAttempt },
        )
        assertEquals(0, noOp.imagesCompressed)
        assertEquals(0L, noOp.savedBytes)
        assertEquals(htmlWithBigAndSmall, noOp.html)
    }

    // =========================================================================
    // 6. Pure Unit Tests — #22 Emergency Family Binder (WebCrypto & WASM)
    // =========================================================================

    @Test
    fun emergencyBinderBuilder_excludesLockedSensitiveAndBinary_enforcesZeroCdnCsp_andRoundTripsBothModes() {
        val entries = listOf(
            DriveFileEntry(id = "n-ins", name = "Insurance Policies"),
            DriveFileEntry(id = "n-med", name = "Medical Contacts"),
            DriveFileEntry(id = "n-pdf", name = "Deed.pdf", appProperties = mapOf("FileType" to "pdf")),
            DriveFileEntry(id = "s-sec", name = "Master Crypto Keys", appProperties = mapOf("Sensitive" to "yes")),
            DriveFileEntry(id = "n-env", name = "Wrapped Envelope Note"),
        )
        val settings = SettingsJson(
            note_tags = mapOf(
                "n-ins" to listOf("Family", "Finance"),
                "n-med" to listOf("Family", "Health"),
            ),
        )
        val decrypted = mapOf(
            "n-ins" to "<h3>Life Insurance</h3><div>Policy #12345</div><img src=\"$TINY_PNG_DATA_URL\" alt=\"Card\">",
            "n-med" to "<div>Doctor: Dr. Patel +91-9876543210</div>",
            "s-sec" to "<div>SUPER SECRET SHOULD NEVER APPEAR</div>",
            "n-env" to SensitiveNote.wrapSensitive("inner-cipher"),
        )

        // Collect by tag -> ONLY normal eligible rich-text notes with tag "Family"
        val byTag = EmergencyBinderBuilder.collectEligibleBinderNotes(
            entries = entries,
            settings = settings,
            decryptedNormalNotes = decrypted,
            selectedTag = "Family",
        )
        assertEquals(listOf("n-ins", "n-med"), byTag.map { it.id })
        assertTrue(byTag.none { it.id == "s-sec" || it.id == "n-pdf" || it.id == "n-env" })

        val pass = "Family-Binder-2027!"

        // Mode A: Standalone WebCrypto AES-256-GCM + PBKDF2-SHA256
        val webCryptoBinder = EmergencyBinderBuilder.createWebCryptoEmergencyBinder(
            title = "Dastoor Family Emergency Binder",
            notes = byTag,
            passphrase = pass,
            iterations = 20_000,
        )
        assertTrue(webCryptoBinder.html.contains(DeadDropBuilder.DEAD_DROP_WEBCRYPTO_CSP))
        assertFalse("Must have zero external HTTPS URLs", webCryptoBinder.html.contains("https://"))
        val htmlWithoutXhtmlNs = webCryptoBinder.html.replace("http://www.w3.org/1999/xhtml", "")
        assertFalse("Must have zero external HTTP URLs", htmlWithoutXhtmlNs.contains("http://"))
        assertFalse("Must have zero external script src", Regex("<script[^>]+src=", RegexOption.IGNORE_CASE).containsMatchIn(webCryptoBinder.html))
        assertFalse("Must have zero external link href", Regex("<link[^>]+href=", RegexOption.IGNORE_CASE).containsMatchIn(webCryptoBinder.html))
        assertFalse("Plaintext must never appear unencrypted in HTML", webCryptoBinder.html.contains("Policy #12345"))
        assertFalse("Must never use innerHTML", webCryptoBinder.html.contains("innerHTML"))
        assertTrue(webCryptoBinder.html.contains("Print Binder"))
        assertTrue(webCryptoBinder.html.contains("Lock &amp; Clear"))

        val decryptedPayload = EmergencyBinderBuilder.decryptWebCryptoBinderHtml(webCryptoBinder.html, pass)
        assertEquals(EMERGENCY_BINDER_FORMAT, decryptedPayload.format)
        assertEquals("Dastoor Family Emergency Binder", decryptedPayload.title)
        assertEquals(2, decryptedPayload.notes.size)
        assertEquals("Insurance Policies", decryptedPayload.notes[0].name)
        assertEquals(listOf("Family", "Finance"), decryptedPayload.notes[0].tags)
        assertTrue(decryptedPayload.notes[0].html.contains(TINY_PNG_DATA_URL))

        // Wrong passphrase MUST fail cryptographically
        try {
            EmergencyBinderBuilder.decryptWebCryptoBinderHtml(webCryptoBinder.html, "WrongPassphrase99!")
            fail("Expected decryption failure for wrong passphrase")
        } catch (_: IllegalArgumentException) {
            // expected
        }

        // Mode B: WASM Argon2id + XSalsa20-Poly1305 round-trip verification
        val mockAssets = WasmDeadDropAssets(
            cryptoWasmB64 = "AGFzbQEAAA==",
            wasiShimJs = "export class WASI {}",
            cryptoJs = "import { WASI } from './wasi-shim.js'; export const cryptoReady = Promise.resolve(); export function decryptData() { return ''; }",
        )
        val wasmBinder = EmergencyBinderBuilder.buildEmergencyBinderHtml(
            title = "Argon2id Family Binder",
            notes = byTag,
            passphrase = pass,
            crypto = sharedCrypto,
            wasmAssets = mockAssets,
        )
        assertTrue(wasmBinder.html.contains(DeadDropBuilder.DEAD_DROP_WASM_CSP))
        assertFalse(wasmBinder.html.contains("Policy #12345"))
        val wasmPayload = EmergencyBinderBuilder.decryptWasmBinderHtml(wasmBinder.html, pass, sharedCrypto)
        assertEquals(EMERGENCY_BINDER_FORMAT, wasmPayload.format)
        assertEquals(2, wasmPayload.notes.size)
        assertEquals("Medical Contacts", wasmPayload.notes[1].name)
    }

    // =========================================================================
    // 6b. Pure Unit Tests — Wave B (#20) SettingsJson email_alias_base Parity
    // =========================================================================

    @Test
    fun settingsJson_emailAliasBase_preservesZeroByteFreshParityAndRoundTripsLosslessly() {
        // 1. Fresh default SettingsJson omits email_alias_base (0-byte parity)
        val freshCanonical = SettingsJson().toCanonicalJsonString()
        assertEquals("""{"session_timeout_seconds":300,"app_theme":"Light"}""", freshCanonical)
        assertFalse(freshCanonical.contains("email_alias_base"))
        assertNull(SettingsJson.fromJson(freshCanonical).emailAliasBase)

        // 2. Blank / whitespace-only emailAliasBase is omitted on serialization and parsed as null
        val blankCanonical = SettingsJson(emailAliasBase = "   ").toCanonicalJsonString()
        assertEquals("""{"session_timeout_seconds":300,"app_theme":"Light"}""", blankCanonical)
        val parsedBlank = SettingsJson.fromJson(
            """{"session_timeout_seconds":300,"app_theme":"Light","email_alias_base":"   "}""",
        )
        assertNull(parsedBlank.emailAliasBase)
        assertFalse(parsedBlank.extraFields.containsKey("email_alias_base"))

        // 3. Non-blank emailAliasBase serializes trimmed + lowercase and round-trips losslessly
        //    alongside all other settings and unknown extraFields
        val mixedCaseSettings = SettingsJson(
            session_timeout_seconds = 600,
            app_theme = "Dark",
            pinned_ids = listOf("n-1"),
            note_tags = mapOf("n-1" to listOf("Finance")),
            shoulderSurfingDefault = true,
            scratchpadNoteId = "n-scratch",
            adminDeviceIds = listOf("brw-pc-1"),
            emailAliasBase = "  Dinshaw77@Gmail.COM  ",
            extraFields = mapOf(
                "future_web_setting" to JsonPrimitive("enabled"),
            ),
        )
        val serialized = mixedCaseSettings.toCanonicalJsonString()
        assertTrue(serialized.contains(""""email_alias_base":"dinshaw77@gmail.com""""))

        val roundTripped = SettingsJson.fromJson(serialized)
        assertEquals("dinshaw77@gmail.com", roundTripped.emailAliasBase)
        assertFalse(roundTripped.extraFields.containsKey("email_alias_base"))
        assertEquals(600, roundTripped.session_timeout_seconds)
        assertEquals("Dark", roundTripped.app_theme)
        assertEquals(listOf("n-1"), roundTripped.pinned_ids)
        assertEquals(mapOf("n-1" to listOf("Finance")), roundTripped.note_tags)
        assertTrue(roundTripped.shoulderSurfingDefault)
        assertEquals("n-scratch", roundTripped.scratchpadNoteId)
        assertEquals(listOf("brw-pc-1"), roundTripped.adminDeviceIds)
        assertEquals(JsonPrimitive("enabled"), roundTripped.extraFields["future_web_setting"])

        // 4. Exact canonical serialization and Serializer parity for already-normalized value
        val normalized = roundTripped.copy(app_theme = "Light")
        val reserialized = normalized.toCanonicalJsonString()
        assertTrue(reserialized.contains(""""email_alias_base":"dinshaw77@gmail.com""""))
        assertEquals(normalized, SettingsJson.fromJson(reserialized))
        assertEquals(normalized, VaultJson.decodeFromString(SettingsJson.serializer(), reserialized))
    }

    // =========================================================================
    // 7. Full VaultViewModel + FakeDriveServer End-to-End Wave A Integration
    // =========================================================================

    @Test
    fun fullVaultViewModelWaveAEndToEnd_hubFiltersDashboardChecklistsCompressorAndBinder() = runVmTest { server, harness, awaitUntil ->
        val vm = harness.vm
        vm.initialize()
        awaitUntil { !vm.uiState.value.isInitializing && vm.uiState.value.screen == VaultScreen.LOGIN }

        // Bootstrap fresh vault online
        vm.onGoogleTokenAcquired("wave-a-token")
        awaitUntil { vm.uiState.value.screen == VaultScreen.SETUP && vm.uiState.value.busyMessage == null }
        vm.completeSetup(
            masterPassword = "MasterWaveA#2027",
            confirmPassword = "MasterWaveA#2027",
            trustDevice = true,
        )
        awaitUntil { vm.uiState.value.screen == VaultScreen.RECOVERY_CODES }
        vm.confirmRecoveryCodesSaved()
        awaitUntil { vm.uiState.value.screen == VaultScreen.MAIN && vm.uiState.value.busyMessage == null }

        // Starts on Home Dashboard (openNote == null)
        assertNull(vm.uiState.value.openNote)

        // 1) Create a normal login + 2FA note
        val ghUri = "otpauth://totp/GitHub:alice@example.com?secret=$RFC6238_SECRET_BASE32&issuer=GitHub"
        vm.createNewNote(name = "GitHub Login", sensitive = false)
        awaitUntil { vm.uiState.value.openNote?.name == "GitHub Login" && vm.uiState.value.busyMessage == null }
        val ghNoteId = vm.uiState.value.openNote!!.id
        vm.updateBlocks(
            HtmlCodec.parseHtmlToBlocks(
                "<div>Website: https://github.com</div><div>Username: alice@example.com</div><div>Password: GhPass!2027</div><div>2FA: $ghUri</div>",
            ),
        )
        vm.saveCurrentNote()
        awaitUntil { vm.uiState.value.busyMessage == null && vm.uiState.value.openNote?.isDirty == false }
        vm.togglePinCurrentNote()
        vm.addTagToCurrentNote("Family")
        awaitUntil { ghNoteId in vm.uiState.value.pinnedIds && "Family" in vm.uiState.value.noteTagsMap[ghNoteId].orEmpty() }

        // 2) Create a Sensitive note containing its own 2FA secret
        val sensUri = "otpauth://totp/HardwareVault:owner?secret=JBSWY3DPEHPK3PXP&issuer=HardwareVault"
        vm.createNewNote(name = "Secret Hardware Vault", sensitive = true, notePassword = "SensNote#2027")
        awaitUntil { vm.uiState.value.openNote?.name == "Secret Hardware Vault" && vm.uiState.value.busyMessage == null }
        val sensNoteId = vm.uiState.value.openNote!!.id
        vm.updateBlocks(HtmlCodec.parseHtmlToBlocks("<div>2FA: $sensUri</div>"))
        vm.saveCurrentNote()
        awaitUntil { vm.uiState.value.busyMessage == null && vm.uiState.value.openNote?.isDirty == false }

        // While Sensitive note is OPEN & UNLOCKED -> 2FA Hub includes BOTH normal + unlocked sensitive!
        vm.openAuthenticatorHub()
        awaitUntil { vm.uiState.value.authenticatorHubState.isOpen && !vm.uiState.value.authenticatorHubState.isLoading }
        assertEquals(2, vm.uiState.value.authenticatorHubState.entries.size)
        assertTrue(vm.uiState.value.authenticatorHubState.entries.any { it.issuer == "HardwareVault" && it.isFromSensitive })
        vm.closeAuthenticatorHub()

        // Return to Home Dashboard -> closes & locks sensitive note -> 2FA Hub now EXCLUDES locked sensitive!
        vm.returnToHomeDashboard()
        awaitUntil { vm.uiState.value.openNote == null }
        vm.openAuthenticatorHub()
        awaitUntil { vm.uiState.value.authenticatorHubState.isOpen && !vm.uiState.value.authenticatorHubState.isLoading }
        assertEquals(1, vm.uiState.value.authenticatorHubState.entries.size)
        assertEquals("GitHub", vm.uiState.value.authenticatorHubState.entries.first().issuer)
        assertEquals(1, vm.uiState.value.authenticatorHubState.skippedSensitiveCount)
        vm.closeAuthenticatorHub()

        // 3) Smart Filter Pills (#11): verify PINNED, SENSITIVE, LOGINS, TOTP with zero locked-sensitive leakage
        vm.setSmartFilter(SmartNoteFilter.PINNED)
        assertEquals(listOf(ghNoteId), vm.uiState.value.filteredEntries.map { it.id })

        vm.setSmartFilter(SmartNoteFilter.SENSITIVE)
        assertEquals(listOf(sensNoteId), vm.uiState.value.filteredEntries.map { it.id })

        vm.setSmartFilter(SmartNoteFilter.LOGINS)
        awaitUntil { vm.uiState.value.filteredEntries.any { it.id == ghNoteId } }
        assertEquals(listOf(ghNoteId), vm.uiState.value.filteredEntries.map { it.id })

        vm.setSmartFilter(SmartNoteFilter.TOTP)
        awaitUntil { vm.uiState.value.filteredEntries.any { it.id == ghNoteId } }
        assertEquals(listOf(ghNoteId), vm.uiState.value.filteredEntries.map { it.id })

        vm.setSmartFilter(SmartNoteFilter.ALL)

        // 4) Reusable Checklists (#24): create note with 2/3 checked, reset in Read-Only mode & verify Drive persistence!
        vm.createNewNote(name = "Flight Packing List", sensitive = false)
        awaitUntil { vm.uiState.value.openNote?.name == "Flight Packing List" && vm.uiState.value.busyMessage == null }
        val checklistNoteId = vm.uiState.value.openNote!!.id
        vm.updateBlocks(
            listOf(
                NoteBlock.ChecklistBlock(id = "chk-1", checked = true, segments = listOf(StyledSegment("Passport"))),
                NoteBlock.ChecklistBlock(id = "chk-2", checked = true, segments = listOf(StyledSegment("Charger"))),
                NoteBlock.ChecklistBlock(id = "chk-3", checked = false, segments = listOf(StyledSegment("Adapter"))),
            ),
        )
        assertEquals(ChecklistProgress(2, 3), vm.uiState.value.openNote?.checklistProgress)
        vm.saveCurrentNote()
        awaitUntil { vm.uiState.value.busyMessage == null && vm.uiState.value.openNote?.isDirty == false }

        // Test unsaved-changes guard on returnToHomeDashboard()
        vm.updateBlocks(
            listOf(
                NoteBlock.ChecklistBlock(id = "chk-1", checked = true, segments = listOf(StyledSegment("Passport Edited"))),
                NoteBlock.ChecklistBlock(id = "chk-2", checked = true, segments = listOf(StyledSegment("Charger"))),
                NoteBlock.ChecklistBlock(id = "chk-3", checked = false, segments = listOf(StyledSegment("Adapter"))),
            ),
        )
        vm.returnToHomeDashboard()
        assertNotNull("Unsaved changes prompt must guard returnToHomeDashboard()", vm.uiState.value.unsavedChangesPrompt)
        vm.exitEditModeWithChoice(UnsavedChoice.DISCARD)
        awaitUntil { vm.uiState.value.openNote == null }

        // Re-open checklist note in Read-Only mode and run one-tap Reset All -> persists to Drive!
        vm.selectNote(vm.uiState.value.entries.first { it.id == checklistNoteId })
        awaitUntil { vm.uiState.value.openNote?.id == checklistNoteId && !vm.uiState.value.openNote!!.editMode }
        assertEquals(ChecklistProgress(2, 3), vm.uiState.value.openNote?.checklistProgress)
        vm.resetCurrentNoteChecklists()
        awaitUntil { vm.uiState.value.busyMessage == null && vm.uiState.value.openNote?.checklistProgress == ChecklistProgress(0, 3) }

        // Reload from Drive to prove 0/3 persisted cleanly
        vm.returnToHomeDashboard()
        awaitUntil { vm.uiState.value.openNote == null }
        vm.selectNote(vm.uiState.value.entries.first { it.id == checklistNoteId })
        awaitUntil { vm.uiState.value.openNote?.id == checklistNoteId }
        assertEquals(ChecklistProgress(0, 3), vm.uiState.value.openNote?.checklistProgress)

        // 5) Vault Storage Analyzer & One-Tap Media Compressor (#23)
        val hugeDataUrl = "data:image/png;base64," + "A".repeat(EMBEDDED_IMAGE_COMPRESS_THRESHOLD_BYTES + 60_000)
        val compactJpegUrl = "data:image/jpeg;base64," + "B".repeat(24_000)
        vm.embeddedImageCompressor = { compactJpegUrl }

        vm.createNewNote(name = "Receipt Scan Note", sensitive = false)
        awaitUntil { vm.uiState.value.openNote?.name == "Receipt Scan Note" && vm.uiState.value.busyMessage == null }
        val mediaNoteId = vm.uiState.value.openNote!!.id
        vm.updateBlocks(
            listOf(
                NoteBlock.ParagraphBlock(id = "rp1", segments = listOf(StyledSegment("Receipt Photo"))),
                NoteBlock.ImageEmbedBlock(id = "rimg1", dataUrl = hugeDataUrl, alt = "Receipt"),
            ),
        )
        vm.saveCurrentNote()
        awaitUntil { vm.uiState.value.busyMessage == null && vm.uiState.value.openNote?.isDirty == false }
        val driveSizeBefore = server.getById(mediaNoteId)!!.size
        val revCountBefore = server.getById(mediaNoteId)!!.revisions.size

        vm.openStorageAnalyzer()
        awaitUntil { vm.uiState.value.storageAnalyzerState.isOpen && !vm.uiState.value.storageAnalyzerState.isLoading }
        val reportBefore = vm.uiState.value.storageAnalyzerState.report!!
        assertTrue(reportBefore.compressibleEntries.any { it.noteId == mediaNoteId })

        vm.compressEmbeddedImagesInNote(mediaNoteId)
        awaitUntil {
            vm.uiState.value.storageAnalyzerState.compressingNoteId == null &&
                !vm.uiState.value.storageAnalyzerState.lastCompressionSummary.isNullOrBlank()
        }
        val driveSizeAfter = server.getById(mediaNoteId)!!.size
        val revCountAfter = server.getById(mediaNoteId)!!.revisions.size
        assertTrue(
            "Expected Drive ciphertext size to shrink significantly (before=$driveSizeBefore, after=$driveSizeAfter)",
            driveSizeAfter < driveSizeBefore - 200_000L,
        )
        assertEquals(
            "Drive must retain previous uncompressed revision",
            revCountBefore + 1,
            revCountAfter,
        )
        assertTrue(vm.uiState.value.storageAnalyzerState.report!!.compressibleEntries.none { it.noteId == mediaNoteId })
        vm.closeStorageAnalyzer()

        // 6) Multi-Note Emergency Family Binder (#22)
        vm.openEmergencyBinder()
        awaitUntil { vm.uiState.value.emergencyBinderState.isOpen && !vm.uiState.value.emergencyBinderState.isLoading }
        val binderState = vm.uiState.value.emergencyBinderState
        assertEquals(1, binderState.skippedSensitiveCount)
        assertTrue(binderState.candidates.none { it.noteId == sensNoteId })
        assertTrue(binderState.candidates.any { it.noteId == ghNoteId })
        assertTrue(binderState.candidates.any { it.noteId == checklistNoteId })

        val binderPass = "Emergency-Family-2027!"
        vm.createAndShareEmergencyBinder(
            title = "Home Emergency Binder",
            selectedIds = setOf(ghNoteId, checklistNoteId),
            passphrase = binderPass,
        )
        awaitUntil { vm.uiState.value.pendingShareFileEvent != null && vm.uiState.value.busyMessage == null }
        val shareEvent = vm.uiState.value.pendingShareFileEvent!!
        assertEquals("text/html", shareEvent.mimeType)
        assertTrue(shareEvent.fileName.endsWith("-emergency-binder.html"))
        assertTrue(shareEvent.content.contains(DeadDropBuilder.DEAD_DROP_WEBCRYPTO_CSP))
        assertFalse("Locked sensitive note must NEVER appear in binder", shareEvent.content.contains("HardwareVault"))

        val roundTripped = EmergencyBinderBuilder.decryptWebCryptoBinderHtml(shareEvent.content, binderPass)
        assertEquals(EMERGENCY_BINDER_FORMAT, roundTripped.format)
        assertEquals("Home Emergency Binder", roundTripped.title)
        assertEquals(2, roundTripped.notes.size)
        assertEquals(setOf("Flight Packing List", "GitHub Login"), roundTripped.notes.map { it.name }.toSet())

        // 7) Shoulder-Surfing Mode masks Home Dashboard immediately
        vm.returnToHomeDashboard()
        awaitUntil { vm.uiState.value.openNote == null }
        vm.toggleShoulderSurfingMode()
        assertTrue(vm.uiState.value.homeDashboard.shoulderSurfing)
        assertTrue(vm.uiState.value.homeDashboard.pinnedNotes.all { it.displayTitle == HomeDashboardPolicy.MASKED_TITLE })
    }

    // =========================================================================
    // Test Harness (Self-Contained TempDirContext + FakeDriveServer)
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
        var userEmail: String = "wavea@example.com",
        var displayName: String = "Wave A User",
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

        fun getById(id: String): StoredDriveItem? = synchronized(lock) { items[id] }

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

    private inner class WaveAHarness(
        val driveServer: FakeDriveServer,
        val cacheDir: File,
        val noBackupDir: File,
        val blobDir: File,
    ) : AutoCloseable {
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
        val vm: VaultViewModel

        init {
            val ctx = TempDirContext(cacheDir, noBackupDir, blobDir.parentFile ?: blobDir)

            val networkMonitor = allocateWithoutConstructor(NetworkMonitor::class.java)
            setField(networkMonitor, "_isOnline", networkOnlineFlow)
            setField(networkMonitor, "isOnline", networkOnlineFlow.asStateFlow())
            setField(networkMonitor, "registered", AtomicBoolean(false))

            val clipboardCountdown = MutableStateFlow<ClipboardCountdown?>(null)
            val clipboard = allocateWithoutConstructor(SecureClipboardManager::class.java)
            setField(clipboard, "appContext", ctx)
            setField(clipboard, "scope", sessionScope)
            setField(clipboard, "clockMs", { sessionClockMs })
            setField(clipboard, "lock", Any())
            setField(clipboard, "_countdown", clipboardCountdown)
            setField(clipboard, "countdown", clipboardCountdown.asStateFlow())
            clipboard.testClipboardWriter = { true }
            clipboard.testClipboardClearer = {}

            screenProtectionMonitor = ScreenProtectionMonitor(appContext = null, clockMs = { sessionClockMs })
            val c = allocateWithoutConstructor(AppContainer::class.java)
            sessionSecurity = SessionSecurityController(
                scope = sessionScope,
                onLockVault = { getField<(() -> Unit)?>(c, "onLockVaultCallback")?.invoke() },
                onRelockSensitiveNote = { getField<(() -> Unit)?>(c, "onRelockSensitiveNoteCallback")?.invoke() },
                clockMs = { sessionClockMs },
            )
            sessionSecurity.registerTempScreenshotRevoker { screenProtectionMonitor.revokeTemporaryScreenshots() }

            setField(c, "appContext", ctx)
            setField(c, "appScope", sessionScope)
            setField(c, "cryptoEngine", sharedCrypto)
            setField(c, "keystoreManager", AndroidKeystoreManager())
            setField(c, "driveApiClient", driveApi)
            setField(c, "googleDriveAuthManager", GoogleDriveAuthManager())
            setField(c, "localVaultRepository", localVault)
            setField(c, "clipboardManager", clipboard)
            setField(c, "networkMonitor", networkMonitor)
            setField(c, "integrityChecker", IntegrityChecker)
            setField(c, "screenProtectionMonitor", screenProtectionMonitor)
            setField(c, "autofillSessionBridge", com.ddastoor.enotesmgr.autofill.AutofillSessionBridge())
            setField(c, "sessionSecurity", sessionSecurity)

            vm = VaultViewModel(c)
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
        block: suspend TestScope.(FakeDriveServer, WaveAHarness, suspend (predicate: suspend () -> Boolean) -> Unit) -> Unit,
    ) = runTest(timeout = 60.seconds) {
        val mainDispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(mainDispatcher)
        val server = FakeDriveServer()
        val cacheDir = tempFolder.newFolder("cache_${System.nanoTime()}")
        val noBackupDir = tempFolder.newFolder("nobackup_${System.nanoTime()}")
        val blobDir = tempFolder.newFolder("blobs_${System.nanoTime()}")
        val harness = WaveAHarness(server, cacheDir, noBackupDir, blobDir)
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
