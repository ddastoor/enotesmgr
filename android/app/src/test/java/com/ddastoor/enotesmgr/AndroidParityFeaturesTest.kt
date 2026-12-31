package com.ddastoor.enotesmgr

import android.accounts.Account
import android.accounts.AccountManager
import android.app.Activity
import android.app.Application
import android.content.Intent
import androidx.test.core.app.ApplicationProvider
import com.ddastoor.enotesmgr.core.media.MediaCaptureHelper
import com.ddastoor.enotesmgr.core.richtext.HtmlCodec
import com.ddastoor.enotesmgr.core.richtext.InlineFormat
import com.ddastoor.enotesmgr.core.richtext.NoteBlock
import com.ddastoor.enotesmgr.core.richtext.RichSpan
import com.ddastoor.enotesmgr.core.richtext.RichTextSpanCodec
import com.ddastoor.enotesmgr.core.richtext.StyledSegment
import com.ddastoor.enotesmgr.data.auth.AuthResult
import com.ddastoor.enotesmgr.data.auth.GoogleDriveAuthManager
import com.ddastoor.enotesmgr.data.drive.DriveApiClient
import com.ddastoor.enotesmgr.data.local.DeviceMetaEntity
import com.ddastoor.enotesmgr.data.local.InMemoryVaultMetadataStore
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import com.ddastoor.enotesmgr.data.local.PRIMARY_ROW_ID
import com.ddastoor.enotesmgr.data.network.NetworkMonitor
import com.ddastoor.enotesmgr.security.AndroidKeystoreManager
import com.ddastoor.enotesmgr.security.BlobProtector
import com.ddastoor.enotesmgr.security.IntegrityChecker
import com.ddastoor.enotesmgr.security.ScreenProtectionMonitor
import com.ddastoor.enotesmgr.security.SecureClipboardManager
import com.ddastoor.enotesmgr.security.SessionSecurityController
import com.ddastoor.enotesmgr.ui.main.ClipboardPayload
import com.ddastoor.enotesmgr.ui.main.EditorSegment
import com.ddastoor.enotesmgr.ui.main.classifyClipboardHtml
import com.ddastoor.enotesmgr.ui.main.computeBlockCursorForSegment
import com.ddastoor.enotesmgr.ui.main.editorSegmentsToBlocks
import com.ddastoor.enotesmgr.ui.main.partitionBlocksToEditorSegments
import com.ddastoor.enotesmgr.ui.main.removeMediaFromEditorSegments
import com.ddastoor.enotesmgr.ui.main.spliceBlocksIntoEditorSegments
import com.ddastoor.enotesmgr.ui.main.spliceMediaIntoEditorSegments
import com.ddastoor.enotesmgr.viewmodel.VaultViewModel
import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import com.ddastoor.enotesmgr.autofill.AutofillUnlockPolicy
import com.ddastoor.enotesmgr.core.crypto.SodiumCryptoEngine
import com.ddastoor.enotesmgr.data.model.ConfigJson
import com.ddastoor.enotesmgr.data.model.VaultUnlockMode
import org.junit.Assert.assertFalse
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Robolectric + pure-Kotlin unit tests covering:
 * 1. Multi-Account Google account picker (`AccountManager.newChooseAccountIntent`), `setAccount`,
 *    `parseChosenAccountResult`, and Account propagation on `startGoogleSignIn` / `connectAndSyncOnline`.
 * 2. Full-Screen image export (`MediaCaptureHelper.imageExtensionForMime` & `buildImageExport`).
 * 3. Clipboard HTML/image classification (`classifyClipboardHtml` with SVG & XSS rejection).
 * 4. Inline full-width editor segment partitioning, lossless reassembly, cursor-splitting media splice,
 *    mixed HTML+image splice, media deletion coalescing, and block-cursor coordinate mapping.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class AndroidParityFeaturesTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private companion object {
        const val TINY_PNG_DATA_URL: String =
            "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
        const val TINY_JPEG_DATA_URL: String =
            "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/wAALCAABAAEBAREA/8QAFAABAAAAAAAAAAAAAAAAAAAACf/EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAD8AVN//2Q=="
        const val SVG_DATA_URL: String =
            "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciPjxzY3JpcHQ+YWxlcnQoMSk8L3NjcmlwdD48L3N2Zz4="
    }

    // -------------------------------------------------------------------------
    // 1. GoogleDriveAuthManager: setAccount, Account Picker Intent & Result Parsing
    // -------------------------------------------------------------------------

    @Test
    fun googleDriveAuthManager_buildAuthorizationRequestSetsExplicitAccount() {
        val manager = GoogleDriveAuthManager()
        val defaultReq = manager.buildAuthorizationRequest(account = null)
        assertNull(defaultReq.account)
        assertTrue(defaultReq.requestedScopes.any { it.scopeUri == GoogleDriveAuthManager.DRIVE_SCOPE })

        val acct = Account("bob.second@gmail.com", GoogleDriveAuthManager.GOOGLE_ACCOUNT_TYPE)
        val scopedReq = manager.buildAuthorizationRequest(account = acct)
        assertNotNull(scopedReq.account)
        assertEquals("bob.second@gmail.com", scopedReq.account!!.name)
        assertEquals("com.google", scopedReq.account!!.type)
    }

    @Test
    fun googleDriveAuthManager_chooseAccountIntentAndResultParsing() {
        val intent = GoogleDriveAuthManager.createChooseGoogleAccountIntent("alice@gmail.com")
        val allowableTypes = intent.getStringArrayExtra("allowableAccountTypes")
        assertNotNull("Expected allowableAccountTypes extra on choose-account intent", allowableTypes)
        assertTrue(allowableTypes!!.contains("com.google"))
        assertEquals(1, allowableTypes.size)

        // Valid RESULT_OK com.google selection
        val okData = Intent().apply {
            putExtra(AccountManager.KEY_ACCOUNT_NAME, "bob@gmail.com")
            putExtra(AccountManager.KEY_ACCOUNT_TYPE, "com.google")
        }
        val parsed = GoogleDriveAuthManager.parseChosenAccountResult(Activity.RESULT_OK, okData)
        assertNotNull(parsed)
        assertEquals("bob@gmail.com", parsed!!.name)
        assertEquals("com.google", parsed.type)

        // Blank type defaults to com.google when name is present
        val implicitTypeData = Intent().apply {
            putExtra(AccountManager.KEY_ACCOUNT_NAME, "carol@gmail.com")
        }
        val parsedImplicit = GoogleDriveAuthManager.parseChosenAccountResult(Activity.RESULT_OK, implicitTypeData)
        assertNotNull(parsedImplicit)
        assertEquals("carol@gmail.com", parsedImplicit!!.name)
        assertEquals("com.google", parsedImplicit.type)

        // Canceled, empty name, or non-Google account type MUST return null
        assertNull(GoogleDriveAuthManager.parseChosenAccountResult(Activity.RESULT_CANCELED, okData))
        assertNull(GoogleDriveAuthManager.parseChosenAccountResult(Activity.RESULT_OK, null))
        assertNull(
            GoogleDriveAuthManager.parseChosenAccountResult(
                Activity.RESULT_OK,
                Intent().apply {
                    putExtra(AccountManager.KEY_ACCOUNT_NAME, "   ")
                    putExtra(AccountManager.KEY_ACCOUNT_TYPE, "com.google")
                },
            ),
        )
        assertNull(
            GoogleDriveAuthManager.parseChosenAccountResult(
                Activity.RESULT_OK,
                Intent().apply {
                    putExtra(AccountManager.KEY_ACCOUNT_NAME, "user@corp.local")
                    putExtra(AccountManager.KEY_ACCOUNT_TYPE, "com.microsoft.exchange")
                },
            ),
        )
    }

    @Test
    fun vaultViewModel_startGoogleSignInAndConnectSyncPropagateExplicitGoogleAccount() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(dispatcher)
        val appContext = ApplicationProvider.getApplicationContext<Application>()
        val scope = CoroutineScope(SupervisorJob() + dispatcher)
        try {
            val crypto = SodiumCryptoEngine(LazySodiumJava(SodiumJava()))
            val store = InMemoryVaultMetadataStore()
            val localVault = LocalVaultRepository(
                store = store,
                blobDir = tempFolder.newFolder("acct_blobs"),
                blobProtector = object : BlobProtector {
                    override fun wrap(plaintext: String): String = plaintext
                    override fun unwrap(wrapped: String): String = wrapped
                    override fun destroyAllKeys() {}
                    override fun hardwareBackingDescription(): String = "Test Keystore"
                },
                crypto = crypto,
            )
            val masterPwd = "AliceOffline#2026"
            val filePwd = "file-secret-password-1234"
            val cfgJson = Json.encodeToString(
                ConfigJson.serializer(),
                ConfigJson(file_password = filePwd),
            )
            val cfgCipher = crypto.encryptVerified(cfgJson, masterPwd.toCharArray())
            val manifestJson = Json.encodeToString(
                com.ddastoor.enotesmgr.data.model.VaultManifest.serializer(),
                com.ddastoor.enotesmgr.data.model.VaultManifest(
                    syncedAt = System.currentTimeMillis(),
                    entries = emptyList(),
                ),
            )
            val manifestCipher = crypto.encryptVerified(manifestJson, filePwd.toCharArray())
            store.saveManifest(
                com.ddastoor.enotesmgr.data.local.VaultManifestEntity(
                    id = PRIMARY_ROW_ID,
                    wrappedManifestCipher = manifestCipher,
                    updatedAt = System.currentTimeMillis(),
                ),
            )
            store.saveDeviceMeta(
                DeviceMetaEntity(
                    id = PRIMARY_ROW_ID,
                    accountEmail = "alice.primary@gmail.com",
                    username = "alice",
                    fullName = "Alice Primary",
                    lastSyncAt = System.currentTimeMillis(),
                    ttlDays = 30,
                    maxFileMb = 25,
                    deviceEpoch = 1,
                    failedMasterAttempts = 0,
                    failedTotpAttempts = 0,
                    totpEnabledHint = false,
                    wrappedConfigCipher = cfgCipher,
                    wrappedSettingsCipher = null,
                    biometricWrappedFilePassword = null,
                    biometricIv = null,
                    updatedAt = System.currentTimeMillis(),
                ),
            )

            val container = buildMinimalContainer(appContext, scope, crypto, localVault)
            val vm = VaultViewModel(container)
            // Disable the infinite periodic sync loop so advanceUntilIdle() terminates deterministically.
            vm.periodicSyncIntervalMs = 0L
            vm.graduatedIntegrityEvaluator = { hardBlock ->
                IntegrityChecker.evaluateThreatPolicy(
                    com.ddastoor.enotesmgr.security.ThreatSignals(),
                    hardBlockRootAndUsb = hardBlock,
                )
            }

            val capturedAccounts = mutableListOf<Account?>()
            vm.authManagerAuthorizeOverride = { _, acct ->
                capturedAccounts.add(acct)
                AuthResult.Failed("stop-after-capture")
            }

            // 1. Explicit chosen Account #2 propagates into authorize()
            val chosenBob = Account("bob.second@gmail.com", GoogleDriveAuthManager.GOOGLE_ACCOUNT_TYPE)
            vm.startGoogleSignIn(appContext, chosenBob)
            advanceUntilIdle()
            assertEquals(1, capturedAccounts.size)
            assertEquals("bob.second@gmail.com", capturedAccounts[0]?.name)
            assertEquals("com.google", capturedAccounts[0]?.type)

            // 2. Unlock offline trusted vault for Account #1, then connectAndSyncOnline MUST target Account #1!
            vm.switchToOfflineUnlock()
            advanceUntilIdle()
            vm.unlockWithMasterPassword(masterPwd)
            // Real Argon2id runs on Dispatchers.Default, so poll briefly until unlock finishes
            val deadline = System.currentTimeMillis() + 10_000L
            while (vm.uiState.value.screen != com.ddastoor.enotesmgr.viewmodel.VaultScreen.MAIN &&
                System.currentTimeMillis() < deadline
            ) {
                advanceUntilIdle()
                Thread.sleep(25L)
            }
            assertEquals(
                "Expected offline unlock to reach MAIN, inlineError=${vm.uiState.value.inlineError}",
                com.ddastoor.enotesmgr.viewmodel.VaultScreen.MAIN,
                vm.uiState.value.screen,
            )
            assertEquals(com.ddastoor.enotesmgr.viewmodel.VaultMode.OFFLINE, vm.uiState.value.mode)

            // Any auto-reconnect triggered upon offline unlock while online must also target Account #1
            assertTrue(
                capturedAccounts.drop(1).all {
                    it?.name == "alice.primary@gmail.com" && it.type == "com.google"
                },
            )
            capturedAccounts.clear()

            vm.connectAndSyncOnline(appContext)
            advanceUntilIdle()
            assertEquals(1, capturedAccounts.size)
            assertEquals("alice.primary@gmail.com", capturedAccounts[0]?.name)
            assertEquals("com.google", capturedAccounts[0]?.type)
        } finally {
            scope.cancel()
            Dispatchers.resetMain()
        }
    }

    // -------------------------------------------------------------------------
    // 2. Full-Screen Image Export (`MediaCaptureHelper.buildImageExport`)
    // -------------------------------------------------------------------------

    @Test
    fun mediaCaptureHelper_imageExtensionAndBuildImageExportValidateAndSanitize() {
        assertEquals("jpg", MediaCaptureHelper.imageExtensionForMime("image/jpeg"))
        assertEquals("png", MediaCaptureHelper.imageExtensionForMime("image/png;charset=utf-8"))
        assertEquals("webp", MediaCaptureHelper.imageExtensionForMime("IMAGE/WEBP"))
        assertEquals("gif", MediaCaptureHelper.imageExtensionForMime("image/gif"))
        assertEquals("avif", MediaCaptureHelper.imageExtensionForMime("image/avif"))
        assertEquals("heic", MediaCaptureHelper.imageExtensionForMime("image/heic"))
        assertEquals("img", MediaCaptureHelper.imageExtensionForMime("image/svg+xml"))

        val pngExport = MediaCaptureHelper.buildImageExport(TINY_PNG_DATA_URL, baseName = " Passport/Front:1.jpg ")
        assertNotNull(pngExport)
        assertEquals("Passport_Front_1.png", pngExport!!.fileName)
        assertEquals("image/png", pngExport.mimeType)
        assertTrue(pngExport.bytes.size > 16)

        val jpgExport = MediaCaptureHelper.buildImageExport(TINY_JPEG_DATA_URL, baseName = "   ")
        assertNotNull(jpgExport)
        assertEquals("image.jpg", jpgExport!!.fileName)
        assertEquals("image/jpeg", jpgExport.mimeType)

        // SVG, malformed, and non-data URLs MUST be rejected!
        assertNull(MediaCaptureHelper.buildImageExport(SVG_DATA_URL, baseName = "xss"))
        assertNull(MediaCaptureHelper.buildImageExport("https://evil.example/pic.png", baseName = "remote"))
        assertNull(MediaCaptureHelper.buildImageExport("data:image/png;base64,!!!notbase64!!!", baseName = "bad"))
        assertNull(MediaCaptureHelper.buildImageExport("", baseName = "empty"))
    }

    // -------------------------------------------------------------------------
    // 3. Clipboard HTML/Image Classification (`classifyClipboardHtml`)
    // -------------------------------------------------------------------------

    @Test
    fun classifyClipboardHtml_handlesImageOnlyMixedAndBlocksSvgAndScripts() {
        // 1. Image-only HTML -> ClipboardPayload.ImageDataUrl (no longer dropped!)
        val imgOnly = classifyClipboardHtml("""<img src="$TINY_PNG_DATA_URL" alt="Copied shot">""")
        assertTrue("Expected ImageDataUrl for image-only HTML, got $imgOnly", imgOnly is ClipboardPayload.ImageDataUrl)
        val imgPayload = imgOnly as ClipboardPayload.ImageDataUrl
        assertEquals(TINY_PNG_DATA_URL, imgPayload.dataUrl)
        assertEquals("Copied shot", imgPayload.alt)

        // 2. Mixed text + image HTML -> ClipboardPayload.RichHtml preserving both
        val mixed = classifyClipboardHtml("""<p>Hello <b>world</b></p><img src="$TINY_PNG_DATA_URL" alt="pic">""")
        assertTrue("Expected RichHtml for mixed content, got $mixed", mixed is ClipboardPayload.RichHtml)
        val mixedBlocks = HtmlCodec.parseHtml((mixed as ClipboardPayload.RichHtml).sanitizedHtml).blocks
        assertTrue(mixedBlocks.any { it is NoteBlock.ParagraphBlock })
        assertTrue(mixedBlocks.any { it is NoteBlock.ImageEmbedBlock })

        // 3. SVG-only HTML & script-only HTML MUST be rejected as Empty!
        assertEquals(ClipboardPayload.Empty, classifyClipboardHtml("""<img src="$SVG_DATA_URL">"""))
        assertEquals(ClipboardPayload.Empty, classifyClipboardHtml("""<script>alert(1)</script>"""))
        assertEquals(ClipboardPayload.Empty, classifyClipboardHtml("   "))
    }

    // -------------------------------------------------------------------------
    // 4. Inline Editor Segment Partitioning, Cursor-Splitting & Lossless Reassembly
    // -------------------------------------------------------------------------

    @Test
    fun editorSegments_partitionSpliceRemoveAndCursorMappingAreLossless() {
        // 1. Pure-text note stays a single TextSegment
        val pureTextBlocks = listOf(
            NoteBlock.ParagraphBlock(id = "p1", segments = listOf(StyledSegment("Hello world", bold = true))),
        )
        val pureSegs = partitionBlocksToEditorSegments(pureTextBlocks)
        assertEquals(1, pureSegs.size)
        assertTrue(pureSegs[0] is EditorSegment.TextSegment)

        // 2. Splicing an inline image mid-sentence splits "Hello world" at offset 5 preserving bold span on BOTH sides!
        val (spliced, nextActive) = spliceMediaIntoEditorSegments(
            segments = pureSegs,
            activeSegmentIndex = 0,
            selStart = 5,
            selEnd = 5,
            mediaToInsert = listOf(
                EditorSegment.ImageSegment(id = "img-1", dataUrl = TINY_PNG_DATA_URL, alt = "Mid photo"),
            ),
        )
        assertEquals(3, spliced.size)
        assertEquals(2, nextActive)
        val beforeSeg = spliced[0] as EditorSegment.TextSegment
        val imgSeg = spliced[1] as EditorSegment.ImageSegment
        val afterSeg = spliced[2] as EditorSegment.TextSegment
        assertEquals("Hello", beforeSeg.spanDoc.text)
        assertEquals(listOf(RichSpan(0, 5, InlineFormat(bold = true))), beforeSeg.spanDoc.spans)
        assertEquals("img-1", imgSeg.id)
        assertEquals(" world", afterSeg.spanDoc.text)
        assertEquals(listOf(RichSpan(0, 6, InlineFormat(bold = true))), afterSeg.spanDoc.spans)

        // 3. Reassembling back to NoteBlocks preserves exact [Paragraph, Image, Paragraph] order with ZERO phantom blocks
        val roundTripBlocks = editorSegmentsToBlocks(spliced)
        assertEquals(3, roundTripBlocks.size)
        assertTrue(roundTripBlocks[0] is NoteBlock.ParagraphBlock)
        assertTrue(roundTripBlocks[1] is NoteBlock.ImageEmbedBlock)
        assertTrue(roundTripBlocks[2] is NoteBlock.ParagraphBlock)

        // 4. Image-only note creates [Text(""), Image, Text("")] for tapping above/below,
        //    yet editorSegmentsToBlocks produces ONLY [ImageEmbedBlock] (zero phantom empty blocks!)
        val imgOnlySegs = partitionBlocksToEditorSegments(
            listOf(NoteBlock.ImageEmbedBlock(id = "img-solo", dataUrl = TINY_PNG_DATA_URL, alt = "Solo")),
        )
        assertEquals(3, imgOnlySegs.size)
        val imgOnlyReassembled = editorSegmentsToBlocks(imgOnlySegs)
        assertEquals(1, imgOnlyReassembled.size)
        assertTrue(imgOnlyReassembled[0] is NoteBlock.ImageEmbedBlock)

        // 5. Block-cursor mapping across segments + bullet prefix compensation
        assertEquals(2 to 3, computeBlockCursorForSegment(spliced, activeSegmentIndex = 2, cursorOffsetInSegment = 3))
        val bulletBlocks = listOf(
            NoteBlock.BulletBlock(id = "b1", segments = listOf(StyledSegment("Item"))),
        )
        val bulletSegs = partitionBlocksToEditorSegments(bulletBlocks)
        // "• Item": cursor at index 4 (after "It") -> block 0, char 2 inside BulletBlock segments
        assertEquals(0 to 2, computeBlockCursorForSegment(bulletSegs, activeSegmentIndex = 0, cursorOffsetInSegment = 4))

        // 6. Mixed rich HTML + image splice places image inline right at cursor
        val mixedInsertBlocks = listOf(
            NoteBlock.ParagraphBlock(id = "p-in", segments = listOf(StyledSegment("Caption"))),
            NoteBlock.ImageEmbedBlock(id = "img-2", dataUrl = TINY_JPEG_DATA_URL, alt = "Second"),
        )
        val (afterMixed, mixedFocus) = spliceBlocksIntoEditorSegments(
            segments = spliced,
            activeSegmentIndex = 2,
            selStart = 6,
            selEnd = 6,
            insertedBlocks = mixedInsertBlocks,
        )
        assertEquals(5, afterMixed.size)
        assertEquals(4, mixedFocus)
        assertEquals(2, editorSegmentsToBlocks(afterMixed).filterIsInstance<NoteBlock.ImageEmbedBlock>().size)

        // 7. Removing img-1 coalesces "Hello" and " world" cleanly back together
        val (afterRemove, removeFocus) = removeMediaFromEditorSegments(spliced, "img-1")
        assertEquals(1, afterRemove.size)
        assertEquals(0, removeFocus)
        val mergedText = (afterRemove[0] as EditorSegment.TextSegment).spanDoc
        assertEquals("Hello\n world", mergedText.text)
        assertEquals(2, RichTextSpanCodec.spanDocumentToBlocks(mergedText).size)
    }

    // -------------------------------------------------------------------------
    // 5. Standardized 3-Option Unlock Method Labels & Autofill Strict Biometrics Policy
    // -------------------------------------------------------------------------

    @Test
    fun unlockMode_standardizedDisplayLabelsAndStrictBiometricsAutofillPolicy() {
        assertEquals("Master Password Only", VaultUnlockMode.MASTER_PASSWORD_ONLY.displayLabel)
        assertEquals("Biometrics Only", VaultUnlockMode.BIOMETRICS.displayLabel)
        assertEquals("Master Password + Biometrics", VaultUnlockMode.MASTER_AND_BIOMETRICS.displayLabel)

        val bioPlan = AutofillUnlockPolicy.resolve(
            configuredMode = VaultUnlockMode.BIOMETRICS,
            hasHardwareBiometrics = true,
            hasWrappedBiometricBlob = true,
            hasKeystoreBiometricKey = true,
            isLockedOut = false,
            cooldownRemainingMs = 0L,
        )
        assertFalse(bioPlan.showMasterPasswordInput)
        assertEquals("Unlock with Biometrics", bioPlan.primaryButtonLabel)

        val masterPlan = AutofillUnlockPolicy.resolve(
            configuredMode = VaultUnlockMode.MASTER_PASSWORD_ONLY,
            hasHardwareBiometrics = true,
            hasWrappedBiometricBlob = true,
            hasKeystoreBiometricKey = true,
            isLockedOut = false,
            cooldownRemainingMs = 0L,
        )
        assertTrue(masterPlan.showMasterPasswordInput)
        assertEquals("Unlock", masterPlan.primaryButtonLabel)

        val bothPlan = AutofillUnlockPolicy.resolve(
            configuredMode = VaultUnlockMode.MASTER_AND_BIOMETRICS,
            hasHardwareBiometrics = true,
            hasWrappedBiometricBlob = true,
            hasKeystoreBiometricKey = true,
            isLockedOut = false,
            cooldownRemainingMs = 0L,
        )
        assertTrue(bothPlan.showMasterPasswordInput)
        assertEquals("Continue to Biometrics", bothPlan.primaryButtonLabel)
    }

    // ---- Minimal reflective AppContainer helper for Robolectric VaultViewModel tests ----

    private fun buildMinimalContainer(
        appContext: Application,
        scope: CoroutineScope,
        crypto: SodiumCryptoEngine,
        localVault: LocalVaultRepository,
    ): AppContainer {
        val unsafeCls = Class.forName("sun.misc.Unsafe")
        val unsafeField = unsafeCls.getDeclaredField("theUnsafe").apply { isAccessible = true }
        val unsafe = unsafeField.get(null)!!
        val allocate = unsafeCls.getMethod("allocateInstance", Class::class.java)

        fun <T> alloc(cls: Class<T>): T {
            @Suppress("UNCHECKED_CAST")
            return allocate.invoke(unsafe, cls) as T
        }

        fun setField(target: Any, name: String, value: Any?) {
            val f = target.javaClass.getDeclaredField(name)
            f.isAccessible = true
            f.set(target, value)
        }

        val onlineFlow = MutableStateFlow(true)
        val networkMonitor = alloc(NetworkMonitor::class.java)
        setField(networkMonitor, "_isOnline", onlineFlow)
        setField(networkMonitor, "isOnline", onlineFlow.asStateFlow())

        val c = alloc(AppContainer::class.java)
        setField(c, "appContext", appContext)
        setField(c, "appScope", scope)
        setField(c, "cryptoEngine", crypto)
        setField(c, "keystoreManager", AndroidKeystoreManager())
        setField(c, "driveApiClient", DriveApiClient())
        setField(c, "googleDriveAuthManager", GoogleDriveAuthManager())
        setField(c, "localVaultRepository", localVault)
        setField(c, "clipboardManager", SecureClipboardManager(appContext, scope))
        setField(c, "networkMonitor", networkMonitor)
        setField(c, "integrityChecker", IntegrityChecker)
        setField(c, "screenProtectionMonitor", ScreenProtectionMonitor(appContext = null))
        setField(c, "autofillSessionBridge", com.ddastoor.enotesmgr.autofill.AutofillSessionBridge())
        setField(
            c,
            "sessionSecurity",
            SessionSecurityController(scope = scope, onLockVault = {}, onRelockSensitiveNote = {}),
        )
        return c
    }
}
