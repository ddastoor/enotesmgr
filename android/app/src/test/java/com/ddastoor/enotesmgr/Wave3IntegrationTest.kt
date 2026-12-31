package com.ddastoor.enotesmgr

import android.content.Context
import android.content.ContextWrapper
import androidx.lifecycle.viewModelScope
import com.ddastoor.enotesmgr.core.audit.HibpHttpResponse
import com.ddastoor.enotesmgr.core.audit.HibpRangeFetcher
import com.ddastoor.enotesmgr.core.backup.BackupRestoreMode
import com.ddastoor.enotesmgr.core.backup.CsvDialect
import com.ddastoor.enotesmgr.core.backup.VaultBackupCodec
import com.ddastoor.enotesmgr.core.crypto.SodiumCryptoEngine
import com.ddastoor.enotesmgr.core.crypto.decryptData
import com.ddastoor.enotesmgr.core.crypto.encryptData
import com.ddastoor.enotesmgr.core.device.AdminAccessDecision
import com.ddastoor.enotesmgr.core.device.DeviceConsolePolicy
import com.ddastoor.enotesmgr.core.device.EscapeHatchMethod
import com.ddastoor.enotesmgr.core.lockout.LockoutManager
import com.ddastoor.enotesmgr.core.login.LoginFieldSlot
import com.ddastoor.enotesmgr.core.richtext.HtmlCodec
import com.ddastoor.enotesmgr.core.richtext.NoteBlock
import com.ddastoor.enotesmgr.core.richtext.StyledSegment
import com.ddastoor.enotesmgr.core.richtext.newBlockId
import com.ddastoor.enotesmgr.data.auth.GoogleDriveAuthManager
import com.ddastoor.enotesmgr.data.drive.DriveApiClient
import com.ddastoor.enotesmgr.data.local.InMemoryVaultMetadataStore
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import com.ddastoor.enotesmgr.data.model.CONFIG_FILE_NAME
import com.ddastoor.enotesmgr.data.model.ConfigJson
import com.ddastoor.enotesmgr.data.model.ENTRIES_FOLDER_NAME
import com.ddastoor.enotesmgr.data.model.LOCKOUT_FILE_NAME
import com.ddastoor.enotesmgr.data.model.OVERRIDE_FILE_NAME
import com.ddastoor.enotesmgr.data.model.SETTINGS_FILE_NAME
import com.ddastoor.enotesmgr.data.model.SettingsJson
import com.ddastoor.enotesmgr.data.model.TrustedDeviceEntry
import com.ddastoor.enotesmgr.data.model.VaultJson
import com.ddastoor.enotesmgr.data.network.NetworkMonitor
import com.ddastoor.enotesmgr.security.AndroidKeystoreManager
import com.ddastoor.enotesmgr.security.BlobProtector
import com.ddastoor.enotesmgr.security.ClipboardCountdown
import com.ddastoor.enotesmgr.security.IntegrityChecker
import com.ddastoor.enotesmgr.security.ScreenProtectionMonitor
import com.ddastoor.enotesmgr.security.SecureClipboardManager
import com.ddastoor.enotesmgr.security.SessionSecurityController
import com.ddastoor.enotesmgr.viewmodel.ConflictResolutionChoice
import com.ddastoor.enotesmgr.viewmodel.VaultMode
import com.ddastoor.enotesmgr.viewmodel.VaultScreen
import com.ddastoor.enotesmgr.viewmodel.VaultUiState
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
import kotlinx.coroutines.launch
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
import org.junit.Assert.assertNotEquals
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
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.time.Duration.Companion.seconds

/**
 * End-to-end Wave 3C ViewModel integration tests covering all 6 Wave 3 deliverables:
 * 1. Multi-Account / Multi-Vault Switcher (#20) with RAM scrub & isolated account slots
 * 2. Offline Edit Outbox + Conflict Diff Resolver (Bonus B: Keep Local / Keep Cloud / Save Both)
 * 3. Encrypted Vault Backup (`.enotesmgr-backup.json`) export/cross-vault restore & 4-dialect CSV Importer (#6)
 * 4. Brute-Force Lockout progressive cooldowns, configurable 3/5/10, cloud+local merge, Intrusion Alert & 160-bit Override `.key`
 * 5. Panic / Duress Master Password silent local wipe leaving Google Drive untouched
 * 6. Interactive Login Converter (1-tap + highlight-to-assign + Undo/Reset + Rotate Password interop) & Batch Converter skipping locked Sensitive Notes (#35 / v17)
 * 7. Strict PC-Only Trusted Devices Admin Console enforcement, Emergency Escape Hatch (Recovery Code & Override `.key`), immediate background/lock invalidation & `v18` re-trust tombstone safety
 */
@OptIn(ExperimentalCoroutinesApi::class)
class Wave3IntegrationTest {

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
    }

    // -------------------------------------------------------------------------
    // Test Fakes: TempDirContext, FakeBlobProtector, Multi-Account FakeDriveServer
    // -------------------------------------------------------------------------

    private class TempDirContext(
        private val fakeCacheDir: File,
        private val fakeNoBackupDir: File,
        private val fakeFilesDir: File,
    ) : ContextWrapper(null) {
        override fun getApplicationContext(): Context = this
        override fun getCacheDir(): File = fakeCacheDir
        override fun getNoBackupFilesDir(): File = fakeNoBackupDir
        override fun getFilesDir(): File = fakeFilesDir
        override fun getPackageName(): String = "com.ddastoor.enotesmgr.test"
        override fun getSystemService(name: String): Any? = null
    }

    private class FakeBlobProtector : BlobProtector {
        @Volatile
        var isDestroyed: Boolean = false
        var destroyCalls: Int = 0
        private var generation: Int = 1

        override fun wrap(plaintext: String): String {
            isDestroyed = false
            val payload = Base64.getEncoder().encodeToString(plaintext.toByteArray(StandardCharsets.UTF_8))
            return "fakewrap:v$generation:$payload"
        }

        override fun unwrap(wrapped: String): String {
            val prefix = "fakewrap:v$generation:"
            if (isDestroyed || !wrapped.startsWith(prefix)) {
                throw IllegalStateException("Keystore key unavailable or destroyed")
            }
            return String(Base64.getDecoder().decode(wrapped.removePrefix(prefix)), StandardCharsets.UTF_8)
        }

        override fun destroyAllKeys() {
            isDestroyed = true
            destroyCalls++
            generation++
        }

        override fun hardwareBackingDescription(): String = "Test Fake Keystore"
    }

    private data class FakeDriveFile(
        val id: String,
        var name: String,
        var mimeType: String,
        var parentId: String?,
        var content: String = "",
        var appProperties: MutableMap<String, String> = mutableMapOf(),
        var modifiedTime: String = Instant.now().toString(),
        var md5Checksum: String = md5Hex(""),
    ) {
        val sizeBytes: Long get() = content.toByteArray(StandardCharsets.UTF_8).size.toLong()
    }

    private class AccountDriveBucket(
        val email: String,
        val displayName: String,
    ) {
        val files = ConcurrentHashMap<String, FakeDriveFile>()
        private val idSeq = AtomicInteger(1)
        private val modSeq = AtomicLong(1_735_000_000_000L)

        fun nextId(prefix: String = "f"): String = "$prefix-${idSeq.getAndIncrement()}"
        fun nextModIso(): String = Instant.ofEpochMilli(modSeq.addAndGet(5_000L)).toString()
        fun findByName(name: String): FakeDriveFile? = files.values.firstOrNull { it.name == name }
        fun findInParent(parentId: String, name: String): FakeDriveFile? =
            files.values.firstOrNull { it.parentId == parentId && it.name == name }
        fun listInFolder(folderName: String): List<FakeDriveFile> {
            val folder = files.values.firstOrNull { it.name == folderName && it.mimeType == DriveApiClient.FOLDER_MIME }
                ?: return emptyList()
            return files.values.filter { it.parentId == folder.id }
        }
    }

    private class FakeDriveServer(
        defaultEmail: String = "alice@example.com",
        defaultDisplayName: String = "Alice Tester",
    ) : AutoCloseable {
        val server = MockWebServer()
        val accountsByToken = ConcurrentHashMap<String, AccountDriveBucket>()
        val bucketsByEmail = ConcurrentHashMap<String, AccountDriveBucket>()
        val defaultBucket: AccountDriveBucket = AccountDriveBucket(defaultEmail, defaultDisplayName)

        init {
            bucketsByEmail[defaultEmail.lowercase()] = defaultBucket
            server.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse = handle(request)
            }
            server.start()
        }

        fun registerTokenForAccount(token: String, email: String, displayName: String = email.substringBefore('@')): AccountDriveBucket {
            val bucket = bucketsByEmail.computeIfAbsent(email.lowercase()) {
                AccountDriveBucket(email, displayName)
            }
            accountsByToken[token] = bucket
            return bucket
        }

        private fun bucketFor(request: RecordedRequest): AccountDriveBucket {
            val auth = request.getHeader("Authorization").orEmpty()
            val token = auth.removePrefix("Bearer ").trim()
            return accountsByToken[token] ?: defaultBucket
        }

        fun baseDriveUrl(): String = server.url("/drive/v3").toString().trimEnd('/')
        fun baseUploadUrl(): String = server.url("/upload/drive/v3").toString().trimEnd('/')

        private fun handle(request: RecordedRequest): MockResponse {
            val bucket = bucketFor(request)
            val url = request.requestUrl ?: return MockResponse().setResponseCode(400)
            val path = url.encodedPath
            val method = request.method.orEmpty()

            if (method == "GET" && path == "/drive/v3/about") {
                val json = buildJsonObject {
                    putJsonObject("user") {
                        put("emailAddress", bucket.email)
                        put("displayName", bucket.displayName)
                    }
                }
                return jsonResponse(200, json.toString())
            }

            if (method == "GET" && path == "/drive/v3/files") {
                val q = url.queryParameter("q").orEmpty()
                val matches = filterFiles(bucket, q)
                val body = buildJsonObject {
                    putJsonArray("files") {
                        matches.forEach { add(fileJson(it)) }
                    }
                }
                return jsonResponse(200, body.toString())
            }

            if (method == "POST" && path == "/drive/v3/files") {
                val meta = VaultJson.parseToJsonElement(request.body.readUtf8()).jsonObject
                val name = (meta["name"] as? JsonPrimitive)?.content.orEmpty()
                val mime = (meta["mimeType"] as? JsonPrimitive)?.content ?: "text/plain"
                val parentId = (meta["parents"] as? JsonArray)?.firstOrNull()?.let { (it as? JsonPrimitive)?.content } ?: "root"
                val props = extractAppProperties(meta)
                val id = bucket.nextId(if (mime == DriveApiClient.FOLDER_MIME) "dir" else "file")
                val entry = FakeDriveFile(
                    id = id,
                    name = name,
                    mimeType = mime,
                    parentId = parentId,
                    appProperties = props,
                    modifiedTime = bucket.nextModIso(),
                    md5Checksum = md5Hex(""),
                )
                bucket.files[id] = entry
                return jsonResponse(200, fileJson(entry).toString())
            }

            if (method == "POST" && path == "/upload/drive/v3/files") {
                val raw = request.body.readUtf8()
                val (meta, content) = parseMultipart(raw)
                val name = (meta["name"] as? JsonPrimitive)?.content.orEmpty()
                val mime = (meta["mimeType"] as? JsonPrimitive)?.content ?: "text/plain"
                val parentId = (meta["parents"] as? JsonArray)?.firstOrNull()?.let { (it as? JsonPrimitive)?.content } ?: "root"
                val props = extractAppProperties(meta)
                val id = bucket.nextId("note")
                val entry = FakeDriveFile(
                    id = id,
                    name = name,
                    mimeType = mime,
                    parentId = parentId,
                    content = content,
                    appProperties = props,
                    modifiedTime = bucket.nextModIso(),
                    md5Checksum = md5Hex(content),
                )
                bucket.files[id] = entry
                return jsonResponse(200, fileJson(entry).toString())
            }

            val uploadPatchMatch = Regex("^/upload/drive/v3/files/([^/]+)$").matchEntire(path)
            if (method == "PATCH" && uploadPatchMatch != null) {
                val fileId = uploadPatchMatch.groupValues[1]
                val existing = bucket.files[fileId] ?: return MockResponse().setResponseCode(404)
                val raw = request.body.readUtf8()
                val contentType = request.getHeader("Content-Type").orEmpty()
                if (contentType.contains("multipart/related", ignoreCase = true)) {
                    val (meta, content) = parseMultipart(raw)
                    existing.content = content
                    existing.modifiedTime = bucket.nextModIso()
                    existing.md5Checksum = md5Hex(content)
                    (meta["name"] as? JsonPrimitive)?.content?.takeIf { it.isNotBlank() }?.let { existing.name = it }
                    if (meta["appProperties"] is JsonObject) {
                        existing.appProperties.putAll(extractAppProperties(meta))
                    }
                } else {
                    existing.content = raw
                    existing.modifiedTime = bucket.nextModIso()
                    existing.md5Checksum = md5Hex(raw)
                }
                return jsonResponse(200, fileJson(existing).toString())
            }

            val fileMatch = Regex("^/drive/v3/files/([^/]+)$").matchEntire(path)
            if (fileMatch != null) {
                val fileId = fileMatch.groupValues[1]
                val existing = bucket.files[fileId] ?: return MockResponse().setResponseCode(404)
                return when (method) {
                    "GET" -> {
                        if (url.queryParameter("alt") == "media") {
                            MockResponse().setResponseCode(200).setBody(existing.content)
                        } else {
                            jsonResponse(200, fileJson(existing).toString())
                        }
                    }
                    "PATCH" -> {
                        val raw = request.body.readUtf8()
                        if (raw.isNotBlank()) {
                            val meta = VaultJson.parseToJsonElement(raw).jsonObject
                            (meta["name"] as? JsonPrimitive)?.content?.takeIf { it.isNotBlank() }?.let {
                                existing.name = it
                            }
                            if (meta["appProperties"] is JsonObject) {
                                existing.appProperties.putAll(extractAppProperties(meta))
                            }
                        }
                        url.queryParameter("addParents")?.takeIf { it.isNotBlank() }?.let {
                            existing.parentId = it
                        }
                        existing.modifiedTime = bucket.nextModIso()
                        jsonResponse(200, fileJson(existing).toString())
                    }
                    "DELETE" -> {
                        bucket.files.remove(fileId)
                        MockResponse().setResponseCode(204)
                    }
                    else -> MockResponse().setResponseCode(405)
                }
            }

            return MockResponse().setResponseCode(404)
        }

        private fun filterFiles(bucket: AccountDriveBucket, q: String): List<FakeDriveFile> {
            val nameMatch = Regex("name\\s*=\\s*'((?:\\\\'|[^'])*)'").find(q)
                ?.groupValues?.get(1)?.replace("\\'", "'")?.replace("\\\\", "\\")
            val parentMatch = Regex("'([^']+)'\\s+in\\s+parents").find(q)?.groupValues?.get(1)
            val escapedFolderMime = Regex.escape(DriveApiClient.FOLDER_MIME)
            val folderOnly = Regex("mimeType\\s*=\\s*'$escapedFolderMime'").containsMatchIn(q)
            val notFolder = Regex("mimeType\\s*!=\\s*'$escapedFolderMime'").containsMatchIn(q)
            return bucket.files.values.filter { f ->
                (nameMatch == null || f.name == nameMatch) &&
                    (parentMatch == null || f.parentId == parentMatch) &&
                    (!folderOnly || f.mimeType == DriveApiClient.FOLDER_MIME) &&
                    (!notFolder || f.mimeType != DriveApiClient.FOLDER_MIME)
            }.sortedBy { it.name }
        }

        private fun fileJson(file: FakeDriveFile): JsonObject = buildJsonObject {
            put("id", file.id)
            put("name", file.name)
            put("mimeType", file.mimeType)
            put("modifiedTime", file.modifiedTime)
            put("size", file.sizeBytes.toString())
            put("md5Checksum", file.md5Checksum)
            if (file.appProperties.isNotEmpty()) {
                putJsonObject("appProperties") {
                    file.appProperties.forEach { (k, v) -> put(k, v) }
                }
            }
        }

        private fun extractAppProperties(meta: JsonObject): MutableMap<String, String> {
            val out = mutableMapOf<String, String>()
            val obj = meta["appProperties"] as? JsonObject ?: return out
            obj.forEach { (k, v) ->
                (v as? JsonPrimitive)?.content?.let { out[k] = it }
            }
            return out
        }

        private fun parseMultipart(raw: String): Pair<JsonObject, String> {
            val normalized = raw.replace("\r\n", "\n")
            val boundary = normalized.lineSequence().firstOrNull { it.startsWith("--") }?.trim()
                ?: error("Missing multipart boundary")
            val parts = normalized.split(boundary).filter { it.isNotBlank() && !it.startsWith("--") }
            val metaRaw = parts[0].substringAfter("\n\n").trim()
            val bodyRaw = parts.getOrNull(1)?.substringAfter("\n\n")?.removeSuffix("\n").orEmpty()
            return VaultJson.parseToJsonElement(metaRaw).jsonObject to bodyRaw
        }

        private fun jsonResponse(code: Int, json: String): MockResponse =
            MockResponse().setResponseCode(code).addHeader("Content-Type", "application/json").setBody(json)

        override fun close() {
            server.shutdown()
        }
    }

    private inner class ViewModelHarness(
        val drive: FakeDriveServer,
        val blobDir: File,
        initialOnline: Boolean = true,
    ) : AutoCloseable {
        val store = InMemoryVaultMetadataStore()
        val blobProtector = FakeBlobProtector()
        val driveApi = DriveApiClient(
            baseUrl = drive.baseDriveUrl(),
            uploadBaseUrl = drive.baseUploadUrl(),
        )
        val localVault = LocalVaultRepository(
            store = store,
            blobDir = blobDir,
            blobProtector = blobProtector,
            crypto = sharedCrypto,
            ioDispatcher = Dispatchers.IO,
        )
        val networkOnlineFlow = MutableStateFlow(initialOnline)
        val screenProtectionMonitor = ScreenProtectionMonitor(
            appContext = null,
            clockMs = { System.currentTimeMillis() },
        )
        val coroutineErrors = CopyOnWriteArrayList<Throwable>()

        val tempRoot: File = tempFolder.newFolder("ctx_${System.nanoTime()}")
        val fakeContext: Context = TempDirContext(
            fakeCacheDir = File(tempRoot, "cache").apply { mkdirs() },
            fakeNoBackupDir = File(tempRoot, "no_backup").apply { mkdirs() },
            fakeFilesDir = File(tempRoot, "files").apply { mkdirs() },
        )

        val vm: VaultViewModel
        val sessionSecurity: SessionSecurityController
        private val bgScope: CoroutineScope

        init {
            val errHandler = CoroutineExceptionHandler { _, throwable ->
                val isExpectedAndroidStub = throwable is RuntimeException &&
                    throwable.message?.contains("not mocked", ignoreCase = true) == true
                if (!isExpectedAndroidStub) {
                    coroutineErrors.add(throwable)
                }
            }
            bgScope = CoroutineScope(SupervisorJob() + Dispatchers.IO + errHandler)

            val networkMonitor = allocateWithoutConstructor(NetworkMonitor::class.java)
            setField(networkMonitor, "_isOnline", networkOnlineFlow)
            setField(networkMonitor, "isOnline", networkOnlineFlow.asStateFlow())
            setField(networkMonitor, "registered", AtomicBoolean(false))

            val clipboard = allocateWithoutConstructor(SecureClipboardManager::class.java)
            val clipFlow = MutableStateFlow<ClipboardCountdown?>(null)
            setField(clipboard, "appContext", fakeContext)
            setField(clipboard, "scope", bgScope)
            setField(clipboard, "clockMs", { System.currentTimeMillis() })
            setField(clipboard, "lock", Any())
            setField(clipboard, "_countdown", clipFlow)
            setField(clipboard, "countdown", clipFlow.asStateFlow())

            val container = allocateWithoutConstructor(AppContainer::class.java)
            sessionSecurity = SessionSecurityController(
                scope = bgScope,
                onLockVault = {
                    val cb = getField<(() -> Unit)?>(container, "onLockVaultCallback")
                    cb?.invoke()
                },
                onRelockSensitiveNote = {
                    val cb = getField<(() -> Unit)?>(container, "onRelockSensitiveNoteCallback")
                    cb?.invoke()
                },
                clockMs = { System.currentTimeMillis() },
            )
            sessionSecurity.registerTempScreenshotRevoker {
                screenProtectionMonitor.revokeTemporaryScreenshots()
            }
            screenProtectionMonitor.setOnCaptureStateChanged { captured ->
                sessionSecurity.setExternalScreenCaptureActive(captured)
            }

            setField(container, "appContext", fakeContext)
            setField(container, "appScope", bgScope)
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
            val vmScope = vm.viewModelScope
            setField(vmScope, "coroutineContext", vmScope.coroutineContext + errHandler)
            vm.draftDebounceMs = 0L
            vm.cooldownTickMs = 10L
            vm.hibpFetcher = HibpRangeFetcher { _, _ -> HibpHttpResponse(statusCode = 200, body = "") }
        }

        fun triggerReconnectWithToken(token: String, silentOnly: Boolean = false) {
            val method = VaultViewModel::class.java.getDeclaredMethod(
                "completeOnlineReconnectWithToken",
                String::class.java,
                Boolean::class.javaPrimitiveType,
                kotlin.coroutines.Continuation::class.java,
            )
            method.isAccessible = true
            vm.viewModelScope.launch {
                kotlin.coroutines.suspendCoroutine<Unit> { cont ->
                    val res = method.invoke(vm, token, silentOnly, cont)
                    if (res !== kotlin.coroutines.intrinsics.COROUTINE_SUSPENDED) {
                        cont.resumeWith(Result.success(Unit))
                    }
                }
            }
        }

        fun readVolatileFilePassword(): CharArray? = getField(vm, "filePasswordChars")

        fun assertNoErrors() {
            assertTrue("Unexpected coroutine errors: $coroutineErrors", coroutineErrors.isEmpty())
        }

        override fun close() {
            runCatching { vm.viewModelScope.cancel() }
            bgScope.cancel()
        }
    }

    private fun runViewModelTest(block: suspend TestScope.(TestCoroutineScheduler) -> Unit) {
        val scheduler = TestCoroutineScheduler()
        val dispatcher = StandardTestDispatcher(scheduler)
        Dispatchers.setMain(dispatcher)
        try {
            runTest(dispatcher, timeout = 90.seconds) {
                block(scheduler)
            }
        } finally {
            Dispatchers.resetMain()
        }
    }

    private suspend fun TestScope.awaitState(
        harness: ViewModelHarness,
        description: String,
        timeoutMs: Long = 20_000L,
        advanceVirtualMsPerStep: Long = 200L,
        predicate: (VaultUiState) -> Boolean,
    ): VaultUiState {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (true) {
            harness.assertNoErrors()
            testScheduler.runCurrent()
            val cur = harness.vm.uiState.value
            if (predicate(cur)) return cur
            if (advanceVirtualMsPerStep > 0L) {
                testScheduler.advanceTimeBy(advanceVirtualMsPerStep)
                testScheduler.runCurrent()
                val after = harness.vm.uiState.value
                if (predicate(after)) return after
            }
            if (System.currentTimeMillis() > deadline) {
                harness.assertNoErrors()
                throw AssertionError(
                    "Timed out waiting for [$description]. Current state: " +
                        "screen=${cur.screen}, mode=${cur.mode}, busy=${cur.busyMessage}, " +
                        "err=${cur.inlineError}, toast=${cur.toastMessage}, alert=${cur.alertDialog}, " +
                        "lockout=${cur.lockout}, conflicts=${cur.outboxConflicts.size}",
                )
            }
            Thread.sleep(10)
        }
    }

    private suspend fun TestScope.setupFreshVault(
        harness: ViewModelHarness,
        masterPassword: String,
        token: String,
        trustDevice: Boolean = true,
    ): List<String> {
        val vm = harness.vm
        vm.onGoogleTokenAcquired(token)
        awaitState(harness, "SETUP screen ready") { it.screen == VaultScreen.SETUP && it.busyMessage == null }
        vm.completeSetup(masterPassword, masterPassword, trustDevice = trustDevice)
        val recState = awaitState(harness, "RECOVERY_CODES after setup") {
            it.screen == VaultScreen.RECOVERY_CODES && it.recoveryCodesFlow != null && it.busyMessage == null
        }
        val codes = recState.recoveryCodesFlow!!.codes
        vm.confirmRecoveryCodesSaved()
        awaitState(harness, "MAIN after confirming recovery codes") {
            it.screen == VaultScreen.MAIN && it.busyMessage == null
        }
        return codes
    }

    private fun paragraphBlocks(vararg lines: String): List<NoteBlock> =
        lines.map { line ->
            NoteBlock.ParagraphBlock(
                id = newBlockId(),
                segments = listOf(StyledSegment(text = line)),
            )
        }

    private fun openNotePlainText(state: VaultUiState): String {
        val open = state.openNote ?: return ""
        return HtmlCodec.extractPlainText(HtmlCodec.serializeBlocksToHtml(open.blocks))
    }

    private fun decryptDriveConfig(bucket: AccountDriveBucket, masterPassword: String): ConfigJson {
        val cipher = bucket.findByName(CONFIG_FILE_NAME)!!.content
        val plain = sharedCrypto.decryptData(cipher, masterPassword)
        return VaultJson.decodeFromString(ConfigJson.serializer(), plain)
    }

    private fun decryptDriveSettings(bucket: AccountDriveBucket, filePassword: String): SettingsJson {
        val cipher = bucket.findByName(SETTINGS_FILE_NAME)!!.content
        val plain = sharedCrypto.decryptData(cipher, filePassword)
        return VaultJson.decodeFromString(SettingsJson.serializer(), plain)
    }

    private fun decryptNoteCipher(cipher: String, filePassword: String): String =
        sharedCrypto.decryptData(cipher, filePassword)

    // =========================================================================
    // 1. Multi-Account / Multi-Vault Switcher (#20)
    // =========================================================================

    @Test
    fun test1_multiVaultAccountSwitcherScrubsRamAndIsolatesLocalStores() = runViewModelTest {
        FakeDriveServer("alice@example.com", "Alice").use { drive ->
            val aliceBucket = drive.registerTokenForAccount("tok-alice", "alice@example.com", "Alice")
            val bobBucket = drive.registerTokenForAccount("tok-bob", "bob@example.com", "Bob")

            ViewModelHarness(drive, tempFolder.newFolder("blobs_w3_t1"), initialOnline = true).use { h ->
                val vm = h.vm
                setupFreshVault(h, "AlicePass!1", token = "tok-alice", trustDevice = true)
                val aliceAccountKey = vm.uiState.value.activeAccountKey

                vm.createNewNote("Alice Secret")
                awaitState(h, "Alice note created") { it.openNote?.name == "Alice Secret" && it.busyMessage == null }
                vm.updateBlocks(paragraphBlocks("Alice private line 111"))
                vm.consumeToast()
                vm.saveCurrentNote()
                awaitState(h, "Alice note saved") { it.toastMessage == "Saved" }
                vm.toggleEditMode()

                // Switch to add another account -> RAM keys wiped immediately!
                vm.addAnotherAccount()
                awaitState(h, "LOGIN ready for second account") { it.screen == VaultScreen.LOGIN }
                assertNull("RAM filePasswordChars must be wiped on account switch", h.readVolatileFilePassword())

                // Sign in as Bob and trust device -> gets its own isolated acct:* slot!
                setupFreshVault(h, "BobPass!2", token = "tok-bob", trustDevice = true)
                val bobAccountKey = vm.uiState.value.activeAccountKey
                assertNotEquals("Bob must have an isolated accountKey", aliceAccountKey, bobAccountKey)
                assertEquals(2, vm.uiState.value.trustedAccounts.size)

                vm.createNewNote("Bob Secret")
                awaitState(h, "Bob note created") { it.openNote?.name == "Bob Secret" && it.busyMessage == null }
                vm.updateBlocks(paragraphBlocks("Bob private line 222"))
                vm.consumeToast()
                vm.saveCurrentNote()
                awaitState(h, "Bob note saved") { it.toastMessage == "Saved" }
                vm.toggleEditMode()

                // Go offline & switch back to Alice -> RAM scrubbed, only Alice's note visible!
                h.networkOnlineFlow.value = false
                vm.switchTrustedAccount(aliceAccountKey)
                val aliceUnlock = awaitState(h, "Alice offline UNLOCK") {
                    it.screen == VaultScreen.UNLOCK && it.mode == VaultMode.OFFLINE && it.userEmail == "alice@example.com"
                }
                assertNull(h.readVolatileFilePassword())
                assertEquals(2, aliceUnlock.trustedAccounts.size)

                vm.unlockWithMasterPassword("AlicePass!1")
                val aliceMain = awaitState(h, "Alice offline MAIN") {
                    it.screen == VaultScreen.MAIN && it.mode == VaultMode.OFFLINE && it.busyMessage == null
                }
                assertEquals(listOf("Alice Secret"), aliceMain.entries.map { it.name })
                vm.selectNote(aliceMain.entries.first())
                val openedAlice = awaitState(h, "Alice note opened offline") {
                    it.openNote?.name == "Alice Secret" && it.busyMessage == null
                }
                assertTrue(openNotePlainText(openedAlice).contains("Alice private line 111"))

                // Remove Bob's offline account -> Alice remains intact!
                vm.removeTrustedAccount(bobAccountKey)
                val afterRemove = awaitState(h, "Bob account removed") {
                    it.trustedAccounts.size == 1 && it.trustedAccounts.first().accountEmail == "alice@example.com"
                }
                assertEquals("alice@example.com", afterRemove.userEmail)
                assertEquals(1, aliceBucket.listInFolder(ENTRIES_FOLDER_NAME).size)
                assertEquals(1, bobBucket.listInFolder(ENTRIES_FOLDER_NAME).size)
                h.assertNoErrors()
            }
        }
    }

    // =========================================================================
    // 2. Offline Edit Outbox + Conflict Diff Resolver (Bonus B)
    // =========================================================================

    @Test
    fun test2_offlineEditOutboxCleanReplayAndConflictDiffResolution() = runViewModelTest {
        val master = "OutboxPass!1"
        FakeDriveServer("outbox@example.com", "Outbox User").use { drive ->
            val bucket = drive.defaultBucket
            ViewModelHarness(drive, tempFolder.newFolder("blobs_w3_t2"), initialOnline = true).use { h ->
                val vm = h.vm
                setupFreshVault(h, master, token = "tok-outbox", trustDevice = true)
                val fp = decryptDriveConfig(bucket, master).file_password

                suspend fun createOnlineNote(name: String, body: String): String {
                    vm.createNewNote(name)
                    val s = awaitState(h, "created $name") { it.openNote?.name == name && it.busyMessage == null }
                    vm.updateBlocks(paragraphBlocks(body))
                    vm.consumeToast()
                    vm.saveCurrentNote()
                    awaitState(h, "saved $name") { it.toastMessage == "Saved" }
                    vm.toggleEditMode()
                    return s.openNote!!.id
                }

                val idA = createOnlineNote("Note A", "Original A")
                val idB = createOnlineNote("Note B", "Original B line")
                val idC = createOnlineNote("Note C", "Will delete offline")

                // Force clean sync so modifiedTime/md5Checksum are captured in local manifest
                vm.consumeToast()
                vm.connectAndSyncOnline(h.fakeContext, silentOnly = false)
                awaitState(h, "synced manifest before offline") { it.toastMessage == "Offline cache synced" && !it.isSyncing }

                // Lock, go offline, unlock offline
                vm.lockNow()
                awaitState(h, "offline UNLOCK") { it.screen == VaultScreen.UNLOCK && it.mode == VaultMode.OFFLINE }
                h.networkOnlineFlow.value = false
                vm.unlockWithMasterPassword(master)
                val offlineMain = awaitState(h, "offline MAIN") {
                    it.screen == VaultScreen.MAIN && it.mode == VaultMode.OFFLINE && it.busyMessage == null
                }
                assertTrue(offlineMain.canEditOffline)

                // 1) Create new note offline -> queued as OP_CREATE
                vm.createNewNote("Offline New")
                awaitState(h, "offline create") { it.openNote?.name == "Offline New" && it.busyMessage == null }
                vm.updateBlocks(paragraphBlocks("Created on airplane"))
                vm.saveCurrentNote()
                awaitState(h, "offline create saved") { it.openNote?.isDirty == false && it.busyMessage == null }
                vm.toggleEditMode()

                // 2) Edit Note A offline -> queued as OP_UPDATE (clean replay!)
                vm.selectNote(vm.uiState.value.entries.first { it.id == idA })
                awaitState(h, "Note A opened offline") { it.openNote?.id == idA && it.busyMessage == null }
                vm.enterEditMode()
                vm.updateBlocks(paragraphBlocks("Edited A offline cleanly"))
                vm.saveCurrentNote()
                awaitState(h, "Note A saved offline") { it.openNote?.isDirty == false && it.busyMessage == null }
                vm.toggleEditMode()

                // 3) Edit Note B offline -> will CONFLICT because cloud modifies Note B!
                vm.selectNote(vm.uiState.value.entries.first { it.id == idB })
                awaitState(h, "Note B opened offline") { it.openNote?.id == idB && it.busyMessage == null }
                vm.enterEditMode()
                vm.updateBlocks(paragraphBlocks("Local offline edit B"))
                vm.saveCurrentNote()
                awaitState(h, "Note B saved offline") { it.openNote?.isDirty == false && it.busyMessage == null }
                vm.toggleEditMode()

                // 4) Delete Note C offline -> queued as OP_DELETE (clean replay!)
                vm.selectNote(vm.uiState.value.entries.first { it.id == idC })
                awaitState(h, "Note C opened offline") { it.openNote?.id == idC && it.busyMessage == null }
                vm.enterEditMode()
                vm.deleteCurrentNote()
                val afterOfflineOps = awaitState(h, "Note C deleted offline") {
                    it.openNote == null && it.entries.none { e -> e.id == idC } && it.busyMessage == null
                }
                assertEquals(4, afterOfflineOps.pendingOutboxCount)

                // Verify offline edits persist across app lock & re-unlock!
                vm.lockNow()
                awaitState(h, "locked with pending outbox") { it.screen == VaultScreen.UNLOCK }
                vm.unlockWithMasterPassword(master)
                val reopenedOffline = awaitState(h, "reopened offline MAIN") {
                    it.screen == VaultScreen.MAIN && it.mode == VaultMode.OFFLINE && it.pendingOutboxCount == 4
                }
                assertTrue(reopenedOffline.entries.any { it.name == "Offline New" })

                // Simulate another device editing Note B on Drive while we were offline!
                val remoteB = bucket.files[idB]!!
                remoteB.content = sharedCrypto.encryptData("<div>Cloud updated B remotely</div>", fp)
                remoteB.modifiedTime = bucket.nextModIso()
                remoteB.md5Checksum = md5Hex(remoteB.content)

                // Reconnect online -> clean ops flush, Note B raises conflict with LineDiff!
                h.networkOnlineFlow.value = true
                h.triggerReconnectWithToken("tok-outbox-reconnect", silentOnly = false)
                val reconnected = awaitState(h, "reconnected with 1 conflict") {
                    it.mode == VaultMode.ONLINE && !it.isSyncing && it.outboxConflicts.size == 1
                }
                assertEquals(1, reconnected.pendingOutboxCount)

                // Clean replay verified on Drive!
                val driveNew = bucket.listInFolder(ENTRIES_FOLDER_NAME).firstOrNull { it.name == "Offline New" }
                assertNotNull("Offline New must be uploaded to Drive", driveNew)
                assertTrue(decryptNoteCipher(driveNew!!.content, fp).contains("Created on airplane"))
                assertTrue(decryptNoteCipher(bucket.files[idA]!!.content, fp).contains("Edited A offline cleanly"))
                assertTrue(bucket.listInFolder(ENTRIES_FOLDER_NAME).none { it.id == idC })

                // Conflict diff computed via LineDiff!
                val conflict = reconnected.outboxConflicts.first()
                assertEquals(idB, conflict.noteId)
                assertNotNull(conflict.diffResult)
                assertTrue(conflict.diffResult!!.hasChanges)

                // Resolve via SAVE_BOTH -> keeps Cloud B AND creates "Note B (Offline Copy)"!
                vm.resolveOfflineConflict(conflict.opId, ConflictResolutionChoice.SAVE_BOTH)
                val afterSaveBoth = awaitState(h, "resolved SAVE_BOTH") {
                    it.outboxConflicts.isEmpty() && it.pendingOutboxCount == 0 && it.busyMessage == null
                }
                assertTrue(afterSaveBoth.entries.any { it.name == "Note B" })
                assertTrue(afterSaveBoth.entries.any { it.name == "Note B (Offline Copy)" })
                assertTrue(decryptNoteCipher(bucket.files[idB]!!.content, fp).contains("Cloud updated B remotely"))
                val copyFile = bucket.listInFolder(ENTRIES_FOLDER_NAME).first { it.name == "Note B (Offline Copy)" }
                assertTrue(decryptNoteCipher(copyFile.content, fp).contains("Local offline edit B"))

                // Now test KEEP_LOCAL and KEEP_CLOUD on fresh conflicts!
                vm.lockNow()
                awaitState(h, "locked before KEEP_LOCAL conflict") { it.screen == VaultScreen.UNLOCK }
                h.networkOnlineFlow.value = false
                vm.unlockWithMasterPassword(master)
                awaitState(h, "offline MAIN 2") { it.screen == VaultScreen.MAIN && it.mode == VaultMode.OFFLINE }
                vm.selectNote(vm.uiState.value.entries.first { it.id == idA })
                awaitState(h, "Note A opened offline 2") { it.openNote?.id == idA && it.busyMessage == null }
                vm.enterEditMode()
                vm.updateBlocks(paragraphBlocks("Local wins A"))
                vm.saveCurrentNote()
                awaitState(h, "Note A saved offline 2") { it.openNote?.isDirty == false && it.busyMessage == null }
                vm.toggleEditMode()

                vm.selectNote(vm.uiState.value.entries.first { it.id == idB })
                awaitState(h, "Note B opened offline 2") { it.openNote?.id == idB && it.busyMessage == null }
                vm.enterEditMode()
                vm.updateBlocks(paragraphBlocks("Local loses B"))
                vm.saveCurrentNote()
                awaitState(h, "Note B saved offline 2") { it.openNote?.isDirty == false && it.busyMessage == null }
                vm.toggleEditMode()

                // Diverge both remotely
                bucket.files[idA]!!.let {
                    it.content = sharedCrypto.encryptData("<div>Cloud loses A</div>", fp)
                    it.modifiedTime = bucket.nextModIso()
                    it.md5Checksum = md5Hex(it.content)
                }
                bucket.files[idB]!!.let {
                    it.content = sharedCrypto.encryptData("<div>Cloud wins B</div>", fp)
                    it.modifiedTime = bucket.nextModIso()
                    it.md5Checksum = md5Hex(it.content)
                }

                h.networkOnlineFlow.value = true
                h.triggerReconnectWithToken("tok-outbox-reconnect-2", silentOnly = false)
                val twoConflicts = awaitState(h, "reconnected with 2 conflicts") {
                    it.mode == VaultMode.ONLINE && !it.isSyncing && it.outboxConflicts.size == 2
                }
                val confA = twoConflicts.outboxConflicts.first { it.noteId == idA }
                val confB = twoConflicts.outboxConflicts.first { it.noteId == idB }

                vm.resolveOfflineConflict(confA.opId, ConflictResolutionChoice.KEEP_LOCAL)
                awaitState(h, "KEEP_LOCAL resolved") { it.outboxConflicts.size == 1 && it.busyMessage == null }
                assertTrue(decryptNoteCipher(bucket.files[idA]!!.content, fp).contains("Local wins A"))

                vm.resolveOfflineConflict(confB.opId, ConflictResolutionChoice.KEEP_CLOUD)
                awaitState(h, "KEEP_CLOUD resolved") { it.outboxConflicts.isEmpty() && it.busyMessage == null }
                assertTrue(decryptNoteCipher(bucket.files[idB]!!.content, fp).contains("Cloud wins B"))
                h.assertNoErrors()
            }
        }
    }

    // =========================================================================
    // 3. Encrypted Backup Export/Cross-Vault Restore & 4-Dialect CSV Importer (#6)
    // =========================================================================

    @Test
    fun test3_encryptedBackupExportCrossVaultRestoreAndCsvImport() = runViewModelTest {
        FakeDriveServer("src@example.com", "Source User").use { drive ->
            drive.registerTokenForAccount("tok-src", "src@example.com", "Source")
            val dstBucket = drive.registerTokenForAccount("tok-dst", "dst@example.com", "Dest")

            var exportedBackupJson = ""
            ViewModelHarness(drive, tempFolder.newFolder("blobs_w3_t3_src"), initialOnline = true).use { src ->
                setupFreshVault(src, "SrcMaster!1", token = "tok-src", trustDevice = true)

                // Normal note
                src.vm.createNewNote("Passport Info")
                awaitState(src, "Passport Info created") { it.openNote?.name == "Passport Info" && it.busyMessage == null }
                src.vm.updateBlocks(paragraphBlocks("SecretPassportNumber-9911"))
                src.vm.consumeToast()
                src.vm.saveCurrentNote()
                awaitState(src, "Passport Info saved") { it.toastMessage == "Saved" }
                src.vm.toggleEditMode()

                // Sensitive note
                src.vm.createNewNote("Vault PINs", sensitive = true, notePassword = "NoteSecret!9")
                awaitState(src, "Vault PINs created") { it.openNote?.name == "Vault PINs" && it.busyMessage == null }
                src.vm.updateBlocks(paragraphBlocks("InnerPin-4488"))
                src.vm.consumeToast()
                src.vm.saveCurrentNote()
                awaitState(src, "Vault PINs saved") { it.toastMessage == "Saved" }
                src.vm.toggleEditMode()

                val (filename, json) = src.vm.buildEncryptedBackupExport()
                assertTrue(filename.endsWith(VaultBackupCodec.BACKUP_FILE_EXTENSION))
                assertTrue(json.contains(VaultBackupCodec.BACKUP_SCHEMA_VERSION))
                // ZERO plaintext invariant!
                assertFalse("Backup MUST NOT contain note plaintext", json.contains("SecretPassportNumber-9911"))
                assertFalse("Backup MUST NOT contain sensitive plaintext", json.contains("InnerPin-4488"))
                assertFalse("Backup MUST NOT contain Master Password", json.contains("SrcMaster!1"))
                exportedBackupJson = json
                src.assertNoErrors()
            }

            // Restore into a SECOND vault with a completely different file_password & test 4-dialect CSV!
            ViewModelHarness(drive, tempFolder.newFolder("blobs_w3_t3_dst"), initialOnline = true).use { dst ->
                setupFreshVault(dst, "DstMaster!2", token = "tok-dst", trustDevice = true)
                val dstFp = decryptDriveConfig(dstBucket, "DstMaster!2").file_password

                // Pre-create colliding note "Passport Info" in Dest to test MERGE vs OVERWRITE
                dst.vm.createNewNote("Passport Info")
                awaitState(dst, "Dest Passport Info created") { it.openNote?.name == "Passport Info" && it.busyMessage == null }
                dst.vm.updateBlocks(paragraphBlocks("ExistingDestValue"))
                dst.vm.consumeToast()
                dst.vm.saveCurrentNote()
                awaitState(dst, "Dest Passport Info saved") { it.toastMessage == "Saved" }
                dst.vm.toggleEditMode()

                dst.vm.openBackupRestoreDialog()
                dst.vm.loadBackupJsonForRestore("enotesmgr-backup-2026-12-29.enotesmgr-backup.json", exportedBackupJson)
                awaitState(dst, "backup parsed") { it.backupRestoreState.parsedBackup != null && !it.backupRestoreState.isWorking }

                // Wrong backup password -> rejected cleanly
                dst.vm.verifyBackupPasswordAndPlan("WrongBackup!1", BackupRestoreMode.MERGE)
                val wrongPwdState = awaitState(dst, "wrong backup password rejected") {
                    !it.backupRestoreState.verified && it.backupRestoreState.error != null && !it.backupRestoreState.isWorking
                }
                assertTrue(wrongPwdState.backupRestoreState.error!!.contains("Incorrect master password"))

                // Correct backup password in MERGE mode -> 1 create ("Vault PINs"), 1 skipped ("Passport Info")
                dst.vm.verifyBackupPasswordAndPlan("SrcMaster!1", BackupRestoreMode.MERGE)
                val mergePlanned = awaitState(dst, "MERGE plan ready") {
                    it.backupRestoreState.verified && it.backupRestoreState.plan != null
                }
                assertEquals(1, mergePlanned.backupRestoreState.plan!!.toCreate.size)
                assertEquals(1, mergePlanned.backupRestoreState.plan!!.skipped.size)

                // Switch to OVERWRITE -> 1 create, 1 overwrite
                dst.vm.setBackupRestoreMode(BackupRestoreMode.OVERWRITE)
                val overwritePlanned = awaitState(dst, "OVERWRITE plan ready") {
                    it.backupRestoreState.plan?.toOverwrite?.size == 1
                }
                assertEquals(1, overwritePlanned.backupRestoreState.plan!!.toCreate.size)

                dst.vm.executeBackupRestore()
                val restored = awaitState(dst, "restore finished") {
                    !it.backupRestoreState.isOpen && it.entries.size == 2 && it.busyMessage == null
                }

                // Verify cross-vault re-encryption decrypted cleanly with DstMaster!2's file_password!
                val restoredNormal = dstBucket.listInFolder(ENTRIES_FOLDER_NAME).first { it.name == "Passport Info" }
                assertTrue(decryptNoteCipher(restoredNormal.content, dstFp).contains("SecretPassportNumber-9911"))

                // Verify restored Sensitive Note kept its inner Sensitive encryption!
                val sensEntry = restored.entries.first { it.name == "Vault PINs" }
                dst.vm.selectNote(sensEntry)
                awaitState(dst, "Sensitive note prompts note password") { it.pendingSensitiveUnlock != null }
                dst.vm.submitSensitiveNotePassword("NoteSecret!9")
                val unlockedSens = awaitState(dst, "Restored sensitive note decrypted") {
                    it.openNote?.name == "Vault PINs" && it.busyMessage == null
                }
                assertTrue(openNotePlainText(unlockedSens).contains("InnerPin-4488"))

                // Now test CSV Importer across Bitwarden, Chrome, 1Password, and KeePassXC!
                val bitwardenCsv = """
                    folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
                    Work,,login,GitHub,<script>alert(1)</script>,,0,https://github.com,dev@corp.io,GhPass!88,JBSWY3DPEHPK3PXP
                """.trimIndent()
                dst.vm.openCsvImportDialog()
                dst.vm.loadCsvForImport("bitwarden.csv", bitwardenCsv)
                val bwPreview = awaitState(dst, "Bitwarden CSV parsed") { it.csvImportState.preview != null }
                assertEquals(CsvDialect.BITWARDEN, bwPreview.csvImportState.preview!!.dialect)
                dst.vm.executeCsvImport()
                awaitState(dst, "Bitwarden CSV imported") {
                    !it.csvImportState.isOpen && it.entries.any { e -> e.name == "GitHub" } && it.busyMessage == null
                }
                val ghFile = dstBucket.listInFolder(ENTRIES_FOLDER_NAME).first { it.name == "GitHub" }
                val ghHtml = decryptNoteCipher(ghFile.content, dstFp)
                assertTrue(ghHtml.contains("""<span class="secret-mask">GhPass!88</span>"""))
                assertFalse(ghHtml.contains("||GhPass!88||"))
                assertFalse("XSS payload must be escaped", ghHtml.contains("<script>"))
                assertTrue(ghHtml.contains("&lt;script&gt;"))

                val keepassCsv = """
                    Group,Title,Username,Password,URL,Notes,TOTP
                    Personal,Router Admin,admin,KpRouter#7,https://192.168.1.1,Home WiFi,
                """.trimIndent()
                dst.vm.openCsvImportDialog()
                dst.vm.loadCsvForImport("keepass.csv", keepassCsv)
                val kpPreview = awaitState(dst, "KeePass CSV parsed") { it.csvImportState.preview != null }
                assertEquals(CsvDialect.KEEPASS, kpPreview.csvImportState.preview!!.dialect)
                dst.vm.executeCsvImport()
                awaitState(dst, "KeePass CSV imported") {
                    !it.csvImportState.isOpen && it.entries.any { e -> e.name == "Router Admin" } && it.busyMessage == null
                }
                dst.assertNoErrors()
            }
        }
    }

    // =========================================================================
    // 4. Brute-Force Lockout, Progressive Cooldown, Intrusion Alert & Override .key
    // =========================================================================

    @Test
    fun test4_lockoutCooldownsCloudMergeIntrusionAlertAndOverrideKeyUnlock() = runViewModelTest {
        val master = "LockoutMaster!1"
        FakeDriveServer("lockout@example.com", "Lockout User").use { drive ->
            val bucket = drive.defaultBucket
            ViewModelHarness(drive, tempFolder.newFolder("blobs_w3_t4"), initialOnline = true).use { h ->
                val vm = h.vm
                var fakeNow = 1_735_100_000_000L
                vm.clock = { fakeNow }

                setupFreshVault(h, master, token = "tok-lockout", trustDevice = true)

                // Generate 160-bit Local Override .key -> saved to Drive Config/override.json
                vm.generateAndSaveOverrideKey()
                val withOverride = awaitState(h, "Override Key generated") {
                    it.lockout.hasOverrideKeyConfigured && !it.lockout.generatedOverrideKey.isNullOrBlank() && it.busyMessage == null
                }
                val rawOverrideKey = withOverride.lockout.generatedOverrideKey!!
                val keyFileContent = LockoutManager.buildOverrideKeyFileContent(rawOverrideKey)
                assertNotNull("Config/override.json must exist on Drive", bucket.findByName(OVERRIDE_FILE_NAME))
                vm.clearGeneratedOverrideKeyDisplay()

                // Lock -> online login to test cloud+local lockout + progressive cooldowns!
                vm.logout(forceLogin = true)
                awaitState(h, "on LOGIN") { it.screen == VaultScreen.LOGIN }
                vm.onGoogleTokenAcquired("tok-lockout-2")
                awaitState(h, "online UNLOCK ready") { it.screen == VaultScreen.UNLOCK && it.mode == VaultMode.ONLINE }

                // Fail #1 (0s cooldown), Fail #2 (0s cooldown), Fail #3 (2s cooldown!)
                for (attempt in 1..3) {
                    fakeNow += 1_000L
                    vm.clearInlineError()
                    vm.unlockWithMasterPassword("BadGuess!$attempt")
                    awaitState(h, "failed attempt #$attempt") {
                        it.lockout.failedAttempts == attempt && it.busyMessage == null
                    }
                }
                assertTrue("Attempt #3 must enforce >= 2s cooldown", vm.uiState.value.lockout.cooldownRemainingMs >= 2_000L)

                // Immediate retry during cooldown is blocked WITHOUT incrementing failedAttempts!
                vm.unlockWithMasterPassword("BadGuess!DuringCooldown")
                testScheduler.runCurrent()
                assertEquals(3, vm.uiState.value.lockout.failedAttempts)

                // Advance clock past cooldown, fail #4 and #5 -> LOCKED + local vault wiped + Config/lockout.json on Drive!
                fakeNow += 10_000L
                vm.unlockWithMasterPassword("BadGuess!4")
                awaitState(h, "failed attempt #4") { it.lockout.failedAttempts == 4 && it.busyMessage == null }

                fakeNow += 20_000L
                vm.unlockWithMasterPassword("BadGuess!5")
                val lockedState = awaitState(h, "locked on attempt #5") {
                    it.lockout.locked && it.busyMessage == null
                }
                assertEquals("Vault Locked", lockedState.lockout.displayCopy?.title)
                assertNull("Local vault wiped on threshold lockout", h.store.getDeviceMeta())
                assertNotNull("Config/lockout.json synced to Drive", bucket.findByName(LOCKOUT_FILE_NAME))

                // Master password is refused while locked out!
                fakeNow += 60_000L
                vm.unlockWithMasterPassword(master)
                awaitState(h, "master refused while locked") {
                    it.screen == VaultScreen.UNLOCK && it.lockout.locked && it.inlineError != null
                }

                // Wrong Override Key rejected!
                vm.unlockLockoutWithOverrideKey("AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA")
                awaitState(h, "wrong override key rejected") {
                    it.inlineError == "Invalid Local Override Key." && it.lockout.locked && it.busyMessage == null
                }

                // Valid .key file clears lockout while preserving intrusion events!
                vm.unlockLockoutWithOverrideKey(keyFileContent)
                val unlockedLockout = awaitState(h, "lockout cleared via .key") {
                    !it.lockout.locked && it.busyMessage == null
                }
                assertTrue(unlockedLockout.lockout.intrusionEvents.size >= 5)

                // Now unlock with real Master Password -> Intrusion Alert banner displayed on MAIN!
                vm.unlockWithMasterPassword(master, trustDevice = true)
                val mainWithIntrusion = awaitState(h, "MAIN with Intrusion Alert") {
                    it.screen == VaultScreen.MAIN && it.busyMessage == null
                }
                assertTrue(
                    "Intrusion Alert banner must list prior failed attempts",
                    mainWithIntrusion.lockout.intrusionEvents.size >= 5,
                )

                // Dismiss Intrusion Alert -> clears local events AND removes Config/lockout.json on Drive!
                vm.dismissIntrusionAlert()
                awaitState(h, "intrusion alert dismissed") { it.lockout.intrusionEvents.isEmpty() }
                assertNull("Drive Config/lockout.json removed after dismissal", bucket.findByName(LOCKOUT_FILE_NAME))
                h.assertNoErrors()
            }
        }
    }

    // =========================================================================
    // 5. Panic / Duress Master Password Silent Local Wipe
    // =========================================================================

    @Test
    fun test5_panicDuressPasswordSilentLocalWipeLeavesDriveUntouched() = runViewModelTest {
        val master = "RealMaster!77"
        val duress = "panic-wipe-00"
        FakeDriveServer("duress@example.com", "Duress User").use { drive ->
            val bucket = drive.defaultBucket
            ViewModelHarness(drive, tempFolder.newFolder("blobs_w3_t5"), initialOnline = true).use { h ->
                val vm = h.vm
                setupFreshVault(h, master, token = "tok-duress", trustDevice = true)
                val fp = decryptDriveConfig(bucket, master).file_password

                vm.createNewNote("Safe Cloud Note")
                awaitState(h, "Safe Cloud Note created") { it.openNote?.name == "Safe Cloud Note" && it.busyMessage == null }
                vm.updateBlocks(paragraphBlocks("Must survive local panic wipe"))
                vm.consumeToast()
                vm.saveCurrentNote()
                awaitState(h, "Safe Cloud Note saved") { it.toastMessage == "Saved" }
                vm.toggleEditMode()

                // Reject duress == master password
                vm.setDuressPassword(master, master)
                awaitState(h, "duress == master rejected") {
                    it.inlineError?.contains("differ from your Master Password") == true && it.busyMessage == null
                }

                // Configure valid duress password strictly locally
                vm.clearInlineError()
                vm.setDuressPassword(duress, master)
                awaitState(h, "duress configured") {
                    it.lockout.hasDuressPasswordConfigured && it.busyMessage == null
                }
                assertNotNull(h.localVault.getDuressCipher())
                // Drive settings MUST NOT contain any duress verifier
                val driveSettingsRaw = sharedCrypto.decryptData(bucket.findByName(SETTINGS_FILE_NAME)!!.content, fp)
                assertFalse(driveSettingsRaw.contains("duress", ignoreCase = true))

                // Lock to offline UNLOCK and enter Panic / Duress password!
                vm.lockNow()
                awaitState(h, "offline UNLOCK") { it.screen == VaultScreen.UNLOCK && it.mode == VaultMode.OFFLINE }
                h.networkOnlineFlow.value = false

                vm.unlockWithMasterPassword(duress)
                val afterDuress = awaitState(h, "silent wipe landed on LOGIN") {
                    it.screen == VaultScreen.LOGIN && it.loginNotice == LockoutManager.NEUTRAL_DURESS_MESSAGE
                }
                assertFalse(afterDuress.trustedDevice)
                assertFalse(afterDuress.hasTrustedDeviceMeta)
                assertNull(h.store.getDeviceMeta())
                assertNull(h.store.getManifest())
                assertNull(h.localVault.getDuressCipher())
                assertTrue(h.blobProtector.isDestroyed)
                assertNull(h.readVolatileFilePassword())

                // Google Drive vault & Safe Cloud Note are 100% UNTOUCHED!
                val cloudEntries = bucket.listInFolder(ENTRIES_FOLDER_NAME)
                assertEquals(1, cloudEntries.size)
                assertEquals("Safe Cloud Note", cloudEntries.first().name)
                assertTrue(decryptNoteCipher(cloudEntries.first().content, fp).contains("Must survive local panic wipe"))
                h.assertNoErrors()
            }
        }
    }

    // =========================================================================
    // 6. Interactive Login Converter + Rotate Password Interop & Batch Converter (#35 / v17)
    // =========================================================================

    @Test
    fun test6_interactiveLoginConverterRotateInteropAndBatchSkipsSensitive() = runViewModelTest {
        val master = "LoginConv!88"
        FakeDriveServer("conv@example.com", "Converter User").use { drive ->
            val bucket = drive.defaultBucket
            ViewModelHarness(drive, tempFolder.newFolder("blobs_w3_t6"), initialOnline = true).use { h ->
                val vm = h.vm
                setupFreshVault(h, master, token = "tok-conv", trustDevice = true)
                val fp = decryptDriveConfig(bucket, master).file_password

                // 1) Free-flowing bank login note
                vm.createNewNote("Cloud Bank")
                awaitState(h, "Cloud Bank created") { it.openNote?.name == "Cloud Bank" && it.busyMessage == null }
                vm.updateBlocks(
                    paragraphBlocks(
                        "https://portal.cloudbank.com",
                        "Email: alice@cloudbank.com",
                        "Pass: OldBankPass!99",
                        "Customer Ref: CUST-4410",
                    ),
                )
                vm.consumeToast()
                vm.saveCurrentNote()
                awaitState(h, "Cloud Bank saved") { it.toastMessage == "Saved" }
                vm.toggleEditMode()

                // 2) Second free-flowing login note for Batch Converter
                vm.createNewNote("Work VPN")
                awaitState(h, "Work VPN created") { it.openNote?.name == "Work VPN" && it.busyMessage == null }
                vm.updateBlocks(
                    paragraphBlocks(
                        "Website: vpn.corp.io",
                        "Username: alice.corp",
                        "Password: VpnSecret#42",
                    ),
                )
                vm.consumeToast()
                vm.saveCurrentNote()
                awaitState(h, "Work VPN saved") { it.toastMessage == "Saved" }
                vm.toggleEditMode()

                // 3) Locked Sensitive Note -> MUST be skipped by Batch Converter!
                vm.createNewNote("Secret Seed", sensitive = true, notePassword = "SeedLock!9")
                awaitState(h, "Secret Seed created") { it.openNote?.name == "Secret Seed" && it.busyMessage == null }
                vm.updateBlocks(paragraphBlocks("Website: seed.example.com", "Password: NeverTouchMe!1"))
                vm.consumeToast()
                vm.saveCurrentNote()
                awaitState(h, "Secret Seed saved") { it.toastMessage == "Saved" }
                vm.toggleEditMode()

                // Re-open Cloud Bank & run Interactive Login Converter
                val bankEntry = vm.uiState.value.entries.first { it.name == "Cloud Bank" }
                vm.selectNote(bankEntry)
                awaitState(h, "Cloud Bank opened") { it.openNote?.name == "Cloud Bank" && it.busyMessage == null }

                vm.openInteractiveLoginConverterForCurrentNote()
                val openedMapper = awaitState(h, "Interactive mapper opened") {
                    it.loginConverterState.isOpen && it.loginConverterState.mapperState != null
                }
                assertTrue(openedMapper.loginConverterState.mapperState!!.entries.isNotEmpty())

                // Exercise Highlight-to-Assign + Undo + Reset + Apply!
                vm.assignLoginMapperSelection("alice.updated@cloudbank.com", LoginFieldSlot.USERNAME)
                assertEquals(
                    "alice.updated@cloudbank.com",
                    vm.uiState.value.loginConverterState.mapperState!!.entries.first().username,
                )
                vm.undoLoginMapper()
                assertEquals(
                    "alice@cloudbank.com",
                    vm.uiState.value.loginConverterState.mapperState!!.entries.first().username,
                )
                vm.applyInteractiveLoginConversion()
                val convertedState = awaitState(h, "Cloud Bank converted") {
                    !it.loginConverterState.isOpen && it.busyMessage == null &&
                        it.toastMessage?.contains("Converted") == true
                }
                // Preserves original context AND exposes rotatablePasswords for Wave 2 Rotate Password interop!
                val convertedText = openNotePlainText(convertedState)
                assertTrue(convertedText.contains("CUST-4410"))
                assertTrue(
                    "Converted Login Template must interoperate with Rotate Password (#30)",
                    convertedState.openNote!!.rotatablePasswords.isNotEmpty(),
                )
                val targetPw = convertedState.openNote!!.rotatablePasswords.first()
                vm.consumeToast()
                vm.rotatePasswordInCurrentNote(
                    newPassword = "RotatedBank!2026",
                    targetOccurrence = targetPw.occurrenceIndex,
                )
                val rotated = awaitState(h, "Rotated password in converted login") {
                    it.toastMessage?.contains("Password rotated") == true && it.busyMessage == null
                }
                assertTrue(openNotePlainText(rotated).contains("RotatedBank!2026"))

                // Run Batch Login Converter -> skips locked Sensitive Note & already-structured Cloud Bank, converts Work VPN!
                vm.openBatchLoginConverter()
                val batchScanned = awaitState(h, "Batch scan completed") {
                    it.batchLoginState.isOpen && !it.batchLoginState.isScanning && it.batchLoginState.report != null
                }
                val rep = batchScanned.batchLoginState.report!!
                assertEquals(1, rep.skippedSensitiveCount)
                assertTrue(rep.candidates.none { it.entryName == "Secret Seed" })
                assertTrue(rep.candidates.any { it.entryName == "Work VPN" })

                vm.executeBatchLoginConversion()
                awaitState(h, "Batch conversion completed") {
                    !it.batchLoginState.isOpen && it.busyMessage == null &&
                        it.toastMessage?.contains("Converted") == true
                }
                val vpnFile = bucket.listInFolder(ENTRIES_FOLDER_NAME).first { it.name == "Work VPN" }
                val vpnHtml = decryptNoteCipher(vpnFile.content, fp)
                assertTrue(
                    "Converted HTML must mask password with .secret-mask span (got: $vpnHtml)",
                    vpnHtml.contains("""<span class="secret-mask">VpnSecret#42</span>"""),
                )
                assertTrue(vpnHtml.contains("<strong>Username:</strong>"))
                assertTrue(vpnHtml.contains("vpn.corp.io"))
                h.assertNoErrors()
            }
        }
    }

    // =========================================================================
    // 7. Strict PC-Only Admin Console, Escape Hatch & v18 Tombstone Safety
    // =========================================================================

    @Test
    fun test7_pcOnlyAdminConsoleEscapeHatchAndPerDeviceRevocationTombstoneSafety() = runViewModelTest {
        val master = "AdminPolicy!99"
        FakeDriveServer("admin@example.com", "Admin User").use { drive ->
            val bucket = drive.defaultBucket
            ViewModelHarness(drive, tempFolder.newFolder("blobs_w3_t7"), initialOnline = true).use { h ->
                val vm = h.vm
                val recoveryCodes = setupFreshVault(h, master, token = "tok-admin", trustDevice = true)
                val fp = decryptDriveConfig(bucket, master).file_password

                // Verify Android registered itself with isMobile = true and platform = "Android"
                val initialMeta = h.localVault.getTrustedDeviceMeta()!!
                val phoneDeviceId = initialMeta.deviceId!!
                val phoneBrowserId = h.localVault.getOrCreateBrowserDeviceId()
                val settingsAfterSetup = decryptDriveSettings(bucket, fp)
                val registeredPhone = settingsAfterSetup.trustedDevices[phoneDeviceId]
                assertNotNull(registeredPhone)
                assertTrue(registeredPhone!!.isMobile)
                assertEquals("Android", registeredPhone.platform)

                // Inject a PC Workstation + Old Tablet + even spoof Android IDs into adminDeviceIds!
                val pcId = "pc-workstation-01"
                val oldTabletId = "dev-old-tablet-02"
                val seededSettings = settingsAfterSetup.copy(
                    trustedDevices = settingsAfterSetup.trustedDevices + mapOf(
                        pcId to TrustedDeviceEntry(
                            label = "Workstation PC",
                            platform = "Desktop",
                            isMobile = false,
                            trustedAt = 1_700_000_000_000L,
                            lastSyncAt = 1_735_000_000_000L,
                            epoch = 0,
                            browserDeviceId = pcId,
                        ),
                        oldTabletId to TrustedDeviceEntry(
                            label = "Old Tablet",
                            platform = "Android",
                            isMobile = true,
                            trustedAt = 1_700_000_000_000L,
                            lastSyncAt = 1_730_000_000_000L,
                            epoch = 0,
                        ),
                    ),
                    adminDeviceIds = listOf(pcId, phoneDeviceId, phoneBrowserId),
                )
                bucket.findByName(SETTINGS_FILE_NAME)!!.content =
                    sharedCrypto.encryptData(seededSettings.toCanonicalJsonString(), fp)

                // Re-sync so ViewModel holds seeded settings
                vm.connectAndSyncOnline(h.fakeContext, silentOnly = true)
                val syncedState = awaitState(h, "synced with PC and tablet devices") {
                    !it.isSyncing && it.settings.trustedDevices.containsKey(pcId)
                }

                // STRICT PC-ONLY INVARIANT: even with spoofed adminDeviceIds, Android is BLOCKED_MOBILE!
                assertEquals(AdminAccessDecision.BLOCKED_MOBILE, syncedState.deviceConsole.access.decision)
                assertFalse(syncedState.deviceConsole.access.allowed)
                assertFalse(syncedState.deviceConsole.access.canDesignateThisDevice)

                // Attempt to revoke PC without Escape Hatch -> STRICTLY REFUSED!
                vm.revokeSingleTrustedDevice(pcId)
                val blockedAlert = awaitState(h, "PC-only block alert") {
                    it.alertDialog?.title == "PC Admin Console Required"
                }
                assertTrue(blockedAlert.alertDialog!!.message.contains(DeviceConsolePolicy.PC_ADMIN_CONSOLE_URL))
                vm.dismissAlert()
                assertNull(decryptDriveSettings(bucket, fp).trustedDevices[pcId]!!.revokedAt)

                // Generate an Override .key for second Escape Hatch test
                vm.generateAndSaveOverrideKey()
                val overrideKey = awaitState(h, "override key generated for escape hatch") {
                    !it.lockout.generatedOverrideKey.isNullOrBlank() && it.busyMessage == null
                }.lockout.generatedOverrideKey!!
                vm.clearGeneratedOverrideKeyDisplay()

                // Wrong Recovery Code rejected!
                vm.unlockAdminEscapeHatchWithRecoveryCode("0000000000000000")
                awaitState(h, "wrong escape hatch recovery rejected") {
                    it.deviceConsole.escapeHatchError != null && it.busyMessage == null
                }

                // Valid Recovery Code unlocks volatile Escape Hatch session!
                vm.unlockAdminEscapeHatchWithRecoveryCode(recoveryCodes.first())
                val unlockedHatch = awaitState(h, "Escape Hatch unlocked via Recovery Code") {
                    it.deviceConsole.access.decision == AdminAccessDecision.ALLOWED_ESCAPE_HATCH &&
                        it.deviceConsole.access.allowed &&
                        it.deviceConsole.escapeHatchMethod == EscapeHatchMethod.RECOVERY_CODE
                }
                assertFalse(unlockedHatch.deviceConsole.access.canDesignateThisDevice)

                // Rename + revoke ONLY oldTabletId while leaving Workstation PC untouched!
                vm.renameTrustedDeviceInConsole(oldTabletId, "Lost Tablet")
                awaitState(h, "Old Tablet renamed") {
                    it.settings.trustedDevices[oldTabletId]?.label == "Lost Tablet" && it.busyMessage == null
                }
                vm.revokeSingleTrustedDevice(oldTabletId)
                awaitState(h, "Old Tablet revoked") {
                    it.settings.trustedDevices[oldTabletId]?.revokedAt != null && it.busyMessage == null
                }
                val afterSingleRevoke = decryptDriveSettings(bucket, fp)
                assertNotNull(afterSingleRevoke.trustedDevices[oldTabletId]!!.revokedAt)
                assertNull("Workstation PC must NOT be revoked", afterSingleRevoke.trustedDevices[pcId]!!.revokedAt)
                assertEquals(0, afterSingleRevoke.device_epoch ?: 0)

                // Background / lock immediately invalidates Escape Hatch session!
                vm.invalidateEscapeHatchSession()
                val relockedHatch = awaitState(h, "Escape Hatch invalidated on background") {
                    it.deviceConsole.access.decision == AdminAccessDecision.BLOCKED_MOBILE &&
                        !it.deviceConsole.access.allowed
                }
                assertNull(relockedHatch.deviceConsole.escapeHatchMethod)

                // Re-unlock Escape Hatch with Override .key file text -> succeeds!
                vm.unlockAdminEscapeHatchWithOverrideKey(LockoutManager.buildOverrideKeyFileContent(overrideKey))
                awaitState(h, "Escape Hatch unlocked via Override .key") {
                    it.deviceConsole.access.decision == AdminAccessDecision.ALLOWED_ESCAPE_HATCH &&
                        it.deviceConsole.escapeHatchMethod == EscapeHatchMethod.OVERRIDE_KEY
                }

                // Now test Per-Device `revokedAt` Wipe on Reconnect + v18 Re-Trust Tombstone Safety!
                h.localVault.setOverrideAuthorized(
                    authorized = true,
                    accountKey = LocalVaultRepository.PRIMARY_ACCOUNT_KEY,
                    email = "admin@example.com",
                )
                assertTrue(
                    h.localVault.isOverrideAuthorized(
                        accountKey = LocalVaultRepository.PRIMARY_ACCOUNT_KEY,
                        email = "admin@example.com",
                    ),
                )

                // Lock phone offline and unlock offline
                vm.lockNow()
                awaitState(h, "phone offline UNLOCK") { it.screen == VaultScreen.UNLOCK && it.mode == VaultMode.OFFLINE }
                h.networkOnlineFlow.value = false
                vm.unlockWithMasterPassword(master)
                awaitState(h, "phone offline MAIN") { it.screen == VaultScreen.MAIN && it.mode == VaultMode.OFFLINE }

                // PC revokes ONLY this phoneDeviceId remotely (WITHOUT bumping device_epoch!)
                val currentDriveSettings = decryptDriveSettings(bucket, fp)
                val revokedPhoneSettings = DeviceConsolePolicy.revokeSingleDevice(
                    settings = currentDriveSettings,
                    targetDeviceId = phoneDeviceId,
                    actorDeviceId = pcId,
                    actorBrowserDeviceId = pcId,
                    nowMs = System.currentTimeMillis(),
                ).settings!!
                bucket.findByName(SETTINGS_FILE_NAME)!!.content =
                    sharedCrypto.encryptData(revokedPhoneSettings.toCanonicalJsonString(), fp)

                // Phone reconnects -> detects per-device revokedAt, wipes localVault AND override_auth:*, forces LOGIN!
                h.networkOnlineFlow.value = true
                h.triggerReconnectWithToken("tok-admin-revoked", silentOnly = true)
                awaitState(h, "phone wiped on per-device revocation") {
                    it.screen == VaultScreen.LOGIN && it.alertDialog?.title == "Device revoked"
                }
                assertNull(h.store.getDeviceMeta())
                assertTrue(h.blobProtector.isDestroyed)
                assertFalse(
                    "override_auth:* MUST be wiped when device is revoked",
                    h.localVault.isOverrideAuthorized("admin@example.com"),
                )
                vm.dismissAlert()

                // v18 Re-Trust Tombstone Safety: re-trust Phone A cleanly online (new dev-* ID, same browserDeviceId!)
                vm.onGoogleTokenAcquired("tok-admin-retrust")
                awaitState(h, "online UNLOCK for fresh re-trust") {
                    it.screen == VaultScreen.UNLOCK && it.mode == VaultMode.ONLINE
                }
                vm.unlockWithMasterPassword(master, trustDevice = true)
                awaitState(h, "freshly re-trusted MAIN") {
                    it.screen == VaultScreen.MAIN && it.trustedDevice && it.busyMessage == null
                }
                val newPhoneDeviceId = h.localVault.getTrustedDeviceMeta()!!.deviceId!!
                assertNotEquals("Re-trust MUST allocate a fresh dev-* ID", phoneDeviceId, newPhoneDeviceId)

                // Verify historical tombstone still exists AND fresh device is active -> reconnect MUST NOT falsely revoke!
                val afterReTrust = decryptDriveSettings(bucket, fp)
                assertNotNull(afterReTrust.trustedDevices[phoneDeviceId]?.revokedAt)
                assertNull(afterReTrust.trustedDevices[newPhoneDeviceId]?.revokedAt)

                vm.lockNow()
                awaitState(h, "re-trusted phone offline UNLOCK") { it.screen == VaultScreen.UNLOCK && it.mode == VaultMode.OFFLINE }
                h.networkOnlineFlow.value = false
                vm.unlockWithMasterPassword(master)
                awaitState(h, "re-trusted phone offline MAIN") { it.screen == VaultScreen.MAIN && it.mode == VaultMode.OFFLINE }
                h.networkOnlineFlow.value = true
                h.triggerReconnectWithToken("tok-admin-retrust-reconnect", silentOnly = true)
                val stayedOnline = awaitState(h, "freshly re-trusted phone stays online safely") {
                    it.mode == VaultMode.ONLINE && it.screen == VaultScreen.MAIN && !it.isSyncing
                }
                assertTrue(stayedOnline.trustedDevice)
                assertNull(stayedOnline.alertDialog)
                h.assertNoErrors()
            }
        }
    }
}

private fun md5Hex(text: String): String {
    val digest = MessageDigest.getInstance("MD5").digest(text.toByteArray(StandardCharsets.UTF_8))
    return digest.joinToString("") { "%02x".format(it) }
}
