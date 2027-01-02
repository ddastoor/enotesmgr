package com.ddastoor.enotesmgr

import android.content.Context
import android.content.ContextWrapper
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.ddastoor.enotesmgr.core.crypto.NoteSensitivityAction
import com.ddastoor.enotesmgr.core.crypto.NoteSensitivityPolicy
import com.ddastoor.enotesmgr.core.crypto.PasswordRules
import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.crypto.SodiumCryptoEngine
import com.ddastoor.enotesmgr.core.crypto.decryptData
import com.ddastoor.enotesmgr.core.export.NoteExport
import com.ddastoor.enotesmgr.core.richtext.HtmlCodec
import com.ddastoor.enotesmgr.core.richtext.NoteBlock
import com.ddastoor.enotesmgr.core.richtext.StyledSegment
import com.ddastoor.enotesmgr.core.richtext.newBlockId
import com.ddastoor.enotesmgr.data.auth.GoogleDriveAuthManager
import com.ddastoor.enotesmgr.data.drive.DriveApiClient
import com.ddastoor.enotesmgr.data.local.InMemoryVaultMetadataStore
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import com.ddastoor.enotesmgr.data.model.CustomTemplateEntry
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.data.model.NoteExpiryEntry
import com.ddastoor.enotesmgr.data.model.NoteExpiryMeta
import com.ddastoor.enotesmgr.data.model.SETTINGS_FILE_NAME
import com.ddastoor.enotesmgr.data.model.SettingsJson
import com.ddastoor.enotesmgr.data.model.TotpConfig
import com.ddastoor.enotesmgr.data.model.TrashedNoteMeta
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
import com.ddastoor.enotesmgr.viewmodel.NoteViewMode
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
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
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
import java.util.concurrent.atomic.AtomicReference
import kotlin.time.Duration.Companion.seconds

/**
 * Unit & end-to-end JVM integration tests for Sensitive Note lifecycle management:
 * - Pure [NoteSensitivityPolicy] validation, metadata preservation, Scratchpad detection, and lossless settings remapping
 * - Full [VaultViewModel] + in-memory Google Drive v3 fake covering:
 *   1. Rich-text note with unsaved edits, pin, tag, expiry, selective-offline & encrypted draft -> Convert to Sensitive
 *   2. Uploaded binary files (PNG image, PDF, generic UNKNOWN .bin) -> Convert to Sensitive -> Change Password -> Convert to Normal
 *   3. Quick Scratchpad -> Convert to Sensitive (detachment + subsequent append creates fresh normal Scratchpad) + setScratchpadNote guard
 *   4. Wrong current password rejection, same-password rejection, and settings-write failure rollback
 *   5. Offline mode refusal for all 3 sensitivity actions
 */
@OptIn(ExperimentalCoroutinesApi::class)
class NoteSensitivityConversionTest {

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

        private val SAMPLE_PNG_BYTES: ByteArray = Base64.getDecoder().decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
        )
        private val SAMPLE_PDF_BYTES: ByteArray =
            "%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n".toByteArray(StandardCharsets.US_ASCII)
        private val SAMPLE_GENERIC_BIN_BYTES: ByteArray =
            byteArrayOf(0x00, 0x13, 0x37, 0x7F, 0x80.toByte(), 0xFE.toByte(), 0x42, 0x11, 0x99.toByte())
    }

    // -------------------------------------------------------------------------
    // Test Doubles (mirrors VaultViewModelFlowTest + settings write failure hook)
    // -------------------------------------------------------------------------

    private class NoOpContext : ContextWrapper(null) {
        override fun getApplicationContext(): Context = this
        override fun getSystemService(name: String): Any? = null
    }

    private class FakeBlobProtector : BlobProtector {
        override fun wrap(plaintext: String): String {
            val encoded = Base64.getEncoder().encodeToString(plaintext.toByteArray(StandardCharsets.UTF_8))
            return "fakewrap:v1:$encoded"
        }

        override fun unwrap(wrapped: String): String {
            val decoded = Base64.getDecoder().decode(wrapped.removePrefix("fakewrap:v1:"))
            return String(decoded, StandardCharsets.UTF_8)
        }

        override fun destroyAllKeys() = Unit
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
        val parentId: String,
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
        var userEmail: String = "alice@example.com",
        var displayName: String = "Alice Doe",
    ) : AutoCloseable {
        val server = MockWebServer()
        private val lock = Any()
        private val items = LinkedHashMap<String, StoredDriveItem>()
        private val idSeq = AtomicInteger(1)
        private val revClockSeq = AtomicInteger(1)

        val failSettingsWrite = AtomicBoolean(false)
        val deleteCount = AtomicInteger(0)

        init {
            server.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse = handleRequest(request)
            }
            server.start()
        }

        val apiBaseUrl: String get() = server.url("/drive/v3").toString()
        val uploadBaseUrl: String get() = server.url("/upload/drive/v3").toString()

        fun getById(id: String): StoredDriveItem? = synchronized(lock) { items[id] }
        fun findByName(name: String): StoredDriveItem? = synchronized(lock) {
            items.values.firstOrNull { it.name == name }
        }
        fun allItems(): List<StoredDriveItem> = synchronized(lock) { items.values.toList() }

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

            val revListMatch = Regex(".*/files/([^/]+)/revisions$").matchEntire(path)
            if (method == "GET" && revListMatch != null) {
                val fileId = revListMatch.groupValues[1]
                val revisions = synchronized(lock) { items[fileId]?.revisions?.toList() }
                    ?: return MockResponse().setResponseCode(404)
                val payload = buildJsonObject {
                    putJsonArray("revisions") {
                        revisions.forEach { rev ->
                            add(
                                buildJsonObject {
                                    put("id", rev.id)
                                    put("modifiedTime", rev.modifiedTime)
                                    put("size", rev.size.toString())
                                },
                            )
                        }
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
                    putJsonArray("files") {
                        matched.forEach { add(encodeDriveFile(it)) }
                    }
                }
                return jsonResponse(VaultJson.encodeToString(JsonObject.serializer(), payload))
            }

            if (method == "POST" && path.endsWith("/files")) {
                val uploadType = url.queryParameter("uploadType")
                val rawBody = request.body.readUtf8()
                return if (uploadType == "multipart") {
                    val (metaObj, fileContent) = parseMultipartRelated(
                        request.getHeader("Content-Type").orEmpty(),
                        rawBody,
                    )
                    val name = (metaObj["name"] as? JsonPrimitive)?.content.orEmpty()
                    if (name == SETTINGS_FILE_NAME && failSettingsWrite.get()) {
                        return MockResponse().setResponseCode(500).setBody("""{"error":"injected_settings_write_failure"}""")
                    }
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
                        val item = StoredDriveItem(
                            id = id,
                            name = name,
                            parentId = parentId,
                            mimeType = mimeType,
                            modifiedTime = nextTimestamp(),
                        )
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
                            return MockResponse()
                                .setResponseCode(200)
                                .addHeader("Content-Type", "text/plain; charset=utf-8")
                                .setBody(content)
                        }
                        val item = synchronized(lock) { items[fileId] }
                            ?: return MockResponse().setResponseCode(404)
                        return jsonResponse(VaultJson.encodeToString(JsonObject.serializer(), encodeDriveFile(item)))
                    }
                    "PATCH" -> {
                        val targetName = synchronized(lock) { items[fileId]?.name }
                        if (targetName == SETTINGS_FILE_NAME && failSettingsWrite.get()) {
                            return MockResponse().setResponseCode(500).setBody("""{"error":"injected_settings_write_failure"}""")
                        }
                        val uploadType = url.queryParameter("uploadType")
                        val rawBody = request.body.readUtf8()
                        val updated = synchronized(lock) {
                            val item = items[fileId] ?: return@synchronized null
                            when (uploadType) {
                                "multipart" -> {
                                    val (metaObj, newContent) = parseMultipartRelated(
                                        request.getHeader("Content-Type").orEmpty(),
                                        rawBody,
                                    )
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
                                    val metaObj = VaultJson.parseToJsonElement(rawBody).jsonObject
                                    (metaObj["name"] as? JsonPrimitive)?.content?.let { item.name = it }
                                    item.appProperties.putAll(extractAppProperties(metaObj))
                                    item.modifiedTime = nextTimestamp()
                                }
                            }
                            item
                        } ?: return MockResponse().setResponseCode(404)
                        return jsonResponse(VaultJson.encodeToString(JsonObject.serializer(), encodeIdName(updated)))
                    }
                    "DELETE" -> {
                        val deleted = synchronized(lock) {
                            if (!items.containsKey(fileId)) return@synchronized false
                            deleteRecursiveLocked(fileId)
                            true
                        }
                        if (!deleted) return MockResponse().setResponseCode(404)
                        deleteCount.incrementAndGet()
                        return MockResponse().setResponseCode(204)
                    }
                }
            }
            return MockResponse().setResponseCode(404)
        }

        private fun deleteRecursiveLocked(id: String) {
            val childIds = items.values.filter { it.parentId == id }.map { it.id }
            for (childId in childIds) deleteRecursiveLocked(childId)
            items.remove(id)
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

        private fun nextTimestamp(): String =
            Instant.ofEpochSecond(1_760_000_000L + revClockSeq.getAndIncrement() * 60L).toString()

        private fun parseMultipartRelated(contentType: String, rawBody: String): Pair<JsonObject, String> {
            val boundary = Regex("boundary=([^;\\s]+)").find(contentType)?.groupValues?.get(1)
                ?: error("Missing multipart boundary")
            val parts = rawBody.split("--$boundary")
            val metaPart = stripPartHeaders(parts[1])
            val contentPart = stripPartHeaders(parts[2])
            return VaultJson.parseToJsonElement(metaPart).jsonObject to contentPart
        }

        private fun stripPartHeaders(section: String): String {
            val sepIdx = section.indexOf("\r\n\r\n")
            val afterHeaders = section.substring(sepIdx + 4)
            return if (afterHeaders.endsWith("\r\n")) afterHeaders.dropLast(2) else afterHeaders
        }

        private fun extractAppProperties(metaObj: JsonObject): Map<String, String> {
            val propsObj = metaObj["appProperties"] as? JsonObject ?: return emptyMap()
            return buildMap {
                propsObj.forEach { (k, v) -> (v as? JsonPrimitive)?.let { put(k, it.content) } }
            }
        }

        private fun extractQueryParent(q: String): String? =
            Regex("""'((?:[^'\\]|\\.)*)'\s+in\s+parents""").find(q)?.groupValues?.get(1)
                ?.replace("\\'", "'")?.replace("\\\\", "\\")

        private fun extractQueryName(q: String): String? =
            Regex("""name='((?:[^'\\]|\\.)*)'""").find(q)?.groupValues?.get(1)
                ?.replace("\\'", "'")?.replace("\\\\", "\\")

        private fun md5Hex(content: String): String =
            MessageDigest.getInstance("MD5").digest(content.toByteArray(StandardCharsets.UTF_8))
                .joinToString("") { "%02x".format(it) }

        private fun jsonResponse(body: String): MockResponse =
            MockResponse().setResponseCode(200)
                .addHeader("Content-Type", "application/json; charset=utf-8")
                .setBody(body)
    }

    private class ViewModelHarness(
        val driveServer: FakeDriveServer,
        val blobDir: File,
        initialOnline: Boolean = true,
    ) : AutoCloseable {
        val store = InMemoryVaultMetadataStore()
        val blobProtector = FakeBlobProtector()
        var vaultClockMs: Long = System.currentTimeMillis()
        var sessionClockMs: Long = 1_000L

        val sessionScheduler = TestCoroutineScheduler()
        val sessionScope = CoroutineScope(SupervisorJob() + StandardTestDispatcher(sessionScheduler))
        val driveApi = DriveApiClient(
            baseUrl = driveServer.apiBaseUrl,
            uploadBaseUrl = driveServer.uploadBaseUrl,
        )
        val localVault = LocalVaultRepository(
            store = store,
            blobDir = blobDir,
            blobProtector = blobProtector,
            crypto = sharedCrypto,
            clock = { vaultClockMs },
        )
        val networkOnlineFlow = MutableStateFlow(initialOnline)
        val unexpectedErrors = CopyOnWriteArrayList<Throwable>()

        val container: AppContainer
        val sessionSecurity: SessionSecurityController
        val vm: VaultViewModel

        init {
            val noOpContext = allocateWithoutConstructor(NoOpContext::class.java)
            val networkMonitor = allocateWithoutConstructor(NetworkMonitor::class.java)
            setField(networkMonitor, "_isOnline", networkOnlineFlow)
            setField(networkMonitor, "isOnline", networkOnlineFlow.asStateFlow())
            setField(networkMonitor, "registered", AtomicBoolean(false))

            val clipboardCountdown = MutableStateFlow<ClipboardCountdown?>(null)
            val clipboard = allocateWithoutConstructor(SecureClipboardManager::class.java)
            setField(clipboard, "appContext", noOpContext)
            setField(clipboard, "scope", sessionScope)
            setField(clipboard, "clockMs", { sessionClockMs })
            setField(clipboard, "lock", Any())
            setField(clipboard, "_countdown", clipboardCountdown)
            setField(clipboard, "countdown", clipboardCountdown.asStateFlow())

            val screenProtectionMonitor = ScreenProtectionMonitor(appContext = null, clockMs = { sessionClockMs })
            val c = allocateWithoutConstructor(AppContainer::class.java)
            sessionSecurity = SessionSecurityController(
                scope = sessionScope,
                onLockVault = { getField<(() -> Unit)?>(c, "onLockVaultCallback")?.invoke() },
                onRelockSensitiveNote = { getField<(() -> Unit)?>(c, "onRelockSensitiveNoteCallback")?.invoke() },
                clockMs = { sessionClockMs },
            )
            setField(c, "appContext", noOpContext)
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
            container = c

            vm = VaultViewModel(container)
            vm.draftDebounceMs = 50L
            val handler = CoroutineExceptionHandler { _, throwable ->
                val isExpectedAndroidStub = throwable is RuntimeException &&
                    throwable.message?.contains("not mocked", ignoreCase = true) == true
                if (!isExpectedAndroidStub) unexpectedErrors.add(throwable)
            }
            val vmScope = vm.viewModelScope
            setField(vmScope, "coroutineContext", vmScope.coroutineContext + handler)
        }

        fun assertNoUnexpectedCoroutineErrors() {
            if (unexpectedErrors.isNotEmpty()) {
                throw AssertionError(
                    "Unexpected coroutine exception(s): ${unexpectedErrors.joinToString()}",
                    unexpectedErrors.first(),
                )
            }
        }

        fun getFilePasswordChars(): CharArray? = getField(vm, "filePasswordChars")
        fun getCurrentNotePasswordChars(): CharArray? = getField(vm, "currentNotePasswordChars")

        override fun close() {
            runCatching {
                val clearMethod = ViewModel::class.java.getDeclaredMethod("clear\$lifecycle_viewmodel_release")
                clearMethod.isAccessible = true
                clearMethod.invoke(vm)
            }
            runCatching { vm.viewModelScope.cancel() }
            sessionScope.cancel()
        }
    }

    private fun runViewModelTest(block: suspend TestScope.() -> Unit) = runTest(timeout = 120.seconds) {
        val mainDispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(mainDispatcher)
        try {
            block()
        } finally {
            Dispatchers.resetMain()
        }
    }

    private fun TestScope.awaitState(
        harness: ViewModelHarness,
        timeoutMs: Long = 30_000L,
        advanceVirtualMsPerStep: Long = 100L,
        description: String = "expected UI state",
        predicate: (VaultUiState) -> Boolean,
    ): VaultUiState {
        val deadline = System.nanoTime() + timeoutMs * 1_000_000L
        while (System.nanoTime() < deadline) {
            harness.assertNoUnexpectedCoroutineErrors()
            testScheduler.runCurrent()
            val cur = harness.vm.uiState.value
            if (predicate(cur)) return cur
            if (advanceVirtualMsPerStep > 0L) {
                testScheduler.advanceTimeBy(advanceVirtualMsPerStep)
                testScheduler.runCurrent()
                val after = harness.vm.uiState.value
                if (predicate(after)) return after
            }
            Thread.sleep(10L)
        }
        harness.assertNoUnexpectedCoroutineErrors()
        val s = harness.vm.uiState.value
        fail(
            "Timed out waiting for $description. State: screen=${s.screen}, mode=${s.mode}, " +
                "busy=${s.busyMessage}, toast=${s.toastMessage}, alert=${s.alertDialog}, " +
                "openNote=${s.openNote?.let { "${it.name}(id=${it.id},sens=${it.isSensitive},dirty=${it.isDirty})" }}",
        )
        error("Unreachable")
    }

    private fun TestScope.awaitCallback(
        harness: ViewModelHarness,
        resultRef: AtomicReference<Pair<Boolean, String?>>,
        description: String = "transition callback",
    ): String? {
        val deadline = System.nanoTime() + 30_000L * 1_000_000L
        while (System.nanoTime() < deadline) {
            harness.assertNoUnexpectedCoroutineErrors()
            testScheduler.runCurrent()
            val pair = resultRef.get()
            if (pair != null && pair.first) return pair.second
            testScheduler.advanceTimeBy(100L)
            testScheduler.runCurrent()
            Thread.sleep(10L)
        }
        fail("Timed out waiting for $description")
        error("Unreachable")
    }

    private fun TestScope.setupOnlineVault(
        harness: ViewModelHarness,
        masterPassword: String = "MasterPass#2027!Strong",
        trustDevice: Boolean = true,
    ) {
        val vm = harness.vm
        vm.onGoogleTokenAcquired("tok-test")
        awaitState(harness, description = "SETUP screen") {
            it.screen == VaultScreen.SETUP && it.busyMessage == null
        }
        vm.completeSetup(masterPassword, masterPassword, trustDevice = trustDevice)
        awaitState(harness, description = "RECOVERY_CODES screen") {
            it.screen == VaultScreen.RECOVERY_CODES && it.recoveryCodesFlow != null && it.busyMessage == null
        }
        vm.confirmRecoveryCodesSaved()
        awaitState(harness, description = "MAIN screen") {
            it.screen == VaultScreen.MAIN && it.recoveryCodesFlow == null && it.busyMessage == null
        }
    }

    private fun paragraphBlocks(vararg lines: String): List<NoteBlock> =
        lines.map { text ->
            NoteBlock.ParagraphBlock(
                id = newBlockId(),
                segments = listOf(StyledSegment(text = text)),
            )
        }

    // =========================================================================
    // 1. Pure Unit Tests: NoteSensitivityPolicy
    // =========================================================================

    @Test
    fun policy_validateTransitionInputs_enforcesAllRules() {
        // CONVERT_TO_SENSITIVE
        assertEquals(
            "The password must be at least 8 characters long.",
            NoteSensitivityPolicy.validateTransitionInputs(
                NoteSensitivityAction.CONVERT_TO_SENSITIVE, "", "short7!", "short7!",
            ),
        )
        assertEquals(
            "The two passwords don't match.",
            NoteSensitivityPolicy.validateTransitionInputs(
                NoteSensitivityAction.CONVERT_TO_SENSITIVE, "", "ValidPass123", "Different123",
            ),
        )
        assertNull(
            NoteSensitivityPolicy.validateTransitionInputs(
                NoteSensitivityAction.CONVERT_TO_SENSITIVE, "", "ValidPass123", "ValidPass123",
            ),
        )

        // CHANGE_PASSWORD
        assertEquals(
            "Please enter the current note password.",
            NoteSensitivityPolicy.validateTransitionInputs(
                NoteSensitivityAction.CHANGE_PASSWORD, "", "NewValidPass1", "NewValidPass1",
            ),
        )
        assertEquals(
            "The password must be at least 8 characters long.",
            NoteSensitivityPolicy.validateTransitionInputs(
                NoteSensitivityAction.CHANGE_PASSWORD, "OldValidPass1", "tiny", "tiny",
            ),
        )
        assertEquals(
            "The two passwords don't match.",
            NoteSensitivityPolicy.validateTransitionInputs(
                NoteSensitivityAction.CHANGE_PASSWORD, "OldValidPass1", "NewValidPass1", "NewValidPass2",
            ),
        )
        assertEquals(
            "The new password must be different from the current password.",
            NoteSensitivityPolicy.validateTransitionInputs(
                NoteSensitivityAction.CHANGE_PASSWORD, "SameValidPass1", "SameValidPass1", "SameValidPass1",
            ),
        )
        assertNull(
            NoteSensitivityPolicy.validateTransitionInputs(
                NoteSensitivityAction.CHANGE_PASSWORD, "OldValidPass1", "NewValidPass1", "NewValidPass1",
            ),
        )

        // CONVERT_TO_NORMAL
        assertEquals(
            "Please enter the current note password.",
            NoteSensitivityPolicy.validateTransitionInputs(
                NoteSensitivityAction.CONVERT_TO_NORMAL, "", "", "",
            ),
        )
        assertNull(
            NoteSensitivityPolicy.validateTransitionInputs(
                NoteSensitivityAction.CONVERT_TO_NORMAL, "CurrentPass1", "", "",
            ),
        )
    }

    @Test
    fun policy_buildConvertedNoteMeta_preservesMetadataAcrossAllNoteTypes() {
        val stamp = "2027-01-02T09:15"

        // Rich-text -> Sensitive
        val rtToSens = NoteSensitivityPolicy.buildConvertedNoteMeta(
            existingMeta = mapOf(
                "DateTimeCreated" to "2026-05-01T10:00",
                "DateTimeModified" to "2026-06-01T11:00",
                "CreationMethod" to "new",
                "FileType" to "richtext",
            ),
            targetSensitive = true,
            isMedia = false,
            stamp = stamp,
        )
        assertEquals("2026-05-01T10:00", rtToSens["DateTimeCreated"])
        assertEquals(stamp, rtToSens["DateTimeModified"])
        assertEquals("new", rtToSens["CreationMethod"])
        assertEquals("richtext", rtToSens["FileType"])
        assertEquals("yes", rtToSens["Sensitive"])

        // Sensitive Rich-text -> Normal (strictly omits Sensitive)
        val sensToNormal = NoteSensitivityPolicy.buildConvertedNoteMeta(
            existingMeta = rtToSens,
            targetSensitive = false,
            isMedia = false,
            stamp = "2027-01-02T10:00",
        )
        assertEquals("2026-05-01T10:00", sensToNormal["DateTimeCreated"])
        assertEquals("2027-01-02T10:00", sensToNormal["DateTimeModified"])
        assertEquals("new", sensToNormal["CreationMethod"])
        assertEquals("richtext", sensToNormal["FileType"])
        assertFalse("Sensitive key MUST be omitted when targetSensitive=false", sensToNormal.containsKey("Sensitive"))

        // Uploaded PNG / Audio / PDF / UNKNOWN
        for (ft in listOf("image", "audio", "application/pdf", "UNKNOWN")) {
            val mediaSens = NoteSensitivityPolicy.buildConvertedNoteMeta(
                existingMeta = mapOf(
                    "DateTimeCreated" to "2026-07-07T08:00",
                    "CreationMethod" to "upload",
                    "FileType" to ft,
                ),
                targetSensitive = true,
                isMedia = true,
                fallbackFileType = "UNKNOWN",
                stamp = stamp,
            )
            assertEquals("2026-07-07T08:00", mediaSens["DateTimeCreated"])
            assertEquals("upload", mediaSens["CreationMethod"])
            assertEquals(ft, mediaSens["FileType"])
            assertEquals("yes", mediaSens["Sensitive"])

            val mediaNorm = NoteSensitivityPolicy.buildConvertedNoteMeta(
                existingMeta = mediaSens,
                targetSensitive = false,
                isMedia = true,
                fallbackFileType = "UNKNOWN",
                stamp = stamp,
            )
            assertEquals("upload", mediaNorm["CreationMethod"])
            assertEquals(ft, mediaNorm["FileType"])
            assertFalse(mediaNorm.containsKey("Sensitive"))
        }

        // Legacy note with empty existingMeta falls back cleanly
        val legacy = NoteSensitivityPolicy.buildConvertedNoteMeta(
            existingMeta = emptyMap(),
            targetSensitive = true,
            isMedia = true,
            fallbackFileType = "image",
            stamp = stamp,
        )
        assertEquals(stamp, legacy["DateTimeCreated"])
        assertEquals(stamp, legacy["DateTimeModified"])
        assertEquals("upload", legacy["CreationMethod"])
        assertEquals("image", legacy["FileType"])
        assertEquals("yes", legacy["Sensitive"])
    }

    @Test
    fun policy_remapSettingsForNoteReplacement_isLosslessAndPreservesExtraFields() {
        val original = SettingsJson(
            session_timeout_seconds = 600,
            app_theme = "Dark",
            device_epoch = 4,
            pinned_ids = listOf("other-1", "old-id", "other-2"),
            note_tags = mapOf(
                "other-1" to listOf("work"),
                "old-id" to listOf("finance", "shared"),
                "new-id" to listOf("shared", "existing"),
            ),
            totp = TotpConfig(enabled = true, secret = "JBSWY3DPEHPK3PXP"),
            offlineCacheScope = "selected",
            offlineSelectedIds = listOf("old-id", "other-2"),
            noteExpiries = mapOf(
                "old-id" to NoteExpiryMeta(
                    date = "2028-03-15",
                    label = "Passport",
                    entries = listOf(
                        NoteExpiryEntry("2028-03-15", "Passport"),
                        NoteExpiryEntry("2029-01-01", "Visa"),
                    ),
                ),
            ),
            scratchpadNoteId = "old-id",
            trashedNotes = mapOf("trash-1" to TrashedNoteMeta("Old", "2026-12-01", false)),
            customTemplates = listOf(CustomTemplateEntry("t1", "Bank", "<div>Bank</div>")),
            trustedDevices = mapOf("dev-1" to TrustedDeviceEntry(label = "Pixel", platform = "Android")),
            adminDeviceIds = listOf("dev-pc-1"),
            extraFields = mapOf(
                "future_web_flag" to JsonPrimitive(true),
                "future_nested" to buildJsonObject { put("k", "v") },
            ),
        )

        // Detach scratchpad when converting to Sensitive
        val remappedDetach = NoteSensitivityPolicy.remapSettingsForNoteReplacement(
            settings = original,
            oldId = "old-id",
            newId = "new-id",
            detachScratchpad = true,
        )
        assertTrue(remappedDetach.changed)
        assertTrue(remappedDetach.detachedScratchpad)
        assertEquals(listOf("other-1", "new-id", "other-2"), remappedDetach.settings.pinned_ids)
        assertEquals(listOf("work"), remappedDetach.settings.note_tags?.get("other-1"))
        assertNull(remappedDetach.settings.note_tags?.get("old-id"))
        assertEquals(listOf("shared", "existing", "finance"), remappedDetach.settings.note_tags?.get("new-id"))
        assertEquals(listOf("new-id", "other-2"), remappedDetach.settings.offlineSelectedIds)
        assertFalse(remappedDetach.settings.noteExpiries.containsKey("old-id"))
        assertEquals(2, remappedDetach.settings.noteExpiries["new-id"]?.allEntries()?.size)
        assertNull(remappedDetach.settings.scratchpadNoteId)
        // Unrelated & unknown extraFields preserved verbatim!
        assertEquals(600, remappedDetach.settings.session_timeout_seconds)
        assertEquals("Dark", remappedDetach.settings.app_theme)
        assertEquals(4, remappedDetach.settings.device_epoch)
        assertEquals("JBSWY3DPEHPK3PXP", remappedDetach.settings.totp?.secret)
        assertEquals(original.trashedNotes, remappedDetach.settings.trashedNotes)
        assertEquals(original.customTemplates, remappedDetach.settings.customTemplates)
        assertEquals(original.trustedDevices, remappedDetach.settings.trustedDevices)
        assertEquals(original.adminDeviceIds, remappedDetach.settings.adminDeviceIds)
        assertEquals(original.extraFields, remappedDetach.settings.extraFields)

        // Preserve scratchpad ID (remap oldId -> newId) when detachScratchpad = false
        val remappedKeepScratch = NoteSensitivityPolicy.remapSettingsForNoteReplacement(
            settings = original,
            oldId = "old-id",
            newId = "new-id",
            detachScratchpad = false,
        )
        assertTrue(remappedKeepScratch.changed)
        assertFalse(remappedKeepScratch.detachedScratchpad)
        assertEquals("new-id", remappedKeepScratch.settings.scratchpadNoteId)

        // Unreferenced ID -> changed = false
        val noop = NoteSensitivityPolicy.remapSettingsForNoteReplacement(
            settings = original,
            oldId = "not-referenced",
            newId = "fresh-id",
            detachScratchpad = true,
        )
        assertFalse(noop.changed)
        assertFalse(noop.detachedScratchpad)
        assertEquals(original, noop.settings)
    }

    @Test
    fun policy_isDesignatedOrActiveScratchpad_detectsExplicitAndImplicitScratchpads() {
        val scratchEntry = DriveFileEntry("id-1", "Scratchpad", appProperties = mapOf("FileType" to "richtext"))
        val otherEntry = DriveFileEntry("id-2", "Notes", appProperties = mapOf("FileType" to "richtext"))
        val sensScratch = DriveFileEntry(
            "id-3",
            "Scratchpad",
            appProperties = mapOf("FileType" to "richtext", "Sensitive" to "yes"),
        )
        val imgScratch = DriveFileEntry("id-4", "Scratchpad", appProperties = mapOf("FileType" to "image"))

        // Explicit designation takes priority
        val explicitSettings = SettingsJson(scratchpadNoteId = "id-2")
        assertTrue(NoteSensitivityPolicy.isDesignatedOrActiveScratchpad(otherEntry, explicitSettings, listOf(scratchEntry, otherEntry)))
        assertFalse(NoteSensitivityPolicy.isDesignatedOrActiveScratchpad(scratchEntry, explicitSettings, listOf(scratchEntry, otherEntry)))

        // Implicit Scratchpad when no designated ID
        val emptySettings = SettingsJson(scratchpadNoteId = null)
        assertTrue(NoteSensitivityPolicy.isDesignatedOrActiveScratchpad(scratchEntry, emptySettings, listOf(sensScratch, scratchEntry, otherEntry)))
        assertFalse(NoteSensitivityPolicy.isDesignatedOrActiveScratchpad(sensScratch, emptySettings, listOf(sensScratch, scratchEntry)))
        assertFalse(NoteSensitivityPolicy.isDesignatedOrActiveScratchpad(imgScratch, emptySettings, listOf(imgScratch)))
    }

    // =========================================================================
    // 2. Integration Test: Written Note + Unsaved Edits + Metadata + Draft -> Sensitive
    // =========================================================================

    @Test
    fun richTextNote_withUnsavedEditsPinTagExpiryOfflineAndDraft_convertToSensitiveIsCleanSlate() = runViewModelTest {
        FakeDriveServer().use { server ->
            ViewModelHarness(server, tempFolder.newFolder("blobs-rt")).use { harness ->
                setupOnlineVault(harness, trustDevice = true)
                val vm = harness.vm

                // Create normal note with login credentials so Autofill Bridge indexes it
                vm.createNewNote(name = "Bank Account", sensitive = false)
                val createdState = awaitState(harness, description = "new note created") {
                    it.openNote?.name == "Bank Account" && it.busyMessage == null
                }
                val oldId = createdState.openNote!!.id
                val origCreatedStamp = createdState.openNote.meta["DateTimeCreated"]

                vm.updateBlocks(
                    paragraphBlocks(
                        "https://bank.example.com",
                        "Username: alice@bank.example.com",
                        "Password: InitialSecret#11",
                    ),
                )
                vm.saveCurrentNote()
                awaitState(harness, description = "saved initial note") {
                    it.openNote?.isDirty == false && it.busyMessage == null
                }

                // Confirm Autofill Bridge indexed this normal note before conversion
                assertNotNull(
                    "Normal login note should be indexed in AutofillSessionBridge before conversion",
                    harness.container.autofillSessionBridge.snapshotEntries().firstOrNull { it.entryId == oldId },
                )

                // Add Pin, Tag, Expiry, Selective Offline
                vm.togglePinCurrentNote()
                awaitState(harness, description = "pinned") { oldId in it.pinnedIds }
                vm.addTagToCurrentNote("banking")
                awaitState(harness, description = "tagged") { it.noteTagsMap[oldId]?.contains("banking") == true }
                vm.setNoteExpiry(oldId, "2028-06-30", "Card Renewal")
                awaitState(harness, description = "expiry set") { it.settings.noteExpiries.containsKey(oldId) }
                vm.toggleNoteOfflineSelected(oldId)
                awaitState(harness, description = "offline selected") { oldId in it.settings.offlineSelectedIds }

                // Make an UNSAVED edit (and wait past draft debounce so an encrypted draft is written!)
                vm.updateBlocks(
                    paragraphBlocks(
                        "https://bank.example.com",
                        "Username: alice@bank.example.com",
                        "Password: UnsavedEditedSecret#99",
                    ),
                )
                awaitState(harness, description = "note marked dirty") { it.openNote?.isDirty == true }
                // Wait for debounced encrypted draft write (Argon2id on Dispatchers.IO can exceed 300ms on slow CI VMs)
                val fp = harness.getFilePasswordChars()!!.copyOf()
                var draftPresent = false
                val draftDeadline = System.nanoTime() + 10_000L * 1_000_000L
                while (System.nanoTime() < draftDeadline) {
                    testScheduler.advanceTimeBy(100L)
                    testScheduler.runCurrent()
                    if (harness.localVault.loadEditDraft(oldId, fp) != null) {
                        draftPresent = true
                        break
                    }
                    Thread.sleep(25L)
                }
                assertTrue("Expected encrypted edit draft for normal note before conversion", draftPresent)

                // Convert to Sensitive Note!
                val cbRef = AtomicReference<Pair<Boolean, String?>>()
                vm.convertCurrentNoteToSensitive("NoteSecret#2027", "NoteSecret#2027") { err ->
                    cbRef.set(true to err)
                }
                val err = awaitCallback(harness, cbRef, "convert to sensitive callback")
                assertNull("Expected successful conversion, got error: $err", err)

                val after = awaitState(harness, description = "converted sensitive note open") {
                    it.openNote?.isSensitive == true && it.openNote.id != oldId && it.busyMessage == null
                }
                val newId = after.openNote!!.id
                assertNotEquals("Clean-slate conversion must create a brand-new Drive file ID", oldId, newId)
                assertEquals("Bank Account", after.openNote.name)
                assertEquals("yes", after.openNote.meta["Sensitive"])
                assertEquals(origCreatedStamp, after.openNote.meta["DateTimeCreated"])
                assertEquals("richtext", after.openNote.meta["FileType"])
                assertEquals("new", after.openNote.meta["CreationMethod"])
                assertFalse("Converted note should no longer be dirty", after.openNote.isDirty)
                assertTrue(
                    "Unsaved edit content MUST be included in converted sensitive note",
                    HtmlCodec.serializeBlocksToHtml(after.openNote.blocks).contains("UnsavedEditedSecret#99"),
                )

                // Old Drive file MUST be permanently deleted (0 unprotected revisions remain!)
                assertNull("Old unprotected Drive file must be permanently deleted", server.getById(oldId))
                val newDriveFile = server.getById(newId)
                assertNotNull("New Drive file must exist", newDriveFile)
                assertEquals("yes", newDriveFile!!.appProperties["Sensitive"])
                assertEquals(1, newDriveFile.revisions.size)

                // Verify outer + inner double encryption on Google Drive
                val outerPlain = sharedCrypto.decryptData(newDriveFile.content, fp)
                assertTrue("Drive payload must carry Sensitive v1 envelope prefix", SensitiveNote.isSensitiveContent(outerPlain))
                val innerCipher = SensitiveNote.unwrapSensitive(outerPlain)
                val innerPlain = sharedCrypto.decryptData(innerCipher, "NoteSecret#2027".toCharArray())
                assertTrue(innerPlain.contains("UnsavedEditedSecret#99"))

                // Settings remapped cleanly from oldId -> newId
                assertTrue(newId in after.pinnedIds)
                assertFalse(oldId in after.pinnedIds)
                assertEquals(listOf("banking"), after.noteTagsMap[newId])
                assertNull(after.noteTagsMap[oldId])
                assertTrue(after.settings.noteExpiries.containsKey(newId))
                assertFalse(after.settings.noteExpiries.containsKey(oldId))
                assertTrue(newId in after.settings.offlineSelectedIds)
                assertFalse(oldId in after.settings.offlineSelectedIds)

                // Encrypted draft for oldId purged
                assertNull(harness.localVault.loadEditDraft(oldId, fp))

                // Autofill Bridge scrubbed of BOTH oldId and newId!
                val autofillIds = harness.container.autofillSessionBridge.snapshotEntries().map { it.entryId }
                assertFalse("Old ID must be scrubbed from Autofill Bridge", oldId in autofillIds)
                assertFalse("Converted Sensitive Note must NEVER be indexed in Autofill Bridge", newId in autofillIds)

                // Sensitive auto-relock timer MUST be active!
                harness.sessionSecurity.sensitiveRelockSeconds = 15
                harness.sessionSecurity.onAppBackgrounded()
                harness.sessionClockMs += 20_000L
                harness.sessionSecurity.onAppForegrounded()
                val relocked = awaitState(harness, description = "sensitive note auto-relocked") {
                    it.openNote == null && it.screen == VaultScreen.MAIN
                }
                assertNull("Note password must be wiped on relock", harness.getCurrentNotePasswordChars())
                assertEquals(VaultScreen.MAIN, relocked.screen)

                // Re-opening converted note prompts for password; wrong fails, right opens with unsaved edit intact!
                val entry = relocked.entries.first { it.id == newId }
                vm.selectNote(entry)
                awaitState(harness, description = "sensitive password prompt") {
                    it.pendingSensitiveUnlock?.entry?.id == newId
                }
                vm.submitSensitiveNotePassword("WrongPassword99")
                awaitState(harness, description = "wrong password rejected") {
                    it.pendingSensitiveUnlock?.error != null
                }
                vm.submitSensitiveNotePassword("NoteSecret#2027")
                val reopened = awaitState(harness, description = "reopened with right password") {
                    it.openNote?.id == newId && it.pendingSensitiveUnlock == null
                }
                assertTrue(
                    HtmlCodec.serializeBlocksToHtml(reopened.openNote!!.blocks).contains("UnsavedEditedSecret#99"),
                )
            }
        }
    }

    // =========================================================================
    // 3. Integration Test: Uploaded Media/Binary Files (PNG + PDF + UNKNOWN)
    //    Convert to Sensitive -> Change Password -> Convert to Normal
    // =========================================================================

    @Test
    fun uploadedBinaryNotes_pngPdfAndGenericBin_preserveExactBytesAcrossFullLifecycle() = runViewModelTest {
        FakeDriveServer().use { server ->
            ViewModelHarness(server, tempFolder.newFolder("blobs-media")).use { harness ->
                setupOnlineVault(harness, trustDevice = true)
                val vm = harness.vm
                val fp = harness.getFilePasswordChars()!!.copyOf()

                data class UploadCase(
                    val fileName: String,
                    val bytes: ByteArray,
                    val expectedFileType: String,
                    val expectedViewMode: NoteViewMode,
                )

                val cases = listOf(
                    UploadCase("photo.png", SAMPLE_PNG_BYTES, "image", NoteViewMode.IMAGE),
                    UploadCase("statement.pdf", SAMPLE_PDF_BYTES, "application/pdf", NoteViewMode.PDF),
                    UploadCase("archive.bin", SAMPLE_GENERIC_BIN_BYTES, "UNKNOWN", NoteViewMode.UNDISPLAYABLE),
                )

                for (tc in cases) {
                    vm.uploadFile(tc.fileName, tc.bytes, sensitive = false)
                    val uploaded = awaitState(harness, description = "uploaded ${tc.fileName}") {
                        it.openNote?.name == tc.fileName && it.busyMessage == null
                    }
                    val id0 = uploaded.openNote!!.id
                    assertEquals(tc.expectedViewMode, uploaded.openNote.viewMode)
                    assertEquals(tc.expectedFileType, uploaded.openNote.meta["FileType"])
                    assertEquals("upload", uploaded.openNote.meta["CreationMethod"])

                    // 1) Normal -> Sensitive
                    val toSensCb = AtomicReference<Pair<Boolean, String?>>()
                    vm.convertCurrentNoteToSensitive("MediaPwd1#2027", "MediaPwd1#2027") { err ->
                        toSensCb.set(true to err)
                    }
                    assertNull(awaitCallback(harness, toSensCb, "${tc.fileName} to sensitive"))
                    val s1 = awaitState(harness, description = "${tc.fileName} sensitive") {
                        it.openNote?.isSensitive == true && it.openNote.id != id0 && it.busyMessage == null
                    }
                    val id1 = s1.openNote!!.id
                    assertNull(server.getById(id0))
                    assertEquals(tc.expectedFileType, s1.openNote.meta["FileType"])
                    assertEquals("upload", s1.openNote.meta["CreationMethod"])
                    assertEquals("yes", s1.openNote.meta["Sensitive"])
                    assertEquals(tc.expectedViewMode, s1.openNote.viewMode)
                    assertArrayEquals(
                        "Bytes must match after Normal -> Sensitive for ${tc.fileName}",
                        tc.bytes,
                        NoteExport.dataUrlToBytes(s1.openNote.mediaDataUrl!!)?.second,
                    )

                    // 2) Sensitive -> Change Password
                    val changeCb = AtomicReference<Pair<Boolean, String?>>()
                    vm.changeCurrentNotePassword("MediaPwd1#2027", "MediaPwd2#2027", "MediaPwd2#2027") { err ->
                        changeCb.set(true to err)
                    }
                    assertNull(awaitCallback(harness, changeCb, "${tc.fileName} change password"))
                    val s2 = awaitState(harness, description = "${tc.fileName} password changed") {
                        it.openNote?.isSensitive == true && it.openNote.id != id1 && it.busyMessage == null
                    }
                    val id2 = s2.openNote!!.id
                    assertNull(server.getById(id1))
                    assertEquals(tc.expectedFileType, s2.openNote.meta["FileType"])
                    assertEquals("upload", s2.openNote.meta["CreationMethod"])
                    assertEquals("yes", s2.openNote.meta["Sensitive"])
                    assertArrayEquals(
                        "Bytes must match after Change Password for ${tc.fileName}",
                        tc.bytes,
                        NoteExport.dataUrlToBytes(s2.openNote.mediaDataUrl!!)?.second,
                    )
                    // Confirm old password fails & new password decrypts Drive ciphertext
                    val driveOuter2 = sharedCrypto.decryptData(server.getById(id2)!!.content, fp)
                    val driveInner2 = SensitiveNote.unwrapSensitive(driveOuter2)
                    assertNull(runCatching { sharedCrypto.decryptData(driveInner2, "MediaPwd1#2027".toCharArray()) }.getOrNull())
                    val decrypted2 = sharedCrypto.decryptData(driveInner2, "MediaPwd2#2027".toCharArray())
                    assertArrayEquals(tc.bytes, NoteExport.dataUrlToBytes(decrypted2)?.second)

                    // 3) Sensitive -> Normal
                    val toNormCb = AtomicReference<Pair<Boolean, String?>>()
                    vm.convertCurrentNoteToNormal("MediaPwd2#2027") { err ->
                        toNormCb.set(true to err)
                    }
                    assertNull(awaitCallback(harness, toNormCb, "${tc.fileName} to normal"))
                    val s3 = awaitState(harness, description = "${tc.fileName} normal") {
                        it.openNote?.isSensitive == false && it.openNote.id != id2 && it.busyMessage == null
                    }
                    val id3 = s3.openNote!!.id
                    assertNull(server.getById(id2))
                    assertEquals(tc.expectedFileType, s3.openNote.meta["FileType"])
                    assertEquals("upload", s3.openNote.meta["CreationMethod"])
                    assertFalse("Sensitive key must be removed", s3.openNote.meta.containsKey("Sensitive"))
                    assertFalse(
                        "Drive appProperties must omit Sensitive",
                        server.getById(id3)!!.appProperties.containsKey("Sensitive"),
                    )
                    val driveOuter3 = sharedCrypto.decryptData(server.getById(id3)!!.content, fp)
                    assertFalse("Drive payload must not have sensitive prefix", SensitiveNote.isSensitiveContent(driveOuter3))
                    assertArrayEquals(
                        "Bytes must match byte-for-byte after Sensitive -> Normal for ${tc.fileName}",
                        tc.bytes,
                        NoteExport.dataUrlToBytes(driveOuter3)?.second,
                    )
                }
            }
        }
    }

    // =========================================================================
    // 4. Integration Test: Quick Scratchpad Detachment + setScratchpadNote Guard
    // =========================================================================

    @Test
    fun scratchpad_convertToSensitiveDetachesAndNextAppendCreatesFreshNormalScratchpad() = runViewModelTest {
        FakeDriveServer().use { server ->
            ViewModelHarness(server, tempFolder.newFolder("blobs-scratch")).use { harness ->
                setupOnlineVault(harness, trustDevice = true)
                val vm = harness.vm

                // Append to Quick Scratchpad -> creates & designates "Scratchpad"
                vm.appendToScratchpad("First quick thought")
                val afterAppend = awaitState(harness, description = "scratchpad created") {
                    it.settings.scratchpadNoteId != null && !it.scratchpadState.isLoading
                }
                val scratchId = afterAppend.settings.scratchpadNoteId!!
                val scratchEntry = afterAppend.entries.first { it.id == scratchId }
                assertEquals("Scratchpad", scratchEntry.name)

                // Open Scratchpad note and verify isCurrentNoteActiveScratchpad() == true
                vm.selectNote(scratchEntry)
                awaitState(harness, description = "scratchpad opened") { it.openNote?.id == scratchId }
                assertTrue(vm.isCurrentNoteActiveScratchpad())

                // Convert Scratchpad to Sensitive Note -> detaches scratchpadNoteId!
                val cbRef = AtomicReference<Pair<Boolean, String?>>()
                vm.convertCurrentNoteToSensitive("ScratchPwd#2027", "ScratchPwd#2027") { err ->
                    cbRef.set(true to err)
                }
                assertNull(awaitCallback(harness, cbRef, "scratchpad convert to sensitive"))
                val afterConvert = awaitState(harness, description = "scratchpad converted & detached") {
                    it.openNote?.isSensitive == true && it.settings.scratchpadNoteId == null && it.busyMessage == null
                }
                val newSensitiveId = afterConvert.openNote!!.id
                assertFalse(vm.isCurrentNoteActiveScratchpad())
                assertNull(
                    "resolveScratchpadEntry must skip now-sensitive Scratchpad",
                    vm.resolveScratchpadEntry(afterConvert.entries, afterConvert.settings.scratchpadNoteId),
                )

                // setScratchpadNote MUST refuse designating a Sensitive Note!
                vm.setScratchpadNote(newSensitiveId)
                val afterRefuse = awaitState(harness, description = "refuse setting sensitive note as scratchpad") {
                    it.toastMessage == "Sensitive notes cannot be set as Quick Scratchpad."
                }
                assertNull(afterRefuse.settings.scratchpadNoteId)

                // Subsequent appendToScratchpad cleanly creates a brand-new normal Scratchpad note!
                vm.appendToScratchpad("Fresh normal note line")
                val afterFreshAppend = awaitState(harness, description = "fresh normal scratchpad created") {
                    it.settings.scratchpadNoteId != null &&
                        it.settings.scratchpadNoteId != newSensitiveId &&
                        !it.scratchpadState.isLoading
                }
                val freshScratchId = afterFreshAppend.settings.scratchpadNoteId!!
                val freshEntry = afterFreshAppend.entries.first { it.id == freshScratchId }
                assertNotEquals(newSensitiveId, freshScratchId)
                assertNotEquals("yes", freshEntry.appProperties["Sensitive"])
                assertTrue(afterFreshAppend.scratchpadState.previewText.contains("Fresh normal note line"))
            }
        }
    }

    // =========================================================================
    // 5. Integration Test: Wrong Current Password, Same Password, Settings Rollback
    // =========================================================================

    @Test
    fun changePasswordAndConvertToNormal_rejectWrongPasswordAndRollbackOnSettingsFailure() = runViewModelTest {
        FakeDriveServer().use { server ->
            ViewModelHarness(server, tempFolder.newFolder("blobs-rollback")).use { harness ->
                setupOnlineVault(harness, trustDevice = true)
                val vm = harness.vm

                vm.createNewNote(name = "Top Secret", sensitive = true, notePassword = "CorrectPwd#1")
                val created = awaitState(harness, description = "sensitive note created") {
                    it.openNote?.name == "Top Secret" && it.openNote.isSensitive && it.busyMessage == null
                }
                val origId = created.openNote!!.id
                vm.updateBlocks(paragraphBlocks("Nuclear launch recipe"))
                vm.saveCurrentNote()
                awaitState(harness, description = "saved sensitive note") {
                    it.openNote?.isDirty == false && it.busyMessage == null
                }
                vm.togglePinCurrentNote()
                awaitState(harness, description = "pinned sensitive note") { origId in it.pinnedIds }

                // 1) Wrong current password on Change Password -> cryptographic Drive rejection, Drive untouched
                val wrongChangeRef = AtomicReference<Pair<Boolean, String?>>()
                vm.changeCurrentNotePassword("WrongCurrent#1", "BrandNewPwd#2", "BrandNewPwd#2") { err ->
                    wrongChangeRef.set(true to err)
                }
                assertEquals(
                    "Current note password is incorrect.",
                    awaitCallback(harness, wrongChangeRef, "wrong current password on change"),
                )
                assertNotNull("Original Drive file must remain untouched", server.getById(origId))
                assertEquals(origId, vm.uiState.value.openNote?.id)

                // 2) Same new password rejected before touching Drive
                val samePwdRef = AtomicReference<Pair<Boolean, String?>>()
                vm.changeCurrentNotePassword("CorrectPwd#1", "CorrectPwd#1", "CorrectPwd#1") { err ->
                    samePwdRef.set(true to err)
                }
                assertEquals(
                    "The new password must be different from the current password.",
                    awaitCallback(harness, samePwdRef, "same password rejected"),
                )

                // 3) Wrong current password on Convert to Normal -> cryptographic Drive rejection
                val wrongNormalRef = AtomicReference<Pair<Boolean, String?>>()
                vm.convertCurrentNoteToNormal("WrongCurrent#1") { err ->
                    wrongNormalRef.set(true to err)
                }
                assertEquals(
                    "Current note password is incorrect.",
                    awaitCallback(harness, wrongNormalRef, "wrong current password on convert to normal"),
                )
                assertNotNull(server.getById(origId))

                // 4) Settings write failure triggers atomic rollback: newly created file is deleted, origId stays 100% intact!
                val countBeforeRollback = server.allItems().size
                server.failSettingsWrite.set(true)
                val rollbackRef = AtomicReference<Pair<Boolean, String?>>()
                vm.convertCurrentNoteToNormal("CorrectPwd#1") { err ->
                    rollbackRef.set(true to err)
                }
                assertEquals(
                    "Could not update vault settings. Your original note was not changed.",
                    awaitCallback(harness, rollbackRef, "settings failure rollback"),
                )
                server.failSettingsWrite.set(false)

                assertNotNull("Original Drive file MUST still exist after rollback", server.getById(origId))
                assertEquals(
                    "Orphaned replacement Drive file MUST be rolled back/deleted",
                    countBeforeRollback,
                    server.allItems().size,
                )
                assertEquals(origId, vm.uiState.value.openNote?.id)
                assertTrue(vm.uiState.value.openNote!!.isSensitive)
                assertTrue(origId in vm.uiState.value.pinnedIds)
            }
        }
    }

    // =========================================================================
    // 6. Integration Test: Offline Mode Refusal for All 3 Actions
    // =========================================================================

    @Test
    fun offlineMode_refusesAllThreeSensitivityActionsCleanly() = runViewModelTest {
        FakeDriveServer().use { server ->
            ViewModelHarness(server, tempFolder.newFolder("blobs-offline")).use { harness ->
                setupOnlineVault(harness, trustDevice = true)
                val vm = harness.vm

                vm.createNewNote(name = "Normal Offline", sensitive = false)
                awaitState(harness, description = "normal note ready") {
                    it.openNote?.name == "Normal Offline" && it.busyMessage == null
                }

                // Lock & unlock in OFFLINE mode
                vm.lockNow()
                awaitState(harness, description = "UNLOCK screen") { it.screen == VaultScreen.UNLOCK }
                harness.networkOnlineFlow.value = false
                vm.unlockWithMasterPassword("MasterPass#2027!Strong", trustDevice = true)
                val offlineMain = awaitState(harness, description = "MAIN offline") {
                    it.screen == VaultScreen.MAIN && it.mode == VaultMode.OFFLINE && it.busyMessage == null
                }

                val normalEntry = offlineMain.entries.first { it.name == "Normal Offline" }
                vm.selectNote(normalEntry)
                awaitState(harness, description = "opened normal offline") { it.openNote?.id == normalEntry.id }

                val r1 = AtomicReference<Pair<Boolean, String?>>()
                vm.convertCurrentNoteToSensitive("OfflinePwd#1", "OfflinePwd#1") { err -> r1.set(true to err) }
                assertEquals(
                    "Connect & Sync Google to change sensitive protection.",
                    awaitCallback(harness, r1, "offline convert to sensitive"),
                )

                val r2 = AtomicReference<Pair<Boolean, String?>>()
                vm.changeCurrentNotePassword("OfflinePwd#1", "OfflinePwd#2", "OfflinePwd#2") { err -> r2.set(true to err) }
                assertEquals(
                    "Connect & Sync Google to change sensitive protection.",
                    awaitCallback(harness, r2, "offline change password"),
                )

                val r3 = AtomicReference<Pair<Boolean, String?>>()
                vm.convertCurrentNoteToNormal("OfflinePwd#1") { err -> r3.set(true to err) }
                assertEquals(
                    "Connect & Sync Google to change sensitive protection.",
                    awaitCallback(harness, r3, "offline convert to normal"),
                )
            }
        }
    }
}
