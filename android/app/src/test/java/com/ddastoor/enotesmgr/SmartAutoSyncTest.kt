package com.ddastoor.enotesmgr

import android.app.PendingIntent
import android.content.Context
import android.content.ContextWrapper
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.ddastoor.enotesmgr.core.crypto.PasswordRules
import com.ddastoor.enotesmgr.core.crypto.SodiumCryptoEngine
import com.ddastoor.enotesmgr.core.crypto.decryptData
import com.ddastoor.enotesmgr.core.crypto.encryptData
import com.ddastoor.enotesmgr.core.richtext.HtmlCodec
import com.ddastoor.enotesmgr.core.richtext.NoteBlock
import com.ddastoor.enotesmgr.core.richtext.StyledSegment
import com.ddastoor.enotesmgr.core.richtext.newBlockId
import com.ddastoor.enotesmgr.data.auth.AuthResult
import com.ddastoor.enotesmgr.data.auth.GoogleDriveAuthManager
import com.ddastoor.enotesmgr.data.drive.DriveApiClient
import com.ddastoor.enotesmgr.data.drive.DriveAppMetadata
import com.ddastoor.enotesmgr.data.local.InMemoryVaultMetadataStore
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import com.ddastoor.enotesmgr.data.model.CONFIG_FILE_NAME
import com.ddastoor.enotesmgr.data.model.ConfigJson
import com.ddastoor.enotesmgr.data.model.ENTRIES_FOLDER_NAME
import com.ddastoor.enotesmgr.data.model.VaultJson
import com.ddastoor.enotesmgr.data.network.NetworkMonitor
import com.ddastoor.enotesmgr.security.AndroidKeystoreManager
import com.ddastoor.enotesmgr.security.BlobProtector
import com.ddastoor.enotesmgr.security.ClipboardCountdown
import com.ddastoor.enotesmgr.security.IntegrityChecker
import com.ddastoor.enotesmgr.security.ScreenProtectionMonitor
import com.ddastoor.enotesmgr.security.SecureClipboardManager
import com.ddastoor.enotesmgr.security.SessionSecurityController
import com.ddastoor.enotesmgr.security.ThreatSignals
import com.ddastoor.enotesmgr.viewmodel.ConnectionPillKind
import com.ddastoor.enotesmgr.viewmodel.ConnectionPillState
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
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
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
 * Exhaustive JVM ViewModel integration tests for Android Smart Automatic Background Sync
 * and the Compact Connection Status Pill using real [SodiumCryptoEngine],
 * [LocalVaultRepository], OkHttp [MockWebServer] / [DriveApiClient], and [VaultViewModel].
 */
@OptIn(ExperimentalCoroutinesApi::class)
class SmartAutoSyncTest {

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
    // Test Doubles: NoOpContext, FakeBlobProtector, FakeDriveServer, ViewModelHarness
    // -------------------------------------------------------------------------

    private class NoOpContext : ContextWrapper(null) {
        override fun getApplicationContext(): Context = this
        override fun getSystemService(name: String): Any? = null
    }

    private class FakeBlobProtector : BlobProtector {
        @Volatile
        var isDestroyed: Boolean = false
            private set

        override fun wrap(plaintext: String): String {
            isDestroyed = false
            val encoded = Base64.getEncoder().encodeToString(plaintext.toByteArray(StandardCharsets.UTF_8))
            return "$PREFIX$encoded"
        }

        override fun unwrap(wrapped: String): String {
            check(!isDestroyed) { "Keystore key was destroyed" }
            require(wrapped.startsWith(PREFIX)) { "Blob was not wrapped with BlobProtector" }
            val decoded = Base64.getDecoder().decode(wrapped.removePrefix(PREFIX))
            return String(decoded, StandardCharsets.UTF_8)
        }

        override fun destroyAllKeys() {
            isDestroyed = true
        }

        override fun hardwareBackingDescription(): String = "Test Fake Keystore"

        companion object {
            const val PREFIX = "fakewrap:v1:"
        }
    }

    private class StoredDriveItem(
        val id: String,
        var name: String,
        val parentId: String,
        val mimeType: String,
        val appProperties: MutableMap<String, String> = LinkedHashMap(),
        var content: String = "",
        var modifiedTime: String = Instant.now().toString(),
        var md5Checksum: String? = null,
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
        private val modClockSeq = AtomicInteger(1)

        val totalRequests = AtomicInteger(0)

        init {
            server.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse {
                    return handleRequest(request)
                }
            }
            server.start()
        }

        val apiBaseUrl: String get() = server.url("/drive/v3").toString()
        val uploadBaseUrl: String get() = server.url("/upload/drive/v3").toString()

        fun findByName(name: String): StoredDriveItem? = synchronized(lock) {
            items.values.firstOrNull { it.name == name }
        }

        fun getById(id: String): StoredDriveItem? = synchronized(lock) { items[id] }

        fun simulateRemoteNoteUpdate(fileId: String, newCipherContent: String): StoredDriveItem =
            synchronized(lock) {
                val item = items[fileId] ?: error("Remote Drive file not found: $fileId")
                item.content = newCipherContent
                item.modifiedTime = nextTimestamp()
                item.md5Checksum = md5Hex(newCipherContent)
                item
            }

        fun simulateRemoteNewNote(
            entriesFolderId: String,
            name: String,
            cipherContent: String,
            appProperties: Map<String, String> = DriveAppMetadata.createAppMeta("richtext"),
        ): StoredDriveItem = synchronized(lock) {
            val id = "remote-file-${idSeq.getAndIncrement()}"
            val item = StoredDriveItem(
                id = id,
                name = name,
                parentId = entriesFolderId,
                mimeType = DriveApiClient.TEXT_PLAIN_MIME,
                appProperties = LinkedHashMap(appProperties),
                content = cipherContent,
                modifiedTime = nextTimestamp(),
                md5Checksum = md5Hex(cipherContent),
            )
            items[id] = item
            item
        }

        override fun close() {
            server.shutdown()
        }

        private fun handleRequest(request: RecordedRequest): MockResponse {
            totalRequests.incrementAndGet()
            val auth = request.getHeader("Authorization").orEmpty()
            val bearer = auth.removePrefix("Bearer ").trim()
            if (!auth.startsWith("Bearer ") || bearer.isBlank()) {
                return MockResponse()
                    .setResponseCode(401)
                    .addHeader("Content-Type", "application/json; charset=utf-8")
                    .setBody("""{"error":{"code":401,"message":"Invalid Credentials"}}""")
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
                val excludeFolders = q.contains("mimeType!='${DriveApiClient.FOLDER_MIME}'")
                val matched = synchronized(lock) {
                    items.values.filter { item ->
                        (parentFilter == null || item.parentId == parentFilter) &&
                            (nameFilter == null || item.name == nameFilter) &&
                            (!folderOnly || item.mimeType == DriveApiClient.FOLDER_MIME) &&
                            (!excludeFolders || item.mimeType != DriveApiClient.FOLDER_MIME)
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
                    val contentType = request.getHeader("Content-Type").orEmpty()
                    val (metaObj, fileContent) = parseMultipartRelated(contentType, rawBody)
                    val name = (metaObj["name"] as? JsonPrimitive)?.content.orEmpty()
                    val parentId = ((metaObj["parents"] as? JsonArray)?.firstOrNull() as? JsonPrimitive)?.content.orEmpty()
                    val mimeType = (metaObj["mimeType"] as? JsonPrimitive)?.content ?: DriveApiClient.TEXT_PLAIN_MIME
                    val appProps = extractAppProperties(metaObj)
                    val created = synchronized(lock) {
                        val id = "file-${idSeq.getAndIncrement()}"
                        val item = StoredDriveItem(
                            id = id,
                            name = name,
                            parentId = parentId,
                            mimeType = mimeType,
                            appProperties = LinkedHashMap(appProps),
                            content = fileContent,
                            modifiedTime = nextTimestamp(),
                            md5Checksum = md5Hex(fileContent),
                        )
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
                                ?: return MockResponse().setResponseCode(404).setBody("""{"error":"not_found"}""")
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
                        val uploadType = url.queryParameter("uploadType")
                        val rawBody = request.body.readUtf8()
                        val updated = synchronized(lock) {
                            val item = items[fileId] ?: return@synchronized null
                            when (uploadType) {
                                "multipart" -> {
                                    val contentType = request.getHeader("Content-Type").orEmpty()
                                    val (metaObj, newContent) = parseMultipartRelated(contentType, rawBody)
                                    item.appProperties.putAll(extractAppProperties(metaObj))
                                    item.content = newContent
                                    item.modifiedTime = nextTimestamp()
                                    item.md5Checksum = md5Hex(newContent)
                                }
                                "media" -> {
                                    item.content = rawBody
                                    item.modifiedTime = nextTimestamp()
                                    item.md5Checksum = md5Hex(rawBody)
                                }
                                else -> {
                                    val metaObj = VaultJson.parseToJsonElement(rawBody).jsonObject
                                    (metaObj["name"] as? JsonPrimitive)?.content?.let { item.name = it }
                                    val props = extractAppProperties(metaObj)
                                    if (props.isNotEmpty()) {
                                        item.appProperties.putAll(props)
                                    }
                                    item.modifiedTime = nextTimestamp()
                                }
                            }
                            item
                        } ?: return MockResponse().setResponseCode(404).setBody("""{"error":"not_found"}""")
                        return jsonResponse(VaultJson.encodeToString(JsonObject.serializer(), encodeIdName(updated)))
                    }
                    "DELETE" -> {
                        val deleted = synchronized(lock) {
                            if (!items.containsKey(fileId)) return@synchronized false
                            deleteRecursiveLocked(fileId)
                            true
                        }
                        if (!deleted) return MockResponse().setResponseCode(404)
                        return MockResponse().setResponseCode(204)
                    }
                }
            }

            return MockResponse().setResponseCode(404).setBody("""{"error":"unhandled_route","path":"$path"}""")
        }

        private fun deleteRecursiveLocked(id: String) {
            val childIds = items.values.filter { it.parentId == id }.map { it.id }
            for (childId in childIds) {
                deleteRecursiveLocked(childId)
            }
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

        private fun nextTimestamp(): String {
            val seq = modClockSeq.getAndIncrement()
            return Instant.ofEpochSecond(1_760_000_000L + seq * 60L).toString()
        }

        private fun parseMultipartRelated(contentType: String, rawBody: String): Pair<JsonObject, String> {
            val boundary = Regex("boundary=([^;\\s]+)").find(contentType)?.groupValues?.get(1)
                ?: error("Missing multipart boundary in Content-Type: $contentType")
            val parts = rawBody.split("--$boundary")
            require(parts.size >= 3) { "Expected at least 2 multipart sections, got ${parts.size}" }
            val metaPart = stripPartHeaders(parts[1])
            val contentPart = stripPartHeaders(parts[2])
            return VaultJson.parseToJsonElement(metaPart).jsonObject to contentPart
        }

        private fun stripPartHeaders(section: String): String {
            val sepIdx = section.indexOf("\r\n\r\n")
            require(sepIdx >= 0) { "Malformed multipart section" }
            val afterHeaders = section.substring(sepIdx + 4)
            return if (afterHeaders.endsWith("\r\n")) {
                afterHeaders.substring(0, afterHeaders.length - 2)
            } else {
                afterHeaders
            }
        }

        private fun extractAppProperties(metaObj: JsonObject): Map<String, String> {
            val propsObj = metaObj["appProperties"] as? JsonObject ?: return emptyMap()
            return buildMap {
                propsObj.forEach { (k, v) ->
                    val prim = v as? JsonPrimitive
                    if (prim != null) {
                        put(k, prim.content)
                    }
                }
            }
        }

        private fun extractQueryParent(q: String): String? {
            val match = Regex("""'((?:[^'\\]|\\.)*)'\s+in\s+parents""").find(q) ?: return null
            return unescapeQuery(match.groupValues[1])
        }

        private fun extractQueryName(q: String): String? {
            val match = Regex("""name='((?:[^'\\]|\\.)*)'""").find(q) ?: return null
            return unescapeQuery(match.groupValues[1])
        }

        private fun unescapeQuery(raw: String): String =
            raw.replace("\\'", "'").replace("\\\\", "\\")

        private fun md5Hex(content: String): String {
            val digest = MessageDigest.getInstance("MD5").digest(content.toByteArray(StandardCharsets.UTF_8))
            return digest.joinToString("") { "%02x".format(it) }
        }

        private fun jsonResponse(body: String): MockResponse =
            MockResponse()
                .setResponseCode(200)
                .addHeader("Content-Type", "application/json; charset=utf-8")
                .setBody(body)
    }

    private class ViewModelHarness(
        val driveServer: FakeDriveServer,
        val blobDir: File,
        initialOnline: Boolean = true,
    ) : AutoCloseable {
        val appContext: Context = allocateWithoutConstructor(NoOpContext::class.java)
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
        val vm: VaultViewModel

        init {
            val networkMonitor = allocateWithoutConstructor(NetworkMonitor::class.java)
            setField(networkMonitor, "_isOnline", networkOnlineFlow)
            setField(networkMonitor, "isOnline", networkOnlineFlow.asStateFlow())
            setField(networkMonitor, "registered", AtomicBoolean(false))

            val clipboardCountdown = MutableStateFlow<ClipboardCountdown?>(null)
            val clipboard = allocateWithoutConstructor(SecureClipboardManager::class.java)
            setField(clipboard, "appContext", appContext)
            setField(clipboard, "scope", sessionScope)
            setField(clipboard, "clockMs", { sessionClockMs })
            setField(clipboard, "lock", Any())
            setField(clipboard, "_countdown", clipboardCountdown)
            setField(clipboard, "countdown", clipboardCountdown.asStateFlow())
            clipboard.testClipboardWriter = { true }
            clipboard.testClipboardClearer = {}

            val screenProtectionMonitor = ScreenProtectionMonitor(
                appContext = null,
                clockMs = { sessionClockMs },
            )

            val c = allocateWithoutConstructor(AppContainer::class.java)
            val sessionSecurity = SessionSecurityController(
                scope = sessionScope,
                onLockVault = {
                    val cb = getField<(() -> Unit)?>(c, "onLockVaultCallback")
                    cb?.invoke()
                },
                onRelockSensitiveNote = {
                    val cb = getField<(() -> Unit)?>(c, "onRelockSensitiveNoteCallback")
                    cb?.invoke()
                },
                clockMs = { sessionClockMs },
            )

            setField(c, "appContext", appContext)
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
            vm.graduatedIntegrityEvaluator = { hardBlock ->
                IntegrityChecker.evaluateThreatPolicy(ThreatSignals(), hardBlockRootAndUsb = hardBlock)
            }
            vm.biometricAvailabilityChecker = { false }
            vm.biometricKeyExistsChecker = { false }
            vm.biometricKeyDeleter = {}
            vm.clock = { vaultClockMs }

            val handler = CoroutineExceptionHandler { _, throwable ->
                val isExpectedAndroidStub = throwable is RuntimeException &&
                    throwable.message?.contains("not mocked", ignoreCase = true) == true
                if (!isExpectedAndroidStub) {
                    unexpectedErrors.add(throwable)
                }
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

    // -------------------------------------------------------------------------
    // Coroutine / State Await Helpers
    // -------------------------------------------------------------------------

    private fun runViewModelTest(
        block: suspend TestScope.() -> Unit,
    ) = runTest(timeout = 120.seconds) {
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
        advanceVirtualMsPerStep: Long = 0L,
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
            "Timed out after ${timeoutMs}ms waiting for $description. " +
                "State: screen=${s.screen}, mode=${s.mode}, isOnline=${s.isOnline}, isSyncing=${s.isSyncing}, " +
                "pill=${s.connectionPill}, conflict=${s.remoteEditConflictNotice}, " +
                "busy=${s.busyMessage}, error=${s.inlineError}, toast=${s.toastMessage}, " +
                "entries=${s.entries.size}, openNote=${s.openNote?.let { "${it.name}(edit=${it.editMode},dirty=${it.isDirty})" }}",
        )
        error("Unreachable")
    }

    private fun TestScope.setupTrustedVaultOnline(
        harness: ViewModelHarness,
        masterPassword: String,
        token: String = "tok-initial",
    ) {
        val vm = harness.vm
        vm.onGoogleTokenAcquired(token)
        awaitState(
            harness,
            advanceVirtualMsPerStep = 200L,
            description = "SETUP screen after new-user Google sign-in",
        ) {
            it.screen == VaultScreen.SETUP && it.busyMessage == null
        }

        vm.completeSetup(
            masterPassword = masterPassword,
            confirmPassword = masterPassword,
            trustDevice = true,
        )
        val recState = awaitState(
            harness,
            advanceVirtualMsPerStep = 200L,
            description = "RECOVERY_CODES screen after setup",
        ) {
            it.screen == VaultScreen.RECOVERY_CODES && it.recoveryCodesFlow != null && it.busyMessage == null
        }
        assertEquals(PasswordRules.DEFAULT_RECOVERY_CODE_COUNT, recState.recoveryCodesFlow!!.codes.size)

        vm.confirmRecoveryCodesSaved()
        awaitState(
            harness,
            advanceVirtualMsPerStep = 200L,
            description = "MAIN screen with trusted online vault and settled hygiene",
        ) {
            it.screen == VaultScreen.MAIN &&
                it.mode == VaultMode.ONLINE &&
                it.trustedDevice &&
                it.recoveryCodesFlow == null &&
                it.busyMessage == null &&
                it.hygiene.recoveryCodesCount != null
        }
    }

    private fun TestScope.lockAndUnlockOffline(
        harness: ViewModelHarness,
        masterPassword: String,
    ): VaultUiState {
        val vm = harness.vm
        vm.lockNow()
        awaitState(harness, description = "offline UNLOCK screen after lockNow()") {
            it.screen == VaultScreen.UNLOCK && it.mode == VaultMode.OFFLINE && it.busyMessage == null
        }
        harness.networkOnlineFlow.value = false
        testScheduler.runCurrent()

        vm.unlockWithMasterPassword(masterPassword)
        return awaitState(harness, description = "offline MAIN screen with OFFLINE pill") {
            it.screen == VaultScreen.MAIN &&
                it.mode == VaultMode.OFFLINE &&
                !it.isOnline &&
                it.busyMessage == null &&
                it.connectionPill.kind == ConnectionPillKind.OFFLINE
        }
    }

    private fun paragraphBlocks(vararg lines: String): List<NoteBlock> =
        lines.map { text ->
            NoteBlock.ParagraphBlock(
                id = newBlockId(),
                segments = listOf(StyledSegment(text = text)),
            )
        }

    private fun openNotePlainText(state: VaultUiState): String {
        val blocks = state.openNote?.blocks.orEmpty()
        return HtmlCodec.extractPlainText(HtmlCodec.serializeBlocksToHtml(blocks))
    }

    private fun decryptDriveConfig(drive: FakeDriveServer, masterPassword: String): ConfigJson {
        val cfgFile = drive.findByName(CONFIG_FILE_NAME)
            ?: error("config.json not found in FakeDriveServer")
        val plain = sharedCrypto.decryptData(cfgFile.content, masterPassword)
        return VaultJson.decodeFromString(ConfigJson.serializer(), plain)
    }

    private fun createDummyPendingIntent(): PendingIntent =
        allocateWithoutConstructor(PendingIntent::class.java)

    // -------------------------------------------------------------------------
    // Test 1: Mid-session isOnline: true -> false -> true recovery & auto-hide
    // -------------------------------------------------------------------------

    @Test
    fun test1_midSessionOnlineOfflineOnlineRecoveryShowsSyncedPillAndAutoHides() = runViewModelTest {
        val masterPwd = "AutoSync!Pass1"

        FakeDriveServer().use { drive ->
            ViewModelHarness(drive, tempFolder.newFolder("blobs_auto1"), initialOnline = true).use { harness ->
                val vm = harness.vm
                vm.silentReconnectBackoffMs = listOf(10L, 20L, 40L)
                vm.connectedPillAutoHideMs = 150L

                setupTrustedVaultOnline(harness, masterPwd)
                assertEquals(ConnectionPillKind.HIDDEN, vm.uiState.value.connectionPill.kind)

                // Lose internet mid-session -> compact OFFLINE pill appears immediately.
                harness.networkOnlineFlow.value = false
                val offlineState = awaitState(harness, description = "OFFLINE pill after connectivity drop") {
                    !it.isOnline && it.connectionPill.kind == ConnectionPillKind.OFFLINE
                }
                assertTrue(offlineState.connectionPill.message.startsWith("Offline (no internet)"))

                // Restore internet -> silent background sync runs automatically -> CONNECTED_SYNCED pill!
                val requestsBeforeReconnect = drive.totalRequests.get()
                harness.networkOnlineFlow.value = true
                val syncedState = awaitState(harness, description = "CONNECTED_SYNCED pill after network restored") {
                    it.isOnline &&
                        !it.isSyncing &&
                        it.connectionPill.kind == ConnectionPillKind.CONNECTED_SYNCED
                }
                assertTrue(
                    "Expected silent background sync to hit Drive",
                    drive.totalRequests.get() > requestsBeforeReconnect,
                )
                assertEquals(VaultMode.ONLINE, syncedState.mode)
                assertEquals("Connected · Synced", syncedState.connectionPill.message)

                // Pill stays visible before connectedPillAutoHideMs elapses, then auto-hides cleanly to HIDDEN.
                testScheduler.advanceTimeBy(100L)
                testScheduler.runCurrent()
                assertEquals(ConnectionPillKind.CONNECTED_SYNCED, vm.uiState.value.connectionPill.kind)

                testScheduler.advanceTimeBy(100L)
                testScheduler.runCurrent()
                assertEquals(ConnectionPillKind.HIDDEN, vm.uiState.value.connectionPill.kind)
                assertEquals(ConnectionPillState(), vm.uiState.value.connectionPill)

                harness.assertNoUnexpectedCoroutineErrors()
            }
        }
    }

    // -------------------------------------------------------------------------
    // Test 2: Bounded silent retry backoff (1.5s -> 4s -> 10s, fast in test)
    // -------------------------------------------------------------------------

    @Test
    fun test2_boundedSilentRetryBackoffRecoversOnThirdAttemptWithoutNeedsAction() = runViewModelTest {
        val masterPwd = "AutoSync!Pass2"

        FakeDriveServer().use { drive ->
            ViewModelHarness(drive, tempFolder.newFolder("blobs_auto2"), initialOnline = true).use { harness ->
                val vm = harness.vm
                assertEquals(listOf(1_500L, 4_000L, 10_000L), vm.silentReconnectBackoffMs)
                vm.silentReconnectBackoffMs = listOf(10L, 20L, 40L)
                vm.connectedPillAutoHideMs = 150L

                setupTrustedVaultOnline(harness, masterPwd)
                lockAndUnlockOffline(harness, masterPwd)

                val authAttempts = AtomicInteger(0)
                vm.authManagerAuthorizeOverride = { _, account ->
                    assertEquals("alice@example.com", vm.uiState.value.userEmail)
                    assertNotNull(account)
                    if (account?.name != null) {
                        assertEquals("alice@example.com", account.name)
                    }
                    val attempt = authAttempts.incrementAndGet()
                    if (attempt <= 2) {
                        AuthResult.Failed("DNS settling")
                    } else {
                        AuthResult.Authorized("tok-recovered-attempt-3")
                    }
                }

                val observedPillKinds = CopyOnWriteArrayList<ConnectionPillKind>()
                val pillCollector = backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) {
                    vm.uiState.collect { observedPillKinds.add(it.connectionPill.kind) }
                }

                try {
                    harness.networkOnlineFlow.value = true

                    // Advance in 5ms increments (<< 150ms auto-hide) so 10ms + 20ms backoffs fire cleanly
                    // while catching CONNECTED_SYNCED deterministically before it auto-hides.
                    val synced = awaitState(
                        harness = harness,
                        advanceVirtualMsPerStep = 5L,
                        description = "ONLINE upgrade + CONNECTED_SYNCED after 3rd silent auth attempt",
                    ) {
                        it.mode == VaultMode.ONLINE &&
                            !it.isSyncing &&
                            it.connectionPill.kind == ConnectionPillKind.CONNECTED_SYNCED
                    }

                    assertEquals(3, authAttempts.get())
                    assertEquals(VaultMode.ONLINE, synced.mode)
                    assertEquals(ConnectionPillKind.CONNECTED_SYNCED, synced.connectionPill.kind)
                    assertTrue(
                        "Expected CONNECTING pill during silent retry backoff",
                        ConnectionPillKind.CONNECTING in observedPillKinds,
                    )
                    assertFalse(
                        "Vault must NEVER enter NEEDS_ACTION while transient retries recover",
                        ConnectionPillKind.NEEDS_ACTION in observedPillKinds,
                    )

                    // Auto-hides back to HIDDEN after connectedPillAutoHideMs.
                    testScheduler.advanceTimeBy(200L)
                    testScheduler.runCurrent()
                    assertEquals(ConnectionPillKind.HIDDEN, vm.uiState.value.connectionPill.kind)
                } finally {
                    pillCollector.cancel()
                }

                harness.assertNoUnexpectedCoroutineErrors()
            }
        }
    }

    // -------------------------------------------------------------------------
    // Test 3: Bounded retry exhaustion & immediate halt on NeedsResolution
    // -------------------------------------------------------------------------

    @Test
    fun test3a_needsResolutionImmediatelyHaltsRetriesAndShowsReconnectAction() = runViewModelTest {
        val masterPwd = "AutoSync!Pass3A"

        FakeDriveServer().use { drive ->
            ViewModelHarness(drive, tempFolder.newFolder("blobs_auto3a"), initialOnline = true).use { harness ->
                val vm = harness.vm
                vm.silentReconnectBackoffMs = listOf(10L, 20L, 40L)
                vm.connectedPillAutoHideMs = 150L

                setupTrustedVaultOnline(harness, masterPwd)
                lockAndUnlockOffline(harness, masterPwd)

                val authAttempts = AtomicInteger(0)
                val dummyPendingIntent = createDummyPendingIntent()
                vm.authManagerAuthorizeOverride = { _, _ ->
                    authAttempts.incrementAndGet()
                    AuthResult.NeedsResolution(dummyPendingIntent)
                }

                harness.networkOnlineFlow.value = true
                val needsAction = awaitState(
                    harness = harness,
                    description = "NEEDS_ACTION pill immediately after NeedsResolution",
                ) {
                    it.connectionPill.kind == ConnectionPillKind.NEEDS_ACTION && !it.isSyncing
                }

                assertEquals(1, authAttempts.get())
                assertEquals(ConnectionPillKind.NEEDS_ACTION, needsAction.connectionPill.kind)
                assertEquals("Reconnect", needsAction.connectionPill.actionLabel)
                assertEquals(VaultMode.OFFLINE, needsAction.mode)
                assertNull("Silent reconnect must not pop interactive auth intent", needsAction.pendingAuthIntent)

                // Advance well beyond full backoff schedule — must NEVER retry after NeedsResolution.
                testScheduler.advanceTimeBy(500L)
                testScheduler.runCurrent()
                assertEquals(1, authAttempts.get())
                assertEquals(ConnectionPillKind.NEEDS_ACTION, vm.uiState.value.connectionPill.kind)

                harness.assertNoUnexpectedCoroutineErrors()
            }
        }
    }

    @Test
    fun test3b_allTransientRetriesFailThenSettleCleanlyOnNeedsAction() = runViewModelTest {
        val masterPwd = "AutoSync!Pass3B"

        FakeDriveServer().use { drive ->
            ViewModelHarness(drive, tempFolder.newFolder("blobs_auto3b"), initialOnline = true).use { harness ->
                val vm = harness.vm
                vm.silentReconnectBackoffMs = listOf(10L, 20L, 40L)
                vm.connectedPillAutoHideMs = 150L

                setupTrustedVaultOnline(harness, masterPwd)
                lockAndUnlockOffline(harness, masterPwd)

                val authAttempts = AtomicInteger(0)
                vm.authManagerAuthorizeOverride = { _, _ ->
                    authAttempts.incrementAndGet()
                    AuthResult.Failed("Temporary network timeout")
                }

                harness.networkOnlineFlow.value = true
                val exhausted = awaitState(
                    harness = harness,
                    advanceVirtualMsPerStep = 5L,
                    description = "NEEDS_ACTION after exhausting 1 initial + 3 backoff retries",
                ) {
                    it.connectionPill.kind == ConnectionPillKind.NEEDS_ACTION && !it.isSyncing
                }

                assertEquals(4, authAttempts.get())
                assertEquals(ConnectionPillKind.NEEDS_ACTION, exhausted.connectionPill.kind)
                assertEquals("Reconnect", exhausted.connectionPill.actionLabel)
                assertEquals(VaultMode.OFFLINE, exhausted.mode)

                // Strictly bounded: advancing time further must NOT issue a 5th attempt.
                testScheduler.advanceTimeBy(500L)
                testScheduler.runCurrent()
                assertEquals(4, authAttempts.get())

                harness.assertNoUnexpectedCoroutineErrors()
            }
        }
    }

    // -------------------------------------------------------------------------
    // Test 4: onAppReturnedToForeground() staleness & pending outbox triggers
    // -------------------------------------------------------------------------

    @Test
    fun test4_onAppReturnedToForegroundRespectsStalenessThresholdAndPendingOutbox() = runViewModelTest {
        val masterPwd = "AutoSync!Pass4"

        FakeDriveServer().use { drive ->
            ViewModelHarness(drive, tempFolder.newFolder("blobs_auto4"), initialOnline = true).use { harness ->
                val vm = harness.vm
                vm.silentReconnectBackoffMs = listOf(10L, 20L, 40L)
                vm.connectedPillAutoHideMs = 150L
                assertEquals(5L * 60_000L, vm.foregroundStaleSyncMs)

                setupTrustedVaultOnline(harness, masterPwd)

                // Create & save a note, then sync once so manifest has baseline modifiedTime.
                vm.createNewNote("Foreground Sync Note", sensitive = false)
                val created = awaitState(harness, description = "created Foreground Sync Note") {
                    it.openNote?.name == "Foreground Sync Note" && it.busyMessage == null
                }
                val noteId = created.openNote!!.id
                vm.updateBlocks(paragraphBlocks("Baseline text"))
                vm.saveCurrentNote()
                awaitState(harness, description = "saved Foreground Sync Note") {
                    it.openNote?.isDirty == false && it.busyMessage == null
                }
                vm.toggleEditMode()

                vm.connectAndSyncOnline(harness.appContext, silentOnly = false)
                awaitState(harness, description = "explicit sync and hygiene refresh settled before foreground test") {
                    !it.isSyncing &&
                        it.busyMessage == null &&
                        it.connectionPill.kind == ConnectionPillKind.CONNECTED_SYNCED &&
                        it.entries.firstOrNull { e -> e.id == noteId }?.modifiedTime != null &&
                        it.hygiene.cachedStats?.cachedEntryCount == 1
                }
                // Let the CONNECTED_SYNCED pill auto-hide cleanly to HIDDEN.
                testScheduler.advanceTimeBy(200L)
                testScheduler.runCurrent()
                assertEquals(ConnectionPillKind.HIDDEN, vm.uiState.value.connectionPill.kind)
                assertEquals(0, vm.uiState.value.pendingOutboxCount)

                // Case 1: Freshly synced (< 5 min, 0 pending outbox) -> onAppReturnedToForeground() is a no-op!
                harness.vaultClockMs += 60_000L
                val requestsBeforeNoOp = drive.totalRequests.get()
                vm.onAppReturnedToForeground()
                testScheduler.advanceTimeBy(100L)
                testScheduler.runCurrent()
                Thread.sleep(40L)
                testScheduler.runCurrent()
                assertEquals(
                    "Fresh foreground return must make zero extra Drive requests",
                    requestsBeforeNoOp,
                    drive.totalRequests.get(),
                )
                assertEquals(ConnectionPillKind.HIDDEN, vm.uiState.value.connectionPill.kind)

                // Case 2: Advance fake clock past foregroundStaleSyncMs (5 min) -> triggers silent sync!
                harness.vaultClockMs += vm.foregroundStaleSyncMs
                vm.onAppReturnedToForeground()
                val afterStaleSync = awaitState(harness, description = "CONNECTED_SYNCED after stale foreground return") {
                    !it.isSyncing && it.connectionPill.kind == ConnectionPillKind.CONNECTED_SYNCED
                }
                assertTrue(drive.totalRequests.get() > requestsBeforeNoOp)
                assertEquals(harness.vaultClockMs, afterStaleSync.lastSyncAt)
                assertEquals("Connected · Synced", afterStaleSync.connectionPill.message)

                testScheduler.advanceTimeBy(200L)
                testScheduler.runCurrent()
                assertEquals(ConnectionPillKind.HIDDEN, vm.uiState.value.connectionPill.kind)

                // Case 3: Pending offline outbox op triggers foreground sync even when lastSyncAt is fresh!
                lockAndUnlockOffline(harness, masterPwd)
                vm.selectNote(vm.uiState.value.entries.first { it.id == noteId })
                awaitState(harness, description = "opened note offline") {
                    it.openNote?.id == noteId && it.busyMessage == null
                }
                vm.enterEditMode()
                vm.updateBlocks(paragraphBlocks("Queued offline foreground edit"))
                vm.saveCurrentNote()
                awaitState(harness, description = "offline edit queued in outbox") {
                    it.pendingOutboxCount == 1 && it.openNote?.isDirty == false && it.busyMessage == null
                }
                vm.toggleEditMode()

                // First reconnect fails interactively so vault stays in OFFLINE with pendingOutboxCount == 1.
                val dummyPendingIntent = createDummyPendingIntent()
                vm.authManagerAuthorizeOverride = { _, _ -> AuthResult.NeedsResolution(dummyPendingIntent) }
                harness.networkOnlineFlow.value = true
                awaitState(harness, description = "NEEDS_ACTION before foreground outbox flush") {
                    it.connectionPill.kind == ConnectionPillKind.NEEDS_ACTION && !it.isSyncing
                }

                // Returning to foreground with fresh clock (< 5 min) + pendingOutboxCount == 1 flushes immediately!
                harness.vaultClockMs += 5_000L
                vm.authManagerAuthorizeOverride = { _, _ -> AuthResult.Authorized("tok-outbox-fg") }
                vm.onAppReturnedToForeground()
                val flushed = awaitState(harness, description = "outbox flushed on foreground return") {
                    it.mode == VaultMode.ONLINE &&
                        !it.isSyncing &&
                        it.pendingOutboxCount == 0 &&
                        it.connectionPill.kind == ConnectionPillKind.CONNECTED_SYNCED
                }
                assertEquals("Connected · Synced 1 change(s)", flushed.connectionPill.message)

                val fp = decryptDriveConfig(drive, masterPwd).file_password
                val remotePlain = sharedCrypto.decryptData(drive.getById(noteId)!!.content, fp)
                assertTrue(remotePlain.contains("Queued offline foreground edit"))

                harness.assertNoUnexpectedCoroutineErrors()
            }
        }
    }

    // -------------------------------------------------------------------------
    // Test 5: Non-destructive Edit Mode protection & conflict resolution
    // -------------------------------------------------------------------------

    @Test
    fun test5_nonDestructiveEditModePreservesUnsavedDraftAndSupportsDismissOrReload() = runViewModelTest {
        val masterPwd = "AutoSync!Pass5"

        FakeDriveServer().use { drive ->
            ViewModelHarness(drive, tempFolder.newFolder("blobs_auto5"), initialOnline = true).use { harness ->
                val vm = harness.vm
                vm.silentReconnectBackoffMs = listOf(10L, 20L, 40L)
                vm.connectedPillAutoHideMs = 150L

                setupTrustedVaultOnline(harness, masterPwd)

                // Create & save rich-text note, then sync so manifest records baseline modifiedTime.
                vm.createNewNote("Shared Project Note", sensitive = false)
                val created = awaitState(harness, description = "created Shared Project Note") {
                    it.openNote?.name == "Shared Project Note" && it.busyMessage == null
                }
                val noteId = created.openNote!!.id
                vm.updateBlocks(paragraphBlocks("Initial synced baseline content"))
                vm.saveCurrentNote()
                awaitState(harness, description = "saved Shared Project Note") {
                    it.openNote?.isDirty == false && it.busyMessage == null
                }
                vm.toggleEditMode()

                vm.connectAndSyncOnline(harness.appContext, silentOnly = false)
                awaitState(harness, description = "initial sync populated modifiedTime") {
                    !it.isSyncing &&
                        it.busyMessage == null &&
                        it.entries.firstOrNull { e -> e.id == noteId }?.modifiedTime != null
                }
                testScheduler.advanceTimeBy(200L)
                testScheduler.runCurrent()

                // Unlock offline, open the note, enter Edit Mode, and type unsaved edits (isDirty == true).
                lockAndUnlockOffline(harness, masterPwd)
                vm.selectNote(vm.uiState.value.entries.first { it.id == noteId })
                awaitState(harness, description = "opened Shared Project Note offline") {
                    it.openNote?.id == noteId && it.busyMessage == null
                }
                vm.enterEditMode()
                vm.updateBlocks(paragraphBlocks("Unsaved local edit line 1", "Preserve this exact draft!"))
                val dirtyState = vm.uiState.value
                assertTrue(dirtyState.openNote!!.editMode)
                assertTrue(dirtyState.openNote!!.isDirty)
                val unsavedHtmlBeforeSync = HtmlCodec.serializeBlocksToHtml(dirtyState.openNote!!.blocks)

                // Simulate another device updating the open note on Drive AND adding a second remote note.
                val filePassword = decryptDriveConfig(drive, masterPwd).file_password
                val entriesFolder = drive.findByName(ENTRIES_FOLDER_NAME)
                    ?: error("Entries folder missing on FakeDriveServer")
                val remoteUpdatedCipher = sharedCrypto.encryptData(
                    "<div>Remote Device Updated Content v2</div>",
                    filePassword,
                )
                drive.simulateRemoteNoteUpdate(noteId, remoteUpdatedCipher)

                val secondNoteCipher = sharedCrypto.encryptData(
                    "<div>Brand new remote note body</div>",
                    filePassword,
                )
                drive.simulateRemoteNewNote(
                    entriesFolderId = entriesFolder.id,
                    name = "Remote Second Note",
                    cipherContent = secondNoteCipher,
                )

                // Trigger silent background sync on reconnect.
                vm.authManagerAuthorizeOverride = { _, _ -> AuthResult.Authorized("tok-conflict-sync") }
                harness.networkOnlineFlow.value = true

                val afterSync = awaitState(
                    harness = harness,
                    description = "silent sync completes with conflict banner and preserved draft",
                ) {
                    it.mode == VaultMode.ONLINE &&
                        !it.isSyncing &&
                        it.connectionPill.kind == ConnectionPillKind.CONNECTED_SYNCED &&
                        it.remoteEditConflictNotice != null
                }

                // 1. Second remote note appears in uiState.entries.
                assertEquals(2, afterSync.entries.size)
                assertTrue(afterSync.entries.any { it.name == "Remote Second Note" })

                // 2. Open note's unsaved editor text is 100% preserved and NOT overwritten!
                assertTrue(afterSync.openNote!!.editMode)
                assertTrue(afterSync.openNote!!.isDirty)
                assertEquals(
                    unsavedHtmlBeforeSync,
                    HtmlCodec.serializeBlocksToHtml(afterSync.openNote!!.blocks),
                )
                assertTrue(openNotePlainText(afterSync).contains("Unsaved local edit line 1"))
                assertFalse(openNotePlainText(afterSync).contains("Remote Device Updated Content v2"))

                // 3. Non-destructive remote edit conflict notice is shown.
                assertNotNull(afterSync.remoteEditConflictNotice)
                assertEquals(VaultViewModel.REMOTE_EDIT_CONFLICT_NOTICE, afterSync.remoteEditConflictNotice)

                // 4a. dismissRemoteEditConflictNotice() clears the banner while keeping unsaved edits.
                vm.dismissRemoteEditConflictNotice()
                val afterDismiss = vm.uiState.value
                assertNull(afterDismiss.remoteEditConflictNotice)
                assertTrue(afterDismiss.openNote!!.editMode)
                assertTrue(afterDismiss.openNote!!.isDirty)
                assertEquals(
                    unsavedHtmlBeforeSync,
                    HtmlCodec.serializeBlocksToHtml(afterDismiss.openNote!!.blocks),
                )

                // 4b. Re-trigger silent sync (stale foreground return) -> conflict notice returns,
                // then reloadRemoteNoteDiscardingDraft() cleanly loads remote content and clears isDirty!
                testScheduler.advanceTimeBy(200L)
                testScheduler.runCurrent()
                harness.vaultClockMs += vm.foregroundStaleSyncMs + 1_000L
                vm.onAppReturnedToForeground()
                awaitState(harness, description = "conflict banner reappears on subsequent silent sync") {
                    !it.isSyncing && it.remoteEditConflictNotice != null
                }

                vm.reloadRemoteNoteDiscardingDraft()
                val reloaded = awaitState(harness, description = "remote note reloaded discarding local draft") {
                    it.remoteEditConflictNotice == null &&
                        it.openNote?.id == noteId &&
                        it.openNote?.isDirty == false &&
                        openNotePlainText(it).contains("Remote Device Updated Content v2")
                }
                assertNull(reloaded.remoteEditConflictNotice)
                assertFalse(reloaded.openNote!!.isDirty)
                assertFalse(reloaded.openNote!!.editMode)
                assertTrue(openNotePlainText(reloaded).contains("Remote Device Updated Content v2"))
                assertFalse(openNotePlainText(reloaded).contains("Unsaved local edit line 1"))

                harness.assertNoUnexpectedCoroutineErrors()
            }
        }
    }

    // -------------------------------------------------------------------------
    // Test 6: Lock / Logout cleanup cancels timers and resets pill & notice
    // -------------------------------------------------------------------------

    @Test
    fun test6_lockNowAndLogoutCancelActiveRetryAndAutoHideAndResetPillAndConflictNotice() = runViewModelTest {
        val masterPwd = "AutoSync!Pass6"

        FakeDriveServer().use { drive ->
            ViewModelHarness(drive, tempFolder.newFolder("blobs_auto6"), initialOnline = true).use { harness ->
                val vm = harness.vm
                vm.silentReconnectBackoffMs = listOf(100L, 200L, 400L)
                vm.connectedPillAutoHideMs = 500L

                setupTrustedVaultOnline(harness, masterPwd)

                // Create & sync a baseline note so we can also trigger remoteEditConflictNotice in Part B.
                vm.createNewNote("Lock Cleanup Note", sensitive = false)
                val created = awaitState(harness, description = "created Lock Cleanup Note") {
                    it.openNote?.name == "Lock Cleanup Note" && it.busyMessage == null
                }
                val noteId = created.openNote!!.id
                vm.updateBlocks(paragraphBlocks("Original text"))
                vm.saveCurrentNote()
                awaitState(harness, description = "saved Lock Cleanup Note") {
                    it.openNote?.isDirty == false && it.busyMessage == null
                }
                vm.toggleEditMode()

                vm.connectAndSyncOnline(harness.appContext, silentOnly = false)
                awaitState(harness, description = "baseline sync finished") {
                    !it.isSyncing &&
                        it.busyMessage == null &&
                        it.entries.firstOrNull { e -> e.id == noteId }?.modifiedTime != null
                }
                testScheduler.advanceTimeBy(600L)
                testScheduler.runCurrent()

                // Part A: lockNow() while silent retry backoff is actively suspended between attempt #1 and #2.
                lockAndUnlockOffline(harness, masterPwd)

                val retryAuthAttempts = AtomicInteger(0)
                vm.authManagerAuthorizeOverride = { _, _ ->
                    retryAuthAttempts.incrementAndGet()
                    AuthResult.Failed("Transient DNS error")
                }

                harness.networkOnlineFlow.value = true
                awaitState(harness, description = "silent retry paused on backoff after attempt #1") {
                    retryAuthAttempts.get() == 1 && it.connectionPill.kind == ConnectionPillKind.CONNECTING
                }
                assertTrue(
                    "Expected silentReconnectRetryJob to be active during backoff wait",
                    getField<Job?>(vm, "silentReconnectRetryJob")?.isActive == true,
                )

                vm.lockNow()
                // Synchronously cleared on lockNow()!
                assertEquals(ConnectionPillState(), vm.uiState.value.connectionPill)
                assertNull(vm.uiState.value.remoteEditConflictNotice)
                assertNull(getField<Job?>(vm, "silentReconnectRetryJob"))
                assertNull(getField<Job?>(vm, "connectedPillHideJob"))

                awaitState(harness, description = "returned to UNLOCK after lockNow()") {
                    it.screen == VaultScreen.UNLOCK && it.busyMessage == null
                }
                // Advancing past all backoff delays must NEVER fire retry #2.
                testScheduler.advanceTimeBy(2_000L)
                testScheduler.runCurrent()
                assertEquals(1, retryAuthAttempts.get())
                assertEquals(ConnectionPillState(), vm.uiState.value.connectionPill)
                assertNull(vm.uiState.value.remoteEditConflictNotice)

                // Part B: lockNow() while CONNECTED_SYNCED auto-hide timer AND remoteEditConflictNotice are both active.
                harness.networkOnlineFlow.value = false
                testScheduler.runCurrent()
                vm.unlockWithMasterPassword(masterPwd)
                awaitState(harness, description = "unlocked offline for Part B") {
                    it.screen == VaultScreen.MAIN &&
                        it.mode == VaultMode.OFFLINE &&
                        it.connectionPill.kind == ConnectionPillKind.OFFLINE
                }
                vm.selectNote(vm.uiState.value.entries.first { it.id == noteId })
                awaitState(harness, description = "opened Lock Cleanup Note offline") {
                    it.openNote?.id == noteId && it.busyMessage == null
                }
                vm.enterEditMode()
                vm.updateBlocks(paragraphBlocks("Unsaved edit before lock"))

                val fp = decryptDriveConfig(drive, masterPwd).file_password
                drive.simulateRemoteNoteUpdate(
                    noteId,
                    sharedCrypto.encryptData("<div>Remote newer revision</div>", fp),
                )

                vm.authManagerAuthorizeOverride = { _, _ -> AuthResult.Authorized("tok-lock-part-b") }
                harness.networkOnlineFlow.value = true
                awaitState(harness, description = "CONNECTED_SYNCED + conflict notice active before lockNow()") {
                    it.connectionPill.kind == ConnectionPillKind.CONNECTED_SYNCED &&
                        it.remoteEditConflictNotice != null &&
                        !it.isSyncing
                }
                assertTrue(
                    "Expected connectedPillHideJob to be active before lockNow()",
                    getField<Job?>(vm, "connectedPillHideJob")?.isActive == true,
                )

                vm.lockNow()
                assertEquals(ConnectionPillState(), vm.uiState.value.connectionPill)
                assertNull(vm.uiState.value.remoteEditConflictNotice)
                assertNull(getField<Job?>(vm, "connectedPillHideJob"))

                val lockedAfterPartB = awaitState(harness, description = "UNLOCK after Part B lockNow()") {
                    it.screen == VaultScreen.UNLOCK && it.busyMessage == null
                }
                assertEquals(ConnectionPillState(), lockedAfterPartB.connectionPill)
                assertNull(lockedAfterPartB.remoteEditConflictNotice)

                // Advance past the former 500ms auto-hide timer — state stays clean with zero errors.
                testScheduler.advanceTimeBy(1_000L)
                testScheduler.runCurrent()
                assertEquals(ConnectionPillState(), vm.uiState.value.connectionPill)
                assertNull(vm.uiState.value.remoteEditConflictNotice)

                harness.assertNoUnexpectedCoroutineErrors()
            }
        }
    }

    // -------------------------------------------------------------------------
    // Test 7: 5-minute periodic background sync (quiet no-op, pulls remote
    // changes, stops in background & on lockNow, never resets inactivity lock)
    // -------------------------------------------------------------------------

    @Test
    fun test7_periodicBackgroundSyncRunsQuietlyWhenOnlineStopsInBackgroundAndNeverResetsInactivityLock() = runViewModelTest {
        val masterPwd = "AutoSync!Pass7"

        FakeDriveServer().use { drive ->
            ViewModelHarness(drive, tempFolder.newFolder("blobs_auto7"), initialOnline = true).use { harness ->
                val vm = harness.vm
                // 1. Default periodic sync interval is 5 minutes.
                assertEquals(5L * 60_000L, vm.periodicSyncIntervalMs)

                // Set up a trusted vault online, then lock and re-unlock online with fast test interval
                // so finalizeOnlineUnlock -> startPeriodicBackgroundSync() is directly exercised.
                setupTrustedVaultOnline(harness, masterPwd)

                vm.lockNow()
                awaitState(harness, description = "UNLOCK screen before online unlock") {
                    it.screen == VaultScreen.UNLOCK && it.busyMessage == null
                }

                vm.periodicSyncIntervalMs = 250L
                vm.connectedPillAutoHideMs = 150L
                vm.silentReconnectBackoffMs = listOf(10L, 20L, 40L)

                vm.onGoogleTokenAcquired("tok-periodic-online")
                awaitState(harness, description = "online UNLOCK screen") {
                    it.screen == VaultScreen.UNLOCK && it.mode == VaultMode.ONLINE && it.busyMessage == null
                }
                vm.unlockWithMasterPassword(masterPwd, trustDevice = true)
                awaitState(harness, description = "MAIN screen with active periodicSyncJob after online unlock") {
                    it.screen == VaultScreen.MAIN &&
                        it.mode == VaultMode.ONLINE &&
                        it.trustedDevice &&
                        it.busyMessage == null &&
                        getField<Job?>(vm, "periodicSyncJob")?.isActive == true
                }
                assertEquals(ConnectionPillKind.HIDDEN, vm.uiState.value.connectionPill.kind)

                // Snapshot session inactivity lastActivityMs, then advance session & vault clocks.
                val initialLastActivityMs = getField<Long>(harness.container.sessionSecurity, "lastActivityMs")
                harness.sessionClockMs += 60_000L
                harness.vaultClockMs += 5_000L

                // 2. No-op periodic tick hits Drive quietly while keeping connectionPill HIDDEN
                //    (never flickering CONNECTING or CONNECTED_SYNCED) and never resetting inactivity lock!
                val observedNoOpPills = CopyOnWriteArrayList<ConnectionPillKind>()
                val pillCollector = backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) {
                    vm.uiState.collect { observedNoOpPills.add(it.connectionPill.kind) }
                }
                try {
                    val requestsBeforeNoOp = drive.totalRequests.get()
                    testScheduler.advanceTimeBy(250L)
                    testScheduler.runCurrent()
                    awaitState(harness, description = "quiet no-op periodic tick completed") {
                        !it.isSyncing && it.lastSyncAt == harness.vaultClockMs
                    }
                    assertTrue(
                        "Expected periodic tick to hit Google Drive",
                        drive.totalRequests.get() > requestsBeforeNoOp,
                    )
                    assertEquals(ConnectionPillKind.HIDDEN, vm.uiState.value.connectionPill.kind)
                    assertTrue(
                        "Routine no-op periodic sync must keep pill HIDDEN without flickering",
                        observedNoOpPills.all { it == ConnectionPillKind.HIDDEN },
                    )
                    assertEquals(
                        "Periodic background sync must NEVER extend session inactivity lastActivityMs",
                        initialLastActivityMs,
                        getField<Long>(harness.container.sessionSecurity, "lastActivityMs"),
                    )
                } finally {
                    pillCollector.cancel()
                }

                // 3. Add a new remote note on FakeDriveServer -> next periodic tick (250ms) pulls it
                //    into uiState.entries AND shows CONNECTED_SYNCED (which then auto-hides to HIDDEN)!
                val filePassword = decryptDriveConfig(drive, masterPwd).file_password
                val entriesFolder = drive.findByName(ENTRIES_FOLDER_NAME)
                    ?: error("Entries folder missing on FakeDriveServer")
                drive.simulateRemoteNewNote(
                    entriesFolderId = entriesFolder.id,
                    name = "Periodic Remote Note 1",
                    cipherContent = sharedCrypto.encryptData(
                        "<div>Remote note pulled by periodic background sync</div>",
                        filePassword,
                    ),
                )
                harness.vaultClockMs += 5_000L
                harness.sessionClockMs += 30_000L

                testScheduler.advanceTimeBy(250L)
                testScheduler.runCurrent()
                val afterRemotePull = awaitState(
                    harness,
                    description = "remote note pulled by periodic sync with CONNECTED_SYNCED pill",
                ) {
                    !it.isSyncing &&
                        it.entries.any { e -> e.name == "Periodic Remote Note 1" } &&
                        it.connectionPill.kind == ConnectionPillKind.CONNECTED_SYNCED
                }
                assertEquals(1, afterRemotePull.entries.size)
                assertEquals(ConnectionPillKind.CONNECTED_SYNCED, afterRemotePull.connectionPill.kind)
                assertEquals(
                    "Periodic sync with remote changes must still NEVER reset inactivity auto-lock",
                    initialLastActivityMs,
                    getField<Long>(harness.container.sessionSecurity, "lastActivityMs"),
                )

                // Wait for connectedPillAutoHideMs (150ms) to hide pill cleanly before next 250ms tick.
                testScheduler.advanceTimeBy(160L)
                testScheduler.runCurrent()
                assertEquals(ConnectionPillKind.HIDDEN, vm.uiState.value.connectionPill.kind)

                // Wait for hygiene refresh triggered by the sync to settle before snapshotting Drive requests.
                awaitState(harness, description = "hygiene refresh settled after remote note pull") {
                    it.hygiene.cachedStats?.cachedEntryCount == 1
                }

                // 4. App enters background -> periodicSyncJob stops immediately; zero Drive requests while backgrounded!
                vm.onAppEnteredBackground()
                assertNull(
                    "periodicSyncJob must be cancelled and null in background",
                    getField<Job?>(vm, "periodicSyncJob"),
                )
                drive.simulateRemoteNewNote(
                    entriesFolderId = entriesFolder.id,
                    name = "Periodic Remote Note 2",
                    cipherContent = sharedCrypto.encryptData(
                        "<div>Added while Android app is backgrounded</div>",
                        filePassword,
                    ),
                )
                val requestsWhileBackgrounded = drive.totalRequests.get()

                testScheduler.advanceTimeBy(1_000L)
                testScheduler.runCurrent()
                Thread.sleep(50L)
                testScheduler.runCurrent()
                assertEquals(
                    "Expected ZERO Drive requests while app is in background",
                    requestsWhileBackgrounded,
                    drive.totalRequests.get(),
                )
                assertFalse(
                    "Backgrounded app must not pull remote notes until returning to foreground",
                    vm.uiState.value.entries.any { it.name == "Periodic Remote Note 2" },
                )

                // 5. Return to foreground (fresh lastSyncAt < foregroundStaleSyncMs) -> restarts periodicSyncJob cleanly!
                vm.onAppReturnedToForeground()
                assertTrue(
                    "periodicSyncJob must restart cleanly on foreground return",
                    getField<Job?>(vm, "periodicSyncJob")?.isActive == true,
                )
                harness.vaultClockMs += 5_000L
                testScheduler.advanceTimeBy(250L)
                testScheduler.runCurrent()
                val afterForegroundPeriodic = awaitState(
                    harness,
                    description = "restarted periodic sync pulled Periodic Remote Note 2",
                ) {
                    !it.isSyncing &&
                        it.entries.any { e -> e.name == "Periodic Remote Note 2" } &&
                        it.connectionPill.kind == ConnectionPillKind.CONNECTED_SYNCED &&
                        it.hygiene.cachedStats?.cachedEntryCount == 2
                }
                assertEquals(2, afterForegroundPeriodic.entries.size)

                // 6. lockNow() cancels & nulls periodicSyncJob, and advancing 2_000ms makes zero Drive requests!
                vm.lockNow()
                assertNull(
                    "periodicSyncJob must be cancelled and null synchronously on lockNow()",
                    getField<Job?>(vm, "periodicSyncJob"),
                )
                awaitState(harness, description = "UNLOCK screen after lockNow()") {
                    it.screen == VaultScreen.UNLOCK && it.busyMessage == null
                }
                val requestsAfterLock = drive.totalRequests.get()

                testScheduler.advanceTimeBy(2_000L)
                testScheduler.runCurrent()
                Thread.sleep(50L)
                testScheduler.runCurrent()
                assertEquals(
                    "Expected ZERO Drive requests after lockNow()",
                    requestsAfterLock,
                    drive.totalRequests.get(),
                )

                harness.assertNoUnexpectedCoroutineErrors()
            }
        }
    }
}
