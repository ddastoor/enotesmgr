package com.ddastoor.enotesmgr

import android.content.Context
import android.content.ContextWrapper
import androidx.lifecycle.viewModelScope
import com.ddastoor.enotesmgr.core.audit.HibpRangeFetcher
import com.ddastoor.enotesmgr.core.crypto.SodiumCryptoEngine
import com.ddastoor.enotesmgr.core.crypto.decryptData
import com.ddastoor.enotesmgr.core.crypto.encryptData
import com.ddastoor.enotesmgr.core.media.MediaCaptureHelper
import com.ddastoor.enotesmgr.core.pdf.InRamPdfHelper
import com.ddastoor.enotesmgr.core.richtext.FreeFlowingTextCodec
import com.ddastoor.enotesmgr.core.richtext.HtmlCodec
import com.ddastoor.enotesmgr.core.smart.NoteSortMode
import com.ddastoor.enotesmgr.core.smart.RelayRole
import com.ddastoor.enotesmgr.data.auth.GoogleDriveAuthManager
import com.ddastoor.enotesmgr.data.drive.DriveApiClient
import com.ddastoor.enotesmgr.data.local.InMemoryVaultMetadataStore
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import com.ddastoor.enotesmgr.data.model.ENTRIES_FOLDER_NAME
import com.ddastoor.enotesmgr.data.model.TRASH_FOLDER_NAME
import com.ddastoor.enotesmgr.data.model.TrashedNoteMeta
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
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Instant
import java.time.LocalDate
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration.Companion.seconds

/**
 * End-to-end Wave 2C ViewModel & workflow integration tests covering:
 * - Quick-Copy Mode + 2-Step Mobile Login Relay + `#123` Character-Position Grid & Privacy Curtain dismissal
 * - Multi-login Rotate Password target selection + multiline zero-stale-plaintext replacement
 * - 30-Day Encrypted Trash (soft-delete move, restore with collision safety, auto-purge expired, empty trash)
 * - Selective Offline Caching (`all` / `pinned` / `selected`)
 * - Encrypted Auto-Save Draft Recovery on normal notes + HARD REFUSAL on Sensitive Notes
 * - Quick Scratchpad timestamped append + Custom Template creation auto-stripping secrets
 * - Sort modes, Bulk Actions (Pin/Tag/Trash), Shoulder-Surfing Mode & Ephemeral File Sweeps on Startup/Lock
 * - Colored Revision Diff, Expiry Radar + `.ics`, HIBP k-anonymity Breach Audit + Duplicate Safe Merge,
 *   Dead Drop `.html`, Emergency Print event, `[[WikiLinks]]`, Backlinks, Duplicate & Split Selection.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class Wave2IntegrationTest {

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
    // Temp-directory-backed Context & Stateful Drive Fake (with addParents/removeParents)
    // -------------------------------------------------------------------------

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

    private class Wave2FakeDriveServer(
        var userEmail: String = "wave2@example.com",
        var displayName: String = "Wave Two User",
    ) : AutoCloseable {
        val server = MockWebServer()
        private val lock = Any()
        private val items = LinkedHashMap<String, StoredDriveItem>()
        private val idSeq = AtomicInteger(1)
        private val revClockSeq = AtomicInteger(1)
        val deleteCount = AtomicInteger(0)

        init {
            server.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse = handleRequest(request)
            }
            server.start()
        }

        val apiBaseUrl: String get() = server.url("/drive/v3").toString()
        val uploadBaseUrl: String get() = server.url("/upload/drive/v3").toString()

        fun findByName(name: String): StoredDriveItem? = synchronized(lock) {
            items.values.firstOrNull { it.name == name }
        }

        fun findChildrenOf(parentId: String): List<StoredDriveItem> = synchronized(lock) {
            items.values.filter { it.parentId == parentId }
        }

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

            val revDownloadMatch = Regex(".*/files/([^/]+)/revisions/([^/]+)$").matchEntire(path)
            if (method == "GET" && revDownloadMatch != null && url.queryParameter("alt") == "media") {
                val fileId = revDownloadMatch.groupValues[1]
                val revId = revDownloadMatch.groupValues[2]
                val content = synchronized(lock) {
                    items[fileId]?.revisions?.firstOrNull { it.id == revId }?.content
                } ?: return MockResponse().setResponseCode(404)
                return MockResponse().setResponseCode(200).addHeader("Content-Type", "text/plain").setBody(content)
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
                        val addParents = url.queryParameter("addParents")
                        val rawBody = request.body.readUtf8()
                        val updated = synchronized(lock) {
                            val item = items[fileId] ?: return@synchronized null
                            if (!addParents.isNullOrBlank()) {
                                item.parentId = addParents.split(',').first().trim()
                            }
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
            for (cid in childIds) deleteRecursiveLocked(cid)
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

    private inner class Wave2Harness(
        val driveServer: Wave2FakeDriveServer,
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
        val copiedClips = CopyOnWriteArrayList<String>()
        val clipboardClearCount = AtomicInteger(0)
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
            clipboard.testClipboardWriter = { text ->
                copiedClips.add(text)
                true
            }
            clipboard.testClipboardClearer = {
                clipboardClearCount.incrementAndGet()
            }

            screenProtectionMonitor = ScreenProtectionMonitor(appContext = null, clockMs = { sessionClockMs })
            val c = allocateWithoutConstructor(AppContainer::class.java)
            sessionSecurity = SessionSecurityController(
                scope = sessionScope,
                onLockVault = { getField<(() -> Unit)?>(c, "onLockVaultCallback")?.invoke() },
                onRelockSensitiveNote = { getField<(() -> Unit)?>(c, "onRelockSensitiveNoteCallback")?.invoke() },
                clockMs = { sessionClockMs },
            )
            sessionSecurity.registerTempScreenshotRevoker { screenProtectionMonitor.revokeTemporaryScreenshots() }
            screenProtectionMonitor.setOnCaptureStateChanged { captured ->
                sessionSecurity.setExternalScreenCaptureActive(captured)
            }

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
        block: suspend TestScope.(Wave2FakeDriveServer, Wave2Harness, suspend (predicate: suspend () -> Boolean) -> Unit) -> Unit,
    ) = runTest(timeout = 60.seconds) {
        val mainDispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(mainDispatcher)
        val server = Wave2FakeDriveServer()
        val cacheDir = tempFolder.newFolder("cache_${System.nanoTime()}")
        val noBackupDir = tempFolder.newFolder("nobackup_${System.nanoTime()}")
        val blobDir = tempFolder.newFolder("blobs_${System.nanoTime()}")
        val harness = Wave2Harness(server, cacheDir, noBackupDir, blobDir)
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
                assertTrue("Timed out waiting for condition; state=${harness.vm.uiState.value.screen}, init=${harness.vm.uiState.value.isInitializing}, busy=${harness.vm.uiState.value.busyMessage}, error=${harness.vm.uiState.value.inlineError}, toast=${harness.vm.uiState.value.toastMessage}", predicate())
            }
            block(server, harness, awaitUntil)
            harness.assertNoErrors()
        } finally {
            harness.close()
            server.close()
            Dispatchers.resetMain()
        }
    }

    private suspend fun setupAndUnlockVault(
        harness: Wave2Harness,
        awaitUntil: suspend (suspend () -> Boolean) -> Unit,
        masterPassword: String = "Wave2Master!99Pass",
    ) {
        harness.vm.initialize()
        awaitUntil { !harness.vm.uiState.value.isInitializing && harness.vm.uiState.value.screen == VaultScreen.LOGIN }
        harness.vm.onGoogleTokenAcquired("valid-wave2-token")
        awaitUntil { harness.vm.uiState.value.screen == VaultScreen.SETUP && harness.vm.uiState.value.busyMessage == null }
        harness.vm.completeSetup(
            masterPassword = masterPassword,
            confirmPassword = masterPassword,
            trustDevice = true,
        )
        awaitUntil { harness.vm.uiState.value.screen == VaultScreen.RECOVERY_CODES }
        harness.vm.confirmRecoveryCodesSaved()
        awaitUntil { harness.vm.uiState.value.screen == VaultScreen.MAIN && harness.vm.uiState.value.busyMessage == null }
    }

    private suspend fun createRichNoteWithContent(
        harness: Wave2Harness,
        awaitUntil: suspend (suspend () -> Boolean) -> Unit,
        name: String,
        plainText: String,
        sensitive: Boolean = false,
        notePassword: String? = null,
    ): String {
        val beforeCount = harness.vm.uiState.value.entries.size
        harness.vm.createNewNote(name = name, sensitive = sensitive, notePassword = notePassword)
        awaitUntil {
            harness.vm.uiState.value.entries.size == beforeCount + 1 &&
                harness.vm.uiState.value.openNote?.name == name &&
                harness.vm.uiState.value.busyMessage == null
        }
        val blocks = FreeFlowingTextCodec.freeFlowingTextToBlocks(plainText, emptyList())
        harness.vm.updateBlocks(blocks)
        harness.vm.saveCurrentNote()
        awaitUntil {
            val open = harness.vm.uiState.value.openNote
            open != null && open.name == name && !open.isDirty && harness.vm.uiState.value.busyMessage == null
        }
        return harness.vm.uiState.value.openNote!!.id
    }

    // =========================================================================
    // 1. Quick-Copy + 2-Step Login Relay + #123 Character Grid + Privacy Curtain
    // =========================================================================

    @Test
    fun testQuickCopyRelayCharGridAndPrivacyCurtain() = runVmTest { _, h, awaitUntil ->
        setupAndUnlockVault(h, awaitUntil)
        h.vm.characterGridTimeoutSeconds = 2

        createRichNoteWithContent(
            harness = h,
            awaitUntil = awaitUntil,
            name = "Bank Login",
            plainText = """
                URL: https://bank.example.com/login
                Username: alice.bank
                Password: ||SuperBank!42||
                2FA: otpauth://totp/Bank:alice?secret=JBSWY3DPEHPK3PXP&issuer=Bank
            """.trimIndent(),
        )

        val open = h.vm.uiState.value.openNote!!
        assertTrue("Expected Quick-Copy fields", open.quickCopyFields.size >= 4)
        assertEquals(3, open.loginRelay.steps.size)
        assertEquals(RelayRole.USERNAME, open.loginRelay.steps[0].role)
        assertEquals(RelayRole.PASSWORD, open.loginRelay.steps[1].role)
        assertEquals(RelayRole.TOTP, open.loginRelay.steps[2].role)

        // 2-Step (+2FA) Login Relay progression
        assertTrue(h.vm.copyLoginRelayStep(0))
        assertEquals("alice.bank", h.copiedClips.last())
        assertEquals(1, h.vm.uiState.value.openNote?.activeRelayStepIndex)

        assertTrue(h.vm.copyLoginRelayStep(1))
        assertEquals("SuperBank!42", h.copiedClips.last())
        assertEquals(2, h.vm.uiState.value.openNote?.activeRelayStepIndex)

        assertTrue(h.vm.copyLoginRelayStep(2))
        val totpCopied = h.copiedClips.last()
        assertTrue("Expected 6-digit TOTP code, got '$totpCopied'", Regex("^\\d{6}$").matches(totpCopied))

        // Keyboard shortcut helpers: C (primary secret) & 1..9 (slot)
        assertTrue(h.vm.copyPrimarySecret())
        assertEquals("SuperBank!42", h.copiedClips.last())
        assertTrue(h.vm.copyQuickCopySlot(2))
        assertEquals("alice.bank", h.copiedClips.last())

        // Character-Position Grid #123 opens and auto-closes after timer expires
        h.vm.openCharacterGrid("Bank Password", "Ab9!")
        val grid = h.vm.uiState.value.characterGrid
        assertNotNull(grid)
        assertEquals(4, grid!!.cells.size)
        assertEquals("A", grid.cells[0].char)
        assertEquals(2, grid.remainingSeconds)

        // Advance past 2s timer -> auto-closed!
        awaitUntil { h.vm.uiState.value.characterGrid == null }

        // Privacy Curtain immediately dismisses open #123 grid and blocks re-opening
        h.vm.openCharacterGrid("Bank Password", "Ab9!")
        assertNotNull(h.vm.uiState.value.characterGrid)
        h.sessionSecurity.onAppBackgrounded()
        awaitUntil { h.vm.uiState.value.isPrivacyCurtainVisible && h.vm.uiState.value.characterGrid == null }

        h.vm.openCharacterGrid("Bank Password", "Ab9!")
        assertNull("Grid MUST remain blocked while Privacy Curtain is active", h.vm.uiState.value.characterGrid)

        // Resume foreground, then verify screen recording also blocks #123 grid
        h.sessionSecurity.onAppForegrounded()
        awaitUntil { !h.vm.uiState.value.isPrivacyCurtainVisible }
        h.screenProtectionMonitor.updateScreenRecordingActive(true)
        awaitUntil { h.vm.uiState.value.screenProtection.isScreenCaptured }
        h.vm.openCharacterGrid("Bank Password", "Ab9!")
        assertNull("Grid MUST remain blocked during screen recording", h.vm.uiState.value.characterGrid)
    }

    // =========================================================================
    // 2. Multi-Login Rotate Password Target Selection + Zero Stale Plaintext
    // =========================================================================

    @Test
    fun testMultiLoginRotatePasswordAndZeroStalePlaintext() = runVmTest { _, h, awaitUntil ->
        setupAndUnlockVault(h, awaitUntil)

        createRichNoteWithContent(
            harness = h,
            awaitUntil = awaitUntil,
            name = "Dual Admin Logins",
            plainText = "Primary Login\nUsername: admin1\nPassword: OldPrimary!11\n\nSecondary Login\nUsername: admin2\nPassword:\nOldSecondary!22",
        )

        val candidates = h.vm.uiState.value.openNote!!.rotatablePasswords
        assertEquals("Expected 2 rotatable passwords in multi-login note", 2, candidates.size)
        assertTrue("Second password should be detected as multiline", candidates[1].isMultiline)

        // Rotate ONLY the second password (occurrence 1)
        h.vm.rotatePasswordInCurrentNote(
            newPassword = "RotatedSecond#99",
            targetOccurrence = 1,
            autoSave = true,
        )
        awaitUntil {
            val html = HtmlCodec.serializeBlocksToHtml(h.vm.uiState.value.openNote?.blocks.orEmpty())
            html.contains("RotatedSecond#99") && !h.vm.uiState.value.openNote!!.isDirty
        }

        val finalHtml = HtmlCodec.serializeBlocksToHtml(h.vm.uiState.value.openNote!!.blocks)
        assertTrue("First password must remain untouched", finalHtml.contains("OldPrimary!11"))
        assertTrue("New rotated password must appear", finalHtml.contains("RotatedSecond#99"))
        assertTrue("Previous password archive header must be added", finalHtml.contains("Previous password ("))
        val plainLines = HtmlCodec.extractPlainText(finalHtml).lines()
        val unmaskedOldLine = plainLines.any { it.trim() == "OldSecondary!22" }
        assertFalse("Zero stale plaintext on old multiline password line", unmaskedOldLine)
    }

    // =========================================================================
    // 3. 30-Day Encrypted Trash: Soft-Delete, Restore Collision, Auto-Purge & Empty
    // =========================================================================

    @Test
    fun testEncryptedTrashSoftDeleteRestoreCollisionAndAutoPurge() = runVmTest { server, h, awaitUntil ->
        setupAndUnlockVault(h, awaitUntil)

        val alphaId = createRichNoteWithContent(h, awaitUntil, "Alpha", "Original Alpha Body")
        val entriesFolderId = server.findByName(ENTRIES_FOLDER_NAME)!!.id

        // Soft-delete Alpha -> moves to Trash/ and disappears from Entries
        h.vm.deleteCurrentNote(permanent = false)
        awaitUntil {
            h.vm.uiState.value.entries.none { it.id == alphaId } &&
                h.vm.uiState.value.settings.trashedNotes.containsKey(alphaId)
        }
        val trashFolderId = server.findByName(TRASH_FOLDER_NAME)!!.id
        assertEquals(trashFolderId, server.getById(alphaId)!!.parentId)

        // Open Trash dialog and verify Alpha is listed
        h.vm.openTrashDialog()
        awaitUntil { !h.vm.uiState.value.trashState.isLoading && h.vm.uiState.value.trashState.items.size == 1 }
        assertEquals("Alpha", h.vm.uiState.value.trashState.items.first().name)

        // Create a colliding note named "Alpha" before restoring -> restore must collision-rename cleanly!
        createRichNoteWithContent(h, awaitUntil, "Alpha", "Newer Alpha Body")
        h.vm.restoreTrashedNote(alphaId)
        awaitUntil {
            h.vm.uiState.value.entries.any { it.id == alphaId } &&
                !h.vm.uiState.value.settings.trashedNotes.containsKey(alphaId)
        }
        val restoredEntry = h.vm.uiState.value.entries.first { it.id == alphaId }
        assertEquals(entriesFolderId, server.getById(alphaId)!!.parentId)
        assertTrue("Restored note should avoid name collision with existing Alpha", restoredEntry.name != "Alpha")

        // Auto-purge test: soft-delete two notes, backdate one > 30 days, and run autoPurgeExpiredTrash()
        val oldNoteId = createRichNoteWithContent(h, awaitUntil, "ExpiredNote", "Old content")
        h.vm.deleteCurrentNote(permanent = false)
        awaitUntil { h.vm.uiState.value.settings.trashedNotes.containsKey(oldNoteId) }

        val freshNoteId = createRichNoteWithContent(h, awaitUntil, "FreshNote", "Fresh content")
        h.vm.deleteCurrentNote(permanent = false)
        awaitUntil { h.vm.uiState.value.settings.trashedNotes.containsKey(freshNoteId) }

        val curSettings = h.vm.uiState.value.settings
        val backdated = curSettings.trashedNotes.toMutableMap()
        val oldMeta = backdated[oldNoteId]!!
        backdated[oldNoteId] = TrashedNoteMeta(
            name = oldMeta.name,
            deletedAt = Instant.now().minus(45, ChronoUnit.DAYS).toString(),
            sensitive = false,
        )
        val stateFlow = getField<MutableStateFlow<com.ddastoor.enotesmgr.viewmodel.VaultUiState>>(h.vm, "_uiState")
        stateFlow.value = stateFlow.value.copy(settings = curSettings.copy(trashedNotes = backdated))

        val purgedCount = h.vm.autoPurgeExpiredTrash()
        assertEquals(1, purgedCount)
        assertNull("Expired trashed note must be permanently deleted from Drive", server.getById(oldNoteId))
        assertNotNull("Fresh trashed note must remain in Trash", server.getById(freshNoteId))

        // Empty remaining Trash
        h.vm.emptyTrash()
        awaitUntil { h.vm.uiState.value.settings.trashedNotes.isEmpty() }
        assertNull("Empty Trash must permanently delete remaining item", server.getById(freshNoteId))
    }

    // =========================================================================
    // 4. Selective Offline Caching (`all` / `pinned` / `selected`)
    // =========================================================================

    @Test
    fun testSelectiveOfflineScopePersistenceAndFiltering() = runVmTest { _, h, awaitUntil ->
        setupAndUnlockVault(h, awaitUntil)

        val idA = createRichNoteWithContent(h, awaitUntil, "NoteA", "Body A")
        h.vm.togglePinCurrentNote()
        awaitUntil { idA in h.vm.uiState.value.pinnedIds }
        val idB = createRichNoteWithContent(h, awaitUntil, "NoteB", "Body B")
        val idC = createRichNoteWithContent(h, awaitUntil, "NoteC", "Body C")

        // Switch to "pinned"
        h.vm.updateOfflineCacheScope("pinned")
        awaitUntil { h.vm.uiState.value.settings.offlineCacheScope == "pinned" }
        val pinnedSettings = h.vm.uiState.value.settings
        assertTrue(LocalVaultRepository.isNoteInOfflineScope(idA, pinnedSettings))
        assertFalse(LocalVaultRepository.isNoteInOfflineScope(idB, pinnedSettings))
        assertFalse(LocalVaultRepository.isNoteInOfflineScope(idC, pinnedSettings))

        // Switch to "selected" and toggle NoteC
        h.vm.updateOfflineCacheScope("selected")
        awaitUntil { h.vm.uiState.value.settings.offlineCacheScope == "selected" }
        h.vm.toggleNoteOfflineSelected(idC)
        awaitUntil { idC in h.vm.uiState.value.settings.offlineSelectedIds }
        val selectedSettings = h.vm.uiState.value.settings
        assertFalse(LocalVaultRepository.isNoteInOfflineScope(idA, selectedSettings))
        assertFalse(LocalVaultRepository.isNoteInOfflineScope(idB, selectedSettings))
        assertTrue(LocalVaultRepository.isNoteInOfflineScope(idC, selectedSettings))

        // Switch back to "all"
        h.vm.updateOfflineCacheScope("all")
        awaitUntil { h.vm.uiState.value.settings.offlineCacheScope == "all" }
        val allSettings = h.vm.uiState.value.settings
        assertTrue(LocalVaultRepository.isNoteInOfflineScope(idA, allSettings))
        assertTrue(LocalVaultRepository.isNoteInOfflineScope(idB, allSettings))
        assertTrue(LocalVaultRepository.isNoteInOfflineScope(idC, allSettings))
    }

    // =========================================================================
    // 5. Encrypted Draft Recovery on Normal Notes + HARD REFUSAL on Sensitive Notes
    // =========================================================================

    @Test
    fun testEncryptedDraftRecoveryAndHardRefusalWhenSensitive() = runVmTest { _, h, awaitUntil ->
        setupAndUnlockVault(h, awaitUntil)
        h.vm.draftDebounceMs = 40L

        val normalId = createRichNoteWithContent(h, awaitUntil, "DraftableNote", "Saved original line")
        if (h.vm.uiState.value.openNote?.editMode != true) {
            h.vm.toggleEditMode()
            awaitUntil { h.vm.uiState.value.openNote?.editMode == true }
        }
        h.vm.updateBlocks(FreeFlowingTextCodec.freeFlowingTextToBlocks("Unsaved crash-recovery text", emptyList()))

        // Wait for debounced encrypted draft write into LocalVaultRepository
        awaitUntil { normalId in h.localVault.listEditDraftNoteIds() }

        // Verify raw stored draft in metadata store is double-encrypted (NEVER contains plaintext!)
        val rawDraft = h.store.getEditDraftsForAccount(LocalVaultRepository.PRIMARY_ACCOUNT_KEY)
            .firstOrNull { it.noteId == normalId }
        assertNotNull(rawDraft)
        assertFalse("Draft blob must NOT store raw plaintext!", rawDraft!!.wrappedCipher.contains("Unsaved crash-recovery"))

        // Switch away (discarding in-memory edit), then re-inject encrypted draft to simulate crash reopen
        h.vm.exitEditModeWithChoice(UnsavedChoice.DISCARD)
        awaitUntil { h.vm.uiState.value.openNote?.editMode == false }
        val otherId = createRichNoteWithContent(h, awaitUntil, "OtherNote", "Other body")
        assertTrue(otherId.isNotBlank())
        h.store.saveEditDraft(rawDraft)

        val normalEntry = h.vm.uiState.value.entries.first { it.id == normalId }
        h.vm.selectNote(normalEntry)
        awaitUntil { h.vm.uiState.value.openNote?.id == normalId && h.vm.uiState.value.openNote?.recoverableDraft != null }

        // Recover draft -> enters edit mode with unsaved text restored and isDirty = true
        h.vm.recoverPendingDraft()
        awaitUntil {
            val open = h.vm.uiState.value.openNote
            open != null && open.editMode && open.isDirty &&
                HtmlCodec.extractPlainText(HtmlCodec.serializeBlocksToHtml(open.blocks)).contains("Unsaved crash-recovery text")
        }
        // Save -> purges encrypted draft cleanly!
        h.vm.saveCurrentNote()
        awaitUntil { !h.vm.uiState.value.openNote!!.isDirty && normalId !in h.localVault.listEditDraftNoteIds() }

        // HARD REFUSAL TEST on Sensitive Note: edit a sensitive note and wait well past debounce
        val sensId = createRichNoteWithContent(
            harness = h,
            awaitUntil = awaitUntil,
            name = "TopSecretSensitive",
            plainText = "Initial secret",
            sensitive = true,
            notePassword = "SensitivePass!88",
        )
        if (h.vm.uiState.value.openNote?.editMode != true) {
            h.vm.toggleEditMode()
            awaitUntil { h.vm.uiState.value.openNote?.id == sensId && h.vm.uiState.value.openNote?.editMode == true }
        }
        h.vm.updateBlocks(FreeFlowingTextCodec.freeFlowingTextToBlocks("Modified sensitive secret", emptyList()))
        testScheduler.advanceTimeBy(300L)
        testScheduler.runCurrent()
        Thread.sleep(60L)
        assertFalse(
            "Sensitive Notes MUST NEVER persist edit drafts!",
            sensId in h.localVault.listEditDraftNoteIds(),
        )
        assertNull(
            h.store.getEditDraftsForAccount(LocalVaultRepository.PRIMARY_ACCOUNT_KEY)
                .firstOrNull { it.noteId == sensId },
        )
        h.vm.exitEditModeWithChoice(UnsavedChoice.DISCARD)
    }

    // =========================================================================
    // 6. Quick Scratchpad Append + Custom Template Auto-Stripping Secrets
    // =========================================================================

    @Test
    fun testQuickScratchpadAppendAndCustomTemplateSecretStripping() = runVmTest { _, h, awaitUntil ->
        setupAndUnlockVault(h, awaitUntil)

        h.vm.openScratchpad()
        awaitUntil { h.vm.uiState.value.scratchpadState.isOpen && !h.vm.uiState.value.scratchpadState.isLoading }
        h.vm.appendToScratchpad("Call dentist at 4pm")
        awaitUntil {
            h.vm.uiState.value.settings.scratchpadNoteId != null &&
                h.vm.uiState.value.scratchpadState.previewText.contains("Call dentist at 4pm") &&
                !h.vm.uiState.value.scratchpadState.isLoading
        }
        h.vm.appendToScratchpad("Buy coffee beans")
        awaitUntil {
            h.vm.uiState.value.scratchpadState.previewText.contains("Buy coffee beans") &&
                !h.vm.uiState.value.scratchpadState.isLoading
        }
        assertTrue(h.vm.uiState.value.scratchpadState.previewText.contains("Call dentist at 4pm"))
        h.vm.closeScratchpad()

        createRichNoteWithContent(
            harness = h,
            awaitUntil = awaitUntil,
            name = "AWS Prod Account",
            plainText = """
                URL: https://console.aws.amazon.com
                Username: ops-admin
                Password: ||UltraSecretAws#99||
                API Key: sk-live-99887766554433221100aabbccdd
                2FA: otpauth://totp/AWS:ops?secret=JBSWY3DPEHPK3PXP&issuer=AWS
            """.trimIndent(),
        )
        h.vm.saveCurrentNoteAsCustomTemplate(name = "Cloud Account Blueprint", stripSecrets = true)
        awaitUntil { h.vm.uiState.value.settings.customTemplates.any { it.name == "Cloud Account Blueprint" } }

        val tmpl = h.vm.uiState.value.settings.customTemplates.first { it.name == "Cloud Account Blueprint" }
        assertFalse("Template must strip password", tmpl.html.contains("UltraSecretAws#99"))
        assertFalse("Template must strip API key", tmpl.html.contains("sk-live-99887766554433221100aabbccdd"))
        assertFalse("Template must strip TOTP secret", tmpl.html.contains("JBSWY3DPEHPK3PXP"))

        h.vm.deleteCustomTemplate(tmpl.id)
        awaitUntil { h.vm.uiState.value.settings.customTemplates.none { it.id == tmpl.id } }
    }

    // =========================================================================
    // 7. Sort Modes, Bulk Actions & Shoulder-Surfing Mode
    // =========================================================================

    @Test
    fun testSortModesBulkActionsAndShoulderSurfingMode() = runVmTest { _, h, awaitUntil ->
        setupAndUnlockVault(h, awaitUntil)

        val idC = createRichNoteWithContent(h, awaitUntil, "Charlie", "Note C")
        val idA = createRichNoteWithContent(h, awaitUntil, "Alpha", "Note A")
        val idB = createRichNoteWithContent(h, awaitUntil, "Bravo", "Note B")

        val soonDate = LocalDate.now().plusDays(5).toString()
        val laterDate = LocalDate.now().plusDays(40).toString()
        h.vm.setNoteExpiry(idC, soonDate, "Passport")
        awaitUntil { h.vm.uiState.value.settings.noteExpiries.containsKey(idC) }
        h.vm.setNoteExpiry(idA, laterDate, "Visa")
        awaitUntil { h.vm.uiState.value.settings.noteExpiries.containsKey(idA) }

        h.vm.setSortMode(NoteSortMode.ALPHA_ASC, persistOnline = false)
        assertEquals(listOf("Alpha", "Bravo", "Charlie"), h.vm.uiState.value.sortedEntries.map { it.name })

        h.vm.setSortMode(NoteSortMode.ALPHA_DESC, persistOnline = false)
        assertEquals(listOf("Charlie", "Bravo", "Alpha"), h.vm.uiState.value.sortedEntries.map { it.name })

        h.vm.setSortMode(NoteSortMode.EXPIRY_SOONEST, persistOnline = false)
        assertEquals("Charlie", h.vm.uiState.value.sortedEntries.first().name)

        // Bulk Mode: select Bravo & Charlie -> Bulk Pin (auto-exits bulk mode), re-select -> Bulk Tag, re-select -> Bulk Move to Trash
        h.vm.toggleBulkMode()
        assertTrue(h.vm.uiState.value.bulkMode.enabled)
        h.vm.toggleBulkSelection(idB)
        h.vm.toggleBulkSelection(idC)
        assertEquals(setOf(idB, idC), h.vm.uiState.value.bulkMode.selectedIds)

        h.vm.bulkPinSelected(true)
        awaitUntil { !h.vm.uiState.value.bulkMode.enabled && idB in h.vm.uiState.value.pinnedIds && idC in h.vm.uiState.value.pinnedIds }

        h.vm.toggleBulkMode()
        h.vm.toggleBulkSelection(idB)
        h.vm.toggleBulkSelection(idC)
        h.vm.bulkAddTagToSelected("finance")
        awaitUntil {
            !h.vm.uiState.value.bulkMode.enabled &&
                h.vm.uiState.value.noteTagsMap[idB]?.contains("finance") == true &&
                h.vm.uiState.value.noteTagsMap[idC]?.contains("finance") == true
        }

        h.vm.toggleBulkMode()
        h.vm.toggleBulkSelection(idB)
        h.vm.toggleBulkSelection(idC)
        h.vm.bulkMoveSelectedToTrash()
        awaitUntil {
            !h.vm.uiState.value.bulkMode.enabled &&
                h.vm.uiState.value.entries.map { it.id } == listOf(idA) &&
                h.vm.uiState.value.settings.trashedNotes.keys.containsAll(listOf(idB, idC))
        }

        // Shoulder-Surfing Mode toggle & persistent default
        assertFalse(h.vm.uiState.value.shoulderSurfingMode)
        h.vm.toggleShoulderSurfingMode()
        assertTrue(h.vm.uiState.value.shoulderSurfingMode)
        h.vm.saveSettings(
            timeoutSeconds = 600,
            theme = "system",
            fontSize = "medium",
            offlineTtlDays = 30,
            offlineMaxFileMb = 5,
            sensitiveRelockSeconds = 300,
            backgroundLockSeconds = 60,
            blurOnWindowBlur = true,
            requireMasterWithBiometrics = false,
            blockOnRootTamper = false,
            shoulderSurfingDefault = true,
        )
        awaitUntil { h.vm.uiState.value.settings.shoulderSurfingDefault }
    }

    // =========================================================================
    // 8. Ephemeral File Sweeps on Startup (`initialize()`) & `lockNow()`
    // =========================================================================

    @Test
    fun testEphemeralFileSweepOnStartupAndLock() = runVmTest { _, h, awaitUntil ->
        fun createStaleFiles(): List<File> {
            val dirs = listOf(
                File(h.cacheDir, MediaCaptureHelper.EPHEMERAL_CAMERA_DIR_NAME),
                File(h.cacheDir, MediaCaptureHelper.EPHEMERAL_SHARE_DIR_NAME),
                File(h.noBackupDir, MediaCaptureHelper.EPHEMERAL_MEDIA_DIR_NAME),
                File(h.noBackupDir, InRamPdfHelper.EPHEMERAL_PDF_DIR_NAME),
            )
            return dirs.mapIndexed { idx, dir ->
                dir.mkdirs()
                File(dir, "stale_$idx.tmp").apply { writeText("sensitive leftover $idx") }
            }
        }

        val startupFiles = createStaleFiles()
        assertTrue(startupFiles.all { it.exists() })

        // Startup sweep via initialize()
        h.vm.initialize()
        awaitUntil { !h.vm.uiState.value.isInitializing && h.vm.uiState.value.screen == VaultScreen.LOGIN }
        startupFiles.forEach { f ->
            assertFalse("Startup initialize() must sweep stale ephemeral file ${f.absolutePath}", f.exists())
        }

        // Complete setup & unlock, seed new ephemeral files + copy secret + open #123 grid, then lockNow()
        h.vm.onGoogleTokenAcquired("valid-wave2-token")
        awaitUntil { h.vm.uiState.value.screen == VaultScreen.SETUP && h.vm.uiState.value.busyMessage == null }
        h.vm.completeSetup("Wave2Master!99Pass", "Wave2Master!99Pass", trustDevice = true)
        awaitUntil { h.vm.uiState.value.screen == VaultScreen.RECOVERY_CODES }
        h.vm.confirmRecoveryCodesSaved()
        awaitUntil { h.vm.uiState.value.screen == VaultScreen.MAIN && h.vm.uiState.value.busyMessage == null }

        val lockFiles = createStaleFiles()
        assertTrue(lockFiles.all { it.exists() })
        h.vm.copySecret("TempSecretToClear", "Secret")
        h.vm.openCharacterGrid("Secret", "Ab12!")
        assertNotNull(h.vm.uiState.value.characterGrid)

        h.vm.lockNow()
        awaitUntil { h.vm.uiState.value.screen == VaultScreen.UNLOCK }
        assertNull("Character grid must clear on lockNow()", h.vm.uiState.value.characterGrid)
        assertTrue("Clipboard must be cleared on lockNow()", h.clipboardClearCount.get() >= 1)
        lockFiles.forEach { f ->
            assertFalse("lockNow() must sweep ephemeral file ${f.absolutePath}", f.exists())
        }
    }

    // =========================================================================
    // 9. Colored Diff, Expiry Radar + ICS, HIBP Audit + Safe Merge, Dead Drop,
    //    Emergency Print, Wiki Links, Backlinks, Duplicate & Split Selection
    // =========================================================================

    @Test
    fun testDiffExpiryAuditDeadDropPrintWikiLinksAndSplit() = runVmTest { _, h, awaitUntil ->
        setupAndUnlockVault(h, awaitUntil)

        // A. Colored Revision Diff (#15)
        val diffId = createRichNoteWithContent(h, awaitUntil, "DiffNote", "Line 1\nLine 2\nLine 3")
        if (h.vm.uiState.value.openNote?.editMode != true) {
            h.vm.toggleEditMode()
            awaitUntil { h.vm.uiState.value.openNote?.editMode == true }
        }
        h.vm.updateBlocks(FreeFlowingTextCodec.freeFlowingTextToBlocks("Line 1\nLine 2 modified\nLine 3\nLine 4 added", emptyList()))
        h.vm.saveCurrentNote()
        awaitUntil { !h.vm.uiState.value.openNote!!.isDirty }

        h.vm.loadRevisionsForCurrentNote()
        awaitUntil { h.vm.uiState.value.revisionsState?.revisions?.size?.let { it >= 2 } == true }
        val olderRev = h.vm.uiState.value.revisionsState!!.revisions.last()
        h.vm.previewRevision(olderRev.id)
        awaitUntil { h.vm.uiState.value.revisionsState?.preview != null }
        val diff = h.vm.uiState.value.revisionsState!!.preview!!.diffAgainstCurrent
        assertNotNull("Revision preview must include colored LineDiffResult", diff)
        assertTrue("Diff must report changes", diff!!.hasChanges)
        h.vm.closeRevisionsDialog()

        // B. Expiry Radar + zero-secret .ics export (#4)
        val expiringDate = LocalDate.now().plusDays(12).toString()
        h.vm.setNoteExpiry(diffId, expiringDate, "Driver License")
        awaitUntil { h.vm.uiState.value.settings.noteExpiries.containsKey(diffId) }
        h.vm.openExpiryRadar()
        awaitUntil { !h.vm.uiState.value.expiryRadarState.isLoading && h.vm.uiState.value.expiryRadarState.report != null }
        assertTrue(
            h.vm.uiState.value.expiryRadarState.report!!.items.any {
                it.noteId == diffId && it.status == com.ddastoor.enotesmgr.core.expiry.ExpiryStatus.URGENT_30_DAYS
            },
        )
        val ics = h.vm.exportExpiryIcs("Driver License", expiringDate)
        assertNotNull(ics)
        assertTrue(ics!!.contains("BEGIN:VCALENDAR"))
        assertNotNull(h.vm.uiState.value.pendingShareFileEvent)
        assertEquals("text/calendar", h.vm.uiState.value.pendingShareFileEvent!!.mimeType)
        h.vm.consumePendingShareFileEvent()
        h.vm.closeExpiryRadar()

        // C. HIBP k-anonymity Breach Audit (#13) + Duplicate Safe Merge (#33)
        // SHA-1("password123") = CBFDAC6008F9CAB4083784CBD1874F76618D2A97
        val queriedPrefixes = CopyOnWriteArrayList<String>()
        h.vm.hibpFetcher = HibpRangeFetcher { url, _ ->
            val prefix5 = url.substringAfterLast('/').trim()
            queriedPrefixes.add(prefix5)
            val body = if (prefix5.equals("CBFDA", ignoreCase = true)) {
                "C6008F9CAB4083784CBD1874F76618D2A97:99999\r\n"
            } else {
                ""
            }
            com.ddastoor.enotesmgr.core.audit.HibpHttpResponse(statusCode = 200, body = body)
        }
        val dup1 = createRichNoteWithContent(
            h,
            awaitUntil,
            "GitHub Account",
            "URL: https://github.com/login\nUsername: dev@example.com\nPassword: password123\nNote: primary ssh key",
        )
        val dup2 = createRichNoteWithContent(
            h,
            awaitUntil,
            "GitHub Backup",
            "URL: https://github.com/settings\nUsername: dev@example.com\nPassword: password123\nExtra: recovery email",
        )
        assertTrue(dup1.isNotBlank() && dup2.isNotBlank())

        h.vm.openSecurityAudit()
        awaitUntil {
            val s = h.vm.uiState.value.securityAuditState
            s.isOpen && !s.isScanningLocal && s.localReport != null && s.duplicateReport != null
        }
        val audit = h.vm.uiState.value.securityAuditState
        assertTrue("Expected reused/weak passwords", audit.localReport!!.reusedGroups.isNotEmpty())
        assertTrue("Expected duplicate login cluster", audit.duplicateReport!!.clusters.isNotEmpty())

        h.vm.runHibpBreachCheck()
        awaitUntil { !h.vm.uiState.value.securityAuditState.isCheckingHibp && h.vm.uiState.value.securityAuditState.hibpReport != null }
        assertTrue("HIBP k-anonymity must send strictly 5-char SHA-1 prefixes", queriedPrefixes.all { it.length == 5 })
        assertTrue("HIBP must flag breached password123", h.vm.uiState.value.securityAuditState.hibpReport!!.breached.isNotEmpty())

        // Preview & Apply Duplicate Safe Merge (moves secondary to Trash)
        val cluster = h.vm.uiState.value.securityAuditState.duplicateReport!!.clusters.first()
        h.vm.previewDuplicateMerge(cluster, primaryId = dup1)
        val mergePreview = h.vm.uiState.value.securityAuditState.mergePreview!!
        h.vm.applyDuplicateSafeMerge(mergePreview, moveSecondariesToTrash = true)
        awaitUntil { h.vm.uiState.value.settings.trashedNotes.containsKey(dup2) }
        h.vm.closeSecurityAudit()

        // D. Dead Drop .html Share (#9) & Print Emergency Sheet (#16)
        h.vm.createAndShareDeadDrop("Wi-Fi Share", "SSID: Guest\nPass: Welcome1", "StrongDropPass!23", 24)
        awaitUntil { h.vm.uiState.value.pendingShareFileEvent != null }
        val dropEvent = h.vm.uiState.value.pendingShareFileEvent
        assertNotNull("Expected Dead Drop share event", dropEvent)
        assertEquals("text/html", dropEvent!!.mimeType)
        assertTrue(dropEvent.content.contains("<!DOCTYPE html>"))
        assertFalse("Dead Drop HTML must NEVER leak raw secret plaintext", dropEvent.content.contains("Welcome1"))
        h.vm.consumePendingShareFileEvent()

        h.vm.requestPrintEmergencyRecoverySheet(masterHint = "My childhood pet + year")
        val printEvent = h.vm.uiState.value.pendingPrintEvent
        assertNotNull("Expected Print Emergency Recovery event", printEvent)
        assertEquals("wave2@example.com", printEvent!!.accountEmail)
        assertEquals("My childhood pet + year", printEvent.masterHint)
        h.vm.consumePendingPrintEvent()

        // E. [[Internal Wiki Links]] + Backlinks (#18) + Duplicate & Split Selection (#26)
        val targetId = createRichNoteWithContent(h, awaitUntil, "Tax Hub", "All tax docs live here.")
        val sourceId = createRichNoteWithContent(
            h,
            awaitUntil,
            "2026 Filing",
            "See [[Tax Hub]] for archive.\n\nSection to extract\nAccount: 123456",
        )
        assertTrue(sourceId.isNotBlank())

        // Jump via [[Tax Hub]]
        h.vm.jumpToWikiLink("Tax Hub")
        awaitUntil { h.vm.uiState.value.openNote?.id == targetId }

        // Scan Backlinks for Tax Hub -> must find "2026 Filing"
        h.vm.loadBacklinksForCurrentNote()
        awaitUntil { !h.vm.uiState.value.backlinksState.isLoading && h.vm.uiState.value.backlinksState.noteId == targetId }
        assertTrue(
            "Backlinks for Tax Hub must include 2026 Filing",
            h.vm.uiState.value.backlinksState.items.any { it.id == sourceId },
        )

        // Duplicate note -> creates "Tax Hub (Copy)"
        h.vm.duplicateCurrentNote()
        awaitUntil { h.vm.uiState.value.entries.any { it.name.contains("Tax Hub") && it.id != targetId } }

        // Split Selection into a new note
        val filingEntry = h.vm.uiState.value.entries.first { it.id == sourceId }
        h.vm.selectNote(filingEntry)
        awaitUntil { h.vm.uiState.value.openNote?.id == sourceId }
        val fullText = FreeFlowingTextCodec.blocksToFreeFlowingDraft(h.vm.uiState.value.openNote!!.blocks).text
        val splitIdx = fullText.indexOf("Section to extract")
        assertTrue(splitIdx >= 0)
        h.vm.splitSelectionIntoNewNote(
            sourceText = fullText,
            selectionStart = splitIdx,
            selectionEnd = fullText.length,
            customTitle = "Extracted Tax Section",
        )
        awaitUntil { h.vm.uiState.value.entries.any { it.name == "Extracted Tax Section" } }
    }
}
