package com.ddastoor.enotesmgr

import android.content.Context
import android.content.ContextWrapper
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.ddastoor.enotesmgr.core.crypto.PasswordRules
import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.crypto.SodiumCryptoEngine
import com.ddastoor.enotesmgr.core.crypto.decryptData
import com.ddastoor.enotesmgr.core.export.NoteExport
import com.ddastoor.enotesmgr.core.richtext.HtmlCodec
import com.ddastoor.enotesmgr.core.richtext.NoteBlock
import com.ddastoor.enotesmgr.core.richtext.StyledSegment
import com.ddastoor.enotesmgr.core.richtext.newBlockId
import com.ddastoor.enotesmgr.core.totp.TotpEngine
import com.ddastoor.enotesmgr.data.auth.GoogleDriveAuthManager
import com.ddastoor.enotesmgr.data.drive.DriveApiClient
import com.ddastoor.enotesmgr.data.local.InMemoryVaultMetadataStore
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import com.ddastoor.enotesmgr.data.model.CONFIG_FILE_NAME
import com.ddastoor.enotesmgr.data.model.CONFIG_FOLDER_NAME
import com.ddastoor.enotesmgr.data.model.ConfigJson
import com.ddastoor.enotesmgr.data.model.CustomTemplateEntry
import com.ddastoor.enotesmgr.data.model.ENTRIES_FOLDER_NAME
import com.ddastoor.enotesmgr.data.model.MANAGER_FOLDER_NAME
import com.ddastoor.enotesmgr.data.model.NoteExpiryMeta
import com.ddastoor.enotesmgr.data.model.RECOVERY_FOLDER_NAME
import com.ddastoor.enotesmgr.data.model.SETTINGS_FILE_NAME
import com.ddastoor.enotesmgr.data.model.SettingsJson
import com.ddastoor.enotesmgr.data.model.TrashedNoteMeta
import com.ddastoor.enotesmgr.data.model.TrustedDeviceEntry
import com.ddastoor.enotesmgr.data.model.VaultJson
import com.ddastoor.enotesmgr.data.network.NetworkMonitor
import com.ddastoor.enotesmgr.security.AndroidKeystoreManager
import com.ddastoor.enotesmgr.security.BlobProtector
import com.ddastoor.enotesmgr.security.ClipboardCountdown
import com.ddastoor.enotesmgr.security.IntegrityChecker
import com.ddastoor.enotesmgr.security.ScreenProtectionMonitor
import com.ddastoor.enotesmgr.security.ScreenProtectionPolicy
import com.ddastoor.enotesmgr.security.SecureClipboardManager
import com.ddastoor.enotesmgr.security.SessionSecurityController
import com.ddastoor.enotesmgr.security.ThreatAction
import com.ddastoor.enotesmgr.security.ThreatSignals
import com.ddastoor.enotesmgr.viewmodel.UnsavedChoice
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
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.Continuation
import kotlin.coroutines.intrinsics.suspendCoroutineUninterceptedOrReturn
import kotlin.time.Duration.Companion.seconds

/**
 * Comprehensive JVM end-to-end integration test suite for [VaultViewModel] using:
 * - Real [SodiumCryptoEngine] backed by `LazySodiumJava(SodiumJava())`
 * - OkHttp [MockWebServer] with a stateful in-memory Google Drive v3 fake (folders, files, revisions, 401 simulation)
 * - [InMemoryVaultMetadataStore] + [FakeBlobProtector]
 * - [StandardTestDispatcher] / [runTest] without Robolectric
 */
@OptIn(ExperimentalCoroutinesApi::class)
class VaultViewModelFlowTest {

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
    // Test Doubles: NoOpContext, FakeBlobProtector, FakeDriveServer, Harness
    // -------------------------------------------------------------------------

    private class NoOpContext : ContextWrapper(null) {
        override fun getApplicationContext(): Context = this
        override fun getSystemService(name: String): Any? = null
    }

    private class FakeBlobProtector : BlobProtector {
        var wrapCalls: Int = 0
            private set
        var unwrapCalls: Int = 0
            private set
        var destroyCalls: Int = 0
            private set
        var isDestroyed: Boolean = false
            private set

        override fun wrap(plaintext: String): String {
            isDestroyed = false
            wrapCalls++
            val encoded = Base64.getEncoder().encodeToString(plaintext.toByteArray(StandardCharsets.UTF_8))
            return "$PREFIX$encoded"
        }

        override fun unwrap(wrapped: String): String {
            check(!isDestroyed) { "Keystore key was destroyed" }
            require(wrapped.startsWith(PREFIX)) { "Blob was not wrapped with BlobProtector" }
            unwrapCalls++
            val decoded = Base64.getDecoder().decode(wrapped.removePrefix(PREFIX))
            return String(decoded, StandardCharsets.UTF_8)
        }

        override fun destroyAllKeys() {
            destroyCalls++
            isDestroyed = true
        }

        override fun hardwareBackingDescription(): String = "Test Fake Keystore"

        companion object {
            const val PREFIX = "fakewrap:v1:"
        }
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

    /**
     * Full stateful in-memory Google Drive v3 fake running on OkHttp [MockWebServer].
     * Supports folders, multipart & media file creates/updates, rename, recursive folder delete,
     * oldest-first revision history + revision downloads, and HTTP 401 token expiry simulation.
     */
    private class FakeDriveServer(
        var userEmail: String = "alice@example.com",
        var displayName: String = "Alice Doe",
    ) : AutoCloseable {
        val server = MockWebServer()
        private val lock = Any()
        private val items = LinkedHashMap<String, StoredDriveItem>()
        private val idSeq = AtomicInteger(1)
        private val revClockSeq = AtomicInteger(1)

        val expiredTokens = ConcurrentHashMap.newKeySet<String>()
        val unauthorized401Count = AtomicInteger(0)
        val createCount = AtomicInteger(0)
        val patchCount = AtomicInteger(0)
        val downloadCount = AtomicInteger(0)
        val deleteCount = AtomicInteger(0)
        val downloadsByFileId = ConcurrentHashMap<String, AtomicInteger>()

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

        fun allItems(): List<StoredDriveItem> = synchronized(lock) { items.values.toList() }

        fun findByName(name: String): StoredDriveItem? = synchronized(lock) {
            items.values.firstOrNull { it.name == name }
        }

        fun findChildrenOf(parentId: String): List<StoredDriveItem> = synchronized(lock) {
            items.values.filter { it.parentId == parentId }
        }

        fun getById(id: String): StoredDriveItem? = synchronized(lock) { items[id] }

        fun downloadsFor(fileId: String): Int = downloadsByFileId[fileId]?.get() ?: 0

        override fun close() {
            server.shutdown()
        }

        private fun handleRequest(request: RecordedRequest): MockResponse {
            val auth = request.getHeader("Authorization").orEmpty()
            val bearer = auth.removePrefix("Bearer ").trim()
            if (!auth.startsWith("Bearer ") || bearer.isBlank() || bearer in expiredTokens) {
                unauthorized401Count.incrementAndGet()
                return MockResponse()
                    .setResponseCode(401)
                    .addHeader("Content-Type", "application/json; charset=utf-8")
                    .setBody("""{"error":{"code":401,"message":"Invalid Credentials"}}""")
            }

            val url = request.requestUrl ?: return MockResponse().setResponseCode(400)
            val path = url.encodedPath
            val method = request.method.orEmpty()

            // GET /drive/v3/about
            if (method == "GET" && path.endsWith("/about")) {
                val payload = buildJsonObject {
                    putJsonObject("user") {
                        put("emailAddress", userEmail)
                        put("displayName", displayName)
                    }
                }
                return jsonResponse(VaultJson.encodeToString(JsonObject.serializer(), payload))
            }

            // Revision download: GET .../files/{fileId}/revisions/{revId}?alt=media
            val revDownloadMatch = Regex(".*/files/([^/]+)/revisions/([^/]+)$").matchEntire(path)
            if (method == "GET" && revDownloadMatch != null && url.queryParameter("alt") == "media") {
                val fileId = revDownloadMatch.groupValues[1]
                val revId = revDownloadMatch.groupValues[2]
                val revContent = synchronized(lock) {
                    items[fileId]?.revisions?.firstOrNull { it.id == revId }?.content
                } ?: return MockResponse().setResponseCode(404).setBody("""{"error":"revision_not_found"}""")
                return MockResponse()
                    .setResponseCode(200)
                    .addHeader("Content-Type", "text/plain; charset=utf-8")
                    .setBody(revContent)
            }

            // Revision list: GET .../files/{fileId}/revisions
            val revListMatch = Regex(".*/files/([^/]+)/revisions$").matchEntire(path)
            if (method == "GET" && revListMatch != null) {
                val fileId = revListMatch.groupValues[1]
                val revisions = synchronized(lock) {
                    items[fileId]?.revisions?.toList()
                } ?: return MockResponse().setResponseCode(404).setBody("""{"error":"file_not_found"}""")
                // Google Drive returns revisions oldest-first; DriveApiClient reverses to newest-first.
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

            // File list / query: GET .../files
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

            // Create folder or multipart file: POST .../files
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
                        item.revisions.add(
                            StoredRevision(
                                id = "rev-1",
                                content = fileContent,
                                modifiedTime = ts,
                                size = item.size,
                            ),
                        )
                        items[id] = item
                        item
                    }
                    createCount.incrementAndGet()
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
                    createCount.incrementAndGet()
                    jsonResponse(VaultJson.encodeToString(JsonObject.serializer(), encodeIdName(created)))
                }
            }

            // File-specific operations: GET/PATCH/DELETE .../files/{fileId}
            val fileMatch = Regex(".*/files/([^/]+)$").matchEntire(path)
            if (fileMatch != null) {
                val fileId = fileMatch.groupValues[1]
                when (method) {
                    "GET" -> {
                        if (url.queryParameter("alt") == "media") {
                            val content = synchronized(lock) { items[fileId]?.content }
                                ?: return MockResponse().setResponseCode(404).setBody("""{"error":"not_found"}""")
                            downloadCount.incrementAndGet()
                            downloadsByFileId.computeIfAbsent(fileId) { AtomicInteger(0) }.incrementAndGet()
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
                                    val props = extractAppProperties(metaObj)
                                    item.appProperties.putAll(props)
                                    val ts = nextTimestamp()
                                    item.content = newContent
                                    item.modifiedTime = ts
                                    item.md5Checksum = md5Hex(newContent)
                                    item.revisions.add(
                                        StoredRevision(
                                            id = "rev-${item.revisions.size + 1}",
                                            content = newContent,
                                            modifiedTime = ts,
                                            size = item.size,
                                        ),
                                    )
                                }
                                "media" -> {
                                    val ts = nextTimestamp()
                                    item.content = rawBody
                                    item.modifiedTime = ts
                                    item.md5Checksum = md5Hex(rawBody)
                                    item.revisions.add(
                                        StoredRevision(
                                            id = "rev-${item.revisions.size + 1}",
                                            content = rawBody,
                                            modifiedTime = ts,
                                            size = item.size,
                                        ),
                                    )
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
                        patchCount.incrementAndGet()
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
            val seq = revClockSeq.getAndIncrement()
            return Instant.ofEpochSecond(1_760_000_000L + seq * 60L).toString()
        }

        private fun parseMultipartRelated(contentType: String, rawBody: String): Pair<JsonObject, String> {
            val boundary = Regex("boundary=([^;\\s]+)").find(contentType)?.groupValues?.get(1)
                ?: error("Missing multipart boundary in Content-Type: $contentType")
            val delimiter = "--$boundary"
            val parts = rawBody.split(delimiter)
            require(parts.size >= 3) { "Expected at least 2 multipart sections, got ${parts.size}" }

            val metaPart = stripPartHeaders(parts[1])
            val contentPart = stripPartHeaders(parts[2])
            val metaObj = VaultJson.parseToJsonElement(metaPart).jsonObject
            return metaObj to contentPart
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

    /**
     * Pure-JVM test harness wiring a real [VaultViewModel] with real [SodiumCryptoEngine],
     * [DriveApiClient] targeting [FakeDriveServer], [LocalVaultRepository] backed by
     * [InMemoryVaultMetadataStore] + [FakeBlobProtector], and isolated [SessionSecurityController].
     */
    private class ViewModelHarness(
        val driveServer: FakeDriveServer,
        val blobDir: File,
        initialOnline: Boolean = true,
        screenClockMs: (() -> Long)? = null,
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
        val screenProtectionMonitor: ScreenProtectionMonitor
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

            screenProtectionMonitor = ScreenProtectionMonitor(
                appContext = null,
                clockMs = screenClockMs ?: { sessionClockMs },
            )

            val c = allocateWithoutConstructor(AppContainer::class.java)
            sessionSecurity = SessionSecurityController(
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

            sessionSecurity.registerTempScreenshotRevoker {
                screenProtectionMonitor.revokeTemporaryScreenshots()
            }
            screenProtectionMonitor.setOnCaptureStateChanged { captured ->
                sessionSecurity.setExternalScreenCaptureActive(captured)
            }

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

            // Attach a selective CoroutineExceptionHandler to viewModelScope so expected Android
            // framework stub errors inside background refreshHygieneStats() (Debug.isDebuggerConnected /
            // BiometricManager) do not abort pure-JVM tests, while any real exception fails loudly.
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

        /**
         * Invokes [VaultViewModel.completeOnlineReconnectWithToken] directly to exercise the full
         * offline-to-online reconnect, remote `device_epoch` kill switch, and sync logic without
         * Google Play Services Identity UI.
         */
        suspend fun triggerReconnectWithToken(token: String, silentOnly: Boolean = true) {
            val method = VaultViewModel::class.java.getDeclaredMethod(
                "completeOnlineReconnectWithToken",
                String::class.java,
                Boolean::class.javaPrimitiveType,
                Continuation::class.java,
            )
            method.isAccessible = true
            suspendCoroutineUninterceptedOrReturn<Unit> { cont ->
                method.invoke(vm, token, silentOnly, cont)
            }
        }

        fun getFilePasswordCharsForAssertion(): CharArray? = getField(vm, "filePasswordChars")
        fun getCurrentNotePasswordCharsForAssertion(): CharArray? = getField(vm, "currentNotePasswordChars")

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
        advanceVirtualMsPerStep: Long = 200L,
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
                "State: screen=${s.screen}, mode=${s.mode}, busy=${s.busyMessage}, " +
                "error=${s.inlineError}, toast=${s.toastMessage}, alert=${s.alertDialog}, " +
                "entries=${s.entries.size}, openNote=${s.openNote?.let { "${it.name}(edit=${it.editMode},dirty=${it.isDirty})" }}",
        )
        error("Unreachable")
    }

    private fun TestScope.setupNewVaultAndConfirmRecoveryCodes(
        harness: ViewModelHarness,
        masterPassword: String,
        trustDevice: Boolean = true,
        token: String = "tok-initial",
    ): List<String> {
        val vm = harness.vm
        vm.onGoogleTokenAcquired(token)
        awaitState(harness, description = "SETUP screen after new-user Google sign-in") {
            it.screen == VaultScreen.SETUP && it.busyMessage == null
        }

        vm.completeSetup(
            masterPassword = masterPassword,
            confirmPassword = masterPassword,
            trustDevice = trustDevice,
        )
        val recState = awaitState(harness, description = "RECOVERY_CODES screen after setup") {
            it.screen == VaultScreen.RECOVERY_CODES && it.recoveryCodesFlow != null && it.busyMessage == null
        }
        val codes = recState.recoveryCodesFlow!!.codes
        assertEquals(PasswordRules.DEFAULT_RECOVERY_CODE_COUNT, codes.size)

        vm.confirmRecoveryCodesSaved()
        awaitState(harness, description = "MAIN screen after confirming recovery codes") {
            it.screen == VaultScreen.MAIN && it.recoveryCodesFlow == null && it.busyMessage == null
        }
        return codes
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
            ?: fail("config.json not found in FakeDriveServer").let { error("unreachable") }
        val plain = sharedCrypto.decryptData(cfgFile.content, masterPassword)
        return VaultJson.decodeFromString(ConfigJson.serializer(), plain)
    }

    private fun decryptDriveSettings(drive: FakeDriveServer, filePassword: String): SettingsJson {
        val setFile = drive.findByName(SETTINGS_FILE_NAME)
            ?: fail("settings.json not found in FakeDriveServer").let { error("unreachable") }
        val plain = sharedCrypto.decryptData(setFile.content, filePassword)
        return VaultJson.decodeFromString(SettingsJson.serializer(), plain)
    }

    private fun guaranteedInvalidTotpCode(secret: String, nowMs: Long = System.currentTimeMillis()): String {
        val stepMs = TotpEngine.DEFAULT_TOTP_PERIOD * 1000L
        val validAroundNow = (-2..2).map { offset ->
            TotpEngine.computeTotp(secret, nowMs + offset * stepMs)
        }.toSet()
        for (candidate in listOf("000000", "111111", "222222", "333333", "444444", "555555", "999999")) {
            if (candidate !in validAroundNow) return candidate
        }
        error("Could not generate an invalid TOTP code")
    }

    // -------------------------------------------------------------------------
    // 1. New-user Setup -> Recovery Codes -> Normal & Sensitive Note CRUD
    // -------------------------------------------------------------------------

    @Test
    fun test1_newUserSetupRecoveryCodesAndNormalSensitiveNoteCrud() = runViewModelTest {
        val masterPwd = "Master!Pass2026"
        val notePwd = "NoteSecret!789"

        FakeDriveServer().use { drive ->
            ViewModelHarness(drive, tempFolder.newFolder("blobs_t1")).use { harness ->
                val vm = harness.vm

                // Connect fresh Google account -> lands on SETUP screen with user metadata populated.
                vm.onGoogleTokenAcquired("tok-t1")
                val setupScreen = awaitState(harness, description = "SETUP screen") {
                    it.screen == VaultScreen.SETUP && it.busyMessage == null
                }
                assertEquals("alice@example.com", setupScreen.userEmail)
                assertEquals("alice", setupScreen.username)
                assertEquals("Alice Doe", setupScreen.fullName)

                // Master password validation enforces rules before touching Drive.
                vm.completeSetup("short1", "short1", trustDevice = true)
                assertTrue(vm.uiState.value.inlineError?.contains("at least 8") == true)
                vm.completeSetup("NoDigitsHere", "NoDigitsHere", trustDevice = true)
                assertTrue(vm.uiState.value.inlineError?.contains("at least 1 digit") == true)
                vm.completeSetup("1234567890123456", "1234567890123456", trustDevice = true)
                assertTrue(vm.uiState.value.inlineError?.contains("16 digits") == true)
                vm.completeSetup(masterPwd, "Mismatch!1", trustDevice = true)
                assertEquals("The two passwords do not match.", vm.uiState.value.inlineError)

                // Complete setup -> Drive gets config.json, settings.json, and 10 recovery files.
                vm.completeSetup(masterPwd, masterPwd, trustDevice = true)
                val recState = awaitState(harness, description = "RECOVERY_CODES screen") {
                    it.screen == VaultScreen.RECOVERY_CODES && it.recoveryCodesFlow != null && it.busyMessage == null
                }
                val codes = recState.recoveryCodesFlow!!.codes
                assertEquals(10, codes.size)
                assertEquals(10, codes.toSet().size)
                assertTrue(codes.all { PasswordRules.isRecoveryCodeFormat(it) })
                assertTrue(recState.recoveryCodesFlow!!.fromSetup)
                assertTrue(recState.recoveryCodesFlow!!.mandatory)

                // Verify Drive folder tree, config.json, settings.json, and all 10 recovery files decrypt cleanly.
                val managerFolder = drive.findByName(MANAGER_FOLDER_NAME)
                val configFolder = drive.findByName(CONFIG_FOLDER_NAME)
                val entriesFolder = drive.findByName(ENTRIES_FOLDER_NAME)
                val recoveryFolder = drive.findByName(RECOVERY_FOLDER_NAME)
                assertNotNull(managerFolder)
                assertNotNull(configFolder)
                assertNotNull(entriesFolder)
                assertNotNull(recoveryFolder)

                val decodedConfig = decryptDriveConfig(drive, masterPwd)
                assertTrue(decodedConfig.file_password.isNotBlank())
                val decodedSettings = decryptDriveSettings(drive, decodedConfig.file_password)
                assertEquals(300, decodedSettings.session_timeout_seconds)
                assertEquals("Light", decodedSettings.app_theme)

                val recoveryFiles = drive.findChildrenOf(recoveryFolder!!.id)
                assertEquals(10, recoveryFiles.size)
                for (code in codes) {
                    val matched = recoveryFiles.any { file ->
                        runCatching {
                            val plain = sharedCrypto.decryptData(file.content, code)
                            VaultJson.decodeFromString(ConfigJson.serializer(), plain).file_password ==
                                decodedConfig.file_password
                        }.getOrDefault(false)
                    }
                    assertTrue("Recovery code $code must decrypt one Drive recovery file", matched)
                }

                // Confirm recovery codes -> enters MAIN screen.
                vm.confirmRecoveryCodesSaved()
                awaitState(harness, description = "MAIN screen after confirming recovery codes") {
                    it.screen == VaultScreen.MAIN && it.recoveryCodesFlow == null && it.busyMessage == null
                }

                // Create normal rich-text note -> brand-new note starts in Edit mode.
                vm.createNewNote("Normal Journal", sensitive = false)
                val createdNormal = awaitState(harness, description = "normal note opened in edit mode") {
                    it.openNote?.name == "Normal Journal" && it.busyMessage == null
                }
                val normalNoteId = createdNormal.openNote!!.id
                assertTrue("Brand-new normal note must start in Edit mode", createdNormal.openNote!!.editMode)
                assertFalse(createdNormal.openNote!!.isSensitive)
                assertFalse(createdNormal.openNote!!.isDirty)

                // Edit blocks -> verify dirty + Undo/Redo -> Save -> stays in Edit mode.
                vm.updateBlocks(paragraphBlocks("First normal paragraph", "Second line"))
                assertTrue(vm.uiState.value.openNote!!.isDirty)
                assertTrue(vm.uiState.value.openNote!!.canUndo)
                vm.undo()
                assertTrue(vm.uiState.value.openNote!!.canRedo)
                vm.redo()
                assertTrue(openNotePlainText(vm.uiState.value).contains("First normal paragraph"))

                vm.consumeToast()
                val patchesBeforeNormalSave = drive.patchCount.get()
                vm.saveCurrentNote()
                val afterNormalSave = awaitState(harness, description = "normal note saved") {
                    it.toastMessage == "Saved" && it.busyMessage == null
                }
                assertEquals(patchesBeforeNormalSave + 1, drive.patchCount.get())
                assertTrue("Save must stay in Edit mode", afterNormalSave.openNote!!.editMode)
                assertFalse(afterNormalSave.openNote!!.isDirty)

                // Second Save with no edits -> SHA-256 no-op ("Nothing to save.."), ZERO extra PATCHes.
                vm.consumeToast()
                vm.saveCurrentNote()
                val afterNoOpSave = awaitState(harness, description = "SHA-256 no-op save toast") {
                    it.toastMessage == "Nothing to save.."
                }
                assertEquals(patchesBeforeNormalSave + 1, drive.patchCount.get())
                assertTrue(afterNoOpSave.openNote!!.editMode)
                assertFalse(afterNoOpSave.openNote!!.isDirty)

                // Create sensitive rich-text note -> starts in Edit mode, double-encrypted on Drive.
                vm.createNewNote("Bank Vault", sensitive = true, notePassword = notePwd)
                val createdSensitive = awaitState(harness, description = "sensitive note opened in edit mode") {
                    it.openNote?.name == "Bank Vault" && it.busyMessage == null
                }
                val sensitiveNoteId = createdSensitive.openNote!!.id
                assertTrue("Brand-new sensitive note must start in Edit mode", createdSensitive.openNote!!.editMode)
                assertTrue(createdSensitive.openNote!!.isSensitive)

                vm.updateBlocks(paragraphBlocks("Account PIN: 4829"))
                vm.consumeToast()
                val patchesBeforeSensSave = drive.patchCount.get()
                vm.saveCurrentNote()
                val afterSensSave = awaitState(harness, description = "sensitive note saved") {
                    it.toastMessage == "Saved" && it.busyMessage == null
                }
                assertEquals(patchesBeforeSensSave + 1, drive.patchCount.get())
                assertTrue("Sensitive note Save must stay in Edit mode", afterSensSave.openNote!!.editMode)
                assertFalse(afterSensSave.openNote!!.isDirty)

                // Verify second Save on sensitive note is also a SHA-256 no-op.
                vm.consumeToast()
                vm.saveCurrentNote()
                awaitState(harness, description = "sensitive note SHA-256 no-op save") {
                    it.toastMessage == "Nothing to save.."
                }
                assertEquals(patchesBeforeSensSave + 1, drive.patchCount.get())

                // Verify double encryption on Drive: outer layer yields <<eNotesMgr-sensitive-note-v1>> envelope.
                val rawDriveSensitive = drive.getById(sensitiveNoteId)!!
                val outerDecrypted = sharedCrypto.decryptData(rawDriveSensitive.content, decodedConfig.file_password)
                assertTrue(SensitiveNote.isSensitiveContent(outerDecrypted))
                assertFalse(outerDecrypted.contains("4829"))
                val innerDecrypted = sharedCrypto.decryptData(SensitiveNote.unwrapSensitive(outerDecrypted), notePwd)
                assertTrue(innerDecrypted.contains("Account PIN: 4829"))

                // Exit Edit mode cleanly, reopen existing normal note -> Read-Only mode by default.
                vm.toggleEditMode()
                assertFalse(vm.uiState.value.openNote!!.editMode)

                val normalEntry = vm.uiState.value.entries.first { it.id == normalNoteId }
                vm.selectNote(normalEntry)
                val reopenedNormal = awaitState(harness, description = "reopened normal note in Read-Only mode") {
                    it.openNote?.id == normalNoteId && it.busyMessage == null
                }
                assertFalse("Existing normal note must open Read-Only by default", reopenedNormal.openNote!!.editMode)
                assertTrue(openNotePlainText(reopenedNormal).contains("First normal paragraph"))

                // Reopen existing sensitive note -> requires per-note password!
                val sensitiveEntry = vm.uiState.value.entries.first { it.id == sensitiveNoteId }
                vm.selectNote(sensitiveEntry)
                val promptState = awaitState(harness, description = "sensitive note password prompt") {
                    it.pendingSensitiveUnlock?.entry?.id == sensitiveNoteId && it.busyMessage == null
                }
                assertNotEquals(sensitiveNoteId, promptState.openNote?.id)

                // Wrong per-note password is rejected.
                vm.submitSensitiveNotePassword("WrongNotePass!1")
                val wrongPwdState = awaitState(harness, description = "wrong sensitive password error") {
                    it.pendingSensitiveUnlock?.error != null && it.busyMessage == null
                }
                assertTrue(wrongPwdState.pendingSensitiveUnlock!!.error!!.contains("Wrong password"))

                // Correct per-note password opens in Read-Only mode by default.
                vm.submitSensitiveNotePassword(notePwd)
                val reopenedSensitive = awaitState(harness, description = "reopened sensitive note Read-Only") {
                    it.openNote?.id == sensitiveNoteId &&
                        it.pendingSensitiveUnlock == null &&
                        it.busyMessage == null
                }
                assertFalse("Existing sensitive note must open Read-Only by default", reopenedSensitive.openNote!!.editMode)
                assertTrue(reopenedSensitive.openNote!!.isSensitive)
                assertTrue(openNotePlainText(reopenedSensitive).contains("Account PIN: 4829"))

                // Enter Edit mode -> modify -> toggle Edit mode -> Discard -> instant in-memory revert
                // WITHOUT re-entering sensitive password and WITHOUT re-downloading from Drive!
                val downloadsBeforeDiscard = drive.downloadCount.get()
                vm.enterEditMode()
                assertTrue(vm.uiState.value.openNote!!.editMode)

                vm.updateBlocks(paragraphBlocks("ACCIDENTAL CORRUPT EDIT"))
                assertTrue(vm.uiState.value.openNote!!.isDirty)
                assertTrue(vm.hasUnsavedChanges())

                vm.toggleEditMode()
                assertNotNull(vm.uiState.value.unsavedChangesPrompt)

                vm.exitEditModeWithChoice(UnsavedChoice.DISCARD)
                val afterDiscard = vm.uiState.value
                assertNull(afterDiscard.unsavedChangesPrompt)
                assertNull(afterDiscard.pendingSensitiveUnlock)
                assertFalse(afterDiscard.openNote!!.editMode)
                assertFalse(afterDiscard.openNote!!.isDirty)
                assertTrue(openNotePlainText(afterDiscard).contains("Account PIN: 4829"))
                assertFalse(openNotePlainText(afterDiscard).contains("ACCIDENTAL CORRUPT EDIT"))
                assertEquals(
                    "Discard must revert in-memory without re-downloading from Drive",
                    downloadsBeforeDiscard,
                    drive.downloadCount.get(),
                )

                // Prove sensitive note password remained in memory AND exercise HTTP 401 refresh during Save.
                val refreshCalls = AtomicInteger(0)
                harness.driveApi.setAuthRefreshHandler {
                    refreshCalls.incrementAndGet()
                    "tok-t1-refreshed"
                }
                drive.expiredTokens.add("tok-t1")

                vm.enterEditMode()
                vm.updateBlocks(paragraphBlocks("Account PIN: 9102"))
                vm.consumeToast()
                vm.saveCurrentNote()
                awaitState(harness, description = "sensitive note saved transparently across 401 token refresh") {
                    it.toastMessage == "Saved" && it.busyMessage == null
                }
                assertEquals(1, drive.unauthorized401Count.get())
                assertEquals(1, refreshCalls.get())
                assertEquals("tok-t1-refreshed", harness.driveApi.accessToken)
                val updatedOuter = sharedCrypto.decryptData(
                    drive.getById(sensitiveNoteId)!!.content,
                    decodedConfig.file_password,
                )
                val updatedInner = sharedCrypto.decryptData(SensitiveNote.unwrapSensitive(updatedOuter), notePwd)
                assertTrue(updatedInner.contains("Account PIN: 9102"))

                harness.assertNoUnexpectedCoroutineErrors()
            }
        }
    }

    // -------------------------------------------------------------------------
    // 2. Pin, Encrypted Tags, Drive Revisions, RAM Full-Text Search & Export
    // -------------------------------------------------------------------------

    @Test
    fun test2_pinEncryptedTagsDriveRevisionsRamSearchAndExport() = runViewModelTest {
        val masterPwd = "Vault!Pass2026"
        val sensPwd = "TopSecret!Note1"

        FakeDriveServer().use { drive ->
            ViewModelHarness(drive, tempFolder.newFolder("blobs_t2")).use { harness ->
                val vm = harness.vm
                setupNewVaultAndConfirmRecoveryCodes(harness, masterPwd, trustDevice = true)
                val filePassword = decryptDriveConfig(drive, masterPwd).file_password

                // Create Alpha note (alphabetically first), Zeta note (to be pinned + tagged), and Sensitive note.
                vm.createNewNote("Alpha Notes", sensitive = false)
                val alphaState = awaitState(harness, description = "Alpha Notes created") {
                    it.openNote?.name == "Alpha Notes" && it.busyMessage == null
                }
                val alphaId = alphaState.openNote!!.id
                vm.updateBlocks(paragraphBlocks("Routine grocery list"))
                vm.consumeToast()
                vm.saveCurrentNote()
                awaitState(harness, description = "Alpha Notes saved") { it.toastMessage == "Saved" }

                vm.createNewNote("Zeta Finances", sensitive = false)
                val zetaState = awaitState(harness, description = "Zeta Finances created") {
                    it.openNote?.name == "Zeta Finances" && it.busyMessage == null
                }
                val zetaId = zetaState.openNote!!.id
                vm.updateBlocks(paragraphBlocks("Version 1 — QUANTUM_LEAP_42 checking"))
                vm.consumeToast()
                vm.saveCurrentNote()
                awaitState(harness, description = "Zeta v1 saved") { it.toastMessage == "Saved" }

                vm.createNewNote("Secret Ledger", sensitive = true, notePassword = sensPwd)
                val secretState = awaitState(harness, description = "Secret Ledger created") {
                    it.openNote?.name == "Secret Ledger" && it.busyMessage == null
                }
                val secretId = secretState.openNote!!.id
                vm.updateBlocks(paragraphBlocks("Hidden QUANTUM_LEAP_42 offshore account"))
                vm.consumeToast()
                vm.saveCurrentNote()
                awaitState(harness, description = "Secret Ledger saved") { it.toastMessage == "Saved" }
                vm.toggleEditMode()

                // Open Zeta Finances, Pin it, and add encrypted tag "Banking".
                vm.selectNote(vm.uiState.value.entries.first { it.id == zetaId })
                awaitState(harness, description = "Zeta Finances reopened") {
                    it.openNote?.id == zetaId && it.busyMessage == null
                }

                vm.togglePinCurrentNote()
                awaitState(harness, description = "Zeta Finances pinned") {
                    zetaId in it.pinnedIds
                }

                vm.addTagToCurrentNote("Banking")
                val taggedState = awaitState(harness, description = "Banking tag added") {
                    it.noteTagsMap[zetaId]?.contains("Banking") == true
                }

                // Pinned note sorts FIRST ahead of Alpha Notes!
                assertEquals(zetaId, taggedState.filteredEntries.first().id)
                assertEquals(listOf("Banking"), taggedState.allTags)

                // Tag filter narrows to only Zeta Finances.
                vm.setActiveTagFilter("Banking")
                assertEquals(listOf(zetaId), vm.uiState.value.filteredEntries.map { it.id })
                vm.setActiveTagFilter(null)

                // ZERO Drive appProperties leak on the note entry itself!
                val rawZetaDriveItem = drive.getById(zetaId)!!
                val appPropsBlob = rawZetaDriveItem.appProperties.entries.joinToString(",") { "${it.key}=${it.value}" }
                assertFalse("Drive appProperties must not leak pin state", appPropsBlob.contains("pin", ignoreCase = true))
                assertFalse("Drive appProperties must not leak tags", appPropsBlob.contains("tag", ignoreCase = true))
                assertFalse("Drive appProperties must not leak tag values", appPropsBlob.contains("Banking", ignoreCase = true))

                // settings.json stores pinned_ids & note_tags ENCRYPTED (zero plaintext in ciphertext).
                val rawSettingsCipher = drive.findByName(SETTINGS_FILE_NAME)!!.content
                assertFalse(rawSettingsCipher.contains("Banking"))
                assertFalse(rawSettingsCipher.contains(zetaId))
                val decryptedSettings = decryptDriveSettings(drive, filePassword)
                assertEquals(listOf(zetaId), decryptedSettings.pinned_ids)
                assertEquals(mapOf(zetaId to listOf("Banking")), decryptedSettings.note_tags)

                // Edit & save twice more -> Version 2 and Version 3 -> test Drive Revisions.
                vm.enterEditMode()
                vm.updateBlocks(paragraphBlocks("Version 2 — QUANTUM_LEAP_42 brokerage"))
                vm.consumeToast()
                vm.saveCurrentNote()
                awaitState(harness, description = "Zeta v2 saved") { it.toastMessage == "Saved" }

                vm.updateBlocks(paragraphBlocks("Version 3 — QUANTUM_LEAP_42 retirement"))
                vm.consumeToast()
                vm.saveCurrentNote()
                awaitState(harness, description = "Zeta v3 saved") { it.toastMessage == "Saved" }
                vm.toggleEditMode()
                assertFalse(vm.uiState.value.openNote!!.editMode)

                // List Drive revisions (newest-first: rev-4 [v3], rev-3 [v2], rev-2 [v1], rev-1 [initial empty]).
                vm.loadRevisionsForCurrentNote()
                val revListState = awaitState(harness, description = "revisions loaded") {
                    it.revisionsState != null && !it.revisionsState!!.isLoading && it.revisionsState!!.revisions.size >= 4
                }
                val revisions = revListState.revisionsState!!.revisions
                assertEquals("rev-4", revisions[0].id)
                assertEquals("rev-3", revisions[1].id)
                assertEquals("rev-2", revisions[2].id)

                // Preview older revision rev-2 (Version 1).
                vm.previewRevision("rev-2")
                val previewState = awaitState(harness, description = "rev-2 preview decrypted") {
                    it.revisionsState?.preview?.revision?.id == "rev-2" && !it.revisionsState!!.isLoading
                }
                val preview = previewState.revisionsState!!.preview!!
                assertTrue(preview.isRichText)
                assertTrue(HtmlCodec.extractPlainText(preview.html).contains("Version 1 — QUANTUM_LEAP_42 checking"))

                // Restore older revision to editor -> enters Edit mode dirty WITHOUT overwriting Drive!
                val patchesBeforeRestore = drive.patchCount.get()
                vm.restoreRevisionToEditor(preview.html)
                val restoredState = vm.uiState.value
                assertNull(restoredState.revisionsState)
                assertTrue("Restore must enter Edit mode", restoredState.openNote!!.editMode)
                assertTrue("Restore must mark editor dirty", restoredState.openNote!!.isDirty)
                assertTrue(openNotePlainText(restoredState).contains("Version 1 — QUANTUM_LEAP_42 checking"))
                assertEquals(
                    "Restore to editor must NOT write to Drive until explicit Save",
                    patchesBeforeRestore,
                    drive.patchCount.get(),
                )
                val driveContentBeforeSave = sharedCrypto.decryptData(drive.getById(zetaId)!!.content, filePassword)
                assertTrue(
                    "Drive latest must remain Version 3 before explicit Save",
                    driveContentBeforeSave.contains("Version 3 — QUANTUM_LEAP_42 retirement"),
                )

                // Explicit Save commits restored revision to Drive.
                vm.consumeToast()
                vm.saveCurrentNote()
                awaitState(harness, description = "restored revision saved to Drive") {
                    it.toastMessage == "Saved" && it.busyMessage == null
                }
                assertEquals(patchesBeforeRestore + 1, drive.patchCount.get())
                val driveContentAfterSave = sharedCrypto.decryptData(drive.getById(zetaId)!!.content, filePassword)
                assertTrue(driveContentAfterSave.contains("Version 1 — QUANTUM_LEAP_42 checking"))

                // RAM Full-Text Search: finds body text in normal note, strictly skips 🔒 Sensitive Note!
                vm.runRamFullTextSearch("QUANTUM_LEAP_42")
                val searchState = awaitState(harness, description = "RAM full-text search finished") {
                    !it.ramSearchState.isSearching && it.ramSearchState.scannedCount == it.entries.size
                }
                assertEquals(3, searchState.ramSearchState.totalCount)
                assertEquals(1, searchState.ramSearchState.skippedSensitiveCount)
                assertEquals(1, searchState.ramSearchState.results.size)
                assertEquals(zetaId, searchState.ramSearchState.results[0].entry.id)
                assertEquals(1, searchState.ramSearchState.results[0].matchCount)
                assertTrue(searchState.ramSearchState.results[0].snippet.contains("QUANTUM_LEAP_42"))
                assertTrue(searchState.ramSearchState.results.none { it.entry.id == secretId })
                assertTrue(searchState.ramSearchState.results.none { it.entry.id == alphaId })

                vm.closeRamSearch()
                assertTrue(vm.uiState.value.ramSearchState.results.isEmpty())

                // Export current note -> CSP-hardened standalone HTML.
                val exported = vm.buildCurrentNoteExport()
                assertNotNull(exported)
                assertEquals("Zeta Finances.html", exported!!.fileName)
                assertEquals("text/html", exported.mimeType)
                val exportedHtml = String(exported.bytes, StandardCharsets.UTF_8)
                assertTrue(exportedHtml.contains("""http-equiv="Content-Security-Policy""""))
                assertTrue(exportedHtml.contains(NoteExport.EXPORT_HTML_CSP))
                assertTrue(exportedHtml.contains("Version 1 — QUANTUM_LEAP_42 checking"))
                assertEquals(exported, vm.uiState.value.exportedNoteEvent)
                vm.consumeExportedNote()
                assertNull(vm.uiState.value.exportedNoteEvent)

                // decryptLocalSensitiveFile() cleanly decrypts a .sensitive payload to CSP-hardened HTML.
                val sensitivePayloadFromDrive = sharedCrypto.decryptData(
                    drive.getById(secretId)!!.content,
                    filePassword,
                )
                assertTrue(SensitiveNote.isSensitiveContent(sensitivePayloadFromDrive))
                val decryptedExport = vm.decryptLocalSensitiveFile(
                    rawContent = sensitivePayloadFromDrive,
                    password = sensPwd,
                    fileName = "Secret Ledger.sensitive",
                )
                assertEquals("Secret Ledger.html", decryptedExport.fileName)
                assertEquals("text/html", decryptedExport.mimeType)
                val decryptedHtml = String(decryptedExport.bytes, StandardCharsets.UTF_8)
                assertTrue(decryptedHtml.contains(NoteExport.EXPORT_HTML_CSP))
                assertTrue(decryptedHtml.contains("Hidden QUANTUM_LEAP_42 offshore account"))

                // Wrong password to decryptLocalSensitiveFile throws cleanly.
                try {
                    vm.decryptLocalSensitiveFile(sensitivePayloadFromDrive, "WrongPass!1", "Secret Ledger.sensitive")
                    fail("Expected decryptLocalSensitiveFile to reject wrong password")
                } catch (_: IllegalArgumentException) {
                    // Expected
                }

                harness.assertNoUnexpectedCoroutineErrors()
            }
        }
    }

    // -------------------------------------------------------------------------
    // 3. TOTP 2FA Lifecycle & Recovery Code Keep/Disable
    // -------------------------------------------------------------------------

    @Test
    fun test3_totp2faLifecycleLockoutAndRecoveryCodeKeepAndDisable() = runViewModelTest {
        val initialMaster = "Totp!Master1"
        val midMaster = "Totp!Master2"
        val finalMaster = "Totp!Master3"

        FakeDriveServer().use { drive ->
            ViewModelHarness(drive, tempFolder.newFolder("blobs_t3")).use { harness ->
                val vm = harness.vm
                val recoveryCodes = setupNewVaultAndConfirmRecoveryCodes(harness, initialMaster, trustDevice = true)
                val filePassword = decryptDriveConfig(drive, initialMaster).file_password

                // Create a canary note to verify vault data remains intact across 2FA + recovery resets.
                vm.createNewNote("Canary Note", sensitive = false)
                val canaryCreated = awaitState(harness, description = "Canary Note created") {
                    it.openNote?.name == "Canary Note" && it.busyMessage == null
                }
                val canaryId = canaryCreated.openNote!!.id
                vm.updateBlocks(paragraphBlocks("Survives 2FA and Recovery Reset"))
                vm.consumeToast()
                vm.saveCurrentNote()
                awaitState(harness, description = "Canary Note saved") { it.toastMessage == "Saved" }
                vm.toggleEditMode()

                // Start TOTP enrollment.
                vm.startTotpEnrollment()
                val enrollment = vm.uiState.value.totpEnrollment
                assertNotNull(enrollment)
                val secret = enrollment!!.secret
                assertTrue(enrollment.otpAuthUri.startsWith("otpauth://totp/"))
                assertTrue(enrollment.qrMatrix.size > 0)

                // Wrong Master Password fails TOTP activation.
                vm.enableTotp("WrongMaster!9", secret, TotpEngine.computeTotp(secret))
                awaitState(harness, description = "wrong master error during TOTP enable") {
                    it.totpEnrollment?.error == "Incorrect master password." && it.busyMessage == null
                }
                assertFalse(vm.uiState.value.isTotpEnabled)

                // Wrong 6-digit code fails TOTP activation.
                vm.enableTotp(initialMaster, secret, guaranteedInvalidTotpCode(secret))
                awaitState(harness, description = "wrong code error during TOTP enable") {
                    it.totpEnrollment?.error?.contains("Invalid 6-digit code") == true && it.busyMessage == null
                }
                assertFalse(vm.uiState.value.isTotpEnabled)

                // Valid Master Password + live TotpEngine.computeTotp enables TOTP 2FA.
                vm.enableTotp(initialMaster, secret, TotpEngine.computeTotp(secret))
                val enabledState = awaitState(harness, description = "TOTP enabled") {
                    it.isTotpEnabled && it.totpEnrollment == null && it.busyMessage == null
                }
                assertTrue(enabledState.totpVerified)
                val driveSettingsWithTotp = decryptDriveSettings(drive, filePassword)
                assertTrue(driveSettingsWithTotp.totp?.enabled == true)
                assertEquals(secret, driveSettingsWithTotp.totp?.secret)

                // Lock -> Online Unlock requires valid 6-digit TOTP; 5 wrong codes lock out!
                vm.lockNow()
                awaitState(harness, description = "locked screen") {
                    it.screen == VaultScreen.UNLOCK
                }
                vm.switchToOnlineLogin()
                vm.onGoogleTokenAcquired("tok-t3-lockout")
                awaitState(harness, description = "online UNLOCK screen") {
                    it.screen == VaultScreen.UNLOCK && it.mode == VaultMode.ONLINE && it.busyMessage == null
                }

                vm.unlockWithMasterPassword(initialMaster, trustDevice = true)
                val challenge = awaitState(harness, description = "TOTP challenge prompted") {
                    it.pendingTotpChallenge != null && it.busyMessage == null
                }
                assertEquals(5, challenge.pendingTotpChallenge!!.remainingAttempts)

                // Submit 4 wrong codes -> remainingAttempts decrements 4, 3, 2, 1.
                val badCode = guaranteedInvalidTotpCode(secret)
                for (expectedRemaining in 4 downTo 1) {
                    vm.submitTotpCode(badCode)
                    val afterBad = awaitState(harness, description = "TOTP attempt remaining=$expectedRemaining") {
                        it.pendingTotpChallenge?.remainingAttempts == expectedRemaining &&
                            it.pendingTotpChallenge?.error != null
                    }
                    assertEquals(VaultScreen.UNLOCK, afterBad.screen)
                }

                // 5th wrong code -> locks out and forces LOGIN!
                vm.submitTotpCode(badCode)
                val lockedOutState = awaitState(harness, description = "TOTP 5-attempt lockout") {
                    it.screen == VaultScreen.LOGIN && it.pendingTotpChallenge == null
                }
                assertEquals("Two-Factor Authentication", lockedOutState.alertDialog?.title)
                vm.dismissAlert()

                // Sign in again and unlock cleanly with valid live TOTP code.
                vm.onGoogleTokenAcquired("tok-t3-valid")
                awaitState(harness, description = "online UNLOCK screen for valid TOTP") {
                    it.screen == VaultScreen.UNLOCK && it.mode == VaultMode.ONLINE && it.busyMessage == null
                }
                vm.unlockWithMasterPassword(initialMaster, trustDevice = true)
                awaitState(harness, description = "TOTP challenge before valid submit") {
                    it.pendingTotpChallenge != null && it.busyMessage == null
                }
                vm.submitTotpCode(TotpEngine.computeTotp(secret))
                val unlockedWithTotp = awaitState(harness, description = "MAIN unlocked after valid TOTP") {
                    it.screen == VaultScreen.MAIN && it.totpVerified && it.busyMessage == null
                }
                assertTrue(unlockedWithTotp.isTotpEnabled)

                // Recovery Code reset #1 with disableTotp = false: resets Master Password & KEEPS TOTP!
                vm.logout(forceLogin = true)
                awaitState(harness, description = "LOGIN before recovery reset (keep TOTP)") {
                    it.screen == VaultScreen.LOGIN
                }
                vm.onGoogleTokenAcquired("tok-t3-rec-keep")
                awaitState(harness, description = "UNLOCK screen for recovery code #1") {
                    it.screen == VaultScreen.UNLOCK && it.mode == VaultMode.ONLINE && it.busyMessage == null
                }

                vm.unlockWithMasterPassword(recoveryCodes[0])
                val recPrompt1 = awaitState(harness, description = "recovery reset dialog #1") {
                    it.pendingRecoveryReset != null && it.busyMessage == null
                }
                assertTrue(recPrompt1.pendingRecoveryReset!!.totpCurrentlyEnabled)
                assertEquals(9, recPrompt1.pendingRecoveryReset!!.remainingCodesAfterUse)

                vm.confirmRecoveryPasswordReset(midMaster, midMaster, disableTotp = false)
                awaitState(harness, description = "LOGIN after recovery reset (keep TOTP)") {
                    it.screen == VaultScreen.LOGIN && it.pendingRecoveryReset == null && it.busyMessage == null
                }
                assertEquals("Master password reset", vm.uiState.value.alertDialog?.title)
                vm.dismissAlert()

                // Verify TOTP is STILL required when unlocking with midMaster.
                vm.onGoogleTokenAcquired("tok-t3-verify-keep")
                awaitState(harness, description = "UNLOCK screen after keep-TOTP reset") {
                    it.screen == VaultScreen.UNLOCK && it.mode == VaultMode.ONLINE && it.busyMessage == null
                }
                vm.unlockWithMasterPassword(midMaster, trustDevice = true)
                awaitState(harness, description = "TOTP challenge still enforced when disableTotp=false") {
                    it.pendingTotpChallenge != null && it.busyMessage == null
                }
                vm.cancelTotpChallenge()
                assertNull(vm.uiState.value.pendingTotpChallenge)

                // Recovery Code reset #2 with disableTotp = true: resets Master Password & STRIPS TOTP!
                vm.unlockWithMasterPassword(recoveryCodes[1])
                val recPrompt2 = awaitState(harness, description = "recovery reset dialog #2") {
                    it.pendingRecoveryReset != null && it.busyMessage == null
                }
                assertTrue(recPrompt2.pendingRecoveryReset!!.totpCurrentlyEnabled)
                assertEquals(8, recPrompt2.pendingRecoveryReset!!.remainingCodesAfterUse)

                vm.confirmRecoveryPasswordReset(finalMaster, finalMaster, disableTotp = true)
                awaitState(harness, description = "LOGIN after recovery reset (disable TOTP)") {
                    it.screen == VaultScreen.LOGIN && it.pendingRecoveryReset == null && it.busyMessage == null
                }
                assertEquals("Master password reset", vm.uiState.value.alertDialog?.title)
                vm.dismissAlert()

                // Verify settings.json on Drive has TOTP stripped and 8 recovery files remain.
                val settingsAfterStrip = decryptDriveSettings(drive, filePassword)
                assertNull("TOTP must be stripped from settings.json", settingsAfterStrip.totp)
                val recoveryFolder = drive.findByName(RECOVERY_FOLDER_NAME)!!
                assertEquals(8, drive.findChildrenOf(recoveryFolder.id).size)

                // Sign in: old password fails, new finalMaster unlocks directly to MAIN without TOTP challenge!
                vm.onGoogleTokenAcquired("tok-t3-post-strip")
                awaitState(harness, description = "UNLOCK screen after disable-TOTP reset") {
                    it.screen == VaultScreen.UNLOCK && it.mode == VaultMode.ONLINE && it.busyMessage == null
                }
                vm.unlockWithMasterPassword(midMaster, trustDevice = true)
                awaitState(harness, description = "old master password rejected") {
                    (it.inlineError?.contains("Incorrect Master Password") == true ||
                        it.inlineError?.contains("Decryption failed") == true) &&
                        it.busyMessage == null
                }

                vm.unlockWithMasterPassword(finalMaster, trustDevice = true)
                val finalMain = awaitState(harness, description = "MAIN unlocked directly without TOTP") {
                    it.screen == VaultScreen.MAIN && it.busyMessage == null
                }
                assertNull(finalMain.pendingTotpChallenge)
                assertFalse(finalMain.isTotpEnabled)
                assertNull(finalMain.settings.totp)

                // Verify canary note still opens cleanly.
                vm.selectNote(finalMain.entries.first { it.id == canaryId })
                val openedCanary = awaitState(harness, description = "Canary Note opened after reset") {
                    it.openNote?.id == canaryId && it.busyMessage == null
                }
                assertTrue(openNotePlainText(openedCanary).contains("Survives 2FA and Recovery Reset"))

                harness.assertNoUnexpectedCoroutineErrors()
            }
        }
    }

    // -------------------------------------------------------------------------
    // 4. In-App Change Master Password, Offline Trusted Unlock,
    //    10-Attempt Auto-Wipe & Lost-Phone device_epoch Kill Switch
    // -------------------------------------------------------------------------

    @Test
    fun test4_changeMasterPasswordOfflineUnlockTenAttemptWipeAndDeviceEpochKillSwitch() = runViewModelTest {
        val oldMaster = "OldMaster!123"
        val newMaster = "NewMaster!456"

        FakeDriveServer().use { drive ->
            val phoneABlobDir = tempFolder.newFolder("blobs_t4_phoneA")
            ViewModelHarness(drive, phoneABlobDir, initialOnline = true).use { phoneA ->
                val vm = phoneA.vm
                setupNewVaultAndConfirmRecoveryCodes(phoneA, oldMaster, trustDevice = true, token = "tok-t4-init")

                // Create and save a note while trusted online (cached through to localVault).
                vm.createNewNote("Travel Pass", sensitive = false)
                val created = awaitState(phoneA, description = "Travel Pass created") {
                    it.openNote?.name == "Travel Pass" && it.busyMessage == null
                }
                val noteId = created.openNote!!.id
                vm.updateBlocks(paragraphBlocks("Boarding code: ZX-990"))
                vm.consumeToast()
                vm.saveCurrentNote()
                awaitState(phoneA, description = "Travel Pass saved") { it.toastMessage == "Saved" }
                vm.toggleEditMode()

                // Part A: In-App Change Master Password
                vm.changeMasterPassword("WrongCur!1", newMaster)
                awaitState(phoneA, description = "wrong current master rejected") {
                    it.inlineError == "Incorrect current master password." && it.busyMessage == null
                }

                vm.consumeToast()
                vm.changeMasterPassword(oldMaster, newMaster)
                awaitState(phoneA, description = "Master password updated toast") {
                    it.toastMessage == "Master password updated" && it.busyMessage == null
                }

                // Drive config.json and localVault cached configCipher both unlock with newMaster!
                val driveCfg = decryptDriveConfig(drive, newMaster)
                val cachedMeta = phoneA.localVault.getTrustedDeviceMeta()!!
                val localCfg = VaultJson.decodeFromString(
                    ConfigJson.serializer(),
                    sharedCrypto.decryptData(cachedMeta.configCipher, newMaster),
                )
                assertEquals(driveCfg.file_password, localCfg.file_password)
                try {
                    sharedCrypto.decryptData(drive.findByName(CONFIG_FILE_NAME)!!.content, oldMaster)
                    fail("Old master password should no longer decrypt Drive config.json")
                } catch (_: IllegalArgumentException) {
                    // Expected
                }

                // Lock -> switch offline -> unlock offline with newMaster -> note intact with zero Drive downloads!
                vm.lockNow()
                awaitState(phoneA, description = "offline UNLOCK after changeMasterPassword") {
                    it.screen == VaultScreen.UNLOCK && it.mode == VaultMode.OFFLINE
                }
                phoneA.networkOnlineFlow.value = false
                val downloadsBeforeOffline = drive.downloadCount.get()

                vm.unlockWithMasterPassword(newMaster)
                val offlineMain = awaitState(phoneA, description = "MAIN unlocked offline with newMaster") {
                    it.screen == VaultScreen.MAIN && it.mode == VaultMode.OFFLINE && it.busyMessage == null
                }
                assertEquals(1, offlineMain.entries.size)
                vm.selectNote(offlineMain.entries.first { it.id == noteId })
                val offlineNote = awaitState(phoneA, description = "Travel Pass opened offline") {
                    it.openNote?.id == noteId && it.busyMessage == null
                }
                assertTrue(openNotePlainText(offlineNote).contains("Boarding code: ZX-990"))
                assertEquals(downloadsBeforeOffline, drive.downloadCount.get())

                // Part B: Offline Brute-Force Lockout Auto-Wipe (Wave 3 LockoutManager: default 5 attempts + progressive cooldowns)
                // -> wipes localVault & destroys BlobProtector keys, while showing privacy-safe lockout screen!
                vm.lockNow()
                awaitState(phoneA, description = "offline UNLOCK before brute force lockout") {
                    it.screen == VaultScreen.UNLOCK && it.mode == VaultMode.OFFLINE
                }
                assertNotNull(phoneA.store.getDeviceMeta())
                assertTrue(phoneABlobDir.listFiles().orEmpty().isNotEmpty())
                assertFalse(phoneA.blobProtector.isDestroyed)

                var fakeClockMs = System.currentTimeMillis()
                vm.clock = { fakeClockMs }
                vm.cooldownTickMs = 10L

                val defaultThreshold = com.ddastoor.enotesmgr.core.lockout.LockoutManager.DEFAULT_MAX_FAILED_ATTEMPTS
                for (attempt in 1 until defaultThreshold) {
                    vm.clearInlineError()
                    vm.unlockWithMasterPassword("WrongOffline!$attempt")
                    val afterFail = awaitState(phoneA, description = "offline failed attempt #$attempt") {
                        it.inlineError != null && it.lockout.failedAttempts == attempt && it.busyMessage == null
                    }
                    assertEquals(VaultScreen.UNLOCK, afterFail.screen)
                    assertFalse(afterFail.lockout.locked)
                    assertNotNull("Vault must NOT wipe before threshold attempt", phoneA.store.getDeviceMeta())
                    // Advance fake clock past any progressive cooldown (up to 35s) before next attempt.
                    fakeClockMs += 35_000L
                }

                // Threshold failed Master Password -> full local auto-wipe + BlobProtector.destroyAllKeys() + privacy-safe lockout!
                vm.clearInlineError()
                vm.unlockWithMasterPassword("WrongOffline!$defaultThreshold")
                val wipedState = awaitState(phoneA, description = "auto-wipe + lockout on threshold attempt") {
                    it.lockout.locked && !it.trustedDevice && it.busyMessage == null
                }
                assertFalse(wipedState.trustedDevice)
                assertFalse(wipedState.hasTrustedDeviceMeta)
                assertTrue(wipedState.lockout.locked)
                assertTrue(wipedState.inlineError?.contains("Too many failed unlock attempts") == true)
                assertNull(phoneA.store.getDeviceMeta())
                assertNull(phoneA.store.getManifest())
                assertEquals(0, phoneABlobDir.listFiles()?.size ?: 0)
                assertTrue(phoneA.blobProtector.isDestroyed)
                assertTrue(phoneA.blobProtector.destroyCalls >= 1)

                // Clear local lockout state cleanly before Part C re-trust & device_epoch kill-switch verification.
                phoneA.localVault.resetLockoutState()
                vm.logout(forceLogin = true)
                awaitState(phoneA, description = "Phone A back on LOGIN before Part C") {
                    it.screen == VaultScreen.LOGIN && !it.lockout.locked
                }
                vm.clock = System::currentTimeMillis

                // Part C: Lost-Phone device_epoch Kill Switch
                // Re-trust Phone A online (deviceEpoch = 0), then take Phone A offline & unlock offline.
                phoneA.networkOnlineFlow.value = true
                vm.onGoogleTokenAcquired("tok-phoneA-retrust")
                awaitState(phoneA, description = "Phone A online UNLOCK") {
                    it.screen == VaultScreen.UNLOCK && it.mode == VaultMode.ONLINE && it.busyMessage == null
                }
                vm.unlockWithMasterPassword(newMaster, trustDevice = true)
                awaitState(phoneA, description = "Phone A synced trusted cache") {
                    it.screen == VaultScreen.MAIN && it.trustedDevice && it.busyMessage == null
                }
                assertEquals(0, phoneA.localVault.getTrustedDeviceMeta()!!.deviceEpoch)

                vm.lockNow()
                awaitState(phoneA, description = "Phone A locked offline") {
                    it.screen == VaultScreen.UNLOCK && it.mode == VaultMode.OFFLINE
                }
                phoneA.networkOnlineFlow.value = false
                vm.unlockWithMasterPassword(newMaster)
                awaitState(phoneA, description = "Phone A unlocked offline before remote revocation") {
                    it.screen == VaultScreen.MAIN && it.mode == VaultMode.OFFLINE && it.busyMessage == null
                }
                assertNotNull(phoneA.store.getDeviceMeta())
                assertFalse(phoneA.blobProtector.isDestroyed)

                // Phone B (second session on the same Google Drive) revokes all trusted devices -> bumps device_epoch to 1!
                ViewModelHarness(drive, tempFolder.newFolder("blobs_t4_phoneB"), initialOnline = true).use { phoneB ->
                    phoneB.vm.onGoogleTokenAcquired("tok-phoneB")
                    awaitState(phoneB, description = "Phone B online UNLOCK") {
                        it.screen == VaultScreen.UNLOCK && it.mode == VaultMode.ONLINE && it.busyMessage == null
                    }
                    phoneB.vm.unlockWithMasterPassword(newMaster, trustDevice = true)
                    awaitState(phoneB, description = "Phone B MAIN") {
                        it.screen == VaultScreen.MAIN && it.busyMessage == null
                    }
                    phoneB.vm.revokeAllTrustedDevices(newMaster, keepCurrentDevice = true)
                    awaitState(phoneB, description = "Phone B revoked all trusted devices") {
                        it.settings.device_epoch == 1 && it.busyMessage == null
                    }
                    assertEquals(1, decryptDriveSettings(drive, driveCfg.file_password).device_epoch)
                    phoneB.assertNoUnexpectedCoroutineErrors()
                }

                // Lost Phone A reconnects to Drive -> detects device_epoch revocation (1 > 0), wipes localVault, forces LOGIN!
                phoneA.triggerReconnectWithToken("tok-phoneA-revoked", silentOnly = true)
                val revokedState = awaitState(phoneA, description = "Phone A revoked and forced to LOGIN") {
                    it.screen == VaultScreen.LOGIN && it.alertDialog?.title == "Device revoked"
                }
                assertEquals(VaultMode.ONLINE, revokedState.mode)
                assertFalse(revokedState.trustedDevice)
                assertFalse(revokedState.hasTrustedDeviceMeta)
                assertNull(phoneA.driveApi.accessToken)
                assertNull(phoneA.store.getDeviceMeta())
                assertNull(phoneA.store.getManifest())
                assertEquals(0, phoneABlobDir.listFiles()?.size ?: 0)
                assertTrue(phoneA.blobProtector.isDestroyed)

                phoneA.assertNoUnexpectedCoroutineErrors()
            }
        }
    }

    // -------------------------------------------------------------------------
    // 5. Wipe all App Data & Secret Zeroization
    // -------------------------------------------------------------------------

    @Test
    fun test5_wipeAllAppDataAndLogoutSecretZeroization() = runViewModelTest {
        val masterPwd = "Wipe!Master2026"
        val notePwd = "Wipe!NoteSecret1"

        FakeDriveServer().use { drive ->
            val blobDir = tempFolder.newFolder("blobs_t5")
            ViewModelHarness(drive, blobDir).use { harness ->
                val vm = harness.vm
                setupNewVaultAndConfirmRecoveryCodes(harness, masterPwd, trustDevice = true, token = "tok-t5-1")

                // Create normal + sensitive notes so recentNoteIds, openNote, filePasswordChars,
                // and currentNotePasswordChars are all populated.
                vm.createNewNote("Normal Doc", sensitive = false)
                awaitState(harness, description = "Normal Doc created") {
                    it.openNote?.name == "Normal Doc" && it.busyMessage == null
                }
                vm.updateBlocks(paragraphBlocks("Normal text"))
                vm.consumeToast()
                vm.saveCurrentNote()
                awaitState(harness, description = "Normal Doc saved") { it.toastMessage == "Saved" }

                vm.createNewNote("Classified", sensitive = true, notePassword = notePwd)
                val sensCreated = awaitState(harness, description = "Classified created") {
                    it.openNote?.name == "Classified" && it.busyMessage == null
                }
                val sensId = sensCreated.openNote!!.id
                vm.updateBlocks(paragraphBlocks("Burn after reading"))
                vm.consumeToast()
                vm.saveCurrentNote()
                awaitState(harness, description = "Classified saved") { it.toastMessage == "Saved" }

                // Verify live secrets & UI state prior to logout.
                assertEquals(2, vm.uiState.value.recentNoteIds.size)
                assertNotNull(vm.uiState.value.openNote)
                val liveFilePwdChars = harness.getFilePasswordCharsForAssertion()
                val liveNotePwdChars = harness.getCurrentNotePasswordCharsForAssertion()
                assertNotNull(liveFilePwdChars)
                assertNotNull(liveNotePwdChars)
                assertTrue(liveFilePwdChars!!.any { it != '\u0000' })
                assertTrue(liveNotePwdChars!!.any { it != '\u0000' })

                // Standalone logout -> zeroes all RAM-held CharArrays, clears recentNoteIds & openNote!
                vm.logout(forceLogin = true)
                val loggedOut = awaitState(harness, description = "logged out cleanly") {
                    it.screen == VaultScreen.LOGIN && it.openNote == null
                }
                assertTrue("filePasswordChars must be overwritten with NULs", liveFilePwdChars.all { it == '\u0000' })
                assertTrue("currentNotePasswordChars must be overwritten with NULs", liveNotePwdChars.all { it == '\u0000' })
                assertNull(harness.getFilePasswordCharsForAssertion())
                assertNull(harness.getCurrentNotePasswordCharsForAssertion())
                assertNull(harness.driveApi.accessToken)
                assertNull(loggedOut.openNote)
                assertTrue(loggedOut.recentNoteIds.isEmpty())
                assertTrue(loggedOut.entries.isEmpty())

                // Sign back in, unlock, and reopen Classified so secrets & recentNoteIds are live again.
                vm.onGoogleTokenAcquired("tok-t5-2")
                awaitState(harness, description = "online UNLOCK before wipeAllAppData") {
                    it.screen == VaultScreen.UNLOCK && it.mode == VaultMode.ONLINE && it.busyMessage == null
                }
                vm.unlockWithMasterPassword(masterPwd, trustDevice = true)
                val mainAgain = awaitState(harness, description = "MAIN unlocked before wipe") {
                    it.screen == VaultScreen.MAIN && it.busyMessage == null
                }
                vm.selectNote(mainAgain.entries.first { it.id == sensId })
                awaitState(harness, description = "Classified password prompt") {
                    it.pendingSensitiveUnlock?.entry?.id == sensId && it.busyMessage == null
                }
                vm.submitSensitiveNotePassword(notePwd)
                awaitState(harness, description = "Classified reopened") {
                    it.openNote?.id == sensId && it.busyMessage == null
                }

                // Wrong Master Password to wipeAllAppData refuses and leaves Drive & local vault untouched.
                vm.wipeAllAppData("WrongMaster!999")
                val refusedWipe = awaitState(harness, description = "wrong master password refused wipe") {
                    it.alertDialog?.title == "Wipe all App Data" && it.busyMessage == null
                }
                assertTrue(refusedWipe.alertDialog!!.message.contains("NOT deleted"))
                assertNotNull(drive.findByName(MANAGER_FOLDER_NAME))
                assertNotNull(harness.store.getDeviceMeta())
                vm.dismissAlert()

                // Capture active secret buffers before full wipe.
                val preWipeFilePwdChars = harness.getFilePasswordCharsForAssertion()!!
                val preWipeNotePwdChars = harness.getCurrentNotePasswordCharsForAssertion()!!
                assertTrue(preWipeFilePwdChars.any { it != '\u0000' })
                assertTrue(preWipeNotePwdChars.any { it != '\u0000' })
                assertTrue(vm.uiState.value.recentNoteIds.isNotEmpty())

                // Wipe all App Data with valid Master Password!
                vm.wipeAllAppData(masterPwd)
                val wiped = awaitState(harness, description = "LOGIN after wipeAllAppData") {
                    it.screen == VaultScreen.LOGIN && it.alertDialog?.title == "App data wiped"
                }

                // Drive eNotes Manager folder & all children deleted.
                assertNull("Drive eNotes Manager folder must be deleted", drive.findByName(MANAGER_FOLDER_NAME))
                assertTrue("All Drive vault items must be removed", drive.allItems().isEmpty())

                // Local vault & BlobProtector keys destroyed.
                assertNull(harness.store.getDeviceMeta())
                assertNull(harness.store.getManifest())
                assertEquals(0, blobDir.listFiles()?.size ?: 0)
                assertTrue(harness.blobProtector.isDestroyed)

                // In-memory secrets zeroized and UI state sanitized.
                assertTrue(preWipeFilePwdChars.all { it == '\u0000' })
                assertTrue(preWipeNotePwdChars.all { it == '\u0000' })
                assertNull(harness.getFilePasswordCharsForAssertion())
                assertNull(harness.getCurrentNotePasswordCharsForAssertion())
                assertNull(harness.driveApi.accessToken)
                assertNull(wiped.openNote)
                assertTrue(wiped.recentNoteIds.isEmpty())
                assertTrue(wiped.entries.isEmpty())
                assertFalse(wiped.trustedDevice)
                assertFalse(wiped.hasTrustedDeviceMeta)

                harness.assertNoUnexpectedCoroutineErrors()
            }
        }
    }

    // -------------------------------------------------------------------------
    // 6. Temporary 5-Minute Screenshots Countdown, Lock/Background Auto-Revert,
    //    Screen Recording & Casting Privacy Curtain + Secret Reveal Block
    // -------------------------------------------------------------------------

    @Test
    fun test6_tempScreenshotsCountdownAutoRevertAndScreenCaptureShields() = runViewModelTest {
        val masterPwd = "Shield!Master2026"

        FakeDriveServer().use { drive ->
            ViewModelHarness(
                driveServer = drive,
                blobDir = tempFolder.newFolder("blobs_t6"),
                screenClockMs = { testScheduler.currentTime },
            ).use { harness ->
                val vm = harness.vm
                setupNewVaultAndConfirmRecoveryCodes(harness, masterPwd, trustDevice = true, token = "tok-t6")

                // Default: FLAG_SECURE ON, no temporary screenshot window, no privacy curtain.
                testScheduler.runCurrent()
                assertTrue(vm.uiState.value.screenProtection.shouldFlagSecure)
                assertFalse(vm.uiState.value.isTempScreenshotsActive)
                assertEquals(0, vm.uiState.value.remainingTempScreenshotSeconds)
                assertFalse(vm.uiState.value.isPrivacyCurtainVisible)

                // Toggle ON -> 5-minute (300s) temporary window starts and disables FLAG_SECURE.
                assertTrue(vm.setTemporaryScreenshotsAllowed(true))
                testScheduler.runCurrent()
                assertFalse(vm.uiState.value.screenProtection.shouldFlagSecure)
                assertTrue(vm.uiState.value.isTempScreenshotsActive)
                assertEquals(300, vm.uiState.value.remainingTempScreenshotSeconds)

                // Advance 60s -> countdown ticks down smoothly to 240s.
                testScheduler.advanceTimeBy(60_000L)
                testScheduler.runCurrent()
                assertFalse(vm.uiState.value.screenProtection.shouldFlagSecure)
                assertEquals(240, vm.uiState.value.remainingTempScreenshotSeconds)

                // Advance remaining 240s -> immediately auto-reverts to FLAG_SECURE ON at 0s!
                testScheduler.advanceTimeBy(240_000L)
                testScheduler.runCurrent()
                assertTrue(vm.uiState.value.screenProtection.shouldFlagSecure)
                assertFalse(vm.uiState.value.isTempScreenshotsActive)
                assertEquals(0, vm.uiState.value.remainingTempScreenshotSeconds)

                // Re-enable temp screenshots, then toggle OFF manually -> immediate revert.
                assertTrue(vm.setTemporaryScreenshotsAllowed(true))
                testScheduler.runCurrent()
                assertFalse(vm.uiState.value.screenProtection.shouldFlagSecure)
                assertTrue(vm.setTemporaryScreenshotsAllowed(false))
                testScheduler.runCurrent()
                assertTrue(vm.uiState.value.screenProtection.shouldFlagSecure)
                assertEquals(0, vm.uiState.value.remainingTempScreenshotSeconds)

                // Re-enable temp screenshots, then app backgrounds -> IMMEDIATELY reverts & raises Privacy Curtain!
                assertTrue(vm.setTemporaryScreenshotsAllowed(true))
                testScheduler.runCurrent()
                assertFalse(vm.uiState.value.screenProtection.shouldFlagSecure)

                harness.sessionSecurity.onAppBackgrounded()
                testScheduler.runCurrent()
                assertTrue(vm.uiState.value.screenProtection.shouldFlagSecure)
                assertFalse(vm.uiState.value.isTempScreenshotsActive)
                assertEquals(0, vm.uiState.value.remainingTempScreenshotSeconds)
                assertTrue(vm.uiState.value.isPrivacyCurtainVisible)

                // Foreground again -> Privacy Curtain clears, temp screenshots stay permanently revoked!
                harness.sessionSecurity.onAppForegrounded()
                testScheduler.runCurrent()
                assertFalse(vm.uiState.value.isPrivacyCurtainVisible)
                assertTrue(vm.uiState.value.screenProtection.shouldFlagSecure)

                // Open a note containing a masked ||secret||, reveal it, and enable temp screenshots.
                vm.createNewNote("API Keys", sensitive = false)
                awaitState(harness, description = "API Keys note created") {
                    it.openNote?.name == "API Keys" && it.busyMessage == null
                }
                val maskedBlock = NoteBlock.ParagraphBlock(
                    id = "blk-secret",
                    segments = listOf(
                        StyledSegment(text = "Token: "),
                        StyledSegment(text = "sk-live-999", secret = true, pipeSecret = true),
                    ),
                )
                vm.updateBlocks(listOf(maskedBlock))
                vm.consumeToast()
                vm.saveCurrentNote()
                awaitState(harness, description = "API Keys note saved") { it.toastMessage == "Saved" }
                vm.toggleEditMode()

                vm.revealSecretTemporarily("blk-secret:1")
                assertTrue("blk-secret:1" in vm.uiState.value.openNote!!.revealedSecretKeys)

                assertTrue(vm.setTemporaryScreenshotsAllowed(true))
                testScheduler.runCurrent()
                assertFalse(vm.uiState.value.screenProtection.shouldFlagSecure)

                // Active screen recording starts -> immediately revokes temp screenshots, forces Privacy Curtain,
                // scrubs already-revealed secrets, and blocks new reveals / temp-screenshot toggles!
                harness.screenProtectionMonitor.updateScreenRecordingActive(true)
                testScheduler.runCurrent()
                val recordingState = vm.uiState.value
                assertTrue(recordingState.isScreenCaptured)
                assertTrue(recordingState.screenProtection.shouldFlagSecure)
                assertTrue(recordingState.screenProtection.shouldForcePrivacyCurtain)
                assertEquals(
                    ScreenProtectionPolicy.REASON_SCREEN_RECORDING,
                    recordingState.screenProtection.captureReason,
                )
                assertTrue(recordingState.isPrivacyCurtainVisible)
                assertEquals(0, recordingState.remainingTempScreenshotSeconds)
                assertTrue(
                    "Already-revealed secrets must be re-masked immediately when recording starts",
                    recordingState.openNote!!.revealedSecretKeys.isEmpty(),
                )

                assertFalse(vm.setTemporaryScreenshotsAllowed(true))
                vm.revealSecretTemporarily("blk-secret:1")
                assertTrue(
                    "Secret reveal must be blocked while recording is active",
                    vm.uiState.value.openNote!!.revealedSecretKeys.isEmpty(),
                )

                // Stop recording -> Privacy Curtain clears, temp screenshots remain revoked.
                harness.screenProtectionMonitor.updateScreenRecordingActive(false)
                testScheduler.runCurrent()
                assertFalse(vm.uiState.value.isScreenCaptured)
                assertFalse(vm.uiState.value.isPrivacyCurtainVisible)
                assertTrue(vm.uiState.value.screenProtection.shouldFlagSecure)

                // External / cast display detection also engages Privacy Curtain with cast reason.
                harness.screenProtectionMonitor.updateExternalDisplayActive(true)
                testScheduler.runCurrent()
                assertTrue(vm.uiState.value.isScreenCaptured)
                assertTrue(vm.uiState.value.isPrivacyCurtainVisible)
                assertEquals(
                    ScreenProtectionPolicy.REASON_EXTERNAL_CAST_DISPLAY,
                    vm.uiState.value.screenProtection.captureReason,
                )
                harness.screenProtectionMonitor.updateExternalDisplayActive(false)
                testScheduler.runCurrent()
                assertFalse(vm.uiState.value.isScreenCaptured)
                assertFalse(vm.uiState.value.isPrivacyCurtainVisible)

                // Re-enable temp screenshots, then lockNow() -> IMMEDIATELY reverts FLAG_SECURE!
                assertTrue(vm.setTemporaryScreenshotsAllowed(true))
                testScheduler.runCurrent()
                assertFalse(vm.uiState.value.screenProtection.shouldFlagSecure)

                vm.lockNow()
                awaitState(harness, description = "UNLOCK after lockNow") {
                    it.screen == VaultScreen.UNLOCK
                }
                assertTrue(vm.uiState.value.screenProtection.shouldFlagSecure)
                assertFalse(vm.uiState.value.isTempScreenshotsActive)
                assertEquals(0, vm.uiState.value.remainingTempScreenshotSeconds)

                harness.assertNoUnexpectedCoroutineErrors()
            }
        }
    }

    // -------------------------------------------------------------------------
    // 7. Graduated Device Integrity: Unconditional Tamper Hard-Block vs
    //    Root/USB/Accessibility WARN & Settings Hard-Block Escalation
    // -------------------------------------------------------------------------

    @Test
    fun test7_graduatedIntegrityTamperHardBlockAndWarnEscalation() = runViewModelTest {
        val masterPwd = "Integrity!Pass2026"

        FakeDriveServer().use { drive ->
            // Part A: Unconditional tampering (Frida) ALWAYS hard-blocks even with blockOnRootTamper = false.
            ViewModelHarness(drive, tempFolder.newFolder("blobs_t7a")).use { harness ->
                val vm = harness.vm
                vm.graduatedIntegrityEvaluator = { hardBlock ->
                    IntegrityChecker.evaluateThreatPolicy(
                        signals = ThreatSignals(fridaDetected = true),
                        hardBlockRootAndUsb = hardBlock,
                    )
                }

                vm.initialize(force = true)
                val blockedState = awaitState(harness, description = "ROOT_BLOCKED on Frida detection") {
                    !it.isInitializing && it.screen == VaultScreen.ROOT_BLOCKED
                }
                assertEquals(ThreatAction.HARD_BLOCK, blockedState.threatAssessment?.action)
                assertTrue(blockedState.threatAssessment?.hardBlockFindings?.isNotEmpty() == true)
                assertFalse(blockedState.localSecurityPrefs.blockOnRootTamper)
                assertNull(harness.getFilePasswordCharsForAssertion())

                harness.assertNoUnexpectedCoroutineErrors()
            }

            // Part B & C: Environment risks (Root + USB Debug + 3rd-party Accessibility overlay)
            // WARN by default -> allow unlock; Settings toggle escalates to HARD_BLOCK and refuses unlock!
            ViewModelHarness(drive, tempFolder.newFolder("blobs_t7b")).use { harness ->
                val vm = harness.vm
                var currentSignals = ThreatSignals(
                    magiskOrKernelSuDetected = true,
                    usbDebuggingEnabled = true,
                    suspiciousAccessibilityOverlays = listOf("TapSpy (com.evil.overlay)"),
                )
                vm.graduatedIntegrityEvaluator = { hardBlock ->
                    IntegrityChecker.evaluateThreatPolicy(
                        signals = currentSignals,
                        hardBlockRootAndUsb = hardBlock,
                    )
                }

                vm.initialize(force = true)
                val warnBoot = awaitState(harness, description = "LOGIN allowed with WARN banner") {
                    !it.isInitializing && it.screen == VaultScreen.LOGIN
                }
                assertEquals(ThreatAction.WARN, warnBoot.threatAssessment?.action)
                assertTrue(warnBoot.hasIntegrityWarnings)
                assertEquals(3, warnBoot.threatAssessment?.warnFindings?.size)
                assertFalse(warnBoot.localSecurityPrefs.blockOnRootTamper)

                // User can still set up and unlock vault while WARN is active.
                setupNewVaultAndConfirmRecoveryCodes(harness, masterPwd, trustDevice = true, token = "tok-t7")
                assertEquals(VaultScreen.MAIN, vm.uiState.value.screen)
                assertEquals(ThreatAction.WARN, vm.uiState.value.threatAssessment?.action)

                // Enable "Hard-Block Unlock on Root / USB Debugging / Suspicious Overlays" in Settings.
                vm.setHardBlockRootAndUsb(true)
                val escalatedState = awaitState(harness, description = "strict policy persisted and escalated") {
                    it.localSecurityPrefs.blockOnRootTamper &&
                        it.threatAssessment?.action == ThreatAction.HARD_BLOCK
                }
                assertTrue(harness.localVault.getLocalSecurityPrefs().blockOnRootTamper)
                assertEquals(ThreatAction.HARD_BLOCK, escalatedState.hygiene.threatAssessment?.action)

                // Lock vault and attempt offline unlock -> MUST HARD-REFUSE and never load keys!
                vm.lockNow()
                awaitState(harness, description = "offline UNLOCK after enabling hard-block") {
                    it.screen == VaultScreen.UNLOCK && it.mode == VaultMode.OFFLINE
                }
                harness.networkOnlineFlow.value = false

                vm.unlockWithMasterPassword(masterPwd)
                val refusedState = awaitState(harness, description = "ROOT_BLOCKED refusing offline unlock") {
                    it.screen == VaultScreen.ROOT_BLOCKED && it.busyMessage == null
                }
                assertEquals(ThreatAction.HARD_BLOCK, refusedState.threatAssessment?.action)
                assertNull("Keys must never be loaded when hard-blocked", harness.getFilePasswordCharsForAssertion())

                // Re-initializing also lands directly on ROOT_BLOCKED while strict mode is persisted.
                vm.initialize(force = true)
                awaitState(harness, description = "ROOT_BLOCKED on reboot with strict mode") {
                    !it.isInitializing && it.screen == VaultScreen.ROOT_BLOCKED
                }

                // Disabling strict mode downgrades back to WARN and restores unlock ability.
                vm.setHardBlockRootAndUsb(false)
                awaitState(harness, description = "downgraded back to WARN") {
                    !it.localSecurityPrefs.blockOnRootTamper &&
                        it.threatAssessment?.action == ThreatAction.WARN
                }
                vm.initialize(force = true)
                awaitState(harness, description = "offline UNLOCK restored after disabling strict mode") {
                    !it.isInitializing && it.screen == VaultScreen.UNLOCK && it.mode == VaultMode.OFFLINE
                }
                vm.unlockWithMasterPassword(masterPwd)
                awaitState(harness, description = "MAIN unlocked offline after disabling strict mode") {
                    it.screen == VaultScreen.MAIN && it.busyMessage == null
                }

                // Mid-session active tampering (Xposed / Debugger) during unlock ALWAYS hard-refuses even with toggle OFF.
                vm.lockNow()
                awaitState(harness, description = "UNLOCK before mid-session debugger attach") {
                    it.screen == VaultScreen.UNLOCK
                }
                currentSignals = ThreatSignals(debuggerAttached = true, tracerPidActive = true)
                vm.unlockWithMasterPassword(masterPwd)
                val tamperBlocked = awaitState(harness, description = "ROOT_BLOCKED on mid-session debugger") {
                    it.screen == VaultScreen.ROOT_BLOCKED && it.busyMessage == null
                }
                assertEquals(ThreatAction.HARD_BLOCK, tamperBlocked.threatAssessment?.action)
                assertEquals(2, tamperBlocked.threatAssessment?.hardBlockFindings?.size)
                assertNull(harness.getFilePasswordCharsForAssertion())

                harness.assertNoUnexpectedCoroutineErrors()
            }
        }
    }

    // -------------------------------------------------------------------------
    // 8. Lossless Settings Read-Merge-Write (28+ keys + extraFields) &
    //    Per-Device PC Admin Console Revocation (`trusted_devices.*.revokedAt`)
    // -------------------------------------------------------------------------

    @Test
    fun test8_losslessSettingsReadMergeWriteAndPerDeviceRevocation() = runViewModelTest {
        val masterPwd = "Parity!Master2026"

        FakeDriveServer().use { drive ->
            val blobDir = tempFolder.newFolder("blobs_t8")
            ViewModelHarness(drive, blobDir, initialOnline = true).use { harness ->
                val vm = harness.vm
                setupNewVaultAndConfirmRecoveryCodes(harness, masterPwd, trustDevice = true, token = "tok-t8")
                val filePassword = decryptDriveConfig(drive, masterPwd).file_password

                vm.createNewNote("Interop Note", sensitive = false)
                val created = awaitState(harness, description = "Interop Note created") {
                    it.openNote?.name == "Interop Note" && it.busyMessage == null
                }
                val noteId = created.openNote!!.id
                vm.updateBlocks(paragraphBlocks("Lossless parity check"))
                vm.consumeToast()
                vm.saveCurrentNote()
                awaitState(harness, description = "Interop Note saved") { it.toastMessage == "Saved" }
                vm.toggleEditMode()

                // Simulate PC Web concurrently updating Config/settings.json on Drive with Phase 3-5 keys
                // PLUS an unknown future key `future_v99_feature` after Android unlocked.
                val localDeviceId = harness.localVault.getTrustedDeviceMeta()!!.deviceId!!
                val pcRemoteSettings = SettingsJson(
                    session_timeout_seconds = 300,
                    app_theme = "Light",
                    offlineCacheScope = "pinned",
                    offlineSelectedIds = listOf(noteId),
                    offlineEditOutbox = true,
                    noteSortOrder = "modified",
                    stripGalleryExif = true,
                    trashDays = 45,
                    trashedNotes = mapOf(
                        "trash-1" to TrashedNoteMeta(
                            name = "Old Draft",
                            deletedAt = "2026-12-20T10:00:00Z",
                            sensitive = false,
                        ),
                    ),
                    noteExpiries = mapOf(
                        noteId to NoteExpiryMeta(date = "2027-06-30", label = "Passport"),
                    ),
                    shoulderSurfingDefault = true,
                    maxFailedAttempts = 3,
                    requireOverrideOnNewDevice = true,
                    scratchpadNoteId = "scratch-42",
                    customTemplates = listOf(
                        CustomTemplateEntry(
                            id = "tpl-1",
                            name = "Bank Wire",
                            html = "<div><b>SWIFT:</b> </div>",
                            createdAt = "2026-12-01T00:00:00Z",
                        ),
                    ),
                    extensionBridgeDisabled = true,
                    trustedDevices = mapOf(
                        "dev-pc-admin" to TrustedDeviceEntry(
                            label = "Chrome · Linux",
                            platform = "Linux",
                            isMobile = false,
                            trustedAt = 1_760_000_000_000L,
                            lastSyncAt = 1_760_000_100_000L,
                            epoch = 0,
                            revokedAt = null,
                        ),
                        localDeviceId to TrustedDeviceEntry(
                            label = "Android Native",
                            platform = "Android",
                            isMobile = true,
                            trustedAt = 1_760_000_050_000L,
                            lastSyncAt = 1_760_000_060_000L,
                            epoch = 0,
                            revokedAt = null,
                        ),
                    ),
                    adminDeviceIds = listOf("dev-pc-admin"),
                    extraFields = mapOf(
                        "future_v99_feature" to buildJsonObject {
                            put("enabled", true)
                            put("threshold", 42)
                        },
                    ),
                )
                drive.findByName(SETTINGS_FILE_NAME)!!.content =
                    sharedCrypto.encryptData(pcRemoteSettings.toCanonicalJsonString(), filePassword.toCharArray())

                // Android edits theme & timeout via saveSettings() and pins + tags the note.
                // Read-merge-write MUST preserve every single remote Phase 3-5 key AND extraFields!
                vm.saveSettings(
                    timeoutSeconds = 600,
                    theme = "Dark",
                    fontSize = "Large",
                    offlineTtlDays = 30,
                    offlineMaxFileMb = 25,
                    sensitiveRelockSeconds = 30,
                    backgroundLockSeconds = 60,
                    blurOnWindowBlur = true,
                    requireMasterWithBiometrics = false,
                    blockOnRootTamper = false,
                )
                awaitState(harness, description = "settings saved with read-merge-write") {
                    it.toastMessage == "Settings saved" && it.busyMessage == null
                }
                vm.consumeToast()

                vm.togglePinCurrentNote()
                awaitState(harness, description = "note pinned with read-merge-write") {
                    noteId in it.pinnedIds
                }

                val mergedOnDrive = decryptDriveSettings(drive, filePassword)
                assertEquals(600, mergedOnDrive.session_timeout_seconds)
                assertEquals("Dark", mergedOnDrive.app_theme)
                assertEquals("Large", mergedOnDrive.note_font_size)
                assertEquals(listOf(noteId), mergedOnDrive.pinned_ids)
                // All Phase 3-5 keys preserved!
                assertEquals("pinned", mergedOnDrive.offlineCacheScope)
                assertEquals(listOf(noteId), mergedOnDrive.offlineSelectedIds)
                assertTrue(mergedOnDrive.offlineEditOutbox)
                assertEquals("modified", mergedOnDrive.noteSortOrder)
                assertTrue(mergedOnDrive.stripGalleryExif)
                assertEquals(45, mergedOnDrive.trashDays)
                assertEquals("Old Draft", mergedOnDrive.trashedNotes["trash-1"]?.name)
                assertEquals("2027-06-30", mergedOnDrive.noteExpiries[noteId]?.date)
                assertTrue(mergedOnDrive.shoulderSurfingDefault)
                assertEquals(3, mergedOnDrive.maxFailedAttempts)
                assertTrue(mergedOnDrive.requireOverrideOnNewDevice)
                assertEquals("scratch-42", mergedOnDrive.scratchpadNoteId)
                assertEquals(1, mergedOnDrive.customTemplates.size)
                assertTrue(mergedOnDrive.extensionBridgeDisabled)
                assertEquals(listOf("dev-pc-admin"), mergedOnDrive.adminDeviceIds)
                assertEquals(2, mergedOnDrive.trustedDevices.size)
                // Unknown future key preserved verbatim!
                val futureObj = mergedOnDrive.extraFields["future_v99_feature"] as? JsonObject
                assertNotNull("Unknown future key must be preserved verbatim", futureObj)
                assertEquals("42", (futureObj!!["threshold"] as JsonPrimitive).content)

                // Now simulate PC Admin Console revoking ONLY this Android phone via trusted_devices[localDeviceId].revokedAt
                // (without bumping global device_epoch!).
                vm.lockNow()
                awaitState(harness, description = "locked offline before per-device revocation") {
                    it.screen == VaultScreen.UNLOCK && it.mode == VaultMode.OFFLINE
                }
                harness.networkOnlineFlow.value = false
                vm.unlockWithMasterPassword(masterPwd)
                awaitState(harness, description = "unlocked offline before per-device revocation") {
                    it.screen == VaultScreen.MAIN && it.mode == VaultMode.OFFLINE && it.busyMessage == null
                }

                val revokedOnDrive = mergedOnDrive.copy(
                    trustedDevices = mergedOnDrive.trustedDevices + (
                        localDeviceId to mergedOnDrive.trustedDevices[localDeviceId]!!.copy(
                            revokedAt = 1_760_000_500_000L,
                        )
                    ),
                )
                drive.findByName(SETTINGS_FILE_NAME)!!.content =
                    sharedCrypto.encryptData(revokedOnDrive.toCanonicalJsonString(), filePassword.toCharArray())

                // Phone reconnects -> obeys per-device revocation, shreds local Room/blobs/Keystore, forces LOGIN!
                harness.triggerReconnectWithToken("tok-t8-revoked", silentOnly = true)
                val revokedState = awaitState(harness, description = "LOGIN after per-device revocation") {
                    it.screen == VaultScreen.LOGIN && it.alertDialog?.title == "Device revoked"
                }
                assertFalse(revokedState.trustedDevice)
                assertFalse(revokedState.hasTrustedDeviceMeta)
                assertNull(harness.store.getDeviceMeta())
                assertTrue(harness.blobProtector.isDestroyed)

                harness.assertNoUnexpectedCoroutineErrors()
            }
        }
    }
}
