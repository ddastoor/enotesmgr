package com.ddastoor.enotesmgr.data.drive

import com.ddastoor.enotesmgr.data.auth.GoogleDriveAuthManager
import com.ddastoor.enotesmgr.data.model.CONFIG_FILE_NAME
import com.ddastoor.enotesmgr.data.model.CONFIG_FOLDER_NAME
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.data.model.DriveRevision
import com.ddastoor.enotesmgr.data.model.ENTRIES_FOLDER_NAME
import com.ddastoor.enotesmgr.data.model.LOCKOUT_FILE_NAME
import com.ddastoor.enotesmgr.data.model.LockoutFileJson
import com.ddastoor.enotesmgr.data.model.MANAGER_FOLDER_NAME
import com.ddastoor.enotesmgr.data.model.OVERRIDE_FILE_NAME
import com.ddastoor.enotesmgr.data.model.OverrideFileJson
import com.ddastoor.enotesmgr.data.model.RECOVERY_FOLDER_NAME
import com.ddastoor.enotesmgr.data.model.SETTINGS_FILE_NAME
import com.ddastoor.enotesmgr.data.model.SettingsJson
import com.ddastoor.enotesmgr.data.model.TRASH_FOLDER_NAME
import com.ddastoor.enotesmgr.data.model.UserInfo
import com.ddastoor.enotesmgr.data.model.VaultFolders
import com.ddastoor.enotesmgr.data.model.VaultJson
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import okhttp3.ConnectionSpec
import okhttp3.Dispatcher
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.time.Instant
import java.time.LocalDateTime
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ThreadLocalRandom
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.roundToLong

class DriveApiException(
    val statusCode: Int,
    val responseBody: String,
    message: String = "Drive API error $statusCode: $responseBody",
    val retryAfterMs: Long? = null,
    val retriesExhausted: Boolean = false,
) : IOException(message)

/**
 * Note and app-file Drive `appProperties` metadata helpers matching `www/js/lib/meta.js`.
 */
object DriveAppMetadata {
    private val stampFormatter: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm")

    fun nowStamp(now: LocalDateTime = LocalDateTime.now()): String = now.format(stampFormatter)

    fun createAppMeta(fileType: String, now: LocalDateTime = LocalDateTime.now()): Map<String, String> {
        val stamp = nowStamp(now)
        return mapOf(
            "DateTimeCreated" to stamp,
            "DateTimeModified" to stamp,
            "CreationMethod" to "app",
            "FileType" to fileType,
        )
    }

    fun updateAppMeta(fileType: String, now: LocalDateTime = LocalDateTime.now()): Map<String, String> {
        return mapOf(
            "DateTimeModified" to nowStamp(now),
            "CreationMethod" to "app",
            "FileType" to fileType,
        )
    }
}

/**
 * Thin Google Drive REST API v3 client matching `www/js/drive.js` and `www/js/flow.js`
 * data-safety rules:
 * - Access tokens live strictly in memory (`@Volatile var accessToken`).
 * - Single-flight HTTP 401 refresh deduplicates concurrent refreshes and retries once,
 *   preserving exact request payloads.
 * - Per-request OkHttp timeouts (`connectTimeout = 20s`, size-scaled `readTimeout` up to `120s`,
 *   and `callTimeout`) cleanly abort stalled mobile/cellular sockets and transparently retry
 *   idempotent GET requests up to 3 times.
 * - Shared thread-safe `rateLimitUntilMs` gate respects HTTP `Retry-After` headers across
 *   concurrent downloads.
 * - Look-twice confirmation (`findAllConfirmed`) and duplicate-folder disambiguation
 *   (`ensureFolders`) prevent creating duplicate vaults or losing existing data.
 * - Lazy `eNotes Manager/Trash/` folder creation (never created on read) + single-flight guard.
 * - Session-scoped `upsertIdCache` prevents eventual-consistency duplicate file creation.
 */
class DriveApiClient(
    baseUrl: String = DEFAULT_API_BASE_URL,
    uploadBaseUrl: String = if (baseUrl == DEFAULT_API_BASE_URL) DEFAULT_UPLOAD_BASE_URL else baseUrl,
    private val rootParent: String = GoogleDriveAuthManager.ROOT_PARENT,
    private val spaces: String = GoogleDriveAuthManager.DRIVE_SPACES,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val headerTimeoutMs: Long = DRIVE_HEADER_TIMEOUT_MS,
    private val defaultBodyTimeoutMs: Long = DRIVE_BODY_TIMEOUT_MS,
    private val retryDelaysMs: LongArray = TRANSIENT_RETRY_DELAYS_MS,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    private val apiBase: String = baseUrl.trimEnd('/')
    private val uploadBase: String = uploadBaseUrl.trimEnd('/')

    private val client: OkHttpClient by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        val connectionSpecs = if (apiBase.startsWith("http://") || uploadBase.startsWith("http://")) {
            listOf(ConnectionSpec.MODERN_TLS, ConnectionSpec.CLEARTEXT)
        } else {
            listOf(ConnectionSpec.MODERN_TLS)
        }
        val dispatcher = Dispatcher().apply {
            maxRequests = 64
            maxRequestsPerHost = 16
        }
        OkHttpClient.Builder()
            .dispatcher(dispatcher)
            .connectionSpecs(connectionSpecs)
            .cache(null)
            .connectTimeout(headerTimeoutMs.coerceAtLeast(1L), TimeUnit.MILLISECONDS)
            .readTimeout(defaultBodyTimeoutMs.coerceAtLeast(1L), TimeUnit.MILLISECONDS)
            .writeTimeout(60, TimeUnit.SECONDS)
            .callTimeout(computeCallTimeoutMs(headerTimeoutMs, defaultBodyTimeoutMs), TimeUnit.MILLISECONDS)
            .build()
    }

    @Volatile
    var accessToken: String? = null

    @Volatile
    private var authRefreshHandler: (suspend () -> String?)? = null

    private val refreshMutex = Mutex()
    private var inFlightRefresh: CompletableDeferred<String?>? = null

    private val trashFolderMutex = Mutex()
    private val inFlightTrashFolders = HashMap<String, CompletableDeferred<String>>()

    private val upsertIdCache = ConcurrentHashMap<String, String>()
    private val rateLimitUntilMs = AtomicLong(0L)

    fun setAuthRefreshHandler(handler: (suspend () -> String?)?) {
        authRefreshHandler = handler
    }

    fun clearFileIdCache() {
        upsertIdCache.clear()
    }

    fun resetRateLimitGate() {
        rateLimitUntilMs.set(0L)
    }

    fun currentRateLimitUntilMs(): Long = rateLimitUntilMs.get()

    suspend fun getUserInfo(): UserInfo {
        val url = apiUrlBuilder()
            .addPathSegment("about")
            .addQueryParameter("fields", "user")
            .build()
        val body = driveFetch(Request.Builder().url(url).get().build())
        return parseUserInfo(body)
    }

    /**
     * Fetches user info for an explicit token, bypassing `driveFetch`'s 401 refresh hook
     * to prevent recursion during token refresh verification.
     */
    suspend fun getUserInfoWithToken(token: String): UserInfo = withContext(ioDispatcher) {
        val url = apiUrlBuilder()
            .addPathSegment("about")
            .addQueryParameter("fields", "user")
            .build()
        val request = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer $token")
            .get()
            .build()
        client.newCall(request).execute().use { response ->
            val responseBody = response.body?.string().orEmpty()
            if (!response.isSuccessful) {
                throw DriveApiException(response.code, responseBody)
            }
            parseUserInfo(responseBody)
        }
    }

    suspend fun findChild(
        parentId: String,
        name: String,
        folderOnly: Boolean = false,
    ): DriveFileEntry? {
        return findChildren(parentId, name, folderOnly).firstOrNull()
    }

    suspend fun findChildren(
        parentId: String,
        name: String,
        folderOnly: Boolean = false,
    ): List<DriveFileEntry> {
        val query = buildString {
            append("name='")
            append(escapeQuery(name))
            append("' and '")
            append(escapeQuery(parentId))
            append("' in parents and trashed=false")
            if (folderOnly) {
                append(" and mimeType='")
                append(FOLDER_MIME)
                append("'")
            }
        }
        val url = apiUrlBuilder()
            .addPathSegment("files")
            .addQueryParameter("q", query)
            .addQueryParameter("fields", "files(id,name,mimeType,appProperties)")
            .addQueryParameter("spaces", spaces)
            .build()
        val body = driveFetch(Request.Builder().url(url).get().build())
        return parseFileList(body).first
    }

    /**
     * Look-twice helper matching `flow.js`: if no matching items are found on the first lookup,
     * waits [recheckDelayMs] and queries once more before concluding the item does not exist.
     */
    suspend fun findAllConfirmed(
        parentId: String,
        name: String,
        folderOnly: Boolean = false,
        recheckDelayMs: Long = DEFAULT_RECHECK_DELAY_MS,
    ): List<DriveFileEntry> {
        val found = findChildren(parentId, name, folderOnly)
        if (found.isNotEmpty()) return found
        if (recheckDelayMs > 0L) {
            delay(recheckDelayMs)
        }
        return findChildren(parentId, name, folderOnly)
    }

    /**
     * Ensures the `eNotes Manager/{Entries, Config, Recovery}` tree exists inside `appDataFolder`,
     * disambiguating duplicate trees by preferring the one holding `Config/config.json` and the
     * most entries, and disambiguating duplicate subfolders by picking the fullest folder.
     */
    suspend fun ensureFolders(recheckDelayMs: Long = DEFAULT_RECHECK_DELAY_MS): VaultFolders {
        val managers = findAllConfirmed(
            parentId = rootParent,
            name = MANAGER_FOLDER_NAME,
            folderOnly = true,
            recheckDelayMs = recheckDelayMs,
        )
        val managerId: String
        val managerIsNew: Boolean
        when (managers.size) {
            0 -> {
                managerId = createFolder(MANAGER_FOLDER_NAME, rootParent).id
                managerIsNew = true
            }
            1 -> {
                managerId = managers[0].id
                managerIsNew = false
            }
            else -> {
                managerId = pickManagerWithData(managers).id
                managerIsNew = false
            }
        }

        val entriesId = ensureSubfolder(managerId, ENTRIES_FOLDER_NAME, managerIsNew, recheckDelayMs)
        val configId = ensureSubfolder(managerId, CONFIG_FOLDER_NAME, managerIsNew, recheckDelayMs)
        val recoveryId = ensureSubfolder(managerId, RECOVERY_FOLDER_NAME, managerIsNew, recheckDelayMs)

        return VaultFolders(
            manager = managerId,
            entries = entriesId,
            config = configId,
            recovery = recoveryId,
        )
    }

    /**
     * Searches for an existing `eNotes Manager/Trash/` subfolder under [managerFolderId].
     * NEVER creates the folder on read; returns `null` when absent.
     */
    suspend fun findTrashFolder(managerFolderId: String): String? {
        if (managerFolderId.isBlank()) return null
        val found = findChildren(managerFolderId, TRASH_FOLDER_NAME, folderOnly = true)
        return when (found.size) {
            0 -> null
            1 -> found[0].id
            else -> pickFullestFolder(found).id
        }
    }

    /**
     * Lazily finds or creates the `eNotes Manager/Trash/` sibling subfolder under [managerFolderId].
     * Concurrent callers for the same [managerFolderId] share a single in-flight lookup/create
     * so duplicate `Trash` folders are never created.
     */
    suspend fun ensureTrashFolder(managerFolderId: String): String {
        require(managerFolderId.isNotBlank()) { "Missing managerFolderId for Trash folder" }
        val (deferred, isLeader) = trashFolderMutex.withLock {
            val existing = inFlightTrashFolders[managerFolderId]
            if (existing != null) {
                existing to false
            } else {
                val created = CompletableDeferred<String>()
                inFlightTrashFolders[managerFolderId] = created
                created to true
            }
        }

        if (!isLeader) {
            return deferred.await()
        }

        return try {
            val folderId = findTrashFolder(managerFolderId)
                ?: createFolder(TRASH_FOLDER_NAME, managerFolderId).id
            deferred.complete(folderId)
            folderId
        } catch (t: Throwable) {
            deferred.completeExceptionally(t)
            throw t
        } finally {
            withContext(NonCancellable) {
                trashFolderMutex.withLock {
                    if (inFlightTrashFolders[managerFolderId] === deferred) {
                        inFlightTrashFolders.remove(managerFolderId)
                    }
                }
            }
        }
    }

    /**
     * Lists non-trashed files inside [trashFolderId], excluding subfolders.
     */
    suspend fun listTrash(trashFolderId: String): List<DriveFileEntry> {
        if (trashFolderId.isBlank()) return emptyList()
        return listChildrenInternal(
            parentId = trashFolderId,
            fields = "nextPageToken,files(id,name,mimeType,modifiedTime,size,appProperties)",
        ).filter { it.mimeType != FOLDER_MIME }
    }

    /**
     * Moves a Drive file between parent folders (e.g., `Entries` <-> `Trash`) using
     * Drive v3 `PATCH /files/{id}?addParents=...&removeParents=...`.
     */
    suspend fun moveFile(
        fileId: String,
        addParentId: String,
        removeParentId: String,
        metadata: JsonObject? = null,
    ): DriveFileEntry {
        require(fileId.isNotBlank()) { "Missing fileId for moveFile" }
        val urlBuilder = apiUrlBuilder()
            .addPathSegment("files")
            .addPathSegment(fileId)
        if (addParentId.isNotBlank()) {
            urlBuilder.addQueryParameter("addParents", addParentId)
        }
        if (removeParentId.isNotBlank()) {
            urlBuilder.addQueryParameter("removeParents", removeParentId)
        }
        urlBuilder.addQueryParameter("fields", "id,name,parents,modifiedTime")

        val payloadJson = VaultJson.encodeToString(
            JsonObject.serializer(),
            metadata ?: buildJsonObject { },
        )
        val request = Request.Builder()
            .url(urlBuilder.build())
            .patch(payloadJson.toByteArray(Charsets.UTF_8).toRequestBody(JSON_MEDIA_TYPE))
            .build()
        val body = driveFetch(request)
        val parsed = parseSingleFile(body)
        val wasCached = evictCacheEntriesForFileId(fileId)
        if (wasCached && addParentId.isNotBlank() && parsed.id.isNotBlank() && parsed.name.isNotBlank()) {
            upsertIdCache[upsertCacheKey(addParentId, parsed.name)] = parsed.id
        }
        return parsed
    }

    suspend fun isNewUser(
        configFolderId: String,
        recheckDelayMs: Long = DEFAULT_RECHECK_DELAY_MS,
    ): Boolean {
        return findAllConfirmed(
            parentId = configFolderId,
            name = CONFIG_FILE_NAME,
            folderOnly = false,
            recheckDelayMs = recheckDelayMs,
        ).isEmpty()
    }

    suspend fun listChildren(parentId: String): List<DriveFileEntry> {
        return listChildrenInternal(
            parentId = parentId,
            fields = "nextPageToken,files(id,name,mimeType,appProperties)",
        )
    }

    suspend fun listChildrenForSync(parentId: String): List<DriveFileEntry> {
        return listChildrenInternal(
            parentId = parentId,
            fields = "nextPageToken,files(id,name,mimeType,appProperties,modifiedTime,size,md5Checksum)",
        ).filterNot { isGoogleAppsMime(it.mimeType) }
    }

    suspend fun createFolder(name: String, parentId: String? = null): DriveFileEntry {
        val metadata = buildJsonObject {
            put("name", name)
            put("mimeType", FOLDER_MIME)
            if (!parentId.isNullOrEmpty()) {
                putJsonArray("parents") { add(parentId) }
            }
        }
        val url = apiUrlBuilder()
            .addPathSegment("files")
            .addQueryParameter("fields", "id,name")
            .build()
        val request = Request.Builder()
            .url(url)
            .post(
                VaultJson.encodeToString(JsonObject.serializer(), metadata)
                    .toByteArray(Charsets.UTF_8)
                    .toRequestBody(JSON_MEDIA_TYPE),
            )
            .build()
        val body = driveFetch(request)
        val parsed = parseSingleFile(body, defaultMimeType = FOLDER_MIME)
        return parsed.copy(mimeType = FOLDER_MIME)
    }

    suspend fun downloadText(fileId: String): String {
        return downloadTextWithSizeHint(fileId = fileId, sizeBytes = null, onRateLimit = null)
    }

    /**
     * Downloads a file's text body using a size-scaled OkHttp read/call timeout and optional
     * rate-limit notification callback for adaptive parallel sync throttling.
     */
    suspend fun downloadTextWithSizeHint(
        fileId: String,
        sizeBytes: Long? = null,
        onRateLimit: ((Long) -> Unit)? = null,
    ): String {
        val url = apiUrlBuilder()
            .addPathSegment("files")
            .addPathSegment(fileId)
            .addQueryParameter("alt", "media")
            .build()
        val bodyTimeout = computeDriveBodyTimeoutMs(sizeBytes = sizeBytes, baseMs = defaultBodyTimeoutMs)
        return driveFetch(
            baseRequest = Request.Builder().url(url).get().build(),
            requestBodyTimeoutMs = bodyTimeout,
            onRateLimit = onRateLimit,
        )
    }

    suspend fun createTextFile(
        name: String,
        content: String,
        parentId: String,
        appProperties: Map<String, String>? = null,
    ): DriveFileEntry {
        val metadata = buildJsonObject {
            put("name", name)
            putJsonArray("parents") { add(parentId) }
            put("mimeType", TEXT_PLAIN_MIME)
            if (!appProperties.isNullOrEmpty()) {
                putJsonObject("appProperties") {
                    appProperties.forEach { (k, v) -> put(k, v) }
                }
            }
        }
        val (boundary, payload) = buildMultipartRelated(metadata, content)
        val url = uploadUrlBuilder()
            .addPathSegment("files")
            .addQueryParameter("uploadType", "multipart")
            .addQueryParameter("fields", "id,name")
            .build()
        val request = Request.Builder()
            .url(url)
            .post(
                payload.toByteArray(Charsets.UTF_8)
                    .toRequestBody("multipart/related; boundary=$boundary".toMediaType()),
            )
            .build()
        val body = driveFetch(request)
        val parsed = parseSingleFile(body)
        return parsed.copy(appProperties = appProperties ?: parsed.appProperties)
    }

    suspend fun updateTextFile(
        fileId: String,
        content: String,
        appProperties: Map<String, String>? = null,
    ): DriveFileEntry {
        val request = if (appProperties.isNullOrEmpty()) {
            val url = uploadUrlBuilder()
                .addPathSegment("files")
                .addPathSegment(fileId)
                .addQueryParameter("uploadType", "media")
                .addQueryParameter("fields", "id,name")
                .build()
            Request.Builder()
                .url(url)
                .patch(content.toByteArray(Charsets.UTF_8).toRequestBody(TEXT_MEDIA_TYPE))
                .build()
        } else {
            val metadata = buildJsonObject {
                putJsonObject("appProperties") {
                    appProperties.forEach { (k, v) -> put(k, v) }
                }
            }
            val (boundary, payload) = buildMultipartRelated(metadata, content)
            val url = uploadUrlBuilder()
                .addPathSegment("files")
                .addPathSegment(fileId)
                .addQueryParameter("uploadType", "multipart")
                .addQueryParameter("fields", "id,name")
                .build()
            Request.Builder()
                .url(url)
                .patch(
                    payload.toByteArray(Charsets.UTF_8)
                        .toRequestBody("multipart/related; boundary=$boundary".toMediaType()),
                )
                .build()
        }
        val body = driveFetch(request)
        val parsed = parseSingleFile(body)
        return parsed.copy(appProperties = appProperties ?: parsed.appProperties)
    }

    /**
     * Creates the file if absent, or overwrites the exact same file ID if already present or
     * remembered in the session-scoped `upsertIdCache`. Never creates duplicate files due to
     * Drive's eventual-consistency name index.
     */
    suspend fun upsertTextFile(
        name: String,
        content: String,
        parentId: String,
        appProperties: Map<String, String>? = null,
        updateAppProperties: Map<String, String>? = appProperties,
    ): DriveFileEntry {
        val cacheKey = upsertCacheKey(parentId, name)
        var existingId = upsertIdCache[cacheKey]
        if (existingId == null) {
            existingId = findChild(parentId, name)?.id
        }

        if (existingId != null) {
            updateTextFile(existingId, content, updateAppProperties)
            upsertIdCache[cacheKey] = existingId
            return DriveFileEntry(
                id = existingId,
                name = name,
                mimeType = TEXT_PLAIN_MIME,
                appProperties = updateAppProperties.orEmpty(),
            )
        }

        val created = createTextFile(name, content, parentId, appProperties)
        upsertIdCache[cacheKey] = created.id
        return created
    }

    suspend fun renameFile(fileId: String, newName: String): DriveFileEntry {
        val payload = buildJsonObject {
            put("name", newName)
        }
        val url = apiUrlBuilder()
            .addPathSegment("files")
            .addPathSegment(fileId)
            .addQueryParameter("fields", "id,name")
            .build()
        val request = Request.Builder()
            .url(url)
            .patch(
                VaultJson.encodeToString(JsonObject.serializer(), payload)
                    .toByteArray(Charsets.UTF_8)
                    .toRequestBody(JSON_MEDIA_TYPE),
            )
            .build()
        val body = driveFetch(request)
        evictCacheEntriesForFileId(fileId)
        return parseSingleFile(body)
    }

    suspend fun deleteFile(fileId: String) {
        val url = apiUrlBuilder()
            .addPathSegment("files")
            .addPathSegment(fileId)
            .build()
        driveFetch(Request.Builder().url(url).delete().build())
        evictCacheEntriesForFileId(fileId)
    }

    /**
     * Lists historical revisions for a Drive file, newest first.
     */
    suspend fun listFileRevisions(fileId: String, pageSize: Int = 25): List<DriveRevision> {
        val url = apiUrlBuilder()
            .addPathSegment("files")
            .addPathSegment(fileId)
            .addPathSegment("revisions")
            .addQueryParameter("fields", "revisions(id,modifiedTime,size)")
            .addQueryParameter("pageSize", pageSize.toString())
            .build()
        val body = driveFetch(Request.Builder().url(url).get().build())
        return parseRevisionList(body).reversed()
    }

    suspend fun downloadRevisionText(fileId: String, revisionId: String): String {
        val url = apiUrlBuilder()
            .addPathSegment("files")
            .addPathSegment(fileId)
            .addPathSegment("revisions")
            .addPathSegment(revisionId)
            .addQueryParameter("alt", "media")
            .build()
        return driveFetch(Request.Builder().url(url).get().build())
    }

    // ---- Auxiliary Config JSON helpers (`Config/lockout.json`, `Config/override.json`) ----

    /**
     * Reads an optional auxiliary JSON file inside [configFolderId].
     * NEVER creates the file or folder on read; returns `fileId to text` or `null` when absent.
     */
    suspend fun readConfigAuxJson(configFolderId: String, filename: String): Pair<String, String>? {
        if (configFolderId.isBlank() || filename.isBlank()) return null
        val existing = findChild(configFolderId, filename) ?: return null
        if (existing.id.isBlank()) return null
        val text = downloadText(existing.id)
        return existing.id to text
    }

    /**
     * Creates or overwrites an auxiliary JSON file inside [configFolderId], recovering cleanly
     * if a cached file ID was deleted externally (HTTP 404).
     */
    suspend fun upsertConfigAuxJson(
        configFolderId: String,
        filename: String,
        content: String,
        fileType: String,
    ): DriveFileEntry {
        require(configFolderId.isNotBlank()) { "Missing configFolderId for upsertConfigAuxJson" }
        require(filename.isNotBlank()) { "Missing filename for upsertConfigAuxJson" }
        val cacheKey = upsertCacheKey(configFolderId, filename)
        val hadCachedId = upsertIdCache.containsKey(cacheKey)
        val createProps = DriveAppMetadata.createAppMeta(fileType)
        val updateProps = DriveAppMetadata.updateAppMeta(fileType)
        return try {
            upsertTextFile(
                name = filename,
                content = content,
                parentId = configFolderId,
                appProperties = createProps,
                updateAppProperties = updateProps,
            )
        } catch (e: DriveApiException) {
            if (hadCachedId && e.statusCode == 404) {
                upsertIdCache.remove(cacheKey)
                upsertTextFile(
                    name = filename,
                    content = content,
                    parentId = configFolderId,
                    appProperties = createProps,
                    updateAppProperties = updateProps,
                )
            } else {
                throw e
            }
        }
    }

    /**
     * Deletes all matching copies of [filename] inside [configFolderId] and invalidates `upsertIdCache`.
     */
    suspend fun deleteConfigAuxJson(configFolderId: String, filename: String): Int {
        if (configFolderId.isBlank() || filename.isBlank()) return 0
        val cacheKey = upsertCacheKey(configFolderId, filename)
        val cachedId = upsertIdCache[cacheKey]
        val matches = findChildren(configFolderId, filename)
        val ids = LinkedHashSet<String>()
        for (f in matches) {
            if (f.id.isNotBlank()) ids.add(f.id)
        }
        if (!cachedId.isNullOrBlank()) {
            ids.add(cachedId)
        }
        var deleted = 0
        try {
            for (id in ids) {
                try {
                    deleteFile(id)
                    deleted++
                } catch (e: DriveApiException) {
                    if (e.statusCode == 404) {
                        evictCacheEntriesForFileId(id)
                    } else {
                        throw e
                    }
                }
            }
        } finally {
            upsertIdCache.remove(cacheKey)
        }
        return deleted
    }

    suspend fun readLockoutFile(configFolderId: String): LockoutFileJson? {
        val (_, text) = readConfigAuxJson(configFolderId, LOCKOUT_FILE_NAME) ?: return null
        return LockoutFileJson.fromJson(text)
    }

    suspend fun upsertLockoutFile(configFolderId: String, json: LockoutFileJson): DriveFileEntry {
        return upsertConfigAuxJson(
            configFolderId = configFolderId,
            filename = LOCKOUT_FILE_NAME,
            content = json.toJsonString(),
            fileType = "lockout",
        )
    }

    suspend fun deleteLockoutFile(configFolderId: String): Int {
        return deleteConfigAuxJson(configFolderId, LOCKOUT_FILE_NAME)
    }

    suspend fun readOverrideFile(configFolderId: String): OverrideFileJson? {
        val (_, text) = readConfigAuxJson(configFolderId, OVERRIDE_FILE_NAME) ?: return null
        return OverrideFileJson.fromJson(text)
    }

    suspend fun upsertOverrideFile(configFolderId: String, json: OverrideFileJson): DriveFileEntry {
        return upsertConfigAuxJson(
            configFolderId = configFolderId,
            filename = OVERRIDE_FILE_NAME,
            content = json.toJsonString(),
            fileType = "override",
        )
    }

    suspend fun deleteOverrideFile(configFolderId: String): Int {
        return deleteConfigAuxJson(configFolderId, OVERRIDE_FILE_NAME)
    }

    /**
     * Lossless Read-Merge-Write helper for `Config/settings.json`:
     * Fetches the freshest remote `settings.json` (preserving all 28+ keys and unknown `extraFields`),
     * applies [mergeFn], serializes canonically, encrypts, and upserts back to Google Drive.
     *
     * @return `(mergedSettings, encryptedCipher)`
     */
    suspend fun readMergeWriteSettings(
        configFolderId: String,
        decryptFn: (String) -> String,
        encryptFn: (String) -> String,
        mergeFn: (SettingsJson) -> SettingsJson,
        createProps: Map<String, String> = DriveAppMetadata.createAppMeta("settings"),
        updateProps: Map<String, String> = DriveAppMetadata.updateAppMeta("settings"),
    ): Pair<SettingsJson, String> {
        val existing = findChild(configFolderId, SETTINGS_FILE_NAME)
        val currentSettings = if (existing != null && existing.id.isNotBlank()) {
            val remoteCipher = downloadText(existing.id)
            SettingsJson.fromJson(decryptFn(remoteCipher))
        } else {
            SettingsJson()
        }
        val merged = mergeFn(currentSettings)
        val newCipher = encryptFn(merged.toCanonicalJsonString())
        upsertTextFile(
            name = SETTINGS_FILE_NAME,
            content = newCipher,
            parentId = configFolderId,
            appProperties = createProps,
            updateAppProperties = updateProps,
        )
        return merged to newCipher
    }

    private suspend fun ensureSubfolder(
        managerId: String,
        name: String,
        managerIsNew: Boolean,
        recheckDelayMs: Long,
    ): String {
        val found = if (managerIsNew) {
            emptyList()
        } else {
            findAllConfirmed(
                parentId = managerId,
                name = name,
                folderOnly = true,
                recheckDelayMs = recheckDelayMs,
            )
        }
        return when (found.size) {
            0 -> createFolder(name, managerId).id
            1 -> found[0].id
            else -> pickFullestFolder(found).id
        }
    }

    private suspend fun pickFullestFolder(folders: List<DriveFileEntry>): DriveFileEntry {
        var best = folders[0]
        var bestCount = -1
        for (folder in folders) {
            val count = listChildren(folder.id).size
            if (count > bestCount) {
                best = folder
                bestCount = count
            }
        }
        return best
    }

    private suspend fun pickManagerWithData(managers: List<DriveFileEntry>): DriveFileEntry {
        var best = managers[0]
        var bestScore = -1L
        for (manager in managers) {
            var score = 0L
            val configFolder = findChildren(manager.id, CONFIG_FOLDER_NAME, folderOnly = true).firstOrNull()
            if (configFolder != null && findChildren(configFolder.id, CONFIG_FILE_NAME).isNotEmpty()) {
                score += 1_000_000L
            }
            val entriesFolder = findChildren(manager.id, ENTRIES_FOLDER_NAME, folderOnly = true).firstOrNull()
            if (entriesFolder != null) {
                score += listChildren(entriesFolder.id).size.toLong()
            }
            if (score > bestScore) {
                best = manager
                bestScore = score
            }
        }
        return best
    }

    private suspend fun listChildrenInternal(parentId: String, fields: String): List<DriveFileEntry> {
        val results = mutableListOf<DriveFileEntry>()
        val query = "'${escapeQuery(parentId)}' in parents and trashed=false"
        var pageToken: String? = null
        do {
            val urlBuilder = apiUrlBuilder()
                .addPathSegment("files")
                .addQueryParameter("q", query)
                .addQueryParameter("fields", fields)
                .addQueryParameter("pageSize", "1000")
                .addQueryParameter("spaces", spaces)
            if (!pageToken.isNullOrEmpty()) {
                urlBuilder.addQueryParameter("pageToken", pageToken)
            }
            val body = driveFetch(Request.Builder().url(urlBuilder.build()).get().build())
            val (files, nextToken) = parseFileList(body)
            results.addAll(files)
            pageToken = nextToken
        } while (!pageToken.isNullOrEmpty())
        return results
    }

    private data class RawHttpResponse(
        val code: Int,
        val body: String,
        val retryAfterHeader: String?,
    )

    private suspend fun driveFetch(
        baseRequest: Request,
        requestHeaderTimeoutMs: Long = headerTimeoutMs,
        requestBodyTimeoutMs: Long = defaultBodyTimeoutMs,
        onRateLimit: ((Long) -> Unit)? = null,
    ): String {
        val isGet = baseRequest.method.equals("GET", ignoreCase = true)
        var authRetried = false
        var transientAttempt = 0
        val callTimeoutMs = computeCallTimeoutMs(requestHeaderTimeoutMs, requestBodyTimeoutMs)

        while (true) {
            currentCoroutineContext().ensureActive()
            if (isGet) {
                waitForRateLimitGate()
            }

            val tokenUsed = accessToken
            val authorizedRequest = buildAuthorizedRequest(baseRequest, tokenUsed)

            val raw = try {
                executeRaw(
                    request = authorizedRequest,
                    connectTimeoutMs = requestHeaderTimeoutMs,
                    readTimeoutMs = requestBodyTimeoutMs,
                    callTimeoutMs = callTimeoutMs,
                )
            } catch (e: CancellationException) {
                throw e
            } catch (ioe: IOException) {
                currentCoroutineContext().ensureActive()
                if (isGet && transientAttempt < retryDelaysMs.size) {
                    val delayMs = jitteredRetryDelay(retryDelaysMs[transientAttempt])
                    transientAttempt++
                    delay(delayMs)
                    continue
                }
                throw ioe
            }

            if (raw.code == 401 && !authRetried && authRefreshHandler != null) {
                authRetried = true
                val refreshedToken = refreshTokenSingleFlight(tokenUsed)
                if (!refreshedToken.isNullOrBlank()) {
                    continue
                }
            }

            val retryAfterMs = parseRetryAfterMs(raw.retryAfterHeader, clock())
            if (raw.code == 429 || raw.code == 503) {
                recordRateLimit(raw.code, retryAfterMs, onRateLimit)
            }

            if (isGet && raw.code in TRANSIENT_RETRY_STATUSES) {
                if (transientAttempt < retryDelaysMs.size) {
                    val baseDelay = jitteredRetryDelay(retryDelaysMs[transientAttempt])
                    val delayMs = minOf(DRIVE_RETRY_AFTER_MAX_MS, maxOf(baseDelay, retryAfterMs ?: 0L))
                    transientAttempt++
                    delay(delayMs)
                    continue
                }
                throw DriveApiException(
                    statusCode = raw.code,
                    responseBody = raw.body,
                    retryAfterMs = retryAfterMs,
                    retriesExhausted = true,
                )
            }

            if (raw.code !in 200..299) {
                throw DriveApiException(
                    statusCode = raw.code,
                    responseBody = raw.body,
                    retryAfterMs = retryAfterMs,
                    retriesExhausted = false,
                )
            }
            return raw.body
        }
    }

    private suspend fun executeRaw(
        request: Request,
        connectTimeoutMs: Long,
        readTimeoutMs: Long,
        callTimeoutMs: Long,
    ): RawHttpResponse = withContext(ioDispatcher) {
        val defaultCallMs = computeCallTimeoutMs(headerTimeoutMs, defaultBodyTimeoutMs)
        val reqClient = if (
            connectTimeoutMs == headerTimeoutMs &&
            readTimeoutMs == defaultBodyTimeoutMs &&
            callTimeoutMs == defaultCallMs
        ) {
            client
        } else {
            client.newBuilder()
                .connectTimeout(connectTimeoutMs.coerceAtLeast(1L), TimeUnit.MILLISECONDS)
                .readTimeout(readTimeoutMs.coerceAtLeast(1L), TimeUnit.MILLISECONDS)
                .callTimeout(callTimeoutMs.coerceAtLeast(1L), TimeUnit.MILLISECONDS)
                .build()
        }
        val call = reqClient.newCall(request)
        val cancelHandle = currentCoroutineContext()[Job]?.invokeOnCompletion { cause ->
            if (cause != null) {
                call.cancel()
            }
        }
        try {
            call.execute().use { response ->
                val responseBody = response.body?.string().orEmpty()
                RawHttpResponse(
                    code = response.code,
                    body = responseBody,
                    retryAfterHeader = response.header("Retry-After"),
                )
            }
        } finally {
            cancelHandle?.dispose()
        }
    }

    private suspend fun waitForRateLimitGate() {
        while (true) {
            val remaining = rateLimitUntilMs.get() - clock()
            if (remaining <= 0L) break
            delay(remaining)
        }
    }

    private fun recordRateLimit(
        statusCode: Int,
        retryAfterMs: Long?,
        onRateLimit: ((Long) -> Unit)?,
    ) {
        val hasExplicit = retryAfterMs != null && retryAfterMs > 0L
        val gateMs = when {
            hasExplicit -> retryAfterMs!!.coerceIn(DRIVE_RETRY_AFTER_MIN_MS, DRIVE_RETRY_AFTER_MAX_MS)
            statusCode == 429 -> 500L
            else -> 0L
        }
        if (gateMs > 0L) {
            val targetUntil = clock() + gateMs
            rateLimitUntilMs.accumulateAndGet(targetUntil) { prev, next -> maxOf(prev, next) }
        }
        if (onRateLimit != null && (statusCode == 429 || statusCode == 503 || hasExplicit)) {
            runCatching { onRateLimit(if (gateMs > 0L) gateMs else 500L) }
        }
    }

    private fun buildAuthorizedRequest(baseRequest: Request, token: String?): Request {
        val builder = baseRequest.newBuilder()
        if (!token.isNullOrBlank()) {
            builder.header("Authorization", "Bearer $token")
        } else {
            builder.removeHeader("Authorization")
        }
        return builder.build()
    }

    private suspend fun refreshTokenSingleFlight(failedToken: String?): String? {
        val handler = authRefreshHandler ?: return null
        val (deferred, isLeader) = refreshMutex.withLock {
            val current = accessToken
            if (!current.isNullOrBlank() && current != failedToken) {
                return current
            }
            val existing = inFlightRefresh
            if (existing != null) {
                existing to false
            } else {
                val created = CompletableDeferred<String?>()
                inFlightRefresh = created
                created to true
            }
        }

        if (!isLeader) {
            return deferred.await()
        }

        var refreshed: String? = null
        try {
            refreshed = runCatching { handler() }.getOrNull()?.takeIf { it.isNotBlank() }
            if (refreshed != null) {
                accessToken = refreshed
            }
            deferred.complete(refreshed)
        } catch (t: Throwable) {
            deferred.complete(null)
            throw t
        } finally {
            withContext(NonCancellable) {
                refreshMutex.withLock {
                    if (inFlightRefresh === deferred) {
                        inFlightRefresh = null
                    }
                }
            }
        }
        return refreshed
    }

    private fun buildMultipartRelated(metadata: JsonObject, content: String): Pair<String, String> {
        val boundary = "enotesmgr_boundary_${UUID.randomUUID().toString().replace("-", "")}"
        val metadataJson = VaultJson.encodeToString(JsonObject.serializer(), metadata)
        val body = buildString {
            append("--").append(boundary).append("\r\n")
            append("Content-Type: application/json; charset=UTF-8\r\n\r\n")
            append(metadataJson).append("\r\n")
            append("--").append(boundary).append("\r\n")
            append("Content-Type: text/plain\r\n\r\n")
            append(content).append("\r\n")
            append("--").append(boundary).append("--")
        }
        return boundary to body
    }

    private fun apiUrlBuilder(): HttpUrl.Builder = apiBase.toHttpUrl().newBuilder()

    private fun uploadUrlBuilder(): HttpUrl.Builder = uploadBase.toHttpUrl().newBuilder()

    private fun evictCacheEntriesForFileId(fileId: String): Boolean {
        var removed = false
        val iter = upsertIdCache.entries.iterator()
        while (iter.hasNext()) {
            if (iter.next().value == fileId) {
                iter.remove()
                removed = true
            }
        }
        return removed
    }

    private fun parseUserInfo(rawJson: String): UserInfo {
        val root = VaultJson.parseToJsonElement(rawJson).jsonObject
        val userObj = root["user"] as? JsonObject
        val email = userObj?.stringOrNull("emailAddress").orEmpty()
        val displayName = userObj?.stringOrNull("displayName").orEmpty()
        return UserInfo(emailAddress = email, displayName = displayName)
    }

    private fun parseFileList(rawJson: String): Pair<List<DriveFileEntry>, String?> {
        if (rawJson.isBlank()) return emptyList<DriveFileEntry>() to null
        val root = VaultJson.parseToJsonElement(rawJson).jsonObject
        val nextPageToken = root.stringOrNull("nextPageToken")
        val filesArray = root["files"] as? JsonArray ?: return emptyList<DriveFileEntry>() to nextPageToken
        val entries = filesArray.mapNotNull { elem ->
            (elem as? JsonObject)?.let { parseFileObject(it) }
        }
        return entries to nextPageToken
    }

    private fun parseSingleFile(rawJson: String, defaultMimeType: String = TEXT_PLAIN_MIME): DriveFileEntry {
        val obj = VaultJson.parseToJsonElement(rawJson).jsonObject
        return parseFileObject(obj, defaultMimeType)
    }

    private fun parseFileObject(
        obj: JsonObject,
        defaultMimeType: String = TEXT_PLAIN_MIME,
    ): DriveFileEntry {
        val appProps = buildMap<String, String> {
            val propsObj = obj["appProperties"] as? JsonObject
            propsObj?.forEach { (k, v) ->
                val prim = v as? JsonPrimitive
                if (prim != null && prim.isString) {
                    put(k, prim.content)
                } else if (prim != null && prim.content != "null") {
                    put(k, prim.content)
                }
            }
        }
        return DriveFileEntry(
            id = obj.stringOrNull("id").orEmpty(),
            name = obj.stringOrNull("name").orEmpty(),
            mimeType = obj.stringOrNull("mimeType") ?: defaultMimeType,
            appProperties = appProps,
            modifiedTime = obj.stringOrNull("modifiedTime"),
            size = obj.longOrNull("size"),
            md5Checksum = obj.stringOrNull("md5Checksum"),
        )
    }

    private fun parseRevisionList(rawJson: String): List<DriveRevision> {
        if (rawJson.isBlank()) return emptyList()
        val root = VaultJson.parseToJsonElement(rawJson).jsonObject
        val revArray = root["revisions"] as? JsonArray ?: return emptyList()
        return revArray.mapNotNull { elem ->
            val obj = elem as? JsonObject ?: return@mapNotNull null
            val id = obj.stringOrNull("id") ?: return@mapNotNull null
            DriveRevision(
                id = id,
                modifiedTime = obj.stringOrNull("modifiedTime"),
                size = obj.longOrNull("size"),
            )
        }
    }

    private fun JsonObject.stringOrNull(key: String): String? {
        val prim = this[key] as? JsonPrimitive ?: return null
        return if (!prim.isString && prim.content == "null") null else prim.content
    }

    private fun JsonObject.longOrNull(key: String): Long? {
        val prim = this[key] as? JsonPrimitive ?: return null
        if (!prim.isString && prim.content == "null") return null
        return prim.content.trim().toLongOrNull()
    }

    companion object {
        const val DEFAULT_API_BASE_URL: String = "https://www.googleapis.com/drive/v3"
        const val DEFAULT_UPLOAD_BASE_URL: String = "https://www.googleapis.com/upload/drive/v3"
        const val FOLDER_MIME: String = "application/vnd.google-apps.folder"
        const val GOOGLE_APPS_MIME_PREFIX: String = "application/vnd.google-apps."
        const val TEXT_PLAIN_MIME: String = "text/plain"
        const val DEFAULT_RECHECK_DELAY_MS: Long = 1200L

        const val DRIVE_HEADER_TIMEOUT_MS: Long = 20_000L
        const val DRIVE_BODY_TIMEOUT_MS: Long = 45_000L
        const val DRIVE_BODY_TIMEOUT_MAX_MS: Long = 120_000L
        const val DRIVE_RETRY_AFTER_MIN_MS: Long = 250L
        const val DRIVE_RETRY_AFTER_MAX_MS: Long = 15_000L

        val TRANSIENT_RETRY_DELAYS_MS: LongArray = longArrayOf(500L, 1500L, 3500L)
        val TRANSIENT_RETRY_STATUSES: Set<Int> = setOf(429, 500, 502, 503, 504)

        private val JSON_MEDIA_TYPE = "application/json; charset=UTF-8".toMediaType()
        private val TEXT_MEDIA_TYPE = "text/plain".toMediaType()
        private val NUMERIC_SECONDS_REGEX = Regex("^\\d+(?:\\.\\d+)?$")

        /**
         * Computes the per-request body read timeout matching Web `drive.js`:
         * starts at [baseMs] (45s) and adds 5s per MiB up to [DRIVE_BODY_TIMEOUT_MAX_MS] (120s).
         */
        fun computeDriveBodyTimeoutMs(
            sizeBytes: Long?,
            baseMs: Long = DRIVE_BODY_TIMEOUT_MS,
        ): Long {
            val base = if (baseMs > 0L) baseMs else DRIVE_BODY_TIMEOUT_MS
            if (sizeBytes == null || sizeBytes <= 0L) return base
            val mibBytes = 1024L * 1024L
            val mibCount = (sizeBytes / mibBytes) + if (sizeBytes % mibBytes > 0L) 1L else 0L
            val extra = if (mibCount > 1_000_000L) DRIVE_BODY_TIMEOUT_MAX_MS else mibCount * 5_000L
            val sum = if (base > Long.MAX_VALUE - extra) DRIVE_BODY_TIMEOUT_MAX_MS else base + extra
            return minOf(DRIVE_BODY_TIMEOUT_MAX_MS, sum)
        }

        /**
         * Parses an HTTP `Retry-After` header value (integer/decimal seconds or RFC 1123 HTTP-date)
         * and clamps the delay into `[250L, 15_000L]` ms, matching Web `drive.js`.
         */
        fun parseRetryAfterMs(
            headerValue: String?,
            nowMs: Long = System.currentTimeMillis(),
        ): Long? {
            val trimmed = headerValue?.trim() ?: return null
            if (trimmed.isEmpty()) return null
            val rawMs: Long = if (NUMERIC_SECONDS_REGEX.matches(trimmed)) {
                val secs = trimmed.toDoubleOrNull() ?: return null
                if (!secs.isFinite() || secs < 0.0) return null
                val msDouble = secs * 1000.0
                if (msDouble >= DRIVE_RETRY_AFTER_MAX_MS.toDouble()) {
                    DRIVE_RETRY_AFTER_MAX_MS
                } else {
                    msDouble.roundToLong()
                }
            } else {
                val parsedEpochMs = runCatching {
                    ZonedDateTime.parse(trimmed, DateTimeFormatter.RFC_1123_DATE_TIME).toInstant().toEpochMilli()
                }.getOrNull() ?: runCatching {
                    Instant.parse(trimmed).toEpochMilli()
                }.getOrNull() ?: return null
                maxOf(0L, parsedEpochMs - nowMs)
            }
            return rawMs.coerceIn(DRIVE_RETRY_AFTER_MIN_MS, DRIVE_RETRY_AFTER_MAX_MS)
        }

        internal fun escapeQuery(value: String): String =
            value.replace("\\", "\\\\").replace("'", "\\'")

        private fun upsertCacheKey(parentId: String, name: String): String = "$parentId $name"

        private fun isGoogleAppsMime(mimeType: String?): Boolean =
            mimeType != null && mimeType.startsWith(GOOGLE_APPS_MIME_PREFIX, ignoreCase = true)

        private fun jitteredRetryDelay(baseMs: Long): Long {
            if (baseMs <= 0L) return 0L
            val factor = 0.8 + ThreadLocalRandom.current().nextDouble() * 0.4
            return maxOf(10L, (baseMs * factor).roundToLong())
        }

        private fun computeCallTimeoutMs(headerMs: Long, bodyMs: Long): Long {
            val safeHeader = headerMs.coerceAtLeast(1L)
            val safeBody = bodyMs.coerceAtLeast(1L)
            return if (safeHeader > Long.MAX_VALUE - safeBody) {
                Long.MAX_VALUE
            } else {
                safeHeader + safeBody
            }
        }
    }
}
