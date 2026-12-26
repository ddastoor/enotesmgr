package com.ddastoor.enotesmgr.data.drive

import com.ddastoor.enotesmgr.data.auth.GoogleDriveAuthManager
import com.ddastoor.enotesmgr.data.model.CONFIG_FILE_NAME
import com.ddastoor.enotesmgr.data.model.CONFIG_FOLDER_NAME
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.data.model.DriveRevision
import com.ddastoor.enotesmgr.data.model.ENTRIES_FOLDER_NAME
import com.ddastoor.enotesmgr.data.model.MANAGER_FOLDER_NAME
import com.ddastoor.enotesmgr.data.model.RECOVERY_FOLDER_NAME
import com.ddastoor.enotesmgr.data.model.UserInfo
import com.ddastoor.enotesmgr.data.model.VaultFolders
import com.ddastoor.enotesmgr.data.model.VaultJson
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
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
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

class DriveApiException(
    val statusCode: Int,
    val responseBody: String,
    message: String = "Drive API error $statusCode: $responseBody",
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
 * - Look-twice confirmation (`findAllConfirmed`) and duplicate-folder disambiguation
 *   (`ensureFolders`) prevent creating duplicate vaults or losing existing data.
 * - Session-scoped `upsertIdCache` prevents eventual-consistency duplicate file creation.
 */
class DriveApiClient(
    baseUrl: String = DEFAULT_API_BASE_URL,
    uploadBaseUrl: String = if (baseUrl == DEFAULT_API_BASE_URL) DEFAULT_UPLOAD_BASE_URL else baseUrl,
    private val rootParent: String = GoogleDriveAuthManager.ROOT_PARENT,
    private val spaces: String = GoogleDriveAuthManager.DRIVE_SPACES,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) {
    private val apiBase: String = baseUrl.trimEnd('/')
    private val uploadBase: String = uploadBaseUrl.trimEnd('/')

    private val client: OkHttpClient = run {
        val connectionSpecs = if (apiBase.startsWith("http://") || uploadBase.startsWith("http://")) {
            listOf(ConnectionSpec.MODERN_TLS, ConnectionSpec.CLEARTEXT)
        } else {
            listOf(ConnectionSpec.MODERN_TLS)
        }
        OkHttpClient.Builder()
            .connectionSpecs(connectionSpecs)
            .cache(null)
            .connectTimeout(20, TimeUnit.SECONDS)
            .readTimeout(60, TimeUnit.SECONDS)
            .writeTimeout(60, TimeUnit.SECONDS)
            .build()
    }

    @Volatile
    var accessToken: String? = null

    @Volatile
    private var authRefreshHandler: (suspend () -> String?)? = null

    private val refreshMutex = Mutex()
    private var inFlightRefresh: CompletableDeferred<String?>? = null

    private val upsertIdCache = ConcurrentHashMap<String, String>()

    fun setAuthRefreshHandler(handler: (suspend () -> String?)?) {
        authRefreshHandler = handler
    }

    fun clearFileIdCache() {
        upsertIdCache.clear()
    }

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
        )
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
        val url = apiUrlBuilder()
            .addPathSegment("files")
            .addPathSegment(fileId)
            .addQueryParameter("alt", "media")
            .build()
        return driveFetch(Request.Builder().url(url).get().build())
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

    private suspend fun driveFetch(baseRequest: Request, retried: Boolean = false): String {
        val tokenUsed = accessToken
        val authorizedRequest = buildAuthorizedRequest(baseRequest, tokenUsed)
        val (code, body) = executeRaw(authorizedRequest)

        if (code == 401 && !retried && authRefreshHandler != null) {
            val refreshedToken = refreshTokenSingleFlight(tokenUsed)
            if (!refreshedToken.isNullOrBlank()) {
                return driveFetch(baseRequest, retried = true)
            }
        }

        if (code !in 200..299) {
            throw DriveApiException(code, body)
        }
        return body
    }

    private suspend fun executeRaw(request: Request): Pair<Int, String> = withContext(ioDispatcher) {
        client.newCall(request).execute().use { response ->
            val responseBody = response.body?.string().orEmpty()
            response.code to responseBody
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
        val boundary = "enotes_boundary_${UUID.randomUUID().toString().replace("-", "")}"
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

    private fun evictCacheEntriesForFileId(fileId: String) {
        upsertIdCache.entries.removeIf { it.value == fileId }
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
        const val TEXT_PLAIN_MIME: String = "text/plain"
        const val DEFAULT_RECHECK_DELAY_MS: Long = 1200L

        private val JSON_MEDIA_TYPE = "application/json; charset=UTF-8".toMediaType()
        private val TEXT_MEDIA_TYPE = "text/plain".toMediaType()

        internal fun escapeQuery(value: String): String =
            value.replace("\\", "\\\\").replace("'", "\\'")

        private fun upsertCacheKey(parentId: String, name: String): String = "$parentId $name"
    }
}
