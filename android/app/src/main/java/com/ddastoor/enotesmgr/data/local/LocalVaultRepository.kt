package com.ddastoor.enotesmgr.data.local

import androidx.room.withTransaction
import com.ddastoor.enotesmgr.core.crypto.VaultCrypto
import com.ddastoor.enotesmgr.data.model.CachedVaultStats
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.data.model.LocalSecurityPrefs
import com.ddastoor.enotesmgr.data.model.SettingsJson
import com.ddastoor.enotesmgr.data.model.TrustedDeviceMeta
import com.ddastoor.enotesmgr.data.model.VaultJson
import com.ddastoor.enotesmgr.data.model.VaultManifest
import com.ddastoor.enotesmgr.security.BlobProtector
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.time.Instant
import java.util.UUID

/**
 * Abstraction over Room storage so [LocalVaultRepository] can run with [RoomVaultMetadataStore]
 * on Android and [InMemoryVaultMetadataStore] in fast JVM unit tests.
 */
interface VaultMetadataStore {
    suspend fun getDeviceMeta(): DeviceMetaEntity?
    suspend fun saveDeviceMeta(entity: DeviceMetaEntity)
    suspend fun clearDeviceMeta()

    suspend fun getManifest(): VaultManifestEntity?
    suspend fun saveManifest(entity: VaultManifestEntity)
    suspend fun clearManifest()

    suspend fun getLocalPrefs(): LocalPrefsEntity?
    suspend fun saveLocalPrefs(entity: LocalPrefsEntity)

    suspend fun commitVaultUpdate(meta: DeviceMetaEntity, manifest: VaultManifestEntity?)
    suspend fun clearVaultStores()
}

class RoomVaultMetadataStore(
    private val database: LocalVaultDatabase,
) : VaultMetadataStore {
    private val deviceMetaDao = database.deviceMetaDao()
    private val manifestDao = database.vaultManifestDao()
    private val localPrefsDao = database.localPrefsDao()

    override suspend fun getDeviceMeta(): DeviceMetaEntity? = deviceMetaDao.getPrimary()

    override suspend fun saveDeviceMeta(entity: DeviceMetaEntity) = deviceMetaDao.upsert(entity)

    override suspend fun clearDeviceMeta() = deviceMetaDao.clear()

    override suspend fun getManifest(): VaultManifestEntity? = manifestDao.getPrimary()

    override suspend fun saveManifest(entity: VaultManifestEntity) = manifestDao.upsert(entity)

    override suspend fun clearManifest() = manifestDao.clear()

    override suspend fun getLocalPrefs(): LocalPrefsEntity? = localPrefsDao.getPrimary()

    override suspend fun saveLocalPrefs(entity: LocalPrefsEntity) = localPrefsDao.upsert(entity)

    override suspend fun commitVaultUpdate(meta: DeviceMetaEntity, manifest: VaultManifestEntity?) {
        database.withTransaction {
            if (manifest != null) {
                manifestDao.upsert(manifest)
            }
            deviceMetaDao.upsert(meta)
        }
    }

    override suspend fun clearVaultStores() {
        database.withTransaction {
            deviceMetaDao.clear()
            manifestDao.clear()
        }
    }
}

class InMemoryVaultMetadataStore : VaultMetadataStore {
    private val lock = Mutex()
    private var deviceMeta: DeviceMetaEntity? = null
    private var manifest: VaultManifestEntity? = null
    private var localPrefs: LocalPrefsEntity? = null

    override suspend fun getDeviceMeta(): DeviceMetaEntity? = lock.withLock { deviceMeta }

    override suspend fun saveDeviceMeta(entity: DeviceMetaEntity) {
        lock.withLock { deviceMeta = entity }
    }

    override suspend fun clearDeviceMeta() {
        lock.withLock { deviceMeta = null }
    }

    override suspend fun getManifest(): VaultManifestEntity? = lock.withLock { manifest }

    override suspend fun saveManifest(entity: VaultManifestEntity) {
        lock.withLock { manifest = entity }
    }

    override suspend fun clearManifest() {
        lock.withLock { manifest = null }
    }

    override suspend fun getLocalPrefs(): LocalPrefsEntity? = lock.withLock { localPrefs }

    override suspend fun saveLocalPrefs(entity: LocalPrefsEntity) {
        lock.withLock { localPrefs = entity }
    }

    override suspend fun commitVaultUpdate(meta: DeviceMetaEntity, manifest: VaultManifestEntity?) {
        lock.withLock {
            if (manifest != null) {
                this.manifest = manifest
            }
            this.deviceMeta = meta
        }
    }

    override suspend fun clearVaultStores() {
        lock.withLock {
            deviceMeta = null
            manifest = null
        }
    }
}

data class VaultSyncProgress(
    val done: Int,
    val total: Int,
    val entry: DriveFileEntry,
)

data class VaultSyncResult(
    val manifest: VaultManifest,
    val syncedCount: Int,
    val skippedLargeCount: Int,
    val removedCount: Int,
    val downloadedCount: Int,
)

/**
 * Encrypted offline read-only local vault repository with 100% behavioral parity with
 * `www/js/lib/localVault.js`:
 * - Room `device_meta` and `vault_manifest` never contain plaintext note names, bodies, tags, pins,
 *   or Google OAuth tokens.
 * - `configCipher`, `settingsCipher`, and encrypted `VaultManifest` are wrapped at rest via
 *   hardware-backed [BlobProtector].
 * - Cached note ciphertexts live under [blobDir] as opaque UUID filenames containing Drive's
 *   base64 ciphertext verbatim (sensitive notes remain double-encrypted).
 */
class LocalVaultRepository(
    private val store: VaultMetadataStore,
    private val blobDir: File,
    private val blobProtector: BlobProtector,
    private val crypto: VaultCrypto,
    private val clock: () -> Long = System::currentTimeMillis,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) {

    suspend fun getTrustedDeviceMeta(): TrustedDeviceMeta? {
        val raw = store.getDeviceMeta() ?: return null
        val configCipher = blobProtector.unwrap(raw.wrappedConfigCipher)
        val settingsCipher = raw.wrappedSettingsCipher?.let { blobProtector.unwrap(it) }
        return raw.toDomain(configCipher = configCipher, settingsCipher = settingsCipher)
    }

    suspend fun isDeviceTrustedFor(email: String): Boolean {
        if (email.isBlank()) return false
        val meta = runCatching { getTrustedDeviceMeta() }.getOrNull() ?: return false
        return meta.configCipher.isNotBlank() && sameEmail(meta.accountEmail, email)
    }

    /**
     * Permanently wipes this device's offline vault: clears Room metadata & manifest stores,
     * deletes every cached blob file in [blobDir], and destroys Android Keystore wrapping keys.
     */
    suspend fun forgetDevice() {
        var firstError: Throwable? = null

        runCatching { store.clearVaultStores() }
            .onFailure { firstError = firstError ?: it }

        runCatching { clearBlobDir() }
            .onFailure { firstError = firstError ?: it }

        runCatching { blobProtector.destroyAllKeys() }
            .onFailure { firstError = firstError ?: it }

        if (firstError != null) {
            throw firstError!!
        }
    }

    /**
     * Records a failed offline Master Password attempt.
     * Automatically wipes the local vault via [forgetDevice] once [MAX_FAILED_MASTER_ATTEMPTS] is reached.
     *
     * @return `(attempts, wiped)`
     */
    suspend fun recordFailedMasterAttempt(): Pair<Int, Boolean> {
        val raw = store.getDeviceMeta() ?: return 0 to false
        val attempts = raw.failedMasterAttempts.coerceAtLeast(0) + 1
        if (attempts >= MAX_FAILED_MASTER_ATTEMPTS) {
            forgetDevice()
            return attempts to true
        }
        store.saveDeviceMeta(
            raw.copy(
                failedMasterAttempts = attempts,
                updatedAt = clock(),
            ),
        )
        return attempts to false
    }

    suspend fun resetFailedMasterAttempts() {
        val raw = store.getDeviceMeta() ?: return
        if (raw.failedMasterAttempts == 0) return
        store.saveDeviceMeta(
            raw.copy(
                failedMasterAttempts = 0,
                updatedAt = clock(),
            ),
        )
    }

    /**
     * Records a failed offline TOTP attempt.
     *
     * @return `(attempts, lockedOut)` where `lockedOut` is true at [MAX_FAILED_TOTP_ATTEMPTS].
     */
    suspend fun recordFailedTotpAttempt(): Pair<Int, Boolean> {
        val raw = store.getDeviceMeta() ?: return 0 to false
        val attempts = raw.failedTotpAttempts.coerceAtLeast(0) + 1
        store.saveDeviceMeta(
            raw.copy(
                failedTotpAttempts = attempts,
                updatedAt = clock(),
            ),
        )
        return attempts to (attempts >= MAX_FAILED_TOTP_ATTEMPTS)
    }

    suspend fun resetFailedTotpAttempts() {
        val raw = store.getDeviceMeta() ?: return
        if (raw.failedTotpAttempts == 0) return
        store.saveDeviceMeta(
            raw.copy(
                failedTotpAttempts = 0,
                updatedAt = clock(),
            ),
        )
    }

    suspend fun saveTrustedConfigAndSettings(
        accountEmail: String,
        username: String,
        fullName: String,
        configCipher: String,
        settingsCipher: String? = null,
        ttlDays: Int? = null,
        maxFileMb: Int? = null,
        deviceEpoch: Int? = null,
        totpEnabled: Boolean? = null,
        lastSyncAt: Long? = null,
    ): TrustedDeviceMeta {
        val now = clock()
        val existingSameAccount = store.getDeviceMeta()
            ?.takeIf { sameEmail(it.accountEmail, accountEmail) }
        val existingUnwrappedSettings = if (existingSameAccount != null && settingsCipher == null) {
            runCatching {
                existingSameAccount.wrappedSettingsCipher?.let { blobProtector.unwrap(it) }
            }.getOrNull()
        } else {
            null
        }

        val resolvedSettingsCipher = settingsCipher ?: existingUnwrappedSettings
        val resolvedTtlDays = when {
            ttlDays != null && ttlDays >= 0 -> ttlDays
            existingSameAccount != null && existingSameAccount.ttlDays >= 0 -> existingSameAccount.ttlDays
            else -> DEFAULT_OFFLINE_TTL_DAYS
        }
        val resolvedMaxFileMb = when {
            maxFileMb != null && maxFileMb >= 0 -> maxFileMb
            existingSameAccount != null && existingSameAccount.maxFileMb >= 0 -> existingSameAccount.maxFileMb
            else -> DEFAULT_OFFLINE_MAX_FILE_MB
        }
        val resolvedDeviceEpoch = when {
            deviceEpoch != null && deviceEpoch >= 0 -> deviceEpoch
            existingSameAccount != null && existingSameAccount.deviceEpoch >= 0 -> existingSameAccount.deviceEpoch
            else -> 0
        }
        val resolvedLastSyncAt = when {
            lastSyncAt != null -> lastSyncAt
            existingSameAccount != null -> existingSameAccount.lastSyncAt
            else -> now
        }
        val resolvedTotpHint = totpEnabled ?: (existingSameAccount?.totpEnabledHint == true)

        val entity = DeviceMetaEntity(
            id = PRIMARY_ROW_ID,
            schemaVersion = 1,
            accountEmail = accountEmail,
            username = username,
            fullName = fullName,
            lastSyncAt = resolvedLastSyncAt,
            ttlDays = resolvedTtlDays,
            maxFileMb = resolvedMaxFileMb,
            deviceEpoch = resolvedDeviceEpoch,
            failedMasterAttempts = existingSameAccount?.failedMasterAttempts ?: 0,
            failedTotpAttempts = existingSameAccount?.failedTotpAttempts ?: 0,
            totpEnabledHint = resolvedTotpHint,
            wrappedConfigCipher = blobProtector.wrap(configCipher),
            wrappedSettingsCipher = resolvedSettingsCipher?.let { blobProtector.wrap(it) },
            biometricWrappedFilePassword = existingSameAccount?.biometricWrappedFilePassword,
            biometricIv = existingSameAccount?.biometricIv,
            updatedAt = now,
        )
        store.saveDeviceMeta(entity)
        return entity.toDomain(configCipher = configCipher, settingsCipher = resolvedSettingsCipher)
    }

    suspend fun saveBiometricWrappedFilePassword(wrappedB64: String, ivB64: String): Boolean {
        val raw = store.getDeviceMeta() ?: return false
        store.saveDeviceMeta(
            raw.copy(
                biometricWrappedFilePassword = wrappedB64,
                biometricIv = ivB64,
                updatedAt = clock(),
            ),
        )
        return true
    }

    suspend fun clearBiometricWrappedFilePassword(): Boolean {
        val raw = store.getDeviceMeta() ?: return false
        store.saveDeviceMeta(
            raw.copy(
                biometricWrappedFilePassword = null,
                biometricIv = null,
                updatedAt = clock(),
            ),
        )
        return true
    }

    suspend fun readDecryptedManifest(filePassword: CharArray): VaultManifest? {
        val entity = store.getManifest() ?: return null
        val cipherText = blobProtector.unwrap(entity.wrappedManifestCipher)
        val plain = crypto.decryptData(cipherText, filePassword)
        val decoded = VaultJson.decodeFromString(VaultManifest.serializer(), plain)
        return decoded.copy(schemaVersion = 1)
    }

    suspend fun writeEncryptedManifest(
        manifest: VaultManifest,
        filePassword: CharArray,
    ): VaultManifest {
        val normalized = manifest.copy(schemaVersion = 1)
        val entity = buildManifestEntity(normalized, filePassword, clock())
        store.saveManifest(entity)
        return normalized
    }

    suspend fun readCachedEntryCipher(localKey: String): String? = withContext(ioDispatcher) {
        if (!isValidLocalKey(localKey)) return@withContext null
        val file = File(blobDir, localKey)
        if (!file.isFile) return@withContext null
        file.readText(Charsets.UTF_8)
    }

    suspend fun syncVaultFromDrive(
        filePassword: CharArray,
        configCipher: String,
        settingsCipher: String? = null,
        settingsJson: SettingsJson? = null,
        accountEmail: String,
        username: String,
        fullName: String,
        entriesList: List<DriveFileEntry>,
        downloadFn: suspend (fileId: String, entry: DriveFileEntry) -> String,
        onProgress: ((VaultSyncProgress) -> Unit)? = null,
        totpEnabled: Boolean? = null,
        maxFileBytes: Long? = null,
    ): VaultSyncResult {
        val existingRaw = store.getDeviceMeta()
        val switchedAccount = existingRaw != null &&
            existingRaw.accountEmail.isNotBlank() &&
            accountEmail.isNotBlank() &&
            !sameEmail(existingRaw.accountEmail, accountEmail)
        if (switchedAccount) {
            forgetDevice()
        }

        val effectiveMaxBytes = resolveEffectiveMaxFileBytes(
            maxFileBytes = maxFileBytes,
            settingsJson = settingsJson,
            fallbackMaxFileMb = if (!switchedAccount) existingRaw?.maxFileMb else null,
        )

        val prevManifest = if (!switchedAccount) {
            runCatching { readDecryptedManifest(filePassword) }.getOrNull()
        } else {
            null
        }
        val prevById = prevManifest?.entries?.associateBy { it.id }.orEmpty()

        ensureBlobDirExists()
        val existingKeys = listBlobKeys()
        val newEntries = ArrayList<DriveFileEntry>(entriesList.size)
        val keptLocalKeys = HashSet<String>()
        val currentIds = HashSet<String>(entriesList.size)

        var syncedCount = 0
        var skippedLargeCount = 0
        var downloadedCount = 0

        for (index in entriesList.indices) {
            val raw = entriesList[index]
            currentIds.add(raw.id)

            val normalized = DriveFileEntry(
                id = raw.id,
                name = raw.name,
                mimeType = raw.mimeType.ifBlank { "text/plain" },
                appProperties = raw.appProperties,
                modifiedTime = raw.modifiedTime,
                size = raw.size,
                md5Checksum = raw.md5Checksum,
            )

            if (exceedsSizeLimit(normalized.size, effectiveMaxBytes)) {
                skippedLargeCount++
                val skipped = normalized.copy(
                    cached = false,
                    skipReason = SKIP_REASON_TOO_LARGE,
                    localKey = null,
                )
                newEntries.add(skipped)
                onProgress?.invoke(VaultSyncProgress(done = index + 1, total = entriesList.size, entry = skipped))
                continue
            }

            val prev = prevById[normalized.id]
            val prevKey = prev?.localKey
            if (prev != null && prevKey != null && isCacheEntryUnchanged(prev, normalized) && prevKey in existingKeys) {
                keptLocalKeys.add(prevKey)
                syncedCount++
                val reused = normalized.copy(
                    cached = true,
                    skipReason = null,
                    localKey = prevKey,
                )
                newEntries.add(reused)
                onProgress?.invoke(VaultSyncProgress(done = index + 1, total = entriesList.size, entry = reused))
                continue
            }

            val cipher = downloadFn(normalized.id, raw)
            val cipherBytes = cipher.toByteArray(Charsets.UTF_8).size.toLong()

            if (effectiveMaxBytes != Long.MAX_VALUE && cipherBytes > effectiveMaxBytes) {
                skippedLargeCount++
                val skipped = normalized.copy(
                    size = normalized.size ?: cipherBytes,
                    cached = false,
                    skipReason = SKIP_REASON_TOO_LARGE,
                    localKey = null,
                )
                newEntries.add(skipped)
                onProgress?.invoke(VaultSyncProgress(done = index + 1, total = entriesList.size, entry = skipped))
                continue
            }

            // Write under a fresh opaque UUID before committing the new manifest so an
            // interrupted sync never corrupts blobs referenced by the previous manifest.
            val localKey = generateLocalKey()
            writeBlobFile(localKey, cipher)
            keptLocalKeys.add(localKey)
            syncedCount++
            downloadedCount++

            val cached = normalized.copy(
                size = normalized.size ?: cipherBytes,
                cached = true,
                skipReason = null,
                localKey = localKey,
            )
            newEntries.add(cached)
            onProgress?.invoke(VaultSyncProgress(done = index + 1, total = entriesList.size, entry = cached))
        }

        val now = clock()
        val resolvedTotp = resolveTotpEnabled(
            explicitVal = totpEnabled,
            settingsJson = settingsJson,
            fallback = !switchedAccount && existingRaw?.totpEnabledHint == true,
        )
        val ttlDays = if (settingsJson != null) {
            resolveTtlDays(settingsJson)
        } else if (!switchedAccount && existingRaw != null && existingRaw.ttlDays >= 0) {
            existingRaw.ttlDays
        } else {
            DEFAULT_OFFLINE_TTL_DAYS
        }
        val maxFileMb = if (settingsJson != null) {
            resolveMaxOfflineFileMb(settingsJson)
        } else if (!switchedAccount && existingRaw != null && existingRaw.maxFileMb >= 0) {
            existingRaw.maxFileMb
        } else {
            DEFAULT_OFFLINE_MAX_FILE_MB
        }
        val deviceEpoch = if (settingsJson != null) {
            (settingsJson.device_epoch ?: 0).coerceAtLeast(0)
        } else if (!switchedAccount && existingRaw != null) {
            existingRaw.deviceEpoch.coerceAtLeast(0)
        } else {
            0
        }

        val manifest = VaultManifest(
            schemaVersion = 1,
            syncedAt = now,
            totpEnabled = resolvedTotp,
            entries = newEntries,
        )
        val manifestEntity = buildManifestEntity(manifest, filePassword, now)

        val metaEntity = DeviceMetaEntity(
            id = PRIMARY_ROW_ID,
            schemaVersion = 1,
            accountEmail = accountEmail,
            username = username,
            fullName = fullName,
            lastSyncAt = now,
            ttlDays = ttlDays,
            maxFileMb = maxFileMb,
            deviceEpoch = deviceEpoch,
            failedMasterAttempts = 0,
            failedTotpAttempts = 0,
            totpEnabledHint = resolvedTotp,
            wrappedConfigCipher = blobProtector.wrap(configCipher),
            wrappedSettingsCipher = settingsCipher?.let { blobProtector.wrap(it) },
            biometricWrappedFilePassword = if (!switchedAccount) existingRaw?.biometricWrappedFilePassword else null,
            biometricIv = if (!switchedAccount) existingRaw?.biometricIv else null,
            updatedAt = now,
        )

        // Commit metadata + manifest BEFORE deleting stale blobs for crash safety.
        store.commitVaultUpdate(meta = metaEntity, manifest = manifestEntity)

        val staleKeys = existingKeys.filter { it !in keptLocalKeys }
        deleteBlobFiles(staleKeys)

        val removedCount = prevById.keys.count { it !in currentIds }
        return VaultSyncResult(
            manifest = manifest,
            syncedCount = syncedCount,
            skippedLargeCount = skippedLargeCount,
            removedCount = removedCount,
            downloadedCount = downloadedCount,
        )
    }

    suspend fun cacheUpsertedNote(
        filePassword: CharArray,
        entry: DriveFileEntry,
        cipher: String,
        settingsJson: SettingsJson? = null,
        maxFileBytes: Long? = null,
    ): DriveFileEntry? {
        if (entry.id.isBlank()) return null
        val rawMeta = store.getDeviceMeta() ?: return null

        val now = clock()
        val manifest = readDecryptedManifest(filePassword) ?: VaultManifest(
            schemaVersion = 1,
            syncedAt = now,
            totpEnabled = rawMeta.totpEnabledHint,
            entries = emptyList(),
        )

        val effectiveMaxBytes = resolveEffectiveMaxFileBytes(
            maxFileBytes = maxFileBytes,
            settingsJson = settingsJson,
            fallbackMaxFileMb = rawMeta.maxFileMb,
        )
        val cipherBytes = cipher.toByteArray(Charsets.UTF_8).size.toLong()
        val size = entry.size ?: cipherBytes
        val tooLarge = exceedsSizeLimit(entry.size, effectiveMaxBytes) ||
            (effectiveMaxBytes != Long.MAX_VALUE && cipherBytes > effectiveMaxBytes)

        val existingIndex = manifest.entries.indexOfFirst { it.id == entry.id }
        val existing = manifest.entries.getOrNull(existingIndex)
        val oldLocalKey = existing?.localKey
        val newLocalKey = if (tooLarge) null else generateLocalKey()

        if (!tooLarge && newLocalKey != null) {
            ensureBlobDirExists()
            writeBlobFile(newLocalKey, cipher)
        }

        val updatedEntry = DriveFileEntry(
            id = entry.id,
            name = entry.name.ifEmpty { existing?.name.orEmpty() },
            mimeType = entry.mimeType.ifBlank { existing?.mimeType ?: "text/plain" },
            appProperties = if (entry.appProperties.isNotEmpty()) {
                entry.appProperties
            } else {
                existing?.appProperties.orEmpty()
            },
            modifiedTime = entry.modifiedTime ?: Instant.ofEpochMilli(now).toString(),
            size = size,
            md5Checksum = entry.md5Checksum,
            cached = !tooLarge,
            skipReason = if (tooLarge) SKIP_REASON_TOO_LARGE else null,
            localKey = newLocalKey,
        )

        val nextEntries = manifest.entries.toMutableList()
        if (existingIndex >= 0) {
            nextEntries[existingIndex] = updatedEntry
        } else {
            nextEntries.add(updatedEntry)
        }

        val nextManifest = manifest.copy(
            schemaVersion = 1,
            syncedAt = now,
            entries = nextEntries,
        )
        val manifestEntity = buildManifestEntity(nextManifest, filePassword, now)
        val nextMeta = rawMeta.copy(lastSyncAt = now, updatedAt = now)
        store.commitVaultUpdate(meta = nextMeta, manifest = manifestEntity)

        if (oldLocalKey != null && oldLocalKey != newLocalKey) {
            deleteBlobFiles(listOf(oldLocalKey))
        }

        return updatedEntry
    }

    suspend fun cacheRenamedNote(
        filePassword: CharArray,
        id: String,
        newName: String,
    ): DriveFileEntry? {
        if (id.isBlank()) return null
        val rawMeta = store.getDeviceMeta() ?: return null
        val manifest = readDecryptedManifest(filePassword) ?: return null

        val idx = manifest.entries.indexOfFirst { it.id == id }
        if (idx < 0) return null

        val now = clock()
        val updatedEntry = manifest.entries[idx].copy(name = newName)
        val nextEntries = manifest.entries.toMutableList().apply {
            this[idx] = updatedEntry
        }
        val nextManifest = manifest.copy(
            schemaVersion = 1,
            syncedAt = now,
            entries = nextEntries,
        )
        val manifestEntity = buildManifestEntity(nextManifest, filePassword, now)
        val nextMeta = rawMeta.copy(lastSyncAt = now, updatedAt = now)
        store.commitVaultUpdate(meta = nextMeta, manifest = manifestEntity)
        return updatedEntry
    }

    suspend fun cacheDeletedNote(
        filePassword: CharArray,
        id: String,
    ): Boolean {
        if (id.isBlank()) return false
        val rawMeta = store.getDeviceMeta() ?: return false
        val manifest = readDecryptedManifest(filePassword) ?: return false

        val idx = manifest.entries.indexOfFirst { it.id == id }
        if (idx < 0) return false

        val removedLocalKey = manifest.entries[idx].localKey
        val now = clock()
        val nextEntries = manifest.entries.filterNot { it.id == id }
        val nextManifest = manifest.copy(
            schemaVersion = 1,
            syncedAt = now,
            entries = nextEntries,
        )
        val manifestEntity = buildManifestEntity(nextManifest, filePassword, now)
        val nextMeta = rawMeta.copy(lastSyncAt = now, updatedAt = now)
        store.commitVaultUpdate(meta = nextMeta, manifest = manifestEntity)

        if (removedLocalKey != null) {
            deleteBlobFiles(listOf(removedLocalKey))
        }
        return true
    }

    suspend fun cacheUpdatedSettings(
        filePassword: CharArray? = null,
        settingsCipher: String? = null,
        settingsJson: SettingsJson? = null,
        totpEnabled: Boolean? = null,
    ): TrustedDeviceMeta? {
        val rawMeta = store.getDeviceMeta() ?: return null
        val now = clock()
        val ttlDays = if (settingsJson != null) resolveTtlDays(settingsJson) else rawMeta.ttlDays
        val maxFileMb = if (settingsJson != null) resolveMaxOfflineFileMb(settingsJson) else rawMeta.maxFileMb
        val deviceEpoch = settingsJson?.device_epoch?.coerceAtLeast(0) ?: rawMeta.deviceEpoch
        val resolvedTotp = resolveTotpEnabled(totpEnabled, settingsJson, rawMeta.totpEnabledHint)

        val manifestEntity = if (filePassword != null) {
            readDecryptedManifest(filePassword)?.let { manifest ->
                buildManifestEntity(
                    manifest = manifest.copy(
                        schemaVersion = 1,
                        syncedAt = now,
                        totpEnabled = resolvedTotp,
                    ),
                    filePassword = filePassword,
                    updatedAt = now,
                )
            }
        } else {
            null
        }

        val wrappedSettings = if (settingsCipher != null) {
            blobProtector.wrap(settingsCipher)
        } else {
            rawMeta.wrappedSettingsCipher
        }

        val nextMeta = rawMeta.copy(
            wrappedSettingsCipher = wrappedSettings,
            ttlDays = ttlDays,
            maxFileMb = maxFileMb,
            deviceEpoch = deviceEpoch,
            totpEnabledHint = resolvedTotp,
            lastSyncAt = now,
            updatedAt = now,
        )
        store.commitVaultUpdate(meta = nextMeta, manifest = manifestEntity)

        val unwrappedConfig = blobProtector.unwrap(nextMeta.wrappedConfigCipher)
        val unwrappedSettings = settingsCipher ?: nextMeta.wrappedSettingsCipher?.let { blobProtector.unwrap(it) }
        return nextMeta.toDomain(configCipher = unwrappedConfig, settingsCipher = unwrappedSettings)
    }

    suspend fun cacheUpdatedConfig(
        filePassword: CharArray? = null,
        configCipher: String? = null,
        settingsCipher: String? = null,
        settingsJson: SettingsJson? = null,
        totpEnabled: Boolean? = null,
    ): TrustedDeviceMeta? {
        val rawMeta = store.getDeviceMeta() ?: return null
        val now = clock()
        val ttlDays = if (settingsJson != null) resolveTtlDays(settingsJson) else rawMeta.ttlDays
        val maxFileMb = if (settingsJson != null) resolveMaxOfflineFileMb(settingsJson) else rawMeta.maxFileMb
        val deviceEpoch = settingsJson?.device_epoch?.coerceAtLeast(0) ?: rawMeta.deviceEpoch
        val resolvedTotp = resolveTotpEnabled(totpEnabled, settingsJson, rawMeta.totpEnabledHint)

        val manifestEntity = if (filePassword != null) {
            readDecryptedManifest(filePassword)?.let { manifest ->
                buildManifestEntity(
                    manifest = manifest.copy(
                        schemaVersion = 1,
                        syncedAt = now,
                        totpEnabled = resolvedTotp,
                    ),
                    filePassword = filePassword,
                    updatedAt = now,
                )
            }
        } else {
            null
        }

        val wrappedConfig = if (configCipher != null) {
            blobProtector.wrap(configCipher)
        } else {
            rawMeta.wrappedConfigCipher
        }
        val wrappedSettings = if (settingsCipher != null) {
            blobProtector.wrap(settingsCipher)
        } else {
            rawMeta.wrappedSettingsCipher
        }

        val nextMeta = rawMeta.copy(
            wrappedConfigCipher = wrappedConfig,
            wrappedSettingsCipher = wrappedSettings,
            ttlDays = ttlDays,
            maxFileMb = maxFileMb,
            deviceEpoch = deviceEpoch,
            totpEnabledHint = resolvedTotp,
            lastSyncAt = now,
            updatedAt = now,
        )
        store.commitVaultUpdate(meta = nextMeta, manifest = manifestEntity)

        val unwrappedConfig = configCipher ?: blobProtector.unwrap(nextMeta.wrappedConfigCipher)
        val unwrappedSettings = settingsCipher ?: nextMeta.wrappedSettingsCipher?.let { blobProtector.unwrap(it) }
        return nextMeta.toDomain(configCipher = unwrappedConfig, settingsCipher = unwrappedSettings)
    }

    suspend fun getCachedVaultStats(): CachedVaultStats {
        val rawMeta = store.getDeviceMeta()
        val (count, totalBytes) = withContext(ioDispatcher) {
            if (!blobDir.isDirectory) {
                0 to 0L
            } else {
                val files = blobDir.listFiles()?.filter { it.isFile && isValidLocalKey(it.name) }.orEmpty()
                files.size to files.sumOf { it.length() }
            }
        }
        return CachedVaultStats(
            trusted = rawMeta != null,
            lastSyncAt = rawMeta?.lastSyncAt,
            ttlDays = rawMeta?.ttlDays?.takeIf { it >= 0 } ?: DEFAULT_OFFLINE_TTL_DAYS,
            maxFileMb = rawMeta?.maxFileMb?.takeIf { it >= 0 } ?: DEFAULT_OFFLINE_MAX_FILE_MB,
            deviceEpoch = rawMeta?.deviceEpoch?.coerceAtLeast(0) ?: 0,
            cachedEntryCount = count,
            totalBytes = totalBytes,
        )
    }

    suspend fun getLocalSecurityPrefs(): LocalSecurityPrefs {
        val entity = store.getLocalPrefs()
        return LocalSecurityPrefs(
            requireMasterWithBiometrics = entity?.requireMasterWithBiometrics ?: false,
            blockOnRootTamper = entity?.blockOnRootTamper ?: false,
        )
    }

    suspend fun saveLocalSecurityPrefs(prefs: LocalSecurityPrefs) {
        store.saveLocalPrefs(
            LocalPrefsEntity(
                id = PRIMARY_ROW_ID,
                requireMasterWithBiometrics = prefs.requireMasterWithBiometrics,
                blockOnRootTamper = prefs.blockOnRootTamper,
            ),
        )
    }

    private fun buildManifestEntity(
        manifest: VaultManifest,
        filePassword: CharArray,
        updatedAt: Long,
    ): VaultManifestEntity {
        val serialized = VaultJson.encodeToString(VaultManifest.serializer(), manifest)
        val encrypted = crypto.encryptVerified(serialized, filePassword)
        val wrapped = blobProtector.wrap(encrypted)
        return VaultManifestEntity(
            id = PRIMARY_ROW_ID,
            wrappedManifestCipher = wrapped,
            updatedAt = updatedAt,
        )
    }

    private suspend fun ensureBlobDirExists() = withContext(ioDispatcher) {
        if (!blobDir.exists()) {
            blobDir.mkdirs()
        }
    }

    private suspend fun listBlobKeys(): Set<String> = withContext(ioDispatcher) {
        if (!blobDir.isDirectory) return@withContext emptySet()
        blobDir.listFiles()
            ?.asSequence()
            ?.filter { it.isFile && isValidLocalKey(it.name) }
            ?.map { it.name }
            ?.toSet()
            ?: emptySet()
    }

    private suspend fun writeBlobFile(localKey: String, cipher: String) = withContext(ioDispatcher) {
        require(isValidLocalKey(localKey)) { "Invalid opaque blob key format." }
        if (!blobDir.exists()) {
            blobDir.mkdirs()
        }
        File(blobDir, localKey).writeText(cipher, Charsets.UTF_8)
    }

    private suspend fun deleteBlobFiles(keys: Iterable<String>) = withContext(ioDispatcher) {
        if (!blobDir.isDirectory) return@withContext
        for (key in keys) {
            if (isValidLocalKey(key)) {
                File(blobDir, key).delete()
            }
        }
    }

    private suspend fun clearBlobDir() = withContext(ioDispatcher) {
        if (!blobDir.isDirectory) return@withContext
        blobDir.listFiles()?.forEach { child ->
            child.deleteRecursively()
        }
    }

    private fun DeviceMetaEntity.toDomain(
        configCipher: String,
        settingsCipher: String?,
    ): TrustedDeviceMeta = TrustedDeviceMeta(
        accountEmail = accountEmail,
        username = username,
        fullName = fullName,
        lastSyncAt = lastSyncAt,
        ttlDays = ttlDays.takeIf { it >= 0 } ?: DEFAULT_OFFLINE_TTL_DAYS,
        maxFileMb = maxFileMb.takeIf { it >= 0 } ?: DEFAULT_OFFLINE_MAX_FILE_MB,
        deviceEpoch = deviceEpoch.coerceAtLeast(0),
        failedMasterAttempts = failedMasterAttempts.coerceAtLeast(0),
        failedTotpAttempts = failedTotpAttempts.coerceAtLeast(0),
        totpEnabledHint = totpEnabledHint,
        configCipher = configCipher,
        settingsCipher = settingsCipher,
        biometricWrappedFilePassword = biometricWrappedFilePassword,
        biometricIv = biometricIv,
    )

    companion object {
        const val DEFAULT_OFFLINE_TTL_DAYS: Int = 30
        const val DEFAULT_OFFLINE_MAX_FILE_MB: Int = 25
        const val MAX_FAILED_MASTER_ATTEMPTS: Int = 10
        const val MAX_FAILED_TOTP_ATTEMPTS: Int = 5

        private const val MS_PER_DAY: Long = 24L * 60L * 60L * 1000L
        private const val BYTES_PER_MB: Long = 1024L * 1024L
        private const val SKIP_REASON_TOO_LARGE: String = "too_large"

        private val UUID_REGEX = Regex(
            "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
        )

        fun resolveTtlDays(settingsJson: SettingsJson?): Int {
            val ttl = settingsJson?.offline_cache_ttl_days
            return if (ttl != null && ttl >= 0) ttl else DEFAULT_OFFLINE_TTL_DAYS
        }

        fun resolveMaxOfflineFileMb(settingsJson: SettingsJson?): Int {
            val mb = settingsJson?.offline_max_file_mb
            return if (mb != null && mb >= 0) mb else DEFAULT_OFFLINE_MAX_FILE_MB
        }

        /**
         * Returns the maximum offline note size in bytes, or [Long.MAX_VALUE] when set to `0` (Unlimited).
         */
        fun resolveMaxOfflineFileBytes(settingsJson: SettingsJson?): Long {
            val mb = resolveMaxOfflineFileMb(settingsJson)
            return if (mb == 0) Long.MAX_VALUE else mb.toLong() * BYTES_PER_MB
        }

        fun isTrustedVaultExpired(
            meta: TrustedDeviceMeta?,
            nowMs: Long = System.currentTimeMillis(),
        ): Boolean {
            if (meta == null) return true
            val ttlDays = if (meta.ttlDays >= 0) meta.ttlDays else DEFAULT_OFFLINE_TTL_DAYS
            if (ttlDays == 0) return false
            if (meta.lastSyncAt <= 0L) return true
            return (nowMs - meta.lastSyncAt) > ttlDays.toLong() * MS_PER_DAY
        }

        /**
         * Returns true if Drive's remote `device_epoch` is strictly greater than this device's cached
         * `deviceEpoch`, indicating that another session revoked all trusted offline devices.
         */
        fun isDeviceEpochRevoked(
            meta: TrustedDeviceMeta?,
            driveSettings: SettingsJson?,
        ): Boolean {
            val driveEpoch = driveSettings?.device_epoch ?: 0
            val localEpoch = meta?.deviceEpoch ?: 0
            return driveEpoch > localEpoch
        }

        internal fun isValidLocalKey(key: String): Boolean = UUID_REGEX.matches(key)

        private fun generateLocalKey(): String = UUID.randomUUID().toString()

        private fun sameEmail(a: String?, b: String?): Boolean {
            val normA = a?.trim()?.lowercase().orEmpty()
            val normB = b?.trim()?.lowercase().orEmpty()
            return normA.isNotEmpty() && normA == normB
        }

        private fun resolveEffectiveMaxFileBytes(
            maxFileBytes: Long?,
            settingsJson: SettingsJson?,
            fallbackMaxFileMb: Int?,
        ): Long {
            if (maxFileBytes != null && maxFileBytes >= 0L) {
                return if (maxFileBytes == 0L) Long.MAX_VALUE else maxFileBytes
            }
            if (settingsJson != null) {
                return resolveMaxOfflineFileBytes(settingsJson)
            }
            if (fallbackMaxFileMb != null && fallbackMaxFileMb >= 0) {
                return if (fallbackMaxFileMb == 0) Long.MAX_VALUE else fallbackMaxFileMb.toLong() * BYTES_PER_MB
            }
            return DEFAULT_OFFLINE_MAX_FILE_MB.toLong() * BYTES_PER_MB
        }

        private fun exceedsSizeLimit(sizeVal: Long?, maxFileBytes: Long): Boolean {
            if (maxFileBytes == Long.MAX_VALUE) return false
            if (sizeVal == null) return false
            return sizeVal > maxFileBytes
        }

        private fun resolveTotpEnabled(
            explicitVal: Boolean?,
            settingsJson: SettingsJson?,
            fallback: Boolean,
        ): Boolean {
            if (explicitVal != null) return explicitVal
            if (settingsJson?.totp != null) return settingsJson.totp.enabled
            return fallback
        }

        private fun isCacheEntryUnchanged(prev: DriveFileEntry, curr: DriveFileEntry): Boolean {
            if (!prev.cached || prev.localKey.isNullOrEmpty()) return false
            if (prev.id != curr.id) return false
            val hasMd5 = !curr.md5Checksum.isNullOrEmpty() && !prev.md5Checksum.isNullOrEmpty()
            val hasMod = !curr.modifiedTime.isNullOrEmpty() && !prev.modifiedTime.isNullOrEmpty()
            if (!hasMd5 && !hasMod) return false
            if (hasMd5 && curr.md5Checksum != prev.md5Checksum) return false
            if (hasMod && curr.modifiedTime != prev.modifiedTime) return false
            if (curr.size != null && prev.size != null && curr.size != prev.size) return false
            return true
        }
    }
}
