package com.ddastoor.enotesmgr.data.local

import androidx.room.withTransaction
import com.ddastoor.enotesmgr.core.crypto.VaultCrypto
import com.ddastoor.enotesmgr.data.drive.DriveApiException
import com.ddastoor.enotesmgr.data.model.CachedVaultStats
import com.ddastoor.enotesmgr.data.model.DeviceRevocationResult
import com.ddastoor.enotesmgr.data.model.DriveFileEntry
import com.ddastoor.enotesmgr.data.model.EditDraftRecord
import com.ddastoor.enotesmgr.data.model.LocalSecurityPrefs
import com.ddastoor.enotesmgr.data.model.LockoutStateRecord
import com.ddastoor.enotesmgr.data.model.OfflineOutboxOp
import com.ddastoor.enotesmgr.data.model.SettingsJson
import com.ddastoor.enotesmgr.data.model.SyncProgress
import com.ddastoor.enotesmgr.data.model.TrustedAccountSummary
import com.ddastoor.enotesmgr.data.model.TrustedDeviceMeta
import com.ddastoor.enotesmgr.data.model.VaultJson
import com.ddastoor.enotesmgr.data.model.VaultManifest
import com.ddastoor.enotesmgr.data.model.VaultUnlockMode
import com.ddastoor.enotesmgr.security.BlobProtector
import com.ddastoor.enotesmgr.security.ScreenProtectionPolicy
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.serializer
import java.io.EOFException
import java.io.File
import java.io.IOException
import java.io.InterruptedIOException
import java.net.ConnectException
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.time.Instant
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLException

/**
 * Abstraction over Room storage so [LocalVaultRepository] can run with [RoomVaultMetadataStore]
 * on Android and [InMemoryVaultMetadataStore] in fast JVM unit tests.
 */
interface VaultMetadataStore {
    suspend fun getDeviceMeta(): DeviceMetaEntity?
    suspend fun getDeviceMeta(accountKey: String): DeviceMetaEntity? =
        if (accountKey == PRIMARY_ROW_ID) getDeviceMeta() else null

    suspend fun getAllDeviceMeta(): List<DeviceMetaEntity> =
        listOfNotNull(getDeviceMeta())

    suspend fun saveDeviceMeta(entity: DeviceMetaEntity)
    suspend fun deleteDeviceMeta(accountKey: String) {
        if (accountKey == PRIMARY_ROW_ID) clearDeviceMeta()
    }

    suspend fun clearDeviceMeta()

    suspend fun getManifest(): VaultManifestEntity?
    suspend fun getManifest(accountKey: String): VaultManifestEntity? =
        if (accountKey == PRIMARY_ROW_ID) getManifest() else null

    suspend fun saveManifest(entity: VaultManifestEntity)
    suspend fun deleteManifest(accountKey: String) {
        if (accountKey == PRIMARY_ROW_ID) clearManifest()
    }

    suspend fun clearManifest()

    suspend fun getLocalPrefs(): LocalPrefsEntity?
    suspend fun saveLocalPrefs(entity: LocalPrefsEntity)
    suspend fun getPref(id: String): LocalPrefsEntity? =
        if (id == PRIMARY_ROW_ID) getLocalPrefs() else null

    suspend fun savePref(entity: LocalPrefsEntity) {
        saveLocalPrefs(entity)
    }

    suspend fun deletePref(id: String) {}
    suspend fun getAllPrefs(): List<LocalPrefsEntity> = listOfNotNull(getLocalPrefs())

    suspend fun commitVaultUpdate(meta: DeviceMetaEntity, manifest: VaultManifestEntity?)
    suspend fun clearVaultStores()

    suspend fun clearAccountStores(
        accountKey: String,
        preserveOverrideAuth: Boolean = false,
    ) {
        clearVaultStores()
    }

    suspend fun clearAllAccountStores(clearLockout: Boolean = false) {
        clearVaultStores()
    }

    suspend fun getOutboxOps(accountKey: String): List<OfflineOutboxEntity> = emptyList()
    suspend fun countOutboxOps(accountKey: String): Int = getOutboxOps(accountKey).size
    suspend fun saveOutboxOp(entity: OfflineOutboxEntity) {}
    suspend fun deleteOutboxOp(opId: String) {}
    suspend fun clearOutboxOps(accountKey: String): Int = 0

    suspend fun getLockoutState(accountKey: String): LockoutStateEntity? = null
    suspend fun saveLockoutState(entity: LockoutStateEntity) {}
    suspend fun deleteLockoutState(accountKey: String) {}
    suspend fun clearAllLockoutStates() {}

    suspend fun getEditDraft(draftKey: String): EditDraftEntity? = null
    suspend fun getEditDraftsForAccount(accountKey: String): List<EditDraftEntity> = emptyList()
    suspend fun saveEditDraft(entity: EditDraftEntity) {}
    suspend fun deleteEditDraft(draftKey: String) {}
    suspend fun clearEditDrafts(accountKey: String): Int = 0

    suspend fun getExpirySchedule(): List<ExpiryScheduleEntity> = emptyList()
    suspend fun replaceExpirySchedule(entries: List<ExpiryScheduleEntity>) {}
    suspend fun clearExpirySchedule() {}

    suspend fun getPasskeysCache(accountKey: String): PasskeysCacheEntity? = null
    suspend fun savePasskeysCache(entity: PasskeysCacheEntity) {}
    suspend fun deletePasskeysCache(accountKey: String) {}
    suspend fun clearAllPasskeysCache() {}
}

class RoomVaultMetadataStore(
    private val database: LocalVaultDatabase,
) : VaultMetadataStore {
    private val deviceMetaDao = database.deviceMetaDao()
    private val manifestDao = database.vaultManifestDao()
    private val localPrefsDao = database.localPrefsDao()
    private val outboxDao = database.offlineOutboxDao()
    private val lockoutDao = database.lockoutStateDao()
    private val editDraftDao = database.editDraftDao()
    private val expiryScheduleDao = database.expiryScheduleDao()
    private val passkeysCacheDao = database.passkeysCacheDao()

    override suspend fun getDeviceMeta(): DeviceMetaEntity? = deviceMetaDao.getPrimary()

    override suspend fun getDeviceMeta(accountKey: String): DeviceMetaEntity? =
        deviceMetaDao.getById(accountKey)

    override suspend fun getAllDeviceMeta(): List<DeviceMetaEntity> = deviceMetaDao.getAll()

    override suspend fun saveDeviceMeta(entity: DeviceMetaEntity) = deviceMetaDao.upsert(entity)

    override suspend fun deleteDeviceMeta(accountKey: String) = deviceMetaDao.deleteById(accountKey)

    override suspend fun clearDeviceMeta() = deviceMetaDao.clear()

    override suspend fun getManifest(): VaultManifestEntity? = manifestDao.getPrimary()

    override suspend fun getManifest(accountKey: String): VaultManifestEntity? =
        manifestDao.getById(accountKey)

    override suspend fun saveManifest(entity: VaultManifestEntity) = manifestDao.upsert(entity)

    override suspend fun deleteManifest(accountKey: String) = manifestDao.deleteById(accountKey)

    override suspend fun clearManifest() = manifestDao.clear()

    override suspend fun getLocalPrefs(): LocalPrefsEntity? = localPrefsDao.getPrimary()

    override suspend fun saveLocalPrefs(entity: LocalPrefsEntity) = localPrefsDao.upsert(entity)

    override suspend fun getPref(id: String): LocalPrefsEntity? = localPrefsDao.getById(id)

    override suspend fun savePref(entity: LocalPrefsEntity) = localPrefsDao.upsert(entity)

    override suspend fun deletePref(id: String) = localPrefsDao.deleteById(id)

    override suspend fun getAllPrefs(): List<LocalPrefsEntity> = localPrefsDao.getAll()

    override suspend fun commitVaultUpdate(meta: DeviceMetaEntity, manifest: VaultManifestEntity?) {
        database.withTransaction {
            if (manifest != null) {
                manifestDao.upsert(manifest)
            }
            deviceMetaDao.upsert(meta)
        }
    }

    override suspend fun clearVaultStores() {
        clearAccountStores(PRIMARY_ROW_ID, preserveOverrideAuth = false)
    }

    override suspend fun clearAccountStores(
        accountKey: String,
        preserveOverrideAuth: Boolean,
    ) {
        database.withTransaction {
            val email = deviceMetaDao.getById(accountKey)?.accountEmail?.trim()?.lowercase().orEmpty()
            deviceMetaDao.deleteById(accountKey)
            manifestDao.deleteById(accountKey)
            outboxDao.deleteByAccount(accountKey)
            editDraftDao.deleteByAccount(accountKey)
            passkeysCacheDao.deletePasskeysCache(accountKey)
            localPrefsDao.deleteById("${LocalVaultRepository.PREF_DURESS_CIPHER_PREFIX}$accountKey")
            if (!preserveOverrideAuth) {
                localPrefsDao.deleteById("${LocalVaultRepository.PREF_OVERRIDE_AUTH_PREFIX}$accountKey")
                if (email.isNotEmpty()) {
                    localPrefsDao.deleteById("${LocalVaultRepository.PREF_OVERRIDE_AUTH_PREFIX}email:$email")
                }
            }
            // Intentionally preserves `lockout_state`, `browser_device_id`, and `primary` security prefs.
        }
    }

    override suspend fun clearAllAccountStores(clearLockout: Boolean) {
        database.withTransaction {
            deviceMetaDao.clear()
            manifestDao.clear()
            outboxDao.clear()
            editDraftDao.clear()
            expiryScheduleDao.clear()
            passkeysCacheDao.clearAllPasskeysCache()
            val prefs = localPrefsDao.getAll()
            for (pref in prefs) {
                if (
                    pref.id == LocalVaultRepository.PREF_BROWSER_DEVICE_ID ||
                    pref.id == LocalVaultRepository.PREF_ACTIVE_ACCOUNT_KEY ||
                    pref.id.startsWith(LocalVaultRepository.PREF_OVERRIDE_AUTH_PREFIX) ||
                    pref.id.startsWith(LocalVaultRepository.PREF_DURESS_CIPHER_PREFIX) ||
                    (clearLockout && pref.id.startsWith(LocalVaultRepository.PREF_LOCKOUT_RECORD_PREFIX))
                ) {
                    localPrefsDao.deleteById(pref.id)
                }
            }
            if (clearLockout) {
                lockoutDao.clear()
            }
        }
    }

    override suspend fun getOutboxOps(accountKey: String): List<OfflineOutboxEntity> =
        outboxDao.getByAccount(accountKey)

    override suspend fun countOutboxOps(accountKey: String): Int =
        outboxDao.countByAccount(accountKey)

    override suspend fun saveOutboxOp(entity: OfflineOutboxEntity) = outboxDao.upsert(entity)

    override suspend fun deleteOutboxOp(opId: String) = outboxDao.deleteById(opId)

    override suspend fun clearOutboxOps(accountKey: String): Int {
        val count = outboxDao.countByAccount(accountKey)
        outboxDao.deleteByAccount(accountKey)
        return count
    }

    override suspend fun getLockoutState(accountKey: String): LockoutStateEntity? =
        lockoutDao.getByAccount(accountKey)

    override suspend fun saveLockoutState(entity: LockoutStateEntity) = lockoutDao.upsert(entity)

    override suspend fun deleteLockoutState(accountKey: String) = lockoutDao.deleteByAccount(accountKey)

    override suspend fun clearAllLockoutStates() = lockoutDao.clear()

    override suspend fun getEditDraft(draftKey: String): EditDraftEntity? =
        editDraftDao.getByKey(draftKey)

    override suspend fun getEditDraftsForAccount(accountKey: String): List<EditDraftEntity> =
        editDraftDao.getByAccount(accountKey)

    override suspend fun saveEditDraft(entity: EditDraftEntity) = editDraftDao.upsert(entity)

    override suspend fun deleteEditDraft(draftKey: String) = editDraftDao.deleteByKey(draftKey)

    override suspend fun clearEditDrafts(accountKey: String): Int {
        val count = editDraftDao.getByAccount(accountKey).size
        editDraftDao.deleteByAccount(accountKey)
        return count
    }

    override suspend fun getExpirySchedule(): List<ExpiryScheduleEntity> =
        expiryScheduleDao.getAll()

    override suspend fun replaceExpirySchedule(entries: List<ExpiryScheduleEntity>) =
        expiryScheduleDao.replaceAll(entries)

    override suspend fun clearExpirySchedule() = expiryScheduleDao.clear()

    override suspend fun getPasskeysCache(accountKey: String): PasskeysCacheEntity? =
        passkeysCacheDao.getPasskeysCache(accountKey)

    override suspend fun savePasskeysCache(entity: PasskeysCacheEntity) =
        passkeysCacheDao.upsertPasskeysCache(entity)

    override suspend fun deletePasskeysCache(accountKey: String) =
        passkeysCacheDao.deletePasskeysCache(accountKey)

    override suspend fun clearAllPasskeysCache() = passkeysCacheDao.clearAllPasskeysCache()
}

class InMemoryVaultMetadataStore : VaultMetadataStore {
    private val lock = Mutex()
    private val deviceMetas = LinkedHashMap<String, DeviceMetaEntity>()
    private val manifests = LinkedHashMap<String, VaultManifestEntity>()
    private val prefs = LinkedHashMap<String, LocalPrefsEntity>()
    private val outboxOps = LinkedHashMap<String, OfflineOutboxEntity>()
    private val lockoutStates = LinkedHashMap<String, LockoutStateEntity>()
    private val editDrafts = LinkedHashMap<String, EditDraftEntity>()
    private val expirySchedule = LinkedHashMap<Long, ExpiryScheduleEntity>()
    private val passkeysCaches = LinkedHashMap<String, PasskeysCacheEntity>()

    override suspend fun getDeviceMeta(): DeviceMetaEntity? =
        lock.withLock { deviceMetas[PRIMARY_ROW_ID] }

    override suspend fun getDeviceMeta(accountKey: String): DeviceMetaEntity? =
        lock.withLock { deviceMetas[accountKey] }

    override suspend fun getAllDeviceMeta(): List<DeviceMetaEntity> =
        lock.withLock { deviceMetas.values.toList() }

    override suspend fun saveDeviceMeta(entity: DeviceMetaEntity) {
        lock.withLock { deviceMetas[entity.id] = entity }
    }

    override suspend fun deleteDeviceMeta(accountKey: String) {
        lock.withLock { deviceMetas.remove(accountKey) }
    }

    override suspend fun clearDeviceMeta() {
        lock.withLock { deviceMetas.clear() }
    }

    override suspend fun getManifest(): VaultManifestEntity? =
        lock.withLock { manifests[PRIMARY_ROW_ID] }

    override suspend fun getManifest(accountKey: String): VaultManifestEntity? =
        lock.withLock { manifests[accountKey] }

    override suspend fun saveManifest(entity: VaultManifestEntity) {
        lock.withLock { manifests[entity.id] = entity }
    }

    override suspend fun deleteManifest(accountKey: String) {
        lock.withLock { manifests.remove(accountKey) }
    }

    override suspend fun clearManifest() {
        lock.withLock { manifests.clear() }
    }

    override suspend fun getLocalPrefs(): LocalPrefsEntity? =
        lock.withLock { prefs[PRIMARY_ROW_ID] }

    override suspend fun saveLocalPrefs(entity: LocalPrefsEntity) {
        lock.withLock { prefs[entity.id] = entity }
    }

    override suspend fun getPref(id: String): LocalPrefsEntity? =
        lock.withLock { prefs[id] }

    override suspend fun savePref(entity: LocalPrefsEntity) {
        lock.withLock { prefs[entity.id] = entity }
    }

    override suspend fun deletePref(id: String) {
        lock.withLock { prefs.remove(id) }
    }

    override suspend fun getAllPrefs(): List<LocalPrefsEntity> =
        lock.withLock { prefs.values.toList() }

    override suspend fun commitVaultUpdate(meta: DeviceMetaEntity, manifest: VaultManifestEntity?) {
        lock.withLock {
            if (manifest != null) {
                manifests[manifest.id] = manifest
            }
            deviceMetas[meta.id] = meta
        }
    }

    override suspend fun clearVaultStores() {
        clearAccountStores(PRIMARY_ROW_ID, preserveOverrideAuth = false)
    }

    override suspend fun clearAccountStores(
        accountKey: String,
        preserveOverrideAuth: Boolean,
    ) {
        lock.withLock {
            val email = deviceMetas[accountKey]?.accountEmail?.trim()?.lowercase().orEmpty()
            deviceMetas.remove(accountKey)
            manifests.remove(accountKey)
            outboxOps.entries.removeIf { it.value.accountKey == accountKey }
            editDrafts.entries.removeIf { it.value.accountKey == accountKey }
            passkeysCaches.remove(accountKey)
            prefs.remove("${LocalVaultRepository.PREF_DURESS_CIPHER_PREFIX}$accountKey")
            if (!preserveOverrideAuth) {
                prefs.remove("${LocalVaultRepository.PREF_OVERRIDE_AUTH_PREFIX}$accountKey")
                if (email.isNotEmpty()) {
                    prefs.remove("${LocalVaultRepository.PREF_OVERRIDE_AUTH_PREFIX}email:$email")
                }
            }
        }
    }

    override suspend fun clearAllAccountStores(clearLockout: Boolean) {
        lock.withLock {
            deviceMetas.clear()
            manifests.clear()
            outboxOps.clear()
            editDrafts.clear()
            expirySchedule.clear()
            passkeysCaches.clear()
            prefs.entries.removeIf { (id, _) ->
                id == LocalVaultRepository.PREF_BROWSER_DEVICE_ID ||
                    id == LocalVaultRepository.PREF_ACTIVE_ACCOUNT_KEY ||
                    id.startsWith(LocalVaultRepository.PREF_OVERRIDE_AUTH_PREFIX) ||
                    id.startsWith(LocalVaultRepository.PREF_DURESS_CIPHER_PREFIX) ||
                    (clearLockout && id.startsWith(LocalVaultRepository.PREF_LOCKOUT_RECORD_PREFIX))
            }
            if (clearLockout) {
                lockoutStates.clear()
            }
        }
    }

    override suspend fun getOutboxOps(accountKey: String): List<OfflineOutboxEntity> =
        lock.withLock {
            outboxOps.values
                .filter { it.accountKey == accountKey }
                .sortedWith(compareBy<OfflineOutboxEntity> { it.createdAt }.thenBy { it.opId })
        }

    override suspend fun countOutboxOps(accountKey: String): Int =
        lock.withLock { outboxOps.values.count { it.accountKey == accountKey } }

    override suspend fun saveOutboxOp(entity: OfflineOutboxEntity) {
        lock.withLock { outboxOps[entity.opId] = entity }
    }

    override suspend fun deleteOutboxOp(opId: String) {
        lock.withLock { outboxOps.remove(opId) }
    }

    override suspend fun clearOutboxOps(accountKey: String): Int = lock.withLock {
        val toRemove = outboxOps.values.filter { it.accountKey == accountKey }.map { it.opId }
        toRemove.forEach { outboxOps.remove(it) }
        toRemove.size
    }

    override suspend fun getLockoutState(accountKey: String): LockoutStateEntity? =
        lock.withLock { lockoutStates[accountKey] }

    override suspend fun saveLockoutState(entity: LockoutStateEntity) {
        lock.withLock { lockoutStates[entity.accountKey] = entity }
    }

    override suspend fun deleteLockoutState(accountKey: String) {
        lock.withLock { lockoutStates.remove(accountKey) }
    }

    override suspend fun clearAllLockoutStates() {
        lock.withLock { lockoutStates.clear() }
    }

    override suspend fun getEditDraft(draftKey: String): EditDraftEntity? =
        lock.withLock { editDrafts[draftKey] }

    override suspend fun getEditDraftsForAccount(accountKey: String): List<EditDraftEntity> =
        lock.withLock {
            editDrafts.values
                .filter { it.accountKey == accountKey }
                .sortedByDescending { it.updatedAt }
        }

    override suspend fun saveEditDraft(entity: EditDraftEntity) {
        lock.withLock { editDrafts[entity.draftKey] = entity }
    }

    override suspend fun deleteEditDraft(draftKey: String) {
        lock.withLock { editDrafts.remove(draftKey) }
    }

    override suspend fun clearEditDrafts(accountKey: String): Int = lock.withLock {
        val toRemove = editDrafts.values.filter { it.accountKey == accountKey }.map { it.draftKey }
        toRemove.forEach { editDrafts.remove(it) }
        toRemove.size
    }

    override suspend fun getExpirySchedule(): List<ExpiryScheduleEntity> = lock.withLock {
        expirySchedule.values.sortedBy { it.dueDateEpochDay }
    }

    override suspend fun replaceExpirySchedule(entries: List<ExpiryScheduleEntity>) {
        lock.withLock {
            expirySchedule.clear()
            entries.forEach { entry ->
                expirySchedule[entry.dueDateEpochDay] = entry
            }
        }
    }

    override suspend fun clearExpirySchedule() {
        lock.withLock { expirySchedule.clear() }
    }

    override suspend fun getPasskeysCache(accountKey: String): PasskeysCacheEntity? =
        lock.withLock { passkeysCaches[accountKey] }

    override suspend fun savePasskeysCache(entity: PasskeysCacheEntity) {
        lock.withLock { passkeysCaches[entity.accountKey] = entity }
    }

    override suspend fun deletePasskeysCache(accountKey: String) {
        lock.withLock { passkeysCaches.remove(accountKey) }
    }

    override suspend fun clearAllPasskeysCache() {
        lock.withLock { passkeysCaches.clear() }
    }
}

data class VaultSyncProgress(
    val done: Int,
    val total: Int,
    val entry: DriveFileEntry,
    val failed: Boolean = false,
) {
    fun toSyncProgress(): SyncProgress = SyncProgress(
        done = done,
        total = total,
        entryName = entry.name,
    )
}

data class VaultSyncResult(
    val manifest: VaultManifest,
    val syncedCount: Int,
    val skippedLargeCount: Int,
    val removedCount: Int,
    val downloadedCount: Int,
    val skippedScopeCount: Int = 0,
    val partialFailures: Int = 0,
    val failedEntryIds: List<String> = emptyList(),
    val lastFailureReason: String? = null,
    val accountKey: String = PRIMARY_ROW_ID,
    val deviceId: String? = null,
    val deviceLabel: String? = null,
)

/**
 * Encrypted offline local vault repository with 100% behavioral parity with
 * `www/js/lib/localVault.js`:
 * - Room `device_meta`, `vault_manifest`, `offline_outbox`, and `edit_drafts` never contain
 *   plaintext note names, bodies, tags, pins, or Google OAuth tokens.
 * - Sensitive Notes are strictly excluded from crash-recovery edit drafts (`saveEditDraft`).
 * - Size-aware bounded concurrent parallel sync (`SYNC_MAX_CONCURRENCY = 6`, `1–4 MiB` cap = 2,
 *   `> 4 MiB` exclusive = 1, `14 MiB` RAM cap with non-deadlocking large-blob admission,
 *   adaptive `429`/`503` step-down & ramp-up, batched commits, deterministic index ordering,
 *   and zero-orphan rollback on fatal error).
 * - Multi-account slot isolation (`"primary"` and `"acct:<uuid>"`), selective offline caching,
 *   stable `brw-*` browser device identity, per-slot `dev-*` trusted device identity, per-device
 *   revocation tombstones, and decoupled `lockout_state` surviving local vault wipes.
 */
class LocalVaultRepository(
    private val store: VaultMetadataStore,
    private val blobDir: File,
    private val blobProtector: BlobProtector,
    private val crypto: VaultCrypto,
    private val clock: () -> Long = System::currentTimeMillis,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) {
    private val browserDeviceIdMutex = Mutex()

    // ---- Browser & Trusted Device Identity ----------------------------------

    suspend fun getBrowserDeviceId(): String? {
        return store.getPref(PREF_BROWSER_DEVICE_ID)?.prefValue?.trim()?.takeIf { it.isNotEmpty() }
    }

    suspend fun getOrCreateBrowserDeviceId(): String = browserDeviceIdMutex.withLock {
        val existing = getBrowserDeviceId()
        if (existing != null) return existing
        val generated = "brw-${generateLocalKey()}"
        store.savePref(
            LocalPrefsEntity(
                id = PREF_BROWSER_DEVICE_ID,
                prefValue = generated,
            ),
        )
        generated
    }

    suspend fun setOverrideAuthorized(
        authorized: Boolean,
        accountKey: String = PRIMARY_ACCOUNT_KEY,
        email: String? = null,
    ): Boolean {
        val acctKey = normalizeAccountKey(accountKey)
        val normEmail = email?.trim()?.lowercase().orEmpty()
        val acctPrefId = "$PREF_OVERRIDE_AUTH_PREFIX$acctKey"
        if (authorized) {
            store.savePref(LocalPrefsEntity(id = acctPrefId, prefValue = "true"))
            if (normEmail.isNotEmpty()) {
                store.savePref(LocalPrefsEntity(id = "${PREF_OVERRIDE_AUTH_PREFIX}email:$normEmail", prefValue = "true"))
            }
        } else {
            store.deletePref(acctPrefId)
            if (normEmail.isNotEmpty()) {
                store.deletePref("${PREF_OVERRIDE_AUTH_PREFIX}email:$normEmail")
            }
        }
        return authorized
    }

    suspend fun isOverrideAuthorized(
        accountKey: String = PRIMARY_ACCOUNT_KEY,
        email: String? = null,
    ): Boolean {
        val acctKey = normalizeAccountKey(accountKey)
        if (store.getPref("$PREF_OVERRIDE_AUTH_PREFIX$acctKey")?.prefValue == "true") {
            return true
        }
        val normEmail = email?.trim()?.lowercase().orEmpty()
        if (normEmail.isNotEmpty() && store.getPref("${PREF_OVERRIDE_AUTH_PREFIX}email:$normEmail")?.prefValue == "true") {
            return true
        }
        return false
    }

    /**
     * Checks whether this device's trusted slot [accountKey] has been revoked remotely by
     * [remoteSettings], evaluating BOTH:
     * 1. Global `device_epoch` kill-switch (`remote.device_epoch > local.deviceEpoch`)
     * 2. Per-device revocation tombstones (`trusted_devices[deviceId].revokedAt` and
     *    `trusted_devices[browserDeviceId].revokedAt` / matching `browserDeviceId` tombstones).
     */
    suspend fun isDeviceRevoked(
        remoteSettings: SettingsJson?,
        accountKey: String = PRIMARY_ACCOUNT_KEY,
    ): DeviceRevocationResult {
        if (remoteSettings == null) {
            return DeviceRevocationResult(revoked = false, reason = null)
        }
        val acctKey = normalizeAccountKey(accountKey)
        val raw = store.getDeviceMeta(acctKey)
            ?: return DeviceRevocationResult(revoked = false, reason = null)

        val recDeviceId = raw.deviceId?.trim()?.takeIf { it.isNotEmpty() }
        val remoteEpoch = (remoteSettings.device_epoch ?: 0).coerceAtLeast(0)
        val localEpoch = raw.deviceEpoch.coerceAtLeast(0)
        if (remoteEpoch > localEpoch) {
            return DeviceRevocationResult(
                revoked = true,
                reason = "epoch",
                deviceId = recDeviceId,
            )
        }

        val trustedMap = remoteSettings.trustedDevices
        if (trustedMap.isEmpty()) {
            return DeviceRevocationResult(revoked = false, reason = null, deviceId = recDeviceId)
        }

        if (recDeviceId != null) {
            val directEntry = trustedMap[recDeviceId]
            val directRevokedAt = directEntry?.revokedAt?.takeIf { it > 0L }
            if (directRevokedAt != null) {
                return DeviceRevocationResult(
                    revoked = true,
                    reason = "device_revoked",
                    deviceId = recDeviceId,
                    revokedAt = directRevokedAt,
                )
            }
        }

        val browserDeviceId = getBrowserDeviceId()
        if (browserDeviceId != null) {
            val browserDirect = trustedMap[browserDeviceId]
            val browserDirectRevokedAt = browserDirect?.revokedAt?.takeIf { it > 0L }
            if (browserDirectRevokedAt != null) {
                return DeviceRevocationResult(
                    revoked = true,
                    reason = "device_revoked",
                    deviceId = browserDeviceId,
                    revokedAt = browserDirectRevokedAt,
                )
            }

            // If recDeviceId is explicitly active in trusted_devices, do not trip on a historical
            // tombstone from a prior trust cycle on the same browser.
            val hasExplicitActiveLocal = recDeviceId != null &&
                trustedMap.containsKey(recDeviceId) &&
                (trustedMap[recDeviceId]?.revokedAt == null || trustedMap[recDeviceId]?.revokedAt == 0L)

            if (!hasExplicitActiveLocal) {
                var latestRevokedAt: Long? = null
                var hasActiveBrowserEntry = false
                for (entry in trustedMap.values) {
                    if (entry.browserDeviceId == browserDeviceId) {
                        val revTs = entry.revokedAt?.takeIf { it > 0L }
                        if (revTs != null) {
                            if (latestRevokedAt == null || revTs > latestRevokedAt) {
                                latestRevokedAt = revTs
                            }
                        } else {
                            hasActiveBrowserEntry = true
                        }
                    }
                }
                if (latestRevokedAt != null && !hasActiveBrowserEntry) {
                    return DeviceRevocationResult(
                        revoked = true,
                        reason = "device_revoked",
                        deviceId = browserDeviceId,
                        revokedAt = latestRevokedAt,
                    )
                }
            }
        }

        return DeviceRevocationResult(revoked = false, reason = null, deviceId = recDeviceId)
    }

    // ---- Multi-Account Management -------------------------------------------

    suspend fun getActiveAccountKey(): String {
        return store.getPref(PREF_ACTIVE_ACCOUNT_KEY)?.prefValue?.trim()?.takeIf { it.isNotEmpty() }
            ?: PRIMARY_ACCOUNT_KEY
    }

    suspend fun setActiveAccountKey(accountKey: String): String {
        val clean = normalizeAccountKey(accountKey)
        store.savePref(LocalPrefsEntity(id = PREF_ACTIVE_ACCOUNT_KEY, prefValue = clean))
        return clean
    }

    suspend fun resolveAccountKeyByEmail(email: String): String? {
        if (email.isBlank()) return null
        val all = store.getAllDeviceMeta()
        return all.firstOrNull { sameEmail(it.accountEmail, email) }?.id
    }

    suspend fun createAccountKey(email: String? = null): String {
        if (!email.isNullOrBlank()) {
            resolveAccountKeyByEmail(email)?.let { return it }
        }
        val all = store.getAllDeviceMeta()
        return if (all.isEmpty()) PRIMARY_ACCOUNT_KEY else "acct:${generateLocalKey()}"
    }

    suspend fun listTrustedAccounts(): List<TrustedAccountSummary> {
        val activeKey = getActiveAccountKey()
        val metas = store.getAllDeviceMeta()
        val out = metas.map { entity ->
            val pendingOutbox = store.countOutboxOps(entity.id)
            TrustedAccountSummary(
                accountKey = entity.id,
                deviceId = entity.deviceId?.takeIf { it.isNotBlank() },
                deviceLabel = entity.deviceLabel?.takeIf { it.isNotBlank() },
                accountEmail = entity.accountEmail,
                username = entity.username,
                fullName = entity.fullName,
                lastSyncAt = entity.lastSyncAt,
                ttlDays = entity.ttlDays.takeIf { it >= 0 } ?: DEFAULT_OFFLINE_TTL_DAYS,
                maxFileMb = entity.maxFileMb.takeIf { it >= 0 } ?: DEFAULT_OFFLINE_MAX_FILE_MB,
                deviceEpoch = entity.deviceEpoch.coerceAtLeast(0),
                totpEnabledHint = entity.totpEnabledHint,
                offlineCacheScope = SettingsJson.normalizeOfflineCacheScope(entity.offlineCacheScope),
                offlineEditOutbox = entity.offlineEditOutbox,
                maxFailedAttempts = entity.maxFailedAttempts.takeIf { it > 0 } ?: DEFAULT_MAX_FAILED_ATTEMPTS,
                pendingOutboxCount = pendingOutbox,
            )
        }
        return out.sortedWith(
            compareBy<TrustedAccountSummary> { if (it.accountKey == activeKey) 0 else 1 }
                .thenBy { if (it.accountKey == PRIMARY_ACCOUNT_KEY) 0 else 1 }
                .thenByDescending { it.lastSyncAt }
                .thenBy { it.accountKey },
        )
    }

    // ---- Trusted Device Metadata --------------------------------------------

    suspend fun getTrustedDeviceMeta(accountKey: String = PRIMARY_ACCOUNT_KEY): TrustedDeviceMeta? {
        val raw = store.getDeviceMeta(normalizeAccountKey(accountKey)) ?: return null
        val configCipher = blobProtector.unwrap(raw.wrappedConfigCipher)
        val settingsCipher = raw.wrappedSettingsCipher?.let { blobProtector.unwrap(it) }
        val duressCipher = raw.duressCipher?.let { runCatching { blobProtector.unwrap(it) }.getOrNull() }
        return raw.toDomain(
            configCipher = configCipher,
            settingsCipher = settingsCipher,
            duressCipher = duressCipher,
        )
    }

    suspend fun isDeviceTrustedFor(
        email: String,
        accountKey: String? = null,
    ): Boolean {
        if (email.isBlank()) return false
        if (!accountKey.isNullOrBlank()) {
            val meta = runCatching { getTrustedDeviceMeta(accountKey) }.getOrNull() ?: return false
            return meta.configCipher.isNotBlank() && sameEmail(meta.accountEmail, email)
        }
        val all = store.getAllDeviceMeta()
        for (raw in all) {
            if (sameEmail(raw.accountEmail, email)) {
                val unwrapped = runCatching { blobProtector.unwrap(raw.wrappedConfigCipher) }.getOrNull()
                if (!unwrapped.isNullOrBlank()) return true
            }
        }
        return false
    }

    /**
     * Permanently wipes [accountKey]'s offline vault slot: clears Room metadata, manifest,
     * offline outbox, edit drafts, and `override_auth` prefs for this slot, deletes cached blob
     * files for this slot, and destroys Keystore wrapping keys when no trusted slots remain.
     * Intentionally preserves `lockout_state` and `browser_device_id`.
     */
    suspend fun forgetDevice(
        accountKey: String = PRIMARY_ACCOUNT_KEY,
        preserveOverrideAuth: Boolean = false,
    ) {
        val acctKey = normalizeAccountKey(accountKey)
        var firstError: Throwable? = null

        runCatching { store.clearAccountStores(acctKey, preserveOverrideAuth = preserveOverrideAuth) }
            .onFailure { firstError = firstError ?: it }

        runCatching { clearBlobDir(acctKey) }
            .onFailure { firstError = firstError ?: it }

        val remainingAccounts = runCatching { store.getAllDeviceMeta() }.getOrDefault(emptyList())
        if (remainingAccounts.isEmpty()) {
            runCatching { store.clearExpirySchedule() }
                .onFailure { firstError = firstError ?: it }
            runCatching { blobProtector.destroyAllKeys() }
                .onFailure { firstError = firstError ?: it }
        } else if (getActiveAccountKey() == acctKey) {
            val nextActive = if (remainingAccounts.any { it.id == PRIMARY_ACCOUNT_KEY }) {
                PRIMARY_ACCOUNT_KEY
            } else {
                remainingAccounts.maxByOrNull { it.lastSyncAt }?.id ?: PRIMARY_ACCOUNT_KEY
            }
            runCatching { setActiveAccountKey(nextActive) }
        }

        if (firstError != null) {
            throw firstError!!
        }
    }

    /**
     * Nuclear device wipe: clears ALL trusted accounts, manifests, outboxes, edit drafts,
     * cached blob directories, `browser_device_id`, `override_auth:*` prefs, destroys Keystore
     * wrapping keys, and optionally clears `lockout_state` when [clearLockout] is true.
     */
    suspend fun forgetAllDevices(clearLockout: Boolean = false) {
        var firstError: Throwable? = null

        runCatching { store.clearAllAccountStores(clearLockout = clearLockout) }
            .onFailure { firstError = firstError ?: it }

        runCatching { clearAllBlobDirs() }
            .onFailure { firstError = firstError ?: it }

        runCatching { blobProtector.destroyAllKeys() }
            .onFailure { firstError = firstError ?: it }

        if (firstError != null) {
            throw firstError!!
        }
    }

    // ---- Lockout State & Failed Attempts ------------------------------------

    suspend fun getLockoutState(accountKey: String = PRIMARY_ACCOUNT_KEY): LockoutStateRecord {
        val acctKey = normalizeAccountKey(accountKey)
        val entity = store.getLockoutState(acctKey)
            ?: return LockoutStateRecord(accountKey = acctKey)
        return entity.toDomain()
    }

    suspend fun saveLockoutState(record: LockoutStateRecord): LockoutStateRecord {
        val acctKey = normalizeAccountKey(record.accountKey)
        val normalized = record.copy(
            accountKey = acctKey,
            failedCount = record.failedCount.coerceAtLeast(0),
            cooldownUntil = record.cooldownUntil.coerceAtLeast(0L),
            failedTimestamps = record.failedTimestamps.takeLast(MAX_LOCKOUT_TIMESTAMPS),
        )
        store.saveLockoutState(normalized.toEntity())
        return normalized
    }

    suspend fun resetLockoutState(accountKey: String = PRIMARY_ACCOUNT_KEY) {
        val acctKey = normalizeAccountKey(accountKey)
        store.deleteLockoutState(acctKey)
        store.deletePref("$PREF_LOCKOUT_RECORD_PREFIX$acctKey")
    }

    suspend fun getLockoutRecordJson(accountKey: String = PRIMARY_ACCOUNT_KEY): String? {
        val acctKey = normalizeAccountKey(accountKey)
        return store.getPref("$PREF_LOCKOUT_RECORD_PREFIX$acctKey")?.prefValue?.takeIf { it.isNotBlank() }
    }

    suspend fun saveLockoutRecordJson(
        json: String?,
        accountKey: String = PRIMARY_ACCOUNT_KEY,
    ) {
        val acctKey = normalizeAccountKey(accountKey)
        val prefId = "$PREF_LOCKOUT_RECORD_PREFIX$acctKey"
        if (json.isNullOrBlank()) {
            store.deletePref(prefId)
        } else {
            store.savePref(LocalPrefsEntity(id = prefId, prefValue = json))
        }
    }

    /**
     * Persists (or clears when null) a local-only Libsodium Panic / Duress password verifier.
     * Stored in [DeviceMetaEntity.duressCipher] (hardware-wrapped via [BlobProtector]) when this
     * account slot is trusted, plus a hardware-wrapped local pref fallback so Panic wipe works
     * even on untrusted online sessions. NEVER uploaded to Google Drive.
     */
    suspend fun saveDuressCipher(
        duressCipher: String?,
        accountKey: String = PRIMARY_ACCOUNT_KEY,
    ): Boolean {
        val acctKey = normalizeAccountKey(accountKey)
        val wrapped = duressCipher?.trim()?.takeIf { it.isNotEmpty() }?.let { blobProtector.wrap(it) }
        val existingMeta = store.getDeviceMeta(acctKey)
        if (existingMeta != null) {
            store.saveDeviceMeta(
                existingMeta.copy(
                    duressCipher = wrapped,
                    updatedAt = clock(),
                ),
            )
        }
        val prefId = "$PREF_DURESS_CIPHER_PREFIX$acctKey"
        if (wrapped != null) {
            store.savePref(LocalPrefsEntity(id = prefId, prefValue = wrapped))
        } else {
            store.deletePref(prefId)
        }
        return true
    }

    suspend fun getDuressCipher(accountKey: String = PRIMARY_ACCOUNT_KEY): String? {
        val acctKey = normalizeAccountKey(accountKey)
        val metaWrapped = store.getDeviceMeta(acctKey)?.duressCipher
        if (!metaWrapped.isNullOrBlank()) {
            return runCatching { blobProtector.unwrap(metaWrapped) }.getOrNull()?.takeIf { it.isNotBlank() }
        }
        val prefWrapped = store.getPref("$PREF_DURESS_CIPHER_PREFIX$acctKey")?.prefValue
        if (!prefWrapped.isNullOrBlank()) {
            return runCatching { blobProtector.unwrap(prefWrapped) }.getOrNull()?.takeIf { it.isNotBlank() }
        }
        return null
    }

    /**
     * Records a failed offline Master Password attempt.
     * Automatically wipes the local vault via [forgetDevice] once [threshold] (defaults to
     * [MAX_FAILED_MASTER_ATTEMPTS] = 10 for backward compatibility with existing callers; pass
     * `meta.maxFailedAttempts` for configurable 3/5/10 policy) is reached while preserving
     * `lockout_state` across the wipe.
     *
     * @return `(attempts, wiped)`
     */
    suspend fun recordFailedMasterAttempt(
        accountKey: String = PRIMARY_ACCOUNT_KEY,
        threshold: Int = MAX_FAILED_MASTER_ATTEMPTS,
    ): Pair<Int, Boolean> {
        val acctKey = normalizeAccountKey(accountKey)
        val raw = store.getDeviceMeta(acctKey) ?: return 0 to false
        val effectiveThreshold = threshold.coerceAtLeast(1)
        val now = clock()
        val existingLockout = getLockoutState(acctKey)
        val baseCount = maxOf(raw.failedMasterAttempts.coerceAtLeast(0), existingLockout.failedCount)
        val attempts = baseCount + 1
        val cooldownMs = computeCooldownMs(attempts)
        val cooldownUntil = if (cooldownMs > 0L) maxOf(existingLockout.cooldownUntil, now + cooldownMs) else existingLockout.cooldownUntil
        val reachedThreshold = attempts >= effectiveThreshold
        val locked = existingLockout.locked || reachedThreshold
        val nextLockout = LockoutStateRecord(
            accountKey = acctKey,
            failedCount = attempts,
            locked = locked,
            cooldownUntil = cooldownUntil,
            lockedAt = if (locked) existingLockout.lockedAt ?: now else null,
            lastFailedAt = now,
            failedTimestamps = (existingLockout.failedTimestamps + now).takeLast(MAX_LOCKOUT_TIMESTAMPS),
        )
        saveLockoutState(nextLockout)

        if (reachedThreshold) {
            forgetDevice(accountKey = acctKey, preserveOverrideAuth = true)
            return attempts to true
        }
        store.saveDeviceMeta(
            raw.copy(
                failedMasterAttempts = attempts,
                updatedAt = now,
            ),
        )
        return attempts to false
    }

    suspend fun resetFailedMasterAttempts(accountKey: String = PRIMARY_ACCOUNT_KEY) {
        val acctKey = normalizeAccountKey(accountKey)
        val now = clock()
        val raw = store.getDeviceMeta(acctKey)
        if (raw != null && raw.failedMasterAttempts != 0) {
            store.saveDeviceMeta(
                raw.copy(
                    failedMasterAttempts = 0,
                    updatedAt = now,
                ),
            )
        }
        val existingLockout = store.getLockoutState(acctKey)?.toDomain()
        if (existingLockout != null && (existingLockout.failedCount != 0 || existingLockout.locked || existingLockout.cooldownUntil != 0L)) {
            saveLockoutState(
                existingLockout.copy(
                    failedCount = 0,
                    locked = false,
                    cooldownUntil = 0L,
                    lockedAt = null,
                ),
            )
        }
    }

    /**
     * Records a failed offline TOTP attempt.
     *
     * @return `(attempts, lockedOut)` where `lockedOut` is true at [MAX_FAILED_TOTP_ATTEMPTS].
     */
    suspend fun recordFailedTotpAttempt(accountKey: String = PRIMARY_ACCOUNT_KEY): Pair<Int, Boolean> {
        val acctKey = normalizeAccountKey(accountKey)
        val raw = store.getDeviceMeta(acctKey) ?: return 0 to false
        val attempts = raw.failedTotpAttempts.coerceAtLeast(0) + 1
        store.saveDeviceMeta(
            raw.copy(
                failedTotpAttempts = attempts,
                updatedAt = clock(),
            ),
        )
        return attempts to (attempts >= MAX_FAILED_TOTP_ATTEMPTS)
    }

    suspend fun resetFailedTotpAttempts(accountKey: String = PRIMARY_ACCOUNT_KEY) {
        val acctKey = normalizeAccountKey(accountKey)
        val raw = store.getDeviceMeta(acctKey) ?: return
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
        accountKey: String = PRIMARY_ACCOUNT_KEY,
        deviceId: String? = null,
        deviceLabel: String? = null,
        settingsJson: SettingsJson? = null,
        offlineCacheScope: String? = null,
        offlineEditOutbox: Boolean? = null,
        maxFailedAttempts: Int? = null,
        duressCipher: String? = null,
    ): TrustedDeviceMeta {
        val acctKey = normalizeAccountKey(accountKey)
        val now = clock()
        val existingSameAccount = store.getDeviceMeta(acctKey)
            ?.takeIf { sameEmail(it.accountEmail, accountEmail) }
        val existingUnwrappedSettings = if (existingSameAccount != null && settingsCipher == null) {
            runCatching {
                existingSameAccount.wrappedSettingsCipher?.let { blobProtector.unwrap(it) }
            }.getOrNull()
        } else {
            null
        }
        val existingUnwrappedDuress = if (existingSameAccount != null && duressCipher == null) {
            runCatching {
                existingSameAccount.duressCipher?.let { blobProtector.unwrap(it) }
            }.getOrNull()
        } else {
            null
        }

        val resolvedSettingsCipher = settingsCipher ?: existingUnwrappedSettings
        val resolvedDuressCipher = duressCipher ?: existingUnwrappedDuress ?: getDuressCipher(acctKey)
        val resolvedTtlDays = when {
            ttlDays != null && ttlDays >= 0 -> ttlDays
            settingsJson != null -> resolveTtlDays(settingsJson)
            existingSameAccount != null && existingSameAccount.ttlDays >= 0 -> existingSameAccount.ttlDays
            else -> DEFAULT_OFFLINE_TTL_DAYS
        }
        val resolvedMaxFileMb = when {
            maxFileMb != null && maxFileMb >= 0 -> maxFileMb
            settingsJson != null -> resolveMaxOfflineFileMb(settingsJson)
            existingSameAccount != null && existingSameAccount.maxFileMb >= 0 -> existingSameAccount.maxFileMb
            else -> DEFAULT_OFFLINE_MAX_FILE_MB
        }
        val resolvedDeviceEpoch = when {
            deviceEpoch != null && deviceEpoch >= 0 -> deviceEpoch
            settingsJson?.device_epoch != null -> settingsJson.device_epoch.coerceAtLeast(0)
            existingSameAccount != null && existingSameAccount.deviceEpoch >= 0 -> existingSameAccount.deviceEpoch
            else -> 0
        }
        val resolvedLastSyncAt = when {
            lastSyncAt != null -> lastSyncAt
            existingSameAccount != null -> existingSameAccount.lastSyncAt
            else -> now
        }
        val resolvedTotpHint = resolveTotpEnabled(
            explicitVal = totpEnabled,
            settingsJson = settingsJson,
            fallback = existingSameAccount?.totpEnabledHint == true,
        )
        val resolvedDeviceId = deviceId?.trim()?.takeIf { it.isNotEmpty() }
            ?: existingSameAccount?.deviceId?.trim()?.takeIf { it.isNotEmpty() }
            ?: "dev-${generateLocalKey()}"
        val resolvedDeviceLabel = deviceLabel?.trim()?.takeIf { it.isNotEmpty() }
            ?: existingSameAccount?.deviceLabel?.trim()?.takeIf { it.isNotEmpty() }
        val resolvedScope = when {
            !offlineCacheScope.isNullOrBlank() -> SettingsJson.normalizeOfflineCacheScope(offlineCacheScope)
            settingsJson != null -> resolveOfflineCacheScope(settingsJson)
            existingSameAccount != null -> SettingsJson.normalizeOfflineCacheScope(existingSameAccount.offlineCacheScope)
            else -> DEFAULT_OFFLINE_CACHE_SCOPE
        }
        val resolvedOutbox = when {
            offlineEditOutbox != null -> offlineEditOutbox
            settingsJson != null -> settingsJson.offlineEditOutbox
            existingSameAccount != null -> existingSameAccount.offlineEditOutbox
            else -> false
        }
        val resolvedMaxFailed = when {
            maxFailedAttempts != null && maxFailedAttempts > 0 -> maxFailedAttempts
            settingsJson != null -> resolveMaxFailedAttempts(settingsJson)
            existingSameAccount != null && existingSameAccount.maxFailedAttempts > 0 -> existingSameAccount.maxFailedAttempts
            else -> DEFAULT_MAX_FAILED_ATTEMPTS
        }

        val entity = DeviceMetaEntity(
            id = acctKey,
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
            deviceId = resolvedDeviceId,
            deviceLabel = resolvedDeviceLabel,
            offlineCacheScope = resolvedScope,
            offlineEditOutbox = resolvedOutbox,
            maxFailedAttempts = resolvedMaxFailed,
            duressCipher = resolvedDuressCipher?.let { blobProtector.wrap(it) },
        )
        store.saveDeviceMeta(entity)
        return entity.toDomain(
            configCipher = configCipher,
            settingsCipher = resolvedSettingsCipher,
            duressCipher = resolvedDuressCipher,
        )
    }

    suspend fun saveBiometricWrappedFilePassword(
        wrappedB64: String,
        ivB64: String,
        accountKey: String = PRIMARY_ACCOUNT_KEY,
    ): Boolean {
        val raw = store.getDeviceMeta(normalizeAccountKey(accountKey)) ?: return false
        store.saveDeviceMeta(
            raw.copy(
                biometricWrappedFilePassword = wrappedB64,
                biometricIv = ivB64,
                updatedAt = clock(),
            ),
        )
        return true
    }

    suspend fun clearBiometricWrappedFilePassword(
        accountKey: String = PRIMARY_ACCOUNT_KEY,
    ): Boolean {
        val raw = store.getDeviceMeta(normalizeAccountKey(accountKey)) ?: return false
        store.saveDeviceMeta(
            raw.copy(
                biometricWrappedFilePassword = null,
                biometricIv = null,
                updatedAt = clock(),
            ),
        )
        return true
    }

    suspend fun readDecryptedManifest(
        filePassword: CharArray,
        accountKey: String = PRIMARY_ACCOUNT_KEY,
    ): VaultManifest? {
        val entity = store.getManifest(normalizeAccountKey(accountKey)) ?: return null
        val cipherText = blobProtector.unwrap(entity.wrappedManifestCipher)
        val plain = crypto.decryptData(cipherText, filePassword)
        val decoded = VaultJson.decodeFromString(VaultManifest.serializer(), plain)
        return decoded.copy(schemaVersion = 1)
    }

    suspend fun writeEncryptedManifest(
        manifest: VaultManifest,
        filePassword: CharArray,
        accountKey: String = PRIMARY_ACCOUNT_KEY,
    ): VaultManifest {
        val acctKey = normalizeAccountKey(accountKey)
        val normalized = manifest.copy(schemaVersion = 1)
        val entity = buildManifestEntity(normalized, filePassword, clock(), acctKey)
        store.saveManifest(entity)
        return normalized
    }

    suspend fun readCachedEntryCipher(
        localKey: String,
        accountKey: String = PRIMARY_ACCOUNT_KEY,
    ): String? = withContext(ioDispatcher) {
        if (!isValidLocalKey(localKey)) return@withContext null
        val file = File(blobDirFor(normalizeAccountKey(accountKey)), localKey)
        if (!file.isFile) return@withContext null
        file.readText(Charsets.UTF_8)
    }

    // ---- Size-Aware Bounded Parallel Sync -----------------------------------

    private data class SyncDownloadItem(
        val idx: Int,
        val raw: DriveFileEntry,
        val normalized: DriveFileEntry,
        val size: Long?,
        val prev: DriveFileEntry?,
        var rateLimitRetries: Int = 0,
    )

    private data class AdmittedWork(
        val item: SyncDownloadItem,
        val reserveBytes: Long,
        val isMedium: Boolean,
        val isLarge: Boolean,
        val workerEpoch: Int,
    )

    private data class PendingBlobWrite(
        val idx: Int,
        val normalized: DriveFileEntry,
        val localKey: String,
        var cipher: String,
        val cipherBytes: Long,
        val reservedBytes: Long,
    )

    private data class FailedDownload(
        val idx: Int,
        val id: String,
        val error: Throwable,
    )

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
        accountKey: String = PRIMARY_ACCOUNT_KEY,
        deviceId: String? = null,
        deviceLabel: String? = null,
        concurrency: Int = SYNC_MAX_CONCURRENCY,
        maxInFlightBytes: Long = SYNC_MAX_INFLIGHT_BYTES,
        batchMaxCount: Int = SYNC_BATCH_MAX_COUNT,
        batchMaxBytes: Long = SYNC_BATCH_MAX_BYTES,
        downloadWithRateLimitFn: (suspend (fileId: String, entry: DriveFileEntry, onRateLimit: (Long) -> Unit) -> String)? = null,
    ): VaultSyncResult {
        val acctKey = normalizeAccountKey(accountKey)
        val existingRaw = store.getDeviceMeta(acctKey)
        val switchedAccount = existingRaw != null &&
            existingRaw.accountEmail.isNotBlank() &&
            accountEmail.isNotBlank() &&
            !sameEmail(existingRaw.accountEmail, accountEmail)
        if (switchedAccount) {
            forgetDevice(acctKey)
        }

        val effectiveMaxBytes = resolveEffectiveMaxFileBytes(
            maxFileBytes = maxFileBytes,
            settingsJson = settingsJson,
            fallbackMaxFileMb = if (!switchedAccount) existingRaw?.maxFileMb else null,
        )

        val prevManifest = if (!switchedAccount) {
            runCatching { readDecryptedManifest(filePassword, acctKey) }.getOrNull()
        } else {
            null
        }
        val prevById = prevManifest?.entries?.associateBy { it.id }.orEmpty()

        ensureBlobDirExists(acctKey)
        val existingKeys = listBlobKeys(acctKey)

        // Filter out non-downloadable Google Workspace native items cleanly.
        val filteredList = entriesList.filter { entry ->
            entry.id.isNotBlank() && !isGoogleAppsMime(entry.mimeType)
        }
        val totalCount = filteredList.size
        val newEntries = arrayOfNulls<DriveFileEntry>(totalCount)
        val keptLocalKeys = HashSet<String>()
        val writtenLocalKeys = ArrayList<String>()
        val currentIds = HashSet<String>(totalCount)
        val downloadQueue = ArrayDeque<SyncDownloadItem>()
        val failedDownloads = ArrayList<FailedDownload>()

        var syncedCount = 0
        var skippedLargeCount = 0
        var skippedScopeCount = 0
        var downloadedCount = 0
        var completedCount = 0
        var committed = false

        val progressMutex = Mutex()
        suspend fun emitProgress(entry: DriveFileEntry, failed: Boolean = false) {
            progressMutex.withLock {
                val doneNow = ++completedCount
                onProgress?.invoke(
                    VaultSyncProgress(
                        done = doneNow,
                        total = totalCount,
                        entry = entry,
                        failed = failed,
                    ),
                )
            }
        }

        val effectiveMaxConcurrency = concurrency.coerceAtLeast(1)
        val inFlightLimitBytes = maxInFlightBytes.coerceAtLeast(1L)
        val effBatchCount = batchMaxCount.coerceAtLeast(1)
        val effBatchBytes = batchMaxBytes.coerceAtLeast(1L)

        try {
            // Upfront classification in strict index order 0..totalCount-1 so cache hits
            // and skipped items settle immediately while downloads preserve exact dispatch order.
            for (index in filteredList.indices) {
                val raw = filteredList[index]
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

                if (!isNoteInOfflineScope(normalized.id, settingsJson)) {
                    skippedScopeCount++
                    val skipped = normalized.copy(
                        cached = false,
                        skipReason = SKIP_REASON_SCOPE_EXCLUDED,
                        localKey = null,
                    )
                    newEntries[index] = skipped
                    emitProgress(skipped)
                    continue
                }

                if (exceedsSizeLimit(normalized.size, effectiveMaxBytes)) {
                    skippedLargeCount++
                    val skipped = normalized.copy(
                        cached = false,
                        skipReason = SKIP_REASON_TOO_LARGE,
                        localKey = null,
                    )
                    newEntries[index] = skipped
                    emitProgress(skipped)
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
                    newEntries[index] = reused
                    emitProgress(reused)
                    continue
                }

                downloadQueue.addLast(
                    SyncDownloadItem(
                        idx = index,
                        raw = raw,
                        normalized = normalized,
                        size = normalized.size,
                        prev = prev,
                    ),
                )
            }

            if (downloadQueue.isNotEmpty()) {
                val stateMutex = Mutex()
                val flushMutex = Mutex()
                val wakeChannel = Channel<Unit>(Channel.CONFLATED)
                val fatalFlag = AtomicBoolean(false)

                var activeWorkers = 0
                var activeMediumOrLarge = 0
                var activeLarge = 0
                var inFlightBytes = 0L
                var effectiveConcurrency = effectiveMaxConcurrency
                var consecutiveSuccesses = 0
                var rateLimitUntilMs = 0L
                var rateLimitEpoch = 0
                var fatalError: Throwable? = null
                var activeFlushCount = 0
                var pendingWriteBytes = 0L
                val pendingWrites = ArrayDeque<PendingBlobWrite>()
                val launchedJobs = ArrayList<Job>()

                fun wake() {
                    wakeChannel.trySend(Unit)
                }

                val startNanos = System.nanoTime()
                fun monotonicMs(): Long = (System.nanoTime() - startNanos) / 1_000_000L

                fun applyRateLimitLocked(statusCode: Int, retryAfterMs: Long?) {
                    val nowMono = monotonicMs()
                    val cooldownMs = when {
                        retryAfterMs != null && retryAfterMs > 0L -> retryAfterMs.coerceIn(50L, 15_000L)
                        statusCode == 429 || statusCode == 503 -> 1_000L
                        else -> 0L
                    }
                    if (cooldownMs <= 0L && statusCode != 429 && statusCode != 503) return
                    rateLimitEpoch++
                    consecutiveSuccesses = 0
                    if (nowMono >= rateLimitUntilMs && effectiveConcurrency > 1) {
                        effectiveConcurrency = maxOf(1, effectiveConcurrency / 2)
                    }
                    if (cooldownMs > 0L) {
                        rateLimitUntilMs = maxOf(rateLimitUntilMs, nowMono + cooldownMs)
                    }
                    wake()
                }

                coroutineScope {
                    val poolScope = this

                    fun scheduleFlushLocked() {
                        if (pendingWrites.isEmpty()) return
                        val batch = ArrayList<PendingBlobWrite>(pendingWrites.size)
                        while (pendingWrites.isNotEmpty()) {
                            batch.add(pendingWrites.removeFirst())
                        }
                        pendingWriteBytes = 0L
                        activeFlushCount++

                        val flushJob = poolScope.launch(ioDispatcher) {
                            flushMutex.withLock {
                                try {
                                    if (fatalFlag.get()) return@withLock
                                    for (item in batch) {
                                        if (fatalFlag.get()) return@withLock
                                        stateMutex.withLock {
                                            writtenLocalKeys.add(item.localKey)
                                        }
                                        writeBlobFile(item.localKey, item.cipher, acctKey)
                                    }

                                    val progressedEntries = ArrayList<DriveFileEntry>(batch.size)
                                    stateMutex.withLock {
                                        for (item in batch) {
                                            keptLocalKeys.add(item.localKey)
                                            downloadedCount++
                                            syncedCount++
                                            val cached = item.normalized.copy(
                                                size = item.normalized.size ?: item.cipherBytes,
                                                cached = true,
                                                skipReason = null,
                                                localKey = item.localKey,
                                            )
                                            newEntries[item.idx] = cached
                                            progressedEntries.add(cached)
                                        }
                                    }
                                    for (cached in progressedEntries) {
                                        emitProgress(cached)
                                    }
                                } catch (ce: CancellationException) {
                                    throw ce
                                } catch (t: Throwable) {
                                    stateMutex.withLock {
                                        if (fatalError == null) {
                                            fatalError = t
                                            fatalFlag.set(true)
                                        }
                                    }
                                } finally {
                                    stateMutex.withLock {
                                        for (item in batch) {
                                            inFlightBytes = maxOf(0L, inFlightBytes - item.reservedBytes)
                                            item.cipher = ""
                                        }
                                        activeFlushCount--
                                    }
                                    wake()
                                }
                            }
                        }
                        launchedJobs.add(flushJob)
                    }

                    suspend fun runWorker(work: AdmittedWork) {
                        val item = work.item
                        var reservedBytes = work.reserveBytes
                        var workerSlotReleased = false
                        var ramReleased = false

                        fun releaseWorkerSlotLocked() {
                            if (workerSlotReleased) return
                            workerSlotReleased = true
                            activeWorkers--
                            if (work.isMedium || work.isLarge) activeMediumOrLarge--
                            if (work.isLarge) activeLarge--
                        }

                        fun releaseRamLocked() {
                            if (ramReleased) return
                            ramReleased = true
                            inFlightBytes = maxOf(0L, inFlightBytes - reservedBytes)
                        }

                        if (fatalFlag.get()) {
                            stateMutex.withLock {
                                releaseWorkerSlotLocked()
                                releaseRamLocked()
                            }
                            wake()
                            return
                        }

                        val cipher: String = try {
                            if (downloadWithRateLimitFn != null) {
                                downloadWithRateLimitFn.invoke(item.normalized.id, item.raw) { retryMs ->
                                    poolScope.launch(start = CoroutineStart.UNDISPATCHED) {
                                        stateMutex.withLock {
                                            applyRateLimitLocked(statusCode = 429, retryAfterMs = retryMs)
                                        }
                                    }
                                }
                            } else {
                                downloadFn(item.normalized.id, item.raw)
                            }
                        } catch (ce: CancellationException) {
                            stateMutex.withLock {
                                releaseWorkerSlotLocked()
                                releaseRamLocked()
                            }
                            wake()
                            throw ce
                        } catch (dlErr: Throwable) {
                            var shouldEmitFailed = false
                            stateMutex.withLock {
                                releaseWorkerSlotLocked()
                                releaseRamLocked()
                                if (fatalError == null) {
                                    val driveEx = dlErr as? DriveApiException
                                    val isRateLimited = driveEx != null && (
                                        driveEx.statusCode == 429 ||
                                            driveEx.statusCode == 503 ||
                                            (driveEx.retryAfterMs != null && driveEx.retryAfterMs > 0L)
                                        )
                                    if (isRateLimited) {
                                        applyRateLimitLocked(driveEx!!.statusCode, driveEx.retryAfterMs)
                                    }
                                    if (!isRecoverableEntryDownloadError(dlErr)) {
                                        fatalError = dlErr
                                        fatalFlag.set(true)
                                    } else if (
                                        driveEx != null &&
                                        driveEx.statusCode == 429 &&
                                        !driveEx.retriesExhausted &&
                                        item.rateLimitRetries < 1
                                    ) {
                                        item.rateLimitRetries++
                                        downloadQueue.addFirst(item)
                                    } else {
                                        failedDownloads.add(FailedDownload(item.idx, item.normalized.id, dlErr))
                                        val prev = item.prev
                                        val prevKey = prev?.localKey
                                        if (prev != null && prev.cached && prevKey != null && prevKey in existingKeys) {
                                            keptLocalKeys.add(prevKey)
                                            newEntries[item.idx] = prev.copy(
                                                name = item.normalized.name,
                                                appProperties = item.normalized.appProperties,
                                                cached = true,
                                                skipReason = null,
                                                localKey = prevKey,
                                            )
                                        } else {
                                            newEntries[item.idx] = item.normalized.copy(
                                                cached = false,
                                                skipReason = SKIP_REASON_DOWNLOAD_FAILED,
                                                localKey = null,
                                            )
                                        }
                                        shouldEmitFailed = true
                                    }
                                }
                            }
                            if (shouldEmitFailed) {
                                emitProgress(item.normalized, failed = true)
                            }
                            wake()
                            return
                        }

                        val cipherBytes = utf8ByteLength(cipher)
                        var skippedEntry: DriveFileEntry? = null
                        stateMutex.withLock {
                            releaseWorkerSlotLocked()
                            if (fatalError != null) {
                                releaseRamLocked()
                            } else {
                                if (effectiveConcurrency < effectiveMaxConcurrency) {
                                    if (work.workerEpoch == rateLimitEpoch) {
                                        consecutiveSuccesses++
                                        if (consecutiveSuccesses >= SYNC_RAMP_UP_SUCCESSES) {
                                            effectiveConcurrency = minOf(effectiveMaxConcurrency, effectiveConcurrency + 1)
                                            consecutiveSuccesses = 0
                                        }
                                    }
                                } else {
                                    consecutiveSuccesses = 0
                                }

                                if (effectiveMaxBytes != Long.MAX_VALUE && cipherBytes > effectiveMaxBytes) {
                                    releaseRamLocked()
                                    skippedLargeCount++
                                    val skipped = item.normalized.copy(
                                        size = item.normalized.size ?: cipherBytes,
                                        cached = false,
                                        skipReason = SKIP_REASON_TOO_LARGE,
                                        localKey = null,
                                    )
                                    newEntries[item.idx] = skipped
                                    skippedEntry = skipped
                                } else {
                                    // Transfer RAM accounting from initial hint to actual downloaded bytes.
                                    inFlightBytes = maxOf(0L, inFlightBytes + (cipherBytes - reservedBytes))
                                    reservedBytes = cipherBytes
                                    ramReleased = true // ownership transferred to pendingWrites / flush

                                    val localKey = generateLocalKey()
                                    pendingWrites.addLast(
                                        PendingBlobWrite(
                                            idx = item.idx,
                                            normalized = item.normalized,
                                            localKey = localKey,
                                            cipher = cipher,
                                            cipherBytes = cipherBytes,
                                            reservedBytes = reservedBytes,
                                        ),
                                    )
                                    pendingWriteBytes += cipherBytes

                                    if (
                                        pendingWrites.size >= effBatchCount ||
                                        pendingWriteBytes >= effBatchBytes ||
                                        cipherBytes > SYNC_MEDIUM_BYTES ||
                                        (activeWorkers == 0 && downloadQueue.isEmpty())
                                    ) {
                                        scheduleFlushLocked()
                                    }
                                }
                            }
                        }

                        if (skippedEntry != null) {
                            emitProgress(skippedEntry!!)
                        }
                        wake()
                    }

                    try {
                        while (true) {
                            val toLaunch = ArrayList<AdmittedWork>()
                            var doneLoop = false
                            var timerDelayMs: Long? = null

                            stateMutex.withLock {
                                if (fatalError != null) {
                                    doneLoop = true
                                    return@withLock
                                }

                                var blockedByTimer = false
                                while (fatalError == null && downloadQueue.isNotEmpty()) {
                                    val next = downloadQueue.first()
                                    val nowMono = monotonicMs()
                                    if (nowMono < rateLimitUntilMs) {
                                        blockedByTimer = true
                                        break
                                    }
                                    if (activeWorkers >= effectiveConcurrency) break

                                    val itemBytes = next.size?.takeIf { it > 0L } ?: 0L
                                    val reserveBytes = if (itemBytes > 0L) itemBytes else SYNC_UNKNOWN_SMALL_ESTIMATE_BYTES
                                    val isLarge = itemBytes > SYNC_LARGE_BYTES
                                    val isMedium = !isLarge && itemBytes > SYNC_MEDIUM_BYTES

                                    if (isLarge) {
                                        if (activeLarge > 0 || activeWorkers > 0 || activeFlushCount > 0) break
                                        if (pendingWrites.isNotEmpty()) {
                                            scheduleFlushLocked()
                                            break
                                        }
                                    } else if (isMedium) {
                                        if (activeLarge > 0) break
                                        val maxMed = minOf(SYNC_MEDIUM_CONCURRENCY, effectiveConcurrency)
                                        if (activeMediumOrLarge >= maxMed) break
                                        val idleAndClean = activeWorkers == 0 && pendingWrites.isEmpty() && activeFlushCount == 0
                                        if (!idleAndClean && inFlightBytes + reserveBytes > inFlightLimitBytes) {
                                            if (pendingWrites.isNotEmpty() && activeFlushCount == 0) {
                                                scheduleFlushLocked()
                                            }
                                            break
                                        }
                                    } else {
                                        if (activeLarge > 0) break
                                        val idleAndClean = activeWorkers == 0 && pendingWrites.isEmpty() && activeFlushCount == 0
                                        if (!idleAndClean && inFlightBytes + reserveBytes > inFlightLimitBytes) {
                                            if (pendingWrites.isNotEmpty() && activeFlushCount == 0) {
                                                scheduleFlushLocked()
                                            }
                                            break
                                        }
                                    }

                                    downloadQueue.removeFirst()
                                    activeWorkers++
                                    if (isMedium || isLarge) activeMediumOrLarge++
                                    if (isLarge) activeLarge++
                                    inFlightBytes += reserveBytes
                                    toLaunch.add(
                                        AdmittedWork(
                                            item = next,
                                            reserveBytes = reserveBytes,
                                            isMedium = isMedium,
                                            isLarge = isLarge,
                                            workerEpoch = rateLimitEpoch,
                                        ),
                                    )
                                }

                                if (fatalError != null) {
                                    doneLoop = true
                                    return@withLock
                                }

                                if (toLaunch.isEmpty() && downloadQueue.isEmpty() && activeWorkers == 0) {
                                    if (pendingWrites.isNotEmpty()) {
                                        scheduleFlushLocked()
                                    }
                                    if (activeFlushCount == 0 && pendingWrites.isEmpty()) {
                                        doneLoop = true
                                        return@withLock
                                    }
                                }

                                if (blockedByTimer && toLaunch.isEmpty()) {
                                    timerDelayMs = maxOf(1L, rateLimitUntilMs - monotonicMs())
                                }
                            }

                            // Launch admitted workers outside stateMutex with UNDISPATCHED start so
                            // dispatch order is strictly deterministic while async I/O runs concurrently.
                            for (work in toLaunch) {
                                val job = poolScope.launch(start = CoroutineStart.UNDISPATCHED) {
                                    runWorker(work)
                                }
                                stateMutex.withLock {
                                    launchedJobs.add(job)
                                }
                            }

                            if (doneLoop) break

                            val delayMs = timerDelayMs
                            if (delayMs != null) {
                                withTimeoutOrNull(delayMs) {
                                    wakeChannel.receive()
                                }
                            } else {
                                wakeChannel.receive()
                            }
                        }
                    } finally {
                        while (true) {
                            val running = stateMutex.withLock { launchedJobs.filter { !it.isCompleted } }
                            if (running.isEmpty()) break
                            running.joinAll()
                        }

                        stateMutex.withLock {
                            if (fatalError == null && pendingWrites.isNotEmpty()) {
                                scheduleFlushLocked()
                            } else {
                                while (pendingWrites.isNotEmpty()) {
                                    val item = pendingWrites.removeFirst()
                                    inFlightBytes = maxOf(0L, inFlightBytes - item.reservedBytes)
                                    item.cipher = ""
                                }
                                pendingWriteBytes = 0L
                            }
                        }

                        while (true) {
                            val running = stateMutex.withLock { launchedJobs.filter { !it.isCompleted } }
                            if (running.isEmpty()) break
                            running.joinAll()
                        }
                        wakeChannel.close()
                    }
                }

                if (fatalError != null) {
                    throw fatalError!!
                }
            }

            failedDownloads.sortBy { it.idx }
            if (failedDownloads.isNotEmpty() && downloadedCount == 0) {
                throw failedDownloads.first().error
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
            val resolvedScope = if (settingsJson != null) {
                resolveOfflineCacheScope(settingsJson)
            } else if (!switchedAccount && existingRaw != null) {
                SettingsJson.normalizeOfflineCacheScope(existingRaw.offlineCacheScope)
            } else {
                DEFAULT_OFFLINE_CACHE_SCOPE
            }
            val resolvedOutbox = if (settingsJson != null) {
                settingsJson.offlineEditOutbox
            } else if (!switchedAccount && existingRaw != null) {
                existingRaw.offlineEditOutbox
            } else {
                false
            }
            val resolvedMaxFailed = if (settingsJson != null) {
                resolveMaxFailedAttempts(settingsJson)
            } else if (!switchedAccount && existingRaw != null && existingRaw.maxFailedAttempts > 0) {
                existingRaw.maxFailedAttempts
            } else {
                DEFAULT_MAX_FAILED_ATTEMPTS
            }
            val resolvedDeviceId = deviceId?.trim()?.takeIf { it.isNotEmpty() }
                ?: if (!switchedAccount) existingRaw?.deviceId?.trim()?.takeIf { it.isNotEmpty() } else null
                ?: "dev-${generateLocalKey()}"
            val resolvedDeviceLabel = deviceLabel?.trim()?.takeIf { it.isNotEmpty() }
                ?: if (!switchedAccount) existingRaw?.deviceLabel?.trim()?.takeIf { it.isNotEmpty() } else null

            val finalEntries = newEntries.filterNotNull()
            val manifest = VaultManifest(
                schemaVersion = 1,
                syncedAt = now,
                totpEnabled = resolvedTotp,
                entries = finalEntries,
            )
            val manifestEntity = buildManifestEntity(manifest, filePassword, now, acctKey)

            val metaEntity = DeviceMetaEntity(
                id = acctKey,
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
                deviceId = resolvedDeviceId,
                deviceLabel = resolvedDeviceLabel,
                offlineCacheScope = resolvedScope,
                offlineEditOutbox = resolvedOutbox,
                maxFailedAttempts = resolvedMaxFailed,
                duressCipher = if (!switchedAccount) existingRaw?.duressCipher else null,
            )

            // Commit metadata + manifest BEFORE deleting stale blobs for crash safety.
            store.commitVaultUpdate(meta = metaEntity, manifest = manifestEntity)
            committed = true

            // Reset lockout failure counter & lock flag on authenticated re-sync while preserving
            // failedTimestamps so intrusion alerts remain visible until acknowledged.
            val existingLockout = store.getLockoutState(acctKey)?.toDomain()
            if (existingLockout != null && (existingLockout.failedCount != 0 || existingLockout.locked || existingLockout.cooldownUntil != 0L)) {
                runCatching {
                    saveLockoutState(
                        existingLockout.copy(
                            failedCount = 0,
                            locked = false,
                            cooldownUntil = 0L,
                            lockedAt = null,
                        ),
                    )
                }
            }

            val staleKeys = existingKeys.filter { it !in keptLocalKeys }
            deleteBlobFiles(staleKeys, acctKey)

            val removedCount = prevById.keys.count { it !in currentIds }
            return VaultSyncResult(
                manifest = manifest,
                syncedCount = syncedCount,
                skippedLargeCount = skippedLargeCount,
                removedCount = removedCount,
                downloadedCount = downloadedCount,
                skippedScopeCount = skippedScopeCount,
                partialFailures = failedDownloads.size,
                failedEntryIds = failedDownloads.map { it.id },
                lastFailureReason = failedDownloads.firstOrNull()?.let { formatSafeSyncError(it.error) },
                accountKey = acctKey,
                deviceId = resolvedDeviceId,
                deviceLabel = resolvedDeviceLabel,
            )
        } catch (t: Throwable) {
            if (!committed && writtenLocalKeys.isNotEmpty()) {
                withContext(NonCancellable) {
                    runCatching { deleteBlobFiles(writtenLocalKeys, acctKey) }
                }
            }
            throw t
        }
    }

    // ---- Incremental Local Cache Mutations ----------------------------------

    suspend fun cacheUpsertedNote(
        filePassword: CharArray,
        entry: DriveFileEntry,
        cipher: String,
        settingsJson: SettingsJson? = null,
        maxFileBytes: Long? = null,
        accountKey: String = PRIMARY_ACCOUNT_KEY,
    ): DriveFileEntry? {
        if (entry.id.isBlank()) return null
        val acctKey = normalizeAccountKey(accountKey)
        val rawMeta = store.getDeviceMeta(acctKey) ?: return null

        val now = clock()
        val manifest = readDecryptedManifest(filePassword, acctKey) ?: VaultManifest(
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
        val cipherBytes = utf8ByteLength(cipher)
        val size = entry.size ?: cipherBytes
        val scopeExcluded = settingsJson != null && !isNoteInOfflineScope(entry.id, settingsJson)
        val tooLarge = !scopeExcluded && (
            exceedsSizeLimit(entry.size, effectiveMaxBytes) ||
                (effectiveMaxBytes != Long.MAX_VALUE && cipherBytes > effectiveMaxBytes)
            )
        val skipCache = scopeExcluded || tooLarge
        val skipReason = when {
            scopeExcluded -> SKIP_REASON_SCOPE_EXCLUDED
            tooLarge -> SKIP_REASON_TOO_LARGE
            else -> null
        }

        val existingIndex = manifest.entries.indexOfFirst { it.id == entry.id }
        val existing = manifest.entries.getOrNull(existingIndex)
        val oldLocalKey = existing?.localKey
        val newLocalKey = if (skipCache) null else generateLocalKey()

        if (!skipCache && newLocalKey != null) {
            ensureBlobDirExists(acctKey)
            writeBlobFile(newLocalKey, cipher, acctKey)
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
            cached = !skipCache,
            skipReason = skipReason,
            localKey = newLocalKey,
            pendingOfflineSync = entry.pendingOfflineSync,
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
        val manifestEntity = buildManifestEntity(nextManifest, filePassword, now, acctKey)
        val nextMeta = rawMeta.copy(
            offlineCacheScope = if (settingsJson != null) resolveOfflineCacheScope(settingsJson) else rawMeta.offlineCacheScope,
            lastSyncAt = now,
            updatedAt = now,
        )
        store.commitVaultUpdate(meta = nextMeta, manifest = manifestEntity)

        if (oldLocalKey != null && oldLocalKey != newLocalKey) {
            deleteBlobFiles(listOf(oldLocalKey), acctKey)
        }

        return updatedEntry
    }

    suspend fun cacheRenamedNote(
        filePassword: CharArray,
        id: String,
        newName: String,
        accountKey: String = PRIMARY_ACCOUNT_KEY,
    ): DriveFileEntry? {
        if (id.isBlank()) return null
        val acctKey = normalizeAccountKey(accountKey)
        val rawMeta = store.getDeviceMeta(acctKey) ?: return null
        val manifest = readDecryptedManifest(filePassword, acctKey) ?: return null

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
        val manifestEntity = buildManifestEntity(nextManifest, filePassword, now, acctKey)
        val nextMeta = rawMeta.copy(lastSyncAt = now, updatedAt = now)
        store.commitVaultUpdate(meta = nextMeta, manifest = manifestEntity)
        return updatedEntry
    }

    suspend fun cacheDeletedNote(
        filePassword: CharArray,
        id: String,
        accountKey: String = PRIMARY_ACCOUNT_KEY,
    ): Boolean {
        if (id.isBlank()) return false
        val acctKey = normalizeAccountKey(accountKey)
        val rawMeta = store.getDeviceMeta(acctKey) ?: return false
        val manifest = readDecryptedManifest(filePassword, acctKey) ?: return false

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
        val manifestEntity = buildManifestEntity(nextManifest, filePassword, now, acctKey)
        val nextMeta = rawMeta.copy(lastSyncAt = now, updatedAt = now)
        store.commitVaultUpdate(meta = nextMeta, manifest = manifestEntity)

        if (removedLocalKey != null) {
            deleteBlobFiles(listOf(removedLocalKey), acctKey)
        }
        return true
    }

    suspend fun cacheUpdatedSettings(
        filePassword: CharArray? = null,
        settingsCipher: String? = null,
        settingsJson: SettingsJson? = null,
        totpEnabled: Boolean? = null,
        accountKey: String = PRIMARY_ACCOUNT_KEY,
        deviceLabel: String? = null,
    ): TrustedDeviceMeta? {
        val acctKey = normalizeAccountKey(accountKey)
        val rawMeta = store.getDeviceMeta(acctKey) ?: return null
        val now = clock()
        val ttlDays = if (settingsJson != null) resolveTtlDays(settingsJson) else rawMeta.ttlDays
        val maxFileMb = if (settingsJson != null) resolveMaxOfflineFileMb(settingsJson) else rawMeta.maxFileMb
        val deviceEpoch = settingsJson?.device_epoch?.coerceAtLeast(0) ?: rawMeta.deviceEpoch
        val resolvedTotp = resolveTotpEnabled(totpEnabled, settingsJson, rawMeta.totpEnabledHint)
        val resolvedScope = if (settingsJson != null) resolveOfflineCacheScope(settingsJson) else rawMeta.offlineCacheScope
        val resolvedOutbox = settingsJson?.offlineEditOutbox ?: rawMeta.offlineEditOutbox
        val resolvedMaxFailed = if (settingsJson != null) resolveMaxFailedAttempts(settingsJson) else rawMeta.maxFailedAttempts

        val manifestEntity = if (filePassword != null) {
            readDecryptedManifest(filePassword, acctKey)?.let { manifest ->
                buildManifestEntity(
                    manifest = manifest.copy(
                        schemaVersion = 1,
                        syncedAt = now,
                        totpEnabled = resolvedTotp,
                    ),
                    filePassword = filePassword,
                    updatedAt = now,
                    accountKey = acctKey,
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
            deviceLabel = deviceLabel?.trim()?.takeIf { it.isNotEmpty() } ?: rawMeta.deviceLabel,
            offlineCacheScope = resolvedScope,
            offlineEditOutbox = resolvedOutbox,
            maxFailedAttempts = resolvedMaxFailed,
            lastSyncAt = now,
            updatedAt = now,
        )
        store.commitVaultUpdate(meta = nextMeta, manifest = manifestEntity)

        val unwrappedConfig = blobProtector.unwrap(nextMeta.wrappedConfigCipher)
        val unwrappedSettings = settingsCipher ?: nextMeta.wrappedSettingsCipher?.let { blobProtector.unwrap(it) }
        val unwrappedDuress = nextMeta.duressCipher?.let { runCatching { blobProtector.unwrap(it) }.getOrNull() }
        return nextMeta.toDomain(
            configCipher = unwrappedConfig,
            settingsCipher = unwrappedSettings,
            duressCipher = unwrappedDuress,
        )
    }

    suspend fun cacheUpdatedConfig(
        filePassword: CharArray? = null,
        configCipher: String? = null,
        settingsCipher: String? = null,
        settingsJson: SettingsJson? = null,
        totpEnabled: Boolean? = null,
        accountKey: String = PRIMARY_ACCOUNT_KEY,
        deviceLabel: String? = null,
    ): TrustedDeviceMeta? {
        val acctKey = normalizeAccountKey(accountKey)
        val rawMeta = store.getDeviceMeta(acctKey) ?: return null
        val now = clock()
        val ttlDays = if (settingsJson != null) resolveTtlDays(settingsJson) else rawMeta.ttlDays
        val maxFileMb = if (settingsJson != null) resolveMaxOfflineFileMb(settingsJson) else rawMeta.maxFileMb
        val deviceEpoch = settingsJson?.device_epoch?.coerceAtLeast(0) ?: rawMeta.deviceEpoch
        val resolvedTotp = resolveTotpEnabled(totpEnabled, settingsJson, rawMeta.totpEnabledHint)
        val resolvedScope = if (settingsJson != null) resolveOfflineCacheScope(settingsJson) else rawMeta.offlineCacheScope
        val resolvedOutbox = settingsJson?.offlineEditOutbox ?: rawMeta.offlineEditOutbox
        val resolvedMaxFailed = if (settingsJson != null) resolveMaxFailedAttempts(settingsJson) else rawMeta.maxFailedAttempts

        val manifestEntity = if (filePassword != null) {
            readDecryptedManifest(filePassword, acctKey)?.let { manifest ->
                buildManifestEntity(
                    manifest = manifest.copy(
                        schemaVersion = 1,
                        syncedAt = now,
                        totpEnabled = resolvedTotp,
                    ),
                    filePassword = filePassword,
                    updatedAt = now,
                    accountKey = acctKey,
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
            deviceLabel = deviceLabel?.trim()?.takeIf { it.isNotEmpty() } ?: rawMeta.deviceLabel,
            offlineCacheScope = resolvedScope,
            offlineEditOutbox = resolvedOutbox,
            maxFailedAttempts = resolvedMaxFailed,
            lastSyncAt = now,
            updatedAt = now,
        )
        store.commitVaultUpdate(meta = nextMeta, manifest = manifestEntity)

        val unwrappedConfig = configCipher ?: blobProtector.unwrap(nextMeta.wrappedConfigCipher)
        val unwrappedSettings = settingsCipher ?: nextMeta.wrappedSettingsCipher?.let { blobProtector.unwrap(it) }
        val unwrappedDuress = nextMeta.duressCipher?.let { runCatching { blobProtector.unwrap(it) }.getOrNull() }
        return nextMeta.toDomain(
            configCipher = unwrappedConfig,
            settingsCipher = unwrappedSettings,
            duressCipher = unwrappedDuress,
        )
    }

    // ---- Double-Encrypted Crash-Recovery Edit Drafts (`edit_drafts`) --------

    /**
     * Persists a double-encrypted (`CryptoEngine.encryptVerified` + Keystore [BlobProtector])
     * crash-recovery edit draft for a standard (non-sensitive) note.
     *
     * **HARD SECURITY INVARIANT**: Strictly refuses when [isSensitive] is `true` — Sensitive Notes
     * are NEVER written to `edit_drafts` or local disk.
     *
     * @return `true` if persisted, `false` if refused (e.g. sensitive note or blank noteId).
     */
    suspend fun saveEditDraft(
        noteId: String,
        noteName: String,
        contentHtml: String,
        baseHash: String? = null,
        isSensitive: Boolean,
        filePassword: CharArray,
        accountKey: String = PRIMARY_ACCOUNT_KEY,
    ): Boolean {
        if (isSensitive) return false
        val cleanNoteId = noteId.trim()
        if (cleanNoteId.isEmpty()) return false
        require(filePassword.isNotEmpty()) { "saveEditDraft requires non-empty filePassword" }

        val acctKey = normalizeAccountKey(accountKey)
        val now = clock()
        val record = EditDraftRecord(
            noteId = cleanNoteId,
            noteName = noteName,
            contentHtml = contentHtml,
            baseHash = baseHash,
            savedAt = now,
        )
        val serialized = VaultJson.encodeToString(EditDraftRecord.serializer(), record)
        val innerCipher = crypto.encryptVerified(serialized, filePassword)
        val wrappedCipher = blobProtector.wrap(innerCipher)
        val draftKey = makeDraftKey(acctKey, cleanNoteId)

        store.saveEditDraft(
            EditDraftEntity(
                draftKey = draftKey,
                accountKey = acctKey,
                noteId = cleanNoteId,
                updatedAt = now,
                wrappedCipher = wrappedCipher,
            ),
        )
        return true
    }

    /**
     * Loads and decrypts a crash-recovery draft for [noteId].
     * If the stored draft is corrupted, undecryptable, or mismatched, auto-deletes the corrupted
     * record cleanly and returns `null`.
     */
    suspend fun loadEditDraft(
        noteId: String,
        filePassword: CharArray,
        accountKey: String = PRIMARY_ACCOUNT_KEY,
    ): EditDraftRecord? {
        val cleanNoteId = noteId.trim()
        if (cleanNoteId.isEmpty() || filePassword.isEmpty()) return null
        val acctKey = normalizeAccountKey(accountKey)
        val draftKey = makeDraftKey(acctKey, cleanNoteId)
        val entity = store.getEditDraft(draftKey) ?: return null

        return try {
            val innerCipher = blobProtector.unwrap(entity.wrappedCipher)
            if (innerCipher.isBlank()) throw IllegalStateException("Empty edit draft ciphertext")
            val plain = crypto.decryptData(innerCipher, filePassword)
            val parsed = VaultJson.decodeFromString(EditDraftRecord.serializer(), plain)
            if (parsed.noteId != cleanNoteId) {
                throw IllegalStateException("Edit draft noteId mismatch")
            }
            parsed
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            runCatching { store.deleteEditDraft(draftKey) }
            null
        }
    }

    suspend fun deleteEditDraft(
        noteId: String,
        accountKey: String = PRIMARY_ACCOUNT_KEY,
    ): Boolean {
        val cleanNoteId = noteId.trim()
        if (cleanNoteId.isEmpty()) return false
        val draftKey = makeDraftKey(normalizeAccountKey(accountKey), cleanNoteId)
        store.deleteEditDraft(draftKey)
        return true
    }

    suspend fun clearEditDrafts(accountKey: String = PRIMARY_ACCOUNT_KEY): Int {
        return store.clearEditDrafts(normalizeAccountKey(accountKey))
    }

    suspend fun listEditDraftNoteIds(accountKey: String = PRIMARY_ACCOUNT_KEY): List<String> {
        return store.getEditDraftsForAccount(normalizeAccountKey(accountKey))
            .map { it.noteId }
            .distinct()
    }

    // ---- Double-Encrypted Offline Outbox (`offline_outbox`) -----------------

    suspend fun enqueueOfflineOutboxOp(
        op: OfflineOutboxOp,
        filePassword: CharArray,
        accountKey: String = op.accountKey,
    ): OfflineOutboxOp {
        require(op.opType in OfflineOutboxOp.VALID_OP_TYPES) {
            "Unsupported offline outbox opType: ${op.opType}"
        }
        require(op.noteId.isNotBlank()) { "Offline outbox op requires noteId" }
        require(filePassword.isNotEmpty()) { "enqueueOfflineOutboxOp requires non-empty filePassword" }

        val acctKey = normalizeAccountKey(accountKey)
        val now = clock()
        val normalizedOp = op.copy(
            opId = op.opId.trim().ifEmpty { generateLocalKey() },
            accountKey = acctKey,
            noteId = op.noteId.trim(),
            createdAt = if (op.createdAt > 0L) op.createdAt else now,
            updatedAt = if (op.updatedAt > 0L) op.updatedAt else now,
        )
        val serialized = VaultJson.encodeToString(OfflineOutboxOp.serializer(), normalizedOp)
        val innerCipher = crypto.encryptVerified(serialized, filePassword)
        val wrappedPayload = blobProtector.wrap(innerCipher)

        store.saveOutboxOp(
            OfflineOutboxEntity(
                opId = normalizedOp.opId,
                accountKey = acctKey,
                noteId = normalizedOp.noteId,
                opType = normalizedOp.opType,
                wrappedPayload = wrappedPayload,
                createdAt = normalizedOp.createdAt,
                updatedAt = normalizedOp.updatedAt,
            ),
        )
        return normalizedOp
    }

    suspend fun listOfflineOutboxOps(
        filePassword: CharArray,
        accountKey: String = PRIMARY_ACCOUNT_KEY,
    ): List<OfflineOutboxOp> {
        require(filePassword.isNotEmpty()) { "listOfflineOutboxOps requires non-empty filePassword" }
        val acctKey = normalizeAccountKey(accountKey)
        val rows = store.getOutboxOps(acctKey)
        return rows.map { row ->
            val innerCipher = blobProtector.unwrap(row.wrappedPayload)
            val plain = crypto.decryptData(innerCipher, filePassword)
            VaultJson.decodeFromString(OfflineOutboxOp.serializer(), plain)
        }
    }

    suspend fun countOfflineOutboxOps(accountKey: String = PRIMARY_ACCOUNT_KEY): Int {
        return store.countOutboxOps(normalizeAccountKey(accountKey))
    }

    suspend fun deleteOfflineOutboxOp(opId: String): Boolean {
        if (opId.isBlank()) return false
        store.deleteOutboxOp(opId.trim())
        return true
    }

    suspend fun clearOfflineOutbox(accountKey: String = PRIMARY_ACCOUNT_KEY): Int {
        return store.clearOutboxOps(normalizeAccountKey(accountKey))
    }

    // ---- Stats & Local Security Preferences ---------------------------------

    suspend fun getCachedVaultStats(accountKey: String = PRIMARY_ACCOUNT_KEY): CachedVaultStats {
        val acctKey = normalizeAccountKey(accountKey)
        val rawMeta = store.getDeviceMeta(acctKey)
        val targetDir = blobDirFor(acctKey)
        val (count, totalBytes) = withContext(ioDispatcher) {
            if (!targetDir.isDirectory) {
                0 to 0L
            } else {
                val files = targetDir.listFiles()?.filter { it.isFile && isValidLocalKey(it.name) }.orEmpty()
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
            accountKey = acctKey,
            deviceId = rawMeta?.deviceId?.takeIf { it.isNotBlank() },
            deviceLabel = rawMeta?.deviceLabel?.takeIf { it.isNotBlank() },
            offlineCacheScope = SettingsJson.normalizeOfflineCacheScope(rawMeta?.offlineCacheScope),
            offlineEditOutbox = rawMeta?.offlineEditOutbox ?: false,
            maxFailedAttempts = rawMeta?.maxFailedAttempts?.takeIf { it > 0 } ?: DEFAULT_MAX_FAILED_ATTEMPTS,
        )
    }

    suspend fun getLocalSecurityPrefs(): LocalSecurityPrefs {
        val entity = store.getLocalPrefs()
        val savePromptPref = store.getPref(PREF_AUTOFILL_SAVE_PROMPT)?.prefValue
        val savePromptEnabled = savePromptPref?.trim()?.equals("false", ignoreCase = true) != true
        val blockScreenshotsPref = store.getPref(PREF_BLOCK_SCREENSHOTS)?.prefValue?.trim()
        val blockScreenshots = when {
            blockScreenshotsPref.equals("true", ignoreCase = true) -> true
            blockScreenshotsPref.equals("false", ignoreCase = true) -> false
            else -> ScreenProtectionPolicy.DEFAULT_BLOCK_SCREENSHOTS
        }
        val storedUnlockMode = VaultUnlockMode.fromWireValue(store.getPref(PREF_UNLOCK_MODE)?.prefValue)
        val unlockMode = if (storedUnlockMode != null) {
            storedUnlockMode
        } else if (entity?.requireMasterWithBiometrics == true) {
            VaultUnlockMode.MASTER_AND_BIOMETRICS
        } else {
            val activeKey = getActiveAccountKey()
            val activeMeta = store.getDeviceMeta(activeKey)
            if (!activeMeta?.biometricWrappedFilePassword.isNullOrBlank()) {
                VaultUnlockMode.BIOMETRICS
            } else {
                VaultUnlockMode.MASTER_PASSWORD_ONLY
            }
        }
        val expiryNotificationsEnabled = store.getPref(PREF_EXPIRY_NOTIFICATIONS)?.prefValue
            ?.trim()?.equals("true", ignoreCase = true) == true
        val dailyUpdateCheckEnabled = store.getPref(PREF_DAILY_UPDATE_CHECK)?.prefValue
            ?.trim()?.equals("true", ignoreCase = true) == true
        val lastUpdateCheckAtMs = store.getPref(PREF_LAST_UPDATE_CHECK_AT)?.prefValue
            ?.trim()?.toLongOrNull()?.coerceAtLeast(0L) ?: 0L
        val latestKnownReleaseTag = store.getPref(PREF_LATEST_RELEASE_TAG)?.prefValue
            ?.trim()?.takeIf { it.isNotEmpty() }
        val latestKnownReleaseVersion = store.getPref(PREF_LATEST_RELEASE_VERSION)?.prefValue
            ?.trim()?.takeIf { it.isNotEmpty() }
        return LocalSecurityPrefs(
            requireMasterWithBiometrics = unlockMode == VaultUnlockMode.MASTER_AND_BIOMETRICS,
            blockOnRootTamper = entity?.blockOnRootTamper ?: false,
            autofillSavePromptEnabled = savePromptEnabled,
            blockScreenshots = blockScreenshots,
            unlockMode = unlockMode,
            expiryNotificationsEnabled = expiryNotificationsEnabled,
            dailyUpdateCheckEnabled = dailyUpdateCheckEnabled,
            lastUpdateCheckAtMs = lastUpdateCheckAtMs,
            latestKnownReleaseTag = latestKnownReleaseTag,
            latestKnownReleaseVersion = latestKnownReleaseVersion,
        )
    }

    suspend fun saveLocalSecurityPrefs(prefs: LocalSecurityPrefs) {
        val existing = store.getLocalPrefs()
        val resolvedMode = if (
            prefs.unlockMode == VaultUnlockMode.MASTER_PASSWORD_ONLY &&
            prefs.requireMasterWithBiometrics
        ) {
            VaultUnlockMode.MASTER_AND_BIOMETRICS
        } else {
            prefs.unlockMode
        }
        val resolvedRequireMaster = resolvedMode == VaultUnlockMode.MASTER_AND_BIOMETRICS
        store.saveLocalPrefs(
            LocalPrefsEntity(
                id = PRIMARY_ROW_ID,
                requireMasterWithBiometrics = resolvedRequireMaster,
                blockOnRootTamper = prefs.blockOnRootTamper,
                prefValue = existing?.prefValue,
            ),
        )
        store.savePref(
            LocalPrefsEntity(
                id = PREF_UNLOCK_MODE,
                prefValue = resolvedMode.wireValue,
            ),
        )
        store.savePref(
            LocalPrefsEntity(
                id = PREF_AUTOFILL_SAVE_PROMPT,
                prefValue = if (prefs.autofillSavePromptEnabled) "true" else "false",
            ),
        )
        store.savePref(
            LocalPrefsEntity(
                id = PREF_BLOCK_SCREENSHOTS,
                prefValue = if (prefs.blockScreenshots) "true" else "false",
            ),
        )
        store.savePref(
            LocalPrefsEntity(
                id = PREF_EXPIRY_NOTIFICATIONS,
                prefValue = if (prefs.expiryNotificationsEnabled) "true" else "false",
            ),
        )
        store.savePref(
            LocalPrefsEntity(
                id = PREF_DAILY_UPDATE_CHECK,
                prefValue = if (prefs.dailyUpdateCheckEnabled) "true" else "false",
            ),
        )
        store.savePref(
            LocalPrefsEntity(
                id = PREF_LAST_UPDATE_CHECK_AT,
                prefValue = prefs.lastUpdateCheckAtMs.coerceAtLeast(0L).toString(),
            ),
        )
        val cleanTag = prefs.latestKnownReleaseTag?.trim()?.takeIf { it.isNotEmpty() }
        if (cleanTag != null) {
            store.savePref(LocalPrefsEntity(id = PREF_LATEST_RELEASE_TAG, prefValue = cleanTag))
        } else {
            store.deletePref(PREF_LATEST_RELEASE_TAG)
        }
        val cleanVer = prefs.latestKnownReleaseVersion?.trim()?.takeIf { it.isNotEmpty() }
        if (cleanVer != null) {
            store.savePref(LocalPrefsEntity(id = PREF_LATEST_RELEASE_VERSION, prefValue = cleanVer))
        } else {
            store.deletePref(PREF_LATEST_RELEASE_VERSION)
        }
    }

    suspend fun getExpiryNotificationSchedule(): List<ExpiryScheduleEntity> =
        store.getExpirySchedule()

    suspend fun replaceExpiryNotificationSchedule(entries: List<ExpiryScheduleEntity>) {
        store.replaceExpirySchedule(entries)
    }

    suspend fun clearExpiryNotificationSchedule() {
        store.clearExpirySchedule()
    }

    // ---- Double-Encrypted Passkeys Cache (`passkeys_cache`) -----------------

    suspend fun getCachedPasskeysCipher(accountKey: String = PRIMARY_ACCOUNT_KEY): String? {
        val raw = store.getPasskeysCache(normalizeAccountKey(accountKey)) ?: return null
        return runCatching { blobProtector.unwrap(raw.wrappedPasskeysCipher) }
            .getOrNull()
            ?.takeIf { it.isNotBlank() }
    }

    suspend fun saveCachedPasskeysCipher(
        cipher: String,
        accountKey: String = PRIMARY_ACCOUNT_KEY,
    ) {
        val acctKey = normalizeAccountKey(accountKey)
        val wrapped = blobProtector.wrap(cipher)
        store.savePasskeysCache(
            PasskeysCacheEntity(
                accountKey = acctKey,
                wrappedPasskeysCipher = wrapped,
                updatedAt = clock(),
            ),
        )
    }

    suspend fun deleteCachedPasskeysCipher(accountKey: String = PRIMARY_ACCOUNT_KEY) {
        store.deletePasskeysCache(normalizeAccountKey(accountKey))
    }

    suspend fun isAutofillSavePromptEnabled(): Boolean {
        val raw = store.getPref(PREF_AUTOFILL_SAVE_PROMPT)?.prefValue
        return raw?.trim()?.equals("false", ignoreCase = true) != true
    }

    // ---- Private Helpers ----------------------------------------------------

    private fun buildManifestEntity(
        manifest: VaultManifest,
        filePassword: CharArray,
        updatedAt: Long,
        accountKey: String = PRIMARY_ACCOUNT_KEY,
    ): VaultManifestEntity {
        val serialized = VaultJson.encodeToString(VaultManifest.serializer(), manifest)
        val encrypted = crypto.encryptVerified(serialized, filePassword)
        val wrapped = blobProtector.wrap(encrypted)
        return VaultManifestEntity(
            id = normalizeAccountKey(accountKey),
            wrappedManifestCipher = wrapped,
            updatedAt = updatedAt,
        )
    }

    private fun blobDirFor(accountKey: String): File {
        val clean = normalizeAccountKey(accountKey)
        if (clean == PRIMARY_ACCOUNT_KEY) return blobDir
        val safeSlot = clean.replace(Regex("[^A-Za-z0-9_-]"), "_")
        return File(blobDir, "slot_$safeSlot")
    }

    private suspend fun ensureBlobDirExists(accountKey: String = PRIMARY_ACCOUNT_KEY) = withContext(ioDispatcher) {
        val dir = blobDirFor(accountKey)
        if (!dir.exists()) {
            dir.mkdirs()
        }
    }

    private suspend fun listBlobKeys(accountKey: String = PRIMARY_ACCOUNT_KEY): Set<String> = withContext(ioDispatcher) {
        val dir = blobDirFor(accountKey)
        if (!dir.isDirectory) return@withContext emptySet()
        dir.listFiles()
            ?.asSequence()
            ?.filter { it.isFile && isValidLocalKey(it.name) }
            ?.map { it.name }
            ?.toSet()
            ?: emptySet()
    }

    private suspend fun writeBlobFile(
        localKey: String,
        cipher: String,
        accountKey: String = PRIMARY_ACCOUNT_KEY,
    ) = withContext(ioDispatcher) {
        require(isValidLocalKey(localKey)) { "Invalid opaque blob key format." }
        val dir = blobDirFor(accountKey)
        if (!dir.exists()) {
            dir.mkdirs()
        }
        File(dir, localKey).writeText(cipher, Charsets.UTF_8)
    }

    private suspend fun deleteBlobFiles(
        keys: Iterable<String>,
        accountKey: String = PRIMARY_ACCOUNT_KEY,
    ) = withContext(ioDispatcher) {
        val dir = blobDirFor(accountKey)
        if (!dir.isDirectory) return@withContext
        for (key in keys) {
            if (isValidLocalKey(key)) {
                File(dir, key).delete()
            }
        }
    }

    private suspend fun clearBlobDir(accountKey: String = PRIMARY_ACCOUNT_KEY) = withContext(ioDispatcher) {
        val clean = normalizeAccountKey(accountKey)
        if (clean == PRIMARY_ACCOUNT_KEY) {
            if (!blobDir.isDirectory) return@withContext
            blobDir.listFiles()?.forEach { child ->
                if (child.isFile) {
                    child.delete()
                }
            }
        } else {
            val slotDir = blobDirFor(clean)
            if (slotDir.exists()) {
                slotDir.deleteRecursively()
            }
        }
    }

    private suspend fun clearAllBlobDirs() = withContext(ioDispatcher) {
        if (!blobDir.isDirectory) return@withContext
        blobDir.listFiles()?.forEach { child ->
            child.deleteRecursively()
        }
    }

    private fun DeviceMetaEntity.toDomain(
        configCipher: String,
        settingsCipher: String?,
        duressCipher: String?,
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
        accountKey = id,
        deviceId = deviceId?.takeIf { it.isNotBlank() },
        deviceLabel = deviceLabel?.takeIf { it.isNotBlank() },
        offlineCacheScope = SettingsJson.normalizeOfflineCacheScope(offlineCacheScope),
        offlineEditOutbox = offlineEditOutbox,
        maxFailedAttempts = maxFailedAttempts.takeIf { it > 0 } ?: DEFAULT_MAX_FAILED_ATTEMPTS,
        duressCipher = duressCipher,
    )

    private fun LockoutStateEntity.toDomain(): LockoutStateRecord {
        val timestamps = runCatching {
            VaultJson.decodeFromString(ListSerializer(Long.serializer()), failedTimestampsJson)
        }.getOrDefault(emptyList())
        return LockoutStateRecord(
            accountKey = accountKey,
            failedCount = failedCount.coerceAtLeast(0),
            locked = locked,
            cooldownUntil = cooldownUntil.coerceAtLeast(0L),
            lockedAt = lockedAt,
            lastFailedAt = lastFailedAt,
            failedTimestamps = timestamps,
        )
    }

    private fun LockoutStateRecord.toEntity(): LockoutStateEntity {
        val serializedTs = VaultJson.encodeToString(ListSerializer(Long.serializer()), failedTimestamps)
        return LockoutStateEntity(
            accountKey = accountKey,
            failedCount = failedCount.coerceAtLeast(0),
            locked = locked,
            cooldownUntil = cooldownUntil.coerceAtLeast(0L),
            lockedAt = lockedAt,
            lastFailedAt = lastFailedAt,
            failedTimestampsJson = serializedTs,
        )
    }

    companion object {
        const val PRIMARY_ACCOUNT_KEY: String = PRIMARY_ROW_ID
        const val DEFAULT_OFFLINE_TTL_DAYS: Int = 30
        const val DEFAULT_OFFLINE_MAX_FILE_MB: Int = 25
        const val DEFAULT_MAX_FAILED_ATTEMPTS: Int = SettingsJson.DEFAULT_MAX_FAILED_ATTEMPTS
        const val MAX_FAILED_MASTER_ATTEMPTS: Int = 10
        const val MAX_FAILED_TOTP_ATTEMPTS: Int = 5
        const val DEFAULT_OFFLINE_CACHE_SCOPE: String = SettingsJson.DEFAULT_OFFLINE_CACHE_SCOPE

        const val SYNC_MAX_CONCURRENCY: Int = 6
        const val SYNC_MEDIUM_CONCURRENCY: Int = 2
        const val SYNC_LARGE_CONCURRENCY: Int = 1
        const val SYNC_MEDIUM_BYTES: Long = 1L * 1024L * 1024L
        const val SYNC_LARGE_BYTES: Long = 4L * 1024L * 1024L
        const val SYNC_MAX_INFLIGHT_BYTES: Long = 14L * 1024L * 1024L
        const val SYNC_BATCH_MAX_COUNT: Int = 5
        const val SYNC_BATCH_MAX_BYTES: Long = 1L * 1024L * 1024L
        const val SYNC_UNKNOWN_SMALL_ESTIMATE_BYTES: Long = 64L * 1024L
        const val SYNC_RAMP_UP_SUCCESSES: Int = 6

        const val SKIP_REASON_TOO_LARGE: String = "too_large"
        const val SKIP_REASON_SCOPE_EXCLUDED: String = "scope_excluded"
        const val SKIP_REASON_DOWNLOAD_FAILED: String = "download_failed"

        internal const val PREF_BROWSER_DEVICE_ID: String = "browser_device_id"
        internal const val PREF_ACTIVE_ACCOUNT_KEY: String = "active_account_key"
        internal const val PREF_OVERRIDE_AUTH_PREFIX: String = "override_auth:"
        internal const val PREF_DURESS_CIPHER_PREFIX: String = "duress_cipher:"
        internal const val PREF_LOCKOUT_RECORD_PREFIX: String = "lockout_record:"
        internal const val PREF_AUTOFILL_SAVE_PROMPT: String = "autofill_save_prompt_enabled"
        internal const val PREF_BLOCK_SCREENSHOTS: String = "block_screenshots"
        internal const val PREF_UNLOCK_MODE: String = "unlock_mode"
        internal const val PREF_EXPIRY_NOTIFICATIONS: String = "expiry_notifications_enabled"
        internal const val PREF_DAILY_UPDATE_CHECK: String = "daily_update_check_enabled"
        internal const val PREF_LAST_UPDATE_CHECK_AT: String = "last_update_check_at_ms"
        internal const val PREF_LATEST_RELEASE_TAG: String = "latest_known_release_tag"
        internal const val PREF_LATEST_RELEASE_VERSION: String = "latest_known_release_version"

        private const val MS_PER_DAY: Long = 24L * 60L * 60L * 1000L
        private const val BYTES_PER_MB: Long = 1024L * 1024L
        private const val MAX_LOCKOUT_TIMESTAMPS: Int = 20
        private const val GOOGLE_APPS_MIME_PREFIX: String = "application/vnd.google-apps."
        private val COOLDOWN_SCHEDULE_MS: LongArray = longArrayOf(0L, 0L, 2_000L, 5_000L, 15_000L, 30_000L)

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

        fun resolveOfflineCacheScope(settingsJson: SettingsJson?): String {
            return SettingsJson.normalizeOfflineCacheScope(settingsJson?.offlineCacheScope)
        }

        fun isNoteInOfflineScope(noteId: String, settingsJson: SettingsJson?): Boolean {
            val scope = resolveOfflineCacheScope(settingsJson)
            if (scope == "all") return true
            if (noteId.isBlank()) return false
            return when (scope) {
                "pinned" -> noteId in settingsJson?.pinned_ids.orEmpty()
                "selected" -> noteId in settingsJson?.offlineSelectedIds.orEmpty()
                else -> true
            }
        }

        fun resolveMaxFailedAttempts(settingsJson: SettingsJson?): Int {
            val raw = settingsJson?.maxFailedAttempts ?: return DEFAULT_MAX_FAILED_ATTEMPTS
            return if (raw in SettingsJson.VALID_LOCKOUT_THRESHOLDS) raw else DEFAULT_MAX_FAILED_ATTEMPTS
        }

        fun computeCooldownMs(failedAttempts: Int): Long {
            if (failedAttempts <= 0) return 0L
            val idx = minOf(failedAttempts - 1, COOLDOWN_SCHEDULE_MS.lastIndex)
            return COOLDOWN_SCHEDULE_MS[idx]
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

        /**
         * Formats a zero-secret safe diagnostic string for sync failures.
         * NEVER echoes raw exception messages, Drive response bodies, note names, emails, or keys.
         */
        fun formatSafeSyncError(err: Throwable): String {
            if (err is DriveApiException) {
                return when {
                    err.statusCode == 401 -> "Google session expired — HTTP 401"
                    err.statusCode == 403 -> "Google Drive access error — HTTP 403"
                    err.statusCode == 404 -> "Google Drive file not found — HTTP 404"
                    err.statusCode == 429 -> "Google Drive rate limit — HTTP 429"
                    err.statusCode >= 500 -> "Google Drive server error — HTTP ${err.statusCode}"
                    else -> "Google Drive error — HTTP ${err.statusCode}"
                }
            }
            if (err is SocketTimeoutException || err is InterruptedIOException) {
                return "network request timed out"
            }
            if (err is IOException) {
                val msg = err.message.orEmpty()
                if (msg.contains("space", ignoreCase = true) || msg.contains("quota", ignoreCase = true)) {
                    return "device storage is full"
                }
                return "network connection interrupted"
            }
            if (err is OutOfMemoryError) {
                return "device memory limit reached"
            }
            if (err is SecurityException) {
                return "local security storage error"
            }
            return "unexpected sync error"
        }

        internal fun isValidLocalKey(key: String): Boolean = UUID_REGEX.matches(key)

        private fun normalizeAccountKey(accountKey: String?): String =
            accountKey?.trim()?.takeIf { it.isNotEmpty() } ?: PRIMARY_ACCOUNT_KEY

        private fun makeDraftKey(accountKey: String, noteId: String): String =
            "${normalizeAccountKey(accountKey)}:$noteId"

        private fun generateLocalKey(): String = UUID.randomUUID().toString()

        private fun sameEmail(a: String?, b: String?): Boolean {
            val normA = a?.trim()?.lowercase().orEmpty()
            val normB = b?.trim()?.lowercase().orEmpty()
            return normA.isNotEmpty() && normA == normB
        }

        private fun isGoogleAppsMime(mimeType: String?): Boolean =
            mimeType != null && mimeType.startsWith(GOOGLE_APPS_MIME_PREFIX, ignoreCase = true)

        private fun utf8ByteLength(text: String): Long {
            if (text.isEmpty()) return 0L
            for (ch in text) {
                if (ch.code > 0x7F) {
                    return text.toByteArray(Charsets.UTF_8).size.toLong()
                }
            }
            return text.length.toLong()
        }

        private fun isFatalSyncError(err: Throwable): Boolean {
            if (err is OutOfMemoryError || err is SecurityException) return true
            if (err is DriveApiException) {
                return err.statusCode == 401 || err.statusCode == 403 || err.statusCode == 400
            }
            val msg = err.message.orEmpty()
            if (
                msg.contains("No space left", ignoreCase = true) ||
                msg.contains("ENOSPC", ignoreCase = true) ||
                msg.contains("quota", ignoreCase = true) ||
                msg.contains("ENCRYPT_VERIFY_FAILED", ignoreCase = false)
            ) {
                return true
            }
            return false
        }

        private fun isRecoverableEntryDownloadError(err: Throwable): Boolean {
            if (isFatalSyncError(err)) return false
            if (err is DriveApiException) {
                return err.statusCode == 404 || err.statusCode == 429 || err.statusCode >= 500
            }
            return err is SocketTimeoutException ||
                err is InterruptedIOException ||
                err is ConnectException ||
                err is UnknownHostException ||
                err is SocketException ||
                err is EOFException ||
                err is SSLException ||
                err is IOException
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
