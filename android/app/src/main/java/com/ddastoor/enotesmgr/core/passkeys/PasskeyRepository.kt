package com.ddastoor.enotesmgr.core.passkeys

import com.ddastoor.enotesmgr.core.crypto.VaultCrypto
import com.ddastoor.enotesmgr.core.export.NoteExport
import com.ddastoor.enotesmgr.data.drive.DriveApiClient
import com.ddastoor.enotesmgr.data.drive.DriveApiException
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import com.ddastoor.enotesmgr.data.model.PASSKEYS_FILE_NAME
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.time.Instant
import java.util.Collections
import java.util.concurrent.atomic.AtomicReference

/**
 * Immutable lock-free RAM snapshot of strictly non-secret passkey summaries.
 * ZERO-SECRET INVARIANT: NEVER stores `privateKeyPkcs8`, `publicKeySpki`, or vault passwords.
 */
data class PasskeySessionSnapshot(
    val loaded: Boolean = false,
    val accountKey: String? = null,
    val configFolderId: String? = null,
    val summaries: List<SafePasskeySummary> = emptyList(),
)

/**
 * Volatile RAM-only summary bridge used by [com.ddastoor.enotesmgr.passkeys.ENotesMgrCredentialProviderService]
 * while the vault is unlocked. Strictly wiped whenever the vault locks or switches accounts.
 */
class PasskeySessionBridge {
    private val snapshotRef = AtomicReference(PasskeySessionSnapshot())

    val isLoaded: Boolean
        get() = snapshotRef.get().loaded

    val activeAccountKey: String?
        get() = snapshotRef.get().accountKey

    val activeConfigFolderId: String?
        get() = snapshotRef.get().configFolderId

    fun updateSummaries(
        accountKey: String,
        summaries: List<SafePasskeySummary>,
        configFolderId: String? = snapshotRef.get().configFolderId,
    ) {
        snapshotRef.set(
            PasskeySessionSnapshot(
                loaded = true,
                accountKey = accountKey,
                configFolderId = configFolderId?.takeIf { it.isNotBlank() },
                summaries = Collections.unmodifiableList(summaries.toList()),
            ),
        )
    }

    fun updateConfigFolderId(configFolderId: String?) {
        val current = snapshotRef.get()
        snapshotRef.set(current.copy(configFolderId = configFolderId?.takeIf { it.isNotBlank() }))
    }

    fun allSummaries(): List<SafePasskeySummary> = snapshotRef.get().summaries

    fun matchingSummaries(
        requestedRpId: String,
        allowCredentialIds: Set<String> = emptySet(),
    ): List<SafePasskeySummary> {
        val snap = snapshotRef.get()
        if (!snap.loaded || snap.summaries.isEmpty()) return emptyList()
        return snap.summaries.filter { summary ->
            WebAuthnCryptoEngine.matchesRpId(summary.rpId, requestedRpId) &&
                (allowCredentialIds.isEmpty() || summary.credentialId in allowCredentialIds)
        }
    }

    fun clearSession() {
        snapshotRef.set(PasskeySessionSnapshot())
    }
}

/**
 * Encrypted Passkeys store repository (`Config/passkeys.json` + Room `passkeys_cache`).
 *
 * Cross-platform & security invariants:
 * - Drive file: `Config/passkeys.json` with `NoteExport.appMetaProps("passkeys")`.
 * - Outer encryption: `VaultCrypto.encryptVerified(json, filePassword)` / `decryptData(cipher, filePassword)`.
 * - Local offline cache: Room `passkeys_cache` double-wrapped with `BlobProtector` via [LocalVaultRepository].
 * - NEVER creates `Config/passkeys.json` on setup or read — only when creating/updating/deleting a passkey.
 */
class PasskeyRepository(
    private val driveApi: DriveApiClient,
    private val localVault: LocalVaultRepository,
    private val crypto: VaultCrypto,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val cryptoDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    /**
     * Loads the decrypted passkeys store:
     * 1. When online (`!driveToken.isNullOrBlank() && !configFolderId.isNullOrBlank()`), tries
     *    Google Drive `Config/passkeys.json` first and caches its double-wrapped ciphertext in Room.
     * 2. When offline or if Drive is unreachable, falls back transparently to encrypted Room `passkeys_cache`.
     * 3. Never creates `Config/passkeys.json` on read; returns an empty [PasskeysStoreJson] if absent.
     */
    suspend fun loadPasskeys(
        accountKey: String = LocalVaultRepository.PRIMARY_ACCOUNT_KEY,
        filePassword: CharArray,
        driveToken: String? = driveApi.accessToken,
        configFolderId: String? = null,
    ): PasskeysStoreJson {
        if (!driveToken.isNullOrBlank() && !configFolderId.isNullOrBlank()) {
            ensureDriveToken(driveToken)
            val remoteCipher = try {
                withContext(ioDispatcher) {
                    driveApi.readConfigAuxJson(configFolderId, PASSKEYS_FILE_NAME)?.second
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                null
            }

            if (!remoteCipher.isNullOrBlank()) {
                val decoded = withContext(cryptoDispatcher) {
                    val plain = crypto.decryptData(remoteCipher, filePassword)
                    PasskeysStoreJson.fromJson(plain)
                }
                withContext(ioDispatcher) {
                    runCatching { localVault.saveCachedPasskeysCipher(remoteCipher, accountKey) }
                }
                return decoded
            }
        }

        val cachedCipher = withContext(ioDispatcher) {
            localVault.getCachedPasskeysCipher(accountKey)
        } ?: return PasskeysStoreJson()

        return withContext(cryptoDispatcher) {
            val plain = crypto.decryptData(cachedCipher, filePassword)
            PasskeysStoreJson.fromJson(plain)
        }
    }

    /**
     * Encrypts [store] using `encryptVerified`, ALWAYS updates the double-wrapped local Room
     * `passkeys_cache`, and when online upserts `Config/passkeys.json` on Google Drive with
     * `NoteExport.appMetaProps("passkeys")`.
     */
    suspend fun savePasskeys(
        accountKey: String = LocalVaultRepository.PRIMARY_ACCOUNT_KEY,
        store: PasskeysStoreJson,
        filePassword: CharArray,
        driveToken: String? = driveApi.accessToken,
        configFolderId: String? = null,
    ): String {
        val serialized = PasskeysStoreJson.toJson(store)
        val cipher = withContext(cryptoDispatcher) {
            crypto.encryptVerified(serialized, filePassword)
        }

        withContext(ioDispatcher) {
            localVault.saveCachedPasskeysCipher(cipher, accountKey)
        }

        if (!driveToken.isNullOrBlank() && !configFolderId.isNullOrBlank()) {
            ensureDriveToken(driveToken)
            val meta = NoteExport.appMetaProps(PASSKEYS_FILE_TYPE)
            withContext(ioDispatcher) {
                try {
                    driveApi.upsertTextFile(
                        name = PASSKEYS_FILE_NAME,
                        content = cipher,
                        parentId = configFolderId,
                        appProperties = meta.create,
                        updateAppProperties = meta.update,
                    )
                } catch (e: DriveApiException) {
                    if (e.statusCode == 404) {
                        driveApi.clearFileIdCache()
                        driveApi.upsertTextFile(
                            name = PASSKEYS_FILE_NAME,
                            content = cipher,
                            parentId = configFolderId,
                            appProperties = meta.create,
                            updateAppProperties = meta.update,
                        )
                    } else {
                        throw e
                    }
                }
            }
        }

        return cipher
    }

    /**
     * Generates a new P-256 passkey, merges it into the encrypted store, persists to Room cache
     * (+ Drive when online), and returns the [CreatePasskeyResult] containing `RegistrationResponseJSON`.
     */
    suspend fun createAndStorePasskey(
        accountKey: String = LocalVaultRepository.PRIMARY_ACCOUNT_KEY,
        filePassword: CharArray,
        rpId: String,
        rpName: String = "",
        userIdBase64Url: String,
        userName: String = "",
        userDisplayName: String = "",
        challengeBase64Url: String,
        origin: String,
        clientDataHashOverride: ByteArray? = null,
        driveToken: String? = driveApi.accessToken,
        configFolderId: String? = null,
        nowIso: String = Instant.now().toString(),
    ): CreatePasskeyResult {
        val existing = loadPasskeys(
            accountKey = accountKey,
            filePassword = filePassword,
            driveToken = driveToken,
            configFolderId = configFolderId,
        )
        val created = withContext(cryptoDispatcher) {
            WebAuthnCryptoEngine.createPasskey(
                rpId = rpId,
                rpName = rpName,
                userIdBase64Url = userIdBase64Url,
                userName = userName,
                userDisplayName = userDisplayName,
                challengeBase64Url = challengeBase64Url,
                origin = origin,
                clientDataHashOverride = clientDataHashOverride,
                nowIso = nowIso,
            )
        }
        val nextStore = PasskeyPolicy.upsertPasskey(existing, created.record)
        savePasskeys(
            accountKey = accountKey,
            store = nextStore,
            filePassword = filePassword,
            driveToken = driveToken,
            configFolderId = configFolderId,
        )
        return created
    }

    /**
     * Signs a WebAuthn assertion for the matching passkey, increments `signCount` & `lastUsedAt`,
     * persists the updated store, and returns [SignAssertionResult].
     */
    suspend fun signAndRecordUsage(
        accountKey: String = LocalVaultRepository.PRIMARY_ACCOUNT_KEY,
        filePassword: CharArray,
        requestedRpId: String,
        credentialId: String?,
        challengeBase64Url: String,
        origin: String,
        allowCredentialIds: Set<String> = emptySet(),
        clientDataHashOverride: ByteArray? = null,
        driveToken: String? = driveApi.accessToken,
        configFolderId: String? = null,
        nowIso: String = Instant.now().toString(),
    ): SignAssertionResult {
        val existing = loadPasskeys(
            accountKey = accountKey,
            filePassword = filePassword,
            driveToken = driveToken,
            configFolderId = configFolderId,
        )
        val candidates = PasskeyPolicy.matchingCredentialsForRp(
            store = existing,
            requestedRpId = requestedRpId,
            allowCredentialIds = allowCredentialIds,
        )
        val target = if (!credentialId.isNullOrBlank()) {
            candidates.firstOrNull { it.credentialId == credentialId }
                ?: throw IllegalArgumentException("Requested passkey not found for RP")
        } else {
            candidates.firstOrNull()
                ?: throw IllegalArgumentException("No matching passkey found for RP")
        }

        val signed = withContext(cryptoDispatcher) {
            WebAuthnCryptoEngine.signAssertion(
                record = target,
                challengeBase64Url = challengeBase64Url,
                origin = origin,
                requestedRpId = requestedRpId,
                clientDataHashOverride = clientDataHashOverride,
                nowIso = nowIso,
            )
        }
        val nextStore = PasskeyPolicy.upsertPasskey(existing, signed.updatedRecord)
        savePasskeys(
            accountKey = accountKey,
            store = nextStore,
            filePassword = filePassword,
            driveToken = driveToken,
            configFolderId = configFolderId,
        )
        return signed
    }

    /**
     * Deletes a passkey by [credentialId] and persists the updated store.
     */
    suspend fun deletePasskey(
        accountKey: String = LocalVaultRepository.PRIMARY_ACCOUNT_KEY,
        filePassword: CharArray,
        credentialId: String,
        driveToken: String? = driveApi.accessToken,
        configFolderId: String? = null,
    ): PasskeysStoreJson {
        val existing = loadPasskeys(
            accountKey = accountKey,
            filePassword = filePassword,
            driveToken = driveToken,
            configFolderId = configFolderId,
        )
        val updated = PasskeyPolicy.deleteByCredentialId(existing, credentialId)
        savePasskeys(
            accountKey = accountKey,
            store = updated,
            filePassword = filePassword,
            driveToken = driveToken,
            configFolderId = configFolderId,
        )
        return updated
    }

    private fun ensureDriveToken(driveToken: String) {
        if (driveApi.accessToken.isNullOrBlank()) {
            driveApi.accessToken = driveToken
        }
    }

    companion object {
        const val PASSKEYS_FILE_TYPE: String = "passkeys"
    }
}
