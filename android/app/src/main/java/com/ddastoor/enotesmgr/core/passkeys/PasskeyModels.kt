package com.ddastoor.enotesmgr.core.passkeys

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/**
 * Canonical cross-platform Passkey record stored inside encrypted `Config/passkeys.json`.
 * Byte-for-byte compatible with the Web client's `Config/passkeys.json` schema.
 *
 * ZERO-SECRET INVARIANT:
 * - [privateKeyPkcs8] MUST NEVER be exposed in UI state, logs, semantics, Autofill caches,
 *   RAM search buffers, or unencrypted Room columns.
 * - [toString] explicitly redacts [privateKeyPkcs8].
 */
@Serializable
data class PasskeyRecord(
    val credentialId: String,
    val rpId: String,
    val rpName: String = "",
    val userId: String,
    val userName: String = "",
    val userDisplayName: String = "",
    val privateKeyPkcs8: String,
    val publicKeySpki: String,
    val algorithm: Int = WebAuthnCryptoEngine.COSE_ALG_ES256,
    val signCount: Long = 0L,
    val createdAt: String,
    val lastUsedAt: String,
    val transports: List<String> = listOf("internal", "hybrid"),
) {
    /**
     * Projects this record into a strictly non-secret summary safe for UI lists and
     * Android Credential Manager selection tiles.
     */
    fun toSafeSummary(): SafePasskeySummary = SafePasskeySummary(
        credentialId = credentialId,
        rpId = rpId,
        rpName = rpName.trim().ifEmpty { rpId },
        userName = userName,
        userDisplayName = userDisplayName.trim().ifEmpty { userName },
        algorithm = algorithm,
        signCount = signCount,
        createdAt = createdAt,
        lastUsedAt = lastUsedAt,
        transports = transports,
    )

    override fun toString(): String =
        "PasskeyRecord(credentialId=$credentialId, rpId=$rpId, rpName=$rpName, " +
            "userName=$userName, algorithm=$algorithm, signCount=$signCount, " +
            "createdAt=$createdAt, lastUsedAt=$lastUsedAt, privateKeyPkcs8=[REDACTED])"
}

/**
 * Root JSON envelope for encrypted `Config/passkeys.json`.
 */
@Serializable
data class PasskeysStoreJson(
    val version: Int = CURRENT_VERSION,
    val passkeys: List<PasskeyRecord> = emptyList(),
) {
    companion object {
        const val CURRENT_VERSION: Int = 1

        val json: Json = Json {
            ignoreUnknownKeys = true
            encodeDefaults = true
        }

        fun fromJson(raw: String): PasskeysStoreJson {
            val clean = if (raw.startsWith("\uFEFF")) raw.substring(1) else raw
            if (clean.isBlank()) return PasskeysStoreJson()
            return json.decodeFromString(serializer(), clean)
        }

        fun toJson(store: PasskeysStoreJson): String =
            json.encodeToString(serializer(), store)
    }
}

/**
 * UI-safe Passkey summary strictly omitting `privateKeyPkcs8` and `publicKeySpki`.
 */
data class SafePasskeySummary(
    val credentialId: String,
    val rpId: String,
    val rpName: String,
    val userName: String,
    val userDisplayName: String,
    val algorithm: Int,
    val signCount: Long,
    val createdAt: String,
    val lastUsedAt: String,
    val transports: List<String>,
)

/**
 * Pure passkey collection policies (filtering, upsert, deletion).
 * Strictly NEVER matches or exposes `privateKeyPkcs8`.
 */
object PasskeyPolicy {
    fun filterPasskeys(
        items: List<SafePasskeySummary>,
        query: String,
    ): List<SafePasskeySummary> {
        val needle = query.trim().lowercase()
        if (needle.isEmpty()) return items
        return items.filter { item ->
            item.rpId.lowercase().contains(needle) ||
                item.rpName.lowercase().contains(needle) ||
                item.userName.lowercase().contains(needle) ||
                item.userDisplayName.lowercase().contains(needle)
        }
    }

    fun filterPasskeyRecords(
        items: List<PasskeyRecord>,
        query: String,
    ): List<SafePasskeySummary> = filterPasskeys(items.map { it.toSafeSummary() }, query)

    fun deleteByCredentialId(
        store: PasskeysStoreJson,
        credentialId: String,
    ): PasskeysStoreJson {
        val cleanId = credentialId.trim()
        if (cleanId.isEmpty()) return store
        return store.copy(
            passkeys = store.passkeys.filterNot { it.credentialId == cleanId },
        )
    }

    fun upsertPasskey(
        store: PasskeysStoreJson,
        record: PasskeyRecord,
    ): PasskeysStoreJson {
        val existingIdx = store.passkeys.indexOfFirst { it.credentialId == record.credentialId }
        val updated = if (existingIdx >= 0) {
            store.passkeys.toMutableList().apply { this[existingIdx] = record }
        } else {
            store.passkeys + record
        }
        return store.copy(
            version = PasskeysStoreJson.CURRENT_VERSION,
            passkeys = updated,
        )
    }

    fun matchingCredentialsForRp(
        store: PasskeysStoreJson,
        requestedRpId: String,
        allowCredentialIds: Set<String> = emptySet(),
    ): List<PasskeyRecord> {
        return store.passkeys.filter { rec ->
            WebAuthnCryptoEngine.matchesRpId(rec.rpId, requestedRpId) &&
                (allowCredentialIds.isEmpty() || rec.credentialId in allowCredentialIds)
        }
    }
}
