package com.ddastoor.enotesmgr.data.model

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject

const val CONFIG_FILE_NAME: String = "config.json"
const val SETTINGS_FILE_NAME: String = "settings.json"
const val ONE_RECOVERY_LEFT_MARKER: String = "one-or-no-recovery-files-left-dont-ask-marker-file"

const val MANAGER_FOLDER_NAME: String = "eNotes Manager"
const val ENTRIES_FOLDER_NAME: String = "Entries"
const val CONFIG_FOLDER_NAME: String = "Config"
const val RECOVERY_FOLDER_NAME: String = "Recovery"

/**
 * Shared JSON configuration preserving 100% web & CLI byte parity:
 * - Unknown keys from future app versions are ignored safely.
 * - Optional Phase 1/2 fields remain omitted unless explicitly set.
 * - Null fields are never emitted.
 */
@OptIn(ExperimentalSerializationApi::class)
val VaultJson: Json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = false
    explicitNulls = false
    coerceInputValues = true
}

@Serializable
data class ConfigJson(
    val file_password: String,
)

@Serializable
data class TotpConfig(
    val enabled: Boolean = true,
    val secret: String,
    val algorithm: String = "SHA1",
    val digits: Int = 6,
    val period: Int = 30,
)

@Serializable
data class SettingsJson(
    val session_timeout_seconds: Int = 300,
    val app_theme: String = "Light",
    val offline_cache_ttl_days: Int? = null,
    val offline_max_file_mb: Int? = null,
    val device_epoch: Int? = null,
    val sensitive_relock_seconds: Int? = null,
    val background_lock_seconds: Int? = null,
    val blur_on_window_blur: Boolean? = null,
    val note_font_size: String? = null,
    val pinned_ids: List<String>? = null,
    val note_tags: Map<String, List<String>>? = null,
    val totp: TotpConfig? = null,
) {
    /**
     * Serializes `settings.json` with 100% web & CLI compatibility:
     * - Always includes `session_timeout_seconds` and `app_theme` explicitly, even at defaults.
     * - Omits null optional keys and empty `pinned_ids` / `note_tags` collections cleanly.
     * - Emits full `totp` fields (`enabled`, `secret`, `algorithm`, `digits`, `period`) when enabled.
     */
    fun toCanonicalJsonString(): String {
        val obj = buildJsonObject {
            put("session_timeout_seconds", session_timeout_seconds)
            put("app_theme", app_theme)
            offline_cache_ttl_days?.let { put("offline_cache_ttl_days", it) }
            offline_max_file_mb?.let { put("offline_max_file_mb", it) }
            device_epoch?.let { put("device_epoch", it) }
            sensitive_relock_seconds?.let { put("sensitive_relock_seconds", it) }
            background_lock_seconds?.let { put("background_lock_seconds", it) }
            blur_on_window_blur?.let { put("blur_on_window_blur", it) }
            note_font_size?.takeIf { it.isNotBlank() }?.let { put("note_font_size", it) }

            val cleanedPins = pinned_ids
                ?.asSequence()
                ?.filter { it.isNotBlank() }
                ?.distinct()
                ?.toList()
                .orEmpty()
            if (cleanedPins.isNotEmpty()) {
                putJsonArray("pinned_ids") {
                    cleanedPins.forEach { add(it) }
                }
            }

            val cleanedTags = buildMap<String, List<String>> {
                note_tags?.forEach { (noteId, rawTags) ->
                    if (noteId.isNotBlank()) {
                        val tags = rawTags.asSequence()
                            .map { it.trim() }
                            .filter { it.isNotEmpty() }
                            .distinct()
                            .toList()
                        if (tags.isNotEmpty()) {
                            put(noteId, tags)
                        }
                    }
                }
            }
            if (cleanedTags.isNotEmpty()) {
                putJsonObject("note_tags") {
                    cleanedTags.forEach { (noteId, tags) ->
                        putJsonArray(noteId) {
                            tags.forEach { add(it) }
                        }
                    }
                }
            }

            totp?.let { cfg ->
                putJsonObject("totp") {
                    put("enabled", cfg.enabled)
                    put("secret", cfg.secret)
                    put("algorithm", cfg.algorithm)
                    put("digits", cfg.digits)
                    put("period", cfg.period)
                }
            }
        }
        return VaultJson.encodeToString(JsonObject.serializer(), obj)
    }
}

data class UserInfo(
    val emailAddress: String,
    val displayName: String,
) {
    val username: String
        get() = emailAddress
            .trim()
            .takeIf { it.isNotEmpty() }
            ?.substringBefore('@')
            ?.takeIf { it.isNotEmpty() }
            ?: displayName.trim().ifEmpty { "user" }
}

data class VaultFolders(
    val manager: String,
    val entries: String,
    val config: String,
    val recovery: String,
)

@Serializable
data class DriveFileEntry(
    val id: String,
    val name: String,
    val mimeType: String = "text/plain",
    val appProperties: Map<String, String> = emptyMap(),
    val modifiedTime: String? = null,
    val size: Long? = null,
    val md5Checksum: String? = null,
    val cached: Boolean = true,
    val skipReason: String? = null,
    val localKey: String? = null,
)

@Serializable
data class DriveRevision(
    val id: String,
    val modifiedTime: String? = null,
    val size: Long? = null,
)

@Serializable
data class VaultManifest(
    val schemaVersion: Int = 1,
    val syncedAt: Long,
    val totpEnabled: Boolean = false,
    val entries: List<DriveFileEntry> = emptyList(),
)

data class TrustedDeviceMeta(
    val accountEmail: String,
    val username: String,
    val fullName: String,
    val lastSyncAt: Long,
    val ttlDays: Int,
    val maxFileMb: Int,
    val deviceEpoch: Int,
    val failedMasterAttempts: Int,
    val failedTotpAttempts: Int,
    val totpEnabledHint: Boolean,
    val configCipher: String,
    val settingsCipher: String?,
    val biometricWrappedFilePassword: String?,
    val biometricIv: String?,
)

data class CachedVaultStats(
    val trusted: Boolean,
    val lastSyncAt: Long?,
    val ttlDays: Int,
    val maxFileMb: Int,
    val deviceEpoch: Int,
    val cachedEntryCount: Int,
    val totalBytes: Long,
)

data class LocalSecurityPrefs(
    val requireMasterWithBiometrics: Boolean = false,
    val blockOnRootTamper: Boolean = false,
)
