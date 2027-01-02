package com.ddastoor.enotesmgr.data.model

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonEncoder
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import com.ddastoor.enotesmgr.security.ScreenProtectionPolicy
import java.time.Instant

const val CONFIG_FILE_NAME: String = "config.json"
const val SETTINGS_FILE_NAME: String = "settings.json"
const val LOCKOUT_FILE_NAME: String = "lockout.json"
const val OVERRIDE_FILE_NAME: String = "override.json"
const val PASSKEYS_FILE_NAME: String = "passkeys.json"
const val ONE_RECOVERY_LEFT_MARKER: String = "one-or-no-recovery-files-left-dont-ask-marker-file"

const val MANAGER_FOLDER_NAME: String = "eNotes Manager"
const val ENTRIES_FOLDER_NAME: String = "Entries"
const val CONFIG_FOLDER_NAME: String = "Config"
const val RECOVERY_FOLDER_NAME: String = "Recovery"
const val TRASH_FOLDER_NAME: String = "Trash"

const val LOCKOUT_SCHEMA_V1: String = "enotesmgr-lockout-v1"
const val OVERRIDE_SCHEMA_V1: String = "enotesmgr-override-v1"

/**
 * Shared JSON configuration preserving 100% web & CLI byte parity:
 * - Unknown keys from future app versions are ignored safely.
 * - Optional Phase 1/2/3+ fields remain omitted unless explicitly set to non-default values.
 * - Null fields are never emitted unless explicitly required (e.g. `trusted_devices.*.revokedAt`).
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
data class TrashedNoteMeta(
    val name: String = "Untitled",
    val deletedAt: String = "",
    val sensitive: Boolean = false,
)

@Serializable
data class NoteExpiryEntry(
    val date: String,
    val label: String = "Expiry",
)

/**
 * Explicit expiry metadata for a note in `settings.json` (`note_expiries[noteId]`).
 * Supports both single-entry construction (`NoteExpiryMeta(date = "2027-01-15", label = "Passport")`)
 * and Web's multi-entry array format (`[{"date":"2027-01-15","label":"Passport"}, ...]`) losslessly.
 */
@Serializable
data class NoteExpiryMeta(
    val date: String = "",
    val label: String = "Expiry",
    val entries: List<NoteExpiryEntry> = emptyList(),
) {
    fun allEntries(): List<NoteExpiryEntry> {
        if (entries.isNotEmpty()) {
            return entries.mapNotNull { item ->
                val d = item.date.trim()
                if (d.isEmpty()) null else NoteExpiryEntry(date = d, label = item.label.trim().ifEmpty { "Expiry" })
            }
        }
        val d = date.trim()
        return if (d.isEmpty()) {
            emptyList()
        } else {
            listOf(NoteExpiryEntry(date = d, label = label.trim().ifEmpty { "Expiry" }))
        }
    }
}

@Serializable
data class CustomTemplateEntry(
    val id: String,
    val name: String,
    val html: String,
    val createdAt: String = "",
)

@Serializable
data class TrustedDeviceEntry(
    val label: String = "",
    val platform: String = "",
    val isMobile: Boolean = false,
    val trustedAt: Long = 0L,
    val lastSyncAt: Long = 0L,
    val epoch: Int = 0,
    val revokedAt: Long? = null,
    val browserDeviceId: String? = null,
)

@Serializable(with = SettingsJsonSerializer::class)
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
    val offlineCacheScope: String = DEFAULT_OFFLINE_CACHE_SCOPE,
    val offlineSelectedIds: List<String> = emptyList(),
    val offlineEditOutbox: Boolean = false,
    val noteSortOrder: String = DEFAULT_NOTE_SORT_ORDER,
    val stripGalleryExif: Boolean = false,
    val trashDays: Int = DEFAULT_TRASH_DAYS,
    val trashedNotes: Map<String, TrashedNoteMeta> = emptyMap(),
    val noteExpiries: Map<String, NoteExpiryMeta> = emptyMap(),
    val shoulderSurfingDefault: Boolean = false,
    val maxFailedAttempts: Int = DEFAULT_MAX_FAILED_ATTEMPTS,
    val requireOverrideOnNewDevice: Boolean = false,
    val scratchpadNoteId: String? = null,
    val customTemplates: List<CustomTemplateEntry> = emptyList(),
    val extensionBridgeDisabled: Boolean = false,
    val trustedDevices: Map<String, TrustedDeviceEntry> = emptyMap(),
    val adminDeviceIds: List<String> = emptyList(),
    val emailAliasBase: String? = null,
    val extraFields: Map<String, JsonElement> = emptyMap(),
) {
    /**
     * Builds the canonical `settings.json` [JsonObject] with 100% Web & CLI parity:
     * - Always includes `session_timeout_seconds` and `app_theme` explicitly, even at defaults.
     * - Omits null optional Phase 1+2 keys, default-valued Phase 3–5 keys, and empty collections
     *   for 0-byte fresh-vault parity (`{"session_timeout_seconds":300,"app_theme":"Light"}`).
     * - Re-emits every unknown/future key preserved in [extraFields] verbatim so saving on Android
     *   never silently drops any PC/Mobile web key.
     */
    fun toCanonicalJsonObject(): JsonObject = buildJsonObject {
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

        // Phase 3–5 keys (all omitted at default / empty values for 0-byte fresh parity)
        val normalizedScope = normalizeOfflineCacheScope(offlineCacheScope)
        if (normalizedScope != DEFAULT_OFFLINE_CACHE_SCOPE) {
            put("offline_cache_scope", normalizedScope)
        }

        val cleanedSelected = offlineSelectedIds
            .asSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
            .toList()
        if (cleanedSelected.isNotEmpty()) {
            putJsonArray("offline_selected_ids") {
                cleanedSelected.forEach { add(it) }
            }
        }

        if (offlineEditOutbox) {
            put("offline_edit_outbox", true)
        }

        val normalizedSort = normalizeNoteSortOrder(noteSortOrder)
        if (normalizedSort != DEFAULT_NOTE_SORT_ORDER) {
            put("note_sort_order", normalizedSort)
        }

        if (stripGalleryExif) {
            put("strip_gallery_exif", true)
        }

        val resolvedTrash = if (trashDays >= 0) trashDays else DEFAULT_TRASH_DAYS
        if (resolvedTrash != DEFAULT_TRASH_DAYS) {
            put("trash_days", resolvedTrash)
        }

        val cleanedTrash = buildMap<String, TrashedNoteMeta> {
            trashedNotes.forEach { (noteId, meta) ->
                val cleanId = noteId.trim()
                if (cleanId.isNotEmpty() && cleanId !in FORBIDDEN_JSON_KEYS) {
                    put(
                        cleanId,
                        TrashedNoteMeta(
                            name = meta.name.ifBlank { "Untitled" },
                            deletedAt = meta.deletedAt,
                            sensitive = meta.sensitive,
                        ),
                    )
                }
            }
        }
        if (cleanedTrash.isNotEmpty()) {
            putJsonObject("trashed_notes") {
                cleanedTrash.forEach { (noteId, meta) ->
                    putJsonObject(noteId) {
                        put("name", meta.name)
                        put("deletedAt", meta.deletedAt)
                        put("sensitive", meta.sensitive)
                    }
                }
            }
        }

        val cleanedExpiries = buildMap<String, List<NoteExpiryEntry>> {
            noteExpiries.forEach { (noteId, meta) ->
                val cleanId = noteId.trim()
                if (cleanId.isNotEmpty() && cleanId !in FORBIDDEN_JSON_KEYS) {
                    val entries = meta.allEntries()
                    if (entries.isNotEmpty()) {
                        put(cleanId, entries)
                    }
                }
            }
        }
        if (cleanedExpiries.isNotEmpty()) {
            putJsonObject("note_expiries") {
                cleanedExpiries.forEach { (noteId, entries) ->
                    putJsonArray(noteId) {
                        entries.forEach { entry ->
                            add(
                                buildJsonObject {
                                    put("date", entry.date)
                                    put("label", entry.label)
                                },
                            )
                        }
                    }
                }
            }
        }

        if (shoulderSurfingDefault) {
            put("shoulder_surfing_default", true)
        }

        val resolvedMaxAttempts = if (maxFailedAttempts > 0) maxFailedAttempts else DEFAULT_MAX_FAILED_ATTEMPTS
        if (resolvedMaxAttempts != DEFAULT_MAX_FAILED_ATTEMPTS) {
            put("max_failed_attempts", resolvedMaxAttempts)
        }

        if (requireOverrideOnNewDevice) {
            put("require_override_on_new_device", true)
        }

        scratchpadNoteId?.trim()?.takeIf { it.isNotEmpty() }?.let {
            put("scratchpad_note_id", it)
        }

        val cleanedTemplates = customTemplates.filter {
            it.id.isNotBlank() && it.name.isNotBlank() && it.html.isNotBlank()
        }
        if (cleanedTemplates.isNotEmpty()) {
            putJsonArray("custom_templates") {
                cleanedTemplates.forEach { tpl ->
                    add(
                        buildJsonObject {
                            put("id", tpl.id.trim())
                            put("name", tpl.name.trim())
                            put("html", tpl.html)
                            if (tpl.createdAt.isNotBlank()) {
                                put("createdAt", tpl.createdAt.trim())
                            }
                        },
                    )
                }
            }
        }

        if (extensionBridgeDisabled) {
            put("extension_bridge_disabled", true)
        }

        val cleanedDevices = buildMap<String, TrustedDeviceEntry> {
            trustedDevices.forEach { (rawId, entry) ->
                val cleanId = rawId.trim()
                if (cleanId.isNotEmpty() && cleanId !in FORBIDDEN_JSON_KEYS) {
                    put(cleanId, entry)
                }
            }
        }
        if (cleanedDevices.isNotEmpty()) {
            putJsonObject("trusted_devices") {
                cleanedDevices.forEach { (devId, entry) ->
                    putJsonObject(devId) {
                        put("label", entry.label)
                        put("platform", entry.platform)
                        put("isMobile", entry.isMobile)
                        put("trustedAt", entry.trustedAt)
                        put("lastSyncAt", entry.lastSyncAt)
                        put("epoch", entry.epoch)
                        if (entry.revokedAt != null) {
                            put("revokedAt", entry.revokedAt)
                        } else {
                            put("revokedAt", JsonNull)
                        }
                        entry.browserDeviceId?.trim()?.takeIf { it.isNotEmpty() }?.let {
                            put("browserDeviceId", it)
                        }
                    }
                }
            }
        }

        val cleanedAdmins = adminDeviceIds
            .asSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && it !in FORBIDDEN_JSON_KEYS }
            .distinct()
            .toList()
        if (cleanedAdmins.isNotEmpty()) {
            putJsonArray("admin_device_ids") {
                cleanedAdmins.forEach { add(it) }
            }
        }

        emailAliasBase?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }?.let {
            put("email_alias_base", it)
        }

        // Lossless preservation of unknown/future keys from Web/CLI/future versions.
        extraFields.forEach { (key, value) ->
            if (key !in KNOWN_SETTINGS_KEYS && key !in FORBIDDEN_JSON_KEYS) {
                put(key, value)
            }
        }
    }

    /**
     * Serializes `settings.json` with 100% Web & CLI compatibility.
     */
    fun toCanonicalJsonString(): String =
        VaultJson.encodeToString(JsonObject.serializer(), toCanonicalJsonObject())

    companion object {
        const val DEFAULT_OFFLINE_CACHE_SCOPE: String = "all"
        const val DEFAULT_NOTE_SORT_ORDER: String = "alpha"
        const val DEFAULT_TRASH_DAYS: Int = 30
        const val DEFAULT_MAX_FAILED_ATTEMPTS: Int = 5

        val VALID_OFFLINE_CACHE_SCOPES: Set<String> = setOf("all", "pinned", "selected")
        val VALID_NOTE_SORT_ORDERS: Set<String> = setOf("alpha", "modified", "recent")
        val VALID_LOCKOUT_THRESHOLDS: Set<Int> = setOf(3, 5, 10)

        internal val FORBIDDEN_JSON_KEYS: Set<String> = setOf("__proto__", "constructor", "prototype")

        internal val KNOWN_SETTINGS_KEYS: Set<String> = setOf(
            "session_timeout_seconds",
            "app_theme",
            "offline_cache_ttl_days",
            "offline_max_file_mb",
            "device_epoch",
            "sensitive_relock_seconds",
            "background_lock_seconds",
            "blur_on_window_blur",
            "note_font_size",
            "pinned_ids",
            "note_tags",
            "totp",
            "offline_cache_scope",
            "offline_selected_ids",
            "offline_edit_outbox",
            "note_sort_order",
            "strip_gallery_exif",
            "trash_days",
            "trashed_notes",
            "note_expiries",
            "shoulder_surfing_default",
            "max_failed_attempts",
            "require_override_on_new_device",
            "scratchpad_note_id",
            "custom_templates",
            "extension_bridge_disabled",
            "trusted_devices",
            "admin_device_ids",
            "email_alias_base",
        )

        fun normalizeOfflineCacheScope(raw: String?): String {
            val cleaned = raw?.trim()?.lowercase().orEmpty()
            return if (cleaned in VALID_OFFLINE_CACHE_SCOPES) cleaned else DEFAULT_OFFLINE_CACHE_SCOPE
        }

        fun normalizeNoteSortOrder(raw: String?): String {
            val cleaned = raw?.trim()?.lowercase().orEmpty()
            return if (cleaned in VALID_NOTE_SORT_ORDERS) cleaned else DEFAULT_NOTE_SORT_ORDER
        }

        /**
         * Losslessly parses `settings.json`, populating all 29 typed keys and capturing
         * every unknown/future JSON key verbatim inside [SettingsJson.extraFields].
         */
        fun fromJson(raw: String): SettingsJson {
            val clean = if (raw.startsWith("\uFEFF")) raw.substring(1) else raw
            val element = VaultJson.parseToJsonElement(clean)
            val obj = element as? JsonObject
                ?: throw SerializationException("Expected JSON object for settings.json")
            return SettingsJsonSerializer.fromJsonObject(obj)
        }

        fun fromJsonOrDefault(raw: String?): SettingsJson {
            if (raw.isNullOrBlank()) return SettingsJson()
            return runCatching { fromJson(raw) }.getOrDefault(SettingsJson())
        }
    }
}

object SettingsJsonSerializer : KSerializer<SettingsJson> {
    override val descriptor: SerialDescriptor = JsonObject.serializer().descriptor

    override fun serialize(encoder: Encoder, value: SettingsJson) {
        val jsonEncoder = encoder as? JsonEncoder
            ?: throw SerializationException("SettingsJson can only be serialized to JSON")
        jsonEncoder.encodeJsonElement(value.toCanonicalJsonObject())
    }

    override fun deserialize(decoder: Decoder): SettingsJson {
        val jsonDecoder = decoder as? JsonDecoder
            ?: throw SerializationException("SettingsJson can only be deserialized from JSON")
        val element = jsonDecoder.decodeJsonElement()
        val obj = element as? JsonObject
            ?: throw SerializationException("Expected JSON object for SettingsJson")
        return fromJsonObject(obj)
    }

    internal fun fromJsonObject(obj: JsonObject): SettingsJson {
        val sessionTimeout = obj.optInt("session_timeout_seconds") ?: 300
        val appTheme = obj.optString("app_theme")?.takeIf { it.isNotBlank() } ?: "Light"
        val offlineCacheTtlDays = obj.optInt("offline_cache_ttl_days")
        val offlineMaxFileMb = obj.optInt("offline_max_file_mb")
        val deviceEpoch = obj.optInt("device_epoch")
        val sensitiveRelockSeconds = obj.optInt("sensitive_relock_seconds")
        val backgroundLockSeconds = obj.optInt("background_lock_seconds")
        val blurOnWindowBlur = obj.optBoolean("blur_on_window_blur")
        val noteFontSize = obj.optString("note_font_size")?.takeIf { it.isNotBlank() }

        val pinnedIds = (obj["pinned_ids"] as? JsonArray)?.let { arr ->
            arr.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
                .filter { it.isNotBlank() }
                .distinct()
        }

        val noteTags = (obj["note_tags"] as? JsonObject)?.let { mapObj ->
            buildMap<String, List<String>> {
                mapObj.forEach { (noteId, elem) ->
                    if (noteId.isNotBlank() && noteId !in SettingsJson.FORBIDDEN_JSON_KEYS && elem is JsonArray) {
                        val tags = elem.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
                            .map { it.trim() }
                            .filter { it.isNotEmpty() }
                            .distinct()
                        if (tags.isNotEmpty()) {
                            put(noteId, tags)
                        }
                    }
                }
            }
        }

        val totp = (obj["totp"] as? JsonObject)?.let { totpObj ->
            val secret = totpObj.optString("secret").orEmpty()
            TotpConfig(
                enabled = totpObj.optBoolean("enabled") ?: true,
                secret = secret,
                algorithm = totpObj.optString("algorithm")?.takeIf { it.isNotBlank() } ?: "SHA1",
                digits = totpObj.optInt("digits") ?: 6,
                period = totpObj.optInt("period") ?: 30,
            )
        }

        val offlineCacheScope = SettingsJson.normalizeOfflineCacheScope(obj.optString("offline_cache_scope"))
        val offlineSelectedIds = (obj["offline_selected_ids"] as? JsonArray)
            ?.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content?.trim() }
            ?.filter { it.isNotEmpty() }
            ?.distinct()
            .orEmpty()
        val offlineEditOutbox = obj.optBoolean("offline_edit_outbox") ?: false
        val noteSortOrder = SettingsJson.normalizeNoteSortOrder(obj.optString("note_sort_order"))
        val stripGalleryExif = obj.optBoolean("strip_gallery_exif") ?: false
        val trashDays = obj.optInt("trash_days")?.takeIf { it >= 0 } ?: SettingsJson.DEFAULT_TRASH_DAYS

        val trashedNotes = (obj["trashed_notes"] as? JsonObject)?.let { mapObj ->
            buildMap<String, TrashedNoteMeta> {
                mapObj.forEach { (noteId, elem) ->
                    val cleanId = noteId.trim()
                    if (cleanId.isNotEmpty() && cleanId !in SettingsJson.FORBIDDEN_JSON_KEYS && elem is JsonObject) {
                        put(
                            cleanId,
                            TrashedNoteMeta(
                                name = elem.optString("name")?.takeIf { it.isNotBlank() } ?: "Untitled",
                                deletedAt = elem.optString("deletedAt").orEmpty(),
                                sensitive = elem.optBoolean("sensitive") ?: false,
                            ),
                        )
                    }
                }
            }
        }.orEmpty()

        val noteExpiries = (obj["note_expiries"] as? JsonObject)?.let { mapObj ->
            buildMap<String, NoteExpiryMeta> {
                mapObj.forEach { (noteId, elem) ->
                    val cleanId = noteId.trim()
                    if (cleanId.isNotEmpty() && cleanId !in SettingsJson.FORBIDDEN_JSON_KEYS) {
                        val parsedEntries = parseExpiryEntries(elem)
                        if (parsedEntries.isNotEmpty()) {
                            val first = parsedEntries.first()
                            put(
                                cleanId,
                                NoteExpiryMeta(
                                    date = first.date,
                                    label = first.label,
                                    entries = parsedEntries,
                                ),
                            )
                        }
                    }
                }
            }
        }.orEmpty()

        val shoulderSurfingDefault = obj.optBoolean("shoulder_surfing_default") ?: false
        val maxFailedAttempts = obj.optInt("max_failed_attempts")
            ?.takeIf { it > 0 }
            ?: SettingsJson.DEFAULT_MAX_FAILED_ATTEMPTS
        val requireOverrideOnNewDevice = obj.optBoolean("require_override_on_new_device") ?: false
        val scratchpadNoteId = obj.optString("scratchpad_note_id")?.trim()?.takeIf { it.isNotEmpty() }

        val customTemplates = (obj["custom_templates"] as? JsonArray)?.mapNotNull { elem ->
            val tplObj = elem as? JsonObject ?: return@mapNotNull null
            val id = tplObj.optString("id")?.trim().orEmpty()
            val name = tplObj.optString("name")?.trim().orEmpty()
            val html = tplObj.optString("html").orEmpty()
            if (id.isEmpty() || name.isEmpty() || html.isEmpty()) return@mapNotNull null
            CustomTemplateEntry(
                id = id,
                name = name,
                html = html,
                createdAt = tplObj.optString("createdAt")?.trim().orEmpty(),
            )
        }.orEmpty()

        val extensionBridgeDisabled = obj.optBoolean("extension_bridge_disabled") ?: false

        val trustedDevices = (obj["trusted_devices"] as? JsonObject)?.let { mapObj ->
            buildMap<String, TrustedDeviceEntry> {
                mapObj.forEach { (rawId, elem) ->
                    val cleanId = rawId.trim()
                    if (cleanId.isNotEmpty() && cleanId !in SettingsJson.FORBIDDEN_JSON_KEYS && elem is JsonObject) {
                        put(
                            cleanId,
                            TrustedDeviceEntry(
                                label = elem.optString("label").orEmpty(),
                                platform = elem.optString("platform").orEmpty(),
                                isMobile = elem.optBoolean("isMobile") ?: false,
                                trustedAt = elem.optLong("trustedAt")?.coerceAtLeast(0L) ?: 0L,
                                lastSyncAt = elem.optLong("lastSyncAt")?.coerceAtLeast(0L) ?: 0L,
                                epoch = elem.optInt("epoch")?.coerceAtLeast(0) ?: 0,
                                revokedAt = parseTimestampOrNull(elem["revokedAt"]),
                                browserDeviceId = elem.optString("browserDeviceId")?.trim()?.takeIf { it.isNotEmpty() },
                            ),
                        )
                    }
                }
            }
        }.orEmpty()

        val adminDeviceIds = (obj["admin_device_ids"] as? JsonArray)
            ?.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content?.trim() }
            ?.filter { it.isNotEmpty() && it !in SettingsJson.FORBIDDEN_JSON_KEYS }
            ?.distinct()
            .orEmpty()

        val emailAliasBase = obj.optString("email_alias_base")
            ?.trim()
            ?.lowercase()
            ?.takeIf { it.isNotEmpty() }

        val extraFields = buildMap<String, JsonElement> {
            obj.forEach { (key, value) ->
                if (key !in SettingsJson.KNOWN_SETTINGS_KEYS && key !in SettingsJson.FORBIDDEN_JSON_KEYS) {
                    put(key, value)
                }
            }
        }

        return SettingsJson(
            session_timeout_seconds = sessionTimeout,
            app_theme = appTheme,
            offline_cache_ttl_days = offlineCacheTtlDays,
            offline_max_file_mb = offlineMaxFileMb,
            device_epoch = deviceEpoch,
            sensitive_relock_seconds = sensitiveRelockSeconds,
            background_lock_seconds = backgroundLockSeconds,
            blur_on_window_blur = blurOnWindowBlur,
            note_font_size = noteFontSize,
            pinned_ids = pinnedIds,
            note_tags = noteTags,
            totp = totp,
            offlineCacheScope = offlineCacheScope,
            offlineSelectedIds = offlineSelectedIds,
            offlineEditOutbox = offlineEditOutbox,
            noteSortOrder = noteSortOrder,
            stripGalleryExif = stripGalleryExif,
            trashDays = trashDays,
            trashedNotes = trashedNotes,
            noteExpiries = noteExpiries,
            shoulderSurfingDefault = shoulderSurfingDefault,
            maxFailedAttempts = maxFailedAttempts,
            requireOverrideOnNewDevice = requireOverrideOnNewDevice,
            scratchpadNoteId = scratchpadNoteId,
            customTemplates = customTemplates,
            extensionBridgeDisabled = extensionBridgeDisabled,
            trustedDevices = trustedDevices,
            adminDeviceIds = adminDeviceIds,
            emailAliasBase = emailAliasBase,
            extraFields = extraFields,
        )
    }

    private fun parseExpiryEntries(elem: JsonElement): List<NoteExpiryEntry> {
        val rawItems: List<JsonElement> = when (elem) {
            is JsonArray -> elem
            else -> listOf(elem)
        }
        val out = mutableListOf<NoteExpiryEntry>()
        for (item in rawItems) {
            when (item) {
                is JsonPrimitive -> {
                    if (item.isString && item.content.trim().isNotEmpty()) {
                        out.add(NoteExpiryEntry(date = item.content.trim(), label = "Expiry"))
                    }
                }
                is JsonObject -> {
                    val date = (item.optString("date") ?: item.optString("isoDate"))?.trim().orEmpty()
                    if (date.isNotEmpty()) {
                        val label = item.optString("label")?.trim()?.takeIf { it.isNotEmpty() } ?: "Expiry"
                        out.add(NoteExpiryEntry(date = date, label = label))
                    }
                }
                else -> Unit
            }
        }
        return out
    }

    private fun parseTimestampOrNull(elem: JsonElement?): Long? {
        val prim = elem as? JsonPrimitive ?: return null
        if (!prim.isString && prim.content == "null") return null
        if (!prim.isString) {
            prim.longOrNull?.takeIf { it > 0L }?.let { return it }
            if (prim.booleanOrNull == true) return 1L
            return null
        }
        val trimmed = prim.content.trim()
        if (trimmed.isEmpty()) return null
        trimmed.toLongOrNull()?.takeIf { it > 0L }?.let { return it }
        return runCatching { Instant.parse(trimmed).toEpochMilli() }.getOrNull()?.takeIf { it > 0L }
    }

    private fun JsonObject.optString(key: String): String? {
        val prim = this[key] as? JsonPrimitive ?: return null
        return if (prim.isString) prim.content else null
    }

    private fun JsonObject.optInt(key: String): Int? {
        val prim = this[key] as? JsonPrimitive ?: return null
        if (!prim.isString && prim.content == "null") return null
        return prim.intOrNull
    }

    private fun JsonObject.optLong(key: String): Long? {
        val prim = this[key] as? JsonPrimitive ?: return null
        if (!prim.isString && prim.content == "null") return null
        return prim.longOrNull
    }

    private fun JsonObject.optBoolean(key: String): Boolean? {
        val prim = this[key] as? JsonPrimitive ?: return null
        if (!prim.isString && prim.content == "null") return null
        return prim.booleanOrNull
    }
}

@Serializable
data class LockoutIntrusionEvent(
    val at: String,
    val source: String = "online",
    val deviceHint: String? = null,
)

/**
 * Cross-platform `Config/lockout.json` (`enotesmgr-lockout-v1`) payload interoperable with
 * Web `www/js/lib/lockout.js`.
 */
@Serializable
data class LockoutFileJson(
    val schema: String = LOCKOUT_SCHEMA_V1,
    val failedCount: Int = 0,
    val locked: Boolean = false,
    val lockedAt: Long? = null,
    val lastFailedAt: Long? = null,
    val failedTimestamps: List<Long> = emptyList(),
    val maxAttempts: Int = SettingsJson.DEFAULT_MAX_FAILED_ATTEMPTS,
    val deviceLabel: String? = null,
    val cooldownUntil: Long = 0L,
    val failedEvents: List<LockoutIntrusionEvent> = emptyList(),
    val updatedAt: Long = 0L,
) {
    fun toJsonString(): String {
        val normalizedEvents = if (failedEvents.isNotEmpty()) {
            failedEvents
        } else {
            failedTimestamps.map { ts ->
                LockoutIntrusionEvent(
                    at = Instant.ofEpochMilli(ts).toString(),
                    source = "android",
                    deviceHint = deviceLabel?.takeIf { it.isNotBlank() },
                )
            }
        }
        val obj = buildJsonObject {
            put("schema", schema.ifBlank { LOCKOUT_SCHEMA_V1 })
            put("failedCount", failedCount.coerceAtLeast(0))
            // Web `parseDriveLockout` expects `failedAttempts` + `failedEvents` + `cooldownUntil` + `updatedAt`.
            put("failedAttempts", failedCount.coerceAtLeast(0))
            put("locked", locked)
            if (locked && lockedAt != null) {
                put("lockedAt", lockedAt)
            } else {
                put("lockedAt", JsonNull)
            }
            lastFailedAt?.let { put("lastFailedAt", it) }
            putJsonArray("failedTimestamps") {
                failedTimestamps.forEach { add(it) }
            }
            put("maxAttempts", maxAttempts.coerceAtLeast(1))
            deviceLabel?.takeIf { it.isNotBlank() }?.let { put("deviceLabel", it) }
            put("cooldownUntil", cooldownUntil.coerceAtLeast(0L))
            putJsonArray("failedEvents") {
                normalizedEvents.forEach { ev ->
                    add(
                        buildJsonObject {
                            put("at", ev.at)
                            put("source", ev.source)
                            ev.deviceHint?.takeIf { it.isNotBlank() }?.let { put("deviceHint", it) }
                        },
                    )
                }
            }
            put("updatedAt", updatedAt.coerceAtLeast(lastFailedAt ?: 0L))
        }
        return VaultJson.encodeToString(JsonObject.serializer(), obj)
    }

    companion object {
        fun fromJson(raw: String): LockoutFileJson? {
            val clean = if (raw.startsWith("\uFEFF")) raw.substring(1) else raw
            if (clean.isBlank()) return null
            val obj = runCatching { VaultJson.parseToJsonElement(clean).jsonObject }.getOrNull() ?: return null
            val schema = (obj["schema"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: return null
            if (schema != LOCKOUT_SCHEMA_V1) return null

            val failedCount = ((obj["failedCount"] as? JsonPrimitive)?.intOrNull
                ?: (obj["failedAttempts"] as? JsonPrimitive)?.intOrNull
                ?: return null).coerceAtLeast(0)
            val locked = (obj["locked"] as? JsonPrimitive)?.booleanOrNull ?: return null

            val lockedAt = if (locked) parseEpochMs(obj["lockedAt"]) else null
            val rawTimestamps = (obj["failedTimestamps"] as? JsonArray)
                ?.mapNotNull { (it as? JsonPrimitive)?.longOrNull }
                .orEmpty()
            val events = (obj["failedEvents"] as? JsonArray)?.mapNotNull { elem ->
                val evObj = elem as? JsonObject ?: return@mapNotNull null
                val at = (evObj["at"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim() ?: return@mapNotNull null
                if (at.isEmpty()) return@mapNotNull null
                val source = (evObj["source"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()
                    ?.takeIf { it.isNotEmpty() } ?: "online"
                val hint = (evObj["deviceHint"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()
                    ?.takeIf { it.isNotEmpty() }
                LockoutIntrusionEvent(at = at, source = source, deviceHint = hint)
            }.orEmpty()

            val timestamps = if (rawTimestamps.isNotEmpty()) {
                rawTimestamps
            } else {
                events.mapNotNull { runCatching { Instant.parse(it.at).toEpochMilli() }.getOrNull() }
            }
            val lastFailedAt = parseEpochMs(obj["lastFailedAt"]) ?: timestamps.maxOrNull()
            val maxAttempts = (obj["maxAttempts"] as? JsonPrimitive)?.intOrNull?.takeIf { it > 0 }
                ?: SettingsJson.DEFAULT_MAX_FAILED_ATTEMPTS
            val deviceLabel = (obj["deviceLabel"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?.trim()?.takeIf { it.isNotEmpty() }
            val cooldownUntil = (obj["cooldownUntil"] as? JsonPrimitive)?.longOrNull?.coerceAtLeast(0L) ?: 0L
            val updatedAt = (obj["updatedAt"] as? JsonPrimitive)?.longOrNull?.coerceAtLeast(0L) ?: (lastFailedAt ?: 0L)

            return LockoutFileJson(
                schema = schema,
                failedCount = failedCount,
                locked = locked,
                lockedAt = lockedAt,
                lastFailedAt = lastFailedAt,
                failedTimestamps = timestamps,
                maxAttempts = maxAttempts,
                deviceLabel = deviceLabel,
                cooldownUntil = cooldownUntil,
                failedEvents = events,
                updatedAt = updatedAt,
            )
        }

        private fun parseEpochMs(elem: JsonElement?): Long? {
            val prim = elem as? JsonPrimitive ?: return null
            if (!prim.isString && prim.content == "null") return null
            if (!prim.isString) return prim.longOrNull?.takeIf { it >= 0L }
            val trimmed = prim.content.trim()
            if (trimmed.isEmpty()) return null
            return trimmed.toLongOrNull()?.takeIf { it >= 0L }
                ?: runCatching { Instant.parse(trimmed).toEpochMilli() }.getOrNull()?.takeIf { it >= 0L }
        }
    }
}

/**
 * `Config/override.json` (`enotesmgr-override-v1`) payload for Local Override Key verification.
 * Also supports parsing Web's raw Libsodium verifier string into [verifier] cleanly.
 */
@Serializable
data class OverrideFileJson(
    val schema: String = OVERRIDE_SCHEMA_V1,
    val salt: String = "",
    val verifier: String = "",
    val createdAt: Long = 0L,
    val updatedAt: Long = 0L,
) {
    fun toJsonString(): String {
        val obj = buildJsonObject {
            put("schema", schema.ifBlank { OVERRIDE_SCHEMA_V1 })
            put("salt", salt)
            put("verifier", verifier)
            put("createdAt", createdAt)
            put("updatedAt", updatedAt)
        }
        return VaultJson.encodeToString(JsonObject.serializer(), obj)
    }

    companion object {
        fun fromJson(raw: String): OverrideFileJson? {
            val clean = (if (raw.startsWith("\uFEFF")) raw.substring(1) else raw).trim()
            if (clean.isEmpty()) return null
            if (!clean.startsWith("{")) {
                // Web `lockout.js` writes Config/override.json as a raw Libsodium verifier ciphertext.
                return OverrideFileJson(
                    schema = OVERRIDE_SCHEMA_V1,
                    salt = "",
                    verifier = clean,
                )
            }
            val obj = runCatching { VaultJson.parseToJsonElement(clean).jsonObject }.getOrNull() ?: return null
            val schema = (obj["schema"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: return null
            if (schema != OVERRIDE_SCHEMA_V1) return null
            val salt = (obj["salt"] as? JsonPrimitive)?.takeIf { it.isString }?.content.orEmpty()
            val verifier = (obj["verifier"] as? JsonPrimitive)?.takeIf { it.isString }?.content.orEmpty()
            val createdAt = (obj["createdAt"] as? JsonPrimitive)?.longOrNull ?: 0L
            val updatedAt = (obj["updatedAt"] as? JsonPrimitive)?.longOrNull ?: 0L
            return OverrideFileJson(
                schema = schema,
                salt = salt,
                verifier = verifier,
                createdAt = createdAt,
                updatedAt = updatedAt,
            )
        }
    }
}

@Serializable
data class OfflineOutboxOp(
    val opId: String,
    val accountKey: String = "primary",
    val opType: String,
    val noteId: String,
    val noteName: String = "",
    val cipher: String? = null,
    val baseModifiedTime: String? = null,
    val baseMd5: String? = null,
    val createdAt: Long = 0L,
    val updatedAt: Long = 0L,
) {
    companion object {
        const val OP_CREATE: String = "create"
        const val OP_UPDATE: String = "update"
        const val OP_DELETE: String = "delete"
        const val OP_RENAME: String = "rename"
        val VALID_OP_TYPES: Set<String> = setOf(OP_CREATE, OP_UPDATE, OP_DELETE, OP_RENAME)
    }
}

@Serializable
data class EditDraftRecord(
    val noteId: String,
    val noteName: String = "",
    val contentHtml: String = "",
    val baseHash: String? = null,
    val savedAt: Long = 0L,
)

@Serializable
data class LockoutStateRecord(
    val accountKey: String = "primary",
    val failedCount: Int = 0,
    val locked: Boolean = false,
    val cooldownUntil: Long = 0L,
    val lockedAt: Long? = null,
    val lastFailedAt: Long? = null,
    val failedTimestamps: List<Long> = emptyList(),
)

data class DeviceRevocationResult(
    val revoked: Boolean,
    val reason: String?,
    val deviceId: String? = null,
    val revokedAt: Long? = null,
)

data class SyncProgress(
    val done: Int,
    val total: Int,
    val entryName: String? = null,
)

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
    val trashFolderId: String? = null,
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
    val pendingOfflineSync: Boolean = false,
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
    val accountKey: String = "primary",
    val deviceId: String? = null,
    val deviceLabel: String? = null,
    val offlineCacheScope: String = SettingsJson.DEFAULT_OFFLINE_CACHE_SCOPE,
    val offlineEditOutbox: Boolean = false,
    val maxFailedAttempts: Int = SettingsJson.DEFAULT_MAX_FAILED_ATTEMPTS,
    val duressCipher: String? = null,
)

data class TrustedAccountSummary(
    val accountKey: String,
    val deviceId: String?,
    val deviceLabel: String?,
    val accountEmail: String,
    val username: String,
    val fullName: String,
    val lastSyncAt: Long,
    val ttlDays: Int,
    val maxFileMb: Int,
    val deviceEpoch: Int,
    val totpEnabledHint: Boolean,
    val offlineCacheScope: String,
    val offlineEditOutbox: Boolean,
    val maxFailedAttempts: Int,
    val pendingOutboxCount: Int = 0,
)

data class CachedVaultStats(
    val trusted: Boolean,
    val lastSyncAt: Long?,
    val ttlDays: Int,
    val maxFileMb: Int,
    val deviceEpoch: Int,
    val cachedEntryCount: Int,
    val totalBytes: Long,
    val accountKey: String = "primary",
    val deviceId: String? = null,
    val deviceLabel: String? = null,
    val offlineCacheScope: String = SettingsJson.DEFAULT_OFFLINE_CACHE_SCOPE,
    val offlineEditOutbox: Boolean = false,
    val maxFailedAttempts: Int = SettingsJson.DEFAULT_MAX_FAILED_ATTEMPTS,
)

enum class VaultUnlockMode(val wireValue: String) {
    MASTER_PASSWORD_ONLY("master_password_only"),
    BIOMETRICS("biometrics"),
    MASTER_AND_BIOMETRICS("master_and_biometrics"),
    ;

    val displayLabel: String
        get() = when (this) {
            MASTER_PASSWORD_ONLY -> "Master Password Only"
            BIOMETRICS -> "Biometrics Only"
            MASTER_AND_BIOMETRICS -> "Master Password + Biometrics"
        }

    companion object {
        fun fromWireValue(raw: String?): VaultUnlockMode? {
            val clean = raw?.trim()?.lowercase().orEmpty()
            return entries.firstOrNull { it.wireValue == clean }
        }
    }
}

data class LocalSecurityPrefs(
    val requireMasterWithBiometrics: Boolean = false,
    val blockOnRootTamper: Boolean = false,
    val autofillSavePromptEnabled: Boolean = true,
    val blockScreenshots: Boolean = ScreenProtectionPolicy.DEFAULT_BLOCK_SCREENSHOTS,
    val unlockMode: VaultUnlockMode = if (requireMasterWithBiometrics) {
        VaultUnlockMode.MASTER_AND_BIOMETRICS
    } else {
        VaultUnlockMode.MASTER_PASSWORD_ONLY
    },
    val expiryNotificationsEnabled: Boolean = false,
    val dailyUpdateCheckEnabled: Boolean = false,
    val lastUpdateCheckAtMs: Long = 0L,
    val latestKnownReleaseTag: String? = null,
    val latestKnownReleaseVersion: String? = null,
) {
    fun withUnlockMode(mode: VaultUnlockMode): LocalSecurityPrefs = copy(
        unlockMode = mode,
        requireMasterWithBiometrics = mode == VaultUnlockMode.MASTER_AND_BIOMETRICS,
    )
}
