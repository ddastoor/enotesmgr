package com.ddastoor.enotesmgr.core.backup

import com.ddastoor.enotesmgr.core.crypto.VaultCrypto
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/**
 * Typed validation exception thrown when building or parsing an `.enotesmgr-backup.json` payload.
 * Extends [IllegalArgumentException] for ergonomic interoperability with standard callers.
 */
class VaultBackupException(
    message: String,
    cause: Throwable? = null,
) : IllegalArgumentException(message, cause)

@Serializable
data class BackupEntryRecord(
    val name: String,
    val cipher: String,
    val appProperties: Map<String, String>? = null,
    val modifiedTime: String? = null,
)

@Serializable
data class BackupCounts(
    val entries: Int,
    val trash: Int,
)

@Serializable
data class BackupCipherSection(
    val cipher: String,
)

data class ParsedVaultBackup(
    val schema: String,
    val exportedAt: String,
    val accountEmailHint: String,
    val counts: BackupCounts,
    val config: BackupCipherSection,
    val settings: BackupCipherSection?,
    val entries: List<BackupEntryRecord>,
    val trash: List<BackupEntryRecord>,
)

data class VerifiedBackupConfig(
    val filePassword: String,
    val configJson: JsonObject,
)

enum class BackupRestoreMode(val wireName: String) {
    MERGE("merge"),
    OVERWRITE("overwrite"),
    ;

    companion object {
        fun fromWireName(raw: String?): BackupRestoreMode {
            val cleaned = raw?.trim()?.lowercase().orEmpty()
            return entries.firstOrNull { it.wireName == cleaned }
                ?: throw VaultBackupException(
                    "Unsupported restore mode \"$raw\". Expected \"merge\" or \"overwrite\".",
                )
        }
    }
}

/**
 * Non-destructive restore diff computed by [VaultBackupCodec.planRestore]:
 * - [toCreate]: backup items whose names do not exist in the target vault.
 * - [toOverwrite]: conflicting items queued for replacement when mode is [BackupRestoreMode.OVERWRITE].
 * - [identical]: items whose ciphertext is byte-identical to the existing vault entry (when
 *   `existingEntryCiphers` is supplied), avoiding redundant uploads.
 * - [skipped]: conflicting items preserved in [BackupRestoreMode.MERGE] mode plus superseded
 *   duplicate-name items inside the same backup file.
 */
data class BackupRestorePlan(
    val toCreate: List<BackupEntryRecord>,
    val toOverwrite: List<BackupEntryRecord>,
    val identical: List<BackupEntryRecord> = emptyList(),
    val skipped: List<BackupEntryRecord>,
)

/**
 * Full Encrypted Vault Backup & Restore codec matching `www/js/lib/vaultBackup.js` and
 * `src/export/export-cli.js` (`-m off -b`, schema `"enotesmgr-backup-v1"`).
 *
 * Security invariants:
 * - `.enotesmgr-backup.json` stores ONLY existing encrypted Drive ciphertext blobs verbatim
 *   (`config.json`, optional `settings.json`, active `entries`, and `trash`).
 * - Plaintext content, Master Password, and decrypted `file_password` are NEVER serialized.
 * - Strictly rejects plaintext-contaminated ciphertexts, prototype-pollution keys,
 *   path-traversal entry names, truncated/count-mismatched files, and oversized payloads.
 */
object VaultBackupCodec {
    const val BACKUP_SCHEMA_VERSION: String = "enotesmgr-backup-v1"
    const val BACKUP_FILE_EXTENSION: String = ".enotesmgr-backup.json"
    const val DEFAULT_MAX_BACKUP_BYTES: Int = 128 * 1024 * 1024
    const val MAX_BACKUP_ITEMS: Int = 50_000
    const val MAX_ENTRY_NAME_LENGTH: Int = 512

    private val FORBIDDEN_PROP_KEYS: Set<String> = setOf("__proto__", "constructor", "prototype")
    private val PLAINTEXT_PREFIX_RE: Regex = Regex(
        "^(?:\\{|\\[|<|\"|data:|<<eNotesMgr-)",
        RegexOption.IGNORE_CASE,
    )
    private val PLAINTEXT_MARKER_RE: Regex = Regex(
        "(?:<script\\b|</[a-z]+>|\"file_password\"\\s*:)",
        RegexOption.IGNORE_CASE,
    )
    private val CONTROL_CHAR_RE: Regex = Regex("[\\u0000-\\u001f\\u007f]")
    private val WINDOWS_DRIVE_PREFIX_RE: Regex = Regex("^[A-Za-z]:[\\\\/]")
    private val PATH_TRAVERSAL_SEGMENT_RE: Regex = Regex("(?:^|[\\\\/])\\.\\.?(?:$|[\\\\/])")
    private val UTC_DATE_FMT: DateTimeFormatter =
        DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZoneOffset.UTC)

    @OptIn(ExperimentalSerializationApi::class)
    private val BackupJson: Json = Json {
        prettyPrint = true
        prettyPrintIndent = "  "
        ignoreUnknownKeys = true
        encodeDefaults = false
        explicitNulls = true
    }

    /**
     * Build a canonical dated backup filename matching Web's `buildBackupFilename`:
     * `enotesmgr-backup-YYYY-MM-DD.enotesmgr-backup.json` (UTC).
     */
    fun buildBackupFilename(date: Instant = Instant.now()): String {
        val formatted = UTC_DATE_FMT.format(date)
        return "enotesmgr-backup-$formatted$BACKUP_FILE_EXTENSION"
    }

    /**
     * Serialize an encrypted vault snapshot into `.enotesmgr-backup.json` (`enotesmgr-backup-v1`)
     * byte-for-byte schema-compatible with PC Web, Mobile Web, and `export-cli.js -m off -b`.
     */
    fun exportBackupJson(
        configCipher: String,
        entries: List<BackupEntryRecord> = emptyList(),
        trash: List<BackupEntryRecord> = emptyList(),
        settingsCipher: String? = null,
        accountEmailHint: String = "",
        exportedAt: Instant = Instant.now(),
    ): String = exportBackupJson(
        configCipher = configCipher,
        entries = entries,
        trash = trash,
        settingsCipher = settingsCipher,
        accountEmailHint = accountEmailHint,
        exportedAtIso = exportedAt.toString(),
    )

    /**
     * Overload accepting an explicit ISO-8601 [exportedAtIso] timestamp string.
     */
    fun exportBackupJson(
        configCipher: String,
        entries: List<BackupEntryRecord> = emptyList(),
        trash: List<BackupEntryRecord> = emptyList(),
        settingsCipher: String? = null,
        accountEmailHint: String = "",
        exportedAtIso: String,
    ): String {
        val normalizedConfigCipher = assertCiphertext(configCipher, "configCipher")
        val normalizedSettingsCipher = settingsCipher
            ?.takeIf { it.isNotEmpty() }
            ?.let { assertCiphertext(it, "settingsCipher") }

        val cleanExportedAt = exportedAtIso.trim()
        if (cleanExportedAt.isEmpty()) {
            throw VaultBackupException(
                "Invalid backup data: exportedAt must be a non-empty ISO timestamp string.",
            )
        }
        if (entries.size > MAX_BACKUP_ITEMS || trash.size > MAX_BACKUP_ITEMS) {
            throw VaultBackupException(
                "Invalid backup data: item count exceeds maximum limit ($MAX_BACKUP_ITEMS).",
            )
        }

        val normalizedEntries = entries.mapIndexed { idx, item ->
            normalizeRecord(item, "entries", idx)
        }
        val normalizedTrash = trash.mapIndexed { idx, item ->
            normalizeRecord(item, "trash", idx)
        }

        val payload = buildJsonObject {
            put("schema", BACKUP_SCHEMA_VERSION)
            put("exportedAt", cleanExportedAt)
            put("accountEmailHint", accountEmailHint.trim())
            putJsonObject("counts") {
                put("entries", normalizedEntries.size)
                put("trash", normalizedTrash.size)
            }
            putJsonObject("config") {
                put("cipher", normalizedConfigCipher)
            }
            if (normalizedSettingsCipher != null) {
                putJsonObject("settings") {
                    put("cipher", normalizedSettingsCipher)
                }
            } else {
                put("settings", JsonNull)
            }
            putJsonArray("entries") {
                normalizedEntries.forEach { add(encodeRecord(it)) }
            }
            putJsonArray("trash") {
                normalizedTrash.forEach { add(encodeRecord(it)) }
            }
        }

        return BackupJson.encodeToString(JsonObject.serializer(), payload)
    }

    /**
     * Safely parse and validate a `.enotesmgr-backup.json` string.
     * Rejects empty/oversized payloads, corrupted JSON, unsupported schema versions,
     * missing required sections, truncated count mismatches, path-traversal names, and
     * plaintext-contaminated ciphertext fields.
     */
    fun parseAndValidateBackupJson(
        rawJson: String,
        maxBytes: Int = DEFAULT_MAX_BACKUP_BYTES,
    ): ParsedVaultBackup {
        if (rawJson.isBlank()) {
            throw VaultBackupException("Backup file is empty or unreadable.")
        }
        if (maxBytes > 0) {
            // Fast UTF-16 length guard before UTF-8 byte count check to prevent OOM on huge inputs.
            if (rawJson.length > maxBytes) {
                throw VaultBackupException(
                    "Backup file exceeds maximum allowed size ($maxBytes bytes).",
                )
            }
            val utf8Size = rawJson.toByteArray(StandardCharsets.UTF_8).size
            if (utf8Size > maxBytes) {
                throw VaultBackupException(
                    "Backup file exceeds maximum allowed size ($maxBytes bytes).",
                )
            }
        }

        val cleanJson = if (rawJson.startsWith("\uFEFF")) rawJson.substring(1) else rawJson
        val rootElement: JsonElement = try {
            BackupJson.parseToJsonElement(cleanJson)
        } catch (e: SerializationException) {
            throw VaultBackupException("Backup file is not valid JSON or is corrupted.", e)
        } catch (e: IllegalArgumentException) {
            throw VaultBackupException("Backup file is not valid JSON or is corrupted.", e)
        }

        val raw = rootElement as? JsonObject
            ?: throw VaultBackupException("Invalid backup file: expected a JSON object at top level.")

        val schema = raw.requireNonBlankString("schema")
            ?: throw VaultBackupException("Invalid backup file: missing schema version.")
        if (schema != BACKUP_SCHEMA_VERSION) {
            throw VaultBackupException(
                "Unsupported backup schema version \"$schema\". Expected \"$BACKUP_SCHEMA_VERSION\".",
            )
        }

        val configObj = raw["config"] as? JsonObject
            ?: throw VaultBackupException("Invalid backup file: missing encrypted config section.")
        val configCipherRaw = configObj.optStrictString("cipher")
            ?: throw VaultBackupException(
                "Invalid backup data: config.cipher must be a non-empty encrypted ciphertext string.",
            )
        val configCipher = assertCiphertext(configCipherRaw, "config.cipher")

        val settingsElem = raw["settings"]
        val settingsSection: BackupCipherSection? = when (settingsElem) {
            null, is JsonNull -> null
            is JsonObject -> {
                val settingsCipherRaw = settingsElem.optStrictString("cipher")
                    ?: throw VaultBackupException(
                        "Invalid backup data: settings.cipher must be a non-empty encrypted ciphertext string.",
                    )
                BackupCipherSection(cipher = assertCiphertext(settingsCipherRaw, "settings.cipher"))
            }
            else -> throw VaultBackupException("Invalid backup file: corrupted settings section.")
        }

        val rawEntries = raw["entries"] as? JsonArray
            ?: throw VaultBackupException("Invalid backup file: missing or invalid entries list.")
        val rawTrash = raw["trash"] as? JsonArray
            ?: throw VaultBackupException("Invalid backup file: missing or invalid trash list.")

        if (rawEntries.size > MAX_BACKUP_ITEMS || rawTrash.size > MAX_BACKUP_ITEMS) {
            throw VaultBackupException(
                "Invalid backup file: item count exceeds maximum limit ($MAX_BACKUP_ITEMS).",
            )
        }

        val entries = rawEntries.mapIndexed { idx, elem ->
            parseJsonRecord(elem, "entries", idx)
        }
        val trash = rawTrash.mapIndexed { idx, elem ->
            parseJsonRecord(elem, "trash", idx)
        }

        val countsElem = raw["counts"]
        if (countsElem != null && countsElem !is JsonNull) {
            val countsObj = countsElem as? JsonObject
                ?: throw VaultBackupException("Invalid backup file: corrupted counts metadata.")
            val declaredEntriesElem = countsObj["entries"]
            if (declaredEntriesElem != null && declaredEntriesElem !is JsonNull) {
                val declaredEntries = declaredEntriesElem.strictIntOrNull()
                if (declaredEntries == null || declaredEntries != entries.size) {
                    throw VaultBackupException(
                        "Backup file appears truncated or corrupted (entry count mismatch).",
                    )
                }
            }
            val declaredTrashElem = countsObj["trash"]
            if (declaredTrashElem != null && declaredTrashElem !is JsonNull) {
                val declaredTrash = declaredTrashElem.strictIntOrNull()
                if (declaredTrash == null || declaredTrash != trash.size) {
                    throw VaultBackupException(
                        "Backup file appears truncated or corrupted (entry count mismatch).",
                    )
                }
            }
        }

        val exportedAt = parseOptionalStringField(raw, "exportedAt")
        val accountEmailHint = parseOptionalStringField(raw, "accountEmailHint")

        return ParsedVaultBackup(
            schema = BACKUP_SCHEMA_VERSION,
            exportedAt = exportedAt,
            accountEmailHint = accountEmailHint,
            counts = BackupCounts(entries = entries.size, trash = trash.size),
            config = BackupCipherSection(cipher = configCipher),
            settings = settingsSection,
            entries = entries,
            trash = trash,
        )
    }

    /**
     * Heuristic check matching `export-cli.js#looksLikeBackupFile` for file-picker inspection.
     */
    fun looksLikeBackupJson(filename: String?, rawText: String?): Boolean {
        if (!filename.isNullOrBlank() && filename.lowercase().endsWith(BACKUP_FILE_EXTENSION)) {
            return true
        }
        val clean = (rawText ?: "")
            .let { if (it.startsWith("\uFEFF")) it.substring(1) else it }
            .trimStart()
        if (!clean.startsWith("{")) return false
        return runCatching {
            val obj = BackupJson.parseToJsonElement(clean) as? JsonObject ?: return@runCatching false
            val schema = obj.optStrictString("schema")
            if (schema != null && schema.startsWith("enotesmgr-backup")) return@runCatching true
            obj["entries"] is JsonArray && (obj["config"] is JsonObject || obj.optStrictString("config") != null)
        }.getOrDefault(false)
    }

    /**
     * Verify a Master Password against a parsed backup's encrypted `config.json`.
     * Matches Web `verifyBackupMasterPassword` error messages and returns `(filePassword, configJson)`.
     */
    fun verifyBackupMasterPassword(
        parsedBackup: ParsedVaultBackup,
        masterPassword: CharArray,
        decryptFn: (cipher: String, password: CharArray) -> String,
    ): VerifiedBackupConfig {
        val configCipher = assertCiphertext(parsedBackup.config.cipher, "config.cipher")
        if (masterPassword.isEmpty()) {
            throw VaultBackupException("Incorrect master password for this backup file")
        }

        val decryptedText = try {
            decryptFn(configCipher, masterPassword)
        } catch (e: Exception) {
            throw VaultBackupException("Incorrect master password for this backup file", e)
        }

        if (decryptedText.isBlank()) {
            throw VaultBackupException("Incorrect master password for this backup file")
        }

        val configObj = try {
            BackupJson.parseToJsonElement(decryptedText) as? JsonObject
        } catch (e: Exception) {
            throw VaultBackupException("Incorrect master password for this backup file", e)
        } ?: throw VaultBackupException("Incorrect master password for this backup file")

        val filePassword = configObj.optStrictString("file_password")
        if (filePassword.isNullOrEmpty()) {
            throw VaultBackupException("Incorrect master password for this backup file")
        }

        return VerifiedBackupConfig(
            filePassword = filePassword,
            configJson = configObj,
        )
    }

    /**
     * Convenience overload using [VaultCrypto] directly with a [CharArray] password.
     */
    fun verifyBackupMasterPassword(
        parsedBackup: ParsedVaultBackup,
        masterPassword: CharArray,
        crypto: VaultCrypto,
    ): VerifiedBackupConfig = verifyBackupMasterPassword(
        parsedBackup = parsedBackup,
        masterPassword = masterPassword,
        decryptFn = { cipher, pw -> crypto.decryptData(cipher, pw) },
    )

    /**
     * Convenience overload accepting a [String] password and wiping its temporary [CharArray].
     */
    fun verifyBackupMasterPassword(
        parsedBackup: ParsedVaultBackup,
        masterPassword: String,
        crypto: VaultCrypto,
    ): VerifiedBackupConfig {
        val chars = masterPassword.toCharArray()
        return try {
            verifyBackupMasterPassword(parsedBackup, chars, crypto)
        } finally {
            chars.fill('\u0000')
        }
    }

    /**
     * Plan which backup entries should be created, overwritten, marked identical, or skipped
     * against the target vault's current entries.
     *
     * - [BackupRestoreMode.MERGE]: preserves all existing entries (adds missing entries only);
     *   in-backup duplicates keep the first occurrence and place later duplicates in [BackupRestorePlan.skipped].
     * - [BackupRestoreMode.OVERWRITE]: queues matching names in [BackupRestorePlan.toOverwrite]
     *   (or [BackupRestorePlan.identical] when [existingEntryCiphers] proves byte-identical ciphertext)
     *   and prefers the latest occurrence for duplicate names within a single backup.
     */
    fun planRestore(
        parsedBackup: ParsedVaultBackup,
        existingEntryNames: Collection<String> = emptyList(),
        mode: BackupRestoreMode = BackupRestoreMode.MERGE,
        existingEntryCiphers: Map<String, String> = emptyMap(),
    ): BackupRestorePlan {
        val existingSet = HashSet<String>(existingEntryNames.size + existingEntryCiphers.size)
        for (name in existingEntryNames) {
            if (name.isNotEmpty()) existingSet.add(name)
        }
        for (name in existingEntryCiphers.keys) {
            if (name.isNotEmpty()) existingSet.add(name)
        }

        val toCreate = mutableListOf<BackupEntryRecord>()
        val toOverwrite = mutableListOf<BackupEntryRecord>()
        val identical = mutableListOf<BackupEntryRecord>()
        val skipped = mutableListOf<BackupEntryRecord>()

        // Track planned list + index for deduplicating repeated names within one backup file.
        val plannedByName = LinkedHashMap<String, Pair<MutableList<BackupEntryRecord>, Int>>()

        for (rawEntry in parsedBackup.entries) {
            val entry = rawEntry.copy(appProperties = rawEntry.appProperties?.toMap())
            val alreadyExists = existingSet.contains(entry.name)
            val existingCipher = existingEntryCiphers[entry.name]
            val isIdentical = alreadyExists && existingCipher != null && existingCipher == entry.cipher

            val prev = plannedByName[entry.name]
            if (prev != null) {
                if (mode == BackupRestoreMode.OVERWRITE) {
                    val (prevList, prevIdx) = prev
                    val displaced = prevList[prevIdx]
                    skipped.add(displaced)
                    if (isIdentical && prevList !== identical) {
                        // Replace earlier differing entry with an identical latest entry:
                        // remove from previous bucket and record in identical.
                        prevList.removeAt(prevIdx)
                        reindexPlannedAfterRemoval(plannedByName, prevList, prevIdx)
                        plannedByName[entry.name] = identical to identical.size
                        identical.add(entry)
                    } else if (!isIdentical && prevList === identical) {
                        prevList.removeAt(prevIdx)
                        reindexPlannedAfterRemoval(plannedByName, prevList, prevIdx)
                        plannedByName[entry.name] = toOverwrite to toOverwrite.size
                        toOverwrite.add(entry)
                    } else {
                        prevList[prevIdx] = entry
                    }
                } else {
                    skipped.add(entry)
                }
                continue
            }

            if (alreadyExists) {
                if (isIdentical) {
                    plannedByName[entry.name] = identical to identical.size
                    identical.add(entry)
                } else if (mode == BackupRestoreMode.OVERWRITE) {
                    plannedByName[entry.name] = toOverwrite to toOverwrite.size
                    toOverwrite.add(entry)
                } else {
                    skipped.add(entry)
                }
            } else {
                plannedByName[entry.name] = toCreate to toCreate.size
                toCreate.add(entry)
            }
        }

        return BackupRestorePlan(
            toCreate = toCreate.toList(),
            toOverwrite = toOverwrite.toList(),
            identical = identical.toList(),
            skipped = skipped.toList(),
        )
    }

    private fun reindexPlannedAfterRemoval(
        plannedByName: MutableMap<String, Pair<MutableList<BackupEntryRecord>, Int>>,
        targetList: MutableList<BackupEntryRecord>,
        removedIndex: Int,
    ) {
        val iterator = plannedByName.entries.iterator()
        while (iterator.hasNext()) {
            val mapEntry = iterator.next()
            val (list, idx) = mapEntry.value
            if (list === targetList && idx > removedIndex) {
                mapEntry.setValue(list to (idx - 1))
            }
        }
    }

    private fun assertCiphertext(value: String, fieldName: String): String {
        val trimmed = value.trim()
        if (trimmed.isEmpty()) {
            throw VaultBackupException(
                "Invalid backup data: $fieldName must be a non-empty encrypted ciphertext string.",
            )
        }
        if (PLAINTEXT_PREFIX_RE.containsMatchIn(trimmed) || PLAINTEXT_MARKER_RE.containsMatchIn(trimmed)) {
            throw VaultBackupException(
                "Security check failed: $fieldName appears to contain unencrypted plaintext instead of ciphertext.",
            )
        }
        return value
    }

    private fun validateEntryName(name: String, label: String): String {
        val trimmed = name.trim()
        if (trimmed.isEmpty() || CONTROL_CHAR_RE.containsMatchIn(name)) {
            throw VaultBackupException("Invalid backup data: $label.name must be a non-empty safe string.")
        }
        if (name.length > MAX_ENTRY_NAME_LENGTH) {
            throw VaultBackupException(
                "Invalid backup data: $label.name exceeds maximum length ($MAX_ENTRY_NAME_LENGTH).",
            )
        }
        if (
            trimmed == "." ||
            trimmed == ".." ||
            trimmed.startsWith("/") ||
            trimmed.startsWith("\\") ||
            name.contains('\\') ||
            WINDOWS_DRIVE_PREFIX_RE.containsMatchIn(trimmed) ||
            PATH_TRAVERSAL_SEGMENT_RE.containsMatchIn(trimmed)
        ) {
            throw VaultBackupException(
                "Security check failed: $label.name contains an unsafe path-traversal sequence.",
            )
        }
        return name
    }

    private fun normalizeAppProperties(
        raw: Map<String, String>?,
        contextLabel: String,
    ): Map<String, String>? {
        if (raw == null) return null
        val clean = LinkedHashMap<String, String>()
        for ((key, value) in raw) {
            if (key in FORBIDDEN_PROP_KEYS) continue
            if (CONTROL_CHAR_RE.containsMatchIn(key)) {
                throw VaultBackupException(
                    "Invalid backup data: $contextLabel.appProperties contains an invalid key.",
                )
            }
            clean[key] = value
        }
        return clean
    }

    private fun parseJsonAppProperties(
        elem: JsonElement?,
        contextLabel: String,
    ): Map<String, String>? {
        if (elem == null || elem is JsonNull) return null
        val obj = elem as? JsonObject
            ?: throw VaultBackupException(
                "Invalid backup data: $contextLabel.appProperties must be a plain object.",
            )
        val clean = LinkedHashMap<String, String>()
        for ((key, value) in obj) {
            if (key in FORBIDDEN_PROP_KEYS) continue
            if (value is JsonNull) continue
            val prim = value as? JsonPrimitive
            if (prim == null || !prim.isString) {
                throw VaultBackupException(
                    "Invalid backup data: $contextLabel.appProperties[\"$key\"] must be a string.",
                )
            }
            clean[key] = prim.content
        }
        return clean
    }

    private fun normalizeRecord(
        item: BackupEntryRecord,
        listName: String,
        index: Int,
    ): BackupEntryRecord {
        val label = "$listName[$index]"
        val safeName = validateEntryName(item.name, label)
        val safeCipher = assertCiphertext(item.cipher, "$label.cipher")
        val cleanProps = normalizeAppProperties(item.appProperties, label)
        val cleanModified = item.modifiedTime?.takeIf { it.isNotEmpty() }
        return BackupEntryRecord(
            name = safeName,
            cipher = safeCipher,
            appProperties = cleanProps,
            modifiedTime = cleanModified,
        )
    }

    private fun parseJsonRecord(
        elem: JsonElement,
        listName: String,
        index: Int,
    ): BackupEntryRecord {
        val label = "$listName[$index]"
        val obj = elem as? JsonObject
            ?: throw VaultBackupException("Invalid backup data: $label must be an object.")

        val rawName = obj.optStrictString("name")
            ?: throw VaultBackupException("Invalid backup data: $label.name must be a non-empty string.")
        val safeName = validateEntryName(rawName, label)

        val rawCipher = obj.optStrictString("cipher")
            ?: throw VaultBackupException(
                "Invalid backup data: $label.cipher must be a non-empty encrypted ciphertext string.",
            )
        val safeCipher = assertCiphertext(rawCipher, "$label.cipher")

        val cleanProps = parseJsonAppProperties(obj["appProperties"], label)

        val modElem = obj["modifiedTime"]
        val cleanModified: String? = when (modElem) {
            null, is JsonNull -> null
            is JsonPrimitive -> {
                if (!modElem.isString) {
                    throw VaultBackupException("Invalid backup data: $label.modifiedTime must be a string.")
                }
                modElem.content.takeIf { it.isNotEmpty() }
            }
            else -> throw VaultBackupException("Invalid backup data: $label.modifiedTime must be a string.")
        }

        return BackupEntryRecord(
            name = safeName,
            cipher = safeCipher,
            appProperties = cleanProps,
            modifiedTime = cleanModified,
        )
    }

    private fun encodeRecord(record: BackupEntryRecord): JsonObject = buildJsonObject {
        put("name", record.name)
        put("cipher", record.cipher)
        if (record.appProperties != null) {
            putJsonObject("appProperties") {
                record.appProperties.forEach { (k, v) -> put(k, v) }
            }
        }
        if (!record.modifiedTime.isNullOrEmpty()) {
            put("modifiedTime", record.modifiedTime)
        }
    }

    private fun parseOptionalStringField(obj: JsonObject, key: String): String {
        val elem = obj[key]
        if (elem == null || elem is JsonNull) return ""
        val prim = elem as? JsonPrimitive
        if (prim == null || !prim.isString) {
            throw VaultBackupException("Invalid backup file: $key must be a string.")
        }
        return prim.content
    }

    private fun JsonObject.optStrictString(key: String): String? {
        val prim = this[key] as? JsonPrimitive ?: return null
        return if (prim.isString) prim.content else null
    }

    private fun JsonObject.requireNonBlankString(key: String): String? {
        return optStrictString(key)?.takeIf { it.isNotBlank() }
    }

    private fun JsonElement.strictIntOrNull(): Int? {
        val prim = this as? JsonPrimitive ?: return null
        if (prim.isString || prim.content == "null") return null
        return prim.intOrNull
    }
}
