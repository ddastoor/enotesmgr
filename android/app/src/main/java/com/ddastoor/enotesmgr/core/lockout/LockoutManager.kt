package com.ddastoor.enotesmgr.core.lockout

import com.ddastoor.enotesmgr.core.crypto.PasswordRules
import com.ddastoor.enotesmgr.core.crypto.VaultCrypto
import com.ddastoor.enotesmgr.data.model.LOCKOUT_FILE_NAME
import com.ddastoor.enotesmgr.data.model.LOCKOUT_SCHEMA_V1
import com.ddastoor.enotesmgr.data.model.LockoutFileJson
import com.ddastoor.enotesmgr.data.model.LockoutIntrusionEvent
import com.ddastoor.enotesmgr.data.model.LockoutStateRecord
import com.ddastoor.enotesmgr.data.model.OVERRIDE_FILE_NAME
import com.ddastoor.enotesmgr.data.model.OverrideFileJson
import com.ddastoor.enotesmgr.data.model.SettingsJson
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.util.Arrays
import kotlin.math.ceil

/**
 * Canonical cross-platform lockout state record mirroring `www/js/lib/lockout.js`.
 */
data class LockoutRecord(
    val schemaVersion: Int = 1,
    val failedAttempts: Int = 0,
    val locked: Boolean = false,
    val lockedAt: String? = null,
    val cooldownUntil: Long = 0L,
    val failedEvents: List<LockoutIntrusionEvent> = emptyList(),
    val updatedAt: Long = 0L,
)

/**
 * Immutable transition output from [LockoutManager.applyFailedAttempt].
 */
data class FailedAttemptResult(
    val record: LockoutRecord,
    val thresholdReached: Boolean,
    val cooldownMs: Long,
    val shouldWipeLocalVault: Boolean,
)

/**
 * Privacy-safe UI strings for lockout, cooldown, and failed-unlock banners.
 * Never reveals remaining exact attempts once locked, never reveals account email/username on
 * the lockout screen, and never leaks whether a Panic / Duress password is configured.
 */
data class LockoutDisplayCopy(
    val title: String,
    val body: String,
    val cooldownBanner: String? = null,
)

/**
 * Result of executing a silent local Panic / Duress wipe.
 */
data class DuressWipeResult(
    val wiped: Boolean,
    val neutralMessage: String,
    val stepFailures: Int = 0,
)

/**
 * Progressive Brute-Force Lockout, 160-bit Local Override Key (`.key` / `Config/override.json`),
 * and Panic / Duress Password engine with 100% cross-platform parity against `www/js/lib/lockout.js`.
 *
 * Security invariants:
 * - Local Override Key `.key` files and `Config/override.json` verifiers NEVER contain
 *   `file_password`, Master Password, or vault decryption keys.
 * - Override Key verifiers (`purpose = "enotesmgr-lockout-override"`) and Duress verifiers
 *   (`purpose = "enotesmgr-duress-wipe"`) are strictly domain-separated Libsodium ciphertexts
 *   (Argon2id + XSalsa20-Poly1305) so a key generated on PC Web unlocks Android and vice versa.
 * - Random key generation strictly uses [SecureRandom] and wipes intermediate byte/char buffers.
 * - Panic / Duress wipe shreds ONLY local device state (Room, Keystore, prefs, clipboard, temp
 *   files) and NEVER touches Google Drive.
 */
object LockoutManager {
    const val DEFAULT_MAX_FAILED_ATTEMPTS: Int = 5
    val VALID_LOCKOUT_THRESHOLDS: List<Int> = listOf(3, 5, 10)
    const val MAX_INTRUSION_EVENTS: Int = 20
    const val DRIVE_LOCKOUT_FILE_NAME: String = LOCKOUT_FILE_NAME
    const val DRIVE_OVERRIDE_FILE_NAME: String = OVERRIDE_FILE_NAME
    const val LOCKOUT_DRIVE_SCHEMA: String = LOCKOUT_SCHEMA_V1
    const val OVERRIDE_VERIFIER_PURPOSE: String = "enotesmgr-lockout-override"
    const val DURESS_VERIFIER_PURPOSE: String = "enotesmgr-duress-wipe"
    const val MIN_DURESS_PASSWORD_LENGTH: Int = 4
    const val OVERRIDE_KEY_BYTES: Int = 20
    const val OVERRIDE_KEY_BASE32_LENGTH: Int = 32
    const val NEUTRAL_DURESS_MESSAGE: String = "Session expired. Please sign in with Google."

    /**
     * Exact Web cooldown schedule from `www/js/lib/lockout.js`:
     * fail #1 -> 0s, #2 -> 0s, #3 -> 2s, #4 -> 5s, #5 -> 15s, #6+ -> 30s.
     */
    val COOLDOWN_SCHEDULE_MS: LongArray = longArrayOf(0L, 0L, 2_000L, 5_000L, 15_000L, 30_000L)

    private const val BASE32_ALPHABET: String = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    private val OVERRIDE_KEY_RE: Regex = Regex("^[A-Z2-7]{32}$")
    private val WHITESPACE_OR_HYPHEN_RE: Regex = Regex("[\\s-]+")
    private val KEY_DIRECTIVE_RE: Regex = Regex("^\\s*KEY\\s*=\\s*(.+?)\\s*$", RegexOption.IGNORE_CASE)
    private val LINE_SPLIT_RE: Regex = Regex("\\r?\\n")

    @OptIn(ExperimentalSerializationApi::class)
    private val LockoutJson: Json = Json {
        prettyPrint = true
        prettyPrintIndent = "  "
        ignoreUnknownKeys = true
        encodeDefaults = false
        explicitNulls = true
    }

    // ---- Threshold & Progressive Cooldowns ---------------------------------

    /**
     * Resolve `max_failed_attempts` from [settingsJson], clamped strictly to `{3, 5, 10}`
     * with default `5`.
     */
    fun resolveMaxFailedAttempts(settingsJson: SettingsJson?): Int {
        return resolveMaxFailedAttempts(settingsJson?.maxFailedAttempts)
    }

    /**
     * Clamp a raw threshold integer to the allowed set `{3, 5, 10}`, defaulting to `5`.
     */
    fun resolveMaxFailedAttempts(raw: Int?): Int {
        if (raw != null && raw in VALID_LOCKOUT_THRESHOLDS) {
            return raw
        }
        return DEFAULT_MAX_FAILED_ATTEMPTS
    }

    /**
     * Return progressive cooldown duration in milliseconds for the given 1-based [failedAttempts]
     * count, matching `www/js/lib/lockout.js#computeCooldownMs`.
     */
    fun computeCooldownMs(failedAttempts: Int): Long {
        if (failedAttempts <= 0) return 0L
        val idx = minOf(failedAttempts - 1, COOLDOWN_SCHEDULE_MS.lastIndex)
        return COOLDOWN_SCHEDULE_MS[idx]
    }

    /**
     * Remaining cooldown milliseconds relative to [nowMs], clamped to `>= 0`.
     */
    fun getRemainingCooldownMs(
        record: LockoutRecord?,
        nowMs: Long = System.currentTimeMillis(),
    ): Long {
        val until = record?.cooldownUntil?.coerceAtLeast(0L) ?: 0L
        return (until - nowMs).coerceAtLeast(0L)
    }

    /**
     * Human-readable cooldown string matching Web (`"0s"`, `"2s"`, `"15s"`, `"1m 00s"`, `"2m 05s"`).
     */
    fun formatCooldown(ms: Long): String {
        if (ms <= 0L) return "0s"
        val totalSeconds = ceil(ms.toDouble() / 1000.0).toLong()
        if (totalSeconds < 60L) {
            return "${totalSeconds}s"
        }
        val minutes = totalSeconds / 60L
        val seconds = totalSeconds % 60L
        return "${minutes}m ${seconds.toString().padStart(2, '0')}s"
    }

    // ---- Lockout State Machine & Monotonic Cloud/Local Merge ---------------

    fun createEmptyLockoutRecord(): LockoutRecord = LockoutRecord()

    fun normalizeLockoutRecord(raw: LockoutRecord?): LockoutRecord {
        if (raw == null) return createEmptyLockoutRecord()
        val attempts = raw.failedAttempts.coerceAtLeast(0)
        val locked = raw.locked
        val lockedAt = if (locked) normalizeLockedAt(raw.lockedAt) else null
        val cooldownUntil = raw.cooldownUntil.coerceAtLeast(0L)
        val updatedAt = raw.updatedAt.coerceAtLeast(0L)
        val events = raw.failedEvents
            .mapNotNull { normalizeIntrusionEvent(it) }
            .takeLast(MAX_INTRUSION_EVENTS)
        return LockoutRecord(
            schemaVersion = 1,
            failedAttempts = attempts,
            locked = locked,
            lockedAt = lockedAt,
            cooldownUntil = cooldownUntil,
            failedEvents = events,
            updatedAt = updatedAt,
        )
    }

    /**
     * Record a failed Master Password / Recovery / Override unlock attempt immutably.
     * Enforces progressive cooldown, preserves earliest `lockedAt`, and bounds `failedEvents` to
     * the most recent [MAX_INTRUSION_EVENTS] (20) entries.
     */
    fun applyFailedAttempt(
        record: LockoutRecord?,
        source: String = "android",
        threshold: Int = DEFAULT_MAX_FAILED_ATTEMPTS,
        nowMs: Long = System.currentTimeMillis(),
        deviceHint: String = "",
    ): FailedAttemptResult {
        val base = normalizeLockoutRecord(record)
        val effectiveThreshold = if (threshold > 0) threshold else DEFAULT_MAX_FAILED_ATTEMPTS
        val safeNow = nowMs.coerceAtLeast(0L)
        val cleanSource = source.trim().ifEmpty { "online" }
        val cleanHint = deviceHint.trim().takeIf { it.isNotEmpty() }

        val nextAttempts = base.failedAttempts + 1
        val cooldownMs = computeCooldownMs(nextAttempts)
        val cooldownUntil = if (cooldownMs > 0L) {
            maxOf(base.cooldownUntil, safeNow + cooldownMs)
        } else {
            base.cooldownUntil
        }
        val thresholdReached = nextAttempts >= effectiveThreshold
        val locked = base.locked || thresholdReached
        val nowIso = Instant.ofEpochMilli(safeNow).toString()
        val lockedAt = if (locked) base.lockedAt ?: nowIso else null

        val event = LockoutIntrusionEvent(
            at = nowIso,
            source = cleanSource,
            deviceHint = cleanHint,
        )
        val failedEvents = (base.failedEvents + event).takeLast(MAX_INTRUSION_EVENTS)

        val next = LockoutRecord(
            schemaVersion = 1,
            failedAttempts = nextAttempts,
            locked = locked,
            lockedAt = lockedAt,
            cooldownUntil = cooldownUntil,
            failedEvents = failedEvents,
            updatedAt = safeNow,
        )
        return FailedAttemptResult(
            record = next,
            thresholdReached = thresholdReached,
            cooldownMs = cooldownMs,
            shouldWipeLocalVault = thresholdReached,
        )
    }

    /**
     * Monotonic merge of local (`LockoutStateRecord`) and cloud (`Config/lockout.json`) records:
     * - Takes the stricter/higher `failedAttempts` and `cooldownUntil`.
     * - Sets `locked = local.locked || drive.locked` and keeps the earliest `lockedAt`.
     * - Deduplicates, chronologically sorts, and caps `failedEvents` to the most recent 20 events.
     */
    fun mergeLockoutRecords(
        localRec: LockoutRecord?,
        driveRec: LockoutRecord?,
    ): LockoutRecord {
        val local = normalizeLockoutRecord(localRec)
        val drive = normalizeLockoutRecord(driveRec)

        val failedAttempts = maxOf(local.failedAttempts, drive.failedAttempts)
        val locked = local.locked || drive.locked
        val lockedAt = if (locked) pickEarliestLockedAt(local.lockedAt, drive.lockedAt) else null
        val cooldownUntil = maxOf(local.cooldownUntil, drive.cooldownUntil)
        val updatedAt = maxOf(local.updatedAt, drive.updatedAt)
        val failedEvents = dedupeAndSortEvents(local.failedEvents + drive.failedEvents)

        return LockoutRecord(
            schemaVersion = 1,
            failedAttempts = failedAttempts,
            locked = locked,
            lockedAt = lockedAt,
            cooldownUntil = cooldownUntil,
            failedEvents = failedEvents,
            updatedAt = updatedAt,
        )
    }

    /**
     * Merge Room's local [LockoutStateRecord] with Google Drive's [LockoutFileJson].
     */
    fun mergeLocalAndDrive(
        localState: LockoutStateRecord?,
        driveFile: LockoutFileJson?,
        localSource: String = "android",
        localDeviceHint: String? = null,
    ): LockoutRecord {
        val localRec = localState?.let {
            fromLocalStateRecord(it, defaultSource = localSource, deviceHint = localDeviceHint)
        }
        val driveRec = driveFile?.let { fromDriveLockoutFile(it) }
        return mergeLockoutRecords(localRec, driveRec)
    }

    /**
     * Reset active failure counter, cooldown, and lock flag after legitimate unlock (Master
     * Password, Recovery Code, or Local Override Key) while preserving `failedEvents` so the
     * Intrusion Alert Banner can display prior unauthorized attempts until dismissed.
     */
    fun clearLockoutPreservingEvents(
        record: LockoutRecord?,
        nowMs: Long = System.currentTimeMillis(),
    ): LockoutRecord {
        val base = normalizeLockoutRecord(record)
        return LockoutRecord(
            schemaVersion = 1,
            failedAttempts = 0,
            locked = false,
            lockedAt = null,
            cooldownUntil = 0L,
            failedEvents = base.failedEvents,
            updatedAt = nowMs.coerceAtLeast(0L),
        )
    }

    /**
     * Clear intrusion log after the user explicitly dismisses the Intrusion Alert Banner.
     */
    fun dismissIntrusionEvents(
        record: LockoutRecord?,
        nowMs: Long = System.currentTimeMillis(),
    ): LockoutRecord {
        val base = normalizeLockoutRecord(record)
        return base.copy(
            failedEvents = emptyList(),
            updatedAt = nowMs.coerceAtLeast(0L),
        )
    }

    // ---- Drive Config/lockout.json Serialization & Conversion --------------

    /**
     * Serialize [record] into canonical `enotesmgr-lockout-v1` JSON compatible with both
     * Web `www/js/lib/lockout.js#parseDriveLockout` and Android [LockoutFileJson.fromJson].
     */
    fun serializeDriveLockout(record: LockoutRecord): String {
        val norm = normalizeLockoutRecord(record)
        val obj = buildJsonObject {
            put("schema", LOCKOUT_DRIVE_SCHEMA)
            put("failedAttempts", norm.failedAttempts)
            put("locked", norm.locked)
            if (norm.locked && norm.lockedAt != null) {
                put("lockedAt", norm.lockedAt)
            } else {
                put("lockedAt", JsonNull)
            }
            put("cooldownUntil", norm.cooldownUntil)
            putJsonArray("failedEvents") {
                norm.failedEvents.forEach { ev ->
                    add(
                        buildJsonObject {
                            put("at", ev.at)
                            put("source", ev.source)
                            ev.deviceHint?.takeIf { it.isNotBlank() }?.let { put("deviceHint", it) }
                        },
                    )
                }
            }
            put("updatedAt", norm.updatedAt)
        }
        return LockoutJson.encodeToString(JsonObject.serializer(), obj)
    }

    /**
     * Parse and strictly validate `Config/lockout.json` (`enotesmgr-lockout-v1`).
     * Returns `null` on empty, malformed, wrong-schema, or type-invalid JSON.
     */
    fun parseDriveLockout(jsonText: String?): LockoutRecord? {
        if (jsonText.isNullOrBlank()) return null
        val clean = if (jsonText.startsWith("\uFEFF")) jsonText.substring(1) else jsonText
        val raw = runCatching { LockoutJson.parseToJsonElement(clean) as? JsonObject }.getOrNull()
            ?: return null

        val schema = raw.optStrictString("schema") ?: return null
        if (schema != LOCKOUT_DRIVE_SCHEMA) return null

        val failedAttempts = raw.optStrictInt("failedAttempts")
            ?: raw.optStrictInt("failedCount")
            ?: return null
        if (failedAttempts < 0) return null

        val locked = raw.optStrictBoolean("locked") ?: return null

        val cooldownUntilElem = raw["cooldownUntil"]
        val cooldownUntil: Long = when {
            cooldownUntilElem == null -> 0L
            else -> cooldownUntilElem.strictNonNegativeLongOrNull() ?: return null
        }

        val updatedAtElem = raw["updatedAt"]
        val updatedAt: Long = when {
            updatedAtElem == null -> 0L
            else -> updatedAtElem.strictNonNegativeLongOrNull() ?: return null
        }

        val eventsElem = raw["failedEvents"]
        val failedEvents: List<LockoutIntrusionEvent> = when (eventsElem) {
            null -> emptyList()
            is JsonArray -> {
                val parsed = eventsElem.mapNotNull { parseJsonIntrusionEvent(it) }
                dedupeAndSortEvents(parsed)
            }
            else -> return null
        }

        val lockedAt = if (locked) parseLockedAtElement(raw["lockedAt"]) else null

        return LockoutRecord(
            schemaVersion = 1,
            failedAttempts = failedAttempts,
            locked = locked,
            lockedAt = lockedAt,
            cooldownUntil = cooldownUntil,
            failedEvents = failedEvents,
            updatedAt = updatedAt,
        )
    }

    fun fromLocalStateRecord(
        local: LockoutStateRecord,
        defaultSource: String = "android",
        deviceHint: String? = null,
    ): LockoutRecord {
        val cleanHint = deviceHint?.trim()?.takeIf { it.isNotEmpty() }
        val events = local.failedTimestamps
            .filter { it >= 0L }
            .map { ts ->
                LockoutIntrusionEvent(
                    at = Instant.ofEpochMilli(ts).toString(),
                    source = defaultSource,
                    deviceHint = cleanHint,
                )
            }
            .takeLast(MAX_INTRUSION_EVENTS)
        val lockedAtIso = if (local.locked && local.lockedAt != null && local.lockedAt >= 0L) {
            Instant.ofEpochMilli(local.lockedAt).toString()
        } else {
            null
        }
        return normalizeLockoutRecord(
            LockoutRecord(
                schemaVersion = 1,
                failedAttempts = local.failedCount,
                locked = local.locked,
                lockedAt = lockedAtIso,
                cooldownUntil = local.cooldownUntil,
                failedEvents = events,
                updatedAt = local.lastFailedAt ?: 0L,
            ),
        )
    }

    fun toLocalStateRecord(
        record: LockoutRecord,
        accountKey: String = "primary",
    ): LockoutStateRecord {
        val norm = normalizeLockoutRecord(record)
        val timestamps = norm.failedEvents
            .mapNotNull { parseIsoTimestampMs(it.at) }
            .takeLast(MAX_INTRUSION_EVENTS)
        val lockedAtMs = if (norm.locked) parseIsoTimestampMs(norm.lockedAt) else null
        val lastFailedMs = timestamps.maxOrNull() ?: norm.updatedAt.takeIf { it > 0L }
        return LockoutStateRecord(
            accountKey = accountKey.trim().ifEmpty { "primary" },
            failedCount = norm.failedAttempts,
            locked = norm.locked,
            cooldownUntil = norm.cooldownUntil,
            lockedAt = lockedAtMs,
            lastFailedAt = lastFailedMs,
            failedTimestamps = timestamps,
        )
    }

    fun fromDriveLockoutFile(file: LockoutFileJson): LockoutRecord {
        val lockedAtIso = if (file.locked && file.lockedAt != null && file.lockedAt >= 0L) {
            Instant.ofEpochMilli(file.lockedAt).toString()
        } else {
            null
        }
        val events = if (file.failedEvents.isNotEmpty()) {
            file.failedEvents
        } else {
            file.failedTimestamps
                .filter { it >= 0L }
                .map { ts ->
                    LockoutIntrusionEvent(
                        at = Instant.ofEpochMilli(ts).toString(),
                        source = "online",
                        deviceHint = file.deviceLabel?.takeIf { it.isNotBlank() },
                    )
                }
        }
        return normalizeLockoutRecord(
            LockoutRecord(
                schemaVersion = 1,
                failedAttempts = file.failedCount,
                locked = file.locked,
                lockedAt = lockedAtIso,
                cooldownUntil = file.cooldownUntil,
                failedEvents = dedupeAndSortEvents(events),
                updatedAt = file.updatedAt.coerceAtLeast(file.lastFailedAt ?: 0L),
            ),
        )
    }

    fun toDriveLockoutFile(
        record: LockoutRecord,
        maxAttempts: Int = DEFAULT_MAX_FAILED_ATTEMPTS,
        deviceLabel: String? = null,
    ): LockoutFileJson {
        val norm = normalizeLockoutRecord(record)
        val timestamps = norm.failedEvents
            .mapNotNull { parseIsoTimestampMs(it.at) }
            .takeLast(MAX_INTRUSION_EVENTS)
        val lockedAtMs = if (norm.locked) parseIsoTimestampMs(norm.lockedAt) else null
        val lastFailedAt = timestamps.maxOrNull() ?: norm.updatedAt.takeIf { it > 0L }
        return LockoutFileJson(
            schema = LOCKOUT_DRIVE_SCHEMA,
            failedCount = norm.failedAttempts,
            locked = norm.locked,
            lockedAt = lockedAtMs,
            lastFailedAt = lastFailedAt,
            failedTimestamps = timestamps,
            maxAttempts = resolveMaxFailedAttempts(maxAttempts),
            deviceLabel = deviceLabel?.trim()?.takeIf { it.isNotEmpty() },
            cooldownUntil = norm.cooldownUntil,
            failedEvents = norm.failedEvents,
            updatedAt = norm.updatedAt,
        )
    }

    // ---- 160-Bit Local Override Key (.key + Config/override.json) ----------

    /**
     * Generate a cryptographically random 160-bit (20-byte) RFC 4648 Base32 Local Override Key
     * formatted as 8 hyphen-separated 4-character groups (`XXXX-XXXX-...-XXXX`, 39 chars),
     * matching `www/js/lib/lockout.js#generateOverrideKey`.
     */
    fun generateOverrideKey(random: SecureRandom = SecureRandom()): String {
        val bytes = ByteArray(OVERRIDE_KEY_BYTES)
        return try {
            random.nextBytes(bytes)
            val encoded = encodeBase32(bytes)
            formatOverrideKey(encoded)
        } finally {
            Arrays.fill(bytes, 0.toByte())
        }
    }

    /**
     * Strip whitespace and hyphens, uppercase, and validate 32 RFC 4648 Base32 characters
     * (`A-Z`, `2-7`). Throws [IllegalArgumentException] on invalid input.
     */
    fun normalizeOverrideKey(raw: String): String {
        val cleaned = WHITESPACE_OR_HYPHEN_RE.replace(raw, "").uppercase()
        if (!OVERRIDE_KEY_RE.matches(cleaned)) {
            throw IllegalArgumentException(
                "Invalid override key format: expected 32 Base32 characters (A-Z, 2-7)",
            )
        }
        return cleaned
    }

    /**
     * Format a 32-char Base32 key into `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`.
     */
    fun formatOverrideKey(normalized32: String): String {
        val clean = normalizeOverrideKey(normalized32)
        return clean.chunked(4).joinToString("-")
    }

    /**
     * Build the exact `.key` file text matching `www/js/lib/lockout.js#buildOverrideKeyFileContent`.
     */
    fun buildOverrideKeyFileContent(overrideKey: String): String {
        val formatted = formatOverrideKey(overrideKey)
        return listOf(
            "# eNotesMgr Lockout Override Key",
            "# Store this file offline in a secure location. It authorizes lockout recovery only.",
            "# This file does not contain your Master Password or vault encryption key.",
            "KEY=$formatted",
            "",
        ).joinToString("\n")
    }

    /**
     * Parse a `.key` file (supporting UTF-8 BOM, CRLF/LF, `KEY=...` directive, or single raw key
     * line with optional `#` comments) and return the canonical formatted `XXXX-...-XXXX` key,
     * or `null` if invalid/malformed/truncated.
     */
    fun parseOverrideKeyFileContent(text: String?): String? {
        if (text.isNullOrBlank()) return null
        val clean = if (text.startsWith("\uFEFF")) text.substring(1) else text
        val lines = LINE_SPLIT_RE.split(clean)

        // Prefer explicit KEY=<...> directive.
        for (line in lines) {
            val match = KEY_DIRECTIVE_RE.matchEntire(line)
            if (match != null) {
                return runCatching { formatOverrideKey(match.groupValues[1]) }.getOrNull()
            }
        }

        // Fallback: comments plus a single raw key line.
        val nonCommentLines = lines
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
        if (nonCommentLines.size == 1) {
            return runCatching { formatOverrideKey(nonCommentLines[0]) }.getOrNull()
        }
        return null
    }

    /**
     * Create a Libsodium Argon2id + XSalsa20-Poly1305 verifier ciphertext for `Config/override.json`
     * with 100% Web interoperability (`www/js/lib/lockout.js#createOverrideVerifier`).
     * Never stores `file_password` or Master Password.
     */
    fun createOverrideVerifier(
        overrideKey: String,
        crypto: VaultCrypto,
        nowMs: Long = System.currentTimeMillis(),
    ): String {
        val normalizedKey = normalizeOverrideKey(overrideKey)
        val payload = buildJsonObject {
            put("v", 1)
            put("purpose", OVERRIDE_VERIFIER_PURPOSE)
            put("createdAt", Instant.ofEpochMilli(nowMs.coerceAtLeast(0L)).toString())
        }
        val payloadJson = Json.encodeToString(JsonObject.serializer(), payload)
        val keyChars = normalizedKey.toCharArray()
        return try {
            crypto.encryptVerified(payloadJson, keyChars)
        } finally {
            keyChars.fill('\u0000')
        }
    }

    /**
     * Verify a pasted Override Key OR `.key` file text against `Config/override.json`
     * (accepting either Web's raw Libsodium verifier string or an [OverrideFileJson] JSON wrapper).
     *
     * Uses constant-time Poly1305 MAC authentication plus [MessageDigest.isEqual] on the
     * domain-separation purpose string. Returns `false` cleanly on wrong/malformed/truncated input.
     */
    fun verifyOverrideKey(
        verifierCipherOrFile: String?,
        candidateRaw: String?,
        crypto: VaultCrypto,
    ): Boolean {
        if (verifierCipherOrFile.isNullOrBlank() || candidateRaw.isNullOrBlank()) {
            return false
        }
        val effectiveCipher = extractVerifierCipher(verifierCipherOrFile) ?: return false

        val normalizedKey = runCatching { normalizeOverrideKey(candidateRaw) }.getOrNull()
            ?: parseOverrideKeyFileContent(candidateRaw)
                ?.let { runCatching { normalizeOverrideKey(it) }.getOrNull() }
            ?: return false

        val keyChars = normalizedKey.toCharArray()
        return try {
            val plain = crypto.decryptData(effectiveCipher, keyChars)
            verifyPurposeJson(plain, OVERRIDE_VERIFIER_PURPOSE)
        } catch (_: Exception) {
            false
        } finally {
            keyChars.fill('\u0000')
        }
    }

    // ---- Panic / Duress Master Password ------------------------------------

    /**
     * Validate a candidate Panic / Duress password matching Web `settings.js`:
     * - At least 4 characters
     * - Not a 16-digit recovery code
     * - Must differ from [masterPassword] when provided (constant-time equality check)
     *
     * Returns `null` when valid, or a user-facing validation error message when invalid.
     */
    fun validateDuressPassword(
        duressPassword: CharArray,
        masterPassword: CharArray? = null,
    ): String? {
        if (duressPassword.size < MIN_DURESS_PASSWORD_LENGTH) {
            return "Panic password must be at least $MIN_DURESS_PASSWORD_LENGTH characters."
        }
        val duressStr = String(duressPassword)
        if (PasswordRules.isRecoveryCodeFormat(duressStr)) {
            return "Panic password cannot be a 16-digit recovery code."
        }
        if (masterPassword != null && constantTimeCharEquals(duressPassword, masterPassword)) {
            return "Panic password must differ from your Master Password."
        }
        return null
    }

    /**
     * Convenience [String] overload of [validateDuressPassword].
     */
    fun validateDuressPassword(
        duressPassword: String,
        masterPassword: String? = null,
    ): String? {
        val duressChars = duressPassword.toCharArray()
        val masterChars = masterPassword?.toCharArray()
        return try {
            validateDuressPassword(duressChars, masterChars)
        } finally {
            duressChars.fill('\u0000')
            masterChars?.fill('\u0000')
        }
    }

    /**
     * Create a Libsodium Argon2id + XSalsa20-Poly1305 verifier ciphertext for the local
     * Panic / Duress password matching `www/js/lib/lockout.js#createDuressVerifier`.
     * Stored strictly locally (Room `DeviceMetaEntity.duressCipher`), NEVER uploaded to Drive.
     */
    fun createDuressVerifier(
        duressPassword: CharArray,
        crypto: VaultCrypto,
        masterPassword: CharArray? = null,
        nowMs: Long = System.currentTimeMillis(),
    ): String {
        if (duressPassword.isEmpty()) {
            throw IllegalArgumentException("Duress password must be a non-empty string")
        }
        validateDuressPassword(duressPassword, masterPassword)?.let { error ->
            throw IllegalArgumentException(error)
        }
        val payload = buildJsonObject {
            put("v", 1)
            put("purpose", DURESS_VERIFIER_PURPOSE)
            put("createdAt", Instant.ofEpochMilli(nowMs.coerceAtLeast(0L)).toString())
        }
        val payloadJson = Json.encodeToString(JsonObject.serializer(), payload)
        return crypto.encryptVerified(payloadJson, duressPassword)
    }

    /**
     * Convenience [String] overload of [createDuressVerifier] that wipes temporary buffers.
     */
    fun createDuressVerifier(
        duressPassword: String,
        crypto: VaultCrypto,
        masterPassword: String? = null,
        nowMs: Long = System.currentTimeMillis(),
    ): String {
        val duressChars = duressPassword.toCharArray()
        val masterChars = masterPassword?.toCharArray()
        return try {
            createDuressVerifier(duressChars, crypto, masterChars, nowMs)
        } finally {
            duressChars.fill('\u0000')
            masterChars?.fill('\u0000')
        }
    }

    /**
     * Verify [candidate] against a stored local [duressCipher].
     * Returns `true` ONLY when [duressCipher] is configured and [candidate] matches exactly
     * (whitespace-sensitive) with verified domain purpose `"enotesmgr-duress-wipe"`.
     * Never throws and never leaks whether a duress password is configured.
     */
    fun verifyDuressPassword(
        duressCipher: String?,
        candidate: CharArray,
        crypto: VaultCrypto,
    ): Boolean {
        if (duressCipher.isNullOrBlank() || candidate.isEmpty()) {
            return false
        }
        return try {
            val plain = crypto.decryptData(duressCipher.trim(), candidate)
            verifyPurposeJson(plain, DURESS_VERIFIER_PURPOSE)
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Convenience [String] overload of [verifyDuressPassword] that wipes temporary buffers.
     */
    fun verifyDuressPassword(
        duressCipher: String?,
        candidate: String?,
        crypto: VaultCrypto,
    ): Boolean {
        if (duressCipher.isNullOrBlank() || candidate.isNullOrEmpty()) {
            return false
        }
        val chars = candidate.toCharArray()
        return try {
            verifyDuressPassword(duressCipher, chars, crypto)
        } finally {
            chars.fill('\u0000')
        }
    }

    /**
     * Execute a silent local Panic / Duress wipe of all local vault state (Room DB, Keystore,
     * preferences, clipboard, ephemeral files) while leaving Google Drive completely untouched.
     * Each wipe step runs independently so a single step failure cannot abort the remaining wipes.
     */
    suspend fun executeDuressSilentWipe(
        wipeLocalVault: suspend () -> Unit,
        clearLockoutStates: suspend () -> Unit = {},
        clearOverrideAuth: suspend () -> Unit = {},
        clearClipboard: suspend () -> Unit = {},
        wipeEphemeralFiles: suspend () -> Unit = {},
    ): DuressWipeResult {
        var failures = 0
        val steps = listOf(
            wipeLocalVault,
            clearLockoutStates,
            clearOverrideAuth,
            clearClipboard,
            wipeEphemeralFiles,
        )
        for (step in steps) {
            if (runCatching { step() }.isFailure) {
                failures++
            }
        }
        return DuressWipeResult(
            wiped = true,
            neutralMessage = NEUTRAL_DURESS_MESSAGE,
            stepFailures = failures,
        )
    }

    // ---- Privacy-Safe Lockout Messaging ------------------------------------

    /**
     * Build privacy-safe UI copy for unlock / lockout screens.
     * - Once locked, NEVER discloses remaining attempt counts, lockout threshold, account email,
     *   username, or whether a Panic / Duress password is configured.
     * - On pre-lockout failed attempts, emits a neutral error message and optional cooldown timer.
     */
    fun buildPrivacySafeMessage(
        record: LockoutRecord?,
        isOnline: Boolean,
        nowMs: Long = System.currentTimeMillis(),
    ): LockoutDisplayCopy {
        val norm = normalizeLockoutRecord(record)
        val remainingMs = getRemainingCooldownMs(norm, nowMs)
        val cooldownBanner = if (remainingMs > 0L) {
            "Too many failed attempts. Try again in ${formatCooldown(remainingMs)}."
        } else {
            null
        }

        if (norm.locked) {
            val body = if (isOnline) {
                "Too many failed unlock attempts. Enter a Recovery Code or your Local Override Key to unlock."
            } else {
                "Too many failed unlock attempts. Sign in with Google and enter a Recovery Code or your Local Override Key to unlock."
            }
            return LockoutDisplayCopy(
                title = "Vault Locked",
                body = body,
                cooldownBanner = cooldownBanner,
            )
        }

        return LockoutDisplayCopy(
            title = "Unlock Vault",
            body = "Incorrect Master Password.",
            cooldownBanner = cooldownBanner,
        )
    }

    // ---- Internal Helpers --------------------------------------------------

    private fun extractVerifierCipher(raw: String): String? {
        val trimmed = (if (raw.startsWith("\uFEFF")) raw.substring(1) else raw).trim()
        if (trimmed.isEmpty()) return null
        if (!trimmed.startsWith("{")) {
            return trimmed
        }
        val parsed = OverrideFileJson.fromJson(trimmed) ?: return null
        return parsed.verifier.trim().takeIf { it.isNotEmpty() }
    }

    private fun verifyPurposeJson(plaintext: String, expectedPurpose: String): Boolean {
        val obj = runCatching { LockoutJson.parseToJsonElement(plaintext) as? JsonObject }.getOrNull()
            ?: return false
        val actualPurpose = obj.optStrictString("purpose") ?: return false
        return MessageDigest.isEqual(
            actualPurpose.toByteArray(StandardCharsets.UTF_8),
            expectedPurpose.toByteArray(StandardCharsets.UTF_8),
        )
    }

    private fun constantTimeCharEquals(a: CharArray, b: CharArray): Boolean {
        val bytesA = String(a).toByteArray(StandardCharsets.UTF_8)
        val bytesB = String(b).toByteArray(StandardCharsets.UTF_8)
        return try {
            MessageDigest.isEqual(bytesA, bytesB)
        } finally {
            Arrays.fill(bytesA, 0.toByte())
            Arrays.fill(bytesB, 0.toByte())
        }
    }

    private fun encodeBase32(bytes: ByteArray): String {
        if (bytes.isEmpty()) return ""
        var bits = 0
        var value = 0
        val out = StringBuilder((bytes.size * 8 + 4) / 5)
        for (rawByte in bytes) {
            value = (value shl 8) or (rawByte.toInt() and 0xFF)
            bits += 8
            while (bits >= 5) {
                val idx = (value ushr (bits - 5)) and 31
                out.append(BASE32_ALPHABET[idx])
                bits -= 5
                value = value and ((1 shl bits) - 1)
            }
        }
        if (bits > 0) {
            val idx = (value shl (5 - bits)) and 31
            out.append(BASE32_ALPHABET[idx])
        }
        return out.toString()
    }

    private fun normalizeLockedAt(value: String?): String? {
        val trimmed = value?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val epochMs = parseIsoTimestampMs(trimmed) ?: return null
        return if (trimmed.toLongOrNull() != null) {
            Instant.ofEpochMilli(epochMs).toString()
        } else {
            trimmed
        }
    }

    private fun parseLockedAtElement(elem: JsonElement?): String? {
        if (elem == null || elem is JsonNull) return null
        val prim = elem as? JsonPrimitive ?: return null
        if (prim.isString) {
            val trimmed = prim.content.trim()
            if (trimmed.isEmpty()) return null
            val ms = parseIsoTimestampMs(trimmed) ?: return null
            return if (trimmed.toLongOrNull() != null) Instant.ofEpochMilli(ms).toString() else trimmed
        }
        val num = prim.longOrNull?.takeIf { it >= 0L } ?: return null
        return Instant.ofEpochMilli(num).toString()
    }

    private fun parseIsoTimestampMs(raw: String?): Long? {
        val trimmed = raw?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        trimmed.toLongOrNull()?.takeIf { it >= 0L }?.let { return it }
        return runCatching { Instant.parse(trimmed).toEpochMilli() }.getOrNull()?.takeIf { it >= 0L }
    }

    private fun pickEarliestLockedAt(a: String?, b: String?): String? {
        val normA = normalizeLockedAt(a)
        val normB = normalizeLockedAt(b)
        if (normA == null) return normB
        if (normB == null) return normA
        val msA = parseIsoTimestampMs(normA) ?: return normB
        val msB = parseIsoTimestampMs(normB) ?: return normA
        return if (msA <= msB) normA else normB
    }

    private fun normalizeIntrusionEvent(raw: LockoutIntrusionEvent?): LockoutIntrusionEvent? {
        if (raw == null) return null
        val at = raw.at.trim()
        if (at.isEmpty() || parseIsoTimestampMs(at) == null) return null
        val source = raw.source.trim().ifEmpty { "online" }
        val deviceHint = raw.deviceHint?.trim()?.takeIf { it.isNotEmpty() }
        return LockoutIntrusionEvent(at = at, source = source, deviceHint = deviceHint)
    }

    private fun parseJsonIntrusionEvent(elem: JsonElement): LockoutIntrusionEvent? {
        val obj = elem as? JsonObject ?: return null
        val at = obj.optStrictString("at")?.trim() ?: return null
        if (at.isEmpty() || parseIsoTimestampMs(at) == null) return null
        val source = obj.optStrictString("source")?.trim()?.ifEmpty { "online" } ?: "online"
        val deviceHint = obj.optStrictString("deviceHint")?.trim()?.takeIf { it.isNotEmpty() }
        return LockoutIntrusionEvent(at = at, source = source, deviceHint = deviceHint)
    }

    private fun dedupeAndSortEvents(events: List<LockoutIntrusionEvent>): List<LockoutIntrusionEvent> {
        val seen = HashSet<String>(events.size)
        val clean = mutableListOf<LockoutIntrusionEvent>()
        for (ev in events) {
            val norm = normalizeIntrusionEvent(ev) ?: continue
            val key = "${norm.at}\u0000${norm.source}\u0000${norm.deviceHint.orEmpty()}"
            if (seen.add(key)) {
                clean.add(norm)
            }
        }
        clean.sortWith(
            compareBy<LockoutIntrusionEvent> { parseIsoTimestampMs(it.at) ?: Long.MAX_VALUE }
                .thenBy { it.at }
                .thenBy { it.source }
                .thenBy { it.deviceHint.orEmpty() },
        )
        return if (clean.size > MAX_INTRUSION_EVENTS) {
            clean.subList(clean.size - MAX_INTRUSION_EVENTS, clean.size).toList()
        } else {
            clean.toList()
        }
    }

    private fun JsonObject.optStrictString(key: String): String? {
        val prim = this[key] as? JsonPrimitive ?: return null
        return if (prim.isString) prim.content else null
    }

    private fun JsonObject.optStrictInt(key: String): Int? {
        val prim = this[key] as? JsonPrimitive ?: return null
        if (prim.isString || prim.content == "null") return null
        return prim.intOrNull
    }

    private fun JsonObject.optStrictBoolean(key: String): Boolean? {
        val prim = this[key] as? JsonPrimitive ?: return null
        if (prim.isString || prim.content == "null") return null
        return prim.booleanOrNull
    }

    private fun JsonElement.strictNonNegativeLongOrNull(): Long? {
        val prim = this as? JsonPrimitive ?: return null
        if (prim.isString || prim.content == "null") return null
        return prim.longOrNull?.takeIf { it >= 0L }
    }
}
