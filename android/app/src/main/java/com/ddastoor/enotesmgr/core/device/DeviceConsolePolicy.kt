package com.ddastoor.enotesmgr.core.device

import com.ddastoor.enotesmgr.core.crypto.PasswordRules
import com.ddastoor.enotesmgr.core.crypto.VaultCrypto
import com.ddastoor.enotesmgr.core.lockout.LockoutManager
import com.ddastoor.enotesmgr.data.model.DeviceRevocationResult
import com.ddastoor.enotesmgr.data.model.SettingsJson
import com.ddastoor.enotesmgr.data.model.TrustedDeviceEntry
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Arrays
import java.util.UUID

/**
 * Decision emitted by [DeviceConsolePolicy.evaluateAdminAccess].
 */
enum class AdminAccessDecision {
    BLOCKED_MOBILE,
    BLOCKED_LOCKED_TO_ADMIN,
    ALLOWED_ESCAPE_HATCH,
    ALLOWED_ADMIN,
    ALLOWED_UNCONFIGURED_DESKTOP,
}

/**
 * Evaluation result for Trusted Devices Admin Console access control.
 */
data class AdminAccessResult(
    val decision: AdminAccessDecision,
    val allowed: Boolean,
    val mode: String,
    val reason: String?,
    val isDesignatedAdmin: Boolean,
    val canDesignateThisDevice: Boolean,
    val adminCount: Int,
    val message: String,
)

/**
 * UI projection item emitted by [DeviceConsolePolicy.listConsoleDevices].
 */
data class ConsoleDeviceItem(
    val deviceId: String,
    val label: String,
    val platform: String,
    val isMobile: Boolean,
    val trustedAt: Long,
    val lastSyncAt: Long,
    val epoch: Int,
    val revokedAt: Long?,
    val browserDeviceId: String?,
    val isCurrent: Boolean,
    val isAdmin: Boolean,
    val isRevoked: Boolean,
)

/**
 * Default descriptor for the current native Android handset.
 */
data class AndroidDeviceDescriptor(
    val label: String,
    val platform: String = "Android",
    val isMobile: Boolean = true,
)

/**
 * Structured mutation result for device rename, admin designation, single-device revocation,
 * and global kill-switch operations.
 */
data class DeviceMutationResult(
    val ok: Boolean,
    val reason: String? = null,
    val settings: SettingsJson? = null,
    val label: String? = null,
    val nextEpoch: Int? = null,
)

/**
 * Verification method used to unlock the volatile Emergency Escape Hatch on Android.
 */
enum class EscapeHatchMethod {
    RECOVERY_CODE,
    OVERRIDE_KEY,
}

/**
 * Volatile in-RAM single-session holder for the Emergency Escape Hatch on Android.
 *
 * Security invariants:
 * - Unlocked ONLY after verifying a 16-digit Recovery Code (matching `file_password`) OR a
 *   160-bit Local Override Key / `.key` file (matching Drive `Config/override.json`).
 * - Strictly RAM-only: NEVER persisted to Room, SharedPreferences, Keystore, or
 *   `settings.json.admin_device_ids`.
 * - Immediately invalidated via [invalidate] on lock, app background, logout, or account switch,
 *   and bounded by [maxSessionTtlMs].
 */
class EscapeHatchSession(
    private val clock: () -> Long = System::currentTimeMillis,
    private val maxSessionTtlMs: Long = DEFAULT_ESCAPE_HATCH_TTL_MS,
) {
    private data class UnlockGrant(
        val unlockedAtMs: Long,
        val method: EscapeHatchMethod,
    )

    @Volatile
    private var grant: UnlockGrant? = null

    fun isUnlocked(): Boolean {
        val current = grant ?: return false
        val elapsed = clock() - current.unlockedAtMs
        if (elapsed < 0L || elapsed > maxSessionTtlMs) {
            grant = null
            return false
        }
        return true
    }

    fun activeMethod(): EscapeHatchMethod? {
        return if (isUnlocked()) grant?.method else null
    }

    /**
     * Verify a 16-digit Recovery Code against the vault's expected [expectedFilePassword].
     * [decryptRecoveryEntry] receives the normalized 16-digit code and returns the decrypted
     * `file_password` from Drive `Recovery/`, or `null` when no recovery file decrypts.
     */
    fun unlockWithRecoveryCode(
        recoveryCodeRaw: String,
        expectedFilePassword: CharArray,
        decryptRecoveryEntry: (cleaned16DigitCode: String) -> String?,
    ): Boolean {
        val cleaned = WHITESPACE_OR_HYPHEN_RE.replace(recoveryCodeRaw, "")
        if (!PasswordRules.isRecoveryCodeFormat(cleaned) || expectedFilePassword.isEmpty()) {
            invalidate()
            return false
        }
        val recoveredFilePassword = runCatching { decryptRecoveryEntry(cleaned) }.getOrNull()
        if (recoveredFilePassword.isNullOrEmpty()) {
            invalidate()
            return false
        }
        val expectedBytes = String(expectedFilePassword).toByteArray(StandardCharsets.UTF_8)
        val actualBytes = recoveredFilePassword.toByteArray(StandardCharsets.UTF_8)
        val matched = try {
            MessageDigest.isEqual(expectedBytes, actualBytes)
        } finally {
            Arrays.fill(expectedBytes, 0.toByte())
            Arrays.fill(actualBytes, 0.toByte())
        }
        if (!matched) {
            invalidate()
            return false
        }
        grant = UnlockGrant(unlockedAtMs = clock(), method = EscapeHatchMethod.RECOVERY_CODE)
        return true
    }

    /**
     * Verify a pasted 32-char Local Override Key OR `.key` file text against Drive
     * `Config/override.json`.
     */
    fun unlockWithOverrideKey(
        overrideVerifierCipher: String?,
        candidateRaw: String?,
        crypto: VaultCrypto,
    ): Boolean {
        val valid = LockoutManager.verifyOverrideKey(overrideVerifierCipher, candidateRaw, crypto)
        if (!valid) {
            invalidate()
            return false
        }
        grant = UnlockGrant(unlockedAtMs = clock(), method = EscapeHatchMethod.OVERRIDE_KEY)
        return true
    }

    /**
     * Immediately revoke the volatile Escape Hatch session (call on lock, background, logout,
     * or account switch).
     */
    fun invalidate() {
        grant = null
    }

    companion object {
        const val DEFAULT_ESCAPE_HATCH_TTL_MS: Long = 10L * 60L * 1000L
        private val WHITESPACE_OR_HYPHEN_RE: Regex = Regex("[\\s-]+")
    }
}

/**
 * Strict PC-Only Trusted Devices Admin Console Policy & Per-Device Revocation Engine matching
 * `www/js/lib/deviceConsole.js` (`v18`).
 *
 * Security invariants:
 * - On Native Android (`isAndroidPlatform = true`), the client is ALWAYS classified as mobile
 *   (`isMobile = true`) and Trusted Devices Admin Console management is STRICTLY BLOCKED by
 *   default (`AdminAccessDecision.BLOCKED_MOBILE`), even if spoofed flags or stale
 *   `admin_device_ids` entries exist.
 * - Emergency Escape Hatch grants volatile RAM-only single-session access ONLY after verifying
 *   a Recovery Code or Local Override `.key` and NEVER persists Android into `admin_device_ids`.
 * - A revoked `deviceId` can NEVER un-revoke itself or delete its own tombstone.
 * - Prototype-pollution keys (`__proto__`, `constructor`, `prototype`) and ASCII control chars
 *   are stripped everywhere; all mutators are immutable and preserve zero-byte fresh
 *   `settings.json` parity plus unknown `extraFields`.
 */
object DeviceConsolePolicy {
    const val MAX_DEVICE_LABEL_LEN: Int = 48
    const val MAX_TRUSTED_DEVICES_REGISTRY: Int = 30
    const val MAX_ADMIN_DEVICE_IDS: Int = 10
    const val REVOKED_TOMBSTONE_TTL_MS: Long = 90L * 24L * 60L * 60L * 1000L
    const val PC_ADMIN_CONSOLE_URL: String = "https://ddastoor.github.io/enotesmgr/"

    private val FORBIDDEN_KEYS: Set<String> = setOf("__proto__", "constructor", "prototype")
    private val CONTROL_CHAR_RE: Regex = Regex("[\\u0000-\\u001f\\u007f]")
    private val LINE_TAB_WS_RE: Regex = Regex("[\\t\\r\\n]+")
    private val WS_COLLAPSE_RE: Regex = Regex("\\s+")

    private const val PC_ONLY_ADMIN_MESSAGE: String =
        "Trusted Devices Admin Console is managed from your PC Web console ($PC_ADMIN_CONSOLE_URL). " +
            "Mobile and Android devices cannot manage or revoke your PC by default. " +
            "If your PC is unavailable, use the Emergency Escape Hatch with a 16-digit Recovery Code or Local Override .key file."

    // ---- 1. Platform & Label Helpers ---------------------------------------

    /**
     * Sanitize a device label matching `www/js/lib/deviceConsole.js#sanitizeDeviceLabel`:
     * normalizes tabs/newlines to spaces, strips ASCII control characters, collapses whitespace,
     * trims, and caps at [MAX_DEVICE_LABEL_LEN] (48) UTF-16 code units without splitting
     * surrogate pairs.
     */
    fun sanitizeDeviceLabel(raw: String?): String {
        if (raw == null) return ""
        var out = LINE_TAB_WS_RE.replace(raw, " ")
        out = CONTROL_CHAR_RE.replace(out, "")
        out = WS_COLLAPSE_RE.replace(out, " ").trim()
        if (out.isEmpty()) return ""
        if (out.length > MAX_DEVICE_LABEL_LEN) {
            out = out.substring(0, MAX_DEVICE_LABEL_LEN)
            if (out.isNotEmpty() && Character.isHighSurrogate(out.last())) {
                out = out.substring(0, out.length - 1)
            }
            out = out.trim()
        }
        return out
    }

    /**
     * Build a clean default descriptor for the current native Android device.
     * Android is ALWAYS classified as mobile (`isMobile = true`, `platform = "Android"`).
     */
    fun defaultAndroidDeviceInfo(
        model: String? = null,
        manufacturer: String? = null,
        apiLevel: Int? = null,
    ): AndroidDeviceDescriptor {
        val cleanModel = sanitizeDeviceLabel(model)
        val cleanMaker = sanitizeDeviceLabel(manufacturer)
        val hardwareName = when {
            cleanModel.isNotEmpty() && cleanMaker.isNotEmpty() &&
                !cleanModel.startsWith(cleanMaker, ignoreCase = true) -> "$cleanMaker $cleanModel"
            cleanModel.isNotEmpty() -> cleanModel
            cleanMaker.isNotEmpty() -> cleanMaker
            else -> ""
        }
        val apiSuffix = apiLevel?.takeIf { it > 0 }?.let { " (API $it)" }.orEmpty()
        val rawLabel = if (hardwareName.isNotEmpty()) {
            "Android Native · $hardwareName$apiSuffix"
        } else {
            "Android Native$apiSuffix"
        }
        val safeLabel = sanitizeDeviceLabel(rawLabel).ifEmpty { "Android Native" }
        return AndroidDeviceDescriptor(
            label = safeLabel,
            platform = "Android",
            isMobile = true,
        )
    }

    /**
     * Generate a fresh per-trust device identifier (`dev-<uuid>`).
     */
    fun generateTrustedDeviceId(): String = "dev-${UUID.randomUUID()}"

    // ---- 2. Normalization Helpers ------------------------------------------

    fun normalizeAdminDeviceIds(raw: List<String>?): List<String> {
        if (raw.isNullOrEmpty()) return emptyList()
        val seen = LinkedHashSet<String>()
        for (item in raw) {
            val id = normalizeDeviceId(item)
            if (id.isEmpty()) continue
            seen.add(id)
            if (seen.size >= MAX_ADMIN_DEVICE_IDS) break
        }
        return seen.toList()
    }

    fun normalizeTrustedDevicesMap(
        raw: Map<String, TrustedDeviceEntry>?,
    ): Map<String, TrustedDeviceEntry> {
        if (raw.isNullOrEmpty()) return emptyMap()
        val out = LinkedHashMap<String, TrustedDeviceEntry>()
        for ((rawKey, entry) in raw) {
            if (rawKey in FORBIDDEN_KEYS) continue
            val id = normalizeDeviceId(rawKey)
            if (id.isEmpty()) continue

            val cleanBrowserId = normalizeDeviceId(entry.browserDeviceId).takeIf { it.isNotEmpty() }
            var revokedAt = entry.revokedAt?.takeIf { it > 0L }
            val existing = out[id]
            if (existing?.revokedAt != null && revokedAt == null) {
                revokedAt = existing.revokedAt
            }

            out[id] = TrustedDeviceEntry(
                label = sanitizeDeviceLabel(entry.label),
                platform = sanitizeDeviceLabel(entry.platform),
                isMobile = entry.isMobile,
                trustedAt = entry.trustedAt.coerceAtLeast(0L),
                lastSyncAt = entry.lastSyncAt.coerceAtLeast(0L),
                epoch = entry.epoch.coerceAtLeast(0),
                revokedAt = revokedAt,
                browserDeviceId = cleanBrowserId,
            )
        }
        return out
    }

    // ---- 3. Unspoofable PC-Only Admin Console Access Policy ----------------

    /**
     * Evaluate Trusted Devices Admin Console access policy.
     *
     * When [isAndroidPlatform] is `true` (default for Native Android):
     * - If [escapeHatchVerified] is `true` (from a live RAM-only [EscapeHatchSession]):
     *   grants single-session [AdminAccessDecision.ALLOWED_ESCAPE_HATCH] with
     *   `canDesignateThisDevice = false` so Android NEVER persists itself into `admin_device_ids`.
     * - Otherwise ALWAYS returns [AdminAccessDecision.BLOCKED_MOBILE], even if [isMobileClient]
     *   is spoofed to `false` or an Android ID was somehow injected into `admin_device_ids`.
     *
     * When [isAndroidPlatform] is `false`, mirrors `www/js/lib/deviceConsole.js#canAccessAdminConsole`.
     */
    fun evaluateAdminAccess(
        settings: SettingsJson?,
        browserDeviceId: String? = null,
        trustedDeviceId: String? = null,
        escapeHatchVerified: Boolean = false,
        isAndroidPlatform: Boolean = true,
        isMobileClient: Boolean = true,
    ): AdminAccessResult {
        val adminIds = normalizeAdminDeviceIds(settings?.adminDeviceIds)
        val adminCount = adminIds.size

        if (escapeHatchVerified) {
            return AdminAccessResult(
                decision = AdminAccessDecision.ALLOWED_ESCAPE_HATCH,
                allowed = true,
                mode = "escape_hatch",
                reason = null,
                isDesignatedAdmin = false,
                canDesignateThisDevice = !isAndroidPlatform,
                adminCount = adminCount,
                message = "Emergency Escape Hatch unlocked for this session only.",
            )
        }

        if (isAndroidPlatform) {
            val mode = if (adminCount > 0) "locked_to_admin" else "mobile_blocked_unconfigured"
            val reason = if (adminCount > 0) "restricted_to_admin_devices" else "configure_from_pc"
            return AdminAccessResult(
                decision = AdminAccessDecision.BLOCKED_MOBILE,
                allowed = false,
                mode = mode,
                reason = reason,
                isDesignatedAdmin = false,
                canDesignateThisDevice = false,
                adminCount = adminCount,
                message = PC_ONLY_ADMIN_MESSAGE,
            )
        }

        val trustedMap = normalizeTrustedDevicesMap(settings?.trustedDevices)
        val cleanBrowserId = normalizeDeviceId(browserDeviceId)
        val cleanTrustedId = normalizeDeviceId(trustedDeviceId)
        val adminSet = adminIds.toSet()

        if (adminCount > 0) {
            val matchesAdminId =
                (cleanBrowserId.isNotEmpty() && cleanBrowserId in adminSet) ||
                (cleanTrustedId.isNotEmpty() && cleanTrustedId in adminSet)
            val isRevoked = isBrowserIdRevokedInMap(trustedMap, cleanBrowserId, cleanTrustedId)

            if (matchesAdminId && !isRevoked) {
                return AdminAccessResult(
                    decision = AdminAccessDecision.ALLOWED_ADMIN,
                    allowed = true,
                    mode = "admin",
                    reason = null,
                    isDesignatedAdmin = true,
                    canDesignateThisDevice = false,
                    adminCount = adminCount,
                    message = "Admin Console active on designated desktop device.",
                )
            }

            return AdminAccessResult(
                decision = AdminAccessDecision.BLOCKED_LOCKED_TO_ADMIN,
                allowed = false,
                mode = "locked_to_admin",
                reason = "restricted_to_admin_devices",
                isDesignatedAdmin = false,
                canDesignateThisDevice = false,
                adminCount = adminCount,
                message = PC_ONLY_ADMIN_MESSAGE,
            )
        }

        if (isMobileClient) {
            return AdminAccessResult(
                decision = AdminAccessDecision.BLOCKED_MOBILE,
                allowed = false,
                mode = "mobile_blocked_unconfigured",
                reason = "configure_from_pc",
                isDesignatedAdmin = false,
                canDesignateThisDevice = false,
                adminCount = 0,
                message = PC_ONLY_ADMIN_MESSAGE,
            )
        }

        return AdminAccessResult(
            decision = AdminAccessDecision.ALLOWED_UNCONFIGURED_DESKTOP,
            allowed = true,
            mode = "unconfigured_desktop",
            reason = null,
            isDesignatedAdmin = false,
            canDesignateThisDevice = true,
            adminCount = 0,
            message = "Desktop console available; designate this PC as your Admin Console.",
        )
    }

    /**
     * Convenience overload wired directly to a volatile [EscapeHatchSession].
     */
    fun evaluateAdminAccess(
        settings: SettingsJson?,
        escapeHatchSession: EscapeHatchSession?,
        browserDeviceId: String? = null,
        trustedDeviceId: String? = null,
        isAndroidPlatform: Boolean = true,
        isMobileClient: Boolean = true,
    ): AdminAccessResult = evaluateAdminAccess(
        settings = settings,
        browserDeviceId = browserDeviceId,
        trustedDeviceId = trustedDeviceId,
        escapeHatchVerified = escapeHatchSession?.isUnlocked() == true,
        isAndroidPlatform = isAndroidPlatform,
        isMobileClient = isMobileClient,
    )

    // ---- 4. Per-Device & Global Epoch Revocation Detection -----------------

    /**
     * Evaluate whether the local trusted device has been revoked by remote [settings], matching
     * `www/js/lib/deviceConsole.js#isDeviceRevokedBySettings` and `v18` re-trust tombstone safety:
     * 1. Global `device_epoch` bump (`remoteEpoch > localDeviceEpoch`) -> `reason = "epoch"`.
     * 2. Direct per-device tombstone on `localDeviceId` -> `reason = "device_revoked"`.
     * 3. Direct per-device tombstone keyed by `localBrowserDeviceId` -> `reason = "device_revoked"`.
     * 4. Historical `browserDeviceId` tombstone scan ONLY when `localDeviceId` is NOT explicitly
     *    active (`present && revokedAt == null`), so a freshly re-trusted phone with a new `dev-*`
     *    ID is NEVER falsely revoked by its own historical revoked tombstone!
     */
    fun evaluateLocalDeviceRevocation(
        settings: SettingsJson?,
        localDeviceId: String?,
        localBrowserDeviceId: String? = null,
        localDeviceEpoch: Int = 0,
    ): DeviceRevocationResult {
        if (settings == null) {
            return DeviceRevocationResult(revoked = false, reason = null)
        }

        val cleanDeviceId = normalizeDeviceId(localDeviceId).takeIf { it.isNotEmpty() }
        val cleanBrowserId = normalizeDeviceId(localBrowserDeviceId).takeIf { it.isNotEmpty() }

        val remoteEpoch = (settings.device_epoch ?: 0).coerceAtLeast(0)
        val localEpoch = localDeviceEpoch.coerceAtLeast(0)
        if (remoteEpoch > localEpoch) {
            return DeviceRevocationResult(
                revoked = true,
                reason = "epoch",
                deviceId = cleanDeviceId,
            )
        }

        val trustedMap = normalizeTrustedDevicesMap(settings.trustedDevices)
        if (trustedMap.isEmpty()) {
            return DeviceRevocationResult(revoked = false, reason = null, deviceId = cleanDeviceId)
        }

        if (cleanDeviceId != null) {
            val directRevokedAt = trustedMap[cleanDeviceId]?.revokedAt
            if (directRevokedAt != null) {
                return DeviceRevocationResult(
                    revoked = true,
                    reason = "device_revoked",
                    deviceId = cleanDeviceId,
                    revokedAt = directRevokedAt,
                )
            }
        }

        if (cleanBrowserId != null) {
            val browserDirectRevokedAt = trustedMap[cleanBrowserId]?.revokedAt
            if (browserDirectRevokedAt != null) {
                return DeviceRevocationResult(
                    revoked = true,
                    reason = "device_revoked",
                    deviceId = cleanBrowserId,
                    revokedAt = browserDirectRevokedAt,
                )
            }
        }

        // If localDeviceId is explicitly active in trusted_devices, do not trip on a stale
        // revoked tombstone from a prior trust cycle sharing the same browserDeviceId.
        val hasExplicitActiveLocal = cleanDeviceId != null &&
            trustedMap.containsKey(cleanDeviceId) &&
            trustedMap[cleanDeviceId]?.revokedAt == null

        if (cleanBrowserId != null && !hasExplicitActiveLocal) {
            var latestRevokedAt: Long? = null
            var hasActiveBrowserEntry = false
            for (entry in trustedMap.values) {
                if (entry.browserDeviceId == cleanBrowserId) {
                    val revTs = entry.revokedAt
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
                    deviceId = cleanBrowserId,
                    revokedAt = latestRevokedAt,
                )
            }
        }

        return DeviceRevocationResult(revoked = false, reason = null, deviceId = cleanDeviceId)
    }

    // ---- 5. Immutable Registry Mutators ------------------------------------

    /**
     * Register a new trusted device or update `lastSyncAt`/metadata on an existing active device.
     *
     * - Refuses blank/control/forbidden `deviceId`.
     * - Preserves an existing user-renamed label unless [forceLabel] is `true`.
     * - Anti-resurrection invariant: if [deviceId] is already revoked (`revokedAt != null`), it
     *   can NEVER un-revoke itself or overwrite its fields (a freshly re-trusted device must
     *   allocate a new `dev-*` [deviceId] via [generateTrustedDeviceId]).
     * - When [clearLegacyBrowserKeyTombstone] is `true` during an authenticated fresh re-trust
     *   with a distinct `dev-*` [deviceId], also removes any stale legacy tombstone keyed
     *   literally by [browserDeviceId] so re-trusting succeeds cleanly.
     * - Prunes revoked tombstones strictly older than 90 days and caps the registry at 30 entries.
     */
    fun registerOrTouchTrustedDevice(
        settings: SettingsJson,
        deviceId: String,
        browserDeviceId: String? = null,
        label: String? = null,
        platform: String? = null,
        isMobile: Boolean = true,
        epoch: Int? = null,
        nowMs: Long = System.currentTimeMillis(),
        forceLabel: Boolean = false,
        clearLegacyBrowserKeyTombstone: Boolean = false,
    ): SettingsJson {
        val trustedMap = normalizeTrustedDevicesMap(settings.trustedDevices).toMutableMap()
        val adminIds = normalizeAdminDeviceIds(settings.adminDeviceIds)
        val cleanId = normalizeDeviceId(deviceId)
        if (cleanId.isEmpty()) {
            return finalizeSettings(settings, trustedMap, adminIds)
        }

        val ts = nowMs.coerceAtLeast(1L)
        val existing = trustedMap[cleanId]
        val adminSet = adminIds.toSet()

        // Anti-tamper: a revoked deviceId can NEVER clear its own revokedAt or resurrect itself.
        if (existing?.revokedAt != null) {
            pruneAndCapRegistry(trustedMap, adminSet, ts, protectedDeviceId = cleanId)
            return finalizeSettings(settings, trustedMap, adminIds)
        }

        val cleanBrowserId = normalizeDeviceId(browserDeviceId).takeIf { it.isNotEmpty() }
        val cleanLabel = sanitizeDeviceLabel(label)
        val cleanPlatform = sanitizeDeviceLabel(platform)

        val finalLabel = if (existing != null && existing.label.isNotEmpty() && !forceLabel) {
            existing.label
        } else {
            cleanLabel
                .ifEmpty { existing?.label.orEmpty() }
                .ifEmpty { cleanPlatform }
                .ifEmpty { existing?.platform.orEmpty() }
                .ifEmpty { if (isMobile) "Mobile Device" else "Desktop Browser" }
        }

        val resolvedEpoch = when {
            epoch != null -> epoch.coerceAtLeast(0)
            existing != null -> existing.epoch
            else -> 0
        }
        val resolvedTrustedAt = if (existing != null && existing.trustedAt > 0L) existing.trustedAt else ts
        val resolvedBrowserId = cleanBrowserId ?: existing?.browserDeviceId

        trustedMap[cleanId] = TrustedDeviceEntry(
            label = finalLabel,
            platform = cleanPlatform.ifEmpty { existing?.platform.orEmpty() },
            isMobile = isMobile,
            trustedAt = resolvedTrustedAt,
            lastSyncAt = ts,
            epoch = resolvedEpoch,
            revokedAt = null,
            browserDeviceId = resolvedBrowserId,
        )

        if (
            clearLegacyBrowserKeyTombstone &&
            existing == null &&
            cleanBrowserId != null &&
            cleanBrowserId != cleanId &&
            trustedMap[cleanBrowserId]?.revokedAt != null
        ) {
            trustedMap.remove(cleanBrowserId)
        }

        pruneAndCapRegistry(trustedMap, adminSet, ts, protectedDeviceId = cleanId)
        return finalizeSettings(settings, trustedMap, adminIds)
    }

    /**
     * Convenience wrapper to register/touch the current native Android device, always enforcing
     * `isMobile = true` and `platform = "Android"`.
     */
    fun registerCurrentAndroidDevice(
        settings: SettingsJson,
        deviceId: String,
        browserDeviceId: String?,
        model: String? = null,
        manufacturer: String? = null,
        apiLevel: Int? = null,
        epoch: Int? = settings.device_epoch,
        nowMs: Long = System.currentTimeMillis(),
        forceLabel: Boolean = false,
        freshReTrust: Boolean = false,
    ): SettingsJson {
        val info = defaultAndroidDeviceInfo(
            model = model,
            manufacturer = manufacturer,
            apiLevel = apiLevel,
        )
        return registerOrTouchTrustedDevice(
            settings = settings,
            deviceId = deviceId,
            browserDeviceId = browserDeviceId,
            label = info.label,
            platform = info.platform,
            isMobile = true,
            epoch = epoch,
            nowMs = nowMs,
            forceLabel = forceLabel,
            clearLegacyBrowserKeyTombstone = freshReTrust,
        )
    }

    /**
     * Rename a registered device with a sanitized label. Rejects blank/control-only labels and
     * unknown device IDs.
     */
    fun renameTrustedDevice(
        settings: SettingsJson,
        deviceId: String,
        newLabel: String?,
    ): DeviceMutationResult {
        val cleanLabel = sanitizeDeviceLabel(newLabel)
        if (cleanLabel.isEmpty()) {
            return DeviceMutationResult(ok = false, reason = "empty_label")
        }
        val cleanId = normalizeDeviceId(deviceId)
        val trustedMap = normalizeTrustedDevicesMap(settings.trustedDevices).toMutableMap()
        val existing = trustedMap[cleanId]
        if (cleanId.isEmpty() || existing == null) {
            return DeviceMutationResult(ok = false, reason = "unknown_device")
        }
        val adminIds = normalizeAdminDeviceIds(settings.adminDeviceIds)
        trustedMap[cleanId] = existing.copy(label = cleanLabel)
        return DeviceMutationResult(
            ok = true,
            label = cleanLabel,
            settings = finalizeSettings(settings, trustedMap, adminIds),
        )
    }

    /**
     * Designate a desktop browser ID as an Admin Console device.
     * Refuses unconditionally when [isAndroidPlatform] is `true` so Android can NEVER persist
     * itself into `admin_device_ids`.
     */
    fun designateAdminDevice(
        settings: SettingsJson,
        browserDeviceId: String,
        exclusive: Boolean = false,
        isAndroidPlatform: Boolean = true,
    ): DeviceMutationResult {
        if (isAndroidPlatform) {
            return DeviceMutationResult(ok = false, reason = "android_cannot_be_admin")
        }
        val trustedMap = normalizeTrustedDevicesMap(settings.trustedDevices)
        val adminIds = normalizeAdminDeviceIds(settings.adminDeviceIds)
        val cleanId = normalizeDeviceId(browserDeviceId)
        if (cleanId.isEmpty()) {
            return DeviceMutationResult(
                ok = false,
                reason = "invalid_device_id",
                settings = finalizeSettings(settings, trustedMap, adminIds),
            )
        }
        val nextAdminIds = when {
            exclusive -> listOf(cleanId)
            cleanId in adminIds -> adminIds
            adminIds.size >= MAX_ADMIN_DEVICE_IDS ->
                adminIds.takeLast(MAX_ADMIN_DEVICE_IDS - 1) + cleanId
            else -> adminIds + cleanId
        }
        return DeviceMutationResult(
            ok = true,
            settings = finalizeSettings(settings, trustedMap, nextAdminIds),
        )
    }

    /**
     * Remove [browserDeviceId] from `admin_device_ids` (omitting `admin_device_ids` when empty).
     */
    fun removeAdminDevice(
        settings: SettingsJson,
        browserDeviceId: String,
    ): SettingsJson {
        val trustedMap = normalizeTrustedDevicesMap(settings.trustedDevices)
        val adminIds = normalizeAdminDeviceIds(settings.adminDeviceIds)
        val cleanId = normalizeDeviceId(browserDeviceId)
        val nextAdminIds = if (cleanId.isNotEmpty()) adminIds.filter { it != cleanId } else adminIds
        return finalizeSettings(settings, trustedMap, nextAdminIds)
    }

    /**
     * Targeted per-device revocation: stamps `revokedAt` on [targetDeviceId] and strips it
     * (and its recorded `browserDeviceId`) from `admin_device_ids` WITHOUT bumping `device_epoch`,
     * leaving PC and all other devices trusted and uninterrupted.
     *
     * Refuses self-revocation (`reason = "cannot_revoke_self"`) unless [allowSelfRevocation] is
     * explicitly `true`.
     */
    fun revokeSingleDevice(
        settings: SettingsJson,
        targetDeviceId: String,
        actorDeviceId: String? = null,
        actorBrowserDeviceId: String? = null,
        allowSelfRevocation: Boolean = false,
        nowMs: Long = System.currentTimeMillis(),
    ): DeviceMutationResult {
        val cleanTarget = normalizeDeviceId(targetDeviceId)
        val cleanActorDevice = normalizeDeviceId(actorDeviceId)
        val cleanActorBrowser = normalizeDeviceId(actorBrowserDeviceId)

        if (
            !allowSelfRevocation &&
            cleanTarget.isNotEmpty() &&
            ((cleanActorDevice.isNotEmpty() && cleanTarget == cleanActorDevice) ||
                (cleanActorBrowser.isNotEmpty() && cleanTarget == cleanActorBrowser))
        ) {
            return DeviceMutationResult(ok = false, reason = "cannot_revoke_self")
        }

        val trustedMap = normalizeTrustedDevicesMap(settings.trustedDevices).toMutableMap()
        val target = trustedMap[cleanTarget]
        if (cleanTarget.isEmpty() || target == null) {
            return DeviceMutationResult(ok = false, reason = "unknown_device")
        }

        if (
            !allowSelfRevocation &&
            cleanActorBrowser.isNotEmpty() &&
            target.browserDeviceId != null &&
            target.browserDeviceId == cleanActorBrowser
        ) {
            return DeviceMutationResult(ok = false, reason = "cannot_revoke_self")
        }

        val ts = nowMs.coerceAtLeast(1L)
        trustedMap[cleanTarget] = target.copy(revokedAt = ts)

        val nextAdminIds = normalizeAdminDeviceIds(settings.adminDeviceIds).filter { id ->
            id != cleanTarget && (target.browserDeviceId == null || id != target.browserDeviceId)
        }

        return DeviceMutationResult(
            ok = true,
            settings = finalizeSettings(settings, trustedMap, nextAdminIds),
        )
    }

    /**
     * Global kill-switch: increments `device_epoch`, stamps `revokedAt` on all other devices,
     * keeps [keepDeviceId] active at `nextEpoch` when [keepCurrentTrusted] is `true`, and prunes
     * all non-actor IDs from `admin_device_ids`.
     */
    fun revokeAllOtherDevices(
        settings: SettingsJson,
        keepDeviceId: String? = null,
        actorBrowserDeviceId: String? = null,
        keepCurrentTrusted: Boolean = true,
        nowMs: Long = System.currentTimeMillis(),
    ): DeviceMutationResult {
        val prevEpoch = (settings.device_epoch ?: 0).coerceAtLeast(0)
        val nextEpoch = prevEpoch + 1
        val ts = nowMs.coerceAtLeast(1L)

        val cleanKeepDevice = normalizeDeviceId(keepDeviceId)
        val cleanActorBrowser = normalizeDeviceId(actorBrowserDeviceId)
        val trustedMap = normalizeTrustedDevicesMap(settings.trustedDevices)
        val nextTrusted = LinkedHashMap<String, TrustedDeviceEntry>()

        for ((id, entry) in trustedMap) {
            val isActorTrusted = cleanKeepDevice.isNotEmpty() && id == cleanKeepDevice
            if (isActorTrusted) {
                if (keepCurrentTrusted) {
                    nextTrusted[id] = entry.copy(
                        epoch = nextEpoch,
                        revokedAt = null,
                        lastSyncAt = ts,
                    )
                } else if (entry.revokedAt != null) {
                    nextTrusted[id] = entry
                }
            } else {
                nextTrusted[id] = entry.copy(
                    revokedAt = entry.revokedAt ?: ts,
                )
            }
        }

        val nextAdminIds = normalizeAdminDeviceIds(settings.adminDeviceIds).filter { id ->
            (cleanActorBrowser.isNotEmpty() && id == cleanActorBrowser) ||
                (keepCurrentTrusted && cleanKeepDevice.isNotEmpty() && id == cleanKeepDevice)
        }

        val finalized = finalizeSettings(settings, nextTrusted, nextAdminIds)
            .copy(device_epoch = nextEpoch)

        return DeviceMutationResult(
            ok = true,
            nextEpoch = nextEpoch,
            settings = finalized,
        )
    }

    /**
     * Delete an active (non-revoked) self entry when the user explicitly forgets this device
     * online. Anti-tamper invariant: NEVER removes an already-revoked tombstone.
     */
    fun removeOwnDeviceRecord(
        settings: SettingsJson,
        deviceId: String,
    ): SettingsJson {
        val trustedMap = normalizeTrustedDevicesMap(settings.trustedDevices).toMutableMap()
        val adminIds = normalizeAdminDeviceIds(settings.adminDeviceIds)
        val cleanId = normalizeDeviceId(deviceId)
        val existing = trustedMap[cleanId]
        if (cleanId.isNotEmpty() && existing != null && existing.revokedAt == null) {
            trustedMap.remove(cleanId)
        }
        return finalizeSettings(settings, trustedMap, adminIds)
    }

    // ---- 6. Console Listing Projection -------------------------------------

    /**
     * Return a deterministically sorted device list for the Admin Console UI matching
     * `www/js/lib/deviceConsole.js#listConsoleDevices`:
     * current device first, then active devices by `lastSyncAt` desc / `trustedAt` desc /
     * `deviceId` asc, then revoked devices by `revokedAt` desc / `lastSyncAt` desc / `deviceId` asc.
     */
    fun listConsoleDevices(
        settings: SettingsJson?,
        localTrustedDeviceId: String? = null,
        localBrowserDeviceId: String? = null,
    ): List<ConsoleDeviceItem> {
        if (settings == null) return emptyList()
        val trustedMap = normalizeTrustedDevicesMap(settings.trustedDevices)
        val adminSet = normalizeAdminDeviceIds(settings.adminDeviceIds).toSet()
        val cleanLocalTrusted = normalizeDeviceId(localTrustedDeviceId)
        val cleanLocalBrowser = normalizeDeviceId(localBrowserDeviceId)
        val hasLocalTrustedEntry = cleanLocalTrusted.isNotEmpty() && trustedMap.containsKey(cleanLocalTrusted)

        val items = trustedMap.map { (deviceId, entry) ->
            val isRevoked = entry.revokedAt != null
            val isCurrent = when {
                hasLocalTrustedEntry -> deviceId == cleanLocalTrusted
                cleanLocalTrusted.isNotEmpty() && deviceId == cleanLocalTrusted -> true
                cleanLocalBrowser.isNotEmpty() ->
                    deviceId == cleanLocalBrowser ||
                        (!isRevoked && entry.browserDeviceId != null && entry.browserDeviceId == cleanLocalBrowser)
                else -> false
            }
            val isAdmin = !isRevoked && (
                deviceId in adminSet ||
                    (entry.browserDeviceId != null && entry.browserDeviceId in adminSet)
                )

            ConsoleDeviceItem(
                deviceId = deviceId,
                label = entry.label.ifEmpty { entry.platform }.ifEmpty { "Unknown Device" },
                platform = entry.platform,
                isMobile = entry.isMobile,
                trustedAt = entry.trustedAt,
                lastSyncAt = entry.lastSyncAt,
                epoch = entry.epoch,
                revokedAt = entry.revokedAt,
                browserDeviceId = entry.browserDeviceId,
                isCurrent = isCurrent,
                isAdmin = isAdmin,
                isRevoked = isRevoked,
            )
        }

        return items.sortedWith(
            Comparator { a, b ->
                if (a.isCurrent != b.isCurrent) return@Comparator if (a.isCurrent) -1 else 1
                if (a.isRevoked != b.isRevoked) return@Comparator if (a.isRevoked) 1 else -1
                if (!a.isRevoked) {
                    if (b.lastSyncAt != a.lastSyncAt) return@Comparator b.lastSyncAt.compareTo(a.lastSyncAt)
                    if (b.trustedAt != a.trustedAt) return@Comparator b.trustedAt.compareTo(a.trustedAt)
                    return@Comparator a.deviceId.compareTo(b.deviceId)
                }
                val aRev = a.revokedAt ?: 0L
                val bRev = b.revokedAt ?: 0L
                if (bRev != aRev) return@Comparator bRev.compareTo(aRev)
                if (b.lastSyncAt != a.lastSyncAt) return@Comparator b.lastSyncAt.compareTo(a.lastSyncAt)
                a.deviceId.compareTo(b.deviceId)
            },
        )
    }

    // ---- Internal Helpers --------------------------------------------------

    private fun normalizeDeviceId(raw: String?): String {
        if (raw == null) return ""
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return ""
        if (trimmed in FORBIDDEN_KEYS) return ""
        if (CONTROL_CHAR_RE.containsMatchIn(trimmed)) return ""
        return trimmed
    }

    private fun isBrowserIdRevokedInMap(
        trustedMap: Map<String, TrustedDeviceEntry>,
        cleanBrowserId: String,
        cleanTrustedId: String,
    ): Boolean {
        if (cleanTrustedId.isNotEmpty() && trustedMap[cleanTrustedId]?.revokedAt != null) {
            return true
        }
        if (cleanBrowserId.isNotEmpty() && trustedMap[cleanBrowserId]?.revokedAt != null) {
            return true
        }
        if (cleanTrustedId.isNotEmpty() && trustedMap.containsKey(cleanTrustedId) && trustedMap[cleanTrustedId]?.revokedAt == null) {
            return false
        }
        if (cleanBrowserId.isNotEmpty()) {
            var sawRevoked = false
            var sawActive = false
            for (entry in trustedMap.values) {
                if (entry.browserDeviceId == cleanBrowserId) {
                    if (entry.revokedAt != null) sawRevoked = true else sawActive = true
                }
            }
            if (sawRevoked && !sawActive) return true
        }
        return false
    }

    private fun isActiveAdminEntry(
        id: String,
        entry: TrustedDeviceEntry,
        adminSet: Set<String>,
    ): Boolean {
        if (entry.revokedAt != null) return false
        if (id in adminSet) return true
        if (entry.browserDeviceId != null && entry.browserDeviceId in adminSet) return true
        return false
    }

    private fun pruneAndCapRegistry(
        trustedMap: MutableMap<String, TrustedDeviceEntry>,
        adminSet: Set<String>,
        nowMs: Long,
        protectedDeviceId: String,
    ) {
        // 1. Prune revoked tombstones strictly older than 90 days.
        val iterator = trustedMap.entries.iterator()
        while (iterator.hasNext()) {
            val (id, entry) = iterator.next()
            if (id == protectedDeviceId) continue
            val revAt = entry.revokedAt
            if (revAt != null && (nowMs - revAt) > REVOKED_TOMBSTONE_TTL_MS) {
                iterator.remove()
            }
        }

        // 2. Enforce 30-device cap: evict oldest revoked tombstones first, then oldest inactive
        //    non-admin entries; NEVER evict active admin devices or protectedDeviceId.
        if (trustedMap.size <= MAX_TRUSTED_DEVICES_REGISTRY) return

        val evictable = trustedMap.keys
            .filter { id ->
                id != protectedDeviceId && !isActiveAdminEntry(id, trustedMap[id]!!, adminSet)
            }
            .sortedWith(
                Comparator { aId, bId ->
                    val a = trustedMap[aId]!!
                    val b = trustedMap[bId]!!
                    val aRev = a.revokedAt != null
                    val bRev = b.revokedAt != null
                    if (aRev != bRev) return@Comparator if (aRev) -1 else 1
                    if (aRev && bRev) {
                        val aRevAt = a.revokedAt ?: 0L
                        val bRevAt = b.revokedAt ?: 0L
                        if (aRevAt != bRevAt) return@Comparator aRevAt.compareTo(bRevAt)
                        if (a.lastSyncAt != b.lastSyncAt) return@Comparator a.lastSyncAt.compareTo(b.lastSyncAt)
                        if (a.trustedAt != b.trustedAt) return@Comparator a.trustedAt.compareTo(b.trustedAt)
                        return@Comparator aId.compareTo(bId)
                    }
                    if (a.lastSyncAt != b.lastSyncAt) return@Comparator a.lastSyncAt.compareTo(b.lastSyncAt)
                    if (a.trustedAt != b.trustedAt) return@Comparator a.trustedAt.compareTo(b.trustedAt)
                    aId.compareTo(bId)
                },
            )

        var excess = trustedMap.size - MAX_TRUSTED_DEVICES_REGISTRY
        for (id in evictable) {
            if (excess <= 0) break
            trustedMap.remove(id)
            excess--
        }
    }

    private fun finalizeSettings(
        base: SettingsJson,
        trustedMap: Map<String, TrustedDeviceEntry>,
        adminIds: List<String>,
    ): SettingsJson {
        val cleanTrusted = LinkedHashMap<String, TrustedDeviceEntry>()
        for ((id, entry) in trustedMap) {
            if (id in FORBIDDEN_KEYS) continue
            cleanTrusted[id] = entry
        }
        return base.copy(
            trustedDevices = cleanTrusted,
            adminDeviceIds = adminIds.toList(),
        )
    }
}
