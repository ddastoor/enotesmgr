package com.ddastoor.enotesmgr.core.update

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import com.ddastoor.enotesmgr.BuildConfig
import com.ddastoor.enotesmgr.core.media.MediaCaptureHelper
import com.ddastoor.enotesmgr.data.model.VaultJson
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.TimeUnit

data class GitHubReleaseInfo(
    val tagName: String,
    val releaseName: String,
    val versionName: String,
    val apkDownloadUrl: String,
    val sha256AssetUrl: String?,
    val changelog: String = "",
)

sealed interface UpdateCheckResult {
    data class UpToDate(
        val currentVersion: String,
        val latestVersion: String,
    ) : UpdateCheckResult

    data class UpdateAvailable(
        val currentVersion: String,
        val release: GitHubReleaseInfo,
    ) : UpdateCheckResult

    data class Error(
        val message: String,
    ) : UpdateCheckResult
}

sealed interface ApkDownloadResult {
    data class Verified(
        val apkFile: File,
        val sha256Hex: String,
        val signingCertSha256Hex: String,
    ) : ApkDownloadResult

    data class Rejected(
        val reason: String,
    ) : ApkDownloadResult
}

/**
 * Pure & OkHttp-backed In-App Signed APK Updater (#1) for eNotesMgr Android.
 *
 * Security invariants:
 * - Fetches ONLY the rolling `android-latest` GitHub Release JSON (zero secrets sent).
 * - Requires BOTH:
 *   1. Exact SHA-256 digest match against `eNotesMgr-release.apk.sha256`
 *   2. Exact APK signing certificate SHA-256 match against the installed release certificate
 *      (pinned fallback: [PINNED_RELEASE_SIGNING_CERT_SHA256]).
 * - Immediately deletes any corrupt, oversized, or mismatched APK before returning.
 */
object AppUpdateChecker {
    const val DEFAULT_API_BASE_URL: String = "https://api.github.com"
    const val RELEASE_TAG_PATH: String = "/repos/ddastoor/enotesmgr/releases/tags/android-latest"
    const val APK_ASSET_NAME: String = "eNotesMgr-release.apk"
    const val SHA256_ASSET_NAME: String = "eNotesMgr-release.apk.sha256"
    const val UPDATE_APK_FILE_NAME: String = "eNotesMgr-update.apk"
    const val PINNED_RELEASE_SIGNING_CERT_SHA256: String =
        "b2e1d604607745927a89dc15c14af7575951b3c6c4d7c97ba55a7873c5fde71f"
    const val MAX_APK_BYTES: Long = 50L * 1024L * 1024L
    private const val MAX_SHA256_TEXT_BYTES: Int = 4 * 1024

    private val SEMVER_RE = Regex("(?:^|[^0-9])v?(\\d+)\\.(\\d+)\\.(\\d+)(?:[^0-9]|$)", RegexOption.IGNORE_CASE)
    private val HEX64_RE = Regex("\\b([0-9a-fA-F]{64})\\b")

    private val defaultHttpClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(45, TimeUnit.SECONDS)
            .followRedirects(true)
            .followSslRedirects(true)
            .build()
    }

    /**
     * Extract a normalized `major.minor.patch` version from strings like
     * `"1.0.15"`, `"v1.0.16"`, or `"eNotesMgr Android v1.0.16"`.
     */
    fun extractSemverVersion(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val match = SEMVER_RE.find(raw.trim()) ?: return null
        val major = match.groupValues[1].toIntOrNull() ?: return null
        val minor = match.groupValues[2].toIntOrNull() ?: return null
        val patch = match.groupValues[3].toIntOrNull() ?: return null
        return "$major.$minor.$patch"
    }

    /**
     * Compare two semantic version strings (`current` vs `candidate`).
     * Returns `< 0` when [candidate] is newer than [current], `0` when equal, `> 0` when [current] is newer.
     */
    fun compareSemver(current: String, candidate: String): Int {
        val cur = parseSemverTuple(current) ?: Triple(0, 0, 0)
        val cand = parseSemverTuple(candidate) ?: Triple(0, 0, 0)
        if (cur.first != cand.first) return cur.first.compareTo(cand.first)
        if (cur.second != cand.second) return cur.second.compareTo(cand.second)
        return cur.third.compareTo(cand.third)
    }

    private fun parseSemverTuple(raw: String?): Triple<Int, Int, Int>? {
        val extracted = extractSemverVersion(raw) ?: return null
        val parts = extracted.split('.')
        if (parts.size != 3) return null
        val a = parts[0].toIntOrNull() ?: return null
        val b = parts[1].toIntOrNull() ?: return null
        val c = parts[2].toIntOrNull() ?: return null
        return Triple(a, b, c)
    }

    /**
     * Parse GitHub Release JSON and locate the `eNotesMgr-release.apk` and
     * `eNotesMgr-release.apk.sha256` assets plus normalized semver version.
     */
    fun parseGitHubReleaseJson(
        jsonStr: String,
        allowLocalhostHttp: Boolean = false,
    ): GitHubReleaseInfo? {
        if (jsonStr.isBlank()) return null
        val obj = runCatching { VaultJson.parseToJsonElement(jsonStr).jsonObject }.getOrNull()
            ?: return null

        val tagName = obj.optString("tag_name").orEmpty().trim()
        val releaseName = obj.optString("name").orEmpty().trim()
        val changelog = obj.optString("body").orEmpty().trim()

        val versionName = extractSemverVersion(releaseName)
            ?: extractSemverVersion(tagName)
            ?: extractSemverVersion(changelog)
            ?: return null

        val assets = obj["assets"] as? JsonArray ?: return null
        var apkUrl: String? = null
        var sha256Url: String? = null

        for (elem in assets) {
            val assetObj = elem as? JsonObject ?: continue
            val name = assetObj.optString("name")?.trim().orEmpty()
            val url = assetObj.optString("browser_download_url")?.trim().orEmpty()
            if (url.isEmpty() || !isAllowedDownloadUrl(url, allowLocalhostHttp)) continue
            when {
                name.equals(APK_ASSET_NAME, ignoreCase = true) -> apkUrl = url
                name.equals(SHA256_ASSET_NAME, ignoreCase = true) -> sha256Url = url
            }
        }

        val resolvedApkUrl = apkUrl ?: return null
        return GitHubReleaseInfo(
            tagName = tagName.ifEmpty { "v$versionName" },
            releaseName = releaseName.ifEmpty { "eNotesMgr Android v$versionName" },
            versionName = versionName,
            apkDownloadUrl = resolvedApkUrl,
            sha256AssetUrl = sha256Url,
            changelog = changelog,
        )
    }

    fun computeSha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val out = StringBuilder(digest.size * 2)
        for (b in digest) {
            val v = b.toInt() and 0xFF
            out.append(HEX_CHARS[v ushr 4])
            out.append(HEX_CHARS[v and 0x0F])
        }
        return out.toString()
    }

    /**
     * Verify [bytes] against a `.sha256` file body (`"<64-hex>  eNotesMgr-release.apk"` or bare `<64-hex>`).
     */
    fun verifySha256Hex(bytes: ByteArray, expectedSha256Text: String): Boolean {
        val expected = extractSha256Hex(expectedSha256Text) ?: return false
        val actual = computeSha256Hex(bytes)
        return constantTimeHexEquals(actual, expected)
    }

    /**
     * Verify that the downloaded APK's signing certificate SHA-256 matches the installed app's
     * expected signing certificate SHA-256 (defaulting to [PINNED_RELEASE_SIGNING_CERT_SHA256]).
     */
    fun verifyApkSigningCertMatches(
        apkCertSha256Hex: String,
        expectedInstalledCertSha256Hex: String = PINNED_RELEASE_SIGNING_CERT_SHA256,
    ): Boolean {
        val actualNorm = normalizeHexSha256(apkCertSha256Hex) ?: return false
        val expectedNorm = normalizeHexSha256(expectedInstalledCertSha256Hex) ?: return false
        return constantTimeHexEquals(actualNorm, expectedNorm)
    }

    /**
     * Resolve the expected release signing certificate SHA-256 for this installation:
     * reads the currently installed package's signing certificate on API 28+ for release builds,
     * falling back to [PINNED_RELEASE_SIGNING_CERT_SHA256].
     */
    fun resolveExpectedSigningCertSha256(context: Context): String {
        if (BuildConfig.DEBUG) {
            return PINNED_RELEASE_SIGNING_CERT_SHA256
        }
        return getInstalledSigningCertSha256(context) ?: PINNED_RELEASE_SIGNING_CERT_SHA256
    }

    /**
     * Read the SHA-256 fingerprint of the currently installed APK's signing certificate on API 28+.
     */
    fun getInstalledSigningCertSha256(context: Context): String? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return null
        val pm = context.packageManager ?: return null
        val info: PackageInfo = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(
                    context.packageName,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()),
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            }
        }.getOrNull() ?: return null
        return extractSigningCertSha256FromPackageInfo(info)
    }

    /**
     * Inspect an APK archive on disk using [PackageManager.getPackageArchiveInfo] (`GET_SIGNING_CERTIFICATES`)
     * and return its signing certificate SHA-256 hex digest.
     */
    fun extractApkArchiveSigningCertSha256(context: Context, apkFile: File): String? {
        if (!apkFile.isFile || apkFile.length() <= 0L) return null
        val pm = context.packageManager ?: return null
        val info: PackageInfo = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(
                    apkFile.absolutePath,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()),
                )
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                @Suppress("DEPRECATION")
                pm.getPackageArchiveInfo(apkFile.absolutePath, PackageManager.GET_SIGNING_CERTIFICATES)
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageArchiveInfo(apkFile.absolutePath, PackageManager.GET_SIGNATURES)
            }
        }.getOrNull() ?: return null
        return extractSigningCertSha256FromPackageInfo(info)
    }

    private fun extractSigningCertSha256FromPackageInfo(info: PackageInfo): String? {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val signingInfo = info.signingInfo
            val signatures = when {
                signingInfo == null -> null
                signingInfo.hasMultipleSigners() -> signingInfo.apkContentsSigners
                else -> signingInfo.signingCertificateHistory
            }
            val firstBytes = signatures?.firstOrNull()?.toByteArray()
            if (firstBytes != null && firstBytes.isNotEmpty()) {
                return computeSha256Hex(firstBytes)
            }
        }
        @Suppress("DEPRECATION")
        val legacyBytes = info.signatures?.firstOrNull()?.toByteArray()
        return if (legacyBytes != null && legacyBytes.isNotEmpty()) {
            computeSha256Hex(legacyBytes)
        } else {
            null
        }
    }

    /**
     * Query GitHub Releases (`android-latest`) and compare against [currentVersion].
     * Injectable [apiBaseUrl] & [client] allow deterministic `MockWebServer` tests.
     */
    fun checkForUpdate(
        apiBaseUrl: String = DEFAULT_API_BASE_URL,
        currentVersion: String = BuildConfig.VERSION_NAME,
        client: OkHttpClient = defaultHttpClient,
        allowLocalhostHttp: Boolean = false,
    ): UpdateCheckResult {
        val cleanBase = apiBaseUrl.trim().trimEnd('/')
        val url = "$cleanBase$RELEASE_TAG_PATH"
        if (!isAllowedDownloadUrl(url, allowLocalhostHttp)) {
            return UpdateCheckResult.Error("Blocked non-HTTPS update endpoint.")
        }
        val req = Request.Builder()
            .url(url)
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "eNotesMgr-Android/$currentVersion")
            .get()
            .build()

        return try {
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) {
                    return UpdateCheckResult.Error("Update server returned HTTP ${resp.code}.")
                }
                val body = resp.body?.string().orEmpty()
                val release = parseGitHubReleaseJson(body, allowLocalhostHttp = allowLocalhostHttp)
                    ?: return UpdateCheckResult.Error("Release metadata is missing APK download details.")
                val normalizedCurrent = extractSemverVersion(currentVersion) ?: currentVersion
                if (compareSemver(normalizedCurrent, release.versionName) < 0) {
                    UpdateCheckResult.UpdateAvailable(
                        currentVersion = normalizedCurrent,
                        release = release,
                    )
                } else {
                    UpdateCheckResult.UpToDate(
                        currentVersion = normalizedCurrent,
                        latestVersion = release.versionName,
                    )
                }
            }
        } catch (e: Exception) {
            UpdateCheckResult.Error(e.message ?: "Unable to check for updates.")
        }
    }

    /**
     * Download the release APK and its `.sha256` digest into [targetDir]/[UPDATE_APK_FILE_NAME],
     * strictly verifying BOTH SHA-256 checksum AND APK signing certificate SHA-256 before returning.
     * Any mismatch or failure immediately deletes the downloaded file.
     */
    fun downloadAndVerifySignedApk(
        apkUrl: String,
        sha256Url: String?,
        targetDir: File,
        expectedCertSha256: String = PINNED_RELEASE_SIGNING_CERT_SHA256,
        apkCertExtractor: (File) -> String?,
        client: OkHttpClient = defaultHttpClient,
        allowLocalhostHttp: Boolean = false,
    ): ApkDownloadResult {
        if (!isAllowedDownloadUrl(apkUrl, allowLocalhostHttp)) {
            return ApkDownloadResult.Rejected("Rejected non-HTTPS APK URL.")
        }
        if (sha256Url.isNullOrBlank() || !isAllowedDownloadUrl(sha256Url, allowLocalhostHttp)) {
            return ApkDownloadResult.Rejected("Release is missing a valid SHA-256 checksum asset.")
        }
        if (!targetDir.exists()) {
            targetDir.mkdirs()
        }
        val destFile = File(targetDir, UPDATE_APK_FILE_NAME)
        if (destFile.exists()) {
            MediaCaptureHelper.secureWipeFile(destFile, deleteAfterWipe = true)
        }

        // 1. Download expected SHA-256 digest text
        val sha256Text = try {
            val shaReq = Request.Builder()
                .url(sha256Url)
                .header("User-Agent", "eNotesMgr-Android/${BuildConfig.VERSION_NAME}")
                .get()
                .build()
            client.newCall(shaReq).execute().use { resp ->
                if (!resp.isSuccessful) {
                    return ApkDownloadResult.Rejected("Could not download SHA-256 checksum (HTTP ${resp.code}).")
                }
                val stream = resp.body?.byteStream()
                    ?: return ApkDownloadResult.Rejected("Empty SHA-256 checksum response.")
                val out = ByteArrayOutputStream()
                val buf = ByteArray(1024)
                var total = 0
                while (true) {
                    val n = stream.read(buf)
                    if (n < 0) break
                    total += n
                    if (total > MAX_SHA256_TEXT_BYTES) {
                        return ApkDownloadResult.Rejected("SHA-256 checksum asset exceeds maximum size.")
                    }
                    out.write(buf, 0, n)
                }
                out.toString(Charsets.UTF_8.name())
            }
        } catch (e: Exception) {
            return ApkDownloadResult.Rejected(e.message ?: "Failed to download SHA-256 checksum.")
        }

        val expectedShaHex = extractSha256Hex(sha256Text)
            ?: return ApkDownloadResult.Rejected("Invalid SHA-256 checksum format in release asset.")

        // 2. Stream APK to ephemeral_apk/eNotesMgr-update.apk while hashing incrementally
        val computedShaHex: String = try {
            val apkReq = Request.Builder()
                .url(apkUrl)
                .header("User-Agent", "eNotesMgr-Android/${BuildConfig.VERSION_NAME}")
                .get()
                .build()
            client.newCall(apkReq).execute().use { resp ->
                if (!resp.isSuccessful) {
                    return ApkDownloadResult.Rejected("Could not download APK (HTTP ${resp.code}).")
                }
                val body = resp.body ?: return ApkDownloadResult.Rejected("Empty APK download response.")
                val declaredLen = body.contentLength()
                if (declaredLen > MAX_APK_BYTES) {
                    return ApkDownloadResult.Rejected("APK exceeds maximum allowed size.")
                }
                val digest = MessageDigest.getInstance("SHA-256")
                var total = 0L
                val buf = ByteArray(16 * 1024)
                FileOutputStream(destFile).use { fos ->
                    body.byteStream().use { input ->
                        while (true) {
                            val n = input.read(buf)
                            if (n < 0) break
                            total += n.toLong()
                            if (total > MAX_APK_BYTES) {
                                throw IllegalStateException("APK exceeds maximum allowed size.")
                            }
                            digest.update(buf, 0, n)
                            fos.write(buf, 0, n)
                        }
                    }
                    fos.flush()
                }
                if (total <= 0L) {
                    throw IllegalStateException("Downloaded APK is empty.")
                }
                bytesToHex(digest.digest())
            }
        } catch (e: Exception) {
            MediaCaptureHelper.secureWipeFile(destFile, deleteAfterWipe = true)
            return ApkDownloadResult.Rejected(e.message ?: "APK download failed.")
        }

        // 3. Verify SHA-256 matches exactly
        if (!constantTimeHexEquals(computedShaHex, expectedShaHex)) {
            MediaCaptureHelper.secureWipeFile(destFile, deleteAfterWipe = true)
            return ApkDownloadResult.Rejected(
                "Security check failed: downloaded APK SHA-256 digest does not match release checksum.",
            )
        }

        // 4. Verify APK signing certificate matches installed / pinned release certificate
        val actualCertSha = runCatching { apkCertExtractor(destFile) }.getOrNull()
        if (actualCertSha.isNullOrBlank() || !verifyApkSigningCertMatches(actualCertSha, expectedCertSha256)) {
            MediaCaptureHelper.secureWipeFile(destFile, deleteAfterWipe = true)
            return ApkDownloadResult.Rejected(
                "Security check failed: downloaded APK signing certificate does not match eNotesMgr release key.",
            )
        }

        return ApkDownloadResult.Verified(
            apkFile = destFile,
            sha256Hex = computedShaHex,
            signingCertSha256Hex = normalizeHexSha256(actualCertSha) ?: actualCertSha.lowercase(Locale.ROOT),
        )
    }

    private fun extractSha256Hex(raw: String): String? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        val match = HEX64_RE.find(trimmed) ?: return null
        return match.groupValues[1].lowercase(Locale.ROOT)
    }

    private fun normalizeHexSha256(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val cleaned = raw.trim().replace(":", "").replace(" ", "").lowercase(Locale.ROOT)
        if (cleaned.length != 64 || !cleaned.all { it in '0'..'9' || it in 'a'..'f' }) {
            return null
        }
        return cleaned
    }

    private fun constantTimeHexEquals(a: String, b: String): Boolean {
        if (a.length != b.length) return false
        var diff = 0
        for (i in a.indices) {
            diff = diff or (a[i].code xor b[i].code)
        }
        return diff == 0
    }

    private fun isAllowedDownloadUrl(rawUrl: String, allowLocalhostHttp: Boolean): Boolean {
        val parsed = rawUrl.toHttpUrlOrNull() ?: return false
        if (parsed.scheme.equals("https", ignoreCase = true)) return true
        if (allowLocalhostHttp && parsed.scheme.equals("http", ignoreCase = true)) {
            val host = parsed.host.lowercase(Locale.ROOT)
            return host == "127.0.0.1" || host == "localhost" || host == "::1"
        }
        return false
    }

    private fun bytesToHex(bytes: ByteArray): String {
        val out = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            out.append(HEX_CHARS[v ushr 4])
            out.append(HEX_CHARS[v and 0x0F])
        }
        return out.toString()
    }

    private fun JsonObject.optString(key: String): String? {
        val prim = this[key] as? JsonPrimitive ?: return null
        return if (prim.isString) prim.content else null
    }

    private val HEX_CHARS = "0123456789abcdef".toCharArray()
}
