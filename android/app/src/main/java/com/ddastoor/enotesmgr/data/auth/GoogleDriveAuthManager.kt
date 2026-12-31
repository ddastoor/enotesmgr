package com.ddastoor.enotesmgr.data.auth

import android.accounts.Account
import android.accounts.AccountManager
import android.app.Activity
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import com.google.android.gms.auth.api.identity.AuthorizationRequest
import com.google.android.gms.auth.api.identity.Identity
import com.google.android.gms.common.api.ApiException
import com.google.android.gms.common.api.CommonStatusCodes
import com.google.android.gms.common.api.Scope
import java.security.MessageDigest
import java.util.Locale
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume

sealed interface AuthResult {
    data class Authorized(val accessToken: String) : AuthResult
    data class NeedsResolution(val pendingIntent: PendingIntent) : AuthResult
    data class Failed(val message: String, val statusCode: Int? = null) : AuthResult
}

sealed interface AuthResolutionResult {
    data class Authorized(val accessToken: String) : AuthResolutionResult
    data object Cancelled : AuthResolutionResult
    data class Failed(val statusCode: Int?, val message: String) : AuthResolutionResult
}

/**
 * Handles Google Drive appDataFolder OAuth authorization via Play Services Identity AuthorizationClient.
 * Tokens returned by this manager are kept strictly in memory by callers and are never persisted on disk.
 */
class GoogleDriveAuthManager {

    internal fun buildAuthorizationRequest(account: Account? = null): AuthorizationRequest {
        val builder = AuthorizationRequest.builder()
            .setRequestedScopes(listOf(Scope(DRIVE_SCOPE)))
        if (account != null) {
            builder.setAccount(account)
        }
        return builder.build()
    }

    suspend fun authorize(context: Context, account: Account? = null): AuthResult {
        val request = buildAuthorizationRequest(account)

        return suspendCancellableCoroutine { continuation ->
            try {
                Identity.getAuthorizationClient(context)
                    .authorize(request)
                    .addOnSuccessListener { result ->
                        if (!continuation.isActive) return@addOnSuccessListener
                        val outcome = when {
                            result.hasResolution() -> {
                                val pendingIntent = result.pendingIntent
                                if (pendingIntent != null) {
                                    AuthResult.NeedsResolution(pendingIntent)
                                } else {
                                    AuthResult.Failed("Google authorization requires consent, but no PendingIntent was returned.")
                                }
                            }
                            !result.accessToken.isNullOrBlank() -> {
                                AuthResult.Authorized(result.accessToken!!)
                            }
                            else -> {
                                AuthResult.Failed("Google authorization returned no access token.")
                            }
                        }
                        continuation.resume(outcome)
                    }
                    .addOnFailureListener { error ->
                        if (!continuation.isActive) return@addOnFailureListener
                        val outcome = if (error is ApiException) {
                            when (
                                val classified = classifyApiException(
                                    statusCode = error.statusCode,
                                    statusMessage = error.status.statusMessage,
                                    fallbackMessage = error.localizedMessage ?: error.message,
                                )
                            ) {
                                AuthResolutionResult.Cancelled -> AuthResult.Failed(
                                    message = "Google Drive authorization was canceled.",
                                    statusCode = CommonStatusCodes.CANCELED,
                                )
                                is AuthResolutionResult.Failed -> AuthResult.Failed(
                                    message = classified.message,
                                    statusCode = classified.statusCode,
                                )
                                is AuthResolutionResult.Authorized -> AuthResult.Authorized(classified.accessToken)
                            }
                        } else {
                            AuthResult.Failed(
                                message = error.localizedMessage ?: error.message ?: "Google Drive authorization failed.",
                                statusCode = null,
                            )
                        }
                        continuation.resume(outcome)
                    }
                    .addOnCanceledListener {
                        if (!continuation.isActive) return@addOnCanceledListener
                        continuation.resume(
                            AuthResult.Failed(
                                message = "Google Drive authorization was canceled.",
                                statusCode = CommonStatusCodes.CANCELED,
                            ),
                        )
                    }
            } catch (t: Throwable) {
                if (continuation.isActive) {
                    val apiError = t as? ApiException
                    if (apiError != null) {
                        val classified = classifyApiException(
                            statusCode = apiError.statusCode,
                            statusMessage = apiError.status.statusMessage,
                            fallbackMessage = apiError.localizedMessage ?: apiError.message,
                        )
                        val failed = classified as? AuthResolutionResult.Failed
                        continuation.resume(
                            AuthResult.Failed(
                                message = failed?.message ?: "Google Drive authorization was canceled.",
                                statusCode = apiError.statusCode,
                            ),
                        )
                    } else {
                        continuation.resume(
                            AuthResult.Failed(
                                message = t.localizedMessage ?: t.message ?: "Unable to start Google Drive authorization.",
                                statusCode = null,
                            ),
                        )
                    }
                }
            }
        }
    }

    /**
     * Attempts a silent token refresh suitable for HTTP 401 retry handlers.
     * Returns the fresh access token if immediately authorized, or null if user consent/resolution is required.
     */
    suspend fun silentRefreshAccessToken(context: Context, account: Account? = null): String? {
        return when (val result = authorize(context, account)) {
            is AuthResult.Authorized -> result.accessToken
            is AuthResult.NeedsResolution,
            is AuthResult.Failed,
            -> null
        }
    }

    /**
     * Parses the [Activity] resolution callback from Google Play Services [Identity.getAuthorizationClient],
     * preserving the real [ApiException.statusCode] and status message instead of swallowing them.
     *
     * Always inspects [data] when non-null (even when [resultCode] is [Activity.RESULT_CANCELED]),
     * because Play Services frequently attaches error statuses (e.g. `10` DEVELOPER_ERROR or
     * `28444` Developer Console misconfiguration) to canceled resolution intents.
     */
    fun parseResolutionResult(
        context: Context,
        resultCode: Int,
        data: Intent?,
    ): AuthResolutionResult {
        if (data == null) {
            return if (resultCode == Activity.RESULT_CANCELED) {
                AuthResolutionResult.Cancelled
            } else {
                AuthResolutionResult.Failed(
                    statusCode = null,
                    message = "Google Drive authorization returned no result data (resultCode=$resultCode).",
                )
            }
        }

        return try {
            val authResult = Identity.getAuthorizationClient(context)
                .getAuthorizationResultFromIntent(data)
            val token = authResult.accessToken?.takeIf { it.isNotBlank() }
            when {
                token != null -> AuthResolutionResult.Authorized(token)
                resultCode == Activity.RESULT_CANCELED -> AuthResolutionResult.Cancelled
                else -> AuthResolutionResult.Failed(
                    statusCode = null,
                    message = "Google Drive authorization returned no access token (resultCode=$resultCode).",
                )
            }
        } catch (apiError: ApiException) {
            classifyApiException(
                statusCode = apiError.statusCode,
                statusMessage = apiError.status.statusMessage,
                fallbackMessage = apiError.localizedMessage ?: apiError.message,
            )
        } catch (t: Throwable) {
            AuthResolutionResult.Failed(
                statusCode = null,
                message = t.localizedMessage ?: t.message
                    ?: "Google Drive authorization resolution failed (resultCode=$resultCode).",
            )
        }
    }

    fun parseResolutionIntent(context: Context, data: Intent?): String? {
        if (data == null) return null
        return when (val parsed = parseResolutionResult(context, Activity.RESULT_OK, data)) {
            is AuthResolutionResult.Authorized -> parsed.accessToken
            AuthResolutionResult.Cancelled,
            is AuthResolutionResult.Failed,
            -> null
        }
    }

    fun createChooseGoogleAccountIntent(selectedEmail: String? = null): Intent =
        Companion.createChooseGoogleAccountIntent(selectedEmail)

    fun parseChosenAccountResult(resultCode: Int, data: Intent?): Account? =
        Companion.parseChosenAccountResult(resultCode, data)

    /**
     * Reads the running APK's signing certificate SHA-1 fingerprint formatted as uppercase
     * colon-separated hex (e.g. `AA:BB:...`), or `null` safely if unavailable.
     */
    fun getSigningCertSha1(context: Context): String? = Companion.getSigningCertSha1(context)

    companion object {
        const val GOOGLE_ACCOUNT_TYPE: String = "com.google"
        const val DRIVE_SCOPE: String = "https://www.googleapis.com/auth/drive.appdata"
        const val ROOT_PARENT: String = "appDataFolder"
        const val DRIVE_SPACES: String = "appDataFolder"

        const val STATUS_DEVELOPER_CONSOLE_MISCONFIGURED: Int = 28444

        /**
         * Creates a non-deprecated API 23+ system Google Account picker Intent (zero `GET_ACCOUNTS`
         * permission needed) that lists signed-in Google accounts AND includes Android's "+ Add account".
         */
        fun createChooseGoogleAccountIntent(selectedEmail: String? = null): Intent {
            val selectedAccount = selectedEmail?.trim()?.takeIf { it.isNotEmpty() }?.let {
                Account(it, GOOGLE_ACCOUNT_TYPE)
            }
            return AccountManager.newChooseAccountIntent(
                selectedAccount,
                null,
                arrayOf(GOOGLE_ACCOUNT_TYPE),
                "Choose or add a Google account for eNotesMgr",
                null,
                null,
                null,
            )
        }

        /**
         * Parses the result from [createChooseGoogleAccountIntent], returning the chosen Google
         * [Account] or `null` if cancelled or missing account details.
         */
        fun parseChosenAccountResult(resultCode: Int, data: Intent?): Account? {
            if (resultCode != Activity.RESULT_OK || data == null) return null
            val accountName = data.getStringExtra(AccountManager.KEY_ACCOUNT_NAME)
                ?.trim()
                ?.takeIf { it.isNotEmpty() }
                ?: return null
            val rawAccountType = data.getStringExtra(AccountManager.KEY_ACCOUNT_TYPE)?.trim()
            if (!rawAccountType.isNullOrEmpty() && rawAccountType != GOOGLE_ACCOUNT_TYPE) {
                return null
            }
            return Account(accountName, GOOGLE_ACCOUNT_TYPE)
        }

        /**
         * Reads the running app's active APK signing certificate via [PackageManager]
         * (`GET_SIGNING_CERTIFICATES` on API 28+, fallback `GET_SIGNATURES` on API 26–27) and
         * returns its uppercase colon-separated SHA-1 fingerprint (e.g. `AA:BB:...`), returning
         * `null` safely on any error.
         */
        @Suppress("DEPRECATION")
        fun getSigningCertSha1(context: Context): String? {
            return runCatching {
                val pm = context.packageManager ?: return@runCatching null
                val packageName = context.packageName?.takeIf { it.isNotBlank() } ?: return@runCatching null
                val certBytes: ByteArray? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        pm.getPackageInfo(
                            packageName,
                            PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()),
                        )
                    } else {
                        pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                    }
                    val signingInfo = pkgInfo.signingInfo
                    val signer = signingInfo?.apkContentsSigners?.firstOrNull()
                        ?: signingInfo?.signingCertificateHistory?.lastOrNull()
                    signer?.toByteArray()
                } else {
                    val pkgInfo = pm.getPackageInfo(packageName, PackageManager.GET_SIGNATURES)
                    pkgInfo.signatures?.firstOrNull()?.toByteArray()
                }
                certBytes?.let { formatSha1Fingerprint(it) }
            }.getOrNull()
        }

        internal fun formatSha1Fingerprint(certBytes: ByteArray): String? {
            if (certBytes.isEmpty()) return null
            val digest = MessageDigest.getInstance("SHA-1").digest(certBytes)
            return digest.joinToString(separator = ":") { byte ->
                "%02X".format(Locale.US, byte.toInt() and 0xFF)
            }
        }

        internal fun classifyApiException(
            statusCode: Int,
            statusMessage: String?,
            fallbackMessage: String? = null,
        ): AuthResolutionResult {
            val cleanStatusMessage = statusMessage?.trim()?.takeIf { it.isNotEmpty() }
            if (statusCode == CommonStatusCodes.CANCELED &&
                (
                    cleanStatusMessage == null ||
                        cleanStatusMessage.equals("CANCELED", ignoreCase = true) ||
                        cleanStatusMessage.equals("CANCELLED", ignoreCase = true)
                    )
            ) {
                return AuthResolutionResult.Cancelled
            }

            val statusName = when (statusCode) {
                STATUS_DEVELOPER_CONSOLE_MISCONFIGURED -> "DEVELOPER_CONSOLE_NOT_SET_UP"
                else -> runCatching { CommonStatusCodes.getStatusCodeString(statusCode) }
                    .getOrNull()
                    ?.takeIf { it.isNotBlank() && !it.startsWith("unknown status code", ignoreCase = true) }
            }
            val detail = cleanStatusMessage
                ?: fallbackMessage?.trim()?.takeIf { it.isNotEmpty() }
                ?: statusName
                ?: "Google Drive authorization failed"

            val formatted = buildString {
                append("Google Play Services status ")
                append(statusCode)
                if (!statusName.isNullOrBlank() && !detail.contains(statusName, ignoreCase = true)) {
                    append(" (")
                    append(statusName)
                    append(")")
                }
                append(": ")
                append(detail)
            }
            return AuthResolutionResult.Failed(statusCode = statusCode, message = formatted)
        }
    }
}
