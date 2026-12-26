package com.ddastoor.enotesmgr.data.auth

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import com.google.android.gms.auth.api.identity.AuthorizationRequest
import com.google.android.gms.auth.api.identity.Identity
import com.google.android.gms.common.api.Scope
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume

sealed interface AuthResult {
    data class Authorized(val accessToken: String) : AuthResult
    data class NeedsResolution(val pendingIntent: PendingIntent) : AuthResult
    data class Failed(val message: String) : AuthResult
}

/**
 * Handles Google Drive appDataFolder OAuth authorization via Play Services Identity AuthorizationClient.
 * Tokens returned by this manager are kept strictly in memory by callers and are never persisted on disk.
 */
class GoogleDriveAuthManager {

    suspend fun authorize(context: Context): AuthResult {
        val request = AuthorizationRequest.builder()
            .setRequestedScopes(listOf(Scope(DRIVE_SCOPE)))
            .build()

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
                        continuation.resume(
                            AuthResult.Failed(
                                error.localizedMessage ?: error.message ?: "Google Drive authorization failed.",
                            ),
                        )
                    }
                    .addOnCanceledListener {
                        if (!continuation.isActive) return@addOnCanceledListener
                        continuation.resume(AuthResult.Failed("Google Drive authorization was canceled."))
                    }
            } catch (t: Throwable) {
                if (continuation.isActive) {
                    continuation.resume(
                        AuthResult.Failed(
                            t.localizedMessage ?: t.message ?: "Unable to start Google Drive authorization.",
                        ),
                    )
                }
            }
        }
    }

    /**
     * Attempts a silent token refresh suitable for HTTP 401 retry handlers.
     * Returns the fresh access token if immediately authorized, or null if user consent/resolution is required.
     */
    suspend fun silentRefreshAccessToken(context: Context): String? {
        return when (val result = authorize(context)) {
            is AuthResult.Authorized -> result.accessToken
            is AuthResult.NeedsResolution,
            is AuthResult.Failed,
            -> null
        }
    }

    fun parseResolutionIntent(context: Context, data: Intent?): String? {
        if (data == null) return null
        return runCatching {
            Identity.getAuthorizationClient(context)
                .getAuthorizationResultFromIntent(data)
                .accessToken
                ?.takeIf { it.isNotBlank() }
        }.getOrNull()
    }

    companion object {
        const val DRIVE_SCOPE: String = "https://www.googleapis.com/auth/drive.appdata"
        const val ROOT_PARENT: String = "appDataFolder"
        const val DRIVE_SPACES: String = "appDataFolder"
    }
}
