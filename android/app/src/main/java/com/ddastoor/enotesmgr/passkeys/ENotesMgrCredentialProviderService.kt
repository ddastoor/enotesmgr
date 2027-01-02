package com.ddastoor.enotesmgr.passkeys

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.Build
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnsupportedException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnsupportedException
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import com.ddastoor.enotesmgr.AppContainer
import com.ddastoor.enotesmgr.ENotesMgrApp
import com.ddastoor.enotesmgr.R
import com.ddastoor.enotesmgr.core.passkeys.SafePasskeySummary
import com.ddastoor.enotesmgr.core.passkeys.WebAuthnCryptoEngine
import com.ddastoor.enotesmgr.security.IntegrityChecker
import java.time.Instant

/**
 * Native Android 14+ (API 34+) [CredentialProviderService] exposing eNotesMgr encrypted Passkeys
 * (`Config/passkeys.json` + Room `passkeys_cache`) to Android Credential Manager (#15).
 *
 * Security invariants:
 * - Zero-knowledge while locked: never reveals passkey existence, RP IDs, or usernames when locked;
 *   exposes only a generic `AuthenticationAction` ("Unlock eNotesMgr to use passkeys").
 * - When already unlocked in RAM, reads strictly non-secret [SafePasskeySummary] items from
 *   [com.ddastoor.enotesmgr.core.passkeys.PasskeySessionBridge] (ZERO `privateKeyPkcs8`!).
 * - Unconditional fast tamper check blocks execution on active Frida/Xposed/Debugger tampering.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class ENotesMgrCredentialProviderService : CredentialProviderService() {

    private fun resolveContainer(): AppContainer? =
        (application as? ENotesMgrApp)?.container

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        if (cancellationSignal.isCanceled) {
            callback.onResult(BeginCreateCredentialResponse())
            return
        }

        if (IntegrityChecker.assessHardTamperFast(this).hardBlockFindings.isNotEmpty()) {
            callback.onError(CreateCredentialUnsupportedException("Blocked for device security."))
            return
        }

        if (request !is BeginCreatePublicKeyCredentialRequest) {
            callback.onError(CreateCredentialUnsupportedException("Only passkey credentials are supported."))
            return
        }

        val requestJson = request.requestJson
        if (requestJson.isBlank()) {
            callback.onError(CreateCredentialUnsupportedException("Empty passkey creation request."))
            return
        }

        val parsed = runCatching { WebAuthnCryptoEngine.parseCreateRequestJson(requestJson) }.getOrNull()
        if (parsed == null) {
            callback.onError(CreateCredentialUnsupportedException("Malformed passkey creation request."))
            return
        }

        val createIntent = Intent(this, PasskeyAuthActivity::class.java).apply {
            action = PasskeyAuthActivity.ACTION_CREATE_PASSKEY
            putExtra(PasskeyAuthActivity.EXTRA_FLOW, PasskeyAuthActivity.FLOW_CREATE)
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            REQ_CODE_CREATE_PASSKEY,
            createIntent,
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

        val accountLabel = "eNotesMgr Vault"
        val description = "Save passkey for ${parsed.rpName.ifBlank { parsed.rpId }} in encrypted vault"
        val createEntry = CreateEntry.Builder(accountLabel, pendingIntent)
            .setDescription(description)
            .setIcon(Icon.createWithResource(this, R.mipmap.ic_launcher))
            .build()

        callback.onResult(BeginCreateCredentialResponse(createEntries = listOf(createEntry)))
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        if (cancellationSignal.isCanceled) {
            callback.onResult(BeginGetCredentialResponse())
            return
        }

        if (IntegrityChecker.assessHardTamperFast(this).hardBlockFindings.isNotEmpty()) {
            callback.onError(GetCredentialUnsupportedException("Blocked for device security."))
            return
        }

        val publicKeyOptions = request.beginGetCredentialOptions
            .filterIsInstance<BeginGetPublicKeyCredentialOption>()
        if (publicKeyOptions.isEmpty()) {
            callback.onResult(BeginGetCredentialResponse())
            return
        }

        val container = resolveContainer()
        val autofillBridge = container?.autofillSessionBridge
        val passkeyBridge = container?.passkeySessionBridge

        if (autofillBridge != null && autofillBridge.isUnlocked && autofillBridge.isSessionExpired()) {
            autofillBridge.clearSession(clearPendingSave = false)
            passkeyBridge?.clearSession()
        }

        val isVaultUnlocked = autofillBridge?.isUnlocked == true

        // Zero-knowledge locked path: return ONLY an opaque AuthenticationAction.
        if (!isVaultUnlocked || passkeyBridge == null || !passkeyBridge.isLoaded) {
            val unlockAction = buildUnlockAuthenticationAction(this)
            callback.onResult(
                BeginGetCredentialResponse(authenticationActions = listOf(unlockAction)),
            )
            return
        }

        val entries = mutableListOf<PublicKeyCredentialEntry>()
        var slot = 0
        for (option in publicKeyOptions) {
            val parsed = runCatching {
                WebAuthnCryptoEngine.parseGetRequestJson(option.requestJson)
            }.getOrNull() ?: continue

            val matched = passkeyBridge.matchingSummaries(
                requestedRpId = parsed.rpId,
                allowCredentialIds = parsed.allowCredentialIds,
            )
            for (summary in matched) {
                entries.add(buildPublicKeyCredentialEntry(this, option, summary, slot++))
            }
        }

        if (entries.isNotEmpty()) {
            callback.onResult(BeginGetCredentialResponse(credentialEntries = entries))
        } else {
            // Fallback unlock/refresh action in case newer passkeys exist on Drive or cache.
            val unlockAction = buildUnlockAuthenticationAction(this)
            callback.onResult(
                BeginGetCredentialResponse(authenticationActions = listOf(unlockAction)),
            )
        }
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        callback.onResult(null)
    }

    companion object {
        private const val REQ_CODE_CREATE_PASSKEY: Int = 3100
        private const val REQ_CODE_UNLOCK_GET: Int = 3101
        private const val REQ_CODE_GET_ENTRY_BASE: Int = 3200

        internal fun buildUnlockAuthenticationAction(context: Context): AuthenticationAction {
            val unlockIntent = Intent(context, PasskeyAuthActivity::class.java).apply {
                action = PasskeyAuthActivity.ACTION_UNLOCK_GET_PASSKEY
                putExtra(PasskeyAuthActivity.EXTRA_FLOW, PasskeyAuthActivity.FLOW_UNLOCK_GET)
            }
            val pendingIntent = PendingIntent.getActivity(
                context,
                REQ_CODE_UNLOCK_GET,
                unlockIntent,
                PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            return AuthenticationAction(
                title = "Unlock eNotesMgr to use passkeys",
                pendingIntent = pendingIntent,
            )
        }

        @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
        internal fun buildPublicKeyCredentialEntry(
            context: Context,
            option: BeginGetPublicKeyCredentialOption,
            summary: SafePasskeySummary,
            slotIndex: Int,
        ): PublicKeyCredentialEntry {
            val getIntent = Intent(context, PasskeyAuthActivity::class.java).apply {
                action = "${PasskeyAuthActivity.ACTION_GET_PASSKEY}_$slotIndex"
                putExtra(PasskeyAuthActivity.EXTRA_FLOW, PasskeyAuthActivity.FLOW_GET)
                putExtra(PasskeyAuthActivity.EXTRA_CREDENTIAL_ID, summary.credentialId)
            }
            val pendingIntent = PendingIntent.getActivity(
                context,
                REQ_CODE_GET_ENTRY_BASE + slotIndex,
                getIntent,
                PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            val username = summary.userName.ifBlank { summary.rpId }
            val builder = PublicKeyCredentialEntry.Builder(
                context = context,
                username = username,
                pendingIntent = pendingIntent,
                beginGetPublicKeyCredentialOption = option,
            )
                .setIcon(Icon.createWithResource(context, R.mipmap.ic_launcher))

            if (summary.userDisplayName.isNotBlank() && summary.userDisplayName != username) {
                builder.setDisplayName(summary.userDisplayName)
            }
            runCatching { Instant.parse(summary.lastUsedAt) }.getOrNull()?.let { instant ->
                builder.setLastUsedTime(instant)
            }
            return builder.build()
        }
    }
}
