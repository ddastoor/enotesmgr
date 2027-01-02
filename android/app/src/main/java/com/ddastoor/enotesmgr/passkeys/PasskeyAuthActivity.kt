package com.ddastoor.enotesmgr.passkeys

import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.View
import androidx.activity.compose.setContent
import androidx.annotation.RequiresApi
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.exceptions.NoCredentialException
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PendingIntentHandler
import androidx.credentials.provider.ProviderCreateCredentialRequest
import androidx.credentials.provider.ProviderGetCredentialRequest
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import com.ddastoor.enotesmgr.AppContainer
import com.ddastoor.enotesmgr.ENotesMgrApp
import com.ddastoor.enotesmgr.MainActivity
import com.ddastoor.enotesmgr.autofill.AutofillUnlockPlan
import com.ddastoor.enotesmgr.autofill.AutofillUnlockPolicy
import com.ddastoor.enotesmgr.core.lockout.LockoutManager
import com.ddastoor.enotesmgr.core.lockout.LockoutRecord
import com.ddastoor.enotesmgr.core.passkeys.PasskeyPolicy
import com.ddastoor.enotesmgr.core.passkeys.SafePasskeySummary
import com.ddastoor.enotesmgr.core.passkeys.WebAuthnCryptoEngine
import com.ddastoor.enotesmgr.core.totp.TotpEngine
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import com.ddastoor.enotesmgr.data.model.ConfigJson
import com.ddastoor.enotesmgr.data.model.LocalSecurityPrefs
import com.ddastoor.enotesmgr.data.model.SettingsJson
import com.ddastoor.enotesmgr.data.model.TotpConfig
import com.ddastoor.enotesmgr.data.model.TrustedDeviceMeta
import com.ddastoor.enotesmgr.data.model.VaultJson
import com.ddastoor.enotesmgr.data.model.VaultUnlockMode
import com.ddastoor.enotesmgr.security.BiometricAuthHelper
import com.ddastoor.enotesmgr.security.BiometricResult
import com.ddastoor.enotesmgr.security.IntegrityChecker
import com.ddastoor.enotesmgr.ui.components.IncognitoKeyboardHost
import com.ddastoor.enotesmgr.ui.components.SecureOutlinedTextField
import com.ddastoor.enotesmgr.ui.theme.ENotesMgrTheme
import com.ddastoor.enotesmgr.ui.theme.LocalENotesExtendedColors
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.util.Arrays
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher

internal enum class PasskeyAuthStage {
    LOADING,
    TAMPER_BLOCKED,
    NO_TRUSTED_VAULT,
    UNLOCK,
    TOTP_VERIFY,
    PICKER,
}

@Stable
internal class PasskeyAuthHolder {
    var stage by mutableStateOf(PasskeyAuthStage.LOADING)
    var actionTitle by mutableStateOf("eNotesMgr Passkeys")
    var targetRpLabel by mutableStateOf("")
    var accountEmail by mutableStateOf("")
    var isDarkTheme by mutableStateOf(false)
    var unlockPlan by mutableStateOf(AutofillUnlockPolicy.defaultPlan())
    var masterPassword by mutableStateOf("")
    var masterVisible by mutableStateOf(false)
    var totpCode by mutableStateOf("")
    var isBusy by mutableStateOf(false)
    var errorMessage by mutableStateOf<String?>(null)
    var candidateSummaries by mutableStateOf<List<SafePasskeySummary>>(emptyList())
}

/**
 * Hardened authentication & WebAuthn signing Activity launched by [ENotesMgrCredentialProviderService].
 *
 * Security invariants:
 * - Enforces [AutofillUnlockPolicy] across all 3 [VaultUnlockMode] states
 *   (`MASTER_PASSWORD_ONLY`, `BIOMETRICS`, `MASTER_AND_BIOMETRICS`), plus Panic/Duress wipe,
 *   brute-force lockout cooldowns, and vault TOTP 2FA.
 * - `FLAG_SECURE`, `excludeFromRecents`, `setHideOverlayWindows(true)`, tapjacking filter,
 *   and unconditional active-tampering hard-block.
 * - ZERO-SECRET INVARIANT: `privateKeyPkcs8` never enters Compose state or logs; transient
 *   `filePassword` char arrays are wiped immediately in `finally` and `onDestroy()`.
 */
class PasskeyAuthActivity : FragmentActivity() {

    private val container: AppContainer
        get() = (application as ENotesMgrApp).container

    private val holder = PasskeyAuthHolder()

    private var flowType: String = FLOW_GET
    private var requestedCredentialId: String? = null
    private var createProviderRequest: ProviderCreateCredentialRequest? = null
    private var getProviderRequest: ProviderGetCredentialRequest? = null
    private var beginGetRequest: BeginGetCredentialRequest? = null

    private var activeAccountKey: String = LocalVaultRepository.PRIMARY_ACCOUNT_KEY
    private var trustedMeta: TrustedDeviceMeta? = null
    private var lockoutRecord: LockoutRecord = LockoutManager.createEmptyLockoutRecord()
    private var pendingTotpConfig: TotpConfig? = null
    private var pendingFilePasswordChars: CharArray? = null
    private var pendingPickerFilePasswordChars: CharArray? = null
    private val biometricPromptInFlight = AtomicBoolean(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        container.ensureScreenProtectionStarted()
        container.screenProtectionMonitor.applyWindowFlagSecure(
            window,
            container.screenProtectionMonitor.state.value,
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            window.setHideOverlayWindows(true)
        }
        window.decorView.rootView.filterTouchesWhenObscured = true
        window.decorView.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS

        lifecycleScope.launch {
            container.screenProtectionMonitor.state.collect { protectionState ->
                container.screenProtectionMonitor.applyWindowFlagSecure(window, protectionState)
            }
        }

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            finishWithCancellation("Android 14+ is required for system passkeys.")
            return
        }

        if (!parseIncomingCredentialRequest()) {
            finishWithError("Invalid passkey request.")
            return
        }

        setContent {
            ENotesMgrTheme(darkTheme = holder.isDarkTheme) {
                IncognitoKeyboardHost {
                    PasskeyAuthScreen(
                        holder = holder,
                        onCancel = { finishWithCancellation("User cancelled passkey operation.") },
                        onOpenMainApp = {
                            runCatching {
                                startActivity(
                                    Intent(this@PasskeyAuthActivity, MainActivity::class.java).apply {
                                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                                    },
                                )
                            }
                            finishWithCancellation("Open eNotesMgr to set up a trusted vault.")
                        },
                        onBiometricUnlock = { launchBiometricPrompt() },
                        onMasterUnlock = { submitMasterPasswordUnlock() },
                        onVerifyTotp = { submitTotpVerification() },
                        onSelectPasskey = { summary -> executeSelectedPasskeyAssertion(summary) },
                    )
                }
            }
        }

        bootstrapSession()
    }

    override fun onStart() {
        super.onStart()
        container.screenProtectionMonitor.attachActivity(this)
    }

    override fun onStop() {
        container.screenProtectionMonitor.detachActivity(this)
        super.onStop()
    }

    override fun onDestroy() {
        clearAllTransientSecrets()
        super.onDestroy()
    }

    private fun parseIncomingCredentialRequest(): Boolean {
        flowType = intent.getStringExtra(EXTRA_FLOW).orEmpty()
        requestedCredentialId = intent.getStringExtra(EXTRA_CREDENTIAL_ID)?.takeIf { it.isNotBlank() }

        createProviderRequest = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
        if (createProviderRequest != null) {
            flowType = FLOW_CREATE
            val pkReq = createProviderRequest?.callingRequest as? CreatePublicKeyCredentialRequest
                ?: return false
            val parsed = runCatching { WebAuthnCryptoEngine.parseCreateRequestJson(pkReq.requestJson) }
                .getOrNull() ?: return false
            holder.actionTitle = "Create Passkey"
            holder.targetRpLabel = parsed.rpName.ifBlank { parsed.rpId }
            return true
        }

        getProviderRequest = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
        if (getProviderRequest != null) {
            flowType = FLOW_GET
            val pkOpt = getProviderRequest?.credentialOptions
                ?.filterIsInstance<GetPublicKeyCredentialOption>()
                ?.firstOrNull() ?: return false
            val parsed = runCatching { WebAuthnCryptoEngine.parseGetRequestJson(pkOpt.requestJson) }
                .getOrNull() ?: return false
            holder.actionTitle = "Sign In with Passkey"
            holder.targetRpLabel = parsed.rpId
            return true
        }

        beginGetRequest = PendingIntentHandler.retrieveBeginGetCredentialRequest(intent)
        if (beginGetRequest != null) {
            flowType = FLOW_UNLOCK_GET
            val pkOpt = beginGetRequest?.beginGetCredentialOptions
                ?.filterIsInstance<BeginGetPublicKeyCredentialOption>()
                ?.firstOrNull() ?: return false
            val parsed = runCatching { WebAuthnCryptoEngine.parseGetRequestJson(pkOpt.requestJson) }
                .getOrNull() ?: return false
            holder.actionTitle = "Unlock Passkeys"
            holder.targetRpLabel = parsed.rpId
            return true
        }

        return false
    }

    private fun bootstrapSession() {
        lifecycleScope.launch {
            val localPrefs = withContext(Dispatchers.IO) {
                runCatching { container.localVaultRepository.getLocalSecurityPrefs() }
                    .getOrDefault(LocalSecurityPrefs())
            }
            container.screenProtectionMonitor.setBlockScreenshots(localPrefs.blockScreenshots)

            val assessment = withContext(Dispatchers.Default) {
                IntegrityChecker.assessGraduated(
                    context = this@PasskeyAuthActivity,
                    hardBlockRootAndUsb = localPrefs.blockOnRootTamper,
                )
            }
            if (assessment.isHardBlocked) {
                holder.errorMessage = assessment.summary
                    ?: "eNotesMgr Passkeys are blocked on this device for security."
                holder.stage = PasskeyAuthStage.TAMPER_BLOCKED
                return@launch
            }

            val loaded = withContext(Dispatchers.IO) {
                val acct = runCatching { container.localVaultRepository.getActiveAccountKey() }
                    .getOrNull()
                    ?.takeIf { it.isNotBlank() }
                    ?: LocalVaultRepository.PRIMARY_ACCOUNT_KEY
                val primaryMeta = runCatching { container.localVaultRepository.getTrustedDeviceMeta(acct) }
                    .getOrNull()
                    ?.takeIf { it.configCipher.isNotBlank() && !LocalVaultRepository.isTrustedVaultExpired(it) }
                if (primaryMeta != null) {
                    acct to primaryMeta
                } else {
                    val accounts = runCatching { container.localVaultRepository.listTrustedAccounts() }
                        .getOrDefault(emptyList())
                    accounts.firstNotNullOfOrNull { summary ->
                        val m = runCatching {
                            container.localVaultRepository.getTrustedDeviceMeta(summary.accountKey)
                        }.getOrNull()
                            ?.takeIf { it.configCipher.isNotBlank() && !LocalVaultRepository.isTrustedVaultExpired(it) }
                        if (m != null) summary.accountKey to m else null
                    }
                }
            }

            if (loaded == null) {
                holder.stage = PasskeyAuthStage.NO_TRUSTED_VAULT
                return@launch
            }

            activeAccountKey = loaded.first
            trustedMeta = loaded.second
            holder.accountEmail = loaded.second.accountEmail

            val (loadedLockout, hasKeystoreKey) = withContext(Dispatchers.IO) {
                val rec = loadLocalLockoutRecord(activeAccountKey)
                val hasKey = runCatching { container.keystoreManager.hasBiometricKey() }.getOrDefault(false)
                rec to hasKey
            }
            lockoutRecord = loadedLockout

            val hasHardwareBio = withContext(Dispatchers.Default) {
                runCatching { BiometricAuthHelper.isStrongBiometricAvailable(this@PasskeyAuthActivity) }
                    .getOrDefault(false)
            }

            val nowMs = System.currentTimeMillis()
            val cooldownMs = LockoutManager.getRemainingCooldownMs(lockoutRecord, nowMs)
            if (lockoutRecord.locked) {
                val copy = LockoutManager.buildPrivacySafeMessage(lockoutRecord, isOnline = false, nowMs = nowMs)
                holder.errorMessage = copy.body
            } else if (cooldownMs > 0L) {
                holder.errorMessage = "Please wait ${(cooldownMs + 999L) / 1000L}s before trying again."
            }

            val hasWrappedBlob = !loaded.second.biometricWrappedFilePassword.isNullOrBlank() &&
                !loaded.second.biometricIv.isNullOrBlank()

            val plan = AutofillUnlockPolicy.resolve(
                configuredMode = localPrefs.unlockMode,
                hasHardwareBiometrics = hasHardwareBio,
                hasWrappedBiometricBlob = hasWrappedBlob,
                hasKeystoreBiometricKey = hasKeystoreKey,
                isLockedOut = lockoutRecord.locked,
                cooldownRemainingMs = cooldownMs,
            )

            holder.unlockPlan = plan
            if (plan.keyInvalidatedFallback) {
                resetBiometricKeyInvalidated(
                    "Biometric key invalidated. Unlock method reset to Master Password Only — enter your Master Password to continue.",
                )
            }
            holder.stage = PasskeyAuthStage.UNLOCK

            if (plan.shouldAutoPromptBiometric) {
                launchBiometricPrompt()
            }
        }
    }

    private suspend fun resetBiometricKeyInvalidated(warning: String) {
        withContext(Dispatchers.IO) {
            runCatching { container.keystoreManager.deleteBiometricKey() }
            runCatching { container.localVaultRepository.clearBiometricWrappedFilePassword(activeAccountKey) }
            val currentPrefs = runCatching { container.localVaultRepository.getLocalSecurityPrefs() }
                .getOrDefault(LocalSecurityPrefs())
            runCatching {
                container.localVaultRepository.saveLocalSecurityPrefs(
                    currentPrefs.withUnlockMode(VaultUnlockMode.MASTER_PASSWORD_ONLY),
                )
            }
        }
        trustedMeta = trustedMeta?.copy(biometricWrappedFilePassword = null, biometricIv = null)
        holder.unlockPlan = AutofillUnlockPolicy.defaultPlan()
        holder.isBusy = false
        holder.errorMessage = warning
    }

    private fun launchBiometricPrompt() {
        val meta = trustedMeta ?: return
        if (holder.unlockPlan.effectiveMode != VaultUnlockMode.BIOMETRICS) return
        if (lockoutRecord.locked) {
            holder.errorMessage = LockoutManager.buildPrivacySafeMessage(lockoutRecord, isOnline = false).body
            return
        }
        val ivB64 = meta.biometricIv ?: return
        val wrappedB64 = meta.biometricWrappedFilePassword ?: return
        if (!biometricPromptInFlight.compareAndSet(false, true)) return

        lifecycleScope.launch {
            try {
                val cipher: Cipher = withContext(Dispatchers.IO) {
                    runCatching {
                        val iv = Base64.getDecoder().decode(ivB64)
                        container.keystoreManager.prepareBiometricDecryptCipher(iv)
                    }.getOrNull()
                } ?: run {
                    resetBiometricKeyInvalidated(
                        "Biometric key invalidated. Unlock method reset to Master Password Only — unlock with your Master Password.",
                    )
                    return@launch
                }

                val result = BiometricAuthHelper.authenticate(
                    activity = this@PasskeyAuthActivity,
                    title = holder.actionTitle,
                    subtitle = "Verify identity for ${holder.targetRpLabel}",
                    negativeText = "Cancel",
                    cipher = cipher,
                )
                when (result) {
                    is BiometricResult.Success -> {
                        holder.isBusy = true
                        holder.errorMessage = null
                        val decryptedChars = withContext(Dispatchers.Default) {
                            runCatching {
                                val wrappedBytes = Base64.getDecoder().decode(wrappedB64)
                                val rawBytes = container.keystoreManager.decryptWithCipher(result.cipher, wrappedBytes)
                                try {
                                    utf8BytesToCharArray(rawBytes)
                                } finally {
                                    Arrays.fill(rawBytes, 0.toByte())
                                }
                            }.getOrNull()
                        }
                        if (decryptedChars == null) {
                            resetBiometricKeyInvalidated(
                                "Could not unwrap biometric key. Unlock method reset to Master Password Only.",
                            )
                        } else {
                            completeVaultAuthAndProceed(decryptedChars, meta)
                        }
                    }

                    BiometricResult.Cancelled -> Unit
                    BiometricResult.KeyInvalidated -> {
                        resetBiometricKeyInvalidated(
                            "Biometric key invalidated. Unlock method reset to Master Password Only — unlock with your Master Password.",
                        )
                    }
                    is BiometricResult.Error -> {
                        holder.errorMessage = result.message
                    }
                }
            } finally {
                biometricPromptInFlight.set(false)
            }
        }
    }

    private fun submitMasterPasswordUnlock() {
        val meta = trustedMeta ?: return
        if (!holder.unlockPlan.showMasterPasswordInput) {
            holder.errorMessage = "Biometrics Only unlock is active. Tap Unlock with Biometrics."
            return
        }
        val input = holder.masterPassword
        if (input.isEmpty() || holder.isBusy) return

        val nowMs = System.currentTimeMillis()
        if (lockoutRecord.locked) {
            holder.errorMessage = LockoutManager.buildPrivacySafeMessage(lockoutRecord, isOnline = false, nowMs = nowMs).body
            return
        }
        val cooldownMs = LockoutManager.getRemainingCooldownMs(lockoutRecord, nowMs)
        if (cooldownMs > 0L) {
            holder.errorMessage = "Please wait ${(cooldownMs + 999L) / 1000L}s before trying again."
            return
        }

        holder.isBusy = true
        holder.errorMessage = null
        val candidateChars = input.toCharArray()
        holder.masterPassword = ""

        lifecycleScope.launch {
            try {
                // 1. Check Panic / Duress Password FIRST -> silent local wipe without disclosure.
                val duressCipher = withContext(Dispatchers.IO) {
                    runCatching { container.localVaultRepository.getDuressCipher(activeAccountKey) }.getOrNull()
                }
                if (!duressCipher.isNullOrBlank()) {
                    val isDuress = withContext(Dispatchers.Default) {
                        LockoutManager.verifyDuressPassword(
                            duressCipher = duressCipher,
                            candidate = candidateChars,
                            crypto = container.cryptoEngine,
                        )
                    }
                    if (isDuress) {
                        withContext(Dispatchers.IO) {
                            runCatching {
                                container.localVaultRepository.forgetDevice(
                                    accountKey = activeAccountKey,
                                    preserveOverrideAuth = false,
                                )
                            }
                            runCatching { container.keystoreManager.deleteBiometricKey() }
                            val currentPrefs = runCatching { container.localVaultRepository.getLocalSecurityPrefs() }
                                .getOrDefault(LocalSecurityPrefs())
                            runCatching {
                                container.localVaultRepository.saveLocalSecurityPrefs(
                                    currentPrefs.withUnlockMode(VaultUnlockMode.MASTER_PASSWORD_ONLY),
                                )
                            }
                        }
                        container.autofillSessionBridge.clearAll()
                        container.passkeySessionBridge.clearSession()
                        container.clipboardManager.clearNow()
                        trustedMeta = null
                        holder.unlockPlan = AutofillUnlockPolicy.defaultPlan()
                        holder.isBusy = false
                        holder.errorMessage = "Incorrect Master Password."
                        return@launch
                    }
                }

                // 2. Decrypt config.json -> vault file_password.
                val filePassword = withContext(Dispatchers.Default) {
                    runCatching {
                        val plain = container.cryptoEngine.decryptData(meta.configCipher, candidateChars)
                        val cfg = VaultJson.decodeFromString(ConfigJson.serializer(), plain)
                        cfg.file_password.takeIf { it.isNotBlank() }?.toCharArray()
                    }.getOrNull()
                }

                if (filePassword == null) {
                    handleFailedMasterAttempt(meta)
                    return@launch
                }

                // 3. Enforce 2-Factor (Master Password + Biometrics) when active!
                if (holder.unlockPlan.requireBiometricAfterMaster) {
                    val ivB64 = meta.biometricIv
                    val wrappedB64 = meta.biometricWrappedFilePassword
                    val bioCipher = if (ivB64.isNullOrBlank() || wrappedB64.isNullOrBlank()) {
                        null
                    } else {
                        withContext(Dispatchers.IO) {
                            runCatching {
                                val iv = Base64.getDecoder().decode(ivB64)
                                container.keystoreManager.prepareBiometricDecryptCipher(iv)
                            }.getOrNull()
                        }
                    }
                    if (bioCipher == null || wrappedB64.isNullOrBlank()) {
                        Arrays.fill(filePassword, '\u0000')
                        resetBiometricKeyInvalidated(
                            "Biometric key invalidated or unavailable. Unlock method reset to Master Password Only — tap Unlock with your Master Password to continue.",
                        )
                        return@launch
                    }

                    if (!biometricPromptInFlight.compareAndSet(false, true)) {
                        Arrays.fill(filePassword, '\u0000')
                        holder.isBusy = false
                        return@launch
                    }

                    holder.isBusy = false
                    var handedOff = false
                    try {
                        val result = BiometricAuthHelper.authenticate(
                            activity = this@PasskeyAuthActivity,
                            title = "Confirm Biometrics",
                            subtitle = "Complete 2-factor unlock for ${holder.targetRpLabel}",
                            negativeText = "Cancel",
                            cipher = bioCipher,
                        )
                        when (result) {
                            is BiometricResult.Success -> {
                                holder.isBusy = true
                                holder.errorMessage = null
                                val unwrappedChars = withContext(Dispatchers.Default) {
                                    runCatching {
                                        val wrappedBytes = Base64.getDecoder().decode(wrappedB64)
                                        val rawBytes = container.keystoreManager.decryptWithCipher(result.cipher, wrappedBytes)
                                        try {
                                            utf8BytesToCharArray(rawBytes)
                                        } finally {
                                            Arrays.fill(rawBytes, 0.toByte())
                                        }
                                    }.getOrNull()
                                }
                                if (unwrappedChars == null) {
                                    resetBiometricKeyInvalidated(
                                        "Biometric key invalidated. Unlock method reset to Master Password Only — tap Unlock with your Master Password to continue.",
                                    )
                                    return@launch
                                }
                                val matches = try {
                                    AutofillUnlockPolicy.verifyTwoFactorFilePasswordsMatch(
                                        fromMasterPassword = filePassword,
                                        fromBiometricUnwrap = unwrappedChars,
                                    )
                                } finally {
                                    Arrays.fill(unwrappedChars, '\u0000')
                                }
                                if (!matches) {
                                    holder.isBusy = false
                                    holder.errorMessage = "Biometric verification did not match vault credentials."
                                    return@launch
                                }
                                handedOff = true
                                completeVaultAuthAndProceed(filePassword, meta)
                            }
                            BiometricResult.Cancelled -> Unit
                            BiometricResult.KeyInvalidated -> {
                                resetBiometricKeyInvalidated(
                                    "Biometric key invalidated. Unlock method reset to Master Password Only — tap Unlock with your Master Password to continue.",
                                )
                            }
                            is BiometricResult.Error -> {
                                holder.errorMessage = result.message
                            }
                        }
                    } finally {
                        biometricPromptInFlight.set(false)
                        if (!handedOff) {
                            Arrays.fill(filePassword, '\u0000')
                        }
                    }
                    return@launch
                }

                completeVaultAuthAndProceed(filePassword, meta)
            } finally {
                Arrays.fill(candidateChars, '\u0000')
            }
        }
    }

    private suspend fun handleFailedMasterAttempt(meta: TrustedDeviceMeta) {
        val threshold = LockoutManager.resolveMaxFailedAttempts(meta.maxFailedAttempts)
        val outcome = LockoutManager.applyFailedAttempt(
            record = lockoutRecord,
            source = "passkeys",
            threshold = threshold,
            nowMs = System.currentTimeMillis(),
            deviceHint = "Android Passkeys",
        )
        lockoutRecord = outcome.record
        withContext(Dispatchers.IO) {
            persistLocalLockoutRecord(outcome.record, activeAccountKey)
            if (outcome.shouldWipeLocalVault) {
                runCatching {
                    container.localVaultRepository.forgetDevice(
                        accountKey = activeAccountKey,
                        preserveOverrideAuth = false,
                    )
                }
                container.autofillSessionBridge.clearAll()
                container.passkeySessionBridge.clearSession()
            }
        }
        val copy = LockoutManager.buildPrivacySafeMessage(outcome.record, isOnline = false)
        holder.isBusy = false
        holder.errorMessage = copy.cooldownBanner?.let { "${copy.body} $it" } ?: copy.body
    }

    private suspend fun completeVaultAuthAndProceed(
        filePassword: CharArray,
        meta: TrustedDeviceMeta,
    ) {
        var handedOff = false
        try {
            val settings = withContext(Dispatchers.Default) {
                val cipher = meta.settingsCipher
                if (cipher.isNullOrBlank()) {
                    SettingsJson()
                } else {
                    runCatching {
                        SettingsJson.fromJson(container.cryptoEngine.decryptData(cipher, filePassword))
                    }.getOrDefault(SettingsJson())
                }
            }
            holder.isDarkTheme = settings.app_theme.equals("Dark", ignoreCase = true)

            val cleared = LockoutManager.clearLockoutPreservingEvents(lockoutRecord)
            lockoutRecord = cleared
            withContext(Dispatchers.IO) {
                persistLocalLockoutRecord(cleared, activeAccountKey)
            }

            // Enforce vault TOTP 2FA if enabled.
            val totpCfg = settings.totp
            if (totpCfg?.enabled == true && totpCfg.secret.isNotBlank()) {
                clearPendingTotpPassword()
                pendingFilePasswordChars = filePassword.copyOf()
                pendingTotpConfig = totpCfg
                holder.isBusy = false
                holder.totpCode = ""
                holder.errorMessage = null
                holder.stage = PasskeyAuthStage.TOTP_VERIFY
                return
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                handedOff = true
                executeAuthorizedPasskeyFlow(filePassword)
            } else {
                finishWithCancellation("Android 14+ is required for passkeys.")
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            holder.isBusy = false
            holder.errorMessage = t.message?.takeIf { it.isNotBlank() } ?: "Could not complete passkey operation."
        } finally {
            if (!handedOff) {
                Arrays.fill(filePassword, '\u0000')
            }
        }
    }

    private fun submitTotpVerification() {
        val totpCfg = pendingTotpConfig ?: return
        val fp = pendingFilePasswordChars ?: return
        val normalized = holder.totpCode.replace(Regex("[\\s-]+"), "")
        if (normalized.length < 6) {
            holder.errorMessage = "Enter your 6-digit authenticator code."
            return
        }
        val valid = runCatching {
            TotpEngine.verifyTotp(
                secret = totpCfg.secret,
                code = normalized,
                digits = totpCfg.digits,
                period = totpCfg.period,
            )
        }.getOrDefault(false)

        if (!valid) {
            holder.errorMessage = "Invalid authenticator code."
            return
        }

        holder.isBusy = true
        holder.errorMessage = null
        val fpCopy = fp.copyOf()
        clearPendingTotpPassword()
        pendingTotpConfig = null

        lifecycleScope.launch {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                executeAuthorizedPasskeyFlow(fpCopy)
            } else {
                Arrays.fill(fpCopy, '\u0000')
                finishWithCancellation("Android 14+ is required for passkeys.")
            }
        }
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private suspend fun executeAuthorizedPasskeyFlow(filePassword: CharArray) {
        val driveToken = container.driveApiClient.accessToken
        val configFolderId = container.passkeySessionBridge.activeConfigFolderId
        var retainForPicker = false

        try {
            when (flowType) {
                FLOW_CREATE -> {
                    val req = createProviderRequest ?: run {
                        finishWithError("Missing passkey creation request.")
                        return
                    }
                    val pkReq = req.callingRequest as? CreatePublicKeyCredentialRequest ?: run {
                        finishWithError("Unsupported credential creation type.")
                        return
                    }
                    val parsed = WebAuthnCryptoEngine.parseCreateRequestJson(pkReq.requestJson)
                    val origin = resolveOrigin(req.callingAppInfo, parsed.rpId)
                    val created = container.passkeyRepository.createAndStorePasskey(
                        accountKey = activeAccountKey,
                        filePassword = filePassword,
                        rpId = parsed.rpId,
                        rpName = parsed.rpName,
                        userIdBase64Url = parsed.userIdBase64Url,
                        userName = parsed.userName,
                        userDisplayName = parsed.userDisplayName,
                        challengeBase64Url = parsed.challengeBase64Url,
                        origin = origin,
                        clientDataHashOverride = pkReq.clientDataHash,
                        driveToken = driveToken,
                        configFolderId = configFolderId,
                    )

                    val refreshed = container.passkeyRepository.loadPasskeys(
                        accountKey = activeAccountKey,
                        filePassword = filePassword,
                        driveToken = null,
                        configFolderId = null,
                    )
                    container.passkeySessionBridge.updateSummaries(
                        accountKey = activeAccountKey,
                        summaries = refreshed.passkeys.map { it.toSafeSummary() },
                        configFolderId = configFolderId,
                    )

                    val reply = Intent()
                    PendingIntentHandler.setCreateCredentialResponse(
                        reply,
                        CreatePublicKeyCredentialResponse(created.registrationResponseJson),
                    )
                    setResult(RESULT_OK, reply)
                    finish()
                }

                FLOW_GET -> {
                    val req = getProviderRequest ?: run {
                        finishWithError("Missing passkey sign-in request.")
                        return
                    }
                    val pkOpt = req.credentialOptions
                        .filterIsInstance<GetPublicKeyCredentialOption>()
                        .firstOrNull() ?: run {
                        finishWithError("Unsupported passkey sign-in option.")
                        return
                    }
                    val parsed = WebAuthnCryptoEngine.parseGetRequestJson(pkOpt.requestJson)
                    val store = container.passkeyRepository.loadPasskeys(
                        accountKey = activeAccountKey,
                        filePassword = filePassword,
                        driveToken = driveToken,
                        configFolderId = configFolderId,
                    )
                    val summaries = store.passkeys.map { it.toSafeSummary() }
                    container.passkeySessionBridge.updateSummaries(
                        accountKey = activeAccountKey,
                        summaries = summaries,
                        configFolderId = configFolderId,
                    )
                    val matched = PasskeyPolicy.matchingCredentialsForRp(
                        store = store,
                        requestedRpId = parsed.rpId,
                        allowCredentialIds = parsed.allowCredentialIds,
                    )
                    if (matched.isEmpty()) {
                        finishWithNoCredential("No matching passkey found for ${parsed.rpId}.")
                        return
                    }

                    val explicit = requestedCredentialId?.let { id ->
                        matched.firstOrNull { it.credentialId == id }
                    }
                    if (explicit != null || matched.size == 1) {
                        val chosen = explicit ?: matched.first()
                        val origin = resolveOrigin(req.callingAppInfo, parsed.rpId)
                        val signed = container.passkeyRepository.signAndRecordUsage(
                            accountKey = activeAccountKey,
                            filePassword = filePassword,
                            requestedRpId = parsed.rpId,
                            credentialId = chosen.credentialId,
                            challengeBase64Url = parsed.challengeBase64Url,
                            origin = origin,
                            allowCredentialIds = parsed.allowCredentialIds,
                            clientDataHashOverride = pkOpt.clientDataHash,
                            driveToken = driveToken,
                            configFolderId = configFolderId,
                        )
                        val reply = Intent()
                        PendingIntentHandler.setGetCredentialResponse(
                            reply,
                            GetCredentialResponse(PublicKeyCredential(signed.authenticationResponseJson)),
                        )
                        setResult(RESULT_OK, reply)
                        finish()
                    } else {
                        clearPendingPickerPassword()
                        pendingPickerFilePasswordChars = filePassword.copyOf()
                        retainForPicker = true
                        holder.candidateSummaries = matched.map { it.toSafeSummary() }
                        holder.isBusy = false
                        holder.stage = PasskeyAuthStage.PICKER
                    }
                }

                FLOW_UNLOCK_GET -> {
                    val req = beginGetRequest ?: run {
                        finishWithError("Missing unlock passkey request.")
                        return
                    }
                    val store = container.passkeyRepository.loadPasskeys(
                        accountKey = activeAccountKey,
                        filePassword = filePassword,
                        driveToken = driveToken,
                        configFolderId = configFolderId,
                    )
                    val summaries = store.passkeys.map { it.toSafeSummary() }
                    container.passkeySessionBridge.updateSummaries(
                        accountKey = activeAccountKey,
                        summaries = summaries,
                        configFolderId = configFolderId,
                    )
                    container.autofillSessionBridge.markSessionUnlocked(activeAccountKey)

                    val entries = mutableListOf<androidx.credentials.provider.PublicKeyCredentialEntry>()
                    var slot = 0
                    val pkOptions = req.beginGetCredentialOptions
                        .filterIsInstance<BeginGetPublicKeyCredentialOption>()
                    for (option in pkOptions) {
                        val parsed = runCatching {
                            WebAuthnCryptoEngine.parseGetRequestJson(option.requestJson)
                        }.getOrNull() ?: continue
                        val matched = container.passkeySessionBridge.matchingSummaries(
                            requestedRpId = parsed.rpId,
                            allowCredentialIds = parsed.allowCredentialIds,
                        )
                        for (summary in matched) {
                            entries.add(
                                ENotesMgrCredentialProviderService.buildPublicKeyCredentialEntry(
                                    context = this,
                                    option = option,
                                    summary = summary,
                                    slotIndex = slot++,
                                ),
                            )
                        }
                    }

                    if (entries.isEmpty()) {
                        finishWithNoCredential("No matching passkeys found in eNotesMgr.")
                        return
                    }

                    val reply = Intent()
                    PendingIntentHandler.setBeginGetCredentialResponse(
                        reply,
                        BeginGetCredentialResponse(credentialEntries = entries),
                    )
                    setResult(RESULT_OK, reply)
                    finish()
                }
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            holder.isBusy = false
            finishWithError(t.message?.takeIf { it.isNotBlank() } ?: "Passkey operation failed.")
        } finally {
            Arrays.fill(filePassword, '\u0000')
            if (!retainForPicker) {
                clearPendingPickerPassword()
            }
        }
    }

    private fun executeSelectedPasskeyAssertion(summary: SafePasskeySummary) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            finishWithCancellation("Android 14+ required.")
            return
        }
        val fp = pendingPickerFilePasswordChars?.copyOf() ?: run {
            finishWithError("Session expired. Please try again.")
            return
        }
        clearPendingPickerPassword()
        val req = getProviderRequest ?: run {
            Arrays.fill(fp, '\u0000')
            finishWithError("Missing passkey sign-in request.")
            return
        }
        val pkOpt = req.credentialOptions
            .filterIsInstance<GetPublicKeyCredentialOption>()
            .firstOrNull() ?: run {
            Arrays.fill(fp, '\u0000')
            finishWithError("Missing passkey option.")
            return
        }

        holder.isBusy = true
        lifecycleScope.launch {
            try {
                val parsed = WebAuthnCryptoEngine.parseGetRequestJson(pkOpt.requestJson)
                val origin = resolveOrigin(req.callingAppInfo, parsed.rpId)
                val signed = container.passkeyRepository.signAndRecordUsage(
                    accountKey = activeAccountKey,
                    filePassword = fp,
                    requestedRpId = parsed.rpId,
                    credentialId = summary.credentialId,
                    challengeBase64Url = parsed.challengeBase64Url,
                    origin = origin,
                    allowCredentialIds = parsed.allowCredentialIds,
                    clientDataHashOverride = pkOpt.clientDataHash,
                    driveToken = container.driveApiClient.accessToken,
                    configFolderId = container.passkeySessionBridge.activeConfigFolderId,
                )
                val reply = Intent()
                PendingIntentHandler.setGetCredentialResponse(
                    reply,
                    GetCredentialResponse(PublicKeyCredential(signed.authenticationResponseJson)),
                )
                setResult(RESULT_OK, reply)
                finish()
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                finishWithError(t.message?.takeIf { it.isNotBlank() } ?: "Could not sign passkey assertion.")
            } finally {
                Arrays.fill(fp, '\u0000')
            }
        }
    }

    private fun resolveOrigin(callingAppInfo: CallingAppInfo, rpId: String): String {
        val certBytes = runCatching {
            callingAppInfo.signingInfoCompat.signingCertificateHistory
                .firstOrNull()
                ?.toByteArray()
                ?: if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    callingAppInfo.signingInfo?.apkContentsSigners
                        ?.firstOrNull()
                        ?.toByteArray()
                } else {
                    null
                }
        }.getOrNull()

        if (!callingAppInfo.isOriginPopulated() && certBytes != null && certBytes.isNotEmpty()) {
            return WebAuthnCryptoEngine.buildAndroidApkKeyHashOrigin(
                WebAuthnCryptoEngine.sha256(certBytes),
            )
        }
        return "https://$rpId"
    }

    private fun finishWithCancellation(message: String) {
        clearAllTransientSecrets()
        val reply = Intent()
        if (flowType == FLOW_CREATE) {
            PendingIntentHandler.setCreateCredentialException(
                reply,
                CreateCredentialCancellationException(message),
            )
        } else {
            PendingIntentHandler.setGetCredentialException(
                reply,
                GetCredentialCancellationException(message),
            )
        }
        setResult(RESULT_OK, reply)
        finish()
    }

    private fun finishWithNoCredential(message: String) {
        clearAllTransientSecrets()
        val reply = Intent()
        PendingIntentHandler.setGetCredentialException(
            reply,
            NoCredentialException(message),
        )
        setResult(RESULT_OK, reply)
        finish()
    }

    private fun finishWithError(message: String) {
        clearAllTransientSecrets()
        val reply = Intent()
        if (flowType == FLOW_CREATE) {
            PendingIntentHandler.setCreateCredentialException(
                reply,
                CreateCredentialUnknownException(message),
            )
        } else {
            PendingIntentHandler.setGetCredentialException(
                reply,
                GetCredentialUnknownException(message),
            )
        }
        setResult(RESULT_OK, reply)
        finish()
    }

    private fun clearPendingTotpPassword() {
        pendingFilePasswordChars?.let { Arrays.fill(it, '\u0000') }
        pendingFilePasswordChars = null
    }

    private fun clearPendingPickerPassword() {
        pendingPickerFilePasswordChars?.let { Arrays.fill(it, '\u0000') }
        pendingPickerFilePasswordChars = null
    }

    private fun clearAllTransientSecrets() {
        clearPendingTotpPassword()
        clearPendingPickerPassword()
        pendingTotpConfig = null
        holder.masterPassword = ""
        holder.totpCode = ""
        holder.candidateSummaries = emptyList()
    }

    private suspend fun loadLocalLockoutRecord(accountKey: String): LockoutRecord {
        val raw = runCatching { container.localVaultRepository.getLockoutRecordJson(accountKey) }.getOrNull()
        val parsed = LockoutManager.parseDriveLockout(raw)
        if (parsed != null) return parsed
        val localState = runCatching { container.localVaultRepository.getLockoutState(accountKey) }.getOrNull()
        return if (localState != null) {
            LockoutManager.fromLocalStateRecord(
                local = localState,
                defaultSource = "passkeys",
                deviceHint = "Android Passkeys",
            )
        } else {
            LockoutManager.createEmptyLockoutRecord()
        }
    }

    private suspend fun persistLocalLockoutRecord(record: LockoutRecord, accountKey: String) {
        val norm = LockoutManager.normalizeLockoutRecord(record)
        val localState = LockoutManager.toLocalStateRecord(norm, accountKey)
        val json = LockoutManager.serializeDriveLockout(norm)
        runCatching { container.localVaultRepository.saveLockoutState(localState) }
        runCatching { container.localVaultRepository.saveLockoutRecordJson(json, accountKey) }
    }

    private fun utf8BytesToCharArray(bytes: ByteArray): CharArray {
        val charBuf = StandardCharsets.UTF_8.decode(ByteBuffer.wrap(bytes))
        val chars = CharArray(charBuf.remaining())
        charBuf.get(chars)
        if (charBuf.hasArray()) {
            Arrays.fill(charBuf.array(), '\u0000')
        }
        return chars
    }

    companion object {
        const val ACTION_CREATE_PASSKEY: String = "com.ddastoor.enotesmgr.passkeys.ACTION_CREATE"
        const val ACTION_GET_PASSKEY: String = "com.ddastoor.enotesmgr.passkeys.ACTION_GET"
        const val ACTION_UNLOCK_GET_PASSKEY: String = "com.ddastoor.enotesmgr.passkeys.ACTION_UNLOCK_GET"

        const val EXTRA_FLOW: String = "passkey_flow"
        const val EXTRA_CREDENTIAL_ID: String = "passkey_credential_id"

        const val FLOW_CREATE: String = "create"
        const val FLOW_GET: String = "get"
        const val FLOW_UNLOCK_GET: String = "unlock_get"
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PasskeyAuthScreen(
    holder: PasskeyAuthHolder,
    onCancel: () -> Unit,
    onOpenMainApp: () -> Unit,
    onBiometricUnlock: () -> Unit,
    onMasterUnlock: () -> Unit,
    onVerifyTotp: () -> Unit,
    onSelectPasskey: (SafePasskeySummary) -> Unit,
) {
    val extended = LocalENotesExtendedColors.current

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.background,
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .imePadding()
                .padding(20.dp),
            contentAlignment = Alignment.Center,
        ) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                color = MaterialTheme.colorScheme.surface,
                tonalElevation = 6.dp,
            ) {
                Column(
                    modifier = Modifier
                        .verticalScroll(rememberScrollState())
                        .padding(20.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Key,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(24.dp),
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = holder.actionTitle,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                            )
                            if (holder.targetRpLabel.isNotBlank()) {
                                Text(
                                    text = holder.targetRpLabel,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }

                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                    when (holder.stage) {
                        PasskeyAuthStage.LOADING -> {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 18.dp),
                                horizontalArrangement = Arrangement.Center,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                CircularProgressIndicator(modifier = Modifier.size(24.dp))
                                Spacer(modifier = Modifier.width(12.dp))
                                Text("Preparing vault...", style = MaterialTheme.typography.bodyMedium)
                            }
                        }

                        PasskeyAuthStage.TAMPER_BLOCKED -> {
                            Row(
                                verticalAlignment = Alignment.Top,
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.WarningAmber,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.error,
                                )
                                Text(
                                    text = holder.errorMessage
                                        ?: "eNotesMgr Passkeys are blocked on this device for security.",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.error,
                                )
                            }
                        }

                        PasskeyAuthStage.NO_TRUSTED_VAULT -> {
                            Text(
                                text = "Open eNotesMgr and enable \"Trust this device\" once so your encrypted passkeys can be used offline and via Android Credential Manager.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Button(
                                onClick = onOpenMainApp,
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(14.dp),
                            ) {
                                Text("Open eNotesMgr")
                            }
                        }

                        PasskeyAuthStage.UNLOCK -> {
                            PasskeyUnlockStageContent(
                                holder = holder,
                                plan = holder.unlockPlan,
                                accentSuccess = extended.success,
                                onBiometricUnlock = onBiometricUnlock,
                                onMasterUnlock = onMasterUnlock,
                            )
                        }

                        PasskeyAuthStage.TOTP_VERIFY -> {
                            Text(
                                text = "Enter your 6-digit eNotesMgr authenticator code to continue.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            SecureOutlinedTextField(
                                value = holder.totpCode,
                                onValueChange = { holder.totpCode = it.filter { c -> c in '0'..'9' }.take(6) },
                                modifier = Modifier.fillMaxWidth(),
                                label = { Text("6-digit Authenticator Code") },
                                isPassword = false,
                                enabled = !holder.isBusy,
                                keyboardType = KeyboardType.Number,
                                imeAction = ImeAction.Done,
                                keyboardActions = KeyboardActions(onDone = { onVerifyTotp() }),
                            )
                            if (!holder.errorMessage.isNullOrBlank()) {
                                Text(
                                    text = holder.errorMessage!!,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error,
                                )
                            }
                            Button(
                                onClick = onVerifyTotp,
                                enabled = !holder.isBusy && holder.totpCode.length == 6,
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(14.dp),
                            ) {
                                Text("Verify & Continue")
                            }
                        }

                        PasskeyAuthStage.PICKER -> {
                            Text(
                                text = "Choose a passkey for ${holder.targetRpLabel}:",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                for (summary in holder.candidateSummaries) {
                                    Surface(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clickable(enabled = !holder.isBusy) {
                                                onSelectPasskey(summary)
                                            },
                                        shape = RoundedCornerShape(14.dp),
                                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                                    ) {
                                        Row(
                                            modifier = Modifier.padding(14.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                                        ) {
                                            Icon(
                                                imageVector = Icons.Rounded.Key,
                                                contentDescription = null,
                                                tint = MaterialTheme.colorScheme.primary,
                                            )
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text(
                                                    text = summary.userName.ifBlank { summary.rpId },
                                                    style = MaterialTheme.typography.titleSmall,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                )
                                                if (summary.userDisplayName.isNotBlank() &&
                                                    summary.userDisplayName != summary.userName
                                                ) {
                                                    Text(
                                                        text = summary.userDisplayName,
                                                        style = MaterialTheme.typography.bodySmall,
                                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis,
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    ) {
                        TextButton(onClick = onCancel, enabled = !holder.isBusy) {
                            Text("Cancel")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PasskeyUnlockStageContent(
    holder: PasskeyAuthHolder,
    plan: AutofillUnlockPlan,
    accentSuccess: androidx.compose.ui.graphics.Color,
    onBiometricUnlock: () -> Unit,
    onMasterUnlock: () -> Unit,
) {
    if (holder.accountEmail.isNotBlank()) {
        Text(
            text = holder.accountEmail,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }

    if (plan.showTwoFactorBadge) {
        Surface(
            shape = RoundedCornerShape(10.dp),
            color = accentSuccess.copy(alpha = 0.14f),
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Icon(
                    imageVector = Icons.Rounded.Shield,
                    contentDescription = null,
                    tint = accentSuccess,
                    modifier = Modifier.size(16.dp),
                )
                Text(
                    text = "2-Factor Unlock: Master Password + Biometrics",
                    style = MaterialTheme.typography.labelMedium,
                    color = accentSuccess,
                )
            }
        }
    }

    if (plan.showStandaloneBiometricButton) {
        Button(
            onClick = onBiometricUnlock,
            enabled = !holder.isBusy,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
        ) {
            Icon(
                imageVector = Icons.Rounded.Fingerprint,
                contentDescription = null,
                modifier = Modifier.size(18.dp),
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(plan.primaryButtonLabel)
        }
    }

    if (plan.showMasterPasswordInput) {
        SecureOutlinedTextField(
            value = holder.masterPassword,
            onValueChange = { holder.masterPassword = it },
            modifier = Modifier.fillMaxWidth(),
            label = { Text("Master Password") },
            isPassword = true,
            passwordVisible = holder.masterVisible,
            onTogglePasswordVisibility = { holder.masterVisible = !holder.masterVisible },
            enabled = !holder.isBusy,
            imeAction = ImeAction.Done,
            keyboardActions = KeyboardActions(onDone = { onMasterUnlock() }),
        )
        Button(
            onClick = onMasterUnlock,
            enabled = !holder.isBusy && holder.masterPassword.isNotEmpty(),
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
        ) {
            if (holder.isBusy) {
                CircularProgressIndicator(
                    modifier = Modifier.size(16.dp),
                    strokeWidth = 2.dp,
                    color = MaterialTheme.colorScheme.onPrimary,
                )
                Spacer(modifier = Modifier.width(8.dp))
            } else {
                Icon(
                    imageVector = if (plan.requireBiometricAfterMaster) Icons.Rounded.Fingerprint else Icons.Rounded.Lock,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(modifier = Modifier.width(8.dp))
            }
            Text(plan.primaryButtonLabel)
        }
    }

    if (!holder.errorMessage.isNullOrBlank()) {
        OutlinedButton(
            onClick = {},
            enabled = false,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(12.dp),
        ) {
            Text(
                text = holder.errorMessage!!,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        }
    }
}
