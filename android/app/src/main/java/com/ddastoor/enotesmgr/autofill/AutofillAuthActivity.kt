package com.ddastoor.enotesmgr.autofill

import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import com.ddastoor.enotesmgr.AppContainer
import com.ddastoor.enotesmgr.ENotesMgrApp
import com.ddastoor.enotesmgr.MainActivity
import com.ddastoor.enotesmgr.core.lockout.LockoutManager
import com.ddastoor.enotesmgr.core.lockout.LockoutRecord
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
import com.ddastoor.enotesmgr.security.SessionSecurityController
import com.ddastoor.enotesmgr.ui.components.IncognitoKeyboardHost
import com.ddastoor.enotesmgr.ui.components.SecureOutlinedTextField
import com.ddastoor.enotesmgr.ui.theme.ENotesMgrTheme
import com.ddastoor.enotesmgr.ui.theme.LocalENotesExtendedColors
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.util.Arrays
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import javax.crypto.Cipher

internal data class AutofillUnlockPlan(
    val effectiveMode: VaultUnlockMode,
    val shouldAutoPromptBiometric: Boolean,
    val showStandaloneBiometricButton: Boolean,
    val showMasterPasswordInput: Boolean,
    val showTwoFactorBadge: Boolean,
    val requireBiometricAfterMaster: Boolean,
    val primaryButtonLabel: String,
    val keyInvalidatedFallback: Boolean = false,
)

/**
 * Pure-Kotlin unlock-mode decision policy for [AutofillAuthActivity], honoring all 3
 * [VaultUnlockMode] states and safe recovery on biometric key invalidation.
 */
internal object AutofillUnlockPolicy {
    fun defaultPlan(): AutofillUnlockPlan = AutofillUnlockPlan(
        effectiveMode = VaultUnlockMode.MASTER_PASSWORD_ONLY,
        shouldAutoPromptBiometric = false,
        showStandaloneBiometricButton = false,
        showMasterPasswordInput = true,
        showTwoFactorBadge = false,
        requireBiometricAfterMaster = false,
        primaryButtonLabel = "Unlock",
        keyInvalidatedFallback = false,
    )

    fun resolve(
        configuredMode: VaultUnlockMode,
        hasHardwareBiometrics: Boolean,
        hasWrappedBiometricBlob: Boolean,
        hasKeystoreBiometricKey: Boolean,
        isLockedOut: Boolean,
        cooldownRemainingMs: Long,
    ): AutofillUnlockPlan {
        val keyInvalidatedFallback = configuredMode != VaultUnlockMode.MASTER_PASSWORD_ONLY &&
            hasWrappedBiometricBlob &&
            !hasKeystoreBiometricKey

        val canBio = !isLockedOut &&
            hasHardwareBiometrics &&
            hasWrappedBiometricBlob &&
            hasKeystoreBiometricKey

        val effectiveMode = if (canBio) configuredMode else VaultUnlockMode.MASTER_PASSWORD_ONLY
        val shouldAutoPrompt = effectiveMode == VaultUnlockMode.BIOMETRICS &&
            !isLockedOut &&
            cooldownRemainingMs <= 0L

        return AutofillUnlockPlan(
            effectiveMode = effectiveMode,
            shouldAutoPromptBiometric = shouldAutoPrompt,
            showStandaloneBiometricButton = effectiveMode == VaultUnlockMode.BIOMETRICS,
            showMasterPasswordInput = effectiveMode != VaultUnlockMode.BIOMETRICS,
            showTwoFactorBadge = effectiveMode == VaultUnlockMode.MASTER_AND_BIOMETRICS,
            requireBiometricAfterMaster = effectiveMode == VaultUnlockMode.MASTER_AND_BIOMETRICS,
            primaryButtonLabel = when (effectiveMode) {
                VaultUnlockMode.MASTER_AND_BIOMETRICS -> "Continue to Biometrics"
                VaultUnlockMode.BIOMETRICS -> "Unlock with Biometrics"
                VaultUnlockMode.MASTER_PASSWORD_ONLY -> "Unlock"
            },
            keyInvalidatedFallback = keyInvalidatedFallback,
        )
    }

    /**
     * Constant-time equality check ensuring the vault `file_password` decrypted from
     * `configCipher` matches the vault `file_password` unwrapped from Android Keystore biometrics.
     */
    fun verifyTwoFactorFilePasswordsMatch(
        fromMasterPassword: CharArray,
        fromBiometricUnwrap: CharArray,
    ): Boolean {
        var diff = fromMasterPassword.size xor fromBiometricUnwrap.size
        val maxLen = maxOf(fromMasterPassword.size, fromBiometricUnwrap.size)
        for (i in 0 until maxLen) {
            val a = if (i < fromMasterPassword.size) fromMasterPassword[i].code else 0
            val b = if (i < fromBiometricUnwrap.size) fromBiometricUnwrap[i].code else 0
            diff = diff or (a xor b)
        }
        return diff == 0 && fromMasterPassword.isNotEmpty()
    }
}

internal enum class AutofillAuthStage {
    LOADING,
    TAMPER_BLOCKED,
    NO_TRUSTED_VAULT,
    UNLOCK,
    TOTP_VERIFY,
    PICKER,
}

@Stable
internal class AutofillAuthHolder {
    var stage by mutableStateOf(AutofillAuthStage.LOADING)
    var targetLabel by mutableStateOf("")
    var accountEmail by mutableStateOf("")
    var isDarkTheme by mutableStateOf(false)
    var unlockPlan by mutableStateOf(AutofillUnlockPolicy.defaultPlan())
    var masterPassword by mutableStateOf("")
    var masterVisible by mutableStateOf(false)
    var totpCode by mutableStateOf("")
    var searchQuery by mutableStateOf("")
    var showAllVaultLogins by mutableStateOf(false)
    var isBusy by mutableStateOf(false)
    var errorMessage by mutableStateOf<String?>(null)
    var matchedCandidates by mutableStateOf<List<AutofillMatchCandidate>>(emptyList())
    var allLogins by mutableStateOf<List<AutofillMatchCandidate>>(emptyList())
    var isHydratingRemaining by mutableStateOf(false)
    var hydrationStatusText by mutableStateOf<String?>(null)
}

/**
 * Hardened translucent authentication & credential-picker Activity launched by [ENotesMgrAutofillService].
 *
 * Security invariants:
 * - `FLAG_SECURE`, `excludeFromRecents`, `noHistory`, `setHideOverlayWindows(true)`, tapjacking filter.
 * - Unconditional tamper hard-block (Frida/Xposed/Debugger) + honors `blockOnRootTamper`.
 * - Enforces [LockoutManager] progressive cooldowns, threshold auto-wipe, and Panic/Duress silent wipe.
 * - Enforces vault TOTP 2FA if enabled before exposing credentials.
 * - Strictly excludes Sensitive Notes (`Sensitive == yes` or `SensitiveNote.isSensitiveContent`).
 * - Zeroes decrypted key char arrays immediately and copies live 2FA codes via `SecureClipboardManager` (30s).
 */
class AutofillAuthActivity : FragmentActivity() {

    private val container: AppContainer
        get() = (application as ENotesMgrApp).container

    private val holder = AutofillAuthHolder()

    private var mode: String = MODE_UNLOCK_AND_FILL
    private var parsedRequest: ParsedAutofillRequest = ParsedAutofillRequest(isSupported = false)
    private var usernameId: AutofillId? = null
    private var passwordId: AutofillId? = null
    private var otpId: AutofillId? = null
    private var activeAccountKey: String = LocalVaultRepository.PRIMARY_ACCOUNT_KEY
    private var trustedMeta: TrustedDeviceMeta? = null
    private var lockoutRecord: LockoutRecord = LockoutManager.createEmptyLockoutRecord()
    private var pendingTotpConfig: TotpConfig? = null
    private var pendingFilePasswordChars: CharArray? = null
    private var activeSessionTimeoutSeconds: Int = SessionSecurityController.DEFAULT_SESSION_TIMEOUT_SECONDS
    private var activeTrashedIds: Set<String> = emptySet()
    private val biometricPromptInFlight = AtomicBoolean(false)
    private var hydrationObserverJob: Job? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        container.ensureScreenProtectionStarted()

        // OS-level screen privacy, anti-tapjacking, and self-autofill exclusion hardening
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

        parseLaunchExtras()
        if (!parsedRequest.isSupported) {
            finishCancelled()
            return
        }

        setContent {
            ENotesMgrTheme(darkTheme = holder.isDarkTheme) {
                IncognitoKeyboardHost {
                    AutofillAuthOverlay(
                        holder = holder,
                        onDismiss = { finishCancelled() },
                        onOpenMainApp = {
                            runCatching {
                                startActivity(
                                    Intent(this@AutofillAuthActivity, MainActivity::class.java).apply {
                                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                                    },
                                )
                            }
                            finishCancelled()
                        },
                        onBiometricUnlock = { launchBiometricPrompt() },
                        onMasterUnlock = { submitMasterPasswordUnlock() },
                        onVerifyTotp = { submitTotpVerification() },
                        onSelectCandidate = { candidate -> deliverCandidateResult(candidate) },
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
        hydrationObserverJob?.cancel()
        hydrationObserverJob = null
        clearPendingFilePassword()
        super.onDestroy()
    }

    private fun parseLaunchExtras() {
        mode = intent.getStringExtra(EXTRA_MODE) ?: MODE_UNLOCK_AND_FILL
        val pkg = intent.getStringExtra(EXTRA_TARGET_PACKAGE).orEmpty()
        val isBrowser = intent.getBooleanExtra(EXTRA_IS_VERIFIED_BROWSER, false)
        val webScheme = intent.getStringExtra(EXTRA_WEB_SCHEME)
        val webDomain = intent.getStringExtra(EXTRA_WEB_DOMAIN)
        val webOrigin = intent.getStringExtra(EXTRA_WEB_ORIGIN)
        val formTypeName = intent.getStringExtra(EXTRA_FORM_TYPE).orEmpty()
        val formType = runCatching { AutofillFormType.valueOf(formTypeName) }
            .getOrDefault(AutofillFormType.NONE)

        usernameId = getAutofillIdExtra(EXTRA_USERNAME_ID)
        passwordId = getAutofillIdExtra(EXTRA_PASSWORD_ID)
        otpId = getAutofillIdExtra(EXTRA_OTP_ID)

        val valid = pkg.isNotBlank() &&
            !pkg.equals(AutofillStructureParser.OWN_PACKAGE_NAME, ignoreCase = true) &&
            formType != AutofillFormType.NONE &&
            (usernameId != null || passwordId != null || otpId != null)

        parsedRequest = ParsedAutofillRequest(
            isSupported = valid,
            packageName = pkg,
            isVerifiedBrowser = isBrowser,
            webScheme = webScheme,
            webDomain = webDomain,
            webOrigin = webOrigin,
            targetIdentifier = webOrigin ?: "androidapp://$pkg",
            formType = formType,
        )
        holder.targetLabel = when {
            isBrowser && !webDomain.isNullOrBlank() -> webDomain
            else -> AutofillCandidateMatcher.domainsForPackage(pkg).firstOrNull() ?: pkg
        }
    }

    @Suppress("DEPRECATION")
    private fun getAutofillIdExtra(key: String): AutofillId? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(key, AutofillId::class.java)
        } else {
            intent.getParcelableExtra(key)
        }

    private fun bootstrapSession() {
        lifecycleScope.launch {
            // Cold-start inactivity auto-lock check FIRST.
            val bridge = container.autofillSessionBridge
            if (bridge.isUnlocked && bridge.isSessionExpired()) {
                bridge.clearSession(clearPendingSave = false)
            }

            // Fast-path: already unlocked + tapped a 2FA candidate -> verify tamper & match off-Main-Thread.
            if (mode == MODE_FILL_AND_COPY_TOTP && bridge.isUnlocked) {
                val fastTamper = withContext(Dispatchers.Default) {
                    IntegrityChecker.assessHardTamperFast(this@AutofillAuthActivity)
                }
                if (fastTamper.hardBlockFindings.isNotEmpty()) {
                    holder.errorMessage = fastTamper.summary
                        ?: "eNotesMgr Autofill is blocked on this device for security."
                    holder.stage = AutofillAuthStage.TAMPER_BLOCKED
                    return@launch
                }

                val entryId = intent.getStringExtra(EXTRA_CANDIDATE_ENTRY_ID).orEmpty()
                val idx = intent.getIntExtra(EXTRA_CANDIDATE_INDEX, -1)
                val matched = withContext(Dispatchers.Default) {
                    val candidates = bridge.matchForRequest(parsedRequest)
                    candidates.getOrNull(idx)?.takeIf { it.entryId == entryId }
                        ?: candidates.firstOrNull { it.entryId == entryId }
                }
                if (matched != null) {
                    deliverCandidateResult(matched)
                    return@launch
                }
            }

            val localPrefs = withContext(Dispatchers.IO) {
                runCatching { container.localVaultRepository.getLocalSecurityPrefs() }
                    .getOrDefault(LocalSecurityPrefs())
            }
            container.screenProtectionMonitor.setBlockScreenshots(localPrefs.blockScreenshots)

            val assessment = withContext(Dispatchers.Default) {
                IntegrityChecker.assessGraduated(
                    context = this@AutofillAuthActivity,
                    hardBlockRootAndUsb = localPrefs.blockOnRootTamper,
                )
            }
            if (assessment.isHardBlocked) {
                holder.errorMessage = assessment.summary
                    ?: "eNotesMgr Autofill is blocked on this device for security."
                holder.stage = AutofillAuthStage.TAMPER_BLOCKED
                return@launch
            }

            if (bridge.isUnlocked && bridge.isSessionExpired()) {
                bridge.clearSession(clearPendingSave = false)
            }
            if (bridge.isUnlocked && !bridge.isSessionExpired()) {
                val activeAcct = bridge.activeAccountKey.orEmpty()
                if (activeAcct.isNotEmpty() && bridge.isHydratingAccount(activeAcct)) {
                    bridge.requestPriorityTarget(parsedRequest)
                    startObservingHydrationProgress()
                }
                populatePickerFromBridgeSuspend(autoFillSingleExact = false)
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
                    val firstValid = accounts.firstNotNullOfOrNull { summary ->
                        val m = runCatching { container.localVaultRepository.getTrustedDeviceMeta(summary.accountKey) }
                            .getOrNull()
                            ?.takeIf { it.configCipher.isNotBlank() && !LocalVaultRepository.isTrustedVaultExpired(it) }
                        if (m != null) summary.accountKey to m else null
                    }
                    firstValid
                }
            }

            if (loaded == null) {
                holder.stage = AutofillAuthStage.NO_TRUSTED_VAULT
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
                runCatching { BiometricAuthHelper.isStrongBiometricAvailable(this@AutofillAuthActivity) }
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
                resetBiometricKeyInvalidatedInAutofill(
                    warning = "Biometric key invalidated. Unlock method reset to Master Password Only — enter your Master Password to continue.",
                )
            }
            holder.stage = AutofillAuthStage.UNLOCK

            if (plan.shouldAutoPromptBiometric) {
                launchBiometricPrompt()
            }
        }
    }

    private suspend fun resetBiometricKeyInvalidatedInAutofill(warning: String) {
        withContext(Dispatchers.IO) {
            runCatching { container.keystoreManager.deleteBiometricKey() }
            runCatching { container.localVaultRepository.clearBiometricWrappedFilePassword(activeAccountKey) }
            val currentPrefs = runCatching { container.localVaultRepository.getLocalSecurityPrefs() }
                .getOrDefault(LocalSecurityPrefs())
            val resetPrefs = currentPrefs.withUnlockMode(VaultUnlockMode.MASTER_PASSWORD_ONLY)
            runCatching { container.localVaultRepository.saveLocalSecurityPrefs(resetPrefs) }
        }
        trustedMeta = trustedMeta?.copy(biometricWrappedFilePassword = null, biometricIv = null)
        holder.unlockPlan = AutofillUnlockPolicy.defaultPlan()
        holder.isBusy = false
        holder.errorMessage = warning
    }

    private fun launchBiometricPrompt() {
        val meta = trustedMeta ?: return
        if (holder.unlockPlan.effectiveMode != VaultUnlockMode.BIOMETRICS) {
            return
        }
        if (lockoutRecord.locked) {
            holder.errorMessage = LockoutManager.buildPrivacySafeMessage(lockoutRecord, isOnline = false).body
            return
        }
        val ivB64 = meta.biometricIv ?: return
        val wrappedB64 = meta.biometricWrappedFilePassword ?: return
        if (!biometricPromptInFlight.compareAndSet(false, true)) {
            return
        }

        lifecycleScope.launch {
            try {
                val cipher: Cipher = withContext(Dispatchers.IO) {
                    runCatching {
                        val iv = Base64.getDecoder().decode(ivB64)
                        container.keystoreManager.prepareBiometricDecryptCipher(iv)
                    }.getOrNull()
                } ?: run {
                    resetBiometricKeyInvalidatedInAutofill(
                        warning = "Biometric key invalidated. Unlock method reset to Master Password Only — unlock with your Master Password.",
                    )
                    return@launch
                }

                val result = BiometricAuthHelper.authenticate(
                    activity = this@AutofillAuthActivity,
                    title = "Unlock eNotesMgr Autofill",
                    subtitle = "Verify identity for ${holder.targetLabel}",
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
                            resetBiometricKeyInvalidatedInAutofill(
                                warning = "Could not unwrap biometric key. Unlock method reset to Master Password Only.",
                            )
                        } else {
                            completeVaultDecryptAfterAuth(decryptedChars, meta)
                        }
                    }

                    BiometricResult.Cancelled -> Unit
                    BiometricResult.KeyInvalidated -> {
                        resetBiometricKeyInvalidatedInAutofill(
                            warning = "Biometric key invalidated. Unlock method reset to Master Password Only — unlock with your Master Password.",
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
                        container.clipboardManager.clearNow()
                        trustedMeta = null
                        holder.unlockPlan = AutofillUnlockPolicy.defaultPlan()
                        holder.isBusy = false
                        holder.errorMessage = "Incorrect Master Password."
                        return@launch
                    }
                }

                // 2. Decrypt offline config.json to extract vault file_password.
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
                        resetBiometricKeyInvalidatedInAutofill(
                            warning = "Biometric key invalidated or unavailable. Unlock method reset to Master Password Only — tap Unlock with your Master Password to continue.",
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
                            activity = this@AutofillAuthActivity,
                            title = "Confirm Biometrics",
                            subtitle = "Complete 2-factor unlock for ${holder.targetLabel}",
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
                                    resetBiometricKeyInvalidatedInAutofill(
                                        warning = "Biometric key invalidated. Unlock method reset to Master Password Only — tap Unlock with your Master Password to continue.",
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
                                completeVaultDecryptAfterAuth(filePassword, meta)
                            }
                            BiometricResult.Cancelled -> Unit
                            BiometricResult.KeyInvalidated -> {
                                resetBiometricKeyInvalidatedInAutofill(
                                    warning = "Biometric key invalidated. Unlock method reset to Master Password Only — tap Unlock with your Master Password to continue.",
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

                completeVaultDecryptAfterAuth(filePassword, meta)
            } finally {
                Arrays.fill(candidateChars, '\u0000')
            }
        }
    }

    private suspend fun handleFailedMasterAttempt(meta: TrustedDeviceMeta) {
        val threshold = LockoutManager.resolveMaxFailedAttempts(meta.maxFailedAttempts)
        val outcome = LockoutManager.applyFailedAttempt(
            record = lockoutRecord,
            source = "autofill",
            threshold = threshold,
            nowMs = System.currentTimeMillis(),
            deviceHint = "Android Autofill",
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
            }
        }
        val copy = LockoutManager.buildPrivacySafeMessage(outcome.record, isOnline = false)
        holder.isBusy = false
        holder.errorMessage = copy.cooldownBanner?.let { "${copy.body} $it" } ?: copy.body
    }

    private suspend fun completeVaultDecryptAfterAuth(
        filePassword: CharArray,
        meta: TrustedDeviceMeta,
    ) {
        var handedOffToHydrate = false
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
            activeSessionTimeoutSeconds = settings.session_timeout_seconds
            activeTrashedIds = settings.trashedNotes.keys

            // Reset active lockout counters while preserving intrusion audit timestamps.
            val cleared = LockoutManager.clearLockoutPreservingEvents(lockoutRecord)
            lockoutRecord = cleared
            withContext(Dispatchers.IO) {
                persistLocalLockoutRecord(cleared, activeAccountKey)
            }

            // Enforce vault TOTP 2FA if configured (never bypass 2FA through Autofill!).
            val totpCfg = settings.totp
            if (totpCfg?.enabled == true && totpCfg.secret.isNotBlank()) {
                clearPendingFilePassword()
                pendingFilePasswordChars = filePassword.copyOf()
                pendingTotpConfig = totpCfg
                holder.isBusy = false
                holder.totpCode = ""
                holder.errorMessage = null
                holder.stage = AutofillAuthStage.TOTP_VERIFY
                return
            }

            handedOffToHydrate = true
            hydrateBridgeAndProceed(filePassword, activeSessionTimeoutSeconds)
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Exception) {
            holder.isBusy = false
            holder.errorMessage = "Could not decrypt cached vault entries."
        } finally {
            if (!handedOffToHydrate) {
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
        clearPendingFilePassword()
        pendingTotpConfig = null

        lifecycleScope.launch {
            hydrateBridgeAndProceed(fpCopy, activeSessionTimeoutSeconds)
        }
    }

    private suspend fun hydrateBridgeAndProceed(
        filePassword: CharArray,
        sessionTimeoutSeconds: Int,
    ) {
        val handle = try {
            val manifest = withContext(Dispatchers.IO) {
                runCatching {
                    container.localVaultRepository.readDecryptedManifest(filePassword, activeAccountKey)
                }.getOrNull()
            }
            container.autofillSessionBridge.startOrJoinHydration(
                scope = container.appScope,
                accountKey = activeAccountKey,
                entries = manifest?.entries.orEmpty(),
                trashedIds = activeTrashedIds,
                targetRequest = parsedRequest,
                sessionTimeoutSeconds = sessionTimeoutSeconds,
                filePassword = filePassword,
                readCipher = { localKey, acct ->
                    container.localVaultRepository.readCachedEntryCipher(localKey, acct)
                },
                decryptCipher = { cipher, pw ->
                    container.cryptoEngine.decryptData(cipher, pw)
                },
                maxParallelism = 2,
            )
        } finally {
            Arrays.fill(filePassword, '\u0000')
        }

        startObservingHydrationProgress()

        try {
            handle.tier1Ready.await()
        } catch (ce: CancellationException) {
            if (!currentCoroutineContext().isActive) throw ce
        } finally {
            holder.isBusy = false
        }

        if (!container.autofillSessionBridge.isUnlocked) {
            holder.stage = AutofillAuthStage.UNLOCK
            return
        }

        populatePickerFromBridgeSuspend(autoFillSingleExact = mode != MODE_PICK_ANY)
    }

    private fun startObservingHydrationProgress() {
        hydrationObserverJob?.cancel()
        val bridge = container.autofillSessionBridge
        hydrationObserverJob = lifecycleScope.launch {
            var lastRefreshedCount = -1
            bridge.hydrationProgress.collect { progress ->
                val isActiveForCurrent = progress.active &&
                    progress.totalCount > 0 &&
                    (progress.accountKey == null || progress.accountKey == bridge.activeAccountKey)
                holder.isHydratingRemaining = isActiveForCurrent
                holder.hydrationStatusText = if (isActiveForCurrent) {
                    "Unlocking matching logins… ${progress.decryptedCount}/${progress.totalCount}"
                } else {
                    null
                }

                if (holder.stage == AutofillAuthStage.PICKER && bridge.isUnlocked) {
                    if (progress.decryptedCount != lastRefreshedCount || !isActiveForCurrent) {
                        lastRefreshedCount = progress.decryptedCount
                        val (matched, allLogins) = withContext(Dispatchers.Default) {
                            bridge.matchForRequest(parsedRequest) to
                                bridge.extractAllEligibleLogins(formType = parsedRequest.formType)
                        }
                        val hadMatchesBefore = holder.matchedCandidates.isNotEmpty()
                        holder.matchedCandidates = matched
                        holder.allLogins = allLogins
                        if (!hadMatchesBefore &&
                            matched.isNotEmpty() &&
                            mode != MODE_PICK_ANY &&
                            holder.searchQuery.isBlank()
                        ) {
                            holder.showAllVaultLogins = false
                        }
                    }
                }
            }
        }
    }

    private suspend fun populatePickerFromBridgeSuspend(autoFillSingleExact: Boolean) {
        val bridge = container.autofillSessionBridge
        val (matched, allLogins) = withContext(Dispatchers.Default) {
            val m = bridge.matchForRequest(parsedRequest)
            val all = if (autoFillSingleExact && m.size == 1 && !m[0].requiresOriginVerification) {
                emptyList()
            } else {
                bridge.extractAllEligibleLogins(formType = parsedRequest.formType)
            }
            m to all
        }
        if (autoFillSingleExact && matched.size == 1 && !matched[0].requiresOriginVerification) {
            deliverCandidateResult(matched[0])
            return
        }
        holder.matchedCandidates = matched
        holder.allLogins = allLogins
        holder.showAllVaultLogins = matched.isEmpty() || mode == MODE_PICK_ANY
        holder.stage = AutofillAuthStage.PICKER
    }

    private fun deliverCandidateResult(candidate: AutofillMatchCandidate) {
        container.autofillSessionBridge.touchActivity()
        container.sessionSecurity.grantAutofillReturnGraceWindow()

        val liveOtp = AutofillCandidateMatcher.computeLiveTotp(candidate)
        if (!liveOtp.isNullOrBlank()) {
            // Auto-copy live 2FA code with Android 13+ EXTRA_IS_SENSITIVE & 30s auto-clear!
            container.clipboardManager.copySecret(
                text = liveOtp,
                label = "2FA code (${candidate.displayTitle})",
                seconds = 30,
            )
        }

        val dataset = ENotesMgrAutofillService.buildDirectFillDataset(
            context = this,
            candidate = candidate,
            usernameId = usernameId,
            passwordId = passwordId,
            otpId = otpId,
            liveOtpCode = liveOtp,
        )
        if (dataset == null) {
            finishCancelled()
            return
        }

        val reply = Intent().apply {
            putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset)
        }
        setResult(RESULT_OK, reply)
        finish()
    }

    private fun finishCancelled() {
        setResult(RESULT_CANCELED)
        finish()
    }

    private fun clearPendingFilePassword() {
        pendingFilePasswordChars?.let { Arrays.fill(it, '\u0000') }
        pendingFilePasswordChars = null
    }

    private suspend fun loadLocalLockoutRecord(accountKey: String): LockoutRecord {
        val raw = runCatching { container.localVaultRepository.getLockoutRecordJson(accountKey) }.getOrNull()
        val parsed = LockoutManager.parseDriveLockout(raw)
        if (parsed != null) return parsed
        val localState = runCatching { container.localVaultRepository.getLockoutState(accountKey) }.getOrNull()
        return if (localState != null) {
            LockoutManager.fromLocalStateRecord(
                local = localState,
                defaultSource = "autofill",
                deviceHint = "Android Autofill",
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
        const val EXTRA_MODE: String = "autofill_mode"
        const val EXTRA_TARGET_PACKAGE: String = "autofill_target_package"
        const val EXTRA_IS_VERIFIED_BROWSER: String = "autofill_is_browser"
        const val EXTRA_WEB_SCHEME: String = "autofill_web_scheme"
        const val EXTRA_WEB_DOMAIN: String = "autofill_web_domain"
        const val EXTRA_WEB_ORIGIN: String = "autofill_web_origin"
        const val EXTRA_FORM_TYPE: String = "autofill_form_type"
        const val EXTRA_USERNAME_ID: String = "autofill_username_id"
        const val EXTRA_PASSWORD_ID: String = "autofill_password_id"
        const val EXTRA_OTP_ID: String = "autofill_otp_id"
        const val EXTRA_CANDIDATE_ENTRY_ID: String = "autofill_candidate_entry_id"
        const val EXTRA_CANDIDATE_INDEX: String = "autofill_candidate_index"

        const val MODE_UNLOCK_AND_FILL: String = "unlock_and_fill"
        const val MODE_FILL_AND_COPY_TOTP: String = "fill_and_copy_totp"
        const val MODE_PICK_ANY: String = "pick_any"
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun AutofillAuthOverlay(
    holder: AutofillAuthHolder,
    onDismiss: () -> Unit,
    onOpenMainApp: () -> Unit,
    onBiometricUnlock: () -> Unit,
    onMasterUnlock: () -> Unit,
    onVerifyTotp: () -> Unit,
    onSelectCandidate: (AutofillMatchCandidate) -> Unit,
) {
    val extended = LocalENotesExtendedColors.current

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color.Black.copy(alpha = 0.45f))
            .imePadding()
            .padding(20.dp),
        contentAlignment = Alignment.Center,
    ) {
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 8.dp,
            shadowElevation = 12.dp,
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
                            text = "eNotesMgr Autofill",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                        )
                        if (holder.targetLabel.isNotBlank()) {
                            Text(
                                text = holder.targetLabel,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                }

                when (holder.stage) {
                    AutofillAuthStage.LOADING -> {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                            modifier = Modifier.padding(vertical = 8.dp),
                        ) {
                            CircularProgressIndicator(modifier = Modifier.size(22.dp), strokeWidth = 2.5.dp)
                            Text("Preparing autofill...", style = MaterialTheme.typography.bodyMedium)
                        }
                    }

                    AutofillAuthStage.TAMPER_BLOCKED -> {
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            verticalAlignment = Alignment.Top,
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.WarningAmber,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.error,
                            )
                            Text(
                                text = holder.errorMessage ?: "Autofill blocked due to device security tampering.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.End,
                        ) {
                            Button(onClick = onDismiss) { Text("Close") }
                        }
                    }

                    AutofillAuthStage.NO_TRUSTED_VAULT -> {
                        Text(
                            text = "Open eNotesMgr and enable \"Trust this device\" to unlock your encrypted vault for offline Android Autofill.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        FlowRow(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            TextButton(onClick = onDismiss) { Text("Cancel") }
                            Button(onClick = onOpenMainApp) { Text("Open eNotesMgr") }
                        }
                    }

                    AutofillAuthStage.UNLOCK -> {
                        if (holder.accountEmail.isNotBlank()) {
                            Text(
                                text = holder.accountEmail,
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        if (holder.unlockPlan.showTwoFactorBadge) {
                            Surface(
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(12.dp),
                                color = MaterialTheme.colorScheme.secondaryContainer,
                                contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.Shield,
                                        contentDescription = null,
                                        modifier = Modifier.size(18.dp),
                                    )
                                    Text(
                                        text = "2-Factor Unlock: Master Password + Biometrics required",
                                        style = MaterialTheme.typography.bodySmall,
                                        fontWeight = FontWeight.Medium,
                                    )
                                }
                            }
                        }
                        if (holder.unlockPlan.showMasterPasswordInput) {
                            SecureOutlinedTextField(
                                value = holder.masterPassword,
                                onValueChange = {
                                    holder.masterPassword = it
                                    holder.errorMessage = null
                                },
                                label = { Text("Master Password") },
                                isPassword = true,
                                passwordVisible = holder.masterVisible,
                                onTogglePasswordVisibility = { holder.masterVisible = !holder.masterVisible },
                                singleLine = true,
                                imeAction = ImeAction.Done,
                                keyboardActions = KeyboardActions(onDone = { onMasterUnlock() }),
                                modifier = Modifier.fillMaxWidth(),
                            )
                            holder.errorMessage?.let { err ->
                                Text(
                                    text = err,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error,
                                )
                            }
                            FlowRow(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Button(
                                    onClick = onMasterUnlock,
                                    enabled = !holder.isBusy && holder.masterPassword.isNotEmpty(),
                                ) {
                                    Icon(
                                        imageVector = if (holder.unlockPlan.requireBiometricAfterMaster) {
                                            Icons.Rounded.Fingerprint
                                        } else {
                                            Icons.Rounded.Lock
                                        },
                                        contentDescription = null,
                                        modifier = Modifier.size(18.dp),
                                    )
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text(
                                        text = if (holder.isBusy) {
                                            if (holder.unlockPlan.requireBiometricAfterMaster) "Verifying..." else "Unlocking..."
                                        } else {
                                            holder.unlockPlan.primaryButtonLabel
                                        },
                                    )
                                }
                            }
                        } else {
                            holder.errorMessage?.let { err ->
                                Text(
                                    text = err,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error,
                                )
                            }
                            Button(
                                onClick = onBiometricUnlock,
                                enabled = !holder.isBusy,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 48.dp),
                                shape = RoundedCornerShape(14.dp),
                            ) {
                                if (holder.isBusy) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(18.dp),
                                        strokeWidth = 2.dp,
                                        color = MaterialTheme.colorScheme.onPrimary,
                                    )
                                    Spacer(modifier = Modifier.width(8.dp))
                                    Text("Unlocking...")
                                } else {
                                    Icon(
                                        imageVector = Icons.Rounded.Fingerprint,
                                        contentDescription = null,
                                        modifier = Modifier.size(18.dp),
                                    )
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text(
                                        text = holder.unlockPlan.primaryButtonLabel,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            }
                            Text(
                                text = "Biometrics Only unlock is active on this device.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.End,
                        ) {
                            TextButton(onClick = onDismiss) { Text("Cancel") }
                        }
                    }

                    AutofillAuthStage.TOTP_VERIFY -> {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Shield,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                            )
                            Text(
                                text = "Enter your 6-digit authenticator code to continue.",
                                style = MaterialTheme.typography.bodyMedium,
                            )
                        }
                        OutlinedTextField(
                            value = holder.totpCode,
                            onValueChange = {
                                holder.totpCode = it.filter { ch -> ch.isDigit() }.take(8)
                                holder.errorMessage = null
                            },
                            label = { Text("6-digit TOTP code") },
                            singleLine = true,
                            keyboardOptions = KeyboardOptions(
                                keyboardType = KeyboardType.Number,
                                imeAction = ImeAction.Done,
                            ),
                            keyboardActions = KeyboardActions(onDone = { onVerifyTotp() }),
                            modifier = Modifier.fillMaxWidth(),
                        )
                        holder.errorMessage?.let { err ->
                            Text(
                                text = err,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.End,
                        ) {
                            TextButton(onClick = onDismiss) { Text("Cancel") }
                            Spacer(modifier = Modifier.width(8.dp))
                            Button(
                                onClick = onVerifyTotp,
                                enabled = !holder.isBusy && holder.totpCode.length >= 6,
                            ) {
                                Text("Verify")
                            }
                        }
                    }

                    AutofillAuthStage.PICKER -> {
                        AutofillCandidatePickerBody(
                            holder = holder,
                            warningTint = extended.sensitive,
                            onSelectCandidate = onSelectCandidate,
                            onDismiss = onDismiss,
                        )
                    }
                }
            }
        }
    }
}

@Composable
internal fun AutofillCandidatePickerBody(
    holder: AutofillAuthHolder,
    warningTint: Color,
    onSelectCandidate: (AutofillMatchCandidate) -> Unit,
    onDismiss: () -> Unit,
) {
    val displayed = if (holder.showAllVaultLogins) {
        val q = holder.searchQuery.trim().lowercase()
        if (q.isEmpty()) {
            holder.allLogins
        } else {
            holder.allLogins.filter { c ->
                c.displayTitle.lowercase().contains(q) ||
                    c.username.lowercase().contains(q) ||
                    c.matchedDomain.lowercase().contains(q)
            }
        }
    } else {
        holder.matchedCandidates
    }
    val statusText = holder.hydrationStatusText

    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        if (holder.showAllVaultLogins) {
            OutlinedTextField(
                value = holder.searchQuery,
                onValueChange = { holder.searchQuery = it },
                placeholder = { Text("Filter non-sensitive logins...") },
                leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        }

        if (holder.isHydratingRemaining && !statusText.isNullOrBlank()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                CircularProgressIndicator(
                    modifier = Modifier.size(16.dp),
                    strokeWidth = 2.dp,
                )
                Text(
                    text = statusText,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }

        if (displayed.isEmpty()) {
            Text(
                text = "No matching non-sensitive logins found. Locked Sensitive Notes are excluded from Autofill.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        } else {
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 280.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                itemsIndexed(
                    items = displayed,
                    key = { index, item -> "${index}_${item.entryId}_${item.username}" },
                ) { _, item ->
                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onSelectCandidate(item) },
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    ) {
                        Column(
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                            verticalArrangement = Arrangement.spacedBy(2.dp),
                        ) {
                            Text(
                                text = item.displayTitle,
                                style = MaterialTheme.typography.titleSmall,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = item.displaySubtitle,
                                style = MaterialTheme.typography.bodySmall,
                                color = if (item.requiresOriginVerification) {
                                    warningTint
                                } else {
                                    MaterialTheme.colorScheme.onSurfaceVariant
                                },
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                }
            }
        }

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (holder.matchedCandidates.isNotEmpty()) {
                OutlinedButton(
                    onClick = { holder.showAllVaultLogins = !holder.showAllVaultLogins },
                ) {
                    Text(if (holder.showAllVaultLogins) "Show Matches" else "Search All")
                }
            } else {
                Spacer(modifier = Modifier.width(1.dp))
            }
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    }
}
