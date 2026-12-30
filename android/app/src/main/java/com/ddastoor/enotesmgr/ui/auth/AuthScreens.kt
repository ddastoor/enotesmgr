package com.ddastoor.enotesmgr.ui.auth

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Login
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.GppBad
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.RadioButtonUnchecked
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusDirection
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material3.FilterChip
import com.ddastoor.enotesmgr.core.crypto.PasswordRules
import com.ddastoor.enotesmgr.core.lockout.LockoutManager
import com.ddastoor.enotesmgr.data.model.VaultUnlockMode
import com.ddastoor.enotesmgr.security.GraduatedThreatAssessment
import com.ddastoor.enotesmgr.ui.components.SecureOutlinedTextField
import com.ddastoor.enotesmgr.ui.theme.LocalENotesExtendedColors
import com.ddastoor.enotesmgr.viewmodel.MandatoryRecoveryReminder
import com.ddastoor.enotesmgr.viewmodel.PendingMissingConfigDecision
import com.ddastoor.enotesmgr.viewmodel.PendingReconnectMasterVerify
import com.ddastoor.enotesmgr.viewmodel.PendingRecoveryReset
import com.ddastoor.enotesmgr.viewmodel.PendingReplaceTrustedAccount
import com.ddastoor.enotesmgr.viewmodel.PendingTotpChallenge
import com.ddastoor.enotesmgr.viewmodel.RecoveryCodesFlowState
import com.ddastoor.enotesmgr.viewmodel.VaultScreen
import com.ddastoor.enotesmgr.viewmodel.VaultUiState
import com.ddastoor.enotesmgr.viewmodel.VaultViewModel
import java.text.DateFormat
import java.util.Date

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun LoginScreen(
    uiState: VaultUiState,
    onSignInWithGoogle: () -> Unit,
    onUnlockOffline: () -> Unit,
    onDismissNotice: () -> Unit,
    onSelectOfflineAccount: (String) -> Unit = {},
    onOpenAccountSwitcher: () -> Unit = {},
) {
    val isBusy = uiState.busyMessage != null || uiState.isInitializing

    AuthCardScaffold {
        BrandHeader(
            subtitle = "Zero-knowledge encrypted notes on Google Drive",
        )

        Spacer(modifier = Modifier.height(20.dp))

        if (!uiState.loginNotice.isNullOrBlank()) {
            AuthNoticeCard(
                message = uiState.loginNotice,
                onDismiss = onDismissNotice,
            )
            Spacer(modifier = Modifier.height(14.dp))
        }

        if (!uiState.inlineError.isNullOrBlank()) {
            AuthErrorCard(message = uiState.inlineError)
            Spacer(modifier = Modifier.height(14.dp))
        }

        Button(
            onClick = onSignInWithGoogle,
            enabled = !isBusy,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 52.dp),
            shape = RoundedCornerShape(16.dp),
        ) {
            if (isBusy) {
                CircularProgressIndicator(
                    modifier = Modifier.size(18.dp),
                    strokeWidth = 2.dp,
                    color = MaterialTheme.colorScheme.onPrimary,
                )
                Spacer(modifier = Modifier.width(10.dp))
                Text(
                    text = uiState.busyMessage ?: "Initializing...",
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            } else {
                Icon(
                    imageVector = Icons.AutoMirrored.Rounded.Login,
                    contentDescription = null,
                    modifier = Modifier.size(20.dp),
                )
                Spacer(modifier = Modifier.width(10.dp))
                Text(
                    text = "Login with Google",
                    style = MaterialTheme.typography.labelLarge,
                )
            }
        }

        if (uiState.hasTrustedDeviceMeta || uiState.trustedAccounts.isNotEmpty()) {
            Spacer(modifier = Modifier.height(12.dp))
            FilledTonalButton(
                onClick = onUnlockOffline,
                enabled = !isBusy,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 50.dp),
                shape = RoundedCornerShape(16.dp),
            ) {
                Icon(
                    imageVector = Icons.Rounded.CloudOff,
                    contentDescription = null,
                    modifier = Modifier.size(19.dp),
                )
                Spacer(modifier = Modifier.width(10.dp))
                Text(
                    text = "Unlock offline on this device",
                    style = MaterialTheme.typography.labelLarge,
                )
            }
            if (uiState.trustedAccounts.size > 1) {
                Spacer(modifier = Modifier.height(8.dp))
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    uiState.trustedAccounts.forEach { acct ->
                        FilterChip(
                            selected = acct.accountKey == uiState.activeAccountKey,
                            onClick = { onSelectOfflineAccount(acct.accountKey) },
                            label = {
                                Text(
                                    text = acct.accountEmail,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            },
                        )
                    }
                }
            } else {
                val trustedEmail = uiState.trustedAccountEmail?.takeIf { it.isNotBlank() }
                if (trustedEmail != null) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = "Cached offline vault for $trustedEmail",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }

            Spacer(modifier = Modifier.height(10.dp))
            OutlinedButton(
                onClick = onOpenAccountSwitcher,
                enabled = !isBusy,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
            ) {
                Icon(
                    imageVector = Icons.Rounded.Devices,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = "Switch Vault Account / Add Google Account",
                    textAlign = TextAlign.Center,
                )
            }
        }

        Spacer(modifier = Modifier.height(20.dp))
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        Spacer(modifier = Modifier.height(14.dp))
        Text(
            text = "All notes and settings are encrypted locally with Argon2id + XSalsa20-Poly1305 before leaving this device.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
            modifier = Modifier.fillMaxWidth(),
        )
    }
}

@Composable
fun SetupScreen(
    uiState: VaultUiState,
    onFinishSetup: (master: String, confirm: String, trustDevice: Boolean) -> Unit,
    onCancel: () -> Unit,
) {
    val focusManager = LocalFocusManager.current
    val isBusy = uiState.busyMessage != null

    // Secrets stay in plain in-memory remember (never rememberSaveable / Bundle).
    var masterPassword by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var showMaster by remember { mutableStateOf(false) }
    var showConfirm by remember { mutableStateOf(false) }
    var trustDevice by remember { mutableStateOf(false) }

    val hasMinLength = masterPassword.length >= PasswordRules.MIN_MASTER_PASSWORD_LENGTH
    val hasDigit = masterPassword.any { it in '0'..'9' }
    val isNot16Digits = !PasswordRules.isRecoveryCodeFormat(masterPassword)
    val matchesConfirm = confirmPassword.isNotEmpty() && masterPassword == confirmPassword

    val submit: () -> Unit = {
        if (!isBusy && masterPassword.isNotEmpty() && confirmPassword.isNotEmpty()) {
            focusManager.clearFocus()
            onFinishSetup(masterPassword, confirmPassword, trustDevice)
        }
    }

    AuthCardScaffold {
        BrandHeader(subtitle = "Create your Master Password")

        if (uiState.userEmail.isNotBlank()) {
            Spacer(modifier = Modifier.height(10.dp))
            AccountEmailPill(email = uiState.userEmail)
        }

        Spacer(modifier = Modifier.height(16.dp))

        if (!uiState.inlineError.isNullOrBlank()) {
            AuthErrorCard(message = uiState.inlineError)
            Spacer(modifier = Modifier.height(14.dp))
        }

        SecureOutlinedTextField(
            value = masterPassword,
            onValueChange = { masterPassword = it },
            modifier = Modifier.fillMaxWidth(),
            label = { Text("Master Password") },
            leadingIcon = { Icon(Icons.Rounded.Lock, contentDescription = null) },
            isPassword = true,
            passwordVisible = showMaster,
            onTogglePasswordVisibility = { showMaster = !showMaster },
            enabled = !isBusy,
            imeAction = ImeAction.Next,
            keyboardActions = KeyboardActions(
                onNext = { focusManager.moveFocus(FocusDirection.Down) },
            ),
        )

        Spacer(modifier = Modifier.height(12.dp))

        SecureOutlinedTextField(
            value = confirmPassword,
            onValueChange = { confirmPassword = it },
            modifier = Modifier.fillMaxWidth(),
            label = { Text("Confirm Master Password") },
            leadingIcon = { Icon(Icons.Rounded.Key, contentDescription = null) },
            isPassword = true,
            passwordVisible = showConfirm,
            onTogglePasswordVisibility = { showConfirm = !showConfirm },
            enabled = !isBusy,
            imeAction = ImeAction.Done,
            keyboardActions = KeyboardActions(onDone = { submit() }),
        )

        Spacer(modifier = Modifier.height(12.dp))

        PasswordRulesChecklist(
            hasMinLength = hasMinLength,
            hasDigit = hasDigit,
            isNot16Digits = isNot16Digits,
            matchesConfirm = matchesConfirm,
            hasInput = masterPassword.isNotEmpty(),
        )

        Spacer(modifier = Modifier.height(12.dp))

        TrustDeviceCheckboxRow(
            checked = trustDevice,
            enabled = !isBusy,
            label = "Trust this device (skip Google sign-in & enable offline read-only access)",
            onCheckedChange = { trustDevice = it },
        )

        Spacer(modifier = Modifier.height(16.dp))

        Button(
            onClick = submit,
            enabled = !isBusy && masterPassword.isNotEmpty() && confirmPassword.isNotEmpty(),
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 52.dp),
            shape = RoundedCornerShape(16.dp),
        ) {
            if (isBusy) {
                CircularProgressIndicator(
                    modifier = Modifier.size(18.dp),
                    strokeWidth = 2.dp,
                    color = MaterialTheme.colorScheme.onPrimary,
                )
                Spacer(modifier = Modifier.width(10.dp))
                Text(
                    text = uiState.busyMessage ?: "Setting up...",
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            } else {
                Text(
                    text = "Finish Setup",
                    style = MaterialTheme.typography.labelLarge,
                )
            }
        }

        Spacer(modifier = Modifier.height(8.dp))

        TextButton(
            onClick = onCancel,
            enabled = !isBusy,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Cancel")
        }
    }
}

@Stable
private class UnlockScreenInputHolder(defaultTrust: Boolean) {
    var passwordInput by mutableStateOf("")
    var overrideKeyInput by mutableStateOf("")
    var showPassword by mutableStateOf(false)
    var trustDevice by mutableStateOf(defaultTrust)
    var showForgetConfirm by mutableStateOf(false)
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun UnlockScreen(
    uiState: VaultUiState,
    biometricAvailable: Boolean,
    onUnlockPassword: (input: String, trustDevice: Boolean) -> Unit,
    onBiometricClick: () -> Unit,
    onSignInWithGoogle: () -> Unit,
    onForgetDevice: () -> Unit,
    onCancelOnline: () -> Unit,
    onUnlockWithOverrideKey: (String) -> Unit = {},
    onPickOverrideKeyFile: () -> Unit = {},
    onSelectOfflineAccount: (String) -> Unit = {},
    onOpenAccountSwitcher: () -> Unit = {},
    onUnlockMasterAndBiometric: ((input: String, trustDevice: Boolean) -> Unit)? = null,
) {
    val focusManager = LocalFocusManager.current
    val extended = LocalENotesExtendedColors.current
    val isBusy = uiState.busyMessage != null
    val isOffline = uiState.isOffline
    val lockout = uiState.lockout
    val isLockedOut = lockout.locked
    val cooldownActive = !isLockedOut && lockout.cooldownRemainingMs > 0L

    // Secrets kept strictly in ephemeral volatile remember holder (never rememberSaveable).
    val inputs = remember(uiState.defaultTrustDeviceChecked, uiState.userEmail, uiState.activeAccountKey) {
        UnlockScreenInputHolder(uiState.defaultTrustDeviceChecked)
    }

    val effectiveUnlockMode = if (biometricAvailable && uiState.biometricEnrolled) {
        uiState.localSecurityPrefs.unlockMode
    } else {
        VaultUnlockMode.MASTER_PASSWORD_ONLY
    }
    val isBiometricPrimaryMode = !isLockedOut && !cooldownActive && effectiveUnlockMode == VaultUnlockMode.BIOMETRICS
    val isTwoFactorMode = !isLockedOut && !cooldownActive && effectiveUnlockMode == VaultUnlockMode.MASTER_AND_BIOMETRICS

    val submit: () -> Unit = {
        if (!isBusy && !cooldownActive && inputs.passwordInput.isNotEmpty()) {
            focusManager.clearFocus()
            if (isTwoFactorMode && onUnlockMasterAndBiometric != null) {
                onUnlockMasterAndBiometric(inputs.passwordInput, inputs.trustDevice)
            } else {
                onUnlockPassword(inputs.passwordInput, inputs.trustDevice)
            }
        }
    }

    AuthCardScaffold {
        // Privacy-safe lockout invariant: when locked, NEVER disclose account email or display name!
        BrandHeader(
            title = if (isLockedOut) (lockout.displayCopy?.title ?: "Vault Locked") else "Unlock eNotesMgr",
            subtitle = if (isLockedOut) {
                null
            } else if (uiState.fullName.isNotBlank()) {
                "Welcome back, ${uiState.fullName}"
            } else {
                null
            },
        )

        Spacer(modifier = Modifier.height(10.dp))

        if (!isLockedOut && isOffline) {
            Surface(
                shape = CircleShape,
                color = extended.sensitiveContainer,
                contentColor = extended.onSensitiveContainer,
                border = BorderStroke(1.dp, extended.sensitive.copy(alpha = 0.4f)),
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.CloudOff,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                    Text(
                        text = "Offline Trusted Vault",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        softWrap = false,
                    )
                }
            }
            Spacer(modifier = Modifier.height(8.dp))
        }

        if (!isLockedOut && uiState.userEmail.isNotBlank()) {
            AccountEmailPill(email = uiState.userEmail)
        }

        if (!isLockedOut && isOffline && uiState.trustedAccounts.size > 1) {
            Spacer(modifier = Modifier.height(8.dp))
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                uiState.trustedAccounts.forEach { acct ->
                    FilterChip(
                        selected = acct.accountKey == uiState.activeAccountKey,
                        onClick = { onSelectOfflineAccount(acct.accountKey) },
                        label = {
                            Text(
                                text = acct.accountEmail,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                    )
                }
            }
        }

        if (!isLockedOut && isOffline && uiState.lastSyncAt != null) {
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "Last synced ${formatAuthTimestamp(uiState.lastSyncAt)}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
        }

        Spacer(modifier = Modifier.height(16.dp))

        if (!uiState.loginNotice.isNullOrBlank()) {
            AuthNoticeCard(message = uiState.loginNotice, onDismiss = null)
            Spacer(modifier = Modifier.height(12.dp))
        }

        if (cooldownActive) {
            AuthErrorCard(
                message = "Too many failed attempts. Try again in ${LockoutManager.formatCooldown(lockout.cooldownRemainingMs)}.",
            )
            Spacer(modifier = Modifier.height(12.dp))
        } else if (!uiState.inlineError.isNullOrBlank()) {
            AuthErrorCard(message = uiState.inlineError)
            Spacer(modifier = Modifier.height(12.dp))
        } else if (isLockedOut) {
            AuthErrorCard(
                message = lockout.displayCopy?.body
                    ?: "Too many failed unlock attempts. Enter a Recovery Code or your Local Override Key to unlock.",
            )
            Spacer(modifier = Modifier.height(12.dp))
        }

        if (isLockedOut) {
            // Privacy-safe Lockout recovery inputs: 16-digit Recovery Code OR 160-bit Override .key
            if (!isOffline) {
                SecureOutlinedTextField(
                    value = inputs.passwordInput,
                    onValueChange = { inputs.passwordInput = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("16-Digit Recovery Code") },
                    supportingText = { Text("Resets your Master Password and clears the lockout.") },
                    leadingIcon = { Icon(Icons.Rounded.Key, contentDescription = null) },
                    enabled = !isBusy,
                    imeAction = ImeAction.Done,
                    keyboardActions = KeyboardActions(onDone = { submit() }),
                )
                Spacer(modifier = Modifier.height(10.dp))
                Button(
                    onClick = submit,
                    enabled = !isBusy && inputs.passwordInput.isNotBlank(),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp),
                    shape = RoundedCornerShape(14.dp),
                ) {
                    Text("Unlock with Recovery Code")
                }
                Spacer(modifier = Modifier.height(14.dp))
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Spacer(modifier = Modifier.height(14.dp))
            }

            SecureOutlinedTextField(
                value = inputs.overrideKeyInput,
                onValueChange = { inputs.overrideKeyInput = it },
                modifier = Modifier.fillMaxWidth(),
                label = { Text("Local Override Key (32-char Base32)") },
                supportingText = { Text("Paste your Override Key or load your saved .key file.") },
                leadingIcon = { Icon(Icons.Rounded.Shield, contentDescription = null) },
                enabled = !isBusy,
                imeAction = ImeAction.Done,
                keyboardActions = KeyboardActions(
                    onDone = {
                        if (inputs.overrideKeyInput.isNotBlank()) {
                            onUnlockWithOverrideKey(inputs.overrideKeyInput)
                        }
                    },
                ),
            )
            Spacer(modifier = Modifier.height(8.dp))
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedButton(
                    onClick = onPickOverrideKeyFile,
                    enabled = !isBusy,
                    shape = RoundedCornerShape(14.dp),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Icon(Icons.Rounded.FileOpen, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Load .key")
                }
                FilledTonalButton(
                    onClick = { onUnlockWithOverrideKey(inputs.overrideKeyInput) },
                    enabled = !isBusy && inputs.overrideKeyInput.isNotBlank(),
                    shape = RoundedCornerShape(14.dp),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Text("Clear Lockout")
                }
            }
        } else {
            if (isBiometricPrimaryMode) {
                Button(
                    onClick = onBiometricClick,
                    enabled = !isBusy,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 52.dp),
                    shape = RoundedCornerShape(16.dp),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Fingerprint,
                        contentDescription = null,
                        modifier = Modifier.size(22.dp),
                    )
                    Spacer(modifier = Modifier.width(10.dp))
                    Text(
                        text = "Unlock with Biometrics",
                        style = MaterialTheme.typography.labelLarge,
                        textAlign = TextAlign.Center,
                    )
                }

                Spacer(modifier = Modifier.height(14.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    HorizontalDivider(
                        modifier = Modifier.weight(1f),
                        color = MaterialTheme.colorScheme.outlineVariant,
                    )
                    Text(
                        text = "or Master Password",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    HorizontalDivider(
                        modifier = Modifier.weight(1f),
                        color = MaterialTheme.colorScheme.outlineVariant,
                    )
                }
                Spacer(modifier = Modifier.height(12.dp))
            }

            if (isTwoFactorMode) {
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
                            imageVector = Icons.Rounded.Security,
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
                Spacer(modifier = Modifier.height(12.dp))
            }

            SecureOutlinedTextField(
                value = inputs.passwordInput,
                onValueChange = { inputs.passwordInput = it },
                modifier = Modifier.fillMaxWidth(),
                label = {
                    Text(
                        if (isOffline) "Master Password" else "Master Password or 16-digit Recovery Code",
                    )
                },
                supportingText = {
                    Text(
                        when {
                            isTwoFactorMode && isOffline ->
                                "Enter your Master Password, then confirm with Class-3 biometrics."
                            isTwoFactorMode ->
                                "Enter your Master Password to continue to biometrics, or a 16-digit recovery code to reset."
                            isOffline ->
                                "Offline access — edits queue locally and sync automatically when online."
                            else ->
                                "Enter your Master Password, or a 16-digit recovery code to reset it."
                        },
                    )
                },
                leadingIcon = { Icon(Icons.Rounded.Lock, contentDescription = null) },
                isPassword = true,
                passwordVisible = inputs.showPassword,
                onTogglePasswordVisibility = { inputs.showPassword = !inputs.showPassword },
                isError = !uiState.inlineError.isNullOrBlank(),
                enabled = !isBusy && !cooldownActive,
                imeAction = ImeAction.Done,
                keyboardActions = KeyboardActions(onDone = { submit() }),
            )

            if (!isOffline) {
                Spacer(modifier = Modifier.height(8.dp))
                TrustDeviceCheckboxRow(
                    checked = inputs.trustDevice,
                    enabled = !isBusy,
                    label = "Trust this device (skip Google sign-in & enable offline vault access)",
                    onCheckedChange = { inputs.trustDevice = it },
                )
            }

            Spacer(modifier = Modifier.height(16.dp))

            if (isBiometricPrimaryMode) {
                FilledTonalButton(
                    onClick = submit,
                    enabled = !isBusy && !cooldownActive && inputs.passwordInput.isNotEmpty(),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 50.dp),
                    shape = RoundedCornerShape(16.dp),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
                ) {
                    if (isBusy) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp,
                        )
                        Spacer(modifier = Modifier.width(10.dp))
                        Text(
                            text = uiState.busyMessage ?: "Unlocking...",
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    } else {
                        Text(
                            text = "Unlock",
                            style = MaterialTheme.typography.labelLarge,
                        )
                    }
                }
            } else {
                Button(
                    onClick = submit,
                    enabled = !isBusy && !cooldownActive && inputs.passwordInput.isNotEmpty(),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 52.dp),
                    shape = RoundedCornerShape(16.dp),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
                ) {
                    if (isBusy) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.onPrimary,
                        )
                        Spacer(modifier = Modifier.width(10.dp))
                        Text(
                            text = uiState.busyMessage ?: "Unlocking...",
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    } else if (cooldownActive) {
                        Text(
                            text = "Wait ${LockoutManager.formatCooldown(lockout.cooldownRemainingMs)}",
                            style = MaterialTheme.typography.labelLarge,
                            textAlign = TextAlign.Center,
                        )
                    } else if (isTwoFactorMode) {
                        Icon(
                            imageVector = Icons.Rounded.Fingerprint,
                            contentDescription = null,
                            modifier = Modifier.size(20.dp),
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "Verify & Continue to Biometrics",
                            style = MaterialTheme.typography.labelLarge,
                            textAlign = TextAlign.Center,
                        )
                    } else {
                        Text(
                            text = "Unlock",
                            style = MaterialTheme.typography.labelLarge,
                        )
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(14.dp))
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        Spacer(modifier = Modifier.height(10.dp))

        if (!isLockedOut) {
            OutlinedButton(
                onClick = onOpenAccountSwitcher,
                enabled = !isBusy,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
            ) {
                Icon(
                    imageVector = Icons.Rounded.Devices,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = "Switch Vault Account / Add Google Account",
                    textAlign = TextAlign.Center,
                )
            }
            Spacer(modifier = Modifier.height(8.dp))
        }

        if (isOffline) {
            OutlinedButton(
                onClick = onSignInWithGoogle,
                enabled = !isBusy,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
            ) {
                Icon(
                    imageVector = Icons.AutoMirrored.Rounded.Login,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text("Sign in with Google")
            }

            Spacer(modifier = Modifier.height(6.dp))

            TextButton(
                onClick = { inputs.showForgetConfirm = true },
                enabled = !isBusy,
                colors = ButtonDefaults.textButtonColors(
                    contentColor = MaterialTheme.colorScheme.error,
                ),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Icon(
                    imageVector = Icons.Rounded.DeleteForever,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text("Forget this device")
            }
        } else {
            TextButton(
                onClick = onCancelOnline,
                enabled = !isBusy,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("Cancel")
            }
        }
    }

    if (inputs.showForgetConfirm) {
        AlertDialog(
            onDismissRequest = { inputs.showForgetConfirm = false },
            modifier = Modifier
                .imePadding()
                .fillMaxWidth(0.94f)
                .widthIn(max = 520.dp),
            properties = DialogProperties(usePlatformDefaultWidth = false),
            icon = {
                Icon(
                    imageVector = Icons.Rounded.DeleteForever,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.error,
                )
            },
            title = { Text("Forget this device?") },
            text = {
                Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                    Text(
                        "This clears all locally cached notes, offline settings, and biometric unlock keys on this device. " +
                            "Your encrypted notes on Google Drive will NOT be affected.",
                    )
                }
            },
            confirmButton = {
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    TextButton(
                        onClick = { inputs.showForgetConfirm = false },
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                    ) {
                        Text("Cancel")
                    }
                    Button(
                        onClick = {
                            inputs.showForgetConfirm = false
                            onForgetDevice()
                        },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.error,
                            contentColor = MaterialTheme.colorScheme.onError,
                        ),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        Text("Forget device")
                    }
                }
            },
        )
    }
}

@Composable
fun RootBlockedScreen(
    findings: List<String>,
    onExit: () -> Unit,
    assessment: GraduatedThreatAssessment? = null,
) {
    val isActiveTampering = assessment?.hardBlockFindings?.isNotEmpty() == true
    val titleText = if (isActiveTampering) "Security Tamper Blocked" else "Unlock Blocked"
    val explanationText = assessment?.summary ?: if (isActiveTampering) {
        "eNotesMgr detected active tampering or instrumentation (debugger, ptrace, Frida, or Xposed) " +
            "and refused to unlock to protect your encryption keys."
    } else {
        "eNotesMgr detected root, USB debugging, suspicious accessibility overlay, or tamper indicators " +
            "while \"Hard-Block Unlock on Root / USB Debugging / Suspicious Overlays\" is enabled."
    }
    val displayFindings = assessment?.findingMessages?.ifEmpty { findings } ?: findings

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.background,
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .systemBarsPadding()
                .verticalScroll(rememberScrollState())
                .padding(20.dp),
            contentAlignment = Alignment.Center,
        ) {
            ElevatedCard(
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 460.dp),
                shape = RoundedCornerShape(28.dp),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(24.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Box(
                        modifier = Modifier
                            .size(80.dp)
                            .clip(CircleShape)
                            .background(MaterialTheme.colorScheme.errorContainer),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.GppBad,
                            contentDescription = "Unlock blocked",
                            tint = MaterialTheme.colorScheme.error,
                            modifier = Modifier.size(44.dp),
                        )
                    }

                    Spacer(modifier = Modifier.height(20.dp))

                    Text(
                        text = titleText,
                        style = MaterialTheme.typography.headlineMedium,
                        color = MaterialTheme.colorScheme.error,
                        textAlign = TextAlign.Center,
                    )

                    Spacer(modifier = Modifier.height(8.dp))

                    Text(
                        text = explanationText,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                    )

                    Spacer(modifier = Modifier.height(18.dp))

                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(16.dp),
                        color = MaterialTheme.colorScheme.errorContainer,
                        contentColor = MaterialTheme.colorScheme.onErrorContainer,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.4f)),
                    ) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Text(
                                text = "Detected indicators",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold,
                            )
                            val items = displayFindings.ifEmpty { listOf("Device runtime integrity check failed.") }
                            items.forEach { finding ->
                                Text(
                                    text = "• $finding",
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(22.dp))

                    Button(
                        onClick = onExit,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 52.dp),
                        shape = RoundedCornerShape(16.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.error,
                            contentColor = MaterialTheme.colorScheme.onError,
                        ),
                    ) {
                        Text(
                            text = "Exit eNotesMgr",
                            style = MaterialTheme.typography.labelLarge,
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun AuthDialogsHost(
    uiState: VaultUiState,
    viewModel: VaultViewModel,
    onSaveRecoveryCodesFile: (fileName: String, content: String) -> Unit,
) {
    val isBusy = uiState.busyMessage != null

    uiState.pendingTotpChallenge?.let { challenge ->
        TotpChallengeDialog(
            challenge = challenge,
            isBusy = isBusy,
            onVerify = { code -> viewModel.submitTotpCode(code) },
            onCancel = { viewModel.cancelTotpChallenge() },
        )
    }

    uiState.pendingRecoveryReset?.let { reset ->
        RecoveryPasswordResetDialog(
            reset = reset,
            isBusy = isBusy,
            onConfirm = { newPwd, confirmPwd, disableTotp ->
                viewModel.confirmRecoveryPasswordReset(newPwd, confirmPwd, disableTotp)
            },
            onCancel = { viewModel.cancelRecoveryReset() },
        )
    }

    uiState.pendingReconnectMasterVerify?.let { verify ->
        ReconnectMasterVerifyDialog(
            verify = verify,
            isBusy = isBusy,
            onSubmit = { pwd -> viewModel.submitReconnectMasterPassword(pwd) },
            onCancel = { viewModel.cancelReconnectMasterVerify() },
        )
    }

    uiState.pendingMissingConfigDecision?.let { decision ->
        MissingConfigDecisionDialog(
            decision = decision,
            onLogout = { viewModel.logout(forceLogin = true) },
            onSetupNew = { viewModel.confirmSetupOverOrphanedNotes() },
        )
    }

    uiState.pendingReplaceTrustedAccount?.let { pending ->
        ReplaceTrustedAccountDialog(
            pending = pending,
            onReplace = { viewModel.confirmReplaceTrustedAccount(true) },
            onKeepExisting = { viewModel.confirmReplaceTrustedAccount(false) },
        )
    }

    uiState.mandatoryRecoveryReminder?.let { reminder ->
        MandatoryRecoveryReminderDialog(
            reminder = reminder,
            isBusy = isBusy,
            onGenerateNow = { viewModel.regenerateRecoveryCodes() },
            onLogout = { viewModel.logout(forceLogin = true) },
        )
    }

    // When screen == RECOVERY_CODES, RecoveryCodesScreen presents the full-page view directly.
    // On any other screen, AuthDialogsHost surfaces the mandatory 10-codes modal sheet/dialog.
    val flow = uiState.recoveryCodesFlow
    if (flow != null && uiState.screen != VaultScreen.RECOVERY_CODES) {
        GeneratedRecoveryCodesDialog(
            flow = flow,
            isBusy = isBusy,
            onSaveToFile = {
                onSaveRecoveryCodesFile(flow.filename, flow.codes.joinToString("\n") + "\n")
            },
            onCopyAll = {
                viewModel.copySecret(
                    text = flow.codes.joinToString("\n"),
                    label = "Recovery codes",
                    seconds = 30,
                )
            },
            onConfirmSaved = { viewModel.confirmRecoveryCodesSaved() },
        )
    }
}

// ---- Auth Dialog Implementations --------------------------------------------

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun TotpChallengeDialog(
    challenge: PendingTotpChallenge,
    isBusy: Boolean,
    onVerify: (String) -> Unit,
    onCancel: () -> Unit,
) {
    var code by remember { mutableStateOf("") }
    val digitsOnly = code.filter { it in '0'..'9' }

    val submit: () -> Unit = {
        if (!isBusy && digitsOnly.length == 6) {
            onVerify(digitsOnly)
        }
    }

    AlertDialog(
        onDismissRequest = { if (!isBusy) onCancel() },
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(
            dismissOnClickOutside = false,
            dismissOnBackPress = !isBusy,
            usePlatformDefaultWidth = false,
        ),
        icon = {
            Icon(
                imageVector = Icons.Rounded.Shield,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
            )
        },
        title = {
            Text(
                text = if (challenge.forReconnect) {
                    "Verify 2FA to Reconnect"
                } else {
                    "Two-Factor Authentication"
                },
            )
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    text = when {
                        challenge.forReconnect ->
                            "Enter the 6-digit code from your authenticator app to verify and sync with Google Drive."
                        challenge.isOffline ->
                            "Enter the 6-digit code from your authenticator app to unlock your offline vault."
                        else ->
                            "Enter the 6-digit code from your authenticator app to finish unlocking."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                )

                SecureOutlinedTextField(
                    value = code,
                    onValueChange = { raw ->
                        val cleaned = raw.filter { it in '0'..'9' }.take(6)
                        code = cleaned
                    },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("6-digit Authenticator Code") },
                    placeholder = { Text("000000") },
                    isPassword = false,
                    isError = !challenge.error.isNullOrBlank(),
                    enabled = !isBusy,
                    keyboardType = KeyboardType.Number,
                    imeAction = ImeAction.Done,
                    keyboardActions = KeyboardActions(onDone = { submit() }),
                    supportingText = {
                        Text("${challenge.remainingAttempts} of 5 attempts remaining")
                    },
                )

                if (!challenge.error.isNullOrBlank()) {
                    AuthErrorCard(message = challenge.error)
                }
            }
        },
        confirmButton = {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                TextButton(
                    onClick = onCancel,
                    enabled = !isBusy,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                ) {
                    Text("Cancel")
                }
                Button(
                    onClick = submit,
                    enabled = !isBusy && digitsOnly.length == 6,
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Text("Verify")
                }
            }
        },
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun RecoveryPasswordResetDialog(
    reset: PendingRecoveryReset,
    isBusy: Boolean,
    onConfirm: (newMaster: String, confirmMaster: String, disableTotp: Boolean) -> Unit,
    onCancel: () -> Unit,
) {
    val focusManager = LocalFocusManager.current
    var newMaster by remember { mutableStateOf("") }
    var confirmMaster by remember { mutableStateOf("") }
    var showNew by remember { mutableStateOf(false) }
    var showConfirm by remember { mutableStateOf(false) }
    var disableTotp by remember { mutableStateOf(false) }

    val submit: () -> Unit = {
        if (!isBusy && newMaster.isNotEmpty() && confirmMaster.isNotEmpty()) {
            focusManager.clearFocus()
            onConfirm(newMaster, confirmMaster, if (reset.totpCurrentlyEnabled) disableTotp else false)
        }
    }

    Dialog(
        onDismissRequest = { if (!isBusy) onCancel() },
        properties = DialogProperties(
            dismissOnClickOutside = false,
            dismissOnBackPress = !isBusy,
            usePlatformDefaultWidth = false,
        ),
    ) {
        Surface(
            modifier = Modifier
                .imePadding()
                .navigationBarsPadding()
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 16.dp)
                .widthIn(max = 460.dp),
            shape = RoundedCornerShape(26.dp),
            tonalElevation = 6.dp,
        ) {
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(24.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Key,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                    )
                    Text(
                        text = "Reset Master Password",
                        style = MaterialTheme.typography.headlineSmall,
                    )
                }

                Text(
                    text = "Recovery code verified. Choose a new Master Password for your vault.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                if (reset.remainingCodesAfterUse <= 1) {
                    AuthNoticeCard(
                        message = "Only ${reset.remainingCodesAfterUse} recovery code(s) will remain after this reset. " +
                            "10 fresh recovery codes will be generated automatically next.",
                        onDismiss = null,
                    )
                }

                if (!reset.error.isNullOrBlank()) {
                    AuthErrorCard(message = reset.error)
                }

                SecureOutlinedTextField(
                    value = newMaster,
                    onValueChange = { newMaster = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("New Master Password") },
                    isPassword = true,
                    passwordVisible = showNew,
                    onTogglePasswordVisibility = { showNew = !showNew },
                    enabled = !isBusy,
                    imeAction = ImeAction.Next,
                    keyboardActions = KeyboardActions(
                        onNext = { focusManager.moveFocus(FocusDirection.Down) },
                    ),
                )

                SecureOutlinedTextField(
                    value = confirmMaster,
                    onValueChange = { confirmMaster = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Confirm New Master Password") },
                    isPassword = true,
                    passwordVisible = showConfirm,
                    onTogglePasswordVisibility = { showConfirm = !showConfirm },
                    enabled = !isBusy,
                    imeAction = ImeAction.Done,
                    keyboardActions = KeyboardActions(onDone = { submit() }),
                )

                Text(
                    text = "At least 8 characters, at least 1 digit, and not exactly 16 digits.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                if (reset.totpCurrentlyEnabled) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Text(
                        text = "Two-Factor Authentication (TOTP)",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Column(
                        modifier = Modifier.selectableGroup(),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        TotpResetChoiceCard(
                            selected = !disableTotp,
                            enabled = !isBusy,
                            title = "Keep TOTP enabled",
                            description = "Keep requiring your 6-digit authenticator code on unlock.",
                            onClick = { disableTotp = false },
                        )
                        TotpResetChoiceCard(
                            selected = disableTotp,
                            enabled = !isBusy,
                            title = "Disable TOTP",
                            description = "Turn off 2FA if you lost access to your authenticator app.",
                            onClick = { disableTotp = true },
                        )
                    }
                }

                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    TextButton(
                        onClick = onCancel,
                        enabled = !isBusy,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                    ) {
                        Text("Cancel")
                    }
                    Button(
                        onClick = submit,
                        enabled = !isBusy && newMaster.isNotEmpty() && confirmMaster.isNotEmpty(),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        if (isBusy) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(16.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary,
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                        }
                        Text("Reset Password")
                    }
                }
            }
        }
    }
}

@Composable
private fun TotpResetChoiceCard(
    selected: Boolean,
    enabled: Boolean,
    title: String,
    description: String,
    onClick: () -> Unit,
) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .selectable(
                selected = selected,
                enabled = enabled,
                role = Role.RadioButton,
                onClick = onClick,
            ),
        shape = RoundedCornerShape(14.dp),
        color = if (selected) {
            MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f)
        } else {
            MaterialTheme.colorScheme.surfaceContainerLow
        },
        border = BorderStroke(
            width = if (selected) 1.5.dp else 1.dp,
            color = if (selected) {
                MaterialTheme.colorScheme.primary
            } else {
                MaterialTheme.colorScheme.outlineVariant
            },
        ),
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            RadioButton(
                selected = selected,
                onClick = null,
                enabled = enabled,
            )
            Spacer(modifier = Modifier.width(8.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                )
                Text(
                    text = description,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ReconnectMasterVerifyDialog(
    verify: PendingReconnectMasterVerify,
    isBusy: Boolean,
    onSubmit: (String) -> Unit,
    onCancel: () -> Unit,
) {
    var password by remember { mutableStateOf("") }
    var visible by remember { mutableStateOf(false) }

    val submit: () -> Unit = {
        if (!isBusy && password.isNotEmpty()) {
            onSubmit(password)
        }
    }

    AlertDialog(
        onDismissRequest = { if (!isBusy) onCancel() },
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(
            dismissOnClickOutside = false,
            dismissOnBackPress = !isBusy,
            usePlatformDefaultWidth = false,
        ),
        icon = { Icon(Icons.Rounded.Lock, contentDescription = null) },
        title = { Text("Verify Master Password") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    text = "Your Master Password changed on Google Drive since this device last synced. " +
                        "Enter your current Master Password to verify and continue syncing.",
                    style = MaterialTheme.typography.bodyMedium,
                )
                SecureOutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Current Master Password") },
                    isPassword = true,
                    passwordVisible = visible,
                    onTogglePasswordVisibility = { visible = !visible },
                    isError = !verify.error.isNullOrBlank(),
                    enabled = !isBusy,
                    imeAction = ImeAction.Done,
                    keyboardActions = KeyboardActions(onDone = { submit() }),
                )
                if (!verify.error.isNullOrBlank()) {
                    AuthErrorCard(message = verify.error)
                }
            }
        },
        confirmButton = {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                TextButton(
                    onClick = onCancel,
                    enabled = !isBusy,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                ) {
                    Text("Stay Offline")
                }
                Button(
                    onClick = submit,
                    enabled = !isBusy && password.isNotEmpty(),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Text("Verify & Sync")
                }
            }
        },
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun MissingConfigDecisionDialog(
    decision: PendingMissingConfigDecision,
    onLogout: () -> Unit,
    onSetupNew: () -> Unit,
) {
    val extended = LocalENotesExtendedColors.current
    AlertDialog(
        onDismissRequest = {},
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(
            dismissOnClickOutside = false,
            dismissOnBackPress = false,
            usePlatformDefaultWidth = false,
        ),
        icon = {
            Icon(
                imageVector = Icons.Rounded.WarningAmber,
                contentDescription = null,
                tint = extended.sensitive,
            )
        },
        title = { Text("Config File Missing") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = "Found ${decision.noteCount} existing encrypted note(s) in your Google Drive, " +
                        "but your config file (config.json) is missing and no recovery codes were found.",
                    style = MaterialTheme.typography.bodyMedium,
                )
                Text(
                    text = "If this is a temporary Google Drive issue, log out and try signing in again. " +
                        "Setting up a new account creates a brand-new encryption key that CANNOT decrypt those existing notes.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
        confirmButton = {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                TextButton(
                    onClick = onSetupNew,
                    colors = ButtonDefaults.textButtonColors(
                        contentColor = MaterialTheme.colorScheme.error,
                    ),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                ) {
                    Text("Set up a new account")
                }
                Button(
                    onClick = onLogout,
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Text("Log out")
                }
            }
        },
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ReplaceTrustedAccountDialog(
    pending: PendingReplaceTrustedAccount,
    onReplace: () -> Unit,
    onKeepExisting: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onKeepExisting,
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(usePlatformDefaultWidth = false),
        icon = { Icon(Icons.Rounded.WarningAmber, contentDescription = null) },
        title = { Text("Replace Offline Account?") },
        text = {
            Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                Text(
                    "This device currently holds an offline vault for ${pending.existingEmail}. " +
                        "Replace it with ${pending.newEmail}? The previous account's local offline cache will be wiped.",
                )
            }
        },
        confirmButton = {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                TextButton(
                    onClick = onKeepExisting,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                ) {
                    Text("Keep Existing")
                }
                Button(
                    onClick = onReplace,
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Text("Replace & Sync")
                }
            }
        },
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun MandatoryRecoveryReminderDialog(
    reminder: MandatoryRecoveryReminder,
    isBusy: Boolean,
    onGenerateNow: () -> Unit,
    onLogout: () -> Unit,
) {
    val extended = LocalENotesExtendedColors.current
    val title = if (reminder.remainingCount == 1) {
        "Only 1 Recovery Code Left"
    } else {
        "No Recovery Codes Left"
    }
    val body = if (reminder.remainingCount == 1) {
        "You have only 1 recovery code left. If you used it and then forgot your new Master Password, " +
            "you would be locked out permanently. Generate 10 new recovery codes now (they replace your current one) " +
            "to keep using eNotesMgr, or log out."
    } else {
        "You have no recovery codes left. If you ever forget your Master Password, your encrypted notes " +
            "cannot be recovered. Generate 10 new recovery codes now to keep using eNotesMgr, or log out."
    }

    AlertDialog(
        onDismissRequest = {},
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(
            dismissOnClickOutside = false,
            dismissOnBackPress = false,
            usePlatformDefaultWidth = false,
        ),
        icon = {
            Icon(
                imageVector = Icons.Rounded.WarningAmber,
                contentDescription = null,
                tint = extended.sensitive,
            )
        },
        title = { Text(title) },
        text = {
            Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                Text(body, style = MaterialTheme.typography.bodyMedium)
            }
        },
        confirmButton = {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                TextButton(
                    onClick = onLogout,
                    enabled = !isBusy,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                ) {
                    Text("Log out")
                }
                Button(
                    onClick = onGenerateNow,
                    enabled = !isBusy,
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    if (isBusy) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.onPrimary,
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                    }
                    Text("Generate 10 New Codes")
                }
            }
        },
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun GeneratedRecoveryCodesDialog(
    flow: RecoveryCodesFlowState,
    isBusy: Boolean,
    onSaveToFile: () -> Unit,
    onCopyAll: () -> Unit,
    onConfirmSaved: () -> Unit,
) {
    var savedOrCopied by remember(flow.codes) { mutableStateOf(false) }

    Dialog(
        onDismissRequest = {},
        properties = DialogProperties(
            dismissOnClickOutside = false,
            dismissOnBackPress = false,
            usePlatformDefaultWidth = false,
        ),
    ) {
        Surface(
            modifier = Modifier
                .imePadding()
                .navigationBarsPadding()
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 20.dp)
                .widthIn(max = 520.dp),
            shape = RoundedCornerShape(26.dp),
            tonalElevation = 6.dp,
        ) {
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(22.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    text = "Save Your 10 Recovery Codes",
                    style = MaterialTheme.typography.headlineSmall,
                )

                val oldNote = when (flow.oldFilesCount) {
                    0 -> ""
                    1 -> " Once you confirm, your previous recovery code stops working."
                    else -> " Once you confirm, your previous ${flow.oldFilesCount} recovery codes stop working."
                }
                Text(
                    text = "Store these 10 single-use 16-digit codes somewhere safe. They are your only way to recover " +
                        "your vault if you forget your Master Password.$oldNote",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        flow.codes.forEachIndexed { index, code ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = "${index + 1}.",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.width(26.dp),
                                )
                                Text(
                                    text = formatRecoveryCodeDisplay(code),
                                    style = MaterialTheme.typography.bodyMedium.copy(
                                        fontFamily = FontFamily.Monospace,
                                        fontWeight = FontWeight.Medium,
                                    ),
                                    modifier = Modifier.weight(1f),
                                )
                            }
                        }
                    }
                }

                Text(
                    text = "File: ${flow.filename}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    FilledTonalButton(
                        onClick = {
                            savedOrCopied = true
                            onSaveToFile()
                        },
                        enabled = !isBusy,
                        shape = RoundedCornerShape(14.dp),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Download,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Save to File")
                    }

                    OutlinedButton(
                        onClick = {
                            savedOrCopied = true
                            onCopyAll()
                        },
                        enabled = !isBusy,
                        shape = RoundedCornerShape(14.dp),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.ContentCopy,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Copy All (30s)")
                    }
                }

                if (!savedOrCopied) {
                    Text(
                        text = "Save the file or copy these codes to a safe location before confirming.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }

                Button(
                    onClick = onConfirmSaved,
                    enabled = !isBusy,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 50.dp),
                    shape = RoundedCornerShape(16.dp),
                ) {
                    if (isBusy) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.onPrimary,
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                    }
                    Text("I've saved them", style = MaterialTheme.typography.labelLarge)
                }
            }
        }
    }
}

// ---- Shared Internal Auth Building Blocks -----------------------------------

@Composable
private fun AuthCardScaffold(
    content: @Composable () -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.background,
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .systemBarsPadding()
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 24.dp),
            contentAlignment = Alignment.Center,
        ) {
            ElevatedCard(
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 440.dp),
                shape = RoundedCornerShape(28.dp),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 24.dp, vertical = 28.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    content()
                }
            }
        }
    }
}

@Composable
private fun BrandHeader(
    title: String = "eNotesMgr",
    subtitle: String? = null,
) {
    val brandGradient = Brush.linearGradient(
        colors = listOf(
            MaterialTheme.colorScheme.primary,
            MaterialTheme.colorScheme.secondary,
        ),
    )

    Box(
        modifier = Modifier
            .size(64.dp)
            .clip(RoundedCornerShape(20.dp))
            .background(brandGradient),
        contentAlignment = Alignment.Center,
    ) {
        Icon(
            imageVector = Icons.Rounded.Lock,
            contentDescription = null,
            tint = Color.White,
            modifier = Modifier.size(32.dp),
        )
    }

    Spacer(modifier = Modifier.height(14.dp))

    Text(
        text = title,
        style = MaterialTheme.typography.headlineLarge.copy(brush = brandGradient),
        textAlign = TextAlign.Center,
    )

    if (!subtitle.isNullOrBlank()) {
        Spacer(modifier = Modifier.height(6.dp))
        Text(
            text = subtitle,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
    }
}

@Composable
private fun AccountEmailPill(email: String) {
    Surface(
        shape = CircleShape,
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        contentColor = MaterialTheme.colorScheme.onSurface,
    ) {
        Text(
            text = email,
            style = MaterialTheme.typography.labelMedium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 6.dp),
        )
    }
}

@Composable
private fun AuthNoticeCard(
    message: String,
    onDismiss: (() -> Unit)?,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.primaryContainer,
        contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.Top,
        ) {
            Icon(
                imageVector = Icons.Rounded.Info,
                contentDescription = null,
                modifier = Modifier
                    .padding(top = 2.dp)
                    .size(18.dp),
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = message,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.weight(1f),
            )
            if (onDismiss != null) {
                IconButton(
                    onClick = onDismiss,
                    modifier = Modifier.size(28.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Close,
                        contentDescription = "Dismiss notice",
                        modifier = Modifier.size(16.dp),
                    )
                }
            }
        }
    }
}

@Composable
private fun AuthErrorCard(message: String) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.errorContainer,
        contentColor = MaterialTheme.colorScheme.onErrorContainer,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.4f)),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.Top,
        ) {
            Icon(
                imageVector = Icons.Rounded.ErrorOutline,
                contentDescription = "Error",
                tint = MaterialTheme.colorScheme.error,
                modifier = Modifier
                    .padding(top = 1.dp)
                    .size(18.dp),
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = message,
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.Medium,
            )
        }
    }
}

@Composable
private fun PasswordRulesChecklist(
    hasMinLength: Boolean,
    hasDigit: Boolean,
    isNot16Digits: Boolean,
    matchesConfirm: Boolean,
    hasInput: Boolean,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Text(
                text = "Master Password rules",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            RuleCheckItem(label = "At least 8 characters", met = hasMinLength)
            RuleCheckItem(label = "Contains at least 1 digit", met = hasDigit)
            RuleCheckItem(
                label = "Not exactly 16 digits (reserved for recovery codes)",
                met = hasInput && isNot16Digits,
            )
            RuleCheckItem(label = "Both passwords match", met = matchesConfirm)
        }
    }
}

@Composable
private fun RuleCheckItem(label: String, met: Boolean) {
    val extended = LocalENotesExtendedColors.current
    val tint = if (met) extended.success else MaterialTheme.colorScheme.onSurfaceVariant
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Icon(
            imageVector = if (met) Icons.Rounded.CheckCircle else Icons.Rounded.RadioButtonUnchecked,
            contentDescription = null,
            tint = tint,
            modifier = Modifier.size(15.dp),
        )
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = tint,
        )
    }
}

@Composable
private fun TrustDeviceCheckboxRow(
    checked: Boolean,
    enabled: Boolean,
    label: String,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .toggleable(
                value = checked,
                enabled = enabled,
                role = Role.Checkbox,
                onValueChange = onCheckedChange,
            )
            .padding(vertical = 6.dp, horizontal = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Checkbox(
            checked = checked,
            onCheckedChange = null,
            enabled = enabled,
        )
        Spacer(modifier = Modifier.width(8.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}

private fun formatRecoveryCodeDisplay(code: String): String =
    code.chunked(4).joinToString(" ")

private fun formatAuthTimestamp(epochMs: Long): String =
    runCatching {
        DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(epochMs))
    }.getOrDefault("")
