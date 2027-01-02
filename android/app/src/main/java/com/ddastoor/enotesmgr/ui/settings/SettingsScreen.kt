package com.ddastoor.enotesmgr.ui.settings

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.view.autofill.AutofillManager
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.CloudSync
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.NotificationsActive
import androidx.compose.material.icons.rounded.PhonelinkErase
import androidx.compose.material.icons.rounded.Print
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Save
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.SystemUpdate
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.MenuAnchorType
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusDirection
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.testTag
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
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.ddastoor.enotesmgr.BuildConfig
import com.ddastoor.enotesmgr.core.crypto.PasswordRules
import com.ddastoor.enotesmgr.core.lockout.LockoutManager
import com.ddastoor.enotesmgr.core.update.AppUpdateChecker
import com.ddastoor.enotesmgr.core.update.GitHubReleaseInfo
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import com.ddastoor.enotesmgr.data.model.LocalSecurityPrefs
import com.ddastoor.enotesmgr.data.model.SettingsJson
import com.ddastoor.enotesmgr.data.model.VaultUnlockMode
import com.ddastoor.enotesmgr.security.ScreenProtectionState
import com.ddastoor.enotesmgr.security.SessionSecurityController
import com.ddastoor.enotesmgr.security.ThreatAction
import com.ddastoor.enotesmgr.ui.components.QrCodeCard
import com.ddastoor.enotesmgr.ui.components.SecureOutlinedTextField
import com.ddastoor.enotesmgr.ui.main.ConnectionStatusPill
import com.ddastoor.enotesmgr.ui.main.resolveEffectiveConnectionPill
import com.ddastoor.enotesmgr.ui.theme.LocalENotesExtendedColors
import com.ddastoor.enotesmgr.ui.theme.NoteFontScale
import com.ddastoor.enotesmgr.ui.tools.AccountSwitcherDialog
import com.ddastoor.enotesmgr.ui.tools.BatchLoginConverterDialog
import com.ddastoor.enotesmgr.ui.tools.CsvImportDialog
import com.ddastoor.enotesmgr.ui.tools.DuressPasswordDialog
import com.ddastoor.enotesmgr.ui.tools.EmergencyBinderDialog
import com.ddastoor.enotesmgr.ui.tools.EncryptedBackupRestoreDialog
import com.ddastoor.enotesmgr.ui.tools.EscapeHatchDialog
import com.ddastoor.enotesmgr.ui.tools.InteractiveLoginConverterDialog
import com.ddastoor.enotesmgr.ui.tools.OverrideKeyManagementDialog
import com.ddastoor.enotesmgr.ui.tools.PasskeysManagerDialog
import com.ddastoor.enotesmgr.ui.tools.PrintEmergencySheetDialog
import com.ddastoor.enotesmgr.ui.tools.SelectiveOfflinePickerDialog
import com.ddastoor.enotesmgr.ui.tools.StorageAnalyzerDialog
import com.ddastoor.enotesmgr.ui.tools.TrustedDevicesAdminCard
import com.ddastoor.enotesmgr.viewmodel.ConnectionPillKind
import com.ddastoor.enotesmgr.viewmodel.TotpEnrollmentState
import com.ddastoor.enotesmgr.viewmodel.VaultUiState
import com.ddastoor.enotesmgr.viewmodel.VaultViewModel
import java.text.DateFormat
import java.util.Date
import java.util.Locale

private const val GOOGLE_DEVICE_ACTIVITY_URL = "https://myaccount.google.com/device-activity"

private data class DropdownOption<T>(
    val value: T,
    val label: String,
)

private val OFFLINE_TTL_OPTIONS = listOf(
    DropdownOption(7, "7 days"),
    DropdownOption(14, "14 days"),
    DropdownOption(30, "30 days (default)"),
    DropdownOption(90, "90 days"),
    DropdownOption(0, "Never"),
)

private val OFFLINE_MAX_MB_OPTIONS = listOf(
    DropdownOption(2, "2 MB"),
    DropdownOption(10, "10 MB"),
    DropdownOption(25, "25 MB (default)"),
    DropdownOption(0, "No limit"),
)

private val TRASH_DAYS_OPTIONS = listOf(
    DropdownOption(0, "Off (delete immediately)"),
    DropdownOption(7, "7 days"),
    DropdownOption(30, "30 days (default)"),
    DropdownOption(90, "90 days"),
)

private val SENSITIVE_RELOCK_OPTIONS = listOf(
    DropdownOption(0, "Off"),
    DropdownOption(15, "15 seconds"),
    DropdownOption(30, "30 seconds (default)"),
    DropdownOption(60, "60 seconds"),
)

private val BACKGROUND_LOCK_OPTIONS = listOf(
    DropdownOption<Int?>(null, "Normal (session timeout)"),
    DropdownOption<Int?>(0, "Immediate (when backgrounded)"),
    DropdownOption<Int?>(30, "30 seconds"),
    DropdownOption<Int?>(60, "60 seconds"),
)

private val MAX_FAILED_ATTEMPTS_OPTIONS = listOf(
    DropdownOption(3, "3 failed attempts (strict)"),
    DropdownOption(5, "5 failed attempts (default)"),
    DropdownOption(10, "10 failed attempts"),
)

private class SettingsDraftState(
    settings: SettingsJson,
    isDarkTheme: Boolean,
) {
    var timeoutInput by mutableStateOf(settings.session_timeout_seconds.toString())
    var timeoutValidationError by mutableStateOf<String?>(null)
    var theme by mutableStateOf(if (isDarkTheme) "Dark" else "Light")
    var fontSize by mutableStateOf(NoteFontScale.fromSetting(settings.note_font_size).settingValue)
    var offlineTtlDays by mutableIntStateOf(LocalVaultRepository.resolveTtlDays(settings))
    var offlineMaxFileMb by mutableIntStateOf(LocalVaultRepository.resolveMaxOfflineFileMb(settings))
    var offlineCacheScope by mutableStateOf(LocalVaultRepository.resolveOfflineCacheScope(settings))
    var offlineSelectedIds by mutableStateOf(settings.offlineSelectedIds)
    var stripGalleryExif by mutableStateOf(settings.stripGalleryExif)
    var trashDays by mutableIntStateOf(settings.trashDays)
    var shoulderSurfingDefault by mutableStateOf(settings.shoulderSurfingDefault)
    var sensitiveRelockSeconds by mutableIntStateOf(
        settings.sensitive_relock_seconds ?: SessionSecurityController.DEFAULT_SENSITIVE_RELOCK_SECONDS,
    )
    var backgroundLockSeconds by mutableStateOf(settings.background_lock_seconds)
    var maxFailedAttempts by mutableIntStateOf(LockoutManager.resolveMaxFailedAttempts(settings))
    var requireOverrideOnNewDevice by mutableStateOf(settings.requireOverrideOnNewDevice)
    var offlineEditOutbox by mutableStateOf(settings.offlineEditOutbox)
}

private class SettingsLocalPrefsDraft(
    prefs: LocalSecurityPrefs,
) {
    var blockOnRootTamper by mutableStateOf(prefs.blockOnRootTamper)
    var autofillSavePromptEnabled by mutableStateOf(prefs.autofillSavePromptEnabled)
}

private class SettingsModalState {
    var showForgetConfirm by mutableStateOf(false)
    var showDisableTotpDialog by mutableStateOf(false)
    var showChangePasswordDialog by mutableStateOf(false)
    var showRevokeDevicesDialog by mutableStateOf(false)
    var revokeBaselineEpoch by mutableStateOf<Int?>(null)
    var showPostRevokeDialog by mutableStateOf(false)
    var showWipeDataDialog by mutableStateOf(false)
    var showSelectiveOfflineDialog by mutableStateOf(false)
    var showPrintEmergencyDialog by mutableStateOf(false)
    var showOverrideKeyDialog by mutableStateOf(false)
    var showDuressDialog by mutableStateOf(false)
    var showAccountSwitcherDialog by mutableStateOf(false)
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(
    uiState: VaultUiState,
    viewModel: VaultViewModel,
    biometricAvailable: Boolean,
    onEnableBiometric: (VaultUnlockMode) -> Unit,
    onBack: () -> Unit,
    onConnectSync: (() -> Unit)? = null,
    onPickBackupFile: () -> Unit = {},
    onPickCsvFile: () -> Unit = {},
    onPickEscapeHatchOverrideKeyFile: () -> Unit = {},
    onRequestNotificationPermission: (onGranted: () -> Unit) -> Unit = { it() },
) {
    val context = LocalContext.current
    val extended = LocalENotesExtendedColors.current
    val isBusy = uiState.busyMessage != null || uiState.isSyncing
    val isOffline = uiState.isOffline

    // Draft fields synchronized whenever remote settings or local prefs refresh.
    val draft = remember(uiState.settings) { SettingsDraftState(uiState.settings, uiState.isDarkTheme) }
    val blurOnWindowBlur = uiState.settings.blur_on_window_blur ?: false
    val localDraft = remember(uiState.localSecurityPrefs) { SettingsLocalPrefsDraft(uiState.localSecurityPrefs) }
    val modals = remember { SettingsModalState() }

    LaunchedEffect(Unit) {
        viewModel.refreshDeviceConsoleState()
        viewModel.refreshTrustedAccounts()
    }

    // Automatically close Disable TOTP dialog when TOTP flips off.
    LaunchedEffect(uiState.isTotpEnabled) {
        if (!uiState.isTotpEnabled && modals.showDisableTotpDialog) {
            modals.showDisableTotpDialog = false
        }
    }

    // Detect successful device_epoch increment -> present post-revoke security follow-up modal.
    LaunchedEffect(uiState.settings.device_epoch, modals.revokeBaselineEpoch) {
        val baseline = modals.revokeBaselineEpoch
        val currentEpoch = uiState.settings.device_epoch ?: 0
        if (baseline != null && currentEpoch > baseline) {
            modals.revokeBaselineEpoch = null
            modals.showRevokeDevicesDialog = false
            viewModel.dismissAlert()
            modals.showPostRevokeDialog = true
        }
    }

    val saveAllSettings: () -> Unit = {
        val parsed = draft.timeoutInput.trim().toIntOrNull()
        if (
            parsed == null ||
            parsed < SessionSecurityController.MIN_SESSION_TIMEOUT_SECONDS ||
            parsed > SessionSecurityController.MAX_SESSION_TIMEOUT_SECONDS
        ) {
            draft.timeoutValidationError =
                "Enter a value between ${SessionSecurityController.MIN_SESSION_TIMEOUT_SECONDS} " +
                    "and ${SessionSecurityController.MAX_SESSION_TIMEOUT_SECONDS} seconds."
        } else {
            draft.timeoutValidationError = null
            viewModel.saveSettings(
                timeoutSeconds = parsed,
                theme = draft.theme,
                fontSize = draft.fontSize,
                offlineTtlDays = draft.offlineTtlDays,
                offlineMaxFileMb = draft.offlineMaxFileMb,
                sensitiveRelockSeconds = draft.sensitiveRelockSeconds,
                backgroundLockSeconds = draft.backgroundLockSeconds,
                blurOnWindowBlur = blurOnWindowBlur,
                requireMasterWithBiometrics = uiState.localSecurityPrefs.requireMasterWithBiometrics,
                blockOnRootTamper = localDraft.blockOnRootTamper,
                offlineCacheScope = draft.offlineCacheScope,
                offlineSelectedIds = draft.offlineSelectedIds,
                stripGalleryExif = draft.stripGalleryExif,
                trashDays = draft.trashDays,
                shoulderSurfingDefault = draft.shoulderSurfingDefault,
                maxFailedAttempts = draft.maxFailedAttempts,
                requireOverrideOnNewDevice = draft.requireOverrideOnNewDevice,
                offlineEditOutbox = draft.offlineEditOutbox,
                autofillSavePromptEnabled = localDraft.autofillSavePromptEnabled,
                unlockMode = uiState.localSecurityPrefs.unlockMode,
            )
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Settings") },
                navigationIcon = {
                    IconButton(onClick = onBack, enabled = !isBusy) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                            contentDescription = "Back",
                        )
                    }
                },
                actions = {
                    Button(
                        onClick = saveAllSettings,
                        enabled = !isBusy && !isOffline,
                        modifier = Modifier.padding(end = 10.dp),
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Save,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Save")
                    }
                },
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .imePadding(),
        ) {
            // Sticky Connection Status Pill pinned above scroll area
            val effectivePill = resolveEffectiveConnectionPill(uiState)
            if (effectivePill.kind != ConnectionPillKind.HIDDEN) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 8.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    ConnectionStatusPill(
                        pill = effectivePill,
                        onActionClick = {
                            onConnectSync?.invoke()
                                ?: viewModel.connectAndSyncOnline(context, silentOnly = false)
                        },
                    )
                }
            }

            Column(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 16.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
            if (
                !uiState.inlineError.isNullOrBlank() &&
                !modals.showDisableTotpDialog &&
                !modals.showChangePasswordDialog &&
                !modals.showRevokeDevicesDialog &&
                uiState.totpEnrollment == null
            ) {
                SettingsErrorBanner(message = uiState.inlineError)
            }

            // ---- 1. General -------------------------------------------------
            SettingsSectionCard(
                title = "General",
                icon = Icons.Rounded.Security,
            ) {
                OutlinedTextField(
                    value = draft.timeoutInput,
                    onValueChange = { raw ->
                        draft.timeoutInput = raw.filter { it in '0'..'9' }.take(4)
                        draft.timeoutValidationError = null
                    },
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !isOffline && !isBusy,
                    label = { Text("Session Timeout (seconds)") },
                    supportingText = {
                        Text(
                            draft.timeoutValidationError
                                ?: "Auto-lock vault after inactivity (60–3600 seconds, default 300).",
                        )
                    },
                    isError = draft.timeoutValidationError != null,
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Number,
                        imeAction = ImeAction.Done,
                    ),
                )

                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        text = "App Theme",
                        style = MaterialTheme.typography.labelLarge,
                    )
                    val themes = listOf("Light", "Dark")
                    SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                        themes.forEachIndexed { index, option ->
                            SegmentedButton(
                                selected = draft.theme.equals(option, ignoreCase = true),
                                onClick = { draft.theme = option },
                                enabled = !isOffline && !isBusy,
                                shape = SegmentedButtonDefaults.itemShape(index, themes.size),
                                label = { Text(option) },
                            )
                        }
                    }
                }

                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        text = "Note Font Size",
                        style = MaterialTheme.typography.labelLarge,
                    )
                    val sizes = listOf("Compact", "Normal", "Large")
                    SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                        sizes.forEachIndexed { index, option ->
                            SegmentedButton(
                                selected = draft.fontSize.equals(option, ignoreCase = true),
                                onClick = { draft.fontSize = option },
                                enabled = !isOffline && !isBusy,
                                shape = SegmentedButtonDefaults.itemShape(index, sizes.size),
                                label = { Text(option) },
                            )
                        }
                    }
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                SettingsDropdownField(
                    label = "Encrypted Trash Retention",
                    supportingText = "Soft-deleted notes move to Drive Trash/ and auto-purge after this window.",
                    options = TRASH_DAYS_OPTIONS,
                    selectedValue = draft.trashDays,
                    enabled = !isOffline && !isBusy,
                    onSelect = { draft.trashDays = it },
                )

                SettingsSwitchRow(
                    title = "Strip EXIF Metadata on Gallery Imports",
                    subtitle = "Automatically strip GPS, camera model, and timestamps when attaching photos.",
                    checked = draft.stripGalleryExif,
                    enabled = !isOffline && !isBusy,
                    onCheckedChange = { draft.stripGalleryExif = it },
                )

                SettingsSwitchRow(
                    title = "Shoulder-Surfing Mode by Default",
                    subtitle = "Redact secret values until tapped whenever you unlock the vault in public.",
                    checked = draft.shoulderSurfingDefault,
                    enabled = !isOffline && !isBusy,
                    onCheckedChange = { draft.shoulderSurfingDefault = it },
                )
            }

            // ---- 2. Unlock Method (3-Option Selector) -----------------------
            UnlockMethodSettingsSection(
                activeMode = uiState.effectiveUnlockMode,
                keystoreBacking = uiState.hygiene.keystoreBacking.ifBlank { "Hardware TEE" },
                biometricAvailable = biometricAvailable,
                biometricEnrolled = uiState.biometricEnrolled,
                trustedDevice = uiState.trustedDevice,
                isBusy = isBusy,
                onSelectMode = { mode ->
                    when (mode) {
                        VaultUnlockMode.MASTER_PASSWORD_ONLY -> {
                            viewModel.setUnlockMode(VaultUnlockMode.MASTER_PASSWORD_ONLY)
                        }
                        VaultUnlockMode.BIOMETRICS,
                        VaultUnlockMode.MASTER_AND_BIOMETRICS,
                        -> {
                            if (uiState.biometricEnrolled) {
                                viewModel.setUnlockMode(mode)
                            } else {
                                onEnableBiometric(mode)
                            }
                        }
                    }
                },
            )

            // ---- 3. Offline & Trusted Device --------------------------------
            SettingsSectionCard(
                title = "Offline & Trusted Device",
                icon = Icons.Rounded.Devices,
            ) {
                val stats = uiState.hygiene.cachedStats
                val lastSync = uiState.lastSyncAt ?: stats?.lastSyncAt

                StatusHeaderRow(
                    title = if (uiState.trustedDevice) "Trusted on this device" else "Not trusted",
                    badge = {
                        StatusBadge(
                            text = if (uiState.trustedDevice) "Trusted" else "Online Only",
                            containerColor = if (uiState.trustedDevice) {
                                extended.success.copy(alpha = 0.16f)
                            } else {
                                MaterialTheme.colorScheme.surfaceContainerHigh
                            },
                            contentColor = if (uiState.trustedDevice) {
                                extended.success
                            } else {
                                MaterialTheme.colorScheme.onSurfaceVariant
                            },
                        )
                    },
                )

                Text(
                    text = buildString {
                        append(
                            if (lastSync != null) {
                                "Last synced: ${formatSettingsTimestamp(lastSync)}"
                            } else {
                                "Not yet synced on this device"
                            },
                        )
                        if (stats != null && stats.trusted) {
                            append(" · ${stats.cachedEntryCount} notes cached (${formatSettingsBytes(stats.totalBytes)})")
                        }
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                val syncProgress = uiState.syncProgress
                if (uiState.isSyncing && syncProgress != null && syncProgress.total > 0) {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        LinearProgressIndicator(
                            progress = {
                                (syncProgress.done.toFloat() / syncProgress.total.toFloat())
                                    .coerceIn(0f, 1f)
                            },
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Text(
                            text = "Syncing ${syncProgress.done} / ${syncProgress.total}: ${syncProgress.entry.name}",
                            style = MaterialTheme.typography.bodySmall,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }

                SettingsDropdownField(
                    label = "Auto-Expiry TTL",
                    supportingText = "Automatically wipe the local offline cache if unused without Google sign-in.",
                    options = OFFLINE_TTL_OPTIONS,
                    selectedValue = draft.offlineTtlDays,
                    enabled = !isOffline && !isBusy,
                    onSelect = { draft.offlineTtlDays = it },
                )

                SettingsDropdownField(
                    label = "Offline File Size Limit",
                    supportingText = "Maximum encrypted note size cached locally for offline read-only access.",
                    options = OFFLINE_MAX_MB_OPTIONS,
                    selectedValue = draft.offlineMaxFileMb,
                    enabled = !isOffline && !isBusy,
                    onSelect = { draft.offlineMaxFileMb = it },
                )

                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        text = "Selective Offline Caching",
                        style = MaterialTheme.typography.labelLarge,
                    )
                    val scopes = listOf(
                        "all" to "All Notes",
                        "pinned" to "Pinned",
                        "selected" to "Selected",
                    )
                    SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                        scopes.forEachIndexed { index, (scopeValue, scopeLabel) ->
                            SegmentedButton(
                                selected = draft.offlineCacheScope == scopeValue,
                                onClick = { draft.offlineCacheScope = scopeValue },
                                enabled = !isOffline && !isBusy,
                                shape = SegmentedButtonDefaults.itemShape(index, scopes.size),
                                label = { Text(scopeLabel) },
                            )
                        }
                    }
                    if (draft.offlineCacheScope == "selected") {
                        OutlinedButton(
                            onClick = { modals.showSelectiveOfflineDialog = true },
                            enabled = !isOffline && !isBusy,
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Text("Choose Offline Notes (${draft.offlineSelectedIds.size} selected)")
                        }
                    }
                }

                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    FilledTonalButton(
                        onClick = { viewModel.connectAndSyncOnline(context, silentOnly = false) },
                        enabled = !isBusy,
                        shape = RoundedCornerShape(14.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.CloudSync,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = when {
                                isOffline -> "Connect & Sync"
                                uiState.trustedDevice -> "Sync Now"
                                else -> "Trust & Sync"
                            },
                        )
                    }

                    if (uiState.trustedDevice || uiState.hasTrustedDeviceMeta) {
                        OutlinedButton(
                            onClick = { modals.showForgetConfirm = true },
                            enabled = !isBusy,
                            colors = ButtonDefaults.outlinedButtonColors(
                                contentColor = MaterialTheme.colorScheme.error,
                            ),
                            shape = RoundedCornerShape(14.dp),
                        ) {
                            Text("Forget this device")
                        }
                    }
                }
            }

            // ---- 4. Two-Factor Auth (TOTP) ----------------------------------
            SettingsSectionCard(
                title = "Two-Factor Auth (TOTP)",
                icon = Icons.Rounded.Shield,
            ) {
                StatusHeaderRow(
                    title = if (uiState.isTotpEnabled) "Status: Enabled" else "Status: Not enabled",
                    badge = {
                        StatusBadge(
                            text = if (uiState.isTotpEnabled) "Enabled" else "Off",
                            containerColor = if (uiState.isTotpEnabled) {
                                extended.success.copy(alpha = 0.16f)
                            } else {
                                MaterialTheme.colorScheme.surfaceContainerHigh
                            },
                            contentColor = if (uiState.isTotpEnabled) {
                                extended.success
                            } else {
                                MaterialTheme.colorScheme.onSurfaceVariant
                            },
                        )
                    },
                )

                Text(
                    text = "Protects app unlock with a 6-digit authenticator code (works offline). " +
                        "Security note: TOTP is verified locally against your encrypted settings — it adds a strong " +
                        "unlock barrier inside the app, while your Master Password remains the cryptographic key. " +
                        "Recovery codes can disable TOTP if you ever lose your authenticator app.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                if (!uiState.isTotpEnabled) {
                    FilledTonalButton(
                        onClick = { viewModel.startTotpEnrollment() },
                        enabled = !isOffline && !isBusy,
                        shape = RoundedCornerShape(14.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.QrCode2,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Enable TOTP")
                    }
                } else {
                    OutlinedButton(
                        onClick = {
                            viewModel.clearInlineError()
                            modals.showDisableTotpDialog = true
                        },
                        enabled = !isOffline && !isBusy,
                        colors = ButtonDefaults.outlinedButtonColors(
                            contentColor = MaterialTheme.colorScheme.error,
                        ),
                        shape = RoundedCornerShape(14.dp),
                    ) {
                        Text("Disable TOTP")
                    }
                }
            }

            // ---- 5. Security & Privacy --------------------------------------
            SettingsSectionCard(
                title = "Security & Privacy",
                icon = Icons.Rounded.Lock,
            ) {
                SettingsDropdownField(
                    label = "Sensitive-Note Auto-Re-Lock",
                    supportingText = "Automatically re-lock open sensitive notes after backgrounding or inactivity.",
                    options = SENSITIVE_RELOCK_OPTIONS,
                    selectedValue = draft.sensitiveRelockSeconds,
                    enabled = !isOffline && !isBusy,
                    onSelect = { draft.sensitiveRelockSeconds = it },
                )

                SettingsDropdownField(
                    label = "Lock-on-Background",
                    supportingText = "Automatically lock the entire vault when switching away from eNotesMgr.",
                    options = BACKGROUND_LOCK_OPTIONS,
                    selectedValue = draft.backgroundLockSeconds,
                    enabled = !isOffline && !isBusy,
                    onSelect = { draft.backgroundLockSeconds = it },
                )

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                ScreenshotProtectionSettingsSection(
                    screenProtection = uiState.screenProtection,
                    isBusy = isBusy,
                    onSetBlockScreenshots = { enabled ->
                        viewModel.setBlockScreenshots(enabled)
                    },
                    onSetTemporaryScreenshotsAllowed = { enabled ->
                        viewModel.setTemporaryScreenshotsAllowed(enabled)
                    },
                )

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                SettingsDropdownField(
                    label = "Brute-Force Lockout Threshold",
                    supportingText = "Locks vault & wipes local cache after repeated wrong Master Password attempts (progressive 2s-30s cooldown).",
                    options = MAX_FAILED_ATTEMPTS_OPTIONS,
                    selectedValue = draft.maxFailedAttempts,
                    enabled = !isOffline && !isBusy,
                    onSelect = { draft.maxFailedAttempts = it },
                )

                SettingsSwitchRow(
                    title = "Require Override .key on New Devices",
                    subtitle = "Require your 160-bit Local Override .key when authorizing a newly trusted device.",
                    checked = draft.requireOverrideOnNewDevice,
                    enabled = !isOffline && !isBusy,
                    onCheckedChange = { draft.requireOverrideOnNewDevice = it },
                )

                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        onClick = { modals.showOverrideKeyDialog = true },
                        enabled = !isBusy,
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Text(
                            text = if (uiState.lockout.hasOverrideKeyConfigured) "Override .key (On)" else "Override .key",
                        )
                    }
                    OutlinedButton(
                        onClick = {
                            viewModel.clearInlineError()
                            modals.showDuressDialog = true
                        },
                        enabled = !isBusy,
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Text(
                            text = if (uiState.lockout.hasDuressPasswordConfigured) "Panic Password (On)" else "Panic Password",
                        )
                    }
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                SettingsSwitchRow(
                    title = "Hard-Block Unlock on Root / USB Debugging / Suspicious Overlays",
                    subtitle = "Active tampering (debugger, ptrace, Frida, Xposed) is ALWAYS hard-blocked. Enable this to also refuse unlock on rooted/Magisk/test-keys devices, ADB USB debugging, or third-party screen-reading accessibility services.",
                    checked = localDraft.blockOnRootTamper,
                    enabled = !isBusy,
                    onCheckedChange = { checked ->
                        localDraft.blockOnRootTamper = checked
                        viewModel.setHardBlockRootAndUsb(checked)
                    },
                )
            }

            // ---- 5a. Native Android Autofill (Inline Chips + 2FA Auto-Copy) -
            AndroidAutofillSettingsCard(
                savePromptEnabled = localDraft.autofillSavePromptEnabled,
                isBusy = isBusy,
                onToggleSavePrompt = { checked ->
                    localDraft.autofillSavePromptEnabled = checked
                    viewModel.setAutofillSavePromptEnabled(checked)
                },
            )

            // ---- 5a1. Android 14+ Passkeys & Encrypted Passkeys Manager (#15)
            AndroidPasskeysSettingsCard(
                isBusy = isBusy,
                onManagePasskeys = { viewModel.openPasskeysManager() },
            )

            // ---- 5a2. Zero-Secret Expiry Notifications (#3) & Signed App Updates (#1)
            WaveCPowerSettingsSection(
                currentVersion = BuildConfig.VERSION_NAME,
                localPrefs = uiState.localSecurityPrefs,
                availableUpdate = uiState.availableUpdate,
                updateCheckInProgress = uiState.updateCheckInProgress,
                isDownloadingUpdate = uiState.isDownloadingUpdate,
                updateStatusMessage = uiState.updateStatusMessage,
                isBusy = isBusy,
                onToggleExpiryNotifications = { enable ->
                    if (enable) {
                        onRequestNotificationPermission {
                            viewModel.setExpiryNotificationsEnabled(true)
                        }
                    } else {
                        viewModel.setExpiryNotificationsEnabled(false)
                    }
                },
                onCheckForUpdates = { viewModel.checkForAppUpdate() },
                onDownloadAndInstall = { viewModel.downloadAndInstallUpdate() },
                onToggleDailyUpdateCheck = { enabled -> viewModel.setDailyUpdateCheckEnabled(enabled) },
            )

            // ---- 5b. Backup, CSV Import & Login Migration -------------------
            SettingsSectionCard(
                title = "Backup, Import & Migration",
                icon = Icons.Rounded.Save,
            ) {
                Text(
                    text = "Export zero-plaintext .enotesmgr-backup.json archives, import password manager CSV exports, or batch-convert free-text login notes.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                FilledTonalButton(
                    onClick = { viewModel.openBackupRestoreDialog() },
                    enabled = !isBusy,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                ) {
                    Text("Encrypted Vault Backup & Restore")
                }
                OutlinedButton(
                    onClick = { viewModel.openCsvImportDialog() },
                    enabled = !isBusy,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                ) {
                    Text("Import Password Manager CSV (4 Dialects)")
                }
                OutlinedButton(
                    onClick = { viewModel.openBatchLoginConverter() },
                    enabled = !isBusy,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                ) {
                    Text("Batch Convert Free-Text Logins")
                }
                OutlinedButton(
                    onClick = { viewModel.openStorageAnalyzer() },
                    enabled = !isBusy,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                ) {
                    Text("Vault Storage & Media Compressor")
                }
                OutlinedButton(
                    onClick = { viewModel.openEmergencyBinder() },
                    enabled = !isBusy,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                ) {
                    Text("Emergency Family Binder (.html)")
                }
            }

            // ---- 5c. Multi-Vault Accounts & Strict PC-Only Admin Console ----
            SettingsSectionCard(
                title = "Multi-Vault Accounts",
                icon = Icons.Rounded.Devices,
            ) {
                Text(
                    text = "Current vault: ${uiState.userEmail.ifBlank { "Signed out" }} · ${uiState.trustedAccounts.size} trusted offline vault(s) on this device.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedButton(
                    onClick = { modals.showAccountSwitcherDialog = true },
                    enabled = !isBusy,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                ) {
                    Text("Switch Vault Account / Add Google Account")
                }
            }

            TrustedDevicesAdminCard(
                console = uiState.deviceConsole,
                isOnline = !isOffline,
                onOpenEscapeHatch = { viewModel.openEscapeHatchDialog() },
                onLockEscapeHatch = { viewModel.invalidateEscapeHatchSession() },
                onRevokeDevice = { deviceId -> viewModel.revokeSingleTrustedDevice(deviceId) },
                onRenameDevice = { deviceId, newLabel -> viewModel.renameTrustedDeviceInConsole(deviceId, newLabel) },
                onRevokeAllOthers = { keepCurrent -> viewModel.revokeAllOtherDevicesFromConsole(keepCurrent) },
            )

            // ---- 6. Account & Lost-Phone Security ---------------------------
            SettingsSectionCard(
                title = "Account & Lost-Phone Security",
                icon = Icons.Rounded.PhonelinkErase,
            ) {
                Text(
                    text = "Update your Master Password anytime, or remotely revoke offline access on lost or stolen devices.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                FilledTonalButton(
                    onClick = {
                        viewModel.clearInlineError()
                        modals.showChangePasswordDialog = true
                    },
                    enabled = !isOffline && !isBusy,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Key,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Change Master Password")
                }

                OutlinedButton(
                    onClick = {
                        viewModel.clearInlineError()
                        modals.showRevokeDevicesDialog = true
                    },
                    enabled = !isOffline && !isBusy,
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.outlinedButtonColors(
                        contentColor = MaterialTheme.colorScheme.error,
                    ),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.55f)),
                    shape = RoundedCornerShape(14.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.PhonelinkErase,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Lost Phone? Revoke All Trusted Devices")
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.65f),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.45f)),
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.WarningAmber,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.error,
                                modifier = Modifier.size(20.dp),
                            )
                            Text(
                                text = "Danger Zone",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                        Text(
                            text = "Permanently deletes all eNotesMgr notes, settings, and recovery codes from Google Drive and wipes this device.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                        )
                        Button(
                            onClick = { modals.showWipeDataDialog = true },
                            enabled = !isOffline && !isBusy,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = MaterialTheme.colorScheme.error,
                                contentColor = MaterialTheme.colorScheme.onError,
                            ),
                            shape = RoundedCornerShape(14.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.DeleteForever,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp),
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Wipe all App Data")
                        }
                    }
                }
            }

            // ---- 7. Vault Hygiene Summary -----------------------------------
            SettingsSectionCard(
                title = "Vault Hygiene Summary",
                icon = Icons.Rounded.VerifiedUser,
                trailingAction = {
                    IconButton(
                        onClick = { viewModel.refreshHygieneStats() },
                        enabled = !isBusy,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Refresh,
                            contentDescription = "Refresh vault hygiene summary",
                        )
                    }
                },
            ) {
                val hygiene = uiState.hygiene
                val threatAssessment = hygiene.threatAssessment ?: uiState.threatAssessment
                val integrityReport = hygiene.integrityReport ?: uiState.integrityReport
                val stats = hygiene.cachedStats
                val sp = uiState.screenProtection

                HygieneRow(
                    label = "Recovery Codes",
                    value = hygiene.recoveryCodesStatus,
                    valueColor = when {
                        hygiene.recoveryCodesCount != null && hygiene.recoveryCodesCount <= 1 ->
                            MaterialTheme.colorScheme.error
                        hygiene.recoveryCodesCount != null && hygiene.recoveryCodesCount <= 3 ->
                            extended.sensitive
                        hygiene.recoveryCodesCount != null -> extended.success
                        else -> MaterialTheme.colorScheme.onSurfaceVariant
                    },
                )
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                HygieneRow(
                    label = "Unlock Method",
                    value = uiState.effectiveUnlockMode.displayLabel,
                    valueColor = when (uiState.effectiveUnlockMode) {
                        VaultUnlockMode.MASTER_AND_BIOMETRICS -> extended.success
                        VaultUnlockMode.BIOMETRICS -> MaterialTheme.colorScheme.primary
                        VaultUnlockMode.MASTER_PASSWORD_ONLY -> MaterialTheme.colorScheme.onSurfaceVariant
                    },
                )
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                HygieneRow(
                    label = "Two-Factor Auth (TOTP)",
                    value = if (uiState.isTotpEnabled) "Enabled" else "Not enabled",
                    valueColor = if (uiState.isTotpEnabled) extended.success else MaterialTheme.colorScheme.onSurfaceVariant,
                )
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                HygieneRow(
                    label = "Hardware Keystore Backing",
                    value = hygiene.keystoreBacking.ifBlank { "Checking..." },
                    valueColor = if (
                        hygiene.keystoreBacking.contains("StrongBox", ignoreCase = true) ||
                        hygiene.keystoreBacking.contains("TEE", ignoreCase = true)
                    ) {
                        extended.success
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    },
                )
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                HygieneRow(
                    label = "Screen Protection",
                    value = when {
                        sp.isScreenCaptured -> "Capture Blocked"
                        sp.isTempScreenshotsActive ->
                            "Temp Screenshots (${formatCountdownMmSs(sp.remainingTempScreenshotSeconds)})"
                        sp.blockScreenshots -> "FLAG_SECURE Active"
                        else -> "Allowed (Temp)"
                    },
                    valueColor = when {
                        sp.isScreenCaptured -> MaterialTheme.colorScheme.error
                        sp.isTempScreenshotsActive || !sp.blockScreenshots -> extended.sensitive
                        else -> extended.success
                    },
                )
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                HygieneRow(
                    label = "Device Integrity",
                    value = when {
                        threatAssessment != null -> when (threatAssessment.action) {
                            ThreatAction.ALLOW -> "Clean"
                            ThreatAction.WARN ->
                                "Warning (${threatAssessment.findings.size} indicator(s))"
                            ThreatAction.HARD_BLOCK ->
                                "Hard-Blocked (${threatAssessment.findings.size} indicator(s))"
                        }
                        integrityReport == null -> "Checking..."
                        integrityReport.isCompromised ->
                            "Warning (${integrityReport.findings.size} indicator(s))"
                        else -> "Clean"
                    },
                    valueColor = when {
                        threatAssessment != null -> when (threatAssessment.action) {
                            ThreatAction.ALLOW -> extended.success
                            ThreatAction.WARN -> extended.sensitive
                            ThreatAction.HARD_BLOCK -> MaterialTheme.colorScheme.error
                        }
                        integrityReport == null -> MaterialTheme.colorScheme.onSurfaceVariant
                        integrityReport.isCompromised -> MaterialTheme.colorScheme.error
                        else -> extended.success
                    },
                )
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                HygieneRow(
                    label = "Offline Vault Cache",
                    value = if (stats != null && stats.trusted) {
                        "${stats.cachedEntryCount} notes · ${formatSettingsBytes(stats.totalBytes)}"
                    } else {
                        "Not cached"
                    },
                    valueColor = MaterialTheme.colorScheme.onSurface,
                )

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                OutlinedButton(
                    onClick = { modals.showPrintEmergencyDialog = true },
                    enabled = !isBusy,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Print,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Print Emergency Recovery Sheet")
                }
            }

            Spacer(modifier = Modifier.height(24.dp))
            }
        }
    }

    SettingsScreenModals(
        uiState = uiState,
        viewModel = viewModel,
        draft = draft,
        modals = modals,
        isBusy = isBusy,
        onPickBackupFile = onPickBackupFile,
        onPickCsvFile = onPickCsvFile,
        onPickEscapeHatchOverrideKeyFile = onPickEscapeHatchOverrideKeyFile,
    )
}

@Composable
private fun SettingsScreenModals(
    uiState: VaultUiState,
    viewModel: VaultViewModel,
    draft: SettingsDraftState,
    modals: SettingsModalState,
    isBusy: Boolean,
    onPickBackupFile: () -> Unit,
    onPickCsvFile: () -> Unit,
    onPickEscapeHatchOverrideKeyFile: () -> Unit,
) {
    if (modals.showSelectiveOfflineDialog) {
        SelectiveOfflinePickerDialog(
            entries = uiState.entries,
            initialSelectedIds = draft.offlineSelectedIds,
            onSave = { updatedIds ->
                draft.offlineSelectedIds = updatedIds
                viewModel.setOfflineSelectedIds(updatedIds)
            },
            onDismiss = { modals.showSelectiveOfflineDialog = false },
        )
    }

    if (modals.showPrintEmergencyDialog) {
        PrintEmergencySheetDialog(
            accountEmail = uiState.userEmail,
            recoveryCodes = emptyList(),
            onPrint = { hint, _ ->
                viewModel.requestPrintEmergencyRecoverySheet(
                    masterHint = hint,
                    recoveryCodes = emptyList(),
                )
            },
            onDismiss = { modals.showPrintEmergencyDialog = false },
        )
    }

    if (modals.showForgetConfirm) {
        AlertDialog(
            onDismissRequest = { modals.showForgetConfirm = false },
            icon = {
                Icon(
                    imageVector = Icons.Rounded.DeleteForever,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.error,
                )
            },
            title = { Text("Forget this device?") },
            text = {
                Text(
                    "This clears all cached notes, offline settings, and biometric unlock keys on this device. " +
                        "Your Google Drive notes are NOT deleted.",
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        modals.showForgetConfirm = false
                        viewModel.forgetThisDevice()
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ),
                ) {
                    Text("Forget device")
                }
            },
            dismissButton = {
                TextButton(onClick = { modals.showForgetConfirm = false }) {
                    Text("Cancel")
                }
            },
        )
    }

    uiState.totpEnrollment?.let { enrollment ->
        TotpEnrollmentDialog(
            enrollment = enrollment,
            isBusy = isBusy,
            onCopyKey = {
                viewModel.copySecret(
                    text = enrollment.secret,
                    label = "TOTP setup key",
                    seconds = 30,
                )
            },
            onEnable = { masterPwd, code ->
                viewModel.enableTotp(masterPwd, enrollment.secret, code)
            },
            onCancel = { viewModel.cancelTotpEnrollment() },
        )
    }

    if (modals.showDisableTotpDialog) {
        DisableTotpDialog(
            isBusy = isBusy,
            errorMessage = uiState.inlineError,
            onDisable = { masterPwd, code ->
                viewModel.disableTotp(masterPwd, code)
            },
            onDismiss = {
                viewModel.clearInlineError()
                modals.showDisableTotpDialog = false
            },
        )
    }

    if (modals.showChangePasswordDialog) {
        ChangeMasterPasswordDialog(
            isBusy = isBusy,
            serverError = uiState.inlineError,
            succeededToast = uiState.toastMessage == "Master password updated",
            onSubmit = { currentPwd, newPwd ->
                viewModel.changeMasterPassword(currentPwd, newPwd)
            },
            onDismiss = {
                viewModel.clearInlineError()
                modals.showChangePasswordDialog = false
            },
        )
    }

    if (modals.showRevokeDevicesDialog) {
        RevokeTrustedDevicesDialog(
            isBusy = isBusy,
            isCurrentDeviceTrusted = uiState.trustedDevice,
            errorMessage = uiState.inlineError,
            onRevoke = { masterPwd, keepCurrent ->
                modals.revokeBaselineEpoch = uiState.settings.device_epoch ?: 0
                viewModel.revokeAllTrustedDevices(masterPwd, keepCurrent)
            },
            onDismiss = {
                modals.revokeBaselineEpoch = null
                viewModel.clearInlineError()
                modals.showRevokeDevicesDialog = false
            },
        )
    }

    if (modals.showPostRevokeDialog) {
        PostRevokeSecurityDialog(
            onChangePasswordNow = {
                modals.showPostRevokeDialog = false
                viewModel.clearInlineError()
                modals.showChangePasswordDialog = true
            },
            onDismiss = { modals.showPostRevokeDialog = false },
        )
    }

    if (modals.showWipeDataDialog) {
        WipeAllDataDialog(
            isBusy = isBusy,
            onWipe = { masterPwd ->
                modals.showWipeDataDialog = false
                viewModel.wipeAllAppData(masterPwd)
            },
            onDismiss = { modals.showWipeDataDialog = false },
        )
    }

    if (modals.showOverrideKeyDialog) {
        OverrideKeyManagementDialog(
            lockout = uiState.lockout,
            isOnline = !uiState.isOffline,
            onGenerateOrRotate = { viewModel.generateAndSaveOverrideKey() },
            onCopyKey = { key ->
                viewModel.copySecret(text = key, label = "Local Override Key", seconds = 30)
            },
            onShareKeyFile = { key -> viewModel.exportOverrideKeyFile(key) },
            onRevoke = { viewModel.revokeOverrideKey() },
            onDismiss = {
                viewModel.clearGeneratedOverrideKeyDisplay()
                modals.showOverrideKeyDialog = false
            },
        )
    }

    if (modals.showDuressDialog) {
        DuressPasswordDialog(
            hasDuressConfigured = uiState.lockout.hasDuressPasswordConfigured,
            inlineError = uiState.inlineError,
            onSaveDuress = { duressPwd, currentMaster ->
                viewModel.setDuressPassword(duressPwd, currentMaster)
            },
            onClearDuress = { viewModel.clearDuressPassword() },
            onDismiss = {
                viewModel.clearInlineError()
                modals.showDuressDialog = false
            },
        )
    }

    if (modals.showAccountSwitcherDialog) {
        AccountSwitcherDialog(
            accounts = uiState.trustedAccounts,
            activeAccountKey = uiState.activeAccountKey,
            currentEmail = uiState.userEmail,
            onSwitchAccount = { key -> viewModel.switchTrustedAccount(key) },
            onRemoveAccount = { key -> viewModel.removeTrustedAccount(key) },
            onAddAnotherAccount = { viewModel.addAnotherAccount() },
            onDismiss = { modals.showAccountSwitcherDialog = false },
        )
    }

    if (uiState.deviceConsole.showEscapeHatchDialog) {
        EscapeHatchDialog(
            error = uiState.deviceConsole.escapeHatchError,
            onUnlockWithRecoveryCode = { code -> viewModel.unlockAdminEscapeHatchWithRecoveryCode(code) },
            onUnlockWithOverrideKey = { key -> viewModel.unlockAdminEscapeHatchWithOverrideKey(key) },
            onPickOverrideKeyFile = onPickEscapeHatchOverrideKeyFile,
            onDismiss = { viewModel.closeEscapeHatchDialog() },
        )
    }

    if (uiState.backupRestoreState.isOpen) {
        EncryptedBackupRestoreDialog(
            state = uiState.backupRestoreState,
            isOnline = !uiState.isOffline,
            onExportSaveFile = { viewModel.exportEncryptedVaultBackup(useShareSheet = false) },
            onExportShareSheet = { viewModel.exportEncryptedVaultBackup(useShareSheet = true) },
            onPickBackupFile = onPickBackupFile,
            onVerifyPassword = { pwd, mode -> viewModel.verifyBackupPasswordAndPlan(pwd, mode) },
            onSelectMode = { mode -> viewModel.setBackupRestoreMode(mode) },
            onExecuteRestore = { viewModel.executeBackupRestore() },
            onDismiss = { viewModel.closeBackupRestoreDialog() },
        )
    }

    if (uiState.csvImportState.isOpen) {
        CsvImportDialog(
            state = uiState.csvImportState,
            onPickCsvFile = onPickCsvFile,
            onToggleRecord = { id -> viewModel.toggleCsvRecordSelection(id) },
            onSelectAll = { all -> viewModel.selectAllCsvRecords(all) },
            onExecuteImport = { viewModel.executeCsvImport() },
            onDismiss = { viewModel.closeCsvImportDialog() },
        )
    }

    if (uiState.storageAnalyzerState.isOpen) {
        StorageAnalyzerDialog(
            state = uiState.storageAnalyzerState,
            isOffline = uiState.isOffline,
            onCompressNote = { noteId -> viewModel.compressEmbeddedImagesInNote(noteId) },
            onOpenNote = { noteId ->
                uiState.entries.firstOrNull { it.id == noteId }?.let { entry ->
                    viewModel.closeStorageAnalyzer()
                    viewModel.navigateBackToMain()
                    viewModel.selectNote(entry)
                }
            },
            onDismiss = { viewModel.closeStorageAnalyzer() },
        )
    }

    if (uiState.emergencyBinderState.isOpen) {
        EmergencyBinderDialog(
            state = uiState.emergencyBinderState,
            onCopyPassphrase = { pass ->
                viewModel.copySecret(text = pass, label = "Emergency Binder passphrase", seconds = 30)
            },
            onCreateAndShare = { title, ids, pass ->
                viewModel.createAndShareEmergencyBinder(
                    title = title,
                    selectedIds = ids,
                    passphrase = pass,
                )
            },
            onDismiss = { viewModel.closeEmergencyBinder() },
        )
    }

    if (uiState.batchLoginState.isOpen) {
        BatchLoginConverterDialog(
            state = uiState.batchLoginState,
            onToggleSelect = { id -> viewModel.toggleBatchLoginCandidate(id) },
            onSelectAll = { all -> viewModel.selectAllBatchLoginCandidates(all) },
            onCustomizeCandidate = { id -> viewModel.openBatchCandidateInInteractiveMapper(id) },
            onConvertSelected = { viewModel.executeBatchLoginConversion() },
            onDismiss = { viewModel.closeBatchLoginConverter() },
        )
    }

    if (uiState.passkeysState.isOpen) {
        PasskeysManagerDialog(
            state = uiState.passkeysState,
            onRefresh = { viewModel.refreshPasskeysManager() },
            onDeletePasskey = { credId -> viewModel.deletePasskeyFromManager(credId) },
            onDismiss = { viewModel.closePasskeysManager() },
        )
    }

    if (uiState.loginConverterState.isOpen) {
        InteractiveLoginConverterDialog(
            state = uiState.loginConverterState,
            onSelectEntry = { idx -> viewModel.setLoginMapperActiveEntry(idx) },
            onAddEntry = { viewModel.addLoginMapperEntry() },
            onRemoveEntry = { idx -> viewModel.removeLoginMapperEntry(idx) },
            onUpdateField = { idx, field, value -> viewModel.updateLoginMapperField(idx, field, value) },
            onAssignBlock = { blockIdx, field -> viewModel.assignLoginMapperBlock(blockIdx, field) },
            onAssignSelection = { text, field -> viewModel.assignLoginMapperSelection(text, field) },
            onReturnBlockToNotes = { blockIdx -> viewModel.returnLoginMapperBlockToNotes(blockIdx) },
            onUndo = { viewModel.undoLoginMapper() },
            onReset = { viewModel.resetLoginMapperToAutoDetected() },
            onTogglePreserveOriginal = { preserve -> viewModel.setLoginMapperPreserveOriginal(preserve) },
            onApply = { viewModel.applyInteractiveLoginConversion() },
            onDismiss = { viewModel.closeInteractiveLoginConverter() },
        )
    }
}

// ---- Settings Dialogs -------------------------------------------------------

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun TotpEnrollmentDialog(
    enrollment: TotpEnrollmentState,
    isBusy: Boolean,
    onCopyKey: () -> Unit,
    onEnable: (masterPassword: String, code: String) -> Unit,
    onCancel: () -> Unit,
) {
    val context = LocalContext.current
    val focusManager = LocalFocusManager.current
    var masterPassword by remember { mutableStateOf("") }
    var showMaster by remember { mutableStateOf(false) }
    var totpCode by remember { mutableStateOf("") }
    var intentError by remember { mutableStateOf<String?>(null) }

    val cleanCode = totpCode.filter { it in '0'..'9' }
    val submit: () -> Unit = {
        if (!isBusy && masterPassword.isNotEmpty() && cleanCode.length == 6) {
            focusManager.clearFocus()
            onEnable(masterPassword, cleanCode)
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
                .fillMaxWidth(0.94f)
                .widthIn(max = 500.dp),
            shape = RoundedCornerShape(26.dp),
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 6.dp,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.QrCode2,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                    )
                    Text(
                        text = "Enable Two-Factor Auth (TOTP)",
                        style = MaterialTheme.typography.headlineSmall,
                        modifier = Modifier.weight(1f),
                    )
                }

                // Step 1: Verify Master Password
                Text(
                    text = "1. Verify your Master Password",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                )
                SecureOutlinedTextField(
                    value = masterPassword,
                    onValueChange = { masterPassword = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Master Password") },
                    isPassword = true,
                    passwordVisible = showMaster,
                    onTogglePasswordVisibility = { showMaster = !showMaster },
                    enabled = !isBusy,
                    imeAction = ImeAction.Next,
                    keyboardActions = KeyboardActions(
                        onNext = { focusManager.moveFocus(FocusDirection.Down) },
                    ),
                )

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                // Step 2: Add to Authenticator App
                Text(
                    text = "2. Add account to your authenticator app",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                )

                Column(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    QrCodeCard(
                        matrix = enrollment.qrMatrix,
                        modifier = Modifier.size(196.dp),
                    )

                    FilledTonalButton(
                        onClick = {
                            intentError = null
                            try {
                                val intent = Intent(Intent.ACTION_VIEW, Uri.parse(enrollment.otpAuthUri))
                                context.startActivity(intent)
                            } catch (_: ActivityNotFoundException) {
                                intentError = "No authenticator app found on this device. " +
                                    "Install Google Authenticator, Aegis, or Authy, or copy the setup key below."
                            }
                        },
                        enabled = !isBusy,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp),
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.OpenInNew,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Open in Authenticator App")
                    }

                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text(
                                text = "Manual setup key (Base32)",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Text(
                                text = enrollment.formattedSecret,
                                style = MaterialTheme.typography.bodyMedium.copy(
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.SemiBold,
                                ),
                                textAlign = TextAlign.Center,
                            )
                            OutlinedButton(
                                onClick = onCopyKey,
                                enabled = !isBusy,
                                shape = RoundedCornerShape(12.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.ContentCopy,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp),
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("Copy key (30s)")
                            }
                        }
                    }
                }

                if (!intentError.isNullOrBlank()) {
                    SettingsErrorBanner(message = intentError!!)
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                // Step 3: Live 6-digit verification code
                Text(
                    text = "3. Verify live 6-digit code",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                )

                SecureOutlinedTextField(
                    value = totpCode,
                    onValueChange = { raw -> totpCode = raw.filter { it in '0'..'9' }.take(6) },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("6-digit Authenticator Code") },
                    placeholder = { Text("000000") },
                    isPassword = false,
                    isError = !enrollment.error.isNullOrBlank(),
                    enabled = !isBusy,
                    keyboardType = KeyboardType.Number,
                    imeAction = ImeAction.Done,
                    keyboardActions = KeyboardActions(onDone = { submit() }),
                )

                if (!enrollment.error.isNullOrBlank()) {
                    SettingsErrorBanner(message = enrollment.error)
                }

                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    TextButton(onClick = onCancel, enabled = !isBusy) {
                        Text("Cancel")
                    }
                    Button(
                        onClick = submit,
                        enabled = !isBusy && masterPassword.isNotEmpty() && cleanCode.length == 6,
                    ) {
                        if (isBusy) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(16.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary,
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                        }
                        Text("Activate TOTP")
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun DisableTotpDialog(
    isBusy: Boolean,
    errorMessage: String?,
    onDisable: (masterPassword: String, code: String) -> Unit,
    onDismiss: () -> Unit,
) {
    val focusManager = LocalFocusManager.current
    var masterPassword by remember { mutableStateOf("") }
    var showMaster by remember { mutableStateOf(false) }
    var code by remember { mutableStateOf("") }
    val cleanCode = code.filter { it in '0'..'9' }

    val submit: () -> Unit = {
        if (!isBusy && masterPassword.isNotEmpty() && cleanCode.length == 6) {
            focusManager.clearFocus()
            onDisable(masterPassword, cleanCode)
        }
    }

    Dialog(
        onDismissRequest = { if (!isBusy) onDismiss() },
        properties = DialogProperties(
            dismissOnClickOutside = false,
            dismissOnBackPress = !isBusy,
            usePlatformDefaultWidth = false,
        ),
    ) {
        Surface(
            modifier = Modifier
                .imePadding()
                .fillMaxWidth(0.94f)
                .widthIn(max = 460.dp),
            shape = RoundedCornerShape(26.dp),
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 6.dp,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Shield,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.error,
                    )
                    Text(
                        text = "Disable Two-Factor Auth",
                        style = MaterialTheme.typography.headlineSmall,
                        modifier = Modifier.weight(1f),
                    )
                }
                Text(
                    text = "Verify both your Master Password and a current 6-digit authenticator code to disable TOTP.",
                    style = MaterialTheme.typography.bodyMedium,
                )
                SecureOutlinedTextField(
                    value = masterPassword,
                    onValueChange = { masterPassword = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Master Password") },
                    isPassword = true,
                    passwordVisible = showMaster,
                    onTogglePasswordVisibility = { showMaster = !showMaster },
                    enabled = !isBusy,
                    imeAction = ImeAction.Next,
                    keyboardActions = KeyboardActions(
                        onNext = { focusManager.moveFocus(FocusDirection.Down) },
                    ),
                )
                SecureOutlinedTextField(
                    value = code,
                    onValueChange = { raw -> code = raw.filter { it in '0'..'9' }.take(6) },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Current 6-digit Code") },
                    placeholder = { Text("000000") },
                    isPassword = false,
                    enabled = !isBusy,
                    keyboardType = KeyboardType.Number,
                    imeAction = ImeAction.Done,
                    keyboardActions = KeyboardActions(onDone = { submit() }),
                )
                if (!errorMessage.isNullOrBlank()) {
                    SettingsErrorBanner(message = errorMessage)
                }
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    TextButton(onClick = onDismiss, enabled = !isBusy) {
                        Text("Cancel")
                    }
                    Button(
                        onClick = submit,
                        enabled = !isBusy && masterPassword.isNotEmpty() && cleanCode.length == 6,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.error,
                            contentColor = MaterialTheme.colorScheme.onError,
                        ),
                    ) {
                        Text("Disable TOTP")
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ChangeMasterPasswordDialog(
    isBusy: Boolean,
    serverError: String?,
    succeededToast: Boolean,
    onSubmit: (currentMaster: String, newMaster: String) -> Unit,
    onDismiss: () -> Unit,
) {
    val focusManager = LocalFocusManager.current
    var currentMaster by remember { mutableStateOf("") }
    var newMaster by remember { mutableStateOf("") }
    var confirmMaster by remember { mutableStateOf("") }
    var showCurrent by remember { mutableStateOf(false) }
    var showNew by remember { mutableStateOf(false) }
    var showConfirm by remember { mutableStateOf(false) }
    var localError by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(succeededToast) {
        if (succeededToast) {
            onDismiss()
        }
    }

    val attemptSubmit: () -> Unit = {
        val ruleError = PasswordRules.validateMasterPassword(newMaster)
        when {
            currentMaster.isEmpty() -> localError = "Enter your current Master Password."
            ruleError != null -> localError = ruleError
            newMaster != confirmMaster -> localError = "The two new passwords do not match."
            else -> {
                localError = null
                focusManager.clearFocus()
                onSubmit(currentMaster, newMaster)
            }
        }
    }

    val effectiveError = localError ?: serverError

    Dialog(
        onDismissRequest = { if (!isBusy) onDismiss() },
        properties = DialogProperties(
            dismissOnClickOutside = false,
            dismissOnBackPress = !isBusy,
            usePlatformDefaultWidth = false,
        ),
    ) {
        Surface(
            modifier = Modifier
                .imePadding()
                .fillMaxWidth(0.94f)
                .widthIn(max = 460.dp),
            shape = RoundedCornerShape(26.dp),
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 6.dp,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    text = "Change Master Password",
                    style = MaterialTheme.typography.headlineSmall,
                )
                Text(
                    text = "Re-encrypts your vault key with a new Master Password. Your existing notes and recovery codes remain intact.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                SecureOutlinedTextField(
                    value = currentMaster,
                    onValueChange = {
                        currentMaster = it
                        localError = null
                    },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Current Master Password") },
                    isPassword = true,
                    passwordVisible = showCurrent,
                    onTogglePasswordVisibility = { showCurrent = !showCurrent },
                    enabled = !isBusy,
                    imeAction = ImeAction.Next,
                    keyboardActions = KeyboardActions(
                        onNext = { focusManager.moveFocus(FocusDirection.Down) },
                    ),
                )

                SecureOutlinedTextField(
                    value = newMaster,
                    onValueChange = {
                        newMaster = it
                        localError = null
                    },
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
                    onValueChange = {
                        confirmMaster = it
                        localError = null
                    },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Confirm New Master Password") },
                    isPassword = true,
                    passwordVisible = showConfirm,
                    onTogglePasswordVisibility = { showConfirm = !showConfirm },
                    enabled = !isBusy,
                    imeAction = ImeAction.Done,
                    keyboardActions = KeyboardActions(onDone = { attemptSubmit() }),
                )

                Text(
                    text = "At least 8 characters, at least 1 digit, and not exactly 16 digits.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                if (!effectiveError.isNullOrBlank()) {
                    SettingsErrorBanner(message = effectiveError)
                }

                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    TextButton(onClick = onDismiss, enabled = !isBusy) {
                        Text("Cancel")
                    }
                    Button(
                        onClick = attemptSubmit,
                        enabled = !isBusy && currentMaster.isNotEmpty() &&
                            newMaster.isNotEmpty() && confirmMaster.isNotEmpty(),
                    ) {
                        if (isBusy) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(16.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary,
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                        }
                        Text("Update Password")
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun RevokeTrustedDevicesDialog(
    isBusy: Boolean,
    isCurrentDeviceTrusted: Boolean,
    errorMessage: String?,
    onRevoke: (masterPassword: String, keepCurrentDevice: Boolean) -> Unit,
    onDismiss: () -> Unit,
) {
    var masterPassword by remember { mutableStateOf("") }
    var showMaster by remember { mutableStateOf(false) }
    var keepCurrent by remember(isCurrentDeviceTrusted) { mutableStateOf(isCurrentDeviceTrusted) }

    val submit: () -> Unit = {
        if (!isBusy && masterPassword.isNotEmpty()) {
            onRevoke(masterPassword, if (isCurrentDeviceTrusted) keepCurrent else false)
        }
    }

    Dialog(
        onDismissRequest = { if (!isBusy) onDismiss() },
        properties = DialogProperties(
            dismissOnClickOutside = false,
            dismissOnBackPress = !isBusy,
            usePlatformDefaultWidth = false,
        ),
    ) {
        Surface(
            modifier = Modifier
                .imePadding()
                .fillMaxWidth(0.94f)
                .widthIn(max = 460.dp),
            shape = RoundedCornerShape(26.dp),
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 6.dp,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.PhonelinkErase,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.error,
                    )
                    Text(
                        text = "Revoke All Trusted Devices",
                        style = MaterialTheme.typography.headlineSmall,
                        modifier = Modifier.weight(1f),
                    )
                }
                Text(
                    text = "Increments your remote device epoch on Google Drive. Any lost or stolen phone or browser " +
                        "will automatically wipe its offline cache as soon as it reconnects.",
                    style = MaterialTheme.typography.bodyMedium,
                )

                if (isCurrentDeviceTrusted) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .toggleable(
                                value = keepCurrent,
                                enabled = !isBusy,
                                role = Role.Checkbox,
                                onValueChange = { keepCurrent = it },
                            )
                            .padding(vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Checkbox(checked = keepCurrent, onCheckedChange = null, enabled = !isBusy)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "Keep this current device trusted",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }

                SecureOutlinedTextField(
                    value = masterPassword,
                    onValueChange = { masterPassword = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Verify Master Password") },
                    isPassword = true,
                    passwordVisible = showMaster,
                    onTogglePasswordVisibility = { showMaster = !showMaster },
                    enabled = !isBusy,
                    imeAction = ImeAction.Done,
                    keyboardActions = KeyboardActions(onDone = { submit() }),
                )

                if (!errorMessage.isNullOrBlank()) {
                    SettingsErrorBanner(message = errorMessage)
                }

                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    TextButton(onClick = onDismiss, enabled = !isBusy) {
                        Text("Cancel")
                    }
                    Button(
                        onClick = submit,
                        enabled = !isBusy && masterPassword.isNotEmpty(),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.error,
                            contentColor = MaterialTheme.colorScheme.onError,
                        ),
                    ) {
                        Text("Revoke Devices")
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PostRevokeSecurityDialog(
    onChangePasswordNow: () -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val extended = LocalENotesExtendedColors.current
    var browserError by remember { mutableStateOf<String?>(null) }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            modifier = Modifier
                .imePadding()
                .fillMaxWidth(0.94f)
                .widthIn(max = 460.dp),
            shape = RoundedCornerShape(26.dp),
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 6.dp,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.CheckCircle,
                        contentDescription = null,
                        tint = extended.success,
                    )
                    Text(
                        text = "Trusted Devices Revoked",
                        style = MaterialTheme.typography.headlineSmall,
                        modifier = Modifier.weight(1f),
                    )
                }
                Text(
                    text = "All other trusted devices have been revoked and will wipe their local offline caches on next reconnect. " +
                        "For a lost or stolen device, complete these two follow-up steps:",
                    style = MaterialTheme.typography.bodyMedium,
                )

                FilledTonalButton(
                    onClick = onChangePasswordNow,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Key,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Change Master Password Now")
                }

                OutlinedButton(
                    onClick = {
                        browserError = null
                        try {
                            val intent = Intent(
                                Intent.ACTION_VIEW,
                                Uri.parse(GOOGLE_DEVICE_ACTIVITY_URL),
                            )
                            context.startActivity(intent)
                        } catch (_: ActivityNotFoundException) {
                            browserError = "No web browser found. Open $GOOGLE_DEVICE_ACTIVITY_URL on another device."
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Rounded.OpenInNew,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Open Google Device Activity")
                }

                if (!browserError.isNullOrBlank()) {
                    SettingsErrorBanner(message = browserError!!)
                }

                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    TextButton(onClick = onDismiss) {
                        Text("Done")
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun WipeAllDataDialog(
    isBusy: Boolean,
    onWipe: (masterPassword: String) -> Unit,
    onDismiss: () -> Unit,
) {
    var understood by remember { mutableStateOf(false) }
    var masterPassword by remember { mutableStateOf("") }
    var showMaster by remember { mutableStateOf(false) }

    val submit: () -> Unit = {
        if (!isBusy && understood && masterPassword.isNotEmpty()) {
            onWipe(masterPassword)
        }
    }

    Dialog(
        onDismissRequest = { if (!isBusy) onDismiss() },
        properties = DialogProperties(
            dismissOnClickOutside = false,
            dismissOnBackPress = !isBusy,
            usePlatformDefaultWidth = false,
        ),
    ) {
        Surface(
            modifier = Modifier
                .imePadding()
                .fillMaxWidth(0.94f)
                .widthIn(max = 460.dp),
            shape = RoundedCornerShape(26.dp),
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 6.dp,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.DeleteForever,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.error,
                    )
                    Text(
                        text = "Wipe All App Data?",
                        style = MaterialTheme.typography.headlineSmall,
                        modifier = Modifier.weight(1f),
                    )
                }
                Text(
                    text = "This permanently deletes your entire \"eNotes Manager\" folder on Google Drive " +
                        "(all notes, settings, config, and recovery codes) and wipes this device's offline vault. " +
                        "This action CANNOT be undone.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error,
                )

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .toggleable(
                            value = understood,
                            enabled = !isBusy,
                            role = Role.Checkbox,
                            onValueChange = { understood = it },
                        )
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Checkbox(checked = understood, onCheckedChange = null, enabled = !isBusy)
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "I understand all my encrypted notes will be permanently deleted.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }

                SecureOutlinedTextField(
                    value = masterPassword,
                    onValueChange = { masterPassword = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Enter Master Password to confirm") },
                    isPassword = true,
                    passwordVisible = showMaster,
                    onTogglePasswordVisibility = { showMaster = !showMaster },
                    enabled = !isBusy,
                    imeAction = ImeAction.Done,
                    keyboardActions = KeyboardActions(onDone = { submit() }),
                )

                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    TextButton(onClick = onDismiss, enabled = !isBusy) {
                        Text("Cancel")
                    }
                    Button(
                        onClick = submit,
                        enabled = !isBusy && understood && masterPassword.isNotEmpty(),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.error,
                            contentColor = MaterialTheme.colorScheme.onError,
                        ),
                    ) {
                        Text("Wipe Everything")
                    }
                }
            }
        }
    }
}

// ---- Reusable Settings Section & Form Components ----------------------------

@Composable
internal fun UnlockMethodSettingsSection(
    activeMode: VaultUnlockMode,
    keystoreBacking: String,
    biometricAvailable: Boolean,
    biometricEnrolled: Boolean,
    trustedDevice: Boolean,
    isBusy: Boolean,
    onSelectMode: (VaultUnlockMode) -> Unit,
    modifier: Modifier = Modifier,
) {
    val extended = LocalENotesExtendedColors.current
    val backing = keystoreBacking.ifBlank { "Hardware TEE" }
    val isHardwareBacked = backing.contains("StrongBox", ignoreCase = true) ||
        backing.contains("TEE", ignoreCase = true)
    val canUseBiometrics = biometricAvailable && trustedDevice

    SettingsSectionCard(
        title = "Unlock Method",
        icon = Icons.Rounded.Fingerprint,
        modifier = modifier,
    ) {
        StatusHeaderRow(
            title = "Active: ${activeMode.displayLabel}",
            badge = {
                StatusBadge(
                    text = backing,
                    containerColor = if (isHardwareBacked) {
                        MaterialTheme.colorScheme.primaryContainer
                    } else {
                        extended.sensitiveContainer
                    },
                    contentColor = if (isHardwareBacked) {
                        MaterialTheme.colorScheme.onPrimaryContainer
                    } else {
                        extended.onSensitiveContainer
                    },
                )
            },
        )

        Text(
            text = "Choose how eNotesMgr unlocks on this device. Biometric options wrap your local vault key inside Android Keystore ($backing) and automatically reset if device fingerprints change.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .selectableGroup(),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            UnlockMethodOptionCard(
                title = "Master Password Only",
                description = "Always unlock with your Master Password. Disables biometric unlock on this device.",
                selected = activeMode == VaultUnlockMode.MASTER_PASSWORD_ONLY,
                enabled = !isBusy,
                onClick = { onSelectMode(VaultUnlockMode.MASTER_PASSWORD_ONLY) },
            )
            UnlockMethodOptionCard(
                title = "Biometrics Only",
                description = "Unlock exclusively with Class-3 fingerprint/face online and offline. Automatically falls back to Master Password Only if Android invalidates your biometric key or the cloud key rotates.",
                selected = activeMode == VaultUnlockMode.BIOMETRICS,
                enabled = !isBusy && canUseBiometrics,
                onClick = { onSelectMode(VaultUnlockMode.BIOMETRICS) },
            )
            UnlockMethodOptionCard(
                title = "Master Password + Biometrics",
                description = "Requires your Master Password AND Class-3 biometrics on every unlock and Autofill.",
                selected = activeMode == VaultUnlockMode.MASTER_AND_BIOMETRICS,
                enabled = !isBusy && canUseBiometrics,
                onClick = { onSelectMode(VaultUnlockMode.MASTER_AND_BIOMETRICS) },
            )
        }

        when {
            !biometricAvailable -> {
                Text(
                    text = "Class-3 strong biometric hardware is unavailable or not set up in Android Settings.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }
            !trustedDevice -> {
                Text(
                    text = "Enable \"Trust & Sync\" below before activating Biometrics Only or Master Password + Biometrics on this device.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            !biometricEnrolled -> {
                Text(
                    text = "Selecting Biometrics Only or Master Password + Biometrics will prompt for Class-3 fingerprint/face enrollment.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
private fun UnlockMethodOptionCard(
    title: String,
    description: String,
    selected: Boolean,
    enabled: Boolean,
    onClick: () -> Unit,
) {
    val shape = RoundedCornerShape(14.dp)
    val containerColor = when {
        !enabled -> MaterialTheme.colorScheme.surfaceContainerLowest
        selected -> MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f)
        else -> MaterialTheme.colorScheme.surfaceContainerLow
    }
    val borderColor = when {
        !enabled -> MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f)
        selected -> MaterialTheme.colorScheme.primary
        else -> MaterialTheme.colorScheme.outlineVariant
    }
    val titleColor = if (enabled) {
        MaterialTheme.colorScheme.onSurface
    } else {
        MaterialTheme.colorScheme.onSurface.copy(alpha = 0.5f)
    }
    val descColor = if (enabled) {
        MaterialTheme.colorScheme.onSurfaceVariant
    } else {
        MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.5f)
    }

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .selectable(
                selected = selected,
                enabled = enabled,
                role = Role.RadioButton,
                onClick = onClick,
            ),
        shape = shape,
        color = containerColor,
        border = BorderStroke(if (selected) 1.5.dp else 1.dp, borderColor),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.Top,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            RadioButton(
                selected = selected,
                onClick = null,
                enabled = enabled,
                modifier = Modifier.padding(top = 2.dp),
            )
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = titleColor,
                )
                Text(
                    text = description,
                    style = MaterialTheme.typography.bodySmall,
                    color = descColor,
                )
            }
        }
    }
}

@Composable
internal fun ScreenshotProtectionSettingsSection(
    screenProtection: ScreenProtectionState,
    isBusy: Boolean,
    onSetBlockScreenshots: (Boolean) -> Unit,
    onSetTemporaryScreenshotsAllowed: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
) {
    val extended = LocalENotesExtendedColors.current
    val tempAllowed = screenProtection.isTempScreenshotsActive
    val remainingSec = screenProtection.remainingTempScreenshotSeconds
    val screenCaptured = screenProtection.isScreenCaptured
    val blockingEnabled = screenProtection.blockScreenshots

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        StatusHeaderRow(
            title = "Screenshot Protection",
            badge = {
                StatusBadge(
                    text = when {
                        screenCaptured -> "Capture Blocked"
                        tempAllowed -> "Allowed · ${formatCountdownMmSs(remainingSec)}"
                        blockingEnabled -> "FLAG_SECURE ON"
                        else -> "Allowed (Temp)"
                    },
                    containerColor = when {
                        screenCaptured -> MaterialTheme.colorScheme.errorContainer
                        tempAllowed || !blockingEnabled -> extended.sensitiveContainer
                        else -> extended.success.copy(alpha = 0.16f)
                    },
                    contentColor = when {
                        screenCaptured -> MaterialTheme.colorScheme.error
                        tempAllowed || !blockingEnabled -> extended.onSensitiveContainer
                        else -> extended.success
                    },
                )
            },
        )

        SettingsSwitchRow(
            title = "Block Screenshots (FLAG_SECURE)",
            subtitle = when {
                screenCaptured ->
                    "Enforced: ${screenProtection.captureReason ?: "Screen recording or external display detected"}. FLAG_SECURE and Privacy Curtain stay active."
                blockingEnabled ->
                    "Screenshots, screen recording, and Recents thumbnails are blocked across the app."
                else ->
                    "Temporarily OFF by default so you can take UI feedback screenshots. Live screen recording & external/cast display Privacy Curtain, anti-tapjacking, clipboard auto-clear, and memory zeroization remain 100% active."
            },
            checked = blockingEnabled,
            enabled = !isBusy && !screenCaptured,
            onCheckedChange = onSetBlockScreenshots,
        )

        if (blockingEnabled) {
            SettingsSwitchRow(
                title = "Allow Screenshots for Feedback (5 min)",
                subtitle = when {
                    screenCaptured ->
                        "Blocked: ${screenProtection.captureReason ?: "Screen recording or external display detected"}. FLAG_SECURE and Privacy Curtain are enforced."
                    tempAllowed ->
                        "Screenshots temporarily allowed · Auto-reverts to FLAG_SECURE ON in ${formatCountdownMmSs(remainingSec)}, or immediately on vault lock or app background."
                    else ->
                        "Temporarily pause FLAG_SECURE for 5 minutes to capture feedback; auto-reverts at 0:00, on lock, or on background."
                },
                checked = tempAllowed,
                enabled = !isBusy && !screenCaptured,
                onCheckedChange = onSetTemporaryScreenshotsAllowed,
            )
        }
    }
}

@Composable
private fun AndroidAutofillSettingsCard(
    savePromptEnabled: Boolean,
    isBusy: Boolean,
    onToggleSavePrompt: (Boolean) -> Unit,
) {
    val context = LocalContext.current
    val extended = LocalENotesExtendedColors.current
    val lifecycleOwner = LocalLifecycleOwner.current

    fun queryAutofillEnabled(): Boolean = runCatching {
        val manager = context.getSystemService(AutofillManager::class.java)
        manager?.hasEnabledAutofillServices() == true
    }.getOrDefault(false)

    var isAutofillActive by remember { mutableStateOf(queryAutofillEnabled()) }
    var launchFallbackError by remember { mutableStateOf<String?>(null) }

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                isAutofillActive = queryAutofillEnabled()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    SettingsSectionCard(
        title = "Android Autofill",
        icon = Icons.Rounded.Key,
    ) {
        StatusHeaderRow(
            title = if (isAutofillActive) "Autofill Service: Active" else "Autofill Service: Not Enabled",
            badge = {
                StatusBadge(
                    text = if (isAutofillActive) "Active" else "Not Enabled",
                    containerColor = if (isAutofillActive) {
                        extended.success.copy(alpha = 0.16f)
                    } else {
                        MaterialTheme.colorScheme.surfaceContainerHigh
                    },
                    contentColor = if (isAutofillActive) {
                        extended.success
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    },
                )
            },
        )

        Text(
            text = "Autofill logins in apps & verified browsers with Android 11+ inline keyboard chips, " +
                "anti-phishing domain matching, and automatic live 2FA code copy (30s hidden clipboard). " +
                "Locked Sensitive Notes are strictly excluded from Autofill.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        FilledTonalButton(
            onClick = {
                launchFallbackError = null
                val requestIntent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
                    data = Uri.parse("package:${context.packageName}")
                }
                try {
                    context.startActivity(requestIntent)
                } catch (_: ActivityNotFoundException) {
                    launchFallbackError = "Open Android Settings > Passwords, passkeys & autofill to enable eNotesMgr."
                } catch (_: Exception) {
                    launchFallbackError = "Could not open Android Autofill settings on this device."
                }
            },
            enabled = !isBusy,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
        ) {
            Icon(
                imageVector = Icons.Rounded.Key,
                contentDescription = null,
                modifier = Modifier.size(18.dp),
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(if (isAutofillActive) "Manage eNotesMgr Autofill" else "Enable eNotesMgr Autofill")
        }

        launchFallbackError?.let { err ->
            Text(
                text = err,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        }

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        SettingsSwitchRow(
            title = "Prompt to Save / Update Logins via Autofill",
            subtitle = "Offer to save newly entered app or browser logins to eNotesMgr after explicit confirmation.",
            checked = savePromptEnabled,
            enabled = !isBusy,
            onCheckedChange = onToggleSavePrompt,
        )
    }
}

@Composable
internal fun AndroidPasskeysSettingsCard(
    isBusy: Boolean,
    onManagePasskeys: () -> Unit,
) {
    val context = LocalContext.current
    var launchFallbackError by remember { mutableStateOf<String?>(null) }

    SettingsSectionCard(
        title = "Passkeys",
        icon = Icons.Rounded.Key,
    ) {
        Text(
            text = "Store and sign in with zero-knowledge ES256 passkeys encrypted in Config/passkeys.json " +
                "and synced offline via Android Keystore-wrapped storage. Private keys never leave encrypted storage unmasked.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        FilledTonalButton(
            onClick = onManagePasskeys,
            enabled = !isBusy,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("btn_manage_passkeys"),
            shape = RoundedCornerShape(14.dp),
        ) {
            Icon(
                imageVector = Icons.Rounded.Key,
                contentDescription = null,
                modifier = Modifier.size(18.dp),
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text("Manage Passkeys")
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            OutlinedButton(
                onClick = {
                    launchFallbackError = null
                    val providerAction = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
                        Settings.ACTION_CREDENTIAL_PROVIDER
                    } else {
                        "android.settings.CREDENTIAL_PROVIDER"
                    }
                    val providerIntent = Intent(providerAction).apply {
                        data = Uri.parse("package:${context.packageName}")
                    }
                    try {
                        context.startActivity(providerIntent)
                    } catch (_: ActivityNotFoundException) {
                        runCatching {
                            context.startActivity(Intent(Settings.ACTION_SETTINGS))
                        }.onFailure {
                            launchFallbackError = "Open Android Settings > Passwords, passkeys & autofill to enable eNotesMgr."
                        }
                    } catch (_: Exception) {
                        runCatching {
                            context.startActivity(Intent(Settings.ACTION_SETTINGS))
                        }.onFailure {
                            launchFallbackError = "Could not open Android Passkey settings on this device."
                        }
                    }
                },
                enabled = !isBusy,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("btn_android_passkey_settings"),
                shape = RoundedCornerShape(14.dp),
            ) {
                Icon(
                    imageVector = Icons.AutoMirrored.Rounded.OpenInNew,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text("Android Passkey Settings")
            }
        }

        launchFallbackError?.let { err ->
            Text(
                text = err,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        }
    }
}

@Composable
private fun SettingsSectionCard(
    title: String,
    icon: ImageVector,
    modifier: Modifier = Modifier,
    trailingAction: (@Composable () -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    ElevatedCard(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(22.dp),
                )
                Spacer(modifier = Modifier.width(10.dp))
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.weight(1f),
                )
                if (trailingAction != null) {
                    trailingAction()
                }
            }
            content()
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun <T> SettingsDropdownField(
    label: String,
    supportingText: String,
    options: List<DropdownOption<T>>,
    selectedValue: T,
    enabled: Boolean,
    onSelect: (T) -> Unit,
) {
    var expanded by remember { mutableStateOf(false) }
    val selectedLabel = options.firstOrNull { it.value == selectedValue }?.label
        ?: selectedValue?.toString().orEmpty()

    ExposedDropdownMenuBox(
        expanded = expanded && enabled,
        onExpandedChange = { if (enabled) expanded = !expanded },
        modifier = Modifier.fillMaxWidth(),
    ) {
        OutlinedTextField(
            value = selectedLabel,
            onValueChange = {},
            readOnly = true,
            enabled = enabled,
            label = { Text(label) },
            supportingText = { Text(supportingText) },
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = expanded && enabled) },
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier
                .menuAnchor(MenuAnchorType.PrimaryNotEditable, enabled = enabled)
                .fillMaxWidth(),
        )
        ExposedDropdownMenu(
            expanded = expanded && enabled,
            onDismissRequest = { expanded = false },
        ) {
            options.forEach { option ->
                DropdownMenuItem(
                    text = { Text(option.label) },
                    onClick = {
                        onSelect(option.value)
                        expanded = false
                    },
                )
            }
        }
    }
}

@Composable
private fun SettingsSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    enabled: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .toggleable(
                value = checked,
                enabled = enabled,
                role = Role.Switch,
                onValueChange = onCheckedChange,
            )
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(modifier = Modifier.width(12.dp))
        Switch(
            checked = checked,
            onCheckedChange = null,
            enabled = enabled,
        )
    }
}

@Composable
internal fun HygieneRow(
    label: String,
    value: String,
    valueColor: Color,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(1f),
        )
        Spacer(modifier = Modifier.width(12.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.labelLarge,
            color = valueColor,
            textAlign = TextAlign.End,
            modifier = Modifier.weight(1f, fill = false),
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun StatusHeaderRow(
    title: String,
    badge: @Composable () -> Unit,
) {
    FlowRow(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.titleSmall,
            modifier = Modifier.align(Alignment.CenterVertically),
        )
        Box(modifier = Modifier.align(Alignment.CenterVertically)) {
            badge()
        }
    }
}

@Composable
internal fun StatusBadge(
    text: String,
    containerColor: Color,
    contentColor: Color,
) {
    Surface(
        shape = CircleShape,
        color = containerColor,
        contentColor = contentColor,
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            softWrap = false,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
        )
    }
}

@Composable
private fun SettingsErrorBanner(message: String) {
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

private fun formatSettingsTimestamp(epochMs: Long): String =
    runCatching {
        DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(epochMs))
    }.getOrDefault("")

private fun formatSettingsBytes(bytes: Long): String = when {
    bytes <= 0L -> "0 B"
    bytes < 1024L -> "$bytes B"
    bytes < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", bytes / 1024.0)
    else -> String.format(Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0))
}

private fun formatCountdownMmSs(seconds: Int): String {
    val safe = seconds.coerceAtLeast(0)
    val mins = safe / 60
    val secs = safe % 60
    return String.format(Locale.US, "%d:%02d", mins, secs)
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun WaveCPowerSettingsSection(
    currentVersion: String,
    localPrefs: LocalSecurityPrefs,
    availableUpdate: GitHubReleaseInfo?,
    updateCheckInProgress: Boolean,
    isDownloadingUpdate: Boolean,
    updateStatusMessage: String?,
    isBusy: Boolean,
    onToggleExpiryNotifications: (Boolean) -> Unit,
    onCheckForUpdates: () -> Unit,
    onDownloadAndInstall: () -> Unit,
    onToggleDailyUpdateCheck: (Boolean) -> Unit,
) {
    val extended = LocalENotesExtendedColors.current
    val persistedNewerVersion = localPrefs.latestKnownReleaseVersion?.takeIf { candidate ->
        AppUpdateChecker.compareSemver(currentVersion, candidate) < 0
    }
    val hasNewerUpdate = availableUpdate != null || persistedNewerVersion != null
    val displayNewVersion = availableUpdate?.versionName ?: persistedNewerVersion

    Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
        // Zero-Secret Expiry Radar Notifications (#3)
        SettingsSectionCard(
            title = "Expiry Reminder Notifications",
            icon = Icons.Rounded.NotificationsActive,
        ) {
            SettingsSwitchRow(
                title = "Zero-Secret Expiry Notifications",
                subtitle = "Opt-in daily reminders at 30, 14, 7, 1, and 0 days before tracked expiries. Stores ONLY (date, count) locally — zero note titles, labels, or IDs.",
                checked = localPrefs.expiryNotificationsEnabled,
                enabled = !isBusy,
                onCheckedChange = onToggleExpiryNotifications,
            )
            Text(
                text = if (localPrefs.expiryNotificationsEnabled) {
                    "Active: Daily background reminders enabled (generic zero-secret alerts only)."
                } else {
                    "Off by default. Turning off clears the local schedule immediately."
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        // In-App Signed APK Updater (#1)
        SettingsSectionCard(
            title = "App Updates",
            icon = Icons.Rounded.SystemUpdate,
        ) {
            StatusHeaderRow(
                title = "Installed: v$currentVersion",
                badge = {
                    StatusBadge(
                        text = if (hasNewerUpdate && displayNewVersion != null) {
                            "v$displayNewVersion Available"
                        } else {
                            "Signed APK"
                        },
                        containerColor = if (hasNewerUpdate) {
                            extended.success.copy(alpha = 0.16f)
                        } else {
                            MaterialTheme.colorScheme.surfaceContainerHigh
                        },
                        contentColor = if (hasNewerUpdate) {
                            extended.success
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        },
                    )
                },
            )

            Text(
                text = "Checks official GitHub Releases (android-latest) and verifies BOTH the SHA-256 digest and eNotesMgr release signing certificate before installing.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            if (!updateStatusMessage.isNullOrBlank()) {
                Text(
                    text = updateStatusMessage,
                    style = MaterialTheme.typography.bodySmall,
                    fontWeight = FontWeight.Medium,
                    color = MaterialTheme.colorScheme.primary,
                )
            } else if (localPrefs.lastUpdateCheckAtMs > 0L) {
                Text(
                    text = "Last checked: ${formatSettingsTimestamp(localPrefs.lastUpdateCheckAtMs)}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            if (updateCheckInProgress || isDownloadingUpdate) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }

            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                FilledTonalButton(
                    onClick = onCheckForUpdates,
                    enabled = !isBusy && !updateCheckInProgress && !isDownloadingUpdate,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.testTag("btn_check_updates"),
                ) {
                    Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Check for Updates")
                }

                if (hasNewerUpdate) {
                    Button(
                        onClick = onDownloadAndInstall,
                        enabled = !isBusy && !updateCheckInProgress && !isDownloadingUpdate,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.testTag("btn_download_install_update"),
                    ) {
                        Icon(Icons.Rounded.SystemUpdate, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Download & Install")
                    }
                }
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            SettingsSwitchRow(
                title = "Quiet Daily Update Check",
                subtitle = "Silently checks once per day on Wi-Fi/network for newer signed releases (never downloads automatically).",
                checked = localPrefs.dailyUpdateCheckEnabled,
                enabled = !isBusy,
                onCheckedChange = onToggleDailyUpdateCheck,
            )
        }
    }
}
