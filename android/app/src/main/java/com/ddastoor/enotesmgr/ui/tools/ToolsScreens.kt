package com.ddastoor.enotesmgr.ui.tools

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.AccountBalance
import androidx.compose.material.icons.rounded.Badge
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Checklist
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.Password
import androidx.compose.material.icons.rounded.Print
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.PrimaryScrollableTabRow
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.export.ExportedNote
import com.ddastoor.enotesmgr.core.pwgen.GeneratedPassword
import com.ddastoor.enotesmgr.core.pwgen.PasswordGenerator
import com.ddastoor.enotesmgr.core.templates.NoteTemplate
import com.ddastoor.enotesmgr.core.templates.NoteTemplates
import com.ddastoor.enotesmgr.data.model.CustomTemplateEntry
import com.ddastoor.enotesmgr.ui.components.SecureOutlinedTextField
import com.ddastoor.enotesmgr.ui.theme.LocalENotesExtendedColors
import com.ddastoor.enotesmgr.viewmodel.RecoveryCodesFlowState
import com.ddastoor.enotesmgr.viewmodel.VaultUiState
import com.ddastoor.enotesmgr.viewmodel.VaultViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale
import kotlin.math.roundToInt

// ---- 7. RecoveryCodesScreen -------------------------------------------------

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun RecoveryCodesScreen(
    uiState: VaultUiState,
    viewModel: VaultViewModel,
    onSaveRecoveryCodesFile: (fileName: String, content: String) -> Unit,
    onBack: () -> Unit,
) {
    val flow = uiState.recoveryCodesFlow
    val isBusy = uiState.busyMessage != null
    val isMandatory = flow?.mandatory == true
    var showRegenerateConfirm by remember { mutableStateOf(false) }
    var showPrintDialog by remember { mutableStateOf(false) }

    // Prevent system back gesture from bypassing mandatory recovery-code confirmation.
    BackHandler(enabled = isMandatory) { /* Mandatory confirmation required. */ }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = if (flow != null) "Save Recovery Codes" else "Recovery Codes",
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                },
                navigationIcon = {
                    if (!isMandatory) {
                        IconButton(onClick = onBack, enabled = !isBusy) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                                contentDescription = "Back",
                            )
                        }
                    }
                },
                actions = {
                    IconButton(
                        onClick = { showPrintDialog = true },
                        enabled = !isBusy,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Print,
                            contentDescription = "Print Emergency Recovery Sheet",
                        )
                    }
                },
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 14.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            if (flow != null) {
                GeneratedCodesContent(
                    flow = flow,
                    isBusy = isBusy,
                    onSaveToFile = {
                        onSaveRecoveryCodesFile(
                            flow.filename,
                            flow.codes.joinToString("\n") + "\n",
                        )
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
            } else {
                ManageRecoveryCodesContent(
                    uiState = uiState,
                    isBusy = isBusy,
                    onRequestGenerate = { showRegenerateConfirm = true },
                    onDone = onBack,
                )
            }
        }
    }

    if (showPrintDialog) {
        PrintEmergencySheetDialog(
            accountEmail = uiState.userEmail,
            recoveryCodes = flow?.codes.orEmpty(),
            onPrint = { hint, includeCodes ->
                viewModel.requestPrintEmergencyRecoverySheet(
                    masterHint = hint,
                    recoveryCodes = if (includeCodes) flow?.codes.orEmpty() else emptyList(),
                )
            },
            onDismiss = { showPrintDialog = false },
        )
    }

    if (showRegenerateConfirm) {
        AlertDialog(
            onDismissRequest = { showRegenerateConfirm = false },
            modifier = Modifier
                .imePadding()
                .fillMaxWidth(0.94f)
                .widthIn(max = 520.dp),
            properties = DialogProperties(usePlatformDefaultWidth = false),
            icon = {
                Icon(
                    imageVector = Icons.Rounded.VpnKey,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                )
            },
            title = { Text("Generate New Recovery Codes?") },
            text = {
                Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                    Text(
                        "Generate 10 new 16-digit recovery codes? They replace ALL your current recovery codes, " +
                            "which stop working once you confirm you've saved the new set.",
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
                        onClick = { showRegenerateConfirm = false },
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                    ) {
                        Text("Cancel")
                    }
                    Button(
                        onClick = {
                            showRegenerateConfirm = false
                            viewModel.regenerateRecoveryCodes()
                        },
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        Text("Generate")
                    }
                }
            },
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun GeneratedCodesContent(
    flow: RecoveryCodesFlowState,
    isBusy: Boolean,
    onSaveToFile: () -> Unit,
    onCopyAll: () -> Unit,
    onConfirmSaved: () -> Unit,
) {
    val extended = LocalENotesExtendedColors.current
    var savedOrCopied by remember(flow.codes) { mutableStateOf(false) }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        color = extended.sensitiveContainer,
        contentColor = extended.onSensitiveContainer,
        border = BorderStroke(1.dp, extended.sensitive.copy(alpha = 0.45f)),
    ) {
        Row(
            modifier = Modifier.padding(14.dp),
            verticalAlignment = Alignment.Top,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Icon(
                imageVector = Icons.Rounded.WarningAmber,
                contentDescription = null,
                tint = extended.sensitive,
                modifier = Modifier.padding(top = 2.dp),
            )
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = "Store these 10 recovery codes safely",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                )
                val oldNote = when (flow.oldFilesCount) {
                    0 -> ""
                    1 -> " Once you tap \"I've saved them\", your previous recovery code stops working."
                    else -> " Once you tap \"I've saved them\", your previous ${flow.oldFilesCount} recovery codes stop working."
                }
                Text(
                    text = "Each 16-digit code can be used once to reset a forgotten Master Password (and optionally disable lost 2FA).$oldNote",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
    }

    ElevatedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                text = "Your 10 Recovery Codes",
                style = MaterialTheme.typography.titleMedium,
            )

            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    flow.codes.forEachIndexed { index, code ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = "${index + 1}.",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.width(28.dp),
                            )
                            Text(
                                text = code.chunked(4).joinToString(" "),
                                style = MaterialTheme.typography.bodyLarge.copy(
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Medium,
                                ),
                                modifier = Modifier.weight(1f),
                            )
                        }
                        if (index < flow.codes.lastIndex) {
                            HorizontalDivider(
                                color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.55f),
                            )
                        }
                    }
                }
            }

            Text(
                text = "Recommended file: ${flow.filename}",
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
                    text = "Save the text file or copy these codes to a safe password manager or offline backup before confirming.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            Button(
                onClick = onConfirmSaved,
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
                    Text("Finalizing...")
                } else {
                    Icon(
                        imageVector = Icons.Rounded.CheckCircle,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("I've saved them", style = MaterialTheme.typography.labelLarge)
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ManageRecoveryCodesContent(
    uiState: VaultUiState,
    isBusy: Boolean,
    onRequestGenerate: () -> Unit,
    onDone: () -> Unit,
) {
    val extended = LocalENotesExtendedColors.current

    if (uiState.isOffline) {
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            color = extended.sensitiveContainer,
            contentColor = extended.onSensitiveContainer,
            border = BorderStroke(1.dp, extended.sensitive.copy(alpha = 0.45f)),
        ) {
            Row(
                modifier = Modifier.padding(14.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Icon(
                    imageVector = Icons.Rounded.CloudOff,
                    contentDescription = null,
                    tint = extended.sensitive,
                )
                Text(
                    text = "Connect & Sync with Google to generate new recovery codes.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
    }

    ElevatedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    text = "Generate Recovery Codes",
                    style = MaterialTheme.typography.titleLarge,
                    modifier = Modifier.align(Alignment.CenterVertically),
                )
                Surface(
                    modifier = Modifier.align(Alignment.CenterVertically),
                    shape = CircleShape,
                    color = MaterialTheme.colorScheme.primaryContainer,
                    contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                ) {
                    Text(
                        text = uiState.hygiene.recoveryCodesStatus,
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        softWrap = false,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                    )
                }
            }

            Text(
                text = "Generate 10 new random 16-digit numeric codes. Use these codes if you happen to forget your " +
                    "Master Password. Once a code is used, it is exhausted. Save these codes very safely.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            Text(
                text = "New codes replace ALL your current codes once you confirm saving the new file — " +
                    "so your newest saved file always holds every valid code. Use this immediately if your previous file may have been exposed.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            Spacer(modifier = Modifier.height(4.dp))

            Button(
                onClick = onRequestGenerate,
                enabled = !uiState.isOffline && !isBusy,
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
                    Text("Generating...")
                } else {
                    Icon(
                        imageVector = Icons.Rounded.VpnKey,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Generate 10 New Codes", style = MaterialTheme.typography.labelLarge)
                }
            }

            OutlinedButton(
                onClick = onDone,
                enabled = !isBusy,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
            ) {
                Text("Done")
            }
        }
    }
}

// ---- 8. PasswordGeneratorDialog ---------------------------------------------

private data class SeparatorOption(
    val value: String,
    val label: String,
)

private val PASSPHRASE_SEPARATORS = listOf(
    SeparatorOption("-", "Hyphen (-)"),
    SeparatorOption(".", "Dot (.)"),
    SeparatorOption("_", "Underscore (_)"),
    SeparatorOption(" ", "Space"),
    SeparatorOption("", "None"),
)

@Stable
private class PasswordGeneratorUiHolder {
    // 0 = Random Password, 1 = Passphrase
    var selectedTab by mutableIntStateOf(0)
    var regenNonce by mutableIntStateOf(0)

    // Random Password options
    var pwLength by mutableIntStateOf(20)
    var useUpper by mutableStateOf(true)
    var useLower by mutableStateOf(true)
    var useDigits by mutableStateOf(true)
    var useSymbols by mutableStateOf(true)
    var excludeAmbiguous by mutableStateOf(false)

    // Passphrase options
    var wordCount by mutableIntStateOf(5)
    var separator by mutableStateOf("-")
    var capitalize by mutableStateOf(false)
    var includeNumber by mutableStateOf(false)
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun PasswordGeneratorDialog(
    canInsert: Boolean,
    onCopy: (String) -> Unit,
    onInsert: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val extended = LocalENotesExtendedColors.current
    val state = remember { PasswordGeneratorUiHolder() }
    val enabledCharsetCount = listOf(
        state.useUpper,
        state.useLower,
        state.useDigits,
        state.useSymbols,
    ).count { it }

    val generated: GeneratedPassword = remember(
        state.selectedTab,
        state.regenNonce,
        state.pwLength,
        state.useUpper,
        state.useLower,
        state.useDigits,
        state.useSymbols,
        state.excludeAmbiguous,
        state.wordCount,
        state.separator,
        state.capitalize,
        state.includeNumber,
    ) {
        if (state.selectedTab == 0) {
            PasswordGenerator.generateRandomPassword(
                length = state.pwLength,
                upper = state.useUpper,
                lower = state.useLower,
                digits = state.useDigits,
                symbols = state.useSymbols,
                excludeAmbiguous = state.excludeAmbiguous,
            )
        } else {
            PasswordGenerator.generatePassphrase(
                words = state.wordCount,
                separator = state.separator,
                capitalize = state.capitalize,
                includeNumber = state.includeNumber,
            )
        }
    }

    val strengthLabel = PasswordGenerator.strengthLabel(generated.entropyBits)
    val (chipBg, chipFg) = when {
        generated.entropyBits < 45 ->
            MaterialTheme.colorScheme.errorContainer to MaterialTheme.colorScheme.onErrorContainer
        generated.entropyBits < 60 ->
            extended.sensitiveContainer to extended.onSensitiveContainer
        generated.entropyBits < 80 ->
            MaterialTheme.colorScheme.primaryContainer to MaterialTheme.colorScheme.onPrimaryContainer
        else ->
            extended.success.copy(alpha = 0.18f) to extended.success
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            modifier = Modifier
                .imePadding()
                .navigationBarsPadding()
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 20.dp)
                .widthIn(max = 500.dp),
            shape = RoundedCornerShape(26.dp),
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
                        imageVector = Icons.Rounded.Password,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                    )
                    Text(
                        text = "Password Generator",
                        style = MaterialTheme.typography.headlineSmall,
                    )
                }

                PrimaryScrollableTabRow(
                    selectedTabIndex = state.selectedTab,
                    edgePadding = 4.dp,
                ) {
                    Tab(
                        selected = state.selectedTab == 0,
                        onClick = { state.selectedTab = 0 },
                        text = {
                            Text(
                                text = "Random Password",
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                    )
                    Tab(
                        selected = state.selectedTab == 1,
                        onClick = { state.selectedTab = 1 },
                        text = {
                            Text(
                                text = "Passphrase",
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                    )
                }

                // Live monospace output box + Regenerate button
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = generated.value,
                                style = MaterialTheme.typography.titleMedium.copy(
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.SemiBold,
                                ),
                                modifier = Modifier.weight(1f),
                            )
                            IconButton(onClick = { state.regenNonce++ }) {
                                Icon(
                                    imageVector = Icons.Rounded.Refresh,
                                    contentDescription = "Regenerate",
                                    tint = MaterialTheme.colorScheme.primary,
                                )
                            }
                        }

                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Surface(
                                shape = CircleShape,
                                color = chipBg,
                                contentColor = chipFg,
                            ) {
                                Text(
                                    text = "$strengthLabel · ${generated.entropyBits} bits",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    softWrap = false,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                                )
                            }
                        }
                    }
                }

                if (state.selectedTab == 0) {
                    // Random Password controls
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        FlowRow(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Text("Length", style = MaterialTheme.typography.labelLarge)
                            Text(
                                text = "${state.pwLength} characters",
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        }
                        Slider(
                            value = state.pwLength.toFloat(),
                            onValueChange = { state.pwLength = it.roundToInt() },
                            valueRange = PasswordGenerator.MIN_PW_LENGTH.toFloat()..PasswordGenerator.MAX_PW_LENGTH.toFloat(),
                        )
                    }

                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        FilterChip(
                            selected = state.useUpper,
                            onClick = { if (!state.useUpper || enabledCharsetCount > 1) state.useUpper = !state.useUpper },
                            label = { Text("A–Z") },
                        )
                        FilterChip(
                            selected = state.useLower,
                            onClick = { if (!state.useLower || enabledCharsetCount > 1) state.useLower = !state.useLower },
                            label = { Text("a–z") },
                        )
                        FilterChip(
                            selected = state.useDigits,
                            onClick = { if (!state.useDigits || enabledCharsetCount > 1) state.useDigits = !state.useDigits },
                            label = { Text("0–9") },
                        )
                        FilterChip(
                            selected = state.useSymbols,
                            onClick = { if (!state.useSymbols || enabledCharsetCount > 1) state.useSymbols = !state.useSymbols },
                            label = { Text("Symbols") },
                        )
                    }

                    GeneratorSwitchRow(
                        label = "Exclude ambiguous characters (0, O, o, 1, l, I, |)",
                        checked = state.excludeAmbiguous,
                        onCheckedChange = { state.excludeAmbiguous = it },
                    )
                } else {
                    // Passphrase controls
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        FlowRow(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Text("Word count", style = MaterialTheme.typography.labelLarge)
                            Text(
                                text = "${state.wordCount} words",
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        }
                        Slider(
                            value = state.wordCount.toFloat(),
                            onValueChange = { state.wordCount = it.roundToInt() },
                            valueRange = PasswordGenerator.MIN_WORDS.toFloat()..PasswordGenerator.MAX_WORDS.toFloat(),
                            steps = PasswordGenerator.MAX_WORDS - PasswordGenerator.MIN_WORDS - 1,
                        )
                    }

                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Separator", style = MaterialTheme.typography.labelLarge)
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            PASSPHRASE_SEPARATORS.forEach { option ->
                                FilterChip(
                                    selected = state.separator == option.value,
                                    onClick = { state.separator = option.value },
                                    label = { Text(option.label) },
                                )
                            }
                        }
                    }

                    GeneratorSwitchRow(
                        label = "Capitalize each word",
                        checked = state.capitalize,
                        onCheckedChange = { state.capitalize = it },
                    )

                    GeneratorSwitchRow(
                        label = "Include a random number",
                        checked = state.includeNumber,
                        onCheckedChange = { state.includeNumber = it },
                    )
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    TextButton(
                        onClick = onDismiss,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                    ) {
                        Text("Close")
                    }
                    FilledTonalButton(
                        onClick = { onCopy(generated.value) },
                        shape = RoundedCornerShape(14.dp),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.ContentCopy,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Copy (30s)")
                    }
                    if (canInsert) {
                        Button(
                            onClick = {
                                onInsert(generated.value)
                                onDismiss()
                            },
                            shape = RoundedCornerShape(14.dp),
                            contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                        ) {
                            Text("Insert")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun GeneratorSwitchRow(
    label: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .toggleable(
                value = checked,
                role = Role.Switch,
                onValueChange = onCheckedChange,
            )
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.weight(1f),
        )
        Spacer(modifier = Modifier.width(10.dp))
        Switch(checked = checked, onCheckedChange = null)
    }
}

// ---- 9. TemplatePickerDialog ------------------------------------------------

@Composable
fun TemplatePickerDialog(
    onSelect: (String) -> Unit,
    onDismiss: () -> Unit,
    customTemplates: List<CustomTemplateEntry> = emptyList(),
    onDeleteCustomTemplate: ((String) -> Unit)? = null,
) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            modifier = Modifier
                .imePadding()
                .navigationBarsPadding()
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 20.dp)
                .widthIn(max = 480.dp),
            shape = RoundedCornerShape(26.dp),
            tonalElevation = 6.dp,
        ) {
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = "Insert Note Template",
                    style = MaterialTheme.typography.headlineSmall,
                )
                Text(
                    text = "Choose a structured template with pre-formatted masked secret fields and checklists.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                if (customTemplates.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "Your Custom Templates (${customTemplates.size})",
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.Bold,
                    )
                    customTemplates.forEach { custom ->
                        TemplateOptionCard(
                            template = NoteTemplate(
                                id = custom.id,
                                name = custom.name,
                                description = "Saved custom template",
                                html = custom.html,
                                isCustom = true,
                            ),
                            icon = Icons.Rounded.Checklist,
                            onDelete = onDeleteCustomTemplate?.let { fn -> { fn(custom.id) } },
                            onClick = {
                                onSelect(custom.html)
                                onDismiss()
                            },
                        )
                    }
                }

                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "Built-in Templates",
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.primary,
                    fontWeight = FontWeight.Bold,
                )
                NoteTemplates.ALL.forEach { template ->
                    TemplateOptionCard(
                        template = template,
                        icon = templateIcon(template.id),
                        onClick = {
                            onSelect(template.html)
                            onDismiss()
                        },
                    )
                }

                if (NoteTemplates.EXTENDED_PRESETS.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "More Presets",
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.Bold,
                    )
                    NoteTemplates.EXTENDED_PRESETS.forEach { template ->
                        TemplateOptionCard(
                            template = template,
                            icon = templateIcon(template.id),
                            onClick = {
                                onSelect(template.html)
                                onDismiss()
                            },
                        )
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                ) {
                    TextButton(onClick = onDismiss) {
                        Text("Cancel")
                    }
                }
            }
        }
    }
}

@Composable
private fun TemplateOptionCard(
    template: NoteTemplate,
    icon: ImageVector,
    onDelete: (() -> Unit)? = null,
    onClick: () -> Unit,
) {
    OutlinedCard(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(16.dp),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = MaterialTheme.colorScheme.primaryContainer,
                contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                modifier = Modifier.size(40.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxSize(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.Center,
                ) {
                    Icon(
                        imageVector = icon,
                        contentDescription = null,
                        modifier = Modifier.size(20.dp),
                    )
                }
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = template.name,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = template.description,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (onDelete != null) {
                IconButton(onClick = onDelete) {
                    Icon(
                        imageVector = Icons.Rounded.Delete,
                        contentDescription = "Delete custom template",
                        tint = MaterialTheme.colorScheme.error,
                    )
                }
            }
        }
    }
}

private fun templateIcon(templateId: String): ImageVector = when (templateId) {
    "login" -> Icons.Rounded.Key
    "bank" -> Icons.Rounded.AccountBalance
    "server" -> Icons.Rounded.Terminal
    "identity" -> Icons.Rounded.Badge
    "recovery" -> Icons.Rounded.Checklist
    else -> Icons.Rounded.Checklist
}

// ---- 10. DecryptSensitiveFileDialog -----------------------------------------

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DecryptSensitiveFileDialog(
    viewModel: VaultViewModel,
    onPickSensitiveFile: ((String) -> Unit) -> Unit,
    onSaveDecryptedFile: (ExportedNote) -> Unit,
    onDismiss: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val extended = LocalENotesExtendedColors.current

    var pickedRawContent by remember { mutableStateOf<String?>(null) }
    var password by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }
    var isDecrypting by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }

    val runDecrypt: () -> Unit = {
        val raw = pickedRawContent
        if (raw != null && password.isNotEmpty() && !isDecrypting) {
            isDecrypting = true
            errorMessage = null
            val pwdCopy = password
            scope.launch {
                val result = withContext(Dispatchers.Default) {
                    runCatching {
                        viewModel.decryptLocalSensitiveFile(
                            rawContent = raw,
                            password = pwdCopy,
                        )
                    }
                }
                isDecrypting = false
                result.onSuccess { exported ->
                    password = ""
                    onSaveDecryptedFile(exported)
                    onDismiss()
                }.onFailure { err ->
                    errorMessage = if (err is IllegalArgumentException && !err.message.isNullOrBlank()) {
                        err.message
                    } else {
                        "Wrong password or invalid sensitive file. Please try again."
                    }
                }
            }
        }
    }

    AlertDialog(
        onDismissRequest = { if (!isDecrypting) onDismiss() },
        modifier = Modifier
            .imePadding()
            .fillMaxWidth(0.94f)
            .widthIn(max = 520.dp),
        properties = DialogProperties(
            dismissOnClickOutside = !isDecrypting,
            dismissOnBackPress = !isDecrypting,
            usePlatformDefaultWidth = false,
        ),
        icon = {
            Icon(
                imageVector = Icons.Rounded.LockOpen,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
            )
        },
        title = { Text("Decrypt Sensitive File") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    text = "Pick an exported .sensitive (or legacy .html) file from your device and enter its note password. " +
                        "Decryption runs completely locally & offline — nothing is uploaded to Google Drive.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                FilledTonalButton(
                    onClick = {
                        errorMessage = null
                        onPickSensitiveFile { rawContent ->
                            if (SensitiveNote.findSensitivePayload(rawContent) == null) {
                                pickedRawContent = null
                                errorMessage = "This file is not a sensitive note exported by eNotesMgr. " +
                                    "Pick a '.sensitive' (or legacy '.html') file exported by eNotesMgr."
                            } else {
                                pickedRawContent = rawContent
                                errorMessage = null
                            }
                        }
                    },
                    enabled = !isDecrypting,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.FileOpen,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        if (pickedRawContent == null) "Pick .sensitive File" else "Choose Another File",
                    )
                }

                if (pickedRawContent != null) {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        color = extended.success.copy(alpha = 0.14f),
                        contentColor = extended.success,
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.CheckCircle,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp),
                            )
                            Text(
                                text = "Sensitive file loaded (${formatToolBytes(pickedRawContent!!.length.toLong())})",
                                style = MaterialTheme.typography.labelMedium,
                            )
                        }
                    }
                }

                SecureOutlinedTextField(
                    value = password,
                    onValueChange = {
                        password = it
                        errorMessage = null
                    },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Sensitive Note Password") },
                    isPassword = true,
                    passwordVisible = showPassword,
                    onTogglePasswordVisibility = { showPassword = !showPassword },
                    enabled = pickedRawContent != null && !isDecrypting,
                    isError = errorMessage != null,
                    imeAction = ImeAction.Done,
                    keyboardActions = KeyboardActions(onDone = { runDecrypt() }),
                )

                if (!errorMessage.isNullOrBlank()) {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.errorContainer,
                        contentColor = MaterialTheme.colorScheme.onErrorContainer,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.4f)),
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.Top,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.ErrorOutline,
                                contentDescription = "Error",
                                tint = MaterialTheme.colorScheme.error,
                                modifier = Modifier.size(18.dp),
                            )
                            Text(
                                text = errorMessage!!,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    }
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
                    onClick = onDismiss,
                    enabled = !isDecrypting,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                ) {
                    Text("Cancel")
                }
                Button(
                    onClick = runDecrypt,
                    enabled = pickedRawContent != null && password.isNotEmpty() && !isDecrypting,
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    if (isDecrypting) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.onPrimary,
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Decrypting...")
                    } else {
                        Text("Decrypt & Save")
                    }
                }
            }
        },
    )
}

private fun formatToolBytes(bytes: Long): String = when {
    bytes <= 0L -> "0 B"
    bytes < 1024L -> "$bytes B"
    bytes < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", bytes / 1024.0)
    else -> String.format(Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0))
}
