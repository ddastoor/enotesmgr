package com.ddastoor.enotesmgr.ui.main

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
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
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.ddastoor.enotesmgr.ui.components.SecureOutlinedTextField
import com.ddastoor.enotesmgr.ui.theme.LocalENotesExtendedColors
import com.ddastoor.enotesmgr.viewmodel.OpenNoteState

@Stable
private class GuestExitFormState {
    var masterPassword by mutableStateOf("")
    var passwordVisible by mutableStateOf(false)
}

/**
 * Full-screen Single-Note Hand-Over / Guest Lock overlay (#13).
 *
 * Security invariants:
 * - Shows ONLY the single locked note's read-only content (passed via [content] slot).
 * - Zero drawer, zero note switcher, zero toolbar, zero settings access.
 * - Intercepts system Back gesture via [BackHandler] to trigger [onRequestExit].
 * - `||masked||` secrets inside [content] MUST remain hidden & non-revealable!
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun GuestLockOverlay(
    openNote: OpenNoteState,
    showExitPrompt: Boolean,
    exitError: String?,
    biometricAvailableAndEnrolled: Boolean,
    onRequestExit: () -> Unit,
    onDismissExitPrompt: () -> Unit,
    onVerifyMasterPassword: (String) -> Unit,
    onUseBiometrics: () -> Unit,
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit,
) {
    val extended = LocalENotesExtendedColors.current

    BackHandler(enabled = true) {
        onRequestExit()
    }

    Surface(
        modifier = modifier
            .fillMaxSize()
            .testTag("guest_lock_overlay"),
        color = MaterialTheme.colorScheme.background,
    ) {
        Column(modifier = Modifier.fillMaxSize()) {
            // Locked Hand-Over Header Bar
            Surface(
                color = extended.sensitiveContainer,
                contentColor = extended.onSensitiveContainer,
                modifier = Modifier
                    .fillMaxWidth()
                    .statusBarsPadding(),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.align(Alignment.CenterVertically),
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Lock,
                                contentDescription = null,
                                tint = extended.sensitive,
                                modifier = Modifier.size(18.dp),
                            )
                            Text(
                                text = "Hand-Over Guest Lock",
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.Bold,
                            )
                        }
                        FilledTonalButton(
                            onClick = onRequestExit,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier
                                .align(Alignment.CenterVertically)
                                .testTag("btn_exit_guest_lock"),
                        ) {
                            Icon(Icons.Rounded.LockOpen, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(5.dp))
                            Text("Exit Lock", maxLines = 1, softWrap = false)
                        }
                    }

                    Text(
                        text = openNote.name,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )

                    Text(
                        text = "Single-note read-only mode. Masked secrets and other vault notes are locked.",
                        style = MaterialTheme.typography.labelSmall,
                        color = extended.onSensitiveContainer.copy(alpha = 0.85f),
                    )
                }
            }
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth(),
            ) {
                content()
            }
        }
    }

    if (showExitPrompt) {
        GuestLockExitDialog(
            error = exitError,
            biometricAvailableAndEnrolled = biometricAvailableAndEnrolled,
            onVerifyMasterPassword = onVerifyMasterPassword,
            onUseBiometrics = onUseBiometrics,
            onDismiss = onDismissExitPrompt,
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun GuestLockExitDialog(
    error: String?,
    biometricAvailableAndEnrolled: Boolean,
    onVerifyMasterPassword: (String) -> Unit,
    onUseBiometrics: () -> Unit,
    onDismiss: () -> Unit,
) {
    val form = remember { GuestExitFormState() }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            modifier = Modifier
                .imePadding()
                .fillMaxWidth(0.94f)
                .widthIn(max = 460.dp)
                .testTag("guest_lock_exit_dialog"),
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
                        tint = MaterialTheme.colorScheme.primary,
                    )
                    Text(
                        text = "Exit Hand-Over Guest Lock",
                        style = MaterialTheme.typography.headlineSmall,
                        modifier = Modifier.weight(1f),
                    )
                }

                Text(
                    text = "Verify your identity to unlock the rest of your eNotesMgr vault.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                if (biometricAvailableAndEnrolled) {
                    FilledTonalButton(
                        onClick = onUseBiometrics,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("btn_guest_exit_biometric"),
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Icon(Icons.Rounded.Fingerprint, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Verify with Biometrics")
                    }
                }

                SecureOutlinedTextField(
                    value = form.masterPassword,
                    onValueChange = { form.masterPassword = it },
                    label = { Text("Master Password") },
                    isPassword = true,
                    passwordVisible = form.passwordVisible,
                    onTogglePasswordVisibility = { form.passwordVisible = !form.passwordVisible },
                    singleLine = true,
                    imeAction = ImeAction.Done,
                    keyboardActions = KeyboardActions(
                        onDone = { onVerifyMasterPassword(form.masterPassword) },
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("input_guest_exit_master_pwd"),
                )

                if (!error.isNullOrBlank()) {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.errorContainer,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.4f)),
                    ) {
                        Text(
                            text = error,
                            modifier = Modifier.padding(10.dp),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                        )
                    }
                }

                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    TextButton(onClick = onDismiss) {
                        Text("Stay Locked")
                    }
                    Button(
                        onClick = { onVerifyMasterPassword(form.masterPassword) },
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.testTag("btn_guest_exit_confirm"),
                    ) {
                        Text("Unlock Vault")
                    }
                }
            }
        }
    }
}
