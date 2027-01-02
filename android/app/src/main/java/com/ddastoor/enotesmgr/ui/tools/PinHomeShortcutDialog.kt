package com.ddastoor.enotesmgr.ui.tools

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Bookmark
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.PushPin
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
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
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.ddastoor.enotesmgr.core.shortcuts.PinnedNoteShortcutManager
import com.ddastoor.enotesmgr.core.shortcuts.PinnedShortcutIconStyle
import com.ddastoor.enotesmgr.ui.components.SecureOutlinedTextField

@Stable
private class PinShortcutFormState(initialLabel: String) {
    var label by mutableStateOf(initialLabel)
    var iconStyle by mutableStateOf(PinnedShortcutIconStyle.DOCUMENT)
}

/**
 * Dialog letting the user create a zero-secret Pinned Note Home-Screen Shortcut (#16)
 * with a custom neutral/disguised label (max 24 chars) and neutral launcher icon.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun PinHomeShortcutDialog(
    noteName: String,
    onConfirmPin: (label: String, iconStyle: PinnedShortcutIconStyle) -> Unit,
    onDismiss: () -> Unit,
) {
    val defaultLabel = remember(noteName) {
        PinnedNoteShortcutManager.sanitizeShortcutLabel(noteName)
    }
    val form = remember(defaultLabel) { PinShortcutFormState(defaultLabel) }
    val neutralSuggestions = remember { listOf("Quick Note", "Travel Doc", "Reference") }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            modifier = Modifier
                .imePadding()
                .fillMaxWidth(0.94f)
                .widthIn(max = 460.dp)
                .testTag("pin_home_shortcut_dialog"),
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
                        imageVector = Icons.Rounded.PushPin,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                    )
                    Text(
                        text = "Pin to Home Screen",
                        style = MaterialTheme.typography.headlineSmall,
                        modifier = Modifier.weight(1f),
                    )
                }

                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                    color = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.65f),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = Alignment.Top,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Info,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSecondaryContainer,
                            modifier = Modifier.size(18.dp),
                        )
                        Text(
                            text = "This shortcut label will be visible on your Android Home Screen. Choose a neutral name if needed. Opening it always requires unlocking eNotesMgr first.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSecondaryContainer,
                        )
                    }
                }

                SecureOutlinedTextField(
                    value = form.label,
                    onValueChange = { raw ->
                        form.label = raw.take(PinnedNoteShortcutManager.MAX_LABEL_LENGTH)
                    },
                    label = { Text("Shortcut label (max ${PinnedNoteShortcutManager.MAX_LABEL_LENGTH} chars)") },
                    isPassword = false,
                    singleLine = true,
                    imeAction = ImeAction.Done,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("input_pin_shortcut_label"),
                )

                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    neutralSuggestions.forEach { suggestion ->
                        AssistChip(
                            onClick = { form.label = suggestion },
                            label = { Text(suggestion, maxLines = 1, softWrap = false) },
                        )
                    }
                }

                Text(
                    text = "Neutral Icon",
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.SemiBold,
                )
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    PinnedShortcutIconStyle.entries.forEach { style ->
                        val iconVec = when (style) {
                            PinnedShortcutIconStyle.DOCUMENT -> Icons.Rounded.Description
                            PinnedShortcutIconStyle.BOOKMARK -> Icons.Rounded.Bookmark
                            PinnedShortcutIconStyle.FOLDER -> Icons.Rounded.Folder
                            PinnedShortcutIconStyle.SHIELD -> Icons.Rounded.Shield
                        }
                        FilterChip(
                            selected = form.iconStyle == style,
                            onClick = { form.iconStyle = style },
                            leadingIcon = {
                                Icon(iconVec, contentDescription = null, modifier = Modifier.size(16.dp))
                            },
                            label = { Text(style.displayName, maxLines = 1, softWrap = false) },
                        )
                    }
                }

                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    TextButton(onClick = onDismiss) {
                        Text("Cancel")
                    }
                    Button(
                        onClick = {
                            onConfirmPin(
                                PinnedNoteShortcutManager.sanitizeShortcutLabel(form.label),
                                form.iconStyle,
                            )
                        },
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.testTag("btn_confirm_pin_shortcut"),
                    ) {
                        Icon(Icons.Rounded.PushPin, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Pin Shortcut")
                    }
                }
            }
        }
    }
}
