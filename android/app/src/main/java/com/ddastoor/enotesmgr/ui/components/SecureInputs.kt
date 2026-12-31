package com.ddastoor.enotesmgr.ui.components

import android.text.InputType
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.EditorInfo
import android.widget.TextView
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material.icons.rounded.ContentPasteOff
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.InterceptPlatformTextInput
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.PlatformTextInputInterceptor
import androidx.compose.ui.platform.PlatformTextInputMethodRequest
import androidx.compose.ui.semantics.password
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.PlatformImeOptions
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.ddastoor.enotesmgr.core.totp.QrMatrix
import com.ddastoor.enotesmgr.security.ClipboardCountdown
import com.ddastoor.enotesmgr.security.GraduatedThreatAssessment
import com.ddastoor.enotesmgr.security.IntegrityReport
import com.ddastoor.enotesmgr.security.ThreatAction
import com.ddastoor.enotesmgr.ui.theme.LocalENotesExtendedColors

/**
 * Applies native Android privacy hardening to any [View] tree:
 * - Excludes the view hierarchy from Android Autofill (`IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS`).
 * - Enables incognito keyboard mode (`IME_FLAG_NO_PERSONALIZED_LEARNING`) and disables
 *   keyboard suggestions on [TextView] instances so passwords and notes are never learned by IMEs.
 */
fun applyIncognitoIme(view: View) {
    view.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
    if (view is TextView) {
        view.imeOptions = view.imeOptions or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
        view.inputType = view.inputType or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
    }
    if (view is ViewGroup) {
        for (index in 0 until view.childCount) {
            applyIncognitoIme(view.getChildAt(index))
        }
    }
}

/**
 * Intercepts Compose text input sessions to enforce Android's native incognito keyboard flag
 * (`EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING`) on every [EditorInfo] sent to the IME.
 */
@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun IncognitoKeyboardHost(
    content: @Composable () -> Unit,
) {
    val hostView = LocalView.current
    SideEffect {
        applyIncognitoIme(hostView)
    }

    val interceptor = PlatformTextInputInterceptor { request, nextHandler ->
        val hardenedRequest = PlatformTextInputMethodRequest { outAttributes ->
            val connection = request.createInputConnection(outAttributes)
            outAttributes.imeOptions =
                outAttributes.imeOptions or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            connection
        }
        nextHandler.startInputMethod(hardenedRequest)
    }

    InterceptPlatformTextInput(
        interceptor = interceptor,
        content = content,
    )
}

/**
 * Hardened Material 3 text field for secrets, Master Passwords, TOTP codes, and encrypted note inputs:
 * - Forces incognito keyboard (`IME_FLAG_NO_PERSONALIZED_LEARNING`) via [IncognitoKeyboardHost]
 *   and `PlatformImeOptions`.
 * - Disables keyboard autocorrect (`autoCorrectEnabled = false`).
 * - Excludes Android Autofill (`IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS`).
 * - Applies password masking and semantics when [isPassword] is true.
 */
@Composable
fun SecureOutlinedTextField(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    label: @Composable (() -> Unit)? = null,
    placeholder: @Composable (() -> Unit)? = null,
    supportingText: @Composable (() -> Unit)? = null,
    leadingIcon: @Composable (() -> Unit)? = null,
    trailingIcon: @Composable (() -> Unit)? = null,
    isPassword: Boolean = true,
    passwordVisible: Boolean = false,
    onTogglePasswordVisibility: (() -> Unit)? = null,
    isError: Boolean = false,
    enabled: Boolean = true,
    readOnly: Boolean = false,
    singleLine: Boolean = true,
    maxLines: Int = if (singleLine) 1 else Int.MAX_VALUE,
    keyboardType: KeyboardType = if (isPassword) KeyboardType.Password else KeyboardType.Text,
    imeAction: ImeAction = ImeAction.Done,
    keyboardActions: KeyboardActions = KeyboardActions.Default,
) {
    val visualTransformation = if (isPassword && !passwordVisible) {
        PasswordVisualTransformation()
    } else {
        VisualTransformation.None
    }

    val effectiveTrailingIcon: (@Composable () -> Unit)? = trailingIcon ?: if (
        isPassword && onTogglePasswordVisibility != null
    ) {
        {
            IconButton(onClick = onTogglePasswordVisibility) {
                Icon(
                    imageVector = if (passwordVisible) {
                        Icons.Filled.VisibilityOff
                    } else {
                        Icons.Filled.Visibility
                    },
                    contentDescription = if (passwordVisible) "Hide password" else "Show password",
                )
            }
        }
    } else {
        null
    }

    IncognitoKeyboardHost {
        OutlinedTextField(
            value = value,
            onValueChange = onValueChange,
            modifier = modifier.semantics {
                if (isPassword) {
                    password()
                }
            },
            label = label,
            placeholder = placeholder,
            supportingText = supportingText,
            leadingIcon = leadingIcon,
            trailingIcon = effectiveTrailingIcon,
            visualTransformation = visualTransformation,
            isError = isError,
            enabled = enabled,
            readOnly = readOnly,
            singleLine = singleLine,
            maxLines = maxLines,
            shape = RoundedCornerShape(14.dp),
            keyboardOptions = KeyboardOptions(
                autoCorrectEnabled = false,
                keyboardType = keyboardType,
                imeAction = imeAction,
                platformImeOptions = PlatformImeOptions(privateImeOptions = "nm"),
            ),
            keyboardActions = keyboardActions,
        )
    }
}

/**
 * Renders an ISO/IEC 18004 [QrMatrix] on a crisp white card with a standard 4-module quiet zone
 * so authenticators can reliably scan it in both Light and Dark themes.
 */
@Composable
fun QrCodeCard(
    matrix: QrMatrix,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier,
        color = Color.White,
        shape = RoundedCornerShape(20.dp),
        tonalElevation = 0.dp,
        shadowElevation = 2.dp,
        border = BorderStroke(1.dp, Color(0xFFD9D4E6)),
    ) {
        Canvas(
            modifier = Modifier
                .padding(16.dp)
                .aspectRatio(1f),
        ) {
            val quietZone = 4
            val totalModules = matrix.size + quietZone * 2
            if (totalModules <= 0) return@Canvas
            val cellSize = size.minDimension / totalModules.toFloat()
            val offsetX = (size.width - cellSize * totalModules) / 2f
            val offsetY = (size.height - cellSize * totalModules) / 2f
            // Slight 0.5px overlap prevents hairline anti-aliasing seams between adjacent modules.
            val drawSize = cellSize + 0.5f

            drawRect(color = Color.White)
            for (row in 0 until matrix.size) {
                for (col in 0 until matrix.size) {
                    if (matrix.isDark(row, col)) {
                        drawRect(
                            color = Color.Black,
                            topLeft = Offset(
                                x = offsetX + (col + quietZone) * cellSize,
                                y = offsetY + (row + quietZone) * cellSize,
                            ),
                            size = Size(drawSize, drawSize),
                        )
                    }
                }
            }
        }
    }
}

/**
 * Full-screen opaque privacy curtain displayed whenever the app is backgrounded, inactive,
 * or exposed to active screen recording / external casting / virtual display mirroring,
 * absorbing all pointer events underneath.
 */
@Composable
fun PrivacyCurtainOverlay(
    modifier: Modifier = Modifier,
    captureReason: String? = null,
) {
    val isCaptureBlock = !captureReason.isNullOrBlank()
    Surface(
        modifier = modifier
            .fillMaxSize()
            .pointerInput(Unit) {
                awaitPointerEventScope {
                    while (true) {
                        val event = awaitPointerEvent()
                        event.changes.forEach { it.consume() }
                    }
                }
            },
        color = MaterialTheme.colorScheme.background,
    ) {
        Box(
            modifier = Modifier.fillMaxSize(),
            contentAlignment = Alignment.Center,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(32.dp),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Box(
                    modifier = Modifier
                        .size(84.dp)
                        .background(
                            color = if (isCaptureBlock) {
                                MaterialTheme.colorScheme.errorContainer
                            } else {
                                MaterialTheme.colorScheme.primaryContainer
                            },
                            shape = CircleShape,
                        ),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = if (isCaptureBlock) Icons.Rounded.Shield else Icons.Rounded.Lock,
                        contentDescription = if (isCaptureBlock) "Screen capture blocked" else "Protected",
                        tint = if (isCaptureBlock) {
                            MaterialTheme.colorScheme.error
                        } else {
                            MaterialTheme.colorScheme.onPrimaryContainer
                        },
                        modifier = Modifier.size(40.dp),
                    )
                }
                Spacer(modifier = Modifier.height(20.dp))
                Text(
                    text = if (isCaptureBlock) "Screen Capture Blocked" else "eNotesMgr Protected",
                    style = MaterialTheme.typography.headlineSmall,
                    color = if (isCaptureBlock) {
                        MaterialTheme.colorScheme.error
                    } else {
                        MaterialTheme.colorScheme.onBackground
                    },
                )
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = if (isCaptureBlock) {
                        captureReason!!
                    } else {
                        "Vault contents are hidden while inactive."
                    },
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = if (isCaptureBlock) FontWeight.SemiBold else FontWeight.Normal,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (isCaptureBlock) {
                    Spacer(modifier = Modifier.height(10.dp))
                    Text(
                        text = "Vault contents and secrets stay hidden while screen recording, casting, or external display mirroring is active.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

/**
 * Compact floating Material 3 banner showing the live clipboard auto-wipe countdown
 * with instant `Clear now` and `Keep` actions that never clip on narrow phones.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ClipboardCountdownBanner(
    countdown: ClipboardCountdown?,
    onClearNow: () -> Unit,
    onKeep: () -> Unit,
    modifier: Modifier = Modifier,
) {
    AnimatedVisibility(
        visible = countdown != null,
        modifier = modifier,
        enter = slideInVertically(initialOffsetY = { it }) + fadeIn(),
        exit = slideOutVertically(targetOffsetY = { it }) + fadeOut(),
    ) {
        if (countdown != null) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                color = MaterialTheme.colorScheme.inverseSurface,
                contentColor = MaterialTheme.colorScheme.inverseOnSurface,
                shadowElevation = 6.dp,
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.ContentPasteOff,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.inversePrimary,
                            modifier = Modifier.size(18.dp),
                        )
                        Text(
                            text = "${countdown.label} · Clearing in ${countdown.secondsRemaining}s",
                            style = MaterialTheme.typography.labelLarge,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        TextButton(
                            onClick = onClearNow,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                        ) {
                            Text(
                                text = "Clear now",
                                color = MaterialTheme.colorScheme.inversePrimary,
                            )
                        }
                        TextButton(
                            onClick = onKeep,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                        ) {
                            Text(
                                text = "Keep",
                                color = MaterialTheme.colorScheme.inverseOnSurface,
                            )
                        }
                    }
                }
            }
        }
    }
}

/**
 * High-visibility warning banner summarizing detected root, Magisk/KernelSU, test-keys,
 * USB debugging, suspicious third-party accessibility overlays, or tampering findings.
 */
@Composable
fun IntegrityWarningBanner(
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier,
    report: IntegrityReport? = null,
    assessment: GraduatedThreatAssessment? = null,
) {
    val hasGraduatedWarnings = assessment?.hasWarnings == true
    val hasLegacyWarnings = report?.isCompromised == true
    if (!hasGraduatedWarnings && !hasLegacyWarnings) return

    val extended = LocalENotesExtendedColors.current
    val isHighRisk = if (assessment != null) {
        assessment.action == ThreatAction.HARD_BLOCK || assessment.hardBlockFindings.isNotEmpty()
    } else {
        report?.hasHookingFramework == true || report?.isDebuggerAttached == true
    }
    val containerColor = if (isHighRisk) {
        MaterialTheme.colorScheme.errorContainer
    } else {
        extended.sensitiveContainer
    }
    val contentColor = if (isHighRisk) {
        MaterialTheme.colorScheme.onErrorContainer
    } else {
        extended.onSensitiveContainer
    }
    val accentColor = if (isHighRisk) {
        MaterialTheme.colorScheme.error
    } else {
        extended.sensitive
    }
    val findingLines = when {
        assessment != null && assessment.findings.isNotEmpty() -> assessment.findingMessages
        else -> report?.findings.orEmpty()
    }
    val summaryText = assessment?.summary
        ?: "Root, USB debugging, accessibility overlay, or tamper indicators were detected on this device. Vault keys in memory may be exposed to privileged processes."

    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = containerColor,
        contentColor = contentColor,
        border = BorderStroke(1.dp, accentColor.copy(alpha = 0.45f)),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.Top,
        ) {
            Icon(
                imageVector = if (isHighRisk) Icons.Rounded.Shield else Icons.Rounded.WarningAmber,
                contentDescription = "Integrity warning",
                tint = accentColor,
                modifier = Modifier
                    .padding(top = 2.dp)
                    .size(22.dp),
            )
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "Device Security Warning",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = contentColor,
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = summaryText,
                    style = MaterialTheme.typography.bodySmall,
                    color = contentColor,
                )
                if (findingLines.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(6.dp))
                    findingLines.forEach { finding ->
                        Text(
                            text = "• $finding",
                            style = MaterialTheme.typography.bodySmall,
                            fontWeight = FontWeight.Medium,
                            color = contentColor,
                        )
                    }
                }
            }
            IconButton(
                onClick = onDismiss,
                modifier = Modifier.size(32.dp),
            ) {
                Icon(
                    imageVector = Icons.Filled.Close,
                    contentDescription = "Dismiss warning",
                    tint = contentColor,
                    modifier = Modifier.size(18.dp),
                )
            }
        }
    }
}
