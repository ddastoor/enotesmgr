package com.ddastoor.enotesmgr

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.IntentSenderRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.export.ExportedNote
import com.ddastoor.enotesmgr.core.export.NoteExport
import com.ddastoor.enotesmgr.security.BiometricAuthHelper
import com.ddastoor.enotesmgr.security.BiometricResult
import com.ddastoor.enotesmgr.ui.auth.AuthDialogsHost
import com.ddastoor.enotesmgr.ui.auth.LoginScreen
import com.ddastoor.enotesmgr.ui.auth.RootBlockedScreen
import com.ddastoor.enotesmgr.ui.auth.SetupScreen
import com.ddastoor.enotesmgr.ui.auth.UnlockScreen
import com.ddastoor.enotesmgr.ui.components.ClipboardCountdownBanner
import com.ddastoor.enotesmgr.ui.components.IncognitoKeyboardHost
import com.ddastoor.enotesmgr.ui.components.IntegrityWarningBanner
import com.ddastoor.enotesmgr.ui.components.PrivacyCurtainOverlay
import com.ddastoor.enotesmgr.ui.components.SecureOutlinedTextField
import com.ddastoor.enotesmgr.ui.main.MainScreen
import com.ddastoor.enotesmgr.ui.settings.SettingsScreen
import com.ddastoor.enotesmgr.ui.theme.ENotesMgrTheme
import com.ddastoor.enotesmgr.ui.theme.LocalENotesExtendedColors
import com.ddastoor.enotesmgr.ui.tools.DecryptSensitiveFileDialog
import com.ddastoor.enotesmgr.ui.tools.RecoveryCodesScreen
import com.ddastoor.enotesmgr.viewmodel.VaultScreen
import com.ddastoor.enotesmgr.viewmodel.VaultViewModel
import java.nio.charset.StandardCharsets
import java.util.Arrays
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private enum class OpenDocumentPurpose {
    UPLOAD_NORMAL,
    UPLOAD_SENSITIVE,
    INLINE_IMAGE,
    INLINE_AUDIO,
    DECRYPT_SENSITIVE,
}

private data class PendingSensitiveUpload(
    val fileName: String,
    val bytes: ByteArray,
)

class MainActivity : FragmentActivity() {

    private val container: AppContainer
        get() = (application as ENotesMgrApp).container

    private val viewModel: VaultViewModel by viewModels {
        VaultViewModel.factory(container)
    }

    // External ActivityResult coordination state
    private var openDocPurpose: OpenDocumentPurpose? = null
    private var pendingSensitiveFileCallback: ((String) -> Unit)? = null
    private var pendingExportNote: ExportedNote? = null
    private var pendingRecoveryContent: String? = null
    private var pendingRecoveryFilename: String? = null

    // Compose-observable Activity-level transient UI states
    private var showDecryptSensitiveDialog by mutableStateOf(false)
    private var pendingSensitiveUpload by mutableStateOf<PendingSensitiveUpload?>(null)
    private var showBiometricMasterPrompt by mutableStateOf(false)
    private var activitySnackbarEvent by mutableStateOf<String?>(null)
    private var hasWindowFocusState by mutableStateOf(true)

    private lateinit var authResolutionLauncher: ActivityResultLauncher<IntentSenderRequest>
    private lateinit var openDocumentLauncher: ActivityResultLauncher<Array<String>>
    private lateinit var exportNoteLauncher: ActivityResultLauncher<String>
    private lateinit var saveRecoveryCodesLauncher: ActivityResultLauncher<String>

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // OS-level screen privacy, anti-tapjacking, and autofill exclusion hardening
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            window.setHideOverlayWindows(true)
        }
        window.decorView.rootView.filterTouchesWhenObscured = true
        window.decorView.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS

        registerActivityResultLaunchers()
        lifecycleScope.launch {
            container.screenProtectionMonitor.state.collect { protectionState ->
                container.screenProtectionMonitor.applyWindowFlagSecure(window, protectionState)
            }
        }
        viewModel.initialize()

        setContent {
            val uiState by viewModel.uiState.collectAsStateWithLifecycle()
            val screenProtectionState by container.screenProtectionMonitor.state.collectAsStateWithLifecycle()
            val snackbarHostState = remember { SnackbarHostState() }
            var dismissedLoginNotice by remember { mutableStateOf<String?>(null) }

            // Launch Google Play Services AuthorizationClient consent resolution when requested
            LaunchedEffect(uiState.pendingAuthIntent) {
                val pendingIntent = uiState.pendingAuthIntent ?: return@LaunchedEffect
                viewModel.consumePendingAuthIntent()
                launchGoogleAuthResolution(pendingIntent.intentSender)
            }

            // Launch SAF CreateDocument if ViewModel emits an exported note event
            LaunchedEffect(uiState.exportedNoteEvent) {
                val exported = uiState.exportedNoteEvent ?: return@LaunchedEffect
                viewModel.consumeExportedNote()
                launchCreateDocumentForExport(exported)
            }

            // Surface ViewModel toast messages as Material 3 Snackbars
            LaunchedEffect(uiState.toastMessage) {
                val msg = uiState.toastMessage ?: return@LaunchedEffect
                viewModel.consumeToast()
                snackbarHostState.showSnackbar(msg)
            }

            // Surface local Activity file-save / error messages as Snackbars
            LaunchedEffect(activitySnackbarEvent) {
                val msg = activitySnackbarEvent ?: return@LaunchedEffect
                activitySnackbarEvent = null
                snackbarHostState.showSnackbar(msg)
            }

            ENotesMgrTheme(darkTheme = uiState.isDarkTheme) {
                IncognitoKeyboardHost {
                    Surface(
                        modifier = Modifier.fillMaxSize(),
                        color = MaterialTheme.colorScheme.background,
                    ) {
                        Box(modifier = Modifier.fillMaxSize()) {
                            Column(modifier = Modifier.fillMaxSize()) {
                                val assessment = uiState.threatAssessment
                                val report = uiState.integrityReport
                                val showIntegrityBanner = uiState.hasIntegrityWarnings &&
                                    !uiState.integrityBannerDismissed &&
                                    uiState.screen != VaultScreen.ROOT_BLOCKED

                                if (showIntegrityBanner) {
                                    Box(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .statusBarsPadding()
                                            .padding(horizontal = 12.dp, vertical = 8.dp),
                                    ) {
                                        IntegrityWarningBanner(
                                            report = report,
                                            assessment = assessment,
                                            onDismiss = { viewModel.dismissIntegrityBanner() },
                                        )
                                    }
                                }

                                Box(
                                    modifier = Modifier
                                        .weight(1f)
                                        .fillMaxWidth(),
                                ) {
                                    when (uiState.screen) {
                                        VaultScreen.LOGIN -> {
                                            val displayState = if (
                                                !uiState.loginNotice.isNullOrBlank() &&
                                                uiState.loginNotice == dismissedLoginNotice
                                            ) {
                                                uiState.copy(loginNotice = null)
                                            } else {
                                                uiState
                                            }
                                            LoginScreen(
                                                uiState = displayState,
                                                onSignInWithGoogle = {
                                                    dismissedLoginNotice = null
                                                    viewModel.startGoogleSignIn(this@MainActivity)
                                                },
                                                onUnlockOffline = {
                                                    dismissedLoginNotice = null
                                                    viewModel.switchToOfflineUnlock()
                                                },
                                                onDismissNotice = {
                                                    dismissedLoginNotice = uiState.loginNotice
                                                },
                                            )
                                        }

                                        VaultScreen.SETUP -> {
                                            SetupScreen(
                                                uiState = uiState,
                                                onFinishSetup = { master, confirm, trustDevice ->
                                                    viewModel.completeSetup(master, confirm, trustDevice)
                                                },
                                                onCancel = {
                                                    viewModel.logout(forceLogin = true)
                                                },
                                            )
                                        }

                                        VaultScreen.UNLOCK -> {
                                            UnlockScreen(
                                                uiState = uiState,
                                                biometricAvailable = uiState.biometricAvailable,
                                                onUnlockPassword = { input, trustDevice ->
                                                    viewModel.unlockWithMasterPassword(input, trustDevice)
                                                },
                                                onBiometricClick = {
                                                    if (uiState.localSecurityPrefs.requireMasterWithBiometrics) {
                                                        showBiometricMasterPrompt = true
                                                    } else {
                                                        launchBiometricUnlock(masterPasswordInput = null)
                                                    }
                                                },
                                                onSignInWithGoogle = {
                                                    viewModel.startGoogleSignIn(this@MainActivity)
                                                },
                                                onForgetDevice = {
                                                    viewModel.forgetThisDevice()
                                                },
                                                onCancelOnline = {
                                                    viewModel.switchToOnlineLogin()
                                                },
                                            )
                                        }

                                        VaultScreen.MAIN -> {
                                            MainScreen(
                                                uiState = uiState,
                                                viewModel = viewModel,
                                                onPickUploadFile = { sensitive ->
                                                    launchOpenDocument(
                                                        purpose = if (sensitive) {
                                                            OpenDocumentPurpose.UPLOAD_SENSITIVE
                                                        } else {
                                                            OpenDocumentPurpose.UPLOAD_NORMAL
                                                        },
                                                        mimeTypes = arrayOf("*/*"),
                                                    )
                                                },
                                                onPickInlineImage = {
                                                    launchOpenDocument(
                                                        purpose = OpenDocumentPurpose.INLINE_IMAGE,
                                                        mimeTypes = arrayOf("image/*"),
                                                    )
                                                },
                                                onPickInlineAudio = {
                                                    launchOpenDocument(
                                                        purpose = OpenDocumentPurpose.INLINE_AUDIO,
                                                        mimeTypes = arrayOf("audio/*"),
                                                    )
                                                },
                                                onSaveExportedNote = { exported ->
                                                    launchCreateDocumentForExport(exported)
                                                },
                                                onOpenDecryptSensitive = {
                                                    showDecryptSensitiveDialog = true
                                                },
                                                onConnectSync = {
                                                    viewModel.connectAndSyncOnline(
                                                        context = this@MainActivity,
                                                        silentOnly = false,
                                                    )
                                                },
                                            )
                                        }

                                        VaultScreen.SETTINGS -> {
                                            SettingsScreen(
                                                uiState = uiState,
                                                viewModel = viewModel,
                                                biometricAvailable = uiState.biometricAvailable,
                                                onEnableBiometric = { launchBiometricEnrollment() },
                                                onBack = { viewModel.navigateBackToMain() },
                                            )
                                        }

                                        VaultScreen.RECOVERY_CODES -> {
                                            RecoveryCodesScreen(
                                                uiState = uiState,
                                                viewModel = viewModel,
                                                onSaveRecoveryCodesFile = { fileName, content ->
                                                    launchSaveRecoveryCodes(fileName, content)
                                                },
                                                onBack = { viewModel.navigateBackToMain() },
                                            )
                                        }

                                        VaultScreen.ROOT_BLOCKED -> {
                                            RootBlockedScreen(
                                                findings = uiState.threatAssessment?.findingMessages
                                                    ?: uiState.integrityReport?.findings.orEmpty(),
                                                assessment = uiState.threatAssessment,
                                                onExit = { finishAffinity() },
                                            )
                                        }
                                    }
                                }
                            }

                            // Shared Auth / Recovery / TOTP / Reconnect dialogs
                            AuthDialogsHost(
                                uiState = uiState,
                                viewModel = viewModel,
                                onSaveRecoveryCodesFile = { fileName, content ->
                                    launchSaveRecoveryCodes(fileName, content)
                                },
                            )

                            // Local offline .sensitive file decryption dialog
                            if (showDecryptSensitiveDialog) {
                                DecryptSensitiveFileDialog(
                                    viewModel = viewModel,
                                    onPickSensitiveFile = { onContentLoaded ->
                                        pendingSensitiveFileCallback = onContentLoaded
                                        launchOpenDocument(
                                            purpose = OpenDocumentPurpose.DECRYPT_SENSITIVE,
                                            mimeTypes = arrayOf("*/*"),
                                        )
                                    },
                                    onSaveDecryptedFile = { exported ->
                                        launchCreateDocumentForExport(exported)
                                    },
                                    onDismiss = {
                                        pendingSensitiveFileCallback = null
                                        showDecryptSensitiveDialog = false
                                    },
                                )
                            }

                            // Sensitive Upload note-password dialog
                            pendingSensitiveUpload?.let { upload ->
                                SensitiveUploadPasswordDialog(
                                    fileName = upload.fileName,
                                    onConfirm = { notePassword ->
                                        pendingSensitiveUpload = null
                                        viewModel.uploadFile(
                                            fileName = upload.fileName,
                                            bytes = upload.bytes,
                                            sensitive = true,
                                            notePassword = notePassword,
                                        )
                                    },
                                    onCancel = {
                                        Arrays.fill(upload.bytes, 0.toByte())
                                        pendingSensitiveUpload = null
                                    },
                                )
                            }

                            // 2-Factor Local Unlock: Master Password + Biometrics dialog
                            if (showBiometricMasterPrompt) {
                                BiometricMasterPasswordDialog(
                                    onProceed = { masterPwd ->
                                        showBiometricMasterPrompt = false
                                        launchBiometricUnlock(masterPasswordInput = masterPwd)
                                    },
                                    onCancel = { showBiometricMasterPrompt = false },
                                )
                            }

                            // Global alert dialog
                            uiState.alertDialog?.let { alert ->
                                AlertDialog(
                                    onDismissRequest = { viewModel.dismissAlert() },
                                    title = { Text(alert.title) },
                                    text = { Text(alert.message) },
                                    confirmButton = {
                                        Button(onClick = { viewModel.dismissAlert() }) {
                                            Text("OK")
                                        }
                                    },
                                )
                            }

                            // Floating bottom overlays: Snackbar + Clipboard Countdown Banner
                            Column(
                                modifier = Modifier
                                    .align(Alignment.BottomCenter)
                                    .fillMaxWidth()
                                    .navigationBarsPadding()
                                    .padding(horizontal = 16.dp, vertical = 12.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                SnackbarHost(hostState = snackbarHostState)
                                ClipboardCountdownBanner(
                                    countdown = uiState.clipboardCountdown,
                                    onClearNow = { viewModel.clearClipboardNow() },
                                    onKeep = { viewModel.keepClipboard() },
                                )
                            }

                            // Blocking loading overlay during crypto / Drive / sync operations
                            val loadingMessage = when {
                                uiState.isInitializing -> "Starting eNotesMgr..."
                                !uiState.busyMessage.isNullOrBlank() -> uiState.busyMessage
                                else -> null
                            }
                            if (loadingMessage != null) {
                                BlockingLoadingOverlay(message = loadingMessage)
                            }

                            // Privacy Curtain overlay on top of everything when backgrounded,
                            // focus-blurred, or exposed to screen recording / casting / virtual displays
                            val blurOnFocusLost = !hasWindowFocusState &&
                                uiState.settings.blur_on_window_blur == true &&
                                (uiState.screen == VaultScreen.MAIN ||
                                    uiState.screen == VaultScreen.SETTINGS ||
                                    uiState.screen == VaultScreen.RECOVERY_CODES) &&
                                !container.sessionSecurity.isSuspended()

                            val activeCaptureReason = screenProtectionState.captureReason
                                ?: uiState.screenProtection.captureReason
                            val forceCaptureCurtain = screenProtectionState.shouldForcePrivacyCurtain ||
                                uiState.screenProtection.shouldForcePrivacyCurtain

                            if (uiState.isPrivacyCurtainVisible || blurOnFocusLost || forceCaptureCurtain) {
                                PrivacyCurtainOverlay(
                                    captureReason = activeCaptureReason,
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        container.screenProtectionMonitor.attachActivity(this)
    }

    override fun onStop() {
        container.screenProtectionMonitor.detachActivity(this)
        super.onStop()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        hasWindowFocusState = hasFocus
    }

    override fun dispatchTouchEvent(ev: MotionEvent?): Boolean {
        if (ev != null) {
            container.sessionSecurity.recordActivity()
        }
        return super.dispatchTouchEvent(ev)
    }

    // ---- ActivityResultLaunchers (with reference-counted timer suspension) --

    private fun registerActivityResultLaunchers() {
        authResolutionLauncher = registerForActivityResult(
            ActivityResultContracts.StartIntentSenderForResult(),
        ) { result ->
            container.sessionSecurity.resumeTimers()
            viewModel.onGoogleResolutionResult(this, result.data)
        }

        openDocumentLauncher = registerForActivityResult(
            ActivityResultContracts.OpenDocument(),
        ) { uri ->
            container.sessionSecurity.resumeTimers()
            val purpose = openDocPurpose
            openDocPurpose = null
            if (uri == null || purpose == null) {
                if (purpose == OpenDocumentPurpose.DECRYPT_SENSITIVE) {
                    pendingSensitiveFileCallback = null
                }
                return@registerForActivityResult
            }
            handlePickedDocument(uri, purpose)
        }

        exportNoteLauncher = registerForActivityResult(
            ActivityResultContracts.CreateDocument("*/*"),
        ) { uri ->
            container.sessionSecurity.resumeTimers()
            val note = pendingExportNote
            pendingExportNote = null
            if (uri == null || note == null) {
                note?.let { Arrays.fill(it.bytes, 0.toByte()) }
                return@registerForActivityResult
            }
            writeBytesToUri(uri, note.bytes, note.fileName)
        }

        saveRecoveryCodesLauncher = registerForActivityResult(
            ActivityResultContracts.CreateDocument("text/plain"),
        ) { uri ->
            container.sessionSecurity.resumeTimers()
            val content = pendingRecoveryContent
            val fileName = pendingRecoveryFilename ?: "EnotesMgrRecoveryCodes.txt"
            pendingRecoveryContent = null
            pendingRecoveryFilename = null
            if (uri == null || content == null) return@registerForActivityResult
            val bytes = content.toByteArray(StandardCharsets.UTF_8)
            writeBytesToUri(uri, bytes, fileName)
        }
    }

    private fun launchGoogleAuthResolution(intentSender: android.content.IntentSender) {
        container.sessionSecurity.suspendTimers()
        try {
            val request = IntentSenderRequest.Builder(intentSender).build()
            authResolutionLauncher.launch(request)
        } catch (_: Exception) {
            container.sessionSecurity.resumeTimers()
            viewModel.onGoogleResolutionResult(this, null)
        }
    }

    private fun launchOpenDocument(
        purpose: OpenDocumentPurpose,
        mimeTypes: Array<String>,
    ) {
        openDocPurpose = purpose
        container.sessionSecurity.suspendTimers()
        try {
            openDocumentLauncher.launch(mimeTypes)
        } catch (_: Exception) {
            openDocPurpose = null
            if (purpose == OpenDocumentPurpose.DECRYPT_SENSITIVE) {
                pendingSensitiveFileCallback = null
            }
            container.sessionSecurity.resumeTimers()
            activitySnackbarEvent = "Could not open file picker."
        }
    }

    private fun launchCreateDocumentForExport(exported: ExportedNote) {
        pendingExportNote = exported
        container.sessionSecurity.suspendTimers()
        try {
            exportNoteLauncher.launch(exported.fileName)
        } catch (_: Exception) {
            pendingExportNote = null
            Arrays.fill(exported.bytes, 0.toByte())
            container.sessionSecurity.resumeTimers()
            activitySnackbarEvent = "Could not open save dialog."
        }
    }

    private fun launchSaveRecoveryCodes(fileName: String, content: String) {
        pendingRecoveryFilename = fileName
        pendingRecoveryContent = content
        container.sessionSecurity.suspendTimers()
        try {
            saveRecoveryCodesLauncher.launch(fileName)
        } catch (_: Exception) {
            pendingRecoveryFilename = null
            pendingRecoveryContent = null
            container.sessionSecurity.resumeTimers()
            activitySnackbarEvent = "Could not open save dialog."
        }
    }

    private fun handlePickedDocument(uri: Uri, purpose: OpenDocumentPurpose) {
        lifecycleScope.launch {
            val loaded = withContext(Dispatchers.IO) {
                runCatching {
                    val fileName = resolveDisplayName(uri)
                    val mime = contentResolver.getType(uri).orEmpty()
                    val bytes = contentResolver.openInputStream(uri)?.use { it.readBytes() }
                        ?: throw IllegalStateException("Unable to read selected file.")
                    Triple(fileName, mime, bytes)
                }.getOrNull()
            }

            if (loaded == null) {
                if (purpose == OpenDocumentPurpose.DECRYPT_SENSITIVE) {
                    pendingSensitiveFileCallback = null
                }
                activitySnackbarEvent = "Could not read the selected file."
                return@launch
            }

            val (fileName, mime, bytes) = loaded
            when (purpose) {
                OpenDocumentPurpose.UPLOAD_NORMAL -> {
                    viewModel.uploadFile(
                        fileName = fileName,
                        bytes = bytes,
                        sensitive = false,
                    )
                }

                OpenDocumentPurpose.UPLOAD_SENSITIVE -> {
                    pendingSensitiveUpload = PendingSensitiveUpload(
                        fileName = fileName,
                        bytes = bytes,
                    )
                }

                OpenDocumentPurpose.INLINE_IMAGE -> {
                    val resolvedMime = mime.takeIf { it.startsWith("image/", ignoreCase = true) }
                        ?: NoteExport.detectMimeType(bytes, fileName)
                    viewModel.insertImageEmbed(bytes = bytes, mime = resolvedMime)
                }

                OpenDocumentPurpose.INLINE_AUDIO -> {
                    val resolvedMime = mime.takeIf { it.startsWith("audio/", ignoreCase = true) }
                        ?: NoteExport.detectMimeType(bytes, fileName)
                    viewModel.insertAudioEmbed(bytes = bytes, mime = resolvedMime)
                }

                OpenDocumentPurpose.DECRYPT_SENSITIVE -> {
                    val callback = pendingSensitiveFileCallback
                    pendingSensitiveFileCallback = null
                    val rawText = String(bytes, StandardCharsets.UTF_8)
                    callback?.invoke(rawText)
                }
            }
        }
    }

    private fun writeBytesToUri(uri: Uri, bytes: ByteArray, fileName: String) {
        lifecycleScope.launch {
            val ok = withContext(Dispatchers.IO) {
                try {
                    contentResolver.openOutputStream(uri)?.use { output ->
                        output.write(bytes)
                        output.flush()
                    } != null
                } catch (_: Exception) {
                    false
                } finally {
                    Arrays.fill(bytes, 0.toByte())
                }
            }
            activitySnackbarEvent = if (ok) {
                "Saved $fileName"
            } else {
                "Could not save $fileName"
            }
        }
    }

    private fun resolveDisplayName(uri: Uri): String {
        runCatching {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) {
                        val name = cursor.getString(idx)
                        if (!name.isNullOrBlank()) return name
                    }
                }
            }
        }
        return uri.lastPathSegment?.substringAfterLast('/')?.takeIf { it.isNotBlank() } ?: "file"
    }

    // ---- Biometric Prompt Flows ---------------------------------------------

    private fun launchBiometricUnlock(masterPasswordInput: String?) {
        val cipher = viewModel.prepareBiometricUnlockCipher() ?: return
        lifecycleScope.launch {
            container.sessionSecurity.suspendTimers()
            val result = try {
                BiometricAuthHelper.authenticate(
                    activity = this@MainActivity,
                    title = "Unlock eNotesMgr",
                    subtitle = "Verify your identity to unlock your encrypted vault",
                    negativeText = "Use Master Password",
                    cipher = cipher,
                )
            } finally {
                container.sessionSecurity.resumeTimers()
            }

            when (result) {
                is BiometricResult.Success -> {
                    viewModel.completeBiometricUnlock(
                        authenticatedCipher = result.cipher,
                        masterPasswordInput = masterPasswordInput,
                    )
                }
                BiometricResult.Cancelled -> Unit
                BiometricResult.KeyInvalidated -> {
                    viewModel.disableBiometricUnlock()
                    activitySnackbarEvent = "Biometric key invalidated. Unlock with your Master Password."
                }
                is BiometricResult.Error -> {
                    activitySnackbarEvent = result.message
                }
            }
        }
    }

    private fun launchBiometricEnrollment() {
        val cipher = runCatching { viewModel.prepareBiometricEnrollCipher() }.getOrElse { err ->
            activitySnackbarEvent = err.message ?: "Unable to initialize biometric hardware key."
            return
        }
        lifecycleScope.launch {
            container.sessionSecurity.suspendTimers()
            val result = try {
                BiometricAuthHelper.authenticate(
                    activity = this@MainActivity,
                    title = "Enable Biometric Quick-Unlock",
                    subtitle = "Hardware-backed Android Keystore verification",
                    negativeText = "Cancel",
                    cipher = cipher,
                )
            } finally {
                container.sessionSecurity.resumeTimers()
            }

            when (result) {
                is BiometricResult.Success -> {
                    viewModel.completeBiometricEnroll(result.cipher)
                }
                BiometricResult.Cancelled -> Unit
                BiometricResult.KeyInvalidated -> {
                    activitySnackbarEvent = "Biometric enrollment reset. Please try again."
                }
                is BiometricResult.Error -> {
                    activitySnackbarEvent = result.message
                }
            }
        }
    }
}

@Composable
private fun BlockingLoadingOverlay(message: String) {
    val interactionSource = remember { MutableInteractionSource() }
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color.Black.copy(alpha = 0.36f))
            .clickable(
                interactionSource = interactionSource,
                indication = null,
                onClick = {},
            ),
        contentAlignment = Alignment.Center,
    ) {
        Surface(
            shape = RoundedCornerShape(22.dp),
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 8.dp,
            shadowElevation = 10.dp,
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 24.dp, vertical = 20.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                CircularProgressIndicator(modifier = Modifier.size(26.dp), strokeWidth = 3.dp)
                Text(
                    text = message,
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
        }
    }
}

@Composable
private fun SensitiveUploadPasswordDialog(
    fileName: String,
    onConfirm: (String) -> Unit,
    onCancel: () -> Unit,
) {
    var password by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var visible by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val extended = LocalENotesExtendedColors.current

    fun submit() {
        val err = SensitiveNote.validateNotePassword(password)
        if (err != null) {
            error = err
            return
        }
        if (password != confirmPassword) {
            error = "The two note passwords do not match."
            return
        }
        onConfirm(password)
    }

    AlertDialog(
        onDismissRequest = onCancel,
        icon = {
            Icon(
                imageVector = Icons.Rounded.Lock,
                contentDescription = null,
                tint = extended.sensitive,
            )
        },
        title = { Text("Encrypt Sensitive Upload") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Set a note password (min 8 chars) for \"$fileName\". Cannot be recovered if forgotten.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                SecureOutlinedTextField(
                    value = password,
                    onValueChange = {
                        password = it
                        error = null
                    },
                    label = { Text("Note password (8+ chars)") },
                    isPassword = true,
                    passwordVisible = visible,
                    onTogglePasswordVisibility = { visible = !visible },
                    singleLine = true,
                    imeAction = ImeAction.Next,
                    modifier = Modifier.fillMaxWidth(),
                )
                SecureOutlinedTextField(
                    value = confirmPassword,
                    onValueChange = {
                        confirmPassword = it
                        error = null
                    },
                    label = { Text("Confirm note password") },
                    isPassword = true,
                    passwordVisible = visible,
                    onTogglePasswordVisibility = { visible = !visible },
                    singleLine = true,
                    imeAction = ImeAction.Done,
                    keyboardActions = KeyboardActions(onDone = { submit() }),
                    modifier = Modifier.fillMaxWidth(),
                )
                if (error != null) {
                    Text(
                        text = error!!,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        },
        confirmButton = {
            Button(onClick = { submit() }) {
                Text("Upload")
            }
        },
        dismissButton = {
            TextButton(onClick = onCancel) {
                Text("Cancel")
            }
        },
    )
}

@Composable
private fun BiometricMasterPasswordDialog(
    onProceed: (String) -> Unit,
    onCancel: () -> Unit,
) {
    var masterPassword by remember { mutableStateOf("") }
    var visible by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onCancel,
        icon = {
            Icon(
                imageVector = Icons.Rounded.Security,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
            )
        },
        title = { Text("2-Factor Local Unlock") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Enter your Master Password, then confirm with Biometrics.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                SecureOutlinedTextField(
                    value = masterPassword,
                    onValueChange = { masterPassword = it },
                    label = { Text("Master Password") },
                    isPassword = true,
                    passwordVisible = visible,
                    onTogglePasswordVisibility = { visible = !visible },
                    singleLine = true,
                    imeAction = ImeAction.Done,
                    keyboardActions = KeyboardActions(
                        onDone = { if (masterPassword.isNotEmpty()) onProceed(masterPassword) },
                    ),
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = {
            Button(
                onClick = { onProceed(masterPassword) },
                enabled = masterPassword.isNotEmpty(),
            ) {
                Text("Continue to Biometrics")
            }
        },
        dismissButton = {
            TextButton(onClick = onCancel) {
                Text("Cancel")
            }
        },
    )
}
