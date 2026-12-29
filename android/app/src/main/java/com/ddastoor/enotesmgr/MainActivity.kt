package com.ddastoor.enotesmgr

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Paint
import android.graphics.Typeface
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.print.PageRange
import android.print.PrintAttributes
import android.print.PrintDocumentAdapter
import android.print.PrintDocumentInfo
import android.print.PrintManager
import android.print.pdf.PrintedPdfDocument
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
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import com.ddastoor.enotesmgr.core.crypto.SensitiveNote
import com.ddastoor.enotesmgr.core.export.ExportedNote
import com.ddastoor.enotesmgr.core.export.NoteExport
import com.ddastoor.enotesmgr.core.media.MediaCaptureHelper
import com.ddastoor.enotesmgr.core.share.ShareIntentParser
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
import com.ddastoor.enotesmgr.viewmodel.EmergencyRecoveryPrintEvent
import com.ddastoor.enotesmgr.viewmodel.PendingShareFileEvent
import com.ddastoor.enotesmgr.viewmodel.VaultScreen
import com.ddastoor.enotesmgr.viewmodel.VaultViewModel
import java.io.File
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets
import java.util.Arrays
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private enum class OpenDocumentPurpose {
    UPLOAD_NORMAL,
    UPLOAD_SENSITIVE,
    INLINE_IMAGE,
    SCAN_GALLERY,
    INLINE_AUDIO,
    ATTACH_PDF,
    DECRYPT_SENSITIVE,
    IMPORT_BACKUP,
    IMPORT_CSV,
    PICK_OVERRIDE_KEY_LOCKOUT,
    PICK_OVERRIDE_KEY_ESCAPE,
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
    private var pendingCameraFile: File? = null
    private var pendingAudioPermissionGranted: (() -> Unit)? = null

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
    private lateinit var requestCameraPermissionLauncher: ActivityResultLauncher<String>
    private lateinit var takePictureLauncher: ActivityResultLauncher<Uri>
    private lateinit var requestAudioPermissionLauncher: ActivityResultLauncher<String>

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
        if (savedInstanceState == null) {
            handleIncomingIntent(intent)
        }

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

            // Share ephemeral .ics / Dead Drop .html file cleanly via FileProvider (zero Downloads/ writes)
            LaunchedEffect(uiState.pendingShareFileEvent) {
                val event = uiState.pendingShareFileEvent ?: return@LaunchedEffect
                viewModel.consumePendingShareFileEvent()
                shareEphemeralFile(event)
            }

            // Print offline Emergency Recovery Sheet via native Android PrintManager (zero WebView)
            LaunchedEffect(uiState.pendingPrintEvent) {
                val event = uiState.pendingPrintEvent ?: return@LaunchedEffect
                viewModel.consumePendingPrintEvent()
                printEmergencyRecoverySheet(event)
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
            val isPrivacyCurtainActive = uiState.isPrivacyCurtainVisible || blurOnFocusLost || forceCaptureCurtain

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
                                                onSelectOfflineAccount = { accountKey ->
                                                    dismissedLoginNotice = null
                                                    viewModel.switchToOfflineUnlock(accountKey)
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
                                                onUnlockWithOverrideKey = { candidate ->
                                                    viewModel.unlockLockoutWithOverrideKey(candidate)
                                                },
                                                onPickOverrideKeyFile = {
                                                    launchOpenDocument(
                                                        purpose = OpenDocumentPurpose.PICK_OVERRIDE_KEY_LOCKOUT,
                                                        mimeTypes = arrayOf("*/*"),
                                                    )
                                                },
                                                onSelectOfflineAccount = { accountKey ->
                                                    viewModel.switchToOfflineUnlock(accountKey)
                                                },
                                            )
                                        }

                                        VaultScreen.MAIN -> {
                                            MainScreen(
                                                uiState = uiState,
                                                viewModel = viewModel,
                                                isPrivacyCurtainActive = isPrivacyCurtainActive,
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
                                                onScanDocumentCamera = {
                                                    requestAndLaunchCameraScan()
                                                },
                                                onScanDocumentGallery = {
                                                    launchOpenDocument(
                                                        purpose = OpenDocumentPurpose.SCAN_GALLERY,
                                                        mimeTypes = arrayOf("image/*"),
                                                    )
                                                },
                                                onPickInlineAudio = {
                                                    launchOpenDocument(
                                                        purpose = OpenDocumentPurpose.INLINE_AUDIO,
                                                        mimeTypes = arrayOf("audio/*"),
                                                    )
                                                },
                                                onRequestAudioPermission = { onGranted ->
                                                    requestAudioPermissionForMemo(onGranted)
                                                },
                                                onPickAttachPdf = {
                                                    launchOpenDocument(
                                                        purpose = OpenDocumentPurpose.ATTACH_PDF,
                                                        mimeTypes = arrayOf("application/pdf"),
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
                                                onPickBackupFile = {
                                                    launchOpenDocument(
                                                        purpose = OpenDocumentPurpose.IMPORT_BACKUP,
                                                        mimeTypes = arrayOf("application/json", "*/*"),
                                                    )
                                                },
                                                onPickCsvFile = {
                                                    launchOpenDocument(
                                                        purpose = OpenDocumentPurpose.IMPORT_CSV,
                                                        mimeTypes = arrayOf("text/csv", "text/comma-separated-values", "text/plain", "*/*"),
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
                                                onConnectSync = {
                                                    viewModel.connectAndSyncOnline(
                                                        context = this@MainActivity,
                                                        silentOnly = false,
                                                    )
                                                },
                                                onBack = { viewModel.navigateBackToMain() },
                                                onPickBackupFile = {
                                                    launchOpenDocument(
                                                        purpose = OpenDocumentPurpose.IMPORT_BACKUP,
                                                        mimeTypes = arrayOf("application/json", "*/*"),
                                                    )
                                                },
                                                onPickCsvFile = {
                                                    launchOpenDocument(
                                                        purpose = OpenDocumentPurpose.IMPORT_CSV,
                                                        mimeTypes = arrayOf("text/csv", "text/comma-separated-values", "text/plain", "*/*"),
                                                    )
                                                },
                                                onPickEscapeHatchOverrideKeyFile = {
                                                    launchOpenDocument(
                                                        purpose = OpenDocumentPurpose.PICK_OVERRIDE_KEY_ESCAPE,
                                                        mimeTypes = arrayOf("*/*"),
                                                    )
                                                },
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
                            if (isPrivacyCurtainActive) {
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
        viewModel.checkPendingAutofillSavePrompt()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun handleIncomingIntent(incoming: Intent?) {
        if (incoming == null) return
        val action = incoming.action

        // 1. Static launcher App Shortcuts (Quick Search, Quick Scratchpad, New Note, Lock Vault)
        val shortcut = ShareIntentParser.parseShortcutAction(action)
        if (shortcut != null) {
            viewModel.handleLauncherShortcut(shortcut)
            incoming.action = Intent.ACTION_MAIN
            return
        }

        // 2. AutofillService onSaveRequest confirmation prompt (credentials stay in AutofillSessionBridge RAM)
        if (action == ShareIntentParser.ACTION_AUTOFILL_SAVE_PROMPT) {
            viewModel.checkPendingAutofillSavePrompt()
            incoming.action = Intent.ACTION_MAIN
            return
        }

        // 3. Incoming Android Share Target (ACTION_SEND / ACTION_SEND_MULTIPLE)
        if (action == Intent.ACTION_SEND || action == Intent.ACTION_SEND_MULTIPLE) {
            val intentCopy = Intent(incoming)
            incoming.action = Intent.ACTION_MAIN
            lifecycleScope.launch {
                val parsed = withContext(Dispatchers.IO) {
                    ShareIntentParser.parseShareIntent(this@MainActivity, intentCopy)
                }
                viewModel.handleIncomingShareResult(parsed)
            }
        }
    }

    override fun onStop() {
        if (!container.sessionSecurity.isSuspended()) {
            viewModel.invalidateEscapeHatchSession()
        }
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

        requestCameraPermissionLauncher = registerForActivityResult(
            ActivityResultContracts.RequestPermission(),
        ) { granted ->
            container.sessionSecurity.resumeTimers()
            if (granted) {
                launchCameraCapture()
            } else {
                activitySnackbarEvent = "Camera permission is required to scan documents."
            }
        }

        takePictureLauncher = registerForActivityResult(
            ActivityResultContracts.TakePicture(),
        ) { success ->
            container.sessionSecurity.resumeTimers()
            val capturedFile = pendingCameraFile
            pendingCameraFile = null
            if (capturedFile == null) return@registerForActivityResult
            lifecycleScope.launch {
                val processed = withContext(Dispatchers.IO) {
                    try {
                        if (success && capturedFile.exists() && capturedFile.length() > 0L) {
                            runCatching { MediaCaptureHelper.processAndWipeCapturedFile(capturedFile) }.getOrNull()
                        } else {
                            null
                        }
                    } finally {
                        MediaCaptureHelper.secureWipeFile(capturedFile)
                    }
                }
                if (processed != null) {
                    viewModel.insertScannedImage(processed)
                } else if (success) {
                    activitySnackbarEvent = "Could not process scanned photo."
                }
            }
        }

        requestAudioPermissionLauncher = registerForActivityResult(
            ActivityResultContracts.RequestPermission(),
        ) { granted ->
            container.sessionSecurity.resumeTimers()
            val callback = pendingAudioPermissionGranted
            pendingAudioPermissionGranted = null
            if (granted) {
                callback?.invoke()
            } else {
                activitySnackbarEvent = "Microphone permission is required to record voice memos."
            }
        }
    }

    private fun requestAndLaunchCameraScan() {
        val hasCamera = ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED
        if (hasCamera) {
            launchCameraCapture()
        } else {
            container.sessionSecurity.suspendTimers()
            try {
                requestCameraPermissionLauncher.launch(Manifest.permission.CAMERA)
            } catch (_: Exception) {
                container.sessionSecurity.resumeTimers()
                activitySnackbarEvent = "Could not request camera permission."
            }
        }
    }

    private fun launchCameraCapture() {
        val authority = "${applicationContext.packageName}.fileprovider"
        val (file, uri) = runCatching {
            MediaCaptureHelper.createEphemeralCaptureUri(this, authority)
        }.getOrElse {
            activitySnackbarEvent = "Could not prepare camera capture."
            return
        }
        pendingCameraFile = file
        container.sessionSecurity.suspendTimers()
        try {
            takePictureLauncher.launch(uri)
        } catch (_: Exception) {
            pendingCameraFile = null
            MediaCaptureHelper.secureWipeFile(file)
            container.sessionSecurity.resumeTimers()
            activitySnackbarEvent = "No camera app available on this device."
        }
    }

    private fun requestAudioPermissionForMemo(onGranted: () -> Unit) {
        val hasMic = ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) ==
            PackageManager.PERMISSION_GRANTED
        if (hasMic) {
            onGranted()
        } else {
            pendingAudioPermissionGranted = onGranted
            container.sessionSecurity.suspendTimers()
            try {
                requestAudioPermissionLauncher.launch(Manifest.permission.RECORD_AUDIO)
            } catch (_: Exception) {
                pendingAudioPermissionGranted = null
                container.sessionSecurity.resumeTimers()
                activitySnackbarEvent = "Could not request microphone permission."
            }
        }
    }

    private fun shareEphemeralFile(event: PendingShareFileEvent) {
        lifecycleScope.launch {
            val authority = "${applicationContext.packageName}.fileprovider"
            val bytes = event.content.toByteArray(StandardCharsets.UTF_8)
            val shared = withContext(Dispatchers.IO) {
                runCatching {
                    MediaCaptureHelper.createEphemeralShareUri(
                        context = this@MainActivity,
                        fileName = event.fileName,
                        bytes = bytes,
                        authority = authority,
                    )
                }.getOrNull()
            }
            Arrays.fill(bytes, 0.toByte())
            if (shared == null) {
                activitySnackbarEvent = "Could not prepare file for sharing."
                return@launch
            }
            val (_, uri) = shared
            val sendIntent = Intent(Intent.ACTION_SEND).apply {
                type = event.mimeType
                putExtra(Intent.EXTRA_STREAM, uri)
                putExtra(Intent.EXTRA_SUBJECT, event.subject)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            container.sessionSecurity.suspendTimers()
            try {
                startActivity(Intent.createChooser(sendIntent, "Share ${event.fileName}"))
            } catch (_: Exception) {
                activitySnackbarEvent = "No app available to share ${event.fileName}."
            } finally {
                container.sessionSecurity.resumeTimers()
            }
        }
    }

    private fun printEmergencyRecoverySheet(event: EmergencyRecoveryPrintEvent) {
        val printManager = getSystemService(Context.PRINT_SERVICE) as? PrintManager
        if (printManager == null) {
            activitySnackbarEvent = "Printing is not supported on this device."
            return
        }
        val adapter = EmergencyRecoveryPrintAdapter(this, event)
        container.sessionSecurity.suspendTimers()
        try {
            printManager.print(
                "eNotesMgr_Emergency_Recovery_Sheet",
                adapter,
                PrintAttributes.Builder().build(),
            )
        } catch (_: Exception) {
            activitySnackbarEvent = "Could not start print job."
        } finally {
            container.sessionSecurity.resumeTimers()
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
            if (
                purpose == OpenDocumentPurpose.SCAN_GALLERY ||
                (purpose == OpenDocumentPurpose.INLINE_IMAGE && viewModel.uiState.value.settings.stripGalleryExif)
            ) {
                val scanned = withContext(Dispatchers.IO) {
                    runCatching {
                        MediaCaptureHelper.decodeAndStripImageFromUri(this@MainActivity, uri)
                    }.getOrNull()
                }
                if (scanned != null) {
                    viewModel.insertScannedImage(scanned)
                } else {
                    activitySnackbarEvent = "Could not decode and strip EXIF from selected image."
                }
                return@launch
            }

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

                OpenDocumentPurpose.INLINE_IMAGE,
                OpenDocumentPurpose.SCAN_GALLERY,
                -> {
                    val resolvedMime = mime.takeIf { it.startsWith("image/", ignoreCase = true) }
                        ?: NoteExport.detectMimeType(bytes, fileName)
                    viewModel.insertImageEmbed(bytes = bytes, mime = resolvedMime)
                }

                OpenDocumentPurpose.INLINE_AUDIO -> {
                    val resolvedMime = mime.takeIf { it.startsWith("audio/", ignoreCase = true) }
                        ?: NoteExport.detectMimeType(bytes, fileName)
                    viewModel.insertAudioEmbed(bytes = bytes, mime = resolvedMime)
                }

                OpenDocumentPurpose.ATTACH_PDF -> {
                    viewModel.attachPdfAndLink(fileName = fileName, pdfBytes = bytes)
                }

                OpenDocumentPurpose.DECRYPT_SENSITIVE -> {
                    val callback = pendingSensitiveFileCallback
                    pendingSensitiveFileCallback = null
                    val rawText = String(bytes, StandardCharsets.UTF_8)
                    Arrays.fill(bytes, 0.toByte())
                    callback?.invoke(rawText)
                }

                OpenDocumentPurpose.IMPORT_BACKUP -> {
                    val rawJson = String(bytes, StandardCharsets.UTF_8)
                    Arrays.fill(bytes, 0.toByte())
                    viewModel.loadBackupJsonForRestore(fileName = fileName, rawJson = rawJson)
                }

                OpenDocumentPurpose.IMPORT_CSV -> {
                    val rawCsv = String(bytes, StandardCharsets.UTF_8)
                    Arrays.fill(bytes, 0.toByte())
                    viewModel.loadCsvForImport(fileName = fileName, csvText = rawCsv)
                }

                OpenDocumentPurpose.PICK_OVERRIDE_KEY_LOCKOUT -> {
                    val rawKey = String(bytes, StandardCharsets.UTF_8)
                    Arrays.fill(bytes, 0.toByte())
                    viewModel.unlockLockoutWithOverrideKey(rawKey)
                }

                OpenDocumentPurpose.PICK_OVERRIDE_KEY_ESCAPE -> {
                    val rawKey = String(bytes, StandardCharsets.UTF_8)
                    Arrays.fill(bytes, 0.toByte())
                    viewModel.unlockAdminEscapeHatchWithOverrideKey(rawKey)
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

/**
 * Pure native Android [PrintDocumentAdapter] rendering an offline Emergency Recovery Sheet (#16)
 * using [PrintedPdfDocument] + Canvas — zero WebView, zero network requests.
 */
private class EmergencyRecoveryPrintAdapter(
    private val context: Context,
    private val event: EmergencyRecoveryPrintEvent,
) : PrintDocumentAdapter() {

    private var pdfDocument: PrintedPdfDocument? = null

    override fun onLayout(
        oldAttributes: PrintAttributes?,
        newAttributes: PrintAttributes,
        cancellationSignal: CancellationSignal?,
        callback: LayoutResultCallback,
        extras: Bundle?,
    ) {
        pdfDocument?.close()
        pdfDocument = PrintedPdfDocument(context, newAttributes)
        if (cancellationSignal?.isCanceled == true) {
            callback.onLayoutCancelled()
            return
        }
        val info = PrintDocumentInfo.Builder("eNotesMgr-Emergency-Recovery-Sheet.pdf")
            .setContentType(PrintDocumentInfo.CONTENT_TYPE_DOCUMENT)
            .setPageCount(1)
            .build()
        callback.onLayoutFinished(info, true)
    }

    override fun onWrite(
        pages: Array<out PageRange>?,
        destination: ParcelFileDescriptor,
        cancellationSignal: CancellationSignal?,
        callback: WriteResultCallback,
    ) {
        val doc = pdfDocument ?: run {
            callback.onWriteFailed("Print document unavailable")
            return
        }
        val page = doc.startPage(0)
        if (cancellationSignal?.isCanceled == true) {
            doc.finishPage(page)
            callback.onWriteCancelled()
            return
        }
        try {
            val canvas = page.canvas
            val left = 48f
            val right = canvas.width - 48f
            var y = 60f

            val titlePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                color = android.graphics.Color.BLACK
                textSize = 20f
                typeface = Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD)
            }
            val headingPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                color = android.graphics.Color.rgb(55, 48, 163)
                textSize = 13f
                typeface = Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD)
            }
            val bodyPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                color = android.graphics.Color.DKGRAY
                textSize = 11f
                typeface = Typeface.SANS_SERIF
            }
            val monoPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                color = android.graphics.Color.BLACK
                textSize = 12f
                typeface = Typeface.MONOSPACE
            }
            val linePaint = Paint().apply {
                color = android.graphics.Color.LTGRAY
                strokeWidth = 1f
            }

            canvas.drawText("eNotesMgr — Emergency Recovery Sheet", left, y, titlePaint)
            y += 22f
            canvas.drawText("Generated: ${event.generatedDateIso}   •   Store securely offline (e.g. safe / lockbox)", left, y, bodyPaint)
            y += 14f
            canvas.drawLine(left, y, right, y, linePaint)
            y += 26f

            canvas.drawText("1. Account & Vault Location", left, y, headingPaint)
            y += 18f
            canvas.drawText("Google Account: ${event.accountEmail.ifBlank { "(Not signed in)" }}", left, y, bodyPaint)
            y += 16f
            if (event.displayName.isNotBlank()) {
                canvas.drawText("Owner Name: ${event.displayName}", left, y, bodyPaint)
                y += 16f
            }
            canvas.drawText("Google Drive Folder: eNotes Manager / (Config, Entries, Recovery, Trash)", left, y, bodyPaint)
            y += 26f

            canvas.drawText("2. Master Password Hint (Do NOT write actual Master Password here)", left, y, headingPaint)
            y += 18f
            val hintText = event.masterHint.ifBlank { "____________________________________________________________" }
            canvas.drawText("Hint: $hintText", left, y, bodyPaint)
            y += 28f

            canvas.drawText("3. Single-Use 16-Digit Recovery Codes", left, y, headingPaint)
            y += 18f
            if (event.recoveryCodes.isNotEmpty()) {
                event.recoveryCodes.forEachIndexed { idx, code ->
                    val colX = if (idx % 2 == 0) left else left + 250f
                    val num = (idx + 1).toString().padStart(2, '0')
                    canvas.drawText("$num.  $code", colX, y, monoPaint)
                    if (idx % 2 == 1 || idx == event.recoveryCodes.lastIndex) {
                        y += 20f
                    }
                }
            } else {
                canvas.drawText("Write or attach your 10 recovery codes from eNotesMgr Settings > Recovery Codes:", left, y, bodyPaint)
                y += 22f
                for (i in 1..5) {
                    val leftNum = i.toString().padStart(2, '0')
                    val rightNum = (i + 5).toString().padStart(2, '0')
                    canvas.drawText("$leftNum.  ____ ____ ____ ____", left, y, monoPaint)
                    canvas.drawText("$rightNum.  ____ ____ ____ ____", left + 250f, y, monoPaint)
                    y += 22f
                }
            }

            y += 18f
            canvas.drawLine(left, y, right, y, linePaint)
            y += 22f
            canvas.drawText("4. How to Recover Your Vault", left, y, headingPaint)
            y += 18f
            val steps = listOf(
                "• Sign in to eNotesMgr (Android or Web) with the Google Account listed above.",
                "• On the Unlock screen, enter any unused 16-digit recovery code instead of your Master Password.",
                "• Set a new Master Password — all notes remain encrypted with your vault key and immediately accessible.",
                "• Sensitive Notes use their own per-note passwords; keep separate hints if needed.",
            )
            steps.forEach { step ->
                canvas.drawText(step, left, y, bodyPaint)
                y += 16f
            }

            doc.finishPage(page)
            FileOutputStream(destination.fileDescriptor).use { out ->
                doc.writeTo(out)
            }
            callback.onWriteFinished(arrayOf(PageRange.ALL_PAGES))
        } catch (e: Exception) {
            callback.onWriteFailed(e.message ?: "Failed to render recovery PDF")
        } finally {
            doc.close()
            pdfDocument = null
        }
    }

    override fun onFinish() {
        pdfDocument?.close()
        pdfDocument = null
    }
}

