package com.ddastoor.enotesmgr

import android.content.Context
import com.ddastoor.enotesmgr.autofill.AutofillSessionBridge
import com.ddastoor.enotesmgr.core.crypto.SodiumCryptoEngine
import com.ddastoor.enotesmgr.core.ocr.MlKitOnDeviceOcrEngine
import com.ddastoor.enotesmgr.core.ocr.OcrEngine
import com.ddastoor.enotesmgr.core.passkeys.PasskeyRepository
import com.ddastoor.enotesmgr.core.passkeys.PasskeySessionBridge
import com.ddastoor.enotesmgr.data.auth.GoogleDriveAuthManager
import com.ddastoor.enotesmgr.data.drive.DriveApiClient
import com.ddastoor.enotesmgr.data.local.LocalVaultDatabase
import com.ddastoor.enotesmgr.data.local.LocalVaultRepository
import com.ddastoor.enotesmgr.data.local.RoomVaultMetadataStore
import com.ddastoor.enotesmgr.data.network.NetworkMonitor
import com.ddastoor.enotesmgr.security.AndroidKeystoreManager
import com.ddastoor.enotesmgr.security.IntegrityChecker
import com.ddastoor.enotesmgr.security.ScreenProtectionMonitor
import com.ddastoor.enotesmgr.security.SecureClipboardManager
import com.ddastoor.enotesmgr.security.SessionSecurityController
import com.goterl.lazysodium.LazySodiumAndroid
import com.goterl.lazysodium.SodiumAndroid
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Application-scoped dependency container holding long-lived singletons for crypto,
 * Keystore hardware wrapping, Google Drive API/Auth, encrypted offline Room storage,
 * clipboard auto-wipe, network monitoring, integrity inspection, screen-capture protection,
 * volatile autofill session bridging, and session security.
 */
class AppContainer(context: Context) {
    val appContext: Context = context.applicationContext

    val appScope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    val cryptoEngine: SodiumCryptoEngine = SodiumCryptoEngine.lazy {
        LazySodiumAndroid(SodiumAndroid())
    }

    val keystoreManager: AndroidKeystoreManager = AndroidKeystoreManager()

    val driveApiClient: DriveApiClient = DriveApiClient()

    val googleDriveAuthManager: GoogleDriveAuthManager = GoogleDriveAuthManager()

    val database: LocalVaultDatabase = LocalVaultDatabase.getInstance(appContext)

    val metadataStore: RoomVaultMetadataStore = RoomVaultMetadataStore(database)

    val localVaultRepository: LocalVaultRepository = LocalVaultRepository(
        store = metadataStore,
        blobDir = File(appContext.filesDir, VAULT_BLOBS_DIR_NAME),
        blobProtector = keystoreManager,
        crypto = cryptoEngine,
    )

    val clipboardManager: SecureClipboardManager = SecureClipboardManager(
        context = appContext,
        scope = appScope,
    )

    val networkMonitor: NetworkMonitor = NetworkMonitor(appContext, autoStart = false)

    val integrityChecker: IntegrityChecker = IntegrityChecker

    val screenProtectionMonitor: ScreenProtectionMonitor = ScreenProtectionMonitor(appContext)

    val autofillSessionBridge: AutofillSessionBridge = AutofillSessionBridge()

    @Volatile
    private var _passkeySessionBridge: PasskeySessionBridge? = null
    val passkeySessionBridge: PasskeySessionBridge
        get() = _passkeySessionBridge ?: synchronized(this) {
            _passkeySessionBridge ?: PasskeySessionBridge().also { _passkeySessionBridge = it }
        }

    @Volatile
    private var _passkeyRepository: PasskeyRepository? = null
    val passkeyRepository: PasskeyRepository
        get() = _passkeyRepository ?: synchronized(this) {
            _passkeyRepository ?: PasskeyRepository(
                driveApi = driveApiClient,
                localVault = localVaultRepository,
                crypto = cryptoEngine,
            ).also { _passkeyRepository = it }
        }

    @Volatile
    private var _ocrEngine: OcrEngine? = null
    val ocrEngine: OcrEngine
        get() = _ocrEngine ?: synchronized(this) {
            _ocrEngine ?: MlKitOnDeviceOcrEngine(appContext).also { _ocrEngine = it }
        }

    @Volatile
    private var onLockVaultCallback: (() -> Unit)? = null

    @Volatile
    private var onRelockSensitiveNoteCallback: (() -> Unit)? = null

    private val screenProtectionStarted: AtomicBoolean = AtomicBoolean(false)

    private val uiRuntimeStarted: AtomicBoolean = AtomicBoolean(false)

    val sessionSecurity: SessionSecurityController = SessionSecurityController(
        scope = appScope,
        onLockVault = { onLockVaultCallback?.invoke() },
        onRelockSensitiveNote = { onRelockSensitiveNoteCallback?.invoke() },
    )

    init {
        sessionSecurity.registerTempScreenshotRevoker {
            screenProtectionMonitor.revokeTemporaryScreenshots()
        }
        screenProtectionMonitor.setOnCaptureStateChanged { captured ->
            sessionSecurity.setExternalScreenCaptureActive(captured)
        }
    }

    /**
     * Lazily starts display / cast monitoring once for UI Activities without blocking cold-start
     * AutofillService binding on main-thread system service IPC.
     */
    fun ensureScreenProtectionStarted() {
        if (screenProtectionStarted.compareAndSet(false, true)) {
            screenProtectionMonitor.startDisplayMonitoring()
        }
    }

    /**
     * Lazily starts UI-facing runtime monitors (display protection and network connectivity)
     * once when an interactive UI Activity starts.
     */
    fun ensureUiRuntimeStarted() {
        ensureScreenProtectionStarted()
        if (uiRuntimeStarted.compareAndSet(false, true)) {
            networkMonitor.startMonitoring()
        }
    }

    fun setSessionCallbacks(
        onLockVault: (() -> Unit)?,
        onRelockSensitiveNote: (() -> Unit)?,
    ) {
        onLockVaultCallback = onLockVault
        onRelockSensitiveNoteCallback = onRelockSensitiveNote
    }

    /**
     * Immediately locks the active vault session (zeroizing RAM secrets via the registered
     * [VaultViewModel] callback) and clears clipboard & temporary screenshots.
     * Used by [com.ddastoor.enotesmgr.tiles.LockVaultQuickTileService] without exposing vault state.
     */
    fun lockVaultNow(): Boolean {
        val cb = onLockVaultCallback
        return if (cb != null) {
            cb.invoke()
            true
        } else {
            autofillSessionBridge.clearSession(clearPendingSave = false)
            passkeySessionBridge.clearSession()
            clipboardManager.clearOnLock()
            screenProtectionMonitor.revokeTemporaryScreenshots()
            false
        }
    }

    companion object {
        private const val VAULT_BLOBS_DIR_NAME: String = "vault_blobs"
    }
}
