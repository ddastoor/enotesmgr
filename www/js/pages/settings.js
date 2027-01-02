import { navigate, logout, applyTheme, applyNoteFontSize, suspendSessionTimer, resumeSessionTimer } from "../app.js";
import {
    state,
    filePassword,
    CONFIG_FILE_NAME,
    SETTINGS_FILE_NAME,
    ONE_RECOVERY_LEFT_MARKER,
    DEFAULT_SETTINGS,
    DEFAULT_OFFLINE_TTL_DAYS,
    DEFAULT_OFFLINE_MAX_FILE_MB,
    DEFAULT_SENSITIVE_RELOCK_SECONDS,
    DEFAULT_TRASH_DAYS,
    resolveTrashDays,
    MAX_FAILED_TOTP_ATTEMPTS,
} from "../state.js";
import {
    findChild,
    listChildren,
    listChildrenForSync,
    downloadText,
    createTextFile,
    updateTextFile,
    upsertTextFile,
    deleteFile,
    findTrashFolder,
    ensureTrashFolder,
    moveFile,
    listTrash,
    writeConfigAuxJson,
    deleteConfigAuxJson,
    getUserInfoWithToken,
} from "../drive.js";
import { requestAccessTokenWithHint } from "../lib/google.js";
import { nowStamp, appMetaProps } from "../lib/meta.js";
import { cryptoReady, encryptVerified, decryptData } from "../crypto/crypto.js";
import {
    showStatus,
    withStatus,
    flashStatus,
    showAlert,
    showConfirm,
    showPrompt,
    showPasswordPrompt,
    showTotpPrompt,
    buildModal,
} from "../lib/dialogs.js";
import {
    generateTotpSecret,
    buildOtpAuthUri,
    formatSecretForDisplay,
    verifyTotp,
} from "../lib/totp.js";
import { renderQrSvg } from "../lib/qr.js";
import { copySecretWithAutoClear } from "../lib/clipboard.js";
import { validateMasterPassword } from "./setup.js";
import {
    isLocalVaultSupported,
    resolveAccountKeyForEmail,
    setActiveAccountKey,
    listTrustedAccounts,
    getTrustedDeviceMeta,
    getBrowserDeviceId,
    getOrCreateBrowserDeviceId,
    getCachedVaultStats,
    readDecryptedManifest,
    readCachedEntryCipher,
    forgetDevice,
    syncVaultFromDrive,
    formatSafeSyncError,
    cacheUpdatedSettings,
    cacheUpdatedConfig,
    cacheUpsertedNote,
    cacheDeletedNote,
    deleteEditDraft,
    resolveTtlDays,
    resolveMaxOfflineFileMb,
    resolveOfflineCacheScope,
    DEFAULT_OFFLINE_CACHE_SCOPE,
    VALID_OFFLINE_CACHE_SCOPES,
    saveWebAuthnKeyRecord,
    loadWebAuthnKeyRecord,
    deleteWebAuthnKeyRecord,
    countOfflineOutboxOps,
    saveDuressCipher,
    loadDuressCipher,
    deleteDuressCipher,
    setOverrideAuthorized,
} from "../lib/localVault.js";
import {
    DEFAULT_MAX_FAILED_ATTEMPTS,
    VALID_LOCKOUT_THRESHOLDS,
    OVERRIDE_FILE_NAME,
    resolveMaxFailedAttempts,
    generateOverrideKey,
    buildOverrideKeyFileContent,
    parseOverrideKeyFileContent,
    createOverrideVerifier,
    verifyOverrideKey,
    createDuressVerifier,
} from "../lib/lockout.js";
import {
    sanitizeDeviceLabel,
    isMobilePlatform,
    canAccessAdminConsole,
    renameTrustedDevice,
    designateAdminDevice,
    removeAdminDevice,
    revokeSingleDevice,
    revokeAllOtherDevices,
    removeOwnDeviceRecord,
    listConsoleDevices,
} from "../lib/deviceConsole.js";
import { listRecoveryFiles, findRecoveryFile } from "../recovery.js";
import { isWebAuthnSupported, enrollWebAuthnPrf } from "../lib/webauthn.js";
import {
    buildEncryptedBackupPayload,
    parseEncryptedBackupPayload,
    verifyBackupMasterPassword,
    planBackupRestore,
    buildBackupFilename,
} from "../lib/vaultBackup.js";
import {
    normalizeAliasBaseEmail,
    collectEmailAliasesFromNotes,
} from "../lib/emailAlias.js";
import {
    DEFAULT_LOCAL_BACKUP_INTERVAL_DAYS,
    isFileSystemAccessSupported,
    loadLocalBackupConfig,
    saveLocalBackupConfig,
    clearLocalBackupConfig,
    pickLocalBackupDirectory,
    writeEncryptedBackupToFolder,
} from "../lib/localFolderBackup.js";
import {
    parsePasswordManagerCsv,
    formatEntryAsNoteHtml,
    formatCombinedEntriesAsNoteHtml,
} from "../lib/csvImport.js";
import { isSensitiveContent } from "../lib/sensitiveNote.js";
import { sanitizeHtml } from "../lib/sanitize.js";
import { runLocalPasswordAudit, runHibpBreachCheck } from "../lib/breachAudit.js";
import { findDuplicateLoginClusters } from "../lib/duplicateAudit.js";
import { buildLoginConversionPlan, isAlreadyStructuredLogin } from "../lib/loginParser.js";
import { notifyVaultLocked, isExtensionDetected } from "../lib/extensionBridge.js";
import {
    shouldShowAndroidAppDownload,
    triggerAndroidApkDownload,
    isOfflineForDownload,
    ANDROID_RELEASES_PAGE_URL,
} from "../lib/androidDownload.js";
import { computeLineDiff, htmlToDiffLines } from "../lib/diff.js";
import { normalizeCustomTemplates } from "../lib/templates.js";
import {
    reconnectOfflineSession,
    registerCurrentTrustedDeviceOnDrive,
    onOnlineUpgrade,
    silentSyncOnlineSession,
} from "../lib/reconnect.js";
import { createAutoSyncController } from "../lib/autoSync.js";
import { resolveNoteSortOrder, DEFAULT_NOTE_SORT_ORDER } from "../lib/noteTools.js";
import {
    PASSKEYS_FILE_NAME,
    createEmptyPasskeysStore,
    parsePasskeysJson,
    serializePasskeysJson,
    toSafePasskeySummary,
    filterPasskeys,
    deletePasskeyById,
} from "../lib/passkeys.js";
import {
    flushOfflineOutboxBeforeSync,
    createInteractiveLoginMapperController,
    openStorageAnalyzerModal,
    openEmergencyBinderModal,
} from "./main.js";
import { openRecoverySheetModal, openVaultSwitcherModal } from "./menu.js";

const MIN_TIMEOUT = 60;
const MAX_TIMEOUT = 3600;
const TTL_OPTIONS = [7, 14, 30, 90, 0];
const MAX_MB_OPTIONS = [2, 10, 25, 0];
const FONT_SIZE_OPTIONS = ["Compact", "Normal", "Large"];
const SENSITIVE_RELOCK_OPTIONS = [0, 15, 30, 60];
const BG_LOCK_OPTIONS = [0, 30, 60];
const TRASH_DAYS_OPTIONS = [0, 7, 30, 90];

let escHandler = null;
// Counts the times the page was shown or left. A refresh from Drive only counts while the page it
// was started for is still the one shown; one that ends later is ignored.
let loadGeneration = 0;
let lastAuditCandidates = [];
let lastDuplicateAuditState = null;
let activeDupDiffClose = null;
let activeBatchConvertClose = null;
let activeAdminEscapeClose = null;
let adminEscapeHatchVerified = false;
let bridgeDetectedHandler = null;
let settingsAutoSyncController = null;
let settingsOnlineUpgradeUnsub = null;
let settingsOnlineHandler = null;
let settingsOfflineHandler = null;

function hasOpenOverlay() {
    return Boolean(document.querySelector("#overlay-root > .modal-backdrop, #overlay-root > .drawer-backdrop, dialog[open]"));
}

function formatSyncTime(ts) {
    if (typeof ts !== "number" || !Number.isFinite(ts)) return "";
    try {
        return new Date(ts).toLocaleString();
    } catch (_) {
        return "";
    }
}

function formatBytes(bytes) {
    if (typeof bytes !== "number" || !Number.isFinite(bytes) || bytes <= 0) return "0 B";
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatTimersSummary(settingsObj) {
    const cur = settingsObj || {};
    const timeout =
        typeof cur.session_timeout_seconds === "number" && Number.isFinite(cur.session_timeout_seconds)
            ? cur.session_timeout_seconds
            : DEFAULT_SETTINGS.session_timeout_seconds;
    const relock =
        typeof cur.sensitive_relock_seconds === "number" && Number.isFinite(cur.sensitive_relock_seconds)
            ? cur.sensitive_relock_seconds
            : DEFAULT_SENSITIVE_RELOCK_SECONDS;
    const relockText = relock === 0 ? "Off" : `${relock}s`;
    const bg = cur.background_lock_seconds;
    const bgText =
        bg === 0
            ? "Immediate"
            : typeof bg === "number" && Number.isFinite(bg) && bg > 0
                ? `${bg}s`
                : "Session timeout";
    const parts = [
        `Session ${timeout}s`,
        `Sensitive re-lock ${relockText}`,
        `Background lock ${bgText}`,
    ];
    if (cur.blur_on_window_blur === true) {
        parts.push("Window blur curtain on");
    }
    return parts.join(" · ");
}

export function render(container) {
    adminEscapeHatchVerified = false;
    const isOffline = state.mode === "offline";
    const vaultSupported = isLocalVaultSupported();

    container.innerHTML = `
        <div class="page settings-page">
            <header class="app-header">
                <div class="header-top">
                    <h1 class="brand-title gradient small">Settings</h1>
                </div>
            </header>

            <section class="settings-scroll">
                <div id="settings-sync-status-pill" class="sync-status-pill" role="status" aria-live="polite" hidden></div>
                <div id="set-offline-notice" class="auth-notice is-warning settings-offline-bar"${isOffline ? "" : " hidden"}>
                    <div class="settings-offline-bar-inner">
                        <span id="set-offline-notice-text" class="settings-offline-notice-text">Connect &amp; Sync Google to change synced settings.</span>
                        <button id="btn-set-connect-sync" type="button" class="btn btn-primary btn-sm">Connect &amp; Sync Google</button>
                    </div>
                </div>

                <div class="setting-row">
                    <label class="field-label" for="set-timeout">Session Timeout Seconds</label>
                    <p class="muted small">Your Google session time in seconds (60–3600).</p>
                    <input id="set-timeout" type="number" min="60" max="3600" class="text-input" />
                </div>
                <div class="setting-row">
                    <label class="field-label" for="set-theme">App Theme</label>
                    <p class="muted small">Choose the appearance of the app.</p>
                    <select id="set-theme" class="text-input">
                        <option value="Light">Light</option>
                        <option value="Dark">Dark</option>
                    </select>
                </div>

                <div id="set-security-section" class="settings-section">
                    <h2 class="settings-section-title">Security &amp; Privacy Timers</h2>
                    <div class="setting-row">
                        <label class="field-label" for="set-font-size">Note Font Size</label>
                        <p class="settings-hint">Adjust text size inside the note viewer and editor.</p>
                        <select id="set-font-size" class="text-input">
                            <option value="Compact">Compact</option>
                            <option value="Normal">Normal</option>
                            <option value="Large">Large</option>
                        </select>
                    </div>
                    <div class="setting-row">
                        <label class="field-label" for="set-sensitive-relock">Sensitive Note Auto-Relock</label>
                        <p class="settings-hint">Automatically re-lock open sensitive notes after the app is in the background.</p>
                        <select id="set-sensitive-relock" class="text-input">
                            <option value="0">Off</option>
                            <option value="15">15 seconds</option>
                            <option value="30">30 seconds (default)</option>
                            <option value="60">60 seconds</option>
                        </select>
                    </div>
                    <div class="setting-row">
                        <label class="field-label" for="set-bg-lock">Lock on Background</label>
                        <p class="settings-hint">Automatically lock the app when you switch tabs or put it in the background.</p>
                        <select id="set-bg-lock" class="text-input">
                            <option value="">Normal session timeout (default)</option>
                            <option value="0">Immediate (when hidden)</option>
                            <option value="30">30 seconds</option>
                            <option value="60">1 minute</option>
                        </select>
                    </div>
                    <div class="setting-row">
                        <label class="checkbox-row">
                            <input id="set-blur-window" type="checkbox" />
                            <span>Also cover notes when desktop browser window loses focus</span>
                        </label>
                    </div>
                    <div class="setting-row">
                        <label class="checkbox-row">
                            <input id="set-strip-gallery-exif" type="checkbox" />
                            <span>Strip EXIF metadata &amp; compress gallery images when embedding</span>
                        </label>
                    </div>
                    <div class="setting-row">
                        <label class="field-label" for="set-trash-days">Trash Retention</label>
                        <p class="settings-hint">Deleted notes move to encrypted Trash and auto-delete after this period.</p>
                        <select id="set-trash-days" class="text-input">
                            <option value="0">Off (permanent delete immediately)</option>
                            <option value="7">7 days</option>
                            <option value="30">30 days (default)</option>
                            <option value="90">90 days</option>
                        </select>
                    </div>
                    <div class="setting-row">
                        <label class="checkbox-row">
                            <input id="set-shoulder-surfing-default" type="checkbox" />
                            <span>Start in Shoulder-Surfing / Travel Mode by default</span>
                        </label>
                    </div>
                    <div class="setting-row">
                        <label class="field-label" for="set-scratchpad-note">Quick Scratchpad Note</label>
                        <p class="settings-hint">Choose which note opens from Quick Scratchpad (or Auto to use or create a note named "Scratchpad").</p>
                        <select id="set-scratchpad-note" class="text-input">
                            <option value="">Auto ("Scratchpad" note)</option>
                        </select>
                    </div>
                </div>

                <div id="set-offline-section" class="settings-section">
                    <h2 class="settings-section-title">Offline &amp; Trusted Device</h2>
                    <div class="setting-row">
                        <label class="field-label" for="set-offline-ttl">Offline Access Expiration</label>
                        <p class="settings-hint">Automatically wipe the local offline cache if unused without Google sign-in.</p>
                        <select id="set-offline-ttl" class="text-input">
                            <option value="7">7 days</option>
                            <option value="14">14 days</option>
                            <option value="30">30 days (default)</option>
                            <option value="90">90 days</option>
                            <option value="0">Never</option>
                        </select>
                    </div>
                    <div class="setting-row">
                        <label class="field-label" for="set-offline-max-mb">Offline File Size Limit</label>
                        <p class="settings-hint">Maximum encrypted note size cached on this device for offline viewing. Saving a new limit re-syncs this trusted device's cache.</p>
                        <select id="set-offline-max-mb" class="text-input">
                            <option value="2">2 MB</option>
                            <option value="10">10 MB</option>
                            <option value="25">25 MB (default)</option>
                            <option value="0">No limit</option>
                        </select>
                    </div>
                    <div class="setting-row">
                        <label class="field-label" for="set-offline-scope">Selective Offline Caching</label>
                        <p class="settings-hint">Choose which notes are cached on this trusted device. Excluded notes remain online-only and previously cached copies are immediately evicted.</p>
                        <select id="set-offline-scope" class="text-input">
                            <option value="all">All eligible notes</option>
                            <option value="pinned">Pinned notes only</option>
                            <option value="selected">Custom selected notes</option>
                        </select>
                    </div>
                    <div id="set-offline-selected-box" class="offline-selected-box" hidden>
                        <div class="offline-selected-toolbar">
                            <input id="set-offline-selected-filter" type="search" class="text-input offline-selected-filter"
                                   placeholder="Filter notes..." autocomplete="off" autocapitalize="off" spellcheck="false"
                                   aria-label="Filter notes for selective offline caching" />
                            <div class="offline-selected-actions">
                                <button id="btn-set-offline-select-all" type="button" class="btn btn-tonal btn-sm">Select all</button>
                                <button id="btn-set-offline-clear-all" type="button" class="btn btn-tonal btn-sm">Clear all</button>
                            </div>
                        </div>
                        <div class="offline-selected-meta">
                            <span id="set-offline-selected-count" class="muted small">0 selected</span>
                        </div>
                        <div id="set-offline-selected-list" class="offline-selected-list" role="group" aria-label="Custom selected notes for offline caching"></div>
                    </div>
                    <div class="setting-row">
                        <label class="checkbox-row">
                            <input id="set-offline-outbox" type="checkbox" />
                            <span>Allow encrypted offline note editing (syncs when reconnected)</span>
                        </label>
                        <p class="settings-hint">Queues new and edited text notes in an encrypted local outbox while offline. Conflicts are resolved with a colored line diff on Connect &amp; Sync.</p>
                    </div>
                    <div id="set-offline-status" class="settings-status-row" role="status" aria-live="polite" hidden></div>
                    <div id="set-trust-status" class="settings-status-row"></div>
                    <div class="settings-btn-row">
                        <button id="btn-trust-sync" type="button" class="btn btn-tonal"></button>
                        <button id="btn-forget-device" type="button" class="btn btn-danger" hidden>Forget this device</button>
                    </div>

                    <div id="set-device-console" class="settings-subbox device-console-box">
                        <div class="device-console-header">
                            <div class="field-label device-console-title">Trusted Devices Admin Console</div>
                            <span id="set-admin-status-badge" class="device-console-badge" hidden></span>
                        </div>
                        <div id="set-device-console-locked" class="device-console-locked" hidden>
                            <p id="set-device-console-locked-msg" class="settings-hint"></p>
                            <div class="settings-btn-row">
                                <button id="btn-admin-escape-hatch" type="button" class="btn btn-tonal">Lost your Admin PC? Unlock with Recovery Code / Override Key</button>
                            </div>
                        </div>
                        <div id="set-device-console-body" class="device-console-body" hidden>
                            <p id="set-device-console-hint" class="settings-hint"></p>
                            <div class="settings-btn-row device-console-admin-actions">
                                <button id="btn-set-admin-console" type="button" class="btn btn-tonal" hidden>Lock Admin Console to this PC</button>
                                <button id="btn-remove-admin-console" type="button" class="btn btn-tonal" hidden>Remove this PC as Admin</button>
                            </div>
                            <div id="set-trusted-devices-list" class="device-console-list" role="list" aria-label="Trusted offline devices"></div>
                            <div class="settings-btn-row device-console-danger-row">
                                <button id="btn-revoke-devices" type="button" class="btn btn-danger" hidden>Lost Phone? Revoke All Trusted Devices</button>
                            </div>
                            <div id="set-lost-phone-links" class="device-console-links">
                                <div class="device-console-links-title">Emergency Google Account Links:</div>
                                <ul class="device-console-links-list">
                                    <li><a href="https://myaccount.google.com/device-activity" target="_blank" rel="noopener noreferrer">Sign out lost phone from Google</a></li>
                                    <li><a href="https://myaccount.google.com/connections" target="_blank" rel="noopener noreferrer">Revoke Google OAuth access</a></li>
                                    <li><a href="https://www.google.com/android/find" target="_blank" rel="noopener noreferrer">Android Find My Device remote wipe</a></li>
                                </ul>
                            </div>
                        </div>
                    </div>
                </div>

                <div id="set-totp-section" class="settings-section">
                    <h2 class="settings-section-title">Two-Factor Auth (TOTP)</h2>
                    <div id="set-totp-status" class="settings-status-row"></div>
                    <p class="totp-caveat">Protects app unlock with a 6-digit authenticator code (works offline). Recovery codes can disable TOTP if you lose your authenticator.</p>
                    <div class="settings-btn-row">
                        <button id="btn-totp-enable" type="button" class="btn btn-tonal">Enable 2FA (TOTP)</button>
                        <button id="btn-totp-disable" type="button" class="btn btn-danger" hidden>Disable 2FA (TOTP)</button>
                    </div>
                </div>

                <div id="set-webauthn-section" class="settings-section">
                    <h2 class="settings-section-title">Unlock Method</h2>
                    <div id="webauthn-status" class="settings-status-row"></div>
                    <div id="unlock-method-group" class="unlock-method-group" role="radiogroup" aria-label="Unlock Method">
                        <button id="unlock-opt-master" type="button" class="unlock-method-option is-selected"
                                data-unlock-mode="master_only" role="radio" aria-checked="true">
                            <span class="unlock-method-radio" aria-hidden="true"></span>
                            <span class="unlock-method-body">
                                <span class="unlock-method-title">Master Password Only</span>
                                <span class="unlock-method-desc">Always unlock with your Master Password. Disables biometric / passkey unlock on this browser.</span>
                            </span>
                        </button>
                        <button id="unlock-opt-biometrics" type="button" class="unlock-method-option is-disabled"
                                data-unlock-mode="unlock" role="radio" aria-checked="false" disabled>
                            <span class="unlock-method-radio" aria-hidden="true"></span>
                            <span class="unlock-method-body">
                                <span class="unlock-method-title">Biometrics Only</span>
                                <span class="unlock-method-desc">Unlock exclusively with Passkey / Fingerprint / Windows Hello online and offline. Automatically falls back to Master Password Only if passkey PRF fails or the cloud vault key rotates.</span>
                            </span>
                        </button>
                        <button id="unlock-opt-both" type="button" class="unlock-method-option is-disabled"
                                data-unlock-mode="2fa" role="radio" aria-checked="false" disabled>
                            <span class="unlock-method-radio" aria-hidden="true"></span>
                            <span class="unlock-method-body">
                                <span class="unlock-method-title">Master Password + Biometrics</span>
                                <span class="unlock-method-desc">Requires your Master Password AND Passkey / Fingerprint on every unlock.</span>
                            </span>
                        </button>
                    </div>
                    <p id="webauthn-unlock-hint" class="settings-hint" hidden></p>
                </div>

                <div id="set-passkeys-section" class="settings-section">
                    <h2 class="settings-section-title">Synced Passkeys</h2>
                    <p class="settings-hint">View and delete synced Android 14+ passkeys stored end-to-end encrypted in <code>Config/passkeys.json</code>. Private keys are never displayed or cached locally.</p>
                    <div class="settings-btn-row">
                        <button id="btn-settings-passkeys" type="button" class="btn btn-tonal">&#x1F511; Manage Passkeys</button>
                    </div>
                </div>

                <div id="set-account-security-section" class="settings-section">
                    <h2 class="settings-section-title">Account &amp; Lost-Phone Security</h2>
                    <p class="settings-hint">Change your master password at any time, print an emergency paper recovery sheet, or configure brute-force lockout protection.</p>
                    <div class="settings-btn-row">
                        <button id="btn-switch-vault" type="button" class="btn btn-tonal">Switch Vault / Add Another Google Account</button>
                        <button id="btn-change-master-pwd" type="button" class="btn btn-tonal">Change Master Password</button>
                        <button id="btn-paper-recovery-sheet" type="button" class="btn btn-tonal">Emergency Recovery Sheet</button>
                    </div>

                    <div class="setting-row settings-subrow">
                        <label class="field-label" for="set-max-failed-attempts">Brute-Force Lockout Threshold</label>
                        <p class="settings-hint">Lock the vault (and wipe local offline data) after this many consecutive failed Master Password attempts.</p>
                        <select id="set-max-failed-attempts" class="text-input">
                            <option value="3">3 attempts</option>
                            <option value="5">5 attempts (default)</option>
                            <option value="10">10 attempts</option>
                        </select>
                    </div>

                    <div id="set-override-key-box" class="settings-subbox">
                        <div class="field-label">Local Override Key</div>
                        <div id="override-key-status" class="settings-status-row"></div>
                        <p class="settings-hint">A 32-character offline key (or .key file) that clears brute-force lockouts without consuming Recovery Codes. It never contains your Master Password or vault key.</p>
                        <div class="settings-btn-row">
                            <button id="btn-override-generate" type="button" class="btn btn-tonal">Generate Override Key</button>
                            <button id="btn-override-remove" type="button" class="btn btn-danger" hidden>Remove Override Key</button>
                        </div>
                        <label class="checkbox-row settings-subcheck">
                            <input id="set-require-override-new-device" type="checkbox" disabled />
                            <span>Require Override Key once on untrusted / new browsers</span>
                        </label>
                    </div>

                    <div id="set-duress-box" class="settings-subbox">
                        <div class="field-label">Panic / Duress Password (This Device)</div>
                        <div id="duress-status" class="settings-status-row"></div>
                        <p class="settings-hint">Entering this password on unlock silently wipes local offline notes and passkeys on this device without touching Google Drive.</p>
                        <div class="settings-btn-row">
                            <button id="btn-duress-set" type="button" class="btn btn-tonal" disabled>Set Panic / Duress Password</button>
                            <button id="btn-duress-remove" type="button" class="btn btn-danger" hidden>Remove Panic Password</button>
                        </div>
                    </div>
                </div>

                <div id="set-backup-import-section" class="settings-section">
                    <h2 class="settings-section-title">Encrypted Backup &amp; CSV Import</h2>
                    <p class="settings-hint">Download or restore a full encrypted vault backup (.enotesmgr-backup.json), or import passwords from Chrome, Bitwarden, 1Password, or KeePass CSVs locally in RAM.</p>
                    <div class="settings-btn-row">
                        <button id="btn-backup-export" type="button" class="btn btn-tonal">Download Full Encrypted Backup</button>
                        <button id="btn-backup-restore" type="button" class="btn btn-tonal">Restore Encrypted Backup</button>
                        <button id="btn-csv-import" type="button" class="btn btn-tonal">Import Passwords from CSV</button>
                        <button id="btn-settings-emergency-binder" type="button" class="btn btn-tonal">Emergency Family Binder (.html)</button>
                    </div>
                    <input id="backup-restore-input" type="file" accept=".json,.enotesmgr-backup.json" hidden />
                    <input id="csv-import-input" type="file" accept=".csv,text/csv" hidden />

                    <div id="set-local-backup-box" class="settings-subbox local-backup-box">
                        <div class="field-label">Local Encrypted Folder Backup (PC)</div>
                        <p class="settings-hint">Save encrypted <code>.enotesmgr-backup.json</code> snapshots directly to a local folder or USB drive with periodic reminders. Only the folder reference and schedule are stored locally (zero vault secrets).</p>
                        <div id="local-backup-status" class="settings-status-row" role="status" aria-live="polite"></div>
                        <div class="setting-row settings-subrow">
                            <label class="field-label" for="set-local-backup-interval">Backup Reminder Interval</label>
                            <select id="set-local-backup-interval" class="text-input">
                                <option value="7">Every 7 days</option>
                                <option value="14">Every 14 days</option>
                                <option value="30">Every 30 days (default)</option>
                                <option value="90">Every 90 days</option>
                                <option value="0">Reminders off</option>
                            </select>
                        </div>
                        <div class="settings-btn-row">
                            <button id="btn-pick-backup-folder" type="button" class="btn btn-tonal">Choose Backup Folder</button>
                            <button id="btn-run-local-backup-now" type="button" class="btn btn-primary btn-sm" disabled>Backup Now to Folder</button>
                            <button id="btn-clear-backup-folder" type="button" class="btn btn-danger btn-sm" hidden>Forget Folder</button>
                        </div>
                    </div>
                </div>

                <div id="set-companion-section" class="settings-section"></div>

                <div id="set-hygiene-section" class="settings-section">
                    <h2 class="settings-section-title">Vault Hygiene Summary</h2>
                    <div class="hygiene-list">
                        <div class="settings-status-row hygiene-row">
                            <span class="hygiene-label">Recovery Codes:</span>
                            <span id="hygiene-recovery" class="hygiene-value"></span>
                        </div>
                        <div class="settings-status-row hygiene-row">
                            <span class="hygiene-label">Two-Factor Auth (TOTP):</span>
                            <span id="hygiene-totp" class="hygiene-value"></span>
                        </div>
                        <div class="settings-status-row hygiene-row">
                            <span class="hygiene-label">Trusted Device Cache:</span>
                            <span id="hygiene-offline" class="hygiene-value"></span>
                        </div>
                        <div class="settings-status-row hygiene-row">
                            <span class="hygiene-label">Active Security Timers:</span>
                            <span id="hygiene-timers" class="hygiene-value"></span>
                        </div>
                    </div>
                    <div class="settings-btn-row audit-btn-row">
                        <button id="btn-audit-passwords" type="button" class="btn btn-tonal">Audit Passwords (Local)</button>
                        <button id="btn-audit-hibp" type="button" class="btn btn-tonal">Check Breaches (HIBP)</button>
                        <button id="btn-audit-duplicates" type="button" class="btn btn-secondary">Find Duplicate Notes</button>
                        <button id="btn-batch-convert-logins" type="button" class="btn btn-secondary">Scan &amp; Convert Login Notes</button>
                        <button id="btn-settings-storage-analyzer" type="button" class="btn btn-tonal">Vault Storage &amp; Media Compressor</button>
                    </div>
                    <div id="audit-results" class="audit-results" hidden></div>
                    <div id="set-dup-audit-results" class="dup-audit-results" hidden></div>
                    <div id="set-batch-convert-status" class="batch-convert-status" role="status" aria-live="polite" hidden></div>
                </div>

                <div id="set-error" class="inline-error"></div>
            </section>

            <div class="button-row settings-actions">
                <button id="set-cancel" class="btn btn-tonal">Cancel</button>
                <button id="set-save" class="btn btn-filled">Save</button>
            </div>
        </div>`;

    buildCompanionSection(container.querySelector("#set-companion-section"));

    const refs = {
        scrollEl: container.querySelector(".settings-scroll"),
        syncStatusPill: container.querySelector("#settings-sync-status-pill"),
        offlineNotice: container.querySelector("#set-offline-notice"),
        offlineNoticeText: container.querySelector("#set-offline-notice-text"),
        connectSyncBtn: container.querySelector("#btn-set-connect-sync"),
        timeoutInput: container.querySelector("#set-timeout"),
        themeSelect: container.querySelector("#set-theme"),
        fontSizeSelect: container.querySelector("#set-font-size"),
        sensitiveRelockSelect: container.querySelector("#set-sensitive-relock"),
        bgLockSelect: container.querySelector("#set-bg-lock"),
        blurWindowCheckbox: container.querySelector("#set-blur-window"),
        stripGalleryExifCheckbox: container.querySelector("#set-strip-gallery-exif"),
        trashDaysSelect: container.querySelector("#set-trash-days"),
        shoulderSurfingDefaultCheckbox: container.querySelector("#set-shoulder-surfing-default"),
        scratchpadNoteSelect: container.querySelector("#set-scratchpad-note"),
        ttlSelect: container.querySelector("#set-offline-ttl"),
        offlineMaxMbSelect: container.querySelector("#set-offline-max-mb"),
        offlineScopeSelect: container.querySelector("#set-offline-scope"),
        offlineSelectedBox: container.querySelector("#set-offline-selected-box"),
        offlineSelectedFilter: container.querySelector("#set-offline-selected-filter"),
        offlineSelectAllBtn: container.querySelector("#btn-set-offline-select-all"),
        offlineClearAllBtn: container.querySelector("#btn-set-offline-clear-all"),
        offlineSelectedCount: container.querySelector("#set-offline-selected-count"),
        offlineSelectedList: container.querySelector("#set-offline-selected-list"),
        offlineStatus: container.querySelector("#set-offline-status"),
        offlineOutboxCheckbox: container.querySelector("#set-offline-outbox"),
        trustStatus: container.querySelector("#set-trust-status"),
        trustSyncBtn: container.querySelector("#btn-trust-sync"),
        forgetBtn: container.querySelector("#btn-forget-device"),
        deviceConsole: container.querySelector("#set-device-console"),
        adminStatusBadge: container.querySelector("#set-admin-status-badge"),
        deviceConsoleLocked: container.querySelector("#set-device-console-locked"),
        deviceConsoleLockedMsg: container.querySelector("#set-device-console-locked-msg"),
        adminEscapeHatchBtn: container.querySelector("#btn-admin-escape-hatch"),
        deviceConsoleBody: container.querySelector("#set-device-console-body"),
        deviceConsoleHint: container.querySelector("#set-device-console-hint"),
        setAdminConsoleBtn: container.querySelector("#btn-set-admin-console"),
        removeAdminConsoleBtn: container.querySelector("#btn-remove-admin-console"),
        trustedDevicesList: container.querySelector("#set-trusted-devices-list"),
        lostPhoneLinks: container.querySelector("#set-lost-phone-links"),
        totpStatus: container.querySelector("#set-totp-status"),
        totpEnableBtn: container.querySelector("#btn-totp-enable"),
        totpDisableBtn: container.querySelector("#btn-totp-disable"),
        webauthnStatus: container.querySelector("#webauthn-status"),
        unlockMethodGroup: container.querySelector("#unlock-method-group"),
        unlockOptMaster: container.querySelector("#unlock-opt-master"),
        unlockOptBiometrics: container.querySelector("#unlock-opt-biometrics"),
        unlockOptBoth: container.querySelector("#unlock-opt-both"),
        webauthnUnlockHint: container.querySelector("#webauthn-unlock-hint"),
        passkeysBtn: container.querySelector("#btn-settings-passkeys"),
        switchVaultBtn: container.querySelector("#btn-switch-vault"),
        changeMasterPwdBtn: container.querySelector("#btn-change-master-pwd"),
        paperRecoverySheetBtn: container.querySelector("#btn-paper-recovery-sheet"),
        revokeDevicesBtn: container.querySelector("#btn-revoke-devices"),
        maxFailedAttemptsSelect: container.querySelector("#set-max-failed-attempts"),
        overrideKeyStatus: container.querySelector("#override-key-status"),
        overrideGenerateBtn: container.querySelector("#btn-override-generate"),
        overrideRemoveBtn: container.querySelector("#btn-override-remove"),
        requireOverrideNewDeviceCheckbox: container.querySelector("#set-require-override-new-device"),
        duressStatus: container.querySelector("#duress-status"),
        duressSetBtn: container.querySelector("#btn-duress-set"),
        duressRemoveBtn: container.querySelector("#btn-duress-remove"),
        backupExportBtn: container.querySelector("#btn-backup-export"),
        backupRestoreBtn: container.querySelector("#btn-backup-restore"),
        backupRestoreInput: container.querySelector("#backup-restore-input"),
        csvImportBtn: container.querySelector("#btn-csv-import"),
        csvImportInput: container.querySelector("#csv-import-input"),
        emergencyBinderBtn: container.querySelector("#btn-settings-emergency-binder"),
        localBackupBox: container.querySelector("#set-local-backup-box"),
        localBackupStatus: container.querySelector("#local-backup-status"),
        localBackupIntervalSelect: container.querySelector("#set-local-backup-interval"),
        pickBackupFolderBtn: container.querySelector("#btn-pick-backup-folder"),
        runLocalBackupNowBtn: container.querySelector("#btn-run-local-backup-now"),
        clearBackupFolderBtn: container.querySelector("#btn-clear-backup-folder"),
        emailAliasBaseInput: container.querySelector("#set-email-alias-base"),
        viewEmailAliasesBtn: container.querySelector("#btn-view-email-aliases"),
        extBridgeStatus: container.querySelector("#set-ext-bridge-status"),
        extBridgeEnabledCheckbox: container.querySelector("#set-ext-bridge-enabled"),
        hygieneRecovery: container.querySelector("#hygiene-recovery"),
        hygieneTotp: container.querySelector("#hygiene-totp"),
        hygieneOffline: container.querySelector("#hygiene-offline"),
        hygieneTimers: container.querySelector("#hygiene-timers"),
        auditPasswordsBtn: container.querySelector("#btn-audit-passwords"),
        auditHibpBtn: container.querySelector("#btn-audit-hibp"),
        auditDuplicatesBtn: container.querySelector("#btn-audit-duplicates"),
        batchConvertLoginsBtn: container.querySelector("#btn-batch-convert-logins"),
        storageAnalyzerBtn: container.querySelector("#btn-settings-storage-analyzer"),
        auditResults: container.querySelector("#audit-results"),
        dupAuditResults: container.querySelector("#set-dup-audit-results"),
        batchConvertStatus: container.querySelector("#set-batch-convert-status"),
        saveBtn: container.querySelector("#set-save"),
        cancelBtn: container.querySelector("#set-cancel"),
        err: container.querySelector("#set-error"),
    };

    let generation = ++loadGeneration;
    const wave5State = { hasOverrideKey: false };
    const consoleState = { loading: state.mode !== "offline" };
    const unlockMethodState = {
        mode: "master_only",
        busy: false,
        trustedForCurrent: false,
        supported: isWebAuthnSupported(),
    };
    const selectiveState = {
        selectedIds: new Set(),
        entries: Array.isArray(state.entries) ? state.entries.slice() : [],
        loadedRemote: false,
    };

    const getActiveSelectableEntries = () => {
        const source = Array.isArray(state.entries) && state.entries.length > 0
            ? state.entries
            : selectiveState.entries;
        const trashedObj =
            state.settingsJson &&
            state.settingsJson.trashed_notes &&
            typeof state.settingsJson.trashed_notes === "object"
                ? state.settingsJson.trashed_notes
                : null;
        const seen = new Set();
        const out = [];
        for (const item of Array.isArray(source) ? source : []) {
            if (!item || typeof item.id !== "string" || !item.id || seen.has(item.id)) continue;
            if (trashedObj && Object.prototype.hasOwnProperty.call(trashedObj, item.id)) continue;
            seen.add(item.id);
            out.push({
                id: item.id,
                name: typeof item.name === "string" ? item.name : "Untitled",
                meta: item.meta || item.appProperties || null,
            });
        }
        out.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));
        return out;
    };

    const ensureSelectableEntriesLoaded = async () => {
        const curGen = generation;
        if (Array.isArray(state.entries) && state.entries.length > 0) {
            selectiveState.entries = state.entries.slice();
            return;
        }
        if (state.mode === "offline") {
            if (vaultSupported && filePassword()) {
                try {
                    const manifest = await readDecryptedManifest(filePassword(), state.activeAccountKey);
                    if (curGen !== loadGeneration) return;
                    if (manifest && Array.isArray(manifest.entries)) {
                        selectiveState.entries = manifest.entries.map((f) => ({
                            id: f.id,
                            name: f.name,
                            meta: f.appProperties || null,
                        }));
                    }
                } catch (_) {}
            }
            return;
        }
        if (!selectiveState.loadedRemote && !Array.isArray(state.entries) && state.folders && state.folders.entries) {
            selectiveState.loadedRemote = true;
            try {
                const files = await listChildren(state.folders.entries);
                if (curGen !== loadGeneration) return;
                const mapped = files.map((f) => ({ id: f.id, name: f.name, meta: f.appProperties || null }));
                state.entries = mapped.slice();
                selectiveState.entries = mapped;
            } catch (_) {
                selectiveState.loadedRemote = false;
            }
        }
    };

    const updateSelectiveCount = () => {
        if (!refs.offlineSelectedCount) return;
        const count = selectiveState.selectedIds.size;
        refs.offlineSelectedCount.textContent = `${count} selected`;
    };

    const getVisibleFilteredSelectableEntries = () => {
        const all = getActiveSelectableEntries();
        const q = (refs.offlineSelectedFilter ? refs.offlineSelectedFilter.value : "").trim().toLowerCase();
        return q ? all.filter((e) => e.name.toLowerCase().includes(q)) : all;
    };

    const renderSelectivePicker = () => {
        if (!refs.offlineSelectedBox || !refs.offlineSelectedList) return;
        const isSelectedScope = refs.offlineScopeSelect.value === "selected";
        refs.offlineSelectedBox.hidden = !isSelectedScope;
        updateSelectiveCount();
        if (!isSelectedScope) return;

        const all = getActiveSelectableEntries();
        const visible = getVisibleFilteredSelectableEntries();
        refs.offlineSelectedList.textContent = "";

        if (all.length === 0) {
            const empty = document.createElement("div");
            empty.className = "muted small offline-selected-empty";
            empty.textContent = "No notes in your vault yet.";
            refs.offlineSelectedList.appendChild(empty);
            return;
        }
        if (visible.length === 0) {
            const empty = document.createElement("div");
            empty.className = "muted small offline-selected-empty";
            empty.textContent = "No matching notes.";
            refs.offlineSelectedList.appendChild(empty);
            return;
        }

        const disabled = state.mode === "offline";
        for (const entry of visible) {
            const label = document.createElement("label");
            label.className = "checkbox-row offline-selected-item";

            const cb = document.createElement("input");
            cb.type = "checkbox";
            cb.className = "offline-selected-cb";
            cb.value = entry.id;
            cb.dataset.noteId = entry.id;
            cb.checked = selectiveState.selectedIds.has(entry.id);
            cb.disabled = disabled;
            cb.addEventListener("change", () => {
                if (cb.checked) selectiveState.selectedIds.add(entry.id);
                else selectiveState.selectedIds.delete(entry.id);
                updateSelectiveCount();
            });

            const nameSpan = document.createElement("span");
            nameSpan.className = "offline-selected-name";
            const isSens = Boolean(entry.meta && entry.meta.Sensitive === "yes");
            nameSpan.textContent = isSens ? `${entry.name} \u{1F512}` : entry.name;

            label.append(cb, nameSpan);
            refs.offlineSelectedList.appendChild(label);
        }
    };

    const renderScratchpadSelect = (selectedOverride = null) => {
        if (!refs.scratchpadNoteSelect) return;
        const targetId = typeof selectedOverride === "string"
            ? selectedOverride.trim()
            : (typeof state.settingsJson?.scratchpad_note_id === "string"
                ? state.settingsJson.scratchpad_note_id.trim()
                : "");
        const eligible = getActiveSelectableEntries().filter((entry) => {
            const meta = entry.meta || {};
            if (meta.Sensitive === "yes") return false;
            if (meta.FileType && meta.FileType !== "richtext") return false;
            return true;
        });
        refs.scratchpadNoteSelect.textContent = "";
        const autoOpt = document.createElement("option");
        autoOpt.value = "";
        autoOpt.textContent = 'Auto ("Scratchpad" note)';
        refs.scratchpadNoteSelect.appendChild(autoOpt);
        let foundSelected = false;
        for (const entry of eligible) {
            const opt = document.createElement("option");
            opt.value = entry.id;
            opt.textContent = entry.name;
            if (targetId && entry.id === targetId) foundSelected = true;
            refs.scratchpadNoteSelect.appendChild(opt);
        }
        refs.scratchpadNoteSelect.value = foundSelected ? targetId : "";
    };

    const refreshHygieneUi = async ({ fetchRecovery = false, trustedForCurrent = null, accountKey = null } = {}) => {
        if (generation !== loadGeneration || !refs.hygieneTotp.isConnected) return;
        const totpEnabled = Boolean(state.settingsJson && state.settingsJson.totp && state.settingsJson.totp.enabled);
        refs.hygieneTotp.textContent = totpEnabled ? "Enabled" : "Not enabled";
        refs.hygieneTimers.textContent = formatTimersSummary(state.settingsJson);

        if (state.mode === "offline") {
            refs.hygieneRecovery.textContent = "Available online";
        } else if (fetchRecovery && state.folders.recovery) {
            if (!refs.hygieneRecovery.textContent || refs.hygieneRecovery.textContent === "Available online") {
                refs.hygieneRecovery.textContent = "Checking...";
            }
            listChildren(state.folders.recovery)
                .then((files) => {
                    if (generation !== loadGeneration || !refs.hygieneRecovery.isConnected) return;
                    const count = files.filter((f) => f.name !== ONE_RECOVERY_LEFT_MARKER).length;
                    refs.hygieneRecovery.textContent = `${count} remaining`;
                })
                .catch(() => {
                    if (generation !== loadGeneration || !refs.hygieneRecovery.isConnected) return;
                    refs.hygieneRecovery.textContent = "Unavailable";
                });
        }

        if (!vaultSupported) {
            refs.hygieneOffline.textContent = "Unsupported in this browser";
            return;
        }
        try {
            const targetKey = accountKey || state.activeAccountKey;
            const stats = await getCachedVaultStats(targetKey);
            if (generation !== loadGeneration || !refs.hygieneOffline.isConnected) return;
            const isTrustedThisAccount = trustedForCurrent !== null
                ? Boolean(trustedForCurrent)
                : Boolean(state.trustedDevice || stats.trusted);
            if (isTrustedThisAccount) {
                const limitLabel = stats.maxFileMb === 0 ? "No limit" : `${stats.maxFileMb} MB limit`;
                const scope = resolveOfflineCacheScope(state.settingsJson);
                const scopeSuffix = scope === "pinned"
                    ? ", pinned only"
                    : scope === "selected"
                        ? ", custom selection"
                        : "";
                refs.hygieneOffline.textContent =
                    `Trusted · ${stats.cachedEntryCount} cached note${stats.cachedEntryCount === 1 ? "" : "s"} (${formatBytes(stats.totalBytes)}, ${limitLabel}${scopeSuffix})`;
            } else {
                refs.hygieneOffline.textContent = "Not trusted (0 cached notes)";
            }
        } catch (_) {
            if (generation === loadGeneration && refs.hygieneOffline.isConnected) {
                refs.hygieneOffline.textContent = "Unavailable";
            }
        }
    };

    const refreshTotpUi = () => {
        const enabled = Boolean(state.settingsJson && state.settingsJson.totp && state.settingsJson.totp.enabled);
        refs.totpStatus.textContent = enabled ? "Status: Enabled" : "Status: Not enabled";
        refs.totpEnableBtn.hidden = enabled;
        refs.totpDisableBtn.hidden = !enabled;
        if (state.mode === "offline") {
            refs.totpEnableBtn.disabled = true;
            refs.totpDisableBtn.disabled = true;
        } else {
            refs.totpEnableBtn.disabled = false;
            refs.totpDisableBtn.disabled = false;
        }
        refs.hygieneTotp.textContent = enabled ? "Enabled" : "Not enabled";
    };

    const applyUnlockMethodUi = ({ mode, supported, trustedForCurrent, busy }) => {
        const canUseBiometrics = Boolean(trustedForCurrent) && supported;
        const effectiveMode = supported && (mode === "unlock" || mode === "2fa") ? mode : "master_only";
        unlockMethodState.mode = effectiveMode;
        unlockMethodState.trustedForCurrent = Boolean(trustedForCurrent);
        unlockMethodState.supported = Boolean(supported);

        if (!supported) {
            refs.webauthnStatus.textContent = "Not supported in this browser";
        } else if (effectiveMode === "unlock") {
            refs.webauthnStatus.textContent = "Active: Biometrics Only";
        } else if (effectiveMode === "2fa") {
            refs.webauthnStatus.textContent = "Active: Master Password + Biometrics";
        } else {
            refs.webauthnStatus.textContent = "Active: Master Password Only";
        }

        const options = [
            [refs.unlockOptMaster, "master_only"],
            [refs.unlockOptBiometrics, "unlock"],
            [refs.unlockOptBoth, "2fa"],
        ];
        const trustTooltip =
            supported && !trustedForCurrent
                ? "Trust this device first to enable Biometrics Only or Master Password + Biometrics"
                : "";
        for (const [btn, optMode] of options) {
            if (!btn) continue;
            const selected = effectiveMode === optMode;
            const isBioOption = optMode !== "master_only";
            const disabled = Boolean(busy) || (isBioOption && !canUseBiometrics);
            btn.setAttribute("aria-checked", String(selected));
            btn.classList.toggle("is-selected", selected);
            btn.disabled = disabled;
            btn.classList.toggle("is-disabled", disabled);
            btn.title = isBioOption ? trustTooltip : "";
        }

        if (refs.webauthnUnlockHint) {
            if (!supported) {
                refs.webauthnUnlockHint.textContent =
                    "WebAuthn Passkey PRF is not supported in this browser. Your vault will unlock with Master Password Only.";
                refs.webauthnUnlockHint.hidden = false;
            } else if (!trustedForCurrent) {
                refs.webauthnUnlockHint.textContent =
                    'Enable "Trust this device" above first to use Biometrics Only or Master Password + Biometrics on this browser.';
                refs.webauthnUnlockHint.hidden = false;
            } else {
                refs.webauthnUnlockHint.textContent = "";
                refs.webauthnUnlockHint.hidden = true;
            }
        }
    };

    const refreshWebAuthnUi = async (trustedForCurrent = Boolean(state.trustedDevice), acctKey = state.activeAccountKey) => {
        if (generation !== loadGeneration || !refs.webauthnStatus.isConnected) return;
        const supported = isWebAuthnSupported();
        if (!supported) {
            applyUnlockMethodUi({
                mode: "master_only",
                supported: false,
                trustedForCurrent: Boolean(trustedForCurrent),
                busy: unlockMethodState.busy,
            });
            return;
        }
        let record = null;
        if (trustedForCurrent && vaultSupported) {
            try {
                record = await loadWebAuthnKeyRecord(acctKey);
            } catch (_) {
                record = null;
            }
        }
        if (generation !== loadGeneration || !refs.webauthnStatus.isConnected) return;

        const activeMode =
            record && record.mode === "2fa"
                ? "2fa"
                : record && record.mode === "unlock"
                    ? "unlock"
                    : "master_only";
        applyUnlockMethodUi({
            mode: activeMode,
            supported: true,
            trustedForCurrent: Boolean(trustedForCurrent),
            busy: unlockMethodState.busy,
        });
    };

    const refreshOverrideKeyUi = async ({ fetchDrive = true } = {}) => {
        if (generation !== loadGeneration || !refs.overrideKeyStatus.isConnected) return;
        if (state.mode === "offline") {
            wave5State.hasOverrideKey = false;
            refs.overrideKeyStatus.textContent = "Status: Available online";
            refs.overrideGenerateBtn.textContent = "Generate Override Key";
            refs.overrideGenerateBtn.disabled = true;
            refs.overrideRemoveBtn.hidden = true;
            refs.requireOverrideNewDeviceCheckbox.disabled = true;
            refs.requireOverrideNewDeviceCheckbox.checked = Boolean(
                state.settingsJson && state.settingsJson.require_override_on_new_device === true
            );
            return;
        }
        if (fetchDrive && state.folders && state.folders.config) {
            try {
                const found = await findChild(state.folders.config, OVERRIDE_FILE_NAME);
                if (generation !== loadGeneration || !refs.overrideKeyStatus.isConnected) return;
                wave5State.hasOverrideKey = Boolean(found);
            } catch (_) {
                if (generation !== loadGeneration || !refs.overrideKeyStatus.isConnected) return;
            }
        }
        const configured = Boolean(wave5State.hasOverrideKey);
        refs.overrideKeyStatus.textContent = configured ? "Status: Configured" : "Status: Not configured";
        refs.overrideGenerateBtn.textContent = configured ? "Rotate Override Key" : "Generate Override Key";
        refs.overrideGenerateBtn.disabled = false;
        refs.overrideRemoveBtn.hidden = !configured;
        refs.overrideRemoveBtn.disabled = !configured;
        refs.requireOverrideNewDeviceCheckbox.disabled = !configured;
        if (!configured) {
            refs.requireOverrideNewDeviceCheckbox.checked = false;
        } else {
            refs.requireOverrideNewDeviceCheckbox.checked = Boolean(
                state.settingsJson && state.settingsJson.require_override_on_new_device === true
            );
        }
    };

    const refreshDuressUi = async (trustedForCurrent = Boolean(state.trustedDevice), acctKey = state.activeAccountKey) => {
        if (generation !== loadGeneration || !refs.duressStatus.isConnected) return;
        if (!vaultSupported) {
            refs.duressStatus.textContent = "Unsupported in this browser";
            refs.duressSetBtn.disabled = true;
            refs.duressRemoveBtn.hidden = true;
            return;
        }
        let existingCipher = null;
        if (trustedForCurrent) {
            try {
                existingCipher = await loadDuressCipher(acctKey);
            } catch (_) {
                existingCipher = null;
            }
        }
        if (generation !== loadGeneration || !refs.duressStatus.isConnected) return;
        const hasDuress = Boolean(existingCipher);
        refs.duressStatus.textContent = hasDuress ? "Status: Set on this device" : "Status: Not set";
        refs.duressSetBtn.textContent = hasDuress ? "Change Panic / Duress Password" : "Set Panic / Duress Password";
        refs.duressSetBtn.disabled = !trustedForCurrent;
        refs.duressSetBtn.title = !trustedForCurrent
            ? "Trust this device first to set a Panic / Duress Password"
            : "";
        refs.duressRemoveBtn.hidden = !hasDuress;
        refs.duressRemoveBtn.disabled = !hasDuress;
    };

    const refreshDeviceConsoleUi = async (meta = null) => {
        if (generation !== loadGeneration || !refs.deviceConsole || !refs.deviceConsole.isConnected) return;
        const browserDeviceId = vaultSupported ? await getOrCreateBrowserDeviceId().catch(() => null) : null;
        if (generation !== loadGeneration || !refs.deviceConsole.isConnected) return;

        const isMobile = isMobilePlatform(globalThis);
        const isOffline = state.mode === "offline";
        const disableOnline = isOffline || Boolean(consoleState.loading);

        const access = canAccessAdminConsole({
            settingsJson: state.settingsJson,
            browserDeviceId,
            trustedDeviceId: meta?.deviceId || null,
            isMobileClient: isMobile,
            escapeHatchVerified: adminEscapeHatchVerified,
        });

        refs.adminStatusBadge.classList.remove("is-admin", "is-escape", "is-unconfigured", "is-locked");

        if (!access.allowed) {
            // Fail-closed: strictly hide and clear all sensitive device info and revoke buttons.
            refs.deviceConsoleBody.hidden = true;
            refs.trustedDevicesList.replaceChildren();
            refs.revokeDevicesBtn.hidden = true;
            refs.revokeDevicesBtn.disabled = true;
            refs.setAdminConsoleBtn.hidden = true;
            refs.setAdminConsoleBtn.disabled = true;
            refs.removeAdminConsoleBtn.hidden = true;
            refs.removeAdminConsoleBtn.disabled = true;

            refs.deviceConsoleLocked.hidden = false;
            refs.adminStatusBadge.hidden = false;
            refs.adminStatusBadge.classList.add("is-locked");
            refs.adminStatusBadge.textContent = "Restricted to Admin PC";
            refs.deviceConsoleLockedMsg.textContent =
                access.mode === "mobile_blocked_unconfigured"
                    ? "The Trusted Devices Admin Console is restricted to your desktop PC. Open eNotesMgr Settings on your PC to manage or lock Admin access, or unlock temporarily below in an emergency."
                    : "The Trusted Devices Admin Console is restricted to your designated Admin PC. Use your Admin PC to view or revoke devices, or unlock temporarily below if you lost your Admin PC.";
            refs.adminEscapeHatchBtn.disabled = disableOnline;
            return;
        }

        refs.deviceConsoleLocked.hidden = true;
        refs.deviceConsoleBody.hidden = false;
        refs.adminStatusBadge.hidden = false;

        if (access.mode === "admin") {
            refs.adminStatusBadge.classList.add("is-admin");
            refs.adminStatusBadge.textContent = "Admin Console active on this PC";
            refs.deviceConsoleHint.textContent =
                "Only your designated Admin PC(s) can view this device list or revoke offline vaults.";
        } else if (access.mode === "escape_hatch") {
            refs.adminStatusBadge.classList.add("is-escape");
            refs.adminStatusBadge.textContent = "Escape Hatch unlocked for this session";
            refs.deviceConsoleHint.textContent =
                "Temporarily unlocked for this session. Revoke any lost device below or add this PC as a designated Admin.";
        } else {
            refs.adminStatusBadge.classList.add("is-unconfigured");
            refs.adminStatusBadge.textContent =
                "PC Console Ready — lock to this PC so mobile devices cannot access it";
            refs.deviceConsoleHint.textContent =
                "Lock the Admin Console to this PC so mobile browsers and lost phones cannot view or revoke other trusted devices.";
        }

        refs.setAdminConsoleBtn.hidden = Boolean(access.isDesignatedAdmin);
        refs.setAdminConsoleBtn.textContent =
            access.adminCount > 0 ? "Add this PC as Admin" : "Lock Admin Console to this PC";
        refs.setAdminConsoleBtn.disabled = disableOnline || !browserDeviceId;

        refs.removeAdminConsoleBtn.hidden = !access.isDesignatedAdmin;
        refs.removeAdminConsoleBtn.disabled = disableOnline || !browserDeviceId;

        refs.revokeDevicesBtn.hidden = false;
        refs.revokeDevicesBtn.disabled = disableOnline;

        refs.trustedDevicesList.replaceChildren();
        const devices = listConsoleDevices(state.settingsJson, {
            localTrustedDeviceId: meta?.deviceId || null,
            localBrowserDeviceId: browserDeviceId,
        });

        if (devices.length === 0) {
            const emptyEl = document.createElement("div");
            emptyEl.className = "muted small device-console-empty";
            emptyEl.textContent =
                "No trusted offline devices registered yet. Trust a device to see it here.";
            refs.trustedDevicesList.appendChild(emptyEl);
            return;
        }

        for (const device of devices) {
            const row = document.createElement("div");
            row.className = device.isRevoked
                ? "device-console-row is-revoked"
                : "device-console-row";
            row.setAttribute("role", "listitem");
            row.dataset.deviceId = device.deviceId;

            const infoCol = document.createElement("div");
            infoCol.className = "device-console-info";

            const titleRow = document.createElement("div");
            titleRow.className = "device-console-title-row";

            const nameEl = document.createElement("span");
            nameEl.className = "device-console-name";
            nameEl.textContent = device.label;
            titleRow.appendChild(nameEl);

            const platformPill = document.createElement("span");
            platformPill.className = "device-pill device-pill-platform";
            platformPill.textContent = device.isMobile ? "Mobile" : "Desktop";
            titleRow.appendChild(platformPill);

            if (device.isCurrent) {
                const curPill = document.createElement("span");
                curPill.className = "device-pill device-pill-current";
                curPill.textContent = "This browser";
                titleRow.appendChild(curPill);
            }
            if (device.isAdmin) {
                const adminPill = document.createElement("span");
                adminPill.className = "device-pill device-pill-admin";
                adminPill.textContent = "Admin";
                titleRow.appendChild(adminPill);
            }
            if (device.isRevoked) {
                const revPill = document.createElement("span");
                revPill.className = "device-pill device-pill-revoked";
                revPill.textContent = "Revoked";
                titleRow.appendChild(revPill);
            }

            const metaEl = document.createElement("div");
            metaEl.className = "device-console-meta muted small";
            const metaParts = [];
            if (device.platform) metaParts.push(device.platform);
            if (device.isRevoked && device.revokedAt) {
                const revStamp = formatSyncTime(device.revokedAt);
                metaParts.push(revStamp ? `Revoked ${revStamp}` : "Revoked");
            } else if (device.lastSyncAt) {
                const syncStamp = formatSyncTime(device.lastSyncAt);
                metaParts.push(syncStamp ? `Last synced ${syncStamp}` : "Synced");
            } else if (device.trustedAt) {
                const trustStamp = formatSyncTime(device.trustedAt);
                if (trustStamp) metaParts.push(`Trusted ${trustStamp}`);
            }
            metaEl.textContent = metaParts.join(" · ");

            infoCol.append(titleRow, metaEl);

            const actionsCol = document.createElement("div");
            actionsCol.className = "device-console-row-actions";

            if (!device.isRevoked) {
                const renameBtn = document.createElement("button");
                renameBtn.type = "button";
                renameBtn.className = "btn btn-tonal btn-sm btn-rename-device";
                renameBtn.textContent = "Rename";
                renameBtn.disabled = disableOnline;
                renameBtn.addEventListener("click", () =>
                    onRenameTrustedDevice(device, refreshOfflineUi)
                );
                actionsCol.appendChild(renameBtn);
            }

            if (!device.isCurrent && !device.isRevoked) {
                const revokeBtn = document.createElement("button");
                revokeBtn.type = "button";
                revokeBtn.className = "btn btn-danger btn-sm btn-revoke-single-device";
                revokeBtn.textContent = "Revoke Device";
                revokeBtn.disabled = disableOnline;
                revokeBtn.addEventListener("click", () =>
                    onRevokeSingleDevice(device, {
                        localMeta: meta,
                        browserDeviceId,
                        refreshOfflineUi,
                        refreshHygieneUi,
                    })
                );
                actionsCol.appendChild(revokeBtn);
            }

            row.append(infoCol, actionsCol);
            refs.trustedDevicesList.appendChild(row);
        }
    };

    const refreshOfflineUi = async () => {
        if (!vaultSupported) {
            refs.trustStatus.textContent = "Offline storage (IndexedDB) is not available in this browser.";
            refs.trustSyncBtn.textContent = "Trust this device & Sync";
            refs.trustSyncBtn.disabled = true;
            refs.forgetBtn.hidden = true;
            await refreshDeviceConsoleUi(null);
            await refreshWebAuthnUi(false, state.activeAccountKey);
            await refreshDuressUi(false, state.activeAccountKey);
            await refreshHygieneUi({ trustedForCurrent: false });
            return;
        }
        let accounts = [];
        let matchedAcct = null;
        let meta = null;
        try {
            accounts = await listTrustedAccounts();
            if (state.userEmail) {
                matchedAcct = accounts.find(
                    (a) => a.accountEmail && a.accountEmail.toLowerCase() === state.userEmail.toLowerCase()
                ) || null;
            }
            if (matchedAcct) {
                meta = await getTrustedDeviceMeta(matchedAcct.accountKey);
            }
        } catch (_) {}
        if (generation !== loadGeneration || !refs.trustStatus.isConnected) return;

        const isSameAccount = Boolean(meta && meta.configCipher);
        const trustedForCurrent = Boolean(state.trustedDevice || isSameAccount);
        const effectiveAcctKey = matchedAcct ? matchedAcct.accountKey : state.activeAccountKey;
        if (isSameAccount) {
            state.activeAccountKey = effectiveAcctKey;
            if (typeof meta.lastSyncAt === "number") {
                state.lastSyncAt = meta.lastSyncAt;
            }
        }

        if (trustedForCurrent) {
            const stamp = formatSyncTime(state.lastSyncAt ?? (meta && meta.lastSyncAt));
            refs.trustStatus.textContent = stamp
                ? `Trusted on this device — last synced ${stamp}`
                : "Trusted on this device";
            refs.trustSyncBtn.textContent = "Sync Now";
        } else if (accounts.length > 0) {
            refs.trustStatus.textContent = `Not trusted for this account (${accounts.length} other trusted account${accounts.length === 1 ? "" : "s"} saved on this browser).`;
            refs.trustSyncBtn.textContent = "Trust this device & Sync";
        } else {
            refs.trustStatus.textContent = "Not trusted on this device";
            refs.trustSyncBtn.textContent = "Trust this device & Sync";
        }

        refs.forgetBtn.hidden = !trustedForCurrent;
        refs.forgetBtn.disabled = false;
        refs.trustSyncBtn.disabled = state.mode === "offline" || !vaultSupported;
        syncAndroidDownloadOfflineUi(container);
        await refreshDeviceConsoleUi(meta);
        await refreshWebAuthnUi(trustedForCurrent, effectiveAcctKey);
        await refreshDuressUi(trustedForCurrent, effectiveAcctKey);
        await refreshHygieneUi({ trustedForCurrent, accountKey: effectiveAcctKey });
    };

    let manualReconnectingInSettings = false;

    const unlockOnlineSettingsInPlace = async (upgradePayload = null) => {
        if (generation !== loadGeneration || !refs.scrollEl || !refs.scrollEl.isConnected) return;
        const savedScrollTop = refs.scrollEl.scrollTop;

        if (upgradePayload && Array.isArray(upgradePayload.entries)) {
            const mapped = upgradePayload.entries.map((f) => ({
                id: f.id,
                name: f.name,
                meta: f.appProperties || null,
                modifiedTime: f.modifiedTime || null,
            }));
            state.entries = mapped.slice();
            selectiveState.entries = mapped;
            selectiveState.loadedRemote = true;
        }

        if (refs.offlineNotice) {
            refs.offlineNotice.hidden = state.mode !== "offline";
        }
        if (consoleState) consoleState.loading = false;

        await refreshOfflineUi();
        if (generation !== loadGeneration || !refs.scrollEl.isConnected) return;

        if (state.mode === "online") {
            const onlineControls = getOnlineSettingControls(refs);
            const offlineManaged = new Set([
                refs.trustSyncBtn,
                refs.revokeDevicesBtn,
                refs.setAdminConsoleBtn,
                refs.removeAdminConsoleBtn,
                refs.adminEscapeHatchBtn,
            ]);
            for (const c of onlineControls) {
                if (c && !offlineManaged.has(c)) c.disabled = false;
            }
            const hasOverride = Boolean(wave5State && wave5State.hasOverrideKey);
            if (refs.requireOverrideNewDeviceCheckbox) {
                refs.requireOverrideNewDeviceCheckbox.disabled = !hasOverride;
            }
            if (refs.overrideRemoveBtn) {
                refs.overrideRemoveBtn.disabled = !hasOverride;
            }
            refreshTotpUi();
            renderSelectivePicker();
            renderScratchpadSelect(
                refs.scratchpadNoteSelect ? refs.scratchpadNoteSelect.value : undefined
            );
            await refreshOverrideKeyUi({ fetchDrive: true });
            refreshHygieneUi({ fetchRecovery: true });
        }

        if (refs.scrollEl && refs.scrollEl.isConnected) {
            refs.scrollEl.scrollTop = savedScrollTop;
        }
    };

    const renderSettingsSyncPill = (pill) => {
        const el = refs.syncStatusPill;
        if (!el || !el.isConnected) return;
        if (!pill || pill.kind === "hidden") {
            el.hidden = true;
            el.textContent = "";
            el.removeAttribute("data-state");
            el.className = "sync-status-pill";
            return;
        }
        // In cold offline mode without an in-RAM token, #set-offline-notice already provides the banner.
        if (state.mode === "offline" && !state.accessToken && (pill.kind === "offline" || pill.kind === "needs-action")) {
            el.hidden = true;
            el.textContent = "";
            el.removeAttribute("data-state");
            el.className = "sync-status-pill";
            return;
        }

        el.textContent = "";
        el.dataset.state = pill.kind;
        el.className = `sync-status-pill is-${pill.kind}`;

        if (pill.kind === "offline") {
            const dot = document.createElement("span");
            dot.className = "sync-pill-dot";
            dot.setAttribute("aria-hidden", "true");
            const text = document.createElement("span");
            text.className = "sync-pill-text";
            text.textContent = "Offline";
            el.append(dot, text);
        } else if (pill.kind === "connecting") {
            const spinner = document.createElement("span");
            spinner.className = "sync-pill-spinner";
            spinner.setAttribute("aria-hidden", "true");
            const text = document.createElement("span");
            text.className = "sync-pill-text";
            text.textContent = pill.message || "Connecting & syncing\u2026";
            el.append(spinner, text);
        } else if (pill.kind === "connected") {
            const check = document.createElement("span");
            check.className = "sync-pill-check";
            check.setAttribute("aria-hidden", "true");
            check.textContent = "\u2713";
            const text = document.createElement("span");
            text.className = "sync-pill-text";
            const rawMsg = pill.message || "Connected & synced";
            text.textContent = rawMsg.startsWith("\u2713") ? rawMsg.slice(1).trim() : rawMsg;
            el.append(check, text);
        } else if (pill.kind === "needs-action") {
            const text = document.createElement("span");
            text.className = "sync-pill-text";
            text.textContent = pill.message || "Tap to reconnect";
            const btn = document.createElement("button");
            btn.id = "btn-settings-pill-reconnect";
            btn.type = "button";
            btn.className = "sync-pill-action-btn";
            btn.textContent = pill.reason === "retries_exhausted" ? "Tap to retry" : "Tap to reconnect";
            btn.addEventListener("click", async () => {
                if (state.mode === "offline") {
                    await onSettingsConnectAndSync();
                    return;
                }
                if (pill.reason === "retries_exhausted" && state.accessToken) {
                    settingsAutoSyncController?.onNetworkOnline({ pendingCount: state.pendingOutboxCount });
                    return;
                }
                let token = null;
                try {
                    suspendSessionTimer();
                    try {
                        token = await requestAccessTokenWithHint(state.userEmail || "");
                    } finally {
                        resumeSessionTimer();
                    }
                } catch (_) {
                    return;
                }
                if (!token) return;
                try {
                    const info = await getUserInfoWithToken(token);
                    const email = (info && info.emailAddress) || "";
                    if (!email || !state.userEmail || email.toLowerCase() !== state.userEmail.toLowerCase()) {
                        await showAlert(
                            `Signed-in Google account (${email || "unknown"}) does not match ${state.userEmail || "this vault"}.`,
                            "Account mismatch"
                        );
                        return;
                    }
                    state.accessToken = token;
                } catch (_) {
                    return;
                }
                settingsAutoSyncController?.onNetworkOnline({ pendingCount: state.pendingOutboxCount });
            });
            el.append(text, btn);
        }
        el.hidden = false;
    };

    const onSettingsConnectAndSync = async () => {
        if (state.mode !== "offline" || !refs.connectSyncBtn || refs.connectSyncBtn.disabled) return;
        const savedScrollTop = refs.scrollEl ? refs.scrollEl.scrollTop : 0;
        refs.err.textContent = "";
        refs.connectSyncBtn.disabled = true;
        refs.connectSyncBtn.textContent = "Connecting...";
        manualReconnectingInSettings = true;

        try {
            const res = await reconnectOfflineSession({
                onFlushOutbox: ({ accountKey, filePassword: fp }) =>
                    flushOfflineOutboxBeforeSync({ fp, acctKey: accountKey, openId: null, openName: "" }),
                suppressPartialAlert: false,
            });
            if (!refs.scrollEl || !refs.scrollEl.isConnected) return;

            if (!res || !res.ok) {
                refs.connectSyncBtn.disabled = false;
                refs.connectSyncBtn.textContent = "Connect & Sync Google";
                if (res && (res.reason === "master_password_cancelled" || res.reason === "totp_cancelled")) {
                    if (refs.offlineNoticeText) {
                        refs.offlineNoticeText.textContent =
                            "Verification cancelled. Connect & Sync Google to change synced settings.";
                    }
                }
                refs.scrollEl.scrollTop = savedScrollTop;
                return;
            }

            if (Array.isArray(res.entries)) {
                const mapped = res.entries.map((f) => ({
                    id: f.id,
                    name: f.name,
                    meta: f.appProperties || null,
                    modifiedTime: f.modifiedTime || null,
                }));
                state.entries = mapped.slice();
                selectiveState.entries = mapped;
                selectiveState.loadedRemote = true;
            }

            if (refs.offlineNotice) refs.offlineNotice.hidden = true;
            refs.connectSyncBtn.disabled = false;
            refs.connectSyncBtn.textContent = "Connect & Sync Google";
            if (refs.offlineNoticeText) {
                refs.offlineNoticeText.textContent = "Connect & Sync Google to change synced settings.";
            }

            generation = ++loadGeneration;
            await loadSettings(
                refs,
                generation,
                refreshTotpUi,
                refreshOfflineUi,
                refreshHygieneUi,
                refreshOverrideKeyUi,
                wave5State,
                consoleState,
                selectiveState,
                ensureSelectableEntriesLoaded,
                renderSelectivePicker,
                renderScratchpadSelect
            );
            if (!refs.scrollEl || !refs.scrollEl.isConnected) return;

            if (lastDuplicateAuditState && refs.dupAuditResults && !refs.dupAuditResults.hidden) {
                renderDuplicateAuditResults(refs, lastDuplicateAuditState, {
                    selectiveState,
                    renderSelectivePicker,
                    renderScratchpadSelect,
                });
            }

            refs.scrollEl.scrollTop = savedScrollTop;
            requestAnimationFrame(() => {
                if (refs.scrollEl && refs.scrollEl.isConnected) {
                    refs.scrollEl.scrollTop = savedScrollTop;
                }
            });
            await flashStatus("Connected & synced with Google Drive", 1300);
        } catch (err) {
            console.error("Reconnect from Settings failed", err);
            if (refs.connectSyncBtn && refs.connectSyncBtn.isConnected) {
                refs.connectSyncBtn.disabled = false;
                refs.connectSyncBtn.textContent = "Connect & Sync Google";
            }
            if (refs.scrollEl && refs.scrollEl.isConnected) {
                refs.scrollEl.scrollTop = savedScrollTop;
            }
        } finally {
            manualReconnectingInSettings = false;
        }
    };

    // Populate fields immediately and, when online, refresh from Drive.
    loadSettings(
        refs,
        generation,
        refreshTotpUi,
        refreshOfflineUi,
        refreshHygieneUi,
        refreshOverrideKeyUi,
        wave5State,
        consoleState,
        selectiveState,
        ensureSelectableEntriesLoaded,
        renderSelectivePicker,
        renderScratchpadSelect
    );

    refs.connectSyncBtn.addEventListener("click", onSettingsConnectAndSync);
    refs.offlineScopeSelect.addEventListener("change", async () => {
        const isSelected = refs.offlineScopeSelect.value === "selected";
        refs.offlineSelectedBox.hidden = !isSelected;
        if (isSelected) {
            await ensureSelectableEntriesLoaded();
        }
        renderSelectivePicker();
    });
    refs.offlineSelectedFilter.addEventListener("input", renderSelectivePicker);
    refs.offlineSelectAllBtn.addEventListener("click", () => {
        if (state.mode === "offline") return;
        for (const entry of getVisibleFilteredSelectableEntries()) {
            selectiveState.selectedIds.add(entry.id);
        }
        renderSelectivePicker();
    });
    refs.offlineClearAllBtn.addEventListener("click", () => {
        if (state.mode === "offline") return;
        const q = refs.offlineSelectedFilter.value.trim();
        if (!q) {
            selectiveState.selectedIds.clear();
        } else {
            for (const entry of getVisibleFilteredSelectableEntries()) {
                selectiveState.selectedIds.delete(entry.id);
            }
        }
        renderSelectivePicker();
    });

    refs.cancelBtn.addEventListener("click", () => navigate("main"));
    refs.saveBtn.addEventListener("click", () => onSave(refs, wave5State, selectiveState));
    refs.trustSyncBtn.addEventListener("click", () => onTrustOrSync(refs, refreshOfflineUi));
    refs.forgetBtn.addEventListener("click", () => onForgetDevice(refreshOfflineUi));
    refs.setAdminConsoleBtn.addEventListener("click", () => onSetAdminConsole(refreshOfflineUi));
    refs.removeAdminConsoleBtn.addEventListener("click", () => onRemoveAdminConsole(refreshOfflineUi));
    refs.adminEscapeHatchBtn.addEventListener("click", () => openAdminEscapeHatchModal(refreshOfflineUi));
    refs.totpEnableBtn.addEventListener("click", () => onEnableTotp(refreshTotpUi, refreshOfflineUi));
    refs.totpDisableBtn.addEventListener("click", () => onDisableTotp(refreshTotpUi, refreshOfflineUi));
    refs.unlockOptMaster.addEventListener("click", () =>
        onSelectUnlockMethod("master_only", unlockMethodState, applyUnlockMethodUi, refreshOfflineUi)
    );
    refs.unlockOptBiometrics.addEventListener("click", () =>
        onSelectUnlockMethod("unlock", unlockMethodState, applyUnlockMethodUi, refreshOfflineUi)
    );
    refs.unlockOptBoth.addEventListener("click", () =>
        onSelectUnlockMethod("2fa", unlockMethodState, applyUnlockMethodUi, refreshOfflineUi)
    );
    if (refs.unlockMethodGroup) {
        refs.unlockMethodGroup.addEventListener("keydown", (e) => {
            if (e.key !== "ArrowDown" && e.key !== "ArrowUp" && e.key !== "ArrowRight" && e.key !== "ArrowLeft") {
                return;
            }
            const opts = [refs.unlockOptMaster, refs.unlockOptBiometrics, refs.unlockOptBoth].filter(
                (el) => el && !el.disabled
            );
            if (opts.length < 2) return;
            const curIdx = opts.indexOf(document.activeElement);
            if (curIdx === -1) return;
            e.preventDefault();
            const delta = e.key === "ArrowDown" || e.key === "ArrowRight" ? 1 : -1;
            const next = opts[(curIdx + delta + opts.length) % opts.length];
            if (next) next.focus();
        });
    }
    refs.switchVaultBtn.addEventListener("click", () => openVaultSwitcherModal());
    refs.changeMasterPwdBtn.addEventListener("click", () => onChangeMasterPassword(refreshOfflineUi, refreshHygieneUi));
    refs.paperRecoverySheetBtn.addEventListener("click", () => openRecoverySheetModal());
    refs.revokeDevicesBtn.addEventListener("click", () => onRevokeAllDevices(refreshOfflineUi, refreshHygieneUi));
    refs.overrideGenerateBtn.addEventListener("click", () =>
        onGenerateOverrideKey(wave5State, refreshOverrideKeyUi)
    );
    refs.overrideRemoveBtn.addEventListener("click", () =>
        onRemoveOverrideKey(wave5State, refreshOverrideKeyUi, refreshOfflineUi)
    );
    refs.duressSetBtn.addEventListener("click", () => onSetDuressPassword(refreshOfflineUi));
    refs.duressRemoveBtn.addEventListener("click", () => onRemoveDuressPassword(refreshOfflineUi));
    refs.backupExportBtn.addEventListener("click", () => onBackupExport(refs));
    refs.backupRestoreBtn.addEventListener("click", () => {
        if (state.mode === "offline") return;
        openSettingsFilePicker(refs.backupRestoreInput);
    });
    refs.backupRestoreInput.addEventListener("change", (e) => onBackupRestoreFile(e, refreshOfflineUi));
    refs.csvImportBtn.addEventListener("click", () => {
        if (state.mode === "offline") return;
        openSettingsFilePicker(refs.csvImportInput);
    });
    refs.csvImportInput.addEventListener("change", (e) => onCsvImportFile(e, refreshOfflineUi));
    refs.auditPasswordsBtn.addEventListener("click", () => onRunLocalPasswordAudit(refs));
    refs.auditHibpBtn.addEventListener("click", () => onRunHibpBreachCheck(refs));
    refs.auditDuplicatesBtn.addEventListener("click", () =>
        onRunDuplicateAudit(refs, { selectiveState, renderSelectivePicker, renderScratchpadSelect })
    );
    if (refs.batchConvertLoginsBtn) {
        refs.batchConvertLoginsBtn.addEventListener("click", () =>
            onRunBatchLoginConvert(refs, { selectiveState, renderSelectivePicker, renderScratchpadSelect })
        );
    }
    if (refs.storageAnalyzerBtn) {
        refs.storageAnalyzerBtn.addEventListener("click", () => openStorageAnalyzerModal());
    }
    if (refs.emergencyBinderBtn) {
        refs.emergencyBinderBtn.addEventListener("click", () => openEmergencyBinderModal());
    }

    const refreshLocalBackupUi = async () => {
        if (!refs.localBackupStatus || !refs.localBackupStatus.isConnected) return;
        const supported = isFileSystemAccessSupported(window);
        if (!supported) {
            refs.localBackupStatus.textContent =
                "Local folder auto-backup requires a desktop browser with File System Access API (Chrome / Edge). Use manual Download above on this browser.";
            if (refs.pickBackupFolderBtn) refs.pickBackupFolderBtn.disabled = true;
            if (refs.localBackupIntervalSelect) refs.localBackupIntervalSelect.disabled = true;
            if (refs.runLocalBackupNowBtn) refs.runLocalBackupNowBtn.disabled = true;
            if (refs.clearBackupFolderBtn) refs.clearBackupFolderBtn.hidden = true;
            return;
        }
        const cfg = await loadLocalBackupConfig();
        if (generation !== loadGeneration || !refs.localBackupStatus.isConnected) return;
        if (refs.localBackupIntervalSelect) {
            refs.localBackupIntervalSelect.disabled = false;
            refs.localBackupIntervalSelect.value = String(cfg.intervalDays);
        }
        if (refs.pickBackupFolderBtn) refs.pickBackupFolderBtn.disabled = false;
        const hasFolder = Boolean(cfg.handle);
        if (hasFolder) {
            const stamp = cfg.lastBackupAt ? formatSyncTime(cfg.lastBackupAt) : "Never backed up yet";
            refs.localBackupStatus.textContent = `Folder: ${cfg.folderName || "Selected Folder"} · Last backup: ${stamp}`;
            if (refs.runLocalBackupNowBtn) refs.runLocalBackupNowBtn.disabled = state.mode === "offline";
            if (refs.clearBackupFolderBtn) refs.clearBackupFolderBtn.hidden = false;
        } else {
            refs.localBackupStatus.textContent = "No local backup folder selected.";
            if (refs.runLocalBackupNowBtn) refs.runLocalBackupNowBtn.disabled = true;
            if (refs.clearBackupFolderBtn) refs.clearBackupFolderBtn.hidden = true;
        }
    };
    void refreshLocalBackupUi();

    if (refs.pickBackupFolderBtn) {
        refs.pickBackupFolderBtn.addEventListener("click", async () => {
            try {
                suspendSessionTimer();
                let picked;
                try {
                    picked = await pickLocalBackupDirectory(window);
                } finally {
                    resumeSessionTimer();
                }
                const prev = await loadLocalBackupConfig();
                const intervalDays = refs.localBackupIntervalSelect
                    ? parseInt(refs.localBackupIntervalSelect.value, 10)
                    : prev.intervalDays;
                await saveLocalBackupConfig({
                    handle: picked.handle,
                    folderName: picked.folderName,
                    intervalDays: Number.isInteger(intervalDays) ? intervalDays : DEFAULT_LOCAL_BACKUP_INTERVAL_DAYS,
                    lastBackupAt: prev.lastBackupAt,
                });
                await refreshLocalBackupUi();
                await flashStatus(`Backup folder set: ${picked.folderName}`, 1400);
            } catch (err) {
                if (err && err.name === "AbortError") return;
                await showAlert(
                    (err && err.message) || "Could not select a local backup folder.",
                    "Local Folder Backup"
                );
            }
        });
    }

    if (refs.localBackupIntervalSelect) {
        refs.localBackupIntervalSelect.addEventListener("change", async () => {
            const intervalDays = parseInt(refs.localBackupIntervalSelect.value, 10);
            const prev = await loadLocalBackupConfig();
            await saveLocalBackupConfig({
                ...prev,
                intervalDays: Number.isInteger(intervalDays) ? intervalDays : DEFAULT_LOCAL_BACKUP_INTERVAL_DAYS,
            });
            await refreshLocalBackupUi();
        });
    }

    if (refs.runLocalBackupNowBtn) {
        refs.runLocalBackupNowBtn.addEventListener("click", async () => {
            if (state.mode === "offline") return;
            refs.runLocalBackupNowBtn.disabled = true;
            try {
                const cfg = await loadLocalBackupConfig();
                if (!cfg.handle) {
                    await showAlert("Choose a local backup folder first.", "Local Folder Backup");
                    return;
                }
                const bundle = await withStatus("Writing encrypted backup to folder...", async () => {
                    const built = await buildEncryptedVaultBackupBundle();
                    await writeEncryptedBackupToFolder(cfg.handle, built.filename, built.payload);
                    return built;
                });
                await saveLocalBackupConfig({
                    ...cfg,
                    lastBackupAt: Date.now(),
                });
                await refreshLocalBackupUi();
                await flashStatus(
                    `Saved ${bundle.filename} (${bundle.entryCount} notes) to ${cfg.folderName || "folder"}`,
                    1800
                );
            } catch (err) {
                console.error("Local folder backup failed", err);
                await showAlert(
                    (err && err.message) || "Could not write the encrypted backup to the selected folder.",
                    "Local Folder Backup Failed"
                );
            } finally {
                if (refs.runLocalBackupNowBtn && refs.runLocalBackupNowBtn.isConnected) {
                    await refreshLocalBackupUi();
                }
            }
        });
    }

    if (refs.clearBackupFolderBtn) {
        refs.clearBackupFolderBtn.addEventListener("click", async () => {
            await clearLocalBackupConfig();
            await refreshLocalBackupUi();
            await flashStatus("Local backup folder forgotten", 1200);
        });
    }

    if (refs.viewEmailAliasesBtn) {
        refs.viewEmailAliasesBtn.addEventListener("click", () => {
            void openEmailAliasesModal();
        });
    }

    if (refs.passkeysBtn) {
        refs.passkeysBtn.addEventListener("click", () => {
            void openPasskeysModal();
        });
    }

    bridgeDetectedHandler = () => {
        if (refs.extBridgeStatus && refs.extBridgeStatus.isConnected) {
            refs.extBridgeStatus.textContent = "Connected";
            refs.extBridgeStatus.classList.add("is-connected");
        }
    };
    window.addEventListener("enotesmgr:bridge-detected", bridgeDetectedHandler);

    // Live auto-sync & online-upgrade awareness while Settings is open.
    settingsAutoSyncController = createAutoSyncController({
        isOnlineFn: () => (typeof navigator !== "undefined" ? navigator.onLine !== false : true),
        canRunSilentFn: () => Boolean(state.accessToken && filePassword()),
        runSilentSyncFn: async () => {
            const res = await silentSyncOnlineSession({
                accountKey: state.activeAccountKey,
                expectedEmail: state.userEmail,
            });
            if (res && res.ok) {
                await unlockOnlineSettingsInPlace(res);
            }
            return res;
        },
        onStateChange: (pill) => renderSettingsSyncPill(pill),
    });

    settingsOnlineUpgradeUnsub = onOnlineUpgrade((payload) => {
        if (generation !== loadGeneration || !refs.scrollEl || !refs.scrollEl.isConnected) return;
        if (manualReconnectingInSettings) {
            settingsAutoSyncController?.notifyManualConnected("Connected & synced");
            return;
        }
        if (payload && payload.source === "silent") {
            // Silent sync already ran unlockOnlineSettingsInPlace & triggers connected state if started here;
            // if triggered externally, still unlock controls and flash the connected pill.
            const curKind = settingsAutoSyncController?.getState()?.kind;
            if (curKind !== "connecting" && curKind !== "connected") {
                void unlockOnlineSettingsInPlace(payload);
                settingsAutoSyncController?.notifyManualConnected("Connected & synced");
            }
            return;
        }
        void unlockOnlineSettingsInPlace(payload);
        settingsAutoSyncController?.notifyManualConnected("Connected & synced");
    });

    settingsOfflineHandler = () => {
        syncAndroidDownloadOfflineUi(container);
        settingsAutoSyncController?.onNetworkOffline({ pendingCount: state.pendingOutboxCount });
    };
    settingsOnlineHandler = () => {
        syncAndroidDownloadOfflineUi(container);
        settingsAutoSyncController?.onNetworkOnline({ pendingCount: state.pendingOutboxCount });
    };
    window.addEventListener("offline", settingsOfflineHandler);
    window.addEventListener("online", settingsOnlineHandler);
    if (typeof navigator !== "undefined" && navigator.onLine === false && state.accessToken) {
        settingsAutoSyncController.onNetworkOffline({ pendingCount: state.pendingOutboxCount });
    }

    // Escape dismisses the settings page, same as pressing Cancel (unless a modal is open).
    escHandler = (e) => {
        if (e.key === "Escape" && !hasOpenOverlay()) navigate("main");
    };
    document.addEventListener("keydown", escHandler);
}

export function teardown() {
    loadGeneration++; // a refresh from Drive still under way belongs to a page that is gone
    adminEscapeHatchVerified = false;
    lastAuditCandidates = [];
    lastDuplicateAuditState = null;
    if (settingsOnlineUpgradeUnsub) {
        try { settingsOnlineUpgradeUnsub(); } catch (_) {}
        settingsOnlineUpgradeUnsub = null;
    }
    if (settingsOnlineHandler) {
        window.removeEventListener("online", settingsOnlineHandler);
        settingsOnlineHandler = null;
    }
    if (settingsOfflineHandler) {
        window.removeEventListener("offline", settingsOfflineHandler);
        settingsOfflineHandler = null;
    }
    if (settingsAutoSyncController) {
        settingsAutoSyncController.destroy();
        settingsAutoSyncController = null;
    }
    if (activeAdminEscapeClose) {
        try { activeAdminEscapeClose(); } catch (_) {}
        activeAdminEscapeClose = null;
    }
    if (activeDupDiffClose) {
        try { activeDupDiffClose(); } catch (_) {}
        activeDupDiffClose = null;
    }
    if (activeBatchConvertClose) {
        try { activeBatchConvertClose(); } catch (_) {}
        activeBatchConvertClose = null;
    }
    if (bridgeDetectedHandler) {
        window.removeEventListener("enotesmgr:bridge-detected", bridgeDetectedHandler);
        bridgeDetectedHandler = null;
    }
    if (escHandler) {
        document.removeEventListener("keydown", escHandler);
        escHandler = null;
    }
}

function populateFieldsFromSettings(refs, settingsObj, selectiveState) {
    const cur = settingsObj || {};
    refs.timeoutInput.value = cur.session_timeout_seconds || DEFAULT_SETTINGS.session_timeout_seconds;
    refs.themeSelect.value = cur.app_theme || DEFAULT_SETTINGS.app_theme;

    const fontSize = FONT_SIZE_OPTIONS.includes(cur.note_font_size) ? cur.note_font_size : "Normal";
    refs.fontSizeSelect.value = fontSize;

    const relockSec =
        typeof cur.sensitive_relock_seconds === "number" &&
        SENSITIVE_RELOCK_OPTIONS.includes(cur.sensitive_relock_seconds)
            ? cur.sensitive_relock_seconds
            : DEFAULT_SENSITIVE_RELOCK_SECONDS;
    refs.sensitiveRelockSelect.value = String(relockSec);

    const bgLockVal =
        typeof cur.background_lock_seconds === "number" &&
        BG_LOCK_OPTIONS.includes(cur.background_lock_seconds)
            ? String(cur.background_lock_seconds)
            : "";
    refs.bgLockSelect.value = bgLockVal;

    refs.blurWindowCheckbox.checked = cur.blur_on_window_blur === true;
    refs.stripGalleryExifCheckbox.checked = cur.strip_gallery_exif === true;

    const trashDays = resolveTrashDays(cur);
    refs.trashDaysSelect.value = TRASH_DAYS_OPTIONS.includes(trashDays)
        ? String(trashDays)
        : String(DEFAULT_TRASH_DAYS);
    refs.shoulderSurfingDefaultCheckbox.checked = cur.shoulder_surfing_default === true;

    const ttl = resolveTtlDays(cur);
    refs.ttlSelect.value = TTL_OPTIONS.includes(ttl) ? String(ttl) : String(DEFAULT_OFFLINE_TTL_DAYS);

    const maxMb = resolveMaxOfflineFileMb(cur);
    refs.offlineMaxMbSelect.value = MAX_MB_OPTIONS.includes(maxMb)
        ? String(maxMb)
        : String(DEFAULT_OFFLINE_MAX_FILE_MB);

    const scope = resolveOfflineCacheScope(cur);
    if (refs.offlineScopeSelect) {
        refs.offlineScopeSelect.value = scope;
    }
    if (selectiveState && selectiveState.selectedIds instanceof Set) {
        selectiveState.selectedIds.clear();
        if (Array.isArray(cur.offline_selected_ids)) {
            for (const id of cur.offline_selected_ids) {
                if (typeof id === "string" && id.trim()) {
                    selectiveState.selectedIds.add(id.trim());
                }
            }
        }
    }
    if (refs.offlineSelectedBox) {
        refs.offlineSelectedBox.hidden = scope !== "selected";
    }

    refs.offlineOutboxCheckbox.checked = cur.offline_edit_outbox === true;
    refs.maxFailedAttemptsSelect.value = String(resolveMaxFailedAttempts(cur));
    refs.requireOverrideNewDeviceCheckbox.checked = cur.require_override_on_new_device === true;
    if (refs.extBridgeEnabledCheckbox) {
        refs.extBridgeEnabledCheckbox.checked = cur.extension_bridge_disabled !== true;
    }
    if (refs.emailAliasBaseInput) {
        refs.emailAliasBaseInput.value =
            typeof cur.email_alias_base === "string" ? cur.email_alias_base : "";
        refs.emailAliasBaseInput.placeholder = state.userEmail || "you@gmail.com";
    }
}

function getOnlineSettingControls(refs) {
    return [
        refs.timeoutInput,
        refs.themeSelect,
        refs.fontSizeSelect,
        refs.sensitiveRelockSelect,
        refs.bgLockSelect,
        refs.blurWindowCheckbox,
        refs.stripGalleryExifCheckbox,
        refs.trashDaysSelect,
        refs.shoulderSurfingDefaultCheckbox,
        refs.scratchpadNoteSelect,
        refs.ttlSelect,
        refs.offlineMaxMbSelect,
        refs.offlineScopeSelect,
        refs.offlineSelectAllBtn,
        refs.offlineClearAllBtn,
        refs.offlineOutboxCheckbox,
        refs.saveBtn,
        refs.trustSyncBtn,
        refs.setAdminConsoleBtn,
        refs.removeAdminConsoleBtn,
        refs.adminEscapeHatchBtn,
        refs.totpEnableBtn,
        refs.totpDisableBtn,
        refs.changeMasterPwdBtn,
        refs.revokeDevicesBtn,
        refs.maxFailedAttemptsSelect,
        refs.overrideGenerateBtn,
        refs.overrideRemoveBtn,
        refs.requireOverrideNewDeviceCheckbox,
        refs.backupExportBtn,
        refs.backupRestoreBtn,
        refs.csvImportBtn,
        refs.emailAliasBaseInput,
        refs.extBridgeEnabledCheckbox,
        refs.auditHibpBtn,
        refs.batchConvertLoginsBtn,
    ];
}

async function loadSettings(
    refs,
    generation,
    refreshTotpUi,
    refreshOfflineUi,
    refreshHygieneUi,
    refreshOverrideKeyUi,
    wave5State,
    consoleState,
    selectiveState,
    ensureSelectableEntriesLoaded,
    renderSelectivePicker,
    renderScratchpadSelect
) {
    if (consoleState) consoleState.loading = state.mode !== "offline";
    populateFieldsFromSettings(refs, state.settingsJson, selectiveState);

    const onlineControls = getOnlineSettingControls(refs);

    // Disable online controls synchronously BEFORE any await (offline stays disabled;
    // online stays disabled until the Drive refresh completes so user changes cannot be
    // silently overwritten by the in-flight load). Cancel / Escape still work.
    for (const c of onlineControls) if (c) c.disabled = true;

    if (typeof renderSelectivePicker === "function") renderSelectivePicker();
    if (typeof renderScratchpadSelect === "function") {
        renderScratchpadSelect(state.settingsJson && state.settingsJson.scratchpad_note_id);
    }
    refreshTotpUi();

    if (typeof ensureSelectableEntriesLoaded === "function") {
        await ensureSelectableEntriesLoaded();
    }
    if (generation !== loadGeneration) return;
    if (typeof renderSelectivePicker === "function") renderSelectivePicker();
    if (typeof renderScratchpadSelect === "function") {
        renderScratchpadSelect(state.settingsJson && state.settingsJson.scratchpad_note_id);
    }

    if (state.mode === "offline") {
        if (consoleState) consoleState.loading = false;
        await refreshOverrideKeyUi({ fetchDrive: false });
        await refreshOfflineUi();
        return;
    }

    // Start non-blocking recovery codes hygiene count in the background.
    refreshHygieneUi({ fetchRecovery: true });
    try {
        const meta = await findChild(state.folders.config, SETTINGS_FILE_NAME);
        if (meta && generation === loadGeneration) {
            const cipher = await withStatus("Loading...", () => downloadText(meta.id));
            if (generation !== loadGeneration) return; // the page was left meanwhile
            const json = JSON.parse(decryptData(cipher, filePassword()));
            state.settingsJson = json;
            populateFieldsFromSettings(refs, json, selectiveState);
            if (typeof ensureSelectableEntriesLoaded === "function") {
                await ensureSelectableEntriesLoaded();
            }
            if (typeof renderSelectivePicker === "function") renderSelectivePicker();
            if (typeof renderScratchpadSelect === "function") {
                renderScratchpadSelect(json && json.scratchpad_note_id);
            }
            refreshTotpUi();
        }
    } catch (e) {
        console.error(e);
    } finally {
        if (generation === loadGeneration) {
            if (consoleState) consoleState.loading = false;
            await refreshOfflineUi();
            if (generation !== loadGeneration) return;
            const offlineManaged = new Set([
                refs.trustSyncBtn,
                refs.revokeDevicesBtn,
                refs.setAdminConsoleBtn,
                refs.removeAdminConsoleBtn,
                refs.adminEscapeHatchBtn,
            ]);
            for (const c of onlineControls) {
                if (c && !offlineManaged.has(c)) c.disabled = false;
            }
            const hasOverride = Boolean(wave5State && wave5State.hasOverrideKey);
            refs.requireOverrideNewDeviceCheckbox.disabled = !hasOverride;
            refs.overrideRemoveBtn.disabled = !hasOverride;
            if (typeof renderSelectivePicker === "function") renderSelectivePicker();
            if (typeof renderScratchpadSelect === "function") {
                renderScratchpadSelect(state.settingsJson && state.settingsJson.scratchpad_note_id);
            }
            await refreshOverrideKeyUi({ fetchDrive: true });
        }
    }
}

async function onSave(refs, wave5State, selectiveState) {
    if (state.mode === "offline") return;
    refs.err.textContent = "";
    const value = parseInt(refs.timeoutInput.value, 10);
    if (!Number.isInteger(value) || value < MIN_TIMEOUT || value > MAX_TIMEOUT) {
        refs.err.textContent = `Session timeout must be a number between ${MIN_TIMEOUT} and ${MAX_TIMEOUT} seconds.`;
        return;
    }
    const theme = refs.themeSelect.value === "Dark" ? "Dark" : "Light";
    const ttl = parseInt(refs.ttlSelect.value, 10);
    const maxMb = parseInt(refs.offlineMaxMbSelect.value, 10);
    const offlineEditOutbox = Boolean(refs.offlineOutboxCheckbox.checked);
    const fontSize = FONT_SIZE_OPTIONS.includes(refs.fontSizeSelect.value) ? refs.fontSizeSelect.value : "Normal";
    const relockSec = parseInt(refs.sensitiveRelockSelect.value, 10);
    const bgLockRaw = refs.bgLockSelect.value;
    const blurOnWindowBlur = Boolean(refs.blurWindowCheckbox.checked);
    const stripGalleryExif = Boolean(refs.stripGalleryExifCheckbox.checked);
    const trashDays = parseInt(refs.trashDaysSelect.value, 10);
    const shoulderSurfingDefault = Boolean(refs.shoulderSurfingDefaultCheckbox.checked);
    const maxFailedAttempts = parseInt(refs.maxFailedAttemptsSelect.value, 10);
    const requireOverrideNewDevice = Boolean(
        refs.requireOverrideNewDeviceCheckbox.checked &&
        (!wave5State || wave5State.hasOverrideKey)
    );
    const extBridgeEnabled = refs.extBridgeEnabledCheckbox
        ? Boolean(refs.extBridgeEnabledCheckbox.checked)
        : true;

    const prevSettings = state.settingsJson || {};
    const prevMaxMb = resolveMaxOfflineFileMb(prevSettings);
    const prevScope = resolveOfflineCacheScope(prevSettings);
    const prevSelectedIds = Array.isArray(prevSettings.offline_selected_ids)
        ? Array.from(
              new Set(prevSettings.offline_selected_ids.filter((x) => typeof x === "string" && x.trim()))
          ).sort()
        : [];

    const nextSettings = {
        ...prevSettings,
        session_timeout_seconds: value,
        app_theme: theme,
    };

    if (ttl === DEFAULT_OFFLINE_TTL_DAYS && prevSettings.offline_cache_ttl_days === undefined) {
        delete nextSettings.offline_cache_ttl_days;
    } else if (Number.isInteger(ttl) && ttl >= 0) {
        nextSettings.offline_cache_ttl_days = ttl;
    }

    if (maxMb === DEFAULT_OFFLINE_MAX_FILE_MB && prevSettings.offline_max_file_mb === undefined) {
        delete nextSettings.offline_max_file_mb;
    } else if (Number.isInteger(maxMb) && maxMb >= 0) {
        nextSettings.offline_max_file_mb = maxMb;
    }

    // Wave 6 (#22): Selective Offline Caching — omit defaults to preserve fresh settings.json parity.
    const rawScope = refs.offlineScopeSelect ? refs.offlineScopeSelect.value : DEFAULT_OFFLINE_CACHE_SCOPE;
    const nextScope = VALID_OFFLINE_CACHE_SCOPES.includes(rawScope) ? rawScope : DEFAULT_OFFLINE_CACHE_SCOPE;
    const trashedObj =
        prevSettings.trashed_notes && typeof prevSettings.trashed_notes === "object"
            ? prevSettings.trashed_notes
            : null;
    const cleanedSelectedIds =
        nextScope === "selected" && selectiveState && selectiveState.selectedIds instanceof Set
            ? Array.from(
                  new Set(
                      Array.from(selectiveState.selectedIds)
                          .map((x) => (typeof x === "string" ? x.trim() : ""))
                          .filter((id) => id && !(trashedObj && Object.prototype.hasOwnProperty.call(trashedObj, id)))
                  )
              )
            : [];

    if (nextScope === DEFAULT_OFFLINE_CACHE_SCOPE) {
        delete nextSettings.offline_cache_scope;
    } else {
        nextSettings.offline_cache_scope = nextScope;
    }

    if (nextScope === "selected" && cleanedSelectedIds.length > 0) {
        nextSettings.offline_selected_ids = cleanedSelectedIds;
    } else {
        delete nextSettings.offline_selected_ids;
    }

    // Wave 6 (#27): preserve non-default note_sort_order, omit when "alpha".
    const sortOrder = resolveNoteSortOrder(nextSettings);
    if (sortOrder === DEFAULT_NOTE_SORT_ORDER) {
        delete nextSettings.note_sort_order;
    } else {
        nextSettings.note_sort_order = sortOrder;
    }

    // Omit offline_edit_outbox when false (default) to preserve default settings.json parity.
    if (offlineEditOutbox) {
        nextSettings.offline_edit_outbox = true;
    } else {
        delete nextSettings.offline_edit_outbox;
    }

    if (fontSize === "Normal" && prevSettings.note_font_size === undefined) {
        delete nextSettings.note_font_size;
    } else {
        nextSettings.note_font_size = fontSize;
    }

    if (relockSec === DEFAULT_SENSITIVE_RELOCK_SECONDS && prevSettings.sensitive_relock_seconds === undefined) {
        delete nextSettings.sensitive_relock_seconds;
    } else if (Number.isInteger(relockSec) && relockSec >= 0) {
        nextSettings.sensitive_relock_seconds = relockSec;
    }

    if (bgLockRaw === "") {
        delete nextSettings.background_lock_seconds;
    } else {
        const bgLockNum = parseInt(bgLockRaw, 10);
        if (Number.isInteger(bgLockNum) && bgLockNum >= 0) {
            nextSettings.background_lock_seconds = bgLockNum;
        }
    }

    if (!blurOnWindowBlur && prevSettings.blur_on_window_blur === undefined) {
        delete nextSettings.blur_on_window_blur;
    } else {
        nextSettings.blur_on_window_blur = blurOnWindowBlur;
    }

    if (stripGalleryExif) {
        nextSettings.strip_gallery_exif = true;
    } else {
        delete nextSettings.strip_gallery_exif;
    }

    // Omit Wave 2 keys when at their default values to preserve fresh settings.json parity.
    if (trashDays === DEFAULT_TRASH_DAYS || !TRASH_DAYS_OPTIONS.includes(trashDays)) {
        delete nextSettings.trash_days;
    } else {
        nextSettings.trash_days = trashDays;
    }

    if (shoulderSurfingDefault) {
        nextSettings.shoulder_surfing_default = true;
    } else {
        delete nextSettings.shoulder_surfing_default;
    }

    // Omit Wave 5 lockout keys when at their defaults (5 / false) to preserve settings.json parity.
    if (
        maxFailedAttempts === DEFAULT_MAX_FAILED_ATTEMPTS ||
        !VALID_LOCKOUT_THRESHOLDS.includes(maxFailedAttempts)
    ) {
        delete nextSettings.max_failed_attempts;
    } else {
        nextSettings.max_failed_attempts = maxFailedAttempts;
    }

    if (requireOverrideNewDevice) {
        nextSettings.require_override_on_new_device = true;
    } else {
        delete nextSettings.require_override_on_new_device;
    }

    // Wave 8: Chrome Companion Bridge Kill Switch — omit key when enabled (default) for 0-byte settings.json parity.
    if (extBridgeEnabled) {
        delete nextSettings.extension_bridge_disabled;
    } else {
        nextSettings.extension_bridge_disabled = true;
    }

    // Wave B (#20): Optional Email +alias base override — omit when blank/default for 0-byte fresh-vault parity.
    const rawAliasBase = refs.emailAliasBaseInput ? refs.emailAliasBaseInput.value.trim() : "";
    if (!rawAliasBase) {
        delete nextSettings.email_alias_base;
    } else {
        const normalizedAliasBase = normalizeAliasBaseEmail(rawAliasBase);
        if (!normalizedAliasBase) {
            refs.err.textContent = "Custom +alias base email must be a valid email address (e.g. you@gmail.com).";
            return;
        }
        nextSettings.email_alias_base = normalizedAliasBase;
    }

    if (
        !nextSettings.note_expiries ||
        typeof nextSettings.note_expiries !== "object" ||
        Object.keys(nextSettings.note_expiries).length === 0
    ) {
        delete nextSettings.note_expiries;
    }
    if (
        !nextSettings.trashed_notes ||
        typeof nextSettings.trashed_notes !== "object" ||
        Object.keys(nextSettings.trashed_notes).length === 0
    ) {
        delete nextSettings.trashed_notes;
    }

    // Wave 7 (#32 & #34): omit scratchpad_note_id when unset/auto and custom_templates when empty.
    const scratchpadId = refs.scratchpadNoteSelect ? refs.scratchpadNoteSelect.value.trim() : "";
    if (scratchpadId && !(trashedObj && Object.prototype.hasOwnProperty.call(trashedObj, scratchpadId))) {
        nextSettings.scratchpad_note_id = scratchpadId;
    } else {
        delete nextSettings.scratchpad_note_id;
    }

    const normTemplates = normalizeCustomTemplates(nextSettings.custom_templates);
    if (normTemplates.length > 0) {
        nextSettings.custom_templates = normTemplates;
    } else {
        delete nextSettings.custom_templates;
    }

    if (
        !nextSettings.trusted_devices ||
        typeof nextSettings.trusted_devices !== "object" ||
        Array.isArray(nextSettings.trusted_devices) ||
        Object.keys(nextSettings.trusted_devices).length === 0
    ) {
        delete nextSettings.trusted_devices;
    }
    if (!Array.isArray(nextSettings.admin_device_ids) || nextSettings.admin_device_ids.length === 0) {
        delete nextSettings.admin_device_ids;
    }

    const nextMaxMb = resolveMaxOfflineFileMb(nextSettings);
    const maxMbChanged = nextMaxMb !== prevMaxMb;
    const nextSelectedSorted = cleanedSelectedIds.slice().sort();
    const scopeChanged =
        nextScope !== prevScope ||
        nextSelectedSorted.length !== prevSelectedIds.length ||
        nextSelectedSorted.some((id, i) => id !== prevSelectedIds[i]);

    try {
        let cipher;
        await withStatus("Saving...", async () => {
            cipher = encryptVerified(JSON.stringify(nextSettings), filePassword());
            await upsertTextFile(SETTINGS_FILE_NAME, cipher, state.folders.config, appMetaProps("settings"));
        });
        // Commit in-memory state ONLY after Drive write succeeds.
        state.settingsJson = nextSettings;
        state.offlineOutboxEnabled = Boolean(nextSettings.offline_edit_outbox);
        if (nextSettings.extension_bridge_disabled === true) {
            notifyVaultLocked();
        }
        applyTheme();
        applyNoteFontSize();
        if (state.trustedDevice && isLocalVaultSupported()) {
            const acctKey = state.activeAccountKey;
            if (maxMbChanged || scopeChanged) {
                if (refs.offlineStatus && refs.offlineStatus.isConnected) {
                    refs.offlineStatus.hidden = false;
                    refs.offlineStatus.textContent = "Updating offline cache...";
                }
                try {
                    let resyncResult = null;
                    await withStatus("Syncing offline vault...", async () => {
                        const [cf, entriesList] = await Promise.all([
                            findChild(state.folders.config, CONFIG_FILE_NAME),
                            listChildrenForSync(state.folders.entries),
                        ]);
                        if (!cf) throw new Error("Missing config.json in Google Drive");
                        const configCipher = await downloadText(cf.id);
                        resyncResult = await syncVaultFromDrive({
                            accountKey: acctKey,
                            filePassword: filePassword(),
                            configCipher,
                            settingsCipher: cipher,
                            settingsJson: nextSettings,
                            accountEmail: state.userEmail,
                            username: state.username,
                            fullName: state.fullName,
                            entriesList,
                            downloadFn: (id, item) =>
                                downloadText(id, {
                                    sizeBytes: item?.sizeBytes,
                                    onRateLimit: item?.onRateLimit,
                                }),
                            onProgress: ({ done, total }) => {
                                const msg = total > 0
                                    ? `Syncing offline vault (${done}/${total})...`
                                    : "Syncing offline vault...";
                                showStatus(msg);
                                if (refs.offlineStatus && refs.offlineStatus.isConnected) {
                                    refs.offlineStatus.hidden = false;
                                    refs.offlineStatus.textContent = msg;
                                }
                            },
                            totpEnabled: Boolean(nextSettings.totp && nextSettings.totp.enabled),
                        });
                    });
                    state.lastSyncAt = Date.now();
                    if (refs.offlineStatus && refs.offlineStatus.isConnected) {
                        refs.offlineStatus.textContent = "Offline cache updated.";
                    }
                    if (resyncResult && resyncResult.partialFailures > 0) {
                        const failed = resyncResult.partialFailures;
                        const total =
                            resyncResult.manifest && Array.isArray(resyncResult.manifest.entries)
                                ? resyncResult.manifest.entries.length
                                : resyncResult.syncedCount + failed;
                        const noteWord = failed === 1 ? "note" : "notes";
                        const reason = resyncResult.lastFailureReason || "network connection interrupted";
                        await showAlert(
                            `Synced ${resyncResult.syncedCount}/${total} notes offline — ${failed} ${noteWord} could not be downloaded right now (${reason}). Retry Sync Now in Settings to fetch the remaining ${noteWord}.`,
                            "Offline sync partially complete"
                        );
                    }
                } catch (syncErr) {
                    console.error("Failed to resync offline vault after offline cache settings change", syncErr);
                    if (refs.offlineStatus && refs.offlineStatus.isConnected) {
                        refs.offlineStatus.textContent = "Offline cache update deferred — retry Sync Now.";
                    }
                    try {
                        await cacheUpdatedSettings({
                            accountKey: acctKey,
                            filePassword: filePassword(),
                            settingsCipher: cipher,
                            settingsJson: nextSettings,
                        });
                        state.lastSyncAt = Date.now();
                    } catch (cacheErr) {
                        console.error("Failed to update local offline settings cache", cacheErr);
                    }
                }
            } else {
                try {
                    await cacheUpdatedSettings({
                        accountKey: acctKey,
                        filePassword: filePassword(),
                        settingsCipher: cipher,
                        settingsJson: nextSettings,
                    });
                    state.lastSyncAt = Date.now();
                } catch (cacheErr) {
                    console.error("Failed to update local offline settings cache", cacheErr);
                }
            }
        }
        // navigate() re-applies theme & font size from settings json, refreshing the app.
        navigate("main");
    } catch (e) {
        console.error(e);
        await showAlert("Could not save settings.", "Error");
    }
}

// ---- Offline & Trusted Device actions ---------------------------------------

async function resolveCurrentTrustedAccountInfo() {
    let targetAcctKey = state.activeAccountKey;
    let meta = null;
    let isTrusted = Boolean(state.trustedDevice);
    if (isLocalVaultSupported() && state.userEmail) {
        try {
            const accounts = await listTrustedAccounts();
            const match = accounts.find(
                (a) => a.accountEmail && a.accountEmail.toLowerCase() === state.userEmail.toLowerCase()
            );
            if (match) {
                targetAcctKey = match.accountKey;
                meta = await getTrustedDeviceMeta(targetAcctKey);
                isTrusted = Boolean(meta && meta.configCipher);
            }
        } catch (_) {}
    }
    return { accountKey: targetAcctKey, meta, isTrusted };
}

async function verifyMasterPasswordValueAgainstDrive(candidatePwd) {
    if (!candidatePwd || state.mode === "offline" || !state.folders || !state.folders.config) {
        return false;
    }
    const expectedFp = filePassword();
    if (!expectedFp) return false;
    const configFiles = (await listChildren(state.folders.config))
        .filter((f) => f.name === CONFIG_FILE_NAME);
    for (const f of configFiles) {
        try {
            const parsed = JSON.parse(decryptData(await downloadText(f.id), candidatePwd));
            if (parsed && parsed.file_password === expectedFp) return true;
        } catch (_) {}
    }
    return false;
}

async function mutateRemoteSettingsAndCache(mutatorFn, statusText, { skipLocalCache = false } = {}) {
    if (state.mode === "offline" || !state.folders || !state.folders.config || !filePassword()) {
        return { ok: false, reason: "offline_or_unready" };
    }
    const fp = filePassword();
    let result = null;
    await withStatus(statusText, async () => {
        const sf = await findChild(state.folders.config, SETTINGS_FILE_NAME);
        let remoteSettings = state.settingsJson ? { ...state.settingsJson } : { ...DEFAULT_SETTINGS };
        if (sf) {
            const remoteCipher = await downloadText(sf.id);
            let parsed;
            try {
                parsed = JSON.parse(decryptData(remoteCipher, fp));
            } catch (_) {
                throw new Error("SETTINGS_DECRYPT_FAILED");
            }
            if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
                throw new Error("SETTINGS_INVALID");
            }
            remoteSettings = parsed;
        }

        const mutated = mutatorFn(remoteSettings);
        if (mutated && typeof mutated === "object" && mutated.ok === false) {
            result = mutated;
            return;
        }

        const nextSettings =
            mutated && typeof mutated === "object" && "settingsJson" in mutated
                ? mutated.settingsJson
                : mutated;
        const nextCipher = encryptVerified(JSON.stringify(nextSettings), fp);
        await upsertTextFile(
            SETTINGS_FILE_NAME,
            nextCipher,
            state.folders.config,
            appMetaProps("settings")
        );
        state.settingsJson = nextSettings;
        state.settingsCipher = nextCipher;

        if (!skipLocalCache && state.trustedDevice && isLocalVaultSupported()) {
            await cacheUpdatedSettings({
                accountKey: state.activeAccountKey,
                filePassword: fp,
                settingsCipher: nextCipher,
                settingsJson: nextSettings,
            }).catch((cacheErr) => {
                console.error("Failed to update local offline settings cache", cacheErr);
            });
        }

        result = {
            ...(mutated && typeof mutated === "object" && "settingsJson" in mutated ? mutated : {}),
            ok: true,
            settingsJson: nextSettings,
            settingsCipher: nextCipher,
        };
    });
    return result;
}

async function onTrustOrSync(refs, refreshOfflineUi) {
    if (state.mode === "offline" || !isLocalVaultSupported()) return;

    refs.trustSyncBtn.disabled = true;
    refs.hygieneOffline.textContent = "Syncing...";
    try {
        // Multi-account (#20): resolve an isolated per-account slot without replacing other accounts.
        let acctKey;
        try {
            acctKey = await resolveAccountKeyForEmail(state.userEmail);
        } catch (dbErr) {
            if (dbErr && typeof dbErr === "object" && !dbErr.syncStep) {
                dbErr.syncStep = "openDb";
            }
            throw dbErr;
        }

        let syncResult = null;
        let syncedSettings = state.settingsJson || DEFAULT_SETTINGS;
        await withStatus("Syncing offline vault...", async () => {
            let configCipher;
            let settingsCipher;
            let entriesList;
            try {
                const [cf, sf, listedEntries] = await Promise.all([
                    findChild(state.folders.config, CONFIG_FILE_NAME),
                    findChild(state.folders.config, SETTINGS_FILE_NAME),
                    listChildrenForSync(state.folders.entries),
                ]);
                if (!cf) throw new Error("Missing config.json in Google Drive");
                const [dlConfigCipher, dlSettingsCipher] = await Promise.all([
                    downloadText(cf.id),
                    sf ? downloadText(sf.id) : Promise.resolve(null),
                ]);
                configCipher = dlConfigCipher;
                settingsCipher = dlSettingsCipher;
                entriesList = listedEntries;
                if (dlSettingsCipher) {
                    try {
                        const parsed = JSON.parse(decryptData(dlSettingsCipher, filePassword()));
                        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
                            syncedSettings = parsed;
                            state.settingsJson = parsed;
                            state.settingsCipher = dlSettingsCipher;
                        }
                    } catch (_) {}
                }
            } catch (listErr) {
                if (listErr && typeof listErr === "object" && !listErr.syncStep) {
                    listErr.syncStep = "listEntries";
                }
                throw listErr;
            }
            syncResult = await syncVaultFromDrive({
                accountKey: acctKey,
                filePassword: filePassword(),
                configCipher,
                settingsCipher,
                settingsJson: syncedSettings,
                accountEmail: state.userEmail,
                username: state.username,
                fullName: state.fullName,
                entriesList,
                downloadFn: (id, item) =>
                    downloadText(id, {
                        sizeBytes: item?.sizeBytes,
                        onRateLimit: item?.onRateLimit,
                    }),
                onProgress: ({ done, total }) => {
                    if (total > 0) showStatus(`Syncing offline vault (${done}/${total})...`);
                },
                totpEnabled: Boolean(syncedSettings && syncedSettings.totp && syncedSettings.totp.enabled),
            });
        });

        await setActiveAccountKey(acctKey);
        state.activeAccountKey = acctKey;
        state.trustedDevice = true;
        state.lastSyncAt = Date.now();
        state.offlineOutboxEnabled = Boolean(state.settingsJson && state.settingsJson.offline_edit_outbox);
        state.pendingOutboxCount = await countOfflineOutboxOps(acctKey).catch(() => 0);

        if (syncResult && syncResult.deviceId) {
            await registerCurrentTrustedDeviceOnDrive({
                deviceId: syncResult.deviceId,
                label: syncResult.deviceLabel || undefined,
                epoch:
                    typeof state.settingsJson?.device_epoch === "number"
                        ? state.settingsJson.device_epoch
                        : 0,
                accountKey: acctKey,
            }).catch((regErr) => {
                console.error("Failed to register trusted device on Drive", regErr);
            });
        }

        await refreshOfflineUi();
        if (syncResult && syncResult.partialFailures > 0) {
            const failed = syncResult.partialFailures;
            const total =
                syncResult.manifest && Array.isArray(syncResult.manifest.entries)
                    ? syncResult.manifest.entries.length
                    : syncResult.syncedCount + failed;
            const noteWord = failed === 1 ? "note" : "notes";
            const reason = syncResult.lastFailureReason || "network connection interrupted";
            await showAlert(
                `Synced ${syncResult.syncedCount}/${total} notes offline — ${failed} ${noteWord} could not be downloaded right now (${reason}). Retry Sync Now in Settings to fetch the remaining ${noteWord}.`,
                "Offline sync partially complete"
            );
        } else {
            await flashStatus("Offline cache synced");
        }
    } catch (e) {
        console.error("Offline vault sync failed", e);
        await refreshOfflineUi();
        const reason = formatSafeSyncError(e);
        await showAlert(
            `Could not sync offline cache right now (${reason}). Please try again.`,
            "Offline sync failed"
        );
    } finally {
        if (refs.trustSyncBtn.isConnected && state.mode !== "offline" && isLocalVaultSupported()) {
            refs.trustSyncBtn.disabled = false;
        }
    }
}

async function onForgetDevice(refreshOfflineUi) {
    const confirmed = await showConfirm(
        "Remove the encrypted offline vault and trusted-device status from this browser? Your notes in Google Drive are not affected.",
        "Forget this device"
    );
    if (!confirmed) return;

    const acctKey = state.activeAccountKey;
    try {
        await withStatus("Forgetting device...", async () => {
            const ownMeta = isLocalVaultSupported()
                ? await getTrustedDeviceMeta(acctKey).catch(() => null)
                : null;
            const ownDeviceId = ownMeta && ownMeta.deviceId ? ownMeta.deviceId : null;

            await forgetDevice(acctKey);
            state.trustedDevice = false;
            state.lastSyncAt = null;
            state.pendingOutboxCount = 0;

            if (state.mode === "online" && ownDeviceId && state.folders?.config && filePassword()) {
                try {
                    const fp = filePassword();
                    const sf = await findChild(state.folders.config, SETTINGS_FILE_NAME);
                    if (sf) {
                        const remoteCipher = await downloadText(sf.id);
                        const remoteSettings = JSON.parse(decryptData(remoteCipher, fp));
                        const nextSettings = removeOwnDeviceRecord(remoteSettings, ownDeviceId);
                        if (JSON.stringify(nextSettings) !== JSON.stringify(remoteSettings)) {
                            const nextCipher = encryptVerified(JSON.stringify(nextSettings), fp);
                            await upsertTextFile(
                                SETTINGS_FILE_NAME,
                                nextCipher,
                                state.folders.config,
                                appMetaProps("settings")
                            );
                            state.settingsJson = nextSettings;
                            state.settingsCipher = nextCipher;
                        }
                    }
                } catch (regErr) {
                    console.error("Failed to remove device record from Drive settings.json", regErr);
                }
            }
        });
    } catch (e) {
        console.error("Failed to forget device", e);
        await showAlert("Could not clear local offline data. Please try again.", "Error");
        return;
    }

    if (state.mode === "offline") {
        const remaining = await listTrustedAccounts().catch(() => []);
        if (remaining.length > 0) {
            logout();
        } else {
            logout({ forceLogin: true });
        }
        return;
    }
    await refreshOfflineUi();
    await flashStatus("Device forgotten");
}

// ---- Trusted Devices Admin Console actions ----------------------------------

async function verifyAdminConsoleAccessNow() {
    const browserDeviceId = isLocalVaultSupported()
        ? await getOrCreateBrowserDeviceId().catch(() => null)
        : null;
    const localInfo = await resolveCurrentTrustedAccountInfo();
    const access = canAccessAdminConsole({
        settingsJson: state.settingsJson,
        browserDeviceId,
        trustedDeviceId: localInfo.meta?.deviceId || null,
        isMobileClient: isMobilePlatform(globalThis),
        escapeHatchVerified: adminEscapeHatchVerified,
    });
    return { access, browserDeviceId, localInfo };
}

async function onSetAdminConsole(refreshOfflineUi) {
    if (state.mode === "offline") return;
    const { access, browserDeviceId } = await verifyAdminConsoleAccessNow();
    if (!access.allowed) {
        await showAlert(
            "The Trusted Devices Admin Console is restricted to your designated Admin PC.",
            "Access restricted"
        );
        return;
    }
    if (!browserDeviceId) {
        await showAlert(
            "This browser does not support IndexedDB device identification.",
            "Admin Console"
        );
        return;
    }

    const title =
        access.adminCount > 0 ? "Add this PC as Admin" : "Lock Admin Console to this PC";
    const confirmed = await showConfirm(
        "Designate this PC browser as an Admin Console device? Mobile devices and non-admin browsers will not be able to view trusted devices or revoke other devices without a Recovery Code or Local Override Key.",
        title
    );
    if (!confirmed) return;

    const verifiedMaster = await verifyMasterPasswordAgainstDrive(title);
    if (!verifiedMaster) return;

    try {
        await mutateRemoteSettingsAndCache(
            (remoteSettings) => designateAdminDevice(remoteSettings, browserDeviceId),
            "Updating Admin Console..."
        );
        adminEscapeHatchVerified = false;
    } catch (e) {
        console.error("Failed to designate Admin Console device", e);
        await showAlert("Could not update Admin Console settings. Please try again.", "Error");
        return;
    }

    await refreshOfflineUi();
    await flashStatus("Admin Console locked to this PC");
}

async function onRemoveAdminConsole(refreshOfflineUi) {
    if (state.mode === "offline") return;
    const { access, browserDeviceId } = await verifyAdminConsoleAccessNow();
    if (!access.allowed || !access.isDesignatedAdmin || !browserDeviceId) {
        return;
    }

    const msg =
        access.adminCount === 1
            ? "This is your only designated Admin PC. Removing it will allow any desktop browser to access the Admin Console until you lock it to a PC again. Continue?"
            : "Remove this PC browser from your designated Admin Console devices? Your other designated Admin PC(s) will keep Admin Console access.";
    const confirmed = await showConfirm(msg, "Remove this PC as Admin");
    if (!confirmed) return;

    const verifiedMaster = await verifyMasterPasswordAgainstDrive("Remove this PC as Admin");
    if (!verifiedMaster) return;

    try {
        await mutateRemoteSettingsAndCache(
            (remoteSettings) => removeAdminDevice(remoteSettings, browserDeviceId),
            "Updating Admin Console..."
        );
    } catch (e) {
        console.error("Failed to remove Admin Console device", e);
        await showAlert("Could not update Admin Console settings. Please try again.", "Error");
        return;
    }

    await refreshOfflineUi();
    await flashStatus("Removed this PC as Admin");
}

async function onRenameTrustedDevice(device, refreshOfflineUi) {
    if (state.mode === "offline" || !device || !device.deviceId) return;
    const { access } = await verifyAdminConsoleAccessNow();
    if (!access.allowed) return;

    const entered = await showPrompt(
        "Enter a friendly name for this device (up to 48 characters):",
        {
            title: "Rename Device",
            initial: device.label || "",
            placeholder: "e.g. Home Desktop PC",
            selectAll: true,
        }
    );
    if (entered === null) return;

    const cleanLabel = sanitizeDeviceLabel(entered);
    if (!cleanLabel) {
        await showAlert("Please enter a valid device name.", "Rename Device");
        return;
    }

    try {
        const res = await mutateRemoteSettingsAndCache(
            (remoteSettings) => renameTrustedDevice(remoteSettings, device.deviceId, cleanLabel),
            "Renaming device..."
        );
        if (!res || !res.ok) {
            await showAlert(
                res?.reason === "empty_label"
                    ? "Device name cannot be blank."
                    : "Could not rename this device because it is no longer registered.",
                "Rename Device"
            );
            await refreshOfflineUi();
            return;
        }
    } catch (e) {
        console.error("Failed to rename trusted device", e);
        await showAlert("Could not rename this device right now. Please try again.", "Error");
        return;
    }

    await refreshOfflineUi();
    await flashStatus("Device renamed");
}

async function openLostPhoneChecklistModal({
    mode = "all",
    deviceLabel = "",
    refreshOfflineUi,
    refreshHygieneUi,
}) {
    const postBody = document.createElement("div");
    postBody.className = "modal-text lost-phone-checklist-body";

    const p1 = document.createElement("p");
    p1.textContent =
        mode === "single"
            ? `"${deviceLabel || "Selected device"}" has been revoked. Its local offline vault will be wiped as soon as it reconnects to Google Drive. Your other trusted devices remain active.`
            : "All other trusted devices have been revoked. Any revoked phone or browser will wipe its local cache as soon as it reconnects to Google Drive.";

    const p2 = document.createElement("p");
    p2.textContent =
        "If your phone was lost or stolen, complete these recommended steps in your Google account and consider changing your eNotesMgr master password:";

    const list = document.createElement("ul");
    list.className = "lost-phone-checklist-links";

    const links = [
        {
            href: "https://myaccount.google.com/device-activity",
            label: "Sign out lost phone from Google (Google Account Device Activity)",
        },
        {
            href: "https://myaccount.google.com/connections",
            label: "Revoke Google OAuth access (Third-Party Connections)",
        },
        {
            href: "https://www.google.com/android/find",
            label: "Lock or remotely wipe via Android Find My Device",
        },
    ];
    for (const item of links) {
        const li = document.createElement("li");
        const a = document.createElement("a");
        a.href = item.href;
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        a.textContent = item.label;
        li.appendChild(a);
        list.appendChild(li);
    }

    postBody.append(p1, p2, list);

    const postAction = await buildModal({
        title: mode === "single" ? "Device revoked — Lost-Phone Checklist" : "Trusted devices revoked",
        body: postBody,
        buttons: [
            { label: "Done", value: "done", variant: "btn-tonal", isCancel: true },
            { label: "Change Master Password Now", value: "change-pwd", primary: true, variant: "btn-filled" },
        ],
    });
    if (postAction === "change-pwd") {
        await onChangeMasterPassword(refreshOfflineUi, refreshHygieneUi);
    }
}

async function onRevokeSingleDevice(device, { localMeta, browserDeviceId, refreshOfflineUi, refreshHygieneUi }) {
    if (state.mode === "offline" || !device || !device.deviceId) return;
    const { access, browserDeviceId: freshBrowserId, localInfo } = await verifyAdminConsoleAccessNow();
    if (!access.allowed) {
        await showAlert(
            "The Trusted Devices Admin Console is restricted to your designated Admin PC.",
            "Access restricted"
        );
        return;
    }

    const confirmed = await showConfirm(
        `Revoke offline access for "${device.label}"? That device will wipe its encrypted local vault as soon as it reconnects to Google Drive. Your other trusted devices will remain active.`,
        "Revoke Device"
    );
    if (!confirmed) return;

    const verifiedMaster = await verifyMasterPasswordAgainstDrive("Revoke Device");
    if (!verifiedMaster) return;

    const actorDeviceId = localInfo?.meta?.deviceId || localMeta?.deviceId || null;
    const actorBrowserDeviceId = freshBrowserId || browserDeviceId || null;

    try {
        const res = await mutateRemoteSettingsAndCache(
            (remoteSettings) =>
                revokeSingleDevice(remoteSettings, device.deviceId, {
                    actorDeviceId,
                    actorBrowserDeviceId,
                    now: Date.now(),
                }),
            "Revoking device..."
        );
        if (!res || !res.ok) {
            await showAlert(
                res?.reason === "cannot_revoke_self"
                    ? "You cannot revoke the current browser from here. Use 'Forget this device' instead."
                    : "Could not revoke this device because it is no longer registered.",
                "Revoke Device"
            );
            await refreshOfflineUi();
            return;
        }
    } catch (e) {
        console.error("Failed to revoke single device", e);
        await showAlert("Could not revoke this device right now. Please try again.", "Error");
        return;
    }

    await refreshOfflineUi();
    await refreshHygieneUi();
    await openLostPhoneChecklistModal({
        mode: "single",
        deviceLabel: device.label,
        refreshOfflineUi,
        refreshHygieneUi,
    });
}

function openAdminEscapeHatchModal(refreshOfflineUi) {
    if (state.mode === "offline") return;
    if (activeAdminEscapeClose) {
        try { activeAdminEscapeClose(); } catch (_) {}
        activeAdminEscapeClose = null;
    }

    const dialog = document.createElement("dialog");
    dialog.id = "admin-escape-modal";
    dialog.className = "modal-dialog admin-escape-dialog";
    dialog.setAttribute("aria-labelledby", "admin-esc-title");

    const card = document.createElement("div");
    card.className = "native-modal-card admin-escape-card";

    const titleEl = document.createElement("h1");
    titleEl.id = "admin-esc-title";
    titleEl.className = "modal-title";
    titleEl.textContent = "Unlock Admin Console (Escape Hatch)";

    const descEl = document.createElement("p");
    descEl.className = "muted small";
    descEl.textContent =
        "Lost your designated Admin PC? Verify your Master Password together with either a 16-digit Recovery Code or your 32-character Local Override Key (or .key file) to unlock the Admin Console for this session.";

    const masterGroup = document.createElement("div");
    masterGroup.className = "admin-esc-field";
    const masterLabel = document.createElement("label");
    masterLabel.className = "field-label";
    masterLabel.htmlFor = "admin-esc-master";
    masterLabel.textContent = "Master Password (required)";
    const masterInput = document.createElement("input");
    masterInput.id = "admin-esc-master";
    masterInput.type = "password";
    masterInput.className = "text-input";
    masterInput.autocomplete = "off";
    masterInput.spellcheck = false;
    masterInput.placeholder = "Enter your Master Password";
    masterInput.setAttribute("autofocus", "");
    masterGroup.append(masterLabel, masterInput);

    const recoveryGroup = document.createElement("div");
    recoveryGroup.className = "admin-esc-field";
    const recoveryLabel = document.createElement("label");
    recoveryLabel.className = "field-label";
    recoveryLabel.htmlFor = "admin-esc-recovery";
    recoveryLabel.textContent = "Option 1: 16-Digit Recovery Code";
    const recoveryInput = document.createElement("input");
    recoveryInput.id = "admin-esc-recovery";
    recoveryInput.type = "text";
    recoveryInput.inputMode = "numeric";
    recoveryInput.className = "text-input";
    recoveryInput.autocomplete = "off";
    recoveryInput.spellcheck = false;
    recoveryInput.placeholder = "16-digit Recovery Code";
    recoveryGroup.append(recoveryLabel, recoveryInput);

    const dividerEl = document.createElement("div");
    dividerEl.className = "admin-esc-divider muted small";
    dividerEl.textContent = "— OR —";

    const overrideGroup = document.createElement("div");
    overrideGroup.className = "admin-esc-field";
    const overrideLabel = document.createElement("label");
    overrideLabel.className = "field-label";
    overrideLabel.htmlFor = "admin-esc-override";
    overrideLabel.textContent = "Option 2: 32-Char / .key Local Override Key";
    const overrideInput = document.createElement("input");
    overrideInput.id = "admin-esc-override";
    overrideInput.type = "text";
    overrideInput.className = "text-input";
    overrideInput.autocomplete = "off";
    overrideInput.spellcheck = false;
    overrideInput.placeholder = "32-character Local Override Key";

    const fileRow = document.createElement("div");
    fileRow.className = "admin-esc-file-row";
    const loadFileBtn = document.createElement("button");
    loadFileBtn.id = "btn-admin-esc-load-key";
    loadFileBtn.type = "button";
    loadFileBtn.className = "btn btn-tonal btn-sm";
    loadFileBtn.textContent = "Load .key file";
    const fileNameSpan = document.createElement("span");
    fileNameSpan.id = "admin-esc-file-name";
    fileNameSpan.className = "muted small";
    const fileInput = document.createElement("input");
    fileInput.id = "admin-esc-override-file";
    fileInput.type = "file";
    fileInput.accept = ".key,.txt";
    fileInput.hidden = true;
    fileRow.append(loadFileBtn, fileNameSpan, fileInput);

    overrideGroup.append(overrideLabel, overrideInput, fileRow);

    const errEl = document.createElement("p");
    errEl.id = "admin-esc-error";
    errEl.className = "error-msg";
    errEl.setAttribute("role", "alert");
    errEl.hidden = true;

    const actions = document.createElement("div");
    actions.className = "modal-actions";
    const cancelBtn = document.createElement("button");
    cancelBtn.id = "btn-admin-esc-cancel";
    cancelBtn.type = "button";
    cancelBtn.className = "btn btn-tonal";
    cancelBtn.textContent = "Cancel";
    const submitBtn = document.createElement("button");
    submitBtn.id = "btn-admin-esc-submit";
    submitBtn.type = "button";
    submitBtn.className = "btn btn-filled";
    submitBtn.textContent = "Unlock Admin Console";
    actions.append(cancelBtn, submitBtn);

    card.append(titleEl, descEl, masterGroup, recoveryGroup, dividerEl, overrideGroup, errEl, actions);
    dialog.appendChild(card);

    let closed = false;
    let verifying = false;
    let loadedKeyFileText = null;

    const setErr = (msg) => {
        if (!errEl.isConnected) return;
        errEl.textContent = msg;
        errEl.hidden = !msg;
    };

    const setBusy = (busy) => {
        verifying = busy;
        masterInput.disabled = busy;
        recoveryInput.disabled = busy;
        overrideInput.disabled = busy;
        loadFileBtn.disabled = busy;
        cancelBtn.disabled = busy;
        submitBtn.disabled = busy;
    };

    const cleanup = () => {
        if (closed) return;
        closed = true;
        masterInput.value = "";
        recoveryInput.value = "";
        overrideInput.value = "";
        loadedKeyFileText = null;
        dialog.removeEventListener("cancel", onCancel);
        dialog.removeEventListener("close", cleanup);
        dialog.returnValue = "";
        if (dialog.open && typeof dialog.close === "function") {
            try { dialog.close(); } catch (_) {}
        }
        dialog.remove();
        if (activeAdminEscapeClose === cleanup) activeAdminEscapeClose = null;
    };

    const onCancel = (e) => {
        if (e && typeof e.preventDefault === "function") e.preventDefault();
        if (verifying) return;
        cleanup();
    };

    dialog.addEventListener("keydown", (e) => {
        if (e.key === "Escape") {
            e.stopPropagation();
        }
    });

    loadFileBtn.addEventListener("click", () => {
        if (verifying) return;
        openSettingsFilePicker(fileInput);
    });

    fileInput.addEventListener("change", async () => {
        const file = fileInput.files && fileInput.files[0];
        fileInput.value = "";
        if (!file) return;
        try {
            const text = await file.text();
            loadedKeyFileText = text;
            const parsed = parseOverrideKeyFileContent(text);
            overrideInput.value = parsed || text.trim();
            recoveryInput.value = "";
            fileNameSpan.textContent = file.name;
            setErr("");
        } catch (_) {
            setErr("Could not read the selected .key file.");
        }
    });

    overrideInput.addEventListener("input", () => {
        loadedKeyFileText = null;
        fileNameSpan.textContent = "";
    });

    const onSubmit = async () => {
        if (verifying || closed) return;
        if (state.mode === "offline") {
            setErr("Connect & Sync Google before unlocking the Admin Console.");
            return;
        }
        setErr("");

        const masterPwd = masterInput.value;
        const rawRecovery = recoveryInput.value.trim();
        const rawOverride = overrideInput.value.trim();

        if (!masterPwd) {
            setErr("Please enter your Master Password.");
            masterInput.focus();
            return;
        }
        if (!rawRecovery && !rawOverride && !loadedKeyFileText) {
            setErr("Enter a 16-digit Recovery Code or a Local Override Key (or load a .key file).");
            recoveryInput.focus();
            return;
        }

        const expectedFp = filePassword();
        if (!expectedFp || !state.folders || !state.folders.config) {
            setErr("Vault session is not ready. Please reconnect and try again.");
            return;
        }

        setBusy(true);
        try {
            // 1. Always verify Master Password against Drive config.json FIRST.
            let masterOk = false;
            try {
                masterOk = await withStatus("Verifying Master Password...", () =>
                    verifyMasterPasswordValueAgainstDrive(masterPwd)
                );
            } catch (e) {
                console.error("Escape hatch master password verification failed", e);
                setErr("Could not verify your Master Password against Google Drive. Please try again.");
                return;
            }
            if (closed) return;
            if (!masterOk) {
                adminEscapeHatchVerified = false;
                setErr("Incorrect Master Password.");
                masterInput.focus();
                return;
            }

            // 2. Verify 16-digit Recovery Code if provided.
            if (rawRecovery) {
                const cleanCode = rawRecovery.replace(/[\s-]+/g, "");
                if (!/^\d{16}$/.test(cleanCode)) {
                    adminEscapeHatchVerified = false;
                    setErr("Invalid Recovery Code. Please enter a 16-digit Recovery Code.");
                    recoveryInput.focus();
                    return;
                }
                if (!state.folders.recovery) {
                    adminEscapeHatchVerified = false;
                    setErr("No Recovery folder was found in Google Drive for this account.");
                    return;
                }
                let recFiles;
                try {
                    recFiles = await withStatus("Checking Recovery Codes...", () => listRecoveryFiles());
                } catch (e) {
                    console.error("Failed to list recovery files", e);
                    setErr("Could not check Recovery Codes on Google Drive. Please try again.");
                    return;
                }
                if (closed) return;
                if (!recFiles || recFiles.length === 0) {
                    adminEscapeHatchVerified = false;
                    setErr("No Recovery Codes were found on this account.");
                    return;
                }
                let found = null;
                try {
                    found = await withStatus("Verifying Recovery Code...", () =>
                        findRecoveryFile(cleanCode, recFiles)
                    );
                } catch (e) {
                    console.error("Failed to verify recovery code", e);
                    setErr("Could not verify your Recovery Code. Please try again.");
                    return;
                }
                if (closed) return;
                if (!found || !found.recoveryJson || found.recoveryJson.file_password !== expectedFp) {
                    adminEscapeHatchVerified = false;
                    setErr("Invalid Recovery Code.");
                    recoveryInput.focus();
                    return;
                }
            }

            // 3. Verify Local Override Key / .key file if provided.
            if (rawOverride || loadedKeyFileText) {
                let overrideFile = null;
                try {
                    overrideFile = await withStatus("Loading Local Override Key...", () =>
                        findChild(state.folders.config, OVERRIDE_FILE_NAME)
                    );
                } catch (e) {
                    console.error("Failed to locate override.json", e);
                    setErr("Could not load your Local Override Key from Google Drive. Please try again.");
                    return;
                }
                if (closed) return;
                if (!overrideFile) {
                    adminEscapeHatchVerified = false;
                    setErr(
                        "No Local Override Key is configured for this account. Enter a 16-digit Recovery Code instead."
                    );
                    return;
                }
                let overrideCipher = null;
                try {
                    overrideCipher = await withStatus("Loading Local Override Key...", () =>
                        downloadText(overrideFile.id)
                    );
                } catch (e) {
                    console.error("Failed to download override.json", e);
                    setErr("Could not load your Local Override Key from Google Drive. Please try again.");
                    return;
                }
                if (closed) return;
                const candidate = loadedKeyFileText || rawOverride;
                let overrideOk = false;
                try {
                    overrideOk = await withStatus("Verifying Local Override Key...", () =>
                        verifyOverrideKey(overrideCipher, candidate)
                    );
                } catch (_) {
                    overrideOk = false;
                }
                if (closed) return;
                if (!overrideOk) {
                    adminEscapeHatchVerified = false;
                    setErr("Invalid Local Override Key.");
                    overrideInput.focus();
                    return;
                }
            }

            // Success: grant RAM-only session escape-hatch access.
            adminEscapeHatchVerified = true;
            cleanup();
            if (typeof refreshOfflineUi === "function") {
                await refreshOfflineUi();
            }
            await flashStatus("Admin Console unlocked for this session");
        } finally {
            if (!closed) setBusy(false);
        }
    };

    cancelBtn.addEventListener("click", () => {
        if (!verifying) cleanup();
    });
    submitBtn.addEventListener("click", onSubmit);
    [masterInput, recoveryInput, overrideInput].forEach((inp) => {
        inp.addEventListener("keydown", (e) => {
            if (e.key === "Enter") {
                e.preventDefault();
                onSubmit();
            }
        });
    });

    dialog.addEventListener("cancel", onCancel);
    dialog.addEventListener("close", cleanup);

    activeAdminEscapeClose = cleanup;
    document.body.appendChild(dialog);
    if (typeof dialog.showModal === "function") {
        dialog.showModal();
    } else {
        dialog.setAttribute("open", "");
    }
    setTimeout(() => {
        if (masterInput.isConnected) masterInput.focus();
    }, 0);
}

// ---- Account & Lost-Phone Security actions ----------------------------------

async function onChangeMasterPassword(refreshOfflineUi, refreshHygieneUi) {
    if (state.mode === "offline") return;

    const verifiedMaster = await verifyMasterPasswordAgainstDrive("Change Master Password");
    if (!verifiedMaster) return;

    const newMaster = await showPasswordPrompt(
        "Enter a new master password (at least 8 characters, at least 1 digit, not 16 digits).",
        {
            title: "Change Master Password",
            confirm: true,
            validate: validateMasterPassword,
            okLabel: "Change Password",
        }
    );
    if (!newMaster) return;

    let newCipher;
    try {
        await withStatus("Updating master password...", async () => {
            const payload = JSON.stringify({ file_password: filePassword() });
            newCipher = encryptVerified(payload, newMaster);
            await upsertTextFile(CONFIG_FILE_NAME, newCipher, state.folders.config, appMetaProps("config"));
        });
    } catch (e) {
        console.error("Failed to update master password", e);
        await showAlert(
            e && e.message === "ENCRYPT_VERIFY_FAILED"
                ? "Could not securely update your master password (encryption self-check failed). Your old password was left untouched."
                : "Could not update your master password. Please try again.",
            "Change Master Password"
        );
        return;
    }

    if (state.trustedDevice && isLocalVaultSupported()) {
        try {
            await cacheUpdatedConfig({
                accountKey: state.activeAccountKey,
                filePassword: filePassword(),
                configCipher: newCipher,
            });
            state.lastSyncAt = Date.now();
        } catch (cacheErr) {
            console.error("Failed to update local offline config cache after master password change", cacheErr);
        }
        // Remove local WebAuthn passkey record so stale credentials cannot linger after password change.
        await deleteWebAuthnKeyRecord(state.activeAccountKey).catch(() => {});
    }

    await refreshOfflineUi();
    await refreshHygieneUi();
    await flashStatus("Master password updated");
}

async function onRevokeAllDevices(refreshOfflineUi, refreshHygieneUi) {
    if (state.mode === "offline") return;

    const { access, browserDeviceId, localInfo } = await verifyAdminConsoleAccessNow();
    if (!access.allowed) {
        await showAlert(
            "The Trusted Devices Admin Console is restricted to your designated Admin PC.",
            "Access restricted"
        );
        return;
    }

    const confirmed = await showConfirm(
        "Revoke offline access on all other trusted devices? Any revoked phone or browser will wipe its local cache as soon as it reconnects to Google Drive.",
        "Revoke all trusted devices"
    );
    if (!confirmed) return;

    const verifiedMaster = await verifyMasterPasswordAgainstDrive("Revoke All Trusted Devices");
    if (!verifiedMaster) return;

    const isThisTrusted = Boolean(localInfo.isTrusted && isLocalVaultSupported());
    const targetAcctKey = localInfo.accountKey;
    const localDeviceId = localInfo.meta?.deviceId || null;

    let keepThis = false;
    if (isThisTrusted) {
        keepThis = Boolean(
            await buildModal({
                title: "Keep this browser trusted?",
                body: Object.assign(document.createElement("div"), {
                    className: "modal-text",
                    textContent:
                        "All other trusted devices will be revoked. Do you want to keep THIS browser trusted for offline access, or forget this browser as well?",
                }),
                buttons: [
                    { label: "Forget this device", value: false, variant: "btn-danger" },
                    { label: "Keep this device trusted", value: true, primary: true, variant: "btn-filled", isCancel: true },
                ],
            })
        );
    }

    let revRes;
    try {
        revRes = await mutateRemoteSettingsAndCache(
            (remoteSettings) =>
                revokeAllOtherDevices(remoteSettings, {
                    actorTrustedDeviceId: localDeviceId,
                    actorBrowserDeviceId: browserDeviceId,
                    keepCurrentTrusted: Boolean(isThisTrusted && keepThis),
                    now: Date.now(),
                }),
            "Revoking trusted devices...",
            { skipLocalCache: true }
        );
        if (!revRes || !revRes.ok) {
            throw new Error("REVOKE_ALL_FAILED");
        }
    } catch (e) {
        console.error("Failed to revoke trusted devices", e);
        await showAlert("Could not revoke trusted devices right now. Please try again.", "Error");
        return;
    }

    if (isThisTrusted) {
        if (keepThis) {
            // Preserve PC's WebAuthn passkey when user explicitly chooses to keep this browser trusted.
            try {
                await cacheUpdatedSettings({
                    accountKey: targetAcctKey,
                    filePassword: filePassword(),
                    settingsCipher: revRes.settingsCipher,
                    settingsJson: revRes.settingsJson,
                });
                state.activeAccountKey = targetAcctKey;
                state.trustedDevice = true;
                state.lastSyncAt = Date.now();
            } catch (cacheErr) {
                console.error("Failed to update device epoch in local offline cache", cacheErr);
            }
        } else {
            await deleteWebAuthnKeyRecord(targetAcctKey).catch(() => {});
            try {
                await forgetDevice(targetAcctKey);
            } catch (forgetErr) {
                console.error("Failed to forget current device after revocation", forgetErr);
            }
            state.trustedDevice = false;
            state.lastSyncAt = null;
            state.pendingOutboxCount = 0;
        }
    }

    await refreshOfflineUi();
    await refreshHygieneUi();
    await openLostPhoneChecklistModal({
        mode: "all",
        refreshOfflineUi,
        refreshHygieneUi,
    });
}

// ---- Wave 5: Local Override Key & Panic / Duress Password actions -----------

async function promptAndVerifyMasterPassword(title) {
    const pwd = await showPasswordPrompt("Enter your master password to continue:", {
        title,
        okLabel: "Continue",
    });
    if (!pwd) return null;

    let ok = false;
    try {
        ok = await withStatus("Verifying...", async () => {
            const expectedFp = filePassword();
            if (state.mode === "offline") {
                await cryptoReady;
                const meta = await getTrustedDeviceMeta(state.activeAccountKey);
                if (!meta || !meta.configCipher) return false;
                try {
                    const parsed = JSON.parse(decryptData(meta.configCipher, pwd));
                    return Boolean(parsed && parsed.file_password === expectedFp);
                } catch (_) {
                    return false;
                }
            }
            const configFiles = (await listChildren(state.folders.config))
                .filter((f) => f.name === CONFIG_FILE_NAME);
            for (const f of configFiles) {
                try {
                    const parsed = JSON.parse(decryptData(await downloadText(f.id), pwd));
                    if (parsed && parsed.file_password === expectedFp) return true;
                } catch (_) {}
            }
            return false;
        });
    } catch (e) {
        console.error("Failed to verify master password", e);
        await showAlert("Could not verify your master password. Please try again.", "Error");
        return null;
    }

    if (!ok) {
        await showAlert("Incorrect master password.", title);
        return null;
    }
    return pwd;
}

async function showOverrideKeyModal(overrideKey) {
    const body = document.createElement("div");
    body.id = "override-key-modal";
    body.className = "modal-text override-key-modal";

    const intro = document.createElement("p");
    intro.className = "muted small";
    intro.textContent =
        "Save this Local Override Key offline now. It will not be shown again. Use it (or the downloaded .key file) to clear brute-force lockouts without burning Recovery Codes. It never contains your Master Password or vault key.";

    const keyBox = document.createElement("code");
    keyBox.id = "override-key-display";
    keyBox.className = "override-key-display";
    keyBox.textContent = overrideKey;

    const actions = document.createElement("div");
    actions.className = "override-key-actions";

    const copyBtn = document.createElement("button");
    copyBtn.id = "btn-override-copy-key";
    copyBtn.type = "button";
    copyBtn.className = "btn btn-tonal";
    copyBtn.textContent = "Copy Key";
    copyBtn.addEventListener("click", async () => {
        const copied = await copySecretWithAutoClear(overrideKey, {
            label: "Local Override Key copied",
            seconds: 30,
        });
        if (!copyBtn.isConnected) return;
        if (copied) {
            copyBtn.textContent = "Copied!";
            setTimeout(() => {
                if (copyBtn.isConnected) copyBtn.textContent = "Copy Key";
            }, 1800);
        } else {
            copyBtn.textContent = "Copy failed";
        }
    });

    const downloadBtn = document.createElement("button");
    downloadBtn.id = "btn-override-download-key";
    downloadBtn.type = "button";
    downloadBtn.className = "btn btn-filled";
    downloadBtn.textContent = "Download .key file";
    downloadBtn.addEventListener("click", () => {
        const content = buildOverrideKeyFileContent(overrideKey);
        triggerFileDownload("enotesmgr-override-key.key", content, "text/plain");
    });

    actions.append(copyBtn, downloadBtn);
    body.append(intro, keyBox, actions);

    await buildModal({
        title: "Local Override Key",
        body,
        buttons: [
            { label: "Done", value: true, primary: true, variant: "btn-filled", isCancel: true },
        ],
    });
}

async function onGenerateOverrideKey(wave5State, refreshOverrideKeyUi) {
    if (state.mode === "offline") return;

    const title = wave5State.hasOverrideKey ? "Rotate Local Override Key" : "Generate Local Override Key";
    const verifiedMaster = await verifyMasterPasswordAgainstDrive(title);
    if (!verifiedMaster) return;

    let generatedKey;
    try {
        await withStatus("Generating Override Key...", async () => {
            generatedKey = generateOverrideKey();
            const verifierCipher = await createOverrideVerifier(generatedKey);
            await writeConfigAuxJson(
                state.folders.config,
                OVERRIDE_FILE_NAME,
                verifierCipher,
                appMetaProps("override")
            );
            if (isLocalVaultSupported()) {
                await setOverrideAuthorized(true, state.activeAccountKey).catch(() => {});
                if (state.userEmail) {
                    await setOverrideAuthorized(true, "email:" + state.userEmail.trim().toLowerCase()).catch(() => {});
                }
            }
        });
    } catch (e) {
        console.error("Failed to generate Local Override Key", e);
        await showAlert("Could not generate your Local Override Key right now. Please try again.", "Error");
        return;
    }

    wave5State.hasOverrideKey = true;
    await refreshOverrideKeyUi({ fetchDrive: false });
    await showOverrideKeyModal(generatedKey);
}

async function onRemoveOverrideKey(wave5State, refreshOverrideKeyUi, refreshOfflineUi) {
    if (state.mode === "offline" || !wave5State.hasOverrideKey) return;

    const confirmed = await showConfirm(
        "Remove your Local Override Key from Google Drive? Lockout recovery will still work with your Recovery Codes, and new-device Override Key gating will be turned off.",
        "Remove Override Key"
    );
    if (!confirmed) return;

    const verifiedMaster = await verifyMasterPasswordAgainstDrive("Remove Local Override Key");
    if (!verifiedMaster) return;

    try {
        await withStatus("Removing Override Key...", async () => {
            await deleteConfigAuxJson(state.folders.config, OVERRIDE_FILE_NAME);
            if (state.settingsJson && state.settingsJson.require_override_on_new_device) {
                const nextSettings = { ...state.settingsJson };
                delete nextSettings.require_override_on_new_device;
                const cipher = encryptVerified(JSON.stringify(nextSettings), filePassword());
                await upsertTextFile(SETTINGS_FILE_NAME, cipher, state.folders.config, appMetaProps("settings"));
                state.settingsJson = nextSettings;
                if (state.trustedDevice && isLocalVaultSupported()) {
                    await cacheUpdatedSettings({
                        accountKey: state.activeAccountKey,
                        filePassword: filePassword(),
                        settingsCipher: cipher,
                        settingsJson: nextSettings,
                    }).catch(() => {});
                }
            }
        });
    } catch (e) {
        console.error("Failed to remove Local Override Key", e);
        await showAlert("Could not remove your Local Override Key. Please try again.", "Error");
        return;
    }

    wave5State.hasOverrideKey = false;
    await refreshOverrideKeyUi({ fetchDrive: false });
    await refreshOfflineUi();
    await flashStatus("Local Override Key removed");
}

async function onSetDuressPassword(refreshOfflineUi) {
    if (!isLocalVaultSupported()) return;

    const verifiedMaster = await promptAndVerifyMasterPassword("Set Panic / Duress Password");
    if (!verifiedMaster) return;

    const panicPwd = await showPasswordPrompt(
        "Choose a Panic / Duress password (at least 4 characters, different from your Master Password). Entering it at unlock silently wipes all local offline vault data on this device.",
        {
            title: "Set Panic / Duress Password",
            confirm: true,
            okLabel: "Save Panic Password",
            validate: (val) => {
                if (val.length < 4) {
                    return "Panic password must be at least 4 characters.";
                }
                if (/^\d{16}$/.test(val)) {
                    return "Panic password cannot be a 16-digit recovery code.";
                }
                if (val === verifiedMaster) {
                    return "Panic password must differ from your Master Password.";
                }
                return null;
            },
        }
    );
    if (!panicPwd) return;

    try {
        await withStatus("Saving panic password...", async () => {
            const cipher = await createDuressVerifier(panicPwd);
            await saveDuressCipher(cipher, state.activeAccountKey);
        });
    } catch (e) {
        console.error("Failed to save Panic / Duress password", e);
        await showAlert("Could not save the Panic / Duress password. Please try again.", "Error");
        return;
    }

    await refreshOfflineUi();
    await flashStatus("Panic / Duress password set");
}

async function onRemoveDuressPassword(refreshOfflineUi) {
    if (!isLocalVaultSupported()) return;

    const confirmed = await showConfirm(
        "Remove the Panic / Duress password from this device?",
        "Remove Panic Password"
    );
    if (!confirmed) return;

    try {
        await deleteDuressCipher(state.activeAccountKey);
    } catch (e) {
        console.error("Failed to remove Panic / Duress password", e);
        await showAlert("Could not remove the Panic / Duress password. Please try again.", "Error");
        return;
    }

    await refreshOfflineUi();
    await flashStatus("Panic password removed");
}

// ---- Two-Factor Auth (TOTP) actions -----------------------------------------

async function verifyMasterPasswordAgainstDrive(title) {
    return Boolean(await promptAndVerifyMasterPassword(title));
}

async function showTotpEnrollmentModal(secret, uri) {
    const body = document.createElement("div");
    body.className = "modal-text totp-enroll-body";

    const intro = document.createElement("p");
    intro.className = "muted small";
    intro.textContent =
        "Scan this QR code with your authenticator app, or copy the setup key manually, then enter the 6-digit code to confirm.";

    const qrWrap = document.createElement("div");
    qrWrap.className = "totp-qr-wrap";
    qrWrap.appendChild(renderQrSvg(uri));

    const secretRow = document.createElement("div");
    secretRow.className = "totp-secret-box";
    const secretCode = document.createElement("code");
    secretCode.id = "totp-secret-text";
    secretCode.className = "totp-secret-text";
    secretCode.textContent = formatSecretForDisplay(secret);
    const copyBtn = document.createElement("button");
    copyBtn.id = "btn-copy-totp-secret";
    copyBtn.type = "button";
    copyBtn.className = "btn btn-tonal btn-sm";
    copyBtn.textContent = "Copy key";
    copyBtn.addEventListener("click", async () => {
        const copied = await copySecretWithAutoClear(secret, {
            label: "TOTP setup key copied",
            seconds: 30,
        });
        if (copied) {
            copyBtn.textContent = "Copied!";
            setTimeout(() => { if (copyBtn.isConnected) copyBtn.textContent = "Copy key"; }, 1800);
        } else {
            copyBtn.textContent = "Copy failed";
        }
    });
    secretRow.append(secretCode, copyBtn);

    const codeLabel = document.createElement("label");
    codeLabel.className = "field-label";
    codeLabel.htmlFor = "totp-enroll-code";
    codeLabel.textContent = "6-digit code from authenticator:";

    const codeInput = document.createElement("input");
    codeInput.id = "totp-enroll-code";
    codeInput.type = "text";
    codeInput.inputMode = "numeric";
    codeInput.autocomplete = "one-time-code";
    codeInput.maxLength = 10;
    codeInput.spellcheck = false;
    codeInput.className = "text-input totp-code-input";
    codeInput.placeholder = "000000";

    const errEl = document.createElement("div");
    errEl.id = "totp-enroll-error";
    errEl.className = "inline-error";

    body.append(intro, qrWrap, secretRow, codeLabel, codeInput, errEl);

    setTimeout(() => { if (codeInput.isConnected) codeInput.focus(); }, 0);

    let verifying = false;
    const submit = () => {
        if (verifying) return undefined;
        const code = codeInput.value.replace(/[\s-]+/g, "");
        if (!/^\d{6}$/.test(code)) {
            errEl.textContent = "Please enter a 6-digit code.";
            codeInput.focus();
            return undefined;
        }
        verifying = true;
        errEl.textContent = "";
        return (async () => {
            try {
                const valid = await verifyTotp(secret, code);
                if (valid) return true;
                verifying = false;
                errEl.textContent = "Invalid 6-digit code. Check your authenticator app and try again.";
                codeInput.value = "";
                codeInput.focus();
                return undefined;
            } catch (e) {
                verifying = false;
                errEl.textContent = "Could not verify code. Please try again.";
                return undefined;
            }
        })();
    };

    const modalPromise = buildModal({
        title: "Set up Two-Factor Auth (TOTP)",
        body,
        buttons: [
            { label: "Cancel", value: null, variant: "btn-tonal", isCancel: true },
            { label: "Verify & Enable", variant: "btn-filled", onClick: submit },
        ],
    });

    codeInput.addEventListener("keydown", (e) => {
        if (e.key !== "Enter") return;
        e.preventDefault();
        if (verifying) return;
        const card = codeInput.closest(".modal-card");
        const okBtn = card && card.querySelectorAll(".modal-actions .btn")[1];
        if (okBtn && !okBtn.disabled) okBtn.click();
    });

    return modalPromise;
}

async function onEnableTotp(refreshTotpUi, refreshOfflineUi) {
    if (state.mode === "offline") return;

    const verifiedMaster = await verifyMasterPasswordAgainstDrive("Enable Two-Factor Auth (TOTP)");
    if (!verifiedMaster) return;

    const secret = generateTotpSecret();
    const uri = buildOtpAuthUri({ email: state.userEmail, secret });
    const confirmed = await showTotpEnrollmentModal(secret, uri);
    if (confirmed !== true) return;

    const nextSettings = {
        ...(state.settingsJson || { ...DEFAULT_SETTINGS }),
        totp: {
            enabled: true,
            secret,
            algorithm: "SHA1",
            digits: 6,
            period: 30,
        },
    };

    try {
        let cipher;
        await withStatus("Enabling Two-Factor Auth...", async () => {
            cipher = encryptVerified(JSON.stringify(nextSettings), filePassword());
            await upsertTextFile(SETTINGS_FILE_NAME, cipher, state.folders.config, appMetaProps("settings"));
        });
        state.settingsJson = nextSettings;
        state.totpVerified = true;

        if (state.trustedDevice && isLocalVaultSupported()) {
            try {
                await cacheUpdatedSettings({
                    accountKey: state.activeAccountKey,
                    filePassword: filePassword(),
                    settingsCipher: cipher,
                    settingsJson: nextSettings,
                    totpEnabled: true,
                });
                state.lastSyncAt = Date.now();
            } catch (cacheErr) {
                console.error("Failed to update local offline cache after enabling TOTP", cacheErr);
            }
        }

        refreshTotpUi();
        await refreshOfflineUi();
        await flashStatus("Two-Factor Auth enabled");
    } catch (e) {
        console.error("Failed to save TOTP settings", e);
        await showAlert("Could not enable Two-Factor Auth. Please try again.", "Error");
    }
}

async function onDisableTotp(refreshTotpUi, refreshOfflineUi) {
    if (state.mode === "offline") return;
    const totpCfg = state.settingsJson && state.settingsJson.totp;
    if (!totpCfg || !totpCfg.enabled || !totpCfg.secret) return;

    const verifiedMaster = await verifyMasterPasswordAgainstDrive("Disable Two-Factor Auth (TOTP)");
    if (!verifiedMaster) return;

    let attempts = 0;
    const period = typeof totpCfg.period === "number" && totpCfg.period > 0 ? totpCfg.period : 30;
    const digits = Number.isInteger(totpCfg.digits) && totpCfg.digits >= 1 && totpCfg.digits <= 10 ? totpCfg.digits : 6;

    const codeVerified = await showTotpPrompt({
        title: "Disable Two-Factor Auth (TOTP)",
        message: "Enter the current 6-digit code from your authenticator app to disable Two-Factor Auth. If you lost your authenticator app, log out and use a recovery code reset.",
        okLabel: "Disable TOTP",
        onVerify: async (code) => {
            const valid = await verifyTotp(totpCfg.secret, code, { period, digits });
            if (valid) return { ok: true };
            attempts++;
            if (attempts >= MAX_FAILED_TOTP_ATTEMPTS) {
                return { ok: false, abort: true, error: "Too many invalid codes." };
            }
            return {
                ok: false,
                error: `Invalid 6-digit code (${MAX_FAILED_TOTP_ATTEMPTS - attempts} attempts remaining).`,
            };
        },
    });

    if (codeVerified === false) {
        await showAlert("Too many invalid 2FA codes. Two-Factor Auth was not disabled.", "Two-Factor Auth (TOTP)");
        return;
    }
    if (codeVerified !== true) return;

    const nextSettings = { ...(state.settingsJson || { ...DEFAULT_SETTINGS }) };
    delete nextSettings.totp;

    try {
        let cipher;
        await withStatus("Disabling Two-Factor Auth...", async () => {
            cipher = encryptVerified(JSON.stringify(nextSettings), filePassword());
            await upsertTextFile(SETTINGS_FILE_NAME, cipher, state.folders.config, appMetaProps("settings"));
        });
        state.settingsJson = nextSettings;
        state.totpVerified = false;

        if (state.trustedDevice && isLocalVaultSupported()) {
            try {
                await cacheUpdatedSettings({
                    accountKey: state.activeAccountKey,
                    filePassword: filePassword(),
                    settingsCipher: cipher,
                    settingsJson: nextSettings,
                    totpEnabled: false,
                });
                state.lastSyncAt = Date.now();
            } catch (cacheErr) {
                console.error("Failed to update local offline cache after disabling TOTP", cacheErr);
            }
        }

        refreshTotpUi();
        await refreshOfflineUi();
        await flashStatus("Two-Factor Auth disabled");
    } catch (e) {
        console.error("Failed to disable TOTP", e);
        await showAlert("Could not disable Two-Factor Auth. Please try again.", "Error");
    }
}

// ---- Unlock Method / WebAuthn PRF Passkey / Fingerprint (#7) ----------------

async function verifyMasterPasswordForUnlockMethod(title) {
    if (state.mode === "online") {
        return verifyMasterPasswordAgainstDrive(title);
    }

    const body = document.createElement("div");
    body.className = "modal-text";

    const label = document.createElement("div");
    label.textContent = "Enter your master password to continue:";
    label.style.marginBottom = "10px";

    const input = document.createElement("input");
    input.type = "password";
    input.autocomplete = "off";
    input.spellcheck = false;
    input.className = "text-input pwd-input";
    input.placeholder = "Enter Master Password";

    const err = document.createElement("div");
    err.className = "inline-error";

    body.append(label, input, err);
    setTimeout(() => { if (input.isConnected) input.focus(); }, 0);

    let verifying = false;
    const setDisabled = (disabled) => {
        input.disabled = disabled;
        const card = input.closest(".modal-card");
        if (card) {
            card.querySelectorAll(".modal-actions .btn").forEach((b) => { b.disabled = disabled; });
        }
    };

    const submit = () => {
        if (verifying) return undefined;
        const pwd = input.value;
        if (!pwd) {
            err.textContent = "Please enter your Master Password.";
            input.focus();
            return undefined;
        }
        verifying = true;
        err.textContent = "";
        setDisabled(true);
        return (async () => {
            try {
                await cryptoReady;
                const expectedFp = filePassword();
                const meta = await getTrustedDeviceMeta(state.activeAccountKey);
                if (!meta || !meta.configCipher || !expectedFp) {
                    verifying = false;
                    setDisabled(false);
                    err.textContent = "Offline vault metadata is unavailable on this browser.";
                    return undefined;
                }
                let ok = false;
                try {
                    const parsed = JSON.parse(decryptData(meta.configCipher, pwd));
                    ok = Boolean(parsed && parsed.file_password === expectedFp);
                } catch (_) {
                    ok = false;
                }
                if (ok) return true;
                verifying = false;
                setDisabled(false);
                err.textContent = "Incorrect master password. Try again.";
                input.value = "";
                input.focus();
                return undefined;
            } catch (e) {
                console.error("Offline master password verification failed", e);
                verifying = false;
                setDisabled(false);
                err.textContent = "Could not verify your Master Password. Try again.";
                return undefined;
            }
        })();
    };

    const modalPromise = buildModal({
        title,
        body,
        buttons: [
            { label: "Cancel", value: false, variant: "btn-tonal", isCancel: true },
            { label: "Continue", variant: "btn-filled", onClick: submit },
        ],
    });

    input.addEventListener("keydown", (e) => {
        if (e.key !== "Enter") return;
        e.preventDefault();
        if (verifying) return;
        const card = input.closest(".modal-card");
        const okBtn = card && card.querySelectorAll(".modal-actions .btn")[1];
        if (okBtn && !okBtn.disabled) okBtn.click();
    });

    return (await modalPromise) === true;
}

async function onSelectUnlockMethod(targetMode, unlockMethodState, applyUnlockMethodUi, refreshOfflineUi) {
    if (unlockMethodState.busy) return;
    if (targetMode === unlockMethodState.mode) return;

    if (targetMode === "master_only") {
        const confirmed = await showConfirm(
            "Switch to Master Password Only and remove the registered passkey / fingerprint from this browser? You will unlock with your Master Password.",
            "Switch to Master Password Only"
        );
        if (!confirmed) return;

        unlockMethodState.busy = true;
        applyUnlockMethodUi({
            mode: unlockMethodState.mode,
            supported: unlockMethodState.supported,
            trustedForCurrent: unlockMethodState.trustedForCurrent,
            busy: true,
        });
        try {
            await deleteWebAuthnKeyRecord(state.activeAccountKey);
            unlockMethodState.busy = false;
            await refreshOfflineUi();
            await flashStatus("Unlock method set to Master Password Only");
        } catch (e) {
            unlockMethodState.busy = false;
            console.error("Failed to remove WebAuthn key record", e);
            await showAlert("Could not remove the passkey from this browser. Please try again.", "Error");
            await refreshOfflineUi();
        }
        return;
    }

    if (targetMode !== "unlock" && targetMode !== "2fa") return;
    if (!unlockMethodState.trustedForCurrent || !isWebAuthnSupported()) return;

    const modalTitle =
        targetMode === "2fa" ? "Enable Master Password + Biometrics" : "Enable Biometrics Only";
    const verifiedMaster = await verifyMasterPasswordForUnlockMethod(modalTitle);
    if (!verifiedMaster) return;

    unlockMethodState.busy = true;
    applyUnlockMethodUi({
        mode: unlockMethodState.mode,
        supported: unlockMethodState.supported,
        trustedForCurrent: unlockMethodState.trustedForCurrent,
        busy: true,
    });
    try {
        const emailBytes = new TextEncoder().encode(state.userEmail || "vault");
        const digest = await crypto.subtle.digest("SHA-256", emailBytes);
        const userIdBytes = new Uint8Array(digest);

        let record;
        suspendSessionTimer();
        try {
            record = await enrollWebAuthnPrf({
                email: state.userEmail,
                userIdBytes,
                filePassword: filePassword(),
                mode: targetMode,
            });
        } finally {
            resumeSessionTimer();
        }

        await saveWebAuthnKeyRecord(record, state.activeAccountKey);
        unlockMethodState.busy = false;
        await refreshOfflineUi();
        await flashStatus(
            targetMode === "2fa"
                ? "Unlock method set to Master Password + Biometrics"
                : "Unlock method set to Biometrics Only"
        );
    } catch (err) {
        unlockMethodState.busy = false;
        console.error("WebAuthn PRF enrollment failed", err);
        if (err && err.code === "PRF_UNSUPPORTED") {
            await showAlert(err.message, "Passkey PRF Not Supported");
        } else if (err && (err.name === "NotAllowedError" || err.code === "WEBAUTHN_CANCELLED")) {
            await showAlert(
                "Passkey registration was cancelled or timed out. You can try again anytime or continue using your Master Password.",
                "Passkey Setup Cancelled"
            );
        } else {
            await showAlert(
                (err && err.message) || "Could not register passkey right now. Please try again.",
                "Passkey Setup Failed"
            );
        }
        await refreshOfflineUi();
    }
}

// ---- Full Encrypted Backup & Local CSV Import (#6) --------------------------

function openSettingsFilePicker(inputEl) {
    if (!inputEl) return;
    suspendSessionTimer();
    let released = false;
    const release = () => {
        if (released) return;
        released = true;
        window.removeEventListener("focus", onFocusBack);
        resumeSessionTimer();
    };
    const onFocusBack = () => setTimeout(release, 600);
    window.addEventListener("focus", onFocusBack, { once: true });
    inputEl.addEventListener("change", release, { once: true });
    inputEl.value = "";
    inputEl.click();
}

function triggerFileDownload(filename, contentStr, mime = "application/json") {
    const blob = new Blob([contentStr], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function syncLocalVaultIfTrusted(refreshOfflineUi) {
    if (!state.trustedDevice || !isLocalVaultSupported()) return;
    try {
        const [cf, sf, entriesList] = await Promise.all([
            findChild(state.folders.config, CONFIG_FILE_NAME),
            findChild(state.folders.config, SETTINGS_FILE_NAME),
            listChildrenForSync(state.folders.entries),
        ]);
        if (!cf) return;
        const [configCipher, settingsCipher] = await Promise.all([
            downloadText(cf.id),
            sf ? downloadText(sf.id) : Promise.resolve(null),
        ]);
        await syncVaultFromDrive({
            accountKey: state.activeAccountKey,
            filePassword: filePassword(),
            configCipher,
            settingsCipher,
            settingsJson: state.settingsJson || DEFAULT_SETTINGS,
            accountEmail: state.userEmail,
            username: state.username,
            fullName: state.fullName,
            entriesList,
            downloadFn: (id, item) =>
                downloadText(id, {
                    sizeBytes: item?.sizeBytes,
                    onRateLimit: item?.onRateLimit,
                }),
            totpEnabled: Boolean(state.settingsJson && state.settingsJson.totp && state.settingsJson.totp.enabled),
        });
        state.lastSyncAt = Date.now();
        if (typeof refreshOfflineUi === "function") await refreshOfflineUi();
    } catch (syncErr) {
        console.error("Failed to refresh local offline cache after backup/import", syncErr);
    }
}

export async function buildEncryptedVaultBackupBundle() {
    const cf = await findChild(state.folders.config, CONFIG_FILE_NAME);
    if (!cf) throw new Error("Missing config.json in Google Drive");
    const configCipher = await downloadText(cf.id);

    const sf = await findChild(state.folders.config, SETTINGS_FILE_NAME);
    const settingsCipher = sf ? await downloadText(sf.id) : null;

    const entryFiles = await listChildrenForSync(state.folders.entries);
    const backupEntries = [];
    for (const f of entryFiles) {
        if (f.mimeType === "application/vnd.google-apps.folder") continue;
        const cipher = await downloadText(f.id);
        const item = { name: f.name, cipher };
        if (f.appProperties) item.appProperties = f.appProperties;
        if (f.modifiedTime) item.modifiedTime = f.modifiedTime;
        backupEntries.push(item);
    }

    const trashFolderId = state.trashFolderId || (await findTrashFolder(state.folders.manager));
    if (trashFolderId) state.trashFolderId = trashFolderId;
    const trashFiles = trashFolderId ? await listTrash(trashFolderId) : [];
    const backupTrash = [];
    for (const f of trashFiles) {
        const cipher = await downloadText(f.id);
        const item = { name: f.name, cipher };
        if (f.appProperties) item.appProperties = f.appProperties;
        if (f.modifiedTime) item.modifiedTime = f.modifiedTime;
        backupTrash.push(item);
    }

    const jsonStr = buildEncryptedBackupPayload({
        accountEmailHint: state.userEmail || "",
        configCipher,
        settingsCipher,
        entries: backupEntries,
        trash: backupTrash,
    });
    return {
        payload: jsonStr,
        filename: buildBackupFilename(),
        entryCount: backupEntries.length,
        trashCount: backupTrash.length,
    };
}

async function onBackupExport(refs) {
    if (state.mode === "offline") return;
    refs.backupExportBtn.disabled = true;
    try {
        const { payload, filename, entryCount, trashCount } = await withStatus(
            "Creating encrypted backup...",
            () => buildEncryptedVaultBackupBundle()
        );

        triggerFileDownload(filename, payload, "application/json");
        await flashStatus(`Encrypted backup downloaded (${entryCount} notes, ${trashCount} trashed)`);
    } catch (err) {
        console.error("Encrypted backup export failed", err);
        await showAlert("Could not download the encrypted backup right now. Please try again.", "Backup Failed");
    } finally {
        if (refs.backupExportBtn.isConnected && state.mode !== "offline") {
            refs.backupExportBtn.disabled = false;
        }
    }
}

async function showBackupRestoreModeModal(parsedBackup, sameVaultKey) {
    const body = document.createElement("div");
    body.id = "backup-restore-modal";
    body.className = "modal-text backup-restore-modal";

    const info = document.createElement("p");
    info.className = "muted small";
    const parts = [
        `${parsedBackup.counts.entries} active note${parsedBackup.counts.entries === 1 ? "" : "s"}`,
        `${parsedBackup.counts.trash} trashed note${parsedBackup.counts.trash === 1 ? "" : "s"}`,
    ];
    if (parsedBackup.accountEmailHint) parts.push(`from ${parsedBackup.accountEmailHint}`);
    if (parsedBackup.exportedAt) parts.push(`exported ${parsedBackup.exportedAt.slice(0, 10)}`);
    info.textContent = `Verified backup: ${parts.join(" · ")}.`;
    body.appendChild(info);

    const keyNote = document.createElement("p");
    keyNote.className = "muted small";
    keyNote.textContent = sameVaultKey
        ? "Same vault encryption key detected — encrypted note blobs will be uploaded verbatim without re-encryption."
        : "Different vault encryption key detected — active notes will be re-encrypted locally in RAM for this vault's key (sensitive notes remain double-encrypted).";
    body.appendChild(keyNote);

    const modeWrap = document.createElement("div");
    modeWrap.className = "radio-group";

    const makeRadio = (id, value, titleText, descText, checked) => {
        const label = document.createElement("label");
        label.className = "radio-option";
        const radio = document.createElement("input");
        radio.type = "radio";
        radio.name = "backup-restore-mode";
        radio.id = id;
        radio.value = value;
        radio.checked = checked;
        const textWrap = document.createElement("div");
        const strong = document.createElement("div");
        strong.className = "radio-option-title";
        strong.textContent = titleText;
        const desc = document.createElement("div");
        desc.className = "muted small";
        desc.textContent = descText;
        textWrap.append(strong, desc);
        label.append(radio, textWrap);
        return { label, radio };
    };

    const mergeOpt = makeRadio(
        "backup-mode-merge",
        "merge",
        "Merge Missing Only",
        "Restore notes that are missing from your vault and skip any note names that already exist.",
        true
    );
    const overwriteOpt = makeRadio(
        "backup-mode-overwrite",
        "overwrite",
        "Overwrite Matching Names",
        "Restore missing notes and replace existing notes whose names match the backup.",
        false
    );
    modeWrap.append(mergeOpt.label, overwriteOpt.label);
    body.appendChild(modeWrap);

    return buildModal({
        title: "Restore Encrypted Backup",
        body,
        buttons: [
            { label: "Cancel", value: null, variant: "btn-tonal", isCancel: true },
            {
                label: "Restore Backup",
                variant: "btn-filled",
                primary: true,
                onClick: () => (overwriteOpt.radio.checked ? "overwrite" : "merge"),
            },
        ],
    });
}

async function onBackupRestoreFile(e, refreshOfflineUi) {
    const file = e.target.files && e.target.files[0];
    e.target.value = "";
    if (!file || state.mode === "offline") return;

    let parsed;
    try {
        const text = await file.text();
        parsed = parseEncryptedBackupPayload(text);
    } catch (err) {
        await showAlert((err && err.message) || "Could not read backup file.", "Invalid Backup File");
        return;
    }

    const backupMaster = await showPasswordPrompt(
        "Enter the Master Password that protects this backup file:",
        {
            title: "Restore Encrypted Backup",
            okLabel: "Verify Backup",
        }
    );
    if (!backupMaster) return;

    let verified;
    try {
        verified = await withStatus("Verifying backup...", () =>
            verifyBackupMasterPassword(parsed, backupMaster)
        );
    } catch (err) {
        await showAlert((err && err.message) || "Incorrect master password for this backup file.", "Restore Encrypted Backup");
        return;
    }

    const currentFp = filePassword();
    const sameVaultKey = verified.filePassword === currentFp;
    const mode = await showBackupRestoreModeModal(parsed, sameVaultKey);
    if (!mode) return;

    try {
        const summary = await withStatus("Restoring encrypted backup...", async () => {
            const existing = await listChildren(state.folders.entries);
            const plan = planBackupRestore({
                parsedBackup: parsed,
                existingEntryNames: existing,
                mode,
            });
            const existingByName = new Map(existing.map((f) => [f.name, f]));

            const prepareCipher = (item) => {
                if (sameVaultKey) return item.cipher;
                const inner = decryptData(item.cipher, verified.filePassword);
                return encryptVerified(inner, currentFp);
            };

            let createdCount = 0;
            let overwrittenCount = 0;
            for (const item of plan.toCreate) {
                const cipher = prepareCipher(item);
                await createTextFile(item.name, cipher, state.folders.entries, item.appProperties || null);
                createdCount++;
            }
            for (const item of plan.toOverwrite) {
                const cipher = prepareCipher(item);
                const match = existingByName.get(item.name);
                if (match) {
                    await updateTextFile(match.id, cipher, item.appProperties || null);
                    overwrittenCount++;
                } else {
                    await createTextFile(item.name, cipher, state.folders.entries, item.appProperties || null);
                    createdCount++;
                }
            }
            return { createdCount, overwrittenCount, skippedCount: plan.skipped.length };
        });

        await syncLocalVaultIfTrusted(refreshOfflineUi);
        await showAlert(
            `Backup restore complete: ${summary.createdCount} created, ${summary.overwrittenCount} overwritten, ${summary.skippedCount} skipped.`,
            "Backup Restored"
        );
    } catch (err) {
        console.error("Backup restore failed", err);
        await showAlert("Could not complete the backup restore. Please try again.", "Restore Failed");
    }
}

const CSV_DIALECT_LABELS = {
    chrome: "Chrome",
    bitwarden: "Bitwarden",
    "1password": "1Password",
    keepass: "KeePass / KeePassXC",
    generic: "Generic Password CSV",
};

async function showCsvImportModal(parsedCsv) {
    const body = document.createElement("div");
    body.id = "csv-import-modal";
    body.className = "modal-text csv-import-modal";

    const dialectLabel = CSV_DIALECT_LABELS[parsedCsv.dialect] || parsedCsv.dialect;
    const summaryEl = document.createElement("div");
    summaryEl.id = "csv-detected-format";
    summaryEl.className = "csv-summary-bar";
    summaryEl.textContent =
        `Detected format: ${dialectLabel} · ${parsedCsv.entries.length} login${parsedCsv.entries.length === 1 ? "" : "s"} ready to import` +
        (parsedCsv.skippedCount > 0 ? ` (${parsedCsv.skippedCount} skipped)` : "");
    body.appendChild(summaryEl);

    const modeWrap = document.createElement("div");
    modeWrap.className = "radio-group csv-mode-group";

    const makeModeRadio = (id, value, labelText, checked) => {
        const label = document.createElement("label");
        label.className = "radio-option";
        const radio = document.createElement("input");
        radio.type = "radio";
        radio.name = "csv-import-mode";
        radio.id = id;
        radio.value = value;
        radio.checked = checked;
        const span = document.createElement("span");
        span.textContent = labelText;
        label.append(radio, span);
        return { label, radio };
    };

    const perNoteOpt = makeModeRadio("csv-mode-per-note", "per-note", "One encrypted note per login", true);
    const combinedOpt = makeModeRadio("csv-mode-combined", "combined", "Single combined note", false);
    modeWrap.append(perNoteOpt.label, combinedOpt.label);
    body.appendChild(modeWrap);

    const tableWrap = document.createElement("div");
    tableWrap.className = "csv-preview-wrap";

    const table = document.createElement("table");
    table.className = "csv-preview-table";

    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");

    const thCheck = document.createElement("th");
    const selectAllCb = document.createElement("input");
    selectAllCb.type = "checkbox";
    selectAllCb.id = "csv-select-all";
    selectAllCb.checked = true;
    selectAllCb.setAttribute("aria-label", "Select all rows");
    thCheck.appendChild(selectAllCb);
    headRow.appendChild(thCheck);

    for (const colTitle of ["Title", "Username", "URL", "Password", "2FA"]) {
        const th = document.createElement("th");
        th.scope = "col";
        th.textContent = colTitle;
        headRow.appendChild(th);
    }
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = document.createElement("tbody");
    const rowCheckboxes = [];
    parsedCsv.entries.forEach((entry, idx) => {
        const tr = document.createElement("tr");
        tr.dataset.csvIndex = String(idx);

        const tdCheck = document.createElement("td");
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.className = "csv-row-checkbox";
        cb.checked = true;
        cb.setAttribute("aria-label", `Select ${entry.title || "row " + (idx + 1)}`);
        tdCheck.appendChild(cb);
        rowCheckboxes.push(cb);

        const tdTitle = document.createElement("td");
        tdTitle.textContent = entry.title || "Imported Note";

        const tdUser = document.createElement("td");
        tdUser.textContent = entry.username || "—";

        const tdUrl = document.createElement("td");
        tdUrl.textContent = entry.url || "—";

        const tdPass = document.createElement("td");
        tdPass.className = "csv-masked-pwd";
        tdPass.textContent = entry.password ? "••••••••" : "—";

        const tdTotp = document.createElement("td");
        tdTotp.textContent = entry.totp ? "Yes" : "—";

        tr.append(tdCheck, tdTitle, tdUser, tdUrl, tdPass, tdTotp);
        tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    tableWrap.appendChild(table);
    body.appendChild(tableWrap);

    selectAllCb.addEventListener("change", () => {
        const next = selectAllCb.checked;
        rowCheckboxes.forEach((cb) => { cb.checked = next; });
    });

    const errEl = document.createElement("div");
    errEl.id = "csv-import-error";
    errEl.className = "inline-error";
    body.appendChild(errEl);

    return buildModal({
        title: "Import Passwords from CSV",
        body,
        buttons: [
            { label: "Cancel", value: null, variant: "btn-tonal", isCancel: true },
            {
                label: "Import Selected",
                variant: "btn-filled",
                primary: true,
                onClick: () => {
                    errEl.textContent = "";
                    const selectedIndices = [];
                    rowCheckboxes.forEach((cb, idx) => {
                        if (cb.checked) selectedIndices.push(idx);
                    });
                    if (selectedIndices.length === 0) {
                        errEl.textContent = "Select at least one entry to import.";
                        return undefined;
                    }
                    return {
                        mode: combinedOpt.radio.checked ? "combined" : "per-note",
                        selectedIndices,
                    };
                },
            },
        ],
    });
}

function scrubParsedCsvEntries(parsedCsv) {
    if (!parsedCsv || !Array.isArray(parsedCsv.entries)) return;
    for (const entry of parsedCsv.entries) {
        if (!entry || typeof entry !== "object") continue;
        entry.title = "";
        entry.url = "";
        entry.username = "";
        entry.password = "";
        entry.totp = "";
        entry.notes = "";
        entry.folder = "";
    }
    parsedCsv.entries.length = 0;
}

async function onCsvImportFile(e, refreshOfflineUi) {
    const file = e.target.files && e.target.files[0];
    e.target.value = "";
    if (!file || state.mode === "offline") return;

    let parsedCsv = null;
    try {
        const text = await file.text();
        parsedCsv = parsePasswordManagerCsv(text);
    } catch (err) {
        await showAlert((err && err.message) || "Could not parse the selected CSV file.", "CSV Import Error");
        return;
    }

    if (!parsedCsv.entries || parsedCsv.entries.length === 0) {
        await showAlert("No importable login entries were found in this CSV file.", "CSV Import");
        return;
    }

    try {
        const selection = await showCsvImportModal(parsedCsv);
        if (!selection) return;

        const selectedEntries = selection.selectedIndices.map((i) => parsedCsv.entries[i]).filter(Boolean);
        if (selectedEntries.length === 0) return;

        const createdCount = await withStatus("Encrypting & importing passwords...", async () => {
            const existing = await listChildren(state.folders.entries);
            const usedLower = new Set(existing.map((f) => String(f.name || "").toLowerCase()));
            const pickUniqueName = (base) => {
                const clean = String(base || "Imported Note").trim() || "Imported Note";
                let candidate = clean;
                let n = 2;
                while (usedLower.has(candidate.toLowerCase())) {
                    candidate = `${clean} (${n++})`;
                }
                usedLower.add(candidate.toLowerCase());
                return candidate;
            };

            const fp = filePassword();
            if (selection.mode === "combined") {
                const noteName = pickUniqueName("Imported Passwords");
                const html = formatCombinedEntriesAsNoteHtml(selectedEntries, noteName);
                const stamp = nowStamp();
                const meta = {
                    DateTimeCreated: stamp,
                    DateTimeModified: stamp,
                    CreationMethod: "new",
                    FileType: "richtext",
                };
                const cipher = encryptVerified(html, fp);
                await createTextFile(noteName, cipher, state.folders.entries, meta);
                return 1;
            }

            let count = 0;
            for (const entry of selectedEntries) {
                const noteName = pickUniqueName(entry.title || "Imported Note");
                const html = formatEntryAsNoteHtml(entry);
                const stamp = nowStamp();
                const meta = {
                    DateTimeCreated: stamp,
                    DateTimeModified: stamp,
                    CreationMethod: "new",
                    FileType: "richtext",
                };
                const cipher = encryptVerified(html, fp);
                await createTextFile(noteName, cipher, state.folders.entries, meta);
                count++;
            }
            return count;
        });

        await syncLocalVaultIfTrusted(refreshOfflineUi);
        await showAlert(
            selection.mode === "combined"
                ? `Imported ${selectedEntries.length} login(s) into 1 encrypted note.`
                : `Imported ${createdCount} encrypted note(s) into your vault.`,
            "CSV Import Complete"
        );
    } catch (err) {
        console.error("CSV import failed", err);
        await showAlert("Could not import the CSV file right now. Please try again.", "CSV Import Failed");
    } finally {
        scrubParsedCsvEntries(parsedCsv);
    }
}

// ---- Privacy-Safe Breached & Reused Password Audit (#13) --------------------

const LEGACY_META_BEGIN = "[metadata begin]";
const LEGACY_META_END = "[metadata end]";

function stripLegacyMetaHeader(text) {
    if (typeof text !== "string") return "";
    const b = text.indexOf(LEGACY_META_BEGIN);
    const e = text.indexOf(LEGACY_META_END);
    if (b === -1 || e === -1 || e < b) return text;
    let rest = text.slice(e + LEGACY_META_END.length);
    if (rest.startsWith("\r\n")) rest = rest.slice(2);
    else if (rest.startsWith("\n")) rest = rest.slice(1);
    return rest;
}

async function collectNotesForAudit() {
    const fp = filePassword();
    if (!fp) return { notes: [], skippedSensitive: 0 };

    const notes = [];
    const seenIds = new Set();
    let skippedSensitive = 0;

    if (state.mode === "offline") {
        const manifest = await readDecryptedManifest(fp, state.activeAccountKey);
        const list = manifest && Array.isArray(manifest.entries) ? manifest.entries : [];
        for (const f of list) {
            const props = f.appProperties || {};
            if (props.Sensitive === "yes") {
                skippedSensitive++;
                continue;
            }
            if (props.FileType && props.FileType !== "richtext") continue;

            if (state.ramNoteTexts && state.ramNoteTexts.has(f.id)) {
                notes.push({ id: f.id, name: f.name, text: state.ramNoteTexts.get(f.id) });
                seenIds.add(f.id);
                continue;
            }
            if (f.cached === false || !f.localKey) continue;
            try {
                const cipher = await readCachedEntryCipher(f.localKey, state.activeAccountKey);
                if (typeof cipher !== "string") continue;
                const stored = decryptData(cipher, fp);
                if (isSensitiveContent(stored)) {
                    skippedSensitive++;
                    continue;
                }
                const content = props.FileType ? stored : stripLegacyMetaHeader(stored);
                if (content.trimStart().startsWith("data:")) continue;
                if (state.ramNoteTexts) state.ramNoteTexts.set(f.id, content);
                notes.push({ id: f.id, name: f.name, text: content });
                seenIds.add(f.id);
            } catch (_) {
                /* skip unreadable cached note */
            }
        }
    } else if (state.folders.entries) {
        const list = await listChildren(state.folders.entries);
        for (const f of list) {
            const props = f.appProperties || {};
            if (props.Sensitive === "yes") {
                skippedSensitive++;
                continue;
            }
            if (props.FileType && props.FileType !== "richtext") continue;

            if (state.ramNoteTexts && state.ramNoteTexts.has(f.id)) {
                notes.push({ id: f.id, name: f.name, text: state.ramNoteTexts.get(f.id) });
                seenIds.add(f.id);
                continue;
            }
            try {
                const cipher = await downloadText(f.id);
                const stored = decryptData(cipher, fp);
                if (isSensitiveContent(stored)) {
                    skippedSensitive++;
                    continue;
                }
                const content = props.FileType ? stored : stripLegacyMetaHeader(stored);
                if (content.trimStart().startsWith("data:")) continue;
                if (state.ramNoteTexts) state.ramNoteTexts.set(f.id, content);
                notes.push({ id: f.id, name: f.name, text: content });
                seenIds.add(f.id);
            } catch (_) {
                /* skip unreadable note */
            }
        }
    }

    // Include currently unlocked note if present in RAM and not already added.
    if (
        state.currentNoteId &&
        !seenIds.has(state.currentNoteId) &&
        state.ramNoteTexts &&
        state.ramNoteTexts.has(state.currentNoteId)
    ) {
        const text = state.ramNoteTexts.get(state.currentNoteId);
        if (typeof text === "string" && !isSensitiveContent(text)) {
            notes.push({ id: state.currentNoteId, name: "Current note", text });
        }
    }

    return { notes, skippedSensitive };
}

function buildAuditTable(captionText, headers, rows) {
    const table = document.createElement("table");
    table.className = "audit-table";

    if (captionText) {
        const caption = document.createElement("caption");
        caption.className = "audit-table-caption";
        caption.textContent = captionText;
        table.appendChild(caption);
    }

    const thead = document.createElement("thead");
    const headTr = document.createElement("tr");
    for (const h of headers) {
        const th = document.createElement("th");
        th.scope = "col";
        th.textContent = h;
        headTr.appendChild(th);
    }
    thead.appendChild(headTr);
    table.appendChild(thead);

    const tbody = document.createElement("tbody");
    for (const r of rows) {
        const tr = document.createElement("tr");
        for (const cell of r) {
            const td = document.createElement("td");
            td.textContent = cell;
            tr.appendChild(td);
        }
        tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    return table;
}

function renderLocalAuditResults(container, audit, skippedSensitive) {
    container.textContent = "";
    container.hidden = false;

    const summary = document.createElement("div");
    summary.id = "audit-local-summary";
    summary.className = "audit-summary-row";

    const checkedSpan = document.createElement("span");
    checkedSpan.className = "audit-stat";
    checkedSpan.textContent = `Checked: ${audit.totalChecked}`;

    const weakSpan = document.createElement("span");
    weakSpan.className = "audit-stat" + (audit.weak.length > 0 ? " is-warn" : " is-ok");
    weakSpan.textContent = `Weak: ${audit.weak.length}`;

    const reusedSpan = document.createElement("span");
    reusedSpan.className = "audit-stat" + (audit.reusedGroups.length > 0 ? " is-warn" : " is-ok");
    reusedSpan.textContent = `Reused groups: ${audit.reusedGroups.length}`;

    summary.append(checkedSpan, weakSpan, reusedSpan);
    container.appendChild(summary);

    if (skippedSensitive > 0) {
        const skippedNote = document.createElement("p");
        skippedNote.className = "muted small audit-note";
        skippedNote.textContent =
            `Skipped ${skippedSensitive} locked sensitive note${skippedSensitive === 1 ? "" : "s"} (never decrypted silently).`;
        container.appendChild(skippedNote);
    }

    if (audit.totalChecked === 0) {
        const empty = document.createElement("p");
        empty.className = "muted small audit-note";
        empty.textContent = "No labeled passwords, PINs, or masked secrets found in normal notes.";
        container.appendChild(empty);
        return;
    }

    if (audit.weak.length === 0 && audit.reusedGroups.length === 0) {
        const okMsg = document.createElement("p");
        okMsg.className = "audit-ok-msg";
        okMsg.textContent = "All audited passwords look strong and unique.";
        container.appendChild(okMsg);
        return;
    }

    if (audit.weak.length > 0) {
        const rows = audit.weak.map((w) => [
            w.noteName || "Untitled",
            w.label || "Password",
            w.reasons.join("; "),
        ]);
        container.appendChild(
            buildAuditTable("Weak Passwords & PINs", ["Note", "Field", "Issues"], rows)
        );
    }

    if (audit.reusedGroups.length > 0) {
        const rows = audit.reusedGroups.map((g, idx) => [
            `Group ${idx + 1}`,
            `${g.count} entries`,
            g.entries.map((e) => `${e.noteName} (${e.label})`).join(", "),
        ]);
        container.appendChild(
            buildAuditTable("Reused Passwords", ["Group", "Count", "Affected Notes"], rows)
        );
    }
}

function renderHibpAuditResults(container, hibpRes) {
    const existing = container.querySelector("#audit-hibp-results");
    if (existing) existing.remove();

    const section = document.createElement("div");
    section.id = "audit-hibp-results";
    section.className = "audit-hibp-results";

    const heading = document.createElement("div");
    heading.className = "audit-subheading";
    heading.textContent = "Have I Been Pwned (k-Anonymity) Results";
    section.appendChild(heading);

    const meta = document.createElement("p");
    meta.className = "muted small audit-note";
    meta.textContent =
        `Checked ${hibpRes.checkedCount} password(s) using ${hibpRes.prefixesQueried} unique 5-char SHA-1 prefix(es) with Add-Padding.`;
    section.appendChild(meta);

    if (hibpRes.breached.length === 0) {
        const okMsg = document.createElement("p");
        okMsg.className = "audit-ok-msg";
        okMsg.textContent = "Good news: 0 passwords matched known public data breaches.";
        section.appendChild(okMsg);
    } else {
        const rows = hibpRes.breached.map((b) => [
            b.noteName || "Untitled",
            b.label || "Password",
            `${b.count.toLocaleString()} exposure${b.count === 1 ? "" : "s"}`,
        ]);
        section.appendChild(
            buildAuditTable("Breached Passwords Found", ["Note", "Field", "Breach Count"], rows)
        );
    }

    container.hidden = false;
    container.appendChild(section);
}

async function onRunLocalPasswordAudit(refs) {
    refs.auditPasswordsBtn.disabled = true;
    try {
        const { audit, skippedSensitive } = await withStatus("Auditing passwords locally...", async () => {
            const collected = await collectNotesForAudit();
            const res = await runLocalPasswordAudit(collected.notes);
            return { audit: res, skippedSensitive: collected.skippedSensitive };
        });
        if (!refs.auditResults.isConnected) return;
        lastAuditCandidates = audit.candidates;
        renderLocalAuditResults(refs.auditResults, audit, skippedSensitive);
    } catch (e) {
        console.error("Local password audit failed", e);
        await showAlert("Could not complete the local password audit. Please try again.", "Password Audit");
    } finally {
        if (refs.auditPasswordsBtn.isConnected) {
            refs.auditPasswordsBtn.disabled = false;
        }
    }
}

async function onRunHibpBreachCheck(refs) {
    if (state.mode === "offline") return;

    const confirmed = await showConfirm(
        "Check your saved passwords against Have I Been Pwned using strict k-Anonymity?\n\n" +
        "• Passwords are hashed locally with SHA-1 in RAM.\n" +
        "• ONLY the first 5 characters of each hash prefix are sent to api.pwnedpasswords.com with Add-Padding: true.\n" +
        "• Plaintext passwords and full hashes NEVER leave your device.\n" +
        "• Locked sensitive notes are skipped.",
        "Check Breaches (HIBP)"
    );
    if (!confirmed) return;

    refs.auditHibpBtn.disabled = true;
    refs.auditPasswordsBtn.disabled = true;
    try {
        const { audit, skippedSensitive, hibpRes } = await withStatus("Checking HIBP breach prefixes...", async () => {
            const collected = await collectNotesForAudit();
            const localRes = await runLocalPasswordAudit(collected.notes);
            const breachRes = await runHibpBreachCheck(localRes.candidates);
            return {
                audit: localRes,
                skippedSensitive: collected.skippedSensitive,
                hibpRes: breachRes,
            };
        });
        if (!refs.auditResults.isConnected) return;
        lastAuditCandidates = audit.candidates;
        renderLocalAuditResults(refs.auditResults, audit, skippedSensitive);
        renderHibpAuditResults(refs.auditResults, hibpRes);
    } catch (e) {
        console.error("HIBP breach check failed", e);
        await showAlert(
            "Could not check Have I Been Pwned right now. Please verify your internet connection and try again.",
            "Breach Check Failed"
        );
    } finally {
        if (refs.auditPasswordsBtn.isConnected) refs.auditPasswordsBtn.disabled = false;
        if (refs.auditHibpBtn.isConnected && state.mode !== "offline") refs.auditHibpBtn.disabled = false;
    }
}

// --- Phase 4 Wave 7: Duplicate Login Detector (#33) -------------------------

async function collectNotesForDuplicateAudit() {
    const fp = filePassword();
    if (!fp) return { items: [], skippedUncachedCount: 0 };

    const items = [];
    let skippedUncachedCount = 0;
    const trashedObj =
        state.settingsJson &&
        state.settingsJson.trashed_notes &&
        typeof state.settingsJson.trashed_notes === "object"
            ? state.settingsJson.trashed_notes
            : null;

    let rawFiles = [];
    if (state.mode === "offline") {
        const manifest = await readDecryptedManifest(fp, state.activeAccountKey);
        rawFiles = manifest && Array.isArray(manifest.entries) ? manifest.entries : [];
    } else if (state.folders && state.folders.entries) {
        rawFiles = await listChildren(state.folders.entries);
    }

    for (const f of rawFiles) {
        if (!f || !f.id) continue;
        if (trashedObj && Object.prototype.hasOwnProperty.call(trashedObj, f.id)) continue;

        const props = f.appProperties || f.meta || {};
        const isSens = props.Sensitive === "yes";
        const isBin = Boolean(props.FileType && props.FileType !== "richtext");

        if (isBin) {
            items.push({
                id: f.id,
                name: f.name || "Untitled",
                html: "",
                isSensitive: isSens,
                isUnlocked: false,
                isBinary: true,
            });
            continue;
        }

        if (isSens) {
            const isUnlockedInRam = Boolean(
                state.currentNoteId === f.id &&
                state.ramNoteTexts &&
                state.ramNoteTexts.has(f.id)
            );
            const ramHtml = isUnlockedInRam ? state.ramNoteTexts.get(f.id) : "";
            if (isUnlockedInRam && typeof ramHtml === "string" && !isSensitiveContent(ramHtml)) {
                items.push({
                    id: f.id,
                    name: f.name || "Untitled",
                    html: ramHtml,
                    isSensitive: true,
                    isUnlocked: true,
                    isBinary: false,
                });
            } else {
                items.push({
                    id: f.id,
                    name: f.name || "Untitled",
                    html: "",
                    isSensitive: true,
                    isUnlocked: false,
                    isBinary: false,
                });
            }
            continue;
        }

        if (state.ramNoteTexts && state.ramNoteTexts.has(f.id)) {
            const cachedHtml = state.ramNoteTexts.get(f.id);
            if (typeof cachedHtml === "string") {
                if (cachedHtml.trimStart().startsWith("data:")) {
                    items.push({
                        id: f.id,
                        name: f.name || "Untitled",
                        html: "",
                        isSensitive: false,
                        isUnlocked: false,
                        isBinary: true,
                    });
                } else {
                    items.push({
                        id: f.id,
                        name: f.name || "Untitled",
                        html: cachedHtml,
                        isSensitive: false,
                        isUnlocked: true,
                        isBinary: false,
                    });
                }
                continue;
            }
        }

        if (state.mode === "offline") {
            if (f.cached === false || !f.localKey) {
                skippedUncachedCount++;
                continue;
            }
            try {
                const cipher = await readCachedEntryCipher(f.localKey, state.activeAccountKey);
                if (typeof cipher !== "string") {
                    skippedUncachedCount++;
                    continue;
                }
                const stored = decryptData(cipher, fp);
                if (isSensitiveContent(stored)) {
                    items.push({
                        id: f.id,
                        name: f.name || "Untitled",
                        html: "",
                        isSensitive: true,
                        isUnlocked: false,
                        isBinary: false,
                    });
                    continue;
                }
                const content = props.FileType ? stored : stripLegacyMetaHeader(stored);
                if (content.trimStart().startsWith("data:")) {
                    items.push({
                        id: f.id,
                        name: f.name || "Untitled",
                        html: "",
                        isSensitive: false,
                        isUnlocked: false,
                        isBinary: true,
                    });
                    continue;
                }
                if (state.ramNoteTexts) state.ramNoteTexts.set(f.id, content);
                items.push({
                    id: f.id,
                    name: f.name || "Untitled",
                    html: content,
                    isSensitive: false,
                    isUnlocked: true,
                    isBinary: false,
                });
            } catch (_) {
                /* skip unreadable cached note */
            }
        } else {
            try {
                const cipher = await downloadText(f.id);
                const stored = decryptData(cipher, fp);
                if (isSensitiveContent(stored)) {
                    items.push({
                        id: f.id,
                        name: f.name || "Untitled",
                        html: "",
                        isSensitive: true,
                        isUnlocked: false,
                        isBinary: false,
                    });
                    continue;
                }
                const content = props.FileType ? stored : stripLegacyMetaHeader(stored);
                if (content.trimStart().startsWith("data:")) {
                    items.push({
                        id: f.id,
                        name: f.name || "Untitled",
                        html: "",
                        isSensitive: false,
                        isUnlocked: false,
                        isBinary: true,
                    });
                    continue;
                }
                if (state.ramNoteTexts) state.ramNoteTexts.set(f.id, content);
                items.push({
                    id: f.id,
                    name: f.name || "Untitled",
                    html: content,
                    isSensitive: false,
                    isUnlocked: true,
                    isBinary: false,
                });
            } catch (_) {
                /* skip unreadable remote note */
            }
        }
    }

    return { items, skippedUncachedCount };
}

function openDuplicateDiffModal(leftItem, rightItem) {
    if (activeDupDiffClose) {
        try { activeDupDiffClose(); } catch (_) {}
        activeDupDiffClose = null;
    }

    const dialog = document.createElement("dialog");
    dialog.id = "dup-diff-modal";
    dialog.className = "modal-dialog dup-diff-dialog";
    dialog.setAttribute("aria-labelledby", "dup-diff-title");

    const shell = document.createElement("div");
    shell.className = "native-modal-card dup-diff-card";

    const titleEl = document.createElement("h1");
    titleEl.id = "dup-diff-title";
    titleEl.className = "modal-title";
    titleEl.textContent = "Compare Duplicate Notes";

    const subtitleEl = document.createElement("p");
    subtitleEl.className = "muted small dup-diff-subtitle";
    subtitleEl.textContent = `Comparing "${leftItem.name || "Untitled"}" vs "${rightItem.name || "Untitled"}"`;

    const diffResult = computeLineDiff(
        htmlToDiffLines(leftItem.html || ""),
        htmlToDiffLines(rightItem.html || "")
    );

    const summaryEl = document.createElement("div");
    summaryEl.className = "diff-summary";
    if (diffResult.added === 0 && diffResult.removed === 0) {
        summaryEl.textContent = "These two notes have identical text content.";
    } else {
        const addBadge = document.createElement("span");
        addBadge.className = "diff-stat-add";
        addBadge.textContent = `+${diffResult.added} added`;
        const sep1 = document.createTextNode(" \u00b7 ");
        const delBadge = document.createElement("span");
        delBadge.className = "diff-stat-del";
        delBadge.textContent = `-${diffResult.removed} removed`;
        const sep2 = document.createTextNode(" \u00b7 ");
        const sameBadge = document.createElement("span");
        sameBadge.className = "muted";
        sameBadge.textContent = `${diffResult.unchanged} unchanged`;
        summaryEl.append(addBadge, sep1, delBadge, sep2, sameBadge);
    }

    const linesEl = document.createElement("div");
    linesEl.className = "diff-lines";
    linesEl.setAttribute("role", "region");
    linesEl.setAttribute("aria-label", "Line-by-line note comparison");

    if (diffResult.lines.length === 0) {
        const emptyRow = document.createElement("div");
        emptyRow.className = "diff-empty muted small";
        emptyRow.textContent = "Both notes are empty.";
        linesEl.appendChild(emptyRow);
    } else {
        for (const item of diffResult.lines) {
            const row = document.createElement("div");
            row.className = `diff-line diff-line-${item.type}`;
            row.dataset.diffType = item.type;

            const oldNum = document.createElement("span");
            oldNum.className = "diff-gutter";
            oldNum.textContent = item.oldLine != null ? String(item.oldLine) : "";

            const newNum = document.createElement("span");
            newNum.className = "diff-gutter";
            newNum.textContent = item.newLine != null ? String(item.newLine) : "";

            const sign = document.createElement("span");
            sign.className = "diff-sign";
            sign.textContent = item.type === "add" ? "+" : item.type === "del" ? "-" : " ";

            const text = document.createElement("span");
            text.className = "diff-text";
            text.textContent = item.text || " ";

            row.append(oldNum, newNum, sign, text);
            linesEl.appendChild(row);
        }
    }

    const actions = document.createElement("div");
    actions.className = "modal-actions";

    const closeBtn = document.createElement("button");
    closeBtn.id = "btn-dup-diff-close";
    closeBtn.type = "button";
    closeBtn.className = "btn btn-filled";
    closeBtn.textContent = "Close";
    closeBtn.setAttribute("autofocus", "");
    actions.appendChild(closeBtn);

    shell.append(titleEl, subtitleEl, summaryEl, linesEl, actions);
    dialog.appendChild(shell);

    let closed = false;
    const cleanup = () => {
        if (closed) return;
        closed = true;
        dialog.removeEventListener("cancel", onCancel);
        dialog.removeEventListener("close", cleanup);
        dialog.returnValue = "";
        linesEl.replaceChildren();
        if (dialog.open && typeof dialog.close === "function") {
            try { dialog.close(); } catch (_) {}
        }
        dialog.remove();
        if (activeDupDiffClose === cleanup) activeDupDiffClose = null;
    };
    const onCancel = (e) => {
        if (e && typeof e.preventDefault === "function") e.preventDefault();
        cleanup();
    };

    closeBtn.addEventListener("click", cleanup);
    dialog.addEventListener("cancel", onCancel);
    dialog.addEventListener("close", cleanup);

    activeDupDiffClose = cleanup;
    document.body.appendChild(dialog);
    if (typeof dialog.showModal === "function") {
        dialog.showModal();
    } else {
        dialog.setAttribute("open", "");
    }
}

async function trashNoteFromDuplicateAudit(item, refs, hooks) {
    if (!item || !item.id || state.mode === "offline") return;

    const trashDays = resolveTrashDays(state.settingsJson);
    const noteId = item.id;
    const noteName = item.name || "Untitled";
    const confirmed = trashDays > 0
        ? await showConfirm(
            `Move '${noteName}' to Trash? It will be kept for ${trashDays} days before permanent deletion.`,
            "Move to Trash"
        )
        : await showConfirm(`Delete "${noteName}"? This cannot be undone.`, "Delete note");
    if (!confirmed) return;

    try {
        await withStatus(trashDays > 0 ? "Moving to Trash..." : "Deleting...", async () => {
            if (trashDays > 0) {
                const trashId = state.trashFolderId || (state.trashFolderId = await ensureTrashFolder(state.folders.manager));
                await moveFile(noteId, trashId, state.folders.entries);
            } else {
                await deleteFile(noteId);
            }

            if (state.trustedDevice && isLocalVaultSupported()) {
                await cacheDeletedNote({
                    accountKey: state.activeAccountKey,
                    filePassword: filePassword(),
                    id: noteId,
                }).catch(() => {});
            }
            if (isLocalVaultSupported()) {
                await deleteEditDraft(noteId, state.activeAccountKey).catch(() => {});
            }

            const prevSettings = state.settingsJson || { ...DEFAULT_SETTINGS };
            const nextSettings = { ...prevSettings };
            let settingsChanged = false;

            if (Array.isArray(prevSettings.pinned_ids) && prevSettings.pinned_ids.includes(noteId)) {
                const pruned = prevSettings.pinned_ids.filter((id) => id !== noteId);
                if (pruned.length > 0) nextSettings.pinned_ids = pruned;
                else delete nextSettings.pinned_ids;
                settingsChanged = true;
            }
            if (
                prevSettings.note_tags &&
                typeof prevSettings.note_tags === "object" &&
                Object.prototype.hasOwnProperty.call(prevSettings.note_tags, noteId)
            ) {
                const nextTags = { ...prevSettings.note_tags };
                delete nextTags[noteId];
                if (Object.keys(nextTags).length > 0) nextSettings.note_tags = nextTags;
                else delete nextSettings.note_tags;
                settingsChanged = true;
            }
            if (
                prevSettings.note_expiries &&
                typeof prevSettings.note_expiries === "object" &&
                Object.prototype.hasOwnProperty.call(prevSettings.note_expiries, noteId)
            ) {
                const nextExp = { ...prevSettings.note_expiries };
                delete nextExp[noteId];
                if (Object.keys(nextExp).length > 0) nextSettings.note_expiries = nextExp;
                else delete nextSettings.note_expiries;
                settingsChanged = true;
            }
            if (Array.isArray(prevSettings.offline_selected_ids) && prevSettings.offline_selected_ids.includes(noteId)) {
                const pruned = prevSettings.offline_selected_ids.filter((id) => id !== noteId);
                if (pruned.length > 0) nextSettings.offline_selected_ids = pruned;
                else delete nextSettings.offline_selected_ids;
                settingsChanged = true;
            }
            if (prevSettings.scratchpad_note_id === noteId) {
                delete nextSettings.scratchpad_note_id;
                settingsChanged = true;
            }
            if (trashDays > 0) {
                const prevTrash =
                    nextSettings.trashed_notes &&
                    typeof nextSettings.trashed_notes === "object" &&
                    !Array.isArray(nextSettings.trashed_notes)
                        ? { ...nextSettings.trashed_notes }
                        : {};
                prevTrash[noteId] = {
                    name: noteName,
                    deletedAt: new Date().toISOString(),
                    sensitive: Boolean(item.isSensitive),
                };
                nextSettings.trashed_notes = prevTrash;
                settingsChanged = true;
            }

            if (settingsChanged) {
                const cipher = encryptVerified(JSON.stringify(nextSettings), filePassword());
                await upsertTextFile(SETTINGS_FILE_NAME, cipher, state.folders.config, appMetaProps("settings"));
                state.settingsJson = nextSettings;
                if (state.trustedDevice && isLocalVaultSupported()) {
                    await cacheUpdatedSettings({
                        accountKey: state.activeAccountKey,
                        filePassword: filePassword(),
                        settingsCipher: cipher,
                        settingsJson: nextSettings,
                    }).catch(() => {});
                    state.lastSyncAt = Date.now();
                }
            }
        });

        if (state.ramNoteTexts) state.ramNoteTexts.delete(noteId);
        if (Array.isArray(state.entries)) {
            state.entries = state.entries.filter((e) => e && e.id !== noteId);
        }
        if (Array.isArray(state.recentNoteIds)) {
            state.recentNoteIds = state.recentNoteIds.filter((id) => id !== noteId);
        }
        if (hooks && hooks.selectiveState) {
            hooks.selectiveState.entries = (hooks.selectiveState.entries || []).filter((e) => e && e.id !== noteId);
            if (hooks.selectiveState.selectedIds instanceof Set) {
                hooks.selectiveState.selectedIds.delete(noteId);
            }
        }
        if (hooks && typeof hooks.renderSelectivePicker === "function") hooks.renderSelectivePicker();
        if (hooks && typeof hooks.renderScratchpadSelect === "function") {
            hooks.renderScratchpadSelect(state.settingsJson && state.settingsJson.scratchpad_note_id);
        }

        if (lastDuplicateAuditState && Array.isArray(lastDuplicateAuditState.items)) {
            lastDuplicateAuditState.items = lastDuplicateAuditState.items.filter((x) => x && x.id !== noteId);
            lastDuplicateAuditState.result = findDuplicateLoginClusters(lastDuplicateAuditState.items);
            if (refs.dupAuditResults && refs.dupAuditResults.isConnected) {
                renderDuplicateAuditResults(refs, lastDuplicateAuditState, hooks);
            }
        }
        await flashStatus(trashDays > 0 ? "Moved to Trash" : "Note deleted", 1000);
    } catch (err) {
        console.error("Failed to trash duplicate note", err);
        await showAlert(
            trashDays > 0 ? "Could not move the note to Trash." : "Could not delete the note.",
            "Error"
        );
    }
}

function renderDuplicateAuditResults(refs, auditState, hooks) {
    const container = refs.dupAuditResults;
    if (!container || !container.isConnected) return;

    const result = auditState && auditState.result ? auditState.result : {
        clusters: [],
        scannedCount: 0,
        skippedSensitiveCount: 0,
        skippedBinaryCount: 0,
    };
    const skippedUncachedCount = Number(auditState && auditState.skippedUncachedCount) || 0;

    container.textContent = "";
    container.hidden = false;

    const summary = document.createElement("div");
    summary.id = "dup-audit-summary";
    summary.className = "audit-summary-row";

    const groupsStat = document.createElement("span");
    groupsStat.className = "audit-stat" + (result.clusters.length > 0 ? " is-warn" : " is-ok");
    groupsStat.textContent = `Duplicate groups: ${result.clusters.length}`;

    const scannedStat = document.createElement("span");
    scannedStat.className = "audit-stat";
    scannedStat.textContent = `Scanned: ${result.scannedCount}`;

    summary.append(groupsStat, scannedStat);
    container.appendChild(summary);

    const skippedParts = [];
    if (result.skippedSensitiveCount > 0) {
        skippedParts.push(
            `${result.skippedSensitiveCount} locked sensitive note${result.skippedSensitiveCount === 1 ? "" : "s"}`
        );
    }
    if (result.skippedBinaryCount > 0) {
        skippedParts.push(
            `${result.skippedBinaryCount} binary file${result.skippedBinaryCount === 1 ? "" : "s"}`
        );
    }
    if (skippedUncachedCount > 0) {
        skippedParts.push(
            `${skippedUncachedCount} uncached offline note${skippedUncachedCount === 1 ? "" : "s"}`
        );
    }
    if (skippedParts.length > 0) {
        const skippedNote = document.createElement("p");
        skippedNote.className = "muted small audit-note";
        skippedNote.textContent = `Skipped ${skippedParts.join(", ")}.`;
        container.appendChild(skippedNote);
    }

    if (result.clusters.length === 0) {
        const okMsg = document.createElement("p");
        okMsg.className = "audit-ok-msg";
        okMsg.textContent = "No duplicate login notes found.";
        container.appendChild(okMsg);
        return;
    }

    const isOffline = state.mode === "offline";
    const trashDays = resolveTrashDays(state.settingsJson);

    for (const cluster of result.clusters) {
        const card = document.createElement("div");
        card.className = "dup-cluster-card";
        card.dataset.clusterId = cluster.id;

        const header = document.createElement("div");
        header.className = "dup-cluster-header";

        const reasonBadge = document.createElement("span");
        reasonBadge.className = "dup-reason-badge";
        reasonBadge.textContent = cluster.reasonLabel;

        const matchDetail = document.createElement("span");
        matchDetail.className = "dup-match-detail";
        matchDetail.textContent = cluster.matchDetail;

        header.append(reasonBadge, matchDetail);
        card.appendChild(header);

        const list = document.createElement("div");
        list.className = "dup-cluster-items";

        cluster.items.forEach((item, idx) => {
            const row = document.createElement("div");
            row.className = "dup-item-row";
            row.dataset.noteId = item.id;

            const info = document.createElement("div");
            info.className = "dup-item-info";

            const nameEl = document.createElement("div");
            nameEl.className = "dup-item-name";
            nameEl.textContent = item.name || "Untitled";
            info.appendChild(nameEl);

            const metaBits = [];
            if (item.domain) metaBits.push(item.domain);
            if (item.username) metaBits.push(item.username);
            if (metaBits.length > 0) {
                const metaEl = document.createElement("div");
                metaEl.className = "dup-item-meta muted small";
                metaEl.textContent = metaBits.join(" \u00b7 ");
                info.appendChild(metaEl);
            }

            const rowActions = document.createElement("div");
            rowActions.className = "dup-item-actions";

            const compareBtn = document.createElement("button");
            compareBtn.type = "button";
            compareBtn.className = "btn btn-tonal btn-sm btn-dup-compare";
            compareBtn.textContent = "Compare Diff";
            compareBtn.addEventListener("click", () => {
                const primary = cluster.items[0];
                const peer = idx === 0 ? cluster.items[1] : primary;
                if (!peer) return;
                openDuplicateDiffModal(idx === 0 ? item : primary, idx === 0 ? peer : item);
            });

            const trashBtn = document.createElement("button");
            trashBtn.type = "button";
            trashBtn.className = "btn btn-danger btn-sm btn-dup-trash";
            trashBtn.textContent = trashDays > 0 ? "Move to Trash" : "Delete";
            trashBtn.disabled = isOffline;
            if (isOffline) {
                trashBtn.title = "Connect & Sync Google to move duplicate notes to Trash";
            }
            trashBtn.addEventListener("click", () => {
                trashNoteFromDuplicateAudit(item, refs, hooks);
            });

            rowActions.append(compareBtn, trashBtn);
            row.append(info, rowActions);
            list.appendChild(row);
        });

        card.appendChild(list);
        container.appendChild(card);
    }
}

async function onRunDuplicateAudit(refs, hooks) {
    if (!refs.auditDuplicatesBtn) return;
    refs.auditDuplicatesBtn.disabled = true;
    try {
        const auditState = await withStatus("Scanning for duplicate notes...", async () => {
            const { items, skippedUncachedCount } = await collectNotesForDuplicateAudit();
            const result = findDuplicateLoginClusters(items);
            return { items, skippedUncachedCount, result };
        });
        if (!refs.dupAuditResults || !refs.dupAuditResults.isConnected) return;
        lastDuplicateAuditState = auditState;
        renderDuplicateAuditResults(refs, auditState, hooks);
    } catch (e) {
        console.error("Duplicate note audit failed", e);
        await showAlert("Could not scan for duplicate notes right now. Please try again.", "Duplicate Notes");
    } finally {
        if (refs.auditDuplicatesBtn && refs.auditDuplicatesBtn.isConnected) {
            refs.auditDuplicatesBtn.disabled = false;
        }
    }
}

// --- Phase 3 Wave 4: Browser Companion & Quick-Lookup Bookmarklet (#12) ------

const FALLBACK_VAULT_BASE_URL = "https://ddastoor.github.io/enotesmgr/www/";

function resolveDefaultVaultBaseUrl() {
    try {
        if (
            typeof window !== "undefined" &&
            window.location &&
            /^https?:$/i.test(window.location.protocol) &&
            window.location.origin &&
            window.location.origin !== "null"
        ) {
            return window.location.origin + window.location.pathname;
        }
    } catch (_) {
        /* ignore */
    }
    return FALLBACK_VAULT_BASE_URL;
}

function sanitizeVaultBaseUrl(raw) {
    const candidate = typeof raw === "string" ? raw.trim() : "";
    try {
        const parsed = new URL(candidate || resolveDefaultVaultBaseUrl());
        if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
            return FALLBACK_VAULT_BASE_URL;
        }
        parsed.hash = "";
        parsed.search = "";
        return parsed.href.replace(/['"\\<>]/g, "");
    } catch (_) {
        return FALLBACK_VAULT_BASE_URL;
    }
}

function buildBookmarkletCode(baseUrl) {
    const safeBase = sanitizeVaultBaseUrl(baseUrl);
    return `javascript:(function(){var h=location.hostname||'';window.open('${safeBase}#q='+encodeURIComponent(h),'enotesmgr_vault');})();`;
}

async function copyPlainTextToClipboard(text) {
    if (typeof navigator !== "undefined" && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        try {
            await navigator.clipboard.writeText(text);
            return true;
        } catch (_) {
            // Fall through to execCommand fallback below.
        }
    }
    try {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        ta.style.pointerEvents = "none";
        document.body.appendChild(ta);
        ta.select();
        const copied = document.execCommand("copy");
        ta.remove();
        return Boolean(copied);
    } catch (_) {
        return false;
    }
}

function syncAndroidDownloadOfflineUi(rootEl) {
    if (!rootEl) return;
    const btn = rootEl.querySelector("#btn-settings-download-android");
    const offlineHint = rootEl.querySelector("#set-android-offline-hint");
    if (!btn && !offlineHint) return;
    const offlineNow = isOfflineForDownload(state.mode === "offline");
    if (btn) {
        if (offlineNow) {
            btn.classList.add("is-offline-disabled");
            btn.dataset.offline = "true";
            btn.setAttribute("aria-describedby", "set-android-offline-hint");
            btn.title = "Connect to the internet to download eNotesMgr-release.apk";
        } else {
            btn.classList.remove("is-offline-disabled");
            delete btn.dataset.offline;
            btn.removeAttribute("aria-describedby");
            btn.title = "Download the signed Native Android APK (eNotesMgr-release.apk)";
        }
    }
    if (offlineHint) {
        offlineHint.hidden = !offlineNow;
    }
}

function buildCompanionSection(section) {
    if (!section) return;
    section.textContent = "";

    const heading = document.createElement("h2");
    heading.className = "settings-section-title";
    heading.textContent = "Browser Quick-Lookup Bookmarklet & Companion";

    // Mobile non-iOS: Dedicated Native Android App release APK card
    let androidBox = null;
    if (shouldShowAndroidAppDownload()) {
        androidBox = document.createElement("div");
        androidBox.id = "set-android-app-box";
        androidBox.className = "android-app-box";

        const androidTitle = document.createElement("h3");
        androidTitle.className = "android-app-title";
        androidTitle.textContent = "Native Android App";

        const androidIntro = document.createElement("p");
        androidIntro.className = "settings-hint";
        androidIntro.textContent =
            "Install the signed Native Android release app for biometric unlock, system Autofill, and offline vault access.";

        const androidRow = document.createElement("div");
        androidRow.className = "android-download-row";

        const offlineNow = isOfflineForDownload(state.mode === "offline");

        const androidDownloadBtn = document.createElement("button");
        androidDownloadBtn.id = "btn-settings-download-android";
        androidDownloadBtn.type = "button";
        androidDownloadBtn.className =
            "btn btn-primary btn-sm btn-android-download" +
            (offlineNow ? " is-offline-disabled" : "");
        if (offlineNow) {
            androidDownloadBtn.dataset.offline = "true";
            androidDownloadBtn.setAttribute("aria-describedby", "set-android-offline-hint");
            androidDownloadBtn.title = "Connect to the internet to download eNotesMgr-release.apk";
        } else {
            androidDownloadBtn.title = "Download the signed Native Android APK (eNotesMgr-release.apk)";
        }
        androidDownloadBtn.textContent = "Download Native Android App";

        const releasesLink = document.createElement("a");
        releasesLink.id = "link-settings-android-releases";
        releasesLink.className = "btn btn-tonal btn-sm";
        releasesLink.href = ANDROID_RELEASES_PAGE_URL;
        releasesLink.target = "_blank";
        releasesLink.rel = "noopener noreferrer";
        releasesLink.textContent = "Release Notes & SHA-256";

        androidRow.append(androidDownloadBtn, releasesLink);

        const androidOfflineHint = document.createElement("p");
        androidOfflineHint.id = "set-android-offline-hint";
        androidOfflineHint.className = "settings-hint android-offline-hint";
        androidOfflineHint.setAttribute("role", "status");
        androidOfflineHint.setAttribute("aria-live", "polite");
        androidOfflineHint.textContent =
            "Connect to the internet to download eNotesMgr-release.apk.";
        androidOfflineHint.hidden = !offlineNow;

        const androidSteps = document.createElement("ol");
        androidSteps.id = "set-android-install-steps";
        androidSteps.className = "android-install-steps";

        const addAndroidStep = (parts) => {
            const li = document.createElement("li");
            for (const p of parts) {
                if (typeof p === "string") {
                    li.appendChild(document.createTextNode(p));
                } else if (p && p.code) {
                    const c = document.createElement("code");
                    c.textContent = p.code;
                    li.appendChild(c);
                } else if (p && p.strong) {
                    const s = document.createElement("strong");
                    s.textContent = p.strong;
                    li.appendChild(s);
                }
            }
            androidSteps.appendChild(li);
        };

        addAndroidStep([
            "Tap ",
            { strong: "Download Native Android App" },
            " above to save ",
            { code: "eNotesMgr-release.apk" },
            ".",
        ]);
        addAndroidStep([
            "Open the downloaded ",
            { code: ".apk" },
            " and allow ",
            { strong: "\"Install unknown apps\"" },
            " for your browser if prompted once.",
        ]);
        addAndroidStep([
            "Upgrading from an earlier Debug test build? Uninstall the old Debug app once first; future Release builds upgrade in place.",
        ]);

        androidDownloadBtn.addEventListener("click", async () => {
            syncAndroidDownloadOfflineUi(androidBox);
            await triggerAndroidApkDownload({
                isOffline: state.mode === "offline",
                showAlertFn: showAlert,
            });
        });

        androidBox.append(
            androidTitle,
            androidIntro,
            androidRow,
            androidOfflineHint,
            androidSteps
        );
    }

    const intro = document.createElement("p");
    intro.className = "settings-hint";
    intro.textContent =
        "Drag the bookmarklet below to your bookmarks bar (or copy it) to look up encrypted notes for any website in one click using #q=<domain>.";

    const urlRow = document.createElement("div");
    urlRow.className = "setting-row";

    const urlLabel = document.createElement("label");
    urlLabel.className = "field-label";
    urlLabel.setAttribute("for", "bookmarklet-base-url");
    urlLabel.textContent = "Vault Base URL";

    const urlInput = document.createElement("input");
    urlInput.id = "bookmarklet-base-url";
    urlInput.type = "url";
    urlInput.className = "text-input";
    urlInput.autocomplete = "off";
    urlInput.spellcheck = false;
    urlInput.value = resolveDefaultVaultBaseUrl();
    urlRow.append(urlLabel, urlInput);

    const actionsRow = document.createElement("div");
    actionsRow.className = "bookmarklet-row";

    const bookmarkletLink = document.createElement("a");
    bookmarkletLink.id = "bookmarklet-link";
    bookmarkletLink.className = "btn btn-tonal bookmarklet-link";
    bookmarkletLink.draggable = true;
    bookmarkletLink.textContent = "eNotesMgr Lookup";
    bookmarkletLink.title = "Drag to your browser bookmarks bar";

    const copyBtn = document.createElement("button");
    copyBtn.id = "btn-copy-bookmarklet";
    copyBtn.type = "button";
    copyBtn.className = "btn btn-tonal";
    copyBtn.textContent = "Copy Bookmarklet";

    const copyStatus = document.createElement("span");
    copyStatus.id = "bookmarklet-copy-status";
    copyStatus.className = "bookmarklet-copy-status";
    copyStatus.setAttribute("role", "status");
    copyStatus.setAttribute("aria-live", "polite");

    actionsRow.append(bookmarkletLink, copyBtn, copyStatus);

    const codePreview = document.createElement("div");
    codePreview.id = "bookmarklet-code-preview";
    codePreview.className = "bookmarklet-code-preview";

    // Wave 8: Desktop Chrome Companion Extension card (1-click ZIP download, 5-step PC guide, live status & kill switch)
    const extBox = document.createElement("div");
    extBox.className = "ext-companion-box";

    const extHeader = document.createElement("div");
    extHeader.className = "ext-companion-header";

    const extTitle = document.createElement("h3");
    extTitle.className = "ext-companion-title";
    extTitle.textContent = "Desktop Chrome Companion Extension (PC)";

    const bridgeStatus = document.createElement("span");
    bridgeStatus.id = "set-ext-bridge-status";
    bridgeStatus.className = "ext-bridge-status" + (isExtensionDetected() ? " is-connected" : "");
    bridgeStatus.setAttribute("role", "status");
    bridgeStatus.setAttribute("aria-live", "polite");
    bridgeStatus.textContent = isExtensionDetected() ? "Connected" : "Not detected in this tab";

    extHeader.append(extTitle, bridgeStatus);

    const extIntro = document.createElement("p");
    extIntro.className = "settings-hint";
    extIntro.textContent =
        "Install the local Manifest V3 Chrome extension for live domain-matched login autofill and 6-digit 2FA codes straight from your unlocked eNotesMgr tab (zero secrets stored in extension storage).";

    const downloadRow = document.createElement("div");
    downloadRow.className = "ext-download-row";

    const downloadLink = document.createElement("a");
    downloadLink.id = "btn-download-ext-zip";
    downloadLink.className = "btn btn-primary btn-sm";
    downloadLink.href = "./downloads/eNotesMgr-Companion-Chrome.zip";
    downloadLink.download = "eNotesMgr-Companion-Chrome.zip";
    downloadLink.textContent = "Download Chrome Extension (.zip)";

    downloadRow.appendChild(downloadLink);

    const stepsList = document.createElement("ol");
    stepsList.id = "set-ext-install-steps";
    stepsList.className = "ext-install-steps";

    const addStep = (parts) => {
        const li = document.createElement("li");
        for (const p of parts) {
            if (typeof p === "string") {
                li.appendChild(document.createTextNode(p));
            } else if (p && p.code) {
                const c = document.createElement("code");
                c.textContent = p.code;
                li.appendChild(c);
            } else if (p && p.strong) {
                const s = document.createElement("strong");
                s.textContent = p.strong;
                li.appendChild(s);
            }
        }
        stepsList.appendChild(li);
    };

    addStep([
        "Download ",
        { code: "eNotesMgr-Companion-Chrome.zip" },
        " above and unzip it to a permanent folder on your PC.",
    ]);
    addStep([
        "Open ",
        { code: "chrome://extensions" },
        " in Google Chrome (or another Chromium browser).",
    ]);
    addStep([
        "Turn on ",
        { strong: "Developer mode" },
        " using the toggle in the top-right corner.",
    ]);
    addStep([
        "Click ",
        { strong: "Load unpacked" },
        " and select the extracted ",
        { code: "eNotesMgr-Companion" },
        " folder.",
    ]);
    addStep([
        "Pin the eNotesMgr Companion icon (or press ",
        { code: "Alt+Shift+E" },
        " on any login page) and keep this eNotesMgr tab unlocked.",
    ]);

    const bridgeToggleLabel = document.createElement("label");
    bridgeToggleLabel.className = "checkbox-row ext-bridge-toggle-row";

    const bridgeToggleCb = document.createElement("input");
    bridgeToggleCb.id = "set-ext-bridge-enabled";
    bridgeToggleCb.type = "checkbox";
    bridgeToggleCb.checked = state.settingsJson?.extension_bridge_disabled !== true;

    const bridgeToggleText = document.createElement("span");
    bridgeToggleText.textContent = "Allow Chrome Companion Extension live autofill bridge";

    bridgeToggleLabel.append(bridgeToggleCb, bridgeToggleText);
    extBox.append(extHeader, extIntro, downloadRow, stepsList, bridgeToggleLabel);

    // Wave B (#20): Email +Alias Generator Base Email & Used Alias Tracker
    const aliasBox = document.createElement("div");
    aliasBox.id = "set-email-alias-box";
    aliasBox.className = "settings-subbox email-alias-box";

    const aliasTitle = document.createElement("h3");
    aliasTitle.className = "ext-companion-title";
    aliasTitle.textContent = "Email +Alias Generator & Tracker";

    const aliasHint = document.createElement("p");
    aliasHint.className = "settings-hint";
    aliasHint.textContent =
        "Generates site-tagged emails (e.g. you+site@gmail.com) in the Companion Extension and Login Converter. Leave blank to use your signed-in Google account email.";

    const aliasRow = document.createElement("div");
    aliasRow.className = "setting-row";

    const aliasLabel = document.createElement("label");
    aliasLabel.className = "field-label";
    aliasLabel.setAttribute("for", "set-email-alias-base");
    aliasLabel.textContent = "Custom Base Email (optional)";

    const aliasInput = document.createElement("input");
    aliasInput.id = "set-email-alias-base";
    aliasInput.type = "email";
    aliasInput.className = "text-input";
    aliasInput.autocomplete = "off";
    aliasInput.spellcheck = false;
    aliasInput.placeholder = state.userEmail || "you@gmail.com";
    aliasInput.value =
        typeof state.settingsJson?.email_alias_base === "string"
            ? state.settingsJson.email_alias_base
            : "";

    aliasRow.append(aliasLabel, aliasInput);

    const aliasBtnRow = document.createElement("div");
    aliasBtnRow.className = "settings-btn-row";

    const viewAliasesBtn = document.createElement("button");
    viewAliasesBtn.id = "btn-view-email-aliases";
    viewAliasesBtn.type = "button";
    viewAliasesBtn.className = "btn btn-tonal";
    viewAliasesBtn.textContent = "View Used Email Aliases";

    aliasBtnRow.appendChild(viewAliasesBtn);
    aliasBox.append(aliasTitle, aliasHint, aliasRow, aliasBtnRow);

    let currentCode = "";
    const refreshCode = () => {
        currentCode = buildBookmarkletCode(urlInput.value);
        bookmarkletLink.href = currentCode;
        codePreview.textContent = currentCode;
    };
    refreshCode();

    urlInput.addEventListener("input", refreshCode);
    urlInput.addEventListener("change", refreshCode);

    bookmarkletLink.addEventListener("click", (e) => {
        e.preventDefault();
        copyStatus.textContent = "Drag this link to your bookmarks bar, or click Copy Bookmarklet.";
    });

    copyBtn.addEventListener("click", async () => {
        const copied = await copyPlainTextToClipboard(currentCode);
        if (!copyBtn.isConnected) return;
        if (copied) {
            copyBtn.textContent = "Copied!";
            copyStatus.textContent = "Bookmarklet copied to clipboard.";
            setTimeout(() => {
                if (copyBtn.isConnected) copyBtn.textContent = "Copy Bookmarklet";
            }, 1800);
        } else {
            copyStatus.textContent = "Copy failed — select and copy the bookmarklet code below.";
        }
    });

    if (androidBox) {
        section.append(heading, androidBox, intro, urlRow, actionsRow, codePreview, extBox, aliasBox);
    } else {
        section.append(heading, intro, urlRow, actionsRow, codePreview, extBox, aliasBox);
    }
}

async function openEmailAliasesModal() {
    const fp = filePassword();
    if (!fp) return;

    const aliases = await withStatus("Scanning email +aliases...", async () => {
        const trashedObj =
            state.settingsJson &&
            state.settingsJson.trashed_notes &&
            typeof state.settingsJson.trashed_notes === "object"
                ? state.settingsJson.trashed_notes
                : null;

        let entryList = Array.isArray(state.entries) && state.entries.length > 0
            ? state.entries.slice()
            : [];

        if (entryList.length === 0) {
            if (state.mode === "offline" && isLocalVaultSupported()) {
                const manifest = await readDecryptedManifest(fp, state.activeAccountKey).catch(() => null);
                if (manifest && Array.isArray(manifest.entries)) {
                    entryList = manifest.entries.map((f) => ({
                        id: f.id,
                        name: f.name,
                        meta: f.appProperties || null,
                        cached: f.cached !== false,
                        localKey: f.localKey || null,
                    }));
                }
            } else if (state.mode === "online" && state.folders && state.folders.entries) {
                const driveFiles = await listChildren(state.folders.entries).catch(() => []);
                entryList = driveFiles.map((f) => ({
                    id: f.id,
                    name: f.name,
                    meta: f.appProperties || null,
                }));
                state.entries = entryList.slice();
            }
        }

        const activeEntries = entryList.filter(
            (e) => e && e.id && !(trashedObj && Object.prototype.hasOwnProperty.call(trashedObj, e.id))
        );

        // Warm normal rich-text notes in RAM (strictly skipping locked Sensitive Notes & binary files).
        for (const entry of activeEntries) {
            const meta = entry.meta || entry.appProperties || null;
            if (meta && meta.Sensitive === "yes") continue;
            if (meta && meta.FileType && meta.FileType !== "richtext") continue;
            if (state.ramNoteTexts && state.ramNoteTexts.has(entry.id)) continue;

            try {
                let cipher = null;
                if (entry.localKey && isLocalVaultSupported()) {
                    cipher = await readCachedEntryCipher(entry.localKey, state.activeAccountKey).catch(() => null);
                }
                if (!cipher && state.mode === "online") {
                    cipher = await downloadText(entry.id).catch(() => null);
                }
                if (typeof cipher === "string") {
                    const plain = decryptData(cipher, fp);
                    if (!isSensitiveContent(plain) && !plain.trimStart().startsWith("data:")) {
                        if (state.ramNoteTexts) state.ramNoteTexts.set(entry.id, plain);
                    }
                }
            } catch (_) {
                // Skip unreadable individual notes cleanly.
            }
        }

        return collectEmailAliasesFromNotes({
            entries: activeEntries,
            ramNoteTexts: state.ramNoteTexts,
            baseEmail: "",
        });
    });

    const body = document.createElement("div");
    body.id = "email-aliases-modal";
    body.className = "email-aliases-modal";

    const intro = document.createElement("p");
    intro.className = "muted small";
    intro.textContent =
        aliases.length === 0
            ? "No +alias email addresses found in your normal notes yet. Locked Sensitive Notes are never scanned."
            : `Found ${aliases.length} +alias email address${aliases.length === 1 ? "" : "es"} across your normal notes (locked Sensitive Notes excluded):`;
    body.appendChild(intro);

    if (aliases.length > 0) {
        const list = document.createElement("div");
        list.className = "email-aliases-list";
        list.setAttribute("role", "list");

        for (const item of aliases) {
            const row = document.createElement("div");
            row.className = "email-alias-row";
            row.setAttribute("role", "listitem");

            const info = document.createElement("div");
            info.className = "email-alias-info";

            const addrEl = document.createElement("div");
            addrEl.className = "email-alias-addr";
            addrEl.textContent = item.alias;

            const metaEl = document.createElement("div");
            metaEl.className = "muted small";
            metaEl.textContent = `Tag: +${item.tag} · Note: ${item.noteName || "Untitled"}`;

            info.append(addrEl, metaEl);

            const copyBtn = document.createElement("button");
            copyBtn.type = "button";
            copyBtn.className = "btn btn-tonal btn-sm";
            copyBtn.textContent = "Copy";
            copyBtn.addEventListener("click", async () => {
                const okCopy = await copyPlainTextToClipboard(item.alias);
                if (okCopy && copyBtn.isConnected) {
                    copyBtn.textContent = "Copied";
                    setTimeout(() => {
                        if (copyBtn.isConnected) copyBtn.textContent = "Copy";
                    }, 1400);
                }
            });

            row.append(info, copyBtn);
            list.appendChild(row);
        }
        body.appendChild(list);
    }

    await buildModal({
        title: "Used Email +Aliases",
        body,
        buttons: [{ label: "Close", value: true, variant: "btn-filled", primary: true, isCancel: true }],
    });
}

function formatPasskeyTimestamp(iso, emptyLabel = "—") {
    if (typeof iso !== "string" || !iso.trim()) return emptyLabel;
    const ms = Date.parse(iso);
    if (!Number.isFinite(ms)) return iso;
    try {
        return new Date(ms).toLocaleString(undefined, {
            year: "numeric",
            month: "short",
            day: "numeric",
            hour: "2-digit",
            minute: "2-digit",
        });
    } catch (_) {
        return iso;
    }
}

async function openPasskeysModal() {
    if (document.getElementById("passkeys-modal")) return;

    const body = document.createElement("div");
    body.id = "passkeys-modal";
    body.className = "passkeys-modal";

    const offlineBanner = document.createElement("div");
    offlineBanner.id = "passkeys-offline-banner";
    offlineBanner.className = "auth-notice is-warning passkeys-offline-banner";
    offlineBanner.setAttribute("role", "status");
    offlineBanner.textContent = "Connect to Google Drive to view or delete synced passkeys.";
    offlineBanner.hidden = true;

    const toolbar = document.createElement("div");
    toolbar.className = "passkeys-toolbar";

    const searchInput = document.createElement("input");
    searchInput.id = "passkeys-search";
    searchInput.type = "search";
    searchInput.className = "text-input passkeys-search";
    searchInput.placeholder = "Search by site, app, or username...";
    searchInput.autocomplete = "off";
    searchInput.autocapitalize = "off";
    searchInput.spellcheck = false;
    searchInput.setAttribute("aria-label", "Search synced passkeys");

    const toolbarMeta = document.createElement("div");
    toolbarMeta.className = "passkeys-toolbar-meta";

    const countBadge = document.createElement("span");
    countBadge.id = "passkeys-count";
    countBadge.className = "passkeys-count-badge";
    countBadge.setAttribute("aria-live", "polite");
    countBadge.textContent = "0 passkeys";

    const refreshBtn = document.createElement("button");
    refreshBtn.id = "btn-passkeys-refresh";
    refreshBtn.type = "button";
    refreshBtn.className = "btn btn-tonal btn-sm";
    refreshBtn.textContent = "Refresh";

    toolbarMeta.append(countBadge, refreshBtn);
    toolbar.append(searchInput, toolbarMeta);

    const statusEl = document.createElement("div");
    statusEl.id = "passkeys-status";
    statusEl.className = "passkeys-status";
    statusEl.setAttribute("role", "status");
    statusEl.setAttribute("aria-live", "polite");
    statusEl.hidden = true;

    const errorEl = document.createElement("div");
    errorEl.id = "passkeys-error";
    errorEl.className = "inline-error passkeys-error";
    errorEl.setAttribute("role", "alert");
    errorEl.hidden = true;

    const listEl = document.createElement("div");
    listEl.id = "passkeys-list";
    listEl.className = "passkeys-list";
    listEl.setAttribute("role", "list");
    listEl.setAttribute("aria-label", "Synced passkeys");

    body.append(offlineBanner, toolbar, statusEl, errorEl, listEl);

    // Raw passkey store stays strictly in this local closure while the modal is open
    // and is nulled out on close. Only safe summaries ever reach the DOM or search.
    let currentStore = null;
    let safeSummaries = [];
    let pendingDeleteId = null;
    let busy = false;
    let disposed = false;

    const isOfflineMode = () =>
        state.mode === "offline" ||
        !state.accessToken ||
        !state.folders ||
        !state.folders.config ||
        (typeof navigator !== "undefined" && navigator.onLine === false);

    const renderList = () => {
        if (disposed) return;
        listEl.textContent = "";

        const offline = isOfflineMode();
        if (offline) {
            offlineBanner.hidden = false;
            searchInput.disabled = true;
            refreshBtn.disabled = true;
            countBadge.textContent = "Offline";
            const empty = document.createElement("div");
            empty.className = "passkeys-empty muted small";
            empty.textContent = "Synced passkeys live encrypted in Google Drive (Config/passkeys.json) and are never cached offline.";
            listEl.appendChild(empty);
            return;
        }

        offlineBanner.hidden = true;
        searchInput.disabled = busy;
        refreshBtn.disabled = busy;

        const query = searchInput.value.trim();
        const total = safeSummaries.length;
        const visible = filterPasskeys(safeSummaries, query);

        countBadge.textContent = query
            ? `${visible.length} of ${total} passkey${total === 1 ? "" : "s"}`
            : `${total} passkey${total === 1 ? "" : "s"}`;

        if (total === 0) {
            const empty = document.createElement("div");
            empty.className = "passkeys-empty muted small";
            empty.textContent =
                "No synced passkeys yet. Passkeys created with eNotesMgr on Android 14+ sync here automatically (encrypted in Config/passkeys.json).";
            listEl.appendChild(empty);
            return;
        }

        if (visible.length === 0) {
            const empty = document.createElement("div");
            empty.className = "passkeys-empty muted small";
            empty.textContent = "No passkeys match your search.";
            listEl.appendChild(empty);
            return;
        }

        for (const summary of visible) {
            const card = document.createElement("div");
            card.className = "passkey-card";
            card.setAttribute("role", "listitem");

            const main = document.createElement("div");
            main.className = "passkey-card-main";

            const header = document.createElement("div");
            header.className = "passkey-card-header";

            const rpTitle = document.createElement("div");
            rpTitle.className = "passkey-rp-name";
            rpTitle.textContent = summary.rpName || summary.rpId;

            const rpIdEl = document.createElement("div");
            rpIdEl.className = "passkey-rp-id";
            rpIdEl.textContent = summary.rpId;

            header.append(rpTitle, rpIdEl);

            const userEl = document.createElement("div");
            userEl.className = "passkey-user";
            if (summary.userName && summary.userDisplayName && summary.userDisplayName !== summary.userName) {
                userEl.textContent = `${summary.userDisplayName} (${summary.userName})`;
            } else {
                userEl.textContent = summary.userName || summary.userDisplayName || "Unnamed account";
            }

            const metaEl = document.createElement("div");
            metaEl.className = "passkey-meta muted small";

            const createdSpan = document.createElement("span");
            createdSpan.className = "passkey-meta-item";
            createdSpan.textContent = `Created: ${formatPasskeyTimestamp(summary.createdAt, "—")}`;

            const lastUsedSpan = document.createElement("span");
            lastUsedSpan.className = "passkey-meta-item";
            lastUsedSpan.textContent = `Last used: ${formatPasskeyTimestamp(summary.lastUsedAt, "Never")}`;

            const countSpan = document.createElement("span");
            countSpan.className = "passkey-meta-item";
            countSpan.textContent = `Sign count: ${summary.signCount}`;

            metaEl.append(createdSpan, lastUsedSpan, countSpan);

            if (summary.transports.length > 0) {
                const transportsSpan = document.createElement("span");
                transportsSpan.className = "passkey-meta-item";
                transportsSpan.textContent = `Transports: ${summary.transports.join(", ")}`;
                metaEl.appendChild(transportsSpan);
            }

            main.append(header, userEl, metaEl);

            const actions = document.createElement("div");
            actions.className = "passkey-card-actions";

            if (pendingDeleteId === summary.credentialId) {
                const confirmLabel = document.createElement("span");
                confirmLabel.className = "passkey-confirm-label muted small";
                confirmLabel.textContent = "Delete permanently?";

                const confirmBtn = document.createElement("button");
                confirmBtn.type = "button";
                confirmBtn.className = "btn btn-danger btn-sm passkey-confirm-delete-btn";
                confirmBtn.dataset.confirmDeletePasskey = summary.credentialId;
                confirmBtn.textContent = "Confirm Delete";
                confirmBtn.disabled = busy;
                confirmBtn.addEventListener("click", () => {
                    void handleConfirmDelete(summary.credentialId);
                });

                const cancelBtn = document.createElement("button");
                cancelBtn.type = "button";
                cancelBtn.className = "btn btn-tonal btn-sm passkey-cancel-delete-btn";
                cancelBtn.textContent = "Cancel";
                cancelBtn.disabled = busy;
                cancelBtn.addEventListener("click", () => {
                    pendingDeleteId = null;
                    renderList();
                });

                actions.append(confirmLabel, confirmBtn, cancelBtn);
            } else {
                const deleteBtn = document.createElement("button");
                deleteBtn.type = "button";
                deleteBtn.className = "btn btn-danger btn-sm passkey-delete-btn";
                deleteBtn.dataset.deletePasskey = summary.credentialId;
                deleteBtn.textContent = "Delete";
                deleteBtn.disabled = busy || offline;
                deleteBtn.addEventListener("click", () => {
                    pendingDeleteId = summary.credentialId;
                    renderList();
                });
                actions.appendChild(deleteBtn);
            }

            card.append(main, actions);
            listEl.appendChild(card);
        }
    };

    const loadPasskeysFromDrive = async () => {
        if (disposed) return;
        errorEl.hidden = true;
        errorEl.textContent = "";
        statusEl.hidden = true;
        statusEl.textContent = "";

        if (isOfflineMode()) {
            currentStore = null;
            safeSummaries = [];
            pendingDeleteId = null;
            renderList();
            return;
        }

        const fp = filePassword();
        if (!fp) {
            errorEl.textContent = "Vault key is unavailable. Please unlock again.";
            errorEl.hidden = false;
            return;
        }

        busy = true;
        pendingDeleteId = null;
        searchInput.disabled = true;
        refreshBtn.disabled = true;
        listEl.textContent = "";
        const loadingEl = document.createElement("div");
        loadingEl.className = "passkeys-empty muted small";
        loadingEl.textContent = "Loading synced passkeys...";
        listEl.appendChild(loadingEl);

        try {
            const file = await findChild(state.folders.config, PASSKEYS_FILE_NAME);
            if (disposed) return;
            if (!file) {
                currentStore = createEmptyPasskeysStore();
                safeSummaries = [];
            } else {
                const cipher = await downloadText(file.id);
                if (disposed) return;
                const plain = decryptData(cipher, fp);
                const parsed = parsePasskeysJson(plain);
                currentStore = parsed;
                safeSummaries = parsed.passkeys.map(toSafePasskeySummary).filter(Boolean);
            }
        } catch (err) {
            if (disposed) return;
            console.error("Failed to load synced passkeys", err && (err.status || err.name || "error"));
            currentStore = null;
            safeSummaries = [];
            errorEl.textContent = "Could not load synced passkeys from Google Drive. Please try refreshing.";
            errorEl.hidden = false;
        } finally {
            if (!disposed) {
                busy = false;
                renderList();
            }
        }
    };

    const handleConfirmDelete = async (credentialId) => {
        if (busy || disposed) return;
        if (isOfflineMode()) {
            pendingDeleteId = null;
            renderList();
            return;
        }
        const fp = filePassword();
        if (!fp || !currentStore) return;

        errorEl.hidden = true;
        errorEl.textContent = "";
        statusEl.hidden = true;
        statusEl.textContent = "";
        busy = true;
        renderList();

        try {
            const { store: nextStore, removed } = deletePasskeyById(currentStore, credentialId);
            if (!removed) {
                pendingDeleteId = null;
                return;
            }
            const cipher = encryptVerified(serializePasskeysJson(nextStore), fp);
            await writeConfigAuxJson(
                state.folders.config,
                PASSKEYS_FILE_NAME,
                cipher,
                appMetaProps("passkeys")
            );
            if (disposed) return;
            currentStore = nextStore;
            safeSummaries = nextStore.passkeys.map(toSafePasskeySummary).filter(Boolean);
            pendingDeleteId = null;
            statusEl.textContent = "Passkey deleted and synced to Google Drive.";
            statusEl.hidden = false;
        } catch (err) {
            if (disposed) return;
            console.error("Failed to delete passkey", err && (err.status || err.name || "error"));
            errorEl.textContent = "Could not delete passkey right now. Please try again.";
            errorEl.hidden = false;
        } finally {
            if (!disposed) {
                busy = false;
                renderList();
            }
        }
    };

    searchInput.addEventListener("input", () => {
        pendingDeleteId = null;
        renderList();
    });
    refreshBtn.addEventListener("click", () => {
        void loadPasskeysFromDrive();
    });

    const modalPromise = buildModal({
        title: "Synced Passkeys",
        body,
        buttons: [{ label: "Close", value: true, variant: "btn-filled", primary: true, isCancel: true }],
    });

    void loadPasskeysFromDrive();

    try {
        await modalPromise;
    } finally {
        disposed = true;
        currentStore = null;
        safeSummaries = [];
    }
}

// --- Phase 3 Wave 8: Batch "Scan & Convert Login Notes" Wizard ---------------

function buildBatchLoginCopyName(baseName, usedNamesLower) {
    const cleanBase = String(baseName || "Untitled").trim() || "Untitled";
    let candidate = `${cleanBase} (Login)`;
    if (!usedNamesLower.has(candidate.toLowerCase())) {
        usedNamesLower.add(candidate.toLowerCase());
        return candidate;
    }
    let idx = 2;
    while (usedNamesLower.has(`${cleanBase} (Login ${idx})`.toLowerCase())) {
        idx++;
    }
    candidate = `${cleanBase} (Login ${idx})`;
    usedNamesLower.add(candidate.toLowerCase());
    return candidate;
}

async function scanNotesForBatchLoginConversion() {
    const fp = filePassword();
    if (!fp || state.mode === "offline" || !state.folders || !state.folders.entries) {
        return { candidates: [], skippedSensitive: 0, allNamesLower: new Set() };
    }

    const trashedObj =
        state.settingsJson &&
        state.settingsJson.trashed_notes &&
        typeof state.settingsJson.trashed_notes === "object"
            ? state.settingsJson.trashed_notes
            : null;

    // Optional lookup of localKey for fast cached decryption before Drive download.
    const localKeyById = new Map();
    if (state.trustedDevice && isLocalVaultSupported()) {
        try {
            const manifest = await readDecryptedManifest(fp, state.activeAccountKey);
            if (manifest && Array.isArray(manifest.entries)) {
                for (const m of manifest.entries) {
                    if (m && m.id && m.cached !== false && m.localKey) {
                        localKeyById.set(m.id, m.localKey);
                    }
                }
            }
        } catch (_) {
            /* fall back to Drive download */
        }
    }

    const driveFiles = await listChildren(state.folders.entries);
    const allNamesLower = new Set(
        driveFiles
            .map((f) => (typeof f?.name === "string" ? f.name.trim().toLowerCase() : ""))
            .filter(Boolean)
    );

    const candidates = [];
    let skippedSensitive = 0;

    for (const f of driveFiles) {
        if (!f || !f.id) continue;
        if (trashedObj && Object.prototype.hasOwnProperty.call(trashedObj, f.id)) continue;

        const props = f.appProperties || {};
        if (props.Sensitive === "yes") {
            skippedSensitive++;
            continue;
        }
        if (props.FileType && props.FileType !== "richtext") {
            continue;
        }

        let html = null;
        if (state.ramNoteTexts && state.ramNoteTexts.has(f.id)) {
            const cached = state.ramNoteTexts.get(f.id);
            if (typeof cached === "string") {
                if (isSensitiveContent(cached)) {
                    skippedSensitive++;
                    continue;
                }
                html = cached;
            }
        }

        if (html === null && localKeyById.has(f.id)) {
            try {
                const cipher = await readCachedEntryCipher(localKeyById.get(f.id), state.activeAccountKey);
                if (typeof cipher === "string") {
                    const stored = decryptData(cipher, fp);
                    if (isSensitiveContent(stored)) {
                        skippedSensitive++;
                        continue;
                    }
                    const content = props.FileType ? stored : stripLegacyMetaHeader(stored);
                    if (!content.trimStart().startsWith("data:")) {
                        html = content;
                        if (state.ramNoteTexts) state.ramNoteTexts.set(f.id, content);
                    }
                }
            } catch (_) {
                /* fall back to Drive download */
            }
        }

        if (html === null) {
            try {
                const cipher = await downloadText(f.id);
                const stored = decryptData(cipher, fp);
                if (isSensitiveContent(stored)) {
                    skippedSensitive++;
                    continue;
                }
                const content = props.FileType ? stored : stripLegacyMetaHeader(stored);
                if (content.trimStart().startsWith("data:")) continue;
                html = content;
                if (state.ramNoteTexts) state.ramNoteTexts.set(f.id, content);
            } catch (_) {
                continue;
            }
        }

        if (!html || html.trimStart().startsWith("data:")) continue;
        if (isAlreadyStructuredLogin(html)) continue;

        const plan = buildLoginConversionPlan(html, f.name || "Untitled");
        if (!plan.hasCredentials || !plan.canConvert) continue;

        candidates.push({
            id: f.id,
            name: f.name || "Untitled",
            meta: props,
            html,
            plan,
        });
    }

    return { candidates, skippedSensitive, allNamesLower };
}

function formatBatchSummary(stats, skippedSensitive) {
    const parts = [
        `Converted ${stats.converted} note${stats.converted === 1 ? "" : "s"}`,
        `saved ${stats.copies} ${stats.copies === 1 ? "copy" : "copies"}`,
        `skipped ${stats.skipped}`,
    ];
    let msg = `${parts.join(", ")}.`;
    if (skippedSensitive > 0) {
        msg += ` (${skippedSensitive} locked sensitive note${skippedSensitive === 1 ? "" : "s"} left untouched.)`;
    }
    return msg;
}

function openBatchConvertWizardModal({ candidates, skippedSensitive, allNamesLower, refs, hooks }) {
    if (activeBatchConvertClose) {
        try { activeBatchConvertClose(); } catch (_) {}
        activeBatchConvertClose = null;
    }

    const dialog = document.createElement("dialog");
    dialog.id = "batch-convert-modal";
    dialog.className = "modal-dialog login-convert-dialog";
    dialog.setAttribute("aria-labelledby", "bc-title");

    const card = document.createElement("div");
    card.className = "native-modal-card";

    const titleEl = document.createElement("h1");
    titleEl.id = "bc-title";
    titleEl.className = "modal-title";
    titleEl.textContent = "Scan & Convert Login Notes";

    const progressEl = document.createElement("span");
    progressEl.id = "bc-progress";
    progressEl.className = "bc-progress";

    card.append(titleEl, progressEl);

    if (skippedSensitive > 0) {
        const sensNote = document.createElement("p");
        sensNote.className = "muted small";
        sensNote.textContent = `Skipped ${skippedSensitive} locked sensitive note${skippedSensitive === 1 ? "" : "s"} (never decrypted silently).`;
        card.appendChild(sensNote);
    }

    const entriesListEl = document.createElement("div");
    entriesListEl.className = "lc-entries-list";
    card.appendChild(entriesListEl);

    const addRow = document.createElement("div");
    addRow.className = "lc-add-row";
    const addEntryBtn = document.createElement("button");
    addEntryBtn.id = "btn-bc-add-entry";
    addEntryBtn.type = "button";
    addEntryBtn.className = "btn btn-tonal btn-sm";
    addEntryBtn.textContent = "+ Add another login";
    addRow.appendChild(addEntryBtn);
    card.appendChild(addRow);

    const notesWrap = document.createElement("div");
    notesWrap.className = "lc-notes-preview-wrap";
    const notesLabel = document.createElement("div");
    notesLabel.className = "lc-notes-preview-label";
    const notesPreview = document.createElement("div");
    notesPreview.id = "bc-notes-preview";
    notesPreview.className = "lc-notes-preview";
    const assignBar = document.createElement("div");
    assignBar.className = "lc-assign-bar";
    notesWrap.append(notesLabel, notesPreview, assignBar);
    card.appendChild(notesWrap);

    const errorEl = document.createElement("p");
    errorEl.id = "bc-error";
    errorEl.className = "error-msg inline-error";
    errorEl.setAttribute("role", "alert");
    errorEl.hidden = true;
    card.appendChild(errorEl);

    const actions = document.createElement("div");
    actions.className = "modal-actions bc-actions-row";

    const doneBtn = document.createElement("button");
    doneBtn.id = "btn-bc-done";
    doneBtn.type = "button";
    doneBtn.className = "btn btn-tonal";
    doneBtn.textContent = "Close / Done";

    const skipBtn = document.createElement("button");
    skipBtn.id = "btn-bc-skip";
    skipBtn.type = "button";
    skipBtn.className = "btn btn-tonal";
    skipBtn.textContent = "Skip";

    const saveCopyBtn = document.createElement("button");
    saveCopyBtn.id = "btn-bc-save-copy";
    saveCopyBtn.type = "button";
    saveCopyBtn.className = "btn btn-secondary";
    saveCopyBtn.textContent = "Save as Copy & Next";

    const applyBtn = document.createElement("button");
    applyBtn.id = "btn-bc-apply";
    applyBtn.type = "button";
    applyBtn.className = "btn btn-filled btn-primary";
    applyBtn.textContent = "Apply & Next";

    actions.append(doneBtn, skipBtn, saveCopyBtn, applyBtn);
    card.appendChild(actions);
    dialog.appendChild(card);

    let currentIdx = 0;
    let busy = false;
    let closed = false;
    const stats = { converted: 0, copies: 0, skipped: 0 };

    const setError = (msg) => {
        if (!msg) {
            errorEl.textContent = "";
            errorEl.hidden = true;
            return;
        }
        errorEl.textContent = msg;
        errorEl.hidden = false;
    };

    const mapperCtrl = createInteractiveLoginMapperController({
        dialog,
        entriesListEl,
        notesLabelEl: notesLabel,
        notesPreviewEl: notesPreview,
        assignBarEl: assignBar,
        onClearError: () => setError(""),
        isBusy: () => busy || closed,
    });

    const setBusy = (nextBusy) => {
        busy = nextBusy;
        applyBtn.disabled = nextBusy;
        saveCopyBtn.disabled = nextBusy;
        skipBtn.disabled = nextBusy;
        doneBtn.disabled = nextBusy;
        addEntryBtn.disabled = nextBusy;
        mapperCtrl.setBusyState(nextBusy);
    };

    const renderCandidate = () => {
        const cand = candidates[currentIdx];
        if (!cand) return;
        setError("");
        progressEl.textContent = `Candidate ${currentIdx + 1} of ${candidates.length} \u2014 ${cand.name}`;
        mapperCtrl.load(cand.html, cand.name);
    };

    const updateSummaryBanner = () => {
        if (refs.batchConvertStatus && refs.batchConvertStatus.isConnected) {
            refs.batchConvertStatus.textContent = formatBatchSummary(stats, skippedSensitive);
            refs.batchConvertStatus.hidden = false;
        }
    };

    const cleanup = () => {
        if (closed) return;
        closed = true;
        if (activeBatchConvertClose === cleanup) activeBatchConvertClose = null;
        dialog.removeEventListener("cancel", onCancel);
        dialog.removeEventListener("close", onClose);
        try {
            dialog.returnValue = "";
            if (dialog.open && typeof dialog.close === "function") dialog.close();
        } catch (_) {}
        mapperCtrl.destroy();
        dialog.remove();
        updateSummaryBanner();
    };

    const onCancel = (ev) => {
        if (busy) {
            ev.preventDefault();
            return;
        }
        ev.preventDefault();
        cleanup();
    };
    const onClose = () => cleanup();

    const advanceOrFinish = () => {
        currentIdx++;
        if (currentIdx >= candidates.length) {
            cleanup();
        } else {
            renderCandidate();
        }
    };

    const buildSanitizedHtmlForCurrent = () => {
        mapperCtrl.syncDomToMapper();
        const snap = mapperCtrl.getState();
        const hasAnyInput = Boolean(
            snap &&
            snap.entries.some(
                (r) =>
                    (r.website && r.website.trim()) ||
                    (r.username && r.username.trim()) ||
                    (r.password && r.password.trim()) ||
                    (r.totpRaw && r.totpRaw.trim())
            )
        );
        if (!hasAnyInput) {
            setError("Enter at least one credential field (website, username, password, or 2FA secret) before applying.");
            return null;
        }
        const nextPlan = mapperCtrl.buildFinalPlan();
        if (!nextPlan.canConvert || !nextPlan.html) {
            setError("Enter at least one valid website URL, username, password, or 2FA secret.");
            return null;
        }
        return sanitizeHtml(nextPlan.html);
    };

    applyBtn.addEventListener("click", async () => {
        if (busy || closed) return;
        setError("");
        const cand = candidates[currentIdx];
        if (!cand) return;
        const finalHtml = buildSanitizedHtmlForCurrent();
        if (!finalHtml) return;

        setBusy(true);
        try {
            const fp = filePassword();
            const stamp = nowStamp();
            const nextMeta = {
                ...(cand.meta || {}),
                FileType: "richtext",
                DateTimeModified: stamp,
            };
            const cipher = encryptVerified(finalHtml, fp);
            await updateTextFile(cand.id, cipher, nextMeta);

            if (state.trustedDevice && isLocalVaultSupported()) {
                await cacheUpsertedNote({
                    accountKey: state.activeAccountKey,
                    filePassword: fp,
                    entry: {
                        id: cand.id,
                        name: cand.name,
                        appProperties: nextMeta,
                        modifiedTime: new Date().toISOString(),
                        size: cipher.length,
                    },
                    cipher,
                    settingsJson: state.settingsJson,
                }).catch(() => {});
            }
            if (isLocalVaultSupported()) {
                await deleteEditDraft(cand.id, state.activeAccountKey).catch(() => {});
            }
            if (state.ramNoteTexts) state.ramNoteTexts.set(cand.id, finalHtml);
            if (Array.isArray(state.entries)) {
                const match = state.entries.find((e) => e && e.id === cand.id);
                if (match) match.meta = nextMeta;
            }
            stats.converted++;
            setBusy(false);
            advanceOrFinish();
        } catch (err) {
            console.error("Batch login convert apply failed", err);
            setBusy(false);
            setError("Could not save converted note. Please retry or skip this note.");
        }
    });

    saveCopyBtn.addEventListener("click", async () => {
        if (busy || closed) return;
        setError("");
        const cand = candidates[currentIdx];
        if (!cand) return;
        const finalHtml = buildSanitizedHtmlForCurrent();
        if (!finalHtml) return;

        setBusy(true);
        try {
            const fp = filePassword();
            const stamp = nowStamp();
            const copyName = buildBatchLoginCopyName(cand.name, allNamesLower);
            const copyMeta = {
                DateTimeCreated: stamp,
                DateTimeModified: stamp,
                CreationMethod: "new",
                FileType: "richtext",
            };
            const cipher = encryptVerified(finalHtml, fp);
            const created = await createTextFile(copyName, cipher, state.folders.entries, copyMeta);

            if (state.trustedDevice && isLocalVaultSupported()) {
                await cacheUpsertedNote({
                    accountKey: state.activeAccountKey,
                    filePassword: fp,
                    entry: {
                        id: created.id,
                        name: copyName,
                        appProperties: copyMeta,
                        modifiedTime: new Date().toISOString(),
                        size: cipher.length,
                    },
                    cipher,
                    settingsJson: state.settingsJson,
                }).catch(() => {});
            }

            const newEntry = {
                id: created.id,
                name: copyName,
                meta: copyMeta,
                modifiedTime: new Date().toISOString(),
            };
            if (Array.isArray(state.entries)) {
                state.entries.push(newEntry);
            } else {
                state.entries = [newEntry];
            }
            if (hooks && hooks.selectiveState && Array.isArray(hooks.selectiveState.entries)) {
                hooks.selectiveState.entries.push(newEntry);
            }
            if (state.ramNoteTexts) state.ramNoteTexts.set(created.id, finalHtml);
            if (hooks && typeof hooks.renderSelectivePicker === "function") hooks.renderSelectivePicker();
            if (hooks && typeof hooks.renderScratchpadSelect === "function") {
                hooks.renderScratchpadSelect(state.settingsJson && state.settingsJson.scratchpad_note_id);
            }

            stats.copies++;
            setBusy(false);
            advanceOrFinish();
        } catch (err) {
            console.error("Batch login convert save copy failed", err);
            setBusy(false);
            setError("Could not save structured copy. Please retry or skip this note.");
        }
    });

    skipBtn.addEventListener("click", () => {
        if (busy || closed) return;
        stats.skipped++;
        advanceOrFinish();
    });

    doneBtn.addEventListener("click", () => {
        if (busy || closed) return;
        cleanup();
    });

    addEntryBtn.addEventListener("click", () => {
        if (busy || closed) return;
        mapperCtrl.addEntry();
    });

    dialog.addEventListener("cancel", onCancel);
    dialog.addEventListener("close", onClose);

    activeBatchConvertClose = cleanup;
    renderCandidate();
    document.body.appendChild(dialog);
    if (typeof dialog.showModal === "function") {
        dialog.showModal();
    } else {
        dialog.setAttribute("open", "");
    }
}

async function onRunBatchLoginConvert(refs, hooks) {
    if (!refs.batchConvertLoginsBtn || state.mode === "offline") return;
    refs.batchConvertLoginsBtn.disabled = true;
    try {
        const result = await withStatus("Scanning login notes...", () =>
            scanNotesForBatchLoginConversion()
        );
        if (!refs.batchConvertStatus || !refs.batchConvertStatus.isConnected) return;

        if (result.candidates.length === 0) {
            let msg = "No unstructured login notes found (all login notes are already structured).";
            if (result.skippedSensitive > 0) {
                msg += ` Skipped ${result.skippedSensitive} locked sensitive note${result.skippedSensitive === 1 ? "" : "s"}.`;
            }
            refs.batchConvertStatus.textContent = msg;
            refs.batchConvertStatus.hidden = false;
            return;
        }

        openBatchConvertWizardModal({
            candidates: result.candidates,
            skippedSensitive: result.skippedSensitive,
            allNamesLower: result.allNamesLower,
            refs,
            hooks,
        });
    } catch (err) {
        console.error("Batch login scan failed", err);
        await showAlert("Could not scan notes for login conversion right now. Please try again.", "Scan & Convert Login Notes");
    } finally {
        if (refs.batchConvertLoginsBtn && refs.batchConvertLoginsBtn.isConnected && state.mode !== "offline") {
            refs.batchConvertLoginsBtn.disabled = false;
        }
    }
}



