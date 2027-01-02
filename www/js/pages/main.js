import {
    navigate,
    logout,
    applyTheme,
    applyNoteFontSize,
    suspendSessionTimer,
    resumeSessionTimer,
    isSessionSuspended,
    setBeforeAutoLockHandler,
    consumeSoftLockAccessToken,
    clearSoftLockAccessToken,
} from "../app.js";
import {
    state,
    filePassword,
    consumePendingIntent,
    CONFIG_FILE_NAME,
    SETTINGS_FILE_NAME,
    DEFAULT_SETTINGS,
    MAX_FAILED_TOTP_ATTEMPTS,
    DEFAULT_SENSITIVE_RELOCK_SECONDS,
    DEFAULT_TRASH_DAYS,
    resolveTrashDays,
} from "../state.js";
import {
    listChildren,
    listChildrenForSync,
    downloadText,
    createTextFile,
    updateTextFile,
    upsertTextFile,
    renameFile,
    deleteFile,
    findChild,
    findChildren,
    getUserInfo,
    getUserInfoWithToken,
    listFileRevisions,
    downloadRevisionText,
    findTrashFolder,
    ensureTrashFolder,
    moveFile,
    listTrash,
    deleteConfigAuxJson,
} from "../drive.js";
import { ensureFolders } from "../flow.js";
import { requestAccessTokenWithHint, requestAccessTokenSilentAttempt } from "../lib/google.js";
import { encryptData, encryptVerified, decryptData } from "../crypto/crypto.js";
import {
    showStatus,
    withStatus,
    flashStatus,
    showAlert,
    showPrompt,
    showConfirm,
    showYesNo,
    buildModal,
    showPasswordPrompt,
    showTotpPrompt,
} from "../lib/dialogs.js";
import { nowStamp, appMetaProps } from "../lib/meta.js";
import { detectFileType } from "../lib/fileType.js";
import { buildNoteExport, sanitizeName } from "../lib/noteExport.js";
import { showNoteSearch } from "../lib/searchDialog.js";
import { isSensitiveContent, wrapSensitive, unwrapSensitive } from "../lib/sensitiveNote.js";
import {
    validateNotePasswordRule,
    validateSensitivityTransitionInputs,
    buildConvertedNoteMeta,
    remapSettingsForNoteReplacement,
    isScratchpadNoteEntry,
} from "../lib/noteSensitivity.js";
import {
    isLocalVaultSupported,
    getTrustedDeviceMeta,
    resolveAccountKeyForEmail,
    setActiveAccountKey,
    forgetDevice,
    readDecryptedManifest,
    readCachedEntryCipher,
    syncVaultFromDrive,
    formatSafeSyncError,
    cacheUpsertedNote,
    cacheRenamedNote,
    cacheDeletedNote,
    cacheUpdatedSettings,
    recordFailedTotpAttempt,
    resetFailedTotpAttempts,
    resolveMaxOfflineFileMb,
    resolveMaxOfflineFileBytes,
    resolveOfflineCacheScope,
    isNoteInOfflineScope,
    DEFAULT_OFFLINE_CACHE_SCOPE,
    VALID_OFFLINE_CACHE_SCOPES,
    enqueueOfflineOutboxOp,
    listOfflineOutboxOps,
    countOfflineOutboxOps,
    removeOfflineOutboxOp,
    GLOBAL_LOCKOUT_SCOPE,
    acknowledgeIntrusionEvents,
    saveEditDraft,
    loadEditDraft,
    deleteEditDraft,
} from "../lib/localVault.js";
import { LOCKOUT_FILE_NAME } from "../lib/lockout.js";
import { computeTotp, verifyTotp } from "../lib/totp.js";
import { renderQrSvg, MAX_QR_UTF8_BYTES } from "../lib/qr.js";
import {
    parseSafeUrl,
    parseTotpLine,
    detectCardCandidate,
    formatCardGroups,
    findInvalidLuhnCards,
    detectWifiBlock,
    extractLineActions,
    detectLoginCombo,
    resolveWikiTarget,
    findBacklinks,
    replaceWikiLinksInText,
    tokenizeReadOnlyText,
    buildCharacterGrid,
    rotatePasswordInHtml,
} from "../lib/smartNote.js";
import {
    stripAndCompressImage,
    createVoiceMemoRecorder,
    isVoiceRecordingSupported,
    formatDuration,
} from "../lib/mediaCapture.js";
import { computeLineDiff, htmlToDiffLines } from "../lib/diff.js";
import {
    isValidIsoDate,
    extractExpiriesFromText,
    classifyExpiry,
    collectVaultExpiries,
    buildSafeCalendarIcs,
} from "../lib/expiry.js";
import { validateDeadDropPassphrase, createDeadDropFile } from "../lib/deadDrop.js";
import { sanitizeHtml } from "../lib/sanitize.js";
import { copySecretWithAutoClear } from "../lib/clipboard.js";
import {
    showPasswordGeneratorModal,
    generateRandomPassword,
    strengthLabel,
} from "../lib/pwgen.js";
import {
    showTemplatePickerModal,
    detectTemplateSecrets,
    stripTemplateSecrets,
    validateCustomTemplate,
    normalizeCustomTemplates,
} from "../lib/templates.js";
import {
    mountInRamPdfViewer,
    extractEmbeddedImagesFromElement,
    openFrontBackIdViewer,
    isSafeViewerImageSrc,
    buildSafeImageDownloadSpec,
} from "../lib/pdfViewer.js";
import {
    reconnectOfflineSession,
    silentSyncOnlineSession,
    emitOnlineUpgrade,
    formatPartialSyncWarning,
    registerCurrentTrustedDeviceOnDrive,
} from "../lib/reconnect.js";
import { createAutoSyncController, PERIODIC_SYNC_INTERVAL_MS } from "../lib/autoSync.js";
import {
    extractNoteHeadingsFromElement,
    buildDuplicateNoteName,
    extractSelectedHtmlFragment,
    resolveNoteSortOrder,
    sortVaultEntries,
    VALID_NOTE_SORT_ORDERS,
    DEFAULT_NOTE_SORT_ORDER,
    buildLoginRelaySequence,
    countChecklistProgress,
    uncheckAllChecklists,
} from "../lib/noteTools.js";
import {
    buildLoginConversionPlan,
    createInteractiveLoginMapper,
    extractAllLoginsFromHtml,
    extractHostname,
    matchDomainToLogin,
} from "../lib/loginParser.js";
import {
    normalizeAliasBaseEmail,
    deriveAliasTagFromSite,
    generateEmailPlusAlias,
} from "../lib/emailAlias.js";
import {
    isFileSystemAccessSupported,
    isLocalBackupReminderDue,
    loadLocalBackupConfig,
    saveLocalBackupConfig,
    writeEncryptedBackupToFolder,
} from "../lib/localFolderBackup.js";
import {
    buildEncryptedBackupPayload,
    buildBackupFilename,
} from "../lib/vaultBackup.js";
import {
    collectAuthenticatorEntries,
    filterAuthenticatorEntries,
    computeAuthenticatorCode,
} from "../lib/authenticatorHub.js";
import {
    SMART_FILTER_KEYS,
    SMART_FILTER_LABELS,
    filterEntriesBySmartFilter,
    countEntriesBySmartFilter,
} from "../lib/noteFilters.js";
import { buildHomeDashboardModel } from "../lib/homeDashboard.js";
import {
    analyzeVaultStorage,
    compressOversizedImagesInHtml,
    compressDataUrlWithCanvas,
} from "../lib/storageAnalyzer.js";
import {
    collectEligibleBinderNotes,
    createEmergencyBinderFile,
} from "../lib/emergencyBinder.js";
import { openMenu } from "./menu.js";

export { DEFAULT_TRASH_DAYS, resolveTrashDays };

export function getUnlockedSensitiveNoteForBridge() {
    if (!current || !current.sensitive || !current.notePassword || isMediaType(current.meta)) {
        return null;
    }
    if (state.mode === "offline" && current.cached === false) return null;
    const editor = document.getElementById("editor");
    if (!editor) return null;
    const html = readEditorContent();
    if (typeof html !== "string" || isSensitiveContent(html) || html.trimStart().startsWith("data:")) {
        return null;
    }
    return {
        id: current.id,
        name: current.name,
        html,
        isSensitive: true,
        isUnlocked: true,
    };
}

// --- page-local state --------------------------------------------------------
let entries = [];          // [{id, name, meta, ...}] sorted (pinned first, then chosen sort order)
let current = null;        // {id, name, meta, sensitive, notePassword, cached?, localKey?, approxBytes?, skipReason?} or null (dummy)
// A sensitive note (see instructions/sensitive-notes.md) is sensitive from the
// moment it is created and stays so. While it is the open note it has
// sensitive: true and notePassword: its own extra password (needed to save it
// again). The password is dropped when another note is opened and when the page
// is left (teardown: settings, logout, session timeout).
let dirty = false;
let editMode = false;
// The dropdown value of the note that is actually on screen ("" = none). When
// opening a sensitive note is aborted, the dropdown goes back to this.
let shownSelection = "";
// SHA-256 (hex) and clean HTML snapshot of the loaded/saved richtext note's
// content, used to detect true unsaved changes, skip no-op Saves, and perform
// instant in-memory reverts without hitting Drive.
let savedContentHash = null;
let savedContentHtml = null;
let cachedManifest = null;
let keydownHandler = null;
let beforeUnloadHandler = null;
let popStateHandler = null;
let networkOnlineHandler = null;
let networkOfflineHandler = null;
let autoSyncController = null;
let pendingRemoteConflictEntry = null;
let visibilityChangeHandler = null;
let windowBlurHandler = null;
let pageHideHandler = null;
let sensitiveHiddenAt = null;
let hasUnsavedHistoryEntry = false;
let reconcileTimer = null;
let luhnCheckTimer = null;
let handlingPopState = false;
let connecting = false;
let startupAutoConnectInFlight = false;
let mainRenderGen = 0;
let syncingOffline = false;
let syncPromptOpen = false;
let syncOfflineGen = 0;
let findMatches = [];
let findIndex = -1;
let quickCopyOpen = false;
let quickCopyRowCopyHandlers = [];
let quickCopyRelay = null;
let activeRelayNextStep = null;
let sidebarQuery = "";
let sidebarActiveTag = "";
let sidebarExpiringOnly = false;
let sidebarSmartFilter = "all";
let smartFilterWarmInFlight = false;
let activeAuthHubCleanup = null;
let sidebarCollapsed = false;

// Phase 6 Wave B session state (cleared on teardown / lock / logout)
let splitPaneOpen = false;
let splitPaneNoteId = null;
let splitPaneLoadGen = 0;
let dragEnterDepth = 0;
let activeBatchUploadClose = null;
let localBackupReminderDismissed = false;
let dndDragEnterHandler = null;
let dndDragOverHandler = null;
let dndDragLeaveHandler = null;
let dndDropHandler = null;
let splitResizeHandler = null;
let currentSortOrder = DEFAULT_NOTE_SORT_ORDER;
let sidebarBulkMode = false;
const sidebarSelectedIds = new Set();
let sidebarBulkBusy = false;
let activeQrModalClose = null;
let activeVoiceRecorder = null;
const secretRevealTimers = new Map();
const editorTotpIntervals = new Set();
const quickCopyTotpIntervals = new Set();
const activeTimerSuspensions = new Set();
const mobileZoomBoundImgs = new WeakSet();
const notePlainTextCache = new Map();
let activePickerRelease = null;
let intentEventHandler = null;
let entriesLoaded = false;
let pendingSharePayload = null;

// Wave 6 (#23 encrypted unsaved drafts & #25 in-note TOC)
const DRAFT_DEBOUNCE_MS = 10000;
let draftDebounceTimer = null;
let lastDraftedKey = null;
let activeDraftFlush = null;
let pendingRecoveredDraft = null;
let tocDebounceTimer = null;
let currentHeadings = [];
let tocOutsideClickHandler = null;

// Wave 7 (#29 char grid, #30 rotate password, #31 in-RAM PDF & ID viewer, #34 save template)
let activePdfViewerHandle = null;
let activePdfBytes = null;
let activePdfFileName = "";
let activePdfPaused = false;
let pdfMountGen = 0;
let activeIdViewerHandle = null;
let activeCharGridClose = null;
let activeRotatePwClose = null;
let activeSaveTplClose = null;
// Wave 8 (single-note Structure as Login converter modal)
let activeLoginConvertClose = null;

const isMobile = () => window.matchMedia("(max-width: 768px)").matches;
const utf8Encoder = new TextEncoder();

// SHA-256 of a string as a lowercase hex digest (Web Crypto; secure-context).
async function sha256Hex(str) {
    const digest = await crypto.subtle.digest("SHA-256", utf8Encoder.encode(str));
    return Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Snapshot the current editor content's hash as the "last saved" baseline, so a
// later Save can be skipped when nothing changed. Computed from the exact same
// serialization (readEditorContent) that Save uses, so an unchanged note hashes
// identically and the Save becomes a no-op.
async function snapshotContentHash() {
    savedContentHash = await sha256Hex(readEditorContent());
}

// --- note metadata -----------------------------------------------------------
// A note entry's metadata (DateTimeCreated/DateTimeModified/CreationMethod/
// FileType) is stored as Drive custom file properties (appProperties), NOT in the
// file contents - the encrypted file holds only the actual note content. See
// instructions/note-meta-data.md. nowStamp() lives in ../lib/meta.js.
//
// Legacy fallback: notes written before this change embedded the metadata in the
// content as a "[metadata begin]...[metadata end]" section followed by one
// newline. parseNote() below reads that old layout when a file has no
// appProperties; such notes migrate to appProperties the next time they're saved.
const META_BEGIN = "[metadata begin]";
const META_END = "[metadata end]";

// Strip a trailing extension from a user-entered filename ('mynote.txt' -> 'mynote').
function stripExtension(name) {
    return name.replace(/\.[^.]+$/, "");
}

// Parse a legacy decrypted note entry (metadata embedded in the content) into
// { meta, content }. Only used as a fallback for notes that have no appProperties
// metadata; the oldest files have no metadata section at all, so we infer it.
function parseNote(text) {
    const beginIdx = text.indexOf(META_BEGIN);
    const endIdx = text.indexOf(META_END);
    if (beginIdx === -1 || endIdx === -1 || endIdx < beginIdx) {
        return { meta: inferLegacyMeta(text), content: text };
    }
    const meta = {};
    text.slice(beginIdx + META_BEGIN.length, endIdx).split("\n").forEach((line) => {
        const eq = line.indexOf("=");
        if (eq === -1) return;
        const key = line.slice(0, eq).trim();
        if (key) meta[key] = line.slice(eq + 1).trim();
    });
    // Content follows [metadata end] and exactly one newline.
    let rest = text.slice(endIdx + META_END.length);
    if (rest.startsWith("\r\n")) rest = rest.slice(2);
    else if (rest.startsWith("\n")) rest = rest.slice(1);
    return { meta, content: rest };
}

// Derive metadata for a legacy file that has no embedded metadata section.
function inferLegacyMeta(text) {
    const t = text.trimStart();
    const fileType = t.startsWith("data:image/") ? "image"
        : t.startsWith("data:audio/") ? "audio"
        : "richtext";
    return {
        DateTimeCreated: "",
        DateTimeModified: "",
        CreationMethod: fileType === "richtext" ? "new" : "upload",
        FileType: fileType,
    };
}

const isMediaType = (meta) => meta && meta.FileType !== "richtext";

// Display content using the right control per the FileType metadata key.
//   image / audio -> their media viewer (contents rendered)
//   any other UPLOADED file (a detected non-media MIME type, or "UNKNOWN") ->
//     a "Download this note to view" message; contents are NOT rendered.
//   everything else (richtext) -> the rich text editor.
function displayNote(meta, content) {
    const ft = meta && meta.FileType;
    if (ft === "image" || ft === "audio") {
        showMedia(content, ft);
    } else if (ft === "application/pdf") {
        showPdf(content);
    } else if (meta && meta.CreationMethod === "upload") {
        showUndisplayable();
    } else {
        showEditor(content);
    }
}

// --- render ------------------------------------------------------------------
export function render(container) {
    const myRenderGen = ++mainRenderGen;
    startupAutoConnectInFlight = false;
    container.innerHTML = `
        <div class="page main-page">
            <header class="app-header">
                <div class="header-top">
                    <h1 class="brand-title gradient">eNotesMgr</h1>
                    <div class="header-actions">
                        <button id="btn-home-dashboard" class="icon-btn" type="button" title="Home Dashboard" aria-label="Home Dashboard">🏠</button>
                        <button id="btn-sync-offline" class="icon-btn" type="button" title="Sync offline vault" aria-label="Sync offline vault" aria-busy="false"><svg class="sync-offline-icon" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4.8 16.5C2.6 15.8 2 12.8 3.6 11.1c.7-.7 1.6-1.1 2.5-1.1a6 6 0 0 1 11.5-1.4 4.2 4.2 0 0 1 2.6 7.2"/><g class="sync-offline-arrows"><path d="M9 15.2a3.6 3.6 0 0 1 6.1-1.3"/><path d="M15.4 11.8v2.3h-2.3"/><path d="M15 17.8a3.6 3.6 0 0 1-6.1 1.3"/><path d="M8.6 21.2v-2.3h2.3"/></g></svg></button>
                        <button id="btn-settings" class="icon-btn" title="Settings">⚙️</button>
                        <button id="btn-more" class="icon-btn" title="More options">☰</button>
                        <button id="btn-lock" class="icon-btn" title="Lock now (L)" aria-label="Lock now"><svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4.5" y="10.5" width="15" height="10.5" rx="2.5"/><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5"/></svg></button>
                        <button id="btn-logout" class="icon-btn" title="Logout" aria-label="Logout"><svg viewBox="0 0 24 24" width="22" height="22" fill="currentColor" aria-hidden="true"><path d="M5 11H13V13H5V16L0 12L5 8V11ZM3.99927 18H6.70835C8.11862 19.2447 9.97111 20 12 20C16.4183 20 20 16.4183 20 12C20 7.58172 16.4183 4 12 4C9.97111 4 8.11862 4.75527 6.70835 6H3.99927C5.82368 3.57111 8.72836 2 12 2C17.5228 2 22 6.47715 22 12C22 17.5228 17.5228 22 12 22C8.72836 22 5.82368 20.4289 3.99927 18Z"/></svg></button>
                    </div>
                </div>
                <div id="username" class="username"></div>
                <div id="fullname" class="fullname"></div>
                <div id="kbd-hint" class="kbd-hint">(? for keyboard shortcuts)</div>
            </header>

            <button id="shoulder-surfing-pill" class="shoulder-surfing-pill" type="button" hidden>🕶️ Travel Mode · Tap to exit</button>

            <div id="offline-bar" class="offline-bar" hidden>
                <span id="offline-sync-status" class="offline-sync-status"></span>
                <button id="btn-connect-sync" class="btn btn-filled btn-connect-sync" type="button">Connect &amp; Sync Google</button>
            </div>
            <div id="sync-status-pill" class="sync-status-pill" role="status" aria-live="polite" hidden></div>
            <div id="local-backup-reminder-pill" class="local-backup-reminder-pill" role="status" aria-live="polite" hidden>
                <span id="local-backup-reminder-text" class="local-backup-reminder-text"></span>
                <div class="local-backup-reminder-actions">
                    <button id="btn-local-backup-pill-now" type="button" class="btn btn-filled btn-xs">Backup Now</button>
                    <button id="btn-local-backup-pill-dismiss" type="button" class="btn btn-tonal btn-xs">Dismiss</button>
                </div>
            </div>

            <section class="toolbar glass">
                <select id="file-select" class="file-select" title="Select a note"></select>
                <button id="tb-search" class="btn btn-tonal tb-search" title="Search notes" aria-label="Search notes"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/></svg></button>
                <button id="tb-refresh" class="btn btn-tonal" title="Refresh the current note" aria-label="Refresh">↻</button>
                <button id="tb-new" class="btn btn-tonal" title="Create a new note">New</button>
                <button id="tb-upload" class="btn btn-tonal" title="Upload">↑U</button>
                <button id="tb-download" class="btn btn-tonal" title="Download">↓D</button>
                <button id="tb-save" class="btn btn-filled" title="Save the current note">Save</button>
                <button id="tb-rename" class="btn btn-tonal" title="Rename the current note">Rename</button>
                <button id="tb-new-sensitive" class="btn btn-tonal tb-sensitive" title="Create a new SENSITIVE note (protected by an extra password of its own)" aria-label="New sensitive note"><svg class="lock-icon" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4.5" y="10.5" width="15" height="10.5" rx="2.5"/><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5"/></svg><span>New</span></button>
                <button id="tb-upload-sensitive" class="btn btn-tonal tb-sensitive" title="Upload a file as a SENSITIVE note (protected by an extra password of its own)" aria-label="Upload a sensitive file"><svg class="lock-icon" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4.5" y="10.5" width="15" height="10.5" rx="2.5"/><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5"/></svg><span>↑U</span></button>
                <button id="tb-delete" class="btn btn-danger" title="Delete the current note">Delete</button>
            </section>

            <div id="workspace-split" class="workspace-split">
                <aside id="note-sidebar" class="note-sidebar" aria-label="Notes sidebar">
                    <div class="sidebar-header">
                        <span class="sidebar-title">Notes</span>
                        <button id="btn-sidebar-toggle" class="icon-btn-sm sidebar-toggle-btn" type="button" title="Collapse notes sidebar" aria-label="Collapse notes sidebar" aria-expanded="true">◀</button>
                    </div>
                    <div class="sidebar-search-wrap">
                        <input id="sidebar-search" type="search" class="text-input sidebar-search-input" placeholder="Filter notes..."
                               autocomplete="off" autocapitalize="off" spellcheck="false" aria-label="Filter notes in sidebar" />
                    </div>
                    <div id="sidebar-smart-filters" class="sidebar-smart-filters" role="group" aria-label="Smart note filters"></div>
                    <div class="sidebar-controls-row">
                        <select id="sidebar-sort-select" class="sort-select" aria-label="Sort notes">
                            <option value="alpha">A–Z</option>
                            <option value="modified">Modified</option>
                            <option value="recent">Recent</option>
                        </select>
                        <button id="btn-sidebar-bulk" type="button" class="btn btn-secondary btn-xs" aria-pressed="false">Select</button>
                    </div>
                    <div id="sidebar-bulk-bar" class="bulk-action-bar" hidden></div>
                    <div id="sidebar-tags" class="sidebar-tags" hidden></div>
                    <div id="sidebar-list" class="sidebar-list" role="listbox" aria-label="Notes list"></div>
                </aside>
                <button id="btn-sidebar-expand" class="sidebar-expand-strip" type="button" title="Expand notes sidebar" aria-label="Expand notes sidebar" aria-expanded="false" hidden>▶</button>

                <section class="note-area">
                    <div id="home-dashboard" class="home-dashboard" aria-label="Home Dashboard"></div>
                    <div id="editor-wrap" class="editor-wrap is-readonly" hidden>
                        <div id="remote-edit-conflict-banner" class="remote-edit-conflict-banner" role="alert" hidden>
                            <span id="remote-edit-conflict-text" class="remote-edit-conflict-text">This note changed on Google Drive while you were editing. Save to overwrite or Reload Remote.</span>
                            <div class="remote-edit-conflict-actions">
                                <button id="btn-conflict-keep-editing" type="button" class="btn btn-tonal btn-sm">Keep Editing</button>
                                <button id="btn-conflict-reload-remote" type="button" class="btn btn-filled btn-sm">Reload Remote</button>
                            </div>
                        </div>
                        <div class="editor-toolbar">
                            <button id="btn-edit-toggle" class="edit-toggle-btn" type="button" aria-pressed="false" title="Toggle Read-Only / Edit mode (E)">🔒 Read-Only · Edit</button>
                            <button id="btn-note-find" class="icon-btn-sm" type="button" title="Find in note (Ctrl+F)" aria-label="Find in note" hidden>🔍</button>
                            <button id="btn-note-toc" class="icon-btn-sm btn-icon" type="button" title="Jump to section" aria-label="Jump to section" aria-haspopup="menu" aria-expanded="false" hidden>📑</button>
                            <button id="btn-copy-lines" class="btn btn-tonal btn-sm" type="button" aria-pressed="false" title="Quick-copy lines &amp; values with 30s auto-clear" hidden>📋 Copy Lines</button>
                            <button id="btn-id-front-back" type="button" class="icon-btn-sm btn-icon" title="Front / Back ID Viewer" aria-label="Front / Back ID Viewer" hidden>🪪</button>
                            <button id="btn-split-view" class="icon-btn-sm" type="button" title="Side-by-side split view" aria-label="Side-by-side split view" aria-pressed="false" hidden>◫</button>
                            <button id="btn-note-info" class="icon-btn-sm" type="button" title="Note info, pin, tags &amp; versions" aria-label="Note info" hidden>ⓘ</button>
                            <div class="editor-format-controls editor-format-bar" id="editor-format-controls" hidden>
                                <button data-cmd="undo" class="fmt-btn fmt-btn-compact" title="Undo" type="button">↶</button>
                                <button data-cmd="redo" class="fmt-btn fmt-btn-compact" title="Redo" type="button">↷</button>
                                <button data-cmd="bold" class="fmt-btn" title="Bold" type="button"><b>B</b></button>
                                <button data-cmd="italic" class="fmt-btn" title="Italic" type="button"><i>I</i></button>
                                <button data-cmd="underline" class="fmt-btn" title="Underline" type="button"><u>U</u></button>
                                <button id="btn-fmt-mono" class="fmt-btn" title="Monospace / Code" type="button">&lt;/&gt;</button>
                                <button data-cmd="insertUnorderedList" class="fmt-btn" title="Bullet list" type="button">•</button>
                                <button id="btn-ins-checklist" class="fmt-btn" title="Insert checklist item" type="button">☑</button>
                                <button id="btn-ins-date" class="fmt-btn" title="Insert today's date (YYYY-MM-DD)" type="button">📅</button>
                                <button id="btn-ins-template" class="fmt-btn" title="Insert note template" type="button">📄</button>
                                <button id="btn-mask-secret" class="fmt-btn" title="Hide / mask selected secret" type="button">🙈</button>
                                <button id="btn-pw-gen" class="fmt-btn" title="Password &amp; Passphrase Generator" type="button">🔑</button>
                                <button id="ins-image" class="fmt-btn" title="Insert Image from local device" type="button">🖼️</button>
                                <button id="ins-audio" class="fmt-btn" title="Insert Audio from local device" type="button">🔊</button>
                                <button id="btn-scan-photo" class="fmt-btn" title="Scan document photo (strip EXIF &amp; compress)" type="button">📷</button>
                                <button id="btn-record-voice" class="fmt-btn" title="Record encrypted voice memo" type="button">🎙️</button>
                                <button id="btn-split-selection" class="fmt-btn" title="Split selection into new note" aria-label="Split selection into new note" type="button">✂ Split</button>
                                <button id="btn-rotate-password" type="button" class="fmt-btn" title="Rotate password" aria-label="Rotate password">🔄 Rotate PW</button>
                            </div>
                        </div>
                        <div id="note-toc-popover" class="note-toc-popover" popover="auto" role="menu" aria-label="Note sections"></div>
                        <div id="in-note-find" class="in-note-find" hidden>
                            <input id="find-input" type="text" class="text-input find-input" placeholder="Find in note..."
                                   autocomplete="off" autocapitalize="off" spellcheck="false" />
                            <span id="find-count" class="find-count" aria-live="polite"></span>
                            <button id="find-prev" type="button" class="icon-btn-sm" title="Previous match (Shift+Enter)" aria-label="Previous match">▲</button>
                            <button id="find-next" type="button" class="icon-btn-sm" title="Next match (Enter)" aria-label="Next match">▼</button>
                            <button id="find-close" type="button" class="icon-btn-sm" title="Close find (Esc)" aria-label="Close find">✕</button>
                        </div>
                        <div id="luhn-warning-bar" class="luhn-warning-bar" role="status" aria-live="polite" hidden></div>
                        <div id="draft-recovery-banner" class="draft-recovery-banner" role="status" hidden>
                            <span id="draft-recovery-text" class="draft-recovery-text"></span>
                            <div class="draft-recovery-actions">
                                <button id="btn-draft-restore" type="button" class="btn btn-primary btn-sm">Restore Draft</button>
                                <button id="btn-draft-discard" type="button" class="btn btn-secondary btn-sm">Discard</button>
                            </div>
                        </div>
                        <div id="checklist-progress-bar" class="checklist-progress-bar" hidden>
                            <span id="checklist-progress-text" class="checklist-progress-text" aria-live="polite"></span>
                            <button id="btn-checklist-reset-all" type="button" class="btn btn-tonal btn-sm">Reset All</button>
                        </div>
                        <!-- spellcheck off: browser "enhanced" / cloud spell checkers
                             (Chrome, Edge) send the typed text to their servers. -->
                        <div id="editor" class="editor is-readonly" contenteditable="false" spellcheck="false"
                             data-placeholder="Write your note here..."></div>
                        <div id="quick-copy-view" class="quick-copy-view" hidden></div>
                    </div>
                    <div id="media-viewer" class="media-viewer" hidden></div>
                    <aside id="split-pane" class="split-pane-panel" aria-label="Side-by-side reference note" hidden>
                        <div class="split-pane-header">
                            <select id="split-pane-select" class="text-input split-pane-select" aria-label="Select reference note"></select>
                            <button id="btn-split-pane-close" type="button" class="icon-btn-sm" title="Close split view" aria-label="Close split view">✕</button>
                        </div>
                        <div id="split-pane-body" class="split-pane-body" tabindex="0"></div>
                    </aside>
                </section>
            </div>
            <div id="dropzone-overlay" class="dropzone-overlay" hidden aria-hidden="true">
                <div class="dropzone-card">
                    <div class="dropzone-icon">📂</div>
                    <div id="dropzone-title" class="dropzone-title">Drop files to upload to eNotesMgr</div>
                    <div id="dropzone-sub" class="dropzone-sub">Files are encrypted locally before upload</div>
                </div>
            </div>
        </div>

        <input id="hidden-upload" type="file" hidden />
        <input id="hidden-upload-sensitive" type="file" hidden />
        <input id="hidden-ins-image" type="file" accept="image/*" hidden />
        <input id="hidden-ins-audio" type="file" accept="audio/*" hidden />
        <input id="scan-photo-input" type="file" accept="image/*" capture="environment" hidden />`;

    container.querySelector("#username").textContent = state.username || "";
    container.querySelector("#fullname").textContent = state.fullName || "";
    ensureSrAnnouncer();

    // Header buttons
    container.querySelector("#btn-home-dashboard").addEventListener("click", onGoHomeDashboard);
    container.querySelector("#btn-sync-offline").addEventListener("click", onSyncOffline);
    container.querySelector("#btn-settings").addEventListener("click", async () => {
        if (!(await confirmLeaveIfDirty("You have unsaved changes. Save before opening Settings?"))) return;
        navigate("settings");
    });
    container.querySelector("#btn-more").addEventListener("click", () =>
        openMenu({
            confirmLeave: () => confirmLeaveIfDirty("You have unsaved changes. Save before leaving this note?"),
            onOpenTrash: () => openTrashModal(),
            onOpenScratchpad: () => openQuickScratchpad(),
            onOpenAuthHub: () => openAuthenticatorHubModal(),
            onOpenStorageAnalyzer: () => openStorageAnalyzerModal(),
            onOpenEmergencyBinder: () => openEmergencyBinderModal(),
            onToggleShoulderSurfing: () => {
                state.shoulderSurfing = !state.shoulderSurfing;
                applyShoulderSurfingUi();
            },
        })
    );
    container.querySelector("#shoulder-surfing-pill").addEventListener("click", () => {
        state.shoulderSurfing = false;
        applyShoulderSurfingUi();
    });
    container.querySelector("#btn-lock").addEventListener("click", async () => {
        if (!(await confirmLeaveIfDirty("You have unsaved changes. Save before locking?"))) return;
        cancelDraftAutosave();
        if (activeDraftFlush) await activeDraftFlush.catch(() => {});
        await logout({ purgeDrafts: true, softLock: true });
    });
    container.querySelector("#btn-logout").addEventListener("click", async () => {
        if (!(await confirmLeaveIfDirty("You have unsaved changes. Save before logging out?"))) return;
        cancelDraftAutosave();
        if (activeDraftFlush) await activeDraftFlush.catch(() => {});
        await logout({ purgeDrafts: true, softLock: false });
    });

    // Offline banner button & remote edit conflict banner actions
    container.querySelector("#btn-connect-sync").addEventListener("click", () => onConnectAndSyncGoogle());
    container.querySelector("#btn-conflict-keep-editing").addEventListener("click", () => {
        hideRemoteEditConflictBanner();
    });
    container.querySelector("#btn-conflict-reload-remote").addEventListener("click", onReloadRemoteConflictNote);

    // Desktop split-view sidebar controls
    container.querySelector("#btn-sidebar-toggle").addEventListener("click", onToggleSidebar);
    container.querySelector("#btn-sidebar-expand").addEventListener("click", onToggleSidebar);
    const sidebarSearchEl = container.querySelector("#sidebar-search");
    sidebarSearchEl.addEventListener("input", () => {
        sidebarQuery = sidebarSearchEl.value || "";
        renderSidebar();
    });
    sidebarSearchEl.addEventListener("keydown", (e) => {
        if (e.key === "Escape") {
            e.preventDefault();
            e.stopPropagation();
            if (sidebarSearchEl.value) {
                sidebarSearchEl.value = "";
                sidebarQuery = "";
                renderSidebar();
            } else {
                sidebarSearchEl.blur();
            }
        }
    });
    const sidebarSortEl = container.querySelector("#sidebar-sort-select");
    currentSortOrder = resolveNoteSortOrder(state.settingsJson);
    sidebarSortEl.value = currentSortOrder;
    sidebarSortEl.addEventListener("change", () => {
        onChangeSortOrder(sidebarSortEl.value);
    });
    container.querySelector("#btn-sidebar-bulk").addEventListener("click", () => {
        setSidebarBulkMode(!sidebarBulkMode);
    });
    applySidebarCollapsed(Boolean(state.settingsJson && state.settingsJson.sidebar_collapsed === true));

    // Per-note Read-Only / Edit mode toggle & Read-Only bar controls
    container.querySelector("#btn-edit-toggle").addEventListener("click", onToggleEdit);
    container.querySelector("#btn-note-find").addEventListener("click", () => {
        const bar = document.getElementById("in-note-find");
        if (bar && !bar.hidden) closeInNoteFind();
        else openInNoteFind();
    });
    container.querySelector("#btn-note-toc").addEventListener("click", onToggleNoteToc);
    const tocPopoverEl = container.querySelector("#note-toc-popover");
    tocPopoverEl.addEventListener("toggle", (e) => {
        const tocBtn = document.getElementById("btn-note-toc");
        const isOpen = e && e.newState === "open";
        if (tocBtn) tocBtn.setAttribute("aria-expanded", String(isOpen));
    });
    tocPopoverEl.addEventListener("keydown", onTocPopoverKeydown);
    container.querySelector("#btn-copy-lines").addEventListener("click", toggleQuickCopyMode);
    container.querySelector("#btn-id-front-back").addEventListener("click", onOpenFrontBackIdViewer);
    container.querySelector("#btn-split-view").addEventListener("click", onToggleSplitView);
    container.querySelector("#btn-split-pane-close").addEventListener("click", () => closeSplitPane());
    container.querySelector("#split-pane-select").addEventListener("change", (e) => {
        void loadSplitPaneNote(e.target.value);
    });
    container.querySelector("#btn-local-backup-pill-now").addEventListener("click", () => {
        void onRunLocalBackupFromPill();
    });
    container.querySelector("#btn-local-backup-pill-dismiss").addEventListener("click", () => {
        localBackupReminderDismissed = true;
        const pill = document.getElementById("local-backup-reminder-pill");
        if (pill) pill.hidden = true;
    });
    container.querySelector("#btn-note-info").addEventListener("click", () => openNoteInfoModal());
    container.querySelector("#btn-draft-restore").addEventListener("click", onRestoreDraft);
    container.querySelector("#btn-draft-discard").addEventListener("click", onDiscardDraft);
    container.querySelector("#btn-checklist-reset-all").addEventListener("click", onResetAllChecklists);

    // In-note Find bar controls
    const findInputEl = container.querySelector("#find-input");
    findInputEl.addEventListener("input", runInNoteFind);
    findInputEl.addEventListener("keydown", (e) => {
        if (e.key === "Escape") {
            e.preventDefault();
            e.stopPropagation();
            closeInNoteFind();
        } else if (e.key === "Enter") {
            e.preventDefault();
            if (findMatches.length) setActiveFindMatch(findIndex + (e.shiftKey ? -1 : 1));
        }
    });
    container.querySelector("#find-prev").addEventListener("click", () => {
        if (findMatches.length) setActiveFindMatch(findIndex - 1);
    });
    container.querySelector("#find-next").addEventListener("click", () => {
        if (findMatches.length) setActiveFindMatch(findIndex + 1);
    });
    container.querySelector("#find-close").addEventListener("click", closeInNoteFind);

    // Toolbar buttons
    container.querySelector("#tb-refresh").addEventListener("click", onRefresh);
    container.querySelector("#tb-new").addEventListener("click", onNew);
    container.querySelector("#tb-upload").addEventListener("click", () => {
        if (state.mode === "offline") return;
        openFilePickerWithSuspend(container.querySelector("#hidden-upload"));
    });
    container.querySelector("#tb-download").addEventListener("click", onDownload);
    container.querySelector("#tb-save").addEventListener("click", onSave);
    container.querySelector("#tb-rename").addEventListener("click", onRename);
    container.querySelector("#tb-new-sensitive").addEventListener("click", onNewSensitive);
    container.querySelector("#tb-upload-sensitive").addEventListener("click", () => {
        if (state.mode === "offline") return;
        openFilePickerWithSuspend(container.querySelector("#hidden-upload-sensitive"));
    });
    container.querySelector("#tb-delete").addEventListener("click", onDelete);

    container.querySelector("#file-select").addEventListener("change", onSelectChange);
    container.querySelector("#tb-search").addEventListener("click", () => onSearch());

    // Editor format buttons (Edit mode only)
    container.querySelectorAll(".editor-toolbar [data-cmd]").forEach((btn) => {
        btn.addEventListener("mousedown", (e) => {
            e.preventDefault(); // keep selection in editor
            if (!editMode) return;
            document.execCommand(btn.dataset.cmd, false, null);
            markDirty();
        });
    });
    container.querySelector("#btn-fmt-mono").addEventListener("mousedown", (e) => {
        e.preventDefault();
        if (!editMode) return;
        toggleMonospaceFormat();
    });
    container.querySelector("#btn-ins-checklist").addEventListener("mousedown", (e) => {
        e.preventDefault();
        if (!editMode) return;
        insertChecklistItem();
    });
    container.querySelector("#btn-ins-date").addEventListener("mousedown", (e) => {
        e.preventDefault();
        if (!editMode) return;
        insertTodayDate();
    });
    container.querySelector("#btn-ins-template").addEventListener("mousedown", (e) => {
        e.preventDefault();
    });
    container.querySelector("#btn-ins-template").addEventListener("click", onInsertTemplate);
    container.querySelector("#btn-mask-secret").addEventListener("mousedown", (e) => {
        e.preventDefault();
        if (!editMode) return;
        toggleSecretMaskFormat();
    });
    container.querySelector("#btn-pw-gen").addEventListener("mousedown", (e) => {
        e.preventDefault();
    });
    container.querySelector("#btn-pw-gen").addEventListener("click", onOpenPasswordGenerator);
    container.querySelector("#ins-image").addEventListener("mousedown", (e) => {
        e.preventDefault();
        if (!editMode) return;
        openFilePickerWithSuspend(container.querySelector("#hidden-ins-image"));
    });
    container.querySelector("#ins-audio").addEventListener("mousedown", (e) => {
        e.preventDefault();
        if (!editMode) return;
        openFilePickerWithSuspend(container.querySelector("#hidden-ins-audio"));
    });
    container.querySelector("#btn-scan-photo").addEventListener("mousedown", (e) => {
        e.preventDefault();
        if (!editMode) return;
        openFilePickerWithSuspend(container.querySelector("#scan-photo-input"));
    });
    container.querySelector("#btn-record-voice").addEventListener("mousedown", (e) => {
        e.preventDefault();
    });
    container.querySelector("#btn-record-voice").addEventListener("click", onOpenVoiceMemoModal);
    container.querySelector("#btn-split-selection").addEventListener("mousedown", (e) => {
        e.preventDefault(); // preserve selection inside #editor before click reads window.getSelection()
    });
    container.querySelector("#btn-split-selection").addEventListener("click", onSplitSelection);
    container.querySelector("#btn-rotate-password").addEventListener("mousedown", (e) => {
        e.preventDefault();
    });
    container.querySelector("#btn-rotate-password").addEventListener("click", onOpenRotatePasswordModal);

    const editorEl = container.querySelector("#editor");
    editorEl.addEventListener("input", () => {
        if (findMatches.length) {
            clearFindHighlights(editorEl);
            const countEl = document.getElementById("find-count");
            if (countEl) countEl.textContent = "";
        }
        markDirty();
        scheduleLuhnCheck();
        scheduleTocRefresh();
        updateChecklistProgressBar();
    });

    // Checklist toggles: interactive only in Edit mode.
    editorEl.addEventListener("change", (e) => {
        const cb = e.target && e.target.closest && e.target.closest('input[type="checkbox"]');
        if (!cb) return;
        if (!editMode) {
            cb.checked = cb.hasAttribute("checked");
            return;
        }
        if (cb.checked) cb.setAttribute("checked", "");
        else cb.removeAttribute("checked");
        markDirty();
        updateChecklistProgressBar();
    });

    // Inline secret masking: tapping a .secret-mask in Read-Only mode reveals
    // it for 10 seconds before auto-re-hiding.
    editorEl.addEventListener("click", (e) => {
        if (editMode) return;
        if (e.target && e.target.closest && e.target.closest(".secret-copy-btn")) return;
        const mask = e.target && e.target.closest && e.target.closest(".secret-mask");
        if (!mask) return;
        e.preventDefault();
        toggleSecretReveal(mask);
    });

    // On PC in Read-Only mode, clicking an embedded image opens the full-screen lightbox.
    // Edit-mode embed selection stays handled separately by wireEmbedSelection().
    if (!isMobile()) {
        editorEl.addEventListener("click", (e) => {
            if (editMode || quickCopyOpen || popupOpen()) return;
            const img = e.target && e.target.closest && e.target.closest(".media-embed img");
            if (!img) return;
            const rawSrc = img.getAttribute("src") || img.src || "";
            if (!isSafeViewerImageSrc(rawSrc)) return;
            e.preventDefault();
            openImageLightbox([{
                src: rawSrc.trim(),
                alt: (img.getAttribute("alt") || "").trim(),
                label: (img.getAttribute("data-label") || img.getAttribute("title") || img.getAttribute("alt") || "").trim(),
            }]);
        });
    }

    // Intercept pasted images (e.g. screenshots) and sanitize pasted HTML.
    editorEl.addEventListener("paste", onEditorPaste);

    // Keyboard undo/redo. Routed through the same execCommand the toolbar
    // Undo/Redo buttons use, so the keyboard and buttons share one history.
    // Ctrl/Cmd+Z = undo, Ctrl/Cmd+Y or Ctrl/Cmd+Shift+Z = redo.
    editorEl.addEventListener("keydown", (e) => {
        if (!editMode) return;
        if (!(e.ctrlKey || e.metaKey)) return;
        const k = e.key.toLowerCase();
        if (k === "z" && !e.shiftKey) {
            e.preventDefault();
            document.execCommand("undo");
            markDirty();
            scheduleLuhnCheck();
            scheduleTocRefresh();
        } else if (k === "y" || (k === "z" && e.shiftKey)) {
            e.preventDefault();
            document.execCommand("redo");
            markDirty();
            scheduleLuhnCheck();
            scheduleTocRefresh();
        }
    });

    // On PC, let the user click an embedded image/audio to select it and then
    // remove it with Delete / Backspace (Edit mode only).
    if (!isMobile()) wireEmbedSelection(editorEl);

    // Hidden file inputs
    container.querySelector("#hidden-upload").addEventListener("change", onUploadFile);
    container.querySelector("#hidden-upload-sensitive").addEventListener("change", onUploadSensitiveFile);
    container.querySelector("#hidden-ins-image").addEventListener("change", onInsertImage);
    container.querySelector("#hidden-ins-audio").addEventListener("change", onInsertAudio);
    container.querySelector("#scan-photo-input").addEventListener("change", onScanPhoto);

    // Online / offline network banner & auto-reconnect pill engine (+ 5-min periodic sync).
    autoSyncController = createAutoSyncController({
        isOnlineFn: () => (typeof navigator !== "undefined" ? navigator.onLine !== false : true),
        canRunSilentFn: () => Boolean(state.accessToken && filePassword()),
        runSilentSyncFn: (ctx) => runSilentSyncAndApply(ctx),
        onStateChange: (pill) => renderSyncStatusPill(pill),
        periodicIntervalMs: PERIODIC_SYNC_INTERVAL_MS,
        isVisibleFn: () => typeof document === "undefined" || document.visibilityState === "visible",
        getPendingCountFn: () => state.pendingOutboxCount || 0,
    });
    autoSyncController.startPeriodicSync();

    networkOfflineHandler = () => {
        updateOfflineBar();
        if (autoSyncController) {
            autoSyncController.onNetworkOffline({ pendingCount: state.pendingOutboxCount });
        }
    };
    networkOnlineHandler = () => {
        updateOfflineBar();
        if (autoSyncController) {
            autoSyncController.onNetworkOnline({ pendingCount: state.pendingOutboxCount });
        }
    };
    window.addEventListener("offline", networkOfflineHandler);
    window.addEventListener("online", networkOnlineHandler);

    if (typeof navigator !== "undefined" && navigator.onLine === false) {
        autoSyncController.onNetworkOffline({ pendingCount: state.pendingOutboxCount });
    }

    // Sensitive-note background auto-re-lock, QR transfer auto-close, & normal-note draft flush.
    visibilityChangeHandler = onVisibilityChange;
    document.addEventListener("visibilitychange", visibilityChangeHandler);
    windowBlurHandler = onMainWindowBlur;
    window.addEventListener("blur", windowBlurHandler);
    pageHideHandler = () => {
        flushPendingDraftNow();
    };
    window.addEventListener("pagehide", pageHideHandler);
    setBeforeAutoLockHandler(() => flushPendingDraftNow());

    // Browser tab close / reload guard (only while editing with unsaved changes).
    beforeUnloadHandler = (e) => {
        if (current && editMode && dirty) {
            flushPendingDraftNow();
            e.preventDefault();
            e.returnValue = "";
        }
    };
    window.addEventListener("beforeunload", beforeUnloadHandler);

    // Phone Back / swipe-back guard while editing with unsaved changes.
    popStateHandler = () => {
        if (!(current && editMode && dirty)) {
            hasUnsavedHistoryEntry = false;
            return;
        }
        try {
            history.pushState({ enotesmgrUnsaved: true }, "");
            hasUnsavedHistoryEntry = true;
        } catch (_) {
            /* ignore */
        }
        if (handlingPopState) return;
        handlingPopState = true;
        confirmLeaveIfDirty("You have unsaved changes. Save before leaving edit mode?")
            .then((proceed) => {
                if (proceed && current && editMode) setEditMode(false);
            })
            .finally(() => {
                handlingPopState = false;
            });
    };
    window.addEventListener("popstate", popStateHandler);

    // Keyboard shortcuts are PC-only (see instructions/UI/keyboard-shortcuts.md).
    if (!isMobile()) {
        keydownHandler = onGlobalKeydown;
        document.addEventListener("keydown", keydownHandler);
    }

    attachWorkspaceDragAndDrop(container);
    splitResizeHandler = () => {
        if (!isDesktopSplitSupported() && splitPaneOpen) {
            closeSplitPane();
        }
        updateSplitViewButtonVisibility();
    };
    window.addEventListener("resize", splitResizeHandler, { passive: true });

    entriesLoaded = false;
    intentEventHandler = () => {
        if (entriesLoaded) processPendingIntent();
    };
    window.addEventListener("enotesmgr:intent", intentEventHandler);

    updateOfflineBar();
    renderIntrusionAlertBanner(container);
    applyShoulderSurfingUi({ skipRebuild: true });
    setEditMode(false);
    refreshEntries().then(() => {
        if (myRenderGen !== mainRenderGen || !document.getElementById("file-select")) return;
        entriesLoaded = true;
        processPendingIntent();
        void refreshLocalBackupReminderPill(myRenderGen);
        if (
            state.mode === "offline" &&
            filePassword() &&
            (typeof navigator === "undefined" || navigator.onLine !== false)
        ) {
            void runStartupAutoConnect(myRenderGen);
        }
    });
}

function formatIntrusionTime(iso) {
    if (!iso) return "unknown time";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    try {
        return d.toLocaleString();
    } catch (_) {
        return String(iso);
    }
}

function renderIntrusionAlertBanner(container) {
    if (!container || !Array.isArray(state.intrusionAlerts) || state.intrusionAlerts.length === 0) {
        return;
    }
    const existing = container.querySelector("#intrusion-alert-banner");
    if (existing) existing.remove();

    const offlineBar = container.querySelector("#offline-bar");
    if (!offlineBar || !offlineBar.parentNode) return;

    const alerts = state.intrusionAlerts.slice();
    const count = alerts.length;
    const lastEvent = alerts[alerts.length - 1];
    const lastTime = formatIntrusionTime(lastEvent && lastEvent.at);

    const banner = document.createElement("div");
    banner.id = "intrusion-alert-banner";
    banner.className = "intrusion-alert-banner";
    banner.setAttribute("role", "alert");

    const topRow = document.createElement("div");
    topRow.className = "intrusion-alert-top";

    const msgEl = document.createElement("span");
    msgEl.className = "intrusion-alert-text";
    msgEl.textContent = `\u26A0\uFE0F Security Alert: ${count} failed unlock attempt(s) detected (last: ${lastTime})`;

    const actions = document.createElement("div");
    actions.className = "intrusion-alert-actions";

    const detailsBtn = document.createElement("button");
    detailsBtn.id = "btn-intrusion-details";
    detailsBtn.type = "button";
    detailsBtn.className = "btn btn-tonal btn-sm";
    detailsBtn.textContent = "Details";
    detailsBtn.setAttribute("aria-expanded", "false");

    const dismissBtn = document.createElement("button");
    dismissBtn.id = "btn-intrusion-dismiss";
    dismissBtn.type = "button";
    dismissBtn.className = "btn btn-tonal btn-sm";
    dismissBtn.textContent = "Dismiss";

    actions.append(detailsBtn, dismissBtn);
    topRow.append(msgEl, actions);

    const detailsList = document.createElement("ul");
    detailsList.id = "intrusion-details-list";
    detailsList.className = "intrusion-details-list";
    detailsList.hidden = true;

    for (let i = alerts.length - 1; i >= 0; i--) {
        const ev = alerts[i];
        if (!ev) continue;
        const li = document.createElement("li");
        li.className = "intrusion-detail-item";

        const sourceBadge = document.createElement("span");
        sourceBadge.className = "intrusion-source-badge";
        sourceBadge.textContent = String(ev.source || "online");

        const timeSpan = document.createElement("span");
        timeSpan.className = "intrusion-detail-time";
        timeSpan.textContent = formatIntrusionTime(ev.at);

        li.append(sourceBadge, timeSpan);
        if (ev.deviceHint) {
            const hintSpan = document.createElement("span");
            hintSpan.className = "intrusion-detail-hint";
            hintSpan.textContent = `(${ev.deviceHint})`;
            li.appendChild(hintSpan);
        }
        detailsList.appendChild(li);
    }

    detailsBtn.addEventListener("click", () => {
        detailsList.hidden = !detailsList.hidden;
        detailsBtn.setAttribute("aria-expanded", String(!detailsList.hidden));
    });

    dismissBtn.addEventListener("click", async () => {
        dismissBtn.disabled = true;
        try {
            const scopes = new Set([GLOBAL_LOCKOUT_SCOPE]);
            if (state.activeAccountKey) scopes.add(state.activeAccountKey);
            if (state.intrusionScopeKey) scopes.add(state.intrusionScopeKey);
            for (const scope of scopes) {
                await acknowledgeIntrusionEvents(scope).catch(() => {});
            }
            if (state.mode === "online" && state.folders && state.folders.config) {
                await deleteConfigAuxJson(state.folders.config, LOCKOUT_FILE_NAME).catch(() => {});
            }
        } finally {
            state.intrusionAlerts = [];
            state.intrusionScopeKey = null;
            if (banner.isConnected) banner.remove();
        }
    });

    banner.append(topRow, detailsList);
    offlineBar.insertAdjacentElement("afterend", banner);
}

export function teardown() {
    // Leaving the main page (settings, recovery codes, logout, session timeout):
    // forget the open sensitive note's password and clean up all listeners/state.
    cancelDraftAutosave();
    setBeforeAutoLockHandler(null);
    hideTocPopover();
    if (tocDebounceTimer) {
        clearTimeout(tocDebounceTimer);
        tocDebounceTimer = null;
    }
    if (current) current.notePassword = null;
    if (activeVoiceRecorder) {
        try { activeVoiceRecorder.cancel(); } catch (_) {}
        activeVoiceRecorder = null;
    }
    closeQrTransferModal();
    closeCharGridModal();
    closeRotatePasswordModal();
    closeSaveTemplateModal();
    closeLoginConvertModal();
    closeSplitPane();
    closeBatchUploadModal();
    detachWorkspaceDragAndDrop();
    if (splitResizeHandler) {
        window.removeEventListener("resize", splitResizeHandler);
        splitResizeHandler = null;
    }
    localBackupReminderDismissed = false;
    if (activeAuthHubCleanup) {
        try { activeAuthHubCleanup(); } catch (_) {}
        activeAuthHubCleanup = null;
    }
    void cleanupActiveMediaViewers({ clearPdfBytes: true });
    clearAllTotpIntervals();
    clearLuhnWarning();
    releaseAllTimerSuspensions();
    clearSecretRevealTimers();
    clearFindHighlights();
    if (keydownHandler) {
        document.removeEventListener("keydown", keydownHandler);
        keydownHandler = null;
    }
    if (beforeUnloadHandler) {
        window.removeEventListener("beforeunload", beforeUnloadHandler);
        beforeUnloadHandler = null;
    }
    if (popStateHandler) {
        window.removeEventListener("popstate", popStateHandler);
        popStateHandler = null;
    }
    if (networkOnlineHandler) {
        window.removeEventListener("online", networkOnlineHandler);
        networkOnlineHandler = null;
    }
    if (networkOfflineHandler) {
        window.removeEventListener("offline", networkOfflineHandler);
        networkOfflineHandler = null;
    }
    if (autoSyncController) {
        autoSyncController.destroy();
        autoSyncController = null;
    }
    pendingRemoteConflictEntry = null;
    if (visibilityChangeHandler) {
        document.removeEventListener("visibilitychange", visibilityChangeHandler);
        visibilityChangeHandler = null;
    }
    if (windowBlurHandler) {
        window.removeEventListener("blur", windowBlurHandler);
        windowBlurHandler = null;
    }
    if (pageHideHandler) {
        window.removeEventListener("pagehide", pageHideHandler);
        pageHideHandler = null;
    }
    if (intentEventHandler) {
        window.removeEventListener("enotesmgr:intent", intentEventHandler);
        intentEventHandler = null;
    }
    if (reconcileTimer) {
        clearTimeout(reconcileTimer);
        reconcileTimer = null;
    }
    entriesLoaded = false;
    pendingSharePayload = null;
    lastDraftedKey = null;
    activeDraftFlush = null;
    pendingRecoveredDraft = null;
    currentHeadings = [];
    quickCopyRowCopyHandlers = [];
    quickCopyRelay = null;
    activeRelayNextStep = null;
    sidebarBulkMode = false;
    sidebarSelectedIds.clear();
    sidebarBulkBusy = false;
    notePlainTextCache.clear();
    current = null;
    state.currentNoteId = null;
    entries = [];
    dirty = false;
    editMode = false;
    shownSelection = "";
    savedContentHash = null;
    savedContentHtml = null;
    cachedManifest = null;
    sensitiveHiddenAt = null;
    hasUnsavedHistoryEntry = false;
    handlingPopState = false;
    connecting = false;
    startupAutoConnectInFlight = false;
    mainRenderGen++;
    syncingOffline = false;
    syncPromptOpen = false;
    syncOfflineGen++;
    findMatches = [];
    findIndex = -1;
    quickCopyOpen = false;
    sidebarQuery = "";
    sidebarActiveTag = "";
    sidebarExpiringOnly = false;
    sidebarSmartFilter = "all";
    smartFilterWarmInFlight = false;
    sidebarCollapsed = false;
}

// --- keyboard shortcuts (PC only) --------------------------------------------
// True while a modal/drawer popup is open over the main page; shortcuts are
// suppressed in that case. The transient status spinner (.status-overlay) is
// intentionally not counted as a popup.
function popupOpen() {
    return !!document.querySelector(".modal-backdrop, .drawer-backdrop, dialog[open]");
}

function clickToolbar(id) {
    const btn = document.getElementById(id);
    if (btn) btn.click(); // disabled buttons ignore clicks, so state is respected
}

function onGlobalKeydown(e) {
    if (isMobile()) return;
    if (e.isComposing || e.keyCode === 229) return;
    if (popupOpen()) return; // no shortcuts while another popup is over the page

    const editor = document.getElementById("editor");
    const ae = document.activeElement;
    const inEditor = !!(editor && ae && (ae === editor || editor.contains(ae)));
    const inFormControl = !!(
        ae &&
        (ae.tagName === "INPUT" ||
            ae.tagName === "TEXTAREA" ||
            ae.tagName === "SELECT" ||
            ae.isContentEditable ||
            (typeof ae.closest === "function" && ae.closest("[contenteditable='true']")))
    );
    const inTextInput = inEditor || inFormControl;

    const ctrl = e.ctrlKey || e.metaKey;
    const key = e.key.toLowerCase();

    // Escape: close TOC popover or in-note Find bar if open; otherwise drop focus back onto the page.
    if (e.key === "Escape") {
        if (isTocPopoverOpen()) {
            e.preventDefault();
            hideTocPopover({ returnFocus: true });
            return;
        }
        const findBar = document.getElementById("in-note-find");
        if (findBar && !findBar.hidden) {
            e.preventDefault();
            closeInNoteFind();
            return;
        }
        e.preventDefault();
        if (document.activeElement && document.activeElement.blur) document.activeElement.blur();
        return;
    }

    // Ctrl+F: Find in the current rich-text note. Works inside or outside the editor.
    if (ctrl && !e.altKey && key === "f") {
        const wrap = document.getElementById("editor-wrap");
        if (current && !isMediaType(current.meta) && wrap && !wrap.hidden) {
            e.preventDefault();
            openInNoteFind();
        }
        return;
    }

    // Ctrl+S: Save. Works anywhere, including inside the editor.
    if (ctrl && !e.altKey && key === "s") {
        e.preventDefault();
        clickToolbar("tb-save");
        return;
    }
    // Ctrl+K: open search. Not while typing in the editor or find input.
    if (ctrl && !e.altKey && key === "k") {
        if (inTextInput) return;
        e.preventDefault();
        clickToolbar("tb-search");
        return;
    }

    // Alt+N / Alt+U: like the sensitive (padlock) New / Upload buttons. Not in
    // the editor: on a Mac, Option+N / Option+U type accents (ñ, ü) there.
    // Matched on the physical key (e.code), since on a Mac e.key is the accent.
    if (e.altKey && !ctrl && !e.shiftKey && (e.code === "KeyN" || e.code === "KeyU")) {
        if (inTextInput) return;
        e.preventDefault();
        clickToolbar(e.code === "KeyN" ? "tb-new-sensitive" : "tb-upload-sensitive");
        return;
    }

    // Remaining shortcuts: single keys, no Ctrl/Alt/Meta, and not in text inputs or open TOC menu.
    if (ctrl || e.altKey) return;
    if (inTextInput || isTocPopoverOpen()) return;

    switch (e.key) {
        case "/": e.preventDefault(); clickToolbar("tb-search"); break;
        case "?": e.preventDefault(); showShortcutsHelp(); break;
        case "e": case "E": {
            const toggle = document.getElementById("btn-edit-toggle");
            const wrap = document.getElementById("editor-wrap");
            if (toggle && !toggle.disabled && !toggle.hidden && (!wrap || !wrap.hidden)) {
                e.preventDefault();
                toggle.click();
            }
            break;
        }
        case "c": case "C": {
            const wrap = document.getElementById("editor-wrap");
            if (
                !editMode &&
                current &&
                !isMediaType(current.meta) &&
                !(state.mode === "offline" && current.cached === false) &&
                (!wrap || !wrap.hidden)
            ) {
                e.preventDefault();
                toggleQuickCopyMode();
            }
            break;
        }
        case "1": case "2": case "3": case "4": case "5":
        case "6": case "7": case "8": case "9": {
            if (quickCopyOpen && !editMode) {
                const rowIdx = Number(e.key) - 1;
                if (
                    rowIdx >= 0 &&
                    rowIdx < quickCopyRowCopyHandlers.length &&
                    typeof quickCopyRowCopyHandlers[rowIdx] === "function"
                ) {
                    e.preventDefault();
                    quickCopyRowCopyHandlers[rowIdx]();
                }
            }
            break;
        }
        case "n": case "N": e.preventDefault(); clickToolbar("tb-new"); break;
        case "u": case "U": e.preventDefault(); clickToolbar("tb-upload"); break;
        case "r": case "R": e.preventDefault(); clickToolbar("tb-rename"); break;
        case "d": case "D": e.preventDefault(); clickToolbar("tb-download"); break;
        case "s": case "S": e.preventDefault(); clickToolbar("btn-settings"); break;
        case "m": case "M": e.preventDefault(); clickToolbar("btn-more"); break;
        case "l": case "L": e.preventDefault(); clickToolbar("btn-lock"); break;
        case "x": case "X": e.preventDefault(); clickToolbar("tb-delete"); break;
        case "q": case "Q": e.preventDefault(); clickToolbar("btn-logout"); break;
    }
}

// '?' help popup listing the main-page keyboard shortcuts.
function showShortcutsHelp() {
    const rows = [
        ["/ &nbsp;or&nbsp; Ctrl + K", "Search notes"],
        ["Ctrl + F", "Find in the current note"],
        ["<kbd>E</kbd>", "Toggle Read-Only / Edit mode"],
        ["<kbd>C</kbd>", "Toggle Quick-Copy mode"],
        ["<kbd>1</kbd>–<kbd>9</kbd>", "Copy row 1–9 in Quick-Copy mode"],
        ["Ctrl + S", "Save the current note"],
        ["N", "New note"],
        ["U", "Upload a file"],
        ["Alt + N", "New sensitive note (extra password)"],
        ["Alt + U", "Upload a file as a sensitive note"],
        ["R", "Rename the current note"],
        ["D", "Download the current note"],
        ["X", "Delete the current note"],
        ["S", "Open Settings"],
        ["M", "Open the More options menu"],
        ["L", "Lock now"],
        ["Q", "Log out"],
        ["?", "Show this keyboard shortcuts help"],
        ["Esc", "Move focus back to the page"],
    ];
    const body = document.createElement("div");
    body.className = "modal-text";
    body.innerHTML = `<dl class="shortcuts-list">${rows
        .map(([k, d]) => `<div><dt>${k}</dt><dd>${d}</dd></div>`)
        .join("")}</dl>`;
    return buildModal({
        title: "Keyboard shortcuts",
        body,
        buttons: [{ label: "Close", value: true, primary: true, variant: "btn-filled", isCancel: true }],
    });
}

// --- entries / selector ------------------------------------------------------
function sortEntries() {
    const order = resolveNoteSortOrder(state.settingsJson);
    currentSortOrder = order;
    entries = sortVaultEntries(entries, {
        order,
        pinnedIds: getPinnedIds(),
        recentIds: Array.isArray(state.recentNoteIds) ? state.recentNoteIds : [],
    });
    state.entries = entries.slice();
    const sortSel = document.getElementById("sidebar-sort-select");
    if (sortSel && sortSel.value !== order) {
        sortSel.value = order;
    }
}

function rebuildSelect(selectedName = "") {
    const sel = document.getElementById("file-select");
    if (!sel) return;
    sel.textContent = "";
    const dummy = document.createElement("option");
    dummy.value = "";
    dummy.textContent = "";
    sel.appendChild(dummy);
    const activeName = selectedName || (current ? current.name : "");
    entries.forEach((e) => {
        const opt = document.createElement("option");
        opt.value = e.name;
        opt.textContent = optionLabel(e, activeName);
        sel.appendChild(opt);
    });
    sel.value = selectedName;
    shownSelection = sel.value;
    renderSidebar();
}

// A pinned note gets a leading star; a sensitive note gets a trailing padlock.
// Under Shoulder-Surfing Mode, inactive note titles are masked as "••••••".
function optionLabel(e, activeName = current ? current.name : shownSelection) {
    const pinned = getPinnedIds().has(e.id);
    const sens = isMarkedSensitive(e.meta);
    const displayName = state.shoulderSurfing && e.name !== activeName ? "••••••" : e.name;
    return `${pinned ? "\u2605 " : ""}${displayName}${sens ? " \u{1F512}" : ""}`;
}

function canOfflineWrite() {
    return state.mode === "offline" && Boolean(
        state.offlineOutboxEnabled || (state.settingsJson && state.settingsJson.offline_edit_outbox)
    );
}

async function refreshEntries(selectedName = "") {
    try {
        if (state.mode === "offline") {
            cachedManifest = await withStatus("Loading...", () =>
                readDecryptedManifest(filePassword(), state.activeAccountKey)
            );
            const list = (cachedManifest && Array.isArray(cachedManifest.entries)) ? cachedManifest.entries : [];
            if (cachedManifest && typeof cachedManifest.syncedAt === "number" && !state.lastSyncAt) {
                state.lastSyncAt = cachedManifest.syncedAt;
            }
            entries = list.map((f) => ({
                id: f.id,
                name: f.name,
                meta: f.appProperties || null,
                appProperties: f.appProperties || null,
                cached: f.cached !== false,
                skipReason: f.skipReason || null,
                localKey: f.localKey || null,
                size: typeof f.size === "number" ? f.size : null,
                modifiedTime: f.modifiedTime || null,
                md5Checksum: f.md5Checksum || null,
                pendingOfflineSync: Boolean(f.pendingOfflineSync),
            }));
            state.pendingOutboxCount = await countOfflineOutboxOps(state.activeAccountKey).catch(() => 0);
            updateOfflineBar();
        } else {
            let files = null;
            const prefetched = state.prefetchedEntries;
            state.prefetchedEntries = null;
            if (
                prefetched &&
                Array.isArray(prefetched.entries) &&
                prefetched.folderId &&
                prefetched.folderId === state.folders.entries &&
                typeof prefetched.fetchedAt === "number" &&
                Date.now() - prefetched.fetchedAt < 10_000
            ) {
                files = prefetched.entries;
            } else {
                files = await withStatus("Loading...", () => listChildren(state.folders.entries));
            }
            entries = files.map((f) => ({
                id: f.id,
                name: f.name,
                meta: f.appProperties || null,
                modifiedTime: f.modifiedTime || null,
                size: typeof f.size === "number" ? f.size : (f.size ? Number(f.size) : null),
                md5Checksum: f.md5Checksum || null,
            }));
        }
        sortEntries();
        rebuildSelect(selectedName);
        updateButtons();
        if (!current) {
            showHomeDashboard();
        }
        // Silently hydrate locally cached normal notes from IndexedDB (zero Drive calls)
        // so Home Dashboard & Smart Filter counts reflect cached notes right away.
        if ((state.mode === "offline" || state.trustedDevice) && isLocalVaultSupported() && filePassword()) {
            void hydrateLocalCachedNormalNotes().then((hydrated) => {
                if (!hydrated || !document.getElementById("file-select")) return;
                renderSidebar();
                if (!current) renderHomeDashboard();
            });
        }
        if (state.mode === "online") {
            autoPurgeExpiredTrash().catch((err) => {
                console.error("Trash auto-purge failed", err);
            });
        }
    } catch (e) {
        console.error(e);
        await showAlert("Could not load your notes.", "Error");
    }
}

async function onSelectChange(e) {
    const sel = e.target;
    const name = sel.value;
    // Switching away from a rich text note with unsaved changes: offer to save
    // or discard first. The dropdown already shows the new pick, so on Cancel -
    // or if the save fails - put it back and stay on the current note with its
    // edits intact. Search selections come through here too.
    if (current && !(await confirmLeaveIfDirty())) {
        sel.value = current.name;
        renderSidebar();
        return;
    }
    if (!name) {
        cancelDraftAutosave();
        lastDraftedKey = null;
        hideDraftRecoveryBanner();
        hideRemoteEditConflictBanner();
        current = null;
        state.currentNoteId = null;
        sensitiveHiddenAt = null;
        showEditor("");
        savedContentHash = null;
        savedContentHtml = null;
        dirty = false;
        disarmUnsavedGuards();
        setEditMode(false);
        shownSelection = "";
        showHomeDashboard();
        if (state.shoulderSurfing) rebuildSelect("");
        else renderSidebar();
        return;
    }
    const entry = entries.find((x) => x.name === name);
    if (entry) {
        const result = await loadNote(entry);
        if (result === "shown") {
            shownSelection = name;
            if (state.shoulderSurfing || currentSortOrder === "recent") rebuildSelect(name);
            else renderSidebar();
        } else {
            // Opening a note was aborted (Cancel / wrong password / missing cache)
            // or failed: stay on the note that is on screen (if any), as it was.
            sel.value = shownSelection;
            renderSidebar();
        }
    }
}

// Open the note-search dialog; if the user picks a note, select it in the
// dropdown and run the normal file-selection flow.
async function onSearch(initialQuery = "") {
    // Exit desktop sidebar bulk mode first so #btn-bulk-* IDs stay unique while Search is open.
    if (sidebarBulkMode) setSidebarBulkMode(false);

    const prefillQuery = typeof initialQuery === "string" ? initialQuery.trim() : "";
    const buildSearchSnapshots = () => {
        const pinnedIds = getPinnedIds();
        const tagsById = getNoteTagsMap();
        const pinnedNames = new Set(
            entries.filter((e) => pinnedIds.has(e.id)).map((e) => e.name)
        );
        const tagsByName = new Map();
        for (const e of entries) {
            const tags = tagsById.get(e.id);
            if (tags && tags.length) tagsByName.set(e.name, tags);
        }
        return { pinnedNames, tagsByName };
    };

    const { pinnedNames, tagsByName } = buildSearchSnapshots();
    const byId = new Map(entries.map((e) => [e.id, e]));
    const recentNames = (Array.isArray(state.recentNoteIds) ? state.recentNoteIds : [])
        .map((id) => byId.get(id))
        .filter(Boolean)
        .map((e) => e.name)
        .slice(0, 5);

    const vaultExpiries = collectVaultExpiries(entries, state.settingsJson, state.ramNoteTexts);
    const expiringIds = new Set(
        vaultExpiries.items
            .filter((it) => it.status === "expired" || it.status === "soon")
            .map((it) => it.noteId)
    );
    const expiringNames = new Set(
        entries.filter((e) => expiringIds.has(e.id)).map((e) => e.name)
    );
    const expiringCount = vaultExpiries.expired + vaultExpiries.soon;

    const entryByName = new Map(entries.map((e) => [e.name, e]));

    const getNoteHtmlByName = (name) => {
        const entry = entryByName.get(name);
        if (!entry || isMarkedSensitive(entry.meta) || isMediaType(entry.meta)) return "";
        const html = state.ramNoteTexts && state.ramNoteTexts.get(entry.id);
        if (typeof html !== "string" || isSensitiveContent(html) || html.trimStart().startsWith("data:")) {
            return "";
        }
        return html;
    };

    const onWarmDomainCache = (onWarmed, isStillOpen) => {
        const fp = filePassword();
        if (!fp) return;
        const candidates = entries.filter(
            (e) =>
                e &&
                e.id &&
                !isMarkedSensitive(e.meta) &&
                !isMediaType(e.meta) &&
                !(state.ramNoteTexts && state.ramNoteTexts.has(e.id))
        );
        if (candidates.length === 0) return;

        (async () => {
            let warmedLocal = false;
            const uncachedOnline = [];
            for (const e of candidates) {
                if (!filePassword() || (typeof isStillOpen === "function" && !isStillOpen())) return;
                if (e.cached !== false && e.localKey && isLocalVaultSupported()) {
                    try {
                        const cipher = await readCachedEntryCipher(e.localKey, state.activeAccountKey);
                        if (!filePassword() || (typeof isStillOpen === "function" && !isStillOpen())) return;
                        if (typeof cipher === "string") {
                            const stored = decryptData(cipher, fp);
                            if (!isSensitiveContent(stored)) {
                                const parsed = (e.meta && e.meta.FileType)
                                    ? { meta: e.meta, content: stored }
                                    : parseNote(stored);
                                if (!isMediaType(parsed.meta) && !parsed.content.trimStart().startsWith("data:")) {
                                    if (state.ramNoteTexts) state.ramNoteTexts.set(e.id, parsed.content);
                                    warmedLocal = true;
                                }
                            }
                            continue;
                        }
                    } catch (_) {
                        /* skip unreadable cached entry */
                    }
                }
                if (state.mode === "online") {
                    uncachedOnline.push(e);
                }
            }
            if (warmedLocal && typeof onWarmed === "function" && (typeof isStillOpen !== "function" || isStillOpen())) {
                onWarmed();
            }

            if (state.mode === "online" && entries.length <= 150 && uncachedOnline.length > 0) {
                let warmedRemote = false;
                for (const e of uncachedOnline) {
                    if (!filePassword() || (typeof isStillOpen === "function" && !isStillOpen())) return;
                    if (state.ramNoteTexts && state.ramNoteTexts.has(e.id)) continue;
                    try {
                        const cipher = await downloadText(e.id);
                        if (!filePassword() || (typeof isStillOpen === "function" && !isStillOpen())) return;
                        if (typeof cipher === "string") {
                            const stored = decryptData(cipher, fp);
                            if (!isSensitiveContent(stored)) {
                                const parsed = (e.meta && e.meta.FileType)
                                    ? { meta: e.meta, content: stored }
                                    : parseNote(stored);
                                if (!isMediaType(parsed.meta) && !parsed.content.trimStart().startsWith("data:")) {
                                    if (state.ramNoteTexts) state.ramNoteTexts.set(e.id, parsed.content);
                                    warmedRemote = true;
                                }
                            }
                        }
                    } catch (_) {
                        /* skip individual remote fetch failures cleanly */
                    }
                }
                if (warmedRemote && typeof onWarmed === "function" && (typeof isStillOpen !== "function" || isStillOpen())) {
                    onWarmed();
                }
            }
        })().catch(() => {});
    };

    const searchPromise = showNoteSearch(
        entries.map((e) => e.name), // entries are pre-sorted
        new Set(entries.filter((e) => isMarkedSensitive(e.meta)).map((e) => e.name)),
        {
            pinnedNames,
            recentNames,
            tagsByName,
            onContentSearch: runRamContentSearch,
            getNoteHtmlByName,
            onWarmDomainCache,
            expiringNames,
            expiringCount,
            shoulderSurfing: state.shoulderSurfing,
            activeNoteName: current ? current.name : "",
            sortOrder: resolveNoteSortOrder(state.settingsJson),
            onSortChange: async (nextOrder) => {
                await onChangeSortOrder(nextOrder);
                return entries.map((e) => e.name);
            },
            onBulkAction: async (action, selectedNames) => {
                const nameToId = new Map(entries.map((e) => [e.name, e.id]));
                const ids = (Array.isArray(selectedNames) ? selectedNames : [])
                    .map((n) => nameToId.get(n))
                    .filter(Boolean);
                const res = await executeBulkAction(action, ids);
                const snap = buildSearchSnapshots();
                return {
                    ok: Boolean(res && res.ok),
                    updatedNames: entries.map((e) => e.name),
                    pinnedNames: snap.pinnedNames,
                    tagsByName: snap.tagsByName,
                    exitBulk: action === "trash",
                };
            },
        }
    );
    if (prefillQuery) {
        const searchInput = document.querySelector("#overlay-root .search-modal .search-input");
        if (searchInput) {
            searchInput.value = prefillQuery;
            searchInput.dispatchEvent(new Event("input", { bubbles: true }));
        }
    }
    const chosen = await searchPromise;
    if (!chosen) return;
    selectNoteByName(chosen);
}

// --- load / save -------------------------------------------------------------
// Returns "shown", "failed" (error shown), or "aborted" (opening a sensitive
// note was cancelled / its password was wrong / it was refused / offline cache
// missing; the note that was open stays exactly as it was).
// A sensitive note asks for its password EVERY time it is loaded: selected in
// the dropdown or via search (even the note already open), and on Refresh.
async function loadNote(entry) {
    try {
        cancelDraftAutosave();
        lastDraftedKey = null;
        hideDraftRecoveryBanner();
        hideRemoteEditConflictBanner();
        hideTocPopover();

        if (state.mode === "offline" && entry.cached === false) {
            closeInNoteFind();
            closeQuickCopyMode();
            clearSecretRevealTimers();
            clearAllTotpIntervals();
            clearLuhnWarning();
            const editor = document.getElementById("editor");
            if (editor) editor.innerHTML = "";
            const meta = entry.appProperties || entry.meta || {};
            current = {
                id: entry.id,
                name: entry.name,
                meta,
                sensitive: isMarkedSensitive(meta),
                notePassword: null,
                cached: false,
                skipReason: entry.skipReason || null,
                localKey: entry.localKey || null,
                approxBytes: typeof entry.size === "number" ? entry.size : null,
                modifiedTime: entry.modifiedTime || null,
                baseModifiedTime: entry.modifiedTime || null,
                baseMd5Checksum: entry.md5Checksum || null,
                baseContentHash: null,
                pendingOfflineSync: Boolean(entry.pendingOfflineSync),
            };
            state.currentNoteId = current.id;
            sensitiveHiddenAt = null;
            const limitMb = resolveMaxOfflineFileMb(state.settingsJson);
            showViewerMessage(
                entry.skipReason === "scope_excluded"
                    ? "Online only — excluded by Selective Offline Caching settings. Connect & Sync to view."
                    : entry.skipReason === "download_failed"
                        ? "This note could not be downloaded during the last offline sync. Tap Connect & Sync Google to download it."
                        : limitMb === 0
                            ? "This file is not cached offline yet. Tap Connect & Sync Google to view or download it."
                            : `This file exceeds the ${limitMb} MB offline cache limit. Tap Connect & Sync Google to view or download it.`
            );
            recordRecentNote(current.id);
            if (currentSortOrder === "recent") sortEntries();
            savedContentHash = null;
            savedContentHtml = null;
            dirty = false;
            disarmUnsavedGuards();
            setEditMode(false);
            return "shown";
        }

        // Clear any stale offline-cap viewer notice before showing the online
        // loading spinner so the old offline message never sits behind it.
        if (state.mode === "online" && current && current.cached === false) {
            clearStaleMediaViewer();
        }

        let stored;
        let cipherByteLength = null;
        if (state.mode === "offline") {
            const cipher = await withStatus("Loading...", () =>
                readCachedEntryCipher(entry.localKey, state.activeAccountKey)
            );
            if (cipher === null) {
                const sel = document.getElementById("file-select");
                if (sel) sel.value = shownSelection;
                await showAlert("Cached note not found. Tap Connect & Sync Google to refresh.", "Offline cache");
                return "aborted";
            }
            cipherByteLength = utf8Encoder.encode(cipher).byteLength;
            stored = await withStatus("Loading...", async () => decryptData(cipher, filePassword()));
        } else {
            stored = await withStatus("Loading...", async () => {
                const cipher = await downloadText(entry.id);
                cipherByteLength = utf8Encoder.encode(cipher).byteLength;
                return decryptData(cipher, filePassword());
            });
        }

        let decrypted = stored;
        let notePassword = null;
        if (isSensitiveContent(stored)) {
            // A sensitive note is still locked with its own password: ask for it.
            const unlocked = await unlockSensitive(entry.name, stored);
            if (!unlocked) return "aborted";
            ({ content: decrypted, password: notePassword } = unlocked);
            // Always shown with its padlock while open (and remembered in its
            // metadata from its next save on), even if the mark was missing.
            if (entry.meta && entry.meta.FileType && !isMarkedSensitive(entry.meta)) {
                entry.meta = { ...entry.meta, Sensitive: "yes" };
                const opt = [...document.getElementById("file-select").options].find((o) => o.value === entry.name);
                if (opt) opt.textContent = optionLabel(entry, entry.name);
            }
        } else if (isMarkedSensitive(entry.meta)) {
            // Created sensitive, but no longer locked with a note password: it was
            // changed outside the app. Never show (and later save) it as a normal note.
            await showAlert(`"${entry.name}" was created as a sensitive note, but it is no longer locked ` +
                "with its note password - it may have been changed outside eNotesMgr. It was not opened.",
                "Sensitive note");
            return "aborted";
        }
        // Metadata comes from the file's appProperties; the decrypted file is
        // pure content. Fall back to the legacy embedded-metadata layout for
        // notes saved before this change (they have no appProperties).
        const { meta, content } = entry.meta && entry.meta.FileType
            ? { meta: entry.meta, content: decrypted }
            : parseNote(decrypted);
        current = {
            id: entry.id,
            name: entry.name,
            meta,
            sensitive: notePassword !== null,
            notePassword,
            cached: entry.cached !== false,
            skipReason: entry.skipReason || null,
            localKey: entry.localKey || null,
            approxBytes: typeof entry.size === "number" ? entry.size : (cipherByteLength ?? utf8Encoder.encode(content).byteLength),
            modifiedTime: entry.modifiedTime || null,
            baseModifiedTime: entry.modifiedTime || null,
            baseMd5Checksum: entry.md5Checksum || null,
            baseContentHash: null,
            pendingOfflineSync: Boolean(entry.pendingOfflineSync),
        };
        state.currentNoteId = current.id;
        sensitiveHiddenAt = null;
        if (!current.sensitive && !isMediaType(meta)) {
            notePlainTextCache.set(current.id, htmlToPlainText(content));
            if (state.ramNoteTexts) state.ramNoteTexts.set(current.id, content);
        }
        displayNote(meta, content);
        recordRecentNote(current.id);
        if (currentSortOrder === "recent") sortEntries();
        if (isMediaType(meta)) {
            savedContentHash = null;
            savedContentHtml = null;
        } else {
            savedContentHtml = content;
            await snapshotContentHash();
            current.baseContentHash = savedContentHash;
        }
        dirty = false;
        disarmUnsavedGuards();
        // Existing rich-text notes always open in Read-Only mode without
        // auto-focusing the editor (prevents accidental edits & mobile keyboard popup).
        setEditMode(false);
        refreshNoteToc();

        // Wave 6 (#23): check for crash/auto-lock recovery draft strictly on normal text notes.
        if (!current.sensitive && !isMarkedSensitive(meta) && !isMediaType(meta)) {
            await checkAndShowDraftRecovery(current.id, savedContentHtml);
        }
        return "shown";
    } catch (e) {
        console.error(e);
        await showAlert("Could not open this note.", "Error");
        return "failed";
    }
}

async function onRefresh() {
    if (!current) return;
    if (!(await confirmLeaveIfDirty("You have unsaved changes. Save before refreshing this note?"))) return;
    const entry = entries.find((x) => x.id === current.id);
    if (entry) await loadNote(entry);
}

// --- sensitive notes (see instructions/sensitive-notes.md) --------------------
// Layers: content -> encrypted with the NOTE password (+ marker) -> encrypted
// with the FILE password (like every note). Opening reverses that.

// Ask for a sensitive note's password - once. Returns { content, password }, or
// null if the user cancels or the password is wrong (the caller then aborts and
// stays on the note that is open). `stored` is the note's text after the
// file-password layer was removed.
async function unlockSensitive(name, stored) {
    const payload = unwrapSensitive(stored);
    if (!payload) throw new Error("Malformed sensitive note");
    const tryOpen = (pwd) => {
        try { return decryptData(payload, pwd); } catch (_) { return null; }
    };
    const pwd = await showPasswordPrompt(`"${name}" is a sensitive note. Enter its password:`, {
        title: "Sensitive note",
        okLabel: "Unlock",
    });
    if (pwd === null) return null;
    const content = await withStatus("Unlocking...", async () => tryOpen(pwd));
    if (content !== null) return { content, password: pwd };
    await flashStatus("Wrong password - the note was not opened.", 1500);
    return null;
}

// What gets encrypted with the file password for `note`: its content as-is, or -
// for a sensitive note - the content locked with the note's own password first
// (verified: it must decrypt back, since nothing else can recover this layer).
// Never falls back to the file password alone for a sensitive note.
function sealContent(content, note) {
    if (!note.sensitive) return content;
    if (!note.notePassword) throw new Error("The sensitive note's password is not available");
    return wrapSensitive(encryptVerified(content, note.notePassword));
}

// Re-fetch an uploaded note from Drive (or local cache in offline mode) and
// return its actual content (both layers removed if sensitive). Used by
// Download, since an upload isn't kept on screen.
async function fetchNoteContent(note) {
    let cipher;
    if (state.mode === "offline") {
        cipher = await readCachedEntryCipher(note.localKey, state.activeAccountKey);
        if (cipher === null) throw new Error("Cached note not found");
    } else {
        cipher = await downloadText(note.id);
    }
    const stored = decryptData(cipher, filePassword());
    return isSensitiveContent(stored)
        ? decryptData(unwrapSensitive(stored), note.notePassword)
        : stored;
}

// Sensitive note password rule (it is the only protection of a note exported by
// the export utility, so it can't be trivially short).
function validateNotePassword(pwd) {
    return validateNotePasswordRule(pwd);
}

// Whether a note's metadata says it was created sensitive (appProperty
// Sensitive = "yes"; absent on every other note). Used for the dropdown mark;
// whether a note is actually locked is decided by its content (the envelope).
function isMarkedSensitive(meta) {
    return !!(meta && meta.Sensitive === "yes");
}

// Ask for the new note's own password (twice). null if cancelled.
function askNewNotePassword(name) {
    return showPasswordPrompt(
        `Choose an extra password for the sensitive note "${name}". It will be asked for every time this note is opened.`,
        {
            title: "New sensitive note",
            okLabel: "Create",
            confirm: true,
            validate: validateNotePassword,
            warning: "Keep this password safe: if you forget it, this note can NOT be recovered " +
                "(recovery codes only restore your master password, not note passwords). " +
                "You can change this password or convert back to a normal note later in Note Info & Actions (requires entering the current note password).",
        });
}

// Create a sensitive note in Drive (or enqueue in the encrypted offline outbox):
// the content is locked with the note password, then encrypted with the file
// password like every note, so it is never stored without the note password.
async function createSensitiveNote(name, content, meta, notePassword, status) {
    if (state.mode === "offline") {
        if (!canOfflineWrite()) return;
        const tempId = `offline-${crypto.randomUUID()}`;
        const queued = await withStatus(status, async () => {
            const sealed = sealContent(content, { sensitive: true, notePassword });
            return enqueueOfflineOutboxOp(
                {
                    type: "create",
                    targetId: tempId,
                    tempId,
                    name,
                    sealedContent: sealed,
                    isSensitive: true,
                    appProperties: meta,
                    updatedAt: Date.now(),
                },
                filePassword(),
                state.activeAccountKey
            );
        });
        const entryObj = {
            id: tempId,
            name,
            meta,
            appProperties: meta,
            cached: true,
            localKey: queued.entry.localKey,
            size: queued.entry.size,
            modifiedTime: queued.entry.modifiedTime,
            md5Checksum: null,
            pendingOfflineSync: true,
        };
        entries.push(entryObj);
        sortEntries();
        current = {
            id: tempId,
            name,
            meta,
            sensitive: true,
            notePassword,
            cached: true,
            localKey: queued.entry.localKey,
            approxBytes: queued.entry.size,
            baseModifiedTime: null,
            baseMd5Checksum: null,
            baseContentHash: null,
            pendingOfflineSync: true,
        };
        state.currentNoteId = current.id;
        state.pendingOutboxCount = await countOfflineOutboxOps(state.activeAccountKey).catch(() => state.pendingOutboxCount + 1);
        updateOfflineBar();
        rebuildSelect(name);
        sensitiveHiddenAt = null;
        displayNote(meta, content);
        recordRecentNote(current.id);
        savedContentHtml = content;
        await snapshotContentHash();
        dirty = false;
        disarmUnsavedGuards();
        setEditMode(true);
        document.getElementById("editor").focus();
        return;
    }

    let cipherBytes = 0;
    const created = await withStatus(status, async () => {
        const cipher = encryptData(sealContent(content, { sensitive: true, notePassword }), filePassword());
        cipherBytes = utf8Encoder.encode(cipher).byteLength;
        const res = await createTextFile(name, cipher, state.folders.entries, meta);
        await writeThroughUpsert(res.id, name, meta, cipher);
        return res;
    });
    entries.push({ id: created.id, name, meta });
    sortEntries();
    current = {
        id: created.id,
        name,
        meta,
        sensitive: true,
        notePassword,
        cached: true,
        localKey: null,
        approxBytes: cipherBytes,
    };
    state.currentNoteId = current.id;
    rebuildSelect(name);
    sensitiveHiddenAt = null;
    displayNote(meta, content);
    recordRecentNote(current.id);
    if (isMediaType(meta)) {
        savedContentHash = null;
        savedContentHtml = null;
        dirty = false;
        disarmUnsavedGuards();
        setEditMode(false);
    } else {
        savedContentHtml = "";
        await snapshotContentHash();
        dirty = false;
        disarmUnsavedGuards();
        setEditMode(true);
        document.getElementById("editor").focus();
    }
}

// "New" sensitive rich text note: same as New, plus the note's own password.
async function onNewSensitive() {
    if (state.mode === "offline" && !canOfflineWrite()) return;
    const entered = await showPrompt("Enter a name for the new sensitive note:", { title: "New sensitive note" });
    if (!entered) return;
    const name = stripExtension(entered.trim());
    if (!name) return;
    if (entries.some((e) => e.name === name)) {
        await showAlert("Filename already exists", "Error");
        return;
    }
    const notePassword = await askNewNotePassword(name);
    if (notePassword === null) return;
    if (current && !(await confirmLeaveIfDirty())) return;
    try {
        const stamp = nowStamp();
        const meta = {
            DateTimeCreated: stamp,
            DateTimeModified: stamp,
            CreationMethod: "new",
            FileType: "richtext",
            Sensitive: "yes",
        };
        await createSensitiveNote(name, "", meta, notePassword, "Creating...");
    } catch (e) {
        console.error(e);
        await showAlert("Could not create the note.", "Error");
    }
}

// "Upload" a file as a sensitive note: same as Upload, plus the note's own password.
async function onUploadSensitiveFile(e) {
    const file = e.target.files[0];
    e.target.value = ""; // allow re-selecting same file later
    if (!file || state.mode === "offline") return;

    const fileType = await detectFileType(file);
    if (entries.some((x) => x.name === file.name)) {
        await showAlert("Filename already exists", "Error");
        return;
    }
    const notePassword = await askNewNotePassword(file.name);
    if (notePassword === null) return;
    if (current && !(await confirmLeaveIfDirty())) return;
    try {
        const dataUrl = await readFileAsDataURL(file);
        const stamp = nowStamp();
        const meta = {
            DateTimeCreated: stamp,
            DateTimeModified: stamp,
            CreationMethod: "upload",
            FileType: fileType,
            Sensitive: "yes",
        };
        await createSensitiveNote(file.name, dataUrl, meta, notePassword, "Uploading...");
    } catch (err) {
        console.error(err);
        await showAlert("Could not upload the file.", "Error");
    }
}

// Returns true if it actually wrote to Drive (or encrypted offline outbox), false
// if it was a no-op (content unchanged) so callers can react (e.g. flash "Nothing to save..").
async function saveCurrentNote() {
    if (!current || isMediaType(current.meta)) return false;
    const isOfflineSave = canOfflineWrite();
    if (state.mode !== "online" && !isOfflineSave) return false;

    const content = readEditorContent();
    // Skip the write round trip entirely if the content is byte-for-byte what we
    // last loaded/saved (compared via SHA-256 of the content only).
    const hash = await sha256Hex(content);
    if (hash === savedContentHash) {
        savedContentHtml = content;
        dirty = false;
        disarmUnsavedGuards();
        cancelDraftAutosave();
        lastDraftedKey = null;
        hideDraftRecoveryBanner();
        await purgeNoteDraft(current.id);
        return false;
    }
    // Content changed: encrypt the content alone and update the file's metadata
    // (appProperties) with a refreshed DateTimeModified.
    const meta = { ...current.meta, DateTimeModified: nowStamp() };

    if (isOfflineSave) {
        const acctKey = state.activeAccountKey;
        const savedNoteId = current.id;
        let pendingCount = state.pendingOutboxCount;
        const queued = await withStatus("Saving offline...", async () => {
            const fp = filePassword();
            const existingOps = await listOfflineOutboxOps(fp, acctKey).catch(() => []);
            const priorForNote = existingOps.filter((x) => x.op && x.op.targetId === savedNoteId);
            const hasPriorCreate = priorForNote.some((x) => x.op.type === "create");
            const firstPrior = priorForNote[0] ? priorForNote[0].op : null;

            const payloadFields = current.sensitive
                ? { sealedContent: sealContent(content, current), isSensitive: true }
                : { contentHtml: content, isSensitive: false };

            const opPayload = hasPriorCreate
                ? {
                    type: "create",
                    targetId: savedNoteId,
                    tempId: (firstPrior && firstPrior.tempId) || savedNoteId,
                    name: current.name,
                    ...payloadFields,
                    appProperties: meta,
                    updatedAt: Date.now(),
                }
                : {
                    type: "update",
                    targetId: savedNoteId,
                    name: current.name,
                    ...payloadFields,
                    appProperties: meta,
                    baseModifiedTime: firstPrior?.baseModifiedTime ?? current.baseModifiedTime ?? null,
                    baseMd5Checksum: firstPrior?.baseMd5Checksum ?? current.baseMd5Checksum ?? null,
                    baseContentHash: firstPrior?.baseContentHash ?? current.baseContentHash ?? savedContentHash ?? null,
                    updatedAt: Date.now(),
                };

            // Enqueue the replacement op BEFORE removing superseded ops so an interruption never loses data.
            const res = await enqueueOfflineOutboxOp(opPayload, fp, acctKey);
            for (const prev of priorForNote) {
                await removeOfflineOutboxOp(prev.opId).catch(() => {});
            }
            cancelDraftAutosave();
            lastDraftedKey = null;
            await purgeNoteDraft(savedNoteId);
            pendingCount = await countOfflineOutboxOps(acctKey).catch(() => state.pendingOutboxCount);
            return res;
        });

        current.meta = meta;
        current.localKey = queued.entry.localKey;
        current.approxBytes = queued.entry.size;
        current.pendingOfflineSync = true;
        const listed = entries.find((x) => x.id === current.id);
        if (listed) {
            listed.meta = meta;
            listed.appProperties = meta;
            listed.localKey = queued.entry.localKey;
            listed.size = queued.entry.size;
            listed.pendingOfflineSync = true;
        }
        if (!current.sensitive && !isMediaType(meta)) {
            notePlainTextCache.set(current.id, htmlToPlainText(content));
            if (state.ramNoteTexts) state.ramNoteTexts.set(current.id, content);
        }
        savedContentHash = hash;
        savedContentHtml = content;
        dirty = false;
        disarmUnsavedGuards();
        hideDraftRecoveryBanner();
        state.pendingOutboxCount = pendingCount;
        updateOfflineBar();
        if (currentSortOrder === "modified") {
            sortEntries();
            rebuildSelect(current.name);
        } else {
            renderSidebar();
        }
        return true;
    }

    let cipherBytes = current.approxBytes ?? null;
    const savedNoteId = current.id;
    await withStatus("Saving...", async () => {
        // (A sensitive note is locked with its own password first.)
        const cipher = encryptData(sealContent(content, current), filePassword());
        cipherBytes = utf8Encoder.encode(cipher).byteLength;
        await updateTextFile(savedNoteId, cipher, meta);
        await writeThroughUpsert(savedNoteId, current.name, meta, cipher);
        cancelDraftAutosave();
        lastDraftedKey = null;
        await purgeNoteDraft(savedNoteId);
    });
    current.meta = meta;
    current.approxBytes = cipherBytes;
    current.modifiedTime = null;
    const listed = entries.find((x) => x.id === current.id);
    if (listed) listed.meta = meta;
    if (!current.sensitive && !isMediaType(meta)) {
        notePlainTextCache.set(current.id, htmlToPlainText(content));
        if (state.ramNoteTexts) state.ramNoteTexts.set(current.id, content);
    }
    savedContentHash = hash;
    savedContentHtml = content;
    dirty = false;
    disarmUnsavedGuards();
    hideDraftRecoveryBanner();
    hideRemoteEditConflictBanner();
    if (currentSortOrder === "modified") {
        sortEntries();
        rebuildSelect(current.name);
    } else if (!current.sensitive && !isMediaType(meta)) {
        renderSidebar();
    }
    return true;
}

async function onSave() {
    if (!current || !editMode || isMediaType(current.meta)) return;
    if (state.mode !== "online" && !canOfflineWrite()) return;
    try {
        const saved = await saveCurrentNote();
        if (!saved) await flashStatus("Nothing to save..", 600);
    } catch (e) {
        console.error(e);
        await showAlert("Could not save this note.", "Error");
    }
    // Stay in Edit mode after Save; move focus out of the rich text editor.
    document.getElementById("editor").blur();
}

// Guard any in-app navigation or action that leaves the current edited note.
// Uses SHA-256 content comparison so edits that were undone back to saved
// state never trigger a false-positive prompt.
async function confirmLeaveIfDirty(msg = "You have unsaved changes. Save before continuing?") {
    if (!(await hasUnsavedChanges())) {
        dirty = false;
        disarmUnsavedGuards();
        return true;
    }
    const choice = await showYesNo(msg, "Unsaved changes", {
        yesLabel: "Save",
        noLabel: "Discard",
    });
    if (choice === "cancel") return false;
    if (choice === "yes") {
        try {
            await saveCurrentNote();
            return true;
        } catch (err) {
            console.error(err);
            await showAlert(
                "Could not save this note. Please check your connection and try again.",
                "Save failed"
            );
            return false;
        }
    }
    revertUnsavedChanges();
    return true;
}

// --- New / Upload / Rename / Delete -----------------------------------------
async function onNew() {
    if (state.mode === "offline" && !canOfflineWrite()) return;
    const entered = await showPrompt("Enter a name for the new note:", { title: "New note" });
    if (!entered) return;
    const name = stripExtension(entered.trim());
    if (!name) return;
    if (entries.some((e) => e.name === name)) {
        await showAlert("Filename already exists", "Error");
        return;
    }
    if (current && !(await confirmLeaveIfDirty())) return;
    try {
        const stamp = nowStamp();
        const meta = {
            DateTimeCreated: stamp,
            DateTimeModified: stamp,
            CreationMethod: "new",
            FileType: "richtext",
        };
        if (state.mode === "offline") {
            const tempId = `offline-${crypto.randomUUID()}`;
            const queued = await withStatus("Creating offline...", () =>
                enqueueOfflineOutboxOp(
                    {
                        type: "create",
                        targetId: tempId,
                        tempId,
                        name,
                        contentHtml: "",
                        isSensitive: false,
                        appProperties: meta,
                        updatedAt: Date.now(),
                    },
                    filePassword(),
                    state.activeAccountKey
                )
            );
            entries.push({
                id: tempId,
                name,
                meta,
                appProperties: meta,
                cached: true,
                localKey: queued.entry.localKey,
                size: queued.entry.size,
                modifiedTime: queued.entry.modifiedTime,
                md5Checksum: null,
                pendingOfflineSync: true,
            });
            sortEntries();
            current = {
                id: tempId,
                name,
                meta,
                sensitive: false,
                notePassword: null,
                cached: true,
                localKey: queued.entry.localKey,
                approxBytes: queued.entry.size,
                baseModifiedTime: null,
                baseMd5Checksum: null,
                baseContentHash: null,
                pendingOfflineSync: true,
            };
            state.currentNoteId = current.id;
            notePlainTextCache.set(tempId, "");
            if (state.ramNoteTexts) state.ramNoteTexts.set(tempId, "");
            state.pendingOutboxCount = await countOfflineOutboxOps(state.activeAccountKey).catch(() => state.pendingOutboxCount + 1);
            updateOfflineBar();
            rebuildSelect(name);
            sensitiveHiddenAt = null;
            displayNote(meta, "");
            recordRecentNote(current.id);
            savedContentHtml = "";
            await snapshotContentHash();
            dirty = false;
            disarmUnsavedGuards();
            setEditMode(true);
            document.getElementById("editor").focus();
            return;
        }
        let cipherBytes = 0;
        const created = await withStatus("Creating...", async () => {
            const cipher = encryptData("", filePassword());
            cipherBytes = utf8Encoder.encode(cipher).byteLength;
            const res = await createTextFile(name, cipher, state.folders.entries, meta);
            await writeThroughUpsert(res.id, name, meta, cipher);
            return res;
        });
        entries.push({ id: created.id, name, meta });
        sortEntries();
        current = {
            id: created.id,
            name,
            meta,
            sensitive: false,
            notePassword: null,
            cached: true,
            localKey: null,
            approxBytes: cipherBytes,
        };
        state.currentNoteId = current.id;
        notePlainTextCache.set(created.id, "");
        if (state.ramNoteTexts) state.ramNoteTexts.set(created.id, "");
        rebuildSelect(name);
        sensitiveHiddenAt = null;
        displayNote(meta, "");
        recordRecentNote(current.id);
        savedContentHtml = "";
        await snapshotContentHash();
        dirty = false;
        disarmUnsavedGuards();
        setEditMode(true);
        // A brand-new note opens directly in Edit mode with the caret focused.
        document.getElementById("editor").focus();
    } catch (e) {
        console.error(e);
        await showAlert("Could not create the note.", "Error");
    }
}

async function onUploadFile(e) {
    const file = e.target.files[0];
    e.target.value = ""; // allow re-selecting same file later
    if (!file || state.mode === "offline") return;

    // Determine the type from the file's CONTENT (magic number), not its
    // extension / File.type — see ../lib/fileType.js. Any file may be uploaded;
    // an unrecognised signature is recorded as "UNKNOWN".
    const fileType = await detectFileType(file);
    if (entries.some((x) => x.name === file.name)) {
        await showAlert("Filename already exists", "Error");
        return;
    }
    if (current && !(await confirmLeaveIfDirty())) return;
    try {
        const dataUrl = await readFileAsDataURL(file);
        const stamp = nowStamp();
        const meta = {
            DateTimeCreated: stamp,
            DateTimeModified: stamp,
            CreationMethod: "upload",
            FileType: fileType,
        };
        let cipherBytes = 0;
        const created = await withStatus("Uploading...", async () => {
            const cipher = encryptData(dataUrl, filePassword());
            cipherBytes = utf8Encoder.encode(cipher).byteLength;
            const res = await createTextFile(file.name, cipher, state.folders.entries, meta);
            await writeThroughUpsert(res.id, file.name, meta, cipher);
            return res;
        });
        entries.push({ id: created.id, name: file.name, meta });
        sortEntries();
        current = {
            id: created.id,
            name: file.name,
            meta,
            sensitive: false,
            notePassword: null,
            cached: true,
            localKey: null,
            approxBytes: cipherBytes,
        };
        state.currentNoteId = current.id;
        rebuildSelect(file.name);
        sensitiveHiddenAt = null;
        displayNote(meta, dataUrl);
        recordRecentNote(current.id);
        savedContentHash = null;
        savedContentHtml = null;
        dirty = false;
        disarmUnsavedGuards();
        setEditMode(false);
    } catch (err) {
        console.error(err);
        await showAlert("Could not upload the file.", "Error");
    }
}

// Download the currently loaded note in UNENCRYPTED form. Reuses the export
// utility's logic (buildNoteExport) so the file is byte-for-byte what the CLI
// would write: a rich-text note becomes a standalone .html, an uploaded file is
// decoded back to its original bytes under its own name.
async function onDownload() {
    if (!current) return;
    if (state.mode === "offline" && current.cached === false) return;
    // A sensitive note downloads unlocked (it is open), so check first.
    if (current.sensitive && !(await showConfirm(
        `"${current.name}" is a sensitive note. The downloaded file will NOT be encrypted: ` +
        "anyone who gets hold of it can read it. Download anyway?", "Download sensitive note"))) return;
    try {
        // Get the note's decrypted content. Rich text comes from the editor (so
        // any on-screen edits are included); an uploaded file (image/audio/other)
        // can't be edited, so re-fetch + decrypt its stored data: URL.
        let content;
        if (isMediaType(current.meta)) {
            content = await withStatus("Preparing download...", () => fetchNoteContent(current));
        } else {
            content = readEditorContent();
        }
        const { filename, bytes, mime } = buildNoteExport(current.name, content);
        downloadBlob(filename, new Blob([bytes], { type: mime }));
    } catch (e) {
        console.error(e);
        await showAlert("Could not download this note.", "Error");
    }
}

// Trigger a browser download of `blob` as `filename`.
function downloadBlob(filename, blob) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function onRename() {
    if (!current || state.mode === "offline") return;
    if (!isMediaType(current.meta) && !editMode) return;
    const oldName = current.name;
    const name = await showPrompt("Enter a new name for this note:", {
        title: "Rename note",
        initial: oldName,
        selectAll: true,
    });
    if (!name || name === oldName) return;
    if (entries.some((x) => x.name === name)) {
        await showAlert("Filename already exists", "Error");
        return;
    }
    try {
        await withStatus("Renaming...", async () => {
            await renameFile(current.id, name);
            if (state.mode === "online" && state.trustedDevice) {
                state.lastSyncAt = Date.now();
                await cacheRenamedNote({
                    accountKey: state.activeAccountKey,
                    filePassword: filePassword(),
                    id: current.id,
                    name,
                }).catch(() => {});
            }
        });
        const entry = entries.find((x) => x.id === current.id);
        if (entry) entry.name = name;
        current.name = name;
        sortEntries();
        rebuildSelect(name);
        updateButtons();
        await offerRenameBacklinkUpdates(oldName, name, current.id);
    } catch (e) {
        console.error(e);
        await showAlert("Could not rename the note.", "Error");
    }
}

async function onDelete() {
    if (!current || state.mode === "offline") return;
    if (!isMediaType(current.meta) && !editMode) return;

    const trashDays = resolveTrashDays(state.settingsJson);
    const deletedId = current.id;
    const deletedName = current.name;
    const deletedSensitive = Boolean(current.sensitive || isMarkedSensitive(current.meta));

    if (trashDays > 0) {
        const ok = await showConfirm(
            `Move '${deletedName}' to Trash? It will be kept for ${trashDays} days before permanent deletion.`,
            "Move to Trash"
        );
        if (!ok) return;
    } else {
        const ok = await showConfirm(`Delete "${deletedName}"? This cannot be undone.`, "Delete note");
        if (!ok) return;
    }

    try {
        await withStatus(trashDays > 0 ? "Moving to Trash..." : "Deleting...", async () => {
            if (trashDays > 0) {
                const trashId = state.trashFolderId || (state.trashFolderId = await ensureTrashFolder(state.folders.manager));
                await moveFile(deletedId, trashId, state.folders.entries);
            } else {
                await deleteFile(deletedId);
            }
            if (state.mode === "online" && state.trustedDevice) {
                state.lastSyncAt = Date.now();
                await cacheDeletedNote({
                    accountKey: state.activeAccountKey,
                    filePassword: filePassword(),
                    id: deletedId,
                }).catch(() => {});
            }

            cancelDraftAutosave();
            lastDraftedKey = null;
            hideDraftRecoveryBanner();
            await purgeNoteDraft(deletedId);

            notePlainTextCache.delete(deletedId);
            if (state.ramNoteTexts) state.ramNoteTexts.delete(deletedId);
            entries = entries.filter((x) => x.id !== deletedId);
            if (Array.isArray(state.recentNoteIds)) {
                state.recentNoteIds = state.recentNoteIds.filter((id) => id !== deletedId);
            }

            const pinnedIds = getPinnedIds();
            const tagsById = getNoteTagsMap();
            const expiriesObj = (state.settingsJson && state.settingsJson.note_expiries && typeof state.settingsJson.note_expiries === "object")
                ? state.settingsJson.note_expiries
                : null;
            const hadExpiry = Boolean(expiriesObj && Object.prototype.hasOwnProperty.call(expiriesObj, deletedId));
            const prevOfflineSelected = Array.isArray(state.settingsJson && state.settingsJson.offline_selected_ids)
                ? state.settingsJson.offline_selected_ids
                : [];
            const hadOfflineSelected = prevOfflineSelected.includes(deletedId);
            const hadScratchpad = Boolean(state.settingsJson && state.settingsJson.scratchpad_note_id === deletedId);

            if (trashDays > 0 || pinnedIds.has(deletedId) || tagsById.has(deletedId) || hadExpiry || hadOfflineSelected || hadScratchpad) {
                const nextSettings = { ...(state.settingsJson || DEFAULT_SETTINGS) };
                if (pinnedIds.has(deletedId)) {
                    nextSettings.pinned_ids = Array.from(pinnedIds).filter((id) => id !== deletedId);
                }
                if (tagsById.has(deletedId)) {
                    const nextTags = {};
                    for (const [id, list] of tagsById.entries()) {
                        if (id !== deletedId) nextTags[id] = list;
                    }
                    nextSettings.note_tags = nextTags;
                }
                if (hadExpiry) {
                    const nextExp = { ...expiriesObj };
                    delete nextExp[deletedId];
                    nextSettings.note_expiries = nextExp;
                }
                if (hadOfflineSelected) {
                    const prunedSelected = prevOfflineSelected.filter((id) => id !== deletedId);
                    if (prunedSelected.length > 0) nextSettings.offline_selected_ids = prunedSelected;
                    else delete nextSettings.offline_selected_ids;
                }
                if (hadScratchpad) {
                    delete nextSettings.scratchpad_note_id;
                }
                if (trashDays > 0) {
                    const prevTrash = (nextSettings.trashed_notes && typeof nextSettings.trashed_notes === "object" && !Array.isArray(nextSettings.trashed_notes))
                        ? nextSettings.trashed_notes
                        : {};
                    nextSettings.trashed_notes = {
                        ...prevTrash,
                        [deletedId]: {
                            name: deletedName,
                            deletedAt: new Date().toISOString(),
                            sensitive: deletedSensitive,
                        },
                    };
                }
                await persistSettingsJson(nextSettings).catch((err) => {
                    console.error("Failed to update settings after delete", err);
                });
            }

            current = null;
            state.currentNoteId = null;
            sensitiveHiddenAt = null;
            savedContentHash = null;
            savedContentHtml = null;
            dirty = false;
            disarmUnsavedGuards();
            sortEntries();
            rebuildSelect("");
            showEditor("");
            setEditMode(false);
        });
        if (trashDays > 0) {
            await flashStatus("Moved to Trash", 800);
        }
    } catch (e) {
        console.error(e);
        await showAlert(trashDays > 0 ? "Could not move the note to Trash." : "Could not delete the note.", "Error");
    }
}

// --- editor / media views (#31 in-RAM PDF.js & Front/Back ID Viewer) ---------
function decodeDataUrlBytes(dataUrl) {
    if (typeof dataUrl !== "string") return null;
    const m = /^data:([^;,]*)(;base64)?,([\s\S]*)$/i.exec(dataUrl.trim());
    if (!m) return null;
    try {
        if (m[2]) {
            const bin = atob(m[3].replace(/\s+/g, ""));
            const bytes = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
            return bytes;
        }
        return utf8Encoder.encode(decodeURIComponent(m[3]));
    } catch (_) {
        return null;
    }
}

async function cleanupActiveMediaViewers({ clearPdfBytes = true } = {}) {
    pdfMountGen++;
    activePdfPaused = false;

    const idHandle = activeIdViewerHandle;
    activeIdViewerHandle = null;
    if (idHandle && typeof idHandle.close === "function") {
        try { idHandle.close(); } catch (_) {}
    }

    const viewer = document.getElementById("media-viewer");
    if (viewer) {
        viewer.querySelectorAll("canvas").forEach((c) => {
            c.width = 0;
            c.height = 0;
        });
    }

    const pdfHandle = activePdfViewerHandle;
    activePdfViewerHandle = null;
    if (pdfHandle && typeof pdfHandle.destroy === "function") {
        try { await pdfHandle.destroy(); } catch (_) {}
    }

    if (clearPdfBytes) {
        if (activePdfBytes instanceof Uint8Array) {
            activePdfBytes.fill(0);
        }
        activePdfBytes = null;
        activePdfFileName = "";
    }
}

function mountPdfIntoViewer(viewer, bytes, fileName, myGen) {
    if (!viewer || myGen !== pdfMountGen) return;
    viewer.classList.add("is-pdf-viewer");
    viewer.innerHTML = "";
    appendMediaInfoButton(viewer);

    const host = document.createElement("div");
    host.id = "pdf-viewer-host";
    host.className = "pdf-viewer-host";
    viewer.appendChild(host);

    activePdfPaused = false;
    const handle = mountInRamPdfViewer(host, bytes, {
        fileName,
        onDownload: () => onDownload(),
        onStatusAnnounce: (msg) => announceSr(msg),
    });
    activePdfViewerHandle = handle;
}

function pausePdfViewerForPrivacy() {
    if (!activePdfViewerHandle) return;
    const handle = activePdfViewerHandle;
    activePdfViewerHandle = null;
    activePdfPaused = true;
    const pauseGen = ++pdfMountGen;

    document.querySelectorAll(".pdf-page-canvas").forEach((c) => {
        c.width = 0;
        c.height = 0;
    });

    const renderPausedPlaceholder = () => {
        if (!activePdfPaused || pauseGen !== pdfMountGen || !current || !activePdfBytes) return;
        const v = document.getElementById("media-viewer");
        if (!v || v.hidden) return;
        v.innerHTML = "";
        appendMediaInfoButton(v);

        const box = document.createElement("div");
        box.className = "pdf-paused-box";

        const msg = document.createElement("p");
        msg.className = "viewer-message pdf-paused-message";
        msg.textContent = "PDF preview paused for privacy.";

        const resumeBtn = document.createElement("button");
        resumeBtn.id = "btn-pdf-resume";
        resumeBtn.type = "button";
        resumeBtn.className = "btn btn-primary btn-sm";
        resumeBtn.textContent = "Resume PDF Preview";
        resumeBtn.addEventListener("click", () => {
            if (!current || !activePdfBytes) return;
            const curViewer = document.getElementById("media-viewer");
            if (!curViewer) return;
            mountPdfIntoViewer(curViewer, activePdfBytes, activePdfFileName, ++pdfMountGen);
        });

        box.append(msg, resumeBtn);
        v.appendChild(box);
    };

    if (handle && typeof handle.destroy === "function") {
        handle.destroy().catch(() => {}).finally(renderPausedPlaceholder);
    } else {
        renderPausedPlaceholder();
    }
}

function updateIdFrontBackButton() {
    const btn = document.getElementById("btn-id-front-back");
    if (!btn) return;
    const editor = document.getElementById("editor");
    const showRichReadOnly = Boolean(
        current &&
        !isMediaType(current.meta) &&
        !(state.mode === "offline" && current.cached === false) &&
        !editMode &&
        !quickCopyOpen &&
        editor
    );
    if (!showRichReadOnly) {
        btn.hidden = true;
        return;
    }
    const images = extractEmbeddedImagesFromElement(editor);
    btn.hidden = images.length < 2;
}

function saveViewerImageToDevice(img, idx, total) {
    if (!img || !img.src) return;
    const base = (current && current.name ? current.name : "").trim();
    let suggested = base;
    if (total > 1) {
        const side = total === 2 ? (idx === 0 ? "front" : "back") : `side-${idx + 1}`;
        suggested = base ? `${base}-${side}` : (img.label || img.alt || `enotesmgr-image-${side}`);
    } else {
        suggested = base || img.label || img.alt || "enotesmgr-image";
    }
    const spec = buildSafeImageDownloadSpec(img.src, suggested);
    if (!spec || !spec.blob) return;
    createScopedSuspension(15_000, 1500);
    downloadBlob(spec.filename, spec.blob);
}

function openImageLightbox(images) {
    if (!Array.isArray(images) || images.length === 0) return;
    if (activeIdViewerHandle && typeof activeIdViewerHandle.close === "function") {
        try { activeIdViewerHandle.close(); } catch (_) {}
        activeIdViewerHandle = null;
    }
    const total = images.length;
    activeIdViewerHandle = openFrontBackIdViewer(images, {
        noteName: (current && current.name) || "",
        isSensitive: Boolean(current && current.sensitive),
        onSaveImage: (img, idx) => saveViewerImageToDevice(img, idx, total),
        onClose: () => {
            activeIdViewerHandle = null;
        },
    });
}

function onOpenFrontBackIdViewer() {
    if (editMode || quickCopyOpen || !current || isMediaType(current.meta)) return;
    const editor = document.getElementById("editor");
    if (!editor) return;
    const images = extractEmbeddedImagesFromElement(editor);
    if (images.length < 2) return;
    openImageLightbox(images);
}

function clearStaleMediaViewer() {
    void cleanupActiveMediaViewers({ clearPdfBytes: true });
    const viewer = document.getElementById("media-viewer");
    if (!viewer) return;
    viewer.classList.remove("is-pdf-viewer");
    viewer.innerHTML = "";
    viewer.hidden = true;
}

function appendMediaInfoButton(viewer) {
    if (!viewer || !current) return;
    const btn = document.createElement("button");
    btn.id = "btn-media-info";
    btn.type = "button";
    btn.className = "icon-btn-sm media-info-btn";
    btn.title = "Note info, pin & tags";
    btn.setAttribute("aria-label", "Note info");
    btn.textContent = "ⓘ";
    btn.addEventListener("click", () => openNoteInfoModal());
    viewer.appendChild(btn);
}

function showEditor(html) {
    void cleanupActiveMediaViewers({ clearPdfBytes: true });
    closeCharGridModal();
    closeRotatePasswordModal();
    closeSaveTemplateModal();
    closeLoginConvertModal();
    closeInNoteFind();
    closeQuickCopyMode();
    hideTocPopover();
    clearSecretRevealTimers();
    clearAllTotpIntervals();
    clearLuhnWarning();
    const viewer = document.getElementById("media-viewer");
    if (viewer) {
        viewer.classList.remove("is-pdf-viewer");
        viewer.innerHTML = "";
        viewer.hidden = true;
    }
    const dash = document.getElementById("home-dashboard");
    const wrap = document.getElementById("editor-wrap");
    const editor = document.getElementById("editor");
    if (editor) {
        editor.innerHTML = html;
        decorateEmbeds(editor);
    }
    if (!current) {
        if (wrap) wrap.hidden = true;
        if (dash) dash.hidden = false;
        updateChecklistProgressBar();
        renderHomeDashboard();
    } else {
        if (dash) dash.hidden = true;
        if (wrap) wrap.hidden = false;
        refreshNoteToc();
        updateIdFrontBackButton();
        updateChecklistProgressBar();
    }
    updateHomeButtonState();
}

function showMedia(dataUrl, fileType) {
    void cleanupActiveMediaViewers({ clearPdfBytes: true });
    closeCharGridModal();
    closeRotatePasswordModal();
    closeSaveTemplateModal();
    closeLoginConvertModal();
    closeInNoteFind();
    closeQuickCopyMode();
    hideTocPopover();
    clearSecretRevealTimers();
    clearAllTotpIntervals();
    clearLuhnWarning();
    const dash = document.getElementById("home-dashboard");
    if (dash) dash.hidden = true;
    document.getElementById("editor-wrap").hidden = true;
    const viewer = document.getElementById("media-viewer");
    viewer.classList.remove("is-pdf-viewer");
    viewer.hidden = false;
    viewer.innerHTML = "";
    appendMediaInfoButton(viewer);
    if (fileType === "image") {
        const img = document.createElement("img");
        img.src = dataUrl;
        img.className = "viewer-image";
        if (isMobile()) {
            img.classList.add("mobile-img");
            img.addEventListener("click", () => openInNewWindow(dataUrl, {
                fileName: (current && current.name) || "",
                isSensitive: Boolean(current && current.sensitive),
            }));
        } else {
            img.title = "Click to view full screen";
            img.addEventListener("click", () => {
                if (popupOpen()) return;
                openImageLightbox([{
                    src: dataUrl,
                    alt: (current && current.name) || "",
                    label: (current && current.name) || "",
                }]);
            });
        }
        viewer.appendChild(img);
    } else {
        const audio = document.createElement("audio");
        audio.controls = true;
        audio.src = dataUrl;
        viewer.appendChild(audio);
    }
    refreshNoteToc();
    updateIdFrontBackButton();
    updateChecklistProgressBar();
    updateHomeButtonState();
}

function showPdf(dataUrl) {
    void cleanupActiveMediaViewers({ clearPdfBytes: true });
    closeCharGridModal();
    closeRotatePasswordModal();
    closeSaveTemplateModal();
    closeLoginConvertModal();
    closeInNoteFind();
    closeQuickCopyMode();
    hideTocPopover();
    clearSecretRevealTimers();
    clearAllTotpIntervals();
    clearLuhnWarning();
    const dash = document.getElementById("home-dashboard");
    if (dash) dash.hidden = true;
    document.getElementById("editor-wrap").hidden = true;
    const viewer = document.getElementById("media-viewer");
    viewer.hidden = false;

    const bytes = decodeDataUrlBytes(dataUrl) || new Uint8Array(0);
    activePdfBytes = bytes;
    activePdfFileName = (current && current.name) || "";
    mountPdfIntoViewer(viewer, bytes, activePdfFileName, ++pdfMountGen);
    refreshNoteToc();
    updateIdFrontBackButton();
    updateChecklistProgressBar();
    updateHomeButtonState();
}

// Show a centered informational message inside #media-viewer (used for
// undisplayable uploaded files and oversized files skipped from the offline cache).
function showViewerMessage(text) {
    void cleanupActiveMediaViewers({ clearPdfBytes: true });
    closeCharGridModal();
    closeRotatePasswordModal();
    closeSaveTemplateModal();
    closeLoginConvertModal();
    closeInNoteFind();
    closeQuickCopyMode();
    hideTocPopover();
    clearSecretRevealTimers();
    clearAllTotpIntervals();
    clearLuhnWarning();
    const dash = document.getElementById("home-dashboard");
    if (dash) dash.hidden = true;
    document.getElementById("editor-wrap").hidden = true;
    const viewer = document.getElementById("media-viewer");
    viewer.classList.remove("is-pdf-viewer");
    viewer.hidden = false;
    viewer.innerHTML = "";
    appendMediaInfoButton(viewer);
    const msg = document.createElement("div");
    msg.className = "viewer-message";
    msg.textContent = text;
    viewer.appendChild(msg);
    refreshNoteToc();
    updateIdFrontBackButton();
    updateChecklistProgressBar();
    updateHomeButtonState();
}

// For an uploaded note that isn't image/audio/PDF (a detected non-media type, or
// UNKNOWN): we don't render its contents, just show a centered prompt to
// download it (e.g. via the export utility). See instructions/UI/main-page.md.
function showUndisplayable() {
    showViewerMessage("Download this note to view");
}

// --- rich text embeds --------------------------------------------------------
async function onInsertImage(e) {
    const file = e.target.files[0];
    e.target.value = "";
    if (!editMode || !file) return;
    if (state.settingsJson && state.settingsJson.strip_gallery_exif === true) {
        try {
            const result = await withStatus("Stripping EXIF & optimizing...", () => stripAndCompressImage(file));
            if (!editMode) return;
            insertImageEmbed(result.dataUrl);
            await flashStatus(
                `Image embedded (${formatBytes(result.compressedBytes)}, EXIF stripped)`,
                1400
            );
            return;
        } catch (err) {
            console.error("Gallery EXIF strip failed; falling back to original image", err);
        }
    }
    const dataUrl = await readFileAsDataURL(file);
    insertImageEmbed(dataUrl);
}

// Build the .media-embed wrapper for an image (with the ✕ delete button and
// mobile tap-to-open) and drop it at the caret. Shared by the Insert Image
// button, Camera Scan, and the paste handler.
function insertImageEmbed(dataUrl) {
    const span = document.createElement("span");
    span.className = "media-embed";
    span.contentEditable = "false";
    const img = document.createElement("img");
    img.src = dataUrl;
    if (isMobile()) {
        img.className = "mobile-img";
        mobileZoomBoundImgs.add(img);
        img.addEventListener("click", () => openInNewWindow(dataUrl, {
            fileName: (current && current.name) || "",
            isSensitive: Boolean(current && current.sensitive),
        }));
    }
    span.appendChild(img);
    addEmbedDeleteButton(span);
    insertNodeAtCursor(span);
    markDirty();
}

// Build the .media-embed wrapper for an audio clip (with optional caption for
// voice memos) and drop it at the caret. Shared by Insert Audio and Voice Memo.
function insertAudioEmbed(dataUrl, { caption = "" } = {}) {
    const span = document.createElement("span");
    span.className = "media-embed";
    span.contentEditable = "false";
    const audio = document.createElement("audio");
    audio.controls = true;
    audio.src = dataUrl;
    span.appendChild(audio);
    if (caption) {
        const cap = document.createElement("span");
        cap.className = "voice-memo-caption";
        cap.textContent = caption;
        span.appendChild(cap);
    }
    addEmbedDeleteButton(span);
    insertNodeAtCursor(span);
    markDirty();
}

// Intercept pasted images (wrapping them in .media-embed) and sanitize pasted
// HTML through our strict allowlist before inserting via execCommand so native
// undo stays intact. Pure plain-text pastes fall through to default handling.
async function onEditorPaste(e) {
    if (!editMode) return;
    const cd = e.clipboardData;
    if (!cd) return;
    const items = cd.items;
    if (items) {
        const imageItem = Array.from(items)
            .find((it) => it.kind === "file" && it.type.startsWith("image/"));
        if (imageItem) {
            const file = imageItem.getAsFile();
            if (file) {
                e.preventDefault();
                if (state.settingsJson && state.settingsJson.strip_gallery_exif === true) {
                    try {
                        const result = await withStatus("Stripping EXIF & optimizing...", () => stripAndCompressImage(file));
                        if (!editMode) return;
                        insertImageEmbed(result.dataUrl);
                        await flashStatus(
                            `Image embedded (${formatBytes(result.compressedBytes)}, EXIF stripped)`,
                            1400
                        );
                        return;
                    } catch (err) {
                        console.error("Clipboard EXIF strip failed; falling back to original image", err);
                    }
                }
                if (!editMode) return;
                const dataUrl = await readFileAsDataURL(file);
                if (!editMode) return;
                insertImageEmbed(dataUrl);
                return;
            }
        }
    }
    const html = cd.getData("text/html");
    if (html) {
        e.preventDefault();
        const clean = sanitizeHtml(html);
        const editor = document.getElementById("editor");
        if (clean) {
            document.execCommand("insertHTML", false, clean);
            if (editor) {
                decorateEmbeds(editor);
                syncChecklists(editor);
            }
            markDirty();
            scheduleLuhnCheck();
        } else {
            const plain = cd.getData("text/plain");
            if (plain) {
                document.execCommand("insertText", false, plain);
                markDirty();
                scheduleLuhnCheck();
            }
        }
    }
}

async function onInsertAudio(e) {
    const file = e.target.files[0];
    e.target.value = "";
    if (!editMode || !file) return;
    const dataUrl = await readFileAsDataURL(file);
    insertAudioEmbed(dataUrl);
}

// Re-decorate embeds after loading saved HTML: mobile tap-to-open handlers,
// the ✕ delete button on each embed, inline secret masking + smart Read-Only
// widgets (Read-Only only, zero mutation on plain notes), and checklist disabled state.
function decorateEmbeds(editor) {
    if (!editor) return;
    if (isMobile()) {
        editor.querySelectorAll(".media-embed img").forEach((img) => {
            img.classList.add("mobile-img");
            if (!mobileZoomBoundImgs.has(img)) {
                mobileZoomBoundImgs.add(img);
                img.addEventListener("click", () => openInNewWindow(img.src, {
                    fileName: (current && current.name) || "",
                    isSensitive: Boolean(current && current.sensitive),
                }));
            }
        });
    }
    editor.querySelectorAll(".media-embed").forEach(addEmbedDeleteButton);
    if (!editMode) {
        convertDoublePipeSecrets(editor);
        decorateSecrets(editor);
        decorateReadOnlySmartContent(editor);
    }
    syncChecklists(editor);
}

// Add a ✕ button to an embed so it can be removed with a click/tap.
// Idempotent: never adds a second button to the same embed.
//   - PC: the badge shows on hover/selection (CSS) and the ✕ click is handled by
//     the delegated handler in wireEmbedSelection().
//   - Mobile: the badge is visible in Edit mode (hidden in Read-Only via CSS);
//     since mobile has no easy undo, the tap here confirms before deleting.
function addEmbedDeleteButton(embed) {
    if (embed.querySelector(":scope > .embed-del")) return;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "embed-del";
    btn.title = "Remove";
    btn.textContent = "✕";
    btn.contentEditable = "false";
    if (isMobile()) {
        btn.addEventListener("click", async (e) => {
            e.stopPropagation();
            if (!editMode) return;
            const kind = embed.querySelector("audio") ? "audio" : "image";
            if (await showConfirm(`Remove this ${kind}?`, "Remove")) deleteEmbed(embed);
        });
    }
    embed.appendChild(btn);
}

// Serialize the editor's note content, stripping runtime-only decorations
// (Find highlights, ✕ delete buttons, secret copy buttons, reveal state,
// runtime ||secret|| wrappers, runtime smart links/wiki/TOTP widgets, selection
// highlights, and checklist disabled attributes) so persisted HTML stays clean
// and deterministic.
function readEditorContent() {
    const editor = document.getElementById("editor");
    const clone = editor.cloneNode(true);
    const marks = clone.querySelectorAll("mark.find-hit");
    if (marks.length) {
        marks.forEach((mark) => {
            const parent = mark.parentNode;
            if (!parent) return;
            while (mark.firstChild) parent.insertBefore(mark.firstChild, mark);
            parent.removeChild(mark);
        });
        clone.normalize();
    }
    unwrapSmartDecorations(clone);
    clone.querySelectorAll(".embed-del, .secret-copy-btn").forEach((el) => el.remove());
    clone.querySelectorAll('[data-toc-focus="1"]').forEach((el) => {
        el.removeAttribute("data-toc-focus");
        el.removeAttribute("tabindex");
    });
    clone.querySelectorAll(".media-embed.selected")
        .forEach((el) => el.classList.remove("selected"));
    clone.querySelectorAll(".secret-mask.secret-revealed")
        .forEach((el) => el.classList.remove("secret-revealed"));
    const pipeSpans = clone.querySelectorAll('.secret-mask[data-pipe-secret="1"]');
    if (pipeSpans.length) {
        pipeSpans.forEach((span) => {
            span.replaceWith(document.createTextNode(`||${span.textContent}||`));
        });
        clone.normalize();
    }
    const origBoxes = editor.querySelectorAll('input[type="checkbox"]');
    clone.querySelectorAll('input[type="checkbox"]').forEach((cb, i) => {
        cb.removeAttribute("disabled");
        const isChecked = origBoxes[i] ? origBoxes[i].checked : cb.checked;
        if (isChecked) cb.setAttribute("checked", "");
        else cb.removeAttribute("checked");
    });
    return clone.innerHTML;
}

// Remove an embed via execCommand so the removal is recorded on the
// contenteditable native undo stack (Ctrl+Z). A direct embed.remove() mutates
// the DOM outside that stack and so cannot be undone.
function deleteEmbed(embed) {
    if (!editMode) return;
    const editor = document.getElementById("editor");
    editor.focus();
    const sel = window.getSelection();
    const range = document.createRange();
    range.selectNode(embed);
    sel.removeAllRanges();
    sel.addRange(range);
    document.execCommand("delete");
    markDirty();
}

// Allow embedded media (images / audio) to be selected by clicking and then
// removed with Delete or Backspace. Embeds are contenteditable="false", so the
// browser won't let the caret enter them or delete them normally; we handle the
// selection and removal ourselves (Edit mode only).
function wireEmbedSelection(editor) {
    const clearSelection = () =>
        editor.querySelectorAll(".media-embed.selected")
            .forEach((el) => el.classList.remove("selected"));

    editor.addEventListener("click", (e) => {
        if (!editMode || popupOpen()) return;
        // Clicking the ✕ button removes the embed outright.
        if (e.target.closest(".embed-del")) {
            const embed = e.target.closest(".media-embed");
            if (embed) deleteEmbed(embed);
            return;
        }
        const embed = e.target.closest(".media-embed");
        clearSelection();
        if (embed) embed.classList.add("selected");
    });

    // The Delete/Backspace and outside-click handlers live on `document` because
    // a contenteditable="false" embed does NOT give keyboard focus to the
    // editor, so a keydown listener on the editor itself would never fire.
    // Registered once at module level so re-rendering the page doesn't stack up
    // duplicate document listeners.
    if (!wireEmbedSelection.bound) {
        const clearAll = () =>
            document.querySelectorAll(".media-embed.selected")
                .forEach((el) => el.classList.remove("selected"));

        // Clicking anywhere outside an editor drops the selection highlight.
        document.addEventListener("click", (e) => {
            if (!editMode || popupOpen()) return;
            if (e.target.closest(".editor")) return;
            clearAll();
        });

        document.addEventListener("keydown", (e) => {
            if (!editMode || popupOpen()) return;
            if (e.key !== "Delete" && e.key !== "Backspace") return;
            const selected = document.querySelector(".media-embed.selected");
            if (!selected) return;
            e.preventDefault();
            deleteEmbed(selected);
        });

        wireEmbedSelection.bound = true;
    }
}

function insertNodeAtCursor(node) {
    const editor = document.getElementById("editor");
    editor.focus();
    const sel = window.getSelection();
    let range;
    if (sel && sel.rangeCount && editor.contains(sel.anchorNode)) {
        range = sel.getRangeAt(0);
        range.deleteContents();
    } else {
        range = document.createRange();
        range.selectNodeContents(editor);
        range.collapse(false);
    }
    range.insertNode(node);
    // Place a space + caret after the embed so typing continues normally.
    const space = document.createTextNode("\u00a0");
    range.setStartAfter(node);
    range.insertNode(space);
    range.setStartAfter(space);
    range.collapse(true);
    sel.removeAllRanges();
    sel.addRange(range);
}

// Built with DOM calls, never an HTML string: the popup shares this page's
// origin, and a crafted image URL (a data: URL can contain a `"`) pasted into an
// HTML string could break out of the src attribute and add an event handler.
// Briefly suspends the session timer so inspecting a zoomed image on mobile
// does not immediately trip sensitive-note re-lock or timeout.
function openInNewWindow(dataUrl, opts = {}) {
    const fileName = typeof opts.fileName === "string" ? opts.fileName : ((current && current.name) || "");
    const isSensitive = Boolean(opts.isSensitive ?? (current && current.sensitive));
    const release = createScopedSuspension(60_000, 1500);
    const w = window.open();
    if (!w) {
        release();
        return;
    }
    const doc = w.document;
    doc.title = "Image";
    const head = doc.head || doc.documentElement.insertBefore(doc.createElement("head"), doc.documentElement.firstChild);
    if (head && !head.querySelector('meta[name="viewport"]')) {
        const vp = doc.createElement("meta");
        vp.name = "viewport";
        vp.content = "width=device-width, initial-scale=1.0";
        head.appendChild(vp);
    }
    const body = doc.body || doc.documentElement.appendChild(doc.createElement("body"));
    Object.assign(body.style, {
        margin: "0",
        background: "#111",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        minHeight: "100vh",
        position: "relative",
        fontFamily: "system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif",
        userSelect: "none",
        WebkitUserSelect: "none",
    });
    const img = doc.createElement("img");
    img.src = dataUrl;
    img.style.maxWidth = "100%";
    img.style.height = "auto";
    img.style.touchAction = "manipulation";
    img.draggable = false;
    body.appendChild(img);

    const spec = buildSafeImageDownloadSpec(dataUrl, fileName);
    if (!spec || !spec.blob) {
        w.addEventListener("beforeunload", () => release(), { once: true });
        return;
    }

    const actionWrap = doc.createElement("div");
    actionWrap.id = "img-popup-actions";
    actionWrap.setAttribute("role", "toolbar");
    actionWrap.setAttribute("aria-label", "Image actions");
    Object.assign(actionWrap.style, {
        position: "fixed",
        left: "50%",
        bottom: "20px",
        transform: "translateX(-50%)",
        zIndex: "10",
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        gap: "8px",
        maxWidth: "calc(100vw - 24px)",
    });

    const stylePopupBtn = (btn, { primary = false } = {}) => {
        btn.type = "button";
        Object.assign(btn.style, {
            minHeight: "42px",
            padding: "8px 16px",
            borderRadius: "999px",
            border: primary ? "1px solid #8b6fe0" : "1px solid rgba(255,255,255,0.28)",
            background: primary ? "#6c4ed9" : "rgba(32, 30, 42, 0.92)",
            color: "#fff",
            fontSize: "14px",
            fontWeight: "700",
            fontFamily: "inherit",
            cursor: "pointer",
            whiteSpace: "nowrap",
        });
    };

    let confirmBar = null;
    let btnConfirmCancel = null;
    let btnConfirmSave = null;
    const setConfirmVisible = (visible) => {
        if (!confirmBar) return;
        confirmBar.hidden = !visible;
        confirmBar.style.display = visible ? "flex" : "none";
    };

    if (isSensitive) {
        confirmBar = doc.createElement("div");
        confirmBar.id = "img-popup-sensitive-confirm";
        confirmBar.setAttribute("role", "alert");
        Object.assign(confirmBar.style, {
            display: "none",
            flexWrap: "wrap",
            alignItems: "center",
            justifyContent: "center",
            gap: "8px 10px",
            padding: "10px 14px",
            borderRadius: "14px",
            background: "rgba(74, 54, 18, 0.96)",
            border: "1px solid rgba(255, 217, 143, 0.45)",
            color: "#ffd98f",
            fontSize: "13px",
            fontWeight: "700",
            boxShadow: "0 8px 24px rgba(0,0,0,0.5)",
        });
        confirmBar.hidden = true;

        const confirmText = doc.createElement("span");
        confirmText.textContent = "Export unencrypted image to device?";
        btnConfirmCancel = doc.createElement("button");
        btnConfirmCancel.id = "btn-popup-confirm-cancel";
        btnConfirmCancel.textContent = "Cancel";
        stylePopupBtn(btnConfirmCancel);

        btnConfirmSave = doc.createElement("button");
        btnConfirmSave.id = "btn-popup-confirm-save";
        btnConfirmSave.textContent = "Save Unencrypted";
        stylePopupBtn(btnConfirmSave, { primary: true });

        confirmBar.append(confirmText, btnConfirmCancel, btnConfirmSave);
        actionWrap.appendChild(confirmBar);
    }

    const barRow = doc.createElement("div");
    barRow.id = "img-popup-bar";
    Object.assign(barRow.style, {
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        gap: "10px",
        padding: "8px 12px",
        borderRadius: "999px",
        background: "rgba(20, 18, 28, 0.88)",
        border: "1px solid rgba(255,255,255,0.2)",
        boxShadow: "0 8px 24px rgba(0,0,0,0.5)",
    });

    const btnSave = doc.createElement("button");
    btnSave.id = "btn-popup-save";
    btnSave.textContent = "Save to Device";
    stylePopupBtn(btnSave, { primary: true });

    const btnClose = doc.createElement("button");
    btnClose.id = "btn-popup-close";
    btnClose.textContent = "Close";
    stylePopupBtn(btnClose);

    barRow.append(btnSave, btnClose);
    actionWrap.appendChild(barRow);
    body.appendChild(actionWrap);

    const setBarVisible = (visible) => {
        actionWrap.hidden = !visible;
        actionWrap.style.display = visible ? "flex" : "none";
        if (!visible) setConfirmVisible(false);
    };
    setBarVisible(true);

    const triggerPopupDownload = () => {
        setConfirmVisible(false);
        const urlApi = w.URL || URL;
        const url = urlApi.createObjectURL(spec.blob);
        const a = doc.createElement("a");
        a.href = url;
        a.download = spec.filename;
        a.style.display = "none";
        body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => {
            try { urlApi.revokeObjectURL(url); } catch (_) {}
        }, 1500);
    };

    const requestPopupSave = () => {
        if (isSensitive) {
            setBarVisible(true);
            setConfirmVisible(true);
            if (btnConfirmCancel) btnConfirmCancel.focus();
            return;
        }
        triggerPopupDownload();
    };

    btnSave.addEventListener("click", (ev) => {
        ev.stopPropagation();
        requestPopupSave();
    });
    btnClose.addEventListener("click", (ev) => {
        ev.stopPropagation();
        w.close();
    });
    if (btnConfirmCancel) {
        btnConfirmCancel.addEventListener("click", (ev) => {
            ev.stopPropagation();
            setConfirmVisible(false);
            btnSave.focus();
        });
    }
    if (btnConfirmSave) {
        btnConfirmSave.addEventListener("click", (ev) => {
            ev.stopPropagation();
            triggerPopupDownload();
        });
    }

    const LONG_PRESS_MS = 500;
    const MOVE_LIMIT_PX = 10;
    const activePointers = new Set();
    let pressStart = null;
    let moved = false;
    let multiTouch = false;
    let lpFired = false;
    let lpTimer = null;

    const clearLp = () => {
        if (lpTimer !== null) {
            clearTimeout(lpTimer);
            lpTimer = null;
        }
    };

    img.addEventListener("pointerdown", (ev) => {
        if (ev.pointerType === "mouse" && ev.button !== 0) return;
        activePointers.add(ev.pointerId);
        if (activePointers.size > 1) {
            multiTouch = true;
            clearLp();
            return;
        }
        pressStart = { pointerId: ev.pointerId, x: ev.clientX, y: ev.clientY };
        moved = false;
        multiTouch = false;
        lpFired = false;
        clearLp();
        lpTimer = setTimeout(() => {
            lpTimer = null;
            if (moved || multiTouch || activePointers.size !== 1) return;
            lpFired = true;
            requestPopupSave();
        }, LONG_PRESS_MS);
    });

    img.addEventListener("pointermove", (ev) => {
        if (!pressStart || ev.pointerId !== pressStart.pointerId) return;
        if (Math.hypot(ev.clientX - pressStart.x, ev.clientY - pressStart.y) > MOVE_LIMIT_PX) {
            moved = true;
            clearLp();
        }
    });

    img.addEventListener("pointerup", (ev) => {
        activePointers.delete(ev.pointerId);
        clearLp();
        if (pressStart && ev.pointerId === pressStart.pointerId && !moved && !lpFired && !multiTouch && activePointers.size === 0) {
            setBarVisible(actionWrap.hidden);
        }
        if (activePointers.size === 0) {
            pressStart = null;
            multiTouch = false;
        }
    });

    img.addEventListener("pointercancel", (ev) => {
        activePointers.delete(ev.pointerId);
        moved = true;
        clearLp();
        if (activePointers.size === 0) {
            pressStart = null;
            multiTouch = false;
        }
    });

    img.addEventListener("contextmenu", (ev) => {
        if (lpFired || lpTimer !== null) {
            ev.preventDefault();
        }
    });

    w.addEventListener("keydown", (ev) => {
        if (ev.key === "Escape") {
            w.close();
        }
    });

    w.addEventListener("beforeunload", () => {
        clearLp();
        activePointers.clear();
        release();
    }, { once: true });
}

// --- read-only / edit mode & unsaved-changes guards --------------------------
function setEditMode(enabled) {
    const wrap = document.getElementById("editor-wrap");
    const editor = document.getElementById("editor");
    const fmtControls = document.getElementById("editor-format-controls");
    const toggleBtn = document.getElementById("btn-edit-toggle");

    const offlineWritable = canOfflineWrite();
    const canEdit =
        (state.mode === "online" || offlineWritable) &&
        Boolean(current && !isMediaType(current.meta) && !(state.mode === "offline" && current.cached === false));
    editMode = Boolean(enabled) && canEdit;

    if (editMode) {
        closeQuickCopyMode();
        closeCharGridModal();
        if (activeIdViewerHandle) {
            try { activeIdViewerHandle.close(); } catch (_) {}
            activeIdViewerHandle = null;
        }
        clearAllTotpIntervals();
    } else {
        closeRotatePasswordModal();
    }

    if (wrap) {
        wrap.classList.toggle("is-editing", editMode);
        wrap.classList.toggle("is-readonly", !editMode);
    }
    if (editor) {
        editor.contentEditable = editMode ? "true" : "false";
        editor.classList.toggle("is-readonly", !editMode);
        if (editMode) {
            clearSecretRevealTimers();
            stripSecretDecorationsForEdit(editor);
            stripSmartDecorationsForEdit(editor);
            scheduleLuhnCheck();
        } else {
            clearLuhnWarning();
            editor.querySelectorAll(".media-embed.selected")
                .forEach((el) => el.classList.remove("selected"));
            convertDoublePipeSecrets(editor);
            decorateSecrets(editor);
            decorateReadOnlySmartContent(editor);
        }
        syncChecklists(editor);
    }
    if (fmtControls) {
        fmtControls.hidden = !editMode;
    }
    if (toggleBtn) {
        toggleBtn.setAttribute("aria-pressed", String(editMode));
        toggleBtn.classList.toggle("is-offline", state.mode === "offline" && !offlineWritable);
        toggleBtn.classList.toggle("is-editing", editMode);
        toggleBtn.disabled = !current || isMediaType(current.meta) || (state.mode === "offline" && current.cached === false);
        if (state.mode === "offline" && !offlineWritable) {
            toggleBtn.textContent = "🔒 Read-Only (Offline)";
        } else if (editMode) {
            toggleBtn.textContent = "✏️ Editing · Done";
        } else {
            toggleBtn.textContent = "🔒 Read-Only · Edit";
        }
    }
    updateButtons();
    refreshNoteToc();
    updateIdFrontBackButton();
    updateChecklistProgressBar();
}

async function hasUnsavedChanges() {
    if (!current || !editMode || isMediaType(current.meta) || savedContentHash === null) return false;
    const editor = document.getElementById("editor");
    if (!editor) return false;
    return (await sha256Hex(readEditorContent())) !== savedContentHash;
}

function armUnsavedHistoryGuard() {
    if (!dirty || hasUnsavedHistoryEntry) return;
    try {
        history.pushState({ enotesmgrUnsaved: true }, "");
        hasUnsavedHistoryEntry = true;
    } catch (_) {
        /* ignore if history API is restricted */
    }
}

function disarmUnsavedGuards() {
    if (reconcileTimer) {
        clearTimeout(reconcileTimer);
        reconcileTimer = null;
    }
    hasUnsavedHistoryEntry = false;
}

function markDirty() {
    if (!editMode || !current || isMediaType(current.meta)) return;
    dirty = true;
    armUnsavedHistoryGuard();
    scheduleDraftAutosave();
    if (reconcileTimer) clearTimeout(reconcileTimer);
    reconcileTimer = setTimeout(reconcileDirtyState, 120);
}

async function reconcileDirtyState() {
    reconcileTimer = null;
    if (!current || !editMode || isMediaType(current.meta) || savedContentHash === null) {
        dirty = false;
        return;
    }
    const editor = document.getElementById("editor");
    if (!editor) return;
    const currentId = current.id;
    const expectedHash = savedContentHash;
    const hash = await sha256Hex(readEditorContent());
    if (!current || current.id !== currentId || savedContentHash !== expectedHash) return;
    if (hash === expectedHash) {
        dirty = false;
        cancelDraftAutosave();
    } else {
        dirty = true;
        armUnsavedHistoryGuard();
    }
}

// Instant in-memory revert of unsaved edits without reloading from Drive or
// re-prompting for a sensitive note's password. Also wipes any saved edit draft.
function revertUnsavedChanges() {
    cancelDraftAutosave();
    lastDraftedKey = null;
    hideDraftRecoveryBanner();
    hideRemoteEditConflictBanner();
    if (current && current.id) {
        purgeNoteDraft(current.id).catch(() => {});
    }
    const editor = document.getElementById("editor");
    if (editor && savedContentHtml !== null) {
        editor.innerHTML = savedContentHtml;
        decorateEmbeds(editor);
    }
    dirty = false;
    disarmUnsavedGuards();
    setEditMode(false);
}

async function onToggleEdit() {
    if (!current || isMediaType(current.meta)) return;
    if (state.mode === "offline" && !canOfflineWrite()) {
        const ok = await showConfirm(
            "Offline / cached mode is read-only. Connect & Sync with Google Drive to edit notes?",
            "Read-Only (Offline)"
        );
        if (ok) await onConnectAndSync();
        return;
    }
    if (state.mode === "offline" && current.cached === false) return;
    if (!editMode) {
        setEditMode(true);
        const editor = document.getElementById("editor");
        if (editor) editor.focus();
        return;
    }
    if (!(await hasUnsavedChanges())) {
        dirty = false;
        disarmUnsavedGuards();
        cancelDraftAutosave();
        lastDraftedKey = null;
        const noteId = current ? current.id : null;
        setEditMode(false);
        if (noteId) {
            await purgeNoteDraft(noteId);
        }
        return;
    }
    const choice = await showYesNo(
        "You have unsaved changes. Save before switching to Read-Only?",
        "Unsaved changes",
        { yesLabel: "Save", noLabel: "Discard" }
    );
    if (choice === "yes") {
        try {
            await saveCurrentNote();
            setEditMode(false);
        } catch (err) {
            console.error(err);
            await showAlert(
                "Could not save this note. Please check your connection and try again.",
                "Save failed"
            );
        }
    } else if (choice === "no") {
        revertUnsavedChanges();
    }
}

// --- offline bar, write-through cache & Connect & Sync Google ----------------
function formatLastSync(ts) {
    if (typeof ts !== "number" || !Number.isFinite(ts)) return "previously";
    try {
        return new Date(ts).toLocaleString(undefined, {
            dateStyle: "medium",
            timeStyle: "short",
        });
    } catch (_) {
        return new Date(ts).toLocaleString();
    }
}

function showRemoteEditConflictBanner(message) {
    const banner = document.getElementById("remote-edit-conflict-banner");
    const textEl = document.getElementById("remote-edit-conflict-text");
    if (!banner) return;
    if (textEl && typeof message === "string" && message.trim()) {
        textEl.textContent = message.trim();
    }
    banner.hidden = false;
}

function hideRemoteEditConflictBanner() {
    pendingRemoteConflictEntry = null;
    const banner = document.getElementById("remote-edit-conflict-banner");
    if (banner) banner.hidden = true;
}

async function onReloadRemoteConflictNote() {
    const targetEntry =
        pendingRemoteConflictEntry ||
        (current ? entries.find((x) => x.id === current.id) : null);
    hideRemoteEditConflictBanner();
    if (!targetEntry || !current) return;

    const prevSensitive = Boolean(current.sensitive);
    const prevPassword = current.notePassword || null;
    cancelDraftAutosave();
    lastDraftedKey = null;
    hideDraftRecoveryBanner();
    if (current.id) {
        await purgeNoteDraft(current.id).catch(() => {});
    }
    dirty = false;
    disarmUnsavedGuards();
    setEditMode(false);

    if (prevSensitive && prevPassword) {
        try {
            let cipherBytes = null;
            const stored = await withStatus("Reloading...", async () => {
                const cipher = await downloadText(targetEntry.id);
                cipherBytes = utf8Encoder.encode(cipher).byteLength;
                return decryptData(cipher, filePassword());
            });
            if (isSensitiveContent(stored)) {
                const decrypted = decryptData(unwrapSensitive(stored), prevPassword);
                const { meta: noteMeta, content } = targetEntry.meta && targetEntry.meta.FileType
                    ? { meta: targetEntry.meta, content: decrypted }
                    : parseNote(decrypted);
                current = {
                    id: targetEntry.id,
                    name: targetEntry.name,
                    meta: noteMeta,
                    sensitive: true,
                    notePassword: prevPassword,
                    cached: true,
                    localKey: null,
                    approxBytes: cipherBytes,
                    modifiedTime: targetEntry.modifiedTime || null,
                    baseModifiedTime: targetEntry.modifiedTime || null,
                    baseMd5Checksum: targetEntry.md5Checksum || null,
                    baseContentHash: null,
                    pendingOfflineSync: false,
                };
                state.currentNoteId = current.id;
                displayNote(noteMeta, content);
                recordRecentNote(current.id);
                if (isMediaType(noteMeta)) {
                    savedContentHash = null;
                    savedContentHtml = null;
                } else {
                    savedContentHtml = content;
                    await snapshotContentHash();
                    current.baseContentHash = savedContentHash;
                }
                dirty = false;
                disarmUnsavedGuards();
                setEditMode(false);
                refreshNoteToc();
                return;
            }
        } catch (_) {
            /* fall through to standard loadNote */
        }
    }
    await loadNote(targetEntry);
}

function renderSyncStatusPill(pill) {
    const el = document.getElementById("sync-status-pill");
    if (!el) return;
    if (!pill || pill.kind === "hidden") {
        el.hidden = true;
        el.textContent = "";
        el.removeAttribute("data-state");
        el.className = "sync-status-pill";
        return;
    }
    // When offline-cached & internet is available, keep routine oauth_required
    // quiet and let #btn-sync-offline.is-offline-dot be the zero-clutter indicator.
    // Actionable security errors (password_required, totp_required) still render.
    if (
        state.mode === "offline" &&
        pill.kind === "needs-action" &&
        (pill.reason === "oauth_required" || pill.reason === "consent_required")
    ) {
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
        text.textContent = pill.pendingCount > 0
            ? `Offline \u00B7 Pending sync (${pill.pendingCount})`
            : "Offline (no internet)";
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
        btn.id = "btn-pill-reconnect";
        btn.type = "button";
        btn.className = "sync-pill-action-btn";
        btn.textContent = pill.reason === "retries_exhausted" ? "Tap to retry" : "Tap to reconnect";
        btn.addEventListener("click", () => {
            onConnectAndSyncGoogle(pill.reason);
        });
        el.append(text, btn);
    }
    el.hidden = false;
}

async function flushOfflineOutboxSilently({ fp, acctKey, folders = null, openId = null, openName = "" }) {
    const outboxOps = await listOfflineOutboxOps(fp, acctKey);
    if (!outboxOps || outboxOps.length === 0) {
        return { openId, openName, flushedCount: 0, conflictCount: 0 };
    }
    const entriesFolderId = (folders && folders.entries) || (state.folders && state.folders.entries);
    if (!entriesFolderId) {
        return { openId, openName, flushedCount: 0, conflictCount: 0 };
    }

    const remoteEntries = await listChildrenForSync(entriesFolderId);
    const remoteById = new Map(remoteEntries.map((r) => [r.id, r]));
    const remoteNamesLower = new Set(remoteEntries.map((r) => String(r.name || "").toLowerCase()));

    const pickUniqueCopyName = (baseName) => {
        const clean = String(baseName || "Untitled").trim() || "Untitled";
        let candidate = `${clean} (offline copy)`;
        let n = 2;
        while (remoteNamesLower.has(candidate.toLowerCase())) {
            candidate = `${clean} (offline copy ${n++})`;
        }
        remoteNamesLower.add(candidate.toLowerCase());
        return candidate;
    };

    const pickUniqueCreateName = (baseName) => {
        const clean = String(baseName || "Untitled").trim() || "Untitled";
        if (!remoteNamesLower.has(clean.toLowerCase())) {
            remoteNamesLower.add(clean.toLowerCase());
            return clean;
        }
        return pickUniqueCopyName(clean);
    };

    let nextOpenId = openId;
    let nextOpenName = openName;
    let flushedCount = 0;
    let conflictCount = 0;

    for (const { opId, op } of outboxOps) {
        const stamp = nowStamp();
        const isSensitive = Boolean(op.isSensitive);
        const layer1 = isSensitive ? op.sealedContent : (op.contentHtml ?? "");
        const localCipher = encryptData(layer1, fp);
        const baseMeta = {
            DateTimeCreated: (op.appProperties && op.appProperties.DateTimeCreated) || stamp,
            DateTimeModified: (op.appProperties && op.appProperties.DateTimeModified) || stamp,
            CreationMethod: (op.appProperties && op.appProperties.CreationMethod) || "new",
            FileType: (op.appProperties && op.appProperties.FileType) || "richtext",
            ...(isSensitive ? { Sensitive: "yes" } : {}),
        };

        if (op.type === "create") {
            const finalName = pickUniqueCreateName(op.name);
            const uploaded = await upsertTextFile(finalName, localCipher, entriesFolderId, {
                create: baseMeta,
                update: { ...baseMeta, DateTimeModified: stamp },
            });
            if (nextOpenId === op.targetId || (op.tempId && nextOpenId === op.tempId)) {
                nextOpenId = uploaded.id;
                nextOpenName = finalName;
            }
            await removeOfflineOutboxOp(opId);
            flushedCount++;
            continue;
        }

        const remote = remoteById.get(op.targetId) || remoteEntries.find((r) => r.name === op.name);
        if (!remote) {
            const finalName = pickUniqueCreateName(op.name);
            const uploaded = await upsertTextFile(finalName, localCipher, entriesFolderId, {
                create: baseMeta,
                update: { ...baseMeta, DateTimeModified: stamp },
            });
            if (nextOpenId === op.targetId) {
                nextOpenId = uploaded.id;
                nextOpenName = finalName;
            }
            await removeOfflineOutboxOp(opId);
            flushedCount++;
            continue;
        }

        const remoteCipher = await downloadText(remote.id);
        const remoteStored = decryptData(remoteCipher, fp);
        const timeChanged = Boolean(
            op.baseModifiedTime && remote.modifiedTime && remote.modifiedTime !== op.baseModifiedTime
        );
        const md5Changed = Boolean(
            op.baseMd5Checksum && remote.md5Checksum && remote.md5Checksum !== op.baseMd5Checksum
        );
        let diverged = timeChanged || md5Changed;

        if (!isSensitive && !isSensitiveContent(remoteStored)) {
            const remoteContent = remote.appProperties && remote.appProperties.FileType
                ? remoteStored
                : parseNote(remoteStored).content;
            const localContent = op.contentHtml ?? "";
            const [remoteHash, localHash] = await Promise.all([
                sha256Hex(remoteContent),
                sha256Hex(localContent),
            ]);
            if (remoteHash === localHash) {
                await removeOfflineOutboxOp(opId);
                flushedCount++;
                continue;
            }
            if (op.baseContentHash) {
                diverged = remoteHash !== op.baseContentHash;
            }
        }

        if (diverged) {
            // Leave diverged ops safely queued for explicit user conflict resolution.
            conflictCount++;
            continue;
        }

        await upsertTextFile(remote.name, localCipher, entriesFolderId, {
            update: { ...baseMeta, DateTimeModified: stamp },
        });
        await removeOfflineOutboxOp(opId);
        flushedCount++;
    }

    return { openId: nextOpenId, openName: nextOpenName, flushedCount, conflictCount };
}

async function silentlyRefreshCleanOpenNote(latest) {
    if (!latest || !current || current.id !== latest.id) return;
    if (editMode && dirty) return;

    const noteId = latest.id;
    const prevPassword = current.sensitive ? current.notePassword : null;
    if (current.sensitive && !prevPassword) return;

    try {
        const cipher = await downloadText(noteId);
        if (!document.getElementById("file-select")) return;
        if (!current || current.id !== noteId || (editMode && dirty)) return;

        const cipherBytes = utf8Encoder.encode(cipher).byteLength;
        const stored = decryptData(cipher, filePassword());

        let decrypted = stored;
        let isSens = false;
        let activeNotePw = null;
        if (isSensitiveContent(stored)) {
            if (!prevPassword) return;
            try {
                decrypted = decryptData(unwrapSensitive(stored), prevPassword);
                isSens = true;
                activeNotePw = prevPassword;
            } catch (_) {
                return;
            }
        } else if (isMarkedSensitive(latest.meta)) {
            return;
        }

        if (current.cached === false) {
            clearStaleMediaViewer();
        }

        const { meta: noteMeta, content } = latest.meta && latest.meta.FileType
            ? { meta: latest.meta, content: decrypted }
            : parseNote(decrypted);
        current = {
            id: latest.id,
            name: latest.name,
            meta: noteMeta,
            sensitive: isSens,
            notePassword: activeNotePw,
            cached: true,
            skipReason: null,
            localKey: null,
            approxBytes: cipherBytes,
            modifiedTime: latest.modifiedTime || null,
            baseModifiedTime: latest.modifiedTime || null,
            baseMd5Checksum: latest.md5Checksum || null,
            baseContentHash: null,
            pendingOfflineSync: false,
        };
        state.currentNoteId = current.id;
        if (!current.sensitive && !isMediaType(noteMeta)) {
            notePlainTextCache.set(current.id, htmlToPlainText(content));
            if (state.ramNoteTexts) state.ramNoteTexts.set(current.id, content);
        }
        displayNote(noteMeta, content);
        if (isMediaType(noteMeta)) {
            savedContentHash = null;
            savedContentHtml = null;
        } else {
            savedContentHtml = content;
            await snapshotContentHash();
            current.baseContentHash = savedContentHash;
        }
        dirty = false;
        disarmUnsavedGuards();
        refreshNoteToc();
    } catch (_) {
        /* non-blocking background refresh: keep current view untouched on error */
    }
}

async function runSilentSyncAndApply(ctx = {}) {
    const acctKey = state.activeAccountKey;
    const isDirtyOpen = () => Boolean(editMode && dirty && current);
    let openId = current ? current.id : null;
    let openName = current ? current.name : "";
    const openModifiedTime = current ? (current.modifiedTime || current.baseModifiedTime || null) : null;
    const openDateTimeModified = current && current.meta ? (current.meta.DateTimeModified || null) : null;
    const openSavedHtml = savedContentHtml;
    const prevEntrySignature = entries
        .map((e) => `${e.id}:${e.modifiedTime || ""}:${e.md5Checksum || ""}`)
        .sort()
        .join("|");

    const res = await silentSyncOnlineSession({
        accountKey: acctKey,
        expectedEmail: state.userEmail,
        prevEntrySignature,
        openNoteId: openId,
        openNoteModifiedTime: openModifiedTime,
        openNoteDateTimeModified: openDateTimeModified,
        openNoteSavedHtml: openSavedHtml,
        isOpenNoteDirtyFn: isDirtyOpen,
        flushOutboxFn: async ({ accountKey, filePassword: fp, folders }) => {
            const flushRes = await flushOfflineOutboxSilently({
                fp,
                acctKey: accountKey,
                folders,
                openId,
                openName,
            });
            if (flushRes) {
                openId = flushRes.openId;
                openName = flushRes.openName;
            }
            return flushRes;
        },
    });

    if (!res || !res.ok) {
        return res || { ok: false, reason: "sync_failed", retryable: true };
    }

    if (!document.getElementById("file-select")) {
        return res;
    }

    const quietNoOp = Boolean(
        ctx && ctx.quiet === true && res.changed === false && !res.upgradedFromOffline
    );

    if (!quietNoOp && Array.isArray(res.entries)) {
        entries = res.entries.map((f) => ({
            id: f.id,
            name: f.name,
            meta: f.appProperties || null,
            modifiedTime: f.modifiedTime || null,
            size: typeof f.size === "number" ? f.size : (f.size ? Number(f.size) : null),
            md5Checksum: f.md5Checksum || null,
        }));
        sortEntries();
        rebuildSelect(current ? current.name : "");
    }

    if (!quietNoOp) {
        const effectiveSettings = res.settingsJson || state.settingsJson;
        if (effectiveSettings) {
            currentSortOrder = resolveNoteSortOrder(effectiveSettings);
            const sortEl = document.getElementById("sidebar-sort-select");
            if (sortEl) sortEl.value = currentSortOrder;
            applySidebarCollapsed(Boolean(effectiveSettings.sidebar_collapsed === true));
        }

        // Non-destructive Edit Mode guard: NEVER call loadNote() or mutate #editor / dirty while editing!
        if (editMode && dirty && current) {
            if (res.openNoteRemoteChanged) {
                pendingRemoteConflictEntry =
                    res.remoteOpenEntry || entries.find((x) => x.id === current.id) || null;
                showRemoteEditConflictBanner(
                    "This note changed on Google Drive while you were editing. Save to overwrite or Reload Remote."
                );
            }
        } else if (current) {
            const latest =
                entries.find((x) => x.id === current.id) ||
                (openId ? entries.find((x) => x.id === openId) : null);
            if (latest) {
                const remoteChanged = Boolean(
                    (latest.modifiedTime && current.modifiedTime && latest.modifiedTime !== current.modifiedTime) ||
                    (latest.meta &&
                        latest.meta.DateTimeModified &&
                        current.meta &&
                        current.meta.DateTimeModified &&
                        latest.meta.DateTimeModified !== current.meta.DateTimeModified) ||
                    current.cached === false
                );
                if (remoteChanged) {
                    await silentlyRefreshCleanOpenNote(latest);
                } else if (latest.modifiedTime && !current.modifiedTime) {
                    current.modifiedTime = latest.modifiedTime;
                }
            }
        }
    }

    updateOfflineBar();
    updateButtons();
    updateSyncOfflineButton();
    return res;
}

async function runStartupAutoConnect(myGen) {
    if (
        myGen !== mainRenderGen ||
        connecting ||
        startupAutoConnectInFlight ||
        state.mode !== "offline" ||
        !filePassword()
    ) {
        return;
    }
    if (typeof navigator !== "undefined" && navigator.onLine === false) {
        return;
    }

    const handleStartupSyncFailure = (res) => {
        if (myGen !== mainRenderGen || !document.getElementById("file-select")) return;
        state.accessToken = null;
        if (res && (res.loggedOut || res.reason === "revoked" || res.reason === "vault_not_found")) {
            return;
        }
        if (res && (res.reason === "password_required" || res.reason === "totp_required")) {
            renderSyncStatusPill({
                kind: "needs-action",
                message: res.reason === "password_required"
                    ? "Vault changed \u00B7 Tap to verify Master Password"
                    : "2FA verification required \u00B7 Tap to reconnect",
                reason: res.reason,
                attempt: 0,
                pendingCount: state.pendingOutboxCount || 0,
            });
            updateOfflineBar();
            updateSyncOfflineButton();
            return;
        }
        if (typeof navigator !== "undefined" && navigator.onLine === false) {
            if (autoSyncController) {
                autoSyncController.onNetworkOffline({ pendingCount: state.pendingOutboxCount });
            }
        } else {
            renderSyncStatusPill({ kind: "hidden", message: "", reason: null, attempt: 0, pendingCount: 0 });
        }
        updateOfflineBar();
        updateSyncOfflineButton();
    };

    // Step 1 (Soft-Lock RAM Token): 100% silent zero-popup upgrade on same-tab re-unlock.
    const softToken = consumeSoftLockAccessToken(state.activeAccountKey, state.userEmail);
    if (softToken) {
        startupAutoConnectInFlight = true;
        updateSyncOfflineButton();
        renderSyncStatusPill({
            kind: "connecting",
            message: "Connecting & syncing\u2026",
            reason: null,
            attempt: 0,
            pendingCount: state.pendingOutboxCount || 0,
        });
        state.accessToken = softToken;
        let softRes = null;
        try {
            softRes = await runSilentSyncAndApply({ trigger: "startup" });
        } catch (_) {
            softRes = { ok: false, reason: "network_error", retryable: true };
        } finally {
            startupAutoConnectInFlight = false;
        }

        if (myGen !== mainRenderGen || !document.getElementById("file-select")) {
            if (!softRes || !softRes.ok) state.accessToken = null;
            return;
        }
        if (softRes && softRes.ok) {
            if (autoSyncController) {
                autoSyncController.notifyManualConnected({
                    flushedCount: softRes.flushedCount || 0,
                });
            }
            updateOfflineBar();
            updateButtons();
            updateSyncOfflineButton();
            return;
        }
        // If expired on Google's side (401/403), clear token and fall through to Step 2.
        if (softRes && softRes.reason === "oauth_required") {
            state.accessToken = null;
            clearSoftLockAccessToken();
        } else {
            handleStartupSyncFailure(softRes);
            return;
        }
    }

    // Step 2 (Cold Startup Single-Shot GIS): hinted prompt: "" without select_account fallback.
    if (
        myGen !== mainRenderGen ||
        !document.getElementById("file-select") ||
        state.mode !== "offline" ||
        !filePassword()
    ) {
        return;
    }
    if (typeof navigator !== "undefined" && navigator.onLine === false) {
        return;
    }

    startupAutoConnectInFlight = true;
    updateSyncOfflineButton();
    renderSyncStatusPill({
        kind: "connecting",
        message: "Connecting to Google Drive\u2026",
        reason: null,
        attempt: 0,
        pendingCount: state.pendingOutboxCount || 0,
    });

    let token = null;
    try {
        suspendSessionTimer();
        try {
            token = await requestAccessTokenSilentAttempt(state.userEmail || "");
        } finally {
            resumeSessionTimer();
        }
    } catch (_) {
        token = null;
    }

    if (myGen !== mainRenderGen || !document.getElementById("file-select") || !filePassword()) {
        startupAutoConnectInFlight = false;
        return;
    }

    if (!token || state.mode !== "offline") {
        startupAutoConnectInFlight = false;
        if (state.mode === "offline") {
            handleStartupSyncFailure({ ok: false, reason: "oauth_cancelled" });
        }
        return;
    }

    state.accessToken = token;
    let syncRes = null;
    try {
        syncRes = await runSilentSyncAndApply({ trigger: "startup" });
    } catch (_) {
        syncRes = { ok: false, reason: "network_error", retryable: true };
    } finally {
        startupAutoConnectInFlight = false;
    }

    if (myGen !== mainRenderGen || !document.getElementById("file-select")) {
        if (!syncRes || !syncRes.ok) state.accessToken = null;
        return;
    }

    if (syncRes && syncRes.ok) {
        if (autoSyncController) {
            autoSyncController.notifyManualConnected({
                flushedCount: syncRes.flushedCount || 0,
            });
        }
        updateOfflineBar();
        updateButtons();
        updateSyncOfflineButton();
        return;
    }

    handleStartupSyncFailure(syncRes);
}

async function onConnectAndSyncGoogle(reason = null) {
    if (state.mode === "offline") {
        await onConnectAndSync();
        return;
    }
    if (connecting) return;

    if (reason === "retries_exhausted" && state.accessToken) {
        if (autoSyncController) {
            autoSyncController.onNetworkOnline({ pendingCount: state.pendingOutboxCount });
        }
        return;
    }

    connecting = true;
    updateSyncOfflineButton();
    try {
        // Re-acquire RAM-only OAuth token if absent or expired.
        if (
            !state.accessToken ||
            reason === "oauth_required" ||
            reason === "consent_required" ||
            reason === "account_mismatch"
        ) {
            let token = null;
            try {
                suspendSessionTimer();
                try {
                    token = await requestAccessTokenWithHint(state.userEmail || "");
                } finally {
                    resumeSessionTimer();
                }
            } catch (err) {
                console.error(err);
                await showAlert("Google sign-in was cancelled or failed.", "Sign-in failed");
                return;
            }
            if (!token) return;

            let userInfo;
            try {
                userInfo = await withStatus("Connecting to Google Drive...", () => getUserInfoWithToken(token));
            } catch (err) {
                console.error(err);
                await showAlert("Could not reach Google Drive. Please try again.", "Connection failed");
                return;
            }
            const returnedEmail = (userInfo && userInfo.emailAddress) || "";
            if (
                !returnedEmail ||
                !state.userEmail ||
                returnedEmail.toLowerCase() !== state.userEmail.toLowerCase()
            ) {
                await showAlert(
                    `Signed-in Google account (${returnedEmail || "unknown"}) does not match ${state.userEmail || "this vault"}.`,
                    "Account mismatch"
                );
                return;
            }
            state.accessToken = token;
        }

        let res = await runSilentSyncAndApply();

        // Interactive fallback when remote config.json or TOTP changed while offline.
        if (res && !res.ok && res.reason === "password_required" && state.folders && state.folders.config) {
            const configFiles = await withStatus("Verifying vault...", () =>
                findChildren(state.folders.config, CONFIG_FILE_NAME)
            );
            const driveConfigCipher = configFiles && configFiles[0] ? await downloadText(configFiles[0].id) : null;
            if (!driveConfigCipher) return;
            let verified = false;
            let promptError = "";
            while (!verified) {
                const enteredMaster = await showPasswordPrompt(
                    "Your master password or vault configuration changed on Google Drive. Enter your current master password to reconnect:",
                    { title: "Verify Master Password", okLabel: "Verify", error: promptError }
                );
                if (enteredMaster === null) return;
                let remoteConfig = null;
                try {
                    remoteConfig = await withStatus("Verifying...", async () =>
                        JSON.parse(decryptData(driveConfigCipher, enteredMaster))
                    );
                } catch (_) {
                    remoteConfig = null;
                }
                if (!remoteConfig || typeof remoteConfig.file_password !== "string" || !remoteConfig.file_password) {
                    promptError = "Incorrect master password. Please try again.";
                    continue;
                }
                if (remoteConfig.file_password !== filePassword()) {
                    state.accessToken = null;
                    await forgetDevice(state.activeAccountKey).catch(() => {});
                    await showAlert(
                        "Your vault encryption key changed on Google Drive. Please sign in again.",
                        "Encryption key changed"
                    );
                    logout({ forceLogin: true });
                    return;
                }
                state.configCipher = driveConfigCipher;
                verified = true;
            }
            res = await runSilentSyncAndApply();
        }

        if (res && !res.ok && res.reason === "totp_required" && state.folders && state.folders.config) {
            const sf = await findChild(state.folders.config, SETTINGS_FILE_NAME);
            const driveSettingsCipher = sf ? await downloadText(sf.id) : null;
            const driveSettings = driveSettingsCipher
                ? JSON.parse(decryptData(driveSettingsCipher, filePassword()))
                : null;
            const totp = driveSettings && driveSettings.totp;
            if (totp && totp.secret) {
                const totpPeriod = typeof totp.period === "number" && totp.period > 0 ? totp.period : 30;
                const totpDigits = Number.isInteger(totp.digits) && totp.digits >= 1 && totp.digits <= 10 ? totp.digits : 6;
                const totpAlgorithm = typeof totp.algorithm === "string" && totp.algorithm ? totp.algorithm : undefined;
                let lockedOut = false;
                let localAttempts = 0;
                const ok = await showTotpPrompt({
                    title: "Two-Factor Authentication",
                    message: `Enter the ${totpDigits}-digit code from your authenticator app to reconnect.`,
                    okLabel: "Verify",
                    onVerify: async (code) => {
                        const valid = await verifyTotp(totp.secret, code, {
                            period: totpPeriod,
                            digits: totpDigits,
                            ...(totpAlgorithm ? { algorithm: totpAlgorithm } : {}),
                        });
                        if (valid) {
                            await resetFailedTotpAttempts(state.activeAccountKey).catch(() => {});
                            return { ok: true };
                        }
                        localAttempts++;
                        const attRes = await recordFailedTotpAttempt(state.activeAccountKey).catch(() => ({
                            attempts: localAttempts,
                            lockedOut: localAttempts >= MAX_FAILED_TOTP_ATTEMPTS,
                        }));
                        const effective = Math.max(localAttempts, Number(attRes?.attempts) || 0);
                        if (attRes?.lockedOut || effective >= MAX_FAILED_TOTP_ATTEMPTS) {
                            lockedOut = true;
                            return { abort: true };
                        }
                        const remaining = Math.max(0, MAX_FAILED_TOTP_ATTEMPTS - effective);
                        return { error: remaining > 0 ? `Invalid code. ${remaining} attempt(s) remaining.` : "Invalid code." };
                    },
                });
                if (!ok) {
                    if (lockedOut) {
                        await showAlert("Too many invalid authenticator codes. Please sign in again later.", "Two-Factor Authentication");
                        logout({ forceLogin: true });
                    }
                    return;
                }
                state.totpVerified = true;
                res = await runSilentSyncAndApply();
            }
        }

        if (res && res.ok) {
            emitOnlineUpgrade({
                source: "manual",
                entries: res.entries || [],
                flushedCount: res.flushedCount || 0,
                conflictCount: res.conflictCount || 0,
                settingsJson: res.settingsJson || state.settingsJson,
            });
            if (autoSyncController) {
                autoSyncController.notifyManualConnected("Connected & synced");
            }
        }
    } finally {
        connecting = false;
        updateSyncOfflineButton();
    }
}

function updateOfflineBar() {
    const bar = document.getElementById("offline-bar");
    const status = document.getElementById("offline-sync-status");
    const isOnline = typeof navigator !== "undefined" ? navigator.onLine !== false : true;
    if (bar) {
        // Clutter-free startup UI: keep the wide #offline-bar banner hidden;
        // offline (no internet) uses the compact amber #sync-status-pill and
        // online-unconnected uses the subtle amber dot on #btn-sync-offline.
        bar.classList.remove("is-online-nudge");
        bar.hidden = true;
    }
    if (status) {
        if (state.mode === "offline") {
            const ts = state.lastSyncAt ?? (cachedManifest && cachedManifest.syncedAt) ?? null;
            const timeStr = formatLastSync(ts);
            const pendingPart = state.pendingOutboxCount > 0
                ? ` \u00B7 Pending sync (${state.pendingOutboxCount})`
                : "";
            status.textContent = !isOnline
                ? `Offline (no internet) \u00B7 Last synced ${timeStr}${pendingPart}`
                : `Offline cache \u00B7 Last synced ${timeStr}${pendingPart}`;
        } else {
            status.textContent = "";
        }
    }
    if (!isOnline && autoSyncController) {
        const pillState = autoSyncController.getState();
        const pendingCount = state.pendingOutboxCount || 0;
        if (
            (pillState.kind === "offline" && pillState.pendingCount !== pendingCount) ||
            pillState.kind === "hidden"
        ) {
            autoSyncController.onNetworkOffline({ pendingCount });
        }
    }
    updateSyncOfflineButton();
    updateChecklistProgressBar();
}

async function writeThroughUpsert(id, name, meta, cipher) {
    if (state.mode !== "online" || !state.trustedDevice) return;
    state.lastSyncAt = Date.now();
    await cacheUpsertedNote({
        accountKey: state.activeAccountKey,
        filePassword: filePassword(),
        entry: {
            id,
            name,
            appProperties: meta,
            modifiedTime: new Date().toISOString(),
            size: cipher.length,
        },
        cipher,
        settingsJson: state.settingsJson,
    }).catch(() => {});
}

async function showOutboxConflictModal({
    noteName,
    remoteHtml,
    localHtml,
    remoteModifiedTime,
    localUpdatedAt,
    isSensitive = false,
}) {
    const body = document.createElement("div");
    body.id = "outbox-conflict-modal";
    body.className = "modal-text outbox-conflict-modal";

    const intro = document.createElement("p");
    intro.className = "outbox-conflict-intro";
    intro.textContent = `"${noteName}" was edited both in Google Drive (Cloud) and offline on this device. Choose how to resolve this conflict:`;
    body.appendChild(intro);

    const metaRow = document.createElement("div");
    metaRow.className = "outbox-conflict-meta muted small";
    metaRow.textContent =
        `Cloud modified: ${formatDateTime(remoteModifiedTime)} · Local offline edit: ${formatDateTime(localUpdatedAt)}`;
    body.appendChild(metaRow);

    if (typeof remoteHtml === "string" && typeof localHtml === "string") {
        const diffResult = computeLineDiff(htmlToDiffLines(remoteHtml), htmlToDiffLines(localHtml));

        const legend = document.createElement("div");
        legend.className = "diff-summary";
        const delBadge = document.createElement("span");
        delBadge.className = "diff-stat-del";
        delBadge.textContent = `-${diffResult.removed} Cloud`;
        const sep1 = document.createTextNode(" · ");
        const addBadge = document.createElement("span");
        addBadge.className = "diff-stat-add";
        addBadge.textContent = `+${diffResult.added} Local (Offline)`;
        const sep2 = document.createTextNode(" · ");
        const sameBadge = document.createElement("span");
        sameBadge.className = "muted";
        sameBadge.textContent = `${diffResult.unchanged} unchanged`;
        legend.append(delBadge, sep1, addBadge, sep2, sameBadge);
        body.appendChild(legend);

        const linesEl = document.createElement("div");
        linesEl.className = "diff-lines";
        linesEl.setAttribute("role", "region");
        linesEl.setAttribute("aria-label", "Conflict line differences");

        if (diffResult.lines.length === 0) {
            const emptyRow = document.createElement("div");
            emptyRow.className = "diff-empty muted small";
            emptyRow.textContent = "Both versions are empty.";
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
        body.appendChild(linesEl);
    } else if (isSensitive) {
        const sensNotice = document.createElement("p");
        sensNotice.className = "muted small";
        sensNotice.textContent = "This sensitive note is double-encrypted with its own note password. Choose whether to overwrite Google Drive with your offline edit, keep the Cloud version, or save your offline edit as a separate copy.";
        body.appendChild(sensNotice);
    }

    return buildModal({
        title: `Sync Conflict: ${noteName}`,
        body,
        buttons: [
            { label: "Keep Cloud", value: "cloud", variant: "btn-tonal" },
            { label: "Save Mine as Copy", value: "copy", variant: "btn-tonal" },
            { label: "Keep Mine", value: "local", variant: "btn-filled", primary: true },
        ],
    });
}

export async function flushOfflineOutboxBeforeSync({ fp, acctKey, openId = null, openName = "" }) {
    const outboxOps = await listOfflineOutboxOps(fp, acctKey);
    if (!outboxOps || outboxOps.length === 0) {
        return { openId, openName, flushedCount: 0 };
    }

    const remoteEntries = await withStatus("Checking offline changes...", () =>
        listChildrenForSync(state.folders.entries)
    );
    const remoteById = new Map(remoteEntries.map((r) => [r.id, r]));
    const remoteNamesLower = new Set(remoteEntries.map((r) => String(r.name || "").toLowerCase()));

    const pickUniqueCopyName = (baseName) => {
        const clean = String(baseName || "Untitled").trim() || "Untitled";
        let candidate = `${clean} (offline copy)`;
        let n = 2;
        while (remoteNamesLower.has(candidate.toLowerCase())) {
            candidate = `${clean} (offline copy ${n++})`;
        }
        remoteNamesLower.add(candidate.toLowerCase());
        return candidate;
    };

    const pickUniqueCreateName = (baseName) => {
        const clean = String(baseName || "Untitled").trim() || "Untitled";
        if (!remoteNamesLower.has(clean.toLowerCase())) {
            remoteNamesLower.add(clean.toLowerCase());
            return clean;
        }
        return pickUniqueCopyName(clean);
    };

    let nextOpenId = openId;
    let nextOpenName = openName;
    let flushedCount = 0;

    for (const { opId, op } of outboxOps) {
        const stamp = nowStamp();
        const isSensitive = Boolean(op.isSensitive);
        const layer1 = isSensitive ? op.sealedContent : (op.contentHtml ?? "");
        const localCipher = encryptData(layer1, fp);
        const baseMeta = {
            DateTimeCreated: (op.appProperties && op.appProperties.DateTimeCreated) || stamp,
            DateTimeModified: (op.appProperties && op.appProperties.DateTimeModified) || stamp,
            CreationMethod: (op.appProperties && op.appProperties.CreationMethod) || "new",
            FileType: (op.appProperties && op.appProperties.FileType) || "richtext",
            ...(isSensitive ? { Sensitive: "yes" } : {}),
        };

        if (op.type === "create") {
            const finalName = pickUniqueCreateName(op.name);
            const uploaded = await withStatus(`Syncing "${finalName}"...`, () =>
                upsertTextFile(finalName, localCipher, state.folders.entries, {
                    create: baseMeta,
                    update: { ...baseMeta, DateTimeModified: stamp },
                })
            );
            if (nextOpenId === op.targetId || (op.tempId && nextOpenId === op.tempId)) {
                nextOpenId = uploaded.id;
                nextOpenName = finalName;
            }
            await removeOfflineOutboxOp(opId);
            flushedCount++;
            continue;
        }

        // op.type === "update"
        const remote = remoteById.get(op.targetId) || remoteEntries.find((r) => r.name === op.name);
        if (!remote) {
            const finalName = pickUniqueCreateName(op.name);
            const uploaded = await withStatus(`Syncing "${finalName}"...`, () =>
                upsertTextFile(finalName, localCipher, state.folders.entries, {
                    create: baseMeta,
                    update: { ...baseMeta, DateTimeModified: stamp },
                })
            );
            if (nextOpenId === op.targetId) {
                nextOpenId = uploaded.id;
                nextOpenName = finalName;
            }
            await removeOfflineOutboxOp(opId);
            flushedCount++;
            continue;
        }

        const remoteCipher = await withStatus(`Checking "${remote.name}"...`, () => downloadText(remote.id));
        const remoteStored = decryptData(remoteCipher, fp);

        const timeChanged = Boolean(
            op.baseModifiedTime && remote.modifiedTime && remote.modifiedTime !== op.baseModifiedTime
        );
        const md5Changed = Boolean(
            op.baseMd5Checksum && remote.md5Checksum && remote.md5Checksum !== op.baseMd5Checksum
        );

        let diverged = timeChanged || md5Changed;
        let remoteHtmlForDiff = null;
        let localHtmlForDiff = null;

        if (!isSensitive && !isSensitiveContent(remoteStored)) {
            const remoteContent = remote.appProperties && remote.appProperties.FileType
                ? remoteStored
                : parseNote(remoteStored).content;
            const localContent = op.contentHtml ?? "";
            const [remoteHash, localHash] = await Promise.all([
                sha256Hex(remoteContent),
                sha256Hex(localContent),
            ]);
            if (remoteHash === localHash) {
                // Cloud already has identical content; drop redundant outbox op cleanly.
                await removeOfflineOutboxOp(opId);
                flushedCount++;
                continue;
            }
            if (op.baseContentHash) {
                diverged = remoteHash !== op.baseContentHash;
            }
            remoteHtmlForDiff = remoteContent;
            localHtmlForDiff = localContent;
        } else if (
            isSensitive &&
            isSensitiveContent(remoteStored) &&
            current &&
            current.id === remote.id &&
            current.notePassword
        ) {
            try {
                remoteHtmlForDiff = decryptData(unwrapSensitive(remoteStored), current.notePassword);
                localHtmlForDiff = decryptData(unwrapSensitive(op.sealedContent), current.notePassword);
            } catch (_) {
                remoteHtmlForDiff = null;
                localHtmlForDiff = null;
            }
        }

        if (!diverged) {
            await withStatus(`Syncing "${remote.name}"...`, () =>
                upsertTextFile(remote.name, localCipher, state.folders.entries, {
                    update: { ...baseMeta, DateTimeModified: stamp },
                })
            );
            await removeOfflineOutboxOp(opId);
            flushedCount++;
            continue;
        }

        // Remote note diverged while offline -> open conflict resolution diff modal.
        const resolution = await showOutboxConflictModal({
            noteName: remote.name || op.name,
            remoteHtml: remoteHtmlForDiff,
            localHtml: localHtmlForDiff,
            remoteModifiedTime: remote.modifiedTime,
            localUpdatedAt: op.updatedAt,
            isSensitive,
        });

        if (resolution === "local") {
            await withStatus(`Updating "${remote.name}"...`, () =>
                upsertTextFile(remote.name, localCipher, state.folders.entries, {
                    update: { ...baseMeta, DateTimeModified: stamp },
                })
            );
        } else if (resolution === "copy") {
            const copyName = pickUniqueCopyName(remote.name || op.name);
            await withStatus(`Saving "${copyName}"...`, () =>
                upsertTextFile(copyName, localCipher, state.folders.entries, {
                    create: { ...baseMeta, DateTimeCreated: stamp, DateTimeModified: stamp },
                    update: { ...baseMeta, DateTimeModified: stamp },
                })
            );
        }
        // "cloud": leave Drive note untouched and drop local op.
        await removeOfflineOutboxOp(opId);
        flushedCount++;
    }

    return { openId: nextOpenId, openName: nextOpenName, flushedCount };
}

async function onConnectAndSync() {
    if (state.mode !== "offline" || connecting || startupAutoConnectInFlight) return;
    if (current && editMode && (await hasUnsavedChanges())) {
        if (!(await confirmLeaveIfDirty("You have unsaved offline changes. Save to the offline outbox before syncing?"))) {
            return;
        }
    }
    connecting = true;
    updateSyncOfflineButton();
    const acctKey = state.activeAccountKey;
    let prevOpenId = current ? current.id : null;
    let prevOpenName = current ? current.name : "";
    const prevOpenSensitive = current ? Boolean(current.sensitive) : false;
    const prevOpenCached = current ? current.cached !== false : true;

    try {
        const res = await reconnectOfflineSession({
            accountKey: acctKey,
            expectedEmail: state.userEmail,
            onFlushOutbox: async ({ accountKey, filePassword: fp }) => {
                const flushRes = await flushOfflineOutboxBeforeSync({
                    fp,
                    acctKey: accountKey,
                    openId: prevOpenId,
                    openName: prevOpenName,
                });
                if (flushRes) {
                    prevOpenId = flushRes.openId;
                    prevOpenName = flushRes.openName;
                }
                return flushRes;
            },
            onOutboxError: () => {
                updateOfflineBar();
            },
            suppressPartialAlert: true,
        });
        if (!res || !res.ok) return;

        const effectiveSettings = res.settingsJson || state.settingsJson;
        currentSortOrder = resolveNoteSortOrder(effectiveSettings);
        const sortEl = document.getElementById("sidebar-sort-select");
        if (sortEl) sortEl.value = currentSortOrder;
        applySidebarCollapsed(Boolean(effectiveSettings && effectiveSettings.sidebar_collapsed === true));
        updateOfflineBar();

        // Clear any stale offline limit/scope message before refreshing or loading online.
        if (!prevOpenCached) {
            clearStaleMediaViewer();
        }

        if (Array.isArray(res.entries) && state.folders && state.folders.entries) {
            state.prefetchedEntries = {
                entries: res.entries,
                folderId: state.folders.entries,
                fetchedAt: Date.now(),
            };
        }
        await refreshEntries(prevOpenName);
        const stillThere = prevOpenId
            ? entries.find((x) => x.id === prevOpenId) || entries.find((x) => x.name === prevOpenName)
            : null;
        if (stillThere) {
            if (stillThere.name !== prevOpenName) rebuildSelect(stillThere.name);
            if (prevOpenSensitive && prevOpenCached && current && current.notePassword) {
                // Re-sync already-unlocked sensitive note with its in-memory password so
                // the user isn't re-prompted unnecessarily.
                try {
                    let cipherBytes = null;
                    const stored = await withStatus("Refreshing...", async () => {
                        const cipher = await downloadText(stillThere.id);
                        cipherBytes = utf8Encoder.encode(cipher).byteLength;
                        return decryptData(cipher, filePassword());
                    });
                    if (isSensitiveContent(stored)) {
                        const decrypted = decryptData(unwrapSensitive(stored), current.notePassword);
                        const { meta: noteMeta, content } = stillThere.meta && stillThere.meta.FileType
                            ? { meta: stillThere.meta, content: decrypted }
                            : parseNote(decrypted);
                        current = {
                            id: stillThere.id,
                            name: stillThere.name,
                            meta: noteMeta,
                            sensitive: true,
                            notePassword: current.notePassword,
                            cached: true,
                            localKey: null,
                            approxBytes: cipherBytes,
                            modifiedTime: stillThere.modifiedTime || null,
                            baseModifiedTime: stillThere.modifiedTime || null,
                            baseMd5Checksum: stillThere.md5Checksum || null,
                        };
                        state.currentNoteId = current.id;
                        displayNote(noteMeta, content);
                        recordRecentNote(current.id);
                        if (isMediaType(noteMeta)) {
                            savedContentHash = null;
                            savedContentHtml = null;
                        } else {
                            savedContentHtml = content;
                            await snapshotContentHash();
                        }
                        dirty = false;
                        disarmUnsavedGuards();
                        setEditMode(false);
                    } else {
                        const loadRes = await loadNote(stillThere);
                        if (loadRes === "shown") {
                            shownSelection = stillThere.name;
                        } else {
                            current = null;
                            state.currentNoteId = null;
                            savedContentHash = null;
                            savedContentHtml = null;
                            dirty = false;
                            disarmUnsavedGuards();
                            showEditor("");
                            rebuildSelect("");
                            setEditMode(false);
                        }
                    }
                } catch (_) {
                    const loadRes = await loadNote(stillThere);
                    if (loadRes === "shown") {
                        shownSelection = stillThere.name;
                    } else {
                        current = null;
                        state.currentNoteId = null;
                        savedContentHash = null;
                        savedContentHtml = null;
                        dirty = false;
                        disarmUnsavedGuards();
                        showEditor("");
                        rebuildSelect("");
                        setEditMode(false);
                    }
                }
            } else {
                const loadRes = await loadNote(stillThere);
                if (loadRes === "shown") {
                    shownSelection = stillThere.name;
                } else {
                    current = null;
                    state.currentNoteId = null;
                    savedContentHash = null;
                    savedContentHtml = null;
                    dirty = false;
                    disarmUnsavedGuards();
                    showEditor("");
                    rebuildSelect("");
                    setEditMode(false);
                }
            }
        } else {
            current = null;
            state.currentNoteId = null;
            savedContentHash = null;
            savedContentHtml = null;
            dirty = false;
            disarmUnsavedGuards();
            showEditor("");
            rebuildSelect("");
            setEditMode(false);
        }

        updateButtons();
        if (autoSyncController) {
            autoSyncController.notifyManualConnected({
                flushedCount:
                    res.flushResult && typeof res.flushResult.flushedCount === "number"
                        ? res.flushResult.flushedCount
                        : 0,
            });
        }
        const syncResult = res.syncResult;
        if (syncResult && syncResult.partialFailures > 0) {
            await showAlert(
                formatPartialSyncWarning(syncResult),
                "Offline sync partially complete"
            );
        } else {
            await flashStatus("Synced with Google Drive", 1300);
        }
        if (pendingSharePayload && state.mode === "online" && document.getElementById("file-select")) {
            const staged = pendingSharePayload;
            setTimeout(() => {
                if (pendingSharePayload === staged && document.getElementById("file-select")) {
                    openShareTargetModal(staged);
                }
            }, 0);
        }
    } finally {
        connecting = false;
        updateSyncOfflineButton();
    }
}

function updateSyncOfflineButton() {
    const btn = document.getElementById("btn-sync-offline");
    if (!btn) return;
    const busy = syncingOffline || connecting || startupAutoConnectInFlight;
    const isOffline = state.mode === "offline";
    const isOnline = typeof navigator !== "undefined" ? navigator.onLine !== false : true;
    const pendingCount =
        typeof state.pendingOutboxCount === "number" &&
        Number.isFinite(state.pendingOutboxCount) &&
        state.pendingOutboxCount > 0
            ? Math.floor(state.pendingOutboxCount)
            : 0;
    const showOfflineDot = !busy && isOffline && isOnline;
    const showPendingBadge = !busy && isOffline && pendingCount > 0;

    btn.disabled = busy;
    btn.setAttribute("aria-busy", String(busy));
    btn.classList.toggle("is-syncing", busy);
    btn.classList.toggle("is-offline-sync", !busy && isOffline);
    btn.classList.toggle("is-offline-dot", showOfflineDot);
    btn.classList.toggle("has-pending-badge", showPendingBadge);
    if (showPendingBadge) {
        btn.setAttribute("data-pending-count", String(pendingCount));
    } else {
        btn.removeAttribute("data-pending-count");
    }
    btn.classList.toggle("is-trusted-sync", !busy && !isOffline && Boolean(state.trustedDevice));
    if (busy) {
        btn.title = "Syncing offline vault...";
        btn.setAttribute("aria-label", "Syncing offline vault");
    } else if (isOffline && isOnline) {
        btn.title = pendingCount > 0
            ? `Offline \u00B7 ${pendingCount} pending change(s) \u00B7 Click to connect & sync`
            : "Offline cache \u00B7 Click to connect & sync Google Drive";
        btn.setAttribute("aria-label", "Sync offline vault");
    } else if (isOffline && !isOnline) {
        btn.title = pendingCount > 0
            ? `Offline (no internet) \u00B7 ${pendingCount} pending change(s)`
            : "Offline (no internet)";
        btn.setAttribute("aria-label", "Sync offline vault");
    } else if (state.trustedDevice) {
        btn.title = "Sync offline vault";
        btn.setAttribute("aria-label", "Sync offline vault");
    } else {
        btn.title = "Sync offline vault (trust this device)";
        btn.setAttribute("aria-label", "Sync offline vault");
    }
}

async function onSyncOffline() {
    if (syncingOffline || connecting || startupAutoConnectInFlight || syncPromptOpen) return;

    // Offline mode: reuse the fail-closed Connect & Sync Google reconnect flow.
    if (state.mode === "offline") {
        await onConnectAndSync();
        return;
    }

    if (!isLocalVaultSupported()) {
        await showAlert(
            "Offline vault storage is not supported in this browser.",
            "Offline Sync"
        );
        return;
    }

    const gen = ++syncOfflineGen;
    const wasTrusted = Boolean(state.trustedDevice);

    // Online & untrusted device: confirm trusting this browser before caching encrypted vault locally.
    if (!wasTrusted) {
        syncPromptOpen = true;
        let confirmed = false;
        try {
            confirmed = await showConfirm(
                "Trust this device and sync your encrypted offline vault now? Your encrypted notes will be stored locally in this browser for offline access.",
                "Sync Offline Vault"
            );
        } finally {
            syncPromptOpen = false;
        }
        if (!confirmed || gen !== syncOfflineGen || state.mode !== "online" || !filePassword()) {
            return;
        }
    }

    syncingOffline = true;
    updateSyncOfflineButton();

    try {
        let acctKey;
        try {
            acctKey = await resolveAccountKeyForEmail(state.userEmail);
        } catch (dbErr) {
            if (dbErr && typeof dbErr === "object" && !dbErr.syncStep) {
                dbErr.syncStep = "openDb";
            }
            throw dbErr;
        }

        if (gen !== syncOfflineGen || !filePassword()) return;

        let syncResult = null;
        let entriesList = null;
        let syncedSettings = state.settingsJson || DEFAULT_SETTINGS;
        let settingsUpdated = false;

        await withStatus("Syncing offline vault...", async () => {
            const fp = filePassword();
            if (!fp || !state.folders || !state.folders.config || !state.folders.entries) {
                throw new Error("Session is not ready for offline sync");
            }
            let configCipher;
            let settingsCipher;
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
                        const parsed = JSON.parse(decryptData(dlSettingsCipher, fp));
                        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
                            syncedSettings = parsed;
                            state.settingsJson = parsed;
                            state.settingsCipher = dlSettingsCipher;
                            settingsUpdated = true;
                        }
                    } catch (_) {}
                }
            } catch (listErr) {
                if (listErr && typeof listErr === "object" && !listErr.syncStep) {
                    listErr.syncStep = "listEntries";
                }
                throw listErr;
            }

            if (gen !== syncOfflineGen || !filePassword()) return;

            syncResult = await syncVaultFromDrive({
                accountKey: acctKey,
                filePassword: fp,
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
                    if (gen === syncOfflineGen && total > 0) {
                        showStatus(`Syncing offline vault (${done}/${total})...`);
                    }
                },
                totpEnabled: Boolean(syncedSettings && syncedSettings.totp && syncedSettings.totp.enabled),
            });
        });

        if (gen !== syncOfflineGen || !filePassword() || !syncResult) return;

        await setActiveAccountKey(acctKey);
        state.activeAccountKey = acctKey;
        state.trustedDevice = true;
        state.lastSyncAt = Date.now();
        state.offlineOutboxEnabled = Boolean(state.settingsJson && state.settingsJson.offline_edit_outbox);
        state.pendingOutboxCount = await countOfflineOutboxOps(acctKey).catch(() => 0);

        if (syncResult.deviceId) {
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

        if (gen !== syncOfflineGen || !document.getElementById("file-select")) return;

        if (settingsUpdated) {
            applyTheme();
            applyNoteFontSize();
        }

        // Keep main screen note list fresh with Drive without disturbing unsaved edits.
        if (Array.isArray(entriesList)) {
            entries = entriesList.map((f) => ({
                id: f.id,
                name: f.name,
                meta: f.appProperties || null,
            }));
            sortEntries();
            const matchedCurrent = current ? entries.find((e) => e.id === current.id) : null;
            if (matchedCurrent && !editMode) {
                current.name = matchedCurrent.name;
            }
            const keepName = matchedCurrent
                ? matchedCurrent.name
                : (current && editMode && dirty ? shownSelection : "");
            rebuildSelect(keepName);
        }
        updateOfflineBar();
        updateButtons();

        if (syncResult.partialFailures > 0) {
            await showAlert(
                formatPartialSyncWarning(syncResult),
                "Offline sync partially complete"
            );
        } else {
            const count = typeof syncResult.syncedCount === "number" ? syncResult.syncedCount : 0;
            const noteWord = count === 1 ? "note" : "notes";
            const msg = `Offline vault synced (${count} ${noteWord})`;
            announceSr(msg);
            await flashStatus(msg, 1300);
        }
    } catch (e) {
        if (gen !== syncOfflineGen || !document.getElementById("btn-sync-offline")) return;
        console.error("Offline vault sync failed", e);
        const reason = formatSafeSyncError(e);
        await showAlert(
            `Could not sync offline cache right now (${reason}). Please try again.`,
            "Offline sync failed"
        );
    } finally {
        if (gen === syncOfflineGen) {
            syncingOffline = false;
            updateSyncOfflineButton();
        }
    }
}

// --- helpers -----------------------------------------------------------------
function readFileAsDataURL(file) {
    return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(reader.result);
        reader.onerror = reject;
        reader.readAsDataURL(file);
    });
}

function escapeHtml(str) {
    const div = document.createElement("div");
    div.textContent = str == null ? "" : String(str);
    return div.innerHTML;
}

function formatBytes(bytes) {
    if (typeof bytes !== "number" || !Number.isFinite(bytes) || bytes < 0) return "—";
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatDateTime(value) {
    if (!value) return "—";
    try {
        const d = new Date(value);
        if (Number.isNaN(d.getTime())) return String(value);
        return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
    } catch (_) {
        return String(value);
    }
}

function updateButtons() {
    updateSyncOfflineButton();
    const isOffline = state.mode === "offline";
    const offlineWritable = canOfflineWrite();
    const isDummy = !current;
    const isMedia = Boolean(current && isMediaType(current.meta));
    const showRichTools = !isDummy && !isMedia && !(isOffline && current.cached === false);

    const findBtn = document.getElementById("btn-note-find");
    const copyLinesBtn = document.getElementById("btn-copy-lines");
    const infoBtn = document.getElementById("btn-note-info");
    const tocBtn = document.getElementById("btn-note-toc");
    if (findBtn) findBtn.hidden = !showRichTools;
    if (copyLinesBtn) copyLinesBtn.hidden = !showRichTools || editMode;
    if (infoBtn) infoBtn.hidden = !showRichTools;
    updateSplitViewButtonVisibility();
    if (tocBtn) {
        const showToc = showRichTools && !quickCopyOpen && currentHeadings.length >= 2;
        tocBtn.hidden = !showToc;
        if (!showToc) hideTocPopover();
    }
    updateIdFrontBackButton();

    const tbNew = document.getElementById("tb-new");
    const tbUpload = document.getElementById("tb-upload");
    const tbNewSensitive = document.getElementById("tb-new-sensitive");
    const tbUploadSensitive = document.getElementById("tb-upload-sensitive");
    const tbRefresh = document.getElementById("tb-refresh");
    const tbDownload = document.getElementById("tb-download");
    const tbSave = document.getElementById("tb-save");
    const tbRename = document.getElementById("tb-rename");
    const tbDelete = document.getElementById("tb-delete");

    if (!tbRefresh) return;

    if (isOffline) {
        tbNew.disabled = !offlineWritable;
        tbNewSensitive.disabled = !offlineWritable;
        tbUpload.disabled = true;
        tbUploadSensitive.disabled = true;
        tbRename.disabled = true;
        tbDelete.disabled = true;
        if (offlineWritable) {
            tbUpload.title = "Available online";
            tbUploadSensitive.title = "Available online";
            tbRename.title = "Available online";
            tbDelete.title = "Available online";
            tbSave.disabled = isDummy || isMedia || current.cached === false || !editMode;
        } else {
            tbSave.disabled = true;
        }
        tbRefresh.disabled = isDummy;
        tbDownload.disabled = isDummy || current.cached === false;
        return;
    }

    tbUpload.title = "Upload";
    tbUploadSensitive.title = "Upload a file as a SENSITIVE note (protected by an extra password of its own)";
    tbRename.title = "Rename the current note";
    tbDelete.title = "Delete the current note";

    tbNew.disabled = false;
    tbUpload.disabled = false;
    tbNewSensitive.disabled = false;
    tbUploadSensitive.disabled = false;
    tbRefresh.disabled = isDummy;
    tbDownload.disabled = isDummy;

    if (isDummy) {
        tbSave.disabled = true;
        tbRename.disabled = true;
        tbDelete.disabled = true;
    } else if (isMedia) {
        tbSave.disabled = true;
        tbRename.disabled = false;
        tbDelete.disabled = false;
    } else {
        tbSave.disabled = !editMode;
        tbRename.disabled = !editMode;
        tbDelete.disabled = !editMode;
    }
}

// --- session timer suspension (file pickers & mobile image popup) ------------
function createScopedSuspension(maxMs = 120_000, focusedFallbackMs = 1500) {
    let released = false;
    let focusDelayTimer = null;
    let focusedCheckTimer = null;
    let maxCapTimer = null;

    const release = () => {
        if (released) return;
        released = true;
        activeTimerSuspensions.delete(release);
        if (focusDelayTimer) { clearTimeout(focusDelayTimer); focusDelayTimer = null; }
        if (focusedCheckTimer) { clearTimeout(focusedCheckTimer); focusedCheckTimer = null; }
        if (maxCapTimer) { clearTimeout(maxCapTimer); maxCapTimer = null; }
        window.removeEventListener("focus", onFocusReturn);
        document.removeEventListener("visibilitychange", onVisReturn);
        resumeSessionTimer();
    };

    const onFocusReturn = () => {
        if (focusDelayTimer) clearTimeout(focusDelayTimer);
        focusDelayTimer = setTimeout(release, 400);
    };
    const onVisReturn = () => {
        if (document.visibilityState === "visible") {
            if (focusDelayTimer) clearTimeout(focusDelayTimer);
            focusDelayTimer = setTimeout(release, 400);
        }
    };

    activeTimerSuspensions.add(release);
    suspendSessionTimer();
    window.addEventListener("focus", onFocusReturn);
    document.addEventListener("visibilitychange", onVisReturn);
    if (focusedFallbackMs > 0) {
        focusedCheckTimer = setTimeout(() => {
            if (document.visibilityState === "visible" && (!document.hasFocus || document.hasFocus())) {
                release();
            }
        }, focusedFallbackMs);
    }
    if (maxMs > 0) {
        maxCapTimer = setTimeout(release, maxMs);
    }
    return release;
}

function openFilePickerWithSuspend(input) {
    if (!input) return;
    if (activePickerRelease) activePickerRelease();

    let released = false;
    let focusFallbackTimer = null;
    let safetyCheckTimer = null;

    const release = () => {
        if (released) return;
        released = true;
        if (activePickerRelease === release) activePickerRelease = null;
        activeTimerSuspensions.delete(release);
        if (focusFallbackTimer) { clearTimeout(focusFallbackTimer); focusFallbackTimer = null; }
        if (safetyCheckTimer) { clearTimeout(safetyCheckTimer); safetyCheckTimer = null; }
        input.removeEventListener("change", onDone);
        input.removeEventListener("cancel", onDone);
        window.removeEventListener("focus", onWindowFocus);
        resumeSessionTimer();
    };

    const onDone = () => release();
    const onWindowFocus = () => {
        if (focusFallbackTimer) clearTimeout(focusFallbackTimer);
        focusFallbackTimer = setTimeout(release, 500);
    };

    activePickerRelease = release;
    activeTimerSuspensions.add(release);
    suspendSessionTimer();
    input.addEventListener("change", onDone, { once: true });
    input.addEventListener("cancel", onDone, { once: true });
    window.addEventListener("focus", onWindowFocus);
    // If click() never blurred the page (e.g. blocked or stubbed), release cleanly
    // so suspendCount never leaks stuck > 0.
    safetyCheckTimer = setTimeout(() => {
        if (document.visibilityState === "visible" && (!document.hasFocus || document.hasFocus())) {
            release();
        }
    }, 1500);

    try {
        input.click();
    } catch (err) {
        release();
        throw err;
    }
}

function releaseAllTimerSuspensions() {
    if (activePickerRelease) activePickerRelease();
    for (const rel of Array.from(activeTimerSuspensions)) {
        try { rel(); } catch (_) {}
    }
    activeTimerSuspensions.clear();
}

// --- sensitive-note auto-re-lock & QR transfer auto-close on background ------
function onVisibilityChange() {
    if (document.visibilityState === "hidden" || document.hidden) {
        // Best-effort encrypted crash-recovery draft flush for dirty normal text notes (skips Sensitive Notes).
        flushPendingDraftNow();
        // Never let a sensitive QR transfer modal, char grid, ID viewer, or PDF canvas linger while tab is backgrounded.
        closeQrTransferModal();
        closeCharGridModal();
        if (activeIdViewerHandle) {
            try { activeIdViewerHandle.close(); } catch (_) {}
            activeIdViewerHandle = null;
        }
        if (activePdfViewerHandle && !isSessionSuspended()) {
            pausePdfViewerForPrivacy();
        }
        if (current && current.sensitive && !isSessionSuspended()) {
            sensitiveHiddenAt = Date.now();
        }
        return;
    }
    if (document.visibilityState === "visible" && sensitiveHiddenAt !== null) {
        const hiddenAt = sensitiveHiddenAt;
        sensitiveHiddenAt = null;
        const relockSec = typeof state.settingsJson?.sensitive_relock_seconds === "number"
            ? state.settingsJson.sensitive_relock_seconds
            : DEFAULT_SENSITIVE_RELOCK_SECONDS;
        if (relockSec > 0 && current && current.sensitive && (Date.now() - hiddenAt) >= relockSec * 1000) {
            relockSensitiveNote();
        }
    }
    if (!document.hidden && autoSyncController) {
        autoSyncController.onForegroundReturn({
            pendingOutboxCount: state.pendingOutboxCount,
            lastSyncAt: state.lastSyncAt,
        });
    }
}

function onMainWindowBlur() {
    closeCharGridModal();
    if (activeIdViewerHandle) {
        const guarded = typeof activeIdViewerHandle.isBlurGuarded === "function" && activeIdViewerHandle.isBlurGuarded();
        if (!guarded) {
            try { activeIdViewerHandle.close(); } catch (_) {}
            activeIdViewerHandle = null;
        }
    }
    if (activePdfViewerHandle && !isSessionSuspended()) {
        pausePdfViewerForPrivacy();
    }
    if (state.settingsJson?.blur_on_window_blur === true && !isSessionSuspended()) {
        closeQrTransferModal();
    }
}

function relockSensitiveNote() {
    if (current) current.notePassword = null;
    closeQrTransferModal();
    closeCharGridModal();
    closeRotatePasswordModal();
    closeSaveTemplateModal();
    closeLoginConvertModal();
    closeSplitPane();
    if (activeAuthHubCleanup) {
        try { activeAuthHubCleanup(); } catch (_) {}
        activeAuthHubCleanup = null;
    }
    void cleanupActiveMediaViewers({ clearPdfBytes: true });
    closeInNoteFind();
    closeQuickCopyMode();
    hideTocPopover();
    cancelDraftAutosave();
    hideDraftRecoveryBanner();
    hideRemoteEditConflictBanner();
    clearSecretRevealTimers();
    clearAllTotpIntervals();
    clearLuhnWarning();
    const editor = document.getElementById("editor");
    const viewer = document.getElementById("media-viewer");
    const wrap = document.getElementById("editor-wrap");
    if (editor) editor.innerHTML = "";
    if (viewer) {
        viewer.classList.remove("is-pdf-viewer");
        viewer.innerHTML = "";
        viewer.hidden = true;
    }
    if (wrap) wrap.hidden = false;
    current = null;
    state.currentNoteId = null;
    savedContentHash = null;
    savedContentHtml = null;
    dirty = false;
    disarmUnsavedGuards();
    setEditMode(false);
    const sel = document.getElementById("file-select");
    if (sel) sel.value = "";
    shownSelection = "";
    renderSidebar();
    updateButtons();
    flashStatus("Sensitive note locked");
}

// --- in-note Find bar (Ctrl+F) -----------------------------------------------
function openInNoteFind() {
    if (!current || isMediaType(current.meta)) return;
    const bar = document.getElementById("in-note-find");
    const input = document.getElementById("find-input");
    if (!bar || !input) return;
    if (quickCopyOpen) closeQuickCopyMode();
    bar.hidden = false;
    input.focus();
    input.select();
    if (input.value) runInNoteFind();
}

function closeInNoteFind() {
    clearFindHighlights();
    const bar = document.getElementById("in-note-find");
    const countEl = document.getElementById("find-count");
    if (bar) bar.hidden = true;
    if (countEl) countEl.textContent = "";
}

function clearFindHighlights(root = document.getElementById("editor")) {
    findMatches = [];
    findIndex = -1;
    if (!root) return;
    const marks = root.querySelectorAll("mark.find-hit");
    if (!marks.length) return;
    marks.forEach((mark) => {
        const parent = mark.parentNode;
        if (!parent) return;
        while (mark.firstChild) {
            parent.insertBefore(mark.firstChild, mark);
        }
        parent.removeChild(mark);
    });
    root.normalize();
}

function runInNoteFind() {
    const editor = document.getElementById("editor");
    const input = document.getElementById("find-input");
    const countEl = document.getElementById("find-count");
    if (!editor || !input) return;
    clearFindHighlights(editor);
    const query = input.value;
    if (!query) {
        if (countEl) countEl.textContent = "";
        return;
    }
    const qLower = query.toLowerCase();
    const qLen = query.length;
    const textNodes = [];
    const walker = document.createTreeWalker(editor, NodeFilter.SHOW_TEXT, {
        acceptNode(node) {
            if (!node.nodeValue) return NodeFilter.FILTER_REJECT;
            const parent = node.parentElement;
            if (parent && parent.closest(".embed-del, .secret-copy-btn, .note-totp-chip")) {
                return NodeFilter.FILTER_REJECT;
            }
            return NodeFilter.FILTER_ACCEPT;
        },
    });
    let tn;
    while ((tn = walker.nextNode())) {
        if (tn.nodeValue.toLowerCase().includes(qLower)) textNodes.push(tn);
    }

    for (const node of textNodes) {
        const text = node.nodeValue;
        const lower = text.toLowerCase();
        const frag = document.createDocumentFragment();
        let pos = 0;
        let idx = lower.indexOf(qLower, pos);
        while (idx !== -1) {
            if (idx > pos) frag.appendChild(document.createTextNode(text.slice(pos, idx)));
            const mark = document.createElement("mark");
            mark.className = "find-hit";
            mark.textContent = text.slice(idx, idx + qLen);
            frag.appendChild(mark);
            findMatches.push(mark);
            pos = idx + qLen;
            idx = lower.indexOf(qLower, pos);
        }
        if (pos < text.length) frag.appendChild(document.createTextNode(text.slice(pos)));
        if (node.parentNode) node.parentNode.replaceChild(frag, node);
    }

    if (findMatches.length === 0) {
        if (countEl) countEl.textContent = "0 / 0";
        findIndex = -1;
        return;
    }
    setActiveFindMatch(0);
}

function setActiveFindMatch(idx) {
    if (!findMatches.length) return;
    findIndex = ((idx % findMatches.length) + findMatches.length) % findMatches.length;
    findMatches.forEach((m, i) => m.classList.toggle("find-hit-active", i === findIndex));
    const countEl = document.getElementById("find-count");
    if (countEl) countEl.textContent = `${findIndex + 1} / ${findMatches.length}`;
    const active = findMatches[findIndex];
    if (active && active.scrollIntoView) {
        active.scrollIntoView({ block: "nearest" });
    }
}

// --- one-tap mobile Quick-Copy mode (#quick-copy-view) -----------------------
function toggleQuickCopyMode() {
    if (quickCopyOpen) closeQuickCopyMode();
    else openQuickCopyMode();
}

function closeQuickCopyMode() {
    closeCharGridModal();
    clearQuickCopyTotpIntervals();
    quickCopyRowCopyHandlers = [];
    quickCopyRelay = null;
    activeRelayNextStep = null;
    const editor = document.getElementById("editor");
    const qcv = document.getElementById("quick-copy-view");
    const btn = document.getElementById("btn-copy-lines");
    quickCopyOpen = false;
    if (qcv) {
        qcv.classList.remove("has-login-relay");
        qcv.innerHTML = "";
        qcv.hidden = true;
    }
    if (editor) editor.hidden = false;
    if (btn) {
        btn.classList.remove("is-active");
        btn.setAttribute("aria-pressed", "false");
    }
    refreshNoteToc();
    updateIdFrontBackButton();
    updateChecklistProgressBar();
}

function closeCharGridModal() {
    if (!activeCharGridClose) return;
    const fn = activeCharGridClose;
    activeCharGridClose = null;
    try { fn(); } catch (_) {}
}

function openCharGridModal({ secret = "", getSecret = null, label = "" } = {}) {
    closeCharGridModal();

    const DURATION_MS = 10_000;
    let closed = false;
    let secretValue = typeof secret === "string" ? secret : "";
    let tickInterval = null;
    let closeTimeout = null;

    const dialog = document.createElement("dialog");
    dialog.id = "char-grid-modal";
    dialog.className = "modal-dialog char-grid-dialog";
    dialog.setAttribute("aria-labelledby", "char-grid-title");

    const card = document.createElement("div");
    card.className = "native-modal-card char-grid-card";

    const header = document.createElement("div");
    header.className = "char-grid-header";

    const titleEl = document.createElement("h1");
    titleEl.id = "char-grid-title";
    titleEl.className = "modal-title";
    titleEl.textContent = label && !state.shoulderSurfing
        ? `Character Grid \u2014 ${label}`
        : "Character Grid";

    const countdownEl = document.createElement("span");
    countdownEl.id = "char-grid-countdown";
    countdownEl.className = "char-grid-countdown";
    countdownEl.setAttribute("aria-live", "polite");
    countdownEl.textContent = "10s";
    countdownEl.hidden = true;

    header.append(titleEl, countdownEl);

    const progressTrack = document.createElement("div");
    progressTrack.className = "char-grid-progress";
    progressTrack.hidden = true;
    const progressFill = document.createElement("div");
    progressFill.className = "char-grid-progress-fill";
    progressFill.style.width = "100%";
    progressTrack.appendChild(progressFill);

    const bodyArea = document.createElement("div");
    bodyArea.className = "char-grid-body";

    const gridContainer = document.createElement("div");
    gridContainer.className = "char-grid-cells";
    gridContainer.setAttribute("role", "list");
    gridContainer.setAttribute("aria-label", "Numbered characters");

    const actions = document.createElement("div");
    actions.className = "modal-actions";

    const closeBtn = document.createElement("button");
    closeBtn.id = "btn-char-grid-close";
    closeBtn.type = "button";
    closeBtn.className = "btn btn-tonal";
    closeBtn.textContent = state.shoulderSurfing ? "Cancel" : "Close";
    actions.appendChild(closeBtn);

    card.append(header, progressTrack, bodyArea, actions);
    dialog.appendChild(card);

    const onVisibility = () => {
        if (document.hidden || document.visibilityState === "hidden") {
            closeAndScrub();
        }
    };
    const onBlur = () => {
        closeAndScrub();
    };
    const onCancel = (e) => {
        if (e && typeof e.preventDefault === "function") e.preventDefault();
        closeAndScrub();
    };
    const onClose = () => {
        closeAndScrub();
    };

    function closeAndScrub() {
        if (closed) return;
        closed = true;
        if (tickInterval !== null) {
            clearInterval(tickInterval);
            tickInterval = null;
        }
        if (closeTimeout !== null) {
            clearTimeout(closeTimeout);
            closeTimeout = null;
        }
        document.removeEventListener("visibilitychange", onVisibility);
        window.removeEventListener("blur", onBlur);
        dialog.removeEventListener("cancel", onCancel);
        dialog.removeEventListener("close", onClose);

        secretValue = "";
        gridContainer.replaceChildren();
        bodyArea.replaceChildren();
        dialog.returnValue = "";
        if (dialog.open && typeof dialog.close === "function") {
            try { dialog.close(); } catch (_) {}
        }
        dialog.remove();
        if (activeCharGridClose === closeAndScrub) activeCharGridClose = null;
    }

    async function revealGridAndStartTimer() {
        if (closed) return;
        let resolved = secretValue;
        if (typeof getSecret === "function") {
            try {
                resolved = await getSecret();
            } catch (_) {
                resolved = "";
            }
        }
        if (closed) return;
        secretValue = typeof resolved === "string" ? resolved : "";
        const cells = buildCharacterGrid(secretValue);
        if (cells.length === 0) {
            closeAndScrub();
            return;
        }

        bodyArea.replaceChildren();
        gridContainer.replaceChildren();

        for (const item of cells) {
            const cell = document.createElement("div");
            cell.className = `char-grid-cell kind-${item.kind}`;
            cell.setAttribute("role", "listitem");
            cell.setAttribute("aria-label", item.ariaLabel);

            const posSpan = document.createElement("span");
            posSpan.className = "char-grid-pos";
            posSpan.textContent = String(item.index);

            const valSpan = document.createElement("span");
            valSpan.className = "char-grid-val";
            valSpan.textContent = item.char === " " ? "\u2423" : item.char;

            cell.append(posSpan, valSpan);
            gridContainer.appendChild(cell);
        }

        const legend = document.createElement("p");
        legend.className = "muted small char-grid-hint";
        legend.textContent = `${cells.length} character${cells.length === 1 ? "" : "s"} \u00b7 Auto-closes in 10s, on tab switch, or on window blur.`;

        bodyArea.append(gridContainer, legend);
        countdownEl.hidden = false;
        countdownEl.textContent = "10s";
        progressTrack.hidden = false;
        progressFill.style.width = "100%";
        closeBtn.textContent = "Close";

        const expiresAt = Date.now() + DURATION_MS;
        tickInterval = setInterval(() => {
            if (closed) return;
            const remaining = Math.max(0, expiresAt - Date.now());
            const secs = Math.ceil(remaining / 1000);
            countdownEl.textContent = `${secs}s`;
            progressFill.style.width = `${Math.max(0, (remaining / DURATION_MS) * 100).toFixed(1)}%`;
            if (remaining <= 0) {
                closeAndScrub();
            }
        }, 100);
        closeTimeout = setTimeout(() => {
            closeAndScrub();
        }, DURATION_MS);
    }

    if (state.shoulderSurfing) {
        const warnMsg = document.createElement("p");
        warnMsg.className = "char-grid-confirm-msg";
        warnMsg.textContent = "Shoulder-Surfing Mode is ON. Reveal numbered character grid for 10 seconds?";

        const confirmBtn = document.createElement("button");
        confirmBtn.id = "btn-char-grid-confirm";
        confirmBtn.type = "button";
        confirmBtn.className = "btn btn-primary";
        confirmBtn.textContent = "Reveal for 10s";
        confirmBtn.setAttribute("autofocus", "");
        confirmBtn.addEventListener("click", () => {
            confirmBtn.disabled = true;
            confirmBtn.remove();
            void revealGridAndStartTimer();
        });

        bodyArea.appendChild(warnMsg);
        actions.appendChild(confirmBtn);
    } else {
        closeBtn.setAttribute("autofocus", "");
    }

    closeBtn.addEventListener("click", closeAndScrub);
    dialog.addEventListener("cancel", onCancel);
    dialog.addEventListener("close", onClose);
    document.addEventListener("visibilitychange", onVisibility);
    window.addEventListener("blur", onBlur);

    activeCharGridClose = closeAndScrub;
    document.body.appendChild(dialog);
    if (typeof dialog.showModal === "function") {
        dialog.showModal();
    } else {
        dialog.setAttribute("open", "");
    }

    if (!state.shoulderSurfing) {
        void revealGridAndStartTimer();
    }
}

function buildQuickCopyGridButton({ secret = "", getSecret = null, rowLabel = "" } = {}) {
    const gridBtn = document.createElement("button");
    gridBtn.type = "button";
    gridBtn.className = "btn btn-tonal btn-sm quick-copy-grid-btn";
    gridBtn.textContent = "#123";
    gridBtn.title = "Show numbered character grid (10s)";
    gridBtn.setAttribute("aria-label", "Show numbered character grid");
    gridBtn.addEventListener("click", () => {
        openCharGridModal({ secret, getSecret, label: rowLabel });
    });
    return gridBtn;
}

function buildQuickCopyActionLink(action) {
    const safeHref = parseSafeUrl(action && action.href);
    if (!safeHref) return null;
    const a = document.createElement("a");
    a.className = "btn btn-tonal btn-sm quick-copy-action-btn";
    a.href = safeHref;
    a.dataset.actionType = action.type;
    if (action.type === "open" || action.type === "maps") {
        a.target = "_blank";
        a.rel = "noopener noreferrer";
    }
    switch (action.type) {
        case "open": a.textContent = "↗ Open"; a.title = `Open ${safeHref}`; break;
        case "mail": a.textContent = "✉️ Mail"; a.title = `Email ${safeHref.replace(/^mailto:/i, "")}`; break;
        case "call": a.textContent = "📞 Call"; a.title = `Call ${safeHref.replace(/^tel:/i, "")}`; break;
        case "upi": a.textContent = "₹ UPI"; a.title = action.vpa ? `Pay via UPI (${action.vpa})` : "Open UPI payment"; break;
        case "maps": a.textContent = "📍 Maps"; a.title = "Open in Google Maps"; break;
        default: return null;
    }
    return a;
}

function buildQuickCopyQrButton(payload, rowLabel) {
    const qrBtn = document.createElement("button");
    qrBtn.type = "button";
    qrBtn.className = "btn btn-tonal btn-sm quick-copy-qr-btn";
    qrBtn.textContent = "QR";
    qrBtn.title = "Show QR code for phone scan";
    qrBtn.setAttribute("aria-label", rowLabel ? `Show QR code for ${rowLabel}` : "Show QR code");
    qrBtn.addEventListener("click", () => {
        const byteLen = utf8Encoder.encode(payload).byteLength;
        if (byteLen > MAX_QR_UTF8_BYTES) {
            showAlert(
                `This value is ${byteLen} bytes, which exceeds the ${MAX_QR_UTF8_BYTES}-byte QR transfer limit.`,
                "QR code too large"
            );
            return;
        }
        openQrTransferModal({
            payload,
            title: rowLabel ? `QR Transfer — ${rowLabel}` : "QR Transfer",
            subtitle: "Scan with your other device. Automatically closes if you switch tabs or lock.",
            ariaLabel: rowLabel ? `QR code for ${rowLabel}` : "QR transfer code",
        });
    });
    return qrBtn;
}

function openQuickCopyMode() {
    if (editMode || !current || isMediaType(current.meta)) return;
    const editor = document.getElementById("editor");
    const qcv = document.getElementById("quick-copy-view");
    const btn = document.getElementById("btn-copy-lines");
    if (!editor || !qcv) return;

    if (activeIdViewerHandle) {
        try { activeIdViewerHandle.close(); } catch (_) {}
        activeIdViewerHandle = null;
    }
    closeCharGridModal();
    closeInNoteFind();
    hideTocPopover();
    clearQuickCopyTotpIntervals();
    quickCopyRowCopyHandlers = [];
    activeRelayNextStep = null;

    const lines = extractQuickCopyLines(editor);
    quickCopyRelay = buildLoginRelaySequence(lines);
    qcv.classList.remove("has-login-relay");
    qcv.innerHTML = "";
    const checklistBar = document.getElementById("checklist-progress-bar");
    if (checklistBar) checklistBar.hidden = true;

    let relayBar = null;
    let relayNextBtn = null;
    const hideLoginRelay = () => {
        activeRelayNextStep = null;
        if (relayBar) relayBar.hidden = true;
        qcv.classList.remove("has-login-relay");
    };
    const updateLoginRelayAfterCopy = (copiedRowIdx) => {
        if (!relayBar || !relayNextBtn || !quickCopyRelay) return;
        const next = quickCopyRelay.getNextAfter(copiedRowIdx);
        if (!next) {
            hideLoginRelay();
            return;
        }
        activeRelayNextStep = next;
        const role = next.role || next.kind;
        relayNextBtn.textContent = role === "totp" ? "Next: Copy 2FA Code" : "Next: Copy Password";
        relayBar.hidden = false;
        qcv.classList.add("has-login-relay");
    };

    if (lines.length === 0) {
        const empty = document.createElement("div");
        empty.className = "quick-copy-empty";
        empty.textContent = "No copyable text lines in this note.";
        qcv.appendChild(empty);
    } else {
        const shoulder = Boolean(state.shoulderSurfing);
        // Smart Combo Bar #1: Login Combo (URL + Password -> Copy Password & Open Site)
        const loginCombo = detectLoginCombo(lines);
        if (loginCombo) {
            const comboBar = document.createElement("div");
            comboBar.className = "quick-copy-combo";

            const comboInfo = document.createElement("div");
            comboInfo.className = "quick-copy-combo-info";
            let host = loginCombo.url;
            try { host = new URL(loginCombo.url).hostname || loginCombo.url; } catch (_) {}
            comboInfo.textContent = (!shoulder && loginCombo.username)
                ? `Login detected: ${host} (${loginCombo.username})`
                : `Login detected: ${shoulder ? "••••••" : host}`;

            const comboBtn = document.createElement("button");
            comboBtn.id = "btn-copy-open-site";
            comboBtn.type = "button";
            comboBtn.className = "btn btn-primary btn-sm";
            comboBtn.textContent = "🔑 Copy Password & Open Site";
            comboBtn.addEventListener("click", () => {
                // Open synchronously inside the click gesture to avoid popup blockers.
                const safeUrl = parseSafeUrl(loginCombo.url);
                if (safeUrl) window.open(safeUrl, "_blank", "noopener,noreferrer");
                const lbl = shoulder ? "Copied" : "Password copied";
                copySecretWithAutoClear(loginCombo.password, {
                    label: lbl,
                    seconds: 30,
                });
                announceSr(lbl);
            });

            comboBar.append(comboInfo, comboBtn);
            qcv.appendChild(comboBar);
        }

        // Smart Combo Bar #2: Guest Wi-Fi QR Banner
        const wifiBlock = detectWifiBlock(lines);
        if (wifiBlock) {
            const wifiBar = document.createElement("div");
            wifiBar.className = "quick-copy-combo quick-copy-wifi-combo";

            const wifiInfo = document.createElement("div");
            wifiInfo.className = "quick-copy-combo-info";
            wifiInfo.textContent = shoulder ? "Wi-Fi detected: ••••••" : `Wi-Fi detected: ${wifiBlock.ssid}`;

            const wifiBtn = document.createElement("button");
            wifiBtn.id = "btn-wifi-qr";
            wifiBtn.type = "button";
            wifiBtn.className = "btn btn-tonal btn-sm";
            wifiBtn.textContent = "📶 Show Wi-Fi QR";
            wifiBtn.addEventListener("click", () => {
                if (wifiBlock.tooLong) {
                    showAlert(
                        `Wi-Fi QR payload is ${wifiBlock.byteLength} bytes, exceeding the ${MAX_QR_UTF8_BYTES}-byte QR limit.`,
                        "QR code too large"
                    );
                    return;
                }
                openQrTransferModal({
                    payload: wifiBlock.payload,
                    title: shoulder ? "Wi-Fi QR" : `Wi-Fi QR — ${wifiBlock.ssid}`,
                    subtitle: shoulder
                        ? "Scan with a phone camera to join Wi-Fi."
                        : `Scan with a phone camera to join "${wifiBlock.ssid}" (${wifiBlock.security}).`,
                    ariaLabel: "Wi-Fi QR code",
                });
            });

            wifiBar.append(wifiInfo, wifiBtn);
            qcv.appendChild(wifiBar);
        }

        for (let idx = 0; idx < lines.length; idx++) {
            const item = lines[idx];
            const row = document.createElement("div");
            row.className = "quick-copy-row";
            row.dataset.rowIndex = String(idx);

            if (idx < 9) {
                const kbd = document.createElement("kbd");
                kbd.className = "qc-kbd-hint";
                kbd.setAttribute("aria-hidden", "true");
                kbd.textContent = String(idx + 1);
                row.appendChild(kbd);
            }

            const content = document.createElement("div");
            content.className = "quick-copy-content";

            const actions = document.createElement("div");
            actions.className = "quick-copy-actions";

            const rowValue = item.kind === "kv" ? item.value : item.fullText;
            const isMasked = shoulder || (item.kind === "kv" ? item.valueMasked : item.hasSecret);
            const totpSpec = parseTotpLine(item.fullText);

            if (totpSpec) {
                row.classList.add("is-totp-row");
                const keySpan = document.createElement("span");
                keySpan.className = "quick-copy-label";
                const totpTitle = item.kind === "kv"
                    ? item.label
                    : ([totpSpec.issuer, totpSpec.label].filter(Boolean).join(" · ") || "2FA Authenticator");
                keySpan.textContent = totpTitle;

                const totpValWrap = document.createElement("div");
                totpValWrap.className = "quick-copy-totp-wrap";
                const codeSpan = document.createElement("span");
                codeSpan.className = "quick-copy-value quick-copy-totp-code" + (shoulder ? " is-masked" : "");
                codeSpan.textContent = shoulder ? "••••••••" : "••••••";
                const cdSpan = document.createElement("span");
                cdSpan.className = "note-totp-countdown";
                cdSpan.textContent = `${totpSpec.period}s`;
                totpValWrap.append(codeSpan, cdSpan);
                content.append(keySpan, totpValWrap);

                const copyCodeBtn = document.createElement("button");
                copyCodeBtn.type = "button";
                copyCodeBtn.className = "btn btn-primary btn-sm quick-copy-btn";
                copyCodeBtn.textContent = "Copy";
                actions.appendChild(copyCodeBtn);

                const totpCopyLabel = shoulder ? "Copied" : `${totpTitle} code copied`;
                const totpHandle = bindLiveTotpWidget({
                    spec: totpSpec,
                    codeEl: codeSpan,
                    timerEl: cdSpan,
                    copyBtn: copyCodeBtn,
                    intervalSet: quickCopyTotpIntervals,
                    copyLabel: totpCopyLabel,
                    onAfterCopy: () => {
                        announceSr(totpCopyLabel);
                        updateLoginRelayAfterCopy(idx);
                    },
                });
                quickCopyRowCopyHandlers[idx] = () => {
                    if (totpHandle && typeof totpHandle.copyNow === "function") {
                        totpHandle.copyNow();
                    }
                };

                if (item.kind === "kv") {
                    const copyLineBtn = document.createElement("button");
                    copyLineBtn.type = "button";
                    copyLineBtn.className = "btn btn-tonal btn-sm quick-copy-line-btn";
                    copyLineBtn.textContent = "Line";
                    copyLineBtn.addEventListener("click", () => {
                        const lbl = shoulder ? "Copied" : "Line copied";
                        copySecretWithAutoClear(item.fullText, {
                            label: lbl,
                            seconds: 30,
                        });
                        announceSr(lbl);
                    });
                    actions.appendChild(copyLineBtn);
                }

                actions.appendChild(
                    buildQuickCopyGridButton({
                        getSecret: () => computeTotp(totpSpec.secret, {
                            timestampMs: Date.now(),
                            period: totpSpec.period,
                            digits: totpSpec.digits,
                            algorithm: totpSpec.algorithm,
                        }),
                        rowLabel: totpTitle,
                    })
                );
                actions.appendChild(buildQuickCopyQrButton(rowValue, totpTitle));
            } else if (item.kind === "kv") {
                const cardCandidate = detectCardCandidate(item.value, { label: item.label });
                const displayVal = shoulder
                    ? "••••••••"
                    : (item.valueMasked
                        ? item.valueDisplay
                        : (cardCandidate ? formatCardGroups(cardCandidate.rawDigits).formatted : item.valueDisplay));
                const copyPayload = cardCandidate ? cardCandidate.rawDigits : item.value;

                const keySpan = document.createElement("span");
                keySpan.className = "quick-copy-label";
                keySpan.textContent = item.label;

                const valSpan = document.createElement("span");
                valSpan.className = "quick-copy-value"
                    + (isMasked ? " is-masked" : "")
                    + (!isMasked && cardCandidate ? " is-card-value" : "");
                valSpan.textContent = displayVal;

                content.append(keySpan, valSpan);

                const doCopyRow = () => {
                    const lbl = shoulder ? "Copied" : `${item.label} copied`;
                    copySecretWithAutoClear(copyPayload, {
                        label: lbl,
                        seconds: 30,
                    });
                    announceSr(lbl);
                    updateLoginRelayAfterCopy(idx);
                };
                quickCopyRowCopyHandlers[idx] = doCopyRow;

                const copyValBtn = document.createElement("button");
                copyValBtn.type = "button";
                copyValBtn.className = "btn btn-primary btn-sm quick-copy-btn";
                copyValBtn.textContent = "Copy";
                copyValBtn.addEventListener("click", doCopyRow);

                const copyLineBtn = document.createElement("button");
                copyLineBtn.type = "button";
                copyLineBtn.className = "btn btn-tonal btn-sm quick-copy-line-btn";
                copyLineBtn.textContent = "Line";
                copyLineBtn.addEventListener("click", () => {
                    const lbl = shoulder ? "Copied" : "Line copied";
                    copySecretWithAutoClear(item.fullText, {
                        label: lbl,
                        seconds: 30,
                    });
                    announceSr(lbl);
                });

                actions.append(copyValBtn, copyLineBtn);

                if (!isMasked) {
                    const smartActions = extractLineActions(item.fullText, { label: item.label, value: item.value });
                    for (const act of smartActions) {
                        const linkEl = buildQuickCopyActionLink(act);
                        if (linkEl) actions.appendChild(linkEl);
                    }
                }
                if (copyPayload) {
                    actions.appendChild(buildQuickCopyGridButton({ secret: copyPayload, rowLabel: item.label }));
                }
                actions.appendChild(buildQuickCopyQrButton(copyPayload, item.label));
            } else {
                const cardCandidate = !isMasked ? detectCardCandidate(item.fullText) : null;
                const displayVal = shoulder
                    ? "••••••••"
                    : (cardCandidate
                        ? formatCardGroups(cardCandidate.rawDigits).formatted
                        : item.displayText);
                const copyPayload = cardCandidate ? cardCandidate.rawDigits : item.fullText;

                const txt = document.createElement("span");
                txt.className = "quick-copy-value"
                    + (isMasked ? " is-masked" : "")
                    + (!isMasked && cardCandidate ? " is-card-value" : "");
                txt.textContent = displayVal;
                content.appendChild(txt);

                const doCopyRow = () => {
                    const lbl = shoulder ? "Copied" : "Line copied";
                    copySecretWithAutoClear(copyPayload, {
                        label: lbl,
                        seconds: 30,
                    });
                    announceSr(lbl);
                    updateLoginRelayAfterCopy(idx);
                };
                quickCopyRowCopyHandlers[idx] = doCopyRow;

                const copyBtn = document.createElement("button");
                copyBtn.type = "button";
                copyBtn.className = "btn btn-primary btn-sm quick-copy-btn";
                copyBtn.textContent = "Copy";
                copyBtn.addEventListener("click", doCopyRow);
                actions.appendChild(copyBtn);

                if (!isMasked) {
                    const smartActions = extractLineActions(item.fullText);
                    for (const act of smartActions) {
                        const linkEl = buildQuickCopyActionLink(act);
                        if (linkEl) actions.appendChild(linkEl);
                    }
                }
                if (copyPayload) {
                    actions.appendChild(buildQuickCopyGridButton({ secret: copyPayload, rowLabel: "" }));
                }
                actions.appendChild(buildQuickCopyQrButton(copyPayload, ""));
            }

            row.append(content, actions);
            qcv.appendChild(row);
        }

        // 2-Step Mobile Login Relay sticky thumb bar (#24)
        relayBar = document.createElement("div");
        relayBar.id = "qc-login-relay";
        relayBar.className = "qc-login-relay";
        relayBar.hidden = true;

        relayNextBtn = document.createElement("button");
        relayNextBtn.id = "btn-qc-relay-next";
        relayNextBtn.type = "button";
        relayNextBtn.className = "btn btn-primary btn-sm";
        relayNextBtn.textContent = "Next: Copy Password";
        relayNextBtn.addEventListener("click", () => {
            const step = activeRelayNextStep;
            if (!step) {
                hideLoginRelay();
                return;
            }
            const handler = quickCopyRowCopyHandlers[step.rowIndex];
            if (typeof handler === "function") {
                handler();
            } else {
                hideLoginRelay();
            }
        });

        const relayDismissBtn = document.createElement("button");
        relayDismissBtn.id = "btn-qc-relay-dismiss";
        relayDismissBtn.type = "button";
        relayDismissBtn.className = "btn btn-secondary btn-sm";
        relayDismissBtn.setAttribute("aria-label", "Dismiss login relay");
        relayDismissBtn.textContent = "✕";
        relayDismissBtn.addEventListener("click", hideLoginRelay);

        relayBar.append(relayNextBtn, relayDismissBtn);
        qcv.appendChild(relayBar);
    }

    quickCopyOpen = true;
    editor.hidden = true;
    qcv.hidden = false;
    const tocBtn = document.getElementById("btn-note-toc");
    if (tocBtn) tocBtn.hidden = true;
    updateIdFrontBackButton();
    if (btn) {
        btn.classList.add("is-active");
        btn.setAttribute("aria-pressed", "true");
    }
}

const BLOCK_TAGS = new Set([
    "div", "p", "li", "h1", "h2", "h3", "h4", "h5", "h6",
    "blockquote", "pre", "tr", "hr",
]);

function extractQuickCopyLines(editor) {
    const rawLines = [];
    let curSegs = [];

    const flushLine = () => {
        if (curSegs.length > 0) {
            rawLines.push(curSegs);
            curSegs = [];
        }
    };

    const walk = (node, inSecret) => {
        if (!node) return;
        if (node.nodeType === Node.TEXT_NODE) {
            const val = node.nodeValue || "";
            if (!val) return;
            const parts = val.split(/\r?\n/);
            for (let i = 0; i < parts.length; i++) {
                if (i > 0) flushLine();
                if (parts[i]) curSegs.push({ text: parts[i], masked: inSecret });
            }
            return;
        }
        if (node.nodeType !== Node.ELEMENT_NODE) return;
        const el = node;
        // Runtime smart decorations (links, wiki-links, live TOTP chips) emit their
        // exact lossless raw source text so Quick-Copy & Luhn scanning stay faithful.
        if (el.dataset && el.dataset.smartRuntime === "1") {
            const raw = el.getAttribute("data-raw") || "";
            if (raw) curSegs.push({ text: raw, masked: inSecret });
            return;
        }
        const tag = el.tagName.toLowerCase();
        if (
            tag === "button" || tag === "img" || tag === "audio" || tag === "input" ||
            el.classList.contains("embed-del") || el.classList.contains("secret-copy-btn") ||
            el.classList.contains("voice-memo-caption")
        ) {
            return;
        }
        if (tag === "br") {
            flushLine();
            return;
        }
        const nextSecret = inSecret || el.classList.contains("secret-mask");
        if (BLOCK_TAGS.has(tag)) {
            flushLine();
            for (const child of el.childNodes) walk(child, nextSecret);
            flushLine();
            return;
        }
        if (tag === "td" || tag === "th") {
            if (curSegs.length > 0) curSegs.push({ text: " ", masked: false });
            for (const child of el.childNodes) walk(child, nextSecret);
            return;
        }
        for (const child of el.childNodes) walk(child, nextSecret);
    };

    for (const child of editor.childNodes) walk(child, false);
    flushLine();

    const out = [];
    for (const segs of rawLines) {
        const chars = [];
        const flags = [];
        for (const seg of segs) {
            const norm = seg.text.replace(/\u00a0/g, " ");
            for (let i = 0; i < norm.length; i++) {
                chars.push(norm[i]);
                flags.push(Boolean(seg.masked));
            }
        }
        let start = 0;
        let end = chars.length;
        while (start < end && /\s/.test(chars[start])) start++;
        while (end > start && /\s/.test(chars[end - 1])) end--;
        if (start >= end) continue;

        const trimmedChars = chars.slice(start, end);
        const trimmedFlags = flags.slice(start, end);
        const fullText = trimmedChars.join("");

        const buildDisplay = (from, to) => {
            let res = "";
            let inMaskRun = false;
            for (let i = from; i < to; i++) {
                if (trimmedFlags[i]) {
                    if (!inMaskRun) {
                        res += "••••••••";
                        inMaskRun = true;
                    }
                } else {
                    inMaskRun = false;
                    res += trimmedChars[i];
                }
            }
            return res;
        };

        const hasSecret = trimmedFlags.some(Boolean);
        const kvMatch = /^([^:=\n]{1,32}?)\s*([:=])\s*(.+)$/.exec(fullText);
        const isUrlLike = kvMatch && kvMatch[2] === ":" && kvMatch[3].startsWith("//");
        const isTimeLike = kvMatch && kvMatch[2] === ":" && /^\d{1,2}$/.test(kvMatch[1].trim()) && /^\d{2}/.test(kvMatch[3]);

        if (kvMatch && !isUrlLike && !isTimeLike) {
            const label = kvMatch[1].trim();
            const value = kvMatch[3].trim();
            const sepPos = fullText.indexOf(kvMatch[2], label.length);
            const valStart = fullText.indexOf(value, sepPos + 1);
            const valueMasked = valStart >= 0 && trimmedFlags.slice(valStart).some(Boolean);
            const valueDisplay = valueMasked ? buildDisplay(valStart, trimmedChars.length) : value;
            out.push({
                kind: "kv",
                label,
                value,
                valueMasked,
                valueDisplay,
                fullText,
                hasSecret,
            });
        } else {
            out.push({
                kind: "plain",
                fullText,
                hasSecret,
                displayText: hasSecret ? buildDisplay(0, trimmedChars.length) : fullText,
            });
        }
    }
    return out;
}

// --- inline secret masking (||secret|| & .secret-mask) & checklists ----------
function clearSecretRevealTimers() {
    for (const [mask, timer] of secretRevealTimers.entries()) {
        clearTimeout(timer);
        if (mask && mask.classList) mask.classList.remove("secret-revealed");
    }
    secretRevealTimers.clear();
}

function getSecretMaskText(maskEl) {
    if (!maskEl) return "";
    const clone = maskEl.cloneNode(true);
    clone.querySelectorAll(".secret-copy-btn").forEach((el) => el.remove());
    return clone.textContent || "";
}

function toggleSecretReveal(maskEl) {
    if (!maskEl) return;
    if (state.shoulderSurfing) {
        maskEl.classList.remove("secret-revealed");
        return;
    }
    const existing = secretRevealTimers.get(maskEl);
    if (existing) {
        clearTimeout(existing);
        secretRevealTimers.delete(maskEl);
    }
    if (maskEl.classList.contains("secret-revealed")) {
        maskEl.classList.remove("secret-revealed");
        return;
    }
    maskEl.classList.add("secret-revealed");
    const t = setTimeout(() => {
        maskEl.classList.remove("secret-revealed");
        secretRevealTimers.delete(maskEl);
    }, 10_000);
    secretRevealTimers.set(maskEl, t);
}

// Convert ||secret|| text syntax into blurred .secret-mask spans at runtime in
// Read-Only mode. Strictly no-op on notes that do not contain "||".
function convertDoublePipeSecrets(editor) {
    if (editMode || !editor || !editor.textContent.includes("||")) return;
    const pipeRe = /\|\|([^\n|]+)\|\|/g;
    const matches = [];
    const walker = document.createTreeWalker(editor, NodeFilter.SHOW_TEXT, {
        acceptNode(node) {
            if (!node.nodeValue || !node.nodeValue.includes("||")) return NodeFilter.FILTER_REJECT;
            const parent = node.parentElement;
            if (parent && parent.closest(".secret-mask, .embed-del, .secret-copy-btn")) {
                return NodeFilter.FILTER_REJECT;
            }
            return NodeFilter.FILTER_ACCEPT;
        },
    });
    let tn;
    while ((tn = walker.nextNode())) {
        pipeRe.lastIndex = 0;
        if (pipeRe.test(tn.nodeValue)) matches.push(tn);
    }
    if (!matches.length) return;

    for (const node of matches) {
        const text = node.nodeValue;
        const frag = document.createDocumentFragment();
        pipeRe.lastIndex = 0;
        let pos = 0;
        let m;
        while ((m = pipeRe.exec(text)) !== null) {
            if (m.index > pos) frag.appendChild(document.createTextNode(text.slice(pos, m.index)));
            const span = document.createElement("span");
            span.className = "secret-mask";
            span.dataset.pipeSecret = "1";
            span.textContent = m[1];
            frag.appendChild(span);
            pos = m.index + m[0].length;
        }
        if (pos < text.length) frag.appendChild(document.createTextNode(text.slice(pos)));
        if (node.parentNode) node.parentNode.replaceChild(frag, node);
    }
}

// Attach a non-persisted copy button immediately after each .secret-mask so
// hidden secrets can be copied directly (30s auto-clear) without revealing them.
// Strictly no-op on notes with zero .secret-mask elements.
function decorateSecrets(editor) {
    if (editMode || !editor) return;
    const masks = editor.querySelectorAll(".secret-mask");
    if (!masks.length) return;
    masks.forEach((mask) => {
        if (mask.nextElementSibling && mask.nextElementSibling.classList.contains("secret-copy-btn")) {
            return;
        }
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "secret-copy-btn";
        btn.contentEditable = "false";
        btn.setAttribute("aria-label", "Copy hidden secret");
        btn.title = "Copy secret (30s auto-clear)";
        btn.textContent = "📋";
        btn.addEventListener("click", (e) => {
            e.preventDefault();
            e.stopPropagation();
            const val = getSecretMaskText(mask);
            copySecretWithAutoClear(val, { label: "Secret copied", seconds: 30 });
        });
        mask.insertAdjacentElement("afterend", btn);
    });
}

// Remove runtime-only secret buttons and restore runtime ||secret|| wrappers
// back to plain text when entering Edit mode so editing is natural.
function stripSecretDecorationsForEdit(editor) {
    if (!editor) return;
    editor.querySelectorAll(".secret-copy-btn").forEach((el) => el.remove());
    editor.querySelectorAll(".secret-mask.secret-revealed")
        .forEach((el) => el.classList.remove("secret-revealed"));
    const pipeSpans = editor.querySelectorAll('.secret-mask[data-pipe-secret="1"]');
    if (pipeSpans.length) {
        pipeSpans.forEach((span) => {
            span.replaceWith(document.createTextNode(`||${span.textContent}||`));
        });
        editor.normalize();
    }
}

function syncChecklists(editor) {
    if (!editor) return;
    const boxes = editor.querySelectorAll('input[type="checkbox"]');
    if (!boxes.length) return;
    boxes.forEach((cb) => {
        cb.disabled = !editMode;
    });
}

// --- Phase 2 editor formatting & insertion tools -----------------------------
function saveEditorRange() {
    const editor = document.getElementById("editor");
    const sel = window.getSelection();
    if (!editor || !sel || !sel.rangeCount || !editor.contains(sel.anchorNode)) return null;
    return sel.getRangeAt(0).cloneRange();
}

function ensureSelectionInEditor(editor) {
    if (!editor) return null;
    editor.focus();
    const sel = window.getSelection();
    if (!sel) return null;
    if (!sel.rangeCount || !editor.contains(sel.anchorNode)) {
        const range = document.createRange();
        range.selectNodeContents(editor);
        range.collapse(false);
        sel.removeAllRanges();
        sel.addRange(range);
    }
    return sel;
}

function restoreEditorRange(range) {
    const editor = document.getElementById("editor");
    if (!editor) return;
    editor.focus();
    const sel = window.getSelection();
    if (!sel) return;
    if (range) {
        try {
            sel.removeAllRanges();
            sel.addRange(range);
        } catch (_) {
            /* ignore detached range */
        }
    }
    if (!sel.rangeCount || !editor.contains(sel.anchorNode)) {
        ensureSelectionInEditor(editor);
    }
}

function insertPlainTextAtCursor(text) {
    const editor = document.getElementById("editor");
    if (!editor) return;
    const sel = ensureSelectionInEditor(editor);
    if (!sel) return;
    if (!document.execCommand("insertText", false, text)) {
        const range = sel.getRangeAt(0);
        range.deleteContents();
        const tn = document.createTextNode(text);
        range.insertNode(tn);
        range.setStartAfter(tn);
        range.collapse(true);
        sel.removeAllRanges();
        sel.addRange(range);
    }
}

function findAncestorInEditor(node, selector, editor) {
    let cur = node && node.nodeType === Node.TEXT_NODE ? node.parentElement : node;
    while (cur && cur !== editor) {
        if (cur.matches && cur.matches(selector)) return cur;
        cur = cur.parentElement;
    }
    return null;
}

function toggleMonospaceFormat() {
    const editor = document.getElementById("editor");
    if (!editor || !editMode) return;
    const sel = ensureSelectionInEditor(editor);
    if (!sel || !sel.rangeCount) return;
    const range = sel.getRangeAt(0);
    const existingCode = findAncestorInEditor(range.commonAncestorContainer, "code.mono-inline", editor);
    if (existingCode) {
        const plain = existingCode.textContent || "";
        const r = document.createRange();
        r.selectNode(existingCode);
        sel.removeAllRanges();
        sel.addRange(r);
        document.execCommand("insertText", false, plain);
        markDirty();
        return;
    }
    const text = sel.toString();
    if (text) {
        document.execCommand("insertHTML", false, `<code class="mono-inline">${escapeHtml(text)}</code>`);
    } else {
        document.execCommand("insertHTML", false, '<code class="mono-inline">code</code>&nbsp;');
    }
    markDirty();
}

function insertChecklistItem() {
    const editor = document.getElementById("editor");
    if (!editor || !editMode) return;
    ensureSelectionInEditor(editor);
    document.execCommand(
        "insertHTML",
        false,
        '<div class="checklist-row"><input type="checkbox" class="checklist-box">&nbsp;</div>'
    );
    syncChecklists(editor);
    markDirty();
    updateChecklistProgressBar();
}

function localYYYYMMDD(d = new Date()) {
    const pad = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

function insertTodayDate() {
    if (!editMode) return;
    insertPlainTextAtCursor(localYYYYMMDD());
    markDirty();
}

function attachCustomTemplateDeleteButtons(customTemplates) {
    if (!Array.isArray(customTemplates) || customTemplates.length === 0) return;
    const modalCard = document.querySelector("#overlay-root .template-picker-modal");
    if (!modalCard) return;
    const listEl = modalCard.querySelector(".template-options");
    if (!listEl) return;

    const byId = new Map(customTemplates.map((t) => [t.id, t]));
    const customBtns = Array.from(listEl.querySelectorAll(".template-option-custom[data-template-id]"));
    const isOffline = state.mode === "offline";

    for (const btn of customBtns) {
        const tplId = btn.dataset.templateId;
        const tpl = byId.get(tplId);
        if (!tpl) continue;

        const row = document.createElement("div");
        row.className = "template-custom-row";
        btn.parentNode.insertBefore(row, btn);
        row.appendChild(btn);

        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "btn btn-tonal btn-sm template-custom-del-btn";
        delBtn.dataset.deleteTemplateId = tpl.id;
        delBtn.textContent = "\u{1F5D1}\uFE0F";
        delBtn.title = isOffline
            ? "Connect & Sync Google to delete custom templates"
            : `Delete custom template "${tpl.name}"`;
        delBtn.setAttribute("aria-label", `Delete custom template ${tpl.name}`);
        delBtn.disabled = isOffline;

        delBtn.addEventListener("click", async (e) => {
            e.preventDefault();
            e.stopPropagation();
            if (state.mode === "offline" || delBtn.disabled) return;
            const confirmed = await showConfirm(
                `Delete custom template "${tpl.name}"?`,
                "Delete Custom Template"
            );
            if (!confirmed) return;

            delBtn.disabled = true;
            try {
                const currentList = normalizeCustomTemplates(state.settingsJson && state.settingsJson.custom_templates);
                const updatedList = currentList.filter((item) => item.id !== tpl.id);
                const nextSettings = { ...(state.settingsJson || DEFAULT_SETTINGS) };
                if (updatedList.length > 0) nextSettings.custom_templates = updatedList;
                else delete nextSettings.custom_templates;
                await persistSettingsJson(nextSettings);
                row.remove();
                if (!listEl.querySelector(".template-option-custom")) {
                    const secTitle = listEl.querySelector(".template-picker-section-title");
                    if (secTitle) secTitle.remove();
                }
                void flashStatus("Custom template deleted", 1200);
            } catch (err) {
                console.error("Failed to delete custom template", err);
                delBtn.disabled = false;
                await showAlert("Could not delete this custom template. Please try again.", "Error");
            }
        });

        row.appendChild(delBtn);
    }
}

async function onInsertTemplate() {
    if (!editMode) return;
    const savedRange = saveEditorRange();
    const customTemplates = normalizeCustomTemplates(state.settingsJson && state.settingsJson.custom_templates);
    const modalPromise = showTemplatePickerModal(customTemplates);
    attachCustomTemplateDeleteButtons(customTemplates);
    const html = await modalPromise;
    if (!html || !editMode || !current) return;
    const clean = sanitizeHtml(html);
    if (!clean) return;
    restoreEditorRange(savedRange);
    const editor = document.getElementById("editor");
    document.execCommand("insertHTML", false, clean);
    if (editor) {
        decorateEmbeds(editor);
        syncChecklists(editor);
    }
    markDirty();
}

function toggleSecretMaskFormat() {
    const editor = document.getElementById("editor");
    if (!editor || !editMode) return;
    const sel = ensureSelectionInEditor(editor);
    if (!sel || !sel.rangeCount) return;
    const range = sel.getRangeAt(0);
    const existingMask = findAncestorInEditor(range.commonAncestorContainer, ".secret-mask", editor);
    if (existingMask) {
        const plain = getSecretMaskText(existingMask);
        const r = document.createRange();
        r.selectNode(existingMask);
        sel.removeAllRanges();
        sel.addRange(r);
        document.execCommand("insertText", false, plain);
        markDirty();
        return;
    }
    const text = sel.toString();
    if (text) {
        document.execCommand("insertHTML", false, `<span class="secret-mask">${escapeHtml(text)}</span>&nbsp;`);
    } else {
        document.execCommand("insertHTML", false, '<span class="secret-mask">secret</span>&nbsp;');
    }
    markDirty();
}

function onOpenPasswordGenerator() {
    if (!editMode) return;
    const savedRange = saveEditorRange();
    showPasswordGeneratorModal({
        canInsert: true,
        onInsert: (val) => {
            if (!editMode || !current || !val) return;
            restoreEditorRange(savedRange);
            insertPlainTextAtCursor(val);
            markDirty();
        },
    });
}

// --- #30 1-Tap Rotate Password with Old-Password Safety Line -----------------
function closeRotatePasswordModal() {
    if (!activeRotatePwClose) return;
    const fn = activeRotatePwClose;
    activeRotatePwClose = null;
    try { fn(); } catch (_) {}
}

function formatRotateTargetOptionLabel(index, login, noteTitle) {
    const prefix = `Login ${index + 1}`;
    const rawLabel = typeof login?.label === "string" ? login.label.trim() : "";
    const cleanTitle = typeof noteTitle === "string" ? noteTitle.trim() : "";
    const isGeneric =
        !rawLabel ||
        /^login(?:\s*\/\s*account)?(?:\s+\d+)?$/i.test(rawLabel) ||
        (cleanTitle && rawLabel === cleanTitle);
    const displayLabel = !isGeneric ? rawLabel : (typeof login?.domain === "string" ? login.domain.trim() : "");
    const user = typeof login?.username === "string" ? login.username.trim() : "";

    if (displayLabel && user) return `${prefix} \u2014 ${displayLabel} (${user})`;
    if (displayLabel) return `${prefix} \u2014 ${displayLabel}`;
    if (user) return `${prefix} \u2014 (${user})`;
    return prefix;
}

function collectRotatePasswordTargets(editorHtml, noteTitle) {
    const occurrences = [];
    for (let k = 0; k < 50; k++) {
        const probe = rotatePasswordInHtml(editorHtml, "__rotate_probe__", { targetOccurrence: k });
        if (!probe || !probe.updated) break;
        occurrences.push({ index: k, oldPassword: probe.oldPassword || "" });
    }
    if (occurrences.length < 2) {
        return occurrences.map((occ, i) => ({
            index: occ.index,
            label: `Login ${i + 1}`,
        }));
    }

    const extracted = extractAllLoginsFromHtml(editorHtml, noteTitle || "");
    const logins = Array.isArray(extracted?.logins) ? extracted.logins : [];
    const loginsWithPw = logins.filter((l) => Boolean(l && l.password));

    let pairedLogins;
    if (logins.length === occurrences.length) {
        pairedLogins = logins;
    } else if (loginsWithPw.length === occurrences.length) {
        pairedLogins = loginsWithPw;
    } else {
        const used = new Set();
        pairedLogins = occurrences.map((occ, idx) => {
            if (occ.oldPassword) {
                const matchIdx = logins.findIndex(
                    (l, li) => !used.has(li) && l && l.password === occ.oldPassword
                );
                if (matchIdx !== -1) {
                    used.add(matchIdx);
                    return logins[matchIdx];
                }
            }
            return logins[idx] || null;
        });
    }

    return occurrences.map((occ, i) => ({
        index: occ.index,
        label: formatRotateTargetOptionLabel(i, pairedLogins[i], noteTitle),
    }));
}

function onOpenRotatePasswordModal() {
    if (!editMode || !current || isMediaType(current.meta)) return;
    closeRotatePasswordModal();

    let closed = false;
    let previewValue = "";

    const rotateTargets = collectRotatePasswordTargets(readEditorContent(), current?.name || "");

    const dialog = document.createElement("dialog");
    dialog.id = "rotate-password-modal";
    dialog.className = "modal-dialog rotate-pw-dialog";
    dialog.setAttribute("aria-labelledby", "rotate-pw-title");

    const card = document.createElement("div");
    card.className = "native-modal-card rotate-pw-card";

    const titleEl = document.createElement("h1");
    titleEl.id = "rotate-pw-title";
    titleEl.className = "modal-title";
    titleEl.textContent = "Rotate Password";

    const hintEl = document.createElement("p");
    hintEl.className = "muted small rotate-pw-hint";
    hintEl.textContent =
        "Replaces the active Password: line with a strong generated password and archives the previous password masked with today's date.";

    const targetRow = document.createElement("div");
    targetRow.className = "rotate-pw-target-row";

    const targetLabel = document.createElement("label");
    targetLabel.className = "field-label";
    targetLabel.setAttribute("for", "rotate-pw-target");
    targetLabel.textContent = "Login to rotate";

    const targetSelect = document.createElement("select");
    targetSelect.id = "rotate-pw-target";
    targetSelect.className = "text-input rotate-pw-target-select";

    if (rotateTargets.length >= 2) {
        for (const t of rotateTargets) {
            const opt = document.createElement("option");
            opt.value = String(t.index);
            opt.textContent = t.label;
            targetSelect.appendChild(opt);
        }
        targetRow.hidden = false;
        targetSelect.hidden = false;
    } else {
        targetRow.hidden = true;
        targetSelect.hidden = true;
    }
    targetRow.append(targetLabel, targetSelect);

    const previewBox = document.createElement("div");
    previewBox.className = "rotate-pw-preview-box";

    const previewCode = document.createElement("code");
    previewCode.id = "rotate-pw-preview";
    previewCode.className = "rotate-pw-preview";

    const previewMeta = document.createElement("div");
    previewMeta.className = "rotate-pw-preview-meta";

    const strengthEl = document.createElement("span");
    strengthEl.id = "rotate-pw-strength";
    strengthEl.className = "pwgen-entropy";

    const regenBtn = document.createElement("button");
    regenBtn.id = "btn-rotate-pw-regen";
    regenBtn.type = "button";
    regenBtn.className = "btn btn-tonal btn-sm";
    regenBtn.textContent = "Regenerate";

    previewMeta.append(strengthEl, regenBtn);
    previewBox.append(previewCode, previewMeta);

    const lenRow = document.createElement("div");
    lenRow.className = "rotate-pw-len-row";

    const lenLabel = document.createElement("label");
    lenLabel.className = "field-label";
    lenLabel.setAttribute("for", "rotate-pw-len");
    lenLabel.textContent = "Length (8\u201364)";

    const lenInput = document.createElement("input");
    lenInput.id = "rotate-pw-len";
    lenInput.type = "number";
    lenInput.min = "8";
    lenInput.max = "64";
    lenInput.value = "20";
    lenInput.className = "text-input rotate-pw-len-input";

    lenRow.append(lenLabel, lenInput);

    const checksWrap = document.createElement("div");
    checksWrap.className = "pwgen-checks rotate-pw-checks";

    const makeCheck = (id, labelText) => {
        const lbl = document.createElement("label");
        lbl.className = "pwgen-check";
        const cb = document.createElement("input");
        cb.id = id;
        cb.type = "checkbox";
        cb.checked = true;
        lbl.append(cb, document.createTextNode(" " + labelText));
        checksWrap.appendChild(lbl);
        return cb;
    };

    const upperCb = makeCheck("rotate-pw-upper", "Uppercase (A\u2013Z)");
    const lowerCb = makeCheck("rotate-pw-lower", "Lowercase (a\u2013z)");
    const digitsCb = makeCheck("rotate-pw-digits", "Digits (0\u20139)");
    const symbolsCb = makeCheck("rotate-pw-symbols", "Symbols (!@#\u2026)");

    const errEl = document.createElement("p");
    errEl.id = "rotate-pw-error";
    errEl.className = "error-msg inline-error";
    errEl.setAttribute("role", "alert");
    errEl.hidden = true;

    const actions = document.createElement("div");
    actions.className = "modal-actions";

    const cancelBtn = document.createElement("button");
    cancelBtn.id = "btn-rotate-pw-cancel";
    cancelBtn.type = "button";
    cancelBtn.className = "btn btn-tonal";
    cancelBtn.textContent = "Cancel";

    const applyBtn = document.createElement("button");
    applyBtn.id = "btn-rotate-pw-apply";
    applyBtn.type = "button";
    applyBtn.className = "btn btn-primary btn-filled";
    applyBtn.textContent = "Apply & Archive Old Password";
    applyBtn.setAttribute("autofocus", "");

    actions.append(cancelBtn, applyBtn);
    card.append(titleEl, hintEl, targetRow, previewBox, lenRow, checksWrap, errEl, actions);
    dialog.appendChild(card);

    function setError(msg) {
        if (msg) {
            errEl.textContent = msg;
            errEl.hidden = false;
        } else {
            errEl.textContent = "";
            errEl.hidden = true;
        }
    }

    let lastGeneratedLen = 20;

    function regenerate() {
        setError("");
        try {
            const rawLen = Number(lenInput.value);
            const safeLen = Number.isFinite(rawLen) ? Math.min(64, Math.max(8, Math.round(rawLen))) : 20;
            const res = generateRandomPassword({
                length: safeLen,
                upper: upperCb.checked,
                lower: lowerCb.checked,
                digits: digitsCb.checked,
                symbols: symbolsCb.checked,
            });
            lastGeneratedLen = safeLen;
            previewValue = res.value;
            previewCode.textContent = res.value;
            strengthEl.textContent = `${res.entropyBits} bits \u00b7 ${strengthLabel(res.entropyBits)}`;
            applyBtn.disabled = false;
        } catch (err) {
            previewValue = "";
            previewCode.textContent = "";
            strengthEl.textContent = "0 bits \u00b7 Weak";
            applyBtn.disabled = true;
            setError((err && err.message) || "Select at least one character set.");
        }
    }

    const onCancel = (e) => {
        if (e && typeof e.preventDefault === "function") e.preventDefault();
        closeDialog();
    };
    const onClose = () => {
        closeDialog();
    };

    function closeDialog() {
        if (closed) return;
        closed = true;
        dialog.removeEventListener("cancel", onCancel);
        dialog.removeEventListener("close", onClose);
        previewValue = "";
        previewCode.textContent = "";
        dialog.returnValue = "";
        if (dialog.open && typeof dialog.close === "function") {
            try { dialog.close(); } catch (_) {}
        }
        dialog.remove();
        if (activeRotatePwClose === closeDialog) activeRotatePwClose = null;
    }

    regenBtn.addEventListener("click", regenerate);
    lenInput.addEventListener("input", regenerate);
    lenInput.addEventListener("change", () => {
        const rawLen = Number(lenInput.value);
        const clamped = Number.isFinite(rawLen) ? Math.min(64, Math.max(8, Math.round(rawLen))) : 20;
        lenInput.value = String(clamped);
        if (clamped !== lastGeneratedLen || !previewValue) {
            regenerate();
        }
    });
    [upperCb, lowerCb, digitsCb, symbolsCb].forEach((cb) => cb.addEventListener("change", regenerate));
    cancelBtn.addEventListener("click", closeDialog);
    applyBtn.addEventListener("click", () => {
        if (!editMode || !current || isMediaType(current.meta) || !previewValue) return;
        const editor = document.getElementById("editor");
        if (!editor) return;

        const targetOcc = targetSelect && !targetSelect.hidden ? Number(targetSelect.value) : 0;
        const res = rotatePasswordInHtml(readEditorContent(), previewValue, {
            dateStr: localYYYYMMDD(),
            targetOccurrence: Number.isInteger(targetOcc) && targetOcc >= 0 ? targetOcc : 0,
        });
        if (!res || !res.updated) {
            setError(
                res && res.reason === "no_password_line"
                    ? "No active Password: line found in this note. Add a 'Password:' line first."
                    : "Could not rotate password."
            );
            return;
        }

        editor.innerHTML = sanitizeHtml(res.html);
        decorateEmbeds(editor);
        syncChecklists(editor);
        markDirty();
        scheduleLuhnCheck();
        refreshNoteToc();
        closeDialog();

        const msg = res.archivedOld
            ? "Password rotated (old password archived masked)."
            : "Password rotated.";
        announceSr(msg);
        void flashStatus(msg, 1800);
    });

    dialog.addEventListener("cancel", onCancel);
    dialog.addEventListener("close", onClose);

    activeRotatePwClose = closeDialog;
    regenerate();
    document.body.appendChild(dialog);
    if (typeof dialog.showModal === "function") {
        dialog.showModal();
    } else {
        dialog.setAttribute("open", "");
    }
}

// --- encrypted pins, tags & settings persistence -----------------------------
function getPinnedIds() {
    const arr = state.settingsJson && Array.isArray(state.settingsJson.pinned_ids)
        ? state.settingsJson.pinned_ids
        : [];
    return new Set(arr.filter((id) => typeof id === "string" && id));
}

function getNoteTagsMap() {
    const raw = state.settingsJson && state.settingsJson.note_tags;
    const map = new Map();
    if (raw && typeof raw === "object" && !Array.isArray(raw)) {
        for (const [id, tags] of Object.entries(raw)) {
            if (!Array.isArray(tags)) continue;
            const cleaned = Array.from(
                new Set(tags.map((t) => String(t).trim().slice(0, 24)).filter(Boolean))
            ).slice(0, 10);
            if (cleaned.length > 0) map.set(id, cleaned);
        }
    }
    return map;
}

function getNoteExpiriesMap() {
    const raw = state.settingsJson && state.settingsJson.note_expiries;
    const map = new Map();
    if (raw && typeof raw === "object" && !Array.isArray(raw)) {
        for (const [id, val] of Object.entries(raw)) {
            const arr = Array.isArray(val) ? val : (val ? [val] : []);
            const seen = new Set();
            const cleaned = [];
            for (const item of arr) {
                let date = "";
                let label = "Expiry";
                if (typeof item === "string") {
                    date = item.trim();
                } else if (item && typeof item === "object") {
                    date = String(item.date || item.isoDate || "").trim();
                    if (typeof item.label === "string" && item.label.trim()) {
                        label = item.label.trim().slice(0, 48);
                    }
                }
                if (!isValidIsoDate(date)) continue;
                const key = `${date}\u0000${label.toLowerCase()}`;
                if (seen.has(key)) continue;
                seen.add(key);
                cleaned.push({ date, label });
                if (cleaned.length >= 20) break;
            }
            if (cleaned.length > 0) map.set(id, cleaned);
        }
    }
    return map;
}

async function persistSettingsJson(nextSettings, { silent = false } = {}) {
    const cleaned = { ...(nextSettings || DEFAULT_SETTINGS) };

    if (Array.isArray(cleaned.pinned_ids)) {
        const uniq = Array.from(new Set(cleaned.pinned_ids.filter((x) => typeof x === "string" && x)));
        if (uniq.length > 0) cleaned.pinned_ids = uniq;
        else delete cleaned.pinned_ids;
    } else {
        delete cleaned.pinned_ids;
    }

    if (cleaned.note_tags && typeof cleaned.note_tags === "object" && !Array.isArray(cleaned.note_tags)) {
        const nextTags = {};
        for (const [id, list] of Object.entries(cleaned.note_tags)) {
            if (!Array.isArray(list)) continue;
            const norm = Array.from(
                new Set(list.map((t) => String(t).trim().slice(0, 24)).filter(Boolean))
            ).slice(0, 10);
            if (norm.length > 0) nextTags[id] = norm;
        }
        if (Object.keys(nextTags).length > 0) cleaned.note_tags = nextTags;
        else delete cleaned.note_tags;
    } else {
        delete cleaned.note_tags;
    }

    if (cleaned.sidebar_collapsed === true) {
        cleaned.sidebar_collapsed = true;
    } else {
        delete cleaned.sidebar_collapsed;
    }

    if (cleaned.strip_gallery_exif === true) {
        cleaned.strip_gallery_exif = true;
    } else {
        delete cleaned.strip_gallery_exif;
    }

    // Wave 2: omit default keys so fresh-user settings.json stays clean.
    const resolvedTrash = resolveTrashDays(cleaned);
    if (resolvedTrash === DEFAULT_TRASH_DAYS) {
        delete cleaned.trash_days;
    } else {
        cleaned.trash_days = resolvedTrash;
    }

    if (cleaned.shoulder_surfing_default === true) {
        cleaned.shoulder_surfing_default = true;
    } else {
        delete cleaned.shoulder_surfing_default;
    }

    if (cleaned.note_expiries && typeof cleaned.note_expiries === "object" && !Array.isArray(cleaned.note_expiries)) {
        const nextExp = {};
        for (const [id, val] of Object.entries(cleaned.note_expiries)) {
            const arr = Array.isArray(val) ? val : (val ? [val] : []);
            const seen = new Set();
            const norm = [];
            for (const item of arr) {
                let date = "";
                let label = "Expiry";
                if (typeof item === "string") {
                    date = item.trim();
                } else if (item && typeof item === "object") {
                    date = String(item.date || item.isoDate || "").trim();
                    if (typeof item.label === "string" && item.label.trim()) {
                        label = item.label.trim().slice(0, 48);
                    }
                }
                if (!isValidIsoDate(date)) continue;
                const key = `${date}\u0000${label.toLowerCase()}`;
                if (seen.has(key)) continue;
                seen.add(key);
                norm.push({ date, label });
                if (norm.length >= 20) break;
            }
            if (norm.length > 0) nextExp[id] = norm;
        }
        if (Object.keys(nextExp).length > 0) cleaned.note_expiries = nextExp;
        else delete cleaned.note_expiries;
    } else {
        delete cleaned.note_expiries;
    }

    if (cleaned.trashed_notes && typeof cleaned.trashed_notes === "object" && !Array.isArray(cleaned.trashed_notes)) {
        const nextTrashed = {};
        for (const [id, rec] of Object.entries(cleaned.trashed_notes)) {
            if (!id || !rec || typeof rec !== "object") continue;
            nextTrashed[id] = {
                name: typeof rec.name === "string" && rec.name ? rec.name : "Untitled",
                deletedAt: typeof rec.deletedAt === "string" && rec.deletedAt ? rec.deletedAt : new Date().toISOString(),
                sensitive: Boolean(rec.sensitive),
            };
        }
        if (Object.keys(nextTrashed).length > 0) cleaned.trashed_notes = nextTrashed;
        else delete cleaned.trashed_notes;
    } else {
        delete cleaned.trashed_notes;
    }

    // Wave 6 (#22 & #27): omit default keys so fresh-vault settings.json stays identical.
    const resolvedScope = resolveOfflineCacheScope(cleaned);
    if (resolvedScope === DEFAULT_OFFLINE_CACHE_SCOPE) {
        delete cleaned.offline_cache_scope;
    } else {
        cleaned.offline_cache_scope = resolvedScope;
    }
    if (resolvedScope === "selected" && Array.isArray(cleaned.offline_selected_ids)) {
        const uniqSelected = Array.from(
            new Set(cleaned.offline_selected_ids.filter((x) => typeof x === "string" && x.trim()))
        );
        if (uniqSelected.length > 0) cleaned.offline_selected_ids = uniqSelected;
        else delete cleaned.offline_selected_ids;
    } else {
        delete cleaned.offline_selected_ids;
    }

    const resolvedSort = resolveNoteSortOrder(cleaned);
    if (resolvedSort === DEFAULT_NOTE_SORT_ORDER) {
        delete cleaned.note_sort_order;
    } else {
        cleaned.note_sort_order = resolvedSort;
    }

    // Wave 7 (#32 & #34): omit default/empty keys so fresh-vault settings.json stays identical.
    if (typeof cleaned.scratchpad_note_id === "string" && cleaned.scratchpad_note_id.trim()) {
        cleaned.scratchpad_note_id = cleaned.scratchpad_note_id.trim();
    } else {
        delete cleaned.scratchpad_note_id;
    }

    if (typeof cleaned.email_alias_base === "string" && cleaned.email_alias_base.trim()) {
        const normAlias = normalizeAliasBaseEmail(cleaned.email_alias_base);
        if (normAlias) cleaned.email_alias_base = normAlias;
        else delete cleaned.email_alias_base;
    } else {
        delete cleaned.email_alias_base;
    }

    const normTemplates = normalizeCustomTemplates(cleaned.custom_templates);
    if (normTemplates.length > 0) {
        cleaned.custom_templates = normTemplates;
    } else {
        delete cleaned.custom_templates;
    }

    let cipher;
    const doSave = async () => {
        cipher = encryptVerified(JSON.stringify(cleaned), filePassword());
        await upsertTextFile(SETTINGS_FILE_NAME, cipher, state.folders.config, appMetaProps("settings"));
    };
    if (silent) {
        await doSave();
    } else {
        await withStatus("Saving...", doSave);
    }
    state.settingsJson = cleaned;
    if (state.trustedDevice && isLocalVaultSupported()) {
        try {
            await cacheUpdatedSettings({
                accountKey: state.activeAccountKey,
                filePassword: filePassword(),
                settingsCipher: cipher,
                settingsJson: cleaned,
            });
            state.lastSyncAt = Date.now();
        } catch (err) {
            console.error("Failed to update local offline settings cache", err);
        }
    }
    return cleaned;
}

// --- unified Note Info & Actions modal (metadata, pin, tags, versions) -------
function resolveOfflineCacheLabel(note) {
    if (state.mode === "offline") {
        if (note.cached === false) {
            return note.skipReason === "scope_excluded"
                ? "Online only (excluded by Selective Offline Caching)"
                : "Online only";
        }
        return "Cached locally";
    }
    if (!state.trustedDevice) return "Not trusted";
    if (!isNoteInOfflineScope(note.id, state.settingsJson)) {
        return "Online only (excluded by Selective Offline Caching)";
    }
    if (note.cached === false) return "Online only";
    if (typeof note.approxBytes === "number") {
        const limitBytes = resolveMaxOfflineFileBytes(state.settingsJson);
        if (note.approxBytes > limitBytes) return "Online only";
    }
    return "Cached locally";
}

async function openNoteInfoModal() {
    if (!current) return;
    const note = current;
    const isOffline = state.mode === "offline";
    const isMedia = isMediaType(note.meta);
    let openRevisionsAfter = false;
    let openDeadDropAfter = false;
    let openSaveTemplateAfter = false;
    let openConvertLoginAfter = false;
    let duplicateNoteAfter = false;
    let convertToSensitiveAfter = false;
    let changeNotePasswordAfter = false;
    let convertToNormalAfter = false;
    let openCalendarIcsAfter = null;
    let jumpToNoteAfter = null;

    const currentTextContent = !isMedia && !(isOffline && note.cached === false)
        ? readEditorContent()
        : "";
    const approxSize = !isMedia && !(isOffline && note.cached === false)
        ? utf8Encoder.encode(currentTextContent).byteLength
        : note.approxBytes;

    const closeThisModal = () => {
        const card = body.closest(".modal-card");
        const closeBtn = card && card.querySelector(".modal-actions .btn");
        if (closeBtn) closeBtn.click();
    };

    const body = document.createElement("div");
    body.className = "note-info-body";

    const dl = document.createElement("dl");
    dl.className = "info-meta-grid";
    let offlineCacheDd = null;
    const metaRows = [
        ["Name", note.name],
        ["Created", (note.meta && note.meta.DateTimeCreated) || "—"],
        ["Modified", (note.meta && note.meta.DateTimeModified) || "—"],
        ["File Type", (note.meta && note.meta.FileType) || "richtext"],
        ["Approximate Size", formatBytes(approxSize)],
        ["Sensitive", note.sensitive ? "Yes \u{1F512}" : "No"],
        ["Offline Cache", resolveOfflineCacheLabel(note)],
    ];
    for (const [k, v] of metaRows) {
        const dt = document.createElement("dt");
        dt.textContent = k;
        const dd = document.createElement("dd");
        dd.textContent = v;
        if (k === "Offline Cache") offlineCacheDd = dd;
        dl.append(dt, dd);
    }
    body.appendChild(dl);

    // Quick actions row: Pin/Unpin + Duplicate Note + Previous Versions + Share Encrypted Copy (.html)
    const actionsRow = document.createElement("div");
    actionsRow.className = "settings-btn-row";

    const pinBtn = document.createElement("button");
    pinBtn.id = "btn-info-pin";
    pinBtn.type = "button";
    pinBtn.className = "btn btn-tonal btn-sm";
    const paintPinBtn = () => {
        const pinned = getPinnedIds().has(note.id);
        pinBtn.textContent = pinned ? "\u2605 Unpin Note" : "\u2606 Pin Note";
        pinBtn.classList.toggle("is-pinned", pinned);
        pinBtn.disabled = isOffline;
        if (isOffline) pinBtn.title = "Connect & Sync Google to pin or unpin notes";
    };
    paintPinBtn();
    pinBtn.addEventListener("click", async () => {
        if (state.mode === "offline") return;
        pinBtn.disabled = true;
        try {
            const set = getPinnedIds();
            if (set.has(note.id)) set.delete(note.id);
            else set.add(note.id);
            await persistSettingsJson({
                ...(state.settingsJson || DEFAULT_SETTINGS),
                pinned_ids: Array.from(set),
            });
            if (resolveOfflineCacheScope(state.settingsJson) === "pinned" && state.trustedDevice) {
                await syncOfflineCacheForPinChanges([note.id]);
            }
            sortEntries();
            rebuildSelect(current ? current.name : "");
            paintPinBtn();
            if (offlineCacheDd) offlineCacheDd.textContent = resolveOfflineCacheLabel(note);
        } catch (err) {
            console.error(err);
            await showAlert("Could not update pinned notes.", "Error");
            paintPinBtn();
        }
    });
    actionsRow.appendChild(pinBtn);

    const dupBtn = document.createElement("button");
    dupBtn.id = "btn-duplicate-note";
    dupBtn.type = "button";
    dupBtn.className = "btn btn-secondary btn-sm";
    dupBtn.textContent = "Duplicate Note";
    const dupOfflineBlocked = isOffline && (!canOfflineWrite() || isMedia || note.cached === false);
    if (dupOfflineBlocked) {
        dupBtn.setAttribute("aria-disabled", "true");
        dupBtn.classList.add("is-offline-guarded");
        dupBtn.title = "Connect & Sync Google to duplicate this note";
    }
    dupBtn.addEventListener("click", async () => {
        if (state.mode === "offline") {
            if (!canOfflineWrite()) {
                await showAlert(
                    "Connect & Sync Google (or enable offline editing in Settings) to duplicate notes.",
                    "Offline mode"
                );
                return;
            }
            if (isMedia) {
                await showAlert(
                    "Connect & Sync Google to duplicate uploaded media notes.",
                    "Offline mode"
                );
                return;
            }
            if (note.cached === false) {
                await showAlert(
                    "Connect & Sync Google to duplicate this online-only note.",
                    "Offline mode"
                );
                return;
            }
        }
        duplicateNoteAfter = true;
        closeThisModal();
    });
    actionsRow.appendChild(dupBtn);

    if (!isMedia) {
        const revBtn = document.createElement("button");
        revBtn.id = "btn-info-revisions";
        revBtn.type = "button";
        revBtn.className = "btn btn-tonal btn-sm";
        revBtn.textContent = "🕒 Previous Versions";
        revBtn.disabled = isOffline;
        if (isOffline) revBtn.title = "Connect & Sync Google to view previous versions";
        revBtn.addEventListener("click", () => {
            if (state.mode === "offline") return;
            openRevisionsAfter = true;
            closeThisModal();
        });
        actionsRow.appendChild(revBtn);

        if (!(isOffline && note.cached === false)) {
            const deadDropBtn = document.createElement("button");
            deadDropBtn.id = "btn-dead-drop";
            deadDropBtn.type = "button";
            deadDropBtn.className = "btn btn-tonal btn-sm";
            deadDropBtn.textContent = "🔐 Share Encrypted Copy (.html)";
            deadDropBtn.addEventListener("click", () => {
                openDeadDropAfter = true;
                closeThisModal();
            });
            actionsRow.appendChild(deadDropBtn);
        }
    }

    const isLockedSensitive = isMarkedSensitive(note.meta) && (!note.sensitive || !note.notePassword);
    const saveTplBtn = document.createElement("button");
    saveTplBtn.id = "btn-save-template";
    saveTplBtn.type = "button";
    saveTplBtn.className = "btn btn-secondary btn-tonal btn-sm";
    saveTplBtn.textContent = "Save as Custom Template";
    saveTplBtn.disabled = isMedia || isLockedSensitive || isOffline || note.cached === false;
    if (isMedia) {
        saveTplBtn.title = "Custom templates are supported for text notes only";
    } else if (isLockedSensitive) {
        saveTplBtn.title = "Unlock this Sensitive Note first to save it as a template";
    } else if (isOffline) {
        saveTplBtn.title = "Connect & Sync Google to save custom templates";
    } else if (note.cached === false) {
        saveTplBtn.title = "Note content is not available locally";
    }
    saveTplBtn.addEventListener("click", () => {
        if (saveTplBtn.disabled) return;
        openSaveTemplateAfter = true;
        closeThisModal();
    });
    actionsRow.appendChild(saveTplBtn);

    const convertLoginBtn = document.createElement("button");
    convertLoginBtn.id = "btn-convert-login";
    convertLoginBtn.type = "button";
    convertLoginBtn.className = "btn btn-secondary btn-sm";
    convertLoginBtn.textContent = "\u{1F4CB} Structure as Login";
    const convertOfflineBlocked = isOffline && (!canOfflineWrite() || note.cached === false);
    convertLoginBtn.disabled = isMedia || isLockedSensitive || convertOfflineBlocked;
    if (isMedia) {
        convertLoginBtn.title = "Login structuring is supported for text notes only";
    } else if (isLockedSensitive) {
        convertLoginBtn.title = "Unlock this Sensitive Note first to structure it as a login";
    } else if (isOffline && note.cached === false) {
        convertLoginBtn.title = "Note content is not available locally";
    } else if (convertOfflineBlocked) {
        convertLoginBtn.title = "Connect & Sync Google (or enable offline editing in Settings) to structure this note";
    }
    convertLoginBtn.addEventListener("click", () => {
        if (convertLoginBtn.disabled) return;
        openConvertLoginAfter = true;
        closeThisModal();
    });
    actionsRow.appendChild(convertLoginBtn);

    body.appendChild(actionsRow);

    // Sensitive Protection section (all note types: written, uploaded files/media, Scratchpad)
    const sensitivitySection = document.createElement("div");
    sensitivitySection.id = "info-sensitivity-section";
    sensitivitySection.className = "note-info-sensitivity-section";

    const sensitivityHeading = document.createElement("div");
    sensitivityHeading.className = "field-label";
    sensitivityHeading.textContent = "\u{1F512} Sensitive Protection";
    sensitivitySection.appendChild(sensitivityHeading);

    const sensitivityBtnRow = document.createElement("div");
    sensitivityBtnRow.className = "settings-btn-row note-info-sensitivity-actions";

    const sensitivityDisabled = isOffline || note.cached === false;

    if (!note.sensitive && !isMarkedSensitive(note.meta)) {
        const toSensBtn = document.createElement("button");
        toSensBtn.id = "btn-convert-to-sensitive";
        toSensBtn.type = "button";
        toSensBtn.className = "btn btn-tonal btn-sm btn-sensitivity-protect";
        toSensBtn.textContent = "\u{1F512} Convert to Sensitive Note";
        toSensBtn.disabled = sensitivityDisabled;
        if (isOffline) {
            toSensBtn.title = "Connect & Sync Google to convert this note to a Sensitive Note";
        } else if (note.cached === false) {
            toSensBtn.title = "Note content is not available locally";
        }
        toSensBtn.addEventListener("click", () => {
            if (toSensBtn.disabled || state.mode === "offline") return;
            convertToSensitiveAfter = true;
            closeThisModal();
        });
        sensitivityBtnRow.appendChild(toSensBtn);
        sensitivitySection.appendChild(sensitivityBtnRow);

        if (isOffline) {
            const hint = document.createElement("div");
            hint.className = "muted small note-info-sensitivity-hint";
            hint.textContent = "Connect & Sync Google to convert this note to a Sensitive Note";
            sensitivitySection.appendChild(hint);
        }
    } else if (note.sensitive && !isLockedSensitive) {
        const changePwBtn = document.createElement("button");
        changePwBtn.id = "btn-change-note-password";
        changePwBtn.type = "button";
        changePwBtn.className = "btn btn-tonal btn-sm btn-sensitivity-protect";
        changePwBtn.textContent = "\u{1F511} Change Note Password";
        changePwBtn.disabled = sensitivityDisabled;
        if (isOffline) {
            changePwBtn.title = "Connect & Sync Google to change this note's password";
        } else if (note.cached === false) {
            changePwBtn.title = "Note content is not available locally";
        }
        changePwBtn.addEventListener("click", () => {
            if (changePwBtn.disabled || state.mode === "offline") return;
            changeNotePasswordAfter = true;
            closeThisModal();
        });

        const toNormalBtn = document.createElement("button");
        toNormalBtn.id = "btn-convert-to-normal";
        toNormalBtn.type = "button";
        toNormalBtn.className = "btn btn-secondary btn-sm btn-sensitivity-unprotect";
        toNormalBtn.textContent = "\u{1F513} Convert to Normal Note";
        toNormalBtn.disabled = sensitivityDisabled;
        if (isOffline) {
            toNormalBtn.title = "Connect & Sync Google to convert this note to a Normal Note";
        } else if (note.cached === false) {
            toNormalBtn.title = "Note content is not available locally";
        }
        toNormalBtn.addEventListener("click", () => {
            if (toNormalBtn.disabled || state.mode === "offline") return;
            convertToNormalAfter = true;
            closeThisModal();
        });

        sensitivityBtnRow.append(changePwBtn, toNormalBtn);
        sensitivitySection.appendChild(sensitivityBtnRow);

        if (isOffline) {
            const hint = document.createElement("div");
            hint.className = "muted small note-info-sensitivity-hint";
            hint.textContent = "Connect & Sync Google to manage Sensitive Protection";
            sensitivitySection.appendChild(hint);
        }
    }

    if (sensitivityBtnRow.childElementCount > 0) {
        body.appendChild(sensitivitySection);
    }

    // Encrypted Tags section
    const tagsSection = document.createElement("div");
    tagsSection.className = "note-info-tags-section";
    tagsSection.style.marginTop = "14px";

    const tagsHeading = document.createElement("div");
    tagsHeading.className = "field-label";
    tagsHeading.textContent = "🏷 Encrypted Tags";
    tagsSection.appendChild(tagsHeading);

    const tagsList = document.createElement("div");
    tagsList.className = "info-tags-list";
    tagsSection.appendChild(tagsList);

    const tagError = document.createElement("div");
    tagError.className = "inline-error";

    const saveTagsForNote = async (nextList) => {
        const map = getNoteTagsMap();
        const obj = {};
        for (const [id, list] of map.entries()) obj[id] = list;
        if (nextList.length > 0) obj[note.id] = nextList;
        else delete obj[note.id];
        await persistSettingsJson({
            ...(state.settingsJson || DEFAULT_SETTINGS),
            note_tags: obj,
        });
        renderSidebar();
    };

    const renderTags = () => {
        tagsList.textContent = "";
        const tags = getNoteTagsMap().get(note.id) || [];
        if (tags.length === 0) {
            const empty = document.createElement("span");
            empty.className = "muted small";
            empty.textContent = "No tags yet.";
            tagsList.appendChild(empty);
            return;
        }
        for (const tag of tags) {
            const chip = document.createElement("span");
            chip.className = "tag-chip";
            const txt = document.createElement("span");
            txt.textContent = tag;
            chip.appendChild(txt);
            if (!isOffline) {
                const rm = document.createElement("button");
                rm.type = "button";
                rm.className = "tag-chip-del";
                rm.setAttribute("aria-label", `Remove tag ${tag}`);
                rm.textContent = "×";
                rm.addEventListener("click", async () => {
                    tagError.textContent = "";
                    rm.disabled = true;
                    try {
                        const updated = (getNoteTagsMap().get(note.id) || []).filter((t) => t !== tag);
                        await saveTagsForNote(updated);
                        renderTags();
                    } catch (err) {
                        console.error(err);
                        tagError.textContent = "Could not remove tag.";
                        rm.disabled = false;
                    }
                });
                chip.appendChild(rm);
            }
            tagsList.appendChild(chip);
        }
    };
    renderTags();

    const tagRow = document.createElement("div");
    tagRow.className = "settings-btn-row";
    tagRow.style.flexWrap = "nowrap";

    const tagInput = document.createElement("input");
    tagInput.id = "info-tag-input";
    tagInput.type = "text";
    tagInput.className = "text-input";
    tagInput.maxLength = 24;
    tagInput.autocomplete = "off";
    tagInput.placeholder = isOffline ? "Online only" : "Add tag (max 24 chars)...";
    tagInput.disabled = isOffline;
    tagInput.style.flex = "1 1 auto";
    tagInput.style.minWidth = "0";
    tagInput.style.padding = "9px 12px";
    tagInput.style.fontSize = "14px";

    const addTagBtn = document.createElement("button");
    addTagBtn.id = "btn-info-add-tag";
    addTagBtn.type = "button";
    addTagBtn.className = "btn btn-tonal btn-sm";
    addTagBtn.textContent = "Add";
    addTagBtn.disabled = isOffline;

    const handleAddTag = async () => {
        if (state.mode === "offline") return;
        tagError.textContent = "";
        const val = tagInput.value.trim();
        if (!val) return;
        if (val.length > 24) {
            tagError.textContent = "Tags can be at most 24 characters.";
            return;
        }
        const existing = getNoteTagsMap().get(note.id) || [];
        if (existing.some((t) => t.toLowerCase() === val.toLowerCase())) {
            tagError.textContent = "Tag already added.";
            return;
        }
        if (existing.length >= 10) {
            tagError.textContent = "Maximum 10 tags per note.";
            return;
        }
        addTagBtn.disabled = true;
        tagInput.disabled = true;
        try {
            await saveTagsForNote([...existing, val]);
            tagInput.value = "";
            renderTags();
        } catch (err) {
            console.error(err);
            tagError.textContent = "Could not save tag.";
        } finally {
            addTagBtn.disabled = false;
            tagInput.disabled = false;
            tagInput.focus();
        }
    };

    addTagBtn.addEventListener("click", handleAddTag);
    tagInput.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
            e.preventDefault();
            handleAddTag();
        }
    });

    tagRow.append(tagInput, addTagBtn);
    tagsSection.append(tagRow, tagError);
    body.appendChild(tagsSection);

    // Expiry Dates & Safe Calendar .ics Export section (#4)
    const expirySection = document.createElement("div");
    expirySection.id = "info-expiry-section";
    expirySection.className = "note-info-expiry-section";

    const expiryHeading = document.createElement("div");
    expiryHeading.className = "field-label";
    expiryHeading.textContent = "⏰ Expiry Dates";
    expirySection.appendChild(expiryHeading);

    const expiryList = document.createElement("div");
    expiryList.id = "info-expiry-list";
    expiryList.className = "info-expiry-list";
    expirySection.appendChild(expiryList);

    const expiryError = document.createElement("div");
    expiryError.className = "inline-error";

    const saveExpiriesForNote = async (nextList) => {
        const map = getNoteExpiriesMap();
        const obj = {};
        for (const [id, list] of map.entries()) obj[id] = list;
        if (nextList.length > 0) obj[note.id] = nextList;
        else delete obj[note.id];
        await persistSettingsJson({
            ...(state.settingsJson || DEFAULT_SETTINGS),
            note_expiries: obj,
        });
        renderSidebar();
    };

    const statusPillLabel = (status) => {
        if (status === "expired") return "Expired";
        if (status === "soon") return "Expiring soon";
        if (status === "upcoming") return "Upcoming";
        return "OK";
    };

    const autoDetectedExpiries = !isMedia && currentTextContent
        ? extractExpiriesFromText(currentTextContent)
        : [];

    const renderExpiries = () => {
        expiryList.textContent = "";
        const explicit = getNoteExpiriesMap().get(note.id) || [];
        const explicitDates = new Set(explicit.map((it) => it.date));
        const merged = [
            ...explicit.map((it, idx) => ({ ...it, source: "explicit", explicitIdx: idx })),
            ...autoDetectedExpiries
                .filter((it) => !explicitDates.has(it.date))
                .map((it) => ({ date: it.date, label: it.label || "Detected", source: "extracted", explicitIdx: -1 })),
        ];

        if (merged.length === 0) {
            const empty = document.createElement("span");
            empty.className = "muted small";
            empty.textContent = "No expiry dates saved or detected.";
            expiryList.appendChild(empty);
            return;
        }

        for (const item of merged) {
            const cls = classifyExpiry(item.date);
            const row = document.createElement("div");
            row.className = "expiry-row";
            row.dataset.date = item.date;
            row.dataset.source = item.source;

            const info = document.createElement("div");
            info.className = "expiry-row-info";

            const dateSpan = document.createElement("span");
            dateSpan.className = "expiry-row-date";
            dateSpan.textContent = item.date;

            const labelSpan = document.createElement("span");
            labelSpan.className = "expiry-row-label";
            labelSpan.textContent = item.source === "extracted" ? `${item.label} (detected)` : item.label;

            info.append(dateSpan, labelSpan);

            if (cls) {
                const pill = document.createElement("span");
                pill.className = `expiry-pill expiry-${cls.status}`;
                pill.textContent = statusPillLabel(cls.status);
                info.appendChild(pill);
            }

            const rowActions = document.createElement("div");
            rowActions.className = "expiry-row-actions";

            const icsBtn = document.createElement("button");
            icsBtn.type = "button";
            icsBtn.className = "btn btn-tonal btn-sm info-expiry-ics-btn";
            icsBtn.textContent = "Calendar Reminder (.ics)";
            icsBtn.addEventListener("click", () => {
                openCalendarIcsAfter = {
                    noteName: note.name,
                    isoDate: item.date,
                    label: item.label,
                };
                closeThisModal();
            });
            rowActions.appendChild(icsBtn);

            if (item.source === "explicit" && !isOffline) {
                const rmBtn = document.createElement("button");
                rmBtn.type = "button";
                rmBtn.className = "tag-chip-del info-expiry-del-btn";
                rmBtn.setAttribute("aria-label", `Remove expiry ${item.date}`);
                rmBtn.textContent = "×";
                rmBtn.addEventListener("click", async () => {
                    expiryError.textContent = "";
                    rmBtn.disabled = true;
                    try {
                        const cur = getNoteExpiriesMap().get(note.id) || [];
                        const updated = cur.filter((_, i) => i !== item.explicitIdx);
                        await saveExpiriesForNote(updated);
                        renderExpiries();
                    } catch (err) {
                        console.error(err);
                        expiryError.textContent = "Could not remove expiry date.";
                        rmBtn.disabled = false;
                    }
                });
                rowActions.appendChild(rmBtn);
            }

            row.append(info, rowActions);
            expiryList.appendChild(row);
        }
    };
    renderExpiries();

    const expiryForm = document.createElement("div");
    expiryForm.className = "expiry-add-row";

    const expiryDateInput = document.createElement("input");
    expiryDateInput.id = "info-expiry-date";
    expiryDateInput.type = "date";
    expiryDateInput.className = "text-input";
    expiryDateInput.setAttribute("aria-label", "Expiry date");
    expiryDateInput.disabled = isOffline;

    const expiryLabelInput = document.createElement("input");
    expiryLabelInput.id = "info-expiry-label";
    expiryLabelInput.type = "text";
    expiryLabelInput.className = "text-input";
    expiryLabelInput.maxLength = 48;
    expiryLabelInput.autocomplete = "off";
    expiryLabelInput.placeholder = isOffline ? "Online only" : "Label (optional)...";
    expiryLabelInput.disabled = isOffline;

    const addExpiryBtn = document.createElement("button");
    addExpiryBtn.id = "btn-info-add-expiry";
    addExpiryBtn.type = "button";
    addExpiryBtn.className = "btn btn-tonal btn-sm";
    addExpiryBtn.textContent = "Add";
    addExpiryBtn.disabled = isOffline;

    const handleAddExpiry = async () => {
        if (state.mode === "offline") return;
        expiryError.textContent = "";
        const dateVal = expiryDateInput.value.trim();
        if (!isValidIsoDate(dateVal)) {
            expiryError.textContent = "Please choose a valid expiry date.";
            return;
        }
        const labelVal = expiryLabelInput.value.trim().slice(0, 48) || "Expiry";
        const existing = getNoteExpiriesMap().get(note.id) || [];
        if (existing.some((it) => it.date === dateVal && it.label.toLowerCase() === labelVal.toLowerCase())) {
            expiryError.textContent = "Expiry date already saved.";
            return;
        }
        if (existing.length >= 20) {
            expiryError.textContent = "Maximum 20 expiry dates per note.";
            return;
        }
        addExpiryBtn.disabled = true;
        expiryDateInput.disabled = true;
        expiryLabelInput.disabled = true;
        try {
            await saveExpiriesForNote([...existing, { date: dateVal, label: labelVal }]);
            expiryDateInput.value = "";
            expiryLabelInput.value = "";
            renderExpiries();
        } catch (err) {
            console.error(err);
            expiryError.textContent = "Could not save expiry date.";
        } finally {
            addExpiryBtn.disabled = false;
            expiryDateInput.disabled = false;
            expiryLabelInput.disabled = false;
        }
    };

    addExpiryBtn.addEventListener("click", handleAddExpiry);
    expiryLabelInput.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
            e.preventDefault();
            handleAddExpiry();
        }
    });

    expiryForm.append(expiryDateInput, expiryLabelInput, addExpiryBtn);
    expirySection.append(expiryForm, expiryError);
    body.appendChild(expirySection);

    // Linked From (Backlinks) section — scans normal cached/decrypted notes in RAM (skips locked Sensitive Notes)
    const backlinksSection = document.createElement("div");
    backlinksSection.id = "info-backlinks-section";
    backlinksSection.className = "note-info-backlinks-section";

    const backlinksHeading = document.createElement("div");
    backlinksHeading.className = "field-label";
    backlinksHeading.textContent = "🔗 Linked From (Backlinks)";
    backlinksSection.appendChild(backlinksHeading);

    const backlinksList = document.createElement("div");
    backlinksList.id = "info-backlinks-list";
    backlinksList.className = "info-backlinks-list";
    const loadingBl = document.createElement("span");
    loadingBl.className = "muted small";
    loadingBl.textContent = "Scanning notes…";
    backlinksList.appendChild(loadingBl);
    backlinksSection.appendChild(backlinksList);
    body.appendChild(backlinksSection);

    collectNormalNoteTextsForBacklinks({ excludeId: note.id })
        .then((notesWithText) => {
            if (!backlinksList.isConnected) return;
            backlinksList.textContent = "";
            const backlinks = findBacklinks(note.name, notesWithText);
            if (backlinks.length === 0) {
                const empty = document.createElement("span");
                empty.className = "muted small";
                empty.textContent = "No other notes link here.";
                backlinksList.appendChild(empty);
                return;
            }
            for (const bl of backlinks) {
                const btn = document.createElement("button");
                btn.type = "button";
                btn.className = "backlink-item";
                btn.dataset.noteName = bl.name;
                btn.textContent = `↗ ${bl.name}`;
                btn.addEventListener("click", () => {
                    jumpToNoteAfter = bl.name;
                    closeThisModal();
                });
                backlinksList.appendChild(btn);
            }
        })
        .catch(() => {
            if (!backlinksList.isConnected) return;
            backlinksList.textContent = "";
            const errSpan = document.createElement("span");
            errSpan.className = "muted small";
            errSpan.textContent = "Could not scan backlinks.";
            backlinksList.appendChild(errSpan);
        });

    await buildModal({
        title: "Note Info & Actions",
        body,
        buttons: [{ label: "Close", value: true, primary: true, variant: "btn-filled", isCancel: true }],
    });

    if (jumpToNoteAfter) {
        selectNoteByName(jumpToNoteAfter);
    } else if (duplicateNoteAfter) {
        await duplicateNote(note);
    } else if (convertToSensitiveAfter) {
        await openSensitivityActionModal(note, "to-sensitive");
    } else if (changeNotePasswordAfter) {
        await openSensitivityActionModal(note, "change-password");
    } else if (convertToNormalAfter) {
        await openSensitivityActionModal(note, "to-normal");
    } else if (openRevisionsAfter) {
        await openRevisionsModal(note);
    } else if (openDeadDropAfter) {
        await openDeadDropModal(note, currentTextContent);
    } else if (openSaveTemplateAfter) {
        await openSaveTemplateModal(note, currentTextContent);
    } else if (openConvertLoginAfter) {
        await openLoginConvertModal(note, currentTextContent);
    } else if (openCalendarIcsAfter) {
        await openCalendarIcsModal(openCalendarIcsAfter);
    }
}

async function openSensitivityActionModal(note, action) {
    if (!note || !current || current.id !== note.id || state.mode === "offline") return;

    const isToSensitive = action === "to-sensitive";
    const isChangePassword = action === "change-password";
    const isToNormal = action === "to-normal";
    if (!isToSensitive && !isChangePassword && !isToNormal) return;

    const title = isToSensitive
        ? "Convert to Sensitive Note"
        : isChangePassword
            ? "Change Note Password"
            : "Convert to Normal Note";
    const okLabel = isToSensitive
        ? "Convert to Sensitive"
        : isChangePassword
            ? "Update Password"
            : "Convert to Normal";

    const introText = isToSensitive
        ? `Add an extra per-note password to "${note.name}". You will need to enter this password every time you open this note.`
        : isChangePassword
            ? `Re-encrypt "${note.name}" with a new per-note password.`
            : `Remove the extra per-note password from "${note.name}". It will remain protected by your Master Password and re-enable in-RAM search for text notes.`;

    const warningText = isToSensitive
        ? "Keep this password safe: if you forget it, this note can NOT be recovered " +
          "(recovery codes only restore your master password, not note passwords). " +
          "For security, converting replaces this note with a new Google Drive file and permanently clears prior Google Drive \"Previous Versions\"."
        : isChangePassword
            ? "Keep your new password safe: if you forget it, this note can NOT be recovered " +
              "(recovery codes only restore your master password, not note passwords). " +
              "For security, this replaces the Google Drive file so prior \"Previous Versions\" encrypted with the old password are permanently deleted."
            : "For security, this replaces the Google Drive file and permanently clears prior Google Drive \"Previous Versions\". " +
              "Enter the current note password to confirm.";

    const body = document.createElement("div");
    body.id = "note-sensitivity-modal";
    body.className = "modal-text note-sensitivity-modal";

    const intro = document.createElement("p");
    intro.className = "note-sensitivity-intro";
    intro.textContent = introText;
    body.appendChild(intro);

    const warn = document.createElement("div");
    warn.className = "modal-warning";
    warn.textContent = warningText;
    body.appendChild(warn);

    if (isToSensitive && isScratchpadNoteEntry(note, state.settingsJson, entries)) {
        const spNotice = document.createElement("div");
        spNotice.className = "sensitivity-scratchpad-notice";
        spNotice.setAttribute("role", "note");
        spNotice.textContent =
            "This note is currently your Quick Scratchpad. Converting it to a Sensitive Note will detach it from Quick Scratchpad (your next Quick Scratchpad capture will create a fresh normal Scratchpad note).";
        body.appendChild(spNotice);
    }

    const pwHeaderRow = document.createElement("div");
    pwHeaderRow.className = "sensitivity-modal-pw-row";

    const pwHeaderLabel = document.createElement("span");
    pwHeaderLabel.className = "sensitivity-modal-pw-label";
    pwHeaderLabel.textContent = isToNormal ? "Note Password" : "Note Passwords";

    const togglePwBtn = document.createElement("button");
    togglePwBtn.id = "btn-sens-toggle-pw";
    togglePwBtn.type = "button";
    togglePwBtn.className = "btn btn-tonal btn-sm sensitivity-modal-toggle-btn";
    togglePwBtn.setAttribute("aria-pressed", "false");
    togglePwBtn.textContent = isToNormal ? "Show password" : "Show passwords";

    pwHeaderRow.append(pwHeaderLabel, togglePwBtn);
    body.appendChild(pwHeaderRow);

    const fieldsWrap = document.createElement("div");
    fieldsWrap.className = "sensitivity-modal-fields";

    const inputs = [];
    const makeField = ({ id, labelText, placeholder, autocomplete }) => {
        const wrap = document.createElement("div");
        wrap.className = "sensitivity-modal-field";
        const lbl = document.createElement("label");
        lbl.htmlFor = id;
        lbl.textContent = labelText;
        const input = document.createElement("input");
        input.id = id;
        input.type = "password";
        input.autocomplete = autocomplete;
        input.spellcheck = false;
        input.className = "text-input pwd-input";
        input.placeholder = placeholder;
        wrap.append(lbl, input);
        fieldsWrap.appendChild(wrap);
        inputs.push(input);
        return input;
    };

    const currentPwdInput = (isChangePassword || isToNormal)
        ? makeField({
            id: "sens-current-pwd",
            labelText: "Current note password",
            placeholder: "Enter current note password",
            autocomplete: "off",
        })
        : null;

    const newPwdInput = (isToSensitive || isChangePassword)
        ? makeField({
            id: "sens-new-pwd",
            labelText: "New note password",
            placeholder: "At least 8 characters",
            autocomplete: "new-password",
        })
        : null;

    const confirmPwdInput = (isToSensitive || isChangePassword)
        ? makeField({
            id: "sens-confirm-pwd",
            labelText: "Confirm new note password",
            placeholder: "Re-enter new note password",
            autocomplete: "new-password",
        })
        : null;

    body.appendChild(fieldsWrap);

    const errEl = document.createElement("div");
    errEl.id = "sens-error";
    errEl.className = "inline-error";
    errEl.setAttribute("role", "alert");
    body.appendChild(errEl);

    let showPasswords = false;
    togglePwBtn.addEventListener("click", () => {
        showPasswords = !showPasswords;
        togglePwBtn.setAttribute("aria-pressed", String(showPasswords));
        togglePwBtn.textContent = showPasswords
            ? (isToNormal ? "Hide password" : "Hide passwords")
            : (isToNormal ? "Show password" : "Show passwords");
        for (const inp of inputs) {
            inp.type = showPasswords ? "text" : "password";
        }
    });

    setTimeout(() => {
        if (inputs[0]) inputs[0].focus();
    }, 0);

    let busy = false;
    const setControlsDisabled = (disabled) => {
        for (const inp of inputs) inp.disabled = disabled;
        togglePwBtn.disabled = disabled;
        const card = body.closest(".modal-card");
        if (card) {
            card.querySelectorAll(".modal-actions .btn").forEach((b) => {
                b.disabled = disabled;
            });
        }
    };

    const submit = () => {
        if (busy) return undefined;
        errEl.textContent = "";
        const currentPassword = currentPwdInput ? currentPwdInput.value : "";
        const newPassword = newPwdInput ? newPwdInput.value : "";
        const confirmPassword = confirmPwdInput ? confirmPwdInput.value : "";

        const validationErr = validateSensitivityTransitionInputs({
            action,
            currentPassword,
            newPassword,
            confirmPassword,
        });
        if (validationErr) {
            errEl.textContent = validationErr;
            if (currentPwdInput && !currentPassword) currentPwdInput.focus();
            else if (newPwdInput) newPwdInput.focus();
            return undefined;
        }

        busy = true;
        setControlsDisabled(true);
        return (async () => {
            try {
                const res = await executeNoteSensitivityTransition({
                    note,
                    action,
                    currentPassword,
                    newPassword,
                });
                if (res && res.ok) return res;
                busy = false;
                setControlsDisabled(false);
                errEl.textContent = (res && res.error) || "Could not update Sensitive Protection.";
                if (currentPwdInput && res && res.wrongCurrentPassword) {
                    currentPwdInput.focus();
                    currentPwdInput.select();
                }
                return undefined;
            } catch (err) {
                console.error("Sensitive protection transition failed", err);
                busy = false;
                setControlsDisabled(false);
                errEl.textContent = (err && err.message) || "Could not update Sensitive Protection. Please try again.";
                return undefined;
            }
        })();
    };

    const modalPromise = buildModal({
        title,
        body,
        buttons: [
            { label: "Cancel", value: null, variant: "btn-tonal", isCancel: true },
            { label: okLabel, variant: "btn-filled", onClick: submit },
        ],
    });

    inputs.forEach((inp, idx) => {
        inp.addEventListener("keydown", (e) => {
            if (e.key !== "Enter") return;
            e.preventDefault();
            if (busy) return;
            const nextInput = inputs[idx + 1];
            if (nextInput && !nextInput.value) {
                nextInput.focus();
                return;
            }
            const card = inp.closest(".modal-card");
            const okBtn = card && card.querySelectorAll(".modal-actions .btn")[1];
            if (okBtn && !okBtn.disabled) okBtn.click();
        });
    });

    const outcome = await modalPromise;
    if (!outcome || !outcome.ok) return;

    if (outcome.oldDeleteFailed) {
        await showAlert(
            "The note was updated successfully, but the previous Google Drive file could not be deleted automatically. " +
                "Please check your Google Drive folder and remove any duplicate old copy.",
            "Cleanup warning"
        );
    } else if (isToSensitive) {
        await flashStatus(
            outcome.detachedScratchpad
                ? "Converted to Sensitive Note (Quick Scratchpad detached)"
                : "Converted to Sensitive Note",
            1600
        );
    } else if (isChangePassword) {
        await flashStatus("Note password updated", 1400);
    } else {
        await flashStatus("Converted to Normal Note", 1400);
    }
}

async function executeNoteSensitivityTransition({
    note,
    action,
    currentPassword = "",
    newPassword = "",
}) {
    if (state.mode === "offline") {
        return { ok: false, error: "Connect & Sync Google to change Sensitive Protection." };
    }
    const fp = filePassword();
    if (!fp || !state.folders || !state.folders.entries) {
        return { ok: false, error: "Vault is not ready. Please reconnect and try again." };
    }
    if (!note || !current || current.id !== note.id) {
        return { ok: false, error: "The active note changed before conversion started." };
    }

    const oldId = note.id;
    const targetSensitive = action === "to-sensitive" || action === "change-password";
    const isMedia = isMediaType(note.meta);
    const wasEditMode = !isMedia && editMode;
    const wasScratchpad = action === "to-sensitive" && isScratchpadNoteEntry(note, state.settingsJson, entries);

    const statusLabel = action === "to-sensitive"
        ? "Converting to Sensitive Note..."
        : action === "change-password"
            ? "Updating note password..."
            : "Converting to Normal Note...";

    return withStatus(statusLabel, async () => {
        // Step 0: Fetch authoritative Drive ciphertext and verify currentPassword when required.
        const driveCipher = await downloadText(oldId);
        const stored = decryptData(driveCipher, fp);

        let decryptedMedia = null;
        if (action === "change-password" || action === "to-normal") {
            const innerCipher = unwrapSensitive(stored);
            if (!innerCipher) {
                return {
                    ok: false,
                    error: "This note does not contain a valid sensitive envelope on Google Drive.",
                };
            }
            try {
                decryptedMedia = decryptData(innerCipher, currentPassword);
            } catch (_) {
                return {
                    ok: false,
                    wrongCurrentPassword: true,
                    error: "Current note password is incorrect.",
                };
            }
        } else {
            if (isSensitiveContent(stored)) {
                return {
                    ok: false,
                    error: "This note is already a Sensitive Note on Google Drive. Please refresh.",
                };
            }
            decryptedMedia = stored;
        }

        // Resolve authoritative plaintext / data: URL content.
        let rawContent;
        let baseMeta = note.meta || {};
        if (isMedia) {
            if (note.meta && note.meta.FileType) {
                rawContent = decryptedMedia;
            } else {
                const parsed = parseNote(decryptedMedia);
                baseMeta = parsed.meta || baseMeta;
                rawContent = parsed.content;
            }
        } else {
            rawContent = readEditorContent();
        }

        const stamp = nowStamp();
        const targetMeta = buildConvertedNoteMeta(baseMeta, {
            targetSensitive,
            isMedia,
            fallbackFileType: (baseMeta && baseMeta.FileType) || "UNKNOWN",
            stamp,
        });

        // Encrypt & self-verify round-trip in RAM before touching Google Drive.
        const sealed = targetSensitive
            ? wrapSensitive(encryptVerified(rawContent, newPassword))
            : rawContent;
        const outerCipher = encryptData(sealed, fp);
        const verifyOuter = decryptData(outerCipher, fp);
        if (isSensitiveContent(verifyOuter) !== targetSensitive) {
            throw new Error("Encryption self-verification failed.");
        }
        if (targetSensitive) {
            const verifyInner = unwrapSensitive(verifyOuter);
            if (!verifyInner || decryptData(verifyInner, newPassword) !== rawContent) {
                throw new Error("Sensitive encryption self-verification failed.");
            }
        } else if (verifyOuter !== rawContent) {
            throw new Error("Normal encryption self-verification failed.");
        }
        const cipherBytes = utf8Encoder.encode(outerCipher).byteLength;

        // Step 1: Create new clean-slate Drive file under Entries.
        const created = await createTextFile(note.name, outerCipher, state.folders.entries, targetMeta);
        const newId = created && created.id;
        if (!newId) {
            throw new Error("Google Drive did not return a file ID for the converted note.");
        }

        // Step 2: Fetch freshest remote settings.json, remap oldId -> newId (and detach Scratchpad if converting to Sensitive).
        let detachedScratchpad = wasScratchpad;
        try {
            let freshSettings = state.settingsJson || DEFAULT_SETTINGS;
            if (state.folders.config) {
                try {
                    const sf = await findChild(state.folders.config, SETTINGS_FILE_NAME);
                    if (sf && sf.id) {
                        const remoteCipher = await downloadText(sf.id);
                        const parsed = JSON.parse(decryptData(remoteCipher, fp));
                        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
                            freshSettings = parsed;
                        }
                    }
                } catch (readErr) {
                    console.warn("Could not read remote settings.json before remap; using local state", readErr);
                }
            }
            const remap = remapSettingsForNoteReplacement(freshSettings, oldId, newId, {
                detachScratchpad: targetSensitive,
            });
            if (remap.detachedScratchpad) detachedScratchpad = true;
            if (remap.changed) {
                await persistSettingsJson(remap.settings, { silent: true });
            }
        } catch (settingsErr) {
            // Rollback newly created Drive file so oldId remains 100% untouched.
            await deleteFile(newId).catch(() => {});
            throw settingsErr;
        }

        // Step 3: Permanently delete oldId on Google Drive (bypasses Trash; clears unprotected/old-password revisions).
        let oldDeleteFailed = false;
        try {
            await deleteFile(oldId);
        } catch (delErr) {
            if (!(delErr && delErr.status === 404)) {
                console.error("Failed to delete old Drive file during sensitivity conversion", delErr);
                oldDeleteFailed = true;
            }
        }

        // Step 4: Purge old draft & local cache entry, write-through cache newId.
        cancelDraftAutosave();
        lastDraftedKey = null;
        hideDraftRecoveryBanner();
        hideRemoteEditConflictBanner();
        await purgeNoteDraft(oldId);

        if (state.mode === "online" && state.trustedDevice) {
            state.lastSyncAt = Date.now();
            await cacheDeletedNote({
                accountKey: state.activeAccountKey,
                filePassword: fp,
                id: oldId,
            }).catch(() => {});
        }
        await writeThroughUpsert(newId, note.name, targetMeta, outerCipher);

        // Step 5: Update in-RAM entries, recentNoteIds, current, and RAM search caches.
        const modifiedIso = (created && created.modifiedTime) || new Date().toISOString();
        const newEntry = {
            id: newId,
            name: note.name,
            meta: targetMeta,
            appProperties: targetMeta,
            cached: true,
            skipReason: null,
            localKey: null,
            size: cipherBytes,
            modifiedTime: modifiedIso,
        };
        const oldIdx = entries.findIndex((e) => e.id === oldId);
        if (oldIdx !== -1) {
            entries[oldIdx] = newEntry;
        } else {
            entries.push(newEntry);
        }

        if (Array.isArray(state.recentNoteIds)) {
            const seenRecent = new Set();
            const remappedRecent = [];
            for (const id of state.recentNoteIds) {
                const mapped = id === oldId ? newId : id;
                if (!mapped || seenRecent.has(mapped)) continue;
                seenRecent.add(mapped);
                remappedRecent.push(mapped);
            }
            state.recentNoteIds = remappedRecent;
        }
        if (sidebarSelectedIds.has(oldId)) {
            sidebarSelectedIds.delete(oldId);
            sidebarSelectedIds.add(newId);
        }

        notePlainTextCache.delete(oldId);
        if (state.ramNoteTexts) state.ramNoteTexts.delete(oldId);

        current = {
            id: newId,
            name: note.name,
            meta: targetMeta,
            sensitive: targetSensitive,
            notePassword: targetSensitive ? newPassword : null,
            cached: true,
            skipReason: null,
            localKey: null,
            approxBytes: cipherBytes,
            modifiedTime: modifiedIso,
            baseModifiedTime: modifiedIso,
            baseMd5Checksum: null,
            baseContentHash: null,
            pendingOfflineSync: false,
        };
        state.currentNoteId = newId;
        sensitiveHiddenAt = null;

        if (targetSensitive) {
            notePlainTextCache.delete(newId);
            if (state.ramNoteTexts) state.ramNoteTexts.delete(newId);
        } else if (!isMedia) {
            notePlainTextCache.set(newId, htmlToPlainText(rawContent));
            if (state.ramNoteTexts) state.ramNoteTexts.set(newId, rawContent);
        }

        // Step 6: Refresh UI and keep the converted note open cleanly.
        sortEntries();
        rebuildSelect(note.name);
        shownSelection = note.name;
        if (isMedia) {
            displayNote(targetMeta, rawContent);
            savedContentHash = null;
            savedContentHtml = null;
            dirty = false;
            disarmUnsavedGuards();
            setEditMode(false);
        } else {
            savedContentHtml = rawContent;
            await snapshotContentHash();
            current.baseContentHash = savedContentHash;
            dirty = false;
            disarmUnsavedGuards();
            editMode = wasEditMode;
        }
        updateButtons();

        return { ok: true, oldId, newId, oldDeleteFailed, detachedScratchpad, action };
    });
}

function closeSaveTemplateModal() {
    if (typeof activeSaveTplClose === "function") {
        const fn = activeSaveTplClose;
        activeSaveTplClose = null;
        try {
            fn();
        } catch (_) {
            // ignore
        }
    }
    const existing = document.getElementById("save-template-modal");
    if (existing) {
        try {
            if (existing.open && typeof existing.close === "function") existing.close();
            existing.returnValue = "";
        } catch (_) {
            // ignore
        }
        existing.remove();
    }
}

async function openSaveTemplateModal(note, rawHtml) {
    if (!note || state.mode !== "online" || isMediaType(note.meta)) return;
    if (isMarkedSensitive(note.meta) && (!note.sensitive || !note.notePassword)) return;

    closeSaveTemplateModal();

    const sourceHtml = typeof rawHtml === "string" ? rawHtml : "";
    const secretScan = detectTemplateSecrets(sourceHtml);

    const dialog = document.createElement("dialog");
    dialog.id = "save-template-modal";
    dialog.className = "modal-dialog save-template-dialog";
    dialog.setAttribute("aria-labelledby", "save-tpl-title");

    const card = document.createElement("div");
    card.className = "native-modal-card";

    const title = document.createElement("h1");
    title.id = "save-tpl-title";
    title.className = "modal-title";
    title.textContent = "Save as Custom Template";
    card.appendChild(title);

    const nameLabel = document.createElement("label");
    nameLabel.className = "field-label";
    nameLabel.setAttribute("for", "save-tpl-name");
    nameLabel.textContent = "Template Name";

    const nameInput = document.createElement("input");
    nameInput.id = "save-tpl-name";
    nameInput.type = "text";
    nameInput.className = "text-input";
    nameInput.maxLength = 60;
    nameInput.autocomplete = "off";
    nameInput.placeholder = "e.g. Server Credentials";
    nameInput.value = String(note.name || "").trim().slice(0, 60);
    card.append(nameLabel, nameInput);

    let stripCheckbox = null;
    if (secretScan && secretScan.hasSecrets) {
        const warnBox = document.createElement("div");
        warnBox.id = "save-tpl-secret-warning";
        warnBox.className = "auth-notice is-warning";
        warnBox.setAttribute("role", "status");

        const warnTitle = document.createElement("strong");
        const cnt = typeof secretScan.count === "number" ? secretScan.count : secretScan.warnings.length;
        warnTitle.textContent = `Potential secrets detected (${cnt}):`;
        warnBox.appendChild(warnTitle);

        const warnList = document.createElement("ul");
        warnList.className = "save-tpl-warning-list";
        for (const msg of secretScan.warnings || []) {
            const li = document.createElement("li");
            li.textContent = String(msg);
            warnList.appendChild(li);
        }
        warnBox.appendChild(warnList);
        card.appendChild(warnBox);

        const stripRow = document.createElement("label");
        stripRow.className = "checkbox-row save-tpl-strip-row";

        stripCheckbox = document.createElement("input");
        stripCheckbox.id = "save-tpl-strip-secrets";
        stripCheckbox.type = "checkbox";
        stripCheckbox.checked = true;

        const stripText = document.createElement("span");
        stripText.textContent = "Replace detected secrets with safe placeholders";

        stripRow.append(stripCheckbox, stripText);
        card.appendChild(stripRow);
    }

    const errorEl = document.createElement("p");
    errorEl.id = "save-tpl-error";
    errorEl.className = "error-msg inline-error";
    errorEl.setAttribute("role", "alert");
    errorEl.hidden = true;
    card.appendChild(errorEl);

    const actions = document.createElement("div");
    actions.className = "modal-actions";

    const cancelBtn = document.createElement("button");
    cancelBtn.id = "btn-save-tpl-cancel";
    cancelBtn.type = "button";
    cancelBtn.className = "btn btn-tonal";
    cancelBtn.textContent = "Cancel";

    const confirmBtn = document.createElement("button");
    confirmBtn.id = "btn-save-tpl-confirm";
    confirmBtn.type = "button";
    confirmBtn.className = "btn btn-filled btn-primary";
    confirmBtn.textContent = "Save Template";

    actions.append(cancelBtn, confirmBtn);
    card.appendChild(actions);
    dialog.appendChild(card);

    let closed = false;
    let saving = false;

    const setError = (msg) => {
        if (!msg) {
            errorEl.textContent = "";
            errorEl.hidden = true;
            return;
        }
        errorEl.textContent = msg;
        errorEl.hidden = false;
    };

    const cleanup = () => {
        if (closed) return;
        closed = true;
        if (activeSaveTplClose === cleanup) activeSaveTplClose = null;
        try {
            if (dialog.open && typeof dialog.close === "function") dialog.close();
            dialog.returnValue = "";
        } catch (_) {
            // ignore
        }
        dialog.remove();
    };

    activeSaveTplClose = cleanup;

    dialog.addEventListener("cancel", (ev) => {
        if (saving) {
            ev.preventDefault();
            return;
        }
        ev.preventDefault();
        cleanup();
    });

    dialog.addEventListener("close", () => {
        cleanup();
    });

    cancelBtn.addEventListener("click", () => {
        if (saving) return;
        cleanup();
    });

    const handleConfirm = async () => {
        if (saving || closed) return;
        if (state.mode !== "online") {
            setError("Connect & Sync Google to save custom templates.");
            return;
        }
        setError("");
        const candidateName = nameInput.value.trim();
        let candidateHtml = sourceHtml;
        if (stripCheckbox && stripCheckbox.checked && secretScan && secretScan.hasSecrets) {
            candidateHtml = stripTemplateSecrets(candidateHtml);
        }
        candidateHtml = sanitizeHtml(candidateHtml);

        const existing = normalizeCustomTemplates(state.settingsJson && state.settingsJson.custom_templates);
        const validation = validateCustomTemplate(
            { name: candidateName, html: candidateHtml },
            existing
        );
        if (!validation.ok) {
            setError(validation.error || "Could not validate custom template.");
            nameInput.focus();
            return;
        }

        saving = true;
        confirmBtn.disabled = true;
        cancelBtn.disabled = true;
        nameInput.disabled = true;
        if (stripCheckbox) stripCheckbox.disabled = true;
        try {
            await persistSettingsJson({
                ...(state.settingsJson || DEFAULT_SETTINGS),
                custom_templates: [...existing, validation.template],
            });
            saving = false;
            cleanup();
            await flashStatus("Custom template saved", 1400);
        } catch (err) {
            console.error("Failed to save custom template", err);
            saving = false;
            confirmBtn.disabled = false;
            cancelBtn.disabled = false;
            nameInput.disabled = false;
            if (stripCheckbox) stripCheckbox.disabled = false;
            setError("Could not save custom template. Check your connection and try again.");
        }
    };

    confirmBtn.addEventListener("click", handleConfirm);
    nameInput.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") {
            ev.preventDefault();
            handleConfirm();
        }
    });

    document.body.appendChild(dialog);
    if (typeof dialog.showModal === "function") {
        dialog.showModal();
    } else {
        dialog.setAttribute("open", "");
    }
    nameInput.focus();
    nameInput.select();
}

// --- Phase 3 Wave 8: Single-Note "Structure as Login" Converter --------------

function closeLoginConvertModal() {
    if (typeof activeLoginConvertClose === "function") {
        const fn = activeLoginConvertClose;
        activeLoginConvertClose = null;
        try {
            fn();
        } catch (_) {
            // ignore
        }
    }
    const existing = document.getElementById("login-convert-modal");
    if (existing) {
        try {
            existing.returnValue = "";
            if (existing.open && typeof existing.close === "function") existing.close();
        } catch (_) {
            // ignore
        }
        existing.remove();
    }
}

const LC_FIELD_BADGE_LABELS = Object.freeze({
    website: "Website",
    username: "Username",
    password: "Password",
    totp: "2FA",
});

const LC_ASSIGN_CHIPS = Object.freeze([
    { field: "website", label: "\u{1F310} Website" },
    { field: "username", label: "\u{1F464} Username" },
    { field: "password", label: "\u{1F511} Password" },
    { field: "totp", label: "\u{1F510} 2FA" },
]);

function truncateAssignSnippet(str, maxLen = 36) {
    const clean = String(str || "").replace(/\s+/g, " ").trim();
    if (clean.length <= maxLen) return clean;
    return clean.slice(0, maxLen - 1) + "\u2026";
}

function buildLoginCopyName(baseName) {
    const cleanBase = String(baseName || "Untitled").trim() || "Untitled";
    const existingLower = new Set(
        entries.map((e) => (typeof e?.name === "string" ? e.name.trim().toLowerCase() : ""))
    );
    let candidate = `${cleanBase} (Login)`;
    if (!existingLower.has(candidate.toLowerCase())) return candidate;
    let n = 2;
    while (existingLower.has(`${cleanBase} (Login ${n})`.toLowerCase())) {
        n++;
    }
    return `${cleanBase} (Login ${n})`;
}

/**
 * Shared interactive tap/highlight-to-assign UI controller powering both
 * `#login-convert-modal` (main.js) and `#batch-convert-modal` (settings.js).
 * Strictly zero innerHTML sinks; backed by `createInteractiveLoginMapper`.
 */
export function createInteractiveLoginMapperController({
    dialog,
    entriesListEl,
    notesLabelEl,
    notesPreviewEl,
    assignBarEl,
    onClearError = null,
    isBusy = () => false,
}) {
    let mapper = null;
    let selectedBlockIndex = -1;
    let selectedSubstring = "";
    let destroyed = false;
    let busyOverride = false;
    const pwRevealed = new Set();

    const clearError = () => {
        if (typeof onClearError === "function") onClearError();
    };
    const checkBusy = () => Boolean(busyOverride || destroyed || (typeof isBusy === "function" && isBusy()));

    // Build persistent interactive Note Lines list & Assign-As chip bar scaffolding.
    notesPreviewEl.textContent = "";
    const sourceLinesEl = document.createElement("div");
    sourceLinesEl.className = "lc-source-lines";
    sourceLinesEl.setAttribute("role", "listbox");
    sourceLinesEl.setAttribute("aria-label", "Note lines");
    notesPreviewEl.appendChild(sourceLinesEl);

    assignBarEl.textContent = "";
    assignBarEl.className = "lc-assign-bar";

    const assignHeadEl = document.createElement("div");
    assignHeadEl.className = "lc-assign-bar-head";

    const assignHintEl = document.createElement("span");
    assignHintEl.className = "lc-assign-hint";
    assignHintEl.textContent = "Tap a line or highlight text above to assign";

    const assignTargetEl = document.createElement("span");
    assignTargetEl.className = "lc-assign-target";
    assignTargetEl.textContent = "Assigning to: Login 1";

    assignHeadEl.append(assignHintEl, assignTargetEl);

    const assignChipsEl = document.createElement("div");
    assignChipsEl.className = "lc-assign-chips";

    const assignButtons = [];
    for (const spec of LC_ASSIGN_CHIPS) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn btn-tonal btn-xs btn-lc-assign";
        btn.dataset.assignField = spec.field;
        btn.textContent = spec.label;
        btn.disabled = true;
        // Prevent desktop mouse click from collapsing active text highlight before click runs.
        btn.addEventListener("mousedown", (ev) => {
            ev.preventDefault();
        });
        btn.addEventListener("click", () => {
            handleAssignField(spec.field);
        });
        assignChipsEl.appendChild(btn);
        assignButtons.push(btn);
    }

    const returnNotesBtn = document.createElement("button");
    returnNotesBtn.type = "button";
    returnNotesBtn.className = "btn btn-tonal btn-xs btn-lc-return-notes";
    returnNotesBtn.textContent = "\u21A9 Return to Notes";
    returnNotesBtn.disabled = true;
    returnNotesBtn.addEventListener("mousedown", (ev) => {
        ev.preventDefault();
    });
    returnNotesBtn.addEventListener("click", () => {
        handleReturnSelectedToNotes();
    });
    assignChipsEl.appendChild(returnNotesBtn);

    assignBarEl.append(assignHeadEl, assignChipsEl);

    const getClosestSourceLine = (node) => {
        if (!node) return null;
        const el = node.nodeType === Node.ELEMENT_NODE ? node : node.parentElement;
        if (!el || typeof el.closest !== "function") return null;
        const line = el.closest(".lc-source-line");
        return line && sourceLinesEl.contains(line) ? line : null;
    };

    const isInsideBadges = (node) => {
        if (!node) return false;
        const el = node.nodeType === Node.ELEMENT_NODE ? node : node.parentElement;
        return Boolean(el && typeof el.closest === "function" && el.closest(".lc-line-badges"));
    };

    const readLiveSubstringSelection = () => {
        if (!mapper) return null;
        const sel = typeof window.getSelection === "function" ? window.getSelection() : null;
        if (!sel || sel.isCollapsed || sel.rangeCount === 0) return null;
        const range = sel.getRangeAt(0);
        if (!range || range.collapsed) return null;

        const startLine = getClosestSourceLine(range.startContainer);
        const endLine = getClosestSourceLine(range.endContainer);
        if (!startLine || !endLine || startLine !== endLine) return null;
        if (startLine.classList.contains("is-image-block")) return null;
        if (isInsideBadges(range.startContainer) && isInsideBadges(range.endContainer)) return null;

        const trimmed = String(sel.toString() || "").trim();
        if (!trimmed) return null;

        const blockIndex = Number(startLine.dataset.blockIndex);
        if (!Number.isInteger(blockIndex) || blockIndex < 0) return null;

        const st = mapper.getState();
        const blk = st.blocks[blockIndex];
        if (!blk || blk.isImage) return null;

        const normFull = blk.text.trim().replace(/\s+/g, " ");
        const normSel = trimmed.replace(/\s+/g, " ");
        const isPartial = normSel !== normFull && normFull.includes(normSel);
        return {
            blockIndex,
            substring: isPartial ? trimmed : "",
        };
    };

    const updateActiveCardVisuals = () => {
        if (!mapper) return;
        const st = mapper.getState();
        const activeIdx = st.activeEntryIndex;
        const multi = st.entries.length > 1;
        const cards = entriesListEl.querySelectorAll(".lc-entry-card");
        cards.forEach((cardEl, idx) => {
            const isActive = idx === activeIdx;
            cardEl.classList.toggle("is-active-target", isActive);
            if (isActive) {
                cardEl.setAttribute("aria-current", "true");
            } else {
                cardEl.removeAttribute("aria-current");
            }
            const pill = cardEl.querySelector(".lc-active-pill");
            if (pill) {
                pill.hidden = !(multi && isActive);
            }
        });
        assignTargetEl.textContent = `Assigning to: Login ${activeIdx + 1}`;
    };

    const updateSelectionVisuals = () => {
        const rows = sourceLinesEl.querySelectorAll(".lc-source-line");
        rows.forEach((row) => {
            const idx = Number(row.dataset.blockIndex);
            const isSel = !row.classList.contains("is-image-block") && idx === selectedBlockIndex;
            row.classList.toggle("is-selected", isSel);
            row.setAttribute("aria-selected", String(isSel));
        });
    };

    const updateAssignBar = () => {
        if (!mapper) return;
        const st = mapper.getState();
        const busy = checkBusy();
        assignTargetEl.textContent = `Assigning to: Login ${st.activeEntryIndex + 1}`;

        const blk =
            selectedBlockIndex >= 0 && selectedBlockIndex < st.blocks.length
                ? st.blocks[selectedBlockIndex]
                : null;
        const validBlock = Boolean(blk && !blk.isImage);

        if (!validBlock) {
            assignHintEl.textContent = "Tap a line or highlight text above to assign";
            for (const btn of assignButtons) btn.disabled = true;
            returnNotesBtn.disabled = true;
            return;
        }

        const hasPartialSub = Boolean(selectedSubstring && selectedSubstring.trim() !== blk.text.trim());
        if (hasPartialSub) {
            assignHintEl.textContent =
                `Selected text: "${truncateAssignSnippet(selectedSubstring)}" (keeps rest of line in Notes:) \u2192 assign to:`;
        } else {
            assignHintEl.textContent =
                `Selected line: "${truncateAssignSnippet(blk.text)}" \u2192 assign to:`;
        }

        for (const btn of assignButtons) btn.disabled = busy;
        returnNotesBtn.disabled = busy || blk.assignments.length === 0;
    };

    const syncMapperToDomInputs = () => {
        if (!mapper) return;
        const st = mapper.getState();
        const cards = entriesListEl.querySelectorAll(".lc-entry-card");
        if (cards.length !== st.entries.length) {
            renderEntryCards();
            return;
        }
        st.entries.forEach((entry, idx) => {
            const cardEl = cards[idx];
            const setVal = (sel, val) => {
                const el = cardEl.querySelector(sel);
                if (el && el.value !== val) el.value = val;
            };
            setVal(".lc-label", entry.label || "");
            setVal(".lc-website", entry.website || "");
            setVal(".lc-username", entry.username || "");
            setVal(".lc-password", entry.password || "");
            setVal(".lc-totp", entry.totpRaw || "");
        });
        updateActiveCardVisuals();
    };

    const syncDomToMapper = () => {
        if (!mapper) return;
        const cards = entriesListEl.querySelectorAll(".lc-entry-card");
        let anyReturned = false;
        cards.forEach((cardEl, idx) => {
            const pairs = [
                [".lc-label", "label"],
                [".lc-website", "website"],
                [".lc-username", "username"],
                [".lc-password", "password"],
                [".lc-totp", "totp"],
            ];
            for (const [sel, field] of pairs) {
                const el = cardEl.querySelector(sel);
                if (!el) continue;
                const res = mapper.updateFieldManually(idx, field, el.value);
                if (res && Array.isArray(res.returnedBlockIndices) && res.returnedBlockIndices.length > 0) {
                    anyReturned = true;
                }
            }
        });
        if (anyReturned) {
            renderSourceLines();
            updateAssignBar();
        }
    };

    const renderSourceLines = () => {
        if (!mapper) return;
        const st = mapper.getState();
        const keptCount = st.remainingBlocks.length;
        notesLabelEl.textContent =
            `Note lines (tap a line or highlight text, then choose a field below) \u2014 ${keptCount} kept under Notes:`;

        sourceLinesEl.textContent = "";
        if (st.blocks.length === 0) {
            const emptyEl = document.createElement("div");
            emptyEl.className = "lc-notes-preview-line muted small";
            emptyEl.textContent = "No lines in this note.";
            sourceLinesEl.appendChild(emptyEl);
            return;
        }

        const multi = st.entries.length > 1;
        for (const blk of st.blocks) {
            const row = document.createElement("div");
            row.className = "lc-source-line";
            row.dataset.blockIndex = String(blk.blockIndex);
            row.tabIndex = 0;
            row.setAttribute("role", "option");

            const textSpan = document.createElement("span");
            textSpan.className = "lc-line-text";

            if (blk.isImage) {
                row.classList.add("is-image-block");
                row.setAttribute("aria-disabled", "true");
                row.setAttribute("aria-selected", "false");
                const isAudioOnly = /<audio\b/i.test(blk.html) && !/<img\b/i.test(blk.html);
                textSpan.textContent = isAudioOnly
                    ? "[Embedded audio \u2014 kept in Notes:]"
                    : "[Embedded image \u2014 kept in Notes:]";
                row.appendChild(textSpan);

                const rejectImageSelect = () => {
                    if (checkBusy()) return;
                    selectedBlockIndex = -1;
                    selectedSubstring = "";
                    updateSelectionVisuals();
                    updateAssignBar();
                };
                row.addEventListener("click", rejectImageSelect);
                row.addEventListener("keydown", (ev) => {
                    if (ev.key === "Enter" || ev.key === " ") {
                        ev.preventDefault();
                        rejectImageSelect();
                    }
                });
            } else {
                textSpan.textContent = blk.text;
                row.appendChild(textSpan);

                if (blk.assignments.length > 0) {
                    row.classList.add("is-assigned");
                    const badgesWrap = document.createElement("span");
                    badgesWrap.className = "lc-line-badges";
                    for (const assign of blk.assignments) {
                        const badge = document.createElement("span");
                        badge.className = "lc-line-badge";
                        const fieldLabel = LC_FIELD_BADGE_LABELS[assign.field] || assign.field;
                        badge.textContent = multi
                            ? `Login ${assign.entryIndex + 1} \u00b7 ${fieldLabel}`
                            : fieldLabel;
                        badgesWrap.appendChild(badge);
                    }
                    row.appendChild(badgesWrap);
                }

                const isSelected = blk.blockIndex === selectedBlockIndex;
                row.classList.toggle("is-selected", isSelected);
                row.setAttribute("aria-selected", String(isSelected));

                row.addEventListener("click", () => {
                    if (checkBusy()) return;
                    const liveSel = readLiveSubstringSelection();
                    if (liveSel && liveSel.blockIndex === blk.blockIndex && liveSel.substring) {
                        selectedBlockIndex = blk.blockIndex;
                        selectedSubstring = liveSel.substring;
                    } else {
                        selectedBlockIndex = blk.blockIndex;
                        selectedSubstring = "";
                    }
                    updateSelectionVisuals();
                    updateAssignBar();
                });

                row.addEventListener("keydown", (ev) => {
                    if (ev.key === "Enter" || ev.key === " ") {
                        ev.preventDefault();
                        if (checkBusy()) return;
                        if (selectedBlockIndex === blk.blockIndex && !selectedSubstring) {
                            selectedBlockIndex = -1;
                        } else {
                            selectedBlockIndex = blk.blockIndex;
                        }
                        selectedSubstring = "";
                        updateSelectionVisuals();
                        updateAssignBar();
                    }
                });
            }

            sourceLinesEl.appendChild(row);
        }
    };

    const buildEntryCard = (entry, idx, totalCount, activeEntryIndex, initialAutofocus) => {
        const card = document.createElement("div");
        card.className = "lc-entry-card" + (idx === activeEntryIndex ? " is-active-target" : "");
        card.dataset.entryIndex = String(idx);
        if (idx === activeEntryIndex) card.setAttribute("aria-current", "true");

        const activateThisCard = () => {
            if (!mapper || checkBusy()) return;
            if (mapper.getState().activeEntryIndex !== idx) {
                mapper.setActiveEntry(idx);
                updateActiveCardVisuals();
            }
        };
        card.addEventListener("click", activateThisCard);
        card.addEventListener("focusin", activateThisCard);

        const header = document.createElement("div");
        header.className = "lc-entry-header";

        const titleWrap = document.createElement("div");
        titleWrap.className = "lc-entry-title-wrap";

        const title = document.createElement("span");
        title.className = "lc-entry-title";
        title.textContent = `Login #${idx + 1}`;

        const activePill = document.createElement("span");
        activePill.className = "lc-active-pill";
        activePill.textContent = "Target";
        activePill.hidden = !(totalCount > 1 && idx === activeEntryIndex);

        titleWrap.append(title, activePill);

        const removeBtn = document.createElement("button");
        removeBtn.type = "button";
        removeBtn.className = "btn btn-tonal btn-xs lc-remove-entry";
        removeBtn.textContent = "Remove";
        removeBtn.disabled = checkBusy();
        removeBtn.addEventListener("click", (ev) => {
            ev.stopPropagation();
            if (!mapper || checkBusy()) return;
            syncDomToMapper();
            const curCount = mapper.getState().entries.length;
            if (curCount === 1) {
                pwRevealed.clear();
            } else {
                const nextRevealed = new Set();
                for (const rIdx of pwRevealed) {
                    if (rIdx < idx) nextRevealed.add(rIdx);
                    else if (rIdx > idx) nextRevealed.add(rIdx - 1);
                }
                pwRevealed.clear();
                for (const rIdx of nextRevealed) pwRevealed.add(rIdx);
            }
            mapper.removeEntry(idx);
            renderEntryCards();
            renderSourceLines();
            updateAssignBar();
            clearError();
        });

        header.append(titleWrap, removeBtn);

        const grid = document.createElement("div");
        grid.className = "lc-field-grid";

        const wireManualInput = (inputEl, fieldName) => {
            inputEl.addEventListener("input", () => {
                if (!mapper) return;
                clearError();
                const res = mapper.updateFieldManually(idx, fieldName, inputEl.value);
                if (res && Array.isArray(res.returnedBlockIndices) && res.returnedBlockIndices.length > 0) {
                    renderSourceLines();
                    updateAssignBar();
                }
            });
        };

        const makeField = (labelText, clsName, fieldName, value, placeholder, opts = {}) => {
            const wrap = document.createElement("div");
            wrap.className = "lc-field" + (opts.full ? " lc-field-full" : "");
            const lbl = document.createElement("label");
            lbl.textContent = labelText;
            const input = document.createElement("input");
            input.type = opts.type || "text";
            input.className = `text-input ${clsName}`;
            input.autocomplete = opts.autocomplete || "off";
            input.spellcheck = false;
            input.placeholder = placeholder;
            input.value = typeof value === "string" ? value : "";
            if (opts.autofocus) input.setAttribute("autofocus", "");
            wireManualInput(input, fieldName);
            wrap.append(lbl, input);
            return { wrap, input };
        };

        const labelField = makeField("Label", "lc-label", "label", entry?.label || "", "e.g. Personal, Work");
        const websiteField = makeField("Website", "lc-website", "website", entry?.website || "", "https://example.com", {
            autofocus: Boolean(initialAutofocus && idx === 0),
        });

        const usernameWrap = document.createElement("div");
        usernameWrap.className = "lc-field";
        const usernameLabel = document.createElement("label");
        usernameLabel.textContent = "Username / Email";
        const usernameRow = document.createElement("div");
        usernameRow.className = "lc-username-wrap";
        const usernameInput = document.createElement("input");
        usernameInput.type = "text";
        usernameInput.className = "text-input lc-username";
        usernameInput.autocomplete = "off";
        usernameInput.spellcheck = false;
        usernameInput.placeholder = "Username or email";
        usernameInput.value = typeof entry?.username === "string" ? entry.username : "";
        wireManualInput(usernameInput, "username");

        const aliasBtn = document.createElement("button");
        aliasBtn.type = "button";
        if (idx === 0) aliasBtn.id = "btn-insert-email-alias";
        aliasBtn.className = "btn btn-tonal btn-xs btn-insert-email-alias";
        aliasBtn.textContent = "+alias";
        aliasBtn.title = "Generate site +alias email from your base email";
        aliasBtn.addEventListener("click", (ev) => {
            ev.stopPropagation();
            const baseEmail =
                (typeof state.settingsJson?.email_alias_base === "string" && state.settingsJson.email_alias_base.trim()) ||
                (typeof state.userEmail === "string" && state.userEmail.trim()) ||
                "";
            const siteSource = websiteField.input.value.trim() || (current && current.name) || "";
            const gen = generateEmailPlusAlias(baseEmail, siteSource);
            if (!gen.ok) {
                void flashStatus(gen.error || "Enter a website first to generate a +alias", 1800);
                return;
            }
            usernameInput.value = gen.alias;
            usernameInput.dispatchEvent(new Event("input", { bubbles: true }));
            usernameInput.focus();
        });

        usernameRow.append(usernameInput, aliasBtn);
        usernameWrap.append(usernameLabel, usernameRow);
        const usernameField = { wrap: usernameWrap, input: usernameInput };

        const pwWrap = document.createElement("div");
        pwWrap.className = "lc-field";
        const pwLabel = document.createElement("label");
        pwLabel.textContent = "Password";
        const pwInputRow = document.createElement("div");
        pwInputRow.className = "lc-pw-wrap";
        const pwInput = document.createElement("input");
        const isRevealed = pwRevealed.has(idx);
        pwInput.type = isRevealed ? "text" : "password";
        pwInput.className = "text-input lc-password";
        pwInput.autocomplete = "new-password";
        pwInput.spellcheck = false;
        pwInput.placeholder = "Password";
        pwInput.value = typeof entry?.password === "string" ? entry.password : "";
        wireManualInput(pwInput, "password");

        const pwToggle = document.createElement("button");
        pwToggle.type = "button";
        pwToggle.className = "btn btn-tonal btn-sm lc-pw-toggle";
        pwToggle.textContent = "\u{1F441}";
        pwToggle.setAttribute("aria-label", isRevealed ? "Hide password" : "Show password");
        pwToggle.setAttribute("aria-pressed", String(isRevealed));
        pwToggle.addEventListener("click", (ev) => {
            ev.stopPropagation();
            const show = pwInput.type === "password";
            pwInput.type = show ? "text" : "password";
            if (show) pwRevealed.add(idx);
            else pwRevealed.delete(idx);
            pwToggle.setAttribute("aria-pressed", String(show));
            pwToggle.setAttribute("aria-label", show ? "Hide password" : "Show password");
        });
        pwInputRow.append(pwInput, pwToggle);
        pwWrap.append(pwLabel, pwInputRow);

        const totpField = makeField(
            "2FA / TOTP (optional)",
            "lc-totp",
            "totp",
            entry?.totpRaw || entry?.totpSpec?.raw || entry?.totpSpec?.secret || "",
            "Base32 secret or otpauth://totp/...",
            { full: true }
        );

        grid.append(labelField.wrap, websiteField.wrap, usernameField.wrap, pwWrap, totpField.wrap);
        card.append(header, grid);
        return card;
    };

    const renderEntryCards = ({ focusEntryIndex = -1, initialAutofocus = false } = {}) => {
        if (!mapper) return;
        const st = mapper.getState();
        entriesListEl.textContent = "";
        let cardToFocus = null;
        st.entries.forEach((entry, idx) => {
            const cardEl = buildEntryCard(entry, idx, st.entries.length, st.activeEntryIndex, initialAutofocus);
            entriesListEl.appendChild(cardEl);
            if (idx === focusEntryIndex) cardToFocus = cardEl;
        });
        updateActiveCardVisuals();
        if (cardToFocus) {
            const focusEl = cardToFocus.querySelector(".lc-website") || cardToFocus.querySelector(".lc-label");
            if (focusEl) focusEl.focus();
        }
    };

    const syncSelectionFromWindow = () => {
        if (destroyed || !mapper || checkBusy()) return;
        const liveSel = readLiveSubstringSelection();
        if (!liveSel) return;
        selectedBlockIndex = liveSel.blockIndex;
        selectedSubstring = liveSel.substring;
        updateSelectionVisuals();
        updateAssignBar();
    };

    const onSelectionChange = () => {
        if (destroyed || !dialog || !dialog.open) return;
        syncSelectionFromWindow();
    };

    const handleAssignField = (field) => {
        if (!mapper || checkBusy()) return;
        const liveSel = readLiveSubstringSelection();
        const targetBlockIdx = liveSel ? liveSel.blockIndex : selectedBlockIndex;
        const targetSub = liveSel ? liveSel.substring : selectedSubstring;
        if (!Number.isInteger(targetBlockIdx) || targetBlockIdx < 0) return;

        syncDomToMapper();
        const st = mapper.getState();
        const blk = st.blocks[targetBlockIdx];
        if (!blk || blk.isImage) return;

        const cleanSub = typeof targetSub === "string" ? targetSub.trim() : "";
        let res;
        if (cleanSub && cleanSub !== blk.text.trim()) {
            res = mapper.assignSubstring(targetBlockIdx, cleanSub, st.activeEntryIndex, field);
            selectedSubstring = "";
            selectedBlockIndex = -1;
        } else {
            res = mapper.assignWholeBlock(targetBlockIdx, st.activeEntryIndex, field);
            selectedSubstring = "";
            selectedBlockIndex = targetBlockIdx;
        }

        try {
            const sel = window.getSelection();
            if (sel && typeof sel.removeAllRanges === "function") sel.removeAllRanges();
        } catch (_) {
            // ignore
        }

        if (res && res.ok) {
            clearError();
            syncMapperToDomInputs();
            renderSourceLines();
            updateAssignBar();
        }
    };

    const handleReturnSelectedToNotes = () => {
        if (!mapper || checkBusy()) return;
        if (!Number.isInteger(selectedBlockIndex) || selectedBlockIndex < 0) return;

        syncDomToMapper();
        const res = mapper.returnBlockToNotes(selectedBlockIndex);
        selectedSubstring = "";
        if (res && res.ok) {
            clearError();
            syncMapperToDomInputs();
            renderSourceLines();
            updateAssignBar();
        }
    };

    sourceLinesEl.addEventListener("mouseup", syncSelectionFromWindow);
    sourceLinesEl.addEventListener("touchend", () => {
        setTimeout(syncSelectionFromWindow, 0);
    });
    document.addEventListener("selectionchange", onSelectionChange);

    return {
        load(sourceHtml, noteTitle) {
            mapper = createInteractiveLoginMapper(sourceHtml, noteTitle || "");
            selectedBlockIndex = -1;
            selectedSubstring = "";
            pwRevealed.clear();
            renderEntryCards({ initialAutofocus: true });
            renderSourceLines();
            updateAssignBar();
        },
        getState() {
            return mapper ? mapper.getState() : null;
        },
        addEntry() {
            if (!mapper || checkBusy()) return;
            syncDomToMapper();
            const newIdx = mapper.addEntry();
            renderEntryCards({ focusEntryIndex: newIdx });
            renderSourceLines();
            updateAssignBar();
            clearError();
        },
        syncDomToMapper,
        buildFinalPlan() {
            if (!mapper) return { canConvert: false, html: "" };
            syncDomToMapper();
            return mapper.buildFinalPlan();
        },
        setBusyState(nextBusy) {
            busyOverride = Boolean(nextBusy);
            const removeBtns = entriesListEl.querySelectorAll(".lc-remove-entry");
            removeBtns.forEach((b) => {
                b.disabled = busyOverride;
            });
            updateAssignBar();
        },
        destroy() {
            if (destroyed) return;
            destroyed = true;
            document.removeEventListener("selectionchange", onSelectionChange);
            entriesListEl.textContent = "";
            notesPreviewEl.textContent = "";
            assignBarEl.textContent = "";
            mapper = null;
        },
    };
}

async function openLoginConvertModal(note, rawHtml) {
    if (!note || isMediaType(note.meta)) return;
    if (isMarkedSensitive(note.meta) && (!note.sensitive || !note.notePassword)) return;
    if (state.mode === "offline" && (!canOfflineWrite() || note.cached === false)) return;

    closeLoginConvertModal();

    const sourceHtml = typeof rawHtml === "string" ? rawHtml : "";
    const initialPlan = buildLoginConversionPlan(sourceHtml, note.name || "");

    const dialog = document.createElement("dialog");
    dialog.id = "login-convert-modal";
    dialog.className = "modal-dialog login-convert-dialog";
    dialog.setAttribute("aria-labelledby", "lc-title");

    const card = document.createElement("div");
    card.className = "native-modal-card";

    const titleEl = document.createElement("h1");
    titleEl.id = "lc-title";
    titleEl.className = "modal-title";
    titleEl.textContent = "Structure as Login";

    const subtitleEl = document.createElement("p");
    subtitleEl.className = "lc-subtitle";
    subtitleEl.textContent = note.name || "Untitled";

    card.append(titleEl, subtitleEl);

    if (initialPlan.logins.length === 0) {
        const hint = document.createElement("p");
        hint.className = "muted small";
        hint.textContent = "No credentials were auto-detected — tap a line below to assign or fill in any login fields.";
        card.appendChild(hint);
    } else if (initialPlan.alreadyStructured) {
        const hint = document.createElement("p");
        hint.className = "muted small";
        hint.textContent = "This note is already structured as a Login Template. Review or edit any fields below.";
        card.appendChild(hint);
    }

    const entriesListEl = document.createElement("div");
    entriesListEl.className = "lc-entries-list";
    card.appendChild(entriesListEl);

    let saving = false;
    let closed = false;

    const addRow = document.createElement("div");
    addRow.className = "lc-add-row";
    const addEntryBtn = document.createElement("button");
    addEntryBtn.id = "btn-lc-add-entry";
    addEntryBtn.type = "button";
    addEntryBtn.className = "btn btn-tonal btn-sm";
    addEntryBtn.textContent = "+ Add another login";
    addRow.appendChild(addEntryBtn);
    card.appendChild(addRow);

    // Interactive Note Lines & Assign-As Picker (strictly zero innerHTML).
    const notesWrap = document.createElement("div");
    notesWrap.className = "lc-notes-preview-wrap";
    const notesLabel = document.createElement("div");
    notesLabel.className = "lc-notes-preview-label";
    const notesPreview = document.createElement("div");
    notesPreview.id = "lc-notes-preview";
    notesPreview.className = "lc-notes-preview";
    const assignBar = document.createElement("div");
    assignBar.className = "lc-assign-bar";
    notesWrap.append(notesLabel, notesPreview, assignBar);
    card.appendChild(notesWrap);

    const saveCopyLabel = document.createElement("label");
    saveCopyLabel.className = "checkbox-row lc-save-copy-row";
    const saveCopyCheckbox = document.createElement("input");
    saveCopyCheckbox.id = "convert-save-copy";
    saveCopyCheckbox.type = "checkbox";
    saveCopyCheckbox.checked = false;
    const saveCopyText = document.createElement("span");
    saveCopyText.textContent = "Save as separate copy instead";
    saveCopyLabel.append(saveCopyCheckbox, saveCopyText);
    card.appendChild(saveCopyLabel);

    const errorEl = document.createElement("p");
    errorEl.id = "lc-error";
    errorEl.className = "error-msg inline-error";
    errorEl.setAttribute("role", "alert");
    errorEl.hidden = true;
    card.appendChild(errorEl);

    const actions = document.createElement("div");
    actions.className = "modal-actions";

    const cancelBtn = document.createElement("button");
    cancelBtn.id = "btn-lc-cancel";
    cancelBtn.type = "button";
    cancelBtn.className = "btn btn-tonal";
    cancelBtn.textContent = "Cancel";

    const applyBtn = document.createElement("button");
    applyBtn.id = "btn-lc-apply";
    applyBtn.type = "button";
    applyBtn.className = "btn btn-filled btn-primary";
    applyBtn.textContent = "Apply Conversion";

    actions.append(cancelBtn, applyBtn);
    card.appendChild(actions);
    dialog.appendChild(card);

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
        isBusy: () => saving || closed,
    });
    mapperCtrl.load(sourceHtml, note.name || "");

    addEntryBtn.addEventListener("click", () => {
        if (saving || closed) return;
        mapperCtrl.addEntry();
    });

    const setSaving = (nextSaving) => {
        saving = nextSaving;
        applyBtn.disabled = nextSaving;
        cancelBtn.disabled = nextSaving;
        addEntryBtn.disabled = nextSaving;
        saveCopyCheckbox.disabled = nextSaving;
        mapperCtrl.setBusyState(nextSaving);
    };

    const cleanup = () => {
        if (closed) return;
        closed = true;
        if (activeLoginConvertClose === cleanup) activeLoginConvertClose = null;
        try {
            dialog.returnValue = "";
            if (dialog.open && typeof dialog.close === "function") dialog.close();
        } catch (_) {
            // ignore
        }
        mapperCtrl.destroy();
        dialog.remove();
    };

    activeLoginConvertClose = cleanup;

    dialog.addEventListener("cancel", (ev) => {
        if (saving) {
            ev.preventDefault();
            return;
        }
        ev.preventDefault();
        cleanup();
    });

    dialog.addEventListener("close", () => {
        cleanup();
    });

    cancelBtn.addEventListener("click", () => {
        if (saving) return;
        cleanup();
    });

    applyBtn.addEventListener("click", async () => {
        if (saving || closed) return;
        setError("");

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
            return;
        }

        const nextPlan = mapperCtrl.buildFinalPlan();
        if (!nextPlan.canConvert || !nextPlan.html) {
            setError("Enter at least one valid website URL, username, password, or 2FA secret.");
            return;
        }

        const finalHtml = sanitizeHtml(nextPlan.html);
        const saveAsCopy = Boolean(saveCopyCheckbox.checked);
        const isOfflineSave = canOfflineWrite();
        if (state.mode !== "online" && !isOfflineSave) {
            setError("Connect & Sync Google (or enable offline editing in Settings) to apply this conversion.");
            return;
        }

        setSaving(true);
        try {
            const fp = filePassword();
            const isSens = Boolean(note.sensitive && note.notePassword);
            const stamp = nowStamp();

            if (saveAsCopy) {
                const copyName = buildLoginCopyName(note.name);
                const copyMeta = {
                    DateTimeCreated: stamp,
                    DateTimeModified: stamp,
                    CreationMethod: "new",
                    FileType: "richtext",
                    ...(isSens ? { Sensitive: "yes" } : {}),
                };

                if (isOfflineSave) {
                    const tempId = `offline-${crypto.randomUUID()}`;
                    const acctKey = state.activeAccountKey;
                    const queued = await withStatus("Saving structured copy offline...", async () => {
                        const opPayload = isSens
                            ? {
                                type: "create",
                                targetId: tempId,
                                tempId,
                                name: copyName,
                                sealedContent: sealContent(finalHtml, { sensitive: true, notePassword: note.notePassword }),
                                isSensitive: true,
                                appProperties: copyMeta,
                                updatedAt: Date.now(),
                            }
                            : {
                                type: "create",
                                targetId: tempId,
                                tempId,
                                name: copyName,
                                contentHtml: finalHtml,
                                isSensitive: false,
                                appProperties: copyMeta,
                                updatedAt: Date.now(),
                            };
                        return enqueueOfflineOutboxOp(opPayload, fp, acctKey);
                    });
                    entries.push({
                        id: tempId,
                        name: copyName,
                        meta: copyMeta,
                        appProperties: copyMeta,
                        cached: true,
                        localKey: queued.entry.localKey,
                        size: queued.entry.size,
                        modifiedTime: queued.entry.modifiedTime,
                        md5Checksum: null,
                        pendingOfflineSync: true,
                    });
                    sortEntries();
                    current = {
                        id: tempId,
                        name: copyName,
                        meta: copyMeta,
                        sensitive: isSens,
                        notePassword: isSens ? note.notePassword : null,
                        cached: true,
                        localKey: queued.entry.localKey,
                        approxBytes: queued.entry.size,
                        baseModifiedTime: null,
                        baseMd5Checksum: null,
                        baseContentHash: null,
                        pendingOfflineSync: true,
                    };
                    state.currentNoteId = current.id;
                    if (!isSens) {
                        notePlainTextCache.set(tempId, htmlToPlainText(finalHtml));
                        if (state.ramNoteTexts) state.ramNoteTexts.set(tempId, finalHtml);
                    }
                    state.pendingOutboxCount = await countOfflineOutboxOps(acctKey).catch(
                        () => state.pendingOutboxCount + 1
                    );
                    updateOfflineBar();
                } else {
                    let cipherBytes = 0;
                    const created = await withStatus("Saving structured copy...", async () => {
                        const payload = isSens
                            ? sealContent(finalHtml, { sensitive: true, notePassword: note.notePassword })
                            : finalHtml;
                        const cipher = encryptVerified(payload, fp);
                        cipherBytes = utf8Encoder.encode(cipher).byteLength;
                        const res = await createTextFile(copyName, cipher, state.folders.entries, copyMeta);
                        await writeThroughUpsert(res.id, copyName, copyMeta, cipher);
                        return res;
                    });
                    entries.push({
                        id: created.id,
                        name: copyName,
                        meta: copyMeta,
                        modifiedTime: new Date().toISOString(),
                    });
                    sortEntries();
                    current = {
                        id: created.id,
                        name: copyName,
                        meta: copyMeta,
                        sensitive: isSens,
                        notePassword: isSens ? note.notePassword : null,
                        cached: true,
                        localKey: null,
                        approxBytes: cipherBytes,
                    };
                    state.currentNoteId = current.id;
                    if (!isSens) {
                        notePlainTextCache.set(created.id, htmlToPlainText(finalHtml));
                        if (state.ramNoteTexts) state.ramNoteTexts.set(created.id, finalHtml);
                    }
                }

                setSaving(false);
                cleanup();
                cancelDraftAutosave();
                lastDraftedKey = null;
                hideDraftRecoveryBanner();
                rebuildSelect(copyName);
                shownSelection = copyName;
                sensitiveHiddenAt = null;
                displayNote(copyMeta, finalHtml);
                recordRecentNote(current.id);
                savedContentHtml = finalHtml;
                await snapshotContentHash();
                current.baseContentHash = savedContentHash;
                dirty = false;
                disarmUnsavedGuards();
                setEditMode(false);
                refreshNoteToc();
                updateButtons();
                await flashStatus(`Saved structured copy "${copyName}"`, 1500);
                return;
            }

            // Default: update current note in place (preserves Google Drive revision history).
            const nextMeta = {
                ...(note.meta || {}),
                FileType: "richtext",
                DateTimeModified: stamp,
                ...(isSens ? { Sensitive: "yes" } : {}),
            };
            const wasQuickCopy = quickCopyOpen;
            const wasEdit = editMode;

            if (isOfflineSave) {
                const acctKey = state.activeAccountKey;
                const savedNoteId = note.id;
                let pendingCount = state.pendingOutboxCount;
                const queued = await withStatus("Saving offline...", async () => {
                    const existingOps = await listOfflineOutboxOps(fp, acctKey).catch(() => []);
                    const priorForNote = existingOps.filter((x) => x.op && x.op.targetId === savedNoteId);
                    const hasPriorCreate = priorForNote.some((x) => x.op.type === "create");
                    const firstPrior = priorForNote[0] ? priorForNote[0].op : null;

                    const payloadFields = isSens
                        ? { sealedContent: sealContent(finalHtml, note), isSensitive: true }
                        : { contentHtml: finalHtml, isSensitive: false };

                    const opPayload = hasPriorCreate
                        ? {
                            type: "create",
                            targetId: savedNoteId,
                            tempId: (firstPrior && firstPrior.tempId) || savedNoteId,
                            name: note.name,
                            ...payloadFields,
                            appProperties: nextMeta,
                            updatedAt: Date.now(),
                        }
                        : {
                            type: "update",
                            targetId: savedNoteId,
                            name: note.name,
                            ...payloadFields,
                            appProperties: nextMeta,
                            baseModifiedTime: firstPrior?.baseModifiedTime ?? note.baseModifiedTime ?? null,
                            baseMd5Checksum: firstPrior?.baseMd5Checksum ?? note.baseMd5Checksum ?? null,
                            baseContentHash: firstPrior?.baseContentHash ?? note.baseContentHash ?? savedContentHash ?? null,
                            updatedAt: Date.now(),
                        };

                    const res = await enqueueOfflineOutboxOp(opPayload, fp, acctKey);
                    for (const prev of priorForNote) {
                        await removeOfflineOutboxOp(prev.opId).catch(() => {});
                    }
                    cancelDraftAutosave();
                    lastDraftedKey = null;
                    await purgeNoteDraft(savedNoteId);
                    pendingCount = await countOfflineOutboxOps(acctKey).catch(() => state.pendingOutboxCount);
                    return res;
                });

                note.meta = nextMeta;
                note.localKey = queued.entry.localKey;
                note.approxBytes = queued.entry.size;
                note.pendingOfflineSync = true;
                const listed = entries.find((x) => x.id === note.id);
                if (listed) {
                    listed.meta = nextMeta;
                    listed.appProperties = nextMeta;
                    listed.localKey = queued.entry.localKey;
                    listed.size = queued.entry.size;
                    listed.pendingOfflineSync = true;
                }
                state.pendingOutboxCount = pendingCount;
                updateOfflineBar();
            } else {
                let cipherBytes = note.approxBytes ?? null;
                await withStatus("Saving...", async () => {
                    const payload = sealContent(finalHtml, note);
                    const cipher = encryptVerified(payload, fp);
                    cipherBytes = utf8Encoder.encode(cipher).byteLength;
                    await updateTextFile(note.id, cipher, nextMeta);
                    await writeThroughUpsert(note.id, note.name, nextMeta, cipher);
                    cancelDraftAutosave();
                    lastDraftedKey = null;
                    await purgeNoteDraft(note.id);
                });
                note.meta = nextMeta;
                note.approxBytes = cipherBytes;
                const listed = entries.find((x) => x.id === note.id);
                if (listed) listed.meta = nextMeta;
            }

            if (!isSens) {
                notePlainTextCache.set(note.id, htmlToPlainText(finalHtml));
                if (state.ramNoteTexts) state.ramNoteTexts.set(note.id, finalHtml);
            }

            setSaving(false);
            cleanup();
            hideDraftRecoveryBanner();
            displayNote(nextMeta, finalHtml);
            savedContentHtml = finalHtml;
            await snapshotContentHash();
            if (current && current.id === note.id) {
                current.meta = nextMeta;
                current.baseContentHash = savedContentHash;
            }
            dirty = false;
            disarmUnsavedGuards();
            setEditMode(wasEdit);
            refreshNoteToc();
            if (wasQuickCopy && !wasEdit) {
                openQuickCopyMode();
            }
            if (currentSortOrder === "modified") {
                sortEntries();
                rebuildSelect(note.name);
            } else {
                renderSidebar();
            }
            await flashStatus("Structured as Login Template", 1500);
        } catch (err) {
            console.error("Failed to convert note as login", err);
            setSaving(false);
            setError("Could not save the converted note. Please check your connection and try again.");
        }
    });

    document.body.appendChild(dialog);
    if (typeof dialog.showModal === "function") {
        dialog.showModal();
    } else {
        dialog.setAttribute("open", "");
    }
    const firstFocus = entriesListEl.querySelector(".lc-website") || entriesListEl.querySelector(".lc-label");
    if (firstFocus) firstFocus.focus();
}

async function openRevisionsModal(note) {
    if (!note || state.mode !== "online" || isMediaType(note.meta)) return;
    let revisions;
    try {
        revisions = await withStatus("Loading versions...", () => listFileRevisions(note.id));
    } catch (err) {
        console.error(err);
        await showAlert("Could not load previous versions for this note.", "Error");
        return;
    }

    let pickedRev = null;
    const body = document.createElement("div");
    body.className = "revisions-body";

    if (!revisions || revisions.length === 0) {
        const empty = document.createElement("div");
        empty.className = "modal-text muted";
        empty.textContent = "No previous versions are available for this note.";
        body.appendChild(empty);
    } else {
        const list = document.createElement("div");
        list.className = "revisions-list";
        revisions.forEach((rev, i) => {
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "revision-row";
            btn.style.width = "100%";
            btn.style.textAlign = "left";
            btn.style.cursor = "pointer";
            btn.style.fontFamily = "inherit";

            const timeSpan = document.createElement("span");
            timeSpan.className = "revision-time";
            timeSpan.textContent = formatDateTime(rev.modifiedTime) + (i === 0 ? " (Latest)" : "");

            const sizeSpan = document.createElement("span");
            sizeSpan.className = "revision-size muted small";
            const sz = rev.size !== undefined && rev.size !== null && rev.size !== "" ? Number(rev.size) : NaN;
            sizeSpan.textContent = Number.isFinite(sz) ? formatBytes(sz) : "";

            btn.append(timeSpan, sizeSpan);
            btn.addEventListener("click", () => {
                pickedRev = rev;
                const card = body.closest(".modal-card");
                const closeBtn = card && card.querySelector(".modal-actions .btn");
                if (closeBtn) closeBtn.click();
            });
            list.appendChild(btn);
        });
        body.appendChild(list);
    }

    await buildModal({
        title: `Previous Versions — ${note.name}`,
        body,
        buttons: [{ label: "Close", value: null, variant: "btn-tonal", isCancel: true }],
    });

    if (!pickedRev) return;

    let revHtml;
    try {
        const stored = await withStatus("Loading version...", async () => {
            const cipher = await downloadRevisionText(note.id, pickedRev.id);
            return decryptData(cipher, filePassword());
        });
        let decrypted = stored;
        if (isSensitiveContent(stored)) {
            let inner = null;
            if (note.notePassword) {
                try {
                    inner = decryptData(unwrapSensitive(stored), note.notePassword);
                } catch (_) {
                    inner = null;
                }
            }
            if (inner === null) {
                const unlocked = await unlockSensitive(note.name, stored);
                if (!unlocked) return;
                inner = unlocked.content;
            }
            decrypted = inner;
        }
        if (decrypted.includes(META_BEGIN) && decrypted.includes(META_END)) {
            decrypted = parseNote(decrypted).content;
        }
        revHtml = decrypted;
    } catch (err) {
        console.error(err);
        await showAlert("Could not decrypt this version.", "Error");
        return;
    }

    await openRevisionPreviewModal(note, pickedRev, revHtml);
}

async function openRevisionPreviewModal(note, rev, revHtml) {
    const body = document.createElement("div");
    body.className = "revision-preview-wrap";

    const metaLine = document.createElement("div");
    metaLine.className = "muted small";
    metaLine.style.marginBottom = "10px";
    metaLine.textContent = `Saved ${formatDateTime(rev.modifiedTime)}`;

    const tabs = document.createElement("div");
    tabs.className = "rev-tabs";
    tabs.setAttribute("role", "tablist");
    tabs.setAttribute("aria-label", "Revision view mode");

    const previewTab = document.createElement("button");
    previewTab.id = "rev-tab-preview";
    previewTab.type = "button";
    previewTab.className = "rev-tab is-active";
    previewTab.setAttribute("role", "tab");
    previewTab.setAttribute("aria-selected", "true");
    previewTab.textContent = "Preview";

    const diffTab = document.createElement("button");
    diffTab.id = "rev-tab-diff";
    diffTab.type = "button";
    diffTab.className = "rev-tab";
    diffTab.setAttribute("role", "tab");
    diffTab.setAttribute("aria-selected", "false");
    diffTab.textContent = "Diff vs Current";

    tabs.append(previewTab, diffTab);

    const preview = document.createElement("div");
    preview.id = "revision-preview";
    preview.className = "revision-preview";
    preview.innerHTML = sanitizeHtml(revHtml);

    const diffPane = document.createElement("div");
    diffPane.id = "revision-diff";
    diffPane.className = "revision-diff";
    diffPane.hidden = true;

    const currentHtml = current && current.id === note.id ? readEditorContent() : "";
    const diffResult = computeLineDiff(htmlToDiffLines(revHtml), htmlToDiffLines(currentHtml));

    const summaryEl = document.createElement("div");
    summaryEl.className = "diff-summary";
    if (diffResult.added === 0 && diffResult.removed === 0) {
        summaryEl.textContent = "No text differences compared to the current note.";
    } else {
        const addBadge = document.createElement("span");
        addBadge.className = "diff-stat-add";
        addBadge.textContent = `+${diffResult.added} added`;
        const sep1 = document.createTextNode(" · ");
        const delBadge = document.createElement("span");
        delBadge.className = "diff-stat-del";
        delBadge.textContent = `-${diffResult.removed} removed`;
        const sep2 = document.createTextNode(" · ");
        const sameBadge = document.createElement("span");
        sameBadge.className = "muted";
        sameBadge.textContent = `${diffResult.unchanged} unchanged`;
        summaryEl.append(addBadge, sep1, delBadge, sep2, sameBadge);
    }
    diffPane.appendChild(summaryEl);

    const linesEl = document.createElement("div");
    linesEl.className = "diff-lines";
    linesEl.setAttribute("role", "region");
    linesEl.setAttribute("aria-label", "Line-by-line differences");

    if (diffResult.lines.length === 0) {
        const emptyRow = document.createElement("div");
        emptyRow.className = "diff-empty muted small";
        emptyRow.textContent = "Both versions are empty.";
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
    diffPane.appendChild(linesEl);

    const switchTab = (mode) => {
        const isDiff = mode === "diff";
        previewTab.classList.toggle("is-active", !isDiff);
        previewTab.setAttribute("aria-selected", String(!isDiff));
        diffTab.classList.toggle("is-active", isDiff);
        diffTab.setAttribute("aria-selected", String(isDiff));
        preview.hidden = isDiff;
        diffPane.hidden = !isDiff;
    };
    previewTab.addEventListener("click", () => switchTab("preview"));
    diffTab.addEventListener("click", () => switchTab("diff"));

    body.append(metaLine, tabs, preview, diffPane);

    const choice = await buildModal({
        title: `Version Preview — ${note.name}`,
        body,
        buttons: [
            { label: "Close", value: "close", variant: "btn-tonal", isCancel: true },
            {
                label: "Copy (30s)",
                variant: "btn-tonal",
                onClick: () => {
                    const plain = preview.innerText || preview.textContent || "";
                    copySecretWithAutoClear(plain, {
                        label: state.shoulderSurfing ? "Copied" : "Version copied",
                        seconds: 30,
                    });
                    return undefined;
                },
            },
            { label: "Restore to Editor", value: "restore", primary: true, variant: "btn-filled" },
        ],
    });

    if (choice !== "restore") return;
    if (!current || current.id !== note.id) return;

    closeInNoteFind();
    closeQuickCopyMode();
    clearSecretRevealTimers();
    clearAllTotpIntervals();
    const editor = document.getElementById("editor");
    if (!editor) return;
    editor.innerHTML = revHtml;
    setEditMode(true);
    decorateEmbeds(editor);
    syncChecklists(editor);
    markDirty();
    await flashStatus("Version loaded into editor — review and click Save", 1800);
}

// --- RAM-only recent notes & on-demand RAM full-text search ------------------
function recordRecentNote(id) {
    if (!id) return;
    if (!Array.isArray(state.recentNoteIds)) state.recentNoteIds = [];
    state.recentNoteIds = [id, ...state.recentNoteIds.filter((x) => x !== id)].slice(0, 50);
    if (currentSortOrder === "recent") {
        sortEntries();
        rebuildSelect(current ? current.name : shownSelection);
    }
}

function htmlToPlainText(html) {
    if (!html) return "";
    const doc = new DOMParser().parseFromString(html, "text/html");
    if (!doc || !doc.body) return "";
    return (doc.body.textContent || "").replace(/\s+/g, " ").trim();
}

async function runRamContentSearch(query, onProgress) {
    const q = String(query || "").trim();
    if (q.length < 2) return [];
    const qLower = q.toLowerCase();

    // Strictly normal (non-sensitive, non-media) notes only; sensitive notes are never touched.
    const candidates = entries.filter(
        (e) => !isMarkedSensitive(e.meta) && !isMediaType(e.meta)
    );
    const results = [];
    const fp = filePassword();
    if (!fp) return results;

    for (let i = 0; i < candidates.length; i++) {
        const e = candidates[i];
        try {
            let cipher = null;
            if (state.mode === "offline") {
                if (e.cached === false || !e.localKey) {
                    if (typeof onProgress === "function") onProgress({ done: i + 1, total: candidates.length });
                    continue;
                }
                cipher = await readCachedEntryCipher(e.localKey, state.activeAccountKey);
            } else if (e.cached && e.localKey) {
                cipher = await readCachedEntryCipher(e.localKey, state.activeAccountKey);
            } else {
                cipher = await downloadText(e.id);
            }
            if (typeof cipher === "string") {
                const stored = decryptData(cipher, fp);
                // Defense-in-depth: skip any note carrying the sensitive envelope.
                if (!isSensitiveContent(stored)) {
                    const parsed = (e.meta && e.meta.FileType)
                        ? { meta: e.meta, content: stored }
                        : parseNote(stored);
                    if (!isMediaType(parsed.meta)) {
                        const plain = htmlToPlainText(parsed.content);
                        notePlainTextCache.set(e.id, plain);
                        if (state.ramNoteTexts) state.ramNoteTexts.set(e.id, parsed.content);
                        const hit = plain.toLowerCase().indexOf(qLower);
                        if (hit !== -1) {
                            const start = Math.max(0, hit - 36);
                            const end = Math.min(plain.length, hit + q.length + 54);
                            const prefix = start > 0 ? "…" : "";
                            const suffix = end < plain.length ? "…" : "";
                            results.push({
                                name: e.name,
                                snippet: `${prefix}${plain.slice(start, end).trim()}${suffix}`,
                            });
                        }
                    }
                }
            }
        } catch (_) {
            /* skip unreadable note without breaking search */
        }
        if (typeof onProgress === "function") {
            onProgress({ done: i + 1, total: candidates.length });
        }
    }
    return results;
}

// --- Phase 3 Wave 1: Desktop Split-View Sidebar (Bonus A) --------------------
function selectNoteByName(name) {
    const sel = document.getElementById("file-select");
    if (!sel || !name) return;
    sel.value = name;
    sel.dispatchEvent(new Event("change"));
}

function applySidebarCollapsed(collapsed) {
    sidebarCollapsed = Boolean(collapsed);
    const split = document.getElementById("workspace-split");
    const sidebar = document.getElementById("note-sidebar");
    const toggleBtn = document.getElementById("btn-sidebar-toggle");
    const expandBtn = document.getElementById("btn-sidebar-expand");
    if (split) split.classList.toggle("is-sidebar-collapsed", sidebarCollapsed);
    if (sidebar) sidebar.hidden = sidebarCollapsed;
    if (expandBtn) {
        expandBtn.hidden = !sidebarCollapsed;
        expandBtn.setAttribute("aria-expanded", String(!sidebarCollapsed));
    }
    if (toggleBtn) {
        toggleBtn.setAttribute("aria-expanded", String(!sidebarCollapsed));
    }
}

async function onToggleSidebar() {
    const nextCollapsed = !sidebarCollapsed;
    applySidebarCollapsed(nextCollapsed);

    const nextSettings = { ...(state.settingsJson || DEFAULT_SETTINGS) };
    if (nextCollapsed) {
        nextSettings.sidebar_collapsed = true;
    } else {
        delete nextSettings.sidebar_collapsed;
    }

    if (state.mode === "online") {
        try {
            await persistSettingsJson(nextSettings);
        } catch (err) {
            console.error("Failed to persist sidebar preference", err);
            state.settingsJson = nextSettings;
        }
    } else {
        state.settingsJson = nextSettings;
    }
}

function renderSidebar() {
    const smartHost = document.getElementById("sidebar-smart-filters");
    const tagsHost = document.getElementById("sidebar-tags");
    const listHost = document.getElementById("sidebar-list");
    if (!tagsHost || !listHost) return;

    const pinnedIds = getPinnedIds();
    const tagsById = getNoteTagsMap();
    const activeUnlockedNote = getActiveUnlockedNoteContext();
    const smartCtx = {
        pinnedIds,
        ramNoteTexts: state.ramNoteTexts,
        activeUnlockedNote,
    };

    if (smartHost) {
        const smartCounts = countEntriesBySmartFilter(entries, smartCtx);
        smartHost.textContent = "";
        for (const key of SMART_FILTER_KEYS) {
            const btn = document.createElement("button");
            btn.type = "button";
            const isSelected = sidebarSmartFilter === key;
            btn.className = "smart-filter-pill" + (isSelected ? " is-active" : "");
            btn.dataset.smartFilter = key;
            btn.setAttribute("aria-pressed", String(isSelected));

            const lbl = document.createElement("span");
            lbl.textContent = SMART_FILTER_LABELS[key] || key;
            btn.appendChild(lbl);

            const countVal = smartCounts[key] || 0;
            if (key !== "all" && countVal > 0) {
                const cnt = document.createElement("span");
                cnt.className = "smart-filter-count";
                cnt.textContent = String(countVal);
                btn.appendChild(cnt);
            }

            btn.addEventListener("click", () => {
                sidebarSmartFilter = (key !== "all" && sidebarSmartFilter === key) ? "all" : key;
                renderSidebar();
                if (sidebarSmartFilter === "logins" || sidebarSmartFilter === "totp") {
                    void warmNormalRamNotesOnDemand({
                        onUpdated: () => {
                            if (document.getElementById("file-select")) {
                                renderSidebar();
                                if (!current) renderHomeDashboard();
                            }
                        },
                    });
                }
            });
            smartHost.appendChild(btn);
        }
    }

    const vaultExpiries = collectVaultExpiries(entries, state.settingsJson, state.ramNoteTexts);
    const expiringIds = new Set(
        vaultExpiries.items
            .filter((it) => it.status === "expired" || it.status === "soon")
            .map((it) => it.noteId)
    );
    const expiringTotal = vaultExpiries.expired + vaultExpiries.soon;
    if (sidebarExpiringOnly && expiringIds.size === 0) {
        sidebarExpiringOnly = false;
    }

    // Collect unique tags across current entries
    const tagSet = new Set();
    for (const e of entries) {
        const list = tagsById.get(e.id);
        if (list) list.forEach((t) => tagSet.add(t));
    }
    const allTags = Array.from(tagSet).sort((a, b) => a.localeCompare(b, undefined, { sensitivity: "base" }));
    if (sidebarActiveTag && !allTags.includes(sidebarActiveTag)) {
        sidebarActiveTag = "";
    }

    tagsHost.textContent = "";
    if (allTags.length === 0 && expiringTotal === 0) {
        tagsHost.hidden = true;
    } else {
        tagsHost.hidden = false;
        if (allTags.length > 0) {
            const makePill = (label, tagVal) => {
                const btn = document.createElement("button");
                btn.type = "button";
                btn.className = "sidebar-tag-pill" + (!sidebarExpiringOnly && sidebarActiveTag === tagVal ? " is-active" : "");
                btn.dataset.tag = tagVal;
                btn.textContent = label;
                btn.addEventListener("click", () => {
                    sidebarExpiringOnly = false;
                    sidebarActiveTag = sidebarActiveTag === tagVal ? "" : tagVal;
                    renderSidebar();
                });
                return btn;
            };
            tagsHost.appendChild(makePill("All", ""));
            for (const tag of allTags) {
                tagsHost.appendChild(makePill(tag, tag));
            }
        }
        if (expiringTotal > 0) {
            const expBtn = document.createElement("button");
            expBtn.id = "sidebar-expiry-chip";
            expBtn.type = "button";
            expBtn.className = "sidebar-tag-pill sidebar-expiry-chip" + (sidebarExpiringOnly ? " is-active" : "");
            expBtn.setAttribute("aria-pressed", String(sidebarExpiringOnly));
            expBtn.textContent = `⏰ Expiring Soon (${expiringTotal})`;
            expBtn.addEventListener("click", () => {
                sidebarExpiringOnly = !sidebarExpiringOnly;
                if (sidebarExpiringOnly) sidebarActiveTag = "";
                renderSidebar();
            });
            tagsHost.appendChild(expBtn);
        }
    }

    const smartFiltered = filterEntriesBySmartFilter(entries, sidebarSmartFilter, smartCtx);
    const q = sidebarQuery.trim().toLowerCase();
    const filtered = smartFiltered.filter((e) => {
        if (sidebarExpiringOnly && !expiringIds.has(e.id)) return false;
        if (sidebarActiveTag) {
            const tags = tagsById.get(e.id);
            if (!tags || !tags.includes(sidebarActiveTag)) return false;
        }
        if (q && !e.name.toLowerCase().includes(q)) return false;
        return true;
    });

    // Prune stale bulk selections no longer present in entries.
    if (sidebarSelectedIds.size > 0) {
        const validIds = new Set(entries.map((e) => e.id));
        for (const id of Array.from(sidebarSelectedIds)) {
            if (!validIds.has(id)) sidebarSelectedIds.delete(id);
        }
    }

    listHost.textContent = "";
    if (filtered.length === 0) {
        const empty = document.createElement("div");
        empty.className = "sidebar-empty";
        empty.textContent = entries.length === 0 ? "No notes yet" : "No matching notes";
        listHost.appendChild(empty);
        if (sidebarBulkMode) updateSidebarBulkBarUi();
        return;
    }

    const pinnedItems = filtered.filter((e) => pinnedIds.has(e.id));
    const regularItems = filtered.filter((e) => !pinnedIds.has(e.id));

    const appendSection = (heading, items) => {
        if (heading) {
            const hdr = document.createElement("div");
            hdr.className = "sidebar-section-header";
            hdr.textContent = heading;
            listHost.appendChild(hdr);
        }
        for (const e of items) {
            const isActive = Boolean((current && current.id === e.id) || (!current && shownSelection === e.name));
            const maskTitle = Boolean(state.shoulderSurfing && !isActive);
            const isBulkChecked = sidebarBulkMode && sidebarSelectedIds.has(e.id);

            const itemEl = document.createElement(sidebarBulkMode ? "div" : "button");
            if (!sidebarBulkMode) {
                itemEl.type = "button";
            } else {
                itemEl.tabIndex = 0;
            }
            itemEl.className = "sidebar-item"
                + (isActive ? " is-active" : "")
                + (sidebarBulkMode ? " is-bulk-item" : "")
                + (isBulkChecked ? " is-bulk-selected" : "");
            itemEl.setAttribute("role", "option");
            itemEl.setAttribute("aria-selected", String(sidebarBulkMode ? isBulkChecked : isActive));
            itemEl.dataset.noteName = e.name;
            itemEl.dataset.noteId = e.id;

            const titleRow = document.createElement("div");
            titleRow.className = "sidebar-item-title";

            let cb = null;
            if (sidebarBulkMode) {
                cb = document.createElement("input");
                cb.type = "checkbox";
                cb.className = "bulk-select-cb";
                cb.checked = isBulkChecked;
                cb.setAttribute("aria-label", maskTitle ? "Select note" : `Select ${e.name}`);
                cb.addEventListener("click", (ev) => ev.stopPropagation());
                cb.addEventListener("change", () => {
                    if (cb.checked) sidebarSelectedIds.add(e.id);
                    else sidebarSelectedIds.delete(e.id);
                    itemEl.classList.toggle("is-bulk-selected", cb.checked);
                    itemEl.setAttribute("aria-selected", String(cb.checked));
                    updateSidebarBulkBarUi();
                });
                titleRow.appendChild(cb);
            }

            if (pinnedIds.has(e.id)) {
                const pin = document.createElement("span");
                pin.className = "sidebar-pin";
                pin.textContent = "\u2605";
                titleRow.appendChild(pin);
            }
            const nameSpan = document.createElement("span");
            nameSpan.className = "sidebar-item-name";
            nameSpan.textContent = maskTitle ? "••••••" : e.name;
            titleRow.appendChild(nameSpan);

            if (isMarkedSensitive(e.meta)) {
                const lock = document.createElement("span");
                lock.className = "sidebar-lock";
                lock.textContent = "\u{1F512}";
                titleRow.appendChild(lock);
            }
            itemEl.appendChild(titleRow);

            const tags = tagsById.get(e.id);
            if (tags && tags.length && !maskTitle) {
                const tagWrap = document.createElement("div");
                tagWrap.className = "sidebar-item-tags";
                for (const t of tags) {
                    const badge = document.createElement("span");
                    badge.className = "search-tag-badge";
                    badge.textContent = t;
                    tagWrap.appendChild(badge);
                }
                itemEl.appendChild(tagWrap);
            }

            if (sidebarBulkMode) {
                const toggleSelection = () => {
                    const nextChecked = !sidebarSelectedIds.has(e.id);
                    if (nextChecked) sidebarSelectedIds.add(e.id);
                    else sidebarSelectedIds.delete(e.id);
                    if (cb) cb.checked = nextChecked;
                    itemEl.classList.toggle("is-bulk-selected", nextChecked);
                    itemEl.setAttribute("aria-selected", String(nextChecked));
                    updateSidebarBulkBarUi();
                };
                itemEl.addEventListener("click", toggleSelection);
                itemEl.addEventListener("keydown", (ev) => {
                    if (ev.key === " " || ev.key === "Enter") {
                        ev.preventDefault();
                        toggleSelection();
                    }
                });
            } else {
                itemEl.addEventListener("click", () => {
                    if (current && current.id === e.id && !current.sensitive) return;
                    selectNoteByName(e.name);
                });
            }
            listHost.appendChild(itemEl);
        }
    };

    if (pinnedItems.length > 0) {
        appendSection("\u2605 Pinned", pinnedItems);
        if (regularItems.length > 0) appendSection("Notes", regularItems);
    } else {
        appendSection("", regularItems);
    }
    if (sidebarBulkMode) updateSidebarBulkBarUi();
}

// --- Phase 3 Wave 1: Read-Only Runtime Smart Decorators (#2, #5, #18, #19) ---
function clearEditorTotpIntervals() {
    for (const id of editorTotpIntervals) clearInterval(id);
    editorTotpIntervals.clear();
}

function clearQuickCopyTotpIntervals() {
    for (const id of quickCopyTotpIntervals) clearInterval(id);
    quickCopyTotpIntervals.clear();
}

function clearAllTotpIntervals() {
    clearEditorTotpIntervals();
    clearQuickCopyTotpIntervals();
}

function bindLiveTotpWidget({ spec, codeEl, timerEl, copyBtn, intervalSet, copyLabel, onAfterCopy }) {
    let latestCode = "";
    let lastStep = -1;
    let intervalId = null;

    const paintCode = () => {
        if (!codeEl.isConnected) return;
        if (state.shoulderSurfing) {
            codeEl.textContent = "••••••••";
            delete codeEl.dataset.code;
        } else if (latestCode) {
            codeEl.textContent = latestCode;
            codeEl.dataset.code = latestCode;
        }
    };

    const refresh = async () => {
        if (!codeEl.isConnected) {
            if (intervalId !== null) {
                clearInterval(intervalId);
                intervalSet.delete(intervalId);
                intervalId = null;
            }
            return;
        }
        const now = Date.now();
        const epochSec = Math.floor(now / 1000);
        const step = Math.floor(epochSec / spec.period);
        const remaining = spec.period - (epochSec % spec.period);
        if (timerEl) {
            timerEl.textContent = `${remaining}s`;
            timerEl.classList.toggle("is-expiring", remaining <= 5);
        }
        if (step !== lastStep || !latestCode) {
            lastStep = step;
            try {
                const code = await computeTotp(spec.secret, {
                    timestampMs: now,
                    period: spec.period,
                    digits: spec.digits,
                    algorithm: spec.algorithm,
                });
                if (!codeEl.isConnected) return;
                latestCode = code;
                paintCode();
            } catch (_) {
                if (codeEl.isConnected) codeEl.textContent = "ERR";
            }
        } else {
            paintCode();
        }
    };

    const copyNow = async () => {
        let code = latestCode;
        if (!code) {
            try {
                code = await computeTotp(spec.secret, {
                    timestampMs: Date.now(),
                    period: spec.period,
                    digits: spec.digits,
                    algorithm: spec.algorithm,
                });
                latestCode = code;
            } catch (_) {
                return;
            }
        }
        copySecretWithAutoClear(code, {
            label: state.shoulderSurfing ? "Copied" : (copyLabel || "2FA code copied"),
            seconds: 30,
        });
        if (typeof onAfterCopy === "function") {
            try { onAfterCopy(code); } catch (_) {}
        }
    };

    if (copyBtn) {
        copyBtn.addEventListener("click", async (e) => {
            e.preventDefault();
            e.stopPropagation();
            await copyNow();
        });
    }

    refresh();
    intervalId = setInterval(refresh, 1000);
    intervalSet.add(intervalId);
    return { copyNow };
}

function onWikiLinkClick(targetName) {
    if (editMode) return;
    const match = resolveWikiTarget(targetName, entries);
    if (!match) {
        flashStatus(`Note not found: ${targetName}`, 1400);
        return;
    }
    selectNoteByName(match.name);
}

// Expand plain text segments returned by tokenizeReadOnlyText to also detect
// safe tel: / Phone: numbers and Address: / Location: / Venue: lines using
// smartNote.js's extractLineActions while preserving the exact lossless invariant.
function expandTextSegmentWithLineActions(rawText) {
    if (!rawText) return [];
    const lines = rawText.split(/(\r?\n)/);
    const out = [];

    for (let i = 0; i < lines.length; i++) {
        const part = lines[i];
        if (!part) continue;
        if (part === "\n" || part === "\r\n") {
            out.push({ type: "text", raw: part });
            continue;
        }
        const actions = extractLineActions(part);
        const callAct = actions.find((a) => a.type === "call");
        const mapsAct = actions.find((a) => a.type === "maps");

        if (mapsAct) {
            const m = /^(\s*[^:=\n]{1,40}?\s*[:=]\s*)(.+?)(\s*)$/.exec(part);
            if (m && m[2]) {
                if (m[1]) out.push({ type: "text", raw: m[1] });
                out.push({ type: "maps", raw: m[2], href: mapsAct.href });
                if (m[3]) out.push({ type: "text", raw: m[3] });
                continue;
            }
        }

        if (callAct) {
            const telUriMatch = /tel:[+\d().\-*#;,]+/i.exec(part);
            if (telUriMatch) {
                const start = telUriMatch.index;
                const end = start + telUriMatch[0].length;
                if (start > 0) out.push({ type: "text", raw: part.slice(0, start) });
                out.push({ type: "tel", raw: telUriMatch[0], href: callAct.href });
                if (end < part.length) out.push({ type: "text", raw: part.slice(end) });
                continue;
            }
            const kv = /^(\s*[^:=\n]{1,40}?\s*[:=]\s*)(.+)$/.exec(part);
            const searchStr = kv ? kv[2] : part;
            const offset = kv ? kv[1].length : 0;
            const phoneRe = kv
                ? /(?<![A-Za-z0-9])(\+?\d[\d\s().-]{5,20}\d)(?![A-Za-z0-9])/
                : /(?<![A-Za-z0-9+])(\+[1-9]\d{0,3}[\s.-]?(?:\(\d{1,4}\)[\s.-]?)?\d[\d\s().-]{5,16}\d)(?![A-Za-z0-9])/;
            const pm = phoneRe.exec(searchStr);
            if (pm && pm[1]) {
                const start = offset + pm.index;
                const end = start + pm[1].length;
                if (start > 0) out.push({ type: "text", raw: part.slice(0, start) });
                out.push({ type: "tel", raw: pm[1], href: callAct.href });
                if (end < part.length) out.push({ type: "text", raw: part.slice(end) });
                continue;
            }
        }

        out.push({ type: "text", raw: part });
    }
    return out;
}

function decorateReadOnlySmartContent(editor) {
    if (editMode || !editor) return;

    const textNodes = [];
    const walker = document.createTreeWalker(editor, NodeFilter.SHOW_TEXT, {
        acceptNode(node) {
            if (!node.nodeValue || !node.nodeValue.trim()) return NodeFilter.FILTER_REJECT;
            const parent = node.parentElement;
            if (
                parent &&
                parent.closest(
                    '.secret-mask, .media-embed, .embed-del, .secret-copy-btn, a, button, [data-smart-runtime="1"], mark.find-hit'
                )
            ) {
                return NodeFilter.FILTER_REJECT;
            }
            return NodeFilter.FILTER_ACCEPT;
        },
    });

    let tn;
    while ((tn = walker.nextNode())) {
        textNodes.push(tn);
    }

    for (const node of textNodes) {
        const text = node.nodeValue || "";
        const baseSegs = tokenizeReadOnlyText(text);
        if (!baseSegs.length) continue;

        const segs = [];
        for (const s of baseSegs) {
            if (s.type === "text") {
                segs.push(...expandTextSegmentWithLineActions(s.raw));
            } else {
                segs.push(s);
            }
        }

        // Strict no-op when a text node contains zero smart tokens (zero DOM churn on plain notes).
        if (!segs.some((s) => s.type !== "text")) continue;
        // Defensive lossless round-trip invariant check.
        if (segs.map((s) => s.raw).join("") !== text) continue;

        const frag = document.createDocumentFragment();
        for (const seg of segs) {
            if (seg.type === "text") {
                frag.appendChild(document.createTextNode(seg.raw));
                continue;
            }

            if (seg.type === "url" || seg.type === "mailto" || seg.type === "upi" || seg.type === "tel" || seg.type === "maps") {
                const safeHref = parseSafeUrl(seg.href);
                if (!safeHref) {
                    frag.appendChild(document.createTextNode(seg.raw));
                    continue;
                }
                const a = document.createElement("a");
                a.className = "note-smart-link";
                a.href = safeHref;
                a.dataset.smartRuntime = "1";
                a.dataset.smartType = seg.type;
                a.dataset.raw = seg.raw;
                if (seg.type === "url" || seg.type === "maps") {
                    a.target = "_blank";
                    a.rel = "noopener noreferrer";
                }
                a.textContent = seg.raw;
                frag.appendChild(a);
                continue;
            }

            if (seg.type === "wiki") {
                const btn = document.createElement("button");
                btn.type = "button";
                btn.className = "note-wiki-link";
                btn.contentEditable = "false";
                btn.dataset.smartRuntime = "1";
                btn.dataset.raw = seg.raw;
                btn.dataset.wikiTarget = seg.target;
                btn.title = `Open note "${seg.target}"`;
                btn.textContent = seg.target;
                btn.addEventListener("click", (e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    onWikiLinkClick(seg.target);
                });
                frag.appendChild(btn);
                continue;
            }

            if (seg.type === "totp" && seg.totp) {
                const spec = seg.totp;
                const chip = document.createElement("span");
                chip.className = "note-totp-chip";
                chip.contentEditable = "false";
                chip.dataset.smartRuntime = "1";
                chip.dataset.raw = seg.raw;

                if (seg.raw.toLowerCase().startsWith("otpauth://")) {
                    const lbl = document.createElement("span");
                    lbl.className = "note-totp-label";
                    lbl.textContent = [spec.issuer, spec.label].filter(Boolean).join(" · ") || "2FA";
                    chip.appendChild(lbl);
                }

                const codeEl = document.createElement("span");
                codeEl.className = "note-totp-code";
                codeEl.textContent = "••••••";

                const timerEl = document.createElement("span");
                timerEl.className = "note-totp-countdown";
                timerEl.textContent = `${spec.period}s`;

                const copyBtn = document.createElement("button");
                copyBtn.type = "button";
                copyBtn.className = "note-totp-copy";
                copyBtn.title = "Copy live 2FA code (30s auto-clear)";
                copyBtn.setAttribute("aria-label", "Copy live 2FA code");
                copyBtn.textContent = "Copy";

                chip.append(codeEl, timerEl, copyBtn);
                frag.appendChild(chip);

                bindLiveTotpWidget({
                    spec,
                    codeEl,
                    timerEl,
                    copyBtn,
                    intervalSet: editorTotpIntervals,
                    copyLabel: "2FA code copied",
                });
                continue;
            }

            frag.appendChild(document.createTextNode(seg.raw));
        }

        if (node.parentNode) node.parentNode.replaceChild(frag, node);
    }
}

function unwrapSmartDecorations(root) {
    if (!root) return;
    const widgets = root.querySelectorAll('[data-smart-runtime="1"]');
    if (!widgets.length) return;
    widgets.forEach((el) => {
        const raw = el.getAttribute("data-raw") ?? el.textContent ?? "";
        el.replaceWith(document.createTextNode(raw));
    });
    root.normalize();
}

function stripSmartDecorationsForEdit(editor) {
    clearEditorTotpIntervals();
    unwrapSmartDecorations(editor);
}

// --- Phase 3 Wave 1: QR Transfer Modal (#3) ----------------------------------
function closeQrTransferModal() {
    if (!activeQrModalClose) return;
    const fn = activeQrModalClose;
    activeQrModalClose = null;
    try { fn(); } catch (_) {}
}

function openQrTransferModal({ payload, title = "QR Transfer", subtitle = "", ariaLabel = "QR transfer code" }) {
    closeQrTransferModal();
    const body = document.createElement("div");
    body.id = "qr-transfer-modal";
    body.className = "modal-text qr-transfer-body";

    if (subtitle) {
        const sub = document.createElement("p");
        sub.className = "muted small qr-transfer-sub";
        sub.textContent = subtitle;
        body.appendChild(sub);
    }

    const qrWrap = document.createElement("div");
    qrWrap.className = "totp-qr-wrap";
    qrWrap.appendChild(renderQrSvg(payload, { size: 220, ariaLabel }));
    body.appendChild(qrWrap);

    const hint = document.createElement("p");
    hint.className = "muted small qr-transfer-hint";
    hint.textContent = "Closes automatically if you switch tabs, blur the window, or lock.";
    body.appendChild(hint);

    const modalPromise = buildModal({
        title,
        body,
        buttons: [{ label: "Close", value: true, primary: true, variant: "btn-filled", isCancel: true }],
    });

    const closeThis = () => {
        const card = body.closest(".modal-card");
        const closeBtn = card && card.querySelector(".modal-actions .btn");
        if (closeBtn) {
            closeBtn.click();
        } else {
            const backdrop = body.closest(".modal-backdrop");
            if (backdrop) backdrop.remove();
        }
    };
    activeQrModalClose = closeThis;
    modalPromise.finally(() => {
        if (activeQrModalClose === closeThis) activeQrModalClose = null;
    });
    return modalPromise;
}

// --- Phase 3 Wave 1: Edit-Mode Luhn Typo Warning (#19) -----------------------
function clearLuhnWarning() {
    if (luhnCheckTimer) {
        clearTimeout(luhnCheckTimer);
        luhnCheckTimer = null;
    }
    const bar = document.getElementById("luhn-warning-bar");
    if (bar) {
        bar.hidden = true;
        bar.textContent = "";
    }
}

function scheduleLuhnCheck() {
    if (!editMode || !current || isMediaType(current.meta)) {
        clearLuhnWarning();
        return;
    }
    if (luhnCheckTimer) clearTimeout(luhnCheckTimer);
    luhnCheckTimer = setTimeout(runLuhnCheck, 220);
}

function runLuhnCheck() {
    luhnCheckTimer = null;
    const bar = document.getElementById("luhn-warning-bar");
    const editor = document.getElementById("editor");
    if (!bar || !editor || !editMode || !current || isMediaType(current.meta)) {
        if (bar) {
            bar.hidden = true;
            bar.textContent = "";
        }
        return;
    }
    const text = extractQuickCopyLines(editor).map((l) => l.fullText).join("\n");
    const invalid = findInvalidLuhnCards(text);
    if (!invalid.length) {
        bar.hidden = true;
        bar.textContent = "";
        return;
    }
    const list = invalid.map((c) => c.masked).join(", ");
    bar.textContent = `⚠️ Possible card number typo (Luhn check failed): ${list}`;
    bar.hidden = false;
}

// --- Phase 3 Wave 1: Camera Scan (#8) & Voice Memo Recorder (#10) ------------
async function onScanPhoto(e) {
    const file = e.target.files && e.target.files[0];
    e.target.value = "";
    if (!editMode || !file) return;
    try {
        const result = await withStatus("Optimizing photo...", () => stripAndCompressImage(file));
        if (!editMode) return;
        insertImageEmbed(result.dataUrl);
        await flashStatus(
            `Scanned photo embedded (${formatBytes(result.compressedBytes)}, EXIF stripped)`,
            1500
        );
    } catch (err) {
        console.error("Camera photo scan failed", err);
        await showAlert("Could not process this photo. Please try another image.", "Photo scan failed");
    }
}

async function onOpenVoiceMemoModal() {
    if (!editMode || !current || isMediaType(current.meta)) return;
    if (!isVoiceRecordingSupported()) {
        await showAlert("Voice memo recording is not supported in this browser.", "Voice Memo");
        return;
    }

    const savedRange = saveEditorRange();
    const body = document.createElement("div");
    body.id = "voice-memo-modal";
    body.className = "modal-text voice-memo-body";

    const statusLine = document.createElement("div");
    statusLine.id = "voice-memo-status";
    statusLine.className = "voice-memo-status";
    statusLine.textContent = "Ready to record. Audio stays in RAM until embedded and encrypted.";

    const timerEl = document.createElement("div");
    timerEl.id = "voice-memo-timer";
    timerEl.className = "voice-memo-timer";
    timerEl.textContent = "0:00";

    const errEl = document.createElement("div");
    errEl.id = "voice-memo-error";
    errEl.className = "inline-error";

    body.append(statusLine, timerEl, errEl);

    let recorder = null;
    let busy = false;
    let autoStopResult = null;
    let actionBtnEl = null;

    const triggerCancelClose = () => {
        const card = body.closest(".modal-card");
        const cancelBtn = card && card.querySelector(".modal-actions .btn");
        if (cancelBtn) cancelBtn.click();
    };

    const onActionClick = () => {
        if (busy) return undefined;
        errEl.textContent = "";

        if (!recorder) {
            busy = true;
            if (actionBtnEl) actionBtnEl.disabled = true;
            statusLine.textContent = "Requesting microphone access…";
            return (async () => {
                suspendSessionTimer();
                try {
                    const rec = await createVoiceMemoRecorder({
                        onTick: (elapsedMs) => {
                            if (timerEl.isConnected) timerEl.textContent = formatDuration(elapsedMs);
                        },
                        onAutoStop: (res, err) => {
                            if (activeVoiceRecorder === rec) activeVoiceRecorder = null;
                            recorder = null;
                            if (res) {
                                autoStopResult = res;
                                triggerCancelClose();
                            } else if (err && errEl.isConnected) {
                                errEl.textContent = err.message || "Recording stopped with an error.";
                            }
                        },
                    });
                    if (!body.isConnected) {
                        rec.cancel();
                        return undefined;
                    }
                    recorder = rec;
                    activeVoiceRecorder = rec;
                    body.classList.add("is-recording");
                    statusLine.textContent = "Recording… (kept in RAM)";
                    if (actionBtnEl) {
                        actionBtnEl.textContent = "Stop & Embed";
                        actionBtnEl.classList.remove("btn-filled");
                        actionBtnEl.classList.add("btn-danger");
                    }
                } catch (err) {
                    errEl.textContent = (err && err.message) || "Microphone access was denied or unavailable.";
                    statusLine.textContent = "Ready to record.";
                } finally {
                    resumeSessionTimer();
                    busy = false;
                    if (actionBtnEl && actionBtnEl.isConnected) actionBtnEl.disabled = false;
                }
                return undefined;
            })();
        }

        busy = true;
        if (actionBtnEl) actionBtnEl.disabled = true;
        statusLine.textContent = "Encoding voice memo…";
        const activeRec = recorder;
        recorder = null;
        if (activeVoiceRecorder === activeRec) activeVoiceRecorder = null;
        return activeRec.stop().catch((err) => {
            busy = false;
            if (actionBtnEl && actionBtnEl.isConnected) {
                actionBtnEl.disabled = false;
                actionBtnEl.textContent = "Start Recording";
                actionBtnEl.classList.remove("btn-danger");
                actionBtnEl.classList.add("btn-filled");
            }
            body.classList.remove("is-recording");
            statusLine.textContent = "Ready to record.";
            errEl.textContent = (err && err.message) || "Could not finalize recording.";
            return undefined;
        });
    };

    const modalPromise = buildModal({
        title: "Record Voice Memo",
        body,
        buttons: [
            { label: "Cancel", value: null, variant: "btn-tonal", isCancel: true },
            { label: "Start Recording", variant: "btn-filled", onClick: onActionClick },
        ],
    });

    const card = body.closest(".modal-card");
    const actionBtns = card ? card.querySelectorAll(".modal-actions .btn") : [];
    if (actionBtns[0]) actionBtns[0].id = "btn-voice-cancel";
    if (actionBtns[1]) {
        actionBtns[1].id = "btn-voice-action";
        actionBtnEl = actionBtns[1];
    }

    let result = null;
    try {
        result = await modalPromise;
    } finally {
        if (recorder) {
            try { recorder.cancel(); } catch (_) {}
            if (activeVoiceRecorder === recorder) activeVoiceRecorder = null;
            recorder = null;
        }
    }

    const finalAudio = result || autoStopResult;
    if (!finalAudio || !finalAudio.dataUrl || !editMode || !current || isMediaType(current.meta)) return;

    restoreEditorRange(savedRange);
    const durStr = formatDuration(finalAudio.durationMs);
    insertAudioEmbed(finalAudio.dataUrl, { caption: `🎙️ Voice memo (${durStr})` });
    await flashStatus(`Voice memo embedded (${durStr})`, 1400);
}

// --- Phase 3 Wave 1: Backlinks Scanner & Rename Link Helper (#18) ------------
async function collectNormalNoteTextsForBacklinks({ excludeId = null, cacheOnly = false } = {}) {
    const fp = filePassword();
    if (!fp) return [];
    const candidates = entries.filter(
        (e) => e.id !== excludeId && !isMarkedSensitive(e.meta) && !isMediaType(e.meta)
    );
    const out = [];

    for (const e of candidates) {
        if (notePlainTextCache.has(e.id)) {
            out.push({ id: e.id, name: e.name, text: notePlainTextCache.get(e.id) });
            continue;
        }
        try {
            let cipher = null;
            if (state.mode === "offline") {
                if (e.cached === false || !e.localKey) continue;
                cipher = await readCachedEntryCipher(e.localKey, state.activeAccountKey);
            } else if (e.cached && e.localKey) {
                cipher = await readCachedEntryCipher(e.localKey, state.activeAccountKey);
            } else if (!cacheOnly) {
                cipher = await downloadText(e.id);
            }
            if (typeof cipher !== "string") continue;
            const stored = decryptData(cipher, fp);
            if (isSensitiveContent(stored)) continue;
            const parsed = (e.meta && e.meta.FileType)
                ? { meta: e.meta, content: stored }
                : parseNote(stored);
            if (isMediaType(parsed.meta)) continue;
            const plain = htmlToPlainText(parsed.content);
            notePlainTextCache.set(e.id, plain);
            if (state.ramNoteTexts) state.ramNoteTexts.set(e.id, parsed.content);
            out.push({ id: e.id, name: e.name, text: plain });
        } catch (_) {
            /* skip unreadable note */
        }
    }
    return out;
}

function replaceWikiLinksInHtml(html, oldName, newName) {
    if (typeof html !== "string" || !html) return html;
    const doc = new DOMParser().parseFromString(html, "text/html");
    if (!doc || !doc.body) return html;
    let changed = false;
    const walker = doc.createTreeWalker(doc.body, NodeFilter.SHOW_TEXT);
    let tn;
    while ((tn = walker.nextNode())) {
        const before = tn.nodeValue || "";
        if (!before.includes("[[")) continue;
        const after = replaceWikiLinksInText(before, oldName, newName);
        if (after !== before) {
            tn.nodeValue = after;
            changed = true;
        }
    }
    return changed ? doc.body.innerHTML : html;
}

async function offerRenameBacklinkUpdates(oldName, newName, renamedId) {
    if (state.mode !== "online" || !oldName || !newName || oldName === newName) return;
    const cachedNotes = await collectNormalNoteTextsForBacklinks({ excludeId: renamedId, cacheOnly: true });
    const linking = findBacklinks(oldName, cachedNotes);
    if (!linking.length) return;

    const previewNames = linking.slice(0, 3).map((n) => `"${n.name}"`).join(", ")
        + (linking.length > 3 ? ` +${linking.length - 3} more` : "");
    const ok = await showConfirm(
        `${linking.length} note${linking.length === 1 ? "" : "s"} (${previewNames}) link to [[${oldName}]]. Update those links to [[${newName}]]?`,
        "Update note links"
    );
    if (!ok) return;

    const fp = filePassword();
    if (!fp) return;
    let updatedCount = 0;

    await withStatus("Updating links...", async () => {
        for (const target of linking) {
            const entry = entries.find((e) => e.id === target.id);
            if (!entry || isMarkedSensitive(entry.meta) || isMediaType(entry.meta)) continue;
            try {
                const cipher = await downloadText(entry.id);
                const stored = decryptData(cipher, fp);
                if (isSensitiveContent(stored)) continue;
                const parsed = (entry.meta && entry.meta.FileType)
                    ? { meta: entry.meta, content: stored }
                    : parseNote(stored);
                if (isMediaType(parsed.meta)) continue;
                const nextHtml = replaceWikiLinksInHtml(parsed.content, oldName, newName);
                if (nextHtml === parsed.content) continue;
                const nextMeta = { ...parsed.meta, DateTimeModified: nowStamp() };
                const nextCipher = encryptData(nextHtml, fp);
                await updateTextFile(entry.id, nextCipher, nextMeta);
                await writeThroughUpsert(entry.id, entry.name, nextMeta, nextCipher);
                entry.meta = nextMeta;
                notePlainTextCache.set(entry.id, htmlToPlainText(nextHtml));
                if (state.ramNoteTexts) state.ramNoteTexts.set(entry.id, nextHtml);
                updatedCount++;
            } catch (err) {
                console.error("Failed to update backlink in", entry.name, err);
            }
        }
    });

    if (updatedCount > 0) {
        await flashStatus(`Updated links in ${updatedCount} note${updatedCount === 1 ? "" : "s"}`, 1400);
    }
}

// --- Phase 3 Wave 2: Shoulder-Surfing Mode (#16) -----------------------------
function applyShoulderSurfingUi({ skipRebuild = false } = {}) {
    const active = Boolean(state.shoulderSurfing);
    if (active) {
        document.documentElement.dataset.shoulderSurfing = "1";
        clearSecretRevealTimers();
    } else {
        delete document.documentElement.dataset.shoulderSurfing;
    }

    const mainPage = document.querySelector(".main-page");
    if (mainPage) mainPage.classList.toggle("is-shoulder-surfing", active);

    const pill = document.getElementById("shoulder-surfing-pill");
    if (pill) pill.hidden = !active;

    const editor = document.getElementById("editor");
    if (editor) {
        editor.querySelectorAll(".note-totp-code").forEach((codeEl) => {
            if (active) {
                codeEl.textContent = "••••••••";
                delete codeEl.dataset.code;
            }
        });
    }

    if (!skipRebuild) {
        rebuildSelect(current ? current.name : shownSelection);
        if (quickCopyOpen) openQuickCopyMode();
        if (splitPaneOpen) renderSplitPaneChromeForPrivacy();
        if (!current) renderHomeDashboard();
    }
}

// --- Phase 3 Wave 2: 30-Day Encrypted Trash (#17) ----------------------------
const TRASH_MS_PER_DAY = 86_400_000;

async function autoPurgeExpiredTrash() {
    if (state.mode !== "online" || !state.folders.manager) return;
    const rawMap = state.settingsJson && state.settingsJson.trashed_notes && typeof state.settingsJson.trashed_notes === "object"
        ? state.settingsJson.trashed_notes
        : null;
    // Never issue extra Drive requests when there is no known Trash activity.
    if ((!rawMap || Object.keys(rawMap).length === 0) && !state.trashFolderId) return;

    const trashId = state.trashFolderId || (state.trashFolderId = await findTrashFolder(state.folders.manager));
    if (!trashId) {
        if (rawMap && Object.keys(rawMap).length > 0) {
            const nextSettings = { ...(state.settingsJson || DEFAULT_SETTINGS) };
            delete nextSettings.trashed_notes;
            await persistSettingsJson(nextSettings, { silent: true });
        }
        return;
    }

    const trashFiles = await listTrash(trashId);
    const trashDays = resolveTrashDays(state.settingsJson);
    const retentionMs = trashDays > 0 ? trashDays * TRASH_MS_PER_DAY : 0;
    const now = Date.now();
    const nextTrashed = { ...(rawMap || {}) };
    const liveIds = new Set(trashFiles.map((f) => f.id));
    let changed = false;

    for (const id of Object.keys(nextTrashed)) {
        if (!liveIds.has(id)) {
            delete nextTrashed[id];
            changed = true;
        }
    }

    if (trashDays > 0) {
        for (const f of trashFiles) {
            const rec = nextTrashed[f.id];
            const deletedIso = (rec && rec.deletedAt) || f.modifiedTime || null;
            const deletedMs = deletedIso ? Date.parse(deletedIso) : NaN;
            if (Number.isFinite(deletedMs) && (now - deletedMs) > retentionMs) {
                try {
                    await deleteFile(f.id);
                    if (nextTrashed[f.id]) {
                        delete nextTrashed[f.id];
                        changed = true;
                    }
                } catch (err) {
                    console.error("Could not auto-purge trashed file", f.id, err);
                }
            }
        }
    }

    if (changed) {
        await persistSettingsJson(
            { ...(state.settingsJson || DEFAULT_SETTINGS), trashed_notes: nextTrashed },
            { silent: true }
        );
    }
}

function resolveRestoredName(baseName) {
    const existingLower = new Set(entries.map((e) => e.name.toLowerCase()));
    if (!existingLower.has(baseName.toLowerCase())) return baseName;
    const firstTry = `${baseName} (restored)`;
    if (!existingLower.has(firstTry.toLowerCase())) return firstTry;
    for (let i = 2; i < 1000; i++) {
        const candidate = `${baseName} (restored ${i})`;
        if (!existingLower.has(candidate.toLowerCase())) return candidate;
    }
    return `${baseName} (restored ${Date.now()})`;
}

async function openTrashModal() {
    if (state.mode !== "online" || !state.folders.manager) {
        await showAlert("Trash is only available while connected to Google Drive.", "Offline");
        return;
    }

    let trashId = state.trashFolderId;
    let trashFiles = [];
    try {
        await withStatus("Loading Trash...", async () => {
            if (!trashId) {
                trashId = await findTrashFolder(state.folders.manager);
                if (trashId) state.trashFolderId = trashId;
            }
            if (trashId) {
                trashFiles = await listTrash(trashId);
            }
        });
    } catch (err) {
        console.error(err);
        await showAlert("Could not load Trash.", "Error");
        return;
    }

    const trashDays = resolveTrashDays(state.settingsJson);
    const body = document.createElement("div");
    body.id = "trash-modal";
    body.className = "trash-modal-body";

    const intro = document.createElement("p");
    intro.className = "muted small trash-intro";
    intro.textContent = trashDays > 0
        ? `Deleted notes stay encrypted in Trash for ${trashDays} days before permanent deletion.`
        : "Encrypted Trash is currently turned off in Settings. Existing trashed items stay here until restored or deleted.";
    body.appendChild(intro);

    const listEl = document.createElement("div");
    listEl.id = "trash-list";
    listEl.className = "trash-list";
    body.appendChild(listEl);

    let emptyBtnEl = null;

    const removeTrashedRecord = async (fileIds) => {
        const cur = state.settingsJson && state.settingsJson.trashed_notes && typeof state.settingsJson.trashed_notes === "object"
            ? { ...state.settingsJson.trashed_notes }
            : {};
        let changed = false;
        for (const id of fileIds) {
            if (Object.prototype.hasOwnProperty.call(cur, id)) {
                delete cur[id];
                changed = true;
            }
        }
        if (changed) {
            await persistSettingsJson({
                ...(state.settingsJson || DEFAULT_SETTINGS),
                trashed_notes: cur,
            });
        }
    };

    const paintList = () => {
        listEl.textContent = "";
        if (emptyBtnEl) emptyBtnEl.disabled = trashFiles.length === 0;

        if (trashFiles.length === 0) {
            const empty = document.createElement("div");
            empty.className = "trash-empty muted small";
            empty.textContent = "Trash is empty.";
            listEl.appendChild(empty);
            return;
        }

        const metaMap = (state.settingsJson && state.settingsJson.trashed_notes && typeof state.settingsJson.trashed_notes === "object")
            ? state.settingsJson.trashed_notes
            : {};

        for (const f of trashFiles) {
            const rec = metaMap[f.id] || null;
            const displayName = (rec && rec.name) || f.name || "Untitled";
            const isSens = Boolean((rec && rec.sensitive) || isMarkedSensitive(f.appProperties));
            const deletedIso = (rec && rec.deletedAt) || f.modifiedTime || null;
            const deletedMs = deletedIso ? Date.parse(deletedIso) : Date.now();

            const row = document.createElement("div");
            row.className = "trash-row";
            row.dataset.fileId = f.id;
            row.dataset.noteName = displayName;

            const info = document.createElement("div");
            info.className = "trash-row-info";

            const titleEl = document.createElement("div");
            titleEl.className = "trash-row-title";
            titleEl.textContent = `${displayName}${isSens ? " \u{1F512}" : ""}`;

            const subEl = document.createElement("div");
            subEl.className = "trash-row-sub muted small";
            subEl.textContent = deletedIso ? `Deleted ${formatDateTime(deletedIso)}` : "Deleted";

            if (trashDays > 0 && Number.isFinite(deletedMs)) {
                const daysLeft = Math.max(0, Math.ceil((deletedMs + trashDays * TRASH_MS_PER_DAY - Date.now()) / TRASH_MS_PER_DAY));
                const badge = document.createElement("span");
                badge.className = "trash-days-badge";
                badge.textContent = `${daysLeft}d left`;
                subEl.append(" ", badge);
            }

            info.append(titleEl, subEl);

            const actions = document.createElement("div");
            actions.className = "trash-row-actions";

            const restoreBtn = document.createElement("button");
            restoreBtn.type = "button";
            restoreBtn.className = "btn btn-tonal btn-sm trash-restore-btn";
            restoreBtn.textContent = "Restore";
            restoreBtn.addEventListener("click", async () => {
                restoreBtn.disabled = true;
                delBtn.disabled = true;
                try {
                    const restoredName = resolveRestoredName(displayName);
                    const patchMeta = restoredName !== f.name ? { name: restoredName } : null;
                    await withStatus("Restoring...", async () => {
                        await moveFile(f.id, state.folders.entries, trashId, patchMeta);
                    });
                    await removeTrashedRecord([f.id]);
                    const restoredMeta = f.appProperties || null;
                    entries.push({ id: f.id, name: restoredName, meta: restoredMeta });
                    sortEntries();
                    rebuildSelect(current ? current.name : "");
                    updateButtons();
                    if (state.trustedDevice) {
                        try {
                            const cipher = await downloadText(f.id);
                            await writeThroughUpsert(f.id, restoredName, restoredMeta || {}, cipher);
                        } catch (_) {}
                    }
                    trashFiles = trashFiles.filter((x) => x.id !== f.id);
                    paintList();
                    await flashStatus(`Restored "${restoredName}"`, 1300);
                } catch (err) {
                    console.error(err);
                    await showAlert("Could not restore this note.", "Error");
                    restoreBtn.disabled = false;
                    delBtn.disabled = false;
                }
            });

            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.className = "btn btn-danger btn-sm trash-delete-btn";
            delBtn.textContent = "Delete Forever";
            delBtn.addEventListener("click", async () => {
                const ok = await showConfirm(
                    `Permanently delete "${displayName}"? This cannot be undone.`,
                    "Delete forever"
                );
                if (!ok) return;
                restoreBtn.disabled = true;
                delBtn.disabled = true;
                try {
                    await withStatus("Deleting...", () => deleteFile(f.id));
                    await removeTrashedRecord([f.id]);
                    trashFiles = trashFiles.filter((x) => x.id !== f.id);
                    paintList();
                    await flashStatus("Deleted permanently", 1100);
                } catch (err) {
                    console.error(err);
                    await showAlert("Could not permanently delete this note.", "Error");
                    restoreBtn.disabled = false;
                    delBtn.disabled = false;
                }
            });

            actions.append(restoreBtn, delBtn);
            row.append(info, actions);
            listEl.appendChild(row);
        }
    };

    const modalPromise = buildModal({
        title: "Trash",
        body,
        buttons: [
            {
                label: "Empty Trash",
                variant: "btn-danger",
                onClick: async () => {
                    if (trashFiles.length === 0) return undefined;
                    const ok = await showConfirm(
                        `Permanently delete all ${trashFiles.length} item${trashFiles.length === 1 ? "" : "s"} in Trash? This cannot be undone.`,
                        "Empty Trash"
                    );
                    if (!ok) return undefined;
                    if (emptyBtnEl) emptyBtnEl.disabled = true;
                    const idsToRemove = [];
                    try {
                        await withStatus("Emptying Trash...", async () => {
                            for (const f of trashFiles) {
                                await deleteFile(f.id);
                                idsToRemove.push(f.id);
                            }
                        });
                        const nextSettings = { ...(state.settingsJson || DEFAULT_SETTINGS) };
                        delete nextSettings.trashed_notes;
                        await persistSettingsJson(nextSettings);
                        trashFiles = [];
                        paintList();
                        await flashStatus("Trash emptied", 1100);
                    } catch (err) {
                        console.error(err);
                        if (idsToRemove.length > 0) {
                            await removeTrashedRecord(idsToRemove).catch(() => {});
                            trashFiles = trashFiles.filter((x) => !idsToRemove.includes(x.id));
                            paintList();
                        }
                        await showAlert("Could not empty all items from Trash.", "Error");
                    }
                    return undefined;
                },
            },
            { label: "Close", value: true, primary: true, variant: "btn-filled", isCancel: true },
        ],
    });

    const card = body.closest(".modal-card");
    const actionBtns = card ? card.querySelectorAll(".modal-actions .btn") : [];
    if (actionBtns[0]) {
        actionBtns[0].id = "btn-empty-trash";
        emptyBtnEl = actionBtns[0];
    }
    paintList();

    await modalPromise;
}

// --- Phase 3 Wave 2: Safe Calendar .ics Export (#4) & Dead Drop (#9) ---------
function triggerTextDownload(filename, content, mimeType) {
    createScopedSuspension(10_000, 1000);
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function openCalendarIcsModal({ noteName, isoDate, label = "" }) {
    if (!isValidIsoDate(isoDate)) return;

    const body = document.createElement("div");
    body.id = "ics-export-modal";
    body.className = "modal-text ics-export-body";

    const notice = document.createElement("p");
    notice.className = "muted small";
    notice.textContent = "Zero secrets included — only the reminder title and date below are written to the .ics calendar file. No note contents, passwords, or ID numbers are ever exported.";
    body.appendChild(notice);

    const dateInfo = document.createElement("p");
    dateInfo.className = "small";
    dateInfo.style.margin = "8px 0 12px";
    dateInfo.textContent = label ? `Date: ${isoDate} (${label})` : `Date: ${isoDate}`;
    body.appendChild(dateInfo);

    const titleLbl = document.createElement("label");
    titleLbl.className = "field-label";
    titleLbl.setAttribute("for", "ics-title-input");
    titleLbl.textContent = "Calendar event title (generic)";
    const titleInput = document.createElement("input");
    titleInput.id = "ics-title-input";
    titleInput.type = "text";
    titleInput.className = "text-input";
    titleInput.maxLength = 120;
    titleInput.value = `Renew ${noteName}`;

    const alarmLbl = document.createElement("label");
    alarmLbl.className = "field-label";
    alarmLbl.setAttribute("for", "ics-alarm-days");
    alarmLbl.style.marginTop = "10px";
    alarmLbl.textContent = "Reminder alert";
    const alarmSel = document.createElement("select");
    alarmSel.id = "ics-alarm-days";
    alarmSel.className = "select-input";
    for (const [val, txt] of [
        ["0", "On the day"],
        ["1", "1 day before"],
        ["7", "7 days before (default)"],
        ["14", "14 days before"],
        ["30", "30 days before"],
    ]) {
        const opt = document.createElement("option");
        opt.value = val;
        opt.textContent = txt;
        if (val === "7") opt.selected = true;
        alarmSel.appendChild(opt);
    }

    body.append(titleLbl, titleInput, alarmLbl, alarmSel);

    const modalPromise = buildModal({
        title: "Calendar Reminder (.ics)",
        body,
        buttons: [
            { label: "Cancel", value: null, variant: "btn-tonal", isCancel: true },
            {
                label: "Download .ics",
                primary: true,
                variant: "btn-filled",
                onClick: () => ({
                    title: titleInput.value.trim() || `Renew ${noteName}`,
                    alarmDaysBefore: Number(alarmSel.value),
                }),
            },
        ],
    });
    const card = body.closest(".modal-card");
    const actionBtns = card ? card.querySelectorAll(".modal-actions .btn") : [];
    if (actionBtns[1]) actionBtns[1].id = "btn-download-ics";

    const result = await modalPromise;
    if (!result) return;

    const ics = buildSafeCalendarIcs({
        title: result.title,
        isoDate,
        alarmDaysBefore: result.alarmDaysBefore,
    });
    const safeBase = sanitizeName(result.title) || "reminder";
    triggerTextDownload(`${safeBase}-${isoDate}.ics`, ics, "text/calendar;charset=utf-8");
    await flashStatus("Calendar reminder downloaded", 1300);
}

async function openDeadDropModal(note, noteContent) {
    if (!note) return;

    const body = document.createElement("div");
    body.id = "dead-drop-modal";
    body.className = "modal-text dead-drop-body";

    const warn = document.createElement("p");
    warn.className = "muted small";
    warn.textContent = "Export a standalone offline .html copy encrypted with a separate one-time passphrase. Never use your Master Password — share the passphrase through a separate channel.";
    body.appendChild(warn);

    const p1Lbl = document.createElement("label");
    p1Lbl.className = "field-label";
    p1Lbl.setAttribute("for", "dd-passphrase");
    p1Lbl.style.marginTop = "10px";
    p1Lbl.textContent = "One-time passphrase (min 8 characters)";
    const p1Input = document.createElement("input");
    p1Input.id = "dd-passphrase";
    p1Input.type = "password";
    p1Input.className = "text-input";
    p1Input.autocomplete = "new-password";
    p1Input.placeholder = "Enter a separate one-time passphrase";

    const p2Lbl = document.createElement("label");
    p2Lbl.className = "field-label";
    p2Lbl.setAttribute("for", "dd-passphrase-confirm");
    p2Lbl.style.marginTop = "10px";
    p2Lbl.textContent = "Confirm one-time passphrase";
    const p2Input = document.createElement("input");
    p2Input.id = "dd-passphrase-confirm";
    p2Input.type = "password";
    p2Input.className = "text-input";
    p2Input.autocomplete = "new-password";
    p2Input.placeholder = "Re-enter the one-time passphrase";

    const errEl = document.createElement("div");
    errEl.id = "dd-error";
    errEl.className = "inline-error";

    body.append(p1Lbl, p1Input, p2Lbl, p2Input, errEl);

    const modalPromise = buildModal({
        title: `Share Encrypted Copy — ${note.name}`,
        body,
        buttons: [
            { label: "Cancel", value: null, variant: "btn-tonal", isCancel: true },
            {
                label: "Download Encrypted .html",
                primary: true,
                variant: "btn-filled",
                onClick: () => {
                    errEl.textContent = "";
                    const p1 = p1Input.value;
                    const p2 = p2Input.value;
                    const check = validateDeadDropPassphrase(p1);
                    if (!check.ok) {
                        errEl.textContent = check.reason;
                        p1Input.focus();
                        return undefined;
                    }
                    if (p1 !== p2) {
                        errEl.textContent = "Passphrases do not match.";
                        p2Input.focus();
                        return undefined;
                    }
                    p1Input.value = "";
                    p2Input.value = "";
                    return p1;
                },
            },
        ],
    });

    const card = body.closest(".modal-card");
    const actionBtns = card ? card.querySelectorAll(".modal-actions .btn") : [];
    if (actionBtns[1]) actionBtns[1].id = "btn-dd-download";
    setTimeout(() => p1Input.focus(), 0);

    const passphrase = await modalPromise;
    if (!passphrase) return;

    try {
        const created = await withStatus("Encrypting offline copy...", () =>
            createDeadDropFile({
                title: note.name,
                noteHtmlOrText: typeof noteContent === "string" ? noteContent : "",
                passphrase,
            })
        );
        const downloadName = `${created.filename.replace(/-deaddrop\.html$/i, "")}-encrypted.html`;
        triggerTextDownload(downloadName, created.html, "text/html;charset=utf-8");
        await flashStatus("Encrypted copy downloaded", 1400);
    } catch (err) {
        console.error("Failed to create encrypted Dead Drop copy", err);
        await showAlert(err?.message || "Could not create the encrypted copy.", "Error");
    }
}

// --- Phase 3 Wave 4: Pending Intents (#1 Share Target, #11 Shortcuts, #12 #q=) ---

async function processPendingIntent() {
    if (!document.getElementById("file-select")) return;
    const intent = consumePendingIntent();
    if (!intent) return;

    if (intent.type === "search") {
        const q = typeof intent.query === "string" ? intent.query.trim() : "";
        const existingInput = document.querySelector("#overlay-root .search-modal .search-input");
        if (existingInput) {
            existingInput.value = q;
            existingInput.dispatchEvent(new Event("input", { bubbles: true }));
            existingInput.focus();
            return;
        }
        await onSearch(q);
        return;
    }

    if (intent.type === "new") {
        if (state.mode === "online" || canOfflineWrite()) {
            await onNew();
        } else {
            const connect = await showConfirm(
                "Offline mode is read-only. Connect & Sync Google to create a new encrypted note?",
                "Read-Only (Offline)"
            );
            if (connect) await onConnectAndSync();
        }
        return;
    }

    if (intent.type === "pwgen") {
        if (editMode && current && !isMediaType(current.meta)) {
            onOpenPasswordGenerator();
        } else {
            showPasswordGeneratorModal({ canInsert: false });
        }
        return;
    }

    if (intent.type === "scratchpad") {
        await openQuickScratchpad();
        return;
    }

    if (intent.type === "share" && intent.shareId) {
        await handleShareIntent(intent.shareId);
    }
}

function formatLocalScratchpadTimestamp(now = new Date()) {
    const yyyy = String(now.getFullYear());
    const mm = String(now.getMonth() + 1).padStart(2, "0");
    const dd = String(now.getDate()).padStart(2, "0");
    const hh = String(now.getHours()).padStart(2, "0");
    const mi = String(now.getMinutes()).padStart(2, "0");
    return `${yyyy}-${mm}-${dd} ${hh}:${mi} \u2014\u00a0`;
}

function isScratchpadEligibleEntry(entry) {
    if (!entry || !entry.id) return false;
    const meta = entry.meta || entry.appProperties || {};
    if (isMarkedSensitive(meta)) return false;
    if (isMediaType(meta)) return false;
    return true;
}

function placeCaretAtEndOfNode(node) {
    const editor = document.getElementById("editor");
    if (!editor) return;
    editor.focus();
    try {
        const sel = window.getSelection();
        if (!sel) return;
        const range = document.createRange();
        const target = node || editor;
        range.selectNodeContents(target);
        range.collapse(false);
        sel.removeAllRanges();
        sel.addRange(range);
    } catch (_) {
        // Ignore selection errors if detached
    }
}

export async function openQuickScratchpad() {
    if (!document.getElementById("file-select")) return;

    const configuredId = typeof state.settingsJson?.scratchpad_note_id === "string"
        ? state.settingsJson.scratchpad_note_id.trim()
        : "";
    let target = configuredId
        ? entries.find((e) => e.id === configuredId && isScratchpadEligibleEntry(e)) || null
        : null;
    if (!target) {
        target = entries.find(
            (e) =>
                isScratchpadEligibleEntry(e) &&
                typeof e.name === "string" &&
                e.name.trim().toLowerCase() === "scratchpad"
        ) || null;
    }

    const ts = formatLocalScratchpadTimestamp();
    const offlineReadOnly = state.mode === "offline" && !canOfflineWrite();

    if (offlineReadOnly) {
        if (target && target.cached !== false) {
            if (!current || current.id !== target.id) {
                if (current && !(await confirmLeaveIfDirty())) return;
                const res = await loadNote(target);
                if (res === "shown") {
                    shownSelection = target.name;
                    const sel = document.getElementById("file-select");
                    if (sel) sel.value = target.name;
                    if (state.shoulderSurfing || currentSortOrder === "recent") rebuildSelect(target.name);
                    else renderSidebar();
                }
            }
            await showAlert(
                "Offline read-only mode: Connect & Sync (or enable Offline Edit Outbox) to edit Scratchpad.",
                "Read-Only (Offline)"
            );
            return;
        }
        await showAlert(
            "Connect & Sync (or enable Offline Edit Outbox) to create your Scratchpad.",
            "Read-Only (Offline)"
        );
        return;
    }

    if (target) {
        if (state.mode === "offline" && target.cached === false) {
            await showAlert(
                "Scratchpad is not cached offline. Connect & Sync Google to open and edit it.",
                "Offline mode"
            );
            return;
        }
        if (!current || current.id !== target.id) {
            if (current && !(await confirmLeaveIfDirty())) return;
            const res = await loadNote(target);
            if (res !== "shown") return;
            shownSelection = target.name;
            const sel = document.getElementById("file-select");
            if (sel) sel.value = target.name;
            if (state.shoulderSurfing || currentSortOrder === "recent") rebuildSelect(target.name);
            else renderSidebar();
        }
        if (quickCopyOpen) closeQuickCopyMode();
        setEditMode(true);
        const editor = document.getElementById("editor");
        if (editor) {
            const line = document.createElement("div");
            line.textContent = ts;
            editor.appendChild(line);
            placeCaretAtEndOfNode(line);
            markDirty();
        }
        return;
    }

    // Create a new normal text Scratchpad note
    if (current && !(await confirmLeaveIfDirty())) return;
    let name = "Scratchpad";
    if (entries.some((e) => typeof e.name === "string" && e.name.toLowerCase() === name.toLowerCase())) {
        let suffix = 2;
        while (
            entries.some(
                (e) => typeof e.name === "string" && e.name.toLowerCase() === `scratchpad ${suffix}`
            )
        ) {
            suffix++;
        }
        name = `Scratchpad ${suffix}`;
    }

    const initialHtml = `<div>${escapeHtml(ts)}</div>`;
    try {
        const stamp = nowStamp();
        const meta = {
            DateTimeCreated: stamp,
            DateTimeModified: stamp,
            CreationMethod: "new",
            FileType: "richtext",
        };
        if (state.mode === "offline") {
            const tempId = `offline-${crypto.randomUUID()}`;
            const queued = await withStatus("Creating Scratchpad offline...", () =>
                enqueueOfflineOutboxOp(
                    {
                        type: "create",
                        targetId: tempId,
                        tempId,
                        name,
                        contentHtml: initialHtml,
                        isSensitive: false,
                        appProperties: meta,
                        updatedAt: Date.now(),
                    },
                    filePassword(),
                    state.activeAccountKey
                )
            );
            entries.push({
                id: tempId,
                name,
                meta,
                appProperties: meta,
                cached: true,
                localKey: queued.entry.localKey,
                size: queued.entry.size,
                modifiedTime: queued.entry.modifiedTime,
                md5Checksum: null,
                pendingOfflineSync: true,
            });
            sortEntries();
            current = {
                id: tempId,
                name,
                meta,
                sensitive: false,
                notePassword: null,
                cached: true,
                localKey: queued.entry.localKey,
                approxBytes: queued.entry.size,
                baseModifiedTime: null,
                baseMd5Checksum: null,
                baseContentHash: null,
                pendingOfflineSync: true,
            };
            state.currentNoteId = current.id;
            notePlainTextCache.set(tempId, ts.trim());
            if (state.ramNoteTexts) state.ramNoteTexts.set(tempId, initialHtml);
            state.pendingOutboxCount = await countOfflineOutboxOps(state.activeAccountKey).catch(
                () => state.pendingOutboxCount + 1
            );
            updateOfflineBar();
            shownSelection = name;
            rebuildSelect(name);
            sensitiveHiddenAt = null;
            displayNote(meta, initialHtml);
            recordRecentNote(current.id);
            savedContentHtml = initialHtml;
            await snapshotContentHash();
            dirty = false;
            disarmUnsavedGuards();
            setEditMode(true);
            const editor = document.getElementById("editor");
            placeCaretAtEndOfNode(editor && editor.lastElementChild ? editor.lastElementChild : editor);
            return;
        }

        let cipherBytes = 0;
        const created = await withStatus("Creating Scratchpad...", async () => {
            const cipher = encryptData(initialHtml, filePassword());
            cipherBytes = utf8Encoder.encode(cipher).byteLength;
            const res = await createTextFile(name, cipher, state.folders.entries, meta);
            await writeThroughUpsert(res.id, name, meta, cipher);
            return res;
        });
        entries.push({ id: created.id, name, meta });
        sortEntries();
        current = {
            id: created.id,
            name,
            meta,
            sensitive: false,
            notePassword: null,
            cached: true,
            localKey: null,
            approxBytes: cipherBytes,
        };
        state.currentNoteId = current.id;
        notePlainTextCache.set(created.id, ts.trim());
        if (state.ramNoteTexts) state.ramNoteTexts.set(created.id, initialHtml);
        shownSelection = name;
        rebuildSelect(name);
        sensitiveHiddenAt = null;
        displayNote(meta, initialHtml);
        recordRecentNote(current.id);
        savedContentHtml = initialHtml;
        await snapshotContentHash();
        dirty = false;
        disarmUnsavedGuards();
        setEditMode(true);
        const editor = document.getElementById("editor");
        placeCaretAtEndOfNode(editor && editor.lastElementChild ? editor.lastElementChild : editor);
    } catch (e) {
        console.error(e);
        await showAlert("Could not create the Scratchpad note.", "Error");
    }
}

function isEmbeddableSharedImage(file) {
    return Boolean(
        file &&
        typeof file.dataUrl === "string" &&
        /^data:image\/(png|jpe?g|gif|webp|avif|bmp);base64,/i.test(file.dataUrl)
    );
}

function isSharedPlainTextFile(file) {
    if (!file || typeof file.dataUrl !== "string") return false;
    const isMime =
        /^data:text\/plain(?:;[^,]*)?;base64,/i.test(file.dataUrl) ||
        (typeof file.type === "string" && file.type.toLowerCase() === "text/plain");
    const isExt = typeof file.name === "string" && /\.txt$/i.test(file.name);
    return (isMime || isExt) && /^data:[^,]*;base64,/i.test(file.dataUrl);
}

function decodeBase64DataUrlUtf8(dataUrl, maxChars = 200000) {
    try {
        const commaIdx = dataUrl.indexOf(",");
        if (commaIdx === -1) return "";
        const bin = atob(dataUrl.slice(commaIdx + 1));
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        return new TextDecoder("utf-8", { fatal: false }).decode(bytes).slice(0, maxChars);
    } catch (_) {
        return "";
    }
}

function buildSharedHtmlBlock(shareData, { includeTitleHeading = false } = {}) {
    const parts = [];
    if (includeTitleHeading && shareData.title) {
        parts.push(`<div><b>${escapeHtml(shareData.title)}</b></div>`);
    }
    if (shareData.url) {
        parts.push(`<div>${escapeHtml(shareData.url)}</div>`);
    }
    if (shareData.text) {
        const lines = shareData.text.split(/\r?\n/);
        for (const line of lines) {
            parts.push(`<div>${line ? escapeHtml(line) : "<br>"}</div>`);
        }
    }
    for (const file of shareData.files) {
        if (isEmbeddableSharedImage(file)) {
            parts.push(
                `<div><span class="media-embed" contenteditable="false"><img src="${file.dataUrl}"></span></div>`
            );
        } else if (isSharedPlainTextFile(file)) {
            const decoded = decodeBase64DataUrlUtf8(file.dataUrl);
            if (file.name) {
                parts.push(`<div><b>${escapeHtml(file.name)}</b></div>`);
            }
            if (decoded) {
                for (const line of decoded.split(/\r?\n/)) {
                    parts.push(`<div>${line ? escapeHtml(line) : "<br>"}</div>`);
                }
            }
        }
    }
    return parts.join("");
}

function isPureBinaryFileShare(shareData) {
    return (
        !shareData.text &&
        !shareData.url &&
        shareData.files.length === 1 &&
        !isEmbeddableSharedImage(shareData.files[0]) &&
        !isSharedPlainTextFile(shareData.files[0])
    );
}

function stripTextExtension(name) {
    return name.replace(/\.(?:txt|html?|md)$/i, "");
}

function deduplicateUploadName(rawName) {
    const clean = (rawName || "shared-file").trim().slice(0, 120) || "shared-file";
    const existingNames = new Set(entries.map((e) => e.name));
    if (!existingNames.has(clean)) return clean;
    const dotIdx = clean.lastIndexOf(".");
    const stem = dotIdx > 0 ? clean.slice(0, dotIdx) : clean;
    const ext = dotIdx > 0 ? clean.slice(dotIdx) : "";
    for (let i = 2; i <= 99; i++) {
        const candidate = `${stem} (${i})${ext}`;
        if (!existingNames.has(candidate)) return candidate;
    }
    return `${stem}-${Date.now().toString(36)}${ext}`;
}

async function handleShareIntent(shareId) {
    let payload = null;
    try {
        const res = await fetch(`./share-payload?id=${encodeURIComponent(shareId)}`, {
            cache: "no-store",
            credentials: "same-origin",
        });
        if (!res.ok) {
            await showAlert(
                "The shared item has expired or was already imported.",
                "Shared Item Unavailable"
            );
            return;
        }
        payload = await res.json();
    } catch (err) {
        console.error("Failed to fetch staged share payload", err);
        await showAlert(
            "Could not retrieve the shared item. Please share it again.",
            "Shared Item Unavailable"
        );
        return;
    }

    const shareData = {
        title: typeof payload.title === "string" ? payload.title.trim() : "",
        text: typeof payload.text === "string" ? payload.text : "",
        url: typeof payload.url === "string" ? payload.url.trim() : "",
        files: Array.isArray(payload.files)
            ? payload.files
                .filter((f) => f && typeof f.dataUrl === "string")
                .map((f) => ({
                    name: typeof f.name === "string" ? f.name : "shared-file",
                    type: typeof f.type === "string" ? f.type : "application/octet-stream",
                    size: typeof f.size === "number" ? f.size : 0,
                    dataUrl: f.dataUrl,
                }))
            : [],
    };

    if (!document.getElementById("file-select")) return;
    await openShareTargetModal(shareData);
}

async function openShareTargetModal(shareData) {
    if (!document.getElementById("file-select")) return;

    const binaryFiles = shareData.files.filter(
        (f) => !isEmbeddableSharedImage(f) && !isSharedPlainTextFile(f)
    );
    const offlineNoOutbox = state.mode === "offline" && !canOfflineWrite();
    const offlineBinaryBlocked = state.mode === "offline" && binaryFiles.length > 0;
    const mustConnectFirst = offlineNoOutbox || offlineBinaryBlocked;

    const body = document.createElement("div");
    body.id = "share-target-modal";
    body.className = "modal-text share-target-modal";

    const intro = document.createElement("p");
    intro.className = "muted small";
    intro.textContent =
        "Review the shared content below. Nothing is written to disk until you save it as an encrypted note.";
    body.appendChild(intro);

    // Safe read-only preview (strictly textContent + validated image data URLs; zero untrusted innerHTML).
    const previewCard = document.createElement("div");
    previewCard.className = "share-preview-card";

    let hasPreviewItem = false;
    if (shareData.title) {
        hasPreviewItem = true;
        const titleEl = document.createElement("div");
        titleEl.className = "share-preview-title";
        titleEl.textContent = shareData.title;
        previewCard.appendChild(titleEl);
    }
    if (shareData.url) {
        hasPreviewItem = true;
        const urlEl = document.createElement("div");
        urlEl.className = "share-preview-url";
        urlEl.textContent = shareData.url;
        previewCard.appendChild(urlEl);
    }
    if (shareData.text) {
        hasPreviewItem = true;
        const textEl = document.createElement("pre");
        textEl.className = "share-preview-text";
        textEl.textContent =
            shareData.text.length > 4000
                ? `${shareData.text.slice(0, 4000)}\n… (${shareData.text.length.toLocaleString()} chars total)`
                : shareData.text;
        previewCard.appendChild(textEl);
    }
    if (shareData.files.length > 0) {
        hasPreviewItem = true;
        const filesWrap = document.createElement("div");
        filesWrap.className = "share-preview-files";
        for (const f of shareData.files) {
            const chip = document.createElement("div");
            chip.className = "share-preview-file-chip";
            if (isEmbeddableSharedImage(f)) {
                const thumb = document.createElement("img");
                thumb.className = "share-preview-thumb";
                thumb.src = f.dataUrl;
                thumb.alt = f.name || "Shared image";
                chip.appendChild(thumb);
            }
            const metaSpan = document.createElement("span");
            metaSpan.className = "share-preview-file-meta";
            const icon = isEmbeddableSharedImage(f) ? "🖼️ " : "📄 ";
            const sizeLabel = f.size > 0 ? ` · ${formatBytes(f.size)}` : "";
            metaSpan.textContent = `${icon}${f.name}${sizeLabel}`;
            chip.appendChild(metaSpan);
            filesWrap.appendChild(chip);
        }
        previewCard.appendChild(filesWrap);
    }
    if (!hasPreviewItem) {
        const emptyEl = document.createElement("div");
        emptyEl.className = "muted small";
        emptyEl.textContent = "No text, link, or files were included in this share.";
        previewCard.appendChild(emptyEl);
    }
    body.appendChild(previewCard);

    if (mustConnectFirst) {
        pendingSharePayload = shareData;
        const warn = document.createElement("div");
        warn.className = "share-offline-warning";
        warn.textContent = offlineBinaryBlocked
            ? "Attached binary files (such as PDFs) require an online Google Drive connection. Click Connect & Sync Google to save — your shared item stays strictly in RAM until saved or canceled."
            : "You are currently in offline read-only mode. Click Connect & Sync Google to save this shared item — it stays strictly in RAM until saved or canceled.";
        body.appendChild(warn);

        const modalPromise = buildModal({
            title: "Save Shared Item (Offline)",
            body,
            buttons: [
                { label: "Cancel", value: "cancel", variant: "btn-tonal", isCancel: true },
                { label: "Connect & Sync Google", value: "connect", primary: true, variant: "btn-filled" },
            ],
        });

        const card = body.closest(".modal-card");
        const btns = card ? card.querySelectorAll(".modal-actions .btn") : [];
        if (btns[0]) btns[0].id = "btn-share-cancel";
        if (btns[1]) btns[1].id = "btn-share-connect";

        const action = await modalPromise;
        if (action === "connect") {
            await onConnectAndSync();
        } else {
            pendingSharePayload = null;
        }
        return;
    }

    const pureBinary = isPureBinaryFileShare(shareData);
    const targetNotes = pureBinary
        ? []
        : entries.filter((e) => !isMediaType(e.meta) && !isMarkedSensitive(e.meta) && e.cached !== false);

    const radioGroup = document.createElement("div");
    radioGroup.className = "radio-group";

    // Option 1: Create New Encrypted Note (Regular or Sensitive)
    const optNewWrap = document.createElement("div");
    optNewWrap.className = "radio-option";
    const optNewRadio = document.createElement("input");
    optNewRadio.id = "share-mode-new";
    optNewRadio.type = "radio";
    optNewRadio.name = "share-save-mode";
    optNewRadio.value = "new";
    optNewRadio.checked = true;
    const optNewBody = document.createElement("div");
    optNewBody.style.flex = "1";
    optNewBody.style.minWidth = "0";
    const optNewTitle = document.createElement("label");
    optNewTitle.className = "radio-option-title";
    optNewTitle.setAttribute("for", "share-mode-new");
    optNewTitle.textContent = "Create New Encrypted Note";

    const newFieldWrap = document.createElement("div");
    newFieldWrap.className = "share-mode-field";
    const titleLabelRow = document.createElement("div");
    titleLabelRow.className = "share-title-label-row";
    const titleFieldLabel = document.createElement("label");
    titleFieldLabel.className = "muted small";
    titleFieldLabel.setAttribute("for", "share-note-title");
    titleFieldLabel.textContent = "Note title";
    titleLabelRow.appendChild(titleFieldLabel);

    let useTitleBtn = null;
    if (shareData.title) {
        useTitleBtn = document.createElement("button");
        useTitleBtn.id = "btn-share-use-title";
        useTitleBtn.type = "button";
        useTitleBtn.className = "share-use-title-btn";
        useTitleBtn.textContent = "Use shared title";
        titleLabelRow.appendChild(useTitleBtn);
    }

    const titleInput = document.createElement("input");
    titleInput.id = "share-note-title";
    titleInput.type = "text";
    titleInput.className = "text-input";
    titleInput.autocomplete = "off";
    titleInput.placeholder = "Enter note title...";
    titleInput.value = "";
    titleInput.required = true;

    const sensLabel = document.createElement("label");
    sensLabel.className = "checkbox-label split-note-check share-sensitive-check";
    const sensToggle = document.createElement("input");
    sensToggle.id = "share-sensitive-toggle";
    sensToggle.type = "checkbox";
    const sensText = document.createElement("span");
    sensText.textContent = "🔒 Save as Sensitive Note (extra password)";
    sensLabel.append(sensToggle, sensText);

    const sensPwdBox = document.createElement("div");
    sensPwdBox.id = "share-sensitive-pwd-box";
    sensPwdBox.className = "split-note-pwd-box share-sensitive-pwd-box";
    sensPwdBox.hidden = true;

    const sensPwdLabel = document.createElement("label");
    sensPwdLabel.className = "field-label";
    sensPwdLabel.setAttribute("for", "share-sensitive-pwd");
    sensPwdLabel.textContent = "Sensitive note password (min 8 chars)";
    const sensPwdInput = document.createElement("input");
    sensPwdInput.id = "share-sensitive-pwd";
    sensPwdInput.type = "password";
    sensPwdInput.className = "text-input";
    sensPwdInput.autocomplete = "new-password";
    sensPwdInput.setAttribute("aria-describedby", "share-sensitive-warning");

    const sensPwdConfirmLabel = document.createElement("label");
    sensPwdConfirmLabel.className = "field-label";
    sensPwdConfirmLabel.setAttribute("for", "share-sensitive-pwd-confirm");
    sensPwdConfirmLabel.textContent = "Confirm password";
    const sensPwdConfirm = document.createElement("input");
    sensPwdConfirm.id = "share-sensitive-pwd-confirm";
    sensPwdConfirm.type = "password";
    sensPwdConfirm.className = "text-input";
    sensPwdConfirm.autocomplete = "new-password";

    const sensWarn = document.createElement("div");
    sensWarn.id = "share-sensitive-warning";
    sensWarn.className = "muted small share-sensitive-warning";
    sensWarn.textContent = "Locked with its own extra password (min 8 chars). Cannot be recovered if forgotten.";

    sensPwdBox.append(sensPwdLabel, sensPwdInput, sensPwdConfirmLabel, sensPwdConfirm, sensWarn);

    newFieldWrap.append(titleLabelRow, titleInput, sensLabel, sensPwdBox);
    optNewBody.append(optNewTitle, newFieldWrap);
    optNewWrap.append(optNewRadio, optNewBody);
    radioGroup.appendChild(optNewWrap);

    // Option 2: Append to Existing Note
    const optAppendWrap = document.createElement("div");
    optAppendWrap.className = "radio-option";
    const optAppendRadio = document.createElement("input");
    optAppendRadio.id = "share-mode-append";
    optAppendRadio.type = "radio";
    optAppendRadio.name = "share-save-mode";
    optAppendRadio.value = "append";
    optAppendRadio.disabled = targetNotes.length === 0;
    const optAppendBody = document.createElement("div");
    optAppendBody.style.flex = "1";
    optAppendBody.style.minWidth = "0";
    const optAppendTitle = document.createElement("label");
    optAppendTitle.className = "radio-option-title";
    optAppendTitle.setAttribute("for", "share-mode-append");
    optAppendTitle.textContent = "Append to Existing Note";
    const appendFieldWrap = document.createElement("div");
    appendFieldWrap.className = "share-mode-field";
    const appendSelect = document.createElement("select");
    appendSelect.id = "share-append-select";
    appendSelect.className = "text-input";
    appendSelect.setAttribute("aria-label", "Choose existing note to append to");
    if (targetNotes.length === 0) {
        const noneOpt = document.createElement("option");
        noneOpt.value = "";
        noneOpt.textContent = pureBinary
            ? "Binary file uploads are saved as a new note"
            : "No active rich-text notes available";
        appendSelect.appendChild(noneOpt);
        appendSelect.disabled = true;
    } else {
        for (const e of targetNotes) {
            const opt = document.createElement("option");
            opt.value = e.id;
            opt.textContent = e.name;
            if (current && current.id === e.id) opt.selected = true;
            appendSelect.appendChild(opt);
        }
    }
    appendFieldWrap.appendChild(appendSelect);
    optAppendBody.append(optAppendTitle, appendFieldWrap);
    optAppendWrap.append(optAppendRadio, optAppendBody);
    radioGroup.appendChild(optAppendWrap);

    const errEl = document.createElement("div");
    errEl.id = "share-target-error";
    errEl.className = "inline-error";
    errEl.setAttribute("role", "alert");

    body.append(radioGroup, errEl);

    const clearValidationError = () => {
        errEl.textContent = "";
        titleInput.removeAttribute("aria-invalid");
        sensPwdInput.removeAttribute("aria-invalid");
        sensPwdConfirm.removeAttribute("aria-invalid");
    };

    const syncModeInputs = () => {
        const isAppend = optAppendRadio.checked;
        titleInput.disabled = isAppend;
        if (useTitleBtn) useTitleBtn.disabled = isAppend;
        sensToggle.disabled = isAppend;
        const showSensPwd = !isAppend && sensToggle.checked;
        sensPwdBox.hidden = !showSensPwd;
        sensPwdInput.disabled = !showSensPwd;
        sensPwdConfirm.disabled = !showSensPwd;
        appendSelect.disabled = !isAppend || targetNotes.length === 0;
        clearValidationError();
    };
    optNewRadio.addEventListener("change", syncModeInputs);
    optAppendRadio.addEventListener("change", syncModeInputs);
    sensToggle.addEventListener("change", () => {
        syncModeInputs();
        if (!optAppendRadio.checked && sensToggle.checked) {
            setTimeout(() => sensPwdInput.focus(), 0);
        }
    });
    if (useTitleBtn) {
        useTitleBtn.addEventListener("click", () => {
            if (optAppendRadio.checked) {
                optNewRadio.checked = true;
                syncModeInputs();
            }
            const cleanShared = pureBinary
                ? shareData.title.slice(0, 120)
                : (stripTextExtension(shareData.title).trim() || shareData.title).slice(0, 120);
            titleInput.value = cleanShared;
            clearValidationError();
            titleInput.focus();
        });
    }
    titleInput.addEventListener("input", clearValidationError);
    sensPwdInput.addEventListener("input", clearValidationError);
    sensPwdConfirm.addEventListener("input", clearValidationError);
    appendSelect.addEventListener("focus", () => {
        if (!optAppendRadio.disabled && !optAppendRadio.checked) {
            optAppendRadio.checked = true;
            syncModeInputs();
        }
    });
    syncModeInputs();

    const modalPromise = buildModal({
        title: "Save Shared Item",
        body,
        buttons: [
            { label: "Cancel", value: null, variant: "btn-tonal", isCancel: true },
            {
                label: "Save Encrypted Note",
                primary: true,
                variant: "btn-filled",
                onClick: () => {
                    clearValidationError();
                    if (optAppendRadio.checked) {
                        const targetId = appendSelect.value;
                        if (!targetId) {
                            errEl.textContent = "Please choose an existing note to append to.";
                            return undefined;
                        }
                        return { mode: "append", targetId };
                    }
                    const raw = titleInput.value.trim();
                    const noteName = pureBinary ? raw : stripTextExtension(raw).trim();
                    if (!noteName) {
                        errEl.textContent = "Please enter a title for the new note.";
                        titleInput.setAttribute("aria-invalid", "true");
                        titleInput.focus();
                        return undefined;
                    }
                    if (entries.some((e) => e.name === noteName)) {
                        errEl.textContent = "A note with that name already exists. Choose another title.";
                        titleInput.setAttribute("aria-invalid", "true");
                        titleInput.focus();
                        return undefined;
                    }
                    const sensitive = Boolean(sensToggle.checked);
                    let notePassword = null;
                    if (sensitive) {
                        const p1 = sensPwdInput.value;
                        const p2 = sensPwdConfirm.value;
                        const pwdErr = validateNotePassword(p1);
                        if (pwdErr) {
                            errEl.textContent = pwdErr;
                            sensPwdInput.setAttribute("aria-invalid", "true");
                            sensPwdInput.focus();
                            return undefined;
                        }
                        if (p1 !== p2) {
                            errEl.textContent = "Passwords do not match.";
                            sensPwdConfirm.setAttribute("aria-invalid", "true");
                            sensPwdConfirm.focus();
                            return undefined;
                        }
                        notePassword = p1;
                    }
                    return { mode: "new", noteName, sensitive, notePassword };
                },
            },
        ],
    });

    const card = body.closest(".modal-card");
    const actionBtns = card ? card.querySelectorAll(".modal-actions .btn") : [];
    if (actionBtns[0]) actionBtns[0].id = "btn-share-cancel";
    if (actionBtns[1]) actionBtns[1].id = "btn-share-save";
    const onShareEnter = (ev) => {
        if (ev.key !== "Enter" || ev.isComposing) return;
        ev.preventDefault();
        if (actionBtns[1]) actionBtns[1].click();
    };
    titleInput.addEventListener("keydown", onShareEnter);
    sensPwdConfirm.addEventListener("keydown", onShareEnter);
    setTimeout(() => titleInput.focus(), 0);

    const decision = await modalPromise;
    pendingSharePayload = null;
    if (!decision) return;

    if (current && !(await confirmLeaveIfDirty())) return;

    try {
        if (decision.mode === "append") {
            await appendSharedPayloadToNote(decision.targetId, shareData);
            await flashStatus("Shared item saved (encrypted)", 1400);
        } else {
            await saveSharedPayloadAsNewNote(decision.noteName, shareData, {
                sensitive: Boolean(decision.sensitive),
                notePassword: decision.notePassword || null,
            });
            await flashStatus(
                decision.sensitive ? "Shared item saved (Sensitive Note)" : "Shared item saved (encrypted)",
                1400
            );
        }
    } catch (err) {
        console.error("Failed to save shared item", err);
        await showAlert("Could not save the shared item. Please try again.", "Error");
    }
}

async function saveSharedPayloadAsNewNote(noteName, shareData, { sensitive = false, notePassword = null } = {}) {
    const isSensitive = Boolean(sensitive);
    const stamp = nowStamp();
    if (isPureBinaryFileShare(shareData)) {
        const file = shareData.files[0];
        const meta = {
            DateTimeCreated: stamp,
            DateTimeModified: stamp,
            CreationMethod: "upload",
            FileType: file.type || "UNKNOWN",
            ...(isSensitive ? { Sensitive: "yes" } : {}),
        };
        let cipherBytes = 0;
        const created = await withStatus("Saving encrypted share...", async () => {
            const payload = isSensitive
                ? sealContent(file.dataUrl, { sensitive: true, notePassword })
                : file.dataUrl;
            const cipher = encryptData(payload, filePassword());
            cipherBytes = utf8Encoder.encode(cipher).byteLength;
            const res = await createTextFile(noteName, cipher, state.folders.entries, meta);
            await writeThroughUpsert(res.id, noteName, meta, cipher);
            return res;
        });
        entries.push({ id: created.id, name: noteName, meta });
        sortEntries();
        current = {
            id: created.id,
            name: noteName,
            meta,
            sensitive: isSensitive,
            notePassword: isSensitive ? notePassword : null,
            cached: true,
            localKey: null,
            approxBytes: cipherBytes,
        };
        state.currentNoteId = current.id;
        rebuildSelect(noteName);
        shownSelection = noteName;
        sensitiveHiddenAt = null;
        displayNote(meta, file.dataUrl);
        recordRecentNote(current.id);
        savedContentHash = null;
        savedContentHtml = null;
        dirty = false;
        disarmUnsavedGuards();
        setEditMode(false);
        return;
    }

    const html = buildSharedHtmlBlock(shareData, {
        includeTitleHeading: Boolean(shareData.title && shareData.title.trim() !== noteName),
    });
    const meta = {
        DateTimeCreated: stamp,
        DateTimeModified: stamp,
        CreationMethod: "new",
        FileType: "richtext",
        ...(isSensitive ? { Sensitive: "yes" } : {}),
    };

    if (state.mode === "offline" && canOfflineWrite()) {
        const tempId = `offline-${crypto.randomUUID()}`;
        const queued = await withStatus("Saving encrypted share offline...", async () => {
            const opPayload = isSensitive
                ? {
                    type: "create",
                    targetId: tempId,
                    tempId,
                    name: noteName,
                    sealedContent: sealContent(html, { sensitive: true, notePassword }),
                    isSensitive: true,
                    appProperties: meta,
                    updatedAt: Date.now(),
                }
                : {
                    type: "create",
                    targetId: tempId,
                    tempId,
                    name: noteName,
                    contentHtml: html,
                    isSensitive: false,
                    appProperties: meta,
                    updatedAt: Date.now(),
                };
            return enqueueOfflineOutboxOp(opPayload, filePassword(), state.activeAccountKey);
        });
        entries.push({
            id: tempId,
            name: noteName,
            meta,
            appProperties: meta,
            cached: true,
            localKey: queued.entry.localKey,
            size: queued.entry.size,
            modifiedTime: queued.entry.modifiedTime,
            md5Checksum: null,
            pendingOfflineSync: true,
        });
        sortEntries();
        current = {
            id: tempId,
            name: noteName,
            meta,
            sensitive: isSensitive,
            notePassword: isSensitive ? notePassword : null,
            cached: true,
            localKey: queued.entry.localKey,
            approxBytes: queued.entry.size,
            baseModifiedTime: null,
            baseMd5Checksum: null,
            baseContentHash: null,
            pendingOfflineSync: true,
        };
        state.currentNoteId = current.id;
        if (!isSensitive) {
            notePlainTextCache.set(tempId, htmlToPlainText(html));
            if (state.ramNoteTexts) state.ramNoteTexts.set(tempId, html);
        }
        state.pendingOutboxCount = await countOfflineOutboxOps(state.activeAccountKey).catch(
            () => state.pendingOutboxCount + 1
        );
        updateOfflineBar();
        rebuildSelect(noteName);
        shownSelection = noteName;
        sensitiveHiddenAt = null;
        displayNote(meta, html);
        recordRecentNote(current.id);
        savedContentHtml = html;
        await snapshotContentHash();
        dirty = false;
        disarmUnsavedGuards();
        setEditMode(false);
        return;
    }

    let cipherBytes = 0;
    const created = await withStatus("Saving encrypted share...", async () => {
        const payload = isSensitive
            ? sealContent(html, { sensitive: true, notePassword })
            : html;
        const cipher = encryptData(payload, filePassword());
        cipherBytes = utf8Encoder.encode(cipher).byteLength;
        const res = await createTextFile(noteName, cipher, state.folders.entries, meta);
        await writeThroughUpsert(res.id, noteName, meta, cipher);

        // Also upload any non-image/non-text attachments (e.g. PDF) as separate encrypted notes.
        const extraFiles = shareData.files.filter(
            (f) => !isEmbeddableSharedImage(f) && !isSharedPlainTextFile(f)
        );
        for (const extra of extraFiles) {
            const extraName = deduplicateUploadName(extra.name);
            const extraMeta = {
                DateTimeCreated: stamp,
                DateTimeModified: stamp,
                CreationMethod: "upload",
                FileType: extra.type || "UNKNOWN",
                ...(isSensitive ? { Sensitive: "yes" } : {}),
            };
            const extraPayload = isSensitive
                ? sealContent(extra.dataUrl, { sensitive: true, notePassword })
                : extra.dataUrl;
            const extraCipher = encryptData(extraPayload, filePassword());
            const extraRes = await createTextFile(extraName, extraCipher, state.folders.entries, extraMeta);
            await writeThroughUpsert(extraRes.id, extraName, extraMeta, extraCipher);
            entries.push({ id: extraRes.id, name: extraName, meta: extraMeta });
        }
        return res;
    });

    entries.push({ id: created.id, name: noteName, meta });
    sortEntries();
    current = {
        id: created.id,
        name: noteName,
        meta,
        sensitive: isSensitive,
        notePassword: isSensitive ? notePassword : null,
        cached: true,
        localKey: null,
        approxBytes: cipherBytes,
    };
    state.currentNoteId = current.id;
    if (!isSensitive) {
        notePlainTextCache.set(created.id, htmlToPlainText(html));
        if (state.ramNoteTexts) state.ramNoteTexts.set(created.id, html);
    }
    rebuildSelect(noteName);
    shownSelection = noteName;
    sensitiveHiddenAt = null;
    displayNote(meta, html);
    recordRecentNote(current.id);
    savedContentHtml = html;
    await snapshotContentHash();
    dirty = false;
    disarmUnsavedGuards();
    setEditMode(false);
}

async function appendSharedPayloadToNote(targetId, shareData) {
    const target = entries.find((e) => e.id === targetId);
    if (!target) throw new Error("Target note not found.");

    const stored = await withStatus("Loading note...", async () => {
        if (state.mode === "offline") {
            const cipher = await readCachedEntryCipher(target.localKey, state.activeAccountKey);
            if (cipher === null) throw new Error("Cached note not found.");
            return decryptData(cipher, filePassword());
        }
        const cipher = await downloadText(target.id);
        return decryptData(cipher, filePassword());
    });

    const parsed = target.meta && target.meta.FileType
        ? { meta: target.meta, content: stored }
        : parseNote(stored);

    const addition = buildSharedHtmlBlock(shareData, {
        includeTitleHeading: Boolean(shareData.title),
    });
    const combinedHtml = parsed.content
        ? `${parsed.content}<div><br></div>${addition}`
        : addition;

    const stamp = nowStamp();
    const nextMeta = {
        DateTimeCreated: (parsed.meta && parsed.meta.DateTimeCreated) || stamp,
        DateTimeModified: stamp,
        CreationMethod: (parsed.meta && parsed.meta.CreationMethod) || "new",
        FileType: "richtext",
    };

    if (state.mode === "offline" && canOfflineWrite()) {
        const queued = await withStatus("Saving encrypted share offline...", () =>
            enqueueOfflineOutboxOp(
                {
                    type: "update",
                    targetId: target.id,
                    name: target.name,
                    contentHtml: combinedHtml,
                    isSensitive: false,
                    appProperties: nextMeta,
                    baseModifiedTime: target.modifiedTime || null,
                    baseMd5Checksum: target.md5Checksum || null,
                    updatedAt: Date.now(),
                },
                filePassword(),
                state.activeAccountKey
            )
        );
        target.meta = nextMeta;
        target.appProperties = nextMeta;
        target.localKey = queued.entry.localKey;
        target.size = queued.entry.size;
        target.pendingOfflineSync = true;
        current = {
            id: target.id,
            name: target.name,
            meta: nextMeta,
            sensitive: false,
            notePassword: null,
            cached: true,
            localKey: queued.entry.localKey,
            approxBytes: queued.entry.size,
            baseModifiedTime: target.modifiedTime || null,
            baseMd5Checksum: target.md5Checksum || null,
            baseContentHash: null,
            pendingOfflineSync: true,
        };
        state.currentNoteId = current.id;
        notePlainTextCache.set(target.id, htmlToPlainText(combinedHtml));
        if (state.ramNoteTexts) state.ramNoteTexts.set(target.id, combinedHtml);
        state.pendingOutboxCount = await countOfflineOutboxOps(state.activeAccountKey).catch(
            () => state.pendingOutboxCount
        );
        updateOfflineBar();
        rebuildSelect(target.name);
        shownSelection = target.name;
        sensitiveHiddenAt = null;
        displayNote(nextMeta, combinedHtml);
        recordRecentNote(current.id);
        savedContentHtml = combinedHtml;
        await snapshotContentHash();
        dirty = false;
        disarmUnsavedGuards();
        setEditMode(false);
        return;
    }

    let cipherBytes = 0;
    await withStatus("Appending encrypted share...", async () => {
        const cipher = encryptData(combinedHtml, filePassword());
        cipherBytes = utf8Encoder.encode(cipher).byteLength;
        await updateTextFile(target.id, cipher, nextMeta);
        await writeThroughUpsert(target.id, target.name, nextMeta, cipher);
    });

    target.meta = nextMeta;
    current = {
        id: target.id,
        name: target.name,
        meta: nextMeta,
        sensitive: false,
        notePassword: null,
        cached: true,
        localKey: null,
        approxBytes: cipherBytes,
    };
    state.currentNoteId = current.id;
    notePlainTextCache.set(target.id, htmlToPlainText(combinedHtml));
    if (state.ramNoteTexts) state.ramNoteTexts.set(target.id, combinedHtml);
    rebuildSelect(target.name);
    shownSelection = target.name;
    sensitiveHiddenAt = null;
    displayNote(nextMeta, combinedHtml);
    recordRecentNote(current.id);
    savedContentHtml = combinedHtml;
    await snapshotContentHash();
    dirty = false;
    disarmUnsavedGuards();
    setEditMode(false);
}

// --- Wave 6 (#28): Screen Reader Polite Announcer ----------------------------
function ensureSrAnnouncer() {
    if (typeof document === "undefined" || !document.body) return null;
    let el = document.getElementById("sr-announcer");
    if (!el) {
        el = document.createElement("div");
        el.id = "sr-announcer";
        el.className = "sr-only";
        el.setAttribute("aria-live", "polite");
        el.setAttribute("aria-atomic", "true");
        document.body.appendChild(el);
    }
    return el;
}

function announceSr(message) {
    const el = ensureSrAnnouncer();
    if (!el) return;
    const text = String(message || "").trim();
    if (!text) return;
    el.textContent = "";
    const write = () => {
        if (el.isConnected) el.textContent = text;
    };
    if (typeof requestAnimationFrame === "function") {
        requestAnimationFrame(write);
    } else {
        setTimeout(write, 0);
    }
}

// --- Wave 6 (#23): Encrypted Unsaved Draft Recovery --------------------------
function canSaveDraftForCurrent() {
    if (!current || !editMode || !dirty) return false;
    // Hard security boundary: Sensitive Notes and binary/media notes are NEVER drafted.
    if (current.sensitive || isMarkedSensitive(current.meta)) return false;
    if (isMediaType(current.meta)) return false;
    if (current.cached === false) return false;
    if (!isLocalVaultSupported()) return false;
    const fp = filePassword();
    if (typeof fp !== "string" || !fp.length) return false;
    return true;
}

function cancelDraftAutosave() {
    if (draftDebounceTimer !== null) {
        clearTimeout(draftDebounceTimer);
        draftDebounceTimer = null;
    }
}

function scheduleDraftAutosave() {
    cancelDraftAutosave();
    if (!canSaveDraftForCurrent()) return;
    draftDebounceTimer = setTimeout(() => {
        draftDebounceTimer = null;
        flushPendingDraftNow();
    }, DRAFT_DEBOUNCE_MS);
}

function flushPendingDraftNow() {
    cancelDraftAutosave();
    if (!canSaveDraftForCurrent()) return Promise.resolve(false);
    const editor = document.getElementById("editor");
    if (!editor) return Promise.resolve(false);

    const cleanHtml = sanitizeHtml(readEditorContent());
    const normalizedSaved = typeof savedContentHtml === "string" ? sanitizeHtml(savedContentHtml) : "";
    if (cleanHtml === normalizedSaved) return Promise.resolve(false);

    const key = `${current.id}\u0000${cleanHtml}`;
    if (key === lastDraftedKey) {
        return activeDraftFlush || Promise.resolve(false);
    }

    const noteId = current.id;
    const noteName = current.name;
    const baseHash = savedContentHash;
    const fp = filePassword();
    const acctKey = state.activeAccountKey;
    lastDraftedKey = key;

    const run = saveEditDraft(
        {
            noteId,
            noteName,
            contentHtml: cleanHtml,
            baseHash,
            isSensitive: false,
        },
        fp,
        acctKey
    )
        .then((res) => Boolean(res && res.saved))
        .catch((err) => {
            if (lastDraftedKey === key) lastDraftedKey = null;
            console.error("Failed to save encrypted edit draft", err);
            return false;
        })
        .finally(() => {
            if (activeDraftFlush === run) activeDraftFlush = null;
        });

    activeDraftFlush = run;
    return run;
}

async function purgeNoteDraft(noteId) {
    if (activeDraftFlush) {
        try {
            await activeDraftFlush;
        } catch (_) {}
    }
    if (noteId) {
        await deleteEditDraft(noteId, state.activeAccountKey).catch(() => {});
    }
}

function hideDraftRecoveryBanner() {
    pendingRecoveredDraft = null;
    const banner = document.getElementById("draft-recovery-banner");
    const textEl = document.getElementById("draft-recovery-text");
    if (textEl) textEl.textContent = "";
    if (banner) banner.hidden = true;
}

async function checkAndShowDraftRecovery(noteId, currentSavedHtml) {
    if (
        !noteId ||
        !current ||
        current.id !== noteId ||
        current.sensitive ||
        isMarkedSensitive(current.meta) ||
        isMediaType(current.meta) ||
        !isLocalVaultSupported()
    ) {
        hideDraftRecoveryBanner();
        return;
    }

    const fp = filePassword();
    if (typeof fp !== "string" || !fp.length) {
        hideDraftRecoveryBanner();
        return;
    }

    const draft = await loadEditDraft(noteId, fp, state.activeAccountKey).catch(() => null);
    // Abort if user switched notes or locked while awaiting IndexedDB.
    if (!current || current.id !== noteId || current.sensitive || isMarkedSensitive(current.meta)) {
        hideDraftRecoveryBanner();
        return;
    }
    if (!draft || typeof draft.contentHtml !== "string") {
        hideDraftRecoveryBanner();
        return;
    }

    const sanitizedDraft = sanitizeHtml(draft.contentHtml);
    const sanitizedSaved = typeof currentSavedHtml === "string" ? sanitizeHtml(currentSavedHtml) : "";
    if (sanitizedDraft === sanitizedSaved) {
        await deleteEditDraft(noteId, state.activeAccountKey).catch(() => {});
        hideDraftRecoveryBanner();
        return;
    }

    const banner = document.getElementById("draft-recovery-banner");
    const textEl = document.getElementById("draft-recovery-text");
    if (!banner || !textEl) return;

    pendingRecoveredDraft = { ...draft, contentHtml: sanitizedDraft };
    let timeText = "";
    if (typeof draft.savedAt === "number" && Number.isFinite(draft.savedAt)) {
        try {
            timeText = new Date(draft.savedAt).toLocaleTimeString();
        } catch (_) {
            timeText = "";
        }
    }
    textEl.textContent = timeText
        ? `Recovered unsaved draft saved at ${timeText}.`
        : "Recovered unsaved draft from your previous session.";
    banner.hidden = false;
}

function onRestoreDraft() {
    if (
        !pendingRecoveredDraft ||
        !current ||
        current.sensitive ||
        isMarkedSensitive(current.meta) ||
        pendingRecoveredDraft.noteId !== current.id
    ) {
        hideDraftRecoveryBanner();
        return;
    }
    if (state.mode === "offline" && !canOfflineWrite()) {
        showAlert(
            "Connect & Sync Google (or enable offline editing in Settings) to edit and save this restored draft.",
            "Offline mode"
        );
        return;
    }

    const restoredHtml = sanitizeHtml(pendingRecoveredDraft.contentHtml);
    const editor = document.getElementById("editor");
    if (!editor) return;

    closeInNoteFind();
    closeQuickCopyMode();
    hideTocPopover();
    hideDraftRecoveryBanner();

    setEditMode(true);
    editor.innerHTML = restoredHtml;
    decorateEmbeds(editor);
    syncChecklists(editor);
    dirty = true;
    markDirty();
    refreshNoteToc();
    editor.focus();
    flashStatus("Draft restored — click Save to keep changes", 1800);
}

async function onDiscardDraft() {
    const targetId =
        (pendingRecoveredDraft && pendingRecoveredDraft.noteId) ||
        (current && current.id) ||
        null;
    hideDraftRecoveryBanner();
    lastDraftedKey = null;
    if (targetId) {
        await purgeNoteDraft(targetId);
    }
    await flashStatus("Draft discarded", 1200);
}

// --- Wave 6 (#25): In-Note Jump-to-Section Outline TOC -----------------------
function supportsNativePopover(el) {
    return Boolean(el && typeof el.showPopover === "function" && typeof el.hidePopover === "function");
}

function supportsCssAnchorPositioning() {
    return Boolean(
        typeof CSS !== "undefined" &&
        typeof CSS.supports === "function" &&
        CSS.supports("position-area: block-end")
    );
}

function isTocPopoverOpen() {
    const pop = document.getElementById("note-toc-popover");
    if (!pop) return false;
    try {
        if (pop.matches(":popover-open")) return true;
    } catch (_) {
        /* ignore browsers without :popover-open */
    }
    return pop.classList.contains("is-open");
}

function detachTocOutsideClick() {
    if (tocOutsideClickHandler) {
        document.removeEventListener("pointerdown", tocOutsideClickHandler, true);
        tocOutsideClickHandler = null;
    }
}

function hideTocPopover({ returnFocus = false } = {}) {
    detachTocOutsideClick();
    const pop = document.getElementById("note-toc-popover");
    const btn = document.getElementById("btn-note-toc");
    if (pop) {
        if (supportsNativePopover(pop)) {
            try { pop.hidePopover(); } catch (_) {}
        } else {
            pop.hidden = true;
        }
        pop.classList.remove("is-open");
        pop.style.top = "";
        pop.style.left = "";
        pop.style.maxHeight = "";
    }
    if (btn) {
        btn.setAttribute("aria-expanded", "false");
        if (returnFocus && !btn.hidden) {
            btn.focus();
        }
    }
}

function refreshNoteToc() {
    if (tocDebounceTimer !== null) {
        clearTimeout(tocDebounceTimer);
        tocDebounceTimer = null;
    }
    const editor = document.getElementById("editor");
    const tocBtn = document.getElementById("btn-note-toc");
    const isMedia = Boolean(current && isMediaType(current.meta));
    const isOnlineOnlyOffline = Boolean(state.mode === "offline" && current && current.cached === false);

    if (!editor || !current || isMedia || isOnlineOnlyOffline || quickCopyOpen) {
        currentHeadings = [];
        if (tocBtn) tocBtn.hidden = true;
        hideTocPopover();
        return;
    }

    currentHeadings = extractNoteHeadingsFromElement(editor);
    const shouldShow = currentHeadings.length >= 2;
    if (tocBtn) tocBtn.hidden = !shouldShow;
    if (!shouldShow) hideTocPopover();
}

function scheduleTocRefresh() {
    if (tocDebounceTimer !== null) clearTimeout(tocDebounceTimer);
    tocDebounceTimer = setTimeout(() => {
        tocDebounceTimer = null;
        refreshNoteToc();
    }, 250);
}

function positionTocPopoverFallback(pop, anchorBtn) {
    if (!pop || !anchorBtn || supportsCssAnchorPositioning()) return;
    const rect = anchorBtn.getBoundingClientRect();
    const vw = window.innerWidth || document.documentElement.clientWidth || 360;
    const vh = window.innerHeight || document.documentElement.clientHeight || 700;
    const popRect = pop.getBoundingClientRect();
    const pw = popRect.width || 240;
    const ph = popRect.height || 220;

    const left = Math.max(8, Math.min(rect.left, vw - pw - 8));
    const spaceBelow = vh - rect.bottom - 12;
    const spaceAbove = rect.top - 12;
    let top;
    let maxH;
    if (spaceBelow < Math.min(ph, 180) && spaceAbove > spaceBelow) {
        maxH = Math.max(120, Math.min(340, spaceAbove));
        top = Math.max(8, rect.top - Math.min(ph, maxH) - 6);
    } else {
        maxH = Math.max(120, Math.min(340, spaceBelow));
        top = Math.min(vh - 48, rect.bottom + 6);
    }

    pop.style.left = `${Math.round(left)}px`;
    pop.style.top = `${Math.round(top)}px`;
    pop.style.maxHeight = `${Math.round(maxH)}px`;
}

function onToggleNoteToc() {
    const pop = document.getElementById("note-toc-popover");
    const btn = document.getElementById("btn-note-toc");
    if (!pop || !btn) return;

    if (isTocPopoverOpen()) {
        hideTocPopover({ returnFocus: true });
        return;
    }

    refreshNoteToc();
    if (currentHeadings.length < 2) return;

    pop.textContent = "";
    for (const h of currentHeadings) {
        const item = document.createElement("button");
        item.type = "button";
        item.setAttribute("role", "menuitem");
        const lvl = Math.min(4, Math.max(1, Number(h.level) || 1));
        item.className = `note-toc-item level-${lvl}`;
        item.textContent = h.label;
        item.addEventListener("click", () => {
            hideTocPopover();
            jumpToHeading(h);
        });
        pop.appendChild(item);
    }

    pop.hidden = false;
    if (supportsNativePopover(pop)) {
        try {
            pop.showPopover();
        } catch (_) {
            pop.classList.add("is-open");
        }
    } else {
        pop.classList.add("is-open");
        detachTocOutsideClick();
        tocOutsideClickHandler = (ev) => {
            if (!pop.contains(ev.target) && !btn.contains(ev.target)) {
                hideTocPopover();
            }
        };
        document.addEventListener("pointerdown", tocOutsideClickHandler, true);
    }

    btn.setAttribute("aria-expanded", "true");
    positionTocPopoverFallback(pop, btn);

    const firstItem = pop.querySelector(".note-toc-item");
    if (firstItem) firstItem.focus();
}

function onTocPopoverKeydown(e) {
    const pop = document.getElementById("note-toc-popover");
    if (!pop || !isTocPopoverOpen()) return;
    const items = Array.from(pop.querySelectorAll('.note-toc-item[role="menuitem"]'));
    if (items.length === 0) return;

    if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        hideTocPopover({ returnFocus: true });
        return;
    }
    if (e.key === "Tab") {
        hideTocPopover();
        return;
    }

    const idx = items.indexOf(document.activeElement);
    if (e.key === "ArrowDown") {
        e.preventDefault();
        items[(idx + 1 + items.length) % items.length].focus();
    } else if (e.key === "ArrowUp") {
        e.preventDefault();
        items[(idx - 1 + items.length) % items.length].focus();
    } else if (e.key === "Home") {
        e.preventDefault();
        items[0].focus();
    } else if (e.key === "End") {
        e.preventDefault();
        items[items.length - 1].focus();
    }
}

function jumpToHeading(heading) {
    const editor = document.getElementById("editor");
    if (!editor || !heading) return;

    let targetEl = heading.element && heading.element.isConnected ? heading.element : null;
    if (!targetEl) {
        const fresh = extractNoteHeadingsFromElement(editor);
        const match = fresh[heading.index] || fresh.find((h) => h.label === heading.label);
        targetEl = match && match.element && match.element.isConnected ? match.element : null;
    }
    if (!targetEl) return;

    if (typeof targetEl.scrollIntoView === "function") {
        targetEl.scrollIntoView({ behavior: "smooth", block: "start" });
    }

    if (editMode) {
        try {
            const range = document.createRange();
            const walker = document.createTreeWalker(targetEl, NodeFilter.SHOW_TEXT);
            const firstText = walker.nextNode();
            if (firstText) {
                range.setStart(firstText, 0);
            } else {
                range.setStart(targetEl, 0);
            }
            range.collapse(true);
            const sel = window.getSelection();
            if (sel) {
                sel.removeAllRanges();
                sel.addRange(range);
            }
            editor.focus({ preventScroll: true });
        } catch (_) {
            editor.focus();
        }
    } else {
        // Temporary non-mutating focus target in Read-Only mode (cleaned on blur and stripped by readEditorContent).
        if (!targetEl.hasAttribute("tabindex")) {
            targetEl.setAttribute("tabindex", "-1");
            targetEl.setAttribute("data-toc-focus", "1");
            targetEl.addEventListener(
                "blur",
                () => {
                    if (targetEl.getAttribute("data-toc-focus") === "1") {
                        targetEl.removeAttribute("tabindex");
                        targetEl.removeAttribute("data-toc-focus");
                    }
                },
                { once: true }
            );
        }
        try {
            targetEl.focus({ preventScroll: true });
        } catch (_) {
            targetEl.focus();
        }
    }
}

// --- Wave 6 (#26): Duplicate Note & Split Selection Into New Note ------------
async function duplicateNote(note) {
    if (!note) return;
    const isMedia = isMediaType(note.meta);
    const isOffline = state.mode === "offline";
    if (isOffline) {
        if (!canOfflineWrite()) {
            await showAlert(
                "Connect & Sync Google (or enable offline editing in Settings) to duplicate notes.",
                "Offline mode"
            );
            return;
        }
        if (isMedia) {
            await showAlert(
                "Connect & Sync Google to duplicate uploaded media notes.",
                "Offline mode"
            );
            return;
        }
        if (note.cached === false) {
            await showAlert(
                "Connect & Sync Google to duplicate this online-only note.",
                "Offline mode"
            );
            return;
        }
    }

    if (current && editMode && (await hasUnsavedChanges())) {
        if (!(await confirmLeaveIfDirty())) return;
    }

    const copyName = buildDuplicateNoteName(note.name, entries.map((e) => e.name));
    const isSens = Boolean(note.sensitive || isMarkedSensitive(note.meta));
    let dupNotePassword = isSens ? (note.notePassword || null) : null;
    if (isSens && !dupNotePassword) {
        dupNotePassword = await askNewNotePassword(copyName);
        if (dupNotePassword === null) return;
    }

    let rawContent = "";
    try {
        if (isMedia) {
            const stored = await withStatus("Preparing duplicate...", async () => {
                const cipher = await downloadText(note.id);
                return decryptData(cipher, filePassword());
            });
            if (isSensitiveContent(stored)) {
                if (!note.notePassword) {
                    await showAlert("Unlock this sensitive note before duplicating it.", "Locked");
                    return;
                }
                const decrypted = decryptData(unwrapSensitive(stored), note.notePassword);
                rawContent = note.meta && note.meta.FileType ? decrypted : parseNote(decrypted).content;
            } else {
                rawContent = note.meta && note.meta.FileType ? stored : parseNote(stored).content;
            }
        } else if (current && current.id === note.id) {
            rawContent = readEditorContent();
        } else {
            const stored = await withStatus("Preparing duplicate...", async () => {
                const cipher = await downloadText(note.id);
                return decryptData(cipher, filePassword());
            });
            if (isSensitiveContent(stored)) {
                if (!dupNotePassword) return;
                rawContent = decryptData(unwrapSensitive(stored), dupNotePassword);
            } else {
                rawContent = note.meta && note.meta.FileType ? stored : parseNote(stored).content;
            }
        }

        const stamp = nowStamp();
        const nextMeta = {
            DateTimeCreated: stamp,
            DateTimeModified: stamp,
            CreationMethod: (note.meta && note.meta.CreationMethod) || (isMedia ? "upload" : "new"),
            FileType: (note.meta && note.meta.FileType) || "richtext",
            ...(isSens ? { Sensitive: "yes" } : {}),
        };

        if (isOffline) {
            const tempId = `offline-${crypto.randomUUID()}`;
            const queued = await withStatus("Duplicating offline...", async () => {
                const opPayload = isSens
                    ? {
                        type: "create",
                        targetId: tempId,
                        tempId,
                        name: copyName,
                        sealedContent: sealContent(rawContent, { sensitive: true, notePassword: dupNotePassword }),
                        isSensitive: true,
                        appProperties: nextMeta,
                        updatedAt: Date.now(),
                    }
                    : {
                        type: "create",
                        targetId: tempId,
                        tempId,
                        name: copyName,
                        contentHtml: rawContent,
                        isSensitive: false,
                        appProperties: nextMeta,
                        updatedAt: Date.now(),
                    };
                return enqueueOfflineOutboxOp(opPayload, filePassword(), state.activeAccountKey);
            });
            entries.push({
                id: tempId,
                name: copyName,
                meta: nextMeta,
                appProperties: nextMeta,
                cached: true,
                localKey: queued.entry.localKey,
                size: queued.entry.size,
                modifiedTime: queued.entry.modifiedTime,
                md5Checksum: null,
                pendingOfflineSync: true,
            });
            sortEntries();
            current = {
                id: tempId,
                name: copyName,
                meta: nextMeta,
                sensitive: isSens,
                notePassword: isSens ? dupNotePassword : null,
                cached: true,
                localKey: queued.entry.localKey,
                approxBytes: queued.entry.size,
                baseModifiedTime: null,
                baseMd5Checksum: null,
                baseContentHash: null,
                pendingOfflineSync: true,
            };
            state.currentNoteId = current.id;
            if (!isSens) {
                notePlainTextCache.set(tempId, htmlToPlainText(rawContent));
                if (state.ramNoteTexts) state.ramNoteTexts.set(tempId, rawContent);
            }
            state.pendingOutboxCount = await countOfflineOutboxOps(state.activeAccountKey).catch(
                () => state.pendingOutboxCount + 1
            );
            updateOfflineBar();
            rebuildSelect(copyName);
            shownSelection = copyName;
            sensitiveHiddenAt = null;
            displayNote(nextMeta, rawContent);
            recordRecentNote(current.id);
            savedContentHtml = rawContent;
            await snapshotContentHash();
            dirty = false;
            disarmUnsavedGuards();
            setEditMode(false);
            updateButtons();
            await flashStatus(`Duplicated as "${copyName}"`, 1400);
            return;
        }

        let cipherBytes = 0;
        const created = await withStatus("Duplicating...", async () => {
            const payload = isSens
                ? sealContent(rawContent, { sensitive: true, notePassword: dupNotePassword })
                : rawContent;
            const cipher = encryptData(payload, filePassword());
            cipherBytes = utf8Encoder.encode(cipher).byteLength;
            const res = await createTextFile(copyName, cipher, state.folders.entries, nextMeta);
            await writeThroughUpsert(res.id, copyName, nextMeta, cipher);
            return res;
        });

        entries.push({
            id: created.id,
            name: copyName,
            meta: nextMeta,
            modifiedTime: new Date().toISOString(),
        });
        sortEntries();
        current = {
            id: created.id,
            name: copyName,
            meta: nextMeta,
            sensitive: isSens,
            notePassword: isSens ? dupNotePassword : null,
            cached: true,
            localKey: null,
            approxBytes: cipherBytes,
        };
        state.currentNoteId = current.id;
        if (!isSens && !isMedia) {
            notePlainTextCache.set(created.id, htmlToPlainText(rawContent));
            if (state.ramNoteTexts) state.ramNoteTexts.set(created.id, rawContent);
        }
        rebuildSelect(copyName);
        shownSelection = copyName;
        sensitiveHiddenAt = null;
        displayNote(nextMeta, rawContent);
        recordRecentNote(current.id);
        if (isMedia) {
            savedContentHash = null;
            savedContentHtml = null;
        } else {
            savedContentHtml = rawContent;
            await snapshotContentHash();
        }
        dirty = false;
        disarmUnsavedGuards();
        setEditMode(false);
        updateButtons();
        await flashStatus(`Duplicated as "${copyName}"`, 1400);
    } catch (err) {
        console.error(err);
        await showAlert("Could not duplicate the note.", "Error");
    }
}

async function onSplitSelection() {
    if (!editMode || !current || isMediaType(current.meta)) return;
    if (state.mode === "offline" && !canOfflineWrite()) {
        await showAlert(
            "Connect & Sync Google (or enable offline editing in Settings) to split selection into a new note.",
            "Offline mode"
        );
        return;
    }

    const editor = document.getElementById("editor");
    const frag = extractSelectedHtmlFragment(editor, sanitizeHtml);
    if (!frag) {
        await showAlert("Select some text inside the note first to split into a new note.", "No selection");
        return;
    }

    // Build a clean default name from the first non-empty line of the selection.
    const existingLower = new Set(entries.map((e) => String(e.name || "").trim().toLowerCase()));
    const firstLine = (frag.text || "")
        .split(/\r?\n/)
        .map((l) => l.trim())
        .find(Boolean) || "";
    const rawCandidate = stripExtension(firstLine.replace(/[/\\:*?"<>|]/g, " ").replace(/\s+/g, " ").trim().slice(0, 40)).trim();
    let defaultName = rawCandidate;
    if (!defaultName) {
        defaultName = buildDuplicateNoteName(current.name, entries.map((e) => e.name));
    } else if (existingLower.has(defaultName.toLowerCase())) {
        defaultName = buildDuplicateNoteName(defaultName, entries.map((e) => e.name));
    }

    const body = document.createElement("div");
    body.id = "split-note-modal";
    body.className = "split-note-modal";

    const nameLabel = document.createElement("label");
    nameLabel.className = "field-label";
    nameLabel.setAttribute("for", "split-note-name");
    nameLabel.textContent = "New note name";

    const nameInput = document.createElement("input");
    nameInput.id = "split-note-name";
    nameInput.type = "text";
    nameInput.className = "text-input";
    nameInput.autocomplete = "off";
    nameInput.value = defaultName;

    const sensLabel = document.createElement("label");
    sensLabel.className = "checkbox-label split-note-check";
    const sensCheck = document.createElement("input");
    sensCheck.id = "split-note-sensitive";
    sensCheck.type = "checkbox";
    const sensText = document.createElement("span");
    sensText.textContent = "Save as Sensitive Note";
    sensLabel.append(sensCheck, sensText);

    const pwdBox = document.createElement("div");
    pwdBox.id = "split-note-pwd-box";
    pwdBox.className = "split-note-pwd-box";
    pwdBox.hidden = true;

    const pwdLabel = document.createElement("label");
    pwdLabel.className = "field-label";
    pwdLabel.setAttribute("for", "split-note-pwd");
    pwdLabel.textContent = "Sensitive note password (min 8 chars)";
    const pwdInput = document.createElement("input");
    pwdInput.id = "split-note-pwd";
    pwdInput.type = "password";
    pwdInput.className = "text-input";
    pwdInput.autocomplete = "new-password";

    const pwdConfirmLabel = document.createElement("label");
    pwdConfirmLabel.className = "field-label";
    pwdConfirmLabel.setAttribute("for", "split-note-pwd-confirm");
    pwdConfirmLabel.textContent = "Confirm password";
    const pwdConfirmInput = document.createElement("input");
    pwdConfirmInput.id = "split-note-pwd-confirm";
    pwdConfirmInput.type = "password";
    pwdConfirmInput.className = "text-input";
    pwdConfirmInput.autocomplete = "new-password";

    pwdBox.append(pwdLabel, pwdInput, pwdConfirmLabel, pwdConfirmInput);

    const removeLabel = document.createElement("label");
    removeLabel.className = "checkbox-label split-note-check";
    const removeCheck = document.createElement("input");
    removeCheck.id = "split-note-remove";
    removeCheck.type = "checkbox";
    removeCheck.checked = true;
    const removeText = document.createElement("span");
    removeText.textContent = "Remove selected text from current note";
    removeLabel.append(removeCheck, removeText);

    const errEl = document.createElement("div");
    errEl.id = "split-note-error";
    errEl.className = "inline-error";

    sensCheck.addEventListener("change", () => {
        pwdBox.hidden = !sensCheck.checked;
        errEl.textContent = "";
        if (sensCheck.checked) setTimeout(() => pwdInput.focus(), 0);
    });

    body.append(nameLabel, nameInput, sensLabel, pwdBox, removeLabel, errEl);

    const submitSplit = () => {
        errEl.textContent = "";
        const cleanName = stripExtension(nameInput.value.trim()).trim();
        if (!cleanName) {
            errEl.textContent = "Please enter a name for the new note.";
            nameInput.focus();
            return undefined;
        }
        if (entries.some((e) => String(e.name || "").trim().toLowerCase() === cleanName.toLowerCase())) {
            errEl.textContent = "A note with this name already exists.";
            nameInput.focus();
            return undefined;
        }
        const sensitive = sensCheck.checked;
        let notePassword = null;
        if (sensitive) {
            const p1 = pwdInput.value;
            const p2 = pwdConfirmInput.value;
            const pwdErr = validateNotePassword(p1);
            if (pwdErr) {
                errEl.textContent = pwdErr;
                pwdInput.focus();
                return undefined;
            }
            if (p1 !== p2) {
                errEl.textContent = "Passwords do not match.";
                pwdConfirmInput.focus();
                return undefined;
            }
            notePassword = p1;
        }
        return {
            name: cleanName,
            sensitive,
            notePassword,
            removeOriginal: removeCheck.checked,
        };
    };

    const onEnterKey = (ev) => {
        if (ev.key !== "Enter") return;
        ev.preventDefault();
        const card = body.closest(".modal-card");
        const primaryBtn = card && card.querySelector(".modal-actions .btn-filled");
        if (primaryBtn) primaryBtn.click();
    };
    nameInput.addEventListener("keydown", onEnterKey);
    pwdConfirmInput.addEventListener("keydown", onEnterKey);
    setTimeout(() => {
        nameInput.focus();
        nameInput.select();
    }, 0);

    const choice = await buildModal({
        title: "Split Selection Into New Note",
        body,
        buttons: [
            { label: "Cancel", value: null, variant: "btn-tonal", isCancel: true },
            { label: "Create Note", variant: "btn-filled", primary: true, onClick: submitSplit },
        ],
    });
    if (!choice) return;

    try {
        const stamp = nowStamp();
        const meta = {
            DateTimeCreated: stamp,
            DateTimeModified: stamp,
            CreationMethod: "new",
            FileType: "richtext",
            ...(choice.sensitive ? { Sensitive: "yes" } : {}),
        };

        if (state.mode === "offline") {
            const tempId = `offline-${crypto.randomUUID()}`;
            const queued = await withStatus("Creating split note offline...", async () => {
                const opPayload = choice.sensitive
                    ? {
                        type: "create",
                        targetId: tempId,
                        tempId,
                        name: choice.name,
                        sealedContent: sealContent(frag.html, {
                            sensitive: true,
                            notePassword: choice.notePassword,
                        }),
                        isSensitive: true,
                        appProperties: meta,
                        updatedAt: Date.now(),
                    }
                    : {
                        type: "create",
                        targetId: tempId,
                        tempId,
                        name: choice.name,
                        contentHtml: frag.html,
                        isSensitive: false,
                        appProperties: meta,
                        updatedAt: Date.now(),
                    };
                return enqueueOfflineOutboxOp(opPayload, filePassword(), state.activeAccountKey);
            });
            entries.push({
                id: tempId,
                name: choice.name,
                meta,
                appProperties: meta,
                cached: true,
                localKey: queued.entry.localKey,
                size: queued.entry.size,
                modifiedTime: queued.entry.modifiedTime,
                md5Checksum: null,
                pendingOfflineSync: true,
            });
            if (!choice.sensitive) {
                notePlainTextCache.set(tempId, htmlToPlainText(frag.html));
                if (state.ramNoteTexts) state.ramNoteTexts.set(tempId, frag.html);
            }
            state.pendingOutboxCount = await countOfflineOutboxOps(state.activeAccountKey).catch(
                () => state.pendingOutboxCount + 1
            );
            updateOfflineBar();
        } else {
            const created = await withStatus("Creating split note...", async () => {
                const payload = choice.sensitive
                    ? sealContent(frag.html, { sensitive: true, notePassword: choice.notePassword })
                    : frag.html;
                const cipher = encryptData(payload, filePassword());
                const res = await createTextFile(choice.name, cipher, state.folders.entries, meta);
                await writeThroughUpsert(res.id, choice.name, meta, cipher);
                return res;
            });
            entries.push({
                id: created.id,
                name: choice.name,
                meta,
                modifiedTime: new Date().toISOString(),
            });
            if (!choice.sensitive) {
                notePlainTextCache.set(created.id, htmlToPlainText(frag.html));
                if (state.ramNoteTexts) state.ramNoteTexts.set(created.id, frag.html);
            }
        }

        sortEntries();
        rebuildSelect(current ? current.name : shownSelection);

        if (choice.removeOriginal && editor && frag.range) {
            try {
                editor.focus();
                const sel = window.getSelection();
                if (sel) {
                    sel.removeAllRanges();
                    sel.addRange(frag.range);
                }
                const deletedByCmd = document.execCommand && document.execCommand("delete", false);
                if (!deletedByCmd && !frag.range.collapsed) {
                    frag.range.deleteContents();
                }
            } catch (_) {
                try { frag.range.deleteContents(); } catch (__) {}
            }
            markDirty();
            refreshNoteToc();
        }

        await flashStatus(`Split into "${choice.name}"`, 1500);
    } catch (err) {
        console.error(err);
        await showAlert("Could not create the split note.", "Error");
    }
}

// --- Wave 6 (#22 & #27): Selective Pin Cache Sync, Sort Order & Bulk Actions -
async function syncOfflineCacheForPinChanges(changedIds) {
    if (
        state.mode !== "online" ||
        !state.trustedDevice ||
        !isLocalVaultSupported() ||
        resolveOfflineCacheScope(state.settingsJson) !== "pinned"
    ) {
        return;
    }
    const fp = filePassword();
    if (!fp) return;
    const acctKey = state.activeAccountKey;
    const ids = Array.from(new Set((Array.isArray(changedIds) ? changedIds : []).filter(Boolean)));

    for (const id of ids) {
        const entry = entries.find((e) => e.id === id);
        if (!entry) continue;
        try {
            if (isNoteInOfflineScope(id, state.settingsJson)) {
                const cipher = await downloadText(id);
                await writeThroughUpsert(entry.id, entry.name, entry.meta, cipher);
            } else {
                // Evict newly unpinned blob and mark as scope_excluded in the local manifest.
                await cacheUpsertedNote({
                    accountKey: acctKey,
                    filePassword: fp,
                    entry: {
                        id: entry.id,
                        name: entry.name,
                        appProperties: entry.meta,
                        modifiedTime: entry.modifiedTime || new Date().toISOString(),
                        size: entry.size ?? 0,
                    },
                    cipher: "",
                    settingsJson: state.settingsJson,
                });
            }
        } catch (err) {
            console.error("Failed to sync selective offline cache on pin change", err);
        }
    }
}

async function onChangeSortOrder(newOrder) {
    const normalized =
        typeof newOrder === "string" && VALID_NOTE_SORT_ORDERS.includes(newOrder.trim().toLowerCase())
            ? newOrder.trim().toLowerCase()
            : DEFAULT_NOTE_SORT_ORDER;
    currentSortOrder = normalized;

    const nextSettings = { ...(state.settingsJson || DEFAULT_SETTINGS) };
    if (normalized === DEFAULT_NOTE_SORT_ORDER) {
        delete nextSettings.note_sort_order;
    } else {
        nextSettings.note_sort_order = normalized;
    }
    state.settingsJson = nextSettings;

    const sortSel = document.getElementById("sidebar-sort-select");
    if (sortSel && sortSel.value !== normalized) sortSel.value = normalized;

    sortEntries();
    rebuildSelect(current ? current.name : shownSelection);

    if (state.mode === "online") {
        try {
            await persistSettingsJson(nextSettings, { silent: true });
        } catch (err) {
            console.error("Failed to persist note sort order", err);
        }
    }
}

function setSidebarBulkMode(enabled) {
    sidebarBulkMode = Boolean(enabled);
    sidebarSelectedIds.clear();

    const toggleBtn = document.getElementById("btn-sidebar-bulk");
    if (toggleBtn) {
        toggleBtn.setAttribute("aria-pressed", String(sidebarBulkMode));
        toggleBtn.classList.toggle("is-active", sidebarBulkMode);
        toggleBtn.textContent = sidebarBulkMode ? "Done" : "Select";
    }

    const bar = document.getElementById("sidebar-bulk-bar");
    if (bar) {
        bar.textContent = "";
        if (!sidebarBulkMode) {
            bar.hidden = true;
        } else {
            const countSpan = document.createElement("span");
            countSpan.className = "bulk-count";
            countSpan.textContent = "0 selected";

            const btns = document.createElement("div");
            btns.className = "bulk-action-btns";

            const pinBtn = document.createElement("button");
            pinBtn.id = "btn-bulk-pin";
            pinBtn.type = "button";
            pinBtn.className = "btn btn-secondary btn-xs";
            pinBtn.textContent = "Pin";
            pinBtn.addEventListener("click", () =>
                executeBulkAction("pin", Array.from(sidebarSelectedIds))
            );

            const tagBtn = document.createElement("button");
            tagBtn.id = "btn-bulk-tag";
            tagBtn.type = "button";
            tagBtn.className = "btn btn-secondary btn-xs";
            tagBtn.textContent = "Tag";
            tagBtn.addEventListener("click", () =>
                executeBulkAction("tag", Array.from(sidebarSelectedIds))
            );

            const trashBtn = document.createElement("button");
            trashBtn.id = "btn-bulk-trash";
            trashBtn.type = "button";
            trashBtn.className = "btn btn-danger btn-xs";
            trashBtn.textContent = "Trash";
            trashBtn.addEventListener("click", () =>
                executeBulkAction("trash", Array.from(sidebarSelectedIds))
            );

            const cancelBtn = document.createElement("button");
            cancelBtn.id = "btn-bulk-cancel";
            cancelBtn.type = "button";
            cancelBtn.className = "btn btn-tonal btn-xs";
            cancelBtn.textContent = "Cancel";
            cancelBtn.addEventListener("click", () => setSidebarBulkMode(false));

            btns.append(pinBtn, tagBtn, trashBtn, cancelBtn);
            bar.append(countSpan, btns);
            bar.hidden = false;
        }
    }

    renderSidebar();
}

function updateSidebarBulkBarUi() {
    const bar = document.getElementById("sidebar-bulk-bar");
    if (!bar || !sidebarBulkMode) return;
    const count = sidebarSelectedIds.size;
    const countEl = bar.querySelector(".bulk-count");
    if (countEl) countEl.textContent = `${count} selected`;

    const pinBtn = bar.querySelector("#btn-bulk-pin");
    const tagBtn = bar.querySelector("#btn-bulk-tag");
    const trashBtn = bar.querySelector("#btn-bulk-trash");

    const pinned = getPinnedIds();
    const allPinned = count > 0 && Array.from(sidebarSelectedIds).every((id) => pinned.has(id));
    if (pinBtn) {
        pinBtn.textContent = allPinned ? "Unpin" : "Pin";
        pinBtn.disabled = count === 0 || sidebarBulkBusy;
    }
    if (tagBtn) tagBtn.disabled = count === 0 || sidebarBulkBusy;
    if (trashBtn) trashBtn.disabled = count === 0 || sidebarBulkBusy;
}

async function executeBulkAction(action, selectedIds) {
    const ids = Array.from(new Set((Array.isArray(selectedIds) ? selectedIds : []).filter(Boolean)));
    if (ids.length === 0) return { ok: false };

    if (state.mode === "offline") {
        await showAlert("Connect & Sync to use bulk actions.", "Offline mode");
        return { ok: false };
    }
    if (sidebarBulkBusy) return { ok: false };

    sidebarBulkBusy = true;
    updateSidebarBulkBarUi();
    try {
        if (action === "pin") {
            const pinned = getPinnedIds();
            const allPinned = ids.every((id) => pinned.has(id));
            if (allPinned) {
                for (const id of ids) pinned.delete(id);
            } else {
                for (const id of ids) pinned.add(id);
            }
            await persistSettingsJson({
                ...(state.settingsJson || DEFAULT_SETTINGS),
                pinned_ids: Array.from(pinned),
            });
            if (resolveOfflineCacheScope(state.settingsJson) === "pinned" && state.trustedDevice) {
                await syncOfflineCacheForPinChanges(ids);
            }
            sortEntries();
            rebuildSelect(current ? current.name : shownSelection);
            await flashStatus(
                allPinned
                    ? `Unpinned ${ids.length} note${ids.length === 1 ? "" : "s"}`
                    : `Pinned ${ids.length} note${ids.length === 1 ? "" : "s"}`,
                1300
            );
            return { ok: true };
        }

        if (action === "tag") {
            const rawTag = await showPrompt(
                `Add tag to ${ids.length} selected note${ids.length === 1 ? "" : "s"} (max 24 chars):`,
                { title: "Bulk Tag", okLabel: "Add Tag" }
            );
            if (rawTag === null) return { ok: false };
            const tag = String(rawTag).trim();
            if (!tag || tag.length > 24) {
                await showAlert("Enter a valid tag between 1 and 24 characters.", "Invalid tag");
                return { ok: false };
            }

            const tagsMap = getNoteTagsMap();
            const nextTagsObj = {};
            for (const [id, list] of tagsMap.entries()) nextTagsObj[id] = list.slice();
            for (const id of ids) {
                const existing = nextTagsObj[id] || [];
                if (existing.some((t) => t.toLowerCase() === tag.toLowerCase())) continue;
                if (existing.length >= 10) continue;
                nextTagsObj[id] = [...existing, tag];
            }
            await persistSettingsJson({
                ...(state.settingsJson || DEFAULT_SETTINGS),
                note_tags: nextTagsObj,
            });
            renderSidebar();
            await flashStatus(
                `Tagged ${ids.length} note${ids.length === 1 ? "" : "s"} with "${tag}"`,
                1300
            );
            return { ok: true };
        }

        if (action === "trash") {
            const trashDays = resolveTrashDays(state.settingsJson);
            const targetEntries = ids
                .map((id) => entries.find((e) => e.id === id))
                .filter(Boolean);
            if (targetEntries.length === 0) return { ok: false };

            const n = targetEntries.length;
            const confirmMsg = trashDays > 0
                ? `Move ${n} note${n === 1 ? "" : "s"} to Trash? You can restore them from Menu \u2192 Trash within ${trashDays} day${trashDays === 1 ? "" : "s"}.`
                : `Permanently delete ${n} note${n === 1 ? "" : "s"}? This cannot be undone.`;
            const confirmed = await showConfirm(confirmMsg, trashDays > 0 ? "Move to Trash" : "Confirm delete");
            if (!confirmed) return { ok: false };

            const succeeded = [];
            let failedCount = 0;
            await withStatus(trashDays > 0 ? "Moving to Trash..." : "Deleting...", async () => {
                let trashFolderId = null;
                if (trashDays > 0) {
                    trashFolderId = state.trashFolderId || (state.trashFolderId = await ensureTrashFolder(state.folders.manager));
                }
                for (const entry of targetEntries) {
                    try {
                        if (trashDays > 0) {
                            await moveFile(entry.id, trashFolderId, state.folders.entries);
                        } else {
                            await deleteFile(entry.id);
                        }
                        if (state.trustedDevice) {
                            await cacheDeletedNote({
                                accountKey: state.activeAccountKey,
                                filePassword: filePassword(),
                                id: entry.id,
                            }).catch(() => {});
                        }
                        await purgeNoteDraft(entry.id);
                        notePlainTextCache.delete(entry.id);
                        if (state.ramNoteTexts) state.ramNoteTexts.delete(entry.id);
                        succeeded.push(entry);
                    } catch (err) {
                        console.error(`Bulk trash/delete failed for ${entry.name}`, err);
                        failedCount++;
                    }
                }
            });

            if (succeeded.length === 0) {
                await showAlert(
                    trashDays > 0 ? "Could not move the selected notes to Trash." : "Could not delete the selected notes.",
                    "Error"
                );
                return { ok: false };
            }

            const removedSet = new Set(succeeded.map((e) => e.id));
            entries = entries.filter((e) => !removedSet.has(e.id));
            if (Array.isArray(state.recentNoteIds)) {
                state.recentNoteIds = state.recentNoteIds.filter((id) => !removedSet.has(id));
            }

            const nextSettings = { ...(state.settingsJson || DEFAULT_SETTINGS) };
            const nextPinned = Array.from(getPinnedIds()).filter((id) => !removedSet.has(id));
            if (nextPinned.length > 0) nextSettings.pinned_ids = nextPinned;
            else delete nextSettings.pinned_ids;

            const nextTags = {};
            for (const [id, list] of getNoteTagsMap().entries()) {
                if (!removedSet.has(id)) nextTags[id] = list;
            }
            if (Object.keys(nextTags).length > 0) nextSettings.note_tags = nextTags;
            else delete nextSettings.note_tags;

            const prevExp = (state.settingsJson && state.settingsJson.note_expiries && typeof state.settingsJson.note_expiries === "object")
                ? state.settingsJson.note_expiries
                : null;
            if (prevExp) {
                const nextExp = {};
                for (const [id, val] of Object.entries(prevExp)) {
                    if (!removedSet.has(id)) nextExp[id] = val;
                }
                if (Object.keys(nextExp).length > 0) nextSettings.note_expiries = nextExp;
                else delete nextSettings.note_expiries;
            }

            const prevSelected = Array.isArray(state.settingsJson && state.settingsJson.offline_selected_ids)
                ? state.settingsJson.offline_selected_ids
                : [];
            if (prevSelected.length > 0) {
                const pruned = prevSelected.filter((id) => !removedSet.has(id));
                if (pruned.length > 0) nextSettings.offline_selected_ids = pruned;
                else delete nextSettings.offline_selected_ids;
            }

            if (nextSettings.scratchpad_note_id && removedSet.has(nextSettings.scratchpad_note_id)) {
                delete nextSettings.scratchpad_note_id;
            }

            if (trashDays > 0) {
                const prevTrash = (nextSettings.trashed_notes && typeof nextSettings.trashed_notes === "object" && !Array.isArray(nextSettings.trashed_notes))
                    ? { ...nextSettings.trashed_notes }
                    : {};
                const deletedAt = new Date().toISOString();
                for (const entry of succeeded) {
                    prevTrash[entry.id] = {
                        name: entry.name,
                        deletedAt,
                        sensitive: isMarkedSensitive(entry.meta),
                    };
                }
                nextSettings.trashed_notes = prevTrash;
            }

            await persistSettingsJson(nextSettings).catch((err) => {
                console.error("Failed to persist settings after bulk trash", err);
            });

            if (current && removedSet.has(current.id)) {
                cancelDraftAutosave();
                lastDraftedKey = null;
                hideDraftRecoveryBanner();
                current = null;
                state.currentNoteId = null;
                sensitiveHiddenAt = null;
                savedContentHash = null;
                savedContentHtml = null;
                dirty = false;
                disarmUnsavedGuards();
                shownSelection = "";
                showEditor("");
                setEditMode(false);
            }

            if (sidebarBulkMode) setSidebarBulkMode(false);
            sortEntries();
            rebuildSelect(current ? current.name : "");
            updateButtons();

            if (failedCount > 0) {
                await showAlert(
                    `${trashDays > 0 ? "Moved" : "Deleted"} ${succeeded.length} note${succeeded.length === 1 ? "" : "s"}, but ${failedCount} failed.`,
                    "Partially completed"
                );
            } else {
                await flashStatus(
                    trashDays > 0
                        ? `Moved ${succeeded.length} note${succeeded.length === 1 ? "" : "s"} to Trash`
                        : `Deleted ${succeeded.length} note${succeeded.length === 1 ? "" : "s"}`,
                    1400
                );
            }
            return { ok: true };
        }

        return { ok: false };
    } catch (err) {
        console.error(err);
        await showAlert("Bulk action could not be completed.", "Error");
        return { ok: false };
    } finally {
        sidebarBulkBusy = false;
        updateSidebarBulkBarUi();
    }
}



// ============================================================================
// Phase 6 Wave A: Home Dashboard (#21), Smart Filters hydration (#11),
// Reusable Checklists (#24), 2FA Authenticator Hub (#10),
// Vault Storage Analyzer & Media Compressor (#23),
// and Multi-Note Encrypted Emergency Family Binder (#22)
// ============================================================================

function getActiveUnlockedNoteContext() {
    if (!current || isMediaType(current.meta)) return null;
    if (state.mode === "offline" && current.cached === false) return null;
    if (current.sensitive && !current.notePassword) return null;
    const editor = document.getElementById("editor");
    if (!editor) return null;
    const html = readEditorContent();
    if (typeof html !== "string" || isSensitiveContent(html) || html.trimStart().startsWith("data:")) {
        return null;
    }
    return {
        id: current.id,
        name: current.name,
        html,
        isSensitive: Boolean(current.sensitive),
        isUnlocked: true,
    };
}

function updateHomeButtonState() {
    const btn = document.getElementById("btn-home-dashboard");
    if (!btn) return;
    const onHome = !current;
    btn.classList.toggle("is-active", onHome);
    if (onHome) btn.setAttribute("aria-current", "page");
    else btn.removeAttribute("aria-current");
}

function showHomeDashboard() {
    void cleanupActiveMediaViewers({ clearPdfBytes: true });
    closeCharGridModal();
    closeRotatePasswordModal();
    closeSaveTemplateModal();
    closeLoginConvertModal();
    closeSplitPane();
    closeInNoteFind();
    closeQuickCopyMode();
    hideTocPopover();
    clearSecretRevealTimers();
    clearAllTotpIntervals();
    clearLuhnWarning();

    const viewer = document.getElementById("media-viewer");
    if (viewer) {
        viewer.classList.remove("is-pdf-viewer");
        viewer.innerHTML = "";
        viewer.hidden = true;
    }
    const wrap = document.getElementById("editor-wrap");
    if (wrap) wrap.hidden = true;
    const bar = document.getElementById("checklist-progress-bar");
    if (bar) bar.hidden = true;
    const dash = document.getElementById("home-dashboard");
    if (dash) {
        dash.hidden = false;
        renderHomeDashboard();
    }
    updateHomeButtonState();
}

function renderHomeDashboard() {
    const dash = document.getElementById("home-dashboard");
    if (!dash || current) return;

    const model = buildHomeDashboardModel({
        entries,
        settingsJson: state.settingsJson,
        recentNoteIds: Array.isArray(state.recentNoteIds) ? state.recentNoteIds : [],
        ramNoteTexts: state.ramNoteTexts,
        activeUnlockedNote: getActiveUnlockedNoteContext(),
        nowMs: Date.now(),
        shoulderSurfing: Boolean(state.shoulderSurfing),
    });

    dash.textContent = "";

    const header = document.createElement("div");
    header.className = "dash-header";

    const titleWrap = document.createElement("div");
    titleWrap.className = "dash-title-wrap";
    const h2 = document.createElement("h2");
    h2.className = "dash-title";
    h2.textContent = "Vault Home";
    const subtitle = document.createElement("span");
    subtitle.id = "dash-total-badge";
    subtitle.className = "dash-count-pill";
    subtitle.textContent = model.totalNotes === 1 ? "1 note" : `${model.totalNotes} notes`;
    titleWrap.append(h2, subtitle);
    header.appendChild(titleWrap);
    dash.appendChild(header);

    // Quick actions row (2FA Hub, Quick Scratchpad, New Note)
    const quickRow = document.createElement("div");
    quickRow.className = "dash-quick-actions";

    const authBtn = document.createElement("button");
    authBtn.id = "dash-btn-auth-hub";
    authBtn.type = "button";
    authBtn.className = "dash-action-card dash-action-auth";
    const authTop = document.createElement("div");
    authTop.className = "dash-action-title";
    authTop.textContent = "\u23F1 2FA Authenticator Hub";
    const authSub = document.createElement("div");
    authSub.id = "dash-totp-count";
    authSub.className = "dash-action-sub";
    authSub.textContent = model.totpCount === 1
        ? "1 live code ready"
        : model.totpCount > 1
            ? `${model.totpCount} live codes ready`
            : "Open live 2FA codes";
    authBtn.append(authTop, authSub);
    authBtn.addEventListener("click", () => {
        void openAuthenticatorHubModal();
    });

    const scratchBtn = document.createElement("button");
    scratchBtn.id = "dash-btn-scratchpad";
    scratchBtn.type = "button";
    scratchBtn.className = "dash-action-card dash-action-scratchpad";
    const spTop = document.createElement("div");
    spTop.className = "dash-action-title";
    spTop.textContent = "\u{1F4DD} Quick Scratchpad";
    const spSub = document.createElement("div");
    spSub.className = "dash-action-sub";
    spSub.textContent = model.scratchpadEntry
        ? model.scratchpadEntry.displayName
        : 'Open or create "Scratchpad"';
    scratchBtn.append(spTop, spSub);
    scratchBtn.addEventListener("click", () => {
        void openQuickScratchpad();
    });

    const newBtn = document.createElement("button");
    newBtn.id = "dash-btn-new-note";
    newBtn.type = "button";
    newBtn.className = "dash-action-card dash-action-new";
    const newTop = document.createElement("div");
    newTop.className = "dash-action-title";
    newTop.textContent = "+ New Note";
    const newSub = document.createElement("div");
    newSub.className = "dash-action-sub";
    const offlineReadOnly = state.mode === "offline" && !canOfflineWrite();
    newSub.textContent = offlineReadOnly ? "Connect & Sync to create" : "Start a new encrypted note";
    newBtn.disabled = offlineReadOnly;
    newBtn.append(newTop, newSub);
    newBtn.addEventListener("click", () => {
        void onNew();
    });

    quickRow.append(authBtn, scratchBtn, newBtn);
    dash.appendChild(quickRow);

    const buildNoteCardsSection = (id, headingText, items) => {
        if (!items || items.length === 0) return;
        const sec = document.createElement("section");
        sec.id = id;
        sec.className = "dash-section";

        const secTitle = document.createElement("h3");
        secTitle.className = "dash-section-title";
        secTitle.textContent = headingText;
        sec.appendChild(secTitle);

        const grid = document.createElement("div");
        grid.className = "dash-card-grid";

        for (const item of items) {
            const card = document.createElement("button");
            card.type = "button";
            card.className = "dash-note-card";
            card.dataset.noteId = item.id;
            card.dataset.noteName = item.name;

            const nameEl = document.createElement("span");
            nameEl.className = "dash-note-name";
            nameEl.textContent = item.displayName;
            card.appendChild(nameEl);

            const badges = document.createElement("span");
            badges.className = "dash-note-badges";
            if (item.isPinned) {
                const b = document.createElement("span");
                b.className = "dash-mini-badge";
                b.textContent = "\u2605";
                b.title = "Pinned";
                badges.appendChild(b);
            }
            if (item.isFile) {
                const b = document.createElement("span");
                b.className = "dash-mini-badge";
                b.textContent = "\u{1F4CE}";
                b.title = "Uploaded file";
                badges.appendChild(b);
            }
            if (item.isSensitive) {
                const b = document.createElement("span");
                b.className = "dash-mini-badge";
                b.textContent = "\u{1F512}";
                b.title = "Sensitive note";
                badges.appendChild(b);
            }
            if (badges.childNodes.length > 0) card.appendChild(badges);

            card.addEventListener("click", () => {
                selectNoteByName(item.name);
            });
            grid.appendChild(card);
        }

        sec.appendChild(grid);
        dash.appendChild(sec);
    };

    buildNoteCardsSection("dash-pinned-section", "\u2605 Pinned Notes", model.pinnedNotes);
    buildNoteCardsSection("dash-recent-section", "\u{1F552} Recently Opened", model.recentNotes);

    if (model.expiringSoon.length > 0) {
        const expSec = document.createElement("section");
        expSec.id = "dash-expiring-section";
        expSec.className = "dash-section";

        const expTitle = document.createElement("h3");
        expTitle.className = "dash-section-title";
        expTitle.textContent = "\u23F0 Expiring Soon";
        expSec.appendChild(expTitle);

        const expGrid = document.createElement("div");
        expGrid.className = "dash-card-grid";

        for (const item of model.expiringSoon) {
            const card = document.createElement("button");
            card.type = "button";
            card.className = "dash-note-card dash-expiry-card" + (item.status === "expired" ? " is-expired" : " is-soon");
            card.dataset.noteId = item.noteId;
            card.dataset.noteName = item.noteName;

            const top = document.createElement("div");
            top.className = "dash-expiry-top";
            const nameEl = document.createElement("span");
            nameEl.className = "dash-note-name";
            nameEl.textContent = item.displayName;
            const badge = document.createElement("span");
            badge.className = "dash-expiry-badge" + (item.status === "expired" ? " is-expired" : "");
            badge.textContent = item.daysRemaining < 0
                ? `Expired ${Math.abs(item.daysRemaining)}d ago`
                : item.daysRemaining === 0
                    ? "Expires today"
                    : `In ${item.daysRemaining}d`;
            top.append(nameEl, badge);

            const metaEl = document.createElement("div");
            metaEl.className = "dash-expiry-meta";
            metaEl.textContent = `${item.displayLabel} \u00B7 ${item.date}`;

            card.append(top, metaEl);
            card.addEventListener("click", () => {
                selectNoteByName(item.noteName);
            });
            expGrid.appendChild(card);
        }

        expSec.appendChild(expGrid);
        dash.appendChild(expSec);
    }

    if (model.totalNotes === 0) {
        const emptyBox = document.createElement("div");
        emptyBox.className = "dash-empty-state";
        const p = document.createElement("p");
        p.textContent = "Your encrypted vault is ready. Create a note, upload a document, or open Quick Scratchpad to begin.";
        emptyBox.appendChild(p);
        dash.appendChild(emptyBox);
    } else if (
        model.pinnedNotes.length === 0 &&
        model.recentNotes.length === 0 &&
        model.expiringSoon.length === 0
    ) {
        const hintBox = document.createElement("div");
        hintBox.className = "dash-empty-state";
        const p = document.createElement("p");
        p.textContent = "Pick any note from the selector or sidebar, or pin your favorite notes for one-tap access here.";
        hintBox.appendChild(p);
        dash.appendChild(hintBox);
    }
}

async function onGoHomeDashboard() {
    if (current && !(await confirmLeaveIfDirty())) return;
    cancelDraftAutosave();
    lastDraftedKey = null;
    hideDraftRecoveryBanner();
    hideRemoteEditConflictBanner();
    current = null;
    state.currentNoteId = null;
    sensitiveHiddenAt = null;
    savedContentHash = null;
    savedContentHtml = null;
    dirty = false;
    disarmUnsavedGuards();
    const sel = document.getElementById("file-select");
    if (sel) sel.value = "";
    shownSelection = "";
    setEditMode(false);
    showHomeDashboard();
    if (state.shoulderSurfing) rebuildSelect("");
    else renderSidebar();
}

async function hydrateLocalCachedNormalNotes(targetEntries = entries) {
    const fp = filePassword();
    if (!fp || !isLocalVaultSupported() || !Array.isArray(targetEntries) || targetEntries.length === 0) {
        return false;
    }
    let hydratedAny = false;
    let localKeyMap = null;
    for (const e of targetEntries) {
        if (!e || !e.id || isMarkedSensitive(e.meta) || isMediaType(e.meta)) continue;
        if (state.ramNoteTexts && state.ramNoteTexts.has(e.id)) continue;
        let localKey = e.localKey || null;
        if (!localKey && state.trustedDevice) {
            if (!localKeyMap) {
                try {
                    const man = await readDecryptedManifest(fp, state.activeAccountKey);
                    localKeyMap = new Map(
                        ((man && Array.isArray(man.entries)) ? man.entries : [])
                            .filter((x) => x && x.id && x.localKey && x.cached !== false)
                            .map((x) => [x.id, x.localKey])
                    );
                } catch (_) {
                    localKeyMap = new Map();
                }
            }
            localKey = localKeyMap.get(e.id) || null;
        }
        if (!localKey) continue;
        try {
            const cipher = await readCachedEntryCipher(localKey, state.activeAccountKey);
            if (!filePassword()) return hydratedAny;
            if (typeof cipher !== "string") continue;
            const stored = decryptData(cipher, fp);
            if (isSensitiveContent(stored)) continue;
            const parsed = (e.meta && e.meta.FileType)
                ? { meta: e.meta, content: stored }
                : parseNote(stored);
            if (!isMediaType(parsed.meta) && !parsed.content.trimStart().startsWith("data:")) {
                if (state.ramNoteTexts) state.ramNoteTexts.set(e.id, parsed.content);
                hydratedAny = true;
            }
        } catch (_) {
            /* skip unreadable cached entry */
        }
    }
    return hydratedAny;
}

async function warmNormalRamNotesOnDemand({
    targetEntries = entries,
    onUpdated = null,
    allowRemote = true,
} = {}) {
    if (smartFilterWarmInFlight) return false;
    const fp = filePassword();
    if (!fp || !Array.isArray(targetEntries) || targetEntries.length === 0) return false;

    const candidates = targetEntries.filter(
        (e) =>
            e &&
            e.id &&
            !isMarkedSensitive(e.meta) &&
            !isMediaType(e.meta) &&
            !(state.ramNoteTexts && state.ramNoteTexts.has(e.id))
    );
    if (candidates.length === 0) return false;

    smartFilterWarmInFlight = true;
    let warmedAny = false;
    try {
        const localWarmed = await hydrateLocalCachedNormalNotes(candidates);
        if (localWarmed) {
            warmedAny = true;
            if (typeof onUpdated === "function") onUpdated();
        }
        if (allowRemote && state.mode === "online" && candidates.length <= 150) {
            let remoteWarmed = false;
            for (const e of candidates) {
                if (!filePassword()) break;
                if (state.ramNoteTexts && state.ramNoteTexts.has(e.id)) continue;
                try {
                    const cipher = await downloadText(e.id);
                    if (!filePassword() || typeof cipher !== "string") continue;
                    const stored = decryptData(cipher, fp);
                    if (isSensitiveContent(stored)) continue;
                    const parsed = (e.meta && e.meta.FileType)
                        ? { meta: e.meta, content: stored }
                        : parseNote(stored);
                    if (!isMediaType(parsed.meta) && !parsed.content.trimStart().startsWith("data:")) {
                        if (state.ramNoteTexts) state.ramNoteTexts.set(e.id, parsed.content);
                        if (!e.size) e.size = utf8Encoder.encode(cipher).byteLength;
                        remoteWarmed = true;
                        warmedAny = true;
                    }
                } catch (_) {
                    /* skip individual failed downloads cleanly */
                }
            }
            if (remoteWarmed && typeof onUpdated === "function") onUpdated();
        }
    } finally {
        smartFilterWarmInFlight = false;
    }
    return warmedAny;
}

async function resolveVaultEntriesForTools({ fetchDriveSizes = false } = {}) {
    if (state.mode === "online" && fetchDriveSizes && state.folders && state.folders.entries) {
        const files = await listChildrenForSync(state.folders.entries);
        const mapped = files.map((f) => ({
            id: f.id,
            name: f.name,
            meta: f.appProperties || null,
            appProperties: f.appProperties || null,
            size: typeof f.size === "number" ? f.size : (f.size ? Number(f.size) : 0),
            modifiedTime: f.modifiedTime || null,
            md5Checksum: f.md5Checksum || null,
        }));
        state.entries = mapped.slice();
        if (document.getElementById("file-select")) {
            entries = mapped.slice();
            sortEntries();
        }
        return mapped;
    }
    if (Array.isArray(entries) && entries.length > 0) {
        return entries.slice();
    }
    if (Array.isArray(state.entries) && state.entries.length > 0) {
        return state.entries.slice();
    }
    if (state.mode === "offline" && isLocalVaultSupported() && filePassword()) {
        const man = await readDecryptedManifest(filePassword(), state.activeAccountKey);
        const list = (man && Array.isArray(man.entries)) ? man.entries : [];
        return list.map((f) => ({
            id: f.id,
            name: f.name,
            meta: f.appProperties || null,
            appProperties: f.appProperties || null,
            cached: f.cached !== false,
            localKey: f.localKey || null,
            size: typeof f.size === "number" ? f.size : 0,
            modifiedTime: f.modifiedTime || null,
        }));
    }
    if (state.mode === "online" && state.folders && state.folders.entries) {
        const files = await listChildrenForSync(state.folders.entries);
        const mapped = files.map((f) => ({
            id: f.id,
            name: f.name,
            meta: f.appProperties || null,
            appProperties: f.appProperties || null,
            size: typeof f.size === "number" ? f.size : (f.size ? Number(f.size) : 0),
            modifiedTime: f.modifiedTime || null,
        }));
        state.entries = mapped.slice();
        return mapped;
    }
    return [];
}

// --- #24 Reusable Checklists progress bar & Reset All ------------------------
function updateChecklistProgressBar() {
    const bar = document.getElementById("checklist-progress-bar");
    const textEl = document.getElementById("checklist-progress-text");
    const resetBtn = document.getElementById("btn-checklist-reset-all");
    if (!bar || !textEl || !resetBtn) return;

    const showEligible = Boolean(
        current &&
        !isMediaType(current.meta) &&
        !(state.mode === "offline" && current.cached === false) &&
        !quickCopyOpen
    );
    if (!showEligible) {
        bar.hidden = true;
        return;
    }

    const html = readEditorContent();
    const { done, total } = countChecklistProgress(html);
    if (total < 1) {
        bar.hidden = true;
        return;
    }

    bar.hidden = false;
    textEl.textContent = `\u2713 ${done} / ${total} done`;

    const offlineReadOnly = state.mode === "offline" && !canOfflineWrite();
    if (offlineReadOnly) {
        resetBtn.disabled = true;
        resetBtn.title = "Connect & Sync (or enable Offline Edit Outbox) to reset checklists";
    } else {
        resetBtn.disabled = done === 0;
        resetBtn.title = done === 0 ? "All checklist items are already unchecked" : "Uncheck all checkboxes in this note";
    }
}

async function onResetAllChecklists() {
    if (!current || isMediaType(current.meta)) return;
    if (state.mode === "offline" && !canOfflineWrite()) return;
    const editor = document.getElementById("editor");
    if (!editor) return;

    const beforeHtml = readEditorContent();
    const afterHtml = uncheckAllChecklists(beforeHtml);
    if (afterHtml === beforeHtml) {
        updateChecklistProgressBar();
        return;
    }

    editor.querySelectorAll('input[type="checkbox"]').forEach((cb) => {
        cb.checked = false;
        cb.removeAttribute("checked");
        cb.removeAttribute("data-checked");
    });
    syncChecklists(editor);

    if (editMode) {
        markDirty();
        updateChecklistProgressBar();
        announceSr("All checklist items unchecked");
        return;
    }

    // In Read-Only mode (when writable/online), save directly and refresh baseline hash.
    try {
        await saveCurrentNote();
        updateChecklistProgressBar();
        await flashStatus("Checklists reset", 900);
    } catch (err) {
        console.error("Failed to reset checklists", err);
        // Roll back visible editor state if save failed.
        if (typeof savedContentHtml === "string") {
            editor.innerHTML = savedContentHtml;
            decorateEmbeds(editor);
        }
        updateChecklistProgressBar();
        await showAlert("Could not save checklist reset. Please try again.", "Error");
    }
}

// --- #10 2FA Authenticator Hub Modal -----------------------------------------
export async function openAuthenticatorHubModal() {
    if (activeAuthHubCleanup) {
        try { activeAuthHubCleanup(); } catch (_) {}
        activeAuthHubCleanup = null;
    }

    const activeEntries = await withStatus("Loading 2FA codes...", async () => {
        const list = await resolveVaultEntriesForTools({ fetchDriveSizes: false });
        await warmNormalRamNotesOnDemand({ targetEntries: list, allowRemote: true });
        return list;
    }).catch(() => (Array.isArray(entries) && entries.length ? entries : (state.entries || [])));

    if (!filePassword()) return;

    const activeUnlockedNote = getActiveUnlockedNoteContext();
    const allItems = collectAuthenticatorEntries({
        entries: activeEntries,
        ramNoteTexts: state.ramNoteTexts,
        activeUnlockedNote,
    });

    const body = document.createElement("div");
    body.id = "auth-hub-modal";
    body.className = "auth-hub-modal";

    const searchWrap = document.createElement("div");
    searchWrap.className = "auth-hub-search-wrap";
    const searchInput = document.createElement("input");
    searchInput.id = "auth-hub-search";
    searchInput.type = "search";
    searchInput.className = "text-input";
    searchInput.placeholder = "Search by issuer, account, or note...";
    searchInput.autocomplete = "off";
    searchInput.autocapitalize = "off";
    searchInput.spellcheck = false;
    searchInput.setAttribute("aria-label", "Search 2FA authenticator codes");
    searchWrap.appendChild(searchInput);
    body.appendChild(searchWrap);

    const hintEl = document.createElement("p");
    hintEl.className = "muted small auth-hub-hint";
    hintEl.textContent = activeUnlockedNote && activeUnlockedNote.isSensitive
        ? `Showing 2FA codes from normal notes plus currently unlocked sensitive note "${state.shoulderSurfing ? "••••••" : activeUnlockedNote.name}". Locked sensitive notes remain excluded.`
        : "Showing live 2FA codes from normal notes. Locked sensitive notes stay excluded until you unlock them.";
    body.appendChild(hintEl);

    const listEl = document.createElement("div");
    listEl.id = "auth-hub-list";
    listEl.className = "auth-hub-list";
    body.appendChild(listEl);

    let tickTimer = null;
    let closed = false;
    let renderedRows = [];
    let closeModal = () => {};

    const stopTicker = () => {
        closed = true;
        if (tickTimer !== null) {
            clearInterval(tickTimer);
            tickTimer = null;
        }
        if (activeAuthHubCleanup === stopTicker) {
            activeAuthHubCleanup = null;
        }
    };
    activeAuthHubCleanup = stopTicker;

    const refreshCodes = async () => {
        if (closed || !listEl.isConnected) {
            stopTicker();
            return;
        }
        const nowMs = Date.now();
        await Promise.all(
            renderedRows.map(async (row) => {
                if (closed || !row.codeEl.isConnected) return;
                try {
                    const res = await computeAuthenticatorCode(row.item, nowMs);
                    if (closed || !row.codeEl.isConnected) return;
                    row.latestCode = res.code;
                    if (state.shoulderSurfing) {
                        row.codeEl.textContent = "\u2022\u2022\u2022 \u2022\u2022\u2022";
                        delete row.codeEl.dataset.code;
                    } else {
                        row.codeEl.textContent = res.formattedCode;
                        row.codeEl.dataset.code = res.code;
                    }
                    row.timerEl.textContent = `${res.remainingSeconds}s`;
                    row.timerEl.classList.toggle("is-expiring", res.remainingSeconds <= 5);
                    row.barFillEl.style.width = `${Math.max(4, Math.round(res.progress * 100))}%`;
                    row.barFillEl.classList.toggle("is-expiring", res.remainingSeconds <= 5);
                } catch (_) {
                    if (row.codeEl.isConnected) row.codeEl.textContent = "ERR";
                }
            })
        );
    };

    const renderList = () => {
        const filtered = filterAuthenticatorEntries(allItems, searchInput.value);
        listEl.textContent = "";
        renderedRows = [];

        if (filtered.length === 0) {
            const empty = document.createElement("div");
            empty.className = "auth-hub-empty muted";
            empty.textContent = allItems.length === 0
                ? "No 2FA / TOTP secrets found in your normal notes yet. Add an otpauth://totp/... URI or a 2FA: Base32 line to any note."
                : "No 2FA codes match your search.";
            listEl.appendChild(empty);
            return;
        }

        for (const item of filtered) {
            const card = document.createElement("div");
            card.className = "auth-hub-card";
            card.dataset.totpId = item.id;
            card.dataset.noteId = item.noteId;

            const topRow = document.createElement("div");
            topRow.className = "auth-hub-card-top";

            const metaCol = document.createElement("div");
            metaCol.className = "auth-hub-meta";

            const titleEl = document.createElement("div");
            titleEl.className = "auth-hub-issuer";
            titleEl.textContent = state.shoulderSurfing
                ? "\u2022\u2022\u2022\u2022\u2022\u2022"
                : (item.issuer || item.label || item.noteName);
            metaCol.appendChild(titleEl);

            if (item.account && !state.shoulderSurfing) {
                const accEl = document.createElement("div");
                accEl.className = "auth-hub-account muted small";
                accEl.textContent = item.account;
                metaCol.appendChild(accEl);
            }

            const noteBtn = document.createElement("button");
            noteBtn.type = "button";
            noteBtn.className = "auth-hub-note-badge";
            noteBtn.textContent = (state.shoulderSurfing ? "\u2022\u2022\u2022\u2022\u2022\u2022" : item.noteName)
                + (item.isFromSensitive ? " \u{1F512}" : "");
            noteBtn.title = "Open source note";
            noteBtn.addEventListener("click", () => {
                closeModal();
                if (document.getElementById("file-select")) {
                    selectNoteByName(item.noteName);
                }
            });
            metaCol.appendChild(noteBtn);

            const copyBtn = document.createElement("button");
            copyBtn.type = "button";
            copyBtn.className = "btn btn-filled btn-sm btn-auth-hub-copy";
            copyBtn.textContent = "Copy";

            topRow.append(metaCol, copyBtn);

            const codeRow = document.createElement("div");
            codeRow.className = "auth-hub-code-row";

            const codeEl = document.createElement("div");
            codeEl.className = "auth-hub-code";
            codeEl.textContent = "--- ---";

            const timerEl = document.createElement("span");
            timerEl.className = "auth-hub-remaining";
            timerEl.textContent = `${item.period}s`;

            codeRow.append(codeEl, timerEl);

            const barTrack = document.createElement("div");
            barTrack.className = "auth-hub-progress-track";
            const barFillEl = document.createElement("div");
            barFillEl.className = "auth-hub-progress-fill";
            barTrack.appendChild(barFillEl);

            const rowRef = { item, codeEl, timerEl, barFillEl, latestCode: "" };
            copyBtn.addEventListener("click", async () => {
                let codeToCopy = rowRef.latestCode;
                if (!codeToCopy) {
                    try {
                        const res = await computeAuthenticatorCode(item, Date.now());
                        codeToCopy = res.code;
                        rowRef.latestCode = codeToCopy;
                    } catch (_) {
                        return;
                    }
                }
                await copySecretWithAutoClear(codeToCopy, {
                    label: state.shoulderSurfing ? "Copied" : `${item.issuer || item.noteName} 2FA copied`,
                    seconds: 30,
                });
                copyBtn.textContent = "Copied";
                setTimeout(() => {
                    if (copyBtn.isConnected) copyBtn.textContent = "Copy";
                }, 1400);
            });

            renderedRows.push(rowRef);
            card.append(topRow, codeRow, barTrack);
            listEl.appendChild(card);
        }

        void refreshCodes();
    };

    searchInput.addEventListener("input", renderList);

    try {
        const modalPromise = buildModal({
            title: "2FA Authenticator Hub",
            body,
            buttons: [{ label: "Close", value: null, variant: "btn-tonal", isCancel: true }],
        });
        renderList();
        tickTimer = setInterval(() => {
            void refreshCodes();
        }, 1000);
        closeModal = () => {
            const card = body.closest(".modal-card");
            const closeBtn = card && card.querySelector(".modal-actions .btn");
            if (closeBtn) closeBtn.click();
        };
        if (allItems.length > 0) setTimeout(() => searchInput.focus(), 0);
        await modalPromise;
    } finally {
        stopTicker();
    }
}

// --- #23 Vault Storage Analyzer & One-Tap Media Compressor Modal -------------
export async function openStorageAnalyzerModal() {
    let activeEntries = [];
    try {
        activeEntries = await withStatus("Analyzing vault storage...", async () => {
            const list = await resolveVaultEntriesForTools({ fetchDriveSizes: state.mode === "online" });
            await warmNormalRamNotesOnDemand({ targetEntries: list, allowRemote: state.mode === "online" });
            return list;
        });
    } catch (err) {
        console.error("Storage analyzer load failed", err);
        await showAlert("Could not analyze vault storage right now. Please try again.", "Vault Storage");
        return;
    }
    if (!filePassword()) return;

    const body = document.createElement("div");
    body.id = "storage-analyzer-modal";
    body.className = "storage-analyzer-modal";

    const summaryEl = document.createElement("div");
    summaryEl.className = "storage-summary-box";
    body.appendChild(summaryEl);

    const catEl = document.createElement("div");
    catEl.id = "storage-categories";
    catEl.className = "storage-categories";
    body.appendChild(catEl);

    const compressResultEl = document.createElement("div");
    compressResultEl.id = "storage-compress-result";
    compressResultEl.className = "storage-compress-result";
    compressResultEl.setAttribute("role", "status");
    compressResultEl.hidden = true;
    body.appendChild(compressResultEl);

    const compSection = document.createElement("div");
    compSection.id = "storage-compressible-section";
    compSection.className = "storage-section";
    body.appendChild(compSection);

    const largestSection = document.createElement("div");
    largestSection.id = "storage-largest-section";
    largestSection.className = "storage-section";
    body.appendChild(largestSection);

    let compressing = false;

    const renderReport = () => {
        const report = analyzeVaultStorage({
            entries: activeEntries,
            ramNoteTexts: state.ramNoteTexts,
        });

        summaryEl.textContent = "";
        const totalNum = document.createElement("div");
        totalNum.id = "storage-total-bytes";
        totalNum.className = "storage-total-value";
        totalNum.textContent = formatBytes(report.totalBytes);
        const totalSub = document.createElement("div");
        totalSub.className = "muted small";
        totalSub.textContent = `Across ${report.largestNotes.length} encrypted vault ${report.largestNotes.length === 1 ? "item" : "items"}`;
        summaryEl.append(totalNum, totalSub);

        catEl.textContent = "";
        const categories = [
            { key: "richText", label: "Rich-Text Notes", bytes: report.categoryBytes.richText, cls: "is-richtext" },
            { key: "media", label: "Uploaded Media & PDFs", bytes: report.categoryBytes.media, cls: "is-media" },
            { key: "sensitive", label: "Sensitive Notes", bytes: report.categoryBytes.sensitive, cls: "is-sensitive" },
        ];
        const denom = Math.max(1, report.totalBytes);
        for (const c of categories) {
            const pct = report.totalBytes > 0 ? Math.round((c.bytes / denom) * 100) : 0;
            const row = document.createElement("div");
            row.className = "storage-cat-row";

            const top = document.createElement("div");
            top.className = "storage-cat-top";
            const lbl = document.createElement("span");
            lbl.textContent = c.label;
            const val = document.createElement("span");
            val.className = "storage-cat-val";
            val.textContent = `${formatBytes(c.bytes)} (${pct}%)`;
            top.append(lbl, val);

            const track = document.createElement("div");
            track.className = "storage-bar-track";
            const fill = document.createElement("div");
            fill.className = `storage-bar-fill ${c.cls}`;
            fill.style.width = `${pct}%`;
            track.appendChild(fill);

            row.append(top, track);
            catEl.appendChild(row);
        }

        // Compressible embedded images section
        compSection.textContent = "";
        const compTitle = document.createElement("h3");
        compTitle.className = "storage-section-title";
        compTitle.textContent = "Oversized Embedded Images (>= 300 KB)";
        compSection.appendChild(compTitle);

        if (report.compressibleEntries.length === 0) {
            const none = document.createElement("p");
            none.className = "muted small";
            none.textContent = "No oversized embedded images detected in normal rich-text notes.";
            compSection.appendChild(none);
        } else {
            const compHint = document.createElement("p");
            compHint.className = "muted small";
            compHint.textContent = "Compresses oversized embedded photos in place (max 1600px, 80% quality). Google Drive keeps Previous Versions for 30 days.";
            compSection.appendChild(compHint);

            const compList = document.createElement("div");
            compList.id = "storage-compressible-list";
            compList.className = "storage-list";

            for (const item of report.compressibleEntries) {
                const row = document.createElement("div");
                row.className = "storage-row storage-compress-row";
                row.dataset.noteId = item.id;

                const info = document.createElement("div");
                info.className = "storage-row-info";
                const nameEl = document.createElement("div");
                nameEl.className = "storage-row-name";
                nameEl.textContent = state.shoulderSurfing ? "\u2022\u2022\u2022\u2022\u2022\u2022" : item.name;
                const detailEl = document.createElement("div");
                detailEl.className = "muted small";
                detailEl.textContent = `${item.oversizedImageCount} image${item.oversizedImageCount === 1 ? "" : "s"} (~${formatBytes(item.estimatedEmbeddedBytes)})`;
                info.append(nameEl, detailEl);

                const btn = document.createElement("button");
                btn.type = "button";
                btn.className = "btn btn-filled btn-sm btn-compress-note";
                btn.textContent = "Compress Images";
                if (state.mode === "offline") {
                    btn.disabled = true;
                    btn.title = "Connect & Sync Google to compress embedded images";
                }
                btn.addEventListener("click", async () => {
                    if (compressing || state.mode === "offline") return;
                    compressing = true;
                    btn.disabled = true;
                    btn.textContent = "Compressing...";
                    compressResultEl.hidden = true;
                    try {
                        const targetEntry = activeEntries.find((e) => e.id === item.id);
                        if (!targetEntry || isMarkedSensitive(targetEntry.meta)) {
                            throw new Error("Only normal rich-text notes can be compressed.");
                        }
                        let html = state.ramNoteTexts && state.ramNoteTexts.get(item.id);
                        if (typeof html !== "string") {
                            const cipher = await downloadText(item.id);
                            const stored = decryptData(cipher, filePassword());
                            if (isSensitiveContent(stored)) throw new Error("Locked sensitive note skipped.");
                            html = (targetEntry.meta && targetEntry.meta.FileType)
                                ? stored
                                : parseNote(stored).content;
                        }
                        const res = await withStatus("Compressing images...", () =>
                            compressOversizedImagesInHtml(html, (dataUrl) =>
                                compressDataUrlWithCanvas(dataUrl, { maxEdge: 1600, quality: 0.8 })
                            )
                        );
                        if (res.imagesCompressed === 0 || res.savedBytes <= 0) {
                            compressResultEl.textContent = `Images in "${state.shoulderSurfing ? "note" : item.name}" are already optimally sized.`;
                            compressResultEl.hidden = false;
                            return;
                        }

                        const nextMeta = {
                            ...(targetEntry.meta || {
                                DateTimeCreated: nowStamp(),
                                CreationMethod: "new",
                                FileType: "richtext",
                            }),
                            FileType: "richtext",
                            DateTimeModified: nowStamp(),
                        };
                        const cipher = await withStatus("Saving compressed note...", async () => {
                            const enc = encryptVerified(res.html, filePassword());
                            await updateTextFile(item.id, enc, nextMeta);
                            await writeThroughUpsert(item.id, targetEntry.name, nextMeta, enc);
                            return enc;
                        });
                        const newCipherBytes = utf8Encoder.encode(cipher).byteLength;

                        targetEntry.meta = nextMeta;
                        targetEntry.size = newCipherBytes;
                        if (state.ramNoteTexts) state.ramNoteTexts.set(item.id, res.html);
                        const mainEntry = entries.find((e) => e.id === item.id);
                        if (mainEntry) {
                            mainEntry.meta = nextMeta;
                            mainEntry.size = newCipherBytes;
                        }
                        if (Array.isArray(state.entries)) {
                            const stateEntry = state.entries.find((e) => e && e.id === item.id);
                            if (stateEntry) {
                                stateEntry.meta = nextMeta;
                                stateEntry.size = newCipherBytes;
                            }
                        }
                        // If this note is currently open in #editor, refresh it cleanly!
                        if (current && current.id === item.id && !current.sensitive) {
                            current.meta = nextMeta;
                            current.approxBytes = newCipherBytes;
                            const editor = document.getElementById("editor");
                            if (editor) {
                                editor.innerHTML = res.html;
                                decorateEmbeds(editor);
                            }
                            savedContentHtml = res.html;
                            await snapshotContentHash();
                            dirty = false;
                            disarmUnsavedGuards();
                        }

                        const pctSaved = Math.round((res.savedBytes / Math.max(1, res.beforeBytes)) * 100);
                        compressResultEl.textContent =
                            `Compressed ${res.imagesCompressed} image${res.imagesCompressed === 1 ? "" : "s"} in "${state.shoulderSurfing ? "note" : item.name}": ` +
                            `${formatBytes(res.beforeBytes)} \u2192 ${formatBytes(res.afterBytes)} (saved ${formatBytes(res.savedBytes)}, ${pctSaved}%).`;
                        compressResultEl.hidden = false;
                        renderReport();
                    } catch (err) {
                        console.error("Image compression failed", err);
                        compressResultEl.textContent = "Could not compress embedded images right now. Please try again.";
                        compressResultEl.hidden = false;
                    } finally {
                        compressing = false;
                        if (btn.isConnected) {
                            btn.disabled = state.mode === "offline";
                            btn.textContent = "Compress Images";
                        }
                    }
                });

                row.append(info, btn);
                compList.appendChild(row);
            }
            compSection.appendChild(compList);
        }

        // Top largest notes section
        largestSection.textContent = "";
        const lgTitle = document.createElement("h3");
        lgTitle.className = "storage-section-title";
        lgTitle.textContent = "Largest Notes";
        largestSection.appendChild(lgTitle);

        const lgList = document.createElement("div");
        lgList.id = "storage-largest-list";
        lgList.className = "storage-list";

        const topItems = report.largestNotes.slice(0, 15);
        if (topItems.length === 0) {
            const empty = document.createElement("p");
            empty.className = "muted small";
            empty.textContent = "No notes in vault yet.";
            lgList.appendChild(empty);
        } else {
            for (const item of topItems) {
                const row = document.createElement("div");
                row.className = "storage-row";
                row.dataset.noteId = item.id;

                const left = document.createElement("div");
                left.className = "storage-row-info";
                const nm = document.createElement("span");
                nm.className = "storage-row-name";
                nm.textContent = (state.shoulderSurfing ? "\u2022\u2022\u2022\u2022\u2022\u2022" : item.name)
                    + (item.isSensitive ? " \u{1F512}" : "");
                const catBadge = document.createElement("span");
                catBadge.className = "storage-cat-badge";
                catBadge.textContent = item.category === "sensitive"
                    ? "Sensitive"
                    : item.category === "media"
                        ? "Media"
                        : "Note";
                left.append(nm, catBadge);

                const sz = document.createElement("span");
                sz.className = "storage-row-size";
                sz.textContent = formatBytes(item.bytes);

                row.append(left, sz);
                lgList.appendChild(row);
            }
        }
        largestSection.appendChild(lgList);
    };

    renderReport();

    await buildModal({
        title: "Vault Storage & Media Compressor",
        body,
        buttons: [{ label: "Close", value: null, variant: "btn-tonal", isCancel: true }],
    });
}

// --- #22 Multi-Note Encrypted Emergency Family Binder Modal ------------------
export async function openEmergencyBinderModal() {
    let activeEntries = [];
    try {
        activeEntries = await withStatus("Preparing notes for Emergency Binder...", async () => {
            const list = await resolveVaultEntriesForTools({ fetchDriveSizes: false });
            await warmNormalRamNotesOnDemand({ targetEntries: list, allowRemote: state.mode === "online" });
            return list;
        });
    } catch (err) {
        console.error("Emergency binder preparation failed", err);
        await showAlert("Could not load notes for Emergency Binder. Please try again.", "Emergency Family Binder");
        return;
    }
    if (!filePassword()) return;

    const allEligible = collectEligibleBinderNotes({
        entries: activeEntries,
        settingsJson: state.settingsJson,
        ramNoteTexts: state.ramNoteTexts,
    });
    const skippedSensitiveCount = activeEntries.filter((e) => isMarkedSensitive(e.meta)).length;

    const body = document.createElement("div");
    body.id = "emergency-binder-modal";
    body.className = "emergency-binder-modal";

    const warn = document.createElement("div");
    warn.className = "modal-warning";
    warn.textContent =
        "Security Notice: Choose a dedicated Emergency Passphrase (NEVER use your Master Password). " +
        `Locked Sensitive Notes${skippedSensitiveCount > 0 ? ` (${skippedSensitiveCount} in vault)` : ""} and binary file uploads are strictly excluded.`;
    body.appendChild(warn);

    // Tag filter pills
    const tagSet = new Set();
    for (const n of allEligible) {
        for (const t of n.tags) tagSet.add(t);
    }
    const allTags = Array.from(tagSet).sort((a, b) => a.localeCompare(b, undefined, { sensitivity: "base" }));
    let activeTag = null;
    const selectedIds = new Set(allEligible.map((n) => n.id));

    const tagBar = document.createElement("div");
    tagBar.id = "binder-tag-filters";
    tagBar.className = "binder-tag-filters";
    if (allTags.length === 0) tagBar.hidden = true;
    body.appendChild(tagBar);

    const toolbar = document.createElement("div");
    toolbar.className = "binder-select-toolbar";
    const countSpan = document.createElement("span");
    countSpan.id = "binder-selected-count";
    countSpan.className = "muted small";
    const btnRow = document.createElement("div");
    btnRow.className = "binder-select-actions";
    const selectAllBtn = document.createElement("button");
    selectAllBtn.id = "btn-binder-select-all";
    selectAllBtn.type = "button";
    selectAllBtn.className = "btn btn-tonal btn-sm";
    selectAllBtn.textContent = "Select All";
    const clearAllBtn = document.createElement("button");
    clearAllBtn.id = "btn-binder-clear-all";
    clearAllBtn.type = "button";
    clearAllBtn.className = "btn btn-tonal btn-sm";
    clearAllBtn.textContent = "Clear";
    btnRow.append(selectAllBtn, clearAllBtn);
    toolbar.append(countSpan, btnRow);
    body.appendChild(toolbar);

    const listEl = document.createElement("div");
    listEl.id = "binder-note-list";
    listEl.className = "binder-note-checkbox-list";
    body.appendChild(listEl);

    const fields = document.createElement("div");
    fields.className = "binder-fields";

    const titleLabel = document.createElement("label");
    titleLabel.className = "field-label small";
    titleLabel.htmlFor = "binder-title-input";
    titleLabel.textContent = "Binder Title";
    const titleInput = document.createElement("input");
    titleInput.id = "binder-title-input";
    titleInput.type = "text";
    titleInput.className = "text-input";
    titleInput.value = "Family Emergency Binder";
    titleInput.autocomplete = "off";

    const passLabel = document.createElement("label");
    passLabel.className = "field-label small";
    passLabel.htmlFor = "binder-pass-input";
    passLabel.textContent = "Emergency Passphrase (min 8 characters)";
    const passInput = document.createElement("input");
    passInput.id = "binder-pass-input";
    passInput.type = "password";
    passInput.className = "text-input";
    passInput.placeholder = "Enter emergency passphrase";
    passInput.autocomplete = "new-password";
    passInput.spellcheck = false;

    const confirmLabel = document.createElement("label");
    confirmLabel.className = "field-label small";
    confirmLabel.htmlFor = "binder-pass-confirm";
    confirmLabel.textContent = "Confirm Emergency Passphrase";
    const confirmInput = document.createElement("input");
    confirmInput.id = "binder-pass-confirm";
    confirmInput.type = "password";
    confirmInput.className = "text-input";
    confirmInput.placeholder = "Re-enter emergency passphrase";
    confirmInput.autocomplete = "new-password";
    confirmInput.spellcheck = false;

    const errEl = document.createElement("div");
    errEl.id = "binder-error";
    errEl.className = "inline-error";
    errEl.setAttribute("role", "alert");

    fields.append(titleLabel, titleInput, passLabel, passInput, confirmLabel, confirmInput, errEl);
    body.appendChild(fields);

    const getVisibleEntries = () => {
        if (!activeTag) return allEligible;
        const needle = activeTag.toLowerCase();
        return allEligible.filter((n) => n.tags.some((t) => t.toLowerCase() === needle));
    };

    const updateCount = () => {
        countSpan.textContent = `${selectedIds.size} of ${allEligible.length} normal note${allEligible.length === 1 ? "" : "s"} selected`;
    };

    const renderTags = () => {
        if (allTags.length === 0) return;
        tagBar.textContent = "";
        const makePill = (label, tagVal) => {
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "sidebar-tag-pill" + (activeTag === tagVal ? " is-active" : "");
            btn.dataset.binderTag = tagVal || "";
            btn.textContent = label;
            btn.addEventListener("click", () => {
                activeTag = tagVal;
                renderTags();
                renderNoteCheckboxes();
            });
            return btn;
        };
        tagBar.appendChild(makePill("All Tags", null));
        for (const t of allTags) {
            tagBar.appendChild(makePill(t, t));
        }
    };

    const renderNoteCheckboxes = () => {
        const visible = getVisibleEntries();
        listEl.textContent = "";
        if (allEligible.length === 0) {
            const empty = document.createElement("div");
            empty.className = "muted small";
            empty.textContent = "No eligible normal rich-text notes available.";
            listEl.appendChild(empty);
            updateCount();
            return;
        }
        for (const note of visible) {
            const row = document.createElement("label");
            row.className = "checkbox-row binder-note-row";

            const cb = document.createElement("input");
            cb.type = "checkbox";
            cb.className = "binder-note-cb";
            cb.value = note.id;
            cb.dataset.noteId = note.id;
            cb.checked = selectedIds.has(note.id);
            cb.addEventListener("change", () => {
                if (cb.checked) selectedIds.add(note.id);
                else selectedIds.delete(note.id);
                updateCount();
            });

            const nameSpan = document.createElement("span");
            nameSpan.className = "binder-note-label";
            nameSpan.textContent = state.shoulderSurfing ? "\u2022\u2022\u2022\u2022\u2022\u2022" : note.name;

            row.append(cb, nameSpan);
            if (note.tags.length > 0 && !state.shoulderSurfing) {
                const tBadge = document.createElement("span");
                tBadge.className = "search-tag-badge";
                tBadge.textContent = note.tags.join(", ");
                row.appendChild(tBadge);
            }
            listEl.appendChild(row);
        }
        updateCount();
    };

    selectAllBtn.addEventListener("click", () => {
        for (const n of getVisibleEntries()) selectedIds.add(n.id);
        renderNoteCheckboxes();
    });
    clearAllBtn.addEventListener("click", () => {
        for (const n of getVisibleEntries()) selectedIds.delete(n.id);
        renderNoteCheckboxes();
    });

    renderTags();
    renderNoteCheckboxes();

    const onExportClick = async () => {
        errEl.textContent = "";
        const chosen = allEligible.filter((n) => selectedIds.has(n.id));
        if (chosen.length === 0) {
            errEl.textContent = "Select at least one normal note to include.";
            return undefined;
        }
        const binderTitle = titleInput.value.trim() || "Family Emergency Binder";
        const pass = passInput.value;
        const confirm = confirmInput.value;
        const passCheck = validateDeadDropPassphrase(pass);
        if (!passCheck.ok) {
            errEl.textContent = passCheck.reason;
            passInput.focus();
            return undefined;
        }
        if (pass !== confirm) {
            errEl.textContent = "Passphrases do not match.";
            confirmInput.focus();
            return undefined;
        }

        try {
            const { filename, html } = await withStatus("Encrypting Emergency Binder...", () =>
                createEmergencyBinderFile({
                    title: binderTitle,
                    notes: chosen,
                    passphrase: pass,
                })
            );
            passInput.value = "";
            confirmInput.value = "";
            downloadBlob(filename, new Blob([html], { type: "text/html;charset=utf-8" }));
            await flashStatus(`Downloaded ${filename}`, 1500);
            return true;
        } catch (err) {
            console.error("Emergency Binder export failed", err);
            errEl.textContent = err && err.message ? err.message : "Could not generate Emergency Binder.";
            return undefined;
        }
    };

    try {
        await buildModal({
            title: "Emergency Family Binder (.html)",
            body,
            buttons: [
                { label: "Cancel", value: null, variant: "btn-tonal", isCancel: true },
                {
                    label: "Download Binder (.html)",
                    variant: "btn-filled",
                    primary: true,
                    onClick: onExportClick,
                },
            ],
        });
    } finally {
        passInput.value = "";
        confirmInput.value = "";
    }
}

// ============================================================================
// Phase 6 Wave B:
//   #6  Companion Bridge Save New Login / Update Password
//   #8  Side-by-Side Split View (PC >= 1024px)
//   #19 PC Drag-and-Drop Multi-File Upload & Drop-Into-Editor
//   #9  Local Encrypted Folder Backup Reminder Pill
// ============================================================================

function escapeWaveBHtml(str) {
    return String(str ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function buildSavedLoginNoteHtml({ url, username, password }) {
    const safeUrl = escapeWaveBHtml(url || "");
    const safeUser = escapeWaveBHtml(username || "");
    const safePass = escapeWaveBHtml(password || "");
    return [
        "<h3>Login / Account</h3>",
        `<div><strong>Website:</strong> ${safeUrl}</div>`,
        `<div><strong>Username:</strong> ${safeUser}</div>`,
        `<div><strong>Password:</strong> <span class="secret-mask">${safePass}</span></div>`,
        "<div><strong>Notes:</strong> </div>",
    ].join("\n");
}

function dedupeNoteTitle(baseName, existingNamesLower) {
    const clean = stripExtension(String(baseName || "").trim()).slice(0, 120) || "Saved Login";
    if (!existingNamesLower.has(clean.toLowerCase())) return clean;
    let i = 2;
    while (existingNamesLower.has(`${clean} (${i})`.toLowerCase())) i++;
    return `${clean} (${i})`;
}

/**
 * Handles `ENOTESMGR_SAVE_OR_UPDATE_LOGIN` from the Chrome Companion Extension bridge (#6).
 * Strictly operates only when online & unlocked; never touches locked Sensitive Notes.
 */
export async function saveOrUpdateLoginFromBridge(payload) {
    const fp = filePassword();
    if (!fp || state.mode !== "online" || !state.folders || !state.folders.entries) {
        return { ok: false, error: state.mode === "offline" ? "offline_readonly" : "vault_locked" };
    }

    const cleanHost = extractHostname(payload?.hostname || "");
    if (!cleanHost) return { ok: false, error: "invalid_hostname" };

    const password = typeof payload?.password === "string" ? payload.password : "";
    if (!password) return { ok: false, error: "invalid_password" };

    const username = typeof payload?.username === "string" ? payload.username.trim() : "";
    const mode = payload?.mode === "update" ? "update" : "save";
    const targetNoteId = typeof payload?.targetNoteId === "string" ? payload.targetNoteId.trim() : "";
    const cleanUrl =
        typeof payload?.url === "string" && /^https?:\/\//i.test(payload.url.trim())
            ? payload.url.trim().slice(0, 300)
            : `https://${cleanHost}`;

    let workingList = entries.length > 0 ? entries : (Array.isArray(state.entries) ? state.entries : []);
    if (workingList.length === 0) {
        try {
            const files = await listChildren(state.folders.entries);
            workingList = files.map((f) => ({ id: f.id, name: f.name, meta: f.appProperties || null }));
            if (document.getElementById("file-select")) {
                entries = workingList.slice();
            }
            state.entries = workingList.slice();
        } catch (_) {
            return { ok: false, error: "drive_list_failed" };
        }
    }

    const trashedObj =
        state.settingsJson &&
        state.settingsJson.trashed_notes &&
        typeof state.settingsJson.trashed_notes === "object"
            ? state.settingsJson.trashed_notes
            : null;
    const activeList = workingList.filter(
        (e) => e && e.id && !(trashedObj && Object.prototype.hasOwnProperty.call(trashedObj, e.id))
    );

    if (mode === "update") {
        let targetEntry = targetNoteId ? activeList.find((e) => e.id === targetNoteId) || null : null;

        // Load content helper for normal notes only
        const loadNormalHtml = async (entry) => {
            const meta = entry.meta || entry.appProperties || null;
            if (isMarkedSensitive(meta) || isMediaType(meta)) return null;
            let html = state.ramNoteTexts && state.ramNoteTexts.has(entry.id)
                ? state.ramNoteTexts.get(entry.id)
                : null;
            if (typeof html !== "string") {
                const cipher = await downloadText(entry.id);
                const plain = decryptData(cipher, fp);
                if (isSensitiveContent(plain)) return null;
                html = meta && meta.FileType ? plain : stripLegacyMetaHeader(plain);
            }
            if (isSensitiveContent(html) || html.trimStart().startsWith("data:")) return null;
            return html;
        };

        let existingHtml = null;
        if (targetEntry) {
            existingHtml = await loadNormalHtml(targetEntry);
            if (existingHtml === null) {
                return { ok: false, error: "sensitive_note_locked" };
            }
        } else {
            // Find matching normal note by domain
            for (const candidate of activeList) {
                const html = await loadNormalHtml(candidate).catch(() => null);
                if (typeof html !== "string") continue;
                const parsed = extractAllLoginsFromHtml(html, candidate.name || "");
                const hit = parsed.logins.find(
                    (l) =>
                        (l.domain && matchDomainToLogin(cleanHost, l.domain)) ||
                        (l.website && matchDomainToLogin(cleanHost, l.website))
                );
                if (hit) {
                    targetEntry = candidate;
                    existingHtml = html;
                    break;
                }
            }
        }

        if (!targetEntry || typeof existingHtml !== "string") {
            return { ok: false, error: "note_not_found" };
        }

        // Determine matching occurrence index if multi-login note
        let targetOccurrence = null;
        const parsedLogins = extractAllLoginsFromHtml(existingHtml, targetEntry.name || "");
        if (parsedLogins.logins.length > 1) {
            const byDomainAndUser = parsedLogins.logins.findIndex(
                (l) =>
                    ((l.domain && matchDomainToLogin(cleanHost, l.domain)) ||
                        (l.website && matchDomainToLogin(cleanHost, l.website))) &&
                    (!username || (l.username || "").trim().toLowerCase() === username.toLowerCase())
            );
            if (byDomainAndUser >= 0) targetOccurrence = byDomainAndUser;
        }

        const rotated = rotatePasswordInHtml(existingHtml, password, {
            ...(targetOccurrence !== null ? { targetOccurrence } : {}),
        });
        const updatedHtml = rotated.updated
            ? rotated.html
            : `${existingHtml}\n<div><strong>Password:</strong> <span class="secret-mask">${escapeWaveBHtml(password)}</span></div>`;

        const stamp = nowStamp();
        const prevMeta = targetEntry.meta || targetEntry.appProperties || {};
        const nextMeta = {
            DateTimeCreated: prevMeta.DateTimeCreated || stamp,
            DateTimeModified: stamp,
            CreationMethod: prevMeta.CreationMethod || "new",
            FileType: "richtext",
        };

        const cipher = encryptData(updatedHtml, fp);
        await updateTextFile(targetEntry.id, cipher, nextMeta);
        await writeThroughUpsert(targetEntry.id, targetEntry.name, nextMeta, cipher);

        targetEntry.meta = nextMeta;
        notePlainTextCache.set(targetEntry.id, htmlToPlainText(updatedHtml));
        if (state.ramNoteTexts) state.ramNoteTexts.set(targetEntry.id, updatedHtml);

        if (current && current.id === targetEntry.id && !isMediaType(current.meta)) {
            current.meta = nextMeta;
            if (!editMode) {
                const editor = document.getElementById("editor");
                if (editor) {
                    editor.innerHTML = updatedHtml;
                    decorateEmbeds(editor);
                }
                savedContentHtml = updatedHtml;
                await snapshotContentHash();
            }
        }
        if (document.getElementById("file-select")) {
            sortEntries();
            rebuildSelect(current ? current.name : shownSelection);
        }
        return {
            ok: true,
            mode: "update",
            noteId: targetEntry.id,
            noteName: targetEntry.name,
        };
    }

    // mode === "save": create new structured Login note
    const usedNamesLower = new Set(activeList.map((e) => (e.name || "").toLowerCase()));
    const tag = deriveAliasTagFromSite(cleanHost);
    const defaultLabel = tag
        ? `${tag.charAt(0).toUpperCase()}${tag.slice(1)} Login`
        : `${cleanHost} Login`;
    const rawTitle = typeof payload?.title === "string" && payload.title.trim()
        ? payload.title.trim().replace(/[<>:"/\\|?*]+/g, " ").replace(/\s+/g, " ").slice(0, 64)
        : defaultLabel;
    const noteName = dedupeNoteTitle(rawTitle || defaultLabel, usedNamesLower);
    const html = buildSavedLoginNoteHtml({ url: cleanUrl, username, password });

    const stamp = nowStamp();
    const meta = {
        DateTimeCreated: stamp,
        DateTimeModified: stamp,
        CreationMethod: "new",
        FileType: "richtext",
    };

    const cipher = encryptData(html, fp);
    const created = await createTextFile(noteName, cipher, state.folders.entries, meta);
    await writeThroughUpsert(created.id, noteName, meta, cipher);

    const newEntry = { id: created.id, name: noteName, meta };
    if (document.getElementById("file-select")) {
        entries.push(newEntry);
        state.entries = entries.slice();
    } else if (Array.isArray(state.entries)) {
        state.entries.push(newEntry);
    } else {
        state.entries = [newEntry];
    }
    notePlainTextCache.set(created.id, htmlToPlainText(html));
    if (state.ramNoteTexts) state.ramNoteTexts.set(created.id, html);

    if (document.getElementById("file-select")) {
        sortEntries();
        rebuildSelect(current ? current.name : shownSelection);
        if (!current) renderHomeDashboard();
        if (splitPaneOpen) populateSplitPaneSelect();
    }

    return {
        ok: true,
        mode: "save",
        noteId: created.id,
        noteName,
    };
}

// --- #8 Side-by-Side Split View (PC >= 1024px) -------------------------------
function isDesktopSplitSupported() {
    return typeof window !== "undefined" && window.innerWidth >= 1024 && !isMobile();
}

function updateSplitViewButtonVisibility() {
    const btn = document.getElementById("btn-split-view");
    if (!btn) return;
    const canShow = Boolean(
        isDesktopSplitSupported() &&
        current &&
        !isMediaType(current.meta) &&
        !(state.mode === "offline" && current.cached === false)
    );
    btn.hidden = !canShow;
    btn.setAttribute("aria-pressed", String(Boolean(splitPaneOpen && canShow)));
    btn.classList.toggle("is-active", Boolean(splitPaneOpen && canShow));
    if (!canShow && splitPaneOpen && !current) {
        closeSplitPane();
    }
}

function getSplitPaneEligibleEntries() {
    const out = [];
    for (const e of entries) {
        if (!e || !e.id) continue;
        const meta = e.meta || e.appProperties || null;
        if (isMediaType(meta)) continue;
        if (state.mode === "offline" && e.cached === false) continue;
        // Strictly exclude locked Sensitive Notes; allow ONLY normal notes + currently unlocked Sensitive Note.
        if (isMarkedSensitive(meta)) {
            if (current && current.id === e.id && current.sensitive && current.notePassword) {
                out.push(e);
            }
            continue;
        }
        out.push(e);
    }
    return out;
}

function populateSplitPaneSelect() {
    const sel = document.getElementById("split-pane-select");
    if (!sel) return;
    const eligible = getSplitPaneEligibleEntries();
    const masked = Boolean(state.shoulderSurfing);
    sel.textContent = "";

    const placeholder = document.createElement("option");
    placeholder.value = "";
    placeholder.textContent = eligible.length ? "Select a reference note..." : "No eligible notes";
    sel.appendChild(placeholder);

    let hasSelected = false;
    for (const e of eligible) {
        const opt = document.createElement("option");
        opt.value = e.id;
        opt.textContent = masked ? "\u2022\u2022\u2022\u2022\u2022\u2022" : e.name;
        if (splitPaneNoteId && e.id === splitPaneNoteId) hasSelected = true;
        sel.appendChild(opt);
    }
    sel.value = hasSelected ? splitPaneNoteId : "";
}

function renderSplitPaneChromeForPrivacy() {
    populateSplitPaneSelect();
    const body = document.getElementById("split-pane-body");
    if (!body) return;
    if (state.shoulderSurfing) {
        body.querySelectorAll(".secret-mask").forEach((el) => el.classList.remove("is-revealed"));
    }
}

async function loadSplitPaneNote(noteId) {
    const gen = ++splitPaneLoadGen;
    const body = document.getElementById("split-pane-body");
    if (!body) return;

    if (!noteId) {
        splitPaneNoteId = null;
        body.textContent = "";
        const empty = document.createElement("div");
        empty.className = "split-pane-empty";
        empty.textContent = "Choose a note above to view side-by-side.";
        body.appendChild(empty);
        return;
    }

    const entry = getSplitPaneEligibleEntries().find((e) => e.id === noteId);
    if (!entry) {
        splitPaneNoteId = null;
        body.textContent = "";
        const denied = document.createElement("div");
        denied.className = "split-pane-empty";
        denied.textContent = "Locked sensitive notes cannot be shown in Split View.";
        body.appendChild(denied);
        return;
    }

    splitPaneNoteId = entry.id;
    const sel = document.getElementById("split-pane-select");
    if (sel && sel.value !== entry.id) sel.value = entry.id;

    body.textContent = "Loading...";

    try {
        let html = "";
        if (current && current.id === entry.id && !isMediaType(current.meta)) {
            html = readEditorContent();
        } else if (state.ramNoteTexts && state.ramNoteTexts.has(entry.id)) {
            html = state.ramNoteTexts.get(entry.id);
        } else {
            const fp = filePassword();
            if (!fp) return;
            let cipher = null;
            if (state.mode === "offline" && entry.localKey && isLocalVaultSupported()) {
                cipher = await readCachedEntryCipher(entry.localKey, state.activeAccountKey);
            } else if (state.mode === "online") {
                cipher = await downloadText(entry.id);
            }
            if (gen !== splitPaneLoadGen || !splitPaneOpen) return;
            if (typeof cipher !== "string") throw new Error("Unable to load note");
            const stored = decryptData(cipher, fp);
            if (isSensitiveContent(stored)) {
                body.textContent = "";
                const denied = document.createElement("div");
                denied.className = "split-pane-empty";
                denied.textContent = "Locked sensitive notes cannot be shown in Split View.";
                body.appendChild(denied);
                return;
            }
            const meta = entry.meta || entry.appProperties || null;
            html = meta && meta.FileType ? stored : stripLegacyMetaHeader(stored);
            if (state.ramNoteTexts) state.ramNoteTexts.set(entry.id, html);
        }

        if (gen !== splitPaneLoadGen || !splitPaneOpen) return;
        if (isSensitiveContent(html) || html.trimStart().startsWith("data:")) {
            body.textContent = "";
            return;
        }

        const cleanHtml = sanitizeHtml(html);
        body.innerHTML = cleanHtml;
        body.querySelectorAll(".secret-mask").forEach((span) => {
            span.tabIndex = 0;
            span.addEventListener("click", () => {
                if (state.shoulderSurfing) return;
                span.classList.toggle("is-revealed");
            });
        });
        body.querySelectorAll('input[type="checkbox"]').forEach((cb) => {
            cb.disabled = true;
        });
        if (state.shoulderSurfing) {
            body.querySelectorAll(".secret-mask").forEach((el) => el.classList.remove("is-revealed"));
        }
    } catch (_) {
        if (gen !== splitPaneLoadGen) return;
        body.textContent = "";
        const errEl = document.createElement("div");
        errEl.className = "split-pane-empty";
        errEl.textContent = "Could not load this reference note.";
        body.appendChild(errEl);
    }
}

function onToggleSplitView() {
    if (!isDesktopSplitSupported() || !current) return;
    if (splitPaneOpen) {
        closeSplitPane();
        return;
    }
    splitPaneOpen = true;
    const pane = document.getElementById("split-pane");
    const noteArea = document.querySelector(".note-area");
    if (pane) pane.hidden = false;
    if (noteArea) noteArea.classList.add("is-split-open");
    populateSplitPaneSelect();
    updateSplitViewButtonVisibility();

    const eligible = getSplitPaneEligibleEntries();
    const defaultTarget =
        eligible.find((e) => !current || e.id !== current.id) || eligible[0] || null;
    void loadSplitPaneNote(defaultTarget ? defaultTarget.id : "");
}

function closeSplitPane() {
    splitPaneLoadGen++;
    splitPaneOpen = false;
    splitPaneNoteId = null;
    const pane = document.getElementById("split-pane");
    const body = document.getElementById("split-pane-body");
    const sel = document.getElementById("split-pane-select");
    const noteArea = document.querySelector(".note-area");
    const btn = document.getElementById("btn-split-view");
    if (body) body.textContent = "";
    if (sel) sel.textContent = "";
    if (pane) pane.hidden = true;
    if (noteArea) noteArea.classList.remove("is-split-open");
    if (btn) {
        btn.setAttribute("aria-pressed", "false");
        btn.classList.remove("is-active");
    }
}

// --- #19 PC Drag-and-Drop Multi-File Upload & Drop-Into-Editor ---------------
function hasDraggedFiles(dataTransfer) {
    if (!dataTransfer) return false;
    if (dataTransfer.types && typeof dataTransfer.types.includes === "function") {
        if (dataTransfer.types.includes("Files")) return true;
    }
    if (dataTransfer.types && typeof dataTransfer.types.contains === "function") {
        if (dataTransfer.types.contains("Files")) return true;
    }
    return Boolean(dataTransfer.files && dataTransfer.files.length > 0);
}

function isDroppedImageFile(file) {
    if (!file) return false;
    if (typeof file.type === "string" && file.type.toLowerCase().startsWith("image/")) {
        return !file.type.toLowerCase().includes("svg");
    }
    const name = typeof file.name === "string" ? file.name.toLowerCase() : "";
    return /\.(?:png|jpe?g|gif|webp|bmp)$/.test(name);
}

function dedupeUploadedFileName(rawName, usedNamesLower) {
    const base = String(rawName || "uploaded-file").trim().slice(0, 180) || "uploaded-file";
    if (!usedNamesLower.has(base.toLowerCase())) {
        usedNamesLower.add(base.toLowerCase());
        return base;
    }
    const dotIdx = base.lastIndexOf(".");
    const hasExt = dotIdx > 0 && dotIdx < base.length - 1;
    const stem = hasExt ? base.slice(0, dotIdx) : base;
    const ext = hasExt ? base.slice(dotIdx) : "";
    let i = 2;
    let candidate = `${stem} (${i})${ext}`;
    while (usedNamesLower.has(candidate.toLowerCase())) {
        i++;
        candidate = `${stem} (${i})${ext}`;
    }
    usedNamesLower.add(candidate.toLowerCase());
    return candidate;
}

function setDropzoneVisible(visible, { isEmbedMode = false } = {}) {
    const overlay = document.getElementById("dropzone-overlay");
    if (!overlay) return;
    if (!visible) {
        overlay.hidden = true;
        overlay.setAttribute("aria-hidden", "true");
        return;
    }
    const titleEl = document.getElementById("dropzone-title");
    const subEl = document.getElementById("dropzone-sub");
    if (titleEl) {
        titleEl.textContent = isEmbedMode
            ? "Drop image(s) to embed into this note"
            : "Drop files to upload to eNotesMgr";
    }
    if (subEl) {
        subEl.textContent = isEmbedMode
            ? (state.settingsJson?.strip_gallery_exif === true
                ? "Images will be EXIF-stripped & embedded inline"
                : "Images will be embedded inline at your cursor")
            : "Choose Normal or Sensitive encrypted upload on drop";
    }
    overlay.hidden = false;
    overlay.setAttribute("aria-hidden", "false");
}

function closeBatchUploadModal() {
    if (activeBatchUploadClose) {
        try { activeBatchUploadClose(); } catch (_) {}
        activeBatchUploadClose = null;
    }
}

function openBatchUploadModal(files) {
    closeBatchUploadModal();
    if (!Array.isArray(files) || files.length === 0) return;

    const dialog = document.createElement("dialog");
    dialog.id = "batch-upload-modal";
    dialog.className = "native-modal";

    const card = document.createElement("div");
    card.className = "native-modal-card";

    const title = document.createElement("h2");
    title.className = "modal-title";
    title.textContent =
        files.length === 1
            ? "Upload Dropped File"
            : `Upload ${files.length} Dropped Files`;
    card.appendChild(title);

    const listEl = document.createElement("div");
    listEl.className = "batch-upload-file-list";
    for (const f of files) {
        const row = document.createElement("div");
        row.className = "batch-upload-file-row";
        const nameEl = document.createElement("span");
        nameEl.className = "batch-upload-file-name";
        nameEl.textContent = f.name || "Untitled file";
        const sizeEl = document.createElement("span");
        sizeEl.className = "batch-upload-file-size";
        sizeEl.textContent = formatBytes(f.size || 0);
        row.append(nameEl, sizeEl);
        listEl.appendChild(row);
    }
    card.appendChild(listEl);

    const modeGroup = document.createElement("div");
    modeGroup.className = "batch-upload-mode-group";

    const normalLabel = document.createElement("label");
    normalLabel.className = "checkbox-row";
    const normalRadio = document.createElement("input");
    normalRadio.id = "batch-upload-mode-normal";
    normalRadio.type = "radio";
    normalRadio.name = "batch-upload-mode";
    normalRadio.value = "normal";
    normalRadio.checked = true;
    const normalSpan = document.createElement("span");
    normalSpan.textContent = "Upload as Normal Notes (encrypted with vault key)";
    normalLabel.append(normalRadio, normalSpan);

    const sensLabel = document.createElement("label");
    sensLabel.className = "checkbox-row";
    const sensRadio = document.createElement("input");
    sensRadio.id = "batch-upload-mode-sensitive";
    sensRadio.type = "radio";
    sensRadio.name = "batch-upload-mode";
    sensRadio.value = "sensitive";
    const sensSpan = document.createElement("span");
    sensSpan.textContent = "Upload as Sensitive Notes (extra shared note password)";
    sensLabel.append(sensRadio, sensSpan);

    modeGroup.append(normalLabel, sensLabel);
    card.appendChild(modeGroup);

    const pwWrap = document.createElement("div");
    pwWrap.id = "batch-upload-pw-wrap";
    pwWrap.className = "batch-upload-pw-wrap";
    pwWrap.hidden = true;

    const pwInput = document.createElement("input");
    pwInput.id = "batch-upload-pw";
    pwInput.type = "password";
    pwInput.className = "text-input";
    pwInput.placeholder = "Shared note password (min 8 characters)";
    pwInput.autocomplete = "new-password";

    const pwConfirm = document.createElement("input");
    pwConfirm.id = "batch-upload-pw-confirm";
    pwConfirm.type = "password";
    pwConfirm.className = "text-input";
    pwConfirm.placeholder = "Confirm note password";
    pwConfirm.autocomplete = "new-password";

    pwWrap.append(pwInput, pwConfirm);
    card.appendChild(pwWrap);

    const progressEl = document.createElement("div");
    progressEl.id = "batch-upload-progress";
    progressEl.className = "batch-upload-progress";
    progressEl.setAttribute("role", "status");
    progressEl.setAttribute("aria-live", "polite");
    progressEl.hidden = true;
    card.appendChild(progressEl);

    const errEl = document.createElement("p");
    errEl.id = "batch-upload-error";
    errEl.className = "error-msg inline-error";
    errEl.setAttribute("role", "alert");
    errEl.hidden = true;
    card.appendChild(errEl);

    const actions = document.createElement("div");
    actions.className = "modal-actions";

    const cancelBtn = document.createElement("button");
    cancelBtn.id = "btn-batch-upload-cancel";
    cancelBtn.type = "button";
    cancelBtn.className = "btn btn-tonal";
    cancelBtn.textContent = "Cancel";

    const confirmBtn = document.createElement("button");
    confirmBtn.id = "btn-batch-upload-confirm";
    confirmBtn.type = "button";
    confirmBtn.className = "btn btn-filled btn-primary";
    confirmBtn.textContent =
        files.length === 1 ? "Upload File" : `Upload ${files.length} Files`;

    actions.append(cancelBtn, confirmBtn);
    card.appendChild(actions);
    dialog.appendChild(card);

    let uploading = false;
    let closed = false;

    const cleanup = () => {
        if (closed) return;
        closed = true;
        pwInput.value = "";
        pwConfirm.value = "";
        if (activeBatchUploadClose === cleanup) activeBatchUploadClose = null;
        try {
            if (dialog.open && typeof dialog.close === "function") dialog.close();
        } catch (_) {}
        dialog.remove();
    };
    activeBatchUploadClose = cleanup;

    const syncMode = () => {
        pwWrap.hidden = !sensRadio.checked;
        errEl.hidden = true;
        errEl.textContent = "";
    };
    normalRadio.addEventListener("change", syncMode);
    sensRadio.addEventListener("change", syncMode);

    cancelBtn.addEventListener("click", () => {
        if (!uploading) cleanup();
    });
    dialog.addEventListener("cancel", (ev) => {
        ev.preventDefault();
        if (!uploading) cleanup();
    });

    confirmBtn.addEventListener("click", async () => {
        if (uploading || closed) return;
        errEl.hidden = true;
        errEl.textContent = "";

        const asSensitive = sensRadio.checked;
        const notePassword = asSensitive ? pwInput.value : "";
        if (asSensitive) {
            const ruleErr = validateNotePasswordRule(notePassword);
            if (ruleErr) {
                errEl.textContent = ruleErr;
                errEl.hidden = false;
                pwInput.focus();
                return;
            }
            if (notePassword !== pwConfirm.value) {
                errEl.textContent = "The two passwords don't match.";
                errEl.hidden = false;
                pwConfirm.focus();
                return;
            }
        }

        if (state.mode !== "online" || !filePassword() || !state.folders?.entries) {
            errEl.textContent = "Connect & Sync Google to upload files.";
            errEl.hidden = false;
            return;
        }

        uploading = true;
        confirmBtn.disabled = true;
        cancelBtn.disabled = true;
        normalRadio.disabled = true;
        sensRadio.disabled = true;
        pwInput.disabled = true;
        pwConfirm.disabled = true;

        const usedNamesLower = new Set(entries.map((e) => (e.name || "").toLowerCase()));
        let uploadedCount = 0;
        let lastCreated = null;

        try {
            for (let i = 0; i < files.length; i++) {
                const file = files[i];
                progressEl.hidden = false;
                progressEl.textContent = `Encrypting & uploading ${i + 1} of ${files.length}: ${file.name}...`;

                const fileType = await detectFileType(file);
                const finalName = dedupeUploadedFileName(file.name, usedNamesLower);
                const dataUrl = await readFileAsDataURL(file);
                const stamp = nowStamp();
                const meta = {
                    DateTimeCreated: stamp,
                    DateTimeModified: stamp,
                    CreationMethod: "upload",
                    FileType: fileType,
                    ...(asSensitive ? { Sensitive: "yes" } : {}),
                };
                const innerPayload = asSensitive
                    ? sealContent(dataUrl, { sensitive: true, notePassword })
                    : dataUrl;
                const cipher = encryptData(innerPayload, filePassword());
                const created = await createTextFile(finalName, cipher, state.folders.entries, meta);
                await writeThroughUpsert(created.id, finalName, meta, cipher);

                const newEntry = { id: created.id, name: finalName, meta };
                entries.push(newEntry);
                lastCreated = { entry: newEntry, dataUrl, notePassword: asSensitive ? notePassword : null };
                uploadedCount++;
            }

            state.entries = entries.slice();
            sortEntries();
            if (lastCreated && (!current || !(await hasUnsavedChanges()))) {
                current = {
                    id: lastCreated.entry.id,
                    name: lastCreated.entry.name,
                    meta: lastCreated.entry.meta,
                    sensitive: asSensitive,
                    notePassword: lastCreated.notePassword,
                    cached: true,
                    localKey: null,
                };
                state.currentNoteId = current.id;
                rebuildSelect(current.name);
                displayNote(current.meta, lastCreated.dataUrl);
                recordRecentNote(current.id);
                savedContentHash = null;
                savedContentHtml = null;
                dirty = false;
                disarmUnsavedGuards();
                setEditMode(false);
                updateButtons();
            } else {
                rebuildSelect(current ? current.name : shownSelection);
                if (!current) renderHomeDashboard();
            }

            cleanup();
            await flashStatus(
                `Uploaded ${uploadedCount} ${asSensitive ? "sensitive " : ""}file${uploadedCount === 1 ? "" : "s"}`,
                1600
            );
        } catch (err) {
            console.error("Batch drop upload failed", err);
            uploading = false;
            confirmBtn.disabled = false;
            cancelBtn.disabled = false;
            normalRadio.disabled = false;
            sensRadio.disabled = false;
            pwInput.disabled = false;
            pwConfirm.disabled = false;
            errEl.textContent = "Could not complete upload. Please retry.";
            errEl.hidden = false;
        }
    });

    document.body.appendChild(dialog);
    if (typeof dialog.showModal === "function") {
        dialog.showModal();
    } else {
        dialog.setAttribute("open", "");
    }
}

function detachWorkspaceDragAndDrop() {
    const mainPage = document.querySelector(".main-page");
    if (mainPage) {
        if (dndDragEnterHandler) mainPage.removeEventListener("dragenter", dndDragEnterHandler);
        if (dndDragOverHandler) mainPage.removeEventListener("dragover", dndDragOverHandler);
        if (dndDragLeaveHandler) mainPage.removeEventListener("dragleave", dndDragLeaveHandler);
        if (dndDropHandler) mainPage.removeEventListener("drop", dndDropHandler);
    }
    dndDragEnterHandler = null;
    dndDragOverHandler = null;
    dndDragLeaveHandler = null;
    dndDropHandler = null;
    dragEnterDepth = 0;
    setDropzoneVisible(false);
}

function attachWorkspaceDragAndDrop(container) {
    detachWorkspaceDragAndDrop();
    const mainPage = container && container.querySelector(".main-page");
    if (!mainPage) return;

    const isEditorTarget = (target) => {
        const editorWrap = document.getElementById("editor-wrap");
        return Boolean(
            current &&
            editMode &&
            !isMediaType(current.meta) &&
            editorWrap &&
            !editorWrap.hidden &&
            target &&
            (target === editorWrap || editorWrap.contains(target))
        );
    };

    dndDragEnterHandler = (e) => {
        if (!hasDraggedFiles(e.dataTransfer)) return;
        e.preventDefault();
        dragEnterDepth++;
        setDropzoneVisible(true, { isEmbedMode: isEditorTarget(e.target) });
    };

    dndDragOverHandler = (e) => {
        if (!hasDraggedFiles(e.dataTransfer)) return;
        e.preventDefault();
        if (e.dataTransfer) e.dataTransfer.dropEffect = "copy";
        setDropzoneVisible(true, { isEmbedMode: isEditorTarget(e.target) });
    };

    dndDragLeaveHandler = (e) => {
        if (!hasDraggedFiles(e.dataTransfer)) return;
        dragEnterDepth = Math.max(0, dragEnterDepth - 1);
        if (dragEnterDepth === 0) {
            setDropzoneVisible(false);
        }
    };

    dndDropHandler = async (e) => {
        if (!hasDraggedFiles(e.dataTransfer)) return;
        e.preventDefault();
        e.stopPropagation();
        dragEnterDepth = 0;
        setDropzoneVisible(false);

        const files = Array.from(e.dataTransfer.files || []).filter(Boolean);
        if (files.length === 0) return;

        // Drop image(s) onto an open rich-text editor in Edit Mode -> embed inline!
        if (isEditorTarget(e.target) && files.every(isDroppedImageFile)) {
            const editor = document.getElementById("editor");
            if (editor) editor.focus();
            let embedded = 0;
            for (const file of files) {
                if (!editMode) break;
                if (state.settingsJson && state.settingsJson.strip_gallery_exif === true) {
                    try {
                        const result = await withStatus("Stripping EXIF & optimizing...", () =>
                            stripAndCompressImage(file)
                        );
                        if (!editMode) break;
                        insertImageEmbed(result.dataUrl);
                        embedded++;
                        continue;
                    } catch (err) {
                        console.error("Dropped image EXIF strip failed; embedding original", err);
                    }
                }
                const dataUrl = await readFileAsDataURL(file);
                if (!editMode) break;
                insertImageEmbed(dataUrl);
                embedded++;
            }
            if (embedded > 0) {
                await flashStatus(`Embedded ${embedded} image${embedded === 1 ? "" : "s"}`, 1400);
            }
            return;
        }

        // Otherwise -> batch encrypted upload modal (online only)
        if (state.mode !== "online") {
            await showAlert("Connect & Sync Google to upload dropped files.", "Offline");
            return;
        }
        openBatchUploadModal(files);
    };

    mainPage.addEventListener("dragenter", dndDragEnterHandler);
    mainPage.addEventListener("dragover", dndDragOverHandler);
    mainPage.addEventListener("dragleave", dndDragLeaveHandler);
    mainPage.addEventListener("drop", dndDropHandler);
}

// --- #9 Local Encrypted Folder Backup Reminder Pill (PC) ---------------------
async function refreshLocalBackupReminderPill(myRenderGen) {
    const pill = document.getElementById("local-backup-reminder-pill");
    const textEl = document.getElementById("local-backup-reminder-text");
    if (!pill || !textEl) return;

    if (
        localBackupReminderDismissed ||
        isMobile() ||
        state.mode !== "online" ||
        !isFileSystemAccessSupported(window)
    ) {
        pill.hidden = true;
        return;
    }

    try {
        const cfg = await loadLocalBackupConfig();
        if (myRenderGen !== mainRenderGen || !pill.isConnected) return;
        const due =
            Boolean(cfg && cfg.handle) &&
            isLocalBackupReminderDue({
                intervalDays: cfg.intervalDays,
                lastBackupAt: cfg.lastBackupAt,
            });
        if (!due) {
            pill.hidden = true;
            return;
        }
        const folderLabel = cfg.folderName || "your local folder";
        textEl.textContent = cfg.lastBackupAt
            ? `Encrypted local backup to "${folderLabel}" is overdue.`
            : `Ready to save your first encrypted backup to "${folderLabel}".`;
        pill.hidden = false;
    } catch (_) {
        pill.hidden = true;
    }
}

async function onRunLocalBackupFromPill() {
    if (state.mode !== "online" || !filePassword() || !state.folders?.config) return;
    const pill = document.getElementById("local-backup-reminder-pill");
    const btn = document.getElementById("btn-local-backup-pill-now");
    if (btn) btn.disabled = true;
    try {
        const cfg = await loadLocalBackupConfig();
        if (!cfg || !cfg.handle) {
            if (pill) pill.hidden = true;
            return;
        }

        const { filename, entryCount } = await withStatus("Writing encrypted backup...", async () => {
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

            const payload = buildEncryptedBackupPayload({
                accountEmailHint: state.userEmail || "",
                configCipher,
                settingsCipher,
                entries: backupEntries,
                trash: backupTrash,
            });
            const fname = buildBackupFilename();
            await writeEncryptedBackupToFolder(cfg.handle, fname, payload);
            return { filename: fname, entryCount: backupEntries.length };
        });

        await saveLocalBackupConfig({ ...cfg, lastBackupAt: Date.now() });
        if (pill) pill.hidden = true;
        await flashStatus(`Saved ${filename} (${entryCount} notes)`, 1800);
    } catch (err) {
        console.error("Local backup from reminder pill failed", err);
        await showAlert(
            (err && err.message) || "Could not write encrypted backup to the selected folder.",
            "Local Folder Backup"
        );
    } finally {
        if (btn && btn.isConnected) btn.disabled = false;
    }
}
