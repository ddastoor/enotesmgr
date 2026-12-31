// In-memory application state. Nothing here is persisted across reloads — on
// logout everything is dropped and browser storage cleared.

export const state = {
    accessToken: null,
    userEmail: null,        // full email, e.g. abc@gmail.com
    username: null,         // local part, e.g. abc
    fullName: null,         // Google account display name, e.g. "Jane Doe"

    folders: {              // Drive folder ids, resolved after login
        manager: null,
        entries: null,
        config: null,
        recovery: null,
    },

    configJson: null,       // decrypted config: { file_password: "..." }
    settingsJson: null,     // decrypted settings: { session_timeout_seconds: N, app_theme: "Light"|"Dark" }

    // Used transiently to carry a freshly chosen master password between the
    // setup / reset flows and the new-user-login routine.
    pendingMasterPassword: null,

    // Session-scoped trusted-device, offline, and 2FA state.
    mode: "online",         // "online" | "offline"
    trustedDevice: false,
    lastSyncAt: null,
    totpVerified: false,
    recentNoteIds: [],

    // Wave 2 session-scoped state (cleared on logout via resetState).
    shoulderSurfing: false,
    trashFolderId: null,
    ramNoteTexts: new Map(),
    currentNoteId: null,

    // Wave 3 session-scoped state (cleared on logout via resetState).
    activeAccountKey: "primary",
    offlineOutboxEnabled: false,
    pendingOutboxCount: 0,

    // Wave 4 pending deep-link / shortcut / Web Share Target intent (RAM-only;
    // preserved across login/unlock until consumed by main.js or cleared on logout).
    pendingIntent: null,

    // Wave 5 session-scoped intrusion alerts (populated on legitimate unlock when
    // failed unlock events exist, cleared on dismiss or logout).
    intrusionAlerts: [],
    intrusionScopeKey: null,
};

export function filePassword() {
    return state.configJson && state.configJson.file_password;
}

export function consumePendingIntent() {
    const intent = state.pendingIntent;
    state.pendingIntent = null;
    return intent;
}

export function resetState() {
    state.accessToken = null;
    state.userEmail = null;
    state.username = null;
    state.fullName = null;
    state.folders = { manager: null, entries: null, config: null, recovery: null };
    state.configJson = null;
    state.settingsJson = null;
    state.pendingMasterPassword = null;
    state.mode = "online";
    state.trustedDevice = false;
    state.lastSyncAt = null;
    state.totpVerified = false;
    state.recentNoteIds = [];
    state.shoulderSurfing = false;
    state.trashFolderId = null;
    if (state.ramNoteTexts && typeof state.ramNoteTexts.clear === "function") {
        state.ramNoteTexts.clear();
    } else {
        state.ramNoteTexts = new Map();
    }
    state.currentNoteId = null;
    state.activeAccountKey = "primary";
    state.offlineOutboxEnabled = false;
    state.pendingOutboxCount = 0;
    state.pendingIntent = null;
    state.intrusionAlerts = [];
    state.intrusionScopeKey = null;
}

export const DEFAULT_SETTINGS = { session_timeout_seconds: 300, app_theme: "Light" };

export const CONFIG_FILE_NAME = "config.json";
export const SETTINGS_FILE_NAME = "settings.json";
export const ONE_RECOVERY_LEFT_MARKER = "one-or-no-recovery-files-left-dont-ask-marker-file";

export const DEFAULT_OFFLINE_TTL_DAYS = 30;
export const DEFAULT_OFFLINE_MAX_FILE_MB = 25;
export const MAX_FAILED_MASTER_ATTEMPTS = 5;
export const MAX_FAILED_TOTP_ATTEMPTS = 5;
export const DEFAULT_SENSITIVE_RELOCK_SECONDS = 30;
export const DEFAULT_TRASH_DAYS = 30;

export function resolveTrashDays(settingsJson) {
    if (settingsJson && settingsJson.trash_days === 0) return 0;
    return (settingsJson && typeof settingsJson.trash_days === "number" && Number.isFinite(settingsJson.trash_days) && settingsJson.trash_days > 0)
        ? settingsJson.trash_days
        : DEFAULT_TRASH_DAYS;
}
