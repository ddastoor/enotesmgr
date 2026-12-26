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
};

export function filePassword() {
    return state.configJson && state.configJson.file_password;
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
}

export const DEFAULT_SETTINGS = { session_timeout_seconds: 300, app_theme: "Light" };

export const CONFIG_FILE_NAME = "config.json";
export const SETTINGS_FILE_NAME = "settings.json";
export const ONE_RECOVERY_LEFT_MARKER = "one-or-no-recovery-files-left-dont-ask-marker-file";

export const DEFAULT_OFFLINE_TTL_DAYS = 30;
export const DEFAULT_OFFLINE_MAX_FILE_MB = 25;
export const MAX_FAILED_MASTER_ATTEMPTS = 10;
export const MAX_FAILED_TOTP_ATTEMPTS = 5;
export const DEFAULT_SENSITIVE_RELOCK_SECONDS = 30;
