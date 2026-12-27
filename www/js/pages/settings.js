import { navigate, logout, applyTheme, applyNoteFontSize } from "../app.js";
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
    MAX_FAILED_TOTP_ATTEMPTS,
} from "../state.js";
import {
    findChild,
    listChildren,
    listChildrenForSync,
    downloadText,
    upsertTextFile,
} from "../drive.js";
import { appMetaProps } from "../lib/meta.js";
import { encryptVerified, decryptData } from "../crypto/crypto.js";
import {
    withStatus,
    flashStatus,
    showAlert,
    showConfirm,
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
    getTrustedDeviceMeta,
    getCachedVaultStats,
    forgetDevice,
    syncVaultFromDrive,
    cacheUpdatedSettings,
    cacheUpdatedConfig,
    resolveTtlDays,
    resolveMaxOfflineFileMb,
} from "../lib/localVault.js";

const MIN_TIMEOUT = 60;
const MAX_TIMEOUT = 3600;
const TTL_OPTIONS = [7, 14, 30, 90, 0];
const MAX_MB_OPTIONS = [2, 10, 25, 0];
const FONT_SIZE_OPTIONS = ["Compact", "Normal", "Large"];
const SENSITIVE_RELOCK_OPTIONS = [0, 15, 30, 60];
const BG_LOCK_OPTIONS = [0, 30, 60];

let escHandler = null;
// Counts the times the page was shown or left. A refresh from Drive only counts while the page it
// was started for is still the one shown; one that ends later is ignored.
let loadGeneration = 0;

function hasOpenOverlay() {
    return Boolean(document.querySelector("#overlay-root > .modal-backdrop, #overlay-root > .drawer-backdrop"));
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
                <p id="set-offline-notice" class="auth-notice is-warning"${isOffline ? "" : " hidden"}>
                    Connect &amp; Sync Google to change synced settings.
                </p>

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
                    <div id="set-trust-status" class="settings-status-row"></div>
                    <div class="settings-btn-row">
                        <button id="btn-trust-sync" type="button" class="btn btn-tonal"></button>
                        <button id="btn-forget-device" type="button" class="btn btn-danger" hidden>Forget this device</button>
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

                <div id="set-account-security-section" class="settings-section">
                    <h2 class="settings-section-title">Account &amp; Lost-Phone Security</h2>
                    <p class="settings-hint">Change your master password at any time, or remotely revoke offline access on lost or stolen devices.</p>
                    <div class="settings-btn-row">
                        <button id="btn-change-master-pwd" type="button" class="btn btn-tonal">Change Master Password</button>
                        <button id="btn-revoke-devices" type="button" class="btn btn-danger">Lost Phone? Revoke All Trusted Devices</button>
                    </div>
                </div>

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
                </div>

                <div id="set-error" class="inline-error"></div>
            </section>

            <div class="button-row settings-actions">
                <button id="set-cancel" class="btn btn-tonal">Cancel</button>
                <button id="set-save" class="btn btn-filled">Save</button>
            </div>
        </div>`;

    const refs = {
        timeoutInput: container.querySelector("#set-timeout"),
        themeSelect: container.querySelector("#set-theme"),
        fontSizeSelect: container.querySelector("#set-font-size"),
        sensitiveRelockSelect: container.querySelector("#set-sensitive-relock"),
        bgLockSelect: container.querySelector("#set-bg-lock"),
        blurWindowCheckbox: container.querySelector("#set-blur-window"),
        stripGalleryExifCheckbox: container.querySelector("#set-strip-gallery-exif"),
        ttlSelect: container.querySelector("#set-offline-ttl"),
        offlineMaxMbSelect: container.querySelector("#set-offline-max-mb"),
        trustStatus: container.querySelector("#set-trust-status"),
        trustSyncBtn: container.querySelector("#btn-trust-sync"),
        forgetBtn: container.querySelector("#btn-forget-device"),
        totpStatus: container.querySelector("#set-totp-status"),
        totpEnableBtn: container.querySelector("#btn-totp-enable"),
        totpDisableBtn: container.querySelector("#btn-totp-disable"),
        changeMasterPwdBtn: container.querySelector("#btn-change-master-pwd"),
        revokeDevicesBtn: container.querySelector("#btn-revoke-devices"),
        hygieneRecovery: container.querySelector("#hygiene-recovery"),
        hygieneTotp: container.querySelector("#hygiene-totp"),
        hygieneOffline: container.querySelector("#hygiene-offline"),
        hygieneTimers: container.querySelector("#hygiene-timers"),
        saveBtn: container.querySelector("#set-save"),
        cancelBtn: container.querySelector("#set-cancel"),
        err: container.querySelector("#set-error"),
    };

    const generation = ++loadGeneration;

    const refreshHygieneUi = async ({ fetchRecovery = false, trustedForCurrent = null } = {}) => {
        if (generation !== loadGeneration || !refs.hygieneTotp.isConnected) return;
        const totpEnabled = Boolean(state.settingsJson && state.settingsJson.totp && state.settingsJson.totp.enabled);
        refs.hygieneTotp.textContent = totpEnabled ? "Enabled" : "Not enabled";
        refs.hygieneTimers.textContent = formatTimersSummary(state.settingsJson);

        if (state.mode === "offline") {
            refs.hygieneRecovery.textContent = "Available online";
        } else if (fetchRecovery && state.folders.recovery) {
            if (!refs.hygieneRecovery.textContent) {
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
            const stats = await getCachedVaultStats();
            if (generation !== loadGeneration || !refs.hygieneOffline.isConnected) return;
            const isTrustedThisAccount = trustedForCurrent !== null
                ? Boolean(trustedForCurrent)
                : Boolean(state.trustedDevice || stats.trusted);
            if (isTrustedThisAccount) {
                const limitLabel = stats.maxFileMb === 0 ? "No limit" : `${stats.maxFileMb} MB limit`;
                refs.hygieneOffline.textContent =
                    `Trusted · ${stats.cachedEntryCount} cached note${stats.cachedEntryCount === 1 ? "" : "s"} (${formatBytes(stats.totalBytes)}, ${limitLabel})`;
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
        }
        refs.hygieneTotp.textContent = enabled ? "Enabled" : "Not enabled";
    };

    const refreshOfflineUi = async () => {
        if (!vaultSupported) {
            refs.trustStatus.textContent = "Offline storage (IndexedDB) is not available in this browser.";
            refs.trustSyncBtn.textContent = "Trust this device & Sync";
            refs.trustSyncBtn.disabled = true;
            refs.forgetBtn.hidden = true;
            await refreshHygieneUi();
            return;
        }
        let meta = null;
        try {
            meta = await getTrustedDeviceMeta();
        } catch (_) {}
        if (generation !== loadGeneration || !refs.trustStatus.isConnected) return;

        const hasTrustedMeta = Boolean(meta && meta.configCipher);
        const isSameAccount = Boolean(
            hasTrustedMeta &&
            meta.accountEmail &&
            state.userEmail &&
            meta.accountEmail.toLowerCase() === state.userEmail.toLowerCase()
        );
        const trustedForCurrent = Boolean(state.trustedDevice || isSameAccount);
        if (isSameAccount && typeof meta.lastSyncAt === "number") {
            state.lastSyncAt = meta.lastSyncAt;
        }

        if (trustedForCurrent) {
            const stamp = formatSyncTime(state.lastSyncAt ?? (meta && meta.lastSyncAt));
            refs.trustStatus.textContent = stamp
                ? `Trusted on this device — last synced ${stamp}`
                : "Trusted on this device";
            refs.trustSyncBtn.textContent = "Sync Now";
        } else if (hasTrustedMeta && meta.accountEmail) {
            refs.trustStatus.textContent = `Not trusted for this account (another account ${meta.accountEmail} is cached on this device).`;
            refs.trustSyncBtn.textContent = "Trust this device & Sync";
        } else {
            refs.trustStatus.textContent = "Not trusted on this device";
            refs.trustSyncBtn.textContent = "Trust this device & Sync";
        }

        refs.forgetBtn.hidden = !(state.trustedDevice || hasTrustedMeta);
        refs.forgetBtn.disabled = false;
        if (state.mode === "offline") {
            refs.trustSyncBtn.disabled = true;
        }
        await refreshHygieneUi({ trustedForCurrent });
    };

    // Populate fields immediately and, when online, refresh from Drive.
    loadSettings(refs, generation, refreshTotpUi, refreshOfflineUi, refreshHygieneUi);

    refs.cancelBtn.addEventListener("click", () => navigate("main"));
    refs.saveBtn.addEventListener("click", () => onSave(refs));
    refs.trustSyncBtn.addEventListener("click", () => onTrustOrSync(refs, refreshOfflineUi));
    refs.forgetBtn.addEventListener("click", () => onForgetDevice(refreshOfflineUi));
    refs.totpEnableBtn.addEventListener("click", () => onEnableTotp(refreshTotpUi, refreshOfflineUi));
    refs.totpDisableBtn.addEventListener("click", () => onDisableTotp(refreshTotpUi, refreshOfflineUi));
    refs.changeMasterPwdBtn.addEventListener("click", () => onChangeMasterPassword(refreshOfflineUi, refreshHygieneUi));
    refs.revokeDevicesBtn.addEventListener("click", () => onRevokeAllDevices(refreshOfflineUi, refreshHygieneUi));

    // Escape dismisses the settings page, same as pressing Cancel (unless a modal is open).
    escHandler = (e) => {
        if (e.key === "Escape" && !hasOpenOverlay()) navigate("main");
    };
    document.addEventListener("keydown", escHandler);
}

export function teardown() {
    loadGeneration++; // a refresh from Drive still under way belongs to a page that is gone
    if (escHandler) {
        document.removeEventListener("keydown", escHandler);
        escHandler = null;
    }
}

function populateFieldsFromSettings(refs, settingsObj) {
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

    const ttl = resolveTtlDays(cur);
    refs.ttlSelect.value = TTL_OPTIONS.includes(ttl) ? String(ttl) : String(DEFAULT_OFFLINE_TTL_DAYS);

    const maxMb = resolveMaxOfflineFileMb(cur);
    refs.offlineMaxMbSelect.value = MAX_MB_OPTIONS.includes(maxMb)
        ? String(maxMb)
        : String(DEFAULT_OFFLINE_MAX_FILE_MB);
}

async function loadSettings(refs, generation, refreshTotpUi, refreshOfflineUi, refreshHygieneUi) {
    populateFieldsFromSettings(refs, state.settingsJson);
    refreshTotpUi();

    const onlineControls = [
        refs.timeoutInput,
        refs.themeSelect,
        refs.fontSizeSelect,
        refs.sensitiveRelockSelect,
        refs.bgLockSelect,
        refs.blurWindowCheckbox,
        refs.stripGalleryExifCheckbox,
        refs.ttlSelect,
        refs.offlineMaxMbSelect,
        refs.saveBtn,
        refs.trustSyncBtn,
        refs.totpEnableBtn,
        refs.totpDisableBtn,
        refs.changeMasterPwdBtn,
        refs.revokeDevicesBtn,
    ];

    if (state.mode === "offline") {
        for (const c of onlineControls) c.disabled = true;
        await refreshOfflineUi();
        return;
    }

    // Until the refresh is done the settings can't be changed or saved: it overwrites the fields
    // (a change made meanwhile would silently be undone) and the settings in memory (a Save made
    // meanwhile would be undone in memory, though stored in Drive). Cancel / Escape still work.
    for (const c of onlineControls) c.disabled = true;

    // Start non-blocking recovery codes hygiene count in the background.
    refreshHygieneUi({ fetchRecovery: true });
    try {
        const meta = await findChild(state.folders.config, SETTINGS_FILE_NAME);
        if (meta && generation === loadGeneration) {
            const cipher = await withStatus("Loading...", () => downloadText(meta.id));
            if (generation !== loadGeneration) return; // the page was left meanwhile
            const json = JSON.parse(decryptData(cipher, filePassword()));
            state.settingsJson = json;
            populateFieldsFromSettings(refs, json);
            refreshTotpUi();
        }
    } catch (e) {
        console.error(e);
    } finally {
        if (generation === loadGeneration) {
            for (const c of onlineControls) c.disabled = false;
            if (!isLocalVaultSupported()) refs.trustSyncBtn.disabled = true;
            await refreshOfflineUi();
        }
    }
}

async function onSave(refs) {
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
    const fontSize = FONT_SIZE_OPTIONS.includes(refs.fontSizeSelect.value) ? refs.fontSizeSelect.value : "Normal";
    const relockSec = parseInt(refs.sensitiveRelockSelect.value, 10);
    const bgLockRaw = refs.bgLockSelect.value;
    const blurOnWindowBlur = Boolean(refs.blurWindowCheckbox.checked);
    const stripGalleryExif = Boolean(refs.stripGalleryExifCheckbox.checked);

    const prevSettings = state.settingsJson || {};
    const prevMaxMb = resolveMaxOfflineFileMb(prevSettings);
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

    const nextMaxMb = resolveMaxOfflineFileMb(nextSettings);
    const maxMbChanged = nextMaxMb !== prevMaxMb;

    try {
        let cipher;
        await withStatus("Saving...", async () => {
            cipher = encryptVerified(JSON.stringify(nextSettings), filePassword());
            await upsertTextFile(SETTINGS_FILE_NAME, cipher, state.folders.config, appMetaProps("settings"));
        });
        // Commit in-memory state ONLY after Drive write succeeds.
        state.settingsJson = nextSettings;
        applyTheme();
        applyNoteFontSize();
        if (state.trustedDevice && isLocalVaultSupported()) {
            if (maxMbChanged) {
                try {
                    await withStatus("Syncing offline vault...", async () => {
                        const cf = await findChild(state.folders.config, CONFIG_FILE_NAME);
                        if (!cf) throw new Error("Missing config.json in Google Drive");
                        const configCipher = await downloadText(cf.id);
                        const entriesList = await listChildrenForSync(state.folders.entries);
                        await syncVaultFromDrive({
                            filePassword: filePassword(),
                            configCipher,
                            settingsCipher: cipher,
                            settingsJson: nextSettings,
                            accountEmail: state.userEmail,
                            username: state.username,
                            fullName: state.fullName,
                            entriesList,
                            downloadFn: (id) => downloadText(id),
                            totpEnabled: Boolean(nextSettings.totp && nextSettings.totp.enabled),
                        });
                    });
                    state.lastSyncAt = Date.now();
                } catch (syncErr) {
                    console.error("Failed to resync offline vault after file size limit change", syncErr);
                    try {
                        await cacheUpdatedSettings({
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

async function onTrustOrSync(refs, refreshOfflineUi) {
    if (state.mode === "offline" || !isLocalVaultSupported()) return;

    refs.trustSyncBtn.disabled = true;
    refs.hygieneOffline.textContent = "Syncing...";
    try {
        const existingMeta = await getTrustedDeviceMeta();
        if (
            existingMeta &&
            existingMeta.accountEmail &&
            state.userEmail &&
            existingMeta.accountEmail.toLowerCase() !== state.userEmail.toLowerCase()
        ) {
            const replace = await showConfirm(
                `This device currently stores an offline cache for ${existingMeta.accountEmail}. Replace it with ${state.userEmail}?`,
                "Replace trusted device"
            );
            if (!replace) {
                await refreshOfflineUi();
                return;
            }
            await forgetDevice();
        }

        await withStatus("Syncing offline vault...", async () => {
            const cf = await findChild(state.folders.config, CONFIG_FILE_NAME);
            if (!cf) throw new Error("Missing config.json in Google Drive");
            const configCipher = await downloadText(cf.id);

            const sf = await findChild(state.folders.config, SETTINGS_FILE_NAME);
            const settingsCipher = sf ? await downloadText(sf.id) : null;

            const entriesList = await listChildrenForSync(state.folders.entries);
            await syncVaultFromDrive({
                filePassword: filePassword(),
                configCipher,
                settingsCipher,
                settingsJson: state.settingsJson || DEFAULT_SETTINGS,
                accountEmail: state.userEmail,
                username: state.username,
                fullName: state.fullName,
                entriesList,
                downloadFn: (id) => downloadText(id),
                totpEnabled: Boolean(state.settingsJson && state.settingsJson.totp && state.settingsJson.totp.enabled),
            });
        });

        state.trustedDevice = true;
        state.lastSyncAt = Date.now();
        await refreshOfflineUi();
        await flashStatus("Offline cache synced");
    } catch (e) {
        console.error("Offline vault sync failed", e);
        await refreshOfflineUi();
        await showAlert("Could not sync offline cache right now. Please try again.", "Offline sync failed");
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

    try {
        await forgetDevice();
    } catch (e) {
        console.error("Failed to forget device", e);
        await showAlert("Could not clear local offline data. Please try again.", "Error");
        return;
    }

    state.trustedDevice = false;
    state.lastSyncAt = null;
    if (state.mode === "offline") {
        logout({ forceLogin: true });
        return;
    }
    await refreshOfflineUi();
    await flashStatus("Device forgotten");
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
                filePassword: filePassword(),
                configCipher: newCipher,
            });
            state.lastSyncAt = Date.now();
        } catch (cacheErr) {
            console.error("Failed to update local offline config cache after master password change", cacheErr);
        }
    }

    await refreshOfflineUi();
    await refreshHygieneUi();
    await flashStatus("Master password updated");
}

async function onRevokeAllDevices(refreshOfflineUi, refreshHygieneUi) {
    if (state.mode === "offline") return;

    const confirmed = await showConfirm(
        "Revoke offline access on all other trusted devices? Any revoked phone or browser will wipe its local cache as soon as it reconnects to Google Drive.",
        "Revoke all trusted devices"
    );
    if (!confirmed) return;

    const verifiedMaster = await verifyMasterPasswordAgainstDrive("Revoke All Trusted Devices");
    if (!verifiedMaster) return;

    const prevSettings = state.settingsJson || { ...DEFAULT_SETTINGS };
    const nextEpoch = (typeof prevSettings.device_epoch === "number" ? prevSettings.device_epoch : 0) + 1;
    const nextSettings = {
        ...prevSettings,
        device_epoch: nextEpoch,
    };

    let settingsCipher;
    try {
        await withStatus("Revoking trusted devices...", async () => {
            settingsCipher = encryptVerified(JSON.stringify(nextSettings), filePassword());
            await upsertTextFile(SETTINGS_FILE_NAME, settingsCipher, state.folders.config, appMetaProps("settings"));
        });
        state.settingsJson = nextSettings;
    } catch (e) {
        console.error("Failed to revoke trusted devices", e);
        await showAlert("Could not revoke trusted devices right now. Please try again.", "Error");
        return;
    }

    let isThisTrusted = Boolean(state.trustedDevice);
    if (!isThisTrusted && isLocalVaultSupported() && state.userEmail) {
        try {
            const meta = await getTrustedDeviceMeta();
            isThisTrusted = Boolean(
                meta &&
                meta.configCipher &&
                meta.accountEmail &&
                meta.accountEmail.toLowerCase() === state.userEmail.toLowerCase()
            );
        } catch (_) {}
    }

    if (isThisTrusted && isLocalVaultSupported()) {
        const keepThis = await buildModal({
            title: "Keep this browser trusted?",
            body: Object.assign(document.createElement("div"), {
                className: "modal-text",
                textContent:
                    "All previously trusted devices have been revoked. Do you want to keep THIS browser trusted for offline access, or forget this browser as well?",
            }),
            buttons: [
                { label: "Forget this device", value: false, variant: "btn-danger" },
                { label: "Keep this device trusted", value: true, primary: true, variant: "btn-filled", isCancel: true },
            ],
        });
        if (keepThis) {
            try {
                await cacheUpdatedSettings({
                    filePassword: filePassword(),
                    settingsCipher,
                    settingsJson: nextSettings,
                });
                state.trustedDevice = true;
                state.lastSyncAt = Date.now();
            } catch (cacheErr) {
                console.error("Failed to update device epoch in local offline cache", cacheErr);
            }
        } else {
            try {
                await forgetDevice();
            } catch (forgetErr) {
                console.error("Failed to forget current device after revocation", forgetErr);
            }
            state.trustedDevice = false;
            state.lastSyncAt = null;
        }
    }

    await refreshOfflineUi();
    await refreshHygieneUi();

    const postBody = document.createElement("div");
    postBody.className = "modal-text";
    const p1 = document.createElement("p");
    p1.textContent =
        "All other trusted devices have been revoked. Any revoked phone or browser will wipe its local cache as soon as it reconnects to Google Drive.";
    const p2 = document.createElement("p");
    p2.textContent =
        "If your phone was lost or stolen, you should also sign it out of your Google account and change your eNotesMgr master password:";
    const linkP = document.createElement("p");
    const link = document.createElement("a");
    link.href = "https://myaccount.google.com/device-activity";
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.textContent = "Google Account Device Activity";
    linkP.appendChild(link);
    postBody.append(p1, p2, linkP);

    const postAction = await buildModal({
        title: "Trusted devices revoked",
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

// ---- Two-Factor Auth (TOTP) actions -----------------------------------------

async function verifyMasterPasswordAgainstDrive(title) {
    const pwd = await showPasswordPrompt("Enter your master password to continue:", {
        title,
        okLabel: "Continue",
    });
    if (!pwd) return false;

    let ok = false;
    try {
        ok = await withStatus("Verifying...", async () => {
            const configFiles = (await listChildren(state.folders.config))
                .filter((f) => f.name === CONFIG_FILE_NAME);
            const expectedFp = filePassword();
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
        return false;
    }

    if (!ok) {
        await showAlert("Incorrect master password.", title);
        return false;
    }
    return true;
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
