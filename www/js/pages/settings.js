import { navigate, logout } from "../app.js";
import {
    state,
    filePassword,
    CONFIG_FILE_NAME,
    SETTINGS_FILE_NAME,
    DEFAULT_SETTINGS,
    DEFAULT_OFFLINE_TTL_DAYS,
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
import {
    isLocalVaultSupported,
    getTrustedDeviceMeta,
    forgetDevice,
    syncVaultFromDrive,
    cacheUpdatedSettings,
    resolveTtlDays,
} from "../lib/localVault.js";

const MIN_TIMEOUT = 60;
const MAX_TIMEOUT = 3600;
const TTL_OPTIONS = [7, 14, 30, 90, 0];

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
        ttlSelect: container.querySelector("#set-offline-ttl"),
        trustStatus: container.querySelector("#set-trust-status"),
        trustSyncBtn: container.querySelector("#btn-trust-sync"),
        forgetBtn: container.querySelector("#btn-forget-device"),
        totpStatus: container.querySelector("#set-totp-status"),
        totpEnableBtn: container.querySelector("#btn-totp-enable"),
        totpDisableBtn: container.querySelector("#btn-totp-disable"),
        saveBtn: container.querySelector("#set-save"),
        cancelBtn: container.querySelector("#set-cancel"),
        err: container.querySelector("#set-error"),
    };

    const generation = ++loadGeneration;

    const refreshTotpUi = () => {
        const enabled = Boolean(state.settingsJson && state.settingsJson.totp && state.settingsJson.totp.enabled);
        refs.totpStatus.textContent = enabled ? "Status: Enabled" : "Status: Not enabled";
        refs.totpEnableBtn.hidden = enabled;
        refs.totpDisableBtn.hidden = !enabled;
        if (state.mode === "offline") {
            refs.totpEnableBtn.disabled = true;
            refs.totpDisableBtn.disabled = true;
        }
    };

    const refreshOfflineUi = async () => {
        if (!vaultSupported) {
            refs.trustStatus.textContent = "Offline storage (IndexedDB) is not available in this browser.";
            refs.trustSyncBtn.textContent = "Trust this device & Sync";
            refs.trustSyncBtn.disabled = true;
            refs.forgetBtn.hidden = true;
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
    };

    // Populate fields immediately and, when online, refresh from Drive.
    loadSettings(refs, generation, refreshTotpUi, refreshOfflineUi);

    refs.cancelBtn.addEventListener("click", () => navigate("main"));
    refs.saveBtn.addEventListener("click", () => onSave(refs));
    refs.trustSyncBtn.addEventListener("click", () => onTrustOrSync(refs, refreshOfflineUi));
    refs.forgetBtn.addEventListener("click", () => onForgetDevice(refreshOfflineUi));
    refs.totpEnableBtn.addEventListener("click", () => onEnableTotp(refreshTotpUi, refreshOfflineUi));
    refs.totpDisableBtn.addEventListener("click", () => onDisableTotp(refreshTotpUi, refreshOfflineUi));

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
    const ttl = resolveTtlDays(cur);
    refs.ttlSelect.value = TTL_OPTIONS.includes(ttl) ? String(ttl) : String(DEFAULT_OFFLINE_TTL_DAYS);
}

async function loadSettings(refs, generation, refreshTotpUi, refreshOfflineUi) {
    populateFieldsFromSettings(refs, state.settingsJson);
    refreshTotpUi();

    const onlineControls = [
        refs.timeoutInput,
        refs.themeSelect,
        refs.ttlSelect,
        refs.saveBtn,
        refs.trustSyncBtn,
        refs.totpEnableBtn,
        refs.totpDisableBtn,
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
    const prevSettings = state.settingsJson || {};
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

    try {
        let cipher;
        await withStatus("Saving...", async () => {
            cipher = encryptVerified(JSON.stringify(nextSettings), filePassword());
            await upsertTextFile(SETTINGS_FILE_NAME, cipher, state.folders.config, appMetaProps("settings"));
        });
        // Commit in-memory state ONLY after Drive write succeeds.
        state.settingsJson = nextSettings;
        if (state.trustedDevice && isLocalVaultSupported()) {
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
        // navigate() re-applies the theme from settings json, refreshing the app.
        navigate("main");
    } catch (e) {
        console.error(e);
        await showAlert("Could not save settings.", "Error");
    }
}

// ---- Offline & Trusted Device actions ---------------------------------------

async function onTrustOrSync(refs, refreshOfflineUi) {
    if (state.mode === "offline" || !isLocalVaultSupported()) return;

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
            if (!replace) return;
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
        await showAlert("Could not sync offline cache right now. Please try again.", "Offline sync failed");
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
        try {
            await navigator.clipboard.writeText(secret);
            copyBtn.textContent = "Copied!";
            setTimeout(() => { if (copyBtn.isConnected) copyBtn.textContent = "Copy key"; }, 1800);
        } catch (_) {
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
