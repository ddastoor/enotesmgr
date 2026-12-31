import { navigate, logout, applyTheme, applyNoteFontSize, clearSoftLockAccessToken } from "../app.js";
import { preloadGisScript } from "../lib/google.js";
import {
    state,
    CONFIG_FILE_NAME,
    SETTINGS_FILE_NAME,
    DEFAULT_SETTINGS,
    MAX_FAILED_TOTP_ATTEMPTS,
} from "../state.js";
import {
    findChild,
    listChildren,
    listChildrenForSync,
    downloadText,
    upsertTextFile,
    deleteFile,
    writeConfigAuxJson,
    deleteConfigAuxJson,
} from "../drive.js";
import { appMetaProps } from "../lib/meta.js";
import { cryptoReady, decryptData, encryptVerified } from "../crypto/crypto.js";
import {
    showStatus,
    withStatus,
    flashStatus,
    showAlert,
    showConfirm,
    showYesNo,
    showTotpPrompt,
    buildModal,
} from "../lib/dialogs.js";
import { verifyTotp } from "../lib/totp.js";
import { clearClipboardOnLogout } from "../lib/clipboard.js";
import {
    DEFAULT_MAX_FAILED_ATTEMPTS,
    LOCKOUT_FILE_NAME,
    OVERRIDE_FILE_NAME,
    MAX_INTRUSION_EVENTS,
    resolveMaxFailedAttempts,
    getRemainingCooldownMs,
    formatCooldown,
    createEmptyLockoutRecord,
    mergeLockoutRecords,
    serializeDriveLockout,
    parseDriveLockout,
    verifyOverrideKey,
    verifyDuressPassword,
} from "../lib/lockout.js";
import {
    isLocalVaultSupported,
    getActiveAccountKey,
    setActiveAccountKey,
    resolveAccountKeyForEmail,
    listTrustedAccounts,
    getTrustedDeviceMeta,
    isDeviceTrustedFor,
    isTrustedVaultExpired,
    forgetDevice,
    recordFailedMasterAttempt,
    resetFailedMasterAttempts,
    recordFailedTotpAttempt,
    resetFailedTotpAttempts,
    readDecryptedManifest,
    syncVaultFromDrive,
    formatSafeSyncError,
    cacheUpdatedConfig,
    loadWebAuthnKeyRecord,
    deleteWebAuthnKeyRecord,
    countOfflineOutboxOps,
    clearOfflineOutbox,
    GLOBAL_LOCKOUT_SCOPE,
    getLockoutState,
    saveLockoutState,
    clearLockoutState,
    recordLockoutFailure,
    loadDuressCipher,
    isOverrideAuthorized,
    setOverrideAuthorized,
    getBrowserDeviceId,
    isDeviceRevoked,
} from "../lib/localVault.js";
import { isDeviceRevokedBySettings } from "../lib/deviceConsole.js";
import { registerCurrentTrustedDeviceOnDrive } from "../lib/reconnect.js";
import { isWebAuthnSupported, assertWebAuthnPrf } from "../lib/webauthn.js";
import { listRecoveryFiles, findRecoveryFile } from "../recovery.js";
import { maybeShowRecoveryReminder, requireCodesAfterReset } from "../recoveryReminder.js";
import { promptResetPassword } from "./resetMasterPassword.js";

let backGuard = null;
let offlineEscHandler = null;
let cooldownTimer = null;
let renderGen = 0;
let submitting = false;

function hasOpenOverlay() {
    return Boolean(document.querySelector("#overlay-root > .modal-backdrop, #overlay-root > .drawer-backdrop"));
}

function clearCooldownTimer() {
    if (cooldownTimer) {
        clearInterval(cooldownTimer);
        cooldownTimer = null;
    }
}

function emailOverrideAuthScope(email) {
    return typeof email === "string" && email.trim()
        ? "email:" + email.trim().toLowerCase()
        : null;
}

async function findTrustedAccountForCurrentEmail() {
    if (!isLocalVaultSupported() || !state.userEmail) {
        return { accountKey: null, meta: null };
    }
    try {
        const accounts = await listTrustedAccounts();
        const match = accounts.find(
            (a) => a.accountEmail && a.accountEmail.toLowerCase() === state.userEmail.toLowerCase()
        );
        if (match) {
            const meta = await getTrustedDeviceMeta(match.accountKey);
            return { accountKey: match.accountKey, meta };
        }
    } catch (_) {
        /* ignore */
    }
    return { accountKey: null, meta: null };
}

function applyCooldownUi(record, { bannerHost, insertBeforeEl = null, controlsToDisable = [], gen }) {
    clearCooldownTimer();
    const removeExistingBanner = () => {
        const existing = bannerHost
            ? bannerHost.querySelector("#mp-cooldown-banner")
            : document.getElementById("mp-cooldown-banner");
        if (existing) existing.remove();
    };
    const setDisabled = (disabled) => {
        for (const el of controlsToDisable) {
            if (el && el.isConnected) el.disabled = disabled;
        }
    };

    const remaining = getRemainingCooldownMs(record, Date.now());
    if (remaining <= 0) {
        removeExistingBanner();
        setDisabled(false);
        return false;
    }

    setDisabled(true);
    let banner = bannerHost ? bannerHost.querySelector("#mp-cooldown-banner") : null;
    if (!banner && bannerHost) {
        banner = document.createElement("div");
        banner.id = "mp-cooldown-banner";
        banner.className = "mp-cooldown-banner";
        banner.setAttribute("role", "status");
        banner.setAttribute("aria-live", "polite");
        if (insertBeforeEl && insertBeforeEl.parentNode === bannerHost) {
            bannerHost.insertBefore(banner, insertBeforeEl);
        } else {
            bannerHost.appendChild(banner);
        }
    }
    if (banner) {
        banner.textContent = `Too many failed attempts. Try again in ${formatCooldown(remaining)}.`;
    }

    cooldownTimer = setInterval(() => {
        if (gen !== renderGen || (bannerHost && !bannerHost.isConnected)) {
            clearCooldownTimer();
            return;
        }
        const left = getRemainingCooldownMs(record, Date.now());
        if (left <= 0) {
            clearCooldownTimer();
            removeExistingBanner();
            setDisabled(false);
            return;
        }
        if (banner && banner.isConnected) {
            banner.textContent = `Too many failed attempts. Try again in ${formatCooldown(left)}.`;
        }
    }, 250);

    return true;
}

// Silently shred local account data if enteredPassword matches the device's
// Panic / Duress password. NEVER touches remote Drive files or logs an alert.
async function tryDuressWipe(enteredPassword, acctKey, accountEmail = "") {
    if (!isLocalVaultSupported() || !enteredPassword || !acctKey) return false;
    let duressCipher = null;
    try {
        duressCipher = await loadDuressCipher(acctKey);
    } catch (_) {
        return false;
    }
    if (!duressCipher) return false;

    let matched = false;
    try {
        matched = await verifyDuressPassword(duressCipher, enteredPassword);
    } catch (_) {
        matched = false;
    }
    if (!matched) return false;

    const emailScope = emailOverrideAuthScope(accountEmail || state.userEmail);
    clearSoftLockAccessToken();
    try { await forgetDevice(acctKey); } catch (_) {}
    try { await clearLockoutState(acctKey); } catch (_) {}
    try { await clearLockoutState(GLOBAL_LOCKOUT_SCOPE); } catch (_) {}
    try { await setOverrideAuthorized(false, acctKey); } catch (_) {}
    if (emailScope) {
        try { await setOverrideAuthorized(false, emailScope); } catch (_) {}
    }
    try { await clearClipboardOnLogout(); } catch (_) {}

    clearCooldownTimer();
    removeBackGuard();
    removeOfflineEscHandler();
    logout({ forceLogin: true, notice: "Session expired. Please sign in with Google." });
    return true;
}

async function appendIntrusionEventOnly(scopeKey, source) {
    if (!isLocalVaultSupported() || !scopeKey) return;
    try {
        const cur = await getLockoutState(scopeKey);
        const ev = { at: new Date(Date.now()).toISOString(), source: source || "totp" };
        const nextEvents = [...cur.failedEvents, ev].slice(-MAX_INTRUSION_EVENTS);
        await saveLockoutState({ ...cur, failedEvents: nextEvents, updatedAt: Date.now() }, scopeKey);
    } catch (_) {
        /* non-fatal */
    }
}

async function persistOnlineLockoutToDrive(record) {
    if (!state.folders || !state.folders.config) return;
    try {
        await writeConfigAuxJson(
            state.folders.config,
            LOCKOUT_FILE_NAME,
            serializeDriveLockout(record),
            appMetaProps("lockout")
        );
    } catch (e) {
        console.error("Failed to persist lockout.json to Drive", e);
    }
}

async function clearActiveLockoutPreservingEvents({
    mergedRecord,
    existingAcctKey = null,
    lockoutFileExisted = false,
}) {
    const now = Date.now();
    const events = Array.isArray(mergedRecord?.failedEvents) ? mergedRecord.failedEvents : [];
    const cleared = {
        ...mergedRecord,
        failedAttempts: 0,
        locked: false,
        lockedAt: null,
        cooldownUntil: 0,
        failedEvents: events,
        updatedAt: now,
    };

    if (isLocalVaultSupported()) {
        if (events.length > 0) {
            await saveLockoutState(cleared, GLOBAL_LOCKOUT_SCOPE).catch(() => {});
        } else {
            await clearLockoutState(GLOBAL_LOCKOUT_SCOPE).catch(() => {});
        }
        if (existingAcctKey) {
            if (events.length > 0) {
                await saveLockoutState(cleared, existingAcctKey).catch(() => {});
            } else {
                await clearLockoutState(existingAcctKey).catch(() => {});
            }
        }
    }

    if (state.folders && state.folders.config && lockoutFileExisted) {
        if (events.length > 0) {
            await persistOnlineLockoutToDrive(cleared);
        } else {
            await deleteConfigAuxJson(state.folders.config, LOCKOUT_FILE_NAME).catch(() => {});
        }
    }

    return cleared;
}

export function render(container, params = {}) {
    const gen = ++renderGen;
    submitting = false;
    clearCooldownTimer();
    removeBackGuard();
    removeOfflineEscHandler();

    const mode = params && params.mode === "offline"
        ? "offline"
        : state.accessToken
            ? "online"
            : params && params.mode === "online"
                ? "online"
                : "online";

    if (mode === "offline") {
        renderOffline(container, gen);
    } else {
        renderOnline(container, gen);
    }
}

export function teardown() {
    renderGen++;
    submitting = false;
    clearCooldownTimer();
    removeBackGuard();
    removeOfflineEscHandler();
}

// ---- Privacy-Safe Lockout Screen (#mp-lockout-card) -------------------------

function renderLockoutCard(container, gen, ctx) {
    clearCooldownTimer();
    removeOfflineEscHandler();
    if (gen !== renderGen || !container.isConnected) return;

    const isOnline = ctx.mode === "online";
    container.textContent = "";

    const pageDiv = document.createElement("div");
    pageDiv.className = "page page-centered unlock-page";

    const card = document.createElement("div");
    card.id = "mp-lockout-card";
    card.className = "auth-card mp-lockout-card";

    const heading = document.createElement("h2");
    heading.className = "page-heading";
    heading.textContent = "Vault Locked";

    const desc = document.createElement("p");
    desc.className = "muted";
    desc.textContent = isOnline
        ? "Too many failed unlock attempts. Enter a Recovery Code or your Local Override Key to unlock."
        : "Too many failed unlock attempts. Sign in with Google and enter a Recovery Code or your Local Override Key to unlock.";

    const inputWrap = document.createElement("div");
    inputWrap.className = "mp-input-wrap";

    const input = document.createElement("input");
    input.id = "mp-lockout-override-input";
    input.type = "text";
    input.className = "text-input";
    input.autocomplete = "off";
    input.spellcheck = false;
    input.placeholder = "16-digit Recovery Code or 32-char Override Key";
    inputWrap.appendChild(input);

    const errEl = document.createElement("div");
    errEl.id = "mp-lockout-error";
    errEl.className = "inline-error";

    const submitBtn = document.createElement("button");
    submitBtn.id = "btn-lockout-override-submit";
    submitBtn.type = "button";
    submitBtn.className = "btn btn-filled full-width";
    submitBtn.textContent = "Unlock Lockout";

    card.append(heading, desc, inputWrap, errEl, submitBtn);

    const controlsToDisable = [submitBtn];
    let loadKeyFileBtn = null;
    let keyFileInput = null;
    if (isOnline && ctx.overrideFile) {
        loadKeyFileBtn = document.createElement("button");
        loadKeyFileBtn.id = "btn-lockout-load-keyfile";
        loadKeyFileBtn.type = "button";
        loadKeyFileBtn.className = "btn btn-tonal full-width mp-lockout-keyfile-btn";
        loadKeyFileBtn.textContent = "Load .key file";

        keyFileInput = document.createElement("input");
        keyFileInput.id = "mp-lockout-keyfile-input";
        keyFileInput.type = "file";
        keyFileInput.accept = ".key,.txt";
        keyFileInput.hidden = true;

        controlsToDisable.push(loadKeyFileBtn);
        card.append(loadKeyFileBtn, keyFileInput);
    }

    const recoveryActionsHost = document.createElement("div");
    recoveryActionsHost.id = "mp-lockout-recovery-actions";
    recoveryActionsHost.className = "mp-lockout-recovery-actions";
    recoveryActionsHost.hidden = true;
    card.appendChild(recoveryActionsHost);

    const secondaryWrap = document.createElement("div");
    secondaryWrap.className = "mp-secondary-actions";
    if (isOnline) {
        const cancelBtn = document.createElement("button");
        cancelBtn.id = "mp-lockout-cancel";
        cancelBtn.type = "button";
        cancelBtn.className = "btn-link";
        cancelBtn.textContent = "Sign out";
        cancelBtn.addEventListener("click", () => exitToLogin());
        secondaryWrap.appendChild(cancelBtn);
    } else {
        const signInBtn = document.createElement("button");
        signInBtn.id = "mp-lockout-google-signin";
        signInBtn.type = "button";
        signInBtn.className = "btn-link";
        signInBtn.textContent = "Sign in with Google";
        signInBtn.addEventListener("click", () => {
            clearSoftLockAccessToken();
            navigate("login");
        });
        secondaryWrap.appendChild(signInBtn);
    }
    card.appendChild(secondaryWrap);

    pageDiv.appendChild(card);
    container.appendChild(pageDiv);

    const refreshLockoutCooldown = () =>
        applyCooldownUi(ctx.merged, {
            bannerHost: card,
            insertBeforeEl: errEl,
            controlsToDisable,
            gen,
        });

    refreshLockoutCooldown();
    setTimeout(() => { if (input.isConnected) input.focus(); }, 0);

    const recordLockoutScreenFailure = async (source, message) => {
        if (isOnline) {
            if (isLocalVaultSupported()) {
                const curLocal = await getLockoutState(GLOBAL_LOCKOUT_SCOPE).catch(() => createEmptyLockoutRecord());
                const synced = mergeLockoutRecords(curLocal, ctx.merged);
                await saveLockoutState(synced, GLOBAL_LOCKOUT_SCOPE).catch(() => {});
            }
            const failRes = await recordLockoutFailure(GLOBAL_LOCKOUT_SCOPE, {
                source,
                threshold: ctx.threshold || DEFAULT_MAX_FAILED_ATTEMPTS,
                nowMs: Date.now(),
            });
            const nextRec = {
                ...failRes.record,
                locked: true,
                lockedAt: ctx.merged.lockedAt || failRes.record.lockedAt || new Date(Date.now()).toISOString(),
            };
            if (isLocalVaultSupported()) {
                await saveLockoutState(nextRec, GLOBAL_LOCKOUT_SCOPE).catch(() => {});
            }
            ctx.merged = nextRec;
            ctx.driveLockout = nextRec;
            ctx.lockoutFileExisted = true;
            await persistOnlineLockoutToDrive(nextRec);
        }
        if (gen !== renderGen || !errEl.isConnected) return;
        errEl.textContent = message;
        refreshLockoutCooldown();
    };

    const verifyAndApplyOverrideCandidate = async (rawCandidate) => {
        if (!ctx.overrideFile) {
            await recordLockoutScreenFailure(
                "override",
                "No Local Override Key is configured for this account. Enter a 16-digit Recovery Code instead."
            );
            return;
        }
        let overrideCipher = ctx.overrideCipher;
        if (!overrideCipher) {
            try {
                overrideCipher = await withStatus("Loading Override Key...", () => downloadText(ctx.overrideFile.id));
                ctx.overrideCipher = overrideCipher;
            } catch (e) {
                console.error("Failed to download override.json", e);
                errEl.textContent = "Could not load your Local Override Key from Google Drive. Please try again.";
                return;
            }
        }
        let valid = false;
        try {
            valid = await withStatus("Verifying Override Key...", () => verifyOverrideKey(overrideCipher, rawCandidate));
        } catch (e) {
            console.error("Override key verification error", e);
            valid = false;
        }
        if (gen !== renderGen) return;
        if (!valid) {
            await recordLockoutScreenFailure("override", "Invalid Local Override Key.");
            return;
        }

        // Valid Override Key: clear lockout while preserving failedEvents for Intrusion Alert!
        await clearActiveLockoutPreservingEvents({
            mergedRecord: ctx.merged,
            existingAcctKey: ctx.existingAcctKey,
            lockoutFileExisted: Boolean(ctx.lockoutFileExisted || ctx.lockoutFile),
        });
        if (isLocalVaultSupported()) {
            if (ctx.existingAcctKey) {
                await setOverrideAuthorized(true, ctx.existingAcctKey).catch(() => {});
            }
            const emailScope = emailOverrideAuthScope(state.userEmail);
            if (emailScope) {
                await setOverrideAuthorized(true, emailScope).catch(() => {});
            }
        }
        if (gen !== renderGen || !container.isConnected) return;
        renderOnline(container, gen);
    };

    const submitLockoutUnlock = async (explicitCandidate = null) => {
        if (submitting) return;
        if (refreshLockoutCooldown()) return;
        errEl.textContent = "";
        recoveryActionsHost.hidden = true;
        recoveryActionsHost.textContent = "";

        if (!isOnline) {
            errEl.textContent = "Sign in with Google first to verify a Recovery Code or Local Override Key.";
            return;
        }

        const raw = explicitCandidate !== null ? String(explicitCandidate) : input.value.trim();
        if (!raw) return;

        submitting = true;
        try {
            if (explicitCandidate === null && /^\d{16}$/.test(raw)) {
                let recoveryFiles;
                try {
                    recoveryFiles = await withStatus("Checking...", () => listRecoveryFiles());
                } catch (e) {
                    console.error(e);
                    errEl.textContent = "Something went wrong. Please try again.";
                    return;
                }
                if (gen !== renderGen) return;
                if (recoveryFiles.length === 0) {
                    errEl.textContent = "No recovery codes found on this account.";
                    return;
                }
                let found;
                try {
                    found = await withStatus("Verifying...", () => findRecoveryFile(raw, recoveryFiles));
                } catch (e) {
                    console.error(e);
                    errEl.textContent = "Something went wrong. Please try again.";
                    return;
                }
                if (gen !== renderGen) return;
                if (!found) {
                    await recordLockoutScreenFailure("recovery", "Invalid recovery code");
                    return;
                }

                // Valid recovery code verified non-destructively: offer explicit Keep vs Reset choice.
                const verifiedNote = document.createElement("p");
                verifiedNote.className = "mp-lockout-verified-note";
                verifiedNote.textContent = "Recovery code verified. Choose how to proceed:";

                const keepBtn = document.createElement("button");
                keepBtn.id = "btn-lockout-clear-keep";
                keepBtn.type = "button";
                keepBtn.className = "btn btn-filled full-width";
                keepBtn.textContent = "Clear Lockout (Keep Password)";
                keepBtn.addEventListener("click", async () => {
                    keepBtn.disabled = true;
                    resetBtn.disabled = true;
                    await clearActiveLockoutPreservingEvents({
                        mergedRecord: ctx.merged,
                        existingAcctKey: ctx.existingAcctKey,
                        lockoutFileExisted: Boolean(ctx.lockoutFileExisted || ctx.lockoutFile),
                    });
                    if (gen !== renderGen || !container.isConnected) return;
                    renderOnline(container, gen);
                });

                const resetBtn = document.createElement("button");
                resetBtn.id = "btn-lockout-reset-pwd";
                resetBtn.type = "button";
                resetBtn.className = "btn btn-tonal full-width";
                resetBtn.textContent = "Reset Master Password";
                resetBtn.addEventListener("click", async () => {
                    keepBtn.disabled = true;
                    resetBtn.disabled = true;
                    await completeRecoveryCodeReset(found, recoveryFiles, {
                        clearLockoutOnSuccess: true,
                        existingAcctKey: ctx.existingAcctKey,
                        lockoutFileExisted: Boolean(ctx.lockoutFileExisted || ctx.lockoutFile),
                    });
                });

                recoveryActionsHost.textContent = "";
                recoveryActionsHost.append(verifiedNote, keepBtn, resetBtn);
                recoveryActionsHost.hidden = false;
                return;
            }

            await verifyAndApplyOverrideCandidate(raw);
        } finally {
            submitting = false;
        }
    };

    submitBtn.addEventListener("click", () => submitLockoutUnlock());
    input.addEventListener("keydown", (e) => {
        if (e.key === "Enter") submitLockoutUnlock();
    });

    if (loadKeyFileBtn && keyFileInput) {
        loadKeyFileBtn.addEventListener("click", () => {
            if (submitting || refreshLockoutCooldown()) return;
            keyFileInput.value = "";
            keyFileInput.click();
        });
        keyFileInput.addEventListener("change", async () => {
            const file = keyFileInput.files && keyFileInput.files[0];
            keyFileInput.value = "";
            if (!file) return;
            try {
                const text = await file.text();
                await submitLockoutUnlock(text);
            } catch (e) {
                console.error("Failed to read .key file", e);
                if (errEl.isConnected) errEl.textContent = "Could not read the selected .key file.";
            }
        });
    }

    if (isOnline) {
        installBackGuard();
    }
}

// ---- Online mode render -----------------------------------------------------

function renderOnline(container, gen, { notice = "" } = {}) {
    clearCooldownTimer();
    const trustOptInHtml = isLocalVaultSupported()
        ? `
                <label class="trust-optin">
                    <input id="mp-trust-device" type="checkbox" />
                    <span>Trust this device (offline read-only access)</span>
                </label>`
        : "";

    container.innerHTML = `
        <div class="page page-centered unlock-page">
            <div class="auth-card">
                <h2 class="page-heading">Unlock eNotesMgr</h2>
                <div id="mp-account-email" class="mp-account-email" hidden></div>
                <p class="muted">Enter your master password (or recovery code if you've forgotten your master password)</p>

                <div class="mp-input-wrap">
                    <input id="mp-input" type="password" class="text-input" autocomplete="off"
                           placeholder="Master password or recovery code" />
                    <button id="mp-go" type="button" class="mp-go-btn" aria-label="Unlock" title="Unlock"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6"/></svg></button>
                </div>
${trustOptInHtml}

                <div id="mp-error" class="inline-error"></div>

                <div class="button-row">
                    <button id="mp-cancel" class="btn btn-tonal">Cancel</button>
                    <button id="mp-unlock" class="btn btn-filled">Unlock</button>
                </div>

                <div class="mp-secondary-actions">
                    <button id="mp-use-another-account" type="button" class="btn-link">Use another Google account</button>
                </div>
            </div>
        </div>`;

    const card = container.querySelector(".auth-card");
    const emailEl = container.querySelector("#mp-account-email");
    if (emailEl && state.userEmail) {
        emailEl.textContent = state.userEmail;
        emailEl.hidden = false;
    }
    if (notice && emailEl) {
        const noticeEl = document.createElement("div");
        noticeEl.id = "mp-fallback-notice";
        noticeEl.className = "auth-notice is-warning";
        noticeEl.setAttribute("role", "status");
        noticeEl.textContent = notice;
        emailEl.insertAdjacentElement("afterend", noticeEl);
    }
    const input = container.querySelector("#mp-input");
    const err = container.querySelector("#mp-error");
    const trustCb = container.querySelector("#mp-trust-device");
    const unlockBtn = container.querySelector("#mp-unlock");
    const goBtn = container.querySelector("#mp-go");
    const onlineControlsToDisable = [unlockBtn, goBtn];

    let wasTrustedForThisAccount = false;
    let userToggledTrust = false;
    let trustInitDone = !trustCb || !state.userEmail;
    if (trustCb) {
        trustCb.addEventListener("change", () => { userToggledTrust = true; });
        if (state.userEmail) {
            isDeviceTrustedFor(state.userEmail)
                .then((trusted) => {
                    if (gen !== renderGen || !trustCb.isConnected) return;
                    wasTrustedForThisAccount = trusted;
                    if (!userToggledTrust) trustCb.checked = trusted;
                })
                .catch(() => {})
                .finally(() => {
                    if (gen === renderGen) trustInitDone = true;
                });
        }
    }

    const onlineLockoutCtx = {
        mode: "online",
        container,
        card,
        err,
        controlsToDisable: onlineControlsToDisable,
        gen,
        existingAcctKey: null,
        existingMeta: null,
        waRecord: null,
        threshold: DEFAULT_MAX_FAILED_ATTEMPTS,
        lockoutFile: null,
        lockoutFileExisted: false,
        overrideFile: null,
        overrideCipher: null,
        configChildren: null,
        configChildrenFetchedAt: 0,
        driveLockout: null,
        merged: createEmptyLockoutRecord(),
        initialized: false,
    };

    const onlineLockoutReady = (async () => {
        let localRec = isLocalVaultSupported()
            ? await getLockoutState(GLOBAL_LOCKOUT_SCOPE).catch(() => createEmptyLockoutRecord())
            : createEmptyLockoutRecord();

        const { accountKey, meta } = await findTrustedAccountForCurrentEmail();
        onlineLockoutCtx.existingAcctKey = accountKey;
        onlineLockoutCtx.existingMeta = meta;
        let waRecord = null;
        if (meta && meta.configCipher) {
            onlineLockoutCtx.threshold = resolveMaxFailedAttempts({
                max_failed_attempts: meta.maxFailedAttempts,
            });
            const acctRec = await getLockoutState(accountKey).catch(() => createEmptyLockoutRecord());
            localRec = mergeLockoutRecords(localRec, acctRec);
            if (accountKey && isWebAuthnSupported()) {
                waRecord = await loadWebAuthnKeyRecord(accountKey).catch(() => null);
            }
        }
        onlineLockoutCtx.waRecord = waRecord;

        let driveLockout = null;
        if (state.folders && state.folders.config) {
            try {
                const cfgChildren = await listChildren(state.folders.config);
                onlineLockoutCtx.configChildren = cfgChildren;
                onlineLockoutCtx.configChildrenFetchedAt = Date.now();
                const lf = cfgChildren.find((f) => f.name === LOCKOUT_FILE_NAME) || null;
                const of = cfgChildren.find((f) => f.name === OVERRIDE_FILE_NAME) || null;
                onlineLockoutCtx.lockoutFile = lf;
                onlineLockoutCtx.lockoutFileExisted = Boolean(lf);
                onlineLockoutCtx.overrideFile = of;
                if (lf) {
                    const txt = await downloadText(lf.id);
                    driveLockout = parseDriveLockout(txt);
                }
            } catch (e) {
                console.error("Failed to inspect Drive lockout/override state", e);
            }
        }
        onlineLockoutCtx.driveLockout = driveLockout;
        onlineLockoutCtx.merged = mergeLockoutRecords(localRec, driveLockout);
        onlineLockoutCtx.initialized = true;

        if (gen !== renderGen || !container.isConnected) return onlineLockoutCtx;

        if (onlineLockoutCtx.merged.locked) {
            renderLockoutCard(container, gen, onlineLockoutCtx);
            return onlineLockoutCtx;
        }

        const webauthnSupported = isWebAuthnSupported();
        if (waRecord && waRecord.mode === "unlock" && webauthnSupported) {
            const promptP = card.querySelector("p.muted");
            const inputWrap = card.querySelector(".mp-input-wrap");
            const trustLabel = card.querySelector(".trust-optin");
            if (promptP) promptP.hidden = true;
            if (inputWrap) inputWrap.hidden = true;
            input.hidden = true;
            input.disabled = true;
            input.value = "";
            if (trustLabel) trustLabel.hidden = true;
            unlockBtn.hidden = true;
            unlockBtn.disabled = true;

            const bioHint = document.createElement("p");
            bioHint.id = "mp-biometrics-only-hint";
            bioHint.className = "muted mp-biometrics-only-hint";
            bioHint.textContent = "Biometrics Only unlock is active on this browser.";
            err.insertAdjacentElement("beforebegin", bioHint);

            const waBtn = document.createElement("button");
            waBtn.id = "btn-webauthn-unlock";
            waBtn.type = "button";
            waBtn.className = "btn btn-filled full-width mp-webauthn-btn";
            waBtn.textContent = "Unlock with Biometrics";
            onlineControlsToDisable.push(waBtn);
            waBtn.addEventListener("click", () => {
                submitOnlineWebAuthn(waRecord, onlineLockoutCtx);
            });
            const buttonRow = card.querySelector(".button-row");
            if (buttonRow) {
                buttonRow.insertAdjacentElement("beforebegin", waBtn);
            } else {
                err.insertAdjacentElement("afterend", waBtn);
            }

            const secondaryWrap = card.querySelector(".mp-secondary-actions");
            const useAnotherBtn = card.querySelector("#mp-use-another-account");
            if (secondaryWrap) {
                const forgetBtn = document.createElement("button");
                forgetBtn.id = "mp-forget-device";
                forgetBtn.type = "button";
                forgetBtn.className = "btn-link btn-link-danger";
                forgetBtn.textContent = "Forget this device";
                forgetBtn.addEventListener("click", async () => {
                    if (submitting) return;
                    const confirmed = await showConfirm(
                        "Remove the encrypted offline vault and biometric unlock from this browser? Your notes in Google Drive are not affected.",
                        "Forget this device"
                    );
                    if (!confirmed || gen !== renderGen) return;
                    clearSoftLockAccessToken();
                    try {
                        await forgetDevice(accountKey);
                    } catch (e) {
                        console.error("Failed to forget device from online unlock", e);
                    }
                    if (gen !== renderGen || !container.isConnected) return;
                    renderOnline(container, gen, {
                        notice: "This device was forgotten. Unlock method reset to Master Password Only — enter your Master Password to continue.",
                    });
                });
                if (useAnotherBtn && useAnotherBtn.parentNode === secondaryWrap) {
                    secondaryWrap.insertBefore(forgetBtn, useAnotherBtn);
                } else {
                    secondaryWrap.appendChild(forgetBtn);
                }
            }

            if (getRemainingCooldownMs(onlineLockoutCtx.merged, Date.now()) <= 0 && waBtn.isConnected) {
                waBtn.focus();
            }
        } else if (waRecord && waRecord.mode === "2fa" && webauthnSupported) {
            const inputWrap = card.querySelector(".mp-input-wrap");
            const badge = document.createElement("div");
            badge.id = "mp-2fa-badge";
            badge.className = "mp-2fa-badge";
            badge.textContent = "2-Factor Unlock: Master Password + Biometrics required";
            if (inputWrap && inputWrap.parentNode === card) {
                card.insertBefore(badge, inputWrap);
            }
            unlockBtn.textContent = "Verify & Continue to Biometrics";
        }

        if (getRemainingCooldownMs(onlineLockoutCtx.merged, Date.now()) > 0) {
            applyCooldownUi(onlineLockoutCtx.merged, {
                bannerHost: card,
                insertBeforeEl: err,
                controlsToDisable: onlineControlsToDisable,
                gen,
            });
        }
        return onlineLockoutCtx;
    })();
    onlineLockoutCtx.readyPromise = onlineLockoutReady;

    setTimeout(() => {
        if (input.isConnected && !input.hidden && !input.disabled) input.focus();
    }, 0);

    const getTrustState = () => ({
        wasTrusted: wasTrustedForThisAccount,
        userToggled: userToggledTrust,
        initDone: trustInitDone,
    });
    const doSubmit = () => submitOnline(input, err, trustCb, getTrustState, onlineLockoutCtx);
    unlockBtn.addEventListener("click", doSubmit);
    goBtn.addEventListener("click", doSubmit);
    input.addEventListener("keydown", (e) => {
        if (e.key === "Enter") doSubmit();
    });
    container.querySelector("#mp-cancel").addEventListener("click", () => exitToLogin());
    container.querySelector("#mp-use-another-account").addEventListener("click", () => {
        clearSoftLockAccessToken();
        clearCooldownTimer();
        removeBackGuard();
        logout({
            forceLogin: true,
            notice: "Choose another Google account to sign in.",
        });
    });

    installBackGuard();
}

// ---- Trusted local (offline) mode render ------------------------------------

async function renderOffline(container, gen, { notice = "" } = {}) {
    clearCooldownTimer();
    removeOfflineEscHandler();
    let accounts = [];
    let activeKey = "primary";
    let meta = null;
    try {
        accounts = await listTrustedAccounts();
        activeKey = await getActiveAccountKey();
        if (accounts.length > 0 && !accounts.some((a) => a.accountKey === activeKey)) {
            activeKey = accounts[0].accountKey;
            await setActiveAccountKey(activeKey);
        }
        meta = await getTrustedDeviceMeta(activeKey);
    } catch (e) {
        console.error("Failed to read trusted device metadata", e);
    }
    if (gen !== renderGen || !container.isConnected) return;

    if (!meta || !meta.configCipher) {
        navigate("login");
        return;
    }
    if (isTrustedVaultExpired(meta)) {
        const ttlDays = meta.ttlDays;
        try {
            await forgetDevice(activeKey);
        } catch (_) {}
        if (gen !== renderGen) return;
        navigate("login", {
            notice: `Offline access on this device expired after ${ttlDays} days without Google sign-in. Please sign in with Google.`,
        });
        return;
    }

    state.activeAccountKey = activeKey;
    if (typeof navigator === "undefined" || navigator.onLine !== false) {
        preloadGisScript();
    }

    const threshold = resolveMaxFailedAttempts({ max_failed_attempts: meta.maxFailedAttempts });
    let localLockout = createEmptyLockoutRecord();
    try {
        localLockout = await getLockoutState(activeKey);
    } catch (_) {
        localLockout = createEmptyLockoutRecord();
    }
    if (gen !== renderGen || !container.isConnected) return;

    if (localLockout.locked) {
        renderLockoutCard(container, gen, {
            mode: "offline",
            merged: localLockout,
            threshold,
            existingAcctKey: activeKey,
            overrideFile: null,
            lockoutFile: null,
            lockoutFileExisted: false,
        });
        return;
    }

    let waRecord = null;
    try {
        waRecord = await loadWebAuthnKeyRecord(activeKey);
    } catch (_) {
        waRecord = null;
    }
    if (gen !== renderGen || !container.isConnected) return;

    container.innerHTML = `
        <div class="page page-centered unlock-page">
            <div class="auth-card">
                <h2 class="page-heading">Unlock eNotesMgr</h2>
                <div id="mp-offline-badge" class="offline-badge">Offline-ready on this device</div>
                <div id="mp-account-email" class="mp-account-email"></div>
                <p class="muted">Enter your master password to unlock your cached notes.</p>

                <div class="mp-input-wrap">
                    <input id="mp-input" type="password" class="text-input" autocomplete="off"
                           placeholder="Master password" />
                    <button id="mp-go" type="button" class="mp-go-btn" aria-label="Unlock" title="Unlock"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6"/></svg></button>
                </div>

                <div id="mp-error" class="inline-error"></div>

                <button id="mp-unlock" class="btn btn-filled full-width">Unlock</button>

                <div class="mp-secondary-actions">
                    <button id="mp-google-signin" type="button" class="btn-link">Sign in with Google</button>
                    <button id="mp-add-account" type="button" class="btn-link">Use another Google account</button>
                    <button id="mp-forget-device" type="button" class="btn-link">Forget this device</button>
                </div>
            </div>
        </div>`;

    const card = container.querySelector(".auth-card");
    const emailEl = container.querySelector("#mp-account-email");
    emailEl.textContent = meta.accountEmail || "";
    if (notice && emailEl) {
        const noticeEl = document.createElement("div");
        noticeEl.id = "mp-fallback-notice";
        noticeEl.className = "auth-notice is-warning";
        noticeEl.setAttribute("role", "status");
        noticeEl.textContent = notice;
        emailEl.insertAdjacentElement("afterend", noticeEl);
    }

    // Multi-Account / Multi-Vault Switcher (#20): render account pills when > 1 trusted accounts exist.
    if (accounts.length > 1) {
        const switcher = document.createElement("div");
        switcher.id = "mp-account-switcher";
        switcher.className = "account-switcher";
        switcher.setAttribute("role", "tablist");
        switcher.setAttribute("aria-label", "Trusted vaults");

        for (const acct of accounts) {
            const pill = document.createElement("button");
            pill.type = "button";
            const isActive = acct.accountKey === activeKey;
            pill.className = "account-pill" + (isActive ? " is-active" : "");
            pill.dataset.accountKey = acct.accountKey;
            pill.setAttribute("role", "tab");
            pill.setAttribute("aria-selected", String(isActive));

            const labelSpan = document.createElement("span");
            labelSpan.className = "account-pill-email";
            labelSpan.textContent = acct.accountEmail || acct.username || acct.accountKey;
            pill.appendChild(labelSpan);

            if (acct.pendingOutboxCount > 0) {
                const badge = document.createElement("span");
                badge.className = "account-pill-badge";
                badge.textContent = String(acct.pendingOutboxCount);
                pill.appendChild(badge);
            }

            pill.addEventListener("click", async () => {
                if (submitting || acct.accountKey === activeKey) return;
                clearSoftLockAccessToken();
                try {
                    await setActiveAccountKey(acct.accountKey);
                    state.activeAccountKey = acct.accountKey;
                } catch (e) {
                    console.error("Failed to switch active account", e);
                    return;
                }
                if (gen === renderGen && container.isConnected) {
                    renderOffline(container, gen);
                }
            });
            switcher.appendChild(pill);
        }

        card.insertBefore(switcher, emailEl);
    }

    const input = container.querySelector("#mp-input");
    const err = container.querySelector("#mp-error");
    const unlockBtn = container.querySelector("#mp-unlock");
    const goBtn = container.querySelector("#mp-go");
    const offlineControlsToDisable = [unlockBtn, goBtn];

    const offlineLockoutCtx = {
        mode: "offline",
        container,
        card,
        err,
        controlsToDisable: offlineControlsToDisable,
        gen,
        activeKey,
        threshold,
        merged: localLockout,
    };

    const webauthnSupported = isWebAuthnSupported();
    const isBiometricsOnly = Boolean(waRecord && waRecord.mode === "unlock" && webauthnSupported);
    const isTwoFactorBiometrics = Boolean(waRecord && waRecord.mode === "2fa" && webauthnSupported);

    let waBtn = null;
    if (isBiometricsOnly) {
        const promptP = card.querySelector("p.muted");
        const inputWrap = card.querySelector(".mp-input-wrap");
        if (promptP) promptP.hidden = true;
        if (inputWrap) inputWrap.hidden = true;
        input.hidden = true;
        input.disabled = true;
        unlockBtn.hidden = true;
        unlockBtn.disabled = true;

        const bioHint = document.createElement("p");
        bioHint.id = "mp-biometrics-only-hint";
        bioHint.className = "muted mp-biometrics-only-hint";
        bioHint.textContent = "Biometrics Only unlock is active on this browser.";
        err.insertAdjacentElement("beforebegin", bioHint);

        waBtn = document.createElement("button");
        waBtn.id = "btn-webauthn-unlock";
        waBtn.type = "button";
        waBtn.className = "btn btn-filled full-width mp-webauthn-btn";
        waBtn.textContent = "Unlock with Biometrics";
        offlineControlsToDisable.push(waBtn);
        waBtn.addEventListener("click", () => {
            submitOfflineWebAuthn(waRecord, activeKey, meta, err, gen, offlineLockoutCtx);
        });
        unlockBtn.insertAdjacentElement("afterend", waBtn);
    } else if (isTwoFactorBiometrics) {
        const inputWrap = card.querySelector(".mp-input-wrap");
        const badge = document.createElement("div");
        badge.id = "mp-2fa-badge";
        badge.className = "mp-2fa-badge";
        badge.textContent = "2-Factor Unlock: Master Password + Biometrics required";
        if (inputWrap && inputWrap.parentNode === card) {
            card.insertBefore(badge, inputWrap);
        }
        unlockBtn.textContent = "Verify & Continue to Biometrics";
    }

    if (getRemainingCooldownMs(localLockout, Date.now()) > 0) {
        applyCooldownUi(localLockout, {
            bannerHost: card,
            insertBeforeEl: err,
            controlsToDisable: offlineControlsToDisable,
            gen,
        });
    }

    setTimeout(() => {
        if (isBiometricsOnly) {
            if (waBtn && waBtn.isConnected && !waBtn.disabled) waBtn.focus();
        } else if (input.isConnected && !input.hidden && !input.disabled) {
            input.focus();
        }
    }, 0);

    const doSubmit = () => submitOffline(input, err, gen, activeKey, offlineLockoutCtx);
    unlockBtn.addEventListener("click", doSubmit);
    goBtn.addEventListener("click", doSubmit);
    input.addEventListener("keydown", (e) => {
        if (e.key === "Enter") doSubmit();
    });

    container.querySelector("#mp-google-signin").addEventListener("click", () => {
        clearSoftLockAccessToken();
        navigate("login");
    });

    container.querySelector("#mp-add-account").addEventListener("click", () => {
        clearSoftLockAccessToken();
        navigate("login", {
            notice: "Click Login with Google to sign in with or add another Google account.",
        });
    });

    container.querySelector("#mp-forget-device").addEventListener("click", async () => {
        const confirmed = await showConfirm(
            "Remove the encrypted offline vault and trusted-device status from this browser? Your notes in Google Drive are not affected.",
            "Forget this device"
        );
        if (!confirmed || gen !== renderGen) return;
        clearSoftLockAccessToken();
        try {
            await forgetDevice(activeKey);
        } catch (e) {
            console.error("Failed to forget device", e);
        }
        if (gen !== renderGen) return;
        const remaining = await listTrustedAccounts().catch(() => []);
        if (gen !== renderGen) return;
        if (remaining.length > 0 && container.isConnected) {
            renderOffline(container, gen);
        } else {
            logout({ forceLogin: true });
        }
    });

    offlineEscHandler = (e) => {
        if (e.key !== "Escape") return;
        if (hasOpenOverlay()) return;
        input.value = "";
        err.textContent = "";
    };
    document.addEventListener("keydown", offlineEscHandler);
}

// ---- Back / Escape guards ---------------------------------------------------

// Leaving the online unlock screen in any way other than a successful unlock invalidates auth.
function exitToLogin() {
    clearCooldownTimer();
    removeBackGuard();
    logout();
}

function installBackGuard() {
    if (backGuard) return;
    history.pushState({ mp: true }, "");
    backGuard = () => exitToLogin();
    window.addEventListener("popstate", backGuard);
    document.addEventListener("keydown", escHandler);
}

function escHandler(e) {
    if (e.key === "Escape" && !hasOpenOverlay()) exitToLogin();
}

function removeBackGuard() {
    if (backGuard) {
        window.removeEventListener("popstate", backGuard);
        document.removeEventListener("keydown", escHandler);
        backGuard = null;
    }
}

function removeOfflineEscHandler() {
    if (offlineEscHandler) {
        document.removeEventListener("keydown", offlineEscHandler);
        offlineEscHandler = null;
    }
}

// ---- Shared TOTP, WebAuthn 2FA & New-Device Override Key gates --------------

// Returns "ok" when verified, "cancelled" if the user cancelled the prompt, or
// "locked_out" when MAX_FAILED_TOTP_ATTEMPTS invalid codes were submitted.
async function verifyTotpStep(totpCfg, { isOffline, accountKey } = {}) {
    let onlineAttempts = 0;
    const period = typeof totpCfg.period === "number" && totpCfg.period > 0 ? totpCfg.period : 30;
    const digits = Number.isInteger(totpCfg.digits) && totpCfg.digits >= 1 && totpCfg.digits <= 10 ? totpCfg.digits : 6;

    const result = await showTotpPrompt({
        title: "Two-Factor Authentication",
        message: "Enter the 6-digit code from your authenticator app.",
        okLabel: "Verify",
        onVerify: async (code) => {
            let valid = false;
            try {
                valid = await verifyTotp(totpCfg.secret, code, { period, digits });
            } catch (e) {
                console.error("TOTP verification error", e);
                return { ok: false, abort: true, error: "Two-Factor Authentication error." };
            }
            if (valid) {
                if (isOffline) {
                    try { await resetFailedTotpAttempts(accountKey); } catch (_) {}
                }
                return { ok: true };
            }

            let attempts;
            if (isOffline) {
                const rec = await recordFailedTotpAttempt(accountKey);
                attempts = rec.attempts;
                await appendIntrusionEventOnly(accountKey, "totp");
            } else {
                attempts = ++onlineAttempts;
                await appendIntrusionEventOnly(GLOBAL_LOCKOUT_SCOPE, "totp");
            }

            if (attempts >= MAX_FAILED_TOTP_ATTEMPTS) {
                return { ok: false, abort: true, error: "Too many invalid codes." };
            }
            const remaining = MAX_FAILED_TOTP_ATTEMPTS - attempts;
            return {
                ok: false,
                error: `Invalid 6-digit code (${remaining} attempts remaining).`,
            };
        },
    });

    if (result === true) return "ok";
    if (result === false) return "locked_out";
    return "cancelled";
}

// Hardware 2FA prompt when WebAuthn PRF is enrolled in "2fa" mode (#7).
// Returns true when assertion succeeds, false when cancelled.
async function verifyWebAuthn2faStep(waRecord, expectedEmail) {
    const body = document.createElement("div");
    body.id = "webauthn-2fa-modal";
    body.className = "modal-text";

    const msg = document.createElement("p");
    msg.textContent = "Touch your security key or verify with your passkey / fingerprint to complete Hardware 2FA.";
    body.appendChild(msg);

    const errEl = document.createElement("div");
    errEl.id = "webauthn-2fa-error";
    errEl.className = "inline-error";
    body.appendChild(errEl);

    let verifying = false;
    const onVerify = () => {
        if (verifying) return undefined;
        verifying = true;
        errEl.textContent = "";
        return (async () => {
            try {
                const res = await assertWebAuthnPrf(waRecord, { expectedEmail });
                if (res && res.mode === "2fa" && res.verified === true) {
                    return true;
                }
                verifying = false;
                errEl.textContent = "Hardware 2FA verification failed. Please try again.";
                return undefined;
            } catch (e) {
                verifying = false;
                if (e && e.code === "PRF_UNSUPPORTED") {
                    errEl.textContent = e.message;
                } else if (e && (e.name === "NotAllowedError" || e.code === "WEBAUTHN_CANCELLED")) {
                    errEl.textContent = "Passkey prompt was cancelled. Tap Verify with Passkey to try again.";
                } else {
                    errEl.textContent = (e && e.message) || "Hardware 2FA verification failed. Please try again.";
                }
                return undefined;
            }
        })();
    };

    const res = await buildModal({
        title: "Hardware 2FA Required",
        body,
        buttons: [
            { label: "Cancel", value: false, variant: "btn-tonal", isCancel: true },
            { label: "Verify with Passkey", variant: "btn-filled", primary: true, onClick: onVerify },
        ],
    });
    return res === true;
}

// Optional New-Device Override Key gate when settings.require_override_on_new_device === true.
// Returns true when verified, false when cancelled.
async function verifyNewDeviceOverrideStep(overrideCipher) {
    const body = document.createElement("div");
    body.id = "mp-new-device-override-modal";
    body.className = "modal-text";

    const msg = document.createElement("p");
    msg.textContent =
        "This account requires your 32-character Local Override Key (or .key file) once to authorize this untrusted browser.";
    body.appendChild(msg);

    const input = document.createElement("input");
    input.id = "mp-new-device-override-input";
    input.type = "text";
    input.className = "text-input";
    input.autocomplete = "off";
    input.spellcheck = false;
    input.placeholder = "Enter 32-char Local Override Key";
    body.appendChild(input);

    const keyFileRow = document.createElement("div");
    keyFileRow.className = "mp-override-keyfile-row";

    const loadKeyBtn = document.createElement("button");
    loadKeyBtn.id = "btn-new-device-load-keyfile";
    loadKeyBtn.type = "button";
    loadKeyBtn.className = "btn btn-tonal btn-sm";
    loadKeyBtn.textContent = "Load .key file";

    const keyFileInput = document.createElement("input");
    keyFileInput.id = "mp-new-device-keyfile-input";
    keyFileInput.type = "file";
    keyFileInput.accept = ".key,.txt";
    keyFileInput.hidden = true;

    keyFileRow.append(loadKeyBtn, keyFileInput);
    body.appendChild(keyFileRow);

    const errEl = document.createElement("div");
    errEl.id = "mp-new-device-override-error";
    errEl.className = "inline-error";
    body.appendChild(errEl);

    setTimeout(() => { if (input.isConnected) input.focus(); }, 0);

    let verifying = false;
    let pendingFileText = null;
    const onVerify = () => {
        if (verifying) return undefined;
        const candidate = pendingFileText !== null ? pendingFileText : input.value.trim();
        pendingFileText = null;
        if (!candidate) {
            errEl.textContent = "Please enter your Local Override Key or load a .key file.";
            input.focus();
            return undefined;
        }
        verifying = true;
        errEl.textContent = "";
        return (async () => {
            try {
                const ok = await verifyOverrideKey(overrideCipher, candidate);
                if (ok) return true;
                verifying = false;
                errEl.textContent = "Invalid Local Override Key. Please try again.";
                input.focus();
                return undefined;
            } catch (e) {
                verifying = false;
                errEl.textContent = "Could not verify Local Override Key. Please try again.";
                return undefined;
            }
        })();
    };

    const modalPromise = buildModal({
        title: "New Device Authorization",
        body,
        buttons: [
            { label: "Cancel", value: false, variant: "btn-tonal", isCancel: true },
            { label: "Verify & Authorize", variant: "btn-filled", primary: true, onClick: onVerify },
        ],
    });

    const clickVerifyBtn = () => {
        const card = input.closest(".modal-card");
        const okBtn = card && card.querySelectorAll(".modal-actions .btn")[1];
        if (okBtn && !okBtn.disabled) okBtn.click();
    };

    input.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
            e.preventDefault();
            clickVerifyBtn();
        }
    });

    loadKeyBtn.addEventListener("click", () => {
        if (verifying) return;
        keyFileInput.value = "";
        keyFileInput.click();
    });
    keyFileInput.addEventListener("change", async () => {
        const file = keyFileInput.files && keyFileInput.files[0];
        keyFileInput.value = "";
        if (!file) return;
        try {
            pendingFileText = await file.text();
            clickVerifyBtn();
        } catch (_) {
            pendingFileText = null;
            errEl.textContent = "Could not read the selected .key file.";
        }
    });

    const res = await modalPromise;
    return res === true;
}

// ---- Online submission ------------------------------------------------------

async function submitOnline(input, err, trustCb, getTrustState, onlineLockoutCtx) {
    if (submitting) return;
    err.textContent = "";
    const value = input.value;
    if (!value) return; // empty: do nothing

    submitting = true;
    try {
        if (onlineLockoutCtx && onlineLockoutCtx.readyPromise) {
            await onlineLockoutCtx.readyPromise;
        }
        if (onlineLockoutCtx && onlineLockoutCtx.gen !== renderGen) return;

        if (onlineLockoutCtx && onlineLockoutCtx.merged && onlineLockoutCtx.merged.locked) {
            renderLockoutCard(onlineLockoutCtx.container, onlineLockoutCtx.gen, onlineLockoutCtx);
            return;
        }
        if (onlineLockoutCtx && onlineLockoutCtx.merged) {
            const inCooldown = applyCooldownUi(onlineLockoutCtx.merged, {
                bannerHost: onlineLockoutCtx.card,
                insertBeforeEl: err,
                controlsToDisable: onlineLockoutCtx.controlsToDisable,
                gen: onlineLockoutCtx.gen,
            });
            if (inCooldown) return;
        }

        // Defense-in-depth: refuse Master Password bypass when strict Biometrics Only is active.
        if (
            onlineLockoutCtx &&
            onlineLockoutCtx.waRecord &&
            onlineLockoutCtx.waRecord.mode === "unlock" &&
            isWebAuthnSupported()
        ) {
            err.textContent = "Biometrics Only unlock is active on this device. Use Unlock with Biometrics.";
            return;
        }

        // Exactly 16 digits (numbers only) means a recovery code. Anything with a
        // non-digit character — or any other length — is treated as a master password.
        const isRecoveryCode = /^\d{16}$/.test(value);
        if (isRecoveryCode) {
            await handleRecoveryCode(value, err, onlineLockoutCtx);
        } else {
            await handleMasterPassword(value, err, trustCb, getTrustState, onlineLockoutCtx);
        }
    } finally {
        submitting = false;
    }
}

// Load and decrypt config.json. Normally there is exactly one (unchanged path).
// If duplicates exist (Drive allows same-named files), be careful - one of them
// may be the ONLY key to the user's notes (see instructions/data-storage.md):
//   - use the copy whose file password actually opens the existing notes
//     (else the oldest by DateTimeCreated, else the first);
//   - delete only EXACT duplicates of it (same file password);
//   - never delete a copy that doesn't open with this master password, or that
//     holds a different file password.
// Returns { configJson, configCipher, otherOpenedKeys }, or throws NO_CONFIG / DECRYPT_FAILED.
async function loadConfigJson(masterPassword, cachedConfigChildren = null) {
    const allConfigChildren = Array.isArray(cachedConfigChildren)
        ? cachedConfigChildren
        : await listChildren(state.folders.config);
    const configFiles = allConfigChildren.filter((f) => f && f.name === CONFIG_FILE_NAME);

    if (configFiles.length === 0) throw new Error("NO_CONFIG");

    if (configFiles.length === 1) {
        const cipher = await downloadText(configFiles[0].id);
        try {
            const json = JSON.parse(decryptData(cipher, masterPassword));
            return { configJson: json, configCipher: cipher, otherOpenedKeys: [] };
        } catch (_) {
            throw new Error("DECRYPT_FAILED");
        }
    }

    // Several copies: which ones open with this master password?
    const opened = [];
    for (const f of configFiles) {
        try {
            const cipher = await downloadText(f.id);
            const json = JSON.parse(decryptData(cipher, masterPassword));
            if (json && typeof json.file_password === "string" && json.file_password) {
                opened.push({ file: f, json, cipher });
            }
        } catch (_) {
            /* not this password's copy - left alone */
        }
    }
    if (opened.length === 0) throw new Error("DECRYPT_FAILED"); // keep all, delete none

    const keeper = await pickConfigToUse(opened);

    for (const o of opened) {
        if (o !== keeper && o.json.file_password === keeper.json.file_password) {
            try {
                await deleteFile(o.file.id); // an exact duplicate: safe to remove
            } catch (delErr) {
                console.error("Failed to delete duplicate config.json", delErr);
            }
        }
    }
    const otherOpenedKeys = [
        ...new Set(
            opened
                .filter((o) => o.json.file_password !== keeper.json.file_password)
                .map((o) => o.json.file_password)
        ),
    ];
    return { configJson: keeper.json, configCipher: keeper.cipher, otherOpenedKeys };
}

// Of several config.json copies that open with the master password, the one to
// use: the one whose file password opens the existing notes (up to 5 notes are
// tried); otherwise the oldest (DateTimeCreated); otherwise the first.
async function pickConfigToUse(opened) {
    const byAge = [...opened].sort((a, b) =>
        ((a.file.appProperties || {}).DateTimeCreated || "9999").localeCompare((b.file.appProperties || {}).DateTimeCreated || "9999"));
    const distinctKeys = [...new Set(opened.map((o) => o.json.file_password))];
    if (distinctKeys.length === 1) return byAge[0];

    const notes = (await listChildren(state.folders.entries)).slice(0, 5);
    for (const note of notes) {
        let cipher;
        try { cipher = await downloadText(note.id); } catch (_) { continue; }
        const opens = distinctKeys.filter((key) => {
            try { decryptData(cipher, key); return true; } catch (_) { return false; }
        });
        if (opens.length === 1) return byAge.find((o) => o.json.file_password === opens[0]);
    }
    return byAge[0];
}

async function recordOnlineFailureAndUpdateUi(onlineLockoutCtx, { source, err, baseErrorMessage, appendRemaining = false }) {
    const threshold = (onlineLockoutCtx && onlineLockoutCtx.threshold) || DEFAULT_MAX_FAILED_ATTEMPTS;
    if (isLocalVaultSupported() && onlineLockoutCtx && onlineLockoutCtx.merged) {
        const curLocal = await getLockoutState(GLOBAL_LOCKOUT_SCOPE).catch(() => createEmptyLockoutRecord());
        const synced = mergeLockoutRecords(curLocal, onlineLockoutCtx.merged);
        if (
            synced.failedAttempts !== curLocal.failedAttempts ||
            synced.locked !== curLocal.locked ||
            synced.cooldownUntil !== curLocal.cooldownUntil ||
            synced.failedEvents.length !== curLocal.failedEvents.length
        ) {
            await saveLockoutState(synced, GLOBAL_LOCKOUT_SCOPE).catch(() => {});
        }
    }

    const failRes = await recordLockoutFailure(GLOBAL_LOCKOUT_SCOPE, {
        source,
        threshold,
        nowMs: Date.now(),
    });
    const nextRec = failRes.record;

    if (onlineLockoutCtx) {
        onlineLockoutCtx.merged = nextRec;
        onlineLockoutCtx.driveLockout = nextRec;
        onlineLockoutCtx.lockoutFileExisted = true;
    }

    await persistOnlineLockoutToDrive(nextRec);

    if (failRes.thresholdReached || nextRec.locked) {
        if (onlineLockoutCtx && onlineLockoutCtx.existingAcctKey) {
            try {
                await forgetDevice(onlineLockoutCtx.existingAcctKey);
            } catch (_) {}
            onlineLockoutCtx.existingAcctKey = null;
            onlineLockoutCtx.existingMeta = null;
        }
        if (onlineLockoutCtx && onlineLockoutCtx.container && onlineLockoutCtx.container.isConnected) {
            renderLockoutCard(onlineLockoutCtx.container, onlineLockoutCtx.gen, onlineLockoutCtx);
        }
        return;
    }

    if (err && err.isConnected) {
        if (appendRemaining && nextRec.failedAttempts >= 2) {
            const rem = Math.max(0, threshold - nextRec.failedAttempts);
            err.textContent = `${baseErrorMessage} (${rem} ${rem === 1 ? "attempt" : "attempts"} remaining before lockout).`;
        } else {
            err.textContent = baseErrorMessage;
        }
    }

    if (failRes.cooldownMs > 0 && onlineLockoutCtx && onlineLockoutCtx.card && onlineLockoutCtx.card.isConnected) {
        applyCooldownUi(nextRec, {
            bannerHost: onlineLockoutCtx.card,
            insertBeforeEl: err,
            controlsToDisable: onlineLockoutCtx.controlsToDisable,
            gen: onlineLockoutCtx.gen,
        });
    }
}

async function handleMasterPassword(masterPassword, err, trustCb, getTrustState, onlineLockoutCtx) {
    let cfg;
    let configCipher;
    let settings = { ...DEFAULT_SETTINGS };
    let settingsCipher = null;

    try {
        await withStatus("Unlocking...", async () => {
            const freshCfgChildren =
                onlineLockoutCtx &&
                Array.isArray(onlineLockoutCtx.configChildren) &&
                Date.now() - (onlineLockoutCtx.configChildrenFetchedAt || 0) < 10_000 &&
                onlineLockoutCtx.configChildren.some((f) => f && f.name === CONFIG_FILE_NAME)
                    ? onlineLockoutCtx.configChildren
                    : null;
            const cfgChildren = freshCfgChildren || (await listChildren(state.folders.config));
            const sf = cfgChildren.find((f) => f && f.name === SETTINGS_FILE_NAME) || null;
            const settingsDownloadP = sf
                ? downloadText(sf.id).then(
                      (cipher) => ({ ok: true, cipher }),
                      (dlErr) => ({ ok: false, error: dlErr })
                  )
                : Promise.resolve(null);

            const loaded = await loadConfigJson(masterPassword, cfgChildren);
            cfg = loaded.configJson;
            configCipher = loaded.configCipher;
            const otherOpenedKeys = loaded.otherOpenedKeys;

            // Fail-closed settings.json loading: if settings.json exists on Drive,
            // it MUST download and decrypt cleanly so TOTP can never be silently dropped.
            if (sf) {
                const settingsDl = await settingsDownloadP;
                if (!settingsDl || !settingsDl.ok) {
                    console.error("Failed to download settings.json", settingsDl && settingsDl.error);
                    throw new Error("SETTINGS_LOAD_FAILED");
                }
                settingsCipher = settingsDl.cipher;
                try {
                    settings = JSON.parse(decryptData(settingsCipher, cfg.file_password));
                } catch (decErr) {
                    // Only tolerate unreadable settings.json when duplicate config.json
                    // copies with different keys exist and settings.json provably decrypts
                    // with one of those other keys without TOTP enabled (accidental re-setup).
                    let matchedNonTotpOtherKey = false;
                    for (const otherKey of otherOpenedKeys) {
                        try {
                            const otherSettings = JSON.parse(decryptData(settingsCipher, otherKey));
                            if (!(otherSettings && otherSettings.totp && otherSettings.totp.enabled)) {
                                matchedNonTotpOtherKey = true;
                                break;
                            }
                        } catch (_) {}
                    }
                    if (matchedNonTotpOtherKey) {
                        console.error("Could not read settings with keeper key; using defaults", decErr);
                        settings = { ...DEFAULT_SETTINGS };
                        settingsCipher = null;
                    } else {
                        console.error("Failed to decrypt settings.json", decErr);
                        throw new Error("SETTINGS_LOAD_FAILED");
                    }
                }
            }
        });
    } catch (e) {
        if (e.message === "DECRYPT_FAILED") {
            const duressAcctKey =
                (onlineLockoutCtx && onlineLockoutCtx.existingAcctKey) ||
                (await findTrustedAccountForCurrentEmail()).accountKey;
            if (duressAcctKey && (await tryDuressWipe(masterPassword, duressAcctKey))) {
                return;
            }
            await recordOnlineFailureAndUpdateUi(onlineLockoutCtx, {
                source: "online",
                err,
                baseErrorMessage: "Decryption failed. Please check your master password",
                appendRemaining: true,
            });
        } else if (e.message === "NO_CONFIG") {
            err.textContent = "Your config file is missing. Enter one of your recovery codes to restore access to your notes.";
        } else if (e.message === "SETTINGS_LOAD_FAILED") {
            err.textContent = "Could not load your encrypted settings from Google Drive. Please try again.";
        } else {
            console.error(e);
            err.textContent = "Something went wrong. Please try again.";
        }
        return;
    }

    // Look up whether this account already has an isolated trusted slot on this browser.
    let existingAcctKey = null;
    let existingMeta = null;
    if (isLocalVaultSupported() && state.userEmail) {
        try {
            const accounts = await listTrustedAccounts();
            const match = accounts.find(
                (a) => a.accountEmail && a.accountEmail.toLowerCase() === state.userEmail.toLowerCase()
            );
            if (match) {
                existingAcctKey = match.accountKey;
                existingMeta = await getTrustedDeviceMeta(existingAcctKey);
            }
        } catch (_) {}
    }

    const trustedForThis = Boolean(existingMeta && existingMeta.configCipher);
    let revokedRemotely = Boolean(
        trustedForThis &&
        typeof settings?.device_epoch === "number" &&
        (existingMeta.deviceEpoch || 0) < settings.device_epoch
    );
    if (trustedForThis && !revokedRemotely && existingAcctKey) {
        const revCheck = await isDeviceRevoked(settings, existingAcctKey).catch(() => ({
            revoked: false,
            reason: null,
        }));
        if (revCheck && revCheck.revoked) {
            revokedRemotely = true;
        } else {
            const browserDevId = await getBrowserDeviceId().catch(() => null);
            const policyRev = isDeviceRevokedBySettings(settings, {
                deviceId: existingMeta?.deviceId || null,
                browserDeviceId: browserDevId,
                deviceEpoch: existingMeta?.deviceEpoch || 0,
            });
            if (policyRev.revoked) {
                revokedRemotely = true;
            }
        }
    }

    // Optional New-Device Local Override Key gate BEFORE granting access on untrusted browsers.
    const emailScope = emailOverrideAuthScope(state.userEmail);
    const overrideAuthScope = existingAcctKey || emailScope || "primary";
    let overrideAuthorizedNow = false;
    if (settings && settings.require_override_on_new_device === true) {
        let overrideFile = onlineLockoutCtx ? onlineLockoutCtx.overrideFile : null;
        if (!overrideFile && state.folders && state.folders.config) {
            overrideFile = await findChild(state.folders.config, OVERRIDE_FILE_NAME).catch(() => null);
            if (onlineLockoutCtx) onlineLockoutCtx.overrideFile = overrideFile;
        }
        if (overrideFile) {
            // When revokedRemotely is true, force alreadyAuthorized = false so stale
            // override_auth flags cannot bypass the New-Device Override Key gate.
            let alreadyAuthorized = Boolean(trustedForThis && !revokedRemotely);
            if (!alreadyAuthorized && !revokedRemotely && isLocalVaultSupported()) {
                alreadyAuthorized =
                    (await isOverrideAuthorized(overrideAuthScope).catch(() => false)) ||
                    (emailScope ? await isOverrideAuthorized(emailScope).catch(() => false) : false);
            }
            if (!alreadyAuthorized) {
                let overrideCipher = onlineLockoutCtx ? onlineLockoutCtx.overrideCipher : null;
                if (!overrideCipher) {
                    try {
                        overrideCipher = await withStatus("Loading security check...", () =>
                            downloadText(overrideFile.id)
                        );
                        if (onlineLockoutCtx) onlineLockoutCtx.overrideCipher = overrideCipher;
                    } catch (dlErr) {
                        console.error("Failed to download override.json", dlErr);
                        err.textContent = "Could not load your Local Override Key from Google Drive. Please try again.";
                        return;
                    }
                }
                const overrideOk = await verifyNewDeviceOverrideStep(overrideCipher);
                if (!overrideOk) return;
                overrideAuthorizedNow = true;
                if (isLocalVaultSupported()) {
                    await setOverrideAuthorized(true, overrideAuthScope).catch(() => {});
                    if (emailScope && emailScope !== overrideAuthScope) {
                        await setOverrideAuthorized(true, emailScope).catch(() => {});
                    }
                }
            }
        }
    }

    // TOTP gate BEFORE assigning state.configJson / state.settingsJson.
    const totpEnabled = Boolean(settings && settings.totp && settings.totp.enabled);
    if (totpEnabled) {
        if (!settings.totp.secret) {
            err.textContent = "Two-Factor Authentication settings are invalid. Please use a recovery code to restore access.";
            return;
        }
        const totpOutcome = await verifyTotpStep(settings.totp, { isOffline: false });
        if (totpOutcome === "locked_out") {
            await showAlert("Too many invalid 2FA codes. Please unlock again.", "Two-Factor Authentication");
            exitToLogin();
            return;
        }
        if (totpOutcome !== "ok") {
            return; // cancelled: do not populate state or navigate
        }
    }

    // Hardware 2FA gate (#7) when enrolled in "2fa" mode on this trusted browser.
    if (existingAcctKey && !revokedRemotely) {
        let waRecord = null;
        try {
            waRecord = await loadWebAuthnKeyRecord(existingAcctKey);
        } catch (_) {
            waRecord = null;
        }
        if (waRecord && waRecord.mode === "2fa") {
            if (!isWebAuthnSupported()) {
                err.textContent = "Hardware 2FA passkey is required but WebAuthn is not supported in this browser.";
                return;
            }
            const ok2fa = await verifyWebAuthn2faStep(waRecord, state.userEmail);
            if (!ok2fa) return;
        }
    }

    // Legitimate unlock succeeded: collect any failed-attempt intrusion events
    // (including surviving local offline wipe events) and clear active lockouts.
    let combinedLockout = onlineLockoutCtx
        ? onlineLockoutCtx.merged
        : createEmptyLockoutRecord();
    let localAcctScopeForEvents = existingAcctKey;
    if (isLocalVaultSupported()) {
        const freshGlobal = await getLockoutState(GLOBAL_LOCKOUT_SCOPE).catch(() => createEmptyLockoutRecord());
        combinedLockout = mergeLockoutRecords(combinedLockout, freshGlobal);
        if (!localAcctScopeForEvents) {
            localAcctScopeForEvents = await getActiveAccountKey().catch(() => "primary");
        }
        if (localAcctScopeForEvents) {
            const acctLockout = await getLockoutState(localAcctScopeForEvents).catch(() => createEmptyLockoutRecord());
            combinedLockout = mergeLockoutRecords(combinedLockout, acctLockout);
        }
    }

    state.mode = "online";
    state.configJson = cfg;
    state.settingsJson = settings;
    state.totpVerified = totpEnabled;
    state.shoulderSurfing = Boolean(settings && settings.shoulder_surfing_default === true);
    state.offlineOutboxEnabled = Boolean(settings && settings.offline_edit_outbox);
    state.pendingOutboxCount = 0;

    if (combinedLockout.failedEvents.length > 0) {
        state.intrusionAlerts = combinedLockout.failedEvents;
        state.intrusionScopeKey = localAcctScopeForEvents || GLOBAL_LOCKOUT_SCOPE;
    } else {
        state.intrusionAlerts = [];
        state.intrusionScopeKey = null;
    }

    await clearActiveLockoutPreservingEvents({
        mergedRecord: combinedLockout,
        existingAcctKey: localAcctScopeForEvents,
        lockoutFileExisted: Boolean(onlineLockoutCtx && onlineLockoutCtx.lockoutFileExisted),
    });

    // Handle optional trusted-device offline cache sync or removal (isolated per account).
    if (isLocalVaultSupported()) {
        const trustState = typeof getTrustState === "function"
            ? getTrustState()
            : { wasTrusted: false, userToggled: false, initDone: true };
        const trustChecked = Boolean(
            trustCb && (trustCb.checked || (!trustState.initDone && !trustState.userToggled && trustedForThis))
        );

        // Belt-and-suspenders key-rotation cleanup: when !trustChecked (or if Drive listing
        // fails before syncVaultFromDrive runs), probe the cached manifest/settings so a rotated
        // file_password still purges stale passkeys and undecryptable outbox ops immediately.
        const purgeStaleIfLocalKeyRotated = async () => {
            if (revokedRemotely || !existingAcctKey || !trustedForThis) return;
            let localKeyRotated = false;
            try {
                const cachedManifest = await readDecryptedManifest(cfg.file_password, existingAcctKey);
                if (!cachedManifest && existingMeta && existingMeta.settingsCipher) {
                    decryptData(existingMeta.settingsCipher, cfg.file_password);
                }
            } catch (_) {
                localKeyRotated = true;
            }
            if (localKeyRotated) {
                await deleteWebAuthnKeyRecord(existingAcctKey).catch(() => {});
                await clearOfflineOutbox(existingAcctKey).catch(() => {});
            }
        };

        if (trustChecked) {
            let reachedSyncVault = false;
            try {
                let acctKey;
                try {
                    acctKey = existingAcctKey || (await resolveAccountKeyForEmail(state.userEmail));
                    if (revokedRemotely) {
                        await forgetDevice(acctKey);
                    }
                } catch (dbErr) {
                    if (dbErr && typeof dbErr === "object" && !dbErr.syncStep) {
                        dbErr.syncStep = "openDb";
                    }
                    throw dbErr;
                }
                let syncResult = null;
                await withStatus("Syncing offline vault...", async () => {
                    let entriesList;
                    let entriesFetchedAt = 0;
                    try {
                        entriesList = await listChildrenForSync(state.folders.entries);
                        entriesFetchedAt = Date.now();
                    } catch (listErr) {
                        if (listErr && typeof listErr === "object" && !listErr.syncStep) {
                            listErr.syncStep = "listEntries";
                        }
                        throw listErr;
                    }
                    state.prefetchedEntries = {
                        entries: entriesList,
                        folderId: state.folders.entries,
                        fetchedAt: entriesFetchedAt,
                    };
                    reachedSyncVault = true;
                    syncResult = await syncVaultFromDrive({
                        accountKey: acctKey,
                        filePassword: cfg.file_password,
                        configCipher,
                        settingsCipher,
                        settingsJson: settings,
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
                        totpEnabled,
                    });
                });
                if (overrideAuthorizedNow) {
                    await setOverrideAuthorized(true, acctKey).catch(() => {});
                    if (emailScope && emailScope !== acctKey) {
                        await setOverrideAuthorized(true, emailScope).catch(() => {});
                    }
                }
                await setActiveAccountKey(acctKey);
                state.activeAccountKey = acctKey;
                state.trustedDevice = true;
                state.lastSyncAt = Date.now();
                state.pendingOutboxCount = await countOfflineOutboxOps(acctKey).catch(() => 0);

                if (syncResult && syncResult.deviceId) {
                    await registerCurrentTrustedDeviceOnDrive({
                        deviceId: syncResult.deviceId,
                        label: syncResult.deviceLabel || undefined,
                        epoch: typeof settings?.device_epoch === "number" ? settings.device_epoch : 0,
                        accountKey: acctKey,
                    }).catch((regErr) => {
                        console.error("Failed to register trusted device on unlock", regErr);
                    });
                }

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
                } else if (revokedRemotely) {
                    await flashStatus("This device was revoked remotely — refreshed offline cache.");
                }
            } catch (syncErr) {
                console.error("Initial offline vault sync failed", syncErr);
                if (!reachedSyncVault) {
                    await purgeStaleIfLocalKeyRotated();
                }
                state.trustedDevice = revokedRemotely ? false : trustedForThis;
                state.lastSyncAt = !revokedRemotely && trustedForThis ? existingMeta.lastSyncAt : null;
                if (existingAcctKey && state.trustedDevice) {
                    state.activeAccountKey = existingAcctKey;
                }
                const reason = formatSafeSyncError(syncErr);
                await showAlert(
                    `Could not finish syncing the offline vault right now (${reason}). You are signed in online and can retry syncing from Settings.`,
                    "Offline sync incomplete"
                );
            }
        } else {
            await purgeStaleIfLocalKeyRotated();
            if (existingAcctKey && (revokedRemotely || trustedForThis || trustState.wasTrusted)) {
                try {
                    await forgetDevice(existingAcctKey);
                } catch (forgetErr) {
                    console.error("Failed to forget device on untrust", forgetErr);
                }
                if (overrideAuthorizedNow && emailScope) {
                    await setOverrideAuthorized(true, emailScope).catch(() => {});
                }
                state.trustedDevice = false;
                state.lastSyncAt = null;
            } else {
                state.trustedDevice = false;
                state.lastSyncAt = null;
            }
        }
    }

    clearCooldownTimer();
    removeBackGuard();
    applyTheme();
    applyNoteFontSize();
    navigate("main");
    await maybeShowRecoveryReminder();
}

async function submitOnlineWebAuthn(waRecord, onlineLockoutCtx) {
    if (submitting) return;
    const { container, card, err, gen, existingAcctKey, existingMeta } = onlineLockoutCtx;
    err.textContent = "";

    submitting = true;
    try {
        if (onlineLockoutCtx.readyPromise) {
            await onlineLockoutCtx.readyPromise;
        }
        if (gen !== renderGen) return;

        if (onlineLockoutCtx.merged && onlineLockoutCtx.merged.locked) {
            renderLockoutCard(container, gen, onlineLockoutCtx);
            return;
        }
        if (onlineLockoutCtx.merged) {
            const inCooldown = applyCooldownUi(onlineLockoutCtx.merged, {
                bannerHost: card,
                insertBeforeEl: err,
                controlsToDisable: onlineLockoutCtx.controlsToDisable,
                gen,
            });
            if (inCooldown) return;
        }

        // 1. Assert WebAuthn PRF to unwrap file_password.
        let assertion;
        try {
            assertion = await assertWebAuthnPrf(waRecord, { expectedEmail: state.userEmail });
        } catch (e) {
            if (gen !== renderGen) return;
            if (e && (e.name === "NotAllowedError" || e.code === "WEBAUTHN_CANCELLED")) {
                err.textContent = "Biometric unlock cancelled. Tap Unlock with Biometrics to try again.";
                return;
            }
            if (
                e &&
                (e.code === "PRF_UNSUPPORTED" ||
                    e.code === "INVALID_PAYLOAD" ||
                    e.code === "INVALID_RECORD" ||
                    e.name === "OperationError")
            ) {
                if (existingAcctKey) {
                    await deleteWebAuthnKeyRecord(existingAcctKey).catch(() => {});
                }
                if (gen === renderGen && container.isConnected) {
                    submitting = false;
                    renderOnline(container, gen, {
                        notice: "Passkey PRF is unavailable on this browser. Unlock method reverted to Master Password Only — enter your Master Password to unlock.",
                    });
                }
                return;
            }
            err.textContent = "Biometric unlock failed. Tap Unlock with Biometrics to try again.";
            return;
        }
        if (gen !== renderGen) return;

        const fp = assertion && assertion.filePassword;
        if (typeof fp !== "string" || !fp.length) {
            if (existingAcctKey) {
                await deleteWebAuthnKeyRecord(existingAcctKey).catch(() => {});
            }
            if (gen === renderGen && container.isConnected) {
                submitting = false;
                renderOnline(container, gen, {
                    notice: "Passkey did not return a valid vault key. Unlock method reverted to Master Password Only — enter your Master Password to unlock.",
                });
            }
            return;
        }

        // 2. Inspect Drive Config folder & fail-closed decrypt settings.json with unwrapped fp.
        let configCipher = null;
        let settings = { ...DEFAULT_SETTINGS };
        let settingsCipher = null;
        try {
            await withStatus("Unlocking...", async () => {
                await cryptoReady;
                const freshCfgChildren =
                    Array.isArray(onlineLockoutCtx.configChildren) &&
                    Date.now() - (onlineLockoutCtx.configChildrenFetchedAt || 0) < 10_000 &&
                    onlineLockoutCtx.configChildren.some((f) => f && f.name === CONFIG_FILE_NAME)
                        ? onlineLockoutCtx.configChildren
                        : null;
                const cfgChildren = freshCfgChildren || (await listChildren(state.folders.config));
                const cf = cfgChildren.find((f) => f && f.name === CONFIG_FILE_NAME) || null;
                const sf = cfgChildren.find((f) => f && f.name === SETTINGS_FILE_NAME) || null;
                if (!cf) throw new Error("NO_CONFIG");

                const [dlConfigCipher, dlSettingsCipher] = await Promise.all([
                    downloadText(cf.id),
                    sf ? downloadText(sf.id) : Promise.resolve(null),
                ]);
                configCipher = dlConfigCipher;

                if (sf) {
                    if (typeof dlSettingsCipher !== "string") {
                        throw new Error("SETTINGS_LOAD_FAILED");
                    }
                    settingsCipher = dlSettingsCipher;
                    try {
                        settings = JSON.parse(decryptData(settingsCipher, fp));
                    } catch (decErr) {
                        console.error("Failed to decrypt Drive settings.json with passkey key", decErr);
                        throw new Error("CLOUD_KEY_ROTATED");
                    }
                } else if (existingMeta && existingMeta.settingsCipher) {
                    try {
                        settings = JSON.parse(decryptData(existingMeta.settingsCipher, fp));
                    } catch (decErr) {
                        console.error("Failed to decrypt cached settings with passkey key", decErr);
                        throw new Error("CLOUD_KEY_ROTATED");
                    }
                } else if (existingAcctKey) {
                    const manifest = await readDecryptedManifest(fp, existingAcctKey);
                    if (!manifest) throw new Error("CLOUD_KEY_ROTATED");
                }
            });
        } catch (e) {
            if (gen !== renderGen) return;
            if (e && e.message === "CLOUD_KEY_ROTATED") {
                if (existingAcctKey) {
                    await deleteWebAuthnKeyRecord(existingAcctKey).catch(() => {});
                }
                if (gen === renderGen && container.isConnected) {
                    submitting = false;
                    renderOnline(container, gen, {
                        notice: "Your cloud vault key changed on another device. Unlock method reverted to Master Password Only — enter your Master Password to unlock and re-enroll.",
                    });
                }
                return;
            }
            if (e && e.message === "NO_CONFIG") {
                if (existingAcctKey) {
                    await deleteWebAuthnKeyRecord(existingAcctKey).catch(() => {});
                }
                if (gen === renderGen && container.isConnected) {
                    submitting = false;
                    renderOnline(container, gen, {
                        notice: "Your config file is missing on Google Drive. Enter one of your recovery codes to restore access to your notes.",
                    });
                }
                return;
            }
            console.error("Online biometric unlock Drive error", e);
            err.textContent = "Could not reach Google Drive to verify your vault. Check your connection and tap Unlock with Biometrics to retry.";
            return;
        }
        if (gen !== renderGen) return;

        // 3. Remote device revocation check: a revoked browser cannot unlock with its local passkey.
        const trustedForThis = Boolean(existingMeta && existingMeta.configCipher);
        let revokedRemotely = Boolean(
            trustedForThis &&
            typeof settings?.device_epoch === "number" &&
            (existingMeta.deviceEpoch || 0) < settings.device_epoch
        );
        if (trustedForThis && !revokedRemotely && existingAcctKey) {
            const revCheck = await isDeviceRevoked(settings, existingAcctKey).catch(() => ({
                revoked: false,
                reason: null,
            }));
            if (revCheck && revCheck.revoked) {
                revokedRemotely = true;
            } else {
                const browserDevId = await getBrowserDeviceId().catch(() => null);
                const policyRev = isDeviceRevokedBySettings(settings, {
                    deviceId: existingMeta?.deviceId || null,
                    browserDeviceId: browserDevId,
                    deviceEpoch: existingMeta?.deviceEpoch || 0,
                });
                if (policyRev.revoked) {
                    revokedRemotely = true;
                }
            }
        }
        if (revokedRemotely) {
            if (existingAcctKey) {
                await forgetDevice(existingAcctKey).catch(() => {});
            }
            if (gen === renderGen && container.isConnected) {
                submitting = false;
                renderOnline(container, gen, {
                    notice: "This device was revoked from another session. Local offline data and biometric unlock were cleared — enter your Master Password to continue.",
                });
            }
            return;
        }

        // 4. Optional New-Device Local Override Key gate (mirroring submitOnline).
        const emailScope = emailOverrideAuthScope(state.userEmail);
        const overrideAuthScope = existingAcctKey || emailScope || "primary";
        if (settings && settings.require_override_on_new_device === true) {
            let overrideFile = onlineLockoutCtx.overrideFile;
            if (!overrideFile && state.folders && state.folders.config) {
                overrideFile = await findChild(state.folders.config, OVERRIDE_FILE_NAME).catch(() => null);
                onlineLockoutCtx.overrideFile = overrideFile;
            }
            if (overrideFile) {
                let alreadyAuthorized = Boolean(trustedForThis);
                if (!alreadyAuthorized && isLocalVaultSupported()) {
                    alreadyAuthorized =
                        (await isOverrideAuthorized(overrideAuthScope).catch(() => false)) ||
                        (emailScope ? await isOverrideAuthorized(emailScope).catch(() => false) : false);
                }
                if (!alreadyAuthorized) {
                    let overrideCipher = onlineLockoutCtx.overrideCipher;
                    if (!overrideCipher) {
                        try {
                            overrideCipher = await withStatus("Loading security check...", () =>
                                downloadText(overrideFile.id)
                            );
                            onlineLockoutCtx.overrideCipher = overrideCipher;
                        } catch (dlErr) {
                            console.error("Failed to download override.json", dlErr);
                            err.textContent = "Could not load your Local Override Key from Google Drive. Tap Unlock with Biometrics to try again.";
                            return;
                        }
                    }
                    const overrideOk = await verifyNewDeviceOverrideStep(overrideCipher);
                    if (!overrideOk) return;
                    if (isLocalVaultSupported()) {
                        await setOverrideAuthorized(true, overrideAuthScope).catch(() => {});
                        if (emailScope && emailScope !== overrideAuthScope) {
                            await setOverrideAuthorized(true, emailScope).catch(() => {});
                        }
                    }
                }
            }
        }

        // 5. TOTP gate BEFORE populating unlocked session state.
        const totpEnabled = Boolean(settings && settings.totp && settings.totp.enabled);
        if (totpEnabled) {
            if (!settings.totp.secret) {
                err.textContent = "Two-Factor Authentication settings are invalid. Please use a recovery code to restore access.";
                return;
            }
            const totpOutcome = await verifyTotpStep(settings.totp, { isOffline: false });
            if (totpOutcome === "locked_out") {
                await showAlert("Too many invalid 2FA codes. Please unlock again.", "Two-Factor Authentication");
                exitToLogin();
                return;
            }
            if (totpOutcome !== "ok") {
                return;
            }
        }

        // 6. Merge intrusion events & clear active lockouts.
        let combinedLockout = onlineLockoutCtx.merged || createEmptyLockoutRecord();
        let localAcctScopeForEvents = existingAcctKey;
        if (isLocalVaultSupported()) {
            const freshGlobal = await getLockoutState(GLOBAL_LOCKOUT_SCOPE).catch(() => createEmptyLockoutRecord());
            combinedLockout = mergeLockoutRecords(combinedLockout, freshGlobal);
            if (!localAcctScopeForEvents) {
                localAcctScopeForEvents = await getActiveAccountKey().catch(() => "primary");
            }
            if (localAcctScopeForEvents) {
                const acctLockout = await getLockoutState(localAcctScopeForEvents).catch(() => createEmptyLockoutRecord());
                combinedLockout = mergeLockoutRecords(combinedLockout, acctLockout);
            }
        }

        state.mode = "online";
        state.configJson = { file_password: fp };
        state.settingsJson = settings;
        state.totpVerified = totpEnabled;
        state.shoulderSurfing = Boolean(settings && settings.shoulder_surfing_default === true);
        state.offlineOutboxEnabled = Boolean(settings && settings.offline_edit_outbox);
        state.pendingOutboxCount = 0;

        if (combinedLockout.failedEvents.length > 0) {
            state.intrusionAlerts = combinedLockout.failedEvents;
            state.intrusionScopeKey = localAcctScopeForEvents || GLOBAL_LOCKOUT_SCOPE;
        } else {
            state.intrusionAlerts = [];
            state.intrusionScopeKey = null;
        }

        await clearActiveLockoutPreservingEvents({
            mergedRecord: combinedLockout,
            existingAcctKey: localAcctScopeForEvents,
            lockoutFileExisted: Boolean(onlineLockoutCtx.lockoutFileExisted),
        });

        // 7. Refresh trusted local cache (preserving passkey & trusted device binding).
        if (isLocalVaultSupported()) {
            try {
                const acctKey = existingAcctKey || (await resolveAccountKeyForEmail(state.userEmail));
                let syncResult = null;
                await withStatus("Syncing offline vault...", async () => {
                    const entriesList = await listChildrenForSync(state.folders.entries);
                    const entriesFetchedAt = Date.now();
                    state.prefetchedEntries = {
                        entries: entriesList,
                        folderId: state.folders.entries,
                        fetchedAt: entriesFetchedAt,
                    };
                    syncResult = await syncVaultFromDrive({
                        accountKey: acctKey,
                        filePassword: fp,
                        configCipher,
                        settingsCipher,
                        settingsJson: settings,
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
                        totpEnabled,
                    });
                });
                await setActiveAccountKey(acctKey);
                state.activeAccountKey = acctKey;
                state.trustedDevice = true;
                state.lastSyncAt = Date.now();
                state.pendingOutboxCount = await countOfflineOutboxOps(acctKey).catch(() => 0);

                if (syncResult && syncResult.deviceId) {
                    await registerCurrentTrustedDeviceOnDrive({
                        deviceId: syncResult.deviceId,
                        label: syncResult.deviceLabel || undefined,
                        epoch: typeof settings?.device_epoch === "number" ? settings.device_epoch : 0,
                        accountKey: acctKey,
                    }).catch((regErr) => {
                        console.error("Failed to register trusted device on biometric unlock", regErr);
                    });
                }
            } catch (syncErr) {
                console.error("Trusted cache refresh after online biometric unlock failed", syncErr);
                state.trustedDevice = trustedForThis;
                state.lastSyncAt = trustedForThis ? existingMeta.lastSyncAt : null;
                if (existingAcctKey && state.trustedDevice) {
                    state.activeAccountKey = existingAcctKey;
                }
            }
        }

        clearCooldownTimer();
        removeBackGuard();
        applyTheme();
        applyNoteFontSize();
        navigate("main");
        await maybeShowRecoveryReminder();
    } finally {
        submitting = false;
    }
}

// ---- Offline submission (Master Password & WebAuthn PRF) --------------------

async function submitOfflineWebAuthn(waRecord, activeKey, meta, err, gen, offlineLockoutCtx) {
    if (submitting) return;
    err.textContent = "";
    const curLockout = await getLockoutState(activeKey).catch(() => createEmptyLockoutRecord());
    if (curLockout.locked) {
        if (offlineLockoutCtx && offlineLockoutCtx.container) {
            renderLockoutCard(offlineLockoutCtx.container, gen, {
                mode: "offline",
                merged: curLockout,
                threshold: offlineLockoutCtx.threshold,
                existingAcctKey: activeKey,
                overrideFile: null,
                lockoutFile: null,
                lockoutFileExisted: false,
            });
        }
        return;
    }
    if (offlineLockoutCtx) {
        const inCooldown = applyCooldownUi(curLockout, {
            bannerHost: offlineLockoutCtx.card,
            insertBeforeEl: err,
            controlsToDisable: offlineLockoutCtx.controlsToDisable,
            gen,
        });
        if (inCooldown) return;
    }

    submitting = true;
    try {
        let assertion;
        try {
            assertion = await assertWebAuthnPrf(waRecord, { expectedEmail: meta.accountEmail });
        } catch (e) {
            if (gen !== renderGen) return;
            if (e && (e.name === "NotAllowedError" || e.code === "WEBAUTHN_CANCELLED")) {
                err.textContent = "Biometric unlock cancelled. Tap Unlock with Biometrics to try again.";
                return;
            }
            if (
                e &&
                (e.code === "PRF_UNSUPPORTED" ||
                    e.code === "INVALID_PAYLOAD" ||
                    e.code === "INVALID_RECORD" ||
                    e.name === "OperationError")
            ) {
                await deleteWebAuthnKeyRecord(activeKey).catch(() => {});
                if (offlineLockoutCtx && offlineLockoutCtx.container && offlineLockoutCtx.container.isConnected) {
                    submitting = false;
                    renderOffline(offlineLockoutCtx.container, gen, {
                        notice: "Passkey PRF is unavailable on this browser. Unlock method reverted to Master Password Only — enter your Master Password to unlock.",
                    });
                }
                return;
            }
            err.textContent = "Biometric unlock failed. Tap Unlock with Biometrics to try again.";
            return;
        }
        if (gen !== renderGen) return;

        const fp = assertion && assertion.filePassword;
        if (typeof fp !== "string" || !fp.length) {
            await deleteWebAuthnKeyRecord(activeKey).catch(() => {});
            if (offlineLockoutCtx && offlineLockoutCtx.container && offlineLockoutCtx.container.isConnected) {
                submitting = false;
                renderOffline(offlineLockoutCtx.container, gen, {
                    notice: "Passkey did not return a valid vault key. Unlock method reverted to Master Password Only — enter your Master Password to unlock.",
                });
            }
            return;
        }

        let settings = { ...DEFAULT_SETTINGS };
        let manifest = null;
        try {
            await withStatus("Unlocking...", async () => {
                await cryptoReady;
                if (meta.settingsCipher) {
                    settings = JSON.parse(decryptData(meta.settingsCipher, fp));
                }
                manifest = await readDecryptedManifest(fp, activeKey);
            });
        } catch (decErr) {
            console.error("Failed to decrypt offline vault with passkey key", decErr);
            await deleteWebAuthnKeyRecord(activeKey).catch(() => {});
            if (offlineLockoutCtx && offlineLockoutCtx.container && offlineLockoutCtx.container.isConnected) {
                submitting = false;
                renderOffline(offlineLockoutCtx.container, gen, {
                    notice: "Your saved passkey could not decrypt this offline vault. Unlock method reverted to Master Password Only — enter your Master Password to unlock.",
                });
            }
            return;
        }
        if (gen !== renderGen) return;

        if (!manifest) {
            await deleteWebAuthnKeyRecord(activeKey).catch(() => {});
            if (offlineLockoutCtx && offlineLockoutCtx.container && offlineLockoutCtx.container.isConnected) {
                submitting = false;
                renderOffline(offlineLockoutCtx.container, gen, {
                    notice: "Your saved passkey could not open this offline vault. Unlock method reverted to Master Password Only — enter your Master Password to unlock.",
                });
            }
            return;
        }

        // Cross-check TOTP integrity across settings, metadata hint, and manifest.
        const totpRequired = Boolean(
            (settings && settings.totp && settings.totp.enabled) ||
            meta.totpEnabledHint ||
            (manifest && manifest.totpEnabled)
        );
        if (totpRequired) {
            if (!(settings && settings.totp && settings.totp.secret)) {
                err.textContent = "Two-Factor Authentication data is missing or invalid. Please sign in with Google.";
                return;
            }
            const totpOutcome = await verifyTotpStep(settings.totp, { isOffline: true, accountKey: activeKey });
            if (totpOutcome === "locked_out") {
                await showAlert("Too many invalid 2FA codes. Please unlock again.", "Two-Factor Authentication");
                logout();
                return;
            }
            if (totpOutcome !== "ok") {
                return;
            }
        }

        const preResetLockout = await getLockoutState(activeKey).catch(() => createEmptyLockoutRecord());
        await resetFailedMasterAttempts(activeKey).catch(() => {});

        state.mode = "offline";
        state.trustedDevice = true;
        state.activeAccountKey = activeKey;
    if (typeof navigator === "undefined" || navigator.onLine !== false) {
        preloadGisScript();
    }
        state.userEmail = meta.accountEmail || "";
        state.username = meta.username || (meta.accountEmail ? meta.accountEmail.split("@")[0] : "user");
        state.fullName = meta.fullName || "";
        state.lastSyncAt = meta.lastSyncAt ?? null;
        state.configJson = { file_password: fp };
        state.settingsJson = settings || { ...DEFAULT_SETTINGS };
        state.totpVerified = Boolean(settings && settings.totp && settings.totp.enabled);
        state.shoulderSurfing = Boolean(state.settingsJson && state.settingsJson.shoulder_surfing_default === true);
        state.offlineOutboxEnabled = Boolean(meta.offlineOutboxEnabled || (state.settingsJson && state.settingsJson.offline_edit_outbox));
        state.pendingOutboxCount = await countOfflineOutboxOps(activeKey).catch(() => 0);
        if (preResetLockout.failedEvents.length > 0) {
            state.intrusionAlerts = preResetLockout.failedEvents;
            state.intrusionScopeKey = activeKey;
        } else {
            state.intrusionAlerts = [];
            state.intrusionScopeKey = null;
        }

        clearCooldownTimer();
        removeOfflineEscHandler();
        applyTheme();
        applyNoteFontSize();
        navigate("main");
    } finally {
        submitting = false;
    }
}

async function submitOffline(input, err, gen, activeKeyParam, offlineLockoutCtx) {
    if (submitting) return;
    err.textContent = "";
    const pwd = input.value;
    if (!pwd) return;

    // 16 digits is a recovery code — requires online Google sign-in; do not
    // count it as a failed master password attempt.
    if (/^\d{16}$/.test(pwd)) {
        err.textContent = "Recovery codes require an internet connection. Tap Sign in with Google first.";
        return;
    }

    submitting = true;
    try {
        const activeKey = activeKeyParam || (await getActiveAccountKey());
        const currentLockout = await getLockoutState(activeKey).catch(() => createEmptyLockoutRecord());
        if (gen !== renderGen) return;

        if (currentLockout.locked) {
            if (offlineLockoutCtx && offlineLockoutCtx.container) {
                renderLockoutCard(offlineLockoutCtx.container, gen, {
                    mode: "offline",
                    merged: currentLockout,
                    threshold: offlineLockoutCtx.threshold,
                    existingAcctKey: activeKey,
                    overrideFile: null,
                    lockoutFile: null,
                    lockoutFileExisted: false,
                });
            }
            return;
        }
        if (offlineLockoutCtx) {
            const inCooldown = applyCooldownUi(currentLockout, {
                bannerHost: offlineLockoutCtx.card,
                insertBeforeEl: err,
                controlsToDisable: offlineLockoutCtx.controlsToDisable,
                gen,
            });
            if (inCooldown) return;
        }

        // Defense-in-depth: refuse Master Password bypass when strict Biometrics Only is active.
        let waRecordCheck = null;
        try {
            waRecordCheck = await loadWebAuthnKeyRecord(activeKey);
        } catch (_) {
            waRecordCheck = null;
        }
        if (waRecordCheck && waRecordCheck.mode === "unlock" && isWebAuthnSupported()) {
            err.textContent = "Biometrics Only unlock is active on this device. Use Unlock with Biometrics.";
            return;
        }

        let meta = null;
        try {
            meta = await getTrustedDeviceMeta(activeKey);
        } catch (e) {
            console.error("Failed to load trusted device metadata", e);
        }
        if (gen !== renderGen) return;

        if (!meta || !meta.configCipher) {
            navigate("login");
            return;
        }
        if (isTrustedVaultExpired(meta)) {
            const ttlDays = meta.ttlDays;
            try { await forgetDevice(activeKey); } catch (_) {}
            if (gen !== renderGen) return;
            navigate("login", {
                notice: `Offline access on this device expired after ${ttlDays} days without Google sign-in. Please sign in with Google.`,
            });
            return;
        }

        let cfg = null;
        let decryptOk = false;
        await withStatus("Unlocking...", async () => {
            await cryptoReady;
            try {
                const parsed = JSON.parse(decryptData(meta.configCipher, pwd));
                if (parsed && typeof parsed.file_password === "string" && parsed.file_password) {
                    cfg = parsed;
                    decryptOk = true;
                }
            } catch (_) {
                decryptOk = false;
            }
        });
        if (gen !== renderGen) return;

        if (!decryptOk) {
            if (await tryDuressWipe(pwd, activeKey, meta.accountEmail)) {
                return;
            }
            const effectiveThreshold = resolveMaxFailedAttempts({
                max_failed_attempts: meta.maxFailedAttempts,
            });
            const { attempts, threshold, wiped, cooldownMs, lockoutRecord } = await recordFailedMasterAttempt(
                activeKey,
                {
                    threshold: effectiveThreshold,
                    nowMs: Date.now(),
                    source: "offline",
                }
            );
            if (gen !== renderGen) return;
            if (offlineLockoutCtx) {
                offlineLockoutCtx.merged = lockoutRecord;
            }
            if (wiped) {
                clearCooldownTimer();
                await showAlert(
                    "Too many failed attempts. Offline data on this device was cleared. Please sign in with Google.",
                    "Offline vault cleared"
                );
                navigate("login", { notice: `Offline vault cleared after ${threshold} failed unlock attempts.` });
                return;
            }
            const remaining = Math.max(0, threshold - attempts);
            if (remaining <= 3) {
                err.textContent =
                    `Wrong master password. ${remaining} ${remaining === 1 ? "attempt" : "attempts"} remaining before offline data on this device is cleared.`;
            } else {
                err.textContent = "Wrong master password.";
            }
            if (cooldownMs > 0 && offlineLockoutCtx && offlineLockoutCtx.card && offlineLockoutCtx.card.isConnected) {
                applyCooldownUi(lockoutRecord, {
                    bannerHost: offlineLockoutCtx.card,
                    insertBeforeEl: err,
                    controlsToDisable: offlineLockoutCtx.controlsToDisable,
                    gen,
                });
            }
            return;
        }

        // Fail-closed decryption of cached settings.json (when present).
        let settings = { ...DEFAULT_SETTINGS };
        if (meta.settingsCipher) {
            try {
                settings = JSON.parse(decryptData(meta.settingsCipher, cfg.file_password));
            } catch (decErr) {
                console.error("Failed to decrypt offline settings", decErr);
                err.textContent = "Could not decrypt offline settings. Please sign in with Google to re-sync.";
                return;
            }
        }

        // Fail-closed decryption of vault_manifest.
        let manifest;
        try {
            manifest = await readDecryptedManifest(cfg.file_password, activeKey);
        } catch (manErr) {
            console.error("Failed to decrypt offline vault manifest", manErr);
            err.textContent = "Could not decrypt offline vault. Please sign in with Google to re-sync.";
            return;
        }
        if (!manifest) {
            err.textContent = "Offline vault data is missing. Please sign in with Google to re-sync.";
            return;
        }

        // Cross-check TOTP integrity across settings, metadata hint, and manifest.
        const totpRequired = Boolean(
            (settings && settings.totp && settings.totp.enabled) ||
            meta.totpEnabledHint ||
            (manifest && manifest.totpEnabled)
        );
        if (totpRequired) {
            if (!(settings && settings.totp && settings.totp.secret)) {
                err.textContent = "Two-Factor Authentication data is missing or invalid. Please sign in with Google.";
                return;
            }
            const totpOutcome = await verifyTotpStep(settings.totp, { isOffline: true, accountKey: activeKey });
            if (totpOutcome === "locked_out") {
                await showAlert("Too many invalid 2FA codes. Please unlock again.", "Two-Factor Authentication");
                logout();
                return;
            }
            if (totpOutcome !== "ok") {
                return; // cancelled: do not populate state or navigate
            }
        }

        // Hardware 2FA gate (#7) when enrolled in "2fa" mode for this offline vault.
        let waRecord = null;
        try {
            waRecord = await loadWebAuthnKeyRecord(activeKey);
        } catch (_) {
            waRecord = null;
        }
        if (waRecord && waRecord.mode === "2fa") {
            if (!isWebAuthnSupported()) {
                err.textContent = "Hardware 2FA passkey is required but WebAuthn is not supported in this browser.";
                return;
            }
            const ok2fa = await verifyWebAuthn2faStep(waRecord, meta.accountEmail);
            if (!ok2fa) return;
        }

        const preResetLockout = await getLockoutState(activeKey).catch(() => createEmptyLockoutRecord());
        await resetFailedMasterAttempts(activeKey);

        state.mode = "offline";
        state.trustedDevice = true;
        state.activeAccountKey = activeKey;
    if (typeof navigator === "undefined" || navigator.onLine !== false) {
        preloadGisScript();
    }
        state.userEmail = meta.accountEmail || "";
        state.username = meta.username || (meta.accountEmail ? meta.accountEmail.split("@")[0] : "user");
        state.fullName = meta.fullName || "";
        state.lastSyncAt = meta.lastSyncAt ?? null;
        state.configJson = cfg;
        state.settingsJson = settings || { ...DEFAULT_SETTINGS };
        state.totpVerified = Boolean(settings && settings.totp && settings.totp.enabled);
        state.shoulderSurfing = Boolean(state.settingsJson && state.settingsJson.shoulder_surfing_default === true);
        state.offlineOutboxEnabled = Boolean(meta.offlineOutboxEnabled || (state.settingsJson && state.settingsJson.offline_edit_outbox));
        state.pendingOutboxCount = await countOfflineOutboxOps(activeKey).catch(() => 0);
        if (preResetLockout.failedEvents.length > 0) {
            state.intrusionAlerts = preResetLockout.failedEvents;
            state.intrusionScopeKey = activeKey;
        } else {
            state.intrusionAlerts = [];
            state.intrusionScopeKey = null;
        }

        clearCooldownTimer();
        removeOfflineEscHandler();
        applyTheme();
        applyNoteFontSize();
        navigate("main");
    } finally {
        submitting = false;
    }
}

// ---- Recovery code reset (online only) --------------------------------------

async function handleRecoveryCode(code, err, onlineLockoutCtx) {
    // Are there any recovery files at all?
    let recoveryFiles;
    try {
        recoveryFiles = await withStatus("Checking...", () => listRecoveryFiles());
    } catch (e) {
        console.error(e);
        err.textContent = "Something went wrong. Please try again.";
        return;
    }
    if (recoveryFiles.length === 0) {
        await showAlert(
            "Sorry, you're out of luck - you don't have any recovery codes left. Try your best to remember your master password!!",
            "No recovery codes"
        );
        exitToLogin();
        return;
    }

    // Try the code against each recovery file (slow Argon2id decryption, by
    // design - see recovery.js). None decrypting = wrong or already-used code.
    let found;
    try {
        found = await withStatus("Verifying...", () => findRecoveryFile(code, recoveryFiles));
    } catch (e) {
        console.error(e);
        err.textContent = "Something went wrong. Please try again.";
        return;
    }
    if (!found) {
        await recordOnlineFailureAndUpdateUi(onlineLockoutCtx, {
            source: "recovery",
            err,
            baseErrorMessage: "Invalid recovery code",
            appendRemaining: false,
        });
        return;
    }

    await completeRecoveryCodeReset(found, recoveryFiles, {
        clearLockoutOnSuccess: true,
        existingAcctKey: onlineLockoutCtx ? onlineLockoutCtx.existingAcctKey : null,
        lockoutFileExisted: Boolean(onlineLockoutCtx && onlineLockoutCtx.lockoutFileExisted),
    });
}

async function completeRecoveryCodeReset(
    found,
    recoveryFiles,
    { clearLockoutOnSuccess = true, existingAcctKey = null, lockoutFileExisted = false } = {}
) {
    const { file: recoveryFile, recoveryJson } = found;

    // Code valid: ask user for a new master password. The reset page installs
    // its own exit guards, so release ours while it is shown.
    clearCooldownTimer();
    removeBackGuard();
    const newMaster = await promptResetPassword();
    if (newMaster === null) {
        logout();
        return;
    }

    // Check if TOTP is enabled in settings.json before modifying Drive so the
    // user can choose to keep or disable TOTP (or cancel cleanly without using the code).
    let currentSettings = null;
    let currentSettingsCipher = null;
    let disableTotp = false;
    try {
        await withStatus("Checking settings...", async () => {
            const settingsMeta = await findChild(state.folders.config, SETTINGS_FILE_NAME);
            if (settingsMeta) {
                currentSettingsCipher = await downloadText(settingsMeta.id);
                currentSettings = JSON.parse(decryptData(currentSettingsCipher, recoveryJson.file_password));
            }
        });
    } catch (e) {
        console.error("Failed to inspect settings during recovery reset", e);
        currentSettings = null;
        currentSettingsCipher = null;
    }

    if (currentSettings && currentSettings.totp && currentSettings.totp.enabled) {
        const totpChoice = await showYesNo(
            "Two-Factor Auth (TOTP) is enabled on this account.\n\nKeep TOTP enabled? Choose Disable if you lost your authenticator app.",
            "Two-Factor Auth (TOTP)",
            { yesLabel: "Keep TOTP", noLabel: "Disable TOTP" }
        );
        if (totpChoice === "cancel") {
            exitToLogin();
            return;
        }
        if (totpChoice === "no") {
            disableTotp = true;
        }
    }

    // 1) Reset the master password (and disable TOTP in settings.json if requested).
    //    The code is NOT used up yet, so if this fails the user can simply try again.
    let configFile;
    let updatedSettingsCipher = currentSettingsCipher;
    let updatedSettingsJson = currentSettings;
    try {
        await withStatus("Resetting master password...", async () => {
            state.configJson = recoveryJson;
            // Verify the re-encrypted config decrypts with the new master password
            // before overwriting config.json, so a bad write can't lock the user out.
            configFile = encryptVerified(JSON.stringify(state.configJson), newMaster);
            await upsertTextFile(CONFIG_FILE_NAME, configFile, state.folders.config, appMetaProps("config"));

            if (disableTotp) {
                const nextSettings = { ...currentSettings };
                delete nextSettings.totp;
                updatedSettingsCipher = encryptVerified(JSON.stringify(nextSettings), recoveryJson.file_password);
                await upsertTextFile(SETTINGS_FILE_NAME, updatedSettingsCipher, state.folders.config, appMetaProps("settings"));
                updatedSettingsJson = nextSettings;
            }
        });
    } catch (e) {
        console.error(e);
        // The reset page is still on screen (the unlock page's inline error area
        // is gone), so report in a popup, then start over at login. The code was
        // not used up, so the user can simply try again.
        await showAlert(
            e && e.message === "ENCRYPT_VERIFY_FAILED"
                ? "Could not securely reset your password (encryption self-check failed). Your old config was left untouched and your recovery code was not used up - please try again."
                : "Something went wrong resetting your password. Your recovery code was not used up - please try again.",
            "Reset failed"
        );
        exitToLogin();
        return;
    }

    // If this device is trusted for this account, update the cached configCipher
    // (and settingsCipher/TOTP flag if disabled) so offline unlock uses the new master password,
    // and clear any local WebAuthn passkey record so stale credentials cannot linger.
    let matchedAcctKey = existingAcctKey;
    if (isLocalVaultSupported() && state.userEmail) {
        try {
            const accounts = await listTrustedAccounts();
            const match = accounts.find(
                (a) => a.accountEmail && a.accountEmail.toLowerCase() === state.userEmail.toLowerCase()
            );
            if (match) {
                matchedAcctKey = match.accountKey;
                await cacheUpdatedConfig({
                    accountKey: match.accountKey,
                    filePassword: recoveryJson.file_password,
                    configCipher: configFile,
                    settingsCipher: disableTotp ? updatedSettingsCipher : undefined,
                    settingsJson: disableTotp ? updatedSettingsJson : undefined,
                    totpEnabled: disableTotp ? false : undefined,
                });
                await deleteWebAuthnKeyRecord(match.accountKey).catch(() => {});
            }
        } catch (cacheErr) {
            console.error("Failed to update local offline config cache after password reset", cacheErr);
        }
    }

    // Clear active brute-force lockout / cooldown on successful recovery reset.
    if (clearLockoutOnSuccess) {
        if (isLocalVaultSupported()) {
            const existingGlobal = await getLockoutState(GLOBAL_LOCKOUT_SCOPE).catch(() => createEmptyLockoutRecord());
            await clearActiveLockoutPreservingEvents({
                mergedRecord: existingGlobal,
                existingAcctKey: matchedAcctKey,
                lockoutFileExisted,
            });
        } else if (lockoutFileExisted && state.folders && state.folders.config) {
            await deleteConfigAuxJson(state.folders.config, LOCKOUT_FILE_NAME).catch(() => {});
        }
    }

    // 2) Never let a recovery reset leave you with 0 or 1 codes: if you then
    //    forgot the new password too, you'd be locked out for good. So require
    //    10 new codes now, BEFORE this code is used up. If that fails and the
    //    user finishes anyway, the code is kept (not used up) as a way back in.
    const remainingAfterUse = recoveryFiles.length - 1;
    let keepCode = false;
    if (remainingAfterUse <= 1) {
        keepCode = !(await requireCodesAfterReset(remainingAfterUse));
    }

    // 3) Exhaust the code by deleting its recovery file (unless kept above).
    //    Reflect the settings too (non-fatal: the session ends right after).
    let exhausted = !keepCode;
    await withStatus("Finishing...", async () => {
        if (!keepCode) {
            try {
                await deleteFile(recoveryFile.id);
            } catch (e) {
                // 404: already gone - a new set was just generated above, which
                // replaced (deleted) all previous codes, this one included.
                if (!(e && e.status === 404)) {
                    console.error("Failed to exhaust recovery code", e);
                    exhausted = false;
                }
            }
        }
        if (updatedSettingsJson) {
            state.settingsJson = updatedSettingsJson;
        } else {
            try {
                const settingsMeta = await findChild(state.folders.config, SETTINGS_FILE_NAME);
                if (settingsMeta) {
                    const settingsCipher = await downloadText(settingsMeta.id);
                    state.settingsJson = JSON.parse(decryptData(settingsCipher, recoveryJson.file_password));
                }
            } catch (e) {
                console.error("Failed to load settings", e);
            }
        }
    });

    await showAlert(
        keepCode
            ? "Your master password has been reset. You can now use your new master password to login. New recovery codes could not be generated, so the recovery code you just used was NOT used up and still works. Please generate new recovery codes after you log in."
            : exhausted
                ? "Recovery code used successfully and exhausted. Your master password has been reset. You can now use your new master password to login"
                : "Your master password has been reset. You can now use your new master password to login. However, this recovery code could not be marked as used, so please Wipe and re-Generate your recovery codes after logging in.",
        "Master password reset"
    );
    exitToLogin();
}
