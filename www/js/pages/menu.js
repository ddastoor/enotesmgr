import { navigate, logout } from "../app.js";
import { state } from "../state.js";
import { showAlert, showConfirm, withStatus, flashStatus, buildModal } from "../lib/dialogs.js";
import { wipeAppData } from "../wipeAppData.js";
import { decryptSensitiveFile } from "../sensitiveDecrypt.js";
import {
    forgetDevice,
    listTrustedAccounts,
} from "../lib/localVault.js";
import { copySecretWithAutoClear } from "../lib/clipboard.js";
import { showPasswordGeneratorModal } from "../lib/pwgen.js";
import { buildOtpAuthUri, formatSecretForDisplay } from "../lib/totp.js";
import { renderQrSvg } from "../lib/qr.js";
import {
    shouldShowAndroidAppDownload,
    triggerAndroidApkDownload,
    isOfflineForDownload,
} from "../lib/androidDownload.js";

const isMobile = () => window.matchMedia("(max-width: 768px)").matches;

// Download the prebuilt Node export CLI. It's a static same-origin file
// (www/enotesmgr-export-cli.js); a download anchor saves it without loading it
// into JS memory. PC only (it's a command-line tool — see ../../instructions).
function downloadExportUtility() {
    const a = document.createElement("a");
    a.href = "enotesmgr-export-cli.js";
    a.download = "enotesmgr-export-cli.js";
    document.body.appendChild(a);
    a.click();
    a.remove();
}

// Hand the current Drive access token to the export CLI's online mode (token
// hand-off — see ../../export-cli.md). The token is the live session token the
// app itself uses; the CLI pastes it and calls Drive directly, so the CLI needs
// no OAuth. Valid ~1 hour. PC only.
async function copyExportToken() {
    const token = state.accessToken;
    if (!token) {
        await showAlert("No active session token — please log in again.", "Export token");
        return;
    }
    const copied = await copySecretWithAutoClear(token, {
        label: "Export token copied",
        seconds: 30,
    });
    await showAlert(
        copied
            ? "Export token copied to the clipboard (auto-clears in 30s).\n\nIn a terminal run:\n  node enotesmgr-export-cli.js -m on\n\nand paste the token when prompted. It is valid for about 1 hour."
            : "Copy this export token and paste it into the CLI ('node enotesmgr-export-cli.js -m on') when prompted:\n\n" + token,
        "Export token"
    );
}

// ---- Printable Emergency Paper Recovery Sheet (#16) -------------------------
let activeAfterPrintCleanup = null;

export function removePrintRecoverySheet() {
    if (activeAfterPrintCleanup) {
        window.removeEventListener("afterprint", activeAfterPrintCleanup);
        activeAfterPrintCleanup = null;
    }
    const existing = document.getElementById("print-recovery-sheet");
    if (existing) existing.remove();
}

function formatRecoveryCodeGroups(code) {
    const clean = String(code || "").replace(/\s+/g, "");
    if (!clean) return "";
    return clean.replace(/(.{4})/g, "$1 ").trim();
}

function buildPrintSheetElement({ includeEmail, includeRecovery, recoveryCode, includeTotp, totpCfg }) {
    const sheet = document.createElement("div");
    sheet.id = "print-recovery-sheet";
    sheet.className = "print-recovery-sheet";
    sheet.setAttribute("role", "region");
    sheet.setAttribute("aria-label", "Emergency Paper Recovery Sheet");

    const header = document.createElement("header");
    header.className = "print-sheet-header";
    const h1 = document.createElement("h1");
    h1.className = "print-sheet-title";
    h1.textContent = "eNotesMgr — Emergency Paper Recovery Sheet";
    const meta = document.createElement("p");
    meta.className = "print-sheet-meta";
    meta.textContent = `Prepared on ${new Date().toISOString().slice(0, 10)} · Store securely offline (e.g., locked safe or safety deposit box).`;
    header.append(h1, meta);
    sheet.appendChild(header);

    const warn = document.createElement("div");
    warn.className = "print-sheet-warning";
    warn.textContent =
        "SECURITY NOTICE: Keep this sheet strictly physical and confidential. Anyone who possesses your Google Account access, Master Password (or Recovery Code), and 2FA backup can unlock your vault.";
    sheet.appendChild(warn);

    if (includeEmail) {
        const sec = document.createElement("section");
        sec.className = "print-sheet-section";
        const h2 = document.createElement("h2");
        h2.textContent = "1. Account Details";
        const pEmail = document.createElement("p");
        const bEmail = document.createElement("strong");
        bEmail.textContent = "Google Account Email: ";
        pEmail.append(bEmail, document.createTextNode(state.userEmail || "(not available)"));
        const pDrive = document.createElement("p");
        const bDrive = document.createElement("strong");
        bDrive.textContent = "Vault Storage: ";
        pDrive.append(bDrive, document.createTextNode("Google Drive (hidden App Data folder) → eNotes Manager"));
        sec.append(h2, pEmail, pDrive);
        sheet.appendChild(sec);
    }

    const mpSec = document.createElement("section");
    mpSec.className = "print-sheet-section";
    const mpH2 = document.createElement("h2");
    mpH2.textContent = "Master Password (Write By Hand)";
    const mpHint = document.createElement("p");
    mpHint.textContent = "eNotesMgr never stores or prints your Master Password. Write it or a trusted hint below in ink if desired:";
    const mpBox = document.createElement("div");
    mpBox.className = "print-sheet-writein";
    mpBox.textContent = "____________________________________________________________";
    mpSec.append(mpH2, mpHint, mpBox);
    sheet.appendChild(mpSec);

    if (includeRecovery) {
        const recSec = document.createElement("section");
        recSec.className = "print-sheet-section";
        const recH2 = document.createElement("h2");
        recH2.textContent = "Saved Recovery Code (16-Digit)";
        const recHint = document.createElement("p");
        recHint.textContent = "Use this one-time 16-digit code on the eNotesMgr unlock screen if you ever forget your Master Password:";
        recSec.append(recH2, recHint);

        const trimmed = String(recoveryCode || "").trim();
        if (trimmed) {
            const codeEl = document.createElement("div");
            codeEl.className = "print-sheet-mono";
            codeEl.textContent = formatRecoveryCodeGroups(trimmed);
            recSec.appendChild(codeEl);
        } else {
            const blankEl = document.createElement("div");
            blankEl.className = "print-sheet-mono";
            blankEl.textContent = "____  ____  ____  ____";
            recSec.appendChild(blankEl);
        }
        sheet.appendChild(recSec);
    }

    if (includeTotp && totpCfg && totpCfg.enabled && totpCfg.secret) {
        const totpSec = document.createElement("section");
        totpSec.className = "print-sheet-section print-sheet-qr-box";
        const totpH2 = document.createElement("h2");
        totpH2.textContent = "Two-Factor Auth (TOTP) Backup Secret & QR";
        const totpHint = document.createElement("p");
        totpHint.textContent = "Scan this QR code with an authenticator app or enter the Base32 setup key manually:";
        const secretEl = document.createElement("div");
        secretEl.className = "print-sheet-mono";
        secretEl.textContent = formatSecretForDisplay(totpCfg.secret);

        const qrWrap = document.createElement("div");
        qrWrap.className = "print-sheet-qr";
        const uri = buildOtpAuthUri({
            email: state.userEmail || "user",
            secret: totpCfg.secret,
            period: typeof totpCfg.period === "number" && totpCfg.period > 0 ? totpCfg.period : 30,
            digits: Number.isInteger(totpCfg.digits) && totpCfg.digits >= 1 && totpCfg.digits <= 10 ? totpCfg.digits : 6,
        });
        qrWrap.appendChild(
            renderQrSvg(uri, {
                size: 180,
                fg: "#000000",
                bg: "#ffffff",
                ariaLabel: "Emergency TOTP Backup QR Code",
            })
        );
        totpSec.append(totpH2, totpHint, secretEl, qrWrap);
        sheet.appendChild(totpSec);
    }

    const instrSec = document.createElement("section");
    instrSec.className = "print-sheet-section";
    const instrH2 = document.createElement("h2");
    instrH2.textContent = "Emergency Recovery Steps";
    const ol = document.createElement("ol");
    const steps = [
        "Open eNotesMgr in a modern browser and sign in with the Google Account listed above.",
        "Enter your Master Password (or paste a saved 16-digit Recovery Code to reset your Master Password).",
        "If Two-Factor Auth (TOTP) is enabled, scan the backup QR code above in an authenticator app to generate your 6-digit code.",
        "Note: Individual Sensitive Notes are protected by their own separate note passwords and cannot be recovered by account recovery codes.",
    ];
    for (const s of steps) {
        const li = document.createElement("li");
        li.textContent = s;
        ol.appendChild(li);
    }
    instrSec.append(instrH2, ol);
    sheet.appendChild(instrSec);

    return sheet;
}

export async function openRecoverySheetModal() {
    const totpCfg = state.settingsJson && state.settingsJson.totp;
    const hasTotp = Boolean(totpCfg && totpCfg.enabled && totpCfg.secret);

    const body = document.createElement("div");
    body.id = "recovery-sheet-modal";
    body.className = "modal-text recovery-sheet-modal-body";

    const intro = document.createElement("p");
    intro.className = "muted small";
    intro.textContent =
        "Build a clean light-mode Emergency Paper Recovery Sheet for printing or saving to PDF. The printable sheet is immediately wiped from the page once printing completes.";
    body.appendChild(intro);

    const makeCheckboxRow = (id, labelText, checked, disabled = false) => {
        const label = document.createElement("label");
        label.className = "checkbox-row recovery-sheet-option";
        const cb = document.createElement("input");
        cb.id = id;
        cb.type = "checkbox";
        cb.checked = checked;
        cb.disabled = disabled;
        const span = document.createElement("span");
        span.textContent = labelText;
        label.append(cb, span);
        return { label, cb };
    };

    const emailOpt = makeCheckboxRow(
        "rs-inc-email",
        `Include Google Account email${state.userEmail ? ` (${state.userEmail})` : ""}`,
        true
    );
    body.appendChild(emailOpt.label);

    const recOpt = makeCheckboxRow("rs-inc-recovery", "Include Recovery Code (paste your own saved code, or leave blank to handwrite)", false);
    body.appendChild(recOpt.label);

    const recInputWrap = document.createElement("div");
    recInputWrap.className = "recovery-sheet-input-wrap";
    const recInputLabel = document.createElement("label");
    recInputLabel.className = "field-label small";
    recInputLabel.htmlFor = "rs-recovery-input";
    recInputLabel.textContent = "Saved Recovery Code (optional):";
    const recInput = document.createElement("input");
    recInput.id = "rs-recovery-input";
    recInput.type = "text";
    recInput.className = "text-input";
    recInput.autocomplete = "off";
    recInput.spellcheck = false;
    recInput.placeholder = "Paste a saved 16-digit recovery code (never auto-generated)";
    recInput.disabled = true;
    recInputWrap.append(recInputLabel, recInput);
    body.appendChild(recInputWrap);

    recOpt.cb.addEventListener("change", () => {
        recInput.disabled = !recOpt.cb.checked;
        if (!recOpt.cb.checked) recInput.value = "";
        else recInput.focus();
    });

    const totpOpt = makeCheckboxRow(
        "rs-inc-totp",
        hasTotp
            ? "Include TOTP Backup Secret & QR Code"
            : "Include TOTP Backup Secret & QR Code (enable 2FA in Settings first)",
        hasTotp,
        !hasTotp
    );
    body.appendChild(totpOpt.label);

    const errEl = document.createElement("div");
    errEl.id = "rs-error";
    errEl.className = "inline-error";
    body.appendChild(errEl);

    const onPrintClick = () => {
        errEl.textContent = "";
        const rawRec = recInput.value.trim();
        if (recOpt.cb.checked && rawRec && !/^\d{16}$/.test(rawRec.replace(/[\s-]+/g, ""))) {
            errEl.textContent = "Recovery code must be 16 digits (or leave blank to write by hand).";
            recInput.focus();
            return undefined;
        }
        removePrintRecoverySheet();
        const sheet = buildPrintSheetElement({
            includeEmail: emailOpt.cb.checked,
            includeRecovery: recOpt.cb.checked,
            recoveryCode: rawRec.replace(/[\s-]+/g, ""),
            includeTotp: totpOpt.cb.checked && hasTotp,
            totpCfg,
        });
        document.body.appendChild(sheet);

        const cleanup = () => removePrintRecoverySheet();
        activeAfterPrintCleanup = cleanup;
        window.addEventListener("afterprint", cleanup, { once: true });

        try {
            window.print();
        } catch (err) {
            console.error("Print failed", err);
            removePrintRecoverySheet();
            errEl.textContent = "Could not open the print dialog in this browser.";
        }
        return undefined;
    };

    try {
        await buildModal({
            title: "Emergency Paper Recovery Sheet",
            body,
            buttons: [
                { label: "Close", value: null, variant: "btn-tonal", isCancel: true },
                { label: "Print / Save PDF", variant: "btn-filled", primary: true, onClick: onPrintClick },
            ],
        });
    } finally {
        removePrintRecoverySheet();
    }
}

// ---- Multi-Account / Multi-Vault Switcher Modal (#20) -----------------------

function formatVaultSyncStamp(ts) {
    if (typeof ts !== "number" || !Number.isFinite(ts)) return "";
    try {
        return new Date(ts).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
    } catch (_) {
        return "";
    }
}

export async function openVaultSwitcherModal() {
    const body = document.createElement("div");
    body.id = "vault-switcher-modal";
    body.className = "modal-text vault-switcher-modal";

    const currentLine = document.createElement("p");
    currentLine.className = "muted small vault-switcher-current";
    currentLine.textContent = state.userEmail
        ? `Current session: ${state.userEmail} (${state.mode === "offline" ? "Offline" : "Online"})`
        : "Select a trusted vault on this browser or sign in with another Google account.";
    body.appendChild(currentLine);

    const listEl = document.createElement("div");
    listEl.className = "vault-switcher-list";
    body.appendChild(listEl);

    let closeModal = () => {};

    const renderList = async () => {
        const accounts = await listTrustedAccounts().catch(() => []);
        listEl.textContent = "";

        if (accounts.length === 0) {
            const empty = document.createElement("div");
            empty.className = "vault-switcher-empty muted small";
            empty.textContent = "No trusted offline vaults are saved in this browser yet.";
            listEl.appendChild(empty);
            return;
        }

        for (const acct of accounts) {
            const isCurrentSession = Boolean(
                (state.trustedDevice && acct.accountKey === state.activeAccountKey) ||
                (state.userEmail && acct.accountEmail && acct.accountEmail.toLowerCase() === state.userEmail.toLowerCase())
            );

            const row = document.createElement("div");
            row.className = "vault-switcher-row" + (isCurrentSession ? " is-active" : "");
            row.dataset.accountKey = acct.accountKey;

            const info = document.createElement("div");
            info.className = "vault-switcher-info";

            const emailDiv = document.createElement("div");
            emailDiv.className = "vault-switcher-email";
            emailDiv.textContent = acct.accountEmail || acct.username || acct.accountKey;
            info.appendChild(emailDiv);

            const metaDiv = document.createElement("div");
            metaDiv.className = "vault-switcher-meta";

            if (isCurrentSession) {
                const activeBadge = document.createElement("span");
                activeBadge.className = "vault-badge is-active";
                activeBadge.textContent = "Active";
                metaDiv.appendChild(activeBadge);
            }
            if (acct.hasWebAuthn) {
                const waBadge = document.createElement("span");
                waBadge.className = "vault-badge";
                waBadge.textContent = "🔑 Passkey";
                metaDiv.appendChild(waBadge);
            }
            if (acct.pendingOutboxCount > 0) {
                const pendBadge = document.createElement("span");
                pendBadge.className = "vault-badge is-pending";
                pendBadge.textContent = `Pending sync (${acct.pendingOutboxCount})`;
                metaDiv.appendChild(pendBadge);
            }
            const stamp = formatVaultSyncStamp(acct.lastSyncAt);
            if (stamp) {
                const timeSpan = document.createElement("span");
                timeSpan.className = "muted small";
                timeSpan.textContent = `Synced ${stamp}`;
                metaDiv.appendChild(timeSpan);
            }
            info.appendChild(metaDiv);

            const actions = document.createElement("div");
            actions.className = "vault-switcher-actions";

            if (!isCurrentSession) {
                const switchBtn = document.createElement("button");
                switchBtn.type = "button";
                switchBtn.className = "btn btn-filled btn-sm vault-switch-btn";
                switchBtn.textContent = "Switch";
                switchBtn.addEventListener("click", () => {
                    closeModal();
                    logout({ targetAccountKey: acct.accountKey });
                });
                actions.appendChild(switchBtn);
            }

            const forgetBtn = document.createElement("button");
            forgetBtn.type = "button";
            forgetBtn.className = "btn btn-danger btn-sm vault-forget-btn";
            forgetBtn.textContent = "Forget";
            forgetBtn.addEventListener("click", async () => {
                const label = acct.accountEmail || acct.username || acct.accountKey;
                const confirmed = await showConfirm(
                    `Remove the encrypted offline vault for ${label} from this browser? Your notes in Google Drive are not affected.`,
                    "Forget vault"
                );
                if (!confirmed) return;
                try {
                    await forgetDevice(acct.accountKey);
                } catch (e) {
                    console.error("Failed to forget account vault", e);
                    await showAlert("Could not remove this cached vault. Please try again.", "Error");
                    return;
                }
                if (isCurrentSession) {
                    state.trustedDevice = false;
                    state.lastSyncAt = null;
                    state.pendingOutboxCount = 0;
                    if (state.mode === "offline") {
                        closeModal();
                        const remaining = await listTrustedAccounts().catch(() => []);
                        if (remaining.length > 0) {
                            logout();
                        } else {
                            logout({ forceLogin: true });
                        }
                        return;
                    }
                }
                await renderList();
            });
            actions.appendChild(forgetBtn);

            row.append(info, actions);
            listEl.appendChild(row);
        }
    };

    await renderList();

    const modalPromise = buildModal({
        title: "Switch Vault",
        body,
        buttons: [
            { label: "Close", value: null, variant: "btn-tonal", isCancel: true },
            {
                label: "Add Another Account",
                value: "add-account",
                variant: "btn-filled",
                primary: true,
            },
        ],
    });

    closeModal = () => {
        const card = body.closest(".modal-card");
        const cancelBtn = card && card.querySelector(".modal-actions .btn");
        if (cancelBtn) cancelBtn.click();
    };

    const result = await modalPromise;
    if (result === "add-account") {
        logout({
            forceLogin: true,
            notice: "Click Login with Google to sign in with or add another Google account.",
        });
    }
}

// Left vertical menu pane that slides in from the left. Rendered into
// #overlay-root so it floats above the current page.
export function openMenu({
    confirmLeave,
    onOpenTrash,
    onToggleShoulderSurfing,
    onOpenScratchpad,
    onOpenAuthHub,
    onOpenStorageAnalyzer,
    onOpenEmergencyBinder,
} = {}) {
    const rootEl = document.getElementById("overlay-root");
    const isOffline = state.mode === "offline";
    const trashedObj = state.settingsJson && state.settingsJson.trashed_notes;
    const trashedCount = trashedObj && typeof trashedObj === "object" ? Object.keys(trashedObj).length : 0;

    const backdrop = document.createElement("div");
    backdrop.className = "drawer-backdrop";

    const nav = document.createElement("nav");
    nav.className = "drawer";

    const dismissBtn = document.createElement("button");
    dismissBtn.className = "btn btn-tonal drawer-dismiss";
    dismissBtn.type = "button";
    dismissBtn.textContent = "Dismiss";
    nav.appendChild(dismissBtn);

    const ul = document.createElement("ul");
    ul.className = "drawer-list";

    const addSection = (title) => {
        const li = document.createElement("li");
        li.className = "drawer-section";
        li.textContent = title;
        ul.appendChild(li);
    };

    const addItem = ({ id, action, extraClass = "", label, title, disabled = false, danger = false, badge = 0, onClick }) => {
        const li = document.createElement("li");
        const btn = document.createElement("button");
        btn.type = "button";
        if (id) btn.id = id;
        btn.className = "drawer-item"
            + (extraClass ? ` ${extraClass}` : "")
            + (danger ? " drawer-item-danger" : "")
            + (disabled ? " is-disabled" : "");
        btn.dataset.action = action;
        if (title) btn.title = title;
        if (disabled) btn.disabled = true;
        btn.appendChild(document.createTextNode(label));
        if (badge > 0) {
            const b = document.createElement("span");
            b.className = "drawer-badge";
            b.textContent = String(badge);
            btn.appendChild(document.createTextNode(" "));
            btn.appendChild(b);
        }
        btn.addEventListener("click", onClick);
        li.appendChild(btn);
        ul.appendChild(li);
        return btn;
    };

    function close() {
        document.removeEventListener("keydown", onKey);
        backdrop.remove();
    }
    function onKey(e) {
        if (!backdrop.isConnected) {
            document.removeEventListener("keydown", onKey);
            return;
        }
        if (e.key === "Escape") close();
    }

    addItem({
        action: "recovery",
        label: "Recovery Codes",
        title: "Generate Recovery Codes",
        disabled: isOffline,
        onClick: async () => {
            if (isOffline) return;
            close();
            if (typeof confirmLeave === "function" && !(await confirmLeave())) return;
            navigate("recoveryCodes");
        },
    });

    addItem({
        action: "pw-gen",
        label: "Password Generator",
        title: "Generate a strong random password or passphrase",
        onClick: () => {
            close();
            showPasswordGeneratorModal({ canInsert: false });
        },
    });

    addItem({
        id: "menu-scratchpad",
        action: "scratchpad",
        extraClass: "menu-item",
        label: "\u{1F4DD} Quick Scratchpad",
        title: "Open or create your Quick Scratchpad note with a timestamped line",
        onClick: async () => {
            close();
            if (typeof onOpenScratchpad === "function") {
                await onOpenScratchpad();
            } else {
                state.pendingIntent = { type: "scratchpad" };
                navigate("main");
            }
        },
    });

    addItem({
        id: "menu-auth-hub",
        action: "auth-hub",
        label: "\u23F1 2FA Authenticator Hub",
        title: "View and copy live 6-digit 2FA codes across your vault notes",
        onClick: () => {
            close();
            if (typeof onOpenAuthHub === "function") onOpenAuthHub();
        },
    });

    addItem({
        id: "menu-storage-analyzer",
        action: "storage-analyzer",
        label: "\u{1F4CA} Vault Storage & Compressor",
        title: "Inspect vault storage usage and compress oversized embedded images",
        onClick: () => {
            close();
            if (typeof onOpenStorageAnalyzer === "function") onOpenStorageAnalyzer();
        },
    });

    addItem({
        id: "menu-emergency-binder",
        action: "emergency-binder",
        label: "\u{1F9F0} Emergency Family Binder",
        title: "Export selected normal notes into one offline passphrase-encrypted HTML binder",
        onClick: () => {
            close();
            if (typeof onOpenEmergencyBinder === "function") onOpenEmergencyBinder();
        },
    });

    addItem({
        id: "menu-trash",
        action: "trash",
        label: "Trash",
        title: "View, restore, or permanently delete trashed notes",
        disabled: isOffline,
        badge: trashedCount,
        onClick: () => {
            if (isOffline) return;
            close();
            if (typeof onOpenTrash === "function") onOpenTrash();
        },
    });

    addItem({
        id: "menu-shoulder-surfing",
        action: "shoulder-surfing",
        label: state.shoulderSurfing ? "Shoulder-Surfing Mode (On)" : "Shoulder-Surfing Mode",
        title: "Mask inactive note titles and secret values in public places",
        onClick: () => {
            close();
            if (typeof onToggleShoulderSurfing === "function") onToggleShoulderSurfing();
        },
    });

    addItem({
        id: "menu-recovery-sheet",
        action: "recovery-sheet",
        label: "Emergency Recovery Sheet",
        title: "Print or save a light-mode Emergency Paper Recovery Sheet",
        onClick: () => {
            close();
            openRecoverySheetModal();
        },
    });

    addItem({
        id: "menu-switch-vault",
        action: "switch-vault",
        label: "Switch Vault",
        title: "Switch between trusted vaults or sign in with another Google account",
        onClick: async () => {
            close();
            if (typeof confirmLeave === "function" && !(await confirmLeave())) return;
            await openVaultSwitcherModal();
        },
    });

    // Shown on both mobile and PC whenever this browser holds a trusted offline vault.
    if (state.trustedDevice) {
        addItem({
            action: "forget-device",
            label: "Forget this device",
            title: "Remove the encrypted offline cache and trusted-device status from this browser",
            danger: true,
            onClick: async () => {
                close();
                if (isOffline && typeof confirmLeave === "function" && !(await confirmLeave())) return;
                const confirmed = await showConfirm(
                    "Remove the encrypted offline vault and trusted-device status from this browser? Your notes in Google Drive are not affected.",
                    "Forget this device"
                );
                if (!confirmed) return;
                const acctKey = state.activeAccountKey;
                try {
                    await withStatus("Forgetting device...", () => forgetDevice(acctKey));
                } catch (e) {
                    console.error("Failed to forget device", e);
                    await showAlert("Could not clear local offline data. Please try again.", "Error");
                    return;
                }
                state.trustedDevice = false;
                state.lastSyncAt = null;
                state.pendingOutboxCount = 0;
                if (state.mode === "offline") {
                    const remaining = await listTrustedAccounts().catch(() => []);
                    if (remaining.length > 0) {
                        logout();
                    } else {
                        logout({ forceLogin: true });
                    }
                } else {
                    await flashStatus("Device forgotten");
                }
            },
        });
    }

    // Native Android APK download section (mobile non-iOS browsers only).
    if (shouldShowAndroidAppDownload()) {
        addSection("Android App");
        addItem({
            id: "menu-download-android",
            action: "dl-android-apk",
            label: "Download Native Android App",
            title: isOffline
                ? "Connect to the internet to download eNotesMgr-release.apk"
                : "Download the signed Native Android APK (eNotesMgr-release.apk)",
            disabled: isOffline,
            onClick: async () => {
                if (isOfflineForDownload(isOffline)) {
                    close();
                    await triggerAndroidApkDownload({ isOffline: true, showAlertFn: showAlert });
                    return;
                }
                close();
                await triggerAndroidApkDownload({ isOffline: false, showAlertFn: showAlert });
            },
        });
    }

    // The export utility is a desktop command-line tool, so its download item is
    // shown on PC only (not mobile).
    if (!isMobile()) {
        addSection("Tools (PC only)");
        addItem({
            action: "dl-export",
            label: "Download Export Utility",
            title: "Download the command-line export utility (enotesmgr-export-cli.js)",
            onClick: () => {
                close();
                downloadExportUtility();
            },
        });
        addItem({
            action: "copy-token",
            label: "Copy Export Token",
            title: "Copy a token for the export utility's online mode",
            disabled: isOffline,
            onClick: () => {
                if (isOffline) return;
                close();
                copyExportToken();
            },
        });
        addItem({
            action: "decrypt-sensitive",
            label: "Decrypt Sensitive File",
            title: "Decrypt a sensitive note file (.sensitive) exported by the export utility. Stays on this device: nothing is sent to Google Drive",
            onClick: () => {
                close();
                decryptSensitiveFile();
            },
        });

        // "Wipe all App Data" is destructive and desktop-only (PC only).
        addSection("Danger Zone (PC only)");
        addItem({
            action: "wipe-data",
            label: "Wipe all App Data",
            title: "Permanently delete the eNotes Manager folder and all its contents from Google Drive",
            danger: true,
            disabled: isOffline,
            onClick: async () => {
                if (isOffline) return;
                close();
                if (typeof confirmLeave === "function" && !(await confirmLeave())) return;
                wipeAppData();
            },
        });
    }

    nav.appendChild(ul);
    backdrop.appendChild(nav);

    backdrop.addEventListener("click", (e) => {
        if (e.target === backdrop) close(); // click outside the pane
    });
    dismissBtn.addEventListener("click", close);
    document.addEventListener("keydown", onKey);

    rootEl.appendChild(backdrop);
    // Trigger slide-in animation.
    requestAnimationFrame(() => backdrop.classList.add("open"));
}
