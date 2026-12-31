import { runNewUserLogin } from "../newUserLogin.js";
import { isLocalVaultSupported } from "../lib/localVault.js";

// Master password must be >= 8 chars and contain at least one digit.
export function validateMasterPassword(pwd) {
    if (pwd.length < 8) return "Master password must be at least 8 characters long.";
    if (!/\d/.test(pwd)) return "Master password must contain at least 1 digit.";
    // The unlock box treats exactly 16 digits as a recovery code, so such a
    // master password could never be used to log in.
    if (/^\d{16}$/.test(pwd)) return "Master password can't be exactly 16 digits (that format is reserved for recovery codes).";
    return null;
}

export function render(container) {
    const trustOptInHtml = isLocalVaultSupported()
        ? `
                <label class="trust-optin">
                    <input id="setup-trust-device" type="checkbox" />
                    <span>Trust this device (skip Google sign-in &amp; enable offline read-only access)</span>
                </label>`
        : "";

    container.innerHTML = `
        <div class="page page-centered">
            <div class="auth-card">
                <h1 class="brand-title small">eNotesMgr</h1>
                <h2 class="page-heading">Set up your account</h2>

                <label class="field-label" for="su-pwd">Master password:</label>
                <input id="su-pwd" type="password" class="text-input" autocomplete="new-password" />

                <label class="field-label" for="su-pwd2">Re-enter master password:</label>
                <input id="su-pwd2" type="password" class="text-input" autocomplete="new-password" />

                <p class="muted small">10 recovery codes will be generated and downloaded. Use them if you ever forget your master password.</p>
${trustOptInHtml}

                <div id="su-error" class="inline-error"></div>

                <button id="su-finish" class="btn btn-filled full-width">Finish Setup</button>
            </div>
        </div>`;

    const pwd = container.querySelector("#su-pwd");
    const pwd2 = container.querySelector("#su-pwd2");
    const trustCb = container.querySelector("#setup-trust-device");
    const err = container.querySelector("#su-error");
    const finishBtn = container.querySelector("#su-finish");

    finishBtn.addEventListener("click", async () => {
        if (finishBtn.disabled) return;
        err.textContent = "";
        const p1 = pwd.value;
        const p2 = pwd2.value;

        const ruleError = validateMasterPassword(p1);
        if (ruleError) { err.textContent = ruleError; return; }
        if (p1 !== p2) { err.textContent = "The two passwords do not match."; return; }

        finishBtn.disabled = true;
        try {
            await runNewUserLogin(p1, { trustDevice: Boolean(trustCb && trustCb.checked) });
        } catch (e) {
            console.error(e);
            err.textContent = e && e.message === "ENCRYPT_VERIFY_FAILED"
                ? "Could not securely create your account (encryption self-check failed). Please try again."
                : "Something went wrong creating your account. Please try again.";
        } finally {
            if (finishBtn.isConnected) finishBtn.disabled = false;
        }
    });
}
