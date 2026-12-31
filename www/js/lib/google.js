// Google OAuth via Google Identity Services (GIS) token client.
// We request a single Drive scope (drive.appdata by default — see driveConfig.js;
// the alternative is drive.file). The user's email is later obtained from the
// Drive about endpoint, so no extra profile scopes are needed.

import { DRIVE_SCOPE } from "./driveConfig.js";

const CLIENT_ID = "404699677771-aljb7q3d6789dh535g5r7piu3b2fdabf.apps.googleusercontent.com";
const SCOPE = DRIVE_SCOPE;

let tokenClient = null;
let gisReadyPromise = null;
let activeCallback = null;
let activeErrorCallback = null;

function loadGisScript() {
    if (window.google?.accounts?.oauth2) return Promise.resolve();
    if (gisReadyPromise) return gisReadyPromise;
    gisReadyPromise = new Promise((resolve, reject) => {
        const script = document.createElement("script");
        script.src = "https://accounts.google.com/gsi/client";
        script.async = true;
        script.defer = true;
        script.onload = () => {
            if (window.google?.accounts?.oauth2) {
                resolve();
            } else {
                gisReadyPromise = null;
                script.remove();
                reject(new Error("Failed to load Google Identity Services"));
            }
        };
        script.onerror = () => {
            gisReadyPromise = null;
            script.remove();
            reject(new Error("Failed to load Google Identity Services"));
        };
        document.head.appendChild(script);
    });
    return gisReadyPromise;
}

// Triggers the OAuth flow and resolves with an access token string.
// The consent screen only appears the first time; afterwards Google remembers
// the grant for this client and returns a token without re-prompting consent.
export async function requestAccessToken(options = {}) {
    const { prompt = "select_account", hint = "" } = options || {};
    await loadGisScript();

    return new Promise((resolve, reject) => {
        let settled = false;
        const onSuccess = (response) => {
            if (settled) return;
            settled = true;
            if (response && response.access_token) {
                resolve(response.access_token);
            } else if (response && response.error) {
                reject(new Error(response.error));
            } else {
                reject(new Error("No access token returned"));
            }
        };
        const onError = (err) => {
            if (settled) return;
            settled = true;
            reject(new Error(err && err.type ? err.type : "OAuth failed"));
        };

        activeCallback = onSuccess;
        activeErrorCallback = onError;

        if (!tokenClient) {
            tokenClient = window.google.accounts.oauth2.initTokenClient({
                client_id: CLIENT_ID,
                scope: SCOPE,
                callback: (response) => activeCallback && activeCallback(response),
                error_callback: (err) => activeErrorCallback && activeErrorCallback(err),
            });
        }
        // Reassign both handlers on every invocation so subsequent logins
        // (including popup cancel / errors) settle the current Promise.
        tokenClient.callback = onSuccess;
        tokenClient.error_callback = onError;

        // 'select_account' shows the account chooser so the user can pick
        // which Google account to use. It does NOT re-show the consent screen
        // once the grant exists (consent is only prompted the first time).
        const reqOpts = { prompt };
        if (typeof hint === "string" && hint) {
            reqOpts.hint = hint;
        }
        try {
            tokenClient.requestAccessToken(reqOpts);
        } catch (err) {
            if (!settled) {
                settled = true;
                reject(err);
            }
        }
    });
}

export function preloadGisScript() {
    return loadGisScript().catch(() => {});
}

// Single-shot hinted OAuth request (no fallback to select_account) for automatic
// startup reconnect. Rejects cleanly if blocked, cancelled, or interaction is required.
export function requestAccessTokenSilentAttempt(email) {
    return requestAccessToken({ prompt: "", hint: email || "" });
}

// Attempts a hinted OAuth token request when an email is known; falls back to
// the account chooser unless the user explicitly closed the popup.
export async function requestAccessTokenWithHint(email) {
    if (!email) {
        return requestAccessToken({ prompt: "select_account" });
    }
    try {
        return await requestAccessToken({ prompt: "", hint: email });
    } catch (err) {
        if (err && err.message === "popup_closed") {
            throw err;
        }
        return requestAccessToken({ prompt: "select_account", hint: email });
    }
}
