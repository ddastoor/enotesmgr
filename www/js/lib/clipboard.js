// Clipboard helper for copying secrets with a wall-clock auto-clear countdown,
// floating status toast, tab-return fallback, and logout cleanup.

export const DEFAULT_CLIPBOARD_CLEAR_SECONDS = 30;

let active = false;
let pendingClear = false;
let activeToken = 0;
let clearingToken = 0;
let expiresAt = 0;
let activeLabel = "Copied";
let intervalId = null;
let expiryTimeoutId = null;
let toastEl = null;
let toastTextEl = null;
let returnListenersAttached = false;

function stopTimers() {
    if (intervalId !== null) {
        clearInterval(intervalId);
        intervalId = null;
    }
    if (expiryTimeoutId !== null) {
        clearTimeout(expiryTimeoutId);
        expiryTimeoutId = null;
    }
}

function removeToast() {
    if (toastEl) {
        toastEl.remove();
        toastEl = null;
        toastTextEl = null;
    }
    if (typeof document !== "undefined") {
        const stray = document.getElementById("clipboard-toast");
        if (stray) stray.remove();
    }
}

function onVisibilityReturn() {
    if (typeof document === "undefined" || document.visibilityState === "hidden") return;
    attemptPendingClear();
}

function onWindowFocusReturn() {
    attemptPendingClear();
}

function attachReturnListeners() {
    if (returnListenersAttached) return;
    if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
        document.addEventListener("visibilitychange", onVisibilityReturn);
    }
    if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
        window.addEventListener("focus", onWindowFocusReturn);
    }
    returnListenersAttached = true;
}

function detachReturnListeners() {
    if (!returnListenersAttached) return;
    if (typeof document !== "undefined" && typeof document.removeEventListener === "function") {
        document.removeEventListener("visibilitychange", onVisibilityReturn);
    }
    if (typeof window !== "undefined" && typeof window.removeEventListener === "function") {
        window.removeEventListener("focus", onWindowFocusReturn);
    }
    returnListenersAttached = false;
}

function resetState() {
    activeToken += 1;
    clearingToken = 0;
    active = false;
    pendingClear = false;
    expiresAt = 0;
    stopTimers();
    detachReturnListeners();
    removeToast();
}

function formatCountdown(label, remainingSeconds) {
    return `${label} · Clearing clipboard in ${remainingSeconds}s`;
}

function renderToast(text) {
    if (typeof document === "undefined") return;
    const host = document.getElementById("overlay-root") || document.body;
    if (!host) return;

    if (!toastEl || !toastEl.isConnected) {
        removeToast();
        const toast = document.createElement("div");
        toast.id = "clipboard-toast";
        toast.className = "clipboard-toast";
        toast.setAttribute("role", "status");
        toast.setAttribute("aria-live", "polite");

        const msg = document.createElement("span");
        msg.id = "clipboard-toast-text";
        msg.className = "clipboard-toast-text";

        const actions = document.createElement("div");
        actions.className = "clipboard-toast-actions";

        const clearBtn = document.createElement("button");
        clearBtn.id = "btn-clipboard-clear";
        clearBtn.type = "button";
        clearBtn.className = "btn btn-sm btn-danger";
        clearBtn.textContent = "Clear now";
        clearBtn.addEventListener("click", () => {
            clearClipboardNow();
        });

        const keepBtn = document.createElement("button");
        keepBtn.id = "btn-clipboard-keep";
        keepBtn.type = "button";
        keepBtn.className = "btn btn-sm btn-tonal";
        keepBtn.textContent = "Keep";
        keepBtn.addEventListener("click", () => {
            cancelClipboardTimer();
        });

        actions.append(clearBtn, keepBtn);
        toast.append(msg, actions);
        host.appendChild(toast);

        toastEl = toast;
        toastTextEl = msg;
    }

    if (toastTextEl) {
        toastTextEl.textContent = text;
    }
}

async function writeClipboardText(value) {
    if (typeof navigator === "undefined" || !navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
        throw new Error("Clipboard API unavailable");
    }
    await navigator.clipboard.writeText(value);
}

function markPendingClear() {
    stopTimers();
    pendingClear = true;
    renderToast(`${activeLabel} · Clearing clipboard on return…`);
    attachReturnListeners();
}

async function attemptPendingClear() {
    if (!pendingClear || clearingToken === activeToken) return;
    const myToken = activeToken;
    clearingToken = myToken;
    detachReturnListeners();
    try {
        await writeClipboardText("");
        if (activeToken !== myToken) return;
        resetState();
    } catch (_) {
        if (activeToken !== myToken) return;
        // Tab still not focused enough to write clipboard; retry on next focus/visibility event.
        pendingClear = true;
        attachReturnListeners();
    } finally {
        if (clearingToken === myToken) clearingToken = 0;
    }
}

async function handleExpiry() {
    if (!active || pendingClear || clearingToken === activeToken) return;
    stopTimers();
    const myToken = activeToken;

    if (typeof document !== "undefined" && document.visibilityState === "hidden") {
        markPendingClear();
        return;
    }

    clearingToken = myToken;
    try {
        await writeClipboardText("");
        if (activeToken !== myToken) return;
        resetState();
    } catch (_) {
        if (activeToken !== myToken) return;
        markPendingClear();
    } finally {
        if (clearingToken === myToken) clearingToken = 0;
    }
}

function onTick() {
    if (!active || pendingClear) return;
    const remainingMs = expiresAt - Date.now();
    if (remainingMs <= 0) {
        handleExpiry();
        return;
    }
    const remainingSec = Math.max(1, Math.ceil(remainingMs / 1000));
    renderToast(formatCountdown(activeLabel, remainingSec));
}

/**
 * Copy a secret string to the system clipboard and schedule a wall-clock
 * auto-clear countdown with a floating toast.
 * @param {string} text
 * @param {{ label?: string, seconds?: number }} [options]
 * @returns {Promise<boolean>} true if copied, false if the clipboard write failed
 */
export async function copySecretWithAutoClear(
    text,
    { label = "Copied", seconds = DEFAULT_CLIPBOARD_CLEAR_SECONDS } = {}
) {
    const value = text == null ? "" : String(text);
    try {
        await writeClipboardText(value);
    } catch (_) {
        return false;
    }

    const durationSec = Number.isFinite(seconds) && seconds > 0
        ? seconds
        : DEFAULT_CLIPBOARD_CLEAR_SECONDS;
    const durationMs = durationSec * 1000;

    // Cleanly replace any prior countdown / pending clear before starting the new one.
    resetState();
    active = true;
    pendingClear = false;
    activeLabel = label || "Copied";
    expiresAt = Date.now() + durationMs;

    renderToast(formatCountdown(activeLabel, Math.max(1, Math.ceil(durationSec))));

    intervalId = setInterval(onTick, 1000);
    expiryTimeoutId = setTimeout(onTick, Math.max(0, Math.ceil(durationMs)));
    return true;
}

/**
 * Cancel the active auto-clear countdown and hide the toast without clearing the clipboard.
 */
export function cancelClipboardTimer() {
    resetState();
}

/**
 * Immediately overwrite the clipboard with "", cancel any timer, and hide the toast.
 * @returns {Promise<boolean>}
 */
export async function clearClipboardNow() {
    resetState();
    try {
        await writeClipboardText("");
        return true;
    } catch (_) {
        return false;
    }
}

/**
 * Best-effort clipboard wipe on logout: only clears if a secret countdown (or pending
 * clear) is active, then cancels the timer and removes the toast.
 * @returns {Promise<void>}
 */
export async function clearClipboardOnLogout() {
    if (!active && !pendingClear) return;
    resetState();
    try {
        await writeClipboardText("");
    } catch (_) {
        // Ignore clipboard errors during logout (e.g. idle timeout while unfocused).
    }
}
