// Shared Auto-Reconnect & Background Sync Policy Controller for eNotesMgr.
//
// Pure ESM state machine with zero DOM dependencies (Node 22 & browser compatible).
// Coordinates compact sync pill states across network drops/returns, bounded
// exponential backoff retries, manual reconnect notifications, and stale
// foreground-return background syncs without ever triggering OAuth popups.

export const AUTO_SYNC_BACKOFF_MS = Object.freeze([1500, 4000, 10000]);
export const FOREGROUND_STALE_SYNC_MS = 5 * 60 * 1000;
export const CONNECTED_PILL_TTL_MS = 3500;

export const NON_RETRYABLE_REASONS = Object.freeze(new Set([
    "oauth_required",
    "consent_required",
    "password_required",
    "totp_required",
    "revoked",
    "account_mismatch",
    "vault_not_found",
    "logged_out",
]));

function normalizePendingCount(value) {
    return typeof value === "number" && Number.isFinite(value) && value > 0
        ? Math.floor(value)
        : 0;
}

function formatOfflineMessage(pendingCount) {
    const count = normalizePendingCount(pendingCount);
    return count > 0
        ? `Offline (no internet) \u00B7 Pending sync (${count})`
        : "Offline (no internet)";
}

function formatNeedsActionMessage(reason, customMessage = null) {
    if (typeof customMessage === "string" && customMessage.trim()) {
        return customMessage.trim();
    }
    switch (reason) {
        case "password_required":
            return "Vault changed \u00B7 Tap to verify Master Password";
        case "totp_required":
            return "2FA verification required \u00B7 Tap to reconnect";
        case "oauth_required":
        case "consent_required":
            return "Back online \u00B7 Tap to reconnect";
        case "account_mismatch":
            return "Account mismatch \u00B7 Tap to reconnect";
        case "retries_exhausted":
            return "Could not reconnect \u00B7 Tap to retry";
        case "revoked":
        case "vault_not_found":
        case "logged_out":
            return "Session ended \u00B7 Sign in again";
        default:
            return "Tap to reconnect";
    }
}

function formatConnectedMessage(res) {
    if (res && typeof res.message === "string" && res.message.trim()) {
        return res.message.trim();
    }
    const flushed =
        res && typeof res.flushedCount === "number" && Number.isFinite(res.flushedCount) && res.flushedCount > 0
            ? Math.floor(res.flushedCount)
            : 0;
    if (flushed > 0) {
        return `Connected \u00B7 Synced ${flushed} offline change(s)`;
    }
    return "Connected & synced";
}

/**
 * Create a bounded auto-sync state machine controller.
 *
 * @param {object} opts
 * @param {() => boolean} [opts.isOnlineFn]
 * @param {() => boolean} [opts.canRunSilentFn]
 * @param {(ctx: { attempt: number, pendingCount: number }) => Promise<{ ok: boolean, reason?: string, retryable?: boolean, message?: string, flushedCount?: number }>} [opts.runSilentSyncFn]
 * @param {(snapshot: { kind: "hidden"|"offline"|"connecting"|"connected"|"needs-action", message: string, reason: string|null, attempt: number, pendingCount: number }) => void} [opts.onStateChange]
 * @param {(fn: () => void, ms: number) => any} [opts.scheduleTimer]
 * @param {(id: any) => void} [opts.clearTimer]
 * @param {() => number} [opts.nowFn]
 * @param {readonly number[]} [opts.backoffDelaysMs]
 * @param {number} [opts.connectedPillTtlMs]
 * @param {number} [opts.foregroundStaleMs]
 */
export function createAutoSyncController(opts = {}) {
    const isOnlineFn =
        typeof opts.isOnlineFn === "function" ? opts.isOnlineFn : () => true;
    const canRunSilentFn =
        typeof opts.canRunSilentFn === "function" ? opts.canRunSilentFn : () => false;
    const runSilentSyncFn =
        typeof opts.runSilentSyncFn === "function"
            ? opts.runSilentSyncFn
            : async () => ({ ok: false, reason: "oauth_required", retryable: false });
    const onStateChange =
        typeof opts.onStateChange === "function" ? opts.onStateChange : null;
    const scheduleTimer =
        typeof opts.scheduleTimer === "function" ? opts.scheduleTimer : setTimeout;
    const clearTimer =
        typeof opts.clearTimer === "function" ? opts.clearTimer : clearTimeout;
    const nowFn =
        typeof opts.nowFn === "function" ? opts.nowFn : Date.now;
    const backoffDelaysMs = Array.isArray(opts.backoffDelaysMs)
        ? opts.backoffDelaysMs.slice()
        : AUTO_SYNC_BACKOFF_MS;
    const connectedPillTtlMs =
        typeof opts.connectedPillTtlMs === "number" &&
        Number.isFinite(opts.connectedPillTtlMs) &&
        opts.connectedPillTtlMs >= 0
            ? opts.connectedPillTtlMs
            : CONNECTED_PILL_TTL_MS;
    const foregroundStaleMs =
        typeof opts.foregroundStaleMs === "number" &&
        Number.isFinite(opts.foregroundStaleMs) &&
        opts.foregroundStaleMs >= 0
            ? opts.foregroundStaleMs
            : FOREGROUND_STALE_SYNC_MS;

    let destroyed = false;
    let gen = 0;
    let inFlight = false;
    let retryTimer = null;
    let connectedHideTimer = null;

    let currentState = {
        kind: "hidden",
        message: "",
        reason: null,
        attempt: 0,
        pendingCount: 0,
    };

    function getState() {
        return { ...currentState };
    }

    function cancelRetryTimer() {
        if (retryTimer !== null) {
            try {
                clearTimer(retryTimer);
            } catch (_) {}
            retryTimer = null;
        }
    }

    function cancelConnectedHideTimer() {
        if (connectedHideTimer !== null) {
            try {
                clearTimer(connectedHideTimer);
            } catch (_) {}
            connectedHideTimer = null;
        }
    }

    function cancelAllTimers() {
        cancelRetryTimer();
        cancelConnectedHideTimer();
    }

    function emit(next) {
        if (destroyed) return;
        currentState = {
            kind: next.kind,
            message: typeof next.message === "string" ? next.message : "",
            reason: typeof next.reason === "string" && next.reason ? next.reason : null,
            attempt: Number.isInteger(next.attempt) && next.attempt >= 0 ? next.attempt : 0,
            pendingCount: normalizePendingCount(next.pendingCount),
        };
        if (onStateChange) {
            try {
                onStateChange({ ...currentState });
            } catch (_) {}
        }
    }

    function scheduleConnectedAutoHide(myGen) {
        cancelConnectedHideTimer();
        connectedHideTimer = scheduleTimer(() => {
            connectedHideTimer = null;
            if (destroyed || myGen !== gen) return;
            emit({
                kind: "hidden",
                message: "",
                reason: null,
                attempt: 0,
                pendingCount: 0,
            });
        }, connectedPillTtlMs);
    }

    async function executeAttempt(myGen, attemptIndex, pendingCount, allowRetries) {
        if (destroyed || myGen !== gen) return;

        if (!isOnlineFn()) {
            inFlight = false;
            cancelAllTimers();
            emit({
                kind: "offline",
                message: formatOfflineMessage(pendingCount),
                reason: "network_offline",
                attempt: 0,
                pendingCount,
            });
            return;
        }

        if (!canRunSilentFn()) {
            inFlight = false;
            cancelAllTimers();
            emit({
                kind: "needs-action",
                message: formatNeedsActionMessage("oauth_required"),
                reason: "oauth_required",
                attempt: attemptIndex,
                pendingCount,
            });
            return;
        }

        inFlight = true;
        emit({
            kind: "connecting",
            message: "Connecting & syncing\u2026",
            reason: null,
            attempt: attemptIndex,
            pendingCount,
        });

        let res;
        try {
            res = await runSilentSyncFn({ attempt: attemptIndex, pendingCount });
        } catch (err) {
            res = {
                ok: false,
                reason: "network_error",
                retryable: true,
                error: err,
            };
        }

        if (destroyed || myGen !== gen) return;
        inFlight = false;

        if (res && res.ok === true) {
            cancelAllTimers();
            emit({
                kind: "connected",
                message: formatConnectedMessage(res),
                reason: null,
                attempt: attemptIndex,
                pendingCount: 0,
            });
            scheduleConnectedAutoHide(myGen);
            return;
        }

        if (!isOnlineFn()) {
            cancelAllTimers();
            emit({
                kind: "offline",
                message: formatOfflineMessage(pendingCount),
                reason: "network_offline",
                attempt: 0,
                pendingCount,
            });
            return;
        }

        const reason =
            res && typeof res.reason === "string" && res.reason
                ? res.reason
                : "sync_failed";
        const isNonRetryable =
            (res && res.retryable === false) ||
            NON_RETRYABLE_REASONS.has(reason);

        if (isNonRetryable) {
            cancelAllTimers();
            emit({
                kind: "needs-action",
                message: formatNeedsActionMessage(reason, res && res.message),
                reason,
                attempt: attemptIndex,
                pendingCount,
            });
            return;
        }

        if (allowRetries && attemptIndex < backoffDelaysMs.length) {
            const delayMs = backoffDelaysMs[attemptIndex];
            cancelRetryTimer();
            retryTimer = scheduleTimer(() => {
                retryTimer = null;
                void executeAttempt(myGen, attemptIndex + 1, pendingCount, true);
            }, delayMs);
            return;
        }

        cancelAllTimers();
        emit({
            kind: "needs-action",
            message: formatNeedsActionMessage("retries_exhausted"),
            reason: "retries_exhausted",
            attempt: attemptIndex,
            pendingCount,
        });
    }

    function onNetworkOffline({ pendingCount = 0 } = {}) {
        if (destroyed) return getState();
        const count = normalizePendingCount(pendingCount);
        cancelAllTimers();
        gen++;
        inFlight = false;
        emit({
            kind: "offline",
            message: formatOfflineMessage(count),
            reason: "network_offline",
            attempt: 0,
            pendingCount: count,
        });
        return getState();
    }

    function onNetworkOnline({ pendingCount = 0 } = {}) {
        if (destroyed) return getState();
        const count = normalizePendingCount(pendingCount);
        cancelAllTimers();
        gen++;
        const myGen = gen;
        inFlight = false;

        if (!isOnlineFn()) {
            emit({
                kind: "offline",
                message: formatOfflineMessage(count),
                reason: "network_offline",
                attempt: 0,
                pendingCount: count,
            });
            return getState();
        }

        if (!canRunSilentFn()) {
            emit({
                kind: "needs-action",
                message: formatNeedsActionMessage("oauth_required"),
                reason: "oauth_required",
                attempt: 0,
                pendingCount: count,
            });
            return getState();
        }

        void executeAttempt(myGen, 0, count, true);
        return getState();
    }

    function notifyManualConnected(message = "Connected & synced") {
        if (destroyed) return getState();
        cancelAllTimers();
        gen++;
        const myGen = gen;
        inFlight = false;
        emit({
            kind: "connected",
            message: typeof message === "string" && message.trim() ? message.trim() : "Connected & synced",
            reason: null,
            attempt: 0,
            pendingCount: 0,
        });
        scheduleConnectedAutoHide(myGen);
        return getState();
    }

    function onForegroundReturn({ pendingOutboxCount = 0, lastSyncAt = null } = {}) {
        if (destroyed) return false;
        if (inFlight || retryTimer !== null || currentState.kind === "connecting") {
            return false;
        }
        if (!isOnlineFn() || !canRunSilentFn()) {
            return false;
        }
        const pendingCount = normalizePendingCount(pendingOutboxCount);
        const isStale =
            typeof lastSyncAt === "number" &&
            Number.isFinite(lastSyncAt) &&
            (nowFn() - lastSyncAt) >= foregroundStaleMs;
        if (pendingCount === 0 && !isStale) {
            return false;
        }

        cancelAllTimers();
        gen++;
        const myGen = gen;
        void executeAttempt(myGen, 0, pendingCount, false);
        return true;
    }

    function destroy() {
        destroyed = true;
        gen++;
        inFlight = false;
        cancelAllTimers();
    }

    return {
        getState,
        onNetworkOffline,
        onNetworkOnline,
        notifyManualConnected,
        onForegroundReturn,
        destroy,
    };
}
