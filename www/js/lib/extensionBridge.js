// Zero-secret, session-scoped window.postMessage companion bridge for eNotesMgr.
// Coordinates with the local Manifest V3 Chrome companion extension without ever
// writing secrets to extension storage or transmitting raw TOTP seeds or HTML.
// Pure ESM, compatible with modern browsers and Node 22 test harnesses.

import {
    extractAllLoginsFromHtml,
    extractHostname,
    matchDomainToLogin,
    matchTitleBrandToHostname,
} from "./loginParser.js";
import { isSensitiveContent } from "./sensitiveNote.js";
import { computeTotp, constantTimeEqual } from "./totp.js";
import { generateRandomPassword } from "./pwgen.js";
import { normalizeAliasBaseEmail } from "./emailAlias.js";

export const BRIDGE_CHANNEL = "enotesmgr-companion-v2";

export const BRIDGE_TYPES = Object.freeze({
    HELLO: "ENOTESMGR_BRIDGE_HELLO",
    ACK: "ENOTESMGR_BRIDGE_ACK",
    QUERY_MATCHES: "ENOTESMGR_QUERY_MATCHES",
    QUERY_MATCHES_RESULT: "ENOTESMGR_QUERY_MATCHES_RESULT",
    FETCH_CREDENTIAL: "ENOTESMGR_FETCH_CREDENTIAL",
    FETCH_CREDENTIAL_RESULT: "ENOTESMGR_FETCH_CREDENTIAL_RESULT",
    GET_EXTENSION_CONTEXT: "ENOTESMGR_GET_EXTENSION_CONTEXT",
    GET_EXTENSION_CONTEXT_RESULT: "ENOTESMGR_GET_EXTENSION_CONTEXT_RESULT",
    GENERATE_PASSWORD: "ENOTESMGR_GENERATE_PASSWORD",
    GENERATE_PASSWORD_RESULT: "ENOTESMGR_GENERATE_PASSWORD_RESULT",
    SAVE_OR_UPDATE_LOGIN: "ENOTESMGR_SAVE_OR_UPDATE_LOGIN",
    SAVE_OR_UPDATE_LOGIN_RESULT: "ENOTESMGR_SAVE_OR_UPDATE_LOGIN_RESULT",
    VAULT_LOCKED: "ENOTESMGR_VAULT_LOCKED",
});

const OUTGOING_TYPES = new Set([
    BRIDGE_TYPES.ACK,
    BRIDGE_TYPES.QUERY_MATCHES_RESULT,
    BRIDGE_TYPES.FETCH_CREDENTIAL_RESULT,
    BRIDGE_TYPES.GET_EXTENSION_CONTEXT_RESULT,
    BRIDGE_TYPES.GENERATE_PASSWORD_RESULT,
    BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN_RESULT,
    BRIDGE_TYPES.VAULT_LOCKED,
]);

const MAX_MATCH_TOKENS = 500;
const MATCH_TOKEN_TTL_MS = 10 * 60 * 1000; // 10 minutes

let activeWindow = null;
let messageListener = null;
let activeCallbacks = null;
let sessionNonce = null;
let extensionDetected = false;

// RAM-only ephemeral matchId -> credential record (cleared on lock/teardown).
const matchTokenMap = new Map();

function generateRandomHex(byteLen = 16) {
    const cryptoObj = globalThis.crypto;
    if (!cryptoObj || typeof cryptoObj.getRandomValues !== "function") {
        throw new Error("Secure crypto.getRandomValues is unavailable");
    }
    const bytes = new Uint8Array(byteLen);
    try {
        cryptoObj.getRandomValues(bytes);
        let hex = "";
        for (let i = 0; i < bytes.length; i++) {
            hex += bytes[i].toString(16).padStart(2, "0");
        }
        return hex;
    } finally {
        bytes.fill(0);
    }
}

function getTrustedOrigin(win) {
    const origin = win?.location?.origin;
    if (typeof origin !== "string" || !origin || origin === "null") {
        return null;
    }
    try {
        const parsed = new URL(origin);
        if (parsed.origin === "null") return null;
        return parsed.origin;
    } catch {
        return null;
    }
}

function isSameTrustedOrigin(event, win, expectedOrigin) {
    if (!event || !win || !expectedOrigin) return false;
    if (event.source !== win) return false;
    if (typeof event.origin !== "string" || !event.origin || event.origin === "null") {
        return false;
    }

    // Use native Origin API when available (rejects opaque "null" origin collisions),
    // falling back cleanly to URL-normalized origin comparison for browsers and Node 22.
    if (typeof globalThis.Origin === "function" && typeof globalThis.Origin.from === "function") {
        try {
            const trusted = globalThis.Origin.from(expectedOrigin);
            if (trusted.opaque) return false;
            let sender;
            try {
                sender = globalThis.Origin.from(event);
            } catch {
                sender = globalThis.Origin.from(event.origin);
            }
            return !sender.opaque && sender.isSameOrigin(trusted);
        } catch {
            return false;
        }
    }

    return event.origin === expectedOrigin;
}

function safeCallBool(fn, fallback = false) {
    if (typeof fn !== "function") return fallback;
    try {
        return Boolean(fn());
    } catch {
        return fallback;
    }
}

function sanitizeRequestId(raw) {
    if (typeof raw === "string") {
        return raw.length <= 128 ? raw : raw.slice(0, 128);
    }
    if (typeof raw === "number" && Number.isFinite(raw)) {
        return raw;
    }
    return null;
}

function pruneMatchTokenMap(now = Date.now()) {
    for (const [id, entry] of matchTokenMap.entries()) {
        if (!entry || now - entry.createdAt > MATCH_TOKEN_TTL_MS) {
            matchTokenMap.delete(id);
        }
    }
    while (matchTokenMap.size > MAX_MATCH_TOKENS) {
        const oldestKey = matchTokenMap.keys().next().value;
        if (oldestKey === undefined) break;
        matchTokenMap.delete(oldestKey);
    }
}

function postToOrigin(win, payload) {
    const targetOrigin = getTrustedOrigin(win);
    if (!win || typeof win.postMessage !== "function" || !targetOrigin) return false;
    try {
        win.postMessage(payload, targetOrigin);
        return true;
    } catch {
        return false;
    }
}

function isValidSessionNonce(candidate) {
    return (
        typeof candidate === "string" &&
        typeof sessionNonce === "string" &&
        sessionNonce.length > 0 &&
        constantTimeEqual(candidate, sessionNonce)
    );
}

async function resolveLiveTotpCode(totpSpec, computeLiveTotpFn) {
    if (!totpSpec || typeof totpSpec !== "object") return "";
    try {
        let code = "";
        if (typeof computeLiveTotpFn === "function") {
            code = await computeLiveTotpFn(totpSpec);
        } else if (typeof totpSpec.secret === "string" && totpSpec.secret) {
            code = await computeTotp(totpSpec.secret, {
                period: totpSpec.period,
                digits: totpSpec.digits,
                algorithm: totpSpec.algorithm,
            });
        }
        if (typeof code === "string") {
            const clean = code.replace(/\s+/g, "");
            if (/^\d{6,8}$/.test(clean)) {
                return clean;
            }
        }
    } catch {
        return "";
    }
    return "";
}

async function handleQueryMatches(win, callbacks, data, requestId) {
    if (!isValidSessionNonce(data.nonce)) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.QUERY_MATCHES_RESULT,
            requestId,
            ok: false,
            unlocked: false,
            error: "invalid_nonce",
            matches: [],
        });
        return;
    }

    if (safeCallBool(callbacks.isBridgeDisabled, false)) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.QUERY_MATCHES_RESULT,
            requestId,
            ok: false,
            unlocked: false,
            bridgeDisabled: true,
            error: "bridge_disabled",
            matches: [],
        });
        return;
    }

    if (!safeCallBool(callbacks.isUnlocked, false)) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.QUERY_MATCHES_RESULT,
            requestId,
            ok: false,
            unlocked: false,
            error: "vault_locked",
            matches: [],
        });
        return;
    }

    const cleanHost = extractHostname(typeof data.hostname === "string" ? data.hostname : "");
    if (!cleanHost) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.QUERY_MATCHES_RESULT,
            requestId,
            ok: true,
            unlocked: true,
            matches: [],
        });
        return;
    }

    const nonceAtStart = sessionNonce;
    let notes = [];
    if (typeof callbacks.getVaultNotes === "function") {
        try {
            const fetched = await callbacks.getVaultNotes();
            if (Array.isArray(fetched)) notes = fetched;
        } catch {
            notes = [];
        }
    }

    // Guard against vault lock, bridge disable, or teardown during async note retrieval.
    if (
        win !== activeWindow ||
        !isValidSessionNonce(nonceAtStart) ||
        safeCallBool(callbacks.isBridgeDisabled, false) ||
        !safeCallBool(callbacks.isUnlocked, false)
    ) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.QUERY_MATCHES_RESULT,
            requestId,
            ok: false,
            unlocked: false,
            error: "vault_locked",
            matches: [],
        });
        return;
    }

    const now = Date.now();
    pruneMatchTokenMap(now);

    const matches = [];

    for (const note of notes) {
        if (!note || typeof note !== "object") continue;

        const rawHtml =
            typeof note.html === "string"
                ? note.html
                : (typeof note.content === "string"
                    ? note.content
                    : (typeof note.text === "string" ? note.text : ""));

        // Hard security invariant: never scan locked Sensitive Notes or raw envelopes.
        if (
            (Boolean(note.isSensitive) && !Boolean(note.isUnlocked)) ||
            isSensitiveContent(rawHtml)
        ) {
            continue;
        }

        // Skip binary attachments / data URLs.
        if (Boolean(note.isBinary) || rawHtml.trimStart().startsWith("data:")) {
            continue;
        }

        const noteTitle =
            typeof note.name === "string"
                ? note.name.trim()
                : (typeof note.title === "string" ? note.title.trim() : "");
        const noteId = note.id != null ? String(note.id) : noteTitle;

        const extracted = extractAllLoginsFromHtml(rawHtml, noteTitle);
        if (!extracted.hasCredentials || extracted.logins.length === 0) continue;

        for (const login of extracted.logins) {
            let matchType = null;
            const hasExplicitDomain = Boolean(login.domain || login.website);

            if (
                (login.domain && matchDomainToLogin(cleanHost, login.domain)) ||
                (login.website && matchDomainToLogin(cleanHost, login.website))
            ) {
                matchType = "domain";
            } else if (!hasExplicitDomain) {
                // Only fall back to conservative title-brand matching when the login
                // entry does not specify a conflicting explicit Website/domain.
                const titleMatch = matchTitleBrandToHostname(noteTitle, cleanHost);
                if (titleMatch.matched) {
                    matchType = "title";
                }
            }

            if (!matchType) continue;

            const matchId = generateRandomHex(16);
            matchTokenMap.set(matchId, {
                noteId,
                noteTitle,
                label: login.label || "",
                username: login.username || "",
                password: login.password || "",
                domain: login.domain || "",
                totpSpec: login.totpSpec || null,
                matchType,
                createdAt: now,
            });

            // METADATA ONLY: strictly zero passwords, zero TOTP seeds, zero raw HTML.
            matches.push({
                matchId,
                noteId,
                noteTitle,
                label: login.label || "",
                username: login.username || "",
                domain: login.domain || "",
                matchType,
                hasPassword: Boolean(login.password),
                hasTotp: Boolean(login.totpSpec),
            });
        }
    }

    pruneMatchTokenMap(now);

    matches.sort((a, b) => {
        const typeOrder = (a.matchType === "domain" ? 0 : 1) - (b.matchType === "domain" ? 0 : 1);
        if (typeOrder !== 0) return typeOrder;
        return (a.noteTitle || "").localeCompare(b.noteTitle || "", undefined, { sensitivity: "base" });
    });

    postToOrigin(win, {
        channel: BRIDGE_CHANNEL,
        type: BRIDGE_TYPES.QUERY_MATCHES_RESULT,
        requestId,
        ok: true,
        unlocked: true,
        matches,
    });
}

async function handleFetchCredential(win, callbacks, data, requestId) {
    if (!isValidSessionNonce(data.nonce)) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.FETCH_CREDENTIAL_RESULT,
            requestId,
            ok: false,
            error: "invalid_nonce",
        });
        return;
    }

    if (safeCallBool(callbacks.isBridgeDisabled, false)) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.FETCH_CREDENTIAL_RESULT,
            requestId,
            ok: false,
            error: "bridge_disabled",
        });
        return;
    }

    if (!safeCallBool(callbacks.isUnlocked, false)) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.FETCH_CREDENTIAL_RESULT,
            requestId,
            ok: false,
            error: "vault_locked",
        });
        return;
    }

    const matchId = typeof data.matchId === "string" ? data.matchId : "";
    const entry = matchId ? matchTokenMap.get(matchId) : null;
    if (!entry) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.FETCH_CREDENTIAL_RESULT,
            requestId,
            ok: false,
            error: "invalid_match",
        });
        return;
    }

    if (Date.now() - entry.createdAt > MATCH_TOKEN_TTL_MS) {
        matchTokenMap.delete(matchId);
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.FETCH_CREDENTIAL_RESULT,
            requestId,
            ok: false,
            error: "expired_match",
        });
        return;
    }

    const cleanHost = extractHostname(typeof data.hostname === "string" ? data.hostname : "");
    if (!cleanHost) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.FETCH_CREDENTIAL_RESULT,
            requestId,
            ok: false,
            error: "domain_mismatch",
        });
        return;
    }

    if (entry.matchType === "domain") {
        if (!entry.domain || !matchDomainToLogin(cleanHost, entry.domain)) {
            postToOrigin(win, {
                channel: BRIDGE_CHANNEL,
                type: BRIDGE_TYPES.FETCH_CREDENTIAL_RESULT,
                requestId,
                ok: false,
                error: "domain_mismatch",
            });
            return;
        }
    } else if (entry.matchType === "title") {
        if (data.allowTitleMatch !== true) {
            postToOrigin(win, {
                channel: BRIDGE_CHANNEL,
                type: BRIDGE_TYPES.FETCH_CREDENTIAL_RESULT,
                requestId,
                ok: false,
                error: "title_match_not_confirmed",
            });
            return;
        }
        if (!matchTitleBrandToHostname(entry.noteTitle, cleanHost).matched) {
            postToOrigin(win, {
                channel: BRIDGE_CHANNEL,
                type: BRIDGE_TYPES.FETCH_CREDENTIAL_RESULT,
                requestId,
                ok: false,
                error: "domain_mismatch",
            });
            return;
        }
    } else {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.FETCH_CREDENTIAL_RESULT,
            requestId,
            ok: false,
            error: "domain_mismatch",
        });
        return;
    }

    const nonceAtStart = sessionNonce;
    const totpCode = entry.totpSpec
        ? await resolveLiveTotpCode(entry.totpSpec, callbacks.computeLiveTotp)
        : "";

    // Guard against vault lock, bridge disable, or token purge during async TOTP calculation.
    if (
        win !== activeWindow ||
        !isValidSessionNonce(nonceAtStart) ||
        !matchTokenMap.has(matchId) ||
        safeCallBool(callbacks.isBridgeDisabled, false) ||
        !safeCallBool(callbacks.isUnlocked, false)
    ) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.FETCH_CREDENTIAL_RESULT,
            requestId,
            ok: false,
            error: "vault_locked",
        });
        return;
    }

    postToOrigin(win, {
        channel: BRIDGE_CHANNEL,
        type: BRIDGE_TYPES.FETCH_CREDENTIAL_RESULT,
        requestId,
        ok: true,
        username: entry.username,
        password: entry.password,
        totpCode,
        noteTitle: entry.noteTitle,
        label: entry.label,
    });
}

async function handleGetExtensionContext(win, callbacks, data, requestId) {
    if (!isValidSessionNonce(data.nonce)) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.GET_EXTENSION_CONTEXT_RESULT,
            requestId,
            ok: false,
            unlocked: false,
            error: "invalid_nonce",
            aliasBaseEmail: "",
            savedDomainIndex: [],
        });
        return;
    }

    if (safeCallBool(callbacks.isBridgeDisabled, false)) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.GET_EXTENSION_CONTEXT_RESULT,
            requestId,
            ok: false,
            unlocked: false,
            bridgeDisabled: true,
            error: "bridge_disabled",
            aliasBaseEmail: "",
            savedDomainIndex: [],
        });
        return;
    }

    if (!safeCallBool(callbacks.isUnlocked, false)) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.GET_EXTENSION_CONTEXT_RESULT,
            requestId,
            ok: false,
            unlocked: false,
            error: "vault_locked",
            aliasBaseEmail: "",
            savedDomainIndex: [],
        });
        return;
    }

    const nonceAtStart = sessionNonce;
    let items = [];
    if (typeof callbacks.getVaultNotes === "function") {
        try {
            const fetched = await callbacks.getVaultNotes();
            if (Array.isArray(fetched)) items = fetched;
        } catch {
            items = [];
        }
    }

    if (
        win !== activeWindow ||
        !isValidSessionNonce(nonceAtStart) ||
        safeCallBool(callbacks.isBridgeDisabled, false) ||
        !safeCallBool(callbacks.isUnlocked, false)
    ) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.GET_EXTENSION_CONTEXT_RESULT,
            requestId,
            ok: false,
            unlocked: false,
            error: "vault_locked",
            aliasBaseEmail: "",
            savedDomainIndex: [],
        });
        return;
    }

    const savedDomainIndex = [];
    for (const note of items) {
        if (!note || typeof note !== "object") continue;

        const rawHtml =
            typeof note.html === "string"
                ? note.html
                : (typeof note.content === "string"
                    ? note.content
                    : (typeof note.text === "string" ? note.text : ""));

        // Hard security invariant: strictly exclude locked Sensitive Notes & sensitive envelopes.
        if (
            (Boolean(note.isSensitive) && !Boolean(note.isUnlocked)) ||
            isSensitiveContent(rawHtml)
        ) {
            continue;
        }

        if (Boolean(note.isBinary) || rawHtml.trimStart().startsWith("data:")) {
            continue;
        }

        const noteName =
            typeof note.name === "string"
                ? note.name.trim()
                : (typeof note.title === "string" ? note.title.trim() : "");
        const noteId = note.id != null ? String(note.id) : noteName;

        const extracted = extractAllLoginsFromHtml(rawHtml, noteName);
        if (!extracted.hasCredentials || extracted.logins.length === 0) continue;

        const domainSet = new Set();
        for (const login of extracted.logins) {
            if (login.domain) {
                const h = extractHostname(login.domain);
                if (h) domainSet.add(h);
            }
            if (login.website) {
                const h = extractHostname(login.website);
                if (h) domainSet.add(h);
            }
        }

        if (domainSet.size > 0) {
            savedDomainIndex.push({
                noteId,
                noteName,
                domains: Array.from(domainSet),
            });
        }
    }

    let rawAliasBase = "";
    if (typeof callbacks.getAliasBaseEmail === "function") {
        try {
            const val = callbacks.getAliasBaseEmail();
            if (typeof val === "string") rawAliasBase = val;
        } catch {
            rawAliasBase = "";
        }
    }
    const aliasBaseEmail = normalizeAliasBaseEmail(rawAliasBase);

    postToOrigin(win, {
        channel: BRIDGE_CHANNEL,
        type: BRIDGE_TYPES.GET_EXTENSION_CONTEXT_RESULT,
        requestId,
        ok: true,
        unlocked: true,
        aliasBaseEmail,
        savedDomainIndex,
    });
}

function handleGeneratePassword(win, callbacks, data, requestId) {
    if (!isValidSessionNonce(data.nonce)) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.GENERATE_PASSWORD_RESULT,
            requestId,
            ok: false,
            error: "invalid_nonce",
            password: "",
        });
        return;
    }

    if (safeCallBool(callbacks.isBridgeDisabled, false)) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.GENERATE_PASSWORD_RESULT,
            requestId,
            ok: false,
            bridgeDisabled: true,
            error: "bridge_disabled",
            password: "",
        });
        return;
    }

    if (!safeCallBool(callbacks.isUnlocked, false)) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.GENERATE_PASSWORD_RESULT,
            requestId,
            ok: false,
            error: "vault_locked",
            password: "",
        });
        return;
    }

    try {
        const generated = generateRandomPassword({
            length: data.length !== undefined ? data.length : 20,
            upper: data.upper !== false,
            lower: data.lower !== false,
            digits: data.digits !== false,
            symbols: data.symbols !== false,
            excludeAmbiguous: Boolean(data.excludeAmbiguous),
        });
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.GENERATE_PASSWORD_RESULT,
            requestId,
            ok: true,
            password: generated.value,
            entropyBits: generated.entropyBits,
        });
    } catch {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.GENERATE_PASSWORD_RESULT,
            requestId,
            ok: false,
            error: "generate_failed",
            password: "",
        });
    }
}

async function handleSaveOrUpdateLogin(win, callbacks, data, requestId) {
    if (!isValidSessionNonce(data.nonce)) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN_RESULT,
            requestId,
            ok: false,
            error: "invalid_nonce",
        });
        return;
    }

    if (safeCallBool(callbacks.isBridgeDisabled, false)) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN_RESULT,
            requestId,
            ok: false,
            bridgeDisabled: true,
            error: "bridge_disabled",
        });
        return;
    }

    if (!safeCallBool(callbacks.isUnlocked, false)) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN_RESULT,
            requestId,
            ok: false,
            error: "vault_locked",
        });
        return;
    }

    const cleanHost = extractHostname(typeof data.hostname === "string" ? data.hostname : "");
    if (!cleanHost) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN_RESULT,
            requestId,
            ok: false,
            error: "invalid_hostname",
        });
        return;
    }

    const mode = data.mode === undefined || data.mode === "" ? "save" : data.mode;
    if (mode !== "save" && mode !== "update") {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN_RESULT,
            requestId,
            ok: false,
            error: "invalid_mode",
        });
        return;
    }

    const password = typeof data.password === "string" ? data.password : "";
    if (!password || password.length > 1024) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN_RESULT,
            requestId,
            ok: false,
            error: "invalid_password",
        });
        return;
    }

    const username = typeof data.username === "string" ? data.username.trim().slice(0, 512) : "";
    const title = typeof data.title === "string" ? data.title.trim().slice(0, 200) : "";
    const targetNoteId = typeof data.targetNoteId === "string" ? data.targetNoteId.trim().slice(0, 200) : "";

    let cleanUrl = `https://${cleanHost}`;
    if (typeof data.url === "string" && data.url.trim()) {
        try {
            const parsed = new URL(data.url.trim());
            const urlHost = extractHostname(parsed.hostname);
            if ((parsed.protocol === "https:" || parsed.protocol === "http:") && urlHost === cleanHost) {
                cleanUrl = `${parsed.origin}${parsed.pathname}`.slice(0, 300);
            }
        } catch {
            // Fall back to canonical https://<cleanHost>.
        }
    }

    if (typeof callbacks.onSaveOrUpdateLogin !== "function") {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN_RESULT,
            requestId,
            ok: false,
            error: "not_supported",
        });
        return;
    }

    const nonceAtStart = sessionNonce;
    let saveResult = null;
    try {
        saveResult = await callbacks.onSaveOrUpdateLogin({
            hostname: cleanHost,
            url: cleanUrl,
            username,
            password,
            title,
            mode,
            targetNoteId: targetNoteId || undefined,
        });
    } catch {
        saveResult = { ok: false, error: "save_failed" };
    }

    if (
        win !== activeWindow ||
        !isValidSessionNonce(nonceAtStart) ||
        safeCallBool(callbacks.isBridgeDisabled, false) ||
        !safeCallBool(callbacks.isUnlocked, false)
    ) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN_RESULT,
            requestId,
            ok: false,
            error: "vault_locked",
        });
        return;
    }

    if (!saveResult || !saveResult.ok) {
        postToOrigin(win, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN_RESULT,
            requestId,
            ok: false,
            error: typeof saveResult?.error === "string" && saveResult.error ? saveResult.error : "save_failed",
        });
        return;
    }

    postToOrigin(win, {
        channel: BRIDGE_CHANNEL,
        type: BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN_RESULT,
        requestId,
        ok: true,
        mode: saveResult.mode === "update" ? "update" : "save",
        noteId: typeof saveResult.noteId === "string" ? saveResult.noteId : "",
        noteName: typeof saveResult.noteName === "string" ? saveResult.noteName : "",
    });
}

/**
 * Initialize the session-scoped eNotesMgr companion bridge on `window`
 * (or an injected window-like target for Node 22 tests).
 * Generates a fresh 128-bit cryptographic sessionNonce and enforces exact
 * origin, source, channel, nonce, unlocked, and anti-phishing domain checks.
 *
 * @param {{
 *   isUnlocked?: () => boolean,
 *   isBridgeDisabled?: () => boolean,
 *   getVaultNotes?: () => Array<object> | Promise<Array<object>>,
 *   computeLiveTotp?: (totpSpec: object) => string | Promise<string>,
 *   onBridgeDetected?: (detected: boolean) => void,
 *   window?: Window
 * }} [callbacks={}]
 * @returns {{ teardown: () => void }}
 */
export function initExtensionBridge(callbacks = {}) {
    teardownExtensionBridge();

    const targetWin = callbacks?.window || (typeof window !== "undefined" ? window : null);
    if (!targetWin || typeof targetWin.addEventListener !== "function") {
        return { teardown: teardownExtensionBridge };
    }

    activeWindow = targetWin;
    activeCallbacks = callbacks && typeof callbacks === "object" ? callbacks : {};
    sessionNonce = generateRandomHex(16);
    extensionDetected = false;
    matchTokenMap.clear();

    messageListener = (event) => {
        const expectedOrigin = getTrustedOrigin(activeWindow);
        if (!isSameTrustedOrigin(event, activeWindow, expectedOrigin)) return;

        const data = event.data;
        if (!data || typeof data !== "object" || data.channel !== BRIDGE_CHANNEL) return;
        const type = data.type;
        if (typeof type !== "string" || OUTGOING_TYPES.has(type)) return;

        const requestId = sanitizeRequestId(data.requestId);

        if (type === BRIDGE_TYPES.HELLO) {
            const bridgeDisabled = safeCallBool(activeCallbacks.isBridgeDisabled, false);
            const unlocked = safeCallBool(activeCallbacks.isUnlocked, false);
            extensionDetected = true;
            if (typeof activeCallbacks.onBridgeDetected === "function") {
                try {
                    activeCallbacks.onBridgeDetected(true);
                } catch {
                    // Never allow a UI callback error to block handshake ACK.
                }
            }
            postToOrigin(activeWindow, {
                channel: BRIDGE_CHANNEL,
                type: BRIDGE_TYPES.ACK,
                requestId,
                nonce: sessionNonce,
                unlocked,
                bridgeDisabled,
            });
            return;
        }

        if (type === BRIDGE_TYPES.QUERY_MATCHES) {
            void handleQueryMatches(activeWindow, activeCallbacks, data, requestId);
            return;
        }

        if (type === BRIDGE_TYPES.FETCH_CREDENTIAL) {
            void handleFetchCredential(activeWindow, activeCallbacks, data, requestId);
            return;
        }

        if (type === BRIDGE_TYPES.GET_EXTENSION_CONTEXT) {
            void handleGetExtensionContext(activeWindow, activeCallbacks, data, requestId);
            return;
        }

        if (type === BRIDGE_TYPES.GENERATE_PASSWORD) {
            handleGeneratePassword(activeWindow, activeCallbacks, data, requestId);
            return;
        }

        if (type === BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN) {
            void handleSaveOrUpdateLogin(activeWindow, activeCallbacks, data, requestId);
        }
    };

    activeWindow.addEventListener("message", messageListener);
    return { teardown: teardownExtensionBridge };
}

/**
 * Immediately purge all ephemeral match tokens from RAM, rotate the 128-bit
 * sessionNonce so prior handshakes cannot query or fetch, and notify the
 * companion extension on window.location.origin that the vault is locked.
 */
export function notifyVaultLocked() {
    const retiringNonce = sessionNonce;
    matchTokenMap.clear();
    if (sessionNonce !== null) {
        sessionNonce = generateRandomHex(16);
    }
    if (activeWindow) {
        postToOrigin(activeWindow, {
            channel: BRIDGE_CHANNEL,
            type: BRIDGE_TYPES.VAULT_LOCKED,
            ...(retiringNonce ? { nonce: retiringNonce } : {}),
        });
    }
}

/**
 * Return true if the local companion extension has completed a HELLO handshake
 * in the current bridge lifecycle.
 *
 * @returns {boolean}
 */
export function isExtensionDetected() {
    return extensionDetected;
}

/**
 * Detach the window message listener, purge all RAM tokens, wipe the session
 * nonce, and reset bridge detection state.
 */
export function teardownExtensionBridge() {
    if (activeWindow && messageListener && typeof activeWindow.removeEventListener === "function") {
        try {
            activeWindow.removeEventListener("message", messageListener);
        } catch {
            // Ignore cleanup errors on detached/mock windows.
        }
    }
    matchTokenMap.clear();
    activeWindow = null;
    messageListener = null;
    activeCallbacks = null;
    sessionNonce = null;
    extensionDetected = false;
}
