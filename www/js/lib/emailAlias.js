// Email +alias quick-generator and vault alias tracker for eNotesMgr (#20).
// Pure ESM, zero DOM or network dependencies; compatible with browsers and Node 22.

import { extractHostname, extractRegistrableDomain } from "./loginParser.js";
import { isSensitiveContent } from "./sensitiveNote.js";

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const VALID_LOCAL_PART_RE = /^[a-z0-9](?:[a-z0-9._%-]{0,62}[a-z0-9])?$|^[a-z0-9]$/;
const VALID_DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const PLUS_EMAIL_SCAN_RE =
    /(?<![A-Za-z0-9._%+-])([A-Za-z0-9](?:[A-Za-z0-9._%-]{0,62}[A-Za-z0-9])?|[A-Za-z0-9])\+([A-Za-z0-9][A-Za-z0-9._+-]{0,62})@([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,63})(?![A-Za-z0-9._%+-])/g;

const GENERIC_SITE_SUBDOMAINS = new Set([
    "www",
    "login",
    "signin",
    "signup",
    "auth",
    "account",
    "accounts",
    "portal",
    "app",
    "web",
    "mail",
    "my",
    "now",
    "netbanking",
    "online",
    "secure",
    "id",
    "sso",
    "m",
]);

/**
 * Normalizes and validates an email address for +alias generation.
 * Strips any existing `+tag` from the local part and lowercases the address.
 * Returns "" if invalid.
 *
 * @param {string} raw
 * @returns {string}
 */
export function normalizeAliasBaseEmail(raw) {
    if (typeof raw !== "string" || CONTROL_CHAR_RE.test(raw)) return "";
    const trimmed = raw.trim().toLowerCase();
    if (!trimmed || /\s/.test(trimmed) || trimmed.length > 254) return "";

    const atIdx = trimmed.indexOf("@");
    if (atIdx <= 0 || trimmed.indexOf("@", atIdx + 1) !== -1) return "";

    const rawLocal = trimmed.slice(0, atIdx);
    const domain = trimmed.slice(atIdx + 1);
    if (!rawLocal || !domain || domain.length > 253) return "";
    if (!VALID_DOMAIN_RE.test(domain)) return "";

    const plusIdx = rawLocal.indexOf("+");
    const baseLocal = plusIdx >= 0 ? rawLocal.slice(0, plusIdx) : rawLocal;
    if (!baseLocal || baseLocal.length > 64 || baseLocal.includes("..")) return "";
    if (!VALID_LOCAL_PART_RE.test(baseLocal)) return "";

    return `${baseLocal}@${domain}`;
}

/**
 * Extracts a clean lowercase alphanumeric +alias tag from a URL, hostname, or site name.
 * Examples:
 * - "https://now.hdfc.bank.in/auth" -> "hdfc"
 * - "accounts.amazon.co.uk" -> "amazon"
 * - "www.github.com/login" -> "github"
 * - "My-Bank Portal" -> "mybank"
 *
 * @param {string} domainOrSite
 * @returns {string}
 */
export function deriveAliasTagFromSite(domainOrSite) {
    if (typeof domainOrSite !== "string" || CONTROL_CHAR_RE.test(domainOrSite)) return "";
    const trimmed = domainOrSite.trim();
    if (!trimmed) return "";

    const reg = extractRegistrableDomain(trimmed);
    if (reg) {
        const primary = reg.split(".")[0] || "";
        const clean = primary.toLowerCase().replace(/[^a-z0-9]+/g, "").slice(0, 32);
        if (clean) return clean;
    }

    const host = extractHostname(trimmed);
    if (host) {
        const labels = host.split(".").filter(Boolean);
        const meaningful =
            labels.find((lbl) => !GENERIC_SITE_SUBDOMAINS.has(lbl)) || labels[0] || "";
        const clean = meaningful.toLowerCase().replace(/[^a-z0-9]+/g, "").slice(0, 32);
        if (clean) return clean;
    }

    // Fallback for plain site names like "Netflix India" or "my-service".
    const stripped = trimmed
        .toLowerCase()
        .replace(/^https?:\/\//i, "")
        .replace(/[/?#].*$/, "")
        .replace(/^www\./, "");
    const firstWord = stripped.split(/\s+/)[0] || stripped;
    const clean = firstWord.replace(/[^a-z0-9]+/g, "").slice(0, 32);
    return clean;
}

/**
 * Generates a site-specific `local+tag@domain` email alias.
 *
 * @param {string} baseEmail
 * @param {string} domainOrSite
 * @returns {{ ok: boolean, alias: string, tag: string, baseEmail: string, error: string }}
 */
export function generateEmailPlusAlias(baseEmail, domainOrSite) {
    const normalizedBase = normalizeAliasBaseEmail(baseEmail);
    if (!normalizedBase) {
        return {
            ok: false,
            alias: "",
            tag: "",
            baseEmail: "",
            error: "Enter a valid base email address (e.g. you@gmail.com).",
        };
    }

    const tag = deriveAliasTagFromSite(domainOrSite);
    if (!tag) {
        return {
            ok: false,
            alias: "",
            tag: "",
            baseEmail: normalizedBase,
            error: "Enter a valid website or site name to derive an alias tag.",
        };
    }

    const atIdx = normalizedBase.indexOf("@");
    const local = normalizedBase.slice(0, atIdx);
    const domain = normalizedBase.slice(atIdx + 1);
    const alias = `${local}+${tag}@${domain}`;

    if (alias.length > 254 || local.length + 1 + tag.length > 64) {
        const maxTagLen = Math.max(1, 63 - local.length);
        const shortTag = tag.slice(0, maxTagLen);
        return {
            ok: true,
            alias: `${local}+${shortTag}@${domain}`,
            tag: shortTag,
            baseEmail: normalizedBase,
            error: "",
        };
    }

    return {
        ok: true,
        alias,
        tag,
        baseEmail: normalizedBase,
        error: "",
    };
}

function htmlToScannablePlainText(rawHtml) {
    if (typeof rawHtml !== "string" || !rawHtml) return "";
    // Remove embedded data: media tags completely so base64 payloads are never scanned.
    const noMedia = rawHtml
        .replace(/<(?:img|audio|video|script|style)\b[^>]*?(?:\/>|>[\s\S]*?<\/(?:img|audio|video|script|style)>|>)/gi, " ")
        .replace(/data:[a-z0-9.+-]+\/[a-z0-9.+-]+;base64,[A-Za-z0-9+/=]+/gi, " ");
    return noMedia
        .replace(/<[^>]+>/g, " ")
        .replace(/&#43;|&#x2b;/gi, "+")
        .replace(/&amp;/gi, "&")
        .replace(/&nbsp;/gi, " ");
}

function readRamHtml(ramNoteTexts, entryId) {
    if (!ramNoteTexts || !entryId) return null;
    if (typeof ramNoteTexts.get === "function") {
        const val = ramNoteTexts.get(entryId);
        return typeof val === "string" ? val : null;
    }
    if (typeof ramNoteTexts === "object" && Object.prototype.hasOwnProperty.call(ramNoteTexts, entryId)) {
        const val = ramNoteTexts[entryId];
        return typeof val === "string" ? val : null;
    }
    return null;
}

/**
 * Scans normal rich-text notes in RAM (strictly skipping locked Sensitive Notes
 * and raw sensitive envelopes) to collect all `local+tag@domain` email addresses.
 *
 * When `baseEmail` is non-empty, results are filtered to aliases matching that
 * normalized base email. When empty (default), all `+alias` addresses are returned.
 *
 * @param {{
 *   entries?: Array<object>,
 *   ramNoteTexts?: Map<string, string> | Record<string, string> | null,
 *   baseEmail?: string
 * }} [options={}]
 * @returns {Array<{ alias: string, tag: string, localBase: string, domain: string, noteId: string, noteName: string }>}
 */
export function collectEmailAliasesFromNotes({ entries = [], ramNoteTexts = null, baseEmail = "" } = {}) {
    if (!Array.isArray(entries) || entries.length === 0) return [];

    let filterBase = "";
    if (typeof baseEmail === "string" && baseEmail.trim()) {
        filterBase = normalizeAliasBaseEmail(baseEmail);
        if (!filterBase) return [];
    }

    const results = [];
    const seen = new Set();

    for (const entry of entries) {
        if (!entry || typeof entry !== "object") continue;

        const meta = entry.meta || entry.appProperties || null;
        const markedSensitive = Boolean(
            (meta && meta.Sensitive === "yes") ||
            entry.sensitive === true ||
            entry.isSensitive === true
        );
        // Hard security invariant: never scan locked Sensitive Notes.
        if (markedSensitive && entry.isUnlocked !== true) continue;

        const ft = meta && typeof meta.FileType === "string" ? meta.FileType : "";
        if (ft && ft !== "richtext") continue;
        if (entry.isBinary === true) continue;

        const noteId = entry.id != null ? String(entry.id) : "";
        const noteName =
            typeof entry.name === "string"
                ? entry.name.trim()
                : typeof entry.title === "string"
                    ? entry.title.trim()
                    : "";

        const ramVal = readRamHtml(ramNoteTexts, noteId);
        const rawHtml =
            typeof ramVal === "string"
                ? ramVal
                : typeof entry.html === "string"
                    ? entry.html
                    : typeof entry.content === "string"
                        ? entry.content
                        : "";

        if (!rawHtml || !rawHtml.includes("+") || !rawHtml.includes("@")) continue;
        if (isSensitiveContent(rawHtml) || rawHtml.trimStart().startsWith("data:")) continue;

        const text = htmlToScannablePlainText(rawHtml);
        PLUS_EMAIL_SCAN_RE.lastIndex = 0;
        let match;
        while ((match = PLUS_EMAIL_SCAN_RE.exec(text)) !== null) {
            const localBase = match[1].toLowerCase();
            const tag = match[2].toLowerCase();
            const domain = match[3].toLowerCase();
            if (!localBase || !tag || !domain || localBase.includes("..")) continue;

            const normalizedBase = `${localBase}@${domain}`;
            if (filterBase && normalizedBase !== filterBase) continue;

            const alias = `${localBase}+${tag}@${domain}`;
            const dedupKey = `${alias}\u0000${noteId || noteName}`;
            if (seen.has(dedupKey)) continue;
            seen.add(dedupKey);

            results.push({
                alias,
                tag,
                localBase,
                domain,
                noteId,
                noteName,
            });
        }
    }

    results.sort((a, b) => {
        const cmpAlias = a.alias.localeCompare(b.alias, undefined, { sensitivity: "base" });
        if (cmpAlias !== 0) return cmpAlias;
        return a.noteName.localeCompare(b.noteName, undefined, { sensitivity: "base" });
    });

    return results;
}
