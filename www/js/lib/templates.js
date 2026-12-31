// Built-in structured note templates, custom template validation/secret guard,
// and template picker modal for eNotesMgr.
// Pure ESM; all non-modal exports have zero DOM dependencies for Node 22 parity.

import { buildModal } from "./dialogs.js";
import { sanitizeHtml } from "./sanitize.js";
import { htmlToDiffLines } from "./diff.js";
import { detectCardCandidate, parseTotpLine } from "./smartNote.js";

export const MAX_CUSTOM_TEMPLATES = 25;
export const MAX_CUSTOM_TEMPLATE_BYTES = 16384;
export const MAX_CUSTOM_TEMPLATE_NAME_LEN = 60;

export const NOTE_TEMPLATES = Object.freeze([
    Object.freeze({
        id: "login",
        name: "Login / Account",
        description: "Website, username, masked password, 2FA / recovery, and notes",
        html: [
            "<h3>Login / Account</h3>",
            "<div><strong>Website:</strong> https://</div>",
            "<div><strong>Username:</strong> </div>",
            "<div><strong>Password:</strong> <span class=\"secret-mask\">••••••••••••</span></div>",
            "<div><strong>2FA / Recovery:</strong> <span class=\"secret-mask\">backup-code</span></div>",
            "<div><strong>Notes:</strong> </div>",
        ].join("\n"),
    }),
    Object.freeze({
        id: "bank",
        name: "Bank / Credit Card",
        description: "Institution, masked account or card number, expiry, CVV / PIN, support",
        html: [
            "<h3>Bank / Credit Card</h3>",
            "<div><strong>Institution:</strong> </div>",
            "<div><strong>Account / Card #:</strong> <span class=\"secret-mask\">0000 0000 0000 0000</span></div>",
            "<div><strong>Expiry:</strong> MM/YY</div>",
            "<div><strong>CVV / PIN:</strong> <span class=\"secret-mask\">000</span></div>",
            "<div><strong>Support Phone:</strong> </div>",
            "<div><strong>Notes:</strong> </div>",
        ].join("\n"),
    }),
    Object.freeze({
        id: "server",
        name: "Server / API Key",
        description: "Host / endpoint, username, masked monospace API key / token, and notes",
        html: [
            "<h3>Server / API Key</h3>",
            "<div><strong>Host / Endpoint:</strong> <code class=\"mono-inline\">https://api.example.com</code></div>",
            "<div><strong>Username:</strong> <code class=\"mono-inline\">admin</code></div>",
            "<div><strong>API Key / Token:</strong> <span class=\"secret-mask\"><code class=\"mono-inline\">token-placeholder</code></span></div>",
            "<div><strong>Notes:</strong> </div>",
        ].join("\n"),
    }),
    Object.freeze({
        id: "identity",
        name: "ID / Passport",
        description: "Document type, masked number, issued and expiry dates, and notes",
        html: [
            "<h3>ID / Passport</h3>",
            "<div><strong>Document Type:</strong> Passport</div>",
            "<div><strong>Number:</strong> <span class=\"secret-mask\">A00000000</span></div>",
            "<div><strong>Issued:</strong> YYYY-MM-DD</div>",
            "<div><strong>Expires:</strong> YYYY-MM-DD</div>",
            "<div><strong>Notes:</strong> </div>",
        ].join("\n"),
    }),
    Object.freeze({
        id: "recovery",
        name: "Recovery Kit",
        description: "Service, account, and interactive backup code checklist",
        html: [
            "<h3>Recovery Kit</h3>",
            "<div><strong>Service:</strong> </div>",
            "<div><strong>Account:</strong> </div>",
            "<div><strong>Backup Codes:</strong></div>",
            "<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" /> <code class=\"mono-inline\">code-1</code></div>",
            "<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" /> <code class=\"mono-inline\">code-2</code></div>",
            "<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" /> <code class=\"mono-inline\">code-3</code></div>",
            "<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" /> <code class=\"mono-inline\">code-4</code></div>",
            "<div class=\"checklist-row\"><input type=\"checkbox\" class=\"checklist-box\" /> <code class=\"mono-inline\">code-5</code></div>",
            "<div><strong>Notes:</strong> </div>",
        ].join("\n"),
    }),
]);

// ============================================================================
// Custom Template Secret Guard, Stripping, Validation & Normalization (#34)
// ============================================================================

const BUILTIN_TEMPLATE_IDS = new Set(NOTE_TEMPLATES.map((t) => t.id));
const utf8Encoder = new TextEncoder();

const SAFE_TEMPLATE_ID_RE = /^[A-Za-z0-9_-]{1,80}$/;
const OTPAUTH_TOTP_RE = /(?<![A-Za-z0-9])otpauth:\/\/totp\/[^\s<>"'`|]+/gi;
const INLINE_PIPE_MASK_RE = /\|\|([^\r\n|]+?)\|\|/g;

const TEMPLATE_SECRET_LABEL_RE =
    /\b(?:password|passphrase|passcode|passwd|pwd|pass|pin|api\s*key|secret|token|cvv|cvc|private\s*key)\b/i;
const TEMPLATE_SECRET_EXCLUDED_LABEL_RE =
    /\b(?:hint|question|policy|expiry|expires|expiration|manager|reset|url|website|link)\b/i;
const TEMPLATE_TOTP_LABEL_RE = /\b(?:totp|2fa|otp|authenticator)\b/i;
const TEMPLATE_CARD_LABEL_RE =
    /\b(?:card|visa|master\s*card|amex|american\s+express|rupay|debit|credit|diners|discover|maestro)\b/i;
const TEMPLATE_CVV_LABEL_RE = /\b(?:cvv|cvc)\b/i;
const TEMPLATE_PAN_EXCLUDE_RE = /\bpan(?:\s+card)?\b/i;

const TEMPLATE_PLACEHOLDER_EXACT = new Set([
    "secret",
    "password",
    "passcode",
    "passphrase",
    "pin",
    "cvv",
    "cvc",
    "token",
    "api-key",
    "apikey",
    "backup-code",
    "backup-codes",
    "recovery-code",
    "token-placeholder",
    "placeholder",
    "your-2fa-secret",
    "tbd",
    "todo",
    "n/a",
    "na",
    "none",
    "mm/yy",
    "yyyy-mm-dd",
    "a00000000",
    "xxxx",
    "xxxx xxxx xxxx xxxx",
    "0000 0000 0000 0000",
    "0000-0000-0000-0000",
]);

const NAMED_ENTITIES = Object.freeze({
    amp: "&",
    lt: "<",
    gt: ">",
    quot: '"',
    apos: "'",
    nbsp: " ",
    bull: "\u2022",
});

const ENTITY_RE = /&(?:#x([0-9a-fA-F]{1,6})|#([0-9]{1,7})|([A-Za-z][A-Za-z0-9]{1,15}));/g;

// Strict Node-22 allowlist sanitizer constants mirroring sanitize.js
const SANITIZE_DROP_TAGS = new Set([
    "script", "style", "iframe", "object", "embed", "applet",
    "svg", "math", "form", "link", "meta", "base", "noscript",
    "template", "textarea", "select", "button", "option",
    "video", "source", "track",
]);

const SANITIZE_ALLOWED_TAGS = new Set([
    "b", "strong", "i", "em", "u", "s", "strike", "del", "ins",
    "sub", "sup", "code", "pre", "p", "div", "br", "hr",
    "ul", "ol", "li", "blockquote",
    "h1", "h2", "h3", "h4", "h5", "h6",
    "span", "img", "audio", "input",
    "table", "thead", "tbody", "tr", "td", "th",
]);

const SANITIZE_VOID_TAGS = new Set(["br", "hr", "img", "input"]);

const SANITIZE_ALLOWED_CLASSES = new Set([
    "media-embed",
    "secret-mask",
    "mono-inline",
    "checklist-row",
    "checklist-box",
]);

const BLOCK_SPLIT_TAGS = new Set([
    "address", "article", "aside", "blockquote", "dd", "details", "dialog",
    "div", "dl", "dt", "fieldset", "figcaption", "figure", "footer", "form",
    "h1", "h2", "h3", "h4", "h5", "h6", "header", "hgroup", "hr", "li",
    "main", "nav", "ol", "p", "pre", "section", "table", "tbody", "td",
    "tfoot", "th", "thead", "tr", "ul",
]);

function decodeEntities(str) {
    if (typeof str !== "string" || str.indexOf("&") === -1) return str || "";
    return str.replace(ENTITY_RE, (full, hex, dec, name) => {
        if (hex !== undefined) {
            const cp = parseInt(hex, 16);
            if (cp > 0 && cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff)) {
                return cp === 0xa0 ? " " : String.fromCodePoint(cp);
            }
            return full;
        }
        if (dec !== undefined) {
            const cp = parseInt(dec, 10);
            if (cp > 0 && cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff)) {
                return cp === 0xa0 ? " " : String.fromCodePoint(cp);
            }
            return full;
        }
        const key = name.toLowerCase();
        return Object.prototype.hasOwnProperty.call(NAMED_ENTITIES, key)
            ? NAMED_ENTITIES[key]
            : full;
    });
}

function escapeAttr(str) {
    return String(str ?? "")
        .replace(/&/g, "&amp;")
        .replace(/"/g, "&quot;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;");
}

function escapeHtml(str) {
    return String(str ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function findTagEnd(html, startIdx) {
    let quote = null;
    for (let i = startIdx; i < html.length; i++) {
        const ch = html[i];
        if (quote) {
            if (ch === quote) quote = null;
        } else if (ch === '"' || ch === "'") {
            quote = ch;
        } else if (ch === ">") {
            return i;
        }
    }
    return -1;
}

function parseAttributes(attrStr) {
    const attrs = new Map();
    if (!attrStr) return attrs;
    const re = /([A-Za-z_:][A-Za-z0-9_.:-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
    let m;
    while ((m = re.exec(attrStr)) !== null) {
        const key = m[1].toLowerCase();
        const rawVal = m[2] ?? m[3] ?? m[4] ?? "";
        attrs.set(key, decodeEntities(rawVal));
    }
    return attrs;
}

function stripTagsToText(fragment) {
    if (typeof fragment !== "string" || !fragment) return "";
    let out = "";
    let i = 0;
    const len = fragment.length;
    while (i < len) {
        const lt = fragment.indexOf("<", i);
        if (lt === -1) {
            out += fragment.slice(i);
            break;
        }
        if (lt > i) out += fragment.slice(i, lt);
        if (fragment.startsWith("<!--", lt)) {
            const close = fragment.indexOf("-->", lt + 4);
            i = close === -1 ? len : close + 3;
            continue;
        }
        const end = findTagEnd(fragment, lt + 1);
        if (end === -1) {
            out += fragment.slice(lt);
            break;
        }
        i = end + 1;
    }
    return decodeEntities(out).replace(/\u00a0/g, " ");
}

function isTemplatePlaceholder(val) {
    if (typeof val !== "string") return true;
    const trimmed = val.trim();
    if (!trimmed) return true;
    if (/^[•●▪◦·*\-_.xX#?]+$/.test(trimmed)) return true;
    if (/^[0\s-]+$/.test(trimmed)) return true;
    if (/^<[^>]{1,40}>$/.test(trimmed)) return true;
    if (/^\[[^\]]{1,40}\]$/.test(trimmed)) return true;
    if (/^\{[^}]{1,40}\}$/.test(trimmed)) return true;
    const lower = trimmed.toLowerCase();
    if (TEMPLATE_PLACEHOLDER_EXACT.has(lower)) return true;
    if (/^your[-_\s]/.test(lower)) return true;
    if (/-placeholder$/.test(lower) || /^placeholder[-_\s]/.test(lower)) return true;
    if (/^(?:xxxx[\s-]?){2,}$/i.test(trimmed)) return true;
    return false;
}

function splitKeyValue(line) {
    if (typeof line !== "string") return null;
    const trimmed = line.trim();
    if (!trimmed) return null;
    if (/^(?:https?|ftp|mailto|tel|upi|otpauth|javascript|data|blob|vbscript):/i.test(trimmed)) {
        return null;
    }
    const m = /^([^:=\n]{1,48}?)\s*([:=])\s*(.+)$/.exec(trimmed);
    if (!m) return null;
    const label = m[1].trim();
    const sep = m[2];
    const value = m[3].trim();
    if (sep === ":" && value.startsWith("//")) return null;
    if (sep === ":" && /^\d{1,2}$/.test(label) && /^\d{2}/.test(value)) return null;
    if (!label || !value) return null;
    return { label, value };
}

function findSecretMaskSpans(html) {
    const spans = [];
    const len = html.length;
    let i = 0;

    while (i < len) {
        const lt = html.indexOf("<", i);
        if (lt === -1) break;
        if (html.startsWith("<!--", lt)) {
            const close = html.indexOf("-->", lt + 4);
            i = close === -1 ? len : close + 3;
            continue;
        }
        const openMatch = /^<span\b/i.exec(html.slice(lt));
        if (!openMatch) {
            i = lt + 1;
            continue;
        }
        const tagEnd = findTagEnd(html, lt + openMatch[0].length);
        if (tagEnd === -1) break;
        const attrStr = html.slice(lt + openMatch[0].length, tagEnd);
        const attrs = parseAttributes(attrStr);
        const classes = (attrs.get("class") || "").trim().split(/\s+/).filter(Boolean);
        if (!classes.includes("secret-mask")) {
            i = tagEnd + 1;
            continue;
        }

        // Find matching </span> accounting for nested <span> tags.
        let depth = 1;
        let scan = tagEnd + 1;
        let closeStart = -1;
        let closeEnd = -1;
        while (scan < len && depth > 0) {
            const nextLt = html.indexOf("<", scan);
            if (nextLt === -1) break;
            if (html.startsWith("<!--", nextLt)) {
                const cEnd = html.indexOf("-->", nextLt + 4);
                scan = cEnd === -1 ? len : cEnd + 3;
                continue;
            }
            const nextEnd = findTagEnd(html, nextLt + 1);
            if (nextEnd === -1) break;
            if (/^<span\b/i.test(html.slice(nextLt, nextEnd + 1))) {
                const subAttr = html.slice(nextLt + 5, nextEnd);
                if (!/\/\s*$/.test(subAttr)) depth++;
            } else if (/^<\/span\s*>$/i.test(html.slice(nextLt, nextEnd + 1))) {
                depth--;
                if (depth === 0) {
                    closeStart = nextLt;
                    closeEnd = nextEnd + 1;
                    break;
                }
            }
            scan = nextEnd + 1;
        }

        if (closeStart === -1) {
            i = tagEnd + 1;
            continue;
        }

        const innerHtml = html.slice(tagEnd + 1, closeStart);
        spans.push({
            start: lt,
            end: closeEnd,
            openTag: html.slice(lt, tagEnd + 1),
            innerHtml,
            closeTag: html.slice(closeStart, closeEnd),
            text: stripTagsToText(innerHtml).trim(),
        });
        i = closeEnd;
    }

    return spans;
}

/**
 * Inspect note HTML/text for likely live secrets before saving as a reusable
 * custom template:
 * - Non-placeholder `.secret-mask` spans or `||...||` masked values
 * - Non-placeholder labeled Password / PIN / API Key / Secret / CVV values
 * - `otpauth://totp/` URIs or labeled Base32 2FA seeds
 * - 13-19 digit Luhn-valid payment card numbers or Card / CVV digits
 *
 * Never includes any actual secret values in returned `warnings`.
 *
 * @param {string} html
 * @returns {{ hasSecrets: boolean, warnings: string[], count: number }}
 */
export function detectTemplateSecrets(html) {
    if (typeof html !== "string" || !html.trim()) {
        return { hasSecrets: false, warnings: [], count: 0 };
    }

    const warningSet = new Set();
    let count = 0;
    const countedNormalized = new Set();

    const recordValue = (val, warningMsg) => {
        const key = String(val).trim();
        if (!key) return;
        warningSet.add(warningMsg);
        if (!countedNormalized.has(key)) {
            countedNormalized.add(key);
            count++;
        }
    };

    // 1. Non-placeholder .secret-mask spans
    const maskSpans = findSecretMaskSpans(html);
    for (const span of maskSpans) {
        const val = span.text;
        if (isTemplatePlaceholder(val)) continue;
        if (/^otpauth:\/\/totp\//i.test(val)) {
            recordValue(val, "Contains a 2FA / TOTP secret");
        } else {
            recordValue(val, "Contains masked secret value(s)");
        }
    }

    // 2. Scan clean lines (also catches inline ||...||, labeled secrets, 2FA, and cards)
    const lines = htmlToDiffLines(html);
    for (const line of lines) {
        if (!line) continue;

        // 2a. Inline ||...|| masked values
        INLINE_PIPE_MASK_RE.lastIndex = 0;
        let pm;
        while ((pm = INLINE_PIPE_MASK_RE.exec(line)) !== null) {
            const inner = pm[1].trim();
            if (isTemplatePlaceholder(inner)) continue;
            if (/^otpauth:\/\/totp\//i.test(inner)) {
                recordValue(inner, "Contains a 2FA / TOTP secret");
            } else {
                recordValue(inner, "Contains masked secret value(s)");
            }
        }

        // 2b. otpauth://totp/ URIs or labeled Base32 2FA seeds
        const totpSpec = parseTotpLine(line);
        if (totpSpec && !isTemplatePlaceholder(totpSpec.raw)) {
            recordValue(totpSpec.raw || totpSpec.secret, "Contains a 2FA / TOTP secret");
            continue;
        }

        // 2c. Payment card numbers (Luhn-valid 13-19 digits) or Card/CVV labeled digits
        const kv = splitKeyValue(line);
        const cardCandidate = detectCardCandidate(line);
        if (cardCandidate && cardCandidate.luhnValid && !isTemplatePlaceholder(cardCandidate.rawDigits)) {
            recordValue(cardCandidate.rawDigits, "Contains a payment card number or CVV");
            continue;
        }
        if (kv && TEMPLATE_CARD_LABEL_RE.test(kv.label) && !TEMPLATE_PAN_EXCLUDE_RE.test(kv.label)) {
            let cleanCardVal = kv.value;
            if (cleanCardVal.startsWith("||") && cleanCardVal.endsWith("||") && cleanCardVal.length > 4) {
                cleanCardVal = cleanCardVal.slice(2, -2).trim();
            }
            const cardDigits = cleanCardVal.replace(/\D+/g, "");
            if (cardDigits.length >= 13 && cardDigits.length <= 19 && !/^0+$/.test(cardDigits)) {
                recordValue(cardDigits, "Contains a payment card number or CVV");
                continue;
            }
        }
        if (kv && TEMPLATE_CVV_LABEL_RE.test(kv.label)) {
            let cleanCvv = kv.value;
            if (cleanCvv.startsWith("||") && cleanCvv.endsWith("||") && cleanCvv.length > 4) {
                cleanCvv = cleanCvv.slice(2, -2).trim();
            }
            if (!isTemplatePlaceholder(cleanCvv) && /\d{3,4}/.test(cleanCvv)) {
                recordValue(cleanCvv, "Contains a payment card number or CVV");
                continue;
            }
        }

        // 2d. Labeled secret lines (Password:, PIN:, API Key:, Secret:, Token:, Passcode:, etc.)
        if (kv && TEMPLATE_SECRET_LABEL_RE.test(kv.label) && !TEMPLATE_SECRET_EXCLUDED_LABEL_RE.test(kv.label)) {
            let val = kv.value;
            if (val.startsWith("||") && val.endsWith("||") && val.length > 4) {
                val = val.slice(2, -2).trim();
            }
            if (/^(?:https?|ftp|mailto|tel|upi):/i.test(val)) continue;
            if (!isTemplatePlaceholder(val)) {
                recordValue(val, "Contains labeled password, PIN, or API key value(s)");
            }
        }
    }

    const warnings = Array.from(warningSet);
    return {
        hasSecrets: count > 0,
        warnings,
        count,
    };
}

function replaceLineSecretsInHtml(html) {
    // Segment HTML by block tags / <br> / newlines while tracking exact slices.
    const segments = [];
    const len = html.length;
    let segStart = 0;
    let i = 0;

    const pushSeg = (endIdx) => {
        if (endIdx <= segStart) return;
        const rawHtml = html.slice(segStart, endIdx);
        const visible = stripTagsToText(rawHtml).trim();
        if (visible.length > 0) {
            segments.push({ start: segStart, end: endIdx, rawHtml, visible });
        }
    };

    while (i < len) {
        const ch = html[i];
        if (ch === "\r" || ch === "\n") {
            pushSeg(i);
            i += (ch === "\r" && html[i + 1] === "\n") ? 2 : 1;
            segStart = i;
            continue;
        }
        if (ch === "<") {
            if (html.startsWith("<!--", i)) {
                const close = html.indexOf("-->", i + 4);
                i = close === -1 ? len : close + 3;
                continue;
            }
            const tm = /^<(\/?)([A-Za-z][A-Za-z0-9:-]*)/.exec(html.slice(i));
            if (tm) {
                const tag = tm[2].toLowerCase();
                const tagEnd = findTagEnd(html, i + tm[0].length);
                if (tagEnd !== -1 && (tag === "br" || BLOCK_SPLIT_TAGS.has(tag))) {
                    pushSeg(i);
                    i = tagEnd + 1;
                    segStart = i;
                    continue;
                }
                if (tagEnd !== -1) {
                    i = tagEnd + 1;
                    continue;
                }
            }
        }
        i++;
    }
    pushSeg(len);

    if (segments.length === 0) return html;

    let out = "";
    let cursor = 0;

    for (const seg of segments) {
        out += html.slice(cursor, seg.start);
        let segHtml = seg.rawHtml;
        const visible = seg.visible;

        const kv = splitKeyValue(visible);
        const totpSpec = parseTotpLine(visible);
        const cardCandidate = detectCardCandidate(visible);

        let replacementPlaceholder = null;
        if (totpSpec && !isTemplatePlaceholder(totpSpec.raw)) {
            replacementPlaceholder = "your-2fa-secret";
        } else if (kv) {
            let val = kv.value;
            if (val.startsWith("||") && val.endsWith("||") && val.length > 4) {
                val = val.slice(2, -2).trim();
            }
            if (!isTemplatePlaceholder(val) && !/^(?:https?|ftp|mailto|tel|upi):/i.test(val)) {
                if (TEMPLATE_TOTP_LABEL_RE.test(kv.label)) {
                    replacementPlaceholder = "your-2fa-secret";
                } else if (
                    TEMPLATE_CARD_LABEL_RE.test(kv.label) &&
                    !TEMPLATE_PAN_EXCLUDE_RE.test(kv.label) &&
                    val.replace(/\D+/g, "").length >= 13
                ) {
                    replacementPlaceholder = "0000 0000 0000 0000";
                } else if (TEMPLATE_CVV_LABEL_RE.test(kv.label) && /\d{3,4}/.test(val)) {
                    replacementPlaceholder = "000";
                } else if (
                    TEMPLATE_SECRET_LABEL_RE.test(kv.label) &&
                    !TEMPLATE_SECRET_EXCLUDED_LABEL_RE.test(kv.label)
                ) {
                    replacementPlaceholder = "••••••••••••";
                }
            }
        }

        if (replacementPlaceholder && kv) {
            segHtml = replaceSegmentKvValue(segHtml, replacementPlaceholder);
        } else {
            let guard = 0;
            let cand = cardCandidate;
            while (cand && cand.luhnValid && !isTemplatePlaceholder(cand.rawDigits) && guard < 10) {
                const escapedRaw = cand.matchedRaw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
                const nextHtml = segHtml.replace(new RegExp(escapedRaw, "g"), "0000 0000 0000 0000");
                if (nextHtml === segHtml) break;
                segHtml = nextHtml;
                cand = detectCardCandidate(stripTagsToText(segHtml).trim());
                guard++;
            }
        }

        out += segHtml;
        cursor = seg.end;
    }

    out += html.slice(cursor);
    return out;
}

function replaceSegmentKvValue(rawHtml, placeholder) {
    // Locate the first : or = separator outside HTML tags and replace the value slice.
    const len = rawHtml.length;
    const openStack = [];
    let i = 0;
    let sepEnd = -1;

    while (i < len) {
        if (rawHtml[i] === "<") {
            if (rawHtml.startsWith("<!--", i)) {
                const close = rawHtml.indexOf("-->", i + 4);
                i = close === -1 ? len : close + 3;
                continue;
            }
            const tm = /^<(\/?)([A-Za-z][A-Za-z0-9:-]*)/.exec(rawHtml.slice(i));
            const te = findTagEnd(rawHtml, i + 1);
            if (tm && te !== -1) {
                const isClose = tm[1] === "/";
                const tag = tm[2].toLowerCase();
                const attrStr = rawHtml.slice(i + tm[0].length, te);
                const selfClosing = /\/\s*$/.test(attrStr) || SANITIZE_VOID_TAGS.has(tag);
                if (!isClose && !selfClosing) {
                    openStack.push(tag);
                } else if (isClose) {
                    for (let k = openStack.length - 1; k >= 0; k--) {
                        if (openStack[k] === tag) {
                            openStack.length = k;
                            break;
                        }
                    }
                }
                i = te + 1;
                continue;
            }
        }
        if (rawHtml[i] === ":" || rawHtml[i] === "=") {
            sepEnd = i + 1;
            break;
        }
        i++;
    }

    if (sepEnd === -1) return rawHtml;

    let pos = sepEnd;
    while (pos < len && openStack.length > 0) {
        const cm = /^<\/([A-Za-z][A-Za-z0-9:-]*)\s*>/.exec(rawHtml.slice(pos));
        if (!cm) break;
        const closeName = cm[1].toLowerCase();
        if (openStack[openStack.length - 1] !== closeName) break;
        openStack.pop();
        pos += cm[0].length;
    }
    while (pos < len) {
        if (rawHtml[pos] === " " || rawHtml[pos] === "\t") {
            pos++;
            continue;
        }
        const nbsp = /^(?:&nbsp;|&#160;|&#x0*a0;)/i.exec(rawHtml.slice(pos));
        if (nbsp) {
            pos += nbsp[0].length;
            continue;
        }
        break;
    }

    let endPos = len;
    while (openStack.length > 0 && endPos > pos) {
        const expected = openStack[openStack.length - 1];
        const tail = rawHtml.slice(pos, endPos);
        const re = new RegExp(`</${expected}\\s*>\\s*$`, "i");
        const m = re.exec(tail);
        if (!m) break;
        endPos -= m[0].length;
        openStack.pop();
    }

    const prefix = rawHtml.slice(0, pos);
    const suffix = rawHtml.slice(endPos);
    const hasSpace = /[ \t]$/.test(prefix) || /(?:&nbsp;|&#160;|&#x0*a0;)$/i.test(prefix);
    return prefix + (hasSpace ? "" : " ") + placeholder + suffix;
}

function replaceInlinePipeMasksInHtml(html) {
    if (typeof html !== "string" || !html.includes("||")) return html;
    const len = html.length;
    let out = "";
    let i = 0;
    let secretMaskDepth = 0;

    const updateSecretMaskDepth = (tagSlice) => {
        const openMatch = /^<span\b/i.exec(tagSlice);
        if (openMatch) {
            const attrStr = tagSlice.slice(openMatch[0].length, -1);
            if (!/\/\s*$/.test(attrStr)) {
                if (secretMaskDepth > 0) {
                    secretMaskDepth++;
                } else {
                    const attrs = parseAttributes(attrStr);
                    const classes = (attrs.get("class") || "").trim().split(/\s+/).filter(Boolean);
                    if (classes.includes("secret-mask")) {
                        secretMaskDepth = 1;
                    }
                }
            }
            return;
        }
        if (secretMaskDepth > 0 && /^<\/span\s*>$/i.test(tagSlice)) {
            secretMaskDepth--;
        }
    };

    while (i < len) {
        const ch = html[i];
        if (ch === "<") {
            if (html.startsWith("<!--", i)) {
                const close = html.indexOf("-->", i + 4);
                const end = close === -1 ? len : close + 3;
                out += html.slice(i, end);
                i = end;
                continue;
            }
            const tagEnd = findTagEnd(html, i + 1);
            if (tagEnd !== -1) {
                const tagSlice = html.slice(i, tagEnd + 1);
                updateSecretMaskDepth(tagSlice);
                out += tagSlice;
                i = tagEnd + 1;
                continue;
            }
        }

        if (ch === "|" && html[i + 1] === "|") {
            let scan = i + 2;
            let closeIdx = -1;
            while (scan < len) {
                const sc = html[scan];
                if (sc === "\r" || sc === "\n") break;
                if (sc === "<") {
                    if (html.startsWith("<!--", scan)) {
                        const cEnd = html.indexOf("-->", scan + 4);
                        scan = cEnd === -1 ? len : cEnd + 3;
                        continue;
                    }
                    const tm = /^<(\/?)([A-Za-z][A-Za-z0-9:-]*)/.exec(html.slice(scan));
                    const te = findTagEnd(html, scan + 1);
                    if (tm && te !== -1) {
                        const tagName = tm[2].toLowerCase();
                        if (tagName === "br" || BLOCK_SPLIT_TAGS.has(tagName)) break;
                        scan = te + 1;
                        continue;
                    }
                }
                if (sc === "|") {
                    if (html[scan + 1] === "|" && scan > i + 2) {
                        closeIdx = scan;
                    }
                    break;
                }
                scan++;
            }

            if (closeIdx !== -1) {
                const rawInner = html.slice(i + 2, closeIdx);
                const plainInner = stripTagsToText(rawInner).trim();
                let replacementText;
                if (!plainInner) {
                    replacementText = "••••••••••••";
                } else if (isTemplatePlaceholder(plainInner)) {
                    replacementText = escapeHtml(plainInner);
                } else {
                    const cardCand = detectCardCandidate(plainInner);
                    replacementText = cardCand && cardCand.luhnValid
                        ? "0000 0000 0000 0000"
                        : "••••••••••••";
                }
                out += secretMaskDepth > 0
                    ? replacementText
                    : `<span class="secret-mask">${replacementText}</span>`;
                i = closeIdx + 2;
                continue;
            }
        }

        out += ch;
        i++;
    }

    return out;
}

/**
 * Strip detected live secrets from note HTML so it can be safely saved as a
 * reusable custom template. Preserves note structure and existing safe
 * placeholders while replacing real secrets with `••••••••••••`,
 * `your-2fa-secret`, or `0000 0000 0000 0000`, and normalizing legacy
 * `||...||` masks into WYSIWYG `<span class="secret-mask">` pills.
 *
 * @param {string} html
 * @returns {string}
 */
export function stripTemplateSecrets(html) {
    if (typeof html !== "string" || !html) return "";

    let result = html;

    // 1. Replace any otpauth://totp/... URI first (anywhere in text or spans).
    OTPAUTH_TOTP_RE.lastIndex = 0;
    result = result.replace(OTPAUTH_TOTP_RE, "your-2fa-secret");

    // 2. Replace non-placeholder .secret-mask span contents.
    const maskSpans = findSecretMaskSpans(result);
    if (maskSpans.length > 0) {
        let rebuilt = "";
        let cursor = 0;
        for (const span of maskSpans) {
            rebuilt += result.slice(cursor, span.start);
            if (isTemplatePlaceholder(span.text)) {
                rebuilt += result.slice(span.start, span.end);
            } else {
                const codeWrap = /^\s*(<code\b[^>]*>)([\s\S]*?)(<\/code\s*>)\s*$/i.exec(span.innerHtml);
                const cardCand = detectCardCandidate(span.text);
                const placeholder = cardCand && cardCand.luhnValid
                    ? "0000 0000 0000 0000"
                    : "••••••••••••";
                if (codeWrap) {
                    rebuilt += `${span.openTag}${codeWrap[1]}${placeholder}${codeWrap[3]}${span.closeTag}`;
                } else {
                    rebuilt += `${span.openTag}${placeholder}${span.closeTag}`;
                }
            }
            cursor = span.end;
        }
        rebuilt += result.slice(cursor);
        result = rebuilt;
    }

    // 3. Replace legacy inline ||...|| masks with WYSIWYG <span class="secret-mask"> pills
    //    (zero raw ||...|| syntax emitted in newly saved custom templates).
    result = replaceInlinePipeMasksInHtml(result);

    // 4. Replace remaining labeled secret lines (Password:, 2FA:, PIN:, Card:, CVV:) & raw Luhn cards.
    result = replaceLineSecretsInHtml(result);

    return result;
}

function isSafeImageDataUrl(src) {
    if (typeof src !== "string") return false;
    const trimmed = src.trim();
    if (!/^data:image\//i.test(trimmed)) return false;
    if (/^data:image\/svg/i.test(trimmed)) return false;
    return true;
}

function isSafeAudioDataUrl(src) {
    if (typeof src !== "string") return false;
    return /^data:audio\//i.test(src.trim());
}

/**
 * Pure-JS strict allowlist HTML sanitizer fallback for Node 22 parity with
 * `www/js/lib/sanitize.js` (zero DOM dependency, zero unsafe sinks).
 */
function sanitizeTemplateHtmlFallback(dirtyHtml) {
    if (typeof dirtyHtml !== "string" || !dirtyHtml) return "";

    let out = "";
    const openAllowed = [];
    const len = dirtyHtml.length;
    let i = 0;

    while (i < len) {
        const lt = dirtyHtml.indexOf("<", i);
        if (lt === -1) {
            out += dirtyHtml.slice(i);
            break;
        }
        if (lt > i) {
            out += dirtyHtml.slice(i, lt);
        }

        // Drop HTML comments.
        if (dirtyHtml.startsWith("<!--", lt)) {
            const close = dirtyHtml.indexOf("-->", lt + 4);
            i = close === -1 ? len : close + 3;
            continue;
        }

        // Drop declarations / processing instructions.
        if (dirtyHtml[lt + 1] === "!" || dirtyHtml[lt + 1] === "?") {
            const end = findTagEnd(dirtyHtml, lt + 2);
            i = end === -1 ? len : end + 1;
            continue;
        }

        // Closing tag.
        if (dirtyHtml[lt + 1] === "/") {
            const end = findTagEnd(dirtyHtml, lt + 2);
            if (end === -1) break;
            const closeName = dirtyHtml.slice(lt + 2, end).trim().split(/\s+/)[0].toLowerCase();
            if (SANITIZE_ALLOWED_TAGS.has(closeName) && !SANITIZE_VOID_TAGS.has(closeName)) {
                const idx = openAllowed.lastIndexOf(closeName);
                if (idx !== -1) {
                    while (openAllowed.length > idx) {
                        out += `</${openAllowed.pop()}>`;
                    }
                }
            }
            i = end + 1;
            continue;
        }

        // Opening tag.
        const nameMatch = /^<([A-Za-z][A-Za-z0-9:-]*)/.exec(dirtyHtml.slice(lt));
        if (!nameMatch) {
            out += "&lt;";
            i = lt + 1;
            continue;
        }

        const tag = nameMatch[1].toLowerCase();
        const tagEnd = findTagEnd(dirtyHtml, lt + nameMatch[0].length);
        if (tagEnd === -1) break;

        const attrStr = dirtyHtml.slice(lt + nameMatch[0].length, tagEnd);
        const selfClosing = /\/\s*$/.test(attrStr) || SANITIZE_VOID_TAGS.has(tag);

        if (SANITIZE_DROP_TAGS.has(tag)) {
            if (selfClosing) {
                i = tagEnd + 1;
                continue;
            }
            const closeRe = new RegExp(`</${tag}\\s*>`, "gi");
            closeRe.lastIndex = tagEnd + 1;
            const cm = closeRe.exec(dirtyHtml);
            i = cm ? cm.index + cm[0].length : len;
            continue;
        }

        // Unwrap unlisted tags (preserve child text, drop tag + attributes).
        if (!SANITIZE_ALLOWED_TAGS.has(tag)) {
            i = tagEnd + 1;
            continue;
        }

        const attrs = parseAttributes(attrStr);

        if (tag === "img") {
            const src = attrs.get("src") || "";
            if (isSafeImageDataUrl(src)) {
                const alt = attrs.has("alt") ? ` alt="${escapeAttr(attrs.get("alt"))}"` : "";
                out += `<img src="${escapeAttr(src.trim())}"${alt}>`;
            }
            i = tagEnd + 1;
            continue;
        }

        if (tag === "audio") {
            const src = attrs.get("src") || "";
            if (isSafeAudioDataUrl(src)) {
                out += `<audio src="${escapeAttr(src.trim())}" controls="">`;
                if (!selfClosing) openAllowed.push("audio");
                else out += "</audio>";
            }
            i = tagEnd + 1;
            continue;
        }

        if (tag === "input") {
            const type = (attrs.get("type") || "").trim().toLowerCase();
            if (type === "checkbox") {
                const checked = attrs.has("checked") ? ' checked=""' : "";
                const rawCls = (attrs.get("class") || "").trim().split(/\s+/);
                const cls = rawCls.includes("checklist-box") ? ' class="checklist-box"' : "";
                out += `<input type="checkbox"${checked}${cls}>`;
            }
            i = tagEnd + 1;
            continue;
        }

        const keptClasses = [];
        const seenCls = new Set();
        const rawClass = attrs.get("class") || "";
        for (const cls of rawClass.trim().split(/\s+/)) {
            if (SANITIZE_ALLOWED_CLASSES.has(cls) && !seenCls.has(cls)) {
                seenCls.add(cls);
                keptClasses.push(cls);
            }
        }

        let cleanAttrs = "";
        if (keptClasses.length > 0) {
            cleanAttrs += ` class="${escapeAttr(keptClasses.join(" "))}"`;
        }
        if (
            keptClasses.includes("media-embed") &&
            (attrs.get("contenteditable") || "").trim().toLowerCase() === "false"
        ) {
            cleanAttrs += ' contenteditable="false"';
        }

        if (SANITIZE_VOID_TAGS.has(tag)) {
            out += `<${tag}${cleanAttrs}>`;
        } else {
            out += `<${tag}${cleanAttrs}>`;
            openAllowed.push(tag);
        }

        i = tagEnd + 1;
    }

    while (openAllowed.length > 0) {
        out += `</${openAllowed.pop()}>`;
    }

    return out;
}

function sanitizeTemplateHtml(dirtyHtml) {
    if (typeof dirtyHtml !== "string" || dirtyHtml.length === 0) return "";
    if (typeof DOMParser === "function") {
        return sanitizeHtml(dirtyHtml);
    }
    return sanitizeTemplateHtmlFallback(dirtyHtml);
}

function generateCustomTemplateId() {
    let rand = "";
    const cryptoObj = globalThis.crypto;
    if (cryptoObj && typeof cryptoObj.getRandomValues === "function") {
        const bytes = new Uint8Array(6);
        cryptoObj.getRandomValues(bytes);
        rand = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    } else {
        rand = Math.random().toString(36).slice(2, 10) || "000000";
    }
    return `tpl_${Date.now()}_${rand}`;
}

/**
 * Validate and sanitize a candidate custom template object.
 * Enforces non-empty trimmed name (<= 60 chars), non-empty sanitized HTML
 * (<= 16,384 UTF-8 bytes), max 25 templates (unless updating an existing ID),
 * and generates a clean stable ID (`tpl_<timestamp>_<rand>`) when omitted.
 *
 * @param {{ id?: string, name: string, html: string, createdAt?: string }} candidate
 * @param {Array<{ id: string, name: string, html: string, createdAt?: string }>} [existingTemplates=[]]
 * @returns {{ ok: true, template: { id: string, name: string, html: string, createdAt: string } } | { ok: false, error: string }}
 */
export function validateCustomTemplate(candidate, existingTemplates = []) {
    if (!candidate || typeof candidate !== "object") {
        return { ok: false, error: "Invalid template data." };
    }

    const rawName = typeof candidate.name === "string" ? candidate.name : "";
    const name = rawName.replace(/[\u0000-\u001f\u007f]+/g, " ").trim();
    if (!name) {
        return { ok: false, error: "Template name is required." };
    }
    if (name.length > MAX_CUSTOM_TEMPLATE_NAME_LEN) {
        return {
            ok: false,
            error: `Template name must be ${MAX_CUSTOM_TEMPLATE_NAME_LEN} characters or fewer.`,
        };
    }

    const rawHtml = typeof candidate.html === "string" ? candidate.html : "";
    const html = sanitizeTemplateHtml(rawHtml).trim();
    if (!html) {
        return { ok: false, error: "Template content cannot be empty." };
    }

    const visibleCheck = stripTagsToText(
        html.replace(/<(?:img|audio|input)\b[^>]*>/gi, " MEDIA ")
    ).trim();
    if (!visibleCheck) {
        return { ok: false, error: "Template content cannot be empty." };
    }

    const byteLength = utf8Encoder.encode(html).length;
    if (byteLength > MAX_CUSTOM_TEMPLATE_BYTES) {
        return {
            ok: false,
            error: `Template exceeds maximum size of ${MAX_CUSTOM_TEMPLATE_BYTES} bytes.`,
        };
    }

    let id;
    if (typeof candidate.id === "string" && candidate.id.trim().length > 0) {
        const trimmedId = candidate.id.trim();
        if (!SAFE_TEMPLATE_ID_RE.test(trimmedId)) {
            return { ok: false, error: "Invalid template ID." };
        }
        if (BUILTIN_TEMPLATE_IDS.has(trimmedId)) {
            return { ok: false, error: "Cannot overwrite a built-in template ID." };
        }
        id = trimmedId;
    } else {
        id = generateCustomTemplateId();
    }

    const existingList = Array.isArray(existingTemplates) ? existingTemplates : [];
    const existingMatch = existingList.find((t) => t && typeof t === "object" && t.id === id);

    if (!existingMatch && existingList.length >= MAX_CUSTOM_TEMPLATES) {
        return {
            ok: false,
            error: `Maximum of ${MAX_CUSTOM_TEMPLATES} custom templates reached.`,
        };
    }

    let createdAt = "";
    if (
        typeof candidate.createdAt === "string" &&
        candidate.createdAt.trim() &&
        Number.isFinite(Date.parse(candidate.createdAt.trim()))
    ) {
        createdAt = candidate.createdAt.trim();
    } else if (
        existingMatch &&
        typeof existingMatch.createdAt === "string" &&
        existingMatch.createdAt.trim() &&
        Number.isFinite(Date.parse(existingMatch.createdAt.trim()))
    ) {
        createdAt = existingMatch.createdAt.trim();
    } else {
        createdAt = new Date().toISOString();
    }

    return {
        ok: true,
        template: { id, name, html, createdAt },
    };
}

/**
 * Defensively filter and normalize a raw `settings.json.custom_templates`
 * array: drops malformed/empty/oversized entries, deduplicates by ID,
 * sanitizes HTML, and caps cleanly at MAX_CUSTOM_TEMPLATES (25).
 *
 * @param {unknown} rawList
 * @returns {Array<{ id: string, name: string, html: string, createdAt: string }>}
 */
export function normalizeCustomTemplates(rawList) {
    if (!Array.isArray(rawList)) return [];

    const normalized = [];
    const seenIds = new Set();

    for (const item of rawList) {
        if (normalized.length >= MAX_CUSTOM_TEMPLATES) break;
        const res = validateCustomTemplate(item, normalized);
        if (!res.ok) continue;
        if (seenIds.has(res.template.id)) continue;
        seenIds.add(res.template.id);
        normalized.push(res.template);
    }

    return normalized;
}

// Opens a modal listing all built-in templates (plus optional custom templates)
// as clickable buttons plus Cancel.
// Resolves with the chosen template's HTML string, or null if cancelled/escaped.
export function showTemplatePickerModal(customTemplates = []) {
    let selectedHtml = null;

    const body = document.createElement("div");
    body.className = "template-picker-body";

    const hint = document.createElement("div");
    hint.className = "modal-text template-picker-hint";
    hint.textContent = "Choose a template to insert into the note:";
    body.appendChild(hint);

    const list = document.createElement("div");
    list.className = "template-options";
    body.appendChild(list);

    const modalPromise = buildModal({
        title: "Insert Template",
        body,
        buttons: [
            {
                label: "Cancel",
                value: null,
                variant: "btn-tonal",
                isCancel: true,
                onClick: () => selectedHtml,
            },
        ],
    });

    const card = body.closest(".modal-card");
    const cancelBtn = card && card.querySelector(".modal-actions .btn");
    if (card) card.classList.add("template-picker-modal");

    NOTE_TEMPLATES.forEach((tpl) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "template-option-btn";
        btn.dataset.templateId = tpl.id;

        const nameEl = document.createElement("span");
        nameEl.className = "template-option-name";
        nameEl.textContent = tpl.name;

        const descEl = document.createElement("span");
        descEl.className = "template-option-desc";
        descEl.textContent = tpl.description;

        btn.append(nameEl, descEl);
        btn.addEventListener("click", () => {
            selectedHtml = tpl.html;
            if (cancelBtn) cancelBtn.click();
        });
        list.appendChild(btn);
    });

    const safeCustom = normalizeCustomTemplates(customTemplates);
    if (safeCustom.length > 0) {
        const customHeading = document.createElement("div");
        customHeading.className = "modal-text template-picker-section-title";
        customHeading.textContent = "My Custom Templates";
        list.appendChild(customHeading);

        safeCustom.forEach((tpl) => {
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "template-option-btn template-option-custom";
            btn.dataset.templateId = tpl.id;

            const nameEl = document.createElement("span");
            nameEl.className = "template-option-name";
            nameEl.textContent = tpl.name;

            const descEl = document.createElement("span");
            descEl.className = "template-option-desc";
            descEl.textContent = "Custom template";

            btn.append(nameEl, descEl);
            btn.addEventListener("click", () => {
                selectedHtml = tpl.html;
                if (cancelBtn) cancelBtn.click();
            });
            list.appendChild(btn);
        });
    }

    return modalPromise;
}
