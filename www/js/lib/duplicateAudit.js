// Pure local Duplicate Login / Credential Audit for eNotesMgr (Phase 4 Wave 7).
// Zero network calls, zero DOM sinks, RAM-only, compatible with modern browsers
// and Node 22.

import { htmlToDiffLines } from "./diff.js";
import { isSensitiveContent } from "./sensitiveNote.js";
import { isPreviousPasswordLabel } from "./smartNote.js";

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const UNSAFE_SCHEME_SPAN_RE =
    /(?<![A-Za-z0-9])(?:javascript|data|blob|vbscript|file|view-source|filesystem|otpauth):[^\s]+/gi;
const HTTP_URL_RE = /(?<![A-Za-z0-9])https?:\/\/[^\s<>"'`]+/gi;

const URL_LABEL_RE =
    /^(?:website|url|site|login(?:\s*url)?|portal|host(?:\s*\/\s*endpoint)?|endpoint|link|app(?:\s*url)?|web|domain)$/i;

const USERNAME_LABEL_RE =
    /^(?:(?:login|account|app|web|portal|site|work|personal)\s+)?(?:user\s*(?:name|id)?|login(?:\s*(?:id|name))?|e-?mail(?:\s*(?:address|id))?|account\s*(?:id|name)|customer\s*id|member\s*id|client\s*id|handle|uid|id)$/i;

const NON_USERNAME_LABEL_RE =
    /\b(?:password|passphrase|passcode|passwd|pwd|pass|pin|secret|token|api\s*key|2fa|totp|otp|authenticator|recovery|backup|card|cvv|cvc|pan|passport|ssn|aadhaar|url|website|link|phone|mobile|address|expiry|expires|issued)\b/i;

const COPY_SUFFIX_RE = /\(\s*(?:copy|backup|old|new)(?:\s+\d+)?\s*\)/gi;
const COPY_TAIL_NUMBER_RE = /\bcopy\s+\d+\b/gi;

const TITLE_NOISE_WORDS = new Set([
    "copy", "old", "new", "backup", "bak", "archive", "archived",
    "login", "logins", "signin", "account", "accounts", "acct",
    "credential", "credentials", "creds", "password", "passwords", "passwd", "pwd",
    "note", "notes", "info", "details",
    "the", "of", "and", "for", "my", "a", "an", "to", "in", "on", "at",
]);

const GENERIC_CATEGORY_WORDS = new Set([
    "bank", "banking", "netbanking", "online", "web", "website", "site",
    "portal", "app", "mobile", "mail", "email", "service", "services",
    "official", "main", "primary", "com", "net", "org", "io", "co", "in",
]);

const PLACEHOLDER_USERNAMES = new Set([
    "username", "user", "your-username", "your_username", "your username",
    "email", "your-email", "your_email", "your email", "email@example.com",
    "user@example.com", "name@example.com", "your-email@example.com",
    "login", "account", "tbd", "todo", "n/a", "na", "none", "placeholder",
]);

const TWO_PART_PUBLIC_SUFFIXES = new Set([
    // India (NIXI + RBI/IDRBT .bank.in / .fin.in)
    "co.in", "org.in", "net.in", "gov.in", "ac.in", "edu.in", "nic.in",
    "res.in", "firm.in", "gen.in", "ind.in", "mil.in",
    "bank.in", "fin.in",
    "com.in", "biz.in", "info.in", "me.in", "coop.in", "post.in", "int.in",
    "er.in", "cs.in", "dr.in", "pg.in", "pro.in", "tv.in", "travel.in",
    "ai.in", "io.in", "am.in", "5g.in", "6g.in", "business.in", "internet.in",
    "bihar.in", "delhi.in", "gujarat.in", "up.in", "ca.in", "cn.in", "uk.in", "us.in",
    // United Kingdom
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "net.uk", "plc.uk", "ltd.uk",
    "nhs.uk", "police.uk", "sch.uk",
    // Australia & New Zealand
    "com.au", "net.au", "org.au", "gov.au", "edu.au", "asn.au", "id.au",
    "co.nz", "org.nz", "govt.nz", "net.nz", "ac.nz", "school.nz", "mil.nz",
    "iwi.nz", "geek.nz", "gen.nz", "kiwi.nz", "maori.nz",
    // Japan
    "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp", "ed.jp", "gr.jp", "lg.jp", "ad.jp",
    // East & South Asia
    "com.sg", "org.sg", "gov.sg", "edu.sg", "net.sg", "per.sg",
    "com.hk", "org.hk", "gov.hk", "edu.hk", "net.hk", "idv.hk",
    "com.tw", "org.tw", "gov.tw", "net.tw", "edu.tw", "idv.tw",
    "com.cn", "org.cn", "gov.cn", "net.cn", "edu.cn", "ac.cn", "mil.cn",
    "co.kr", "or.kr", "go.kr", "ne.kr", "ac.kr", "re.kr", "mil.kr",
    "com.bd", "org.bd", "gov.bd", "edu.bd", "net.bd",
    "com.pk", "org.pk", "gov.pk", "edu.pk", "net.pk",
    "com.lk", "org.lk", "gov.lk", "edu.lk",
    "com.np", "org.np", "gov.np", "edu.np",
    // Southeast Asia (Malaysia, Philippines, Indonesia, Thailand, Vietnam)
    "com.my", "org.my", "gov.my", "net.my", "edu.my", "mil.my",
    "com.ph", "org.ph", "gov.ph", "net.ph", "edu.ph", "mil.ph", "ngo.ph",
    "co.id", "or.id", "go.id", "ac.id", "web.id", "net.id", "mil.id", "sch.id", "biz.id", "my.id",
    "co.th", "or.th", "go.th", "ac.th", "in.th", "net.th", "mi.th",
    "com.vn", "org.vn", "gov.vn", "net.vn", "edu.vn",
    // Middle East & Africa
    "com.sa", "org.sa", "gov.sa", "edu.sa", "net.sa",
    "co.ae", "net.ae", "org.ae", "gov.ae", "ac.ae",
    "com.eg", "org.eg", "gov.eg", "edu.eg", "net.eg",
    "com.ng", "org.ng", "gov.ng", "edu.ng", "net.ng",
    "co.ke", "or.ke", "go.ke", "ac.ke",
    "co.tz", "co.ug", "co.zw",
    "co.za", "org.za", "gov.za", "net.za", "edu.za", "ac.za", "web.za",
    "co.il", "org.il", "net.il", "ac.il", "gov.il", "muni.il",
    // Americas & Europe
    "com.br", "org.br", "gov.br", "net.br", "edu.br", "mil.br", "b.br", "fin.br",
    "ind.br", "inf.br", "adv.br", "eng.br", "med.br", "app.br", "dev.br",
    "com.mx", "org.mx", "gob.mx", "net.mx", "edu.mx",
    "com.ar", "org.ar", "gob.ar", "gov.ar", "edu.ar", "net.ar",
    "com.co", "org.co", "gov.co", "edu.co", "net.co",
    "com.pe", "org.pe", "gob.pe", "edu.pe",
    "com.uy", "com.ec", "com.ve", "co.ve",
    "com.pl", "net.pl", "org.pl", "gov.pl", "edu.pl",
    "com.tr", "org.tr", "gov.tr", "net.tr", "edu.tr", "bel.tr", "pol.tr",
    "k12.tr", "av.tr", "dr.tr", "gen.tr", "biz.tr", "info.tr", "web.tr",
    "com.ua", "org.ua", "net.ua", "gov.ua", "edu.ua",
    "com.es", "nom.es", "org.es", "gob.es", "edu.es",
    "com.pt", "org.pt", "gov.pt", "edu.pt",
    "com.gr", "org.gr", "gov.gr", "edu.gr", "net.gr",
    "com.ru", "org.ru", "net.ru", "pp.ru",
]);

const REASON_PRIORITY = Object.freeze({
    same_domain: 1,
    same_username_service: 2,
    similar_title: 3,
});

const REASON_LABELS = Object.freeze({
    same_domain: "Same website domain",
    same_username_service: "Same username & service",
    similar_title: "Similar note titles",
});

const SIMILAR_TITLE_THRESHOLD = 0.75;

function trimTrailingUrlPunctuation(raw) {
    let s = raw;
    while (s.length > 0) {
        const last = s[s.length - 1];
        if (last === "." || last === "," || last === ";" || last === ":" || last === "!" || last === "?") {
            s = s.slice(0, -1);
            continue;
        }
        if (last === ")" && (s.match(/\)/g) || []).length > (s.match(/\(/g) || []).length) {
            s = s.slice(0, -1);
            continue;
        }
        if (last === "]" && (s.match(/\]/g) || []).length > (s.match(/\[/g) || []).length) {
            s = s.slice(0, -1);
            continue;
        }
        break;
    }
    return s;
}

function isValidIpv4(host) {
    if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return false;
    return host.split(".").every((octet) => {
        const n = Number(octet);
        return Number.isInteger(n) && n >= 0 && n <= 255;
    });
}

function splitKeyValueLine(line) {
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

/**
 * Normalize a raw URL or hostname to its registrable domain for duplicate
 * login detection (e.g. "https://www.hdfcbank.com/login" -> "hdfcbank.com",
 * "netbanking.hdfcbank.co.in" -> "hdfcbank.co.in").
 * Returns null for invalid, unsafe, empty, or non-domain inputs.
 *
 * @param {string} rawUrlOrHost
 * @returns {string | null}
 */
export function normalizeDomainForAudit(rawUrlOrHost) {
    if (typeof rawUrlOrHost !== "string") return null;
    if (CONTROL_CHAR_RE.test(rawUrlOrHost)) return null;
    const trimmed = rawUrlOrHost.trim();
    if (!trimmed) return null;

    let hostname = "";
    const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(trimmed);
    const afterColon = schemeMatch ? trimmed.slice(schemeMatch[0].length) : "";
    const isSchemelessHostPort = Boolean(
        schemeMatch &&
        schemeMatch[1].includes(".") &&
        /^\d+(?:[/?#]|$)/.test(afterColon)
    );

    if (schemeMatch && !isSchemelessHostPort) {
        const scheme = schemeMatch[1].toLowerCase();
        if (scheme !== "http" && scheme !== "https") return null;
        try {
            const parsed = new URL(trimmed);
            hostname = (parsed.hostname || "").toLowerCase();
        } catch {
            return null;
        }
    } else {
        // Reject email addresses, whitespace-containing prose, or bare words without dots.
        const authority = trimmed.replace(/^\/\//, "").split(/[/?#]/)[0];
        if (/\s/.test(trimmed) || authority.includes("@")) return null;
        const candidate = trimmed.startsWith("//") ? `https:${trimmed}` : `https://${trimmed}`;
        try {
            const parsed = new URL(candidate);
            hostname = (parsed.hostname || "").toLowerCase();
        } catch {
            return null;
        }
    }

    hostname = hostname.replace(/\.+$/, "");
    if (!hostname) return null;

    if (isValidIpv4(hostname)) {
        return hostname;
    }

    if (!hostname.includes(".") || !/^[a-z0-9.-]+$/.test(hostname)) {
        return null;
    }

    const parts = hostname.split(".");
    if (parts.some((p) => !p || p.startsWith("-") || p.endsWith("-"))) {
        return null;
    }
    if (parts.length < 2) return null;

    const tld = parts[parts.length - 1];
    if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/.test(tld)) {
        return null;
    }

    const lastTwo = `${parts[parts.length - 2]}.${tld}`;
    if (TWO_PART_PUBLIC_SUFFIXES.has(lastTwo)) {
        if (parts.length < 3) return null;
        return `${parts[parts.length - 3]}.${lastTwo}`;
    }

    return lastTwo;
}

/**
 * Normalize a note title into lowercase identifying tokens, stripping
 * accents, punctuation, copy/version markers, and generic boilerplate noise
 * words (copy, old, new, backup, login, account, etc.).
 *
 * @param {string} title
 * @returns {string[]}
 */
export function normalizeTitleTokens(title) {
    if (typeof title !== "string" || !title.trim()) return [];

    let normalized = title
        .normalize("NFKD")
        .replace(/[\u0300-\u036f]/g, "")
        .toLowerCase();

    // Strip parenthesized duplicate markers like "(copy)", "(copy 2)", "(old)".
    normalized = normalized.replace(COPY_SUFFIX_RE, " ");
    normalized = normalized.replace(COPY_TAIL_NUMBER_RE, " ");
    // Join possessives/contractions cleanly (e.g. "McDonald's" -> "mcdonalds").
    normalized = normalized.replace(/['\u2019]/g, "");
    // Replace remaining non-alphanumeric separators with spaces.
    normalized = normalized.replace(/[^a-z0-9]+/g, " ").trim();
    if (!normalized) return [];

    const rawTokens = normalized.split(/\s+/).filter(Boolean);
    const seen = new Set();
    const filtered = [];

    for (const tok of rawTokens) {
        if (TITLE_NOISE_WORDS.has(tok)) continue;
        if (seen.has(tok)) continue;
        seen.add(tok);
        filtered.push(tok);
    }

    return filtered;
}

function levenshteinDistance(a, b) {
    const m = a.length;
    const n = b.length;
    if (m === 0) return n;
    if (n === 0) return m;

    let prev = new Uint32Array(n + 1);
    let curr = new Uint32Array(n + 1);
    for (let j = 0; j <= n; j++) prev[j] = j;

    for (let i = 1; i <= m; i++) {
        curr[0] = i;
        const ca = a.charCodeAt(i - 1);
        for (let j = 1; j <= n; j++) {
            const cost = ca === b.charCodeAt(j - 1) ? 0 : 1;
            const del = prev[j] + 1;
            const ins = curr[j - 1] + 1;
            const sub = prev[j - 1] + cost;
            curr[j] = del < ins ? (del < sub ? del : sub) : (ins < sub ? ins : sub);
        }
        const tmp = prev;
        prev = curr;
        curr = tmp;
    }

    return prev[n];
}

/**
 * Compute title similarity in [0, 1] combining normalized token Jaccard,
 * distinctive brand-token prefix/containment, and Levenshtein ratio for
 * single-word typos. Avoids false positives on distinct services sharing only
 * a generic word (e.g. "Bank of America" vs "Bank of India").
 *
 * @param {string} a
 * @param {string} b
 * @returns {number}
 */
export function computeTitleSimilarity(a, b) {
    const tokensA = normalizeTitleTokens(a);
    const tokensB = normalizeTitleTokens(b);
    if (tokensA.length === 0 || tokensB.length === 0) return 0;

    const compactA = tokensA.join("");
    const compactB = tokensB.join("");
    if (compactA === compactB) return 1;

    const setA = new Set(tokensA);
    const setB = new Set(tokensB);
    let interCount = 0;
    for (const tok of setA) {
        if (setB.has(tok)) interCount++;
    }
    const unionCount = setA.size + setB.size - interCount;
    const jaccard = unionCount > 0 ? interCount / unionCount : 0;

    const distA = tokensA.filter((t) => !GENERIC_CATEGORY_WORDS.has(t));
    const distB = tokensB.filter((t) => !GENERIC_CATEGORY_WORDS.has(t));

    // If either title has zero distinctive (non-generic) tokens, cap well below threshold.
    if (distA.length === 0 || distB.length === 0) {
        return Number((jaccard * 0.5).toFixed(4));
    }

    const distSetA = new Set(distA);
    const distSetB = new Set(distB);
    let distInter = 0;
    for (const tok of distSetA) {
        if (distSetB.has(tok)) distInter++;
    }
    const distUnion = distSetA.size + distSetB.size - distInter;
    const distJaccard = distUnion > 0 ? distInter / distUnion : 0;

    if (distInter === 0) {
        // Single-word typo similarity via Levenshtein ratio (guarded against short acronyms).
        if (distA.length === 1 && distB.length === 1) {
            const s1 = distA[0];
            const s2 = distB[0];
            const minLen = Math.min(s1.length, s2.length);
            const maxLen = Math.max(s1.length, s2.length);
            if (minLen >= 5 && maxLen > 0) {
                const dist = levenshteinDistance(s1, s2);
                const levRatio = 1 - dist / maxLen;
                if (levRatio >= 0.8) {
                    return Number(Math.min(0.95, levRatio * (0.9 + 0.1 * jaccard)).toFixed(4));
                }
            }
        }
        return Number(Math.min(0.35, jaccard * 0.5).toFixed(4));
    }

    // Identical distinctive brand tokens (e.g. "HDFC" vs "HDFC Bank" vs "HDFC Netbanking").
    if (distJaccard === 1) {
        return Number((0.85 + 0.15 * jaccard).toFixed(4));
    }

    const shorter = distA.length <= distB.length ? distA : distB;
    const longer = distA.length <= distB.length ? distB : distA;
    const longerSet = distA.length <= distB.length ? distSetB : distSetA;

    const isPrefix = shorter.every((tok, idx) => longer[idx] === tok);
    const isSubset = shorter.every((tok) => longerSet.has(tok));

    let score = 0.7 * distJaccard + 0.3 * jaccard;
    if (isPrefix && shorter.length >= 2) {
        score = Math.max(score, 0.78);
    } else if (isPrefix && shorter.length === 1) {
        score = Math.min(0.72, score + 0.15);
    } else if (isSubset && shorter.length >= 2) {
        score = Math.max(score, 0.76);
    }

    return Number(Math.min(1, Math.max(0, score)).toFixed(4));
}

function isPlaceholderUsername(val) {
    if (typeof val !== "string") return true;
    const trimmed = val.trim();
    if (trimmed.length < 2) return true;
    if (/^[•●▪◦·*\-_.]+$/.test(trimmed)) return true;
    if (/^<[^>]+>$/.test(trimmed) || /^\[[^\]]+\]$/.test(trimmed)) return true;
    if (/^(?:https?|ftp|mailto|tel|upi|otpauth):/i.test(trimmed)) return true;
    // Never treat inline masked secrets as plaintext usernames.
    if (trimmed.includes("||")) return true;
    if (PLACEHOLDER_USERNAMES.has(trimmed.toLowerCase())) return true;
    return false;
}

function extractDomainsFromLine(line, kv) {
    const domains = [];
    const seen = new Set();
    const pushDomain = (d) => {
        if (d && !seen.has(d)) {
            seen.add(d);
            domains.push(d);
        }
    };

    const blocked = [];
    UNSAFE_SCHEME_SPAN_RE.lastIndex = 0;
    let bm;
    while ((bm = UNSAFE_SCHEME_SPAN_RE.exec(line)) !== null) {
        blocked.push({ start: bm.index, end: bm.index + bm[0].length });
    }

    HTTP_URL_RE.lastIndex = 0;
    let m;
    while ((m = HTTP_URL_RE.exec(line)) !== null) {
        const rawUrl = trimTrailingUrlPunctuation(m[0]);
        const end = m.index + rawUrl.length;
        if (blocked.some((b) => m.index < b.end && end > b.start)) continue;
        pushDomain(normalizeDomainForAudit(rawUrl));
    }

    // Also handle bare hostnames on explicit Website:/URL:/Portal: lines.
    if (kv && URL_LABEL_RE.test(kv.label)) {
        const valToken = trimTrailingUrlPunctuation(kv.value.split(/\s+/)[0] || "");
        if (valToken) {
            pushDomain(normalizeDomainForAudit(valToken));
        }
    }

    return domains;
}

function extractNoteProfile(note) {
    const id = note.id != null ? String(note.id) : "";
    const name = typeof note.name === "string" ? note.name.trim() : "";
    const html = typeof note.html === "string"
        ? note.html
        : (typeof note.text === "string" ? note.text : "");

    const lines = htmlToDiffLines(html);
    const labeledDomains = [];
    const otherDomains = [];
    const seenDomains = new Set();
    const usernames = [];
    const seenUsernames = new Set();

    for (const line of lines) {
        if (!line) continue;
        const kv = splitKeyValueLine(line);
        const isUrlLabeled = Boolean(kv && URL_LABEL_RE.test(kv.label));

        const lineDomains = extractDomainsFromLine(line, kv);
        for (const d of lineDomains) {
            if (seenDomains.has(d)) continue;
            seenDomains.add(d);
            if (isUrlLabeled) {
                labeledDomains.push(d);
            } else {
                otherDomains.push(d);
            }
        }

        if (
            kv &&
            !isPreviousPasswordLabel(kv.label) &&
            !NON_USERNAME_LABEL_RE.test(kv.label) &&
            USERNAME_LABEL_RE.test(kv.label)
        ) {
            const rawUser = kv.value.trim();
            if (!isPlaceholderUsername(rawUser)) {
                const normUser = rawUser.toLowerCase();
                if (!seenUsernames.has(normUser)) {
                    seenUsernames.add(normUser);
                    usernames.push({ normalized: normUser, display: rawUser });
                }
            }
        }
    }

    const domains = [...labeledDomains, ...otherDomains];
    const titleTokens = normalizeTitleTokens(name);
    const distinctiveTokens = titleTokens.filter((t) => !GENERIC_CATEGORY_WORDS.has(t));

    return {
        id,
        name,
        html,
        isSensitive: Boolean(note.isSensitive),
        domains,
        domainSet: new Set(domains),
        primaryDomain: domains[0] || "",
        usernames,
        usernameMap: new Map(usernames.map((u) => [u.normalized, u.display])),
        primaryUsername: usernames[0] ? usernames[0].display : "",
        titleTokens,
        distinctiveTokens,
        distinctiveSet: new Set(distinctiveTokens),
    };
}

class UnionFind {
    constructor(n) {
        this.parent = Array.from({ length: n }, (_, i) => i);
        this.rank = new Uint32Array(n);
    }

    find(x) {
        while (this.parent[x] !== x) {
            this.parent[x] = this.parent[this.parent[x]];
            x = this.parent[x];
        }
        return x;
    }

    union(a, b) {
        const ra = this.find(a);
        const rb = this.find(b);
        if (ra === rb) return;
        if (this.rank[ra] < this.rank[rb]) {
            this.parent[ra] = rb;
        } else if (this.rank[ra] > this.rank[rb]) {
            this.parent[rb] = ra;
        } else {
            this.parent[rb] = ra;
            this.rank[ra]++;
        }
    }
}

/**
 * Scan vault notes locally in RAM and group potential duplicate login notes
 * into deduplicated clusters using Union-Find across 3 signals:
 *   1. `same_domain` — shared normalized registrable website domain
 *   2. `same_username_service` — shared normalized username + overlapping distinctive title token
 *   3. `similar_title` — high title similarity (ignoring noise suffixes & avoiding generic collisions)
 *
 * Security invariants:
 * - Strictly skips locked sensitive notes (`isSensitive && !isUnlocked` or sensitive envelope)
 * - Strictly skips binary uploads (`isBinary` or `data:` payloads)
 * - Zero passwords or secrets are ever placed in `reasonLabel` or `matchDetail`
 *
 * @param {Array<{ id: string, name: string, html?: string, text?: string, isSensitive?: boolean, isUnlocked?: boolean, isBinary?: boolean }>} notes
 * @returns {{
 *   clusters: Array<{
 *     id: string,
 *     reason: "same_domain" | "same_username_service" | "similar_title",
 *     reasonLabel: string,
 *     matchDetail: string,
 *     items: Array<{ id: string, name: string, domain: string, username: string, isSensitive: boolean, html: string }>
 *   }>,
 *   scannedCount: number,
 *   skippedSensitiveCount: number,
 *   skippedBinaryCount: number
 * }}
 */
export function findDuplicateLoginClusters(notes) {
    if (!Array.isArray(notes) || notes.length === 0) {
        return {
            clusters: [],
            scannedCount: 0,
            skippedSensitiveCount: 0,
            skippedBinaryCount: 0,
        };
    }

    let skippedSensitiveCount = 0;
    let skippedBinaryCount = 0;
    const profiles = [];

    for (const note of notes) {
        if (!note || typeof note !== "object") continue;

        const rawContent = typeof note.html === "string"
            ? note.html
            : (typeof note.text === "string" ? note.text : "");

        // Hard Security Rule: never scan locked sensitive notes or raw envelopes.
        if ((Boolean(note.isSensitive) && !Boolean(note.isUnlocked)) || isSensitiveContent(rawContent)) {
            skippedSensitiveCount++;
            continue;
        }

        // Skip binary uploads.
        if (Boolean(note.isBinary) || rawContent.trimStart().startsWith("data:")) {
            skippedBinaryCount++;
            continue;
        }

        profiles.push(extractNoteProfile(note));
    }

    const n = profiles.length;
    if (n < 2) {
        return {
            clusters: [],
            scannedCount: n,
            skippedSensitiveCount,
            skippedBinaryCount,
        };
    }

    const uf = new UnionFind(n);
    const edges = [];

    for (let i = 0; i < n; i++) {
        const a = profiles[i];
        for (let j = i + 1; j < n; j++) {
            const b = profiles[j];

            // Signal 1: same_domain
            let sharedDomain = "";
            for (const d of a.domains) {
                if (b.domainSet.has(d)) {
                    sharedDomain = d;
                    break;
                }
            }
            if (sharedDomain) {
                uf.union(i, j);
                edges.push({ i, j, reason: "same_domain", detail: sharedDomain });
                continue;
            }

            // Signal 2: same_username_service (shared username + shared distinctive title token)
            let sharedUserDisplay = "";
            for (const [normUser, displayUser] of a.usernameMap.entries()) {
                if (b.usernameMap.has(normUser)) {
                    sharedUserDisplay = displayUser;
                    break;
                }
            }
            if (sharedUserDisplay && a.distinctiveTokens.length > 0 && b.distinctiveTokens.length > 0) {
                let sharedBrandToken = "";
                for (const tok of a.distinctiveTokens) {
                    if (b.distinctiveSet.has(tok)) {
                        sharedBrandToken = tok;
                        break;
                    }
                }
                if (sharedBrandToken) {
                    uf.union(i, j);
                    edges.push({
                        i,
                        j,
                        reason: "same_username_service",
                        detail: sharedUserDisplay,
                    });
                    continue;
                }
            }

            // Signal 3: similar_title
            const sim = computeTitleSimilarity(a.name, b.name);
            if (sim >= SIMILAR_TITLE_THRESHOLD) {
                uf.union(i, j);
                edges.push({
                    i,
                    j,
                    reason: "similar_title",
                    detail: "",
                });
            }
        }
    }

    // Group connected components and edge signals by Union-Find root.
    const componentMembers = new Map();
    for (let i = 0; i < n; i++) {
        const root = uf.find(i);
        let list = componentMembers.get(root);
        if (!list) {
            list = [];
            componentMembers.set(root, list);
        }
        list.push(i);
    }

    const componentEdges = new Map();
    for (const edge of edges) {
        const root = uf.find(edge.i);
        let list = componentEdges.get(root);
        if (!list) {
            list = [];
            componentEdges.set(root, list);
        }
        list.push(edge);
    }

    const clusters = [];
    for (const [root, memberIndices] of componentMembers.entries()) {
        if (memberIndices.length < 2) continue;
        const compEdges = componentEdges.get(root) || [];
        if (compEdges.length === 0) continue;

        // Pick strongest reason for the cluster.
        let bestReason = "similar_title";
        for (const edge of compEdges) {
            if (REASON_PRIORITY[edge.reason] < REASON_PRIORITY[bestReason]) {
                bestReason = edge.reason;
            }
        }

        const items = memberIndices
            .map((idx) => profiles[idx])
            .sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" }))
            .map((p) => ({
                id: p.id,
                name: p.name,
                domain: p.primaryDomain,
                username: p.primaryUsername,
                isSensitive: p.isSensitive,
                html: p.html,
            }));

        let matchDetail = "";
        if (bestReason === "same_domain") {
            const domainList = Array.from(
                new Set(compEdges.filter((e) => e.reason === "same_domain" && e.detail).map((e) => e.detail))
            );
            matchDetail = domainList.join(", ");
        } else if (bestReason === "same_username_service") {
            const userList = Array.from(
                new Set(compEdges.filter((e) => e.reason === "same_username_service" && e.detail).map((e) => e.detail))
            );
            matchDetail = userList.join(", ");
        } else {
            const titlePreview = items
                .map((it) => it.name || "(Untitled)")
                .slice(0, 3)
                .join(" / ");
            matchDetail = items.length > 3 ? `${titlePreview} (+${items.length - 3})` : titlePreview;
        }

        const stableKey = items
            .map((it) => it.id || it.name)
            .sort()
            .join("|");
        const clusterId = `dup_${bestReason}_${stableKey}`;

        clusters.push({
            id: clusterId,
            reason: bestReason,
            reasonLabel: REASON_LABELS[bestReason],
            matchDetail,
            items,
        });
    }

    clusters.sort((a, b) =>
        REASON_PRIORITY[a.reason] - REASON_PRIORITY[b.reason] ||
        b.items.length - a.items.length ||
        a.matchDetail.localeCompare(b.matchDetail, undefined, { sensitivity: "base" })
    );

    return {
        clusters,
        scannedCount: n,
        skippedSensitiveCount,
        skippedBinaryCount,
    };
}
