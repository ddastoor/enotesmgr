// Lookalike / Phishing Domain Guard for eNotesMgr (#18).
// Pure ESM, zero DOM or network dependencies. Kept in strict sync with
// chrome-extension/lib/phishing-guard.js.

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const NON_ASCII_RE = /[^\x00-\x7f]/;

const MULTI_LABEL_PUBLIC_SUFFIXES = new Set([
    // India (NIXI + RBI/IDRBT .bank.in / .fin.in)
    "co.in", "org.in", "net.in", "gov.in", "ac.in", "edu.in", "nic.in",
    "res.in", "firm.in", "gen.in", "ind.in", "mil.in",
    "bank.in", "fin.in",
    "com.in", "biz.in", "info.in", "me.in", "coop.in", "post.in", "int.in",
    // United Kingdom
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "net.uk", "plc.uk", "ltd.uk",
    "nhs.uk", "police.uk", "sch.uk",
    // Australia & New Zealand
    "com.au", "net.au", "org.au", "gov.au", "edu.au", "asn.au", "id.au",
    "co.nz", "org.nz", "govt.nz", "net.nz", "ac.nz", "school.nz", "mil.nz",
    // Japan & East / South / SE Asia
    "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp", "ed.jp", "gr.jp",
    "com.sg", "org.sg", "gov.sg", "edu.sg", "net.sg",
    "com.hk", "org.hk", "gov.hk", "edu.hk", "net.hk",
    "com.tw", "org.tw", "gov.tw", "net.tw", "edu.tw",
    "com.cn", "org.cn", "gov.cn", "net.cn", "edu.cn", "ac.cn",
    "co.kr", "or.kr", "go.kr", "ne.kr", "ac.kr",
    "com.bd", "org.bd", "gov.bd", "com.pk", "org.pk", "gov.pk",
    "com.lk", "com.np", "com.my", "org.my", "gov.my",
    "com.ph", "org.ph", "gov.ph", "co.id", "or.id", "go.id", "ac.id",
    "co.th", "or.th", "go.th", "ac.th", "com.vn", "org.vn", "gov.vn",
    // Middle East, Africa, Americas & Europe
    "com.sa", "co.ae", "com.eg", "com.ng", "co.ke", "co.za", "org.za", "gov.za", "co.il",
    "com.br", "org.br", "gov.br", "net.br", "b.br", "fin.br",
    "com.mx", "org.mx", "gob.mx", "com.ar", "gob.ar", "com.co", "com.pe",
    "com.pl", "com.tr", "com.ua", "com.es", "com.pt", "com.gr", "com.ru",
]);

const GENERIC_BRAND_TOKENS = new Set([
    "bank", "login", "portal", "mail", "account", "accounts", "web", "app", "www",
    "online", "secure", "auth", "signin", "signup", "netbanking", "site",
    "home", "info", "store", "shop", "cloud", "pay", "card", "personal", "work",
    "note", "notes", "password", "passwords", "vault", "email", "india", "user",
    "admin", "office", "access", "client", "service", "services", "support",
    "help", "update", "verify", "confirm", "wallet", "my", "main", "primary",
    "test", "demo", "local", "localhost", "server", "panel", "dashboard",
]);

const AUTH_BAIT_TOKENS = new Set([
    "login", "signin", "sign", "secure", "security", "verify", "verification",
    "update", "account", "auth", "portal", "support", "online", "netbanking",
    "banking", "bank", "pay", "wallet", "reset", "confirm", "help", "service",
    "web", "app", "access", "billing", "id", "sso", "alert", "check", "recover",
]);

function extractRawHost(input) {
    if (typeof input !== "string" || CONTROL_CHAR_RE.test(input)) return "";
    const trimmed = input.trim();
    if (!trimmed || /\s/.test(trimmed)) return "";

    let authority = trimmed;
    const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//.exec(trimmed);
    if (schemeMatch) {
        const scheme = schemeMatch[1].toLowerCase();
        if (scheme !== "http" && scheme !== "https") return "";
        authority = trimmed.slice(schemeMatch[0].length);
    } else if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) {
        // Allow schemeless host:port, reject javascript:/data:/mailto:/file:
        const colonIdx = trimmed.indexOf(":");
        const left = trimmed.slice(0, colonIdx);
        const after = trimmed.slice(colonIdx + 1);
        if (!((left.includes(".") || left.toLowerCase() === "localhost") && /^\d{1,5}(?:[/?#]|$)/.test(after))) {
            return "";
        }
    }

    const pathIdx = authority.search(/[/?#]/);
    if (pathIdx >= 0) authority = authority.slice(0, pathIdx);
    const atIdx = authority.lastIndexOf("@");
    if (atIdx >= 0) authority = authority.slice(atIdx + 1);

    // Strip optional :port
    const portMatch = /^(.+):(\d{1,5})$/.exec(authority);
    if (portMatch) authority = portMatch[1];

    return authority.toLowerCase().replace(/\.+$/, "");
}

function getRegistrableDomain(rawHost) {
    if (!rawHost || rawHost === "localhost" || rawHost === "127.0.0.1") return "";
    const parts = rawHost.split(".").filter(Boolean);
    if (parts.length < 2) return "";
    const tld = parts[parts.length - 1];
    if (!/^[a-z]{2,63}$/.test(tld)) return "";

    const lastTwo = `${parts[parts.length - 2]}.${tld}`;
    if (MULTI_LABEL_PUBLIC_SUFFIXES.has(lastTwo)) {
        if (parts.length < 3) return "";
        return `${parts[parts.length - 3]}.${lastTwo}`;
    }
    return lastTwo;
}

function confusableSkeleton(label) {
    return label
        .toLowerCase()
        .replace(/rn/g, "m")
        .replace(/vv/g, "w")
        .replace(/cl/g, "d")
        .replace(/0/g, "o")
        .replace(/[1i]/g, "l")
        .replace(/5/g, "s")
        .replace(/3/g, "e");
}

function damerauLevenshteinDistance(a, b) {
    const lenA = a.length;
    const lenB = b.length;
    if (Math.abs(lenA - lenB) > 2) return 3;
    if (a === b) return 0;

    const dp = Array.from({ length: lenA + 1 }, () => new Array(lenB + 1).fill(0));
    for (let i = 0; i <= lenA; i++) dp[i][0] = i;
    for (let j = 0; j <= lenB; j++) dp[0][j] = j;

    for (let i = 1; i <= lenA; i++) {
        for (let j = 1; j <= lenB; j++) {
            const cost = a[i - 1] === b[j - 1] ? 0 : 1;
            let best = Math.min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost
            );
            if (
                i > 1 &&
                j > 1 &&
                a[i - 1] === b[j - 2] &&
                a[i - 2] === b[j - 1]
            ) {
                best = Math.min(best, dp[i - 2][j - 2] + 1);
            }
            dp[i][j] = best;
        }
    }
    return dp[lenA][lenB];
}

function extractSavedDomainRecords(savedEntries) {
    if (!Array.isArray(savedEntries)) return [];
    const records = [];
    const seen = new Set();

    for (const entry of savedEntries) {
        if (!entry) continue;
        if (typeof entry === "string") {
            const rawHost = extractRawHost(entry);
            const regDomain = getRegistrableDomain(rawHost);
            if (!regDomain) continue;
            const key = `\u0000${regDomain}`;
            if (seen.has(key)) continue;
            seen.add(key);
            records.push({
                noteName: "",
                fullHost: rawHost,
                regDomain,
                primaryLabel: regDomain.split(".")[0] || "",
            });
            continue;
        }
        if (typeof entry !== "object") continue;

        const noteName =
            typeof entry.noteName === "string"
                ? entry.noteName.trim()
                : typeof entry.noteTitle === "string"
                    ? entry.noteTitle.trim()
                    : typeof entry.name === "string"
                        ? entry.name.trim()
                        : "";

        const domainSources = [];
        if (Array.isArray(entry.domains)) domainSources.push(...entry.domains);
        if (typeof entry.domain === "string") domainSources.push(entry.domain);
        if (typeof entry.website === "string") domainSources.push(entry.website);

        for (const src of domainSources) {
            const rawHost = extractRawHost(src);
            const regDomain = getRegistrableDomain(rawHost);
            if (!regDomain) continue;
            const key = `${noteName}\u0000${regDomain}`;
            if (seen.has(key)) continue;
            seen.add(key);
            records.push({
                noteName,
                fullHost: rawHost,
                regDomain,
                primaryLabel: regDomain.split(".")[0] || "",
            });
        }
    }
    return records;
}

function extractDistinctiveBrandTokens(noteName) {
    if (typeof noteName !== "string" || !noteName.trim()) return [];
    return noteName
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, " ")
        .trim()
        .split(/\s+/)
        .filter((tok) => tok.length >= 4 && !GENERIC_BRAND_TOKENS.has(tok));
}

function hostTokens(rawHost) {
    return rawHost
        .toLowerCase()
        .split(/[.-]+/)
        .filter(Boolean);
}

/**
 * Assesses whether a page hostname looks suspicious or deceptive compared to
 * the user's saved login domains.
 *
 * @param {string} hostname
 * @param {Array<object | string>} [savedEntries=[]]
 * @returns {{ level: "safe" | "caution" | "danger", code: string, reason: string, matchedNoteName: string }}
 */
export function assessDomainPhishingRisk(hostname, savedEntries = []) {
    const safeResult = { level: "safe", code: "safe", reason: "", matchedNoteName: "" };
    const rawHost = extractRawHost(hostname);
    if (!rawHost || rawHost === "localhost" || rawHost === "127.0.0.1") {
        return safeResult;
    }

    const labels = rawHost.split(".").filter(Boolean);
    if (labels.some((lbl) => lbl.startsWith("xn--")) || NON_ASCII_RE.test(rawHost)) {
        return {
            level: "danger",
            code: "punycode_homograph",
            reason: `Punycode / internationalized domain "${rawHost}" detected — verify this is not a lookalike site.`,
            matchedNoteName: "",
        };
    }

    const pageReg = getRegistrableDomain(rawHost);
    if (!pageReg) return safeResult;

    const saved = extractSavedDomainRecords(savedEntries);
    if (saved.length === 0) return safeResult;

    // 1. Exact registrable domain match -> always safe.
    for (const rec of saved) {
        if (rec.regDomain === pageReg) {
            return {
                level: "safe",
                code: "exact_match",
                reason: "",
                matchedNoteName: rec.noteName,
            };
        }
    }

    const pagePrimary = pageReg.split(".")[0] || "";
    const subdomainPrefix =
        rawHost.length > pageReg.length
            ? rawHost.slice(0, rawHost.length - pageReg.length - 1)
            : "";
    const pageHostTokens = new Set(hostTokens(rawHost));
    const subParts = subdomainPrefix ? subdomainPrefix.split(/[.-]+/).filter(Boolean) : [];
    const primaryHyphenParts = pagePrimary.split("-").filter(Boolean);

    // 2. Danger: saved registrable domain embedded as a subdomain of an unrelated domain
    //    (e.g., hdfc.bank.in.evil.com, login.sbi.co.in.phish.net).
    for (const rec of saved) {
        if (
            subdomainPrefix === rec.regDomain ||
            subdomainPrefix.endsWith(`.${rec.regDomain}`) ||
            subdomainPrefix.startsWith(`${rec.regDomain}.`) ||
            subdomainPrefix.includes(`.${rec.regDomain}.`) ||
            (rec.fullHost && rec.fullHost !== rec.regDomain && subdomainPrefix.includes(rec.fullHost))
        ) {
            return {
                level: "danger",
                code: "subdomain_spoof",
                reason: `"${rawHost}" embeds your saved domain "${rec.regDomain}" as a subdomain of "${pageReg}".`,
                matchedNoteName: rec.noteName,
            };
        }
    }

    // 3. Danger: confusable substitution (paypa1.com, g00gle.com, arnazon.com),
    //    edit-distance-1 typosquatting (paypall.com, hdfcbamk.co.in), or
    //    brand + auth-bait impersonation (hdfcbank-login.evil.com, paypal-verify.net).
    for (const rec of saved) {
        const savedPrimary = rec.primaryLabel;
        if (!savedPrimary || savedPrimary.length < 4 || GENERIC_BRAND_TOKENS.has(savedPrimary)) {
            continue;
        }

        // Confusable skeleton match on registrable primary label
        if (
            pagePrimary !== savedPrimary &&
            confusableSkeleton(pagePrimary) === confusableSkeleton(savedPrimary)
        ) {
            return {
                level: "danger",
                code: "confusable_lookalike",
                reason: `"${pageReg}" uses lookalike characters resembling your saved domain "${rec.regDomain}".`,
                matchedNoteName: rec.noteName,
            };
        }

        // Edit-distance-1 typosquatting on primary label
        const minLenForEdit1 = pageReg.slice(pagePrimary.length) === rec.regDomain.slice(savedPrimary.length) ? 4 : 5;
        if (
            savedPrimary.length >= minLenForEdit1 &&
            pagePrimary.length >= minLenForEdit1 &&
            pagePrimary !== savedPrimary &&
            damerauLevenshteinDistance(pagePrimary, savedPrimary) === 1
        ) {
            return {
                level: "danger",
                code: "typosquat_lookalike",
                reason: `"${pageReg}" is 1 character away from your saved domain "${rec.regDomain}".`,
                matchedNoteName: rec.noteName,
            };
        }

        // Hyphenated or bait-word impersonation in primary label (e.g. paypal-login.com, hdfcbank-secure.co.in)
        if (
            primaryHyphenParts.length > 1 &&
            primaryHyphenParts.includes(savedPrimary)
        ) {
            return {
                level: "danger",
                code: "lookalike_impersonation",
                reason: `"${pageReg}" mimics your saved domain "${rec.regDomain}" with extra keywords.`,
                matchedNoteName: rec.noteName,
            };
        }

        if (
            pagePrimary.length > savedPrimary.length &&
            (pagePrimary.startsWith(savedPrimary) || pagePrimary.endsWith(savedPrimary))
        ) {
            const remainder = pagePrimary.startsWith(savedPrimary)
                ? pagePrimary.slice(savedPrimary.length)
                : pagePrimary.slice(0, pagePrimary.length - savedPrimary.length);
            const cleanRem = remainder.replace(/^-+|-+$/g, "");
            if (AUTH_BAIT_TOKENS.has(cleanRem)) {
                return {
                    level: "danger",
                    code: "lookalike_impersonation",
                    reason: `"${pageReg}" combines your saved domain "${rec.regDomain}" with "${cleanRem}".`,
                    matchedNoteName: rec.noteName,
                };
            }
        }

        // Subdomain hyphenated impersonation on unrelated domain (e.g. hdfcbank-login.evil.com)
        if (
            subParts.includes(savedPrimary) &&
            subParts.some((tok) => tok !== savedPrimary && AUTH_BAIT_TOKENS.has(tok))
        ) {
            return {
                level: "danger",
                code: "subdomain_spoof",
                reason: `"${rawHost}" uses "${savedPrimary}" in a subdomain of unrelated domain "${pageReg}".`,
                matchedNoteName: rec.noteName,
            };
        }
    }

    // 4. Caution: saved brand token or primary label appearing on an unrelated domain
    //    (e.g. hdfcbank.xyz vs saved hdfcbank.co.in, or paypal.otherdomain.org).
    for (const rec of saved) {
        const savedPrimary = rec.primaryLabel;
        if (savedPrimary && savedPrimary.length >= 4 && !GENERIC_BRAND_TOKENS.has(savedPrimary)) {
            if (pagePrimary === savedPrimary || subParts.includes(savedPrimary)) {
                return {
                    level: "caution",
                    code: "brand_domain_mismatch",
                    reason: `"${rawHost}" references "${savedPrimary}" on "${pageReg}", which differs from your saved "${rec.regDomain}".`,
                    matchedNoteName: rec.noteName,
                };
            }
        }

        const brandTokens = extractDistinctiveBrandTokens(rec.noteName);
        for (const tok of brandTokens) {
            if (pageHostTokens.has(tok)) {
                return {
                    level: "caution",
                    code: "brand_domain_mismatch",
                    reason: `"${rawHost}" mentions "${tok}" from "${rec.noteName}", which is saved under "${rec.regDomain}".`,
                    matchedNoteName: rec.noteName,
                };
            }
        }
    }

    return safeResult;
}
