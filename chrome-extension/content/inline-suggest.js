// Isolated-world inline suggestion & click-to-fill content script for eNotesMgr Companion (MV3 v2).
// Security invariants:
// - Strictly top-frame only (window.top === window); refuses cross-origin iframes.
// - Never runs on the eNotesMgr web app itself or on muted domains.
// - Closed Shadow DOM UI so host pages cannot inspect or tamper with suggestions.
// - Zero silent autofill: credentials are fetched ONLY on explicit click or Enter on an active option.
// - Strict visible-input filter rejects hidden/offscreen/clipped/tiny honeypot inputs.
// - 30-second self-clearing clipboard guard for live 2FA codes (clears only if unchanged).

(() => {
  if (window.top !== window) {
    return;
  }
  if (window.location.protocol !== "https:" && window.location.protocol !== "http:") {
    return;
  }
  if (globalThis.__ENOTESMGR_INLINE_SUGGEST_INSTALLED__) {
    return;
  }
  globalThis.__ENOTESMGR_INLINE_SUGGEST_INSTALLED__ = true;

  const DEFAULT_VAULT_BASE_URL = "https://ddastoor.github.io/enotesmgr/www/";
  const VAULT_URL_STORAGE_KEY = "vaultBaseUrl";
  const MUTED_DOMAINS_STORAGE_KEY = "mutedDomains";
  const TOTP_CLEAR_MS = 30000;

  const NON_LOGIN_INPUT_TYPES = new Set([
    "hidden",
    "submit",
    "button",
    "reset",
    "checkbox",
    "radio",
    "file",
    "image",
    "range",
    "color",
    "date",
    "datetime-local",
    "month",
    "week",
    "time",
    "search",
  ]);
  const USERNAME_INPUT_TYPES = new Set(["", "text", "email", "tel", "url"]);
  const USERNAME_HINT_RE =
    /(user[\s_-]*name|user[\s_-]*id|userid|username|login[\s_-]*id|login|email|e-mail|mail|customer[\s_-]*id|cust[\s_-]*id|client[\s_-]*id|account[\s_-]*id|account|member[\s_-]*id|member|identifier|sign[\s_-]*in|phone)/i;
  const STRONG_TWO_STEP_HINT_RE =
    /(user[\s_-]*name|user[\s_-]*id|userid|username|login[\s_-]*id|customer[\s_-]*id|cust[\s_-]*id|client[\s_-]*id|account[\s_-]*id|member[\s_-]*id|sign[\s_-]*in|log[\s_-]*in|identifier|email[\s_-]*address|e-mail)/i;
  const NEGATIVE_FIELD_HINT_RE =
    /(search|query|filter|newsletter|subscribe|coupon|promo|voucher|captcha|otp|totp|one-time|verification|comment|reply|message|subject|postal|zip|street|city|country|card[\s_-]*number|cvv|cvc|ssn)/i;
  const NEW_PASSWORD_HINT_RE =
    /(new[\s_-]*pass|confirm[\s_-]*pass|repeat[\s_-]*pass|retype[\s_-]*pass|create[\s_-]*pass|signup|sign[\s_-]*up|register|change[\s_-]*pass|reset[\s_-]*pass)/i;
  const CURRENT_PASSWORD_HINT_RE =
    /(current[\s_-]*pass|old[\s_-]*pass|existing[\s_-]*pass)/i;
  const EMAIL_FIELD_HINT_RE = /(e-?mail|mail[\s_-]*address)/i;
  const CLIP_ZERO_RE = /rect\(\s*0(?:px)?[\s,]+0(?:px)?[\s,]+0(?:px)?[\s,]+0(?:px)?\s*\)/i;
  const CLIP_INSET_HIDDEN_RE = /inset\(\s*(?:50%|100%)\b/i;

  const MULTI_LABEL_PUBLIC_SUFFIXES = new Set([
    "co.in", "org.in", "net.in", "gov.in", "ac.in", "edu.in", "nic.in",
    "bank.in", "fin.in", "com.in", "co.uk", "org.uk", "gov.uk", "ac.uk",
    "com.au", "net.au", "org.au", "gov.au", "co.nz", "govt.nz",
    "co.jp", "ne.jp", "or.jp", "go.jp", "com.sg", "com.hk", "com.tw",
    "com.cn", "co.kr", "com.bd", "com.pk", "com.lk", "com.np", "com.my",
    "com.ph", "co.id", "co.th", "com.vn", "com.sa", "co.ae", "com.eg",
    "com.ng", "co.ke", "co.za", "co.il", "com.br", "b.br", "fin.br",
    "com.mx", "gob.mx", "com.ar", "com.co", "com.pe", "com.pl", "com.tr",
    "com.ua", "com.es", "com.pt", "com.gr", "com.ru",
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

  let configuredVaultBaseUrl = DEFAULT_VAULT_BASE_URL;
  let isDormant = false;
  let observer = null;
  let scanScheduled = false;
  let positionScheduled = false;

  let hostEl = null;
  let shadowRoot = null;
  let badgeBtn = null;
  let dropdownEl = null;
  let saveBannerEl = null;
  let toastEl = null;
  let toastTimer = null;

  let detectedLoginFields = new Map();
  let activeInput = null;
  let lastContextInput = null;
  let dropdownOpen = false;
  let selectableItems = [];
  let activeOptionIndex = -1;
  let currentVaultTabId = null;
  let querySeq = 0;
  let fillInProgress = false;
  let totpClearTimer = null;
  let pendingTotpClearCode = "";
  let cachedAliasBaseEmail = "";
  let cachedPhishingRisk = { level: "safe", code: "safe", reason: "", matchedNoteName: "" };
  let lastAutofilledFingerprint = null;
  let pendingSavePrompt = null;
  let lastSubmitCaptureTs = 0;

  function normalizeVaultBaseUrl(rawUrl) {
    if (typeof rawUrl !== "string" || !rawUrl.trim()) {
      return DEFAULT_VAULT_BASE_URL;
    }
    let parsed;
    try {
      parsed = new URL(rawUrl.trim());
    } catch {
      return DEFAULT_VAULT_BASE_URL;
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return DEFAULT_VAULT_BASE_URL;
    }
    if (!parsed.hostname || parsed.username || parsed.password) {
      return DEFAULT_VAULT_BASE_URL;
    }
    let pathname = parsed.pathname || "/";
    if (/\/index\.html?$/i.test(pathname)) {
      pathname = pathname.replace(/\/index\.html?$/i, "/");
    }
    if (!pathname.endsWith("/")) {
      pathname += "/";
    }
    return `${parsed.origin}${pathname}`;
  }

  function normalizeMuteDomain(rawHost) {
    if (typeof rawHost !== "string") return "";
    let host = rawHost.trim().toLowerCase().replace(/\.+$/, "");
    if (!host) return "";
    if (host.startsWith("www.") && host.slice(4).includes(".")) {
      host = host.slice(4);
    }
    return host;
  }

  function extractRawHostLocal(input) {
    if (typeof input !== "string") return "";
    const trimmed = input.trim();
    if (!trimmed || /\s/.test(trimmed)) return "";
    let authority = trimmed;
    const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//.exec(trimmed);
    if (schemeMatch) {
      const scheme = schemeMatch[1].toLowerCase();
      if (scheme !== "http" && scheme !== "https") return "";
      authority = trimmed.slice(schemeMatch[0].length);
    }
    const pathIdx = authority.search(/[/?#]/);
    if (pathIdx >= 0) authority = authority.slice(0, pathIdx);
    const atIdx = authority.lastIndexOf("@");
    if (atIdx >= 0) authority = authority.slice(atIdx + 1);
    const portMatch = /^(.+):(\d{1,5})$/.exec(authority);
    if (portMatch) authority = portMatch[1];
    return authority.toLowerCase().replace(/\.+$/, "");
  }

  function getRegistrableDomainLocal(rawHost) {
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

  function confusableSkeletonLocal(label) {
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

  function damerauDistanceLocal(a, b) {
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
        let best = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
        if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
          best = Math.min(best, dp[i - 2][j - 2] + 1);
        }
        dp[i][j] = best;
      }
    }
    return dp[lenA][lenB];
  }

  function assessPhishingRiskLocal(hostname, savedEntries) {
    const safe = { level: "safe", code: "safe", reason: "", matchedNoteName: "" };
    const rawHost = extractRawHostLocal(hostname);
    if (!rawHost || rawHost === "localhost" || rawHost === "127.0.0.1") return safe;
    const labels = rawHost.split(".").filter(Boolean);
    if (labels.some((lbl) => lbl.startsWith("xn--")) || /[^\x00-\x7f]/.test(rawHost)) {
      return {
        level: "danger",
        code: "punycode_homograph",
        reason: `Punycode / internationalized domain "${rawHost}" detected — verify this is not a lookalike site.`,
        matchedNoteName: "",
      };
    }
    const pageReg = getRegistrableDomainLocal(rawHost);
    if (!pageReg || !Array.isArray(savedEntries) || savedEntries.length === 0) return safe;

    const saved = [];
    for (const entry of savedEntries) {
      if (!entry || typeof entry !== "object") continue;
      const noteName = typeof entry.noteName === "string" ? entry.noteName.trim() : "";
      const domains = Array.isArray(entry.domains) ? entry.domains : [];
      for (const dom of domains) {
        const h = extractRawHostLocal(dom);
        const reg = getRegistrableDomainLocal(h);
        if (!reg) continue;
        saved.push({ noteName, fullHost: h, regDomain: reg, primaryLabel: reg.split(".")[0] || "" });
      }
    }
    if (saved.length === 0) return safe;

    for (const rec of saved) {
      if (rec.regDomain === pageReg) {
        return { level: "safe", code: "exact_match", reason: "", matchedNoteName: rec.noteName };
      }
    }

    const pagePrimary = pageReg.split(".")[0] || "";
    const subPrefix =
      rawHost.length > pageReg.length ? rawHost.slice(0, rawHost.length - pageReg.length - 1) : "";
    const subParts = subPrefix ? subPrefix.split(/[.-]+/).filter(Boolean) : [];
    const primaryHyphenParts = pagePrimary.split("-").filter(Boolean);
    const pageHostTokens = new Set(rawHost.split(/[.-]+/).filter(Boolean));

    for (const rec of saved) {
      if (
        subPrefix === rec.regDomain ||
        subPrefix.endsWith(`.${rec.regDomain}`) ||
        subPrefix.startsWith(`${rec.regDomain}.`) ||
        subPrefix.includes(`.${rec.regDomain}.`) ||
        (rec.fullHost && rec.fullHost !== rec.regDomain && subPrefix.includes(rec.fullHost))
      ) {
        return {
          level: "danger",
          code: "subdomain_spoof",
          reason: `"${rawHost}" embeds your saved domain "${rec.regDomain}" as a subdomain of "${pageReg}".`,
          matchedNoteName: rec.noteName,
        };
      }
    }

    for (const rec of saved) {
      const sp = rec.primaryLabel;
      if (!sp || sp.length < 4 || GENERIC_BRAND_TOKENS.has(sp)) continue;
      if (pagePrimary !== sp && confusableSkeletonLocal(pagePrimary) === confusableSkeletonLocal(sp)) {
        return {
          level: "danger",
          code: "confusable_lookalike",
          reason: `"${pageReg}" uses lookalike characters resembling your saved domain "${rec.regDomain}".`,
          matchedNoteName: rec.noteName,
        };
      }
      const minLen = pageReg.slice(pagePrimary.length) === rec.regDomain.slice(sp.length) ? 4 : 5;
      if (sp.length >= minLen && pagePrimary.length >= minLen && pagePrimary !== sp && damerauDistanceLocal(pagePrimary, sp) === 1) {
        return {
          level: "danger",
          code: "typosquat_lookalike",
          reason: `"${pageReg}" is 1 character away from your saved domain "${rec.regDomain}".`,
          matchedNoteName: rec.noteName,
        };
      }
      if (primaryHyphenParts.length > 1 && primaryHyphenParts.includes(sp)) {
        return {
          level: "danger",
          code: "lookalike_impersonation",
          reason: `"${pageReg}" mimics your saved domain "${rec.regDomain}" with extra keywords.`,
          matchedNoteName: rec.noteName,
        };
      }
      if (subParts.includes(sp) && subParts.some((tok) => tok !== sp && AUTH_BAIT_TOKENS.has(tok))) {
        return {
          level: "danger",
          code: "subdomain_spoof",
          reason: `"${rawHost}" uses "${sp}" in a subdomain of unrelated domain "${pageReg}".`,
          matchedNoteName: rec.noteName,
        };
      }
    }

    for (const rec of saved) {
      const sp = rec.primaryLabel;
      if (sp && sp.length >= 4 && !GENERIC_BRAND_TOKENS.has(sp)) {
        if (pagePrimary === sp || subParts.includes(sp)) {
          return {
            level: "caution",
            code: "brand_domain_mismatch",
            reason: `"${rawHost}" references "${sp}" on "${pageReg}", which differs from your saved "${rec.regDomain}".`,
            matchedNoteName: rec.noteName,
          };
        }
      }
      if (rec.noteName) {
        const tokens = rec.noteName
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, " ")
          .trim()
          .split(/\s+/)
          .filter((t) => t.length >= 4 && !GENERIC_BRAND_TOKENS.has(t));
        for (const tok of tokens) {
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
    }
    return safe;
  }

  function buildPlusAliasLocal(baseEmail, hostname) {
    if (typeof baseEmail !== "string" || !baseEmail.trim()) return "";
    const lower = baseEmail.trim().toLowerCase();
    const atIdx = lower.indexOf("@");
    if (atIdx <= 0) return "";
    const rawLocal = lower.slice(0, atIdx);
    const domain = lower.slice(atIdx + 1);
    const plusIdx = rawLocal.indexOf("+");
    const local = plusIdx >= 0 ? rawLocal.slice(0, plusIdx) : rawLocal;
    if (!local || !domain || !domain.includes(".")) return "";

    const rawHost = extractRawHostLocal(hostname);
    const reg = getRegistrableDomainLocal(rawHost);
    let rawTag = reg ? reg.split(".")[0] : (rawHost.split(".")[0] || "");
    rawTag = rawTag.toLowerCase().replace(/[^a-z0-9]+/g, "").slice(0, 32);
    if (!rawTag) return "";
    return `${local}+${rawTag}@${domain}`;
  }

  function isNewPasswordField(el) {
    if (!el || (el.getAttribute("type") || el.type || "").toLowerCase() !== "password") {
      return false;
    }
    const auto = (el.getAttribute("autocomplete") || "").toLowerCase();
    if (auto.includes("new-password")) return true;
    const meta = getFieldMeta(el);
    if (NEW_PASSWORD_HINT_RE.test(meta)) return true;
    const scope = el.form || document;
    const visiblePws = collectInputs(scope).filter(
      (inp) => isVisibleEditableInput(inp) && (inp.getAttribute("type") || inp.type || "").toLowerCase() === "password"
    );
    if (visiblePws.length >= 2) {
      if (auto.includes("current-password") || CURRENT_PASSWORD_HINT_RE.test(meta)) {
        return false;
      }
      return true;
    }
    return false;
  }

  function findNewAndConfirmPasswordInputs(targetInput) {
    const scope = targetInput?.form || document;
    const visiblePws = collectInputs(scope).filter(
      (inp) => isVisibleEditableInput(inp) && (inp.getAttribute("type") || inp.type || "").toLowerCase() === "password"
    );
    if (visiblePws.length === 0) {
      return targetInput && isVisibleEditableInput(targetInput) ? [targetInput] : [];
    }
    if (visiblePws.length === 1) {
      return [visiblePws[0]];
    }
    // Exclude explicit current/old password input if 3+ fields exist (Current + New + Confirm)
    const filtered = visiblePws.filter((inp) => {
      if (inp === targetInput) return true;
      const auto = (inp.getAttribute("autocomplete") || "").toLowerCase();
      const meta = getFieldMeta(inp);
      return !auto.includes("current-password") && !CURRENT_PASSWORD_HINT_RE.test(meta);
    });
    return filtered.length > 0 ? filtered.slice(0, 2) : [targetInput];
  }

  function isEmailInputField(el) {
    if (!el || !isVisibleEditableInput(el)) return false;
    const inputType = (el.getAttribute("type") || el.type || "text").toLowerCase();
    if (!USERNAME_INPUT_TYPES.has(inputType)) return false;
    const meta = getFieldMeta(el);
    if (NEGATIVE_FIELD_HINT_RE.test(meta)) return false;
    if (inputType === "email") return true;
    const auto = (el.getAttribute("autocomplete") || "").toLowerCase();
    if (auto.includes("email")) return true;
    return EMAIL_FIELD_HINT_RE.test(meta);
  }

  function isSelfVaultPage() {
    if (document.querySelector('meta[name="enotesmgr-app"]')) {
      return true;
    }
    if (
      document.getElementById("editor") &&
      (document.getElementById("auth-overlay") || document.getElementById("overlay-root"))
    ) {
      return true;
    }
    if (
      document.getElementById("app") &&
      document.getElementById("overlay-root") &&
      /\benotesmgr\b/i.test(document.title || "")
    ) {
      return true;
    }

    const base = normalizeVaultBaseUrl(configuredVaultBaseUrl);
    const current = normalizeVaultBaseUrl(window.location.href);
    return current === base || current.startsWith(base);
  }

  function isDomainInMutedList(mutedDomains) {
    if (!Array.isArray(mutedDomains)) return false;
    const current = normalizeMuteDomain(window.location.hostname);
    if (!current) return false;
    return mutedDomains.some((entry) => normalizeMuteDomain(entry) === current);
  }

  function getAssociatedLabelText(el) {
    const parts = [];
    if (el.labels && el.labels.length > 0) {
      for (const lbl of el.labels) {
        if (lbl?.textContent) parts.push(lbl.textContent.trim());
      }
    }
    const labelledBy = el.getAttribute("aria-labelledby");
    if (labelledBy) {
      for (const id of labelledBy.split(/\s+/)) {
        const node = id ? document.getElementById(id) : null;
        if (node?.textContent) parts.push(node.textContent.trim());
      }
    }
    return parts.join(" ");
  }

  function collectInputs(root, out = []) {
    if (!root || typeof root.querySelectorAll !== "function") {
      return out;
    }
    const elements = root.querySelectorAll("*");
    for (const el of elements) {
      if (el === hostEl) continue;
      if (el.tagName === "INPUT") {
        out.push(el);
      }
      if (el.shadowRoot) {
        collectInputs(el.shadowRoot, out);
      }
    }
    return out;
  }

  /**
   * Strict honeypot-safe visibility & editability check.
   */
  function isVisibleEditableInput(el) {
    if (!el || el.tagName !== "INPUT" || !el.isConnected) {
      return false;
    }
    if (el.disabled || el.readOnly) {
      return false;
    }

    const inputType = (el.getAttribute("type") || el.type || "text").toLowerCase();
    if (NON_LOGIN_INPUT_TYPES.has(inputType)) {
      return false;
    }

    if (el.getAttribute("aria-hidden") === "true") {
      return false;
    }
    if (typeof el.closest === "function" && el.closest('[aria-hidden="true"], [hidden], [inert]')) {
      return false;
    }

    const style = window.getComputedStyle(el);
    if (!style) {
      return false;
    }
    if (
      style.display === "none" ||
      style.visibility === "hidden" ||
      style.visibility === "collapse" ||
      Number(style.opacity) === 0
    ) {
      return false;
    }
    if (typeof style.clip === "string" && CLIP_ZERO_RE.test(style.clip)) {
      return false;
    }
    if (typeof style.clipPath === "string" && CLIP_INSET_HIDDEN_RE.test(style.clipPath)) {
      return false;
    }

    const rects = el.getClientRects();
    if (!rects || rects.length === 0) {
      return false;
    }

    const rect = el.getBoundingClientRect();
    if (rect.width < 16 || rect.height < 12) {
      return false;
    }
    if (
      (typeof rect.right === "number" && rect.right <= 0) ||
      (typeof rect.bottom === "number" && rect.bottom <= 0)
    ) {
      return false;
    }

    return true;
  }

  function getFieldMeta(el) {
    return [
      el.name || "",
      el.id || "",
      el.placeholder || "",
      el.getAttribute("aria-label") || "",
      el.getAttribute("autocomplete") || "",
      getAssociatedLabelText(el),
    ].join(" ");
  }

  function scoreUsernameCandidate(el) {
    const inputType = (el.getAttribute("type") || el.type || "text").toLowerCase();
    if (!USERNAME_INPUT_TYPES.has(inputType)) {
      return -1;
    }
    if (typeof el.closest === "function" && el.closest('[role="search"]')) {
      return -1;
    }

    const meta = getFieldMeta(el);
    if (NEGATIVE_FIELD_HINT_RE.test(meta)) {
      return -1;
    }

    let score = 1;
    const auto = (el.getAttribute("autocomplete") || "").toLowerCase();
    if (auto.includes("username") || auto.includes("email")) {
      score += 5;
    }
    if (inputType === "email") {
      score += 4;
    }
    if (USERNAME_HINT_RE.test(meta)) {
      score += 3;
    }
    return score;
  }

  function isTwoStepLoginInput(el) {
    const inputType = (el.getAttribute("type") || el.type || "text").toLowerCase();
    if (!USERNAME_INPUT_TYPES.has(inputType)) {
      return false;
    }
    if (typeof el.closest === "function" && el.closest('[role="search"]')) {
      return false;
    }

    const meta = getFieldMeta(el);
    if (NEGATIVE_FIELD_HINT_RE.test(meta)) {
      return false;
    }

    const auto = (el.getAttribute("autocomplete") || "").toLowerCase();
    if (auto.includes("username") || auto.includes("email")) {
      return true;
    }

    if (STRONG_TWO_STEP_HINT_RE.test(meta)) {
      return true;
    }

    if (inputType === "email") {
      const form = el.form;
      const formHint = form
        ? `${form.id || ""} ${form.name || ""} ${form.className || ""} ${form.getAttribute?.("action") || ""}`
        : "";
      if (NEGATIVE_FIELD_HINT_RE.test(formHint)) {
        return false;
      }
      return true;
    }

    return false;
  }

  function scanLoginFields() {
    scanScheduled = false;
    if (isDormant || isSelfVaultPage()) {
      teardownUI();
      return;
    }

    const visibleInputs = collectInputs(document).filter(isVisibleEditableInput);
    const nextMap = new Map();

    const passwordInputs = visibleInputs.filter(
      (el) => (el.getAttribute("type") || el.type || "").toLowerCase() === "password"
    );

    if (passwordInputs.length > 0) {
      for (const pwEl of passwordInputs) {
        const pwIndex = visibleInputs.indexOf(pwEl);
        const preceding = visibleInputs
          .slice(0, pwIndex)
          .filter((el) => scoreUsernameCandidate(el) > 0);
        const sameFormPreceding = pwEl.form
          ? preceding.filter((el) => el.form === pwEl.form)
          : [];
        const pool = sameFormPreceding.length > 0 ? sameFormPreceding : preceding;

        let pairedUsername = null;
        if (pool.length > 0) {
          let bestEl = pool[pool.length - 1];
          let bestScore = -1;
          for (let i = 0; i < pool.length; i++) {
            const candidate = pool[i];
            const proximityBonus = i === pool.length - 1 ? 2 : 0;
            const total = scoreUsernameCandidate(candidate) + proximityBonus;
            if (total >= bestScore) {
              bestScore = total;
              bestEl = candidate;
            }
          }
          pairedUsername = bestEl;
        }

        const pair = { usernameField: pairedUsername, passwordField: pwEl };
        nextMap.set(pwEl, pair);
        if (pairedUsername && !nextMap.has(pairedUsername)) {
          nextMap.set(pairedUsername, pair);
        }
      }
    } else {
      // Two-step email / username / customer-ID-first login forms (no password field yet)
      for (const el of visibleInputs) {
        if (isTwoStepLoginInput(el)) {
          nextMap.set(el, { usernameField: el, passwordField: null });
        }
      }
    }

    detectedLoginFields = nextMap;

    if (activeInput && (!detectedLoginFields.has(activeInput) || !isVisibleEditableInput(activeInput))) {
      activeInput = null;
      hideBadgeAndDropdown();
    } else if (activeInput) {
      schedulePositionUpdate();
    }
  }

  function scheduleScan() {
    if (isDormant || scanScheduled) return;
    scanScheduled = true;
    requestAnimationFrame(scanLoginFields);
  }

  function ensureShadowUI() {
    if (hostEl && shadowRoot) {
      if (!hostEl.isConnected) {
        const mount = document.documentElement || document.body;
        if (mount) mount.appendChild(hostEl);
      }
      return true;
    }

    const mount = document.documentElement || document.body;
    if (!mount) return false;

    hostEl = document.createElement("div");
    hostEl.setAttribute("data-enotesmgr-companion-host", "1");
    hostEl.style.all = "initial";
    hostEl.style.position = "fixed";
    hostEl.style.top = "0";
    hostEl.style.left = "0";
    hostEl.style.width = "0";
    hostEl.style.height = "0";
    hostEl.style.zIndex = "2147483647";
    hostEl.style.pointerEvents = "none";

    // Strictly closed Shadow DOM so host pages cannot inspect or tamper with suggestions.
    shadowRoot = hostEl.attachShadow({ mode: "closed" });

    const style = document.createElement("style");
    style.textContent = `
      :host {
        all: initial;
      }
      * {
        box-sizing: border-box;
        font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      }
      .enm-badge {
        position: fixed;
        display: none;
        align-items: center;
        justify-content: center;
        width: 24px;
        height: 24px;
        padding: 0;
        border: 1px solid rgba(124, 58, 237, 0.35);
        border-radius: 6px;
        background: linear-gradient(135deg, #4f46e5, #7c3aed);
        color: #ffffff;
        font-size: 13px;
        line-height: 1;
        cursor: pointer;
        pointer-events: auto;
        box-shadow: 0 2px 8px rgba(30, 27, 75, 0.28);
        transition: transform 100ms ease, box-shadow 120ms ease;
      }
      .enm-badge.visible {
        display: inline-flex;
      }
      .enm-badge:hover {
        transform: scale(1.06);
        box-shadow: 0 3px 12px rgba(79, 70, 229, 0.42);
      }
      .enm-badge:focus-visible {
        outline: 2px solid #a78bfa;
        outline-offset: 1px;
      }
      .enm-badge.is-danger {
        background: linear-gradient(135deg, #dc2626, #991b1b);
        border-color: rgba(254, 202, 202, 0.7);
      }
      .enm-badge.is-caution {
        background: linear-gradient(135deg, #d97706, #b45309);
        border-color: rgba(253, 230, 138, 0.7);
      }
      .enm-phishing-banner {
        padding: 8px 9px;
        border-radius: 8px;
        font-size: 12px;
        line-height: 1.35;
        font-weight: 600;
        display: flex;
        flex-direction: column;
        gap: 3px;
      }
      .enm-phishing-banner.is-danger {
        background: #fee2e2;
        color: #991b1b;
        border: 1px solid #fca5a5;
      }
      .enm-phishing-banner.is-caution {
        background: #fef3c7;
        color: #92400e;
        border: 1px solid #fcd34d;
      }
      .enm-phishing-title {
        font-size: 11.5px;
        font-weight: 800;
        letter-spacing: 0.02em;
      }
      .enm-action-btn {
        width: 100%;
        text-align: left;
        border: 1px solid #d8cff0;
        border-radius: 8px;
        background: #f5f3ff;
        color: #4c1d95;
        padding: 8px 10px;
        font-size: 12.5px;
        font-weight: 700;
        cursor: pointer;
        display: flex;
        flex-direction: column;
        gap: 2px;
      }
      .enm-action-btn:hover {
        background: #ede9fe;
        border-color: #a78bfa;
      }
      .enm-action-sub {
        font-size: 11px;
        font-weight: 500;
        color: #6b667a;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .enm-save-banner {
        position: fixed;
        top: 16px;
        right: 16px;
        width: 320px;
        max-width: calc(100vw - 24px);
        display: none;
        flex-direction: column;
        gap: 8px;
        padding: 12px 14px;
        border-radius: 12px;
        background: #ffffff;
        color: #1c1b1f;
        border: 1px solid #c4b5fd;
        box-shadow: 0 12px 32px rgba(24, 20, 48, 0.28);
        pointer-events: auto;
        font-size: 13px;
        line-height: 1.35;
      }
      .enm-save-banner.visible {
        display: flex;
      }
      .enm-save-title {
        font-weight: 800;
        color: #4c1d95;
        font-size: 13px;
      }
      .enm-save-detail {
        font-size: 12px;
        color: #5f5b6b;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .enm-save-actions {
        display: flex;
        align-items: center;
        justify-content: flex-end;
        gap: 8px;
      }
      .enm-save-confirm {
        border: none;
        border-radius: 8px;
        padding: 7px 12px;
        background: linear-gradient(135deg, #4f46e5, #7c3aed);
        color: #ffffff;
        font-size: 12px;
        font-weight: 700;
        cursor: pointer;
      }
      .enm-save-dismiss {
        border: 1px solid #d9d4e6;
        border-radius: 8px;
        padding: 7px 10px;
        background: transparent;
        color: #5f5b6b;
        font-size: 12px;
        font-weight: 600;
        cursor: pointer;
      }
      .enm-dropdown {
        position: fixed;
        display: none;
        flex-direction: column;
        width: 312px;
        max-width: calc(100vw - 16px);
        max-height: 320px;
        overflow-y: auto;
        background: #ffffff;
        color: #1c1b1f;
        border: 1px solid #d9d4e6;
        border-radius: 12px;
        box-shadow: 0 12px 32px rgba(24, 20, 48, 0.24);
        pointer-events: auto;
        padding: 6px;
        gap: 4px;
        font-size: 13px;
        line-height: 1.35;
      }
      .enm-dropdown.open {
        display: flex;
      }
      .enm-header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding: 4px 8px 6px;
        border-bottom: 1px solid #ece8f3;
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 0.03em;
        color: #5b21b6;
      }
      .enm-host-tag {
        color: #6b667a;
        font-weight: 500;
        max-width: 170px;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .enm-status {
        padding: 10px 8px;
        font-size: 12.5px;
        color: #5f5b6b;
      }
      .enm-warn-header {
        margin-top: 4px;
        padding: 5px 8px;
        border-radius: 7px;
        background: #fef3c7;
        color: #92400e;
        font-size: 11px;
        font-weight: 700;
      }
      .enm-option {
        width: 100%;
        text-align: left;
        border: 1px solid transparent;
        border-radius: 8px;
        background: transparent;
        color: inherit;
        padding: 8px 9px;
        cursor: pointer;
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
      }
      .enm-option:hover,
      .enm-option.active {
        background: #ede9fe;
        border-color: #c4b5fd;
      }
      .enm-option.title-match:hover,
      .enm-option.title-match.active {
        background: #fef3c7;
        border-color: #fcd34d;
      }
      .enm-option-main {
        min-width: 0;
        display: flex;
        flex-direction: column;
        gap: 1px;
      }
      .enm-option-title {
        font-size: 13px;
        font-weight: 700;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .enm-option-user {
        font-size: 12px;
        color: #5f5b6b;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .enm-option-badges {
        display: flex;
        align-items: center;
        gap: 4px;
        flex-shrink: 0;
      }
      .enm-pill-2fa {
        font-size: 10px;
        font-weight: 700;
        padding: 2px 6px;
        border-radius: 999px;
        background: #dcfce7;
        color: #166534;
      }
      .enm-cta {
        width: 100%;
        border: none;
        border-radius: 8px;
        padding: 9px 12px;
        background: linear-gradient(135deg, #4f46e5, #7c3aed);
        color: #ffffff;
        font-size: 12.5px;
        font-weight: 600;
        cursor: pointer;
        text-align: center;
      }
      .enm-cta:hover {
        opacity: 0.94;
      }
      .enm-footer {
        margin-top: 2px;
        padding-top: 6px;
        border-top: 1px solid #ece8f3;
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
      }
      .enm-link {
        border: none;
        background: none;
        padding: 4px 6px;
        border-radius: 6px;
        font-size: 11.5px;
        font-weight: 600;
        color: #5b21b6;
        cursor: pointer;
      }
      .enm-link:hover {
        background: #f3f0fa;
      }
      .enm-link-muted {
        color: #6b667a;
      }
      .enm-toast {
        position: fixed;
        bottom: 20px;
        right: 20px;
        display: none;
        align-items: center;
        gap: 8px;
        padding: 10px 14px;
        border-radius: 12px;
        background: linear-gradient(135deg, #4f46e5, #7c3aed);
        color: #ffffff;
        font-size: 13px;
        font-weight: 600;
        box-shadow: 0 10px 28px rgba(30, 27, 75, 0.34);
        border: 1px solid rgba(255, 255, 255, 0.22);
        pointer-events: none;
        opacity: 0;
        transform: translateY(8px);
        transition: opacity 150ms ease, transform 150ms ease;
      }
      .enm-toast.warn {
        background: linear-gradient(135deg, #475569, #334155);
      }
      .enm-toast.visible {
        display: inline-flex;
        opacity: 1;
        transform: translateY(0);
      }
      .enm-toast-mark {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        width: 20px;
        height: 20px;
        border-radius: 6px;
        background: rgba(255, 255, 255, 0.2);
        font-size: 11px;
        font-weight: 700;
      }
      @media (prefers-color-scheme: dark) {
        .enm-dropdown {
          background: #1e1b26;
          color: #ece8f3;
          border-color: #3a3450;
          box-shadow: 0 14px 36px rgba(0, 0, 0, 0.52);
        }
        .enm-header,
        .enm-footer {
          border-color: #312c42;
        }
        .enm-header {
          color: #c4b5fd;
        }
        .enm-host-tag,
        .enm-status,
        .enm-option-user,
        .enm-link-muted {
          color: #a9a2bd;
        }
        .enm-warn-header {
          background: #78350f;
          color: #fde68a;
        }
        .enm-option:hover,
        .enm-option.active {
          background: #352c52;
          border-color: #6d28d9;
        }
        .enm-option.title-match:hover,
        .enm-option.title-match.active {
          background: #5c2b0e;
          border-color: #b45309;
        }
        .enm-pill-2fa {
          background: #14532d;
          color: #bbf7d0;
        }
        .enm-link {
          color: #c4b5fd;
        }
        .enm-link:hover {
          background: #2b2638;
        }
        .enm-phishing-banner.is-danger {
          background: #7f1d1d;
          color: #fecaca;
          border-color: #b91c1c;
        }
        .enm-phishing-banner.is-caution {
          background: #78350f;
          color: #fde68a;
          border-color: #b45309;
        }
        .enm-action-btn {
          background: #2b2342;
          color: #e9d5ff;
          border-color: #5b21b6;
        }
        .enm-action-btn:hover {
          background: #3b2d5c;
        }
        .enm-action-sub {
          color: #b9b2cc;
        }
        .enm-save-banner {
          background: #1e1b26;
          color: #ece8f3;
          border-color: #5b21b6;
        }
        .enm-save-title {
          color: #c4b5fd;
        }
        .enm-save-detail,
        .enm-save-dismiss {
          color: #a9a2bd;
          border-color: #3a3450;
        }
      }
    `;

    badgeBtn = document.createElement("button");
    badgeBtn.type = "button";
    badgeBtn.className = "enm-badge";
    badgeBtn.textContent = "\uD83D\uDD12";
    badgeBtn.title = "eNotesMgr Companion: choose a saved login";
    badgeBtn.setAttribute("aria-label", "eNotesMgr Companion login suggestions");
    badgeBtn.addEventListener("mousedown", (e) => {
      e.preventDefault();
    });
    badgeBtn.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      if (!activeInput) return;
      if (dropdownOpen) {
        closeDropdown();
      } else {
        openDropdownAndQuery();
      }
    });

    dropdownEl = document.createElement("div");
    dropdownEl.className = "enm-dropdown";
    dropdownEl.setAttribute("role", "listbox");
    dropdownEl.setAttribute("aria-label", "eNotesMgr matching logins");
    dropdownEl.addEventListener("mousedown", (e) => {
      e.preventDefault();
    });

    toastEl = document.createElement("div");
    toastEl.className = "enm-toast";
    toastEl.setAttribute("role", "status");
    toastEl.setAttribute("aria-live", "polite");

    saveBannerEl = document.createElement("div");
    saveBannerEl.className = "enm-save-banner";
    saveBannerEl.setAttribute("role", "dialog");
    saveBannerEl.setAttribute("aria-label", "Save login to eNotesMgr");

    shadowRoot.appendChild(style);
    shadowRoot.appendChild(badgeBtn);
    shadowRoot.appendChild(dropdownEl);
    shadowRoot.appendChild(saveBannerEl);
    shadowRoot.appendChild(toastEl);
    mount.appendChild(hostEl);
    return true;
  }

  function dismissSaveBanner() {
    if (pendingSavePrompt && typeof pendingSavePrompt === "object") {
      pendingSavePrompt.username = "";
      pendingSavePrompt.password = "";
    }
    pendingSavePrompt = null;
    if (saveBannerEl) {
      saveBannerEl.classList.remove("visible");
      clearChildren(saveBannerEl);
    }
  }

  function applyBadgeRiskStyle(risk) {
    if (!badgeBtn) return;
    badgeBtn.classList.remove("is-danger", "is-caution");
    if (risk?.level === "danger") {
      badgeBtn.classList.add("is-danger");
      badgeBtn.textContent = "\u26A0";
      badgeBtn.title = `eNotesMgr Phishing Guard: ${risk.reason || "Suspicious domain"}`;
    } else if (risk?.level === "caution") {
      badgeBtn.classList.add("is-caution");
      badgeBtn.textContent = "\u26A0";
      badgeBtn.title = `eNotesMgr Domain Warning: ${risk.reason || "Verify domain"}`;
    } else {
      badgeBtn.textContent = "\uD83D\uDD12";
      badgeBtn.title = "eNotesMgr Companion: choose a saved login";
    }
  }

  function buildPhishingBannerNode(risk) {
    if (!risk || (risk.level !== "danger" && risk.level !== "caution")) {
      return null;
    }
    const box = document.createElement("div");
    box.className =
      risk.level === "danger"
        ? "enm-phishing-banner is-danger"
        : "enm-phishing-banner is-caution";
    box.setAttribute("role", "alert");
    box.dataset.riskLevel = risk.level;
    box.dataset.riskCode = risk.code || "";

    const title = document.createElement("div");
    title.className = "enm-phishing-title";
    title.textContent =
      risk.level === "danger"
        ? "\u26D4 Possible Lookalike / Phishing Domain"
        : "\u26A0 Verify Domain Before Filling";

    const desc = document.createElement("div");
    desc.textContent = risk.reason || "This domain does not match your saved site.";

    box.appendChild(title);
    box.appendChild(desc);
    return box;
  }

  async function runInlineGeneratePassword(targetField) {
    const field = targetField && isVisibleEditableInput(targetField) ? targetField : activeInput;
    if (!field || !isVisibleEditableInput(field)) {
      showToast("Focus a password field first (eNotesMgr)", "warn");
      return;
    }
    let res = null;
    try {
      res = await chrome.runtime.sendMessage({ type: "GENERATE_PASSWORD", length: 20 });
      if (!res || !res.ok || !res.password) {
        showToast("Unlock eNotesMgr to generate a strong password", "warn");
        return;
      }
      const generated = res.password;
      const targets = findNewAndConfirmPasswordInputs(field);
      await new Promise((resolve) => {
        requestAnimationFrame(() => {
          for (const inp of targets) {
            if (isVisibleEditableInput(inp)) {
              setNativeInputValue(inp, generated);
            }
          }
          resolve();
        });
      });
      closeDropdown();
      showToast(
        targets.length > 1
          ? "Generated strong password in new & confirm fields (eNotesMgr)"
          : "Generated strong password via eNotesMgr",
        "success"
      );
    } catch {
      showToast("Could not generate password (eNotesMgr)", "warn");
    } finally {
      if (res && typeof res === "object") {
        res.password = "";
      }
    }
  }

  async function runInlineInsertAlias(targetField) {
    const field = targetField && isVisibleEditableInput(targetField) ? targetField : activeInput;
    if (!field || !isVisibleEditableInput(field)) {
      showToast("Focus an email field first (eNotesMgr)", "warn");
      return;
    }
    let baseEmail = cachedAliasBaseEmail;
    if (!baseEmail) {
      try {
        const ctx = await chrome.runtime.sendMessage({
          type: "GET_EXTENSION_CONTEXT",
          hostname: window.location.hostname,
        });
        if (ctx?.ok && ctx.unlocked && typeof ctx.aliasBaseEmail === "string") {
          baseEmail = ctx.aliasBaseEmail;
          cachedAliasBaseEmail = baseEmail;
        }
      } catch {
        // ignore
      }
    }
    const alias = buildPlusAliasLocal(baseEmail, window.location.hostname);
    if (!alias) {
      showToast("Unlock eNotesMgr (or set base email in Settings) for +alias", "warn");
      return;
    }
    await new Promise((resolve) => {
      requestAnimationFrame(() => {
        setNativeInputValue(field, alias);
        resolve();
      });
    });
    closeDropdown();
    showToast(`Inserted ${alias} via eNotesMgr`, "success");
  }

  function appendQuickHelperButtons(containerEl) {
    if (!containerEl || !activeInput) return;

    if (isNewPasswordField(activeInput)) {
      const genBtn = document.createElement("button");
      genBtn.type = "button";
      genBtn.className = "enm-action-btn";
      genBtn.dataset.action = "gen-pass";
      const mainLine = document.createElement("span");
      mainLine.textContent = "\uD83D\uDD11 Generate Strong Password";
      const subLine = document.createElement("span");
      subLine.className = "enm-action-sub";
      subLine.textContent = "Fills new & confirm password fields";
      genBtn.appendChild(mainLine);
      genBtn.appendChild(subLine);
      genBtn.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopPropagation();
        void runInlineGeneratePassword(activeInput);
      });
      containerEl.appendChild(genBtn);
    }

    if (isEmailInputField(activeInput) && cachedAliasBaseEmail) {
      const previewAlias = buildPlusAliasLocal(cachedAliasBaseEmail, window.location.hostname);
      if (previewAlias) {
        const aliasBtn = document.createElement("button");
        aliasBtn.type = "button";
        aliasBtn.className = "enm-action-btn";
        aliasBtn.dataset.action = "insert-alias";
        const mainLine = document.createElement("span");
        mainLine.textContent = "\uD83D\uDCE7 Insert +alias Email";
        const subLine = document.createElement("span");
        subLine.className = "enm-action-sub";
        subLine.textContent = previewAlias;
        aliasBtn.appendChild(mainLine);
        aliasBtn.appendChild(subLine);
        aliasBtn.addEventListener("click", (e) => {
          e.preventDefault();
          e.stopPropagation();
          void runInlineInsertAlias(activeInput);
        });
        containerEl.appendChild(aliasBtn);
      }
    }
  }

  function clearChildren(node) {
    if (!node) return;
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function showToast(message, tone = "success") {
    if (!ensureShadowUI()) return;
    if (toastTimer !== null) {
      clearTimeout(toastTimer);
      toastTimer = null;
    }
    clearChildren(toastEl);
    toastEl.className = tone === "warn" ? "enm-toast warn" : "enm-toast";

    const mark = document.createElement("span");
    mark.className = "enm-toast-mark";
    mark.textContent = "eM";

    const text = document.createElement("span");
    text.textContent = message;

    toastEl.appendChild(mark);
    toastEl.appendChild(text);

    requestAnimationFrame(() => {
      if (toastEl) toastEl.classList.add("visible");
    });

    toastTimer = setTimeout(() => {
      toastTimer = null;
      if (toastEl) {
        toastEl.classList.remove("visible");
      }
    }, 2500);
  }

  function updatePositions() {
    positionScheduled = false;
    if (!activeInput || !badgeBtn || !dropdownEl) {
      return;
    }
    if (!isVisibleEditableInput(activeInput)) {
      hideBadgeAndDropdown();
      return;
    }

    const rect = activeInput.getBoundingClientRect();
    const vw = window.innerWidth || document.documentElement.clientWidth || 1024;
    const vh = window.innerHeight || document.documentElement.clientHeight || 768;

    if (rect.bottom <= 0 || rect.top >= vh || rect.right <= 0 || rect.left >= vw) {
      badgeBtn.classList.remove("visible");
      dropdownEl.classList.remove("open");
      return;
    }

    const badgeSize = 24;
    const badgeTop = Math.max(4, Math.min(vh - badgeSize - 4, rect.top + (rect.height - badgeSize) / 2));
    const badgeLeft = Math.max(4, Math.min(vw - badgeSize - 4, rect.right - badgeSize - 6));

    badgeBtn.style.top = `${Math.round(badgeTop)}px`;
    badgeBtn.style.left = `${Math.round(badgeLeft)}px`;
    badgeBtn.classList.add("visible");

    if (dropdownOpen) {
      const ddWidth = Math.min(312, vw - 16);
      const ddLeft = Math.max(8, Math.min(vw - ddWidth - 8, rect.left));
      const measuredHeight = dropdownEl.offsetHeight || 180;
      const spaceBelow = vh - rect.bottom - 8;
      const spaceAbove = rect.top - 8;

      let ddTop = rect.bottom + 4;
      if (spaceBelow < measuredHeight && spaceAbove > spaceBelow) {
        ddTop = Math.max(8, rect.top - measuredHeight - 4);
      }

      dropdownEl.style.left = `${Math.round(ddLeft)}px`;
      dropdownEl.style.top = `${Math.round(ddTop)}px`;
    }
  }

  function schedulePositionUpdate() {
    if (positionScheduled) return;
    positionScheduled = true;
    requestAnimationFrame(updatePositions);
  }

  function closeDropdown() {
    dropdownOpen = false;
    selectableItems = [];
    activeOptionIndex = -1;
    if (dropdownEl) {
      dropdownEl.classList.remove("open");
      clearChildren(dropdownEl);
    }
  }

  function hideBadgeAndDropdown() {
    closeDropdown();
    if (badgeBtn) {
      badgeBtn.classList.remove("visible");
    }
  }

  function teardownUI() {
    activeInput = null;
    lastContextInput = null;
    currentVaultTabId = null;
    cachedAliasBaseEmail = "";
    cachedPhishingRisk = { level: "safe", code: "safe", reason: "", matchedNoteName: "" };
    lastAutofilledFingerprint = null;
    dismissSaveBanner();
    detectedLoginFields.clear();
    hideBadgeAndDropdown();
    if (hostEl && hostEl.isConnected) {
      hostEl.remove();
    }
    hostEl = null;
    shadowRoot = null;
    badgeBtn = null;
    dropdownEl = null;
    saveBannerEl = null;
    toastEl = null;
  }

  function setNativeInputValue(input, value) {
    const proto = Object.getPrototypeOf(input);
    const protoDescriptor = proto ? Object.getOwnPropertyDescriptor(proto, "value") : null;
    const htmlDescriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
    const setter = protoDescriptor?.set || htmlDescriptor?.set;

    input.focus({ preventScroll: true });
    if (setter) {
      setter.call(input, value);
    } else {
      input.value = value;
    }
    input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    input.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
  }

  function cancelTotpAutoClear() {
    if (totpClearTimer !== null) {
      clearTimeout(totpClearTimer);
      totpClearTimer = null;
    }
    pendingTotpClearCode = "";
  }

  async function copyTotpWithAutoClear(totpCode) {
    if (!totpCode) return false;
    let copied = false;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(totpCode);
        copied = true;
      }
    } catch {
      copied = false;
    }

    if (copied) {
      cancelTotpAutoClear();
      pendingTotpClearCode = totpCode;
      totpClearTimer = setTimeout(() => {
        totpClearTimer = null;
        const expected = pendingTotpClearCode;
        pendingTotpClearCode = "";
        (async () => {
          try {
            if (
              expected &&
              navigator.clipboard &&
              typeof navigator.clipboard.readText === "function" &&
              typeof navigator.clipboard.writeText === "function"
            ) {
              const current = await navigator.clipboard.readText();
              if (current === expected) {
                await navigator.clipboard.writeText("");
              }
            }
          } catch {
            // Clipboard read permission may be unavailable; never overwrite unrelated data.
          }
        })();
      }, TOTP_CLEAR_MS);
    }

    return copied;
  }

  function buildHeader() {
    const header = document.createElement("div");
    header.className = "enm-header";

    const title = document.createElement("span");
    title.textContent = "eNotesMgr";

    const hostTag = document.createElement("span");
    hostTag.className = "enm-host-tag";
    hostTag.textContent = window.location.hostname;

    header.appendChild(title);
    header.appendChild(hostTag);
    return header;
  }

  function buildFooter(showOpenVault = true) {
    const footer = document.createElement("div");
    footer.className = "enm-footer";

    if (showOpenVault) {
      const openBtn = document.createElement("button");
      openBtn.type = "button";
      openBtn.className = "enm-link";
      openBtn.textContent = "Open eNotesMgr";
      openBtn.addEventListener("click", async () => {
        closeDropdown();
        try {
          await chrome.runtime.sendMessage({ type: "OPEN_OR_FOCUS_VAULT" });
        } catch {
          // Ignore extension context errors.
        }
      });
      footer.appendChild(openBtn);
    }

    const pauseBtn = document.createElement("button");
    pauseBtn.type = "button";
    pauseBtn.className = "enm-link enm-link-muted";
    pauseBtn.textContent = "Pause on this site";
    pauseBtn.addEventListener("click", async () => {
      try {
        await chrome.runtime.sendMessage({
          type: "TOGGLE_MUTE_DOMAIN",
          hostname: window.location.hostname,
          muted: true,
        });
      } catch {
        // Ignore extension context errors.
      }
      isDormant = true;
      stopObserving();
      teardownUI();
    });
    footer.appendChild(pauseBtn);

    return footer;
  }

  function updateActiveOptionHighlight() {
    if (!dropdownEl) return;
    const optionButtons = dropdownEl.querySelectorAll(".enm-option");
    optionButtons.forEach((btn, idx) => {
      if (idx === activeOptionIndex) {
        btn.classList.add("active");
        btn.setAttribute("aria-selected", "true");
        if (typeof btn.scrollIntoView === "function") {
          btn.scrollIntoView({ block: "nearest" });
        }
      } else {
        btn.classList.remove("active");
        btn.setAttribute("aria-selected", "false");
      }
    });
  }

  function renderLoadingState() {
    if (!dropdownEl) return;
    clearChildren(dropdownEl);
    selectableItems = [];
    activeOptionIndex = -1;

    dropdownEl.appendChild(buildHeader());
    const status = document.createElement("div");
    status.className = "enm-status";
    status.textContent = "Checking eNotesMgr\u2026";
    dropdownEl.appendChild(status);
    dropdownEl.classList.add("open");
    schedulePositionUpdate();
  }

  function renderLockedState(reason) {
    if (!dropdownEl) return;
    clearChildren(dropdownEl);
    selectableItems = [];
    activeOptionIndex = -1;

    dropdownEl.appendChild(buildHeader());
    if (cachedPhishingRisk?.level === "danger") {
      const phishingNode = buildPhishingBannerNode(cachedPhishingRisk);
      if (phishingNode) dropdownEl.appendChild(phishingNode);
    }

    const status = document.createElement("div");
    status.className = "enm-status";
    if (reason === "bridge_disabled") {
      status.textContent = "Browser autofill bridge is paused in eNotesMgr Settings.";
    } else if (reason === "vault_closed") {
      status.textContent = "Open your eNotesMgr tab to view saved logins for this site.";
    } else {
      status.textContent = "Your eNotesMgr vault is locked.";
    }
    dropdownEl.appendChild(status);

    const ctaBtn = document.createElement("button");
    ctaBtn.type = "button";
    ctaBtn.className = "enm-cta";
    ctaBtn.textContent = "Unlock eNotesMgr to see logins";
    ctaBtn.addEventListener("click", async () => {
      closeDropdown();
      try {
        await chrome.runtime.sendMessage({ type: "OPEN_OR_FOCUS_VAULT" });
      } catch {
        // Ignore extension context errors.
      }
    });
    dropdownEl.appendChild(ctaBtn);
    dropdownEl.appendChild(buildFooter(false));

    dropdownEl.classList.add("open");
    schedulePositionUpdate();
  }

  function renderNoMatchesState() {
    if (!dropdownEl) return;
    clearChildren(dropdownEl);
    selectableItems = [];
    activeOptionIndex = -1;

    dropdownEl.appendChild(buildHeader());
    const phishingNode = buildPhishingBannerNode(cachedPhishingRisk);
    if (phishingNode) dropdownEl.appendChild(phishingNode);
    appendQuickHelperButtons(dropdownEl);

    const status = document.createElement("div");
    status.className = "enm-status";
    status.textContent = `No matching logins for ${window.location.hostname}`;
    dropdownEl.appendChild(status);

    const searchBtn = document.createElement("button");
    searchBtn.type = "button";
    searchBtn.className = "enm-cta";
    searchBtn.textContent = "Search in eNotesMgr";
    searchBtn.addEventListener("click", async () => {
      closeDropdown();
      try {
        await chrome.runtime.sendMessage({
          type: "FIND_LOGIN",
          domain: normalizeMuteDomain(window.location.hostname),
        });
      } catch {
        // Ignore extension context errors.
      }
    });
    dropdownEl.appendChild(searchBtn);
    dropdownEl.appendChild(buildFooter(false));

    dropdownEl.classList.add("open");
    schedulePositionUpdate();
  }

  function createOptionButton(item, optionIdx, isTitleMatch) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = isTitleMatch ? "enm-option title-match" : "enm-option";
    btn.setAttribute("role", "option");
    btn.setAttribute("aria-selected", "false");
    btn.dataset.index = String(optionIdx);

    const main = document.createElement("span");
    main.className = "enm-option-main";

    const title = document.createElement("span");
    title.className = "enm-option-title";
    const displayTitle = item.noteTitle || item.label || item.domain || "Saved login";
    title.textContent =
      item.label && item.label !== displayTitle ? `${displayTitle} \u00B7 ${item.label}` : displayTitle;

    const user = document.createElement("span");
    user.className = "enm-option-user";
    user.textContent = item.username || "(no username)";

    main.appendChild(title);
    main.appendChild(user);
    btn.appendChild(main);

    if (item.hasTotp) {
      const badges = document.createElement("span");
      badges.className = "enm-option-badges";
      const pill = document.createElement("span");
      pill.className = "enm-pill-2fa";
      pill.textContent = "2FA";
      badges.appendChild(pill);
      btn.appendChild(badges);
    }

    btn.addEventListener("mouseenter", () => {
      activeOptionIndex = optionIdx;
      updateActiveOptionHighlight();
    });
    btn.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      executeClickToFill(item);
    });

    return btn;
  }

  function renderMatchesState(matches) {
    if (!dropdownEl) return;
    clearChildren(dropdownEl);
    selectableItems = [];
    activeOptionIndex = -1;

    const domainMatches = matches.filter((m) => m.matchType === "domain");
    const titleMatches = matches.filter((m) => m.matchType !== "domain");

    if (domainMatches.length === 0 && titleMatches.length === 0) {
      renderNoMatchesState();
      return;
    }

    dropdownEl.appendChild(buildHeader());
    const phishingNode = buildPhishingBannerNode(cachedPhishingRisk);
    if (phishingNode) dropdownEl.appendChild(phishingNode);
    appendQuickHelperButtons(dropdownEl);

    for (const item of domainMatches) {
      const idx = selectableItems.length;
      selectableItems.push(item);
      dropdownEl.appendChild(createOptionButton(item, idx, false));
    }

    if (titleMatches.length > 0) {
      const warn = document.createElement("div");
      warn.className = "enm-warn-header";
      warn.textContent = "\u26A0 Verify domain (title match)";
      dropdownEl.appendChild(warn);

      for (const item of titleMatches) {
        const idx = selectableItems.length;
        selectableItems.push(item);
        dropdownEl.appendChild(createOptionButton(item, idx, true));
      }
    }

    dropdownEl.appendChild(buildFooter(true));
    dropdownEl.classList.add("open");
    schedulePositionUpdate();
  }

  async function fetchContextBestEffort() {
    let risk = assessPhishingRiskLocal(window.location.hostname, []);
    try {
      const ctxRes = await chrome.runtime.sendMessage({
        type: "GET_EXTENSION_CONTEXT",
        hostname: window.location.hostname,
      });
      if (ctxRes && ctxRes.ok && ctxRes.unlocked && !ctxRes.bridgeDisabled) {
        cachedAliasBaseEmail =
          typeof ctxRes.aliasBaseEmail === "string" ? ctxRes.aliasBaseEmail : "";
        if (ctxRes.phishingRisk && typeof ctxRes.phishingRisk.level === "string") {
          risk = ctxRes.phishingRisk;
        } else if (Array.isArray(ctxRes.savedDomainIndex)) {
          risk = assessPhishingRiskLocal(window.location.hostname, ctxRes.savedDomainIndex);
        }
      } else {
        cachedAliasBaseEmail = "";
        if (ctxRes?.phishingRisk && typeof ctxRes.phishingRisk.level === "string") {
          risk = ctxRes.phishingRisk;
        }
      }
    } catch {
      cachedAliasBaseEmail = "";
    }
    cachedPhishingRisk = risk;
    applyBadgeRiskStyle(risk);
    return risk;
  }

  async function openDropdownAndQuery() {
    if (isDormant || !activeInput || !ensureShadowUI()) return;
    dropdownOpen = true;
    const seq = ++querySeq;
    renderLoadingState();

    try {
      const [res] = await Promise.all([
        chrome.runtime.sendMessage({
          type: "QUERY_DOMAIN_MATCHES",
          hostname: window.location.hostname,
          topOrigin: window.location.origin,
        }),
        fetchContextBestEffort(),
      ]);

      if (seq !== querySeq || !dropdownOpen || isDormant) {
        return;
      }

      if (!res || !res.unlocked || res.bridgeDisabled) {
        currentVaultTabId = null;
        cachedAliasBaseEmail = "";
        renderLockedState(res?.bridgeDisabled ? "bridge_disabled" : res?.reason || "vault_locked");
        return;
      }

      currentVaultTabId = typeof res.vaultTabId === "number" ? res.vaultTabId : null;
      const matches = Array.isArray(res.matches) ? res.matches : [];
      if (matches.length === 0) {
        renderNoMatchesState();
      } else {
        renderMatchesState(matches);
      }
    } catch {
      if (seq === querySeq && dropdownOpen) {
        renderLockedState("vault_closed");
      }
    }
  }

  async function executeClickToFill(item) {
    if (fillInProgress || !item || !activeInput) return;
    fillInProgress = true;
    const targetInput = activeInput;
    const targetPair = detectedLoginFields.get(targetInput) || {
      usernameField:
        (targetInput.getAttribute("type") || targetInput.type || "").toLowerCase() === "password"
          ? null
          : targetInput,
      passwordField:
        (targetInput.getAttribute("type") || targetInput.type || "").toLowerCase() === "password"
          ? targetInput
          : null,
    };

    let username = "";
    let password = "";
    let totpCode = "";
    let res = null;

    try {
      res = await chrome.runtime.sendMessage({
        type: "FETCH_CREDENTIAL",
        matchId: item.matchId,
        hostname: window.location.hostname,
        allowTitleMatch: item.matchType === "title",
        vaultTabId: currentVaultTabId,
      });

      if (!res || !res.ok) {
        if (
          res?.reason === "vault_locked" ||
          res?.reason === "vault_closed" ||
          res?.reason === "bridge_disabled"
        ) {
          currentVaultTabId = null;
          renderLockedState(res.reason);
        } else {
          closeDropdown();
          showToast("Could not retrieve login from eNotesMgr", "warn");
        }
        return;
      }

      username = typeof res.username === "string" ? res.username : "";
      password = typeof res.password === "string" ? res.password : "";
      totpCode = typeof res.totpCode === "string" ? res.totpCode : "";

      const uField =
        targetPair.usernameField && isVisibleEditableInput(targetPair.usernameField)
          ? targetPair.usernameField
          : null;
      const pField =
        targetPair.passwordField && isVisibleEditableInput(targetPair.passwordField)
          ? targetPair.passwordField
          : null;

      let filledUsername = false;
      let filledPassword = false;

      await new Promise((resolve) => {
        requestAnimationFrame(() => {
          if (uField && username) {
            setNativeInputValue(uField, username);
            filledUsername = true;
          }
          if (pField && password) {
            setNativeInputValue(pField, password);
            filledPassword = true;
          }
          resolve();
        });
      });

      if (filledPassword || filledUsername) {
        lastAutofilledFingerprint = {
          host: window.location.hostname.toLowerCase(),
          username,
          password,
        };
      }

      const totpCopied = totpCode ? await copyTotpWithAutoClear(totpCode) : false;

      closeDropdown();

      if (filledUsername && filledPassword) {
        showToast(
          totpCopied
            ? "Filled login & copied 2FA code (clears in 30s)"
            : "Filled username & password via eNotesMgr",
          "success"
        );
      } else if (filledPassword) {
        showToast(
          totpCopied
            ? "Filled password & copied 2FA code (clears in 30s)"
            : "Filled password via eNotesMgr",
          "success"
        );
      } else if (filledUsername) {
        showToast(
          totpCopied
            ? "Filled username & copied 2FA code (clears in 30s)"
            : "Filled username via eNotesMgr",
          "success"
        );
      } else if (totpCopied) {
        showToast("Copied 2FA code via eNotesMgr (clears in 30s)", "success");
      } else {
        showToast("No visible matching field to fill (eNotesMgr)", "warn");
      }
    } catch {
      closeDropdown();
      showToast("Autofill interrupted (eNotesMgr)", "warn");
    } finally {
      // Immediately clear local secret references after fill.
      username = "";
      password = "";
      totpCode = "";
      if (res && typeof res === "object") {
        res.username = "";
        res.password = "";
        res.totpCode = "";
      }
      fillInProgress = false;
    }
  }

  function handleFocusIn(event) {
    if (isDormant) return;
    const path = typeof event.composedPath === "function" ? event.composedPath() : [];
    if (hostEl && path.includes(hostEl)) {
      return;
    }
    const composedFirst = path[0] || null;
    const target =
      composedFirst && composedFirst.tagName === "INPUT" ? composedFirst : event.target;

    if (!target || target === hostEl || target.tagName !== "INPUT") {
      if (activeInput) {
        activeInput = null;
        hideBadgeAndDropdown();
      }
      return;
    }

    if (!detectedLoginFields.has(target)) {
      scanLoginFields();
    }
    if (!detectedLoginFields.has(target) || !isVisibleEditableInput(target)) {
      if (activeInput && activeInput !== target) {
        activeInput = null;
        hideBadgeAndDropdown();
      }
      return;
    }

    if (!ensureShadowUI()) return;
    activeInput = target;
    schedulePositionUpdate();
    openDropdownAndQuery();
  }

  function handlePointerDownOutside(event) {
    if (!activeInput) return;
    const path = typeof event.composedPath === "function" ? event.composedPath() : [];
    if (path.includes(hostEl) || path.includes(activeInput) || event.target === activeInput) {
      return;
    }
    closeDropdown();
  }

  function handleKeyDown(event) {
    if (!dropdownOpen) return;

    if (event.key === "Escape") {
      event.preventDefault();
      closeDropdown();
      return;
    }

    if (selectableItems.length === 0) {
      return;
    }

    if (event.key === "ArrowDown") {
      event.preventDefault();
      activeOptionIndex = (activeOptionIndex + 1) % selectableItems.length;
      updateActiveOptionHighlight();
      return;
    }

    if (event.key === "ArrowUp") {
      event.preventDefault();
      activeOptionIndex =
        activeOptionIndex <= 0 ? selectableItems.length - 1 : activeOptionIndex - 1;
      updateActiveOptionHighlight();
      return;
    }

    if (event.key === "Enter" && activeOptionIndex >= 0 && activeOptionIndex < selectableItems.length) {
      event.preventDefault();
      event.stopPropagation();
      const chosen = selectableItems[activeOptionIndex];
      executeClickToFill(chosen);
    }
  }

  function startObserving() {
    if (observer || isDormant) return;
    const root = document.documentElement || document.body;
    if (!root) return;

    observer = new MutationObserver((mutations) => {
      if (isDormant) return;
      for (const m of mutations) {
        if (m.target === hostEl) continue;
        scheduleScan();
        return;
      }
    });

    observer.observe(root, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["type", "style", "class", "hidden", "disabled", "readonly", "aria-hidden"],
    });
  }

  function stopObserving() {
    if (observer) {
      observer.disconnect();
      observer = null;
    }
    scanScheduled = false;
  }

  async function refreshConfigAndState() {
    try {
      const stored = await chrome.storage.local.get([
        VAULT_URL_STORAGE_KEY,
        MUTED_DOMAINS_STORAGE_KEY,
      ]);
      configuredVaultBaseUrl = normalizeVaultBaseUrl(stored?.[VAULT_URL_STORAGE_KEY]);
      const muted = isDomainInMutedList(stored?.[MUTED_DOMAINS_STORAGE_KEY]);

      if (muted || isSelfVaultPage()) {
        isDormant = true;
        stopObserving();
        teardownUI();
        return;
      }

      isDormant = false;
      startObserving();
      scheduleScan();
    } catch {
      if (isSelfVaultPage()) {
        isDormant = true;
        stopObserving();
        teardownUI();
      }
    }
  }

  function showSaveOrUpdateBanner({ mode, targetNoteId, targetNoteTitle, username, password, vaultTabId }) {
    if (isDormant || !ensureShadowUI() || !saveBannerEl) return;
    dismissSaveBanner();

    pendingSavePrompt = {
      mode: mode === "update" ? "update" : "save",
      targetNoteId: targetNoteId || "",
      targetNoteTitle: targetNoteTitle || "",
      username: username || "",
      password: password || "",
      vaultTabId: typeof vaultTabId === "number" ? vaultTabId : null,
      hostname: window.location.hostname,
      url: window.location.href,
      title: document.title || "",
    };

    const titleEl = document.createElement("div");
    titleEl.className = "enm-save-title";
    titleEl.textContent =
      pendingSavePrompt.mode === "update" && pendingSavePrompt.targetNoteTitle
        ? `Update Password in "${pendingSavePrompt.targetNoteTitle}"?`
        : "Save Login to eNotesMgr?";

    const detailEl = document.createElement("div");
    detailEl.className = "enm-save-detail";
    detailEl.textContent = pendingSavePrompt.username
      ? `${window.location.hostname} \u00B7 ${pendingSavePrompt.username}`
      : window.location.hostname;

    const actions = document.createElement("div");
    actions.className = "enm-save-actions";

    const dismissBtn = document.createElement("button");
    dismissBtn.type = "button";
    dismissBtn.className = "enm-save-dismiss";
    dismissBtn.textContent = "Not now";
    dismissBtn.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      dismissSaveBanner();
    });

    const confirmBtn = document.createElement("button");
    confirmBtn.type = "button";
    confirmBtn.className = "enm-save-confirm";
    confirmBtn.textContent =
      pendingSavePrompt.mode === "update" ? "Update Password" : "Save Login";
    confirmBtn.addEventListener("click", async (e) => {
      e.preventDefault();
      e.stopPropagation();
      const snap = pendingSavePrompt ? { ...pendingSavePrompt } : null;
      if (!snap || !snap.password) {
        dismissSaveBanner();
        return;
      }
      confirmBtn.disabled = true;
      confirmBtn.textContent = "Saving\u2026";
      try {
        const res = await chrome.runtime.sendMessage({
          type: "SAVE_OR_UPDATE_LOGIN",
          hostname: snap.hostname,
          url: snap.url,
          username: snap.username,
          password: snap.password,
          title: snap.title,
          mode: snap.mode,
          targetNoteId: snap.targetNoteId,
          vaultTabId: snap.vaultTabId,
        });
        dismissSaveBanner();
        if (res && res.ok) {
          const nameSuffix = res.noteName ? ` "${res.noteName}"` : "";
          showToast(
            res.mode === "update"
              ? `Updated password in${nameSuffix} (eNotesMgr)`
              : `Saved login${nameSuffix} to eNotesMgr`,
            "success"
          );
        } else {
          showToast(
            res?.reason === "vault_locked" || res?.reason === "vault_closed"
              ? "Unlock eNotesMgr to save this login"
              : "Could not save login to eNotesMgr",
            "warn"
          );
        }
      } catch {
        dismissSaveBanner();
        showToast("Could not save login to eNotesMgr", "warn");
      } finally {
        snap.username = "";
        snap.password = "";
      }
    });

    actions.appendChild(dismissBtn);
    actions.appendChild(confirmBtn);
    saveBannerEl.appendChild(titleEl);
    saveBannerEl.appendChild(detailEl);
    saveBannerEl.appendChild(actions);
    saveBannerEl.classList.add("visible");
  }

  function extractFormSubmittedCredentials(formEl) {
    const scope = formEl || document;
    const visibleInputs = collectInputs(scope).filter(isVisibleEditableInput);
    const pwInputs = visibleInputs.filter(
      (inp) => (inp.getAttribute("type") || inp.type || "").toLowerCase() === "password"
    );
    if (pwInputs.length === 0) return null;

    // Pick the active new password if changing password (prefer non-current non-empty password)
    let chosenPw = null;
    for (let i = pwInputs.length - 1; i >= 0; i--) {
      const inp = pwInputs[i];
      if (!inp.value) continue;
      const auto = (inp.getAttribute("autocomplete") || "").toLowerCase();
      const meta = getFieldMeta(inp);
      if (pwInputs.length >= 2 && (auto.includes("current-password") || CURRENT_PASSWORD_HINT_RE.test(meta))) {
        continue;
      }
      chosenPw = inp;
      break;
    }
    if (!chosenPw) {
      chosenPw = pwInputs.find((inp) => Boolean(inp.value)) || null;
    }
    if (!chosenPw || !chosenPw.value) return null;

    let username = "";
    const pair = detectedLoginFields.get(chosenPw);
    if (pair?.usernameField && isVisibleEditableInput(pair.usernameField) && pair.usernameField.value) {
      username = pair.usernameField.value.trim();
    } else {
      const uCandidate = visibleInputs.find(
        (inp) => inp !== chosenPw && scoreUsernameCandidate(inp) > 0 && inp.value.trim()
      );
      if (uCandidate) username = uCandidate.value.trim();
    }

    return { username, password: chosenPw.value };
  }

  async function maybeOfferSaveOrUpdatePrompt(formEl) {
    if (isDormant || isSelfVaultPage()) return;
    const now = Date.now();
    if (now - lastSubmitCaptureTs < 400) return;
    const creds = extractFormSubmittedCredentials(formEl);
    if (!creds || !creds.password) return;
    lastSubmitCaptureTs = now;

    // Skip prompting when submitting an unchanged credential that was just autofilled.
    if (
      lastAutofilledFingerprint &&
      lastAutofilledFingerprint.host === window.location.hostname.toLowerCase() &&
      lastAutofilledFingerprint.password === creds.password &&
      (!creds.username || lastAutofilledFingerprint.username === creds.username)
    ) {
      return;
    }

    try {
      const res = await chrome.runtime.sendMessage({
        type: "QUERY_DOMAIN_MATCHES",
        hostname: window.location.hostname,
        topOrigin: window.location.origin,
      });
      // Strictly active ONLY when eNotesMgr tab is open & unlocked!
      if (!res || !res.unlocked || res.bridgeDisabled) {
        return;
      }
      const matches = Array.isArray(res.matches) ? res.matches : [];
      const domainMatches = matches.filter((m) => m.matchType === "domain");

      let existingMatch = null;
      if (creds.username) {
        existingMatch =
          domainMatches.find(
            (m) => (m.username || "").trim().toLowerCase() === creds.username.toLowerCase()
          ) || null;
      } else if (domainMatches.length === 1) {
        existingMatch = domainMatches[0];
      }

      if (existingMatch) {
        showSaveOrUpdateBanner({
          mode: "update",
          targetNoteId: existingMatch.noteId || "",
          targetNoteTitle: existingMatch.noteTitle || window.location.hostname,
          username: creds.username || existingMatch.username || "",
          password: creds.password,
          vaultTabId: res.vaultTabId,
        });
      } else {
        showSaveOrUpdateBanner({
          mode: "save",
          targetNoteId: "",
          targetNoteTitle: "",
          username: creds.username,
          password: creds.password,
          vaultTabId: res.vaultTabId,
        });
      }
    } catch {
      // Never block or disturb host form submission on bridge errors.
    }
  }

  function resolveActionTargetInput() {
    scanLoginFields();
    if (lastContextInput && isVisibleEditableInput(lastContextInput)) {
      return lastContextInput;
    }
    if (activeInput && isVisibleEditableInput(activeInput)) {
      return activeInput;
    }
    const ae = document.activeElement;
    if (ae && ae.tagName === "INPUT" && isVisibleEditableInput(ae)) {
      return ae;
    }
    const firstKey = detectedLoginFields.keys().next().value;
    if (firstKey && isVisibleEditableInput(firstKey)) {
      return firstKey;
    }
    return null;
  }

  async function handleContextMenuAction(action) {
    if (isDormant || isSelfVaultPage()) return;
    if (!ensureShadowUI()) return;

    const target = resolveActionTargetInput();

    if (action === "gen-pass") {
      await runInlineGeneratePassword(target);
      return;
    }

    if (action === "insert-alias") {
      await runInlineInsertAlias(target);
      return;
    }

    try {
      const [res] = await Promise.all([
        chrome.runtime.sendMessage({
          type: "QUERY_DOMAIN_MATCHES",
          hostname: window.location.hostname,
          topOrigin: window.location.origin,
        }),
        fetchContextBestEffort(),
      ]);

      if (!res || !res.unlocked || res.bridgeDisabled) {
        showToast("Unlock eNotesMgr to autofill", "warn");
        return;
      }

      const matches = Array.isArray(res.matches) ? res.matches : [];
      const domainMatches = matches.filter((m) => m.matchType === "domain");
      if (domainMatches.length === 0) {
        showToast(`No exact-domain login for ${window.location.hostname}`, "warn");
        return;
      }

      if (domainMatches.length > 1 && action !== "copy-totp") {
        if (target) {
          activeInput = target;
          currentVaultTabId = typeof res.vaultTabId === "number" ? res.vaultTabId : null;
          dropdownOpen = true;
          renderMatchesState(matches);
          showToast("Choose a saved account from eNotesMgr", "success");
          return;
        }
      }

      const chosen =
        action === "copy-totp"
          ? domainMatches.find((m) => m.hasTotp) || domainMatches[0]
          : domainMatches[0];

      const cred = await chrome.runtime.sendMessage({
        type: "FETCH_CREDENTIAL",
        matchId: chosen.matchId,
        hostname: window.location.hostname,
        allowTitleMatch: false,
        vaultTabId: typeof res.vaultTabId === "number" ? res.vaultTabId : currentVaultTabId,
      });

      if (!cred || !cred.ok) {
        showToast("Could not retrieve login from eNotesMgr", "warn");
        return;
      }

      try {
        if (action === "copy-totp") {
          if (!cred.totpCode) {
            showToast("No 2FA code found for this login (eNotesMgr)", "warn");
            return;
          }
          const copied = await copyTotpWithAutoClear(cred.totpCode);
          showToast(
            copied ? "Copied 2FA code via eNotesMgr (clears in 30s)" : "Clipboard unavailable (eNotesMgr)",
            copied ? "success" : "warn"
          );
          return;
        }

        const pair = target ? detectedLoginFields.get(target) : null;
        if (action === "fill-user") {
          const uField =
            (pair?.usernameField && isVisibleEditableInput(pair.usernameField) && pair.usernameField) ||
            (target && (target.getAttribute("type") || target.type || "").toLowerCase() !== "password" ? target : null);
          if (!uField || !cred.username) {
            showToast("No visible username field to fill (eNotesMgr)", "warn");
            return;
          }
          await new Promise((resolve) => {
            requestAnimationFrame(() => {
              setNativeInputValue(uField, cred.username);
              resolve();
            });
          });
          showToast("Filled username via eNotesMgr", "success");
          return;
        }

        if (action === "fill-pass") {
          const pField =
            (pair?.passwordField && isVisibleEditableInput(pair.passwordField) && pair.passwordField) ||
            (target && (target.getAttribute("type") || target.type || "").toLowerCase() === "password" ? target : null);
          if (!pField || !cred.password) {
            showToast("No visible password field to fill (eNotesMgr)", "warn");
            return;
          }
          await new Promise((resolve) => {
            requestAnimationFrame(() => {
              setNativeInputValue(pField, cred.password);
              resolve();
            });
          });
          lastAutofilledFingerprint = {
            host: window.location.hostname.toLowerCase(),
            username: cred.username || "",
            password: cred.password || "",
          };
          showToast("Filled password via eNotesMgr", "success");
        }
      } finally {
        cred.username = "";
        cred.password = "";
        cred.totpCode = "";
      }
    } catch {
      showToast("Autofill interrupted (eNotesMgr)", "warn");
    }
  }

  async function handleTriggerAutofillShortcut() {
    if (isDormant || isSelfVaultPage()) return;
    if (!ensureShadowUI()) return;

    const target = resolveActionTargetInput();
    if (!target) {
      showToast("No visible login field on this page (eNotesMgr)", "warn");
      return;
    }

    activeInput = target;
    schedulePositionUpdate();

    try {
      const [res, risk] = await Promise.all([
        chrome.runtime.sendMessage({
          type: "QUERY_DOMAIN_MATCHES",
          hostname: window.location.hostname,
          topOrigin: window.location.origin,
        }),
        fetchContextBestEffort(),
      ]);

      if (!res || !res.unlocked || res.bridgeDisabled) {
        dropdownOpen = true;
        renderLockedState(res?.bridgeDisabled ? "bridge_disabled" : res?.reason || "vault_locked");
        showToast("Unlock eNotesMgr to autofill", "warn");
        return;
      }

      currentVaultTabId = typeof res.vaultTabId === "number" ? res.vaultTabId : null;
      const matches = Array.isArray(res.matches) ? res.matches : [];
      const domainMatches = matches.filter((m) => m.matchType === "domain");

      if (domainMatches.length === 1 && (!risk || risk.level === "safe")) {
        await executeClickToFill(domainMatches[0]);
      } else {
        dropdownOpen = true;
        renderMatchesState(matches);
      }
    } catch {
      showToast("Could not connect to eNotesMgr", "warn");
    }
  }

  document.addEventListener("focusin", handleFocusIn, true);
  document.addEventListener("mousedown", handlePointerDownOutside, true);
  document.addEventListener("contextmenu", (event) => {
    const path = typeof event.composedPath === "function" ? event.composedPath() : [];
    const target = path[0] || event.target;
    if (target && target.tagName === "INPUT" && isVisibleEditableInput(target)) {
      lastContextInput = target;
    }
  }, true);
  document.addEventListener("submit", (event) => {
    const formEl = event.target && event.target.tagName === "FORM" ? event.target : null;
    void maybeOfferSaveOrUpdatePrompt(formEl);
  }, true);
  document.addEventListener("click", (event) => {
    const path = typeof event.composedPath === "function" ? event.composedPath() : [];
    if (hostEl && path.includes(hostEl)) return;
    const rawTarget = path[0] || event.target;
    const btn = rawTarget && typeof rawTarget.closest === "function"
      ? rawTarget.closest('button, input[type="submit"]')
      : null;
    if (!btn) return;
    const btnType = (btn.getAttribute("type") || btn.type || "").toLowerCase();
    const formEl = btn.form || (typeof btn.closest === "function" ? btn.closest("form") : null);
    if (formEl && (btnType === "submit" || btnType === "" || /log\s*in|sign\s*in|sign\s*up|register|save|update|continue/i.test(btn.textContent || btn.value || ""))) {
      void maybeOfferSaveOrUpdatePrompt(formEl);
    }
  }, true);
  window.addEventListener("keydown", handleKeyDown, true);
  window.addEventListener("scroll", schedulePositionUpdate, true);
  window.addEventListener("resize", schedulePositionUpdate, { passive: true });
  window.addEventListener("pagehide", () => {
    cancelTotpAutoClear();
    lastAutofilledFingerprint = null;
    dismissSaveBanner();
    closeDropdown();
  });

  if (chrome.runtime?.onMessage) {
    chrome.runtime.onMessage.addListener((message, sender) => {
      if (chrome.runtime?.id && sender?.id !== chrome.runtime.id) {
        return false;
      }
      if (!message || typeof message.type !== "string") {
        return false;
      }

      if (message.type === "VAULT_LOCKED") {
        querySeq++;
        currentVaultTabId = null;
        cachedAliasBaseEmail = "";
        cachedPhishingRisk = { level: "safe", code: "safe", reason: "", matchedNoteName: "" };
        lastAutofilledFingerprint = null;
        applyBadgeRiskStyle(cachedPhishingRisk);
        dismissSaveBanner();
        cancelTotpAutoClear();
        closeDropdown();
        return false;
      }

      if (message.type === "MUTE_STATE_CHANGED") {
        refreshConfigAndState();
        return false;
      }

      if (message.type === "CONTEXT_MENU_ACTION") {
        void handleContextMenuAction(message.action);
        return false;
      }

      if (message.type === "TRIGGER_AUTOFILL_SHORTCUT") {
        void handleTriggerAutofillShortcut();
        return false;
      }

      return false;
    });
  }

  if (chrome.storage?.onChanged) {
    chrome.storage.onChanged.addListener((changes, areaName) => {
      if (
        areaName === "local" &&
        (changes[MUTED_DOMAINS_STORAGE_KEY] || changes[VAULT_URL_STORAGE_KEY])
      ) {
        refreshConfigAndState();
      }
    });
  }

  refreshConfigAndState();
})();
