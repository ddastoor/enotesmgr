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
  const CLIP_ZERO_RE = /rect\(\s*0(?:px)?[\s,]+0(?:px)?[\s,]+0(?:px)?[\s,]+0(?:px)?\s*\)/i;
  const CLIP_INSET_HIDDEN_RE = /inset\(\s*(?:50%|100%)\b/i;

  let configuredVaultBaseUrl = DEFAULT_VAULT_BASE_URL;
  let isDormant = false;
  let observer = null;
  let scanScheduled = false;
  let positionScheduled = false;

  let hostEl = null;
  let shadowRoot = null;
  let badgeBtn = null;
  let dropdownEl = null;
  let toastEl = null;
  let toastTimer = null;

  let detectedLoginFields = new Map();
  let activeInput = null;
  let dropdownOpen = false;
  let selectableItems = [];
  let activeOptionIndex = -1;
  let currentVaultTabId = null;
  let querySeq = 0;
  let fillInProgress = false;
  let totpClearTimer = null;
  let pendingTotpClearCode = "";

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

    shadowRoot.appendChild(style);
    shadowRoot.appendChild(badgeBtn);
    shadowRoot.appendChild(dropdownEl);
    shadowRoot.appendChild(toastEl);
    mount.appendChild(hostEl);
    return true;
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
    currentVaultTabId = null;
    detectedLoginFields.clear();
    hideBadgeAndDropdown();
    if (hostEl && hostEl.isConnected) {
      hostEl.remove();
    }
    hostEl = null;
    shadowRoot = null;
    badgeBtn = null;
    dropdownEl = null;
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

  async function openDropdownAndQuery() {
    if (isDormant || !activeInput || !ensureShadowUI()) return;
    dropdownOpen = true;
    const seq = ++querySeq;
    renderLoadingState();

    try {
      const res = await chrome.runtime.sendMessage({
        type: "QUERY_DOMAIN_MATCHES",
        hostname: window.location.hostname,
        topOrigin: window.location.origin,
      });

      if (seq !== querySeq || !dropdownOpen || isDormant) {
        return;
      }

      if (!res || !res.unlocked || res.bridgeDisabled) {
        currentVaultTabId = null;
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

  document.addEventListener("focusin", handleFocusIn, true);
  document.addEventListener("mousedown", handlePointerDownOutside, true);
  window.addEventListener("keydown", handleKeyDown, true);
  window.addEventListener("scroll", schedulePositionUpdate, true);
  window.addEventListener("resize", schedulePositionUpdate, { passive: true });
  window.addEventListener("pagehide", () => {
    cancelTotpAutoClear();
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
        cancelTotpAutoClear();
        closeDropdown();
        return false;
      }

      if (message.type === "MUTE_STATE_CHANGED") {
        refreshConfigAndState();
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
