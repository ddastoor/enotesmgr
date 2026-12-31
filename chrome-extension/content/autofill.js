// Isolated-world autofill content script for eNotesMgr Companion.
// Zero network requests, zero credential logging, zero storage persistence.

(() => {
  if (globalThis.__ENOTESMGR_AUTOFILL_INSTALLED__) {
    return;
  }
  globalThis.__ENOTESMGR_AUTOFILL_INSTALLED__ = true;

  const TOAST_HOST_ID = "enotesmgr-ext-toast-host";
  const NON_TEXT_INPUT_TYPES = new Set([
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
  ]);
  const USERNAME_INPUT_TYPES = new Set(["", "text", "email", "tel", "search", "url"]);
  const USERNAME_HINT_RE = /(user|email|mail|login|account|member|identifier|phone|id)/i;

  /**
   * Collects all input elements in document order, including open shadow roots.
   *
   * @param {Document | ShadowRoot} root
   * @param {HTMLInputElement[]} out
   */
  function collectInputs(root, out = []) {
    const elements = root.querySelectorAll("*");
    for (const el of elements) {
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
   * Determines whether an input element is visible and editable by a user.
   *
   * @param {HTMLInputElement} el
   * @returns {boolean}
   */
  const CLIP_ZERO_RE = /rect\(\s*0(?:px)?[\s,]+0(?:px)?[\s,]+0(?:px)?[\s,]+0(?:px)?\s*\)/i;
  let totpClearTimer = null;
  let pendingTotpClearCode = "";

  function isVisibleEditableInput(el) {
    if (!el || el.tagName !== "INPUT") {
      return false;
    }
    if (el.disabled || el.readOnly) {
      return false;
    }

    const inputType = (el.getAttribute("type") || el.type || "text").toLowerCase();
    if (NON_TEXT_INPUT_TYPES.has(inputType)) {
      return false;
    }

    if (el.getAttribute("aria-hidden") === "true") {
      return false;
    }
    if (typeof el.closest === "function" && el.closest('[aria-hidden="true"], [hidden], [inert]')) {
      return false;
    }

    const style = window.getComputedStyle(el);
    if (
      !style ||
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

  /**
   * Scores how strongly a visible text-like input resembles a username or email field.
   *
   * @param {HTMLInputElement} el
   * @returns {number}
   */
  function scoreUsernameCandidate(el) {
    const inputType = (el.getAttribute("type") || el.type || "text").toLowerCase();
    if (!USERNAME_INPUT_TYPES.has(inputType)) {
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

    const meta = [
      el.name || "",
      el.id || "",
      el.placeholder || "",
      el.getAttribute("aria-label") || "",
    ].join(" ");

    if (USERNAME_HINT_RE.test(meta)) {
      score += 3;
    }
    return score;
  }

  /**
   * Locates the best visible login password input and nearest preceding visible username/email input.
   *
   * @param {boolean} hasUsername
   * @param {boolean} hasPassword
   * @returns {{ usernameField: HTMLInputElement | null, passwordField: HTMLInputElement | null }}
   */
  function findLoginFields(hasUsername, hasPassword) {
    const visibleInputs = collectInputs(document).filter(isVisibleEditableInput);
    if (visibleInputs.length === 0) {
      return { usernameField: null, passwordField: null };
    }

    const passwordInputs = visibleInputs.filter(
      (el) => (el.getAttribute("type") || el.type || "").toLowerCase() === "password"
    );

    let passwordField = null;
    if (passwordInputs.length > 0) {
      const activeForm = document.activeElement?.closest?.("form") || null;
      passwordField =
        (activeForm && passwordInputs.find((el) => el.form === activeForm)) ||
        passwordInputs[0];
    }

    let usernameField = null;
    if (hasUsername) {
      if (passwordField) {
        const pwIndex = visibleInputs.indexOf(passwordField);
        const preceding = visibleInputs
          .slice(0, pwIndex)
          .filter((el) => scoreUsernameCandidate(el) > 0);

        const sameFormPreceding = passwordField.form
          ? preceding.filter((el) => el.form === passwordField.form)
          : [];

        const pool = sameFormPreceding.length > 0 ? sameFormPreceding : preceding;
        if (pool.length > 0) {
          // Prefer closest preceding input, with a modest bonus for explicit email/username hints.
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
          usernameField = bestEl;
        }
      } else {
        // Two-step login flows (e.g., email screen before password screen):
        // fill an explicit email/username input if present.
        const candidates = visibleInputs
          .map((el) => ({ el, score: scoreUsernameCandidate(el) }))
          .filter((entry) => entry.score >= 3)
          .sort((a, b) => b.score - a.score);
        if (candidates.length > 0) {
          usernameField = candidates[0].el;
        }
      }
    }

    return {
      usernameField: hasUsername ? usernameField : null,
      passwordField: hasPassword ? passwordField : null,
    };
  }

  /**
   * Sets an input's value via the native HTMLInputElement value setter and
   * dispatches bubbling input/change events so React, Vue, Angular, and vanilla forms sync cleanly.
   *
   * @param {HTMLInputElement} input
   * @param {string} value
   */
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

  /**
   * Displays an isolated Shadow-DOM confirmation toast that auto-removes after 2.5 seconds.
   *
   * @param {string} message
   * @param {"success" | "warn"} tone
   */
  function showFillToast(message, tone = "success") {
    const existing = document.getElementById(TOAST_HOST_ID);
    if (existing) {
      existing.remove();
    }

    const host = document.createElement("div");
    host.id = TOAST_HOST_ID;
    host.style.all = "initial";
    host.style.position = "fixed";
    host.style.bottom = "20px";
    host.style.right = "20px";
    host.style.zIndex = "2147483647";
    host.style.pointerEvents = "none";

    const shadow = host.attachShadow({ mode: "open" });
    const style = document.createElement("style");
    style.textContent = `
      .enotesmgr-ext-toast {
        font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
        font-size: 13px;
        font-weight: 600;
        line-height: 1.35;
        color: #ffffff;
        background: ${
          tone === "success"
            ? "linear-gradient(135deg, #4f46e5, #7c3aed)"
            : "linear-gradient(135deg, #475569, #334155)"
        };
        border: 1px solid rgba(255, 255, 255, 0.22);
        border-radius: 12px;
        padding: 10px 14px;
        box-shadow: 0 10px 28px rgba(30, 27, 75, 0.34);
        display: inline-flex;
        align-items: center;
        gap: 8px;
        opacity: 0;
        transform: translateY(8px);
        transition: opacity 160ms ease, transform 160ms ease;
      }
      .enotesmgr-ext-toast.visible {
        opacity: 1;
        transform: translateY(0);
      }
      .enotesmgr-ext-badge {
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
    `;

    const toast = document.createElement("div");
    toast.className = "enotesmgr-ext-toast";
    toast.setAttribute("role", "status");
    toast.setAttribute("aria-live", "polite");

    const badge = document.createElement("span");
    badge.className = "enotesmgr-ext-badge";
    badge.textContent = "eM";

    const text = document.createElement("span");
    text.textContent = message;

    toast.appendChild(badge);
    toast.appendChild(text);
    shadow.appendChild(style);
    shadow.appendChild(toast);

    const mountTarget = document.body || document.documentElement;
    if (!mountTarget) {
      return;
    }
    mountTarget.appendChild(host);

    requestAnimationFrame(() => {
      toast.classList.add("visible");
    });

    setTimeout(() => {
      toast.classList.remove("visible");
      setTimeout(() => {
        if (host.isConnected) {
          host.remove();
        }
      }, 200);
    }, 2500);
  }

  function scheduleTotpClipboardClear(totpCode) {
    if (!totpCode) return;
    if (totpClearTimer !== null) {
      clearTimeout(totpClearTimer);
      totpClearTimer = null;
    }
    pendingTotpClearCode = totpCode;
    totpClearTimer = setTimeout(() => {
      totpClearTimer = null;
      const expected = pendingTotpClearCode;
      pendingTotpClearCode = "";
      (async () => {
        try {
          if (
            expected &&
            typeof navigator !== "undefined" &&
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
          // Clipboard read permission may be unavailable; never clobber unrelated data.
        }
      })();
    }, 30000);
  }

  /**
   * Batches DOM value injection inside requestAnimationFrame to keep page rendering responsive.
   *
   * @param {string} username
   * @param {string} password
   * @param {string} [totpCode]
   */
  async function fillCredentials(username, password, totpCode = "") {
    if (window.top && window.top !== window) {
      return {
        ok: false,
        filledCount: 0,
        filledUsername: false,
        filledPassword: false,
        error: "Autofill is restricted to top-level frames.",
      };
    }

    const hasUsername = Boolean(username);
    const hasPassword = Boolean(password);
    const { usernameField, passwordField } = findLoginFields(hasUsername, hasPassword);

    let filledUsername = false;
    let filledPassword = false;

    await new Promise((resolve) => {
      requestAnimationFrame(() => {
        if (usernameField && hasUsername) {
          setNativeInputValue(usernameField, username);
          filledUsername = true;
        }
        if (passwordField && hasPassword) {
          setNativeInputValue(passwordField, password);
          filledPassword = true;
        }

        const filledCount = (filledUsername ? 1 : 0) + (filledPassword ? 1 : 0);
        const totpSuffix = totpCode ? " & copied 2FA code" : "";
        if (filledUsername && filledPassword) {
          showFillToast(`Filled username & password${totpSuffix} via eNotesMgr`, "success");
        } else if (filledPassword) {
          showFillToast(`Filled password${totpSuffix} via eNotesMgr`, "success");
        } else if (filledUsername) {
          showFillToast(`Filled username${totpSuffix} via eNotesMgr`, "success");
        } else if (totpCode) {
          showFillToast("Copied 2FA code via eNotesMgr", "success");
        } else {
          showFillToast("No visible login form found (eNotesMgr)", "warn");
        }
        resolve(filledCount);
      });
    });

    if (totpCode) {
      scheduleTotpClipboardClear(totpCode);
    }

    const filledCount = (filledUsername ? 1 : 0) + (filledPassword ? 1 : 0);
    return {
      ok: true,
      filledCount,
      filledUsername,
      filledPassword,
    };
  }

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (chrome.runtime?.id && sender?.id !== chrome.runtime.id) {
      return false;
    }
    if (!message || message.type !== "FILL_CREDENTIALS") {
      return false;
    }

    (async () => {
      try {
        const result = await fillCredentials(
          typeof message.username === "string" ? message.username : "",
          typeof message.password === "string" ? message.password : "",
          typeof message.totpCode === "string" ? message.totpCode : ""
        );
        sendResponse(result);
      } catch (err) {
        sendResponse({
          ok: false,
          filledCount: 0,
          filledUsername: false,
          filledPassword: false,
          error: err?.message || "Failed to fill credentials.",
        });
      }
    })();

    return true;
  });
})();
