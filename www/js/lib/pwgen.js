// Cryptographically secure random password & passphrase generator + modal UI.
// Pure ESM; core generator functions have zero DOM dependencies so they can be
// tested directly in Node as well as used in the browser.

import { WORDS } from "./wordlist.js";
import { buildModal } from "./dialogs.js";
import { copySecretWithAutoClear } from "./clipboard.js";

const CHARSET_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const CHARSET_LOWER = "abcdefghijklmnopqrstuvwxyz";
const CHARSET_DIGITS = "0123456789";
const CHARSET_SYMBOLS = "!@#$%^&*()-_=+[]{}|;:,.<>?";
const AMBIGUOUS_RE = /[0Oo1lI|]/g;

const MIN_PW_LENGTH = 8;
const MAX_PW_LENGTH = 64;
const MIN_WORDS = 3;
const MAX_WORDS = 8;

// Uniform random integer in [0, max) using Web Crypto CSPRNG with strict
// rejection sampling (zero modulo bias). Throws if no CSPRNG is available.
export function randomInt(max) {
    const cryptoObj = globalThis.crypto;
    if (!cryptoObj || typeof cryptoObj.getRandomValues !== "function") {
        throw new Error("Cryptographically secure random generator is unavailable.");
    }
    if (!Number.isInteger(max) || max <= 0 || max > 0x100000000) {
        throw new RangeError("max must be an integer in [1, 2^32].");
    }
    if (max === 1) return 0;

    const limit = Math.floor(0x100000000 / max) * max;
    const buf = new Uint32Array(1);
    let value;
    do {
        cryptoObj.getRandomValues(buf);
        value = buf[0];
    } while (value >= limit);
    return value % max;
}

function clampInt(raw, min, max, fallback) {
    const n = Number(raw);
    if (!Number.isFinite(n)) return fallback;
    return Math.min(max, Math.max(min, Math.round(n)));
}

export function generateRandomPassword(opts = {}) {
    const {
        length = 20,
        upper = true,
        lower = true,
        digits = true,
        symbols = true,
        excludeAmbiguous = false,
    } = opts || {};

    const len = clampInt(length, MIN_PW_LENGTH, MAX_PW_LENGTH, 20);
    const strip = (s) => (excludeAmbiguous ? s.replace(AMBIGUOUS_RE, "") : s);

    const enabledSets = [];
    if (upper) enabledSets.push(strip(CHARSET_UPPER));
    if (lower) enabledSets.push(strip(CHARSET_LOWER));
    if (digits) enabledSets.push(strip(CHARSET_DIGITS));
    if (symbols) enabledSets.push(strip(CHARSET_SYMBOLS));

    if (enabledSets.length === 0) {
        throw new Error("At least one character set must be selected.");
    }

    const pool = enabledSets.join("");
    const chars = [];

    // Guarantee at least one character from every selected charset.
    if (len >= enabledSets.length) {
        for (const set of enabledSets) {
            chars.push(set[randomInt(set.length)]);
        }
    }
    while (chars.length < len) {
        chars.push(pool[randomInt(pool.length)]);
    }

    // Fisher-Yates shuffle using CSPRNG.
    for (let i = chars.length - 1; i > 0; i--) {
        const j = randomInt(i + 1);
        const tmp = chars[i];
        chars[i] = chars[j];
        chars[j] = tmp;
    }

    return {
        value: chars.join(""),
        entropyBits: Math.round(len * Math.log2(pool.length)),
    };
}

export function generatePassphrase(opts = {}) {
    const {
        words = 5,
        separator = "-",
        capitalize = false,
        includeNumber = false,
    } = opts || {};

    const count = clampInt(words, MIN_WORDS, MAX_WORDS, 5);
    const sep = separator == null ? "-" : String(separator);

    const chosen = [];
    for (let i = 0; i < count; i++) {
        let word = WORDS[randomInt(WORDS.length)];
        if (capitalize) {
            word = word[0].toUpperCase() + word.slice(1);
        }
        chosen.push(word);
    }

    let extraBits = 0;
    if (includeNumber) {
        const targetIdx = randomInt(count);
        const digit = randomInt(10);
        chosen[targetIdx] = `${chosen[targetIdx]}${digit}`;
        extraBits = Math.log2(10 * count);
    }

    const entropyBits = Math.round(count * Math.log2(WORDS.length) + extraBits);
    return {
        value: chosen.join(sep),
        entropyBits,
    };
}

export function strengthLabel(entropyBits) {
    const bits = Number(entropyBits) || 0;
    if (bits < 45) return "Weak";
    if (bits < 60) return "Fair";
    if (bits < 80) return "Strong";
    return "Very Strong";
}

function strengthTierClass(entropyBits) {
    const bits = Number(entropyBits) || 0;
    if (bits < 45) return "is-weak";
    if (bits < 60) return "is-fair";
    if (bits < 80) return "is-strong";
    return "is-very-strong";
}

export function showPasswordGeneratorModal({ canInsert = false, onInsert = null } = {}) {
    let mode = "random";
    let currentValue = "";

    const body = document.createElement("div");
    body.className = "pwgen-body";
    body.innerHTML = `
        <div class="pwgen-tabs" role="tablist" aria-label="Generator mode">
            <button type="button" id="pwgen-tab-random" class="pwgen-tab is-active" role="tab" aria-selected="true" aria-controls="pwgen-panel-random">Random Password</button>
            <button type="button" id="pwgen-tab-passphrase" class="pwgen-tab" role="tab" aria-selected="false" aria-controls="pwgen-panel-passphrase">Passphrase</button>
        </div>
        <div class="pwgen-output-wrap">
            <div id="pwgen-output" class="pwgen-output" role="textbox" aria-readonly="true" aria-label="Generated password" tabindex="0"></div>
            <div class="pwgen-meta">
                <span id="pwgen-entropy" class="pwgen-entropy"></span>
                <button type="button" id="btn-pwgen-regen" class="btn btn-sm btn-tonal">Regenerate</button>
            </div>
        </div>
        <div id="pwgen-panel-random" class="pwgen-panel" role="tabpanel" aria-labelledby="pwgen-tab-random">
            <label class="pwgen-range-row" for="pwgen-length">
                <span>Length: <strong id="pwgen-length-val">20</strong></span>
                <input type="range" id="pwgen-length" min="8" max="64" step="1" value="20" />
            </label>
            <div class="pwgen-checks">
                <label class="pwgen-check"><input type="checkbox" id="pwgen-upper" checked /> Uppercase (A–Z)</label>
                <label class="pwgen-check"><input type="checkbox" id="pwgen-lower" checked /> Lowercase (a–z)</label>
                <label class="pwgen-check"><input type="checkbox" id="pwgen-digits" checked /> Digits (0–9)</label>
                <label class="pwgen-check"><input type="checkbox" id="pwgen-symbols" checked /> Symbols (!@#…)</label>
                <label class="pwgen-check"><input type="checkbox" id="pwgen-no-ambig" /> Exclude ambiguous (0 O o 1 l I |)</label>
            </div>
        </div>
        <div id="pwgen-panel-passphrase" class="pwgen-panel" role="tabpanel" aria-labelledby="pwgen-tab-passphrase" hidden>
            <label class="pwgen-range-row" for="pwgen-words">
                <span>Words: <strong id="pwgen-words-val">5</strong></span>
                <input type="range" id="pwgen-words" min="3" max="8" step="1" value="5" />
            </label>
            <label class="pwgen-select-row" for="pwgen-sep">
                <span>Separator</span>
                <select id="pwgen-sep" class="text-input pwgen-select">
                    <option value="-" selected>Hyphen (-)</option>
                    <option value=" ">Space ( )</option>
                    <option value=".">Period (.)</option>
                    <option value="_">Underscore (_)</option>
                </select>
            </label>
            <div class="pwgen-checks">
                <label class="pwgen-check"><input type="checkbox" id="pwgen-cap" /> Capitalize words</label>
                <label class="pwgen-check"><input type="checkbox" id="pwgen-num" /> Include a number</label>
            </div>
        </div>
        <div id="pwgen-error" class="inline-error" role="alert"></div>
    `;

    const tabRandom = body.querySelector("#pwgen-tab-random");
    const tabPassphrase = body.querySelector("#pwgen-tab-passphrase");
    const panelRandom = body.querySelector("#pwgen-panel-random");
    const panelPassphrase = body.querySelector("#pwgen-panel-passphrase");
    const outputEl = body.querySelector("#pwgen-output");
    const entropyEl = body.querySelector("#pwgen-entropy");
    const regenBtn = body.querySelector("#btn-pwgen-regen");
    const errEl = body.querySelector("#pwgen-error");

    const lenInput = body.querySelector("#pwgen-length");
    const lenVal = body.querySelector("#pwgen-length-val");
    const upperCb = body.querySelector("#pwgen-upper");
    const lowerCb = body.querySelector("#pwgen-lower");
    const digitsCb = body.querySelector("#pwgen-digits");
    const symbolsCb = body.querySelector("#pwgen-symbols");
    const noAmbigCb = body.querySelector("#pwgen-no-ambig");

    const wordsInput = body.querySelector("#pwgen-words");
    const wordsVal = body.querySelector("#pwgen-words-val");
    const sepSelect = body.querySelector("#pwgen-sep");
    const capCb = body.querySelector("#pwgen-cap");
    const numCb = body.querySelector("#pwgen-num");

    let copyBtnEl = null;
    let insertBtnEl = null;

    function syncActionDisabled() {
        const disabled = !currentValue;
        if (copyBtnEl) copyBtnEl.disabled = disabled;
        if (insertBtnEl) insertBtnEl.disabled = disabled;
    }

    function regenerate() {
        errEl.textContent = "";
        lenVal.textContent = String(clampInt(lenInput.value, MIN_PW_LENGTH, MAX_PW_LENGTH, 20));
        wordsVal.textContent = String(clampInt(wordsInput.value, MIN_WORDS, MAX_WORDS, 5));

        try {
            const res = mode === "random"
                ? generateRandomPassword({
                    length: Number(lenInput.value),
                    upper: upperCb.checked,
                    lower: lowerCb.checked,
                    digits: digitsCb.checked,
                    symbols: symbolsCb.checked,
                    excludeAmbiguous: noAmbigCb.checked,
                })
                : generatePassphrase({
                    words: Number(wordsInput.value),
                    separator: sepSelect.value,
                    capitalize: capCb.checked,
                    includeNumber: numCb.checked,
                });

            currentValue = res.value;
            outputEl.textContent = res.value;
            entropyEl.textContent = `${res.entropyBits} bits · ${strengthLabel(res.entropyBits)}`;
            entropyEl.className = `pwgen-entropy ${strengthTierClass(res.entropyBits)}`;
        } catch (err) {
            currentValue = "";
            outputEl.textContent = "";
            entropyEl.textContent = "0 bits · Weak";
            entropyEl.className = "pwgen-entropy is-weak";
            errEl.textContent = (err && err.message) || "Select at least one character set.";
        }
        syncActionDisabled();
    }

    function setMode(nextMode) {
        mode = nextMode === "passphrase" ? "passphrase" : "random";
        const isRandom = mode === "random";
        tabRandom.classList.toggle("is-active", isRandom);
        tabRandom.setAttribute("aria-selected", isRandom ? "true" : "false");
        tabPassphrase.classList.toggle("is-active", !isRandom);
        tabPassphrase.setAttribute("aria-selected", !isRandom ? "true" : "false");
        panelRandom.hidden = !isRandom;
        panelPassphrase.hidden = isRandom;
        regenerate();
    }

    tabRandom.addEventListener("click", () => setMode("random"));
    tabPassphrase.addEventListener("click", () => setMode("passphrase"));
    regenBtn.addEventListener("click", regenerate);

    lenInput.addEventListener("input", regenerate);
    lenInput.addEventListener("change", regenerate);
    [upperCb, lowerCb, digitsCb, symbolsCb, noAmbigCb].forEach((el) => {
        el.addEventListener("change", regenerate);
    });

    wordsInput.addEventListener("input", regenerate);
    wordsInput.addEventListener("change", regenerate);
    [sepSelect, capCb, numCb].forEach((el) => {
        el.addEventListener("change", regenerate);
    });

    const buttons = [
        {
            id: "btn-pwgen-close",
            label: "Close",
            value: null,
            variant: "btn-tonal",
            isCancel: true,
        },
        {
            id: "btn-pwgen-copy",
            label: "Copy (30s)",
            variant: canInsert ? "btn-tonal" : "btn-filled",
            primary: !canInsert,
            onClick: () => {
                if (!currentValue) return undefined;
                copySecretWithAutoClear(currentValue, { label: "Password copied", seconds: 30 })
                    .then((copied) => {
                        if (!copied) {
                            errEl.textContent = "Clipboard copy failed. Select and copy manually.";
                        }
                    });
                return undefined;
            },
        },
    ];

    if (canInsert) {
        buttons.push({
            id: "btn-pwgen-insert",
            label: "Insert",
            variant: "btn-filled",
            primary: true,
            onClick: () => {
                if (!currentValue) return undefined;
                if (typeof onInsert === "function") onInsert(currentValue);
                return currentValue;
            },
        });
    }

    const modalPromise = buildModal({
        title: "Password Generator",
        body,
        buttons,
    });

    const card = body.closest(".modal-card");
    if (card) {
        card.classList.add("pwgen-modal");
        const actionBtns = card.querySelectorAll(".modal-actions .btn");
        buttons.forEach((cfg, idx) => {
            const btnEl = actionBtns[idx];
            if (!btnEl) return;
            btnEl.type = "button";
            if (cfg.id) btnEl.id = cfg.id;
        });
        copyBtnEl = card.querySelector("#btn-pwgen-copy");
        insertBtnEl = card.querySelector("#btn-pwgen-insert");
    }

    regenerate();
    return modalPromise;
}
