// Phase 2 productivity & UX browser suite:
// - In-note Find (Ctrl+F & #btn-note-find, match counts, next/prev, Esc cleanup, zero <mark> persisted)
// - One-tap Quick-Copy mode (#btn-copy-lines, key/value vs plain rows, masked password, Copy/Line, exact HTML restore)
// - Inline secret masking (#btn-mask-secret & ||secret||, tap-to-reveal, copy without reveal, clean ciphertext)
// - Password & Passphrase Generator (Edit toolbar Insert + dirty check, offline Menu Copy (30s))
// - Edit writing tools (Monospace, Checklist persistence & Read-Only disabled, YYYY-MM-DD Date stamp, 1-Tap Template)
// - Unified Note Info & Actions (metadata, Pin ★ encrypted in settings.json, Encrypted Tags 🏷, Drive Revisions 🕒 preview & Restore to Editor, Media Info #btn-media-info)
// - Search Dialog upgrades (tag filter chip, RAM-only Recent Notes wiped on Logout, on-demand RAM Full-Text Search skipping sensitive notes)
// - Back-online sync nudge (online/offline banner updates) + Vault Hygiene summary + Note Font Size persistence
// Usage: node phase2-productivity.test.cjs <baseUrl>   (normally via ../run-all.mjs)
const {
    chromium, fs, drive, ok, finish, newPage, modal, clickModal, login, unlockInput, onMain, openSearch,
} = require("./lib/harness.cjs");
const path = require("path");
const { pathToFileURL } = require("url");
const M = require("../lib/media.cjs");

const ROOT = path.join(__dirname, "..", "..");
const MASTER_PW = "Master123";
const SENS_PW = "SensPass9";

async function installClipboardSpy(page) {
    const setup = () => {
        if (window.__clipSpyInstalled) return;
        window.__clipSpyInstalled = true;
        window.__clipWrites = [];
        window.__clipValue = "";
        const orig = navigator.clipboard;
        const origWrite = orig && typeof orig.writeText === "function" ? orig.writeText.bind(orig) : null;
        const stub = {
            async writeText(val) {
                const s = val == null ? "" : String(val);
                window.__clipWrites.push(s);
                window.__clipValue = s;
                if (origWrite) {
                    try { await origWrite(s); } catch (_) {}
                }
            },
            async readText() {
                return window.__clipValue;
            },
        };
        try {
            Object.defineProperty(navigator, "clipboard", { configurable: true, get: () => stub });
        } catch (_) {
            if (orig) {
                orig.writeText = stub.writeText;
                orig.readText = stub.readText;
            }
        }
    };
    await page.addInitScript(setup);
    await page.evaluate(setup);
}

async function getClipboardValue(page) {
    return page.evaluate(() => window.__clipValue);
}

async function selectSubstringInEditor(page, needle) {
    const found = await page.evaluate((target) => {
        const ed = document.getElementById("editor");
        ed.focus();
        const walker = document.createTreeWalker(ed, NodeFilter.SHOW_TEXT);
        let node;
        while ((node = walker.nextNode())) {
            const idx = node.nodeValue.indexOf(target);
            if (idx !== -1) {
                const range = document.createRange();
                range.setStart(node, idx);
                range.setEnd(node, idx + target.length);
                const sel = window.getSelection();
                sel.removeAllRanges();
                sel.addRange(range);
                return true;
            }
        }
        return false;
    }, needle);
    if (!found) throw new Error(`Substring not found in #editor: ${needle}`);
}

async function moveCaretToEndOfEditor(page) {
    await page.evaluate(() => {
        const ed = document.getElementById("editor");
        ed.focus();
        const range = document.createRange();
        range.selectNodeContents(ed);
        range.collapse(false);
        const sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
    });
}

(async () => {
    globalThis.__CRYPTO_WASM_BYTES__ = fs.readFileSync(path.join(ROOT, "www/js/crypto/crypto.wasm")).toString("base64");
    const C = await import(pathToFileURL(path.join(ROOT, "www/js/crypto/crypto.js")).href);
    await C.cryptoReady;

    const fileByName = (name) => [...drive.values()].find((f) => f.name === name);
    const browser = await chromium.launch();
    const pageErrors = [];
    const page = await newPage(browser, { permissions: ["clipboard-read", "clipboard-write"] });
    page.on("pageerror", (e) => pageErrors.push(e.message));
    await installClipboardSpy(page);

    const status = (p = page) =>
        p.waitForFunction(() => {
            const s = document.querySelector(".status-overlay");
            return !s || s.style.display === "none";
        });

    async function createNote(name) {
        await page.click("#tb-new");
        await modal(page, "Enter a name for the new note").locator("input").fill(name);
        await clickModal(page, "Enter a name for the new note", "OK");
        await page.waitForFunction((n) => document.querySelector("#file-select").value === n, name);
        await status();
    }

    async function logoutToLogin() {
        await page.click("#btn-logout");
        await page.waitForSelector("#mp-google-signin, #login-btn");
        if (await page.locator("#mp-google-signin").count()) {
            await page.click("#mp-google-signin");
            await page.waitForSelector("#login-btn");
        }
    }

    console.log("1. Setup & trust device");
    await login(page);
    await page.fill("#su-pwd", MASTER_PW);
    await page.fill("#su-pwd2", MASTER_PW);
    await page.check("#setup-trust-device");
    await Promise.all([page.waitForEvent("download"), page.click("#su-finish")]);
    await clickModal(page, "Recovery codes downloaded", "I've saved them");
    await onMain(page);
    await status();

    const FP = JSON.parse(C.decryptData(fileByName("config.json").content, MASTER_PW)).file_password;

    console.log("2. In-note Find (Ctrl+F & #btn-note-find, zero <mark> saved)");
    await createNote("find-demo");
    await page.keyboard.type("First phoenix paragraph QUARTZ_NORMAL_77");
    await page.keyboard.press("Enter");
    await page.keyboard.type("Second PHOENIX paragraph");
    await page.keyboard.press("Enter");
    await page.keyboard.type("Third phoenix paragraph");
    await page.click("#tb-save");
    await status();
    await page.click("#tb-refresh");
    await status();

    await page.keyboard.press("Control+f");
    {
        const opened = await page.evaluate(() => ({
            visible: !document.getElementById("in-note-find").hidden,
            focused: document.activeElement && document.activeElement.id === "find-input",
        }));
        ok(opened.visible && opened.focused, "Ctrl+F opens #in-note-find bar and focuses #find-input");
    }
    await page.fill("#find-input", "phoenix");
    {
        const st = await page.evaluate(() => ({
            countText: document.getElementById("find-count").textContent.trim(),
            hitCount: document.querySelectorAll("#editor mark.find-hit").length,
            firstActive: document.querySelectorAll("#editor mark.find-hit")[0]?.classList.contains("find-hit-active"),
        }));
        ok(
            st.countText === "1 / 3" && st.hitCount === 3 && st.firstActive,
            `in-note Find highlights 3 matches and displays "1 / 3" (got "${st.countText}", ${st.hitCount} hits)`
        );
    }
    await page.click("#find-next");
    {
        const st = await page.evaluate(() => ({
            countText: document.getElementById("find-count").textContent.trim(),
            secondActive: document.querySelectorAll("#editor mark.find-hit")[1]?.classList.contains("find-hit-active"),
        }));
        ok(st.countText === "2 / 3" && st.secondActive, `#find-next advances to "2 / 3" (got "${st.countText}")`);
    }
    await page.click("#find-prev");
    ok((await page.textContent("#find-count")).trim() === "1 / 3", '#find-prev returns to "1 / 3"');

    await page.focus("#find-input");
    await page.keyboard.press("Escape");
    {
        const closed = await page.evaluate(() => ({
            barHidden: document.getElementById("in-note-find").hidden,
            hitCount: document.querySelectorAll("#editor mark.find-hit").length,
        }));
        ok(closed.barHidden && closed.hitCount === 0, "Escape closes Find bar and removes all .find-hit marks from #editor");
    }

    // Open via #btn-note-find while dirty in Edit mode -> Save -> confirm zero <mark> persisted!
    await page.click("#btn-edit-toggle");
    await moveCaretToEndOfEditor(page);
    await page.keyboard.type(" edited");
    await page.click("#btn-note-find");
    await page.fill("#find-input", "phoenix");
    ok((await page.locator("#editor mark.find-hit").count()) === 3, "#btn-note-find highlights 3 matches in Edit mode");
    await page.click("#tb-save");
    await status();
    {
        const savedPlain = C.decryptData(fileByName("find-demo").content, FP);
        ok(
            savedPlain.includes("edited") && !savedPlain.includes("<mark") && !savedPlain.includes("find-hit"),
            "saving while Find highlights exist produces zero <mark> tags in encrypted Drive content"
        );
    }
    await page.click("#find-close");

    console.log("3. One-tap Quick-Copy mode (#btn-copy-lines)");
    await createNote("bank-creds");
    await page.keyboard.type("URL: https://bank.example");
    await page.keyboard.press("Enter");
    await page.keyboard.type("Username: alice");
    await page.keyboard.press("Enter");
    await page.keyboard.type("Password: ||S3cr3t!99||");
    await page.keyboard.press("Enter");
    await page.keyboard.type("PIN 4321");
    await page.click("#tb-save");
    await status();
    await page.click("#tb-refresh");
    await status();

    const editorHtmlBeforeQc = await page.evaluate(() => document.getElementById("editor").innerHTML);
    await page.click("#btn-copy-lines");
    {
        const qc = await page.evaluate(() => {
            const ed = document.getElementById("editor");
            const view = document.getElementById("quick-copy-view");
            const rows = Array.from(view.querySelectorAll(".quick-copy-row")).map((r) => ({
                label: r.querySelector(".quick-copy-label")?.textContent || "",
                val: r.querySelector(".quick-copy-value")?.textContent || "",
                masked: Boolean(r.querySelector(".quick-copy-value.is-masked")),
                hasLineBtn: Boolean(r.querySelector(".quick-copy-line-btn")),
            }));
            return {
                editorHidden: ed.hidden,
                viewVisible: !view.hidden,
                pressed: document.getElementById("btn-copy-lines").getAttribute("aria-pressed"),
                rows,
            };
        });
        const pwdRow = qc.rows.find((r) => r.label === "Password");
        const pinRow = qc.rows.find((r) => r.val === "PIN 4321");
        ok(
            qc.editorHidden && qc.viewVisible && qc.pressed === "true" && qc.rows.length === 4 &&
            pwdRow && pwdRow.val === "••••••••" && !pwdRow.val.includes("S3cr3t!99") && pwdRow.masked &&
            pinRow && !pinRow.hasLineBtn,
            "Quick-Copy view renders clean rows, masks Password as •••••••• (no plaintext), and separates plain lines"
        );
    }

    // Copy Username value only -> "alice"
    await page.locator("#quick-copy-view .quick-copy-row").filter({ hasText: "Username" }).locator(".quick-copy-btn").click();
    await page.waitForSelector("#clipboard-toast");
    ok((await getClipboardValue(page)) === "alice", 'Quick-Copy "Copy" on Username copies value only ("alice") with #clipboard-toast');

    // Copy Password value -> "S3cr3t!99" without revealing it in the UI!
    const pwdRowLoc = page.locator("#quick-copy-view .quick-copy-row").filter({ hasText: "Password" });
    await pwdRowLoc.locator(".quick-copy-btn").click();
    await page.waitForSelector("#clipboard-toast");
    {
        const clipVal = await getClipboardValue(page);
        const pwdShown = await pwdRowLoc.locator(".quick-copy-value").textContent();
        ok(
            clipVal === "S3cr3t!99" && pwdShown === "••••••••",
            'Quick-Copy "Copy" on Password copies "S3cr3t!99" without revealing masked display'
        );
    }

    // Copy full Line on Username -> "Username: alice"
    await page.locator("#quick-copy-view .quick-copy-row").filter({ hasText: "Username" }).locator(".quick-copy-line-btn").click();
    ok((await getClipboardValue(page)) === "Username: alice", 'Quick-Copy "Line" on Username copies full line ("Username: alice")');
    await page.click("#btn-clipboard-clear");

    // Toggle back preserves exact #editor.innerHTML
    await page.click("#btn-copy-lines");
    {
        const afterQc = await page.evaluate(() => ({
            viewHidden: document.getElementById("quick-copy-view").hidden,
            editorVisible: !document.getElementById("editor").hidden,
            html: document.getElementById("editor").innerHTML,
        }));
        ok(
            afterQc.viewHidden && afterQc.editorVisible && afterQc.html === editorHtmlBeforeQc,
            "toggling Quick-Copy off restores exact #editor.innerHTML unchanged"
        );
    }

    console.log("4. Inline secret masking (#btn-mask-secret & ||secret||)");
    await createNote("mask-test");
    await page.keyboard.type("API: TopSecretKey99 and Backup: ||PipeSecret77||");
    await selectSubstringInEditor(page, "TopSecretKey99");
    await page.click("#btn-mask-secret");
    ok(
        await page.evaluate(() => {
            const m = document.querySelector("#editor .secret-mask");
            return Boolean(m && m.textContent === "TopSecretKey99");
        }),
        "#btn-mask-secret wraps selected text in .secret-mask in Edit mode"
    );
    await page.click("#tb-save");
    await status();
    await page.click("#tb-refresh");
    await status();

    {
        const maskReadonly = await page.evaluate(() => {
            const masks = Array.from(document.querySelectorAll("#editor .secret-mask"));
            const btns = Array.from(document.querySelectorAll("#editor .secret-copy-btn"));
            return {
                count: masks.length,
                btnCount: btns.length,
                anyRevealed: masks.some((m) => m.classList.contains("secret-revealed")),
            };
        });
        ok(
            maskReadonly.count === 2 && maskReadonly.btnCount === 2 && !maskReadonly.anyRevealed,
            "reopened Read-Only note renders both .secret-mask and ||secret|| masked with .secret-copy-btn buttons"
        );
    }

    // Tap first .secret-mask -> reveals .secret-revealed
    await page.locator("#editor .secret-mask").nth(0).click();
    ok(
        await page.evaluate(() => document.querySelectorAll("#editor .secret-mask")[0].classList.contains("secret-revealed")),
        "tapping .secret-mask reveals .secret-revealed in Read-Only mode"
    );

    // Click second .secret-copy-btn -> copies PipeSecret77 without revealing it
    await page.locator("#editor .secret-copy-btn").nth(1).click();
    await page.waitForSelector("#clipboard-toast");
    {
        const clipVal = await getClipboardValue(page);
        const secondRevealed = await page.evaluate(() =>
            document.querySelectorAll("#editor .secret-mask")[1].classList.contains("secret-revealed")
        );
        ok(
            clipVal === "PipeSecret77" && !secondRevealed,
            ".secret-copy-btn copies hidden secret with #clipboard-toast without revealing it"
        );
    }
    await page.click("#btn-clipboard-clear");

    // Edit & re-save after reveal -> verify saved ciphertext strips runtime .secret-copy-btn & .secret-revealed
    await page.click("#btn-edit-toggle");
    await moveCaretToEndOfEditor(page);
    await page.keyboard.type(" verified");
    await page.click("#tb-save");
    await status();
    {
        const storedMaskHtml = C.decryptData(fileByName("mask-test").content, FP);
        ok(
            storedMaskHtml.includes('class="secret-mask"') &&
            storedMaskHtml.includes("||PipeSecret77||") &&
            !storedMaskHtml.includes("secret-copy-btn") &&
            !storedMaskHtml.includes("secret-revealed") &&
            !storedMaskHtml.includes("data-pipe-secret"),
            "saved ciphertext strips runtime .secret-copy-btn, .secret-revealed, and runtime pipe wrappers"
        );
    }

    console.log("5. Password & Passphrase Generator (Edit toolbar Insert + offline Menu Copy)");
    await createNote("pw-note");
    await page.click("#btn-pw-gen");
    await page.waitForSelector("#pwgen-output");
    {
        const randInfo = await page.evaluate(() => ({
            val: document.getElementById("pwgen-output").textContent.trim(),
            entropy: document.getElementById("pwgen-entropy").textContent.trim(),
            randomVisible: !document.getElementById("pwgen-panel-random").hidden,
        }));
        ok(
            randInfo.randomVisible && randInfo.val.length === 20 && randInfo.entropy.includes("bits"),
            `Random Password tab generates 20-char password with entropy label (${randInfo.entropy})`
        );
    }
    await page.click("#pwgen-tab-passphrase");
    await page.check("#pwgen-cap");
    await page.check("#pwgen-num");
    const generatedPassphrase = (await page.textContent("#pwgen-output")).trim();
    ok(
        generatedPassphrase.split("-").length === 5 && /\d/.test(generatedPassphrase),
        `Passphrase tab generates 5-word capitalized+numbered passphrase (${generatedPassphrase})`
    );
    await page.click("#btn-pwgen-insert");
    await page.waitForFunction(() => !document.querySelector(".pwgen-modal"));
    ok(
        (await page.textContent("#editor")).includes(generatedPassphrase),
        "Insert puts generated passphrase into #editor"
    );
    // Verify note was marked dirty by toggling Read-Only and saving via unsaved-changes modal.
    await page.click("#btn-edit-toggle");
    await modal(page, "Unsaved changes").waitFor();
    await clickModal(page, "Unsaved changes", "Save");
    await status();
    ok(C.decryptData(fileByName("pw-note").content, FP).includes(generatedPassphrase), "Insert marked note dirty and Save persisted generated passphrase");

    // Offline mode: open Password Generator from Menu and test Copy (30s)!
    drive.offline = true;
    drive.gisOffline = true;
    await page.reload();
    await page.waitForSelector("#mp-offline-badge");
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();
    await page.click("#btn-more");
    await page.click('[data-action="pw-gen"]');
    await page.waitForSelector("#pwgen-output");
    const offlinePw = (await page.textContent("#pwgen-output")).trim();
    const insertCountOffline = await page.locator("#btn-pwgen-insert").count();
    await page.click("#btn-pwgen-copy");
    await page.waitForSelector("#clipboard-toast");
    ok(
        insertCountOffline === 0 && (await getClipboardValue(page)) === offlinePw && offlinePw.length >= 8,
        "offline Menu Password Generator works offline and Copy (30s) copies password with #clipboard-toast"
    );
    await page.click("#btn-clipboard-clear");
    await page.click("#btn-pwgen-close");

    // Reconnect online for remaining online tests.
    drive.offline = false;
    drive.gisOffline = false;
    await page.click("#btn-sync-offline");
    await page.waitForFunction(
        () => !document.getElementById("tb-upload")?.disabled && !document.getElementById("btn-sync-offline")?.classList.contains("is-offline-sync"),
        null,
        { timeout: 15000 }
    );
    await status();

    console.log("6. Edit writing tools (Monospace, Checklist, Date stamp, 1-Tap Template)");
    await createNote("tools-note");
    await page.keyboard.type("Run git status");
    await selectSubstringInEditor(page, "git status");
    await page.click("#btn-fmt-mono");
    ok(
        (await page.textContent("#editor code.mono-inline")).trim() === "git status",
        "#btn-fmt-mono wraps selected text in <code class='mono-inline'>"
    );

    await moveCaretToEndOfEditor(page);
    await page.keyboard.press("Enter");
    await page.click("#btn-ins-checklist");
    const cbLoc = page.locator("#editor input.checklist-box").first();
    await cbLoc.waitFor();
    ok(!(await cbLoc.isDisabled()), "#btn-ins-checklist inserts enabled checkbox in Edit mode");
    await cbLoc.check();

    await moveCaretToEndOfEditor(page);
    await page.keyboard.press("Enter");
    const expectedDate = await page.evaluate(() => {
        const d = new Date();
        const pad = (n) => String(n).padStart(2, "0");
        return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
    });
    await page.click("#btn-ins-date");
    {
        const edText = await page.textContent("#editor");
        ok(
            /\b\d{4}-\d{2}-\d{2}\b/.test(edText) && edText.includes(expectedDate),
            `#btn-ins-date inserts YYYY-MM-DD date stamp (${expectedDate})`
        );
    }

    await moveCaretToEndOfEditor(page);
    await page.keyboard.press("Enter");
    await page.click("#btn-ins-template");
    await page.waitForSelector(".template-picker-modal");
    await page.click('[data-template-id="login"]');
    await page.waitForFunction(() => !document.querySelector(".template-picker-modal"));
    {
        const edText = await page.textContent("#editor");
        ok(
            edText.includes("Login / Account") && edText.includes("Website:") && edText.includes("Username:"),
            "#btn-ins-template inserts Login / Account template"
        );
    }

    await page.click("#tb-save");
    await status();
    await page.click("#tb-refresh");
    await status();
    {
        const persisted = await page.evaluate((dateStr) => {
            const cb = document.querySelector("#editor input.checklist-box");
            const mono = document.querySelector("#editor code.mono-inline");
            const txt = document.getElementById("editor").textContent;
            return {
                monoOk: Boolean(mono && mono.textContent === "git status"),
                cbChecked: Boolean(cb && cb.checked),
                cbDisabled: Boolean(cb && cb.disabled),
                hasDate: txt.includes(dateStr),
                hasTemplate: txt.includes("Login / Account"),
            };
        }, expectedDate);
        ok(
            persisted.monoOk && persisted.cbChecked && persisted.cbDisabled && persisted.hasDate && persisted.hasTemplate,
            "after Save & reopen Read-Only: monospace, checked & disabled checklist, date stamp, and template all persisted"
        );
    }

    console.log("7. Unified Note Info & Actions (Metadata, Pin ★, Encrypted Tags 🏷, Drive Revisions 🕒, Media Info)");
    await createNote("zebra-note");
    await page.keyboard.type("Zebra V1 content");
    await page.click("#tb-save");
    await status();
    await moveCaretToEndOfEditor(page);
    await page.keyboard.type(" plus V2 addition");
    await page.click("#tb-save");
    await status();
    await page.click("#tb-refresh");
    await status();

    const zebraFile = fileByName("zebra-note");
    const zebraPropsBefore = JSON.stringify(zebraFile.appProperties || {});

    await page.click("#btn-note-info");
    const infoModal = modal(page, "Note Info & Actions");
    await infoModal.waitFor();
    {
        const metaText = await infoModal.locator(".info-meta-grid").textContent();
        ok(
            metaText.includes("Created") &&
            metaText.includes("Modified") &&
            metaText.includes("richtext") &&
            metaText.includes("Sensitive") &&
            metaText.includes("Cached locally"),
            "Note Info modal renders Created, Modified, File Type, Sensitive, and Offline Cache metadata"
        );
    }

    // Pin note ★
    await page.click("#btn-info-pin");
    await page.waitForFunction(() => {
        const b = document.getElementById("btn-info-pin");
        return Boolean(b && !b.disabled && b.textContent.includes("Unpin"));
    }, null, { timeout: 20000 });
    await status();
    {
        const pinState = await page.evaluate(() => {
            const sel = document.getElementById("file-select");
            const firstOpt = sel.options[1];
            return {
                btnText: document.getElementById("btn-info-pin").textContent.trim(),
                firstVal: firstOpt ? firstOpt.value : "",
                firstLabel: firstOpt ? firstOpt.textContent : "",
            };
        });
        const decSettings = JSON.parse(C.decryptData(fileByName("settings.json").content, FP));
        ok(
            pinState.btnText.includes("Unpin") &&
            pinState.firstVal === "zebra-note" &&
            pinState.firstLabel.startsWith("★ ") &&
            Array.isArray(decSettings.pinned_ids) &&
            decSettings.pinned_ids.includes(zebraFile.id) &&
            JSON.stringify(zebraFile.appProperties || {}) === zebraPropsBefore,
            "Pin ★ floats zebra-note to top of #file-select, persists encrypted in settings.json, and makes zero Drive appProperties changes"
        );
    }

    // Encrypted tag "Banking" 🏷
    await page.fill("#info-tag-input", "Banking");
    await page.click("#btn-info-add-tag");
    await page.waitForFunction(() => {
        const b = document.getElementById("btn-info-add-tag");
        return Boolean(b && !b.disabled && document.querySelector(".info-tags-list .tag-chip"));
    }, null, { timeout: 20000 });
    await status();
    {
        const chipText = await infoModal.locator(".info-tags-list .tag-chip").first().textContent();
        const decSettings = JSON.parse(C.decryptData(fileByName("settings.json").content, FP));
        const tags = decSettings.note_tags && decSettings.note_tags[zebraFile.id];
        ok(
            chipText.includes("Banking") &&
            Array.isArray(tags) && tags.includes("Banking") &&
            JSON.stringify(zebraFile.appProperties || {}) === zebraPropsBefore,
            'Encrypted tag "Banking" renders .tag-chip, persists encrypted in settings.json, and leaks zero Drive appProperties'
        );
    }

    // Drive Revisions 🕒
    await page.click("#btn-info-revisions");
    const revListModal = modal(page, "Previous Versions");
    await revListModal.waitFor();
    const revRowCount = await revListModal.locator(".revisions-list .revision-row").count();
    const firstRevText = await revListModal.locator(".revisions-list .revision-row").nth(0).textContent();
    ok(
        revRowCount >= 2 && firstRevText.includes("(Latest)"),
        `Previous Versions lists ${revRowCount} Drive revisions with (Latest) marker`
    );

    // Click older revision (index 1 -> "Zebra V1 content")
    await revListModal.locator(".revisions-list .revision-row").nth(1).click();
    const prevModal = modal(page, "Version Preview");
    await prevModal.waitFor();
    {
        const previewText = await prevModal.locator(".revision-preview").textContent();
        ok(
            previewText.includes("Zebra V1 content") && !previewText.includes("plus V2 addition"),
            "Version Preview decrypts and shows older revision content (Zebra V1 content)"
        );
    }

    const driveCipherBeforeRestore = zebraFile.content;
    await clickModal(page, "Version Preview", "Restore to Editor");
    await status();
    {
        const restoreState = await page.evaluate(() => ({
            editing: document.getElementById("editor-wrap").classList.contains("is-editing"),
            editable: document.getElementById("editor").getAttribute("contenteditable"),
            text: document.getElementById("editor").textContent,
        }));
        ok(
            restoreState.editing &&
            restoreState.editable === "true" &&
            restoreState.text.includes("Zebra V1 content") &&
            !restoreState.text.includes("plus V2 addition") &&
            zebraFile.content === driveCipherBeforeRestore,
            "Restore to Editor opens Edit mode with older content without silently overwriting Drive"
        );
    }
    // Confirm dirty state before Save, then Save!
    await page.click("#btn-edit-toggle");
    await modal(page, "Unsaved changes").waitFor();
    await clickModal(page, "Unsaved changes", "Cancel");
    await page.click("#tb-save");
    await status();
    {
        const afterSavePlain = C.decryptData(zebraFile.content, FP);
        ok(
            afterSavePlain.includes("Zebra V1 content") && !afterSavePlain.includes("plus V2 addition"),
            "clicking Save after Restore to Editor commits restored version to Drive"
        );
    }

    // Media Info (#btn-media-info) on uploaded image photo.jpg
    await page.setInputFiles("#hidden-upload", {
        name: "photo.jpg",
        mimeType: M.MEDIA["photo.jpg"].mime,
        buffer: M.MEDIA["photo.jpg"].bytes,
    });
    await page.waitForFunction(() => document.querySelector("#file-select").value === "photo.jpg");
    await status();
    await page.waitForSelector("#btn-media-info");
    await page.click("#btn-media-info");
    const mediaInfoModal = modal(page, "Note Info & Actions");
    await mediaInfoModal.waitFor();
    {
        const mediaMeta = await mediaInfoModal.locator(".info-meta-grid").textContent();
        const hasRevBtn = (await mediaInfoModal.locator("#btn-info-revisions").count()) > 0;
        ok(
            mediaMeta.includes("photo.jpg") && mediaMeta.includes("image") && !hasRevBtn,
            "#btn-media-info opens Note Info & Actions on uploaded image (photo.jpg)"
        );
    }
    await clickModal(page, "Note Info & Actions", "Close");

    console.log("8. Search Dialog upgrades (tag filter chip, Recent Notes wiped on Logout, RAM Full-Text Search)");
    // Seed a Sensitive Note with a unique body word to verify RAM full-text skips sensitive notes!
    await page.click("#tb-new-sensitive");
    await modal(page, "new sensitive note").locator("input").fill("top-secret");
    await clickModal(page, "new sensitive note", "OK");
    const sensPwModal = modal(page, "Choose an extra password");
    await sensPwModal.waitFor();
    await sensPwModal.locator("input[type=password]").nth(0).fill(SENS_PW);
    await sensPwModal.locator("input[type=password]").nth(1).fill(SENS_PW);
    await clickModal(page, "Choose an extra password", "Create");
    await page.waitForFunction(() => document.querySelector("#file-select").value === "top-secret");
    await status();
    await page.keyboard.type("XYZZY_SENSITIVE_99");
    await page.click("#tb-save");
    await status();

    await openSearch(page);

    // 8a. Tag filter chip "Banking"
    await page.click('.search-tag-chip[data-tag="Banking"]');
    {
        const items = await page.evaluate(() =>
            Array.from(document.querySelectorAll(".search-item")).map((el) => el.dataset.name)
        );
        ok(
            items.length === 1 && items[0] === "zebra-note",
            `tag filter chip "Banking" filters Search to tagged note only (${JSON.stringify(items)})`
        );
    }
    await page.click('.search-tag-chip[data-tag=""]');

    // 8b. Session Recent Notes under "Recent" section header
    {
        const headers = await page.evaluate(() =>
            Array.from(document.querySelectorAll(".search-section-header")).map((el) => el.textContent.trim())
        );
        const firstItems = await page.evaluate(() =>
            Array.from(document.querySelectorAll(".search-item")).slice(0, 3).map((el) => el.dataset.name)
        );
        ok(
            headers.includes("Recent") && firstItems.includes("top-secret") && firstItems.includes("photo.jpg"),
            `Search shows session Recent Notes under "Recent" header (headers: ${headers.join(", ")})`
        );
    }

    // 8c. On-demand RAM Full-Text Search (#btn-ram-fulltext)
    await page.click("#btn-ram-fulltext");
    await page.fill(".search-input", "QUARTZ_NORMAL_77");
    await page.waitForFunction(() =>
        (document.getElementById("search-fulltext-status")?.textContent || "").includes("1 match")
    );
    {
        const hit = await page.evaluate(() => {
            const item = document.querySelector(".search-item");
            return {
                count: document.querySelectorAll(".search-item").length,
                name: item ? item.dataset.name : "",
                snippet: item && item.querySelector(".search-snippet") ? item.querySelector(".search-snippet").textContent : "",
            };
        });
        ok(
            hit.count === 1 && hit.name === "find-demo" && hit.snippet.includes("QUARTZ_NORMAL_77"),
            `RAM full-text search found normal note "find-demo" with snippet (${hit.snippet})`
        );
    }

    await page.fill(".search-input", "XYZZY_SENSITIVE_99");
    await page.waitForFunction(() =>
        (document.getElementById("search-fulltext-status")?.textContent || "").includes("0 matches")
    );
    ok(
        (await page.locator(".search-item").count()) === 0,
        "RAM full-text search strictly skips Sensitive Notes (0 matches for sensitive body word)"
    );
    await page.keyboard.press("Escape");

    // 8d. Recent Notes wiped after Logout
    await logoutToLogin();
    await login(page);
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();

    await openSearch(page);
    {
        const headers = await page.evaluate(() =>
            Array.from(document.querySelectorAll(".search-section-header")).map((el) => el.textContent.trim())
        );
        ok(
            !headers.includes("Recent") && headers.includes("Pinned"),
            `session Recent Notes wiped after Logout while Pinned persists (headers: ${headers.join(", ")})`
        );
    }
    await page.keyboard.press("Escape");

    console.log("9. Vault Hygiene summary, Note Font Size persistence & Back-Online Sync Nudge");
    await page.click("#btn-settings");
    await page.waitForFunction(() =>
        !document.getElementById("set-font-size").disabled &&
        (document.getElementById("hygiene-recovery")?.textContent || "").includes("remaining")
    );
    {
        const hygiene = await page.evaluate(() => ({
            sectionVisible: Boolean(document.getElementById("set-hygiene-section")),
            recovery: document.getElementById("hygiene-recovery").textContent.trim(),
            totp: document.getElementById("hygiene-totp").textContent.trim(),
            offline: document.getElementById("hygiene-offline").textContent.trim(),
            timers: document.getElementById("hygiene-timers").textContent.trim(),
        }));
        ok(
            hygiene.sectionVisible &&
            hygiene.recovery === "10 remaining" &&
            hygiene.totp === "Not enabled" &&
            hygiene.offline.includes("Trusted") && hygiene.offline.includes("cached note") &&
            hygiene.timers.includes("Session 300s"),
            `#set-hygiene-section displays accurate Recovery (10), TOTP, cache, and timer summary (${JSON.stringify(hygiene)})`
        );
    }

    await page.selectOption("#set-font-size", "Large");
    await page.click("#set-save");
    await onMain(page);
    await status();
    ok(
        (await page.evaluate(() => document.documentElement.dataset.fontSize)) === "large",
        'selecting #set-font-size "Large" sets document.documentElement.dataset.fontSize === "large"'
    );

    await logoutToLogin();
    ok(
        (await page.evaluate(() => document.documentElement.dataset.fontSize)) === "normal",
        "dataset.fontSize resets to normal on logout"
    );
    await login(page);
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();
    ok(
        (await page.evaluate(() => document.documentElement.dataset.fontSize)) === "large",
        'Note Font Size "Large" persists across re-login'
    );

    // Back-Online Sync Nudge in offline mode
    drive.offline = true;
    drive.gisOffline = true;
    await page.reload();
    await page.waitForSelector("#mp-offline-badge");
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();

    await page.evaluate(() => {
        Object.defineProperty(navigator, "onLine", { configurable: true, get: () => false });
        window.dispatchEvent(new Event("offline"));
    });
    {
        const offUi = await page.evaluate(() => {
            const pill = document.getElementById("sync-status-pill");
            const btn = document.getElementById("btn-sync-offline");
            const bar = document.getElementById("offline-bar");
            return {
                barHidden: Boolean(bar && bar.hidden),
                pillVisible: Boolean(pill && !pill.hidden),
                pillState: pill ? pill.dataset.state : "",
                pillText: pill ? pill.textContent.trim() : "",
                hasDot: Boolean(btn && btn.classList.contains("is-offline-dot")),
            };
        });
        ok(
            offUi.barHidden &&
                offUi.pillVisible &&
                offUi.pillState === "offline" &&
                offUi.pillText.includes("Offline (no internet)") &&
                !offUi.hasDot,
            `offline event hides #offline-bar and shows compact #sync-status-pill ("${offUi.pillText}")`
        );
    }

    await page.evaluate(() => {
        Object.defineProperty(navigator, "onLine", { configurable: true, get: () => true });
        window.dispatchEvent(new Event("online"));
    });
    {
        const onUi = await page.evaluate(() => {
            const pill = document.getElementById("sync-status-pill");
            const btn = document.getElementById("btn-sync-offline");
            const bar = document.getElementById("offline-bar");
            return {
                barHidden: Boolean(bar && bar.hidden),
                pillHidden: Boolean(pill && pill.hidden),
                hasDot: Boolean(btn && btn.classList.contains("is-offline-dot")),
                title: btn ? btn.title : "",
            };
        });
        ok(
            onUi.barHidden &&
                onUi.pillHidden &&
                onUi.hasDot &&
                onUi.title.includes("Click to connect & sync"),
            `online event hides #sync-status-pill & #offline-bar and activates subtle amber dot on #btn-sync-offline ("${onUi.title}")`
        );
    }
    await page.evaluate(() => { try { delete navigator.onLine; } catch (_) {} });
    drive.offline = false;
    drive.gisOffline = false;

    console.log("10. CSP & runtime errors");
    ok(page.cspViolations.length === 0, "zero CSP violations" + (page.cspViolations.length ? ": " + page.cspViolations[0] : ""));
    ok(pageErrors.length === 0, "zero pageerrors" + (pageErrors.length ? ": " + pageErrors[0] : ""));

    await browser.close();
    finish();
})().catch((e) => {
    drive.offline = false;
    drive.gisOffline = false;
    console.error("HARNESS ERROR", e);
    process.exit(2);
});
