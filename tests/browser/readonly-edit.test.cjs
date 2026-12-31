// Read-Only / Edit mode & unsaved-changes exit guards:
// - New normal & sensitive notes open directly in Edit mode; Save keeps Edit mode.
// - Reopening existing notes (dropdown, Search, Refresh) opens in Read-Only mode
//   (not focused, format controls hidden, Save/Rename/Delete disabled, Download enabled,
//   .embed-del hidden via CSS, mobile image tap-to-zoom still works).
// - Uploaded media files keep Rename & Delete enabled (Save disabled).
// - Desktop 'E' shortcut toggles Read-Only <-> Edit and is documented in '?' help.
// - Smart SHA-256 dirty check: editing and reverting back to saved text triggers no prompt.
// - Instant in-memory Discard revert on a Sensitive Note without re-prompting password.
// - Comprehensive exit guards (Save / Discard / Cancel): switch note, Refresh, Settings,
//   Menu -> Recovery Codes, Logout, beforeunload, phone Back (popstate).
// - Inactivity auto-logout while dirty fires immediately without blocking and leaves
//   zero stale current/editor state on re-entry.
// Usage: node readonly-edit.test.cjs <baseUrl>   (normally via ../run-all.mjs)
const {
    chromium, driveLog, ok, finish, newPage, modal, clickModal, login, unlockInput, onMain, logout, openSearch,
} = require("./lib/harness.cjs");
const M = require("../lib/media.cjs");

const MASTER_PW = "Master123";
const SENS_PW = "SensPass1";

(async () => {
    const browser = await chromium.launch();
    const pageErrors = [];
    const page = await newPage(browser);
    page.on("pageerror", (e) => pageErrors.push(e.message));

    const status = (p = page) =>
        p.waitForFunction(() => {
            const s = document.querySelector(".status-overlay");
            return !s || s.style.display === "none";
        });
    const editorText = (p = page) => p.textContent("#editor");
    const selVal = (p = page) => p.inputValue("#file-select");

    async function editorState(p = page) {
        return p.evaluate(() => {
            const wrap = document.getElementById("editor-wrap");
            const ed = document.getElementById("editor");
            const fmt = document.getElementById("editor-format-controls");
            const toggle = document.getElementById("btn-edit-toggle");
            return {
                contentEditable: ed.getAttribute("contenteditable"),
                wrapEditing: wrap.classList.contains("is-editing"),
                wrapReadonly: wrap.classList.contains("is-readonly"),
                edReadonly: ed.classList.contains("is-readonly"),
                fmtHidden: fmt.hidden,
                fmtVisible: getComputedStyle(fmt).display !== "none",
                togglePressed: toggle.getAttribute("aria-pressed"),
                toggleText: toggle.textContent.trim(),
                toggleDisabled: toggle.disabled,
                saveDisabled: document.getElementById("tb-save").disabled,
                renameDisabled: document.getElementById("tb-rename").disabled,
                deleteDisabled: document.getElementById("tb-delete").disabled,
                downloadDisabled: document.getElementById("tb-download").disabled,
                refreshDisabled: document.getElementById("tb-refresh").disabled,
                focused: document.activeElement === ed,
            };
        });
    }

    async function isReadonlyState(p = page) {
        const st = await editorState(p);
        return (
            st.contentEditable === "false" &&
            st.wrapReadonly &&
            !st.wrapEditing &&
            st.edReadonly &&
            st.fmtHidden &&
            !st.fmtVisible &&
            st.saveDisabled &&
            st.renameDisabled &&
            st.deleteDisabled &&
            !st.downloadDisabled &&
            !st.refreshDisabled &&
            !st.focused &&
            st.togglePressed === "false"
        );
    }

    async function isEditingState(p = page) {
        const st = await editorState(p);
        return (
            st.contentEditable === "true" &&
            st.wrapEditing &&
            !st.wrapReadonly &&
            !st.edReadonly &&
            !st.fmtHidden &&
            st.fmtVisible &&
            !st.saveDisabled &&
            !st.renameDisabled &&
            !st.deleteDisabled &&
            !st.downloadDisabled &&
            st.togglePressed === "true"
        );
    }

    async function unlockSensitivePrompt(pw, p = page) {
        const m = modal(p, "is a sensitive note");
        await m.waitFor();
        await m.locator("input[type=password]").fill(pw);
        await clickModal(p, "is a sensitive note", "Unlock");
        await status(p);
    }

    async function searchPick(name, p = page) {
        await openSearch(p);
        await p.fill(".search-input", name);
        await p.press(".search-input", "Enter");
        await p.keyboard.press("Enter");
    }

    async function checkBeforeUnload(p = page) {
        return p.evaluate(() => {
            const ev = new Event("beforeunload", { cancelable: true });
            window.dispatchEvent(ev);
            return ev.defaultPrevented;
        });
    }

    console.log("1. Setup & initial empty state");
    await login(page);
    await page.fill("#su-pwd", MASTER_PW);
    await page.fill("#su-pwd2", MASTER_PW);
    await Promise.all([page.waitForEvent("download"), page.click("#su-finish")]);
    await clickModal(page, "Recovery codes downloaded", "I've saved them");
    await onMain(page);
    await status();

    {
        const st = await editorState();
        ok(
            st.contentEditable === "false" && st.wrapReadonly && st.fmtHidden &&
            st.saveDisabled && st.renameDisabled && st.deleteDisabled &&
            st.downloadDisabled && st.toggleDisabled,
            "initial empty main page: Read-Only with Save/Rename/Delete/Download/toggle disabled"
        );
    }

    console.log("2. Brand-new normal & sensitive notes start in Edit mode; Save keeps Edit mode");
    await page.click("#tb-new");
    await modal(page, "Enter a name for the new note").locator("input").fill("alpha");
    await clickModal(page, "Enter a name for the new note", "OK");
    await page.waitForFunction(() => document.querySelector("#file-select").value === "alpha");
    await status();
    {
        const st = await editorState();
        ok((await isEditingState()) && st.focused, "brand-new normal note starts in Edit mode with #editor focused and Save/Rename/Delete enabled");
    }
    await page.keyboard.type("Hello world ");
    await page.setInputFiles("#hidden-ins-image", {
        name: "picture.png",
        mimeType: M.MEDIA["picture.png"].mime,
        buffer: M.MEDIA["picture.png"].bytes,
    });
    await page.waitForSelector("#editor .media-embed img");
    await page.click("#tb-save");
    await status();
    ok(await isEditingState(), "clicking Save on a normal note keeps it in Edit mode");

    await page.click("#tb-new-sensitive");
    await modal(page, "new sensitive note").locator("input").fill("secret-note");
    await clickModal(page, "new sensitive note", "OK");
    const pwM = modal(page, "Choose an extra password");
    await pwM.waitFor();
    await pwM.locator("input[type=password]").nth(0).fill(SENS_PW);
    await pwM.locator("input[type=password]").nth(1).fill(SENS_PW);
    await clickModal(page, "Choose an extra password", "Create");
    await page.waitForFunction(() => document.querySelector("#file-select").value === "secret-note");
    await status();
    {
        const st = await editorState();
        ok((await isEditingState()) && st.focused, "brand-new sensitive note starts in Edit mode with #editor focused and Save/Rename/Delete enabled");
    }
    await page.keyboard.type("Top secret v1");
    await page.click("#tb-save");
    await status();
    ok(await isEditingState(), "clicking Save on a sensitive note keeps it in Edit mode");

    console.log("3. Reopening existing notes (dropdown, Search, Refresh) opens in Read-Only mode");
    await page.selectOption("#file-select", "alpha");
    await status();
    ok(await isReadonlyState(), "normal note via dropdown opens in Read-Only (unfocused, format hidden, Save/Rename/Delete disabled, Download enabled)");

    // .embed-del hidden via CSS in Read-Only mode even on hover
    await page.locator("#editor .media-embed").first().hover();
    const delHiddenPc = await page.evaluate(() => {
        const del = document.querySelector("#editor .media-embed .embed-del");
        return Boolean(del) && getComputedStyle(del).display === "none";
    });
    ok(delHiddenPc, "PC Read-Only: .embed-del is hidden via CSS even when hovering the embed");

    // Reopen normal note via Search after entering Edit mode
    await page.click("#btn-edit-toggle");
    ok(await isEditingState(), "clicking toggle switches normal note into Edit mode");
    await searchPick("alpha");
    await status();
    ok(await isReadonlyState(), "normal note reopened via Search opens in Read-Only mode");

    // Reopen normal note via Refresh after entering Edit mode
    await page.click("#btn-edit-toggle");
    ok(await isEditingState(), "normal note back in Edit mode before Refresh");
    await page.click("#tb-refresh");
    await status();
    ok(await isReadonlyState(), "normal note reopened via Refresh opens in Read-Only mode");

    // Reopen sensitive note via dropdown
    await page.selectOption("#file-select", "secret-note");
    await unlockSensitivePrompt(SENS_PW);
    ok((await isReadonlyState()) && (await editorText()).includes("Top secret v1"), "sensitive note via dropdown opens in Read-Only mode");

    // Reopen sensitive note via Search
    await page.selectOption("#file-select", "alpha");
    await status();
    await searchPick("secret-note");
    await unlockSensitivePrompt(SENS_PW);
    ok((await isReadonlyState()) && (await editorText()).includes("Top secret v1"), "sensitive note via Search opens in Read-Only mode");

    // Reopen sensitive note via Refresh
    await page.click("#btn-edit-toggle");
    ok(await isEditingState(), "sensitive note enters Edit mode");
    await page.click("#tb-refresh");
    await unlockSensitivePrompt(SENS_PW);
    ok((await isReadonlyState()) && (await editorText()).includes("Top secret v1"), "sensitive note via Refresh opens in Read-Only mode");

    // Mobile Read-Only: .embed-del hidden via CSS AND image tap-to-zoom still works
    console.log("3b. Mobile Read-Only: .embed-del hidden, image tap-to-zoom still works");
    {
        const mobErrors = [];
        const mob = await newPage(browser, { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
        mob.on("pageerror", (e) => mobErrors.push(e.message));
        await login(mob);
        await unlockInput(mob, MASTER_PW);
        await onMain(mob);
        await mob.selectOption("#file-select", "alpha");
        await status(mob);
        ok(await isReadonlyState(mob), "mobile: existing note opens in Read-Only mode (unfocused)");
        const delHiddenMob = await mob.evaluate(() => {
            const del = document.querySelector("#editor .media-embed .embed-del");
            return Boolean(del) && getComputedStyle(del).display === "none";
        });
        ok(delHiddenMob, "mobile Read-Only: .embed-del is hidden via CSS");
        const [popup] = await Promise.all([
            mob.waitForEvent("popup"),
            mob.locator("#editor .media-embed img").first().click(),
        ]);
        await popup.waitForLoadState("domcontentloaded").catch(() => {});
        const popupInfo = await popup.evaluate(() => ({ title: document.title, imgs: document.images.length }));
        ok(popupInfo.title === "Image" && popupInfo.imgs === 1, "mobile Read-Only: tapping embedded image still opens tap-to-zoom popup");
        await popup.close();
        await mob.click("#btn-edit-toggle");
        const delVisibleMobEdit = await mob.evaluate(() => {
            const del = document.querySelector("#editor .media-embed .embed-del");
            return Boolean(del) && getComputedStyle(del).display !== "none";
        });
        ok(delVisibleMobEdit, "mobile Edit mode: .embed-del becomes visible again");
        ok(mob.cspViolations.length === 0 && mobErrors.length === 0, "mobile: zero CSP violations and zero pageerrors");
        await mob.context().close();
    }

    console.log("4. Uploaded media file keeps Rename & Delete enabled (Save disabled)");
    await page.setInputFiles("#hidden-upload", {
        name: "photo.jpg",
        mimeType: M.MEDIA["photo.jpg"].mime,
        buffer: M.MEDIA["photo.jpg"].bytes,
    });
    await page.waitForFunction(() => document.querySelector("#file-select").value === "photo.jpg");
    await status();
    {
        const mediaBtns = await page.evaluate(() => ({
            viewerVisible: !document.getElementById("media-viewer").hidden,
            saveDisabled: document.getElementById("tb-save").disabled,
            renameDisabled: document.getElementById("tb-rename").disabled,
            deleteDisabled: document.getElementById("tb-delete").disabled,
            downloadDisabled: document.getElementById("tb-download").disabled,
        }));
        ok(
            mediaBtns.viewerVisible && mediaBtns.saveDisabled && !mediaBtns.renameDisabled && !mediaBtns.deleteDisabled && !mediaBtns.downloadDisabled,
            "uploaded media file: Save disabled, Rename/Delete/Download enabled"
        );
    }
    await page.selectOption("#file-select", "alpha");
    await status();
    await page.selectOption("#file-select", "photo.jpg");
    await status();
    {
        const mediaBtns = await page.evaluate(() => ({
            saveDisabled: document.getElementById("tb-save").disabled,
            renameDisabled: document.getElementById("tb-rename").disabled,
            deleteDisabled: document.getElementById("tb-delete").disabled,
        }));
        ok(mediaBtns.saveDisabled && !mediaBtns.renameDisabled && !mediaBtns.deleteDisabled, "reopened uploaded media file still has Rename & Delete enabled and Save disabled");
    }

    console.log("5. Desktop 'E' shortcut toggles Read-Only <-> Edit and appears in '?' help");
    await page.selectOption("#file-select", "alpha");
    await status();
    await page.keyboard.press("Escape");
    await page.keyboard.press("e");
    ok((await isEditingState()) && (await editorState()).focused, "pressing E toggles Read-Only -> Edit and focuses editor");
    await page.keyboard.press("Escape");
    await page.keyboard.press("e");
    ok(await isReadonlyState(), "pressing Escape then E toggles Edit -> Read-Only");
    await page.keyboard.press("?");
    const helpModal = modal(page, "Keyboard shortcuts");
    await helpModal.waitFor();
    const helpText = await helpModal.textContent();
    ok(helpText.includes("E") && helpText.includes("Toggle Read-Only / Edit mode"), "'?' keyboard shortcuts help lists E for Read-Only / Edit mode");
    await clickModal(page, "Keyboard shortcuts", "Close");

    console.log("6. Smart SHA-256 hash-based dirty check (undo/delete back to saved text)");
    await page.click("#tb-new");
    await modal(page, "Enter a name for the new note").locator("input").fill("smart");
    await clickModal(page, "Enter a name for the new note", "OK");
    await page.waitForFunction(() => document.querySelector("#file-select").value === "smart");
    await status();
    await page.keyboard.type("Base text");
    await page.click("#tb-save");
    await status();
    await page.click("#tb-refresh");
    await status();
    ok(await isReadonlyState(), "'smart' note saved and reopened in Read-Only");

    await page.click("#btn-edit-toggle");
    await page.click("#editor");
    await page.keyboard.press("End");
    await page.keyboard.type(" TEMP");
    await page.waitForTimeout(200);
    for (let i = 0; i < 5; i++) await page.keyboard.press("Backspace");
    await page.waitForTimeout(250);
    await page.click("#btn-edit-toggle");
    await page.waitForTimeout(150);
    ok(
        (await modal(page, "Unsaved changes").count()) === 0 && (await isReadonlyState()),
        "typing then deleting back to exact saved text triggers NO unsaved-changes prompt on toggle"
    );

    // Also verify Ctrl+Z undo back to exact saved text triggers no prompt
    await page.click("#btn-edit-toggle");
    await page.click("#editor");
    await page.keyboard.press("End");
    await page.evaluate(() => document.execCommand("insertText", false, "UNDO_ME"));
    await page.waitForTimeout(200);
    await page.keyboard.press("Control+z");
    await page.waitForTimeout(250);
    await page.click("#btn-edit-toggle");
    await page.waitForTimeout(150);
    ok(
        (await editorText()) === "Base text" && (await modal(page, "Unsaved changes").count()) === 0 && (await isReadonlyState()),
        "undoing (Ctrl+Z) back to exact saved text triggers NO unsaved-changes prompt"
    );

    console.log("7. Instant in-memory Discard revert on Sensitive Note (no re-password, no Drive calls)");
    await page.selectOption("#file-select", "secret-note");
    await unlockSensitivePrompt(SENS_PW);
    await page.click("#btn-edit-toggle");
    await page.click("#editor");
    await page.keyboard.press("End");
    await page.keyboard.type(" UNSAVED_SENSITIVE");
    await page.waitForTimeout(150);
    const driveCallsBeforeDiscard = driveLog.length;
    await page.click("#btn-edit-toggle");
    await clickModal(page, "Save before switching to Read-Only", "Discard");
    await page.waitForTimeout(200);
    ok(
        (await editorText()) === "Top secret v1" &&
        (await modal(page, "is a sensitive note").count()) === 0 &&
        (await isReadonlyState()) &&
        driveLog.length === driveCallsBeforeDiscard,
        "Sensitive Note Discard reverts immediately in memory without password prompt or Drive call"
    );

    console.log("8. Comprehensive exit guards (Save / Discard / Cancel)");
    const makeSmartDirty = async (suffix) => {
        if ((await selVal()) !== "smart") {
            await page.selectOption("#file-select", "smart");
            await status();
        }
        if (!(await isEditingState())) {
            await page.click("#btn-edit-toggle");
        }
        await page.click("#editor");
        await page.keyboard.press("End");
        await page.keyboard.type(suffix);
        await page.waitForTimeout(200);
    };

    // 8a. Switching notes (dropdown)
    await makeSmartDirty(" SW1");
    await page.selectOption("#file-select", "alpha");
    await clickModal(page, "Unsaved changes", "Cancel");
    ok((await selVal()) === "smart" && (await editorText()).includes("SW1") && (await isEditingState()), "switch note + Cancel: stays on note in Edit mode with edits");

    await page.selectOption("#file-select", "alpha");
    await clickModal(page, "Unsaved changes", "Discard");
    await status();
    ok((await selVal()) === "alpha", "switch note + Discard: switches to target note");
    await page.selectOption("#file-select", "smart");
    await status();
    ok(!(await editorText()).includes("SW1"), "switch note + Discard: edits were not saved");

    await makeSmartDirty(" SW2");
    await page.selectOption("#file-select", "alpha");
    await clickModal(page, "Unsaved changes", "Save");
    await status();
    ok((await selVal()) === "alpha", "switch note + Save: switches to target note");
    await page.selectOption("#file-select", "smart");
    await status();
    ok((await editorText()).includes("SW2"), "switch note + Save: edits were persisted");

    // 8b. Refresh (#tb-refresh)
    await makeSmartDirty(" REF1");
    await page.click("#tb-refresh");
    await clickModal(page, "Save before refreshing", "Cancel");
    ok((await editorText()).includes("REF1") && (await isEditingState()), "Refresh + Cancel: stays in Edit mode with edits");

    await page.click("#tb-refresh");
    await clickModal(page, "Save before refreshing", "Discard");
    await status();
    ok(!(await editorText()).includes("REF1") && (await isReadonlyState()), "Refresh + Discard: reloads saved text in Read-Only");

    await makeSmartDirty(" REF2");
    await page.click("#tb-refresh");
    await clickModal(page, "Save before refreshing", "Save");
    await status();
    ok((await editorText()).includes("REF2") && (await isReadonlyState()), "Refresh + Save: saves edits and reloads in Read-Only");

    // 8c. Settings (#btn-settings)
    await makeSmartDirty(" SET1");
    await page.click("#btn-settings");
    await clickModal(page, "Save before opening Settings", "Cancel");
    ok((await page.locator("#file-select").count()) === 1 && (await editorText()).includes("SET1"), "Settings + Cancel: stays on main with edits");

    await page.click("#btn-settings");
    await clickModal(page, "Save before opening Settings", "Discard");
    await page.waitForSelector("#set-timeout");
    await page.click("#set-cancel");
    await page.waitForSelector("#file-select");
    await status();
    await page.selectOption("#file-select", "smart");
    await status();
    ok(!(await editorText()).includes("SET1"), "Settings + Discard: opens Settings and drops unsaved edits");

    await makeSmartDirty(" SET2");
    await page.click("#btn-settings");
    await clickModal(page, "Save before opening Settings", "Save");
    await page.waitForSelector("#set-timeout");
    await page.click("#set-cancel");
    await page.waitForSelector("#file-select");
    await status();
    await page.selectOption("#file-select", "smart");
    await status();
    ok((await editorText()).includes("SET2"), "Settings + Save: persists edits before opening Settings");

    // 8d. Menu -> Recovery Codes
    await makeSmartDirty(" RC1");
    await page.click("#btn-more");
    await page.click('[data-action="recovery"]');
    await clickModal(page, "Save before leaving", "Cancel");
    ok((await page.locator("#file-select").count()) === 1 && (await editorText()).includes("RC1"), "Menu -> Recovery Codes + Cancel: stays on main with edits");

    await page.click("#btn-more");
    await page.click('[data-action="recovery"]');
    await clickModal(page, "Save before leaving", "Discard");
    await page.waitForSelector("#rc-generate");
    await page.click("#rc-done");
    await page.waitForSelector("#file-select");
    await status();
    await page.selectOption("#file-select", "smart");
    await status();
    ok(!(await editorText()).includes("RC1"), "Menu -> Recovery Codes + Discard: navigates and drops unsaved edits");

    await makeSmartDirty(" RC2");
    await page.click("#btn-more");
    await page.click('[data-action="recovery"]');
    await clickModal(page, "Save before leaving", "Save");
    await page.waitForSelector("#rc-generate");
    await page.click("#rc-done");
    await page.waitForSelector("#file-select");
    await status();
    await page.selectOption("#file-select", "smart");
    await status();
    ok((await editorText()).includes("RC2"), "Menu -> Recovery Codes + Save: saves edits before navigating");

    // 8e. beforeunload guard
    ok((await checkBeforeUnload()) === false, "beforeunload: defaultPrevented === false when clean in Read-Only");
    await page.click("#btn-edit-toggle");
    ok((await checkBeforeUnload()) === false, "beforeunload: defaultPrevented === false when clean in Edit mode");
    await page.click("#editor");
    await page.keyboard.press("End");
    await page.keyboard.type(" BU");
    await page.waitForTimeout(150);
    ok((await checkBeforeUnload()) === true, "beforeunload: defaultPrevented === true when dirty in Edit mode");
    for (let i = 0; i < 3; i++) await page.keyboard.press("Backspace");
    await page.waitForTimeout(250);
    ok((await checkBeforeUnload()) === false, "beforeunload: defaultPrevented === false again after reverting to saved text");

    // 8f. Phone Back (history.back() -> popstate guard)
    await makeSmartDirty(" BACK1");
    await page.evaluate(() => history.back());
    await modal(page, "Save before leaving edit mode").waitFor();
    await clickModal(page, "Save before leaving edit mode", "Cancel");
    ok((await selVal()) === "smart" && (await editorText()).includes("BACK1") && (await isEditingState()), "popstate Back + Cancel: modal shown and stays on note in Edit mode");

    await page.evaluate(() => history.back());
    await modal(page, "Save before leaving edit mode").waitFor();
    await clickModal(page, "Save before leaving edit mode", "Discard");
    await page.waitForFunction(() => document.getElementById("editor-wrap").classList.contains("is-readonly"));
    ok((await selVal()) === "smart" && !(await editorText()).includes("BACK1") && (await isReadonlyState()), "popstate Back + Discard: reverts and stays on note in Read-Only");

    await makeSmartDirty(" BACK2");
    await page.evaluate(() => history.back());
    await modal(page, "Save before leaving edit mode").waitFor();
    await clickModal(page, "Save before leaving edit mode", "Save");
    await status();
    await page.waitForFunction(() => document.getElementById("editor-wrap").classList.contains("is-readonly"));
    ok((await selVal()) === "smart" && (await editorText()).includes("BACK2") && (await isReadonlyState()), "popstate Back + Save: saves edits and switches to Read-Only");

    // 8g. Logout (#btn-logout)
    await makeSmartDirty(" LO1");
    await page.click("#btn-logout");
    await clickModal(page, "Save before logging out", "Cancel");
    ok((await page.locator("#file-select").count()) === 1 && (await editorText()).includes("LO1"), "Logout + Cancel: stays on main with edits");

    await page.click("#btn-logout");
    await clickModal(page, "Save before logging out", "Discard");
    await page.waitForSelector("#login-btn");
    await login(page);
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await page.selectOption("#file-select", "smart");
    await status();
    ok(!(await editorText()).includes("LO1"), "Logout + Discard: logs out and drops unsaved edits");

    await makeSmartDirty(" LO2");
    await page.click("#btn-logout");
    await clickModal(page, "Save before logging out", "Save");
    await page.waitForSelector("#login-btn");
    await login(page);
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await page.selectOption("#file-select", "smart");
    await status();
    ok((await editorText()).includes("LO2"), "Logout + Save: persists edits before logging out");

    console.log("9. Inactivity auto-logout while dirty: never blocks, zero stale state on re-entry");
    await makeSmartDirty(" IDLE_DIRTY");
    await page.evaluate(() => {
        const real = Date.now;
        window.__realDateNow = real;
        window.__shift = 0;
        Date.now = () => real() + window.__shift;
    });
    await page.evaluate(() => {
        window.__shift = 6 * 60 * 1000;
        window.dispatchEvent(new Event("focus"));
    });
    const autoLoggedOut = await page.waitForSelector("#login-btn", { timeout: 3000 }).then(() => true, () => false);
    ok(autoLoggedOut && (await modal(page, "Unsaved changes").count()) === 0, "inactivity auto-logout while dirty logs out immediately without blocking prompt");
    ok((await checkBeforeUnload()) === false, "beforeunload guard removed after auto-logout");
    await page.evaluate(() => { window.__shift = 0; });

    await login(page);
    await unlockInput(page, MASTER_PW);
    await onMain(page);
    await status();
    {
        const st = await editorState();
        ok(
            (await selVal()) === "" && (await editorText()) === "" &&
            st.saveDisabled && st.renameDisabled && st.deleteDisabled && st.downloadDisabled && st.toggleDisabled,
            "re-entering main after dirty auto-logout has zero stale current/editor state (#tb-save disabled)"
        );
    }
    await page.selectOption("#file-select", "smart");
    await status();
    ok(!(await editorText()).includes("IDLE_DIRTY"), "auto-logout dropped unsaved dirty edits");

    console.log("9b. Layout real estate & automatic vertical/horizontal scrollbars (desktop + mobile)");
    for (const cfg of [
        { label: "desktop 1280x720", viewport: { width: 1280, height: 720 }, mobile: false },
        { label: "mobile 390x844", viewport: { width: 390, height: 844 }, mobile: true },
        { label: "mobile 360x700", viewport: { width: 360, height: 700 }, mobile: true },
    ]) {
        const vpErrors = [];
        const vp = await newPage(browser, {
            viewport: cfg.viewport,
            ...(cfg.mobile ? { isMobile: true, hasTouch: true } : {}),
        });
        vp.on("pageerror", (e) => vpErrors.push(e.message));
        await login(vp);
        await unlockInput(vp, MASTER_PW);
        await onMain(vp);
        await vp.selectOption("#file-select", "smart");
        await status(vp);
        await vp.click("#btn-edit-toggle");
        await vp.waitForFunction(() => document.getElementById("editor-wrap").classList.contains("is-editing"));

        const baseMetrics = await vp.evaluate(() => {
            const ed = document.getElementById("editor");
            const fmt = document.getElementById("editor-format-controls");
            const compactBtn = fmt.querySelector(".fmt-btn-compact");
            const regularBtn = fmt.querySelector(".fmt-btn:not(.fmt-btn-compact)");
            const cs = getComputedStyle(ed);
            const edRect = ed.getBoundingClientRect();
            const fmtRect = fmt.getBoundingClientRect();
            const compactRect = compactBtn.getBoundingClientRect();
            const regularRect = regularBtn.getBoundingClientRect();
            return {
                overflowX: cs.overflowX,
                overflowY: cs.overflowY,
                edHeight: edRect.height,
                fmtHeight: fmtRect.height,
                fmtScrollWidth: fmt.scrollWidth,
                fmtClientWidth: fmt.clientWidth,
                compactSmaller: compactRect.width < regularRect.width && compactRect.height < regularRect.height,
                docScrollWidth: document.documentElement.scrollWidth,
                innerWidth: window.innerWidth,
            };
        });
        ok(
            baseMetrics.overflowX === "auto" && baseMetrics.overflowY === "auto",
            `${cfg.label}: #editor has overflowX/overflowY === "auto" (got ${baseMetrics.overflowX}/${baseMetrics.overflowY})`
        );
        ok(
            baseMetrics.edHeight >= 320,
            `${cfg.label}: Edit mode #editor height >= 320px (got ${Math.round(baseMetrics.edHeight)}px)`
        );
        ok(
            baseMetrics.docScrollWidth <= baseMetrics.innerWidth,
            `${cfg.label}: no horizontal page overflow (${baseMetrics.docScrollWidth} <= ${baseMetrics.innerWidth})`
        );
        if (cfg.mobile) {
            ok(
                baseMetrics.fmtHeight <= 56 && baseMetrics.fmtScrollWidth > baseMetrics.fmtClientWidth,
                `${cfg.label}: .editor-format-controls is a compact single horizontal scrolling row (height ${Math.round(baseMetrics.fmtHeight)}px, scroll ${baseMetrics.fmtScrollWidth} > client ${baseMetrics.fmtClientWidth})`
            );
            ok(
                baseMetrics.compactSmaller,
                `${cfg.label}: Undo/Redo .fmt-btn-compact buttons stay noticeably smaller than regular .fmt-btn buttons`
            );
        }

        // Vertical auto-scroll: 50 lines stay bounded inside #editor and scroll vertically.
        const vScroll = await vp.evaluate(async () => {
            const ed = document.getElementById("editor");
            ed.innerHTML = Array.from({ length: 50 }, (_, i) => `<div>Line ${i + 1}: Encrypted note content for vertical scroll test</div>`).join("");
            await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
            const before = {
                scrollHeight: ed.scrollHeight,
                clientHeight: ed.clientHeight,
                innerHeight: window.innerHeight,
            };
            ed.scrollTop = 200;
            return { ...before, scrollTopAfter: ed.scrollTop };
        });
        ok(
            vScroll.scrollHeight > vScroll.clientHeight &&
            vScroll.clientHeight <= vScroll.innerHeight &&
            vScroll.scrollTopAfter > 0,
            `${cfg.label}: 50 lines trigger bounded vertical auto-scroll (scrollHeight ${vScroll.scrollHeight} > clientHeight ${vScroll.clientHeight} <= ${vScroll.innerHeight}, scrollTop=${Math.round(vScroll.scrollTopAfter)})`
        );

        // Horizontal auto-scroll: 180-char unbreakable token scrolls inside #editor without widening the page.
        const hScroll = await vp.evaluate(async () => {
            const ed = document.getElementById("editor");
            ed.innerHTML = `<div>${"W".repeat(180)}</div>`;
            await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
            const before = {
                scrollWidth: ed.scrollWidth,
                clientWidth: ed.clientWidth,
                docScrollWidth: document.documentElement.scrollWidth,
                innerWidth: window.innerWidth,
            };
            ed.scrollLeft = 120;
            return { ...before, scrollLeftAfter: ed.scrollLeft };
        });
        ok(
            hScroll.scrollWidth > hScroll.clientWidth &&
            hScroll.docScrollWidth <= hScroll.innerWidth &&
            hScroll.scrollLeftAfter > 0,
            `${cfg.label}: 180-char token triggers internal horizontal auto-scroll without page overflow (ed ${hScroll.scrollWidth} > ${hScroll.clientWidth}, doc ${hScroll.docScrollWidth} <= ${hScroll.innerWidth}, scrollLeft=${Math.round(hScroll.scrollLeftAfter)})`
        );

        ok(vp.cspViolations.length === 0 && vpErrors.length === 0, `${cfg.label}: zero CSP violations and zero pageerrors`);
        await vp.context().close();
    }

    console.log("10. CSP & runtime errors");
    ok(page.cspViolations.length === 0, "zero CSP violations" + (page.cspViolations.length ? ": " + page.cspViolations[0] : ""));
    ok(pageErrors.length === 0, "zero pageerrors" + (pageErrors.length ? ": " + pageErrors[0] : ""));

    await browser.close();
    finish();
})().catch((e) => {
    console.error("HARNESS ERROR", e);
    process.exit(2);
});
