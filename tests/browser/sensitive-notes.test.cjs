// Sensitive notes (an extra per-note password chosen when the note is created, see
// instructions/sensitive-notes.md): creating them with the padlock New / Upload
// buttons, what Drive stores (two layers from the very first write: note password
// inside, file password outside; "Sensitive" metadata), unlocking on open, saving,
// refresh, download, the password being forgotten when the page is left, failure
// handling, that ordinary / existing notes are never touched, the export CLI
// writing "<name>.sensitive" files, and the PC-only "Decrypt Sensitive File" tool
// decrypting them locally without any Drive call.
// Usage: node sensitive-notes.test.cjs <baseUrl>   (normally via ../run-all.mjs)
const {
    chromium, fs, drive, driveLog, ok, finish, newPage, modal, clickModal, login, unlockInput, onMain, logout, openSearch,
} = require("./lib/harness.cjs");
const path = require("path");
const os = require("os");
const nodeCrypto = require("crypto");
const { spawnSync } = require("child_process");
const { pathToFileURL } = require("url");
const M = require("../lib/media.cjs"); // real sample files (tests/fixtures/media)

const ROOT = path.join(__dirname, "..", "..");
const CLI = path.join(ROOT, "www", "enotesmgr-export-cli.js");
const FAKEFETCH = path.join(ROOT, "tests", "cli", "fakefetch.cjs");
const PRE_FEATURE_COMMIT = "0c53ab1"; // last commit before sensitive notes
const WORK = fs.mkdtempSync(path.join(os.tmpdir(), "enotes-sensitive-"));
// Real sample files: a picture (PNG, 200x150) and a two-page PDF.
const PNG = M.MEDIA["picture.png"].bytes;
const PDF = M.MEDIA["doc.pdf"].bytes;
const PREFIX = "<<eNotesMgr-sensitive-note-v1>>";
const LOCK = " \u{1F512}";
const NOTE_PW = "NotePass1";
const PIC_PW = "Picture#22";

function dumpDrive() {
    const file = path.join(WORK, "drive.json");
    fs.writeFileSync(file, JSON.stringify([...drive.values()]));
    return file;
}
// Run a CLI in a fresh folder; returns { code, out, dir, files: {name: Buffer} }.
function cli(cliPath, args, input, driveFile) {
    const cwd = fs.mkdtempSync(path.join(WORK, "run-"));
    const preload = driveFile ? ["-r", FAKEFETCH] : [];
    const r = spawnSync(process.execPath, [...preload, cliPath, ...args], {
        cwd, input, encoding: "utf8", env: { ...process.env, FAKE_DRIVE: driveFile || "" },
    });
    const files = {};
    const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).forEach((e) => {
        const p = path.join(d, e.name);
        if (e.isDirectory()) walk(p); else files[path.relative(cwd, p).replace(/^[^/\\]+[/\\]/, "")] = fs.readFileSync(p);
    });
    walk(cwd);
    return { code: r.status, out: (r.stdout || "") + (r.stderr || ""), dir: cwd, files };
}

(async () => {
    // The app's own crypto module, in Node, to look inside what the app stores.
    globalThis.__CRYPTO_WASM_BYTES__ = fs.readFileSync(path.join(ROOT, "www/js/crypto/crypto.wasm")).toString("base64");
    const C = await import(pathToFileURL(path.join(ROOT, "www/js/crypto/crypto.js")).href);
    await C.cryptoReady;
    const tryDec = (cipher, pw) => { try { return C.decryptData(cipher, pw); } catch { return null; } };
    const fileByName = (name) => [...drive.values()].find((f) => f.name === name);
    let FP = null; // the file password, from config.json
    const outer = (name) => C.decryptData(fileByName(name).content, FP);
    const inner = (name, pw) => tryDec(outer(name).slice(PREFIX.length), pw);
    // Exact Drive state (id, name, content, metadata) of some files.
    const snapshot = (names) => JSON.stringify(names.map((n) => { const f = fileByName(n); return [f.id, f.name, f.content, f.appProperties]; }));

    const browser = await chromium.launch();
    const page = await newPage(browser);
    const status = () => page.waitForFunction(() => { const s = document.querySelector(".status-overlay"); return !s || s.style.display === "none"; });
    const sel = () => page.inputValue("#file-select");
    const editorText = () => page.textContent("#editor");
    const optionText = (name) => page.$eval(`#file-select option[value="${name}"]`, (o) => o.textContent);
    const unlockModal = () => modal(page, "is a sensitive note");
    const fillPw = async (m, a, b) => {
        const inputs = m.locator("input[type=password]");
        await inputs.nth(0).fill(a);
        if (b !== undefined) await inputs.nth(1).fill(b);
    };
    // Open a note from the dropdown; if it is sensitive, unlock it with `pw`.
    const open = async (name, pw) => {
        await page.selectOption("#file-select", name);
        if (pw) {
            await unlockModal().waitFor();
            await fillPw(unlockModal(), pw);
            await clickModal(page, "is a sensitive note", "Unlock");
        }
        await status();
        await page.waitForFunction((n) => document.querySelector("#file-select").value === n, name);
    };
    const newNote = async (name, text) => {
        await page.click("#tb-new");
        await modal(page, "Enter a name for the new note").locator("input").fill(name);
        await clickModal(page, "Enter a name for the new note", "OK");
        await page.click("#editor"); await page.keyboard.type(text);
        await page.click("#tb-save"); await status();
    };
    const pwModal = () => modal(page, "Choose an extra password");
    // expectCreated: wait until the new note (name without extension) is selected.
    const newSensitive = async (name, pw, expectCreated = true) => {
        await page.click("#tb-new-sensitive");
        await modal(page, "new sensitive note").locator("input").fill(name);
        await clickModal(page, "new sensitive note", "OK");
        await pwModal().waitFor();
        await fillPw(pwModal(), pw, pw);
        await clickModal(page, "Choose an extra password", "Create");
        if (expectCreated) await page.waitForFunction((n) => document.querySelector("#file-select").value === n, name.replace(/\.[^.]+$/, ""));
        await status();
    };
    const uploadSensitive = async (name, mimeType, buffer, pw) => {
        const [fc] = await Promise.all([page.waitForEvent("filechooser"), page.click("#tb-upload-sensitive")]);
        await fc.setFiles({ name, mimeType, buffer });
        if (pw === null) return;
        await pwModal().waitFor();
        await fillPw(pwModal(), pw, pw);
        await clickModal(page, "Choose an extra password", "Create");
        // (The file is read before "Uploading..." shows: wait for the new note.)
        await page.waitForFunction((n) => document.querySelector("#file-select").value === n, name);
        await status();
    };

    console.log("1. Setup; ordinary notes made with the ordinary New / Upload");
    await login(page);
    await page.fill("#su-pwd", "Master123"); await page.fill("#su-pwd2", "Master123");
    await Promise.all([page.waitForEvent("download"), page.click("#su-finish")]);
    await clickModal(page, "Recovery codes downloaded", "I've saved them");
    await onMain(page);
    FP = JSON.parse(C.decryptData(fileByName("config.json").content, "Master123")).file_password;
    await newNote("plain", "nothing secret here");
    await page.setInputFiles("#hidden-upload", { name: "doc.pdf", mimeType: "application/pdf", buffer: PDF });
    await page.waitForFunction(() => document.querySelector("#file-select").value === "doc.pdf"); await status();
    ok(["plain", "doc.pdf"].every((n) => !("Sensitive" in fileByName(n).appProperties) && !outer(n).startsWith(PREFIX)),
        "ordinary New / Upload: normal notes, no 'Sensitive' metadata, no envelope");
    ok(await optionText("plain") === "plain" && await optionText("doc.pdf") === "doc.pdf", "ordinary notes are listed by name only");
    ok(await page.locator("#tb-sensitive").count() === 0, "there is no toggle: an existing note can't be made sensitive");
    const ordinary = ["plain", "doc.pdf"];
    const ordinaryBefore = snapshot(ordinary);
    // The marker typed as ordinary text can never make a note look sensitive.
    await newNote("tricky", PREFIX + "QUJD");
    await open("plain"); await open("tricky");
    await page.waitForTimeout(300);
    ok(await unlockModal().count() === 0 && (await editorText()).includes(PREFIX + "QUJD"),
        "a normal note whose text is the sensitive marker opens as a normal note");
    await page.click("#btn-edit-toggle");
    await page.click("#tb-delete"); await clickModal(page, "Move", "OK"); await status();

    console.log("2. Padlock New: a sensitive rich text note");
    await open("plain");
    await page.click("#tb-new-sensitive");
    await modal(page, "new sensitive note").locator("input").fill("plain");
    await clickModal(page, "new sensitive note", "OK");
    await clickModal(page, "Filename already exists", "OK");
    ok(true, "an existing name is refused ('Filename already exists')");
    await page.click("#tb-new-sensitive");
    await modal(page, "new sensitive note").locator("input").fill("bank.txt");
    await clickModal(page, "new sensitive note", "OK");
    await pwModal().waitFor();
    const warn = await pwModal().textContent();
    ok(warn.includes("can NOT be recovered") && warn.includes("Note Info & Actions"), "the password dialog warns: unrecoverable if forgotten and notes Note Info & Actions lifecycle controls");
    await fillPw(pwModal(), "short1", "short1");
    await clickModal(page, "Choose an extra password", "Create");
    ok((await pwModal().locator(".inline-error").textContent()).includes("at least 8"), "a password under 8 characters is refused");
    await fillPw(pwModal(), NOTE_PW, "Different1");
    await clickModal(page, "Choose an extra password", "Create");
    ok((await pwModal().locator(".inline-error").textContent()).includes("don't match"), "the two entries must match");
    await clickModal(page, "Choose an extra password", "Cancel");
    await status();
    ok(!fileByName("bank") && !fileByName("bank.txt") && await sel() === "plain", "Cancel creates nothing (still on 'plain')");
    await newSensitive("bank.txt", NOTE_PW);
    let f = fileByName("bank");
    ok(f && await sel() === "bank", "created as 'bank' (extension stripped, like New) and selected");
    ok(outer("bank").startsWith(PREFIX) && inner("bank", NOTE_PW) === "", "Drive: stored locked with the note password from the very first write");
    ok(f.appProperties.Sensitive === "yes" && f.appProperties.CreationMethod === "new" && f.appProperties.FileType === "richtext"
        && /^\d{4}-\d\d-\d\dT\d\d:\d\d$/.test(f.appProperties.DateTimeCreated), "metadata: the usual keys + Sensitive=yes");
    ok(await optionText("bank") === "bank" + LOCK, "listed as 'bank 🔒'");
    ok(await page.evaluate(() => document.activeElement && document.activeElement.id === "editor"), "caret is in the editor, like New");
    await page.keyboard.type("PIN 4242 secret");
    await page.keyboard.press("Control+s"); await status();
    let stored = outer("bank");
    ok(stored.startsWith(PREFIX) && !stored.includes("PIN 4242") && (inner("bank", NOTE_PW) || "").includes("PIN 4242 secret"),
        "Ctrl+S: saved locked with the note password; no plaintext under the file password");
    ok(tryDec(stored.slice(PREFIX.length), FP) === null && tryDec(stored.slice(PREFIX.length), "Master123") === null,
        "neither the file password nor the master password opens the inner layer");
    ok(fileByName("bank").appProperties.Sensitive === "yes", "Sensitive=yes kept on save");
    // The search list marks it the same way; typing / picking use the plain name.
    await page.click("#tb-search");
    await page.waitForSelector(".search-item");
    const searchLabels = await page.$$eval(".search-item", (lis) => lis.map((li) => li.textContent));
    ok([...searchLabels].sort().join("|") === ["bank" + LOCK, "doc.pdf", "plain"].join("|"), "search list: 'bank 🔒', 'doc.pdf', 'plain' - padlock only on the sensitive note: " + searchLabels.join(" | "));
    await page.fill(".search-input", "\u{1F512}");
    ok(await page.locator(".search-item").count() === 0, "search: the padlock is not part of the name (typing it matches nothing)");
    await page.fill(".search-input", "bank");
    ok((await page.$$eval(".search-item", (lis) => lis.map((li) => li.textContent))).join() === "bank" + LOCK, "search: typing the name finds the sensitive note");
    await page.click(".search-cancel");

    console.log("2b. Keyboard shortcuts Alt+N / Alt+U (PC)");
    const anyModal = () => page.locator(".modal-card").count();
    // Which file input a key opens. The inputs' click() is recorded instead of
    // opening real file dialogs (headless Chromium sometimes drops a file dialog
    // opened right after another one was closed - also on main).
    const chooserFor = async (keys) => {
        await page.evaluate(() => {
            window.__opened = [];
            window.__realClick = window.__realClick || HTMLInputElement.prototype.click;
            HTMLInputElement.prototype.click = function () { if (this.type === "file") window.__opened.push(this.id); else window.__realClick.call(this); };
        });
        await page.keyboard.press(keys);
        await page.waitForTimeout(300);
        return page.evaluate(() => { HTMLInputElement.prototype.click = window.__realClick; return window.__opened.join(","); });
    };
    await page.keyboard.press("Escape"); // focus out of the editor
    await page.keyboard.press("Alt+n");
    await modal(page, "new sensitive note").waitFor({ timeout: 5000 });
    ok(true, "Alt+N opens the sensitive New prompt");
    await clickModal(page, "new sensitive note", "Cancel");
    await page.keyboard.press("n");
    await modal(page, "Enter a name for the new note").waitFor({ timeout: 5000 });
    ok(await modal(page, "new sensitive note").count() === 0, "plain N still opens the ordinary New prompt");
    await clickModal(page, "Enter a name for the new note", "Cancel");
    await page.keyboard.press("Escape");
    ok(await chooserFor("Alt+u") === "hidden-upload-sensitive", "Alt+U opens the file dialog of the sensitive Upload");
    ok(await chooserFor("u") === "hidden-upload", "plain U still opens the ordinary Upload's file dialog");
    // A Mac's Option+N: e.key is an accent / dead key, e.code is still KeyN.
    await page.keyboard.press("Escape");
    await page.evaluate(() => document.body.dispatchEvent(new KeyboardEvent("keydown", { key: "Dead", code: "KeyN", altKey: true, bubbles: true, cancelable: true })));
    await modal(page, "new sensitive note").waitFor({ timeout: 5000 });
    ok(true, "Mac Option+N (dead key, code KeyN) opens it too");
    await clickModal(page, "new sensitive note", "Cancel");
    // Not while typing in the note, and not while a popup is open.
    await page.click("#editor"); await page.keyboard.press("End");
    const textBefore = await editorText();
    await page.keyboard.press("Alt+n");
    const uInEditor = await chooserFor("Alt+u");
    await page.waitForTimeout(400);
    ok(await anyModal() === 0 && uInEditor === "" && await editorText() === textBefore, "in the editor Alt+N / Alt+U do nothing (no prompt, no file dialog, text unchanged)");
    await page.keyboard.press("Escape");
    await page.click("#tb-search"); await page.waitForSelector(".search-item");
    await page.keyboard.press("Alt+n"); await page.waitForTimeout(400);
    ok(await anyModal() === 1 && await modal(page, "new sensitive note").count() === 0, "with a popup open (search) Alt+N does nothing");
    await page.click(".search-cancel");
    await page.keyboard.press("Escape");
    await page.keyboard.press("?");
    await modal(page, "Keyboard shortcuts").waitFor();
    const help = await modal(page, "Keyboard shortcuts").textContent();
    ok(help.includes("Alt + N") && help.includes("New sensitive note") && help.includes("Alt + U") && help.includes("Upload a file as a sensitive note"),
        "the ? help lists Alt + N and Alt + U");
    await clickModal(page, "Keyboard shortcuts", "Close");

    console.log("3. Opening a sensitive note (dropdown / search / Refresh) asks for its password every time");
    const selectedLabel = () => page.$eval("#file-select", (s) => s.options[s.selectedIndex].textContent);
    const searchPick = async (q) => {
        await openSearch(page);
        await page.fill(".search-input", q); await page.press(".search-input", "Enter"); await page.keyboard.press("Enter");
    };
    // `how`: "cancel" | a wrong password; the note must then NOT be shown.
    // checkHidden: the note being opened isn't already on screen.
    const abortOpen = async (how, checkHidden = true) => {
        await unlockModal().waitFor();
        if (checkHidden) ok(!(await editorText()).includes("PIN 4242"), "  nothing of the sensitive note is shown while its password is asked");
        if (how === "cancel") await clickModal(page, "is a sensitive note", "Cancel");
        else {
            await fillPw(unlockModal(), how); await clickModal(page, "is a sensitive note", "Unlock");
            await page.waitForSelector(".status-overlay .status-text:text('Wrong password')");
        }
        await status();
        await page.waitForTimeout(200);
        ok(await unlockModal().count() === 0, "  no second password prompt");
    };
    await open("plain");
    await page.selectOption("#file-select", "bank"); await abortOpen("cancel");
    ok(await sel() === "plain" && (await editorText()).includes("nothing secret"), "dropdown + Cancel: aborted, stays on the current note");
    await page.selectOption("#file-select", "bank"); await abortOpen("WrongPass9");
    ok(await sel() === "plain" && (await editorText()).includes("nothing secret"), "dropdown + wrong password: aborted ('Wrong password' flash), stays on the current note");
    await searchPick("ban"); await abortOpen("cancel");
    ok(await sel() === "plain" && (await editorText()).includes("nothing secret"), "search + Cancel: aborted, stays on the current note");
    await searchPick("ban"); await abortOpen("WrongPass9");
    ok(await sel() === "plain" && (await editorText()).includes("nothing secret"), "search + wrong password: aborted, stays on the current note");
    await open("bank", NOTE_PW);
    ok(await sel() === "bank" && (await editorText()).includes("PIN 4242 secret"), "right password: the note opens");
    ok(await selectedLabel() === "bank" + LOCK, "while it is open the selector shows 'bank 🔒'");
    await searchPick("ban"); await abortOpen("cancel", false);
    ok(await sel() === "bank" && (await editorText()).includes("PIN 4242 secret") && await selectedLabel() === "bank" + LOCK,
        "picking the open sensitive note again via Search asks again; Cancel keeps it as it was");
    await page.click("#btn-edit-toggle");
    await page.click("#editor"); await page.keyboard.press("End"); await page.keyboard.type(" DRAFT");
    await searchPick("ban");
    await clickModal(page, "Unsaved changes", "Discard"); // the usual unsaved-changes prompt comes first (Discard reverts in memory)
    await abortOpen("WrongPass9", false);
    ok(await sel() === "bank" && (await editorText()).includes("PIN 4242 secret") && !(await editorText()).includes("DRAFT"),
        "... and after Discard + wrong password, stays on 'bank' with the discarded draft reverted");
    // Refresh of the open sensitive note asks for unsaved changes first, then asks for its password.
    await page.click("#btn-edit-toggle");
    await page.click("#editor"); await page.keyboard.press("End"); await page.keyboard.type(" DRAFT");
    await page.click("#tb-refresh");
    await clickModal(page, "Unsaved changes", "Cancel");
    ok(await sel() === "bank" && (await editorText()).includes("PIN 4242 secret DRAFT"), "Refresh with unsaved edits: Cancel keeps the draft on screen");
    await page.click("#tb-refresh");
    await clickModal(page, "Unsaved changes", "Discard");
    await abortOpen("cancel", false);
    ok(await sel() === "bank" && (await editorText()).includes("PIN 4242 secret") && !(await editorText()).includes("DRAFT"),
        "Refresh asks for the password; Cancel keeps the note as it was");
    await page.click("#tb-refresh"); await abortOpen("WrongPass9", false);
    ok(await sel() === "bank" && (await editorText()).includes("PIN 4242 secret"), "Refresh + wrong password: aborted, note kept as it was");
    await page.click("#tb-refresh");
    await unlockModal().waitFor(); await fillPw(unlockModal(), NOTE_PW); await clickModal(page, "is a sensitive note", "Unlock"); await status();
    ok(await sel() === "bank" && (await editorText()).includes("PIN 4242 secret") && !(await editorText()).includes("DRAFT"),
        "Refresh + right password: reloads the saved note (the unsaved draft is dropped, as Refresh always does)");
    await open("plain");
    await searchPick("ban");
    await unlockModal().waitFor(); await fillPw(unlockModal(), NOTE_PW); await clickModal(page, "is a sensitive note", "Unlock"); await status();
    ok(await sel() === "bank" && (await editorText()).includes("PIN 4242 secret"), "search + right password: the note opens");

    console.log("4. Save / refresh / unsaved-changes prompt keep both layers");
    await page.click("#btn-edit-toggle");
    await page.click("#editor"); await page.keyboard.press("End"); await page.keyboard.type(" EDIT1");
    await page.click("#tb-save"); await status();
    ok((inner("bank", NOTE_PW) || "").includes("EDIT1") && !outer("bank").includes("EDIT1"), "Save keeps it locked with the note password");
    await page.click("#tb-save");
    await page.waitForSelector(".status-overlay .status-text:text('Nothing to save..')");
    await status();
    ok(true, "unchanged content: 'Nothing to save..' (no write)");
    await page.click("#tb-refresh");
    await unlockModal().waitFor(); await fillPw(unlockModal(), NOTE_PW); await clickModal(page, "is a sensitive note", "Unlock"); await status();
    ok((await editorText()).includes("EDIT1"), "Refresh (with the password) shows the saved edit");
    await page.click("#btn-edit-toggle");
    await page.click("#editor"); await page.keyboard.press("End"); await page.keyboard.type(" EDIT2");
    await page.selectOption("#file-select", "plain");
    await clickModal(page, "Unsaved changes", "Save"); await status();
    ok(await sel() === "plain" && (inner("bank", NOTE_PW) || "").includes("EDIT2") && !outer("bank").includes("EDIT2"), "switching notes: Save saves it, still locked");

    console.log("5. Download of an open sensitive note");
    await open("bank", NOTE_PW);
    await page.click("#tb-download");
    await clickModal(page, "will NOT be encrypted", "Cancel");
    ok(true, "a warning comes first; Cancel downloads nothing");
    const [dlBank] = await Promise.all([page.waitForEvent("download"), (async () => {
        await page.click("#tb-download"); await clickModal(page, "will NOT be encrypted", "OK");
    })()]);
    const bankHtml = fs.readFileSync(await dlBank.path());
    ok(dlBank.suggestedFilename() === "bank.html" && bankHtml.toString().includes("PIN 4242 secret EDIT1 EDIT2"), "OK downloads the readable bank.html");

    console.log("6. The note password is forgotten when the main page is left");
    await page.click("#btn-settings"); await page.click("#set-cancel");
    await page.waitForSelector("#file-select"); await status();
    await page.selectOption("#file-select", "bank"); await abortOpen("cancel");
    ok(await sel() === "" && (await editorText()) === "", "back from Settings (no note shown): an aborted open leaves no note selected");
    // Whatever Save does in this state, a sensitive note is never rewritten
    // without its note password (its password was dropped on leaving the page).
    const bankStored = fileByName("bank").content;
    await page.keyboard.press("Control+s");
    await page.waitForTimeout(600);
    if (await modal(page, "Could not save this note").count()) await clickModal(page, "Could not save this note", "OK");
    await status();
    ok(fileByName("bank").content === bankStored, "back from Settings: Save can't overwrite the sensitive note");
    await page.selectOption("#file-select", "bank");
    await unlockModal().waitFor();
    ok(true, "back from Settings: opening it asks for the password again");
    await fillPw(unlockModal(), NOTE_PW); await clickModal(page, "is a sensitive note", "Unlock"); await status();
    await logout(page);
    await login(page); await unlockInput(page, "Master123"); await onMain(page);
    ok(await optionText("bank") === "bank" + LOCK, "after logout + login it is still listed as sensitive (remembered in Drive)");
    await page.selectOption("#file-select", "bank");
    await unlockModal().waitFor();
    ok(true, "after logout + login: asked again");
    await fillPw(unlockModal(), NOTE_PW); await clickModal(page, "is a sensitive note", "Unlock"); await status();
    ok((await editorText()).includes("EDIT2"), "and it opens");

    console.log("7. Padlock Upload: a file as a sensitive note");
    await uploadSensitive("plain", "image/png", PNG, null);
    await clickModal(page, "Filename already exists", "OK");
    ok(true, "an existing name is refused ('Filename already exists')");
    await uploadSensitive("pic.png", "image/png", PNG, PIC_PW);
    f = fileByName("pic.png");
    ok(f && f.appProperties.Sensitive === "yes" && f.appProperties.CreationMethod === "upload" && f.appProperties.FileType === "image",
        "metadata: CreationMethod=upload, FileType=image (by magic number), Sensitive=yes");
    ok(outer("pic.png").startsWith(PREFIX) && (inner("pic.png", PIC_PW) || "").startsWith("data:image/png;base64,"), "Drive: the image is locked with its note password from the first write");
    ok(await page.locator("#media-viewer img").count() === 1 && await optionText("pic.png") === "pic.png" + LOCK, "shown in the image viewer, listed as 'pic.png 🔒'");
    { const l = await M.look(page); ok(M.looksOf(l) === M.expectedLook("picture.png"), `the picture really shows: it decodes at its size, byte for byte the original (${M.looksOf(l)})`); }
    await open("plain");
    await open("pic.png", PIC_PW);
    ok(await page.locator("#media-viewer img").count() === 1, "reopened with its password: the image shows");
    const [dlPic] = await Promise.all([page.waitForEvent("download"), (async () => {
        await page.click("#tb-download"); await clickModal(page, "will NOT be encrypted", "OK");
    })()]);
    ok(dlPic.suggestedFilename() === "pic.png" && Buffer.compare(fs.readFileSync(await dlPic.path()), PNG) === 0, "its download is the original image");

    console.log("8. Failures never leave a sensitive note half-protected");
    global.failUploads = true; // creating any file fails
    await newSensitive("diary", "DiaryPass1", false);
    await clickModal(page, "Could not create the note", "OK");
    global.failUploads = false;
    ok(!fileByName("diary"), "Drive create fails: nothing is created");
    await newSensitive("diary", "DiaryPass1");
    await page.keyboard.type("dear diary"); await page.click("#tb-save"); await status();
    await page.click("#editor"); await page.keyboard.press("End"); await page.keyboard.type(" more");
    global.failConfigWrite = true; // every content update fails
    await page.keyboard.press("Control+s");
    await clickModal(page, "Could not save this note", "OK");
    global.failConfigWrite = false;
    ok((inner("diary", "DiaryPass1") || "") === "dear diary", "a failed save of a sensitive note leaves the stored note as it was");

    console.log("9. Export CLI: sensitive notes come out still locked, as <name>.sensitive");
    await page.selectOption("#file-select", "plain");
    await clickModal(page, "Unsaved changes", "Discard"); // drop the unsaved " more"
    await status();
    const [dlPlain] = await Promise.all([page.waitForEvent("download"), page.click("#tb-download")]);
    const plainHtml = fs.readFileSync(await dlPlain.path());
    await logout(page);
    const driveFile = dumpDrive();
    let r = cli(CLI, ["-m", "on", "-t", "GOODTOKEN"], "Master123\n", driveFile);
    ok(r.code === 0 && Object.keys(r.files).sort().join() === "bank.sensitive,diary.sensitive,doc.pdf,pic.png.sensitive,plain.html",
        "online export: plain.html, doc.pdf + bank.sensitive, pic.png.sensitive, diary.sensitive: " + Object.keys(r.files).sort().join());
    ok(Buffer.compare(r.files["plain.html"], plainHtml) === 0 && Buffer.compare(r.files["doc.pdf"], PDF) === 0,
        "the ordinary notes are exported exactly as before (= the app's Download / the original bytes)");
    const bankSensitive = r.files["bank.sensitive"], picSensitive = r.files["pic.png.sensitive"];
    ok(bankSensitive.toString().startsWith(PREFIX) && !bankSensitive.toString().includes("PIN 4242"), "bank.sensitive holds only the note-password envelope");
    ok(r.out.includes("3 sensitive note(s)") && r.out.includes("Decrypt Sensitive File"), "the CLI says how to open them");
    const mirror = cli(CLI, ["-m", "on", "-t", "GOODTOKEN", "-x"], "", driveFile);
    const mroot = fs.readdirSync(mirror.dir).find((d) => d.startsWith("eNotes Manager_"));
    const off = cli(CLI, ["-m", "off", "-c", path.join(mirror.dir, mroot, "Config", "config.json"), "-d", path.join(mirror.dir, mroot, "Entries")], "Master123\n");
    ok(off.code === 0 && Buffer.compare(off.files["bank.sensitive"], bankSensitive) === 0 && Buffer.compare(off.files["plain.html"], plainHtml) === 0,
        "offline export (from the -x mirror, no Drive metadata) gives the same files");
    const mirrorBank = fs.readFileSync(path.join(mirror.dir, mroot, "Entries", "bank"), "utf8");
    // An export CLI from before this feature (already downloaded by the user).
    const oldCliPath = path.join(WORK, "old-cli.js");
    const g = spawnSync("git", ["-C", ROOT, "show", `${PRE_FEATURE_COMMIT}:www/enotesmgr-export-cli.js`], { maxBuffer: 64 * 1024 * 1024 });
    ok(g.status === 0, "read the pre-feature export CLI from git (" + PRE_FEATURE_COMMIT + ")");
    fs.writeFileSync(oldCliPath, g.stdout);
    const old = cli(oldCliPath, ["-m", "on", "-t", "GOODTOKEN"], "Master123\n", driveFile);
    ok(old.code === 0 && old.files["bank.html"] && old.files["bank.html"].toString().includes(PREFIX) && !old.files["bank.html"].toString().includes("PIN 4242"),
        "an older CLI exports it as bank.html wrapping the (still locked) envelope");

    console.log("10. 'Decrypt Sensitive File' (PC menu): local decrypt, no Drive");
    await login(page); await unlockInput(page, "Master123"); await onMain(page);
    await open("plain");
    const tool = async (name, buffer, pw, { wrongFirst = false, expectNotSensitive = false } = {}) => {
        await page.click("#btn-more");
        const item = page.locator('[data-action="decrypt-sensitive"]');
        await item.waitFor();
        const label = (await item.textContent()).trim();
        const [fc] = await Promise.all([page.waitForEvent("filechooser"), item.click()]);
        await fc.setFiles({ name, mimeType: "application/octet-stream", buffer });
        if (expectNotSensitive) { await clickModal(page, "is not a sensitive note", "OK"); return { label }; }
        const m = modal(page, "Enter the password of the sensitive note");
        await m.waitFor();
        if (wrongFirst) {
            await fillPw(m, "WrongPass9"); await clickModal(page, "Enter the password of the sensitive note", "Decrypt"); await status();
            await m.waitFor();
            ok((await m.locator(".inline-error").textContent()).includes("Wrong password"), `  ${name}: wrong password asks again`);
        }
        await fillPw(m, pw);
        const [d] = await Promise.all([page.waitForEvent("download"), clickModal(page, "Enter the password of the sensitive note", "Decrypt")]);
        return { label, name: d.suggestedFilename(), bytes: fs.readFileSync(await d.path()) };
    };
    const callsBefore = driveLog.length;
    let got = await tool("bank.sensitive", bankSensitive, NOTE_PW, { wrongFirst: true });
    ok(got.label === "Decrypt Sensitive File", "the menu item is labelled 'Decrypt Sensitive File'");
    ok(got.name === "bank.html" && Buffer.compare(got.bytes, bankHtml) === 0, "bank.sensitive -> bank.html, byte-for-byte the app's own Download of the note");
    got = await tool("pic.png.sensitive", picSensitive, PIC_PW);
    ok(got.name === "pic.png" && Buffer.compare(got.bytes, PNG) === 0, "pic.png.sensitive -> pic.png, the original image");
    got = await tool("bank.html", old.files["bank.html"], NOTE_PW);
    ok(got.name === "bank.html" && Buffer.compare(got.bytes, bankHtml) === 0, "an older CLI's bank.html export also decrypts to the same bank.html");
    await tool("plain.html", plainHtml, null, { expectNotSensitive: true });
    ok(true, "a file that isn't a sensitive note is refused with a message");
    await tool("bank", Buffer.from(mirrorBank), null, { expectNotSensitive: true });
    ok(true, "a still-encrypted -x mirror file is refused with a message (needs the master password too)");
    ok(driveLog.length === callsBefore, "the tool made no Google Drive calls at all");
    ok(await sel() === "plain" && (await editorText()).includes("nothing secret"), "the open note is unaffected by the tool");

    console.log("11. The padlock always shows while a sensitive note is open; tampering is refused");
    await open("plain");
    // A sensitive note whose 'Sensitive' metadata is missing (e.g. made by an
    // earlier test build): still asks for its password, shows the padlock while
    // open, and gets its metadata back on its next save.
    delete fileByName("diary").appProperties.Sensitive;
    await logout(page); await login(page); await unlockInput(page, "Master123"); await onMain(page);
    ok(await optionText("diary") === "diary", "metadata mark missing: listed without the padlock before it is opened");
    await open("diary", "DiaryPass1");
    ok(await selectedLabel() === "diary" + LOCK && (await editorText()).includes("dear diary"), "opened with its password: shown as 'diary 🔒'");
    await page.click("#btn-edit-toggle");
    await page.click("#editor"); await page.keyboard.press("End"); await page.keyboard.type("!"); await page.click("#tb-save"); await status();
    ok(fileByName("diary").appProperties.Sensitive === "yes" && (inner("diary", "DiaryPass1") || "").includes("dear diary!"), "its next save stores Sensitive=yes again (still locked)");
    // A note created sensitive whose content was replaced by an unlocked one
    // (outside the app) is never shown or saved as a normal note.
    await open("plain");
    const realBank = fileByName("bank").content;
    fileByName("bank").content = C.encryptData("<div>fake</div>", FP);
    await page.selectOption("#file-select", "bank");
    await clickModal(page, "no longer locked", "OK"); await status();
    ok(await sel() === "plain" && (await editorText()).includes("nothing secret"), "created sensitive but no longer locked: refused, stays on the current note");
    fileByName("bank").content = realBank;

    console.log("12. Mobile: padlock buttons work, the PC-only tool is not offered");
    const mob = await newPage(browser, { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
    await login(mob); await unlockInput(mob, "Master123"); await onMain(mob);
    ok(await mob.isVisible("#tb-new-sensitive") && await mob.isVisible("#tb-upload-sensitive"), "mobile: padlock New / Upload buttons shown");
    await mob.keyboard.press("Alt+n"); await mob.waitForTimeout(400);
    ok(await mob.locator(".modal-card").count() === 0, "mobile: no keyboard shortcuts (Alt+N does nothing)");
    await mob.selectOption("#file-select", "diary");
    await modal(mob, "is a sensitive note").waitFor();
    await modal(mob, "is a sensitive note").locator("input[type=password]").fill("DiaryPass1");
    await clickModal(mob, "is a sensitive note", "Unlock");
    await mob.waitForFunction(() => document.querySelector("#editor").textContent.includes("dear diary"));
    ok(true, "mobile: a sensitive note unlocks");
    await mob.click("#btn-more");
    await mob.waitForSelector(".drawer");
    ok(await mob.locator('[data-action="decrypt-sensitive"]').count() === 0, "mobile: no 'Decrypt Sensitive File' in the menu");

    console.log("13. Existing / ordinary notes were never touched");
    ok(snapshot(ordinary) === ordinaryBefore, "plain and doc.pdf: Drive id, name, content and metadata byte-for-byte unchanged after everything above");

    console.log("14. Convert Existing Notes to/from Sensitive Notes & Change Note Password (PC + Mobile + Uploads + Scratchpad + Offline + CLI)");
    const sha256Buf = (buf) => nodeCrypto.createHash("sha256").update(buf).digest("hex");
    const readDriveSettings = () => {
        const sf = fileByName("settings.json");
        return sf ? JSON.parse(C.decryptData(sf.content, FP)) : {};
    };
    const dumpAllIndexedDb = (p) => p.evaluate(async () => {
        const dbs = typeof indexedDB.databases === "function" ? await indexedDB.databases().catch(() => []) : [];
        if (dbs.length && !dbs.some((d) => d.name === "enotesmgr-vault")) return "";
        return new Promise((resolve) => {
            const req = indexedDB.open("enotesmgr-vault");
            req.onerror = () => resolve("");
            req.onsuccess = async () => {
                const db = req.result;
                try {
                    const out = [];
                    for (const name of Array.from(db.objectStoreNames)) {
                        const rows = await new Promise((res) => {
                            try {
                                const tx = db.transaction(name, "readonly");
                                const st = tx.objectStore(name);
                                const list = [];
                                const c = st.openCursor();
                                c.onsuccess = (ev) => {
                                    const cur = ev.target.result;
                                    if (!cur) return res(list);
                                    try { list.push(JSON.stringify(cur.value)); } catch { list.push(String(cur.value)); }
                                    cur.continue();
                                };
                                c.onerror = () => res(list);
                            } catch { res([]); }
                        });
                        out.push(name + ":" + rows.join(","));
                    }
                    resolve(out.join("\n"));
                } finally {
                    db.close();
                }
            };
        });
    });

    // Trust desktop browser so IndexedDB offline cache is actively exercised during conversion + offline guard tests
    await page.click("#btn-settings");
    await page.waitForSelector("#btn-trust-sync");
    await status();
    await page.click("#btn-trust-sync");
    await page.waitForSelector("#btn-forget-device:not([hidden])", { timeout: 15000 });
    await status();
    await page.click("#set-cancel");
    await page.waitForSelector("#file-select");
    await status();

    // 14A. Written Note (with unsaved edits + pin + tag + expiry) -> Convert to Sensitive Note
    await newNote("conv-text", "Initial body secret-alpha");
    await page.click("#btn-note-info");
    await page.waitForSelector("#btn-info-pin");
    await page.click("#btn-info-pin");
    await page.waitForFunction(() => document.querySelector("#btn-info-pin")?.classList.contains("is-pinned"));
    await page.fill("#info-tag-input", "VaultTag");
    await page.click("#btn-info-add-tag");
    await page.waitForFunction(() => (document.querySelector(".info-tags-list")?.textContent || "").includes("VaultTag"));
    await page.fill("#info-expiry-date", "2029-06-15");
    await page.fill("#info-expiry-label", "Renewal");
    await page.click("#btn-info-add-expiry");
    await page.waitForFunction(() => (document.querySelector("#info-expiry-list")?.textContent || "").includes("2029-06-15"));
    await clickModal(page, "Note Info & Actions", "Close");

    const origConvFile = fileByName("conv-text");
    const origConvId = origConvFile.id;
    const origConvCreated = origConvFile.appProperties.DateTimeCreated;

    // Make unsaved edits in Edit mode (do NOT press Save!)
    if (!(await page.locator("#editor-wrap.is-editing").count())) {
        await page.click("#btn-edit-toggle");
    }
    await page.click("#editor");
    await page.keyboard.press("End");
    await page.keyboard.type(" UNSAVED-CONV-999");

    // Open Note Info & Actions -> Convert to Sensitive Note
    await page.click("#btn-note-info");
    await page.waitForSelector("#info-sensitivity-section");
    ok(await page.isVisible("#btn-convert-to-sensitive") && !(await page.isDisabled("#btn-convert-to-sensitive")),
        "14A: Note Info shows enabled Convert to Sensitive Note button for normal rich-text note");
    await page.click("#btn-convert-to-sensitive");
    await page.waitForSelector("#note-sensitivity-modal");
    const toSensText = await page.textContent("#note-sensitivity-modal");
    ok(toSensText.includes("Previous Versions") && toSensText.includes("can NOT be recovered"),
        "14A: Convert to Sensitive modal warns about Previous Versions removal and unrecoverable password");

    // Show/Hide password toggle check
    await page.click("#btn-sens-toggle-pw");
    ok((await page.getAttribute("#sens-new-pwd", "type")) === "text" &&
        (await page.getAttribute("#btn-sens-toggle-pw", "aria-pressed")) === "true",
        "14A: Show/Hide toggle reveals password fields and sets aria-pressed='true'");
    await page.click("#btn-sens-toggle-pw");
    ok((await page.getAttribute("#sens-new-pwd", "type")) === "password" &&
        (await page.getAttribute("#btn-sens-toggle-pw", "aria-pressed")) === "false",
        "14A: Show/Hide toggle hides password fields again");

    // Validation: < 8 chars & mismatch
    await page.fill("#sens-new-pwd", "short1");
    await page.fill("#sens-confirm-pwd", "short1");
    await clickModal(page, "Convert to Sensitive Note", "Convert to Sensitive");
    ok((await page.textContent("#sens-error")).includes("at least 8") && await page.isVisible("#note-sensitivity-modal"),
        "14A: Convert to Sensitive refuses passwords shorter than 8 characters inline");

    await page.fill("#sens-new-pwd", "ConvPass1!");
    await page.fill("#sens-confirm-pwd", "Different1!");
    await clickModal(page, "Convert to Sensitive Note", "Convert to Sensitive");
    ok((await page.textContent("#sens-error")).includes("don't match") && await page.isVisible("#note-sensitivity-modal"),
        "14A: Convert to Sensitive refuses mismatched passwords inline");

    // Valid conversion
    await page.fill("#sens-new-pwd", "ConvPass1!");
    await page.fill("#sens-confirm-pwd", "ConvPass1!");
    await clickModal(page, "Convert to Sensitive Note", "Convert to Sensitive");
    await page.waitForSelector("#note-sensitivity-modal", { state: "detached" });
    await status();

    const sensConvFile = fileByName("conv-text");
    const sensSettings = readDriveSettings();
    ok(sensConvFile && sensConvFile.id !== origConvId && !drive.has(origConvId) && (sensConvFile.revisions || []).length === 1,
        "14A: Clean-slate replacement created new Drive file, permanently deleted old Drive file (0 unprotected revisions remain)");
    ok(sensConvFile.appProperties.Sensitive === "yes" && sensConvFile.appProperties.DateTimeCreated === origConvCreated &&
        sensConvFile.appProperties.CreationMethod === "new" && sensConvFile.appProperties.FileType === "richtext",
        "14A: Converted note metadata has Sensitive='yes' while preserving DateTimeCreated, CreationMethod, FileType");
    ok(outer("conv-text").startsWith(PREFIX) && !outer("conv-text").includes("UNSAVED-CONV-999") &&
        (inner("conv-text", "ConvPass1!") || "").includes("Initial body secret-alpha") &&
        (inner("conv-text", "ConvPass1!") || "").includes("UNSAVED-CONV-999"),
        "14A: Drive file is double-encrypted with unsaved edits preserved inside inner layer");
    ok((sensSettings.pinned_ids || []).includes(sensConvFile.id) && !(sensSettings.pinned_ids || []).includes(origConvId) &&
        (sensSettings.note_tags?.[sensConvFile.id] || []).includes("VaultTag") && !(origConvId in (sensSettings.note_tags || {})) &&
        (sensSettings.note_expiries?.[sensConvFile.id] || []).some((e) => e.date === "2029-06-15") && !(origConvId in (sensSettings.note_expiries || {})),
        "14A: settings.json atomically remapped pin, tag, and expiry from oldId to newId");
    ok(await sel() === "conv-text" && (await optionText("conv-text")).includes(LOCK) && (await editorText()).includes("UNSAVED-CONV-999"),
        "14A: Note stays open with lock badge and preserved edits immediately after conversion");

    // Verify RAM full-text search & raw IndexedDB contain zero plaintext
    await page.click("#tb-search");
    await page.waitForSelector("#btn-ram-fulltext");
    await page.click("#btn-ram-fulltext");
    await page.fill(".search-input", "UNSAVED-CONV-999");
    await page.waitForTimeout(500);
    const ramSensHits = await page.$$eval(".search-item", (lis) => lis.map((li) => li.textContent));
    ok(ramSensHits.length === 0, "14A: RAM full-text search scrubbed converted Sensitive note (0 matches)");
    await page.click(".search-cancel");

    const idbDumpAfterSens = await dumpAllIndexedDb(page);
    ok(!idbDumpAfterSens.includes("UNSAVED-CONV-999") && !idbDumpAfterSens.includes("secret-alpha"),
        "14A: Raw IndexedDB contains zero plaintext after conversion to Sensitive Note");

    // Switch away (must NOT ask Unsaved changes) and re-open requiring new password
    await open("plain");
    await page.selectOption("#file-select", "conv-text");
    await abortOpen("WrongPass9");
    ok(await sel() === "plain", "14A: Wrong password refuses to unlock converted Sensitive note");
    await open("conv-text", "ConvPass1!");
    ok((await editorText()).includes("Initial body secret-alpha UNSAVED-CONV-999"),
        "14A: Right password unlocks converted Sensitive note with unsaved edits intact");

    // 14B. Change Note Password
    await page.click("#btn-note-info");
    await page.waitForSelector("#btn-change-note-password");
    ok(await page.isVisible("#btn-change-note-password") && await page.isVisible("#btn-convert-to-normal"),
        "14B: Note Info shows Change Note Password and Convert to Normal Note on unlocked Sensitive note");
    await page.click("#btn-change-note-password");
    await page.waitForSelector("#note-sensitivity-modal");

    const beforeChangeId = fileByName("conv-text").id;
    await page.fill("#sens-current-pwd", "WrongCur9!");
    await page.fill("#sens-new-pwd", "RotatedPw2#");
    await page.fill("#sens-confirm-pwd", "RotatedPw2#");
    await clickModal(page, "Change Note Password", "Update Password");
    await page.waitForFunction(() => (document.querySelector("#sens-error")?.textContent || "").includes("incorrect"));
    ok(await page.isVisible("#note-sensitivity-modal") && fileByName("conv-text").id === beforeChangeId,
        "14B: Wrong current password rejected inline without closing modal or modifying Drive");

    await page.fill("#sens-current-pwd", "ConvPass1!");
    await page.fill("#sens-new-pwd", "ConvPass1!");
    await page.fill("#sens-confirm-pwd", "ConvPass1!");
    await clickModal(page, "Change Note Password", "Update Password");
    await page.waitForFunction(() => (document.querySelector("#sens-error")?.textContent || "").includes("different"));
    ok(await page.isVisible("#note-sensitivity-modal"), "14B: Same password as current is rejected inline");

    await page.fill("#sens-current-pwd", "ConvPass1!");
    await page.fill("#sens-new-pwd", "RotatedPw2#");
    await page.fill("#sens-confirm-pwd", "RotatedPw2#");
    await clickModal(page, "Change Note Password", "Update Password");
    await page.waitForSelector("#note-sensitivity-modal", { state: "detached" });
    await status();

    const afterChangeFile = fileByName("conv-text");
    ok(afterChangeFile && afterChangeFile.id !== beforeChangeId && !drive.has(beforeChangeId),
        "14B: Change Note Password replaced Drive file and permanently deleted old-password Drive file");
    ok(inner("conv-text", "ConvPass1!") === null && (inner("conv-text", "RotatedPw2#") || "").includes("UNSAVED-CONV-999"),
        "14B: Old note password no longer decrypts; new password decrypts cleanly");

    await open("plain");
    await page.selectOption("#file-select", "conv-text");
    await abortOpen("ConvPass1!");
    await open("conv-text", "RotatedPw2#");
    ok((await editorText()).includes("UNSAVED-CONV-999"), "14B: Re-opening rejects old password and unlocks with rotated password");

    // 14C. Convert to Normal Note
    await page.click("#btn-note-info");
    await page.waitForSelector("#btn-convert-to-normal");
    await page.click("#btn-convert-to-normal");
    await page.waitForSelector("#note-sensitivity-modal");

    const beforeNormalId = fileByName("conv-text").id;
    await page.fill("#sens-current-pwd", "WrongCur9!");
    await clickModal(page, "Convert to Normal Note", "Convert to Normal");
    await page.waitForFunction(() => (document.querySelector("#sens-error")?.textContent || "").includes("incorrect"));
    ok(await page.isVisible("#note-sensitivity-modal") && fileByName("conv-text").id === beforeNormalId,
        "14C: Convert to Normal rejects wrong current password inline and leaves Drive untouched");

    await page.fill("#sens-current-pwd", "RotatedPw2#");
    await clickModal(page, "Convert to Normal Note", "Convert to Normal");
    await page.waitForSelector("#note-sensitivity-modal", { state: "detached" });
    await status();

    const normalConvFile = fileByName("conv-text");
    const normalSettings = readDriveSettings();
    ok(normalConvFile && normalConvFile.id !== beforeNormalId && !drive.has(beforeNormalId) &&
        !("Sensitive" in normalConvFile.appProperties) && !outer("conv-text").startsWith(PREFIX) &&
        outer("conv-text").includes("UNSAVED-CONV-999"),
        "14C: Convert to Normal deleted old Drive file, stripped Sensitive metadata & envelope");
    ok((normalSettings.pinned_ids || []).includes(normalConvFile.id) &&
        (normalSettings.note_tags?.[normalConvFile.id] || []).includes("VaultTag") &&
        (normalSettings.note_expiries?.[normalConvFile.id] || []).some((e) => e.date === "2029-06-15"),
        "14C: Pin, tag, and expiry preserved across Sensitive -> Normal conversion");
    ok(!(await optionText("conv-text")).includes(LOCK), "14C: Padlock removed from dropdown label");

    // Verify RAM full-text search finds it again
    await page.click("#tb-search");
    await page.waitForSelector("#btn-ram-fulltext");
    await page.click("#btn-ram-fulltext");
    await page.fill(".search-input", "UNSAVED-CONV-999");
    await page.waitForFunction(() =>
        Array.from(document.querySelectorAll(".search-item")).some((el) => (el.textContent || "").includes("conv-text"))
    );
    ok(true, "14C: RAM full-text search re-enabled after converting back to Normal Note");
    await page.click(".search-cancel");

    await open("plain");
    await open("conv-text");
    ok(await unlockModal().count() === 0 && (await editorText()).includes("UNSAVED-CONV-999"),
        "14C: Re-opening converted Normal note requires no password prompt");

    // 14D. Uploaded file notes: PNG image AND generic binary (.bin) via #btn-media-info
    const BIN_PAYLOAD = Buffer.from([0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33, 0x99, 0xaa, 0xbb, 0xcc, 0x42, 0x7f]);
    const PNG_SHA = sha256Buf(PNG);
    const BIN_SHA = sha256Buf(BIN_PAYLOAD);

    const testMediaLifecycle = async (fileName, mimeType, bytes, expectedSha, pw1, pw2) => {
        await page.setInputFiles("#hidden-upload", { name: fileName, mimeType, buffer: bytes });
        await page.waitForFunction((n) => document.querySelector("#file-select").value === n, fileName);
        await status();
        const origId = fileByName(fileName).id;
        const origFileType = fileByName(fileName).appProperties.FileType;

        // Normal -> Sensitive via #btn-media-info
        await page.waitForSelector("#btn-media-info");
        await page.click("#btn-media-info");
        await page.waitForSelector("#btn-convert-to-sensitive");
        await page.click("#btn-convert-to-sensitive");
        await page.waitForSelector("#note-sensitivity-modal");
        await page.fill("#sens-new-pwd", pw1);
        await page.fill("#sens-confirm-pwd", pw1);
        await clickModal(page, "Convert to Sensitive Note", "Convert to Sensitive");
        await page.waitForSelector("#note-sensitivity-modal", { state: "detached" });
        await status();

        const sensId = fileByName(fileName).id;
        ok(sensId !== origId && !drive.has(origId) &&
            fileByName(fileName).appProperties.Sensitive === "yes" &&
            fileByName(fileName).appProperties.CreationMethod === "upload" &&
            fileByName(fileName).appProperties.FileType === origFileType &&
            outer(fileName).startsWith(PREFIX),
            `14D (${fileName}): uploaded file converted to Sensitive preserving FileType=${origFileType} & deleting old Drive file`);

        // Lock/unlock + Download SHA-256 check
        await open("plain");
        await open(fileName, pw1);
        const [dlSens] = await Promise.all([page.waitForEvent("download"), (async () => {
            await page.click("#tb-download");
            await clickModal(page, "will NOT be encrypted", "OK");
        })()]);
        ok(sha256Buf(fs.readFileSync(await dlSens.path())) === expectedSha,
            `14D (${fileName}): unlocked Sensitive upload downloads with identical SHA-256`);

        // Change password
        await page.click("#btn-media-info");
        await page.waitForSelector("#btn-change-note-password");
        await page.click("#btn-change-note-password");
        await page.waitForSelector("#note-sensitivity-modal");
        await page.fill("#sens-current-pwd", pw1);
        await page.fill("#sens-new-pwd", pw2);
        await page.fill("#sens-confirm-pwd", pw2);
        await clickModal(page, "Change Note Password", "Update Password");
        await page.waitForSelector("#note-sensitivity-modal", { state: "detached" });
        await status();
        const rotId = fileByName(fileName).id;
        ok(rotId !== sensId && !drive.has(sensId) && inner(fileName, pw1) === null && inner(fileName, pw2) !== null,
            `14D (${fileName}): uploaded Sensitive note password changed cleanly`);

        // Convert back to Normal
        await page.click("#btn-media-info");
        await page.waitForSelector("#btn-convert-to-normal");
        await page.click("#btn-convert-to-normal");
        await page.waitForSelector("#note-sensitivity-modal");
        await page.fill("#sens-current-pwd", pw2);
        await clickModal(page, "Convert to Normal Note", "Convert to Normal");
        await page.waitForSelector("#note-sensitivity-modal", { state: "detached" });
        await status();
        const normId = fileByName(fileName).id;
        ok(normId !== rotId && !drive.has(rotId) && !("Sensitive" in fileByName(fileName).appProperties) && !outer(fileName).startsWith(PREFIX),
            `14D (${fileName}): uploaded file converted back to Normal cleanly`);

        await open("plain");
        await open(fileName);
        const [dlNorm] = await Promise.all([page.waitForEvent("download"), page.click("#tb-download")]);
        ok(sha256Buf(fs.readFileSync(await dlNorm.path())) === expectedSha,
            `14D (${fileName}): converted-back Normal upload downloads with identical SHA-256`);
    };

    await testMediaLifecycle("conv-pic.png", "image/png", PNG, PNG_SHA, "MediaPw1!", "MediaPw2@");
    await testMediaLifecycle("payload.bin", "application/octet-stream", BIN_PAYLOAD, BIN_SHA, "BinPass1!", "BinPass2@");

    // 14E. Quick Scratchpad -> Convert to Sensitive (Detachment + Fresh "Scratchpad 2")
    await page.click("#btn-more");
    await page.waitForSelector("#menu-scratchpad");
    await page.click("#menu-scratchpad");
    await page.waitForFunction(() => document.querySelector("#file-select").value === "Scratchpad");
    await status();
    await page.keyboard.type("scratch secret note");
    await page.click("#tb-save");
    await status();
    const spOrigId = fileByName("Scratchpad").id;

    // Explicitly designate "Scratchpad" in Settings so scratchpad_note_id is written to settings.json
    await page.click("#btn-settings");
    await page.waitForSelector(`#set-scratchpad-note option[value="${spOrigId}"]`, { state: "attached", timeout: 15000 });
    await status();
    await page.selectOption("#set-scratchpad-note", spOrigId);
    await page.click("#set-save");
    await page.waitForSelector("#file-select");
    await status();
    ok(readDriveSettings().scratchpad_note_id === spOrigId, "14E: scratchpad_note_id set in Drive settings.json");

    await open("Scratchpad");
    await page.click("#btn-note-info");
    await page.waitForSelector("#btn-convert-to-sensitive");
    await page.click("#btn-convert-to-sensitive");
    await page.waitForSelector("#note-sensitivity-modal");
    const spWarnVisible = await page.isVisible(".sensitivity-scratchpad-notice");
    const spWarnText = spWarnVisible ? await page.textContent(".sensitivity-scratchpad-notice") : "";
    ok(spWarnVisible && spWarnText.includes("Quick Scratchpad"),
        "14E: Convert to Sensitive displays Quick Scratchpad detachment warning callout");

    await page.fill("#sens-new-pwd", "ScratchPw1!");
    await page.fill("#sens-confirm-pwd", "ScratchPw1!");
    await clickModal(page, "Convert to Sensitive Note", "Convert to Sensitive");
    await page.waitForSelector("#note-sensitivity-modal", { state: "detached" });
    await status();

    ok(!("scratchpad_note_id" in readDriveSettings()) &&
        fileByName("Scratchpad").appProperties.Sensitive === "yes" &&
        !drive.has(spOrigId),
        "14E: Converting Quick Scratchpad to Sensitive clears scratchpad_note_id and replaces Drive file");

    // Invoking Quick Scratchpad again cleanly creates fresh normal "Scratchpad 2"
    await page.click("#btn-more");
    await page.waitForSelector("#menu-scratchpad");
    await page.click("#menu-scratchpad");
    await page.waitForFunction(() => document.querySelector("#file-select").value === "Scratchpad 2");
    await status();
    ok(fileByName("Scratchpad 2") && !("Sensitive" in fileByName("Scratchpad 2").appProperties) &&
        fileByName("Scratchpad").appProperties.Sensitive === "yes",
        "14E: Next Quick Scratchpad capture cleanly creates fresh normal 'Scratchpad 2' while 'Scratchpad' stays Sensitive");

    // 14F. Export CLI interoperability on converted notes
    const convDriveFile = dumpDrive();
    const convCli = cli(CLI, ["-m", "on", "-t", "GOODTOKEN"], "Master123\n", convDriveFile);
    const spExport = convCli.files["Scratchpad.sensitive"];
    const convTextExport = convCli.files["conv-text.html"];
    const binExport = convCli.files["payload.bin"];
    ok(convCli.code === 0 && Boolean(spExport) && spExport.toString().startsWith(PREFIX) &&
        (tryDec(spExport.toString().slice(PREFIX.length), "ScratchPw1!") || "").includes("scratch secret note"),
        "14F: Export CLI exports converted Sensitive note as Scratchpad.sensitive and decrypts cleanly");
    ok(Boolean(convTextExport) && !("conv-text.sensitive" in convCli.files) &&
        convTextExport.toString().includes("UNSAVED-CONV-999") &&
        Boolean(binExport) && !("payload.bin.sensitive" in convCli.files) &&
        sha256Buf(binExport) === BIN_SHA,
        "14F: Export CLI exports converted-back Normal text & binary notes cleanly without .sensitive");

    // 14G. Offline Guard (both Normal and unlocked Sensitive notes disable sensitivity buttons when offline)
    await page.click("#btn-sync-offline");
    await page.waitForFunction(() => document.querySelector("#btn-sync-offline")?.getAttribute("aria-busy") === "false", null, { timeout: 15000 });
    await status();
    drive.offline = true;
    drive.gisOffline = true;
    await page.reload();
    await page.waitForSelector("#mp-offline-badge");
    await unlockInput(page, "Master123");
    await onMain(page);
    await status();

    await open("conv-text");
    await page.click("#btn-note-info");
    await page.waitForSelector("#btn-convert-to-sensitive");
    ok(await page.isDisabled("#btn-convert-to-sensitive"),
        "14G: Offline mode disables Convert to Sensitive Note button in Note Info");
    await clickModal(page, "Note Info & Actions", "Close");

    await open("Scratchpad", "ScratchPw1!");
    await page.click("#btn-note-info");
    await page.waitForSelector("#btn-change-note-password");
    ok((await page.isDisabled("#btn-change-note-password")) && (await page.isDisabled("#btn-convert-to-normal")),
        "14G: Offline mode disables Change Note Password and Convert to Normal Note buttons in Note Info");
    await clickModal(page, "Note Info & Actions", "Close");
    drive.offline = false;
    drive.gisOffline = false;

    // 14H. Mobile viewport (390x844) end-to-end conversion + zero horizontal overflow
    const mob2 = await newPage(browser, { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
    const mob2Status = () => mob2.waitForFunction(() => { const s = document.querySelector(".status-overlay"); return !s || s.style.display === "none"; });
    await login(mob2);
    await unlockInput(mob2, "Master123");
    await onMain(mob2);
    await mob2Status();
    await mob2.selectOption("#file-select", "conv-text");
    await mob2.waitForFunction(() => (document.querySelector("#editor")?.textContent || "").includes("UNSAVED-CONV-999"));
    await mob2Status();
    await mob2.waitForSelector("#btn-note-info:not([hidden])");
    await mob2.click("#btn-note-info");
    await mob2.waitForSelector("#btn-convert-to-sensitive");
    const mobInfoOverflow = await mob2.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth + 1);
    ok(!mobInfoOverflow, "14H: Mobile (390x844) Note Info & Actions with Sensitive Protection has zero horizontal overflow");
    await mob2.click("#btn-convert-to-sensitive");
    await mob2.waitForSelector("#note-sensitivity-modal");
    const mobModalOverflow = await mob2.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth + 1);
    ok(!mobModalOverflow, "14H: Mobile (390x844) sensitivity modal has zero horizontal overflow");
    await mob2.fill("#sens-new-pwd", "MobPass1!");
    await mob2.fill("#sens-confirm-pwd", "MobPass1!");
    await clickModal(mob2, "Convert to Sensitive Note", "Convert to Sensitive");
    await mob2.waitForSelector("#note-sensitivity-modal", { state: "detached" });
    await mob2Status();
    ok(fileByName("conv-text").appProperties.Sensitive === "yes" && (inner("conv-text", "MobPass1!") || "").includes("UNSAVED-CONV-999"),
        "14H: Mobile (390x844) Convert to Sensitive Note works end-to-end");
    await mob2.click("#btn-note-info");
    await mob2.waitForSelector("#btn-convert-to-normal");
    await mob2.click("#btn-convert-to-normal");
    await mob2.waitForSelector("#note-sensitivity-modal");
    await mob2.fill("#sens-current-pwd", "MobPass1!");
    await clickModal(mob2, "Convert to Normal Note", "Convert to Normal");
    await mob2.waitForSelector("#note-sensitivity-modal", { state: "detached" });
    await mob2Status();
    ok(!("Sensitive" in fileByName("conv-text").appProperties),
        "14H: Mobile (390x844) Convert to Normal Note works end-to-end");

    await browser.close();
    fs.rmSync(WORK, { recursive: true, force: true });
    finish();
})().catch((e) => {
    console.error("HARNESS ERROR", e);
    try { fs.rmSync(WORK, { recursive: true, force: true }); } catch {}
    process.exit(2);
});
