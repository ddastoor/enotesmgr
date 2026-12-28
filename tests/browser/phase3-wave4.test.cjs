// Phase 3 Wave 4 end-to-end Playwright suite:
// 1. Manifest check: Web Share Target (#1) & top-3 Android Home Screen Shortcuts (#11) with valid icons
// 2. #q=<domain> URL Deep-Link (#12): immediate hash scrub before unlock, pre-filled Search after unlock,
//    and live hashchange while already unlocked
// 3. Home Screen Shortcuts (#11): #action=pwgen (zero auth bypass -> Password Generator after unlock),
//    #action=new, and #action=search
// 4. Settings Browser Companion & 1-Click Bookmarklet Generator (#12): dynamic href + Copy Bookmarklet
// 5. Web Share Target (#1): real SW POST ./share-target (multipart/form-data with title/text/url/PNG),
//    303 redirect to ./#share=<id>, zero Cache Storage persistence (enotesmgr-shell-v*),
//    zero auth bypass, XSS-safe #share-target-modal, Create New Encrypted Note + Append to Existing Note,
//    ciphertext audit on Drive, and single-read 404 purge
// 6. Zero CSP violations & zero pageerrors
// Usage: node phase3-wave4.test.cjs [baseUrl]   (normally via ../run-all.mjs)

const path = require("path");
const { pathToFileURL } = require("url");
const M = require("../lib/media.cjs");

const ROOT = path.join(__dirname, "..", "..");
const MASTER_PW = "Master123";
const PNG = M.MEDIA["picture.png"];

(async () => {
    let ownedServer = null;
    if (!process.argv[2]) {
        const { startServer } = await import(pathToFileURL(path.join(ROOT, "tests/lib/serve.mjs")).href);
        ownedServer = await startServer({ root: ROOT, dir: path.join(ROOT, "www") });
        process.argv[2] = ownedServer.url;
    }

    const {
        chromium, fs, BASE, drive, ok, finish, newPage, modal, clickModal, login, unlockInput, onMain, logout,
    } = require("./lib/harness.cjs");

    const fileByName = (name) => [...drive.values()].find((f) => f.name === name);

    globalThis.__CRYPTO_WASM_BYTES__ = fs
        .readFileSync(path.join(ROOT, "www/js/crypto/crypto.wasm"))
        .toString("base64");
    const C = await import(pathToFileURL(path.join(ROOT, "www/js/crypto/crypto.js")).href);
    await C.cryptoReady;

    const browser = await chromium.launch();
    const pageErrors = [];

    const waitStatus = (page) =>
        page.waitForFunction(() => {
            const s = document.querySelector(".status-overlay");
            return !s || s.hidden || getComputedStyle(s).display === "none";
        }, { timeout: 25000 });

    const createAndSaveNote = async (page, inputName, text, expectedName = inputName) => {
        await page.click("#tb-new");
        const m = modal(page, "Enter a name");
        await m.waitFor();
        await m.locator("input").fill(inputName);
        await clickModal(page, "Enter a name", "OK");
        await page.waitForFunction((n) => document.querySelector("#file-select")?.value === n, expectedName);
        await waitStatus(page);
        await page.locator("#editor").click();
        await page.keyboard.type(text);
        await page.click("#tb-save");
        await waitStatus(page);
    };

    try {
        const page = await newPage(browser, { viewport: { width: 1280, height: 800 } });
        page.on("pageerror", (e) => pageErrors.push(e.message));
        await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);

        console.log("1. Manifest check: share_target (#1) & top-3 shortcuts (#11)");
        {
            const info = await page.evaluate(async () => {
                const res = await fetch("./manifest.json");
                const json = res.ok ? await res.json() : null;
                const shortcutIcons = [];
                if (json && Array.isArray(json.shortcuts)) {
                    for (const sc of json.shortcuts) {
                        for (const ic of sc.icons || []) {
                            const ir = await fetch(ic.src);
                            shortcutIcons.push({ name: sc.name, src: ic.src, status: ir.status });
                        }
                    }
                }
                return { status: res.status, json, shortcutIcons };
            });

            const st = info.json && info.json.share_target;
            const scs = (info.json && info.json.shortcuts) || [];
            ok(info.status === 200 && Boolean(info.json), "GET ./manifest.json returns 200 valid JSON");
            ok(
                Boolean(
                    st &&
                    st.action === "./share-target" &&
                    st.method === "POST" &&
                    st.enctype === "multipart/form-data" &&
                    st.params &&
                    st.params.title === "title" &&
                    st.params.text === "text" &&
                    st.params.url === "url" &&
                    Array.isArray(st.params.files) &&
                    st.params.files.length >= 1 &&
                    st.params.files[0].name === "files"
                ),
                "manifest.json declares valid share_target (POST ./share-target, multipart/form-data, title/text/url/files)"
            );
            const scUrls = scs.map((s) => s.url);
            ok(
                scs.length === 3 &&
                scUrls[0] === "./#action=search" &&
                scUrls[1] === "./#action=new" &&
                scUrls[2] === "./#action=pwgen",
                "manifest.json declares top-3 shortcuts (#action=search, #action=new, #action=pwgen)"
            );
            ok(
                info.shortcutIcons.length === 3 && info.shortcutIcons.every((x) => x.status === 200),
                "all 3 shortcut icons fetch HTTP 200"
            );
        }

        // Seed account and two test notes (github.com & My Bank Vault).
        await login(page);
        await page.waitForSelector("#su-pwd");
        await page.fill("#su-pwd", MASTER_PW);
        await page.fill("#su-pwd2", MASTER_PW);
        await Promise.all([page.waitForEvent("download"), page.click("#su-finish")]);
        await clickModal(page, "Recovery codes downloaded", "I've saved them");
        await onMain(page);
        await waitStatus(page);

        const FP = JSON.parse(C.decryptData(fileByName("config.json").content, MASTER_PW)).file_password;

        // Note: onNew() strips the trailing .ext, so "github.com.txt" creates note "github.com".
        await createAndSaveNote(page, "github.com.txt", "user: octocat\npass: gh-secret-123", "github.com");
        await createAndSaveNote(page, "My Bank Vault", "account: 4411-9922");

        console.log("2. #q=github.com URL Deep-Link (#12): pre-unlock scrub, auto-search & live hashchange");
        {
            await logout(page);
            await page.goto(BASE + "#q=github.com");
            await page.waitForSelector("#login-btn");

            const beforeUnlock = await page.evaluate(() => ({
                hash: window.location.hash,
                onLogin: Boolean(document.querySelector("#login-btn")),
                onMain: Boolean(document.querySelector("#file-select")),
                searchOpen: Boolean(document.querySelector(".search-modal")),
            }));
            ok(beforeUnlock.hash === "", "#q=github.com hash is cleared immediately before unlock");
            ok(
                beforeUnlock.onLogin && !beforeUnlock.onMain && !beforeUnlock.searchOpen,
                "#q=github.com does NOT bypass authentication or open Search before unlock"
            );

            await login(page);
            await unlockInput(page, MASTER_PW);
            await onMain(page);
            await page.waitForSelector("#overlay-root .search-modal .search-input", { timeout: 10000 });

            const searchState = await page.evaluate(() => ({
                query: document.querySelector("#overlay-root .search-modal .search-input")?.value || "",
                items: Array.from(document.querySelectorAll("#overlay-root .search-modal .search-item")).map(
                    (el) => el.dataset.name
                ),
            }));
            ok(searchState.query === "github.com", `Search dialog opens pre-filled with "github.com" (got "${searchState.query}")`);
            ok(
                searchState.items.includes("github.com") && !searchState.items.includes("My Bank Vault"),
                `Search dialog filters immediately to GitHub note (got [${searchState.items.join(", ")}])`
            );

            // Close search, then test live hashchange while already unlocked.
            await page.click("#overlay-root .search-modal .search-cancel");
            await page.waitForFunction(() => !document.querySelector("#overlay-root .search-modal"));

            await page.evaluate(() => { window.location.hash = "#q=bank"; });
            await page.waitForSelector("#overlay-root .search-modal .search-input", { timeout: 10000 });

            const liveState = await page.evaluate(() => ({
                hash: window.location.hash,
                query: document.querySelector("#overlay-root .search-modal .search-input")?.value || "",
                items: Array.from(document.querySelectorAll("#overlay-root .search-modal .search-item")).map(
                    (el) => el.dataset.name
                ),
            }));
            ok(liveState.hash === "", "live hashchange #q=bank clears location.hash immediately");
            ok(
                liveState.query === "bank" &&
                liveState.items.includes("My Bank Vault") &&
                !liveState.items.includes("github.com"),
                `live hashchange #q=bank opens Search filtered to "bank" (got [${liveState.items.join(", ")}])`
            );
            await page.click("#overlay-root .search-modal .search-cancel");
            await page.waitForFunction(() => !document.querySelector("#overlay-root .search-modal"));
        }

        console.log("3. Android Home Screen Shortcuts (#11): #action=pwgen, #action=new, #action=search");
        {
            await logout(page);
            await page.goto(BASE + "#action=pwgen");
            await page.waitForSelector("#login-btn");

            const gateCheck = await page.evaluate(() => ({
                hash: window.location.hash,
                onLogin: Boolean(document.querySelector("#login-btn")),
                onMain: Boolean(document.querySelector("#file-select")),
                pwgenOpen: Boolean(document.querySelector(".pwgen-modal")),
            }));
            ok(gateCheck.hash === "", "#action=pwgen hash clears immediately before unlock");
            ok(
                gateCheck.onLogin && !gateCheck.onMain && !gateCheck.pwgenOpen,
                "#action=pwgen never bypasses Master Password / login gate"
            );

            await login(page);
            await unlockInput(page, MASTER_PW);
            await onMain(page);
            await page.waitForSelector("#overlay-root .pwgen-modal #pwgen-output", { timeout: 10000 });

            const genOut = await page.textContent("#pwgen-output");
            ok(Boolean(genOut && genOut.trim().length >= 16), `Password Generator modal opens automatically after unlock (len=${genOut ? genOut.trim().length : 0})`);
            await page.click("#btn-pwgen-close");
            await page.waitForFunction(() => !document.querySelector("#overlay-root .pwgen-modal"));

            // Test #action=new via live hashchange while unlocked.
            await page.evaluate(() => { window.location.hash = "#action=new"; });
            const newModal = modal(page, "Enter a name for the new note");
            await newModal.waitFor({ timeout: 10000 });
            const newHash = await page.evaluate(() => window.location.hash);
            ok(newHash === "", "#action=new clears hash and opens New Note prompt automatically");
            await clickModal(page, "Enter a name for the new note", "Cancel");

            // Test #action=search via live hashchange while unlocked.
            await page.evaluate(() => { window.location.hash = "#action=search"; });
            await page.waitForSelector("#overlay-root .search-modal .search-input", { timeout: 10000 });
            const scSearchVal = await page.inputValue("#overlay-root .search-modal .search-input");
            ok(scSearchVal === "", "#action=search opens Search Dialog with empty query");
            await page.click("#overlay-root .search-modal .search-cancel");
            await page.waitForFunction(() => !document.querySelector("#overlay-root .search-modal"));
        }

        console.log("4. Settings Browser Companion & Bookmarklet Generator (#12)");
        {
            await page.click("#btn-settings");
            await page.waitForSelector("#set-companion-section #bookmarklet-link");
            await waitStatus(page);

            const bm = await page.evaluate(() => {
                const a = document.getElementById("bookmarklet-link");
                const input = document.getElementById("bookmarklet-base-url");
                return {
                    href: a ? a.getAttribute("href") : "",
                    draggable: a ? a.draggable : false,
                    text: a ? a.textContent.trim() : "",
                    baseVal: input ? input.value : "",
                };
            });
            ok(
                bm.draggable === true &&
                bm.text === "eNotesMgr Lookup" &&
                bm.href.startsWith("javascript:(function(){") &&
                bm.href.includes("#q=") &&
                bm.href.includes("encodeURIComponent") &&
                bm.href.includes("enotesmgr_vault"),
                "Settings renders draggable #bookmarklet-link with valid javascript: #q= lookup code"
            );

            // Clicking the draggable link should not trigger CSP violations.
            await page.click("#bookmarklet-link");
            await page.click("#btn-copy-bookmarklet");
            const copiedText = await page.evaluate(() => navigator.clipboard.readText());
            ok(
                copiedText === bm.href && copiedText.startsWith("javascript:") && copiedText.includes("#q="),
                "#btn-copy-bookmarklet copies exact javascript: bookmarklet containing #q="
            );

            // Dynamic base URL update check.
            await page.fill("#bookmarklet-base-url", "https://ddastoor.github.io/enotesmgr/www/");
            const updatedHref = await page.getAttribute("#bookmarklet-link", "href");
            ok(
                updatedHref === "javascript:(function(){var h=location.hostname||'';window.open('https://ddastoor.github.io/enotesmgr/www/#q='+encodeURIComponent(h),'enotesmgr_vault');})();",
                "changing #bookmarklet-base-url dynamically updates #bookmarklet-link href"
            );

            await page.click("#set-cancel");
            await onMain(page);
            await waitStatus(page);
        }

        console.log("5. Web Share Target (#1): SW POST -> 303 -> zero Cache Storage -> encrypted save -> 404 purge");
        {
            // Wait until SW is active AND controlling the page.
            const swReady = await page.evaluate(async () => {
                if (!("serviceWorker" in navigator)) return { ok: false, reason: "no SW" };
                const reg = await navigator.serviceWorker.ready;
                if (!navigator.serviceWorker.controller) {
                    await new Promise((resolve) => {
                        navigator.serviceWorker.addEventListener("controllerchange", resolve, { once: true });
                        setTimeout(resolve, 4000);
                    });
                }
                return {
                    ok: Boolean(reg && reg.active && navigator.serviceWorker.controller),
                    scriptURL: reg && reg.active ? reg.active.scriptURL : "",
                };
            });
            ok(swReady.ok && swReady.scriptURL.endsWith("/sw.js"), "Service Worker ./sw.js is active and controlling page");

            // Capture actual 303 redirect status & Location header via CDP Network events.
            const cdp = await page.context().newCDPSession(page);
            await cdp.send("Network.enable");
            const redirects = [];
            cdp.on("Network.requestWillBeSent", (evt) => {
                if (evt.redirectResponse && evt.redirectResponse.url && evt.redirectResponse.url.includes("/share-target")) {
                    redirects.push({
                        status: evt.redirectResponse.status,
                        location: evt.redirectResponse.headers.location || evt.redirectResponse.headers.Location || "",
                    });
                }
            });

            // Logout first so we also verify #share=<id> does NOT bypass Master Password gate!
            await logout(page);

            const sharePost = await page.evaluate(async (pngB64) => {
                const bin = atob(pngB64);
                const bytes = new Uint8Array(bin.length);
                for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
                const pngFile = new File([bytes], "receipt.png", { type: "image/png" });

                const fd = new FormData();
                fd.append("title", "Shared Receipt <img src=x onerror=window.__xss=1>");
                fd.append("text", "Invoice #4821\nTotal: $99.50\n<script>window.__xss=2</script>");
                fd.append("url", "https://billing.example.com/inv/4821");
                fd.append("files", pngFile);

                const res = await fetch("./share-target", { method: "POST", body: fd, redirect: "follow" });
                return { redirected: res.redirected, finalUrl: res.url, status: res.status };
            }, PNG.b64);

            const redirectRec = redirects[redirects.length - 1] || null;
            const shareUrlStr = (redirectRec && redirectRec.location) || sharePost.finalUrl || "";
            const shareMatch = /#share=([a-zA-Z0-9._-]+)/.exec(shareUrlStr);
            const shareId = shareMatch ? shareMatch[1] : "";

            ok(
                Boolean(redirectRec && redirectRec.status === 303 && redirectRec.location.includes("#share=")),
                `POST ./share-target returns HTTP 303 redirect to ./#share=<id> (status=${redirectRec?.status}, loc=${redirectRec?.location})`
            );
            ok(
                Boolean(sharePost.status === 200 && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(shareId)),
                `SW share redirect provides opaque random UUID share ID (${shareId})`
            );

            // Audit Cache Storage: enotesmgr-shell-v<N> must exist and have ZERO share-target/share-payload/query entries.
            const cacheAudit = await page.evaluate(async () => {
                const names = await caches.keys();
                const badUrls = [];
                for (const name of names) {
                    const cache = await caches.open(name);
                    const reqs = await cache.keys();
                    for (const req of reqs) {
                        const u = new URL(req.url);
                        if (u.pathname.includes("share-target") || u.pathname.includes("share-payload") || u.search) {
                            badUrls.push(`${name}: ${req.url}`);
                        }
                    }
                }
                return { names, badUrls };
            });
            ok(
                cacheAudit.names.some((name) => /^enotesmgr-shell-v\d+$/.test(name)),
                `Cache Storage uses enotesmgr-shell-v<N> (caches: ${cacheAudit.names.join(", ")})`
            );
            ok(
                cacheAudit.badUrls.length === 0,
                `Cache Storage contains ZERO share-target/share-payload/query entries (found: ${cacheAudit.badUrls.length})`
            );

            // Navigate to ./#share=<id> while logged out -> hash scrubs immediately, auth gate stays intact.
            await page.goto(BASE + `#share=${encodeURIComponent(shareId)}`);
            await page.waitForSelector("#login-btn");
            const shareGate = await page.evaluate(() => ({
                hash: window.location.hash,
                onLogin: Boolean(document.querySelector("#login-btn")),
                modalOpen: Boolean(document.querySelector("#share-target-modal")),
            }));
            ok(shareGate.hash === "", "#share=<id> hash is cleared immediately before unlock");
            ok(shareGate.onLogin && !shareGate.modalOpen, "#share=<id> does NOT bypass login/unlock gate");

            // Unlock -> #share-target-modal opens automatically displaying the shared payload safely.
            await login(page);
            await unlockInput(page, MASTER_PW);
            await onMain(page);
            await page.waitForSelector("#share-target-modal", { timeout: 10000 });

            const modalCheck = await page.evaluate(() => {
                const root = document.getElementById("share-target-modal");
                const thumb = root ? root.querySelector("img.share-preview-thumb") : null;
                const titleInput = document.getElementById("share-note-title");
                return {
                    text: root ? root.textContent : "",
                    hasThumb: Boolean(thumb && thumb.src.startsWith("data:image/png;base64,")),
                    xssRan: Boolean(window.__xss),
                    injectedOnerror: Boolean(root && root.querySelector("[onerror]")),
                    suggestedTitle: titleInput ? titleInput.value : "",
                };
            });
            ok(
                modalCheck.text.includes("Invoice #4821") &&
                modalCheck.text.includes("https://billing.example.com/inv/4821") &&
                modalCheck.text.includes("receipt.png") &&
                modalCheck.hasThumb,
                "#share-target-modal renders shared text, URL, filename, and PNG image thumbnail"
            );
            ok(
                !modalCheck.xssRan && !modalCheck.injectedOnerror,
                "#share-target-modal escapes untrusted HTML/script strings safely (zero XSS)"
            );

            // Rename title cleanly and save as a new encrypted note.
            await page.fill("#share-note-title", "Shared Receipt 4821");
            await page.click("#btn-share-save");
            await page.waitForFunction(() => !document.querySelector("#share-target-modal"));
            await waitStatus(page);

            const savedDriveFile = fileByName("Shared Receipt 4821");
            ok(Boolean(savedDriveFile), "Shared item saved as a new note on Drive");
            const rawCipher = savedDriveFile ? savedDriveFile.content : "";
            ok(
                Boolean(rawCipher) &&
                !rawCipher.includes("Invoice #4821") &&
                !rawCipher.includes("billing.example.com") &&
                !rawCipher.includes(PNG.b64.slice(24, 64)),
                "Drive file for shared note is fully encrypted (zero plaintext leakage)"
            );
            const decryptedSaved = savedDriveFile ? C.decryptData(rawCipher, FP) : "";
            ok(
                decryptedSaved.includes("Invoice #4821") &&
                decryptedSaved.includes("https://billing.example.com/inv/4821") &&
                decryptedSaved.includes(`data:image/png;base64,${PNG.b64}`),
                "Decrypted shared note preserves text, URL, and embedded PNG data URL"
            );

            // Second GET ./share-payload?id=<id> MUST return 404 (single-read purge confirmed!).
            const secondFetch = await page.evaluate(async (id) => {
                const r = await fetch(`./share-payload?id=${encodeURIComponent(id)}`, { cache: "no-store" });
                return { status: r.status, cacheControl: r.headers.get("cache-control") || "" };
            }, shareId);
            ok(
                secondFetch.status === 404 && secondFetch.cacheControl.includes("no-store"),
                `Second GET ./share-payload?id=<id> returns 404 with Cache-Control: no-store (got ${secondFetch.status}, ${secondFetch.cacheControl})`
            );

            // Also verify "Append to Existing Note" via live #share=<id2> while unlocked.
            const sharePost2 = await page.evaluate(async () => {
                const fd = new FormData();
                fd.append("title", "Bank Hotline");
                fd.append("text", "Support: +1-800-555-0199");
                const res = await fetch("./share-target", { method: "POST", body: fd, redirect: "follow" });
                return { status: res.status, finalUrl: res.url };
            });
            const redirectRec2 = redirects[redirects.length - 1] || null;
            const shareId2 = (/#share=([a-zA-Z0-9._-]+)/.exec((redirectRec2 && redirectRec2.location) || sharePost2.finalUrl || "") || [])[1] || "";
            ok(Boolean(shareId2 && shareId2 !== shareId), "Second POST ./share-target generates fresh opaque share ID");

            await page.evaluate((id) => { window.location.hash = `#share=${encodeURIComponent(id)}`; }, shareId2);
            await page.waitForSelector("#share-target-modal", { timeout: 10000 });
            await page.check("#share-mode-append");
            const bankId = fileByName("My Bank Vault").id;
            await page.selectOption("#share-append-select", bankId);
            await page.click("#btn-share-save");
            await page.waitForFunction(() => !document.querySelector("#share-target-modal"));
            await waitStatus(page);

            const updatedBankCipher = fileByName("My Bank Vault").content;
            const updatedBankPlain = C.decryptData(updatedBankCipher, FP);
            ok(
                !updatedBankCipher.includes("800-555-0199") &&
                updatedBankPlain.includes("account: 4411-9922") &&
                updatedBankPlain.includes("Bank Hotline") &&
                updatedBankPlain.includes("Support: +1-800-555-0199"),
                "Append to Existing Note preserves original content, appends shared text, and encrypts on Drive"
            );

            const secondFetch2 = await page.evaluate(async (id) => {
                const r = await fetch(`./share-payload?id=${encodeURIComponent(id)}`, { cache: "no-store" });
                return r.status;
            }, shareId2);
            ok(secondFetch2 === 404, `Appended share payload is also single-read purged (404, got ${secondFetch2})`);

            // Verify Cancel discards shared item from RAM with zero new Drive files.
            const driveCountBeforeCancel = drive.size;
            const sharePost3 = await page.evaluate(async () => {
                const fd = new FormData();
                fd.append("title", "Discarded Share");
                fd.append("text", "Should never be saved");
                const res = await fetch("./share-target", { method: "POST", body: fd, redirect: "follow" });
                return { status: res.status, finalUrl: res.url };
            });
            const redirectRec3 = redirects[redirects.length - 1] || null;
            const shareId3 = (/#share=([a-zA-Z0-9._-]+)/.exec((redirectRec3 && redirectRec3.location) || sharePost3.finalUrl || "") || [])[1] || "";
            await page.evaluate((id) => { window.location.hash = `#share=${encodeURIComponent(id)}`; }, shareId3);
            await page.waitForSelector("#share-target-modal", { timeout: 10000 });
            await page.click("#btn-share-cancel");
            await page.waitForFunction(() => !document.querySelector("#share-target-modal"));
            const secondFetch3 = await page.evaluate(async (id) => {
                const r = await fetch(`./share-payload?id=${encodeURIComponent(id)}`, { cache: "no-store" });
                return r.status;
            }, shareId3);
            ok(
                drive.size === driveCountBeforeCancel && !fileByName("Discarded Share") && secondFetch3 === 404,
                "Canceling #share-target-modal discards payload cleanly (0 new Drive files, 404 on re-fetch)"
            );

            // Re-verify Cache Storage still has zero share entries after all share operations.
            const finalCacheCheck = await page.evaluate(async () => {
                const bad = [];
                for (const name of await caches.keys()) {
                    const cache = await caches.open(name);
                    for (const req of await cache.keys()) {
                        const u = new URL(req.url);
                        if (u.pathname.includes("share-target") || u.pathname.includes("share-payload") || u.search) {
                            bad.push(`${name}: ${req.url}`);
                        }
                    }
                }
                return bad;
            });
            ok(finalCacheCheck.length === 0, "Cache Storage remains completely free of share endpoints/queries after all share operations");
            await cdp.detach();
        }

        console.log("6. Zero CSP violations & zero pageerrors");
        ok(
            page.cspViolations.length === 0,
            "zero CSP violations" + (page.cspViolations.length ? ": " + page.cspViolations.join(" | ") : "")
        );
        ok(
            pageErrors.length === 0,
            "zero pageerrors" + (pageErrors.length ? ": " + pageErrors.join(" | ") : "")
        );
    } finally {
        await browser.close();
        if (ownedServer && ownedServer.proc) {
            try { ownedServer.proc.kill(); } catch (_) {}
        }
    }

    finish();
})();
