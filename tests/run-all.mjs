#!/usr/bin/env node
// Runs every test suite and prints a summary. See tests/README.md.
//
//   node tests/run-all.mjs                 # everything
//   node tests/run-all.mjs --only crypto   # one suite (repeat --only for more)
//   node tests/run-all.mjs --jobs 1        # one suite at a time, output shown live
//
// Suites: verify, crypto, runner, cli, sensitive, cli-options, cli-transfer, cli-regression, cli-rotate, totp,
// phase2-utils, phase3-wave1, phase3-wave2, phase3-wave3, phase3-wave4, phase3-wave5-lockout, phase4-wave6, phase4-wave7, phase5-wave8, device-console, app-core, features, framing, password-rules, recovery-lockout,
// data-safety, cli-roundtrip, sensitive-notes, cli-matrix, media-parity, new-user, transfer, rotate, lifecycle,
// google-signin, fonts, settings, readonly-edit, offline-trusted, totp-browser, phase2-security,
// phase2-productivity, phase3-wave1-browser, phase3-wave2-browser, phase3-wave3-browser, phase3-wave4-browser, phase3-wave5-lockout-browser, phase4-wave6-browser, phase4-wave7-browser, phase5-wave8-browser, device-console-browser, real-world-stress. The browser suites run against the app in
// ./www served by ./serve.py on a free local port, with Google sign-in stubbed and Google Drive faked in
// memory - no real Google account is ever used.
//
// Several jobs run at once (--jobs N; default: one per CPU thread, see
// lib/pool.mjs): each suite is its own process with its own temp folder and its
// own in-memory fake Drive, each browser suite gets its own serve.py, a suite
// with a "<suite>.parts.mjs" file next to it runs as several parts at once, the
// slowest start first, and each job's output is printed in one piece when it
// ends (never mixed with another's). --jobs 1 runs the suites one at a time in
// the order listed, whole, output live. --check-parts runs every split suite
// both whole and in its parts, and checks that the parts run exactly as many
// checks as the whole. The 'runner' suite tests this runner.
import { spawn } from "child_process";
import os from "os";
import path from "path";
import { createRequire } from "module";
import { fileURLToPath } from "url";
import { runPool, parseJobs, defaultJobs, duration, expandParts, loadParts, countChecks } from "./lib/pool.mjs";
import { startServer } from "./lib/serve.mjs";

const TESTS = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(TESTS, "..");

const only = process.argv.flatMap((a, i, all) => (a === "--only" && all[i + 1] ? [all[i + 1]] : []));
const want = (name) => only.length === 0 || only.includes(name);

const NODE_SUITES = [
    { name: "verify", desc: "export CLI bundle is up to date", args: [path.join(ROOT, "src/export/verify.mjs")] },
    { name: "crypto", desc: "crypto module", args: [path.join(TESTS, "crypto.test.mjs")] },
    { name: "runner", desc: "this test runner: suites at once, --jobs / --only, its own server per browser suite", args: [path.join(TESTS, "runner.test.mjs")] },
    { name: "cli", desc: "export CLI (vs. the original CLI)", args: [path.join(TESTS, "cli/run.mjs")] },
    { name: "sensitive", desc: "sensitive notes: envelope, two layers, export rules, CLI", args: [path.join(TESTS, "sensitive.test.mjs")] },
    { name: "cli-options", desc: "export CLI: every option combination x vaults with / without sensitive notes", args: [path.join(TESTS, "cli/options.mjs")] },
    { name: "cli-transfer", desc: "export CLI: -m export / -m import (moving notes to another account)", args: [path.join(TESTS, "cli/transfer.mjs")] },
    { name: "cli-regression", desc: "export CLI: the existing modes behave exactly as before -m export / -m import", args: [path.join(TESTS, "cli/regression.mjs")] },
    { name: "cli-rotate", desc: "export CLI: -m rotate - a new file password for the same account, nothing lost", args: [path.join(TESTS, "cli/rotate.mjs")] },
    { name: "totp", desc: "TOTP (RFC 6238/4648), ISO/IEC 18004 QR encoder, and localVault helpers", args: [path.join(TESTS, "totp.test.mjs")] },
    { name: "phase2-utils", desc: "Phase 2 utilities: wordlist, pwgen, templates, exported HTML CSP", args: [path.join(TESTS, "phase2-utils.test.mjs")] },
    { name: "phase3-wave1", desc: "Phase 3 Wave 1 pure libs: multi-algo TOTP, QR capacity, smartNote parsers/tokenizer, mediaCapture helpers", args: [path.join(TESTS, "phase3-wave1.test.mjs")] },
    { name: "phase3-wave2", desc: "Phase 3 Wave 2 pure libs & CLI Trash rotation: diff, expiry & .ics, breachAudit & HIBP k-Anonymity, deadDrop WASM round-trip, CLI -m rotate with Trash/", args: [path.join(TESTS, "phase3-wave2.test.mjs")] },
    { name: "phase3-wave3", desc: "Phase 3 Wave 3 pure libs: IDB v3 multi-account isolation & offline outbox, WebAuthn PRF HKDF/AES-GCM wrap, encrypted backup & restore, password manager CSV importer", args: [path.join(TESTS, "phase3-wave3.test.mjs")] },
    { name: "phase3-wave4", desc: "Phase 3 Wave 4 pure libs & MV3 companion: chrome-extension manifest/CSP/icon/stateless SW compliance, domain.js URL parsing, mocked MV3 service worker behavior", args: [path.join(TESTS, "phase3-wave4.test.mjs")] },
    { name: "phase3-wave5-lockout", desc: "Phase 3 Wave 5 brute-force lockout & anti-tamper core: lockout.js, IDB v4 lockout_state/duress/overrideAuthorized, CLI -m rotate override.json/lockout.json handling", args: [path.join(TESTS, "phase3-wave5-lockout.test.mjs")] },
    { name: "phase4-wave6", desc: "Phase 4 Wave 6 pure libs & IDB v5: edit_drafts double encryption & sensitive guard, selective offline caching scope, noteTools (TOC, duplicate, selection, sort, login relay)", args: [path.join(TESTS, "phase4-wave6.test.mjs")] },
    { name: "phase4-wave7", desc: "Phase 4 Wave 7 pure libs & CLI: char grid, rotate password & archive exclusion, duplicate login detector, custom template secret guard, pdfViewer & pdfjs-dist audit, CLI -m rotate Phase 4 IDs & -m off backup decryption", args: [path.join(TESTS, "phase4-wave7.test.mjs")] },
    { name: "phase5-wave8", desc: "Phase 5 Wave 8 pure libs, bridge security, MV3 audit & ZIP parity: loginParser (domain/public-suffix/anti-phishing, multi-login extraction, lossless conversion), extensionBridge (128-bit nonce, origin/domain/title guards, lock races), MV3 audit & deterministic ZIP byte parity", args: [path.join(TESTS, "phase5-wave8.test.mjs")] },
    { name: "device-console", desc: "PC-Only Trusted Devices Admin Console & per-device revocation engine: unspoofable admin_device_ids access policy, single-device vs epoch revocation, anti-resurrection, 90-day pruning, 30-device cap & 0-byte settings parity", args: [path.join(TESTS, "device-console.test.mjs")] },
    { name: "phase6-waveA", desc: "Phase 6 Wave A pure libs: 2FA Authenticator Hub, Smart Filter Pills, Home Dashboard, Reusable Checklists, Vault Storage Analyzer & Media Compressor, Multi-Note Emergency Family Binder (real crypto.wasm VM round-trip)", args: [path.join(TESTS, "phase6-waveA.test.mjs")] },
    { name: "phase6-waveB", desc: "Phase 6 Wave B pure libs & Extension v2.1.0: emailAlias, phishingGuard (+ extension parity), localFolderBackup (non-secret IDB), extensionBridge RPCs (context/pwgen/save-or-update + security guards), mocked MV3 SW contextMenus & Ctrl+Shift+L", args: [path.join(TESTS, "phase6-waveB.test.mjs")] },
    { name: "phase6-waveD", desc: "Phase 6 Wave D Track D1: passkeys.js schema/security/immutability, SW v28 precache, and Export CLI (-m on -x, -m rotate, -m export/-m import) Config/passkeys.json parity", args: [path.join(TESTS, "phase6-waveD.test.mjs")] },
];
const BROWSER_SUITES = [
    { name: "app-core", desc: "setup, unlock, notes, recovery, timeout, CSP, popup" },
    { name: "features", desc: "uploads, downloads, search, settings, Argon2, memory" },
    { name: "framing", desc: "refuses to run inside other sites' frames" },
    { name: "password-rules", desc: "master password rules" },
    { name: "recovery-lockout", desc: "never locked out, complete code sets" },
    { name: "data-safety", desc: "Drive glitches / duplicates never lose data" },
    { name: "cli-roundtrip", desc: "export CLI exports data made by the current app" },
    { name: "sensitive-notes", desc: "sensitive notes: extra password, CLI export, Decrypt Sensitive File" },
    { name: "cli-matrix", desc: "every CLI mode x text / embedded images x normal / sensitive" },
    { name: "media-parity", desc: "a sensitive note can do everything a normal note can" },
    { name: "new-user", desc: "a new user: setup and normal use identical to main (before sensitive notes)" },
    { name: "transfer", desc: "end to end: app account A -> -m export -> -m import -> app account B, notes identical" },
    { name: "rotate", desc: "end to end: -m rotate on an app account (real pictures, clips, videos, PDF...) - new file password, notes and settings identical, new codes" },
    { name: "lifecycle", desc: "everything together, every kind of note from real sample files: the app + -m on, -x + off, sensitive, export + import, rotate, by SHA-256" },
    { name: "google-signin", desc: "real Google sign-in script works under the CSP (needs internet)" },
    { name: "fonts", desc: "self-hosted font: no Google Fonts, untampered, looks identical" },
    { name: "settings", desc: "Settings can't be changed while they load from Drive; a late load is ignored" },
    { name: "readonly-edit", desc: "read-only / edit mode, smart dirty check, sensitive discard, exit guards" },
    { name: "offline-trusted", desc: "trusted-device offline vault, zero-plaintext IDB, Connect & Sync, TTL, brute-force wipe, PWA/SW" },
    { name: "totp-browser", file: "totp.test.cjs", desc: "TOTP 2FA: enrollment, online/offline unlock, fail-closed settings, lockout, recovery reset, disable" },
    { name: "phase2-security", desc: "Phase 2 security: CSP img-src, paste sanitization, privacy curtain, Lock Now, sensitive relock, bg lock, 401 refresh, clipboard auto-clear, IDB v2 wrapping, device_epoch revoke, change master password" },
    { name: "phase2-productivity", desc: "Phase 2 productivity: in-note Find, Quick-Copy, secret masking, password generator, writing tools, Note Info/Pin/Tags/Revisions, Search upgrades, hygiene, font size, online nudge" },
    { name: "phase3-wave1-browser", file: "phase3-wave1.test.cjs", desc: "Phase 3 Wave 1 UI: desktop split sidebar, smart links & login combo, QR transfer & Wi-Fi QR, live 2FA, card grouping & Luhn check, [[wiki-links]] & backlinks, camera EXIF-strip scan, voice memo recorder" },
    { name: "phase3-wave2-browser", file: "phase3-wave2.test.cjs", desc: "Phase 3 Wave 2 UI: 30-day Encrypted Trash, Revision Diff, Expiry Radar & safe .ics export, Emergency Paper Recovery Sheet & Shoulder-Surfing Mode, Local & HIBP Password Audit, offline Dead Drop HTML share" },
    { name: "phase3-wave3-browser", file: "phase3-wave3.test.cjs", desc: "Phase 3 Wave 3 UI: multi-account/multi-vault switcher, WebAuthn PRF passkey unlock & hardware 2FA, encrypted offline edit outbox with conflict diff resolution, full encrypted backup/restore & local CSV import" },
    { name: "phase3-wave4-browser", file: "phase3-wave4.test.cjs", desc: "Phase 3 Wave 4 UI: Web Share Target (SW POST -> #share, RAM-only single-read), Home Screen Shortcuts (#action=pwgen/new/search), #q=domain deep-link scrub & search, Settings Bookmarklet generator" },
    { name: "phase3-wave5-lockout-browser", file: "phase3-wave5-lockout.test.cjs", desc: "Phase 3 Wave 5 UI: persistent cooldowns, configurable 3/5/10 thresholds, account-wide Config/lockout.json Privacy-Safe Lockout Screen, Recovery Code & Local Override Key/.key recovery, new-device Override gate, Intrusion Alert Banner, Panic/Duress silent wipe" },
    { name: "phase4-wave6-browser", file: "phase4-wave6.test.cjs", desc: "Phase 4 Wave 6 UI (#21-#28): sticky Settings Connect & Sync, Selective Offline Caching, encrypted draft recovery, mobile Login Relay, Jump-to-Section TOC, Duplicate & Split Selection, Note Sort & Bulk Actions, PC Quick-Copy shortcuts" },
    { name: "phase4-wave7-browser", file: "phase4-wave7.test.cjs", desc: "Phase 4 Wave 7 UI (#29-#34): Numbered Character Grid (#123), 1-Tap Rotate Password, in-RAM PDF.js & Front/Back ID Viewer, Quick Scratchpad, Duplicate Login Detector, Custom Encrypted Templates" },
    { name: "phase5-wave8-browser", file: "phase5-wave8.test.cjs", desc: "Phase 5 Wave 8 UI & Companion E2E: Single + Batch Login Converter, Smart #q=domain Search, Live Extension Bridge Security/Nonce/Kill-Switch/Lock-Race, Closed Shadow-DOM inline-suggest.js (honeypots, 2-step, cross-origin iframe, 2FA 30s clipboard race, per-site mute), Side Panel auto-suggestions, and Settings PC .zip download & 5-step install guide" },
    { name: "device-console-browser", file: "device-console.test.cjs", desc: "PC-Only Trusted Devices Admin Console & Per-Device Revocation E2E: PC admin setup, multi-device registration & rename, 1-click single-device revoke + Lost-Phone Checklist, mobile & Desktop-site spoofing defense, Recovery Code / Override Key / .key Escape Hatch, global Revoke All preserving PC passkey, offline read-only guard & Forget Device cleanup" },
    { name: "phase6-waveA-browser", file: "phase6-waveA.test.cjs", desc: "Phase 6 Wave A UI (Desktop + Mobile 390x844): Home Dashboard + Shoulder-Surfing masking, Smart Filter Pills + search composition, Live 2FA Authenticator Hub (normal + unlocked sensitive, locked sensitive excluded), Reusable Checklists progress & Reset All, Vault Storage Analyzer & One-Tap Media Compression, Multi-Note Emergency Family Binder offline Chromium decrypt" },
    { name: "phase6-waveB-browser", file: "phase6-waveB.test.cjs", desc: "Phase 6 Wave B PC Web + Chrome Companion Extension v2.1.0 E2E: Save/Update Login prompt, Inline Password Generator, Context Menu + Ctrl+Shift+L, Phishing/Lookalike Guard, Email +alias Generator & Tracker, Side-by-Side Split View, PC Drag-and-Drop Embed & Batch Upload, Local Encrypted Folder Backup Reminder" },
    { name: "phase6-waveD-browser", file: "phase6-waveD.test.cjs", desc: "Phase 6 Wave D Web Passkeys Manager E2E (Desktop + Mobile 390x844): fresh zero-byte parity, encrypted Config/passkeys.json listing, live search & privateKeyPkcs8 exclusion, DOM/storage/IDB/RAM-search zero-secret audit, confirmed delete Drive persistence, offline read-only guard, zero overflow & CSP audit" },
    { name: "real-world-stress", desc: "Real-world stress, fault-injection, Wave 1-5 negative paths & narrow-mobile (360x700) UI sweep in real Chromium IDB" },
];

// --- what to run --------------------------------------------------------------
const ALL = [...NODE_SUITES.map((s) => ({ ...s, browser: false })), ...BROWSER_SUITES.map((s) => ({ ...s, browser: true }))];
const unknown = only.filter((n) => !ALL.some((s) => s.name === n));
if (unknown.length) {
    // A typo must not quietly run nothing and report "ALL SUITES PASSED".
    console.error(`Unknown suite(s): ${unknown.join(", ")}\nSuites: ${ALL.map((s) => s.name).join(", ")}`);
    process.exit(2);
}
const jobsGiven = parseJobs(process.argv.slice(2));
if (Number.isNaN(jobsGiven)) {
    console.error("--jobs needs a whole number of 1 or more, e.g. --jobs 4 (--jobs 1 = one suite at a time, output live)");
    process.exit(2);
}
const cpus = typeof os.availableParallelism === "function" ? os.availableParallelism() : os.cpus().length;
const JOBS = jobsGiven ?? defaultJobs({ cpus, totalmem: os.totalmem() });
const CHECK_PARTS = process.argv.includes("--check-parts");
const LIVE = JOBS === 1 && !CHECK_PARTS;

// Suites that can run in parts at once (each part its own process, chosen with the environment
// variable ENOTES_TEST_PART; the suite passes when every part passes): those with a
// "<suite>.parts.mjs" file next to it (see lib/pool.mjs). Only when several run at once - with
// --jobs 1 a suite runs whole, as always.
const scriptOf = (s) => (s.browser ? path.join(TESTS, "browser", s.file || `${s.name}.test.cjs`) : s.args[0]);
const partEnv = (part) => (part ? { ENOTES_TEST_PART: part } : {});
const PARTS = {};
for (const s of ALL) {
    const parts = await loadParts(scriptOf(s));
    if (parts) PARTS[s.name] = parts;
}

// Roughly how long each job (a suite, or a part of one) takes, in seconds, so the slowest start
// first when several run at once - the whole run can't end before its slowest one. Measured with
// 4 at once on a 4-core machine; only the order matters. Unlisted: 60.
const EXPECTED_SECONDS = {
    "cli-regression [transfer:import]": 110, "cli-regression [transfer:import-errors]": 100, "cli-regression [transfer:export]": 90, "cli-rotate [failures]": 83, "cli-rotate [guards]": 72, "cli-rotate [full]": 53,
    "cli-rotate [resume]": 43, "cli-rotate [settings-and-rest]": 27,
    "lifecycle [uploads-media-sensitive]": 112, "lifecycle [rich-sensitive]": 106, "lifecycle [uploads-media]": 85, "lifecycle [mixed]": 80,
    "lifecycle [uploads-files-sensitive]": 79, "lifecycle [rich]": 73, "lifecycle [uploads-files]": 65,
    "real-world-stress": 120, "phase6-waveA-browser": 95, "phase6-waveB-browser": 95, "phase6-waveD-browser": 70, "phase5-wave8-browser": 100, "phase4-wave7-browser": 100, "phase4-wave6-browser": 100, "rotate [uploads-media]": 98, "rotate [rich]": 95, "offline-trusted": 95, "phase2-security": 95, "phase2-productivity": 95, "phase3-wave3-browser": 95, "phase3-wave1-browser": 85, "phase3-wave2-browser": 85, "phase3-wave5-lockout-browser": 80, "device-console-browser": 80, "rotate [uploads-files]": 79,
    "cli-options [mixed:offline]": 79, "readonly-edit": 70, "cli-transfer [import-errors]": 69, "totp-browser": 65,
    "cli-options [sensitive:offline]": 64, "cli-options [mixed:sensitive]": 58, "sensitive-notes": 57,
    "cli-matrix": 55, "phase3-wave4-browser": 55, "cli-options [sensitive:sensitive]": 54, "transfer": 51, "cli-transfer [import]": 50,
    "cli-options [mixed:online]": 48, "cli-regression [mixed:off]": 47, "recovery-lockout [reset]": 47,
    "cli-transfer [export-errors]": 46, "new-user": 43, "cli-regression [mixed:sensitive]": 41,
    "cli-options [sensitive:online]": 39, "cli-regression [mixed:on]": 38, "cli-regression [none:off]": 36,
    "data-safety": 36, "media-parity": 35, "cli": 35,
    "settings [change]": 33, "app-core": 33,
    "cli-regression [none:on]": 32, "recovery-lockout [last-code]": 30, "settings [leave]": 30,
    "recovery-lockout [code-sets]": 29, "cli-options [clash:offline]": 28, "cli-transfer [export]": 27,
    "features": 24, "cli-transfer [rest]": 23, "cli-regression [sensitive:on]": 23,
    "recovery-lockout [setup]": 23, "cli-options [none:offline]": 20, "cli-options [clash:online]": 20,
    "cli-regression [none:sensitive]": 19, "cli-regression [sensitive:sensitive]": 19,
    "cli-regression [sensitive:off]": 18, "settings [fail-cancel]": 18, "cli-options [none:online]": 17,
    "settings [loading]": 17, "cli-roundtrip": 15, "phase4-wave7": 15, "cli-options [mixed:offline-notes]": 14, "runner": 12, "totp": 12,
    "phase3-wave2": 12, "phase3-wave3": 12, "phase3-wave5-lockout": 12, "phase4-wave6": 12, "phase5-wave8": 10, "phase6-waveA": 10, "phase6-waveB": 10, "phase6-waveD": 10, "device-console": 6,
    "fonts": 10, "cli-options [mixed:mirror]": 9, "cli-options [clash:sensitive]": 9, "password-rules": 9,
    "cli-options [sensitive:offline-notes]": 8, "cli-options [none:offline-notes]": 7,
    "cli-options [sensitive:mirror]": 7, "phase2-utils": 6, "phase3-wave1": 6, "phase3-wave4": 6, "cli-options [clash:offline-notes]": 5, "google-signin": 5,
    "cli-options [none:mirror]": 3, "cli-options [none:sensitive]": 3, "cli-options [clash:mirror]": 3,
    "cli-regression [mixed:on-x]": 3, "crypto": 3, "cli-regression [none:on-x]": 2,
    "cli-regression [sensitive:on-x]": 2, "cli-options [rest]": 2, "sensitive": 2, "framing": 2,
    "cli-regression [rest]": 1, "verify": 1,
};

// --- running one suite -----------------------------------------------------------
// A suite that hangs is killed after SUITE_TIMEOUT_MS and fails (more time when sharing the CPU).
const SUITE_TIMEOUT_MS = (LIVE ? 15 : 30) * 60 * 1000;
const running = new Set(); // child processes and servers, stopped if the runner is stopped

// -> { code, out, ms }. Live: output goes straight to the terminal (out is ""). Otherwise it is
// collected (stdout and stderr in arrival order) and printed in one piece by the caller.
function runNode(args, cwd = ROOT, env = {}) {
    return new Promise((resolve) => {
        const start = Date.now(), chunks = [];
        const p = spawn(process.execPath, args, { cwd, env: { ...process.env, ...env }, stdio: LIVE ? "inherit" : ["ignore", "pipe", "pipe"] });
        running.add(p);
        if (!LIVE) { p.stdout.on("data", (c) => chunks.push(c)); p.stderr.on("data", (c) => chunks.push(c)); }
        let note = "";
        const timer = setTimeout(() => {
            note = `\n  TIMED OUT after ${SUITE_TIMEOUT_MS / 60000} minutes - stopping this suite\n`;
            if (LIVE) console.log(note.trimEnd());
            p.kill("SIGKILL");
        }, SUITE_TIMEOUT_MS);
        p.on("error", (err) => { note += `\n  could not start: ${err.message}\n`; });
        p.on("close", (code) => {
            clearTimeout(timer);
            running.delete(p);
            resolve({ code: code === null ? 1 : code, out: LIVE ? "" : Buffer.concat(chunks).toString("utf8") + note, ms: Date.now() - start });
        });
    });
}

// A browser suite gets its own serve.py, stopped when the suite ends.
async function runBrowser(s, part) {
    const { proc, url } = await startServer({ root: ROOT, dir: path.join(ROOT, "www") });
    running.add(proc);
    try {
        return await runNode([scriptOf(s), url], path.join(TESTS, "browser"), partEnv(part));
    } finally {
        proc.kill();
        running.delete(proc);
    }
}

async function runSuite(s, part = null) {
    const start = Date.now();
    try {
        return await (s.browser ? runBrowser(s, part) : runNode(s.args, ROOT, partEnv(part)));
    } catch (err) {
        if (LIVE) console.log(`  could not run: ${err.message}`);
        return { code: 1, out: `  could not run: ${err.message}\n`, ms: Date.now() - start };
    }
}

const stopAll = (signalCode) => { for (const p of running) { try { p.kill("SIGKILL"); } catch { /* gone */ } } process.exit(signalCode); };
process.on("SIGINT", () => stopAll(130));
process.on("SIGTERM", () => stopAll(143));

// --- run them -------------------------------------------------------------------
const wanted = ALL.filter((s) => want(s.name));
const results = new Map(); // name -> { ok, ms, note }
let toRun = wanted;
if (wanted.some((s) => s.browser)) {
    let playwrightOk = true;
    try { createRequire(path.join(TESTS, "browser", "x.cjs")).resolve("playwright"); }
    catch { playwrightOk = false; }
    if (!playwrightOk) {
        console.log("\nPlaywright is not installed. Run once:  cd tests && npm install && npx playwright install chromium");
        for (const s of wanted.filter((x) => x.browser)) results.set(s.name, { ok: false, note: "Playwright not installed" });
        toRun = wanted.filter((s) => !s.browser);
    }
}

const started = Date.now();
if (CHECK_PARTS) {
    // Each split suite whole, and each of its parts: the parts together must run exactly the
    // checks of the whole (and all must pass) - so splitting a suite can never lose a check.
    const split = toRun.filter((s) => PARTS[s.name]);
    const jobs = split.flatMap((s) => [{ suite: s, part: null, label: `${s.name} (whole)` },
        ...PARTS[s.name].map((part) => ({ suite: s, part, label: `${s.name} [${part}]` }))]);
    console.log(`Checking ${split.length} split suite(s)${split.length ? " (" + split.map((s) => s.name).join(", ") + ")" : ""}: each whole and in its parts - ${jobs.length} job(s), up to ${JOBS} at a time.`);
    const order = [...jobs].sort((a, b) => (a.part === null ? 0 : 1) - (b.part === null ? 0 : 1) || (EXPECTED_SECONDS[b.label] ?? 60) - (EXPECTED_SECONDS[a.label] ?? 60));
    const got = new Map();
    await runPool(order, JOBS, async (t) => {
        const r = await runSuite(t.suite, t.part);
        const n = countChecks(r.out);
        got.set(t.label, { code: r.code, n });
        console.log(`  ${r.code === 0 ? "PASS" : "FAIL"}  ${t.label}: ${n} checks, ${duration(r.ms)}`);
        if (r.code !== 0) process.stdout.write(r.out.split("\n").slice(-40).join("\n") + "\n");
    });
    console.log("\n===== Summary =====");
    let bad = 0;
    for (const s of split) {
        const whole = got.get(`${s.name} (whole)`);
        const parts = PARTS[s.name].map((p) => got.get(`${s.name} [${p}]`));
        const sum = parts.reduce((a, r) => a + r.n, 0);
        const good = whole.code === 0 && parts.every((r) => r.code === 0) && whole.n > 0 && sum === whole.n;
        if (!good) bad++;
        console.log(`  ${good ? "PASS" : "FAIL"}  ${s.name}: whole ${whole.n} checks${whole.code ? " (FAILED)" : ""}, its ${parts.length} parts ${sum} checks${parts.some((r) => r.code) ? " (a part FAILED)" : ""}`);
    }
    console.log(`\nTook ${duration(Date.now() - started)} with --jobs ${JOBS}.`);
    console.log(bad ? `\n${bad} split suite(s) FAILED the check` : split.length ? "\nEVERY SPLIT SUITE'S PARTS RUN EXACTLY ITS CHECKS" : "\nNo split suites among those asked for.");
    process.exit(bad ? 1 : 0);
}
if (LIVE) {
    for (const s of toRun) {
        console.log(`\n===== ${s.name}: ${s.desc} =====`);
        const r = await runSuite(s);
        results.set(s.name, { ok: r.code === 0, ms: r.ms });
    }
} else {
    // Split suites into their parts, then slowest first (a stable sort keeps the listed order for
    // equal estimates).
    const tasks = expandParts(toRun, PARTS);
    const order = [...tasks].sort((a, b) => (EXPECTED_SECONDS[b.label] ?? 60) - (EXPECTED_SECONDS[a.label] ?? 60));
    console.log(`Running ${toRun.length} suite(s) as ${order.length} job(s), up to ${JOBS} at a time (--jobs ${JOBS}; --jobs 1 = one at a time, output live).`);
    console.log("Each suite's output is shown in one piece when it ends.");
    let done = 0;
    await runPool(order, JOBS, async (t) => {
        console.log(`  started: ${t.label}`);
        const r = await runSuite(t.suite, t.part);
        done++;
        const out = r.out.endsWith("\n") || r.out === "" ? r.out : r.out + "\n";
        process.stdout.write(`\n===== ${t.label}: ${t.suite.desc} =====\n${out}` +
            `----- ${t.label}: ${r.code === 0 ? "PASS" : "FAIL"} in ${duration(r.ms)} (${done} of ${order.length} done) -----\n`);
        // A suite run in parts: it passes when every part passes; its time is its slowest part's.
        const prev = results.get(t.suite.name);
        results.set(t.suite.name, prev
            ? { ok: prev.ok && r.code === 0, ms: Math.max(prev.ms, r.ms), parts: prev.parts + 1 }
            : { ok: r.code === 0, ms: r.ms, parts: 1 });
    });
}

// Summary in the listed order.
console.log("\n===== Summary =====");
const width = Math.max(0, ...wanted.map((s) => s.name.length));
for (const s of wanted) {
    const r = results.get(s.name);
    const parts = r.parts > 1 ? `  (in ${r.parts} parts at once; the slowest part's time)` : "";
    console.log(`  ${r.ok ? "PASS" : "FAIL"}  ${s.name.padEnd(width)}${r.ms !== undefined ? "  " + duration(r.ms) : ""}${parts}${r.note ? "  (" + r.note + ")" : ""}`);
}
const failed = wanted.filter((s) => !results.get(s.name).ok).length;
console.log(`\nTook ${duration(Date.now() - started)} with --jobs ${JOBS}.`);
console.log(failed ? `\n${failed} suite(s) FAILED` : "\nALL SUITES PASSED");
process.exitCode = failed ? 1 : 0;
