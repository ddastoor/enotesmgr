// Phase 6 Wave B pure Node unit, security, and mocked MV3 Service Worker test suite:
//   1. www/js/lib/emailAlias.js (#20): normalization, site tag extraction, +alias generation,
//      RAM collector & strict locked-Sensitive exclusion
//   2. www/js/lib/phishingGuard.js AND chrome-extension/lib/phishing-guard.js (#18):
//      PSL exact match, punycode/IDN, subdomain spoof, typosquatting, confusables, brand mismatch,
//      plus 100% Web <-> Extension parity
//   3. www/js/lib/localFolderBackup.js (#9): reminder cadence, non-secret IDB allowlist,
//      directory picker & encrypted backup file writer
//   4. www/js/lib/extensionBridge.js (#6, #7, #17, #18, #20): GET_EXTENSION_CONTEXT,
//      GENERATE_PASSWORD, SAVE_OR_UPDATE_LOGIN + nonce/origin/lock/kill-switch/race rejections
//   5. chrome-extension/background/service-worker.js v2.1.0 (#6, #7, #17, #18, #20):
//      contextMenus registration/click, Ctrl+Shift+L command, phishingRisk relay, subframe guards
//
// Usage: node tests/phase6-waveB.test.mjs

import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const TESTS_DIR = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(TESTS_DIR, "..");
const imp = (rel) => import(pathToFileURL(path.join(ROOT, rel)).href);

const {
  normalizeAliasBaseEmail,
  deriveAliasTagFromSite,
  generateEmailPlusAlias,
  collectEmailAliasesFromNotes,
} = await imp("www/js/lib/emailAlias.js");

const { assessDomainPhishingRisk: assessWebPhishingRisk } = await imp("www/js/lib/phishingGuard.js");
const { assessDomainPhishingRisk: assessExtPhishingRisk } = await imp(
  "chrome-extension/lib/phishing-guard.js"
);

const {
  LOCAL_BACKUP_DB_NAME,
  DEFAULT_LOCAL_BACKUP_INTERVAL_DAYS,
  isFileSystemAccessSupported,
  isLocalBackupReminderDue,
  loadLocalBackupConfig,
  saveLocalBackupConfig,
  clearLocalBackupConfig,
  pickLocalBackupDirectory,
  writeEncryptedBackupToFolder,
} = await imp("www/js/lib/localFolderBackup.js");

const {
  BRIDGE_CHANNEL,
  BRIDGE_TYPES,
  initExtensionBridge,
  notifyVaultLocked,
  teardownExtensionBridge,
} = await imp("www/js/lib/extensionBridge.js");

const { wrapSensitive, SENSITIVE_PREFIX } = await imp("www/js/lib/sensitiveNote.js");

let passed = 0;
let failures = 0;

function ok(cond, msg) {
  if (cond) {
    passed++;
    console.log("  PASS " + msg);
  } else {
    failures++;
    console.log("  FAIL " + msg);
  }
}

// ============================================================================
// SECTION 1 — Email +Alias Quick-Generator & Tracker (emailAlias.js)
// ============================================================================
console.log("\n=== 1. Email +Alias Quick-Generator & Tracker (emailAlias.js) ===");
{
  ok(
    normalizeAliasBaseEmail("  Dinshaw77@Gmail.COM ") === "dinshaw77@gmail.com",
    "normalizeAliasBaseEmail trims and lowercases valid email"
  );
  ok(
    normalizeAliasBaseEmail("dinshaw77+oldtag@gmail.com") === "dinshaw77@gmail.com",
    "normalizeAliasBaseEmail strips existing +tag from local part"
  );
  ok(
    normalizeAliasBaseEmail("first.last+foo+bar@sub.example.co.uk") === "first.last@sub.example.co.uk",
    "normalizeAliasBaseEmail preserves dots and strips chained +tags"
  );
  for (const bad of [
    "",
    "   ",
    "notanemail",
    "@gmail.com",
    "+tag@gmail.com",
    "user@localhost",
    "user@domain.123",
    "user..two@gmail.com",
    "user@a@b.com",
    "user name@gmail.com",
    "user\n@gmail.com",
    null,
    42,
  ]) {
    ok(
      normalizeAliasBaseEmail(bad) === "",
      `normalizeAliasBaseEmail rejects invalid input: ${JSON.stringify(bad)}`
    );
  }

  const tagCases = [
    ["https://now.hdfc.bank.in/auth", "hdfc"],
    ["accounts.amazon.co.uk", "amazon"],
    ["https://www.github.com/login", "github"],
    ["netbanking.hdfcbank.co.in", "hdfcbank"],
    ["https://portal.bajaj.fin.in/signin", "bajaj"],
    ["my-bank.com", "mybank"],
    ["Netflix India", "netflix"],
    ["http://localhost:8080/signup", "localhost"],
    ["", ""],
    ["   ", ""],
  ];
  for (const [input, expected] of tagCases) {
    const got = deriveAliasTagFromSite(input);
    ok(
      got === expected,
      `deriveAliasTagFromSite(${JSON.stringify(input)}) === ${JSON.stringify(expected)} (got ${JSON.stringify(got)})`
    );
  }

  const gen1 = generateEmailPlusAlias("dinshaw77@gmail.com", "https://now.hdfc.bank.in/auth");
  ok(
    gen1.ok === true &&
      gen1.alias === "dinshaw77+hdfc@gmail.com" &&
      gen1.tag === "hdfc" &&
      gen1.baseEmail === "dinshaw77@gmail.com" &&
      gen1.error === "",
    "generateEmailPlusAlias produces dinshaw77+hdfc@gmail.com for https://now.hdfc.bank.in/auth"
  );

  const gen2 = generateEmailPlusAlias("Dinshaw77+prev@GMAIL.com", "accounts.amazon.co.uk");
  ok(
    gen2.ok === true && gen2.alias === "dinshaw77+amazon@gmail.com" && gen2.tag === "amazon",
    "generateEmailPlusAlias strips previous +tag from baseEmail before generating new alias"
  );

  const badBase = generateEmailPlusAlias("not-an-email", "github.com");
  const badSite = generateEmailPlusAlias("dinshaw77@gmail.com", "   ");
  ok(
    badBase.ok === false && badBase.alias === "" && badBase.error.length > 0,
    "generateEmailPlusAlias fails cleanly on invalid base email"
  );
  ok(
    badSite.ok === false && badSite.alias === "" && badSite.error.length > 0,
    "generateEmailPlusAlias fails cleanly on blank site"
  );

  // collectEmailAliasesFromNotes: normal RAM scan + strict locked Sensitive & binary exclusion
  const entries = [
    { id: "n1", name: "HDFC Bank", meta: { FileType: "richtext" } },
    { id: "n2", name: "Shopping", meta: { FileType: "richtext" } },
    { id: "n3", name: "Locked Vault", meta: { FileType: "richtext", Sensitive: "yes" } },
    { id: "n4", name: "Envelope Trick", meta: { FileType: "richtext" } },
    { id: "n5", name: "Photo Scan", meta: { FileType: "image" } },
  ];
  const ramMap = new Map([
    [
      "n1",
      '<div>Username: dinshaw77+hdfc@gmail.com</div><div>Duplicate: DINSHAW77+HDFC@GMAIL.COM</div><img src="data:image/png;base64,abc+def@ghi.com" />',
    ],
    [
      "n2",
      "<div>Primary: dinshaw77+amazon@gmail.com</div><div>Work: work+aws@company.org</div>",
    ],
    ["n3", "<div>Secret: dinshaw77+secret@gmail.com</div>"],
    ["n4", wrapSensitive("c2VjcmV0") + " dinshaw77+enveloped@gmail.com"],
    ["n5", "data:image/jpeg;base64,dinshaw77+img@gmail.com"],
  ]);

  const allAliases = collectEmailAliasesFromNotes({ entries, ramNoteTexts: ramMap });
  ok(
    allAliases.length === 3 &&
      allAliases[0].alias === "dinshaw77+amazon@gmail.com" &&
      allAliases[0].noteId === "n2" &&
      allAliases[0].noteName === "Shopping" &&
      allAliases[1].alias === "dinshaw77+hdfc@gmail.com" &&
      allAliases[1].tag === "hdfc" &&
      allAliases[1].localBase === "dinshaw77" &&
      allAliases[1].domain === "gmail.com" &&
      allAliases[1].noteId === "n1" &&
      allAliases[2].alias === "work+aws@company.org" &&
      !allAliases.some((a) => a.alias.includes("secret") || a.alias.includes("enveloped") || a.alias.includes("img")),
    "collectEmailAliasesFromNotes collects deduplicated sorted aliases while strictly skipping locked Sensitive, envelopes & binary media"
  );

  const filteredAliases = collectEmailAliasesFromNotes({
    entries,
    ramNoteTexts: ramMap,
    baseEmail: "DINSHAW77+ignored@gmail.com",
  });
  ok(
    filteredAliases.length === 2 &&
      filteredAliases.every((a) => a.localBase === "dinshaw77" && a.domain === "gmail.com"),
    "collectEmailAliasesFromNotes filters cleanly when baseEmail is provided"
  );

  // Raw sensitive prefix string inside note text without meta flag must still be rejected
  const envPrefixRes = collectEmailAliasesFromNotes({
    entries: [{ id: "n6", name: "Raw Prefix", meta: { FileType: "richtext" } }],
    ramNoteTexts: { n6: `${SENSITIVE_PREFIX}dinshaw77+leak@gmail.com` },
  });
  ok(
    envPrefixRes.length === 0,
    "collectEmailAliasesFromNotes refuses any payload starting with SENSITIVE_PREFIX"
  );
}

// ============================================================================
// SECTION 2 — Lookalike / Phishing Domain Guard (Web + Extension Parity)
// ============================================================================
console.log("\n=== 2. Lookalike / Phishing Domain Guard (Web <-> Extension Parity) ===");
{
  const savedVault = [
    { noteId: "1", noteName: "HDFC NetBanking", domains: ["netbanking.hdfc.bank.in", "hdfc.bank.in"] },
    { noteId: "2", noteName: "SBI Online", domains: ["retail.sbi.co.in"] },
    { noteId: "3", noteName: "PayPal Account", domains: ["paypal.com"] },
    { noteId: "4", noteName: "HDFC Corporate", domains: ["hdfcbank.co.in"] },
    { noteId: "5", noteName: "Amazon Shopping", domains: ["amazon.co.uk"] },
    { noteId: "6", noteName: "Google Mail", domains: ["google.com"] },
  ];

  const vectors = [
    // Exact PSL matches -> safe
    ["now.hdfc.bank.in", "safe", "exact_match"],
    ["netbanking.hdfc.bank.in", "safe", "exact_match"],
    ["login.sbi.co.in", "safe", "exact_match"],
    ["www.paypal.com", "safe", "exact_match"],
    ["accounts.amazon.co.uk", "safe", "exact_match"],
    // Benign unrelated & loopback -> safe
    ["github.com", "safe", "safe"],
    ["localhost", "safe", "safe"],
    ["127.0.0.1", "safe", "safe"],
    // Punycode & non-ASCII IDN -> danger
    ["xn--pypal-4ve.com", "danger", "punycode_homograph"],
    ["login.xn--hdfc-12a.bank.in", "danger", "punycode_homograph"],
    ["p\u0430ypal.com", "danger", "punycode_homograph"],
    // Subdomain spoofs -> danger
    ["hdfc.bank.in.evil.com", "danger", "subdomain_spoof"],
    ["login.sbi.co.in.phish.net", "danger", "subdomain_spoof"],
    ["paypal.com.attacker.org", "danger", "subdomain_spoof"],
    ["hdfcbank-login.evil.com", "danger", "subdomain_spoof"],
    // Confusable & edit-distance-1 typosquatting -> danger
    ["paypa1.com", "danger", "confusable_lookalike"],
    ["g00gle.com", "danger", "confusable_lookalike"],
    ["arnazon.co.uk", "danger", "confusable_lookalike"],
    ["paypall.com", "danger", "typosquat_lookalike"],
    ["hdfcbamk.co.in", "danger", "typosquat_lookalike"],
    ["paypal-verify.net", "danger", "lookalike_impersonation"],
    ["hdfcbank.xyz", "danger", "lookalike_impersonation"],
    // Caution: brand / primary label on unrelated TLD or unrelated domain
    ["amazon.xyz", "caution", "brand_domain_mismatch"],
    ["paypal.unrelated-site.org", "caution", "brand_domain_mismatch"],
    ["hdfc-offers.randomdomain.net", "caution", "brand_domain_mismatch"],
  ];

  for (const [host, expectedLevel, expectedCode] of vectors) {
    const webRes = assessWebPhishingRisk(host, savedVault);
    const extRes = assessExtPhishingRisk(host, savedVault);
    const exactParity = JSON.stringify(webRes) === JSON.stringify(extRes);
    ok(
      exactParity && webRes.level === expectedLevel && webRes.code === expectedCode,
      `phishingGuard(${JSON.stringify(host)}) -> ${webRes.level}/${webRes.code} (expected ${expectedLevel}/${expectedCode}, parity=${exactParity})`
    );
  }
}

// ============================================================================
// SECTION 3 — Local Encrypted Folder Backup Reminder (localFolderBackup.js)
// ============================================================================
console.log("\n=== 3. Local Encrypted Folder Backup Reminder (localFolderBackup.js) ===");
{
  ok(
    LOCAL_BACKUP_DB_NAME === "enotesmgr-local-backup-meta" &&
      DEFAULT_LOCAL_BACKUP_INTERVAL_DAYS === 30,
    "constants match dedicated non-secret DB name and 30-day default interval"
  );
  ok(
    isFileSystemAccessSupported({ showDirectoryPicker: async () => ({}) }) === true &&
      isFileSystemAccessSupported({}) === false &&
      isFileSystemAccessSupported(null) === false,
    "isFileSystemAccessSupported accurately detects showDirectoryPicker support"
  );

  const now = 1_750_000_000_000;
  const DAY = 86_400_000;
  ok(
    isLocalBackupReminderDue({ intervalDays: 30, lastBackupAt: null, nowMs: now }) === true,
    "isLocalBackupReminderDue returns true when never backed up yet"
  );
  ok(
    isLocalBackupReminderDue({ intervalDays: 0, lastBackupAt: null, nowMs: now }) === false,
    "isLocalBackupReminderDue returns false when reminders disabled (intervalDays: 0)"
  );
  ok(
    isLocalBackupReminderDue({ intervalDays: 30, lastBackupAt: now - 29 * DAY, nowMs: now }) === false,
    "isLocalBackupReminderDue returns false at 29 days for 30-day interval"
  );
  ok(
    isLocalBackupReminderDue({ intervalDays: 30, lastBackupAt: now - 30 * DAY, nowMs: now }) === true &&
      isLocalBackupReminderDue({ intervalDays: 7, lastBackupAt: now - 10 * DAY, nowMs: now }) === true,
    "isLocalBackupReminderDue returns true at exact boundary and when overdue"
  );

  // In-memory mock IDBFactory to test load/save/clear and strict non-secret allowlist
  const createMockIdb = () => {
    const stores = new Map();
    const rawWrites = [];
    const factory = {
      open(_name, _version) {
        const req = {};
        queueMicrotask(() => {
          const db = {
            objectStoreNames: {
              contains: (s) => stores.has(s),
            },
            createObjectStore(s) {
              if (!stores.has(s)) stores.set(s, new Map());
            },
            transaction(storeName) {
              if (!stores.has(storeName)) stores.set(storeName, new Map());
              const map = stores.get(storeName);
              const tx = {
                objectStore() {
                  return {
                    get(k) {
                      const r = {};
                      queueMicrotask(() => {
                        r.result = map.get(k);
                        if (r.onsuccess) r.onsuccess();
                      });
                      return r;
                    },
                    put(v, k) {
                      rawWrites.push({ key: k, value: v });
                      map.set(k, v);
                      queueMicrotask(() => {
                        if (tx.oncomplete) tx.oncomplete();
                      });
                    },
                    delete(k) {
                      map.delete(k);
                      queueMicrotask(() => {
                        if (tx.oncomplete) tx.oncomplete();
                      });
                    },
                  };
                },
              };
              return tx;
            },
            close() {},
          };
          req.result = db;
          if (req.onupgradeneeded) req.onupgradeneeded();
          if (req.onsuccess) req.onsuccess();
        });
        return req;
      },
    };
    return { factory, stores, rawWrites };
  };

  const mockIdb = createMockIdb();
  const fakeHandle = { name: "VaultBackups", getFileHandle: async () => ({}) };
  await saveLocalBackupConfig(
    {
      handle: fakeHandle,
      folderName: "VaultBackups",
      intervalDays: 14,
      lastBackupAt: now,
      // Adversarial extra secret fields MUST be stripped by allowlist!
      masterPassword: "MUST_NOT_BE_STORED",
      file_password: "MUST_NOT_BE_STORED",
      secretNotes: "LEAK",
    },
    { idb: mockIdb.factory }
  );

  const loaded = await loadLocalBackupConfig({ idb: mockIdb.factory });
  const serializedWrites = JSON.stringify(mockIdb.rawWrites);
  ok(
    loaded.folderName === "VaultBackups" &&
      loaded.intervalDays === 14 &&
      loaded.lastBackupAt === now &&
      loaded.handle === fakeHandle &&
      !serializedWrites.includes("MUST_NOT_BE_STORED") &&
      !serializedWrites.includes("LEAK"),
    "saveLocalBackupConfig/loadLocalBackupConfig round-trips metadata & strictly strips any secret fields"
  );

  await clearLocalBackupConfig({ idb: mockIdb.factory });
  const afterClear = await loadLocalBackupConfig({ idb: mockIdb.factory });
  ok(
    afterClear.handle === null &&
      afterClear.folderName === "" &&
      afterClear.intervalDays === 30 &&
      afterClear.lastBackupAt === null,
    "clearLocalBackupConfig removes stored handle and reverts to default config"
  );

  // pickLocalBackupDirectory + writeEncryptedBackupToFolder
  const writtenFiles = new Map();
  let permState = "prompt";
  let requestedPerm = false;
  const dirHandle = {
    name: "USB_Backup",
    async queryPermission() {
      return permState;
    },
    async requestPermission() {
      requestedPerm = true;
      permState = "granted";
      return permState;
    },
    async getFileHandle(fname) {
      return {
        async createWritable() {
          let buf = "";
          return {
            async write(chunk) {
              buf += String(chunk);
            },
            async close() {
              writtenFiles.set(fname, buf);
            },
          };
        },
      };
    },
  };

  const picked = await pickLocalBackupDirectory({
    showDirectoryPicker: async () => dirHandle,
  });
  ok(
    picked.folderName === "USB_Backup" && picked.handle === dirHandle,
    "pickLocalBackupDirectory returns picked directory handle and clean folderName"
  );

  const writeRes = await writeEncryptedBackupToFolder(
    dirHandle,
    "enotesmgr-backup-2027-01-02.enotesmgr-backup.json",
    '{"schema":"enotesmgr-backup-v1","config":{"cipher":"abc"}}'
  );
  ok(
    writeRes.ok === true &&
      requestedPerm === true &&
      writtenFiles.get("enotesmgr-backup-2027-01-02.enotesmgr-backup.json")?.includes("enotesmgr-backup-v1"),
    "writeEncryptedBackupToFolder requests readwrite permission when prompted and writes encrypted payload"
  );

  let traversalBlocked = false;
  try {
    await writeEncryptedBackupToFolder(dirHandle, "../evil.json", "cipher");
  } catch {
    traversalBlocked = true;
  }
  ok(traversalBlocked, "writeEncryptedBackupToFolder rejects path traversal filename");
}

// ============================================================================
// SECTION 4 — extensionBridge.js Wave B RPCs & Security Rejections
// ============================================================================
console.log("\n=== 4. extensionBridge.js Wave B RPCs & Security Rejections ===");
{
  function createMockWindow(origin = "https://ddastoor.github.io") {
    const listeners = new Set();
    const posted = [];
    const observers = new Set();
    const win = {
      location: { origin },
      addEventListener(type, fn) {
        if (type === "message") listeners.add(fn);
      },
      removeEventListener(type, fn) {
        if (type === "message") listeners.delete(fn);
      },
      postMessage(data, targetOrigin) {
        const entry = { data, targetOrigin };
        posted.push(entry);
        for (const obs of observers) obs(entry);
      },
      dispatch(data, { origin: evOrigin = origin, source = win } = {}) {
        for (const fn of listeners) {
          fn({ data, origin: evOrigin, source });
        }
      },
      posted,
      addPostObserver: (fn) => observers.add(fn),
      removePostObserver: (fn) => observers.delete(fn),
    };
    return win;
  }

  function callBridge(win, payload, expectedType, timeoutMs = 1500) {
    const requestId = `req_${Math.random().toString(36).slice(2, 10)}`;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        win.removePostObserver(onPost);
        reject(new Error(`Timeout waiting for ${expectedType}`));
      }, timeoutMs);
      const onPost = (entry) => {
        if (
          entry.data?.channel === BRIDGE_CHANNEL &&
          entry.data?.requestId === requestId &&
          entry.data?.type === expectedType
        ) {
          clearTimeout(timer);
          win.removePostObserver(onPost);
          resolve(entry.data);
        }
      };
      win.addPostObserver(onPost);
      win.dispatch({ channel: BRIDGE_CHANNEL, ...payload, requestId });
    });
  }

  const win = createMockWindow();
  let unlocked = true;
  let bridgeDisabled = false;
  let aliasBase = "Dinshaw77+old@gmail.com";
  const saveCalls = [];

  const vaultNotes = [
    {
      id: "n1",
      name: "HDFC NetBanking",
      html: "<div>Website: https://now.hdfc.bank.in/auth</div><div>Username: alice</div><div>Password: ||SecretPass#99||</div><div>otpauth://totp/HDFC:alice?secret=JBSWY3DPEHPK3PXP</div>",
      isSensitive: false,
      isUnlocked: true,
    },
    {
      id: "n2",
      name: "Locked Private Vault",
      html: "<div>Website: https://secretbank.com</div><div>Username: root</div><div>Password: ||LockedSecret#11||</div>",
      isSensitive: true,
      isUnlocked: false,
    },
    {
      id: "n3",
      name: "Envelope Hidden",
      html: wrapSensitive("ZW5jcnlwdGVk"),
      isSensitive: false,
      isUnlocked: true,
    },
  ];

  initExtensionBridge({
    window: win,
    isUnlocked: () => unlocked,
    isBridgeDisabled: () => bridgeDisabled,
    getVaultNotes: async () => vaultNotes,
    getAliasBaseEmail: () => aliasBase,
    onSaveOrUpdateLogin: async (req) => {
      saveCalls.push(req);
      return {
        ok: true,
        mode: req.mode,
        noteId: req.targetNoteId || "created-1",
        noteName: req.mode === "update" ? "HDFC NetBanking" : "Example Login",
      };
    },
  });

  const ack = await callBridge(win, { type: BRIDGE_TYPES.HELLO }, BRIDGE_TYPES.ACK);
  const nonce = ack.nonce;

  // 4A. GET_EXTENSION_CONTEXT happy path + zero-secret audit
  const ctxRes = await callBridge(
    win,
    { type: BRIDGE_TYPES.GET_EXTENSION_CONTEXT, nonce },
    BRIDGE_TYPES.GET_EXTENSION_CONTEXT_RESULT
  );
  const ctxJson = JSON.stringify(ctxRes);
  ok(
    ctxRes.ok === true &&
      ctxRes.unlocked === true &&
      ctxRes.aliasBaseEmail === "dinshaw77@gmail.com" &&
      ctxRes.savedDomainIndex.length === 1 &&
      ctxRes.savedDomainIndex[0].noteId === "n1" &&
      ctxRes.savedDomainIndex[0].noteName === "HDFC NetBanking" &&
      ctxRes.savedDomainIndex[0].domains.includes("hdfc.bank.in") &&
      !ctxJson.includes("SecretPass#99") &&
      !ctxJson.includes("LockedSecret#11") &&
      !ctxJson.includes("JBSWY3DPEHPK3PXP") &&
      !ctxJson.includes("secretbank.com") &&
      !ctxJson.includes("alice"),
    "GET_EXTENSION_CONTEXT returns normalized aliasBaseEmail + non-secret savedDomainIndex excluding locked Sensitive Notes & secrets"
  );

  // 4B. GENERATE_PASSWORD happy path
  const pwRes = await callBridge(
    win,
    { type: BRIDGE_TYPES.GENERATE_PASSWORD, nonce, length: 24 },
    BRIDGE_TYPES.GENERATE_PASSWORD_RESULT
  );
  ok(
    pwRes.ok === true &&
      typeof pwRes.password === "string" &&
      pwRes.password.length === 24 &&
      pwRes.entropyBits >= 100,
    `GENERATE_PASSWORD generates strong 24-char password via pwgen.js (${pwRes.entropyBits} bits)`
  );

  // 4C. SAVE_OR_UPDATE_LOGIN save & update happy paths
  const saveRes = await callBridge(
    win,
    {
      type: BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN,
      nonce,
      hostname: "example.com",
      url: "https://example.com/signup?secret=dropme",
      username: "dinshaw77+example@gmail.com",
      password: "NewStrong!Password99",
      title: "Example Signup",
      mode: "save",
    },
    BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN_RESULT
  );
  const updateRes = await callBridge(
    win,
    {
      type: BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN,
      nonce,
      hostname: "now.hdfc.bank.in",
      url: "https://now.hdfc.bank.in/change-password",
      username: "alice",
      password: "Rotated!Password88",
      mode: "update",
      targetNoteId: "n1",
    },
    BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN_RESULT
  );
  ok(
    saveRes.ok === true &&
      saveRes.mode === "save" &&
      saveRes.noteId === "created-1" &&
      saveCalls[0].hostname === "example.com" &&
      saveCalls[0].url === "https://example.com/signup",
    "SAVE_OR_UPDATE_LOGIN (save) strips query string from URL and delegates cleanly"
  );
  ok(
    updateRes.ok === true &&
      updateRes.mode === "update" &&
      updateRes.noteId === "n1" &&
      saveCalls[1].targetNoteId === "n1",
    "SAVE_OR_UPDATE_LOGIN (update) delegates cleanly with targetNoteId"
  );

  // 4D. Security rejections: bad nonce, untrusted origin, invalid hostname, empty password, kill-switch, locked vault
  const badNonceCtx = await callBridge(
    win,
    { type: BRIDGE_TYPES.GET_EXTENSION_CONTEXT, nonce: "0".repeat(32) },
    BRIDGE_TYPES.GET_EXTENSION_CONTEXT_RESULT
  );
  const badNoncePw = await callBridge(
    win,
    { type: BRIDGE_TYPES.GENERATE_PASSWORD, nonce: "bad" },
    BRIDGE_TYPES.GENERATE_PASSWORD_RESULT
  );
  const badNonceSave = await callBridge(
    win,
    {
      type: BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN,
      nonce: "bad",
      hostname: "example.com",
      password: "Pass!1234",
      mode: "save",
    },
    BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN_RESULT
  );
  ok(
    badNonceCtx.error === "invalid_nonce" &&
      badNoncePw.error === "invalid_nonce" &&
      badNonceSave.error === "invalid_nonce",
    "wrong nonce rejected with invalid_nonce on all 3 new Wave B RPCs"
  );

  const badHostSave = await callBridge(
    win,
    {
      type: BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN,
      nonce,
      hostname: "xn--evil-12a.com",
      password: "Pass!1234",
      mode: "save",
    },
    BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN_RESULT
  );
  const emptyPwSave = await callBridge(
    win,
    {
      type: BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN,
      nonce,
      hostname: "example.com",
      password: "",
      mode: "save",
    },
    BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN_RESULT
  );
  ok(
    badHostSave.ok === false &&
      badHostSave.error === "invalid_hostname" &&
      emptyPwSave.ok === false &&
      emptyPwSave.error === "invalid_password",
    "SAVE_OR_UPDATE_LOGIN rejects punycode/invalid hostname and empty password"
  );

  // Untrusted origin is silently ignored (zero responses posted)
  const countBeforeOriginAttack = win.posted.length;
  win.dispatch(
    { channel: BRIDGE_CHANNEL, type: BRIDGE_TYPES.GENERATE_PASSWORD, nonce, requestId: "evil-origin" },
    { origin: "https://evil.example" }
  );
  ok(
    win.posted.length === countBeforeOriginAttack,
    "untrusted event.origin is silently dropped for GENERATE_PASSWORD"
  );

  // Kill-switch blocks all 3 RPCs
  bridgeDisabled = true;
  const ksCtx = await callBridge(
    win,
    { type: BRIDGE_TYPES.GET_EXTENSION_CONTEXT, nonce },
    BRIDGE_TYPES.GET_EXTENSION_CONTEXT_RESULT
  );
  const ksPw = await callBridge(
    win,
    { type: BRIDGE_TYPES.GENERATE_PASSWORD, nonce },
    BRIDGE_TYPES.GENERATE_PASSWORD_RESULT
  );
  const ksSave = await callBridge(
    win,
    { type: BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN, nonce, hostname: "example.com", password: "Valid!Password", mode: "save" },
    BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN_RESULT
  );
  ok(
    ksCtx.error === "bridge_disabled" &&
      ksPw.error === "bridge_disabled" &&
      ksSave.error === "bridge_disabled",
    "kill-switch (bridgeDisabled=true) blocks all 3 Wave B RPCs"
  );

  // Vault lock rotates nonce and blocks all 3 RPCs
  bridgeDisabled = false;
  unlocked = false;
  notifyVaultLocked();
  const ackLocked = await callBridge(win, { type: BRIDGE_TYPES.HELLO }, BRIDGE_TYPES.ACK);
  const lockedCtx = await callBridge(
    win,
    { type: BRIDGE_TYPES.GET_EXTENSION_CONTEXT, nonce: ackLocked.nonce },
    BRIDGE_TYPES.GET_EXTENSION_CONTEXT_RESULT
  );
  const lockedPw = await callBridge(
    win,
    { type: BRIDGE_TYPES.GENERATE_PASSWORD, nonce: ackLocked.nonce },
    BRIDGE_TYPES.GENERATE_PASSWORD_RESULT
  );
  const lockedSave = await callBridge(
    win,
    {
      type: BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN,
      nonce: ackLocked.nonce,
      hostname: "example.com",
      password: "Valid!Password",
      mode: "save",
    },
    BRIDGE_TYPES.SAVE_OR_UPDATE_LOGIN_RESULT
  );
  ok(
    ackLocked.nonce !== nonce &&
      lockedCtx.error === "vault_locked" &&
      lockedPw.error === "vault_locked" &&
      lockedSave.error === "vault_locked",
    "notifyVaultLocked rotates sessionNonce and locked vault blocks all 3 Wave B RPCs"
  );

  teardownExtensionBridge();
}

// ============================================================================
// SECTION 5 — Mocked MV3 Service Worker v2.1.0 Wave B Behavioral Tests
// ============================================================================
console.log("\n=== 5. Mocked MV3 Service Worker v2.1.0 Wave B Behavioral Tests ===");
{
  const listeners = {
    onInstalled: [],
    onStartup: [],
    onCommand: [],
    onMessage: [],
    contextMenuClicked: [],
  };
  const createdMenus = [];
  let removeAllCalls = 0;
  const tabMessages = [];
  const storageData = {
    vaultBaseUrl: "https://ddastoor.github.io/enotesmgr/www/",
    mutedDomains: [],
  };

  const mockTabs = [
    {
      id: 1,
      windowId: 10,
      active: false,
      url: "https://ddastoor.github.io/enotesmgr/www/",
      title: "eNotesMgr",
    },
    {
      id: 2,
      windowId: 10,
      active: true,
      url: "https://hdfc.bank.in.evil.com/login",
      title: "Fake HDFC",
    },
  ];

  globalThis.chrome = {
    runtime: {
      id: "ext-test-v21",
      lastError: null,
      onInstalled: { addListener: (fn) => listeners.onInstalled.push(fn) },
      onStartup: { addListener: (fn) => listeners.onStartup.push(fn) },
      onMessage: { addListener: (fn) => listeners.onMessage.push(fn) },
    },
    contextMenus: {
      removeAll(cb) {
        removeAllCalls++;
        createdMenus.length = 0;
        if (typeof cb === "function") cb();
      },
      create(item, cb) {
        createdMenus.push(item);
        if (typeof cb === "function") cb();
      },
      onClicked: { addListener: (fn) => listeners.contextMenuClicked.push(fn) },
    },
    commands: {
      onCommand: { addListener: (fn) => listeners.onCommand.push(fn) },
    },
    storage: {
      local: {
        async get(key) {
          if (typeof key === "string") return { [key]: storageData[key] };
          return { ...storageData };
        },
        async set(obj) {
          Object.assign(storageData, obj);
        },
      },
    },
    sidePanel: { async open() {} },
    tabs: {
      async query(q = {}) {
        if (q.active) return mockTabs.filter((t) => t.active);
        return [...mockTabs];
      },
      async get(id) {
        return mockTabs.find((t) => t.id === id);
      },
      async sendMessage(tabId, msg) {
        tabMessages.push({ tabId, msg });
        if (tabId === 1 && msg.type === "BRIDGE_GET_EXTENSION_CONTEXT") {
          return {
            ok: true,
            unlocked: true,
            aliasBaseEmail: "dinshaw77@gmail.com",
            savedDomainIndex: [{ noteId: "n1", noteName: "HDFC Bank", domains: ["hdfc.bank.in"] }],
          };
        }
        if (tabId === 1 && msg.type === "BRIDGE_GENERATE_PASSWORD") {
          return { ok: true, password: "SwGen!StrongPass1234", entropyBits: 130 };
        }
        if (tabId === 1 && msg.type === "BRIDGE_SAVE_OR_UPDATE_LOGIN") {
          return { ok: true, mode: msg.mode, noteId: "n9", noteName: "Saved Site Login" };
        }
        return { ok: true };
      },
    },
    windows: {
      async getLastFocused() {
        return { id: 10, tabs: mockTabs };
      },
    },
    permissions: {
      async contains() {
        return true;
      },
    },
    scripting: {
      async executeScript() {
        return [];
      },
    },
  };

  // Use unique query param so module initializes fresh with our Wave B mock chrome global.
  await import(
    pathToFileURL(path.join(ROOT, "chrome-extension/background/service-worker.js")).href + "?waveB=1"
  );

  const sendSwMessage = (msg, sender = { id: "ext-test-v21" }) =>
    new Promise((resolve) => {
      let asyncFlag = false;
      for (const fn of listeners.onMessage) {
        const ret = fn(msg, sender, (resp) => resolve({ asyncFlag, resp }));
        if (ret === true) asyncFlag = true;
      }
      if (!asyncFlag) resolve({ asyncFlag: false, resp: undefined });
    });

  // 5A. onInstalled registers root + 5 child context menu items
  await listeners.onInstalled[0]();
  const menuIds = createdMenus.map((m) => m.id);
  ok(
    removeAllCalls >= 1 &&
      menuIds.includes("enotesmgr-root") &&
      menuIds.includes("enotesmgr-fill-user") &&
      menuIds.includes("enotesmgr-fill-pass") &&
      menuIds.includes("enotesmgr-copy-totp") &&
      menuIds.includes("enotesmgr-gen-pass") &&
      menuIds.includes("enotesmgr-insert-alias"),
    `onInstalled registers eNotesMgr context menu hierarchy (${menuIds.length} items)`
  );

  // 5B. contextMenus.onClicked dispatches CONTEXT_MENU_ACTION to active web tab (and ignores subframes)
  tabMessages.length = 0;
  await listeners.contextMenuClicked[0]({ menuItemId: "enotesmgr-fill-pass", frameId: 0 }, mockTabs[1]);
  await listeners.contextMenuClicked[0]({ menuItemId: "enotesmgr-fill-pass", frameId: 2 }, mockTabs[1]);
  ok(
    tabMessages.length === 1 &&
      tabMessages[0].tabId === 2 &&
      tabMessages[0].msg.type === "CONTEXT_MENU_ACTION" &&
      tabMessages[0].msg.action === "fill-pass",
    "contextMenus.onClicked sends CONTEXT_MENU_ACTION to top frame only and ignores frameId !== 0"
  );

  // 5C. Ctrl+Shift+L (trigger-autofill) command sends TRIGGER_AUTOFILL_SHORTCUT to active web tab
  tabMessages.length = 0;
  await listeners.onCommand[0]("trigger-autofill");
  ok(
    tabMessages.length === 1 &&
      tabMessages[0].tabId === 2 &&
      tabMessages[0].msg.type === "TRIGGER_AUTOFILL_SHORTCUT",
    "commands.onCommand('trigger-autofill') dispatches TRIGGER_AUTOFILL_SHORTCUT to active web tab"
  );

  // 5D. GET_EXTENSION_CONTEXT evaluates phishingRisk using phishing-guard.js
  const swCtx = await sendSwMessage(
    { type: "GET_EXTENSION_CONTEXT", hostname: "hdfc.bank.in.evil.com" },
    { id: "ext-test-v21", tab: mockTabs[1], frameId: 0 }
  );
  ok(
    swCtx.asyncFlag === true &&
      swCtx.resp?.ok === true &&
      swCtx.resp.aliasBaseEmail === "dinshaw77@gmail.com" &&
      swCtx.resp.phishingRisk?.level === "danger" &&
      swCtx.resp.phishingRisk?.code === "subdomain_spoof",
    "SW GET_EXTENSION_CONTEXT returns aliasBaseEmail + danger/subdomain_spoof phishingRisk for hdfc.bank.in.evil.com"
  );

  // 5E. GENERATE_PASSWORD & SAVE_OR_UPDATE_LOGIN relay cleanly + subframe/hostname mismatch guards
  const swPw = await sendSwMessage(
    { type: "GENERATE_PASSWORD", length: 20 },
    { id: "ext-test-v21", tab: mockTabs[1], frameId: 0 }
  );
  const swSaveOk = await sendSwMessage(
    {
      type: "SAVE_OR_UPDATE_LOGIN",
      hostname: "hdfc.bank.in.evil.com",
      username: "user",
      password: "Password!99",
      mode: "save",
    },
    { id: "ext-test-v21", tab: mockTabs[1], frameId: 0 }
  );
  const swSaveHostSpoof = await sendSwMessage(
    {
      type: "SAVE_OR_UPDATE_LOGIN",
      hostname: "hdfc.bank.in",
      username: "user",
      password: "Password!99",
      mode: "save",
    },
    { id: "ext-test-v21", tab: mockTabs[1], frameId: 0 }
  );
  const swSaveSubframe = await sendSwMessage(
    {
      type: "SAVE_OR_UPDATE_LOGIN",
      hostname: "hdfc.bank.in.evil.com",
      username: "user",
      password: "Password!99",
      mode: "save",
    },
    { id: "ext-test-v21", tab: mockTabs[1], frameId: 3 }
  );

  ok(
    swPw.resp?.ok === true && swPw.resp.password === "SwGen!StrongPass1234",
    "SW GENERATE_PASSWORD relays cleanly through unlocked vault tab"
  );
  ok(
    swSaveOk.resp?.ok === true && swSaveOk.resp.noteName === "Saved Site Login",
    "SW SAVE_OR_UPDATE_LOGIN relays cleanly when sender hostname matches tab URL"
  );
  ok(
    swSaveHostSpoof.resp?.ok === false &&
      swSaveHostSpoof.resp.reason === "hostname_mismatch" &&
      swSaveSubframe.resp?.ok === false &&
      swSaveSubframe.resp.reason === "subframe_rejected",
    "SW SAVE_OR_UPDATE_LOGIN rejects forged hostname mismatch and subframe senders"
  );

  delete globalThis.chrome;
}

console.log(`\nSummary: ${passed} passed, ${failures} failed`);
if (failures > 0) {
  process.exit(1);
}
