// Phase 5 Wave 8 exhaustive unit, adversarial parser, extension bridge security,
// MV3 static audit, and pure-Node ZIP byte-parity test suite (Node 22, zero DOM).
//
// Sections:
//   1. Domain Parsing, Public Suffixes & Anti-Phishing (www/js/lib/loginParser.js)
//   2. Multi-Login Free-Flowing Extractor & Lossless Template Converter (www/js/lib/loginParser.js)
//   3. Companion Extension Bridge Security, Nonce, Origin & Race Conditions (www/js/lib/extensionBridge.js)
//   4. Extension MV3 Security Audit, Pure-Node ZIP Parser, Byte-Parity & Branding Guardrail
//   5. Mobile Web -> Native Android App APK Download Helpers (www/js/lib/androidDownload.js)
//   6. Smart Automatic Background Sync Controller (www/js/lib/autoSync.js)
//   7. Sensitive Note Conversion & Password Rotation Policy (www/js/lib/noteSensitivity.js)
//
// Usage: node tests/phase5-wave8.test.mjs

import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { execFileSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

const TESTS_DIR = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(TESTS_DIR, "..");
const EXT_DIR = path.join(ROOT, "chrome-extension");
const ZIP_PATH = path.join(ROOT, "www", "downloads", "eNotesMgr-Companion-Chrome.zip");
const imp = (rel) => import(pathToFileURL(path.join(ROOT, rel)).href);

const {
  isLoopbackHost,
  extractHostname,
  extractRegistrableDomain,
  matchDomainToLogin,
  matchTitleBrandToHostname,
  scoreDomainSearchMatch,
  isLikelyUnlabeledPassword,
  isLikelyUnlabeledUsername,
  extractAllLoginsFromHtml,
  isAlreadyStructuredLogin,
  buildLoginConversionPlan,
  createInteractiveLoginMapper,
} = await imp("www/js/lib/loginParser.js");

const {
  BRIDGE_CHANNEL,
  BRIDGE_TYPES,
  initExtensionBridge,
  notifyVaultLocked,
  isExtensionDetected,
  teardownExtensionBridge,
} = await imp("www/js/lib/extensionBridge.js");

const { SENSITIVE_PREFIX, wrapSensitive } = await imp("www/js/lib/sensitiveNote.js");
const { NOTE_TEMPLATES } = await imp("www/js/lib/templates.js");
const { verifyTotp } = await imp("www/js/lib/totp.js");
const { rotatePasswordInHtml, detectLoginCombo } = await imp("www/js/lib/smartNote.js");
const { runLocalPasswordAudit } = await imp("www/js/lib/breachAudit.js");
const {
  collectRuntimeFiles,
  createDeterministicZipBuffer,
  computeCrc32,
} = await imp("scripts/build-extension-zip.mjs");

const {
  ANDROID_APK_DOWNLOAD_URL,
  ANDROID_RELEASES_PAGE_URL,
  ANDROID_APK_FILENAME,
  MOBILE_VIEWPORT_QUERY,
  isIosUserAgent,
  shouldShowAndroidAppDownload,
  isOfflineForDownload,
  triggerAndroidApkDownload,
} = await imp("www/js/lib/androidDownload.js");

const {
  AUTO_SYNC_BACKOFF_MS,
  FOREGROUND_STALE_SYNC_MS,
  PERIODIC_SYNC_INTERVAL_MS,
  CONNECTED_PILL_TTL_MS,
  NON_RETRYABLE_REASONS,
  createAutoSyncController,
} = await imp("www/js/lib/autoSync.js");

const {
  SENSITIVE_MIN_PASSWORD_LENGTH,
  validateNotePasswordRule,
  validateSensitivityTransitionInputs,
  buildConvertedNoteMeta,
  remapSettingsForNoteReplacement,
  isScratchpadNoteEntry,
} = await imp("www/js/lib/noteSensitivity.js");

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

function flushMicrotasks(turns = 6) {
  let p = Promise.resolve();
  for (let i = 0; i < turns; i++) {
    p = p.then(() => undefined);
  }
  return p;
}

function waitForPosted(mockWin, predicate, timeoutMs = 2000) {
  const existing = mockWin.posted.find(predicate);
  if (existing) return Promise.resolve(existing);
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      mockWin.removePostObserver(onPost);
      reject(new Error("Timed out waiting for bridge postMessage response"));
    }, timeoutMs);
    const onPost = (entry) => {
      if (predicate(entry)) {
        clearTimeout(timer);
        mockWin.removePostObserver(onPost);
        resolve(entry);
      }
    };
    mockWin.addPostObserver(onPost);
  });
}

// ============================================================================
// SECTION 1 — Domain Parsing, Public Suffixes & Anti-Phishing (loginParser.js)
// ============================================================================
console.log("\n=== 1. Domain Parsing, Public Suffixes & Anti-Phishing ===");

{
  // 1A. isLoopbackHost happy & adversarial checks
  const validLoopbacks = ["localhost", "LOCALHOST", "localhost.", " 127.0.0.1 ", "127.0.0.1"];
  for (const h of validLoopbacks) {
    ok(isLoopbackHost(h) === true, `isLoopbackHost accepts ${JSON.stringify(h)}`);
  }

  const invalidLoopbacks = [
    "::1",
    "[::1]",
    "127.0.0.2",
    "127.1",
    "0.0.0.0",
    "127.0.0.1.",
    "localhost.evil.com",
    "sub.localhost",
    "localhost:8000",
    "localhost\u0000",
    "local host",
    "",
    null,
    undefined,
    127,
  ];
  for (const h of invalidLoopbacks) {
    ok(isLoopbackHost(h) === false, `isLoopbackHost rejects ${JSON.stringify(h)}`);
  }

  // 1B. Valid hosts across schemes, bare domains, subdomains, ports, trailing dots,
  // uppercase, and all target multi-label public suffixes.
  const validDomainCases = [
    ["https://example.com", "example.com", "example.com"],
    ["http://LOGIN.EXAMPLE.COM:8080/auth?next=/home#top", "login.example.com", "example.com"],
    ["example.com.", "example.com", "example.com"],
    ["https://NETBANKING.HDFCBANK.CO.IN:8443/NetBanking/", "netbanking.hdfcbank.co.in", "hdfcbank.co.in"],
    ["hdfcbank.co.in", "hdfcbank.co.in", "hdfcbank.co.in"],
    ["portal.uidai.org.in.", "portal.uidai.org.in", "uidai.org.in"],
    ["https://incometax.gov.in/iec/foportal", "incometax.gov.in", "incometax.gov.in"],
    ["http://ONLINE.BARCLAYS.CO.UK:443/signin", "online.barclays.co.uk", "barclays.co.uk"],
    ["my.commbank.com.au/netbank", "my.commbank.com.au", "commbank.com.au"],
    ["https://auth.rakuten.co.jp.", "auth.rakuten.co.jp", "rakuten.co.jp"],
    ["internet.dbs.com.sg:443", "internet.dbs.com.sg", "dbs.com.sg"],
    ["https://acesso.ITAU.COM.BR/login", "acesso.itau.com.br", "itau.com.br"],
    ["a.b.c.hdfcbank.co.in:9443/path", "a.b.c.hdfcbank.co.in", "hdfcbank.co.in"],
    ["HTTPS://PORTAL.HDFCBANK.CO.IN:1/minport", "portal.hdfcbank.co.in", "hdfcbank.co.in"],
    ["https://maxport.example.com:65535/ok", "maxport.example.com", "example.com"],
    ["https://my.govt.nz.example.co.nz", "my.govt.nz.example.co.nz", "example.co.nz"],
    ["portal.iitb.ac.in", "portal.iitb.ac.in", "iitb.ac.in"],
    ["https://auth.example.co.za/signin", "auth.example.co.za", "example.co.za"],
    ["https://id.naver.co.kr/login", "id.naver.co.kr", "naver.co.kr"],
    ["https://portal.sat.gob.mx/app", "portal.sat.gob.mx", "sat.gob.mx"],
    ["https://now.hdfc.bank.in/auth/realms/retail/protocol/openid-connect/auth", "now.hdfc.bank.in", "hdfc.bank.in"],
    ["https://omni.axis.bank.in/login", "omni.axis.bank.in", "axis.bank.in"],
    ["https://retail.sbi.bank.in/retail/login.htm", "retail.sbi.bank.in", "sbi.bank.in"],
    ["https://portal.bajaj.fin.in/signin", "portal.bajaj.fin.in", "bajaj.fin.in"],
    ["https://ib.itau.b.br/login", "ib.itau.b.br", "itau.b.br"],
  ];
  for (const [input, expectedHost, expectedReg] of validDomainCases) {
    const gotHost = extractHostname(input);
    const gotReg = extractRegistrableDomain(input);
    ok(
      gotHost === expectedHost && gotReg === expectedReg,
      `valid domain parse ${JSON.stringify(input)} -> host=${gotHost}, reg=${gotReg}`
    );
  }

  // Loopback URLs extract exact loopback hostname, and extractRegistrableDomain returns null.
  const loopbackUrlCases = [
    ["http://localhost:8000/www/", "localhost"],
    ["localhost:3000", "localhost"],
    ["LOCALHOST.", "localhost"],
    ["http://127.0.0.1:8080/app", "127.0.0.1"],
    ["127.0.0.1:5173", "127.0.0.1"],
    ["https://127.0.0.1/login", "127.0.0.1"],
  ];
  for (const [input, expectedHost] of loopbackUrlCases) {
    ok(
      extractHostname(input) === expectedHost && extractRegistrableDomain(input) === null,
      `loopback parse ${JSON.stringify(input)} -> host=${expectedHost}, reg=null`
    );
  }

  // Subdomain of .localhost returns null for registrable domain
  ok(
    extractHostname("app.localhost") === "app.localhost" &&
      extractRegistrableDomain("app.localhost") === null,
    "app.localhost extracts hostname but returns null registrable domain"
  );

  // 1C. matchDomainToLogin happy paths
  const positiveMatchCases = [
    ["netbanking.hdfcbank.co.in", "hdfcbank.co.in"],
    ["hdfcbank.co.in", "https://netbanking.hdfcbank.co.in:8443/NetBanking/"],
    ["cards.hdfcbank.co.in.", "HDFCBANK.CO.IN"],
    ["localhost", "localhost:8000"],
    ["http://localhost:3000/login", "http://LOCALHOST:9000/www/"],
    ["127.0.0.1", "127.0.0.1:8080"],
    ["https://127.0.0.1:8443/auth", "127.0.0.1"],
    ["online.barclays.co.uk", "https://barclays.co.uk/login"],
    ["login.commbank.com.au", "www.commbank.com.au"],
    ["id.rakuten.co.jp", "rakuten.co.jp"],
    ["ib.dbs.com.sg", "https://dbs.com.sg"],
    ["acesso.itau.com.br", "itau.com.br"],
    ["portal.incometax.gov.in", "incometax.gov.in"],
    ["my.uidai.org.in", "uidai.org.in"],
    ["now.hdfc.bank.in", "https://netbanking.hdfc.bank.in/NetBanking/"],
    ["netbanking.hdfc.bank.in", "hdfc.bank.in"],
    ["portal.bajaj.fin.in", "bajaj.fin.in"],
    ["ib.itau.b.br", "itau.b.br"],
  ];
  for (const [pageHost, loginTarget] of positiveMatchCases) {
    ok(
      matchDomainToLogin(pageHost, loginTarget) === true,
      `matchDomainToLogin(${JSON.stringify(pageHost)}, ${JSON.stringify(loginTarget)}) === true`
    );
  }

  // 1D. Adversarial phishing & spoof rejections on matchDomainToLogin
  const antiPhishingRejections = [
    ["hdfcbank-login.co.in", "hdfcbank.co.in"],
    ["hdfcbank.co.in.evil.com", "hdfcbank.co.in"],
    ["myhdfcbank.com", "hdfcbank.com"],
    ["evil-hdfcbank.com", "hdfcbank.com"],
    ["hdfcbank.com", "hdfcbank.co.in"],
    ["hdfcbank.co.in", "icicibank.co.in"],
    ["now.hdfc.bank.in", "omni.axis.bank.in"],
    ["now.hdfc.bank.in", "retail.sbi.bank.in"],
    ["omni.axis.bank.in", "retail.sbi.bank.in"],
    ["now.hdfc.bank.in", "bank.in"],
    ["bank.in", "bank.in"],
    ["portal.bajaj.fin.in", "login.tata.fin.in"],
    ["fin.in", "fin.in"],
    ["ib.itau.b.br", "ib.bradesco.b.br"],
    ["b.br", "b.br"],
    ["co.in", "co.in"],
    ["co.uk", "co.uk"],
    ["co.uk", "barclays.co.uk"],
    ["localhost", "127.0.0.1"],
    ["localhost", "localhost.evil.com"],
    ["127.0.0.1", "127.0.0.2"],
    ["192.168.1.1", "192.168.1.1"],
    ["10.0.0.1", "10.0.0.1"],
    ["[::1]", "[::1]"],
    ["0x7f000001", "127.0.0.1"],
    ["2130706433", "127.0.0.1"],
    ["xn--hdfcbank-12a.com", "xn--hdfcbank-12a.com"],
    ["sub.xn--p1ai.org", "sub.xn--p1ai.org"],
    ["https://hdfcbank.com@evil.com", "hdfcbank.com"],
    ["alice@hdfcbank.com", "hdfcbank.com"],
    ["javascript:alert(1)", "hdfcbank.com"],
  ];
  for (const [pageHost, loginTarget] of antiPhishingRejections) {
    ok(
      matchDomainToLogin(pageHost, loginTarget) === false,
      `anti-phishing rejects matchDomainToLogin(${JSON.stringify(pageHost)}, ${JSON.stringify(loginTarget)})`
    );
  }

  // 1E. Adversarial extractHostname / extractRegistrableDomain rejections (must return null)
  const barePublicSuffixes = [
    "co.in",
    "org.in",
    "gov.in",
    "co.uk",
    "com.au",
    "co.jp",
    "com.sg",
    "com.br",
    "bank.in",
    "fin.in",
    "b.br",
    "https://bank.in/login",
    "https://fin.in/",
    "https://co.in/login",
    "https://co.uk.",
  ];
  for (const suffix of barePublicSuffixes) {
    ok(
      extractRegistrableDomain(suffix) === null,
      `extractRegistrableDomain rejects bare public suffix ${JSON.stringify(suffix)}`
    );
  }

  const invalidHostInputs = [
    // Raw non-loopback IPv4
    "192.168.1.1",
    "http://192.168.1.1:8080/admin",
    "10.0.0.1",
    "172.16.0.1",
    "127.0.0.2",
    "0.0.0.0",
    // IPv6 literals
    "[::1]",
    "http://[::1]:8000/",
    "::1",
    "http://[2001:db8::1]/",
    // Obfuscated IPv4 / parser differentials
    "0x7f000001",
    "http://0x7f000001/",
    "2130706433",
    "http://2130706433/",
    "127.1",
    "0177.0.0.1",
    "0x7f.0.0.1",
    "127.0.0.1.",
    // Punycode & Unicode IDN homographs
    "xn--hdfcbank-12a.com",
    "https://xn--hdfcbank-12a.com/login",
    "sub.xn--p1ai.org",
    "XN--80AK6AA92E.COM",
    "https://\u0430\u0440\u0440\u04cf\u0435.com",
    "hdfcbank\u3002co.in",
    // Dangerous / non-HTTP schemes
    "javascript:alert(1)",
    "javascript://hdfcbank.com/%0aalert(1)",
    "data:text/html,<script>alert(1)</script>",
    "file:///etc/passwd",
    "chrome://extensions",
    "chrome-extension://abcdefghijklmnop/popup.html",
    "about:blank",
    "mailto:a@b.com",
    "otpauth://totp/HDFC:alice?secret=JBSWY3DPEHPK3PXP",
    "ftp://hdfcbank.com/pub",
    "blob:https://hdfcbank.com/uuid",
    "vbscript:msgbox(1)",
    // Emails & userinfo @ spoofs
    "alice@hdfcbank.com",
    "https://hdfcbank.com@evil.com",
    "https://user:pass@hdfcbank.com/login",
    "hdfcbank.co.in@evil.com",
    // Backslashes, control chars, whitespace, bad ports, malformed labels
    "https://hdfcbank.com\\@evil.com",
    "hdfcbank.com\\evil.com",
    "\\\\evil.com",
    "//evil.com",
    "/relative/path",
    "hdfcbank.com\u0000.evil.com",
    "hdfcbank.com\n",
    "hdfcbank.com\t",
    "hdfcbank .com",
    "hdfcbank.com:0",
    "hdfcbank.com:65536",
    "hdfcbank.com:abc",
    "hdfcbank.com::443",
    "hdfcbank..com",
    "-hdfcbank.com",
    "hdfcbank-.com",
    "hdfcbank.com..",
    "foo.123",
    "a".repeat(64) + ".com",
    ("a".repeat(50) + ".").repeat(5) + "com",
    "",
    "   ",
    null,
    undefined,
    42,
  ];
  for (const bad of invalidHostInputs) {
    ok(
      extractHostname(bad) === null && extractRegistrableDomain(bad) === null,
      `extractHostname & extractRegistrableDomain reject ${JSON.stringify(bad)}`
    );
  }

  // 1F. matchTitleBrandToHostname positive & rejection matrix
  const titleMatchesPositive = [
    ["HDFC Bank", "netbanking.hdfcbank.co.in", "hdfcbank"],
    ["HDFC", "hdfcbank.com", "hdfcbank"],
    ["GitHub", "github.com", "github"],
    ["My GitHub Personal Login", "gist.github.com", "github"],
    ["ICICI Bank", "icicibank.co.in", "icicibank"],
    ["ICICI Bank Corporate", "infinity.icicibank.co.in", "icicibank"],
    ["Caf\u00e9's GitHub Credentials", "github.com", "github"],
  ];
  for (const [title, host, expectedBrand] of titleMatchesPositive) {
    const res = matchTitleBrandToHostname(title, host);
    ok(
      res.matched === true && res.matchType === "title" && res.brand === expectedBrand,
      `matchTitleBrandToHostname(${JSON.stringify(title)}, ${JSON.stringify(host)}) -> matched=true, matchType=title, brand=${res.brand}`
    );
  }

  const titleMatchesRejected = [
    // Generic domain labels
    ["Bank", "bank.com"],
    ["Login", "login.com"],
    ["Portal", "portal.co.in"],
    ["Mail", "mail.com"],
    ["Web", "web.com"],
    ["App", "app.com"],
    ["Account", "account.com"],
    ["Secure", "secure.com"],
    ["Cloud", "cloud.com"],
    ["Pay", "pay.com"],
    // < 3 character primary domain label
    ["AB", "ab.com"],
    ["X", "x.com"],
    // Unrelated titles
    ["SBI Bank", "hdfcbank.com"],
    ["Axis Bank", "hdfcbank.co.in"],
    ["Google", "github.com"],
    // Phishing / unknown suffix / hyphen lookalikes
    ["HDFC Bank", "hdfcbank-login.co.in"],
    ["HDFC", "hdfcevil.com"],
    ["HDFC", "hdfcbank.co.in.evil.com"],
    // Loopback, bare suffix, punycode, empty
    ["localhost", "localhost"],
    ["HDFC", "co.in"],
    ["HDFC", "xn--hdfc-12a.com"],
    ["", "github.com"],
    [null, "github.com"],
  ];
  for (const [title, host] of titleMatchesRejected) {
    const res = matchTitleBrandToHostname(title, host);
    ok(
      res.matched === false && res.matchType === "title" && res.brand === null,
      `matchTitleBrandToHostname rejects (${JSON.stringify(title)}, ${JSON.stringify(host)})`
    );
  }

  // 1G. scoreDomainSearchMatch ranking & sensitive/binary isolation
  const domainHit = scoreDomainSearchMatch(
    "netbanking.hdfcbank.co.in",
    "Banking Note",
    "<div>Website: https://hdfcbank.co.in/login</div><div>Username: alice</div><div>Password: Secret!1</div>"
  );
  const titleHit = scoreDomainSearchMatch(
    "netbanking.hdfcbank.co.in",
    "HDFC Bank",
    "<div>Customer ID: 55112233</div>"
  );
  const literalHit = scoreDomainSearchMatch(
    "hdfcbank.co.in",
    "Misc Travel Checklist",
    "<div>Remember to check hdfcbank.co.in forex card charges before flying</div>"
  );
  const noHit = scoreDomainSearchMatch(
    "hdfcbank.co.in",
    "Grocery List",
    "<div>Milk, Bread, Apples</div>"
  );

  ok(
    domainHit.matched === true && domainHit.rank === 3 && domainHit.matchType === "domain",
    `scoreDomainSearchMatch domain match gets rank 3 (got rank=${domainHit.rank}, type=${domainHit.matchType})`
  );
  ok(
    titleHit.matched === true && titleHit.rank === 2 && titleHit.matchType === "title",
    `scoreDomainSearchMatch title match gets rank 2 (got rank=${titleHit.rank}, type=${titleHit.matchType})`
  );
  ok(
    literalHit.matched === true && literalHit.rank === 1 && literalHit.matchType === "literal",
    `scoreDomainSearchMatch literal match gets rank 1 (got rank=${literalHit.rank}, type=${literalHit.matchType})`
  );
  ok(
    domainHit.rank > titleHit.rank && titleHit.rank > literalHit.rank && noHit.matched === false && noHit.rank === 0,
    "scoreDomainSearchMatch strictly ranks domain (3) > title (2) > literal (1) > none (0)"
  );

  // Domain match on standalone link even without a password
  const linkOnlyDomainHit = scoreDomainSearchMatch(
    "hdfcbank.co.in",
    "Help Links",
    '<div><a href="https://portal.hdfcbank.co.in/help">Help</a></div>'
  );
  ok(
    linkOnlyDomainHit.matched === true && linkOnlyDomainHit.rank === 3 && linkOnlyDomainHit.matchType === "domain",
    "scoreDomainSearchMatch detects rank-3 domain match on standalone safe link"
  );

  // Hard security invariant: NEVER scans locked Sensitive Note envelopes or binary data: payloads
  const lockedEnvelopeReal = wrapSensitive("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=");
  const lockedEnvelopeAdversarial =
    SENSITIVE_PREFIX + "Website: https://hdfcbank.co.in\nUsername: alice\nPassword: Secret";
  const sensHit1 = scoreDomainSearchMatch("hdfcbank.co.in", "Private Locker", lockedEnvelopeReal);
  const sensHit2 = scoreDomainSearchMatch("hdfcbank.co.in", "Private Locker", lockedEnvelopeAdversarial);
  const binHit = scoreDomainSearchMatch(
    "hdfcbank.co.in",
    "Scanned Statement",
    "data:application/pdf;name=hdfcbank.co.in;base64,JVBERi0xLjQK"
  );
  ok(
    sensHit1.matched === false && sensHit1.rank === 0 && sensHit2.matched === false && sensHit2.rank === 0,
    "scoreDomainSearchMatch NEVER scans or leaks inside locked Sensitive Note envelopes"
  );
  ok(
    binHit.matched === false && binHit.rank === 0,
    "scoreDomainSearchMatch NEVER scans binary data: payloads"
  );
  ok(
    scoreDomainSearchMatch("", "HDFC Bank", "<div>Website: hdfcbank.co.in</div>").matched === false,
    "scoreDomainSearchMatch returns no match on empty query"
  );
}

// ============================================================================
// SECTION 2 — Multi-Login Extractor & Lossless Template Converter
// ============================================================================
console.log("\n=== 2. Multi-Login Extractor & Lossless Template Converter ===");

{
  // 2A. Messy free-flowing notes: separate lines, prose, tables, lists, inline tags, bare emails
  const proseNote = [
    "<p>Main personal banking login details for bill payments.</p>",
    "<div>Website: netbanking.hdfcbank.co.in (retail portal)</div>",
    "<div>Customer ID: 88224466</div>",
    "<div>Login Password: ||Hdfc#Live!2026||</div>",
    "<p>Call relationship manager if account gets locked.</p>",
  ].join("\n");
  const proseRes = extractAllLoginsFromHtml(proseNote, "HDFC Retail");
  ok(
    proseRes.hasCredentials === true &&
      proseRes.logins.length === 1 &&
      proseRes.logins[0].website === "https://netbanking.hdfcbank.co.in" &&
      proseRes.logins[0].domain === "hdfcbank.co.in" &&
      proseRes.logins[0].username === "88224466" &&
      proseRes.logins[0].password === "Hdfc#Live!2026",
    "extracts credentials cleanly from free-flowing prose note with ||masked|| password"
  );
  const proseRem = proseRes.remainingBlocks.join("\n");
  ok(
    proseRem.includes("Main personal banking login details") &&
      proseRem.includes("(retail portal)") &&
      proseRem.includes("Call relationship manager"),
    "preserves prose paragraphs and trailing website inline note in remainingBlocks"
  );

  // HTML table format (2-col rows)
  const tableNote = `
    <table><tbody>
      <tr><th>Website</th><td><a href="https://github.com/login">GitHub</a></td></tr>
      <tr><td>Username</td><td>octo.dev@acme.io</td></tr>
      <tr><td>Password</td><td><span class="secret-mask">Gh!Table#99</span></td></tr>
      <tr><td>Org Team</td><td>Platform Security</td></tr>
    </tbody></table>
  `;
  const tableRes = extractAllLoginsFromHtml(tableNote, "GitHub Table");
  ok(
    tableRes.hasCredentials &&
      tableRes.logins.length === 1 &&
      tableRes.logins[0].domain === "github.com" &&
      tableRes.logins[0].username === "octo.dev@acme.io" &&
      tableRes.logins[0].password === "Gh!Table#99" &&
      tableRes.remainingBlocks.join("\n").includes("Platform Security") &&
      tableRes.remainingBlocks.join("\n").includes("<table><tbody>"),
    "extracts credentials from HTML <table> rows and preserves remaining table row verbatim"
  );

  // Bullet list format (<li>)
  const listNote = `
    <ul>
      <li>URL: https://gitlab.com/users/sign_in</li>
      <li>User: alice.gitlab</li>
      <li>Pwd: Gl$Bullet77</li>
      <li>SSH Fingerprint: SHA256:xyz987</li>
    </ul>
  `;
  const listRes = extractAllLoginsFromHtml(listNote, "GitLab");
  ok(
    listRes.hasCredentials &&
      listRes.logins.length === 1 &&
      listRes.logins[0].domain === "gitlab.com" &&
      listRes.logins[0].username === "alice.gitlab" &&
      listRes.logins[0].password === "Gl$Bullet77" &&
      listRes.remainingBlocks.join("\n").includes("<ul><li>SSH Fingerprint: SHA256:xyz987</li></ul>"),
    "extracts credentials from <ul><li> bullet list and preserves unconsumed list items"
  );

  // Inline <b> / <span> / <br> formatting
  const inlineBrNote =
    "<b>Website:</b> https://dashboard.stripe.com<br><span><b>Email:</b> billing@acme.io</span><br><b>Pass:</b> Str!pe#42<br>Invoice contact: finance@acme.io";
  const inlineBrRes = extractAllLoginsFromHtml(inlineBrNote, "Stripe");
  ok(
    inlineBrRes.hasCredentials &&
      inlineBrRes.logins.length === 1 &&
      inlineBrRes.logins[0].domain === "stripe.com" &&
      inlineBrRes.logins[0].username === "billing@acme.io" &&
      inlineBrRes.logins[0].password === "Str!pe#42" &&
      inlineBrRes.remainingBlocks.join("\n").includes("Invoice contact: finance@acme.io"),
    "extracts credentials from inline <b>/<span>/<br> formatting without losing trailing note"
  );

  // Bare email BEFORE Password:
  const bareEmailBefore = "<div>https://notion.so</div><div>jane.before@acme.org</div><div>Password: Not!onBefore1</div>";
  const resBefore = extractAllLoginsFromHtml(bareEmailBefore, "Notion");
  ok(
    resBefore.logins.length === 1 &&
      resBefore.logins[0].domain === "notion.so" &&
      resBefore.logins[0].username === "jane.before@acme.org" &&
      resBefore.logins[0].password === "Not!onBefore1",
    "promotes unlabeled bare email appearing BEFORE Password: into username"
  );

  // Bare email RIGHT AFTER Password:
  const bareEmailAfter = "<div>https://linear.app</div><div>Password: Lin!earAfter2</div><div>ops.after@acme.org</div>";
  const resAfter = extractAllLoginsFromHtml(bareEmailAfter, "Linear");
  ok(
    resAfter.logins.length === 1 &&
      resAfter.logins[0].domain === "linear.app" &&
      resAfter.logins[0].username === "ops.after@acme.org" &&
      resAfter.logins[0].password === "Lin!earAfter2",
    "promotes unlabeled bare email appearing RIGHT AFTER Password: into username"
  );

  // 2B. Multi-login notes separated by headings, <hr>, repeated fields, and blank-line clusters
  // 2B-1: Headings (Personal + Corporate banking)
  const multiHeadingHtml = `
    <h3>Personal Banking</h3>
    <div>Website: https://netbanking.hdfcbank.co.in</div>
    <div>Customer ID: personal_101</div>
    <div>Password: Pers#Pass!101</div>
    <div>TOTP: JBSWY3DPEHPK3PXP</div>
    <div>Branch: Koramangala Personal</div>
    <h3>Corporate Banking</h3>
    <div>Website: https://enets.hdfcbank.co.in</div>
    <div>User ID: corp_admin_202</div>
    <div>Password: Corp#Pass!202</div>
    <div>TOTP: MFRGGZDFMZTWQ2LK</div>
    <div>RM Phone: +91-9876543210</div>
  `;
  const mhRes = extractAllLoginsFromHtml(multiHeadingHtml, "HDFC Accounts");
  ok(
    mhRes.logins.length === 2 &&
      mhRes.logins[0].label === "Personal Banking" &&
      mhRes.logins[0].username === "personal_101" &&
      mhRes.logins[0].password === "Pers#Pass!101" &&
      mhRes.logins[0].totpSpec?.secret === "JBSWY3DPEHPK3PXP" &&
      mhRes.logins[1].label === "Corporate Banking" &&
      mhRes.logins[1].username === "corp_admin_202" &&
      mhRes.logins[1].password === "Corp#Pass!202" &&
      mhRes.logins[1].totpSpec?.secret === "MFRGGZDFMZTWQ2LK",
    "multi-login (headings): separates Personal & Corporate banking with ZERO cross-contamination"
  );
  ok(
    mhRes.remainingBlocks.join("\n").includes("Koramangala Personal") &&
      mhRes.remainingBlocks.join("\n").includes("+91-9876543210"),
    "multi-login (headings): preserves non-credential lines from both sections"
  );

  // 2B-2: <hr> divider
  const multiHrHtml = [
    "<div>Website: https://personal.icicibank.co.in</div>",
    "<div>Username: icici_p</div>",
    "<div>Password: IciciPers#1</div>",
    "<hr>",
    "<div>Website: https://corp.icicibank.co.in</div>",
    "<div>Username: icici_c</div>",
    "<div>Password: IciciCorp#2</div>",
  ].join("\n");
  const hrRes = extractAllLoginsFromHtml(multiHrHtml, "ICICI");
  ok(
    hrRes.logins.length === 2 &&
      hrRes.logins[0].username === "icici_p" &&
      hrRes.logins[0].password === "IciciPers#1" &&
      hrRes.logins[1].username === "icici_c" &&
      hrRes.logins[1].password === "IciciCorp#2",
    "multi-login (<hr> divider): extracts 2 clean logins with zero bleed"
  );

  // 2B-3: Repeated Website:/Username:/Password: with NO divider
  const multiRepeatHtml = [
    "<div>Website: https://aws.amazon.com</div>",
    "<div>Username: dev-root</div>",
    "<div>Password: AwsDev!111</div>",
    "<div>Website: https://console.cloud.google.com</div>",
    "<div>Username: gcp-ops@acme.io</div>",
    "<div>Password: GcpOps!222</div>",
  ].join("\n");
  const repRes = extractAllLoginsFromHtml(multiRepeatHtml, "Cloud Accounts");
  ok(
    repRes.logins.length === 2 &&
      repRes.logins[0].domain === "amazon.com" &&
      repRes.logins[0].username === "dev-root" &&
      repRes.logins[0].password === "AwsDev!111" &&
      repRes.logins[1].domain === "google.com" &&
      repRes.logins[1].username === "gcp-ops@acme.io" &&
      repRes.logins[1].password === "GcpOps!222",
    "multi-login (repeated fields): splits on repeated Website/Username/Password cleanly"
  );

  // 2B-4: Blank-line clusters (and lone TOTP after blank line attaches to previous login)
  const multiBlankText = [
    "Website: https://first.example.com",
    "Username: first_user",
    "Password: First!Pass1",
    "",
    "TOTP: JBSWY3DPEHPK3PXP",
    "",
    "Website: https://second.example.org",
    "Username: second_user",
    "Password: Second!Pass2",
  ].join("\r\n");
  const blankRes = extractAllLoginsFromHtml(multiBlankText, "Clusters");
  ok(
    blankRes.logins.length === 2 &&
      blankRes.logins[0].domain === "example.com" &&
      blankRes.logins[0].username === "first_user" &&
      blankRes.logins[0].totpSpec?.secret === "JBSWY3DPEHPK3PXP" &&
      blankRes.logins[1].domain === "example.org" &&
      blankRes.logins[1].username === "second_user" &&
      blankRes.logins[1].totpSpec === null,
    "multi-login (blank-line clusters + CRLF): splits clusters & attaches lone TOTP to preceding login"
  );

  // 2C. Tricky disambiguation & exclusion cases
  // Previous password exclusion + preservation
  const prevPassOnly = "<div>Website: https://bank.example.com</div><div>Previous password (2026-01-01): ||OldPass123||</div>";
  const prevOnlyRes = extractAllLoginsFromHtml(prevPassOnly, "Old Only");
  ok(
    prevOnlyRes.hasCredentials === false &&
      prevOnlyRes.logins.length === 0 &&
      prevOnlyRes.remainingBlocks.join("\n").includes("Previous password (2026-01-01): ||OldPass123||"),
    "Previous password (2026-01-01): ||OldPass123|| is NEVER mistaken for an active password and is preserved"
  );

  const prevAndActive = [
    "<div>Website: https://hdfcbank.co.in</div>",
    "<div>Username: active_user</div>",
    "<div>Password: ||CurrentActive#99||</div>",
    "<div>Previous password (2026-01-01): ||OldPass123||</div>",
    "<div>Previous password: ||AncientPass000||</div>",
  ].join("\n");
  const prevActivePlan = buildLoginConversionPlan(prevAndActive, "HDFC");
  const prevActiveNotes = prevActivePlan.html.split("<div><strong>Notes:</strong></div>")[1] || "";
  ok(
    prevActivePlan.canConvert === true &&
      prevActivePlan.logins.length === 1 &&
      prevActivePlan.logins[0].password === "CurrentActive#99" &&
      prevActiveNotes.includes("Previous password (2026-01-01): ||OldPass123||") &&
      prevActiveNotes.includes("Previous password: ||AncientPass000||"),
    "active password extracted while all Previous password lines are preserved verbatim under Notes:"
  );

  // Non-password secrets MUST NOT be mistaken for passwords AND MUST be preserved verbatim
  const nonPasswordSecrets = [
    "CVV: 842",
    "Card PIN: 4829",
    "ATM PIN: 9104",
    "PAN: ABCDE1234F",
    "Passport: Z9876543",
    "Aadhaar: 2345 6789 0123",
    "Recovery Code: RCV-9988-7766",
    "Backup Code: BKP-1122-3344",
    "IFSC: HDFC0001234",
  ];
  const nonPassOnlyHtml = nonPasswordSecrets.map((s) => `<div>${s}</div>`).join("\n");
  const nonPassOnlyRes = extractAllLoginsFromHtml(nonPassOnlyHtml, "IDs and Cards");
  ok(
    nonPassOnlyRes.hasCredentials === false && nonPassOnlyRes.logins.length === 0,
    "note containing only CVV/Card PIN/ATM PIN/PAN/Passport/Aadhaar/Recovery/Backup/IFSC yields zero login credentials"
  );
  const nonPassJoined = nonPassOnlyRes.remainingBlocks.join("\n");
  ok(
    nonPasswordSecrets.every((s) => nonPassJoined.includes(s)),
    "100% of non-password secret lines are preserved verbatim in remainingBlocks"
  );

  // Placeholders rejected cleanly; real complex password with angle brackets accepted
  const placeholderHtml = [
    "<div>Website: https://example.com</div>",
    "<div>Password: \u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022</div>",
    "<div>Password: ****</div>",
    "<div>Password: your-password</div>",
    "<div>Password: &lt;your-password&gt;</div>",
    "<div>Password: [password]</div>",
    "<div>Password: </div>",
    "<div>Username: email@example.com</div>",
  ].join("\n");
  const placeholderRes = extractAllLoginsFromHtml(placeholderHtml, "Empty Template");
  ok(
    placeholderRes.hasCredentials === false && placeholderRes.logins.length === 0,
    "rejects bullet, asterisk, your-password, bracketed, and empty password/username placeholders"
  );

  const anglePassRes = extractAllLoginsFromHtml(
    "<div>Website: https://vault.example.com</div><div>Username: realuser</div><div>Password: &lt;P@ss&amp;1!&gt;</div>",
    "Complex Password"
  );
  ok(
    anglePassRes.hasCredentials === true && anglePassRes.logins[0]?.password === "<P@ss&1!>",
    "accepts real complex password containing angle brackets and symbols (<P@ss&1!>)"
  );

  // TOTP extraction: otpauth://totp/... and labeled Base32
  const otpAuthNote = [
    "<div>Website: https://github.com</div>",
    "<div>Username: totp_user</div>",
    "<div>Password: RealPass!55</div>",
    "<div>otpauth://totp/GitHub:totp_user?secret=JBSWY3DPEHPK3PXP&amp;issuer=GitHub&amp;digits=6&amp;period=30</div>",
  ].join("\n");
  const otpAuthRes = extractAllLoginsFromHtml(otpAuthNote, "GitHub 2FA");
  ok(
    otpAuthRes.logins.length === 1 &&
      otpAuthRes.logins[0].totpSpec?.secret === "JBSWY3DPEHPK3PXP" &&
      otpAuthRes.logins[0].totpSpec?.digits === 6 &&
      otpAuthRes.logins[0].totpSpec?.period === 30 &&
      otpAuthRes.logins[0].totpSpec?.issuer === "GitHub",
    "extracts otpauth://totp/... URI parameters accurately"
  );

  const base32TotpNote = [
    "<div>Website: https://aws.amazon.com</div>",
    "<div>Username: aws_user</div>",
    "<div>Password: AwsPass!88</div>",
    "<div>2FA Secret: ||JBSW Y3DP EHPK 3PXP||</div>",
  ].join("\n");
  const base32TotpRes = extractAllLoginsFromHtml(base32TotpNote, "AWS 2FA");
  ok(
    base32TotpRes.logins.length === 1 &&
      base32TotpRes.logins[0].totpSpec?.secret === "JBSWY3DPEHPK3PXP",
    "extracts labeled Base32 TOTP secret (including ||masked|| and spaced groups)"
  );

  // Locked Sensitive Note & binary data: payload skipped by extractAllLoginsFromHtml
  ok(
    extractAllLoginsFromHtml(wrapSensitive("YWJjZGVm"), "Locked").hasCredentials === false &&
      extractAllLoginsFromHtml("data:image/png;base64,iVBORw0KGgo=", "Photo").hasCredentials === false,
    "extractAllLoginsFromHtml skips locked Sensitive Note envelopes and binary data: payloads"
  );

  // 2D. Lossless Preservation Invariant (rich messy note -> buildLoginConversionPlan)
  const rasterPngDataUrl =
    "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
  const richMessyNote = [
    "<div>Website: https://netbanking.hdfcbank.co.in/NetBanking/</div>",
    "<div>Customer ID: 55443322</div>",
    "<div>Password: ||LiveBank#2026||</div>",
    "<div>TOTP: JBSWY3DPEHPK3PXP</div>",
    "<div>Customer Care: +91-1800-202-6161</div>",
    "<div>IFSC: HDFC0000240</div>",
    "<div>Branch Address: 12 MG Road, Bengaluru 560001</div>",
    "<div>Security Question 1: Name of first school?</div>",
    "<div>Answer 1: St. Xavier High School</div>",
    `<div class="media-embed" contenteditable="false"><img src="${rasterPngDataUrl}" alt="branch-qr"></div>`,
    '<div><a href="https://www.hdfcbank.com/personal/need-help/contact-us">HDFC Help Desk</a></div>',
    "<div>Previous password (2026-01-01): ||OldPass123||</div>",
    "<div>Card PIN: 4321</div>",
    "<div>CVV: 789</div>",
    "<div>ATM PIN: 9012</div>",
    "<div>PAN: ABCDE1234F</div>",
    "<div>Passport: Z1234567</div>",
    "<div>Aadhaar: 1234 5678 9012</div>",
    "<div>Recovery Code: RCV-8877-6655</div>",
    "<div>Backup Code: BKP-4433-2211</div>",
  ].join("\n");

  const plan = buildLoginConversionPlan(richMessyNote, "HDFC Bank");
  const notesMarker = "<div><strong>Notes:</strong></div>";
  const markerIdx = plan.html.indexOf(notesMarker);
  const notesSection = markerIdx !== -1 ? plan.html.slice(markerIdx + notesMarker.length) : "";

  ok(
    plan.canConvert === true &&
      plan.alreadyStructured === false &&
      plan.logins.length === 1 &&
      plan.logins[0].password === "LiveBank#2026" &&
      plan.logins[0].username === "55443322" &&
      plan.logins[0].domain === "hdfcbank.co.in" &&
      plan.logins[0].totpSpec?.secret === "JBSWY3DPEHPK3PXP" &&
      markerIdx !== -1,
    "buildLoginConversionPlan converts rich messy note with exact credentials & Notes: header"
  );

  const losslessRequiredSnippets = [
    "Customer Care: +91-1800-202-6161",
    "IFSC: HDFC0000240",
    "Branch Address: 12 MG Road, Bengaluru 560001",
    "Security Question 1: Name of first school?",
    "Answer 1: St. Xavier High School",
    `<img src="${rasterPngDataUrl}" alt="branch-qr">`,
    '<a href="https://www.hdfcbank.com/personal/need-help/contact-us" rel="noopener noreferrer">HDFC Help Desk</a>',
    "Previous password (2026-01-01): ||OldPass123||",
    "Card PIN: 4321",
    "CVV: 789",
    "ATM PIN: 9012",
    "PAN: ABCDE1234F",
    "Passport: Z1234567",
    "Aadhaar: 1234 5678 9012",
    "Recovery Code: RCV-8877-6655",
    "Backup Code: BKP-4433-2211",
  ];
  for (const snippet of losslessRequiredSnippets) {
    ok(
      notesSection.includes(snippet),
      `lossless Notes: preserves verbatim -> ${snippet.slice(0, 64)}`
    );
  }

  // Round-trip re-extraction of converted HTML
  const roundTrip = extractAllLoginsFromHtml(plan.html, "HDFC Bank");
  ok(
    roundTrip.hasCredentials &&
      roundTrip.logins.length === 1 &&
      roundTrip.logins[0].website === "https://netbanking.hdfcbank.co.in/NetBanking/" &&
      roundTrip.logins[0].username === "55443322" &&
      roundTrip.logins[0].password === "LiveBank#2026" &&
      roundTrip.logins[0].totpSpec?.secret === "JBSWY3DPEHPK3PXP",
    "converted Login Template HTML round-trips identically via extractAllLoginsFromHtml"
  );

  // User-edited entries override in buildLoginConversionPlan
  const editedPlan = buildLoginConversionPlan(richMessyNote, "HDFC Bank", [
    {
      label: "HDFC Updated",
      website: "hdfcbank.co.in",
      username: "edited_user",
      password: "Edited!Password9",
      totpRaw: "JBSWY3DPEHPK3PXP",
    },
  ]);
  ok(
    editedPlan.canConvert === true &&
      editedPlan.logins[0].website === "https://hdfcbank.co.in" &&
      editedPlan.logins[0].username === "edited_user" &&
      editedPlan.logins[0].password === "Edited!Password9" &&
      editedPlan.html.includes("IFSC: HDFC0000240"),
    "buildLoginConversionPlan respects editedEntries while preserving all remainingBlocks"
  );
  ok(
    buildLoginConversionPlan(richMessyNote, "HDFC Bank", []).canConvert === false,
    "buildLoginConversionPlan returns canConvert=false when editedEntries is empty"
  );

  // 2E. XSS & Void-Tag Safety
  const adversarialXssHtml = [
    "<div>Website: https://safe.example.com</div>",
    "<div>Username: secuser</div>",
    "<div>Password: SecPass!2026</div>",
    "<script>alert(1)</script>",
    '<SCRIPT src="https://evil.com/pwn.js">evil()</SCRIPT>',
    "<img src=x onerror=alert(1)>",
    '<img src="data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+PC9zdmc+">',
    "<svg onload=alert(1)><script>alert(2)</script></svg>",
    '<iframe src="https://evil.com">framed</iframe>',
    '<a href="javascript:alert(1)" onclick="alert(2)">Safe Link Text</a>',
    '<div onmouseover="alert(1)" style="background:url(javascript:alert(1))">Safe visible note</div>',
    '<embed src="https://evil.com/x.swf">trailing text after embed',
    '<meta http-equiv="refresh" content="0;url=javascript:alert(1)">trailing text after meta',
    '<link rel="stylesheet" href="https://evil.com/a.css">trailing text after link',
    '<base href="https://evil.com/">trailing text after base',
  ].join("\n");

  const xssPlan = buildLoginConversionPlan(adversarialXssHtml, "XSS Test");
  const xssLower = xssPlan.html.toLowerCase();
  const forbiddenXssTokens = [
    "<script",
    "<svg",
    "<iframe",
    "<embed",
    "<meta",
    "<link",
    "<base",
    "onerror=",
    "onload=",
    "onclick=",
    "onmouseover=",
    "javascript:",
    "data:image/svg",
    "style=",
    "alert(1)",
    "alert(2)",
  ];
  ok(
    forbiddenXssTokens.every((tok) => !xssLower.includes(tok)),
    "XSS payloads (<script>, onerror, <svg>, <iframe>, javascript:, data:image/svg, style=) completely neutralized"
  );
  ok(
    xssPlan.html.includes("trailing text after embed") &&
      xssPlan.html.includes("trailing text after meta") &&
      xssPlan.html.includes("trailing text after link") &&
      xssPlan.html.includes("trailing text after base") &&
      xssPlan.html.includes("Safe visible note") &&
      xssPlan.html.includes("Safe Link Text"),
    "void tags (<embed>, <meta>, <link>, <base>) do NOT swallow trailing real text"
  );

  // Non-domain filenames (statement.pdf, backup.zip, vault.sensitive) MUST NOT be misclassified as websites
  const filenameNote = [
    "<div>statement.pdf</div>",
    "<div>backup.zip</div>",
    "<div>vault.sensitive</div>",
    "<div>Username: doc_user</div>",
    "<div>Password: DocPass!42</div>",
  ].join("\n");
  const filenameRes = extractAllLoginsFromHtml(filenameNote, "Docs");
  ok(
    filenameRes.logins.length === 1 &&
      filenameRes.logins[0].website === "" &&
      filenameRes.logins[0].domain === "" &&
      filenameRes.remainingBlocks.join("\n").includes("statement.pdf") &&
      filenameRes.remainingBlocks.join("\n").includes("backup.zip") &&
      filenameRes.remainingBlocks.join("\n").includes("vault.sensitive"),
    "bare filenames (.pdf, .zip, .sensitive) are never misclassified as websites and are preserved verbatim"
  );

  // XSS injected into editedEntries fields is strictly HTML-escaped (zero active HTML tags/attributes)
  const escapedCredPlan = buildLoginConversionPlan("<div>Notes</div>", "Inject", [
    {
      label: "<script>bad()</script>",
      website: "https://example.com",
      username: '"><img src=x onerror=alert(1)>',
      password: "<b>notbold</b>",
    },
  ]);
  ok(
    !escapedCredPlan.html.toLowerCase().includes("<script") &&
      !escapedCredPlan.html.toLowerCase().includes("<img") &&
      escapedCredPlan.html.includes("<h3>&lt;script&gt;bad()&lt;/script&gt;</h3>") &&
      escapedCredPlan.html.includes("&quot;&gt;&lt;img src=x onerror=alert(1)&gt;") &&
      escapedCredPlan.html.includes('<span class="secret-mask">&lt;b&gt;notbold&lt;/b&gt;</span>'),
    "XSS strings inside editedEntries label/username/password are strictly HTML-escaped into inert text"
  );

  // 2F. isAlreadyStructuredLogin checks
  const builtinLoginTemplate = NOTE_TEMPLATES.find((t) => t.id === "login");
  ok(
    Boolean(builtinLoginTemplate) && isAlreadyStructuredLogin(builtinLoginTemplate.html) === true,
    "isAlreadyStructuredLogin returns true for built-in Login Template (templates.js)"
  );
  ok(
    isAlreadyStructuredLogin(plan.html) === true,
    "isAlreadyStructuredLogin returns true for single-login converted output"
  );

  const multiConvertedPlan = buildLoginConversionPlan(multiHeadingHtml, "HDFC Accounts");
  ok(
    multiConvertedPlan.canConvert === true && isAlreadyStructuredLogin(multiConvertedPlan.html) === true,
    "isAlreadyStructuredLogin returns true for multi-login converted output"
  );

  const ssoStructuredHtml = [
    "<h3>Login / Account</h3>",
    "<div><strong>Website:</strong> https://sso.example.com</div>",
    "<div><strong>Username:</strong> alice@example.com</div>",
    "<div><strong>Notes:</strong></div>",
    "<div>Uses passkey / SSO</div>",
  ].join("\n");
  ok(
    isAlreadyStructuredLogin(ssoStructuredHtml) === true,
    "isAlreadyStructuredLogin returns true for structured SSO/passkey Login Template"
  );

  ok(
    isAlreadyStructuredLogin(richMessyNote) === false,
    "isAlreadyStructuredLogin returns false for messy free-flowing note"
  );
  ok(
    isAlreadyStructuredLogin(proseNote) === false,
    "isAlreadyStructuredLogin returns false for unstructured prose note"
  );

  // Structured login with a stray unstructured password appended -> MUST return false!
  const strayPasswordHtml =
    plan.html + "\n<div>Password: StrayUnmaskedPassword99</div>";
  ok(
    isAlreadyStructuredLogin(strayPasswordHtml) === false,
    "isAlreadyStructuredLogin returns false when note contains a stray unstructured password"
  );
  const strayBareUrlBeforeNotes = [
    "<h3>Login / Account</h3>",
    "<div><strong>Website:</strong> https://a.example.com</div>",
    "<div><strong>Username:</strong> alice</div>",
    "<div><strong>Password:</strong> <span class=\"secret-mask\">Pass!1</span></div>",
    "<div>https://stray.example.org</div>",
  ].join("\n");
  ok(
    isAlreadyStructuredLogin(strayBareUrlBeforeNotes) === false,
    "isAlreadyStructuredLogin returns false when note has stray bare URL outside Notes:"
  );

  const bankTemplate = NOTE_TEMPLATES.find((t) => t.id === "bank");
  ok(
    isAlreadyStructuredLogin(bankTemplate?.html || "") === false &&
      isAlreadyStructuredLogin(wrapSensitive("YWJjZA==")) === false &&
      isAlreadyStructuredLogin("data:text/plain;base64,SGVsbG8=") === false &&
      isAlreadyStructuredLogin("") === false,
    "isAlreadyStructuredLogin returns false for non-login template, sensitive envelope, binary, and empty input"
  );

  // 2G. Multi-Line Label->Value Pairing, Smart Unlabeled Heuristics & Anti-False-Positive Guards
  console.log("\n=== 2G. Multi-Line Pairing, Smart Unlabeled Heuristics & Modal CSS ===");

  // Direct unit tests for isLikelyUnlabeledPassword
  const validUnlabeledPasswords = [
    "Pajuhf187",
    "MySecret!",
    "S3cr3t!Pass",
    "MyPass!99",
    "S3cr3t#1",
    "987654!@",
    "||Pajuhf187||",
    "||my secret passphrase||",
    "<P@ss&1!>",
    "My.Pass1",
  ];
  for (const pw of validUnlabeledPasswords) {
    ok(
      isLikelyUnlabeledPassword(pw) === true,
      `isLikelyUnlabeledPassword accepts ${JSON.stringify(pw)}`
    );
  }

  const rejectedUnlabeledPasswords = [
    "Ddastoor",
    "Apples",
    "This is a test",
    "ab123",
    "a".repeat(60) + "12345",
    "123456",
    "2026",
    "$100",
    "$100,000",
    "-$100.50",
    "INR50000",
    "99.99%",
    "2026-12-29",
    "12/29/2026",
    "29.12.2026",
    "2026-12-29T14:30:00Z",
    "29-Dec-2026",
    "14:30",
    "14:30:00",
    "+91-9876543210",
    "1800-123-4567",
    "(555) 123-4567",
    "(555)123-4567",
    "+919876543210",
    "HDFC0001234",
    "SBIN0000300",
    "ABCDE1234F",
    "statement.pdf",
    "backup.zip",
    "vault.sensitive",
    "photo_01.jpg",
    "hdfcbank.co.in",
    "https://example.com",
    "http://localhost:8000",
    "localhost:8000",
    "alice@example.com",
    "\u2022\u2022\u2022\u2022\u2022\u2022",
    "********",
    "xxxx1234",
    "XXXX-5678",
    "your-password",
    "||\u2022\u2022\u2022\u2022||",
    "||your-password||",
    "#personal",
    "v1.2.3",
    "/etc/passwd",
    "",
    null,
    undefined,
    "Pass12\u0000",
  ];
  for (const pw of rejectedUnlabeledPasswords) {
    ok(
      isLikelyUnlabeledPassword(pw) === false,
      `isLikelyUnlabeledPassword rejects ${JSON.stringify(pw)}`
    );
  }

  // Direct unit tests for isLikelyUnlabeledUsername
  const validUnlabeledUsernames = [
    "Ddastoor",
    "alice@example.com",
    "alice@gmail.com",
    "cust_99",
    "88224466",
    "john.doe",
    "d.dastoor",
    "octo-dev",
  ];
  for (const u of validUnlabeledUsernames) {
    ok(
      isLikelyUnlabeledUsername(u) === true,
      `isLikelyUnlabeledUsername accepts ${JSON.stringify(u)}`
    );
  }

  const rejectedUnlabeledUsernames = [
    "hdfcbank.co.in",
    "github.com",
    "https://example.com",
    "localhost",
    "statement.pdf",
    "backup.zip",
    "HDFC0001234",
    "ABCDE1234F",
    "2026-12-29",
    "12/29/2026",
    "1800-123-4567",
    "+91-9876543210",
    "2026",
    "99.50",
    "1.2.3",
    "the",
    "and",
    "test",
    "note",
    "notes",
    "hello",
    "todo",
    "list",
    "milk",
    "bread",
    "none",
    "null",
    "true",
    "false",
    "email@example.com",
    "username",
    "password",
    "This is a test",
    "ab",
    "P@ssw0rd",
    "",
    null,
  ];
  for (const u of rejectedUnlabeledUsernames) {
    ok(
      isLikelyUnlabeledUsername(u) === false,
      `isLikelyUnlabeledUsername rejects ${JSON.stringify(u)}`
    );
  }

  // Exact user screenshot note: "<div>This is a test</div><div>Ddastoor</div><div>Pajuhf187</div>"
  const screenshotNoteHtml = "<div>This is a test</div><div>Ddastoor</div><div>Pajuhf187</div>";
  const screenshotDefaultExt = extractAllLoginsFromHtml(screenshotNoteHtml, "Test Note");
  ok(
    screenshotDefaultExt.hasCredentials === false && screenshotDefaultExt.logins.length === 0,
    "extractAllLoginsFromHtml default (includeUnlabeled=false) stays conservative on unlabeled note"
  );

  const screenshotOptIn = extractAllLoginsFromHtml(screenshotNoteHtml, "Test Note", {
    includeUnlabeled: true,
  });
  ok(
    screenshotOptIn.hasCredentials === true &&
      screenshotOptIn.logins.length === 1 &&
      screenshotOptIn.logins[0].username === "Ddastoor" &&
      screenshotOptIn.logins[0].password === "Pajuhf187" &&
      screenshotOptIn.logins[0].website === "" &&
      screenshotOptIn.logins[0].inferred === true &&
      screenshotOptIn.remainingBlocks.length === 1 &&
      screenshotOptIn.remainingBlocks[0].includes("This is a test") &&
      !screenshotOptIn.remainingBlocks.join("\n").includes("Ddastoor") &&
      !screenshotOptIn.remainingBlocks.join("\n").includes("Pajuhf187"),
    "extractAllLoginsFromHtml({ includeUnlabeled: true }) extracts screenshot note and preserves 'This is a test' only"
  );

  const screenshotPlan = buildLoginConversionPlan(screenshotNoteHtml, "Test Note");
  const screenshotNotesPart = screenshotPlan.html.split("<div><strong>Notes:</strong></div>")[1] || "";
  ok(
    screenshotPlan.canConvert === true &&
      screenshotPlan.hasCredentials === true &&
      screenshotPlan.logins.length === 1 &&
      screenshotPlan.logins[0].username === "Ddastoor" &&
      screenshotPlan.logins[0].password === "Pajuhf187" &&
      screenshotPlan.logins[0].website === "" &&
      screenshotPlan.logins[0].inferred === true &&
      screenshotPlan.remainingBlocks.length === 1 &&
      screenshotNotesPart.includes("This is a test") &&
      !screenshotNotesPart.includes("Ddastoor") &&
      !screenshotNotesPart.includes("Pajuhf187"),
    "buildLoginConversionPlan auto-extracts exact screenshot note & removes consumed lines from Notes:"
  );

  // User adds website in modal and applies conversion -> still removes consumed unlabeled lines cleanly
  const screenshotEditedPlan = buildLoginConversionPlan(screenshotNoteHtml, "Test Note", [
    { label: "Test Note", website: "hdfcbank.co.in", username: "Ddastoor", password: "Pajuhf187" },
  ]);
  const screenshotEditedNotes = screenshotEditedPlan.html.split("<div><strong>Notes:</strong></div>")[1] || "";
  ok(
    screenshotEditedPlan.canConvert === true &&
      screenshotEditedPlan.logins[0].website === "https://hdfcbank.co.in" &&
      screenshotEditedNotes.includes("This is a test") &&
      !screenshotEditedNotes.includes("Ddastoor") &&
      !screenshotEditedNotes.includes("Pajuhf187"),
    "buildLoginConversionPlan with editedEntries preserves 'This is a test' without duplicating consumed unlabeled lines"
  );

  // Unlabeled 3-line block with bare domain
  const unlabeledThreeLine = "hdfcbank.co.in\nDdastoor\nPajuhf187";
  const threeLinePlan = buildLoginConversionPlan(unlabeledThreeLine, "Bank");
  ok(
    threeLinePlan.canConvert === true &&
      threeLinePlan.logins.length === 1 &&
      threeLinePlan.logins[0].website === "https://hdfcbank.co.in" &&
      threeLinePlan.logins[0].domain === "hdfcbank.co.in" &&
      threeLinePlan.logins[0].username === "Ddastoor" &&
      threeLinePlan.logins[0].password === "Pajuhf187" &&
      threeLinePlan.remainingBlocks.length === 0,
    "unlabeled 3-line block (hdfcbank.co.in / Ddastoor / Pajuhf187) extracts website + username + password"
  );

  // Unlabeled email + password with preserved prose line
  const unlabeledEmailNote = "Some note\nalice@example.com\nS3cr3t!Pass";
  const emailPlan = buildLoginConversionPlan(unlabeledEmailNote, "Email Cred");
  ok(
    emailPlan.canConvert === true &&
      emailPlan.logins.length === 1 &&
      emailPlan.logins[0].username === "alice@example.com" &&
      emailPlan.logins[0].password === "S3cr3t!Pass" &&
      emailPlan.remainingBlocks.length === 1 &&
      emailPlan.remainingBlocks[0].includes("Some note"),
    "unlabeled email + password extracts credentials and preserves 'Some note' verbatim"
  );

  // Standalone .secret-mask and ||...|| unlabeled passwords
  const maskedUnlabeledHtml =
    '<div>Memo line</div><div>Ddastoor</div><div><span class="secret-mask">alphaonly</span></div>';
  const maskedUnlabeledPlan = buildLoginConversionPlan(maskedUnlabeledHtml, "Masked");
  ok(
    maskedUnlabeledPlan.canConvert === true &&
      maskedUnlabeledPlan.logins[0].username === "Ddastoor" &&
      maskedUnlabeledPlan.logins[0].password === "alphaonly" &&
      maskedUnlabeledPlan.remainingBlocks.join("\n").includes("Memo line"),
    "standalone .secret-mask block accepted as unlabeled password even when pure-alpha"
  );

  const pipeMaskedUnlabeledPlan = buildLoginConversionPlan("Memo line\nDdastoor\n||alphaonly||", "PipeMasked");
  ok(
    pipeMaskedUnlabeledPlan.canConvert === true &&
      pipeMaskedUnlabeledPlan.logins[0].username === "Ddastoor" &&
      pipeMaskedUnlabeledPlan.logins[0].password === "alphaonly",
    "standalone ||...|| block accepted as unlabeled password"
  );

  // Mixed labeled Website/Username + unlabeled password leaves zero orphan labels
  const mixedWebUnlabeled = buildLoginConversionPlan("Website\nhdfcbank.co.in\nDdastoor\nPajuhf187", "Mixed");
  ok(
    mixedWebUnlabeled.canConvert === true &&
      mixedWebUnlabeled.logins[0].domain === "hdfcbank.co.in" &&
      mixedWebUnlabeled.logins[0].username === "Ddastoor" &&
      mixedWebUnlabeled.logins[0].password === "Pajuhf187" &&
      mixedWebUnlabeled.remainingBlocks.length === 0,
    "mixed multi-line Website + unlabeled username/password extracts all 3 with zero orphan labels"
  );

  const mixedUserUnlabeled = buildLoginConversionPlan("Username: Ddastoor\nPajuhf187", "MixedUser");
  ok(
    mixedUserUnlabeled.canConvert === true &&
      mixedUserUnlabeled.logins[0].username === "Ddastoor" &&
      mixedUserUnlabeled.logins[0].password === "Pajuhf187" &&
      mixedUserUnlabeled.remainingBlocks.length === 0,
    "mixed labeled Username + unlabeled password extracts cleanly with zero orphan labels"
  );

  // Multi-line label -> next-line value pairing (works in BOTH default extractAllLoginsFromHtml AND buildLoginConversionPlan)
  const multilineNoColon = [
    "Website",
    "hdfcbank.co.in",
    "Username",
    "Ddastoor",
    "Password",
    "Pajuhf187",
    "Keep this memo",
  ].join("\n");
  const mlNoColonExt = extractAllLoginsFromHtml(multilineNoColon, "ML No Colon");
  const mlNoColonPlan = buildLoginConversionPlan(multilineNoColon, "ML No Colon");
  ok(
    mlNoColonExt.hasCredentials === true &&
      mlNoColonExt.logins.length === 1 &&
      mlNoColonExt.logins[0].website === "https://hdfcbank.co.in" &&
      mlNoColonExt.logins[0].domain === "hdfcbank.co.in" &&
      mlNoColonExt.logins[0].username === "Ddastoor" &&
      mlNoColonExt.logins[0].password === "Pajuhf187" &&
      mlNoColonExt.remainingBlocks.join("\n").includes("Keep this memo") &&
      mlNoColonPlan.canConvert === true &&
      mlNoColonPlan.logins[0].username === "Ddastoor" &&
      mlNoColonPlan.logins[0].password === "Pajuhf187" &&
      isAlreadyStructuredLogin(multilineNoColon) === false,
    "multi-line label->value without colons extracts cleanly in BOTH extractAllLoginsFromHtml and buildLoginConversionPlan"
  );

  const multilineWithColon = [
    "Website:",
    "hdfcbank.co.in:8443",
    "Login ID:",
    "Ddastoor",
    "Password:",
    "Pajuhf187",
    "2FA:",
    "JBSWY3DPEHPK3PXP",
  ].join("\n");
  const mlWithColonExt = extractAllLoginsFromHtml(multilineWithColon, "ML Colon");
  const mlWithColonPlan = buildLoginConversionPlan(multilineWithColon, "ML Colon");
  ok(
    mlWithColonExt.hasCredentials === true &&
      mlWithColonExt.logins.length === 1 &&
      mlWithColonExt.logins[0].website === "https://hdfcbank.co.in:8443" &&
      mlWithColonExt.logins[0].domain === "hdfcbank.co.in" &&
      mlWithColonExt.logins[0].username === "Ddastoor" &&
      mlWithColonExt.logins[0].password === "Pajuhf187" &&
      mlWithColonExt.logins[0].totpSpec?.secret === "JBSWY3DPEHPK3PXP" &&
      mlWithColonPlan.canConvert === true &&
      mlWithColonPlan.logins[0].totpSpec?.secret === "JBSWY3DPEHPK3PXP",
    "multi-line label:->value with host:port, Login ID:, Password:, and 2FA: extracts cleanly in BOTH functions"
  );

  // Bold standalone label lines + anchor link on next line
  const multilineBoldHtml = [
    "<div><strong>Website</strong></div>",
    '<div><a href="https://github.com/login">GitHub Portal</a></div>',
    "<div><strong>Username</strong></div>",
    "<div>Ddastoor</div>",
    "<div><strong>Password</strong></div>",
    "<div>Pajuhf187</div>",
  ].join("\n");
  const mlBoldExt = extractAllLoginsFromHtml(multilineBoldHtml, "Bold ML");
  ok(
    mlBoldExt.hasCredentials === true &&
      mlBoldExt.logins.length === 1 &&
      mlBoldExt.logins[0].website === "https://github.com/login" &&
      mlBoldExt.logins[0].domain === "github.com" &&
      mlBoldExt.logins[0].username === "Ddastoor" &&
      mlBoldExt.logins[0].password === "Pajuhf187",
    "multi-line bold label headings pair cleanly with next-line anchor link and values"
  );

  // Label followed by another label/divider MUST NOT pair incorrectly
  const labelThenLabel = "Username:\nPassword:\nPajuhf187";
  const ltlRes = extractAllLoginsFromHtml(labelThenLabel, "EmptyUser");
  ok(
    ltlRes.hasCredentials === true &&
      ltlRes.logins.length === 1 &&
      ltlRes.logins[0].username === "" &&
      ltlRes.logins[0].password === "Pajuhf187",
    "empty Username: followed by Password: does NOT consume Password: as username"
  );

  // Incomplete multi-line label block restores BOTH original source lines verbatim (lossless)
  const incompleteMl = "<div>Username</div><div>Ddastoor</div><div>Just a memo</div>";
  const incompleteMlRes = extractAllLoginsFromHtml(incompleteMl, "Incomplete");
  ok(
    incompleteMlRes.hasCredentials === false &&
      incompleteMlRes.remainingBlocks.join("\n").includes("Username") &&
      incompleteMlRes.remainingBlocks.join("\n").includes("Ddastoor") &&
      incompleteMlRes.remainingBlocks.join("\n").includes("Just a memo"),
    "incomplete multi-line label block preserves all original source lines verbatim"
  );

  // Multi-line Website->domain gets rank-3 domain match in scoreDomainSearchMatch
  const mlSearchHit = scoreDomainSearchMatch("netbanking.hdfcbank.co.in", "My Note", "Website\nhdfcbank.co.in");
  ok(
    mlSearchHit.matched === true && mlSearchHit.rank === 3 && mlSearchHit.matchType === "domain",
    "scoreDomainSearchMatch awards rank 3 domain match to multi-line Website\\nhdfcbank.co.in"
  );

  // Stray multi-line password appended to structured Login Template flips isAlreadyStructuredLogin to false
  const strayMlPasswordHtml = plan.html + "\n<div>Password</div>\n<div>StrayNextLine99</div>";
  ok(
    isAlreadyStructuredLogin(strayMlPasswordHtml) === false,
    "isAlreadyStructuredLogin returns false when stray multi-line Password\\nvalue is appended"
  );

  // Rule B: Same-line 2-token delimited pairs
  const sameLineCases = [
    ["Ddastoor / Pajuhf187", "Ddastoor", "Pajuhf187", ""],
    ["alice@gmail.com | MyPass!99", "alice@gmail.com", "MyPass!99", ""],
    ["cust_99 - S3cr3t#1", "cust_99", "S3cr3t#1", ""],
    ["alice@example.com   Pajuhf187", "alice@example.com", "Pajuhf187", ""],
    ["alice@example.com\tPajuhf187", "alice@example.com", "Pajuhf187", ""],
    ["<div>alice@example.com&nbsp;&nbsp;Pajuhf187</div>", "alice@example.com", "Pajuhf187", ""],
    ["hdfcbank.co.in\nDdastoor / Pajuhf187", "Ddastoor", "Pajuhf187", "hdfcbank.co.in"],
  ];
  for (const [input, expUser, expPass, expDomain] of sameLineCases) {
    const p = buildLoginConversionPlan(input, "Pair");
    ok(
      p.canConvert === true &&
        p.logins.length === 1 &&
        p.logins[0].username === expUser &&
        p.logins[0].password === expPass &&
        p.logins[0].domain === expDomain &&
        p.logins[0].inferred === true,
      `same-line pair ${JSON.stringify(input)} -> user=${p.logins[0]?.username}, pass=${p.logins[0]?.password}, domain=${p.logins[0]?.domain}`
    );
  }

  // Negative same-line pairs (must NOT extract)
  const negativeSameLineCases = [
    "12 / 29",
    "http://example.com/Pajuhf187",
    "Order ABC12345",
    "Branch: Mumbai / Pajuhf187",
    "alice / Milk",
    "alice | +91-9876543210",
    "alice - 2026-12-29",
    "alice | statement.pdf",
  ];
  for (const neg of negativeSameLineCases) {
    const p = buildLoginConversionPlan(neg, "NegPair");
    ok(
      p.canConvert === false && p.hasCredentials === false && p.logins.length === 0,
      `negative same-line input rejected cleanly: ${JSON.stringify(neg)}`
    );
  }

  // Strict Negative / Anti-False-Positive Suite on full notes
  const negativeNoteCases = [
    ["plain prose memo", "This is a test\nRemember to buy groceries\nPick up laundry"],
    ["shopping list", "Milk\nEggs\nBread\nApples"],
    [
      "bank metadata without password",
      "Branch: Mumbai\nIFSC: HDFC0001234\nPAN: ABCDE1234F\nPhone: 1800-123-4567",
    ],
    [
      "unlabeled IFSC/PAN/phones",
      "Mumbai\nHDFC0001234\nABCDE1234F\n1800-123-4567\n+91-9876543210",
    ],
    ["dates, times, pure numbers & filenames", "Meeting\n2026-12-29\n14:30\n123456\nstatement.pdf"],
    ["generic words only", "test\nnotes\nmilk\nbread\ntodo\nlist"],
  ];
  for (const [label, body] of negativeNoteCases) {
    const optInRes = extractAllLoginsFromHtml(body, label, { includeUnlabeled: true });
    const convPlan = buildLoginConversionPlan(body, label);
    ok(
      optInRes.hasCredentials === false &&
        optInRes.logins.length === 0 &&
        convPlan.canConvert === false &&
        convPlan.hasCredentials === false &&
        convPlan.logins.length === 0,
      `anti-false-positive note (${label}) yields 0 logins in both extractor and conversion plan`
    );
  }

  // Multi-login note with BOTH labeled logins AND extra unlabeled lines -> labeled logins take precedence!
  const mixedLabeledAndExtra = [
    "<div>Website: https://hdfcbank.co.in</div>",
    "<div>Username: real_user</div>",
    "<div>Password: RealPass!1</div>",
    "<div>SomeBranch</div>",
    "<div>Code98765</div>",
  ].join("\n");
  const mixedPrecPlan = buildLoginConversionPlan(mixedLabeledAndExtra, "HDFC");
  const mixedPrecOptIn = extractAllLoginsFromHtml(mixedLabeledAndExtra, "HDFC", {
    includeUnlabeled: true,
  });
  ok(
    mixedPrecPlan.logins.length === 1 &&
      mixedPrecPlan.logins[0].username === "real_user" &&
      mixedPrecPlan.logins[0].password === "RealPass!1" &&
      mixedPrecPlan.remainingBlocks.join("\n").includes("SomeBranch") &&
      mixedPrecPlan.remainingBlocks.join("\n").includes("Code98765") &&
      mixedPrecOptIn.logins.length === 1,
    "labeled logins take strict precedence while extra unlabeled metadata stays in Notes:"
  );

  // CSS regression audit for mobile modal footer clipping fix in www/css/styles.css
  const stylesCss = fs.readFileSync(path.join(ROOT, "www", "css", "styles.css"), "utf8");
  const lcDialogOpenRule = /dialog\.login-convert-dialog\[open\]\s*\{[^}]*display:\s*flex;[^}]*flex-direction:\s*column;/s;
  const lcDialogClosedNoDisplay =
    /dialog\.login-convert-dialog\s*\{(?![^}]*display:)[^}]*max-height:\s*90dvh;[^}]*overflow:\s*hidden;/s;
  const lcCardScrollRule =
    /dialog\.login-convert-dialog\s*>\s*\.native-modal-card\s*\{[^}]*flex:\s*1 1 auto;[^}]*min-height:\s*0;[^}]*overflow-y:\s*auto;/s;
  const lcFooterStickyRule =
    /dialog\.login-convert-dialog\s+\.modal-actions\s*\{[^}]*position:\s*sticky;[^}]*bottom:\s*0;[^}]*flex-shrink:\s*0;[^}]*padding:[^;]*max\(0\.75rem,\s*env\(safe-area-inset-bottom\)\)/s;
  ok(
    lcDialogClosedNoDisplay.test(stylesCss) &&
      lcDialogOpenRule.test(stylesCss) &&
      lcCardScrollRule.test(stylesCss) &&
      lcFooterStickyRule.test(stylesCss),
    "styles.css bounds login-convert-dialog to 90dvh flex-column ([open]-scoped) with scrollable card & sticky unclipped .modal-actions footer"
  );

  // 2H. Interactive Tap/Highlight Field Mapper (buildLoginConversionPlan sourceBlocks + createInteractiveLoginMapper)
  console.log("\n=== 2H. Interactive Tap/Highlight Field Mapper ===");

  // 2H-1. Exact user screenshot note ("This is a test\nDdastoor\nPajuhf187")
  const shotHtml = "<div>This is a test</div><div>Ddastoor</div><div>Pajuhf187</div>";
  const shotPlan = buildLoginConversionPlan(shotHtml, "Test Note");
  ok(
    Array.isArray(shotPlan.sourceBlocks) &&
      shotPlan.sourceBlocks.length === 3 &&
      shotPlan.sourceBlocks[0].blockIndex === 0 &&
      shotPlan.sourceBlocks[0].text === "This is a test" &&
      shotPlan.sourceBlocks[0].assignments.length === 0 &&
      shotPlan.sourceBlocks[1].text === "Ddastoor" &&
      shotPlan.sourceBlocks[1].assignments.length === 1 &&
      shotPlan.sourceBlocks[1].assignments[0].field === "username" &&
      shotPlan.sourceBlocks[1].assignments[0].entryIndex === 0 &&
      shotPlan.sourceBlocks[2].text === "Pajuhf187" &&
      shotPlan.sourceBlocks[2].assignments.length === 1 &&
      shotPlan.sourceBlocks[2].assignments[0].field === "password",
    "buildLoginConversionPlan returns accurate sourceBlocks with field assignments on screenshot note"
  );

  const shotMapper = createInteractiveLoginMapper(shotHtml, "Test Note");
  const shotInit = shotMapper.getState();
  ok(
    shotInit.entries.length === 1 &&
      shotInit.entries[0].username === "Ddastoor" &&
      shotInit.entries[0].password === "Pajuhf187" &&
      shotInit.activeEntryIndex === 0 &&
      shotInit.assignedCount === 2 &&
      shotInit.remainingBlocks.length === 1 &&
      shotInit.remainingBlocks[0].text === "This is a test",
    "createInteractiveLoginMapper initializes cleanly with auto-detected credentials and unassigned remainingBlocks"
  );

  // Return block 1 ("Ddastoor") to Notes -> clears Username cleanly and adds back to remainingBlocks
  const ret1 = shotMapper.returnBlockToNotes(1);
  const afterRet1 = shotMapper.getState();
  ok(
    ret1.ok === true &&
      ret1.clearedFields.length === 1 &&
      ret1.clearedFields[0].field === "username" &&
      afterRet1.entries[0].username === "" &&
      afterRet1.entries[0].password === "Pajuhf187" &&
      afterRet1.assignedCount === 1 &&
      afterRet1.remainingBlocks.map((b) => b.text).join("|") === "This is a test|Ddastoor",
    "returnBlockToNotes(1) moves Ddastoor back to Notes: and clears Username cleanly"
  );

  // Assign block 0 ("This is a test") to username, then swap back to block 1 ("Ddastoor")
  const assign0 = shotMapper.assignWholeBlock(0, 0, "username");
  const afterAssign0 = shotMapper.getState();
  ok(
    assign0.ok === true &&
      assign0.value === "This is a test" &&
      afterAssign0.entries[0].username === "This is a test" &&
      afterAssign0.remainingBlocks.length === 1 &&
      afterAssign0.remainingBlocks[0].text === "Ddastoor",
    "assignWholeBlock(0, 0, 'username') assigns block 0 and removes it from remainingBlocks"
  );

  const swapBack = shotMapper.assignWholeBlock(1, 0, "username");
  const afterSwapBack = shotMapper.getState();
  ok(
    swapBack.ok === true &&
      swapBack.value === "Ddastoor" &&
      swapBack.returnedBlockIndices.length === 1 &&
      swapBack.returnedBlockIndices[0] === 0 &&
      afterSwapBack.entries[0].username === "Ddastoor" &&
      afterSwapBack.remainingBlocks.length === 1 &&
      afterSwapBack.remainingBlocks[0].text === "This is a test",
    "assignWholeBlock(1, 0, 'username') losslessly returns block 0 to Notes: while reassigning Username"
  );

  // Clearing a field manually via updateFieldManually("",) returns its block cleanly to Notes:
  const clearPw = shotMapper.updateFieldManually(0, "password", "   ");
  const afterClearPw = shotMapper.getState();
  ok(
    clearPw.ok === true &&
      clearPw.returnedBlockIndices.includes(2) &&
      afterClearPw.remainingBlocks.some((b) => b.blockIndex === 2 && b.text === "Pajuhf187"),
    "updateFieldManually clearing password returns block 2 back to Notes: cleanly"
  );

  // Manual non-empty edit does NOT get wiped if original block is later returned to Notes:
  shotMapper.updateFieldManually(0, "username", "DdastoorEdited");
  const retEdited = shotMapper.returnBlockToNotes(1);
  ok(
    retEdited.ok === true &&
      retEdited.clearedFields.length === 0 &&
      shotMapper.getState().entries[0].username === "DdastoorEdited",
    "returnBlockToNotes preserves user's manual edit when current field value differs from block's original value"
  );

  // 2H-2. Parser guessed wrong / lossless swap flow
  // Case A: "Info\nPassLike99\nMyHandle" (0 auto-detected -> manual tap assignment + swap)
  const swapMapper1 = createInteractiveLoginMapper("Info\nPassLike99\nMyHandle", "SwapNote");
  const s1Init = swapMapper1.getState();
  ok(
    s1Init.entries.length === 1 &&
      s1Init.entries[0].username === "" &&
      s1Init.entries[0].password === "" &&
      s1Init.blocks.length === 3 &&
      s1Init.remainingBlocks.length === 3,
    "mapper seeds 1 blank entry when 0 logins auto-detected on 'Info\\nPassLike99\\nMyHandle'"
  );
  swapMapper1.assignWholeBlock(1, 0, "username");
  swapMapper1.assignWholeBlock(2, 0, "password");
  const s1After = swapMapper1.getState();
  const s1Final = swapMapper1.buildFinalPlan();
  const s1Notes = s1Final.html.split("<div><strong>Notes:</strong></div>")[1] || "";
  ok(
    s1After.entries[0].username === "PassLike99" &&
      s1After.entries[0].password === "MyHandle" &&
      s1After.remainingBlocks.length === 1 &&
      s1After.remainingBlocks[0].text === "Info" &&
      s1Final.canConvert === true &&
      s1Final.logins[0].username === "PassLike99" &&
      s1Final.logins[0].password === "MyHandle" &&
      s1Notes.includes("Info") &&
      !s1Notes.includes("PassLike99") &&
      !s1Notes.includes("MyHandle"),
    "tapping line 1->username and line 2->password on 'Info\\nPassLike99\\nMyHandle' builds lossless conversion with zero duplicates"
  );

  // Case B: Auto-detected swapped guess ("Info\nPassLike99\nMyHandle1") fixed in 2 taps
  const swapMapper2 = createInteractiveLoginMapper("Info\nPassLike99\nMyHandle1", "SwapGuess");
  ok(
    swapMapper2.getState().entries[0].username === "PassLike99" &&
      swapMapper2.getState().entries[0].password === "MyHandle1",
    "auto-detector seeds 'Info\\nPassLike99\\nMyHandle1' as username=PassLike99, password=MyHandle1"
  );
  // Tap 1: reassign block 1 (PassLike99) from username -> password (releases block 2 back to Notes: and clears old username)
  const tap1 = swapMapper2.assignWholeBlock(1, 0, "password");
  const midSwap = swapMapper2.getState();
  ok(
    tap1.ok === true &&
      tap1.returnedBlockIndices.includes(2) &&
      midSwap.entries[0].password === "PassLike99" &&
      midSwap.entries[0].username === "" &&
      midSwap.remainingBlocks.some((b) => b.blockIndex === 2 && b.text === "MyHandle1"),
    "2-tap swap step 1: moving block 1 to password clears old username and returns block 2 to Notes:"
  );
  // Tap 2: assign block 2 (MyHandle1) -> username
  const tap2 = swapMapper2.assignWholeBlock(2, 0, "username");
  const doneSwap = swapMapper2.getState();
  const doneSwapPlan = swapMapper2.buildFinalPlan();
  const doneSwapNotes = doneSwapPlan.html.split("<div><strong>Notes:</strong></div>")[1] || "";
  ok(
    tap2.ok === true &&
      doneSwap.entries[0].username === "MyHandle1" &&
      doneSwap.entries[0].password === "PassLike99" &&
      doneSwap.assignedCount === 2 &&
      doneSwap.remainingBlocks.length === 1 &&
      doneSwap.remainingBlocks[0].text === "Info" &&
      doneSwapPlan.canConvert === true &&
      doneSwapNotes.includes("Info") &&
      !doneSwapNotes.includes("PassLike99") &&
      !doneSwapNotes.includes("MyHandle1"),
    "2-tap swap step 2: completes lossless username<->password swap with zero duplicates or dropped lines"
  );

  // 2H-3. Substring highlight inside a longer sentence
  const sentenceHtml = "<div>My bank login is ddastoor and call 1800-123-4567</div><div>OldHandle</div>";
  const subMapper = createInteractiveLoginMapper(sentenceHtml, "Sentence Note");
  // First assign whole block 1 ("OldHandle") to username
  subMapper.assignWholeBlock(1, 0, "username");
  ok(
    subMapper.getState().entries[0].username === "OldHandle" &&
      subMapper.getState().remainingBlocks.length === 1,
    "precondition: block 1 assigned as whole-block username before substring override"
  );
  // Highlight partial substring "ddastoor" inside block 0 -> releases old block 1 AND keeps block 0 intact in Notes:
  const subRes = subMapper.assignSubstring(0, "  ddastoor  ", 0, "username");
  const subState = subMapper.getState();
  const subFinal = subMapper.buildFinalPlan();
  const subNotes = subFinal.html.split("<div><strong>Notes:</strong></div>")[1] || "";
  ok(
    subRes.ok === true &&
      subRes.value === "ddastoor" &&
      subRes.keptInNotes === true &&
      subRes.returnedBlockIndices.includes(1) &&
      subState.entries[0].username === "ddastoor" &&
      subState.remainingBlocks.length === 2 &&
      subFinal.canConvert === true &&
      subFinal.logins[0].username === "ddastoor" &&
      subNotes.includes("My bank login is ddastoor and call 1800-123-4567") &&
      subNotes.includes("OldHandle"),
    "assignSubstring extracts 'ddastoor', releases previously assigned whole block, and preserves full sentence in Notes:"
  );

  // Selecting the ENTIRE block text via assignSubstring delegates to assignWholeBlock (removes from Notes:)
  const wholeViaSub = subMapper.assignSubstring(
    0,
    "My bank login is ddastoor and call 1800-123-4567",
    0,
    "username"
  );
  ok(
    wholeViaSub.ok === true &&
      wholeViaSub.keptInNotes === false &&
      subMapper.getState().entries[0].username === "My bank login is ddastoor and call 1800-123-4567" &&
      subMapper.getState().remainingBlocks.length === 1 &&
      subMapper.getState().remainingBlocks[0].text === "OldHandle",
    "assignSubstring selecting entire block text delegates to assignWholeBlock and avoids duplicating line in Notes:"
  );

  // 2H-4. Multi-login assignment, activeEntry clamping, removeEntry lossless return & re-indexing
  const multiMapper = createInteractiveLoginMapper(
    "<div>personal_u</div><div>corp_u</div><div>admin_u</div><div>Keep me</div>",
    "Multi"
  );
  const idx1 = multiMapper.addEntry();
  const idx2 = multiMapper.addEntry();
  ok(
    idx1 === 1 &&
      idx2 === 2 &&
      multiMapper.getState().entries.length === 3 &&
      multiMapper.getState().activeEntryIndex === 2 &&
      multiMapper.setActiveEntry(99) === 2 &&
      multiMapper.setActiveEntry(-5) === 0 &&
      multiMapper.setActiveEntry(Number.NaN) === 0,
    "addEntry appends blank logins and setActiveEntry clamps out-of-range/NaN indices safely"
  );

  multiMapper.assignWholeBlock(0, 0, "username");
  multiMapper.assignWholeBlock(1, 1, "username");
  multiMapper.assignWholeBlock(2, 2, "username");
  ok(
    multiMapper.getState().assignedCount === 3 &&
      multiMapper.getState().remainingBlocks.length === 1,
    "multi-login mapper tracks assignments across all 3 entries accurately"
  );

  // Remove middle entry (index 1): block 1 returns to Notes:, block 2 re-indexes entryIndex 2 -> 1!
  const remMid = multiMapper.removeEntry(1);
  const afterRemMid = multiMapper.getState();
  ok(
    remMid.ok === true &&
      remMid.returnedBlockIndices.includes(1) &&
      afterRemMid.entries.length === 2 &&
      afterRemMid.entries[0].username === "personal_u" &&
      afterRemMid.entries[1].username === "admin_u" &&
      afterRemMid.blocks[1].assignments.length === 0 &&
      afterRemMid.blocks[2].assignments.length === 1 &&
      afterRemMid.blocks[2].assignments[0].entryIndex === 1 &&
      afterRemMid.remainingBlocks.map((b) => b.text).join("|") === "corp_u|Keep me",
    "removeEntry(1) returns Login 2 blocks to Notes: and cleanly re-indexes Login 3 -> Login 2"
  );

  // Remove down to 1 entry, then removeEntry(0) clears fields instead of leaving 0 cards
  multiMapper.removeEntry(1);
  const remLast = multiMapper.removeEntry(0);
  const afterRemLast = multiMapper.getState();
  ok(
    remLast.ok === true &&
      afterRemLast.entries.length === 1 &&
      afterRemLast.entries[0].username === "" &&
      afterRemLast.assignedCount === 0 &&
      afterRemLast.remainingBlocks.length === 4,
    "removeEntry on last remaining card clears fields instead of leaving 0 cards and returns all blocks to Notes:"
  );

  // 2H-5. Same-line pair ("Ddastoor / Pajuhf187"): tracks both field assignments on block 0
  const pairMapper = createInteractiveLoginMapper("<div>Ddastoor / Pajuhf187</div><div>Keep memo</div>", "Pair");
  const pairInit = pairMapper.getState();
  ok(
    pairInit.blocks.length === 2 &&
      pairInit.blocks[0].assignments.length === 2 &&
      pairInit.blocks[0].assignments.some((a) => a.field === "username" && a.value === "Ddastoor") &&
      pairInit.blocks[0].assignments.some((a) => a.field === "password" && a.value === "Pajuhf187") &&
      pairInit.remainingBlocks.length === 1 &&
      pairInit.remainingBlocks[0].text === "Keep memo",
    "same-line pair ('Ddastoor / Pajuhf187') tracks both username and password assignments on block 0"
  );

  // Partial clear of password keeps block 0 assigned to username; returning block 0 clears both cleanly!
  const pairMapperPartial = createInteractiveLoginMapper("<div>Ddastoor / Pajuhf187</div>", "Pair2");
  pairMapperPartial.updateFieldManually(0, "password", "");
  ok(
    pairMapperPartial.getState().blocks[0].assignments.length === 1 &&
      pairMapperPartial.getState().blocks[0].assignments[0].field === "username" &&
      pairMapperPartial.getState().remainingBlocks.length === 0,
    "clearing only one field of a same-line pair keeps block assigned to the remaining field"
  );

  const pairRet = pairMapper.returnBlockToNotes(0);
  const pairAfterRet = pairMapper.getState();
  ok(
    pairRet.ok === true &&
      pairRet.clearedFields.length === 2 &&
      pairAfterRet.entries[0].username === "" &&
      pairAfterRet.entries[0].password === "" &&
      pairAfterRet.blocks[0].assignments.length === 0 &&
      pairAfterRet.remainingBlocks.map((b) => b.text).join("|") === "Ddastoor / Pajuhf187|Keep memo",
    "returnBlockToNotes(0) on same-line pair clears both username and password and restores original line verbatim"
  );

  // 2H-6. Label stripping on assignWholeBlock, image/error rejection, options.remainingBlocks & XSS safety
  const labelStripHtml = [
    "<div>Website: hdfcbank.co.in</div>",
    "<div>User ID: alice_clean</div>",
    "<div>Password = ||PipeSecret!1||</div>",
    "<div>2FA Secret: ||JBSWY3DPEHPK3PXP||</div>",
    '<div><a href="https://github.com/login">GitHub Portal</a></div>',
    `<div class="media-embed" contenteditable="false"><img src="${rasterPngDataUrl}" alt="qr-code"></div>`,
  ].join("\n");
  const stripMapper = createInteractiveLoginMapper(labelStripHtml, "LabelStrip");
  // Return all 4 auto-assigned blocks and re-assign manually via assignWholeBlock to exercise label stripping!
  stripMapper.returnBlockToNotes(0);
  stripMapper.returnBlockToNotes(1);
  stripMapper.returnBlockToNotes(2);
  stripMapper.returnBlockToNotes(3);

  const rWeb = stripMapper.assignWholeBlock(0, 0, "website");
  const rUser = stripMapper.assignWholeBlock(1, 0, "username");
  const rPass = stripMapper.assignWholeBlock(2, 0, "password");
  const rTotp = stripMapper.assignWholeBlock(3, 0, "totp");
  ok(
    rWeb.ok && rWeb.value === "hdfcbank.co.in" &&
      rUser.ok && rUser.value === "alice_clean" &&
      rPass.ok && rPass.value === "PipeSecret!1" &&
      rTotp.ok && rTotp.value === "JBSWY3DPEHPK3PXP" &&
      stripMapper.getState().entries[0].totpRaw === "JBSWY3DPEHPK3PXP",
    "assignWholeBlock cleanly strips matching key-value labels and ||...|| wrappers across website/username/password/totp"
  );

  // Anchor-link block assigned as website extracts href cleanly
  const rAnchorWeb = stripMapper.assignWholeBlock(4, 0, "website");
  ok(
    rAnchorWeb.ok && rAnchorWeb.value === "https://github.com/login",
    "assignWholeBlock on standalone anchor link extracts safe href for website field"
  );

  // Image-only block is flagged isImage=true and cleanly rejected by assignWholeBlock & assignSubstring
  const imgBlock = stripMapper.getState().blocks[5];
  const rImgWhole = stripMapper.assignWholeBlock(5, 0, "username");
  const rImgSub = stripMapper.assignSubstring(5, "anything", 0, "username");
  ok(
    imgBlock?.isImage === true &&
      rImgWhole.ok === false && rImgWhole.reason === "image_block" &&
      rImgSub.ok === false && rImgSub.reason === "image_block",
    "image-only block has isImage=true and is cleanly rejected with reason 'image_block'"
  );

  // Empty/whitespace selection, out-of-range block/entry index, and invalid field rejected cleanly
  ok(
    stripMapper.assignSubstring(0, "", 0, "username").reason === "empty_selection" &&
      stripMapper.assignSubstring(0, "   \t ", 0, "username").reason === "empty_selection" &&
      stripMapper.assignWholeBlock(-1, 0, "username").reason === "invalid_block" &&
      stripMapper.assignWholeBlock(99, 0, "username").reason === "invalid_block" &&
      stripMapper.assignWholeBlock(0, -1, "username").reason === "invalid_entry" &&
      stripMapper.assignWholeBlock(0, 99, "username").reason === "invalid_entry" &&
      stripMapper.assignWholeBlock(0, 0, "cvv").reason === "invalid_field" &&
      stripMapper.assignWholeBlock(0, 0, "").reason === "invalid_field" &&
      stripMapper.returnBlockToNotes(99).reason === "invalid_block" &&
      stripMapper.removeEntry(99).reason === "invalid_entry" &&
      stripMapper.updateFieldManually(0, "bogus", "x").reason === "invalid_field",
    "all invalid indices, invalid fields, and empty selections are rejected cleanly without throwing"
  );

  // Final plan preserves image block verbatim and sanitizes XSS in fields and remainingBlocks
  const xssMapper = createInteractiveLoginMapper(
    `<div>Safe note</div><script>alert(1)</script><div class="media-embed" contenteditable="false"><img src="${rasterPngDataUrl}" alt="safe-qr"></div>`,
    "XSS Mapper"
  );
  xssMapper.updateFieldManually(0, "username", '"><img src=x onerror=alert(2)>');
  xssMapper.updateFieldManually(0, "password", "<script>pwn()</script>");
  const xssFinalPlan = xssMapper.buildFinalPlan();
  const xssFinalLower = xssFinalPlan.html.toLowerCase();
  ok(
    xssFinalPlan.canConvert === true &&
      !xssFinalLower.includes("<script") &&
      !xssFinalLower.includes("<img src=x") &&
      !xssFinalLower.includes("alert(1)") &&
      xssFinalPlan.html.includes("Safe note") &&
      xssFinalPlan.html.includes(`<img src="${rasterPngDataUrl}" alt="safe-qr">`) &&
      xssFinalPlan.html.includes("&quot;&gt;&lt;img src=x onerror=alert(2)&gt;") &&
      xssFinalPlan.html.includes("&lt;script&gt;pwn()&lt;/script&gt;"),
    "buildFinalPlan() neutralizes XSS payloads while preserving safe notes and raster images verbatim"
  );

  // Direct buildLoginConversionPlan options.remainingBlocks support (objects, strings, <tr>/<li> grouping, XSS sanitization)
  const customRemPlan = buildLoginConversionPlan(
    "<div>Website: https://example.com</div><div>Username: alice</div><div>Password: Secret!1</div><div>AutoNote</div>",
    "CustomRem",
    [{ label: "CustomRem", website: "https://example.com", username: "alice", password: "Secret!1" }],
    {
      remainingBlocks: [
        { text: "Custom Note A", html: "<div>Custom Note A<script>evil()</script></div>" },
        { text: "Bullet 1", html: "<li>Bullet 1</li>" },
        { text: "Row 1", html: "<tr><td>Branch</td><td>Mumbai</td></tr>" },
      ],
    }
  );
  const customRemNotes = customRemPlan.html.split("<div><strong>Notes:</strong></div>")[1] || "";
  ok(
    customRemPlan.canConvert === true &&
      customRemNotes.includes("Custom Note A") &&
      !customRemNotes.toLowerCase().includes("<script") &&
      !customRemNotes.includes("AutoNote") &&
      customRemNotes.includes("<ul><li>Bullet 1</li></ul>") &&
      customRemNotes.includes("<table><tbody><tr><td>Branch</td><td>Mumbai</td></tr></tbody></table>"),
    "buildLoginConversionPlan respects options.remainingBlocks with sanitization and <ul>/<table> wrapping"
  );

  // 2I. Rotate Password (#30) <-> Login Parser, Mapper, Breach Audit & Autofill Interop
  console.log("\n=== 2I. Rotate Password (#30) <-> Login Parser & Mapper Interop ===");

  // 2I-1. Strict .secret-mask preservation inside Notes: (and stripping arbitrary classes on <span>)
  const maskedNotesInput = [
    "<div>Website: https://hdfcbank.co.in</div>",
    "<div>Username: Ddastoor</div>",
    '<div>Password: <span class="secret-mask">ActivePass#1!</span></div>',
    '<div><strong>Previous password (2026-12-28):</strong> <span class="secret-mask evil-class" onclick="alert(1)">OldSecret1</span></div>',
    '<div>Extra: <span class="media-embed arbitrary">kept text</span></div>',
  ].join("\n");
  const maskedNotesPlan = buildLoginConversionPlan(maskedNotesInput, "HDFC Masked");
  const maskedNotesSection = maskedNotesPlan.html.split("<div><strong>Notes:</strong></div>")[1] || "";
  ok(
    maskedNotesPlan.canConvert === true &&
      maskedNotesSection.includes(
        '<div><strong>Previous password (2026-12-28):</strong> <span class="secret-mask">OldSecret1</span></div>'
      ) &&
      !maskedNotesSection.includes("evil-class") &&
      !maskedNotesSection.includes("onclick") &&
      !maskedNotesSection.includes('<span class="media-embed') &&
      !maskedNotesSection.includes("arbitrary") &&
      maskedNotesSection.includes("<span>kept text</span>"),
    "2I-1: Notes: strictly allowlists <span class=\"secret-mask\"> ONLY (strips arbitrary classes/events) so archived Previous password stays masked"
  );

  // Also verify via createInteractiveLoginMapper -> buildFinalPlan()
  const maskedMapperFinal = createInteractiveLoginMapper(maskedNotesInput, "HDFC Masked").buildFinalPlan();
  const maskedMapperNotes = maskedMapperFinal.html.split("<div><strong>Notes:</strong></div>")[1] || "";
  ok(
    maskedMapperNotes.includes(
      '<div><strong>Previous password (2026-12-28):</strong> <span class="secret-mask">OldSecret1</span></div>'
    ),
    "2I-1: createInteractiveLoginMapper().buildFinalPlan() preserves <span class=\"secret-mask\"> on archived Previous password inside Notes:"
  );

  // 2I-2. Convert -> Rotate (1x and 2x) -> Re-parse / Batch Wizard / Breach Audit / detectLoginCombo
  const rawForConvRot = [
    "<div>Website: hdfcbank.co.in</div>",
    "<div>Username: Ddastoor</div>",
    "<div>Password: 123456</div>",
    "<div>Customer Care: 1800-202-6161</div>",
  ].join("\n");
  const convFirst = buildLoginConversionPlan(rawForConvRot, "HDFC Rotate");
  const auditBeforeRot = await runLocalPasswordAudit([
    { id: "rot-note-1", name: "HDFC Rotate", text: convFirst.html },
  ]);
  const rot1 = rotatePasswordInHtml(convFirst.html, "NewRot#99!", { dateStr: "2026-12-29" });
  const rot2 = rotatePasswordInHtml(rot1.html, "NewRot#100!", { dateStr: "2026-12-30" });

  ok(
    rot1.updated === true &&
      rot1.oldPassword === "123456" &&
      rot1.archivedOld === true &&
      rot2.updated === true &&
      rot2.oldPassword === "NewRot#99!" &&
      rot2.archivedOld === true &&
      rot2.html.includes('<strong>Password:</strong> <span class="secret-mask">NewRot#100!</span>') &&
      rot2.html.includes('Previous password (2026-12-29):</strong> <span class="secret-mask">123456</span>') &&
      rot2.html.includes('Previous password (2026-12-30):</strong> <span class="secret-mask">NewRot#99!</span>'),
    "2I-2: Convert -> 1x Rotate -> 2x Rotate succeeds cleanly on Login Template HTML and archives both prior passwords masked"
  );

  const extRot2Default = extractAllLoginsFromHtml(rot2.html, "HDFC Rotate");
  const extRot2Unlabeled = extractAllLoginsFromHtml(rot2.html, "HDFC Rotate", { includeUnlabeled: true });
  ok(
    extRot2Default.hasCredentials === true &&
      extRot2Default.logins.length === 1 &&
      extRot2Default.logins[0].password === "NewRot#100!" &&
      extRot2Default.logins[0].username === "Ddastoor" &&
      extRot2Default.logins[0].domain === "hdfcbank.co.in" &&
      extRot2Unlabeled.logins.length === 1 &&
      extRot2Unlabeled.logins[0].password === "NewRot#100!" &&
      extRot2Default.remainingBlocks.join("\n").includes('Previous password (2026-12-29):</strong> <span class="secret-mask">123456</span>') &&
      extRot2Default.remainingBlocks.join("\n").includes('Previous password (2026-12-30):</strong> <span class="secret-mask">NewRot#99!</span>'),
    "2I-2: extractAllLoginsFromHtml (default & includeUnlabeled) returns ONLY newest active password and keeps both masked archives in remainingBlocks"
  );

  ok(
    isAlreadyStructuredLogin(convFirst.html) === true &&
      isAlreadyStructuredLogin(rot1.html) === true &&
      isAlreadyStructuredLogin(rot2.html) === true,
    "2I-2: isAlreadyStructuredLogin remains true after 1x and 2x rotations (Batch Wizard never re-flags rotated notes)"
  );

  // Breach audit flags 123456 before rotation, ignores both archived Previous password lines after 2x rotation
  // (zero archived candidates, zero false reuse matches), and clears weak findings for a >=12-char strong password
  const auditAfterRot2 = await runLocalPasswordAudit([
    { id: "rot-note-1", name: "HDFC Rotate", text: rot2.html },
    { id: "sibling-reuse-probe", name: "Probe", text: "<div>Password: NewRot#99!</div>" },
  ]);
  const rotStrong = rotatePasswordInHtml(rot2.html, "NewRot#100!Strong", { dateStr: "2026-12-31" });
  const auditAfterStrong = await runLocalPasswordAudit([
    { id: "rot-note-1", name: "HDFC Rotate", text: rotStrong.html },
  ]);
  const rotNoteCandidates = auditAfterRot2.candidates.filter((c) => c.noteId === "rot-note-1");
  ok(
    auditBeforeRot.weak.length === 1 &&
      rotNoteCandidates.length === 1 &&
      rotNoteCandidates[0].value === "NewRot#100!" &&
      auditAfterRot2.reusedGroups.length === 0 &&
      auditAfterStrong.candidates.length === 1 &&
      auditAfterStrong.candidates[0].value === "NewRot#100!Strong" &&
      auditAfterStrong.weak.length === 0,
    "2I-2: runLocalPasswordAudit audits ONLY active password, ignores all archived Previous password lines (zero reuse/weak leaks)"
  );

  // detectLoginCombo ignores both archived Previous password rows (even if ordered before active Password)
  const comboAfterRot2 = detectLoginCombo([
    { label: "Website", value: "https://hdfcbank.co.in", isSecret: false },
    { label: "Username", value: "Ddastoor", isSecret: false },
    { label: "Previous password (2026-12-29)", value: "123456", isSecret: true },
    { label: "Previous password (2026-12-30)", value: "NewRot#99!", isSecret: true },
    { label: "Password", value: "NewRot#100!", isSecret: true },
  ]);
  ok(
    comboAfterRot2 !== null &&
      comboAfterRot2.url === "https://hdfcbank.co.in/" &&
      comboAfterRot2.username === "Ddastoor" &&
      comboAfterRot2.password === "NewRot#100!",
    "2I-2: detectLoginCombo ignores both archived Previous password rows and selects active NewRot#100!"
  );

  // 2I-3. Rotate -> Convert (rotatePasswordInHtml FIRST -> buildLoginConversionPlan & createInteractiveLoginMapper SECOND)
  const messyBeforeRot = [
    "<div>Website: hdfcbank.co.in</div>",
    "<div>Username: Ddastoor</div>",
    "<div>Password: ||OldWeak123||</div>",
    "<div>Branch: Mumbai</div>",
  ].join("\n");
  const rotBeforeConv = rotatePasswordInHtml(messyBeforeRot, "StrongRot#2026!", { dateStr: "2026-12-29" });
  const convAfterRot = buildLoginConversionPlan(rotBeforeConv.html, "HDFC Messy");
  const convAfterRotNotes = convAfterRot.html.split("<div><strong>Notes:</strong></div>")[1] || "";
  const mapperAfterRot = createInteractiveLoginMapper(rotBeforeConv.html, "HDFC Messy");
  const mapperAfterRotState = mapperAfterRot.getState();
  const mapperAfterRotFinal = mapperAfterRot.buildFinalPlan();
  const mapperAfterRotNotes = mapperAfterRotFinal.html.split("<div><strong>Notes:</strong></div>")[1] || "";

  ok(
    rotBeforeConv.updated === true &&
      isAlreadyStructuredLogin(rotBeforeConv.html) === false &&
      convAfterRot.canConvert === true &&
      convAfterRot.logins.length === 1 &&
      convAfterRot.logins[0].password === "StrongRot#2026!" &&
      convAfterRotNotes.includes('<div><strong>Previous password (2026-12-29):</strong> <span class="secret-mask">OldWeak123</span></div>') &&
      convAfterRotNotes.includes("Branch: Mumbai") &&
      isAlreadyStructuredLogin(convAfterRot.html) === true &&
      mapperAfterRotState.entries[0].password === "StrongRot#2026!" &&
      mapperAfterRotState.remainingBlocks.some((b) =>
        b.html.includes('<span class="secret-mask">OldWeak123</span>')
      ) &&
      mapperAfterRotNotes.includes(
        '<div><strong>Previous password (2026-12-29):</strong> <span class="secret-mask">OldWeak123</span></div>'
      ),
    "2I-3: Rotate -> Convert keeps active rotated password and preserves masked Previous password verbatim in Notes: & mapper"
  );

  // Negative guard: note with ONLY Previous password (active password deleted) MUST NEVER promote archive into Password:
  const deletedActiveHtml = [
    "<div>Ddastoor</div>",
    '<div><strong>Previous password (2026-12-29):</strong> <span class="secret-mask">OldWeak123</span></div>',
  ].join("\n");
  const deletedActiveExt = extractAllLoginsFromHtml(deletedActiveHtml, "DeletedActive", {
    includeUnlabeled: true,
  });
  const deletedActivePlan = buildLoginConversionPlan(deletedActiveHtml, "DeletedActive");
  ok(
    deletedActiveExt.hasCredentials === false &&
      deletedActiveExt.logins.length === 0 &&
      deletedActivePlan.canConvert === false &&
      deletedActivePlan.logins.length === 0 &&
      deletedActivePlan.remainingBlocks.join("\n").includes('<span class="secret-mask">OldWeak123</span>'),
    "2I-3: unlabeled heuristics NEVER promote archived Previous password into active Password: when active password is removed"
  );

  // 2I-4. Multi-Login Converted Note + Rotate Password (1st login, 2nd login via targetOccurrence & targetLineIndex)
  const twoLoginSource = [
    "<h4>Personal</h4>",
    "<div>Website: https://personal.hdfcbank.co.in</div>",
    "<div>Username: pers_user</div>",
    "<div>Password: PassOne#1</div>",
    "<hr>",
    "<h4>Corporate</h4>",
    "<div>Website: https://corp.hdfcbank.co.in</div>",
    "<div>Username: corp_user</div>",
    "<div>Password: PassTwo#2</div>",
    "<div>Branch: Mumbai</div>",
  ].join("\n");
  const twoLoginConv = buildLoginConversionPlan(twoLoginSource, "HDFC Multi");
  const multiRot1 = rotatePasswordInHtml(twoLoginConv.html, "NewPers#1!", { dateStr: "2026-12-29" });
  const multiExt1 = extractAllLoginsFromHtml(multiRot1.html, "HDFC Multi");
  ok(
    multiRot1.updated === true &&
      multiRot1.oldPassword === "PassOne#1" &&
      multiRot1.archivedOld === true &&
      multiExt1.logins.length === 2 &&
      multiExt1.logins[0].password === "NewPers#1!" &&
      multiExt1.logins[1].password === "PassTwo#2" &&
      multiExt1.remainingBlocks.join("\n").includes('<span class="secret-mask">PassOne#1</span>') &&
      isAlreadyStructuredLogin(multiRot1.html) === true,
    "2I-4: rotating 1st login in 2-login converted note updates ONLY Personal, leaves Corporate untouched, and yields exact 2 logins"
  );

  // Rotate 2nd login via targetOccurrence: 1
  const multiRot2 = rotatePasswordInHtml(multiRot1.html, "NewCorp#2!", {
    targetOccurrence: 1,
    dateStr: "2026-12-30",
  });
  const multiExt2 = extractAllLoginsFromHtml(multiRot2.html, "HDFC Multi");
  ok(
    multiRot2.updated === true &&
      multiRot2.oldPassword === "PassTwo#2" &&
      multiRot2.archivedOld === true &&
      multiExt2.logins.length === 2 &&
      multiExt2.logins[0].password === "NewPers#1!" &&
      multiExt2.logins[1].password === "NewCorp#2!" &&
      multiExt2.remainingBlocks.join("\n").includes('<span class="secret-mask">PassOne#1</span>') &&
      multiExt2.remainingBlocks.join("\n").includes('<span class="secret-mask">PassTwo#2</span>') &&
      isAlreadyStructuredLogin(multiRot2.html) === true,
    "2I-4: rotating 2nd login via targetOccurrence: 1 updates ONLY Corporate, preserves Personal & both archives, zero phantom 3rd login"
  );

  // Out-of-range targetOccurrence fails cleanly
  ok(
    rotatePasswordInHtml(twoLoginConv.html, "Nope#1!", { targetOccurrence: 5 }).reason === "no_password_line" &&
      rotatePasswordInHtml(twoLoginConv.html, "Nope#1!", { targetOccurrence: -1 }).reason === "no_password_line",
    "2I-4: out-of-range or negative targetOccurrence returns no_password_line cleanly"
  );

  // 2I-5. Multi-Line Password -> next-line value + Rotate Password (smartNote.js <-> loginParser.js)
  const mlNoColonHtml = "<div>Password</div><div>Pajuhf187</div>";
  const rotMlNoColon = rotatePasswordInHtml(mlNoColonHtml, "RotMl#1!", { dateStr: "2026-12-29" });
  const extMlNoColon = extractAllLoginsFromHtml(rotMlNoColon.html, "MLRot");
  ok(
    rotMlNoColon.updated === true &&
      rotMlNoColon.oldPassword === "Pajuhf187" &&
      rotMlNoColon.archivedOld === true &&
      rotMlNoColon.html.includes('<div>Password</div><div><span class="secret-mask">RotMl#1!</span></div>') &&
      rotMlNoColon.html.includes('Previous password (2026-12-29):</strong> <span class="secret-mask">Pajuhf187</span>') &&
      extMlNoColon.logins.length === 1 &&
      extMlNoColon.logins[0].password === "RotMl#1!",
    "2I-5: rotatePasswordInHtml rotates multi-line <div>Password</div><div>Pajuhf187</div> cleanly and round-trips via extractAllLoginsFromHtml"
  );

  const mlBoldColonHtml = "<div><strong>Password:</strong></div><div>Pajuhf187</div>";
  const rotMlBoldColon = rotatePasswordInHtml(mlBoldColonHtml, "RotMl#2!", { dateStr: "2026-12-29" });
  const beforeArchivePart = rotMlBoldColon.html.split("Previous password")[0] || "";
  ok(
    rotMlBoldColon.updated === true &&
      rotMlBoldColon.oldPassword === "Pajuhf187" &&
      rotMlBoldColon.archivedOld === true &&
      !beforeArchivePart.includes("Pajuhf187") &&
      rotMlBoldColon.html.includes('<div><strong>Password:</strong></div><div><span class="secret-mask">RotMl#2!</span></div>') &&
      rotMlBoldColon.html.includes('Previous password (2026-12-29):</strong> <span class="secret-mask">Pajuhf187</span>'),
    "2I-5: rotatePasswordInHtml replaces next-line value on <div><strong>Password:</strong></div><div>Pajuhf187</div> with zero stale plaintext left behind"
  );

  // Full multi-line free-flowing note: Rotate 1x -> Rotate 2x -> Convert
  const fullMlNote = "Website\nhdfcbank.co.in\nUsername\nDdastoor\nPassword\nPajuhf187";
  const fullMlRot1 = rotatePasswordInHtml(fullMlNote, "MlFirst#1!", { dateStr: "2026-12-29" });
  const fullMlRot2 = rotatePasswordInHtml(fullMlRot1.html, "MlSecond#2!", { dateStr: "2026-12-30" });
  const fullMlConv = buildLoginConversionPlan(fullMlRot2.html, "FullML");
  const fullMlNotes = fullMlConv.html.split("<div><strong>Notes:</strong></div>")[1] || "";
  ok(
    fullMlRot1.updated && fullMlRot1.oldPassword === "Pajuhf187" &&
      fullMlRot2.updated && fullMlRot2.oldPassword === "MlFirst#1!" &&
      fullMlConv.canConvert === true &&
      fullMlConv.logins.length === 1 &&
      fullMlConv.logins[0].domain === "hdfcbank.co.in" &&
      fullMlConv.logins[0].username === "Ddastoor" &&
      fullMlConv.logins[0].password === "MlSecond#2!" &&
      fullMlNotes.includes('Previous password (2026-12-29):</strong> <span class="secret-mask">Pajuhf187</span>') &&
      fullMlNotes.includes('Previous password (2026-12-30):</strong> <span class="secret-mask">MlFirst#1!</span>') &&
      isAlreadyStructuredLogin(fullMlConv.html) === true,
    "2I-5: full multi-line note survives 1x Rotate -> 2x Rotate -> buildLoginConversionPlan preserving both masked archives"
  );

  // Multi-line bullet placeholder skipped for archiving; cross-<hr> / Previous password never paired
  const mlPlaceholderRot = rotatePasswordInHtml("<div>Password:</div><div>••••••</div>", "RealFirst#1!", {
    dateStr: "2026-12-29",
  });
  const mlHrGuard = rotatePasswordInHtml("<div>Password:</div><hr><div>KeepMe</div>", "InlineOnly#1!", {
    dateStr: "2026-12-29",
  });
  const mlPrevOnly = rotatePasswordInHtml("<div>Previous password (2025-01-01):</div><div>OldArch1!</div>", "Nope#1!", {
    dateStr: "2026-12-29",
  });
  ok(
    mlPlaceholderRot.updated === true &&
      mlPlaceholderRot.archivedOld === false &&
      mlHrGuard.updated === true &&
      mlHrGuard.html.includes("<hr><div>KeepMe</div>") &&
      mlPrevOnly.updated === false &&
      mlPrevOnly.reason === "no_password_line",
    "2I-5: multi-line rotation skips archiving placeholders, never crosses <hr>, and ignores multi-line Previous password"
  );
}

// ============================================================================
// SECTION 3 — extensionBridge.js Security, Nonce, Origin & Race Conditions
// ============================================================================
console.log("\n=== 3. extensionBridge.js Security, Nonce, Origin & Race Conditions ===");

{
  function createMockWindow(origin = "https://ddastoor.github.io") {
    const listeners = new Set();
    const postObservers = new Set();
    const posted = [];
    const mockWin = {
      location: { origin },
      addEventListener(type, fn) {
        if (type === "message" && typeof fn === "function") {
          listeners.add(fn);
        }
      },
      removeEventListener(type, fn) {
        if (type === "message") {
          listeners.delete(fn);
        }
      },
      addPostObserver(fn) {
        postObservers.add(fn);
      },
      removePostObserver(fn) {
        postObservers.delete(fn);
      },
      postMessage(payload, targetOrigin) {
        const record = { payload, targetOrigin };
        posted.push(record);
        for (const obs of Array.from(postObservers)) {
          obs(record);
        }
        // Simulate real browser echo back to same-window listeners (verifies OUTGOING_TYPES loop guard).
        const echoEvent = { source: mockWin, origin: mockWin.location.origin, data: payload };
        for (const fn of Array.from(listeners)) {
          fn(echoEvent);
        }
      },
      dispatch(data, { origin: evOrigin = origin, source = mockWin } = {}) {
        const ev = { source, origin: evOrigin, data };
        for (const fn of Array.from(listeners)) {
          fn(ev);
        }
      },
      posted,
      listeners,
      clearPosted() {
        posted.length = 0;
      },
      lastPosted() {
        return posted.length > 0 ? posted[posted.length - 1] : null;
      },
    };
    return mockWin;
  }

  const origGlobalWindow = Object.getOwnPropertyDescriptor(globalThis, "window");
  const origGlobalOrigin = Object.getOwnPropertyDescriptor(globalThis, "Origin");
  const origDateNow = Date.now;

  try {
    const TRUSTED_ORIGIN = "https://ddastoor.github.io";
    const TOTP_SEED = "JBSWY3DPEHPK3PXP";
    const HDFC_PASS = "Sup3r$ecretHdfcPass!9941";
    const ICICI_TITLE_PASS = "TitleMatchIciciPass#8821";
    const LOCKED_SENS_PASS = "MustNeverLeakLockedSens!77";
    const UNLOCKED_SENS_PASS = "AllowedUnlockedSens!55";

    let unlocked = true;
    let bridgeDisabled = false;
    const detectedCalls = [];

    const sampleNotes = [
      {
        id: "note-hdfc-domain",
        name: "HDFC NetBanking",
        html: [
          "<h3>Login / Account</h3>",
          "<div><strong>Website:</strong> https://netbanking.hdfcbank.co.in</div>",
          "<div><strong>Username:</strong> hdfc_cust_01</div>",
          `<div><strong>Password:</strong> <span class="secret-mask">${HDFC_PASS}</span></div>`,
          `<div><strong>TOTP:</strong> <span class="secret-mask">otpauth://totp/HDFC:hdfc_cust_01?secret=${TOTP_SEED}&amp;issuer=HDFC</span></div>`,
          "<div><strong>Notes:</strong></div>",
          "<div>IFSC: HDFC0000240 | Security Answer: BlueFlamingo</div>",
        ].join("\n"),
        isSensitive: false,
        isUnlocked: false,
        isBinary: false,
      },
      {
        id: "note-icici-title",
        name: "ICICI Bank",
        html: [
          "<div>Username: icici_title_user</div>",
          `<div>Password: ${ICICI_TITLE_PASS}</div>`,
        ].join("\n"),
        isSensitive: false,
        isUnlocked: false,
        isBinary: false,
      },
      {
        id: "note-icici-conflicting-domain",
        name: "ICICI Bank Old",
        html: [
          "<div>Website: https://otherbank.example.com</div>",
          "<div>Username: conflict_user</div>",
          "<div>Password: ConflictPass!1</div>",
        ].join("\n"),
        isSensitive: false,
        isUnlocked: false,
        isBinary: false,
      },
      {
        id: "note-sensitive-locked-flag",
        name: "HDFC Secret Locked",
        html: `<div>Website: https://hdfcbank.co.in</div><div>Username: locked_sens_u</div><div>Password: ${LOCKED_SENS_PASS}</div>`,
        isSensitive: true,
        isUnlocked: false,
        isBinary: false,
      },
      {
        id: "note-sensitive-raw-envelope",
        name: "HDFC Raw Envelope",
        html: wrapSensitive("U0VDUkVUX0VOVkVMT1BFX0RBVEE="),
        isSensitive: false,
        isUnlocked: false,
        isBinary: false,
      },
      {
        id: "note-sensitive-unlocked",
        name: "HDFC Sensitive Unlocked",
        html: `<div>Website: https://cards.hdfcbank.co.in</div><div>Username: unlocked_sens_u</div><div>Password: ${UNLOCKED_SENS_PASS}</div>`,
        isSensitive: true,
        isUnlocked: true,
        isBinary: false,
      },
      {
        id: "note-binary-upload",
        name: "HDFC Statement PDF",
        html: "data:application/pdf;base64,JVBERi0xLjQ=",
        isSensitive: false,
        isUnlocked: false,
        isBinary: true,
      },
      {
        id: "note-unlabeled-plain",
        name: "HDFC Bank Unlabeled",
        html: "<div>hdfcbank.co.in</div><div>This is a test</div><div>Ddastoor</div><div>Pajuhf187</div>",
        isSensitive: false,
        isUnlocked: false,
        isBinary: false,
      },
      {
        id: "note-multiline-labeled",
        name: "HDFC Multiline Labeled",
        html: "<div>Website</div><div>hdfcbank.co.in</div><div>Username</div><div>ml_ddastoor</div><div>Password</div><div>MlPass!99</div>",
        isSensitive: false,
        isUnlocked: false,
        isBinary: false,
      },
      {
        id: "note-rotated-twice",
        name: "Rotated Bank",
        html: rotatePasswordInHtml(
          rotatePasswordInHtml(
            buildLoginConversionPlan(
              "<div>Website: https://rotatedbank.example.org</div><div>Username: rot_user</div><div>Password: OldInit#1!</div>",
              "Rotated Bank"
            ).html,
            "MidRot#99!",
            { dateStr: "2026-12-29" }
          ).html,
          "FinalRot#100!",
          { dateStr: "2026-12-30" }
        ).html,
        isSensitive: false,
        isUnlocked: false,
        isBinary: false,
      },
    ];

    // 3A. Test default globalThis.window resolution + happy 2-phase handshake + live 6-digit TOTP
    const mockWin = createMockWindow(TRUSTED_ORIGIN);
    globalThis.window = mockWin;

    initExtensionBridge({
      isUnlocked: () => unlocked,
      isBridgeDisabled: () => bridgeDisabled,
      getVaultNotes: async () => sampleNotes,
      onBridgeDetected: (val) => detectedCalls.push(val),
    });

    ok(isExtensionDetected() === false, "isExtensionDetected is false prior to HELLO handshake");

    // Send HELLO
    mockWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.HELLO,
      requestId: "hello-1",
    });

    const ackMsg = mockWin.lastPosted();
    const sessionNonce = ackMsg?.payload?.nonce;
    ok(
      Boolean(ackMsg) &&
        ackMsg.targetOrigin === TRUSTED_ORIGIN &&
        ackMsg.payload.channel === BRIDGE_CHANNEL &&
        ackMsg.payload.type === BRIDGE_TYPES.ACK &&
        ackMsg.payload.requestId === "hello-1" &&
        typeof sessionNonce === "string" &&
        /^[0-9a-f]{32}$/.test(sessionNonce) &&
        ackMsg.payload.unlocked === true &&
        ackMsg.payload.bridgeDisabled === false &&
        isExtensionDetected() === true &&
        detectedCalls.length === 1 &&
        detectedCalls[0] === true,
      "HELLO -> ACK posts 128-bit hex nonce to exact trusted origin and marks extension detected"
    );
    ok(
      mockWin.posted.length === 1,
      "OUTGOING_TYPES guard prevents self-echo infinite loop on postMessage"
    );

    // Phase 1: QUERY_MATCHES for netbanking.hdfcbank.co.in
    mockWin.clearPosted();
    mockWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.QUERY_MATCHES,
      requestId: "q-hdfc-1",
      nonce: sessionNonce,
      hostname: "netbanking.hdfcbank.co.in",
    });
    await flushMicrotasks();

    const qResMsg = mockWin.lastPosted();
    const qPayload = qResMsg?.payload;
    const hdfcMatches = qPayload?.matches || [];
    const primaryHdfcMatch = hdfcMatches.find((m) => m.noteId === "note-hdfc-domain");
    const unlockedSensMatch = hdfcMatches.find((m) => m.noteId === "note-sensitive-unlocked");
    const lockedSensMatch = hdfcMatches.find(
      (m) => m.noteId === "note-sensitive-locked-flag" || m.noteId === "note-sensitive-raw-envelope"
    );
    const binaryMatch = hdfcMatches.find((m) => m.noteId === "note-binary-upload");
    const unlabeledPlainMatch = hdfcMatches.find((m) => m.noteId === "note-unlabeled-plain");
    const multilineLabeledMatch = hdfcMatches.find((m) => m.noteId === "note-multiline-labeled");

    ok(
      qResMsg?.targetOrigin === TRUSTED_ORIGIN &&
        qPayload?.type === BRIDGE_TYPES.QUERY_MATCHES_RESULT &&
        qPayload?.requestId === "q-hdfc-1" &&
        qPayload?.ok === true &&
        qPayload?.unlocked === true &&
        Boolean(primaryHdfcMatch) &&
        primaryHdfcMatch.matchType === "domain" &&
        primaryHdfcMatch.username === "hdfc_cust_01" &&
        primaryHdfcMatch.hasPassword === true &&
        primaryHdfcMatch.hasTotp === true,
      "QUERY_MATCHES returns domain match metadata with ephemeral matchId and hasPassword/hasTotp flags"
    );

    // Sensitive Note & Binary isolation invariant
    ok(
      !lockedSensMatch && !binaryMatch && Boolean(unlockedSensMatch),
      "QUERY_MATCHES strictly skips locked Sensitive Notes & raw envelopes & binaries, allows explicitly unlocked Sensitive Note"
    );

    // Conservative autofill invariant: unlabeled notes stay excluded until labeled/converted,
    // while multi-line labeled notes match cleanly!
    ok(
      !unlabeledPlainMatch &&
        Boolean(multilineLabeledMatch) &&
        multilineLabeledMatch.matchType === "domain" &&
        multilineLabeledMatch.username === "ml_ddastoor" &&
        multilineLabeledMatch.hasPassword === true,
      "extensionBridge excludes unlabeled plain notes (default includeUnlabeled=false) while matching multi-line labeled notes"
    );

    // 3B. Zero-Secret Metadata Invariant on ENTIRE serialized QUERY_MATCHES_RESULT
    const serializedQueryResult = JSON.stringify(qPayload);
    ok(
      !serializedQueryResult.includes(HDFC_PASS) &&
        !serializedQueryResult.includes(UNLOCKED_SENS_PASS) &&
        !serializedQueryResult.includes(LOCKED_SENS_PASS) &&
        !serializedQueryResult.includes("Pajuhf187") &&
        !serializedQueryResult.includes("MlPass!99") &&
        !serializedQueryResult.includes(TOTP_SEED) &&
        !serializedQueryResult.includes("otpauth://") &&
        !serializedQueryResult.includes("secret-mask") &&
        !serializedQueryResult.includes("<div") &&
        !serializedQueryResult.includes("HDFC0000240") &&
        !serializedQueryResult.includes("BlueFlamingo"),
      "ZERO-SECRET METADATA INVARIANT: QUERY_MATCHES_RESULT contains zero passwords, zero TOTP seeds, and zero note HTML"
    );

    // Phase 2: FETCH_CREDENTIAL with live 6-digit TOTP verification
    mockWin.clearPosted();
    const fetch1Promise = waitForPosted(
      mockWin,
      (m) => m.payload?.type === BRIDGE_TYPES.FETCH_CREDENTIAL_RESULT && m.payload?.requestId === "f-hdfc-1"
    );
    mockWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.FETCH_CREDENTIAL,
      requestId: "f-hdfc-1",
      nonce: sessionNonce,
      matchId: primaryHdfcMatch.matchId,
      hostname: "netbanking.hdfcbank.co.in",
    });
    const fResMsg = await fetch1Promise;
    const fPayload = fResMsg?.payload;
    const totpValid =
      typeof fPayload?.totpCode === "string" &&
      /^\d{6}$/.test(fPayload.totpCode) &&
      (await verifyTotp(TOTP_SEED, fPayload.totpCode, { window: 1 }));
    ok(
      fResMsg?.targetOrigin === TRUSTED_ORIGIN &&
        fPayload?.type === BRIDGE_TYPES.FETCH_CREDENTIAL_RESULT &&
        fPayload?.requestId === "f-hdfc-1" &&
        fPayload?.ok === true &&
        fPayload?.username === "hdfc_cust_01" &&
        fPayload?.password === HDFC_PASS &&
        totpValid === true,
      "FETCH_CREDENTIAL returns exact username, password, and RFC 6238 verified live 6-digit TOTP"
    );

    // Converted + 2x rotated note autofill interop: exact 1 match returning ONLY newest active password
    mockWin.clearPosted();
    mockWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.QUERY_MATCHES,
      requestId: "q-rot-1",
      nonce: sessionNonce,
      hostname: "login.rotatedbank.example.org",
    });
    await flushMicrotasks();
    const rotQueryPayload = mockWin.lastPosted()?.payload;
    const rotMatches = rotQueryPayload?.matches || [];
    const rotQuerySerialized = JSON.stringify(rotQueryPayload);
    let rotFetchPayload = null;
    if (rotMatches.length === 1) {
      mockWin.clearPosted();
      const rotFetchP = waitForPosted(
        mockWin,
        (m) => m.payload?.type === BRIDGE_TYPES.FETCH_CREDENTIAL_RESULT && m.payload?.requestId === "f-rot-1"
      );
      mockWin.dispatch({
        channel: BRIDGE_CHANNEL,
        type: BRIDGE_TYPES.FETCH_CREDENTIAL,
        requestId: "f-rot-1",
        nonce: sessionNonce,
        matchId: rotMatches[0].matchId,
        hostname: "login.rotatedbank.example.org",
      });
      rotFetchPayload = (await rotFetchP)?.payload;
    }
    ok(
      rotMatches.length === 1 &&
        rotMatches[0].noteId === "note-rotated-twice" &&
        rotMatches[0].username === "rot_user" &&
        !rotQuerySerialized.includes("OldInit#1!") &&
        !rotQuerySerialized.includes("MidRot#99!") &&
        !rotQuerySerialized.includes("FinalRot#100!") &&
        rotFetchPayload?.ok === true &&
        rotFetchPayload?.password === "FinalRot#100!",
      "extensionBridge on converted + 2x rotated note yields exact 1 match & autofills ONLY newest active FinalRot#100!"
    );

    // Sibling subdomain on same registrable domain (cards.hdfcbank.co.in) succeeds
    mockWin.clearPosted();
    const fetchSubPromise = waitForPosted(
      mockWin,
      (m) => m.payload?.type === BRIDGE_TYPES.FETCH_CREDENTIAL_RESULT && m.payload?.requestId === "f-hdfc-sub"
    );
    mockWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.FETCH_CREDENTIAL,
      requestId: "f-hdfc-sub",
      nonce: sessionNonce,
      matchId: primaryHdfcMatch.matchId,
      hostname: "cards.hdfcbank.co.in",
    });
    const fetchSubMsg = await fetchSubPromise;
    ok(
      fetchSubMsg?.payload?.ok === true &&
        fetchSubMsg?.payload?.password === HDFC_PASS,
      "FETCH_CREDENTIAL succeeds for sibling subdomain on identical registrable domain (cards.hdfcbank.co.in)"
    );

    // 3C. Adversarial Rejection Matrix
    // (1) Cross-origin & opaque "null" origin & wrong event.source
    mockWin.clearPosted();
    mockWin.dispatch(
      { channel: BRIDGE_CHANNEL, type: BRIDGE_TYPES.HELLO, requestId: "evil-1" },
      { origin: "https://evil.com" }
    );
    mockWin.dispatch(
      { channel: BRIDGE_CHANNEL, type: BRIDGE_TYPES.QUERY_MATCHES, requestId: "evil-2", nonce: sessionNonce, hostname: "hdfcbank.co.in" },
      { origin: "https://evil.com" }
    );
    mockWin.dispatch(
      { channel: BRIDGE_CHANNEL, type: BRIDGE_TYPES.FETCH_CREDENTIAL, requestId: "evil-3", nonce: sessionNonce, matchId: primaryHdfcMatch.matchId, hostname: "hdfcbank.co.in" },
      { origin: "https://evil.com" }
    );
    mockWin.dispatch(
      { channel: BRIDGE_CHANNEL, type: BRIDGE_TYPES.HELLO, requestId: "null-1" },
      { origin: "null" }
    );
    mockWin.dispatch(
      { channel: BRIDGE_CHANNEL, type: BRIDGE_TYPES.QUERY_MATCHES, requestId: "null-2", nonce: sessionNonce, hostname: "hdfcbank.co.in" },
      { origin: "null" }
    );
    mockWin.dispatch(
      { channel: BRIDGE_CHANNEL, type: BRIDGE_TYPES.QUERY_MATCHES, requestId: "src-1", nonce: sessionNonce, hostname: "hdfcbank.co.in" },
      { origin: TRUSTED_ORIGIN, source: {} }
    );
    mockWin.dispatch(
      { channel: "wrong-channel", type: BRIDGE_TYPES.HELLO, requestId: "ch-1" },
      { origin: TRUSTED_ORIGIN }
    );
    await flushMicrotasks();
    ok(
      mockWin.posted.length === 0,
      "strictly ignores cross-origin (https://evil.com), opaque 'null' origin, foreign event.source, and wrong channel"
    );

    // (1b) Native Origin API opaque-origin check branch (if globalThis.Origin is present)
    globalThis.Origin = {
      from(input) {
        const val = typeof input === "string" ? input : input?.origin;
        const opaque = !val || val === "null";
        return {
          opaque,
          isSameOrigin(other) {
            return !opaque && !other.opaque && val === other._val;
          },
          _val: val,
        };
      },
    };
    mockWin.clearPosted();
    mockWin.dispatch(
      { channel: BRIDGE_CHANNEL, type: BRIDGE_TYPES.HELLO, requestId: "origin-api-null" },
      { origin: "null" }
    );
    mockWin.dispatch(
      { channel: BRIDGE_CHANNEL, type: BRIDGE_TYPES.HELLO, requestId: "origin-api-evil" },
      { origin: "https://evil.com" }
    );
    ok(
      mockWin.posted.length === 0,
      "native globalThis.Origin.from branch rejects opaque and cross-origin senders"
    );
    // Restore globalThis.Origin immediately
    if (origGlobalOrigin) Object.defineProperty(globalThis, "Origin", origGlobalOrigin);
    else delete globalThis.Origin;

    // (2) Forged / missing / 1-char-mutated nonce rejections
    const flippedNonce =
      (sessionNonce[0] === "a" ? "b" : "a") + sessionNonce.slice(1);
    for (const [label, badNonce] of [
      ["missing nonce", undefined],
      ["empty nonce", ""],
      ["short forged nonce", "deadbeef"],
      ["1-char mutated nonce", flippedNonce],
    ]) {
      mockWin.clearPosted();
      mockWin.dispatch({
        channel: BRIDGE_CHANNEL,
        type: BRIDGE_TYPES.QUERY_MATCHES,
        requestId: `bad-q-${label}`,
        nonce: badNonce,
        hostname: "hdfcbank.co.in",
      });
      await flushMicrotasks();
      const qBad = mockWin.lastPosted()?.payload;
      mockWin.clearPosted();
      mockWin.dispatch({
        channel: BRIDGE_CHANNEL,
        type: BRIDGE_TYPES.FETCH_CREDENTIAL,
        requestId: `bad-f-${label}`,
        nonce: badNonce,
        matchId: primaryHdfcMatch.matchId,
        hostname: "hdfcbank.co.in",
      });
      await flushMicrotasks();
      const fBad = mockWin.lastPosted()?.payload;
      ok(
        qBad?.ok === false &&
          qBad?.error === "invalid_nonce" &&
          Array.isArray(qBad?.matches) &&
          qBad.matches.length === 0 &&
          fBad?.ok === false &&
          fBad?.error === "invalid_nonce" &&
          !fBad?.password,
        `rejects QUERY_MATCHES & FETCH_CREDENTIAL with ${label}`
      );
    }

    // (3) Mismatched domain & lookalike phishing domain on FETCH_CREDENTIAL
    for (const badHost of [
      "evil.com",
      "hdfcbank-login.co.in",
      "hdfcbank.co.in.evil.com",
      "xn--hdfcbank-12a.co.in",
      "javascript:alert(1)",
      "co.in",
      "",
    ]) {
      mockWin.clearPosted();
      mockWin.dispatch({
        channel: BRIDGE_CHANNEL,
        type: BRIDGE_TYPES.FETCH_CREDENTIAL,
        requestId: `phish-${badHost}`,
        nonce: sessionNonce,
        matchId: primaryHdfcMatch.matchId,
        hostname: badHost,
      });
      await flushMicrotasks();
      const res = mockWin.lastPosted()?.payload;
      ok(
        res?.ok === false &&
          res?.error === "domain_mismatch" &&
          !res?.password &&
          !res?.username,
        `FETCH_CREDENTIAL rejects mismatched/phishing domain ${JSON.stringify(badHost)}`
      );
    }

    // (4) Title-match confirmation gate (allowTitleMatch)
    mockWin.clearPosted();
    mockWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.QUERY_MATCHES,
      requestId: "q-icici",
      nonce: sessionNonce,
      hostname: "infinity.icicibank.co.in",
    });
    await flushMicrotasks();
    const iciciMatches = mockWin.lastPosted()?.payload?.matches || [];
    const iciciTitleMatch = iciciMatches.find((m) => m.noteId === "note-icici-title");
    const iciciConflictMatch = iciciMatches.find(
      (m) => m.noteId === "note-icici-conflicting-domain"
    );
    ok(
      Boolean(iciciTitleMatch) &&
        iciciTitleMatch.matchType === "title" &&
        !iciciConflictMatch &&
        !JSON.stringify(iciciMatches).includes(ICICI_TITLE_PASS),
      "title-brand match returned as matchType='title', skips conflicting explicit Website note, leaks zero passwords"
    );

    // Reject FETCH_CREDENTIAL for title match when allowTitleMatch omitted, false, or non-boolean truthy
    for (const [desc, extra] of [
      ["omitted", {}],
      ["false", { allowTitleMatch: false }],
      ["string 'true' spoof", { allowTitleMatch: "true" }],
    ]) {
      mockWin.clearPosted();
      mockWin.dispatch({
        channel: BRIDGE_CHANNEL,
        type: BRIDGE_TYPES.FETCH_CREDENTIAL,
        requestId: `t-deny-${desc}`,
        nonce: sessionNonce,
        matchId: iciciTitleMatch.matchId,
        hostname: "infinity.icicibank.co.in",
        ...extra,
      });
      await flushMicrotasks();
      const res = mockWin.lastPosted()?.payload;
      ok(
        res?.ok === false && res?.error === "title_match_not_confirmed" && !res?.password,
        `FETCH_CREDENTIAL rejects title match when allowTitleMatch is ${desc}`
      );
    }

    // Reject title match even with allowTitleMatch: true if domain doesn't actually match title
    mockWin.clearPosted();
    mockWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.FETCH_CREDENTIAL,
      requestId: "t-phish",
      nonce: sessionNonce,
      matchId: iciciTitleMatch.matchId,
      hostname: "icicibank-phish.co.in",
      allowTitleMatch: true,
    });
    await flushMicrotasks();
    ok(
      mockWin.lastPosted()?.payload?.ok === false &&
        mockWin.lastPosted()?.payload?.error === "domain_mismatch" &&
        !mockWin.lastPosted()?.payload?.password,
      "FETCH_CREDENTIAL rejects title match with allowTitleMatch=true on lookalike domain"
    );

    // Succeed ONLY when allowTitleMatch === true AND title matches hostname
    mockWin.clearPosted();
    mockWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.FETCH_CREDENTIAL,
      requestId: "t-ok",
      nonce: sessionNonce,
      matchId: iciciTitleMatch.matchId,
      hostname: "infinity.icicibank.co.in",
      allowTitleMatch: true,
    });
    await flushMicrotasks();
    const titleOkRes = mockWin.lastPosted()?.payload;
    ok(
      titleOkRes?.ok === true &&
        titleOkRes?.username === "icici_title_user" &&
        titleOkRes?.password === ICICI_TITLE_PASS,
      "FETCH_CREDENTIAL succeeds for title match ONLY when allowTitleMatch===true AND brand matches"
    );

    // (5) Bridge disabled gate (isBridgeDisabled() === true)
    bridgeDisabled = true;
    mockWin.clearPosted();
    mockWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.QUERY_MATCHES,
      requestId: "q-dis",
      nonce: sessionNonce,
      hostname: "hdfcbank.co.in",
    });
    await flushMicrotasks();
    const qDis = mockWin.lastPosted()?.payload;

    mockWin.clearPosted();
    mockWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.FETCH_CREDENTIAL,
      requestId: "f-dis",
      nonce: sessionNonce,
      matchId: primaryHdfcMatch.matchId,
      hostname: "hdfcbank.co.in",
    });
    await flushMicrotasks();
    const fDis = mockWin.lastPosted()?.payload;
    ok(
      qDis?.ok === false &&
        qDis?.bridgeDisabled === true &&
        qDis?.error === "bridge_disabled" &&
        qDis?.matches?.length === 0 &&
        fDis?.ok === false &&
        fDis?.error === "bridge_disabled" &&
        !fDis?.password,
      "rejects ALL QUERY_MATCHES & FETCH_CREDENTIAL calls when isBridgeDisabled() is true"
    );
    bridgeDisabled = false;

    // (6) Locked state gate (isUnlocked() === false)
    unlocked = false;
    mockWin.clearPosted();
    mockWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.QUERY_MATCHES,
      requestId: "q-lock",
      nonce: sessionNonce,
      hostname: "hdfcbank.co.in",
    });
    await flushMicrotasks();
    const qLock = mockWin.lastPosted()?.payload;

    mockWin.clearPosted();
    mockWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.FETCH_CREDENTIAL,
      requestId: "f-lock",
      nonce: sessionNonce,
      matchId: primaryHdfcMatch.matchId,
      hostname: "hdfcbank.co.in",
    });
    await flushMicrotasks();
    const fLock = mockWin.lastPosted()?.payload;
    ok(
      qLock?.ok === false &&
        qLock?.unlocked === false &&
        Array.isArray(qLock?.matches) &&
        qLock.matches.length === 0 &&
        fLock?.ok === false &&
        fLock?.error === "vault_locked" &&
        !fLock?.password,
      "when locked, QUERY_MATCHES returns { unlocked: false, matches: [] } and FETCH_CREDENTIAL fails cleanly"
    );

    // (7) Mid-dropdown Lock Race (notifyVaultLocked())
    unlocked = true;
    mockWin.clearPosted();
    mockWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.QUERY_MATCHES,
      requestId: "q-pre-lock",
      nonce: sessionNonce,
      hostname: "netbanking.hdfcbank.co.in",
    });
    await flushMicrotasks();
    const preLockMatchId = mockWin.lastPosted()?.payload?.matches?.find(
      (m) => m.noteId === "note-hdfc-domain"
    )?.matchId;
    ok(Boolean(preLockMatchId), "pre-lock QUERY_MATCHES issues valid ephemeral matchId");

    // Trigger lock broadcast!
    mockWin.clearPosted();
    notifyVaultLocked();
    const lockBroadcast = mockWin.lastPosted();
    ok(
      lockBroadcast?.targetOrigin === TRUSTED_ORIGIN &&
        lockBroadcast?.payload?.channel === BRIDGE_CHANNEL &&
        lockBroadcast?.payload?.type === BRIDGE_TYPES.VAULT_LOCKED &&
        lockBroadcast?.payload?.nonce === sessionNonce,
      "notifyVaultLocked() broadcasts VAULT_LOCKED with retiring nonce to exact trusted origin"
    );

    // Immediate FETCH_CREDENTIAL with old matchId + old nonce MUST FAIL
    mockWin.clearPosted();
    mockWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.FETCH_CREDENTIAL,
      requestId: "f-stale-old-nonce",
      nonce: sessionNonce,
      matchId: preLockMatchId,
      hostname: "netbanking.hdfcbank.co.in",
    });
    await flushMicrotasks();
    const staleOldNonceRes = mockWin.lastPosted()?.payload;
    ok(
      staleOldNonceRes?.ok === false &&
        staleOldNonceRes?.error === "invalid_nonce" &&
        !staleOldNonceRes?.password,
      "mid-dropdown lock race: immediate FETCH_CREDENTIAL with old nonce & old matchId fails (invalid_nonce)"
    );

    // Re-handshake gets a rotated fresh nonce; old matchId STILL fails because matchTokenMap was wiped!
    mockWin.clearPosted();
    mockWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.HELLO,
      requestId: "hello-after-lock",
    });
    const newNonce = mockWin.lastPosted()?.payload?.nonce;
    ok(
      typeof newNonce === "string" && newNonce.length === 32 && newNonce !== sessionNonce,
      "notifyVaultLocked() rotated sessionNonce to a distinct 128-bit value"
    );

    mockWin.clearPosted();
    mockWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.FETCH_CREDENTIAL,
      requestId: "f-stale-new-nonce",
      nonce: newNonce,
      matchId: preLockMatchId,
      hostname: "netbanking.hdfcbank.co.in",
    });
    await flushMicrotasks();
    const staleNewNonceRes = mockWin.lastPosted()?.payload;
    ok(
      staleNewNonceRes?.ok === false &&
        staleNewNonceRes?.error === "invalid_match" &&
        !staleNewNonceRes?.password,
      "mid-dropdown lock race: old matchId rejected even with fresh nonce because matchTokenMap was wiped"
    );

    // (8) Async in-flight lock race during getVaultNotes() and computeLiveTotp()
    let resolveDelayedNotes;
    let resolveDelayedTotp;
    const raceWin = createMockWindow(TRUSTED_ORIGIN);
    let raceUnlocked = true;
    initExtensionBridge({
      window: raceWin,
      isUnlocked: () => raceUnlocked,
      isBridgeDisabled: () => false,
      getVaultNotes: () =>
        new Promise((resolve) => {
          resolveDelayedNotes = resolve;
        }),
      computeLiveTotp: () =>
        new Promise((resolve) => {
          resolveDelayedTotp = resolve;
        }),
    });
    raceWin.dispatch({ channel: BRIDGE_CHANNEL, type: BRIDGE_TYPES.HELLO, requestId: "race-h" });
    const raceNonce = raceWin.lastPosted()?.payload?.nonce;

    // Start async QUERY_MATCHES, then lock vault BEFORE notes resolve
    raceWin.clearPosted();
    raceWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.QUERY_MATCHES,
      requestId: "race-q",
      nonce: raceNonce,
      hostname: "hdfcbank.co.in",
    });
    raceUnlocked = false;
    notifyVaultLocked();
    resolveDelayedNotes(sampleNotes);
    await flushMicrotasks(10);
    const raceQRes = raceWin.posted.find(
      (m) => m.payload?.type === BRIDGE_TYPES.QUERY_MATCHES_RESULT
    )?.payload;
    ok(
      raceQRes?.ok === false &&
        raceQRes?.unlocked === false &&
        raceQRes?.error === "vault_locked" &&
        raceQRes?.matches?.length === 0,
      "async race: locking vault mid-getVaultNotes() aborts with vault_locked and zero matches"
    );

    // Re-unlock, get matchId, start FETCH_CREDENTIAL, then lock mid-computeLiveTotp()
    raceUnlocked = true;
    raceWin.clearPosted();
    raceWin.dispatch({ channel: BRIDGE_CHANNEL, type: BRIDGE_TYPES.HELLO, requestId: "race-h2" });
    const raceNonce2 = raceWin.lastPosted()?.payload?.nonce;
    raceWin.clearPosted();
    raceWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.QUERY_MATCHES,
      requestId: "race-q2",
      nonce: raceNonce2,
      hostname: "netbanking.hdfcbank.co.in",
    });
    resolveDelayedNotes(sampleNotes);
    await flushMicrotasks(10);
    const raceMatchId = raceWin.lastPosted()?.payload?.matches?.find(
      (m) => m.noteId === "note-hdfc-domain"
    )?.matchId;

    raceWin.clearPosted();
    raceWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.FETCH_CREDENTIAL,
      requestId: "race-f",
      nonce: raceNonce2,
      matchId: raceMatchId,
      hostname: "netbanking.hdfcbank.co.in",
    });
    raceUnlocked = false;
    notifyVaultLocked();
    resolveDelayedTotp("123456");
    await flushMicrotasks(10);
    const raceFRes = raceWin.posted.find(
      (m) => m.payload?.type === BRIDGE_TYPES.FETCH_CREDENTIAL_RESULT
    )?.payload;
    ok(
      raceFRes?.ok === false &&
        raceFRes?.error === "vault_locked" &&
        !raceFRes?.password &&
        !raceFRes?.totpCode,
      "async race: locking vault mid-computeLiveTotp() aborts with vault_locked and leaks ZERO secrets"
    );

    // (9) Match token TTL expiry (>10 minutes) & teardown cleanup
    const ttlWin = createMockWindow(TRUSTED_ORIGIN);
    let fakeNow = 1_700_000_000_000;
    Date.now = () => fakeNow;
    initExtensionBridge({
      window: ttlWin,
      isUnlocked: () => true,
      isBridgeDisabled: () => false,
      getVaultNotes: () => sampleNotes,
    });
    ttlWin.dispatch({ channel: BRIDGE_CHANNEL, type: BRIDGE_TYPES.HELLO, requestId: "ttl-h" });
    const ttlNonce = ttlWin.lastPosted()?.payload?.nonce;
    ttlWin.clearPosted();
    ttlWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.QUERY_MATCHES,
      requestId: "ttl-q",
      nonce: ttlNonce,
      hostname: "netbanking.hdfcbank.co.in",
    });
    await flushMicrotasks();
    const ttlMatchId = ttlWin.lastPosted()?.payload?.matches?.find(
      (m) => m.noteId === "note-hdfc-domain"
    )?.matchId;

    // Advance time by 10 minutes + 1 ms
    fakeNow += 10 * 60 * 1000 + 1;
    ttlWin.clearPosted();
    ttlWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.FETCH_CREDENTIAL,
      requestId: "ttl-f",
      nonce: ttlNonce,
      matchId: ttlMatchId,
      hostname: "netbanking.hdfcbank.co.in",
    });
    await flushMicrotasks();
    ok(
      ttlWin.lastPosted()?.payload?.ok === false &&
        ttlWin.lastPosted()?.payload?.error === "expired_match" &&
        !ttlWin.lastPosted()?.payload?.password,
      "ephemeral matchId expires after 10-minute TTL with error='expired_match'"
    );

    // (10) Additional bridge edge cases: domain-before-title sort, multi-login note isolation,
    // invalid hostname handling, custom computeLiveTotp fault handling, and safe post-teardown lock
    const edgeWin = createMockWindow(TRUSTED_ORIGIN);
    let totpMode = "spaced8";
    const edgeNotes = [
      {
        id: "note-title-first-alpha",
        name: "HDFC Bank",
        html: "<div>Username: title_only_u</div><div>Password: TitleOnlyPass!1</div>",
      },
      {
        id: "note-multi-hdfc",
        name: "Zebra Multi HDFC",
        html: [
          "<h3>Personal</h3>",
          "<div>Website: https://netbanking.hdfcbank.co.in</div>",
          "<div>Username: pers_u</div>",
          "<div>Password: PersPass!1</div>",
          "<div>TOTP: JBSWY3DPEHPK3PXP</div>",
          "<hr>",
          "<h3>Corporate</h3>",
          "<div>Website: https://corp.hdfcbank.co.in</div>",
          "<div>Username: corp_u</div>",
          "<div>Password: CorpPass!2</div>",
          "<div>TOTP: MFRGGZDFMZTWQ2LK</div>",
        ].join("\n"),
      },
    ];
    initExtensionBridge({
      window: edgeWin,
      isUnlocked: () => true,
      isBridgeDisabled: () => false,
      getVaultNotes: () => edgeNotes,
      computeLiveTotp: async () => {
        if (totpMode === "spaced8") return "1234 5678";
        if (totpMode === "throw") throw new Error("crypto error");
        return "not-digits";
      },
    });
    edgeWin.dispatch({ channel: BRIDGE_CHANNEL, type: BRIDGE_TYPES.HELLO, requestId: "edge-h" });
    const edgeNonce = edgeWin.lastPosted()?.payload?.nonce;

    // Invalid hostname returns ok: true, empty matches
    edgeWin.clearPosted();
    edgeWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.QUERY_MATCHES,
      requestId: "edge-bad-host",
      nonce: edgeNonce,
      hostname: "javascript:alert(1)",
    });
    await flushMicrotasks();
    ok(
      edgeWin.lastPosted()?.payload?.ok === true &&
        edgeWin.lastPosted()?.payload?.unlocked === true &&
        edgeWin.lastPosted()?.payload?.matches?.length === 0,
      "QUERY_MATCHES with unsafe/invalid hostname returns { ok: true, unlocked: true, matches: [] }"
    );

    // Domain matches sort strictly BEFORE title matches regardless of alphabetical note title
    edgeWin.clearPosted();
    edgeWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.QUERY_MATCHES,
      requestId: "edge-sort",
      nonce: edgeNonce,
      hostname: "netbanking.hdfcbank.co.in",
    });
    await flushMicrotasks();
    const sortedMatches = edgeWin.lastPosted()?.payload?.matches || [];
    ok(
      sortedMatches.length === 3 &&
        sortedMatches[0].matchType === "domain" &&
        sortedMatches[1].matchType === "domain" &&
        sortedMatches[2].matchType === "title",
      "QUERY_MATCHES sorts domain matches strictly before title matches & splits multi-login entries"
    );

    // Multi-login bridge isolation + computeLiveTotp formatting & fault resilience
    const persM = sortedMatches.find((m) => m.username === "pers_u");
    const corpM = sortedMatches.find((m) => m.username === "corp_u");

    edgeWin.clearPosted();
    const pEdge1 = waitForPosted(edgeWin, (m) => m.payload?.requestId === "edge-f1");
    edgeWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.FETCH_CREDENTIAL,
      requestId: "edge-f1",
      nonce: edgeNonce,
      matchId: persM.matchId,
      hostname: "netbanking.hdfcbank.co.in",
    });
    const edgeF1 = (await pEdge1).payload;

    totpMode = "throw";
    edgeWin.clearPosted();
    const pEdge2 = waitForPosted(edgeWin, (m) => m.payload?.requestId === "edge-f2");
    edgeWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.FETCH_CREDENTIAL,
      requestId: "edge-f2",
      nonce: edgeNonce,
      matchId: corpM.matchId,
      hostname: "corp.hdfcbank.co.in",
    });
    const edgeF2 = (await pEdge2).payload;

    totpMode = "garbage";
    edgeWin.clearPosted();
    const pEdge3 = waitForPosted(edgeWin, (m) => m.payload?.requestId === "edge-f3");
    edgeWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.FETCH_CREDENTIAL,
      requestId: "edge-f3",
      nonce: edgeNonce,
      matchId: corpM.matchId,
      hostname: "corp.hdfcbank.co.in",
    });
    const edgeF3 = (await pEdge3).payload;

    ok(
      edgeF1?.ok === true &&
        edgeF1?.username === "pers_u" &&
        edgeF1?.password === "PersPass!1" &&
        edgeF1?.totpCode === "12345678" &&
        edgeF2?.ok === true &&
        edgeF2?.username === "corp_u" &&
        edgeF2?.password === "CorpPass!2" &&
        edgeF2?.totpCode === "" &&
        edgeF3?.ok === true &&
        edgeF3?.totpCode === "",
      "multi-login bridge returns isolated credentials; computeLiveTotp normalizes 8-digit codes & degrades safely on throw/invalid output"
    );

    // 3F. RBI .bank.in / .fin.in public-suffix isolation across multiple Indian banks
    teardownExtensionBridge();
    const bankWin = createMockWindow("https://ddastoor.github.io");
    Object.defineProperty(globalThis, "window", { value: bankWin, configurable: true, writable: true });
    const bankNotes = [
      {
        id: "b-axis",
        name: "Axis Bank",
        html: "<div>Website: https://omni.axis.bank.in/login</div><div>Username: 878788732</div><div>Password: AxisSecret!1</div>",
      },
      {
        id: "b-hdfc",
        name: "HDFC Bank",
        html: "<div>Website: https://now.hdfc.bank.in/auth</div><div>Username: 22999919</div><div>Password: HdfcSecret!2</div>",
      },
      {
        id: "b-sbi",
        name: "SBI - State Bank Of India",
        html: "<div>Website: https://retail.sbi.bank.in/retail/login.htm</div><div>Username: ddastoor</div><div>Password: SbiSecret!3</div>",
      },
      {
        id: "b-nbfc",
        name: "Bajaj Finance",
        html: "<div>Website: https://portal.bajaj.fin.in</div><div>Username: bajaj_u</div><div>Password: BajajSecret!4</div>",
      },
    ];
    initExtensionBridge({
      isUnlocked: () => true,
      getVaultNotes: async () => bankNotes,
      isBridgeDisabled: () => false,
    });
    const bankHelloP = waitForPosted(bankWin, (m) => m.payload?.requestId === "bank-h");
    bankWin.dispatch({ channel: BRIDGE_CHANNEL, type: BRIDGE_TYPES.HELLO, requestId: "bank-h" });
    const bankNonce = (await bankHelloP).payload.nonce;

    bankWin.clearPosted();
    const hdfcQueryP = waitForPosted(bankWin, (m) => m.payload?.requestId === "bank-q-hdfc");
    bankWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.QUERY_MATCHES,
      requestId: "bank-q-hdfc",
      nonce: bankNonce,
      hostname: "now.hdfc.bank.in",
    });
    const bankInHdfcMatches = (await hdfcQueryP).payload.matches || [];
    ok(
      bankInHdfcMatches.length === 1 &&
        bankInHdfcMatches[0].noteId === "b-hdfc" &&
        bankInHdfcMatches[0].noteTitle === "HDFC Bank" &&
        bankInHdfcMatches[0].domain === "hdfc.bank.in" &&
        bankInHdfcMatches[0].matchType === "domain",
      `QUERY_MATCHES on now.hdfc.bank.in returns ONLY HDFC Bank (excludes Axis Bank & SBI; got ${bankInHdfcMatches.map((m) => m.noteTitle).join(", ")})`
    );

    bankWin.clearPosted();
    const hdfcSiblingFetchP = waitForPosted(bankWin, (m) => m.payload?.requestId === "bank-f-sib");
    bankWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.FETCH_CREDENTIAL,
      requestId: "bank-f-sib",
      nonce: bankNonce,
      matchId: bankInHdfcMatches[0].matchId,
      hostname: "netbanking.hdfc.bank.in",
    });
    const hdfcSiblingFetch = (await hdfcSiblingFetchP).payload;

    bankWin.clearPosted();
    const crossBankFetchP = waitForPosted(bankWin, (m) => m.payload?.requestId === "bank-f-cross");
    bankWin.dispatch({
      channel: BRIDGE_CHANNEL,
      type: BRIDGE_TYPES.FETCH_CREDENTIAL,
      requestId: "bank-f-cross",
      nonce: bankNonce,
      matchId: bankInHdfcMatches[0].matchId,
      hostname: "omni.axis.bank.in",
    });
    const crossBankFetch = (await crossBankFetchP).payload;

    ok(
      hdfcSiblingFetch?.ok === true &&
        hdfcSiblingFetch?.password === "HdfcSecret!2" &&
        crossBankFetch?.ok === false &&
        crossBankFetch?.error === "domain_mismatch",
      "FETCH_CREDENTIAL allows sibling netbanking.hdfc.bank.in and rejects cross-bank omni.axis.bank.in with domain_mismatch"
    );

    // Teardown detaches listener, resets detection, and notifyVaultLocked() after teardown is a safe no-op
    teardownExtensionBridge();
    ttlWin.clearPosted();
    edgeWin.clearPosted();
    ttlWin.dispatch({ channel: BRIDGE_CHANNEL, type: BRIDGE_TYPES.HELLO, requestId: "after-td" });
    edgeWin.dispatch({ channel: BRIDGE_CHANNEL, type: BRIDGE_TYPES.HELLO, requestId: "after-td2" });
    let lockAfterTeardownOk = true;
    try {
      notifyVaultLocked();
    } catch {
      lockAfterTeardownOk = false;
    }
    ok(
      ttlWin.listeners.size === 0 &&
        edgeWin.listeners.size === 0 &&
        ttlWin.posted.length === 0 &&
        edgeWin.posted.length === 0 &&
        isExtensionDetected() === false &&
        lockAfterTeardownOk === true,
      "teardownExtensionBridge removes listeners, resets extensionDetected, and notifyVaultLocked() is a safe no-op"
    );
  } finally {
    teardownExtensionBridge();
    Date.now = origDateNow;
    if (origGlobalWindow) Object.defineProperty(globalThis, "window", origGlobalWindow);
    else delete globalThis.window;
    if (origGlobalOrigin) Object.defineProperty(globalThis, "Origin", origGlobalOrigin);
    else delete globalThis.Origin;
  }
}

// ============================================================================
// SECTION 4 — Extension MV3 Security Audit & Pure-Node ZIP Byte-Parity
// ============================================================================
console.log("\n=== 4. Extension MV3 Security Audit & ZIP Byte-Parity ===");

function walkFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkFiles(full, out);
    else if (entry.isFile()) out.push(full);
  }
  return out;
}

function readPngHeader(filePath) {
  const buf = fs.readFileSync(filePath);
  const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const validSig = buf.length >= 24 && buf.subarray(0, 8).equals(PNG_SIG);
  const ihdrTag = buf.length >= 24 ? buf.subarray(12, 16).toString("ascii") : "";
  const width = buf.length >= 24 ? buf.readUInt32BE(16) : 0;
  const height = buf.length >= 24 ? buf.readUInt32BE(20) : 0;
  return { validSig, ihdrTag, width, height };
}

/**
 * Pure-Node ZIP parser: locates EOCD, parses Central Directory + Local File Headers,
 * decompresses every entry via zlib.inflateRawSync (or STORE), and verifies IEEE CRC-32.
 */
function parseAndVerifyZip(zipBuf) {
  if (!Buffer.isBuffer(zipBuf) || zipBuf.length < 22) {
    throw new Error("ZIP buffer too small");
  }

  // Locate EOCD signature (0x06054b50) searching backwards from end (max comment 65535)
  const minEocdOffset = Math.max(0, zipBuf.length - 22 - 65535);
  let eocdOffset = -1;
  for (let i = zipBuf.length - 22; i >= minEocdOffset; i--) {
    if (zipBuf.readUInt32LE(i) === 0x06054b50) {
      const commentLen = zipBuf.readUInt16LE(i + 20);
      if (i + 22 + commentLen === zipBuf.length) {
        eocdOffset = i;
        break;
      }
    }
  }
  if (eocdOffset === -1) {
    throw new Error("Missing or malformed ZIP End of Central Directory (0x06054b50)");
  }

  const diskNum = zipBuf.readUInt16LE(eocdOffset + 4);
  const cdStartDisk = zipBuf.readUInt16LE(eocdOffset + 6);
  const entriesOnDisk = zipBuf.readUInt16LE(eocdOffset + 8);
  const totalEntries = zipBuf.readUInt16LE(eocdOffset + 10);
  const cdSize = zipBuf.readUInt32LE(eocdOffset + 12);
  const cdOffset = zipBuf.readUInt32LE(eocdOffset + 16);

  if (diskNum !== 0 || cdStartDisk !== 0) {
    throw new Error("Multi-disk ZIP archives are not expected");
  }
  if (entriesOnDisk !== totalEntries) {
    throw new Error(`EOCD entry count mismatch (${entriesOnDisk} vs ${totalEntries})`);
  }
  if (cdOffset + cdSize !== eocdOffset) {
    throw new Error("Central directory offset/size does not align with EOCD");
  }

  const entries = [];
  let cursor = cdOffset;
  for (let idx = 0; idx < totalEntries; idx++) {
    if (cursor + 46 > eocdOffset || zipBuf.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error(`Invalid Central Directory signature at entry ${idx}`);
    }
    const cdMethod = zipBuf.readUInt16LE(cursor + 10);
    const cdCrc = zipBuf.readUInt32LE(cursor + 16);
    const cdCompSize = zipBuf.readUInt32LE(cursor + 20);
    const cdUncompSize = zipBuf.readUInt32LE(cursor + 24);
    const nameLen = zipBuf.readUInt16LE(cursor + 28);
    const extraLen = zipBuf.readUInt16LE(cursor + 30);
    const commentLen = zipBuf.readUInt16LE(cursor + 32);
    const localOffset = zipBuf.readUInt32LE(cursor + 42);

    const name = zipBuf.subarray(cursor + 46, cursor + 46 + nameLen).toString("utf8");
    cursor += 46 + nameLen + extraLen + commentLen;

    // Validate Local File Header (0x04034b50)
    if (localOffset + 30 > cdOffset || zipBuf.readUInt32LE(localOffset) !== 0x04034b50) {
      throw new Error(`Invalid Local File Header signature for ${name}`);
    }
    const lhMethod = zipBuf.readUInt16LE(localOffset + 8);
    const lhCrc = zipBuf.readUInt32LE(localOffset + 14);
    const lhCompSize = zipBuf.readUInt32LE(localOffset + 18);
    const lhUncompSize = zipBuf.readUInt32LE(localOffset + 22);
    const lhNameLen = zipBuf.readUInt16LE(localOffset + 26);
    const lhExtraLen = zipBuf.readUInt16LE(localOffset + 28);
    const lhName = zipBuf
      .subarray(localOffset + 30, localOffset + 30 + lhNameLen)
      .toString("utf8");

    if (
      lhName !== name ||
      lhMethod !== cdMethod ||
      lhCrc !== cdCrc ||
      lhCompSize !== cdCompSize ||
      lhUncompSize !== cdUncompSize
    ) {
      throw new Error(`Local/Central header metadata mismatch for ${name}`);
    }

    const dataStart = localOffset + 30 + lhNameLen + lhExtraLen;
    const dataEnd = dataStart + lhCompSize;
    if (dataEnd > cdOffset) {
      throw new Error(`Compressed data overflows central directory for ${name}`);
    }
    const compBuf = zipBuf.subarray(dataStart, dataEnd);

    let data;
    if (lhMethod === 0) {
      data = Buffer.from(compBuf);
    } else if (lhMethod === 8) {
      data = zlib.inflateRawSync(compBuf);
    } else {
      throw new Error(`Unsupported ZIP compression method ${lhMethod} for ${name}`);
    }

    if (data.length !== lhUncompSize) {
      throw new Error(`Decompressed length mismatch for ${name}: ${data.length} vs ${lhUncompSize}`);
    }
    const actualCrc = computeCrc32(data);
    if (actualCrc !== lhCrc) {
      throw new Error(`CRC-32 mismatch for ${name}: 0x${actualCrc.toString(16)} vs 0x${lhCrc.toString(16)}`);
    }

    entries.push({
      name,
      method: lhMethod,
      crc32: lhCrc,
      compressedSize: lhCompSize,
      uncompressedSize: lhUncompSize,
      data,
    });
  }

  if (cursor !== eocdOffset) {
    throw new Error("Central directory trailing garbage before EOCD");
  }

  return { totalEntries, entries };
}

{
  // 4A. Manifest V3 schema, permissions, frames, icons, and referenced assets
  const manifestPath = path.join(EXT_DIR, "manifest.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));

  ok(manifest.manifest_version === 3, "manifest.json: manifest_version === 3");
  ok(manifest.version === "2.1.0", `manifest.json: version === "2.1.0" (got ${manifest.version})`);
  ok(manifest.name === "eNotesMgr Companion", "manifest.json: name === 'eNotesMgr Companion'");

  const contentScripts = Array.isArray(manifest.content_scripts) ? manifest.content_scripts : [];
  ok(
    contentScripts.length >= 2 &&
      contentScripts.every((cs) => cs.all_frames === false),
    "manifest.json: ALL content_scripts strictly enforce all_frames: false"
  );

  const allPermStrings = [
    ...(manifest.permissions || []),
    ...(manifest.optional_permissions || []),
    ...(manifest.host_permissions || []),
    ...(manifest.optional_host_permissions || []),
    ...contentScripts.flatMap((cs) => cs.matches || []),
  ];
  ok(
    !allPermStrings.includes("<all_urls>"),
    "manifest.json: zero <all_urls> anywhere in permissions/host_permissions/content_scripts"
  );
  ok(
    !allPermStrings.includes("identity") &&
      !JSON.stringify(manifest).includes("chrome.identity"),
    "manifest.json: zero identity / chrome.identity permission (zero-OAuth invariant)"
  );

  // Verify every file referenced by manifest.json exists on disk
  const referencedFiles = new Set(
    [
      ...Object.values(manifest.icons || {}),
      ...Object.values(manifest.action?.default_icon || {}),
      manifest.action?.default_popup,
      manifest.side_panel?.default_path,
      manifest.background?.service_worker,
      ...contentScripts.flatMap((cs) => [...(cs.js || []), ...(cs.css || [])]),
    ].filter(Boolean)
  );
  for (const rel of referencedFiles) {
    ok(
      fs.existsSync(path.join(EXT_DIR, ...rel.split("/"))),
      `manifest referenced file exists: chrome-extension/${rel}`
    );
  }

  // Verify PNG IHDR exact dimensions (16x16, 48x48, 128x128)
  for (const size of [16, 48, 128]) {
    const iconRel = manifest.icons?.[String(size)];
    const info = readPngHeader(path.join(EXT_DIR, ...iconRel.split("/")));
    ok(
      info.validSig && info.ihdrTag === "IHDR" && info.width === size && info.height === size,
      `PNG icon ${iconRel} has valid PNG signature & exact ${size}x${size} IHDR dimensions`
    );
  }

  // 4B. Static security scan across ALL JS & HTML files in chrome-extension/
  const allExtFiles = walkFiles(EXT_DIR);
  const extJsFiles = allExtFiles.filter((f) => f.endsWith(".js"));
  const extHtmlFiles = allExtFiles.filter((f) => f.endsWith(".html"));

  ok(extJsFiles.length > 0 && extHtmlFiles.length >= 2, "discovered all extension JS and HTML files for audit");

  const evalViolations = [];
  const functionViolations = [];
  const identityViolations = [];
  const unsafeDomViolations = [];
  const secretStorageViolations = [];

  for (const file of extJsFiles) {
    const rel = path.relative(EXT_DIR, file);
    const src = fs.readFileSync(file, "utf8");
    // Strip comments to avoid false positives in documentation strings while checking executable code
    const codeNoComments = src
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/^\s*\/\/.*$/gm, "");

    if (/\beval\s*\(/.test(codeNoComments)) evalViolations.push(rel);
    if (/\bnew\s+Function\s*\(/.test(codeNoComments)) functionViolations.push(rel);
    if (/chrome\.identity\b/.test(codeNoComments)) identityViolations.push(rel);
    if (/\.(?:innerHTML|outerHTML)\s*=|insertAdjacentHTML\s*\(|document\.write\s*\(/.test(codeNoComments)) {
      unsafeDomViolations.push(rel);
    }

    // Inspect every chrome.storage.*.set(...) invocation: MUST NEVER persist credentials/passwords/totp
    const storageSetRe = /chrome\.storage\.[a-z]+\.set\s*\(([\s\S]{0,240}?)\)/g;
    let sm;
    while ((sm = storageSetRe.exec(codeNoComments)) !== null) {
      const argSlice = sm[1];
      if (/\b(?:password|passwd|secret|totp|credential|username|token|matchId)\b/i.test(argSlice)) {
        secretStorageViolations.push(`${rel}: ${argSlice.trim()}`);
      }
      // Every .set() must only reference VAULT_URL_STORAGE_KEY, MUTED_DOMAINS_STORAGE_KEY, or safe `updates`
      const allowedKeyExpr =
        /VAULT_URL_STORAGE_KEY|MUTED_DOMAINS_STORAGE_KEY|\bupdates\b/.test(argSlice);
      if (!allowedKeyExpr) {
        secretStorageViolations.push(`${rel}: unexpected storage.set(${argSlice.trim()})`);
      }
    }

    // Syntax check every JS file with `node --check`
    let syntaxOk = false;
    try {
      execFileSync(process.execPath, ["--check", file], { stdio: "pipe" });
      syntaxOk = true;
    } catch {
      syntaxOk = false;
    }
    ok(syntaxOk, `node --check syntax passes: chrome-extension/${rel}`);
  }

  ok(evalViolations.length === 0, `zero eval() across chrome-extension/ JS (${evalViolations.join(", ") || "clean"})`);
  ok(
    functionViolations.length === 0,
    `zero new Function() across chrome-extension/ JS (${functionViolations.join(", ") || "clean"})`
  );
  ok(
    identityViolations.length === 0,
    `zero chrome.identity usage across chrome-extension/ JS (${identityViolations.join(", ") || "clean"})`
  );
  ok(
    unsafeDomViolations.length === 0,
    `zero innerHTML/outerHTML/insertAdjacentHTML/document.write sinks (${unsafeDomViolations.join(", ") || "clean"})`
  );
  ok(
    secretStorageViolations.length === 0,
    `zero chrome.storage writes of passwords/credentials/secrets (${secretStorageViolations.join("; ") || "clean"})`
  );

  // HTML CSP check: zero inline <script> bodies, zero inline on*= handlers, all local script/css/img refs exist
  const inlineScriptViolations = [];
  const inlineHandlerViolations = [];
  const missingHtmlRefs = [];

  for (const file of extHtmlFiles) {
    const rel = path.relative(EXT_DIR, file);
    const html = fs.readFileSync(file, "utf8");
    const htmlDir = path.dirname(file);

    const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
    let m;
    while ((m = scriptRe.exec(html)) !== null) {
      const attrs = m[1] || "";
      const body = (m[2] || "").trim();
      const srcMatch = /\bsrc\s*=\s*["']([^"']+)["']/i.exec(attrs);
      if (!srcMatch || body.length > 0 || /^https?:\/\//i.test(srcMatch[1])) {
        inlineScriptViolations.push(rel);
      } else {
        const resolved = path.resolve(htmlDir, srcMatch[1]);
        if (!fs.existsSync(resolved)) missingHtmlRefs.push(`${rel} -> ${srcMatch[1]}`);
      }
    }

    if (/\s+on[a-z]{2,}\s*=/i.test(html)) {
      inlineHandlerViolations.push(rel);
    }

    const assetRe = /\b(?:href|src)\s*=\s*["']([^"']+)["']/gi;
    while ((m = assetRe.exec(html)) !== null) {
      const ref = m[1];
      if (/^(?:https?:|mailto:|#)/i.test(ref)) continue;
      const resolved = path.resolve(htmlDir, ref);
      if (!fs.existsSync(resolved)) missingHtmlRefs.push(`${rel} -> ${ref}`);
    }
  }

  ok(
    inlineScriptViolations.length === 0,
    `zero inline/remote <script> in chrome-extension/ HTML (${inlineScriptViolations.join(", ") || "clean"})`
  );
  ok(
    inlineHandlerViolations.length === 0,
    `zero inline on*= event handlers in chrome-extension/ HTML (${inlineHandlerViolations.join(", ") || "clean"})`
  );
  ok(
    missingHtmlRefs.length === 0,
    `all local script/CSS/icon references inside HTML files exist (${missingHtmlRefs.join(", ") || "clean"})`
  );

  // Closed Shadow DOM + top-frame + sender/origin security guards across extension runtime
  const inlineSuggestSrc = fs.readFileSync(
    path.join(EXT_DIR, "content", "inline-suggest.js"),
    "utf8"
  );
  const vaultBridgeSrc = fs.readFileSync(
    path.join(EXT_DIR, "content", "vault-bridge.js"),
    "utf8"
  );
  const serviceWorkerSrc = fs.readFileSync(
    path.join(EXT_DIR, "background", "service-worker.js"),
    "utf8"
  );
  ok(
    /attachShadow\s*\(\s*\{\s*mode\s*:\s*["']closed["']\s*\}\s*\)/.test(inlineSuggestSrc) &&
      !/attachShadow\s*\(\s*\{\s*mode\s*:\s*["']open["']\s*\}\s*\)/.test(inlineSuggestSrc),
    "content/inline-suggest.js enforces strictly closed Shadow DOM (mode: 'closed')"
  );
  ok(
    /window\.top\s*!==\s*window/.test(inlineSuggestSrc) &&
      /window\.top\s*!==\s*window/.test(vaultBridgeSrc),
    "both content/inline-suggest.js and content/vault-bridge.js enforce top-frame guard (window.top !== window)"
  );
  ok(
    /event\.source\s*!==\s*window/.test(vaultBridgeSrc) &&
      /event\.origin\s*!==\s*window\.location\.origin/.test(vaultBridgeSrc) &&
      vaultBridgeSrc.includes(`"${BRIDGE_CHANNEL}"`),
    "content/vault-bridge.js verifies exact event.source, exact event.origin, and BRIDGE_CHANNEL"
  );
  ok(
    /sender\.frameId\s*!==\s*0/.test(serviceWorkerSrc) &&
      /sender\?\.id\s*!==\s*chrome\.runtime\.id/.test(serviceWorkerSrc),
    "background/service-worker.js enforces sender.id verification and rejects subframes (frameId !== 0)"
  );

  // 4C. Pure-Node ZIP Parser & Byte-for-Byte Parity Verification
  ok(fs.existsSync(ZIP_PATH), "www/downloads/eNotesMgr-Companion-Chrome.zip exists");
  const zipBuf = fs.readFileSync(ZIP_PATH);
  ok(
    zipBuf.length > 100 && zipBuf.readUInt32LE(0) === 0x04034b50,
    `ZIP starts with valid PK local header signature 0x04034b50 (${zipBuf.length} bytes)`
  );

  let parsedZip = null;
  let zipParseErr = null;
  try {
    parsedZip = parseAndVerifyZip(zipBuf);
  } catch (err) {
    zipParseErr = err;
  }
  ok(
    zipParseErr === null && parsedZip !== null && parsedZip.entries.length > 0,
    `pure-Node ZIP parser verified PK headers, Central Directory, EOCD, inflateRawSync & CRC-32 for all ${parsedZip?.entries?.length || 0} entries${zipParseErr ? ` (${zipParseErr.message})` : ""}`
  );

  // Negative self-test on ZIP verifier: tampering CRC/payload or truncating buffer MUST throw
  {
    const tamperedCrc = Buffer.from(zipBuf);
    tamperedCrc[14] ^= 0xff; // Corrupt first entry's local CRC-32 byte
    let crcRejected = false;
    try {
      parseAndVerifyZip(tamperedCrc);
    } catch {
      crcRejected = true;
    }
    let truncRejected = false;
    try {
      parseAndVerifyZip(zipBuf.subarray(0, 64));
    } catch {
      truncRejected = true;
    }
    ok(
      crcRejected && truncRejected,
      "ZIP verifier negative check: reliably rejects corrupted CRC/headers and truncated archives"
    );
  }

  if (parsedZip) {
    const TOP_PREFIX = "eNotesMgr-Companion/";
    const zipNames = parsedZip.entries.map((e) => e.name);
    const uniqueZipNames = new Set(zipNames);
    ok(uniqueZipNames.size === zipNames.length, "ZIP contains zero duplicate entry paths");

    const badPrefix = zipNames.filter((n) => !n.startsWith(TOP_PREFIX));
    const traversalHits = zipNames.filter(
      (n) =>
        n.startsWith("/") ||
        n.includes("\\") ||
        n.includes("\u0000") ||
        n.split("/").includes("..") ||
        n.split("/").includes(".")
    );
    const junkHits = zipNames.filter((n) => {
      const lower = n.toLowerCase();
      return (
        /(?:^|\/)(?:\.git|\.gitignore|\.ds_store|thumbs\.db|desktop\.ini|node_modules|chromewebstore\.md)(?:\/|$)/.test(
          lower
        ) ||
        /\.(?:test\.js|test\.mjs|spec\.js|map|bak|tmp|log|swp)$/.test(lower)
      );
    });

    ok(
      badPrefix.length === 0,
      `all ZIP entries live strictly under '${TOP_PREFIX}' (${badPrefix.join(", ") || "clean"})`
    );
    ok(
      traversalHits.length === 0,
      `zero path-traversal or malformed segments across ZIP entries (${traversalHits.join(", ") || "clean"})`
    );
    ok(
      junkHits.length === 0,
      `zero .git/OS/test/junk files inside ZIP (${junkHits.join(", ") || "clean"})`
    );

    // 1-to-1 file list & byte-for-byte parity against chrome-extension/
    const expectedRelFiles = collectRuntimeFiles(EXT_DIR);
    const zipRelFiles = zipNames.map((n) => n.slice(TOP_PREFIX.length)).sort();
    const sortedExpected = [...expectedRelFiles].sort();

    ok(
      zipRelFiles.length === sortedExpected.length &&
        zipRelFiles.every((f, idx) => f === sortedExpected[idx]),
      `exact 1-to-1 file list parity between ZIP and chrome-extension/ (${zipRelFiles.length} files)`
    );

    const byteMismatches = [];
    for (const entry of parsedZip.entries) {
      const rel = entry.name.slice(TOP_PREFIX.length);
      const diskPath = path.join(EXT_DIR, ...rel.split("/"));
      if (!fs.existsSync(diskPath)) {
        byteMismatches.push(`missing on disk: ${rel}`);
        continue;
      }
      const diskBuf = fs.readFileSync(diskPath);
      if (!entry.data.equals(diskBuf)) {
        byteMismatches.push(`content mismatch: ${rel}`);
      }
    }
    ok(
      byteMismatches.length === 0,
      `100% byte-for-byte content parity across all ${parsedZip.entries.length} packaged extension files`
    );

    // Deterministic rebuild check (in-memory only, zero disk writes)
    const rebuiltBuf = createDeterministicZipBuffer(
      expectedRelFiles.map((rel) => ({
        zipPath: `${TOP_PREFIX}${rel}`,
        data: fs.readFileSync(path.join(EXT_DIR, ...rel.split("/"))),
      }))
    );
    ok(
      rebuiltBuf.equals(zipBuf),
      "in-memory deterministic rebuild matches www/downloads/eNotesMgr-Companion-Chrome.zip byte-for-byte"
    );
  }

  // 4D. Zero bare product-name branding guardrail across all Wave 8 modules & extension files
  const BARE_PRODUCT_NAME_RE = new RegExp("\\b" + "e" + "Notes\\b");
  const brandingAuditFiles = [
    path.join(ROOT, "www", "js", "lib", "loginParser.js"),
    path.join(ROOT, "www", "js", "lib", "extensionBridge.js"),
    path.join(ROOT, "www", "js", "lib", "androidDownload.js"),
    path.join(ROOT, "www", "js", "lib", "autoSync.js"),
    path.join(ROOT, "scripts", "build-extension-zip.mjs"),
    path.join(ROOT, "tests", "phase5-wave8.test.mjs"),
    ...allExtFiles.filter((f) => /\.(?:js|mjs|html|css|json|md)$/i.test(f)),
  ];

  const brandingHits = [];
  for (const file of brandingAuditFiles) {
    const content = fs.readFileSync(file, "utf8");
    if (BARE_PRODUCT_NAME_RE.test(content)) {
      brandingHits.push(path.relative(ROOT, file));
    }
  }
  ok(
    brandingHits.length === 0,
    `zero bare product-name references across ${brandingAuditFiles.length} audited files (${brandingHits.join(", ") || "clean"})`
  );
}

// ============================================================================
// SECTION 5 — Mobile Web -> Native Android App APK Download Helpers
// ============================================================================
console.log("\n=== 5. Mobile Web -> Native Android App APK Download Helpers ===");

{
  const ANDROID_UA =
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36";
  const IPHONE_UA =
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1";
  const IPAD_UA =
    "Mozilla/5.0 (iPad; CPU OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1";
  const IPOD_UA =
    "Mozilla/5.0 (iPod touch; CPU iPhone OS 15_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.0 Mobile/15E148 Safari/604.1";
  const MAC_SAFARI_UA =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15";
  const WIN_CHROME_UA =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";
  const LINUX_CHROME_UA =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";

  // 5A. Exact URL, filename & viewport query constants
  ok(
    ANDROID_APK_DOWNLOAD_URL ===
      "https://github.com/ddastoor/enotesmgr/releases/latest/download/eNotesMgr-release.apk",
    `ANDROID_APK_DOWNLOAD_URL matches exact signed release APK URL (${ANDROID_APK_DOWNLOAD_URL})`
  );
  ok(
    ANDROID_RELEASES_PAGE_URL === "https://github.com/ddastoor/enotesmgr/releases/latest",
    `ANDROID_RELEASES_PAGE_URL matches exact GitHub releases URL (${ANDROID_RELEASES_PAGE_URL})`
  );
  ok(
    ANDROID_APK_FILENAME === "eNotesMgr-release.apk",
    `ANDROID_APK_FILENAME === "eNotesMgr-release.apk"`
  );
  ok(
    MOBILE_VIEWPORT_QUERY === "(max-width: 768px)",
    `MOBILE_VIEWPORT_QUERY === "(max-width: 768px)"`
  );

  // 5B. isIosUserAgent matrix
  const iosCases = [
    ["iPhone UA", IPHONE_UA, "iPhone", 5, true],
    ["iPad UA", IPAD_UA, "iPad", 5, true],
    ["iPod UA", IPOD_UA, "iPod", 5, true],
    ["iPadOS desktop-mode Safari (MacIntel + maxTouchPoints=5)", MAC_SAFARI_UA, "MacIntel", 5, true],
    ["iPadOS touch boundary (MacIntel + maxTouchPoints=2)", MAC_SAFARI_UA, "MacIntel", 2, true],
    ["macOS desktop (MacIntel + maxTouchPoints=0)", MAC_SAFARI_UA, "MacIntel", 0, false],
    ["macOS single-touch (MacIntel + maxTouchPoints=1)", MAC_SAFARI_UA, "MacIntel", 1, false],
    ["Android Chrome UA", ANDROID_UA, "Linux armv81", 5, false],
    ["Windows Chrome UA", WIN_CHROME_UA, "Win32", 0, false],
    ["Linux Chrome UA", LINUX_CHROME_UA, "Linux x86_64", 0, false],
    ["empty strings", "", "", 0, false],
  ];
  for (const [label, ua, plat, touch, expected] of iosCases) {
    const got = isIosUserAgent(ua, plat, touch);
    ok(got === expected, `isIosUserAgent(${label}) === ${expected} (got ${got})`);
  }

  // 5C. shouldShowAndroidAppDownload full viewport x UA matrix
  let seenQuery = null;
  const mobileMm = (q) => {
    seenQuery = q;
    return { matches: true };
  };
  const desktopMm = (q) => {
    seenQuery = q;
    return { matches: false };
  };

  ok(
    shouldShowAndroidAppDownload({
      matchMediaFn: mobileMm,
      userAgent: ANDROID_UA,
      platform: "Linux armv81",
      maxTouchPoints: 5,
    }) === true && seenQuery === MOBILE_VIEWPORT_QUERY,
    "shouldShowAndroidAppDownload: mobile viewport + Android UA -> true (queries MOBILE_VIEWPORT_QUERY)"
  );
  ok(
    shouldShowAndroidAppDownload({
      matchMediaFn: mobileMm,
      userAgent: LINUX_CHROME_UA,
      platform: "Linux x86_64",
      maxTouchPoints: 0,
    }) === true,
    "shouldShowAndroidAppDownload: mobile viewport + generic Linux/Chromium UA -> true"
  );
  ok(
    shouldShowAndroidAppDownload({
      matchMediaFn: mobileMm,
      userAgent: IPHONE_UA,
      platform: "iPhone",
      maxTouchPoints: 5,
    }) === false,
    "shouldShowAndroidAppDownload: mobile viewport + iPhone UA -> false"
  );
  ok(
    shouldShowAndroidAppDownload({
      matchMediaFn: mobileMm,
      userAgent: IPAD_UA,
      platform: "iPad",
      maxTouchPoints: 5,
    }) === false,
    "shouldShowAndroidAppDownload: mobile viewport + iPad UA -> false"
  );
  ok(
    shouldShowAndroidAppDownload({
      matchMediaFn: mobileMm,
      userAgent: MAC_SAFARI_UA,
      platform: "MacIntel",
      maxTouchPoints: 5,
    }) === false,
    "shouldShowAndroidAppDownload: mobile viewport + iPadOS desktop Safari (MacIntel, maxTouchPoints=5) -> false"
  );
  ok(
    shouldShowAndroidAppDownload({
      matchMediaFn: desktopMm,
      userAgent: ANDROID_UA,
      platform: "Linux armv81",
      maxTouchPoints: 5,
    }) === false,
    "shouldShowAndroidAppDownload: desktop viewport + Android UA -> false"
  );
  ok(
    shouldShowAndroidAppDownload({
      matchMediaFn: desktopMm,
      userAgent: WIN_CHROME_UA,
      platform: "Win32",
      maxTouchPoints: 0,
    }) === false,
    "shouldShowAndroidAppDownload: desktop viewport + Desktop UA -> false"
  );
  ok(
    shouldShowAndroidAppDownload({
      matchMediaFn: () => {
        throw new Error("matchMedia error");
      },
      userAgent: ANDROID_UA,
    }) === false &&
      shouldShowAndroidAppDownload({ userAgent: ANDROID_UA }) === false,
    "shouldShowAndroidAppDownload: missing or throwing matchMedia returns false safely"
  );

  // 5D. isOfflineForDownload
  ok(
    isOfflineForDownload(true, { onLine: true }) === true,
    "isOfflineForDownload(isOfflineFlag=true, onLine=true) === true"
  );
  ok(
    isOfflineForDownload(false, { onLine: false }) === true,
    "isOfflineForDownload(isOfflineFlag=false, nav={onLine:false}) === true"
  );
  ok(
    isOfflineForDownload(true, { onLine: false }) === true,
    "isOfflineForDownload(isOfflineFlag=true, nav={onLine:false}) === true"
  );
  ok(
    isOfflineForDownload(false, { onLine: true }) === false &&
      isOfflineForDownload(false, {}) === false,
    "isOfflineForDownload returns false when online"
  );

  // 5E. triggerAndroidApkDownload — offline vs online DOM lifecycle
  const makeMockDoc = (useParentRemoveChild = false) => {
    const events = [];
    const created = [];
    const bodyChildren = [];
    const doc = {
      body: {
        children: bodyChildren,
        appendChild(el) {
          el.parentNode = doc.body;
          bodyChildren.push(el);
          events.push("append");
          return el;
        },
        removeChild(el) {
          const idx = bodyChildren.indexOf(el);
          if (idx >= 0) bodyChildren.splice(idx, 1);
          el.parentNode = null;
          events.push("removeChild");
        },
      },
      createElement(tag) {
        const el = {
          tagName: String(tag).toUpperCase(),
          href: "",
          download: "",
          rel: "",
          style: {},
          parentNode: null,
          clicked: false,
          click() {
            el.clicked = true;
            events.push("click");
          },
        };
        if (!useParentRemoveChild) {
          el.remove = () => {
            const idx = bodyChildren.indexOf(el);
            if (idx >= 0) bodyChildren.splice(idx, 1);
            el.parentNode = null;
            events.push("remove");
          };
        }
        created.push(el);
        return el;
      },
    };
    return { doc, events, created, bodyChildren };
  };

  // Offline via isOffline: true
  {
    const mock = makeMockDoc();
    const alerts = [];
    const res = await triggerAndroidApkDownload({
      isOffline: true,
      nav: { onLine: true },
      doc: mock.doc,
      showAlertFn: async (msg, title) => alerts.push({ msg, title }),
    });
    ok(
      res === false &&
        alerts.length === 1 &&
        alerts[0].title === "Offline" &&
        alerts[0].msg.includes("Connect to the internet") &&
        alerts[0].msg.includes(ANDROID_APK_FILENAME) &&
        mock.created.length === 0 &&
        mock.events.length === 0,
      "triggerAndroidApkDownload(isOffline=true): returns false, shows Offline alert mentioning 'Connect to the internet', creates/clicks zero anchors"
    );
  }

  // Offline via nav.onLine === false
  {
    const mock = makeMockDoc();
    const alerts = [];
    const res = await triggerAndroidApkDownload({
      isOffline: false,
      nav: { onLine: false },
      doc: mock.doc,
      showAlertFn: async (msg, title) => alerts.push({ msg, title }),
    });
    ok(
      res === false &&
        alerts.length === 1 &&
        alerts[0].title === "Offline" &&
        alerts[0].msg.includes("Connect to the internet") &&
        mock.created.length === 0 &&
        mock.events.length === 0,
      "triggerAndroidApkDownload(nav.onLine=false): returns false, shows Offline alert, creates/clicks zero anchors"
    );
  }

  // Online happy path (el.remove())
  {
    const mock = makeMockDoc(false);
    const alerts = [];
    const res = await triggerAndroidApkDownload({
      isOffline: false,
      nav: { onLine: true },
      doc: mock.doc,
      showAlertFn: async (msg, title) => alerts.push({ msg, title }),
    });
    const a = mock.created[0];
    ok(
      res === true &&
        alerts.length === 0 &&
        mock.created.length === 1 &&
        a.tagName === "A" &&
        a.href === ANDROID_APK_DOWNLOAD_URL &&
        a.download === ANDROID_APK_FILENAME &&
        a.rel === "noopener noreferrer" &&
        a.style.display === "none" &&
        a.clicked === true &&
        mock.events.join(",") === "append,click,remove" &&
        mock.bodyChildren.length === 0,
      "triggerAndroidApkDownload(online): creates hidden <a> with exact href/download/rel, appends, clicks, removes from DOM, and returns true"
    );
  }

  // Online fallback removal via parentNode.removeChild + missing doc guard
  {
    const mock = makeMockDoc(true);
    const res = await triggerAndroidApkDownload({
      isOffline: false,
      nav: { onLine: true },
      doc: mock.doc,
    });
    const noDocRes = await triggerAndroidApkDownload({
      isOffline: false,
      nav: { onLine: true },
      doc: null,
    });
    ok(
      res === true &&
        mock.events.join(",") === "append,click,removeChild" &&
        mock.bodyChildren.length === 0 &&
        noDocRes === false,
      "triggerAndroidApkDownload: falls back to parentNode.removeChild when remove() absent and returns false cleanly without document"
    );
  }
}

// ============================================================================
// SECTION 6 — Smart Automatic Background Sync Controller (www/js/lib/autoSync.js)
// ============================================================================
console.log("\n=== 6. Smart Automatic Background Sync Controller (autoSync.js) ===");

{
  function createFakeTimers() {
    let nextId = 1;
    const active = new Map();
    const scheduled = [];
    const cleared = [];

    return {
      scheduleTimer(fn, delayMs) {
        const id = nextId++;
        const entry = { id, fn, delayMs };
        active.set(id, entry);
        scheduled.push({ id, delayMs });
        return id;
      },
      clearTimer(id) {
        if (active.delete(id)) {
          cleared.push(id);
        }
      },
      pending() {
        return Array.from(active.values());
      },
      pendingDelays() {
        return Array.from(active.values()).map((e) => e.delayMs);
      },
      scheduledDelays() {
        return scheduled.map((e) => e.delayMs);
      },
      clearedIds() {
        return cleared.slice();
      },
      fireNext() {
        const first = active.values().next().value;
        if (!first) return false;
        active.delete(first.id);
        first.fn();
        return true;
      },
    };
  }

  // 6A. Exact constant values & non-retryable set
  ok(
    Array.isArray(AUTO_SYNC_BACKOFF_MS) &&
      Object.isFrozen(AUTO_SYNC_BACKOFF_MS) &&
      AUTO_SYNC_BACKOFF_MS.length === 3 &&
      AUTO_SYNC_BACKOFF_MS[0] === 1500 &&
      AUTO_SYNC_BACKOFF_MS[1] === 4000 &&
      AUTO_SYNC_BACKOFF_MS[2] === 10000,
    `AUTO_SYNC_BACKOFF_MS equals frozen [1500, 4000, 10000] (got [${AUTO_SYNC_BACKOFF_MS.join(", ")}])`
  );
  ok(
    FOREGROUND_STALE_SYNC_MS === 300000,
    `FOREGROUND_STALE_SYNC_MS === 300000 (got ${FOREGROUND_STALE_SYNC_MS})`
  );
  ok(
    PERIODIC_SYNC_INTERVAL_MS === 300000,
    `PERIODIC_SYNC_INTERVAL_MS === 300000 (got ${PERIODIC_SYNC_INTERVAL_MS})`
  );
  ok(
    CONNECTED_PILL_TTL_MS === 3500,
    `CONNECTED_PILL_TTL_MS === 3500 (got ${CONNECTED_PILL_TTL_MS})`
  );
  ok(
    NON_RETRYABLE_REASONS instanceof Set &&
      NON_RETRYABLE_REASONS.has("oauth_required") &&
      NON_RETRYABLE_REASONS.has("consent_required") &&
      NON_RETRYABLE_REASONS.has("password_required") &&
      NON_RETRYABLE_REASONS.has("totp_required") &&
      NON_RETRYABLE_REASONS.has("revoked") &&
      NON_RETRYABLE_REASONS.has("account_mismatch") &&
      NON_RETRYABLE_REASONS.has("vault_not_found") &&
      NON_RETRYABLE_REASONS.has("logged_out"),
    "NON_RETRYABLE_REASONS contains all interactive/fatal auth & session reasons"
  );

  // 6B. offline -> online with canRunSilentFn() === true: connecting -> connected -> auto-hide hidden after 3500ms
  {
    const timers = createFakeTimers();
    const states = [];
    const calls = [];
    let online = false;

    const ctrl = createAutoSyncController({
      isOnlineFn: () => online,
      canRunSilentFn: () => true,
      runSilentSyncFn: async (ctx) => {
        calls.push(ctx);
        return { ok: true, flushedCount: ctx.pendingCount };
      },
      onStateChange: (s) => states.push(s),
      scheduleTimer: timers.scheduleTimer,
      clearTimer: timers.clearTimer,
    });

    ctrl.onNetworkOffline({ pendingCount: 2 });
    online = true;
    ctrl.onNetworkOnline({ pendingCount: 2 });
    await flushMicrotasks();

    const beforeHideKinds = states.map((s) => s.kind);
    const connectedState = states[states.length - 1];
    const hideDelays = timers.pendingDelays();
    const fired = timers.fireNext();
    await flushMicrotasks();
    const afterHideState = ctrl.getState();

    ok(
      beforeHideKinds.join(" -> ") === "offline -> connecting -> connected" &&
        calls.length === 1 &&
        calls[0].attempt === 0 &&
        calls[0].pendingCount === 2 &&
        connectedState.message.includes("Connected") &&
        connectedState.message.includes("2") &&
        hideDelays.length === 1 &&
        hideDelays[0] === CONNECTED_PILL_TTL_MS &&
        fired === true &&
        afterHideState.kind === "hidden" &&
        afterHideState.message === "" &&
        timers.pending().length === 0,
      `offline -> online (silent): offline -> connecting -> connected -> hidden after ${CONNECTED_PILL_TTL_MS}ms`
    );
    ctrl.destroy();
  }

  // 6C. Bounded backoff retries: fails transiently 2x then succeeds on retry #2 (delays [1500, 4000])
  {
    const timers = createFakeTimers();
    const states = [];
    const attempts = [];
    const retryDelaysSeen = [];

    const ctrl = createAutoSyncController({
      isOnlineFn: () => true,
      canRunSilentFn: () => true,
      runSilentSyncFn: async ({ attempt }) => {
        attempts.push(attempt);
        if (attempt === 0) return { ok: false, reason: "network_error", retryable: true };
        if (attempt === 1) throw new Error("transient socket reset");
        return { ok: true };
      },
      onStateChange: (s) => states.push(s),
      scheduleTimer: timers.scheduleTimer,
      clearTimer: timers.clearTimer,
    });

    ctrl.onNetworkOnline();
    await flushMicrotasks();
    retryDelaysSeen.push(...timers.pendingDelays());
    timers.fireNext();
    await flushMicrotasks();
    retryDelaysSeen.push(...timers.pendingDelays());
    timers.fireNext();
    await flushMicrotasks();

    const neverNeedsAction = states.every((s) => s.kind !== "needs-action");
    const reachedConnected = ctrl.getState().kind === "connected";
    const hideDelay = timers.pendingDelays();
    timers.fireNext();
    await flushMicrotasks();
    const finalHidden = ctrl.getState().kind === "hidden";

    ok(
      attempts.join(",") === "0,1,2" &&
        retryDelaysSeen.join(",") === "1500,4000" &&
        neverNeedsAction &&
        reachedConnected &&
        hideDelay.length === 1 &&
        hideDelay[0] === CONNECTED_PILL_TTL_MS &&
        finalHidden,
      `bounded backoff: fails transiently 2x (delays [${retryDelaysSeen.join(", ")}]), succeeds on retry #2 without needs-action, connected -> hidden`
    );
    ctrl.destroy();
  }

  // 6D. Retry exhaustion: fails transiently 4x (initial + 3 backoff retries [1500, 4000, 10000]) -> needs-action (retries_exhausted)
  {
    const timers = createFakeTimers();
    const states = [];
    const attempts = [];

    const ctrl = createAutoSyncController({
      isOnlineFn: () => true,
      canRunSilentFn: () => true,
      runSilentSyncFn: async ({ attempt }) => {
        attempts.push(attempt);
        return { ok: false, reason: "network_error", retryable: true };
      },
      onStateChange: (s) => states.push(s),
      scheduleTimer: timers.scheduleTimer,
      clearTimer: timers.clearTimer,
    });

    ctrl.onNetworkOnline();
    await flushMicrotasks();
    while (timers.fireNext()) {
      await flushMicrotasks();
    }

    const finalState = ctrl.getState();
    ok(
      attempts.join(",") === "0,1,2,3" &&
        timers.scheduledDelays().join(",") === "1500,4000,10000" &&
        timers.pending().length === 0 &&
        finalState.kind === "needs-action" &&
        finalState.reason === "retries_exhausted" &&
        finalState.attempt === 3 &&
        finalState.message.includes("Tap to retry"),
      `retry exhaustion: 4 attempts with exact backoff delays [${timers.scheduledDelays().join(", ")}] -> needs-action (reason: ${finalState.reason})`
    );
    ctrl.destroy();
  }

  // 6E. Non-retryable immediate halt: stops after 1 attempt with ZERO backoff timers
  for (const reason of ["oauth_required", "password_required", "totp_required", "revoked"]) {
    const timers = createFakeTimers();
    const states = [];
    let attempts = 0;

    const ctrl = createAutoSyncController({
      isOnlineFn: () => true,
      canRunSilentFn: () => true,
      runSilentSyncFn: async () => {
        attempts++;
        return { ok: false, reason };
      },
      onStateChange: (s) => states.push(s),
      scheduleTimer: timers.scheduleTimer,
      clearTimer: timers.clearTimer,
    });

    ctrl.onNetworkOnline();
    await flushMicrotasks();
    const st = ctrl.getState();
    ok(
      attempts === 1 &&
        timers.scheduledDelays().length === 0 &&
        timers.pending().length === 0 &&
        st.kind === "needs-action" &&
        st.reason === reason,
      `non-retryable halt (${reason}): stops after 1 attempt with 0 backoff timers and emits needs-action`
    );
    ctrl.destroy();
  }

  // Explicit retryable: false on a custom reason also halts immediately
  {
    const timers = createFakeTimers();
    let attempts = 0;
    const ctrl = createAutoSyncController({
      isOnlineFn: () => true,
      canRunSilentFn: () => true,
      runSilentSyncFn: async () => {
        attempts++;
        return { ok: false, reason: "custom_fatal", retryable: false, message: "Custom action required" };
      },
      scheduleTimer: timers.scheduleTimer,
      clearTimer: timers.clearTimer,
    });
    ctrl.onNetworkOnline();
    await flushMicrotasks();
    const st = ctrl.getState();
    ok(
      attempts === 1 &&
        timers.scheduledDelays().length === 0 &&
        st.kind === "needs-action" &&
        st.reason === "custom_fatal" &&
        st.message === "Custom action required",
      "explicit retryable: false halts after 1 attempt with 0 timers and preserves custom message"
    );
    ctrl.destroy();
  }

  // 6F. Cold reload (canRunSilentFn() === false): immediately emits needs-action (oauth_required) without calling runSilentSyncFn
  {
    const timers = createFakeTimers();
    const states = [];
    let syncCalls = 0;

    const ctrl = createAutoSyncController({
      isOnlineFn: () => true,
      canRunSilentFn: () => false,
      runSilentSyncFn: async () => {
        syncCalls++;
        return { ok: true };
      },
      onStateChange: (s) => states.push(s),
      scheduleTimer: timers.scheduleTimer,
      clearTimer: timers.clearTimer,
    });

    ctrl.onNetworkOnline({ pendingCount: 1 });
    await flushMicrotasks();
    const st = ctrl.getState();

    ok(
      syncCalls === 0 &&
        timers.scheduledDelays().length === 0 &&
        states.length === 1 &&
        st.kind === "needs-action" &&
        st.reason === "oauth_required" &&
        st.pendingCount === 1,
      "cold reload (canRunSilentFn() === false): immediately emits needs-action (oauth_required) with 0 runSilentSyncFn calls"
    );
    ctrl.destroy();
  }

  // 6G. Stale in-flight promise ignored when onNetworkOffline() or destroy() occurs mid-request
  {
    const timers = createFakeTimers();
    const states = [];
    let resolveInFlight = null;
    let online = true;

    const ctrl = createAutoSyncController({
      isOnlineFn: () => online,
      canRunSilentFn: () => true,
      runSilentSyncFn: () =>
        new Promise((resolve) => {
          resolveInFlight = resolve;
        }),
      onStateChange: (s) => states.push(s),
      scheduleTimer: timers.scheduleTimer,
      clearTimer: timers.clearTimer,
    });

    ctrl.onNetworkOnline();
    await flushMicrotasks();
    const sawConnecting = ctrl.getState().kind === "connecting";

    // Network drops while request is still in-flight
    online = false;
    ctrl.onNetworkOffline({ pendingCount: 1 });
    const countAfterOffline = states.length;

    // Stale in-flight promise later resolves with ok: true -> MUST be ignored!
    resolveInFlight({ ok: true });
    await flushMicrotasks();

    ok(
      sawConnecting &&
        ctrl.getState().kind === "offline" &&
        states.length === countAfterOffline &&
        timers.pending().length === 0,
      "stale in-flight promise ignored when onNetworkOffline() occurs mid-request"
    );
    ctrl.destroy();
  }

  {
    const timers = createFakeTimers();
    const states = [];
    let resolveInFlight = null;

    const ctrl = createAutoSyncController({
      isOnlineFn: () => true,
      canRunSilentFn: () => true,
      runSilentSyncFn: () =>
        new Promise((resolve) => {
          resolveInFlight = resolve;
        }),
      onStateChange: (s) => states.push(s),
      scheduleTimer: timers.scheduleTimer,
      clearTimer: timers.clearTimer,
    });

    ctrl.onNetworkOnline();
    await flushMicrotasks();
    const countBeforeDestroy = states.length;
    ctrl.destroy();

    resolveInFlight({ ok: true });
    await flushMicrotasks();
    ctrl.onNetworkOffline();
    ctrl.onNetworkOnline();
    ctrl.notifyManualConnected();
    const fgAfterDestroy = ctrl.onForegroundReturn({ pendingOutboxCount: 3, lastSyncAt: 0 });

    ok(
      states.length === countBeforeDestroy &&
        timers.pending().length === 0 &&
        fgAfterDestroy === false,
      "stale in-flight promise and all subsequent triggers ignored after destroy()"
    );
  }

  // 6H. onForegroundReturn: skips when fresh & 0 pending; runs single silent sync when pending > 0 OR stale (>= 5 min)
  {
    const timers = createFakeTimers();
    const states = [];
    let now = 1_000_000;
    let calls = 0;

    const ctrl = createAutoSyncController({
      isOnlineFn: () => true,
      canRunSilentFn: () => true,
      runSilentSyncFn: async () => {
        calls++;
        return { ok: true };
      },
      onStateChange: (s) => states.push(s),
      scheduleTimer: timers.scheduleTimer,
      clearTimer: timers.clearTimer,
      nowFn: () => now,
    });

    // Fresh (< 5 min) and 0 pending -> skip
    const freshSkipped = ctrl.onForegroundReturn({
      pendingOutboxCount: 0,
      lastSyncAt: now - (FOREGROUND_STALE_SYNC_MS - 1),
    });
    const nullSyncSkipped = ctrl.onForegroundReturn({
      pendingOutboxCount: 0,
      lastSyncAt: null,
    });
    await flushMicrotasks();

    ok(
      freshSkipped === false && nullSyncSkipped === false && calls === 0 && states.length === 0,
      "onForegroundReturn skips silently when freshly synced (< 5 min) and pendingOutboxCount === 0"
    );

    // Fresh (< 5 min) but pendingOutboxCount > 0 -> triggers single silent sync
    const pendingTriggered = ctrl.onForegroundReturn({
      pendingOutboxCount: 2,
      lastSyncAt: now - 1000,
    });
    await flushMicrotasks();
    const afterPendingState = ctrl.getState().kind;
    timers.fireNext();
    await flushMicrotasks();

    ok(
      pendingTriggered === true && calls === 1 && afterPendingState === "connected" && ctrl.getState().kind === "hidden",
      "onForegroundReturn triggers single silent sync when pendingOutboxCount > 0 (even when recently synced)"
    );

    // Stale (>= 5 min exact boundary) with 0 pending -> triggers single silent sync
    const staleTriggered = ctrl.onForegroundReturn({
      pendingOutboxCount: 0,
      lastSyncAt: now - FOREGROUND_STALE_SYNC_MS,
    });
    await flushMicrotasks();
    const afterStaleState = ctrl.getState().kind;
    timers.fireNext();
    await flushMicrotasks();

    ok(
      staleTriggered === true && calls === 2 && afterStaleState === "connected" && ctrl.getState().kind === "hidden",
      "onForegroundReturn triggers single silent sync when stale (>= 5 min) with pendingOutboxCount === 0"
    );
    ctrl.destroy();
  }

  // onForegroundReturn single-shot behavior (no backoff retries if it fails transiently)
  {
    const timers = createFakeTimers();
    let calls = 0;
    const ctrl = createAutoSyncController({
      isOnlineFn: () => true,
      canRunSilentFn: () => true,
      runSilentSyncFn: async () => {
        calls++;
        return { ok: false, reason: "network_error", retryable: true };
      },
      scheduleTimer: timers.scheduleTimer,
      clearTimer: timers.clearTimer,
      nowFn: () => 500_000,
    });
    const ran = ctrl.onForegroundReturn({ pendingOutboxCount: 1, lastSyncAt: 499_000 });
    await flushMicrotasks();
    ok(
      ran === true &&
        calls === 1 &&
        timers.scheduledDelays().length === 0 &&
        ctrl.getState().kind === "needs-action",
      "onForegroundReturn executes a single silent sync without scheduling background backoff retry storms"
    );
    ctrl.destroy();
  }

  // 6I. notifyManualConnected: cancels pending retry timers, emits connected, auto-dismisses to hidden
  {
    const timers = createFakeTimers();
    const states = [];
    let attempts = 0;

    const ctrl = createAutoSyncController({
      isOnlineFn: () => true,
      canRunSilentFn: () => true,
      runSilentSyncFn: async () => {
        attempts++;
        return { ok: false, reason: "network_error", retryable: true };
      },
      onStateChange: (s) => states.push(s),
      scheduleTimer: timers.scheduleTimer,
      clearTimer: timers.clearTimer,
    });

    ctrl.onNetworkOnline();
    await flushMicrotasks();
    const pendingRetryId = timers.pending()[0]?.id;
    const pendingRetryDelay = timers.pending()[0]?.delayMs;

    ctrl.notifyManualConnected("Connected & synced");
    const connectedSnap = ctrl.getState();
    const retryWasCleared = timers.clearedIds().includes(pendingRetryId);
    const hideDelays = timers.pendingDelays();

    timers.fireNext();
    await flushMicrotasks();
    const hiddenSnap = ctrl.getState();

    ok(
      attempts === 1 &&
        pendingRetryDelay === 1500 &&
        retryWasCleared === true &&
        connectedSnap.kind === "connected" &&
        connectedSnap.message === "Connected & synced" &&
        hideDelays.length === 1 &&
        hideDelays[0] === CONNECTED_PILL_TTL_MS &&
        hiddenSnap.kind === "hidden" &&
        timers.pending().length === 0,
      "notifyManualConnected cancels pending retry timer, emits connected, and auto-dismisses to hidden after 3500ms"
    );
    ctrl.destroy();
  }

  // 6J. Periodic sync disabled by default when periodicIntervalMs is omitted
  {
    const timers = createFakeTimers();
    const ctrl = createAutoSyncController({
      isOnlineFn: () => true,
      canRunSilentFn: () => true,
      runSilentSyncFn: async () => ({ ok: true, changed: false }),
      scheduleTimer: timers.scheduleTimer,
      clearTimer: timers.clearTimer,
    });
    ctrl.startPeriodicSync();
    ok(
      timers.pending().length === 0 && timers.scheduledDelays().length === 0,
      "periodic sync schedules 0 timers when periodicIntervalMs is omitted (default 0)"
    );
    ctrl.destroy();
  }

  // 6K. Quiet periodic tick: no-op keeps pill hidden (0 state changes), re-arms next tick; remote changes flash green pill
  {
    const timers = createFakeTimers();
    const states = [];
    const calls = [];
    let nextResult = { ok: true, changed: false, upgradedFromOffline: false, flushedCount: 0 };

    const ctrl = createAutoSyncController({
      isOnlineFn: () => true,
      canRunSilentFn: () => true,
      isVisibleFn: () => true,
      getPendingCountFn: () => 0,
      periodicIntervalMs: PERIODIC_SYNC_INTERVAL_MS,
      runSilentSyncFn: async (ctx) => {
        calls.push(ctx);
        return nextResult;
      },
      onStateChange: (s) => states.push(s),
      scheduleTimer: timers.scheduleTimer,
      clearTimer: timers.clearTimer,
    });

    ctrl.startPeriodicSync();
    const initialDelay = timers.pendingDelays();

    // Tick 1: quiet no-op -> ZERO connecting/connected states emitted, pill stays hidden, re-armed!
    timers.fireNext();
    await flushMicrotasks();
    const statesAfterNoOp = states.slice();
    const pendingAfterNoOp = timers.pendingDelays();

    // Tick 2: remote changes pulled -> emits connected (NO connecting!) + schedules 3500ms auto-hide
    nextResult = { ok: true, changed: true, upgradedFromOffline: false, flushedCount: 0 };
    timers.fireNext();
    await flushMicrotasks();
    const kindsAfterChanged = states.map((s) => s.kind);
    const pendingAfterChanged = timers.pendingDelays();

    // Tick 3: pending timers include next periodic (300000) and hide timer (3500) -> fire hide timer
    const hideEntry = timers.pending().find((t) => t.delayMs === CONNECTED_PILL_TTL_MS);
    ok(
      initialDelay.length === 1 &&
        initialDelay[0] === PERIODIC_SYNC_INTERVAL_MS &&
        calls.length === 2 &&
        calls[0].trigger === "periodic" &&
        calls[0].quiet === true &&
        calls[0].attempt === 0 &&
        calls[0].pendingCount === 0 &&
        statesAfterNoOp.length === 0 &&
        pendingAfterNoOp.length === 1 &&
        pendingAfterNoOp[0] === PERIODIC_SYNC_INTERVAL_MS &&
        kindsAfterChanged.join(" -> ") === "connected" &&
        Boolean(hideEntry) &&
        pendingAfterChanged.includes(PERIODIC_SYNC_INTERVAL_MS) &&
        pendingAfterChanged.includes(CONNECTED_PILL_TTL_MS),
      "periodic sync: quiet no-op keeps pill hidden (0 emissions) & re-arms; changed=true flashes connected without connecting & schedules auto-hide"
    );

    ctrl.destroy();
    ok(
      timers.pending().length === 0,
      "periodic sync: destroy() cancels both periodic timer and connected auto-hide timer cleanly"
    );
  }

  // 6L. Periodic tick with pendingCount > 0 shows connecting -> connected (flushedCount > 0) -> hidden
  {
    const timers = createFakeTimers();
    const states = [];
    let pending = 2;

    const ctrl = createAutoSyncController({
      isOnlineFn: () => true,
      canRunSilentFn: () => true,
      isVisibleFn: () => true,
      getPendingCountFn: () => pending,
      periodicIntervalMs: 60_000,
      runSilentSyncFn: async () => {
        pending = 0;
        return { ok: true, changed: false, upgradedFromOffline: false, flushedCount: 2 };
      },
      onStateChange: (s) => states.push(s),
      scheduleTimer: timers.scheduleTimer,
      clearTimer: timers.clearTimer,
    });

    ctrl.startPeriodicSync();
    timers.fireNext();
    await flushMicrotasks();

    const kinds = states.map((s) => s.kind);
    const connectedMsg = states[states.length - 1]?.message || "";
    ctrl.stopPeriodicSync();
    const remainingAfterStop = timers.pendingDelays();

    ok(
      kinds.join(" -> ") === "connecting -> connected" &&
        connectedMsg.includes("Synced 2 offline change(s)") &&
        remainingAfterStop.length === 1 &&
        remainingAfterStop[0] === CONNECTED_PILL_TTL_MS,
      "periodic sync with pendingCount > 0 emits connecting -> connected with flushedCount, and stopPeriodicSync cancels only the periodic timer"
    );
    ctrl.destroy();
  }

  // 6M. Periodic tick skips when tab is hidden (isVisibleFn() === false) and stays quiet on retryable network error
  {
    const timers = createFakeTimers();
    const states = [];
    let visible = false;
    let calls = 0;

    const ctrl = createAutoSyncController({
      isOnlineFn: () => true,
      canRunSilentFn: () => true,
      isVisibleFn: () => visible,
      getPendingCountFn: () => 0,
      periodicIntervalMs: 60_000,
      runSilentSyncFn: async () => {
        calls++;
        return { ok: false, reason: "network_error", retryable: true };
      },
      onStateChange: (s) => states.push(s),
      scheduleTimer: timers.scheduleTimer,
      clearTimer: timers.clearTimer,
    });

    ctrl.startPeriodicSync();
    // Hidden tab -> skips sync cleanly while re-arming timer
    timers.fireNext();
    await flushMicrotasks();
    const callsWhileHidden = calls;

    // Visible tab + retryable network_error -> stays quietly hidden (no needs-action spam, no backoff retry timer)
    visible = true;
    timers.fireNext();
    await flushMicrotasks();
    const delaysAfterNetErr = timers.pendingDelays();

    ok(
      callsWhileHidden === 0 &&
        calls === 1 &&
        states.length === 0 &&
        ctrl.getState().kind === "hidden" &&
        delaysAfterNetErr.length === 1 &&
        delaysAfterNetErr[0] === 60_000,
      "periodic sync skips when tab hidden and stays quiet (0 needs-action / 0 backoff retries) on retryable network error"
    );
    ctrl.destroy();
  }

  // 6N. Periodic tick on oauth_required transitions cleanly to needs-action
  {
    const timers = createFakeTimers();
    const states = [];

    const ctrl = createAutoSyncController({
      isOnlineFn: () => true,
      canRunSilentFn: () => true,
      isVisibleFn: () => true,
      periodicIntervalMs: 60_000,
      runSilentSyncFn: async () => ({ ok: false, reason: "oauth_required", retryable: false }),
      onStateChange: (s) => states.push(s),
      scheduleTimer: timers.scheduleTimer,
      clearTimer: timers.clearTimer,
    });

    ctrl.startPeriodicSync();
    timers.fireNext();
    await flushMicrotasks();
    const st = ctrl.getState();

    ok(
      states.length === 1 &&
        st.kind === "needs-action" &&
        st.reason === "oauth_required",
      "periodic sync on oauth_required transitions cleanly to needs-action (reason: oauth_required)"
    );
    ctrl.destroy();
  }

  // 6O. notifyManualConnected accepts object payload { flushedCount, message }
  {
    const timers = createFakeTimers();
    const ctrl = createAutoSyncController({
      scheduleTimer: timers.scheduleTimer,
      clearTimer: timers.clearTimer,
    });
    const st = ctrl.notifyManualConnected({ flushedCount: 3 });
    ok(
      st.kind === "connected" && st.message.includes("Synced 3 offline change(s)"),
      `notifyManualConnected({ flushedCount: 3 }) formats message cleanly ("${st.message}")`
    );
    ctrl.destroy();
  }
}

// ============================================================================
// SECTION 7 — Sensitive Note Conversion & Password Rotation Policy
// ============================================================================
console.log("\n=== 7. Sensitive Note Conversion & Password Rotation Policy (noteSensitivity.js) ===");

{
  // 7A. Password rule validation
  ok(SENSITIVE_MIN_PASSWORD_LENGTH === 8, "SENSITIVE_MIN_PASSWORD_LENGTH is 8");
  ok(
    validateNotePasswordRule("") === "The password must be at least 8 characters long." &&
      validateNotePasswordRule("1234567") === "The password must be at least 8 characters long." &&
      validateNotePasswordRule(null) === "The password must be at least 8 characters long." &&
      validateNotePasswordRule(undefined) === "The password must be at least 8 characters long.",
    "validateNotePasswordRule rejects empty, short (< 8), null, and undefined passwords"
  );
  ok(
    validateNotePasswordRule("12345678") === null &&
      validateNotePasswordRule("        ") === null &&
      validateNotePasswordRule("Long#Pass!2026") === null,
    "validateNotePasswordRule accepts >= 8 char passwords without trimming whitespace"
  );

  // 7B. Transition input validation across all 3 actions
  ok(
    validateSensitivityTransitionInputs({
      action: "to-sensitive",
      newPassword: "short",
      confirmPassword: "short",
    }) === "The password must be at least 8 characters long.",
    "to-sensitive rejects newPassword < 8 chars"
  );
  ok(
    validateSensitivityTransitionInputs({
      action: "to-sensitive",
      newPassword: "ValidPass1",
      confirmPassword: "ValidPass2",
    }) === "The two passwords don't match.",
    "to-sensitive rejects mismatched confirmPassword"
  );
  ok(
    validateSensitivityTransitionInputs({
      action: "to-sensitive",
      newPassword: "ValidPass1",
      confirmPassword: "ValidPass1",
    }) === null,
    "to-sensitive accepts matching >= 8 char passwords"
  );

  ok(
    validateSensitivityTransitionInputs({
      action: "change-password",
      currentPassword: "",
      newPassword: "NewValid1!",
      confirmPassword: "NewValid1!",
    }) === "Please enter the current note password.",
    "change-password requires non-empty currentPassword"
  );
  ok(
    validateSensitivityTransitionInputs({
      action: "change-password",
      currentPassword: "OldValid1!",
      newPassword: "short77",
      confirmPassword: "short77",
    }) === "The password must be at least 8 characters long.",
    "change-password rejects short newPassword"
  );
  ok(
    validateSensitivityTransitionInputs({
      action: "change-password",
      currentPassword: "OldValid1!",
      newPassword: "NewValid1!",
      confirmPassword: "NewValid2!",
    }) === "The two passwords don't match.",
    "change-password rejects mismatched confirmPassword"
  );
  ok(
    validateSensitivityTransitionInputs({
      action: "change-password",
      currentPassword: "SamePass1!",
      newPassword: "SamePass1!",
      confirmPassword: "SamePass1!",
    }) === "The new password must be different from the current password.",
    "change-password rejects newPassword === currentPassword"
  );
  ok(
    validateSensitivityTransitionInputs({
      action: "change-password",
      currentPassword: "OldValid1!",
      newPassword: "NewValid2@",
      confirmPassword: "NewValid2@",
    }) === null,
    "change-password accepts valid distinct current and new passwords"
  );

  ok(
    validateSensitivityTransitionInputs({
      action: "to-normal",
      currentPassword: "",
    }) === "Please enter the current note password.",
    "to-normal requires non-empty currentPassword"
  );
  ok(
    validateSensitivityTransitionInputs({
      action: "to-normal",
      currentPassword: "CurrentPw1",
    }) === null,
    "to-normal accepts non-empty currentPassword"
  );
  ok(
    typeof validateSensitivityTransitionInputs({ action: "unknown-op" }) === "string",
    "unknown transition action returns a non-empty error"
  );

  // 7C. buildConvertedNoteMeta across written, uploaded media/binary, and legacy notes
  const originalRich = {
    DateTimeCreated: "2025-02-10T09:15",
    DateTimeModified: "2025-03-01T11:20",
    CreationMethod: "new",
    FileType: "richtext",
  };
  const richToSens = buildConvertedNoteMeta(originalRich, {
    targetSensitive: true,
    isMedia: false,
    stamp: "2026-04-20T14:30",
  });
  ok(
    richToSens.DateTimeCreated === "2025-02-10T09:15" &&
      richToSens.DateTimeModified === "2026-04-20T14:30" &&
      richToSens.CreationMethod === "new" &&
      richToSens.FileType === "richtext" &&
      richToSens.Sensitive === "yes" &&
      !("Sensitive" in originalRich),
    "buildConvertedNoteMeta (rich-text -> sensitive) preserves DateTimeCreated, sets Sensitive='yes', and does not mutate input"
  );

  const sensToNormal = buildConvertedNoteMeta(richToSens, {
    targetSensitive: false,
    isMedia: false,
    stamp: "2026-04-21T08:00",
  });
  ok(
    sensToNormal.DateTimeCreated === "2025-02-10T09:15" &&
      sensToNormal.DateTimeModified === "2026-04-21T08:00" &&
      sensToNormal.CreationMethod === "new" &&
      sensToNormal.FileType === "richtext" &&
      !("Sensitive" in sensToNormal),
    "buildConvertedNoteMeta (sensitive -> normal) strictly omits Sensitive property"
  );

  for (const [label, ft] of [
    ["image", "image"],
    ["audio", "audio"],
    ["pdf", "application/pdf"],
    ["binary", "UNKNOWN"],
  ]) {
    const mediaMeta = buildConvertedNoteMeta(
      { DateTimeCreated: "2025-01-05T10:00", CreationMethod: "upload", FileType: ft },
      { targetSensitive: true, isMedia: true, fallbackFileType: "UNKNOWN", stamp: "2026-04-20T15:00" }
    );
    const mediaNormal = buildConvertedNoteMeta(mediaMeta, {
      targetSensitive: false,
      isMedia: true,
      fallbackFileType: "UNKNOWN",
      stamp: "2026-04-20T16:00",
    });
    ok(
      mediaMeta.CreationMethod === "upload" &&
        mediaMeta.FileType === ft &&
        mediaMeta.Sensitive === "yes" &&
        mediaMeta.DateTimeCreated === "2025-01-05T10:00" &&
        mediaNormal.CreationMethod === "upload" &&
        mediaNormal.FileType === ft &&
        !("Sensitive" in mediaNormal),
      `buildConvertedNoteMeta preserves upload metadata for ${label} (${ft}) in both directions`
    );
  }

  const legacyMeta = buildConvertedNoteMeta(
    { DateTimeCreated: "", DateTimeModified: "" },
    { targetSensitive: true, isMedia: false, stamp: "2026-04-20T17:00" }
  );
  ok(
    legacyMeta.DateTimeCreated === "2026-04-20T17:00" &&
      legacyMeta.DateTimeModified === "2026-04-20T17:00" &&
      legacyMeta.CreationMethod === "new" &&
      legacyMeta.FileType === "richtext" &&
      legacyMeta.Sensitive === "yes",
    "buildConvertedNoteMeta fills missing legacy DateTimeCreated/FileType/CreationMethod cleanly"
  );

  const legacyUploadMeta = buildConvertedNoteMeta(null, {
    targetSensitive: false,
    isMedia: true,
    fallbackFileType: "application/pdf",
    stamp: "2026-04-20T18:00",
  });
  ok(
    legacyUploadMeta.CreationMethod === "upload" &&
      legacyUploadMeta.FileType === "application/pdf" &&
      legacyUploadMeta.DateTimeCreated === "2026-04-20T18:00" &&
      !("Sensitive" in legacyUploadMeta),
    "buildConvertedNoteMeta handles null existingMeta for media uploads using fallbackFileType"
  );

  // 7D. remapSettingsForNoteReplacement — lossless remapping, dedup, Scratchpad detachment, no-op
  const richSettings = {
    app_theme: "Dark",
    session_timeout_seconds: 900,
    trusted_devices: { "dev-1": { label: "Admin PC", isMobile: false, revokedAt: null } },
    admin_device_ids: ["dev-1"],
    totp: { secret: "JBSWY3DPEHPK3PXP", digits: 6, period: 30 },
    custom_templates: [{ id: "tpl-1", name: "Server", html: "<div>Host:</div>" }],
    future_unknown_field: { nested: [1, 2, 3], flag: true },
    pinned_ids: ["keep-1", "old-id", "keep-2", "new-id"],
    note_tags: {
      "old-id": ["Finance", "Urgent"],
      "new-id": ["urgent", "Extra"],
      "other-id": ["Work"],
    },
    note_expiries: {
      "old-id": [{ date: "2029-01-15", label: "Passport" }],
      "other-id": [{ date: "2030-05-01", label: "License" }],
    },
    offline_cache_scope: "selected",
    offline_selected_ids: ["old-id", "keep-1", "new-id"],
    scratchpad_note_id: "old-id",
  };
  const beforeSnapshot = JSON.stringify(richSettings);

  const remappedDetach = remapSettingsForNoteReplacement(richSettings, "old-id", "new-id", {
    detachScratchpad: true,
  });
  ok(
    JSON.stringify(richSettings) === beforeSnapshot,
    "remapSettingsForNoteReplacement never mutates the input settings object"
  );
  ok(
    remappedDetach.changed === true &&
      remappedDetach.detachedScratchpad === true &&
      !("scratchpad_note_id" in remappedDetach.settings),
    "remapSettingsForNoteReplacement detaches scratchpad_note_id when detachScratchpad=true"
  );
  ok(
    JSON.stringify(remappedDetach.settings.pinned_ids) === JSON.stringify(["keep-1", "new-id", "keep-2"]) &&
      JSON.stringify(remappedDetach.settings.offline_selected_ids) === JSON.stringify(["new-id", "keep-1"]),
    "remapSettingsForNoteReplacement remaps pinned_ids and offline_selected_ids preserving order and deduplicating"
  );
  ok(
    !("old-id" in remappedDetach.settings.note_tags) &&
      JSON.stringify(remappedDetach.settings.note_tags["new-id"]) === JSON.stringify(["Finance", "Urgent", "Extra"]) &&
      JSON.stringify(remappedDetach.settings.note_tags["other-id"]) === JSON.stringify(["Work"]),
    "remapSettingsForNoteReplacement moves note_tags key and merges/deduplicates existing newId tags"
  );
  ok(
    !("old-id" in remappedDetach.settings.note_expiries) &&
      remappedDetach.settings.note_expiries["new-id"]?.[0]?.date === "2029-01-15" &&
      remappedDetach.settings.note_expiries["other-id"]?.[0]?.date === "2030-05-01",
    "remapSettingsForNoteReplacement moves note_expiries cleanly while preserving other notes"
  );
  ok(
    remappedDetach.settings.app_theme === "Dark" &&
      remappedDetach.settings.trusted_devices?.["dev-1"]?.label === "Admin PC" &&
      JSON.stringify(remappedDetach.settings.admin_device_ids) === JSON.stringify(["dev-1"]) &&
      remappedDetach.settings.totp?.secret === "JBSWY3DPEHPK3PXP" &&
      remappedDetach.settings.custom_templates?.length === 1 &&
      remappedDetach.settings.future_unknown_field?.flag === true,
    "remapSettingsForNoteReplacement losslessly preserves all unrelated & unknown settings keys"
  );

  const remappedKeepSp = remapSettingsForNoteReplacement(richSettings, "old-id", "new-id", {
    detachScratchpad: false,
  });
  ok(
    remappedKeepSp.changed === true &&
      remappedKeepSp.detachedScratchpad === false &&
      remappedKeepSp.settings.scratchpad_note_id === "new-id",
    "remapSettingsForNoteReplacement remaps scratchpad_note_id to newId when detachScratchpad=false"
  );

  const noopRes = remapSettingsForNoteReplacement(richSettings, "unreferenced-id", "new-id", {
    detachScratchpad: true,
  });
  ok(
    noopRes.changed === false &&
      noopRes.detachedScratchpad === false &&
      noopRes.settings.scratchpad_note_id === "old-id",
    "remapSettingsForNoteReplacement reports changed=false when oldId is unreferenced"
  );

  // 7E. isScratchpadNoteEntry detection
  ok(
    isScratchpadNoteEntry({ id: "n1", name: "Daily Inbox", meta: { FileType: "richtext" } }, { scratchpad_note_id: "n1" }) === true,
    "isScratchpadNoteEntry returns true when settings.scratchpad_note_id matches entry.id"
  );
  ok(
    isScratchpadNoteEntry({ id: "n2", name: "Scratchpad", meta: { FileType: "richtext" } }, { scratchpad_note_id: "n1" }) === false,
    "isScratchpadNoteEntry returns false for fallback name when another note is explicitly designated"
  );
  ok(
    isScratchpadNoteEntry({ id: "n2", name: "  Scratchpad ", meta: { FileType: "richtext" } }, {}) === true &&
      isScratchpadNoteEntry({ id: "n3", name: "Quick Scratchpad", meta: { FileType: "richtext" } }, null) === true,
    "isScratchpadNoteEntry detects fallback 'Scratchpad' and 'Quick Scratchpad' when scratchpad_note_id is unset"
  );
  ok(
    isScratchpadNoteEntry({ id: "n4", name: "Scratchpad", meta: { FileType: "richtext", Sensitive: "yes" } }, {}) === false &&
      isScratchpadNoteEntry({ id: "n5", name: "Scratchpad", sensitive: true, meta: { FileType: "richtext" } }, {}) === false &&
      isScratchpadNoteEntry({ id: "n6", name: "Scratchpad", meta: { FileType: "image" } }, {}) === false &&
      isScratchpadNoteEntry({ id: "n7", name: "Regular Note", meta: { FileType: "richtext" } }, {}) === false,
    "isScratchpadNoteEntry rejects sensitive notes, uploaded media, and non-scratchpad titles"
  );
  const spList = [
    { id: "sp-a", name: "Scratchpad", meta: { FileType: "richtext" } },
    { id: "sp-b", name: "Quick Scratchpad", meta: { FileType: "richtext" } },
  ];
  ok(
    isScratchpadNoteEntry(spList[0], {}, spList) === true &&
      isScratchpadNoteEntry(spList[1], {}, spList) === false,
    "isScratchpadNoteEntry prefers active 'Scratchpad' fallback over 'Quick Scratchpad' when both exist in allEntries"
  );
}

console.log(`\nSummary: ${passed} passed, ${failures} failed`);
if (failures > 0) {
  process.exit(1);
}
