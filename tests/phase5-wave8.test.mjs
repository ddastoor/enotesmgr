// Phase 5 Wave 8 exhaustive unit, adversarial parser, extension bridge security,
// MV3 static audit, and pure-Node ZIP byte-parity test suite (Node 22, zero DOM).
//
// Sections:
//   1. Domain Parsing, Public Suffixes & Anti-Phishing (www/js/lib/loginParser.js)
//   2. Multi-Login Free-Flowing Extractor & Lossless Template Converter (www/js/lib/loginParser.js)
//   3. Companion Extension Bridge Security, Nonce, Origin & Race Conditions (www/js/lib/extensionBridge.js)
//   4. Extension MV3 Security Audit, Pure-Node ZIP Parser, Byte-Parity & Branding Guardrail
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
  extractAllLoginsFromHtml,
  isAlreadyStructuredLogin,
  buildLoginConversionPlan,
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
const {
  collectRuntimeFiles,
  createDeterministicZipBuffer,
  computeCrc32,
} = await imp("scripts/build-extension-zip.mjs");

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

    // 3B. Zero-Secret Metadata Invariant on ENTIRE serialized QUERY_MATCHES_RESULT
    const serializedQueryResult = JSON.stringify(qPayload);
    ok(
      !serializedQueryResult.includes(HDFC_PASS) &&
        !serializedQueryResult.includes(UNLOCKED_SENS_PASS) &&
        !serializedQueryResult.includes(LOCKED_SENS_PASS) &&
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
  ok(manifest.version === "2.0.0", `manifest.json: version === "2.0.0" (got ${manifest.version})`);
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

console.log(`\nSummary: ${passed} passed, ${failures} failed`);
if (failures > 0) {
  process.exit(1);
}
