// Shared pure domain and vault URL helpers for eNotesMgr Companion (MV3 + Node 22 ESM).

export const DEFAULT_VAULT_BASE_URL = "https://ddastoor.github.io/enotesmgr/www/";
export const VAULT_URL_STORAGE_KEY = "vaultBaseUrl";
export const MUTED_DOMAINS_STORAGE_KEY = "mutedDomains";

const SUPPORTED_PROTOCOLS = new Set(["http:", "https:"]);
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1"]);

/**
 * Normalizes a configured eNotesMgr vault base URL.
 * - Empty or omitted values resolve to DEFAULT_VAULT_BASE_URL.
 * - Accepts only http: and https: URLs without embedded credentials.
 * - Strips query parameters, fragments, and trailing index.html, always ending with "/".
 * - Returns null for invalid or disallowed URLs (e.g. javascript:, chrome:, file:).
 *
 * @param {string | null | undefined} rawUrl
 * @returns {string | null}
 */
export function normalizeVaultBaseUrl(rawUrl) {
  if (rawUrl === undefined || rawUrl === null) {
    return DEFAULT_VAULT_BASE_URL;
  }
  if (typeof rawUrl !== "string") {
    return null;
  }
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return DEFAULT_VAULT_BASE_URL;
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }

  if (!SUPPORTED_PROTOCOLS.has(parsed.protocol)) {
    return null;
  }
  if (!parsed.hostname || parsed.username || parsed.password) {
    return null;
  }

  let pathname = parsed.pathname || "/";
  if (/\/index\.html?$/i.test(pathname)) {
    pathname = pathname.replace(/\/index\.html?$/i, "/");
  }
  if (!pathname.endsWith("/")) {
    pathname += "/";
  }

  return `${parsed.origin}${pathname}`;
}

/**
 * Resolves a stored or custom vault base URL, falling back to DEFAULT_VAULT_BASE_URL if invalid.
 *
 * @param {string | null | undefined} rawUrl
 * @returns {string}
 */
export function resolveVaultBaseUrl(rawUrl) {
  return normalizeVaultBaseUrl(rawUrl) || DEFAULT_VAULT_BASE_URL;
}

/**
 * Extracts a normalized raw hostname (preserving leading www.) from an http(s) URL.
 *
 * @param {string | null | undefined} url
 * @returns {string | null}
 */
export function extractRawHostname(url) {
  if (typeof url !== "string" || !url.trim()) {
    return null;
  }

  let parsed;
  try {
    parsed = new URL(url.trim());
  } catch {
    return null;
  }

  if (!SUPPORTED_PROTOCOLS.has(parsed.protocol)) {
    return null;
  }

  const host = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  return host || null;
}

/**
 * Extracts the exact origin (`protocol//host[:port]`) from an http(s) URL.
 *
 * @param {string | null | undefined} url
 * @returns {string | null}
 */
export function extractOrigin(url) {
  if (typeof url !== "string" || !url.trim()) {
    return null;
  }

  let parsed;
  try {
    parsed = new URL(url.trim());
  } catch {
    return null;
  }

  if (!SUPPORTED_PROTOCOLS.has(parsed.protocol) || !parsed.hostname) {
    return null;
  }

  return parsed.origin;
}

/**
 * Normalizes a hostname for per-site inline-suggest mute matching.
 * Lowercases, strips trailing FQDN dot, and strips leading "www." when subdomains remain.
 *
 * @param {string | null | undefined} rawHost
 * @returns {string | null}
 */
export function normalizeMuteDomain(rawHost) {
  if (typeof rawHost !== "string") {
    return null;
  }
  let host = rawHost.trim().toLowerCase().replace(/\.+$/, "");
  if (!host) {
    return null;
  }
  if (host.includes("://")) {
    host = extractRawHostname(host) || "";
  }
  if (!host || /[\s/\\?#]/.test(host)) {
    return null;
  }
  if (host.startsWith("www.") && host.slice(4).includes(".")) {
    host = host.slice(4);
  }
  return host;
}

/**
 * Checks whether a hostname is currently muted in the stored mutedDomains list.
 *
 * @param {string | null | undefined} hostname
 * @param {unknown} mutedDomains
 * @returns {boolean}
 */
export function isDomainMuted(hostname, mutedDomains) {
  const normalized = normalizeMuteDomain(hostname);
  if (!normalized || !Array.isArray(mutedDomains)) {
    return false;
  }
  return mutedDomains.some((entry) => normalizeMuteDomain(entry) === normalized);
}

/**
 * Returns true if the URL is covered by mandatory MV3 v2 host_permissions
 * (all https origins plus http localhost and http 127.0.0.1).
 *
 * @param {string | null | undefined} url
 * @returns {boolean}
 */
export function isMandatoryHostPermissionUrl(url) {
  if (typeof url !== "string" || !url.trim()) {
    return false;
  }
  let parsed;
  try {
    parsed = new URL(url.trim());
  } catch {
    return false;
  }
  if (parsed.protocol === "https:") {
    return Boolean(parsed.hostname);
  }
  if (parsed.protocol === "http:") {
    return LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
  }
  return false;
}

/**
 * Extracts a clean lookup domain from an active browser tab URL.
 * - Accepts only http: and https: URLs (returns null on chrome:, about:, file:, javascript:, etc.).
 * - Lowercases the hostname, strips trailing FQDN dot, and strips leading "www." when subdomains remain.
 *
 * @param {string | null | undefined} url
 * @returns {string | null}
 */
export function extractLookupDomain(url) {
  const rawHost = extractRawHostname(url);
  if (!rawHost) {
    return null;
  }
  return normalizeMuteDomain(rawHost);
}

/**
 * Converts an active tab URL into a Chrome MV3 per-origin host match pattern
 * suitable for chrome.permissions.request({ origins: [pattern] }).
 * - Chrome match patterns omit ports (matching all ports on that host).
 * - Accepts only http: and https: URLs; returns null otherwise.
 *
 * @param {string | null | undefined} url
 * @returns {string | null}
 */
export function toOriginPattern(url) {
  if (typeof url !== "string" || !url.trim()) {
    return null;
  }

  let parsed;
  try {
    parsed = new URL(url.trim());
  } catch {
    return null;
  }

  if (!SUPPORTED_PROTOCOLS.has(parsed.protocol)) {
    return null;
  }

  const host = parsed.hostname.toLowerCase();
  if (!host) {
    return null;
  }

  return `${parsed.protocol}//${host}/*`;
}

/**
 * Builds the client-side eNotesMgr deep-link URL for domain lookup (`#q=<domain>`).
 * Fragment parameters stay strictly client-side and are never sent to the host server.
 * - Returns null if a non-empty vaultBaseUrl is invalid or uses a disallowed scheme.
 * - Omits `#q=` when domain is empty or null.
 *
 * @param {string | null | undefined} vaultBaseUrl
 * @param {string | null | undefined} domain
 * @returns {string | null}
 */
export function buildVaultLookupUrl(vaultBaseUrl, domain) {
  const base = normalizeVaultBaseUrl(vaultBaseUrl);
  if (!base) {
    return null;
  }

  const cleanDomain = typeof domain === "string" ? domain.trim() : "";
  if (!cleanDomain) {
    return base;
  }

  return `${base}#q=${encodeURIComponent(cleanDomain)}`;
}

/**
 * Checks whether an open browser tab URL belongs to the configured eNotesMgr vault app.
 *
 * @param {string | null | undefined} tabUrl
 * @param {string | null | undefined} vaultBaseUrl
 * @returns {boolean}
 */
export function isVaultTabUrl(tabUrl, vaultBaseUrl) {
  const normalizedBase = normalizeVaultBaseUrl(vaultBaseUrl);
  if (!normalizedBase || typeof tabUrl !== "string" || !tabUrl.trim()) {
    return false;
  }

  const normalizedTab = normalizeVaultBaseUrl(tabUrl);
  if (!normalizedTab) {
    return false;
  }

  return normalizedTab === normalizedBase || normalizedTab.startsWith(normalizedBase);
}
