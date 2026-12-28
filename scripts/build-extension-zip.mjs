#!/usr/bin/env node
// Deterministic zero-dependency Node 22 ZIP packager for eNotesMgr Companion (MV3).
// Packages strictly runtime files from chrome-extension/ under eNotesMgr-Companion/
// into www/downloads/eNotesMgr-Companion-Chrome.zip with sorted paths, CRC-32,
// DEFLATE compression, and a fixed DOS timestamp (1980-01-01 00:00:00).

import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");
const SOURCE_DIR = path.join(REPO_ROOT, "chrome-extension");
const OUTPUT_ZIP = path.join(
  REPO_ROOT,
  "www",
  "downloads",
  "eNotesMgr-Companion-Chrome.zip"
);
const TOP_LEVEL_FOLDER = "eNotesMgr-Companion";

// Fixed DOS date/time: 1980-01-01 00:00:00 for 100% deterministic builds.
const FIXED_DOS_TIME = 0x0000;
const FIXED_DOS_DATE = 0x0021; // ((1980 - 1980) << 9) | (1 << 5) | 1

const EXCLUDED_NAMES = new Set([
  ".DS_Store",
  "Thumbs.db",
  "desktop.ini",
  ".git",
  ".gitignore",
  "node_modules",
  "CHROMEWEBSTORE.md",
]);

const EXCLUDED_EXTENSIONS = new Set([".map", ".bak", ".tmp", ".log", ".swp"]);

/**
 * Standard IEEE 802.3 CRC-32 lookup table (unsigned 32-bit).
 */
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

/**
 * Computes unsigned IEEE 802.3 CRC-32 for a Buffer.
 *
 * @param {Buffer} buf
 * @returns {number}
 */
export function computeCrc32(buf) {
  if (typeof zlib.crc32 === "function") {
    return zlib.crc32(buf) >>> 0;
  }
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * ASCII code-point comparator (locale-independent deterministic ordering).
 *
 * @param {string} a
 * @param {string} b
 * @returns {number}
 */
function asciiCompare(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

/**
 * Checks whether a relative file path inside chrome-extension/ is a clean runtime asset.
 *
 * @param {string} relPosix
 * @returns {boolean}
 */
function isIncludedRuntimePath(relPosix) {
  const segments = relPosix.split("/");
  for (const seg of segments) {
    if (!seg || seg.startsWith(".") || EXCLUDED_NAMES.has(seg)) {
      return false;
    }
  }
  const lower = relPosix.toLowerCase();
  if (lower.endsWith(".test.js") || lower.endsWith(".test.mjs") || lower.endsWith(".spec.js")) {
    return false;
  }
  const ext = path.posix.extname(lower);
  if (EXCLUDED_EXTENSIONS.has(ext)) {
    return false;
  }
  return true;
}

/**
 * Recursively collects all included runtime file paths relative to sourceDir (POSIX format).
 *
 * @param {string} sourceDir
 * @returns {string[]}
 */
export function collectRuntimeFiles(sourceDir = SOURCE_DIR) {
  const results = [];

  function walk(currentDir, relPrefix) {
    const entries = fs.readdirSync(currentDir, { withFileTypes: true });
    entries.sort((a, b) => asciiCompare(a.name, b.name));

    for (const entry of entries) {
      if (entry.name.startsWith(".") || EXCLUDED_NAMES.has(entry.name)) {
        continue;
      }
      const absPath = path.join(currentDir, entry.name);
      const relPosix = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;

      if (entry.isDirectory()) {
        walk(absPath, relPosix);
      } else if (entry.isFile() && isIncludedRuntimePath(relPosix)) {
        results.push(relPosix);
      }
    }
  }

  walk(sourceDir, "");
  results.sort(asciiCompare);
  return results;
}

/**
 * Validates manifest.json and verifies all referenced extension files exist in the file list.
 *
 * @param {string} sourceDir
 * @param {string[]} relFiles
 */
function validateManifestReferences(sourceDir, relFiles) {
  const fileSet = new Set(relFiles);
  if (!fileSet.has("manifest.json")) {
    throw new Error("chrome-extension/manifest.json is missing.");
  }

  const manifest = JSON.parse(
    fs.readFileSync(path.join(sourceDir, "manifest.json"), "utf8")
  );
  if (manifest.manifest_version !== 3) {
    throw new Error(`Expected manifest_version 3, found ${manifest.manifest_version}`);
  }

  const refs = [
    ...Object.values(manifest.icons || {}),
    ...Object.values(manifest.action?.default_icon || {}),
    manifest.action?.default_popup,
    manifest.side_panel?.default_path,
    manifest.background?.service_worker,
    ...(manifest.content_scripts || []).flatMap((cs) => [
      ...(cs.js || []),
      ...(cs.css || []),
    ]),
  ].filter(Boolean);

  for (const ref of new Set(refs)) {
    const posixRef = ref.replace(/\\/g, "/");
    if (!fileSet.has(posixRef)) {
      throw new Error(`Manifest references missing file: ${posixRef}`);
    }
  }

  return manifest;
}

/**
 * Builds a deterministic ZIP archive Buffer from sorted { zipPath, data } entries.
 *
 * @param {Array<{ zipPath: string, data: Buffer }>} entries
 * @returns {Buffer}
 */
export function createDeterministicZipBuffer(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.zipPath, "utf8");
    const isNonAscii = nameBuf.some((b) => b >= 0x80);
    const flags = isNonAscii ? 0x0800 : 0x0000;

    const uncompressed = entry.data;
    const crc = computeCrc32(uncompressed);
    const deflated = zlib.deflateRawSync(uncompressed, { level: 9 });

    // Use DEFLATE when it shrinks payload; STORE when incompressible (e.g. PNG).
    const useDeflate = deflated.length < uncompressed.length;
    const method = useDeflate ? 8 : 0;
    const payload = useDeflate ? deflated : uncompressed;

    // Local file header (30 bytes + filename)
    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0); // Local file header signature
    localHeader.writeUInt16LE(20, 4); // Version needed to extract (2.0)
    localHeader.writeUInt16LE(flags, 6); // General purpose bit flag
    localHeader.writeUInt16LE(method, 8); // Compression method
    localHeader.writeUInt16LE(FIXED_DOS_TIME, 10); // Fixed last mod time
    localHeader.writeUInt16LE(FIXED_DOS_DATE, 12); // Fixed last mod date
    localHeader.writeUInt32LE(crc, 14); // CRC-32
    localHeader.writeUInt32LE(payload.length, 18); // Compressed size
    localHeader.writeUInt32LE(uncompressed.length, 22); // Uncompressed size
    localHeader.writeUInt16LE(nameBuf.length, 26); // File name length
    localHeader.writeUInt16LE(0, 28); // Extra field length

    localParts.push(localHeader, nameBuf, payload);

    // Central directory header (46 bytes + filename)
    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0); // Central directory signature
    centralHeader.writeUInt16LE(0x0314, 4); // Version made by: Unix (3) + ZIP 2.0 (20)
    centralHeader.writeUInt16LE(20, 6); // Version needed to extract (2.0)
    centralHeader.writeUInt16LE(flags, 8); // General purpose bit flag
    centralHeader.writeUInt16LE(method, 10); // Compression method
    centralHeader.writeUInt16LE(FIXED_DOS_TIME, 12); // Fixed last mod time
    centralHeader.writeUInt16LE(FIXED_DOS_DATE, 14); // Fixed last mod date
    centralHeader.writeUInt32LE(crc, 16); // CRC-32
    centralHeader.writeUInt32LE(payload.length, 20); // Compressed size
    centralHeader.writeUInt32LE(uncompressed.length, 24); // Uncompressed size
    centralHeader.writeUInt16LE(nameBuf.length, 28); // File name length
    centralHeader.writeUInt16LE(0, 30); // Extra field length
    centralHeader.writeUInt16LE(0, 32); // File comment length
    centralHeader.writeUInt16LE(0, 34); // Disk number start
    centralHeader.writeUInt16LE(0, 36); // Internal file attributes
    centralHeader.writeUInt32LE((0o100644 << 16) >>> 0, 38); // External Unix file mode 0644
    centralHeader.writeUInt32LE(offset, 42); // Relative offset of local header

    centralParts.push(centralHeader, nameBuf);

    offset += localHeader.length + nameBuf.length + payload.length;
  }

  const centralDirBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); // End of central directory signature
  eocd.writeUInt16LE(0, 4); // Number of this disk
  eocd.writeUInt16LE(0, 6); // Disk where central directory starts
  eocd.writeUInt16LE(entries.length, 8); // Entries on this disk
  eocd.writeUInt16LE(entries.length, 10); // Total entries
  eocd.writeUInt32LE(centralDirBuf.length, 12); // Size of central directory
  eocd.writeUInt32LE(offset, 16); // Offset of central directory
  eocd.writeUInt16LE(0, 20); // ZIP comment length

  return Buffer.concat([...localParts, centralDirBuf, eocd]);
}

/**
 * Packages chrome-extension/ into www/downloads/eNotesMgr-Companion-Chrome.zip.
 */
export function buildExtensionZip({
  sourceDir = SOURCE_DIR,
  outputZip = OUTPUT_ZIP,
  topLevelFolder = TOP_LEVEL_FOLDER,
} = {}) {
  const relFiles = collectRuntimeFiles(sourceDir);
  const manifest = validateManifestReferences(sourceDir, relFiles);

  const entries = relFiles.map((relPosix) => ({
    zipPath: `${topLevelFolder}/${relPosix}`,
    data: fs.readFileSync(path.join(sourceDir, ...relPosix.split("/"))),
  }));

  const zipBuffer = createDeterministicZipBuffer(entries);
  fs.mkdirSync(path.dirname(outputZip), { recursive: true });
  fs.writeFileSync(outputZip, zipBuffer);

  return {
    outputZip,
    version: manifest.version,
    fileCount: entries.length,
    bytes: zipBuffer.length,
    files: entries.map((e) => e.zipPath),
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const summary = buildExtensionZip();
  console.log(
    `Built ${path.relative(REPO_ROOT, summary.outputZip)} (v${summary.version}, ${summary.fileCount} files, ${summary.bytes} bytes)`
  );
  for (const file of summary.files) {
    console.log(`  - ${file}`);
  }
}
