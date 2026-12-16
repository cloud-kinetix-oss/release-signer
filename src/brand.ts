import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { SignerRefusalError } from "./errors.ts";

export const DEFAULT_FORBIDDEN_ASSETS_PATH = path.resolve(
  import.meta.dirname,
  "..",
  "brand",
  "forbidden-assets.sha256",
);

const SHA256_LINE_PATTERN = /^([0-9a-f]{64})\s{2}(.+)$/iu;
const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/u;
const FORBIDDEN_NAME_PATTERN = /t3/iu;
const ICON_FILE_PATTERN = /\.(icns|png|ico|svg)$/iu;

export function parseForbiddenAssetHashes(
  fileText: string,
  extraHashes: readonly string[] = [],
): Map<string, string> {
  const hashes = new Map<string, string>();

  const lines = fileText.split(/\r?\n/u);
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i]?.trim() ?? "";
    if (!trimmed || trimmed.startsWith("#")) continue;
    const match = SHA256_LINE_PATTERN.exec(trimmed);
    if (!match?.[1] || !match[2]) {
      throw new SignerRefusalError(
        "ALLOWLIST_INVALID",
        `malformed forbidden-assets.sha256 entry on line ${i + 1}`,
      );
    }
    const digest = match[1].toLowerCase();
    if (!hashes.has(digest)) {
      hashes.set(digest, match[2].trim());
    }
  }

  if (hashes.size === 0) {
    throw new SignerRefusalError(
      "ALLOWLIST_INVALID",
      "forbidden-assets.sha256 contains no hashes",
    );
  }

  // Per-fork overrides may only add hashes, never remove or overwrite base entries.
  for (const extra of extraHashes) {
    const normalized = extra.trim().toLowerCase();
    if (!SHA256_HEX_PATTERN.test(normalized)) {
      throw new SignerRefusalError(
        "ALLOWLIST_INVALID",
        `invalid extra forbidden asset SHA-256: "${extra}"`,
      );
    }
    if (!hashes.has(normalized)) {
      hashes.set(normalized, `allowlist-extra:${normalized.slice(0, 12)}`);
    }
  }

  return hashes;
}

export function loadForbiddenAssetHashes(
  filePath = DEFAULT_FORBIDDEN_ASSETS_PATH,
  extraHashes: readonly string[] = [],
): Map<string, string> {
  if (!fs.existsSync(filePath)) {
    throw new SignerRefusalError(
      "ALLOWLIST_INVALID",
      `forbidden brand asset hash file not found: ${filePath}`,
    );
  }
  return parseForbiddenAssetHashes(fs.readFileSync(filePath, "utf8"), extraHashes);
}

export function extractIcnsChunkPayloads(
  buf: Buffer,
): Array<{ readonly type: string; readonly payload: Buffer }> {
  if (buf.length < 8 || buf.subarray(0, 4).toString("ascii") !== "icns") {
    return [];
  }
  const chunks: Array<{ readonly type: string; readonly payload: Buffer }> = [];
  let offset = 8;
  while (offset + 8 <= buf.length) {
    const type = buf.subarray(offset, offset + 4).toString("ascii");
    const length = buf.readUInt32BE(offset + 4);
    if (length < 8 || offset + length > buf.length) break;
    chunks.push({ type, payload: buf.subarray(offset + 8, offset + length) });
    offset += length;
  }
  return chunks;
}

function sha256Buffer(buf: Buffer): string {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function collectResourceIconFiles(appPath: string, iconFile: string): string[] {
  const resourcesDir = path.join(appPath, "Contents", "Resources");
  if (!fs.existsSync(resourcesDir) || !fs.statSync(resourcesDir).isDirectory()) {
    return [];
  }

  const found = new Set<string>();

  if (iconFile.trim().length > 0 && !iconFile.includes("/") && !iconFile.includes("..")) {
    const candidates = [
      path.join(resourcesDir, iconFile),
      ...(iconFile.toLowerCase().endsWith(".icns") ? [] : [path.join(resourcesDir, `${iconFile}.icns`)]),
    ];
    for (const candidate of candidates) {
      if (fs.existsSync(candidate) && fs.lstatSync(candidate).isFile()) {
        found.add(candidate);
      }
    }
  }

  const stack: string[] = [resourcesDir];
  while (stack.length > 0) {
    const current = stack.pop();
    if (!current) continue;
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const fullPath = path.join(current, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        stack.push(fullPath);
      } else if (entry.isFile() && ICON_FILE_PATTERN.test(entry.name)) {
        found.add(fullPath);
      }
    }
  }

  return [...found].sort((a, b) => a.localeCompare(b));
}

export function verifyNoBrandMarks(options: {
  readonly appPath: string;
  readonly bundleId: string;
  readonly bundleName: string;
  readonly bundleDisplayName?: string | undefined;
  readonly executableName: string;
  readonly iconFile?: string | undefined;
  readonly forbiddenHashes: ReadonlyMap<string, string>;
}): void {
  const violations: string[] = [];

  const bundleDirName = path.basename(options.appPath);
  const nameFields: Array<[string, string | undefined]> = [
    ["bundle directory", bundleDirName],
    ["CFBundleName", options.bundleName],
    ["CFBundleDisplayName", options.bundleDisplayName],
    ["CFBundleExecutable", options.executableName],
    ["CFBundleIdentifier", options.bundleId],
  ];

  for (const [field, value] of nameFields) {
    if (value && FORBIDDEN_NAME_PATTERN.test(value)) {
      violations.push(`${field} "${value}" contains forbidden brand mark "T3"`);
    }
  }

  const iconFiles = collectResourceIconFiles(options.appPath, options.iconFile ?? "");
  for (const filePath of iconFiles) {
    const relPath = path.relative(options.appPath, filePath);
    const bytes = fs.readFileSync(filePath);
    const digest = sha256Buffer(bytes);
    const matchedLabel = options.forbiddenHashes.get(digest);
    if (matchedLabel) {
      violations.push(`${relPath} matches forbidden upstream brand asset "${matchedLabel}" (${digest})`);
      continue;
    }

    if (filePath.toLowerCase().endsWith(".icns") || bytes.subarray(0, 4).toString("ascii") === "icns") {
      for (const chunk of extractIcnsChunkPayloads(bytes)) {
        const chunkDigest = sha256Buffer(chunk.payload);
        const chunkMatch = options.forbiddenHashes.get(chunkDigest);
        if (chunkMatch) {
          violations.push(
            `${relPath} (icns chunk ${chunk.type}) matches forbidden upstream brand asset "${chunkMatch}" (${chunkDigest})`,
          );
          break;
        }
      }
    }
  }

  if (violations.length > 0) {
    throw new SignerRefusalError("BRAND_MARKS_PRESENT", violations.join("; "));
  }
}
