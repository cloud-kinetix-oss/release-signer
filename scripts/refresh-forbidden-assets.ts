#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { parseArgs } from "node:util";

const REPO_ROOT = path.resolve(import.meta.dirname, "..");
const DEFAULT_OUT = path.join(REPO_ROOT, "brand", "forbidden-assets.sha256");
const ASSET_EXT_PATTERN = /\.(png|svg|ico|icns)$/iu;
const MACOS_ICON_PNG_PATTERN = /-macos-1024\.png$/iu;

function sha256(buf: Buffer): string {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function extractIcnsChunks(buf: Buffer): Array<{ readonly type: string; readonly payload: Buffer }> {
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

function deriveMacIconHashes(
  pngBytes: Buffer,
  assetPath: string,
): Array<{ readonly hash: string; readonly label: string }> {
  if (!fs.existsSync("/usr/bin/sips") || !fs.existsSync("/usr/bin/iconutil")) {
    return [];
  }

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rs-refresh-icons-"));
  try {
    const srcPng = path.join(tmp, "source.png");
    fs.writeFileSync(srcPng, pngBytes);

    const icon512Path = path.join(tmp, "icon-512.png");
    execFileSync("/usr/bin/sips", ["-z", "512", "512", srcPng, "--out", icon512Path], {
      stdio: "ignore",
    });

    const iconsetDir = path.join(tmp, "icon.iconset");
    fs.mkdirSync(iconsetDir);
    for (const size of [16, 32, 128, 256, 512]) {
      execFileSync(
        "/usr/bin/sips",
        ["-z", String(size), String(size), srcPng, "--out", path.join(iconsetDir, `icon_${size}x${size}.png`)],
        { stdio: "ignore" },
      );
      const retina = size * 2;
      execFileSync(
        "/usr/bin/sips",
        [
          "-z",
          String(retina),
          String(retina),
          srcPng,
          "--out",
          path.join(iconsetDir, `icon_${size}x${size}@2x.png`),
        ],
        { stdio: "ignore" },
      );
    }

    const icnsPath = path.join(tmp, "icon.icns");
    execFileSync("/usr/bin/iconutil", ["-c", "icns", iconsetDir, "-o", icnsPath], {
      stdio: "ignore",
    });

    const icnsBytes = fs.readFileSync(icnsPath);
    const results: Array<{ readonly hash: string; readonly label: string }> = [
      { hash: sha256(icnsBytes), label: `derived:${assetPath}#icns` },
      { hash: sha256(fs.readFileSync(icon512Path)), label: `derived:${assetPath}#512px` },
    ];

    for (const chunk of extractIcnsChunks(icnsBytes)) {
      if (chunk.type === "ic10" || chunk.type === "ic09") {
        results.push({
          hash: sha256(chunk.payload),
          label: `derived:${assetPath}#icns-${chunk.type}`,
        });
      }
    }
    return results;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function main(): void {
  const { values } = parseArgs({
    strict: true,
    allowPositionals: false,
    options: {
      repo: { type: "string" },
      ref: { type: "string", default: "v0.1.16" },
      out: { type: "string", default: DEFAULT_OUT },
    },
  });

  if (!values.repo) {
    console.error(
      "Usage: node scripts/refresh-forbidden-assets.ts --repo <path-to-git-repo> [--ref v0.1.16] [--out brand/forbidden-assets.sha256]",
    );
    process.exitCode = 1;
    return;
  }

  const repoPath = path.resolve(values.repo);
  const ref = values.ref;
  const outPath = path.resolve(values.out);

  // Read blobs directly from git history; never touch or build inside the source checkout.
  const listStdout = execFileSync(
    "git",
    ["-C", repoPath, "ls-tree", "-r", "--name-only", ref, "assets/"],
    { encoding: "utf8" },
  );
  const assetPaths = listStdout
    .split(/\r?\n/u)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && ASSET_EXT_PATTERN.test(line))
    .sort((a, b) => a.localeCompare(b));

  if (assetPaths.length === 0) {
    throw new Error(`No brand assets found under assets/ at ref "${ref}" in ${repoPath}`);
  }

  const entries: Array<{ readonly hash: string; readonly label: string }> = [];
  const seenHashes = new Set<string>();
  const addEntry = (hash: string, label: string): void => {
    if (seenHashes.has(hash)) return;
    seenHashes.add(hash);
    entries.push({ hash, label });
  };

  for (const assetPath of assetPaths) {
    const bytes = execFileSync("git", ["-C", repoPath, "show", `${ref}:${assetPath}`], {
      maxBuffer: 32 * 1024 * 1024,
    });
    addEntry(sha256(bytes), assetPath);

    if (MACOS_ICON_PNG_PATTERN.test(assetPath)) {
      for (const derived of deriveMacIconHashes(bytes, assetPath)) {
        addEntry(derived.hash, derived.label);
      }
    }
  }

  const lines = [
    `# Forbidden upstream T3 Code brand asset SHA-256 digests (ref: ${ref})`,
    "# Generated with: node scripts/refresh-forbidden-assets.ts --repo <upstream-repo> --ref v0.1.16",
    "# Includes raw upstream assets/ files plus deterministic macOS .icns and 512px icons derived from *-macos-1024.png.",
    ...entries.map((e) => `${e.hash}  ${e.label}`),
    "",
  ];

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, lines.join("\n"), "utf8");
  console.log(`Wrote ${entries.length} forbidden brand asset hashes to ${outPath}`);
}

main();
