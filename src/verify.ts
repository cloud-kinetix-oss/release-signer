import { execFile as execFileCb } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { promisify } from "node:util";
import type { ForkConfig } from "./allowlist.ts";
import { buildCleanChildEnv } from "./env.ts";
import { SignerRefusalError } from "./errors.ts";

const execFile = promisify(execFileCb);

const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/u;
const GIT_SHA_PATTERN = /^[0-9a-f]{40}$/u;

export interface VerifiedBundle {
  readonly appPath: string;
  readonly bundleId: string;
  readonly bundleName: string;
  readonly bundleDisplayName: string;
  readonly bundleVersion: string;
  readonly executableName: string;
  readonly executablePath: string;
  readonly iconFile: string;
}

export async function sha256File(filePath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(filePath);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("end", () => resolve(hash.digest("hex")));
    stream.on("error", reject);
  });
}

export async function sha512FileBase64(filePath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha512");
    const stream = fs.createReadStream(filePath);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("end", () => resolve(hash.digest("base64")));
    stream.on("error", reject);
  });
}

export function normalizeSha256(input: string): string {
  const trimmed = input.trim().toLowerCase();
  return trimmed.startsWith("sha256:") ? trimmed.slice("sha256:".length) : trimmed;
}

export async function verifyArchiveDigest(archivePath: string, expectedDigest: string): Promise<string> {
  if (!fs.existsSync(archivePath) || !fs.statSync(archivePath).isFile()) {
    throw new SignerRefusalError("ARCHIVE_NOT_FOUND", `archive not found: ${archivePath}`);
  }

  const expected = normalizeSha256(expectedDigest);
  if (!SHA256_HEX_PATTERN.test(expected)) {
    throw new SignerRefusalError(
      "ARCHIVE_DIGEST_MISMATCH",
      `expected SHA-256 must be 64 hex characters, got "${expectedDigest}"`,
    );
  }

  const actual = await sha256File(archivePath);
  const matches = crypto.timingSafeEqual(Buffer.from(actual, "hex"), Buffer.from(expected, "hex"));
  if (!matches) {
    throw new SignerRefusalError(
      "ARCHIVE_DIGEST_MISMATCH",
      `archive SHA-256 mismatch: expected ${expected}, got ${actual}`,
    );
  }
  return actual;
}

function buildIsolatedGitEnv(): NodeJS.ProcessEnv {
  return {
    PATH: process.env.PATH ?? "/usr/bin:/bin",
    HOME: process.env.HOME ?? "/tmp",
    GIT_TERMINAL_PROMPT: "0",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_ASKPASS: "/usr/bin/true",
  };
}

function resolveLocalGitDir(repoPath: string): string | undefined {
  if (!fs.existsSync(repoPath)) return undefined;
  const stat = fs.statSync(repoPath);
  if (!stat.isDirectory()) return undefined;

  const dotGit = path.join(repoPath, ".git");
  if (fs.existsSync(dotGit)) {
    const dotGitStat = fs.statSync(dotGit);
    if (dotGitStat.isDirectory()) return dotGit;
    if (dotGitStat.isFile()) {
      const content = fs.readFileSync(dotGit, "utf8").trim();
      const match = /^gitdir:\s*(.+)$/u.exec(content);
      if (match?.[1]) {
        return path.resolve(repoPath, match[1].trim());
      }
    }
  }

  if (fs.existsSync(path.join(repoPath, "HEAD")) && fs.existsSync(path.join(repoPath, "objects"))) {
    return repoPath;
  }
  return undefined;
}

export async function resolveTagCommit(options: {
  readonly repo: string;
  readonly tag: string;
  readonly expectedCommit?: string | undefined;
}): Promise<string> {
  const { repo, tag, expectedCommit } = options;
  const ref = `refs/tags/${tag}`;
  const peeledRef = `${ref}^{}`;

  // Use ls-remote with hooks and fsmonitor disabled so no fork code or working-tree file is read.
  let stdout: string;
  try {
    const result = await execFile(
      "git",
      [
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "ls-remote",
        "--",
        repo,
        ref,
        peeledRef,
      ],
      { env: buildIsolatedGitEnv(), maxBuffer: 1024 * 1024 },
    );
    stdout = result.stdout;
  } catch (err) {
    throw new SignerRefusalError(
      "TAG_NOT_FOUND",
      `failed to look up tag "${tag}" in "${repo}"`,
      { cause: err },
    );
  }

  let directSha: string | undefined;
  let peeledSha: string | undefined;
  for (const line of stdout.split(/\r?\n/u)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const [sha, name] = trimmed.split(/\s+/u);
    if (!sha || !GIT_SHA_PATTERN.test(sha)) continue;
    if (name === peeledRef) peeledSha = sha;
    else if (name === ref) directSha = sha;
  }

  const commitSha = peeledSha ?? directSha;
  if (!commitSha) {
    throw new SignerRefusalError("TAG_NOT_FOUND", `tag "${tag}" was not found in "${repo}"`);
  }

  const localGitDir = resolveLocalGitDir(repo);
  if (localGitDir) {
    try {
      const { stdout: objType } = await execFile(
        "git",
        [
          "--git-dir",
          localGitDir,
          "-c",
          "core.fsmonitor=false",
          "-c",
          "core.hooksPath=/dev/null",
          "cat-file",
          "-t",
          commitSha,
        ],
        { env: buildIsolatedGitEnv() },
      );
      if (objType.trim() !== "commit") {
        throw new SignerRefusalError(
          "TAG_NOT_FOUND",
          `tag "${tag}" resolved to git object type "${objType.trim()}", expected "commit"`,
        );
      }
    } catch (err) {
      if (err instanceof SignerRefusalError) throw err;
      throw new SignerRefusalError(
        "TAG_NOT_FOUND",
        `tag "${tag}" did not resolve to a valid commit in "${repo}"`,
        { cause: err },
      );
    }
  }

  if (expectedCommit !== undefined) {
    const normalizedExpected = expectedCommit.trim().toLowerCase();
    if (!GIT_SHA_PATTERN.test(normalizedExpected) || normalizedExpected !== commitSha) {
      throw new SignerRefusalError(
        "TAG_COMMIT_MISMATCH",
        `tag "${tag}" resolved to ${commitSha}, expected ${expectedCommit}`,
      );
    }
  }

  return commitSha;
}

export async function inspectArchiveEntries(archivePath: string): Promise<string[]> {
  let stdout: string;
  try {
    const result = await execFile("/usr/bin/unzip", ["-Z1", archivePath], {
      maxBuffer: 32 * 1024 * 1024,
      env: buildCleanChildEnv(),
    });
    stdout = result.stdout;
  } catch (err) {
    throw new SignerRefusalError(
      "ARCHIVE_INVALID_BUNDLE",
      `failed to inspect zip archive "${archivePath}"`,
      { cause: err },
    );
  }

  const entries = stdout
    .split(/\r?\n/u)
    .filter((line) => line.length > 0);

  if (entries.length === 0) {
    throw new SignerRefusalError("ARCHIVE_INVALID_BUNDLE", "archive contains no entries");
  }

  for (const entry of entries) {
    if (entry.includes("\0") || entry.startsWith("/") || entry.startsWith("\\")) {
      throw new SignerRefusalError("ARCHIVE_UNSAFE_PATH", `refusing unsafe archive entry: ${entry}`);
    }
    const parts = entry.split(/[/\\]/u);
    if (parts.includes("..")) {
      throw new SignerRefusalError("ARCHIVE_UNSAFE_PATH", `refusing path-traversal archive entry: ${entry}`);
    }
  }

  return entries;
}

function isInsideRoot(root: string, target: string): boolean {
  const rel = path.relative(root, target);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

export function verifySymlinksContained(rootDir: string): void {
  const realRoot = fs.realpathSync(rootDir);
  const stack: string[] = [realRoot];
  const symlinkRelPaths: string[] = [];
  const allRelPaths: string[] = [];

  while (stack.length > 0) {
    const current = stack.pop();
    if (!current) continue;
    const entries = fs.readdirSync(current, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = path.join(current, entry.name);
      const relPath = path.relative(realRoot, fullPath);
      allRelPaths.push(relPath);
      if (entry.isSymbolicLink()) {
        symlinkRelPaths.push(relPath);
        const linkTarget = fs.readlinkSync(fullPath);
        const lexicalTarget = path.resolve(current, linkTarget);
        if (!isInsideRoot(realRoot, lexicalTarget)) {
          throw new SignerRefusalError(
            "BUNDLE_SYMLINK_ESCAPE",
            `symlink "${relPath}" escapes root`,
          );
        }
        if (fs.existsSync(fullPath)) {
          const resolvedTarget = fs.realpathSync(fullPath);
          if (!isInsideRoot(realRoot, resolvedTarget)) {
            throw new SignerRefusalError(
              "BUNDLE_SYMLINK_ESCAPE",
              `symlink "${relPath}" resolves outside root`,
            );
          }
        }
      } else {
        const resolvedEntry = fs.realpathSync(fullPath);
        if (!isInsideRoot(realRoot, resolvedEntry)) {
          throw new SignerRefusalError(
            "BUNDLE_SYMLINK_ESCAPE",
            `extracted entry "${relPath}" resolves outside root`,
          );
        }
        if (entry.isDirectory()) {
          stack.push(fullPath);
        }
      }
    }
  }

  for (const symRel of symlinkRelPaths) {
    const prefix = `${symRel}${path.sep}`;
    for (const entryRel of allRelPaths) {
      if (entryRel.startsWith(prefix)) {
        throw new SignerRefusalError(
          "BUNDLE_SYMLINK_ESCAPE",
          `symlink "${symRel}" is an ancestor of extracted entry "${entryRel}"`,
        );
      }
    }
  }
}

export async function extractAndVerifyBundle(options: {
  readonly archivePath: string;
  readonly extractDir: string;
  readonly fork: ForkConfig;
  readonly expectedVersion?: string | undefined;
  readonly verifyArch?: boolean | undefined;
}): Promise<VerifiedBundle> {
  const { archivePath, extractDir, fork, expectedVersion, verifyArch = true } = options;
  const cleanEnv = buildCleanChildEnv();

  await inspectArchiveEntries(archivePath);

  fs.mkdirSync(extractDir, { recursive: true, mode: 0o700 });
  try {
    await execFile("/usr/bin/ditto", ["-x", "-k", archivePath, extractDir], { env: cleanEnv });
  } catch (err) {
    throw new SignerRefusalError(
      "ARCHIVE_INVALID_BUNDLE",
      `ditto failed to extract archive "${archivePath}"`,
      { cause: err },
    );
  }

  // Walk the entire extractDir (not only the .app) to defend against local-header vs central-directory mismatches.
  verifySymlinksContained(extractDir);

  // Only the single top-level .app bundle is used; any extra fork files (e.g. decoy entitlements) are ignored.
  const topLevel = fs.readdirSync(extractDir, { withFileTypes: true });
  const appEntries = topLevel.filter(
    (entry) => entry.isDirectory() && entry.name.endsWith(".app") && entry.name !== "__MACOSX",
  );
  if (appEntries.length !== 1 || !appEntries[0]) {
    throw new SignerRefusalError(
      "ARCHIVE_INVALID_BUNDLE",
      `expected exactly one top-level .app bundle in archive, found ${appEntries.length}`,
    );
  }

  const appPath = path.join(extractDir, appEntries[0].name);
  verifySymlinksContained(appPath);

  const infoPlistPath = path.join(appPath, "Contents", "Info.plist");
  if (!fs.existsSync(infoPlistPath) || !fs.statSync(infoPlistPath).isFile()) {
    throw new SignerRefusalError("ARCHIVE_INVALID_BUNDLE", "bundle is missing Contents/Info.plist");
  }

  let plistJson: Record<string, unknown>;
  try {
    const { stdout } = await execFile(
      "/usr/bin/plutil",
      ["-convert", "json", "-o", "-", infoPlistPath],
      { env: cleanEnv },
    );
    const parsed: unknown = JSON.parse(stdout);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      throw new Error("Info.plist root is not a dictionary");
    }
    plistJson = parsed as Record<string, unknown>;
  } catch (err) {
    throw new SignerRefusalError("ARCHIVE_INVALID_BUNDLE", "failed to parse Contents/Info.plist", {
      cause: err,
    });
  }

  const bundleId = typeof plistJson.CFBundleIdentifier === "string" ? plistJson.CFBundleIdentifier : "";
  if (bundleId !== fork.bundleId) {
    throw new SignerRefusalError(
      "BUNDLE_ID_MISMATCH",
      `bundle CFBundleIdentifier "${bundleId || "<missing>"}" does not match allowlisted "${fork.bundleId}"`,
    );
  }

  const bundleVersion =
    typeof plistJson.CFBundleShortVersionString === "string"
      ? plistJson.CFBundleShortVersionString.trim()
      : "";
  if (expectedVersion && bundleVersion && bundleVersion !== expectedVersion) {
    throw new SignerRefusalError(
      "BUNDLE_VERSION_MISMATCH",
      `bundle CFBundleShortVersionString "${bundleVersion}" does not match tag version "${expectedVersion}"`,
    );
  }

  const executableName =
    typeof plistJson.CFBundleExecutable === "string" ? plistJson.CFBundleExecutable : "";
  if (!executableName || executableName.includes("/") || executableName.includes("..")) {
    throw new SignerRefusalError(
      "ARCHIVE_INVALID_BUNDLE",
      `invalid CFBundleExecutable: "${executableName}"`,
    );
  }

  const executablePath = path.join(appPath, "Contents", "MacOS", executableName);
  if (!fs.existsSync(executablePath) || !fs.statSync(executablePath).isFile()) {
    throw new SignerRefusalError(
      "ARCHIVE_INVALID_BUNDLE",
      `bundle executable not found at Contents/MacOS/${executableName}`,
    );
  }

  if (verifyArch) {
    let archs: string[];
    try {
      const { stdout } = await execFile("/usr/bin/lipo", ["-archs", executablePath], {
        env: cleanEnv,
      });
      archs = stdout.trim().split(/\s+/u).filter(Boolean);
    } catch (err) {
      throw new SignerRefusalError(
        "BUNDLE_ARCH_MISMATCH",
        `failed to inspect Mach-O architecture of ${executableName}`,
        { cause: err },
      );
    }
    if (!archs.includes(fork.arch)) {
      throw new SignerRefusalError(
        "BUNDLE_ARCH_MISMATCH",
        `executable architectures [${archs.join(", ")}] do not include allowlisted arch "${fork.arch}"`,
      );
    }
  }

  const bundleName =
    typeof plistJson.CFBundleName === "string" && plistJson.CFBundleName.length > 0
      ? plistJson.CFBundleName
      : fork.appName;
  const bundleDisplayName =
    typeof plistJson.CFBundleDisplayName === "string" ? plistJson.CFBundleDisplayName : "";
  const iconFile =
    typeof plistJson.CFBundleIconFile === "string" ? plistJson.CFBundleIconFile : "";

  return {
    appPath,
    bundleId,
    bundleName,
    bundleDisplayName,
    bundleVersion,
    executableName,
    executablePath,
    iconFile,
  };
}
