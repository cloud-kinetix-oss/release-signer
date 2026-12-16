import * as assert from "node:assert/strict";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import { parseAllowlist } from "../src/allowlist.ts";
import {
  DEFAULT_FORBIDDEN_ASSETS_PATH,
  loadForbiddenAssetHashes,
  parseForbiddenAssetHashes,
  verifyNoBrandMarks,
} from "../src/brand.ts";
import { SignerRefusalError } from "../src/errors.ts";

function sha256Hex(buf: Buffer): string {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function makeMinimalIcns(chunks: ReadonlyArray<{ readonly type: string; readonly payload: Buffer }>): Buffer {
  const parts: Buffer[] = [];
  for (const chunk of chunks) {
    assert.equal(chunk.type.length, 4);
    const header = Buffer.alloc(8);
    header.write(chunk.type, 0, "ascii");
    header.writeUInt32BE(chunk.payload.length + 8, 4);
    parts.push(header, chunk.payload);
  }
  const body = Buffer.concat(parts);
  const fileHeader = Buffer.alloc(8);
  fileHeader.write("icns", 0, "ascii");
  fileHeader.writeUInt32BE(body.length + 8, 4);
  return Buffer.concat([fileHeader, body]);
}

function makeAppFixture(options: {
  readonly rootDir: string;
  readonly appDirName?: string;
  readonly resources?: Readonly<Record<string, Buffer>>;
}): string {
  const appPath = path.join(options.rootDir, options.appDirName ?? "Cloud Kinetix ADE.app");
  const resourcesDir = path.join(appPath, "Contents", "Resources");
  fs.mkdirSync(resourcesDir, { recursive: true });
  for (const [relPath, bytes] of Object.entries(options.resources ?? {})) {
    const dest = path.join(resourcesDir, relPath);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, bytes);
  }
  return appPath;
}

describe("brand mark verification (BRAND_MARKS_PRESENT)", () => {
  it("loads committed brand/forbidden-assets.sha256 with upstream v0.1.16 icons", () => {
    const hashes = loadForbiddenAssetHashes(DEFAULT_FORBIDDEN_ASSETS_PATH);
    assert.ok(hashes.size >= 35, `Expected >= 35 forbidden hashes, got ${hashes.size}`);
    assert.equal(
      hashes.get("f169d0a3bbcec493dd8aaa9e7afba6aff90b4f18c9d9b0e48c3c4d12d7c5d1e5"),
      "assets/prod/black-macos-1024.png",
    );
    assert.equal(
      hashes.get("38633099999c2b73f0865072c05d6a24ad030d01068d2e41c256c31715cda004"),
      "derived:assets/prod/black-macos-1024.png#icns",
    );
  });

  it("refuses a T3 icon (.icns, nested icon file, and embedded icns chunk) with BRAND_MARKS_PRESENT", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rs-brand-icon-"));
    try {
      const forbiddenIcnsBytes = Buffer.from("upstream-t3-icns-bytes");
      const forbiddenPngBytes = Buffer.from("upstream-t3-png-bytes");
      const hashFile = [
        `${sha256Hex(forbiddenIcnsBytes)}  derived:assets/prod/black-macos-1024.png#icns`,
        `${sha256Hex(forbiddenPngBytes)}  assets/prod/black-macos-1024.png`,
        "",
      ].join("\n");
      const forbiddenHashes = parseForbiddenAssetHashes(hashFile);

      // Case 1: Contents/Resources/icon.icns matches directly.
      const app1 = makeAppFixture({
        rootDir: path.join(tmp, "case1"),
        resources: { "icon.icns": forbiddenIcnsBytes },
      });
      assert.throws(
        () =>
          verifyNoBrandMarks({
            appPath: app1,
            bundleId: "com.cloudkinetix.ade",
            bundleName: "Cloud Kinetix ADE",
            bundleDisplayName: "Cloud Kinetix ADE",
            executableName: "Cloud Kinetix ADE",
            iconFile: "icon.icns",
            forbiddenHashes,
          }),
        (err: unknown) =>
          err instanceof SignerRefusalError &&
          err.code === "BRAND_MARKS_PRESENT" &&
          /icon\.icns/.test(err.message),
      );

      // Case 2: Nested PNG inside Contents/Resources matches a forbidden asset.
      const app2 = makeAppFixture({
        rootDir: path.join(tmp, "case2"),
        resources: { "icons/tray.png": forbiddenPngBytes },
      });
      assert.throws(
        () =>
          verifyNoBrandMarks({
            appPath: app2,
            bundleId: "com.cloudkinetix.ade",
            bundleName: "Cloud Kinetix ADE",
            executableName: "Cloud Kinetix ADE",
            forbiddenHashes,
          }),
        (err: unknown) =>
          err instanceof SignerRefusalError &&
          err.code === "BRAND_MARKS_PRESENT" &&
          /tray\.png/.test(err.message),
      );

      // Case 3: Repacked .icns carrying a forbidden PNG inside its ic10 chunk.
      const repackedIcns = makeMinimalIcns([{ type: "ic10", payload: forbiddenPngBytes }]);
      const app3 = makeAppFixture({
        rootDir: path.join(tmp, "case3"),
        resources: { "app.icns": repackedIcns },
      });
      assert.throws(
        () =>
          verifyNoBrandMarks({
            appPath: app3,
            bundleId: "com.cloudkinetix.ade",
            bundleName: "Cloud Kinetix ADE",
            executableName: "Cloud Kinetix ADE",
            iconFile: "app",
            forbiddenHashes,
          }),
        (err: unknown) =>
          err instanceof SignerRefusalError &&
          err.code === "BRAND_MARKS_PRESENT" &&
          /icns chunk ic10/.test(err.message),
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("refuses any bundle name, display name, executable, bundle id, or .app dir containing T3", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rs-brand-name-"));
    try {
      const forbiddenHashes = loadForbiddenAssetHashes(DEFAULT_FORBIDDEN_ASSETS_PATH);
      const cleanApp = makeAppFixture({
        rootDir: path.join(tmp, "clean"),
        resources: { "icon.icns": Buffer.from("custom-ck-icon") },
      });

      const cases: Array<{
        readonly label: string;
        readonly appPath?: string;
        readonly bundleId?: string;
        readonly bundleName?: string;
        readonly bundleDisplayName?: string;
        readonly executableName?: string;
      }> = [
        { label: "CFBundleName", bundleName: "T3 Code" },
        { label: "CFBundleDisplayName", bundleDisplayName: "T3 Code (Nightly)" },
        { label: "CFBundleExecutable", executableName: "t3code" },
        { label: "CFBundleIdentifier", bundleId: "com.t3tools.t3code" },
        {
          label: "bundle directory",
          appPath: makeAppFixture({
            rootDir: path.join(tmp, "t3dir"),
            appDirName: "T3 Code.app",
          }),
        },
      ];

      for (const tc of cases) {
        assert.throws(
          () =>
            verifyNoBrandMarks({
              appPath: tc.appPath ?? cleanApp,
              bundleId: tc.bundleId ?? "com.cloudkinetix.ade",
              bundleName: tc.bundleName ?? "Cloud Kinetix ADE",
              bundleDisplayName: tc.bundleDisplayName ?? "Cloud Kinetix ADE",
              executableName: tc.executableName ?? "Cloud Kinetix ADE",
              forbiddenHashes,
            }),
          (err: unknown) =>
            err instanceof SignerRefusalError &&
            err.code === "BRAND_MARKS_PRESENT" &&
            err.message.includes(tc.label),
          `Expected BRAND_MARKS_PRESENT for ${tc.label}`,
        );
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("allows a clean fixture with custom icons and non-T3 bundle metadata", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rs-brand-clean-"));
    try {
      const forbiddenHashes = loadForbiddenAssetHashes(DEFAULT_FORBIDDEN_ASSETS_PATH);
      const customIcns = makeMinimalIcns([{ type: "ic10", payload: Buffer.from("cloud-kinetix-custom-png") }]);
      const appPath = makeAppFixture({
        rootDir: tmp,
        resources: {
          "icon.icns": customIcns,
          "icon.png": Buffer.from("cloud-kinetix-custom-512"),
        },
      });

      verifyNoBrandMarks({
        appPath,
        bundleId: "com.cloudkinetix.ade",
        bundleName: "Cloud Kinetix ADE",
        bundleDisplayName: "Cloud Kinetix ADE",
        executableName: "Cloud Kinetix ADE",
        iconFile: "icon.icns",
        forbiddenHashes,
      });
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("allows per-fork allowlist overrides only to add hashes, never remove base hashes", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rs-brand-override-"));
    try {
      const extraIconBytes = Buffer.from("fork-specific-forbidden-logo");
      const extraHash = sha256Hex(extraIconBytes);

      const validYaml = [
        "version: 1",
        "teamId: A7W76D5VBG",
        "passPrefix: cloud-kinetix-oss/apple",
        "forks:",
        "  ck-ade:",
        "    repo: cloud-kinetix-oss/ck-ade",
        "    bundleId: com.cloudkinetix.ade",
        "    appName: Cloud Kinetix ADE",
        "    artifactPrefix: Cloud-Kinetix-ADE",
        "    arch: arm64",
        '    tagPattern: "ck-ade-v*"',
        '    tagPrefix: "ck-ade-v"',
        "    releaseWorkflow: .github/workflows/release-mac.yml",
        "    artifactName: unsigned-app-mac-arm64",
        "    entitlements:",
        "      - com.apple.security.cs.allow-jit",
        "    extraForbiddenAssetHashes:",
        `      - ${extraHash}`,
        "    passkeyProvisioningProfile: null",
        "",
      ].join("\n");

      const allowlist = parseAllowlist(validYaml);
      const fork = allowlist.forks["ck-ade"]!;
      const merged = loadForbiddenAssetHashes(DEFAULT_FORBIDDEN_ASSETS_PATH, fork.extraForbiddenAssetHashes);

      // Base hash is still present AND extra hash was added.
      assert.equal(merged.has("f169d0a3bbcec493dd8aaa9e7afba6aff90b4f18c9d9b0e48c3c4d12d7c5d1e5"), true);
      assert.equal(merged.has(extraHash), true);

      const appPath = makeAppFixture({
        rootDir: tmp,
        resources: { "extra.png": extraIconBytes },
      });
      assert.throws(
        () =>
          verifyNoBrandMarks({
            appPath,
            bundleId: "com.cloudkinetix.ade",
            bundleName: "Cloud Kinetix ADE",
            executableName: "Cloud Kinetix ADE",
            forbiddenHashes: merged,
          }),
        (err: unknown) => err instanceof SignerRefusalError && err.code === "BRAND_MARKS_PRESENT",
      );

      // Removal/bypass keys or negated hashes in allowlist.yml are refused.
      for (const badField of [
        "    removeForbiddenAssetHashes:\n      - f169d0a3bbcec493dd8aaa9e7afba6aff90b4f18c9d9b0e48c3c4d12d7c5d1e5",
        "    allowBrandMarks: true",
        "    extraForbiddenAssetHashes:\n      - '!f169d0a3bbcec493dd8aaa9e7afba6aff90b4f18c9d9b0e48c3c4d12d7c5d1e5'",
      ]) {
        const badYaml = validYaml.replace(
          `    extraForbiddenAssetHashes:\n      - ${extraHash}`,
          badField,
        );
        assert.throws(
          () => parseAllowlist(badYaml),
          (err: unknown) => err instanceof SignerRefusalError && err.code === "ALLOWLIST_INVALID",
        );
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
