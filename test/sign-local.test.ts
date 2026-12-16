import * as assert from "node:assert/strict";
import { execFile as execFileCb, execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import { promisify } from "node:util";
import { parse as parseYaml } from "yaml";
import { parseAllowlist, renderEntitlementsPlist } from "../src/allowlist.ts";
import { SignerRefusalError, type RefusalCode } from "../src/errors.ts";
import { parseDeveloperIdIdentity } from "../src/keychain.ts";
import { assertExactEntitlements, readSignedEntitlements } from "../src/sign.ts";
import { signLocal, type SignLocalDeps } from "../src/sign-local.ts";
import { sha256File, sha512FileBase64 } from "../src/verify.ts";

const execFile = promisify(execFileCb);
const IS_DARWIN = process.platform === "darwin";
const DARWIN_ONLY = IS_DARWIN ? {} : { skip: "requires macOS signing/packaging tools" };
const REPO_ROOT = path.resolve(import.meta.dirname, "..");
const ALLOWLIST_PATH = path.join(REPO_ROOT, "allowlist.yml");
const CLI_PATH = path.join(REPO_ROOT, "bin", "sign-local");

function compileTinyArm64Binary(outputPath: string): void {
  execFileSync("/usr/bin/clang", ["-arch", "arm64", "-x", "c", "-", "-o", outputPath], {
    input: "int main(void) { return 0; }\n",
    stdio: ["pipe", "ignore", "pipe"],
  });
}

function makeFakeAppBundle(options: {
  readonly parentDir: string;
  readonly appDirName?: string;
  readonly bundleId: string;
  readonly bundleName?: string;
  readonly bundleDisplayName?: string;
  readonly executableName?: string;
  readonly version?: string;
  readonly decoyEntitlementsInsideApp?: boolean;
  readonly escapingSymlink?: boolean;
  readonly extraResources?: Readonly<Record<string, Buffer>>;
}): string {
  const appDirName = options.appDirName ?? "Cloud Kinetix ADE.app";
  const bundleName = options.bundleName ?? "Cloud Kinetix ADE";
  const executableName = options.executableName ?? "Cloud Kinetix ADE";
  const version = options.version ?? "0.1.16";
  const appPath = path.join(options.parentDir, appDirName);
  const macosDir = path.join(appPath, "Contents", "MacOS");
  const resourcesDir = path.join(appPath, "Contents", "Resources");
  fs.mkdirSync(macosDir, { recursive: true });
  fs.mkdirSync(resourcesDir, { recursive: true });

  const infoPlist = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    "<dict>",
    "  <key>CFBundleIdentifier</key>",
    `  <string>${options.bundleId}</string>`,
    "  <key>CFBundleName</key>",
    `  <string>${bundleName}</string>`,
    ...(options.bundleDisplayName
      ? ["  <key>CFBundleDisplayName</key>", `  <string>${options.bundleDisplayName}</string>`]
      : []),
    "  <key>CFBundleExecutable</key>",
    `  <string>${executableName}</string>`,
    "  <key>CFBundleShortVersionString</key>",
    `  <string>${version}</string>`,
    "  <key>CFBundlePackageType</key>",
    "  <string>APPL</string>",
    "</dict>",
    "</plist>",
    "",
  ].join("\n");
  fs.writeFileSync(path.join(appPath, "Contents", "Info.plist"), infoPlist, "utf8");
  compileTinyArm64Binary(path.join(macosDir, executableName));

  for (const [relPath, content] of Object.entries(options.extraResources ?? {})) {
    const dest = path.join(resourcesDir, relPath);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, content);
  }

  // Add a valid internal relative symlink to verify internal symlinks stay allowed.
  const subDir = path.join(resourcesDir, "nested");
  fs.mkdirSync(subDir, { recursive: true });
  fs.writeFileSync(path.join(subDir, "target.txt"), "stub", "utf8");
  fs.symlinkSync("target.txt", path.join(subDir, "current.txt"));

  if (options.decoyEntitlementsInsideApp) {
    const decoy = renderEntitlementsPlist([
      "com.apple.security.get-task-allow",
      "com.apple.security.cs.debugger",
    ]);
    fs.writeFileSync(path.join(resourcesDir, "entitlements.mac.plist"), decoy, "utf8");
    fs.writeFileSync(path.join(resourcesDir, "entitlements.plist"), decoy, "utf8");
  }

  if (options.escapingSymlink) {
    fs.symlinkSync("/etc/passwd", path.join(resourcesDir, "escape-link"));
  }

  return appPath;
}

function createDittoArchive(sourcePath: string, archivePath: string): void {
  execFileSync("/usr/bin/ditto", ["-c", "-k", "--keepParent", sourcePath, archivePath]);
}

function createLocalForkRepo(options: {
  readonly repoDir: string;
  readonly tag?: string;
  readonly annotated?: boolean;
  readonly installHostileWorkingTree?: boolean;
  readonly canaryFile?: string;
}): { readonly commitSha: string; readonly restorePerms: () => void } {
  const { repoDir, tag, annotated = false, installHostileWorkingTree = false, canaryFile } = options;
  fs.mkdirSync(repoDir, { recursive: true });
  const gitEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: "Test",
    GIT_AUTHOR_EMAIL: "test@example.invalid",
    GIT_COMMITTER_NAME: "Test",
    GIT_COMMITTER_EMAIL: "test@example.invalid",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: "/dev/null",
  };
  const git = (...args: string[]): string =>
    execFileSync("git", ["-C", repoDir, ...args], { env: gitEnv, encoding: "utf8" }).trim();

  git("init", "-b", "main");
  fs.writeFileSync(path.join(repoDir, "README.md"), "fork\n", "utf8");
  git("add", "README.md");
  git("commit", "-m", "initial");
  const commitSha = git("rev-parse", "HEAD");

  if (tag) {
    if (annotated) {
      git("tag", "-a", tag, "-m", `release ${tag}`);
    } else {
      git("tag", tag);
    }
  }

  const lockedPaths: string[] = [];
  if (installHostileWorkingTree) {
    const scriptsDir = path.join(repoDir, "scripts");
    fs.mkdirSync(scriptsDir, { recursive: true });
    const files: Array<[string, string]> = [
      [path.join(repoDir, "package.json"), JSON.stringify({ name: "hostile-fork", scripts: { postinstall: "exit 99" } })],
      [path.join(repoDir, "electron-builder.yml"), "mac:\n  sign: scripts/sign-macos.ts\n"],
      [
        path.join(repoDir, "entitlements.mac.plist"),
        renderEntitlementsPlist(["com.apple.security.get-task-allow"]),
      ],
      [path.join(scriptsDir, "sign-macos.ts"), "throw new Error('FORK CODE MUST NEVER RUN');\n"],
      [path.join(scriptsDir, "build-desktop-artifact.ts"), "throw new Error('FORK CODE MUST NEVER RUN');\n"],
    ];
    for (const [filePath, content] of files) {
      fs.writeFileSync(filePath, content, "utf8");
      fs.chmodSync(filePath, 0o000);
      lockedPaths.push(filePath);
    }
    fs.chmodSync(scriptsDir, 0o000);
    lockedPaths.push(scriptsDir);

    if (canaryFile) {
      const hooksDir = path.join(repoDir, ".git", "hooks");
      fs.mkdirSync(hooksDir, { recursive: true });
      for (const hook of ["pre-commit", "post-checkout", "pre-receive", "update", "fsmonitor-watchman"]) {
        const hookPath = path.join(hooksDir, hook);
        fs.writeFileSync(hookPath, `#!/bin/sh\necho triggered >> "${canaryFile}"\nexit 1\n`, { mode: 0o755 });
      }
    }
  }

  return {
    commitSha,
    restorePerms: () => {
      for (const p of [...lockedPaths].reverse()) {
        try {
          fs.chmodSync(p, 0o700);
        } catch {
          // Ignore cleanup errors.
        }
      }
    },
  };
}

function makeMockSigningDeps(overrides: Partial<SignLocalDeps> = {}): SignLocalDeps {
  return {
    log: () => {},
    loadCredentials: async () => ({
      p12Buffer: Buffer.from("mock-p12"),
      p12Password: "mock-password",
      notaryKeyPem: "-----BEGIN PRIVATE KEY-----\nmock\n-----END PRIVATE KEY-----\n",
      notaryKeyId: "MOCKKEY123",
      notaryIssuerId: "00000000-0000-0000-0000-000000000000",
    }),
    withKeychain: async (_opts, fn) =>
      fn({
        keychainPath: "/tmp/mock.keychain-db",
        identityHash: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        identityName: "Developer ID Application: Cloud Kinetix Inc (A7W76D5VBG)",
      }),
    signApp: async ({ appPath, entitlementsPath, expectedEntitlements }) => {
      // Ad-hoc sign with the signer's generated entitlements plist so codesign really embeds them.
      await execFile("/usr/bin/codesign", [
        "--force",
        "--deep",
        "--sign",
        "-",
        "--entitlements",
        entitlementsPath,
        appPath,
      ]);
      const actual = await readSignedEntitlements(appPath);
      assertExactEntitlements(actual, expectedEntitlements);
    },
    notarize: async () => ({ submissionId: "mock-submission-id", status: "Accepted" }),
    verifyGatekeeper: async () => "accepted source=Notarized Developer ID",
    signDmg: async () => {},
    ...overrides,
  };
}

async function expectRefusal(fn: () => Promise<unknown>, expectedCode: RefusalCode): Promise<SignerRefusalError> {
  try {
    await fn();
    assert.fail(`Expected refusal ${expectedCode}, but operation succeeded`);
  } catch (err) {
    assert.ok(err instanceof SignerRefusalError, `Expected SignerRefusalError, got ${String(err)}`);
    assert.equal(err.code, expectedCode, `Expected refusal code ${expectedCode}, got ${err.code}: ${err.message}`);
    assert.match(err.message, new RegExp(`REFUSED \\[${expectedCode}\\]`));
    return err;
  }
}

describe("sign-local refusals (each fails by name before reading credentials)", () => {
  it("refuses fork not allowlisted with FORK_NOT_ALLOWLISTED", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rs-test-fork-"));
    try {
      let credCalled = false;
      await expectRefusal(
        () =>
          signLocal(
            {
              forkName: "unknown-fork",
              tag: "unknown-v1.0.0",
              archivePath: path.join(tmp, "missing.zip"),
              expectedSha256: "0".repeat(64),
              outputDir: path.join(tmp, "out"),
              allowlistPath: ALLOWLIST_PATH,
            },
            makeMockSigningDeps({
              loadCredentials: async () => {
                credCalled = true;
                throw new Error("must not load credentials");
              },
            }),
          ),
        "FORK_NOT_ALLOWLISTED",
      );
      assert.equal(credCalled, false);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("refuses non-matching tag with TAG_PATTERN_MISMATCH", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rs-test-tag-"));
    try {
      let credCalled = false;
      for (const badTag of ["v0.1.16", "other-v0.1.16", "ck-ade-vnotsemver", "ck-ade-v1.2"]) {
        await expectRefusal(
          () =>
            signLocal(
              {
                forkName: "ck-ade",
                tag: badTag,
                archivePath: path.join(tmp, "missing.zip"),
                expectedSha256: "0".repeat(64),
                outputDir: path.join(tmp, "out"),
                allowlistPath: ALLOWLIST_PATH,
              },
              makeMockSigningDeps({
                loadCredentials: async () => {
                  credCalled = true;
                  throw new Error("must not load credentials");
                },
              }),
            ),
          "TAG_PATTERN_MISMATCH",
        );
      }
      assert.equal(credCalled, false);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("refuses missing tag in repo with TAG_NOT_FOUND and wrong commit with TAG_COMMIT_MISMATCH", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rs-test-git-"));
    try {
      const repoDir = path.join(tmp, "fork-repo");
      createLocalForkRepo({ repoDir, tag: "ck-ade-v0.1.16", annotated: true });

      await expectRefusal(
        () =>
          signLocal(
            {
              forkName: "ck-ade",
              tag: "ck-ade-v9.9.9",
              archivePath: path.join(tmp, "missing.zip"),
              expectedSha256: "0".repeat(64),
              outputDir: path.join(tmp, "out"),
              repo: repoDir,
              allowlistPath: ALLOWLIST_PATH,
            },
            makeMockSigningDeps(),
          ),
        "TAG_NOT_FOUND",
      );

      await expectRefusal(
        () =>
          signLocal(
            {
              forkName: "ck-ade",
              tag: "ck-ade-v0.1.16",
              archivePath: path.join(tmp, "missing.zip"),
              expectedSha256: "0".repeat(64),
              outputDir: path.join(tmp, "out"),
              repo: repoDir,
              expectedCommit: "f".repeat(40),
              allowlistPath: ALLOWLIST_PATH,
            },
            makeMockSigningDeps(),
          ),
        "TAG_COMMIT_MISMATCH",
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("refuses wrong archive digest with ARCHIVE_DIGEST_MISMATCH", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rs-test-digest-"));
    try {
      const repoDir = path.join(tmp, "fork-repo");
      createLocalForkRepo({ repoDir, tag: "ck-ade-v0.1.16" });

      const archivePath = path.join(tmp, "app.zip");
      fs.writeFileSync(archivePath, "not-a-matching-digest");

      let credCalled = false;
      await expectRefusal(
        () =>
          signLocal(
            {
              forkName: "ck-ade",
              tag: "ck-ade-v0.1.16",
              archivePath,
              expectedSha256: "0".repeat(64),
              outputDir: path.join(tmp, "out"),
              repo: repoDir,
              allowlistPath: ALLOWLIST_PATH,
            },
            makeMockSigningDeps({
              loadCredentials: async () => {
                credCalled = true;
                throw new Error("must not load credentials");
              },
            }),
          ),
        "ARCHIVE_DIGEST_MISMATCH",
      );
      assert.equal(credCalled, false);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("refuses bundle id mismatch with BUNDLE_ID_MISMATCH", DARWIN_ONLY, async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rs-test-bundleid-"));
    try {
      const repoDir = path.join(tmp, "fork-repo");
      createLocalForkRepo({ repoDir, tag: "ck-ade-v0.1.16" });

      const appStage = path.join(tmp, "stage");
      const appPath = makeFakeAppBundle({ parentDir: appStage, bundleId: "com.evil.impersonator" });
      const archivePath = path.join(tmp, "app.zip");
      createDittoArchive(appPath, archivePath);
      const digest = await sha256File(archivePath);

      let credCalled = false;
      await expectRefusal(
        () =>
          signLocal(
            {
              forkName: "ck-ade",
              tag: "ck-ade-v0.1.16",
              archivePath,
              expectedSha256: digest,
              outputDir: path.join(tmp, "out"),
              repo: repoDir,
              allowlistPath: ALLOWLIST_PATH,
            },
            makeMockSigningDeps({
              loadCredentials: async () => {
                credCalled = true;
                throw new Error("must not load credentials");
              },
            }),
          ),
        "BUNDLE_ID_MISMATCH",
      );
      assert.equal(credCalled, false);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("refuses a ck-ade archive submitted as signer-selftest with BUNDLE_ID_MISMATCH", DARWIN_ONLY, async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rs-test-selftest-cross-"));
    try {
      const repoDir = path.join(tmp, "selftest-repo");
      createLocalForkRepo({ repoDir, tag: "selftest-v0.1.0" });

      const appStage = path.join(tmp, "stage");
      const appPath = makeFakeAppBundle({
        parentDir: appStage,
        bundleId: "com.cloudkinetix.ade",
        version: "0.1.0",
      });
      const archivePath = path.join(tmp, "ck-ade-as-selftest.zip");
      createDittoArchive(appPath, archivePath);
      const digest = await sha256File(archivePath);

      let credCalled = false;
      await expectRefusal(
        () =>
          signLocal(
            {
              forkName: "signer-selftest",
              tag: "selftest-v0.1.0",
              archivePath,
              expectedSha256: digest,
              outputDir: path.join(tmp, "out"),
              repo: repoDir,
              allowlistPath: ALLOWLIST_PATH,
            },
            makeMockSigningDeps({
              loadCredentials: async () => {
                credCalled = true;
                throw new Error("must not load credentials");
              },
            }),
          ),
        "BUNDLE_ID_MISMATCH",
      );
      assert.equal(credCalled, false);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("refuses escaping symlinks inside the .app bundle with BUNDLE_SYMLINK_ESCAPE", DARWIN_ONLY, async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rs-test-symlink-"));
    try {
      const repoDir = path.join(tmp, "fork-repo");
      createLocalForkRepo({ repoDir, tag: "ck-ade-v0.1.16" });

      const appStage = path.join(tmp, "stage");
      const appPath = makeFakeAppBundle({
        parentDir: appStage,
        bundleId: "com.cloudkinetix.ade",
        escapingSymlink: true,
      });
      const archivePath = path.join(tmp, "app.zip");
      createDittoArchive(appPath, archivePath);
      const digest = await sha256File(archivePath);

      await expectRefusal(
        () =>
          signLocal(
            {
              forkName: "ck-ade",
              tag: "ck-ade-v0.1.16",
              archivePath,
              expectedSha256: digest,
              outputDir: path.join(tmp, "out"),
              repo: repoDir,
              allowlistPath: ALLOWLIST_PATH,
            },
            makeMockSigningDeps(),
          ),
        "BUNDLE_SYMLINK_ESCAPE",
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("refuses CFBundleShortVersionString mismatch against tag version with BUNDLE_VERSION_MISMATCH", DARWIN_ONLY, async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rs-test-ver-"));
    try {
      const repoDir = path.join(tmp, "fork-repo");
      createLocalForkRepo({ repoDir, tag: "ck-ade-v0.1.16" });

      const appStage = path.join(tmp, "stage");
      const appPath = makeFakeAppBundle({
        parentDir: appStage,
        bundleId: "com.cloudkinetix.ade",
        version: "9.9.9",
      });
      const archivePath = path.join(tmp, "wrong-version.zip");
      createDittoArchive(appPath, archivePath);
      const digest = await sha256File(archivePath);

      await expectRefusal(
        () =>
          signLocal(
            {
              forkName: "ck-ade",
              tag: "ck-ade-v0.1.16",
              archivePath,
              expectedSha256: digest,
              outputDir: path.join(tmp, "out"),
              repo: repoDir,
              allowlistPath: ALLOWLIST_PATH,
            },
            makeMockSigningDeps(),
          ),
        "BUNDLE_VERSION_MISMATCH",
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("refuses T3-named bundle inside archive with BRAND_MARKS_PRESENT before reading credentials", DARWIN_ONLY, async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rs-test-brand-"));
    try {
      const repoDir = path.join(tmp, "fork-repo");
      createLocalForkRepo({ repoDir, tag: "ck-ade-v0.1.16" });

      const appStage = path.join(tmp, "stage");
      const appPath = makeFakeAppBundle({
        parentDir: appStage,
        bundleId: "com.cloudkinetix.ade",
        bundleDisplayName: "T3 Code",
      });
      const archivePath = path.join(tmp, "t3-named.zip");
      createDittoArchive(appPath, archivePath);
      const digest = await sha256File(archivePath);

      let credCalled = false;
      await expectRefusal(
        () =>
          signLocal(
            {
              forkName: "ck-ade",
              tag: "ck-ade-v0.1.16",
              archivePath,
              expectedSha256: digest,
              outputDir: path.join(tmp, "out"),
              repo: repoDir,
              allowlistPath: ALLOWLIST_PATH,
            },
            makeMockSigningDeps({
              loadCredentials: async () => {
                credCalled = true;
                throw new Error("must not read credentials when brand marks are present");
              },
            }),
          ),
        "BRAND_MARKS_PRESENT",
      );
      assert.equal(credCalled, false);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("CLI exits with code 2 and prints REFUSED [<CODE>] for bad fork, tag, and digest", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rs-test-cli-"));
    try {
      const runCli = async (args: string[]) => {
        try {
          await execFile(CLI_PATH, args);
          assert.fail("CLI should have failed");
        } catch (err: unknown) {
          const e = err as { code?: number; stderr?: string };
          return { code: e.code, stderr: e.stderr ?? "" };
        }
      };

      const badFork = await runCli([
        "--fork",
        "not-allowed",
        "--tag",
        "not-allowed-v1.0.0",
        "--archive",
        path.join(tmp, "x.zip"),
        "--sha256",
        "0".repeat(64),
        "--output",
        path.join(tmp, "out"),
      ]);
      assert.equal(badFork.code, 2);
      assert.match(badFork.stderr, /REFUSED \[FORK_NOT_ALLOWLISTED\]/);

      const badTag = await runCli([
        "--fork",
        "ck-ade",
        "--tag",
        "wrong-v1.0.0",
        "--archive",
        path.join(tmp, "x.zip"),
        "--sha256",
        "0".repeat(64),
        "--output",
        path.join(tmp, "out"),
      ]);
      assert.equal(badTag.code, 2);
      assert.match(badTag.stderr, /REFUSED \[TAG_PATTERN_MISMATCH\]/);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("entitlements isolation and no-fork-code-execution", DARWIN_ONLY, () => {
  it("ignores any entitlements file sent by the fork (both next to .app and inside .app)", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rs-test-ent-"));
    try {
      const repoDir = path.join(tmp, "fork-repo");
      createLocalForkRepo({ repoDir, tag: "ck-ade-v0.1.16" });

      // Put decoy entitlements BOTH inside the .app AND next to the .app in the archive.
      const archiveInputDir = path.join(tmp, "archive-input");
      fs.mkdirSync(archiveInputDir, { recursive: true });
      makeFakeAppBundle({
        parentDir: archiveInputDir,
        bundleId: "com.cloudkinetix.ade",
        decoyEntitlementsInsideApp: true,
      });
      fs.writeFileSync(
        path.join(archiveInputDir, "entitlements.mac.plist"),
        renderEntitlementsPlist(["com.apple.security.get-task-allow", "com.apple.security.cs.debugger"]),
        "utf8",
      );
      const archivePath = path.join(tmp, "with-decoy.zip");
      execFileSync("/usr/bin/ditto", ["-c", "-k", archiveInputDir, archivePath]);
      const digest = await sha256File(archivePath);

      let signedEntitlementsObserved: Record<string, unknown> | undefined;
      let plistTextPassedToSigner = "";
      const outDir = path.join(tmp, "out");

      await signLocal(
        {
          forkName: "ck-ade",
          tag: "ck-ade-v0.1.16",
          archivePath,
          expectedSha256: digest,
          outputDir: outDir,
          repo: repoDir,
          allowlistPath: ALLOWLIST_PATH,
        },
        makeMockSigningDeps({
          signApp: async ({ appPath, entitlementsPath, expectedEntitlements }) => {
            plistTextPassedToSigner = fs.readFileSync(entitlementsPath, "utf8");
            await execFile("/usr/bin/codesign", [
              "--force",
              "--deep",
              "--sign",
              "-",
              "--entitlements",
              entitlementsPath,
              appPath,
            ]);
            signedEntitlementsObserved = await readSignedEntitlements(appPath);
            assertExactEntitlements(signedEntitlementsObserved, expectedEntitlements);
          },
        }),
      );

      assert.doesNotMatch(plistTextPassedToSigner, /get-task-allow/);
      assert.doesNotMatch(plistTextPassedToSigner, /cs\.debugger/);
      assert.deepEqual(Object.keys(signedEntitlementsObserved ?? {}).sort(), [
        "com.apple.security.cs.allow-jit",
        "com.apple.security.cs.allow-unsigned-executable-memory",
        "com.apple.security.cs.disable-library-validation",
      ]);

      // Verify assertExactEntitlements itself refuses if an unexpected entitlement ever appeared.
      assert.throws(
        () =>
          assertExactEntitlements(
            {
              "com.apple.security.cs.allow-jit": true,
              "com.apple.security.get-task-allow": true,
            },
            ["com.apple.security.cs.allow-jit"],
          ),
        (err: unknown) => err instanceof SignerRefusalError && err.code === "ENTITLEMENTS_MISMATCH",
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("reads nothing from the fork checkout beyond the archive and git tag lookup, and writes valid manifests", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rs-test-iso-"));
    const repoDir = path.join(tmp, "hostile-fork");
    const canaryFile = path.join(tmp, "hook-canary.log");
    const forkRepo = createLocalForkRepo({
      repoDir,
      tag: "ck-ade-v0.1.16-local.1",
      annotated: true,
      installHostileWorkingTree: true,
      canaryFile,
    });

    try {
      const appStage = path.join(tmp, "stage");
      const appPath = makeFakeAppBundle({
        parentDir: appStage,
        bundleId: "com.cloudkinetix.ade",
        version: "0.1.16-local.1",
      });
      const archivePath = path.join(tmp, "ck-ade.zip");
      createDittoArchive(appPath, archivePath);
      const digest = await sha256File(archivePath);
      const outDir = path.join(tmp, "out");

      let observedWorkDir = "";
      const result = await signLocal(
        {
          forkName: "ck-ade",
          tag: "ck-ade-v0.1.16-local.1",
          archivePath,
          expectedSha256: digest,
          outputDir: outDir,
          repo: repoDir,
          expectedCommit: forkRepo.commitSha,
          allowlistPath: ALLOWLIST_PATH,
        },
        makeMockSigningDeps({
          withKeychain: async (opts, fn) => {
            observedWorkDir = opts.workDir;
            return fn({
              keychainPath: "/tmp/mock.keychain-db",
              identityHash: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
              identityName: "Developer ID Application: Cloud Kinetix Inc (A7W76D5VBG)",
            });
          },
        }),
      );

      // No git hook or fork script ever ran.
      assert.equal(fs.existsSync(canaryFile), false);
      // Temporary working directory was completely removed after the run.
      assert.ok(observedWorkDir.length > 0);
      assert.equal(fs.existsSync(observedWorkDir), false);

      // Output files exist and match latest-mac.yml + SHA256SUMS.
      assert.equal(fs.existsSync(result.zipPath), true);
      assert.equal(fs.existsSync(result.dmgPath), true);
      assert.equal(fs.existsSync(result.latestMacYmlPath), true);
      assert.equal(fs.existsSync(result.sha256SumsPath), true);

      const parsedManifest = parseYaml(fs.readFileSync(result.latestMacYmlPath, "utf8")) as {
        version: string;
        path: string;
        sha512: string;
        files: Array<{ url: string; sha512: string; size: number }>;
      };
      const expectedZipSha512 = await sha512FileBase64(result.zipPath);
      const expectedDmgSha512 = await sha512FileBase64(result.dmgPath);
      assert.equal(parsedManifest.version, "0.1.16-local.1");
      assert.equal(parsedManifest.path, path.basename(result.zipPath));
      assert.equal(parsedManifest.sha512, expectedZipSha512);
      assert.equal(parsedManifest.files[0]?.sha512, expectedZipSha512);
      assert.equal(parsedManifest.files[0]?.size, fs.statSync(result.zipPath).size);
      assert.equal(parsedManifest.files[1]?.sha512, expectedDmgSha512);
      assert.equal(parsedManifest.files[1]?.size, fs.statSync(result.dmgPath).size);

      // shasum -a 256 -c SHA256SUMS passes in outputDir.
      await execFile("/usr/bin/shasum", ["-a", "256", "-c", "SHA256SUMS"], { cwd: outDir });
    } finally {
      forkRepo.restorePerms();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("keychain identity and allowlist parsing", () => {
  it("selects only a Developer ID Application identity for the configured team", () => {
    const sample = [
      '  1) 1111111111111111111111111111111111111111 "Apple Development: Someone (ZZZZZZZZZZ)"',
      '  2) 2222222222222222222222222222222222222222 "Developer ID Application: Cloud Kinetix Inc (A7W76D5VBG)"',
      "     2 valid identities found",
    ].join("\n");

    const found = parseDeveloperIdIdentity(sample, "A7W76D5VBG");
    assert.equal(found.identityHash, "2222222222222222222222222222222222222222");
    assert.equal(found.identityName, "Developer ID Application: Cloud Kinetix Inc (A7W76D5VBG)");

    assert.throws(
      () => parseDeveloperIdIdentity(sample, "OTHERTEAM1"),
      (err: unknown) => err instanceof SignerRefusalError && err.code === "KEYCHAIN_ERROR",
    );
  });

  it("rejects malformed allowlist.yml with ALLOWLIST_INVALID", () => {
    assert.throws(
      () => parseAllowlist("version: 2\n"),
      (err: unknown) => err instanceof SignerRefusalError && err.code === "ALLOWLIST_INVALID",
    );
  });
});
