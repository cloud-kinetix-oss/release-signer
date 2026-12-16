import { execFile as execFileCb, spawn } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { promisify } from "node:util";
import { sign as osxSign } from "@electron/osx-sign";
import { buildCleanChildEnv, withPinnedSystemPath } from "./env.ts";
import { SignerRefusalError } from "./errors.ts";

const execFile = promisify(execFileCb);

export async function readSignedEntitlements(appPath: string): Promise<Record<string, unknown>> {
  const cleanEnv = buildCleanChildEnv();
  let xmlStdout: string;
  try {
    const result = await execFile("/usr/bin/codesign", ["-d", "--entitlements", "-", "--xml", appPath], {
      env: cleanEnv,
    });
    xmlStdout = result.stdout;
  } catch (err) {
    throw new SignerRefusalError("VERIFICATION_FAILED", `failed to inspect entitlements on ${appPath}`, {
      cause: err,
    });
  }

  if (xmlStdout.trim().length === 0) {
    return {};
  }

  const jsonText = await new Promise<string>((resolve, reject) => {
    const child = spawn("/usr/bin/plutil", ["-convert", "json", "-o", "-", "-"], {
      stdio: ["pipe", "pipe", "pipe"],
      env: cleanEnv,
    });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    child.stdout.on("data", (c: Buffer) => out.push(c));
    child.stderr.on("data", (c: Buffer) => err.push(c));
    child.on("error", reject);
    child.on("close", (code) => {
      if (code !== 0) {
        reject(new Error(`plutil exited with ${code}: ${Buffer.concat(err).toString("utf8")}`));
        return;
      }
      resolve(Buffer.concat(out).toString("utf8"));
    });
    child.stdin.end(xmlStdout);
  });

  const parsed: unknown = JSON.parse(jsonText);
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new SignerRefusalError("VERIFICATION_FAILED", "signed entitlements plist is not a dictionary");
  }
  return parsed as Record<string, unknown>;
}

export function assertExactEntitlements(
  actual: Readonly<Record<string, unknown>>,
  expectedKeys: readonly string[],
): void {
  const expectedSet = new Set(expectedKeys);
  const actualKeys = Object.keys(actual);

  for (const key of actualKeys) {
    if (!expectedSet.has(key) || actual[key] !== true) {
      throw new SignerRefusalError(
        "ENTITLEMENTS_MISMATCH",
        `signed bundle carries unexpected entitlement "${key}"=${JSON.stringify(actual[key])}`,
      );
    }
  }
  for (const key of expectedSet) {
    if (actual[key] !== true) {
      throw new SignerRefusalError(
        "ENTITLEMENTS_MISMATCH",
        `signed bundle is missing allowlisted entitlement "${key}"`,
      );
    }
  }
}

export async function signAppBundle(options: {
  readonly appPath: string;
  readonly entitlementsPath: string;
  readonly expectedEntitlements: readonly string[];
  readonly identity: string;
  readonly keychainPath: string;
}): Promise<void> {
  const { appPath, entitlementsPath, expectedEntitlements, identity, keychainPath } = options;
  const cleanEnv = buildCleanChildEnv();

  try {
    // Pin PATH to /usr/bin:/bin because @electron/osx-sign invokes bare `codesign` and `security`.
    await withPinnedSystemPath(() =>
      osxSign({
        app: appPath,
        platform: "darwin",
        type: "distribution",
        identity,
        keychain: keychainPath,
        identityValidation: true,
        // Never auto-discover provisioning profiles or mutate entitlements outside allowlist.yml.
        preAutoEntitlements: false,
        preEmbedProvisioningProfile: false,
        strictVerify: true,
        batchCodesignCalls: true,
        optionsForFile: () => ({
          entitlements: entitlementsPath,
          hardenedRuntime: true,
        }),
      }),
    );
  } catch (err) {
    throw new SignerRefusalError("SIGNING_FAILED", `failed to sign ${path.basename(appPath)}`, {
      cause: err,
    });
  }

  try {
    await execFile("/usr/bin/codesign", ["--verify", "--deep", "--strict", "--verbose=2", appPath], {
      env: cleanEnv,
    });
  } catch (err) {
    throw new SignerRefusalError("VERIFICATION_FAILED", "codesign --verify --deep --strict failed", {
      cause: err,
    });
  }

  const { stderr: dvStderr } = await execFile("/usr/bin/codesign", ["-dv", "--verbose=2", appPath], {
    env: cleanEnv,
  });
  if (!/flags=0x[0-9a-f]+\(runtime\)/iu.test(dvStderr)) {
    throw new SignerRefusalError("VERIFICATION_FAILED", "signed app is missing hardened runtime flag");
  }

  const actualEntitlements = await readSignedEntitlements(appPath);
  assertExactEntitlements(actualEntitlements, expectedEntitlements);
}

export async function withNotaryKeyFile<T>(
  options: {
    readonly workDir: string;
    readonly keyId: string;
    readonly keyPem: string;
  },
  fn: (keyPath: string) => Promise<T>,
): Promise<T> {
  const keyPath = path.join(options.workDir, `AuthKey_${options.keyId}.p8`);
  fs.writeFileSync(keyPath, options.keyPem, { mode: 0o600 });
  try {
    return await fn(keyPath);
  } finally {
    fs.rmSync(keyPath, { force: true });
  }
}

export interface NotarizationResult {
  readonly submissionId: string;
  readonly status: string;
}

export async function notarizeAndStaple(options: {
  readonly targetPath: string;
  readonly isAppBundle: boolean;
  readonly notaryKeyPath: string;
  readonly notaryKeyId: string;
  readonly notaryIssuerId: string;
  readonly workDir: string;
}): Promise<NotarizationResult> {
  const { targetPath, isAppBundle, notaryKeyPath, notaryKeyId, notaryIssuerId, workDir } = options;
  const cleanEnv = buildCleanChildEnv();

  let uploadPath = targetPath;
  let cleanupUpload = false;
  if (isAppBundle) {
    uploadPath = path.join(workDir, `notarize-${path.basename(targetPath)}.zip`);
    cleanupUpload = true;
    await execFile("/usr/bin/ditto", ["-c", "-k", "--keepParent", targetPath, uploadPath], {
      env: cleanEnv,
    });
  }

  let submissionId = "";
  let status = "";
  try {
    let stdout: string;
    try {
      const result = await execFile(
        "/usr/bin/xcrun",
        [
          "notarytool",
          "submit",
          uploadPath,
          "--key",
          notaryKeyPath,
          "--key-id",
          notaryKeyId,
          "--issuer",
          notaryIssuerId,
          "--wait",
          "--output-format",
          "json",
        ],
        { maxBuffer: 16 * 1024 * 1024, env: cleanEnv },
      );
      stdout = result.stdout;
    } catch (err) {
      throw new SignerRefusalError("NOTARIZATION_FAILED", `notarytool submit failed for ${path.basename(targetPath)}`, {
        cause: err,
      });
    }

    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(stdout) as Record<string, unknown>;
    } catch (err) {
      throw new SignerRefusalError("NOTARIZATION_FAILED", "notarytool returned non-JSON output", {
        cause: err,
      });
    }

    submissionId = typeof parsed.id === "string" ? parsed.id : "";
    status = typeof parsed.status === "string" ? parsed.status : "unknown";

    if (status !== "Accepted") {
      let logSummary = "";
      if (submissionId) {
        try {
          const { stdout: logOut } = await execFile(
            "/usr/bin/xcrun",
            [
              "notarytool",
              "log",
              submissionId,
              "--key",
              notaryKeyPath,
              "--key-id",
              notaryKeyId,
              "--issuer",
              notaryIssuerId,
            ],
            { env: cleanEnv },
          );
          logSummary = `\n${logOut.slice(0, 4000)}`;
        } catch {
          // Best effort diagnostic fetch.
        }
      }
      throw new SignerRefusalError(
        "NOTARIZATION_FAILED",
        `notarization status for ${path.basename(targetPath)} was "${status}" (id=${submissionId || "none"})${logSummary}`,
      );
    }
  } finally {
    if (cleanupUpload) {
      fs.rmSync(uploadPath, { force: true });
    }
  }

  try {
    await execFile("/usr/bin/xcrun", ["stapler", "staple", targetPath], { env: cleanEnv });
    await execFile("/usr/bin/xcrun", ["stapler", "validate", targetPath], { env: cleanEnv });
  } catch (err) {
    throw new SignerRefusalError("STAPLE_FAILED", `stapler staple/validate failed for ${path.basename(targetPath)}`, {
      cause: err,
    });
  }

  return { submissionId, status };
}

export async function verifyGatekeeperApp(appPath: string): Promise<string> {
  try {
    const { stderr } = await execFile("/usr/sbin/spctl", ["-a", "-vvv", "-t", "exec", appPath], {
      env: buildCleanChildEnv(),
    });
    if (!stderr.includes("Notarized Developer ID")) {
      throw new SignerRefusalError(
        "VERIFICATION_FAILED",
        `spctl did not report Notarized Developer ID:\n${stderr}`,
      );
    }
    return stderr.trim();
  } catch (err) {
    if (err instanceof SignerRefusalError) throw err;
    throw new SignerRefusalError("VERIFICATION_FAILED", `spctl assessment failed for ${path.basename(appPath)}`, {
      cause: err,
    });
  }
}
