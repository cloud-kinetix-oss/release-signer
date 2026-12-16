import { execFile as execFileCb, execFileSync, spawn } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { promisify } from "node:util";
import { registerCleanup } from "./cleanup.ts";
import { buildCleanChildEnv } from "./env.ts";
import { SignerRefusalError } from "./errors.ts";

const execFile = promisify(execFileCb);

// 60 minutes covers a slow Apple app notarization before DMG signing (45m CI job timeout + margin),
// while avoiding multi-hour local exposure; the keychain is also deleted immediately after DMG signing.
export const KEYCHAIN_LOCK_TIMEOUT_SECONDS = 3600;

export interface TemporaryKeychainHandle {
  readonly keychainPath: string;
  readonly identityHash: string;
  readonly identityName: string;
}

export function quoteSecurityArg(value: string): string {
  if (value.includes("\n") || value.includes("\r") || value.includes("\0")) {
    throw new SignerRefusalError("KEYCHAIN_ERROR", "keychain argument contains disallowed control characters");
  }
  return `"${value.replaceAll("\\", "\\\\").replaceAll('"', '\\"')}"`;
}

// Execute a single `security` subcommand via stdin (`security -i`) so passwords never appear in argv.
export async function runSecurityViaStdin(commandLine: string, errorMessage: string): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    const child = spawn("/usr/bin/security", ["-i"], {
      stdio: ["pipe", "ignore", "ignore"],
      env: buildCleanChildEnv(),
    });
    child.on("error", () => {
      reject(new SignerRefusalError("KEYCHAIN_ERROR", errorMessage));
    });
    child.on("close", (code) => {
      if (code !== 0) {
        reject(new SignerRefusalError("KEYCHAIN_ERROR", `${errorMessage} (exit ${code ?? "null"})`));
        return;
      }
      resolve();
    });
    child.stdin.end(`${commandLine}\n`);
  });
}

function parseKeychainList(output: string): string[] {
  const result: string[] = [];
  for (const line of output.split(/\r?\n/u)) {
    const match = /"([^"]+)"/u.exec(line.trim());
    if (match?.[1]) {
      result.push(match[1]);
    }
  }
  return result;
}

export function parseDeveloperIdIdentity(
  findIdentityOutput: string,
  teamId: string,
): { readonly identityHash: string; readonly identityName: string } {
  const teamSuffix = `(${teamId})`;
  for (const line of findIdentityOutput.split(/\r?\n/u)) {
    const match = /^\s*\d+\)\s+([0-9A-Fa-f]{40})\s+"([^"]+)"/u.exec(line);
    if (!match?.[1] || !match[2]) continue;
    const identityHash = match[1].toUpperCase();
    const identityName = match[2];
    if (identityName.startsWith("Developer ID Application:") && identityName.endsWith(teamSuffix)) {
      return { identityHash, identityName };
    }
  }
  throw new SignerRefusalError(
    "KEYCHAIN_ERROR",
    `no valid Developer ID Application identity for team ${teamId} found in temporary keychain`,
  );
}

export async function withTemporaryKeychain<T>(
  options: {
    readonly p12Buffer: Buffer;
    readonly p12Password: string;
    readonly teamId: string;
    readonly workDir: string;
    readonly keychainPath?: string | undefined;
  },
  fn: (handle: TemporaryKeychainHandle) => Promise<T>,
): Promise<T> {
  const { p12Buffer, p12Password, teamId, workDir } = options;
  const keychainPath =
    options.keychainPath ??
    path.join(workDir, `release-signer-${crypto.randomBytes(6).toString("hex")}.keychain-db`);
  const kcPassword = crypto.randomBytes(32).toString("hex");
  const cleanEnv = buildCleanChildEnv();

  const { stdout: listStdout } = await execFile("/usr/bin/security", ["list-keychains", "-d", "user"], {
    env: cleanEnv,
  });
  const originalKeychains = parseKeychainList(listStdout);
  let searchListModified = false;
  let keychainCreated = false;
  let cleanedUp = false;

  const cleanupSync = (): void => {
    if (cleanedUp) return;
    cleanedUp = true;
    if (searchListModified && originalKeychains.length > 0) {
      try {
        execFileSync("/usr/bin/security", ["list-keychains", "-d", "user", "-s", ...originalKeychains], {
          stdio: "ignore",
          env: cleanEnv,
        });
      } catch {
        // Best effort during cleanup.
      }
    }
    if (keychainCreated) {
      try {
        execFileSync("/usr/bin/security", ["delete-keychain", keychainPath], {
          stdio: "ignore",
          env: cleanEnv,
        });
      } catch {
        // Best effort during cleanup.
      }
    }
    fs.rmSync(keychainPath, { force: true });
  };

  const unregisterCleanup = registerCleanup(cleanupSync);

  try {
    await runSecurityViaStdin(
      `create-keychain -p ${quoteSecurityArg(kcPassword)} ${quoteSecurityArg(keychainPath)}`,
      "failed to create temporary keychain",
    );
    keychainCreated = true;
    fs.chmodSync(keychainPath, 0o600);

    await execFile(
      "/usr/bin/security",
      ["set-keychain-settings", "-lut", String(KEYCHAIN_LOCK_TIMEOUT_SECONDS), keychainPath],
      { env: cleanEnv },
    );

    await runSecurityViaStdin(
      `unlock-keychain -p ${quoteSecurityArg(kcPassword)} ${quoteSecurityArg(keychainPath)}`,
      "failed to unlock temporary keychain",
    );

    const p12Path = path.join(workDir, "identity.p12");
    try {
      fs.writeFileSync(p12Path, p12Buffer, { mode: 0o600 });
      // Import non-extractable (-x) and grant private-key access strictly to /usr/bin/codesign (no -A, no security).
      await runSecurityViaStdin(
        `import ${quoteSecurityArg(p12Path)} -k ${quoteSecurityArg(keychainPath)} -P ${quoteSecurityArg(p12Password)} -x -T /usr/bin/codesign`,
        "failed to import Developer ID .p12 into temporary keychain",
      );
    } finally {
      fs.rmSync(p12Path, { force: true });
    }

    await runSecurityViaStdin(
      `set-key-partition-list -S apple-tool:,apple:,codesign: -s -k ${quoteSecurityArg(kcPassword)} ${quoteSecurityArg(keychainPath)}`,
      "failed to configure partition list for temporary keychain",
    );

    try {
      await execFile(
        "/usr/bin/security",
        ["list-keychains", "-d", "user", "-s", keychainPath, ...originalKeychains],
        { env: cleanEnv },
      );
      searchListModified = true;
    } catch {
      throw new SignerRefusalError(
        "KEYCHAIN_ERROR",
        "failed to update search list for temporary keychain",
      );
    }

    const { stdout: identitiesStdout } = await execFile(
      "/usr/bin/security",
      ["find-identity", "-v", "-p", "codesigning", keychainPath],
      { env: cleanEnv },
    );
    const { identityHash, identityName } = parseDeveloperIdIdentity(identitiesStdout, teamId);

    return await fn({ keychainPath, identityHash, identityName });
  } finally {
    unregisterCleanup();
    cleanupSync();
  }
}
