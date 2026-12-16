import { execFile as execFileCb, execFileSync } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { promisify } from "node:util";
import { SignerRefusalError } from "./errors.ts";

const execFile = promisify(execFileCb);

export interface TemporaryKeychainHandle {
  readonly keychainPath: string;
  readonly identityHash: string;
  readonly identityName: string;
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

  const { stdout: listStdout } = await execFile("/usr/bin/security", ["list-keychains", "-d", "user"]);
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
        });
      } catch {
        // Best effort during cleanup.
      }
    }
    if (keychainCreated) {
      try {
        execFileSync("/usr/bin/security", ["delete-keychain", keychainPath], { stdio: "ignore" });
      } catch {
        // Best effort during cleanup.
      }
    }
    fs.rmSync(keychainPath, { force: true });
  };

  const onSignal = (signal: NodeJS.Signals): void => {
    cleanupSync();
    process.exit(signal === "SIGINT" ? 130 : 143);
  };
  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);

  try {
    try {
      await execFile("/usr/bin/security", ["create-keychain", "-p", kcPassword, keychainPath]);
      keychainCreated = true;
      fs.chmodSync(keychainPath, 0o600);
      await execFile("/usr/bin/security", ["set-keychain-settings", "-lut", "21600", keychainPath]);
      await execFile("/usr/bin/security", ["unlock-keychain", "-p", kcPassword, keychainPath]);
    } catch (err) {
      throw new SignerRefusalError("KEYCHAIN_ERROR", "failed to initialize temporary keychain", {
        cause: err,
      });
    }

    const p12Path = path.join(workDir, "identity.p12");
    try {
      fs.writeFileSync(p12Path, p12Buffer, { mode: 0o600 });
      await execFile("/usr/bin/security", [
        "import",
        p12Path,
        "-k",
        keychainPath,
        "-P",
        p12Password,
        "-T",
        "/usr/bin/codesign",
        "-T",
        "/usr/bin/security",
        "-A",
      ]);
    } catch {
      // Never wrap the underlying error verbatim so the -P password argument cannot leak.
      throw new SignerRefusalError(
        "KEYCHAIN_ERROR",
        "failed to import Developer ID .p12 into temporary keychain",
      );
    } finally {
      fs.rmSync(p12Path, { force: true });
    }

    try {
      await execFile("/usr/bin/security", [
        "set-key-partition-list",
        "-S",
        "apple-tool:,apple:,codesign:",
        "-s",
        "-k",
        kcPassword,
        keychainPath,
      ]);
      await execFile("/usr/bin/security", [
        "list-keychains",
        "-d",
        "user",
        "-s",
        keychainPath,
        ...originalKeychains,
      ]);
      searchListModified = true;
    } catch {
      throw new SignerRefusalError(
        "KEYCHAIN_ERROR",
        "failed to configure partition list or search list for temporary keychain",
      );
    }

    const { stdout: identitiesStdout } = await execFile("/usr/bin/security", [
      "find-identity",
      "-v",
      "-p",
      "codesigning",
      keychainPath,
    ]);
    const { identityHash, identityName } = parseDeveloperIdIdentity(identitiesStdout, teamId);

    return await fn({ keychainPath, identityHash, identityName });
  } finally {
    process.off("SIGINT", onSignal);
    process.off("SIGTERM", onSignal);
    cleanupSync();
  }
}
