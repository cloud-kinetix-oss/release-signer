import * as assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import { loadCredentialsFromEnv } from "../src/credentials.ts";
import { buildCleanChildEnv, scrubSecretEnvVars, SIGNER_SECRET_ENV_NAMES } from "../src/env.ts";
import {
  KEYCHAIN_LOCK_TIMEOUT_SECONDS,
  quoteSecurityArg,
  runSecurityViaStdin,
} from "../src/keychain.ts";

const IS_DARWIN = process.platform === "darwin";
const DARWIN_ONLY = IS_DARWIN ? {} : { skip: "requires macOS security/keychain tools" };
const REPO_ROOT = path.resolve(import.meta.dirname, "..");

async function spawnAndSignal(
  script: string,
  args: readonly string[],
  signal: NodeJS.Signals,
): Promise<{ readonly code: number | null; readonly stdout: string; readonly stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["--input-type=module", "-e", script, ...args], {
      cwd: REPO_ROOT,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    let signaled = false;

    child.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf8");
      if (!signaled && stdout.includes("READY")) {
        signaled = true;
        child.kill(signal);
      }
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString("utf8");
    });
    child.on("error", reject);
    child.on("close", (code) => {
      resolve({ code, stdout, stderr });
    });
  });
}

describe("unified signal cleanup and secret env scrubbing", () => {
  it("runs registered cleanups in LIFO order on SIGTERM and SIGINT", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rs-sig-lifo-"));
    try {
      for (const [signal, expectedCode] of [
        ["SIGTERM", 143],
        ["SIGINT", 130],
      ] as const) {
        const logFile = path.join(tmp, `order-${signal}.txt`);
        const script = `
          import * as fs from "node:fs";
          import { registerCleanup } from "./src/cleanup.ts";
          const logFile = process.argv[1];
          registerCleanup(() => fs.appendFileSync(logFile, "workdir\\n"));
          registerCleanup(() => fs.appendFileSync(logFile, "keychain\\n"));
          console.log("READY");
          setInterval(() => {}, 1000);
        `;
        const res = await spawnAndSignal(script, [logFile], signal);
        assert.equal(res.code, expectedCode, `Expected exit ${expectedCode} for ${signal}, stderr=${res.stderr}`);
        assert.equal(fs.readFileSync(logFile, "utf8"), "keychain\nworkdir\n");
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("deletes a real temporary keychain and restores user search list on SIGTERM", DARWIN_ONLY, async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rs-sig-kc-"));
    const workDir = path.join(tmp, "work");
    fs.mkdirSync(workDir, { recursive: true });
    const kcPath = path.join(tmp, "ephemeral.keychain-db");
    const beforeList = execFileSync("/usr/bin/security", ["list-keychains", "-d", "user"], {
      encoding: "utf8",
    });

    try {
      const script = `
        import { execFileSync } from "node:child_process";
        import * as fs from "node:fs";
        import { registerCleanup } from "./src/cleanup.ts";
        import { quoteSecurityArg, runSecurityViaStdin } from "./src/keychain.ts";

        const workDir = process.argv[1];
        const kcPath = process.argv[2];

        const orig = execFileSync("/usr/bin/security", ["list-keychains", "-d", "user"], { encoding: "utf8" })
          .split(/\\r?\\n/)
          .map((l) => /"([^"]+)"/.exec(l.trim())?.[1])
          .filter(Boolean);

        registerCleanup(() => fs.rmSync(workDir, { recursive: true, force: true }));
        await runSecurityViaStdin(
          \`create-keychain -p \${quoteSecurityArg("test-kc-pass")} \${quoteSecurityArg(kcPath)}\`,
          "create failed",
        );
        execFileSync("/usr/bin/security", ["list-keychains", "-d", "user", "-s", kcPath, ...orig]);
        registerCleanup(() => {
          execFileSync("/usr/bin/security", ["list-keychains", "-d", "user", "-s", ...orig], { stdio: "ignore" });
          execFileSync("/usr/bin/security", ["delete-keychain", kcPath], { stdio: "ignore" });
          fs.rmSync(kcPath, { force: true });
        });
        console.log("READY");
        setInterval(() => {}, 1000);
      `;

      const res = await spawnAndSignal(script, [workDir, kcPath], "SIGTERM");
      assert.equal(res.code, 143, `stderr=${res.stderr}`);
      assert.equal(fs.existsSync(kcPath), false, "temporary keychain file must be deleted on SIGTERM");
      assert.equal(fs.existsSync(workDir), false, "workDir must be deleted on SIGTERM");

      const afterList = execFileSync("/usr/bin/security", ["list-keychains", "-d", "user"], {
        encoding: "utf8",
      });
      assert.equal(afterList.includes(kcPath), false, "temp keychain must not remain in user search list");
      assert.equal(afterList, beforeList, "user keychain search list must be restored identically");
    } finally {
      try {
        execFileSync("/usr/bin/security", ["delete-keychain", kcPath], { stdio: "ignore" });
      } catch {
        // Already deleted by SIGTERM handler.
      }
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("imports keys via stdin non-extractably (-x) and blocks security export", DARWIN_ONLY, async () => {
    assert.equal(KEYCHAIN_LOCK_TIMEOUT_SECONDS, 3600);
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rs-kc-nonextract-"));
    const kcPath = path.join(tmp, "nonextract.keychain-db");
    const p12Path = path.join(tmp, "id.p12");
    try {
      execFileSync("/usr/bin/openssl", [
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        path.join(tmp, "k.pem"),
        "-out",
        path.join(tmp, "c.pem"),
        "-days",
        "1",
        "-subj",
        "/CN=Test Signer (TEST123456)",
      ], { stdio: "ignore" });
      execFileSync("/usr/bin/openssl", [
        "pkcs12",
        "-export",
        "-inkey",
        path.join(tmp, "k.pem"),
        "-in",
        path.join(tmp, "c.pem"),
        "-out",
        p12Path,
        "-passout",
        "pass:p12-secret-pass",
      ], { stdio: "ignore" });

      await runSecurityViaStdin(
        `create-keychain -p ${quoteSecurityArg("kc-secret-pass")} ${quoteSecurityArg(kcPath)}`,
        "create failed",
      );
      await runSecurityViaStdin(
        `unlock-keychain -p ${quoteSecurityArg("kc-secret-pass")} ${quoteSecurityArg(kcPath)}`,
        "unlock failed",
      );
      await runSecurityViaStdin(
        `import ${quoteSecurityArg(p12Path)} -k ${quoteSecurityArg(kcPath)} -P ${quoteSecurityArg("p12-secret-pass")} -x -T /usr/bin/codesign`,
        "import failed",
      );

      assert.throws(() => {
        execFileSync("/usr/bin/security", [
          "export",
          "-k",
          kcPath,
          "-t",
          "identities",
          "-f",
          "pkcs12",
          "-P",
          "outpass",
          "-o",
          path.join(tmp, "stolen.p12"),
        ], { stdio: "pipe" });
      });
      assert.equal(fs.existsSync(path.join(tmp, "stolen.p12")), false);
    } finally {
      try {
        execFileSync("/usr/bin/security", ["delete-keychain", kcPath], { stdio: "ignore" });
      } catch {
        // Ignore cleanup errors.
      }
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("scrubs signing secrets from env after loadCredentialsFromEnv and builds minimal child env", () => {
    const envObj: Record<string, string | undefined> = {
      CSC_P12_B64: Buffer.from("fake-p12").toString("base64"),
      CSC_P12_PASSWORD: "p12-password",
      ASC_KEY_P8: "-----BEGIN PRIVATE KEY-----\nmock\n-----END PRIVATE KEY-----\n",
      ASC_KEY_ID: "KEY1234567",
      ASC_ISSUER_ID: "00000000-0000-0000-0000-000000000000",
      SIGNER_APP_KEY: "app-key",
      GITHUB_TOKEN: "gh-token",
    };

    const creds = loadCredentialsFromEnv(envObj);
    assert.equal(creds.notaryKeyId, "KEY1234567");
    assert.equal(envObj.CSC_P12_B64, undefined);
    assert.equal(envObj.CSC_P12_PASSWORD, undefined);
    assert.equal(envObj.ASC_KEY_P8, undefined);
    assert.equal(envObj.ASC_KEY_ID, undefined);
    assert.equal(envObj.ASC_ISSUER_ID, undefined);

    scrubSecretEnvVars(SIGNER_SECRET_ENV_NAMES, envObj);
    for (const key of SIGNER_SECRET_ENV_NAMES) {
      assert.equal(envObj[key], undefined);
    }

    const clean = buildCleanChildEnv();
    assert.equal(clean.PATH, "/usr/bin:/bin");
    for (const key of SIGNER_SECRET_ENV_NAMES) {
      assert.equal(clean[key], undefined);
    }
  });
});
