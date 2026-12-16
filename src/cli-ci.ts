import * as fs from "node:fs";
import * as path from "node:path";
import { parseArgs } from "node:util";
import { loadAllowlist, resolveFork, validateTag } from "./allowlist.ts";
import { SignerRefusalError } from "./errors.ts";
import { signCi, verifyWorkflowContext } from "./sign-ci.ts";
import { normalizeSha256 } from "./verify.ts";

const DEFAULT_ALLOWLIST_PATH = path.resolve(import.meta.dirname, "..", "allowlist.yml");
const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/u;

function usage(): string {
  return [
    "Usage:",
    "  sign-ci verify-context --fork <name> --tag <tag> --run-id <id> --digest <sha256> [--expected-main-sha <sha>]",
    "  sign-ci sign           --fork <name> --tag <tag> --run-id <id> --digest <sha256> [--expected-main-sha <sha>]",
  ].join("\n");
}

function requireEnv(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) {
    throw new SignerRefusalError("INVALID_INPUT", `missing required environment variable ${name}`);
  }
  return value;
}

function readWorkflowContextFromEnv(expectedMainSha?: string) {
  return {
    ref: process.env.GITHUB_REF ?? "",
    eventName: process.env.GITHUB_EVENT_NAME ?? "",
    sha: process.env.GITHUB_SHA ?? "",
    workflowSha: process.env.GITHUB_WORKFLOW_SHA ?? "",
    workflowRef: process.env.GITHUB_WORKFLOW_REF ?? "",
    signerRepo: process.env.GITHUB_REPOSITORY ?? "",
    expectedMainSha,
  };
}

async function main(): Promise<void> {
  const [subcommand, ...rest] = process.argv.slice(2);
  if (!subcommand || subcommand === "-h" || subcommand === "--help") {
    console.log(usage());
    return;
  }

  const { values } = parseArgs({
    args: rest,
    strict: true,
    allowPositionals: false,
    options: {
      fork: { type: "string" },
      tag: { type: "string" },
      "run-id": { type: "string" },
      digest: { type: "string" },
      "expected-main-sha": { type: "string" },
      allowlist: { type: "string" },
    },
  });

  if (!values.fork || !values.tag || !values["run-id"] || !values.digest) {
    console.error(`Missing required arguments.\n\n${usage()}`);
    process.exitCode = 1;
    return;
  }

  const forkRunId = Number(values["run-id"]);
  if (!Number.isInteger(forkRunId) || forkRunId <= 0) {
    throw new SignerRefusalError("INVALID_INPUT", `invalid --run-id: "${values["run-id"]}"`);
  }

  const allowlistPath = values.allowlist ? path.resolve(values.allowlist) : DEFAULT_ALLOWLIST_PATH;
  const workflowContext = readWorkflowContextFromEnv(values["expected-main-sha"]);

  if (subcommand === "verify-context") {
    verifyWorkflowContext(workflowContext);
    const allowlist = loadAllowlist(allowlistPath);
    const fork = resolveFork(allowlist, values.fork);
    validateTag(fork, values.tag);
    const normalizedDigest = normalizeSha256(values.digest);
    if (!SHA256_HEX_PATTERN.test(normalizedDigest)) {
      throw new SignerRefusalError(
        "ARCHIVE_DIGEST_MISMATCH",
        `digest must be 64 hex characters, got "${values.digest}"`,
      );
    }

    const summaryPath = process.env.GITHUB_STEP_SUMMARY;
    if (summaryPath) {
      const lines = [
        "## Signing Request (Pre-Approval Verification)",
        "",
        `- **Fork:** \`${fork.name}\` (\`${fork.repo}\`)`,
        `- **Tag:** \`${values.tag}\``,
        `- **Fork run ID:** \`${forkRunId}\``,
        `- **Expected archive SHA-256:** \`${normalizedDigest}\``,
        `- **Dispatched by:** \`${process.env.GITHUB_TRIGGERING_ACTOR ?? process.env.GITHUB_ACTOR ?? "unknown"}\``,
        `- **Signer workflow SHA:** \`${workflowContext.workflowSha}\``,
        "",
      ];
      fs.appendFileSync(summaryPath, `${lines.join("\n")}\n`, "utf8");
    }

    console.log(
      `[verify-context] OK ref=${workflowContext.ref} sha=${workflowContext.sha} fork=${fork.name} tag=${values.tag}`,
    );
    return;
  }

  if (subcommand === "sign") {
    const signerRunId = Number(requireEnv("GITHUB_RUN_ID"));
    const dispatcher = process.env.GITHUB_TRIGGERING_ACTOR?.trim() || requireEnv("GITHUB_ACTOR");
    await signCi({
      forkName: values.fork,
      tag: values.tag,
      forkRunId,
      expectedSha256: values.digest,
      signerRunId,
      dispatcher,
      workflowContext,
      signerGithubToken: requireEnv("GITHUB_TOKEN"),
      appId: requireEnv("SIGNER_APP_ID"),
      appPrivateKeyPem: requireEnv("SIGNER_APP_KEY"),
      allowlistPath,
      keychainPath: process.env.SIGNER_KEYCHAIN_PATH || undefined,
      stepSummaryPath: process.env.GITHUB_STEP_SUMMARY || undefined,
    });
    return;
  }

  console.error(`Unknown subcommand "${subcommand}".\n\n${usage()}`);
  process.exitCode = 1;
}

main().catch((err: unknown) => {
  if (err instanceof SignerRefusalError) {
    console.error(err.message);
    process.exitCode = err.exitCode;
    return;
  }
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
