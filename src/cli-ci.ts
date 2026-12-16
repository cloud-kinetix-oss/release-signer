import * as path from "node:path";
import { parseArgs } from "node:util";
import { loadAllowlist, resolveFork, validateTag } from "./allowlist.ts";
import { scrubSecretEnvVars } from "./env.ts";
import { SignerRefusalError } from "./errors.ts";
import { signCi, verifyDispatchAndBuildSummary, verifyWorkflowContext } from "./sign-ci.ts";
import { normalizeSha256 } from "./verify.ts";

const DEFAULT_ALLOWLIST_PATH = path.resolve(import.meta.dirname, "..", "allowlist.yml");
const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/u;

function usage(): string {
  return [
    "Usage:",
    "  sign-ci verify-context --fork <name> --tag <tag> --run-id <id> --digest <sha256> [--expected-main-sha <sha>] [--fetch-fork-summary]",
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

function parseRunAttempt(raw: string | undefined): number | undefined {
  if (!raw || raw.trim().length === 0) return undefined;
  const parsed = Number(raw.trim());
  if (!Number.isInteger(parsed) || parsed <= 0) {
    throw new SignerRefusalError("INVALID_INPUT", `invalid GITHUB_RUN_ATTEMPT: "${raw}"`);
  }
  return parsed;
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
    runAttempt: parseRunAttempt(process.env.GITHUB_RUN_ATTEMPT),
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
      "fetch-fork-summary": { type: "boolean", default: false },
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
    if (values["fetch-fork-summary"]) {
      const publicApiToken = process.env.GITHUB_TOKEN?.trim() || undefined;
      scrubSecretEnvVars(["GITHUB_TOKEN"]);
      const dispatcher = process.env.GITHUB_TRIGGERING_ACTOR?.trim() || process.env.GITHUB_ACTOR?.trim() || "unknown";
      const summary = await verifyDispatchAndBuildSummary({
        forkName: values.fork,
        tag: values.tag,
        forkRunId,
        expectedSha256: values.digest,
        dispatcher,
        workflowContext,
        publicApiToken,
        allowlistPath,
        stepSummaryPath: process.env.GITHUB_STEP_SUMMARY || undefined,
      });
      console.log(
        `[verify-context] OK ref=${workflowContext.ref} fork=${summary.fork.name} commit=${summary.commitSha} compare=${summary.compare.status}`,
      );
      return;
    }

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
    console.log(
      `[verify-context] OK ref=${workflowContext.ref} sha=${workflowContext.sha} fork=${fork.name} tag=${values.tag}`,
    );
    return;
  }

  if (subcommand === "sign") {
    const signerRunId = Number(requireEnv("GITHUB_RUN_ID"));
    const runActor = process.env.GITHUB_ACTOR?.trim() || undefined;
    const dispatcher = process.env.GITHUB_TRIGGERING_ACTOR?.trim() || requireEnv("GITHUB_ACTOR");
    const signerGithubToken = requireEnv("GITHUB_TOKEN");
    const appId = requireEnv("SIGNER_APP_ID");
    const appPrivateKeyPem = requireEnv("SIGNER_APP_KEY");
    // Remove auth tokens from process.env immediately so child processes never inherit them.
    scrubSecretEnvVars(["GITHUB_TOKEN", "SIGNER_APP_ID", "SIGNER_APP_KEY"]);

    await signCi({
      forkName: values.fork,
      tag: values.tag,
      forkRunId,
      expectedSha256: values.digest,
      signerRunId,
      dispatcher,
      runActor,
      workflowContext,
      signerGithubToken,
      appId,
      appPrivateKeyPem,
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
