import { execFile as execFileCb } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { promisify } from "node:util";
import { loadAllowlist, resolveFork, validateTag, type ForkConfig } from "./allowlist.ts";
import { registerCleanup } from "./cleanup.ts";
import { loadCredentialsFromEnv, type SigningCredentials } from "./credentials.ts";
import { buildCleanChildEnv } from "./env.ts";
import { SignerRefusalError } from "./errors.ts";
import {
  GitHubClient,
  type FetchLike,
  type GitHubCompareResult,
  type GitHubRunApproval,
} from "./github.ts";
import {
  signAndPackageArchive,
  type SignAndPackageResult,
  type SigningPipelineDeps,
} from "./pipeline.ts";
import { inspectArchiveEntries, normalizeSha256, sha256File } from "./verify.ts";

const execFile = promisify(execFileCb);

const GIT_SHA_PATTERN = /^[0-9a-f]{40}$/u;
const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/u;

export interface WorkflowContext {
  readonly ref: string;
  readonly eventName: string;
  readonly sha: string;
  readonly workflowSha: string;
  readonly workflowRef: string;
  readonly signerRepo: string;
  readonly expectedMainSha?: string | undefined;
  readonly runAttempt?: number | undefined;
}

export interface SignCiOptions {
  readonly forkName: string;
  readonly tag: string;
  readonly forkRunId: number;
  readonly expectedSha256: string;
  readonly signerRunId: number;
  readonly dispatcher: string;
  readonly runActor?: string | undefined;
  readonly environmentName?: string | undefined;
  readonly workflowContext: WorkflowContext;
  readonly signerGithubToken: string;
  readonly appId: string;
  readonly appPrivateKeyPem: string;
  readonly allowlistPath?: string | undefined;
  readonly keychainPath?: string | undefined;
  readonly stepSummaryPath?: string | undefined;
}

export interface SignCiResult extends SignAndPackageResult {
  readonly fork: ForkConfig;
  readonly tag: string;
  readonly version: string;
  readonly commitSha: string;
  readonly defaultBranch: string;
  readonly compareStatus: string;
  readonly approvers: readonly string[];
  readonly draftReleaseId: number;
  readonly uploadedAssets: readonly string[];
}

export interface DispatchSummaryResult {
  readonly fork: ForkConfig;
  readonly tag: string;
  readonly forkRunId: number;
  readonly digest: string;
  readonly commitSha: string;
  readonly defaultBranch: string;
  readonly compare: GitHubCompareResult;
  readonly tagPusher: string;
  readonly runActor: string;
  readonly dispatcher: string;
}

export interface SignCiDeps extends SigningPipelineDeps {
  readonly fetchImpl?: FetchLike;
  readonly apiBaseUrl?: string;
  readonly loadSigningCredentials?: () => Promise<SigningCredentials> | SigningCredentials;
  readonly runPipeline?: typeof signAndPackageArchive;
}

const DEFAULT_ALLOWLIST_PATH = path.resolve(import.meta.dirname, "..", "allowlist.yml");

export function verifyWorkflowContext(ctx: WorkflowContext): void {
  if (ctx.eventName !== "workflow_dispatch") {
    throw new SignerRefusalError(
      "WRONG_EVENT",
      `signer workflow only allows workflow_dispatch, got "${ctx.eventName || "<empty>"}"`,
    );
  }

  if (ctx.ref !== "refs/heads/main") {
    throw new SignerRefusalError(
      "WRONG_REF",
      `signer workflow must run on refs/heads/main, got "${ctx.ref || "<empty>"}"`,
    );
  }

  // GitHub's run approvals API exposes no attempt ID; refuse re-runs so every signing requires a fresh dispatch & approval.
  if (ctx.runAttempt !== undefined && ctx.runAttempt !== 1) {
    throw new SignerRefusalError(
      "RERUN_NOT_ALLOWED",
      `signer workflow refuses re-runs (GITHUB_RUN_ATTEMPT=${ctx.runAttempt}); start a fresh workflow_dispatch with a fresh approval`,
    );
  }

  const sha = ctx.sha.trim().toLowerCase();
  const workflowSha = ctx.workflowSha.trim().toLowerCase();
  if (!GIT_SHA_PATTERN.test(sha) || !GIT_SHA_PATTERN.test(workflowSha) || sha !== workflowSha) {
    throw new SignerRefusalError(
      "WORKFLOW_SHA_MISMATCH",
      `workflow SHA "${ctx.workflowSha}" does not match checkout SHA "${ctx.sha}"`,
    );
  }

  const expectedWorkflowRef = `${ctx.signerRepo}/.github/workflows/sign.yml@refs/heads/main`;
  if (ctx.workflowRef !== expectedWorkflowRef) {
    throw new SignerRefusalError(
      "WORKFLOW_SHA_MISMATCH",
      `workflow ref "${ctx.workflowRef}" does not match "${expectedWorkflowRef}"`,
    );
  }

  if (ctx.expectedMainSha !== undefined) {
    const mainSha = ctx.expectedMainSha.trim().toLowerCase();
    if (!GIT_SHA_PATTERN.test(mainSha) || mainSha !== sha) {
      throw new SignerRefusalError(
        "WORKFLOW_SHA_MISMATCH",
        `checkout SHA "${sha}" does not match origin/main "${ctx.expectedMainSha}"`,
      );
    }
  }
}

export function splitRepo(fullName: string): { readonly owner: string; readonly repo: string } {
  const parts = fullName.split("/");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw new SignerRefusalError("INVALID_INPUT", `invalid owner/repo: "${fullName}"`);
  }
  return { owner: parts[0], repo: parts[1] };
}

export function assertCommitOnDefaultBranch(options: {
  readonly forkRepo: string;
  readonly headSha: string;
  readonly defaultBranch: string;
  readonly compare: GitHubCompareResult;
}): void {
  // For compare/{head_sha}...{default_branch}, "ahead" or "identical" means default_branch contains head_sha.
  if (options.compare.status !== "ahead" && options.compare.status !== "identical") {
    throw new SignerRefusalError(
      "COMMIT_NOT_ON_DEFAULT_BRANCH",
      `commit ${options.headSha} is not on ${options.forkRepo}'s default branch "${options.defaultBranch}" (compare status="${options.compare.status}", ahead_by=${options.compare.ahead_by}, behind_by=${options.compare.behind_by})`,
    );
  }
}

export function verifyTwoPersonApproval(options: {
  readonly approvals: readonly GitHubRunApproval[];
  readonly environmentName: string;
  readonly disallowedLogins: ReadonlyArray<{ readonly role: string; readonly login: string }>;
}): string[] {
  const matching = options.approvals.filter(
    (entry) =>
      entry.state === "approved" &&
      entry.environments.some((env) => env.name === options.environmentName),
  );

  if (matching.length === 0) {
    throw new SignerRefusalError(
      "APPROVAL_MISSING",
      `no approved review found for environment "${options.environmentName}"`,
    );
  }

  const approvers: string[] = [];
  for (const entry of matching) {
    const login = entry.user?.login?.trim() ?? "";
    const userType = entry.user?.type ?? "User";
    if (!login || userType !== "User" || login.endsWith("[bot]")) {
      throw new SignerRefusalError(
        "APPROVAL_MISSING",
        `approver "${login || "<missing>"}" is not a human GitHub user`,
      );
    }
    const lowerLogin = login.toLowerCase();
    for (const disallowed of options.disallowedLogins) {
      if (disallowed.login && lowerLogin === disallowed.login.trim().toLowerCase()) {
        throw new SignerRefusalError(
          "SELF_APPROVAL",
          `approver "${login}" cannot approve a signing run when they are also the ${disallowed.role}`,
        );
      }
    }
    approvers.push(login);
  }

  return approvers;
}

export async function verifyDispatchAndBuildSummary(
  options: {
    readonly forkName: string;
    readonly tag: string;
    readonly forkRunId: number;
    readonly expectedSha256: string;
    readonly dispatcher: string;
    readonly workflowContext: WorkflowContext;
    readonly publicApiToken?: string | undefined;
    readonly allowlistPath?: string | undefined;
    readonly stepSummaryPath?: string | undefined;
  },
  deps: { readonly fetchImpl?: FetchLike; readonly apiBaseUrl?: string } = {},
): Promise<DispatchSummaryResult> {
  verifyWorkflowContext(options.workflowContext);

  const allowlist = loadAllowlist(options.allowlistPath ?? DEFAULT_ALLOWLIST_PATH);
  const fork = resolveFork(allowlist, options.forkName);
  if (fork.localOnly || !fork.releaseWorkflow || !fork.artifactName) {
    throw new SignerRefusalError(
      "LOCAL_ONLY_FORK",
      `fork "${fork.name}" is local-only and cannot be signed in CI mode`,
    );
  }
  validateTag(fork, options.tag);

  if (!Number.isInteger(options.forkRunId) || options.forkRunId <= 0) {
    throw new SignerRefusalError("INVALID_INPUT", `run_id must be a positive integer, got ${options.forkRunId}`);
  }
  const normalizedDigest = normalizeSha256(options.expectedSha256);
  if (!SHA256_HEX_PATTERN.test(normalizedDigest)) {
    throw new SignerRefusalError(
      "ARCHIVE_DIGEST_MISMATCH",
      `digest must be 64 hex characters, got "${options.expectedSha256}"`,
    );
  }

  const gh = new GitHubClient({ fetchImpl: deps.fetchImpl, apiBaseUrl: deps.apiBaseUrl });
  const forkCoords = splitRepo(fork.repo);

  const forkRepo = await gh.getRepository({
    owner: forkCoords.owner,
    repo: forkCoords.repo,
    token: options.publicApiToken,
  });
  if (forkRepo.private !== false || (forkRepo.visibility !== undefined && forkRepo.visibility !== "public")) {
    throw new SignerRefusalError(
      "PRIVATE_FORK",
      `refusing private fork "${fork.repo}" (CI mode requires a public repo for tag protection)`,
    );
  }
  const defaultBranch = forkRepo.default_branch?.trim();
  if (!defaultBranch) {
    throw new SignerRefusalError("GITHUB_API_ERROR", `fork ${fork.repo} response missing default_branch`);
  }

  const forkRun = await gh.getWorkflowRun({
    owner: forkCoords.owner,
    repo: forkCoords.repo,
    runId: options.forkRunId,
    token: options.publicApiToken,
  });
  if (forkRun.event !== "push" || forkRun.head_branch !== options.tag) {
    throw new SignerRefusalError(
      "RUN_NOT_TAG_PUSH",
      `fork run ${options.forkRunId} must be a push of tag "${options.tag}", got event="${forkRun.event}" head_branch="${forkRun.head_branch ?? "<null>"}"`,
    );
  }
  if (forkRun.path !== fork.releaseWorkflow) {
    throw new SignerRefusalError(
      "RUN_WORKFLOW_MISMATCH",
      `fork run ${options.forkRunId} ran "${forkRun.path}", expected "${fork.releaseWorkflow}"`,
    );
  }
  if (forkRun.status !== "completed" || forkRun.conclusion !== "success") {
    throw new SignerRefusalError(
      "RUN_NOT_SUCCESSFUL",
      `fork run ${options.forkRunId} is not a completed success (status="${forkRun.status}", conclusion="${forkRun.conclusion ?? "<null>"}")`,
    );
  }

  const compare = await gh.compareCommits({
    owner: forkCoords.owner,
    repo: forkCoords.repo,
    base: forkRun.head_sha,
    head: defaultBranch,
    token: options.publicApiToken,
  });
  assertCommitOnDefaultBranch({
    forkRepo: fork.repo,
    headSha: forkRun.head_sha,
    defaultBranch,
    compare,
  });

  const tagPusher = forkRun.triggering_actor?.login ?? forkRun.actor?.login ?? "unknown";
  const runActor = forkRun.actor?.login ?? "unknown";

  if (options.stepSummaryPath) {
    const lines = [
      "## Signing Request (Verified Pre-Approval Summary)",
      "",
      `- **Fork:** \`${fork.name}\` (\`${fork.repo}\`)`,
      `- **Tag:** \`${options.tag}\``,
      `- **Fork commit SHA:** \`${forkRun.head_sha}\``,
      `- **Default branch ancestry (\`${forkRun.head_sha.slice(0, 12)}...${defaultBranch}\`):** \`${compare.status}\` (ahead_by=${compare.ahead_by}, behind_by=${compare.behind_by})`,
      `- **Fork run ID:** \`${options.forkRunId}\` (\`${forkRun.path}\`, \`${forkRun.conclusion}\`)`,
      `- **Tag pusher:** \`${tagPusher}\``,
      `- **Run actor:** \`${runActor}\``,
      `- **Dispatched by:** \`${options.dispatcher}\``,
      `- **Expected archive SHA-256:** \`${normalizedDigest}\``,
      `- **Signer workflow SHA:** \`${options.workflowContext.workflowSha}\``,
      "",
    ];
    fs.appendFileSync(options.stepSummaryPath, `${lines.join("\n")}\n`, "utf8");
  }

  return {
    fork,
    tag: options.tag,
    forkRunId: options.forkRunId,
    digest: normalizedDigest,
    commitSha: forkRun.head_sha,
    defaultBranch,
    compare,
    tagPusher,
    runActor,
    dispatcher: options.dispatcher,
  };
}

async function resolveDownloadedArchive(options: {
  readonly downloadedPath: string;
  readonly expectedSha256: string;
  readonly workDir: string;
}): Promise<string> {
  const expected = normalizeSha256(options.expectedSha256);
  const directHash = await sha256File(options.downloadedPath);
  if (directHash === expected) {
    return options.downloadedPath;
  }

  // GitHub Actions upload-artifact wraps uploaded files in an outer zip; unwrap a single .zip safely
  // and verify its SHA-256 before ditto ever touches the .app archive.
  const entries = await inspectArchiveEntries(options.downloadedPath);
  if (entries.length === 1 && entries[0] && entries[0].endsWith(".zip") && !entries[0].includes("/")) {
    const unwrapDir = path.join(options.workDir, "unwrap");
    fs.mkdirSync(unwrapDir, { recursive: true, mode: 0o700 });
    await execFile(
      "/usr/bin/unzip",
      ["-j", "-q", options.downloadedPath, entries[0], "-d", unwrapDir],
      { env: buildCleanChildEnv() },
    );
    const innerPath = path.join(unwrapDir, path.basename(entries[0]));
    if (fs.existsSync(innerPath) && fs.statSync(innerPath).isFile()) {
      const innerHash = await sha256File(innerPath);
      if (innerHash === expected) {
        return innerPath;
      }
      throw new SignerRefusalError(
        "ARCHIVE_DIGEST_MISMATCH",
        `artifact inner archive SHA-256 mismatch: expected ${expected}, got ${innerHash}`,
      );
    }
  }

  throw new SignerRefusalError(
    "ARCHIVE_DIGEST_MISMATCH",
    `downloaded artifact SHA-256 mismatch: expected ${expected}, got ${directHash}`,
  );
}

function contentTypeForAsset(filePath: string): string {
  const name = path.basename(filePath).toLowerCase();
  if (name.endsWith(".dmg")) return "application/x-apple-diskimage";
  if (name.endsWith(".zip")) return "application/zip";
  if (name.endsWith(".yml") || name.endsWith(".yaml")) return "text/yaml";
  return "text/plain; charset=utf-8";
}

export async function signCi(options: SignCiOptions, deps: SignCiDeps = {}): Promise<SignCiResult> {
  const log = deps.log ?? ((line: string) => console.log(line));
  const environmentName = options.environmentName ?? "signing";
  const allowlistPath = options.allowlistPath ?? DEFAULT_ALLOWLIST_PATH;

  // Step 1: Verify workflow ref, SHA, and attempt BEFORE reading any secret or calling the API.
  verifyWorkflowContext(options.workflowContext);
  log(`[verify] workflow ref=${options.workflowContext.ref} sha=${options.workflowContext.sha}`);

  // Step 2: Validate allowlist, fork, tag, run ID, and digest shape.
  const allowlist = loadAllowlist(allowlistPath);
  const fork = resolveFork(allowlist, options.forkName);
  if (fork.localOnly || !fork.releaseWorkflow || !fork.artifactName) {
    throw new SignerRefusalError(
      "LOCAL_ONLY_FORK",
      `fork "${fork.name}" is local-only and cannot be signed in CI mode`,
    );
  }
  const version = validateTag(fork, options.tag);

  if (!Number.isInteger(options.forkRunId) || options.forkRunId <= 0) {
    throw new SignerRefusalError("INVALID_INPUT", `run_id must be a positive integer, got ${options.forkRunId}`);
  }
  const normalizedDigest = normalizeSha256(options.expectedSha256);
  if (!SHA256_HEX_PATTERN.test(normalizedDigest)) {
    throw new SignerRefusalError(
      "ARCHIVE_DIGEST_MISMATCH",
      `digest must be 64 hex characters, got "${options.expectedSha256}"`,
    );
  }
  if (!options.dispatcher.trim()) {
    throw new SignerRefusalError("INVALID_INPUT", "dispatcher login is required");
  }

  const gh = new GitHubClient({ fetchImpl: deps.fetchImpl, apiBaseUrl: deps.apiBaseUrl });
  const signerCoords = splitRepo(options.workflowContext.signerRepo);
  const forkCoords = splitRepo(fork.repo);

  const baseDisallowed: Array<{ readonly role: string; readonly login: string }> = [
    { role: "workflow dispatcher", login: options.dispatcher },
  ];
  if (options.runActor && options.runActor.trim()) {
    baseDisallowed.push({ role: "workflow actor", login: options.runActor });
  }

  // Step 3: Require a human approval in the signing Environment; only reject self-approval when requireSecondApprover is true.
  const approvals = await gh.getRunApprovals({
    owner: signerCoords.owner,
    repo: signerCoords.repo,
    runId: options.signerRunId,
    token: options.signerGithubToken,
  });
  verifyTwoPersonApproval({
    approvals,
    environmentName,
    disallowedLogins: fork.requireSecondApprover ? baseDisallowed : [],
  });

  // Step 4: Mint a fork-scoped GitHub App installation token (actions:read, contents:write) and always revoke on exit.
  log(`[auth] minting fork-scoped GitHub App token for ${fork.repo}`);
  const forkToken = await gh.mintForkInstallationToken({
    appId: options.appId,
    appPrivateKeyPem: options.appPrivateKeyPem,
    owner: forkCoords.owner,
    repo: forkCoords.repo,
  });

  try {
    // Step 5: Refuse private forks.
    const forkRepo = await gh.getRepository({
      owner: forkCoords.owner,
      repo: forkCoords.repo,
      token: forkToken,
    });
    if (forkRepo.private !== false || (forkRepo.visibility !== undefined && forkRepo.visibility !== "public")) {
      throw new SignerRefusalError(
        "PRIVATE_FORK",
        `refusing private fork "${fork.repo}" (CI mode requires a public repo for tag protection)`,
      );
    }
    const defaultBranch = forkRepo.default_branch?.trim();
    if (!defaultBranch) {
      throw new SignerRefusalError("GITHUB_API_ERROR", `fork ${fork.repo} response missing default_branch`);
    }
    log(`[verify] fork ${fork.repo} is public (default_branch=${defaultBranch})`);

    // Step 6: Verify fork workflow run identity, trigger, status, conclusion, and tag pusher != approver.
    const forkRun = await gh.getWorkflowRun({
      owner: forkCoords.owner,
      repo: forkCoords.repo,
      runId: options.forkRunId,
      token: forkToken,
    });
    if (forkRun.event !== "push" || forkRun.head_branch !== options.tag) {
      throw new SignerRefusalError(
        "RUN_NOT_TAG_PUSH",
        `fork run ${options.forkRunId} must be a push of tag "${options.tag}", got event="${forkRun.event}" head_branch="${forkRun.head_branch ?? "<null>"}"`,
      );
    }
    if (forkRun.path !== fork.releaseWorkflow) {
      throw new SignerRefusalError(
        "RUN_WORKFLOW_MISMATCH",
        `fork run ${options.forkRunId} ran "${forkRun.path}", expected "${fork.releaseWorkflow}"`,
      );
    }
    if (forkRun.status !== "completed" || forkRun.conclusion !== "success") {
      throw new SignerRefusalError(
        "RUN_NOT_SUCCESSFUL",
        `fork run ${options.forkRunId} is not a completed success (status="${forkRun.status}", conclusion="${forkRun.conclusion ?? "<null>"}")`,
      );
    }

    const disallowed = [...baseDisallowed];
    if (forkRun.triggering_actor?.login) {
      disallowed.push({ role: "fork tag pusher (triggering_actor)", login: forkRun.triggering_actor.login });
    }
    if (forkRun.actor?.login) {
      disallowed.push({ role: "fork tag pusher (actor)", login: forkRun.actor.login });
    }
    const approvers = verifyTwoPersonApproval({
      approvals,
      environmentName,
      disallowedLogins: fork.requireSecondApprover ? disallowed : [],
    });
    log(
      `[verify] approval confirmed (approvers=${approvers.join(",")}, dispatcher=${options.dispatcher}, requireSecondApprover=${fork.requireSecondApprover})`,
    );

    // Step 7: Verify tag resolves to the exact commit built by the fork run AND sits on the fork's default branch.
    const tagCommitSha = await gh.resolveTagCommit({
      owner: forkCoords.owner,
      repo: forkCoords.repo,
      tag: options.tag,
      token: forkToken,
    });
    if (tagCommitSha !== forkRun.head_sha.toLowerCase()) {
      throw new SignerRefusalError(
        "TAG_COMMIT_MISMATCH",
        `tag "${options.tag}" points to ${tagCommitSha}, but fork run ${options.forkRunId} built ${forkRun.head_sha}`,
      );
    }

    const compare = await gh.compareCommits({
      owner: forkCoords.owner,
      repo: forkCoords.repo,
      base: tagCommitSha,
      head: defaultBranch,
      token: forkToken,
    });
    assertCommitOnDefaultBranch({
      forkRepo: fork.repo,
      headSha: tagCommitSha,
      defaultBranch,
      compare,
    });
    log(`[verify] tag ${options.tag} -> ${tagCommitSha} is on ${defaultBranch} (${compare.status})`);

    // Step 8: Confirm the fork already has a DRAFT release for this tag before downloading/signing.
    const preDraft = await gh.findReleaseByTag({
      owner: forkCoords.owner,
      repo: forkCoords.repo,
      tag: options.tag,
      token: forkToken,
    });
    if (!preDraft) {
      throw new SignerRefusalError(
        "DRAFT_RELEASE_NOT_FOUND",
        `no draft GitHub Release found for tag "${options.tag}" in ${fork.repo}`,
      );
    }
    if (preDraft.draft !== true) {
      throw new SignerRefusalError(
        "RELEASE_NOT_DRAFT",
        `release for tag "${options.tag}" in ${fork.repo} is already published (must remain a draft)`,
      );
    }

    // Step 9: Download unsigned .app artifact and verify SHA-256 BEFORE unpacking with ditto.
    const artifacts = await gh.listRunArtifacts({
      owner: forkCoords.owner,
      repo: forkCoords.repo,
      runId: options.forkRunId,
      token: forkToken,
    });
    const artifact = artifacts.find((a) => a.name === fork.artifactName && !a.expired);
    if (!artifact) {
      throw new SignerRefusalError(
        "ARTIFACT_NOT_FOUND",
        `active artifact "${fork.artifactName}" not found in fork run ${options.forkRunId}`,
      );
    }

    const ciWorkDir = fs.mkdtempSync(path.join(os.tmpdir(), "release-signer-ci-"));
    fs.chmodSync(ciWorkDir, 0o700);
    const cleanupCiWorkDir = (): void => {
      fs.rmSync(ciWorkDir, { recursive: true, force: true });
    };
    const unregisterCiCleanup = registerCleanup(cleanupCiWorkDir);
    try {
      const downloadedPath = path.join(ciWorkDir, "artifact-download.zip");
      log(`[fetch] downloading artifact "${artifact.name}" (id=${artifact.id})`);
      await gh.downloadArtifactZip({
        archiveDownloadUrl: artifact.archive_download_url,
        token: forkToken,
        destPath: downloadedPath,
      });

      const verifiedArchivePath = await resolveDownloadedArchive({
        downloadedPath,
        expectedSha256: normalizedDigest,
        workDir: ciWorkDir,
      });

      // Step 10: Reuse sign-local's exact extraction, brand, signing, notarization, and packaging pipeline.
      const outputDir = path.join(ciWorkDir, "out");
      const runPipeline = deps.runPipeline ?? signAndPackageArchive;
      const loadSigningCredentials = deps.loadSigningCredentials ?? (() => loadCredentialsFromEnv());
      const packaged = await runPipeline(
        {
          fork,
          teamId: allowlist.teamId,
          version,
          archivePath: verifiedArchivePath,
          expectedSha256: normalizedDigest,
          outputDir,
          keychainPath: options.keychainPath,
          loadCredentials: async () => await loadSigningCredentials(),
        },
        deps,
      );

      // Step 11: Re-check that the release is still a draft and upload the 4 signed assets. Never publish.
      const draftRelease = await gh.findReleaseByTag({
        owner: forkCoords.owner,
        repo: forkCoords.repo,
        tag: options.tag,
        token: forkToken,
      });
      if (!draftRelease) {
        throw new SignerRefusalError(
          "DRAFT_RELEASE_NOT_FOUND",
          `draft GitHub Release for tag "${options.tag}" disappeared before upload`,
        );
      }
      if (draftRelease.draft !== true) {
        throw new SignerRefusalError(
          "RELEASE_NOT_DRAFT",
          `release for tag "${options.tag}" is no longer a draft; refusing to upload`,
        );
      }

      const existingNames = new Set(draftRelease.assets.map((a) => a.name));
      const assetsToUpload = [
        packaged.dmgPath,
        packaged.zipPath,
        packaged.latestMacYmlPath,
        packaged.sha256SumsPath,
      ];
      for (const filePath of assetsToUpload) {
        const name = path.basename(filePath);
        if (existingNames.has(name)) {
          throw new SignerRefusalError(
            "ASSET_ALREADY_EXISTS",
            `draft release for "${options.tag}" already contains asset "${name}"`,
          );
        }
      }

      const uploadedAssets: string[] = [];
      for (const filePath of assetsToUpload) {
        const name = path.basename(filePath);
        log(`[upload] uploading ${name} to draft release ${draftRelease.id} on ${fork.repo}`);
        await gh.uploadDraftReleaseAsset({
          uploadUrlTemplate: draftRelease.upload_url,
          filePath,
          contentType: contentTypeForAsset(filePath),
          token: forkToken,
        });
        uploadedAssets.push(name);
      }

      if (options.stepSummaryPath) {
        const lines = [
          `## Signed release uploaded to draft (\`${fork.repo}\` \`${options.tag}\`)`,
          "",
          `- **Commit:** \`${tagCommitSha}\` (on \`${defaultBranch}\`: \`${compare.status}\`)`,
          `- **Approved by:** ${approvers.map((a) => `\`${a}\``).join(", ")}`,
          `- **Dispatched by:** \`${options.dispatcher}\``,
          `- **Draft release ID:** \`${draftRelease.id}\` (still a draft — verify digests below before publishing)`,
          "",
          "### SHA256SUMS",
          "```",
          ...Object.entries(packaged.sha256Sums).map(([name, sha]) => `${sha}  ${name}`),
          "```",
          "",
        ];
        fs.appendFileSync(options.stepSummaryPath, `${lines.join("\n")}\n`, "utf8");
      }

      return {
        fork,
        tag: options.tag,
        version,
        commitSha: tagCommitSha,
        defaultBranch,
        compareStatus: compare.status,
        approvers,
        draftReleaseId: draftRelease.id,
        uploadedAssets,
        ...packaged,
      };
    } finally {
      unregisterCiCleanup();
      cleanupCiWorkDir();
    }
  } finally {
    await gh.revokeInstallationToken({ token: forkToken });
  }
}
