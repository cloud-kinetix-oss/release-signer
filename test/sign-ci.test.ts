import * as assert from "node:assert/strict";
import { execFile as execFileCb } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import { promisify } from "node:util";
import { parse as parseYaml } from "yaml";
import { loadAllowlist, parseAllowlist } from "../src/allowlist.ts";
import { SignerRefusalError, type RefusalCode } from "../src/errors.ts";
import type { FetchLike } from "../src/github.ts";
import {
  signCi,
  verifyDispatchAndBuildSummary,
  type SignCiDeps,
  type SignCiOptions,
} from "../src/sign-ci.ts";

const execFile = promisify(execFileCb);
const REPO_ROOT = path.resolve(import.meta.dirname, "..");
const ALLOWLIST_PATH = path.join(REPO_ROOT, "allowlist.yml");
const CLI_CI_PATH = path.join(REPO_ROOT, "bin", "sign-ci");

const SIGNER_SHA = "1111111111111111111111111111111111111111";
const FORK_COMMIT_SHA = "2222222222222222222222222222222222222222";
const ANNOTATED_TAG_SHA = "3333333333333333333333333333333333333333";

// Ephemeral RSA key generated at runtime so no key material ever exists in the repo.
const TEST_APP_KEYPAIR = crypto.generateKeyPairSync("rsa", {
  modulusLength: 2048,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc ^= buf[i]!;
    for (let j = 0; j < 8; j += 1) {
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

// Minimal uncompressed ZIP builder so tests wrap artifacts without platform-specific zip binaries.
function makeStoredZip(entries: ReadonlyArray<{ readonly name: string; readonly data: Buffer }>): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, "utf8");
    const checksum = crc32(entry.data);

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0, 6);
    localHeader.writeUInt16LE(0, 8);
    localHeader.writeUInt16LE(0, 10);
    localHeader.writeUInt16LE(0, 12);
    localHeader.writeUInt32LE(checksum, 14);
    localHeader.writeUInt32LE(entry.data.length, 18);
    localHeader.writeUInt32LE(entry.data.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    localParts.push(localHeader, nameBuf, entry.data);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4);
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0, 8);
    centralHeader.writeUInt16LE(0, 10);
    centralHeader.writeUInt16LE(0, 12);
    centralHeader.writeUInt16LE(0, 14);
    centralHeader.writeUInt32LE(checksum, 16);
    centralHeader.writeUInt32LE(entry.data.length, 20);
    centralHeader.writeUInt32LE(entry.data.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt16LE(0, 38);
    centralHeader.writeUInt32LE(offset, 42);

    centralParts.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + entry.data.length;
  }

  const centralSize = centralParts.reduce((sum, b) => sum + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralSize, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, ...centralParts, eocd]);
}

function sha256Hex(buf: Buffer): string {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

interface MockGitHubState {
  approvals: Array<{
    environments: Array<{ name: string }>;
    state: string;
    user: { login: string; type?: string };
  }>;
  repoPrivate: boolean;
  repoVisibility: string;
  defaultBranch: string;
  compareStatus: string;
  compareAheadBy: number;
  compareBehindBy: number;
  runEvent: string;
  runHeadBranch: string | null;
  runHeadSha: string;
  runPath: string;
  runStatus: string;
  runConclusion: string | null;
  runActor: string;
  runTriggeringActor: string;
  tagCommitSha: string;
  releaseDraft: boolean;
  releasePresent: boolean;
  artifactName: string;
  artifactBytes: Buffer;
}

interface RecordedMockCalls {
  jwtVerified: boolean;
  tokenScopeBody: unknown;
  tokenRevokedCount: number;
  storageAuthHeader: string | null;
  uploadedAssetNames: string[];
  patchCalls: number;
  requests: Array<{ method: string; url: string }>;
}

function createMockGitHub(overrides: Partial<MockGitHubState> = {}): {
  readonly fetchImpl: FetchLike;
  readonly innerArchiveBytes: Buffer;
  readonly innerArchiveSha256: string;
  readonly recorded: RecordedMockCalls;
} {
  const innerArchiveBytes = makeStoredZip([
    { name: "Cloud Kinetix ADE.app/Contents/Info.plist", data: Buffer.from("stub") },
  ]);
  const innerArchiveSha256 = sha256Hex(innerArchiveBytes);
  const outerArtifactZip = makeStoredZip([
    { name: "Cloud-Kinetix-ADE-0.1.16-arm64-unsigned.app.zip", data: innerArchiveBytes },
  ]);

  const state: MockGitHubState = {
    approvals: [
      {
        environments: [{ name: "signing" }],
        state: "approved",
        user: { login: "reviewer-two", type: "User" },
      },
    ],
    repoPrivate: false,
    repoVisibility: "public",
    defaultBranch: "main",
    compareStatus: "identical",
    compareAheadBy: 0,
    compareBehindBy: 0,
    runEvent: "push",
    runHeadBranch: "ck-ade-v0.1.16",
    runHeadSha: FORK_COMMIT_SHA,
    runPath: ".github/workflows/release-mac.yml",
    runStatus: "completed",
    runConclusion: "success",
    runActor: "tagger-one",
    runTriggeringActor: "tagger-one",
    tagCommitSha: FORK_COMMIT_SHA,
    releaseDraft: true,
    releasePresent: true,
    artifactName: "unsigned-mac-arm64-app",
    artifactBytes: outerArtifactZip,
    ...overrides,
  };

  const recorded: RecordedMockCalls = {
    jwtVerified: false,
    tokenScopeBody: undefined,
    tokenRevokedCount: 0,
    storageAuthHeader: null,
    uploadedAssetNames: [],
    patchCalls: 0,
    requests: [],
  };

  const jsonResponse = (data: unknown, status = 200): Response =>
    new Response(JSON.stringify(data), {
      status,
      headers: { "content-type": "application/json" },
    });

  const fetchImpl: FetchLike = async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const method = (init?.method ?? "GET").toUpperCase();
    const headers = new Headers(init?.headers);
    recorded.requests.push({ method, url });
    if (method === "PATCH") recorded.patchCalls += 1;

    // 1. Pre-signed storage host redirect target (must NOT receive Authorization).
    if (url === "https://storage.example.invalid/signed-blob/artifact.zip") {
      recorded.storageAuthHeader = headers.get("authorization");
      return new Response(new Uint8Array(state.artifactBytes), { status: 200 });
    }

    // 2. Draft release asset uploads.
    if (url.startsWith("https://uploads.github.com/repos/cloud-kinetix-oss/ck-ade/releases/777/assets")) {
      assert.equal(method, "POST");
      assert.equal(headers.get("authorization"), "Bearer fork-installation-token");
      const parsed = new URL(url);
      const name = parsed.searchParams.get("name");
      assert.ok(name);
      recorded.uploadedAssetNames.push(name);
      return jsonResponse({ id: recorded.uploadedAssetNames.length, name }, 201);
    }

    const parsed = new URL(url);
    const pathname = parsed.pathname;

    // 3. Installation token revocation.
    if (pathname === "/installation/token" && method === "DELETE") {
      assert.equal(headers.get("authorization"), "Bearer fork-installation-token");
      recorded.tokenRevokedCount += 1;
      return new Response(null, { status: 204 });
    }

    // 4. Signer run approvals (authenticated with GITHUB_TOKEN).
    if (pathname === "/repos/cloud-kinetix-oss/release-signer/actions/runs/9001/approvals") {
      assert.equal(headers.get("authorization"), "Bearer signer-github-token");
      return jsonResponse(state.approvals);
    }

    // 5. GitHub App installation lookup (authenticated with RS256 JWT).
    if (pathname === "/repos/cloud-kinetix-oss/ck-ade/installation") {
      const auth = headers.get("authorization") ?? "";
      assert.ok(auth.startsWith("Bearer "));
      const jwt = auth.slice("Bearer ".length);
      const [h, p, sig] = jwt.split(".");
      assert.ok(h && p && sig);
      const verifier = crypto.createVerify("RSA-SHA256");
      verifier.update(`${h}.${p}`);
      verifier.end();
      const valid = verifier.verify(
        TEST_APP_KEYPAIR.publicKey,
        Buffer.from(sig.replaceAll("-", "+").replaceAll("_", "/"), "base64"),
      );
      assert.equal(valid, true, "GitHub App JWT RS256 signature must verify");
      recorded.jwtVerified = true;
      return jsonResponse({ id: 4242 });
    }

    // 6. Scoped installation token minting.
    if (pathname === "/app/installations/4242/access_tokens" && method === "POST") {
      recorded.tokenScopeBody = JSON.parse(String(init?.body ?? "{}"));
      return jsonResponse({ token: "fork-installation-token" }, 201);
    }

    if (pathname === "/repos/cloud-kinetix-oss/ck-ade") {
      return jsonResponse({
        full_name: "cloud-kinetix-oss/ck-ade",
        private: state.repoPrivate,
        visibility: state.repoVisibility,
        default_branch: state.defaultBranch,
      });
    }

    if (pathname === "/repos/cloud-kinetix-oss/ck-ade/actions/runs/555") {
      return jsonResponse({
        id: 555,
        event: state.runEvent,
        head_branch: state.runHeadBranch,
        head_sha: state.runHeadSha,
        path: state.runPath,
        status: state.runStatus,
        conclusion: state.runConclusion,
        actor: { login: state.runActor, type: "User" },
        triggering_actor: { login: state.runTriggeringActor, type: "User" },
      });
    }

    if (pathname === `/repos/cloud-kinetix-oss/ck-ade/compare/${state.runHeadSha}...${state.defaultBranch}`) {
      return jsonResponse({
        status: state.compareStatus,
        ahead_by: state.compareAheadBy,
        behind_by: state.compareBehindBy,
      });
    }

    // Remaining endpoints must use the scoped fork installation token.
    assert.equal(headers.get("authorization"), "Bearer fork-installation-token", `Unexpected auth on ${pathname}`);

    if (pathname === "/repos/cloud-kinetix-oss/ck-ade/git/ref/tags/ck-ade-v0.1.16") {
      return jsonResponse({
        ref: "refs/tags/ck-ade-v0.1.16",
        object: { type: "tag", sha: ANNOTATED_TAG_SHA },
      });
    }

    if (pathname === `/repos/cloud-kinetix-oss/ck-ade/git/tags/${ANNOTATED_TAG_SHA}`) {
      return jsonResponse({
        sha: ANNOTATED_TAG_SHA,
        object: { type: "commit", sha: state.tagCommitSha },
      });
    }

    if (pathname === "/repos/cloud-kinetix-oss/ck-ade/releases") {
      if (!state.releasePresent) return jsonResponse([]);
      return jsonResponse([
        {
          id: 777,
          tag_name: "ck-ade-v0.1.16",
          draft: state.releaseDraft,
          upload_url: "https://uploads.github.com/repos/cloud-kinetix-oss/ck-ade/releases/777/assets{?name,label}",
          assets: [],
        },
      ]);
    }

    if (pathname === "/repos/cloud-kinetix-oss/ck-ade/actions/runs/555/artifacts") {
      return jsonResponse({
        artifacts: [
          {
            id: 888,
            name: state.artifactName,
            expired: false,
            archive_download_url: "https://api.github.com/repos/cloud-kinetix-oss/ck-ade/actions/artifacts/888/zip",
          },
        ],
      });
    }

    if (pathname === "/repos/cloud-kinetix-oss/ck-ade/actions/artifacts/888/zip") {
      return new Response(null, {
        status: 302,
        headers: { location: "https://storage.example.invalid/signed-blob/artifact.zip" },
      });
    }

    throw new Error(`Unexpected mocked GitHub request: ${method} ${url}`);
  };

  return { fetchImpl, innerArchiveBytes, innerArchiveSha256, recorded };
}

function makeBaseOptions(expectedSha256: string, overrides: Partial<SignCiOptions> = {}): SignCiOptions {
  return {
    forkName: "ck-ade",
    tag: "ck-ade-v0.1.16",
    forkRunId: 555,
    expectedSha256,
    signerRunId: 9001,
    dispatcher: "tagger-one",
    runActor: "tagger-one",
    workflowContext: {
      ref: "refs/heads/main",
      eventName: "workflow_dispatch",
      sha: SIGNER_SHA,
      workflowSha: SIGNER_SHA,
      workflowRef: "cloud-kinetix-oss/release-signer/.github/workflows/sign.yml@refs/heads/main",
      signerRepo: "cloud-kinetix-oss/release-signer",
      expectedMainSha: SIGNER_SHA,
      runAttempt: 1,
    },
    signerGithubToken: "signer-github-token",
    appId: "123456",
    appPrivateKeyPem: TEST_APP_KEYPAIR.privateKey,
    allowlistPath: ALLOWLIST_PATH,
    ...overrides,
  };
}

function makeStubPipelineDeps(overrides: Partial<SignCiDeps> = {}): SignCiDeps {
  return {
    log: () => {},
    loadSigningCredentials: () => ({
      p12Buffer: Buffer.from("mock-p12"),
      p12Password: "mock-pass",
      notaryKeyPem: "-----BEGIN PRIVATE KEY-----\nmock\n-----END PRIVATE KEY-----\n",
      notaryKeyId: "MOCKKEY123",
      notaryIssuerId: "00000000-0000-0000-0000-000000000000",
    }),
    runPipeline: async (opts) => {
      fs.mkdirSync(opts.outputDir, { recursive: true });
      const base = `${opts.fork.artifactPrefix}-${opts.version}-${opts.fork.arch}`;
      const dmgPath = path.join(opts.outputDir, `${base}.dmg`);
      const zipPath = path.join(opts.outputDir, `${base}.zip`);
      const latestMacYmlPath = path.join(opts.outputDir, "latest-mac.yml");
      const sha256SumsPath = path.join(opts.outputDir, "SHA256SUMS");
      fs.writeFileSync(dmgPath, "signed-dmg");
      fs.writeFileSync(zipPath, "signed-zip");
      fs.writeFileSync(latestMacYmlPath, "version: 0.1.16\n");
      fs.writeFileSync(sha256SumsPath, `${"a".repeat(64)}  ${base}.dmg\n`);
      return {
        archiveSha256: opts.expectedSha256,
        bundleId: opts.fork.bundleId,
        zipPath,
        dmgPath,
        latestMacYmlPath,
        sha256SumsPath,
        latestMac: {
          version: opts.version,
          files: [],
          path: `${base}.zip`,
          sha512: "mock-sha512",
          releaseDate: "2026-12-16T00:00:00.000Z",
        },
        sha256Sums: { [`${base}.dmg`]: "a".repeat(64) },
        appNotarization: { submissionId: "app-sub", status: "Accepted" },
        dmgNotarization: { submissionId: "dmg-sub", status: "Accepted" },
        spctlAssessment: "accepted source=Notarized Developer ID",
      };
    },
    ...overrides,
  };
}

async function expectRefusal(fn: () => Promise<unknown>, expectedCode: RefusalCode): Promise<SignerRefusalError> {
  try {
    await fn();
    assert.fail(`Expected refusal ${expectedCode}, but operation succeeded`);
  } catch (err) {
    assert.ok(err instanceof SignerRefusalError, `Expected SignerRefusalError, got ${String(err)}`);
    assert.equal(err.code, expectedCode, `Expected refusal ${expectedCode}, got ${err.code}: ${err.message}`);
    assert.match(err.message, new RegExp(`REFUSED \\[${expectedCode}\\]`));
    return err;
  }
}

describe("sign-ci refusals (mocked GitHub API, every violation fails by name)", () => {
  it("refuses local-only signer-selftest entry in CI mode with LOCAL_ONLY_FORK before any API call", async () => {
    let apiCalled = false;
    const failFetch: FetchLike = async () => {
      apiCalled = true;
      throw new Error("must not call GitHub API for local-only fork");
    };

    await expectRefusal(
      () =>
        signCi(
          makeBaseOptions("a".repeat(64), {
            forkName: "signer-selftest",
            tag: "selftest-v0.1.0",
          }),
          makeStubPipelineDeps({ fetchImpl: failFetch }),
        ),
      "LOCAL_ONLY_FORK",
    );

    await expectRefusal(
      () =>
        verifyDispatchAndBuildSummary(
          {
            forkName: "signer-selftest",
            tag: "selftest-v0.1.0",
            forkRunId: 555,
            expectedSha256: "a".repeat(64),
            dispatcher: "dispatch-user",
            workflowContext: {
              ref: "refs/heads/main",
              eventName: "workflow_dispatch",
              sha: SIGNER_SHA,
              workflowSha: SIGNER_SHA,
              workflowRef: "cloud-kinetix-oss/release-signer/.github/workflows/sign.yml@refs/heads/main",
              signerRepo: "cloud-kinetix-oss/release-signer",
              expectedMainSha: SIGNER_SHA,
              runAttempt: 1,
            },
            allowlistPath: ALLOWLIST_PATH,
          },
          { fetchImpl: failFetch },
        ),
      "LOCAL_ONLY_FORK",
    );
    assert.equal(apiCalled, false);
  });

  it("matches ck-ade's real artifact name unsigned-mac-arm64-app and refuses mismatched names", async () => {
    const allowlist = loadAllowlist(ALLOWLIST_PATH);
    assert.equal(allowlist.forks["ck-ade"]?.artifactName, "unsigned-mac-arm64-app");

    const mock = createMockGitHub({ artifactName: "unsigned-app-mac-arm64" });
    await expectRefusal(
      () =>
        signCi(
          makeBaseOptions(mock.innerArchiveSha256),
          makeStubPipelineDeps({ fetchImpl: mock.fetchImpl }),
        ),
      "ARTIFACT_NOT_FOUND",
    );
    assert.equal(mock.recorded.tokenRevokedCount, 1);
  });

  it("refuses wrong ref with WRONG_REF before any API call or secret read", async () => {
    let apiCalled = false;
    let pipelineCalled = false;
    const opts = makeBaseOptions("a".repeat(64), {
      workflowContext: {
        ref: "refs/heads/feature-branch",
        eventName: "workflow_dispatch",
        sha: SIGNER_SHA,
        workflowSha: SIGNER_SHA,
        workflowRef: "cloud-kinetix-oss/release-signer/.github/workflows/sign.yml@refs/heads/feature-branch",
        signerRepo: "cloud-kinetix-oss/release-signer",
        runAttempt: 1,
      },
    });
    await expectRefusal(
      () =>
        signCi(
          opts,
          makeStubPipelineDeps({
            fetchImpl: async () => {
              apiCalled = true;
              throw new Error("must not call GitHub API on wrong ref");
            },
            runPipeline: async () => {
              pipelineCalled = true;
              throw new Error("must not run pipeline");
            },
          }),
        ),
      "WRONG_REF",
    );
    assert.equal(apiCalled, false);
    assert.equal(pipelineCalled, false);
  });

  it("refuses workflow SHA mismatch, wrong event, and re-runs (RERUN_NOT_ALLOWED)", async () => {
    await expectRefusal(
      () =>
        signCi(
          makeBaseOptions("a".repeat(64), {
            workflowContext: {
              ref: "refs/heads/main",
              eventName: "pull_request",
              sha: SIGNER_SHA,
              workflowSha: SIGNER_SHA,
              workflowRef: "cloud-kinetix-oss/release-signer/.github/workflows/sign.yml@refs/heads/main",
              signerRepo: "cloud-kinetix-oss/release-signer",
              runAttempt: 1,
            },
          }),
          makeStubPipelineDeps(),
        ),
      "WRONG_EVENT",
    );

    await expectRefusal(
      () =>
        signCi(
          makeBaseOptions("a".repeat(64), {
            workflowContext: {
              ref: "refs/heads/main",
              eventName: "workflow_dispatch",
              sha: SIGNER_SHA,
              workflowSha: "9".repeat(40),
              workflowRef: "cloud-kinetix-oss/release-signer/.github/workflows/sign.yml@refs/heads/main",
              signerRepo: "cloud-kinetix-oss/release-signer",
              runAttempt: 1,
            },
          }),
          makeStubPipelineDeps(),
        ),
      "WORKFLOW_SHA_MISMATCH",
    );

    await expectRefusal(
      () =>
        signCi(
          makeBaseOptions("a".repeat(64), {
            workflowContext: {
              ref: "refs/heads/main",
              eventName: "workflow_dispatch",
              sha: SIGNER_SHA,
              workflowSha: SIGNER_SHA,
              workflowRef: "cloud-kinetix-oss/release-signer/.github/workflows/sign.yml@refs/heads/main",
              signerRepo: "cloud-kinetix-oss/release-signer",
              runAttempt: 2,
            },
          }),
          makeStubPipelineDeps(),
        ),
      "RERUN_NOT_ALLOWED",
    );
  });

  it("defaults missing requireSecondApprover to false and allows self-approval while still requiring a human approval click", async () => {
    const allowlist = loadAllowlist(ALLOWLIST_PATH);
    assert.equal(allowlist.forks["ck-ade"]?.requireSecondApprover, false);
    assert.equal(allowlist.forks["signer-selftest"]?.requireSecondApprover, false);

    // Non-boolean requireSecondApprover must be refused with ALLOWLIST_INVALID.
    const rawYaml = fs.readFileSync(ALLOWLIST_PATH, "utf8");
    const badYaml = rawYaml.replace(
      "    artifactName: unsigned-mac-arm64-app",
      '    artifactName: unsigned-mac-arm64-app\n    requireSecondApprover: "yes"',
    );
    assert.throws(
      () => parseAllowlist(badYaml),
      (err: unknown) => err instanceof SignerRefusalError && err.code === "ALLOWLIST_INVALID",
    );

    // With default requireSecondApprover=false, one maintainer can tag, dispatch, and approve.
    const mockSelf = createMockGitHub({
      runActor: "solo-maintainer",
      runTriggeringActor: "solo-maintainer",
      approvals: [
        {
          environments: [{ name: "signing" }],
          state: "approved",
          user: { login: "Solo-Maintainer", type: "User" },
        },
      ],
    });
    const res = await signCi(
      makeBaseOptions(mockSelf.innerArchiveSha256, {
        dispatcher: "solo-maintainer",
        runActor: "solo-maintainer",
      }),
      makeStubPipelineDeps({ fetchImpl: mockSelf.fetchImpl }),
    );
    assert.deepEqual(res.approvers, ["Solo-Maintainer"]);
    assert.equal(mockSelf.recorded.tokenRevokedCount, 1);

    // Zero approvals (e.g. admin bypass) is STILL refused with APPROVAL_MISSING even when requireSecondApprover=false.
    const mockEmpty = createMockGitHub({ approvals: [] });
    await expectRefusal(
      () =>
        signCi(
          makeBaseOptions(mockEmpty.innerArchiveSha256),
          makeStubPipelineDeps({ fetchImpl: mockEmpty.fetchImpl }),
        ),
      "APPROVAL_MISSING",
    );
  });

  it("refuses self-approval against dispatcher, runActor, and fork tag pusher with SELF_APPROVAL when requireSecondApprover is true", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rs-two-person-"));
    const twoPersonAllowlist = path.join(tmp, "allowlist.yml");
    const rawYaml = fs.readFileSync(ALLOWLIST_PATH, "utf8").replace(
      "    artifactName: unsigned-mac-arm64-app",
      "    artifactName: unsigned-mac-arm64-app\n    requireSecondApprover: true",
    );
    fs.writeFileSync(twoPersonAllowlist, rawYaml, "utf8");

    try {
      // Case 1: Approver equals dispatcher (different letter case).
      const mock1 = createMockGitHub({
        approvals: [
          {
            environments: [{ name: "signing" }],
            state: "approved",
            user: { login: "Tagger-One", type: "User" },
          },
        ],
      });
      await expectRefusal(
        () =>
          signCi(
            makeBaseOptions(mock1.innerArchiveSha256, {
              dispatcher: "tagger-one",
              allowlistPath: twoPersonAllowlist,
            }),
            makeStubPipelineDeps({ fetchImpl: mock1.fetchImpl }),
          ),
        "SELF_APPROVAL",
      );

      // Case 2: Approver equals original GITHUB_ACTOR even when dispatcher differs.
      const mockActor = createMockGitHub({
        approvals: [
          {
            environments: [{ name: "signing" }],
            state: "approved",
            user: { login: "orig-actor", type: "User" },
          },
        ],
      });
      await expectRefusal(
        () =>
          signCi(
            makeBaseOptions(mockActor.innerArchiveSha256, {
              dispatcher: "other-dispatcher",
              runActor: "orig-actor",
              allowlistPath: twoPersonAllowlist,
            }),
            makeStubPipelineDeps({ fetchImpl: mockActor.fetchImpl }),
          ),
        "SELF_APPROVAL",
      );

      // Case 3: Dispatcher is someone else, but approver is the fork tag pusher.
      const mock2 = createMockGitHub({
        runTriggeringActor: "reviewer-two",
        runActor: "reviewer-two",
        approvals: [
          {
            environments: [{ name: "signing" }],
            state: "approved",
            user: { login: "reviewer-two", type: "User" },
          },
        ],
      });
      await expectRefusal(
        () =>
          signCi(
            makeBaseOptions(mock2.innerArchiveSha256, {
              dispatcher: "third-person",
              runActor: "third-person",
              allowlistPath: twoPersonAllowlist,
            }),
            makeStubPipelineDeps({ fetchImpl: mock2.fetchImpl }),
          ),
        "SELF_APPROVAL",
      );
      assert.equal(mock2.recorded.tokenRevokedCount, 1);

      // Case 4: Distinct second approver succeeds when requireSecondApprover is true.
      const mockOk = createMockGitHub();
      const okRes = await signCi(
        makeBaseOptions(mockOk.innerArchiveSha256, { allowlistPath: twoPersonAllowlist }),
        makeStubPipelineDeps({ fetchImpl: mockOk.fetchImpl }),
      );
      assert.deepEqual(okRes.approvers, ["reviewer-two"]);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("refuses private fork with PRIVATE_FORK and revokes minted fork token", async () => {
    const mock = createMockGitHub({ repoPrivate: true, repoVisibility: "private" });
    let pipelineCalled = false;
    await expectRefusal(
      () =>
        signCi(
          makeBaseOptions(mock.innerArchiveSha256),
          makeStubPipelineDeps({
            fetchImpl: mock.fetchImpl,
            runPipeline: async () => {
              pipelineCalled = true;
              throw new Error("must not run pipeline");
            },
          }),
        ),
      "PRIVATE_FORK",
    );
    assert.equal(pipelineCalled, false);
    assert.equal(mock.recorded.tokenRevokedCount, 1);
  });

  it("refuses commits not on the fork default branch (diverged or behind) with COMMIT_NOT_ON_DEFAULT_BRANCH", async () => {
    for (const badStatus of ["diverged", "behind"]) {
      const mock = createMockGitHub({
        compareStatus: badStatus,
        compareAheadBy: 0,
        compareBehindBy: 1,
      });
      await expectRefusal(
        () =>
          signCi(
            makeBaseOptions(mock.innerArchiveSha256),
            makeStubPipelineDeps({ fetchImpl: mock.fetchImpl }),
          ),
        "COMMIT_NOT_ON_DEFAULT_BRANCH",
      );
      assert.equal(mock.recorded.tokenRevokedCount, 1);
    }

    // "ahead" (older commit on default_branch) MUST be accepted!
    const mockAhead = createMockGitHub({
      compareStatus: "ahead",
      compareAheadBy: 3,
      compareBehindBy: 0,
    });
    const result = await signCi(
      makeBaseOptions(mockAhead.innerArchiveSha256),
      makeStubPipelineDeps({ fetchImpl: mockAhead.fetchImpl }),
    );
    assert.equal(result.compareStatus, "ahead");
    assert.equal(mockAhead.recorded.tokenRevokedCount, 1);
  });

  it("refuses fork run not triggered by push of the tag with RUN_NOT_TAG_PUSH", async () => {
    const mockDispatch = createMockGitHub({ runEvent: "workflow_dispatch" });
    await expectRefusal(
      () =>
        signCi(
          makeBaseOptions(mockDispatch.innerArchiveSha256),
          makeStubPipelineDeps({ fetchImpl: mockDispatch.fetchImpl }),
        ),
      "RUN_NOT_TAG_PUSH",
    );

    const mockBranch = createMockGitHub({ runEvent: "push", runHeadBranch: "main" });
    await expectRefusal(
      () =>
        signCi(
          makeBaseOptions(mockBranch.innerArchiveSha256),
          makeStubPipelineDeps({ fetchImpl: mockBranch.fetchImpl }),
        ),
      "RUN_NOT_TAG_PUSH",
    );
  });

  it("refuses fork run from unexpected workflow path with RUN_WORKFLOW_MISMATCH", async () => {
    const mock = createMockGitHub({ runPath: ".github/workflows/other.yml" });
    await expectRefusal(
      () =>
        signCi(
          makeBaseOptions(mock.innerArchiveSha256),
          makeStubPipelineDeps({ fetchImpl: mock.fetchImpl }),
        ),
      "RUN_WORKFLOW_MISMATCH",
    );
  });

  it("refuses unsuccessful or incomplete fork run with RUN_NOT_SUCCESSFUL", async () => {
    const mockFailed = createMockGitHub({ runStatus: "completed", runConclusion: "failure" });
    await expectRefusal(
      () =>
        signCi(
          makeBaseOptions(mockFailed.innerArchiveSha256),
          makeStubPipelineDeps({ fetchImpl: mockFailed.fetchImpl }),
        ),
      "RUN_NOT_SUCCESSFUL",
    );

    const mockRunning = createMockGitHub({ runStatus: "in_progress", runConclusion: null });
    await expectRefusal(
      () =>
        signCi(
          makeBaseOptions(mockRunning.innerArchiveSha256),
          makeStubPipelineDeps({ fetchImpl: mockRunning.fetchImpl }),
        ),
      "RUN_NOT_SUCCESSFUL",
    );
  });

  it("refuses tag/run SHA mismatch with TAG_COMMIT_MISMATCH", async () => {
    const mock = createMockGitHub({ tagCommitSha: "4".repeat(40) });
    await expectRefusal(
      () =>
        signCi(
          makeBaseOptions(mock.innerArchiveSha256),
          makeStubPipelineDeps({ fetchImpl: mock.fetchImpl }),
        ),
      "TAG_COMMIT_MISMATCH",
    );
  });

  it("refuses non-draft or missing release with RELEASE_NOT_DRAFT / DRAFT_RELEASE_NOT_FOUND", async () => {
    const mockPublished = createMockGitHub({ releaseDraft: false });
    await expectRefusal(
      () =>
        signCi(
          makeBaseOptions(mockPublished.innerArchiveSha256),
          makeStubPipelineDeps({ fetchImpl: mockPublished.fetchImpl }),
        ),
      "RELEASE_NOT_DRAFT",
    );

    const mockMissing = createMockGitHub({ releasePresent: false });
    await expectRefusal(
      () =>
        signCi(
          makeBaseOptions(mockMissing.innerArchiveSha256),
          makeStubPipelineDeps({ fetchImpl: mockMissing.fetchImpl }),
        ),
      "DRAFT_RELEASE_NOT_FOUND",
    );
  });

  it("refuses digest mismatch with ARCHIVE_DIGEST_MISMATCH before unpacking or signing", async () => {
    const mock = createMockGitHub();
    let pipelineCalled = false;
    let credsCalled = false;
    await expectRefusal(
      () =>
        signCi(
          makeBaseOptions("f".repeat(64)),
          makeStubPipelineDeps({
            fetchImpl: mock.fetchImpl,
            loadSigningCredentials: () => {
              credsCalled = true;
              throw new Error("must not load signing secrets on digest mismatch");
            },
            runPipeline: async () => {
              pipelineCalled = true;
              throw new Error("must not unpack/sign on digest mismatch");
            },
          }),
        ),
      "ARCHIVE_DIGEST_MISMATCH",
    );
    assert.equal(pipelineCalled, false);
    assert.equal(credsCalled, false);
    assert.equal(mock.recorded.tokenRevokedCount, 1);
  });

  it("CLI verify-context exits with code 2 and prints REFUSED [WRONG_REF] on non-main branch", async () => {
    try {
      await execFile(
        CLI_CI_PATH,
        [
          "verify-context",
          "--fork",
          "ck-ade",
          "--tag",
          "ck-ade-v0.1.16",
          "--run-id",
          "555",
          "--digest",
          "a".repeat(64),
        ],
        {
          env: {
            ...process.env,
            GITHUB_EVENT_NAME: "workflow_dispatch",
            GITHUB_REF: "refs/heads/side-branch",
            GITHUB_SHA: SIGNER_SHA,
            GITHUB_WORKFLOW_SHA: SIGNER_SHA,
            GITHUB_WORKFLOW_REF: "cloud-kinetix-oss/release-signer/.github/workflows/sign.yml@refs/heads/side-branch",
            GITHUB_REPOSITORY: "cloud-kinetix-oss/release-signer",
            GITHUB_RUN_ATTEMPT: "1",
          },
        },
      );
      assert.fail("verify-context should have failed");
    } catch (err: unknown) {
      const e = err as { code?: number; stderr?: string };
      assert.equal(e.code, 2);
      assert.match(e.stderr ?? "", /REFUSED \[WRONG_REF\]/);
    }
  });
});

describe("sign-ci verify_dispatch summary, happy path, and workflow policy checks", () => {
  it("verifyDispatchAndBuildSummary writes commit SHA, tag pusher, run actor, compare status, and digest without secrets", async () => {
    const mock = createMockGitHub({
      compareStatus: "ahead",
      compareAheadBy: 2,
      compareBehindBy: 0,
      runTriggeringActor: "pusher-user",
      runActor: "actor-user",
    });
    const tmpSummary = path.join(os.tmpdir(), `rs-dispatch-summary-${Date.now()}.md`);
    try {
      const result = await verifyDispatchAndBuildSummary(
        {
          forkName: "ck-ade",
          tag: "ck-ade-v0.1.16",
          forkRunId: 555,
          expectedSha256: mock.innerArchiveSha256,
          dispatcher: "dispatch-user",
          workflowContext: {
            ref: "refs/heads/main",
            eventName: "workflow_dispatch",
            sha: SIGNER_SHA,
            workflowSha: SIGNER_SHA,
            workflowRef: "cloud-kinetix-oss/release-signer/.github/workflows/sign.yml@refs/heads/main",
            signerRepo: "cloud-kinetix-oss/release-signer",
            expectedMainSha: SIGNER_SHA,
            runAttempt: 1,
          },
          allowlistPath: ALLOWLIST_PATH,
          stepSummaryPath: tmpSummary,
        },
        { fetchImpl: mock.fetchImpl },
      );

      assert.equal(result.commitSha, FORK_COMMIT_SHA);
      assert.equal(result.tagPusher, "pusher-user");
      assert.equal(result.runActor, "actor-user");
      const summary = fs.readFileSync(tmpSummary, "utf8");
      assert.match(summary, new RegExp(FORK_COMMIT_SHA));
      assert.match(summary, /pusher-user/);
      assert.match(summary, /actor-user/);
      assert.match(summary, /`ahead`/);
      assert.match(summary, new RegExp(mock.innerArchiveSha256));

      // Also refuses off-default-branch commit before approval gate.
      const badMock = createMockGitHub({ compareStatus: "diverged", compareBehindBy: 1 });
      await expectRefusal(
        () =>
          verifyDispatchAndBuildSummary(
            {
              forkName: "ck-ade",
              tag: "ck-ade-v0.1.16",
              forkRunId: 555,
              expectedSha256: badMock.innerArchiveSha256,
              dispatcher: "dispatch-user",
              workflowContext: {
                ref: "refs/heads/main",
                eventName: "workflow_dispatch",
                sha: SIGNER_SHA,
                workflowSha: SIGNER_SHA,
                workflowRef: "cloud-kinetix-oss/release-signer/.github/workflows/sign.yml@refs/heads/main",
                signerRepo: "cloud-kinetix-oss/release-signer",
                expectedMainSha: SIGNER_SHA,
                runAttempt: 1,
              },
              allowlistPath: ALLOWLIST_PATH,
            },
            { fetchImpl: badMock.fetchImpl },
          ),
        "COMMIT_NOT_ON_DEFAULT_BRANCH",
      );
    } finally {
      fs.rmSync(tmpSummary, { force: true });
    }
  });

  it("mints scoped token, strips auth on artifact redirect, signs via shared pipeline, uploads to draft, and revokes token", async () => {
    const mock = createMockGitHub();
    const tmpSummary = path.join(os.tmpdir(), `rs-ci-summary-${Date.now()}.md`);
    try {
      const result = await signCi(
        makeBaseOptions(mock.innerArchiveSha256, { stepSummaryPath: tmpSummary }),
        makeStubPipelineDeps({ fetchImpl: mock.fetchImpl }),
      );

      assert.equal(mock.recorded.jwtVerified, true);
      assert.deepEqual(mock.recorded.tokenScopeBody, {
        repositories: ["ck-ade"],
        permissions: { actions: "read", contents: "write" },
      });
      assert.equal(mock.recorded.storageAuthHeader, null);
      assert.equal(mock.recorded.patchCalls, 0);
      assert.equal(mock.recorded.tokenRevokedCount, 1);
      assert.deepEqual(mock.recorded.uploadedAssetNames, [
        "Cloud-Kinetix-ADE-0.1.16-arm64.dmg",
        "Cloud-Kinetix-ADE-0.1.16-arm64.zip",
        "latest-mac.yml",
        "SHA256SUMS",
      ]);
      assert.equal(result.draftReleaseId, 777);
      assert.deepEqual(result.approvers, ["reviewer-two"]);
      assert.match(fs.readFileSync(tmpSummary, "utf8"), /still a draft/);
    } finally {
      fs.rmSync(tmpSummary, { force: true });
    }
  });

  it("enforces workflow hardening invariants in .github/workflows/sign.yml and ci.yml", () => {
    const signYamlText = fs.readFileSync(path.join(REPO_ROOT, ".github/workflows/sign.yml"), "utf8");
    const ciYamlText = fs.readFileSync(path.join(REPO_ROOT, ".github/workflows/ci.yml"), "utf8");

    const signDoc = parseYaml(signYamlText) as {
      on: Record<string, unknown>;
      permissions: Record<string, unknown>;
      jobs: Record<
        string,
        {
          "runs-on": string;
          environment?: string;
          steps: Array<{ uses?: string; if?: string; with?: Record<string, unknown> }>;
        }
      >;
    };
    assert.deepEqual(Object.keys(signDoc.on), ["workflow_dispatch"]);
    assert.deepEqual(signDoc.permissions, {});
    assert.equal(signDoc.jobs.sign?.["runs-on"], "macos-15");
    assert.equal(signDoc.jobs.sign?.environment, "signing");
    assert.ok(
      signDoc.jobs.sign?.steps.some((s) => s.if === "always()"),
      "sign job must delete temporary keychain in an always() step",
    );

    // No dependency cache in sign.yml (defence against cache poisoning in the secret-bearing job).
    for (const job of Object.values(signDoc.jobs)) {
      for (const step of job.steps) {
        assert.equal(step.with?.cache, undefined, "sign.yml must not enable dependency cache");
      }
    }

    const ciDoc = parseYaml(ciYamlText) as {
      on: Record<string, unknown>;
      permissions: Record<string, unknown>;
      jobs: Record<string, { "runs-on": string; steps: Array<{ uses?: string }> }>;
    };
    assert.deepEqual(Object.keys(ciDoc.on).sort(), ["pull_request", "push"]);
    assert.doesNotMatch(ciYamlText, /pull_request_target/);
    assert.doesNotMatch(ciYamlText, /secrets\./);
    assert.deepEqual(ciDoc.permissions, {});
    assert.equal(ciDoc.jobs.check?.["runs-on"], "ubuntu-24.04");

    // Every action in both workflows must be pinned by full 40-char commit SHA.
    for (const doc of [signDoc, ciDoc]) {
      for (const job of Object.values(doc.jobs)) {
        for (const step of job.steps) {
          if (step.uses) {
            assert.match(step.uses, /@[0-9a-f]{40}$/, `Action must be pinned by full SHA: ${step.uses}`);
          }
        }
      }
    }
  });
});
