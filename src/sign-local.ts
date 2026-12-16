import * as path from "node:path";
import { loadAllowlist, resolveFork, validateTag, type ForkConfig } from "./allowlist.ts";
import { loadCredentialsFromPass, type SigningCredentials } from "./credentials.ts";
import {
  signAndPackageArchive,
  type SignAndPackageResult,
  type SigningPipelineDeps,
} from "./pipeline.ts";
import { resolveTagCommit } from "./verify.ts";

export interface SignLocalOptions {
  readonly forkName: string;
  readonly tag: string;
  readonly archivePath: string;
  readonly expectedSha256: string;
  readonly outputDir: string;
  readonly repo?: string | undefined;
  readonly expectedCommit?: string | undefined;
  readonly allowlistPath?: string | undefined;
}

export interface SignLocalResult extends SignAndPackageResult {
  readonly fork: ForkConfig;
  readonly tag: string;
  readonly version: string;
  readonly commitSha: string;
}

export interface SignLocalDeps extends SigningPipelineDeps {
  readonly loadCredentials?: (passPrefix: string) => Promise<SigningCredentials>;
}

const DEFAULT_ALLOWLIST_PATH = path.resolve(import.meta.dirname, "..", "allowlist.yml");

export async function signLocal(
  options: SignLocalOptions,
  deps: SignLocalDeps = {},
): Promise<SignLocalResult> {
  const log = deps.log ?? ((line: string) => console.log(line));
  const allowlistPath = options.allowlistPath ?? DEFAULT_ALLOWLIST_PATH;

  const allowlist = loadAllowlist(allowlistPath);
  const fork = resolveFork(allowlist, options.forkName);
  const version = validateTag(fork, options.tag);

  const repoLocation = options.repo ?? `https://github.com/${fork.repo}.git`;
  log(`[verify] looking up tag ${options.tag} in ${repoLocation}`);
  const commitSha = await resolveTagCommit({
    repo: repoLocation,
    tag: options.tag,
    expectedCommit: options.expectedCommit,
  });
  log(`[verify] tag ${options.tag} -> ${commitSha}`);

  const loadCredentials = deps.loadCredentials ?? loadCredentialsFromPass;
  const packaged = await signAndPackageArchive(
    {
      fork,
      teamId: allowlist.teamId,
      version,
      archivePath: options.archivePath,
      expectedSha256: options.expectedSha256,
      outputDir: options.outputDir,
      loadCredentials: () => {
        log(`[auth] reading signing credentials from pass (${allowlist.passPrefix}/*)`);
        return loadCredentials(allowlist.passPrefix);
      },
    },
    deps,
  );

  return {
    fork,
    tag: options.tag,
    version,
    commitSha,
    ...packaged,
  };
}
