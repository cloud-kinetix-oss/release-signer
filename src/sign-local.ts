import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import {
  loadAllowlist,
  renderEntitlementsPlist,
  resolveFork,
  validateTag,
  type ForkConfig,
} from "./allowlist.ts";
import { loadCredentialsFromPass, type SigningCredentials } from "./credentials.ts";
import { withTemporaryKeychain, type TemporaryKeychainHandle } from "./keychain.ts";
import {
  buildDistributionDmg,
  buildDistributionZip,
  signDmg,
  writeLatestMacYml,
  writeSha256Sums,
  type LatestMacManifest,
} from "./package.ts";
import {
  notarizeAndStaple,
  signAppBundle,
  verifyGatekeeperApp,
  withNotaryKeyFile,
  type NotarizationResult,
} from "./sign.ts";
import { extractAndVerifyBundle, resolveTagCommit, verifyArchiveDigest } from "./verify.ts";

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

export interface SignLocalResult {
  readonly fork: ForkConfig;
  readonly tag: string;
  readonly version: string;
  readonly commitSha: string;
  readonly archiveSha256: string;
  readonly bundleId: string;
  readonly zipPath: string;
  readonly dmgPath: string;
  readonly latestMacYmlPath: string;
  readonly sha256SumsPath: string;
  readonly latestMac: LatestMacManifest;
  readonly appNotarization: NotarizationResult;
  readonly dmgNotarization: NotarizationResult;
  readonly spctlAssessment: string;
}

export interface SignLocalDeps {
  readonly loadCredentials?: (passPrefix: string) => Promise<SigningCredentials>;
  readonly withKeychain?: typeof withTemporaryKeychain;
  readonly signApp?: typeof signAppBundle;
  readonly notarize?: typeof notarizeAndStaple;
  readonly verifyGatekeeper?: typeof verifyGatekeeperApp;
  readonly signDmg?: typeof signDmg;
  readonly verifyArch?: boolean;
  readonly log?: (line: string) => void;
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

  const archiveSha256 = await verifyArchiveDigest(options.archivePath, options.expectedSha256);
  log(`[verify] archive sha256 matches (${archiveSha256})`);

  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "release-signer-"));
  fs.chmodSync(workDir, 0o700);

  const cleanupWorkDir = (): void => {
    fs.rmSync(workDir, { recursive: true, force: true });
  };
  const onSignal = (signal: NodeJS.Signals): void => {
    cleanupWorkDir();
    process.exit(signal === "SIGINT" ? 130 : 143);
  };
  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);

  try {
    const extractDir = path.join(workDir, "extract");
    const bundle = await extractAndVerifyBundle({
      archivePath: options.archivePath,
      extractDir,
      fork,
      verifyArch: deps.verifyArch ?? true,
    });
    log(`[verify] bundle ${path.basename(bundle.appPath)} has CFBundleIdentifier=${bundle.bundleId}`);

    const entitlementsPath = path.join(workDir, "entitlements.plist");
    fs.writeFileSync(entitlementsPath, renderEntitlementsPlist(fork.entitlements), { mode: 0o600 });

    const loadCredentials = deps.loadCredentials ?? loadCredentialsFromPass;
    log(`[auth] reading signing credentials from pass (${allowlist.passPrefix}/*)`);
    const creds = await loadCredentials(allowlist.passPrefix);

    const withKeychain = deps.withKeychain ?? withTemporaryKeychain;
    const doSignApp = deps.signApp ?? signAppBundle;
    const doNotarize = deps.notarize ?? notarizeAndStaple;
    const doVerifyGatekeeper = deps.verifyGatekeeper ?? verifyGatekeeperApp;
    const doSignDmg = deps.signDmg ?? signDmg;

    fs.mkdirSync(options.outputDir, { recursive: true });
    const artifactBase = `${fork.artifactPrefix}-${version}-${fork.arch}`;
    const zipPath = path.join(options.outputDir, `${artifactBase}.zip`);
    const dmgPath = path.join(options.outputDir, `${artifactBase}.dmg`);
    const latestMacYmlPath = path.join(options.outputDir, "latest-mac.yml");
    const sha256SumsPath = path.join(options.outputDir, "SHA256SUMS");

    return await withKeychain(
      {
        p12Buffer: creds.p12Buffer,
        p12Password: creds.p12Password,
        teamId: allowlist.teamId,
        workDir,
      },
      async (kc: TemporaryKeychainHandle) => {
        log(`[sign] signing ${path.basename(bundle.appPath)} with hardened runtime and allowlist entitlements`);
        await doSignApp({
          appPath: bundle.appPath,
          entitlementsPath,
          expectedEntitlements: fork.entitlements,
          identity: kc.identityHash,
          keychainPath: kc.keychainPath,
        });

        return await withNotaryKeyFile(
          { workDir, keyId: creds.notaryKeyId, keyPem: creds.notaryKeyPem },
          async (notaryKeyPath) => {
            log(`[notarize] submitting ${path.basename(bundle.appPath)} to Apple notary service`);
            const appNotarization = await doNotarize({
              targetPath: bundle.appPath,
              isAppBundle: true,
              notaryKeyPath,
              notaryKeyId: creds.notaryKeyId,
              notaryIssuerId: creds.notaryIssuerId,
              workDir,
            });
            log(`[notarize] app accepted (${appNotarization.submissionId}) and stapled`);

            const spctlAssessment = await doVerifyGatekeeper(bundle.appPath);
            log(`[verify] ${spctlAssessment.replace(/\s+/gu, " ")}`);

            log(`[package] building ${path.basename(zipPath)}`);
            await buildDistributionZip({ appPath: bundle.appPath, zipPath });

            log(`[package] building ${path.basename(dmgPath)}`);
            await buildDistributionDmg({
              appPath: bundle.appPath,
              dmgPath,
              volumeName: `${fork.appName} ${version}`,
              workDir,
            });

            log(`[sign] signing ${path.basename(dmgPath)}`);
            await doSignDmg({
              dmgPath,
              identity: kc.identityHash,
              keychainPath: kc.keychainPath,
            });

            log(`[notarize] submitting ${path.basename(dmgPath)} to Apple notary service`);
            const dmgNotarization = await doNotarize({
              targetPath: dmgPath,
              isAppBundle: false,
              notaryKeyPath,
              notaryKeyId: creds.notaryKeyId,
              notaryIssuerId: creds.notaryIssuerId,
              workDir,
            });
            log(`[notarize] dmg accepted (${dmgNotarization.submissionId}) and stapled`);

            const latestMac = await writeLatestMacYml({
              version,
              zipPath,
              dmgPath,
              outputPath: latestMacYmlPath,
            });
            await writeSha256Sums({
              filePaths: [dmgPath, zipPath, latestMacYmlPath],
              outputPath: sha256SumsPath,
            });
            log(`[done] wrote ${path.basename(dmgPath)}, ${path.basename(zipPath)}, latest-mac.yml, SHA256SUMS`);

            return {
              fork,
              tag: options.tag,
              version,
              commitSha,
              archiveSha256,
              bundleId: bundle.bundleId,
              zipPath,
              dmgPath,
              latestMacYmlPath,
              sha256SumsPath,
              latestMac,
              appNotarization,
              dmgNotarization,
              spctlAssessment,
            };
          },
        );
      },
    );
  } finally {
    process.off("SIGINT", onSignal);
    process.off("SIGTERM", onSignal);
    cleanupWorkDir();
  }
}
