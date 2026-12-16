import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { renderEntitlementsPlist, type ForkConfig } from "./allowlist.ts";
import { loadForbiddenAssetHashes, verifyNoBrandMarks } from "./brand.ts";
import { registerCleanup } from "./cleanup.ts";
import type { SigningCredentials } from "./credentials.ts";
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
import { extractAndVerifyBundle, verifyArchiveDigest } from "./verify.ts";

export interface SigningPipelineDeps {
  readonly withKeychain?: typeof withTemporaryKeychain;
  readonly signApp?: typeof signAppBundle;
  readonly notarize?: typeof notarizeAndStaple;
  readonly verifyGatekeeper?: typeof verifyGatekeeperApp;
  readonly signDmg?: typeof signDmg;
  readonly verifyArch?: boolean;
  readonly log?: (line: string) => void;
}

export interface SignAndPackageOptions {
  readonly fork: ForkConfig;
  readonly teamId: string;
  readonly version: string;
  readonly archivePath: string;
  readonly expectedSha256: string;
  readonly outputDir: string;
  readonly keychainPath?: string | undefined;
  readonly forbiddenAssetsPath?: string | undefined;
  readonly loadCredentials: () => Promise<SigningCredentials>;
}

export interface SignAndPackageResult {
  readonly archiveSha256: string;
  readonly bundleId: string;
  readonly zipPath: string;
  readonly dmgPath: string;
  readonly latestMacYmlPath: string;
  readonly sha256SumsPath: string;
  readonly latestMac: LatestMacManifest;
  readonly sha256Sums: Readonly<Record<string, string>>;
  readonly appNotarization: NotarizationResult;
  readonly dmgNotarization: NotarizationResult;
  readonly spctlAssessment: string;
}

export async function signAndPackageArchive(
  options: SignAndPackageOptions,
  deps: SigningPipelineDeps = {},
): Promise<SignAndPackageResult> {
  const log = deps.log ?? ((line: string) => console.log(line));
  const { fork, teamId, version, archivePath, expectedSha256, outputDir, keychainPath } = options;

  const archiveSha256 = await verifyArchiveDigest(archivePath, expectedSha256);
  log(`[verify] archive sha256 matches (${archiveSha256})`);

  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "release-signer-"));
  fs.chmodSync(workDir, 0o700);

  const cleanupWorkDir = (): void => {
    fs.rmSync(workDir, { recursive: true, force: true });
  };
  const unregisterWorkDirCleanup = registerCleanup(cleanupWorkDir);

  try {
    const extractDir = path.join(workDir, "extract");
    const bundle = await extractAndVerifyBundle({
      archivePath,
      extractDir,
      fork,
      expectedVersion: version,
      verifyArch: deps.verifyArch ?? true,
    });
    log(`[verify] bundle ${path.basename(bundle.appPath)} has CFBundleIdentifier=${bundle.bundleId}`);

    const forbiddenHashes = loadForbiddenAssetHashes(
      options.forbiddenAssetsPath,
      fork.extraForbiddenAssetHashes,
    );
    verifyNoBrandMarks({
      appPath: bundle.appPath,
      bundleId: bundle.bundleId,
      bundleName: bundle.bundleName,
      bundleDisplayName: bundle.bundleDisplayName,
      executableName: bundle.executableName,
      iconFile: bundle.iconFile,
      forbiddenHashes,
    });
    log(`[verify] brand check passed (${forbiddenHashes.size} forbidden asset hashes)`);

    const entitlementsPath = path.join(workDir, "entitlements.plist");
    fs.writeFileSync(entitlementsPath, renderEntitlementsPlist(fork.entitlements), { mode: 0o600 });

    const creds = await options.loadCredentials();

    const withKeychain = deps.withKeychain ?? withTemporaryKeychain;
    const doSignApp = deps.signApp ?? signAppBundle;
    const doNotarize = deps.notarize ?? notarizeAndStaple;
    const doVerifyGatekeeper = deps.verifyGatekeeper ?? verifyGatekeeperApp;
    const doSignDmg = deps.signDmg ?? signDmg;

    fs.mkdirSync(outputDir, { recursive: true });
    const artifactBase = `${fork.artifactPrefix}-${version}-${fork.arch}`;
    const zipPath = path.join(outputDir, `${artifactBase}.zip`);
    const dmgPath = path.join(outputDir, `${artifactBase}.dmg`);
    const latestMacYmlPath = path.join(outputDir, "latest-mac.yml");
    const sha256SumsPath = path.join(outputDir, "SHA256SUMS");

    return await withNotaryKeyFile(
      { workDir, keyId: creds.notaryKeyId, keyPem: creds.notaryKeyPem },
      async (notaryKeyPath) => {
        // Delete the temporary keychain as soon as DMG signing finishes, before waiting on DMG notarization.
        const { appNotarization, spctlAssessment } = await withKeychain(
          {
            p12Buffer: creds.p12Buffer,
            p12Password: creds.p12Password,
            teamId,
            workDir,
            keychainPath,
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

            log(`[notarize] submitting ${path.basename(bundle.appPath)} to Apple notary service`);
            const appNotary = await doNotarize({
              targetPath: bundle.appPath,
              isAppBundle: true,
              notaryKeyPath,
              notaryKeyId: creds.notaryKeyId,
              notaryIssuerId: creds.notaryIssuerId,
              workDir,
            });
            log(`[notarize] app accepted (${appNotary.submissionId}) and stapled`);

            const assessment = await doVerifyGatekeeper(bundle.appPath);
            log(`[verify] ${assessment.replace(/\s+/gu, " ")}`);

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

            return { appNotarization: appNotary, spctlAssessment: assessment };
          },
        );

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
        const sha256Sums = await writeSha256Sums({
          filePaths: [dmgPath, zipPath, latestMacYmlPath],
          outputPath: sha256SumsPath,
        });
        log(`[done] wrote ${path.basename(dmgPath)}, ${path.basename(zipPath)}, latest-mac.yml, SHA256SUMS`);

        return {
          archiveSha256,
          bundleId: bundle.bundleId,
          zipPath,
          dmgPath,
          latestMacYmlPath,
          sha256SumsPath,
          latestMac,
          sha256Sums,
          appNotarization,
          dmgNotarization,
          spctlAssessment,
        };
      },
    );
  } finally {
    unregisterWorkDirCleanup();
    cleanupWorkDir();
  }
}
