import { execFile as execFileCb } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { promisify } from "node:util";
import { stringify as stringifyYaml } from "yaml";
import { buildCleanChildEnv } from "./env.ts";
import { SignerRefusalError } from "./errors.ts";
import { sha256File, sha512FileBase64 } from "./verify.ts";

const execFile = promisify(execFileCb);

export async function buildDistributionZip(options: {
  readonly appPath: string;
  readonly zipPath: string;
}): Promise<void> {
  try {
    fs.rmSync(options.zipPath, { force: true });
    await execFile(
      "/usr/bin/ditto",
      [
        "-c",
        "-k",
        "--sequesterRsrc",
        "--keepParent",
        options.appPath,
        options.zipPath,
      ],
      { env: buildCleanChildEnv() },
    );
  } catch (err) {
    throw new SignerRefusalError("PACKAGING_FAILED", `failed to build zip ${path.basename(options.zipPath)}`, {
      cause: err,
    });
  }
}

export async function buildDistributionDmg(options: {
  readonly appPath: string;
  readonly dmgPath: string;
  readonly volumeName: string;
  readonly workDir: string;
}): Promise<void> {
  const { appPath, dmgPath, volumeName, workDir } = options;
  const stageDir = path.join(workDir, "dmg-stage");
  fs.rmSync(stageDir, { recursive: true, force: true });
  fs.mkdirSync(stageDir, { recursive: true, mode: 0o700 });

  const cleanEnv = buildCleanChildEnv();
  try {
    const stagedApp = path.join(stageDir, path.basename(appPath));
    await execFile("/usr/bin/ditto", [appPath, stagedApp], { env: cleanEnv });
    fs.symlinkSync("/Applications", path.join(stageDir, "Applications"));

    fs.rmSync(dmgPath, { force: true });
    await execFile(
      "/usr/bin/hdiutil",
      [
        "create",
        "-volname",
        volumeName,
        "-srcfolder",
        stageDir,
        "-ov",
        "-format",
        "UDZO",
        "-imagekey",
        "zlib-level=9",
        dmgPath,
      ],
      { env: cleanEnv },
    );
  } catch (err) {
    throw new SignerRefusalError("PACKAGING_FAILED", `failed to build dmg ${path.basename(dmgPath)}`, {
      cause: err,
    });
  } finally {
    fs.rmSync(stageDir, { recursive: true, force: true });
  }
}

export async function signDmg(options: {
  readonly dmgPath: string;
  readonly identity: string;
  readonly keychainPath: string;
}): Promise<void> {
  const { dmgPath, identity, keychainPath } = options;
  const cleanEnv = buildCleanChildEnv();
  try {
    await execFile(
      "/usr/bin/codesign",
      [
        "--force",
        "--sign",
        identity,
        "--keychain",
        keychainPath,
        "--timestamp",
        dmgPath,
      ],
      { env: cleanEnv },
    );
    await execFile("/usr/bin/codesign", ["--verify", "--strict", dmgPath], { env: cleanEnv });
  } catch (err) {
    throw new SignerRefusalError("SIGNING_FAILED", `failed to sign dmg ${path.basename(dmgPath)}`, {
      cause: err,
    });
  }
}

export interface LatestMacManifest {
  readonly version: string;
  readonly files: ReadonlyArray<{
    readonly url: string;
    readonly sha512: string;
    readonly size: number;
  }>;
  readonly path: string;
  readonly sha512: string;
  readonly releaseDate: string;
}

export async function writeLatestMacYml(options: {
  readonly version: string;
  readonly zipPath: string;
  readonly dmgPath: string;
  readonly outputPath: string;
  readonly releaseDate?: string | undefined;
}): Promise<LatestMacManifest> {
  const { version, zipPath, dmgPath, outputPath } = options;
  const releaseDate = options.releaseDate ?? new Date().toISOString();

  const [zipSha512, dmgSha512] = await Promise.all([
    sha512FileBase64(zipPath),
    sha512FileBase64(dmgPath),
  ]);
  const zipSize = fs.statSync(zipPath).size;
  const dmgSize = fs.statSync(dmgPath).size;
  const zipName = path.basename(zipPath);
  const dmgName = path.basename(dmgPath);

  const manifest: LatestMacManifest = {
    version,
    files: [
      { url: zipName, sha512: zipSha512, size: zipSize },
      { url: dmgName, sha512: dmgSha512, size: dmgSize },
    ],
    path: zipName,
    sha512: zipSha512,
    releaseDate,
  };

  fs.writeFileSync(outputPath, stringifyYaml(manifest, { lineWidth: 0 }), "utf8");
  return manifest;
}

export async function writeSha256Sums(options: {
  readonly filePaths: readonly string[];
  readonly outputPath: string;
}): Promise<Record<string, string>> {
  const sorted = [...options.filePaths].sort((a, b) =>
    path.basename(a).localeCompare(path.basename(b)),
  );
  const sums: Record<string, string> = {};
  const lines: string[] = [];

  for (const filePath of sorted) {
    const digest = await sha256File(filePath);
    const name = path.basename(filePath);
    sums[name] = digest;
    lines.push(`${digest}  ${name}`);
  }

  fs.writeFileSync(options.outputPath, `${lines.join("\n")}\n`, "utf8");
  return sums;
}
