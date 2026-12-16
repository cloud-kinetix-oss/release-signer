import * as fs from "node:fs";
import * as path from "node:path";
import { parseArgs } from "node:util";
import { packager } from "@electron/packager";

const { values } = parseArgs({
  strict: true,
  allowPositionals: false,
  options: {
    out: { type: "string" },
    version: { type: "string", default: "0.1.0" },
  },
});

if (!values.out) {
  console.error("Usage: node selftest/build.mjs --out <dir> [--version <semver>]");
  process.exit(1);
}

const outDir = path.resolve(values.out);
fs.mkdirSync(outDir, { recursive: true });

const appPaths = await packager({
  dir: import.meta.dirname,
  out: outDir,
  name: "Signer Selftest",
  appBundleId: "com.cloudkinetix.signer-selftest",
  appVersion: values.version,
  buildVersion: values.version,
  platform: "darwin",
  arch: "arm64",
  osxSign: false,
  overwrite: true,
  quiet: true,
  asar: true,
  ignore: [
    /^\/node_modules(\/|$)/,
    /^\/build\.mjs$/,
    /^\/pnpm-lock\.yaml$/,
    /^\/pnpm-workspace\.yaml$/,
    /^\/\.npmrc$/,
  ],
});

const packagedDir = appPaths[0];
if (!packagedDir) {
  throw new Error("@electron/packager returned no output directory");
}
const appPath = path.join(packagedDir, "Signer Selftest.app");
if (!fs.existsSync(appPath)) {
  throw new Error(`Expected packaged app at ${appPath}`);
}
console.log(appPath);
