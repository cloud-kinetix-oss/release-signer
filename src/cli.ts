import * as path from "node:path";
import { parseArgs } from "node:util";
import { SignerRefusalError } from "./errors.ts";
import { signLocal } from "./sign-local.ts";

function usage(): string {
  return [
    "Usage:",
    "  sign-local --fork <name> --tag <tag> --archive <path> --sha256 <hex> --output <dir> [options]",
    "",
    "Required:",
    "  --fork <name>       Allowlisted fork name from allowlist.yml (e.g. ck-ade)",
    "  --tag <tag>         Release tag matching the fork's allowlist pattern",
    "  --archive <path>    Unsigned .app zip archive created with `ditto -c -k --keepParent`",
    "  --sha256 <hex>      Expected SHA-256 hex digest of the archive",
    "  --output <dir>      Output directory for signed .dmg, .zip, latest-mac.yml, SHA256SUMS",
    "",
    "Options:",
    "  --repo <path|url>   Local fork checkout/bare repo or remote URL for read-only tag lookup",
    "  --commit <sha>      Optional expected 40-char commit SHA that the tag must resolve to",
    "  --allowlist <path>  Path to allowlist.yml (default: <repo>/allowlist.yml)",
    "  -h, --help          Show this help message",
  ].join("\n");
}

async function main(): Promise<void> {
  const { values } = parseArgs({
    strict: true,
    allowPositionals: false,
    options: {
      fork: { type: "string" },
      tag: { type: "string" },
      archive: { type: "string" },
      sha256: { type: "string" },
      output: { type: "string" },
      repo: { type: "string" },
      commit: { type: "string" },
      allowlist: { type: "string" },
      help: { type: "boolean", short: "h" },
    },
  });

  if (values.help) {
    console.log(usage());
    return;
  }

  const missing: string[] = [];
  if (!values.fork) missing.push("--fork");
  if (!values.tag) missing.push("--tag");
  if (!values.archive) missing.push("--archive");
  if (!values.sha256) missing.push("--sha256");
  if (!values.output) missing.push("--output");

  if (missing.length > 0) {
    console.error(`Missing required arguments: ${missing.join(", ")}\n\n${usage()}`);
    process.exitCode = 1;
    return;
  }

  await signLocal({
    forkName: values.fork!,
    tag: values.tag!,
    archivePath: path.resolve(values.archive!),
    expectedSha256: values.sha256!,
    outputDir: path.resolve(values.output!),
    repo: values.repo,
    expectedCommit: values.commit,
    allowlistPath: values.allowlist ? path.resolve(values.allowlist) : undefined,
  });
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
