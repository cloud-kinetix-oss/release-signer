import * as fs from "node:fs";
import { parse as parseYaml } from "yaml";
import { SignerRefusalError } from "./errors.ts";

export interface ForkConfig {
  readonly name: string;
  readonly repo: string;
  readonly bundleId: string;
  readonly appName: string;
  readonly artifactPrefix: string;
  readonly arch: "arm64";
  readonly tagPattern: string;
  readonly tagPrefix: string;
  readonly localOnly: boolean;
  readonly requireSecondApprover: boolean;
  readonly releaseWorkflow: string | null;
  readonly artifactName: string | null;
  readonly entitlements: readonly string[];
  readonly extraForbiddenAssetHashes: readonly string[];
  readonly passkeyProvisioningProfile: null;
}

export interface Allowlist {
  readonly version: 1;
  readonly teamId: string;
  readonly passPrefix: string;
  readonly forks: Readonly<Record<string, ForkConfig>>;
}

const ENTITLEMENT_KEY_PATTERN = /^[a-z0-9][a-z0-9.-]*[a-z0-9]$/u;
const BUNDLE_ID_PATTERN = /^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/u;
const REPO_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/u;
const TEAM_ID_PATTERN = /^[A-Z0-9]{10}$/u;
const SEMVER_PATTERN = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/u;
const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/u;
const ALLOWED_FORK_KEYS = new Set([
  "repo",
  "bundleId",
  "appName",
  "artifactPrefix",
  "arch",
  "tagPattern",
  "tagPrefix",
  "localOnly",
  "requireSecondApprover",
  "releaseWorkflow",
  "artifactName",
  "entitlements",
  "extraForbiddenAssetHashes",
  "passkeyProvisioningProfile",
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requireString(obj: Record<string, unknown>, key: string, context: string): string {
  const value = obj[key];
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new SignerRefusalError("ALLOWLIST_INVALID", `${context}.${key} must be a non-empty string`);
  }
  return value.trim();
}

export function parseAllowlist(yamlText: string): Allowlist {
  let raw: unknown;
  try {
    raw = parseYaml(yamlText);
  } catch (err) {
    throw new SignerRefusalError("ALLOWLIST_INVALID", "allowlist.yml is not valid YAML", { cause: err });
  }

  if (!isRecord(raw)) {
    throw new SignerRefusalError("ALLOWLIST_INVALID", "allowlist root must be a mapping");
  }
  if (raw.version !== 1) {
    throw new SignerRefusalError("ALLOWLIST_INVALID", `unsupported allowlist version: ${String(raw.version)}`);
  }

  const teamId = requireString(raw, "teamId", "allowlist");
  if (!TEAM_ID_PATTERN.test(teamId)) {
    throw new SignerRefusalError("ALLOWLIST_INVALID", `invalid Apple Team ID: ${teamId}`);
  }

  const passPrefix = requireString(raw, "passPrefix", "allowlist");
  if (passPrefix.startsWith("/") || passPrefix.includes("..")) {
    throw new SignerRefusalError("ALLOWLIST_INVALID", `invalid passPrefix: ${passPrefix}`);
  }

  if (!isRecord(raw.forks)) {
    throw new SignerRefusalError("ALLOWLIST_INVALID", "allowlist.forks must be a mapping");
  }

  const forks: Record<string, ForkConfig> = {};
  for (const [name, entry] of Object.entries(raw.forks)) {
    if (!/^[a-z0-9][a-z0-9-]*$/u.test(name)) {
      throw new SignerRefusalError("ALLOWLIST_INVALID", `invalid fork key: ${name}`);
    }
    if (!isRecord(entry)) {
      throw new SignerRefusalError("ALLOWLIST_INVALID", `forks.${name} must be a mapping`);
    }

    const ctx = `forks.${name}`;
    for (const key of Object.keys(entry)) {
      if (!ALLOWED_FORK_KEYS.has(key)) {
        throw new SignerRefusalError(
          "ALLOWLIST_INVALID",
          `${ctx}.${key} is not an allowed fork configuration key`,
        );
      }
    }
    const repo = requireString(entry, "repo", ctx);
    if (!REPO_PATTERN.test(repo)) {
      throw new SignerRefusalError("ALLOWLIST_INVALID", `${ctx}.repo must be owner/name: ${repo}`);
    }

    const bundleId = requireString(entry, "bundleId", ctx);
    if (!BUNDLE_ID_PATTERN.test(bundleId)) {
      throw new SignerRefusalError("ALLOWLIST_INVALID", `${ctx}.bundleId is invalid: ${bundleId}`);
    }

    const appName = requireString(entry, "appName", ctx);
    const artifactPrefix = requireString(entry, "artifactPrefix", ctx);
    if (!/^[A-Za-z0-9._-]+$/u.test(artifactPrefix)) {
      throw new SignerRefusalError("ALLOWLIST_INVALID", `${ctx}.artifactPrefix contains unsafe characters`);
    }

    const arch = requireString(entry, "arch", ctx);
    if (arch !== "arm64") {
      throw new SignerRefusalError("ALLOWLIST_INVALID", `${ctx}.arch must be "arm64", got "${arch}"`);
    }

    const tagPattern = requireString(entry, "tagPattern", ctx);
    const tagPrefix = requireString(entry, "tagPrefix", ctx);

    let localOnly = false;
    if (entry.localOnly !== undefined) {
      if (typeof entry.localOnly !== "boolean") {
        throw new SignerRefusalError("ALLOWLIST_INVALID", `${ctx}.localOnly must be a boolean`);
      }
      localOnly = entry.localOnly;
    }

    let requireSecondApprover = false;
    if (entry.requireSecondApprover !== undefined) {
      if (typeof entry.requireSecondApprover !== "boolean") {
        throw new SignerRefusalError(
          "ALLOWLIST_INVALID",
          `${ctx}.requireSecondApprover must be a boolean`,
        );
      }
      requireSecondApprover = entry.requireSecondApprover;
    }

    let releaseWorkflow: string | null = null;
    let artifactName: string | null = null;
    if (!localOnly) {
      releaseWorkflow = requireString(entry, "releaseWorkflow", ctx);
      if (!/^\.github\/workflows\/[A-Za-z0-9._-]+\.ya?ml$/u.test(releaseWorkflow)) {
        throw new SignerRefusalError(
          "ALLOWLIST_INVALID",
          `${ctx}.releaseWorkflow must be under .github/workflows/: ${releaseWorkflow}`,
        );
      }
      artifactName = requireString(entry, "artifactName", ctx);
      if (!/^[A-Za-z0-9._-]+$/u.test(artifactName)) {
        throw new SignerRefusalError(
          "ALLOWLIST_INVALID",
          `${ctx}.artifactName contains unsafe characters: ${artifactName}`,
        );
      }
    } else if (entry.releaseWorkflow !== undefined || entry.artifactName !== undefined) {
      throw new SignerRefusalError(
        "ALLOWLIST_INVALID",
        `${ctx} is localOnly and must not declare releaseWorkflow or artifactName`,
      );
    }

    const rawEntitlements = entry.entitlements;
    if (!Array.isArray(rawEntitlements) || rawEntitlements.length === 0) {
      throw new SignerRefusalError("ALLOWLIST_INVALID", `${ctx}.entitlements must be a non-empty list`);
    }
    const entitlements: string[] = [];
    for (const item of rawEntitlements) {
      if (typeof item !== "string" || !ENTITLEMENT_KEY_PATTERN.test(item)) {
        throw new SignerRefusalError("ALLOWLIST_INVALID", `${ctx}.entitlements has invalid key: ${String(item)}`);
      }
      entitlements.push(item);
    }

    const extraForbiddenAssetHashes: string[] = [];
    if (entry.extraForbiddenAssetHashes !== undefined) {
      if (!Array.isArray(entry.extraForbiddenAssetHashes)) {
        throw new SignerRefusalError(
          "ALLOWLIST_INVALID",
          `${ctx}.extraForbiddenAssetHashes must be a list of SHA-256 hex digests`,
        );
      }
      for (const item of entry.extraForbiddenAssetHashes) {
        if (typeof item !== "string" || !SHA256_HEX_PATTERN.test(item.trim().toLowerCase())) {
          throw new SignerRefusalError(
            "ALLOWLIST_INVALID",
            `${ctx}.extraForbiddenAssetHashes may only add valid 64-hex SHA-256 digests, got: ${String(item)}`,
          );
        }
        extraForbiddenAssetHashes.push(item.trim().toLowerCase());
      }
    }

    if (entry.passkeyProvisioningProfile !== null && entry.passkeyProvisioningProfile !== undefined) {
      throw new SignerRefusalError(
        "ALLOWLIST_INVALID",
        `${ctx}.passkeyProvisioningProfile is not yet supported in local mode and must be null`,
      );
    }

    forks[name] = {
      name,
      repo,
      bundleId,
      appName,
      artifactPrefix,
      arch: "arm64",
      tagPattern,
      tagPrefix,
      localOnly,
      requireSecondApprover,
      releaseWorkflow,
      artifactName,
      entitlements,
      extraForbiddenAssetHashes,
      passkeyProvisioningProfile: null,
    };
  }

  return { version: 1, teamId, passPrefix, forks };
}

export function loadAllowlist(filePath: string): Allowlist {
  if (!fs.existsSync(filePath)) {
    throw new SignerRefusalError("ALLOWLIST_INVALID", `allowlist file not found: ${filePath}`);
  }
  return parseAllowlist(fs.readFileSync(filePath, "utf8"));
}

export function resolveFork(allowlist: Allowlist, forkName: string): ForkConfig {
  const fork = Object.hasOwn(allowlist.forks, forkName) ? allowlist.forks[forkName] : undefined;
  if (!fork) {
    throw new SignerRefusalError(
      "FORK_NOT_ALLOWLISTED",
      `fork "${forkName}" is not in allowlist.yml (allowed: ${Object.keys(allowlist.forks).join(", ") || "none"})`,
    );
  }
  return fork;
}

function globToRegex(glob: string): RegExp {
  const escaped = glob.replace(/[.+?^${}()|[\]\\]/gu, "\\$&").replaceAll("*", ".*");
  return new RegExp(`^${escaped}$`, "u");
}

export function validateTag(fork: ForkConfig, tag: string): string {
  if (!globToRegex(fork.tagPattern).test(tag) || !tag.startsWith(fork.tagPrefix)) {
    throw new SignerRefusalError(
      "TAG_PATTERN_MISMATCH",
      `tag "${tag}" does not match allowlisted pattern "${fork.tagPattern}" for fork "${fork.name}"`,
    );
  }
  const version = tag.slice(fork.tagPrefix.length);
  if (!SEMVER_PATTERN.test(version)) {
    throw new SignerRefusalError(
      "TAG_PATTERN_MISMATCH",
      `tag "${tag}" has invalid semver version "${version}" after prefix "${fork.tagPrefix}"`,
    );
  }
  return version;
}

export function renderEntitlementsPlist(entitlements: readonly string[]): string {
  const entries = entitlements
    .map((key) => {
      if (!ENTITLEMENT_KEY_PATTERN.test(key)) {
        throw new SignerRefusalError("ALLOWLIST_INVALID", `refusing unsafe entitlement key: ${key}`);
      }
      return `    <key>${key}</key>\n    <true/>`;
    })
    .join("\n");

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    "  <dict>",
    entries,
    "  </dict>",
    "</plist>",
    "",
  ].join("\n");
}
