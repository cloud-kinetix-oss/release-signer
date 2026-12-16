import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { SignerRefusalError } from "./errors.ts";

export type FetchLike = typeof globalThis.fetch;

export interface GitHubUser {
  readonly login: string;
  readonly type?: string | undefined;
}

export interface GitHubRunApproval {
  readonly environments: ReadonlyArray<{ readonly name: string }>;
  readonly state: string;
  readonly user: GitHubUser;
}

export interface GitHubRepository {
  readonly full_name: string;
  readonly private: boolean;
  readonly visibility?: string | undefined;
  readonly default_branch: string;
}

export interface GitHubCompareResult {
  readonly status: string;
  readonly ahead_by: number;
  readonly behind_by: number;
}

export interface GitHubWorkflowRun {
  readonly id: number;
  readonly event: string;
  readonly head_branch: string | null;
  readonly head_sha: string;
  readonly path: string;
  readonly status: string;
  readonly conclusion: string | null;
  readonly actor?: GitHubUser | null | undefined;
  readonly triggering_actor?: GitHubUser | null | undefined;
}

export interface GitHubArtifact {
  readonly id: number;
  readonly name: string;
  readonly expired: boolean;
  readonly archive_download_url: string;
}

export interface GitHubRelease {
  readonly id: number;
  readonly tag_name: string;
  readonly draft: boolean;
  readonly upload_url: string;
  readonly html_url?: string | undefined;
  readonly assets: ReadonlyArray<{ readonly name: string }>;
}

const API_HEADERS_BASE = {
  Accept: "application/vnd.github+json",
  "X-GitHub-Api-Version": "2022-11-28",
  "User-Agent": "cloud-kinetix-oss-release-signer",
} as const;

function base64UrlEncode(input: Buffer | string): string {
  return Buffer.from(input)
    .toString("base64")
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

export function createGitHubAppJwt(
  appId: string,
  privateKeyPem: string,
  nowEpochSeconds = Math.floor(Date.now() / 1000),
): string {
  const header = base64UrlEncode(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const payload = base64UrlEncode(
    JSON.stringify({
      iat: nowEpochSeconds - 60,
      exp: nowEpochSeconds + 540,
      iss: appId.trim(),
    }),
  );
  const signingInput = `${header}.${payload}`;
  const signer = crypto.createSign("RSA-SHA256");
  signer.update(signingInput);
  signer.end();
  const signature = base64UrlEncode(signer.sign(privateKeyPem));
  return `${signingInput}.${signature}`;
}

export class GitHubClient {
  readonly #fetchImpl: FetchLike;
  readonly #apiBaseUrl: string;

  constructor(options: { readonly fetchImpl?: FetchLike | undefined; readonly apiBaseUrl?: string | undefined } = {}) {
    this.#fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.#apiBaseUrl = (options.apiBaseUrl ?? "https://api.github.com").replace(/\/+$/u, "");
  }

  async #requestJson<T>(
    urlPath: string,
    options: {
      readonly method?: string;
      readonly token?: string | undefined;
      readonly body?: unknown;
      readonly allowNotFound?: boolean;
    },
  ): Promise<T | undefined> {
    const url = urlPath.startsWith("http://") || urlPath.startsWith("https://")
      ? urlPath
      : `${this.#apiBaseUrl}${urlPath}`;
    const headers: Record<string, string> = {
      ...API_HEADERS_BASE,
    };
    if (options.token) {
      headers.Authorization = `Bearer ${options.token}`;
    }
    const init: RequestInit = {
      method: options.method ?? "GET",
      headers,
    };
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(options.body);
    }

    let response: Response;
    try {
      response = await this.#fetchImpl(url, init);
    } catch (err) {
      throw new SignerRefusalError("GITHUB_API_ERROR", `GitHub API request failed for ${urlPath}`, {
        cause: err,
      });
    }

    if (options.allowNotFound && response.status === 404) {
      return undefined;
    }

    if (!response.ok) {
      const bodyText = await response.text().catch(() => "");
      throw new SignerRefusalError(
        "GITHUB_API_ERROR",
        `GitHub API ${options.method ?? "GET"} ${urlPath} returned HTTP ${response.status}: ${bodyText.slice(0, 300)}`,
      );
    }

    if (response.status === 204) {
      return undefined;
    }

    return (await response.json()) as T;
  }

  async mintForkInstallationToken(options: {
    readonly appId: string;
    readonly appPrivateKeyPem: string;
    readonly owner: string;
    readonly repo: string;
  }): Promise<string> {
    const jwt = createGitHubAppJwt(options.appId, options.appPrivateKeyPem);
    const installation = await this.#requestJson<{ readonly id: number }>(
      `/repos/${encodeURIComponent(options.owner)}/${encodeURIComponent(options.repo)}/installation`,
      { token: jwt },
    );
    if (!installation || typeof installation.id !== "number") {
      throw new SignerRefusalError(
        "GITHUB_API_ERROR",
        `GitHub App is not installed on ${options.owner}/${options.repo}`,
      );
    }

    const tokenRes = await this.#requestJson<{ readonly token: string }>(
      `/app/installations/${installation.id}/access_tokens`,
      {
        method: "POST",
        token: jwt,
        body: {
          repositories: [options.repo],
          permissions: {
            actions: "read",
            contents: "write",
          },
        },
      },
    );
    if (!tokenRes?.token) {
      throw new SignerRefusalError(
        "GITHUB_API_ERROR",
        `failed to mint scoped installation token for ${options.owner}/${options.repo}`,
      );
    }
    return tokenRes.token;
  }

  async revokeInstallationToken(options: { readonly token: string }): Promise<void> {
    try {
      await this.#fetchImpl(`${this.#apiBaseUrl}/installation/token`, {
        method: "DELETE",
        headers: {
          ...API_HEADERS_BASE,
          Authorization: `Bearer ${options.token}`,
        },
      });
    } catch {
      // Best-effort revocation during cleanup; never mask a prior verification or signing error.
    }
  }

  async getRunApprovals(options: {
    readonly owner: string;
    readonly repo: string;
    readonly runId: number;
    readonly token: string;
  }): Promise<GitHubRunApproval[]> {
    const data = await this.#requestJson<GitHubRunApproval[]>(
      `/repos/${encodeURIComponent(options.owner)}/${encodeURIComponent(options.repo)}/actions/runs/${options.runId}/approvals`,
      { token: options.token },
    );
    return Array.isArray(data) ? data : [];
  }

  async getRepository(options: {
    readonly owner: string;
    readonly repo: string;
    readonly token?: string | undefined;
  }): Promise<GitHubRepository> {
    const data = await this.#requestJson<GitHubRepository>(
      `/repos/${encodeURIComponent(options.owner)}/${encodeURIComponent(options.repo)}`,
      { token: options.token },
    );
    if (!data) {
      throw new SignerRefusalError(
        "GITHUB_API_ERROR",
        `repository ${options.owner}/${options.repo} was not returned`,
      );
    }
    return data;
  }

  async compareCommits(options: {
    readonly owner: string;
    readonly repo: string;
    readonly base: string;
    readonly head: string;
    readonly token?: string | undefined;
  }): Promise<GitHubCompareResult> {
    const basehead = `${encodeURIComponent(options.base)}...${encodeURIComponent(options.head)}`;
    const data = await this.#requestJson<GitHubCompareResult>(
      `/repos/${encodeURIComponent(options.owner)}/${encodeURIComponent(options.repo)}/compare/${basehead}`,
      { token: options.token },
    );
    if (!data || typeof data.status !== "string") {
      throw new SignerRefusalError(
        "GITHUB_API_ERROR",
        `compare ${options.base}...${options.head} returned an invalid response`,
      );
    }
    return data;
  }

  async getWorkflowRun(options: {
    readonly owner: string;
    readonly repo: string;
    readonly runId: number;
    readonly token?: string | undefined;
  }): Promise<GitHubWorkflowRun> {
    const data = await this.#requestJson<GitHubWorkflowRun>(
      `/repos/${encodeURIComponent(options.owner)}/${encodeURIComponent(options.repo)}/actions/runs/${options.runId}`,
      { token: options.token },
    );
    if (!data) {
      throw new SignerRefusalError(
        "GITHUB_API_ERROR",
        `workflow run ${options.runId} not found in ${options.owner}/${options.repo}`,
      );
    }
    return data;
  }

  async resolveTagCommit(options: {
    readonly owner: string;
    readonly repo: string;
    readonly tag: string;
    readonly token: string;
  }): Promise<string> {
    const refData = await this.#requestJson<{
      readonly object?: { readonly type?: string; readonly sha?: string };
    }>(
      `/repos/${encodeURIComponent(options.owner)}/${encodeURIComponent(options.repo)}/git/ref/tags/${encodeURIComponent(options.tag)}`,
      { token: options.token, allowNotFound: true },
    );

    if (!refData?.object?.sha || !refData.object.type) {
      throw new SignerRefusalError(
        "TAG_NOT_FOUND",
        `tag "${options.tag}" was not found in ${options.owner}/${options.repo}`,
      );
    }

    let objType = refData.object.type;
    let objSha = refData.object.sha;
    let hops = 0;
    while (objType === "tag" && hops < 5) {
      hops += 1;
      const tagObj = await this.#requestJson<{
        readonly object?: { readonly type?: string; readonly sha?: string };
      }>(
        `/repos/${encodeURIComponent(options.owner)}/${encodeURIComponent(options.repo)}/git/tags/${encodeURIComponent(objSha)}`,
        { token: options.token },
      );
      if (!tagObj?.object?.sha || !tagObj.object.type) {
        throw new SignerRefusalError(
          "TAG_NOT_FOUND",
          `annotated tag "${options.tag}" could not be dereferenced`,
        );
      }
      objType = tagObj.object.type;
      objSha = tagObj.object.sha;
    }

    if (objType !== "commit" || !/^[0-9a-f]{40}$/iu.test(objSha)) {
      throw new SignerRefusalError(
        "TAG_NOT_FOUND",
        `tag "${options.tag}" resolved to ${objType} ${objSha}, expected commit`,
      );
    }
    return objSha.toLowerCase();
  }

  async listRunArtifacts(options: {
    readonly owner: string;
    readonly repo: string;
    readonly runId: number;
    readonly token: string;
  }): Promise<GitHubArtifact[]> {
    const data = await this.#requestJson<{ readonly artifacts?: GitHubArtifact[] }>(
      `/repos/${encodeURIComponent(options.owner)}/${encodeURIComponent(options.repo)}/actions/runs/${options.runId}/artifacts?per_page=100`,
      { token: options.token },
    );
    return Array.isArray(data?.artifacts) ? data.artifacts : [];
  }

  async downloadArtifactZip(options: {
    readonly archiveDownloadUrl: string;
    readonly token: string;
    readonly destPath: string;
  }): Promise<void> {
    let response: Response;
    try {
      response = await this.#fetchImpl(options.archiveDownloadUrl, {
        method: "GET",
        redirect: "manual",
        headers: {
          ...API_HEADERS_BASE,
          Authorization: `Bearer ${options.token}`,
        },
      });
    } catch (err) {
      throw new SignerRefusalError("GITHUB_API_ERROR", "failed to request artifact download", {
        cause: err,
      });
    }

    // GitHub redirects artifact downloads to pre-signed blob storage; require HTTPS and never forward Authorization.
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get("location");
      if (!location) {
        throw new SignerRefusalError("GITHUB_API_ERROR", "artifact redirect response missing Location header");
      }
      let parsedRedirect: URL;
      try {
        parsedRedirect = new URL(location);
      } catch (err) {
        throw new SignerRefusalError("GITHUB_API_ERROR", "artifact redirect Location is not a valid URL", {
          cause: err,
        });
      }
      if (parsedRedirect.protocol !== "https:") {
        throw new SignerRefusalError(
          "GITHUB_API_ERROR",
          `refusing non-HTTPS artifact redirect protocol "${parsedRedirect.protocol}"`,
        );
      }
      try {
        response = await this.#fetchImpl(parsedRedirect.toString(), {
          method: "GET",
          redirect: "follow",
        });
      } catch (err) {
        throw new SignerRefusalError("GITHUB_API_ERROR", "failed to download artifact from storage URL", {
          cause: err,
        });
      }
    }

    if (!response.ok) {
      throw new SignerRefusalError(
        "GITHUB_API_ERROR",
        `artifact download returned HTTP ${response.status}`,
      );
    }

    const bytes = Buffer.from(await response.arrayBuffer());
    fs.writeFileSync(options.destPath, bytes, { mode: 0o600 });
  }

  async findReleaseByTag(options: {
    readonly owner: string;
    readonly repo: string;
    readonly tag: string;
    readonly token: string;
  }): Promise<GitHubRelease | undefined> {
    // GET /releases/tags/{tag} hides draft releases, so list releases and match tag_name.
    for (let page = 1; page <= 5; page += 1) {
      const releases = await this.#requestJson<GitHubRelease[]>(
        `/repos/${encodeURIComponent(options.owner)}/${encodeURIComponent(options.repo)}/releases?per_page=100&page=${page}`,
        { token: options.token },
      );
      if (!Array.isArray(releases) || releases.length === 0) {
        return undefined;
      }
      const match = releases.find((r) => r.tag_name === options.tag);
      if (match) return match;
      if (releases.length < 100) return undefined;
    }
    return undefined;
  }

  async uploadDraftReleaseAsset(options: {
    readonly uploadUrlTemplate: string;
    readonly filePath: string;
    readonly contentType: string;
    readonly token: string;
  }): Promise<void> {
    const fileName = path.basename(options.filePath);
    const baseUploadUrl = options.uploadUrlTemplate.replace(/\{[^}]*\}$/u, "");
    const uploadUrl = `${baseUploadUrl}?name=${encodeURIComponent(fileName)}`;
    const body = fs.readFileSync(options.filePath);

    let response: Response;
    try {
      response = await this.#fetchImpl(uploadUrl, {
        method: "POST",
        headers: {
          ...API_HEADERS_BASE,
          Authorization: `Bearer ${options.token}`,
          "Content-Type": options.contentType,
          "Content-Length": String(body.length),
        },
        body,
      });
    } catch (err) {
      throw new SignerRefusalError("GITHUB_API_ERROR", `failed to upload release asset ${fileName}`, {
        cause: err,
      });
    }

    if (!response.ok) {
      const text = await response.text().catch(() => "");
      throw new SignerRefusalError(
        "GITHUB_API_ERROR",
        `upload of ${fileName} failed with HTTP ${response.status}: ${text.slice(0, 300)}`,
      );
    }
  }
}
