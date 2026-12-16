# release-signer

Central macOS (`arm64`) code-signing, notarization, and packaging tool for Cloud Kinetix open-source desktop releases.

Individual forks build unsigned `.app` bundles with zero signing secrets. `release-signer` holds the Developer ID Application identity (team `A7W76D5VBG`) and App Store Connect notarization key in one place, verifies every release input against [`allowlist.yml`](./allowlist.yml), signs with hardened runtime and signer-owned entitlements, notarizes and staples with Apple, packages the final `.dmg` and `.zip`, and writes `latest-mac.yml` and `SHA256SUMS`.

## Modes

Both modes share the exact same verification, signing, notarization, and packaging code (`src/pipeline.ts`):

- **Local mode (`bin/sign-local`)** — a maintainer runs `sign-local` on a macOS machine with signing credentials read on demand from `pass` (`cloud-kinetix-oss/apple/*`). Used while forks are private or as a recorded break-glass path.
- **CI mode (`.github/workflows/sign.yml` + `bin/sign-ci`)** — triggered manually via `workflow_dispatch` on `main` into the protected `signing` GitHub Environment on `macos-15`. Fetches the fork's unsigned `.app` artifact via a fork-scoped GitHub App installation token and uploads signed assets to the fork's **draft** GitHub Release without ever publishing it.

## Trust Rules

1. **Never run fork code.**
   - `release-signer` never checks out a fork's working tree and never executes a fork's scripts, `package.json`, or `electron-builder` configuration.
   - The fork's `.app` archive is treated strictly as untrusted data. Local mode performs only a read-only `git ls-remote` tag lookup; CI mode uses only the GitHub REST API and downloads the single unsigned `.app` artifact.
   - Signing and packaging use only dependencies pinned to exact versions in `pnpm-lock.yaml` (`ignore-scripts=true` in `.npmrc`) plus macOS system tools (`ditto`, `plutil`, `lipo`, `codesign`, `xcrun`, `hdiutil`, `security`, `spctl`).
   - Entitlements come exclusively from `allowlist.yml`. Any entitlements file shipped inside or alongside the fork archive is ignored, and embedded entitlements are read back post-sign and verified to match `allowlist.yml` exactly.

2. **Reviewed `main` commits, deliberate approval, and optional two-person gate in CI mode.**
   - By default, CI mode uses **one-person releases** (`requireSecondApprover: false` in `allowlist.yml`): one maintainer can tag a release, dispatch `Sign macOS release`, and click approve on the `signing` Environment as a deliberate confirmation. Two-person review protects the **code** before it lands on `main`, rather than blocking the release button when one maintainer is away.
   - What protects a release under the default one-person flow: the Developer ID private key lives only in `release-signer` (never in forks, non-extractable temporary keychain), only reviewed commits on the fork's default branch are signed (`GET /repos/{fork}/compare/{head_sha}...{default_branch}` must be `ahead` or `identical`, else `COMMIT_NOT_ON_DEFAULT_BRANCH`), release tags are protected on public forks, and every build, digest, approval, and draft release has a public audit trail.
   - Before reading any secret, `sign.yml` verifies `github.ref == refs/heads/main`, `github.event_name == workflow_dispatch`, `github.run_attempt == 1` (re-runs are refused with `RERUN_NOT_ALLOWED` because GitHub's approvals API has no attempt identifier), `github.workflow_sha == github.sha`, `github.workflow_ref`, and `origin/main == github.sha`.
   - Both `verify_dispatch` (before approval, writing verified commit SHA, tag pusher, run actor, compare result, and digest to the job summary) and `sign` enforce default-branch ancestry (`COMMIT_NOT_ON_DEFAULT_BRANCH`).
   - `sign-ci` always requires a human approval click in the `signing` Environment (`GET /repos/{owner}/{repo}/actions/runs/{run_id}/approvals`, refusing missing/bot approvals with `APPROVAL_MISSING`). When a fork sets **`requireSecondApprover: true`** in `allowlist.yml` — recommended for a larger team, a customer/compliance requirement, or after an incident — `sign-ci` additionally refuses (`SELF_APPROVAL`) if any approver matches the workflow dispatcher, `GITHUB_ACTOR`, or the fork tag pusher (`triggering_actor` / `actor`).
   - CI mode refuses private forks (`PRIVATE_FORK`) because GitHub Free tag protection rulesets require public repositories, and does not use dependency caches in `sign.yml`.

3. **Ephemeral credentials, non-extractable temporary keychain, and scrubbed child envs.**
   - Every pre-signing check runs before any signing credential is loaded.
   - Both modes import the `.p12` via `security -i` (stdin, never in `argv`) as non-extractable (`-x`) with private-key access limited strictly to `/usr/bin/codesign` (no `-A`, no `/usr/bin/security`), unlocked for 60 minutes (`-lut 3600`, covering slow app notarization before DMG signing), and deleted immediately after DMG signing — as well as via a single LIFO signal cleanup handler (`SIGINT`/`SIGTERM`) and CI's `if: always()` step.
   - Secret environment variables are deleted from `process.env` immediately after reading, child processes receive a minimal `/usr/bin:/bin` environment, and CI's fork installation token is revoked via `DELETE /installation/token` when the run ends.

4. **No upstream T3 brand marks.**
   - Before any credential is accessed, both local and CI modes check every icon in `Contents/Resources` (including `.icns` containers and embedded `.icns` image chunks) against [`brand/forbidden-assets.sha256`](./brand/forbidden-assets.sha256) (plus any additive `extraForbiddenAssetHashes` configured per fork in `allowlist.yml`) and check bundle metadata (`bundle directory`, `CFBundleName`, `CFBundleDisplayName`, `CFBundleExecutable`, `CFBundleIdentifier`) for `"T3"`. Any match is refused with `REFUSED [BRAND_MARKS_PRESENT]`.
   - Per-fork `allowlist.yml` overrides (`extraForbiddenAssetHashes`) may only add SHA-256 hashes, never remove base hashes. Refresh base hashes with `pnpm refresh:forbidden-assets -- --repo <upstream-repo> --ref v0.1.16`.

5. **Fail closed, by name.**
   - Every policy or verification refusal exits with code `2` and prints `REFUSED [<CODE>]: <reason>`.

## Scope & Current Limitations

- **macOS `arm64` only.** Intel (`x64`) builds, Windows/Linux signing, and standalone macOS CLI archives are out of scope.
- **`ck-ade` passkeys.** `ck-ade` does not yet have a dedicated Developer ID provisioning profile, so `passkeyProvisioningProfile` is `null` in `allowlist.yml` and the in-app browser passkey backend stays disabled until a profile is issued and registered here.

## Maintainer Setup (CI Mode)

Because GitHub Free only enforces deployment environments and required reviewers on **public** repositories, both `release-signer` and every CI-signed fork must be public.

### 1. Protect `main`

Configure a repository ruleset on `main` in `release-signer`:

- Require pull requests with **two-person review** (at least 1 approval from a reviewer other than the author, stale approvals dismissed).
- Require the `CI` status check (`Typecheck, tests, and gitleaks`) to pass.
- Disable force pushes, branch deletion, and bypass lists (no App bypass).

### 2. Create the GitHub App ("Cloud Kinetix Release Signer")

Create a dedicated org GitHub App used solely by `release-signer` (no dispatch credential ever lives in a fork):

- **Installation scope:** install **only on allowlisted forks** (do **not** install on `release-signer`).
- **Repository permissions:**
  - `Actions`: **Read-only** (read fork workflow runs and download the unsigned `.app` artifact)
  - `Contents`: **Read and write** (check repo visibility, resolve release tags, read draft releases, upload signed release assets)
  - `Metadata`: **Read-only** (mandatory GitHub App default)
- **Organization / Account permissions:** none.
- **Webhooks:** disabled.

At runtime, `sign-ci` mints a short-lived installation token narrowed to the single target fork repository and only `{ actions: "read", contents: "write" }`, and revokes it with `DELETE /installation/token` in `finally`. Reading `release-signer`'s own run approvals uses the job's built-in `GITHUB_TOKEN` (`permissions: { actions: read, contents: read }`).

### 3. Configure the `signing` Environment

Create an Environment named `signing` in `release-signer`:

- **Required reviewers:** add the authorized release reviewers (up to 6). Release maintainers who are outside collaborators receive **write** access on `release-signer` and allowlisted forks while remaining outside collaborators (not org members).
  - **Release flow:** With default `requireSecondApprover: false`, either release maintainer can tag a release on a fork, dispatch `Sign macOS release` (`workflow_dispatch`), and approve the `signing` Environment confirmation click. Set `requireSecondApprover: true` on a fork in `allowlist.yml` (for a larger team, a customer requirement, or after an incident) to require a second reviewer distinct from the tagger, dispatcher, and triggering actor (`SELF_APPROVAL`). Signing secrets always stay behind the `main`-only Environment branch policy, administrator bypass off, and the two-person PR ruleset on `main`.
- **Prevent self-review:** leave **OFF** for the default one-person release flow; enable **only** when `requireSecondApprover: true` is turned on.
- **Allow administrators to bypass configured protection rules:** **OFF**.
- **Deployment branches and tags:** **Selected branches** → `main` only.

Add the following **Environment secrets** to `signing`:

| Secret | Purpose |
|---|---|
| `CSC_P12_B64` | Base64-encoded Developer ID Application `.p12` (`A7W76D5VBG`) |
| `CSC_P12_PASSWORD` | Password protecting the `.p12` archive |
| `ASC_KEY_P8` | App Store Connect notarization API key (`.p8` PEM, Developer role) |
| `ASC_KEY_ID` | App Store Connect notarization key ID |
| `ASC_ISSUER_ID` | App Store Connect issuer UUID |
| `SIGNER_APP_ID` | Numeric App ID of the Cloud Kinetix Release Signer GitHub App |
| `SIGNER_APP_KEY` | Private key (`.pem`) of the Cloud Kinetix Release Signer GitHub App |

### 4. Dispatching a CI Release

1. A maintainer pushes a protected tag matching `tagPattern` (e.g. `ck-ade-v0.1.16`) on the public fork.
2. The fork's `releaseWorkflow` builds the unsigned `arm64` `.app`, packs it with `ditto -c -k --keepParent`, uploads it as workflow artifact `artifactName` (`unsigned-mac-arm64-app`), prints its SHA-256 digest, and creates a **draft** GitHub Release for that tag.
3. Either release maintainer manually dispatches `Sign macOS release` (`sign.yml`) on `main` with `fork`, `tag`, `run_id`, and `digest`.
4. `verify_dispatch` (no secrets) checks the ref, workflow SHA, allowlist, tag pattern, fork visibility, fork run status, and `compare/{head_sha}...{default_branch}` ancestry, and writes verified facts (fork commit SHA, tag pusher, run actor, compare result, and digest) into the job summary for the approver.
5. A release reviewer verifies the summary and approves the `signing` Environment deployment (either maintainer by default; a distinct second reviewer when `requireSecondApprover: true`).
6. `sign` re-verifies workflow ref/SHA/attempt (`GITHUB_RUN_ATTEMPT == 1`), verifies the fork is public, the run succeeded on `push` of the tag, the tag commit matches `head_sha` and sits on the fork's default branch, a human approved `signing` (and is distinct from the dispatcher, run actor, and tag pusher when `requireSecondApprover: true`), the downloaded archive matches `digest`, and no upstream T3 brand marks are present; then it signs, notarizes, staples, packages, uploads `.dmg`, `.zip`, `latest-mac.yml`, and `SHA256SUMS` to the fork's **draft** release, and revokes the fork installation token.
7. A maintainer re-verifies the draft release's assets against the signed `SHA256SUMS` summary and clicks Publish on the fork.

## Local Mode Usage (`sign-local`)

### Prerequisites

- macOS on Apple Silicon with Xcode Command Line Tools (`codesign`, `xcrun notarytool`, `xcrun stapler`, `hdiutil`, `ditto`, `plutil`, `lipo`, `spctl`)
- Node.js `>=22.18.0` and `pnpm`
- `pass` entries under `cloud-kinetix-oss/apple/`:
  - `developer-id-application.p12.b64`
  - `developer-id-application.p12-password`
  - `asc-notary-key.p8`
  - `asc-notary-key-id`
  - `asc-issuer-id`

### Install & Test

```bash
pnpm install --frozen-lockfile
pnpm typecheck
pnpm test
```

### Archive an Unsigned `.app` and Sign Locally

```bash
ditto -c -k --keepParent "/path/to/Cloud Kinetix ADE.app" /tmp/ck-ade-unsigned.zip
SHA=$(shasum -a 256 /tmp/ck-ade-unsigned.zip | awk '{print $1}')

./bin/sign-local \
  --fork ck-ade \
  --tag ck-ade-v0.1.16 \
  --archive /tmp/ck-ade-unsigned.zip \
  --sha256 "$SHA" \
  --repo /path/to/local/ck-ade \
  --output /tmp/ck-ade-signed
```

Outputs written to `--output`:

- `<artifactPrefix>-<version>-arm64.dmg` (signed, notarized, stapled)
- `<artifactPrefix>-<version>-arm64.zip` (built from the signed, notarized, stapled `.app`)
- `latest-mac.yml` (`electron-updater` manifest with base64 SHA-512 of the final `.zip` and `.dmg`)
- `SHA256SUMS` (SHA-256 digests of the `.dmg`, `.zip`, and `latest-mac.yml`)

### Local Self-Test (`bin/selftest`)

To prove real Developer ID signing, Apple notarization, stapling, non-extractable temporary keychain import (`-x`), and hardened-runtime launch end to end without depending on any fork, run:

```bash
./bin/selftest
```

This builds the minimal Electron fixture in [`selftest/`](./selftest/) (its own pinned `pnpm-lock.yaml`, zero T3 assets), packs it with `ditto`, runs `sign-local` against the `localOnly: true` `signer-selftest` entry (`com.cloudkinetix.signer-selftest`, `selftest-v*`, refused in CI mode with `LOCAL_ONLY_FORK`), verifies `security export` is refused against the live temporary keychain, validates `codesign`, `spctl`, `stapler`, `latest-mac.yml`, `SHA256SUMS`, and a throwaway-`HOME` launch, and cleans up all temporary files.

## Adding a Fork

1. Open a pull request to `main` adding an entry under `forks:` in [`allowlist.yml`](./allowlist.yml):
   - `repo`: GitHub `owner/name`
   - `bundleId`: exact `CFBundleIdentifier` the `.app` must declare
   - `appName`: macOS application display / DMG volume name
   - `artifactPrefix`: filename prefix for `.dmg` and `.zip`
   - `arch`: `"arm64"`
   - `tagPattern` and `tagPrefix`: protected release tag glob and prefix (suffix must be valid semver)
   - `releaseWorkflow`: exact fork workflow path (e.g. `.github/workflows/release-mac.yml`)
   - `artifactName`: exact workflow artifact name holding the `ditto` `.app` archive
   - `requireSecondApprover`: optional boolean (default `false`); set `true` to require a second reviewer distinct from the tagger/dispatcher
   - `entitlements`: minimal list of hardened-runtime entitlement keys required by the app
   - `passkeyProvisioningProfile`: `null` (until provisioning profiles are supported)
2. Install the Cloud Kinetix Release Signer GitHub App on the fork (`actions: read`, `contents: write`).
3. Merge via two-person PR review.

## Rotating or Revoking Credentials

See [`SECURITY.md`](./SECURITY.md) for the full leak response, notary key rotation, certificate expiry (2028-01-15, renew 60 days prior), break-glass local signing, and maintainer offboarding (GitHub **and** App Store Connect) procedures.

## License

[MIT](./LICENSE) — Copyright (c) 2026 Cloud Kinetix Inc.
