# release-signer

Central macOS (`arm64`) code-signing, notarization, and packaging tool for Cloud Kinetix open-source desktop releases.

Individual forks build unsigned `.app` bundles with zero signing secrets. `release-signer` holds the Developer ID Application identity (team `A7W76D5VBG`) and App Store Connect notarization key in one place, verifies every release input against [`allowlist.yml`](./allowlist.yml), signs with hardened runtime and signer-owned entitlements, notarizes and staples with Apple, packages the final `.dmg` and `.zip`, and writes `latest-mac.yml` and `SHA256SUMS`.

## Modes

One codebase serves two modes:

- **Local mode (`sign-local`)** — available now. A maintainer runs `sign-local` on a macOS machine with signing credentials stored in `pass` (`cloud-kinetix-oss/apple/*`). Used while forks are private or as a recorded break-glass path.
- **CI mode** — enabled once forks and this repository are public. Triggered manually via `workflow_dispatch` (no dispatch credential in any fork) into a protected `signing` GitHub Environment deployed only from `main`.

## Trust Rules

1. **Never run fork code.**
   - `release-signer` never checks out a fork's working tree and never executes a fork's scripts, `package.json`, or `electron-builder` configuration.
   - The fork's `.app` archive is treated strictly as untrusted data. Only a read-only `git ls-remote` tag lookup and the archive bytes are read.
   - Signing and packaging use only dependencies pinned to exact versions in `pnpm-lock.yaml` (with `ignore-scripts=true` in `.npmrc`) plus macOS system tools (`ditto`, `plutil`, `lipo`, `codesign`, `xcrun`, `hdiutil`, `security`, `spctl`).
   - Entitlements come exclusively from `allowlist.yml`. Any entitlements file shipped inside or alongside the fork archive is ignored, and the signed binary's embedded entitlements are re-read and verified to match `allowlist.yml` exactly.

2. **Two people in CI mode.**
   - The `signing` Environment restricts deployments to `main` with administrator bypass turned off and requires approval from a reviewer on a two-person protected `main` branch.
   - Because GitHub's built-in "prevent self-review" only checks who started the workflow run, CI mode explicitly checks `GET /actions/runs/{id}/approvals` and refuses if the approver matches either the tag pusher or the dispatcher.
   - CI mode refuses private forks (tag protection rulesets require public repositories on GitHub Free).

3. **Ephemeral credentials in local mode.**
   - Pre-signing checks (allowlist, tag pattern, tag commit lookup, SHA-256 digest, archive safety, symlink containment, `CFBundleIdentifier`, `arm64` architecture) all run before any credential is read from `pass`.
   - The `.p12` identity is imported into a freshly created temporary keychain (`0600`) and never written to the login keychain. Both the temporary keychain and the `.p8` notary key file are deleted on exit or signal.

4. **Fail closed, by name.**
   - Every policy or verification failure exits with code `2` and prints `REFUSED [<CODE>]: <reason>`.

## Scope & Current Limitations

- **macOS `arm64` only.** Intel (`x64`) builds, Windows/Linux signing, and standalone macOS CLI archives are out of scope.
- **`ck-ade` passkeys.** `ck-ade` does not yet have a dedicated Developer ID provisioning profile, so `passkeyProvisioningProfile` is `null` in `allowlist.yml` and the in-app browser passkey backend stays disabled until a profile is issued and registered here.

## Usage (`sign-local`)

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

Pack the unsigned `.app` with `ditto` so symlinks and executable bits are preserved:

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

Optional flags:

- `--repo <path|url>`: local fork checkout/bare repo or remote URL for read-only `git ls-remote` tag resolution (defaults to `https://github.com/<allowlist.repo>.git`).
- `--commit <sha>`: additionally require the resolved tag commit to match this 40-character SHA.
- `--allowlist <path>`: alternate `allowlist.yml` path.

## Adding a Fork

1. Open a pull request to `main` adding a new entry under `forks:` in [`allowlist.yml`](./allowlist.yml):
   - `repo`: GitHub `owner/name`
   - `bundleId`: exact `CFBundleIdentifier` the `.app` must declare
   - `appName`: macOS application display / DMG volume name
   - `artifactPrefix`: filename prefix for `.dmg` and `.zip`
   - `arch`: `"arm64"`
   - `tagPattern` and `tagPrefix`: protected release tag glob and prefix (version after prefix must be valid semver)
   - `entitlements`: minimal list of hardened-runtime entitlement keys required by the app
   - `passkeyProvisioningProfile`: `null` (or registered profile configuration once supported)
2. Ensure two-person PR review approves the `allowlist.yml` change before merge.
3. Configure the fork's release workflow to build an unsigned `arm64` `.app`, pack it with `ditto -c -k --keepParent`, and publish the archive digest without holding any signing secrets.

## Rotating or Revoking Credentials

See [`SECURITY.md`](./SECURITY.md) for the full incident response, rotation, expiry, break-glass, and offboarding procedures:

- **Notary API key rotation:** Create a new App Store Connect API key (Developer role), update `asc-notary-key.p8` and `asc-notary-key-id` in `pass` and the CI `signing` Environment, run a test notarization, then revoke the old key in App Store Connect.
- **Certificate renewal:** The current Developer ID Application certificate (`A7W76D5VBG`) expires **2028-01-15**. Begin renewal at least **60 days before expiry** (2027-11-16).
- **Compromise / revocation:** Revoke the compromised Developer ID certificate immediately in Apple Developer Portal (Account Holder) and remove it from the CI `signing` Environment and `pass`. See `SECURITY.md` for how Apple handles timestamps on already-shipped builds vs revoked certificates.
- **Maintainer offboarding:** Remove the person from the fork's collaborators, the `signing` Environment reviewers, **and** App Store Connect / Apple Developer Portal (Certificates, Identifiers & Profiles) if they held Apple portal access.
