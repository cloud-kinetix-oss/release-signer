# Security Policy

## Reporting a Vulnerability

Please report suspected vulnerabilities in `release-signer` or compromised release artifacts privately using GitHub's private vulnerability reporting on this repository (`Security` → `Advisories` → `Report a vulnerability`, i.e. `https://github.com/cloud-kinetix-oss/release-signer/security/advisories/new`). Do not open public issues or pull requests for security bugs, signing bypasses, or credential exposures.

## Threat Model & Trust Boundaries

`release-signer` isolates Cloud Kinetix Inc's Developer ID Application signing identity (`A7W76D5VBG`) and App Store Connect notarization key from individual open-source forks.

### Enforced Invariants

Before any signing credential is accessed, `release-signer` verifies:

1. **Allowlist membership:** The requested fork exists in `allowlist.yml` and passes strict schema validation.
2. **Tag & commit binding:** The release tag matches the fork's allowlisted pattern, carries a valid semver suffix, and resolves via read-only `git ls-remote` (with hooks and fsmonitor disabled) to a real commit (and expected SHA when `--commit` is specified). Local mode also verifies `CFBundleShortVersionString` (when present) matches the tag's semver version, while trusting the local operator that the archive came from that tag's source tree; CI mode fetches the archive directly from the fork's verified tag-push workflow run and checks default-branch ancestry.
3. **Archive integrity:** The unsigned `.app` archive matches the expected SHA-256 digest before extraction.
4. **Archive safety:** Zip entries are checked for absolute paths and `..` traversal before `ditto` extraction; the entire extraction directory and `.app` bundle are then walked with `lstat`/`realpath` to block any entry or symlink escaping the root or acting as a symlinked parent directory.
5. **Bundle identity, version & architecture:** `Contents/Info.plist` is parsed via `plutil` and `CFBundleIdentifier` must equal the allowlisted `bundleId`, `CFBundleShortVersionString` (when present) must match the tag's semver version, and the main executable must exist and include `arm64`.
6. **Trademark / brand gate (`BRAND_MARKS_PRESENT`):** Every icon file in `Contents/Resources` (`.icns`, `.png`, `.ico`, `.svg`, plus embedded `.icns` chunks) is checked against `brand/forbidden-assets.sha256` (unioned with additive-only per-fork `extraForbiddenAssetHashes`), and bundle names, display name, executable, and bundle ID are checked for `"T3"` before any signing secret is read.
7. **Zero fork code execution:** No fork checkout, build script, `package.json`, or `electron-builder` config is ever read or executed.
8. **Signer-owned entitlements:** Entitlements are rendered solely from `allowlist.yml`. After signing with hardened runtime, embedded entitlements are read back via `codesign -d --entitlements - --xml` and verified to match `allowlist.yml` exactly.

### Additional CI Mode Controls

When operating in public CI mode:

- Deployments to the `signing` Environment are restricted to `main` (protected by a two-person PR ruleset) with administrator bypass disabled, and `sign.yml` disables dependency caching.
- The workflow checks its own `github.ref`, workflow SHA, and `github.run_attempt == 1` (`RERUN_NOT_ALLOWED`) before accessing secrets.
- Both `verify_dispatch` (before approval) and `sign` verify `GET /repos/{fork}/compare/{head_sha}...{default_branch}` returns `ahead` or `identical` (`COMMIT_NOT_ON_DEFAULT_BRANCH`), ensuring only reviewed default-branch commits are signed.
- By default (`requireSecondApprover: false`), one maintainer may tag, dispatch, and approve their own signing run as a deliberate confirmation (`APPROVAL_MISSING` still blocks missing or bot approvals). Releases remain protected by key isolation in `release-signer`, reviewed `main`-only commit ancestry, protected release tags, and the public build and approval record.
- When `requireSecondApprover: true` is enabled on a fork (recommended for a larger team, a customer requirement, or after an incident — alongside GitHub's "Prevent self-review" on the `signing` Environment), the signer additionally verifies the approver is distinct from the workflow dispatcher, `GITHUB_ACTOR`, and fork tag pusher (`triggering_actor` / `actor`), refusing self-approval (`SELF_APPROVAL`).
- Private forks are refused (`PRIVATE_FORK`) because tag protection rulesets require public repositories on GitHub Free.
- The temporary keychain imports keys via stdin (`security -i`) as non-extractable (`-x`) limited to `/usr/bin/codesign`, signing secrets are scrubbed from `process.env`, and the fork installation token is revoked via `DELETE /installation/token` on exit.
- Draft GitHub Releases remain drafts until a human re-verifies the draft's uploaded assets against the signed `SHA256SUMS` and publishes manually.

## Verifying a Signed Release

End users and maintainers can verify downloaded macOS releases locally:

```bash
# 1. Verify archive and manifest checksums
shasum -a 256 -c SHA256SUMS

# 2. Verify DMG signature and notarization ticket
codesign --verify --strict Cloud-Kinetix-ADE-<version>-arm64.dmg
xcrun stapler validate Cloud-Kinetix-ADE-<version>-arm64.dmg

# 3. Verify the extracted .app signature, Gatekeeper assessment, and staple
codesign --verify --deep --strict --verbose=2 "Cloud Kinetix ADE.app"
spctl -a -vvv -t exec "Cloud Kinetix ADE.app"
xcrun stapler validate "Cloud Kinetix ADE.app"
```

`spctl` must report `accepted` and `source=Notarized Developer ID`.

## Credential Lifecycle & Incident Response

### Leak / Compromise Response

If the Developer ID private key or `.p12` password is ever suspected of exposure:

1. **Freeze signing immediately:** Remove secrets from the `signing` Environment and disable the signing workflow.
2. **Revoke the certificate:** The Apple Developer Account Holder revokes the compromised Developer ID Application certificate in the Apple Developer Portal (Certificates, Identifiers & Profiles).
3. **Impact on already-shipped apps:**
   - Apple's revocation can be dated or immediate; if revoked as compromised, Gatekeeper will block binaries signed with that certificate (or signed after the revocation timestamp) on online Macs, and Apple may revoke notarization tickets for compromised builds.
   - Communicate clearly to users and cut fresh releases once a new certificate is issued.
4. **Rotate the notary key** as a precaution and audit GitHub Actions logs and App Store Connect notarization submission history for unauthorized submissions.
5. **Re-issue and re-seed:** Mint a replacement Developer ID Application certificate (tracking Apple's per-team cap), store it in `pass` and the CI `signing` Environment, and update this document's expiry date.

### Notary API Key Rotation

1. Create a new App Store Connect API key (Developer role) in App Store Connect.
2. Update `asc-notary-key.p8` and `asc-notary-key-id` in `pass` and the `signing` Environment.
3. Prove the new key with a local or test notarization run.
4. Revoke the previous API key in App Store Connect.

### Certificate Expiry & Renewal

- Current Developer ID Application certificate (`A7W76D5VBG`) expires **2028-01-15**.
- Schedule renewal **60 days before expiry (2027-11-16)** so a replacement certificate is issued, tested, and deployed before expiration.

### Break-Glass Signing

When CI mode is unavailable (for example, during a GitHub Actions outage, or while `requireSecondApprover: true` is enabled and no second reviewer is reachable for an urgent security release):

1. The available maintainer builds and verifies the release locally using `sign-local` on a trusted Mac.
2. Record the break-glass event (commit SHA, tag, artifact `SHA256SUMS`, reason, and timestamp) in the release notes and the team's operations log so the second maintainer can audit it afterward.

### Revoking a Maintainer or Reviewer

Removing release access requires revoking in **both** systems:

1. **GitHub:** Remove the user from the `signing` Environment required reviewers and from collaborator write access on both `release-signer` and allowlisted forks.
2. **Apple Developer / App Store Connect:** If the user had Apple Developer Portal or App Store Connect access (especially Certificates, Identifiers & Profiles on team `A7W76D5VBG`), revoke that access immediately — Apple portal access sits outside GitHub's approval gates.
