export type RefusalCode =
  | "ALLOWLIST_INVALID"
  | "FORK_NOT_ALLOWLISTED"
  | "TAG_PATTERN_MISMATCH"
  | "TAG_NOT_FOUND"
  | "TAG_COMMIT_MISMATCH"
  | "ARCHIVE_NOT_FOUND"
  | "ARCHIVE_DIGEST_MISMATCH"
  | "ARCHIVE_UNSAFE_PATH"
  | "ARCHIVE_INVALID_BUNDLE"
  | "BUNDLE_SYMLINK_ESCAPE"
  | "BUNDLE_ID_MISMATCH"
  | "BUNDLE_ARCH_MISMATCH"
  | "SECRET_READ_FAILED"
  | "KEYCHAIN_ERROR"
  | "SIGNING_FAILED"
  | "ENTITLEMENTS_MISMATCH"
  | "NOTARIZATION_FAILED"
  | "STAPLE_FAILED"
  | "VERIFICATION_FAILED"
  | "PACKAGING_FAILED";

export class SignerRefusalError extends Error {
  readonly code: RefusalCode;
  readonly exitCode = 2;

  constructor(code: RefusalCode, message: string, options?: ErrorOptions) {
    super(`REFUSED [${code}]: ${message}`, options);
    this.name = "SignerRefusalError";
    this.code = code;
  }
}
