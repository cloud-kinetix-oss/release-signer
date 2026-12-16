const SYSTEM_PATH = "/usr/bin:/bin";

export const SIGNER_SECRET_ENV_NAMES = [
  "GITHUB_TOKEN",
  "SIGNER_APP_ID",
  "SIGNER_APP_KEY",
  "CSC_P12_B64",
  "CSC_P12_PASSWORD",
  "ASC_KEY_P8",
  "ASC_KEY_ID",
  "ASC_ISSUER_ID",
] as const;

export function buildCleanChildEnv(
  extra: Readonly<Record<string, string>> = {},
): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    PATH: SYSTEM_PATH,
    HOME: process.env.HOME ?? "/tmp",
    TMPDIR: process.env.TMPDIR ?? "/tmp",
    LANG: process.env.LANG ?? "C",
  };
  if (process.env.USER) env.USER = process.env.USER;
  for (const [k, v] of Object.entries(extra)) {
    env[k] = v;
  }
  return env;
}

export function scrubSecretEnvVars(
  names: readonly string[] = SIGNER_SECRET_ENV_NAMES,
  targetEnv: NodeJS.ProcessEnv = process.env,
): void {
  for (const name of names) {
    delete targetEnv[name];
  }
}

export async function withPinnedSystemPath<T>(fn: () => Promise<T>): Promise<T> {
  const previousPath = process.env.PATH;
  process.env.PATH = SYSTEM_PATH;
  try {
    return await fn();
  } finally {
    if (previousPath === undefined) {
      delete process.env.PATH;
    } else {
      process.env.PATH = previousPath;
    }
  }
}
