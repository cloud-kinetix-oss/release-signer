import { spawn } from "node:child_process";
import { SignerRefusalError } from "./errors.ts";

export interface SigningCredentials {
  readonly p12Buffer: Buffer;
  readonly p12Password: string;
  readonly notaryKeyPem: string;
  readonly notaryKeyId: string;
  readonly notaryIssuerId: string;
}

export async function readPassEntry(entryPath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    // Inherit stdin/stderr so interactive pass-approve prompts work in the caller's terminal
    // while stdout stays captured in memory and is never printed.
    const child = spawn("pass", ["show", entryPath], {
      stdio: ["inherit", "pipe", "inherit"],
    });

    const chunks: Buffer[] = [];
    child.stdout.on("data", (chunk: Buffer) => {
      chunks.push(chunk);
    });

    child.on("error", (err) => {
      reject(
        new SignerRefusalError("SECRET_READ_FAILED", `failed to invoke pass for "${entryPath}"`, {
          cause: err,
        }),
      );
    });

    child.on("close", (code, signal) => {
      if (code !== 0) {
        reject(
          new SignerRefusalError(
            "SECRET_READ_FAILED",
            `pass show "${entryPath}" failed (exit ${code ?? "null"}, signal ${signal ?? "none"})`,
          ),
        );
        return;
      }
      const text = Buffer.concat(chunks).toString("utf8");
      if (text.trim().length === 0) {
        reject(
          new SignerRefusalError("SECRET_READ_FAILED", `pass entry "${entryPath}" returned empty output`),
        );
        return;
      }
      resolve(text);
    });
  });
}

function firstLineTrimmed(value: string, label: string): string {
  const line = value.split(/\r?\n/u)[0]?.trim() ?? "";
  if (!line) {
    throw new SignerRefusalError("SECRET_READ_FAILED", `empty value for ${label}`);
  }
  return line;
}

export async function loadCredentialsFromPass(passPrefix: string): Promise<SigningCredentials> {
  const p12B64Raw = await readPassEntry(`${passPrefix}/developer-id-application.p12.b64`);
  const p12PasswordRaw = await readPassEntry(`${passPrefix}/developer-id-application.p12-password`);
  const notaryKeyRaw = await readPassEntry(`${passPrefix}/asc-notary-key.p8`);
  const notaryKeyIdRaw = await readPassEntry(`${passPrefix}/asc-notary-key-id`);
  const notaryIssuerIdRaw = await readPassEntry(`${passPrefix}/asc-issuer-id`);

  return parseSigningCredentials({
    p12B64Raw,
    p12PasswordRaw,
    notaryKeyRaw,
    notaryKeyIdRaw,
    notaryIssuerIdRaw,
    sourceLabel: passPrefix,
  });
}

export function loadCredentialsFromEnv(
  env: Record<string, string | undefined> = process.env,
): SigningCredentials {
  const secretKeys = [
    "CSC_P12_B64",
    "CSC_P12_PASSWORD",
    "ASC_KEY_P8",
    "ASC_KEY_ID",
    "ASC_ISSUER_ID",
  ] as const;

  const readEnv = (name: (typeof secretKeys)[number]): string => {
    const value = env[name];
    if (!value || value.trim().length === 0) {
      throw new SignerRefusalError("SECRET_READ_FAILED", `missing required signing secret env ${name}`);
    }
    return value;
  };

  try {
    return parseSigningCredentials({
      p12B64Raw: readEnv("CSC_P12_B64"),
      p12PasswordRaw: readEnv("CSC_P12_PASSWORD"),
      notaryKeyRaw: readEnv("ASC_KEY_P8"),
      notaryKeyIdRaw: readEnv("ASC_KEY_ID"),
      notaryIssuerIdRaw: readEnv("ASC_ISSUER_ID"),
      sourceLabel: "environment",
    });
  } finally {
    // Scrub signing secrets from process.env immediately so child processes never inherit them.
    for (const key of secretKeys) {
      delete env[key];
    }
  }
}

function parseSigningCredentials(raw: {
  readonly p12B64Raw: string;
  readonly p12PasswordRaw: string;
  readonly notaryKeyRaw: string;
  readonly notaryKeyIdRaw: string;
  readonly notaryIssuerIdRaw: string;
  readonly sourceLabel: string;
}): SigningCredentials {
  const p12CleanB64 = raw.p12B64Raw.replace(/\s+/gu, "");
  const p12Buffer = Buffer.from(p12CleanB64, "base64");
  if (p12Buffer.length === 0) {
    throw new SignerRefusalError(
      "SECRET_READ_FAILED",
      `${raw.sourceLabel}: developer ID .p12 base64 decoded to empty buffer`,
    );
  }

  const p12Password = firstLineTrimmed(raw.p12PasswordRaw, "p12 password");
  const notaryKeyId = firstLineTrimmed(raw.notaryKeyIdRaw, "notary key id");
  const notaryIssuerId = firstLineTrimmed(raw.notaryIssuerIdRaw, "notary issuer id");
  const notaryKeyPem = raw.notaryKeyRaw.endsWith("\n") ? raw.notaryKeyRaw : `${raw.notaryKeyRaw}\n`;

  if (!notaryKeyPem.includes("BEGIN PRIVATE KEY")) {
    throw new SignerRefusalError(
      "SECRET_READ_FAILED",
      `${raw.sourceLabel}: notary key does not appear to be a PKCS#8 private key`,
    );
  }

  return {
    p12Buffer,
    p12Password,
    notaryKeyPem,
    notaryKeyId,
    notaryIssuerId,
  };
}
