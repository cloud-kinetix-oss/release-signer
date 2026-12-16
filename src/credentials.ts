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

  const p12CleanB64 = p12B64Raw.replace(/\s+/gu, "");
  const p12Buffer = Buffer.from(p12CleanB64, "base64");
  if (p12Buffer.length === 0) {
    throw new SignerRefusalError(
      "SECRET_READ_FAILED",
      `${passPrefix}/developer-id-application.p12.b64 decoded to empty buffer`,
    );
  }

  const p12Password = firstLineTrimmed(p12PasswordRaw, "developer-id-application.p12-password");
  const notaryKeyId = firstLineTrimmed(notaryKeyIdRaw, "asc-notary-key-id");
  const notaryIssuerId = firstLineTrimmed(notaryIssuerIdRaw, "asc-issuer-id");
  const notaryKeyPem = notaryKeyRaw.endsWith("\n") ? notaryKeyRaw : `${notaryKeyRaw}\n`;

  if (!notaryKeyPem.includes("BEGIN PRIVATE KEY")) {
    throw new SignerRefusalError(
      "SECRET_READ_FAILED",
      `${passPrefix}/asc-notary-key.p8 does not appear to be a PKCS#8 private key`,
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
