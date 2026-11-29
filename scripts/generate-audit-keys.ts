import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

export function computeAuditKeyVersion(publicPemRaw: string): string {
  const normalizedPem = publicPemRaw.replace(/\\n/g, "\n").trim();
  const publicKey = crypto.createPublicKey(normalizedPem);
  const der = publicKey.export({ type: "spki", format: "der" }) as Buffer;
  const fingerprint = crypto.createHash("sha256").update(der).digest("hex").slice(0, 16);
  return `ec-p256-${fingerprint}`;
}

export function generateAuditKeyPair(): {
  privatePem: string;
  publicPem: string;
  keyVersion: string;
} {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });

  const privatePem = privateKey.export({ type: "pkcs8", format: "pem" }).toString().trim();
  const publicPem = publicKey.export({ type: "spki", format: "pem" }).toString().trim();
  const keyVersion = computeAuditKeyVersion(publicPem);

  return { privatePem, publicPem, keyVersion };
}

const isDirectExecution =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectExecution) {
  const { privatePem, publicPem, keyVersion } = generateAuditKeyPair();
  console.log(
    "# SentinelDesk — Generated ECDSA P-256 Audit Signing Key Pair (SPKI DER Fingerprint)",
  );
  console.log(`# Key Version: ${keyVersion}`);
  console.log(`AUDIT_SIGNING_PRIVATE_KEY_PEM="${privatePem.replace(/\n/g, "\\n")}"`);
  console.log(`AUDIT_SIGNING_PUBLIC_KEY_PEM="${publicPem.replace(/\n/g, "\\n")}"`);
}
