import "server-only";
import crypto from "node:crypto";
import { decodeStrictBase64Url, type KmsProvider } from "./kms";

export const CURRENT_AAD_SCHEMA_VERSION = "v1" as const;

export interface EnvelopeCiphertext {
  aadSchemaVersion: typeof CURRENT_AAD_SCHEMA_VERSION;
  kekVersion: string;
  wrappedDek: string;
  iv: string;
  tag: string;
  ciphertext: string;
}

const DEK_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const SAFE_SEGMENT_RE = /^[A-Za-z0-9._-]{1,128}$/;

function assertAadSegment(label: string, value: string): void {
  if (!SAFE_SEGMENT_RE.test(value)) {
    throw new Error(`Invalid AAD segment for ${label}.`);
  }
}

function assertValidAad(aad: string, expectedVersion: string): void {
  const segments = aad.split(":");
  if (segments.length < 3 || segments.at(0) !== expectedVersion) {
    throw new Error("Invalid AAD format or aadSchemaVersion prefix.");
  }
  for (let i = 1; i < segments.length; i++) {
    const seg = segments.at(i);
    if (!seg || !SAFE_SEGMENT_RE.test(seg)) {
      throw new Error("Invalid AAD segment.");
    }
  }
}

export function buildFindingEvidenceAad(params: {
  workspaceId: string;
  assetId: string;
  findingId: string;
}): string {
  assertAadSegment("workspaceId", params.workspaceId);
  assertAadSegment("assetId", params.assetId);
  assertAadSegment("findingId", params.findingId);
  return `${CURRENT_AAD_SCHEMA_VERSION}:${params.workspaceId}:${params.assetId}:${params.findingId}`;
}

export function buildTotpAad(uid: string): string {
  assertAadSegment("uid", uid);
  return `${CURRENT_AAD_SCHEMA_VERSION}:totp:${uid}`;
}

export function buildOutboxAad(outboxId: string): string {
  assertAadSegment("outboxId", outboxId);
  return `${CURRENT_AAD_SCHEMA_VERSION}:outbox:${outboxId}`;
}

export async function encryptEnvelope(
  plaintext: string,
  aad: string,
  kms: KmsProvider,
): Promise<EnvelopeCiphertext> {
  assertValidAad(aad, CURRENT_AAD_SCHEMA_VERSION);

  const dek = crypto.randomBytes(DEK_BYTES);
  const iv = crypto.randomBytes(IV_BYTES);
  try {
    const cipher = crypto.createCipheriv("aes-256-gcm", dek, iv);
    cipher.setAAD(Buffer.from(aad, "utf8"));
    const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    const { wrappedDek, kekVersion } = await kms.wrapKey(dek);

    return {
      aadSchemaVersion: CURRENT_AAD_SCHEMA_VERSION,
      kekVersion,
      wrappedDek,
      iv: iv.toString("base64url"),
      tag: tag.toString("base64url"),
      ciphertext: ciphertext.toString("base64url"),
    };
  } finally {
    dek.fill(0);
  }
}

export async function decryptEnvelope(
  envelope: EnvelopeCiphertext,
  expectedAad: string,
  kms: KmsProvider,
): Promise<string> {
  if (envelope.aadSchemaVersion !== CURRENT_AAD_SCHEMA_VERSION) {
    throw new Error(`Unsupported aadSchemaVersion: ${envelope.aadSchemaVersion}`);
  }
  assertValidAad(expectedAad, envelope.aadSchemaVersion);

  const iv = decodeStrictBase64Url(envelope.iv, "iv");
  const tag = decodeStrictBase64Url(envelope.tag, "tag");
  const ciphertext = decodeStrictBase64Url(envelope.ciphertext, "ciphertext", true);

  if (iv.length !== IV_BYTES) {
    throw new Error("Invalid envelope IV length.");
  }
  if (tag.length !== TAG_BYTES) {
    throw new Error("Invalid envelope auth tag length.");
  }

  const dek = await kms.unwrapKey(envelope.wrappedDek, envelope.kekVersion);
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", dek, iv);
    decipher.setAAD(Buffer.from(expectedAad, "utf8"));
    decipher.setAuthTag(tag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return plaintext.toString("utf8");
  } finally {
    dek.fill(0);
  }
}

export async function rewrapEnvelopeDek(
  envelope: EnvelopeCiphertext,
  kms: KmsProvider,
  targetKekVersion?: string,
): Promise<EnvelopeCiphertext> {
  if (envelope.aadSchemaVersion !== CURRENT_AAD_SCHEMA_VERSION) {
    throw new Error(`Unsupported aadSchemaVersion: ${envelope.aadSchemaVersion}`);
  }
  const dek = await kms.unwrapKey(envelope.wrappedDek, envelope.kekVersion);
  try {
    const { wrappedDek, kekVersion } = await kms.wrapKey(dek, targetKekVersion);
    return {
      ...envelope,
      wrappedDek,
      kekVersion,
    };
  } finally {
    dek.fill(0);
  }
}
