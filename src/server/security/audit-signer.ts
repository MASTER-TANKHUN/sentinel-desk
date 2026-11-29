import "server-only";
import crypto from "node:crypto";
import { timingSafeEqualHex } from "./hkdf";

export const AUDIT_SHARD_COUNT = 16;
export const AUDIT_GENESIS_HASH = "0".repeat(64);

function normalizePem(raw: string): string {
  return raw.replace(/\\n/g, "\n").trim();
}

function assertEcP256Key(key: crypto.KeyObject, label: string): void {
  if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
    throw new Error(`${label} must be an ECDSA P-256 (prime256v1) key.`);
  }
}

export function computeAuditKeyVersion(publicPemRaw: string): string {
  const publicKey = crypto.createPublicKey(normalizePem(publicPemRaw));
  assertEcP256Key(publicKey, "Audit public key");
  const der = publicKey.export({ type: "spki", format: "der" }) as Buffer;
  const fingerprint = crypto.createHash("sha256").update(der).digest("hex").slice(0, 16);
  return `ec-p256-${fingerprint}`;
}

function canonicalizeValue(value: unknown): unknown {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item));
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));

  const sorted: Record<string, unknown> = Object.create(null);
  for (const [k, v] of entries) {
    Object.defineProperty(sorted, k, {
      value: canonicalizeValue(v),
      enumerable: true,
      configurable: true,
      writable: true,
    });
  }
  return sorted;
}

export function canonicalJson(value: unknown): string {
  return JSON.stringify(canonicalizeValue(value));
}

export interface AuditHashPayload {
  shard: number;
  seq: number;
  prevHash: string;
  eventType: string;
  actorUid: string | null;
  targetType: string;
  targetId: string;
  outcome: "success" | "failure" | "denied";
  ipHash: string;
  requestId: string;
  createdAt: string;
  metadata: Record<string, unknown>;
}

export interface SignedAuditEntry extends AuditHashPayload {
  entryHash: string;
  signature?: string;
  keyVersion?: string;
}

export function computeAuditEntryHash(payload: AuditHashPayload): string {
  const canonical = canonicalJson({
    shard: payload.shard,
    seq: payload.seq,
    prevHash: payload.prevHash,
    eventType: payload.eventType,
    actorUid: payload.actorUid,
    targetType: payload.targetType,
    targetId: payload.targetId,
    outcome: payload.outcome,
    ipHash: payload.ipHash,
    requestId: payload.requestId,
    createdAt: payload.createdAt,
    metadata: payload.metadata,
  });
  return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
}

export function signAuditHash(
  entryHashHex: string,
  privateKeyPemRaw: string,
): { signature: string; keyVersion: string } {
  const privateKey = crypto.createPrivateKey(normalizePem(privateKeyPemRaw));
  assertEcP256Key(privateKey, "Audit private key");
  const publicKey = crypto.createPublicKey(privateKey);
  const der = publicKey.export({ type: "spki", format: "der" }) as Buffer;
  const keyVersion = `ec-p256-${crypto.createHash("sha256").update(der).digest("hex").slice(0, 16)}`;

  const sig = crypto.sign("sha256", Buffer.from(entryHashHex, "utf8"), privateKey);
  return {
    signature: sig.toString("base64url"),
    keyVersion,
  };
}

export function buildAuditVerifyKeyRing(
  activePublicPemRaw: string,
  verifyPublicKeysJson?: string,
): ReadonlyMap<string, crypto.KeyObject> {
  const ring = new Map<string, crypto.KeyObject>();

  const registerPem = (pemRaw: string, declaredVersion?: string) => {
    const pub = crypto.createPublicKey(normalizePem(pemRaw));
    assertEcP256Key(pub, "Audit verify key");
    const der = pub.export({ type: "spki", format: "der" }) as Buffer;
    const computedVersion = `ec-p256-${crypto.createHash("sha256").update(der).digest("hex").slice(0, 16)}`;
    if (declaredVersion && declaredVersion !== computedVersion) {
      throw new Error(
        `Audit key version mismatch: declared "${declaredVersion}" vs computed "${computedVersion}".`,
      );
    }
    ring.set(computedVersion, pub);
  };

  registerPem(activePublicPemRaw);

  if (verifyPublicKeysJson && verifyPublicKeysJson.trim().length > 0) {
    const parsed: unknown = JSON.parse(verifyPublicKeysJson);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error(
        "AUDIT_VERIFY_PUBLIC_KEYS_JSON must be a JSON object mapping keyVersion -> PEM.",
      );
    }
    for (const [declaredKey, pemValue] of Object.entries(parsed)) {
      if (typeof pemValue !== "string") {
        throw new Error(`Invalid PEM value for audit key "${declaredKey}".`);
      }
      registerPem(pemValue, declaredKey);
    }
  }

  return ring;
}

export function verifyAuditHashSignature(
  entryHashHex: string,
  signatureBase64Url: string,
  keyVersion: string,
  keyRing: ReadonlyMap<string, crypto.KeyObject>,
): boolean {
  const publicKey = keyRing.get(keyVersion);
  if (!publicKey || signatureBase64Url.length === 0) {
    return false;
  }
  try {
    const sigBuf = Buffer.from(signatureBase64Url, "base64url");
    return crypto.verify("sha256", Buffer.from(entryHashHex, "utf8"), publicKey, sigBuf);
  } catch {
    return false;
  }
}

export function selectAuditShard(input: {
  actorUid?: string | null;
  ipHash: string;
  requestId: string;
}): number {
  const uid = input.actorUid?.trim();
  const isAuthenticated = Boolean(uid) && uid !== "anonymous" && uid !== "unauthenticated";
  const shardKey = isAuthenticated ? `actor:${uid}` : `unauth:${input.ipHash}:${input.requestId}`;
  const digest = crypto.createHash("sha256").update(shardKey, "utf8").digest();
  return (digest.at(0) ?? 0) % AUDIT_SHARD_COUNT;
}

export type VerifyShardChainResult =
  | { valid: true; checked: number }
  | { valid: false; failedIndex: number; reason: string };

export function verifyAuditShardChain(
  entries: readonly SignedAuditEntry[],
  keyRing: ReadonlyMap<string, crypto.KeyObject>,
  anchorPrevHash: string = AUDIT_GENESIS_HASH,
): VerifyShardChainResult {
  let expectedPrevHash = anchorPrevHash;
  let expectedSeq: number | null = null;

  for (let i = 0; i < entries.length; i++) {
    const entry = entries.at(i);
    if (!entry) {
      continue;
    }

    if (expectedSeq === null) {
      if (!Number.isInteger(entry.seq) || entry.seq < 1) {
        return { valid: false, failedIndex: i, reason: "INVALID_INITIAL_SEQ" };
      }
      expectedSeq = entry.seq;
    } else if (entry.seq !== expectedSeq) {
      return { valid: false, failedIndex: i, reason: "NON_MONOTONIC_SEQ" };
    }

    if (!timingSafeEqualHex(entry.prevHash, expectedPrevHash)) {
      return { valid: false, failedIndex: i, reason: "BROKEN_PREV_HASH" };
    }

    const recomputed = computeAuditEntryHash(entry);
    if (!timingSafeEqualHex(entry.entryHash, recomputed)) {
      return { valid: false, failedIndex: i, reason: "ENTRY_HASH_MISMATCH" };
    }

    if (entry.signature !== undefined || entry.keyVersion !== undefined) {
      if (
        !entry.signature ||
        !entry.keyVersion ||
        !verifyAuditHashSignature(entry.entryHash, entry.signature, entry.keyVersion, keyRing)
      ) {
        return { valid: false, failedIndex: i, reason: "INVALID_ECDSA_SIGNATURE" };
      }
    }

    expectedPrevHash = entry.entryHash;
    expectedSeq += 1;
  }

  return { valid: true, checked: entries.length };
}
