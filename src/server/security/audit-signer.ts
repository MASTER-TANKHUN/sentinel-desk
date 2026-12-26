import "server-only";
import crypto from "node:crypto";
import { timingSafeEqualHex } from "./hkdf";

export const AUDIT_SHARD_COUNT = 16;
export const AUDIT_GENESIS_HASH = "0".repeat(64);

export type AuditSignatureDomain =
  | "entry"
  | "checkpoint"
  | "finding-report"
  | "admin-audit-export"
  | "verify-pass";

const MAX_CANONICAL_DEPTH = 32;
const LOWERCASE_SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const STRICT_BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

const CRITICAL_EVENT_PREFIXES = [
  "admin.",
  "auth.mfa.",
  "auth.password.",
  "user.delete",
  "api_token.",
] as const;

const CRITICAL_EVENT_EXACT = new Set([
  "auth.refresh.replay_detected",
  "auth.token_family.revoked",
  "auth.email.changed",
  "auth.email.change_reverted",
  "finding.evidence.reveal",
]);

export function isCriticalAuditEvent(eventType: string): boolean {
  if (CRITICAL_EVENT_EXACT.has(eventType)) {
    return true;
  }
  return CRITICAL_EVENT_PREFIXES.some((prefix) => eventType.startsWith(prefix));
}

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

function canonicalizeValue(value: unknown, depth: number, seen: WeakSet<object>): unknown {
  if (depth > MAX_CANONICAL_DEPTH) {
    throw new Error(`Maximum canonical JSON depth (${MAX_CANONICAL_DEPTH}) exceeded.`);
  }
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("Non-finite numbers (NaN/Infinity) are forbidden in canonical audit JSON.");
    }
    return Object.is(value, -0) ? 0 : value;
  }
  if (typeof value !== "object") {
    throw new Error(`Unsupported value type in canonical audit JSON: ${typeof value}`);
  }

  if (seen.has(value)) {
    throw new Error("Circular reference detected in canonical audit JSON.");
  }

  // Respect toJSON() (Date, URL, Firestore Timestamp) before plain-object traversal
  const maybeToJson = (value as { toJSON?: unknown }).toJSON;
  if (typeof maybeToJson === "function") {
    seen.add(value);
    try {
      const serialized = (maybeToJson as () => unknown).call(value);
      return canonicalizeValue(serialized, depth + 1, seen);
    } finally {
      seen.delete(value);
    }
  }

  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => canonicalizeValue(item, depth + 1, seen));
    }

    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));

    const sorted: Record<string, unknown> = Object.create(null);
    for (const [k, v] of entries) {
      Object.defineProperty(sorted, k, {
        value: canonicalizeValue(v, depth + 1, seen),
        enumerable: true,
        configurable: true,
        writable: true,
      });
    }
    return sorted;
  } finally {
    seen.delete(value);
  }
}

export function canonicalJson(value: unknown): string {
  return JSON.stringify(canonicalizeValue(value, 0, new WeakSet<object>()));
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
  userAgentSummary: string;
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
    userAgentSummary: payload.userAgentSummary,
    requestId: payload.requestId,
    createdAt: payload.createdAt,
    metadata: payload.metadata,
  });
  return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
}

function buildDomainSigningBytes(hashHex: string, domain: AuditSignatureDomain): Buffer {
  return Buffer.from(`sentineldesk:audit-${domain}:v1:${hashHex}`, "utf8");
}

const MAX_PARSED_SIGNING_KEY_CACHE = 16;
const parsedSigningKeyCache = new Map<
  string,
  { privateKey: crypto.KeyObject; keyVersion: string }
>();

function getOrParseSigningPrivateKey(privateKeyPemRaw: string): {
  privateKey: crypto.KeyObject;
  keyVersion: string;
} {
  const normalized = normalizePem(privateKeyPemRaw);
  const cached = parsedSigningKeyCache.get(normalized);
  if (cached) {
    return cached;
  }
  const privateKey = crypto.createPrivateKey(normalized);
  assertEcP256Key(privateKey, "Audit private key");
  const publicKey = crypto.createPublicKey(privateKey);
  const der = publicKey.export({ type: "spki", format: "der" }) as Buffer;
  const keyVersion = `ec-p256-${crypto.createHash("sha256").update(der).digest("hex").slice(0, 16)}`;

  // EX-I: Bounded memoization avoids repeated PEM parsing & SPKI DER export on hot signing paths
  if (parsedSigningKeyCache.size >= MAX_PARSED_SIGNING_KEY_CACHE) {
    parsedSigningKeyCache.clear();
  }
  const entry = { privateKey, keyVersion };
  parsedSigningKeyCache.set(normalized, entry);
  return entry;
}

export function signAuditHash(
  entryHashHex: string,
  privateKeyPemRaw: string,
  domain: AuditSignatureDomain = "entry",
): { signature: string; keyVersion: string } {
  if (!LOWERCASE_SHA256_HEX_RE.test(entryHashHex)) {
    throw new Error("Audit hash to sign must be a 64-character lowercase SHA-256 hex digest.");
  }
  const { privateKey, keyVersion } = getOrParseSigningPrivateKey(privateKeyPemRaw);

  const sig = crypto.sign("sha256", buildDomainSigningBytes(entryHashHex, domain), privateKey);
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
  domain: AuditSignatureDomain = "entry",
): boolean {
  const publicKey = keyRing.get(keyVersion);
  if (
    !publicKey ||
    !LOWERCASE_SHA256_HEX_RE.test(entryHashHex) ||
    !STRICT_BASE64URL_RE.test(signatureBase64Url)
  ) {
    return false;
  }
  try {
    const sigBuf = Buffer.from(signatureBase64Url, "base64url");
    return crypto.verify(
      "sha256",
      buildDomainSigningBytes(entryHashHex, domain),
      publicKey,
      sigBuf,
    );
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
  const lowerUid = uid?.toLowerCase();
  const isAuthenticated =
    Boolean(uid) && lowerUid !== "anonymous" && lowerUid !== "unauthenticated";
  const shardKey = isAuthenticated ? `actor:${uid}` : `unauth:${input.ipHash}:${input.requestId}`;
  const digest = crypto.createHash("sha256").update(shardKey, "utf8").digest();
  return (digest.at(0) ?? 0) % AUDIT_SHARD_COUNT;
}

export interface VerifyShardChainOptions {
  anchorPrevHash?: string;
  expectedShard?: number;
  expectedStartSeq?: number;
  requiresSignature?: (eventType: string) => boolean;
}

export type VerifyShardChainResult =
  | { valid: true; checked: number }
  | { valid: false; failedIndex: number; reason: string };

export function verifyAuditShardChain(
  entries: readonly SignedAuditEntry[],
  keyRing: ReadonlyMap<string, crypto.KeyObject>,
  options: VerifyShardChainOptions = {},
): VerifyShardChainResult {
  const anchorPrevHash = options.anchorPrevHash ?? AUDIT_GENESIS_HASH;
  const requiresSignature = options.requiresSignature ?? isCriticalAuditEvent;

  let expectedPrevHash = anchorPrevHash;
  let expectedSeq: number | null =
    options.expectedStartSeq ?? (anchorPrevHash === AUDIT_GENESIS_HASH ? 1 : null);
  let lockedShard: number | null = options.expectedShard ?? null;

  for (let i = 0; i < entries.length; i++) {
    const entry = entries.at(i);
    if (!entry) {
      return { valid: false, failedIndex: i, reason: "MISSING_ENTRY" };
    }

    if (
      !Number.isInteger(entry.shard) ||
      entry.shard < 0 ||
      entry.shard >= AUDIT_SHARD_COUNT ||
      (lockedShard !== null && entry.shard !== lockedShard)
    ) {
      return { valid: false, failedIndex: i, reason: "SHARD_MISMATCH" };
    }
    lockedShard = entry.shard;

    if (expectedSeq === null) {
      if (!Number.isSafeInteger(entry.seq) || entry.seq < 1) {
        return { valid: false, failedIndex: i, reason: "INVALID_INITIAL_SEQ" };
      }
      expectedSeq = entry.seq;
    } else if (i === 0 && entry.seq !== expectedSeq) {
      return { valid: false, failedIndex: i, reason: "INVALID_INITIAL_SEQ" };
    } else if (entry.seq !== expectedSeq) {
      return { valid: false, failedIndex: i, reason: "NON_MONOTONIC_SEQ" };
    }

    if (
      !LOWERCASE_SHA256_HEX_RE.test(entry.prevHash) ||
      !LOWERCASE_SHA256_HEX_RE.test(entry.entryHash)
    ) {
      return { valid: false, failedIndex: i, reason: "INVALID_HASH_FORMAT" };
    }

    if (!timingSafeEqualHex(entry.prevHash, expectedPrevHash)) {
      return { valid: false, failedIndex: i, reason: "BROKEN_PREV_HASH" };
    }

    let recomputed: string;
    try {
      recomputed = computeAuditEntryHash(entry);
    } catch {
      return { valid: false, failedIndex: i, reason: "INVALID_ENTRY_PAYLOAD" };
    }
    if (!timingSafeEqualHex(entry.entryHash, recomputed)) {
      return { valid: false, failedIndex: i, reason: "ENTRY_HASH_MISMATCH" };
    }

    const mustSign = requiresSignature(entry.eventType);
    const hasSigField = entry.signature !== undefined || entry.keyVersion !== undefined;
    if (mustSign && !hasSigField) {
      return { valid: false, failedIndex: i, reason: "MISSING_REQUIRED_SIGNATURE" };
    }

    if (mustSign || hasSigField) {
      if (
        !entry.signature ||
        !entry.keyVersion ||
        !verifyAuditHashSignature(
          entry.entryHash,
          entry.signature,
          entry.keyVersion,
          keyRing,
          "entry",
        )
      ) {
        return { valid: false, failedIndex: i, reason: "INVALID_ECDSA_SIGNATURE" };
      }
    }

    expectedPrevHash = entry.entryHash;
    expectedSeq += 1;
  }

  return { valid: true, checked: entries.length };
}
