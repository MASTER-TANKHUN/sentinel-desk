import "server-only";
import crypto from "node:crypto";
import { hmacHex, timingSafeEqualHex } from "./hkdf";

export const BACKUP_CODE_COUNT = 10;
export const MAX_BACKUP_CODE_COUNT = 20;

// 32 unambiguous characters (excludes 0, 1, I, O) => exact 5 bits per char (zero modulo bias)
// 16 chars = 80 bits entropy from 10 CSPRNG bytes (exceeds ASVS 5.0 V6.4.2 64-bit baseline)
const BACKUP_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const BACKUP_CODE_RE =
  /^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}-[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}-[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}-[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}$/;
const SAFE_UID_RE = /^[A-Za-z0-9._-]{1,128}$/;

function assertValidUid(uid: string): void {
  if (!SAFE_UID_RE.test(uid)) {
    throw new Error("Invalid uid for backup code binding.");
  }
}

export function normalizeBackupCode(raw: string): string | null {
  const cleaned = raw.trim().toUpperCase().replace(/[\s-]/g, "");
  if (cleaned.length !== 16) {
    return null;
  }
  const formatted = `${cleaned.slice(0, 4)}-${cleaned.slice(4, 8)}-${cleaned.slice(8, 12)}-${cleaned.slice(12, 16)}`;
  return BACKUP_CODE_RE.test(formatted) ? formatted : null;
}

function generateSingleCode(): string {
  const bytes = crypto.randomBytes(10);
  let bits = 0n;
  for (const b of bytes) {
    bits = (bits << 8n) | BigInt(b);
  }
  let out = "";
  for (let i = 0; i < 16; i++) {
    const idx = Number((bits >> BigInt((15 - i) * 5)) & 31n);
    out += BACKUP_ALPHABET.charAt(idx);
  }
  return `${out.slice(0, 4)}-${out.slice(4, 8)}-${out.slice(8, 12)}-${out.slice(12, 16)}`;
}

export function hashBackupCode(uid: string, normalizedCode: string, hmacKey: Buffer): string {
  assertValidUid(uid);
  return hmacHex(hmacKey, `backup-code:v1:${uid}:${normalizedCode}`);
}

export function generateBackupCodes(
  uid: string,
  hmacKey: Buffer,
  count = BACKUP_CODE_COUNT,
): { plaintextCodes: string[]; hashedCodes: string[] } {
  assertValidUid(uid);
  if (!Number.isSafeInteger(count) || count < 1 || count > MAX_BACKUP_CODE_COUNT) {
    throw new Error(
      `Invalid backup code count: must be an integer between 1 and ${MAX_BACKUP_CODE_COUNT}.`,
    );
  }

  const seen = new Set<string>();
  const plaintextCodes: string[] = [];
  const hashedCodes: string[] = [];

  while (plaintextCodes.length < count) {
    const code = generateSingleCode();
    if (seen.has(code)) {
      continue;
    }
    seen.add(code);
    plaintextCodes.push(code);
    hashedCodes.push(hashBackupCode(uid, code, hmacKey));
  }

  return { plaintextCodes, hashedCodes };
}

export function verifyAndConsumeBackupCode(
  uid: string,
  rawCode: string,
  storedHashes: readonly string[],
  hmacKey: Buffer,
): { valid: boolean; remainingHashes: string[] } {
  assertValidUid(uid);
  const normalized = normalizeBackupCode(rawCode);
  if (!normalized) {
    return { valid: false, remainingHashes: [...storedHashes] };
  }

  const candidateHash = hashBackupCode(uid, normalized, hmacKey);
  let matchedIndex = -1;

  for (let i = 0; i < storedHashes.length; i++) {
    const entry = storedHashes.at(i);
    if (entry !== undefined && timingSafeEqualHex(entry, candidateHash)) {
      matchedIndex = i;
    }
  }

  if (matchedIndex === -1) {
    return { valid: false, remainingHashes: [...storedHashes] };
  }

  const remainingHashes = storedHashes.filter((_, idx) => idx !== matchedIndex);
  return { valid: true, remainingHashes };
}
