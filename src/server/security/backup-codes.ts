import "server-only";
import crypto from "node:crypto";
import { hmacHex, timingSafeEqualHex } from "./hkdf";

export const BACKUP_CODE_COUNT = 10;

// 32 unambiguous characters (excludes 0, 1, I, O) => exact 5 bits per char (zero modulo bias)
const BACKUP_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const BACKUP_CODE_RE =
  /^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}-[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}$/;

export function normalizeBackupCode(raw: string): string | null {
  const cleaned = raw.trim().toUpperCase().replace(/[\s-]/g, "");
  if (cleaned.length !== 8) {
    return null;
  }
  const formatted = `${cleaned.slice(0, 4)}-${cleaned.slice(4)}`;
  return BACKUP_CODE_RE.test(formatted) ? formatted : null;
}

function generateSingleCode(): string {
  const bytes = crypto.randomBytes(5);
  let bits = 0n;
  for (const b of bytes) {
    bits = (bits << 8n) | BigInt(b);
  }
  let out = "";
  for (let i = 0; i < 8; i++) {
    const idx = Number((bits >> BigInt((7 - i) * 5)) & 31n);
    out += BACKUP_ALPHABET.charAt(idx);
  }
  return `${out.slice(0, 4)}-${out.slice(4)}`;
}

export function hashBackupCode(normalizedCode: string, hmacKey: Buffer): string {
  return hmacHex(hmacKey, `backup-code:${normalizedCode}`);
}

export function generateBackupCodes(
  hmacKey: Buffer,
  count = BACKUP_CODE_COUNT,
): { plaintextCodes: string[]; hashedCodes: string[] } {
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
    hashedCodes.push(hashBackupCode(code, hmacKey));
  }

  return { plaintextCodes, hashedCodes };
}

export function verifyAndConsumeBackupCode(
  rawCode: string,
  storedHashes: readonly string[],
  hmacKey: Buffer,
): { valid: boolean; remainingHashes: string[] } {
  const normalized = normalizeBackupCode(rawCode);
  if (!normalized) {
    return { valid: false, remainingHashes: [...storedHashes] };
  }

  const candidateHash = hashBackupCode(normalized, hmacKey);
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
