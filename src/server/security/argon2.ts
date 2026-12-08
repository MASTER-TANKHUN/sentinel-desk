import "server-only";
import { hash, verify } from "@node-rs/argon2";

// Numeric constant for Argon2id (avoids TS 7 isolatedModules ambient const enum issue)
const ARGON2ID = 2 as const;

// EX-E / D7: 512 UTF-8 bytes accommodates >= 64-grapheme Thai passphrases with combining marks
export const ARGON2_MAX_PASSWORD_BYTES = 512;

export const ARGON2_OWASP_OPTIONS = {
  algorithm: ARGON2ID,
  memoryCost: 19456, // 19 MiB (OWASP ASVS 5.0 recommended floor)
  timeCost: 2,
  parallelism: 1,
  outputLen: 32,
} as const;

// Precomputed Argon2id PHC hash of an unrecoverable 256-bit CSPRNG secret with exact OWASP params.
// Eliminates serverless cold-start 2x timing spikes and poisoned-promise failures (F20).
const STATIC_DUMMY_ARGON2ID_HASH =
  "$argon2id$v=19$m=19456,t=2,p=1$EUmQGfxGFfA+mCpsZaTG1A$GBSmg9DauQL+AUr6U5487A7DGTzPtCnF1TQ2DxWRqB4";

export function truncateUtf8Bytes(input: string, maxBytes: number): string {
  if (maxBytes <= 0) {
    return "";
  }
  let usedBytes = 0;
  let result = "";
  for (const ch of input) {
    const chBytes = Buffer.byteLength(ch, "utf8");
    if (usedBytes + chBytes > maxBytes) {
      break;
    }
    result += ch;
    usedBytes += chBytes;
  }
  return result;
}

export async function hashPassword(password: string): Promise<string> {
  const bytes = Buffer.byteLength(password, "utf8");
  if (bytes === 0 || bytes > ARGON2_MAX_PASSWORD_BYTES) {
    throw new Error(`Password byte length must be between 1 and ${ARGON2_MAX_PASSWORD_BYTES}.`);
  }
  return hash(password, ARGON2_OWASP_OPTIONS);
}

export async function getDummyPasswordHash(): Promise<string> {
  return STATIC_DUMMY_ARGON2ID_HASH;
}

export async function verifyDummyPassword(candidate: string): Promise<false> {
  const bounded = truncateUtf8Bytes(candidate, ARGON2_MAX_PASSWORD_BYTES);
  try {
    await verify(STATIC_DUMMY_ARGON2ID_HASH, bounded);
  } catch {
    // Intentionally swallow to guarantee constant-shape dummy verification
  }
  return false;
}

export async function verifyPassword(storedHash: string, candidate: string): Promise<boolean> {
  const bytes = Buffer.byteLength(candidate, "utf8");
  if (!storedHash.startsWith("$argon2id$") || bytes === 0 || bytes > ARGON2_MAX_PASSWORD_BYTES) {
    await verifyDummyPassword(candidate);
    return false;
  }
  try {
    return await verify(storedHash, candidate);
  } catch {
    await verifyDummyPassword(candidate);
    return false;
  }
}

export async function withConstantTimeFloor<T>(
  operation: () => Promise<T>,
  floorMs: number,
): Promise<T> {
  const start = performance.now();
  try {
    return await operation();
  } finally {
    const elapsed = performance.now() - start;
    const remaining = Math.ceil(floorMs - elapsed);
    if (remaining > 0) {
      await new Promise<void>((resolve) => {
        setTimeout(resolve, remaining);
      });
    }
  }
}
