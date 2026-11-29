import "server-only";
import crypto from "node:crypto";
import { hash, verify } from "@node-rs/argon2";

// Numeric constant for Argon2id (avoids TS 7 isolatedModules ambient const enum issue)
const ARGON2ID = 2 as const;

export const ARGON2_MAX_PASSWORD_BYTES = 128;

export const ARGON2_OWASP_OPTIONS = {
  algorithm: ARGON2ID,
  memoryCost: 19456, // 19 MiB (OWASP ASVS 5.0 recommended floor)
  timeCost: 2,
  parallelism: 1,
  outputLen: 32,
} as const;

let cachedDummyHashPromise: Promise<string> | null = null;

export async function hashPassword(password: string): Promise<string> {
  const bytes = Buffer.byteLength(password, "utf8");
  if (bytes === 0 || bytes > ARGON2_MAX_PASSWORD_BYTES) {
    throw new Error(`Password byte length must be between 1 and ${ARGON2_MAX_PASSWORD_BYTES}.`);
  }
  return hash(password, ARGON2_OWASP_OPTIONS);
}

export function getDummyPasswordHash(): Promise<string> {
  if (!cachedDummyHashPromise) {
    const randomDummy = crypto.randomBytes(32).toString("hex");
    cachedDummyHashPromise = hash(randomDummy, ARGON2_OWASP_OPTIONS);
  }
  return cachedDummyHashPromise;
}

export async function verifyDummyPassword(candidate: string): Promise<false> {
  const dummyHash = await getDummyPasswordHash();
  const bounded = candidate.slice(0, ARGON2_MAX_PASSWORD_BYTES);
  try {
    await verify(dummyHash, bounded);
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
