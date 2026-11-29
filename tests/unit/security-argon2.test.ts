import { describe, expect, it } from "vitest";
import {
  ARGON2_MAX_PASSWORD_BYTES,
  ARGON2_OWASP_OPTIONS,
  getDummyPasswordHash,
  hashPassword,
  truncateUtf8Bytes,
  verifyDummyPassword,
  verifyPassword,
  withConstantTimeFloor,
} from "@/server/security/argon2";

describe("argon2 security module", () => {
  it("hashes with Argon2id OWASP params at exact max byte boundary and verifies correct vs wrong passwords", async () => {
    expect(ARGON2_OWASP_OPTIONS).toEqual({
      algorithm: 2,
      memoryCost: 19456,
      timeCost: 2,
      parallelism: 1,
      outputLen: 32,
    });

    const maxPass = "P".repeat(ARGON2_MAX_PASSWORD_BYTES);
    const hash = await hashPassword(maxPass);
    expect(hash.startsWith("$argon2id$")).toBe(true);
    expect(hash).toContain("m=19456,t=2,p=1");

    expect(await verifyPassword(hash, maxPass)).toBe(true);
    expect(await verifyPassword(hash, "WrongPassword!2026")).toBe(false);
    expect(await verifyPassword(hash, "")).toBe(false);
    expect(await verifyPassword(hash, "P".repeat(ARGON2_MAX_PASSWORD_BYTES + 1))).toBe(false);
  });

  it("rejects empty or oversized passwords to prevent DoS", async () => {
    await expect(hashPassword("")).rejects.toThrow(/byte length/i);
    await expect(hashPassword("a".repeat(ARGON2_MAX_PASSWORD_BYTES + 1))).rejects.toThrow(
      /byte length/i,
    );
  });

  it("returns false safely without throwing on malformed or truncated Argon2id hashes", async () => {
    expect(await verifyPassword("not-a-valid-phc-hash", "CandidatePass123!")).toBe(false);
    expect(await verifyPassword("$argon2id$corrupted-payload", "CandidatePass123!")).toBe(false);
    expect(await verifyPassword("", "CandidatePass123!")).toBe(false);
  });

  it("returns static precomputed OWASP dummy hash without cold-start hash spike and truncates UTF-8 safely (F20)", async () => {
    const t0 = performance.now();
    const d1 = await getDummyPasswordHash();
    const d2 = await getDummyPasswordHash();
    expect(performance.now() - t0).toBeLessThan(10);
    expect(d1).toBe(d2);
    expect(d1).toContain("$argon2id$v=19$m=19456,t=2,p=1$");

    // UTF-8 byte-safe truncation (Thai char = 3 bytes; emoji = 4 bytes surrogate pair)
    const truncatedThai = truncateUtf8Bytes("ก".repeat(128), ARGON2_MAX_PASSWORD_BYTES);
    expect(Buffer.byteLength(truncatedThai, "utf8")).toBeLessThanOrEqual(ARGON2_MAX_PASSWORD_BYTES);
    expect(truncatedThai).not.toContain("\uFFFD");

    const truncatedEmoji = truncateUtf8Bytes("🔐".repeat(50), 10);
    expect(Buffer.byteLength(truncatedEmoji, "utf8")).toBe(8);
    expect(truncatedEmoji).toBe("🔐🔐");

    expect(await verifyDummyPassword("ก".repeat(200))).toBe(false);
  });

  it("enforces constant-time floor on fast success/error paths and does not pad slow operations", async () => {
    const t0 = performance.now();
    const result = await withConstantTimeFloor(async () => "ok", 60);
    const elapsedOk = performance.now() - t0;
    expect(result).toBe("ok");
    expect(elapsedOk).toBeGreaterThanOrEqual(50);

    const t1 = performance.now();
    await expect(
      withConstantTimeFloor(async () => {
        throw new Error("boom");
      }, 60),
    ).rejects.toThrow("boom");
    const elapsedErr = performance.now() - t1;
    expect(elapsedErr).toBeGreaterThanOrEqual(50);

    const t2 = performance.now();
    const slowRes = await withConstantTimeFloor(async () => {
      await new Promise((r) => setTimeout(r, 40));
      return "slow-ok";
    }, 10);
    const elapsedSlow = performance.now() - t2;
    expect(slowRes).toBe("slow-ok");
    expect(elapsedSlow).toBeLessThan(120);
  });
});
