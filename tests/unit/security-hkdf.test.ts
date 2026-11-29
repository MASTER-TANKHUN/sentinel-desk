import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  deriveKeyFromHex,
  HKDF_PURPOSES,
  hmacHex,
  isValidHexSecret32B,
  kekInfo,
  timingSafeEqualHex,
} from "@/server/security/hkdf";

const MASTER_HEX = "11".repeat(32);
const SALT_HEX = "22".repeat(32);
const ALT_SALT_HEX = "33".repeat(32);

describe("hkdf security module", () => {
  it("derives distinct keys per purpose (including dedicated TOTP_REPLAY_HMAC — F23), salt, and valid lengths (16..64)", () => {
    const kBackup = deriveKeyFromHex(MASTER_HEX, SALT_HEX, HKDF_PURPOSES.BACKUP_CODE_HMAC);
    const kTotp = deriveKeyFromHex(MASTER_HEX, SALT_HEX, HKDF_PURPOSES.TOTP_REPLAY_HMAC);
    const kRefresh = deriveKeyFromHex(MASTER_HEX, SALT_HEX, HKDF_PURPOSES.REFRESH_MAC);
    const kUa = deriveKeyFromHex(MASTER_HEX, SALT_HEX, HKDF_PURPOSES.UA_HMAC);
    const kWebAuthn = deriveKeyFromHex(
      MASTER_HEX,
      SALT_HEX,
      HKDF_PURPOSES.WEBAUTHN_CHALLENGE_COOKIE,
    );
    const kAltSalt = deriveKeyFromHex(MASTER_HEX, ALT_SALT_HEX, HKDF_PURPOSES.BACKUP_CODE_HMAC);

    expect(kBackup.length).toBe(32);
    expect(kTotp.length).toBe(32);
    expect(deriveKeyFromHex(MASTER_HEX, SALT_HEX, "min-len", 16).length).toBe(16);
    expect(deriveKeyFromHex(MASTER_HEX, SALT_HEX, "max-len", 64).length).toBe(64);

    const uniqueKeys = new Set(
      [kBackup, kTotp, kRefresh, kUa, kWebAuthn, kAltSalt].map((k) => k.toString("hex")),
    );
    expect(uniqueKeys.size).toBe(6);
  });

  it("validates kekVersion and rejects malformed, odd-length hex (F22), or out-of-range inputs", () => {
    expect(isValidHexSecret32B(MASTER_HEX)).toBe(true);
    expect(isValidHexSecret32B(`${MASTER_HEX}0`)).toBe(false);
    expect(isValidHexSecret32B("short")).toBe(false);

    expect(kekInfo("v1")).toBe("sentineldesk:v1:kek:v1");
    expect(kekInfo("v2.0_rc-1")).toBe("sentineldesk:v1:kek:v2.0_rc-1");
    expect(() => kekInfo("")).toThrow(/Invalid kekVersion/i);
    expect(() => kekInfo("-bad")).toThrow(/Invalid kekVersion/i);
    expect(() => kekInfo("v1:injected")).toThrow(/Invalid kekVersion/i);
    expect(() => deriveKeyFromHex("short", SALT_HEX, "info")).toThrow(/masterKeyHex/i);
    expect(() => deriveKeyFromHex(`${MASTER_HEX}0`, SALT_HEX, "info")).toThrow(/masterKeyHex/i);
    expect(() => deriveKeyFromHex(MASTER_HEX, `${SALT_HEX}0`, "info")).toThrow(/saltHex/i);
    expect(() => deriveKeyFromHex(`${MASTER_HEX}z`, SALT_HEX, "info")).toThrow(/masterKeyHex/i);
    expect(() => deriveKeyFromHex(MASTER_HEX, "short", "info")).toThrow(/saltHex/i);
    expect(() => deriveKeyFromHex(MASTER_HEX, SALT_HEX, "")).toThrow(/non-empty/i);
    expect(() => deriveKeyFromHex(MASTER_HEX, SALT_HEX, "info", 15)).toThrow(/between 16 and 64/i);
    expect(() => deriveKeyFromHex(MASTER_HEX, SALT_HEX, "info", 65)).toThrow(/between 16 and 64/i);
    expect(() => deriveKeyFromHex(MASTER_HEX, SALT_HEX, "info", 32.5)).toThrow(
      /between 16 and 64/i,
    );
  });

  it("computes deterministic HMAC-SHA256 hex, rejects short keys, and compares safely with timingSafeEqualHex", () => {
    expect(() => hmacHex(Buffer.alloc(15), "data")).toThrow(/at least 16 bytes/i);
    expect(hmacHex(Buffer.alloc(16, 1), "data")).toMatch(/^[0-9a-f]{64}$/);

    const key = deriveKeyFromHex(MASTER_HEX, SALT_HEX, HKDF_PURPOSES.UA_HMAC);
    const macA = hmacHex(key, "Mozilla/5.0");
    const macB = hmacHex(key, "Mozilla/5.0");
    const macC = hmacHex(key, "curl/8.0");

    expect(macA).toMatch(/^[0-9a-f]{64}$/);
    expect(timingSafeEqualHex(macA, macB)).toBe(true);
    expect(timingSafeEqualHex(macA.toUpperCase(), macB)).toBe(true);
    expect(timingSafeEqualHex(macA, macC)).toBe(false);
    expect(timingSafeEqualHex(macA, macA.slice(0, 10))).toBe(false);
    expect(timingSafeEqualHex("", "")).toBe(false);
    expect(timingSafeEqualHex("abc", "abc")).toBe(false);
    expect(timingSafeEqualHex("abcd", "abc")).toBe(false);
    expect(timingSafeEqualHex("zzzz", "zzzz")).toBe(false);
    expect(timingSafeEqualHex("abcd", "zzzz")).toBe(false);
  });

  it("PBT: distinct info strings always derive distinct keys", () => {
    fc.assert(
      fc.property(
        fc.string({ minLength: 1, maxLength: 64 }),
        fc.string({ minLength: 1, maxLength: 64 }),
        (infoA, infoB) => {
          if (infoA === infoB) return;
          const a = deriveKeyFromHex(MASTER_HEX, SALT_HEX, infoA);
          const b = deriveKeyFromHex(MASTER_HEX, SALT_HEX, infoB);
          expect(a.equals(b)).toBe(false);
        },
      ),
      { numRuns: 50 },
    );
  });
});
