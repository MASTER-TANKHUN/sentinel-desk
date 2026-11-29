import * as OTPAuth from "otpauth";
import { describe, expect, it } from "vitest";
import {
  BACKUP_CODE_COUNT,
  generateBackupCodes,
  normalizeBackupCode,
  verifyAndConsumeBackupCode,
} from "@/server/security/backup-codes";
import { deriveKeyFromHex, HKDF_PURPOSES } from "@/server/security/hkdf";
import {
  computeTotpReplayHash,
  generateTotpEnrollment,
  verifyTotpCode,
} from "@/server/security/totp";

const MASTER_HEX = "44".repeat(32);
const SALT_HEX = "55".repeat(32);
const HMAC_KEY = deriveKeyFromHex(MASTER_HEX, SALT_HEX, HKDF_PURPOSES.BACKUP_CODE_HMAC);

describe("totp security module (ASVS 5.0 V6.3.3)", () => {
  it("generates RFC 6238 enrollment secret, otpauth URI, and local SVG QR without external URLs", async () => {
    const enroll = await generateTotpEnrollment("alice@sentineldesk.local");
    expect(enroll.secretBase32).toMatch(/^[A-Z2-7]{32,}$/);
    expect(enroll.otpauthUri).toContain("otpauth://totp/SentinelDesk:alice%40sentineldesk.local");
    expect(enroll.otpauthUri).toContain("issuer=SentinelDesk");
    expect(enroll.qrSvg).toContain("<svg");
    expect(enroll.qrSvg).not.toContain("https://");
  });

  it("verifies valid TOTP code once (including adjacent ±30s window), rejects wrong/expired/malformed codes and replay", async () => {
    const enroll = await generateTotpEnrollment("bob@sentineldesk.local");
    const nowMs = 1_760_000_010_000;
    const totp = new OTPAuth.TOTP({
      issuer: "SentinelDesk",
      label: "bob@sentineldesk.local",
      algorithm: "SHA1",
      digits: 6,
      period: 30,
      secret: OTPAuth.Secret.fromBase32(enroll.secretBase32),
    });
    const code = totp.generate({ timestamp: nowMs });
    const prevStepCode = totp.generate({ timestamp: nowMs - 30_000 });
    const staleCode = totp.generate({ timestamp: nowMs - 120_000 });

    const first = verifyTotpCode({
      secretBase32: ` ${enroll.secretBase32.toLowerCase()} `,
      code: ` ${code} `,
      uid: "uid-bob",
      hmacKey: HMAC_KEY,
      usedHashes: [],
      nowMs,
    });
    expect(first.valid).toBe(true);
    const expectedStep = Math.floor(nowMs / 30_000);
    expect(first.replayHash).toBe(computeTotpReplayHash("uid-bob", code, expectedStep, HMAC_KEY));
    expect(first.expiresAtMs).toBe(nowMs + 90_000);

    // Adjacent -30s window accepted with distinct timeStep replay hash
    const adj = verifyTotpCode({
      secretBase32: enroll.secretBase32,
      code: prevStepCode,
      uid: "uid-bob",
      hmacKey: HMAC_KEY,
      usedHashes: [],
      nowMs,
    });
    expect(adj.valid).toBe(true);
    expect(adj.replayHash).toBe(
      computeTotpReplayHash("uid-bob", prevStepCode, expectedStep - 1, HMAC_KEY),
    );

    // Stale (-120s) code rejected
    expect(
      verifyTotpCode({
        secretBase32: enroll.secretBase32,
        code: staleCode,
        uid: "uid-bob",
        hmacKey: HMAC_KEY,
        usedHashes: [],
        nowMs,
      }),
    ).toEqual({ valid: false, prunedUsedHashes: [] });

    // Replay same code within 90s must fail
    const replay = verifyTotpCode({
      secretBase32: enroll.secretBase32,
      code,
      uid: "uid-bob",
      hmacKey: HMAC_KEY,
      usedHashes: [{ hash: first.replayHash as string, expiresAtMs: first.expiresAtMs as number }],
      nowMs: nowMs + 5_000,
    });
    expect(replay.valid).toBe(false);

    // Malformed code and malformed secret rejected
    expect(
      verifyTotpCode({
        secretBase32: enroll.secretBase32,
        code: "12345a",
        uid: "uid-bob",
        hmacKey: HMAC_KEY,
        usedHashes: [],
        nowMs,
      }).valid,
    ).toBe(false);
    expect(
      verifyTotpCode({
        secretBase32: "SHORT",
        code,
        uid: "uid-bob",
        hmacKey: HMAC_KEY,
        usedHashes: [],
        nowMs,
      }).valid,
    ).toBe(false);
  });

  it("prunes entries expired at or before nowMs", async () => {
    const enroll = await generateTotpEnrollment("carol@sentineldesk.local");
    const nowMs = 1_760_000_100_000;
    const totp = new OTPAuth.TOTP({
      issuer: "SentinelDesk",
      label: "carol@sentineldesk.local",
      algorithm: "SHA1",
      digits: 6,
      period: 30,
      secret: OTPAuth.Secret.fromBase32(enroll.secretBase32),
    });
    const code = totp.generate({ timestamp: nowMs });

    const res = verifyTotpCode({
      secretBase32: enroll.secretBase32,
      code,
      uid: "uid-carol",
      hmacKey: HMAC_KEY,
      usedHashes: [
        { hash: "a".repeat(64), expiresAtMs: nowMs },
        { hash: "b".repeat(64), expiresAtMs: nowMs + 50_000 },
      ],
      nowMs,
    });
    expect(res.valid).toBe(true);
    expect(res.prunedUsedHashes).toHaveLength(1);
    expect(res.prunedUsedHashes.at(0)?.hash).toBe("b".repeat(64));
  });
});

describe("backup-codes security module", () => {
  it("generates 10 unique formatted codes with HKDF HMAC hashes and consumes each once", () => {
    const { plaintextCodes, hashedCodes } = generateBackupCodes(HMAC_KEY);
    expect(plaintextCodes).toHaveLength(BACKUP_CODE_COUNT);
    expect(hashedCodes).toHaveLength(BACKUP_CODE_COUNT);
    expect(new Set(plaintextCodes).size).toBe(BACKUP_CODE_COUNT);

    for (const code of plaintextCodes) {
      expect(code).toMatch(/^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
      expect(code).not.toMatch(/[01IO]/);
    }

    const target = plaintextCodes.at(3) as string;
    const res1 = verifyAndConsumeBackupCode(
      `  ${target.toLowerCase().replace("-", " ")}  `,
      hashedCodes,
      HMAC_KEY,
    );
    expect(res1.valid).toBe(true);
    expect(res1.remainingHashes).toHaveLength(BACKUP_CODE_COUNT - 1);

    // Reusing consumed code must fail and keep remainingHashes unchanged
    const res2 = verifyAndConsumeBackupCode(target, res1.remainingHashes, HMAC_KEY);
    expect(res2.valid).toBe(false);
    expect(res2.remainingHashes).toEqual(res1.remainingHashes);
  });

  it("rejects malformed backup code inputs strictly without mutating stored hashes", () => {
    expect(normalizeBackupCode("AAAA-AAAA-AAAA")).toBeNull();
    expect(normalizeBackupCode("0000-1111")).toBeNull();
    expect(normalizeBackupCode("IIII-OOOO")).toBeNull();
    expect(normalizeBackupCode("")).toBeNull();

    const { hashedCodes } = generateBackupCodes(HMAC_KEY);
    const res = verifyAndConsumeBackupCode("not-valid", hashedCodes, HMAC_KEY);
    expect(res.valid).toBe(false);
    expect(res.remainingHashes).toEqual(hashedCodes);
  });
});
