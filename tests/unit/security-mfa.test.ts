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
const BACKUP_HMAC_KEY = deriveKeyFromHex(MASTER_HEX, SALT_HEX, HKDF_PURPOSES.BACKUP_CODE_HMAC);
const TOTP_HMAC_KEY = deriveKeyFromHex(MASTER_HEX, SALT_HEX, HKDF_PURPOSES.TOTP_REPLAY_HMAC);

describe("totp security module (ASVS 5.0 V6.3.3 / RFC 6238 §5.2)", () => {
  it("generates RFC 6238 enrollment secret, otpauth URI, and local SVG QR without external URLs", async () => {
    const enroll = await generateTotpEnrollment("alice@sentineldesk.local");
    expect(enroll.secretBase32).toMatch(/^[A-Z2-7]{32,}$/);
    expect(enroll.otpauthUri).toContain("otpauth://totp/SentinelDesk:alice%40sentineldesk.local");
    expect(enroll.otpauthUri).toContain("issuer=SentinelDesk");
    expect(enroll.qrSvg).toContain("<svg");
    expect(enroll.qrSvg).not.toContain("https://");
  });

  it("enforces monotonic lastAcceptedStep (F16), returns persistence-ready nextUsedHashes, and rejects replay/malformed codes", async () => {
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
      hmacKey: TOTP_HMAC_KEY,
      usedHashes: [],
      nowMs,
    });
    const expectedStep = Math.floor(nowMs / 30_000);
    expect(first.valid).toBe(true);
    expect(first.matchedStep).toBe(expectedStep);
    expect(first.replayHash).toBe(
      computeTotpReplayHash("uid-bob", code, expectedStep, TOTP_HMAC_KEY),
    );
    expect(first.expiresAtMs).toBe(nowMs + 90_000);
    // Persistence-ready nextUsedHashes MUST already contain the newly consumed entry!
    expect(first.nextUsedHashes).toContainEqual({
      hash: first.replayHash,
      expiresAtMs: first.expiresAtMs,
    });

    // RFC 6238 §5.2 monotonic step guard: prior step (T-1) rejected when lastAcceptedStep === T
    const backward = verifyTotpCode({
      secretBase32: enroll.secretBase32,
      code: prevStepCode,
      uid: "uid-bob",
      hmacKey: TOTP_HMAC_KEY,
      usedHashes: first.nextUsedHashes,
      lastAcceptedStep: first.matchedStep,
      nowMs,
    });
    expect(backward.valid).toBe(false);

    // Adjacent -30s window still accepted when no newer step has been accepted yet
    const adj = verifyTotpCode({
      secretBase32: enroll.secretBase32,
      code: prevStepCode,
      uid: "uid-bob",
      hmacKey: TOTP_HMAC_KEY,
      usedHashes: [],
      nowMs,
    });
    expect(adj.valid).toBe(true);
    expect(adj.matchedStep).toBe(expectedStep - 1);

    // Stale (-120s) code rejected
    expect(
      verifyTotpCode({
        secretBase32: enroll.secretBase32,
        code: staleCode,
        uid: "uid-bob",
        hmacKey: TOTP_HMAC_KEY,
        usedHashes: [],
        nowMs,
      }).valid,
    ).toBe(false);

    // Replay using first.nextUsedHashes directly must fail
    const replay = verifyTotpCode({
      secretBase32: enroll.secretBase32,
      code,
      uid: "uid-bob",
      hmacKey: TOTP_HMAC_KEY,
      usedHashes: first.nextUsedHashes,
      nowMs: nowMs + 5_000,
    });
    expect(replay.valid).toBe(false);

    // Malformed code and malformed secret rejected
    expect(
      verifyTotpCode({
        secretBase32: enroll.secretBase32,
        code: "12345a",
        uid: "uid-bob",
        hmacKey: TOTP_HMAC_KEY,
        usedHashes: [],
        nowMs,
      }).valid,
    ).toBe(false);
    expect(
      verifyTotpCode({
        secretBase32: "SHORT",
        code,
        uid: "uid-bob",
        hmacKey: TOTP_HMAC_KEY,
        usedHashes: [],
        nowMs,
      }).valid,
    ).toBe(false);
  });

  it("prunes entries expired at or before nowMs and appends newly consumed hash to nextUsedHashes", async () => {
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
      hmacKey: TOTP_HMAC_KEY,
      usedHashes: [
        { hash: "a".repeat(64), expiresAtMs: nowMs },
        { hash: "b".repeat(64), expiresAtMs: nowMs + 50_000 },
      ],
      nowMs,
    });
    expect(res.valid).toBe(true);
    expect(res.nextUsedHashes).toHaveLength(2);
    expect(res.nextUsedHashes.map((e) => e.hash)).toEqual(["b".repeat(64), res.replayHash]);
    // Non-finite / non-integer lastAcceptedStep must fail closed
    expect(
      verifyTotpCode({
        secretBase32: enroll.secretBase32,
        code,
        uid: "uid-carol",
        hmacKey: TOTP_HMAC_KEY,
        usedHashes: [],
        lastAcceptedStep: Number.NaN,
        nowMs,
      }).valid,
    ).toBe(false);
  });
});

describe("backup-codes security module (ASVS 5.0 V6.4.2 — 80-bit + uid-bound — F17)", () => {
  it("generates 10 unique 80-bit codes bound to uid and consumes each once", () => {
    const { plaintextCodes, hashedCodes } = generateBackupCodes("uid-alice", BACKUP_HMAC_KEY);
    expect(plaintextCodes).toHaveLength(BACKUP_CODE_COUNT);
    expect(hashedCodes).toHaveLength(BACKUP_CODE_COUNT);
    expect(new Set(plaintextCodes).size).toBe(BACKUP_CODE_COUNT);

    for (const code of plaintextCodes) {
      expect(code).toMatch(/^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/);
      expect(code).not.toMatch(/[01IO]/);
    }

    const target = plaintextCodes.at(3) as string;

    // Cross-account isolation: Alice's code MUST NOT verify against Bob's uid!
    const crossUser = verifyAndConsumeBackupCode("uid-bob", target, hashedCodes, BACKUP_HMAC_KEY);
    expect(crossUser.valid).toBe(false);
    expect(crossUser.remainingHashes).toEqual(hashedCodes);

    // Same user with lowercase / spaces accepted and consumed once
    const res1 = verifyAndConsumeBackupCode(
      "uid-alice",
      `  ${target.toLowerCase().replaceAll("-", " ")}  `,
      hashedCodes,
      BACKUP_HMAC_KEY,
    );
    expect(res1.valid).toBe(true);
    expect(res1.remainingHashes).toHaveLength(BACKUP_CODE_COUNT - 1);

    // Reusing consumed code must fail and keep remainingHashes unchanged
    const res2 = verifyAndConsumeBackupCode(
      "uid-alice",
      target,
      res1.remainingHashes,
      BACKUP_HMAC_KEY,
    );
    expect(res2.valid).toBe(false);
    expect(res2.remainingHashes).toEqual(res1.remainingHashes);
  });

  it("validates uid, count bounds (1..20), and rejects malformed code inputs", () => {
    expect(() => generateBackupCodes("", BACKUP_HMAC_KEY)).toThrow(/uid/i);
    expect(() => generateBackupCodes("uid-alice", BACKUP_HMAC_KEY, 0)).toThrow(/count/i);
    expect(() => generateBackupCodes("uid-alice", BACKUP_HMAC_KEY, -1)).toThrow(/count/i);
    expect(() => generateBackupCodes("uid-alice", BACKUP_HMAC_KEY, 21)).toThrow(/count/i);
    expect(() => generateBackupCodes("uid-alice", BACKUP_HMAC_KEY, 2.5)).toThrow(/count/i);

    expect(normalizeBackupCode("AAAA-AAAA")).toBeNull();
    expect(normalizeBackupCode("0000-1111-2222-3333")).toBeNull();
    expect(normalizeBackupCode("IIII-OOOO-AAAA-AAAA")).toBeNull();
    expect(normalizeBackupCode("")).toBeNull();

    const { hashedCodes } = generateBackupCodes("uid-alice", BACKUP_HMAC_KEY);
    const res = verifyAndConsumeBackupCode("uid-alice", "not-valid", hashedCodes, BACKUP_HMAC_KEY);
    expect(res.valid).toBe(false);
    expect(res.remainingHashes).toEqual(hashedCodes);
  });
});
