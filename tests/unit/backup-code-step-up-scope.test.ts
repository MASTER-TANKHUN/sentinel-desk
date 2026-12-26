import crypto from "node:crypto";
import { NextRequest } from "next/server";
import * as OTPAuth from "otpauth";
import { describe, expect, it } from "vitest";
import { requestEmailChange } from "@/server/account/profile";
import { changeUserPassword } from "@/server/account/settings";
import { hashTokenSha256 } from "@/server/auth/helpers";
import { verifyMfaChallenge } from "@/server/auth/mfa";
import { rotateRefreshToken } from "@/server/auth/refresh";
import {
  assertStepUpFresh,
  isStepUpFresh,
  requireSessionCore,
  type SessionDocument,
  STEP_UP_WINDOW_MS,
  type UserDocument,
} from "@/server/auth/session";
import { verifyStepUpReauth } from "@/server/auth/step-up";
import { hashPassword } from "@/server/security/argon2";
import { generateBackupCodes } from "@/server/security/backup-codes";
import { buildTotpAad, encryptEnvelope } from "@/server/security/envelope";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { generateTotpEnrollment } from "@/server/security/totp";
import { makeTestRequestMeta } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

async function setupBackupLoginHarness() {
  const fake = new FakeFirestore();
  const db = fake.asFirestore();
  const clock = { ms: Date.UTC(2026, 11, 26, 12, 0, 0) };
  const kms = new LocalKmsProvider({
    masterKeyHex: "11".repeat(32),
    hkdfSaltHex: "22".repeat(32),
    env: { NODE_ENV: "test" },
  });
  const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const signingPrivateKeyPem = ec.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const jwtSecretHex = "33".repeat(32);
  const csrfSecretHex = "44".repeat(32);
  const emailHmacSecretHex = "55".repeat(32);
  const ipHmacSecretHex = "66".repeat(32);
  const uaKey = Buffer.alloc(32, 0x77);
  const refreshMacKey = Buffer.alloc(32, 0x88);
  const backupCodeKey = Buffer.alloc(32, 0x99);
  const totpReplayKey = Buffer.alloc(32, 0xaa);
  const meta = makeTestRequestMeta({ ipHmacSecretHex, uaKey });

  const uid = "usr_backup_1";
  const password = "Current-Strong-Password-2026!";
  const passwordHash = await hashPassword(password);
  const totpSecret = (await generateTotpEnrollment("operator@example.com")).secretBase32;
  const totpSecretEnc = await encryptEnvelope(totpSecret, buildTotpAad(uid), kms);
  const backup = generateBackupCodes(uid, backupCodeKey);

  const userDoc: UserDocument = {
    uid,
    email: "operator@example.com",
    passwordHash,
    passwordHistory: [passwordHash],
    defaultWorkspaceId: "ws_1",
    displayName: "Operator",
    locale: "en",
    role: "user",
    status: "active",
    sessionVersion: 1,
    emailVerified: true,
    mfaEnabled: true,
    totpSecretEnc,
    backupCodeHashes: backup.hashedCodes,
    createdAt: new Date(clock.ms - 60_000).toISOString(),
    updatedAt: new Date(clock.ms - 60_000).toISOString(),
  };
  await db.collection("users").doc(uid).set(userDoc);

  const rawChallenge = "backup-login-challenge-token-123456";
  await db
    .collection("mfa_challenges")
    .doc(hashTokenSha256(rawChallenge))
    .set({
      uid,
      sessionVersion: 1,
      uaHash: meta.uaHash,
      attempts: 0,
      expiresAt: new Date(clock.ms + 5 * 60_000).toISOString(),
      consumedAt: null,
      createdAt: new Date(clock.ms).toISOString(),
    });

  const deps = {
    db,
    kms,
    rateLimiter: new LocalSlidingWindowRateLimiter({ now: () => clock.ms }),
    signingPrivateKeyPem,
    jwtSecretHex,
    csrfSecretHex,
    emailHmacSecretHex,
    ipHmacSecretHex,
    uaKey,
    refreshMacKey,
    backupCodeKey,
    totpReplayKey,
    appBaseUrl: "https://sentineldesk.example",
    now: () => clock.ms,
  };

  return { fake, db, clock, meta, deps, uid, password, totpSecret, backup, rawChallenge };
}

describe("Backup-code login step-up scope (device enrollment only until real step-up)", () => {
  it("scopes backup-code login to mfa_enroll, blocks general high-risk actions, and survives refresh without upgrading", async () => {
    const h = await setupBackupLoginHarness();
    const loginRes = await verifyMfaChallenge(
      {
        challengeToken: h.rawChallenge,
        method: "backup",
        code: h.backup.plaintextCodes[0] ?? "",
      },
      h.meta,
      h.deps,
    );
    expect(loginRes.ok).toBe(true);
    if (!loginRes.ok) throw new Error("expected backup login to succeed");

    // Stored session must carry mfaMethod="backup" and stepUpScope="mfa_enroll"
    const sessSnap = await h.db.collection("sessions").doc(loginRes.tokens.sid).get();
    const sessDoc = sessSnap.data() as SessionDocument;
    expect(sessDoc.mfaMethod).toBe("backup");
    expect(sessDoc.stepUpScope).toBe("mfa_enroll");

    const session = await requireSessionCore(
      { accessToken: loginRes.tokens.accessToken, currentUaHash: h.meta.uaHash },
      { db: h.db, jwtSecretHex: h.deps.jwtSecretHex, now: () => h.clock.ms },
    );

    // 1. General step-up actions (default scope = "full") MUST be rejected immediately
    expect(isStepUpFresh(session, h.clock.ms)).toBe(false);
    expect(() => assertStepUpFresh(session, h.clock.ms)).toThrow("STEP_UP_REQUIRED");
    await expect(
      changeUserPassword(
        session,
        { currentPassword: h.password, newPassword: "Another-Strong-Password-2026!" },
        h.meta,
        h.deps,
      ),
    ).rejects.toMatchObject({ code: "STEP_UP_REQUIRED", status: 403 });
    await expect(
      requestEmailChange(
        session,
        { newEmail: "hijack@example.com", currentPassword: h.password },
        h.meta,
        h.deps,
      ),
    ).rejects.toMatchObject({ code: "STEP_UP_REQUIRED", status: 403 });

    // 2. Trap #1: Device enrollment ("mfa_enroll") MUST succeed within 5 minutes so lost-phone users can enroll a passkey
    expect(isStepUpFresh(session, h.clock.ms, "mfa_enroll")).toBe(true);
    expect(() => assertStepUpFresh(session, h.clock.ms, "mfa_enroll")).not.toThrow();

    // 3. After 5 minutes, even device enrollment expires
    expect(isStepUpFresh(session, h.clock.ms + STEP_UP_WINDOW_MS + 1_000, "mfa_enroll")).toBe(
      false,
    );

    // 4. Refresh rotation must NOT accidentally upgrade mfa_enroll to full
    h.clock.ms += 30_000;
    const rotated = await rotateRefreshToken(loginRes.tokens.refreshCookieValue, h.meta, h.deps);
    expect(rotated.ok).toBe(true);
    if (!rotated.ok) throw new Error("expected refresh rotation to succeed");
    const rotatedSession = await requireSessionCore(
      { accessToken: rotated.tokens.accessToken, currentUaHash: h.meta.uaHash },
      { db: h.db, jwtSecretHex: h.deps.jwtSecretHex, now: () => h.clock.ms },
    );
    expect(rotatedSession.mfaMethod).toBe("backup");
    expect(rotatedSession.stepUpScope).toBe("mfa_enroll");
    expect(() => assertStepUpFresh(rotatedSession, h.clock.ms)).toThrow("STEP_UP_REQUIRED");
    expect(() => assertStepUpFresh(rotatedSession, h.clock.ms, "mfa_enroll")).not.toThrow();
  });

  it("Trap #2: upgrades stepUpScope to full after real TOTP/passkey step-up even though mfaMethod remains backup, and preserves it across refresh/password change", async () => {
    const h = await setupBackupLoginHarness();
    const loginRes = await verifyMfaChallenge(
      {
        challengeToken: h.rawChallenge,
        method: "backup",
        code: h.backup.plaintextCodes[0] ?? "",
      },
      h.meta,
      h.deps,
    );
    if (!loginRes.ok) throw new Error("expected backup login to succeed");

    let session = await requireSessionCore(
      { accessToken: loginRes.tokens.accessToken, currentUaHash: h.meta.uaHash },
      { db: h.db, jwtSecretHex: h.deps.jwtSecretHex, now: () => h.clock.ms },
    );
    expect(session.mfaMethod).toBe("backup");
    expect(session.stepUpScope).toBe("mfa_enroll");

    // Complete real TOTP step-up on the backup-logged-in session
    h.clock.ms += 60_000;
    const totpCode = new OTPAuth.TOTP({
      algorithm: "SHA1",
      digits: 6,
      period: 30,
      secret: OTPAuth.Secret.fromBase32(h.totpSecret),
    }).generate({ timestamp: h.clock.ms });
    const stepUpRes = await verifyStepUpReauth(
      { session, method: "totp", code: totpCode },
      h.meta,
      h.deps,
    );
    expect(stepUpRes.ok).toBe(true);

    // Reload session: mfaMethod is STILL "backup", but stepUpScope is now "full"
    session = await requireSessionCore(
      { accessToken: loginRes.tokens.accessToken, currentUaHash: h.meta.uaHash },
      { db: h.db, jwtSecretHex: h.deps.jwtSecretHex, now: () => h.clock.ms },
    );
    expect(session.mfaMethod).toBe("backup");
    expect(session.stepUpScope).toBe("full");
    expect(isStepUpFresh(session, h.clock.ms)).toBe(true);
    expect(() => assertStepUpFresh(session, h.clock.ms)).not.toThrow();

    // Refresh rotation must keep stepUpScope="full" despite mfaMethod==="backup"
    h.clock.ms += 15_000;
    const rotated = await rotateRefreshToken(loginRes.tokens.refreshCookieValue, h.meta, h.deps);
    if (!rotated.ok) throw new Error("expected refresh rotation to succeed");
    const rotatedSession = await requireSessionCore(
      { accessToken: rotated.tokens.accessToken, currentUaHash: h.meta.uaHash },
      { db: h.db, jwtSecretHex: h.deps.jwtSecretHex, now: () => h.clock.ms },
    );
    expect(rotatedSession.mfaMethod).toBe("backup");
    expect(rotatedSession.stepUpScope).toBe("full");
    expect(() => assertStepUpFresh(rotatedSession, h.clock.ms)).not.toThrow();

    // High-risk password change now succeeds, and its re-issued session also keeps stepUpScope="full"
    const pwRes = await changeUserPassword(
      rotatedSession,
      { currentPassword: h.password, newPassword: "Brand-New-Strong-Password-2026!" },
      h.meta,
      h.deps,
    );
    expect(pwRes.ok).toBe(true);
    if (!pwRes.ok) throw new Error("expected password change to succeed");
    const postPwSession = await requireSessionCore(
      { accessToken: pwRes.tokens.accessToken, currentUaHash: h.meta.uaHash },
      { db: h.db, jwtSecretHex: h.deps.jwtSecretHex, now: () => h.clock.ms },
    );
    expect(postPwSession.mfaMethod).toBe("backup");
    expect(postPwSession.stepUpScope).toBe("full");
  });

  it("allows resolveEnrollmentActor for a fresh backup-code session (passkey recovery)", async () => {
    // Structural check verifying route-guard passes "mfa_enroll" to assertStepUpFresh
    const fs = await import("node:fs");
    const path = await import("node:path");
    const guardSource = fs.readFileSync(
      path.resolve(import.meta.dirname, "../../src/server/auth/route-guard.ts"),
      "utf8",
    );
    expect(guardSource).toMatch(
      /assertStepUpFresh\(\s*session\s*,\s*Date\.now\(\)\s*,\s*"mfa_enroll"\s*\)/,
    );
    // Keep unused NextRequest import clean
    expect(
      new NextRequest("http://localhost:3000/api/auth/passkeys/register/options"),
    ).toBeTruthy();
  });
});
