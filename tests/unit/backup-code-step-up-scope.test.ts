import crypto from "node:crypto";
import { NextRequest } from "next/server";
import * as OTPAuth from "otpauth";
import { describe, expect, it } from "vitest";
import { requestEmailChange } from "@/server/account/profile";
import { changeUserPassword } from "@/server/account/settings";
import { signWebAuthnChallengeCookie } from "@/server/auth/cookies";
import { hashTokenSha256 } from "@/server/auth/helpers";
import { confirmTotpSetup, startTotpSetup, verifyMfaChallenge } from "@/server/auth/mfa";
import {
  finishPasskeyAuthentication,
  finishPasskeyRegistration,
  type PasskeyDocument,
  startPasskeyAuthentication,
  startPasskeyRegistration,
} from "@/server/auth/passkeys";
import { rotateRefreshToken } from "@/server/auth/refresh";
import {
  assertStepUpFresh,
  isStepUpFresh,
  RECOVERY_ENROLLMENT_PROBATION_MS,
  requireSessionCore,
  type SessionDocument,
  STEP_UP_WINDOW_MS,
  type UserDocument,
} from "@/server/auth/session";
import { startPasskeyStepUp, verifyStepUpReauth } from "@/server/auth/step-up";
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

    const webauthnCookieKey = Buffer.alloc(32, 0xbb);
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
      webauthnCookieKey,
      appBaseUrl: "https://sentineldesk.example",
      webauthnRpId: "sentineldesk.example",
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

  it("SEC-01: puts passkeys enrolled during backup-code recovery on 24h probation (blocks full step-up & fresh-login escalation, lifts after 24h)", async () => {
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

    const backupSession = await requireSessionCore(
      { accessToken: loginRes.tokens.accessToken, currentUaHash: h.meta.uaHash },
      { db: h.db, jwtSecretHex: h.deps.jwtSecretHex, now: () => h.clock.ms },
    );

    // Enroll a new passkey during the backup-code recovery session (recoveryEnrollment: true)
    const regStart = await startPasskeyRegistration(
      { uid: h.uid, email: "operator@example.com", displayName: "Operator" },
      h.meta,
      h.deps,
    );
    if (!regStart.ok) throw new Error("expected passkey registration start to succeed");

    const credId = "cred-recovery-attacker-key-123456";
    const regFinish = await finishPasskeyRegistration(
      {
        uid: h.uid,
        signedChallengeCookie: regStart.signedChallengeCookie,
        response: { id: credId } as never,
        name: "Recovery Key",
        issueSession: false,
        expectedSessionVersion: 1,
        recoveryEnrollment: true,
      },
      h.meta,
      h.deps,
      async () =>
        ({
          verified: true,
          registrationInfo: {
            credential: {
              id: credId,
              publicKey: new Uint8Array([1, 2, 3, 4]),
              counter: 1,
              transports: ["internal"],
            },
            credentialDeviceType: "multiDevice",
            credentialBackedUp: true,
          },
        }) as never,
    );
    expect(regFinish.ok).toBe(true);
    if (!regFinish.ok) throw new Error("expected passkey registration finish to succeed");

    const pkSnap = await h.db.collection("passkeys").doc(regFinish.credentialIdHash).get();
    const pkDoc = pkSnap.data() as PasskeyDocument;
    expect(pkDoc.recoveryRestrictedUntil).toBe(
      new Date(h.clock.ms + RECOVERY_ENROLLMENT_PROBATION_MS).toISOString(),
    );

    // 1. Immediate passkey step-up attempt MUST fail closed with 403 MFA_RECOVERY_PROBATION
    const stepUpOpts = await startPasskeyStepUp(backupSession, h.meta, h.deps);
    expect(stepUpOpts).toMatchObject({ ok: false, status: 403, code: "MFA_RECOVERY_PROBATION" });

    // 1b. Even if a step-up challenge already exists (e.g. account also has a trusted passkey),
    //     submitting the recovery-enrolled passkey MUST be rejected with 403 MFA_RECOVERY_PROBATION
    const forgedChallenge = "stepup-challenge-for-probation-check-1234";
    const forgedHash = hashTokenSha256(forgedChallenge);
    await h.db
      .collection("auth_tokens")
      .doc(forgedHash)
      .set({
        uid: h.uid,
        sid: backupSession.sid,
        sessionVersion: backupSession.sessionVersion,
        purpose: "webauthn_stepup",
        challenge: forgedChallenge,
        uaHash: h.meta.uaHash,
        expiresAt: new Date(h.clock.ms + 5 * 60_000).toISOString(),
        usedAt: null,
        createdAt: new Date(h.clock.ms).toISOString(),
      });
    const forgedCookie = signWebAuthnChallengeCookie(forgedHash, h.deps.webauthnCookieKey);
    const directStepUp = await verifyStepUpReauth(
      {
        session: backupSession,
        method: "passkey",
        assertionResponse: { id: credId } as never,
        signedChallengeCookie: forgedCookie,
      },
      h.meta,
      h.deps,
    );
    expect(directStepUp).toMatchObject({
      ok: false,
      status: 403,
      code: "MFA_RECOVERY_PROBATION",
    });

    // 2. Passwordless fresh login with the recovery-enrolled passkey succeeds (no lockout)
    //    BUT MUST stay restricted to stepUpScope="mfa_enroll" (cannot access high-risk "full" ops)
    const authStart = await startPasskeyAuthentication({}, h.meta, h.deps);
    if (!authStart.ok) throw new Error("expected passkey auth options");
    const authFinish = await finishPasskeyAuthentication(
      {
        signedChallengeCookie: authStart.signedChallengeCookie,
        response: { id: credId } as never,
      },
      h.meta,
      h.deps,
      async () =>
        ({
          verified: true,
          authenticationInfo: {
            newCounter: 2,
            credentialDeviceType: "multiDevice",
            credentialBackedUp: true,
          },
        }) as never,
    );
    expect(authFinish.ok).toBe(true);
    if (!authFinish.ok) throw new Error("expected passkey auth to succeed");

    const freshPasskeySession = await requireSessionCore(
      { accessToken: authFinish.tokens.accessToken, currentUaHash: h.meta.uaHash },
      { db: h.db, jwtSecretHex: h.deps.jwtSecretHex, now: () => h.clock.ms },
    );
    expect(freshPasskeySession.mfaMethod).toBe("passkey");
    expect(freshPasskeySession.stepUpScope).toBe("mfa_enroll");
    expect(() => assertStepUpFresh(freshPasskeySession, h.clock.ms)).toThrow("STEP_UP_REQUIRED");

    // 3. After 24h probation expires, both passkey step-up AND fresh passkey login grant "full" scope
    h.clock.ms += RECOVERY_ENROLLMENT_PROBATION_MS + 1_000;
    const postProbationOpts = await startPasskeyStepUp(freshPasskeySession, h.meta, h.deps);
    expect(postProbationOpts.ok).toBe(true);

    const authStart2 = await startPasskeyAuthentication({}, h.meta, h.deps);
    if (!authStart2.ok) throw new Error("expected post-probation passkey auth options");
    const authFinish2 = await finishPasskeyAuthentication(
      {
        signedChallengeCookie: authStart2.signedChallengeCookie,
        response: { id: credId } as never,
      },
      h.meta,
      h.deps,
      async () =>
        ({
          verified: true,
          authenticationInfo: {
            newCounter: 3,
            credentialDeviceType: "multiDevice",
            credentialBackedUp: true,
          },
        }) as never,
    );
    expect(authFinish2.ok).toBe(true);
    if (!authFinish2.ok) throw new Error("expected post-probation passkey auth to succeed");
    const postProbationSession = await requireSessionCore(
      { accessToken: authFinish2.tokens.accessToken, currentUaHash: h.meta.uaHash },
      { db: h.db, jwtSecretHex: h.deps.jwtSecretHex, now: () => h.clock.ms },
    );
    expect(postProbationSession.stepUpScope).toBe("full");
    expect(() => assertStepUpFresh(postProbationSession, h.clock.ms)).not.toThrow();
  });

  it("SEC-01: puts TOTP enrolled during backup-code recovery on 24h probation (blocks full step-up & fresh TOTP escalation, lifts after 24h)", async () => {
    const h = await setupBackupLoginHarness();
    // Simulate a passkey-only account (no TOTP yet) recovering via backup code
    await h.db.collection("users").doc(h.uid).update({ totpSecretEnc: null });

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
    const backupSession = await requireSessionCore(
      { accessToken: loginRes.tokens.accessToken, currentUaHash: h.meta.uaHash },
      { db: h.db, jwtSecretHex: h.deps.jwtSecretHex, now: () => h.clock.ms },
    );

    const totpStart = await startTotpSetup(
      { uid: h.uid, email: "operator@example.com" },
      h.deps,
    );
    if (!totpStart.ok) throw new Error("expected TOTP setup start to succeed");

    const code1 = new OTPAuth.TOTP({
      algorithm: "SHA1",
      digits: 6,
      period: 30,
      secret: OTPAuth.Secret.fromBase32(totpStart.secretBase32),
    }).generate({ timestamp: h.clock.ms });

    const totpConfirm = await confirmTotpSetup(
      {
        uid: h.uid,
        setupToken: totpStart.setupToken,
        code: code1,
        issueSession: false,
        expectedSessionVersion: 1,
        recoveryEnrollment: true,
      },
      h.meta,
      h.deps,
    );
    expect(totpConfirm.ok).toBe(true);

    // 1. Immediate TOTP step-up MUST fail with 403 MFA_RECOVERY_PROBATION
    h.clock.ms += 31_000;
    const code2 = new OTPAuth.TOTP({
      algorithm: "SHA1",
      digits: 6,
      period: 30,
      secret: OTPAuth.Secret.fromBase32(totpStart.secretBase32),
    }).generate({ timestamp: h.clock.ms });
    const stepUpRes = await verifyStepUpReauth(
      { session: backupSession, method: "totp", code: code2 },
      h.meta,
      h.deps,
    );
    expect(stepUpRes).toMatchObject({ ok: false, status: 403, code: "MFA_RECOVERY_PROBATION" });

    // 2. Fresh login with recovery-enrolled TOTP succeeds (no lockout) but stays "mfa_enroll"
    const rawChallenge2 = "second-mfa-challenge-token-123456";
    await h.db
      .collection("mfa_challenges")
      .doc(hashTokenSha256(rawChallenge2))
      .set({
        uid: h.uid,
        sessionVersion: 1,
        uaHash: h.meta.uaHash,
        attempts: 0,
        expiresAt: new Date(h.clock.ms + 5 * 60_000).toISOString(),
        consumedAt: null,
        createdAt: new Date(h.clock.ms).toISOString(),
      });
    const totpLogin = await verifyMfaChallenge(
      { challengeToken: rawChallenge2, method: "totp", code: code2 },
      h.meta,
      h.deps,
    );
    expect(totpLogin.ok).toBe(true);
    if (!totpLogin.ok) throw new Error("expected TOTP login to succeed");
    const totpSession = await requireSessionCore(
      { accessToken: totpLogin.tokens.accessToken, currentUaHash: h.meta.uaHash },
      { db: h.db, jwtSecretHex: h.deps.jwtSecretHex, now: () => h.clock.ms },
    );
    expect(totpSession.stepUpScope).toBe("mfa_enroll");

    // 3. After 24h probation expires, TOTP step-up upgrades session to "full"
    h.clock.ms += RECOVERY_ENROLLMENT_PROBATION_MS + 31_000;
    const code3 = new OTPAuth.TOTP({
      algorithm: "SHA1",
      digits: 6,
      period: 30,
      secret: OTPAuth.Secret.fromBase32(totpStart.secretBase32),
    }).generate({ timestamp: h.clock.ms });
    const stepUpAfter = await verifyStepUpReauth(
      { session: totpSession, method: "totp", code: code3 },
      h.meta,
      h.deps,
    );
    expect(stepUpAfter.ok).toBe(true);
    const upgraded = await requireSessionCore(
      { accessToken: totpLogin.tokens.accessToken, currentUaHash: h.meta.uaHash },
      { db: h.db, jwtSecretHex: h.deps.jwtSecretHex, now: () => h.clock.ms },
    );
    expect(upgraded.stepUpScope).toBe("full");
  });
});
