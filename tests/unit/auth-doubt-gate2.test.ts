import crypto from "node:crypto";
import { NextResponse } from "next/server";
import * as OTPAuth from "otpauth";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { assertFailClosedProductionConfig } from "@/env";
import {
  appendAuditLog,
  createSignedAuditCheckpoint,
  verifyAllAuditShards,
} from "@/server/audit/log";
import { applyMfaSetupCookie, COOKIE_NAMES } from "@/server/auth/cookies";
import {
  computeUaHash,
  extractRequestMeta,
  hashTokenSha256,
  type RequestMeta,
  readBoundedJsonBody,
} from "@/server/auth/helpers";
import { loginWithPassword } from "@/server/auth/login";
import { confirmTotpSetup, startTotpSetup, verifyMfaChallenge } from "@/server/auth/mfa";
import {
  finishPasskeyAuthentication,
  finishPasskeyRegistration,
  startPasskeyAuthentication,
  startPasskeyRegistration,
} from "@/server/auth/passkeys";
import { confirmPasswordReset, requestPasswordReset } from "@/server/auth/password-reset";
import { rotateRefreshToken } from "@/server/auth/refresh";
import {
  createSessionRecord,
  requireMfaSetupSessionCore,
  requireSessionCore,
  revokeAllUserSessions,
  revokeTokenFamily,
} from "@/server/auth/session";
import { signupUser, verifyEmailToken } from "@/server/auth/signup";
import type { AuthServiceDeps } from "@/server/auth/types";
import {
  dispatchOutboxEntry,
  enqueueEmailInTransaction,
  sweepPendingOutbox,
} from "@/server/mail/outbox";
import { computeAuditKeyVersion } from "@/server/security/audit-signer";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter, ROUTE_RATE_LIMITS } from "@/server/security/rate-limit";
import { createTokenCapture } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

function createHarness(nowStart = Date.UTC(2026, 11, 7, 12, 0, 0)) {
  const fake = new FakeFirestore();
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const signingPrivateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const keyVersion = computeAuditKeyVersion(publicKeyPem);
  const keyRing = new Map([[keyVersion, publicKey]]);

  let clock = nowStart;
  const uaKey = Buffer.alloc(32, 0x11);
  const refreshMacKey = Buffer.alloc(32, 0x22);
  const totpReplayKey = Buffer.alloc(32, 0x33);
  const backupCodeKey = Buffer.alloc(32, 0x44);
  const webauthnCookieKey = Buffer.alloc(32, 0x55);

  const kms = new LocalKmsProvider({
    masterKeyHex: "a".repeat(64),
    hkdfSaltHex: "b".repeat(64),
    env: { NODE_ENV: "test" },
  });
  const rateLimiter = new LocalSlidingWindowRateLimiter({ now: () => clock });

  const db = fake.asFirestore();
  const tokens = createTokenCapture();
  const deps: AuthServiceDeps = {
    db,
    kms,
    rateLimiter,
    signingPrivateKeyPem,
    jwtSecretHex: "c".repeat(64),
    csrfSecretHex: "d".repeat(64),
    emailHmacSecretHex: "e".repeat(64),
    ipHmacSecretHex: "f".repeat(64),
    uaKey,
    refreshMacKey,
    totpReplayKey,
    backupCodeKey,
    webauthnCookieKey,
    appBaseUrl: "http://localhost:3000",
    webauthnRpId: "localhost",
    webauthnRpName: "SentinelDesk",
    allowLocalTurnstileBypass: true,
    constantTimeFloorMs: 0,
    now: () => clock,
    onTokenIssued: tokens.onTokenIssued,
  };

  const makeMeta = (ua = "Mozilla/5.0 Chrome/130.0", ip = "198.51.100.10"): RequestMeta => ({
    clientIp: ip,
    ip64: ip,
    ipHash: hashTokenSha256(`ip:${ip}`),
    uaHash: computeUaHash(ua, uaKey),
    userAgentSummary: "Chrome / Linux",
    requestId: `req_${crypto.randomUUID()}`,
  });

  return {
    fake,
    db,
    deps,
    tokens,
    kms,
    keyRing,
    signingPrivateKeyPem,
    makeMeta,
    now: () => clock,
    advanceMs: (ms: number) => {
      clock += ms;
    },
  };
}

function generateValidTotp(secretBase32: string, nowMs: number): string {
  const totp = new OTPAuth.TOTP({
    issuer: "SentinelDesk",
    algorithm: "SHA1",
    digits: 6,
    period: 30,
    secret: OTPAuth.Secret.fromBase32(secretBase32),
  });
  return totp.generate({ timestamp: nowMs });
}

describe("Doubt Gate 2 — Verified Critical, High & Medium Security Regression Suite", () => {
  it("P2-01: rejects sd_mfa_setup replay once user.mfaEnabled becomes true", async () => {
    const h = createHarness();
    const meta = h.makeMeta();

    const signup = await signupUser(
      {
        email: "mfa-replay@example.com",
        password: "Unique-Security-Passphrase-2026!",
        displayName: "Replay Guard",
        locale: "en",
      },
      meta,
      h.deps,
    );
    expect(signup.ok).toBe(true);
    const verTok = h.tokens.consumeVerifyToken();
    if (!signup.ok || !verTok) throw new Error("signup failed");

    const ver = await verifyEmailToken(
      { token: verTok, password: "Unique-Security-Passphrase-2026!" },
      meta,
      h.deps,
    );
    expect(ver.ok).toBe(true);
    if (!ver.ok) throw new Error("verify failed");

    const login = await loginWithPassword(
      { email: "mfa-replay@example.com", password: "Unique-Security-Passphrase-2026!" },
      meta,
      h.deps,
    );
    expect(login.ok && login.nextStep === "mfa_setup").toBe(true);
    if (!login.ok || login.nextStep !== "mfa_setup") throw new Error("login failed");

    const setup = await startTotpSetup({ uid: ver.uid, email: "mfa-replay@example.com" }, h.deps);
    expect(setup.ok).toBe(true);
    if (!setup.ok) throw new Error("startTotpSetup failed");

    const code = generateValidTotp(setup.secretBase32, h.now());
    const confirmed = await confirmTotpSetup(
      { uid: ver.uid, setupToken: setup.setupToken, code, issueSession: true },
      meta,
      h.deps,
    );
    expect(confirmed.ok).toBe(true);

    // Capturing & replaying pre-MFA sd_mfa_setup JWT MUST fail closed now that mfaEnabled === true
    await expect(
      requireMfaSetupSessionCore(
        { mfaSetupToken: login.mfaSetupToken, currentUaHash: meta.uaHash },
        { db: h.deps.db, jwtSecretHex: h.deps.jwtSecretHex },
      ),
    ).rejects.toMatchObject({ status: 401, code: "UNAUTHORIZED" });

    // Even direct confirmTotpSetup with issueSession: true MUST reject once mfaEnabled === true
    const setup2 = await startTotpSetup({ uid: ver.uid, email: "mfa-replay@example.com" }, h.deps);
    if (!setup2.ok) throw new Error("setup2 failed");
    h.advanceMs(35_000);
    const code2 = generateValidTotp(setup2.secretBase32, h.now());
    const replayConfirm = await confirmTotpSetup(
      { uid: ver.uid, setupToken: setup2.setupToken, code: code2, issueSession: true },
      meta,
      h.deps,
    );
    expect(replayConfirm.ok).toBe(false);

    // P2-03: active-session confirmTotpSetup MUST NOT silently overwrite existing totpSecretEnc
    const overwriteAttempt = await confirmTotpSetup(
      { uid: ver.uid, setupToken: setup2.setupToken, code: code2, issueSession: false },
      meta,
      h.deps,
    );
    expect(overwriteAttempt).toEqual({
      ok: false,
      status: 409,
      code: "TOTP_ALREADY_ENABLED",
    });
  });

  it("P2-02: applyMfaSetupCookie clears prior sd_access, sd_refresh, and sd_webauthn_ch cookies", () => {
    const res = NextResponse.json({ ok: true });
    applyMfaSetupCookie(res, "setup.jwt.token", "csrf-token", {
      NODE_ENV: "development",
      ALLOW_INSECURE_LOCAL_COOKIES: "true",
    });

    expect(res.cookies.get(COOKIE_NAMES.mfaSetup)?.value).toBe("setup.jwt.token");
    expect(res.cookies.get(COOKIE_NAMES.access)?.maxAge).toBe(0);
    expect(res.cookies.get(COOKIE_NAMES.refresh)?.maxAge).toBe(0);
    expect(res.cookies.get(COOKIE_NAMES.webauthnChallenge)?.maxAge).toBe(0);
  });

  it("P2-04: finishPasskeyAuthentication verifies signature first (counter:0), then detects counter regression atomically in tx and logs ECDSA anomaly", async () => {
    const h = createHarness();
    const meta = h.makeMeta();

    const signup = await signupUser(
      {
        email: "pk-counter@example.com",
        password: "Unique-Security-Passphrase-2026!",
        displayName: "PK Counter",
        locale: "en",
      },
      meta,
      h.deps,
    );
    const pkVerTok = h.tokens.consumeVerifyToken();
    if (!signup.ok || !pkVerTok) throw new Error("signup failed");
    const ver = await verifyEmailToken(
      { token: pkVerTok, password: "Unique-Security-Passphrase-2026!" },
      meta,
      h.deps,
    );
    if (!ver.ok) throw new Error("verify failed");

    const regStart = await startPasskeyRegistration(
      { uid: ver.uid, email: "pk-counter@example.com", displayName: "PK Counter" },
      meta,
      h.deps,
    );
    if (!regStart.ok) throw new Error("regStart failed");

    const regFinish = await finishPasskeyRegistration(
      {
        uid: ver.uid,
        signedChallengeCookie: regStart.signedChallengeCookie,
        response: { id: "cred_hw_1" } as never,
        name: "YubiKey 5",
        issueSession: true,
      },
      meta,
      h.deps,
      async () => ({
        verified: true,
        registrationInfo: {
          fmt: "none",
          aaguid: "00000000-0000-0000-0000-000000000000",
          credential: {
            id: "cred_hw_1",
            publicKey: new Uint8Array([1, 2, 3, 4]),
            counter: 10,
            transports: ["usb"],
          },
          credentialType: "public-key",
          attestationObject: new Uint8Array(),
          userVerified: true,
          credentialDeviceType: "singleDevice",
          credentialBackedUp: false,
          origin: "http://localhost:3000",
          rpID: "localhost",
        },
      }),
    );
    expect(regFinish.ok).toBe(true);

    const authStart = await startPasskeyAuthentication({}, meta, h.deps);
    expect(authStart.ok).toBe(true);
    if (!authStart.ok) throw new Error("authStart failed");

    let receivedCredentialCounter = -1;
    const authRes = await finishPasskeyAuthentication(
      {
        signedChallengeCookie: authStart.signedChallengeCookie,
        response: { id: "cred_hw_1" } as never,
      },
      meta,
      h.deps,
      async (opts) => {
        receivedCredentialCounter = opts.credential.counter;
        return {
          verified: true,
          authenticationInfo: {
            credentialID: "cred_hw_1",
            newCounter: 9, // Regression vs stored 10!
            userVerified: true,
            credentialDeviceType: "singleDevice",
            credentialBackedUp: false,
            origin: "http://localhost:3000",
            rpID: "localhost",
          },
        };
      },
    );

    // Must pass counter: 0 to verifyImpl so signature verification ALWAYS runs before counter check
    expect(receivedCredentialCounter).toBe(0);
    expect(authRes).toEqual({
      ok: false,
      status: 401,
      code: "PASSKEY_COUNTER_ANOMALY",
    });

    // Stored counter must remain 10 (never regressed to 9) and ECDSA critical audit entry must exist
    const pkDoc = h.fake.store.get("passkeys")?.get(hashTokenSha256("cred_hw_1"));
    expect(pkDoc?.counter).toBe(10);
    const auditLogs = Array.from(h.fake.store.get("audit_logs")?.values() ?? []);
    const anomalyLog = auditLogs.find((e) => e.eventType === "auth.mfa.passkey_counter_anomaly");
    expect(anomalyLog).toBeDefined();
    expect(typeof anomalyLog?.signature).toBe("string");
  });

  it("P2-05: chunks >500 session revocations without Firestore batch crash and revokes session_families atomically", async () => {
    const h = createHarness();
    const meta = h.makeMeta();
    const uid = "usr_batch_520";
    const familyId = "fam_batch_520";

    await h.db
      .collection("users")
      .doc(uid)
      .set({
        uid,
        email: "batch@example.com",
        passwordHash: "h",
        passwordHistory: ["h"],
        defaultWorkspaceId: "ws_1",
        displayName: "Batch User",
        locale: "en",
        role: "user",
        status: "active",
        sessionVersion: 1,
        emailVerified: true,
        mfaEnabled: true,
        createdAt: new Date(h.now()).toISOString(),
        updatedAt: new Date(h.now()).toISOString(),
      });

    // Seed 520 active session docs in one family (exceeds Firestore's 500-op batch cap)
    for (let i = 0; i < 520; i++) {
      await h.db
        .collection("sessions")
        .doc(`sid_old_${i}`)
        .set({
          sessionId: `sid_old_${i}`,
          uid,
          familyId,
          sessionVersion: 1,
          refreshTokenHash: "a".repeat(64),
          refreshTokenMac: "b".repeat(64),
          uaHash: meta.uaHash,
          ipHash: meta.ipHash,
          mfaVerified: true,
          mfaMethod: "totp",
          stepUpAt: new Date(h.now()).toISOString(),
          userAgentSummary: meta.userAgentSummary,
          createdAt: new Date(h.now()).toISOString(),
          lastSeenAt: new Date(h.now()).toISOString(),
          expiresAt: new Date(h.now() + 86_400_000).toISOString(),
          revokedAt: null,
          rotatedAt: null,
          replacedBySessionId: null,
          graceHitCount: 0,
        });
    }

    // Must chunk cleanly without throwing 500-write INVALID_ARGUMENT
    const revokedFamilyCount = await revokeTokenFamily(familyId, { db: h.deps.db, now: h.now });
    expect(revokedFamilyCount).toBe(520);

    // Atomic session_families tombstone must block even an unrevoked sibling session in the same family
    const issued = await createSessionRecord(
      {
        uid,
        role: "user",
        sessionVersion: 1,
        uaHash: meta.uaHash,
        ipHash: meta.ipHash,
        userAgentSummary: meta.userAgentSummary,
        mfaMethod: "totp",
        familyId,
      },
      {
        db: h.deps.db,
        jwtSecretHex: h.deps.jwtSecretHex,
        csrfSecretHex: h.deps.csrfSecretHex,
        refreshMacKey: h.deps.refreshMacKey,
        now: h.now,
      },
    );
    // Simulate a family revoked atomically (e.g. concurrent replay race)
    await h.db
      .collection("session_families")
      .doc(familyId)
      .set({
        familyId,
        uid,
        revokedAt: new Date(h.now()).toISOString(),
        currentSid: issued.sid,
        updatedAt: new Date(h.now()).toISOString(),
      });
    await expect(
      requireSessionCore(
        { accessToken: issued.accessToken, currentUaHash: meta.uaHash },
        { db: h.deps.db, jwtSecretHex: h.deps.jwtSecretHex, now: h.now },
      ),
    ).rejects.toMatchObject({ status: 401, code: "UNAUTHORIZED" });

    const refreshOnRevokedFam = await rotateRefreshToken(issued.refreshCookieValue, meta, h.deps);
    expect(refreshOnRevokedFam).toEqual({ ok: false, status: 401, code: "UNAUTHORIZED" });

    // Also verify revokeAllUserSessions chunks >500 sessions cleanly
    for (let i = 0; i < 510; i++) {
      await h.db
        .collection("sessions")
        .doc(`sid_u_${i}`)
        .set({
          sessionId: `sid_u_${i}`,
          uid,
          familyId: `fam_u_${i}`,
          sessionVersion: 1,
          refreshTokenHash: "a".repeat(64),
          refreshTokenMac: "b".repeat(64),
          uaHash: meta.uaHash,
          ipHash: meta.ipHash,
          mfaVerified: true,
          mfaMethod: "totp",
          stepUpAt: new Date(h.now()).toISOString(),
          userAgentSummary: meta.userAgentSummary,
          createdAt: new Date(h.now()).toISOString(),
          lastSeenAt: new Date(h.now()).toISOString(),
          expiresAt: new Date(h.now() + 86_400_000).toISOString(),
          revokedAt: null,
          rotatedAt: null,
          replacedBySessionId: null,
          graceHitCount: 0,
        });
    }
    const nextVer = await revokeAllUserSessions(uid, { db: h.deps.db, now: h.now });
    expect(nextVer).toBe(2);
  });

  it("P2-06 & P2-19: enforces expanded rate limits, loginEmailIp=5, totp_setup & reset_password attempt caps, and passkey limit 10", async () => {
    expect(ROUTE_RATE_LIMITS.loginEmailIp.limit).toBe(5);
    expect(ROUTE_RATE_LIMITS.loginEmail.limit).toBeGreaterThan(0);
    expect(ROUTE_RATE_LIMITS.forgotPasswordEmail.limit).toBeGreaterThan(0);
    expect(ROUTE_RATE_LIMITS.verifyEmailIp.limit).toBeGreaterThan(0);
    expect(ROUTE_RATE_LIMITS.resetPasswordIp.limit).toBeGreaterThan(0);
    expect(ROUTE_RATE_LIMITS.passkeyOptionsIp.limit).toBeGreaterThan(0);
    expect(ROUTE_RATE_LIMITS.mfaSetupUser.limit).toBeGreaterThan(0);
    expect(ROUTE_RATE_LIMITS.csrfIp.limit).toBeGreaterThan(0);

    const h = createHarness();
    const meta = h.makeMeta();

    // Signup + verify
    const signup = await signupUser(
      {
        email: "caps@example.com",
        password: "Unique-Security-Passphrase-2026!",
        displayName: "Caps Tester",
        locale: "en",
      },
      meta,
      h.deps,
    );
    const capVerTok = h.tokens.consumeVerifyToken();
    if (!signup.ok || !capVerTok) throw new Error("signup failed");
    const ver = await verifyEmailToken(
      { token: capVerTok, password: "Unique-Security-Passphrase-2026!" },
      meta,
      h.deps,
    );
    if (!ver.ok) throw new Error("verify failed");

    // totp_setup attempt cap (5 bad codes invalidates token on 6th even with valid code)
    const setup = await startTotpSetup({ uid: ver.uid, email: "caps@example.com" }, h.deps);
    if (!setup.ok) throw new Error("setup failed");
    for (let i = 0; i < 5; i++) {
      const bad = await confirmTotpSetup(
        { uid: ver.uid, setupToken: setup.setupToken, code: "000000", issueSession: true },
        meta,
        h.deps,
      );
      expect(bad.ok).toBe(false);
    }
    const validCode = generateValidTotp(setup.secretBase32, h.now());
    const afterCap = await confirmTotpSetup(
      { uid: ver.uid, setupToken: setup.setupToken, code: validCode, issueSession: true },
      meta,
      h.deps,
    );
    expect(afterCap).toEqual({ ok: false, status: 400, code: "INVALID_SETUP_TOKEN" });

    // reset_password attempt cap (5 failed policy/reused attempts invalidates reset token)
    const reqReset = await requestPasswordReset(
      { email: "caps@example.com", locale: "en" },
      meta,
      h.deps,
    );
    const capResetTok = h.tokens.consumeResetToken();
    if (!reqReset.ok || !capResetTok) throw new Error("reset req failed");
    for (let i = 0; i < 5; i++) {
      const reused = await confirmPasswordReset(
        { token: capResetTok, newPassword: "Unique-Security-Passphrase-2026!" },
        meta,
        h.deps,
      );
      expect(reused.ok).toBe(false);
    }
    const sixthTry = await confirmPasswordReset(
      { token: capResetTok, newPassword: "Brand-New-Strong-Passphrase-99!" },
      meta,
      h.deps,
    );
    expect(sixthTry).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    // Passkeys cap (10 passkeys/user -> 11th rejected)
    for (let i = 0; i < 10; i++) {
      await h.db
        .collection("passkeys")
        .doc(`pk_cap_${i}`)
        .set({
          credentialIdHash: `pk_cap_${i}`,
          uid: ver.uid,
          credentialId: `cid_${i}`,
          publicKey: "AQID",
          counter: 0,
          transports: ["internal"],
          deviceType: "multiDevice",
          backedUp: true,
          name: `Key ${i}`,
          createdAt: new Date(h.now()).toISOString(),
          lastUsedAt: new Date(h.now()).toISOString(),
        });
    }
    const eleventh = await startPasskeyRegistration(
      { uid: ver.uid, email: "caps@example.com", displayName: "Caps Tester" },
      meta,
      h.deps,
    );
    expect(eleventh).toEqual({ ok: false, status: 409, code: "PASSKEY_LIMIT_REACHED" });
  });

  it("P2-07: passes expectedAction & expectedHostname to Turnstile verification", async () => {
    const h = createHarness();
    const meta = h.makeMeta();
    const fetchMock = vi.fn(
      async () =>
        new Response(
          JSON.stringify({ success: true, action: "wrong_action", hostname: "localhost" }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
    );
    vi.stubGlobal("fetch", fetchMock);
    try {
      const res = await loginWithPassword(
        {
          email: "turnstile@example.com",
          password: "Unique-Security-Passphrase-2026!",
          turnstileToken: "fake-token",
        },
        meta,
        {
          ...h.deps,
          turnstileSecretKey: "secret-key",
          allowLocalTurnstileBypass: false,
        },
      );
      expect(res).toEqual({ ok: false, status: 400, code: "TURNSTILE_FAILED" });
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("P2-09: forbids TRUST_PROXY_MODE=none in non-Vercel production and forwards socketIp in extractRequestMeta", () => {
    expect(() =>
      assertFailClosedProductionConfig({
        NODE_ENV: "production",
        LOCAL_PENTEST_MODE: "false",
        APP_BASE_URL: "https://sentineldesk.example.com",
        WEBAUTHN_RP_ID: "sentineldesk.example.com",
        KMS_PROVIDER: "gcp-kms",
        GCP_KMS_KEY_RESOURCE: "projects/p/locations/l/keyRings/r/cryptoKeys/k",
        RATE_LIMIT_BACKEND: "upstash",
        UPSTASH_REDIS_REST_URL: "https://example.upstash.io",
        UPSTASH_REDIS_REST_TOKEN: "tok",
        MAILER_PROVIDER: "resend",
        RESEND_API_KEY: "re_123",
        EMAIL_FROM: "security@sentineldesk.example.com",
        TRUST_PROXY_MODE: "none",
        TURNSTILE_SECRET_KEY: "0x4AAA",
        NEXT_PUBLIC_TURNSTILE_SITE_KEY: "0x4AAA_site",
        CRON_SECRET: "7".repeat(64),
        ALLOW_INSECURE_LOCAL_COOKIES: "false",
      }),
    ).toThrow(/TRUST_PROXY_MODE/);

    const meta = extractRequestMeta(new Headers({ "x-forwarded-for": "203.0.113.42, 10.0.0.1" }), {
      trustProxyMode: "whitelist",
      trustedProxies: ["10.0.0.1"],
      socketIp: "10.0.0.1",
      ipHmacSecretHex: "a".repeat(64),
      uaKey: Buffer.alloc(32, 1),
    });
    expect(meta.clientIp).toBe("203.0.113.42");
  });

  it("P2-10, P2-11 & P2-12: invalidates pending mfa_challenges across password reset, bumps sessionVersion atomically in reset tx, and spreads unauth failures across shards (actorUid: null)", async () => {
    const h = createHarness();
    const meta = h.makeMeta();

    const signup = await signupUser(
      {
        email: "mfa-reset@example.com",
        password: "Unique-Security-Passphrase-2026!",
        displayName: "MFA Reset",
        locale: "en",
      },
      meta,
      h.deps,
    );
    const mfaVerTok = h.tokens.consumeVerifyToken();
    if (!signup.ok || !mfaVerTok) throw new Error("signup failed");
    const ver = await verifyEmailToken(
      { token: mfaVerTok, password: "Unique-Security-Passphrase-2026!" },
      meta,
      h.deps,
    );
    if (!ver.ok) throw new Error("verify failed");

    // Failed login audit log must have actorUid: null (ADR-03 hot-shard mitigation)
    await loginWithPassword(
      { email: "mfa-reset@example.com", password: "Wrong-Password-Attempt-2026!" },
      meta,
      h.deps,
    );
    const failedLogs = Array.from(h.fake.store.get("audit_logs")?.values() ?? []).filter(
      (e) => e.eventType === "auth.login.failed",
    );
    expect(failedLogs.length).toBeGreaterThan(0);
    expect(failedLogs[0]?.actorUid).toBeNull();
    expect(failedLogs[0]?.targetId).toBe(ver.uid);

    // Enable TOTP
    const setup = await startTotpSetup({ uid: ver.uid, email: "mfa-reset@example.com" }, h.deps);
    if (!setup.ok) throw new Error("setup failed");
    const c1 = generateValidTotp(setup.secretBase32, h.now());
    await confirmTotpSetup(
      { uid: ver.uid, setupToken: setup.setupToken, code: c1, issueSession: true },
      meta,
      h.deps,
    );

    // Step-1 login -> pending mfa_challenge
    const step1 = await loginWithPassword(
      { email: "mfa-reset@example.com", password: "Unique-Security-Passphrase-2026!" },
      meta,
      h.deps,
    );
    if (!step1.ok || step1.nextStep !== "mfa_verify") throw new Error("step1 failed");

    // Victim resets password -> bumps sessionVersion atomically
    const rReq = await requestPasswordReset(
      { email: "mfa-reset@example.com", locale: "en" },
      meta,
      h.deps,
    );
    const resetTok = h.tokens.consumeResetToken();
    if (!rReq.ok || !resetTok) throw new Error("rReq failed");
    const rDone = await confirmPasswordReset(
      { token: resetTok, newPassword: "Completely-Fresh-Passphrase-2026!" },
      meta,
      h.deps,
    );
    expect(rDone.ok).toBe(true);

    // Pre-reset MFA challenge MUST be rejected after password reset
    h.advanceMs(35_000);
    const c2 = generateValidTotp(setup.secretBase32, h.now());
    const afterResetMfa = await verifyMfaChallenge(
      { challengeToken: step1.challengeToken, method: "totp", code: c2 },
      meta,
      h.deps,
    );
    expect(afterResetMfa).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });
  });

  it("P2-13: outbox transitions exhausted entries to dead_letter, scrubs payloadEnc on sent, and prevents sweeper starvation", async () => {
    const h = createHarness();

    const failId = await h.db.runTransaction((tx) =>
      enqueueEmailInTransaction(tx, h.db, h.kms, {
        toEmail: "dead@example.com",
        template: "verify_email",
        locale: "en",
        payload: { verifyUrl: "http://localhost:3000/en/auth/verify-email?token=abc" },
      }),
    );

    const failingTransport = {
      send: async () => {
        throw new Error("provider down");
      },
    };
    // A verify link is worth retrying for its full 24 h, then the row is closed
    const startedAt = Date.now();
    for (const elapsedMs of [0, 60_000, 25 * 60 * 60_000]) {
      await dispatchOutboxEntry(failId, {
        db: h.deps.db,
        kms: h.kms,
        transport: failingTransport,
        fromEmail: "security@sentineldesk.local",
        now: () => startedAt + elapsedMs,
      });
    }

    const deadDoc = h.fake.store.get("email_outbox")?.get(failId);
    expect(deadDoc?.status).toBe("dead_letter");

    // Enqueue a valid email and confirm sweeper dispatches it even with batchSize=1 and scrubs payloadEnc
    const okId = await h.db.runTransaction((tx) =>
      enqueueEmailInTransaction(tx, h.db, h.kms, {
        toEmail: "ok@example.com",
        template: "verify_email",
        locale: "en",
        payload: { verifyUrl: "http://localhost:3000/en/auth/verify-email?token=xyz" },
      }),
    );

    const sent: string[] = [];
    const sweepRes = await sweepPendingOutbox({
      db: h.deps.db,
      kms: h.kms,
      transport: {
        send: async (m) => {
          sent.push(m.outboxId);
        },
      },
      fromEmail: "security@sentineldesk.local",
      batchSize: 1,
    });
    expect(sweepRes).toEqual({ dispatched: 1, failed: 0 });
    expect(sent).toEqual([okId]);
    const sentDoc = h.fake.store.get("email_outbox")?.get(okId);
    expect(sentDoc?.status).toBe("sent");
    expect(sentDoc?.payloadEnc).toBeNull();
  });

  it("P2-14: readBoundedJsonBody aborts oversized chunked stream without reading remaining chunks", async () => {
    let chunksPulled = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        chunksPulled += 1;
        if (chunksPulled <= 100) {
          controller.enqueue(new Uint8Array(256).fill(65));
        } else {
          controller.close();
        }
      },
    });
    const req = new Request("http://localhost:3000/api/auth/login", {
      method: "POST",
      body: stream,
      // @ts-expect-error Node fetch duplex option for streaming request body
      duplex: "half",
    });

    const result = await readBoundedJsonBody(req, z.object({ a: z.string() }).strict(), 512);
    expect(result).toEqual({ ok: false, status: 413, code: "PAYLOAD_TOO_LARGE" });
    expect(chunksPulled).toBeLessThan(10);
  });

  it("P2-15: startPasskeyAuthentication fails closed on invalid explicit mfaChallengeToken instead of downgrading to discoverable login", async () => {
    const h = createHarness();
    const meta = h.makeMeta();

    const res = await startPasskeyAuthentication(
      { mfaChallengeToken: "invalid-or-expired-mfa-token-123456" },
      meta,
      h.deps,
    );
    expect(res).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });
  });

  it("P2-16: verifyEmailToken rejects suspended user and signupUser reclaims expired pending email_index after 24h", async () => {
    const h = createHarness();
    const meta = h.makeMeta();

    const s1 = await signupUser(
      {
        email: "squat@example.com",
        password: "First-Unverified-Passphrase-2026!",
        displayName: "First Pending",
        locale: "en",
      },
      meta,
      h.deps,
    );
    const s1Tok = h.tokens.consumeVerifyToken();
    if (!s1.ok || !s1Tok) throw new Error("s1 failed");

    // Advance 25 hours -> pending reservation expired -> real owner can now sign up & receive new token
    h.advanceMs(25 * 60 * 60_000);
    const s2 = await signupUser(
      {
        email: "squat@example.com",
        password: "Real-Owner-Passphrase-2026!",
        displayName: "Real Owner",
        locale: "en",
      },
      meta,
      h.deps,
    );
    expect(s2.ok).toBe(true);
    if (!s2.ok) throw new Error("s2 failed");
    expect(s2.outboxId).toBeTruthy();
    const s2Tok = h.tokens.consumeVerifyToken();
    if (!s2Tok) throw new Error("missing s2 verificationToken");

    // Old squatter verification token MUST fail
    const oldVer = await verifyEmailToken(
      { token: s1Tok, password: "Real-Owner-Passphrase-2026!" },
      meta,
      h.deps,
    );
    expect(oldVer).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    // Suspend real owner -> verifyEmailToken MUST reject suspended user
    const ownerUser = Array.from(h.fake.store.get("users")?.values() ?? []).find(
      (u) => u.displayName === "Real Owner",
    );
    if (!ownerUser) throw new Error("owner missing");
    await h.db.collection("users").doc(String(ownerUser.uid)).update({ status: "suspended" });
    const suspendedVer = await verifyEmailToken(
      { token: s2Tok, password: "Real-Owner-Passphrase-2026!" },
      meta,
      h.deps,
    );
    expect(suspendedVer).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });
  });

  it("P2-17: verifyAllAuditShards detects tail truncation against audit_heads and verifies checkpoint-anchored shards after 180d TTL", async () => {
    const h = createHarness();
    const meta = h.makeMeta();

    // Append 3 entries on same actor shard
    for (let i = 0; i < 3; i++) {
      await appendAuditLog(
        {
          eventType: "auth.logout",
          actorUid: "usr_audit_1",
          targetType: "session",
          targetId: `sid_${i}`,
          outcome: "success",
          ipHash: meta.ipHash,
          userAgentSummary: meta.userAgentSummary,
          requestId: `req_${i}`,
        },
        {
          db: h.deps.db,
          signingPrivateKeyPem: h.signingPrivateKeyPem,
          now: () => new Date(h.now()),
        },
      );
    }

    // Create checkpoint at seq=3
    const cp = await createSignedAuditCheckpoint({
      db: h.deps.db,
      signingPrivateKeyPem: h.signingPrivateKeyPem,
      anchorSink: { anchor: async () => true },
      now: () => new Date(h.now()),
    });
    expect(cp.anchoredExternally).toBe(true);

    // Append seq=4 after checkpoint
    const e4 = await appendAuditLog(
      {
        eventType: "auth.logout",
        actorUid: "usr_audit_1",
        targetType: "session",
        targetId: "sid_4",
        outcome: "success",
        ipHash: meta.ipHash,
        userAgentSummary: meta.userAgentSummary,
        requestId: "req_4",
      },
      {
        db: h.deps.db,
        signingPrivateKeyPem: h.signingPrivateKeyPem,
        now: () => new Date(h.now()),
      },
    );

    // Simulate 180d TTL pruning seq=1..3 -> seq=4 remains anchored by checkpoint at seq=3 (clock past 180d TTL)
    const shard = e4.shard;
    h.fake.store.get("audit_logs")?.delete(`s${shard}_1`);
    h.fake.store.get("audit_logs")?.delete(`s${shard}_2`);
    h.fake.store.get("audit_logs")?.delete(`s${shard}_3`);

    const postTtlNow = () => new Date(h.now() + 181 * 24 * 60 * 60_000);
    const anchoredVerify = await verifyAllAuditShards({
      db: h.deps.db,
      keyRing: h.keyRing,
      now: postTtlNow,
    });
    expect(anchoredVerify.valid).toBe(true);
    expect(anchoredVerify.totalChecked).toBe(1);

    // Now simulate attacker truncating tail entry seq=4 while audit_heads still says lastSeq=4
    h.fake.store.get("audit_logs")?.delete(`s${shard}_4`);
    const truncatedVerify = await verifyAllAuditShards({
      db: h.deps.db,
      keyRing: h.keyRing,
      now: postTtlNow,
    });
    expect(truncatedVerify.valid).toBe(false);
    expect(truncatedVerify.failedShards[0]?.shard).toBe(shard);
  });

  it("OPUS-03 (B3.4): anchors from newest covering verified checkpoint across partial/gap/past-older-cp TTL prunes (>20 cps) while catching post-cp deletion and head rewind", async () => {
    const h = createHarness();
    const meta = h.makeMeta("203.0.113.43");
    const appendN = async (start: number, end: number) => {
      let shard = 0;
      for (let i = start; i <= end; i++) {
        h.advanceMs(1_000);
        const entry = await appendAuditLog(
          {
            eventType: "auth.logout",
            actorUid: "usr_opus03",
            targetType: "session",
            targetId: `sid_${i}`,
            outcome: "success",
            ipHash: meta.ipHash,
            userAgentSummary: meta.userAgentSummary,
            requestId: `req_o3_${i}`,
          },
          {
            db: h.deps.db,
            signingPrivateKeyPem: h.signingPrivateKeyPem,
            now: () => new Date(h.now()),
          },
        );
        shard = entry.shard;
      }
      return shard;
    };

    // Write seq 1..3 -> cp1 at 3
    const shard = await appendN(1, 3);
    h.advanceMs(1_000);
    await createSignedAuditCheckpoint({
      db: h.deps.db,
      signingPrivateKeyPem: h.signingPrivateKeyPem,
      anchorSink: null,
      now: () => new Date(h.now()),
    });

    // Write seq 4..6 -> cp2 at 6, plus 22 more checkpoints (beyond old limit(20))
    await appendN(4, 6);
    for (let c = 0; c < 22; c++) {
      h.advanceMs(1_000);
      await createSignedAuditCheckpoint({
        db: h.deps.db,
        signingPrivateKeyPem: h.signingPrivateKeyPem,
        anchorSink: null,
        now: () => new Date(h.now()),
      });
    }

    // Write post-checkpoint tail seq 7..8
    await appendN(7, 8);

    // Advance past 180-day audit retention so pre-checkpoint rows 1..6 are genuinely TTL-eligible
    h.advanceMs(181 * 24 * 60 * 60_000);

    // Case A: TTL prunes short with a non-contiguous gap before latest cp (delete 1 and 3, leaving 2,4,5,6,7,8) -> VALID
    const logs = h.fake.store.get("audit_logs");
    logs?.delete(`s${shard}_1`);
    logs?.delete(`s${shard}_3`);
    const gapRes = await verifyAllAuditShards({
      db: h.deps.db,
      keyRing: h.keyRing,
      now: () => new Date(h.now()),
    });
    expect(gapRes.valid).toBe(true);

    // Case B: TTL prunes past older cp1 (delete 2, 4 -> leaving 5,6,7,8; cp1=3, latest cp=6) -> VALID
    logs?.delete(`s${shard}_2`);
    logs?.delete(`s${shard}_4`);
    const pastOlderCpRes = await verifyAllAuditShards({
      db: h.deps.db,
      keyRing: h.keyRing,
      now: () => new Date(h.now()),
    });
    expect(pastOlderCpRes.valid).toBe(true);

    // Case C: Attacker deletes post-checkpoint entry seq=7 -> INVALID
    const saved7 = logs?.get(`s${shard}_7`);
    logs?.delete(`s${shard}_7`);
    const postCpDeleteRes = await verifyAllAuditShards({ db: h.deps.db, keyRing: h.keyRing });
    expect(postCpDeleteRes.valid).toBe(false);
    expect(postCpDeleteRes.failedShards[0]?.shard).toBe(shard);
    if (saved7) {
      logs?.set(`s${shard}_7`, saved7);
    }

    // Case D: Attacker rewinds audit_heads below latest verified checkpoint (cp=6, head rewound to 5) -> INVALID
    const e5 = logs?.get(`s${shard}_5`) as { entryHash: string } | undefined;
    logs?.delete(`s${shard}_6`);
    logs?.delete(`s${shard}_7`);
    logs?.delete(`s${shard}_8`);
    await h.deps.db
      ?.collection("audit_heads")
      .doc(`shard_${shard}`)
      .set({
        shard,
        lastSeq: 5,
        lastHash: e5?.entryHash ?? "0".repeat(64),
        updatedAt: new Date(h.now()).toISOString(),
      });
    const rewindRes = await verifyAllAuditShards({ db: h.deps.db, keyRing: h.keyRing });
    expect(rewindRes.valid).toBe(false);
    expect(rewindRes.failedShards[0]?.reason).toBe("HEAD_REWOUND_BELOW_CHECKPOINT");
  });
});
