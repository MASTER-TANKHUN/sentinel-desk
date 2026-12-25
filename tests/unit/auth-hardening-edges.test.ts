import crypto from "node:crypto";
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";
import { NextResponse } from "next/server";
import * as OTPAuth from "otpauth";
import { describe, expect, it } from "vitest";
import {
  applyCsrfCookie,
  applyMfaSetupCookie,
  applySessionCookies,
  applyWebAuthnChallengeCookie,
  COOKIE_NAMES,
  clearAllAuthCookies,
  clearWebAuthnChallengeCookie,
  REFRESH_COOKIE_MAX_AGE_SECONDS,
  SECURE_COOKIE_NAMES,
  signWebAuthnChallengeCookie,
  verifyWebAuthnChallengeCookie,
  WEBAUTHN_COOKIE_MAX_AGE_SECONDS,
} from "@/server/auth/cookies";
import { computeUaHash, hashTokenSha256, hmacEmail } from "@/server/auth/helpers";
import { loginWithPassword } from "@/server/auth/login";
import { confirmTotpSetup, startTotpSetup, verifyMfaChallenge } from "@/server/auth/mfa";
import {
  finishPasskeyAuthentication,
  finishPasskeyRegistration,
  startPasskeyAuthentication,
  startPasskeyRegistration,
} from "@/server/auth/passkeys";
import { confirmPasswordReset, requestPasswordReset } from "@/server/auth/password-reset";
import { REFRESH_GRACE_WINDOW_MS, rotateRefreshToken } from "@/server/auth/refresh";
import {
  ADMIN_ABSOLUTE_TIMEOUT_MS,
  ADMIN_IDLE_TIMEOUT_MS,
  createSessionRecord,
  requireMfaSetupSessionCore,
  requireSessionCore,
  revokeTokenFamily,
  type UserDocument,
} from "@/server/auth/session";
import { signupUser, verifyEmailToken } from "@/server/auth/signup";
import {
  buildOutboxAad,
  decryptEnvelope,
  type EnvelopeCiphertext,
} from "@/server/security/envelope";
import { deriveKeyFromHex, HKDF_PURPOSES } from "@/server/security/hkdf";
import {
  ACCESS_TOKEN_TTL_SECONDS,
  MFA_SETUP_TOKEN_TTL_SECONDS,
  signMfaSetupToken,
} from "@/server/security/jwt";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { createTokenCapture } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

const MASTER_HEX = "11".repeat(32);
const SALT_HEX = "22".repeat(32);
const JWT_SECRET = "33".repeat(32);
const CSRF_SECRET = "44".repeat(32);
const EMAIL_SECRET = "55".repeat(32);
const IP_SECRET = "66".repeat(32);

const UA_KEY = deriveKeyFromHex(MASTER_HEX, SALT_HEX, HKDF_PURPOSES.UA_HMAC, 32);
const REFRESH_MAC_KEY = deriveKeyFromHex(MASTER_HEX, SALT_HEX, HKDF_PURPOSES.REFRESH_MAC, 32);
const TOTP_REPLAY_KEY = deriveKeyFromHex(MASTER_HEX, SALT_HEX, HKDF_PURPOSES.TOTP_REPLAY_HMAC, 32);
const BACKUP_CODE_KEY = deriveKeyFromHex(MASTER_HEX, SALT_HEX, HKDF_PURPOSES.BACKUP_CODE_HMAC, 32);
const WEBAUTHN_COOKIE_KEY = deriveKeyFromHex(
  MASTER_HEX,
  SALT_HEX,
  HKDF_PURPOSES.WEBAUTHN_CHALLENGE_COOKIE,
  32,
);

function makeDeps(clock: { ms: number }) {
  const fake = new FakeFirestore();
  const db = fake.asFirestore();
  const kms = new LocalKmsProvider({
    masterKeyHex: MASTER_HEX,
    hkdfSaltHex: SALT_HEX,
    env: { NODE_ENV: "test" },
  });
  const rateLimiter = new LocalSlidingWindowRateLimiter({ now: () => clock.ms });
  const { privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const signingPrivateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();

  const tokens = createTokenCapture();

  return {
    fake,
    db,
    kms,
    rateLimiter,
    signingPrivateKeyPem,
    jwtSecretHex: JWT_SECRET,
    csrfSecretHex: CSRF_SECRET,
    emailHmacSecretHex: EMAIL_SECRET,
    ipHmacSecretHex: IP_SECRET,
    uaKey: UA_KEY,
    refreshMacKey: REFRESH_MAC_KEY,
    totpReplayKey: TOTP_REPLAY_KEY,
    backupCodeKey: BACKUP_CODE_KEY,
    webauthnCookieKey: WEBAUTHN_COOKIE_KEY,
    appBaseUrl: "http://localhost:3000",
    webauthnRpId: "localhost",
    webauthnRpName: "SentinelDesk",
    allowLocalTurnstileBypass: true,
    constantTimeFloorMs: 1,
    now: () => clock.ms,
    onTokenIssued: tokens.onTokenIssued,
    tokens,
  };
}

function makeMeta(ip64 = "203.0.113.50", ua = "Mozilla/5.0 Chrome/130") {
  return {
    clientIp: ip64,
    ip64,
    ipHash: hashTokenSha256(ip64),
    uaHash: computeUaHash(ua, UA_KEY),
    userAgentSummary: "Chrome / Windows",
    requestId: "req-edge-1",
  };
}

function makeUser(uid: string, overrides: Partial<UserDocument> = {}): UserDocument {
  return {
    uid,
    email: `${uid}@sentineldesk.local`,
    passwordHash:
      "$argon2id$v=19$m=19456,t=2,p=1$EUmQGfxGFfA+mCpsZaTG1A$GBSmg9DauQL+AUr6U5487A7DGTzPtCnF1TQ2DxWRqB4",
    passwordHistory: [],
    defaultWorkspaceId: `ws_${uid}`,
    displayName: "Operator",
    locale: "en",
    role: "user",
    status: "active",
    sessionVersion: 1,
    emailVerified: true,
    mfaEnabled: true,
    createdAt: "2026-11-30T00:00:00.000Z",
    updatedAt: "2026-11-30T00:00:00.000Z",
    ...overrides,
  };
}

describe("cookies strict attribute assertions", () => {
  it("verifies exact path, maxAge, httpOnly, sameSite, secure, and cleared values on all cookie helpers", () => {
    const prodEnv = { NODE_ENV: "production", LOCAL_PENTEST_MODE: "false" };
    const localEnv = {
      NODE_ENV: "development",
      LOCAL_PENTEST_MODE: "true",
      ALLOW_INSECURE_LOCAL_COOKIES: "true",
    };

    const res = NextResponse.json({ ok: true });
    applySessionCookies(
      res,
      { accessToken: "acc1", refreshCookieValue: "sid1.sec1", csrfToken: "csrf1" },
      prodEnv,
    );
    expect(res.cookies.get(SECURE_COOKIE_NAMES.access)).toMatchObject({
      value: "acc1",
      httpOnly: true,
      secure: true,
      sameSite: "strict",
      path: "/",
      maxAge: ACCESS_TOKEN_TTL_SECONDS,
    });
    expect(res.cookies.get(SECURE_COOKIE_NAMES.refresh)).toMatchObject({
      value: "sid1.sec1",
      httpOnly: true,
      secure: true,
      sameSite: "strict",
      path: "/api/auth",
      maxAge: REFRESH_COOKIE_MAX_AGE_SECONDS,
    });
    expect(res.cookies.get(SECURE_COOKIE_NAMES.csrf)).toMatchObject({
      value: "csrf1",
      httpOnly: false,
      secure: true,
      sameSite: "strict",
      path: "/",
      maxAge: REFRESH_COOKIE_MAX_AGE_SECONDS,
    });
    expect(res.cookies.get(SECURE_COOKIE_NAMES.mfaSetup)).toMatchObject({
      value: "",
      httpOnly: true,
      secure: true,
      sameSite: "strict",
      path: "/",
      maxAge: 0,
    });

    const mfaRes = NextResponse.json({ ok: true });
    applyMfaSetupCookie(mfaRes, "mfa1", "csrf-mfa", localEnv);
    expect(mfaRes.cookies.get(COOKIE_NAMES.mfaSetup)).toMatchObject({
      value: "mfa1",
      httpOnly: true,
      secure: false,
      sameSite: "strict",
      path: "/",
      maxAge: MFA_SETUP_TOKEN_TTL_SECONDS,
    });
    expect(mfaRes.cookies.get(COOKIE_NAMES.csrf)).toMatchObject({
      value: "csrf-mfa",
      httpOnly: false,
      secure: false,
      sameSite: "strict",
      path: "/",
      maxAge: REFRESH_COOKIE_MAX_AGE_SECONDS,
    });

    const csrfRes = NextResponse.json({ ok: true });
    applyCsrfCookie(csrfRes, "csrf-only", prodEnv);
    expect(csrfRes.cookies.get(SECURE_COOKIE_NAMES.csrf)).toMatchObject({
      value: "csrf-only",
      httpOnly: false,
      secure: true,
      sameSite: "strict",
      path: "/",
      maxAge: REFRESH_COOKIE_MAX_AGE_SECONDS,
    });

    const waRes = NextResponse.json({ ok: true });
    applyWebAuthnChallengeCookie(waRes, "ch.sig", prodEnv);
    expect(waRes.cookies.get(SECURE_COOKIE_NAMES.webauthnChallenge)).toMatchObject({
      value: "ch.sig",
      httpOnly: true,
      secure: true,
      sameSite: "strict",
      path: "/api/auth",
      maxAge: WEBAUTHN_COOKIE_MAX_AGE_SECONDS,
    });
    clearWebAuthnChallengeCookie(waRes, prodEnv);
    expect(waRes.cookies.get(SECURE_COOKIE_NAMES.webauthnChallenge)).toMatchObject({
      value: "",
      httpOnly: true,
      secure: true,
      sameSite: "strict",
      path: "/api/auth",
      maxAge: 0,
    });

    const clrRes = NextResponse.json({ ok: true });
    clearAllAuthCookies(clrRes, prodEnv);
    for (const [name, expectedPath, expectedHttpOnly] of [
      [SECURE_COOKIE_NAMES.access, "/", true],
      [SECURE_COOKIE_NAMES.refresh, "/api/auth", true],
      [SECURE_COOKIE_NAMES.mfaSetup, "/", true],
      [SECURE_COOKIE_NAMES.webauthnChallenge, "/api/auth", true],
      [SECURE_COOKIE_NAMES.csrf, "/", false],
    ] as const) {
      expect(clrRes.cookies.get(name)).toMatchObject({
        value: "",
        httpOnly: expectedHttpOnly,
        secure: true,
        sameSite: "strict",
        path: expectedPath,
        maxAge: 0,
      });
    }

    expect(verifyWebAuthnChallengeCookie("", WEBAUTHN_COOKIE_KEY)).toBeNull();
    expect(verifyWebAuthnChallengeCookie(".abc", WEBAUTHN_COOKIE_KEY)).toBeNull();
    expect(verifyWebAuthnChallengeCookie("abc.", WEBAUTHN_COOKIE_KEY)).toBeNull();
    const signed = signWebAuthnChallengeCookie("ch_valid_1234", WEBAUTHN_COOKIE_KEY);
    expect(verifyWebAuthnChallengeCookie(signed, WEBAUTHN_COOKIE_KEY)).toBe("ch_valid_1234");
  });
});

describe("session & refresh exhaustive boundary and rejection paths", () => {
  it("rejects suspended/unverified/no-mfa/rotated/expired/mismatched sessions and enforces lastSeenAt throttle", async () => {
    const clock = { ms: 1_760_000_000_000 };
    const deps = makeDeps(clock);
    const meta = makeMeta();

    await deps.db.collection("users").doc("u1").set(makeUser("u1"));
    const s = await createSessionRecord(
      {
        uid: "u1",
        role: "user",
        sessionVersion: 1,
        uaHash: meta.uaHash,
        ipHash: meta.ipHash,
        userAgentSummary: meta.userAgentSummary,
        mfaMethod: "totp",
      },
      deps,
    );

    // Within 5m throttle -> lastSeenAt NOT updated
    clock.ms += 2 * 60_000;
    const beforeUpdate = (await deps.db.collection("sessions").doc(s.sid).get()).data()?.lastSeenAt;
    await requireSessionCore({ accessToken: s.accessToken, currentUaHash: meta.uaHash }, deps);
    const after2m = (await deps.db.collection("sessions").doc(s.sid).get()).data()?.lastSeenAt;
    expect(after2m).toBe(beforeUpdate);

    // Invalid JWT rejected
    await expect(
      requireSessionCore({ accessToken: "not.a.jwt", currentUaHash: meta.uaHash }, deps),
    ).rejects.toThrow(/UNAUTHORIZED/);

    // Suspended user rejected
    await deps.db.collection("users").doc("u1").update({ status: "suspended" });
    await expect(
      requireSessionCore({ accessToken: s.accessToken, currentUaHash: meta.uaHash }, deps),
    ).rejects.toThrow(/UNAUTHORIZED/);

    // Unverified user rejected
    await deps.db.collection("users").doc("u1").update({ status: "active", emailVerified: false });
    await expect(
      requireSessionCore({ accessToken: s.accessToken, currentUaHash: meta.uaHash }, deps),
    ).rejects.toThrow(/UNAUTHORIZED/);

    // MFA disabled rejected
    await deps.db.collection("users").doc("u1").update({ emailVerified: true, mfaEnabled: false });
    await expect(
      requireSessionCore({ accessToken: s.accessToken, currentUaHash: meta.uaHash }, deps),
    ).rejects.toThrow(/UNAUTHORIZED/);

    // Rotated session rejected
    await deps.db.collection("users").doc("u1").update({ mfaEnabled: true });
    await deps.db
      .collection("sessions")
      .doc(s.sid)
      .update({ rotatedAt: new Date(clock.ms).toISOString() });
    await expect(
      requireSessionCore({ accessToken: s.accessToken, currentUaHash: meta.uaHash }, deps),
    ).rejects.toThrow(/UNAUTHORIZED/);

    // Expired session rejected with SESSION_EXPIRED
    await deps.db
      .collection("sessions")
      .doc(s.sid)
      .update({ rotatedAt: null, expiresAt: new Date(clock.ms - 1).toISOString() });
    await expect(
      requireSessionCore({ accessToken: s.accessToken, currentUaHash: meta.uaHash }, deps),
    ).rejects.toThrow(/SESSION_EXPIRED/);

    // requireMfaSetupSessionCore negative cases
    const mfaTok = await signMfaSetupToken(
      { uid: "u1", sid: "pre1", sessionVersion: 1, uaHash: meta.uaHash },
      JWT_SECRET,
    );
    await expect(
      requireMfaSetupSessionCore({ mfaSetupToken: "bad.jwt", currentUaHash: meta.uaHash }, deps),
    ).rejects.toThrow(/UNAUTHORIZED/);
    await expect(
      requireMfaSetupSessionCore(
        { mfaSetupToken: mfaTok, currentUaHash: makeMeta("203.0.113.50", "OtherUA").uaHash },
        deps,
      ),
    ).rejects.toThrow(/UNAUTHORIZED/);
    await deps.db.collection("users").doc("u1").update({ sessionVersion: 2 });
    await expect(
      requireMfaSetupSessionCore({ mfaSetupToken: mfaTok, currentUaHash: meta.uaHash }, deps),
    ).rejects.toThrow(/UNAUTHORIZED/);

    // revokeTokenFamily empty & already-revoked returns 0
    expect(await revokeTokenFamily("fam_missing", deps)).toBe(0);
    expect(await revokeTokenFamily(s.familyId, deps)).toBe(1);
    expect(await revokeTokenFamily(s.familyId, deps)).toBe(0);
  });

  it("enforces refresh graceHitCount cap (<=2), revoked-token replay, active UA mismatch, admin timeouts, and rate limits", async () => {
    const clock = { ms: 1_760_000_000_000 };
    const deps = makeDeps(clock);
    const meta = makeMeta("203.0.113.60", "Chrome/130");
    const otherUa = makeMeta("203.0.113.60", "Firefox/128");

    await deps.db.collection("users").doc("u1").set(makeUser("u1"));
    await deps.db
      .collection("users")
      .doc("adm")
      .set(makeUser("adm", { role: "admin" }));

    // 1. Grace hit cap: hit #1 -> 409, hit #2 -> 409, hit #3 -> 401 + family revoked!
    const s1 = await createSessionRecord(
      {
        uid: "u1",
        role: "user",
        sessionVersion: 1,
        uaHash: meta.uaHash,
        ipHash: meta.ipHash,
        userAgentSummary: meta.userAgentSummary,
        mfaMethod: "totp",
      },
      deps,
    );
    const r1 = await rotateRefreshToken(s1.refreshCookieValue, meta, deps);
    if (!r1.ok) throw new Error("rotation failed");
    // Successor in use -> the cap applies (an unused successor keeps answering 409)
    await requireSessionCore(
      { accessToken: r1.tokens.accessToken, currentUaHash: meta.uaHash },
      deps,
    );
    clock.ms += 500;
    expect(await rotateRefreshToken(s1.refreshCookieValue, meta, deps)).toEqual({
      ok: false,
      status: 409,
      code: "REFRESH_IN_PROGRESS",
    });
    clock.ms += 500;
    expect(await rotateRefreshToken(s1.refreshCookieValue, meta, deps)).toEqual({
      ok: false,
      status: 409,
      code: "REFRESH_IN_PROGRESS",
    });
    clock.ms += 500;
    expect(await rotateRefreshToken(s1.refreshCookieValue, meta, deps)).toEqual({
      ok: false,
      status: 401,
      code: "UNAUTHORIZED",
    });

    // 2. Wrong refresh secret -> 401
    const s2 = await createSessionRecord(
      {
        uid: "u1",
        role: "user",
        sessionVersion: 1,
        uaHash: meta.uaHash,
        ipHash: meta.ipHash,
        userAgentSummary: meta.userAgentSummary,
        mfaMethod: "totp",
      },
      deps,
    );
    expect(await rotateRefreshToken(`${s2.sid}.wrongsecret`, meta, deps)).toEqual({
      ok: false,
      status: 401,
      code: "UNAUTHORIZED",
    });

    // 3. Active session used from different UA -> revokes family + 401
    expect(await rotateRefreshToken(s2.refreshCookieValue, otherUa, deps)).toEqual({
      ok: false,
      status: 401,
      code: "UNAUTHORIZED",
    });
    // Replaying revoked token -> 401
    expect(await rotateRefreshToken(s2.refreshCookieValue, meta, deps)).toEqual({
      ok: false,
      status: 401,
      code: "UNAUTHORIZED",
    });

    // 4. Admin refresh respects 15m idle and 8h absolute cap (preserving createdAt!)
    const admS = await createSessionRecord(
      {
        uid: "adm",
        role: "admin",
        sessionVersion: 1,
        uaHash: meta.uaHash,
        ipHash: meta.ipHash,
        userAgentSummary: meta.userAgentSummary,
        mfaMethod: "passkey",
      },
      deps,
    );
    const admRot = await rotateRefreshToken(admS.refreshCookieValue, meta, deps);
    expect(admRot.ok).toBe(true);
    if (admRot.ok) {
      // Advance past admin idle timeout -> refresh fails!
      clock.ms += ADMIN_IDLE_TIMEOUT_MS + 1000;
      expect(await rotateRefreshToken(admRot.tokens.refreshCookieValue, meta, deps)).toEqual({
        ok: false,
        status: 401,
        code: "UNAUTHORIZED",
      });
    }

    // 5. Suspended user refresh -> 401
    const s3 = await createSessionRecord(
      {
        uid: "u1",
        role: "user",
        sessionVersion: 1,
        uaHash: meta.uaHash,
        ipHash: meta.ipHash,
        userAgentSummary: meta.userAgentSummary,
        mfaMethod: "totp",
      },
      deps,
    );
    await deps.db.collection("users").doc("u1").update({ status: "suspended" });
    expect(await rotateRefreshToken(s3.refreshCookieValue, meta, deps)).toEqual({
      ok: false,
      status: 401,
      code: "UNAUTHORIZED",
    });

    // 6. Refresh per-sid rate limit (5/60s)
    const rlIp = makeMeta("203.0.113.61");
    const rlCookie = `sid_00000000-0000-4000-8000-000000000061.${"R".repeat(43)}`;
    for (let i = 0; i < 5; i++) {
      await rotateRefreshToken(rlCookie, rlIp, deps);
    }
    const rlRes = await rotateRefreshToken(rlCookie, rlIp, deps);
    expect(rlRes.ok).toBe(false);
    if (!rlRes.ok) {
      expect(rlRes.status).toBe(429);
      expect(rlRes.code).toBe("RATE_LIMITED");
    }

    expect(REFRESH_GRACE_WINDOW_MS).toBe(5_000);
    expect(ADMIN_ABSOLUTE_TIMEOUT_MS).toBe(8 * 60 * 60_000);
  });
});

describe("MFA, Passkeys, Login, Signup, and Reset deep rejection & boundary coverage", () => {
  it("covers MFA max attempts, expired/wrong-UA challenge, rate limit, and issueSession:false TOTP setup", async () => {
    const clock = { ms: 1_760_000_040_000 };
    const deps = makeDeps(clock);
    const meta = makeMeta("203.0.113.70", "Chrome/130");
    const otherMeta = makeMeta("203.0.113.70", "Safari/17");

    await signupUser(
      {
        email: "mfa-edge@sentineldesk.local",
        password: "Quantum-Ledger-Vault-99!",
        displayName: "Nicha",
        locale: "th",
      },
      meta,
      deps,
    );
    const vTok = deps.tokens.consumeVerifyToken() ?? "";
    expect(
      (await verifyEmailToken({ token: vTok, password: "Quantum-Ledger-Vault-99!" }, meta, deps))
        .ok,
    ).toBe(true);

    // Wrong-purpose token on verifyEmailToken & expired token on verifyEmailToken
    await deps.db
      .collection("auth_tokens")
      .doc(hashTokenSha256("wrongpurpose0123456789"))
      .create({
        uid: "x",
        emailHash: "h",
        purpose: "reset_password",
        expiresAt: new Date(clock.ms + 60_000).toISOString(),
        usedAt: null,
        invalidatedAt: null,
      });
    expect(
      await verifyEmailToken(
        { token: "wrongpurpose0123456789", password: "unused-password" },
        meta,
        deps,
      ),
    ).toEqual({
      ok: false,
      status: 400,
      code: "INVALID_OR_EXPIRED_TOKEN",
    });

    const uid = Array.from(deps.fake.store.get("users")?.keys() ?? [])[0] as string;

    // TOTP setup with issueSession:false + wrong uid rejection + replay rejection
    const setup = await startTotpSetup({ uid, email: "mfa-edge@sentineldesk.local" }, deps);
    if (!setup.ok) throw new Error("setup failed");
    expect(
      await confirmTotpSetup(
        { uid: "other-uid", setupToken: setup.setupToken, code: "123456", issueSession: false },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_SETUP_TOKEN" });

    const code0 = new OTPAuth.TOTP({
      issuer: "SentinelDesk",
      algorithm: "SHA1",
      digits: 6,
      period: 30,
      secret: OTPAuth.Secret.fromBase32(setup.secretBase32),
    }).generate({ timestamp: clock.ms });

    const okSetup = await confirmTotpSetup(
      { uid, setupToken: setup.setupToken, code: code0, issueSession: false },
      meta,
      deps,
    );
    expect(okSetup.ok).toBe(true);
    if (okSetup.ok) {
      expect(okSetup.tokens).toBeUndefined();
    }
    // Replaying used setupToken fails
    expect(
      await confirmTotpSetup(
        { uid, setupToken: setup.setupToken, code: code0, issueSession: false },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_SETUP_TOKEN" });

    // Login after 2 failed attempts clears failure streak and issues challenge
    await loginWithPassword(
      { email: "mfa-edge@sentineldesk.local", password: "Wrong-Password-1!" },
      meta,
      deps,
    );
    const loginOk = await loginWithPassword(
      { email: "mfa-edge@sentineldesk.local", password: "Quantum-Ledger-Vault-99!" },
      meta,
      deps,
    );
    expect(loginOk.ok && loginOk.nextStep === "mfa_verify").toBe(true);
    if (!loginOk.ok || loginOk.nextStep !== "mfa_verify") return;
    expect(loginOk.availableMethods).toEqual({ totp: true, passkey: false, backup: true });

    // Wrong UA on MFA challenge rejected
    expect(
      await verifyMfaChallenge(
        { challengeToken: loginOk.challengeToken, method: "totp", code: "000000" },
        otherMeta,
        deps,
      ),
    ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });

    // 5 wrong MFA codes lock out challenge (attempts >= 5)
    for (let i = 0; i < 5; i++) {
      const bad = await verifyMfaChallenge(
        { challengeToken: loginOk.challengeToken, method: "totp", code: "000000" },
        meta,
        deps,
      );
      expect(bad).toEqual({ ok: false, status: 401, code: "INVALID_MFA_CODE" });
    }
    expect(
      await verifyMfaChallenge(
        { challengeToken: loginOk.challengeToken, method: "totp", code: "000000" },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });

    // MFA verify per-challenge rate limit (limit = 10 under M7)
    const rlMeta = makeMeta("203.0.113.71");
    const rlChallengeTok = "mfa_rl_challenge_token_123456";
    for (let i = 0; i < 10; i++) {
      await verifyMfaChallenge(
        { challengeToken: rlChallengeTok, method: "totp", code: "123456" },
        rlMeta,
        deps,
      );
    }
    const rlBlocked = await verifyMfaChallenge(
      { challengeToken: rlChallengeTok, method: "totp", code: "123456" },
      rlMeta,
      deps,
    );
    expect(rlBlocked.ok).toBe(false);
    if (!rlBlocked.ok) {
      expect(rlBlocked.status).toBe(429);
    }

    // Passkey registration error paths + second passkey keeps existing backup codes (backupCodes: null)
    const pk1Start = await startPasskeyRegistration(
      { uid, email: "mfa-edge@sentineldesk.local", displayName: "Edge" },
      meta,
      deps,
    );
    if (!pk1Start.ok) throw new Error("pk1Start failed");
    // Wrong UA fails challenge
    expect(
      await finishPasskeyRegistration(
        {
          uid,
          signedChallengeCookie: pk1Start.signedChallengeCookie,
          response: {
            id: "c1",
            rawId: "c1",
            type: "public-key",
          } as unknown as RegistrationResponseJSON,
          name: "",
          issueSession: false,
        },
        otherMeta,
        deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_CHALLENGE" });

    // verifyImpl throwing -> PASSKEY_VERIFICATION_FAILED
    const pk2Start = await startPasskeyRegistration(
      { uid, email: "mfa-edge@sentineldesk.local", displayName: "Edge" },
      meta,
      deps,
    );
    if (!pk2Start.ok) throw new Error("pk2Start failed");
    expect(
      await finishPasskeyRegistration(
        {
          uid,
          signedChallengeCookie: pk2Start.signedChallengeCookie,
          response: {
            id: "c1",
            rawId: "c1",
            type: "public-key",
          } as unknown as RegistrationResponseJSON,
          name: "Key",
          issueSession: false,
        },
        meta,
        deps,
        async () => {
          throw new Error("bad attestation");
        },
      ),
    ).toEqual({ ok: false, status: 400, code: "PASSKEY_VERIFICATION_FAILED" });

    // Valid passkey when backup codes ALREADY exist -> returns backupCodes: null!
    const pk3Start = await startPasskeyRegistration(
      { uid, email: "mfa-edge@sentineldesk.local", displayName: "Edge" },
      meta,
      deps,
    );
    if (!pk3Start.ok) throw new Error("pk3Start failed");
    const pk3Ok = await finishPasskeyRegistration(
      {
        uid,
        signedChallengeCookie: pk3Start.signedChallengeCookie,
        response: {
          id: "c_second",
          rawId: "c_second",
          type: "public-key",
        } as unknown as RegistrationResponseJSON,
        name: "   ",
        issueSession: false,
      },
      meta,
      deps,
      async () => ({
        verified: true,
        registrationInfo: {
          fmt: "none",
          aaguid: "00000000-0000-0000-0000-000000000000",
          credentialType: "public-key",
          attestationObject: new Uint8Array([1]),
          userVerified: true,
          credentialDeviceType: "multiDevice",
          credentialBackedUp: true,
          origin: "http://localhost:3000",
          rpID: "localhost",
          credential: {
            id: "c_second",
            publicKey: new Uint8Array(32).fill(3),
            counter: 0,
            transports: ["internal"],
          },
        },
      }),
    );
    expect(pk3Ok.ok).toBe(true);
    if (pk3Ok.ok) {
      expect(pk3Ok.backupCodes).toBeNull();
    }

    // Passkey authentication unknown cred + verifyImpl false/throw
    const authUnknown = await startPasskeyAuthentication({}, meta, deps);
    if (!authUnknown.ok) throw new Error("authUnknown failed");
    expect(
      await finishPasskeyAuthentication(
        {
          signedChallengeCookie: authUnknown.signedChallengeCookie,
          response: {
            id: "unknown_cred",
            rawId: "unknown_cred",
            type: "public-key",
          } as unknown as AuthenticationResponseJSON,
        },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" });

    const authFail = await startPasskeyAuthentication({}, meta, deps);
    if (!authFail.ok) throw new Error("authFail failed");
    expect(
      await finishPasskeyAuthentication(
        {
          signedChallengeCookie: authFail.signedChallengeCookie,
          response: {
            id: "c_second",
            rawId: "c_second",
            type: "public-key",
          } as unknown as AuthenticationResponseJSON,
        },
        meta,
        deps,
        async () => ({
          verified: false,
          authenticationInfo: {
            credentialID: "c_second",
            newCounter: 0,
            userVerified: false,
            credentialDeviceType: "multiDevice",
            credentialBackedUp: true,
            origin: "http://localhost:3000",
            rpID: "localhost",
          },
        }),
      ),
    ).toEqual({ ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" });

    // Suspended user on forgotPassword -> CHECK_YOUR_EMAIL with outboxId: null; weak password on confirmReset -> WEAK_PASSWORD
    const resetReq = await requestPasswordReset(
      { email: "mfa-edge@sentineldesk.local", locale: "th" },
      meta,
      deps,
    );
    const resetTok = deps.tokens.consumeResetToken() ?? "";
    expect(resetReq.ok && resetTok).toBeTruthy();
    const weakReset = await confirmPasswordReset(
      { token: resetTok, newPassword: "short" },
      meta,
      deps,
    );
    expect(weakReset.ok).toBe(false);
    if (!weakReset.ok) {
      expect(weakReset.code).toBe("WEAK_PASSWORD");
    }

    await deps.db.collection("users").doc(uid).update({ status: "suspended" });
    const suspReset = await requestPasswordReset(
      { email: "mfa-edge@sentineldesk.local", locale: "en" },
      meta,
      deps,
    );
    expect(suspReset).toEqual({ ok: true, code: "CHECK_YOUR_EMAIL", outboxId: null });

    const suspConfirm = await confirmPasswordReset(
      {
        token: resetTok,
        newPassword: "Strong-Suspended-Reset-99!",
      },
      meta,
      deps,
    );
    expect(suspConfirm).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    // Unknown user in email_index -> login returns INVALID_CREDENTIALS
    await deps.db
      .collection("email_index")
      .doc(hmacEmail("ghost@sentineldesk.local", EMAIL_SECRET))
      .set({ uid: "ghost-uid", status: "active", updatedAt: new Date(clock.ms).toISOString() });
    expect(
      await loginWithPassword(
        { email: "ghost@sentineldesk.local", password: "Any-Strong-Password-99!" },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 401, code: "INVALID_CREDENTIALS" });
  });

  it("kills remaining boundary & failure mutants across passkeys, mfa, password-reset, session, login, and signup", async () => {
    const clock = { ms: 1_760_000_040_000 };
    const deps = makeDeps(clock);
    const meta = makeMeta("203.0.113.80", "Chrome/130");
    const otherMeta = makeMeta("203.0.113.80", "Firefox/128");

    // --- SIGNUP boundaries ---
    const longNameSignup = await signupUser(
      {
        email: "bounds@sentineldesk.local",
        password: "Vault-Strong-Passphrase-1!",
        displayName: `  ${"N".repeat(95)}  `,
        locale: "en",
      },
      meta,
      deps,
    );
    expect(longNameSignup.ok).toBe(true);
    const createdUser = Array.from(
      deps.fake.store.get("users")?.values() ?? [],
    )[0] as unknown as UserDocument;
    expect(createdUser.displayName.length).toBe(80);
    expect(deps.fake.store.get("workspaces")?.get(createdUser.defaultWorkspaceId)?.ownerId).toBe(
      createdUser.uid,
    );
    const idxDoc = deps.fake.store
      .get("email_index")
      ?.get(hmacEmail("bounds@sentineldesk.local", EMAIL_SECRET));
    expect(idxDoc?.status).toBe("pending");

    expect(
      await verifyEmailToken({ token: "a".repeat(15), password: "unused-password" }, meta, deps),
    ).toEqual({
      ok: false,
      status: 400,
      code: "INVALID_OR_EXPIRED_TOKEN",
    });
    expect(
      await verifyEmailToken({ token: "a".repeat(257), password: "unused-password" }, meta, deps),
    ).toEqual({
      ok: false,
      status: 400,
      code: "INVALID_OR_EXPIRED_TOKEN",
    });

    // Expired verify token & missing user verify token
    await deps.db
      .collection("auth_tokens")
      .doc(hashTokenSha256("expiredverifytok1234"))
      .create({
        uid: createdUser.uid,
        emailHash: hmacEmail("bounds@sentineldesk.local", EMAIL_SECRET),
        purpose: "verify_email",
        expiresAt: new Date(clock.ms).toISOString(),
        usedAt: null,
        invalidatedAt: null,
      });
    expect(
      await verifyEmailToken(
        { token: "expiredverifytok1234", password: "unused-password" },
        meta,
        deps,
      ),
    ).toEqual({
      ok: false,
      status: 400,
      code: "INVALID_OR_EXPIRED_TOKEN",
    });

    await deps.db
      .collection("auth_tokens")
      .doc(hashTokenSha256("nouserverifytok12345"))
      .create({
        uid: "missing-uid",
        emailHash: "h",
        purpose: "verify_email",
        expiresAt: new Date(clock.ms + 60_000).toISOString(),
        usedAt: null,
        invalidatedAt: null,
      });
    expect(
      await verifyEmailToken(
        { token: "nouserverifytok12345", password: "unused-password" },
        meta,
        deps,
      ),
    ).toEqual({
      ok: false,
      status: 400,
      code: "INVALID_OR_EXPIRED_TOKEN",
    });

    expect(
      (
        await verifyEmailToken(
          { token: deps.tokens.consumeVerifyToken() ?? "", password: "Vault-Strong-Passphrase-1!" },
          meta,
          deps,
        )
      ).ok,
    ).toBe(true);

    // --- LOGIN unknown email, exponential lockout, lockout expiry, rate limit ---
    const unknownLogin = await loginWithPassword(
      { email: "noone@sentineldesk.local", password: "Vault-Strong-Passphrase-1!" },
      meta,
      deps,
    );
    expect(unknownLogin).toEqual({ ok: false, status: 401, code: "INVALID_CREDENTIALS" });
    const anonAudit = Array.from(deps.fake.store.get("audit_logs")?.values() ?? []).find(
      (a) => a.eventType === "auth.login.failed" && a.targetId === "anonymous",
    );
    expect(anonAudit).toBeDefined();

    // Hit loginEmailIp rate limit (8 attempts on same email+ip)
    const rlLoginMeta = makeMeta("203.0.113.81");
    for (let i = 0; i < 8; i++) {
      await loginWithPassword(
        { email: "rl-target@sentineldesk.local", password: "Wrong-Password-123!" },
        rlLoginMeta,
        deps,
      );
    }
    const rlLoginBlocked = await loginWithPassword(
      { email: "rl-target@sentineldesk.local", password: "Wrong-Password-123!" },
      rlLoginMeta,
      deps,
    );
    expect(rlLoginBlocked.ok).toBe(false);
    if (!rlLoginBlocked.ok) {
      expect(rlLoginBlocked.status).toBe(429);
      expect(rlLoginBlocked.retryAfterSeconds).toBeGreaterThanOrEqual(1);
    }

    // Lockout expiry after 15m allows login again
    const lockMeta = makeMeta("203.0.113.82");
    for (let i = 0; i < 5; i++) {
      await loginWithPassword(
        { email: "bounds@sentineldesk.local", password: "Wrong-Password-123!" },
        lockMeta,
        deps,
      );
    }
    const locked = await loginWithPassword(
      { email: "bounds@sentineldesk.local", password: "Vault-Strong-Passphrase-1!" },
      lockMeta,
      deps,
    );
    expect(locked.ok).toBe(false);
    if (!locked.ok) {
      expect(locked.status).toBe(429);
      expect(locked.retryAfterSeconds).toBeGreaterThan(800);
    }
    clock.ms += 15 * 60_000 + 1000;
    const afterLock = await loginWithPassword(
      { email: "bounds@sentineldesk.local", password: "Vault-Strong-Passphrase-1!" },
      lockMeta,
      deps,
    );
    expect(afterLock.ok).toBe(true);

    // --- SESSION deep mismatch branches + admin 3m lastSeenAt ---
    await deps.db.collection("users").doc("u_sess").set(makeUser("u_sess"));
    await deps.db
      .collection("users")
      .doc("u_adm2")
      .set(makeUser("u_adm2", { role: "admin" }));
    const sUser = await createSessionRecord(
      {
        uid: "u_sess",
        role: "user",
        sessionVersion: 1,
        uaHash: meta.uaHash,
        ipHash: meta.ipHash,
        userAgentSummary: meta.userAgentSummary,
        mfaMethod: "totp",
      },
      deps,
    );
    const sAdm = await createSessionRecord(
      {
        uid: "u_adm2",
        role: "admin",
        sessionVersion: 1,
        uaHash: meta.uaHash,
        ipHash: meta.ipHash,
        userAgentSummary: meta.userAgentSummary,
        mfaMethod: "passkey",
      },
      deps,
    );
    const admDoc = deps.fake.store.get("sessions")?.get(sAdm.sid);
    expect(Date.parse(String(admDoc?.expiresAt)) - clock.ms).toBe(ADMIN_ABSOLUTE_TIMEOUT_MS);

    // Admin lastSeenAt updates at >= 3m
    clock.ms += 3 * 60_000;
    await requireSessionCore({ accessToken: sAdm.accessToken, currentUaHash: meta.uaHash }, deps);
    expect(deps.fake.store.get("sessions")?.get(sAdm.sid)?.lastSeenAt).toBe(
      new Date(clock.ms).toISOString(),
    );

    // Tamper session fields one by one -> every single check rejects!
    for (const patch of [
      { uid: "other-uid" },
      { familyId: "other-fam" },
      { sessionVersion: 99 },
      { mfaVerified: false },
    ]) {
      const orig = { ...deps.fake.store.get("sessions")?.get(sUser.sid) };
      await deps.db.collection("sessions").doc(sUser.sid).update(patch);
      await expect(
        requireSessionCore({ accessToken: sUser.accessToken, currentUaHash: meta.uaHash }, deps),
      ).rejects.toThrow(/UNAUTHORIZED/);
      await deps.db.collection("sessions").doc(sUser.sid).set(orig);
    }

    // Missing session doc -> UNAUTHORIZED
    await deps.db.collection("sessions").doc(sUser.sid).delete();
    await expect(
      requireSessionCore({ accessToken: sUser.accessToken, currentUaHash: meta.uaHash }, deps),
    ).rejects.toThrow(/UNAUTHORIZED/);

    // requireMfaSetupSessionCore missing / suspended / unverified user
    const setupJwtMissing = await signMfaSetupToken(
      { uid: "no-such-user", sid: "p1", sessionVersion: 1, uaHash: meta.uaHash },
      JWT_SECRET,
    );
    await expect(
      requireMfaSetupSessionCore(
        { mfaSetupToken: setupJwtMissing, currentUaHash: meta.uaHash },
        deps,
      ),
    ).rejects.toThrow(/UNAUTHORIZED/);

    await deps.db.collection("users").doc("u_sess").update({ status: "suspended" });
    const setupJwtSusp = await signMfaSetupToken(
      { uid: "u_sess", sid: "p2", sessionVersion: 1, uaHash: meta.uaHash },
      JWT_SECRET,
    );
    await expect(
      requireMfaSetupSessionCore({ mfaSetupToken: setupJwtSusp, currentUaHash: meta.uaHash }, deps),
    ).rejects.toThrow(/UNAUTHORIZED/);
    await deps.db
      .collection("users")
      .doc("u_sess")
      .update({ status: "active", emailVerified: false });
    await expect(
      requireMfaSetupSessionCore({ mfaSetupToken: setupJwtSusp, currentUaHash: meta.uaHash }, deps),
    ).rejects.toThrow(/UNAUTHORIZED/);
    await deps.db.collection("users").doc("u_sess").update({ emailVerified: true });

    // --- MFA deep rejection branches ---
    expect(
      await confirmTotpSetup(
        { uid: "u_sess", setupToken: "a".repeat(257), code: "123456", issueSession: false },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_SETUP_TOKEN" });

    // Expired TOTP setup token
    const expSetup = await startTotpSetup(
      { uid: "u_sess", email: "u_sess@sentineldesk.local" },
      deps,
    );
    if (!expSetup.ok) throw new Error("expSetup failed");
    const expCode = new OTPAuth.TOTP({
      issuer: "SentinelDesk",
      algorithm: "SHA1",
      digits: 6,
      period: 30,
      secret: OTPAuth.Secret.fromBase32(expSetup.secretBase32),
    }).generate({ timestamp: clock.ms });
    clock.ms += 11 * 60_000;
    expect(
      await confirmTotpSetup(
        { uid: "u_sess", setupToken: expSetup.setupToken, code: expCode, issueSession: false },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_SETUP_TOKEN" });

    // Suspended user during confirmTotpSetup
    const suspSetup = await startTotpSetup(
      { uid: "u_sess", email: "u_sess@sentineldesk.local" },
      deps,
    );
    if (!suspSetup.ok) throw new Error("suspSetup failed");
    const suspCode = new OTPAuth.TOTP({
      issuer: "SentinelDesk",
      algorithm: "SHA1",
      digits: 6,
      period: 30,
      secret: OTPAuth.Secret.fromBase32(suspSetup.secretBase32),
    }).generate({ timestamp: clock.ms });
    await deps.db.collection("users").doc("u_sess").update({ status: "suspended" });
    expect(
      await confirmTotpSetup(
        { uid: "u_sess", setupToken: suspSetup.setupToken, code: suspCode, issueSession: false },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_SETUP_TOKEN" });
    await deps.db.collection("users").doc("u_sess").update({ status: "active" });

    // verifyMfaChallenge: length > 256, missing totpSecretEnc, suspended/unverified/no-mfa/missing user, expired/consumed challenge
    expect(
      await verifyMfaChallenge(
        { challengeToken: "a".repeat(257), method: "totp", code: "123456" },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });

    const chTok = "validchallengetoken0123456789";
    await deps.db
      .collection("mfa_challenges")
      .doc(hashTokenSha256(chTok))
      .set({
        challengeHash: hashTokenSha256(chTok),
        uid: "u_sess",
        uaHash: meta.uaHash,
        attempts: 0,
        expiresAt: new Date(clock.ms + 60_000).toISOString(),
        consumedAt: null,
      });
    // u_sess has NO totpSecretEnc -> INVALID_MFA_CODE
    expect(
      await verifyMfaChallenge(
        { challengeToken: chTok, method: "totp", code: "123456" },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 401, code: "INVALID_MFA_CODE" });

    // Suspended / unverified / mfaDisabled user on challenge -> INVALID_CHALLENGE
    for (const patch of [
      { status: "suspended" },
      { emailVerified: false },
      { mfaEnabled: false },
    ]) {
      await deps.db.collection("users").doc("u_sess").update(patch);
      expect(
        await verifyMfaChallenge(
          { challengeToken: chTok, method: "backup", code: "AAAA-BBBB-CCCC-DDDD" },
          meta,
          deps,
        ),
      ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });
      await deps.db
        .collection("users")
        .doc("u_sess")
        .update({ status: "active", emailVerified: true, mfaEnabled: true });
    }
    // Missing user on challenge -> INVALID_CHALLENGE
    await deps.db
      .collection("mfa_challenges")
      .doc(hashTokenSha256(chTok))
      .update({ uid: "no-user" });
    expect(
      await verifyMfaChallenge(
        { challengeToken: chTok, method: "backup", code: "AAAA-BBBB-CCCC-DDDD" },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });
    // Expired challenge -> INVALID_CHALLENGE
    await deps.db
      .collection("mfa_challenges")
      .doc(hashTokenSha256(chTok))
      .update({ uid: "u_sess", expiresAt: new Date(clock.ms - 1).toISOString() });
    expect(
      await verifyMfaChallenge(
        { challengeToken: chTok, method: "backup", code: "AAAA-BBBB-CCCC-DDDD" },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });

    // --- PASSKEYS deep rejection branches ---
    expect(
      await finishPasskeyRegistration(
        {
          uid: "u_sess",
          signedChallengeCookie: undefined,
          response: {
            id: "c",
            rawId: "c",
            type: "public-key",
          } as unknown as RegistrationResponseJSON,
          name: "Key",
          issueSession: false,
        },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_CHALLENGE" });

    // Passkey registration: verified:false + wrong uid + expired + wrong flow + suspended user + long name truncation
    // Advance clock past mfaSetupUser 15m rate-limit window after prior TOTP setup calls on u_sess
    clock.ms += 16 * 60_000;
    const pReg1 = await startPasskeyRegistration(
      { uid: "u_sess", email: "u_sess@sentineldesk.local", displayName: "Op" },
      meta,
      deps,
    );
    if (!pReg1.ok) throw new Error("pReg1 failed");
    expect(
      await finishPasskeyRegistration(
        {
          uid: "u_sess",
          signedChallengeCookie: pReg1.signedChallengeCookie,
          response: {
            id: "c_fail",
            rawId: "c_fail",
            type: "public-key",
          } as unknown as RegistrationResponseJSON,
          name: "Key",
          issueSession: false,
        },
        meta,
        deps,
        async () => ({ verified: false }),
      ),
    ).toEqual({ ok: false, status: 400, code: "PASSKEY_VERIFICATION_FAILED" });

    // Reusing consumed registration cookie fails
    expect(
      await finishPasskeyRegistration(
        {
          uid: "u_sess",
          signedChallengeCookie: pReg1.signedChallengeCookie,
          response: {
            id: "c_fail",
            rawId: "c_fail",
            type: "public-key",
          } as unknown as RegistrationResponseJSON,
          name: "Key",
          issueSession: false,
        },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_CHALLENGE" });

    // Wrong uid on register challenge + expired register challenge
    const pReg2 = await startPasskeyRegistration(
      { uid: "u_sess", email: "u_sess@sentineldesk.local", displayName: "Op" },
      meta,
      deps,
    );
    if (!pReg2.ok) throw new Error("pReg2 failed");
    expect(
      await finishPasskeyRegistration(
        {
          uid: "wrong-uid",
          signedChallengeCookie: pReg2.signedChallengeCookie,
          response: {
            id: "c2",
            rawId: "c2",
            type: "public-key",
          } as unknown as RegistrationResponseJSON,
          name: "Key",
          issueSession: false,
        },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_CHALLENGE" });

    // Valid register with >64 char name (truncates to 64) + suspended user fails
    clock.ms += 16 * 60_000;
    await deps.db.collection("users").doc("u_sess").update({ status: "suspended" });
    const pRegSusp = await startPasskeyRegistration(
      { uid: "u_sess", email: "u_sess@sentineldesk.local", displayName: "Op" },
      meta,
      deps,
    );
    if (!pRegSusp.ok) throw new Error("pRegSusp failed");
    expect(
      await finishPasskeyRegistration(
        {
          uid: "u_sess",
          signedChallengeCookie: pRegSusp.signedChallengeCookie,
          response: {
            id: "c_susp",
            rawId: "c_susp",
            type: "public-key",
          } as unknown as RegistrationResponseJSON,
          name: "K".repeat(80),
          issueSession: false,
        },
        meta,
        deps,
        async () => ({
          verified: true,
          registrationInfo: {
            fmt: "none",
            aaguid: "00000000-0000-0000-0000-000000000000",
            credentialType: "public-key",
            attestationObject: new Uint8Array([1]),
            userVerified: true,
            credentialDeviceType: "multiDevice",
            credentialBackedUp: true,
            origin: "http://localhost:3000",
            rpID: "localhost",
            credential: { id: "c_susp", publicKey: new Uint8Array(32), counter: 0, transports: [] },
          },
        }),
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_CHALLENGE" });
    await deps.db.collection("users").doc("u_sess").update({ status: "active" });

    // Register a credential for u_sess with >64 char name -> truncated to 64, then test passkey auth errors
    const pRegOk = await startPasskeyRegistration(
      { uid: "u_sess", email: "u_sess@sentineldesk.local", displayName: "Op" },
      meta,
      deps,
    );
    if (!pRegOk.ok) throw new Error("pRegOk failed");
    const regRes = await finishPasskeyRegistration(
      {
        uid: "u_sess",
        signedChallengeCookie: pRegOk.signedChallengeCookie,
        response: {
          id: "c_longname",
          rawId: "c_longname",
          type: "public-key",
        } as unknown as RegistrationResponseJSON,
        name: "K".repeat(80),
        issueSession: false,
      },
      meta,
      deps,
      async () => ({
        verified: true,
        registrationInfo: {
          fmt: "none",
          aaguid: "00000000-0000-0000-0000-000000000000",
          credentialType: "public-key",
          attestationObject: new Uint8Array([1]),
          userVerified: true,
          credentialDeviceType: "multiDevice",
          credentialBackedUp: true,
          origin: "http://localhost:3000",
          rpID: "localhost",
          credential: {
            id: "c_longname",
            publicKey: new Uint8Array(32).fill(5),
            counter: 0,
            transports: [],
          },
        },
      }),
    );
    expect(regRes.ok).toBe(true);
    const storedPk = deps.fake.store.get("passkeys")?.get(hashTokenSha256("c_longname"));
    expect(String(storedPk?.name).length).toBe(64);

    // Passkey auth: wrong flow (register cookie passed to authenticate), cross-user boundUid swap, suspended user, throw in verifyImpl, rate limit
    const pkAuthMeta = makeMeta("203.0.113.84", "Chrome/130");
    const wrongFlowStart = await startPasskeyRegistration(
      { uid: "u_sess", email: "u_sess@sentineldesk.local", displayName: "Op" },
      pkAuthMeta,
      deps,
    );
    if (!wrongFlowStart.ok) throw new Error("wrongFlowStart failed");
    expect(
      await finishPasskeyAuthentication(
        {
          signedChallengeCookie: wrongFlowStart.signedChallengeCookie,
          response: {
            id: "c_longname",
            rawId: "c_longname",
            type: "public-key",
          } as unknown as AuthenticationResponseJSON,
        },
        pkAuthMeta,
        deps,
      ),
    ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });

    // Cross-user credential swap blocked when mfaChallenge belongs to u_adm2
    const admCh = "adminmfachallengetoken012345";
    await deps.db
      .collection("mfa_challenges")
      .doc(hashTokenSha256(admCh))
      .set({
        challengeHash: hashTokenSha256(admCh),
        uid: "u_adm2",
        uaHash: pkAuthMeta.uaHash,
        attempts: 0,
        expiresAt: new Date(clock.ms + 60_000).toISOString(),
        consumedAt: null,
      });
    const boundAuth = await startPasskeyAuthentication(
      { mfaChallengeToken: admCh },
      pkAuthMeta,
      deps,
    );
    if (!boundAuth.ok) throw new Error("boundAuth failed");
    expect(
      await finishPasskeyAuthentication(
        {
          signedChallengeCookie: boundAuth.signedChallengeCookie,
          response: {
            id: "c_longname",
            rawId: "c_longname",
            type: "public-key",
          } as unknown as AuthenticationResponseJSON,
        },
        pkAuthMeta,
        deps,
      ),
    ).toEqual({ ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" });

    // verifyImpl throwing on passkey auth + suspended user on passkey auth
    const authThrowStart = await startPasskeyAuthentication({}, pkAuthMeta, deps);
    if (!authThrowStart.ok) throw new Error("authThrowStart failed");
    expect(
      await finishPasskeyAuthentication(
        {
          signedChallengeCookie: authThrowStart.signedChallengeCookie,
          response: {
            id: "c_longname",
            rawId: "c_longname",
            type: "public-key",
          } as unknown as AuthenticationResponseJSON,
        },
        pkAuthMeta,
        deps,
        async () => {
          throw new Error("bad sig");
        },
      ),
    ).toEqual({ ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" });

    await deps.db.collection("users").doc("u_sess").update({ status: "suspended" });
    const authSuspStart = await startPasskeyAuthentication({}, pkAuthMeta, deps);
    if (!authSuspStart.ok) throw new Error("authSuspStart failed");
    expect(
      await finishPasskeyAuthentication(
        {
          signedChallengeCookie: authSuspStart.signedChallengeCookie,
          response: {
            id: "c_longname",
            rawId: "c_longname",
            type: "public-key",
          } as unknown as AuthenticationResponseJSON,
        },
        pkAuthMeta,
        deps,
      ),
    ).toEqual({ ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" });
    await deps.db.collection("users").doc("u_sess").update({ status: "active" });

    // Passkey auth wrong UA & expired challenge
    const authOtherUa = await startPasskeyAuthentication({}, pkAuthMeta, deps);
    if (!authOtherUa.ok) throw new Error("authOtherUa failed");
    expect(
      await finishPasskeyAuthentication(
        {
          signedChallengeCookie: authOtherUa.signedChallengeCookie,
          response: {
            id: "c_longname",
            rawId: "c_longname",
            type: "public-key",
          } as unknown as AuthenticationResponseJSON,
        },
        otherMeta,
        deps,
      ),
    ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });

    // Passkey auth per-IP rate limit (passkeyVerifyIp = 120 under M7)
    const pkRlMeta = makeMeta("203.0.113.83");
    for (let i = 0; i < 120; i++) {
      await finishPasskeyAuthentication(
        {
          signedChallengeCookie: undefined,
          response: {
            id: "c",
            rawId: "c",
            type: "public-key",
          } as unknown as AuthenticationResponseJSON,
        },
        pkRlMeta,
        deps,
      );
    }
    const pkRlBlocked = await finishPasskeyAuthentication(
      {
        signedChallengeCookie: undefined,
        response: {
          id: "c",
          rawId: "c",
          type: "public-key",
        } as unknown as AuthenticationResponseJSON,
      },
      pkRlMeta,
      deps,
    );
    expect(pkRlBlocked.ok).toBe(false);
    if (!pkRlBlocked.ok) {
      expect(pkRlBlocked.status).toBe(429);
    }

    // --- PASSWORD RESET deep boundaries ---
    await deps.db
      .collection("email_index")
      .doc(hmacEmail("dangling@sentineldesk.local", EMAIL_SECRET))
      .set({ uid: "no-such-uid", status: "active", updatedAt: new Date(clock.ms).toISOString() });
    expect(
      await requestPasswordReset(
        { email: "dangling@sentineldesk.local", locale: "en" },
        meta,
        deps,
      ),
    ).toEqual({ ok: true, code: "CHECK_YOUR_EMAIL", outboxId: null });

    expect(
      await confirmPasswordReset(
        { token: "a".repeat(257), newPassword: "Strong-Password-99!" },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    // Expired reset token + wrong-purpose reset token + missing user reset token
    await deps.db
      .collection("auth_tokens")
      .doc(hashTokenSha256("expiredresettok12345"))
      .create({
        uid: "u_sess",
        purpose: "reset_password",
        expiresAt: new Date(clock.ms).toISOString(),
        usedAt: null,
        invalidatedAt: null,
      });
    expect(
      await confirmPasswordReset(
        { token: "expiredresettok12345", newPassword: "Strong-Password-99!" },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    await deps.db
      .collection("auth_tokens")
      .doc(hashTokenSha256("wrongpurposereset123"))
      .create({
        uid: "u_sess",
        purpose: "verify_email",
        expiresAt: new Date(clock.ms + 60_000).toISOString(),
        usedAt: null,
        invalidatedAt: null,
      });
    expect(
      await confirmPasswordReset(
        { token: "wrongpurposereset123", newPassword: "Strong-Password-99!" },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    await deps.db
      .collection("auth_tokens")
      .doc(hashTokenSha256("missinguserreset1234"))
      .create({
        uid: "missing-user-id",
        purpose: "reset_password",
        expiresAt: new Date(clock.ms + 60_000).toISOString(),
        usedAt: null,
        invalidatedAt: null,
      });
    expect(
      await confirmPasswordReset(
        { token: "missinguserreset1234", newPassword: "Strong-Password-99!" },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });
  });

  it("verifies persisted audit metadata, 5-password history cap, stale reset invalidation, login throttle reset, and passkey/MFA DB persistence", async () => {
    const clock = { ms: 1_760_000_040_000 };
    const deps = makeDeps(clock);
    const meta = makeMeta("203.0.113.90", "Chrome/130");

    // 1. Signup in Thai -> verify persisted audit event, workspace, pending index, and /th/ verifyUrl in outbox
    const s = await signupUser(
      {
        email: "audit-check@sentineldesk.local",
        password: "Vault-Matrix-Alpha-1!",
        displayName: "Nicha",
        locale: "th",
      },
      meta,
      deps,
    );
    expect(s.ok).toBe(true);
    const sVerTok = deps.tokens.consumeVerifyToken();
    if (!s.ok || !sVerTok || !s.outboxId) return;

    const uid = Array.from(deps.fake.store.get("users")?.keys() ?? [])[0] as string;
    const signupAudit = Array.from(deps.fake.store.get("audit_logs")?.values() ?? []).find(
      (a) => a.eventType === "auth.signup.created",
    );
    expect(signupAudit).toMatchObject({
      actorUid: uid,
      targetType: "user",
      targetId: uid,
      outcome: "success",
      metadata: { locale: "th" },
    });

    const verified = await verifyEmailToken(
      { token: sVerTok, password: "Vault-Matrix-Alpha-1!" },
      meta,
      deps,
    );
    expect(verified).toEqual({ ok: true, uid });
    expect(
      deps.fake.store
        .get("email_index")
        ?.get(hmacEmail("audit-check@sentineldesk.local", EMAIL_SECRET))?.status,
    ).toBe("active");
    const verifyAudit = Array.from(deps.fake.store.get("audit_logs")?.values() ?? []).find(
      (a) => a.eventType === "auth.email.verified",
    );
    expect(verifyAudit).toMatchObject({
      actorUid: uid,
      targetType: "user",
      targetId: uid,
      outcome: "success",
    });

    // 2. Login fail streak + exponential lockout (>10 failures) + recovery clears failedCount & lockedUntil
    for (let i = 0; i < 2; i++) {
      await loginWithPassword(
        { email: "audit-check@sentineldesk.local", password: "Wrong-Password-Attempt-1!" },
        meta,
        deps,
      );
    }
    const throttleBefore = Array.from(deps.fake.store.get("login_throttle")?.values() ?? [])[0];
    expect(throttleBefore?.failedCount).toBe(2);
    expect(throttleBefore?.totalHistoricalFailures).toBe(2);

    const okSetupLogin = await loginWithPassword(
      { email: "audit-check@sentineldesk.local", password: "Vault-Matrix-Alpha-1!" },
      meta,
      deps,
    );
    expect(okSetupLogin.ok && okSetupLogin.nextStep === "mfa_setup").toBe(true);
    const throttleAfter = Array.from(deps.fake.store.get("login_throttle")?.values() ?? [])[0];
    expect(throttleAfter?.failedCount).toBe(0);
    expect(throttleAfter?.lockedUntil).toBeNull();
    expect(
      Array.from(deps.fake.store.get("audit_logs")?.values() ?? []).some(
        (a) => a.eventType === "auth.login.mfa_setup_required" && a.actorUid === uid,
      ),
    ).toBe(true);

    // 3. TOTP setup persists totpLastAcceptedStep, totpUsedHashes, mfa_changed_alert outbox, and signed auth.mfa.totp_enabled audit
    const totpSetup = await startTotpSetup({ uid, email: "audit-check@sentineldesk.local" }, deps);
    if (!totpSetup.ok) throw new Error("totpSetup failed");
    const totpCode = new OTPAuth.TOTP({
      issuer: "SentinelDesk",
      algorithm: "SHA1",
      digits: 6,
      period: 30,
      secret: OTPAuth.Secret.fromBase32(totpSetup.secretBase32),
    }).generate({ timestamp: clock.ms });
    const totpConf = await confirmTotpSetup(
      { uid, setupToken: totpSetup.setupToken, code: totpCode, issueSession: true },
      meta,
      deps,
    );
    expect(totpConf.ok).toBe(true);
    if (!totpConf.ok) return;

    const userAfterTotp = deps.fake.store.get("users")?.get(uid) as unknown as UserDocument;
    expect(userAfterTotp.mfaEnabled).toBe(true);
    expect(typeof userAfterTotp.totpLastAcceptedStep).toBe("number");
    expect(userAfterTotp.totpUsedHashes?.length).toBe(1);
    expect(userAfterTotp.backupCodeHashes?.length).toBe(10);
    expect(
      Array.from(deps.fake.store.get("email_outbox")?.values() ?? []).some(
        (m) => m.template === "mfa_changed_alert",
      ),
    ).toBe(true);
    expect(
      Array.from(deps.fake.store.get("audit_logs")?.values() ?? []).some(
        (a) =>
          a.eventType === "auth.mfa.totp_enabled" &&
          a.actorUid === uid &&
          typeof a.signature === "string",
      ),
    ).toBe(true);

    // 4. Register Passkey (active session after TOTP -> issueSession: false per P2-01)
    const pkReg = await startPasskeyRegistration(
      { uid, email: "audit-check@sentineldesk.local", displayName: "Nicha" },
      meta,
      deps,
    );
    if (!pkReg.ok) throw new Error("pkReg failed");
    const pkFin = await finishPasskeyRegistration(
      {
        uid,
        signedChallengeCookie: pkReg.signedChallengeCookie,
        response: {
          id: "pk_persist_1",
          rawId: "pk_persist_1",
          type: "public-key",
        } as unknown as RegistrationResponseJSON,
        name: "YubiKey 5",
        issueSession: false,
      },
      meta,
      deps,
      async () => ({
        verified: true,
        registrationInfo: {
          fmt: "none",
          aaguid: "00000000-0000-0000-0000-000000000000",
          credentialType: "public-key",
          attestationObject: new Uint8Array([1]),
          userVerified: true,
          credentialDeviceType: "singleDevice",
          credentialBackedUp: false,
          origin: "http://localhost:3000",
          rpID: "localhost",
          credential: {
            id: "pk_persist_1",
            publicKey: new Uint8Array(32).fill(9),
            counter: 2,
            transports: ["usb"],
          },
        },
      }),
    );
    expect(pkFin.ok).toBe(true);
    const pkDoc = deps.fake.store.get("passkeys")?.get(hashTokenSha256("pk_persist_1"));
    expect(pkDoc).toMatchObject({
      uid,
      name: "YubiKey 5",
      counter: 2,
      deviceType: "singleDevice",
      backedUp: false,
    });
    expect(
      Array.from(deps.fake.store.get("audit_logs")?.values() ?? []).some(
        (a) =>
          a.eventType === "auth.mfa.passkey_registered" &&
          a.targetId === hashTokenSha256("pk_persist_1") &&
          typeof a.signature === "string",
      ),
    ).toBe(true);

    // Login -> mfa_verify shows totp:true, passkey:true, backup:true; invalid backup logs auth.mfa.verify_failed; passkey login consumes mfa_challenge & updates counter 2 -> 3
    const loginMfa = await loginWithPassword(
      { email: "audit-check@sentineldesk.local", password: "Vault-Matrix-Alpha-1!" },
      meta,
      deps,
    );
    expect(loginMfa.ok && loginMfa.nextStep === "mfa_verify").toBe(true);
    if (!loginMfa.ok || loginMfa.nextStep !== "mfa_verify") return;
    expect(loginMfa.availableMethods).toEqual({ totp: true, passkey: true, backup: true });

    const badBackup = await verifyMfaChallenge(
      { challengeToken: loginMfa.challengeToken, method: "backup", code: "AAAA-BBBB-CCCC-DDDD" },
      meta,
      deps,
    );
    expect(badBackup).toEqual({ ok: false, status: 401, code: "INVALID_MFA_CODE" });
    expect(
      Array.from(deps.fake.store.get("audit_logs")?.values() ?? []).some(
        (a) =>
          a.eventType === "auth.mfa.verify_failed" && a.actorUid === null && a.targetId === uid,
      ),
    ).toBe(true);

    const pkLoginStart = await startPasskeyAuthentication(
      { mfaChallengeToken: loginMfa.challengeToken },
      meta,
      deps,
    );
    if (!pkLoginStart.ok) throw new Error("pkLoginStart failed");
    expect(pkLoginStart.options.allowCredentials).toEqual([
      { id: "pk_persist_1", transports: ["usb"], type: "public-key" },
    ]);
    const pkLoginOk = await finishPasskeyAuthentication(
      {
        signedChallengeCookie: pkLoginStart.signedChallengeCookie,
        response: {
          id: "pk_persist_1",
          rawId: "pk_persist_1",
          type: "public-key",
        } as unknown as AuthenticationResponseJSON,
      },
      meta,
      deps,
      async () => ({
        verified: true,
        authenticationInfo: {
          credentialID: "pk_persist_1",
          newCounter: 3,
          userVerified: true,
          credentialDeviceType: "singleDevice",
          credentialBackedUp: false,
          origin: "http://localhost:3000",
          rpID: "localhost",
        },
      }),
    );
    expect(pkLoginOk.ok).toBe(true);
    expect(deps.fake.store.get("passkeys")?.get(hashTokenSha256("pk_persist_1"))?.counter).toBe(3);
    const mfaChAfter = deps.fake.store
      .get("mfa_challenges")
      ?.get(hashTokenSha256(loginMfa.challengeToken));
    expect(mfaChAfter?.consumedAt).not.toBeNull();
    expect(
      Array.from(deps.fake.store.get("audit_logs")?.values() ?? []).some(
        (a) => a.eventType === "auth.mfa.passkey_verified" && a.actorUid === uid,
      ),
    ).toBe(true);

    // 5. Multiple password resets verify 5-password history cap + stale invalidation + signed auth.password.reset audit
    const passwords = [
      "Persist-Password-Beta-2!",
      "Persist-Password-Gamma-3!",
      "Persist-Password-Delta-4!",
      "Persist-Password-Epsil-5!",
    ];
    for (let i = 0; i < passwords.length; i++) {
      const rMeta = makeMeta(`203.0.113.${91 + i}`);
      const rReq = await requestPasswordReset(
        { email: "audit-check@sentineldesk.local", locale: "en" },
        rMeta,
        deps,
      );
      const rTok = deps.tokens.consumeResetToken() ?? "";
      expect(rReq.ok && rTok).toBeTruthy();
      const rConf = await confirmPasswordReset(
        { token: rTok, newPassword: passwords[i] as string },
        rMeta,
        deps,
      );
      expect(rConf.ok).toBe(true);
    }

    // Now history has all 5 passwords (Alpha + Beta + Gamma + Delta + Epsil): reusing Alpha (5th) MUST fail!
    const rCheck = await requestPasswordReset(
      { email: "audit-check@sentineldesk.local", locale: "en" },
      makeMeta("203.0.113.98"),
      deps,
    );
    const rCheckTok = deps.tokens.consumeResetToken() ?? "";
    expect(rCheck.ok && rCheckTok).toBeTruthy();
    expect(
      await confirmPasswordReset(
        {
          token: rCheckTok,
          newPassword: "Vault-Matrix-Alpha-1!",
        },
        makeMeta("203.0.113.98"),
        deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "PASSWORD_REUSED" });

    // Adding a 6th password rotates history cap to 5, then Alpha is evicted and allowed on next reset
    const r6 = await confirmPasswordReset(
      {
        token: rCheckTok,
        newPassword: "Persist-Password-Zeta-6!",
      },
      makeMeta("203.0.113.98"),
      deps,
    );
    expect(r6.ok).toBe(true);
    const userAfter6 = deps.fake.store.get("users")?.get(uid) as unknown as UserDocument;
    expect(userAfter6.passwordHistory).toHaveLength(5);
    expect(
      Array.from(deps.fake.store.get("audit_logs")?.values() ?? []).some(
        (a) =>
          a.eventType === "auth.password.reset" &&
          a.actorUid === uid &&
          typeof a.signature === "string",
      ),
    ).toBe(true);
  });

  it("kills deep password-reset & passkey boundary, outbox-payload, stale-token, and counter-equality mutants", async () => {
    const clock = { ms: Date.parse("2025-11-10T08:00:00.000Z") };
    const deps = makeDeps(clock);
    const meta = makeMeta("203.0.113.109");

    const s = await signupUser(
      {
        email: "deepreset@sentineldesk.test",
        password: "Deep-Reset-Init-1!",
        displayName: "Deep Resetter",
        locale: "th",
      },
      meta,
      deps,
    );
    expect(s.ok).toBe(true);
    const deepVerTok = deps.tokens.consumeVerifyToken();
    if (!s.ok || !deepVerTok) throw new Error("signup failed");
    const v = await verifyEmailToken(
      { token: deepVerTok, password: "Deep-Reset-Init-1!" },
      meta,
      deps,
    );
    expect(v.ok).toBe(true);
    if (!v.ok) throw new Error("verify failed");
    const uid = v.uid;

    // Seed pre-existing used + invalidated + open reset tokens to verify requestPasswordReset ONLY invalidates open ones
    const usedHash = hashTokenSha256("already-used-token-1234567890");
    const invHash = hashTokenSha256("already-inv-token-1234567890");
    const openHash = hashTokenSha256("still-open-token-1234567890");
    const prevInvAt = "2025-11-01T00:00:00.000Z";
    const tokensMap = deps.fake.store.get("auth_tokens") as Map<string, Record<string, unknown>>;
    tokensMap.set(usedHash, {
      uid,
      purpose: "reset_password",
      expiresAt: new Date(clock.ms + 600_000).toISOString(),
      usedAt: "2025-11-01T01:00:00.000Z",
      invalidatedAt: null,
    });
    tokensMap.set(invHash, {
      uid,
      purpose: "reset_password",
      expiresAt: new Date(clock.ms + 600_000).toISOString(),
      usedAt: null,
      invalidatedAt: prevInvAt,
    });
    tokensMap.set(openHash, {
      uid,
      purpose: "reset_password",
      expiresAt: new Date(clock.ms + 600_000).toISOString(),
      usedAt: null,
      invalidatedAt: null,
    });
    // Track openHash as the user's activeResetTokenHash (P2-11 atomic O(1) stale-token rotation)
    await deps.db.collection("users").doc(uid).update({ activeResetTokenHash: openHash });

    const req1 = await requestPasswordReset(
      { email: "deepreset@sentineldesk.test", locale: "th" },
      meta,
      deps,
    );
    const req1ResetTok = deps.tokens.consumeResetToken();
    expect(req1.ok).toBe(true);
    if (!req1.ok || !req1ResetTok || !req1.outboxId) throw new Error("req1 failed");

    // Existing used token stays un-invalidated, already-invalidated keeps its timestamp, open token gets invalidated
    expect(tokensMap.get(usedHash)?.invalidatedAt).toBeNull();
    expect(tokensMap.get(invHash)?.invalidatedAt).toBe(prevInvAt);
    expect(tokensMap.get(openHash)?.invalidatedAt).toBe(new Date(clock.ms).toISOString());

    // Decrypt reset_password outbox and verify exact URL, locale, template, displayName
    const outboxRow = deps.fake.store.get("email_outbox")?.get(req1.outboxId) as {
      toEmail: string;
      template: string;
      payloadEnc: EnvelopeCiphertext;
    };
    expect(outboxRow.template).toBe("reset_password");
    expect(outboxRow.toEmail).toBe("deepreset@sentineldesk.test");
    const resetPlain = JSON.parse(
      await decryptEnvelope(outboxRow.payloadEnc, buildOutboxAad(req1.outboxId), deps.kms),
    ) as { locale: string; payload: { resetUrl: string; displayName: string } };
    expect(resetPlain.locale).toBe("th");
    expect(resetPlain.payload.displayName).toBe("Deep Resetter");
    expect(resetPlain.payload.resetUrl).toBe(
      `http://localhost:3000/th/auth/reset-password#token=${encodeURIComponent(req1ResetTok)}`,
    );

    // Verify audit log for reset_requested
    const reqAudit = Array.from(deps.fake.store.get("audit_logs")?.values() ?? []).find(
      (a) => a.eventType === "auth.password.reset_requested" && a.actorUid === uid,
    );
    expect(reqAudit).toBeDefined();
    expect(reqAudit?.targetType).toBe("user");
    expect(reqAudit?.targetId).toBe(uid);
    expect(reqAudit?.outcome).toBe("success");

    // Token length boundary checks: 15 (too short) and 257 (too long) reject before DB lookup;
    // exact 16 and exact 256 pass length gate and work when present in DB
    expect(
      await confirmPasswordReset(
        { token: "a".repeat(15), newPassword: "Deep-Reset-Next-2!" },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });
    expect(
      await confirmPasswordReset(
        { token: "a".repeat(257), newPassword: "Deep-Reset-Next-2!" },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    // Seed exact-length 16 & 256 tokens with edge failure modes:
    // wrong purpose, already used, already invalidated, NaN expiresAt, exact expiresMs === nowMs
    const tok16 = "b".repeat(16);
    const tok16Hash = hashTokenSha256(tok16);
    tokensMap.set(tok16Hash, {
      uid,
      purpose: "verify_email",
      expiresAt: new Date(clock.ms + 600_000).toISOString(),
      usedAt: null,
      invalidatedAt: null,
    });
    expect(
      await confirmPasswordReset({ token: tok16, newPassword: "Deep-Reset-Next-2!" }, meta, deps),
    ).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    tokensMap.set(tok16Hash, {
      uid,
      purpose: "reset_password",
      expiresAt: new Date(clock.ms + 600_000).toISOString(),
      usedAt: new Date(clock.ms - 1000).toISOString(),
      invalidatedAt: null,
    });
    expect(
      await confirmPasswordReset({ token: tok16, newPassword: "Deep-Reset-Next-2!" }, meta, deps),
    ).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    tokensMap.set(tok16Hash, {
      uid,
      purpose: "reset_password",
      expiresAt: new Date(clock.ms + 600_000).toISOString(),
      usedAt: null,
      invalidatedAt: new Date(clock.ms - 1000).toISOString(),
    });
    expect(
      await confirmPasswordReset({ token: tok16, newPassword: "Deep-Reset-Next-2!" }, meta, deps),
    ).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    tokensMap.set(tok16Hash, {
      uid,
      purpose: "reset_password",
      expiresAt: "not-a-timestamp",
      usedAt: null,
      invalidatedAt: null,
    });
    expect(
      await confirmPasswordReset({ token: tok16, newPassword: "Deep-Reset-Next-2!" }, meta, deps),
    ).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    tokensMap.set(tok16Hash, {
      uid,
      purpose: "reset_password",
      expiresAt: new Date(clock.ms).toISOString(),
      usedAt: null,
      invalidatedAt: null,
    });
    expect(
      await confirmPasswordReset({ token: tok16, newPassword: "Deep-Reset-Next-2!" }, meta, deps),
    ).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    // Valid exact 16-char token with weak password containing displayName rejects with WEAK_PASSWORD (proves length 16 passed!)
    const userRow = deps.fake.store.get("users")?.get(uid) as Record<string, unknown>;
    const req1Hash = hashTokenSha256(req1ResetTok);
    tokensMap.set(tok16Hash, {
      uid,
      purpose: "reset_password",
      expiresAt: new Date(clock.ms + 600_000).toISOString(),
      usedAt: null,
      invalidatedAt: null,
    });
    userRow.activeResetTokenHash = tok16Hash;
    const weak16 = await confirmPasswordReset(
      { token: tok16, newPassword: "Deep Resetter 12345!" },
      meta,
      deps,
    );
    expect(weak16.ok).toBe(false);
    if (!weak16.ok) expect(weak16.code).toBe("WEAK_PASSWORD");

    // Exact 256-char token also passes length gate and reaches WEAK_PASSWORD
    const tok256 = "c".repeat(256);
    const tok256Hash = hashTokenSha256(tok256);
    tokensMap.set(tok256Hash, {
      uid,
      purpose: "reset_password",
      expiresAt: new Date(clock.ms + 600_000).toISOString(),
      usedAt: null,
      invalidatedAt: null,
    });
    userRow.activeResetTokenHash = tok256Hash;
    const weak256 = await confirmPasswordReset({ token: tok256, newPassword: "short" }, meta, deps);
    expect(weak256.ok).toBe(false);
    if (!weak256.ok) expect(weak256.code).toBe("WEAK_PASSWORD");

    // Confirm req1 with leading/trailing whitespace -> marks req1 usedAt, clears activeResetTokenHash (P2-11),
    // and previously used/invalidated tokens stay untouched! Also test missing locale fallback to "en".
    userRow.activeResetTokenHash = req1Hash;
    userRow.locale = undefined;
    const c1 = await confirmPasswordReset(
      { token: `  ${req1ResetTok}  `, newPassword: "Deep-Reset-Next-2!" },
      meta,
      deps,
    );
    expect(c1.ok).toBe(true);
    if (!c1.ok) throw new Error("c1 failed");
    expect(tokensMap.get(req1Hash)?.usedAt).toBe(new Date(clock.ms).toISOString());
    expect(tokensMap.get(req1Hash)?.invalidatedAt).toBeNull();
    expect(deps.fake.store.get("users")?.get(uid)?.activeResetTokenHash).toBeNull();
    expect(tokensMap.get(tok16Hash)?.usedAt).toBeNull();
    expect(tokensMap.get(usedHash)?.invalidatedAt).toBeNull();
    expect(tokensMap.get(invHash)?.invalidatedAt).toBe(prevInvAt);

    // Verify password_changed_alert outbox decrypts with locale fallback "en" and displayName
    const alertOutbox = deps.fake.store.get("email_outbox")?.get(c1.alertOutboxId) as {
      template: string;
      payloadEnc: EnvelopeCiphertext;
    };
    expect(alertOutbox.template).toBe("password_changed_alert");
    const alertPlain = JSON.parse(
      await decryptEnvelope(alertOutbox.payloadEnc, buildOutboxAad(c1.alertOutboxId), deps.kms),
    ) as { locale: string; payload: { displayName: string } };
    expect(alertPlain.locale).toBe("en");
    expect(alertPlain.payload.displayName).toBe("Deep Resetter");

    // Rate-limit exhaustion on requestPasswordReset returns 429 RATE_LIMITED with retryAfterSeconds
    const rlMeta = makeMeta("198.51.100.77");
    let rateLimited: Awaited<ReturnType<typeof requestPasswordReset>> | null = null;
    for (let i = 0; i < 12; i += 1) {
      const r = await requestPasswordReset(
        { email: "nobody@sentineldesk.test", locale: "en" },
        rlMeta,
        deps,
      );
      if (!r.ok && r.code === "RATE_LIMITED") {
        rateLimited = r;
        break;
      }
    }
    expect(rateLimited).toMatchObject({ ok: false, status: 429, code: "RATE_LIMITED" });

    // --- Passkey deep boundary mutants ---
    // Register passkey with whitespace name -> trims to "YubiKey Nano", persists outbox & audit
    const regOpts = await startPasskeyRegistration(
      { uid, email: "deepreset@sentineldesk.test", displayName: "Deep Resetter" },
      meta,
      deps,
    );
    if (!regOpts.ok) throw new Error("regOpts failed");
    const fakeCredId = "cred_deep_boundary_1";
    const regDone = await finishPasskeyRegistration(
      {
        uid,
        name: "   YubiKey Nano   ",
        issueSession: false,
        signedChallengeCookie: regOpts.signedChallengeCookie,
        response: { id: fakeCredId } as unknown as RegistrationResponseJSON,
      },
      meta,
      deps,
      (async () => ({
        verified: true,
        registrationInfo: {
          fmt: "none",
          aaguid: "00000000-0000-0000-0000-000000000001",
          credential: {
            id: fakeCredId,
            publicKey: new Uint8Array([1, 2, 3, 4]),
            counter: 5,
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
      })) as Parameters<typeof finishPasskeyRegistration>[3],
    );
    expect(regDone.ok).toBe(true);
    if (!regDone.ok) throw new Error("regDone failed");
    const pkDoc = deps.fake.store.get("passkeys")?.get(regDone.credentialIdHash) as Record<
      string,
      unknown
    >;
    expect(pkDoc.name).toBe("YubiKey Nano");
    expect(pkDoc.counter).toBe(5);
    const pkAlertOutbox = deps.fake.store.get("email_outbox")?.get(regDone.alertOutboxId) as {
      template: string;
      payloadEnc: EnvelopeCiphertext;
    };
    expect(pkAlertOutbox.template).toBe("mfa_changed_alert");
    const pkAlertPlain = JSON.parse(
      await decryptEnvelope(
        pkAlertOutbox.payloadEnc,
        buildOutboxAad(regDone.alertOutboxId),
        deps.kms,
      ),
    ) as { locale: string; payload: { displayName: string } };
    expect(pkAlertPlain.locale).toBe("en");
    expect(pkAlertPlain.payload.displayName).toBe("Deep Resetter");

    const pkAudit = Array.from(deps.fake.store.get("audit_logs")?.values() ?? []).find(
      (a) => a.eventType === "auth.mfa.passkey_registered" && a.actorUid === uid,
    );
    expect(pkAudit?.targetType).toBe("passkey");
    expect(pkAudit?.targetId).toBe(regDone.credentialIdHash);
    expect(pkAudit?.outcome).toBe("success");
    expect(pkAudit?.metadata).toMatchObject({
      deviceType: "singleDevice",
      backedUp: false,
    });

    // finishPasskeyRegistration rejection edges: exact expMs === nowMs, wrong flow, missing challenge doc
    const regBad = await startPasskeyRegistration(
      { uid, email: "deepreset@sentineldesk.test", displayName: "Deep Resetter" },
      meta,
      deps,
    );
    if (!regBad.ok) throw new Error("regBad failed");
    const badChId = verifyWebAuthnChallengeCookie(
      regBad.signedChallengeCookie,
      WEBAUTHN_COOKIE_KEY,
    ) as string;
    const badChHash = hashTokenSha256(badChId);
    const savedRegCh = { ...(tokensMap.get(badChHash) as Record<string, unknown>) };

    // Exact expMs === nowMs -> INVALID_CHALLENGE
    tokensMap.set(badChHash, { ...savedRegCh, expiresAt: new Date(clock.ms).toISOString() });
    expect(
      await finishPasskeyRegistration(
        {
          uid,
          name: "Key",
          issueSession: false,
          signedChallengeCookie: regBad.signedChallengeCookie,
          response: { id: "x" } as unknown as RegistrationResponseJSON,
        },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_CHALLENGE" });

    // Wrong flow -> INVALID_CHALLENGE
    tokensMap.set(badChHash, { ...savedRegCh, flow: "authenticate" });
    expect(
      await finishPasskeyRegistration(
        {
          uid,
          name: "Key",
          issueSession: false,
          signedChallengeCookie: regBad.signedChallengeCookie,
          response: { id: "x" } as unknown as RegistrationResponseJSON,
        },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_CHALLENGE" });

    // Missing challenge doc -> INVALID_CHALLENGE
    tokensMap.delete(badChHash);
    expect(
      await finishPasskeyRegistration(
        {
          uid,
          name: "Key",
          issueSession: false,
          signedChallengeCookie: regBad.signedChallengeCookie,
          response: { id: "x" } as unknown as RegistrationResponseJSON,
        },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_CHALLENGE" });

    // startPasskeyAuthentication with MFA challenge token: expired at exact nowMs or wrong UA MUST fail closed (P2-15)
    const mfaTok = "mfa_passkey_tok_1234567890";
    const mfaHash = hashTokenSha256(mfaTok);
    const mfaMap =
      deps.fake.store.get("mfa_challenges") ?? new Map<string, Record<string, unknown>>();
    deps.fake.store.set("mfa_challenges", mfaMap);
    mfaMap.set(mfaHash, {
      uid,
      uaHash: meta.uaHash,
      expiresAt: new Date(clock.ms).toISOString(),
      consumedAt: null,
      attempts: 0,
    });
    const authExp = await startPasskeyAuthentication(
      { mfaChallengeToken: `  ${mfaTok}  ` },
      meta,
      deps,
    );
    expect(authExp).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });

    // Valid MFA challenge token binds allowCredentials to user's passkey
    mfaMap.set(mfaHash, {
      uid,
      uaHash: meta.uaHash,
      expiresAt: new Date(clock.ms + 60_000).toISOString(),
      consumedAt: null,
      attempts: 0,
    });
    const authBound = await startPasskeyAuthentication(
      { mfaChallengeToken: `  ${mfaTok}  ` },
      meta,
      deps,
    );
    expect(authBound.ok).toBe(true);
    if (!authBound.ok) throw new Error("authBound failed");
    expect(authBound.options.allowCredentials).toHaveLength(1);

    // Wrong UA fails closed (never degrades to discoverable login)
    const authWrongUa = await startPasskeyAuthentication(
      { mfaChallengeToken: mfaTok },
      makeMeta("203.0.113.109", "DifferentAgent/9.0"),
      deps,
    );
    expect(authWrongUa).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });

    // finishPasskeyAuthentication: equal hardware counter (newCounter === passkey.counter === 5) MUST fail PASSKEY_COUNTER_ANOMALY!
    const authOptsEq = await startPasskeyAuthentication({}, meta, deps);
    if (!authOptsEq.ok) throw new Error("authOptsEq failed");
    const eqRes = await finishPasskeyAuthentication(
      {
        signedChallengeCookie: authOptsEq.signedChallengeCookie,
        response: { id: fakeCredId } as unknown as AuthenticationResponseJSON,
      },
      meta,
      deps,
      (async () => ({
        verified: true,
        authenticationInfo: {
          credentialID: fakeCredId,
          newCounter: 5,
          userVerified: true,
          credentialDeviceType: "singleDevice",
          credentialBackedUp: false,
          origin: "http://localhost:3000",
          rpID: "localhost",
        },
      })) as Parameters<typeof finishPasskeyAuthentication>[3],
    );
    expect(eqRes).toEqual({ ok: false, status: 401, code: "PASSKEY_COUNTER_ANOMALY" });
    const anomAudit = Array.from(deps.fake.store.get("audit_logs")?.values() ?? []).find(
      (a) => a.eventType === "auth.mfa.passkey_counter_anomaly" && a.actorUid === uid,
    );
    expect(anomAudit?.outcome).toBe("denied");
    expect(anomAudit?.targetType).toBe("passkey");
    expect(anomAudit?.targetId).toBe(regDone.credentialIdHash);

    // finishPasskeyAuthentication: exact expMs === nowMs -> INVALID_CHALLENGE (stateless sealed cookie TTL = 5m)
    const authOptsExp = await startPasskeyAuthentication({}, meta, deps);
    if (!authOptsExp.ok) throw new Error("authOptsExp failed");
    const savedClockBeforeExp = clock.ms;
    clock.ms = savedClockBeforeExp + 5 * 60_000;
    expect(
      await finishPasskeyAuthentication(
        {
          signedChallengeCookie: authOptsExp.signedChallengeCookie,
          response: { id: fakeCredId } as unknown as AuthenticationResponseJSON,
        },
        meta,
        deps,
      ),
    ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });
    clock.ms = savedClockBeforeExp;

    // finishPasskeyAuthentication: unverified or !mfaEnabled user -> 401 PASSKEY_VERIFICATION_FAILED
    const authOptsInactive = await startPasskeyAuthentication({}, meta, deps);
    if (!authOptsInactive.ok) throw new Error("authOptsInactive failed");
    const userObj = deps.fake.store.get("users")?.get(uid) as Record<string, unknown>;
    userObj.emailVerified = false;
    expect(
      await finishPasskeyAuthentication(
        {
          signedChallengeCookie: authOptsInactive.signedChallengeCookie,
          response: { id: fakeCredId } as unknown as AuthenticationResponseJSON,
        },
        meta,
        deps,
        (async () => ({
          verified: true,
          authenticationInfo: {
            credentialID: fakeCredId,
            newCounter: 6,
            userVerified: true,
            credentialDeviceType: "singleDevice",
            credentialBackedUp: false,
            origin: "http://localhost:3000",
            rpID: "localhost",
          },
        })) as Parameters<typeof finishPasskeyAuthentication>[3],
      ),
    ).toEqual({ ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" });

    // Re-enable emailVerified, disable mfaEnabled -> 401 PASSKEY_VERIFICATION_FAILED
    userObj.emailVerified = true;
    userObj.mfaEnabled = false;
    const authOptsNoMfa = await startPasskeyAuthentication({}, meta, deps);
    if (!authOptsNoMfa.ok) throw new Error("authOptsNoMfa failed");
    expect(
      await finishPasskeyAuthentication(
        {
          signedChallengeCookie: authOptsNoMfa.signedChallengeCookie,
          response: { id: fakeCredId } as unknown as AuthenticationResponseJSON,
        },
        meta,
        deps,
        (async () => ({
          verified: true,
          authenticationInfo: {
            credentialID: fakeCredId,
            newCounter: 6,
            userVerified: true,
            credentialDeviceType: "singleDevice",
            credentialBackedUp: false,
            origin: "http://localhost:3000",
            rpID: "localhost",
          },
        })) as Parameters<typeof finishPasskeyAuthentication>[3],
      ),
    ).toEqual({ ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" });
  });
});
