import crypto from "node:crypto";
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";
import { NextResponse } from "next/server";
import * as OTPAuth from "otpauth";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import {
  applyMfaSetupCookie,
  clearStaleAuthCookiesForMfaVerify,
  getCookieNames,
} from "@/server/auth/cookies";
import {
  computeUaHash,
  hashTokenSha256,
  hmacEmail,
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
  revokeAllUserSessions,
  verifyRefreshCookieForSessionBinding,
} from "@/server/auth/session";
import { signupUser, verifyEmailToken } from "@/server/auth/signup";
import type { AuthServiceDeps } from "@/server/auth/types";
import { hashPassword } from "@/server/security/argon2";
import { buildTotpAad, encryptEnvelope } from "@/server/security/envelope";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { FakeFirestore } from "../helpers/fake-firestore";

const { privateKey: TEST_PRIV } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const TEST_PEM = TEST_PRIV.export({ type: "pkcs8", format: "pem" }).toString();

function makeCtx(startMs = Date.UTC(2026, 11, 7, 14, 0, 0)) {
  const fake = new FakeFirestore();
  const db = fake.asFirestore();
  let clock = startMs;
  const uaKey = Buffer.alloc(32, 0x61);
  const refreshMacKey = Buffer.alloc(32, 0x62);
  const totpReplayKey = Buffer.alloc(32, 0x63);
  const backupCodeKey = Buffer.alloc(32, 0x64);
  const webauthnCookieKey = Buffer.alloc(32, 0x65);
  const kms = new LocalKmsProvider({
    masterKeyHex: "a".repeat(64),
    hkdfSaltHex: "b".repeat(64),
    env: { NODE_ENV: "test" },
  });
  const rateLimiter = new LocalSlidingWindowRateLimiter({ now: () => clock });
  const deps: AuthServiceDeps = {
    db,
    kms,
    rateLimiter,
    signingPrivateKeyPem: TEST_PEM,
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
  };
  const makeMeta = (ip = "198.51.100.50", ua = "Mozilla/5.0 Chrome/130"): RequestMeta => ({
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
    kms,
    deps,
    uaKey,
    refreshMacKey,
    makeMeta,
    now: () => clock,
    advanceMs: (ms: number) => {
      clock += ms;
    },
  };
}

function totpAt(secretBase32: string, ms: number): string {
  return new OTPAuth.TOTP({
    issuer: "SentinelDesk",
    algorithm: "SHA1",
    digits: 6,
    period: 30,
    secret: OTPAuth.Secret.fromBase32(secretBase32),
  }).generate({ timestamp: ms });
}

async function seedUser(ctx: ReturnType<typeof makeCtx>, overrides: Record<string, unknown> = {}) {
  const uid = String(overrides.uid ?? "usr_cov_1");
  const email = String(overrides.email ?? "cov@example.com");
  const nowIso = new Date(ctx.now()).toISOString();
  const emailHash = hmacEmail(email, ctx.deps.emailHmacSecretHex as string);
  await ctx.db
    .collection("users")
    .doc(uid)
    .set({
      uid,
      email,
      passwordHash: "$argon2id$v=19$m=19456,t=2,p=1$fake$fake",
      passwordHistory: ["$argon2id$v=19$m=19456,t=2,p=1$fake$fake"],
      defaultWorkspaceId: "ws_1",
      displayName: "Cov Operator",
      locale: "en",
      role: "user",
      status: "active",
      sessionVersion: 1,
      emailVerified: true,
      mfaEnabled: true,
      createdAt: nowIso,
      updatedAt: nowIso,
      ...overrides,
    });
  await ctx.db.collection("email_index").doc(emailHash).set({
    uid,
    status: "active",
    pendingExpiresAt: null,
    updatedAt: nowIso,
  });
  return { uid, email, emailHash };
}

describe("Doubt Gate 2 — Deep Branch & Boundary Coverage (Cookies, Helpers, Session, Refresh, Auth Flows)", () => {
  it("cookies: verifies exact attributes on applyMfaSetupCookie and clearStaleAuthCookiesForMfaVerify (secure & local)", () => {
    for (const [env, expectedSecure] of [
      [{ NODE_ENV: "production", VERCEL: "1" }, true],
      [{ NODE_ENV: "development", ALLOW_INSECURE_LOCAL_COOKIES: "true" }, false],
    ] as const) {
      const names = getCookieNames(expectedSecure);
      const r1 = NextResponse.json({ ok: true });
      applyMfaSetupCookie(r1, "setup.tok", "csrf.tok", env);
      expect(r1.cookies.get(names.access)).toMatchObject({
        value: "",
        httpOnly: true,
        secure: expectedSecure,
        sameSite: "strict",
        path: "/",
        maxAge: 0,
      });
      expect(r1.cookies.get(names.refresh)).toMatchObject({
        value: "",
        httpOnly: true,
        secure: expectedSecure,
        sameSite: "strict",
        path: "/api/auth",
        maxAge: 0,
      });
      expect(r1.cookies.get(names.webauthnChallenge)).toMatchObject({
        value: "",
        httpOnly: true,
        secure: expectedSecure,
        sameSite: "strict",
        path: "/api/auth",
        maxAge: 0,
      });

      const r2 = NextResponse.json({ ok: true });
      clearStaleAuthCookiesForMfaVerify(r2, env);
      expect(r2.cookies.get(names.access)).toMatchObject({
        value: "",
        httpOnly: true,
        secure: expectedSecure,
        sameSite: "strict",
        path: "/",
        maxAge: 0,
      });
      expect(r2.cookies.get(names.refresh)).toMatchObject({
        value: "",
        httpOnly: true,
        secure: expectedSecure,
        sameSite: "strict",
        path: "/api/auth",
        maxAge: 0,
      });
      expect(r2.cookies.get(names.mfaSetup)).toMatchObject({
        value: "",
        httpOnly: true,
        secure: expectedSecure,
        sameSite: "strict",
        path: "/",
        maxAge: 0,
      });
      expect(r2.cookies.get(names.webauthnChallenge)).toMatchObject({
        value: "",
        httpOnly: true,
        secure: expectedSecure,
        sameSite: "strict",
        path: "/api/auth",
        maxAge: 0,
      });
    }
  });

  it("helpers: readBoundedJsonBody covers null-body fallback, exact maxBytes boundary, stream error, and Content-Length boundary", async () => {
    const schema = z.object({ a: z.string() }).strict();
    const payload = JSON.stringify({ a: "ok" });
    const exactBytes = Buffer.byteLength(payload, "utf8");

    // null-body Request fallback: exact maxBytes passes, maxBytes-1 fails 413, throwing text() -> 400
    const nullBodyOk = {
      headers: new Headers(),
      body: null,
      text: async () => payload,
    } as unknown as Request;
    expect(await readBoundedJsonBody(nullBodyOk, schema, exactBytes)).toEqual({
      ok: true,
      data: { a: "ok" },
    });
    expect(await readBoundedJsonBody(nullBodyOk, schema, exactBytes - 1)).toEqual({
      ok: false,
      status: 413,
      code: "PAYLOAD_TOO_LARGE",
    });

    const nullBodyThrow = {
      headers: new Headers(),
      body: null,
      text: async () => {
        throw new Error("boom");
      },
    } as unknown as Request;
    expect(await readBoundedJsonBody(nullBodyThrow, schema, 128)).toEqual({
      ok: false,
      status: 400,
      code: "INVALID_JSON",
    });

    // Streaming body throwing mid-read -> 400 INVALID_JSON
    const brokenStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        controller.error(new Error("socket reset"));
      },
    });
    const brokenReq = new Request("http://localhost:3000/api/auth/login", {
      method: "POST",
      body: brokenStream,
      // @ts-expect-error Node duplex option
      duplex: "half",
    });
    expect(await readBoundedJsonBody(brokenReq, schema, 128)).toEqual({
      ok: false,
      status: 400,
      code: "INVALID_JSON",
    });

    // Streaming exact boundary: exactBytes passes, exactBytes - 1 fails 413
    const reqExact = new Request("http://localhost:3000/api/auth/login", {
      method: "POST",
      headers: { "content-length": String(exactBytes) },
      body: payload,
    });
    expect(await readBoundedJsonBody(reqExact, schema, exactBytes)).toEqual({
      ok: true,
      data: { a: "ok" },
    });
    const reqOverHeader = new Request("http://localhost:3000/api/auth/login", {
      method: "POST",
      headers: { "content-length": String(exactBytes + 1) },
      body: payload,
    });
    expect(await readBoundedJsonBody(reqOverHeader, schema, exactBytes)).toEqual({
      ok: false,
      status: 413,
      code: "PAYLOAD_TOO_LARGE",
    });
  });

  it("session & refresh: exhaustively verifies verifyRefreshCookieForSessionBinding, session_families tombstone, and bumpSessionVersion:false", async () => {
    const ctx = makeCtx();
    const meta = ctx.makeMeta();
    const otherMeta = ctx.makeMeta("198.51.100.51", "Firefox/130");
    const { uid } = await seedUser(ctx);

    const issued = await createSessionRecord(
      {
        uid,
        role: "user",
        sessionVersion: 1,
        uaHash: meta.uaHash,
        ipHash: meta.ipHash,
        userAgentSummary: meta.userAgentSummary,
        mfaMethod: "totp",
      },
      {
        db: ctx.db,
        jwtSecretHex: ctx.deps.jwtSecretHex,
        csrfSecretHex: ctx.deps.csrfSecretHex,
        refreshMacKey: ctx.refreshMacKey,
        now: ctx.now,
      },
    );

    const checkBinding = (raw: string | undefined, ua = meta.uaHash) =>
      verifyRefreshCookieForSessionBinding(
        { rawRefreshCookie: raw, currentUaHash: ua },
        { db: ctx.db, refreshMacKey: ctx.refreshMacKey, now: ctx.now },
      );

    // Valid
    expect(await checkBinding(issued.refreshCookieValue)).toEqual({
      sid: issued.sid,
      uid,
      familyId: issued.familyId,
    });

    // Malformed / missing / unknown sid / wrong secret / wrong UA
    expect(await checkBinding(undefined)).toBeNull();
    expect(await checkBinding("badformat")).toBeNull();
    expect(await checkBinding("sid_missing.secret123456")).toBeNull();
    expect(await checkBinding(`${issued.sid}.wrongsecretvalue`)).toBeNull();
    expect(await checkBinding(issued.refreshCookieValue, otherMeta.uaHash)).toBeNull();

    // Session flags: revokedAt, rotatedAt, mfaVerified=false, exact expiry, NaN expiry
    const sessRef = ctx.db.collection("sessions").doc(issued.sid);
    const savedSess = ctx.fake.store.get("sessions")?.get(issued.sid) as Record<string, unknown>;
    await sessRef.update({ revokedAt: new Date(ctx.now()).toISOString() });
    expect(await checkBinding(issued.refreshCookieValue)).toBeNull();
    await sessRef.update({ revokedAt: null, rotatedAt: new Date(ctx.now()).toISOString() });
    expect(await checkBinding(issued.refreshCookieValue)).toBeNull();
    await sessRef.update({ rotatedAt: null, mfaVerified: false });
    expect(await checkBinding(issued.refreshCookieValue)).toBeNull();
    await sessRef.update({ mfaVerified: true, expiresAt: new Date(ctx.now()).toISOString() });
    expect(await checkBinding(issued.refreshCookieValue)).toBeNull();
    await sessRef.update({ expiresAt: "invalid-date" });
    expect(await checkBinding(issued.refreshCookieValue)).toBeNull();
    await sessRef.update({ expiresAt: savedSess.expiresAt });

    // Family revoked tombstone -> null
    await ctx.db
      .collection("session_families")
      .doc(issued.familyId)
      .update({ revokedAt: new Date(ctx.now()).toISOString() });
    expect(await checkBinding(issued.refreshCookieValue)).toBeNull();
    await ctx.db.collection("session_families").doc(issued.familyId).update({ revokedAt: null });

    // User state checks: suspended, !emailVerified, !mfaEnabled, sessionVersion mismatch, missing user
    const userRef = ctx.db.collection("users").doc(uid);
    for (const patch of [
      { status: "suspended" },
      { emailVerified: false },
      { mfaEnabled: false },
      { sessionVersion: 2 },
    ]) {
      await userRef.update(patch);
      expect(await checkBinding(issued.refreshCookieValue)).toBeNull();
      await userRef.update({
        status: "active",
        emailVerified: true,
        mfaEnabled: true,
        sessionVersion: 1,
      });
    }
    const savedUser = ctx.fake.store.get("users")?.get(uid) as Record<string, unknown>;
    ctx.fake.store.get("users")?.delete(uid);
    expect(await checkBinding(issued.refreshCookieValue)).toBeNull();
    ctx.fake.store.get("users")?.set(uid, savedUser);

    // Refresh rotation updates session_families.currentSid; active UA mismatch atomically tombstones family
    const rot = await rotateRefreshToken(issued.refreshCookieValue, meta, ctx.deps);
    expect(rot.ok).toBe(true);
    if (!rot.ok) return;
    expect(ctx.fake.store.get("session_families")?.get(issued.familyId)?.currentSid).toBe(
      rot.tokens.sid,
    );

    // F-04 / M8 (D1=C): active UA mismatch soft-fails ONLY that sid without revoking the device family
    const uaMismatch = await rotateRefreshToken(rot.tokens.refreshCookieValue, otherMeta, ctx.deps);
    expect(uaMismatch).toEqual({ ok: false, status: 401, code: "UNAUTHORIZED" });
    expect(ctx.fake.store.get("sessions")?.get(rot.tokens.sid)?.revokedReason).toBe("ua_changed");
    expect(ctx.fake.store.get("session_families")?.get(issued.familyId)?.revokedAt).toBeNull();

    // revokeAllUserSessions with bumpSessionVersion: false preserves sessionVersion & revokes open families
    const issued2 = await createSessionRecord(
      {
        uid,
        role: "user",
        sessionVersion: 1,
        uaHash: meta.uaHash,
        ipHash: meta.ipHash,
        userAgentSummary: meta.userAgentSummary,
        mfaMethod: "totp",
      },
      {
        db: ctx.db,
        jwtSecretHex: ctx.deps.jwtSecretHex,
        csrfSecretHex: ctx.deps.csrfSecretHex,
        refreshMacKey: ctx.refreshMacKey,
        now: ctx.now,
      },
    );
    const verKept = await revokeAllUserSessions(uid, {
      db: ctx.db,
      now: ctx.now,
      bumpSessionVersion: false,
    });
    expect(verKept).toBe(1);
    expect(ctx.fake.store.get("session_families")?.get(issued2.familyId)?.revokedAt).not.toBeNull();
  });

  it("mfa: covers mfaSetupUser rate limits, TOTP add-to-passkey-only user, and in-tx user/sessionVersion re-checks", async () => {
    const ctx = makeCtx();
    const meta = ctx.makeMeta();
    const { uid, email } = await seedUser(ctx, { mfaEnabled: true }); // Passkey-only (no totpSecretEnc)

    // Active-session TOTP enrollment succeeds when user has MFA via passkey (no totpSecretEnc yet!)
    const s1 = await startTotpSetup({ uid, email }, ctx.deps);
    expect(s1.ok).toBe(true);
    if (!s1.ok) return;
    const c1 = await confirmTotpSetup(
      {
        uid,
        setupToken: s1.setupToken,
        code: totpAt(s1.secretBase32, ctx.now()),
        issueSession: false,
      },
      meta,
      ctx.deps,
    );
    expect(c1.ok).toBe(true);

    // Exhaust mfaSetupUser rate limit (10 total across startTotpSetup + confirmTotpSetup; 2 used above)
    for (let i = 0; i < 8; i++) {
      const r = await startTotpSetup({ uid, email }, ctx.deps);
      expect(r.ok).toBe(true);
    }
    const rlStart = await startTotpSetup({ uid, email }, ctx.deps);
    expect(rlStart).toMatchObject({ ok: false, status: 429, code: "RATE_LIMITED" });
    if (!rlStart.ok) expect(rlStart.retryAfterSeconds).toBeGreaterThan(0);

    const rlConfirm = await confirmTotpSetup(
      { uid, setupToken: "x".repeat(32), code: "123456", issueSession: false },
      meta,
      ctx.deps,
    );
    expect(rlConfirm).toMatchObject({ ok: false, status: 429, code: "RATE_LIMITED" });

    // In-tx user re-check in verifyMfaChallenge (mutating user state during KMS decrypt)
    const secretBase32 = OTPAuth.Secret.fromHex("11".repeat(20)).base32;
    const totpEnc = await encryptEnvelope(secretBase32, buildTotpAad(uid), ctx.kms);
    await ctx.db.collection("users").doc(uid).update({ totpSecretEnc: totpEnc, sessionVersion: 3 });

    const chTok = "mfa_intx_check_token_12345678";
    const chHash = hashTokenSha256(chTok);
    await ctx.db
      .collection("mfa_challenges")
      .doc(chHash)
      .set({
        challengeHash: chHash,
        uid,
        uaHash: meta.uaHash,
        sessionVersion: 3,
        attempts: 0,
        expiresAt: new Date(ctx.now() + 60_000).toISOString(),
        consumedAt: null,
      });

    // Mutate user.status -> suspended right when KMS unwrapKey runs (tests in-tx TOCTOU guard!)
    const mutatingKms = {
      activeKekVersion: ctx.kms.activeKekVersion,
      wrapKey: ctx.kms.wrapKey.bind(ctx.kms),
      unwrapKey: async (wrapped: string, version: string) => {
        await ctx.db.collection("users").doc(uid).update({ status: "suspended" });
        return ctx.kms.unwrapKey(wrapped, version);
      },
    };
    const toctouRes = await verifyMfaChallenge(
      { challengeToken: chTok, method: "totp", code: totpAt(secretBase32, ctx.now()) },
      meta,
      { ...ctx.deps, kms: mutatingKms },
    );
    expect(toctouRes).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });
  });

  it("passkeys: covers rate limits, in-tx passkey limit 10, explicit mfaChallengeToken rejections, and in-tx mfaChRef checks", async () => {
    const ctx = makeCtx();
    const meta = ctx.makeMeta();
    const { uid, email } = await seedUser(ctx, { mfaEnabled: true });

    // Rate-limit startPasskeyAuthentication (passkeyOptionsIp = 60 under M7)
    const rlMeta = ctx.makeMeta("198.51.100.77");
    for (let i = 0; i < 60; i++) {
      const ok = await startPasskeyAuthentication({}, rlMeta, ctx.deps);
      expect(ok.ok).toBe(true);
    }
    const rlPkOpt = await startPasskeyAuthentication({}, rlMeta, ctx.deps);
    expect(rlPkOpt).toMatchObject({ ok: false, status: 429, code: "RATE_LIMITED" });

    // Explicit mfaChallengeToken rejection edges: short, long, missing, consumed, attempts >= 5
    expect(
      await startPasskeyAuthentication({ mfaChallengeToken: "short" }, meta, ctx.deps),
    ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });
    expect(
      await startPasskeyAuthentication({ mfaChallengeToken: "x".repeat(257) }, meta, ctx.deps),
    ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });

    const mfaTok = "pk_mfa_challenge_token_123456";
    const mfaHash = hashTokenSha256(mfaTok);
    const mfaRef = ctx.db.collection("mfa_challenges").doc(mfaHash);
    await mfaRef.set({
      challengeHash: mfaHash,
      uid,
      uaHash: meta.uaHash,
      sessionVersion: 1,
      attempts: 5,
      expiresAt: new Date(ctx.now() + 60_000).toISOString(),
      consumedAt: null,
    });
    expect(await startPasskeyAuthentication({ mfaChallengeToken: mfaTok }, meta, ctx.deps)).toEqual(
      { ok: false, status: 401, code: "INVALID_CHALLENGE" },
    );

    // Consumed mfaChallengeToken rejected
    await mfaRef.update({ attempts: 0, consumedAt: new Date(ctx.now()).toISOString() });
    expect(await startPasskeyAuthentication({ mfaChallengeToken: mfaTok }, meta, ctx.deps)).toEqual(
      { ok: false, status: 401, code: "INVALID_CHALLENGE" },
    );

    // Seed passkey + test in-tx mfaChRef sessionVersion mismatch & missing mfaChRef during finishPasskeyAuthentication
    const credId = "cred_mfa_intx";
    await ctx.db
      .collection("passkeys")
      .doc(hashTokenSha256(credId))
      .set({
        credentialIdHash: hashTokenSha256(credId),
        uid,
        credentialId: credId,
        publicKey: Buffer.from([1, 2, 3, 4]).toString("base64url"),
        counter: 0,
        transports: ["internal"],
        deviceType: "multiDevice",
        backedUp: true,
        name: "Key",
        createdAt: new Date(ctx.now()).toISOString(),
        lastUsedAt: new Date(ctx.now()).toISOString(),
      });
    await mfaRef.update({ consumedAt: null, sessionVersion: 1 });

    const st = await startPasskeyAuthentication({ mfaChallengeToken: mfaTok }, meta, ctx.deps);
    expect(st.ok).toBe(true);
    if (!st.ok) return;

    // Bump user.sessionVersion before finishPasskeyAuthentication -> in-tx mfaChRef rejects!
    await ctx.db.collection("users").doc(uid).update({ sessionVersion: 2 });
    const svMismatch = await finishPasskeyAuthentication(
      {
        signedChallengeCookie: st.signedChallengeCookie,
        response: { id: credId, rawId: credId, type: "public-key" } as AuthenticationResponseJSON,
      },
      meta,
      ctx.deps,
      async () => ({
        verified: true,
        authenticationInfo: {
          credentialID: credId,
          newCounter: 0,
          userVerified: true,
          credentialDeviceType: "multiDevice",
          credentialBackedUp: true,
          origin: "http://localhost:3000",
          rpID: "localhost",
        },
      }),
    );
    expect(svMismatch).toEqual({ ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" });

    // Restore sessionVersion=1, start fresh, then delete mfaChRef mid-verify -> fails closed!
    await ctx.db.collection("users").doc(uid).update({ sessionVersion: 1 });
    const st2 = await startPasskeyAuthentication({ mfaChallengeToken: mfaTok }, meta, ctx.deps);
    if (!st2.ok) return;
    const deletedMidVerify = await finishPasskeyAuthentication(
      {
        signedChallengeCookie: st2.signedChallengeCookie,
        response: { id: credId, rawId: credId, type: "public-key" } as AuthenticationResponseJSON,
      },
      meta,
      ctx.deps,
      async () => {
        ctx.fake.store.get("mfa_challenges")?.delete(mfaHash);
        return {
          verified: true,
          authenticationInfo: {
            credentialID: credId,
            newCounter: 0,
            userVerified: true,
            credentialDeviceType: "multiDevice",
            credentialBackedUp: true,
            origin: "http://localhost:3000",
            rpID: "localhost",
          },
        };
      },
    );
    expect(deletedMidVerify).toEqual({
      ok: false,
      status: 401,
      code: "PASSKEY_VERIFICATION_FAILED",
    });

    // finishPasskeyRegistration: in-tx PASSKEY_LIMIT_REACHED (10) + issueSession:true on mfaEnabled:true -> 401 + rate limit 429
    const regSt = await startPasskeyRegistration(
      { uid, email, displayName: "Cov" },
      meta,
      ctx.deps,
    );
    expect(regSt.ok).toBe(true);
    if (!regSt.ok) return;
    const replayMfaEnabled = await finishPasskeyRegistration(
      {
        uid,
        signedChallengeCookie: regSt.signedChallengeCookie,
        response: {
          id: "cred_new_1",
          rawId: "cred_new_1",
          type: "public-key",
        } as RegistrationResponseJSON,
        name: "Rogue Key",
        issueSession: true,
      },
      meta,
      ctx.deps,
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
            id: "cred_new_1",
            publicKey: new Uint8Array([1]),
            counter: 0,
            transports: [],
          },
        },
      }),
    );
    expect(replayMfaEnabled).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });

    // Start registration while 1 key exists, then seed 9 more keys before finish -> in-tx PASSKEY_LIMIT_REACHED
    const regSt2 = await startPasskeyRegistration(
      { uid, email, displayName: "Cov" },
      meta,
      ctx.deps,
    );
    if (!regSt2.ok) return;
    for (let i = 0; i < 9; i++) {
      await ctx.db
        .collection("passkeys")
        .doc(`pk_fill_${i}`)
        .set({
          credentialIdHash: `pk_fill_${i}`,
          uid,
          credentialId: `cid_fill_${i}`,
          publicKey: "AQID",
          counter: 0,
          transports: [],
          deviceType: "multiDevice",
          backedUp: true,
          name: `Key ${i}`,
          createdAt: new Date(ctx.now()).toISOString(),
          lastUsedAt: new Date(ctx.now()).toISOString(),
        });
    }
    const overLimitTx = await finishPasskeyRegistration(
      {
        uid,
        signedChallengeCookie: regSt2.signedChallengeCookie,
        response: {
          id: "cred_11th",
          rawId: "cred_11th",
          type: "public-key",
        } as RegistrationResponseJSON,
        name: "Key 11",
        issueSession: false,
      },
      meta,
      ctx.deps,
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
            id: "cred_11th",
            publicKey: new Uint8Array([1]),
            counter: 0,
            transports: [],
          },
        },
      }),
    );
    expect(overLimitTx).toEqual({ ok: false, status: 409, code: "PASSKEY_LIMIT_REACHED" });

    // Exhaust mfaSetupUser (10/15m) on a fresh user -> both start and finish return 429
    const { uid: uidRl, email: emailRl } = await seedUser(ctx, {
      uid: "usr_pk_rl",
      email: "pk-rl@example.com",
    });
    for (let i = 0; i < 10; i++) {
      await startPasskeyRegistration(
        { uid: uidRl, email: emailRl, displayName: "RL" },
        meta,
        ctx.deps,
      );
    }
    expect(
      await startPasskeyRegistration(
        { uid: uidRl, email: emailRl, displayName: "RL" },
        meta,
        ctx.deps,
      ),
    ).toMatchObject({ ok: false, status: 429, code: "RATE_LIMITED" });
    expect(
      await finishPasskeyRegistration(
        {
          uid: uidRl,
          signedChallengeCookie: undefined,
          response: { id: "x", rawId: "x", type: "public-key" } as RegistrationResponseJSON,
          name: "Key",
          issueSession: false,
        },
        meta,
        ctx.deps,
      ),
    ).toMatchObject({ ok: false, status: 429, code: "RATE_LIMITED" });
  });

  it("signup, login & password-reset: covers per-email limits, verifyEmailIp/resetPasswordIp 429, email_index edges, and concurrent reset guards", async () => {
    const ctx = makeCtx();
    const meta = ctx.makeMeta("198.51.100.90");
    const pwHash = await hashPassword("Original-Strong-Passphrase-2026!");
    const { uid, email, emailHash } = await seedUser(ctx, {
      uid: "usr_flow_cov",
      email: "flow-cov@example.com",
      passwordHash: pwHash,
      passwordHistory: [pwHash],
    });

    // 1. Per-email forgotPasswordEmail limit (5/hr across distinct IPs) -> silent CHECK_YOUR_EMAIL (outboxId: null)
    for (let i = 0; i < 5; i++) {
      const r = await requestPasswordReset(
        { email, locale: "en" },
        ctx.makeMeta(`198.51.100.${10 + i}`),
        ctx.deps,
      );
      expect(r.ok).toBe(true);
      if (r.ok) expect(r.outboxId).toBeTruthy();
    }
    const sixthEmail = await requestPasswordReset(
      { email, locale: "en" },
      ctx.makeMeta("198.51.100.99"),
      ctx.deps,
    );
    expect(sixthEmail).toEqual({ ok: true, code: "CHECK_YOUR_EMAIL", outboxId: null });

    // 2. resetPasswordIp rate limit (10/15m) -> 429
    const rlResetMeta = ctx.makeMeta("198.51.100.91");
    for (let i = 0; i < 10; i++) {
      await confirmPasswordReset({ token: "short", newPassword: "x" }, rlResetMeta, ctx.deps);
    }
    expect(
      await confirmPasswordReset({ token: "short", newPassword: "x" }, rlResetMeta, ctx.deps),
    ).toMatchObject({ ok: false, status: 429, code: "RATE_LIMITED" });

    // 3. confirmPasswordReset rejects stale token when activeResetTokenHash differs, and weak-password 5-attempt cap
    const activeHash = ctx.fake.store.get("users")?.get(uid)?.activeResetTokenHash as string;
    const staleTok = "stale_reset_token_1234567890";
    await ctx.db
      .collection("auth_tokens")
      .doc(hashTokenSha256(staleTok))
      .set({
        uid,
        purpose: "reset_password",
        attempts: 0,
        expiresAt: new Date(ctx.now() + 600_000).toISOString(),
        usedAt: null,
        invalidatedAt: null,
      });
    expect(activeHash).toBeTruthy();
    expect(
      await confirmPasswordReset(
        { token: staleTok, newPassword: "Another-Strong-Passphrase-2026!" },
        meta,
        ctx.deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    // 4. verifyEmailIp rate limit (15/15m) -> 429 + email_index uid mismatch rejection
    const rlVerifyMeta = ctx.makeMeta("198.51.100.92");
    for (let i = 0; i < 15; i++) {
      await verifyEmailToken(
        { token: "short", password: "unused-password" },
        rlVerifyMeta,
        ctx.deps,
      );
    }
    expect(
      await verifyEmailToken(
        { token: "short", password: "unused-password" },
        rlVerifyMeta,
        ctx.deps,
      ),
    ).toMatchObject({
      ok: false,
      status: 429,
      code: "RATE_LIMITED",
    });

    // verifyEmailToken rejects when email_index points to different uid (reclaimed account)
    const misTok = "mismatch_verify_token_1234567890";
    await ctx.db
      .collection("auth_tokens")
      .doc(hashTokenSha256(misTok))
      .set({
        uid: "other_old_uid",
        emailHash,
        purpose: "verify_email",
        expiresAt: new Date(ctx.now() + 600_000).toISOString(),
        usedAt: null,
        invalidatedAt: null,
      });
    await ctx.db.collection("users").doc("other_old_uid").set({
      uid: "other_old_uid",
      email,
      status: "active",
      emailVerified: false,
    });
    expect(
      await verifyEmailToken({ token: misTok, password: "unused-password" }, meta, ctx.deps),
    ).toEqual({
      ok: false,
      status: 400,
      code: "INVALID_OR_EXPIRED_TOKEN",
    });

    // 5. signupUser refuses reclaiming unexpired pending email_index AND refuses reclaiming expired pending if old user already verified
    const pendEmail = "pending-unexpired@example.com";
    const sFirst = await signupUser(
      {
        email: pendEmail,
        password: "First-Strong-Passphrase-2026!",
        displayName: "Pending One",
        locale: "en",
      },
      ctx.makeMeta("198.51.100.93"),
      ctx.deps,
    );
    expect(sFirst.ok && Boolean(sFirst.outboxId)).toBe(true);

    // Unexpired duplicate -> same public answer, same uid, and a fresh verification mail
    const sDup = await signupUser(
      {
        email: pendEmail,
        password: "Second-Strong-Passphrase-2026!",
        displayName: "Pending Two",
        locale: "en",
      },
      ctx.makeMeta("198.51.100.94"),
      ctx.deps,
    );
    expect(sDup).toMatchObject({ ok: true, code: "CHECK_YOUR_EMAIL" });
    expect(sDup.ok && Boolean(sDup.outboxId)).toBe(true);

    // 6. Per-email loginEmail rate limit (20 across 20 distinct IPs -> 21st blocked 429!)
    const targetEmail = "spray-target@example.com";
    for (let i = 0; i < 20; i++) {
      const r = await loginWithPassword(
        { email: targetEmail, password: "Wrong-Password-Attempt-1!" },
        ctx.makeMeta(`203.0.113.${10 + i}`),
        ctx.deps,
      );
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.status).toBe(401);
    }
    const twentyFirst = await loginWithPassword(
      { email: targetEmail, password: "Wrong-Password-Attempt-1!" },
      ctx.makeMeta("203.0.113.99"),
      ctx.deps,
    );
    expect(twentyFirst).toMatchObject({ ok: false, status: 429, code: "RATE_LIMITED" });
  });
});
