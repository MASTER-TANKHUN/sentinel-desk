import crypto from "node:crypto";
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";
import type { Firestore } from "firebase-admin/firestore";
import * as OTPAuth from "otpauth";
import { describe, expect, it } from "vitest";
import { computeUaHash, hashTokenSha256, hmacEmail, type RequestMeta } from "@/server/auth/helpers";
import { confirmTotpSetup, startTotpSetup, verifyMfaChallenge } from "@/server/auth/mfa";
import {
  finishPasskeyAuthentication,
  finishPasskeyRegistration,
  startPasskeyAuthentication,
  startPasskeyRegistration,
} from "@/server/auth/passkeys";
import { confirmPasswordReset, requestPasswordReset } from "@/server/auth/password-reset";
import { rotateRefreshToken } from "@/server/auth/refresh";
import { createSessionRecord } from "@/server/auth/session";
import type { AuthServiceDeps } from "@/server/auth/types";
import { hashPassword } from "@/server/security/argon2";
import {
  buildOutboxAad,
  buildTotpAad,
  decryptEnvelope,
  type EnvelopeCiphertext,
  encryptEnvelope,
} from "@/server/security/envelope";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { FakeFirestore } from "../helpers/fake-firestore";

const { privateKey: TEST_PRIV } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const TEST_PEM = TEST_PRIV.export({ type: "pkcs8", format: "pem" }).toString();

function makeCtx(startMs = Date.UTC(2026, 11, 7, 15, 0, 0)) {
  const fake = new FakeFirestore();
  const db = fake.asFirestore();
  let clock = startMs;
  const uaKey = Buffer.alloc(32, 0x71);
  const refreshMacKey = Buffer.alloc(32, 0x72);
  const totpReplayKey = Buffer.alloc(32, 0x73);
  const backupCodeKey = Buffer.alloc(32, 0x74);
  const webauthnCookieKey = Buffer.alloc(32, 0x75);
  const kms = new LocalKmsProvider({
    masterKeyHex: "1".repeat(64),
    hkdfSaltHex: "2".repeat(64),
    env: { NODE_ENV: "test" },
  });
  const rateLimiter = new LocalSlidingWindowRateLimiter({ now: () => clock });
  const deps: AuthServiceDeps = {
    db,
    kms,
    rateLimiter,
    signingPrivateKeyPem: TEST_PEM,
    jwtSecretHex: "3".repeat(64),
    csrfSecretHex: "4".repeat(64),
    emailHmacSecretHex: "5".repeat(64),
    ipHmacSecretHex: "6".repeat(64),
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
  const makeMeta = (ip = "198.51.100.77", ua = "Mozilla/5.0 Chrome/131"): RequestMeta => ({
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

/**
 * Wraps a Firestore instance so a test can deterministically mutate state right
 * before the Nth `runTransaction` call, exercising in-transaction TOCTOU guards
 * without timing races.
 */
function withBeforeTransaction(
  db: Firestore,
  onBeforeTx: (callIndex: number) => Promise<void> | void,
): Firestore {
  let txCount = 0;
  return new Proxy(db, {
    get(target, prop, receiver) {
      if (prop === "runTransaction") {
        return async <T>(updateFn: Parameters<Firestore["runTransaction"]>[0]): Promise<T> => {
          txCount += 1;
          await onBeforeTx(txCount);
          return target.runTransaction(updateFn) as Promise<T>;
        };
      }
      const val = Reflect.get(target, prop, receiver);
      return typeof val === "function" ? val.bind(target) : val;
    },
  });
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
  const uid = String(overrides.uid ?? "usr_mk_1");
  const email = String(overrides.email ?? "mk@example.com");
  const nowIso = new Date(ctx.now()).toISOString();
  const emailHash = hmacEmail(email, ctx.deps.emailHmacSecretHex as string);
  const doc: Record<string, unknown> = {
    uid,
    email,
    passwordHash: "$argon2id$v=19$m=19456,t=2,p=1$fake$fake",
    passwordHistory: ["$argon2id$v=19$m=19456,t=2,p=1$fake$fake"],
    defaultWorkspaceId: "ws_1",
    displayName: "Mutation Killer",
    locale: "en",
    role: "user",
    status: "active",
    sessionVersion: 1,
    emailVerified: true,
    mfaEnabled: true,
    createdAt: nowIso,
    updatedAt: nowIso,
    ...overrides,
  };
  for (const key of Object.keys(doc)) {
    if (doc[key] === undefined) {
      delete doc[key];
    }
  }
  await ctx.db.collection("users").doc(uid).set(doc);
  await ctx.db.collection("email_index").doc(emailHash).set({
    uid,
    status: "active",
    pendingExpiresAt: null,
    updatedAt: nowIso,
  });
  return { uid, email, emailHash };
}

describe("Mutation-Kill Targeted Branch Coverage (refresh, password-reset, mfa, passkeys)", () => {
  it("refresh.ts: covers revoked_token_replayed family tombstone, deleted user, expired session, and admin idle/absolute boundaries", async () => {
    const ctx = makeCtx();
    const { uid } = await seedUser(ctx, { role: "admin" });
    const meta = ctx.makeMeta();

    const makeSession = () =>
      createSessionRecord(
        {
          uid,
          role: "admin",
          sessionVersion: 1,
          uaHash: meta.uaHash,
          ipHash: meta.ipHash,
          userAgentSummary: meta.userAgentSummary,
          mfaMethod: "totp",
        },
        {
          db: ctx.db,
          jwtSecretHex: ctx.deps.jwtSecretHex as string,
          csrfSecretHex: ctx.deps.csrfSecretHex as string,
          refreshMacKey: ctx.refreshMacKey,
          now: ctx.now,
        },
      );

    // 1. Replay an explicitly revoked session while family tombstone is still null
    const s1 = await makeSession();
    await ctx.db
      .collection("sessions")
      .doc(s1.sid)
      .update({
        revokedAt: new Date(ctx.now()).toISOString(),
      });
    const replayRes = await rotateRefreshToken(s1.refreshCookieValue, meta, ctx.deps);
    expect(replayRes).toEqual({
      ok: false,
      status: 401,
      code: "UNAUTHORIZED",
    });
    const fam1 = (await ctx.db.collection("session_families").doc(s1.familyId).get()).data();
    expect(fam1?.revokedAt).not.toBeNull();
    const audits = (await ctx.db.collection("audit_logs").get()).docs.map((d) => d.data());
    expect(
      audits.some(
        (a) =>
          a.eventType === "auth.refresh.replay_detected" &&
          (a.metadata as { reason?: string } | undefined)?.reason === "revoked_token_replayed",
      ),
    ).toBe(true);

    // 2. Active session expired (exact boundary expiresMs === nowMs AND invalid date)
    const s2 = await makeSession();
    await ctx.db
      .collection("sessions")
      .doc(s2.sid)
      .update({
        expiresAt: new Date(ctx.now()).toISOString(),
      });
    expect(await rotateRefreshToken(s2.refreshCookieValue, meta, ctx.deps)).toEqual({
      ok: false,
      status: 401,
      code: "UNAUTHORIZED",
    });

    const s2b = await makeSession();
    await ctx.db.collection("sessions").doc(s2b.sid).update({
      expiresAt: "not-a-valid-date",
    });
    expect(await rotateRefreshToken(s2b.refreshCookieValue, meta, ctx.deps)).toEqual({
      ok: false,
      status: 401,
      code: "UNAUTHORIZED",
    });

    // 3. Admin idle / absolute / invalid timestamp rejection
    const s3 = await makeSession();
    await ctx.db.collection("sessions").doc(s3.sid).update({
      lastSeenAt: "invalid-last-seen",
    });
    expect(await rotateRefreshToken(s3.refreshCookieValue, meta, ctx.deps)).toEqual({
      ok: false,
      status: 401,
      code: "UNAUTHORIZED",
    });

    const s4 = await makeSession();
    await ctx.db
      .collection("sessions")
      .doc(s4.sid)
      .update({
        lastSeenAt: new Date(ctx.now() - 31 * 60_000).toISOString(),
      });
    expect(await rotateRefreshToken(s4.refreshCookieValue, meta, ctx.deps)).toEqual({
      ok: false,
      status: 401,
      code: "UNAUTHORIZED",
    });

    const s5 = await makeSession();
    await ctx.db
      .collection("sessions")
      .doc(s5.sid)
      .update({
        createdAt: new Date(ctx.now() - 9 * 3600_000).toISOString(),
      });
    expect(await rotateRefreshToken(s5.refreshCookieValue, meta, ctx.deps)).toEqual({
      ok: false,
      status: 401,
      code: "UNAUTHORIZED",
    });

    // 4. Active session whose user doc was deleted
    const s6 = await makeSession();
    await ctx.db.collection("users").doc(uid).delete();
    expect(await rotateRefreshToken(s6.refreshCookieValue, meta, ctx.deps)).toEqual({
      ok: false,
      status: 401,
      code: "UNAUTHORIZED",
    });
  });

  it("password-reset.ts: covers in-tx TOCTOU guards on failure recorder & final commit, plus missing passwordHistory/locale", async () => {
    const ctx = makeCtx();
    const initialPw = "Current-Ultra-Strong-99!#";
    const initialHash = await hashPassword(initialPw);
    const { uid, email } = await seedUser(ctx, {
      passwordHash: initialHash,
      passwordHistory: undefined,
      locale: undefined,
    });
    const meta = ctx.makeMeta();

    const issueResetToken = async () => {
      ctx.advanceMs(61 * 60_000);
      let issued = "";
      const req = await requestPasswordReset(
        { email, locale: "en" },
        ctx.makeMeta(`198.51.100.${Math.floor(Math.random() * 200) + 10}`),
        {
          ...ctx.deps,
          onTokenIssued: (purpose, token) => {
            if (purpose === "reset_password") issued = token;
          },
        },
      );
      expect(req.ok).toBe(true);
      if (!req.ok || !issued) throw new Error("expected resetToken");
      return issued;
    };

    // A. Weak password + token deleted before recordResetAttemptFailure tx -> INVALID_OR_EXPIRED_TOKEN
    const tokA = await issueResetToken();
    const tokARef = ctx.db.collection("auth_tokens").doc(hashTokenSha256(tokA));
    const resA = await confirmPasswordReset({ token: tokA, newPassword: "weak" }, meta, {
      ...ctx.deps,
      db: withBeforeTransaction(ctx.db, async () => {
        await tokARef.delete();
      }),
    });
    expect(resA).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    // B. Weak password + token marked usedAt / attempts>=5 before recordResetAttemptFailure tx
    const tokB = await issueResetToken();
    const tokBRef = ctx.db.collection("auth_tokens").doc(hashTokenSha256(tokB));
    const resB = await confirmPasswordReset({ token: tokB, newPassword: "weak" }, meta, {
      ...ctx.deps,
      db: withBeforeTransaction(ctx.db, async () => {
        await tokBRef.update({ usedAt: new Date(ctx.now()).toISOString() });
      }),
    });
    expect(resB).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    // C. Reused password + token invalidated before recordResetAttemptFailure tx -> INVALID_OR_EXPIRED_TOKEN
    const tokC = await issueResetToken();
    const tokCRef = ctx.db.collection("auth_tokens").doc(hashTokenSha256(tokC));
    const resC = await confirmPasswordReset({ token: tokC, newPassword: initialPw }, meta, {
      ...ctx.deps,
      db: withBeforeTransaction(ctx.db, async () => {
        await tokCRef.update({ invalidatedAt: new Date(ctx.now()).toISOString() });
      }),
    });
    expect(resC).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    // D. Valid password + in-tx TOCTOU failures: token deleted, token expired, user suspended, passwordHash changed
    const freshPw = "Brand-New-Vault-Secret-88!@";

    const tokD1 = await issueResetToken();
    const tokD1Ref = ctx.db.collection("auth_tokens").doc(hashTokenSha256(tokD1));
    expect(
      await confirmPasswordReset({ token: tokD1, newPassword: freshPw }, meta, {
        ...ctx.deps,
        db: withBeforeTransaction(ctx.db, async () => {
          await tokD1Ref.delete();
        }),
      }),
    ).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    const tokD2 = await issueResetToken();
    const tokD2Ref = ctx.db.collection("auth_tokens").doc(hashTokenSha256(tokD2));
    expect(
      await confirmPasswordReset({ token: tokD2, newPassword: freshPw }, meta, {
        ...ctx.deps,
        db: withBeforeTransaction(ctx.db, async () => {
          await tokD2Ref.update({ expiresAt: new Date(ctx.now() - 1000).toISOString() });
        }),
      }),
    ).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    const tokD3 = await issueResetToken();
    expect(
      await confirmPasswordReset({ token: tokD3, newPassword: freshPw }, meta, {
        ...ctx.deps,
        db: withBeforeTransaction(ctx.db, async () => {
          await ctx.db.collection("users").doc(uid).update({ status: "suspended" });
        }),
      }),
    ).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });
    await ctx.db.collection("users").doc(uid).update({ status: "active" });

    const tokD4 = await issueResetToken();
    expect(
      await confirmPasswordReset({ token: tokD4, newPassword: freshPw }, meta, {
        ...ctx.deps,
        db: withBeforeTransaction(ctx.db, async () => {
          await ctx.db.collection("users").doc(uid).update({ activeResetTokenHash: "other_hash" });
        }),
      }),
    ).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    // E. Successful reset when user.passwordHistory and user.locale are undefined
    const tokE = await issueResetToken();
    const resE = await confirmPasswordReset({ token: tokE, newPassword: freshPw }, meta, ctx.deps);
    expect(resE.ok).toBe(true);
    if (!resE.ok) throw new Error("expected success");
    const updatedUser = (await ctx.db.collection("users").doc(uid).get()).data();
    const updatedHistory = updatedUser?.passwordHistory;
    expect(Array.isArray(updatedHistory)).toBe(true);
    expect(Array.isArray(updatedHistory) ? updatedHistory.length : 0).toBe(2);
    const outboxDoc = (
      await ctx.db.collection("email_outbox").doc(resE.alertOutboxId).get()
    ).data();
    const outboxPayload = JSON.parse(
      await decryptEnvelope(
        outboxDoc?.payloadEnc as EnvelopeCiphertext,
        buildOutboxAad(resE.alertOutboxId),
        ctx.kms,
      ),
    ) as { locale: string };
    expect(outboxPayload.locale).toBe("en");
  });

  it("mfa.ts: covers confirmTotpSetup & verifyMfaChallenge in-tx TOCTOU guards and undefined optional arrays/locale", async () => {
    const ctx = makeCtx();
    const { uid, email } = await seedUser(ctx, {
      mfaEnabled: false,
      locale: undefined,
      totpUsedHashes: undefined,
      backupCodeHashes: undefined,
    });
    const meta = ctx.makeMeta();

    // 1. confirmTotpSetup bad-code tx: deleted token -> INVALID_SETUP_TOKEN
    const s1 = await startTotpSetup({ uid, email }, ctx.deps);
    expect(s1.ok).toBe(true);
    if (!s1.ok) throw new Error("expected setup");
    const s1Ref = ctx.db.collection("auth_tokens").doc(hashTokenSha256(s1.setupToken));
    expect(
      await confirmTotpSetup(
        { uid, setupToken: s1.setupToken, code: "000000", issueSession: true },
        meta,
        {
          ...ctx.deps,
          db: withBeforeTransaction(ctx.db, async () => {
            await s1Ref.delete();
          }),
        },
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_SETUP_TOKEN" });

    // 2. confirmTotpSetup bad-code tx: token marked usedAt concurrently -> INVALID_SETUP_TOKEN
    const s2 = await startTotpSetup({ uid, email }, ctx.deps);
    if (!s2.ok) throw new Error("expected setup");
    const s2Ref = ctx.db.collection("auth_tokens").doc(hashTokenSha256(s2.setupToken));
    expect(
      await confirmTotpSetup(
        { uid, setupToken: s2.setupToken, code: "000000", issueSession: true },
        meta,
        {
          ...ctx.deps,
          db: withBeforeTransaction(ctx.db, async () => {
            await s2Ref.update({ usedAt: new Date(ctx.now()).toISOString() });
          }),
        },
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_SETUP_TOKEN" });

    // 3. confirmTotpSetup valid-code tx: token deleted, token already used, user suspended
    const s3 = await startTotpSetup({ uid, email }, ctx.deps);
    if (!s3.ok) throw new Error("expected setup");
    const s3Ref = ctx.db.collection("auth_tokens").doc(hashTokenSha256(s3.setupToken));
    expect(
      await confirmTotpSetup(
        {
          uid,
          setupToken: s3.setupToken,
          code: totpAt(s3.secretBase32, ctx.now()),
          issueSession: true,
        },
        meta,
        {
          ...ctx.deps,
          db: withBeforeTransaction(ctx.db, async () => {
            await s3Ref.delete();
          }),
        },
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_SETUP_TOKEN" });

    const s4 = await startTotpSetup({ uid, email }, ctx.deps);
    if (!s4.ok) throw new Error("expected setup");
    const s4Ref = ctx.db.collection("auth_tokens").doc(hashTokenSha256(s4.setupToken));
    expect(
      await confirmTotpSetup(
        {
          uid,
          setupToken: s4.setupToken,
          code: totpAt(s4.secretBase32, ctx.now()),
          issueSession: true,
        },
        meta,
        {
          ...ctx.deps,
          db: withBeforeTransaction(ctx.db, async () => {
            await s4Ref.update({ attempts: 5 });
          }),
        },
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_SETUP_TOKEN" });

    const s5 = await startTotpSetup({ uid, email }, ctx.deps);
    if (!s5.ok) throw new Error("expected setup");
    expect(
      await confirmTotpSetup(
        {
          uid,
          setupToken: s5.setupToken,
          code: totpAt(s5.secretBase32, ctx.now()),
          issueSession: true,
        },
        meta,
        {
          ...ctx.deps,
          db: withBeforeTransaction(ctx.db, async () => {
            await ctx.db.collection("users").doc(uid).update({ status: "suspended" });
          }),
        },
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_SETUP_TOKEN" });
    await ctx.db.collection("users").doc(uid).update({ status: "active" });

    // 4. confirmTotpSetup success with undefined user.locale -> defaults outbox locale to "en"
    ctx.advanceMs(61 * 60_000);
    const s6 = await startTotpSetup({ uid, email }, ctx.deps);
    if (!s6.ok) throw new Error("expected setup");
    const okConfirm = await confirmTotpSetup(
      {
        uid,
        setupToken: s6.setupToken,
        code: totpAt(s6.secretBase32, ctx.now()),
        issueSession: true,
      },
      meta,
      ctx.deps,
    );
    expect(okConfirm.ok).toBe(true);
    if (!okConfirm.ok) throw new Error("expected okConfirm");
    const alertDoc = (
      await ctx.db.collection("email_outbox").doc(okConfirm.alertOutboxId).get()
    ).data();
    const alertPayload = JSON.parse(
      await decryptEnvelope(
        alertDoc?.payloadEnc as EnvelopeCiphertext,
        buildOutboxAad(okConfirm.alertOutboxId),
        ctx.kms,
      ),
    ) as { locale: string };
    expect(alertPayload.locale).toBe("en");

    // 5. verifyMfaChallenge in-tx guards & undefined totpUsedHashes / backupCodeHashes
    const secretBase32 = s6.secretBase32;
    const enc = await encryptEnvelope(secretBase32, buildTotpAad(uid), ctx.kms);
    await ctx.db
      .collection("users")
      .doc(uid)
      .set(
        {
          uid,
          email: "mk@example.com",
          passwordHash: "$argon2id$v=19$m=19456,t=2,p=1$fake$fake",
          defaultWorkspaceId: "ws_1",
          displayName: "Mutation Killer",
          role: "user",
          status: "active",
          sessionVersion: 1,
          emailVerified: true,
          mfaEnabled: true,
          totpSecretEnc: enc,
          createdAt: new Date(ctx.now()).toISOString(),
          updatedAt: new Date(ctx.now()).toISOString(),
        },
        { merge: false },
      );

    const seedChallenge = async (tok: string) => {
      const chHash = hashTokenSha256(tok);
      await ctx.db
        .collection("mfa_challenges")
        .doc(chHash)
        .set({
          uid,
          sessionVersion: 1,
          uaHash: meta.uaHash,
          ipHash: meta.ipHash,
          attempts: 0,
          expiresAt: new Date(ctx.now() + 300_000).toISOString(),
          consumedAt: null,
          createdAt: new Date(ctx.now()).toISOString(),
        });
      return ctx.db.collection("mfa_challenges").doc(chHash);
    };

    // 5a. Challenge deleted before tx -> INVALID_CHALLENGE
    const ch1Tok = `mfa_ch_del_${crypto.randomBytes(12).toString("hex")}`;
    const ch1Ref = await seedChallenge(ch1Tok);
    expect(
      await verifyMfaChallenge(
        { challengeToken: ch1Tok, method: "totp", code: totpAt(secretBase32, ctx.now()) },
        meta,
        {
          ...ctx.deps,
          db: withBeforeTransaction(ctx.db, async () => {
            await ch1Ref.delete();
          }),
        },
      ),
    ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });

    // 5b. Challenge consumed before tx -> INVALID_CHALLENGE
    const ch2Tok = `mfa_ch_used_${crypto.randomBytes(12).toString("hex")}`;
    const ch2Ref = await seedChallenge(ch2Tok);
    expect(
      await verifyMfaChallenge(
        { challengeToken: ch2Tok, method: "totp", code: totpAt(secretBase32, ctx.now()) },
        meta,
        {
          ...ctx.deps,
          db: withBeforeTransaction(ctx.db, async () => {
            await ch2Ref.update({ consumedAt: new Date(ctx.now()).toISOString() });
          }),
        },
      ),
    ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });

    // 5c. User suspended before tx -> INVALID_CHALLENGE
    const ch3Tok = `mfa_ch_susp_${crypto.randomBytes(12).toString("hex")}`;
    await seedChallenge(ch3Tok);
    expect(
      await verifyMfaChallenge(
        { challengeToken: ch3Tok, method: "totp", code: totpAt(secretBase32, ctx.now()) },
        meta,
        {
          ...ctx.deps,
          db: withBeforeTransaction(ctx.db, async () => {
            await ctx.db.collection("users").doc(uid).update({ status: "suspended" });
          }),
        },
      ),
    ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });
    await ctx.db.collection("users").doc(uid).update({ status: "active" });

    // 5d. Backup code check when user.backupCodeHashes is undefined -> INVALID_MFA_CODE + audit
    const ch4Tok = `mfa_ch_bkp_${crypto.randomBytes(12).toString("hex")}`;
    await seedChallenge(ch4Tok);
    expect(
      await verifyMfaChallenge(
        { challengeToken: ch4Tok, method: "backup", code: "ABCD-EFGH" },
        meta,
        ctx.deps,
      ),
    ).toEqual({ ok: false, status: 401, code: "INVALID_MFA_CODE" });

    // 5e. Valid TOTP check when user.totpUsedHashes is undefined -> succeeds
    ctx.advanceMs(60_000);
    const ch5Tok = `mfa_ch_ok_${crypto.randomBytes(12).toString("hex")}`;
    await seedChallenge(ch5Tok);
    const okMfa = await verifyMfaChallenge(
      { challengeToken: ch5Tok, method: "totp", code: totpAt(secretBase32, ctx.now()) },
      meta,
      ctx.deps,
    );
    expect(okMfa.ok).toBe(true);
  });

  it("passkeys.ts: covers registration & authentication in-tx TOCTOU guards, undefined transports/locale, and deleted user pre-check", async () => {
    const ctx = makeCtx();
    const { uid, email } = await seedUser(ctx, {
      mfaEnabled: false,
      locale: undefined,
      backupCodeHashes: undefined,
    });
    const meta = ctx.makeMeta();
    const pkUser = { uid, email, displayName: "Mutation Killer" };
    const dummyRegResp = { id: "cred_mk_1" } as unknown as RegistrationResponseJSON;

    // 1. Registration with undefined transports & undefined user.locale -> stores [] & "en"
    const regStart1 = await startPasskeyRegistration(pkUser, meta, ctx.deps);
    expect(regStart1.ok).toBe(true);
    if (!regStart1.ok) throw new Error("expected regStart1");
    const regOk = await finishPasskeyRegistration(
      {
        uid,
        name: "   ",
        signedChallengeCookie: regStart1.signedChallengeCookie,
        response: dummyRegResp,
        issueSession: true,
      },
      meta,
      ctx.deps,
      async () => ({
        verified: true,
        registrationInfo: {
          fmt: "none",
          aaguid: "00000000-0000-0000-0000-000000000000",
          credential: {
            id: "cred_mk_1",
            publicKey: new Uint8Array([1, 2, 3, 4]),
            counter: 1,
            transports: undefined,
          },
          credentialType: "public-key",
          attestationObject: new Uint8Array([1]),
          userVerified: true,
          credentialDeviceType: "singleDevice",
          credentialBackedUp: false,
          origin: "http://localhost:3000",
          rpID: "localhost",
        },
      }),
    );
    expect(regOk.ok).toBe(true);
    if (!regOk.ok) throw new Error("expected regOk");
    const storedPk = (await ctx.db.collection("passkeys").doc(regOk.credentialIdHash).get()).data();
    expect(storedPk?.transports).toEqual([]);
    expect(storedPk?.name).toBe("Security Passkey");
    const pkAlert = (await ctx.db.collection("email_outbox").doc(regOk.alertOutboxId).get()).data();
    const pkAlertPayload = JSON.parse(
      await decryptEnvelope(
        pkAlert?.payloadEnc as EnvelopeCiphertext,
        buildOutboxAad(regOk.alertOutboxId),
        ctx.kms,
      ),
    ) as { locale: string };
    expect(pkAlertPayload.locale).toBe("en");

    // 2. Registration in-tx TOCTOU: user suspended / deleted during verifyImpl
    const regStart2 = await startPasskeyRegistration(pkUser, meta, ctx.deps);
    if (!regStart2.ok) throw new Error("expected regStart2");
    expect(
      await finishPasskeyRegistration(
        {
          uid,
          name: "Key 2",
          signedChallengeCookie: regStart2.signedChallengeCookie,
          response: { id: "cred_mk_2" } as unknown as RegistrationResponseJSON,
          issueSession: false,
        },
        meta,
        ctx.deps,
        async () => {
          await ctx.db.collection("users").doc(uid).update({ status: "suspended" });
          return {
            verified: true,
            registrationInfo: {
              fmt: "none",
              aaguid: "00000000-0000-0000-0000-000000000000",
              credential: { id: "cred_mk_2", publicKey: new Uint8Array([5]), counter: 0 },
              credentialType: "public-key",
              attestationObject: new Uint8Array([1]),
              userVerified: true,
              credentialDeviceType: "multiDevice",
              credentialBackedUp: true,
              origin: "http://localhost:3000",
              rpID: "localhost",
            },
          };
        },
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_CHALLENGE" });
    await ctx.db.collection("users").doc(uid).update({ status: "active" });

    const regStart3 = await startPasskeyRegistration(pkUser, meta, ctx.deps);
    if (!regStart3.ok) throw new Error("expected regStart3");
    const userBackup = (await ctx.db.collection("users").doc(uid).get()).data();
    if (!userBackup) throw new Error("expected userBackup");
    expect(
      await finishPasskeyRegistration(
        {
          uid,
          name: "Key 3",
          signedChallengeCookie: regStart3.signedChallengeCookie,
          response: { id: "cred_mk_3" } as unknown as RegistrationResponseJSON,
          issueSession: false,
        },
        meta,
        ctx.deps,
        async () => {
          await ctx.db.collection("users").doc(uid).delete();
          return {
            verified: true,
            registrationInfo: {
              fmt: "none",
              aaguid: "00000000-0000-0000-0000-000000000000",
              credential: { id: "cred_mk_3", publicKey: new Uint8Array([6]), counter: 0 },
              credentialType: "public-key",
              attestationObject: new Uint8Array([1]),
              userVerified: true,
              credentialDeviceType: "multiDevice",
              credentialBackedUp: true,
              origin: "http://localhost:3000",
              rpID: "localhost",
            },
          };
        },
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_CHALLENGE" });

    // 3. Authentication pre-check: passkey exists, user deleted -> PASSKEY_VERIFICATION_FAILED
    const authResp = { id: "cred_mk_1" } as unknown as AuthenticationResponseJSON;
    const authStart1 = await startPasskeyAuthentication({}, meta, ctx.deps);
    if (!authStart1.ok) throw new Error("expected authStart1");
    expect(
      await finishPasskeyAuthentication(
        { signedChallengeCookie: authStart1.signedChallengeCookie, response: authResp },
        meta,
        ctx.deps,
      ),
    ).toEqual({ ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" });

    // Restore user and test in-tx TOCTOU guards on authentication
    await ctx.db.collection("users").doc(uid).set(userBackup);
    const pkDocBackup = (
      await ctx.db.collection("passkeys").doc(regOk.credentialIdHash).get()
    ).data();
    if (!pkDocBackup) throw new Error("expected pkDocBackup");

    // 4a. In-tx passkey deleted during verifyImpl
    const authStart2 = await startPasskeyAuthentication({}, meta, ctx.deps);
    if (!authStart2.ok) throw new Error("expected authStart2");
    expect(
      await finishPasskeyAuthentication(
        { signedChallengeCookie: authStart2.signedChallengeCookie, response: authResp },
        meta,
        ctx.deps,
        async () => {
          await ctx.db.collection("passkeys").doc(regOk.credentialIdHash).delete();
          return {
            verified: true,
            authenticationInfo: {
              credentialID: "cred_mk_1",
              newCounter: 2,
              userVerified: true,
              credentialDeviceType: "singleDevice",
              credentialBackedUp: false,
              origin: "http://localhost:3000",
              rpID: "localhost",
            },
          };
        },
      ),
    ).toEqual({ ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" });
    await ctx.db.collection("passkeys").doc(regOk.credentialIdHash).set(pkDocBackup);

    // 4b. In-tx user suspended during verifyImpl
    const authStart3 = await startPasskeyAuthentication({}, meta, ctx.deps);
    if (!authStart3.ok) throw new Error("expected authStart3");
    expect(
      await finishPasskeyAuthentication(
        { signedChallengeCookie: authStart3.signedChallengeCookie, response: authResp },
        meta,
        ctx.deps,
        async () => {
          await ctx.db.collection("users").doc(uid).update({ status: "suspended" });
          return {
            verified: true,
            authenticationInfo: {
              credentialID: "cred_mk_1",
              newCounter: 2,
              userVerified: true,
              credentialDeviceType: "singleDevice",
              credentialBackedUp: false,
              origin: "http://localhost:3000",
              rpID: "localhost",
            },
          };
        },
      ),
    ).toEqual({ ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" });
    await ctx.db.collection("users").doc(uid).update({ status: "active" });

    // 4c. In-tx MFA challenge deleted during verifyImpl
    const mfaTok = `mfa_pk_del_${crypto.randomBytes(12).toString("hex")}`;
    const mfaChRef = ctx.db.collection("mfa_challenges").doc(hashTokenSha256(mfaTok));
    await mfaChRef.set({
      uid,
      sessionVersion: 1,
      uaHash: meta.uaHash,
      ipHash: meta.ipHash,
      attempts: 0,
      expiresAt: new Date(ctx.now() + 300_000).toISOString(),
      consumedAt: null,
      createdAt: new Date(ctx.now()).toISOString(),
    });
    const authStart4 = await startPasskeyAuthentication(
      { mfaChallengeToken: mfaTok },
      meta,
      ctx.deps,
    );
    if (!authStart4.ok) throw new Error("expected authStart4");
    expect(
      await finishPasskeyAuthentication(
        { signedChallengeCookie: authStart4.signedChallengeCookie, response: authResp },
        meta,
        ctx.deps,
        async () => {
          await mfaChRef.delete();
          return {
            verified: true,
            authenticationInfo: {
              credentialID: "cred_mk_1",
              newCounter: 2,
              userVerified: true,
              credentialDeviceType: "singleDevice",
              credentialBackedUp: false,
              origin: "http://localhost:3000",
              rpID: "localhost",
            },
          };
        },
      ),
    ).toEqual({ ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" });
  });
});
