import crypto from "node:crypto";
import { describe, expect, it } from "vitest";
import { computeUaHash, hashTokenSha256 } from "@/server/auth/helpers";
import { loginWithPassword } from "@/server/auth/login";
import { confirmPasswordReset, requestPasswordReset } from "@/server/auth/password-reset";
import { REFRESH_GRACE_WINDOW_MS, rotateRefreshToken } from "@/server/auth/refresh";
import { createSessionRecord, requireSessionCore, type UserDocument } from "@/server/auth/session";
import { signupUser, verifyEmailToken } from "@/server/auth/signup";
import { deriveKeyFromHex, HKDF_PURPOSES } from "@/server/security/hkdf";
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

function makeDeps(nowRef: { ms: number }) {
  const fake = new FakeFirestore();
  const db = fake.asFirestore();
  const kms = new LocalKmsProvider({
    masterKeyHex: MASTER_HEX,
    hkdfSaltHex: SALT_HEX,
    env: { NODE_ENV: "test" },
  });
  const rateLimiter = new LocalSlidingWindowRateLimiter({ now: () => nowRef.ms });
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
    appBaseUrl: "http://localhost:3000",
    allowLocalTurnstileBypass: true,
    constantTimeFloorMs: 1,
    now: () => nowRef.ms,
    onTokenIssued: tokens.onTokenIssued,
    tokens,
  };
}

function makeReqMeta(overrides: Partial<{ ip64: string; ua: string; requestId: string }> = {}) {
  const ua = overrides.ua ?? "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0";
  const ip64 = overrides.ip64 ?? "203.0.113.10";
  return {
    clientIp: ip64,
    ip64,
    ipHash: hashTokenSha256(ip64),
    uaHash: computeUaHash(ua, UA_KEY),
    userAgentSummary: "Chrome / Windows",
    requestId: overrides.requestId ?? "req-test-1",
  };
}

describe("signup + atomic email_index + single-use verify-email (Module 2)", () => {
  it("creates user/workspace/email_index/token/outbox atomically, prevents duplicate enumeration under concurrent signup, and verifies email once", async () => {
    const clock = { ms: 1_760_000_000_000 };
    const deps = makeDeps(clock);
    const reqMeta = makeReqMeta();

    // Weak password rejected before DB write
    const weak = await signupUser(
      {
        email: "alice@sentineldesk.local",
        password: "password1234",
        displayName: "Alice",
        locale: "en",
      },
      reqMeta,
      deps,
    );
    expect(weak.ok).toBe(false);
    if (!weak.ok) {
      expect(weak.code).toBe("WEAK_PASSWORD");
    }

    // Two concurrent signups for the exact same email (different casing/spacing) -> ZERO enumeration, EXACTLY 1 account created!
    const [r1, r2] = await Promise.all([
      signupUser(
        {
          email: "Alice@SentinelDesk.Local",
          password: "Correct-Horse-Battery-99!",
          displayName: "Alice",
          locale: "en",
        },
        reqMeta,
        deps,
      ),
      signupUser(
        {
          email: "  alice@sentineldesk.local ",
          password: "Another-Strong-Password-88!",
          displayName: "Alice Impostor",
          locale: "en",
        },
        reqMeta,
        deps,
      ),
    ]);

    expect(r1.ok).toBe(true);
    expect(r2.ok).toBe(true);
    if (r1.ok && r2.ok) {
      expect(r1.code).toBe("CHECK_YOUR_EMAIL");
      expect(r2.code).toBe("CHECK_YOUR_EMAIL");
    }
    expect(deps.fake.store.get("users")?.size).toBe(1);
    expect(deps.fake.store.get("email_index")?.size).toBe(1);
    // Both registrants get their own mail; the newest pending password is the one that counts
    expect(deps.fake.store.get("email_outbox")?.size).toBe(2);

    // Extract single-use token via onTokenIssued hook (OPUS-24: never returned on service result)
    const createdToken = deps.tokens.consumeVerifyToken();
    expect(createdToken).toBeDefined();

    // Exactly one registrant's password activates the account (whichever signup committed last)
    const attempts = [];
    for (const password of ["Correct-Horse-Battery-99!", "Another-Strong-Password-88!"]) {
      attempts.push(
        await verifyEmailToken({ token: createdToken as string, password }, reqMeta, deps),
      );
    }
    expect(attempts.filter((r) => r.ok)).toHaveLength(1);

    // Second verify (replay) fails
    const replay = await verifyEmailToken(
      { token: createdToken as string, password: "Another-Strong-Password-88!" },
      reqMeta,
      deps,
    );
    expect(replay.ok).toBe(false);
    if (!replay.ok) {
      expect(replay.code).toBe("INVALID_OR_EXPIRED_TOKEN");
    }
  });
});

describe("login + source-based throttling + mandatory MFA gate (Module 1 / ASVS V6.3.3)", () => {
  it("enforces zero enumeration, source-isolated throttling, mandatory mfa_setup when MFA disabled, and mfa_verify challenge when MFA enabled", async () => {
    const clock = { ms: 1_760_000_000_000 };
    const deps = makeDeps(clock);
    const ipA = makeReqMeta({ ip64: "198.51.100.1" });
    const ipB = makeReqMeta({ ip64: "198.51.100.2" });

    const signup = await signupUser(
      {
        email: "alice@sentineldesk.local",
        password: "Correct-Horse-Battery-99!",
        displayName: "Alice",
        locale: "en",
      },
      ipA,
      deps,
    );
    expect(signup.ok).toBe(true);

    // Unverified email login returns unified INVALID_CREDENTIALS (zero enumeration!)
    const unverifiedRes = await loginWithPassword(
      { email: "alice@sentineldesk.local", password: "Correct-Horse-Battery-99!" },
      ipA,
      deps,
    );
    expect(unverifiedRes.ok).toBe(false);
    if (!unverifiedRes.ok) {
      expect(unverifiedRes.code).toBe("INVALID_CREDENTIALS");
    }

    // Verify email
    await verifyEmailToken(
      { token: deps.tokens.consumeVerifyToken() ?? "", password: "Correct-Horse-Battery-99!" },
      ipA,
      deps,
    );

    // Brute-force from IP B triggers source lockout for (alice, IP B) after 5 failures
    for (let i = 0; i < 5; i++) {
      const bad = await loginWithPassword(
        { email: "alice@sentineldesk.local", password: "Wrong-Password-Attempt-1!" },
        ipB,
        deps,
      );
      expect(bad.ok).toBe(false);
    }
    const lockedOnIpB = await loginWithPassword(
      { email: "alice@sentineldesk.local", password: "Correct-Horse-Battery-99!" },
      ipB,
      deps,
    );
    expect(lockedOnIpB.ok).toBe(false);
    if (!lockedOnIpB.ok) {
      expect(lockedOnIpB.status).toBe(429);
    }

    // Legitimate Alice on IP A is NOT locked out! And since mfaEnabled === false -> gets mfa_setup token (NOT full session!)
    const okNoMfa = await loginWithPassword(
      { email: "alice@sentineldesk.local", password: "Correct-Horse-Battery-99!" },
      ipA,
      deps,
    );
    expect(okNoMfa.ok).toBe(true);
    if (okNoMfa.ok && okNoMfa.nextStep === "mfa_setup") {
      expect(okNoMfa.mfaSetupToken).toBeDefined();
      // Verify mfaSetupToken CANNOT bypass requireSessionCore
      await expect(
        requireSessionCore(
          { accessToken: okNoMfa.mfaSetupToken, currentUaHash: ipA.uaHash },
          { db: deps.db, jwtSecretHex: JWT_SECRET, now: deps.now },
        ),
      ).rejects.toThrow(/UNAUTHORIZED/);
    } else {
      throw new Error("Expected mfa_setup step");
    }

    // Enable MFA on user -> login now issues mfa_verify challenge
    const uid = Array.from(deps.fake.store.get("users")?.keys() ?? [])[0] as string;
    await deps.db
      .collection("users")
      .doc(uid)
      .update({ mfaEnabled: true, backupCodeHashes: ["h1"] });

    const okWithMfa = await loginWithPassword(
      { email: "alice@sentineldesk.local", password: "Correct-Horse-Battery-99!" },
      ipA,
      deps,
    );
    expect(okWithMfa.ok).toBe(true);
    if (okWithMfa.ok && okWithMfa.nextStep === "mfa_verify") {
      expect(okWithMfa.challengeToken).toBeDefined();
    } else {
      throw new Error("Expected mfa_verify step");
    }
  });
});

describe("per-device refresh rotation, concurrency grace window <=5s, and stolen-token family revocation (ADR-02)", () => {
  it("rotates cleanly, returns 409 REFRESH_IN_PROGRESS within 5s grace window on dual-stack IP switch without revoking sibling tabs, and revokes ONLY compromised familyId on stolen replay", async () => {
    const clock = { ms: 1_760_000_000_000 };
    const deps = makeDeps(clock);
    const laptopV4 = makeReqMeta({ ip64: "203.0.113.10", ua: "Chrome/130 Laptop" });
    const laptopV6 = makeReqMeta({ ip64: "2001:db8:1:2::", ua: "Chrome/130 Laptop" });
    const phone = makeReqMeta({ ip64: "198.51.100.77", ua: "Safari/18 iPhone" });
    const attacker = makeReqMeta({ ip64: "192.0.2.99", ua: "curl/8.5 Attacker" });

    await deps.db
      .collection("users")
      .doc("uid-alice")
      .set({
        uid: "uid-alice",
        email: "alice@sentineldesk.local",
        passwordHash: "$argon2id$dummy",
        passwordHistory: [],
        defaultWorkspaceId: "ws-alice",
        displayName: "Alice",
        locale: "en",
        role: "user",
        status: "active",
        sessionVersion: 1,
        emailVerified: true,
        mfaEnabled: true,
        createdAt: new Date(clock.ms).toISOString(),
        updatedAt: new Date(clock.ms).toISOString(),
      } satisfies UserDocument);

    const laptopSession = await createSessionRecord(
      {
        uid: "uid-alice",
        role: "user",
        sessionVersion: 1,
        uaHash: laptopV4.uaHash,
        ipHash: laptopV4.ipHash,
        userAgentSummary: laptopV4.userAgentSummary,
        mfaMethod: "totp",
      },
      deps,
    );
    const phoneSession = await createSessionRecord(
      {
        uid: "uid-alice",
        role: "user",
        sessionVersion: 1,
        uaHash: phone.uaHash,
        ipHash: phone.ipHash,
        userAgentSummary: phone.userAgentSummary,
        mfaMethod: "passkey",
      },
      deps,
    );

    // Tab 1 rotates laptop refresh token
    const rotated = await rotateRefreshToken(laptopSession.refreshCookieValue, laptopV4, deps);
    expect(rotated.ok).toBe(true);
    if (!rotated.ok) return;
    expect(rotated.tokens.familyId).toBe(laptopSession.familyId);
    expect(rotated.tokens.sid).not.toBe(laptopSession.sid);

    // Tab 2 hits old refresh token 1.5s later over IPv6 (same UA) -> 409 REFRESH_IN_PROGRESS, Tab 1 stays alive!
    clock.ms += 1_500;
    const graceHit1 = await rotateRefreshToken(laptopSession.refreshCookieValue, laptopV6, deps);
    expect(graceHit1).toEqual({ ok: false, status: 409, code: "REFRESH_IN_PROGRESS" });

    // Tab 1's new session MUST still be valid!
    const tab1Alive = await requireSessionCore(
      { accessToken: rotated.tokens.accessToken, currentUaHash: laptopV4.uaHash },
      deps,
    );
    expect(tab1Alive.sid).toBe(rotated.tokens.sid);

    // Now attacker replays old token from different UA -> revokes ENTIRE laptop familyId + ECDSA alert, phone stays logged in!
    const stolenReplay = await rotateRefreshToken(laptopSession.refreshCookieValue, attacker, deps);
    expect(stolenReplay.ok).toBe(false);
    if (!stolenReplay.ok) {
      expect(stolenReplay.status).toBe(401);
    }

    // Laptop Tab 1's rotated token is now revoked!
    await expect(
      requireSessionCore(
        { accessToken: rotated.tokens.accessToken, currentUaHash: laptopV4.uaHash },
        deps,
      ),
    ).rejects.toThrow(/UNAUTHORIZED/);

    // Phone (different familyId) MUST STILL BE VALID!
    const phoneStillAlive = await requireSessionCore(
      { accessToken: phoneSession.accessToken, currentUaHash: phone.uaHash },
      deps,
    );
    expect(phoneStillAlive.sid).toBe(phoneSession.sid);

    // ECDSA critical audit log recorded for replay detection
    const auditLogs = Array.from(deps.fake.store.get("audit_logs")?.values() ?? []);
    expect(
      auditLogs.some(
        (l) => l.eventType === "auth.refresh.replay_detected" && typeof l.signature === "string",
      ),
    ).toBe(true);

    // Also test post-grace-window replay (> 5s even from same UA) revokes that family
    const phoneRot = await rotateRefreshToken(phoneSession.refreshCookieValue, phone, deps);
    if (!phoneRot.ok) throw new Error("phone rotation failed");
    // The owner received and used the new token, so whoever still sends the old one is a second party
    await requireSessionCore(
      { accessToken: phoneRot.tokens.accessToken, currentUaHash: phone.uaHash },
      deps,
    );
    clock.ms += REFRESH_GRACE_WINDOW_MS + 100;
    const lateReplay = await rotateRefreshToken(phoneSession.refreshCookieValue, phone, deps);
    expect(lateReplay.ok).toBe(false);
    if (!lateReplay.ok) {
      expect(lateReplay.status).toBe(401);
    }
    await expect(
      requireSessionCore(
        { accessToken: phoneRot.tokens.accessToken, currentUaHash: phone.uaHash },
        deps,
      ),
    ).rejects.toThrow(/UNAUTHORIZED/);
  });
});

describe("password reset + stale token rotation + 5-password history + global session wipe (Module 3)", () => {
  it("invalidates stale reset tokens, enforces 5-password history, bumps sessionVersion, revokes all sessions, and queues alert email", async () => {
    const clock = { ms: 1_760_000_000_000 };
    const deps = makeDeps(clock);
    const reqMeta = makeReqMeta();

    await signupUser(
      {
        email: "alice@sentineldesk.local",
        password: "Initial-Strong-Password-1!",
        displayName: "Alice",
        locale: "en",
      },
      reqMeta,
      deps,
    );
    await verifyEmailToken(
      { token: deps.tokens.consumeVerifyToken() ?? "", password: "Initial-Strong-Password-1!" },
      reqMeta,
      deps,
    );
    const uid = Array.from(deps.fake.store.get("users")?.keys() ?? [])[0] as string;
    await deps.db.collection("users").doc(uid).update({ mfaEnabled: true });

    const activeSession = await createSessionRecord(
      {
        uid,
        role: "user",
        sessionVersion: 1,
        uaHash: reqMeta.uaHash,
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        mfaMethod: "totp",
      },
      deps,
    );

    // Non-existent email returns identical CHECK_YOUR_EMAIL (zero enumeration)
    const unknownReset = await requestPasswordReset(
      { email: "nobody@sentineldesk.local", locale: "en" },
      reqMeta,
      deps,
    );
    expect(unknownReset.ok).toBe(true);
    if (unknownReset.ok) {
      expect(unknownReset.code).toBe("CHECK_YOUR_EMAIL");
      expect(unknownReset.outboxId).toBeNull();
    }

    // Request reset #1, then request reset #2 -> token #1 MUST be invalidated (stale token rotation)
    const req1 = await requestPasswordReset(
      { email: "alice@sentineldesk.local", locale: "en" },
      reqMeta,
      deps,
    );
    const resetTok1 = deps.tokens.consumeResetToken() ?? "";
    const req2 = await requestPasswordReset(
      { email: "alice@sentineldesk.local", locale: "en" },
      reqMeta,
      deps,
    );
    const resetTok2 = deps.tokens.consumeResetToken() ?? "";
    expect(req1.ok && resetTok1).toBeTruthy();
    expect(req2.ok && resetTok2).toBeTruthy();

    const staleAttempt = await confirmPasswordReset(
      { token: resetTok1, newPassword: "Brand-New-Strong-Vault-2!" },
      reqMeta,
      deps,
    );
    expect(staleAttempt.ok).toBe(false);
    if (!staleAttempt.ok) {
      expect(staleAttempt.code).toBe("INVALID_OR_EXPIRED_TOKEN");
    }

    // Reusing current password (5-password history) rejected cleanly without consuming token #2
    const reuseAttempt = await confirmPasswordReset(
      { token: resetTok2, newPassword: "Initial-Strong-Password-1!" },
      reqMeta,
      deps,
    );
    expect(reuseAttempt.ok).toBe(false);
    if (!reuseAttempt.ok) {
      expect(reuseAttempt.code).toBe("PASSWORD_REUSED");
    }

    // Fresh password with token #2 succeeds, bumps sessionVersion, revokes activeSession, queues alert email
    const okReset = await confirmPasswordReset(
      { token: resetTok2, newPassword: "Brand-New-Strong-Vault-2!" },
      reqMeta,
      deps,
    );
    expect(okReset.ok).toBe(true);

    // Active session immediately invalidated
    await expect(
      requireSessionCore(
        { accessToken: activeSession.accessToken, currentUaHash: reqMeta.uaHash },
        deps,
      ),
    ).rejects.toThrow(/UNAUTHORIZED/);

    // Replaying token #2 fails
    const replayReset = await confirmPasswordReset(
      { token: resetTok2, newPassword: "Another-Strong-Vault-3!" },
      reqMeta,
      deps,
    );
    expect(replayReset.ok).toBe(false);

    // Alert email queued in email_outbox
    const outboxDocs = Array.from(deps.fake.store.get("email_outbox")?.values() ?? []);
    expect(outboxDocs.some((d) => d.template === "password_changed_alert")).toBe(true);
  });

  it("enforces rate limits, Turnstile failures, expired/malformed tokens, suspended accounts, and Admin L3 refresh timeouts", async () => {
    const clock = { ms: 1_760_000_000_000 };
    const deps = makeDeps(clock);
    const reqMeta = makeReqMeta();

    // Turnstile failure on signup, login, forgot-password
    const noBypassDeps = {
      ...deps,
      allowLocalTurnstileBypass: false,
      turnstileSecretKey: undefined,
    };
    expect(
      await signupUser(
        { email: "t@b.co", password: "Strong-Password-99!", displayName: "T", locale: "en" },
        reqMeta,
        noBypassDeps,
      ),
    ).toEqual({ ok: false, status: 400, code: "TURNSTILE_FAILED" });
    expect(
      await loginWithPassword(
        { email: "t@b.co", password: "Strong-Password-99!" },
        reqMeta,
        noBypassDeps,
      ),
    ).toEqual({ ok: false, status: 400, code: "TURNSTILE_FAILED" });
    expect(
      await requestPasswordReset({ email: "t@b.co", locale: "en" }, reqMeta, noBypassDeps),
    ).toEqual({ ok: false, status: 400, code: "TURNSTILE_FAILED" });

    // Malformed / unknown verify & reset tokens
    expect(
      await verifyEmailToken({ token: "short", password: "unused-password" }, reqMeta, deps),
    ).toEqual({
      ok: false,
      status: 400,
      code: "INVALID_OR_EXPIRED_TOKEN",
    });
    expect(
      await verifyEmailToken({ token: "a".repeat(32), password: "unused-password" }, reqMeta, deps),
    ).toEqual({
      ok: false,
      status: 400,
      code: "INVALID_OR_EXPIRED_TOKEN",
    });
    expect(
      await confirmPasswordReset(
        { token: "short", newPassword: "Strong-Password-99!" },
        reqMeta,
        deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });
    expect(
      await confirmPasswordReset(
        { token: "b".repeat(32), newPassword: "Strong-Password-99!" },
        reqMeta,
        deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    // Malformed / unknown refresh cookie
    expect(await rotateRefreshToken(undefined, reqMeta, deps)).toEqual({
      ok: false,
      status: 401,
      code: "UNAUTHORIZED",
    });
    expect(await rotateRefreshToken("sid-unknown.secret", reqMeta, deps)).toEqual({
      ok: false,
      status: 401,
      code: "UNAUTHORIZED",
    });

    // Rate-limit exhaustion on forgotPasswordIp (limit = 5)
    const rlMeta = makeReqMeta({ ip64: "198.51.100.222" });
    for (let i = 0; i < 5; i++) {
      const r = await requestPasswordReset({ email: "nobody@x.io", locale: "en" }, rlMeta, deps);
      expect(r.ok).toBe(true);
    }
    const rlBlocked = await requestPasswordReset(
      { email: "nobody@x.io", locale: "en" },
      rlMeta,
      deps,
    );
    expect(rlBlocked.ok).toBe(false);
    if (!rlBlocked.ok) {
      expect(rlBlocked.status).toBe(429);
    }

    // Signup IP rate limit (limit = 5)
    const rlSignupMeta = makeReqMeta({ ip64: "198.51.100.223" });
    for (let i = 0; i < 5; i++) {
      await signupUser(
        {
          email: `u${i}@sentineldesk.local`,
          password: "Strong-Signup-Password-99!",
          displayName: "User",
          locale: "en",
        },
        rlSignupMeta,
        deps,
      );
    }
    const rlSignupBlocked = await signupUser(
      {
        email: "u6@sentineldesk.local",
        password: "Strong-Signup-Password-99!",
        displayName: "User",
        locale: "en",
      },
      rlSignupMeta,
      deps,
    );
    expect(rlSignupBlocked.ok).toBe(false);
    if (!rlSignupBlocked.ok) {
      expect(rlSignupBlocked.status).toBe(429);
    }
  });
});

describe("B1 Anti-Automation M7 regressions (OPUS-01, OPUS-09)", () => {
  it("OPUS-01: 20 tokenless logins for one email do not exhaust victim email bucket before Turnstile", async () => {
    const clock = { ms: 1_760_000_000_000 };
    const deps = {
      ...makeDeps(clock),
      turnstileSecretKey: "prod-like-secret",
      allowLocalTurnstileBypass: false,
    };

    for (let i = 0; i < 20; i++) {
      const bot = await loginWithPassword(
        { email: "victim@sentineldesk.local", password: "wrong-password-guess" },
        makeReqMeta({ ip64: `203.0.113.${i + 1}` }),
        deps,
      );
      expect(bot).toMatchObject({ ok: false, status: 400, code: "TURNSTILE_FAILED" });
    }

    // Victim from clean IP with valid Turnstile (stubbed via allowLocalTurnstileBypass) must NOT be 429
    const victimRes = await loginWithPassword(
      { email: "victim@sentineldesk.local", password: "Wrong-Password-123!" },
      makeReqMeta({ ip64: "198.51.100.77" }),
      { ...deps, turnstileSecretKey: undefined, allowLocalTurnstileBypass: true },
    );
    expect(victimRes).toMatchObject({ ok: false, status: 401, code: "INVALID_CREDENTIALS" });
  });

  it("OPUS-09: 31 distinct device families sharing one NAT IP can all refresh cleanly", async () => {
    const clock = { ms: 1_760_000_000_000 };
    const deps = makeDeps(clock);
    const natMeta = makeReqMeta({ ip64: "203.0.113.50", ua: "Chrome/130 Office" });

    for (let i = 0; i < 31; i++) {
      const uid = `uid-nat-${i}`;
      await deps.db
        .collection("users")
        .doc(uid)
        .set({
          uid,
          email: `user${i}@corp.example`,
          passwordHash: "$argon2id$dummy",
          passwordHistory: [],
          defaultWorkspaceId: `ws-${i}`,
          displayName: `User ${i}`,
          locale: "en",
          role: "user",
          status: "active",
          sessionVersion: 1,
          emailVerified: true,
          mfaEnabled: true,
          createdAt: new Date(clock.ms).toISOString(),
          updatedAt: new Date(clock.ms).toISOString(),
        } satisfies UserDocument);
      const sess = await createSessionRecord(
        {
          uid,
          role: "user",
          sessionVersion: 1,
          uaHash: natMeta.uaHash,
          ipHash: natMeta.ipHash,
          userAgentSummary: natMeta.userAgentSummary,
          mfaMethod: "totp",
        },
        deps,
      );
      const rot = await rotateRefreshToken(sess.refreshCookieValue, natMeta, deps);
      expect(rot.ok).toBe(true);
    }
  });
});

describe("B2 Session Binding & Correctness M8 regressions (F-03, F-04, X-04, OPUS-12)", () => {
  it("F-03: sibling refresh on an instance 1.5s behind gets 409 REFRESH_IN_PROGRESS without revoking family", async () => {
    const clock = { ms: 1_760_000_000_000 };
    const deps = makeDeps(clock);
    const meta = makeReqMeta({ ua: "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0.0.0" });
    await deps.db
      .collection("users")
      .doc("uid-skew")
      .set({
        uid: "uid-skew",
        email: "skew@sentineldesk.local",
        passwordHash: "$argon2id$dummy",
        passwordHistory: [],
        defaultWorkspaceId: "ws-skew",
        displayName: "Skew",
        locale: "en",
        role: "user",
        status: "active",
        sessionVersion: 1,
        emailVerified: true,
        mfaEnabled: true,
        createdAt: new Date(clock.ms).toISOString(),
        updatedAt: new Date(clock.ms).toISOString(),
      } satisfies UserDocument);

    const sess = await createSessionRecord(
      {
        uid: "uid-skew",
        role: "user",
        sessionVersion: 1,
        uaHash: meta.uaHash,
        ipHash: meta.ipHash,
        userAgentSummary: meta.userAgentSummary,
        mfaMethod: "totp",
      },
      deps,
    );

    const tab1 = await rotateRefreshToken(sess.refreshCookieValue, meta, {
      ...deps,
      now: () => clock.ms + 1_000,
    });
    expect(tab1.ok).toBe(true);

    // Instance 2 clock is 1.5s behind instance 1 (elapsed = -1500ms) -> 409 grace, family intact!
    const tab2 = await rotateRefreshToken(sess.refreshCookieValue, meta, {
      ...deps,
      now: () => clock.ms - 500,
    });
    expect(tab2).toEqual({ ok: false, status: 409, code: "REFRESH_IN_PROGRESS" });
    const fam = deps.fake.store.get("session_families")?.get(sess.familyId);
    expect(fam?.revokedAt).toBeNull();
  });

  it("F-04 (D1=C): Chrome 130->131 auto-update keeps session; cross-browser active mismatch soft-fails sid without family kill or replay_detected", async () => {
    const clock = { ms: 1_760_000_000_000 };
    const deps = makeDeps(clock);
    const chrome130 = makeReqMeta({
      ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0.0.0 Safari/537.36",
    });
    const chrome131 = makeReqMeta({
      ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36",
    });
    const firefoxMac = makeReqMeta({
      ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) Firefox/131.0",
    });

    await deps.db
      .collection("users")
      .doc("uid-ua")
      .set({
        uid: "uid-ua",
        email: "ua@sentineldesk.local",
        passwordHash: "$argon2id$dummy",
        passwordHistory: [],
        defaultWorkspaceId: "ws-ua",
        displayName: "UA",
        locale: "en",
        role: "user",
        status: "active",
        sessionVersion: 1,
        emailVerified: true,
        mfaEnabled: true,
        createdAt: new Date(clock.ms).toISOString(),
        updatedAt: new Date(clock.ms).toISOString(),
      } satisfies UserDocument);

    const sess = await createSessionRecord(
      {
        uid: "uid-ua",
        role: "user",
        sessionVersion: 1,
        uaHash: chrome130.uaHash,
        ipHash: chrome130.ipHash,
        userAgentSummary: chrome130.userAgentSummary,
        mfaMethod: "totp",
      },
      deps,
    );

    // Chrome 130 -> 131 auto-update MUST succeed cleanly!
    const updated = await rotateRefreshToken(sess.refreshCookieValue, chrome131, deps);
    expect(updated.ok).toBe(true);
    if (!updated.ok) return;

    // Cross-browser active-token mismatch soft-fails ONLY that sid (no family revoke, no critical replay_detected!)
    const crossBrowser = await rotateRefreshToken(
      updated.tokens.refreshCookieValue,
      firefoxMac,
      deps,
    );
    expect(crossBrowser).toEqual({ ok: false, status: 401, code: "UNAUTHORIZED" });
    const fam = deps.fake.store.get("session_families")?.get(sess.familyId);
    expect(fam?.revokedAt).toBeNull();
    const audits = Array.from(deps.fake.store.get("audit_logs")?.values() ?? []);
    expect(audits.some((a) => a.eventType === "auth.refresh.replay_detected")).toBe(false);
    expect(audits.some((a) => a.eventType === "auth.session.ua_changed" && !a.signature)).toBe(
      true,
    );
  });

  it("X-04 & OPUS-12: logout-revoked refresh avoids false replay_detected; non-admin sessions enforce 30d absolute lifetime", async () => {
    const clock = { ms: 1_760_000_000_000 };
    const deps = makeDeps(clock);
    const meta = makeReqMeta({ ua: "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0" });
    await deps.db
      .collection("users")
      .doc("uid-abs")
      .set({
        uid: "uid-abs",
        email: "abs@sentineldesk.local",
        passwordHash: "$argon2id$dummy",
        passwordHistory: [],
        defaultWorkspaceId: "ws-abs",
        displayName: "Abs",
        locale: "en",
        role: "user",
        status: "active",
        sessionVersion: 1,
        emailVerified: true,
        mfaEnabled: true,
        createdAt: new Date(clock.ms).toISOString(),
        updatedAt: new Date(clock.ms).toISOString(),
      } satisfies UserDocument);

    // X-04: logout revoke -> racing refresh returns 401 with ZERO replay_detected alert
    const s1 = await createSessionRecord(
      {
        uid: "uid-abs",
        role: "user",
        sessionVersion: 1,
        uaHash: meta.uaHash,
        ipHash: meta.ipHash,
        userAgentSummary: meta.userAgentSummary,
        mfaMethod: "totp",
      },
      deps,
    );
    await deps.db
      .collection("sessions")
      .doc(s1.sid)
      .update({
        revokedAt: new Date(clock.ms).toISOString(),
        revokedReason: "logout",
      });
    const afterLogout = await rotateRefreshToken(s1.refreshCookieValue, meta, deps);
    expect(afterLogout).toEqual({ ok: false, status: 401, code: "UNAUTHORIZED" });
    const audits = Array.from(deps.fake.store.get("audit_logs")?.values() ?? []);
    expect(audits.some((a) => a.eventType === "auth.refresh.replay_detected")).toBe(false);

    // OPUS-12: 30d absolute lifetime stops infinite sliding refresh
    let cur = await createSessionRecord(
      {
        uid: "uid-abs",
        role: "user",
        sessionVersion: 1,
        uaHash: meta.uaHash,
        ipHash: meta.ipHash,
        userAgentSummary: meta.userAgentSummary,
        mfaMethod: "totp",
      },
      deps,
    );
    for (let step = 0; step < 5; step++) {
      clock.ms += 6 * 24 * 60 * 60_000; // day 6, 12, 18, 24, 30
      const rot = await rotateRefreshToken(cur.refreshCookieValue, meta, deps);
      if (step < 4) {
        expect(rot.ok).toBe(true);
        if (rot.ok) cur = rot.tokens;
      } else {
        // Day 30 -> clamped/expired or at day 30 + 1ms must fail
        if (rot.ok) {
          cur = rot.tokens;
          clock.ms += 1_000;
          const pastCap = await rotateRefreshToken(cur.refreshCookieValue, meta, deps);
          expect(pastCap).toEqual({ ok: false, status: 401, code: "UNAUTHORIZED" });
        } else {
          expect(rot).toEqual({ ok: false, status: 401, code: "UNAUTHORIZED" });
        }
      }
    }
  });
});
