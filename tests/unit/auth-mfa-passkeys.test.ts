import crypto from "node:crypto";
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";
import * as OTPAuth from "otpauth";
import { describe, expect, it } from "vitest";
import { computeUaHash, hashTokenSha256 } from "@/server/auth/helpers";
import { loginWithPassword } from "@/server/auth/login";
import { confirmTotpSetup, startTotpSetup, verifyMfaChallenge } from "@/server/auth/mfa";
import {
  finishPasskeyAuthentication,
  finishPasskeyRegistration,
  startPasskeyAuthentication,
  startPasskeyRegistration,
} from "@/server/auth/passkeys";
import { requireSessionCore } from "@/server/auth/session";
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
const TOTP_REPLAY_KEY = deriveKeyFromHex(MASTER_HEX, SALT_HEX, HKDF_PURPOSES.TOTP_REPLAY_HMAC, 32);
const BACKUP_CODE_KEY = deriveKeyFromHex(MASTER_HEX, SALT_HEX, HKDF_PURPOSES.BACKUP_CODE_HMAC, 32);
const WEBAUTHN_COOKIE_KEY = deriveKeyFromHex(
  MASTER_HEX,
  SALT_HEX,
  HKDF_PURPOSES.WEBAUTHN_CHALLENGE_COOKIE,
  32,
);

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
    totpReplayKey: TOTP_REPLAY_KEY,
    backupCodeKey: BACKUP_CODE_KEY,
    webauthnCookieKey: WEBAUTHN_COOKIE_KEY,
    appBaseUrl: "http://localhost:3000",
    webauthnRpId: "localhost",
    webauthnRpName: "SentinelDesk",
    allowLocalTurnstileBypass: true,
    constantTimeFloorMs: 1,
    now: () => nowRef.ms,
    onTokenIssued: tokens.onTokenIssued,
    tokens,
  };
}

function makeReqMeta(arg: string | { ip64?: string; ua?: string } = "Mozilla/5.0 Chrome/130") {
  const ua = typeof arg === "string" ? arg : (arg.ua ?? "Mozilla/5.0 Chrome/130");
  const ip64 = typeof arg === "string" ? "203.0.113.20" : (arg.ip64 ?? "203.0.113.20");
  return {
    clientIp: ip64,
    ip64,
    ipHash: hashTokenSha256(ip64),
    uaHash: computeUaHash(ua, UA_KEY),
    userAgentSummary: "Chrome / Windows",
    requestId: `req-mfa-${ip64}`,
  };
}

function totpCodeAt(secretBase32: string, ms: number): string {
  return new OTPAuth.TOTP({
    issuer: "SentinelDesk",
    algorithm: "SHA1",
    digits: 6,
    period: 30,
    secret: OTPAuth.Secret.fromBase32(secretBase32),
  }).generate({ timestamp: ms });
}

describe("TOTP enrollment, monotonic replay defense, and 80-bit single-use backup codes (ASVS V6.3.3 & V6.4.2)", () => {
  it("completes mandatory TOTP setup, issues 10 80-bit backup codes + full session, blocks TOTP replay, and consumes backup code once", async () => {
    const clock = { ms: 1_760_000_040_000 };
    const deps = makeDeps(clock);
    const reqMeta = makeReqMeta();

    await signupUser(
      {
        email: "alice@sentineldesk.local",
        password: "Strong-MFA-Password-99!",
        displayName: "Alice",
        locale: "en",
      },
      reqMeta,
      deps,
    );
    await verifyEmailToken(
      { token: deps.tokens.consumeVerifyToken() ?? "", password: "Strong-MFA-Password-99!" },
      reqMeta,
      deps,
    );
    const uid = Array.from(deps.fake.store.get("users")?.keys() ?? [])[0] as string;

    // 1. Start TOTP setup -> returns local SVG QR + setupToken
    const setup = await startTotpSetup({ uid, email: "alice@sentineldesk.local" }, deps);
    expect(setup.ok).toBe(true);
    if (!setup.ok) return;
    expect(setup.qrSvg).toContain("<svg");
    expect(setup.setupToken.length).toBeGreaterThanOrEqual(32);

    // 2. Wrong TOTP code rejected
    const badConfirm = await confirmTotpSetup(
      { uid, setupToken: setup.setupToken, code: "000000", issueSession: true },
      reqMeta,
      deps,
    );
    expect(badConfirm.ok).toBe(false);

    // 3. Valid TOTP code confirms setup, issues 10 80-bit backup codes + full session
    const validCode0 = totpCodeAt(setup.secretBase32, clock.ms);
    const confirmed = await confirmTotpSetup(
      { uid, setupToken: setup.setupToken, code: validCode0, issueSession: true },
      reqMeta,
      deps,
    );
    expect(confirmed.ok).toBe(true);
    if (!confirmed.ok) return;
    expect(confirmed.backupCodes).toHaveLength(10);
    expect(confirmed.tokens).toBeDefined();

    // Session is valid via requireSessionCore
    const active = await requireSessionCore(
      { accessToken: confirmed.tokens?.accessToken, currentUaHash: reqMeta.uaHash },
      deps,
    );
    expect(active.uid).toBe(uid);

    // 4. Next login requires MFA challenge -> replaying same TOTP step (monotonic guard!) MUST fail
    const loginRes = await loginWithPassword(
      { email: "alice@sentineldesk.local", password: "Strong-MFA-Password-99!" },
      reqMeta,
      deps,
    );
    expect(loginRes.ok && loginRes.nextStep === "mfa_verify").toBe(true);
    if (!loginRes.ok || loginRes.nextStep !== "mfa_verify") return;

    const sameStepReplay = await verifyMfaChallenge(
      { challengeToken: loginRes.challengeToken, method: "totp", code: validCode0 },
      reqMeta,
      deps,
    );
    expect(sameStepReplay.ok).toBe(false);

    // 5. Advance 30s -> fresh TOTP code succeeds and consumes the challenge
    clock.ms += 30_000;
    const validCode1 = totpCodeAt(setup.secretBase32, clock.ms);
    const okMfa = await verifyMfaChallenge(
      { challengeToken: loginRes.challengeToken, method: "totp", code: validCode1 },
      reqMeta,
      deps,
    );
    expect(okMfa.ok).toBe(true);

    // 6. Login again and verify with an 80-bit backup code -> succeeds once, then rejected on reuse
    const login2 = await loginWithPassword(
      { email: "alice@sentineldesk.local", password: "Strong-MFA-Password-99!" },
      reqMeta,
      deps,
    );
    expect(login2.ok && login2.nextStep === "mfa_verify").toBe(true);
    if (!login2.ok || login2.nextStep !== "mfa_verify") return;

    const backupCode = (confirmed.backupCodes?.[0] ?? "") as string;
    const okBackup = await verifyMfaChallenge(
      { challengeToken: login2.challengeToken, method: "backup", code: backupCode },
      reqMeta,
      deps,
    );
    expect(okBackup.ok).toBe(true);

    const login3 = await loginWithPassword(
      { email: "alice@sentineldesk.local", password: "Strong-MFA-Password-99!" },
      reqMeta,
      deps,
    );
    if (!login3.ok || login3.nextStep !== "mfa_verify") return;
    const reusedBackup = await verifyMfaChallenge(
      { challengeToken: login3.challengeToken, method: "backup", code: backupCode },
      reqMeta,
      deps,
    );
    expect(reusedBackup.ok).toBe(false);
  });
});

describe("WebAuthn FIDO2 Passkeys — synced counter=0, nullable uid discoverable cookie, backup codes on setup (ASVS L3 V6.3.3)", () => {
  it("registers passkey (provisioning backup codes to prevent Last-Admin deadlock), supports synced counter===0 login with discoverable null-uid cookie, and blocks counter regression", async () => {
    const clock = { ms: 1_760_000_000_000 };
    const deps = makeDeps(clock);
    const reqMeta = makeReqMeta();

    await signupUser(
      {
        email: "admin@sentineldesk.local",
        password: "Strong-Passkey-Password-99!",
        displayName: "Admin",
        locale: "en",
      },
      reqMeta,
      deps,
    );
    await verifyEmailToken(
      { token: deps.tokens.consumeVerifyToken() ?? "", password: "Strong-Passkey-Password-99!" },
      reqMeta,
      deps,
    );
    const uid = Array.from(deps.fake.store.get("users")?.keys() ?? [])[0] as string;

    // 1. Start Passkey registration
    const regStart = await startPasskeyRegistration(
      { uid, email: "admin@sentineldesk.local", displayName: "Admin" },
      reqMeta,
      deps,
    );
    expect(regStart.ok).toBe(true);
    if (!regStart.ok) return;
    expect(regStart.options.challenge.length).toBeGreaterThan(10);
    expect(regStart.signedChallengeCookie).toContain(".");

    // 2. Finish Passkey registration with synced passkey (counter === 0)
    const credId = "cred_synced_001";
    const dummyRegResponse = {
      id: credId,
      rawId: credId,
      type: "public-key",
    } as unknown as RegistrationResponseJSON;
    const regFinish = await finishPasskeyRegistration(
      {
        uid,
        signedChallengeCookie: regStart.signedChallengeCookie,
        response: dummyRegResponse,
        name: "MacBook Touch ID",
        issueSession: true,
      },
      reqMeta,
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
            id: credId,
            publicKey: new Uint8Array(32).fill(7),
            counter: 0,
            transports: ["internal"],
          },
        },
      }),
    );

    expect(regFinish.ok).toBe(true);
    if (!regFinish.ok) return;
    // ADR-02: Passkey enrollment MUST provision 80-bit backup codes if none exist yet!
    expect(regFinish.backupCodes).toHaveLength(10);
    expect(regFinish.tokens).toBeDefined();

    // 3. Discoverable passwordless login (uid === null) bound strictly to signed HttpOnly cookie
    const authStart = await startPasskeyAuthentication({}, reqMeta, deps);
    expect(authStart.ok).toBe(true);
    if (!authStart.ok) return;
    expect(authStart.signedChallengeCookie).toContain(".");

    // Tampered cookie MUST fail closed
    const badCookieLogin = await finishPasskeyAuthentication(
      {
        signedChallengeCookie: `${authStart.signedChallengeCookie}tamper`,
        response: {
          id: credId,
          rawId: credId,
          type: "public-key",
        } as unknown as AuthenticationResponseJSON,
      },
      reqMeta,
      deps,
    );
    expect(badCookieLogin.ok).toBe(false);

    // Valid synced passkey assertion with newCounter === 0 MUST SUCCEED (ADR-02!)
    const syncedLogin = await finishPasskeyAuthentication(
      {
        signedChallengeCookie: authStart.signedChallengeCookie,
        response: {
          id: credId,
          rawId: credId,
          type: "public-key",
        } as unknown as AuthenticationResponseJSON,
      },
      reqMeta,
      deps,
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
    expect(syncedLogin.ok).toBe(true);

    // 4. Hardware token with non-zero counter (5) -> counter regression (<= 5) MUST fail as cloned authenticator!
    await deps.db.collection("passkeys").doc(hashTokenSha256(credId)).update({ counter: 5 });
    const authStart2 = await startPasskeyAuthentication({}, reqMeta, deps);
    expect(authStart2.ok).toBe(true);
    if (!authStart2.ok) return;
    const regressed = await finishPasskeyAuthentication(
      {
        signedChallengeCookie: authStart2.signedChallengeCookie,
        response: {
          id: credId,
          rawId: credId,
          type: "public-key",
        } as unknown as AuthenticationResponseJSON,
      },
      reqMeta,
      deps,
      async () => ({
        verified: true,
        authenticationInfo: {
          credentialID: credId,
          newCounter: 4,
          userVerified: true,
          credentialDeviceType: "singleDevice",
          credentialBackedUp: false,
          origin: "http://localhost:3000",
          rpID: "localhost",
        },
      }),
    );
    expect(regressed.ok).toBe(false);
    if (!regressed.ok) {
      expect(regressed.code).toBe("PASSKEY_COUNTER_ANOMALY");
    }

    // 5. Duplicate passkey credential registration returns 409 PASSKEY_ALREADY_REGISTERED
    const dupStart = await startPasskeyRegistration(
      { uid, email: "admin@sentineldesk.local", displayName: "Admin" },
      reqMeta,
      deps,
    );
    expect(dupStart.ok).toBe(true);
    if (!dupStart.ok) return;
    expect(dupStart.options.excludeCredentials?.length).toBe(1);
    const dupFinish = await finishPasskeyRegistration(
      {
        uid,
        signedChallengeCookie: dupStart.signedChallengeCookie,
        response: dummyRegResponse,
        name: "Duplicate",
        issueSession: false,
      },
      reqMeta,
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
            id: credId,
            publicKey: new Uint8Array(32).fill(7),
            counter: 0,
            transports: ["internal"],
          },
        },
      }),
    );
    expect(dupFinish).toEqual({ ok: false, status: 409, code: "PASSKEY_ALREADY_REGISTERED" });

    // 6. Invalid / expired TOTP setup token & MFA challenge error paths
    expect(
      await confirmTotpSetup(
        { uid, setupToken: "short", code: "123456", issueSession: false },
        reqMeta,
        deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_SETUP_TOKEN" });
    expect(
      await confirmTotpSetup(
        { uid, setupToken: "x".repeat(32), code: "123456", issueSession: false },
        reqMeta,
        deps,
      ),
    ).toEqual({ ok: false, status: 400, code: "INVALID_SETUP_TOKEN" });
    expect(
      await verifyMfaChallenge(
        { challengeToken: "short", method: "totp", code: "123456" },
        reqMeta,
        deps,
      ),
    ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });
    expect(
      await verifyMfaChallenge(
        { challengeToken: "y".repeat(32), method: "totp", code: "123456" },
        reqMeta,
        deps,
      ),
    ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });

    // 7. MFA-step passkey authentication (with bound mfaChallengeToken)
    const pwLogin = await loginWithPassword(
      { email: "admin@sentineldesk.local", password: "Strong-Passkey-Password-99!" },
      reqMeta,
      deps,
    );
    if (pwLogin.ok && pwLogin.nextStep === "mfa_verify") {
      const mfaPkStart = await startPasskeyAuthentication(
        { mfaChallengeToken: pwLogin.challengeToken },
        reqMeta,
        deps,
      );
      expect(mfaPkStart.ok).toBe(true);
      if (!mfaPkStart.ok) return;
      expect(mfaPkStart.options.allowCredentials?.length).toBe(1);
      const mfaPkOk = await finishPasskeyAuthentication(
        {
          signedChallengeCookie: mfaPkStart.signedChallengeCookie,
          response: {
            id: credId,
            rawId: credId,
            type: "public-key",
          } as unknown as AuthenticationResponseJSON,
        },
        reqMeta,
        deps,
        async () => ({
          verified: true,
          authenticationInfo: {
            credentialID: credId,
            newCounter: 6,
            userVerified: true,
            credentialDeviceType: "singleDevice",
            credentialBackedUp: false,
            origin: "http://localhost:3000",
            rpID: "localhost",
          },
        }),
      );
      expect(mfaPkOk.ok).toBe(true);
    }
  });
});

describe("B1 Anti-Automation M7 regressions (OPUS-06, OPUS-08, OPUS-09 MFA NAT)", () => {
  it("OPUS-06: 10 consecutive failed MFA codes across fresh challenges lock account MFA, alert & audit, then unlock after window and reset on success", async () => {
    const clock = { ms: 1_760_000_000_000 };
    const deps = makeDeps(clock);
    const reqMeta = makeReqMeta();

    await signupUser(
      {
        email: "mfa-lock@sentineldesk.local",
        password: "Strong-Lock-Password-99!",
        displayName: "MfaLockUser",
        locale: "en",
      },
      reqMeta,
      deps,
    );
    await verifyEmailToken(
      { token: deps.tokens.consumeVerifyToken() ?? "", password: "Strong-Lock-Password-99!" },
      reqMeta,
      deps,
    );
    const uid = Array.from(deps.fake.store.get("users")?.keys() ?? [])[0] as string;

    const setup = await startTotpSetup({ uid, email: "mfa-lock@sentineldesk.local" }, deps);
    if (!setup.ok) throw new Error("setup failed");
    const totp = new OTPAuth.TOTP({
      issuer: "SentinelDesk",
      label: "mfa-lock@sentineldesk.local",
      algorithm: "SHA1",
      digits: 6,
      period: 30,
      secret: OTPAuth.Secret.fromBase32(setup.secretBase32),
    });
    const confirm = await confirmTotpSetup(
      {
        uid,
        setupToken: setup.setupToken,
        code: totp.generate({ timestamp: clock.ms }),
        issueSession: true,
      },
      reqMeta,
      deps,
    );
    expect(confirm.ok).toBe(true);
    clock.ms += 60_000;

    // 2 fresh challenges x 5 wrong codes = 10 consecutive failures -> locks account MFA!
    for (let c = 0; c < 2; c++) {
      const login = await loginWithPassword(
        { email: "mfa-lock@sentineldesk.local", password: "Strong-Lock-Password-99!" },
        makeReqMeta({ ip64: `203.0.113.${c + 1}` }),
        deps,
      );
      if (!login.ok || login.nextStep !== "mfa_verify") throw new Error("expected mfa_verify");
      for (let i = 0; i < 5; i++) {
        const wrong = await verifyMfaChallenge(
          { challengeToken: login.challengeToken, method: "totp", code: "000000" },
          makeReqMeta({ ip64: `192.0.2.${c * 5 + i + 1}` }),
          deps,
        );
        expect(wrong.ok).toBe(false);
        if (!wrong.ok) {
          if (c === 1 && i === 4) {
            // 10th failure triggers lock
            expect(wrong.status).toBe(429);
            expect(wrong.code).toBe("RATE_LIMITED");
          } else {
            expect(wrong.code).toBe("INVALID_MFA_CODE");
          }
        }
      }
    }

    // 3rd fresh challenge + VALID TOTP code MUST STILL BE LOCKED (429 RATE_LIMITED)!
    const login3 = await loginWithPassword(
      { email: "mfa-lock@sentineldesk.local", password: "Strong-Lock-Password-99!" },
      makeReqMeta({ ip64: "203.0.113.99" }),
      deps,
    );
    if (!login3.ok || login3.nextStep !== "mfa_verify") throw new Error("expected mfa_verify");
    const lockedAttempt = await verifyMfaChallenge(
      {
        challengeToken: login3.challengeToken,
        method: "totp",
        code: totp.generate({ timestamp: clock.ms }),
      },
      makeReqMeta({ ip64: "192.0.2.200" }),
      deps,
    );
    expect(lockedAttempt).toMatchObject({ ok: false, status: 429, code: "RATE_LIMITED" });

    // Critical audit event + alert outbox queued
    const audits = Array.from(deps.fake.store.get("audit_logs")?.values() ?? []);
    expect(
      audits.some((a) => a.eventType === "auth.mfa.locked" && typeof a.signature === "string"),
    ).toBe(true);

    // After 15m lockout expires, valid TOTP succeeds and resets mfaFailedCount to 0
    clock.ms += 16 * 60_000;
    const login4 = await loginWithPassword(
      { email: "mfa-lock@sentineldesk.local", password: "Strong-Lock-Password-99!" },
      makeReqMeta({ ip64: "203.0.113.100" }),
      deps,
    );
    if (!login4.ok || login4.nextStep !== "mfa_verify") throw new Error("expected mfa_verify");
    const unlockedOk = await verifyMfaChallenge(
      {
        challengeToken: login4.challengeToken,
        method: "totp",
        code: totp.generate({ timestamp: clock.ms }),
      },
      makeReqMeta({ ip64: "192.0.2.201" }),
      deps,
    );
    expect(unlockedOk.ok).toBe(true);
    const userDoc = deps.fake.store.get("users")?.get(uid);
    expect(userDoc?.mfaFailedCount).toBe(0);
    expect(userDoc?.mfaLockedUntil).toBeNull();
  });

  it("OPUS-08: discoverable passkey options create zero Firestore docs and replayed sealed assertion is rejected", async () => {
    const clock = { ms: 1_760_000_000_000 };
    const deps = makeDeps(clock);
    const reqMeta = makeReqMeta();

    await signupUser(
      {
        email: "stateless-pk@sentineldesk.local",
        password: "Strong-Stateless-Passkey-99!",
        displayName: "StatelessUser",
        locale: "en",
      },
      reqMeta,
      deps,
    );
    await verifyEmailToken(
      { token: deps.tokens.consumeVerifyToken() ?? "", password: "Strong-Stateless-Passkey-99!" },
      reqMeta,
      deps,
    );
    const uid = Array.from(deps.fake.store.get("users")?.keys() ?? [])[0] as string;

    const regStart = await startPasskeyRegistration(
      { uid, email: "stateless-pk@sentineldesk.local", displayName: "StatelessUser" },
      reqMeta,
      deps,
    );
    if (!regStart.ok) throw new Error("regStart failed");
    const credId = "cred_stateless_001";
    const regFinish = await finishPasskeyRegistration(
      {
        uid,
        signedChallengeCookie: regStart.signedChallengeCookie,
        response: {
          id: credId,
          rawId: credId,
          type: "public-key",
        } as unknown as RegistrationResponseJSON,
        name: "YubiKey",
        issueSession: true,
      },
      reqMeta,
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
            id: credId,
            publicKey: new Uint8Array(32).fill(9),
            counter: 0,
            transports: ["internal"],
          },
        },
      }),
    );
    expect(regFinish.ok).toBe(true);

    const beforeAuthTokenCount = deps.fake.store.get("auth_tokens")?.size ?? 0;

    // 25 unauthenticated discoverable options calls MUST write ZERO auth_tokens docs!
    let lastCookie = "";
    for (let i = 0; i < 25; i++) {
      const opt = await startPasskeyAuthentication(
        {},
        makeReqMeta({ ip64: `2001:db8:${i.toString(16)}:1::/64` }),
        deps,
      );
      expect(opt.ok).toBe(true);
      if (opt.ok) lastCookie = opt.signedChallengeCookie;
    }
    expect(deps.fake.store.get("auth_tokens")?.size ?? 0).toBe(beforeAuthTokenCount);

    // Failed signature MUST ALSO write zero auth_tokens docs
    const badSig = await finishPasskeyAuthentication(
      {
        signedChallengeCookie: lastCookie,
        response: {
          id: credId,
          rawId: credId,
          type: "public-key",
        } as unknown as AuthenticationResponseJSON,
      },
      reqMeta,
      deps,
      async () => ({ verified: false }) as never,
    );
    expect(badSig).toMatchObject({ ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" });
    expect(deps.fake.store.get("auth_tokens")?.size ?? 0).toBe(beforeAuthTokenCount);

    // Valid assertion succeeds once and writes 1 webauthn_used doc
    const goodAssertion = () =>
      finishPasskeyAuthentication(
        {
          signedChallengeCookie: lastCookie,
          response: {
            id: credId,
            rawId: credId,
            type: "public-key",
          } as unknown as AuthenticationResponseJSON,
        },
        reqMeta,
        deps,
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
    const first = await goodAssertion();
    expect(first.ok).toBe(true);
    expect(deps.fake.store.get("auth_tokens")?.size ?? 0).toBe(beforeAuthTokenCount + 1);

    // Replaying the exact same sealed cookie + assertion MUST fail closed!
    const replay = await goodAssertion();
    expect(replay).toMatchObject({ ok: false, status: 401, code: "INVALID_CHALLENGE" });
  });

  it("OPUS-09: 11 distinct users completing MFA behind one corporate NAT IP are not throttled", async () => {
    const clock = { ms: 1_760_000_000_000 };
    const deps = makeDeps(clock);
    const natMeta = makeReqMeta({ ip64: "203.0.113.88" });

    for (let i = 0; i < 11; i++) {
      const email = `nat-mfa-${i}@sentineldesk.local`;
      const pw = `Strong-Nat-Mfa-Pass-${i}!`;
      await signupUser(
        { email, password: pw, displayName: `Nat ${i}`, locale: "en" },
        makeReqMeta({ ip64: `198.51.100.${i + 1}` }),
        deps,
      );
      await verifyEmailToken(
        { token: deps.tokens.consumeVerifyToken() ?? "", password: pw },
        makeReqMeta({ ip64: `198.51.100.${i + 1}` }),
        deps,
      );
      const usersMap = deps.fake.store.get("users");
      const uid = Array.from(usersMap?.values() ?? []).find((u) => u.email === email)
        ?.uid as string;
      const setup = await startTotpSetup({ uid, email }, deps);
      if (!setup.ok) throw new Error("setup failed");
      const totp = new OTPAuth.TOTP({
        issuer: "SentinelDesk",
        label: email,
        algorithm: "SHA1",
        digits: 6,
        period: 30,
        secret: OTPAuth.Secret.fromBase32(setup.secretBase32),
      });
      await confirmTotpSetup(
        {
          uid,
          setupToken: setup.setupToken,
          code: totp.generate({ timestamp: clock.ms }),
          issueSession: true,
        },
        natMeta,
        deps,
      );
      clock.ms += 31_000;
      const login = await loginWithPassword(
        { email, password: pw },
        makeReqMeta({ ip64: `198.51.100.${i + 50}` }),
        deps,
      );
      if (!login.ok || login.nextStep !== "mfa_verify") throw new Error("expected mfa_verify");
      const verified = await verifyMfaChallenge(
        {
          challengeToken: login.challengeToken,
          method: "totp",
          code: totp.generate({ timestamp: clock.ms }),
        },
        natMeta,
        deps,
      );
      expect(verified.ok).toBe(true);
    }
  });
});
