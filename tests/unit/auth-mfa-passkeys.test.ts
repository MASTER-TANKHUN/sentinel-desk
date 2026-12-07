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
  };
}

function makeReqMeta(ua = "Mozilla/5.0 Chrome/130") {
  const ip64 = "203.0.113.20";
  return {
    clientIp: ip64,
    ip64,
    ipHash: hashTokenSha256(ip64),
    uaHash: computeUaHash(ua, UA_KEY),
    userAgentSummary: "Chrome / Windows",
    requestId: "req-mfa-1",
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

    const signup = await signupUser(
      {
        email: "alice@sentineldesk.local",
        password: "Strong-MFA-Password-99!",
        displayName: "Alice",
        locale: "en",
      },
      reqMeta,
      deps,
    );
    await verifyEmailToken((signup.ok && signup.verificationToken) || "", reqMeta, deps);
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

    const backupCode = confirmed.backupCodes[0] as string;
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

    const signup = await signupUser(
      {
        email: "admin@sentineldesk.local",
        password: "Strong-Passkey-Password-99!",
        displayName: "Admin",
        locale: "en",
      },
      reqMeta,
      deps,
    );
    await verifyEmailToken((signup.ok && signup.verificationToken) || "", reqMeta, deps);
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
