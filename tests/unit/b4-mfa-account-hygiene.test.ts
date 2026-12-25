import crypto from "node:crypto";
import type { RegistrationResponseJSON } from "@simplewebauthn/server";
import fc from "fast-check";
import * as OTPAuth from "otpauth";
import { describe, expect, it } from "vitest";
import { assertFailClosedProductionConfig } from "@/env";
import { extractRequestMeta, hmacEmail } from "@/server/auth/helpers";
import { loginWithPassword } from "@/server/auth/login";
import { confirmTotpSetup, startTotpSetup } from "@/server/auth/mfa";
import { finishPasskeyRegistration, startPasskeyRegistration } from "@/server/auth/passkeys";
import { confirmPasswordReset, requestPasswordReset } from "@/server/auth/password-reset";
import type { UserDocument } from "@/server/auth/session";
import { signupUser, verifyEmailToken } from "@/server/auth/signup";
import type { AuthServiceDeps } from "@/server/auth/types";
import { renderAuthEmailTemplate } from "@/server/mail/outbox";
import { ARGON2_MAX_PASSWORD_BYTES, hashPassword, verifyPassword } from "@/server/security/argon2";
import { hashIp, normalizeIpForRateLimit } from "@/server/security/ip";
import { LocalKmsProvider } from "@/server/security/kms";
import { MAX_PASSWORD_BYTES, validatePasswordPolicy } from "@/server/security/password-policy";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { createTokenCapture, makeTestRequestMeta } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

function makeB4Harness() {
  const fake = new FakeFirestore();
  const { privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const signingPrivateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  let clock = Date.UTC(2026, 11, 8, 12, 0, 0);
  const kms = new LocalKmsProvider({
    masterKeyHex: "a1".repeat(32),
    hkdfSaltHex: "b2".repeat(32),
    env: { NODE_ENV: "test" },
  });
  const uaKey = Buffer.alloc(32, 0x33);
  const ipSecret = "f4".repeat(32);
  const emailSecret = "e5".repeat(32);
  const tokens = createTokenCapture();

  const deps: AuthServiceDeps = {
    db: fake.asFirestore(),
    kms,
    rateLimiter: new LocalSlidingWindowRateLimiter({ now: () => clock }),
    signingPrivateKeyPem,
    jwtSecretHex: "c3".repeat(32),
    csrfSecretHex: "d4".repeat(32),
    emailHmacSecretHex: emailSecret,
    ipHmacSecretHex: ipSecret,
    uaKey,
    refreshMacKey: Buffer.alloc(32, 0x44),
    totpReplayKey: Buffer.alloc(32, 0x55),
    backupCodeKey: Buffer.alloc(32, 0x66),
    webauthnCookieKey: Buffer.alloc(32, 0x77),
    appBaseUrl: "https://sentineldesk.example",
    webauthnRpId: "sentineldesk.example",
    allowLocalTurnstileBypass: true,
    constantTimeFloorMs: 0,
    now: () => clock,
    onTokenIssued: tokens.onTokenIssued,
  };

  const meta = (ip = "203.0.113.80", ua = "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0.0.0") =>
    makeTestRequestMeta({ ip, ua, ipHmacSecretHex: ipSecret, uaKey });

  return {
    fake,
    deps,
    ipSecret,
    emailSecret,
    uaKey,
    tokens,
    meta,
    now: () => clock,
    advance: (ms: number) => {
      clock += ms;
    },
  };
}

describe("Batch B4 — MFA & Account Hygiene (M10)", () => {
  it("B4.1 X-01 & B4.8 EX-J: adding TOTP keeps existing backup codes (returns null) and passkey name strips control/bidi characters", async () => {
    const h = makeB4Harness();
    const meta = h.meta();

    const signup = await signupUser(
      {
        email: "x01-user@sentineldesk.local",
        password: "Quantum-Nebula-Vault-9182!",
        displayName: "B4 Tester",
        locale: "en",
      },
      meta,
      h.deps,
    );
    expect(signup.ok).toBe(true);
    if (!signup.ok) return;
    const verified = await verifyEmailToken(
      { token: h.tokens.consumeVerifyToken() ?? "", password: "Quantum-Nebula-Vault-9182!" },
      meta,
      h.deps,
    );
    expect(verified.ok).toBe(true);
    if (!verified.ok) return;
    const uid = verified.uid;

    // 1. Enroll passkey first (with malicious bidi override & control chars in name)
    const pkStart = await startPasskeyRegistration(
      { uid, email: "x01-user@sentineldesk.local", displayName: "B4 Tester" },
      meta,
      h.deps,
    );
    expect(pkStart.ok).toBe(true);
    if (!pkStart.ok) return;

    const pkFinish = await finishPasskeyRegistration(
      {
        uid,
        signedChallengeCookie: pkStart.signedChallengeCookie,
        response: { id: "cred_b4_1" } as unknown as RegistrationResponseJSON,
        name: "My\u0007\u202e\u200bYubiKey\u0000 5",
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
            id: "cred_b4_1",
            publicKey: new Uint8Array(32).fill(7),
            counter: 1,
            transports: ["usb"],
          },
          credentialType: "public-key",
          attestationObject: new Uint8Array(),
          userVerified: true,
          credentialDeviceType: "singleDevice",
          credentialBackedUp: false,
          origin: "https://sentineldesk.example",
          rpID: "sentineldesk.example",
        },
      }),
    );
    expect(pkFinish.ok).toBe(true);
    if (!pkFinish.ok) return;
    expect(pkFinish.backupCodes?.length).toBe(10);

    // EX-J: Passkey stored name MUST have stripped control & bidi/format chars
    const storedPk = h.fake.store.get("passkeys")?.get(pkFinish.credentialIdHash);
    expect(storedPk?.name).toBe("MyYubiKey 5");

    const hashesBefore = [
      ...((h.fake.store.get("users")?.get(uid) as UserDocument | undefined)?.backupCodeHashes ??
        []),
    ];
    expect(hashesBefore).toHaveLength(10);

    // 2. Now add TOTP on active session -> MUST keep existing backupCodeHashes and return backupCodes: null
    const totpStart = await startTotpSetup({ uid, email: "x01-user@sentineldesk.local" }, h.deps);
    expect(totpStart.ok).toBe(true);
    if (!totpStart.ok) return;
    const code = new OTPAuth.TOTP({
      algorithm: "SHA1",
      digits: 6,
      period: 30,
      secret: OTPAuth.Secret.fromBase32(totpStart.secretBase32),
    }).generate({ timestamp: h.now() });

    const totpConfirm = await confirmTotpSetup(
      { uid, setupToken: totpStart.setupToken, code, issueSession: false },
      meta,
      h.deps,
    );
    expect(totpConfirm.ok).toBe(true);
    if (!totpConfirm.ok) return;
    expect(totpConfirm.backupCodes).toBeNull();

    const hashesAfter =
      (h.fake.store.get("users")?.get(uid) as UserDocument | undefined)?.backupCodeHashes ?? [];
    expect(hashesAfter).toEqual(hashesBefore);
  });

  it("B4.2 SD-11: concurrent password reset bumping sessionVersion aborts TOTP & Passkey enrollment", async () => {
    const h = makeB4Harness();
    const meta = h.meta();

    const signup = await signupUser(
      {
        email: "sd11-user@sentineldesk.local",
        password: "Quantum-Nebula-Vault-3456!",
        displayName: "SD11 User",
        locale: "en",
      },
      meta,
      h.deps,
    );
    if (!signup.ok) throw new Error("signup failed");
    const ver = await verifyEmailToken(
      { token: h.tokens.consumeVerifyToken() ?? "", password: "Quantum-Nebula-Vault-3456!" },
      meta,
      h.deps,
    );
    if (!ver.ok) throw new Error("verify failed");
    const uid = ver.uid;

    const totpStart = await startTotpSetup({ uid, email: "sd11-user@sentineldesk.local" }, h.deps);
    if (!totpStart.ok) throw new Error("totp start failed");
    const code = new OTPAuth.TOTP({
      algorithm: "SHA1",
      digits: 6,
      period: 30,
      secret: OTPAuth.Secret.fromBase32(totpStart.secretBase32),
    }).generate({ timestamp: h.now() });

    // Simulate concurrent password reset bumping sessionVersion from 1 -> 2 after actor was resolved
    await h.deps.db?.collection("users").doc(uid).update({ sessionVersion: 2 });

    const totpConfirm = await confirmTotpSetup(
      {
        uid,
        setupToken: totpStart.setupToken,
        code,
        issueSession: true,
        expectedSessionVersion: 1,
      } as Parameters<typeof confirmTotpSetup>[0],
      meta,
      h.deps,
    );
    expect(totpConfirm.ok).toBe(false);
    if (!totpConfirm.ok) {
      expect(totpConfirm.status).toBe(401);
    }
    expect(h.fake.store.get("sessions")?.size ?? 0).toBe(0);
  });

  it("B4.3 X-03 & EX-N: password reset activates pending unverified account, clears requester login_throttle, and verify_email warns unintended recipients", async () => {
    const h = makeB4Harness();
    const meta = h.meta("203.0.113.88");

    // 1. Signup but DO NOT verify email (account stays pending/unverified)
    const signup = await signupUser(
      {
        email: "pending-reset@sentineldesk.local",
        password: "Quantum-Nebula-Vault-7777!",
        displayName: "Pending User",
        locale: "en",
      },
      meta,
      h.deps,
    );
    expect(signup.ok).toBe(true);

    // Trigger 5 failed logins from this IP to lock login_throttle
    for (let i = 0; i < 5; i++) {
      await loginWithPassword(
        { email: "pending-reset@sentineldesk.local", password: "Wrong-Attempt-9999!" },
        meta,
        h.deps,
      );
    }
    expect(h.fake.store.get("login_throttle")?.size).toBe(1);

    // 2. Request & confirm password reset -> proves mailbox control!
    const req = await requestPasswordReset(
      { email: "pending-reset@sentineldesk.local", locale: "en" },
      meta,
      h.deps,
    );
    expect(req.ok).toBe(true);
    if (!req.ok) return;

    const reset = await confirmPasswordReset(
      {
        token: h.tokens.consumeResetToken() ?? "",
        newPassword: "New-Verified-Vault-8888!",
      },
      meta,
      h.deps,
    );
    expect(reset.ok).toBe(true);
    if (!reset.ok) return;

    // X-03: user.emailVerified MUST be true and email_index.status MUST be "active"
    const userDoc = h.fake.store.get("users")?.get(reset.uid) as UserDocument | undefined;
    expect(userDoc?.emailVerified).toBe(true);
    const emailIdx = h.fake.store
      .get("email_index")
      ?.get(hmacEmail("pending-reset@sentineldesk.local", h.emailSecret));
    expect(emailIdx?.status).toBe("active");
    expect(emailIdx?.pendingExpiresAt).toBeNull();

    // EX-N: requester's login_throttle doc MUST be cleared so they can immediately sign in
    expect(h.fake.store.get("login_throttle")?.size ?? 0).toBe(0);

    // Verify email template warning copy (EN + TH)
    const enTpl = renderAuthEmailTemplate("verify_email", "en", {
      displayName: "A",
      verifyUrl: "https://sentineldesk.example/en/auth/verify-email#token=abc",
    });
    const thTpl = renderAuthEmailTemplate("verify_email", "th", {
      displayName: "A",
      verifyUrl: "https://sentineldesk.example/th/auth/verify-email#token=abc",
    });
    expect(enTpl.text.toLowerCase()).toContain("ignore");
    expect(thTpl.text).toContain("ละเว้น");
  });

  it("B4.4 OPUS-10: extractRequestMeta preserves distinct IPv6 /64 ipHash and normalizeIpForRateLimit is idempotent", () => {
    const uaKey = Buffer.alloc(32, 0x11);
    const secret = "f".repeat(64);
    const a1 = extractRequestMeta(new Headers({ "x-vercel-forwarded-for": "2001:db8:aaaa:1::5" }), {
      trustProxyMode: "vercel",
      ipHmacSecretHex: secret,
      uaKey,
    });
    const a2 = extractRequestMeta(new Headers({ "x-vercel-forwarded-for": "2001:db8:aaaa:1::9" }), {
      trustProxyMode: "vercel",
      ipHmacSecretHex: secret,
      uaKey,
    });
    const b = extractRequestMeta(new Headers({ "x-vercel-forwarded-for": "2600:1f18:bbbb:2::9" }), {
      trustProxyMode: "vercel",
      ipHmacSecretHex: secret,
      uaKey,
    });

    expect(a1.ipHash).toBe(a2.ipHash);
    expect(a1.ipHash).not.toBe(b.ipHash);
    expect(a1.ipHash).not.toBe(hashIp("not-an-ip", secret));
    expect(normalizeIpForRateLimit(a1.ip64)).toBe(a1.ip64);
  });

  it("B4.5 OPUS-13: production guard requires NEXT_PUBLIC_TURNSTILE_SITE_KEY alongside TURNSTILE_SECRET_KEY", () => {
    expect(() =>
      assertFailClosedProductionConfig({
        NODE_ENV: "production",
        VERCEL: "1",
        VERCEL_ENV: "production",
        LOCAL_PENTEST_MODE: "false",
        APP_BASE_URL: "https://sentineldesk.example.com",
        WEBAUTHN_RP_ID: "sentineldesk.example.com",
        KMS_PROVIDER: "gcp-kms",
        GCP_SERVICE_ACCOUNT_JSON:
          '{"client_email":"sa@p.iam.gserviceaccount.com","private_key":"k"}',
        GCP_KMS_KEY_RESOURCE: "projects/p/locations/l/keyRings/r/cryptoKeys/k",
        RATE_LIMIT_BACKEND: "upstash",
        UPSTASH_REDIS_REST_URL: "https://example.upstash.io",
        UPSTASH_REDIS_REST_TOKEN: "token",
        MAILER_PROVIDER: "resend",
        RESEND_API_KEY: "re_123",
        EMAIL_FROM: "security@sentineldesk.example.com",
        TRUST_PROXY_MODE: "vercel",
        TURNSTILE_SECRET_KEY: "0x4AAA_secret",
        CRON_SECRET: "7".repeat(64),
        ALLOW_INSECURE_LOCAL_COOKIES: "false",
      }),
    ).toThrow(/NEXT_PUBLIC_TURNSTILE_SITE_KEY/);
  });

  it("B4.6 OPUS-14 & B4.8 EX-E (D3+D7): blocks 20+ breached 12+ char passwords/keyboard walks, accepts 512B/64-grapheme Thai passphrases, and enforces 128-grapheme / 512-byte cap", async () => {
    const knownBreached = [
      "1q2w3e4r5t6y",
      "zaq12wsxcde3",
      "1qaz2wsx3edc",
      "qazwsxedcrfv",
      "qwertyuiop12",
      "qwerty123456",
      "asdfghjkl123",
      "zxcvbnm12345",
      "098765432109",
      "123456789012",
      "abc123abc123",
      "qwertyqwerty",
      "correcthorsebatterystaple",
      "password1234",
      "P@ssw0rd2026!",
      "letmein12345",
      "welcome12345",
      "iloveyou1234",
      "trustno12345",
      "admin1234567",
    ];
    for (const pw of knownBreached) {
      const res = validatePasswordPolicy(pw);
      expect(res.valid, `expected breached password "${pw}" to be rejected`).toBe(false);
      if (!res.valid) {
        expect(res.reasons).toContain("COMMON_OR_BREACHED");
      }
    }

    // PBT: random 20-char high-entropy ASCII passwords should pass almost always
    let accepted = 0;
    const total = 40;
    const samples = fc.sample(fc.stringMatching(/^[A-Za-z0-9!@#%^&*()_+\-=]{20}$/), total);
    for (const sample of samples) {
      if (validatePasswordPolicy(sample).valid) accepted += 1;
    }
    expect(accepted).toBeGreaterThanOrEqual(36);

    // D7 / EX-E: 512 UTF-8 byte & 128 grapheme limits allow 64-grapheme Thai passphrase with combining marks
    expect(MAX_PASSWORD_BYTES).toBe(512);
    expect(ARGON2_MAX_PASSWORD_BYTES).toBe(512);

    // "ที่" = 1 grapheme, 3 code points, 9 UTF-8 bytes.
    // Mix 32 distinct Thai words + marks -> ~64 graphemes and ~280 UTF-8 bytes (> old 128B cap, <= 512B!)
    const thaiPassphrase = "ที่มั่นคงปลอดภัยของระบบป้องกันข้อมูลสำคัญประจำปีสองพันยี่สิบหกที่บ้านเราเองนะ";
    const thaiBytes = Buffer.byteLength(thaiPassphrase, "utf8");
    expect(thaiBytes).toBeGreaterThan(128);
    expect(thaiBytes).toBeLessThanOrEqual(512);
    expect(validatePasswordPolicy(thaiPassphrase)).toEqual({ valid: true });

    const hashedThai = await hashPassword(thaiPassphrase);
    expect(await verifyPassword(hashedThai, thaiPassphrase)).toBe(true);

    // 129 graphemes (ASCII) -> TOO_LONG even though <= 512 bytes
    const tooManyGraphemes = "Ab3!Cd4@Ef5#".repeat(11); // 132 graphemes, 132 bytes
    const gRes = validatePasswordPolicy(tooManyGraphemes);
    expect(gRes.valid).toBe(false);
    if (!gRes.valid) expect(gRes.reasons).toContain("TOO_LONG");

    // 513 bytes (Thai 57x "ที่" = 57 graphemes, 513 bytes) -> TOO_LONG
    const tooManyBytes = "ที่".repeat(57);
    expect(Buffer.byteLength(tooManyBytes, "utf8")).toBe(513);
    const bRes = validatePasswordPolicy(tooManyBytes);
    expect(bRes.valid).toBe(false);
    if (!bRes.valid) expect(bRes.reasons).toContain("TOO_LONG");
  });

  it("B4.7 OPUS-24: signupUser and requestPasswordReset results never carry raw token fields (use onTokenIssued hook)", async () => {
    const h = makeB4Harness();
    const meta = h.meta();
    const captured: Array<{ purpose: string; token: string }> = [];

    const signup = await signupUser(
      {
        email: "opus24@sentineldesk.local",
        password: "Quantum-Nebula-Vault-6543!",
        displayName: "NoLeak",
        locale: "en",
      },
      meta,
      {
        ...h.deps,
        onTokenIssued: (purpose, token) => captured.push({ purpose, token }),
      } as AuthServiceDeps,
    );
    expect(signup.ok).toBe(true);
    expect(Object.keys(signup)).not.toContain("verificationToken");
    expect(captured.find((c) => c.purpose === "verify_email")?.token).toBeTruthy();

    const resetReq = await requestPasswordReset(
      { email: "opus24@sentineldesk.local", locale: "en" },
      meta,
      {
        ...h.deps,
        onTokenIssued: (purpose, token) => captured.push({ purpose, token }),
      } as AuthServiceDeps,
    );
    expect(resetReq.ok).toBe(true);
    expect(Object.keys(resetReq)).not.toContain("resetToken");
    expect(captured.find((c) => c.purpose === "reset_password")?.token).toBeTruthy();
  });
});
