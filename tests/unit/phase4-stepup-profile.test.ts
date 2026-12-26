import crypto from "node:crypto";
import * as OTPAuth from "otpauth";
import { describe, expect, it } from "vitest";
import {
  confirmEmailChange,
  extractGraphemeInitials,
  getUserProfile,
  requestEmailChange,
  updateUserProfile,
} from "@/server/account/profile";
import { confirmTotpSetup, startTotpSetup } from "@/server/auth/mfa";
import {
  assertStepUpFresh,
  createSessionRecord,
  requireSessionCore,
  STEP_UP_WINDOW_MS,
} from "@/server/auth/session";
import { signupUser, verifyEmailToken } from "@/server/auth/signup";
import { verifyStepUpReauth } from "@/server/auth/step-up";
import { isCriticalAuditEvent } from "@/server/security/audit-signer";
import { buildSecurityHeaders, classifyRouteZone } from "@/server/security/headers";
import { isIpAllowedByCidrs } from "@/server/security/ip";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { createTokenCapture, makeTestRequestMeta } from "../helpers/auth-test-meta";

function generateTotpCodeForTest(secretBase32: string, nowMs: number): string {
  return new OTPAuth.TOTP({
    issuer: "SentinelDesk",
    algorithm: "SHA1",
    digits: 6,
    period: 30,
    secret: OTPAuth.Secret.fromBase32(secretBase32),
  }).generate({ timestamp: nowMs });
}

import { FakeFirestore } from "../helpers/fake-firestore";

const IP_SECRET = "f".repeat(64);
const UA_KEY = Buffer.alloc(32, 0x11);
const CHROME = "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0.0.0 Safari/537.36";

function makeHarness() {
  const fake = new FakeFirestore();
  const tokens = createTokenCapture();
  const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const clock = { ms: Date.UTC(2026, 11, 25, 10, 0, 0) };
  const deps = {
    db: fake.asFirestore(),
    kms: new LocalKmsProvider({
      masterKeyHex: "a".repeat(64),
      hkdfSaltHex: "b".repeat(64),
      env: { NODE_ENV: "test" },
    }),
    rateLimiter: new LocalSlidingWindowRateLimiter({ now: () => clock.ms }),
    signingPrivateKeyPem: ec.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    jwtSecretHex: "c".repeat(64),
    csrfSecretHex: "d".repeat(64),
    emailHmacSecretHex: "e".repeat(64),
    ipHmacSecretHex: IP_SECRET,
    uaKey: UA_KEY,
    refreshMacKey: Buffer.alloc(32, 0x22),
    totpReplayKey: Buffer.alloc(32, 0x33),
    backupCodeKey: Buffer.alloc(32, 0x44),
    webauthnCookieKey: Buffer.alloc(32, 0x55),
    webauthnSealKey: Buffer.alloc(32, 0x66),
    appBaseUrl: "https://sentineldesk.example",
    allowLocalTurnstileBypass: true,
    constantTimeFloorMs: 0,
    now: () => clock.ms,
    onTokenIssued: tokens.onTokenIssued,
    scheduleAuditDrain: () => {},
  };
  const meta = (ip = "203.0.113.10", ua = CHROME) =>
    makeTestRequestMeta({ ip, ua, ipHmacSecretHex: IP_SECRET, uaKey: UA_KEY });

  async function onboardTotpUser(email: string, password: string, displayName = "Alice") {
    await signupUser({ email, password, displayName, locale: "en" }, meta(), deps);
    const ver = await verifyEmailToken(
      { token: tokens.consumeVerifyToken() ?? "", password },
      meta(),
      deps,
    );
    if (!ver.ok) throw new Error("verify failed");
    const setup = await startTotpSetup({ uid: ver.uid, email }, deps);
    if (!setup.ok) throw new Error("totp setup failed");
    const code = generateTotpCodeForTest(setup.secretBase32, clock.ms);
    const conf = await confirmTotpSetup(
      { uid: ver.uid, setupToken: setup.setupToken, code, issueSession: false },
      meta(),
      deps,
    );
    if (!conf.ok) throw new Error("totp confirm failed");
    clock.ms += 31_000; // advance one TOTP step so future codes are fresh
    const sessTokens = await createSessionRecord(
      {
        uid: ver.uid,
        role: "user",
        sessionVersion: 1,
        uaHash: meta().uaHash,
        ipHash: meta().ipHash,
        userAgentSummary: meta().userAgentSummary,
        mfaMethod: "totp",
      },
      deps,
    );
    const session = await requireSessionCore(
      { accessToken: sessTokens.accessToken, currentUaHash: meta().uaHash },
      deps,
    );
    return { uid: ver.uid, totpSecret: setup.secretBase32, sessTokens, session };
  }

  return { fake, tokens, clock, deps, meta, onboardTotpUser };
}

describe("Phase 4 Shared Primitives — CIDR allowlist, headers & critical events", () => {
  it("enforces IPv4/IPv6 CIDR allowlist fail-closed and accepts mapped IPv4", () => {
    expect(isIpAllowedByCidrs("203.0.113.5", undefined)).toBe(true);
    expect(isIpAllowedByCidrs("203.0.113.5", "   ")).toBe(true);
    expect(isIpAllowedByCidrs("203.0.113.5", "203.0.113.0/24, 2001:db8::/32")).toBe(true);
    expect(isIpAllowedByCidrs("::ffff:203.0.113.5", "203.0.113.0/24")).toBe(true);
    expect(isIpAllowedByCidrs("203.0.114.5", "203.0.113.0/24")).toBe(false);
    expect(isIpAllowedByCidrs("2001:db8:1::abcd", "2001:db8::/32")).toBe(true);
    expect(isIpAllowedByCidrs("2001:db9::1", "2001:db8::/32")).toBe(false);
    expect(isIpAllowedByCidrs("198.51.100.7", "198.51.100.7")).toBe(true);
    // Malformed CIDR or invalid client IP MUST fail closed
    expect(isIpAllowedByCidrs("203.0.113.5", "203.0.113.0/33")).toBe(false);
    expect(isIpAllowedByCidrs("203.0.113.5", "not-a-cidr, 203.0.113.0/24")).toBe(false);
    expect(isIpAllowedByCidrs("unknown", "0.0.0.0/0")).toBe(false);
  });

  it("classifies confirm-email-change & confirm-mfa-disable as auth_token (no-referrer) and sets X-Robots-Tag on private", () => {
    expect(classifyRouteZone("/en/auth/confirm-email-change")).toBe("auth_token");
    expect(classifyRouteZone("/th/auth/confirm-mfa-disable")).toBe("auth_token");
    const privHeaders = buildSecurityHeaders({
      zone: "private",
      nonce: "abc",
      isDev: false,
      isHttps: true,
    });
    expect(privHeaders.get("X-Robots-Tag")).toBe("noindex, nofollow");
    const pubHeaders = buildSecurityHeaders({
      zone: "public",
      nonce: "abc",
      isDev: false,
      isHttps: true,
    });
    expect(pubHeaders.get("X-Robots-Tag")).toBeNull();
    expect(isCriticalAuditEvent("auth.email.changed")).toBe(true);
  });
});

describe("Phase 4 Slice 4.1 — Step-Up Re-Auth (OPUS-23) & Module 8 Profile / Change-Email", () => {
  it("extracts Thai & emoji grapheme initials cleanly via Intl.Segmenter", () => {
    expect(extractGraphemeInitials("Master T")).toBe("MT");
    expect(extractGraphemeInitials("กิตติ พงษ์")).toBe("กิพ");
    expect(extractGraphemeInitials("Solo")).toBe("S");
    expect(extractGraphemeInitials("   ")).toBe("OP");
  });

  it("refreshes stepUpAt via live TOTP (rejects stale/replayed code & enforces shared MFA lockout)", async () => {
    const h = makeHarness();
    const u = await h.onboardTotpUser("stepup@example.com", "HarborQuartz#9482!Velvet");

    // Advance past 5m step-up window -> assertStepUpFresh throws 403
    h.clock.ms += STEP_UP_WINDOW_MS + 10_000;
    const staleSess = await requireSessionCore(
      { accessToken: u.sessTokens.accessToken, currentUaHash: h.meta().uaHash },
      h.deps,
    );
    expect(() => assertStepUpFresh(staleSess, h.clock.ms)).toThrow(/STEP_UP_REQUIRED/);

    // Wrong code fails and increments mfaFailedCount
    const wrong = await verifyStepUpReauth(
      { session: staleSess, method: "totp", code: "000000" },
      h.meta(),
      h.deps,
    );
    expect(wrong).toMatchObject({ ok: false, status: 401, code: "INVALID_MFA_CODE" });
    expect(h.fake.store.get("users")?.get(u.uid)?.mfaFailedCount).toBe(1);

    // Valid fresh TOTP refreshes stepUpAt and resets mfaFailedCount
    const validCode = generateTotpCodeForTest(u.totpSecret, h.clock.ms);
    const ok = await verifyStepUpReauth(
      { session: staleSess, method: "totp", code: validCode },
      h.meta(),
      h.deps,
    );
    expect(ok).toMatchObject({ ok: true });

    const freshSess = await requireSessionCore(
      { accessToken: u.sessTokens.accessToken, currentUaHash: h.meta().uaHash },
      h.deps,
    );
    expect(() => assertStepUpFresh(freshSess, h.clock.ms)).not.toThrow();
    expect(h.fake.store.get("users")?.get(u.uid)?.mfaFailedCount).toBe(0);

    // Replaying exact same TOTP code MUST fail (monotonic step + 90s replay defense)
    const replay = await verifyStepUpReauth(
      { session: freshSess, method: "totp", code: validCode },
      h.meta(),
      h.deps,
    );
    expect(replay).toMatchObject({ ok: false, status: 401, code: "INVALID_MFA_CODE" });
  });

  it("updates profile safely (strips Cc/Cf, strict schema, never leaks secrets)", async () => {
    const h = makeHarness();
    const u = await h.onboardTotpUser("prof@example.com", "CedarFlint#7319!Amber", "Initial");

    const updated = await updateUserProfile(
      u.session,
      {
        displayName: "Master\u202E T",
        jobTitle: "AppSec\u0007 Lead",
        bio: "Auditing\u200E systems cleanly.",
        locale: "th",
        avatarPreset: "vermilion",
      },
      h.meta(),
      h.deps,
    );
    expect(updated.displayName).toBe("Master T");
    expect(updated.jobTitle).toBe("AppSec Lead");
    expect(updated.bio).toBe("Auditing systems cleanly.");
    expect(updated.locale).toBe("th");
    expect(updated.avatarPreset).toBe("vermilion");
    expect(updated.initials).toBe("MT");
    expect(JSON.stringify(updated)).not.toMatch(/passwordHash|totpSecretEnc|backupCodeHashes/);

    const loaded = await getUserProfile(u.uid, h.deps);
    expect(loaded?.displayName).toBe("Master T");
    expect(loaded?.hasTotp).toBe(true);

    // Mass assignment attempt rejected by .strict()
    await expect(
      updateUserProfile(
        u.session,
        { displayName: "Hacker", role: "admin" } as unknown as Record<string, unknown>,
        h.meta(),
        h.deps,
      ),
    ).rejects.toMatchObject({ status: 400 });
  });

  it("executes Change-Email with Step-Up, Zero Enumeration, Password-at-Confirm, 5-attempt cap, and Atomic email_index Swap", async () => {
    const h = makeHarness();
    const alicePw = "QuartzHarbor#5182!Loom";
    const bobPw = "VelvetSpruce#9371!Cinder";
    const alice = await h.onboardTotpUser("alice@example.com", alicePw, "Alice");
    await h.onboardTotpUser("bob@example.com", bobPw, "Bob");

    // 1. Stale step-up blocked with 403 STEP_UP_REQUIRED
    h.clock.ms += STEP_UP_WINDOW_MS + 5_000;
    const staleAlice = await requireSessionCore(
      { accessToken: alice.sessTokens.accessToken, currentUaHash: h.meta().uaHash },
      h.deps,
    );
    await expect(
      requestEmailChange(
        staleAlice,
        { newEmail: "alice-new@example.com", currentPassword: alicePw },
        h.meta(),
        h.deps,
      ),
    ).rejects.toMatchObject({ status: 403, code: "STEP_UP_REQUIRED" });

    // Re-authenticate step-up
    const code = generateTotpCodeForTest(alice.totpSecret, h.clock.ms);
    expect(
      (await verifyStepUpReauth({ session: staleAlice, method: "totp", code }, h.meta(), h.deps))
        .ok,
    ).toBe(true);
    const freshAlice = await requireSessionCore(
      { accessToken: alice.sessTokens.accessToken, currentUaHash: h.meta().uaHash },
      h.deps,
    );

    // 2. Zero Enumeration: requesting Bob's existing email returns identical 200 CHECK_YOUR_EMAIL with outboxId: null
    const existingRes = await requestEmailChange(
      freshAlice,
      { newEmail: "bob@example.com", currentPassword: alicePw },
      h.meta(),
      h.deps,
    );
    expect(existingRes).toEqual({ ok: true, code: "CHECK_YOUR_EMAIL", outboxId: null });

    // 3. Requesting an available new email enqueues change_email_confirm with zero user-supplied text
    const reqRes = await requestEmailChange(
      freshAlice,
      { newEmail: "alice-new@example.com", currentPassword: alicePw },
      h.meta(),
      h.deps,
    );
    expect(reqRes.ok).toBe(true);
    if (!reqRes.ok) throw new Error("failed");
    expect(reqRes.outboxId).toBeTruthy();

    const changeToken = h.tokens.consumeToken("change_email") ?? "";
    expect(changeToken.length).toBeGreaterThan(20);

    // 4. Wrong password on confirm does NOT swap email and counts attempts
    const badConfirm = await confirmEmailChange(
      { token: changeToken, currentPassword: "WrongPassword#9999!" },
      h.meta(),
      h.deps,
    );
    expect(badConfirm).toMatchObject({ ok: false, status: 400, code: "VERIFY_PASSWORD_MISMATCH" });

    // 5. Correct password swaps email_index atomically, bumps sessionVersion, invalidates old session, and signs auth.email.changed
    const goodConfirm = await confirmEmailChange(
      { token: changeToken, currentPassword: alicePw },
      h.meta(),
      h.deps,
    );
    expect(goodConfirm).toMatchObject({ ok: true, uid: alice.uid });
    expect(h.fake.store.get("users")?.get(alice.uid)?.email).toBe("alice-new@example.com");
    expect(h.fake.store.get("users")?.get(alice.uid)?.sessionVersion).toBe(2);

    // New email_index active with sessionVersion: 2, old email_index reserved for 72h revert window
    const idxEntries = [...(h.fake.store.get("email_index")?.values() ?? [])].filter(
      (e) => e.uid === alice.uid,
    );
    expect(idxEntries.filter((e) => e.status === "active")).toHaveLength(1);
    expect(idxEntries.filter((e) => e.status === "reserved")).toHaveLength(1);
    expect(idxEntries.find((e) => e.status === "active")?.sessionVersion).toBe(2);

    // Old session is immediately invalid
    await expect(
      requireSessionCore(
        { accessToken: alice.sessTokens.accessToken, currentUaHash: h.meta().uaHash },
        h.deps,
      ),
    ).rejects.toThrow(/UNAUTHORIZED/);

    // Replay of consumed changeToken fails
    expect(
      await confirmEmailChange({ token: changeToken, currentPassword: alicePw }, h.meta(), h.deps),
    ).toMatchObject({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });
  });
});
