import { NextResponse } from "next/server";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import {
  applyCsrfCookie,
  applyMfaSetupCookie,
  applySessionCookies,
  applyWebAuthnChallengeCookie,
  COOKIE_NAMES,
  clearAllAuthCookies,
  clearWebAuthnChallengeCookie,
  SECURE_COOKIE_NAMES,
  shouldUseSecureCookies,
  signWebAuthnChallengeCookie,
  verifyWebAuthnChallengeCookie,
} from "@/server/auth/cookies";
import {
  computeRefreshTokenMac,
  computeUaHash,
  extractRequestMeta,
  formatRefreshCookieValue,
  hashTokenSha256,
  hmacEmail,
  isFirestoreAlreadyExistsError,
  normalizeEmail,
  parseRefreshCookieValue,
  readBoundedJsonBody,
  summarizeUserAgent,
} from "@/server/auth/helpers";
import {
  ADMIN_ABSOLUTE_TIMEOUT_MS,
  ADMIN_IDLE_TIMEOUT_MS,
  assertStepUpFresh,
  createSessionRecord,
  requireAdminSessionCore,
  requireMfaSetupSessionCore,
  requireSessionCore,
  revokeAllUserSessions,
  revokeSessionById,
  revokeTokenFamily,
  STEP_UP_WINDOW_MS,
} from "@/server/auth/session";
import { deriveKeyFromHex, HKDF_PURPOSES } from "@/server/security/hkdf";
import { signMfaSetupToken } from "@/server/security/jwt";
import { FakeFirestore } from "../helpers/fake-firestore";

const MASTER_HEX = "11".repeat(32);
const SALT_HEX = "22".repeat(32);
const JWT_SECRET = "33".repeat(32);
const CSRF_SECRET = "44".repeat(32);
const EMAIL_SECRET = "55".repeat(32);

const UA_KEY = deriveKeyFromHex(MASTER_HEX, SALT_HEX, HKDF_PURPOSES.UA_HMAC, 32);
const REFRESH_MAC_KEY = deriveKeyFromHex(MASTER_HEX, SALT_HEX, HKDF_PURPOSES.REFRESH_MAC, 32);
const WEBAUTHN_CH_KEY = deriveKeyFromHex(
  MASTER_HEX,
  SALT_HEX,
  HKDF_PURPOSES.WEBAUTHN_CHALLENGE_COOKIE,
  32,
);

function makeUserDoc(overrides: Record<string, unknown> = {}) {
  return {
    uid: "uid-alice",
    email: "alice@sentineldesk.local",
    passwordHash: "$argon2id$dummy",
    passwordHistory: [],
    defaultWorkspaceId: "ws-alice",
    displayName: "Alice",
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

describe("auth cookies and helpers (ADR-02 / ASVS 5.0 V3 & V7)", () => {
  it("enforces Secure cookies in prod/Vercel and allows insecure only when explicitly enabled locally", () => {
    expect(
      shouldUseSecureCookies({
        NODE_ENV: "development",
        ALLOW_INSECURE_LOCAL_COOKIES: "true",
        LOCAL_PENTEST_MODE: "true",
      }),
    ).toBe(false);

    expect(
      shouldUseSecureCookies({
        NODE_ENV: "production",
        LOCAL_PENTEST_MODE: "true",
        ALLOW_INSECURE_LOCAL_COOKIES: "true",
      }),
    ).toBe(false);

    // Vercel or real prod MUST ALWAYS force Secure cookies
    expect(
      shouldUseSecureCookies({
        NODE_ENV: "production",
        LOCAL_PENTEST_MODE: "false",
        ALLOW_INSECURE_LOCAL_COOKIES: "true",
      }),
    ).toBe(true);
    expect(
      shouldUseSecureCookies({
        NODE_ENV: "development",
        VERCEL: "1",
        ALLOW_INSECURE_LOCAL_COOKIES: "true",
      }),
    ).toBe(true);
    expect(COOKIE_NAMES.access).toBe("sd_access");
    expect(COOKIE_NAMES.refresh).toBe("sd_refresh");
    expect(COOKIE_NAMES.mfaSetup).toBe("sd_mfa_setup");
  });

  it("signs and verifies WebAuthn challenge binding cookie and rejects tampering", () => {
    const signed = signWebAuthnChallengeCookie("ch-12345", WEBAUTHN_CH_KEY);
    expect(verifyWebAuthnChallengeCookie(signed, WEBAUTHN_CH_KEY)).toBe("ch-12345");
    expect(verifyWebAuthnChallengeCookie(`${signed}a`, WEBAUTHN_CH_KEY)).toBeNull();
    expect(verifyWebAuthnChallengeCookie("ch-12345.deadbeef", WEBAUTHN_CH_KEY)).toBeNull();
    expect(verifyWebAuthnChallengeCookie(undefined, WEBAUTHN_CH_KEY)).toBeNull();
  });

  it("normalizes email/HMAC, parses refresh cookies, summarizes UA, and enforces bounded strict JSON body", async () => {
    expect(normalizeEmail("  Alice.Sec@SentinelDesk.Local \n")).toBe(
      "alice.sec@sentineldesk.local",
    );
    expect(hmacEmail("ALICE@test.io", EMAIL_SECRET)).toBe(
      hmacEmail("  alice@test.io ", EMAIL_SECRET),
    );
    expect(hashTokenSha256("abc")).toMatch(/^[0-9a-f]{64}$/);

    const validSid = "sid_00000000-0000-4000-8000-000000000001";
    const validSecret = "S".repeat(43);
    const formatted = formatRefreshCookieValue(validSid, validSecret);
    expect(parseRefreshCookieValue(formatted)).toEqual({ sid: validSid, secret: validSecret });
    expect(parseRefreshCookieValue("no-dot")).toBeNull();
    expect(parseRefreshCookieValue(".empty-sid")).toBeNull();
    expect(parseRefreshCookieValue("sid.")).toBeNull();

    const mac1 = computeRefreshTokenMac("sid-1", "sec", REFRESH_MAC_KEY);
    const mac2 = computeRefreshTokenMac("sid-2", "sec", REFRESH_MAC_KEY);
    expect(mac1).not.toBe(mac2);

    expect(summarizeUserAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0")).toBe(
      "Chrome / Windows",
    );
    expect(summarizeUserAgent("curl/8.5.0")).toBe("CLI / Automated");

    const schema = z.object({ email: z.string().email() }).strict();
    const okReq = new Request("http://localhost:3000/api/auth/login", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: "a@b.co" }),
    });
    expect(await readBoundedJsonBody(okReq, schema, 1024)).toEqual({
      ok: true,
      data: { email: "a@b.co" },
    });

    const extraFieldReq = new Request("http://localhost:3000/api/auth/login", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: "a@b.co", role: "admin" }),
    });
    const extraRes = await readBoundedJsonBody(extraFieldReq, schema, 1024);
    expect(extraRes.ok).toBe(false);
    if (!extraRes.ok) {
      expect(extraRes.status).toBe(400);
    }

    const hugeReq = new Request("http://localhost:3000/api/auth/login", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: `${"a".repeat(2000)}@b.co` }),
    });
    const hugeRes = await readBoundedJsonBody(hugeReq, schema, 1024);
    expect(hugeRes.ok).toBe(false);
    if (!hugeRes.ok) {
      expect(hugeRes.status).toBe(413);
    }
  });
});

describe("session engine (ADR-02 / ASVS 5.0 V7 & V8)", () => {
  it("verifies active session, rejects mfa_setup token on requireSession, rejects UA mismatch, and enforces Admin L3 idle/abs timeouts", async () => {
    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    const baseMs = 1_760_000_000_000;
    let nowMs = baseMs;

    await db.collection("users").doc("uid-alice").set(makeUserDoc());
    await db
      .collection("users")
      .doc("uid-admin")
      .set(makeUserDoc({ uid: "uid-admin", email: "admin@sentineldesk.local", role: "admin" }));

    const uaHash = computeUaHash("Mozilla/5.0 Chrome/130", UA_KEY);
    const otherUaHash = computeUaHash("curl/8.0", UA_KEY);

    const issued = await createSessionRecord(
      {
        uid: "uid-alice",
        role: "user",
        sessionVersion: 1,
        uaHash,
        ipHash: "a".repeat(64),
        userAgentSummary: "Chrome / Windows",
        mfaMethod: "totp",
      },
      {
        db,
        jwtSecretHex: JWT_SECRET,
        csrfSecretHex: CSRF_SECRET,
        refreshMacKey: REFRESH_MAC_KEY,
        now: () => nowMs,
      },
    );

    const verified = await requireSessionCore(
      { accessToken: issued.accessToken, currentUaHash: uaHash },
      { db, jwtSecretHex: JWT_SECRET, now: () => nowMs },
    );
    expect(verified.uid).toBe("uid-alice");
    expect(verified.role).toBe("user");
    expect(verified.familyId).toBe(issued.familyId);
    expect(() => assertStepUpFresh(verified, nowMs)).not.toThrow();
    expect(() => assertStepUpFresh(verified, nowMs + STEP_UP_WINDOW_MS + 1)).toThrow(
      /STEP_UP_REQUIRED/,
    );

    // UA mismatch rejected
    await expect(
      requireSessionCore(
        { accessToken: issued.accessToken, currentUaHash: otherUaHash },
        { db, jwtSecretHex: JWT_SECRET, now: () => nowMs },
      ),
    ).rejects.toThrow(/UNAUTHORIZED/);

    // Non-admin rejected by requireAdminSessionCore
    await expect(
      requireAdminSessionCore(
        { accessToken: issued.accessToken, currentUaHash: uaHash },
        { db, jwtSecretHex: JWT_SECRET, now: () => nowMs },
      ),
    ).rejects.toThrow(/FORBIDDEN/);

    // mfa_setup JWT MUST NEVER pass requireSessionCore (ADR-02 pre-MFA escalation defense)
    const mfaSetupJwt = await signMfaSetupToken(
      { uid: "uid-alice", sid: "pre-1", sessionVersion: 1, uaHash },
      JWT_SECRET,
    );
    await expect(
      requireSessionCore(
        { accessToken: mfaSetupJwt, currentUaHash: uaHash },
        { db, jwtSecretHex: JWT_SECRET, now: () => nowMs },
      ),
    ).rejects.toThrow(/UNAUTHORIZED/);

    // mfa_setup JWT MUST be rejected by requireMfaSetupSessionCore once mfaEnabled === true (P2-01)
    await expect(
      requireMfaSetupSessionCore(
        { mfaSetupToken: mfaSetupJwt, currentUaHash: uaHash },
        { db, jwtSecretHex: JWT_SECRET },
      ),
    ).rejects.toThrow(/UNAUTHORIZED/);

    // mfa_setup JWT DOES pass requireMfaSetupSessionCore when user has NOT enabled MFA yet
    await db.collection("users").doc("uid-alice").update({ mfaEnabled: false });
    const mfaCtx = await requireMfaSetupSessionCore(
      { mfaSetupToken: mfaSetupJwt, currentUaHash: uaHash },
      { db, jwtSecretHex: JWT_SECRET },
    );
    expect(mfaCtx.uid).toBe("uid-alice");
    await db.collection("users").doc("uid-alice").update({ mfaEnabled: true });

    // Admin L3 timeouts: 15m idle AND 8h absolute
    const adminIssued = await createSessionRecord(
      {
        uid: "uid-admin",
        role: "admin",
        sessionVersion: 1,
        uaHash,
        ipHash: "b".repeat(64),
        userAgentSummary: "Chrome / Windows",
        mfaMethod: "passkey",
      },
      {
        db,
        jwtSecretHex: JWT_SECRET,
        csrfSecretHex: CSRF_SECRET,
        refreshMacKey: REFRESH_MAC_KEY,
        now: () => nowMs,
      },
    );

    const adminVerified = await requireAdminSessionCore(
      { accessToken: adminIssued.accessToken, currentUaHash: uaHash },
      { db, jwtSecretHex: JWT_SECRET, now: () => nowMs },
    );
    expect(adminVerified.role).toBe("admin");

    // Advance past 15m admin idle timeout -> rejected
    nowMs = baseMs + ADMIN_IDLE_TIMEOUT_MS + 1000;
    await expect(
      requireAdminSessionCore(
        { accessToken: adminIssued.accessToken, currentUaHash: uaHash },
        { db, jwtSecretHex: JWT_SECRET, now: () => nowMs },
      ),
    ).rejects.toThrow(/SESSION_EXPIRED/);

    // Reset lastSeenAt recently, but push createdAt past 8h absolute timeout -> rejected
    nowMs = baseMs + ADMIN_ABSOLUTE_TIMEOUT_MS + 1000;
    await db
      .collection("sessions")
      .doc(adminIssued.sid)
      .update({ lastSeenAt: new Date(nowMs - 1000).toISOString() });
    await expect(
      requireAdminSessionCore(
        { accessToken: adminIssued.accessToken, currentUaHash: uaHash },
        { db, jwtSecretHex: JWT_SECRET, now: () => nowMs },
      ),
    ).rejects.toThrow(/SESSION_EXPIRED/);
  });

  it("revokes only targeted token family on family revoke, and bumps sessionVersion on revokeAllUserSessions", async () => {
    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    const nowMs = 1_760_000_000_000;
    const uaHash = computeUaHash("Chrome/130", UA_KEY);
    await db.collection("users").doc("uid-alice").set(makeUserDoc());

    const laptop = await createSessionRecord(
      {
        uid: "uid-alice",
        role: "user",
        sessionVersion: 1,
        uaHash,
        ipHash: "a".repeat(64),
        userAgentSummary: "Chrome / Windows",
        mfaMethod: "totp",
      },
      {
        db,
        jwtSecretHex: JWT_SECRET,
        csrfSecretHex: CSRF_SECRET,
        refreshMacKey: REFRESH_MAC_KEY,
        now: () => nowMs,
      },
    );
    const phone = await createSessionRecord(
      {
        uid: "uid-alice",
        role: "user",
        sessionVersion: 1,
        uaHash,
        ipHash: "b".repeat(64),
        userAgentSummary: "Safari / iOS",
        mfaMethod: "totp",
      },
      {
        db,
        jwtSecretHex: JWT_SECRET,
        csrfSecretHex: CSRF_SECRET,
        refreshMacKey: REFRESH_MAC_KEY,
        now: () => nowMs,
      },
    );

    // Revoke ONLY laptop family -> laptop fails, phone stays active!
    await revokeTokenFamily(laptop.familyId, { db, now: () => nowMs });
    await expect(
      requireSessionCore(
        { accessToken: laptop.accessToken, currentUaHash: uaHash },
        { db, jwtSecretHex: JWT_SECRET, now: () => nowMs },
      ),
    ).rejects.toThrow(/UNAUTHORIZED/);

    const phoneStillValid = await requireSessionCore(
      { accessToken: phone.accessToken, currentUaHash: uaHash },
      { db, jwtSecretHex: JWT_SECRET, now: () => nowMs },
    );
    expect(phoneStillValid.sid).toBe(phone.sid);

    // Revoke ALL sessions -> increments users/{uid}.sessionVersion and revokes phone too
    const nextVersion = await revokeAllUserSessions("uid-alice", { db, now: () => nowMs });
    expect(nextVersion).toBe(2);
    await expect(
      requireSessionCore(
        { accessToken: phone.accessToken, currentUaHash: uaHash },
        { db, jwtSecretHex: JWT_SECRET, now: () => nowMs },
      ),
    ).rejects.toThrow(/UNAUTHORIZED/);

    // Missing user in revokeAllUserSessions throws 404
    await expect(revokeAllUserSessions("uid-missing", { db, now: () => nowMs })).rejects.toThrow(
      /NOT_FOUND/,
    );
  });

  it("applies/clears all auth cookies with strict attributes, covers UA/IP/JSON/error edge cases, and revokes single session", async () => {
    const prodEnv = { NODE_ENV: "production", LOCAL_PENTEST_MODE: "false" };
    const res1 = NextResponse.json({ ok: true });
    applySessionCookies(
      res1,
      { accessToken: "acc-tok", refreshCookieValue: "sid.sec", csrfToken: "csrf-tok" },
      prodEnv,
    );
    expect(res1.cookies.get(SECURE_COOKIE_NAMES.access)?.httpOnly).toBe(true);
    expect(res1.cookies.get(SECURE_COOKIE_NAMES.access)?.secure).toBe(true);
    expect(res1.cookies.get(SECURE_COOKIE_NAMES.access)?.sameSite).toBe("strict");
    expect(res1.cookies.get(SECURE_COOKIE_NAMES.refresh)?.path).toBe("/api/auth");
    expect(res1.cookies.get(SECURE_COOKIE_NAMES.csrf)?.httpOnly).toBe(false);
    expect(res1.cookies.get(SECURE_COOKIE_NAMES.mfaSetup)?.maxAge).toBe(0);

    const res2 = NextResponse.json({ ok: true });
    applyMfaSetupCookie(res2, "mfa-tok", "csrf-mfa", prodEnv);
    expect(res2.cookies.get(SECURE_COOKIE_NAMES.mfaSetup)?.value).toBe("mfa-tok");
    expect(res2.cookies.get(SECURE_COOKIE_NAMES.csrf)?.value).toBe("csrf-mfa");

    applyCsrfCookie(res2, "csrf-2", prodEnv);
    expect(res2.cookies.get(SECURE_COOKIE_NAMES.csrf)?.value).toBe("csrf-2");

    applyWebAuthnChallengeCookie(res2, "ch.sig", prodEnv);
    expect(res2.cookies.get(SECURE_COOKIE_NAMES.webauthnChallenge)?.path).toBe("/api/auth");
    clearWebAuthnChallengeCookie(res2, prodEnv);
    expect(res2.cookies.get(SECURE_COOKIE_NAMES.webauthnChallenge)?.maxAge).toBe(0);

    clearAllAuthCookies(res2, prodEnv);
    expect(res2.cookies.get(SECURE_COOKIE_NAMES.access)?.maxAge).toBe(0);
    expect(res2.cookies.get(SECURE_COOKIE_NAMES.refresh)?.maxAge).toBe(0);
    expect(res2.cookies.get(SECURE_COOKIE_NAMES.mfaSetup)?.maxAge).toBe(0);
    expect(res2.cookies.get(SECURE_COOKIE_NAMES.csrf)?.maxAge).toBe(0);

    expect(() => signWebAuthnChallengeCookie("bad id!", WEBAUTHN_CH_KEY)).toThrow(/challengeId/);
    expect(verifyWebAuthnChallengeCookie("a.b.c", WEBAUTHN_CH_KEY)).toBeNull();
    expect(verifyWebAuthnChallengeCookie("bad.short", WEBAUTHN_CH_KEY)).toBeNull();

    // Helpers edge cases
    expect(() => hmacEmail("a@b.co", "short")).toThrow(/EMAIL_HMAC_SECRET/);
    expect(parseRefreshCookieValue(undefined)).toBeNull();
    expect(parseRefreshCookieValue("a.b.c")).toBeNull();
    expect(parseRefreshCookieValue(`${"a".repeat(130)}.sec`)).toBeNull();
    expect(summarizeUserAgent("")).toBe("Unknown Client");
    expect(summarizeUserAgent("Mozilla/5.0 (Macintosh) Firefox/128.0")).toBe("Firefox / macOS");
    expect(summarizeUserAgent("Mozilla/5.0 (iPhone) Safari/17.0")).toBe("Safari / iOS");
    expect(summarizeUserAgent("Mozilla/5.0 (Linux; Android 14) Edg/130.0")).toBe("Edge / Android");
    expect(summarizeUserAgent("Mozilla/5.0 (X11; Linux x86_64) Custom")).toBe("Browser / Linux");

    const meta = extractRequestMeta(
      new Headers({
        "user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0",
        "x-request-id": "req-fixed",
      }),
      { trustProxyMode: "none", ipHmacSecretHex: EMAIL_SECRET, uaKey: UA_KEY },
    );
    expect(meta.requestId).toBe("req-fixed");
    expect(meta.userAgentSummary).toBe("Chrome / Windows");

    expect(isFirestoreAlreadyExistsError({ code: 6 })).toBe(true);
    expect(isFirestoreAlreadyExistsError({ code: "already-exists" })).toBe(true);
    expect(isFirestoreAlreadyExistsError({ message: "6 ALREADY_EXISTS" })).toBe(true);
    expect(isFirestoreAlreadyExistsError(null)).toBe(false);
    expect(isFirestoreAlreadyExistsError(new Error("other"))).toBe(false);

    const badJsonReq = new Request("http://localhost:3000/api", {
      method: "POST",
      body: "{bad-json",
    });
    expect(await readBoundedJsonBody(badJsonReq, z.object({}), 1024)).toEqual({
      ok: false,
      status: 400,
      code: "INVALID_JSON",
    });
    const declaredHugeReq = new Request("http://localhost:3000/api", {
      method: "POST",
      headers: { "content-length": "999999" },
      body: "{}",
    });
    expect(await readBoundedJsonBody(declaredHugeReq, z.object({}), 1024)).toEqual({
      ok: false,
      status: 413,
      code: "PAYLOAD_TOO_LARGE",
    });

    // Session negative paths + revokeSessionById + lastSeenAt throttle
    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    const baseMs = 1_760_000_000_000;
    const uaHash = computeUaHash("Chrome/130", UA_KEY);
    await db.collection("users").doc("uid-alice").set(makeUserDoc());
    await expect(
      requireSessionCore(
        { accessToken: undefined, currentUaHash: uaHash },
        { db, jwtSecretHex: JWT_SECRET },
      ),
    ).rejects.toThrow(/UNAUTHORIZED/);
    await expect(
      requireMfaSetupSessionCore(
        { mfaSetupToken: undefined, currentUaHash: uaHash },
        { db, jwtSecretHex: JWT_SECRET },
      ),
    ).rejects.toThrow(/UNAUTHORIZED/);

    const issued = await createSessionRecord(
      {
        uid: "uid-alice",
        role: "user",
        sessionVersion: 1,
        uaHash,
        ipHash: "a".repeat(64),
        userAgentSummary: "Chrome / Windows",
        mfaMethod: "totp",
      },
      {
        db,
        jwtSecretHex: JWT_SECRET,
        csrfSecretHex: CSRF_SECRET,
        refreshMacKey: REFRESH_MAC_KEY,
        now: () => baseMs,
      },
    );
    // Advance 6m -> triggers throttled lastSeenAt update
    const after6m = baseMs + 6 * 60_000;
    const refreshedSeen = await requireSessionCore(
      { accessToken: issued.accessToken, currentUaHash: uaHash },
      { db, jwtSecretHex: JWT_SECRET, now: () => after6m },
    );
    expect(refreshedSeen.sid).toBe(issued.sid);

    await revokeSessionById(issued.sid, { db, now: () => after6m });
    await revokeSessionById("sid-nonexistent", { db, now: () => after6m });
    await expect(
      requireSessionCore(
        { accessToken: issued.accessToken, currentUaHash: uaHash },
        { db, jwtSecretHex: JWT_SECRET, now: () => after6m },
      ),
    ).rejects.toThrow(/UNAUTHORIZED/);
  });

  it("B2 M8: emits __Host-/__Secure- cookie prefixes in secure mode, rejects slash/non-UUID refresh sids (X-02), fails closed on missing family (EX-B), and skips rotated docs on revoke (SD-08)", async () => {
    const prodEnv = { NODE_ENV: "production", LOCAL_PENTEST_MODE: "false" };
    const localDevEnv = {
      NODE_ENV: "development",
      ALLOW_INSECURE_LOCAL_COOKIES: "true",
    };

    const prodRes = NextResponse.json({ ok: true });
    applySessionCookies(
      prodRes,
      { accessToken: "acc", refreshCookieValue: "sid.sec", csrfToken: "csrf" },
      prodEnv,
    );
    expect(prodRes.cookies.get("__Host-sd_access")?.value).toBe("acc");
    expect(prodRes.cookies.get("__Host-sd_access")?.secure).toBe(true);
    expect(prodRes.cookies.get("__Host-sd_csrf")?.value).toBe("csrf");
    expect(prodRes.cookies.get("__Host-sd_mfa_setup")?.maxAge).toBe(0);
    expect(prodRes.cookies.get("__Secure-sd_refresh")?.value).toBe("sid.sec");
    expect(prodRes.cookies.get("__Secure-sd_refresh")?.path).toBe("/api/auth");

    const devRes = NextResponse.json({ ok: true });
    applySessionCookies(
      devRes,
      { accessToken: "acc", refreshCookieValue: "sid.sec", csrfToken: "csrf" },
      localDevEnv,
    );
    expect(devRes.cookies.get("sd_access")?.value).toBe("acc");
    expect(devRes.cookies.get("sd_refresh")?.value).toBe("sid.sec");

    // X-02: strict sid + secret format validation blocks Firestore path traversal & 500s
    expect(parseRefreshCookieValue("a/b.secretvalue")).toBeNull();
    expect(parseRefreshCookieValue("a/b/c.secretvalue")).toBeNull();
    expect(parseRefreshCookieValue(".. .secretvalue")).toBeNull();
    expect(
      parseRefreshCookieValue(`sid_00000000-0000-4000-8000-000000000001.${"A".repeat(43)}`),
    ).toEqual({
      sid: "sid_00000000-0000-4000-8000-000000000001",
      secret: "A".repeat(43),
    });

    // EX-B: missing session_families doc MUST fail closed
    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    const nowMs = 1_760_000_000_000;
    const uaHash = computeUaHash("Mozilla/5.0 (Windows NT 10.0) Chrome/130.0", UA_KEY);
    await db.collection("users").doc("uid-alice").set(makeUserDoc());
    const issued = await createSessionRecord(
      {
        uid: "uid-alice",
        role: "user",
        sessionVersion: 1,
        uaHash,
        ipHash: "a".repeat(64),
        userAgentSummary: "Chrome / Windows",
        mfaMethod: "totp",
      },
      {
        db,
        jwtSecretHex: JWT_SECRET,
        csrfSecretHex: CSRF_SECRET,
        refreshMacKey: REFRESH_MAC_KEY,
        now: () => nowMs,
      },
    );
    fake.store.get("session_families")?.delete(issued.familyId);
    await expect(
      requireSessionCore(
        { accessToken: issued.accessToken, currentUaHash: uaHash },
        { db, jwtSecretHex: JWT_SECRET, now: () => nowMs },
      ),
    ).rejects.toThrow(/UNAUTHORIZED/);

    // SD-08: revokeTokenFamily skips already-rotated historical session docs
    await db
      .collection("session_families")
      .doc(issued.familyId)
      .set({
        familyId: issued.familyId,
        uid: "uid-alice",
        revokedAt: null,
        currentSid: issued.sid,
        updatedAt: new Date(nowMs).toISOString(),
      });
    const oldRotatedSid = "sid_00000000-0000-4000-8000-000000000099";
    await db
      .collection("sessions")
      .doc(oldRotatedSid)
      .set({
        ...fake.store.get("sessions")?.get(issued.sid),
        sessionId: oldRotatedSid,
        rotatedAt: new Date(nowMs - 60_000).toISOString(),
        revokedAt: null,
      });
    const revokedCount = await revokeTokenFamily(issued.familyId, { db, now: () => nowMs });
    expect(revokedCount).toBe(1);
    expect(fake.store.get("sessions")?.get(oldRotatedSid)?.revokedAt).toBeNull();
  });
});
