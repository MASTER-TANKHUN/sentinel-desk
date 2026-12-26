import { NextRequest } from "next/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { computeUaHash } from "@/server/auth/helpers";
import { generateCsrfToken } from "@/server/security/csrf";
import { signAccessToken } from "@/server/security/jwt";
import { LocalSlidingWindowRateLimiter, ROUTE_RATE_LIMITS } from "@/server/security/rate-limit";

const TEST_JWT_SECRET = "11".repeat(32);
const TEST_CSRF_SECRET = "22".repeat(32);
const TEST_IP_SECRET = "33".repeat(32);
const TEST_UA_KEY = Buffer.alloc(32, 0x44);
const TEST_APP_URL = "http://localhost:3000";
const DEFAULT_UA_HASH = computeUaHash("", TEST_UA_KEY);

const dbReadSpy = vi.fn(() => {
  throw new Error("UNEXPECTED_FIRESTORE_READ");
});

const mockLimiterState = {
  limiter: new LocalSlidingWindowRateLimiter(),
};

vi.mock("@/env", () => ({
  getServerEnv: () => ({
    APP_BASE_URL: TEST_APP_URL,
    JWT_ACCESS_SECRET: TEST_JWT_SECRET,
    CSRF_SECRET: TEST_CSRF_SECRET,
    IP_HMAC_SECRET: TEST_IP_SECRET,
    TRUST_PROXY_MODE: "none",
    TRUSTED_PROXY_IPS: [],
    ALLOW_INSECURE_LOCAL_COOKIES: "true",
    NODE_ENV: "test",
  }),
  isRealProductionRuntime: () => false,
}));

vi.mock("@/server/firebase/admin", () => ({
  getAdminDb: () => ({
    collection: dbReadSpy,
  }),
}));

vi.mock("@/server/security/runtime", () => ({
  getRateLimiter: () => mockLimiterState.limiter,
  deriveServerPurposeKey: () => Buffer.alloc(32, 0x44),
}));

import { POST as logoutPost } from "@/app/api/auth/logout/route";
import { GET as meGet } from "@/app/api/auth/me/route";
import { requireAccountRouteActor } from "@/server/account/route-helpers";
import { resolveEnrollmentActor, verifyPreAuthRouteCsrf } from "@/server/auth/route-guard";
import { requireDomainActor } from "@/server/domain/authz";

describe("SEC-04: zero-DB CSRF short-circuit and auth route rate limits", () => {
  beforeEach(() => {
    dbReadSpy.mockClear();
    mockLimiterState.limiter = new LocalSlidingWindowRateLimiter();
  });

  it("rejects synthetic sd_refresh / missing Origin on verifyPreAuthRouteCsrf with 0 Firestore reads", async () => {
    // Case A: Synthetic __Secure-sd_refresh cookie + missing Origin header
    const noOriginReq = new NextRequest(`${TEST_APP_URL}/api/auth/login`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie:
          "__Secure-sd_refresh=sid_11111111-1111-4111-8111-111111111111.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      },
    });
    const resA = await verifyPreAuthRouteCsrf(noOriginReq);
    expect(resA?.status).toBe(403);
    expect(dbReadSpy).not.toHaveBeenCalled();

    // Case B: Valid Origin + forged CSRF token + synthetic __Secure-sd_refresh cookie
    const fakeCsrf = `${"a".repeat(64)}.${"b".repeat(64)}`;
    const forgedReq = new NextRequest(`${TEST_APP_URL}/api/auth/login`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: TEST_APP_URL,
        "Sec-Fetch-Site": "same-origin",
        "X-CSRF-Token": fakeCsrf,
        Cookie: `__Host-sd_csrf=${fakeCsrf}; __Secure-sd_refresh=sid_22222222-2222-4222-8222-222222222222.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb`,
      },
    });
    const resB = await verifyPreAuthRouteCsrf(forgedReq);
    expect(resB?.status).toBe(403);
    expect(dbReadSpy).not.toHaveBeenCalled();

    // Case C: Valid anon CSRF passes cleanly in 0 Firestore reads
    const anonCsrf = generateCsrfToken(TEST_CSRF_SECRET, "anon");
    const validAnonReq = new NextRequest(`${TEST_APP_URL}/api/auth/login`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: TEST_APP_URL,
        "Sec-Fetch-Site": "same-origin",
        "X-CSRF-Token": anonCsrf,
        Cookie: `__Host-sd_csrf=${anonCsrf}`,
      },
    });
    const resC = await verifyPreAuthRouteCsrf(validAnonReq);
    expect(resC).toBeNull();
    expect(dbReadSpy).not.toHaveBeenCalled();
  });

  it("blocks synthetic cookies on POST /api/auth/logout with 0 Firestore reads and enforces logoutIp rate limit", async () => {
    const fakeCsrf = `${"c".repeat(64)}.${"d".repeat(64)}`;
    const forgedLogout = new NextRequest(`${TEST_APP_URL}/api/auth/logout`, {
      method: "POST",
      headers: {
        Origin: TEST_APP_URL,
        "Sec-Fetch-Site": "same-origin",
        "X-CSRF-Token": fakeCsrf,
        Cookie: `__Host-sd_csrf=${fakeCsrf}; __Secure-sd_refresh=sid_33333333-3333-4333-8333-333333333333.cccccccccccccccccccccccccccccccc`,
      },
    });
    const res = await logoutPost(forgedLogout);
    expect(res.status).toBe(403);
    expect(dbReadSpy).not.toHaveBeenCalled();

    // Exhaust logoutIp budget -> returns 429 RATE_LIMITED with Retry-After and 0 Firestore reads
    const anonCsrf = generateCsrfToken(TEST_CSRF_SECRET, "anon");
    for (let i = 1; i < ROUTE_RATE_LIMITS.logoutIp.limit; i += 1) {
      const okRes = await logoutPost(
        new NextRequest(`${TEST_APP_URL}/api/auth/logout`, {
          method: "POST",
          headers: {
            Origin: TEST_APP_URL,
            "Sec-Fetch-Site": "same-origin",
            "X-CSRF-Token": anonCsrf,
            Cookie: `__Host-sd_csrf=${anonCsrf}`,
          },
        }),
      );
      expect(okRes.status).toBe(200);
    }
    const throttled = await logoutPost(
      new NextRequest(`${TEST_APP_URL}/api/auth/logout`, {
        method: "POST",
        headers: {
          Origin: TEST_APP_URL,
          "Sec-Fetch-Site": "same-origin",
          "X-CSRF-Token": anonCsrf,
          Cookie: `__Host-sd_csrf=${anonCsrf}`,
        },
      }),
    );
    expect(throttled.status).toBe(429);
    expect(Number(throttled.headers.get("Retry-After"))).toBeGreaterThanOrEqual(1);
    expect(dbReadSpy).not.toHaveBeenCalled();
  });

  it("rejects invalid JWTs and enforces authMeUser rate limit on GET /api/auth/me before touching Firestore", async () => {
    const unauth = await meGet(new NextRequest(`${TEST_APP_URL}/api/auth/me`));
    expect(unauth.status).toBe(401);
    expect(dbReadSpy).not.toHaveBeenCalled();

    const jwt = await signAccessToken(
      {
        uid: "usr_me_flood",
        sid: "sid_me_1",
        fid: "fam_me_1",
        role: "user",
        sessionVersion: 1,
        uaHash: DEFAULT_UA_HASH,
      },
      TEST_JWT_SECRET,
    );

    // Pre-consume authMeUser budget to limit
    for (let i = 0; i < ROUTE_RATE_LIMITS.authMeUser.limit; i += 1) {
      await mockLimiterState.limiter.consume(
        "authMeUser",
        "usr_me_flood",
        ROUTE_RATE_LIMITS.authMeUser,
      );
    }

    const limitedRes = await meGet(
      new NextRequest(`${TEST_APP_URL}/api/auth/me`, {
        headers: { Cookie: `__Host-sd_access=${jwt}` },
      }),
    );
    expect(limitedRes.status).toBe(429);
    expect(Number(limitedRes.headers.get("Retry-After"))).toBeGreaterThanOrEqual(1);
    expect(dbReadSpy).not.toHaveBeenCalled();
  });

  it("rejects missing Origin / bad CSRF in requireDomainActor, requireAccountRouteActor, and resolveEnrollmentActor with 0 Firestore reads", async () => {
    const jwt = await signAccessToken(
      {
        uid: "usr_csrf_amp",
        sid: "sid_csrf_1",
        fid: "fam_csrf_1",
        role: "user",
        sessionVersion: 1,
        uaHash: DEFAULT_UA_HASH,
      },
      TEST_JWT_SECRET,
    );

    const makeBadPost = (url: string) =>
      new NextRequest(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: `__Host-sd_access=${jwt}`,
        },
      });

    await expect(requireDomainActor(makeBadPost(`${TEST_APP_URL}/api/v1/assets`))).rejects.toMatchObject({
      status: 403,
    });
    await expect(
      requireAccountRouteActor(makeBadPost(`${TEST_APP_URL}/api/app/profile`)),
    ).rejects.toMatchObject({ status: 403 });
    await expect(
      resolveEnrollmentActor(
        makeBadPost(`${TEST_APP_URL}/api/auth/passkeys/register/verify`),
        DEFAULT_UA_HASH,
      ),
    ).rejects.toMatchObject({ status: 403 });
    expect(dbReadSpy).not.toHaveBeenCalled();
  });
});
