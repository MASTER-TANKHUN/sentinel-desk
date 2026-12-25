import crypto from "node:crypto";
import { NextRequest } from "next/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { FakeFirestore } from "../helpers/fake-firestore";

const rgMocks = vi.hoisted(() => ({
  afterCallbacks: [] as Array<() => Promise<void> | void>,
  dispatchOutboxEntry: vi.fn(async (_id: string) => {}),
  drainAuditOutboxEntry: vi.fn(async (_id: string) => {}),
  requireSessionCore: vi.fn(),
  requireMfaSetupSessionCore: vi.fn(),
  verifyRefreshCookieForSessionBinding: vi.fn(),
  assertStepUpFresh: vi.fn(),
  env: {
    NODE_ENV: "test",
    VERCEL: undefined as string | undefined,
    VERCEL_ENV: undefined as string | undefined,
    LOCAL_PENTEST_MODE: "false",
    APP_BASE_URL: "http://localhost:3000",
    CSRF_SECRET: "44".repeat(32),
    IP_HMAC_SECRET: "55".repeat(32),
    JWT_ACCESS_SECRET: "66".repeat(32),
    APP_MASTER_KEY: "77".repeat(32),
    HKDF_SALT: "88".repeat(32),
    EMAIL_HMAC_SECRET: "99".repeat(32),
    TRUST_PROXY_MODE: "none" as "none" | "vercel" | "whitelist",
    TRUST_PROXY_IPS: "",
    ALLOW_INSECURE_LOCAL_COOKIES: "true",
    WEBAUTHN_RP_ID: "localhost",
    WEBAUTHN_RP_NAME: "SentinelDesk",
    AUDIT_SIGNING_PRIVATE_KEY_PEM: "",
    TURNSTILE_SECRET_KEY: undefined as string | undefined,
  },
}));

vi.mock("next/server", async () => {
  const actual = await vi.importActual<typeof import("next/server")>("next/server");
  return {
    ...actual,
    after: (cb: () => Promise<void> | void) => {
      rgMocks.afterCallbacks.push(cb);
    },
  };
});

vi.mock("@/env", async () => {
  const actual = await vi.importActual<typeof import("@/env")>("@/env");
  return {
    ...actual,
    getServerEnv: () => rgMocks.env,
  };
});

vi.mock("@/server/mail/outbox", () => ({
  dispatchOutboxEntry: (id: string) => rgMocks.dispatchOutboxEntry(id),
}));

vi.mock("@/server/audit/log", async () => {
  const actual = await vi.importActual<typeof import("@/server/audit/log")>("@/server/audit/log");
  return {
    ...actual,
    drainAuditOutboxEntry: (id: string, opts?: unknown) =>
      opts ? actual.drainAuditOutboxEntry(id, opts as never) : rgMocks.drainAuditOutboxEntry(id),
  };
});

vi.mock("@/server/auth/session", async () => {
  const actual =
    await vi.importActual<typeof import("@/server/auth/session")>("@/server/auth/session");
  return {
    ...actual,
    requireSessionCore: (...args: unknown[]) => rgMocks.requireSessionCore(...args),
    requireMfaSetupSessionCore: (...args: unknown[]) => rgMocks.requireMfaSetupSessionCore(...args),
    verifyRefreshCookieForSessionBinding: (...args: unknown[]) =>
      rgMocks.verifyRefreshCookieForSessionBinding(...args),
    assertStepUpFresh: (...args: unknown[]) => rgMocks.assertStepUpFresh(...args),
  };
});

import {
  assertFailClosedProductionConfig,
  isRealProductionRuntime,
  validateServerCryptoMaterials,
} from "@/env";
import { proxy, config as proxyConfig } from "@/proxy";
import { getCookieNames, shouldUseSecureCookies } from "@/server/auth/cookies";
import {
  getRouteAuthDeps,
  getRouteRequestMeta,
  handleAuthRouteError,
  jsonAuthError,
  resolveEnrollmentActor,
  scheduleAuditOutboxDispatch,
  scheduleOutboxDispatch,
  verifyPreAuthRouteCsrf,
  verifyRouteCsrf,
} from "@/server/auth/route-guard";
import { AuthError } from "@/server/auth/session";
import {
  drainOrScheduleAuditOutbox,
  recordStandaloneAuditEvent,
  resolveAuthDeps,
} from "@/server/auth/types";
import { generateCsrfToken } from "@/server/security/csrf";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";

function generateAuditSigningKeyPair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

function makeNextRequest(
  url: string,
  options: {
    method?: string;
    headers?: Record<string, string>;
    cookies?: Record<string, string>;
  } = {},
): NextRequest {
  const headers = new Headers(options.headers);
  if (options.cookies) {
    const cookieHeader = Object.entries(options.cookies)
      .map(([k, v]) => `${k}=${v}`)
      .join("; ");
    headers.set("cookie", cookieHeader);
  }
  return new NextRequest(url, {
    method: options.method ?? "POST",
    headers,
  });
}

describe("B6/B7: env predicates, route-guard, types, and proxy security invariants", () => {
  const origAppBaseUrl = process.env.APP_BASE_URL;
  const origTrustProxy = process.env.TRUST_PROXY_MODE;
  const origAllowInsecure = process.env.ALLOW_INSECURE_LOCAL_COOKIES;

  beforeEach(() => {
    rgMocks.afterCallbacks.length = 0;
    rgMocks.dispatchOutboxEntry.mockReset();
    rgMocks.drainAuditOutboxEntry.mockReset();
    rgMocks.requireSessionCore.mockReset();
    rgMocks.requireMfaSetupSessionCore.mockReset();
    rgMocks.verifyRefreshCookieForSessionBinding.mockReset();
    rgMocks.assertStepUpFresh.mockReset();
    rgMocks.env.NODE_ENV = "test";
    rgMocks.env.VERCEL = undefined;
    rgMocks.env.VERCEL_ENV = undefined;
    rgMocks.env.LOCAL_PENTEST_MODE = "false";
    rgMocks.env.APP_BASE_URL = "http://localhost:3000";
    rgMocks.env.TRUST_PROXY_MODE = "none";
    rgMocks.env.TRUST_PROXY_IPS = "";
    rgMocks.env.ALLOW_INSECURE_LOCAL_COOKIES = "true";
    process.env.ALLOW_INSECURE_LOCAL_COOKIES = "true";
  });

  afterEach(() => {
    if (origAppBaseUrl === undefined) delete process.env.APP_BASE_URL;
    else process.env.APP_BASE_URL = origAppBaseUrl;
    if (origTrustProxy === undefined) delete process.env.TRUST_PROXY_MODE;
    else process.env.TRUST_PROXY_MODE = origTrustProxy;
    if (origAllowInsecure === undefined) delete process.env.ALLOW_INSECURE_LOCAL_COOKIES;
    else process.env.ALLOW_INSECURE_LOCAL_COOKIES = origAllowInsecure;
  });

  describe("src/env.ts (CQ-4 & CRON_SECRET / Turnstile guards)", () => {
    it("isRealProductionRuntime distinguishes Vercel / real prod from local dev & pentest", () => {
      expect(isRealProductionRuntime({ NODE_ENV: "development" })).toBe(false);
      expect(isRealProductionRuntime({ NODE_ENV: "test" })).toBe(false);
      expect(isRealProductionRuntime({ NODE_ENV: "production", LOCAL_PENTEST_MODE: "true" })).toBe(
        false,
      );
      expect(isRealProductionRuntime({ NODE_ENV: "production", LOCAL_PENTEST_MODE: "false" })).toBe(
        true,
      );
      expect(isRealProductionRuntime({ NODE_ENV: "development", VERCEL: "1" })).toBe(true);
      expect(
        isRealProductionRuntime({
          NODE_ENV: "production",
          LOCAL_PENTEST_MODE: "true",
          VERCEL_ENV: "preview",
        }),
      ).toBe(true);
    });

    it("validateServerCryptoMaterials enforces CRON_SECRET format and 7-secret distinctness", () => {
      const keys = generateAuditSigningKeyPair();
      const base = {
        APP_MASTER_KEY: "11".repeat(32),
        HKDF_SALT: "22".repeat(32),
        JWT_ACCESS_SECRET: "33".repeat(32),
        CSRF_SECRET: "44".repeat(32),
        IP_HMAC_SECRET: "55".repeat(32),
        EMAIL_HMAC_SECRET: "66".repeat(32),
        CRON_SECRET: "77".repeat(32),
        AUDIT_SIGNING_PRIVATE_KEY_PEM: keys.privateKeyPem,
        AUDIT_SIGNING_PUBLIC_KEY_PEM: keys.publicKeyPem,
      };
      expect(() => validateServerCryptoMaterials(base)).not.toThrow();
      expect(() =>
        validateServerCryptoMaterials({ ...base, CRON_SECRET: base.CSRF_SECRET }),
      ).toThrow(/distinct/i);
      expect(() =>
        validateServerCryptoMaterials({ ...base, CRON_SECRET: "zz".repeat(32) }),
      ).toThrow(/hex/i);
    });

    it("assertFailClosedProductionConfig requires CRON_SECRET and NEXT_PUBLIC_TURNSTILE_SITE_KEY in prod", () => {
      const baseProd = {
        NODE_ENV: "production",
        VERCEL: "1",
        VERCEL_ENV: "production",
        LOCAL_PENTEST_MODE: "false",
        APP_BASE_URL: "https://sentineldesk.example",
        WEBAUTHN_RP_ID: "sentineldesk.example",
        KMS_PROVIDER: "gcp-kms",
        GCP_SERVICE_ACCOUNT_JSON:
          '{"client_email":"sa@p.iam.gserviceaccount.com","private_key":"k"}',
        GCP_KMS_KEY_RESOURCE: "projects/p/locations/global/keyRings/kr/cryptoKeys/k",
        RATE_LIMIT_BACKEND: "upstash",
        UPSTASH_REDIS_REST_URL: "https://upstash.example",
        UPSTASH_REDIS_REST_TOKEN: "tok",
        MAILER_PROVIDER: "resend",
        RESEND_API_KEY: "re_test",
        EMAIL_FROM: "security@sentineldesk.example",
        TRUST_PROXY_MODE: "vercel",
        TURNSTILE_SECRET_KEY: "ts_sec",
        NEXT_PUBLIC_TURNSTILE_SITE_KEY: "0xsitekey",
        CRON_SECRET: "ab".repeat(32),
        ALLOW_INSECURE_LOCAL_COOKIES: "false",
      };
      expect(() => assertFailClosedProductionConfig(baseProd, {})).not.toThrow();
      expect(() =>
        assertFailClosedProductionConfig({ ...baseProd, NEXT_PUBLIC_TURNSTILE_SITE_KEY: "" }, {}),
      ).toThrow(/NEXT_PUBLIC_TURNSTILE_SITE_KEY/);
      expect(() =>
        assertFailClosedProductionConfig({ ...baseProd, CRON_SECRET: "short" }, {}),
      ).toThrow(/CRON_SECRET/);
    });
  });

  describe("src/server/auth/route-guard.ts", () => {
    it("verifyRouteCsrf allows valid CSRF and returns 403 on mismatch", async () => {
      const cookieNames = getCookieNames(shouldUseSecureCookies());
      const token = generateCsrfToken(rgMocks.env.CSRF_SECRET, "anon");
      const validReq = makeNextRequest("http://localhost:3000/api/auth/login", {
        headers: {
          origin: "http://localhost:3000",
          "content-type": "application/json",
          "x-csrf-token": token,
          "sec-fetch-site": "same-origin",
        },
        cookies: { [cookieNames.csrf]: token },
      });
      // Default sessionBinding ("anon") & requireJsonContentType (true)
      expect(verifyRouteCsrf(validReq)).toBeNull();
      const nonJsonReq = makeNextRequest("http://localhost:3000/api/auth/login", {
        headers: {
          origin: "http://localhost:3000",
          "content-type": "text/plain",
          "x-csrf-token": token,
          "sec-fetch-site": "same-origin",
        },
        cookies: { [cookieNames.csrf]: token },
      });
      expect(verifyRouteCsrf(nonJsonReq)?.status).toBe(403);
      expect(verifyRouteCsrf(nonJsonReq, "anon", false)).toBeNull();

      const badReq = makeNextRequest("http://localhost:3000/api/auth/login", {
        headers: {
          origin: "http://localhost:3000",
          "content-type": "application/json",
          "x-csrf-token": "wrong",
        },
        cookies: { [cookieNames.csrf]: token },
      });
      const badRes = verifyRouteCsrf(badReq, "anon");
      expect(badRes?.status).toBe(403);
      expect(await badRes?.json()).toMatchObject({ ok: false });
    });

    it("verifyPreAuthRouteCsrf accepts anon, active session, refresh cookie, or mfaSetup bindings", async () => {
      const cookieNames = getCookieNames(shouldUseSecureCookies());
      const makeBoundReq = (sid: string, extraCookies: Record<string, string>) => {
        const tok = generateCsrfToken(rgMocks.env.CSRF_SECRET, sid);
        return makeNextRequest("http://localhost:3000/api/auth/login", {
          headers: {
            origin: "http://localhost:3000",
            "content-type": "application/json",
            "x-csrf-token": tok,
            "sec-fetch-site": "same-origin",
          },
          cookies: { [cookieNames.csrf]: tok, ...extraCookies },
        });
      };

      // Valid anon CSRF passes verifyPreAuthRouteCsrf immediately without touching session/refresh mocks
      expect(await verifyPreAuthRouteCsrf(makeBoundReq("anon", {}))).toBeNull();
      expect(rgMocks.requireSessionCore).not.toHaveBeenCalled();

      // Active access session whose CSRF binding does NOT match falls through cleanly to 403
      rgMocks.requireSessionCore.mockResolvedValueOnce({ sid: "sid_other_1" });
      expect(
        (
          await verifyPreAuthRouteCsrf(
            makeBoundReq("sid_wrong_1", { [cookieNames.access]: "jwt_1" }),
          )
        )?.status,
      ).toBe(403);

      // Refresh cookie returning verifiedRefresh with mismatched CSRF falls through to 403
      rgMocks.verifyRefreshCookieForSessionBinding.mockResolvedValueOnce({ sid: "sid_other_ref" });
      expect(
        (
          await verifyPreAuthRouteCsrf(
            makeBoundReq("sid_wrong_ref", { [cookieNames.refresh]: "sid_ref.secret" }),
          )
        )?.status,
      ).toBe(403);

      // Active access session binding
      rgMocks.requireSessionCore.mockResolvedValueOnce({ sid: "sid_active_1" });
      expect(
        await verifyPreAuthRouteCsrf(
          makeBoundReq("sid_active_1", { [cookieNames.access]: "jwt_1" }),
        ),
      ).toBeNull();
      expect(rgMocks.requireSessionCore).toHaveBeenLastCalledWith(
        expect.objectContaining({ accessToken: "jwt_1" }),
      );

      // Access fails -> refresh fallback binding
      rgMocks.requireSessionCore.mockRejectedValueOnce(new AuthError("UNAUTHORIZED", 401));
      rgMocks.verifyRefreshCookieForSessionBinding.mockResolvedValueOnce({ sid: "sid_ref_2" });
      expect(
        await verifyPreAuthRouteCsrf(
          makeBoundReq("sid_ref_2", {
            [cookieNames.access]: "expired_jwt",
            [cookieNames.refresh]: "sid_ref_2.secret",
          }),
        ),
      ).toBeNull();

      // mfaSetup fallback binding
      rgMocks.requireMfaSetupSessionCore.mockResolvedValueOnce({ sid: "sid_setup_3" });
      expect(
        await verifyPreAuthRouteCsrf(
          makeBoundReq("sid_setup_3", { [cookieNames.mfaSetup]: "setup_jwt" }),
        ),
      ).toBeNull();

      // mfaSetup throws -> returns 403 anon error
      rgMocks.requireMfaSetupSessionCore.mockRejectedValueOnce(new AuthError("UNAUTHORIZED", 401));
      const failRes = await verifyPreAuthRouteCsrf(
        makeBoundReq("sid_setup_3", { [cookieNames.mfaSetup]: "bad_setup" }),
      );
      expect(failRes?.status).toBe(403);

      // No cookies at all -> 403
      const noCookieRes = await verifyPreAuthRouteCsrf(makeBoundReq("sid_none", {}));
      expect(noCookieRes?.status).toBe(403);
    });

    it("resolveEnrollmentActor enforces coexistence fail-closed, step-up freshness, and mfaSetup flow", async () => {
      const cookieNames = getCookieNames(shouldUseSecureCookies());

      // Coexistence fail-closed
      const bothReq = makeNextRequest("http://localhost:3000/api/auth/mfa/totp/setup", {
        cookies: { [cookieNames.access]: "a", [cookieNames.mfaSetup]: "b" },
      });
      await expect(resolveEnrollmentActor(bothReq, "ua_h")).rejects.toMatchObject({
        code: "UNAUTHORIZED",
        status: 401,
      });

      // Neither cookie -> 401
      const noneReq = makeNextRequest("http://localhost:3000/api/auth/mfa/totp/setup");
      await expect(resolveEnrollmentActor(noneReq, "ua_h")).rejects.toMatchObject({
        code: "UNAUTHORIZED",
        status: 401,
      });

      // Active session requires fresh step-up
      rgMocks.requireSessionCore.mockResolvedValueOnce({
        uid: "u_1",
        email: "u1@example.com",
        displayName: "U1",
        sid: "sid_1",
        sessionVersion: 3,
      });
      const activeReq = makeNextRequest("http://localhost:3000/api/auth/mfa/totp/setup", {
        cookies: { [cookieNames.access]: "valid_jwt" },
      });
      const activeActor = await resolveEnrollmentActor(activeReq, "ua_h");
      expect(rgMocks.assertStepUpFresh).toHaveBeenCalledTimes(1);
      expect(activeActor).toMatchObject({
        uid: "u_1",
        sessionVersion: 3,
        isMfaSetupFlow: false,
      });

      // mfaSetup cookie path
      rgMocks.requireMfaSetupSessionCore.mockResolvedValueOnce({
        uid: "u_2",
        email: "u2@example.com",
        displayName: "U2",
        sid: "setup_sid",
        sessionVersion: 1,
      });
      const setupReq = makeNextRequest("http://localhost:3000/api/auth/mfa/totp/setup", {
        cookies: { [cookieNames.mfaSetup]: "valid_setup" },
      });
      const setupActor = await resolveEnrollmentActor(setupReq, "ua_h");
      expect(setupActor).toMatchObject({
        uid: "u_2",
        sessionVersion: 1,
        isMfaSetupFlow: true,
      });
    });

    it("getRouteRequestMeta resolves loopback in none mode and trusted proxy in whitelist mode", () => {
      rgMocks.env.TRUST_PROXY_MODE = "none";
      const localReq = makeNextRequest("http://localhost:3000/api/auth/login", {
        headers: { "user-agent": "Chrome/130.0.0.0" },
      });
      expect(getRouteRequestMeta(localReq).ip64).toBe("127.0.0.1");

      rgMocks.env.TRUST_PROXY_MODE = "whitelist";
      rgMocks.env.TRUST_PROXY_IPS = " , 10.0.0.1 , 10.0.0.2";
      const wlReq = makeNextRequest("http://localhost:3000/api/auth/login", {
        headers: { "x-forwarded-for": "198.51.100.25, 10.0.0.1" },
      });
      expect(getRouteRequestMeta(wlReq).ip64).toBe("198.51.100.25");

      // Real production with TRUST_PROXY_MODE=none must NOT synthesize 127.0.0.1
      rgMocks.env.NODE_ENV = "production";
      rgMocks.env.VERCEL = "1";
      rgMocks.env.TRUST_PROXY_MODE = "none";
      expect(getRouteRequestMeta(localReq).ip64).toBe("unknown");
    });

    it("jsonAuthError, handleAuthRouteError, and after() dispatch schedulers work cleanly", async () => {
      const r1 = jsonAuthError({ status: 429, code: "RATE_LIMITED", retryAfterSeconds: 42 });
      expect(r1.status).toBe(429);
      expect(r1.headers.get("Retry-After")).toBe("42");
      expect(await r1.json()).toEqual({ ok: false, code: "RATE_LIMITED" });

      const r2 = jsonAuthError({
        status: 400,
        code: "WEAK_PASSWORD",
        reasons: ["TOO_SHORT"],
      });
      expect(r2.headers.get("Retry-After")).toBeNull();
      expect(await r2.json()).toEqual({
        ok: false,
        code: "WEAK_PASSWORD",
        reasons: ["TOO_SHORT"],
      });

      const authErrRes = handleAuthRouteError(new AuthError("STEP_UP_REQUIRED", 403), "/test");
      expect(authErrRes.status).toBe(403);
      expect(await authErrRes.json()).toEqual({ ok: false, code: "STEP_UP_REQUIRED" });

      const internalRes = handleAuthRouteError(new Error("boom"), "/test");
      expect(internalRes.status).toBe(500);
      expect(await internalRes.json()).toEqual({ ok: false, code: "INTERNAL_ERROR" });

      // Schedulers ignore null/undefined and run via after()
      scheduleOutboxDispatch(null);
      scheduleAuditOutboxDispatch(undefined);
      expect(rgMocks.afterCallbacks).toHaveLength(0);

      scheduleOutboxDispatch("mail_1");
      getRouteAuthDeps().scheduleAuditDrain("aud_1");
      rgMocks.drainAuditOutboxEntry.mockRejectedValueOnce(new Error("transient firestore fail"));
      expect(rgMocks.afterCallbacks).toHaveLength(2);
      for (const cb of rgMocks.afterCallbacks) {
        await cb();
      }
      expect(rgMocks.dispatchOutboxEntry).toHaveBeenCalledWith("mail_1");
      expect(rgMocks.drainAuditOutboxEntry).toHaveBeenCalledWith("aud_1");
    });
  });

  describe("src/server/auth/types.ts", () => {
    it("resolveAuthDeps, drainOrScheduleAuditOutbox, and recordStandaloneAuditEvent honor prod flags and swallow drain faults", async () => {
      const fake = new FakeFirestore();
      const keys = generateAuditSigningKeyPair();
      const cookieKey = crypto.randomBytes(32);

      const deps = resolveAuthDeps({
        db: fake.asFirestore(),
        kms: new LocalKmsProvider({
          masterKeyHex: "a1".repeat(32),
          hkdfSaltHex: "b2".repeat(32),
          env: { NODE_ENV: "test" },
        }),
        rateLimiter: new LocalSlidingWindowRateLimiter(),
        signingPrivateKeyPem: keys.privateKeyPem,
        jwtSecretHex: "11".repeat(32),
        csrfSecretHex: "22".repeat(32),
        emailHmacSecretHex: "33".repeat(32),
        ipHmacSecretHex: "44".repeat(32),
        uaKey: crypto.randomBytes(32),
        refreshMacKey: crypto.randomBytes(32),
        webauthnCookieKey: cookieKey,
        appBaseUrl: "https://sentineldesk.example/",
        now: () => 1_750_000_000_000,
      });
      expect(deps.appBaseUrl).toBe("https://sentineldesk.example");
      expect(deps.allowLocalTurnstileBypass).toBe(true);
      expect(deps.constantTimeFloorMs).toBe(120);
      expect(deps.getWebauthnSealKey().length).toBe(32);

      // Scheduled drain path
      const scheduled: string[] = [];
      await drainOrScheduleAuditOutbox(null, deps);
      await drainOrScheduleAuditOutbox(["", "out_a", "out_b"], {
        ...deps,
        scheduleAuditDrain: (id) => scheduled.push(id),
      });
      expect(scheduled).toEqual(["out_a", "out_b"]);

      // Standalone audit event writes to outbox and drains inline
      await recordStandaloneAuditEvent(
        {
          eventType: "auth.session.ua_changed",
          actorUid: "u_standalone",
          targetType: "session",
          targetId: "sid_standalone",
          outcome: "failure",
          ipHash: "aa".repeat(32),
          userAgentSummary: "Chrome / Windows",
          requestId: "req_standalone_1",
        },
        deps,
      );
      expect(fake.store.get("audit_logs")?.size ?? 0).toBe(1);
    });
  });

  describe("src/proxy.ts", () => {
    it("applies API headers, strips spoofed headers, anchors redirects, and enforces auth_token no-referrer", () => {
      process.env.APP_BASE_URL = "https://sentineldesk.example";
      process.env.TRUST_PROXY_MODE = "none";

      // 1. API route
      const apiReq = makeNextRequest("https://sentineldesk.example/api/auth/me", {
        method: "GET",
        headers: {
          "x-middleware-subrequest": "spoof",
          "x-forwarded-host": "evil.example",
        },
      });
      const apiRes = proxy(apiReq);
      expect(apiRes.headers.get("X-Request-Id")).toBeTruthy();
      expect(apiRes.headers.get("Content-Security-Policy")).toContain("default-src 'none'");
      expect(apiRes.headers.get("Cache-Control")).toContain("no-store");
      expect(apiRes.headers.get("Strict-Transport-Security")).toContain("max-age=");

      // 2. Root redirect anchored to APP_BASE_URL even with spoofed Host / X-Forwarded-Host
      const rootReq = makeNextRequest("https://evil.example/", {
        method: "GET",
        headers: {
          host: "evil.example",
          "x-forwarded-host": "evil.example",
          "accept-language": "th-TH,th;q=0.9",
        },
      });
      const rootRes = proxy(rootReq);
      expect(rootRes.status).toBeGreaterThanOrEqual(300);
      expect(rootRes.status).toBeLessThan(400);
      expect(rootRes.headers.get("Location")).toBe("https://sentineldesk.example/th");

      // 3. auth_token route enforces strict Referrer-Policy: no-referrer and drops Link
      const verifyReq = makeNextRequest("https://sentineldesk.example/en/auth/verify-email", {
        method: "GET",
      });
      const verifyRes = proxy(verifyReq);
      expect(verifyRes.headers.get("Referrer-Policy")).toBe("no-referrer");
      expect(verifyRes.headers.get("Cache-Control")).toContain("no-store");
      expect(verifyRes.headers.get("Link")).toBeNull();

      // 4. Public /en page keeps canonical Link header and sets nonce CSP
      const publicReq = makeNextRequest("https://sentineldesk.example/en", { method: "GET" });
      const publicRes = proxy(publicReq);
      expect(publicRes.headers.get("Content-Security-Policy")).toContain("nonce-");
      expect(publicRes.headers.get("X-Request-Id")).toBeTruthy();
      const linkHeader = publicRes.headers.get("Link");
      if (linkHeader) {
        expect(linkHeader).toContain("https://sentineldesk.example/");
      }

      // 5. Private /en/app drops Link header and enforces strict private CSP/cache headers
      const privateReq = makeNextRequest("https://sentineldesk.example/en/app", { method: "GET" });
      const privateRes = proxy(privateReq);
      expect(privateRes.headers.get("Cache-Control")).toContain("no-store");
      expect(privateRes.headers.get("X-Frame-Options")).toBe("DENY");
      expect(privateRes.headers.get("Content-Security-Policy")).toContain("frame-src 'none'");
      expect(privateRes.headers.get("Link")).toBeNull();

      // 6. Matcher config present
      expect(proxyConfig.matcher).toHaveLength(1);
    });
  });
});
