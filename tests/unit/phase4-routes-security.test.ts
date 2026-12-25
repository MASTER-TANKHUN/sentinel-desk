import { NextRequest } from "next/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { isIpAllowedByCidrs } from "@/server/security/ip";

const p4Mocks = vi.hoisted(() => ({
  requireSessionCore: vi.fn(),
  requireAdminSessionCore: vi.fn(),
  assertStepUpFresh: vi.fn(),
  consumeRateLimit: vi.fn(async (..._args: unknown[]) => ({
    allowed: true,
    remaining: 10,
    retryAfterSeconds: 60,
    unavailable: false,
  })),
  deleteOwnAccount: vi.fn(async (..._args: unknown[]) => ({
    ok: true as const,
    alertOutboxId: "out_del_1",
  })),
  listAdminUsers: vi.fn(async (..._args: unknown[]) => ({ items: [], nextCursor: null })),
  listAdminAuditLogs: vi.fn(async (..._args: unknown[]) => ({ items: [], nextCursor: null })),
  exportAdminAuditLogs: vi.fn(async (..._args: unknown[]) => ({
    format: "json" as const,
    report: { payload: { entries: [] } },
    count: 0,
    totalCount: 0,
    complete: true,
  })),
  scheduleOutboxDispatch: vi.fn(),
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
    ADMIN_ALLOWED_CIDRS: undefined as string | undefined,
    ALLOW_INSECURE_LOCAL_COOKIES: "true",
    WEBAUTHN_RP_ID: "localhost",
    WEBAUTHN_RP_NAME: "SentinelDesk",
    AUDIT_SIGNING_PRIVATE_KEY_PEM: "",
    TURNSTILE_SECRET_KEY: undefined as string | undefined,
  },
}));

vi.mock("@/env", async () => {
  const actual = await vi.importActual<typeof import("@/env")>("@/env");
  return {
    ...actual,
    getServerEnv: () => p4Mocks.env,
  };
});

vi.mock("@/server/auth/session", async () => {
  const actual =
    await vi.importActual<typeof import("@/server/auth/session")>("@/server/auth/session");
  return {
    ...actual,
    requireSessionCore: (...args: unknown[]) => p4Mocks.requireSessionCore(...args),
    requireAdminSessionCore: (...args: unknown[]) => p4Mocks.requireAdminSessionCore(...args),
    assertStepUpFresh: (...args: unknown[]) => p4Mocks.assertStepUpFresh(...args),
  };
});

vi.mock("@/server/security/runtime", async () => {
  const actual = await vi.importActual<typeof import("@/server/security/runtime")>(
    "@/server/security/runtime",
  );
  return {
    ...actual,
    getRateLimiter: () => ({
      consume: (...args: unknown[]) => p4Mocks.consumeRateLimit(...args),
    }),
  };
});

vi.mock("@/server/account/settings", async () => {
  const actual = await vi.importActual<typeof import("@/server/account/settings")>(
    "@/server/account/settings",
  );
  return {
    ...actual,
    deleteOwnAccount: (...args: unknown[]) => p4Mocks.deleteOwnAccount(...args),
  };
});

vi.mock("@/server/admin/console", async () => {
  const actual =
    await vi.importActual<typeof import("@/server/admin/console")>("@/server/admin/console");
  return {
    ...actual,
    listAdminUsers: (...args: unknown[]) => p4Mocks.listAdminUsers(...args),
    listAdminAuditLogs: (...args: unknown[]) => p4Mocks.listAdminAuditLogs(...args),
    exportAdminAuditLogs: (...args: unknown[]) => p4Mocks.exportAdminAuditLogs(...args),
  };
});

vi.mock("@/server/auth/route-guard", async () => {
  const actual = await vi.importActual<typeof import("@/server/auth/route-guard")>(
    "@/server/auth/route-guard",
  );
  return {
    ...actual,
    scheduleOutboxDispatch: (...args: unknown[]) => p4Mocks.scheduleOutboxDispatch(...args),
  };
});

import { GET as getAdminAuditExport } from "@/app/api/admin/audit/export/route";
import { GET as getAdminAudit } from "@/app/api/admin/audit/route";
import { GET as getAdminUsers } from "@/app/api/admin/users/route";
import { DELETE as deleteAccountRoute } from "@/app/api/app/settings/account/route";
import { handleAccountRouteError, requireAccountRouteActor } from "@/server/account/route-helpers";
import { handleAdminRouteError, requireAdminApiActor } from "@/server/admin/guard";
import { AuthError } from "@/server/auth/session";
import { generateCsrfToken } from "@/server/security/csrf";

function buildRequest(
  url: string,
  options: {
    method?: string;
    headers?: Record<string, string>;
    cookies?: Record<string, string>;
    body?: string;
  } = {},
): NextRequest {
  const headers = new Headers(options.headers);
  if (options.cookies && Object.keys(options.cookies).length > 0) {
    headers.set(
      "cookie",
      Object.entries(options.cookies)
        .map(([k, v]) => `${k}=${v}`)
        .join("; "),
    );
  }
  return new NextRequest(url, {
    method: options.method ?? "GET",
    headers,
    body: options.body,
  });
}

const FAKE_SESSION = {
  uid: "usr_alice",
  sid: "sid_11111111-1111-4111-8111-111111111111",
  familyId: "fam_1",
  role: "admin" as const,
  email: "alice@example.com",
  displayName: "Alice",
  defaultWorkspaceId: "ws_alice",
  sessionVersion: 1,
  mfaMethod: "totp" as const,
  stepUpAt: new Date().toISOString(),
  uaHash: "a".repeat(64),
};

describe("Phase 4 Route Security Guards, CIDR Allowlist & API Contracts", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    process.env.ALLOW_INSECURE_LOCAL_COOKIES = "true";
    p4Mocks.env.ADMIN_ALLOWED_CIDRS = undefined;
    p4Mocks.env.TRUST_PROXY_MODE = "none";
    p4Mocks.requireSessionCore.mockResolvedValue(FAKE_SESSION);
    p4Mocks.requireAdminSessionCore.mockResolvedValue(FAKE_SESSION);
    p4Mocks.assertStepUpFresh.mockImplementation(() => {});
    p4Mocks.consumeRateLimit.mockResolvedValue({
      allowed: true,
      remaining: 10,
      retryAfterSeconds: 60,
      unavailable: false,
    });
  });

  it("enforces fail-closed IPv4, IPv6, and IPv4-mapped IPv6 CIDR checks", () => {
    expect(isIpAllowedByCidrs("203.0.113.42", undefined)).toBe(true);
    expect(isIpAllowedByCidrs("203.0.113.42", "203.0.113.0/24, 2001:db8::/32")).toBe(true);
    expect(isIpAllowedByCidrs("::ffff:203.0.113.42", "203.0.113.0/24")).toBe(true);
    expect(isIpAllowedByCidrs("2001:db8:abcd::1", "2001:db8::/32")).toBe(true);
    expect(isIpAllowedByCidrs("198.51.100.7", "203.0.113.0/24")).toBe(false);
    expect(isIpAllowedByCidrs("2001:db9::1", "2001:db8::/32")).toBe(false);
    // Malformed CIDR or invalid client IP fails closed
    expect(isIpAllowedByCidrs("127.0.0.1", "not-a-cidr")).toBe(false);
    expect(isIpAllowedByCidrs("unknown", "127.0.0.0/8")).toBe(false);
  });

  it("blocks query tokens, PATs, missing CSRF, stale Step-Up, and rate limits on account routes", async () => {
    await expect(
      requireAccountRouteActor(buildRequest("http://localhost:3000/api/app/profile?token=abc")),
    ).rejects.toMatchObject({ status: 400, code: "TOKEN_IN_QUERY_FORBIDDEN" });

    await expect(
      requireAccountRouteActor(
        buildRequest("http://localhost:3000/api/app/profile", {
          headers: { authorization: "Bearer sd_live_secret" },
        }),
      ),
    ).rejects.toMatchObject({ status: 403, code: "PAT_NOT_ALLOWED" });

    // Missing CSRF on PATCH
    await expect(
      requireAccountRouteActor(
        buildRequest("http://localhost:3000/api/app/profile", {
          method: "PATCH",
          cookies: { sd_access: "tok" },
          headers: { "content-type": "application/json", origin: "http://localhost:3000" },
        }),
      ),
    ).rejects.toMatchObject({ status: 403 });

    // Stale step-up
    const csrf = generateCsrfToken(p4Mocks.env.CSRF_SECRET, FAKE_SESSION.sid);
    p4Mocks.assertStepUpFresh.mockImplementationOnce(() => {
      throw new AuthError("STEP_UP_REQUIRED", 403);
    });
    await expect(
      requireAccountRouteActor(
        buildRequest("http://localhost:3000/api/app/change-email", {
          method: "POST",
          cookies: { sd_access: "tok", sd_csrf: csrf },
          headers: {
            "content-type": "application/json",
            origin: "http://localhost:3000",
            "x-csrf-token": csrf,
          },
        }),
        { requireStepUp: true },
      ),
    ).rejects.toMatchObject({ status: 403, code: "STEP_UP_REQUIRED" });

    // Rate limit emits Retry-After + no-store
    p4Mocks.consumeRateLimit.mockResolvedValueOnce({
      allowed: false,
      remaining: 0,
      retryAfterSeconds: 42,
      unavailable: false,
    });
    try {
      await requireAccountRouteActor(
        buildRequest("http://localhost:3000/api/app/profile", {
          cookies: { sd_access: "tok" },
        }),
      );
      expect.unreachable("should rate limit");
    } catch (err) {
      const res = handleAccountRouteError(err, "GET /api/app/profile");
      expect(res.status).toBe(429);
      expect(res.headers.get("Retry-After")).toBe("42");
      expect(res.headers.get("Cache-Control")).toBe("no-store, private");
    }
  });

  it("enforces all 4 M11 Super-Admin API guard layers (PAT/query block, CIDR allowlist, admin role, fail-closed limiter)", async () => {
    await expect(
      requireAdminApiActor(buildRequest("http://localhost:3000/api/admin/users?pat=1")),
    ).rejects.toMatchObject({ status: 400, code: "TOKEN_IN_QUERY_FORBIDDEN" });

    await expect(
      requireAdminApiActor(
        buildRequest("http://localhost:3000/api/admin/users", {
          headers: { authorization: "Bearer sd_live_abc" },
        }),
      ),
    ).rejects.toMatchObject({ status: 403, code: "PAT_NOT_ALLOWED" });

    // CIDR allowlist blocks 127.0.0.1 when restricted to corp range
    p4Mocks.env.ADMIN_ALLOWED_CIDRS = "198.51.100.0/24";
    await expect(
      requireAdminApiActor(
        buildRequest("http://localhost:3000/api/admin/users", {
          cookies: { sd_access: "tok" },
        }),
      ),
    ).rejects.toMatchObject({ status: 403, code: "ADMIN_IP_NOT_ALLOWED" });

    // CIDR allows loopback when configured
    p4Mocks.env.ADMIN_ALLOWED_CIDRS = "127.0.0.0/8";
    // Non-admin rejected 403
    p4Mocks.requireAdminSessionCore.mockRejectedValueOnce(new AuthError("FORBIDDEN", 403));
    await expect(
      requireAdminApiActor(
        buildRequest("http://localhost:3000/api/admin/users", {
          cookies: { sd_access: "tok" },
        }),
      ),
    ).rejects.toMatchObject({ status: 403, code: "FORBIDDEN" });

    // Admin limiter ALWAYS fails closed even on unavailable backend
    p4Mocks.consumeRateLimit.mockResolvedValueOnce({
      allowed: false,
      remaining: 0,
      retryAfterSeconds: 60,
      unavailable: true,
    });
    try {
      await requireAdminApiActor(
        buildRequest("http://localhost:3000/api/admin/users", {
          cookies: { sd_access: "tok" },
        }),
      );
      expect.unreachable("should fail closed");
    } catch (err) {
      const res = handleAdminRouteError(err, "GET /api/admin/users");
      expect(res.status).toBe(429);
      expect(res.headers.get("Retry-After")).toBe("60");
    }
  });

  it("validates query filters strictly on admin endpoints and wipes device cookie on PDPA account deletion", async () => {
    // Mutually exclusive user filters -> 400
    const badUsersRes = await getAdminUsers(
      buildRequest("http://localhost:3000/api/admin/users?status=active&role=admin", {
        cookies: { sd_access: "tok" },
      }),
    );
    expect(badUsersRes.status).toBe(400);

    // Invalid shard -> 400
    const badShardRes = await getAdminAudit(
      buildRequest("http://localhost:3000/api/admin/audit?shard=16", {
        cookies: { sd_access: "tok" },
      }),
    );
    expect(badShardRes.status).toBe(400);

    // Multiple mutually exclusive audit filters -> 400
    const multiAuditRes = await getAdminAudit(
      buildRequest("http://localhost:3000/api/admin/audit?shard=1&eventType=auth.login", {
        cookies: { sd_access: "tok" },
      }),
    );
    expect(multiAuditRes.status).toBe(400);

    // Invalid export format -> 400
    const badExportRes = await getAdminAuditExport(
      buildRequest("http://localhost:3000/api/admin/audit/export?format=xml", {
        cookies: { sd_access: "tok" },
      }),
    );
    expect(badExportRes.status).toBe(400);

    // PDPA delete clears all auth cookies AND sd_device
    const csrf = generateCsrfToken(p4Mocks.env.CSRF_SECRET, FAKE_SESSION.sid);
    const delRes = await deleteAccountRoute(
      buildRequest("http://localhost:3000/api/app/settings/account", {
        method: "DELETE",
        cookies: { sd_access: "tok", sd_csrf: csrf },
        headers: {
          "content-type": "application/json",
          origin: "http://localhost:3000",
          "x-csrf-token": csrf,
        },
        body: JSON.stringify({ currentPassword: "pw", confirmPhrase: "DELETE" }),
      }),
    );
    expect(delRes.status).toBe(200);
    const setCookies = delRes.headers.getSetCookie().join("\n");
    expect(setCookies).toContain("sd_access=;");
    expect(setCookies).toContain("sd_refresh=;");
    expect(setCookies).toContain("sd_device=;");
    expect(p4Mocks.scheduleOutboxDispatch).toHaveBeenCalledWith("out_del_1");
  });
});
