import "server-only";
import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { type NextRequest, NextResponse } from "next/server";
import { cache } from "react";
import { getServerEnv, isRealProductionRuntime } from "@/env";
import { getAuthCookieValue } from "@/server/auth/cookies";
import { extractRequestMeta, type RequestMeta } from "@/server/auth/helpers";
import { getRouteRequestMeta, verifyRouteCsrf } from "@/server/auth/route-guard";
import {
  AuthError,
  assertStepUpFresh,
  requireAdminSession,
  requireAdminSessionCore,
  type VerifiedSession,
} from "@/server/auth/session";
import { canonicalizeRoutePath } from "@/server/security/headers";
import { isIpAllowedByCidrs } from "@/server/security/ip";
import { getSecurityLogger } from "@/server/security/logger";
import { ROUTE_RATE_LIMITS } from "@/server/security/rate-limit";
import { getRateLimiter } from "@/server/security/runtime";

export interface AdminApiContext {
  session: VerifiedSession;
  reqMeta: RequestMeta;
}

export interface RequireAdminApiOptions {
  requireStepUp?: boolean;
  requireJsonContentType?: boolean;
  rateLimitBucket?: "adminOpsUser" | "adminAuditExport";
}

function hasForbiddenQueryToken(url: URL): boolean {
  for (const [rawKey, rawVal] of url.searchParams.entries()) {
    const key = rawKey.trim().toLowerCase();
    if (
      key === "token" ||
      key === "api_key" ||
      key === "api-key" ||
      key === "apikey" ||
      key === "access_token" ||
      key === "access-token" ||
      key === "pat" ||
      key === "bearer" ||
      key === "authorization" ||
      rawVal.trim().startsWith("sd_live_")
    ) {
      return true;
    }
  }
  return false;
}

/**
 * M11 4-Layer Super-Admin API Guard:
 * 1. Blocks query tokens & Bearer PATs (`400`/`403`)
 * 2. Enforces optional `ADMIN_ALLOWED_CIDRS` IPv4/IPv6 allowlist fail-closed (`403`)
 * 3. Verifies dual-checked Admin session (`requireAdminSessionCore`: 15m idle / 8h abs / strict lastSeen)
 * 4. Enforces CSRF on mutating methods, optional fresh Step-Up (<=5m), and fail-closed admin rate limiter
 */
export async function requireAdminApiActor(
  request: NextRequest,
  options: RequireAdminApiOptions = {},
): Promise<AdminApiContext> {
  if (hasForbiddenQueryToken(request.nextUrl)) {
    throw new AuthError("TOKEN_IN_QUERY_FORBIDDEN", 400);
  }
  const authHeader = request.headers.get("authorization");
  if (authHeader && authHeader.trim().length > 0) {
    throw new AuthError("PAT_NOT_ALLOWED", 403);
  }

  const env = getServerEnv();
  const reqMeta = getRouteRequestMeta(request);
  // DG4-16: Under whitelist mode with no X-Forwarded-For, do not treat synthesized proxy IP as an allowed client IP
  const clientIpForCidr =
    env.TRUST_PROXY_MODE === "whitelist" && !request.headers.get("x-forwarded-for")
      ? "unknown"
      : reqMeta.clientIp;

  if (!isIpAllowedByCidrs(clientIpForCidr, env.ADMIN_ALLOWED_CIDRS)) {
    getSecurityLogger().warn(
      { ipHash: reqMeta.ipHash, path: request.nextUrl.pathname },
      "admin_ip_cidr_denied",
    );
    throw new AuthError("ADMIN_IP_NOT_ALLOWED", 403);
  }

  const accessCookie = getAuthCookieValue(request.cookies, "access");
  const method = request.method.toUpperCase();
  const isMutating = method !== "GET" && method !== "HEAD" && method !== "OPTIONS";
  const bucket = options.rateLimitBucket ?? "adminOpsUser";
  let preChecked = false;
  const checkRoleCsrfAndBudget = async (role: string, uid: string, sid: string) => {
    if (role !== "admin") {
      throw new AuthError("FORBIDDEN", 403);
    }
    if (isMutating) {
      const csrfErr = verifyRouteCsrf(request, sid, options.requireJsonContentType !== false);
      if (csrfErr) {
        const errBody = (await csrfErr.json().catch(() => ({}))) as { code?: string };
        throw new AuthError(errBody.code ?? "CSRF_INVALID", 403);
      }
    }
    // Admin rate limiters ALWAYS fail closed (never bypassed on limiter outage)
    const rl = await getRateLimiter().consume(bucket, uid, ROUTE_RATE_LIMITS[bucket]);
    if (!rl.allowed) {
      throw new AdminRateLimitError(rl.retryAfterSeconds);
    }
    preChecked = true;
  };

  // M-1: Enforce role, CSRF, and fail-closed admin rate limit strictly BEFORE Firestore reads or lastSeenAt writes
  const session = await requireAdminSessionCore({
    accessToken: accessCookie,
    currentUaHash: reqMeta.uaHash,
    beforeDbRead: async ({ role, uid, sid }) => checkRoleCsrfAndBudget(role, uid, sid),
  });

  if (!preChecked) {
    await checkRoleCsrfAndBudget(session.role, session.uid, session.sid);
  }

  if (options.requireStepUp) {
    assertStepUpFresh(session);
  }

  return { session, reqMeta };
}

export class AdminRateLimitError extends AuthError {
  override readonly retryAfterSeconds: number;
  constructor(retryAfterSeconds: number) {
    super("RATE_LIMITED", 429, undefined, retryAfterSeconds);
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export function handleAdminRouteError(err: unknown, route: string): NextResponse {
  if (err instanceof AdminRateLimitError) {
    return NextResponse.json(
      { ok: false, code: err.code },
      {
        status: 429,
        headers: {
          "Retry-After": String(err.retryAfterSeconds),
          "Cache-Control": "no-store, private",
        },
      },
    );
  }
  if (err instanceof AuthError) {
    return NextResponse.json(
      { ok: false, code: err.code },
      { status: err.status, headers: { "Cache-Control": "no-store, private" } },
    );
  }
  getSecurityLogger().error({ err, route }, "unexpected admin route error");
  return NextResponse.json(
    { ok: false, code: "INTERNAL_ERROR" },
    { status: 500, headers: { "Cache-Control": "no-store, private" } },
  );
}

export type AdminPageSessionOutcome =
  | { allowed: true; locale: "en" | "th"; session: VerifiedSession; reqMeta: RequestMeta }
  | { allowed: false; locale: "en" | "th"; reason: "FORBIDDEN" | "ADMIN_IP_NOT_ALLOWED" };

const getCachedAdminSession = cache(async () => requireAdminSession());

/**
 * M11 Page-level Super-Admin Guard:
 * - Deduplicates per-request Firestore auth + lastSeenAt writes across layout & page via `React.cache()`.
 * - Unauthenticated/expired -> redirects to `/[locale]/auth/resume?next=...`
 * - Non-admin or IP outside `ADMIN_ALLOWED_CIDRS` -> returns `{ allowed: false }` so RSC renders a
 *   clean localized 403 Forbidden screen without touching any admin data.
 */
export async function resolveAdminPageSession(
  rawLocale: string,
  fallbackPath: string,
): Promise<AdminPageSessionOutcome> {
  const locale = rawLocale === "th" ? "th" : "en";
  const env = getServerEnv();
  const reqHeaders = await headers();

  let socketIp: string | undefined;
  if (env.TRUST_PROXY_MODE === "none") {
    if (!isRealProductionRuntime(env)) {
      socketIp = "127.0.0.1";
    }
  } else if (env.TRUST_PROXY_MODE === "whitelist") {
    socketIp = (env.TRUST_PROXY_IPS ?? "")
      .split(",")
      .map((s) => s.trim())
      .find((s) => s.length > 0);
  }
  const reqMeta = extractRequestMeta(reqHeaders, {
    socketIp,
    rejectFallbackToSocket: env.TRUST_PROXY_MODE === "whitelist",
  });
  const clientIpForCidr = reqMeta.clientIp;

  if (!isIpAllowedByCidrs(clientIpForCidr, env.ADMIN_ALLOWED_CIDRS)) {
    return { allowed: false, locale, reason: "ADMIN_IP_NOT_ALLOWED" };
  }

  try {
    const session = await getCachedAdminSession();
    return { allowed: true, locale, session, reqMeta };
  } catch (err) {
    if (err instanceof AuthError && err.status === 401) {
      const rawPath = reqHeaders.get("x-sd-pathname");
      const canonical = rawPath ? canonicalizeRoutePath(rawPath) : null;
      const prefix = `/${locale}/admin`;
      const safeNext =
        canonical && (canonical === prefix || canonical.startsWith(`${prefix}/`))
          ? canonical
          : fallbackPath;
      redirect(`/${locale}/auth/resume?next=${encodeURIComponent(safeNext)}`);
    }
    if (err instanceof AuthError && err.status === 403) {
      return { allowed: false, locale, reason: "FORBIDDEN" };
    }
    throw err;
  }
}
