import "server-only";
import { type NextRequest, NextResponse } from "next/server";
import { getAuthCookieValue } from "@/server/auth/cookies";
import type { RequestMeta } from "@/server/auth/helpers";
import {
  getRouteRequestMeta,
  handleAuthRouteError,
  verifyRouteCsrf,
} from "@/server/auth/route-guard";
import {
  AuthError,
  assertStepUpFresh,
  requireSessionCore,
  type VerifiedSession,
} from "@/server/auth/session";
import { hasForbiddenQueryToken } from "@/server/domain/authz";
import { ROUTE_RATE_LIMITS } from "@/server/security/rate-limit";
import { getRateLimiter } from "@/server/security/runtime";

export interface AccountRouteContext {
  session: VerifiedSession;
  reqMeta: RequestMeta;
}

export interface RequireAccountRouteOptions {
  requireStepUp?: boolean;
  requireJsonContentType?: boolean;
}

export class AccountRateLimitError extends AuthError {
  override readonly retryAfterSeconds: number;
  constructor(retryAfterSeconds: number) {
    super("RATE_LIMITED", 429, undefined, retryAfterSeconds);
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

/**
 * Unified session-only guard for Phase 4 Account, Profile, Settings & Step-Up routes:
 * - Hard-blocks query tokens (`400`) and ANY `Authorization` header / PAT (`403`).
 * - Verifies active session cookie (`requireSessionCore`) with UA binding and DB state.
 * - Verifies Double-Submit CSRF + strict JSON media type on mutating methods.
 * - Enforces optional fresh Step-Up (<=5m) and unified per-user cost budget.
 */
export async function requireAccountRouteActor(
  request: NextRequest,
  options: RequireAccountRouteOptions = {},
): Promise<AccountRouteContext> {
  if (hasForbiddenQueryToken(request.nextUrl)) {
    throw new AuthError("TOKEN_IN_QUERY_FORBIDDEN", 400);
  }
  const authHeader = request.headers.get("authorization");
  if (authHeader && authHeader.trim().length > 0) {
    throw new AuthError("PAT_NOT_ALLOWED", 403);
  }

  const accessCookie = getAuthCookieValue(request.cookies, "access");
  if (!accessCookie) {
    throw new AuthError("UNAUTHORIZED", 401);
  }

  const reqMeta = getRouteRequestMeta(request);
  const isMutating = MUTATING_METHODS.has(request.method.toUpperCase());
  const bucket = isMutating ? "domainWriteUser" : "domainReadUser";
  let preChecked = false;
  const checkCsrfAndBudget = async (uid: string, sid: string) => {
    if (isMutating) {
      const csrfError = verifyRouteCsrf(
        request,
        sid,
        options.requireJsonContentType !== false,
      );
      if (csrfError) {
        const errBody = (await csrfError.json().catch(() => ({}))) as { code?: string };
        throw new AuthError(errBody.code ?? "CSRF_INVALID", 403);
      }
    }
    const rl = await getRateLimiter().consume(bucket, uid, ROUTE_RATE_LIMITS[bucket]);
    if (!rl.allowed && !rl.unavailable) {
      throw new AccountRateLimitError(rl.retryAfterSeconds);
    }
    preChecked = true;
  };

  // SEC-04: Stateless JWT + CSRF + per-user budget via beforeDbRead strictly before Firestore reads
  const session = await requireSessionCore({
    accessToken: accessCookie,
    currentUaHash: reqMeta.uaHash,
    beforeDbRead: async ({ uid, sid }) => checkCsrfAndBudget(uid, sid),
  });

  if (!preChecked) {
    await checkCsrfAndBudget(session.uid, session.sid);
  }

  if (options.requireStepUp) {
    assertStepUpFresh(session);
  }

  return { session, reqMeta };
}

export function handleAccountRouteError(err: unknown, route: string): NextResponse {
  if (err instanceof AccountRateLimitError) {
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
  const res = handleAuthRouteError(err, route);
  res.headers.set("Cache-Control", "no-store, private");
  return res;
}
