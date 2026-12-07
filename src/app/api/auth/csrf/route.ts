import { type NextRequest, NextResponse } from "next/server";
import { getServerEnv } from "@/env";
import { applyCsrfCookie, COOKIE_NAMES } from "@/server/auth/cookies";
import { getRouteRequestMeta, handleAuthRouteError } from "@/server/auth/route-guard";
import {
  requireMfaSetupSessionCore,
  requireSessionCore,
  verifyRefreshCookieForSessionBinding,
} from "@/server/auth/session";
import { generateCsrfToken } from "@/server/security/csrf";
import { ROUTE_RATE_LIMITS } from "@/server/security/rate-limit";
import { getRateLimiter } from "@/server/security/runtime";

export async function GET(request: NextRequest) {
  try {
    const env = getServerEnv();
    const reqMeta = getRouteRequestMeta(request);

    const rl = await getRateLimiter().consume("csrfIp", reqMeta.ip64, ROUTE_RATE_LIMITS.csrfIp);
    if (!rl.allowed) {
      return NextResponse.json(
        { ok: false, code: "RATE_LIMITED" },
        { status: 429, headers: { "Retry-After": String(rl.retryAfterSeconds) } },
      );
    }

    let binding = "anon";

    const accessCookie = request.cookies.get(COOKIE_NAMES.access)?.value;
    const refreshCookie = request.cookies.get(COOKIE_NAMES.refresh)?.value;
    const mfaSetupCookie = request.cookies.get(COOKIE_NAMES.mfaSetup)?.value;

    // P2-02: Never prefer sd_access over sd_mfa_setup if both coexist; prefer explicit setup or fail safely
    if (accessCookie && !mfaSetupCookie) {
      try {
        const session = await requireSessionCore({
          accessToken: accessCookie,
          currentUaHash: reqMeta.uaHash,
        });
        binding = session.sid;
      } catch {
        // Fall through to verified refresh cookie or anon
      }
    }

    // P2-08: After 15m sd_access expiry, bind CSRF to verified sd_refresh sid so /refresh & /logout still work
    if (binding === "anon" && refreshCookie && !mfaSetupCookie) {
      const verifiedRefresh = await verifyRefreshCookieForSessionBinding({
        rawRefreshCookie: refreshCookie,
        currentUaHash: reqMeta.uaHash,
      });
      if (verifiedRefresh) {
        binding = verifiedRefresh.sid;
      }
    }

    if (binding === "anon" && mfaSetupCookie && !accessCookie) {
      try {
        const setup = await requireMfaSetupSessionCore({
          mfaSetupToken: mfaSetupCookie,
          currentUaHash: reqMeta.uaHash,
        });
        binding = setup.sid;
      } catch {
        // Fall back to anon
      }
    }

    const csrfToken = generateCsrfToken(env.CSRF_SECRET, binding);
    const response = NextResponse.json({ ok: true, csrfToken });
    applyCsrfCookie(response, csrfToken);
    return response;
  } catch (err) {
    return handleAuthRouteError(err, "/api/auth/csrf");
  }
}
