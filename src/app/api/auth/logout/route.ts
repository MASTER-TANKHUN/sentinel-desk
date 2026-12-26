import { type NextRequest, NextResponse } from "next/server";
import { clearAllAuthCookies, getAuthCookieValue } from "@/server/auth/cookies";
import {
  getRouteAuthDeps,
  getRouteRequestMeta,
  handleAuthRouteError,
  verifyRouteCsrf,
  verifyRouteCsrfPrerequisites,
} from "@/server/auth/route-guard";
import {
  AuthError,
  requireSessionCore,
  revokeTokenFamily,
  verifyRefreshCookieForSessionBinding,
} from "@/server/auth/session";
import { recordStandaloneAuditEvent, resolveAuthDeps } from "@/server/auth/types";
import { ROUTE_RATE_LIMITS } from "@/server/security/rate-limit";
import { getRateLimiter } from "@/server/security/runtime";

export async function POST(request: NextRequest) {
  try {
    const reqMeta = getRouteRequestMeta(request);

    // SEC-04: Throttle logout endpoint per IP before any CSRF/DB work
    const ipRl = await getRateLimiter().consume(
      "logoutIp",
      reqMeta.ip64,
      ROUTE_RATE_LIMITS.logoutIp,
    );
    if (!ipRl.allowed) {
      return NextResponse.json(
        { ok: false, code: "RATE_LIMITED" },
        {
          status: 429,
          headers: {
            "Retry-After": String(ipRl.retryAfterSeconds),
            "Cache-Control": "no-store, private",
          },
        },
      );
    }

    // SEC-04: Pure in-memory structural CSRF check (0 DB reads)
    const prereqError = verifyRouteCsrfPrerequisites(request, false);
    if (prereqError) return prereqError;

    let activeActor: { uid: string; sid: string; familyId: string } | null = null;

    // Only touch Firestore AFTER stateless JWT/refresh sid already matches the server-HMAC CSRF token
    const accessCookie = getAuthCookieValue(request.cookies, "access");
    if (accessCookie) {
      try {
        const session = await requireSessionCore({
          accessToken: accessCookie,
          currentUaHash: reqMeta.uaHash,
          beforeDbRead: ({ sid }) => {
            if (verifyRouteCsrf(request, sid, false)) {
              throw new AuthError("CSRF_INVALID", 403);
            }
          },
        });
        activeActor = { uid: session.uid, sid: session.sid, familyId: session.familyId };
      } catch {
        // Fall back to verified refresh cookie if 15m access token expired
      }
    }

    // P2-08: Allow verified sd_refresh logout after 15m sd_access expiry so 7d session is truly revoked
    if (!activeActor) {
      const verifiedRefresh = await verifyRefreshCookieForSessionBinding({
        rawRefreshCookie: getAuthCookieValue(request.cookies, "refresh"),
        currentUaHash: reqMeta.uaHash,
        beforeDbRead: ({ sid }) => !verifyRouteCsrf(request, sid, false),
      });
      if (verifiedRefresh) {
        activeActor = {
          uid: verifiedRefresh.uid,
          sid: verifiedRefresh.sid,
          familyId: verifiedRefresh.familyId,
        };
      }
    }

    if (activeActor) {
      const csrfError = verifyRouteCsrf(request, activeActor.sid, false);
      if (csrfError) return csrfError;

      // X-04 / M8: Revoke this device's session_family with reason="logout" so racing refresh returns clean 401
      await revokeTokenFamily(activeActor.familyId, { reason: "logout" });
      await recordStandaloneAuditEvent(
        {
          eventType: "auth.logout",
          actorUid: activeActor.uid,
          targetType: "session",
          targetId: activeActor.sid,
          outcome: "success",
          ipHash: reqMeta.ipHash,
          userAgentSummary: reqMeta.userAgentSummary,
          requestId: reqMeta.requestId,
        },
        resolveAuthDeps(getRouteAuthDeps()),
      );

      const response = NextResponse.json({ ok: true });
      clearAllAuthCookies(response);
      return response;
    }

    // Even when both access and refresh are already expired/invalid, require valid anon CSRF and clear cookies
    const anonCsrfError = verifyRouteCsrf(request, "anon", false);
    if (anonCsrfError) return anonCsrfError;

    const response = NextResponse.json({ ok: true });
    clearAllAuthCookies(response);
    return response;
  } catch (err) {
    return handleAuthRouteError(err, "/api/auth/logout");
  }
}
