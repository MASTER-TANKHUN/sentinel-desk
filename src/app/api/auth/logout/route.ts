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
    let accessCsrfMismatch = false;
    let refreshCsrfMismatch = false;

    // Only touch Firestore AFTER stateless JWT/refresh sid already matches the server-HMAC CSRF token
    const accessCookie = getAuthCookieValue(request.cookies, "access");
    if (accessCookie) {
      try {
        const session = await requireSessionCore({
          accessToken: accessCookie,
          currentUaHash: reqMeta.uaHash,
          beforeDbRead: ({ sid }) => {
            if (verifyRouteCsrf(request, sid, false)) {
              accessCsrfMismatch = true;
              throw new AuthError("CSRF_INVALID", 403);
            }
          },
        });
        activeActor = { uid: session.uid, sid: session.sid, familyId: session.familyId };
      } catch {
        // Fall back to verified refresh cookie if 15m access token expired or CSRF mismatched
      }
    }

    // P2-08: Allow verified sd_refresh logout after 15m sd_access expiry so 7d session is truly revoked
    if (!activeActor) {
      const verifiedRefresh = await verifyRefreshCookieForSessionBinding({
        rawRefreshCookie: getAuthCookieValue(request.cookies, "refresh"),
        currentUaHash: reqMeta.uaHash,
        beforeDbRead: ({ sid }) => {
          const matched = !verifyRouteCsrf(request, sid, false);
          if (!matched) {
            refreshCsrfMismatch = true;
          }
          return matched;
        },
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

    // Verify anon CSRF FIRST so forged/cross-origin tokens fail in 0 Firestore reads
    const anonCsrfError = verifyRouteCsrf(request, "anon", false);
    if (anonCsrfError) return anonCsrfError;

    // H-1: Never clear cookies & return 200 with an "anon" CSRF token while a live server session still exists
    // in Firestore (e.g. login tab overwrote sd_csrf). Returning 403 triggers auth-client.ts CSRF refresh + retry
    // so revokeTokenFamily() and auth.logout audit always execute.
    if (accessCsrfMismatch && accessCookie) {
      try {
        const liveSession = await requireSessionCore({
          accessToken: accessCookie,
          currentUaHash: reqMeta.uaHash,
        });
        const mismatchErr = verifyRouteCsrf(request, liveSession.sid, false);
        if (mismatchErr) return mismatchErr;
      } catch {
        // Access session is already dead/revoked in Firestore -> check refresh fallback below
      }
    }
    if (refreshCsrfMismatch) {
      const liveRefresh = await verifyRefreshCookieForSessionBinding({
        rawRefreshCookie: getAuthCookieValue(request.cookies, "refresh"),
        currentUaHash: reqMeta.uaHash,
      });
      if (liveRefresh) {
        const mismatchErr = verifyRouteCsrf(request, liveRefresh.sid, false);
        if (mismatchErr) return mismatchErr;
      }
    }

    const response = NextResponse.json({ ok: true });
    clearAllAuthCookies(response);
    return response;
  } catch (err) {
    return handleAuthRouteError(err, "/api/auth/logout");
  }
}
