import { type NextRequest, NextResponse } from "next/server";
import { appendAuditLog } from "@/server/audit/log";
import { COOKIE_NAMES, clearAllAuthCookies } from "@/server/auth/cookies";
import {
  getRouteRequestMeta,
  handleAuthRouteError,
  verifyRouteCsrf,
} from "@/server/auth/route-guard";
import {
  requireSessionCore,
  revokeSessionById,
  verifyRefreshCookieForSessionBinding,
} from "@/server/auth/session";

export async function POST(request: NextRequest) {
  try {
    const reqMeta = getRouteRequestMeta(request);
    let activeActor: { uid: string; sid: string } | null = null;

    const accessCookie = request.cookies.get(COOKIE_NAMES.access)?.value;
    if (accessCookie) {
      try {
        const session = await requireSessionCore({
          accessToken: accessCookie,
          currentUaHash: reqMeta.uaHash,
        });
        activeActor = { uid: session.uid, sid: session.sid };
      } catch {
        // Fall back to verified refresh cookie if 15m access token expired
      }
    }

    // P2-08: Allow verified sd_refresh logout after 15m sd_access expiry so 7d session is truly revoked
    if (!activeActor) {
      const verifiedRefresh = await verifyRefreshCookieForSessionBinding({
        rawRefreshCookie: request.cookies.get(COOKIE_NAMES.refresh)?.value,
        currentUaHash: reqMeta.uaHash,
      });
      if (verifiedRefresh) {
        activeActor = { uid: verifiedRefresh.uid, sid: verifiedRefresh.sid };
      }
    }

    if (activeActor) {
      const csrfError = verifyRouteCsrf(request, activeActor.sid, false);
      if (csrfError) return csrfError;

      await revokeSessionById(activeActor.sid);
      await appendAuditLog({
        eventType: "auth.logout",
        actorUid: activeActor.uid,
        targetType: "session",
        targetId: activeActor.sid,
        outcome: "success",
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        requestId: reqMeta.requestId,
      });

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
