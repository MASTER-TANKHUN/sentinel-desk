import { type NextRequest, NextResponse } from "next/server";
import {
  applySessionCookies,
  clearAllAuthCookies,
  getAuthCookieValue,
} from "@/server/auth/cookies";
import { parseRefreshCookieValue } from "@/server/auth/helpers";
import { rotateRefreshToken } from "@/server/auth/refresh";
import {
  getRouteAuthDeps,
  getRouteRequestMeta,
  handleAuthRouteError,
  jsonAuthError,
  verifyRouteCsrf,
} from "@/server/auth/route-guard";

export async function POST(request: NextRequest) {
  try {
    const rawRefresh = getAuthCookieValue(request.cookies, "refresh");
    const parsedRefresh = parseRefreshCookieValue(rawRefresh);
    if (!parsedRefresh) {
      return NextResponse.json({ ok: false, code: "UNAUTHORIZED" }, { status: 401 });
    }

    const csrfError = verifyRouteCsrf(request, parsedRefresh.sid, false);
    if (csrfError) return csrfError;

    const reqMeta = getRouteRequestMeta(request);
    const result = await rotateRefreshToken(rawRefresh, reqMeta, getRouteAuthDeps());

    if (!result.ok) {
      const response = jsonAuthError(result);
      if (result.status === 401) {
        clearAllAuthCookies(response);
      }
      return response;
    }

    const response = NextResponse.json({
      ok: true,
      sid: result.tokens.sid,
      csrfToken: result.tokens.csrfToken,
    });
    applySessionCookies(response, result.tokens);
    return response;
  } catch (err) {
    return handleAuthRouteError(err, "/api/auth/refresh");
  }
}
