import { type NextRequest, NextResponse } from "next/server";
import { applySessionCookies, COOKIE_NAMES, clearAllAuthCookies } from "@/server/auth/cookies";
import { parseRefreshCookieValue } from "@/server/auth/helpers";
import { rotateRefreshToken } from "@/server/auth/refresh";
import {
  getRouteRequestMeta,
  handleAuthRouteError,
  verifyRouteCsrf,
} from "@/server/auth/route-guard";

export async function POST(request: NextRequest) {
  try {
    const rawRefresh = request.cookies.get(COOKIE_NAMES.refresh)?.value;
    const parsedRefresh = parseRefreshCookieValue(rawRefresh);
    if (!parsedRefresh) {
      return NextResponse.json({ ok: false, code: "UNAUTHORIZED" }, { status: 401 });
    }

    const csrfError = verifyRouteCsrf(request, parsedRefresh.sid, false);
    if (csrfError) return csrfError;

    const reqMeta = getRouteRequestMeta(request);
    const result = await rotateRefreshToken(rawRefresh, reqMeta);

    if (!result.ok) {
      const headers: HeadersInit = result.retryAfterSeconds
        ? { "Retry-After": String(result.retryAfterSeconds) }
        : {};
      const response = NextResponse.json(
        { ok: false, code: result.code },
        { status: result.status, headers },
      );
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
