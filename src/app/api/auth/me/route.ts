import { type NextRequest, NextResponse } from "next/server";
import { getAuthCookieValue } from "@/server/auth/cookies";
import { getRouteRequestMeta, handleAuthRouteError } from "@/server/auth/route-guard";
import { requireSessionCore } from "@/server/auth/session";

export async function GET(request: NextRequest) {
  try {
    const reqMeta = getRouteRequestMeta(request);
    const session = await requireSessionCore({
      accessToken: getAuthCookieValue(request.cookies, "access"),
      currentUaHash: reqMeta.uaHash,
    });

    return NextResponse.json({
      ok: true,
      user: {
        uid: session.uid,
        email: session.email,
        displayName: session.displayName,
        role: session.role,
        defaultWorkspaceId: session.defaultWorkspaceId,
        mfaMethod: session.mfaMethod,
      },
    });
  } catch (err) {
    return handleAuthRouteError(err, "/api/auth/me");
  }
}
