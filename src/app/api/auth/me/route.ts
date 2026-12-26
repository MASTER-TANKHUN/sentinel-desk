import { type NextRequest, NextResponse } from "next/server";
import { getAuthCookieValue } from "@/server/auth/cookies";
import { getRouteRequestMeta, handleAuthRouteError } from "@/server/auth/route-guard";
import { AuthError, requireSessionCore } from "@/server/auth/session";
import { ROUTE_RATE_LIMITS } from "@/server/security/rate-limit";
import { getRateLimiter } from "@/server/security/runtime";

export async function GET(request: NextRequest) {
  try {
    const reqMeta = getRouteRequestMeta(request);
    let budgetChecked = false;
    const enforceMeBudget = async (uid: string) => {
      const rl = await getRateLimiter().consume("authMeUser", uid, ROUTE_RATE_LIMITS.authMeUser);
      if (!rl.allowed && !rl.unavailable) {
        throw new AuthError("RATE_LIMITED", 429, undefined, rl.retryAfterSeconds);
      }
      budgetChecked = true;
    };

    // SEC-04: Enforce authMeUser per-user budget via beforeDbRead strictly before Firestore reads
    const session = await requireSessionCore({
      accessToken: getAuthCookieValue(request.cookies, "access"),
      currentUaHash: reqMeta.uaHash,
      beforeDbRead: async ({ uid }) => enforceMeBudget(uid),
    });

    if (!budgetChecked) {
      await enforceMeBudget(session.uid);
    }

    return NextResponse.json(
      {
        ok: true,
        user: {
          uid: session.uid,
          email: session.email,
          displayName: session.displayName,
          role: session.role,
          defaultWorkspaceId: session.defaultWorkspaceId,
          mfaMethod: session.mfaMethod,
        },
      },
      { headers: { "Cache-Control": "no-store, private" } },
    );
  } catch (err) {
    return handleAuthRouteError(err, "/api/auth/me");
  }
}
