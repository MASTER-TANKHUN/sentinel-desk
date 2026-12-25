import { type NextRequest, NextResponse } from "next/server";
import { handleAccountRouteError, requireAccountRouteActor } from "@/server/account/route-helpers";
import { revokeUserSessionFamily } from "@/server/account/settings";
import { clearAllAuthCookies } from "@/server/auth/cookies";
import { getRouteAuthDeps } from "@/server/auth/route-guard";

export async function DELETE(
  request: NextRequest,
  context: { params: Promise<{ familyId: string }> },
) {
  try {
    const { session, reqMeta } = await requireAccountRouteActor(request, {
      requireJsonContentType: false,
    });
    const { familyId } = await context.params;
    const result = await revokeUserSessionFamily(session, familyId, reqMeta, getRouteAuthDeps());
    const response = NextResponse.json(
      { ok: true, signedOutCurrent: result.signedOutCurrent },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
    if (result.signedOutCurrent) {
      clearAllAuthCookies(response);
    }
    return response;
  } catch (err) {
    return handleAccountRouteError(err, "DELETE /api/app/settings/sessions/[familyId]");
  }
}
