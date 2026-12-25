import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { handleAccountRouteError, requireAccountRouteActor } from "@/server/account/route-helpers";
import { listActiveSessions, revokeUserSessionsBatch } from "@/server/account/settings";
import { clearAllAuthCookies } from "@/server/auth/cookies";
import { readBoundedJsonBody } from "@/server/auth/helpers";
import { getRouteAuthDeps } from "@/server/auth/route-guard";

const revokeBatchSchema = z.object({ mode: z.enum(["others", "all"]) }).strict();

export async function GET(request: NextRequest) {
  try {
    const { session } = await requireAccountRouteActor(request);
    const sessions = await listActiveSessions(session, getRouteAuthDeps());
    return NextResponse.json(
      { ok: true, sessions },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
  } catch (err) {
    return handleAccountRouteError(err, "GET /api/app/settings/sessions");
  }
}

export async function DELETE(request: NextRequest) {
  try {
    const { session, reqMeta } = await requireAccountRouteActor(request, {
      requireJsonContentType: true,
    });
    const parsed = await readBoundedJsonBody(request, revokeBatchSchema);
    if (!parsed.ok) {
      return NextResponse.json(
        { ok: false, code: parsed.code },
        { status: parsed.status, headers: { "Cache-Control": "no-store, private" } },
      );
    }

    const result = await revokeUserSessionsBatch(
      session,
      parsed.data.mode,
      reqMeta,
      getRouteAuthDeps(),
    );
    const response = NextResponse.json(
      { ok: true, signedOutCurrent: result.signedOutCurrent },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
    if (result.signedOutCurrent) {
      clearAllAuthCookies(response);
    }
    return response;
  } catch (err) {
    return handleAccountRouteError(err, "DELETE /api/app/settings/sessions");
  }
}
