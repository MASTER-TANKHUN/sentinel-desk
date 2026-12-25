import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { handleAccountRouteError, requireAccountRouteActor } from "@/server/account/route-helpers";
import { deleteOwnAccount } from "@/server/account/settings";
import { clearAllAuthCookies, clearDeviceCookie } from "@/server/auth/cookies";
import { readBoundedJsonBody } from "@/server/auth/helpers";
import { getRouteAuthDeps, scheduleOutboxDispatch } from "@/server/auth/route-guard";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

export async function DELETE(request: NextRequest) {
  try {
    const { session, reqMeta } = await requireAccountRouteActor(request, {
      requireStepUp: true,
      requireJsonContentType: true,
    });
    const parsed = await readBoundedJsonBody(request, z.unknown());
    if (!parsed.ok) {
      return NextResponse.json(
        { ok: false, code: parsed.code },
        { status: parsed.status, headers: { "Cache-Control": "no-store, private" } },
      );
    }

    const result = await deleteOwnAccount(session, parsed.data, reqMeta, getRouteAuthDeps());
    scheduleOutboxDispatch(result.alertOutboxId);
    const response = NextResponse.json(
      { ok: true, code: "ACCOUNT_DELETED" },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
    clearAllAuthCookies(response);
    clearDeviceCookie(response);
    return response;
  } catch (err) {
    return handleAccountRouteError(err, "DELETE /api/app/settings/account");
  }
}
