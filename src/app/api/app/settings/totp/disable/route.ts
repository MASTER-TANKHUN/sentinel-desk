import { type NextRequest, NextResponse } from "next/server";
import { handleAccountRouteError, requireAccountRouteActor } from "@/server/account/route-helpers";
import { requestTotpDisable } from "@/server/account/settings";
import { getRouteAuthDeps, scheduleOutboxDispatch } from "@/server/auth/route-guard";

export async function POST(request: NextRequest) {
  try {
    const { session, reqMeta } = await requireAccountRouteActor(request, {
      requireStepUp: true,
      requireJsonContentType: false,
    });
    const result = await requestTotpDisable(session, reqMeta, getRouteAuthDeps());
    scheduleOutboxDispatch(result.outboxId);
    return NextResponse.json(
      { ok: true, code: "CHECK_YOUR_EMAIL" },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
  } catch (err) {
    return handleAccountRouteError(err, "POST /api/app/settings/totp/disable");
  }
}
