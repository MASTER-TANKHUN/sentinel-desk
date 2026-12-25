import { type NextRequest, NextResponse } from "next/server";
import { handleAccountRouteError, requireAccountRouteActor } from "@/server/account/route-helpers";
import { listUserPasskeys } from "@/server/account/settings";
import { getRouteAuthDeps } from "@/server/auth/route-guard";

export async function GET(request: NextRequest) {
  try {
    const { session } = await requireAccountRouteActor(request);
    const passkeys = await listUserPasskeys(session.uid, getRouteAuthDeps());
    return NextResponse.json(
      { ok: true, passkeys },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
  } catch (err) {
    return handleAccountRouteError(err, "GET /api/app/settings/passkeys");
  }
}
