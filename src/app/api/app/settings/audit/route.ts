import { type NextRequest, NextResponse } from "next/server";
import { handleAccountRouteError, requireAccountRouteActor } from "@/server/account/route-helpers";
import { listPersonalAuditEvents } from "@/server/account/settings";
import { getRouteAuthDeps } from "@/server/auth/route-guard";

export async function GET(request: NextRequest) {
  try {
    const { session } = await requireAccountRouteActor(request);
    const sp = request.nextUrl.searchParams;
    const rawLimit = sp.get("limit");
    let limit = 25;
    if (rawLimit !== null) {
      if (!/^\d+$/.test(rawLimit)) {
        return NextResponse.json(
          { ok: false, code: "VALIDATION_ERROR" },
          { status: 400, headers: { "Cache-Control": "no-store, private" } },
        );
      }
      limit = Number.parseInt(rawLimit, 10);
    }
    const cursorId = sp.get("cursor") ?? undefined;
    const page = await listPersonalAuditEvents(session, { limit, cursorId }, getRouteAuthDeps());
    return NextResponse.json(
      { ok: true, items: page.items, nextCursor: page.nextCursor },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
  } catch (err) {
    return handleAccountRouteError(err, "GET /api/app/settings/audit");
  }
}
