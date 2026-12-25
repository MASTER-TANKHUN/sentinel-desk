import { type NextRequest, NextResponse } from "next/server";
import { handleAccountRouteError, requireAccountRouteActor } from "@/server/account/route-helpers";
import { regenerateUserBackupCodes } from "@/server/account/settings";
import { getRouteAuthDeps, scheduleOutboxDispatch } from "@/server/auth/route-guard";

export async function POST(request: NextRequest) {
  try {
    const { session, reqMeta } = await requireAccountRouteActor(request, {
      requireStepUp: true,
      requireJsonContentType: false,
    });
    const result = await regenerateUserBackupCodes(session, reqMeta, getRouteAuthDeps());
    scheduleOutboxDispatch(result.alertOutboxId);
    return NextResponse.json(
      { ok: true, backupCodes: result.backupCodes },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
  } catch (err) {
    return handleAccountRouteError(err, "POST /api/app/settings/backup-codes");
  }
}
