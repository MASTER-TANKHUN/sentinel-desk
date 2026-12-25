import { type NextRequest, NextResponse } from "next/server";
import { runAdminAuditVerification } from "@/server/admin/console";
import { handleAdminRouteError, requireAdminApiActor } from "@/server/admin/guard";
import { getRouteAuthDeps } from "@/server/auth/route-guard";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

export async function POST(request: NextRequest) {
  try {
    const { session, reqMeta } = await requireAdminApiActor(request, {
      requireStepUp: true,
      requireJsonContentType: false,
    });
    const verification = await runAdminAuditVerification(session, reqMeta, getRouteAuthDeps());
    return NextResponse.json(
      { ok: true, verification },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
  } catch (err) {
    return handleAdminRouteError(err, "POST /api/admin/audit/verify");
  }
}
