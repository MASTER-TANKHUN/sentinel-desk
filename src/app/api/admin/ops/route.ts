import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getAdminOpsHealth, triggerAdminSafeOp } from "@/server/admin/console";
import { handleAdminRouteError, requireAdminApiActor } from "@/server/admin/guard";
import { readBoundedJsonBody } from "@/server/auth/helpers";
import { getRouteAuthDeps } from "@/server/auth/route-guard";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

const safeOpSchema = z
  .object({
    op: z.enum(["drain_audit_outbox", "sweep_email_outbox", "create_audit_checkpoint"]),
  })
  .strict();

export async function GET(request: NextRequest) {
  try {
    const { session, reqMeta } = await requireAdminApiActor(request);
    const health = await getAdminOpsHealth(session, reqMeta, getRouteAuthDeps());
    return NextResponse.json(
      { ok: true, health },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
  } catch (err) {
    return handleAdminRouteError(err, "GET /api/admin/ops");
  }
}

export async function POST(request: NextRequest) {
  try {
    const { session, reqMeta } = await requireAdminApiActor(request, {
      requireStepUp: true,
      requireJsonContentType: true,
    });
    const parsed = await readBoundedJsonBody(request, safeOpSchema);
    if (!parsed.ok) {
      return NextResponse.json(
        { ok: false, code: parsed.code },
        { status: parsed.status, headers: { "Cache-Control": "no-store, private" } },
      );
    }

    const result = await triggerAdminSafeOp(session, parsed.data.op, reqMeta, getRouteAuthDeps());
    return NextResponse.json(
      { ok: true, op: result.op, summary: result.summary },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
  } catch (err) {
    return handleAdminRouteError(err, "POST /api/admin/ops");
  }
}
