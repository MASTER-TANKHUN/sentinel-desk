import { type NextRequest, NextResponse } from "next/server";
import {
  handleDomainRouteError,
  readBoundedJsonBody,
  SMALL_JSON_BODY_MAX_BYTES,
} from "@/server/domain/authz";
import { getChecklist, updateChecklistItem } from "@/server/domain/checklists";
import { getDomainRouteDeps, requireV1Actor } from "@/server/domain/route-helpers";

export async function GET(request: NextRequest, context: { params: Promise<{ id: string }> }) {
  try {
    const ctx = await requireV1Actor(request, "checklists:read");
    const { id } = await context.params;
    const checklist = await getChecklist(ctx, id, getDomainRouteDeps());
    return NextResponse.json({ ok: true, checklist }, { status: 200 });
  } catch (err) {
    return handleDomainRouteError(err, "GET /api/v1/checklists/[id]");
  }
}

export async function PATCH(request: NextRequest, context: { params: Promise<{ id: string }> }) {
  try {
    const ctx = await requireV1Actor(request, "checklists:write");
    const { id } = await context.params;
    const body = await readBoundedJsonBody(request, SMALL_JSON_BODY_MAX_BYTES);
    const checklist = await updateChecklistItem(ctx, id, body, getDomainRouteDeps());
    return NextResponse.json({ ok: true, checklist }, { status: 200 });
  } catch (err) {
    return handleDomainRouteError(err, "PATCH /api/v1/checklists/[id]");
  }
}
