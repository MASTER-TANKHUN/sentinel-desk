import { type NextRequest, NextResponse } from "next/server";
import {
  handleDomainRouteError,
  readBoundedJsonBody,
  SMALL_JSON_BODY_MAX_BYTES,
} from "@/server/domain/authz";
import { getRemediation, updateRemediation } from "@/server/domain/remediations";
import { getDomainRouteDeps, requireV1Actor } from "@/server/domain/route-helpers";

export async function GET(request: NextRequest, context: { params: Promise<{ id: string }> }) {
  try {
    const ctx = await requireV1Actor(request, "remediations:read");
    const { id } = await context.params;
    const remediation = await getRemediation(ctx, id, getDomainRouteDeps());
    return NextResponse.json({ ok: true, remediation }, { status: 200 });
  } catch (err) {
    return handleDomainRouteError(err, "GET /api/v1/remediations/[id]");
  }
}

export async function PATCH(request: NextRequest, context: { params: Promise<{ id: string }> }) {
  try {
    const ctx = await requireV1Actor(request, "remediations:write");
    const { id } = await context.params;
    const body = await readBoundedJsonBody(request, SMALL_JSON_BODY_MAX_BYTES);
    const remediation = await updateRemediation(ctx, id, body, getDomainRouteDeps());
    return NextResponse.json({ ok: true, remediation }, { status: 200 });
  } catch (err) {
    return handleDomainRouteError(err, "PATCH /api/v1/remediations/[id]");
  }
}
