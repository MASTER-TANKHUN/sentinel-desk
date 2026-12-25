import { type NextRequest, NextResponse } from "next/server";
import {
  handleDomainRouteError,
  LARGE_JSON_BODY_MAX_BYTES,
  readBoundedJsonBody,
} from "@/server/domain/authz";
import { getFinding, updateFinding } from "@/server/domain/findings";
import { getDomainRouteDeps, requireV1Actor } from "@/server/domain/route-helpers";

export async function GET(request: NextRequest, context: { params: Promise<{ id: string }> }) {
  try {
    const ctx = await requireV1Actor(request, "findings:read");
    const { id } = await context.params;
    const finding = await getFinding(ctx, id, getDomainRouteDeps());
    return NextResponse.json({ ok: true, finding }, { status: 200 });
  } catch (err) {
    return handleDomainRouteError(err, "GET /api/v1/findings/[id]");
  }
}

export async function PATCH(request: NextRequest, context: { params: Promise<{ id: string }> }) {
  try {
    const ctx = await requireV1Actor(request, "findings:write");
    const { id } = await context.params;
    const body = await readBoundedJsonBody(request, LARGE_JSON_BODY_MAX_BYTES);
    const finding = await updateFinding(ctx, id, body, getDomainRouteDeps());
    return NextResponse.json({ ok: true, finding }, { status: 200 });
  } catch (err) {
    return handleDomainRouteError(err, "PATCH /api/v1/findings/[id]");
  }
}
