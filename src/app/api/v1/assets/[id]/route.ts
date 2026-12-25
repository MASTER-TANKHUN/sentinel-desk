import { type NextRequest, NextResponse } from "next/server";
import { archiveAsset, getAsset, updateAsset } from "@/server/domain/assets";
import {
  handleDomainRouteError,
  readBoundedJsonBody,
  SMALL_JSON_BODY_MAX_BYTES,
} from "@/server/domain/authz";
import { getDomainRouteDeps, requireV1Actor } from "@/server/domain/route-helpers";

export async function GET(request: NextRequest, context: { params: Promise<{ id: string }> }) {
  try {
    const ctx = await requireV1Actor(request, "assets:read");
    const { id } = await context.params;
    const asset = await getAsset(ctx, id, getDomainRouteDeps());
    return NextResponse.json({ ok: true, asset }, { status: 200 });
  } catch (err) {
    return handleDomainRouteError(err, "GET /api/v1/assets/[id]");
  }
}

export async function PATCH(request: NextRequest, context: { params: Promise<{ id: string }> }) {
  try {
    const ctx = await requireV1Actor(request, "assets:write");
    const { id } = await context.params;
    const body = await readBoundedJsonBody(request, SMALL_JSON_BODY_MAX_BYTES);
    const asset = await updateAsset(ctx, id, body, getDomainRouteDeps());
    return NextResponse.json({ ok: true, asset }, { status: 200 });
  } catch (err) {
    return handleDomainRouteError(err, "PATCH /api/v1/assets/[id]");
  }
}

export async function DELETE(request: NextRequest, context: { params: Promise<{ id: string }> }) {
  try {
    const ctx = await requireV1Actor(request, "assets:write", { requireJsonContentType: false });
    const { id } = await context.params;
    const asset = await archiveAsset(ctx, id, getDomainRouteDeps());
    return NextResponse.json({ ok: true, asset }, { status: 200 });
  } catch (err) {
    return handleDomainRouteError(err, "DELETE /api/v1/assets/[id]");
  }
}
