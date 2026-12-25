import { type NextRequest, NextResponse } from "next/server";
import { createAsset, listAssets } from "@/server/domain/assets";
import {
  handleDomainRouteError,
  readBoundedJsonBody,
  SMALL_JSON_BODY_MAX_BYTES,
} from "@/server/domain/authz";
import { getDomainRouteDeps, requireV1Actor } from "@/server/domain/route-helpers";

export async function GET(request: NextRequest) {
  try {
    const ctx = await requireV1Actor(request, "assets:read");
    const params = request.nextUrl.searchParams;
    const archived = params.get("archived") === "true";
    const limitParam = params.get("limit");
    const cursor = params.get("cursor") ?? undefined;
    const result = await listAssets(
      ctx,
      {
        archived,
        limit: limitParam ? Number(limitParam) : undefined,
        cursor,
      },
      getDomainRouteDeps(),
    );
    return NextResponse.json({ ok: true, ...result }, { status: 200 });
  } catch (err) {
    return handleDomainRouteError(err, "GET /api/v1/assets");
  }
}

export async function POST(request: NextRequest) {
  try {
    const ctx = await requireV1Actor(request, "assets:write");
    const body = await readBoundedJsonBody(request, SMALL_JSON_BODY_MAX_BYTES);
    const asset = await createAsset(ctx, body, getDomainRouteDeps());
    return NextResponse.json({ ok: true, asset }, { status: 201 });
  } catch (err) {
    return handleDomainRouteError(err, "POST /api/v1/assets");
  }
}
