import { type NextRequest, NextResponse } from "next/server";
import {
  handleDomainRouteError,
  LARGE_JSON_BODY_MAX_BYTES,
  readBoundedJsonBody,
} from "@/server/domain/authz";
import { createFinding, listFindings } from "@/server/domain/findings";
import { getDomainRouteDeps, requireV1Actor } from "@/server/domain/route-helpers";
import type { FindingSeverity, FindingStatus } from "@/server/domain/types";

export async function GET(request: NextRequest) {
  try {
    const ctx = await requireV1Actor(request, "findings:read");
    const params = request.nextUrl.searchParams;
    const limitParam = params.get("limit");
    const result = await listFindings(
      ctx,
      {
        status: (params.get("status") ?? undefined) as FindingStatus | undefined,
        severity: (params.get("severity") ?? undefined) as FindingSeverity | undefined,
        assetId: params.get("assetId") ?? undefined,
        limit: limitParam ? Number(limitParam) : undefined,
        cursor: params.get("cursor") ?? undefined,
      },
      getDomainRouteDeps(),
    );
    return NextResponse.json({ ok: true, ...result }, { status: 200 });
  } catch (err) {
    return handleDomainRouteError(err, "GET /api/v1/findings");
  }
}

export async function POST(request: NextRequest) {
  try {
    const ctx = await requireV1Actor(request, "findings:write");
    const body = await readBoundedJsonBody(request, LARGE_JSON_BODY_MAX_BYTES);
    const finding = await createFinding(ctx, body, getDomainRouteDeps());
    return NextResponse.json({ ok: true, finding }, { status: 201 });
  } catch (err) {
    return handleDomainRouteError(err, "POST /api/v1/findings");
  }
}
