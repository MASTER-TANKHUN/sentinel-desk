import { type NextRequest, NextResponse } from "next/server";
import {
  handleDomainRouteError,
  readBoundedJsonBody,
  SMALL_JSON_BODY_MAX_BYTES,
} from "@/server/domain/authz";
import { createRemediation, listRemediations } from "@/server/domain/remediations";
import { getDomainRouteDeps, requireV1Actor } from "@/server/domain/route-helpers";
import type { RemediationStatus } from "@/server/domain/types";

export async function GET(request: NextRequest) {
  try {
    const ctx = await requireV1Actor(request, "remediations:read");
    const params = request.nextUrl.searchParams;
    const limitParam = params.get("limit");
    const result = await listRemediations(
      ctx,
      {
        findingId: params.get("findingId") ?? undefined,
        status: (params.get("status") ?? undefined) as RemediationStatus | undefined,
        limit: limitParam ? Number(limitParam) : undefined,
        cursor: params.get("cursor") ?? undefined,
      },
      getDomainRouteDeps(),
    );
    return NextResponse.json({ ok: true, ...result }, { status: 200 });
  } catch (err) {
    return handleDomainRouteError(err, "GET /api/v1/remediations");
  }
}

export async function POST(request: NextRequest) {
  try {
    const ctx = await requireV1Actor(request, "remediations:write");
    const body = await readBoundedJsonBody(request, SMALL_JSON_BODY_MAX_BYTES);
    const remediation = await createRemediation(ctx, body, getDomainRouteDeps());
    return NextResponse.json({ ok: true, remediation }, { status: 201 });
  } catch (err) {
    return handleDomainRouteError(err, "POST /api/v1/remediations");
  }
}
