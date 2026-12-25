import { type NextRequest, NextResponse } from "next/server";
import {
  handleDomainRouteError,
  readBoundedJsonBody,
  SMALL_JSON_BODY_MAX_BYTES,
} from "@/server/domain/authz";
import { transitionFindingStatus } from "@/server/domain/findings";
import { getDomainRouteDeps, requireV1Actor } from "@/server/domain/route-helpers";

export async function POST(request: NextRequest, context: { params: Promise<{ id: string }> }) {
  try {
    const ctx = await requireV1Actor(request, "findings:write");
    const { id } = await context.params;
    const body = await readBoundedJsonBody(request, SMALL_JSON_BODY_MAX_BYTES);
    const finding = await transitionFindingStatus(ctx, id, body, getDomainRouteDeps());
    return NextResponse.json({ ok: true, finding }, { status: 200 });
  } catch (err) {
    return handleDomainRouteError(err, "POST /api/v1/findings/[id]/transition");
  }
}
