import { type NextRequest, NextResponse } from "next/server";
import {
  handleDomainRouteError,
  LARGE_JSON_BODY_MAX_BYTES,
  readBoundedJsonBody,
} from "@/server/domain/authz";
import { createChecklist, listChecklists } from "@/server/domain/checklists";
import { getDomainRouteDeps, requireV1Actor } from "@/server/domain/route-helpers";

export async function GET(request: NextRequest) {
  try {
    const ctx = await requireV1Actor(request, "checklists:read");
    const params = request.nextUrl.searchParams;
    const limitParam = params.get("limit");
    const result = await listChecklists(
      ctx,
      {
        limit: limitParam ? Number(limitParam) : undefined,
        cursor: params.get("cursor") ?? undefined,
      },
      getDomainRouteDeps(),
    );
    return NextResponse.json({ ok: true, ...result }, { status: 200 });
  } catch (err) {
    return handleDomainRouteError(err, "GET /api/v1/checklists");
  }
}

export async function POST(request: NextRequest) {
  try {
    const ctx = await requireV1Actor(request, "checklists:write");
    const body = await readBoundedJsonBody(request, LARGE_JSON_BODY_MAX_BYTES);
    const checklist = await createChecklist(ctx, body, getDomainRouteDeps());
    return NextResponse.json({ ok: true, checklist }, { status: 201 });
  } catch (err) {
    return handleDomainRouteError(err, "POST /api/v1/checklists");
  }
}
