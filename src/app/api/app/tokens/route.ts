import { type NextRequest, NextResponse } from "next/server";
import { createApiToken, listApiTokens } from "@/server/domain/api-tokens";
import {
  handleDomainRouteError,
  readBoundedJsonBody,
  SMALL_JSON_BODY_MAX_BYTES,
} from "@/server/domain/authz";
import { getDomainRouteDeps, requireSessionApiActor } from "@/server/domain/route-helpers";

export async function GET(request: NextRequest) {
  try {
    const ctx = await requireSessionApiActor(request);
    const tokens = await listApiTokens(ctx, getDomainRouteDeps());
    return NextResponse.json(
      { ok: true, tokens },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
  } catch (err) {
    return handleDomainRouteError(err, "GET /api/app/tokens");
  }
}

export async function POST(request: NextRequest) {
  try {
    const ctx = await requireSessionApiActor(request, { requireStepUp: true });
    const body = await readBoundedJsonBody(request, SMALL_JSON_BODY_MAX_BYTES);
    const created = await createApiToken(ctx, body, getDomainRouteDeps());
    return NextResponse.json(
      { ok: true, token: created.token, rawToken: created.rawToken },
      { status: 201, headers: { "Cache-Control": "no-store, private" } },
    );
  } catch (err) {
    return handleDomainRouteError(err, "POST /api/app/tokens");
  }
}
