import { type NextRequest, NextResponse } from "next/server";
import { revokeApiToken } from "@/server/domain/api-tokens";
import { handleDomainRouteError } from "@/server/domain/authz";
import { getDomainRouteDeps, requireSessionApiActor } from "@/server/domain/route-helpers";

export async function DELETE(request: NextRequest, context: { params: Promise<{ id: string }> }) {
  try {
    const ctx = await requireSessionApiActor(request, { requireJsonContentType: false });
    const { id } = await context.params;
    const token = await revokeApiToken(ctx, id, getDomainRouteDeps());
    return NextResponse.json(
      { ok: true, token },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
  } catch (err) {
    return handleDomainRouteError(err, "DELETE /api/app/tokens/[id]");
  }
}
