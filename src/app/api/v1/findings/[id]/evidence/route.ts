import { type NextRequest, NextResponse } from "next/server";
import { handleDomainRouteError } from "@/server/domain/authz";
import { revealFindingEvidence } from "@/server/domain/findings";
import { getDomainRouteDeps, requireSessionApiActor } from "@/server/domain/route-helpers";

// Session-only POST endpoint: PATs are forbidden and GET is never exposed so prefetch/history cannot trigger reveal
export async function POST(request: NextRequest, context: { params: Promise<{ id: string }> }) {
  try {
    const ctx = await requireSessionApiActor(request, {
      requireJsonContentType: false,
      requireStepUp: true,
    });
    const { id } = await context.params;
    const revealed = await revealFindingEvidence(ctx, id, getDomainRouteDeps());
    return NextResponse.json(
      { ok: true, ...revealed },
      {
        status: 200,
        headers: { "Cache-Control": "no-store, private" },
      },
    );
  } catch (err) {
    return handleDomainRouteError(err, "POST /api/v1/findings/[id]/evidence");
  }
}
