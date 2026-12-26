import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { runAdminAuditVerification } from "@/server/admin/console";
import { handleAdminRouteError, requireAdminApiActor } from "@/server/admin/guard";
import { readBoundedJsonBody } from "@/server/auth/helpers";
import { getRouteAuthDeps } from "@/server/auth/route-guard";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

const MAX_RESUME_BODY_BYTES = 32 * 1024;
const verifyBodySchema = z.object({ resumeToken: z.string().min(1).optional() }).strict();

export async function POST(request: NextRequest) {
  try {
    const { session, reqMeta } = await requireAdminApiActor(request, {
      requireStepUp: true,
      requireJsonContentType: false,
    });
    // No body starts a new pass; a token continues one that was too large for a single request
    let resumeToken: string | undefined;
    if (request.headers.has("content-type")) {
      const parsed = await readBoundedJsonBody(request, verifyBodySchema, MAX_RESUME_BODY_BYTES);
      if (!parsed.ok) {
        return NextResponse.json(
          { ok: false, code: parsed.code },
          { status: parsed.status, headers: { "Cache-Control": "no-store, private" } },
        );
      }
      resumeToken = parsed.data.resumeToken;
    }
    const verification = await runAdminAuditVerification(
      session,
      reqMeta,
      getRouteAuthDeps(),
      resumeToken,
    );
    return NextResponse.json(
      { ok: true, verification },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
  } catch (err) {
    return handleAdminRouteError(err, "POST /api/admin/audit/verify");
  }
}
