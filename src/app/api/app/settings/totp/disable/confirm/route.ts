import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { handleAccountRouteError, requireAccountRouteActor } from "@/server/account/route-helpers";
import { confirmTotpDisable } from "@/server/account/settings";
import { readBoundedJsonBody } from "@/server/auth/helpers";
import { getRouteAuthDeps, scheduleOutboxDispatch } from "@/server/auth/route-guard";

const confirmSchema = z.object({ token: z.string().min(16).max(256) }).strict();

export async function POST(request: NextRequest) {
  try {
    const { session, reqMeta } = await requireAccountRouteActor(request, {
      requireStepUp: true,
      requireJsonContentType: true,
    });
    const parsed = await readBoundedJsonBody(request, confirmSchema);
    if (!parsed.ok) {
      return NextResponse.json(
        { ok: false, code: parsed.code },
        { status: parsed.status, headers: { "Cache-Control": "no-store, private" } },
      );
    }

    const result = await confirmTotpDisable(
      session,
      parsed.data.token,
      reqMeta,
      getRouteAuthDeps(),
    );
    scheduleOutboxDispatch(result.alertOutboxId);
    return NextResponse.json(
      { ok: true, code: "TOTP_DISABLED" },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
  } catch (err) {
    return handleAccountRouteError(err, "POST /api/app/settings/totp/disable/confirm");
  }
}
