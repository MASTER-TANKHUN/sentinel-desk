import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { requestEmailChange } from "@/server/account/profile";
import { handleAccountRouteError, requireAccountRouteActor } from "@/server/account/route-helpers";
import { readBoundedJsonBody } from "@/server/auth/helpers";
import { getRouteAuthDeps, jsonAuthError, scheduleOutboxDispatch } from "@/server/auth/route-guard";

export async function POST(request: NextRequest) {
  try {
    const { session, reqMeta } = await requireAccountRouteActor(request, {
      requireStepUp: true,
      requireJsonContentType: true,
    });
    const parsed = await readBoundedJsonBody(request, z.unknown());
    if (!parsed.ok) {
      return NextResponse.json(
        { ok: false, code: parsed.code },
        { status: parsed.status, headers: { "Cache-Control": "no-store, private" } },
      );
    }

    const result = await requestEmailChange(session, parsed.data, reqMeta, getRouteAuthDeps());
    if (!result.ok) {
      const errRes = jsonAuthError(result);
      errRes.headers.set("Cache-Control", "no-store, private");
      return errRes;
    }

    scheduleOutboxDispatch(result.outboxId);
    return NextResponse.json(
      { ok: true, code: result.code },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
  } catch (err) {
    return handleAccountRouteError(err, "POST /api/app/change-email");
  }
}
