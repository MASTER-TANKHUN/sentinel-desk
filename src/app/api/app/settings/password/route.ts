import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { handleAccountRouteError, requireAccountRouteActor } from "@/server/account/route-helpers";
import { changeUserPassword } from "@/server/account/settings";
import { applySessionCookies } from "@/server/auth/cookies";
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

    const result = await changeUserPassword(session, parsed.data, reqMeta, getRouteAuthDeps());
    if (!result.ok) {
      const errRes = jsonAuthError(result);
      errRes.headers.set("Cache-Control", "no-store, private");
      return errRes;
    }

    scheduleOutboxDispatch(result.alertOutboxId);
    const response = NextResponse.json(
      { ok: true, code: "PASSWORD_CHANGED" },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
    applySessionCookies(response, result.tokens);
    return response;
  } catch (err) {
    return handleAccountRouteError(err, "POST /api/app/settings/password");
  }
}
