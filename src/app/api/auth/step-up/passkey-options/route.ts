import { type NextRequest, NextResponse } from "next/server";
import { handleAccountRouteError, requireAccountRouteActor } from "@/server/account/route-helpers";
import { applyWebAuthnChallengeCookie } from "@/server/auth/cookies";
import { getRouteAuthDeps, jsonAuthError } from "@/server/auth/route-guard";
import { startPasskeyStepUp } from "@/server/auth/step-up";

export async function POST(request: NextRequest) {
  try {
    const { session, reqMeta } = await requireAccountRouteActor(request, {
      requireJsonContentType: false,
    });
    const started = await startPasskeyStepUp(session, reqMeta, getRouteAuthDeps());
    if (!started.ok) {
      const errRes = jsonAuthError(started);
      errRes.headers.set("Cache-Control", "no-store, private");
      return errRes;
    }

    const response = NextResponse.json(
      { ok: true, options: started.options },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
    applyWebAuthnChallengeCookie(response, started.signedChallengeCookie);
    return response;
  } catch (err) {
    return handleAccountRouteError(err, "POST /api/auth/step-up/passkey-options");
  }
}
