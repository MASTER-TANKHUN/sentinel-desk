import { type NextRequest, NextResponse } from "next/server";
import { applyWebAuthnChallengeCookie } from "@/server/auth/cookies";
import { startPasskeyRegistration } from "@/server/auth/passkeys";
import {
  getRouteRequestMeta,
  handleAuthRouteError,
  jsonAuthError,
  resolveEnrollmentActor,
  verifyRouteCsrf,
} from "@/server/auth/route-guard";

export async function POST(request: NextRequest) {
  try {
    const reqMeta = getRouteRequestMeta(request);
    const actor = await resolveEnrollmentActor(request, reqMeta.uaHash);

    const csrfError = verifyRouteCsrf(request, actor.sid, false);
    if (csrfError) return csrfError;

    const started = await startPasskeyRegistration(
      { uid: actor.uid, email: actor.email, displayName: actor.displayName },
      reqMeta,
    );
    if (!started.ok) {
      return jsonAuthError(started);
    }

    const response = NextResponse.json({ ok: true, options: started.options });
    applyWebAuthnChallengeCookie(response, started.signedChallengeCookie);
    return response;
  } catch (err) {
    return handleAuthRouteError(err, "/api/auth/passkeys/register/options");
  }
}
