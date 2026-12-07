import { type NextRequest, NextResponse } from "next/server";
import { startTotpSetup } from "@/server/auth/mfa";
import {
  getRouteRequestMeta,
  handleAuthRouteError,
  resolveEnrollmentActor,
  verifyRouteCsrf,
} from "@/server/auth/route-guard";

export async function POST(request: NextRequest) {
  try {
    const reqMeta = getRouteRequestMeta(request);
    const actor = await resolveEnrollmentActor(request, reqMeta.uaHash);

    const csrfError = verifyRouteCsrf(request, actor.sid, false);
    if (csrfError) return csrfError;

    const enrollment = await startTotpSetup({ uid: actor.uid, email: actor.email });
    if (!enrollment.ok) {
      const headers: HeadersInit = enrollment.retryAfterSeconds
        ? { "Retry-After": String(enrollment.retryAfterSeconds) }
        : {};
      return NextResponse.json(
        { ok: false, code: enrollment.code },
        { status: enrollment.status, headers },
      );
    }

    return NextResponse.json({
      ok: true,
      setupToken: enrollment.setupToken,
      qrSvg: enrollment.qrSvg,
      secretBase32: enrollment.secretBase32,
    });
  } catch (err) {
    return handleAuthRouteError(err, "/api/auth/mfa/totp/setup");
  }
}
