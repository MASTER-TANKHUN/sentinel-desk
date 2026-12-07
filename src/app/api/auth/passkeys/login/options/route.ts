import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { applyWebAuthnChallengeCookie } from "@/server/auth/cookies";
import { readBoundedJsonBody } from "@/server/auth/helpers";
import { startPasskeyAuthentication } from "@/server/auth/passkeys";
import {
  getRouteRequestMeta,
  handleAuthRouteError,
  verifyPreAuthRouteCsrf,
} from "@/server/auth/route-guard";

const loginOptionsSchema = z
  .object({
    mfaChallengeToken: z.string().min(16).max(256).optional(),
  })
  .strict();

export async function POST(request: NextRequest) {
  try {
    const csrfError = await verifyPreAuthRouteCsrf(request);
    if (csrfError) return csrfError;

    const body = await readBoundedJsonBody(request, loginOptionsSchema);
    if (!body.ok) {
      return NextResponse.json({ ok: false, code: body.code }, { status: body.status });
    }

    const reqMeta = getRouteRequestMeta(request);
    const started = await startPasskeyAuthentication(
      { mfaChallengeToken: body.data.mfaChallengeToken },
      reqMeta,
    );
    if (!started.ok) {
      const headers: HeadersInit = started.retryAfterSeconds
        ? { "Retry-After": String(started.retryAfterSeconds) }
        : {};
      return NextResponse.json(
        { ok: false, code: started.code },
        { status: started.status, headers },
      );
    }

    const response = NextResponse.json({ ok: true, options: started.options });
    applyWebAuthnChallengeCookie(response, started.signedChallengeCookie);
    return response;
  } catch (err) {
    return handleAuthRouteError(err, "/api/auth/passkeys/login/options");
  }
}
