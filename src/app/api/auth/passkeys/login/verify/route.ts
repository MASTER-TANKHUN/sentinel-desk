import type { AuthenticationResponseJSON } from "@simplewebauthn/server";
import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  applySessionCookies,
  COOKIE_NAMES,
  clearWebAuthnChallengeCookie,
} from "@/server/auth/cookies";
import { readBoundedJsonBody } from "@/server/auth/helpers";
import { finishPasskeyAuthentication } from "@/server/auth/passkeys";
import {
  getRouteRequestMeta,
  handleAuthRouteError,
  verifyPreAuthRouteCsrf,
} from "@/server/auth/route-guard";

const loginVerifySchema = z
  .object({
    response: z
      .object({
        id: z.string().min(1).max(512),
        rawId: z.string().min(1).max(512),
        type: z.literal("public-key"),
        response: z
          .object({
            clientDataJSON: z.string().min(1).max(4096),
            authenticatorData: z.string().min(1).max(4096),
            signature: z.string().min(1).max(4096),
            userHandle: z.string().max(512).nullable().optional(),
          })
          .strict(),
        clientExtensionResults: z.record(z.string(), z.unknown()).optional(),
        authenticatorAttachment: z.string().max(32).optional(),
      })
      .strict(),
  })
  .strict();

export async function POST(request: NextRequest) {
  try {
    const csrfError = await verifyPreAuthRouteCsrf(request);
    if (csrfError) return csrfError;

    const body = await readBoundedJsonBody(request, loginVerifySchema, 32_768);
    if (!body.ok) {
      return NextResponse.json({ ok: false, code: body.code }, { status: body.status });
    }

    const reqMeta = getRouteRequestMeta(request);
    const result = await finishPasskeyAuthentication(
      {
        signedChallengeCookie: request.cookies.get(COOKIE_NAMES.webauthnChallenge)?.value,
        response: body.data.response as unknown as AuthenticationResponseJSON,
      },
      reqMeta,
    );

    if (!result.ok) {
      const headers: HeadersInit = result.retryAfterSeconds
        ? { "Retry-After": String(result.retryAfterSeconds) }
        : {};
      const errRes = NextResponse.json(
        { ok: false, code: result.code },
        { status: result.status, headers },
      );
      clearWebAuthnChallengeCookie(errRes);
      return errRes;
    }

    const response = NextResponse.json({
      ok: true,
      csrfToken: result.tokens.csrfToken,
    });
    clearWebAuthnChallengeCookie(response);
    applySessionCookies(response, result.tokens);
    return response;
  } catch (err) {
    return handleAuthRouteError(err, "/api/auth/passkeys/login/verify");
  }
}
