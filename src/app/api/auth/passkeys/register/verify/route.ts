import type { RegistrationResponseJSON } from "@simplewebauthn/server";
import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  applySessionCookies,
  COOKIE_NAMES,
  clearWebAuthnChallengeCookie,
} from "@/server/auth/cookies";
import { readBoundedJsonBody } from "@/server/auth/helpers";
import { finishPasskeyRegistration } from "@/server/auth/passkeys";
import {
  getRouteRequestMeta,
  handleAuthRouteError,
  resolveEnrollmentActor,
  scheduleOutboxDispatch,
  verifyRouteCsrf,
} from "@/server/auth/route-guard";

const webauthnTransportSchema = z.enum([
  "ble",
  "cable",
  "hybrid",
  "internal",
  "nfc",
  "smart-card",
  "usb",
]);

const registerVerifySchema = z
  .object({
    name: z.string().trim().min(1).max(64).default("Security Passkey"),
    response: z
      .object({
        id: z.string().min(1).max(512),
        rawId: z.string().min(1).max(512),
        type: z.literal("public-key"),
        response: z
          .object({
            clientDataJSON: z.string().min(1).max(4096),
            attestationObject: z.string().min(1).max(16384),
            authenticatorData: z.string().max(4096).optional(),
            transports: z.array(webauthnTransportSchema).max(10).optional(),
            publicKeyAlgorithm: z.number().int().optional(),
            publicKey: z.string().max(4096).optional(),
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
    const reqMeta = getRouteRequestMeta(request);
    const actor = await resolveEnrollmentActor(request, reqMeta.uaHash);

    const csrfError = verifyRouteCsrf(request, actor.sid);
    if (csrfError) return csrfError;

    const body = await readBoundedJsonBody(request, registerVerifySchema, 32_768);
    if (!body.ok) {
      return NextResponse.json({ ok: false, code: body.code }, { status: body.status });
    }

    const result = await finishPasskeyRegistration(
      {
        uid: actor.uid,
        signedChallengeCookie: request.cookies.get(COOKIE_NAMES.webauthnChallenge)?.value,
        response: body.data.response as unknown as RegistrationResponseJSON,
        name: body.data.name,
        issueSession: actor.isMfaSetupFlow,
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

    scheduleOutboxDispatch(result.alertOutboxId);
    const response = NextResponse.json({
      ok: true,
      credentialIdHash: result.credentialIdHash,
      backupCodes: result.backupCodes,
      csrfToken: result.tokens?.csrfToken,
    });
    clearWebAuthnChallengeCookie(response);
    if (result.tokens) {
      applySessionCookies(response, result.tokens);
    }
    return response;
  } catch (err) {
    return handleAuthRouteError(err, "/api/auth/passkeys/register/verify");
  }
}
