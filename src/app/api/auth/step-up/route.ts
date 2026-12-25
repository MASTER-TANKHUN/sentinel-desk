import type { AuthenticationResponseJSON } from "@simplewebauthn/server";
import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { handleAccountRouteError, requireAccountRouteActor } from "@/server/account/route-helpers";
import { clearWebAuthnChallengeCookie, getAuthCookieValue } from "@/server/auth/cookies";
import { readBoundedJsonBody } from "@/server/auth/helpers";
import { getRouteAuthDeps, jsonAuthError, scheduleOutboxDispatch } from "@/server/auth/route-guard";
import { verifyStepUpReauth } from "@/server/auth/step-up";

const stepUpBodySchema = z.discriminatedUnion("method", [
  z
    .object({
      method: z.literal("totp"),
      code: z.string().min(6).max(16),
    })
    .strict(),
  z
    .object({
      method: z.literal("passkey"),
      assertionResponse: z.record(z.string(), z.unknown()),
    })
    .strict(),
]);

export async function POST(request: NextRequest) {
  try {
    const { session, reqMeta } = await requireAccountRouteActor(request, {
      requireJsonContentType: true,
    });

    const parsed = await readBoundedJsonBody(request, stepUpBodySchema, 16 * 1024);
    if (!parsed.ok) {
      return NextResponse.json(
        { ok: false, code: parsed.code },
        { status: parsed.status, headers: { "Cache-Control": "no-store, private" } },
      );
    }

    const result =
      parsed.data.method === "totp"
        ? await verifyStepUpReauth(
            { session, method: "totp", code: parsed.data.code },
            reqMeta,
            getRouteAuthDeps(),
          )
        : await verifyStepUpReauth(
            {
              session,
              method: "passkey",
              assertionResponse: parsed.data
                .assertionResponse as unknown as AuthenticationResponseJSON,
              signedChallengeCookie: getAuthCookieValue(request.cookies, "webauthnChallenge"),
            },
            reqMeta,
            getRouteAuthDeps(),
          );

    if (!result.ok) {
      if (result.alertOutboxId) {
        scheduleOutboxDispatch(result.alertOutboxId);
      }
      const errRes = jsonAuthError(result);
      errRes.headers.set("Cache-Control", "no-store, private");
      if (parsed.data.method === "passkey") {
        clearWebAuthnChallengeCookie(errRes);
      }
      return errRes;
    }

    const response = NextResponse.json(
      { ok: true, stepUpAt: result.stepUpAt, method: result.method },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
    if (parsed.data.method === "passkey") {
      clearWebAuthnChallengeCookie(response);
    }
    return response;
  } catch (err) {
    return handleAccountRouteError(err, "POST /api/auth/step-up");
  }
}
