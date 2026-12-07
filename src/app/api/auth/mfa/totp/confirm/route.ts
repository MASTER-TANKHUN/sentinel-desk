import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { applySessionCookies } from "@/server/auth/cookies";
import { readBoundedJsonBody } from "@/server/auth/helpers";
import { confirmTotpSetup } from "@/server/auth/mfa";
import {
  getRouteRequestMeta,
  handleAuthRouteError,
  resolveEnrollmentActor,
  scheduleOutboxDispatch,
  verifyRouteCsrf,
} from "@/server/auth/route-guard";

const confirmTotpSchema = z
  .object({
    setupToken: z.string().min(16).max(256),
    code: z
      .string()
      .trim()
      .regex(/^\d{6}$/),
  })
  .strict();

export async function POST(request: NextRequest) {
  try {
    const reqMeta = getRouteRequestMeta(request);
    const actor = await resolveEnrollmentActor(request, reqMeta.uaHash);

    const csrfError = verifyRouteCsrf(request, actor.sid);
    if (csrfError) return csrfError;

    const body = await readBoundedJsonBody(request, confirmTotpSchema);
    if (!body.ok) {
      return NextResponse.json({ ok: false, code: body.code }, { status: body.status });
    }

    const result = await confirmTotpSetup(
      {
        uid: actor.uid,
        setupToken: body.data.setupToken,
        code: body.data.code,
        issueSession: actor.isMfaSetupFlow,
      },
      reqMeta,
    );

    if (!result.ok) {
      const headers: HeadersInit = result.retryAfterSeconds
        ? { "Retry-After": String(result.retryAfterSeconds) }
        : {};
      return NextResponse.json(
        { ok: false, code: result.code },
        { status: result.status, headers },
      );
    }

    scheduleOutboxDispatch(result.alertOutboxId);

    const response = NextResponse.json({
      ok: true,
      backupCodes: result.backupCodes,
      csrfToken: result.tokens?.csrfToken,
    });
    if (result.tokens) {
      applySessionCookies(response, result.tokens);
    }
    return response;
  } catch (err) {
    return handleAuthRouteError(err, "/api/auth/mfa/totp/confirm");
  }
}
