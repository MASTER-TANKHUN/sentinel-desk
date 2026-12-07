import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { clearAllAuthCookies } from "@/server/auth/cookies";
import { readBoundedJsonBody } from "@/server/auth/helpers";
import { confirmPasswordReset } from "@/server/auth/password-reset";
import {
  getRouteRequestMeta,
  handleAuthRouteError,
  scheduleOutboxDispatch,
  verifyPreAuthRouteCsrf,
} from "@/server/auth/route-guard";

const resetSchema = z
  .object({
    token: z.string().min(16).max(256),
    newPassword: z.string().min(1).max(128),
  })
  .strict();

export async function POST(request: NextRequest) {
  try {
    const csrfError = await verifyPreAuthRouteCsrf(request);
    if (csrfError) return csrfError;

    const body = await readBoundedJsonBody(request, resetSchema);
    if (!body.ok) {
      return NextResponse.json({ ok: false, code: body.code }, { status: body.status });
    }

    const reqMeta = getRouteRequestMeta(request);
    const result = await confirmPasswordReset(body.data, reqMeta);
    if (!result.ok) {
      const headers: HeadersInit = result.retryAfterSeconds
        ? { "Retry-After": String(result.retryAfterSeconds) }
        : {};
      return NextResponse.json(
        { ok: false, code: result.code, reasons: result.reasons },
        { status: result.status, headers },
      );
    }

    scheduleOutboxDispatch(result.alertOutboxId);
    const response = NextResponse.json({ ok: true, code: "PASSWORD_RESET" });
    clearAllAuthCookies(response);
    return response;
  } catch (err) {
    return handleAuthRouteError(err, "/api/auth/reset-password");
  }
}
