import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { readBoundedJsonBody } from "@/server/auth/helpers";
import { requestPasswordReset } from "@/server/auth/password-reset";
import {
  getRouteAuthDeps,
  getRouteRequestMeta,
  handleAuthRouteError,
  jsonAuthError,
  scheduleOutboxDispatch,
  verifyPreAuthRouteCsrf,
} from "@/server/auth/route-guard";

const forgotSchema = z
  .object({
    email: z.string().email().max(254),
    locale: z.enum(["en", "th"]).default("en"),
    turnstileToken: z.string().max(2048).optional(),
  })
  .strict();

export async function POST(request: NextRequest) {
  try {
    const csrfError = await verifyPreAuthRouteCsrf(request);
    if (csrfError) return csrfError;

    const body = await readBoundedJsonBody(request, forgotSchema);
    if (!body.ok) {
      return NextResponse.json({ ok: false, code: body.code }, { status: body.status });
    }

    const reqMeta = getRouteRequestMeta(request);
    const result = await requestPasswordReset(body.data, reqMeta, getRouteAuthDeps());
    if (!result.ok) {
      return jsonAuthError(result);
    }

    scheduleOutboxDispatch(result.outboxId);
    // Zero Enumeration: NEVER expose resetToken or whether email exists
    return NextResponse.json({ ok: true, code: result.code });
  } catch (err) {
    return handleAuthRouteError(err, "/api/auth/forgot-password");
  }
}
