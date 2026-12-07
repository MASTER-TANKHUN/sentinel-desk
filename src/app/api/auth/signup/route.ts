import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { readBoundedJsonBody } from "@/server/auth/helpers";
import {
  getRouteRequestMeta,
  handleAuthRouteError,
  scheduleOutboxDispatch,
  verifyPreAuthRouteCsrf,
} from "@/server/auth/route-guard";
import { signupUser } from "@/server/auth/signup";

const signupSchema = z
  .object({
    email: z.string().email().max(254),
    password: z.string().min(1).max(128),
    displayName: z.string().trim().min(1).max(80),
    locale: z.enum(["en", "th"]).default("en"),
    turnstileToken: z.string().max(2048).optional(),
  })
  .strict();

export async function POST(request: NextRequest) {
  try {
    const csrfError = await verifyPreAuthRouteCsrf(request);
    if (csrfError) return csrfError;

    const body = await readBoundedJsonBody(request, signupSchema);
    if (!body.ok) {
      return NextResponse.json({ ok: false, code: body.code }, { status: body.status });
    }

    const reqMeta = getRouteRequestMeta(request);
    const result = await signupUser(body.data, reqMeta);

    if (!result.ok) {
      const headers: HeadersInit = result.retryAfterSeconds
        ? { "Retry-After": String(result.retryAfterSeconds) }
        : {};
      return NextResponse.json(
        { ok: false, code: result.code, reasons: result.reasons },
        { status: result.status, headers },
      );
    }

    scheduleOutboxDispatch(result.outboxId);
    // Zero Enumeration: NEVER return verificationToken or account-existence metadata
    return NextResponse.json({ ok: true, code: result.code }, { status: 200 });
  } catch (err) {
    return handleAuthRouteError(err, "/api/auth/signup");
  }
}
