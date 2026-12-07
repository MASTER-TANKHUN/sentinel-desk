import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { readBoundedJsonBody } from "@/server/auth/helpers";
import {
  getRouteRequestMeta,
  handleAuthRouteError,
  verifyPreAuthRouteCsrf,
} from "@/server/auth/route-guard";
import { verifyEmailToken } from "@/server/auth/signup";

const verifyEmailSchema = z
  .object({
    token: z.string().min(16).max(256),
  })
  .strict();

export async function POST(request: NextRequest) {
  try {
    const csrfError = await verifyPreAuthRouteCsrf(request);
    if (csrfError) return csrfError;

    const body = await readBoundedJsonBody(request, verifyEmailSchema);
    if (!body.ok) {
      return NextResponse.json({ ok: false, code: body.code }, { status: body.status });
    }

    const reqMeta = getRouteRequestMeta(request);
    const result = await verifyEmailToken(body.data.token, reqMeta);
    if (!result.ok) {
      const headers: HeadersInit = result.retryAfterSeconds
        ? { "Retry-After": String(result.retryAfterSeconds) }
        : {};
      return NextResponse.json(
        { ok: false, code: result.code },
        { status: result.status, headers },
      );
    }

    return NextResponse.json({ ok: true, code: "EMAIL_VERIFIED" });
  } catch (err) {
    return handleAuthRouteError(err, "/api/auth/verify-email");
  }
}
