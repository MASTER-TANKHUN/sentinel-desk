import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { applySessionCookies } from "@/server/auth/cookies";
import { readBoundedJsonBody } from "@/server/auth/helpers";
import { verifyMfaChallenge } from "@/server/auth/mfa";
import {
  getRouteRequestMeta,
  handleAuthRouteError,
  verifyPreAuthRouteCsrf,
} from "@/server/auth/route-guard";

const mfaVerifySchema = z
  .object({
    challengeToken: z.string().min(16).max(256),
    method: z.enum(["totp", "backup"]),
    code: z.string().trim().min(4).max(32),
  })
  .strict();

export async function POST(request: NextRequest) {
  try {
    const csrfError = await verifyPreAuthRouteCsrf(request);
    if (csrfError) return csrfError;

    const body = await readBoundedJsonBody(request, mfaVerifySchema);
    if (!body.ok) {
      return NextResponse.json({ ok: false, code: body.code }, { status: body.status });
    }

    const reqMeta = getRouteRequestMeta(request);
    const result = await verifyMfaChallenge(body.data, reqMeta);
    if (!result.ok) {
      const headers: HeadersInit = result.retryAfterSeconds
        ? { "Retry-After": String(result.retryAfterSeconds) }
        : {};
      return NextResponse.json(
        { ok: false, code: result.code },
        { status: result.status, headers },
      );
    }

    const response = NextResponse.json({
      ok: true,
      csrfToken: result.tokens.csrfToken,
    });
    applySessionCookies(response, result.tokens);
    return response;
  } catch (err) {
    return handleAuthRouteError(err, "/api/auth/mfa/verify");
  }
}
