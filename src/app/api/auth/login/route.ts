import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { applyMfaSetupCookie, clearStaleAuthCookiesForMfaVerify } from "@/server/auth/cookies";
import { readBoundedJsonBody } from "@/server/auth/helpers";
import { loginWithPassword } from "@/server/auth/login";
import {
  getRouteRequestMeta,
  handleAuthRouteError,
  verifyPreAuthRouteCsrf,
} from "@/server/auth/route-guard";
import { sanitizeRedirectPath } from "@/server/security/redirect";

const loginSchema = z
  .object({
    email: z.string().email().max(254),
    password: z.string().min(1).max(128),
    locale: z.enum(["en", "th"]).optional(),
    turnstileToken: z.string().max(2048).optional(),
    next: z.string().max(2048).optional(),
  })
  .strict();

export async function POST(request: NextRequest) {
  try {
    const csrfError = await verifyPreAuthRouteCsrf(request);
    if (csrfError) return csrfError;

    const body = await readBoundedJsonBody(request, loginSchema);
    if (!body.ok) {
      return NextResponse.json({ ok: false, code: body.code }, { status: body.status });
    }

    const reqMeta = getRouteRequestMeta(request);
    const result = await loginWithPassword(
      {
        email: body.data.email,
        password: body.data.password,
        turnstileToken: body.data.turnstileToken,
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

    const fallbackDest = `/${body.data.locale ?? "en"}/app`;
    const safeNext = body.data.next
      ? sanitizeRedirectPath(body.data.next, fallbackDest)
      : undefined;

    if (result.nextStep === "mfa_setup") {
      const response = NextResponse.json({
        ok: true,
        nextStep: "mfa_setup",
        csrfToken: result.csrfToken,
        next: safeNext,
      });
      applyMfaSetupCookie(response, result.mfaSetupToken, result.csrfToken);
      return response;
    }

    const response = NextResponse.json({
      ok: true,
      nextStep: "mfa_verify",
      challengeToken: result.challengeToken,
      availableMethods: result.availableMethods,
      next: safeNext,
    });
    // P2-02: Clear stale session/setup cookies when entering mfa_verify for a new login
    clearStaleAuthCookiesForMfaVerify(response);
    return response;
  } catch (err) {
    return handleAuthRouteError(err, "/api/auth/login");
  }
}
