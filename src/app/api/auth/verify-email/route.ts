import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { readBoundedJsonBody } from "@/server/auth/helpers";
import {
  getRouteAuthDeps,
  getRouteRequestMeta,
  handleAuthRouteError,
  jsonAuthError,
  verifyPreAuthRouteCsrf,
} from "@/server/auth/route-guard";
import { verifyEmailToken } from "@/server/auth/signup";

const verifyEmailSchema = z
  .object({
    token: z.string().min(16).max(256),
    password: z.string().min(1).max(512),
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
    const result = await verifyEmailToken(body.data, reqMeta, getRouteAuthDeps());
    if (!result.ok) {
      return jsonAuthError(result);
    }

    return NextResponse.json({ ok: true, code: "EMAIL_VERIFIED" });
  } catch (err) {
    return handleAuthRouteError(err, "/api/auth/verify-email");
  }
}
