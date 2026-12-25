import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { confirmEmailChange } from "@/server/account/profile";
import { clearAllAuthCookies } from "@/server/auth/cookies";
import { readBoundedJsonBody } from "@/server/auth/helpers";
import {
  getRouteAuthDeps,
  getRouteRequestMeta,
  handleAuthRouteError,
  jsonAuthError,
  scheduleOutboxDispatch,
  verifyPreAuthRouteCsrf,
} from "@/server/auth/route-guard";

const confirmEmailChangeSchema = z
  .object({
    token: z.string().min(16).max(256),
    currentPassword: z.string().min(1).max(512),
  })
  .strict();

export async function POST(request: NextRequest) {
  try {
    const csrfError = await verifyPreAuthRouteCsrf(request);
    if (csrfError) return csrfError;

    const body = await readBoundedJsonBody(request, confirmEmailChangeSchema);
    if (!body.ok) {
      return NextResponse.json(
        { ok: false, code: body.code },
        { status: body.status, headers: { "Cache-Control": "no-store, private" } },
      );
    }

    const reqMeta = getRouteRequestMeta(request);
    const result = await confirmEmailChange(body.data, reqMeta, getRouteAuthDeps());
    if (!result.ok) {
      const errRes = jsonAuthError(result);
      errRes.headers.set("Cache-Control", "no-store, private");
      return errRes;
    }

    for (const outboxId of result.alertOutboxIds) {
      scheduleOutboxDispatch(outboxId);
    }

    const response = NextResponse.json(
      { ok: true, code: "EMAIL_CHANGED" },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
    clearAllAuthCookies(response);
    return response;
  } catch (err) {
    const res = handleAuthRouteError(err, "POST /api/auth/confirm-email-change");
    res.headers.set("Cache-Control", "no-store, private");
    return res;
  }
}
