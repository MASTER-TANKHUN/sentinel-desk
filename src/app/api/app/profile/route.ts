import { type NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getUserProfile, updateUserProfile } from "@/server/account/profile";
import { handleAccountRouteError, requireAccountRouteActor } from "@/server/account/route-helpers";
import { readBoundedJsonBody } from "@/server/auth/helpers";
import { getRouteAuthDeps } from "@/server/auth/route-guard";

export async function GET(request: NextRequest) {
  try {
    const { session } = await requireAccountRouteActor(request);
    const profile = await getUserProfile(session.uid, getRouteAuthDeps());
    if (!profile) {
      return NextResponse.json(
        { ok: false, code: "NOT_FOUND" },
        { status: 404, headers: { "Cache-Control": "no-store, private" } },
      );
    }
    return NextResponse.json(
      { ok: true, profile },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
  } catch (err) {
    return handleAccountRouteError(err, "GET /api/app/profile");
  }
}

export async function PATCH(request: NextRequest) {
  try {
    const { session, reqMeta } = await requireAccountRouteActor(request, {
      requireJsonContentType: true,
    });
    const parsed = await readBoundedJsonBody(request, z.unknown());
    if (!parsed.ok) {
      return NextResponse.json(
        { ok: false, code: parsed.code },
        { status: parsed.status, headers: { "Cache-Control": "no-store, private" } },
      );
    }
    const profile = await updateUserProfile(session, parsed.data, reqMeta, getRouteAuthDeps());
    return NextResponse.json(
      { ok: true, profile },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
  } catch (err) {
    return handleAccountRouteError(err, "PATCH /api/app/profile");
  }
}
