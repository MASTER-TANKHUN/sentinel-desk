import { type NextRequest, NextResponse } from "next/server";
import { listAdminUsers } from "@/server/admin/console";
import { handleAdminRouteError, requireAdminApiActor } from "@/server/admin/guard";
import { getRouteAuthDeps } from "@/server/auth/route-guard";

const ALLOWED_STATUSES = new Set(["active", "suspended", "deleting"]);
const ALLOWED_ROLES = new Set(["user", "admin"]);

export async function GET(request: NextRequest) {
  try {
    const { session, reqMeta } = await requireAdminApiActor(request);
    const sp = request.nextUrl.searchParams;
    const rawStatus = sp.get("status");
    const rawRole = sp.get("role");
    const rawLimit = sp.get("limit");
    const cursorUid = sp.get("cursor") ?? undefined;

    if (rawStatus && rawRole) {
      return NextResponse.json(
        { ok: false, code: "VALIDATION_ERROR" },
        { status: 400, headers: { "Cache-Control": "no-store, private" } },
      );
    }
    if (rawStatus && !ALLOWED_STATUSES.has(rawStatus)) {
      return NextResponse.json(
        { ok: false, code: "VALIDATION_ERROR" },
        { status: 400, headers: { "Cache-Control": "no-store, private" } },
      );
    }
    if (rawRole && !ALLOWED_ROLES.has(rawRole)) {
      return NextResponse.json(
        { ok: false, code: "VALIDATION_ERROR" },
        { status: 400, headers: { "Cache-Control": "no-store, private" } },
      );
    }
    let limit = 25;
    if (rawLimit !== null) {
      if (!/^\d+$/.test(rawLimit)) {
        return NextResponse.json(
          { ok: false, code: "VALIDATION_ERROR" },
          { status: 400, headers: { "Cache-Control": "no-store, private" } },
        );
      }
      limit = Number.parseInt(rawLimit, 10);
    }

    const page = await listAdminUsers(
      session,
      {
        status: (rawStatus as "active" | "suspended" | "deleting" | null) ?? undefined,
        role: (rawRole as "user" | "admin" | null) ?? undefined,
        limit,
        cursorUid,
      },
      reqMeta,
      getRouteAuthDeps(),
    );

    return NextResponse.json(
      { ok: true, items: page.items, nextCursor: page.nextCursor },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
  } catch (err) {
    return handleAdminRouteError(err, "GET /api/admin/users");
  }
}
