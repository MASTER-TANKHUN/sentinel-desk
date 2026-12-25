import { type NextRequest, NextResponse } from "next/server";
import { type AdminAuditFilter, listAdminAuditLogs } from "@/server/admin/console";
import { handleAdminRouteError, requireAdminApiActor } from "@/server/admin/guard";
import { getRouteAuthDeps } from "@/server/auth/route-guard";
import { AUDIT_SHARD_COUNT } from "@/server/security/audit-signer";

const SAFE_EVENT_TYPE_RE = /^[A-Za-z0-9._-]{1,80}$/;
const SAFE_UID_RE = /^[A-Za-z0-9_-]{3,128}$/;

function parseAuditFilterParams(
  sp: URLSearchParams,
): { ok: true; filter: Omit<AdminAuditFilter, "limit" | "cursorId"> } | { ok: false } {
  const rawShard = sp.get("shard");
  const rawEventType = sp.get("eventType")?.trim() || null;
  const rawActorUid = sp.get("actorUid")?.trim() || null;

  const activeFilters = [rawShard, rawEventType, rawActorUid].filter((v) => v !== null).length;
  if (activeFilters > 1) {
    return { ok: false };
  }

  const filter: Omit<AdminAuditFilter, "limit" | "cursorId"> = {};
  if (rawShard !== null) {
    if (!/^\d+$/.test(rawShard)) return { ok: false };
    const shard = Number.parseInt(rawShard, 10);
    if (shard < 0 || shard >= AUDIT_SHARD_COUNT) return { ok: false };
    filter.shard = shard;
  } else if (rawEventType !== null) {
    if (!SAFE_EVENT_TYPE_RE.test(rawEventType)) return { ok: false };
    filter.eventType = rawEventType;
  } else if (rawActorUid !== null) {
    if (!SAFE_UID_RE.test(rawActorUid)) return { ok: false };
    filter.actorUid = rawActorUid;
  }
  return { ok: true, filter };
}

export async function GET(request: NextRequest) {
  try {
    const { session, reqMeta } = await requireAdminApiActor(request);
    const sp = request.nextUrl.searchParams;
    const parsedFilter = parseAuditFilterParams(sp);
    if (!parsedFilter.ok) {
      return NextResponse.json(
        { ok: false, code: "VALIDATION_ERROR" },
        { status: 400, headers: { "Cache-Control": "no-store, private" } },
      );
    }

    const rawLimit = sp.get("limit");
    let limit = 30;
    if (rawLimit !== null) {
      if (!/^\d+$/.test(rawLimit)) {
        return NextResponse.json(
          { ok: false, code: "VALIDATION_ERROR" },
          { status: 400, headers: { "Cache-Control": "no-store, private" } },
        );
      }
      limit = Number.parseInt(rawLimit, 10);
    }
    const cursorId = sp.get("cursor") ?? undefined;

    const page = await listAdminAuditLogs(
      session,
      { ...parsedFilter.filter, limit, cursorId },
      reqMeta,
      getRouteAuthDeps(),
    );

    return NextResponse.json(
      { ok: true, items: page.items, nextCursor: page.nextCursor },
      { status: 200, headers: { "Cache-Control": "no-store, private" } },
    );
  } catch (err) {
    return handleAdminRouteError(err, "GET /api/admin/audit");
  }
}
