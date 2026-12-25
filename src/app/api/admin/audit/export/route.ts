import { type NextRequest, NextResponse } from "next/server";
import { type AdminAuditFilter, exportAdminAuditLogs } from "@/server/admin/console";
import { handleAdminRouteError, requireAdminApiActor } from "@/server/admin/guard";
import { getRouteAuthDeps } from "@/server/auth/route-guard";
import { AUDIT_SHARD_COUNT } from "@/server/security/audit-signer";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

const SAFE_EVENT_TYPE_RE = /^[A-Za-z0-9._-]{1,80}$/;
const SAFE_UID_RE = /^[A-Za-z0-9_-]{3,128}$/;

export async function GET(request: NextRequest) {
  try {
    const { session, reqMeta } = await requireAdminApiActor(request, {
      requireStepUp: true,
    });
    const sp = request.nextUrl.searchParams;
    const rawFormat = (sp.get("format") ?? "json").trim().toLowerCase();
    if (rawFormat !== "json" && rawFormat !== "csv") {
      return NextResponse.json(
        { ok: false, code: "VALIDATION_ERROR" },
        { status: 400, headers: { "Cache-Control": "no-store, private" } },
      );
    }

    const rawShard = sp.get("shard");
    const rawEventType = sp.get("eventType")?.trim() || null;
    const rawActorUid = sp.get("actorUid")?.trim() || null;
    const activeFilters = [rawShard, rawEventType, rawActorUid].filter((v) => v !== null).length;
    if (activeFilters > 1) {
      return NextResponse.json(
        { ok: false, code: "VALIDATION_ERROR" },
        { status: 400, headers: { "Cache-Control": "no-store, private" } },
      );
    }

    const filter: Omit<AdminAuditFilter, "limit" | "cursorId"> = {};
    if (rawShard !== null) {
      if (!/^\d+$/.test(rawShard)) {
        return NextResponse.json(
          { ok: false, code: "VALIDATION_ERROR" },
          { status: 400, headers: { "Cache-Control": "no-store, private" } },
        );
      }
      const shard = Number.parseInt(rawShard, 10);
      if (shard < 0 || shard >= AUDIT_SHARD_COUNT) {
        return NextResponse.json(
          { ok: false, code: "VALIDATION_ERROR" },
          { status: 400, headers: { "Cache-Control": "no-store, private" } },
        );
      }
      filter.shard = shard;
    } else if (rawEventType !== null) {
      if (!SAFE_EVENT_TYPE_RE.test(rawEventType)) {
        return NextResponse.json(
          { ok: false, code: "VALIDATION_ERROR" },
          { status: 400, headers: { "Cache-Control": "no-store, private" } },
        );
      }
      filter.eventType = rawEventType;
    } else if (rawActorUid !== null) {
      if (!SAFE_UID_RE.test(rawActorUid)) {
        return NextResponse.json(
          { ok: false, code: "VALIDATION_ERROR" },
          { status: 400, headers: { "Cache-Control": "no-store, private" } },
        );
      }
      filter.actorUid = rawActorUid;
    }

    const exported = await exportAdminAuditLogs(
      session,
      rawFormat,
      filter,
      reqMeta,
      getRouteAuthDeps(),
    );

    const commonHeaders: Record<string, string> = {
      "Cache-Control": "no-store, private",
      "X-Content-Type-Options": "nosniff",
      "X-Export-Count": String(exported.count),
      "X-Export-Total": String(exported.totalCount),
      "X-Export-Complete": exported.complete ? "true" : "false",
    };

    if (exported.format === "csv") {
      return new NextResponse(exported.csv, {
        status: 200,
        headers: {
          ...commonHeaders,
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": 'attachment; filename="sentineldesk-audit-export.csv"',
        },
      });
    }

    return new NextResponse(JSON.stringify(exported.report), {
      status: 200,
      headers: {
        ...commonHeaders,
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": 'attachment; filename="sentineldesk-audit-export.json"',
      },
    });
  } catch (err) {
    return handleAdminRouteError(err, "GET /api/admin/audit/export");
  }
}
