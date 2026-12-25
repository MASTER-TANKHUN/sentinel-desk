import { type NextRequest, NextResponse } from "next/server";
import { handleDomainRouteError } from "@/server/domain/authz";
import { exportWorkspaceFindings } from "@/server/domain/findings";
import { getDomainRouteDeps, requireV1Actor } from "@/server/domain/route-helpers";

export async function GET(request: NextRequest) {
  try {
    const ctx = await requireV1Actor(request, "findings:read");
    const rawFormat = request.nextUrl.searchParams.get("format");
    if (rawFormat !== null && rawFormat !== "csv" && rawFormat !== "json") {
      return NextResponse.json({ ok: false, code: "VALIDATION_ERROR" }, { status: 400 });
    }
    const format = rawFormat === "csv" ? "csv" : "json";
    const exported = await exportWorkspaceFindings(ctx, format, getDomainRouteDeps());

    if (exported.format === "csv") {
      return new NextResponse(exported.csv, {
        status: 200,
        headers: {
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": 'attachment; filename="sentineldesk-findings.csv"',
          "X-Content-Type-Options": "nosniff",
          "Cache-Control": "no-store, private",
        },
      });
    }

    return NextResponse.json(
      { ok: true, report: exported.report },
      {
        status: 200,
        headers: {
          "Content-Disposition": 'attachment; filename="sentineldesk-findings-signed.json"',
          "X-Content-Type-Options": "nosniff",
          "Cache-Control": "no-store, private",
        },
      },
    );
  } catch (err) {
    return handleDomainRouteError(err, "GET /api/v1/findings/export");
  }
}
