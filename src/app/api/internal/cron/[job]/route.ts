import { type NextRequest, NextResponse } from "next/server";
import { handleCronJob } from "@/server/internal/cron";
import { getSecurityLogger } from "@/server/security/logger";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
// Both sweeps stop on their own after 45 s
export const maxDuration = 60;

const NO_STORE_HEADERS = { "Cache-Control": "no-store, private" } as const;

export async function GET(
  request: NextRequest,
  context: { params: Promise<{ job: string }> },
): Promise<NextResponse> {
  try {
    const { job } = await context.params;
    const result = await handleCronJob(job, request.headers.get("authorization"));
    if (!result.ok) {
      return NextResponse.json(
        { ok: false, code: result.code },
        { status: result.status, headers: NO_STORE_HEADERS },
      );
    }
    return NextResponse.json(result, { status: 200, headers: NO_STORE_HEADERS });
  } catch (err) {
    getSecurityLogger().error({ err, route: "/api/internal/cron" }, "cron_job_failed");
    return NextResponse.json(
      { ok: false, code: "INTERNAL_ERROR" },
      { status: 500, headers: NO_STORE_HEADERS },
    );
  }
}
