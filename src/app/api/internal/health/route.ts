import { type NextRequest, NextResponse } from "next/server";
import { runDeepHealthCheck } from "@/server/internal/health";
import { getSecurityLogger } from "@/server/security/logger";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const maxDuration = 15;

const NO_STORE_HEADERS = { "Cache-Control": "no-store, private" } as const;

/**
 * Auth-gated deep dependency readiness check (M11 / RT1-05 / RT3-05):
 * Requires `Authorization: Bearer ${HEALTH_CHECK_SECRET ?? CRON_SECRET}` (constant-time verified)
 * and probes Firestore, Cloud KMS round-trip integrity (30s memoized unless `?fresh=1`), and
 * RateLimiter availability with bounded 5s timeouts.
 */
export async function GET(request: NextRequest): Promise<NextResponse> {
  const requestId = request.headers.get("x-request-id") ?? undefined;
  const fresh = request.nextUrl.searchParams.get("fresh") === "1";
  try {
    const result = await runDeepHealthCheck(request.headers.get("authorization"), {
      requestId,
      fresh,
    });
    if (result.status === 401) {
      return NextResponse.json(
        { ok: false, code: result.code },
        { status: 401, headers: NO_STORE_HEADERS },
      );
    }
    return NextResponse.json(result, { status: result.status, headers: NO_STORE_HEADERS });
  } catch (err) {
    getSecurityLogger().error({ err, route: "/api/internal/health" }, "internal_health_error");
    return NextResponse.json(
      { ok: false, code: "INTERNAL_ERROR" },
      { status: 500, headers: NO_STORE_HEADERS },
    );
  }
}
