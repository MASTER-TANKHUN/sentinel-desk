import { NextResponse } from "next/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const NO_STORE_HEADERS = { "Cache-Control": "no-store, private" } as const;

/**
 * Public liveness endpoint (M11): confirms the Node.js runtime can serve requests
 * without touching Firestore, Cloud KMS, Upstash, or leaking environment/version fingerprints.
 */
export function GET(): NextResponse {
  return NextResponse.json(
    {
      ok: true,
      status: "alive",
      timestamp: new Date().toISOString(),
    },
    { status: 200, headers: NO_STORE_HEADERS },
  );
}
