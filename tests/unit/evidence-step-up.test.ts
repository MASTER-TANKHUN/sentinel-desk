import { NextRequest } from "next/server";
import { afterAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { VerifiedSession } from "@/server/auth/session";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { makeTestRequestMeta } from "../helpers/auth-test-meta";

const sessionState = vi.hoisted(() => ({ current: null as unknown }));
const revealMock = vi.hoisted(() => vi.fn());

vi.mock("@/server/auth/session", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/server/auth/session")>()),
  requireSessionCore: async () => sessionState.current,
}));
vi.mock("@/server/auth/route-guard", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/server/auth/route-guard")>()),
  verifyRouteCsrf: () => null,
  getRouteRequestMeta: () => meta,
}));
vi.mock("@/server/domain/findings", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/server/domain/findings")>()),
  revealFindingEvidence: revealMock,
}));

const meta = makeTestRequestMeta({
  ipHmacSecretHex: "19".repeat(32),
  uaKey: Buffer.alloc(32, 0x29),
});

describe("POST /api/v1/findings/[id]/evidence requires fresh Step-Up (<=5m)", () => {
  beforeEach(() => {
    revealMock.mockReset();
    revealMock.mockResolvedValue({
      findingId: "fnd_1",
      plaintext: "SECRET-EVIDENCE-PAYLOAD",
      auditEntryHash: "a".repeat(64),
    });
    Object.assign(globalThis, { __sentinelDeskRateLimiter: new LocalSlidingWindowRateLimiter() });
  });

  afterAll(() => {
    Object.assign(globalThis, { __sentinelDeskRateLimiter: undefined });
  });

  const makeRequest = (
    headers: Record<string, string> = { cookie: "__Host-sd_access=x; sd_access=x" },
  ) =>
    new NextRequest("http://localhost:3000/api/v1/findings/fnd_1/evidence", {
      method: "POST",
      headers,
    });

  const setSessionStepUpAge = (ageMs: number) => {
    sessionState.current = {
      uid: "usr_1",
      sid: "sid_1",
      familyId: "fam_1",
      role: "user",
      email: "operator@example.com",
      displayName: "Operator",
      defaultWorkspaceId: "ws_1",
      sessionVersion: 1,
      mfaMethod: "totp",
      stepUpAt: new Date(Date.now() - ageMs).toISOString(),
      uaHash: meta.uaHash,
    } satisfies VerifiedSession;
  };

  it("rejects sessions whose step-up is older than 5 minutes without decrypting evidence", async () => {
    // Trap check: session stepped up 6 minutes ago must fail closed with 403 STEP_UP_REQUIRED
    setSessionStepUpAge(6 * 60_000);
    const { POST } = await import("@/app/api/v1/findings/[id]/evidence/route");
    const res = await POST(makeRequest(), { params: Promise.resolve({ id: "fnd_1" }) });

    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ ok: false, code: "STEP_UP_REQUIRED" });
    expect(revealMock).not.toHaveBeenCalled();
  });

  it("allows revealing restricted evidence when step-up is fresh (<=5 minutes)", async () => {
    setSessionStepUpAge(60_000);
    const { POST } = await import("@/app/api/v1/findings/[id]/evidence/route");
    const res = await POST(makeRequest(), { params: Promise.resolve({ id: "fnd_1" }) });

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      ok: true,
      findingId: "fnd_1",
      plaintext: "SECRET-EVIDENCE-PAYLOAD",
      auditEntryHash: "a".repeat(64),
    });
    expect(revealMock).toHaveBeenCalledTimes(1);
  });

  it("still blocks PAT bearer authentication from revealing restricted evidence", async () => {
    setSessionStepUpAge(10_000);
    const { POST } = await import("@/app/api/v1/findings/[id]/evidence/route");
    const res = await POST(makeRequest({ authorization: "Bearer sd_live_deadbeef" }), {
      params: Promise.resolve({ id: "fnd_1" }),
    });

    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ ok: false, code: "PAT_NOT_ALLOWED" });
    expect(revealMock).not.toHaveBeenCalled();
  });
});
