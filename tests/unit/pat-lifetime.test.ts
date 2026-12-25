import { NextRequest } from "next/server";
import { afterAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { VerifiedSession } from "@/server/auth/session";
import {
  createApiToken,
  listApiTokens,
  MAX_ACTIVE_PATS_PER_WORKSPACE,
  verifyBearerPat,
} from "@/server/domain/api-tokens";
import { requireDomainActor } from "@/server/domain/authz";
import type { DomainActionContext } from "@/server/domain/types";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { makeTestRequestMeta } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

const session = vi.hoisted(() => ({ current: null as unknown }));
vi.mock("@/server/auth/session", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/server/auth/session")>()),
  requireSessionCore: async () => session.current,
}));
vi.mock("@/server/auth/route-guard", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/server/auth/route-guard")>()),
  verifyRouteCsrf: () => null,
  getRouteRequestMeta: () => meta,
}));

const meta = makeTestRequestMeta({
  ipHmacSecretHex: "17".repeat(32),
  uaKey: Buffer.alloc(32, 0x27),
});
const INPUT = { name: "ci", scopes: ["findings:read"], expiresInDays: 365 };

async function setup() {
  const fake = new FakeFirestore();
  const db = fake.asFirestore();
  const user = {
    uid: "usr_1",
    status: "active",
    emailVerified: true,
    mfaEnabled: true,
    role: "user",
    defaultWorkspaceId: "ws_1",
    sessionVersion: 1,
  };
  await db.collection("users").doc("usr_1").set(user);
  const deps = { db, rateLimiter: { consume: async () => ALLOW } };
  const ctx = (sessionVersion: number): DomainActionContext => ({
    actor: {
      kind: "session",
      uid: "usr_1",
      sid: "sid_1",
      workspaceId: "ws_1",
      role: "user",
      email: "o@example.com",
      displayName: "O",
      sessionVersion,
    },
    reqMeta: meta,
  });
  // What confirmPasswordReset() commits atomically
  const resetPassword = () => db.collection("users").doc("usr_1").update({ sessionVersion: 2 });
  return { fake, deps, ctx, resetPassword };
}
const ALLOW = { allowed: true, limit: 1, remaining: 1, resetAtMs: 0, retryAfterSeconds: 0 };

describe("API tokens end with the authority that minted them", () => {
  it("rejects every token minted before a password reset, with no sweep to wait for", async () => {
    const h = await setup();
    const { rawToken } = await createApiToken(h.ctx(1), INPUT, h.deps);
    expect((await verifyBearerPat(rawToken, meta, h.deps)).uid).toBe("usr_1");

    await h.resetPassword();
    await expect(verifyBearerPat(rawToken, meta, h.deps)).rejects.toMatchObject({
      code: "INVALID_API_TOKEN",
      status: 401,
    });

    const fresh = await createApiToken(h.ctx(2), INPUT, h.deps);
    expect((await verifyBearerPat(fresh.rawToken, meta, h.deps)).uid).toBe("usr_1");
  });

  it("shows dead tokens as revoked and does not let them eat the active-token quota", async () => {
    const h = await setup();
    for (let i = 0; i < MAX_ACTIVE_PATS_PER_WORKSPACE; i++) {
      await createApiToken(h.ctx(1), INPUT, h.deps);
    }
    await expect(createApiToken(h.ctx(1), INPUT, h.deps)).rejects.toMatchObject({
      code: "MAX_TOKENS_EXCEEDED",
    });

    await h.resetPassword();
    const { token } = await createApiToken(h.ctx(2), INPUT, h.deps);
    const listed = await listApiTokens(h.ctx(2), h.deps);
    expect(listed.find((t) => t.id === token.id)?.revokedByReset).toBe(false);
    expect(listed.filter((t) => !t.revokedByReset)).toHaveLength(1);
    expect(JSON.stringify(listed)).not.toMatch(/tokenHash|ownerSessionVersion/);
  });

  it("fails closed on a token document without an epoch", async () => {
    const h = await setup();
    const { rawToken, token } = await createApiToken(h.ctx(1), INPUT, h.deps);
    const doc = h.fake.store.get("api_tokens")?.get(token.id);
    delete doc?.ownerSessionVersion;
    await expect(verifyBearerPat(rawToken, meta, h.deps)).rejects.toMatchObject({ status: 401 });
  });
});

describe("Minting needs a fresh sign-in", () => {
  beforeEach(() => {
    Object.assign(globalThis, { __sentinelDeskRateLimiter: new LocalSlidingWindowRateLimiter() });
  });
  afterAll(() => {
    Object.assign(globalThis, { __sentinelDeskRateLimiter: undefined });
  });

  const request = () =>
    new NextRequest("http://localhost:3000/api/app/tokens", {
      method: "POST",
      headers: { cookie: "__Host-sd_access=x; sd_access=x" },
    });
  const signedInAt = (msAgo: number) => {
    session.current = {
      uid: "usr_1",
      sid: "sid_1",
      defaultWorkspaceId: "ws_1",
      stepUpAt: new Date(Date.now() - msAgo).toISOString(),
    } satisfies Partial<VerifiedSession>;
  };
  const options = { allowPat: false, requireJsonContentType: false } as const;

  it("refuses a stale session where requireStepUp is set, and only there", async () => {
    signedInAt(14 * 60_000);
    await expect(
      requireDomainActor(request(), { ...options, requireStepUp: true }),
    ).rejects.toMatchObject({ code: "STEP_UP_REQUIRED", status: 403 });
    expect((await requireDomainActor(request(), options)).actor.uid).toBe("usr_1");

    signedInAt(60_000);
    expect(
      (await requireDomainActor(request(), { ...options, requireStepUp: true })).actor.uid,
    ).toBe("usr_1");
  });

  it("sets requireStepUp on POST /api/app/tokens", async () => {
    signedInAt(14 * 60_000);
    const { POST } = await import("@/app/api/app/tokens/route");
    const res = await POST(request());
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ ok: false, code: "STEP_UP_REQUIRED" });
  });
});

describe("One API budget per user", () => {
  it("cuts off cookie traffic at the write budget and shares it with that user's tokens", async () => {
    const limiter = new LocalSlidingWindowRateLimiter();
    Object.assign(globalThis, { __sentinelDeskRateLimiter: limiter });
    session.current = { uid: "usr_1", sid: "sid_1", defaultWorkspaceId: "ws_1" };
    const viaCookie = (method: string) =>
      requireDomainActor(
        new NextRequest("http://localhost:3000/api/v1/findings", {
          method,
          headers: { cookie: "__Host-sd_access=x; sd_access=x" },
        }),
        { allowPat: true, requireJsonContentType: false },
      );
    const viaToken = () =>
      requireDomainActor(
        new NextRequest("http://localhost:3000/api/v1/findings", {
          method: "POST",
          headers: { authorization: "Bearer sd_live_x", "content-type": "application/json" },
        }),
        { allowPat: true, verifyPat: async () => ({ uid: "usr_1", scopes: new Set() }) as never },
      );

    for (let i = 0; i < 60; i++) {
      await viaCookie("POST");
      await viaToken();
    }
    for (const attempt of [viaCookie("POST"), viaToken()]) {
      await expect(attempt).rejects.toMatchObject({ code: "RATE_LIMITED", status: 429 });
    }
    expect((await viaCookie("GET")).actor.uid).toBe("usr_1"); // reads have their own budget

    const down = { ...ALLOW, allowed: false, retryAfterSeconds: 5, unavailable: true };
    Object.assign(globalThis, { __sentinelDeskRateLimiter: { consume: async () => down } });
    expect((await viaCookie("POST")).actor.uid).toBe("usr_1"); // limiter outage is not an app outage
    Object.assign(globalThis, { __sentinelDeskRateLimiter: undefined });
  });
});
