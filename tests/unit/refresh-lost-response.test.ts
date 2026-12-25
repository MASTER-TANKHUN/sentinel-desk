import { afterEach, describe, expect, it, vi } from "vitest";
import { coordinatedRefreshSession } from "@/lib/auth-client";
import { rotateRefreshToken } from "@/server/auth/refresh";
import {
  createSessionRecord,
  requireSessionCore,
  revokeTokenFamily,
  USER_ABSOLUTE_TIMEOUT_MS,
} from "@/server/auth/session";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { makeTestRequestMeta } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

const IP_SECRET = "f".repeat(64);
const UA_KEY = Buffer.alloc(32, 0x11);
const CHROME = "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0.0.0 Safari/537.36";
const FIREFOX = "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/140.0";

async function setup() {
  const fake = new FakeFirestore();
  const clock = { ms: Date.now() };
  const db = fake.asFirestore();
  const deps = {
    db,
    kms: new LocalKmsProvider({
      masterKeyHex: "a".repeat(64),
      hkdfSaltHex: "b".repeat(64),
      env: { NODE_ENV: "test" },
    }),
    rateLimiter: new LocalSlidingWindowRateLimiter({ now: () => clock.ms }),
    signingPrivateKeyPem: "unused",
    jwtSecretHex: "c".repeat(64),
    csrfSecretHex: "d".repeat(64),
    emailHmacSecretHex: "e".repeat(64),
    ipHmacSecretHex: IP_SECRET,
    uaKey: UA_KEY,
    refreshMacKey: Buffer.alloc(32, 0x22),
    appBaseUrl: "https://sentineldesk.example",
    now: () => clock.ms,
    scheduleAuditDrain: () => {},
  };
  await db.collection("users").doc("usr_1").set({
    uid: "usr_1",
    email: "o@example.com",
    displayName: "O",
    defaultWorkspaceId: "ws_1",
    role: "user",
    status: "active",
    emailVerified: true,
    mfaEnabled: true,
    sessionVersion: 1,
  });
  const meta = (ua = CHROME) =>
    makeTestRequestMeta({ ua, ipHmacSecretHex: IP_SECRET, uaKey: UA_KEY });
  const owner = meta();
  const session = await createSessionRecord(
    {
      uid: "usr_1",
      role: "user",
      sessionVersion: 1,
      uaHash: owner.uaHash,
      ipHash: owner.ipHash,
      userAgentSummary: owner.userAgentSummary,
      mfaMethod: "totp",
    },
    deps,
  );
  const refresh = (cookie: string, ua?: string) => rotateRefreshToken(cookie, meta(ua), deps);
  const mustRefresh = async (cookie: string) => {
    const res = await refresh(cookie);
    if (!res.ok) throw new Error(`refresh failed: ${res.code}`);
    return res.tokens;
  };
  const use = (accessToken: string) =>
    requireSessionCore({ accessToken, currentUaHash: owner.uaHash }, deps);
  const events = () =>
    [...(fake.store.get("audit_outbox")?.values() ?? [])].map(
      (d) => (d.payload as { eventType: string }).eventType,
    );
  const family = () => fake.store.get("session_families")?.get(session.familyId);
  return { clock, deps, session, refresh, mustRefresh, use, events, family };
}

describe("Refresh rotation whose response never reached the browser", () => {
  it("re-issues after the concurrency window, without killing the family or raising a theft alert", async () => {
    const h = await setup();
    const lost = await h.mustRefresh(h.session.refreshCookieValue);

    for (let i = 0; i < 4; i++) {
      h.clock.ms += 1_000;
      expect(await h.refresh(h.session.refreshCookieValue)).toMatchObject({ status: 409 });
    }
    h.clock.ms += 61_000;
    const healed = await h.mustRefresh(h.session.refreshCookieValue);

    expect((await h.use(healed.accessToken)).sid).toBe(healed.sid);
    expect(h.family()).toMatchObject({ revokedAt: null, currentSid: healed.sid });
    expect(h.events()).toEqual(["auth.refresh.reissued"]);
    await expect(h.use(lost.accessToken)).rejects.toThrow("UNAUTHORIZED");
  });

  it("recovers again when the re-issued answer is lost too (within D10 60s / max-2 bound)", async () => {
    const h = await setup();
    for (let i = 0; i < 2; i++) {
      await h.mustRefresh(h.session.refreshCookieValue);
      h.clock.ms += 10_000;
    }
    const healed = await h.mustRefresh(h.session.refreshCookieValue);
    expect((await h.use(healed.accessToken)).uid).toBe("usr_1");
  });

  it("still treats a late replay as theft once the owner has used the new token", async () => {
    const h = await setup();
    const next = await h.mustRefresh(h.session.refreshCookieValue);
    await h.use(next.accessToken);
    h.clock.ms += 6_000;

    expect(await h.refresh(h.session.refreshCookieValue)).toMatchObject({ status: 401 });
    expect(h.family()?.revokedReason).toBe("replay");
    expect(h.events()).toContain("auth.refresh.replay_detected");
    await expect(h.use(next.accessToken)).rejects.toThrow("UNAUTHORIZED");
  });

  it("never re-issues to a different browser family, even if the successor is unused", async () => {
    const h = await setup();
    await h.mustRefresh(h.session.refreshCookieValue);
    h.clock.ms += 61_000;
    expect(await h.refresh(h.session.refreshCookieValue, FIREFOX)).toMatchObject({ status: 401 });
    expect(h.family()?.revokedReason).toBe("replay");
  });

  it("cuts off a thief who sits on an unused successor, and raises the alert when they come back", async () => {
    const h = await setup();
    const thief = await h.mustRefresh(h.session.refreshCookieValue); // stolen cookie, same UA family
    h.clock.ms += 10_000;
    const owner = await h.mustRefresh(h.session.refreshCookieValue);
    await h.use(owner.accessToken);

    await expect(h.use(thief.accessToken)).rejects.toThrow("UNAUTHORIZED");
    expect(await h.refresh(thief.refreshCookieValue)).toMatchObject({ status: 401 });
    expect(h.events()).toContain("auth.refresh.replay_detected");
    expect(h.family()?.revokedReason).toBe("replay");
  });

  it("does not outlive logout or the absolute session lifetime", async () => {
    const loggedOut = await setup();
    await loggedOut.mustRefresh(loggedOut.session.refreshCookieValue);
    await revokeTokenFamily(loggedOut.session.familyId, { ...loggedOut.deps, reason: "logout" });
    loggedOut.clock.ms += 10_000;
    expect(await loggedOut.refresh(loggedOut.session.refreshCookieValue)).toMatchObject({
      status: 401,
    });

    const old = await setup();
    await old.mustRefresh(old.session.refreshCookieValue);
    old.clock.ms += USER_ABSOLUTE_TIMEOUT_MS;
    expect(await old.refresh(old.session.refreshCookieValue)).toMatchObject({ status: 401 });
  });
});

describe("Browser side of a 409", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  async function run(statuses: { refresh: number[]; me: number[] }) {
    vi.useFakeTimers();
    vi.stubGlobal("document", { cookie: "sd_csrf=t" });
    vi.stubGlobal("BroadcastChannel", undefined);
    vi.stubGlobal("navigator", {});
    const calls: string[] = [];
    vi.stubGlobal("fetch", async (url: string) => {
      const key = url.endsWith("/me") ? "me" : "refresh";
      calls.push(key);
      return new Response("{}", { status: statuses[key].shift() ?? 500 });
    });
    const pending = coordinatedRefreshSession();
    await vi.runAllTimersAsync();
    return { result: await pending, calls };
  }

  it("trusts a sibling tab only after checking that a live session arrived", async () => {
    const { result, calls } = await run({ refresh: [409], me: [200] });
    expect(result.ok).toBe(true);
    expect(calls).toEqual(["refresh", "me"]);
  });

  it("asks once more after the window when nothing arrived, then gives up honestly", async () => {
    const stuck = await run({ refresh: [409, 409], me: [401, 401, 401] });
    expect(stuck.result).toEqual({ ok: false, status: 409 });
    const recovered = await run({ refresh: [409, 200], me: [401, 401] });
    expect(recovered.result.ok).toBe(true);
    expect(recovered.calls).toEqual(["refresh", "me", "me", "refresh"]);
  });
});
