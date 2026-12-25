import crypto from "node:crypto";
import type { Firestore } from "firebase-admin/firestore";
import { afterEach, describe, expect, it, vi } from "vitest";
import { coordinatedRefreshSession } from "@/lib/auth-client";
import {
  appendAuditLog,
  enqueueAuditOutboxInTransaction,
  sweepPendingAuditOutbox,
  verifyAllAuditShards,
} from "@/server/audit/log";
import { rotateRefreshToken } from "@/server/auth/refresh";
import {
  createSessionRecord,
  prepareSessionSecrets,
  signSessionTokens,
} from "@/server/auth/session";
import { signupUser, verifyEmailToken } from "@/server/auth/signup";
import { verifySignedFindingReport } from "@/server/domain/export";
import { exportWorkspaceFindings } from "@/server/domain/findings";
import type { DomainActionContext, FindingDoc } from "@/server/domain/types";
import { buildAuditVerifyKeyRing } from "@/server/security/audit-signer";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { createTokenCapture, makeTestRequestMeta } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

const IP_SECRET = "f".repeat(64);
const UA_KEY = Buffer.alloc(32, 0x11);
const CHROME = "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0.0.0 Safari/537.36";

function makeAuthHarness() {
  const fake = new FakeFirestore();
  const tokens = createTokenCapture();
  const clock = { ms: Date.UTC(2026, 11, 25, 10, 0, 0) };
  const deps = {
    db: fake.asFirestore(),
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
    allowLocalTurnstileBypass: true,
    constantTimeFloorMs: 0,
    now: () => clock.ms,
    onTokenIssued: tokens.onTokenIssued,
    scheduleAuditDrain: () => {},
  };
  const meta = (ip = "203.0.113.10", ua = CHROME) =>
    makeTestRequestMeta({ ip, ua, ipHmacSecretHex: IP_SECRET, uaKey: UA_KEY });
  return { fake, tokens, clock, deps, meta };
}

describe("M14 Follow-Up #11-#13 — Signup & Verify-Email Hardening", () => {
  it("#11: never allows re-signup to reclaim a suspended pending account even after 24h expiry", async () => {
    const h = makeAuthHarness();
    await signupUser(
      {
        email: "suspended@example.com",
        password: "HarborQuartz#9482!Velvet",
        displayName: "First",
        locale: "en",
      },
      h.meta("198.51.100.1"),
      h.deps,
    );
    const [uid, user] = [...(h.fake.store.get("users")?.entries() ?? [])][0] ?? [];
    expect(uid).toBeTruthy();
    h.fake.store.get("users")?.set(String(uid), { ...user, status: "suspended" });

    // Advance past 24h pending expiry (isExpired === true)
    h.clock.ms += 25 * 60 * 60_000;

    const second = await signupUser(
      {
        email: "suspended@example.com",
        password: "CedarFlint#7319!Amber",
        displayName: "Second",
        locale: "en",
      },
      h.meta("203.0.113.2"),
      h.deps,
    );
    expect(second).toMatchObject({ ok: true, code: "CHECK_YOUR_EMAIL", outboxId: null });
    expect(h.fake.store.get("users")?.size).toBe(1);
    expect(h.fake.store.get("users")?.get(String(uid))?.status).toBe("suspended");
  });

  it("#12: burns verify_email token after 5 wrong password attempts across different IPs", async () => {
    const h = makeAuthHarness();
    const realPassword = "BasaltPrism#8421!Cinder";
    await signupUser(
      {
        email: "oracle@example.com",
        password: realPassword,
        displayName: "Owner",
        locale: "en",
      },
      h.meta("203.0.113.5"),
      h.deps,
    );
    const token = h.tokens.consumeVerifyToken() ?? "";
    expect(token.length).toBeGreaterThan(20);

    for (let i = 1; i <= 4; i++) {
      const res = await verifyEmailToken(
        { token, password: `WrongGuess-${i}-2026!` },
        h.meta(`198.51.100.${i}`),
        h.deps,
      );
      expect(res).toMatchObject({ ok: false, status: 400, code: "VERIFY_PASSWORD_MISMATCH" });
    }

    // 5th wrong guess burns the token permanently
    const fifth = await verifyEmailToken(
      { token, password: "WrongGuess-5-2026!" },
      h.meta("198.51.100.5"),
      h.deps,
    );
    expect(fifth).toMatchObject({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    // Even the real password must now fail on the burned token
    const afterBurn = await verifyEmailToken(
      { token, password: realPassword },
      h.meta("203.0.113.5"),
      h.deps,
    );
    expect(afterBurn).toMatchObject({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });
  });

  it("#13: rejects a second stale verify_email link once the account is already verified", async () => {
    const h = makeAuthHarness();
    const pw = "CobaltLantern#6194!Spruce";
    await signupUser(
      { email: "dual@example.com", password: pw, displayName: "Owner", locale: "en" },
      h.meta("203.0.113.1"),
      h.deps,
    );
    const token1 = h.tokens.consumeVerifyToken() ?? "";
    await signupUser(
      { email: "dual@example.com", password: pw, displayName: "Owner", locale: "en" },
      h.meta("203.0.113.2"),
      h.deps,
    );
    const token2 = h.tokens.consumeVerifyToken() ?? "";

    expect(
      (await verifyEmailToken({ token: token1, password: pw }, h.meta("203.0.113.1"), h.deps)).ok,
    ).toBe(true);
    expect(
      await verifyEmailToken({ token: token2, password: pw }, h.meta("203.0.113.2"), h.deps),
    ).toMatchObject({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    const verifiedEvents = [...(h.fake.store.get("audit_outbox")?.values() ?? [])].filter(
      (d) => (d.payload as { eventType?: string })?.eventType === "auth.email.verified",
    );
    expect(verifiedEvents).toHaveLength(1);
  });
});

describe("M14 Follow-Up #14-#15 — Audit Outbox Poison Quarantine & Timer Hygiene", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("#14: quarantines permanently unbuildable poison rows to dead_letter after 3 failures so healthy rows behind them drain", async () => {
    const fake = new FakeFirestore();
    const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const now = () => new Date(Date.UTC(2026, 11, 25, 10, 0, 0));
    const deps = {
      db: fake.asFirestore(),
      signingPrivateKeyPem: ec.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
      now,
    };
    const keyRing = buildAuditVerifyKeyRing(
      ec.publicKey.export({ type: "spki", format: "pem" }).toString(),
    );

    // Enqueue 2 poison rows ahead of 2 healthy rows on the same shard, with batchSize = 2
    const ids = await deps.db.runTransaction(async (tx) => [
      enqueueAuditOutboxInTransaction(
        tx,
        deps.db,
        {
          eventType: "asset.created",
          actorUid: "usr_same_shard",
          targetType: "asset",
          targetId: "p1",
          outcome: "success",
          ipHash: "0".repeat(64),
          userAgentSummary: "x",
          requestId: "r1",
          metadata: { bad: Number.NaN },
        },
        now().getTime(),
      ),
      enqueueAuditOutboxInTransaction(
        tx,
        deps.db,
        {
          eventType: "asset.created",
          actorUid: "usr_same_shard",
          targetType: "asset",
          targetId: "p2",
          outcome: "success",
          ipHash: "0".repeat(64),
          userAgentSummary: "x",
          requestId: "r2",
          metadata: { bad: Number.POSITIVE_INFINITY },
        },
        now().getTime() + 1,
      ),
      enqueueAuditOutboxInTransaction(
        tx,
        deps.db,
        {
          eventType: "asset.created",
          actorUid: "usr_same_shard",
          targetType: "asset",
          targetId: "ok1",
          outcome: "success",
          ipHash: "0".repeat(64),
          userAgentSummary: "x",
          requestId: "r3",
          metadata: { ok: 1 },
        },
        now().getTime() + 2,
      ),
      enqueueAuditOutboxInTransaction(
        tx,
        deps.db,
        {
          eventType: "asset.created",
          actorUid: "usr_same_shard",
          targetType: "asset",
          targetId: "ok2",
          outcome: "success",
          ipHash: "0".repeat(64),
          userAgentSummary: "x",
          requestId: "r4",
          metadata: { ok: 2 },
        },
        now().getTime() + 3,
      ),
    ]);

    // Sweeps 1 & 2 record attempts; Sweep 3 quarantines the 2 poison rows to dead_letter and commits the 2 healthy rows behind them
    expect(await sweepPendingAuditOutbox({ ...deps, batchSize: 2 })).toEqual({
      committed: 0,
      failed: 2,
    });
    expect(await sweepPendingAuditOutbox({ ...deps, batchSize: 2 })).toEqual({
      committed: 0,
      failed: 2,
    });
    const third = await sweepPendingAuditOutbox({ ...deps, batchSize: 2 });
    expect(third.committed).toBe(2);

    expect(fake.store.get("audit_outbox")?.get(String(ids[0]))?.status).toBe("dead_letter");
    expect(fake.store.get("audit_outbox")?.get(String(ids[1]))?.status).toBe("dead_letter");
    expect(fake.store.get("audit_outbox")?.get(String(ids[0]))?.ttlAt).toBeDefined();
    expect(await verifyAllAuditShards({ db: deps.db, keyRing, now })).toMatchObject({
      valid: true,
      totalChecked: 2,
    });
  });

  it("#15: clears shard queue maxWait timers once previous work settles", async () => {
    vi.useFakeTimers();
    const fake = new FakeFirestore();
    const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const deps = {
      db: fake.asFirestore(),
      signingPrivateKeyPem: ec.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
      now: () => new Date(Date.UTC(2026, 11, 25, 10)),
    };
    const event = (id: string) => ({
      eventType: "asset.created",
      actorUid: "usr_timer",
      targetType: "asset",
      targetId: id,
      outcome: "success" as const,
      ipHash: "0".repeat(64),
      userAgentSummary: "x",
      requestId: id,
    });

    await Promise.all([
      appendAuditLog(event("1"), deps),
      appendAuditLog(event("2"), deps),
      appendAuditLog(event("3"), deps),
    ]);
    expect(vi.getTimerCount()).toBe(0);
  });
});

describe("M14 Follow-Up #16 — Signed Export TOCTOU Consistency", () => {
  it("#16: never signs a report with count > totalCount when findings are inserted mid-export", async () => {
    const fake = new FakeFirestore();
    const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const baseFinding = (id: string, createdAt: string): FindingDoc => ({
      id,
      workspaceId: "ws_1",
      ownerId: "usr_1",
      assetId: "ast_1",
      code: `SD-${id}`,
      title: `Finding ${id}`,
      strideCategory: "tampering",
      severity: "high",
      cvssScore: 7.5,
      status: "open",
      pocMarkdown: "poc",
      restrictedEvidenceEnc: null,
      remediationSummary: "",
      dueDate: null,
      version: 1,
      createdAt,
      updatedAt: createdAt,
    });

    await fake
      .asFirestore()
      .collection("findings")
      .doc("f1")
      .set(baseFinding("f1", "2026-12-25T09:00:00.000Z"));
    await fake
      .asFirestore()
      .collection("findings")
      .doc("f2")
      .set(baseFinding("f2", "2026-12-25T09:01:00.000Z"));

    let insertedMidExport = false;
    const realDb = fake.asFirestore();
    const wrapQuery = (
      q: Record<string, (...args: unknown[]) => unknown>,
    ): Record<string, (...args: unknown[]) => unknown> =>
      new Proxy(q, {
        get(target, prop: string) {
          const val = target[prop];
          if (prop === "count") {
            return () => {
              const agg = (val as () => { get: () => Promise<unknown> }).call(target);
              return {
                get: async () => {
                  const res = await agg.get();
                  if (!insertedMidExport) {
                    insertedMidExport = true;
                    await realDb
                      .collection("findings")
                      .doc("f3")
                      .set(baseFinding("f3", "2026-12-25T09:02:00.000Z"));
                  }
                  return res;
                },
              };
            };
          }
          if (["where", "orderBy", "limit", "startAfter"].includes(prop)) {
            return (...args: unknown[]) =>
              wrapQuery(
                (val as (...a: unknown[]) => Record<string, (...x: unknown[]) => unknown>).apply(
                  target,
                  args,
                ),
              );
          }
          return typeof val === "function" ? val.bind(target) : val;
        },
      });
    const proxyDb = new Proxy(realDb, {
      get(target, prop) {
        if (prop === "collection") {
          return (name: string) =>
            name === "findings"
              ? wrapQuery(
                  target.collection(name) as unknown as Record<
                    string,
                    (...args: unknown[]) => unknown
                  >,
                )
              : target.collection(name);
        }
        const member = Reflect.get(target, prop);
        return typeof member === "function" ? member.bind(target) : member;
      },
    }) as Firestore;

    const ctx: DomainActionContext = {
      actor: {
        kind: "session",
        uid: "usr_1",
        sid: "sid_1",
        workspaceId: "ws_1",
        role: "user",
        email: "o@example.com",
        displayName: "O",
        sessionVersion: 1,
      },
      reqMeta: makeTestRequestMeta({ ipHmacSecretHex: IP_SECRET, uaKey: UA_KEY }),
    };

    const exported = await exportWorkspaceFindings(ctx, "json", {
      db: proxyDb,
      rateLimiter: new LocalSlidingWindowRateLimiter(),
      signingPrivateKeyPem: ec.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    });
    expect(exported.format).toBe("json");
    if (exported.format !== "json") throw new Error("expected json");
    expect(exported.complete).toBe(true);
    expect(exported.count).toBe(3);
    expect(exported.totalCount).toBe(3);
    expect(exported.report.payload.count).toBe(3);
    expect(exported.report.payload.totalCount).toBe(3);
    const pubPem = ec.publicKey.export({ type: "spki", format: "pem" }).toString();
    expect(verifySignedFindingReport(exported.report, pubPem)).toBe(true);
  });
});

describe("M14 Follow-Up #17 (D10) & D13 — Bounded Undelivered Refresh Recovery & Clock", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  async function setupRefresh() {
    const h = makeAuthHarness();
    await h.deps.db.collection("users").doc("usr_1").set({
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
    const owner = h.meta("203.0.113.10", CHROME);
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
      h.deps,
    );
    const refresh = (cookie: string) => rotateRefreshToken(cookie, owner, h.deps);
    const events = () =>
      [...(h.fake.store.get("audit_outbox")?.values() ?? [])].map(
        (d) => (d.payload as { eventType: string }).eventType,
      );
    const family = () => h.fake.store.get("session_families")?.get(session.familyId);
    return { ...h, session, refresh, events, family };
  }

  it("#17a: revokes family with replay_detected when an unused successor is older than 120s (closes 7-day silent theft window)", async () => {
    const h = await setupRefresh();
    const first = await h.refresh(h.session.refreshCookieValue);
    expect(first.ok).toBe(true);

    // 121 seconds later: past legitimate dropped-response retry; attacker presenting R0 must be caught!
    h.clock.ms += 121_000;
    const late = await h.refresh(h.session.refreshCookieValue);
    expect(late).toMatchObject({ ok: false, status: 401 });
    expect(h.family()?.revokedReason).toBe("replay");
    expect(h.events()).toContain("auth.refresh.replay_detected");
  });

  it("#17b: caps re-issues at 2 and never resets firstRotatedAt window", async () => {
    const h = await setupRefresh();
    // Initial rotation at t=0
    expect((await h.refresh(h.session.refreshCookieValue)).ok).toBe(true);
    // Re-issue #1 at t=10s
    h.clock.ms += 10_000;
    expect((await h.refresh(h.session.refreshCookieValue)).ok).toBe(true);
    // Re-issue #2 at t=20s
    h.clock.ms += 10_000;
    expect((await h.refresh(h.session.refreshCookieValue)).ok).toBe(true);
    // Re-issue #3 at t=30s -> exceeds REFRESH_MAX_REISSUES (2) -> revoke family!
    h.clock.ms += 10_000;
    const third = await h.refresh(h.session.refreshCookieValue);
    expect(third).toMatchObject({ ok: false, status: 401 });
    expect(h.family()?.revokedReason).toBe("replay");
    expect(h.events()).toContain("auth.refresh.replay_detected");

    // Also verify firstRotatedAt is NOT extended across re-issue #1
    const h2 = await setupRefresh();
    expect((await h2.refresh(h2.session.refreshCookieValue)).ok).toBe(true);
    h2.clock.ms += 70_000; // Re-issue #1 within 120s
    expect((await h2.refresh(h2.session.refreshCookieValue)).ok).toBe(true);
    h2.clock.ms += 55_000; // t=125s from original firstRotatedAt (only 55s since re-issue #1) -> MUST REVOKE!
    const pastWindow = await h2.refresh(h2.session.refreshCookieValue);
    expect(pastWindow).toMatchObject({ ok: false, status: 401 });
    expect(h2.family()?.revokedReason).toBe("replay");
  });

  it("#17c: client 409 handler re-checks /api/auth/me once for slow sibling tabs before waiting 5s", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("document", { cookie: "sd_csrf=t" });
    vi.stubGlobal("BroadcastChannel", undefined);
    vi.stubGlobal("navigator", {});
    const calls: string[] = [];
    const meStatuses = [401, 200];
    vi.stubGlobal("fetch", async (url: string) => {
      if (url.endsWith("/me")) {
        calls.push("me");
        return new Response("{}", { status: meStatuses.shift() ?? 500 });
      }
      calls.push("refresh");
      return new Response("{}", { status: 409 });
    });
    const pending = coordinatedRefreshSession();
    await vi.advanceTimersByTimeAsync(1_500);
    const result = await pending;
    expect(result).toEqual({ ok: true, status: 200 });
    expect(calls).toEqual(["refresh", "me", "me"]);
  });

  it("D13: signSessionTokens honors injected nowMs for deterministic device cookie issuance", async () => {
    const fixedNow = Date.UTC(2026, 11, 25, 12, 34, 56);
    const secrets = prepareSessionSecrets(Buffer.alloc(32, 0x22));
    const tokens = await signSessionTokens(
      secrets,
      {
        uid: "usr_1",
        role: "user",
        sessionVersion: 1,
        uaHash: "a".repeat(64),
      },
      {
        jwtSecretHex: "c".repeat(64),
        csrfSecretHex: "d".repeat(64),
        deviceKey: Buffer.alloc(32, 0x33),
        nowMs: fixedNow,
      },
    );
    expect(tokens.deviceToken).toBeDefined();
    expect(tokens.deviceToken?.split(".")[1]).toBe(String(fixedNow));
  });
});
