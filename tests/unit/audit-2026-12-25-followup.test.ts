import crypto from "node:crypto";
import type { Firestore } from "firebase-admin/firestore";
import { afterEach, describe, expect, it, vi } from "vitest";
import { coordinatedRefreshSession } from "@/lib/auth-client";
import {
  appendAuditLog,
  drainAuditOutboxEntry,
  enqueueAuditOutboxInTransaction,
  sweepPendingAuditOutbox,
  verifyAllAuditShards,
} from "@/server/audit/log";
import { issueDeviceToken, readDeviceId } from "@/server/auth/device";
import { loginWithPassword } from "@/server/auth/login";
import { confirmPasswordReset, requestPasswordReset } from "@/server/auth/password-reset";
import { rotateRefreshToken } from "@/server/auth/refresh";
import {
  createSessionRecord,
  prepareSessionSecrets,
  signSessionTokens,
} from "@/server/auth/session";
import { signupUser, verifyEmailToken } from "@/server/auth/signup";
import { resolveAuthDeps } from "@/server/auth/types";
import { createApiToken } from "@/server/domain/api-tokens";
import { verifySignedFindingReport } from "@/server/domain/export";
import { exportWorkspaceFindings } from "@/server/domain/findings";
import type { DomainActionContext, FindingDoc } from "@/server/domain/types";
import { dispatchOutboxEntry, enqueueEmailInTransaction } from "@/server/mail/outbox";
import { buildAuditVerifyKeyRing } from "@/server/security/audit-signer";
import { GcpKmsProvider, LocalKmsProvider } from "@/server/security/kms";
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

describe("M14 Doubt Gate #1 & #2 Remediation Regression Tests", () => {
  it("DG1-H1: negative clock skew (elapsed < -2000ms) and excess grace hits with neverDelivered revoke family instead of premature re-issue", async () => {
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
    const rot = await rotateRefreshToken(session.refreshCookieValue, owner, h.deps);
    expect(rot.ok).toBe(true);

    // Negative skew (-2001ms) while successor has activatedAt === null MUST revoke, NOT re-issue!
    h.clock.ms -= 2_001;
    const skewed = await rotateRefreshToken(session.refreshCookieValue, owner, h.deps);
    expect(skewed).toMatchObject({ ok: false, status: 401 });
    expect(h.fake.store.get("session_families")?.get(session.familyId)?.revokedReason).toBe(
      "replay",
    );

    // Excess grace hits inside 5s grace window while neverDelivered === true MUST revoke, NOT re-issue!
    const h2 = makeAuthHarness();
    await h2.deps.db.collection("users").doc("usr_1").set({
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
    const allowAll = {
      consume: async () => ({
        allowed: true,
        limit: 100,
        remaining: 99,
        resetAtMs: h2.clock.ms + 60_000,
        retryAfterSeconds: 0,
      }),
    };
    const deps2 = { ...h2.deps, rateLimiter: allowAll };
    const s2 = await createSessionRecord(
      {
        uid: "usr_1",
        role: "user",
        sessionVersion: 1,
        uaHash: owner.uaHash,
        ipHash: owner.ipHash,
        userAgentSummary: owner.userAgentSummary,
        mfaMethod: "totp",
      },
      deps2,
    );
    expect((await rotateRefreshToken(s2.refreshCookieValue, owner, deps2)).ok).toBe(true);
    for (let i = 0; i < 5; i++) {
      h2.clock.ms += 200;
      expect(await rotateRefreshToken(s2.refreshCookieValue, owner, deps2)).toMatchObject({
        ok: false,
        status: 409,
      });
    }
    h2.clock.ms += 200; // 6th hit inside 5s grace window -> MUST REVOKE, NOT re-issue!
    expect(await rotateRefreshToken(s2.refreshCookieValue, owner, deps2)).toMatchObject({
      ok: false,
      status: 401,
    });
    expect(h2.fake.store.get("session_families")?.get(s2.familyId)?.revokedReason).toBe("replay");
  });

  it("DG1-M1: concurrent verifyEmailToken attempts atomically enforce the 5-attempt cap before Argon2id", async () => {
    const h = makeAuthHarness();
    const pw = "GraniteSignal#7291!Loom";
    await signupUser(
      { email: "race@example.com", password: pw, displayName: "Race", locale: "en" },
      h.meta("203.0.113.1"),
      h.deps,
    );
    const token = h.tokens.consumeVerifyToken() ?? "";
    // Fire 8 concurrent wrong guesses + 1 right guess from distinct IPs
    const results = await Promise.all(
      Array.from({ length: 8 }, (_, i) =>
        verifyEmailToken(
          { token, password: `WrongRace-${i}-2026!` },
          h.meta(`198.51.100.${i + 10}`),
          h.deps,
        ),
      ),
    );
    const mismatchCount = results.filter(
      (r) => !r.ok && r.code === "VERIFY_PASSWORD_MISMATCH",
    ).length;
    const invalidCount = results.filter(
      (r) => !r.ok && r.code === "INVALID_OR_EXPIRED_TOKEN",
    ).length;
    expect(mismatchCount).toBeLessThanOrEqual(4);
    expect(invalidCount).toBeGreaterThanOrEqual(4);
    // Real password must now be rejected because token is burned
    expect(
      await verifyEmailToken({ token, password: pw }, h.meta("203.0.113.1"), h.deps),
    ).toMatchObject({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });
  });

  it("DG1-M2: __Host-sd_device tokens are invalidated atomically on password reset (sessionVersion bound)", async () => {
    const h = makeAuthHarness();
    const email = "device-reset@example.com";
    const pw1 = "QuartzHarbor#5182!Loom";
    const pw2 = "VelvetSpruce#9371!Cinder";
    await signupUser(
      { email, password: pw1, displayName: "Dev", locale: "en" },
      h.meta("203.0.113.1"),
      h.deps,
    );
    const ver = await verifyEmailToken(
      { token: h.tokens.consumeVerifyToken() ?? "", password: pw1 },
      h.meta("203.0.113.1"),
      h.deps,
    );
    if (!ver.ok) throw new Error("verify failed");
    const deviceKey = resolveAuthDeps(h.deps).deviceKey;
    const preResetDevice = issueDeviceToken(ver.uid, deviceKey, h.clock.ms, 1);
    expect(readDeviceId(preResetDevice, ver.uid, deviceKey, h.clock.ms, 1)).toBeTruthy();

    await requestPasswordReset({ email, locale: "en" }, h.meta("203.0.113.1"), h.deps);
    const reset = await confirmPasswordReset(
      { token: h.tokens.consumeResetToken() ?? "", newPassword: pw2 },
      h.meta("203.0.113.1"),
      h.deps,
    );
    if (!reset.ok) throw new Error("reset failed");

    // Exhaust shared loginEmail (20 guesses across 4 IPs)
    for (let net = 1; net <= 4; net++) {
      for (let i = 0; i < 5; i++) {
        await loginWithPassword({ email, password: "wrong" }, h.meta(`198.51.100.${net}`), h.deps);
      }
    }
    // Pre-reset device cookie MUST NO LONGER bypass loginEmail (gets 429)
    expect(
      await loginWithPassword(
        { email, password: pw2, deviceToken: preResetDevice },
        h.meta("203.0.113.77"),
        h.deps,
      ),
    ).toMatchObject({ ok: false, status: 429 });
    // Post-reset device cookie (sessionVersion=2) STILL lets owner sign in immediately
    expect(
      await loginWithPassword(
        { email, password: pw2, deviceToken: reset.deviceToken },
        h.meta("203.0.113.77"),
        h.deps,
      ),
    ).toMatchObject({ ok: true });
  });

  it("DG1-L1: expired pending account in status=deleting is never reclaimed or mutated", async () => {
    const h = makeAuthHarness();
    await signupUser(
      {
        email: "deleting@example.com",
        password: "HarborFlint#4812!Spruce",
        displayName: "Del",
        locale: "en",
      },
      h.meta("203.0.113.1"),
      h.deps,
    );
    const [uid, user] = [...(h.fake.store.get("users")?.entries() ?? [])][0] ?? [];
    h.fake.store.get("users")?.set(String(uid), { ...user, status: "deleting", updatedAt: "OLD" });
    h.clock.ms += 25 * 60 * 60_000;

    const res = await signupUser(
      {
        email: "deleting@example.com",
        password: "CedarBasalt#6291!Amber",
        displayName: "New",
        locale: "en",
      },
      h.meta("203.0.113.2"),
      h.deps,
    );
    expect(res).toMatchObject({ ok: true, outboxId: null });
    expect(h.fake.store.get("users")?.size).toBe(1);
    expect(h.fake.store.get("users")?.get(String(uid))?.updatedAt).toBe("OLD");
  });

  it("DG2-H1: verifyAllAuditShards detects planted high-seq row even after a newer honest append", async () => {
    const fake = new FakeFirestore();
    const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const now = () => new Date(Date.UTC(2026, 11, 25, 10));
    const deps = {
      db: fake.asFirestore(),
      signingPrivateKeyPem: ec.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
      now,
    };
    const keyRing = buildAuditVerifyKeyRing(
      ec.publicKey.export({ type: "spki", format: "pem" }).toString(),
    );
    const append = () =>
      appendAuditLog(
        {
          eventType: "asset.created",
          actorUid: "usr_tail",
          targetType: "asset",
          targetId: "a",
          outcome: "success",
          ipHash: "0".repeat(64),
          userAgentSummary: "x",
          requestId: crypto.randomUUID(),
        },
        deps,
      );
    const first = await append();
    const shard = first.shard;
    // Plant a rogue row far above head (seq=999), plus simulate an honest append (seq=2) happening mid-verify
    await deps.db
      .collection("audit_logs")
      .doc(`s${shard}_999`)
      .set({
        ...first,
        seq: 999,
      });
    // Honest append writes seq=2 and advances head to 2, while planted seq=999 still sits above freshHead
    await append();
    // Simulate verifier starting at headSeq=1 while seq=2 and seq=999 exist -> beyondSnap must check max seq (999), not min (2)!
    const headId = `shard_${shard}`;
    const savedHead = fake.store.get("audit_heads")?.get(headId);
    // Temporarily put head at 1 for initial read, then restore to 2 before beyondSnap check
    fake.store
      .get("audit_heads")
      ?.set(headId, { ...savedHead, lastSeq: 1, lastHash: first.entryHash });
    let headReads = 0;
    const realDb = deps.db;
    const dbProxy = new Proxy(realDb, {
      get(target, prop) {
        if (prop === "collection") {
          return (name: string) => {
            const col = target.collection(name);
            if (name !== "audit_heads") return col;
            return new Proxy(col, {
              get(cTarget, cProp) {
                if (cProp === "doc") {
                  return (id: string) => {
                    const docRef = cTarget.doc(id);
                    if (id !== headId) return docRef;
                    return new Proxy(docRef, {
                      get(dTarget, dProp) {
                        if (dProp === "get") {
                          return async () => {
                            headReads += 1;
                            if (headReads === 2 && savedHead) {
                              fake.store.get("audit_heads")?.set(headId, savedHead);
                            }
                            return dTarget.get();
                          };
                        }
                        const v = Reflect.get(dTarget, dProp);
                        return typeof v === "function" ? v.bind(dTarget) : v;
                      },
                    });
                  };
                }
                const v = Reflect.get(cTarget, cProp);
                return typeof v === "function" ? v.bind(cTarget) : v;
              },
            });
          };
        }
        const v = Reflect.get(target, prop);
        return typeof v === "function" ? v.bind(target) : v;
      },
    }) as Firestore;

    const result = await verifyAllAuditShards({ db: dbProxy, keyRing, now });
    expect(result.valid).toBe(false);
    expect(result.failedShards).toContainEqual(
      expect.objectContaining({ shard, reason: "HEAD_TAIL_MISMATCH" }),
    );
  });

  it("DG2-M2 & M3: drainAuditOutboxEntry reports dead_letter (not already_committed) and sweepPendingAuditOutbox preserves failed count across multi-round sweeps", async () => {
    const fake = new FakeFirestore();
    const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const now = () => new Date(Date.UTC(2026, 11, 25, 10));
    const deps = {
      db: fake.asFirestore(),
      signingPrivateKeyPem: ec.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
      now,
    };
    const [poisonId] = await deps.db.runTransaction(async (tx) => [
      enqueueAuditOutboxInTransaction(
        tx,
        deps.db,
        {
          eventType: "asset.created",
          actorUid: "usr_dl",
          targetType: "asset",
          targetId: "p",
          outcome: "success",
          ipHash: "0".repeat(64),
          userAgentSummary: "x",
          requestId: "r1",
          metadata: { broken: Number.NaN },
        },
        now().getTime(),
      ),
      enqueueAuditOutboxInTransaction(
        tx,
        deps.db,
        {
          eventType: "asset.created",
          actorUid: "usr_dl",
          targetType: "asset",
          targetId: "ok",
          outcome: "success",
          ipHash: "0".repeat(64),
          userAgentSummary: "x",
          requestId: "r2",
          metadata: { ok: 1 },
        },
        now().getTime() + 1,
      ),
    ]);
    await sweepPendingAuditOutbox({ ...deps, batchSize: 1 });
    await sweepPendingAuditOutbox({ ...deps, batchSize: 1 });
    // 3rd sweep quarantines poisonId (batchSize=1 full batch!) AND commits ok in round 2 -> MUST report failed >= 1!
    const third = await sweepPendingAuditOutbox({ ...deps, batchSize: 1 });
    expect(third).toEqual({ committed: 1, failed: 1 });

    // Direct drain on dead_letter row must return dead_letter, NOT already_committed!
    expect(await drainAuditOutboxEntry(String(poisonId), deps)).toEqual({ status: "dead_letter" });
  });

  it("DG2-M4: stale-sessionVersion createApiToken cannot overwrite post-reset workspace_pat_quotas", async () => {
    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    await db.collection("users").doc("usr_1").set({
      uid: "usr_1",
      status: "active",
      emailVerified: true,
      mfaEnabled: true,
      role: "user",
      defaultWorkspaceId: "ws_1",
      sessionVersion: 2,
    });
    const deps = {
      db,
      rateLimiter: {
        consume: async () => ({
          allowed: true,
          limit: 100,
          remaining: 99,
          resetAtMs: 0,
          retryAfterSeconds: 0,
        }),
      },
    };
    const makeCtx = (sv: number): DomainActionContext => ({
      actor: {
        kind: "session",
        uid: "usr_1",
        sid: "sid_1",
        workspaceId: "ws_1",
        role: "user",
        email: "o@example.com",
        displayName: "O",
        sessionVersion: sv,
      },
      reqMeta: makeTestRequestMeta({ ipHmacSecretHex: IP_SECRET, uaKey: UA_KEY }),
    });
    // Live v2 token created first
    const v2 = await createApiToken(
      makeCtx(2),
      { name: "v2", scopes: ["findings:read"], expiresInDays: 30 },
      deps,
    );
    // Stalled v1 request tries to mint -> MUST reject 401 and leave v2 quota intact!
    await expect(
      createApiToken(
        makeCtx(1),
        { name: "stale", scopes: ["findings:read"], expiresInDays: 30 },
        deps,
      ),
    ).rejects.toMatchObject({ status: 401 });
    const quota = fake.store.get("workspace_pat_quotas")?.get("ws_1") as {
      ownerSessionVersion: number;
      activeIds: Record<string, string>;
    };
    expect(quota.ownerSessionVersion).toBe(2);
    expect(Object.keys(quota.activeIds)).toEqual([v2.token.id]);
  });

  it("DG2-L5: late-worker failure tx in dispatchOutboxEntry does not clobber a newer worker's active lease", async () => {
    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    const kms = new LocalKmsProvider({
      masterKeyHex: "a".repeat(64),
      hkdfSaltHex: "b".repeat(64),
      env: { NODE_ENV: "test" },
    });
    const t0 = Date.UTC(2026, 11, 25, 10, 0, 0);
    const outboxId = await db.runTransaction((tx) =>
      enqueueEmailInTransaction(
        tx,
        db,
        kms,
        {
          toEmail: "a@example.com",
          template: "reset_password",
          locale: "en",
          payload: { resetUrl: "https://sentineldesk.example/en/auth/reset-password#token=abc" },
        },
        t0,
      ),
    );
    // Worker A claims (attempts=1), then stalls while Worker B takes over after lease expiry (attempts=2)
    await dispatchOutboxEntry(outboxId, {
      db,
      kms,
      fromEmail: "security@sentineldesk.example",
      now: () => t0,
      transport: {
        send: async () => {
          // Simulate Worker B taking over the expired lease while Worker A is still in-flight
          await db
            .collection("email_outbox")
            .doc(outboxId)
            .update({
              status: "sending",
              attempts: 2,
              leaseUntil: new Date(t0 + 121_000).toISOString(),
              nextAttemptAt: new Date(t0 + 121_000).toISOString(),
            });
          throw new Error("worker A timed out");
        },
      },
    });
    const doc = fake.store.get("email_outbox")?.get(outboxId);
    expect(doc?.status).toBe("sending");
    expect(doc?.attempts).toBe(2);
    expect(doc?.leaseUntil).toBe(new Date(t0 + 121_000).toISOString());
    expect(doc?.payloadEnc).toBeTruthy();
  });

  it("DG2-L7: GcpKmsProvider rejects whitespace inside or trailing GCP_KMS_KEY_RESOURCE", () => {
    expect(
      () =>
        new GcpKmsProvider({
          keyResource: "projects/p/locations/l/keyRings/r/cryptoKeys/k \n",
        }),
    ).toThrow(/Invalid GCP KMS key resource/);
  });
});
