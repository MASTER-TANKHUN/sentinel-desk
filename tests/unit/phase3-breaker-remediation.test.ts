import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { Timestamp } from "firebase-admin/firestore";
import { describe, expect, it, vi } from "vitest";
import {
  appendAuditLog,
  createSignedAuditCheckpoint,
  drainAuditOutboxEntry,
  enqueueAuditOutboxInTransaction,
  verifyAllAuditShards,
} from "@/server/audit/log";
import type { VerifiedSession } from "@/server/auth/session";
import { createApiToken, listApiTokens } from "@/server/domain/api-tokens";
import { LARGE_JSON_BODY_MAX_BYTES } from "@/server/domain/authz";
import { loadWorkspaceDashboard } from "@/server/domain/dashboard";
import { isSafeTargetHost } from "@/server/domain/schemas";
import type { DomainActor } from "@/server/domain/types";
import { buildAuditVerifyKeyRing } from "@/server/security/audit-signer";
import { parseSafeMarkdown, renderSafeMarkdownToHtml } from "@/server/security/safe-markdown";
import { makeTestRequestMeta } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

const META_OPTS = {
  ipHmacSecretHex: "17".repeat(32),
  uaKey: Buffer.from("27".repeat(32), "hex"),
};
const makeMeta = () => makeTestRequestMeta(META_OPTS);

function genEcPair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  return {
    privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

function makeSession(uid: string, workspaceId: string): DomainActor {
  return {
    kind: "session",
    uid,
    sid: `sid_${uid}`,
    workspaceId,
    role: "user",
    email: `${uid}@example.com`,
    displayName: uid,
    sessionVersion: 1,
  };
}

describe("Phase 3.5 Relentless Breaker Remediation — Backend, Crypto, Markdown & CSS Contracts", () => {
  it("Breaker #1: keeps audit shard timestamps strictly monotonic when sync appendAuditLog commits before an older audit_outbox drain", async () => {
    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    const { privatePem, publicPem } = genEcPair();
    const keyRing = buildAuditVerifyKeyRing(publicPem);

    const t1 = Date.parse("2026-12-25T10:00:00.000Z");
    const t2 = Date.parse("2026-12-25T10:00:05.000Z");
    const t3 = Date.parse("2026-12-25T10:00:10.000Z");

    // Step 1: Business transaction enqueues audit_outbox at T1
    let outboxId = "";
    await db.runTransaction(async (tx) => {
      outboxId = enqueueAuditOutboxInTransaction(
        tx,
        db,
        {
          eventType: "finding.updated",
          actorUid: "usr_mono",
          targetType: "finding",
          targetId: "find_1",
          outcome: "success",
          ipHash: "a".repeat(64),
          userAgentSummary: "Chrome/Windows",
          requestId: "req_1",
          metadata: { workspaceId: "ws_1" },
        },
        t1,
      );
    });

    // Step 2: Sync appendAuditLog (e.g. revealFindingEvidence) commits at T2 > T1 on SAME actorUid/shard
    const syncEntry = await appendAuditLog(
      {
        eventType: "finding.evidence.reveal",
        actorUid: "usr_mono",
        targetType: "finding",
        targetId: "find_1",
        outcome: "success",
        ipHash: "a".repeat(64),
        userAgentSummary: "Chrome/Windows",
        requestId: "req_2",
        metadata: { workspaceId: "ws_1" },
      },
      { db, signingPrivateKeyPem: privatePem, now: () => new Date(t2) },
    );

    // Step 3: Delayed drainAuditOutboxEntry commits T1 outbox AFTER T2 sync entry
    const drained = await drainAuditOutboxEntry(outboxId, {
      db,
      signingPrivateKeyPem: privatePem,
      now: () => new Date(t3),
    });
    expect(drained.status).toBe("committed");
    expect(Date.parse(drained.entry?.createdAt ?? "")).toBeGreaterThanOrEqual(t2);
    expect(drained.entry?.metadata.queuedAt).toBe(new Date(t1).toISOString());

    // Step 4: Minor reverse clock skew on a subsequent sync appendAuditLog also clamps monotonically
    const skewedEntry = await appendAuditLog(
      {
        eventType: "finding.exported",
        actorUid: "usr_mono",
        targetType: "workspace",
        targetId: "ws_1",
        outcome: "success",
        ipHash: "a".repeat(64),
        userAgentSummary: "Chrome/Windows",
        requestId: "req_3",
        metadata: {},
      },
      { db, signingPrivateKeyPem: privatePem, now: () => new Date(t1) },
    );
    expect(Date.parse(skewedEntry.createdAt)).toBeGreaterThanOrEqual(
      Date.parse(syncEntry.createdAt),
    );

    // Step 5: Hourly checkpoint + verifyAllAuditShards MUST pass valid: true (zero NON_MONOTONIC_TIMESTAMP!)
    await createSignedAuditCheckpoint({
      db,
      signingPrivateKeyPem: privatePem,
      anchorSink: { anchor: async () => true },
      now: () => new Date(t3 + 60_000),
    });
    const verification = await verifyAllAuditShards({
      db,
      keyRing,
      now: () => new Date(t3 + 120_000),
    });
    expect(verification.valid).toBe(true);
    expect(verification.failedShards).toEqual([]);
  });

  it("Breaker #2: 55 expired (non-revoked) PATs cannot hide an active 365-day PAT from listApiTokens", async () => {
    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    let nowMs = Date.parse("2026-12-25T00:00:00.000Z");
    const allowAllLimiter = {
      consume: async () => ({
        allowed: true,
        limit: 1000,
        remaining: 999,
        resetAtMs: nowMs + 60_000,
        retryAfterSeconds: 0,
      }),
    };
    const deps = {
      db,
      rateLimiter: allowAllLimiter,
      now: () => new Date(nowMs),
      scheduleAuditDrain: vi.fn(),
    };

    await db.collection("users").doc("usr_alice").set({
      uid: "usr_alice",
      status: "active",
      emailVerified: true,
      mfaEnabled: true,
      role: "user",
      defaultWorkspaceId: "ws_alice",
      sessionVersion: 1,
    });
    const alice = { actor: makeSession("usr_alice", "ws_alice"), reqMeta: makeMeta() };
    const longLived = await createApiToken(
      alice,
      { name: "Long-Lived 365d PAT", scopes: ["findings:write"], expiresInDays: 365 },
      deps,
    );

    // Create 55 short-lived 1-day PATs across 3 days so none are ever revoked, only naturally expired
    for (let batch = 0; batch < 3; batch++) {
      nowMs += 2 * 24 * 60 * 60_000; // Advance 2 days so prior batch expires naturally
      const count = batch < 2 ? 20 : 15;
      for (let i = 0; i < count; i++) {
        nowMs += 1_000;
        await createApiToken(
          alice,
          { name: `Expired ${batch}-${i}`, scopes: ["assets:read"], expiresInDays: 1 },
          deps,
        );
      }
    }
    // Advance 2 more days so ALL 55 short-lived PATs are expired while longLived still has >350 days left
    nowMs += 2 * 24 * 60 * 60_000;

    const listed = await listApiTokens(alice, deps);
    expect(listed.some((t) => t.id === longLived.token.id)).toBe(true);
    expect(listed[0]?.id).toBe(longLived.token.id);
  });

  it("Breaker #3: Command Dashboard reports accurate activeSessionCount from session_families even after 35 rotations", async () => {
    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    const nowMs = Date.now();
    const t0Iso = new Date(nowMs - 8 * 60 * 60_000).toISOString();
    const expIso = new Date(nowMs + 7 * 24 * 60 * 60_000).toISOString();

    // Seed 35 rotated sessions sharing the exact same createdAt (normal 8-hour workday)
    for (let i = 0; i < 35; i++) {
      await db
        .collection("sessions")
        .doc(`sid_rot_${i}`)
        .set({
          sessionId: `sid_rot_${i}`,
          uid: "usr_dash",
          familyId: "fam_active",
          createdAt: t0Iso,
          expiresAt: expIso,
          revokedAt: null,
          rotatedAt: new Date(nowMs - i * 15 * 60_000).toISOString(),
        });
    }
    await db.collection("sessions").doc("sid_0000_active").set({
      sessionId: "sid_0000_active",
      uid: "usr_dash",
      familyId: "fam_active",
      createdAt: t0Iso,
      expiresAt: expIso,
      revokedAt: null,
      rotatedAt: null,
    });

    // Seed 1 active session_family + 1 revoked family + 1 expired family
    await db
      .collection("session_families")
      .doc("fam_active")
      .set({
        familyId: "fam_active",
        uid: "usr_dash",
        revokedAt: null,
        currentSid: "sid_0000_active",
        updatedAt: new Date(nowMs - 60_000).toISOString(),
        ttlAt: Timestamp.fromMillis(nowMs + 7 * 24 * 60 * 60_000),
      });
    await db
      .collection("session_families")
      .doc("fam_revoked")
      .set({
        familyId: "fam_revoked",
        uid: "usr_dash",
        revokedAt: new Date(nowMs - 10_000).toISOString(),
        currentSid: "sid_old",
        updatedAt: new Date(nowMs - 10_000).toISOString(),
        ttlAt: Timestamp.fromMillis(nowMs + 7 * 24 * 60 * 60_000),
      });
    await db
      .collection("session_families")
      .doc("fam_expired")
      .set({
        familyId: "fam_expired",
        uid: "usr_dash",
        revokedAt: null,
        currentSid: "sid_exp",
        updatedAt: new Date(nowMs - 10 * 24 * 60 * 60_000).toISOString(),
        ttlAt: Timestamp.fromMillis(nowMs - 60_000),
      });

    const verifiedSession: VerifiedSession = {
      uid: "usr_dash",
      sid: "sid_0000_active",
      familyId: "fam_active",
      role: "user",
      email: "dash@example.com",
      displayName: "Dash",
      defaultWorkspaceId: "ws_dash",
      sessionVersion: 1,
      mfaMethod: "passkey",
      stepUpAt: new Date(nowMs).toISOString(),
      uaHash: "u".repeat(64),
    };

    const dashboard = await loadWorkspaceDashboard(verifiedSession, db);
    expect(dashboard.securityPosture.activeSessionCount).toBe(1);
  });

  it("Breaker #4, #10, #12, #13: CSS font fallbacks, CommonMark intraword underscores, IPv4/IPv6:port targetHost, and 128KB Thai body cap", () => {
    // #4: Every var(--font-...) in globals.css MUST include a fallback so undefined locale font vars never invalidate font-family
    const css = fs.readFileSync(path.resolve(process.cwd(), "src/app/globals.css"), "utf8");
    const fontVarUsages: string[] = [];
    let searchFrom = 0;
    while (true) {
      const start = css.indexOf("var(--font-", searchFrom);
      if (start === -1) break;
      let depth = 0;
      let end = start;
      for (let i = start; i < css.length; i += 1) {
        if (css[i] === "(") depth += 1;
        else if (css[i] === ")") {
          depth -= 1;
          if (depth === 0) {
            end = i + 1;
            break;
          }
        }
      }
      fontVarUsages.push(css.slice(start, end));
      searchFrom = start + "var(--font-".length;
    }
    expect(fontVarUsages.length).toBeGreaterThanOrEqual(4);
    for (const usage of fontVarUsages) {
      expect(usage, `Missing CSS fallback in ${usage}`).toContain(",");
    }

    // #10: Intraword underscores stay intact while standalone _italic_ still works
    const pocHtml = renderSafeMarkdownToHtml(
      "Replay __Host-sd_access with user_id and session_token on https://api.example/v1/get_user_info and _real emphasis_.",
    );
    expect(pocHtml).not.toContain("<em>id");
    expect(pocHtml).toContain("user_id");
    expect(pocHtml).toContain("session_token");
    expect(pocHtml).toContain("get_user_info");
    expect(pocHtml).toContain("<em>real emphasis</em>");

    const parsedUnderscore = parseSafeMarkdown("(_parenthesized_) and foo_bar_baz");
    expect(parsedUnderscore[0]?.type).toBe("paragraph");
    const html2 = renderSafeMarkdownToHtml("(_parenthesized_) and foo_bar_baz");
    expect(html2).toContain("<em>parenthesized</em>");
    expect(html2).toContain("foo_bar_baz");

    // #12: IPv4:port and [IPv6]:port accepted; IMDS ports and invalid ports rejected
    expect(isSafeTargetHost("10.0.12.4:8443")).toBe(true);
    expect(isSafeTargetHost("192.168.1.5:3000")).toBe(true);
    expect(isSafeTargetHost("[2001:db8::1]:8443")).toBe(true);
    expect(isSafeTargetHost("169.254.169.254:80")).toBe(false);
    expect(isSafeTargetHost("[fd00:ec2::254]:80")).toBe(false);
    expect(isSafeTargetHost("[::ffff:169.254.169.254]:80")).toBe(false);
    expect(isSafeTargetHost("10.0.12.4:0")).toBe(false);
    expect(isSafeTargetHost("10.0.12.4:70000")).toBe(false);

    // #13: Large JSON body cap accommodates 32K Thai PoC + 16KB restrictedEvidence
    expect(LARGE_JSON_BODY_MAX_BYTES).toBe(128 * 1024);
  });
});
