import crypto from "node:crypto";
import { describe, expect, it } from "vitest";
import { type AdminConsoleDeps, runAdminAuditVerification } from "@/server/admin/console";
import {
  type AuditVerifyPass,
  appendAuditLog,
  createSignedAuditCheckpoint,
  type VerifyAllShardsResult,
  verifyAllAuditShards,
} from "@/server/audit/log";
import type { VerifiedSession } from "@/server/auth/session";
import {
  AUDIT_GENESIS_HASH,
  buildAuditVerifyKeyRing,
  computeAuditEntryHash,
  selectAuditShard,
  signAuditHash,
} from "@/server/security/audit-signer";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { makeTestRequestMeta } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

const DAY_MS = 24 * 60 * 60_000;
const PAGE = 5;
const EVENT = {
  eventType: "asset.updated",
  actorUid: "usr_1",
  targetType: "asset",
  targetId: "asset_1",
  outcome: "success" as const,
  ipHash: "0".repeat(64),
  userAgentSummary: "Chrome / Windows",
  requestId: "req",
};
const SHARD = selectAuditShard(EVENT);
const rowId = (seq: number) => `s${SHARD}_${seq}`;

function setup(rows: number) {
  const fake = new FakeFirestore();
  const db = fake.asFirestore();
  const clock = { ms: Date.UTC(2026, 11, 26, 10) };
  const now = () => new Date(clock.ms);
  const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const signingPrivateKeyPem = ec.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const keyRing = buildAuditVerifyKeyRing(
    ec.publicKey.export({ type: "spki", format: "pem" }).toString(),
  );

  // Written straight into the store: appendAuditLog() copies the whole fake database per row
  const logs = new Map<string, Record<string, unknown>>();
  fake.store.set("audit_logs", logs);
  let lastHash = AUDIT_GENESIS_HASH;
  const seed = (count: number) => {
    const from = logs.size + 1;
    for (let seq = from; seq < from + count; seq++) {
      const createdAt = new Date(clock.ms - DAY_MS + seq).toISOString();
      const row = { ...EVENT, shard: SHARD, seq, prevHash: lastHash, createdAt, metadata: {} };
      lastHash = computeAuditEntryHash(row);
      logs.set(rowId(seq), { ...row, entryHash: lastHash });
      setHead(seq, lastHash, createdAt);
    }
  };
  const setHead = (lastSeq: number, hash: string, lastCreatedAt: string) =>
    fake.store.set(
      "audit_heads",
      new Map([[`shard_${SHARD}`, { shard: SHARD, lastSeq, lastHash: hash, lastCreatedAt }]]),
    );
  seed(rows);

  const append = () => appendAuditLog(EVENT, { db, signingPrivateKeyPem, now });
  const checkpoint = () =>
    createSignedAuditCheckpoint({ db, signingPrivateKeyPem, anchorSink: null, now });
  const tamper = (seq: number) => {
    logs.set(rowId(seq), { ...logs.get(rowId(seq)), targetId: "asset_forged" });
  };
  /** One bounded run. A budget of 0 ms leaves time for exactly one page per shard. */
  const run = (resume?: AuditVerifyPass, pageSize = PAGE) =>
    verifyAllAuditShards({ db, keyRing, now, pageSize, maxDurationMs: 0, resume });
  /** Every run until the pass ends; each hand-over has to survive JSON. */
  const finish = async (resume?: AuditVerifyPass, pageSize = PAGE) => {
    const results: VerifyAllShardsResult[] = [];
    let next = resume;
    do {
      const res = await run(next, pageSize);
      results.push(res);
      next = res.resume && (JSON.parse(JSON.stringify(res.resume)) as AuditVerifyPass);
    } while (next && results.length < 500);
    return results;
  };
  return {
    fake,
    db,
    logs,
    clock,
    now,
    keyRing,
    signingPrivateKeyPem,
    seed,
    setHead,
    append,
    checkpoint,
    tamper,
    run,
    finish,
  };
}

/** 12 rows under a signed checkpoint and 11 newer ones: every pass crosses that boundary. */
async function setupAcrossCheckpoint() {
  const h = setup(12);
  await h.checkpoint();
  h.seed(11);
  return h;
}

describe("Verifying a log that does not fit into one run", () => {
  it("finishes in bounded steps and is not valid before the last row", async () => {
    const h = await setupAcrossCheckpoint();
    const results = await h.finish();
    let previous = 0;
    for (const res of results) {
      expect(res.totalChecked - previous).toBeLessThanOrEqual(PAGE);
      previous = res.totalChecked;
    }
    for (const res of results.slice(0, -1)) {
      expect(res).toMatchObject({ valid: false, failedShards: [] });
    }
    expect(results.length).toBeGreaterThanOrEqual(5);
    expect(results.at(-1)).toEqual({ valid: true, totalChecked: 23, failedShards: [] });
    expect(results.at(-1)).toEqual(
      await verifyAllAuditShards({ db: h.db, keyRing: h.keyRing, now: h.now }),
    );
  });

  it("moves forward even when a page holds a single row", async () => {
    const h = await setupAcrossCheckpoint();
    expect((await h.finish(undefined, 1)).at(-1)).toMatchObject({ valid: true, totalChecked: 23 });
  });

  it("catches a row changed ahead of the run", async () => {
    for (const seq of [9, 20]) {
      const h = await setupAcrossCheckpoint();
      const first = await h.run();
      h.tamper(seq);
      expect((await h.finish(first.resume)).at(-1)).toMatchObject({
        valid: false,
        failedShards: [{ shard: SHARD, reason: "ENTRY_HASH_MISMATCH" }],
      });
    }
  });

  it("starts every pass at the first row, so a row changed behind one pass fails the next", async () => {
    const h = await setupAcrossCheckpoint();
    const first = await h.run();
    h.tamper(2);
    await h.finish(first.resume);
    expect((await h.finish()).at(-1)).toMatchObject({
      valid: false,
      failedShards: [{ shard: SHARD, reason: "ENTRY_HASH_MISMATCH" }],
    });
  });

  it("does not mistake appends and checkpoints made between runs for tampering", async () => {
    const h = await setupAcrossCheckpoint();
    let res = await h.run();
    while (res.resume) {
      h.clock.ms += 60_000;
      await h.append();
      await h.checkpoint();
      res = await h.run(res.resume);
    }
    expect(res).toMatchObject({ valid: true, totalChecked: 23 });
  });

  it("does not call expired rows wiped when a new checkpoint appears between runs", async () => {
    const h = setup(0);
    h.clock.ms -= 200 * DAY_MS;
    h.seed(12);
    await h.checkpoint();
    h.clock.ms += 200 * DAY_MS;
    h.seed(11);
    for (let seq = 1; seq <= 12; seq++) h.logs.delete(rowId(seq)); // what TTL does after 180 days

    const first = await h.run();
    expect(first.resume).toBeDefined();
    await h.checkpoint();
    expect((await h.finish(first.resume)).at(-1)).toMatchObject({ valid: true, totalChecked: 11 });
  });

  it("still notices a log cut short after the pass began", async () => {
    const h = await setupAcrossCheckpoint();
    const first = await h.run();
    for (let seq = 15; seq <= 23; seq++) h.logs.delete(rowId(seq));
    const last = h.logs.get(rowId(14)) as { entryHash: string; createdAt: string };
    h.setHead(14, last.entryHash, last.createdAt);
    expect((await h.finish(first.resume)).at(-1)).toMatchObject({
      valid: false,
      failedShards: [{ shard: SHARD, reason: "HEAD_TAIL_MISMATCH" }],
    });
  });

  it("checks a foreign row planted on the exact row a run resumes from", async () => {
    for (const runs of [1, 3]) {
      const h = await setupAcrossCheckpoint();
      let res = await h.run();
      for (let i = 1; i < runs; i++) res = await h.run(res.resume);
      const { seq } = h.logs.get(rowId(res.totalChecked)) as { seq: number };
      h.logs.set("planted", { ...h.logs.get(rowId(seq)) });
      expect((await h.finish(res.resume)).at(-1)).toMatchObject({
        valid: false,
        failedShards: [{ shard: SHARD, reason: "DOC_ID_MISMATCH" }],
      });
    }
  });

  it("reports a failed shard once and still finishes the other shards", async () => {
    const h = await setupAcrossCheckpoint();
    h.tamper(1);
    const other = selectAuditShard({ ...EVENT, actorUid: "usr_2" });
    expect(other).not.toBe(SHARD);
    for (let i = 0; i < 7; i++) {
      await appendAuditLog(
        { ...EVENT, actorUid: "usr_2" },
        { db: h.db, signingPrivateKeyPem: h.signingPrivateKeyPem, now: h.now },
      );
    }
    const results = await h.finish();
    expect(results.length).toBe(2);
    for (const res of results) expect(res.failedShards).toHaveLength(1);
    expect(results.at(-1)).toMatchObject({ valid: false, totalChecked: 7 });
  });

  it("does not load checkpoints older than any row they could attest", async () => {
    const h = await setupAcrossCheckpoint();
    const forged = (daysAgo: number) => ({
      checkpointId: "cp_forged",
      checkpointVersion: 2,
      createdAt: new Date(h.clock.ms - daysAgo * DAY_MS).toISOString(),
      shardHeads: {},
      rootHash: "0".repeat(64),
      signature: "x",
      keyVersion: "x",
    });
    const checkpoints = h.fake.store.get("audit_checkpoints");
    checkpoints?.set("cp_forged", forged(400));
    expect((await h.finish()).at(-1)).toMatchObject({ valid: true });

    checkpoints?.set("cp_forged", forged(179));
    expect((await h.finish()).at(-1)).toMatchObject({
      valid: false,
      failedShards: [{ shard: -1, reason: "TAMPERED_CHECKPOINT_DOCUMENT" }],
    });
  });

  it("SEC-03: catches pre-checkpoint erasure of live rows even when a >180d expired row sits on the left edge of the gap", async () => {
    const h = setup(0);
    // Day -185: rows 1..5 (TTL-expired by now)
    h.clock.ms -= 185 * DAY_MS;
    h.seed(5);
    await h.checkpoint();

    // Day -100: rows 6..12 (LIVE, non-expired) + signed daily checkpoint at seq 12
    h.clock.ms += 85 * DAY_MS;
    h.seed(7);
    await h.checkpoint();

    // Day 0: rows 13..20 (LIVE, non-expired) + signed daily checkpoint at seq 20
    h.clock.ms += 100 * DAY_MS;
    h.seed(8);
    await h.checkpoint();

    // Legitimate TTL pruning of rows 1..4 while expired row 5 awaits async TTL sweep MUST still pass
    for (let seq = 1; seq <= 4; seq++) h.logs.delete(rowId(seq));
    expect((await h.finish()).at(-1)).toMatchObject({ valid: true, failedShards: [] });

    // Attack: keep expired row 5 and checkpoint tail row 20, wipe ALL live rows 6..19!
    for (let seq = 6; seq <= 19; seq++) h.logs.delete(rowId(seq));
    const singlePass = await verifyAllAuditShards({ db: h.db, keyRing: h.keyRing, now: h.now });
    expect(singlePass).toMatchObject({
      valid: false,
      failedShards: [{ shard: SHARD, reason: "MISSING_CHECKPOINT_ENTRY" }],
    });
    // Resumable multi-page verification MUST also catch the exact same erasure
    const resumed = (await h.finish(undefined, 2)).at(-1);
    expect(resumed).toMatchObject({
      valid: false,
      failedShards: [{ shard: SHARD, reason: "MISSING_CHECKPOINT_ENTRY" }],
    });
  });

  it("SEC-03: catches pre-checkpoint gap crossing past earliestNonExpiredSeq even when no intermediate checkpoint is skipped", async () => {
    const h = setup(0);
    // Day -185: rows 1..5 (expired)
    h.clock.ms -= 185 * DAY_MS;
    h.seed(5);
    await h.checkpoint();

    // Day -10: rows 6..10 (LIVE) with checkpoint at seq 10
    h.clock.ms += 175 * DAY_MS;
    h.seed(5);
    await h.checkpoint();

    // Day 0: rows 11..15 (LIVE) with checkpoint at seq 15
    h.clock.ms += 10 * DAY_MS;
    h.seed(5);
    await h.checkpoint();

    // Delete expired 1..4 and ALSO delete live rows 6..10, keeping row 5 (expired) + rows 11..15
    // Notice seq 10 is earliestNonExpiredSeq and row 11 > 10
    for (let seq = 1; seq <= 4; seq++) h.logs.delete(rowId(seq));
    for (let seq = 6; seq <= 10; seq++) h.logs.delete(rowId(seq));
    const res = await verifyAllAuditShards({ db: h.db, keyRing: h.keyRing, now: h.now });
    expect(res.valid).toBe(false);
    expect(res.failedShards).toHaveLength(1);
    expect(res.failedShards[0]?.shard).toBe(SHARD);
  });
});

describe("The admin console carries an unfinished pass in a signed token", () => {
  const ROWS = 1_200; // more than two pages of 500

  function setupAdmin() {
    const h = setup(ROWS);
    const admin = (uid = "usr_admin") =>
      ({ uid, role: "admin", stepUpAt: h.now().toISOString() }) as VerifiedSession;
    const uaKey = Buffer.alloc(32, 0x11);
    const meta = makeTestRequestMeta({ ipHmacSecretHex: "f".repeat(64), uaKey });
    const deps: AdminConsoleDeps = {
      db: h.db,
      kms: new LocalKmsProvider({
        masterKeyHex: "a".repeat(64),
        hkdfSaltHex: "b".repeat(64),
        env: { NODE_ENV: "test" },
      }),
      rateLimiter: new LocalSlidingWindowRateLimiter(),
      signingPrivateKeyPem: h.signingPrivateKeyPem,
      verifyKeyRing: h.keyRing,
      verifyBudgetMs: 0,
      jwtSecretHex: "c".repeat(64),
      csrfSecretHex: "d".repeat(64),
      emailHmacSecretHex: "e".repeat(64),
      ipHmacSecretHex: "f".repeat(64),
      uaKey,
      refreshMacKey: Buffer.alloc(32, 0x22),
      appBaseUrl: "https://sentineldesk.example",
      now: () => h.clock.ms,
    };
    const verify = (resumeToken?: string, uid?: string) =>
      runAdminAuditVerification(admin(uid), meta, deps, resumeToken);
    const events = () =>
      [...h.logs.values()].filter((row) => String(row.eventType).startsWith("admin.audit."));
    return { ...h, verify, events };
  }

  it("records every run and says verified only for the one that finished", async () => {
    const h = setupAdmin();
    const startedAt = h.now().toISOString();
    let res = await h.verify();
    expect(res).toMatchObject({ valid: false, complete: false, totalChecked: 500 });
    expect(res.failedShards).toEqual([]);
    while (res.resumeToken) {
      h.clock.ms += 45_000;
      res = await h.verify(res.resumeToken);
    }
    expect(res).toMatchObject({ valid: true, complete: true, totalChecked: ROWS });

    const events = h.events();
    expect(events.map((e) => e.eventType)).toEqual([
      "admin.audit.verify_incomplete",
      "admin.audit.verify_incomplete",
      "admin.audit.verified",
    ]);
    for (const event of events) expect(event.signature).toBeTruthy();
    expect(events.at(-1)?.metadata).toMatchObject({ valid: true, complete: true, startedAt });
  });

  it("refuses a token that was altered, borrowed, outdated, or signed for something else", async () => {
    const h = setupAdmin();
    const token = (await h.verify()).resumeToken ?? "";
    const [body = "", keyVersion = "", signature = ""] = token.split(".");
    const rebuild = (change: (pass: AuditVerifyPass) => void) => {
      const sealed = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
      change(sealed.pass);
      return Buffer.from(JSON.stringify(sealed), "utf8").toString("base64url");
    };
    const skipAhead = rebuild((pass) => {
      for (const shard of pass.shards) shard.done = true;
    });
    const otherPurpose = signAuditHash(
      crypto.createHash("sha256").update(body, "utf8").digest("hex"),
      h.signingPrivateKeyPem,
      "admin-audit-export",
    ).signature;
    const invalid = { code: "VERIFY_PASS_INVALID", status: 400 };

    await expect(h.verify(`${skipAhead}.${keyVersion}.${signature}`)).rejects.toMatchObject(
      invalid,
    );
    await expect(h.verify(`${body}.${keyVersion}.${otherPurpose}`)).rejects.toMatchObject(invalid);
    await expect(h.verify("not-a-token")).rejects.toMatchObject(invalid);
    await expect(h.verify(token, "usr_other_admin")).rejects.toMatchObject(invalid);
    // The row a run resumes from is read again but not counted twice
    expect((await h.verify(token)).totalChecked).toBe(999);

    h.clock.ms += 61 * 60_000;
    await expect(h.verify(token)).rejects.toMatchObject(invalid);
  });
});
