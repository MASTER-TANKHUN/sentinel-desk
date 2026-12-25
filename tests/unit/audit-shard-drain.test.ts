import crypto from "node:crypto";
import type { Firestore } from "firebase-admin/firestore";
import { describe, expect, it, vi } from "vitest";
import {
  appendAuditLog,
  drainAuditOutboxEntry,
  enqueueAuditOutboxInTransaction,
  sweepPendingAuditOutbox,
  verifyAllAuditShards,
} from "@/server/audit/log";
import { buildAuditVerifyKeyRing } from "@/server/security/audit-signer";
import { FakeFirestore, type FakeFirestoreOptions } from "../helpers/fake-firestore";

const NOW = Date.UTC(2026, 11, 25, 10);

function setup(options?: FakeFirestoreOptions) {
  const fake = new FakeFirestore(options);
  const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const deps = {
    db: fake.asFirestore(),
    signingPrivateKeyPem: ec.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    now: () => new Date(NOW),
  };
  const keyRing = buildAuditVerifyKeyRing(
    ec.publicKey.export({ type: "spki", format: "pem" }).toString(),
  );
  const event = (metadata: Record<string, unknown> = {}, actorUid = "usr_busy") => ({
    eventType: "asset.created",
    actorUid,
    targetType: "asset",
    targetId: "a",
    outcome: "success" as const,
    ipHash: "0".repeat(64),
    userAgentSummary: "x",
    requestId: crypto.randomUUID(),
    metadata,
  });
  const enqueue = (db: Firestore, count: number, at = NOW) =>
    db.runTransaction(async (tx) =>
      Array.from({ length: count }, (_, i) =>
        enqueueAuditOutboxInTransaction(tx, db, event({ i }), at + i),
      ),
    );
  const pending = () =>
    [...(fake.store.get("audit_outbox")?.values() ?? [])].filter((d) => d.status === "pending");
  const verify = () => verifyAllAuditShards({ db: deps.db, keyRing, now: deps.now });
  return { fake, deps, event, enqueue, pending, verify };
}

describe("Audit shard drain", () => {
  it("commits a one-actor burst exactly once, in order, with a handful of head transactions", async () => {
    const h = setup();
    const ids = await h.enqueue(h.deps.db, 250);
    const runTransaction = vi.spyOn(h.fake, "runTransaction");

    const results = await Promise.all(ids.map((id) => drainAuditOutboxEntry(id, h.deps)));

    expect(results.every((r) => r.status !== "not_found")).toBe(true);
    expect(h.pending()).toHaveLength(0);
    expect(runTransaction.mock.calls.length).toBeLessThanOrEqual(3); // 250 rows / 100 per batch
    const logs = [...(h.fake.store.get("audit_logs")?.values() ?? [])];
    expect(logs.map((l) => (l.metadata as { i: number }).i)).toEqual(ids.map((_, i) => i));
    expect(await h.verify()).toMatchObject({ valid: true, totalChecked: 250 });
  });

  it("keeps one entry per row when Firestore retries the transaction", async () => {
    const h = setup({ retryTransactionsOnce: true });
    const [id] = await h.enqueue(h.deps.db, 1);
    const pendingIds = h.pending().map((d) => String(d.outboxId));
    expect((await drainAuditOutboxEntry(pendingIds[0] ?? String(id), h.deps)).status).toBe(
      "committed",
    );
    expect(h.fake.store.get("audit_logs")?.size).toBe(1);
    expect((await h.verify()).valid).toBe(true);
  });

  it("does not let one unbuildable row block the rows queued behind it", async () => {
    const h = setup();
    const [poison] = await h.enqueue(h.deps.db, 1);
    const row = h.fake.store.get("audit_outbox")?.get(String(poison));
    (row?.payload as { metadata: unknown }).metadata = { broken: Number.NaN };
    await h.enqueue(h.deps.db, 30, NOW + 1_000);

    expect(await sweepPendingAuditOutbox(h.deps)).toEqual({ committed: 30, failed: 1 });
    expect(h.pending().map((d) => d.outboxId)).toEqual([poison]);
    await expect(drainAuditOutboxEntry(String(poison), h.deps)).rejects.toThrow(/Non-finite/);
    expect((await h.verify()).valid).toBe(true);
  });

  it("never runs a query inside the head transaction, so enqueuing requests are not locked out", async () => {
    const h = setup();
    const ids = await h.enqueue(h.deps.db, 3);
    const original = h.fake.runTransaction.bind(h.fake);
    vi.spyOn(h.fake, "runTransaction").mockImplementation(((
      fn: (tx: Record<string, (...args: never[]) => unknown>) => Promise<unknown>,
    ) =>
      original((tx) => {
        const real = tx as Record<string, (...args: never[]) => unknown>;
        return fn({
          ...real,
          get: ((target: { id?: string }) => {
            if (!target.id) throw new Error("query inside transaction");
            return real.get?.(target as never);
          }) as never,
        });
      })) as never);
    await drainAuditOutboxEntry(String(ids[2]), h.deps);
    expect(h.pending()).toHaveLength(0);
  });

  it("empties the whole backlog in one cron run instead of 50 rows", async () => {
    const h = setup();
    await h.enqueue(h.deps.db, 240);
    expect(await sweepPendingAuditOutbox(h.deps)).toEqual({ committed: 240, failed: 0 });
    expect(await sweepPendingAuditOutbox(h.deps)).toEqual({ committed: 0, failed: 0 });
  });

  it("keeps serving a shard after a transaction on it failed", async () => {
    const h = setup();
    const original = h.fake.runTransaction.bind(h.fake);
    const spy = vi
      .spyOn(h.fake, "runTransaction")
      .mockRejectedValueOnce(new Error("10 ABORTED"))
      .mockImplementation(original as never);
    const [first, second] = await Promise.allSettled([
      appendAuditLog(h.event(), h.deps),
      appendAuditLog(h.event(), h.deps),
    ]);
    spy.mockRestore();
    expect(first?.status).toBe("rejected");
    expect(second?.status).toBe("fulfilled");
    expect(await h.verify()).toMatchObject({ valid: true, totalChecked: 1 });
  });
});
