import crypto from "node:crypto";
import type { Firestore } from "firebase-admin/firestore";
import { describe, expect, it } from "vitest";
import {
  appendAuditLog,
  createSignedAuditCheckpoint,
  verifyAllAuditShards,
} from "@/server/audit/log";
import { buildAuditVerifyKeyRing } from "@/server/security/audit-signer";
import { FakeFirestore } from "../helpers/fake-firestore";

type AnyQuery = Record<string, (...args: unknown[]) => unknown>;

/** Runs `action` right before the first query on `collection` is executed. */
function beforeFirstQuery(db: Firestore, collection: string, action: () => Promise<unknown>) {
  let fired = false;
  const wrap = (query: AnyQuery): AnyQuery =>
    new Proxy(query, {
      get(target, key: string) {
        const member = target[key];
        if (key === "get") {
          return async () => {
            if (!fired) {
              fired = true;
              await action();
            }
            return member?.();
          };
        }
        return ["where", "orderBy", "limit", "startAfter"].includes(key)
          ? (...args: unknown[]) => wrap(member?.(...args) as AnyQuery)
          : member;
      },
    });
  return new Proxy(db, {
    get(target, key) {
      const member = Reflect.get(target, key);
      if (key === "collection") {
        return (name: string) => {
          const col = target.collection(name) as unknown as AnyQuery;
          return name === collection ? wrap(col) : col;
        };
      }
      return typeof member === "function" ? member.bind(target) : member;
    },
  });
}

async function setup() {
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
        actorUid: "usr_1",
        targetType: "asset",
        targetId: "a",
        outcome: "success",
        ipHash: "0".repeat(64),
        userAgentSummary: "x",
        requestId: "r",
      },
      deps,
    );
  const checkpoint = () => createSignedAuditCheckpoint({ ...deps, anchorSink: null });
  const verify = (db: Firestore = deps.db) => verifyAllAuditShards({ db, keyRing, now });
  await append();
  await append();
  return { fake, deps, append, checkpoint, verify };
}

describe("verifyAllAuditShards on a log that keeps growing", () => {
  it("does not report an event appended between reading heads and reading rows", async () => {
    const h = await setup();
    const db = beforeFirstQuery(h.deps.db, "audit_logs", h.append);
    expect(await h.verify(db)).toMatchObject({ valid: true, totalChecked: 2 });
  });

  it("does not report a checkpoint signed while verification is running", async () => {
    const h = await setup();
    const db = beforeFirstQuery(h.deps.db, "audit_checkpoints", async () => {
      await h.append();
      await h.checkpoint();
    });
    expect(await h.verify(db)).toMatchObject({ valid: true, totalChecked: 3 });
  });

  it("still reports rows planted above the head and a rewound head", async () => {
    const h = await setup();
    const third = await h.append();
    const headId = `shard_${third.shard}`;
    const head = h.fake.store.get("audit_heads")?.get(headId);
    h.fake.store.get("audit_heads")?.set(headId, { ...head, lastSeq: 2, lastHash: third.prevHash });
    expect(await h.verify()).toMatchObject({
      valid: false,
      failedShards: [{ shard: third.shard, reason: "HEAD_TAIL_MISMATCH" }],
    });

    h.fake.store.get("audit_heads")?.delete(headId);
    expect((await h.verify()).valid).toBe(false);
  });
});
