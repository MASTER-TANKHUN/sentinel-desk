import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Timestamp } from "firebase-admin/firestore";
import { afterEach, describe, expect, it } from "vitest";
import {
  appendAuditLog,
  createSignedAuditCheckpoint,
  LocalFileAuditAnchorSink,
  verifyAllAuditShards,
} from "@/server/audit/log";
import {
  dispatchOutboxEntry,
  enqueueEmailInTransaction,
  LocalOutboxMailTransport,
  renderAuthEmailTemplate,
  sweepPendingOutbox,
} from "@/server/mail/outbox";
import { buildAuditVerifyKeyRing } from "@/server/security/audit-signer";
import { LocalKmsProvider } from "@/server/security/kms";
import { FakeFirestore } from "../helpers/fake-firestore";

function makeTestKeys() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  const privatePem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const publicPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  return {
    privatePem,
    publicPem,
    keyRing: buildAuditVerifyKeyRing(publicPem),
  };
}

function makeTestKms() {
  return new LocalKmsProvider({
    masterKeyHex: "a1".repeat(32),
    hkdfSaltHex: "b2".repeat(32),
    env: { NODE_ENV: "test" },
  });
}

describe("16-Shard Transactional ECDSA Audit Log & Anchor Sink (ADR-03)", () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const dir of tempDirs.splice(0)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("chains per-shard entries, ECDSA-signs critical events only, creates anchored checkpoints, and verifies all 16 shards", async () => {
    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    const { privatePem, keyRing } = makeTestKeys();

    // Critical event -> MUST be ECDSA signed
    const e1 = await appendAuditLog(
      {
        eventType: "auth.mfa.totp_enabled",
        actorUid: "uid-alice",
        targetType: "user",
        targetId: "uid-alice",
        outcome: "success",
        ipHash: "1".repeat(64),
        userAgentSummary: "Chrome / Windows",
        requestId: "req-1",
        metadata: { method: "totp" },
      },
      { db, signingPrivateKeyPem: privatePem },
    );

    // Non-critical event on same actor -> same shard, seq 2, prevHash === e1.entryHash, unsigned
    const e2 = await appendAuditLog(
      {
        eventType: "auth.login.success",
        actorUid: "uid-alice",
        targetType: "session",
        targetId: "sid-1",
        outcome: "success",
        ipHash: "1".repeat(64),
        userAgentSummary: "Chrome / Windows",
        requestId: "req-2",
        metadata: { familyId: "fam-1" },
      },
      { db, signingPrivateKeyPem: privatePem },
    );

    // Anonymous critical event -> shard chosen by ipHash + requestId
    const e3 = await appendAuditLog(
      {
        eventType: "auth.refresh.replay_detected",
        actorUid: null,
        targetType: "session_family",
        targetId: "fam-stolen",
        outcome: "denied",
        ipHash: "2".repeat(64),
        userAgentSummary: "curl/8.0",
        requestId: "req-3",
        metadata: { reason: "reused_after_grace" },
      },
      { db, signingPrivateKeyPem: privatePem },
    );

    expect(e1.seq).toBe(1);
    expect(e1.signature).toBeDefined();
    expect(e1.keyVersion).toMatch(/^ec-p256-/);
    expect(e2.shard).toBe(e1.shard);
    expect(e2.seq).toBe(2);
    expect(e2.prevHash).toBe(e1.entryHash);
    expect(e2.signature).toBeUndefined();
    expect(e3.signature).toBeDefined();

    // Verify all 16 shards pass full integrity check
    const verification = await verifyAllAuditShards({ db, keyRing });
    expect(verification.valid).toBe(true);
    expect(verification.totalChecked).toBe(3);

    // Create signed root checkpoint + external local anchor sink
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sd-audit-"));
    tempDirs.push(tmpDir);
    const anchorFile = path.join(tmpDir, "checkpoints.jsonl");
    const sink = new LocalFileAuditAnchorSink(anchorFile);

    const cp = await createSignedAuditCheckpoint({
      db,
      signingPrivateKeyPem: privatePem,
      anchorSink: sink,
    });

    expect(cp.anchoredExternally).toBe(true);
    expect(cp.signature).toBeDefined();
    expect(fs.existsSync(anchorFile)).toBe(true);
    const lines = fs.readFileSync(anchorFile, "utf8").trim().split("\n");
    expect(lines).toHaveLength(1);
    expect(JSON.parse(lines[0] as string).rootHash).toBe(cp.rootHash);

    // Tamper with stored audit log metadata -> verifyAllAuditShards MUST fail closed
    const logsCol = fake.store.get("audit_logs");
    const docKey = `s${e1.shard}_1`;
    const tampered = logsCol?.get(docKey);
    expect(tampered).toBeDefined();
    if (tampered) {
      tampered.metadata = { method: "tampered" };
    }
    const afterTamper = await verifyAllAuditShards({ db, keyRing });
    expect(afterTamper.valid).toBe(false);
    expect(afterTamper.failedShards).toHaveLength(1);
    expect(afterTamper.failedShards[0]?.shard).toBe(e1.shard);
  });
});

describe("Transactional Encrypted Email Outbox & Restart Sweep (Global Constraint #4 & #6)", () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const dir of tempDirs.splice(0)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("encrypts email payload in caller transaction, dispatches to local JSONL outside webroot, and sweeps unsent rows idempotently", async () => {
    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    const kms = makeTestKms();
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sd-mail-"));
    tempDirs.push(tmpDir);
    const outboxJsonl = path.join(tmpDir, "outbox.jsonl");
    const transport = new LocalOutboxMailTransport(outboxJsonl);

    // 1. Enqueue atomically inside a transaction (simulating signup/reset)
    const outboxId1 = await db.runTransaction(async (tx) => {
      return enqueueEmailInTransaction(tx, db, kms, {
        toEmail: "alice@sentineldesk.local",
        template: "password_changed_alert",
        locale: "en",
        payload: {
          verifyUrl: "http://localhost:3000/en/auth/verify-email?token=tok_secret_123",
          displayName: "Alice <script>alert(1)</script>",
        },
      });
    });

    // Verify stored payload in Firestore is envelope-encrypted (no plaintext token in DB!)
    const storedDoc = fake.store.get("email_outbox")?.get(outboxId1);
    expect(storedDoc).toBeDefined();
    expect(storedDoc?.status).toBe("pending");
    expect(JSON.stringify(storedDoc)).not.toContain("tok_secret_123");

    // 2. Dispatch entry #1 directly -> delivered once, idempotent on second call
    const firstSend = await dispatchOutboxEntry(outboxId1, {
      db,
      kms,
      transport,
      fromEmail: "security@sentineldesk.local",
    });
    expect(firstSend.status).toBe("sent");

    const duplicateSend = await dispatchOutboxEntry(outboxId1, {
      db,
      kms,
      transport,
      fromEmail: "security@sentineldesk.local",
    });
    expect(duplicateSend.status).toBe("already_sent");

    // 3. Simulate a second queued email left pending after process crash -> sweep recovers it!
    const outboxId2 = await db.runTransaction(async (tx) => {
      return enqueueEmailInTransaction(tx, db, kms, {
        toEmail: "bob@sentineldesk.local",
        template: "reset_password",
        locale: "th",
        payload: {
          resetUrl: "http://localhost:3000/th/auth/reset-password?token=reset_tok_456",
        },
      });
    });

    const sweep = await sweepPendingOutbox({
      db,
      kms,
      transport,
      fromEmail: "security@sentineldesk.local",
    });
    expect(sweep.dispatched).toBe(1);
    expect(sweep.failed).toBe(0);

    const lines = fs
      .readFileSync(outboxJsonl, "utf8")
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);
    expect(lines).toHaveLength(2);
    expect(lines[0]?.outboxId).toBe(outboxId1);
    expect(lines[1]?.outboxId).toBe(outboxId2);
    // Verify HTML escaping of displayName in rendered email body
    expect(String(lines[0]?.html)).not.toContain("<script>");
    expect(String(lines[0]?.html)).toContain("&lt;script&gt;");
  });

  it("renders escaped EN and TH templates for all auth email events", () => {
    const enReset = renderAuthEmailTemplate("reset_password", "en", {
      resetUrl: "http://localhost:3000/en/auth/reset-password?token=abc",
    });
    expect(enReset.subject).toContain("SentinelDesk");
    expect(enReset.html).toContain("http://localhost:3000/en/auth/reset-password?token=abc");

    const thAlert = renderAuthEmailTemplate("password_changed_alert", "th", {
      displayName: 'Bob "Admin"',
    });
    expect(thAlert.subject).toContain("SentinelDesk");
    expect(thAlert.html).toContain("&quot;Admin&quot;");
  });
});

describe("FakeFirestore Fidelity Guardrails (B0)", () => {
  it("preserves Firestore Timestamp prototype across set/get and compares Timestamps in queries", async () => {
    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    const t1 = Timestamp.fromMillis(Date.UTC(2026, 11, 7, 12, 0, 0));
    const t2 = Timestamp.fromMillis(Date.UTC(2026, 11, 7, 13, 0, 0));

    await db.collection("ttl_test").doc("a").set({ ttlAt: t1 });
    await db.collection("ttl_test").doc("b").set({ ttlAt: t2 });

    const snap = await db.collection("ttl_test").doc("a").get();
    const stored = snap.data() as { ttlAt: unknown };
    expect(stored.ttlAt).toBeInstanceOf(Timestamp);
    expect((stored.ttlAt as Timestamp).toMillis()).toBe(t1.toMillis());

    const querySnap = await db.collection("ttl_test").where("ttlAt", "<", t2).get();
    expect(querySnap.docs.map((d) => d.id)).toEqual(["a"]);
  });

  it("rejects tx.get after any write (Firestore reads-before-writes rule) and rejects slash doc IDs", async () => {
    const fake = new FakeFirestore();
    const db = fake.asFirestore();

    expect(() => db.collection("sessions").doc("a/b")).toThrow();
    expect(() => db.collection("sessions").doc("..")).toThrow();

    await expect(
      db.runTransaction(async (tx) => {
        const refA = db.collection("items").doc("a");
        const refB = db.collection("items").doc("b");
        tx.set(refA, { ok: true });
        await tx.get(refB);
      }),
    ).rejects.toThrow(/reads.*before.*writes/i);
  });

  it("supports retryTransactionsOnce to expose non-idempotent side effects inside tx callbacks", async () => {
    const fake = new FakeFirestore({ retryTransactionsOnce: true });
    const db = fake.asFirestore();
    let calls = 0;

    const out = await db.runTransaction(async (tx) => {
      calls += 1;
      const ref = db.collection("retry_probe").doc("doc1");
      await tx.get(ref);
      tx.set(ref, { attempt: calls });
      return calls;
    });

    expect(calls).toBe(2);
    expect(out).toBe(2);
    const stored = (await db.collection("retry_probe").doc("doc1").get()).data();
    expect(stored?.attempt).toBe(2);
  });
});
