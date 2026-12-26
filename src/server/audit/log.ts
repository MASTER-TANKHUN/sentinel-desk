import "server-only";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import type { Firestore, Timestamp, Transaction } from "firebase-admin/firestore";
import { getServerEnv, isRealProductionRuntime, parseAuditAnchorServiceAccount } from "@/env";
import { getAdminDb, ttlAtFromMs } from "@/server/firebase/admin";
import {
  AUDIT_GENESIS_HASH,
  AUDIT_SHARD_COUNT,
  canonicalJson,
  computeAuditEntryHash,
  isCriticalAuditEvent,
  type SignedAuditEntry,
  selectAuditShard,
  signAuditHash,
  verifyAuditHashSignature,
  verifyAuditShardChain,
} from "@/server/security/audit-signer";
import { getSecurityLogger } from "@/server/security/logger";
import { getAuditKeyRing } from "@/server/security/runtime";
import { GcsWormAuditAnchorSink } from "./gcs-anchor";

export const AUDIT_RETENTION_DAYS = 180;
export const AUDIT_OUTBOX_COMMITTED_TTL_DAYS = 7;
export const AUDIT_OUTBOX_MAX_ATTEMPTS = 3;
const DAY_MS = 24 * 60 * 60 * 1000;
const AUDIT_VERIFY_PAGE_SIZE = 500;
// 2 writes per row + 1 head write: far below the 500-write transaction cap
const AUDIT_DRAIN_BATCH_SIZE = 100;
const AUDIT_DRAIN_MAX_ROUNDS = 50;
const AUDIT_SWEEP_BUDGET_MS = 45_000;
const SHARD_QUEUE_MAX_WAIT_MS = 10_000;
const CHECKPOINT_PAGE_SIZE = 100;
// Older checkpoints attest only rows that TTL already deleted; the extra week covers late TTL deletes
const CHECKPOINT_LOOKBACK_DAYS = AUDIT_RETENTION_DAYS + 7;

export interface AppendAuditLogInput {
  eventType: string;
  actorUid: string | null;
  targetType: string;
  targetId: string;
  outcome: "success" | "failure" | "denied";
  ipHash: string;
  userAgentSummary: string;
  requestId: string;
  metadata?: Record<string, unknown>;
}

export interface AuditLogDeps {
  db?: Firestore;
  signingPrivateKeyPem?: string;
  now?: () => Date;
}

export interface AuditOutboxDoc {
  outboxId: string;
  shard: number;
  payload: AppendAuditLogInput;
  createdAt: string;
  status: "pending" | "committed" | "dead_letter";
  attempts?: number;
  deadLetteredAt?: string;
  committedShard?: number;
  committedSeq?: number;
  committedAt?: string;
  ttlAt?: Timestamp;
}

export interface AuditCheckpointShardHead {
  lastSeq: number;
  lastHash: string;
  lastCreatedAt?: string;
  firstCreatedAt?: string;
}

export interface AuditCheckpointRecord {
  checkpointId: string;
  checkpointVersion?: 2;
  shardHeads: Record<string, AuditCheckpointShardHead>;
  rootHash: string;
  signature: string;
  keyVersion: string;
  anchoredExternally: boolean;
  createdAt: string;
}

export interface AuditAnchorSink {
  anchor(checkpoint: AuditCheckpointRecord): Promise<boolean>;
}

export class LocalFileAuditAnchorSink implements AuditAnchorSink {
  private readonly filePath: string;

  constructor(filePath = path.resolve(process.cwd(), ".local-audit", "checkpoints.jsonl")) {
    this.filePath = filePath;
  }

  async anchor(checkpoint: AuditCheckpointRecord): Promise<boolean> {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- server-configured local anchor file path
    await fs.mkdir(path.dirname(this.filePath), { recursive: true });
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- server-configured local anchor file path
    await fs.appendFile(this.filePath, `${JSON.stringify(checkpoint)}\n`, "utf8");
    return true;
  }
}

const shardQueues = new WeakMap<Firestore, Map<number, Promise<unknown>>>();

/**
 * Runs head-document transactions of one shard one after another inside this process. All events of an
 * actor share a head, so parallel requests would otherwise abort each other until every retry is spent.
 * Other instances are still arbitrated by Firestore; a stuck predecessor delays the queue 10 s at most.
 */
function runOnShard<T>(db: Firestore, shard: number, work: () => Promise<T>): Promise<T> {
  let queues = shardQueues.get(db);
  if (!queues) {
    queues = new Map();
    shardQueues.set(db, queues);
  }
  const previous = queues.get(shard);
  let turn: Promise<T>;
  if (previous) {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const maxWait = new Promise<void>((resolve) => {
      timer = setTimeout(resolve, SHARD_QUEUE_MAX_WAIT_MS);
      timer.unref();
    });
    const clearTimer = () => {
      if (timer !== undefined) {
        clearTimeout(timer);
        timer = undefined;
      }
    };
    turn = Promise.race([previous, maxWait]).finally(clearTimer).then(work);
  } else {
    turn = work();
  }
  const settled = turn.then(
    () => undefined,
    () => undefined,
  );
  queues.set(shard, settled);
  void settled.then(() => {
    if (queues.get(shard) === settled) {
      queues.delete(shard);
    }
  });
  return turn;
}

function buildSignedAuditEntry(params: {
  shard: number;
  seq: number;
  prevHash: string;
  input: AppendAuditLogInput;
  createdAt: string;
  signingKeyPem: string;
}): SignedAuditEntry {
  const payload = {
    shard: params.shard,
    seq: params.seq,
    prevHash: params.prevHash,
    eventType: params.input.eventType,
    actorUid: params.input.actorUid,
    targetType: params.input.targetType,
    targetId: params.input.targetId,
    outcome: params.input.outcome,
    ipHash: params.input.ipHash,
    userAgentSummary: params.input.userAgentSummary,
    requestId: params.input.requestId,
    createdAt: params.createdAt,
    metadata: params.input.metadata ?? {},
  };

  const entryHash = computeAuditEntryHash(payload);
  const entry: SignedAuditEntry = {
    ...payload,
    entryHash,
  };

  if (isCriticalAuditEvent(params.input.eventType)) {
    const signed = signAuditHash(entryHash, params.signingKeyPem, "entry");
    entry.signature = signed.signature;
    entry.keyVersion = signed.keyVersion;
  }

  return entry;
}

export async function appendAuditLog(
  input: AppendAuditLogInput,
  deps: AuditLogDeps = {},
): Promise<SignedAuditEntry> {
  const db = deps.db ?? getAdminDb();
  const signingKeyPem = deps.signingPrivateKeyPem ?? getServerEnv().AUDIT_SIGNING_PRIVATE_KEY_PEM;
  const nowDate = (deps.now ?? (() => new Date()))();
  const desiredMs = nowDate.getTime();

  const shard = selectAuditShard({
    actorUid: input.actorUid,
    ipHash: input.ipHash,
    requestId: input.requestId,
  });

  const headRef = db.collection("audit_heads").doc(`shard_${shard}`);

  return runOnShard(db, shard, () =>
    db.runTransaction(async (tx) => {
      const headSnap = await tx.get(headRef);
      const headData = headSnap.exists
        ? (headSnap.data() as {
            lastSeq?: number;
            lastHash?: string;
            lastCreatedAt?: string;
            firstCreatedAt?: string;
          })
        : undefined;

      // Breaker #1 (M13): Enforce monotonic per-shard timestamps across sync/outbox races & clock skew
      const prevCreatedMs = headData?.lastCreatedAt ? Date.parse(headData.lastCreatedAt) : 0;
      const effectiveMs = Math.max(desiredMs, Number.isFinite(prevCreatedMs) ? prevCreatedMs : 0);
      const createdAt = new Date(effectiveMs).toISOString();
      const expiresAtMs = effectiveMs + AUDIT_RETENTION_DAYS * DAY_MS;
      const expiresAt = new Date(expiresAtMs).toISOString();

      const seq = (headData?.lastSeq ?? 0) + 1;
      const prevHash = headData?.lastHash ?? AUDIT_GENESIS_HASH;
      const firstCreatedAt = headData?.firstCreatedAt ?? (seq === 1 ? createdAt : undefined);
      const entry = buildSignedAuditEntry({
        shard,
        seq,
        prevHash,
        input,
        createdAt,
        signingKeyPem,
      });

      const logRef = db.collection("audit_logs").doc(`s${shard}_${seq}`);
      tx.create(logRef, {
        ...entry,
        expiresAt,
        ttlAt: ttlAtFromMs(expiresAtMs),
      });
      tx.set(headRef, {
        shard,
        lastSeq: seq,
        lastHash: entry.entryHash,
        ...(firstCreatedAt ? { firstCreatedAt } : {}),
        lastCreatedAt: createdAt,
        updatedAt: createdAt,
      });

      return entry;
    }),
  );
}

/**
 * OPUS-15 / M9e (D6 = B'): Atomically enqueues an audit event inside the caller's business
 * transaction without locking any shared `audit_heads/shard_{0..15}` document.
 * Pending rows carry NO `ttlAt` so TTL can never purge an undrained audit event.
 */
export function enqueueAuditOutboxInTransaction(
  tx: Transaction,
  db: Firestore,
  input: AppendAuditLogInput,
  nowMs = Date.now(),
): string {
  const outboxId = `aud_${crypto.randomUUID()}`;
  const shard = selectAuditShard({
    actorUid: input.actorUid,
    ipHash: input.ipHash,
    requestId: input.requestId,
  });

  const doc: AuditOutboxDoc = {
    outboxId,
    shard,
    payload: {
      ...input,
      metadata: input.metadata ?? {},
    },
    createdAt: new Date(nowMs).toISOString(),
    status: "pending",
  };
  tx.create(db.collection("audit_outbox").doc(outboxId), doc);
  return outboxId;
}

function isValidShard(shard: unknown): shard is number {
  return (
    typeof shard === "number" && Number.isInteger(shard) && shard >= 0 && shard < AUDIT_SHARD_COUNT
  );
}

interface ShardBatchResult {
  committed: Map<string, SignedAuditEntry>;
  failures: Map<string, unknown>;
  /** Rows another instance committed between our query and our transaction. */
  skipped: number;
  /** Poison rows quarantined to dead_letter in this transaction after hitting max attempts. */
  deadLettered: number;
}

/**
 * Commits the oldest pending rows of one shard in a single transaction: `audit_logs/s{k}_{seq}` and
 * `audit_outbox/{id}.status="committed"` per row, `audit_heads/shard_{k}` once. A burst therefore costs
 * one head update per batch instead of one per event. Rows that cannot be built stay pending and never
 * block the rows behind them.
 */
async function commitShardBatch(
  db: Firestore,
  shard: number,
  signingKeyPem: string,
  now: () => Date,
  batchSize: number,
): Promise<ShardBatchResult> {
  const headRef = db.collection("audit_heads").doc(`shard_${shard}`);
  // Matches firestore.indexes.json: audit_outbox(status ASC, shard ASC, createdAt ASC)
  // Deliberately outside the transaction: a query inside it would lock this index range, and every business
  // transaction that enqueues an event for this shard would have to wait for the drain.
  const candidates = await db
    .collection("audit_outbox")
    .where("status", "==", "pending")
    .where("shard", "==", shard)
    .orderBy("createdAt", "asc")
    .limit(batchSize)
    .get();
  if (candidates.empty) {
    return { committed: new Map(), failures: new Map(), skipped: 0, deadLettered: 0 };
  }

  return db.runTransaction(async (tx) => {
    const result: ShardBatchResult = {
      committed: new Map(),
      failures: new Map(),
      skipped: 0,
      deadLettered: 0,
    };
    const [headSnap, ...rowSnaps] = await tx.getAll(headRef, ...candidates.docs.map((d) => d.ref));
    const headData = headSnap?.data() as
      | { lastSeq?: number; lastHash?: string; lastCreatedAt?: string; firstCreatedAt?: string }
      | undefined;

    let seq = headData?.lastSeq ?? 0;
    let lastHash = headData?.lastHash ?? AUDIT_GENESIS_HASH;
    const headCreatedMs = headData?.lastCreatedAt ? Date.parse(headData.lastCreatedAt) : 0;
    let lastCreatedMs = Number.isFinite(headCreatedMs) ? headCreatedMs : 0;
    let firstCreatedAt = headData?.firstCreatedAt;
    const nowDate = now();
    const nowMs = nowDate.getTime();
    const nowIso = nowDate.toISOString();

    for (const doc of rowSnaps) {
      const outbox = doc.data() as AuditOutboxDoc | undefined;
      if (outbox?.status !== "pending") {
        result.skipped += 1;
        continue;
      }
      const eventMs = Date.parse(outbox.createdAt);
      const desiredMs = Number.isFinite(eventMs) ? eventMs : nowMs;
      const clampedMs = Math.max(desiredMs, lastCreatedMs);
      const createdAt = new Date(clampedMs).toISOString();

      let entry: SignedAuditEntry;
      try {
        entry = buildSignedAuditEntry({
          shard,
          seq: seq + 1,
          prevHash: lastHash,
          input:
            clampedMs > desiredMs
              ? {
                  ...outbox.payload,
                  metadata: { ...(outbox.payload.metadata ?? {}), queuedAt: outbox.createdAt },
                }
              : outbox.payload,
          createdAt,
          signingKeyPem,
        });
      } catch (err) {
        // M14 #14: Quarantine poison rows after AUDIT_OUTBOX_MAX_ATTEMPTS so they never starve a shard forever
        const nextAttempts = (outbox.attempts ?? 0) + 1;
        if (nextAttempts >= AUDIT_OUTBOX_MAX_ATTEMPTS) {
          tx.update(doc.ref, {
            status: "dead_letter",
            attempts: nextAttempts,
            deadLetteredAt: nowIso,
            ttlAt: ttlAtFromMs(nowMs + AUDIT_OUTBOX_COMMITTED_TTL_DAYS * DAY_MS),
          });
          result.deadLettered += 1;
          getSecurityLogger().error(
            { err, outboxId: doc.id, shard, attempts: nextAttempts },
            "audit_outbox_dead_letter",
          );
        } else {
          tx.update(doc.ref, { attempts: nextAttempts });
        }
        result.failures.set(doc.id, err);
        continue;
      }

      seq = entry.seq;
      lastHash = entry.entryHash;
      lastCreatedMs = clampedMs;
      if (!firstCreatedAt && seq === 1) {
        firstCreatedAt = entry.createdAt;
      }
      const expiresAtMs = clampedMs + AUDIT_RETENTION_DAYS * DAY_MS;
      tx.create(db.collection("audit_logs").doc(`s${shard}_${seq}`), {
        ...entry,
        expiresAt: new Date(expiresAtMs).toISOString(),
        ttlAt: ttlAtFromMs(expiresAtMs),
      });
      tx.update(doc.ref, {
        status: "committed",
        committedShard: shard,
        committedSeq: seq,
        committedAt: nowIso,
        ttlAt: ttlAtFromMs(nowMs + AUDIT_OUTBOX_COMMITTED_TTL_DAYS * DAY_MS),
      });
      result.committed.set(doc.id, entry);
    }

    if (result.committed.size > 0) {
      tx.set(headRef, {
        shard,
        lastSeq: seq,
        lastHash,
        ...(firstCreatedAt ? { firstCreatedAt } : {}),
        lastCreatedAt: new Date(lastCreatedMs).toISOString(),
        updatedAt: nowIso,
      });
    }
    return result;
  });
}

/**
 * OPUS-15 / M9e (D6 = B'): Commits one `audit_outbox` row, together with everything queued before it on
 * the same shard. Idempotent under concurrent `after()` + Cron races.
 */
export async function drainAuditOutboxEntry(
  outboxId: string,
  deps: AuditLogDeps = {},
): Promise<{
  status: "committed" | "already_committed" | "dead_letter" | "not_found";
  entry?: SignedAuditEntry;
}> {
  const db = deps.db ?? getAdminDb();
  const signingKeyPem = deps.signingPrivateKeyPem ?? getServerEnv().AUDIT_SIGNING_PRIVATE_KEY_PEM;
  const now = deps.now ?? (() => new Date());
  const outboxRef = db.collection("audit_outbox").doc(outboxId);

  const row = (await outboxRef.get()).data() as AuditOutboxDoc | undefined;
  if (!row) {
    return { status: "not_found" };
  }
  if (row.status === "committed") {
    return { status: "already_committed" };
  }
  if (row.status === "dead_letter") {
    return { status: "dead_letter" };
  }
  let shard = row.shard;
  if (!isValidShard(shard)) {
    shard = selectAuditShard({
      actorUid: row.payload.actorUid,
      ipHash: row.payload.ipHash,
      requestId: row.payload.requestId,
    });
    await outboxRef.update({ shard });
  }

  return runOnShard(db, shard, async () => {
    for (let round = 0; round < AUDIT_DRAIN_MAX_ROUNDS; round++) {
      // The previous holder of this shard usually committed this row already
      const current = (await outboxRef.get()).data() as AuditOutboxDoc | undefined;
      if (current?.status !== "pending") {
        if (!current) {
          return { status: "not_found" as const };
        }
        return {
          status:
            current.status === "dead_letter"
              ? ("dead_letter" as const)
              : ("already_committed" as const),
        };
      }
      const batch = await commitShardBatch(db, shard, signingKeyPem, now, AUDIT_DRAIN_BATCH_SIZE);
      const entry = batch.committed.get(outboxId);
      if (entry) {
        return { status: "committed" as const, entry };
      }
      if (batch.failures.has(outboxId)) {
        throw batch.failures.get(outboxId);
      }
      if (batch.committed.size + batch.skipped + batch.deadLettered === 0) {
        break;
      }
    }
    throw new Error("Audit outbox row is still queued behind its shard backlog.");
  });
}

/** Cron fallback: empties every shard, 16 lanes in parallel, instead of a fixed number of rows per run. */
export async function sweepPendingAuditOutbox(
  deps: AuditLogDeps & { batchSize?: number; maxDurationMs?: number } = {},
): Promise<{ committed: number; failed: number }> {
  const db = deps.db ?? getAdminDb();
  const batchSize = deps.batchSize ?? AUDIT_DRAIN_BATCH_SIZE;
  const signingKeyPem = deps.signingPrivateKeyPem ?? getServerEnv().AUDIT_SIGNING_PRIVATE_KEY_PEM;
  const now = deps.now ?? (() => new Date());
  const budgetMs =
    deps.maxDurationMs && Number.isFinite(deps.maxDurationMs) && deps.maxDurationMs > 0
      ? deps.maxDurationMs
      : AUDIT_SWEEP_BUDGET_MS;
  const deadline = performance.now() + budgetMs;

  let committed = 0;
  let failed = 0;

  const sweepShard = async (shard: number): Promise<void> => {
    const seenFailed = new Set<string>();
    try {
      while (performance.now() < deadline) {
        const batch = await runOnShard(db, shard, () =>
          commitShardBatch(db, shard, signingKeyPem, now, batchSize),
        );
        committed += batch.committed.size;
        for (const [outboxId, err] of batch.failures) {
          if (!seenFailed.has(outboxId)) {
            seenFailed.add(outboxId);
            getSecurityLogger().error({ err, outboxId }, "audit_outbox_drain_failed");
          }
        }
        const progress = batch.committed.size + batch.skipped + batch.deadLettered;
        if (progress + batch.failures.size - batch.deadLettered < batchSize || progress === 0) {
          return;
        }
      }
    } catch (err) {
      failed += 1;
      getSecurityLogger().error({ err, shard }, "audit_outbox_drain_failed");
    } finally {
      failed += seenFailed.size;
    }
  };
  await Promise.all(Array.from({ length: AUDIT_SHARD_COUNT }, (_, shard) => sweepShard(shard)));

  // Rows whose stored shard is unusable are invisible to the per-shard queries: repair and commit them
  const leftovers = await db
    .collection("audit_outbox")
    .where("status", "==", "pending")
    .orderBy("createdAt", "asc")
    .limit(batchSize)
    .get();
  for (const doc of leftovers.docs) {
    if (performance.now() >= deadline) {
      break;
    }
    if (isValidShard((doc.data() as AuditOutboxDoc).shard)) {
      continue;
    }
    try {
      const res = await drainAuditOutboxEntry(doc.id, deps);
      if (res.status === "committed") {
        committed += 1;
      } else if (res.status === "dead_letter") {
        failed += 1;
      }
    } catch (err) {
      failed += 1;
      getSecurityLogger().error({ err, outboxId: doc.id }, "audit_outbox_drain_failed");
    }
  }

  return { committed, failed };
}

let cachedGcsAnchorKey: string | null = null;
let cachedGcsAnchorSink: GcsWormAuditAnchorSink | null = null;

function resolveDefaultAuditAnchorSink(): AuditAnchorSink | null {
  try {
    const env = getServerEnv();
    if (env.AUDIT_ANCHOR_GCS_BUCKET && env.AUDIT_ANCHOR_SERVICE_ACCOUNT_JSON) {
      const saDigest = crypto
        .createHash("sha256")
        .update(env.AUDIT_ANCHOR_SERVICE_ACCOUNT_JSON, "utf8")
        .digest("hex");
      const cacheKey = `${env.AUDIT_ANCHOR_GCS_BUCKET}:${env.AUDIT_ANCHOR_GCS_PREFIX}:${saDigest}`;
      if (cachedGcsAnchorSink && cachedGcsAnchorKey === cacheKey) {
        return cachedGcsAnchorSink;
      }
      const serviceAccount = parseAuditAnchorServiceAccount(
        env.AUDIT_ANCHOR_SERVICE_ACCOUNT_JSON,
        env.GCP_SERVICE_ACCOUNT_JSON,
      );
      if (serviceAccount) {
        cachedGcsAnchorSink = new GcsWormAuditAnchorSink({
          bucket: env.AUDIT_ANCHOR_GCS_BUCKET,
          prefix: env.AUDIT_ANCHOR_GCS_PREFIX,
          serviceAccount,
        });
        cachedGcsAnchorKey = cacheKey;
        return cachedGcsAnchorSink;
      }
    }
  } catch {
    // Tests running without full process.env fall through to local/null default
  }

  // BUG-04: Never report ephemeral local disk as "anchoredExternally: true" on non-Vercel production hosts
  return !isRealProductionRuntime() ? new LocalFileAuditAnchorSink() : null;
}

export async function createSignedAuditCheckpoint(
  deps: {
    db?: Firestore;
    signingPrivateKeyPem?: string;
    anchorSink?: AuditAnchorSink | null;
    now?: () => Date;
  } = {},
): Promise<AuditCheckpointRecord> {
  const db = deps.db ?? getAdminDb();
  const signingKeyPem = deps.signingPrivateKeyPem ?? getServerEnv().AUDIT_SIGNING_PRIVATE_KEY_PEM;
  const nowDate = (deps.now ?? (() => new Date()))();
  const createdAt = nowDate.toISOString();

  const shardHeads: Record<string, AuditCheckpointShardHead> = {};
  const snaps = await Promise.all(
    Array.from({ length: AUDIT_SHARD_COUNT }, (_, shard) =>
      db.collection("audit_heads").doc(`shard_${shard}`).get(),
    ),
  );

  for (let shard = 0; shard < AUDIT_SHARD_COUNT; shard++) {
    const snap = snaps.at(shard);
    const data = snap?.exists
      ? (snap.data() as {
          lastSeq?: number;
          lastHash?: string;
          lastCreatedAt?: string;
          firstCreatedAt?: string;
        })
      : undefined;
    shardHeads[`shard_${shard}`] = {
      lastSeq: data?.lastSeq ?? 0,
      lastHash: data?.lastHash ?? AUDIT_GENESIS_HASH,
      ...(data?.lastCreatedAt ? { lastCreatedAt: data.lastCreatedAt } : {}),
      ...(data?.firstCreatedAt ? { firstCreatedAt: data.firstCreatedAt } : {}),
    };
  }

  // RT1-03: v2 checkpoint binds `createdAt` + per-shard entry timestamps into the ECDSA-signed rootHash
  const rootHash = crypto
    .createHash("sha256")
    .update(canonicalJson({ checkpointVersion: 2, createdAt, shardHeads }), "utf8")
    .digest("hex");
  const { signature, keyVersion } = signAuditHash(rootHash, signingKeyPem, "checkpoint");
  const checkpointId = `cp_${nowDate.getTime()}_${crypto.randomBytes(6).toString("hex")}`;

  const record: AuditCheckpointRecord = {
    checkpointId,
    checkpointVersion: 2,
    shardHeads,
    rootHash,
    signature,
    keyVersion,
    anchoredExternally: false,
    createdAt,
  };

  // Prefer configured isolated GCS WORM bucket; fall back to local JSONL file outside Vercel
  const effectiveSink =
    deps.anchorSink !== undefined ? deps.anchorSink : resolveDefaultAuditAnchorSink();

  if (effectiveSink) {
    try {
      record.anchoredExternally = Boolean(await effectiveSink.anchor(record));
    } catch (err) {
      // External sink failure must NEVER prevent persisting the in-system signed checkpoint
      record.anchoredExternally = false;
      getSecurityLogger().warn(
        {
          errName: err instanceof Error ? err.name : "UnknownError",
          checkpointId,
        },
        "audit_checkpoint_external_anchor_failed",
      );
    }
  }

  const batch = db.batch();
  batch.set(db.collection("audit_checkpoints").doc(checkpointId), record);
  batch.set(db.collection("audit_checkpoint_heads").doc("latest"), record);
  await batch.commit();
  return record;
}

interface FailedShard {
  shard: number;
  failedIndex: number;
  reason: string;
}

/** What a verified row leaves behind for checking the row after it. */
type RowMark = Pick<SignedAuditEntry, "seq" | "entryHash" | "createdAt">;

interface ShardPass {
  /** Head and newest checkpoint when the pass began: fixed, so a later rewind cannot shorten the job. */
  headSeq: number;
  headHash: string;
  checkpoint: AuditCheckpointShardHead | null;
  firstPreSeq: number | null;
  lastPre: RowMark | null;
  lastPost: RowMark | null;
  checked: number;
  done: boolean;
}

/**
 * A pass that ran out of time. It decides which rows are skipped next time, so whoever carries it between
 * calls must seal it, and it must not be stored where someone who can edit the log can put an old one back.
 */
export interface AuditVerifyPass {
  startedAt: string;
  shards: ShardPass[];
  failedShards: FailedShard[];
}

export interface VerifyAllShardsResult {
  /** True only when every row was checked and none failed. */
  valid: boolean;
  totalChecked: number;
  failedShards: FailedShard[];
  /** Present when time ran out before the last row. */
  resume?: AuditVerifyPass;
}

function isValidSignedCheckpoint(
  cp: AuditCheckpointRecord,
  keyRing: ReadonlyMap<string, crypto.KeyObject>,
): boolean {
  if (!cp || typeof cp !== "object" || !cp.shardHeads) {
    return false;
  }
  const canonicalPayload =
    cp.checkpointVersion === 2
      ? canonicalJson({
          checkpointVersion: 2,
          createdAt: cp.createdAt,
          shardHeads: cp.shardHeads,
        })
      : canonicalJson(cp.shardHeads);
  const expectedRoot = crypto.createHash("sha256").update(canonicalPayload, "utf8").digest("hex");
  return (
    expectedRoot === cp.rootHash &&
    verifyAuditHashSignature(cp.rootHash, cp.signature, cp.keyVersion, keyRing, "checkpoint")
  );
}

const LOWERCASE_SHA256_HEX_RE = /^[0-9a-f]{64}$/;

async function loadVerifiedCheckpoints(
  db: Firestore,
  keyRing: ReadonlyMap<string, crypto.KeyObject>,
  nowMs: number,
): Promise<{ checkpoints: AuditCheckpointRecord[]; tamperedCheckpointIds: string[] }> {
  const verifiedById = new Map<string, AuditCheckpointRecord>();
  const tamperedCheckpointIds: string[] = [];

  const latestHeadSnap = await db.collection("audit_checkpoint_heads").doc("latest").get();
  if (latestHeadSnap.exists) {
    const latestCp = latestHeadSnap.data() as AuditCheckpointRecord;
    if (isValidSignedCheckpoint(latestCp, keyRing)) {
      verifiedById.set(latestCp.checkpointId, latestCp);
    } else {
      tamperedCheckpointIds.push("audit_checkpoint_heads/latest");
    }
  }

  const oldestCreatedAt = new Date(nowMs - CHECKPOINT_LOOKBACK_DAYS * DAY_MS).toISOString();
  // Paginate checkpoints using DocumentSnapshot cursors so duplicate createdAt never skips docs (OPUS-03 / DG-H1)
  let lastDoc: FirebaseFirestore.QueryDocumentSnapshot | undefined;
  while (true) {
    let query = db
      .collection("audit_checkpoints")
      .where("createdAt", ">=", oldestCreatedAt)
      .orderBy("createdAt", "desc");
    if (lastDoc !== undefined) {
      query = query.startAfter(lastDoc);
    }
    const snap = await query.limit(CHECKPOINT_PAGE_SIZE).get();
    if (snap.empty) {
      break;
    }
    for (const doc of snap.docs) {
      const cp = doc.data() as AuditCheckpointRecord;
      if (isValidSignedCheckpoint(cp, keyRing)) {
        if (!verifiedById.has(cp.checkpointId)) {
          verifiedById.set(cp.checkpointId, cp);
        }
      } else {
        tamperedCheckpointIds.push(doc.id);
      }
    }
    lastDoc = snap.docs[snap.docs.length - 1];
    if (snap.docs.length < CHECKPOINT_PAGE_SIZE || !lastDoc) {
      break;
    }
  }

  return {
    checkpoints: Array.from(verifiedById.values()),
    tamperedCheckpointIds,
  };
}

function getEffectiveAuditExpiryMs(entry: Pick<SignedAuditEntry, "createdAt">): number {
  const createdMs = Date.parse(entry.createdAt);
  if (!Number.isFinite(createdMs)) {
    return Number.POSITIVE_INFINITY;
  }
  return createdMs + AUDIT_RETENTION_DAYS * DAY_MS;
}

function verifySurvivingPreCheckpointEntry(params: {
  docId: string;
  entry: SignedAuditEntry;
  shard: number;
  attestedHashes: ReadonlyMap<number, string>;
  nonExpiredAttestedSeqs: readonly number[];
  earliestNonExpiredSeq: number | null;
  prevEntry: RowMark | null;
  nowMs: number;
  keyRing: ReadonlyMap<string, crypto.KeyObject>;
}): string | null {
  const {
    docId,
    entry,
    shard,
    attestedHashes,
    nonExpiredAttestedSeqs,
    earliestNonExpiredSeq,
    prevEntry,
    nowMs,
    keyRing,
  } = params;
  if (entry.shard !== shard) {
    return "SHARD_MISMATCH";
  }
  if (!Number.isSafeInteger(entry.seq) || entry.seq < 1) {
    return "INVALID_SEQ";
  }
  if (docId !== `s${shard}_${entry.seq}`) {
    return "DOC_ID_MISMATCH";
  }
  if (
    !LOWERCASE_SHA256_HEX_RE.test(entry.prevHash) ||
    !LOWERCASE_SHA256_HEX_RE.test(entry.entryHash)
  ) {
    return "INVALID_HASH_FORMAT";
  }
  if (entry.seq === 1 && entry.prevHash !== AUDIT_GENESIS_HASH) {
    return "BROKEN_HASH_CHAIN";
  }
  if (prevEntry) {
    const prevCreatedMs = Date.parse(prevEntry.createdAt);
    const currCreatedMs = Date.parse(entry.createdAt);
    if (
      Number.isFinite(prevCreatedMs) &&
      Number.isFinite(currCreatedMs) &&
      currCreatedMs < prevCreatedMs
    ) {
      return "NON_MONOTONIC_TIMESTAMP";
    }
    if (entry.seq === prevEntry.seq + 1) {
      if (entry.prevHash !== prevEntry.entryHash) {
        return "BROKEN_HASH_CHAIN";
      }
    } else {
      // SEC-03: A gap MUST NOT skip any non-TTL-expired attested checkpoint entry
      for (const attestedSeq of nonExpiredAttestedSeqs) {
        if (attestedSeq > prevEntry.seq && attestedSeq < entry.seq) {
          return "MISSING_CHECKPOINT_ENTRY";
        }
      }
      // DG-H1 + SEC-03: A gap is illegal if EITHER the left edge is non-expired OR the gap crosses past
      // earliestNonExpiredSeq (prevents keeping one >180d expired row to silently erase up to 180d of live logs)
      if (
        getEffectiveAuditExpiryMs(prevEntry) > nowMs ||
        (earliestNonExpiredSeq !== null && entry.seq > earliestNonExpiredSeq)
      ) {
        return "UNEXPECTED_PRE_CHECKPOINT_GAP";
      }
    }
  }
  let recomputedHash: string;
  try {
    recomputedHash = computeAuditEntryHash({
      shard: entry.shard,
      seq: entry.seq,
      prevHash: entry.prevHash,
      eventType: entry.eventType,
      actorUid: entry.actorUid,
      targetType: entry.targetType,
      targetId: entry.targetId,
      outcome: entry.outcome,
      ipHash: entry.ipHash,
      userAgentSummary: entry.userAgentSummary,
      requestId: entry.requestId,
      createdAt: entry.createdAt,
      metadata: entry.metadata,
    });
  } catch {
    return "INVALID_ENTRY_PAYLOAD";
  }
  if (recomputedHash !== entry.entryHash) {
    return "ENTRY_HASH_MISMATCH";
  }
  const attestedHash = attestedHashes.get(entry.seq);
  if (attestedHash !== undefined && entry.entryHash !== attestedHash) {
    return "CHECKPOINT_HASH_MISMATCH";
  }
  const mustSign = isCriticalAuditEvent(entry.eventType);
  const hasSigField = entry.signature !== undefined || entry.keyVersion !== undefined;
  if (mustSign && !hasSigField) {
    return "MISSING_CRITICAL_SIGNATURE";
  }
  if (mustSign || hasSigField) {
    if (
      !entry.signature ||
      !entry.keyVersion ||
      !verifyAuditHashSignature(entry.entryHash, entry.signature, entry.keyVersion, keyRing)
    ) {
      return "INVALID_CRITICAL_SIGNATURE";
    }
  }
  return null;
}

const toRowMark = ({ seq, entryHash, createdAt }: SignedAuditEntry): RowMark => ({
  seq,
  entryHash,
  createdAt,
});

async function startVerifyPass(
  db: Firestore,
  checkpoints: readonly AuditCheckpointRecord[],
  startedAt: Date,
): Promise<AuditVerifyPass> {
  const heads = await Promise.all(
    Array.from({ length: AUDIT_SHARD_COUNT }, (_, shard) =>
      db.collection("audit_heads").doc(`shard_${shard}`).get(),
    ),
  );
  return {
    startedAt: startedAt.toISOString(),
    failedShards: [],
    shards: heads.map((snap, shard) => {
      const head = snap.data() as { lastSeq?: number; lastHash?: string } | undefined;
      let checkpoint: AuditCheckpointShardHead | null = null;
      for (const cp of checkpoints) {
        const candidate = cp.shardHeads[`shard_${shard}`];
        if (candidate && candidate.lastSeq > (checkpoint?.lastSeq ?? 0)) {
          checkpoint = candidate;
        }
      }
      return {
        headSeq: head?.lastSeq ?? 0,
        headHash: head?.lastHash ?? AUDIT_GENESIS_HASH,
        checkpoint,
        firstPreSeq: null,
        lastPre: null,
        lastPost: null,
        checked: 0,
        done: false,
      };
    }),
  };
}

/** Continues one shard from `start` until its head is reached, a row fails, or the deadline passes. */
async function verifyShard(
  shard: number,
  start: ShardPass,
  ctx: {
    db: Firestore;
    keyRing: ReadonlyMap<string, crypto.KeyObject>;
    checkpoints: readonly AuditCheckpointRecord[];
    pageSize: number;
    nowMs: number;
    deadline: number;
  },
): Promise<{ state: ShardPass; failure?: FailedShard }> {
  const { db, keyRing, pageSize, nowMs } = ctx;
  const { headSeq, headHash, checkpoint } = start;
  const cpSeq = checkpoint?.lastSeq ?? 0;
  const cpHash = checkpoint?.lastHash ?? AUDIT_GENESIS_HASH;
  const retentionMs = AUDIT_RETENTION_DAYS * DAY_MS;
  const state: ShardPass = { ...start };
  const fail = (failedIndex: number, reason: string) => ({
    state: { ...state, done: true },
    failure: { shard, failedIndex, reason },
  });

  // OPUS-03 / M9d / DG-H1 / RT1-03 / SEC-03: Retain EVERY verified checkpoint attestation + non-TTL-expired floor
  const attestedHashes = new Map<number, string>();
  const nonExpiredAttestedSet = new Set<number>();
  let earliestNonExpiredSeq: number | null = null;
  const attestations = [
    checkpoint,
    ...ctx.checkpoints.map((cp) => cp.shardHeads[`shard_${shard}`]),
  ];
  for (const candidate of attestations) {
    // A checkpoint signed after this pass began attests rows the pass does not cover
    if (!candidate || candidate.lastSeq <= 0 || candidate.lastSeq > cpSeq) {
      continue;
    }
    const existingHash = attestedHashes.get(candidate.lastSeq);
    if (existingHash !== undefined && existingHash !== candidate.lastHash) {
      return fail(0, "CONFLICTING_CHECKPOINT_HEADS");
    }
    attestedHashes.set(candidate.lastSeq, candidate.lastHash);
    const firstMs = candidate.firstCreatedAt ? Date.parse(candidate.firstCreatedAt) : Number.NaN;
    const lastMs = candidate.lastCreatedAt ? Date.parse(candidate.lastCreatedAt) : Number.NaN;
    if (Number.isFinite(lastMs) && lastMs + retentionMs > nowMs) {
      nonExpiredAttestedSet.add(candidate.lastSeq);
    }
    if (Number.isFinite(firstMs) && firstMs + retentionMs > nowMs) {
      earliestNonExpiredSeq = 1;
    } else if (Number.isFinite(lastMs) && lastMs + retentionMs > nowMs) {
      earliestNonExpiredSeq =
        earliestNonExpiredSeq === null
          ? candidate.lastSeq
          : Math.min(earliestNonExpiredSeq, candidate.lastSeq);
    }
  }
  const nonExpiredAttestedSeqs = Array.from(nonExpiredAttestedSet).sort((a, b) => a - b);

  // Anti-rewind: audit_heads can NEVER regress below a cryptographically signed checkpoint
  if (headSeq < cpSeq) {
    return fail(0, "HEAD_REWOUND_BELOW_CHECKPOINT");
  }
  if (checkpoint && headSeq === cpSeq && headHash !== cpHash) {
    return fail(0, "HEAD_CHECKPOINT_HASH_MISMATCH");
  }

  const resumedFrom = start.lastPost ?? start.lastPre;
  let rows = db.collection("audit_logs").where("shard", "==", shard).where("seq", "<=", headSeq);
  if (resumedFrom) {
    rows = rows.where("seq", ">=", resumedFrom.seq);
  }
  const page = rows.orderBy("seq", "asc").limit(pageSize);

  let snap = await page.get();
  while (!snap.empty) {
    const preItems: Array<{ docId: string; entry: SignedAuditEntry }> = [];
    const postEntries: SignedAuditEntry[] = [];
    for (const doc of snap.docs) {
      const entry = doc.data() as SignedAuditEntry;
      // The previous run ended on this row. Anything else stored under the same seq is still checked
      if (
        resumedFrom &&
        doc.id === `s${shard}_${resumedFrom.seq}` &&
        entry.entryHash === resumedFrom.entryHash
      ) {
        continue;
      }
      if (entry.seq <= cpSeq) {
        preItems.push({ docId: doc.id, entry });
      } else if (doc.id !== `s${shard}_${entry.seq}`) {
        return fail(state.checked, "DOC_ID_MISMATCH");
      } else {
        postEntries.push(entry);
      }
    }

    // 1. Verify surviving pre-checkpoint entries for integrity without false-alarming on genuine >180d TTL gaps
    for (const { docId, entry } of preItems) {
      const preReason = verifySurvivingPreCheckpointEntry({
        docId,
        entry,
        shard,
        attestedHashes,
        nonExpiredAttestedSeqs,
        earliestNonExpiredSeq,
        prevEntry: state.lastPre,
        nowMs,
        keyRing,
      });
      if (preReason) {
        return fail(state.checked, preReason);
      }
      state.firstPreSeq ??= entry.seq;
      state.lastPre = toRowMark(entry);
      state.checked += 1;
    }

    // 2. Strictly verify every post-checkpoint entry contiguously from (cpSeq + 1, cpHash)
    const lastPost = postEntries.at(-1);
    if (lastPost) {
      const result = verifyAuditShardChain(postEntries, keyRing, {
        expectedShard: shard,
        expectedStartSeq: (state.lastPost?.seq ?? cpSeq) + 1,
        anchorPrevHash: state.lastPost?.entryHash ?? cpHash,
      });
      if (!result.valid) {
        return fail(state.checked + result.failedIndex, result.reason);
      }
      state.checked += result.checked;
      state.lastPost = toRowMark(lastPost);
    }

    const lastDoc = snap.docs.at(-1);
    if (!lastDoc || snap.docs.length < pageSize) {
      break;
    }
    // Every run must get past at least one new row, or a pass could stand still forever
    if (state.checked > start.checked && performance.now() >= ctx.deadline) {
      return { state };
    }
    snap = await page.startAfter(lastDoc).get();
  }

  // RT1-03: Signed checkpoint timestamp proves `cpSeq` cannot legally be TTL-expired yet -> fail closed on mass erasure
  const cpLastMs = checkpoint?.lastCreatedAt ? Date.parse(checkpoint.lastCreatedAt) : Number.NaN;
  const cpTailMustSurvive =
    cpSeq > 0 && Number.isFinite(cpLastMs) && cpLastMs + retentionMs > nowMs;
  const lastIndex = Math.max(0, state.checked - 1);
  if (cpTailMustSurvive && (!state.lastPre || state.lastPre.seq < cpSeq)) {
    return fail(lastIndex, "MISSING_CHECKPOINT_ENTRY");
  }

  // RT1-03: Signed `firstCreatedAt` / earlier checkpoint proves pre-checkpoint prefix cannot be TTL-pruned yet
  if (
    cpSeq > 0 &&
    earliestNonExpiredSeq !== null &&
    (state.firstPreSeq === null || state.firstPreSeq > earliestNonExpiredSeq)
  ) {
    return fail(0, "PRE_CHECKPOINT_PREFIX_WIPED");
  }

  // DG-H1: If a surviving pre-checkpoint entry is NOT yet TTL-expired, cpSeq (newer) MUST also survive
  if (
    state.lastPre &&
    state.lastPre.seq < cpSeq &&
    getEffectiveAuditExpiryMs(state.lastPre) > nowMs
  ) {
    return fail(lastIndex, "MISSING_CHECKPOINT_ENTRY");
  }

  if (headSeq > cpSeq) {
    if (!state.lastPost) {
      return fail(state.checked, "TAIL_TRUNCATED_OR_MISSING_ENTRIES");
    }
    if (state.lastPost.seq !== headSeq || state.lastPost.entryHash !== headHash) {
      return fail(lastIndex, "HEAD_TAIL_MISMATCH");
    }
  }

  // Rows above the head we started from are fine only if the head has moved past the HIGHEST seq since;
  // DG2-H1: orderBy("seq", "desc") checks the max seq > headSeq so an honest append never hides planted rows.
  const beyondSnap = await db
    .collection("audit_logs")
    .where("shard", "==", shard)
    .where("seq", ">", headSeq)
    .orderBy("seq", "desc")
    .limit(1)
    .get();
  const beyond = beyondSnap.docs[0]?.data() as SignedAuditEntry | undefined;
  if (beyond) {
    const freshHead = await db.collection("audit_heads").doc(`shard_${shard}`).get();
    const freshSeq = (freshHead.data() as { lastSeq?: number } | undefined)?.lastSeq ?? 0;
    if (freshSeq < beyond.seq) {
      return fail(lastIndex, "HEAD_TAIL_MISMATCH");
    }
  }

  return { state: { ...state, done: true } };
}

/**
 * Checks every surviving row of all shards. With `maxDurationMs` one call does a bounded amount of work and
 * returns `resume` until the last row is reached, so a log of any size can be verified in short requests.
 * A new pass always starts at the first row: checkpoints attest heads, not the rows behind them.
 */
export async function verifyAllAuditShards(
  deps: {
    db?: Firestore;
    keyRing?: ReadonlyMap<string, crypto.KeyObject>;
    pageSize?: number;
    now?: () => Date;
    maxDurationMs?: number;
    resume?: AuditVerifyPass;
  } = {},
): Promise<VerifyAllShardsResult> {
  const deadline = performance.now() + (deps.maxDurationMs ?? Number.POSITIVE_INFINITY);
  const db = deps.db ?? getAdminDb();
  const keyRing = deps.keyRing ?? getAuditKeyRing();
  const pageSize = deps.pageSize ?? AUDIT_VERIFY_PAGE_SIZE;
  const nowDate = (deps.now ?? (() => new Date()))();
  const nowMs = nowDate.getTime();

  // The log keeps growing while we read. Checkpoints first, then heads, then rows up to that head: every
  // later read can only be ahead of the earlier one, so honest appends never look like tampering.
  const { checkpoints, tamperedCheckpointIds } = await loadVerifiedCheckpoints(db, keyRing, nowMs);
  const pass = deps.resume ?? (await startVerifyPass(db, checkpoints, nowDate));

  const failedShards = [...pass.failedShards];
  if (tamperedCheckpointIds.length > 0 && !failedShards.some((f) => f.shard === -1)) {
    failedShards.push({ shard: -1, failedIndex: 0, reason: "TAMPERED_CHECKPOINT_DOCUMENT" });
  }
  const ctx = { db, keyRing, checkpoints, pageSize, nowMs, deadline };
  const shards = await Promise.all(
    pass.shards.map(async (state, shard) => {
      if (state.done) {
        return state;
      }
      const result = await verifyShard(shard, state, ctx);
      if (result.failure) {
        failedShards.push(result.failure);
      }
      return result.state;
    }),
  );
  failedShards.sort((a, b) => a.shard - b.shard);

  const failed = new Set(failedShards.map((f) => f.shard));
  const totalChecked = shards.reduce(
    (sum, state, shard) => (failed.has(shard) ? sum : sum + state.checked),
    0,
  );
  const finished = shards.every((state) => state.done);
  return {
    valid: finished && failedShards.length === 0,
    totalChecked,
    failedShards,
    ...(finished ? {} : { resume: { startedAt: pass.startedAt, shards, failedShards } }),
  };
}
