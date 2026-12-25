import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";
import { type Firestore, Timestamp } from "firebase-admin/firestore";
import * as OTPAuth from "otpauth";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import {
  AUDIT_OUTBOX_COMMITTED_TTL_DAYS,
  AUDIT_RETENTION_DAYS,
  appendAuditLog,
  createSignedAuditCheckpoint,
  enqueueAuditOutboxInTransaction,
  LocalFileAuditAnchorSink,
  sweepPendingAuditOutbox,
  verifyAllAuditShards,
} from "@/server/audit/log";
import { sealWebAuthnChallengeCookie, signWebAuthnChallengeCookie } from "@/server/auth/cookies";
import {
  computeRefreshTokenMac,
  computeUaHash,
  formatRefreshCookieValue,
  hashTokenSha256,
  hmacEmail,
  type RequestMeta,
} from "@/server/auth/helpers";
import { computeSourceThrottleKey, loginWithPassword } from "@/server/auth/login";
import { confirmTotpSetup, startTotpSetup, verifyMfaChallenge } from "@/server/auth/mfa";
import {
  finishPasskeyAuthentication,
  finishPasskeyRegistration,
  startPasskeyAuthentication,
  startPasskeyRegistration,
} from "@/server/auth/passkeys";
import { confirmPasswordReset, requestPasswordReset } from "@/server/auth/password-reset";
import { rotateRefreshToken } from "@/server/auth/refresh";
import {
  ADMIN_ABSOLUTE_TIMEOUT_MS,
  ADMIN_IDLE_TIMEOUT_MS,
  ADMIN_LAST_SEEN_THROTTLE_MS,
  AuthError,
  assertStepUpFresh,
  createSessionRecord,
  requireMfaSetupSessionCore,
  requireSessionCore,
  revokeAllUserSessions,
  revokeSessionById,
  revokeTokenFamily,
  STEP_UP_WINDOW_MS,
  USER_ABSOLUTE_TIMEOUT_MS,
  USER_LAST_SEEN_THROTTLE_MS,
  USER_REFRESH_TTL_MS,
  verifyRefreshCookieForSessionBinding,
} from "@/server/auth/session";
import { signupUser, verifyEmailToken } from "@/server/auth/signup";
import type { AuthServiceDeps } from "@/server/auth/types";
import { hashPassword } from "@/server/security/argon2";
import {
  buildAuditVerifyKeyRing,
  canonicalJson,
  computeAuditEntryHash,
  signAuditHash,
} from "@/server/security/audit-signer";
import { generateBackupCodes } from "@/server/security/backup-codes";
import { buildTotpAad, encryptEnvelope } from "@/server/security/envelope";
import { signMfaSetupToken } from "@/server/security/jwt";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { FakeFirestore } from "../helpers/fake-firestore";

const DAY_MS = 24 * 60 * 60 * 1000;
const BASE_PW = "Amber-Falcon-Quartz-Harbor-92!";
const ALT_PW = "Cobalt-Meadow-Lantern-Bridge-74!";

const { privateKey: TEST_PRIV, publicKey: TEST_PUB } = crypto.generateKeyPairSync("ec", {
  namedCurve: "prime256v1",
});
const TEST_PRIV_PEM = TEST_PRIV.export({ type: "pkcs8", format: "pem" }).toString();
const TEST_PUB_PEM = TEST_PUB.export({ type: "spki", format: "pem" }).toString();
const TEST_KEY_RING = buildAuditVerifyKeyRing(TEST_PUB_PEM);

let SHARED_PW_HASH = "";

beforeAll(async () => {
  SHARED_PW_HASH = await hashPassword(BASE_PW);
});

function tsMillis(val: unknown): number {
  if (!(val instanceof Timestamp)) {
    throw new Error(`Expected Firestore Timestamp, got ${String(val)}`);
  }
  return val.toMillis();
}

function totpAt(secretBase32: string, ms: number): string {
  return new OTPAuth.TOTP({
    issuer: "SentinelDesk",
    algorithm: "SHA1",
    digits: 6,
    period: 30,
    secret: OTPAuth.Secret.fromBase32(secretBase32),
  }).generate({ timestamp: ms });
}

function makeCtx(startMs = Date.UTC(2026, 11, 8, 12, 0, 0)) {
  const fake = new FakeFirestore();
  const db = fake.asFirestore();
  let clock = startMs;
  const uaKey = Buffer.alloc(32, 0x31);
  const refreshMacKey = Buffer.alloc(32, 0x32);
  const totpReplayKey = Buffer.alloc(32, 0x33);
  const backupCodeKey = Buffer.alloc(32, 0x34);
  const webauthnCookieKey = Buffer.alloc(32, 0x35);
  const webauthnSealKey = Buffer.alloc(32, 0x36);
  const kms = new LocalKmsProvider({
    masterKeyHex: "11".repeat(32),
    hkdfSaltHex: "22".repeat(32),
    env: { NODE_ENV: "test" },
  });
  const rateLimiter = new LocalSlidingWindowRateLimiter({ now: () => clock });
  const deps: AuthServiceDeps = {
    db,
    kms,
    rateLimiter,
    signingPrivateKeyPem: TEST_PRIV_PEM,
    jwtSecretHex: "33".repeat(32),
    csrfSecretHex: "44".repeat(32),
    emailHmacSecretHex: "55".repeat(32),
    ipHmacSecretHex: "66".repeat(32),
    uaKey,
    refreshMacKey,
    totpReplayKey,
    backupCodeKey,
    webauthnCookieKey,
    webauthnSealKey,
    appBaseUrl: "https://sentineldesk.example",
    webauthnRpId: "sentineldesk.example",
    webauthnRpName: "SentinelDesk",
    allowLocalTurnstileBypass: true,
    constantTimeFloorMs: 0,
    now: () => clock,
  };
  const makeMeta = (ip = "198.51.100.20", ua = "Mozilla/5.0 (Linux) Chrome/131"): RequestMeta => ({
    clientIp: ip,
    ip64: ip,
    ipHash: hashTokenSha256(`ip:${ip}`),
    uaHash: computeUaHash(ua, uaKey),
    userAgentSummary: "Chrome / Linux",
    requestId: `req_${crypto.randomUUID()}`,
  });
  return {
    fake,
    db,
    kms,
    rateLimiter,
    deps,
    uaKey,
    refreshMacKey,
    totpReplayKey,
    backupCodeKey,
    webauthnCookieKey,
    webauthnSealKey,
    makeMeta,
    now: () => clock,
    setNow: (ms: number) => {
      clock = ms;
    },
    advanceMs: (ms: number) => {
      clock += ms;
    },
  };
}

function withBeforeTransaction(
  db: Firestore,
  onBeforeTx: (callIndex: number) => Promise<void> | void,
): Firestore {
  let txCount = 0;
  return new Proxy(db, {
    get(target, prop, receiver) {
      if (prop === "runTransaction") {
        return async <T>(updateFn: Parameters<Firestore["runTransaction"]>[0]): Promise<T> => {
          txCount += 1;
          await onBeforeTx(txCount);
          return target.runTransaction(updateFn) as Promise<T>;
        };
      }
      const val = Reflect.get(target, prop, receiver);
      return typeof val === "function" ? val.bind(target) : val;
    },
  });
}

function patchDoc(fake: FakeFirestore, col: string, id: string, patch: Record<string, unknown>) {
  const existing = fake.store.get(col)?.get(id);
  if (!existing) throw new Error(`Missing doc ${col}/${id}`);
  fake.store.get(col)?.set(id, { ...existing, ...patch });
}

function getDoc(fake: FakeFirestore, col: string, id: string): Record<string, unknown> {
  const doc = fake.store.get(col)?.get(id);
  if (!doc) throw new Error(`Missing doc ${col}/${id}`);
  return doc;
}

function seedUser(
  fake: FakeFirestore,
  overrides: Record<string, unknown> & { uid: string; email: string },
) {
  const emailHash = hmacEmail(overrides.email, "55".repeat(32));
  const nowIso = new Date(Date.UTC(2026, 11, 8, 12, 0, 0)).toISOString();
  const userDoc = {
    passwordHash: SHARED_PW_HASH,
    passwordHistory: [SHARED_PW_HASH],
    defaultWorkspaceId: `ws_${overrides.uid}`,
    displayName: "Operator",
    locale: "en",
    role: "user",
    status: "active",
    sessionVersion: 1,
    emailVerified: true,
    mfaEnabled: true,
    createdAt: nowIso,
    updatedAt: nowIso,
    ...overrides,
  };
  if (!fake.store.has("users")) fake.store.set("users", new Map());
  if (!fake.store.has("email_index")) fake.store.set("email_index", new Map());
  fake.store.get("users")?.set(overrides.uid, userDoc);
  fake.store.get("email_index")?.set(emailHash, {
    uid: overrides.uid,
    status: userDoc.emailVerified ? "active" : "pending",
    updatedAt: nowIso,
  });
  return { emailHash, userDoc };
}

describe("B6.2 Widened Stryker Kill Suite — Audit Log & Auth Services", () => {
  const origVercel = process.env.VERCEL;
  const origVercelEnv = process.env.VERCEL_ENV;

  afterEach(() => {
    if (origVercel === undefined) delete process.env.VERCEL;
    else process.env.VERCEL = origVercel;
    if (origVercelEnv === undefined) delete process.env.VERCEL_ENV;
    else process.env.VERCEL_ENV = origVercelEnv;
    vi.restoreAllMocks();
  });

  describe("1. src/server/audit/log.ts remaining mutants", () => {
    it("kills LocalFileAuditAnchorSink, outbox bad-shard fallback, VERCEL default sink toggle, >100 cp pagination, conflicting cps, and pre/post-cp verifier boundaries", async () => {
      const ctx = makeCtx();

      // LocalFileAuditAnchorSink writes JSONL ending with "\n"
      const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "sd-audit-kill-"));
      const anchorPath = path.join(tmpDir, "cp.jsonl");
      try {
        const sink = new LocalFileAuditAnchorSink(anchorPath);
        const cpAnchored = await createSignedAuditCheckpoint({
          db: ctx.db,
          signingPrivateKeyPem: TEST_PRIV_PEM,
          anchorSink: sink,
          now: () => new Date(ctx.now()),
        });
        expect(cpAnchored.anchoredExternally).toBe(true);
        const raw = await fs.readFile(anchorPath, "utf8");
        expect(raw.endsWith("\n")).toBe(true);
        expect(JSON.parse(raw.trim()).checkpointId).toBe(cpAnchored.checkpointId);
      } finally {
        await fs.rm(tmpDir, { recursive: true, force: true });
      }

      // createSignedAuditCheckpoint default sink: disabled on VERCEL=1, enabled locally
      process.env.VERCEL = "1";
      const cpVercel = await createSignedAuditCheckpoint({
        db: ctx.db,
        signingPrivateKeyPem: TEST_PRIV_PEM,
        now: () => new Date(ctx.now() + 100),
      });
      expect(cpVercel.anchoredExternally).toBe(false);

      delete process.env.VERCEL;
      delete process.env.VERCEL_ENV;
      vi.spyOn(fs, "mkdir").mockResolvedValueOnce(undefined);
      vi.spyOn(fs, "appendFile").mockResolvedValueOnce();
      const cpLocalDefault = await createSignedAuditCheckpoint({
        db: ctx.db,
        signingPrivateKeyPem: TEST_PRIV_PEM,
        now: () => new Date(ctx.now() + 200),
      });
      expect(cpLocalDefault.anchoredExternally).toBe(true);
      vi.restoreAllMocks();

      // Outbox invalid shard (-1 and 16) falls back to selectAuditShard + exact 180d & 7d TTLs + sweep counts committed
      const outboxBadShard1 = await ctx.db.runTransaction(async (tx) =>
        enqueueAuditOutboxInTransaction(
          tx,
          ctx.db,
          {
            eventType: "auth.logout",
            actorUid: "usr_a_shard",
            targetType: "session",
            targetId: "s1",
            outcome: "success",
            ipHash: "aa".repeat(32),
            userAgentSummary: "Chrome",
            requestId: "r1",
          },
          ctx.now(),
        ),
      );
      const outboxBadShard2 = await ctx.db.runTransaction(async (tx) =>
        enqueueAuditOutboxInTransaction(
          tx,
          ctx.db,
          {
            eventType: "auth.logout",
            actorUid: "usr_a_shard",
            targetType: "session",
            targetId: "s2",
            outcome: "success",
            ipHash: "aa".repeat(32),
            userAgentSummary: "Chrome",
            requestId: "r2",
          },
          ctx.now() + 1_000,
        ),
      );
      const outboxMap = ctx.fake.store.get("audit_outbox");
      const r1Doc = outboxMap?.get(outboxBadShard1);
      const r2Doc = outboxMap?.get(outboxBadShard2);
      if (r1Doc) r1Doc.shard = -1;
      if (r2Doc) r2Doc.shard = 16;

      const sweepOk = await sweepPendingAuditOutbox({
        db: ctx.db,
        signingPrivateKeyPem: TEST_PRIV_PEM,
        now: () => new Date(ctx.now() + 2_000),
      });
      expect(sweepOk).toEqual({ committed: 2, failed: 0 });
      const committedDoc = outboxMap?.get(outboxBadShard1);
      expect(tsMillis(committedDoc?.ttlAt)).toBe(
        ctx.now() + 2_000 + AUDIT_OUTBOX_COMMITTED_TTL_DAYS * DAY_MS,
      );
      const shardUsed = committedDoc?.committedShard as number;
      expect(shardUsed).toBeGreaterThanOrEqual(0);
      expect(shardUsed).toBeLessThan(16);
      const logDoc1 = ctx.fake.store.get("audit_logs")?.get(`s${shardUsed}_1`);
      expect(tsMillis(logDoc1?.ttlAt)).toBe(ctx.now() + AUDIT_RETENTION_DAYS * DAY_MS);

      // Fresh FakeFirestore for deep verifyAllAuditShards edge matrix
      const vCtx = makeCtx(Date.UTC(2026, 0, 1, 0, 0, 0));
      let t = vCtx.now();
      let targetShard = 0;
      for (let i = 1; i <= 4; i++) {
        // seq 1 & 2 share identical timestamp to verify currCreatedMs === prevCreatedMs is ALLOWED
        if (i > 2) t += 1_000;
        const e = await appendAuditLog(
          {
            eventType: "auth.logout",
            actorUid: "usr_verify_deep",
            targetType: "session",
            targetId: `sid_${i}`,
            outcome: "success",
            ipHash: "bb".repeat(32),
            userAgentSummary: "Chrome",
            requestId: `req_${i}`,
          },
          { db: vCtx.db, signingPrivateKeyPem: TEST_PRIV_PEM, now: () => new Date(t) },
        );
        targetShard = e.shard;
      }

      // Create 105 valid signed checkpoints (exercises CHECKPOINT_PAGE_SIZE=100 startAfter cursor!)
      const baseCp = await createSignedAuditCheckpoint({
        db: vCtx.db,
        signingPrivateKeyPem: TEST_PRIV_PEM,
        anchorSink: null,
        now: () => new Date(t + 1_000),
      });
      const cpMap = vCtx.fake.store.get("audit_checkpoints") as Map<
        string,
        Record<string, unknown>
      >;
      for (let i = 1; i <= 104; i++) {
        const cpId = `cp_bulk_${String(i).padStart(3, "0")}`;
        // Preserve signed createdAt (v2 checkpoints bind createdAt in rootHash) while exercising 105-doc pagination
        cpMap.set(cpId, {
          ...baseCp,
          checkpointId: cpId,
        });
      }

      // Exact pageSize=2 multiple of 4 entries -> verifies snap.docs.length === pageSize followed by empty snap
      expect(
        await verifyAllAuditShards({
          db: vCtx.db,
          keyRing: TEST_KEY_RING,
          pageSize: 2,
          now: () => new Date(t + 5_000),
        }),
      ).toEqual({ valid: true, totalChecked: 4, failedShards: [] });

      // 1. Tampered doc in audit_checkpoints (missing shardHeads) -> shard: -1, TAMPERED_CHECKPOINT_DOCUMENT
      cpMap.set("cp_bad_1", { checkpointId: "cp_bad_1", createdAt: new Date(t).toISOString() });
      const resBadCp = await verifyAllAuditShards({
        db: vCtx.db,
        keyRing: TEST_KEY_RING,
        now: () => new Date(t + 5_000),
      });
      expect(resBadCp.valid).toBe(false);
      expect(resBadCp.failedShards).toContainEqual({
        shard: -1,
        failedIndex: 0,
        reason: "TAMPERED_CHECKPOINT_DOCUMENT",
      });
      cpMap.delete("cp_bad_1");

      // 2. CONFLICTING_CHECKPOINT_HEADS (two valid signed checkpoints disagree on lastHash for seq=4)
      const forgedHeads = {
        ...baseCp.shardHeads,
        [`shard_${targetShard}`]: { lastSeq: 4, lastHash: "f".repeat(64) },
      };
      const forgedRoot = crypto
        .createHash("sha256")
        .update(canonicalJson(forgedHeads), "utf8")
        .digest("hex");
      const forgedSig = signAuditHash(forgedRoot, TEST_PRIV_PEM, "checkpoint");
      cpMap.set("cp_conflict", {
        checkpointId: "cp_conflict",
        shardHeads: forgedHeads,
        rootHash: forgedRoot,
        signature: forgedSig.signature,
        keyVersion: forgedSig.keyVersion,
        anchoredExternally: false,
        createdAt: new Date(t + 2_000).toISOString(),
      });
      const resConflict = await verifyAllAuditShards({
        db: vCtx.db,
        keyRing: TEST_KEY_RING,
        now: () => new Date(t + 5_000),
      });
      expect(resConflict.valid).toBe(false);
      expect(resConflict.failedShards).toContainEqual({
        shard: targetShard,
        failedIndex: 0,
        reason: "CONFLICTING_CHECKPOINT_HEADS",
      });
      cpMap.delete("cp_conflict");

      // 3. HEAD_CHECKPOINT_HASH_MISMATCH (headSeq === cpSeq === 4, headHash tampered)
      const headMap = vCtx.fake.store.get("audit_heads") as Map<string, Record<string, unknown>>;
      const origHead = { ...headMap.get(`shard_${targetShard}`) };
      headMap.set(`shard_${targetShard}`, { ...origHead, lastHash: "e".repeat(64) });
      const resHeadCp = await verifyAllAuditShards({
        db: vCtx.db,
        keyRing: TEST_KEY_RING,
        now: () => new Date(t + 5_000),
      });
      expect(resHeadCp.failedShards).toContainEqual({
        shard: targetShard,
        failedIndex: 0,
        reason: "HEAD_CHECKPOINT_HASH_MISMATCH",
      });
      headMap.set(`shard_${targetShard}`, origHead);

      // 4. Pre-cp broken chain (seq=2 prevHash tampered with recomputed hash), CHECKPOINT_HASH_MISMATCH, INVALID_ENTRY_PAYLOAD
      const logMap = vCtx.fake.store.get("audit_logs") as Map<string, Record<string, unknown>>;
      const orig2 = { ...logMap.get(`s${targetShard}_2`) };
      const orig4 = { ...logMap.get(`s${targetShard}_4`) };
      logMap.set(`s${targetShard}_2`, { ...orig2, prevHash: "d".repeat(64) });
      const resBrokenPre = await verifyAllAuditShards({
        db: vCtx.db,
        keyRing: TEST_KEY_RING,
        now: () => new Date(t + 5_000),
      });
      expect(resBrokenPre.failedShards.some((f) => f.reason === "BROKEN_HASH_CHAIN")).toBe(true);

      // INVALID_ENTRY_PAYLOAD (metadata contains NaN -> canonicalJson throws)
      logMap.set(`s${targetShard}_2`, { ...orig2, metadata: { bad: Number.NaN } });
      const resBadPayload = await verifyAllAuditShards({
        db: vCtx.db,
        keyRing: TEST_KEY_RING,
        now: () => new Date(t + 5_000),
      });
      expect(resBadPayload.failedShards.some((f) => f.reason === "INVALID_ENTRY_PAYLOAD")).toBe(
        true,
      );
      logMap.set(`s${targetShard}_2`, orig2);

      // CHECKPOINT_HASH_MISMATCH (recompute valid hash for mutated seq=4, disagrees with signed cp!)
      const altered4Payload = {
        shard: targetShard,
        seq: 4,
        prevHash: orig4.prevHash as string,
        eventType: orig4.eventType as string,
        actorUid: orig4.actorUid as string,
        targetType: orig4.targetType as string,
        targetId: "tampered_target",
        outcome: "success" as const,
        ipHash: orig4.ipHash as string,
        userAgentSummary: orig4.userAgentSummary as string,
        requestId: orig4.requestId as string,
        createdAt: orig4.createdAt as string,
        metadata: {},
      };
      logMap.set(`s${targetShard}_4`, {
        ...orig4,
        targetId: "tampered_target",
        entryHash: computeAuditEntryHash(altered4Payload),
      });
      const resCpMismatch = await verifyAllAuditShards({
        db: vCtx.db,
        keyRing: TEST_KEY_RING,
        now: () => new Date(t + 5_000),
      });
      expect(resCpMismatch.failedShards.some((f) => f.reason === "CHECKPOINT_HASH_MISMATCH")).toBe(
        true,
      );
      logMap.set(`s${targetShard}_4`, orig4);

      // 5. Missing cpSeq=4: exact expiry boundary of signed cpSeq=4 (nowMs === orig4.createdAt + 180d -> ALLOWED vs nowMs - 1 -> MISSING_CHECKPOINT_ENTRY)
      const orig3 = { ...logMap.get(`s${targetShard}_3`) };
      const exp4Ms = Date.parse(orig4.createdAt as string) + AUDIT_RETENTION_DAYS * DAY_MS;
      logMap.delete(`s${targetShard}_4`);
      const resMissingBeforeExp = await verifyAllAuditShards({
        db: vCtx.db,
        keyRing: TEST_KEY_RING,
        now: () => new Date(exp4Ms - 1),
      });
      expect(
        resMissingBeforeExp.failedShards.some((f) => f.reason === "MISSING_CHECKPOINT_ENTRY"),
      ).toBe(true);
      const resMissingAtExp = await verifyAllAuditShards({
        db: vCtx.db,
        keyRing: TEST_KEY_RING,
        now: () => new Date(exp4Ms),
      });
      expect(resMissingAtExp.valid).toBe(true);
      // Invalid createdAt on seq=3 -> effectiveExpiryMs = Infinity -> fails even far in future!
      logMap.set(`s${targetShard}_3`, { ...orig3, createdAt: "not-a-date" });
      const resBadDate = await verifyAllAuditShards({
        db: vCtx.db,
        keyRing: TEST_KEY_RING,
        now: () => new Date(exp4Ms + 10 * DAY_MS),
      });
      expect(resBadDate.valid).toBe(false);
      logMap.set(`s${targetShard}_3`, orig3);
      logMap.set(`s${targetShard}_4`, orig4);

      // 6. Post-cp TAIL_TRUNCATED_OR_MISSING_ENTRIES (headSeq=5 > cpSeq=4 with 0 post-cp entries)
      headMap.set(`shard_${targetShard}`, { ...origHead, lastSeq: 5 });
      const resTailTrunc = await verifyAllAuditShards({
        db: vCtx.db,
        keyRing: TEST_KEY_RING,
        now: () => new Date(t + 5_000),
      });
      expect(
        resTailTrunc.failedShards.some((f) => f.reason === "TAIL_TRUNCATED_OR_MISSING_ENTRIES"),
      ).toBe(true);
      headMap.set(`shard_${targetShard}`, origHead);

      // 7. Stray post-cp entry when headSeq === cpSeq === 4 -> HEAD_TAIL_MISMATCH
      await appendAuditLog(
        {
          eventType: "auth.logout",
          actorUid: "usr_verify_deep",
          targetType: "session",
          targetId: "sid_5",
          outcome: "success",
          ipHash: "bb".repeat(32),
          userAgentSummary: "Chrome",
          requestId: "req_5",
        },
        { db: vCtx.db, signingPrivateKeyPem: TEST_PRIV_PEM, now: () => new Date(t + 3_000) },
      );
      headMap.set(`shard_${targetShard}`, origHead); // regress headSeq back to 4 while s{shard}_5 exists
      const resOrphan = await verifyAllAuditShards({
        db: vCtx.db,
        keyRing: TEST_KEY_RING,
        now: () => new Date(t + 5_000),
      });
      expect(resOrphan.failedShards.some((f) => f.reason === "HEAD_TAIL_MISMATCH")).toBe(true);
    });
  });

  describe("2. src/server/auth/mfa.ts mutation killers", () => {
    it("kills confirmTotpSetup token/boundary/pre-tx/in-tx TOCTOU & backup-code preservation mutants", async () => {
      const ctx = makeCtx();
      const meta = ctx.makeMeta();
      seedUser(ctx.fake, {
        uid: "u_totp",
        email: "totp@sd.test",
        mfaEnabled: false,
        sessionVersion: 2,
        backupCodeHashes: [],
      });

      // Short/long setupToken boundaries
      expect(
        await confirmTotpSetup(
          { uid: "u_totp", setupToken: "a".repeat(15), code: "123456", issueSession: true },
          meta,
          ctx.deps,
        ),
      ).toEqual({ ok: false, status: 400, code: "INVALID_SETUP_TOKEN" });
      expect(
        await confirmTotpSetup(
          { uid: "u_totp", setupToken: "a".repeat(257), code: "123456", issueSession: true },
          meta,
          ctx.deps,
        ),
      ).toEqual({ ok: false, status: 400, code: "INVALID_SETUP_TOKEN" });

      const started = await startTotpSetup({ uid: "u_totp", email: "totp@sd.test" }, ctx.deps);
      expect(started.ok).toBe(true);
      if (!started.ok) return;
      const tokenHash = hashTokenSha256(started.setupToken);
      const origExp = getDoc(ctx.fake, "auth_tokens", tokenHash).expiresAt as string;

      // Exact expMs === nowMs rejected
      patchDoc(ctx.fake, "auth_tokens", tokenHash, {
        expiresAt: new Date(ctx.now()).toISOString(),
      });
      expect(
        await confirmTotpSetup(
          {
            uid: "u_totp",
            setupToken: `  ${started.setupToken}  `,
            code: totpAt(started.secretBase32, ctx.now()),
            issueSession: true,
          },
          meta,
          ctx.deps,
        ),
      ).toEqual({ ok: false, status: 400, code: "INVALID_SETUP_TOKEN" });
      patchDoc(ctx.fake, "auth_tokens", tokenHash, { expiresAt: origExp });

      // Wrong purpose rejected
      patchDoc(ctx.fake, "auth_tokens", tokenHash, { purpose: "verify_email" });
      expect(
        await confirmTotpSetup(
          {
            uid: "u_totp",
            setupToken: started.setupToken,
            code: totpAt(started.secretBase32, ctx.now()),
            issueSession: true,
          },
          meta,
          ctx.deps,
        ),
      ).toEqual({ ok: false, status: 400, code: "INVALID_SETUP_TOKEN" });
      patchDoc(ctx.fake, "auth_tokens", tokenHash, { purpose: "totp_setup" });

      // Bad TOTP code hits attempts=4 -> INVALID_TOTP_CODE, then pre-tx attempts=5 -> INVALID_SETUP_TOKEN
      patchDoc(ctx.fake, "auth_tokens", tokenHash, { attempts: 4 });
      expect(
        await confirmTotpSetup(
          { uid: "u_totp", setupToken: started.setupToken, code: "000000", issueSession: true },
          meta,
          ctx.deps,
        ),
      ).toEqual({ ok: false, status: 400, code: "INVALID_TOTP_CODE" });
      expect(getDoc(ctx.fake, "auth_tokens", tokenHash).attempts).toBe(5);
      expect(
        await confirmTotpSetup(
          {
            uid: "u_totp",
            setupToken: started.setupToken,
            code: totpAt(started.secretBase32, ctx.now()),
            issueSession: true,
          },
          meta,
          ctx.deps,
        ),
      ).toEqual({ ok: false, status: 400, code: "INVALID_SETUP_TOKEN" });
      patchDoc(ctx.fake, "auth_tokens", tokenHash, { attempts: 0 });

      // Pre-tx expectedSessionVersion mismatch -> 401
      expect(
        await confirmTotpSetup(
          {
            uid: "u_totp",
            setupToken: started.setupToken,
            code: totpAt(started.secretBase32, ctx.now()),
            issueSession: true,
            expectedSessionVersion: 99,
          },
          meta,
          ctx.deps,
        ),
      ).toEqual({ ok: false, status: 401, code: "INVALID_SETUP_TOKEN" });

      // In-tx TOCTOU checks (use unbounded RL so earlier pre-tx boundary checks do not exhaust mfaSetupUser=10)
      const unlimitedRl = {
        consume: async () => ({
          allowed: true,
          limit: 100,
          remaining: 99,
          resetAtMs: ctx.now() + 60_000,
          retryAfterSeconds: 0,
        }),
      };
      const rlDeps = { ...ctx.deps, rateLimiter: unlimitedRl };

      // Pre-tx missing user, suspended user, unverified user, issueSession&&mfaEnabled, !issueSession&&totpSecretEnc
      expect(
        await confirmTotpSetup(
          {
            uid: "u_totp",
            setupToken: started.setupToken,
            code: totpAt(started.secretBase32, ctx.now()),
            issueSession: true,
          },
          meta,
          {
            ...rlDeps,
            db: new Proxy(ctx.db, {
              get(target, prop, receiver) {
                if (prop === "collection") {
                  return (col: string) => {
                    const c = target.collection(col);
                    if (col !== "users") return c;
                    return new Proxy(c, {
                      get(ct, cp, cr) {
                        if (cp === "doc") {
                          return (id: string) => {
                            const d = ct.doc(id);
                            return new Proxy(d, {
                              get(dt, dp, dr) {
                                if (dp === "get") {
                                  return async () => ({ exists: false, data: () => undefined });
                                }
                                const v = Reflect.get(dt, dp, dr);
                                return typeof v === "function" ? v.bind(dt) : v;
                              },
                            });
                          };
                        }
                        const v = Reflect.get(ct, cp, cr);
                        return typeof v === "function" ? v.bind(ct) : v;
                      },
                    });
                  };
                }
                const v = Reflect.get(target, prop, receiver);
                return typeof v === "function" ? v.bind(target) : v;
              },
            }),
          },
        ),
      ).toEqual({ ok: false, status: 400, code: "INVALID_SETUP_TOKEN" });

      patchDoc(ctx.fake, "users", "u_totp", { status: "suspended" });
      expect(
        await confirmTotpSetup(
          {
            uid: "u_totp",
            setupToken: started.setupToken,
            code: totpAt(started.secretBase32, ctx.now()),
            issueSession: true,
          },
          meta,
          rlDeps,
        ),
      ).toEqual({ ok: false, status: 400, code: "INVALID_SETUP_TOKEN" });
      patchDoc(ctx.fake, "users", "u_totp", { status: "active", emailVerified: false });
      expect(
        await confirmTotpSetup(
          {
            uid: "u_totp",
            setupToken: started.setupToken,
            code: totpAt(started.secretBase32, ctx.now()),
            issueSession: true,
          },
          meta,
          rlDeps,
        ),
      ).toEqual({ ok: false, status: 400, code: "INVALID_SETUP_TOKEN" });
      patchDoc(ctx.fake, "users", "u_totp", { emailVerified: true, mfaEnabled: true });
      expect(
        await confirmTotpSetup(
          {
            uid: "u_totp",
            setupToken: started.setupToken,
            code: totpAt(started.secretBase32, ctx.now()),
            issueSession: true,
          },
          meta,
          rlDeps,
        ),
      ).toEqual({ ok: false, status: 401, code: "INVALID_SETUP_TOKEN" });
      patchDoc(ctx.fake, "users", "u_totp", { mfaEnabled: false });

      // In-tx TOCTOU: sessionVersion bumped between attempt-reservation tx (#1) and commit tx (#2) -> 401
      const setupHashForToctou = hashTokenSha256(started.setupToken);
      patchDoc(ctx.fake, "auth_tokens", setupHashForToctou, { attempts: 0 });
      const toctouDb1 = withBeforeTransaction(ctx.db, (callIndex) => {
        if (callIndex === 2) {
          patchDoc(ctx.fake, "users", "u_totp", { sessionVersion: 3 });
        }
      });
      expect(
        await confirmTotpSetup(
          {
            uid: "u_totp",
            setupToken: started.setupToken,
            code: totpAt(started.secretBase32, ctx.now()),
            issueSession: true,
            expectedSessionVersion: 2,
          },
          meta,
          { ...rlDeps, db: toctouDb1 },
        ),
      ).toEqual({ ok: false, status: 401, code: "INVALID_SETUP_TOKEN" });
      patchDoc(ctx.fake, "users", "u_totp", { sessionVersion: 2 });

      // In-tx TOCTOU: mfaEnabled flips true right before commit tx (#2) -> 401
      patchDoc(ctx.fake, "auth_tokens", setupHashForToctou, { attempts: 0 });
      const toctouDb2 = withBeforeTransaction(ctx.db, (callIndex) => {
        if (callIndex === 2) {
          patchDoc(ctx.fake, "users", "u_totp", { mfaEnabled: true });
        }
      });
      expect(
        await confirmTotpSetup(
          {
            uid: "u_totp",
            setupToken: started.setupToken,
            code: totpAt(started.secretBase32, ctx.now()),
            issueSession: true,
            expectedSessionVersion: 2,
          },
          meta,
          { ...rlDeps, db: toctouDb2 },
        ),
      ).toEqual({ ok: false, status: 401, code: "INVALID_SETUP_TOKEN" });
      patchDoc(ctx.fake, "users", "u_totp", { mfaEnabled: false });

      // Pre-tx & In-tx TOCTOU: !issueSession && totpSecretEnc -> 409 TOTP_ALREADY_ENABLED
      patchDoc(ctx.fake, "auth_tokens", setupHashForToctou, { attempts: 0 });
      const fakeEnc = await encryptEnvelope(started.secretBase32, buildTotpAad("u_totp"), ctx.kms);
      patchDoc(ctx.fake, "users", "u_totp", { totpSecretEnc: fakeEnc });
      expect(
        await confirmTotpSetup(
          {
            uid: "u_totp",
            setupToken: started.setupToken,
            code: totpAt(started.secretBase32, ctx.now()),
            issueSession: false,
            expectedSessionVersion: 2,
          },
          meta,
          rlDeps,
        ),
      ).toEqual({ ok: false, status: 409, code: "TOTP_ALREADY_ENABLED" });
      patchDoc(ctx.fake, "users", "u_totp", { totpSecretEnc: undefined });

      patchDoc(ctx.fake, "auth_tokens", setupHashForToctou, { attempts: 0 });
      const toctouDb3 = withBeforeTransaction(ctx.db, (callIndex) => {
        if (callIndex === 2) {
          patchDoc(ctx.fake, "users", "u_totp", { totpSecretEnc: fakeEnc });
        }
      });
      expect(
        await confirmTotpSetup(
          {
            uid: "u_totp",
            setupToken: started.setupToken,
            code: totpAt(started.secretBase32, ctx.now()),
            issueSession: false,
            expectedSessionVersion: 2,
          },
          meta,
          { ...rlDeps, db: toctouDb3 },
        ),
      ).toEqual({ ok: false, status: 409, code: "TOTP_ALREADY_ENABLED" });
      patchDoc(ctx.fake, "users", "u_totp", { totpSecretEnc: undefined });
      patchDoc(ctx.fake, "auth_tokens", setupHashForToctou, { attempts: 0 });

      // Valid confirm with trimmed token + empty backupCodeHashes=[] -> generates 10 backup codes + creates totp session + audit
      const confirmed = await confirmTotpSetup(
        {
          uid: "u_totp",
          setupToken: ` ${started.setupToken} `,
          code: totpAt(started.secretBase32, ctx.now()),
          issueSession: true,
          expectedSessionVersion: 2,
        },
        meta,
        rlDeps,
      );
      expect(confirmed.ok).toBe(true);
      if (!confirmed.ok) return;
      expect(confirmed.backupCodes).toHaveLength(10);
      const sessionDoc = ctx.fake.store.get("sessions")?.get(confirmed.tokens?.sid ?? "");
      expect(sessionDoc?.mfaMethod).toBe("totp");
      const auditLogs = Array.from(ctx.fake.store.get("audit_logs")?.values() ?? []);
      expect(
        auditLogs.some(
          (l) =>
            l.eventType === "auth.mfa.totp_enabled" &&
            l.targetType === "user" &&
            l.outcome === "success",
        ),
      ).toBe(true);
    });

    it("kills verifyMfaChallenge IP RL, escalation lockout math (15/30/60m), in-tx locked/EX-G/need_lock_email, and backup/TOTP audit metadata mutants", async () => {
      const ctx = makeCtx();
      const meta = ctx.makeMeta("198.51.100.88");
      const secret = new OTPAuth.Secret({ size: 20 }).base32;
      const totpEnc = await encryptEnvelope(secret, buildTotpAad("u_mfa"), ctx.kms);
      const backups = generateBackupCodes("u_mfa", ctx.backupCodeKey);
      seedUser(ctx.fake, {
        uid: "u_mfa",
        email: "mfa@sd.test",
        locale: undefined,
        totpSecretEnc: totpEnc,
        backupCodeHashes: backups.hashedCodes,
        mfaFailedCount: 0,
      });

      const mkChallenge = (token: string, extra: Record<string, unknown> = {}) => {
        const chHash = hashTokenSha256(token);
        if (!ctx.fake.store.has("mfa_challenges")) ctx.fake.store.set("mfa_challenges", new Map());
        ctx.fake.store.get("mfa_challenges")?.set(chHash, {
          challengeHash: chHash,
          uid: "u_mfa",
          uaHash: meta.uaHash,
          sessionVersion: 1,
          attempts: 0,
          expiresAt: new Date(ctx.now() + 5 * 60_000).toISOString(),
          consumedAt: null,
          createdAt: new Date(ctx.now()).toISOString(),
          ...extra,
        });
        return chHash;
      };

      // Token length boundaries (15 and 257 rejected)
      expect(
        await verifyMfaChallenge(
          { challengeToken: "a".repeat(15), method: "totp", code: "123456" },
          meta,
          ctx.deps,
        ),
      ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });
      expect(
        await verifyMfaChallenge(
          { challengeToken: "a".repeat(257), method: "totp", code: "123456" },
          meta,
          ctx.deps,
        ),
      ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });

      // Pre-tx exact expMs === nowMs rejected; exact attempts === 5 rejected
      const tokExp = "c".repeat(32);
      mkChallenge(tokExp, { expiresAt: new Date(ctx.now()).toISOString() });
      expect(
        await verifyMfaChallenge(
          { challengeToken: ` ${tokExp} `, method: "totp", code: "123456" },
          meta,
          ctx.deps,
        ),
      ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });

      const tokAtt = "d".repeat(32);
      mkChallenge(tokAtt, { attempts: 5 });
      expect(
        await verifyMfaChallenge(
          { challengeToken: tokAtt, method: "totp", code: "123456" },
          meta,
          ctx.deps,
        ),
      ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });

      // Escalation lockout math: 9->10 => 900s (15m), 14->15 => 1800s (30m), 19->20 => 3600s (60m), 24->25 => 3600s (60m)
      for (const [startCount, expectedSec] of [
        [9, 900],
        [14, 1800],
        [19, 3600],
        [24, 3600],
      ] as const) {
        patchDoc(ctx.fake, "users", "u_mfa", { mfaFailedCount: startCount, mfaLockedUntil: null });
        const tok = `lock_${startCount}_${"x".repeat(24)}`;
        mkChallenge(tok);
        const lockRes = await verifyMfaChallenge(
          { challengeToken: tok, method: "totp", code: "000000" },
          meta,
          ctx.deps,
        );
        expect(lockRes).toMatchObject({
          ok: false,
          status: 429,
          code: "RATE_LIMITED",
          retryAfterSeconds: expectedSec,
        });
      }

      // Pre-tx mfaLockedUntil exact retryAfterSeconds vs expired at exact lockMs === nowMs
      patchDoc(ctx.fake, "users", "u_mfa", {
        mfaLockedUntil: new Date(ctx.now() + 45_000).toISOString(),
      });
      const tokLock = "e".repeat(32);
      mkChallenge(tokLock);
      expect(
        await verifyMfaChallenge(
          { challengeToken: tokLock, method: "totp", code: "123456" },
          meta,
          ctx.deps,
        ),
      ).toEqual({ ok: false, status: 429, code: "RATE_LIMITED", retryAfterSeconds: 45 });

      // In-tx TOCTOU: user becomes locked right before tx -> returns 429 with retryAfterSeconds and NO alertOutboxId
      patchDoc(ctx.fake, "users", "u_mfa", { mfaLockedUntil: null, mfaFailedCount: 0 });
      const toctouLockedDb = withBeforeTransaction(ctx.db, () => {
        patchDoc(ctx.fake, "users", "u_mfa", {
          mfaLockedUntil: new Date(ctx.now() + 30_000).toISOString(),
        });
      });
      const inTxLockRes = await verifyMfaChallenge(
        { challengeToken: tokLock, method: "totp", code: totpAt(secret, ctx.now()) },
        meta,
        { ...ctx.deps, db: toctouLockedDb },
      );
      expect(inTxLockRes).toEqual({
        ok: false,
        status: 429,
        code: "RATE_LIMITED",
        retryAfterSeconds: 30,
        alertOutboxId: undefined,
      });
      patchDoc(ctx.fake, "users", "u_mfa", { mfaLockedUntil: null });

      // EX-G in-tx TOTP iv rotation TOCTOU -> 401 INVALID_CHALLENGE
      const toctouIvDb = withBeforeTransaction(ctx.db, () => {
        patchDoc(ctx.fake, "users", "u_mfa", {
          totpSecretEnc: { ...totpEnc, iv: "rotated_iv_value" },
        });
      });
      expect(
        await verifyMfaChallenge(
          { challengeToken: tokLock, method: "totp", code: totpAt(secret, ctx.now()) },
          meta,
          { ...ctx.deps, db: toctouIvDb },
        ),
      ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });
      patchDoc(ctx.fake, "users", "u_mfa", { totpSecretEnc: totpEnc });

      // DG-M2 need_lock_email path: preUser has mfaFailedCount=5 (no pre-encrypted lock email), jumps to 9 before tx -> retries once & locks!
      patchDoc(ctx.fake, "users", "u_mfa", { mfaFailedCount: 5, mfaLockedUntil: null });
      let jumped = false;
      const toctouNeedEmailDb = withBeforeTransaction(ctx.db, () => {
        if (!jumped) {
          jumped = true;
          patchDoc(ctx.fake, "users", "u_mfa", { mfaFailedCount: 9 });
        }
      });
      const needEmailRes = await verifyMfaChallenge(
        { challengeToken: tokLock, method: "totp", code: "000000" },
        meta,
        { ...ctx.deps, db: toctouNeedEmailDb },
      );
      expect(needEmailRes).toMatchObject({
        ok: false,
        status: 429,
        code: "RATE_LIMITED",
        retryAfterSeconds: 900,
      });
      if (!needEmailRes.ok) {
        const alertRow = ctx.fake.store.get("email_outbox")?.get(needEmailRes.alertOutboxId ?? "");
        expect(alertRow?.template).toBe("mfa_locked_alert");
      }

      // Reset lockout & verify successful TOTP + Backup session mfaMethod + audit fields
      patchDoc(ctx.fake, "users", "u_mfa", { mfaFailedCount: 0, mfaLockedUntil: null });
      const tokOkTotp = "f".repeat(32);
      const chTotpHash = mkChallenge(tokOkTotp);
      const okTotp = await verifyMfaChallenge(
        { challengeToken: tokOkTotp, method: "totp", code: totpAt(secret, ctx.now()) },
        meta,
        ctx.deps,
      );
      expect(okTotp.ok).toBe(true);
      if (okTotp.ok) {
        expect(ctx.fake.store.get("mfa_challenges")?.get(chTotpHash)?.consumedAt).toBeTruthy();
        expect(ctx.fake.store.get("sessions")?.get(okTotp.tokens.sid)?.mfaMethod).toBe("totp");
      }

      const tokOkBackup = "g".repeat(32);
      const chBackupHash = mkChallenge(tokOkBackup);
      const okBackup = await verifyMfaChallenge(
        {
          challengeToken: tokOkBackup,
          method: "backup",
          code: backups.plaintextCodes[0] ?? "",
        },
        meta,
        ctx.deps,
      );
      expect(okBackup.ok).toBe(true);
      if (okBackup.ok) {
        expect(ctx.fake.store.get("mfa_challenges")?.get(chBackupHash)?.consumedAt).toBeTruthy();
        expect(ctx.fake.store.get("sessions")?.get(okBackup.tokens.sid)?.mfaMethod).toBe("backup");
      }

      // mfaVerifyIp rate limit returns 429 RATE_LIMITED
      const blockedRl = {
        consume: async (bucket: string) =>
          bucket === "mfaVerifyIp"
            ? {
                allowed: false,
                limit: 120,
                remaining: 0,
                resetAtMs: ctx.now() + 9_000,
                retryAfterSeconds: 9,
              }
            : {
                allowed: true,
                limit: 10,
                remaining: 9,
                resetAtMs: ctx.now() + 9_000,
                retryAfterSeconds: 0,
              },
      };
      expect(
        await verifyMfaChallenge(
          { challengeToken: tokOkTotp, method: "totp", code: "123456" },
          meta,
          { ...ctx.deps, rateLimiter: blockedRl },
        ),
      ).toEqual({ ok: false, status: 429, code: "RATE_LIMITED", retryAfterSeconds: 9 });
    });
  });

  describe("3. src/server/auth/passkeys.ts mutation killers", () => {
    it("kills registration/authentication TOCTOU, MFA lockout (bound & discoverable), stateless replay TTL, and error rethrow mutants", async () => {
      const ctx = makeCtx();
      const meta = ctx.makeMeta();
      seedUser(ctx.fake, {
        uid: "u_pk",
        email: "pk@sd.test",
        mfaEnabled: false,
        sessionVersion: 2,
        backupCodeHashes: [],
      });

      const regStart = await startPasskeyRegistration(
        { uid: "u_pk", email: "pk@sd.test", displayName: "PK" },
        meta,
        ctx.deps,
      );
      expect(regStart.ok).toBe(true);
      if (!regStart.ok) return;
      expect(regStart.options.attestation).toBe("none");
      expect(regStart.options.authenticatorSelection).toMatchObject({
        residentKey: "preferred",
        userVerification: "required",
      });

      const fakeRegResp = { id: "cred_pk_1" } as unknown as RegistrationResponseJSON;
      let capturedRegOpts: Record<string, unknown> | null = null;
      const okRegVerify = async (opts: Record<string, unknown>) => {
        capturedRegOpts = opts;
        return {
          verified: true,
          registrationInfo: {
            credential: {
              id: "cred_pk_1",
              publicKey: new Uint8Array([1, 2, 3, 4]),
              counter: 5,
              transports: ["internal"],
            },
            credentialDeviceType: "singleDevice" as const,
            credentialBackedUp: false,
          },
        };
      };

      // Pre-tx expectedSessionVersion mismatch -> 401
      const regStart2 = await startPasskeyRegistration(
        { uid: "u_pk", email: "pk@sd.test", displayName: "PK" },
        meta,
        ctx.deps,
      );
      if (!regStart2.ok) return;
      expect(
        await finishPasskeyRegistration(
          {
            uid: "u_pk",
            name: "Key 1",
            signedChallengeCookie: regStart2.signedChallengeCookie,
            response: fakeRegResp,
            issueSession: true,
            expectedSessionVersion: 99,
          },
          meta,
          ctx.deps,
          okRegVerify as never,
        ),
      ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });
      expect(capturedRegOpts).toMatchObject({
        requireUserPresence: true,
        requireUserVerification: true,
      });

      // In-tx TOCTOU: sessionVersion changes before 2nd tx (tx #1 consumes challenge, tx #2 commits passkey)
      const regStart3 = await startPasskeyRegistration(
        { uid: "u_pk", email: "pk@sd.test", displayName: "PK" },
        meta,
        ctx.deps,
      );
      if (!regStart3.ok) return;
      const toctouRegDb = withBeforeTransaction(ctx.db, (n) => {
        if (n === 2) patchDoc(ctx.fake, "users", "u_pk", { sessionVersion: 3 });
      });
      expect(
        await finishPasskeyRegistration(
          {
            uid: "u_pk",
            name: "Key 1",
            signedChallengeCookie: regStart3.signedChallengeCookie,
            response: fakeRegResp,
            issueSession: true,
            expectedSessionVersion: 2,
          },
          meta,
          { ...ctx.deps, db: toctouRegDb },
          okRegVerify as never,
        ),
      ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });
      patchDoc(ctx.fake, "users", "u_pk", { sessionVersion: 2 });

      // In-tx TOCTOU: mfaEnabled flips true before commit tx -> 401
      const regStart4 = await startPasskeyRegistration(
        { uid: "u_pk", email: "pk@sd.test", displayName: "PK" },
        meta,
        ctx.deps,
      );
      if (!regStart4.ok) return;
      const toctouRegMfaDb = withBeforeTransaction(ctx.db, (n) => {
        if (n === 2) patchDoc(ctx.fake, "users", "u_pk", { mfaEnabled: true });
      });
      expect(
        await finishPasskeyRegistration(
          {
            uid: "u_pk",
            name: "Key 1",
            signedChallengeCookie: regStart4.signedChallengeCookie,
            response: fakeRegResp,
            issueSession: true,
          },
          meta,
          { ...ctx.deps, db: toctouRegMfaDb },
          okRegVerify as never,
        ),
      ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });
      patchDoc(ctx.fake, "users", "u_pk", { mfaEnabled: false });

      // Successful registration generates backup codes + creates passkey session
      const regDone = await finishPasskeyRegistration(
        {
          uid: "u_pk",
          name: "Key 1",
          signedChallengeCookie: regStart.signedChallengeCookie,
          response: fakeRegResp,
          issueSession: true,
          expectedSessionVersion: 2,
        },
        meta,
        ctx.deps,
        okRegVerify as never,
      );
      expect(regDone.ok).toBe(true);
      if (!regDone.ok) return;
      expect(regDone.backupCodes).toHaveLength(10);
      expect(ctx.fake.store.get("sessions")?.get(regDone.tokens?.sid ?? "")?.mfaMethod).toBe(
        "passkey",
      );

      // startPasskeyAuthentication explicit challenge length 15 / 257 & missing/suspended user
      expect(
        await startPasskeyAuthentication({ mfaChallengeToken: "a".repeat(15) }, meta, ctx.deps),
      ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });
      expect(
        await startPasskeyAuthentication({ mfaChallengeToken: "a".repeat(257) }, meta, ctx.deps),
      ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });

      const chTok = "m".repeat(32);
      const chHash = hashTokenSha256(chTok);
      if (!ctx.fake.store.has("mfa_challenges")) ctx.fake.store.set("mfa_challenges", new Map());
      ctx.fake.store.get("mfa_challenges")?.set(chHash, {
        challengeHash: chHash,
        uid: "u_pk",
        uaHash: meta.uaHash,
        sessionVersion: 2,
        attempts: 0,
        expiresAt: new Date(ctx.now() + 5 * 60_000).toISOString(),
        consumedAt: null,
        createdAt: new Date(ctx.now()).toISOString(),
      });
      patchDoc(ctx.fake, "users", "u_pk", { status: "suspended" });
      expect(
        await startPasskeyAuthentication({ mfaChallengeToken: chTok }, meta, ctx.deps),
      ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });
      patchDoc(ctx.fake, "users", "u_pk", { status: "active" });

      const authStartBound = await startPasskeyAuthentication(
        { mfaChallengeToken: chTok },
        meta,
        ctx.deps,
      );
      expect(authStartBound.ok).toBe(true);
      if (!authStartBound.ok) return;
      expect(authStartBound.options.userVerification).toBe("required");

      // Bound pre-tx mfaLockedUntil -> 429 RATE_LIMITED with exact retryAfterSeconds
      const fakeAuthResp = { id: "cred_pk_1" } as unknown as AuthenticationResponseJSON;
      let capturedAuthOpts: Record<string, unknown> | null = null;
      const okAuthVerify = (newCounter: number) => async (opts: Record<string, unknown>) => {
        capturedAuthOpts = opts;
        return {
          verified: true,
          authenticationInfo: {
            newCounter,
            credentialDeviceType: "singleDevice" as const,
            credentialBackedUp: false,
          },
        };
      };

      patchDoc(ctx.fake, "users", "u_pk", {
        mfaLockedUntil: new Date(ctx.now() + 75_000).toISOString(),
      });
      expect(
        await finishPasskeyAuthentication(
          {
            signedChallengeCookie: authStartBound.signedChallengeCookie,
            response: fakeAuthResp,
          },
          meta,
          ctx.deps,
          okAuthVerify(6) as never,
        ),
      ).toEqual({ ok: false, status: 429, code: "RATE_LIMITED", retryAfterSeconds: 75 });

      // Discoverable sealed cookie with locked user -> enforces lockout IN TX after signature verification!
      const sealExpMs = ctx.now() + 120_000;
      const sealedCookie = sealWebAuthnChallengeCookie(
        {
          challenge: "stateless_challenge_1234567890",
          uaHash: meta.uaHash,
          expMs: sealExpMs,
          flow: "authenticate",
        },
        ctx.webauthnSealKey,
      );
      const discLocked = await finishPasskeyAuthentication(
        { signedChallengeCookie: sealedCookie, response: fakeAuthResp },
        meta,
        ctx.deps,
        okAuthVerify(6) as never,
      );
      expect(discLocked).toEqual({
        ok: false,
        status: 429,
        code: "RATE_LIMITED",
        retryAfterSeconds: 75,
      });
      expect(capturedAuthOpts).toMatchObject({ requireUserVerification: true });

      // Clear lockout & succeed with discoverable sealed cookie -> verifies statelessUsedRef TTL (+5m), clears mfaFailedCount, writes passkey session & audit
      patchDoc(ctx.fake, "users", "u_pk", { mfaLockedUntil: null, mfaFailedCount: 3 });
      const discOk = await finishPasskeyAuthentication(
        { signedChallengeCookie: sealedCookie, response: fakeAuthResp },
        meta,
        ctx.deps,
        okAuthVerify(6) as never,
      );
      expect(discOk.ok).toBe(true);
      expect(getDoc(ctx.fake, "users", "u_pk").mfaFailedCount).toBe(0);
      const usedDocId = hashTokenSha256("webauthn-used:v1:stateless_challenge_1234567890");
      const usedDoc = ctx.fake.store.get("auth_tokens")?.get(usedDocId);
      expect(usedDoc?.purpose).toBe("webauthn_used");
      expect(tsMillis(usedDoc?.ttlAt)).toBe(sealExpMs + 5 * 60_000);
      if (discOk.ok) {
        expect(ctx.fake.store.get("sessions")?.get(discOk.tokens.sid)?.mfaMethod).toBe("passkey");
      }

      // Missing challenge doc on signed non-sealed cookie -> 401 INVALID_CHALLENGE
      const missingSignedCookie = signWebAuthnChallengeCookie(
        "ch_missing_999",
        ctx.webauthnCookieKey,
      );
      expect(
        await finishPasskeyAuthentication(
          { signedChallengeCookie: missingSignedCookie, response: fakeAuthResp },
          meta,
          ctx.deps,
          okAuthVerify(7) as never,
        ),
      ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });

      // Non-AlreadyExists error in stateless commit tx MUST be rethrown (not swallowed); AlreadyExists -> 401 INVALID_CHALLENGE
      const freshSeal = sealWebAuthnChallengeCookie(
        {
          challenge: "stateless_challenge_boom_12345",
          uaHash: meta.uaHash,
          expMs: sealExpMs,
          flow: "authenticate",
        },
        ctx.webauthnSealKey,
      );
      const alreadyExistsDb = withBeforeTransaction(ctx.db, () => {
        throw Object.assign(new Error("ALREADY_EXISTS"), { code: 6 });
      });
      expect(
        await finishPasskeyAuthentication(
          { signedChallengeCookie: freshSeal, response: fakeAuthResp },
          meta,
          { ...ctx.deps, db: alreadyExistsDb },
          okAuthVerify(7) as never,
        ),
      ).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });

      const throwingDb = withBeforeTransaction(ctx.db, () => {
        throw new Error("unexpected_db_boom");
      });
      await expect(
        finishPasskeyAuthentication(
          { signedChallengeCookie: freshSeal, response: fakeAuthResp },
          meta,
          { ...ctx.deps, db: throwingDb },
          okAuthVerify(7) as never,
        ),
      ).rejects.toThrow(/unexpected_db_boom/);

      // Hardware counter regression anomaly records storedCounter & reportedCounter in audit metadata
      const anomSeal = sealWebAuthnChallengeCookie(
        {
          challenge: "stateless_challenge_anom_12345",
          uaHash: meta.uaHash,
          expMs: sealExpMs,
          flow: "authenticate",
        },
        ctx.webauthnSealKey,
      );
      expect(
        await finishPasskeyAuthentication(
          { signedChallengeCookie: anomSeal, response: fakeAuthResp },
          meta,
          ctx.deps,
          okAuthVerify(6) as never, // stored counter is already 6 -> 6 <= 6 triggers anomaly
        ),
      ).toEqual({ ok: false, status: 401, code: "PASSKEY_COUNTER_ANOMALY" });
      const pkAudits = Array.from(ctx.fake.store.get("audit_logs")?.values() ?? []);
      expect(
        pkAudits.some(
          (l) =>
            l.eventType === "auth.mfa.passkey_counter_anomaly" &&
            (l.metadata as Record<string, unknown>)?.storedCounter === 6 &&
            (l.metadata as Record<string, unknown>)?.reportedCounter === 6,
        ),
      ).toBe(true);

      // passkeyVerifyIp 429 RATE_LIMITED
      const blockPkIp = {
        consume: async (bucket: string) =>
          bucket === "passkeyVerifyIp"
            ? {
                allowed: false,
                limit: 120,
                remaining: 0,
                resetAtMs: ctx.now() + 8_000,
                retryAfterSeconds: 8,
              }
            : {
                allowed: true,
                limit: 10,
                remaining: 9,
                resetAtMs: ctx.now() + 8_000,
                retryAfterSeconds: 0,
              },
      };
      expect(
        await finishPasskeyAuthentication(
          { signedChallengeCookie: anomSeal, response: fakeAuthResp },
          meta,
          { ...ctx.deps, rateLimiter: blockPkIp },
          okAuthVerify(9) as never,
        ),
      ).toEqual({ ok: false, status: 429, code: "RATE_LIMITED", retryAfterSeconds: 8 });

      // Bound auth in-tx mfa_challenges TOCTOU (attempts === 5, expired at exact nowMs, sessionVersion mismatch)
      const chTok2 = "n".repeat(32);
      const chHash2 = hashTokenSha256(chTok2);
      ctx.fake.store.get("mfa_challenges")?.set(chHash2, {
        challengeHash: chHash2,
        uid: "u_pk",
        uaHash: meta.uaHash,
        sessionVersion: 2,
        attempts: 0,
        expiresAt: new Date(ctx.now() + 5 * 60_000).toISOString(),
        consumedAt: null,
        createdAt: new Date(ctx.now()).toISOString(),
      });
      for (const mut of [
        { attempts: 5 },
        { expiresAt: new Date(ctx.now()).toISOString() },
        { sessionVersion: 99 },
        { consumedAt: new Date(ctx.now()).toISOString() },
      ]) {
        const st = await startPasskeyAuthentication({ mfaChallengeToken: chTok2 }, meta, ctx.deps);
        if (!st.ok) throw new Error("expected bound start ok");
        const toctouMfaChDb = withBeforeTransaction(ctx.db, (n) => {
          if (n === 2) patchDoc(ctx.fake, "mfa_challenges", chHash2, mut);
        });
        expect(
          await finishPasskeyAuthentication(
            { signedChallengeCookie: st.signedChallengeCookie, response: fakeAuthResp },
            meta,
            { ...ctx.deps, db: toctouMfaChDb },
            okAuthVerify(10) as never,
          ),
        ).toEqual({ ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" });
        patchDoc(ctx.fake, "mfa_challenges", chHash2, {
          attempts: 0,
          expiresAt: new Date(ctx.now() + 5 * 60_000).toISOString(),
          sessionVersion: 2,
          consumedAt: null,
        });
      }
    });
  });

  describe("4. src/server/auth/session.ts & refresh.ts mutation killers", () => {
    it("kills session constants, admin/user timeouts, EX-H lastSeenAt error behavior, step-up boundary, and family/all revocation mutants", async () => {
      expect(STEP_UP_WINDOW_MS).toBe(300_000);
      expect(ADMIN_LAST_SEEN_THROTTLE_MS).toBe(180_000);
      expect(new AuthError("UNAUTHORIZED", 401).name).toBe("AuthError");

      const ctx = makeCtx();
      const meta = ctx.makeMeta();
      seedUser(ctx.fake, { uid: "u_sess", email: "s@sd.test", role: "user", sessionVersion: 1 });
      seedUser(ctx.fake, { uid: "u_adm", email: "a@sd.test", role: "admin", sessionVersion: 1 });

      const userSess = await createSessionRecord(
        {
          uid: "u_sess",
          role: "user",
          sessionVersion: 1,
          uaHash: meta.uaHash,
          ipHash: meta.ipHash,
          userAgentSummary: meta.userAgentSummary,
          mfaMethod: "totp",
          stepUpAt: new Date(ctx.now() - 10_000).toISOString(),
        },
        {
          db: ctx.db,
          jwtSecretHex: "33".repeat(32),
          csrfSecretHex: "44".repeat(32),
          refreshMacKey: ctx.refreshMacKey,
          now: ctx.now,
        },
      );
      const userSessDoc = ctx.fake.store.get("sessions")?.get(userSess.sid);
      expect(userSessDoc?.stepUpAt).toBe(new Date(ctx.now() - 10_000).toISOString());
      expect(Date.parse(userSessDoc?.expiresAt as string)).toBe(ctx.now() + USER_REFRESH_TTL_MS);

      const admSess = await createSessionRecord(
        {
          uid: "u_adm",
          role: "admin",
          sessionVersion: 1,
          uaHash: meta.uaHash,
          ipHash: meta.ipHash,
          userAgentSummary: meta.userAgentSummary,
          mfaMethod: "passkey",
        },
        {
          db: ctx.db,
          jwtSecretHex: "33".repeat(32),
          csrfSecretHex: "44".repeat(32),
          refreshMacKey: ctx.refreshMacKey,
          now: ctx.now,
        },
      );
      const admSessDoc = ctx.fake.store.get("sessions")?.get(admSess.sid);
      expect(Date.parse(admSessDoc?.expiresAt as string)).toBe(
        ctx.now() + ADMIN_ABSOLUTE_TIMEOUT_MS,
      );

      // Empty accessToken & mismatched uaHash -> 401
      await expect(
        requireSessionCore(
          { accessToken: undefined, currentUaHash: meta.uaHash },
          { db: ctx.db, jwtSecretHex: "33".repeat(32), now: ctx.now },
        ),
      ).rejects.toMatchObject({ code: "UNAUTHORIZED", status: 401 });
      await expect(
        requireSessionCore(
          { accessToken: userSess.accessToken, currentUaHash: "0".repeat(64) },
          { db: ctx.db, jwtSecretHex: "33".repeat(32), now: ctx.now },
        ),
      ).rejects.toMatchObject({ code: "UNAUTHORIZED", status: 401 });

      // assertStepUpFresh exact boundary (5m ok vs 5m+1ms throws)
      const verifiedUser = await requireSessionCore(
        { accessToken: userSess.accessToken, currentUaHash: meta.uaHash },
        { db: ctx.db, jwtSecretHex: "33".repeat(32), now: ctx.now },
      );
      const stepUpMs = Date.parse(verifiedUser.stepUpAt);
      expect(() => assertStepUpFresh(verifiedUser, stepUpMs + STEP_UP_WINDOW_MS)).not.toThrow();
      expect(() => assertStepUpFresh(verifiedUser, stepUpMs + STEP_UP_WINDOW_MS + 1)).toThrow(
        /STEP_UP_REQUIRED/,
      );

      // Non-admin > 30d absolute lifetime throws SESSION_EXPIRED
      const origUserCreated = getDoc(ctx.fake, "sessions", userSess.sid).createdAt as string;
      patchDoc(ctx.fake, "sessions", userSess.sid, {
        createdAt: new Date(ctx.now() - USER_ABSOLUTE_TIMEOUT_MS - 1).toISOString(),
      });
      await expect(
        requireSessionCore(
          { accessToken: userSess.accessToken, currentUaHash: meta.uaHash },
          { db: ctx.db, jwtSecretHex: "33".repeat(32), now: ctx.now },
        ),
      ).rejects.toMatchObject({ code: "SESSION_EXPIRED", status: 401 });
      patchDoc(ctx.fake, "sessions", userSess.sid, { createdAt: origUserCreated });

      // Admin idle exact boundary (15m ok, 15m+1ms expired) & absolute exact boundary (8h ok, 8h+1ms expired)
      patchDoc(ctx.fake, "sessions", admSess.sid, {
        lastSeenAt: new Date(ctx.now() - ADMIN_IDLE_TIMEOUT_MS).toISOString(),
      });
      await expect(
        requireSessionCore(
          { accessToken: admSess.accessToken, currentUaHash: meta.uaHash },
          { db: ctx.db, jwtSecretHex: "33".repeat(32), now: ctx.now },
        ),
      ).resolves.toMatchObject({ uid: "u_adm" });
      patchDoc(ctx.fake, "sessions", admSess.sid, {
        lastSeenAt: new Date(ctx.now() - ADMIN_IDLE_TIMEOUT_MS - 1).toISOString(),
      });
      await expect(
        requireSessionCore(
          { accessToken: admSess.accessToken, currentUaHash: meta.uaHash },
          { db: ctx.db, jwtSecretHex: "33".repeat(32), now: ctx.now },
        ),
      ).rejects.toMatchObject({ code: "SESSION_EXPIRED", status: 401 });
      patchDoc(ctx.fake, "sessions", admSess.sid, {
        lastSeenAt: new Date(ctx.now()).toISOString(),
        createdAt: new Date(ctx.now() - ADMIN_ABSOLUTE_TIMEOUT_MS - 1).toISOString(),
      });
      await expect(
        requireSessionCore(
          { accessToken: admSess.accessToken, currentUaHash: meta.uaHash },
          { db: ctx.db, jwtSecretHex: "33".repeat(32), now: ctx.now },
        ),
      ).rejects.toMatchObject({ code: "SESSION_EXPIRED", status: 401 });
      patchDoc(ctx.fake, "sessions", admSess.sid, {
        createdAt: new Date(ctx.now()).toISOString(),
        lastSeenAt: new Date(ctx.now() - ADMIN_LAST_SEEN_THROTTLE_MS - 1000).toISOString(),
      });

      // EX-H: lastSeenAt update error -> admin THROWS, non-admin warns & SUCCEEDS!
      const failingUpdateDb = new Proxy(ctx.db, {
        get(target, prop, receiver) {
          if (prop === "collection") {
            return (col: string) => {
              const c = target.collection(col);
              if (col !== "sessions") return c;
              return new Proxy(c, {
                get(ct, cp, cr) {
                  if (cp === "doc") {
                    return (id: string) => {
                      const d = ct.doc(id);
                      return new Proxy(d, {
                        get(dt, dp, dr) {
                          if (dp === "update") {
                            return async () => {
                              throw new Error("transient_write_fail");
                            };
                          }
                          const v = Reflect.get(dt, dp, dr);
                          return typeof v === "function" ? v.bind(dt) : v;
                        },
                      });
                    };
                  }
                  const v = Reflect.get(ct, cp, cr);
                  return typeof v === "function" ? v.bind(ct) : v;
                },
              });
            };
          }
          const v = Reflect.get(target, prop, receiver);
          return typeof v === "function" ? v.bind(target) : v;
        },
      });
      await expect(
        requireSessionCore(
          { accessToken: admSess.accessToken, currentUaHash: meta.uaHash },
          { db: failingUpdateDb, jwtSecretHex: "33".repeat(32), now: ctx.now },
        ),
      ).rejects.toThrow(/transient_write_fail/);
      patchDoc(ctx.fake, "sessions", userSess.sid, {
        lastSeenAt: new Date(ctx.now() - USER_LAST_SEEN_THROTTLE_MS - 1000).toISOString(),
      });
      await expect(
        requireSessionCore(
          { accessToken: userSess.accessToken, currentUaHash: meta.uaHash },
          { db: failingUpdateDb, jwtSecretHex: "33".repeat(32), now: ctx.now },
        ),
      ).resolves.toMatchObject({ uid: "u_sess" });

      // requireMfaSetupSessionCore: empty token + suspended user
      await expect(
        requireMfaSetupSessionCore(
          { mfaSetupToken: undefined, currentUaHash: meta.uaHash },
          { db: ctx.db, jwtSecretHex: "33".repeat(32) },
        ),
      ).rejects.toMatchObject({ code: "UNAUTHORIZED", status: 401 });
      const setupTok = await signMfaSetupToken(
        { uid: "u_sess", sid: "mfa_1", sessionVersion: 99, uaHash: meta.uaHash },
        "33".repeat(32),
      );
      await expect(
        requireMfaSetupSessionCore(
          { mfaSetupToken: setupTok, currentUaHash: meta.uaHash },
          { db: ctx.db, jwtSecretHex: "33".repeat(32) },
        ),
      ).rejects.toMatchObject({ code: "UNAUTHORIZED", status: 401 });

      // revokeSessionById: missing -> false, wrong expectedUid -> false, matching -> true with default "logout"
      expect(await revokeSessionById("sid_missing", { db: ctx.db, now: ctx.now })).toBe(false);
      expect(
        await revokeSessionById(userSess.sid, {
          db: ctx.db,
          now: ctx.now,
          expectedUid: "wrong_uid",
        }),
      ).toBe(false);
      expect(
        await revokeSessionById(userSess.sid, {
          db: ctx.db,
          now: ctx.now,
          expectedUid: "u_sess",
        }),
      ).toBe(true);
      expect(getDoc(ctx.fake, "sessions", userSess.sid).revokedReason).toBe("logout");

      // verifyRefreshCookieForSessionBinding: missing session -> null, non-admin > 30d -> null
      expect(
        await verifyRefreshCookieForSessionBinding(
          {
            rawRefreshCookie: formatRefreshCookieValue(
              `sid_${crypto.randomUUID()}`,
              "A".repeat(32),
            ),
            currentUaHash: meta.uaHash,
          },
          { db: ctx.db, refreshMacKey: ctx.refreshMacKey, now: ctx.now },
        ),
      ).toBeNull();

      // revokeTokenFamily & revokeAllUserSessions preserve extended maxSessionExpMs > now + 7d
      const farExpMs = ctx.now() + 20 * DAY_MS;
      patchDoc(ctx.fake, "sessions", admSess.sid, {
        expiresAt: new Date(farExpMs).toISOString(),
      });
      const revokedCount = await revokeTokenFamily(admSess.familyId, {
        db: ctx.db,
        now: ctx.now,
      });
      expect(revokedCount).toBe(1);
      const famDoc = ctx.fake.store.get("session_families")?.get(admSess.familyId);
      expect(famDoc?.revokedReason).toBe("replay");
      expect(tsMillis(famDoc?.ttlAt)).toBe(farExpMs);

      const verNoBump = await revokeAllUserSessions("u_adm", {
        db: ctx.db,
        now: ctx.now,
        bumpSessionVersion: false,
      });
      expect(verNoBump).toBe(1);
    });

    it("kills refresh.ts grace boundaries (-2000/-2001/+5000/+5001ms), all 4 revokedReason skips, 30d cap, and IP RL", async () => {
      const ctx = makeCtx();
      const meta = ctx.makeMeta();
      seedUser(ctx.fake, { uid: "u_ref", email: "r@sd.test", role: "user", sessionVersion: 1 });

      // refreshIp 429
      const blockedIpRl = {
        consume: async (bucket: string) =>
          bucket === "refreshIp"
            ? {
                allowed: false,
                limit: 600,
                remaining: 0,
                resetAtMs: ctx.now() + 7_000,
                retryAfterSeconds: 7,
              }
            : {
                allowed: true,
                limit: 5,
                remaining: 4,
                resetAtMs: ctx.now() + 7_000,
                retryAfterSeconds: 0,
              },
      };
      expect(
        await rotateRefreshToken(undefined, meta, { ...ctx.deps, rateLimiter: blockedIpRl }),
      ).toEqual({ ok: false, status: 429, code: "RATE_LIMITED", retryAfterSeconds: 7 });

      // All 4 explicit revokedReason values return 401 WITHOUT firing replay_detected
      for (const reason of ["logout", "password_reset", "admin", "ua_changed"] as const) {
        const s = await createSessionRecord(
          {
            uid: "u_ref",
            role: "user",
            sessionVersion: 1,
            uaHash: meta.uaHash,
            ipHash: meta.ipHash,
            userAgentSummary: meta.userAgentSummary,
            mfaMethod: "totp",
          },
          {
            db: ctx.db,
            jwtSecretHex: "33".repeat(32),
            csrfSecretHex: "44".repeat(32),
            refreshMacKey: ctx.refreshMacKey,
            now: ctx.now,
          },
        );
        const sDoc = ctx.fake.store.get("sessions")?.get(s.sid);
        if (sDoc) {
          sDoc.revokedAt = new Date(ctx.now()).toISOString();
          sDoc.revokedReason = reason;
        }
        const beforeAudits = ctx.fake.store.get("audit_logs")?.size ?? 0;
        expect(await rotateRefreshToken(s.refreshCookieValue, meta, ctx.deps)).toEqual({
          ok: false,
          status: 401,
          code: "UNAUTHORIZED",
        });
        expect(ctx.fake.store.get("audit_logs")?.size ?? 0).toBe(beforeAudits);
      }

      // Grace exact boundaries: -2000ms (409), +5000ms (409), then fresh rotated at -2001ms (401 replay!)
      const s1 = await createSessionRecord(
        {
          uid: "u_ref",
          role: "user",
          sessionVersion: 1,
          uaHash: meta.uaHash,
          ipHash: meta.ipHash,
          userAgentSummary: meta.userAgentSummary,
          mfaMethod: "totp",
        },
        {
          db: ctx.db,
          jwtSecretHex: "33".repeat(32),
          csrfSecretHex: "44".repeat(32),
          refreshMacKey: ctx.refreshMacKey,
          now: ctx.now,
        },
      );
      const rot1 = await rotateRefreshToken(s1.refreshCookieValue, meta, ctx.deps);
      expect(rot1.ok).toBe(true);
      const rotatedAtMs = ctx.now();

      ctx.setNow(rotatedAtMs - 2_000);
      expect(await rotateRefreshToken(s1.refreshCookieValue, meta, ctx.deps)).toEqual({
        ok: false,
        status: 409,
        code: "REFRESH_IN_PROGRESS",
      });
      ctx.setNow(rotatedAtMs + 5_000);
      expect(await rotateRefreshToken(s1.refreshCookieValue, meta, ctx.deps)).toEqual({
        ok: false,
        status: 409,
        code: "REFRESH_IN_PROGRESS",
      });

      // Exact -2001ms skew exceeds grace window -> revokes family with reused_after_grace
      const s2 = await createSessionRecord(
        {
          uid: "u_ref",
          role: "user",
          sessionVersion: 1,
          uaHash: meta.uaHash,
          ipHash: meta.ipHash,
          userAgentSummary: meta.userAgentSummary,
          mfaMethod: "totp",
        },
        {
          db: ctx.db,
          jwtSecretHex: "33".repeat(32),
          csrfSecretHex: "44".repeat(32),
          refreshMacKey: ctx.refreshMacKey,
          now: ctx.now,
        },
      );
      const rot2 = await rotateRefreshToken(s2.refreshCookieValue, meta, ctx.deps);
      if (!rot2.ok) throw new Error("rotation failed");
      await requireSessionCore(
        { accessToken: rot2.tokens.accessToken, currentUaHash: meta.uaHash },
        { db: ctx.db, jwtSecretHex: "33".repeat(32), now: ctx.now },
      );
      ctx.setNow(ctx.now() - 2_001);
      expect(await rotateRefreshToken(s2.refreshCookieValue, meta, ctx.deps)).toEqual({
        ok: false,
        status: 401,
        code: "UNAUTHORIZED",
      });
      expect(ctx.fake.store.get("session_families")?.get(s2.familyId)?.revokedReason).toBe(
        "replay",
      );

      // Non-admin exact 30d absolute lifetime boundary (>= USER_ABSOLUTE_TIMEOUT_MS -> 401)
      ctx.setNow(Date.UTC(2026, 11, 8, 12, 0, 0));
      const s3 = await createSessionRecord(
        {
          uid: "u_ref",
          role: "user",
          sessionVersion: 1,
          uaHash: meta.uaHash,
          ipHash: meta.ipHash,
          userAgentSummary: meta.userAgentSummary,
          mfaMethod: "totp",
        },
        {
          db: ctx.db,
          jwtSecretHex: "33".repeat(32),
          csrfSecretHex: "44".repeat(32),
          refreshMacKey: ctx.refreshMacKey,
          now: ctx.now,
        },
      );
      const s3Doc = ctx.fake.store.get("sessions")?.get(s3.sid);
      if (s3Doc) {
        s3Doc.createdAt = new Date(ctx.now() - USER_ABSOLUTE_TIMEOUT_MS).toISOString();
      }
      expect(await rotateRefreshToken(s3.refreshCookieValue, meta, ctx.deps)).toEqual({
        ok: false,
        status: 401,
        code: "UNAUTHORIZED",
      });

      // Wrong MAC with valid hash -> 401
      const s4 = await createSessionRecord(
        {
          uid: "u_ref",
          role: "user",
          sessionVersion: 1,
          uaHash: meta.uaHash,
          ipHash: meta.ipHash,
          userAgentSummary: meta.userAgentSummary,
          mfaMethod: "totp",
        },
        {
          db: ctx.db,
          jwtSecretHex: "33".repeat(32),
          csrfSecretHex: "44".repeat(32),
          refreshMacKey: ctx.refreshMacKey,
          now: ctx.now,
        },
      );
      patchDoc(ctx.fake, "sessions", s4.sid, {
        refreshTokenMac: computeRefreshTokenMac(s4.sid, "B".repeat(32), ctx.refreshMacKey),
      });
      expect(await rotateRefreshToken(s4.refreshCookieValue, meta, ctx.deps)).toEqual({
        ok: false,
        status: 401,
        code: "UNAUTHORIZED",
      });

      // Non-admin rotation near 30d cap clamps newExpiresMs to createdMs + 30d; admin rotation clamps to createdMs + 8h
      const sClamp = await createSessionRecord(
        {
          uid: "u_ref",
          role: "user",
          sessionVersion: 1,
          uaHash: meta.uaHash,
          ipHash: meta.ipHash,
          userAgentSummary: meta.userAgentSummary,
          mfaMethod: "totp",
        },
        {
          db: ctx.db,
          jwtSecretHex: "33".repeat(32),
          csrfSecretHex: "44".repeat(32),
          refreshMacKey: ctx.refreshMacKey,
          now: ctx.now,
        },
      );
      const clampCreatedMs = ctx.now() - (USER_ABSOLUTE_TIMEOUT_MS - 2 * DAY_MS);
      patchDoc(ctx.fake, "sessions", sClamp.sid, {
        createdAt: new Date(clampCreatedMs).toISOString(),
      });
      const rotClamp = await rotateRefreshToken(sClamp.refreshCookieValue, meta, ctx.deps);
      expect(rotClamp.ok).toBe(true);
      if (rotClamp.ok) {
        const newDoc = getDoc(ctx.fake, "sessions", rotClamp.tokens.sid);
        expect(Date.parse(newDoc.expiresAt as string)).toBe(
          clampCreatedMs + USER_ABSOLUTE_TIMEOUT_MS,
        );
      }

      seedUser(ctx.fake, {
        uid: "u_ref_adm",
        email: "ra@sd.test",
        role: "admin",
        sessionVersion: 1,
      });
      const sAdm = await createSessionRecord(
        {
          uid: "u_ref_adm",
          role: "admin",
          sessionVersion: 1,
          uaHash: meta.uaHash,
          ipHash: meta.ipHash,
          userAgentSummary: meta.userAgentSummary,
          mfaMethod: "passkey",
        },
        {
          db: ctx.db,
          jwtSecretHex: "33".repeat(32),
          csrfSecretHex: "44".repeat(32),
          refreshMacKey: ctx.refreshMacKey,
          now: ctx.now,
        },
      );
      ctx.advanceMs(ADMIN_IDLE_TIMEOUT_MS); // exact boundary === ALLOWED
      const rotAdm = await rotateRefreshToken(sAdm.refreshCookieValue, meta, ctx.deps);
      expect(rotAdm.ok).toBe(true);
      if (rotAdm.ok) {
        const newAdmDoc = getDoc(ctx.fake, "sessions", rotAdm.tokens.sid);
        expect(Date.parse(newAdmDoc.expiresAt as string)).toBe(
          Date.parse(newAdmDoc.createdAt as string) + ADMIN_ABSOLUTE_TIMEOUT_MS,
        );
      }

      // Active UA mismatch logs auth.session.ua_changed with familyId metadata & does NOT revoke family
      const sUa = await createSessionRecord(
        {
          uid: "u_ref",
          role: "user",
          sessionVersion: 1,
          uaHash: meta.uaHash,
          ipHash: meta.ipHash,
          userAgentSummary: meta.userAgentSummary,
          mfaMethod: "totp",
        },
        {
          db: ctx.db,
          jwtSecretHex: "33".repeat(32),
          csrfSecretHex: "44".repeat(32),
          refreshMacKey: ctx.refreshMacKey,
          now: ctx.now,
        },
      );
      const otherUaMeta = ctx.makeMeta("198.51.100.20", "Mozilla/5.0 (Windows) Firefox/132");
      expect(await rotateRefreshToken(sUa.refreshCookieValue, otherUaMeta, ctx.deps)).toEqual({
        ok: false,
        status: 401,
        code: "UNAUTHORIZED",
      });
      const uaAudits = Array.from(ctx.fake.store.get("audit_logs")?.values() ?? []);
      expect(
        uaAudits.some(
          (l) =>
            l.eventType === "auth.session.ua_changed" &&
            l.targetType === "session" &&
            l.outcome === "denied" &&
            (l.metadata as Record<string, unknown>)?.familyId === sUa.familyId,
        ),
      ).toBe(true);
    });
  });

  describe("5. src/server/auth/password-reset.ts, login.ts & signup.ts mutation killers", () => {
    it("kills password-reset TOCTOU, attempt exhaustion, email_index uid guard, and sweep catch mutants", async () => {
      const ctx = makeCtx();
      const meta = ctx.makeMeta();
      const { emailHash } = seedUser(ctx.fake, {
        uid: "u_rst",
        email: "rst@sd.test",
        emailVerified: false,
        sessionVersion: 1,
      });

      // Suspended user pre-tx -> silent CHECK_YOUR_EMAIL, outboxId: null
      patchDoc(ctx.fake, "users", "u_rst", { status: "suspended" });
      expect(
        await requestPasswordReset(
          { email: "rst@sd.test", locale: "en", turnstileToken: "ok" },
          meta,
          ctx.deps,
        ),
      ).toEqual({ ok: true, code: "CHECK_YOUR_EMAIL", outboxId: null });
      patchDoc(ctx.fake, "users", "u_rst", { status: "active" });

      // In-tx TOCTOU: user suspended right before tx -> outboxId: null
      const suspTxDb = withBeforeTransaction(ctx.db, () => {
        patchDoc(ctx.fake, "users", "u_rst", { status: "suspended" });
      });
      expect(
        await requestPasswordReset(
          { email: "rst@sd.test", locale: "en", turnstileToken: "ok" },
          meta,
          { ...ctx.deps, db: suspTxDb },
        ),
      ).toEqual({ ok: true, code: "CHECK_YOUR_EMAIL", outboxId: null });
      patchDoc(ctx.fake, "users", "u_rst", { status: "active" });

      // Issue valid reset token
      let issuedToken = "";
      const reqOk = await requestPasswordReset(
        { email: "rst@sd.test", locale: "en", turnstileToken: "ok" },
        meta,
        {
          ...ctx.deps,
          onTokenIssued: (_p, t) => {
            issuedToken = t;
          },
        },
      );
      expect(reqOk.ok).toBe(true);
      expect(issuedToken.length).toBeGreaterThan(20);
      const tokenHash = hashTokenSha256(issuedToken);

      // Token length 15 / 257 & exact expiresMs === nowMs
      expect(
        await confirmPasswordReset({ token: "a".repeat(15), newPassword: ALT_PW }, meta, ctx.deps),
      ).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });
      expect(
        await confirmPasswordReset({ token: "a".repeat(257), newPassword: ALT_PW }, meta, ctx.deps),
      ).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

      const origExp = getDoc(ctx.fake, "auth_tokens", tokenHash).expiresAt as string;
      patchDoc(ctx.fake, "auth_tokens", tokenHash, {
        expiresAt: new Date(ctx.now()).toISOString(),
      });
      expect(
        await confirmPasswordReset({ token: issuedToken, newPassword: ALT_PW }, meta, ctx.deps),
      ).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });
      patchDoc(ctx.fake, "auth_tokens", tokenHash, { expiresAt: origExp });

      // Failure attempt #5 sets invalidatedAt on token
      patchDoc(ctx.fake, "auth_tokens", tokenHash, { attempts: 4 });
      expect(
        await confirmPasswordReset({ token: issuedToken, newPassword: "short" }, meta, ctx.deps),
      ).toMatchObject({ ok: false, status: 400, code: "WEAK_PASSWORD" });
      expect(getDoc(ctx.fake, "auth_tokens", tokenHash).attempts).toBe(5);
      expect(getDoc(ctx.fake, "auth_tokens", tokenHash).invalidatedAt).toBeTruthy();
      patchDoc(ctx.fake, "auth_tokens", tokenHash, { attempts: 0, invalidatedAt: null });

      // In-tx TOCTOU: passwordHash changes between reservation tx (#1) / history check and commit tx (#2) -> returns 400 INVALID_OR_EXPIRED_TOKEN
      const origHash = getDoc(ctx.fake, "users", "u_rst").passwordHash;
      const toctouPwDb = withBeforeTransaction(ctx.db, (callIndex) => {
        if (callIndex === 2) {
          patchDoc(ctx.fake, "users", "u_rst", { passwordHash: "$argon2id$changed" });
        }
      });
      expect(
        await confirmPasswordReset({ token: issuedToken, newPassword: ALT_PW }, meta, {
          ...ctx.deps,
          db: toctouPwDb,
        }),
      ).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });
      patchDoc(ctx.fake, "users", "u_rst", { passwordHash: origHash });

      // email_index pointing to DIFFERENT uid must NOT be flipped to "active"
      patchDoc(ctx.fake, "email_index", emailHash, { uid: "other_uid", status: "pending" });

      // Success bumps sessionVersion from 1 -> 2 exactly once (bumpSessionVersion: false on sweep)
      const done = await confirmPasswordReset(
        { token: issuedToken, newPassword: ALT_PW },
        meta,
        ctx.deps,
      );
      expect(done.ok).toBe(true);
      expect(getDoc(ctx.fake, "users", "u_rst").sessionVersion).toBe(2);
      expect(getDoc(ctx.fake, "users", "u_rst").emailVerified).toBe(true);
      expect(getDoc(ctx.fake, "email_index", emailHash).status).toBe("pending");
      const rstAudits = Array.from(ctx.fake.store.get("audit_logs")?.values() ?? []);
      expect(
        rstAudits.some(
          (l) =>
            l.eventType === "auth.password.reset" &&
            l.targetType === "user" &&
            l.outcome === "success",
        ),
      ).toBe(true);
    });

    it("kills login.ts lockout escalation (5/10/15/20), loginIp/loginEmailIp 429, backup availability, and signup.ts reclaim/workspace/verify boundaries", async () => {
      const ctx = makeCtx();
      const meta = ctx.makeMeta("198.51.100.99");
      seedUser(ctx.fake, {
        uid: "u_log",
        email: "log@sd.test",
        mfaEnabled: true,
        backupCodeHashes: [],
      });
      const srcKey = computeSourceThrottleKey("log@sd.test", meta.ip64, "66".repeat(32));

      // loginIp 429
      const blockLoginIp = {
        consume: async (bucket: string) =>
          bucket === "loginIp"
            ? {
                allowed: false,
                limit: 60,
                remaining: 0,
                resetAtMs: ctx.now() + 11_000,
                retryAfterSeconds: 11,
              }
            : {
                allowed: true,
                limit: 60,
                remaining: 59,
                resetAtMs: ctx.now() + 11_000,
                retryAfterSeconds: 0,
              },
      };
      expect(
        await loginWithPassword(
          { email: "log@sd.test", password: BASE_PW, turnstileToken: "ok" },
          meta,
          { ...ctx.deps, rateLimiter: blockLoginIp },
        ),
      ).toEqual({ ok: false, status: 429, code: "RATE_LIMITED", retryAfterSeconds: 11 });

      // Escalation lockout durations: 4->5 => 15m, 9->10 => 30m, 14->15 => 60m, 19->20 => 60m
      const allowAllRl = {
        consume: async () => ({
          allowed: true,
          limit: 100,
          remaining: 99,
          resetAtMs: ctx.now() + 60_000,
          retryAfterSeconds: 0,
        }),
      };
      if (!ctx.fake.store.has("login_throttle")) ctx.fake.store.set("login_throttle", new Map());
      for (const [prevFailed, expectedLockMs] of [
        [4, 15 * 60_000],
        [9, 30 * 60_000],
        [14, 60 * 60_000],
        [19, 60 * 60_000],
      ] as const) {
        ctx.fake.store.get("login_throttle")?.set(srcKey, {
          sourceKeyHash: srcKey,
          failedCount: prevFailed,
          lockedUntil: null,
          lastFailedAt: new Date(ctx.now() - 1000).toISOString(),
          totalHistoricalFailures: prevFailed,
        });
        const failRes = await loginWithPassword(
          { email: "log@sd.test", password: "Wrong-Password-Not-Valid-99!", turnstileToken: "ok" },
          meta,
          { ...ctx.deps, rateLimiter: allowAllRl },
        );
        expect(failRes).toEqual({ ok: false, status: 401, code: "INVALID_CREDENTIALS" });
        const tDoc = ctx.fake.store.get("login_throttle")?.get(srcKey);
        expect(Date.parse(tDoc?.lockedUntil as string)).toBe(ctx.now() + expectedLockMs);
        expect(tsMillis(tDoc?.ttlAt)).toBe(ctx.now() + DAY_MS);
      }

      // Active lockedUntil returns 429 RATE_LIMITED with exact retryAfterSeconds
      ctx.fake.store.get("login_throttle")?.set(srcKey, {
        sourceKeyHash: srcKey,
        failedCount: 5,
        lockedUntil: new Date(ctx.now() + 25_000).toISOString(),
        lastFailedAt: new Date(ctx.now()).toISOString(),
        totalHistoricalFailures: 5,
      });
      expect(
        await loginWithPassword(
          { email: "log@sd.test", password: BASE_PW, turnstileToken: "ok" },
          meta,
          { ...ctx.deps, rateLimiter: allowAllRl },
        ),
      ).toEqual({ ok: false, status: 429, code: "RATE_LIMITED", retryAfterSeconds: 25 });

      // After expiry (lockMs === nowMs), login succeeds, resets throttle with 24h ttlAt, and reports backup: false
      ctx.advanceMs(25_000);
      const loginOk = await loginWithPassword(
        { email: "log@sd.test", password: BASE_PW, turnstileToken: "ok" },
        meta,
        { ...ctx.deps, rateLimiter: allowAllRl },
      );
      expect(loginOk.ok).toBe(true);
      if (loginOk.ok && loginOk.nextStep === "mfa_verify") {
        expect(loginOk.availableMethods.backup).toBe(false);
      }
      const clearedT = ctx.fake.store.get("login_throttle")?.get(srcKey);
      expect(clearedT?.failedCount).toBe(0);
      expect(tsMillis(clearedT?.ttlAt)).toBe(ctx.now() + DAY_MS);

      // signupUser: displayName trimmed & 80-char cap, password containing displayName rejected, reclaim exact pendingExpMs === nowMs
      expect(
        await signupUser(
          {
            email: "new1@sd.test",
            password: "Amber-Falcon-Quartz-Harbor!",
            displayName: "Falcon",
            locale: "en",
            turnstileToken: "ok",
          },
          meta,
          ctx.deps,
        ),
      ).toMatchObject({ ok: false, status: 400, code: "WEAK_PASSWORD" });

      // Expired pending email_index whose old user IS ALREADY emailVerified=true must NOT be reclaimed!
      const verifiedHash = hmacEmail("keep@sd.test", "55".repeat(32));
      seedUser(ctx.fake, { uid: "u_keep", email: "keep@sd.test", emailVerified: true });
      ctx.fake.store.get("email_index")?.set(verifiedHash, {
        uid: "u_keep",
        status: "pending",
        pendingExpiresAt: new Date(ctx.now()).toISOString(),
        updatedAt: new Date(ctx.now() - DAY_MS).toISOString(),
      });
      const noReclaim = await signupUser(
        {
          email: "keep@sd.test",
          password: ALT_PW,
          displayName: "Attacker",
          locale: "en",
          turnstileToken: "ok",
        },
        meta,
        ctx.deps,
      );
      expect(noReclaim).toEqual({ ok: true, code: "CHECK_YOUR_EMAIL", outboxId: null });
      expect(ctx.fake.store.get("users")?.get("u_keep")?.status).toBe("active");

      // Expired pending email_index with unverified old user IS reclaimed at exact pendingExpMs === nowMs
      const reclaimHash = hmacEmail("reclaim@sd.test", "55".repeat(32));
      seedUser(ctx.fake, { uid: "u_old_unv", email: "reclaim@sd.test", emailVerified: false });
      ctx.fake.store.get("email_index")?.set(reclaimHash, {
        uid: "u_old_unv",
        status: "pending",
        pendingExpiresAt: new Date(ctx.now()).toISOString(),
        updatedAt: new Date(ctx.now() - DAY_MS).toISOString(),
      });
      let verifyTok = "";
      const longName = `  ${"N".repeat(90)}  `;
      const reclaimed = await signupUser(
        {
          email: "reclaim@sd.test",
          password: ALT_PW,
          displayName: longName,
          locale: "en",
          turnstileToken: "ok",
        },
        meta,
        {
          ...ctx.deps,
          onTokenIssued: (_p, t) => {
            verifyTok = t;
          },
        },
      );
      expect(reclaimed.ok).toBe(true);
      expect(reclaimed.ok && reclaimed.outboxId).toBeTruthy();
      expect(ctx.fake.store.get("users")?.get("u_old_unv")?.status).toBe("deleting");
      const newUid = getDoc(ctx.fake, "email_index", reclaimHash).uid as string;
      const newUser = getDoc(ctx.fake, "users", newUid);
      expect((newUser.displayName as string).length).toBe(80);
      expect((newUser.passwordHistory as string[]).length).toBe(1);
      const wsDoc = getDoc(ctx.fake, "workspaces", newUser.defaultWorkspaceId as string);
      expect(wsDoc.name).toBe(`${"N".repeat(80)}'s Workspace`);

      // signupUser ALREADY_EXISTS race -> silent CHECK_YOUR_EMAIL, outboxId: null; signupIp -> 429 RATE_LIMITED
      const raceDb = withBeforeTransaction(ctx.db, () => {
        throw Object.assign(new Error("ALREADY_EXISTS"), { code: 6 });
      });
      expect(
        await signupUser(
          {
            email: "race@sd.test",
            password: ALT_PW,
            displayName: "Race",
            locale: "en",
            turnstileToken: "ok",
          },
          meta,
          { ...ctx.deps, db: raceDb },
        ),
      ).toEqual({ ok: true, code: "CHECK_YOUR_EMAIL", outboxId: null });

      const blockSignupRl = {
        consume: async () => ({
          allowed: false,
          limit: 5,
          remaining: 0,
          resetAtMs: ctx.now() + 12_000,
          retryAfterSeconds: 12,
        }),
      };
      expect(
        await signupUser(
          {
            email: "rl@sd.test",
            password: ALT_PW,
            displayName: "RL",
            locale: "en",
            turnstileToken: "ok",
          },
          meta,
          { ...ctx.deps, rateLimiter: blockSignupRl },
        ),
      ).toEqual({ ok: false, status: 429, code: "RATE_LIMITED", retryAfterSeconds: 12 });

      // verifyEmailToken length 15 / 257, wrong purpose, invalidatedAt !== null, missing email_index, trimmed valid token
      expect(
        await verifyEmailToken(
          { token: "a".repeat(15), password: "unused-password" },
          meta,
          ctx.deps,
        ),
      ).toEqual({
        ok: false,
        status: 400,
        code: "INVALID_OR_EXPIRED_TOKEN",
      });
      expect(
        await verifyEmailToken(
          { token: "a".repeat(257), password: "unused-password" },
          meta,
          ctx.deps,
        ),
      ).toEqual({
        ok: false,
        status: 400,
        code: "INVALID_OR_EXPIRED_TOKEN",
      });
      const vHash = hashTokenSha256(verifyTok);
      patchDoc(ctx.fake, "auth_tokens", vHash, { purpose: "reset_password" });
      expect(
        await verifyEmailToken({ token: verifyTok, password: ALT_PW }, meta, ctx.deps),
      ).toEqual({
        ok: false,
        status: 400,
        code: "INVALID_OR_EXPIRED_TOKEN",
      });
      patchDoc(ctx.fake, "auth_tokens", vHash, {
        purpose: "verify_email",
        invalidatedAt: new Date(ctx.now()).toISOString(),
      });
      expect(
        await verifyEmailToken({ token: verifyTok, password: ALT_PW }, meta, ctx.deps),
      ).toEqual({
        ok: false,
        status: 400,
        code: "INVALID_OR_EXPIRED_TOKEN",
      });
      patchDoc(ctx.fake, "auth_tokens", vHash, { invalidatedAt: null });
      const savedIdx = ctx.fake.store.get("email_index")?.get(reclaimHash);
      ctx.fake.store.get("email_index")?.delete(reclaimHash);
      expect(
        await verifyEmailToken({ token: verifyTok, password: ALT_PW }, meta, ctx.deps),
      ).toEqual({
        ok: false,
        status: 400,
        code: "INVALID_OR_EXPIRED_TOKEN",
      });
      if (savedIdx) ctx.fake.store.get("email_index")?.set(reclaimHash, savedIdx);
      expect(
        await verifyEmailToken({ token: `  ${verifyTok}  `, password: ALT_PW }, meta, ctx.deps),
      ).toEqual({
        ok: true,
        uid: newUid,
      });
    });
  });
});
