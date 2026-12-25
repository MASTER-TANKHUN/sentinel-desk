import crypto from "node:crypto";
import type { Firestore } from "firebase-admin/firestore";
import { describe, expect, it } from "vitest";
import { GET as getPublicHealth } from "@/app/api/health/route";
import { verifyAllAuditShards } from "@/server/audit/log";
import {
  DEFAULT_HEALTH_PROBE_TIMEOUT_MS,
  resetHealthProbeCacheForTests,
  runDeepHealthCheck,
} from "@/server/internal/health";
import { assertLocalSeedAllowed, seedLocalPentestData } from "@/server/internal/seed-local";
import { buildAuditVerifyKeyRing } from "@/server/security/audit-signer";
import { buildFindingEvidenceAad, decryptEnvelope } from "@/server/security/envelope";
import { type KmsProvider, LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter, type RateLimiter } from "@/server/security/rate-limit";
import { FakeFirestore } from "../helpers/fake-firestore";

const TEST_MASTER_KEY = "a".repeat(64);
const TEST_SALT = "b".repeat(64);
const TEST_EMAIL_HMAC = "c".repeat(64);
const TEST_CRON_SECRET = "d".repeat(64);

function makeLocalKms(): LocalKmsProvider {
  return new LocalKmsProvider({
    masterKeyHex: TEST_MASTER_KEY,
    hkdfSaltHex: TEST_SALT,
    env: { NODE_ENV: "test" },
  });
}

describe("Phase 6 Slice 6.1 — Health Endpoints & Dependency Fault-Injection Resilience (M11)", () => {
  it("GET /api/health returns minimal 200 liveness JSON with no-store and zero env/secret leakage", async () => {
    const res = getPublicHealth();
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store, private");
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.ok).toBe(true);
    expect(body.status).toBe("alive");
    expect(typeof body.timestamp).toBe("string");
    // Must not fingerprint Node version, project IDs, or dependencies
    expect(Object.keys(body).sort()).toEqual(["ok", "status", "timestamp"]);
  });

  it("runDeepHealthCheck fails closed (401) on missing, invalid, non-Bearer, or unset CRON_SECRET", async () => {
    const db = new FakeFirestore() as unknown as Firestore;
    const kms = makeLocalKms();
    const rateLimiter = new LocalSlidingWindowRateLimiter();

    for (const [authHeader, secret] of [
      [null, TEST_CRON_SECRET],
      ["", TEST_CRON_SECRET],
      [`Basic ${TEST_CRON_SECRET}`, TEST_CRON_SECRET],
      ["Bearer wrong-secret", TEST_CRON_SECRET],
      [`Bearer ${TEST_CRON_SECRET}`, ""],
      [`Bearer ${TEST_CRON_SECRET}`, undefined],
    ] as const) {
      const result = await runDeepHealthCheck(authHeader, {
        cronSecret: secret,
        db,
        kms,
        rateLimiter,
      });
      expect(result.ok).toBe(false);
      expect(result.status).toBe(401);
      if (!result.ok && result.status === 401) {
        expect(result.code).toBe("UNAUTHORIZED");
      }
    }
  });

  it("RT1-05/RT2-05/RT3-05: supports distinct HEALTH_CHECK_SECRET, 5s default timeout, and suppresses orphan unwrapKey after wrapKey timeout", async () => {
    expect(DEFAULT_HEALTH_PROBE_TIMEOUT_MS).toBe(5_000);
    resetHealthProbeCacheForTests();

    const db = new FakeFirestore() as unknown as Firestore;
    const kms = makeLocalKms();
    const rateLimiter = new LocalSlidingWindowRateLimiter();
    const healthSecret = "e".repeat(64);

    // When HEALTH_CHECK_SECRET is supplied, CRON_SECRET must be rejected (least privilege)
    const deniedWithCron = await runDeepHealthCheck(`Bearer ${TEST_CRON_SECRET}`, {
      healthCheckSecret: healthSecret,
      cronSecret: TEST_CRON_SECRET,
      db,
      kms,
      rateLimiter,
    });
    expect(deniedWithCron.status).toBe(401);

    const allowedWithHealth = await runDeepHealthCheck(`Bearer ${healthSecret}`, {
      healthCheckSecret: healthSecret,
      cronSecret: TEST_CRON_SECRET,
      db,
      kms,
      rateLimiter,
    });
    expect(allowedWithHealth.status).toBe(200);

    // RT2-05: A timed-out wrapKey must never trigger an orphan unwrapKey RPC once it later resolves
    let unwrapCalled = 0;
    const slowWrapKms: KmsProvider = {
      activeKekVersion: "v1",
      wrapKey: async () => {
        await new Promise((r) => setTimeout(r, 90));
        return { wrappedDek: "late-wrap", kekVersion: "v1" };
      },
      unwrapKey: async () => {
        unwrapCalled += 1;
        return crypto.randomBytes(32);
      },
    };
    const timeoutRes = await runDeepHealthCheck(`Bearer ${healthSecret}`, {
      healthCheckSecret: healthSecret,
      db,
      kms: slowWrapKms,
      rateLimiter,
      probeTimeoutMs: 25,
    });
    expect(timeoutRes.status).toBe(503);
    if (timeoutRes.status === 503) {
      expect(timeoutRes.checks.kms.status).toBe("timeout");
    }
    await new Promise((r) => setTimeout(r, 120));
    expect(unwrapCalled).toBe(0);
  });

  it("runDeepHealthCheck returns 200 healthy when Firestore, KMS round-trip, and RateLimiter succeed", async () => {
    const db = new FakeFirestore() as unknown as Firestore;
    const kms = makeLocalKms();
    const rateLimiter = new LocalSlidingWindowRateLimiter();

    const result = await runDeepHealthCheck(`Bearer ${TEST_CRON_SECRET}`, {
      cronSecret: TEST_CRON_SECRET,
      db,
      kms,
      rateLimiter,
      requestId: "req-health-ok",
    });

    expect(result.ok).toBe(true);
    expect(result.status).toBe(200);
    if (result.status !== 401) {
      expect(result.state).toBe("healthy");
      expect(result.requestId).toBe("req-health-ok");
      expect(result.checks.firestore.status).toBe("ok");
      expect(result.checks.kms.status).toBe("ok");
      expect(result.checks.rateLimiter.status).toBe("ok");
      expect(result.checks.outbox.emailDeadLetters).toBe(0);
      expect(result.checks.outbox.auditDeadLetters).toBe(0);
    }
  });

  it("isolates Firestore error/timeout without leaking sensitive connection details or stack traces (503 degraded)", async () => {
    const kms = makeLocalKms();
    const rateLimiter = new LocalSlidingWindowRateLimiter();

    const failingDb = {
      collection: () => ({
        doc: () => ({
          get: async () => {
            throw new Error("FATAL_SECRET_DSN_firestore://super-secret-token@internal");
          },
        }),
        where: () => ({
          count: () => ({
            get: async () => {
              throw new Error("SECRET_COUNT_FAIL");
            },
          }),
        }),
      }),
    } as unknown as Firestore;

    const errRes = await runDeepHealthCheck(`Bearer ${TEST_CRON_SECRET}`, {
      cronSecret: TEST_CRON_SECRET,
      db: failingDb,
      kms,
      rateLimiter,
    });
    expect(errRes.ok).toBe(false);
    expect(errRes.status).toBe(503);
    const serialized = JSON.stringify(errRes);
    expect(serialized).not.toContain("FATAL_SECRET_DSN");
    expect(serialized).not.toContain("super-secret-token");
    expect(serialized).not.toContain("SECRET_COUNT_FAIL");
    if (errRes.status === 503) {
      expect(errRes.checks.firestore.status).toBe("degraded");
      expect(errRes.checks.kms.status).toBe("ok");
    }

    // Hanging Firestore must trip bounded probe timeout promptly
    const hangingDb = {
      collection: () => ({
        doc: () => ({
          get: () => new Promise(() => {}),
        }),
        where: () => ({
          count: () => ({
            get: () => new Promise(() => {}),
          }),
        }),
      }),
    } as unknown as Firestore;

    const start = Date.now();
    const timeoutRes = await runDeepHealthCheck(`Bearer ${TEST_CRON_SECRET}`, {
      cronSecret: TEST_CRON_SECRET,
      db: hangingDb,
      kms,
      rateLimiter,
      probeTimeoutMs: 60,
    });
    const elapsed = Date.now() - start;
    expect(timeoutRes.status).toBe(503);
    expect(elapsed).toBeLessThan(1000);
    if (timeoutRes.status === 503) {
      expect(timeoutRes.checks.firestore.status).toBe("timeout");
    }
  });

  it("detects KMS wrap/unwrap corruption and Upstash fail-closed outage (503 degraded) with zero key leakage", async () => {
    const db = new FakeFirestore() as unknown as Firestore;

    const corruptedKms: KmsProvider = {
      activeKekVersion: "v1",
      wrapKey: async () => ({ wrappedDek: "fake-wrapped", kekVersion: "v1" }),
      unwrapKey: async () => crypto.randomBytes(32), // mismatched plaintext!
    };
    const unavailableLimiter: RateLimiter = {
      consume: async (_bucket, _key, opts) => ({
        allowed: false,
        limit: opts.limit,
        remaining: 0,
        resetAtMs: Date.now() + 5000,
        retryAfterSeconds: 5,
        unavailable: true,
      }),
    };

    const res = await runDeepHealthCheck(`Bearer ${TEST_CRON_SECRET}`, {
      cronSecret: TEST_CRON_SECRET,
      db,
      kms: corruptedKms,
      rateLimiter: unavailableLimiter,
    });

    expect(res.ok).toBe(false);
    expect(res.status).toBe(503);
    if (res.status === 503) {
      expect(res.checks.firestore.status).toBe("ok");
      expect(res.checks.kms.status).toBe("degraded");
      expect(res.checks.rateLimiter.status).toBe("degraded");
    }
  });
});

describe("Phase 6 Slice 6.2 — Fail-Closed Local Pentest Seeder (scripts/seed-local.ts)", () => {
  it("refuses to run on Vercel, real production, non-loopback emulator, gcp-kms, GCP creds, or without LOCAL_PENTEST_MODE=true", () => {
    expect(() =>
      assertLocalSeedAllowed({
        VERCEL: "1",
        LOCAL_PENTEST_MODE: "true",
        FIRESTORE_EMULATOR_HOST: "127.0.0.1:8085",
      }),
    ).toThrow(/Vercel/i);

    expect(() =>
      assertLocalSeedAllowed({
        NODE_ENV: "production",
        LOCAL_PENTEST_MODE: "false",
        FIRESTORE_EMULATOR_HOST: "127.0.0.1:8085",
      }),
    ).toThrow(/production/i);

    expect(() =>
      assertLocalSeedAllowed({
        NODE_ENV: "development",
        LOCAL_PENTEST_MODE: "false",
        FIRESTORE_EMULATOR_HOST: "127.0.0.1:8085",
      }),
    ).toThrow(/LOCAL_PENTEST_MODE/i);

    expect(() =>
      assertLocalSeedAllowed({
        NODE_ENV: "development",
        LOCAL_PENTEST_MODE: "true",
        FIRESTORE_EMULATOR_HOST: "",
      }),
    ).toThrow(/FIRESTORE_EMULATOR_HOST/i);

    expect(() =>
      assertLocalSeedAllowed({
        NODE_ENV: "development",
        LOCAL_PENTEST_MODE: "true",
        FIRESTORE_EMULATOR_HOST: "10.0.0.5:8085",
      }),
    ).toThrow(/loopback/i);

    expect(() =>
      assertLocalSeedAllowed({
        NODE_ENV: "development",
        LOCAL_PENTEST_MODE: "true",
        FIRESTORE_EMULATOR_HOST: "127.0.0.1:8085",
        KMS_PROVIDER: "gcp-kms",
      }),
    ).toThrow(/KMS_PROVIDER/i);

    expect(() =>
      assertLocalSeedAllowed({
        NODE_ENV: "development",
        LOCAL_PENTEST_MODE: "true",
        FIRESTORE_EMULATOR_HOST: "127.0.0.1:8085",
        GCP_SERVICE_ACCOUNT_JSON: '{"client_email":"a@b","private_key":"k"}',
      }),
    ).toThrow(/GCP_SERVICE_ACCOUNT_JSON/i);

    expect(() =>
      assertLocalSeedAllowed({
        NODE_ENV: "development",
        LOCAL_PENTEST_MODE: "true",
        FIRESTORE_EMULATOR_HOST: "127.0.0.1:8085",
      }),
    ).not.toThrow();
  });

  it("RT2-03: detects interrupted partial seed state (seed users exist without _seed_meta/local_v1 sentinel) and fails loudly", async () => {
    const fakeDb = new FakeFirestore();
    const db = fakeDb as unknown as Firestore;
    const kms = makeLocalKms();
    await db.collection("users").doc("uid_seed_alice_01").set({ uid: "uid_seed_alice_01" });

    await expect(
      seedLocalPentestData({
        db,
        kms,
        masterKeyHex: TEST_MASTER_KEY,
        hkdfSaltHex: TEST_SALT,
        emailHmacSecret: TEST_EMAIL_HMAC,
        env: {
          NODE_ENV: "development",
          LOCAL_PENTEST_MODE: "true",
          FIRESTORE_EMULATOR_HOST: "127.0.0.1:8085",
        },
      }),
    ).rejects.toThrow(/Partial local seed/i);
  });

  it("seeds isolated Admin, Alice, and Bob workspaces with KMS evidence, PAT, and verified 16-shard ECDSA audit chain idempotently", async () => {
    const fakeDb = new FakeFirestore();
    const db = fakeDb as unknown as Firestore;
    const kms = makeLocalKms();
    const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", {
      namedCurve: "prime256v1",
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });

    const first = await seedLocalPentestData({
      db,
      kms,
      masterKeyHex: TEST_MASTER_KEY,
      hkdfSaltHex: TEST_SALT,
      emailHmacSecret: TEST_EMAIL_HMAC,
      signingPrivateKeyPem: privateKey,
      signingPublicKeyPem: publicKey,
      anchorSink: null,
      env: {
        NODE_ENV: "development",
        LOCAL_PENTEST_MODE: "true",
        FIRESTORE_EMULATOR_HOST: "127.0.0.1:8085",
      },
    });

    expect(first.alreadySeeded).toBe(false);
    expect(first.accounts.admin.email).toBe("admin@sentineldesk.local");
    expect(first.accounts.alice.email).toBe("alice@sentineldesk.local");
    expect(first.accounts.bob.email).toBe("bob@sentineldesk.local");
    expect(first.accounts.alice.totpSecretBase32.length).toBeGreaterThanOrEqual(16);
    expect(first.alicePatToken).toMatch(/^sd_live_/);
    expect(first.counts.assets).toBeGreaterThanOrEqual(3);
    expect(first.counts.findings).toBeGreaterThanOrEqual(4);
    expect(first.counts.remediations).toBeGreaterThanOrEqual(2);
    expect(first.counts.checklists).toBeGreaterThanOrEqual(1);
    expect(first.checkpointId).toBeTruthy();

    // Verify sealed evidence decrypts cleanly with immutable workspace+asset+finding AAD
    const findingSnap = await db.collection("findings").doc(first.aliceEvidenceFindingId).get();
    const findingData = findingSnap.data() as {
      workspaceId: string;
      assetId: string;
      id: string;
      restrictedEvidenceEnc: Parameters<typeof decryptEnvelope>[0];
    };
    const aad = buildFindingEvidenceAad({
      workspaceId: findingData.workspaceId,
      assetId: findingData.assetId,
      findingId: findingData.id,
    });
    const plaintext = await decryptEnvelope(findingData.restrictedEvidenceEnc, aad, kms);
    expect(plaintext).toContain("SENTINELDESK-SEED-EVIDENCE");

    // Verify all 16 audit shards + ECDSA signatures pass cleanly
    const verify = await verifyAllAuditShards({
      db,
      keyRing: buildAuditVerifyKeyRing(publicKey),
    });
    expect(verify.valid).toBe(true);
    expect(verify.totalChecked).toBeGreaterThan(0);

    // Re-running seed must be idempotent without crashing or duplicating accounts
    const second = await seedLocalPentestData({
      db,
      kms,
      masterKeyHex: TEST_MASTER_KEY,
      hkdfSaltHex: TEST_SALT,
      emailHmacSecret: TEST_EMAIL_HMAC,
      signingPrivateKeyPem: privateKey,
      signingPublicKeyPem: publicKey,
      env: {
        NODE_ENV: "development",
        LOCAL_PENTEST_MODE: "true",
        FIRESTORE_EMULATOR_HOST: "127.0.0.1:8085",
      },
    });
    expect(second.alreadySeeded).toBe(true);
  });
});
