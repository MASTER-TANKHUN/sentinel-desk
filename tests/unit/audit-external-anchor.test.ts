import crypto from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import {
  assertFailClosedProductionConfig,
  type ProductionGuardInput,
  parseAuditAnchorServiceAccount,
} from "@/env";
import { GcsWormAuditAnchorSink } from "@/server/audit/gcs-anchor";
import {
  type AuditAnchorSink,
  appendAuditLog,
  createSignedAuditCheckpoint,
  verifyAllAuditShards,
} from "@/server/audit/log";
import { buildAuditVerifyKeyRing } from "@/server/security/audit-signer";
import { FakeFirestore } from "../helpers/fake-firestore";

function makeRsaKeyPair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKey,
  };
}

function makeBaseProdConfig(overrides: Partial<ProductionGuardInput> = {}): ProductionGuardInput {
  return {
    NODE_ENV: "production",
    VERCEL: "1",
    VERCEL_ENV: "production",
    LOCAL_PENTEST_MODE: "false",
    APP_BASE_URL: "https://sentineldesk.example",
    WEBAUTHN_RP_ID: "sentineldesk.example",
    FIREBASE_PROJECT_ID: "sentineldesk-prod-01",
    GCP_SERVICE_ACCOUNT_JSON: JSON.stringify({
      project_id: "sentineldesk-prod-01",
      client_email: "web-runtime@sentineldesk-prod-01.iam.gserviceaccount.com",
      private_key: "-----BEGIN PRIVATE KEY-----\nWEB_KEY\n-----END PRIVATE KEY-----\n",
    }),
    KMS_PROVIDER: "gcp-kms",
    GCP_KMS_KEY_RESOURCE:
      "projects/sentineldesk-prod-01/locations/global/keyRings/sd/cryptoKeys/app",
    RATE_LIMIT_BACKEND: "upstash",
    UPSTASH_REDIS_REST_URL: "https://redis.upstash.io",
    UPSTASH_REDIS_REST_TOKEN: "upstash-token",
    MAILER_PROVIDER: "resend",
    RESEND_API_KEY: "re_test_123456789012345678901234",
    EMAIL_FROM: "security@sentineldesk.example",
    TRUST_PROXY_MODE: "vercel",
    TURNSTILE_SECRET_KEY: "turnstile-secret",
    NEXT_PUBLIC_TURNSTILE_SITE_KEY: "turnstile-site-key",
    CRON_SECRET: "a".repeat(64),
    ALLOW_INSECURE_LOCAL_COOKIES: "false",
    ...overrides,
  };
}

describe("External WORM audit checkpoint anchor — credential isolation & fail-soft durability", () => {
  it("Trap #1: refuses reusing the web service account email or private key for external checkpoint anchoring", () => {
    const appSa = {
      project_id: "sentineldesk-prod-01",
      client_email: "web-runtime@sentineldesk-prod-01.iam.gserviceaccount.com",
      private_key: "-----BEGIN PRIVATE KEY-----\nSHARED_KEY\n-----END PRIVATE KEY-----\n",
    };
    const distinctAnchorSa = {
      project_id: "sentineldesk-worm-02",
      client_email: "worm-writer@sentineldesk-worm-02.iam.gserviceaccount.com",
      private_key: "-----BEGIN PRIVATE KEY-----\nISOLATED_ANCHOR_KEY\n-----END PRIVATE KEY-----\n",
    };

    // Same client_email -> FATAL
    expect(() =>
      assertFailClosedProductionConfig(
        makeBaseProdConfig({
          GCP_SERVICE_ACCOUNT_JSON: JSON.stringify(appSa),
          AUDIT_ANCHOR_GCS_BUCKET: "sentineldesk-worm-checkpoints",
          AUDIT_ANCHOR_SERVICE_ACCOUNT_JSON: JSON.stringify({
            ...distinctAnchorSa,
            client_email: appSa.client_email.toUpperCase(),
          }),
        }),
        {},
      ),
    ).toThrow(/distinct service account/);

    // Different email but same private_key -> FATAL
    expect(() =>
      parseAuditAnchorServiceAccount(
        JSON.stringify({ ...distinctAnchorSa, private_key: appSa.private_key }),
        JSON.stringify(appSa),
      ),
    ).toThrow(/distinct service account/);

    // Partial config (bucket without SA or SA without bucket) -> FATAL
    expect(() =>
      assertFailClosedProductionConfig(
        makeBaseProdConfig({
          AUDIT_ANCHOR_GCS_BUCKET: "sentineldesk-worm-checkpoints",
        }),
        {},
      ),
    ).toThrow(/both be set together/);

    expect(() =>
      assertFailClosedProductionConfig(
        makeBaseProdConfig({
          AUDIT_ANCHOR_SERVICE_ACCOUNT_JSON: JSON.stringify(distinctAnchorSa),
        }),
        {},
      ),
    ).toThrow(/both be set together/);

    // Distinct isolated WORM writer SA -> PASSES
    expect(() =>
      assertFailClosedProductionConfig(
        makeBaseProdConfig({
          GCP_SERVICE_ACCOUNT_JSON: JSON.stringify(appSa),
          AUDIT_ANCHOR_GCS_BUCKET: "sentineldesk-worm-checkpoints",
          AUDIT_ANCHOR_GCS_PREFIX: "prod/checkpoints",
          AUDIT_ANCHOR_SERVICE_ACCOUNT_JSON: JSON.stringify(distinctAnchorSa),
        }),
        {},
      ),
    ).not.toThrow();

    // Local KMS remains FATAL by default in production unless ALLOW_LOCAL_KMS_OVERRIDE="true" is explicitly set
    expect(() =>
      assertFailClosedProductionConfig(
        makeBaseProdConfig({
          KMS_PROVIDER: "local",
          GCP_KMS_KEY_RESOURCE: undefined,
        }),
        {},
      ),
    ).toThrow(/KMS_PROVIDER=gcp-kms/);

    expect(() =>
      assertFailClosedProductionConfig(
        makeBaseProdConfig({
          KMS_PROVIDER: "local",
          GCP_KMS_KEY_RESOURCE: undefined,
          ALLOW_LOCAL_KMS_OVERRIDE: "true",
        }),
        {},
      ),
    ).not.toThrow();
  });

  it("signs RS256 OAuth JWT with the isolated anchor key, caches the token, and uploads create-only (ifGenerationMatch=0) to GCS", async () => {
    const rsa = makeRsaKeyPair();
    const anchorSa = {
      client_email: "worm-writer@sentineldesk-worm-02.iam.gserviceaccount.com",
      private_key: rsa.privateKeyPem,
    };

    const calls: Array<{ url: string; init?: RequestInit }> = [];
    const fetchMock = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString();
      calls.push({ url, init });
      if (url === "https://oauth2.googleapis.com/token") {
        const params = new URLSearchParams(String(init?.body ?? ""));
        const assertion = params.get("assertion") ?? "";
        const [hdr = "", pay = "", sig = ""] = assertion.split(".");
        const verified = crypto.verify(
          "RSA-SHA256",
          Buffer.from(`${hdr}.${pay}`, "utf8"),
          rsa.publicKey,
          Buffer.from(sig, "base64url"),
        );
        expect(verified).toBe(true);
        const decoded = JSON.parse(Buffer.from(pay, "base64url").toString("utf8")) as {
          iss: string;
          aud: string;
        };
        expect(decoded.iss).toBe(anchorSa.client_email);
        expect(decoded.aud).toBe("https://oauth2.googleapis.com/token");
        return new Response(
          JSON.stringify({ access_token: "ya29.isolated_worm_token", expires_in: 3600 }),
          {
            status: 200,
            headers: { "Content-Type": "application/json" },
          },
        );
      }
      return new Response(JSON.stringify({ name: "ok" }), { status: 200 });
    }) as unknown as typeof fetch;

    const clock = { ms: Date.UTC(2026, 11, 26, 12, 0, 0) };
    const sink = new GcsWormAuditAnchorSink({
      bucket: "sentineldesk-worm-checkpoints",
      prefix: "checkpoints",
      serviceAccount: anchorSa,
      fetchImpl: fetchMock,
      now: () => clock.ms,
    });

    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const signingPrivateKeyPem = ec.privateKey.export({ type: "pkcs8", format: "pem" }).toString();

    const cp1 = await createSignedAuditCheckpoint({
      db,
      signingPrivateKeyPem,
      anchorSink: sink,
      now: () => new Date(clock.ms),
    });
    expect(cp1.anchoredExternally).toBe(true);

    // Second checkpoint within token lifetime reuses cached OAuth access token (only 1 OAuth call total)
    clock.ms += 60_000;
    const cp2 = await createSignedAuditCheckpoint({
      db,
      signingPrivateKeyPem,
      anchorSink: sink,
      now: () => new Date(clock.ms),
    });
    expect(cp2.anchoredExternally).toBe(true);

    const oauthCalls = calls.filter((c) => c.url === "https://oauth2.googleapis.com/token");
    const uploadCalls = calls.filter((c) =>
      c.url.startsWith("https://storage.googleapis.com/upload/"),
    );
    expect(oauthCalls).toHaveLength(1);
    expect(uploadCalls).toHaveLength(2);
    expect(uploadCalls[0]?.url).toContain("ifGenerationMatch=0");
    expect(uploadCalls[0]?.url).toContain(
      encodeURIComponent(`checkpoints/2026-12-26/${cp1.checkpointId}.json`),
    );
    expect((uploadCalls[0]?.init?.headers as Record<string, string>)?.Authorization).toBe(
      "Bearer ya29.isolated_worm_token",
    );
  });

  it("Trap #2: persists the signed in-system Firestore checkpoint even when the external sink returns 503 or throws", async () => {
    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const signingPrivateKeyPem = ec.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const keyRing = buildAuditVerifyKeyRing(
      ec.publicKey.export({ type: "spki", format: "pem" }).toString(),
    );
    const now = () => new Date(Date.UTC(2026, 11, 26, 13, 0, 0));

    await appendAuditLog(
      {
        eventType: "admin.ops.triggered",
        actorUid: "usr_admin",
        targetType: "ops",
        targetId: "checkpoint",
        outcome: "success",
        ipHash: "0".repeat(64),
        userAgentSummary: "Chrome / Windows",
        requestId: "req_1",
      },
      { db, signingPrivateKeyPem, now },
    );

    // Case A: GCS returns HTTP 503 outage
    const rsa = makeRsaKeyPair();
    const outageSink = new GcsWormAuditAnchorSink({
      bucket: "sentineldesk-worm-checkpoints",
      serviceAccount: {
        client_email: "worm@proj.iam.gserviceaccount.com",
        private_key: rsa.privateKeyPem,
      },
      fetchImpl: (async () =>
        new Response("Service Unavailable", { status: 503 })) as unknown as typeof fetch,
    });
    const cpOutage = await createSignedAuditCheckpoint({
      db,
      signingPrivateKeyPem,
      anchorSink: outageSink,
      now,
    });
    expect(cpOutage.anchoredExternally).toBe(false);
    expect((await db.collection("audit_checkpoints").doc(cpOutage.checkpointId).get()).exists).toBe(
      true,
    );
    expect(
      (await db.collection("audit_checkpoint_heads").doc("latest").get()).data(),
    ).toMatchObject({ checkpointId: cpOutage.checkpointId, anchoredExternally: false });

    // Case B: Custom sink throws an unexpected network/disk error
    const throwingSink: AuditAnchorSink = {
      anchor: async () => {
        throw new Error("ECONNRESET: external WORM endpoint unreachable");
      },
    };
    const cpThrow = await createSignedAuditCheckpoint({
      db,
      signingPrivateKeyPem,
      anchorSink: throwingSink,
      now: () => new Date(Date.UTC(2026, 11, 26, 13, 5, 0)),
    });
    expect(cpThrow.anchoredExternally).toBe(false);
    expect((await db.collection("audit_checkpoints").doc(cpThrow.checkpointId).get()).exists).toBe(
      true,
    );

    // In-system audit verification still passes cleanly over both persisted checkpoints
    const verified = await verifyAllAuditShards({ db, keyRing, now });
    expect(verified).toMatchObject({ valid: true, failedShards: [] });
  });

  it("BUG-04: evicts cached GCS OAuth token and retries once on HTTP 401 instead of failing for 59 minutes", async () => {
    const rsa = makeRsaKeyPair();
    let oauthIssued = 0;
    let uploadAttempts = 0;
    const fetchMock = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === "https://oauth2.googleapis.com/token") {
        oauthIssued += 1;
        return new Response(
          JSON.stringify({ access_token: `ya29.token_${oauthIssued}`, expires_in: 3600 }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      uploadAttempts += 1;
      const authHeader = (init?.headers as Record<string, string>)?.Authorization;
      // Second upload gets HTTP 401 with revoked token_1, succeeds after retry with fresh token_2
      if (uploadAttempts === 2 && authHeader === "Bearer ya29.token_1") {
        return new Response("Invalid Credentials", { status: 401 });
      }
      return new Response(JSON.stringify({ name: "ok" }), { status: 200 });
    }) as unknown as typeof fetch;

    const clock = { ms: Date.UTC(2026, 11, 26, 14, 0, 0) };
    const sink = new GcsWormAuditAnchorSink({
      bucket: "sentineldesk-worm-checkpoints",
      serviceAccount: {
        client_email: "worm-writer@sentineldesk-worm-02.iam.gserviceaccount.com",
        private_key: rsa.privateKeyPem,
      },
      fetchImpl: fetchMock,
      now: () => clock.ms,
    });

    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const signingPrivateKeyPem = ec.privateKey.export({ type: "pkcs8", format: "pem" }).toString();

    const cp1 = await createSignedAuditCheckpoint({
      db,
      signingPrivateKeyPem,
      anchorSink: sink,
      now: () => new Date(clock.ms),
    });
    expect(cp1.anchoredExternally).toBe(true);
    expect(oauthIssued).toBe(1);

    // 1 minute later (still inside 59m cache window): token_1 gets 401 -> MUST evict, mint token_2, and succeed!
    clock.ms += 60_000;
    const cp2 = await createSignedAuditCheckpoint({
      db,
      signingPrivateKeyPem,
      anchorSink: sink,
      now: () => new Date(clock.ms),
    });
    expect(cp2.anchoredExternally).toBe(true);
    expect(oauthIssued).toBe(2);
    expect(uploadAttempts).toBe(3);
  });

  it("BUG-04: never reports anchoredExternally=true using ephemeral local disk on non-Vercel production runtimes", async () => {
    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const signingPrivateKeyPem = ec.privateKey.export({ type: "pkcs8", format: "pem" }).toString();

    const envRecord = process.env as Record<string, string | undefined>;
    const prevNodeEnv = envRecord.NODE_ENV;
    const prevVercel = envRecord.VERCEL;
    const prevVercelEnv = envRecord.VERCEL_ENV;
    const prevLocalPentest = envRecord.LOCAL_PENTEST_MODE;
    try {
      envRecord.NODE_ENV = "production";
      delete envRecord.VERCEL;
      delete envRecord.VERCEL_ENV;
      envRecord.LOCAL_PENTEST_MODE = "false";

      const cp = await createSignedAuditCheckpoint({
        db,
        signingPrivateKeyPem,
        now: () => new Date(Date.UTC(2026, 11, 26, 15, 0, 0)),
      });
      expect(cp.anchoredExternally).toBe(false);
    } finally {
      if (prevNodeEnv === undefined) delete envRecord.NODE_ENV;
      else envRecord.NODE_ENV = prevNodeEnv;
      if (prevVercel === undefined) delete envRecord.VERCEL;
      else envRecord.VERCEL = prevVercel;
      if (prevVercelEnv === undefined) delete envRecord.VERCEL_ENV;
      else envRecord.VERCEL_ENV = prevVercelEnv;
      if (prevLocalPentest === undefined) delete envRecord.LOCAL_PENTEST_MODE;
      else envRecord.LOCAL_PENTEST_MODE = prevLocalPentest;
    }
  });
});
