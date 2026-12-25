import crypto from "node:crypto";
import { hash, verify } from "@node-rs/argon2";
import { describe, expect, it } from "vitest";
import { assertFailClosedProductionConfig, validateServerCryptoMaterials } from "@/env";

// @node-rs/argon2 declares Algorithm as an ambient const enum (2 = Argon2id)
const ARGON2ID = 2 as const;

function makeDistinctHexSecrets() {
  return {
    APP_MASTER_KEY: "1".repeat(64),
    HKDF_SALT: "2".repeat(64),
    JWT_ACCESS_SECRET: "3".repeat(64),
    CSRF_SECRET: "4".repeat(64),
    IP_HMAC_SECRET: "5".repeat(64),
    EMAIL_HMAC_SECRET: "6".repeat(64),
  };
}

function makeEcP256Pair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  return {
    AUDIT_SIGNING_PRIVATE_KEY_PEM: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    AUDIT_SIGNING_PUBLIC_KEY_PEM: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

function makeValidProdConfig() {
  return {
    NODE_ENV: "production",
    VERCEL: "1",
    VERCEL_ENV: "production",
    LOCAL_PENTEST_MODE: "false",
    APP_BASE_URL: "https://sentineldesk.example.com",
    WEBAUTHN_RP_ID: "sentineldesk.example.com",
    KMS_PROVIDER: "gcp-kms",
    GCP_SERVICE_ACCOUNT_JSON: '{"client_email":"sa@p.iam.gserviceaccount.com","private_key":"k"}',
    GCP_KMS_KEY_RESOURCE: "projects/p/locations/l/keyRings/r/cryptoKeys/k",
    RATE_LIMIT_BACKEND: "upstash",
    UPSTASH_REDIS_REST_URL: "https://example.upstash.io",
    UPSTASH_REDIS_REST_TOKEN: "token",
    MAILER_PROVIDER: "resend",
    RESEND_API_KEY: "re_123",
    EMAIL_FROM: "security@sentineldesk.example.com",
    TRUST_PROXY_MODE: "vercel",
    TURNSTILE_SECRET_KEY: "0x4AAAAAAA_real_secret",
    NEXT_PUBLIC_TURNSTILE_SITE_KEY: "0x4AAAAAAA_real_site_key",
    CRON_SECRET: "7".repeat(64),
    ALLOW_INSECURE_LOCAL_COOKIES: "false",
  };
}

describe("Phase 0 Smoke — Runtime, Argon2id (Node 26 LTS) & Hardened Fail-Closed Guard (SEC-1)", () => {
  it("runs @node-rs/argon2 Argon2id hash and verify cleanly on current Node runtime", async () => {
    const secret = "Correct-Horse-Battery-Staple-2026!";
    const digest = await hash(secret, {
      algorithm: ARGON2ID,
      memoryCost: 19456,
      timeCost: 2,
      parallelism: 1,
    });

    expect(digest.startsWith("$argon2id$")).toBe(true);
    expect(await verify(digest, secret)).toBe(true);
    expect(await verify(digest, "Wrong-Password-2026!")).toBe(false);
  });

  it("blocks LOCAL_PENTEST_MODE when VERCEL=1 or VERCEL_ENV is set", () => {
    expect(() =>
      assertFailClosedProductionConfig({
        ...makeValidProdConfig(),
        VERCEL: undefined,
        VERCEL_ENV: "preview",
        LOCAL_PENTEST_MODE: "true",
        FIRESTORE_EMULATOR_HOST: "127.0.0.1:8085",
        APP_BASE_URL: "http://127.0.0.1:3000",
      }),
    ).toThrow(/LOCAL_PENTEST_MODE/);
  });

  it("requires loopback emulator, loopback APP_BASE_URL, and no GCP credentials in LOCAL_PENTEST_MODE", () => {
    const basePentest = {
      NODE_ENV: "production",
      LOCAL_PENTEST_MODE: "true",
      APP_BASE_URL: "http://127.0.0.1:3000",
      WEBAUTHN_RP_ID: "localhost",
      FIRESTORE_EMULATOR_HOST: "127.0.0.1:8085",
      KMS_PROVIDER: "local",
      RATE_LIMIT_BACKEND: "local",
      MAILER_PROVIDER: "local-outbox",
      EMAIL_FROM: "security@sentineldesk.local",
      TRUST_PROXY_MODE: "none",
      ALLOW_INSECURE_LOCAL_COOKIES: "true",
    };

    expect(() => assertFailClosedProductionConfig(basePentest)).not.toThrow();

    expect(() =>
      assertFailClosedProductionConfig({ ...basePentest, FIRESTORE_EMULATOR_HOST: undefined }),
    ).toThrow(/FIRESTORE_EMULATOR_HOST/);

    expect(() =>
      assertFailClosedProductionConfig({
        ...basePentest,
        FIRESTORE_EMULATOR_HOST: "10.0.0.5:8085",
      }),
    ).toThrow(/loopback/i);

    expect(() =>
      assertFailClosedProductionConfig({
        ...basePentest,
        APP_BASE_URL: "https://prod.example.com",
      }),
    ).toThrow(/loopback/i);

    expect(() =>
      assertFailClosedProductionConfig({
        ...basePentest,
        GCP_SERVICE_ACCOUNT_JSON: '{"type":"sa"}',
      }),
    ).toThrow(/GCP_SERVICE_ACCOUNT_JSON/);

    // TRUST_PROXY_MODE=whitelist must be validated even when LOCAL_PENTEST_MODE=true
    expect(() =>
      assertFailClosedProductionConfig({
        ...basePentest,
        TRUST_PROXY_MODE: "whitelist",
        TRUST_PROXY_IPS: "not-an-ip",
      }),
    ).toThrow(/TRUST_PROXY_IPS/);
  });

  it("enforces strict production invariants (KMS, HTTPS Upstash, RP_ID, Turnstile, Proxy, Email, Zero NEXT_PUBLIC_FIREBASE)", () => {
    expect(() => assertFailClosedProductionConfig(makeValidProdConfig())).not.toThrow();

    expect(() =>
      assertFailClosedProductionConfig({ ...makeValidProdConfig(), KMS_PROVIDER: "local" }),
    ).toThrow(/KMS_PROVIDER/);

    expect(() =>
      assertFailClosedProductionConfig({ ...makeValidProdConfig(), WEBAUTHN_RP_ID: "localhost" }),
    ).toThrow(/WEBAUTHN_RP_ID/);

    expect(() =>
      assertFailClosedProductionConfig({ ...makeValidProdConfig(), WEBAUTHN_RP_ID: "evil.com" }),
    ).toThrow(/WEBAUTHN_RP_ID/);

    expect(() =>
      assertFailClosedProductionConfig({
        ...makeValidProdConfig(),
        UPSTASH_REDIS_REST_URL: "http://insecure.upstash.io",
      }),
    ).toThrow(/UPSTASH_REDIS_REST_URL/);

    expect(() =>
      assertFailClosedProductionConfig({
        ...makeValidProdConfig(),
        TURNSTILE_SECRET_KEY: undefined,
      }),
    ).toThrow(/TURNSTILE_SECRET_KEY/);

    expect(() =>
      assertFailClosedProductionConfig({
        ...makeValidProdConfig(),
        CRON_SECRET: undefined,
      }),
    ).toThrow(/CRON_SECRET/);

    expect(() =>
      assertFailClosedProductionConfig({ ...makeValidProdConfig(), TRUST_PROXY_MODE: "none" }),
    ).toThrow(/TRUST_PROXY_MODE/);

    expect(() =>
      assertFailClosedProductionConfig({
        ...makeValidProdConfig(),
        EMAIL_FROM: "security@sentineldesk.local",
      }),
    ).toThrow(/EMAIL_FROM/);

    expect(() =>
      assertFailClosedProductionConfig(makeValidProdConfig(), {
        NEXT_PUBLIC_FIREBASE_API_KEY: "AIzaFake",
      }),
    ).toThrow(/NEXT_PUBLIC_FIREBASE_/);

    // Whitespace-only production secrets and malformed GCP KMS key resources must fail closed
    expect(() =>
      assertFailClosedProductionConfig({
        ...makeValidProdConfig(),
        GCP_KMS_KEY_RESOURCE: "   ",
      }),
    ).toThrow(/GCP_KMS_KEY_RESOURCE/);

    expect(() =>
      assertFailClosedProductionConfig({
        ...makeValidProdConfig(),
        GCP_KMS_KEY_RESOURCE:
          "projects/p/locations/asia-southeast1/keyRings/sd/cryptoKeys/ev/cryptoKeyVersions/1",
      }),
    ).toThrow(/GCP_KMS_KEY_RESOURCE/);

    expect(() =>
      assertFailClosedProductionConfig({
        ...makeValidProdConfig(),
        UPSTASH_REDIS_REST_TOKEN: "   ",
      }),
    ).toThrow(/UPSTASH_REDIS_REST_URL/);

    expect(() =>
      assertFailClosedProductionConfig({
        ...makeValidProdConfig(),
        RESEND_API_KEY: "   ",
      }),
    ).toThrow(/RESEND_API_KEY/);

    expect(() =>
      assertFailClosedProductionConfig({
        ...makeValidProdConfig(),
        TURNSTILE_SECRET_KEY: "   ",
      }),
    ).toThrow(/TURNSTILE_SECRET_KEY/);

    // F11a: Vercel preview with non-production NODE_ENV must still fail closed
    expect(() =>
      assertFailClosedProductionConfig({
        ...makeValidProdConfig(),
        NODE_ENV: "development",
        VERCEL: "1",
        VERCEL_ENV: "preview",
        KMS_PROVIDER: "local",
      }),
    ).toThrow(/KMS_PROVIDER/);

    // F11b: TRUST_PROXY_MODE=vercel forbidden off-Vercel in production
    expect(() =>
      assertFailClosedProductionConfig({
        ...makeValidProdConfig(),
        VERCEL: undefined,
        VERCEL_ENV: undefined,
        TRUST_PROXY_MODE: "vercel",
      }),
    ).toThrow(/TRUST_PROXY_MODE/);

    // F11b: TRUST_PROXY_MODE=whitelist requires >= 1 valid IP in TRUST_PROXY_IPS
    expect(() =>
      assertFailClosedProductionConfig({
        ...makeValidProdConfig(),
        VERCEL: undefined,
        VERCEL_ENV: undefined,
        TRUST_PROXY_MODE: "whitelist",
        TRUST_PROXY_IPS: "",
      }),
    ).toThrow(/TRUST_PROXY_IPS/);

    expect(() =>
      assertFailClosedProductionConfig({
        ...makeValidProdConfig(),
        VERCEL: undefined,
        VERCEL_ENV: undefined,
        TRUST_PROXY_MODE: "whitelist",
        TRUST_PROXY_IPS: "10.0.0.1, not-an-ip",
      }),
    ).toThrow(/TRUST_PROXY_IPS/);

    expect(() =>
      assertFailClosedProductionConfig({
        ...makeValidProdConfig(),
        VERCEL: undefined,
        VERCEL_ENV: undefined,
        TRUST_PROXY_MODE: "whitelist",
        TRUST_PROXY_IPS: "10.0.0.1, 2001:db8::1",
      }),
    ).not.toThrow();
  });

  it("rejects reused, odd-length hex secrets and invalid or mismatched ECDSA P-256 keypairs", () => {
    const secrets = makeDistinctHexSecrets();
    const pair = makeEcP256Pair();
    const otherPair = makeEcP256Pair();

    expect(() => validateServerCryptoMaterials({ ...secrets, ...pair })).not.toThrow();

    // F22: odd-length 65-char hex secret must be rejected (prevents Buffer.from truncation collision)
    expect(() =>
      validateServerCryptoMaterials({
        ...secrets,
        JWT_ACCESS_SECRET: `${secrets.APP_MASTER_KEY}0`,
        ...pair,
      }),
    ).toThrow(/even-length|distinct/i);

    expect(() =>
      validateServerCryptoMaterials({
        ...secrets,
        JWT_ACCESS_SECRET: secrets.APP_MASTER_KEY,
        ...pair,
      }),
    ).toThrow(/distinct/i);

    expect(() =>
      validateServerCryptoMaterials({
        ...secrets,
        AUDIT_SIGNING_PRIVATE_KEY_PEM: "x".repeat(80),
        AUDIT_SIGNING_PUBLIC_KEY_PEM: "y".repeat(80),
      }),
    ).toThrow(/ECDSA P-256/i);

    expect(() =>
      validateServerCryptoMaterials({
        ...secrets,
        AUDIT_SIGNING_PRIVATE_KEY_PEM: pair.AUDIT_SIGNING_PRIVATE_KEY_PEM,
        AUDIT_SIGNING_PUBLIC_KEY_PEM: otherPair.AUDIT_SIGNING_PUBLIC_KEY_PEM,
      }),
    ).toThrow(/mismatch/i);
  });
});
