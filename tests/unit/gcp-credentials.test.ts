import crypto from "node:crypto";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  assertFailClosedProductionConfig,
  parseGcpServiceAccount,
  resetServerEnvCacheForTests,
} from "@/env";
import { getKmsProvider, resetSecurityRuntimeForTests } from "@/server/security/runtime";

const rsa = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const SERVICE_ACCOUNT = {
  type: "service_account",
  project_id: "prod",
  client_email: "runtime@prod.iam.gserviceaccount.com",
  private_key: rsa.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
};

function prodEnv(): Record<string, string> {
  const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  return {
    NODE_ENV: "production",
    VERCEL: "1",
    VERCEL_ENV: "production",
    LOCAL_PENTEST_MODE: "false",
    ALLOW_INSECURE_LOCAL_COOKIES: "false",
    APP_BASE_URL: "https://sentineldesk.example",
    WEBAUTHN_RP_ID: "sentineldesk.example",
    FIREBASE_PROJECT_ID: "prod",
    GCP_SERVICE_ACCOUNT_JSON: JSON.stringify(SERVICE_ACCOUNT),
    APP_MASTER_KEY: "11".repeat(32),
    HKDF_SALT: "22".repeat(32),
    JWT_ACCESS_SECRET: "33".repeat(32),
    CSRF_SECRET: "44".repeat(32),
    IP_HMAC_SECRET: "55".repeat(32),
    EMAIL_HMAC_SECRET: "66".repeat(32),
    CRON_SECRET: "77".repeat(32),
    AUDIT_SIGNING_PRIVATE_KEY_PEM: ec.privateKey
      .export({ type: "pkcs8", format: "pem" })
      .toString(),
    AUDIT_SIGNING_PUBLIC_KEY_PEM: ec.publicKey.export({ type: "spki", format: "pem" }).toString(),
    TRUST_PROXY_MODE: "vercel",
    KMS_PROVIDER: "gcp-kms",
    GCP_KMS_KEY_RESOURCE: "projects/prod/locations/l/keyRings/r/cryptoKeys/k",
    RATE_LIMIT_BACKEND: "upstash",
    UPSTASH_REDIS_REST_URL: "https://example.upstash.io",
    UPSTASH_REDIS_REST_TOKEN: "t",
    MAILER_PROVIDER: "resend",
    RESEND_API_KEY: "re_x",
    EMAIL_FROM: "security@sentineldesk.example",
    TURNSTILE_SECRET_KEY: "x",
    NEXT_PUBLIC_TURNSTILE_SITE_KEY: "x",
  };
}

describe("GCP credentials reach every Google client", () => {
  const saved = { ...process.env };

  beforeEach(() => {
    delete process.env.GOOGLE_APPLICATION_CREDENTIALS;
    delete process.env.FIRESTORE_EMULATOR_HOST;
    Object.assign(process.env, prodEnv(), { METADATA_SERVER_DETECTION: "none" });
    resetServerEnvCacheForTests();
    resetSecurityRuntimeForTests();
  });
  afterEach(() => {
    process.env = { ...saved };
    resetServerEnvCacheForTests();
    resetSecurityRuntimeForTests();
  });

  it("hands GCP_SERVICE_ACCOUNT_JSON to the Cloud KMS client (resolves offline, no ambient ADC)", async () => {
    const provider = getKmsProvider() as unknown as {
      getClient(): { auth: { getClient(): Promise<{ email?: string }> } };
    };
    const authClient = await provider.getClient().auth.getClient();
    expect(authClient.email).toBe(SERVICE_ACCOUNT.client_email);
  });

  it("refuses to boot on Vercel without any GCP credential, or with a malformed one", () => {
    const { GCP_SERVICE_ACCOUNT_JSON: _drop, ...without } = prodEnv();
    const config = without as unknown as Parameters<typeof assertFailClosedProductionConfig>[0];
    expect(() => assertFailClosedProductionConfig(config, {})).toThrow(/GCP_SERVICE_ACCOUNT_JSON/);
    expect(() =>
      assertFailClosedProductionConfig(config, { GOOGLE_APPLICATION_CREDENTIALS: "/wif.json" }),
    ).not.toThrow();
    for (const bad of ["{", "null", "[]", '{"type":"service_account"}']) {
      expect(() =>
        assertFailClosedProductionConfig({ ...config, GCP_SERVICE_ACCOUNT_JSON: bad }, {}),
      ).toThrow(/client_email and private_key/);
    }
  });

  it("never echoes the key material in the error", () => {
    expect(() => parseGcpServiceAccount('{"private_key":"SECRET"')).toThrow(/^(?!.*SECRET)/);
  });
});
