import crypto from "node:crypto";
import { describe, expect, it } from "vitest";
import { assertFailClosedProductionConfig, validateServerCryptoMaterials } from "@/env";
import { confirmEmailChange, requestEmailChange } from "@/server/account/profile";
import {
  confirmTotpDisable,
  requestTotpDisable,
  sweepStrandedAccountDeletions,
} from "@/server/account/settings";
import { updateAdminUserRole, updateAdminUserStatus } from "@/server/admin/console";
import {
  appendAuditLog,
  createSignedAuditCheckpoint,
  verifyAllAuditShards,
} from "@/server/audit/log";
import { hmacEmail } from "@/server/auth/helpers";
import { confirmTotpSetup, startTotpSetup } from "@/server/auth/mfa";
import { confirmPasswordReset, requestPasswordReset } from "@/server/auth/password-reset";
import {
  createSessionRecord,
  revokeAllUserSessions,
  type VerifiedSession,
} from "@/server/auth/session";
import { signupUser, verifyEmailToken } from "@/server/auth/signup";
import { buildAuditVerifyKeyRing } from "@/server/security/audit-signer";
import { extractClientIp } from "@/server/security/ip";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { scanTextForForbiddenLeaks } from "../../scripts/scan-client-bundle";
import { createTokenCapture, makeTestRequestMeta } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

const IP_SECRET = "f".repeat(64);
const UA_KEY = Buffer.alloc(32, 0x11);
const CHROME = "Mozilla/5.0 (Windows NT 10.0) Chrome/135.0.0.0 Safari/537.36";

function makeHarness() {
  const fake = new FakeFirestore();
  const tokens = createTokenCapture();
  const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const clock = { ms: Date.UTC(2026, 11, 25, 16, 0, 0) };
  const kms = new LocalKmsProvider({
    masterKeyHex: "a".repeat(64),
    hkdfSaltHex: "b".repeat(64),
    env: { NODE_ENV: "test" },
  });
  const privatePem = ec.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const publicPem = ec.publicKey.export({ type: "spki", format: "pem" }).toString();
  const deps = {
    db: fake.asFirestore(),
    kms,
    rateLimiter: new LocalSlidingWindowRateLimiter({ now: () => clock.ms }),
    signingPrivateKeyPem: privatePem,
    verifyKeyRing: buildAuditVerifyKeyRing(publicPem),
    jwtSecretHex: "c".repeat(64),
    csrfSecretHex: "d".repeat(64),
    emailHmacSecretHex: "e".repeat(64),
    ipHmacSecretHex: IP_SECRET,
    uaKey: UA_KEY,
    refreshMacKey: Buffer.alloc(32, 0x22),
    totpReplayKey: Buffer.alloc(32, 0x33),
    backupCodeKey: Buffer.alloc(32, 0x44),
    webauthnCookieKey: Buffer.alloc(32, 0x55),
    webauthnSealKey: Buffer.alloc(32, 0x66),
    appBaseUrl: "https://sentineldesk.example",
    allowLocalTurnstileBypass: true,
    constantTimeFloorMs: 0,
    now: () => clock.ms,
    onTokenIssued: tokens.onTokenIssued,
  };
  return { fake, tokens, clock, deps, privatePem, publicPem };
}

async function seedVerifiedUser(
  h: ReturnType<typeof makeHarness>,
  email: string,
  password: string,
  role: "admin" | "user" = "user",
): Promise<{ uid: string; session: VerifiedSession }> {
  const meta = makeTestRequestMeta({
    ip: "198.51.100.10",
    ua: CHROME,
    ipHmacSecretHex: IP_SECRET,
    uaKey: UA_KEY,
  });
  await signupUser({ email, password, displayName: "Operator", locale: "en" }, meta, h.deps);
  const vTok = h.tokens.consumeToken("verify_email");
  if (!vTok) throw new Error("Missing verify_email token");
  const ver = await verifyEmailToken({ token: vTok, password }, meta, h.deps);
  if (!ver.ok) throw new Error("verifyEmailToken failed");

  const emailHash = hmacEmail(email, h.deps.emailHmacSecretHex);
  const idx = await h.deps.db.collection("email_index").doc(emailHash).get();
  const uid = (idx.data() as { uid: string }).uid;

  // Give the user TOTP + a passkey so TOTP disable & step-up flows are exercised
  await h.deps.db
    .collection("users")
    .doc(uid)
    .update({
      role,
      mfaEnabled: true,
      totpSecretEnc: {
        v: 1,
        alg: "aes-256-gcm",
        kekVersion: "local-v1",
        wrappedDek: "stub",
        iv: "stub",
        authTag: "stub",
        ciphertext: "stub",
      },
    });
  await h.deps.db
    .collection("passkeys")
    .doc(`pk_${uid}`)
    .set({
      credentialIdHash: `pk_${uid}`,
      uid,
      credentialId: "cred-1",
      publicKey: "pk",
      counter: 0,
      name: "YubiKey 5",
      deviceType: "singleDevice",
      backedUp: false,
      createdAt: new Date(h.clock.ms).toISOString(),
      lastUsedAt: new Date(h.clock.ms).toISOString(),
    });

  const sess = await createSessionRecord(
    {
      uid,
      role,
      sessionVersion: 1,
      uaHash: meta.uaHash,
      ipHash: meta.ipHash,
      userAgentSummary: meta.userAgentSummary,
      mfaMethod: "totp",
      stepUpAt: new Date(h.clock.ms).toISOString(),
    },
    {
      db: h.deps.db,
      jwtSecretHex: h.deps.jwtSecretHex,
      csrfSecretHex: h.deps.csrfSecretHex,
      refreshMacKey: h.deps.refreshMacKey,
      now: h.deps.now,
    },
  );
  const session: VerifiedSession = {
    sid: sess.sid,
    uid,
    role,
    familyId: sess.familyId,
    sessionVersion: 1,
    mfaMethod: "totp",
    stepUpAt: new Date(h.clock.ms).toISOString(),
    email,
    displayName: "Operator",
    defaultWorkspaceId: `ws_${uid}`,
    uaHash: meta.uaHash,
  };
  return { uid, session };
}

describe("Phase 6 Triple Red-Team Remediation Verification (Plan Mutation M17)", () => {
  it("RT1-01: binds change_email & mfa_disable tokens to sessionVersion and invalidates them on revokeAll, reset, and admin containment", async () => {
    const h = makeHarness();
    const meta = makeTestRequestMeta({
      ip: "198.51.100.11",
      ua: CHROME,
      ipHmacSecretHex: IP_SECRET,
      uaKey: UA_KEY,
    });
    const pw = "InitialStrong#2026!Pass";
    const { uid, session } = await seedVerifiedUser(h, "victim@sentineldesk.example", pw, "user");
    const { session: adminSession } = await seedVerifiedUser(
      h,
      "superadmin@sentineldesk.example",
      "AdminStrong#2026!Pass",
      "admin",
    );

    // 1. Issue change_email + mfa_disable tokens at sessionVersion=1, then revokeAllUserSessions(bump=true)
    await requestEmailChange(
      session,
      { newEmail: "new1@sentineldesk.example", currentPassword: pw },
      meta,
      h.deps,
    );
    const emailTok1 = h.tokens.consumeToken("change_email");
    await requestTotpDisable(session, meta, h.deps);
    const mfaTok1 = h.tokens.consumeToken("mfa_disable");
    if (!emailTok1 || !mfaTok1) {
      throw new Error("Expected change_email and mfa_disable tokens");
    }

    await revokeAllUserSessions(uid, {
      db: h.deps.db,
      now: h.deps.now,
      bumpSessionVersion: true,
      emailHmacSecretHex: h.deps.emailHmacSecretHex,
    });

    const refreshedSession: VerifiedSession = { ...session, sessionVersion: 2 };
    const emailRes1 = await confirmEmailChange(
      { token: emailTok1, currentPassword: pw },
      meta,
      h.deps,
    );
    expect(emailRes1.ok).toBe(false);
    if (!emailRes1.ok) {
      expect(emailRes1.code).toBe("INVALID_OR_EXPIRED_TOKEN");
    }
    await expect(confirmTotpDisable(refreshedSession, mfaTok1, meta, h.deps)).rejects.toThrow(
      /INVALID_OR_EXPIRED_TOKEN/,
    );

    // 2. Issue fresh tokens at sv=2, then trigger confirmPasswordReset -> both pending tokens MUST die
    await requestEmailChange(
      refreshedSession,
      { newEmail: "new2@sentineldesk.example", currentPassword: pw },
      meta,
      h.deps,
    );
    const emailTok2 = h.tokens.consumeToken("change_email");
    await requestTotpDisable(refreshedSession, meta, h.deps);
    const mfaTok2 = h.tokens.consumeToken("mfa_disable");

    await requestPasswordReset(
      { email: "victim@sentineldesk.example", locale: "en" },
      meta,
      h.deps,
    );
    const resetTok = h.tokens.consumeToken("reset_password");
    if (!emailTok2 || !mfaTok2 || !resetTok) {
      throw new Error("Expected change_email, mfa_disable, and reset_password tokens");
    }
    const pw2 = "RotatedReset#2026!Pass";
    const resetRes = await confirmPasswordReset(
      { token: resetTok, newPassword: pw2 },
      meta,
      h.deps,
    );
    expect(resetRes.ok).toBe(true);

    const sessionV3: VerifiedSession = { ...session, sessionVersion: 3 };
    const emailRes2 = await confirmEmailChange(
      { token: emailTok2, currentPassword: pw2 },
      meta,
      h.deps,
    );
    expect(emailRes2.ok).toBe(false);
    if (!emailRes2.ok) {
      expect(emailRes2.code).toBe("INVALID_OR_EXPIRED_TOKEN");
    }
    await expect(confirmTotpDisable(sessionV3, mfaTok2, meta, h.deps)).rejects.toThrow(
      /INVALID_OR_EXPIRED_TOKEN/,
    );

    // 3. Issue fresh tokens at sv=3, then admin force_revoke + role change -> pending tokens MUST die
    await requestEmailChange(
      sessionV3,
      { newEmail: "new3@sentineldesk.example", currentPassword: pw2 },
      meta,
      h.deps,
    );
    const emailTok3 = h.tokens.consumeToken("change_email");
    if (!emailTok3) throw new Error("Expected change_email token 3");
    await updateAdminUserStatus(adminSession, uid, "force_revoke", meta, h.deps);
    const sessionV4: VerifiedSession = { ...session, sessionVersion: 4 };
    const emailRes3 = await confirmEmailChange(
      { token: emailTok3, currentPassword: pw2 },
      meta,
      h.deps,
    );
    expect(emailRes3.ok).toBe(false);
    if (!emailRes3.ok) {
      expect(emailRes3.code).toBe("INVALID_OR_EXPIRED_TOKEN");
    }

    await requestTotpDisable(sessionV4, meta, h.deps);
    const mfaTok4 = h.tokens.consumeToken("mfa_disable");
    if (!mfaTok4) throw new Error("Expected mfa_disable token 4");
    await updateAdminUserRole(adminSession, uid, "admin", meta, h.deps);
    const sessionV5: VerifiedSession = { ...session, role: "admin", sessionVersion: 5 };
    await expect(confirmTotpDisable(sessionV5, mfaTok4, meta, h.deps)).rejects.toThrow(
      /INVALID_OR_EXPIRED_TOKEN/,
    );
  });

  it("RT1-02: caps confirmPasswordReset and confirmTotpSetup atomically at 5 attempts before Argon2id/KMS", async () => {
    const h = makeHarness();
    const meta = makeTestRequestMeta({
      ip: "198.51.100.12",
      ua: CHROME,
      ipHmacSecretHex: IP_SECRET,
      uaKey: UA_KEY,
    });
    const pw = "InitialResetTarget#2026!";
    const { uid } = await seedVerifiedUser(h, "resetcap@sentineldesk.example", pw, "user");

    await requestPasswordReset(
      { email: "resetcap@sentineldesk.example", locale: "en" },
      meta,
      h.deps,
    );
    const resetTok = h.tokens.consumeToken("reset_password");
    if (!resetTok) throw new Error("Expected reset_password token");

    // 5 failed weak-password attempts burn the token atomically
    for (let i = 0; i < 5; i++) {
      const failRes = await confirmPasswordReset(
        { token: resetTok, newPassword: "short" },
        meta,
        h.deps,
      );
      expect(failRes.ok).toBe(false);
    }
    // 6th attempt with a valid strong password MUST fail as INVALID_OR_EXPIRED_TOKEN
    const burned = await confirmPasswordReset(
      { token: resetTok, newPassword: "BrandNewStrong#2026!Pass" },
      meta,
      h.deps,
    );
    expect(burned.ok).toBe(false);
    if (!burned.ok) {
      expect(burned.code).toBe("INVALID_OR_EXPIRED_TOKEN");
    }

    // confirmTotpSetup: 5 wrong codes burn the setup challenge atomically before KMS unwrap
    await h.deps.db.collection("users").doc(uid).update({ totpSecretEnc: null });
    const started = await startTotpSetup({ uid, email: "resetcap@sentineldesk.example" }, h.deps);
    expect(started.ok).toBe(true);
    if (!started.ok) return;
    for (let i = 0; i < 5; i++) {
      const bad = await confirmTotpSetup(
        { uid, setupToken: started.setupToken, code: "000000", issueSession: false },
        meta,
        h.deps,
      );
      expect(bad.ok).toBe(false);
      if (!bad.ok) {
        expect(bad.code).toBe("INVALID_TOTP_CODE");
      }
    }
    // 6th attempt is rejected before KMS unwrap as INVALID_SETUP_TOKEN
    const sixth = await confirmTotpSetup(
      { uid, setupToken: started.setupToken, code: "123456", issueSession: false },
      meta,
      h.deps,
    );
    expect(sixth.ok).toBe(false);
    if (!sixth.ok) {
      expect(sixth.code).toBe("INVALID_SETUP_TOKEN");
    }
  });

  it("RT1-03: v2 signed audit checkpoints detect total and prefix pre-checkpoint erasure while still allowing >180d TTL pruning", async () => {
    const h = makeHarness();
    const t0 = h.clock.ms;

    // Append 3 entries to the SAME shard (same actorUid)
    const shards = new Set<number>();
    for (let i = 1; i <= 3; i++) {
      const entry = await appendAuditLog(
        {
          eventType: "finding.created",
          actorUid: "uid_rt1_03_actor",
          targetType: "finding",
          targetId: `find_${i}`,
          outcome: "success",
          ipHash: "1".repeat(64),
          userAgentSummary: "Chrome / Windows",
          requestId: `req_${i}`,
        },
        {
          db: h.deps.db,
          signingPrivateKeyPem: h.privatePem,
          now: () => new Date(t0 + i * 1_000),
        },
      );
      shards.add(entry.shard);
    }
    expect(shards.size).toBe(1);
    const shard = Array.from(shards)[0];
    if (shard === undefined) throw new Error("Expected shard");

    // Create v2 signed checkpoint at t0 + 10s
    await createSignedAuditCheckpoint({
      db: h.deps.db,
      signingPrivateKeyPem: h.privatePem,
      anchorSink: null,
      now: () => new Date(t0 + 10_000),
    });

    // Baseline verification passes cleanly
    const clean = await verifyAllAuditShards({
      db: h.deps.db,
      keyRing: h.deps.verifyKeyRing,
      now: () => new Date(t0 + 20_000),
    });
    expect(clean.valid).toBe(true);

    // Attack A: Delete prefix entry s{shard}_1 while still within 180d retention -> PRE_CHECKPOINT_PREFIX_WIPED
    const doc1 = await h.deps.db.collection("audit_logs").doc(`s${shard}_1`).get();
    const doc1Data = doc1.data();
    await h.deps.db.collection("audit_logs").doc(`s${shard}_1`).delete();

    const prefixWipe = await verifyAllAuditShards({
      db: h.deps.db,
      keyRing: h.deps.verifyKeyRing,
      now: () => new Date(t0 + 20_000),
    });
    expect(prefixWipe.valid).toBe(false);
    expect(prefixWipe.failedShards[0]?.reason).toBe("PRE_CHECKPOINT_PREFIX_WIPED");

    // Attack B: Delete ALL pre-checkpoint entries (1..3) while within 180d retention -> MISSING_CHECKPOINT_ENTRY
    await h.deps.db.collection("audit_logs").doc(`s${shard}_2`).delete();
    await h.deps.db.collection("audit_logs").doc(`s${shard}_3`).delete();

    const totalWipe = await verifyAllAuditShards({
      db: h.deps.db,
      keyRing: h.deps.verifyKeyRing,
      now: () => new Date(t0 + 20_000),
    });
    expect(totalWipe.valid).toBe(false);
    expect(totalWipe.failedShards[0]?.reason).toBe("MISSING_CHECKPOINT_ENTRY");

    // Legitimate TTL pruning after 181 days MUST still pass cleanly!
    const dayMs = 24 * 60 * 60_000;
    const afterTtl = await verifyAllAuditShards({
      db: h.deps.db,
      keyRing: h.deps.verifyKeyRing,
      now: () => new Date(t0 + 181 * dayMs),
    });
    expect(afterTtl.valid).toBe(true);
    void doc1Data;
  });

  it("RT1-04: TRUST_PROXY_MODE=whitelist fails closed to 'unknown' instead of synthesizing TRUST_PROXY_IPS[0]", () => {
    const trusted = ["10.0.0.1", "10.0.0.2"];

    // Missing XFF -> "unknown" (never "10.0.0.1")
    expect(
      extractClientIp(new Headers(), {
        mode: "whitelist",
        trustedProxies: trusted,
        socketIp: "10.0.0.1",
        rejectFallbackToSocket: true,
      }),
    ).toBe("unknown");

    // Malformed XFF -> "unknown"
    expect(
      extractClientIp(new Headers({ "x-forwarded-for": "not-an-ip" }), {
        mode: "whitelist",
        trustedProxies: trusted,
        socketIp: "10.0.0.1",
        rejectFallbackToSocket: true,
      }),
    ).toBe("unknown");

    // All-trusted XFF -> "unknown"
    expect(
      extractClientIp(new Headers({ "x-forwarded-for": "10.0.0.1, 10.0.0.2" }), {
        mode: "whitelist",
        trustedProxies: trusted,
        socketIp: "10.0.0.1",
        rejectFallbackToSocket: true,
      }),
    ).toBe("unknown");

    // Valid client IP behind trusted proxy -> extracts real client IP
    expect(
      extractClientIp(new Headers({ "x-forwarded-for": "203.0.113.42, 10.0.0.2" }), {
        mode: "whitelist",
        trustedProxies: trusted,
        socketIp: "10.0.0.1",
        rejectFallbackToSocket: true,
      }),
    ).toBe("203.0.113.42");
  });

  it("RT3-03 / RT3-08 / RT1-05: production boot guard rejects local FIREBASE_PROJECT_ID, project_id mismatch, malformed AUDIT_VERIFY_PUBLIC_KEYS_JSON, and reused HEALTH_CHECK_SECRET", () => {
    const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const priv = ec.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const pub = ec.publicKey.export({ type: "spki", format: "pem" }).toString();

    const baseProd = {
      NODE_ENV: "production",
      VERCEL: "1",
      LOCAL_PENTEST_MODE: "false",
      APP_BASE_URL: "https://app.sentineldesk.example",
      WEBAUTHN_RP_ID: "sentineldesk.example",
      FIREBASE_PROJECT_ID: "sentineldesk-prod-01",
      GCP_SERVICE_ACCOUNT_JSON: JSON.stringify({
        project_id: "sentineldesk-prod-01",
        client_email: "runner@sentineldesk-prod-01.iam.gserviceaccount.com",
        private_key: "-----BEGIN PRIVATE KEY-----\\nfake\\n-----END PRIVATE KEY-----",
      }),
      KMS_PROVIDER: "gcp-kms",
      GCP_KMS_KEY_RESOURCE:
        "projects/sentineldesk-prod-01/locations/global/keyRings/sd/cryptoKeys/master",
      RATE_LIMIT_BACKEND: "upstash",
      UPSTASH_REDIS_REST_URL: "https://redis.upstash.io",
      UPSTASH_REDIS_REST_TOKEN: "tok",
      MAILER_PROVIDER: "resend",
      RESEND_API_KEY: "re_test_key",
      EMAIL_FROM: "security@sentineldesk.example",
      TRUST_PROXY_MODE: "vercel",
      TURNSTILE_SECRET_KEY: "ts-secret",
      NEXT_PUBLIC_TURNSTILE_SITE_KEY: "ts-site",
      CRON_SECRET: "1".repeat(64),
      HEALTH_CHECK_SECRET: "2".repeat(64),
      ALLOW_INSECURE_LOCAL_COOKIES: "false",
    };

    expect(() => assertFailClosedProductionConfig(baseProd, {})).not.toThrow();

    expect(() =>
      assertFailClosedProductionConfig(
        { ...baseProd, FIREBASE_PROJECT_ID: "sentineldesk-local" },
        {},
      ),
    ).toThrow(/FIREBASE_PROJECT_ID/);

    expect(() =>
      assertFailClosedProductionConfig({ ...baseProd, FIREBASE_PROJECT_ID: "staging-local" }, {}),
    ).toThrow(/FIREBASE_PROJECT_ID/);

    expect(() =>
      assertFailClosedProductionConfig(
        { ...baseProd, FIREBASE_PROJECT_ID: "different-prod-project" },
        {},
      ),
    ).toThrow(/project_id/);

    const baseCrypto = {
      APP_MASTER_KEY: "a".repeat(64),
      HKDF_SALT: "b".repeat(64),
      JWT_ACCESS_SECRET: "c".repeat(64),
      CSRF_SECRET: "d".repeat(64),
      IP_HMAC_SECRET: "e".repeat(64),
      EMAIL_HMAC_SECRET: "f".repeat(64),
      CRON_SECRET: "1".repeat(64),
      HEALTH_CHECK_SECRET: "2".repeat(64),
      AUDIT_SIGNING_PRIVATE_KEY_PEM: priv,
      AUDIT_SIGNING_PUBLIC_KEY_PEM: pub,
    };
    expect(() => validateServerCryptoMaterials(baseCrypto)).not.toThrow();

    // Reusing CRON_SECRET as HEALTH_CHECK_SECRET must fail closed
    expect(() =>
      validateServerCryptoMaterials({ ...baseCrypto, HEALTH_CHECK_SECRET: baseCrypto.CRON_SECRET }),
    ).toThrow(/distinct/i);

    // Malformed AUDIT_VERIFY_PUBLIC_KEYS_JSON must fail at boot
    expect(() =>
      validateServerCryptoMaterials({
        ...baseCrypto,
        AUDIT_VERIFY_PUBLIC_KEYS_JSON: "{not-valid-json",
      }),
    ).toThrow(/AUDIT_VERIFY_PUBLIC_KEYS_JSON/);
  });

  it("RT3-04: sweepStrandedAccountDeletions stops cleanly when deadlineMs is already reached without corrupting user doc", async () => {
    const h = makeHarness();
    const oldIso = new Date(h.clock.ms - 10 * 60_000).toISOString();
    await h.deps.db.collection("users").doc("uid_stranded_1").set({
      uid: "uid_stranded_1",
      email: "stranded@sentineldesk.example",
      displayName: "Stranded",
      defaultWorkspaceId: "ws_stranded_1",
      status: "deleting",
      emailVerified: false,
      createdAt: oldIso,
      updatedAt: oldIso,
    });

    // Deadline already elapsed -> exits immediately with 0 reaped and user intact for next tick
    const res = await sweepStrandedAccountDeletions({
      db: h.deps.db,
      kms: h.deps.kms,
      emailHmacSecretHex: h.deps.emailHmacSecretHex,
      signingPrivateKeyPem: h.privatePem,
      now: h.deps.now,
      deadlineMs: performance.now() - 1,
    });
    expect(res).toEqual({ reaped: 0, failed: 0 });
    const stillThere = await h.deps.db.collection("users").doc("uid_stranded_1").get();
    expect(stillThere.exists).toBe(true);
  });

  it("RT3-09: scan-client-bundle detects Cloud KMS, Resend, PAT, HEALTH_CHECK_SECRET, and GCP service account markers", () => {
    expect(scanTextForForbiddenLeaks('import "@google-cloud/kms"')).toContain(
      "Cloud KMS server package",
    );
    expect(scanTextForForbiddenLeaks("https://cloudkms.googleapis.com/v1")).toContain(
      "Cloud KMS API endpoint",
    );
    expect(scanTextForForbiddenLeaks("const k = 're_1234567890abcdefghij12345'")).toContain(
      "Resend API key literal",
    );
    expect(scanTextForForbiddenLeaks(`const p = "sd_live_${"a".repeat(36)}"`)).toContain(
      "Personal Access Token literal (sd_live_*)",
    );
    expect(scanTextForForbiddenLeaks('{"type":"service_account","private_key_id":"1"}')).toContain(
      "GCP Service Account JSON marker",
    );
    expect(scanTextForForbiddenLeaks("process.env.HEALTH_CHECK_SECRET")).toContain(
      "Server env secret identifier",
    );
    expect(scanTextForForbiddenLeaks("process.env.GCP_KMS_KEY_RESOURCE")).toContain(
      "Server env secret identifier",
    );
  });
});
