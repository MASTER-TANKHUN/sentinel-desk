import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";
import * as OTPAuth from "otpauth";
import { describe, expect, it, vi } from "vitest";
import {
  AUDIT_RETENTION_DAYS,
  appendAuditLog,
  createSignedAuditCheckpoint,
  verifyAllAuditShards,
} from "@/server/audit/log";
import { loginWithPassword } from "@/server/auth/login";
import { confirmTotpSetup, startTotpSetup, verifyMfaChallenge } from "@/server/auth/mfa";
import {
  finishPasskeyAuthentication,
  finishPasskeyRegistration,
  startPasskeyAuthentication,
  startPasskeyRegistration,
} from "@/server/auth/passkeys";
import { signupUser, verifyEmailToken } from "@/server/auth/signup";
import type { AuthServiceDeps } from "@/server/auth/types";
import {
  dispatchOutboxEntry,
  enqueuePreparedEmailInTransaction,
  prepareEncryptedEmail,
} from "@/server/mail/outbox";
import { buildAuditVerifyKeyRing, computeAuditEntryHash } from "@/server/security/audit-signer";
import { crc32c } from "@/server/security/crc32c";
import { signAccessToken, verifyAccessToken } from "@/server/security/jwt";
import { GcpKmsProvider, type KmsProvider, LocalKmsProvider } from "@/server/security/kms";
import { validatePasswordPolicy } from "@/server/security/password-policy";
import { LocalSlidingWindowRateLimiter, UpstashRateLimiter } from "@/server/security/rate-limit";
import { createTokenCapture, makeTestRequestMeta } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

const DAY_MS = 24 * 60 * 60 * 1000;

function makeDgHarness() {
  const fake = new FakeFirestore();
  const db = fake.asFirestore();
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const signingPrivateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const publicPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const keyRing = buildAuditVerifyKeyRing(publicPem);

  let clock = Date.UTC(2026, 11, 8, 12, 0, 0);
  const localKms = new LocalKmsProvider({
    masterKeyHex: "a1".repeat(32),
    hkdfSaltHex: "b2".repeat(32),
    env: { NODE_ENV: "test" },
  });

  let insideTx = false;
  let kmsCallsInsideTx = 0;
  const origRunTx = db.runTransaction.bind(db);
  (db as unknown as { runTransaction: typeof db.runTransaction }).runTransaction = (async (
    updateFn: Parameters<typeof db.runTransaction>[0],
  ) => {
    insideTx = true;
    try {
      return await origRunTx(updateFn);
    } finally {
      insideTx = false;
    }
  }) as typeof db.runTransaction;

  const trackedKms: KmsProvider = {
    activeKekVersion: localKms.activeKekVersion,
    wrapKey: async (dek, ver) => {
      if (insideTx) kmsCallsInsideTx += 1;
      return localKms.wrapKey(dek, ver);
    },
    unwrapKey: async (wrapped, ver) => {
      if (insideTx) kmsCallsInsideTx += 1;
      return localKms.unwrapKey(wrapped, ver);
    },
  };

  const uaKey = Buffer.alloc(32, 0x33);
  const ipSecret = "f4".repeat(32);
  const tokens = createTokenCapture();
  const deps: AuthServiceDeps = {
    db,
    kms: trackedKms,
    rateLimiter: new LocalSlidingWindowRateLimiter({ now: () => clock }),
    signingPrivateKeyPem,
    jwtSecretHex: "11".repeat(32),
    csrfSecretHex: "22".repeat(32),
    emailHmacSecretHex: "33".repeat(32),
    ipHmacSecretHex: ipSecret,
    uaKey,
    refreshMacKey: Buffer.alloc(32, 0x44),
    totpReplayKey: Buffer.alloc(32, 0x55),
    backupCodeKey: Buffer.alloc(32, 0x66),
    webauthnCookieKey: Buffer.alloc(32, 0x77),
    appBaseUrl: "https://sentineldesk.example",
    webauthnRpId: "sentineldesk.example",
    allowLocalTurnstileBypass: true,
    constantTimeFloorMs: 0,
    now: () => clock,
    onTokenIssued: tokens.onTokenIssued,
  };

  const meta = (ip = "203.0.113.50", ua = "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0.0.0") =>
    makeTestRequestMeta({ ip, ua, ipHmacSecretHex: ipSecret, uaKey });

  return {
    fake,
    db,
    deps,
    tokens,
    keyRing,
    signingPrivateKeyPem,
    getKmsCallsInsideTx: () => kmsCallsInsideTx,
    meta,
    now: () => clock,
    advance: (ms: number) => {
      clock += ms;
    },
  };
}

describe("Doubt Gate 3 — Adversarial Remediation Regressions", () => {
  it("DG-H1: rejects fresh pre-checkpoint deletion, cpSeq deletion + forgery, and tampered checkpoint docs while allowing genuine >180d TTL pruning", async () => {
    const h = makeDgHarness();
    const meta = h.meta();
    const appendN = async (start: number, end: number) => {
      let shard = 0;
      for (let i = start; i <= end; i++) {
        h.advance(1_000);
        const entry = await appendAuditLog(
          {
            eventType: "auth.logout",
            actorUid: "usr_dg_audit",
            targetType: "session",
            targetId: `sid_${i}`,
            outcome: "success",
            ipHash: meta.ipHash,
            userAgentSummary: meta.userAgentSummary,
            requestId: `req_dg_${i}`,
          },
          { db: h.db, signingPrivateKeyPem: h.signingPrivateKeyPem, now: () => new Date(h.now()) },
        );
        shard = entry.shard;
      }
      return shard;
    };

    const shard = await appendN(1, 3);
    h.advance(1_000);
    await createSignedAuditCheckpoint({
      db: h.db,
      signingPrivateKeyPem: h.signingPrivateKeyPem,
      anchorSink: null,
      now: () => new Date(h.now()),
    });
    await appendN(4, 6);
    h.advance(1_000);
    await createSignedAuditCheckpoint({
      db: h.db,
      signingPrivateKeyPem: h.signingPrivateKeyPem,
      anchorSink: null,
      now: () => new Date(h.now()),
    });
    await appendN(7, 8);

    const logs = h.fake.store.get("audit_logs");
    if (!logs) throw new Error("missing audit_logs");

    // 1. Deleting a FRESH (non-TTL-expired) pre-checkpoint entry MUST FAIL
    const saved2 = logs.get(`s${shard}_2`);
    logs.delete(`s${shard}_2`);
    const freshDeleteRes = await verifyAllAuditShards({
      db: h.db,
      keyRing: h.keyRing,
      now: () => new Date(h.now()),
    });
    expect(freshDeleteRes.valid).toBe(false);
    expect(freshDeleteRes.failedShards[0]?.reason).toBe("UNEXPECTED_PRE_CHECKPOINT_GAP");
    if (saved2) logs.set(`s${shard}_2`, saved2);

    // 2. Deleting cpSeq (seq=6) while un-expired older entries 1..5 survive MUST FAIL
    const saved6 = logs.get(`s${shard}_6`);
    logs.delete(`s${shard}_6`);
    const missingCpEntry = await verifyAllAuditShards({
      db: h.db,
      keyRing: h.keyRing,
      now: () => new Date(h.now()),
    });
    expect(missingCpEntry.valid).toBe(false);
    expect(missingCpEntry.failedShards[0]?.reason).toBe("MISSING_CHECKPOINT_ENTRY");
    if (saved6) logs.set(`s${shard}_6`, saved6);

    // 3. Rewriting seq=3 (attested by intermediate cp1) MUST FAIL even after 181d TTL!
    const saved3 = logs.get(`s${shard}_3`);
    if (!saved3) throw new Error("missing s_3");
    const forged3: Record<string, unknown> = { ...saved3, targetId: "sid_forged" };
    forged3.entryHash = computeAuditEntryHash(forged3 as never);
    logs.set(`s${shard}_3`, forged3);
    h.advance((AUDIT_RETENTION_DAYS + 1) * DAY_MS);
    const intermediateForge = await verifyAllAuditShards({
      db: h.db,
      keyRing: h.keyRing,
      now: () => new Date(h.now()),
    });
    expect(intermediateForge.valid).toBe(false);
    logs.set(`s${shard}_3`, saved3);

    // 4. Genuine >180d TTL pruning of expired rows 1, 3, 4 passes valid: true
    logs.delete(`s${shard}_1`);
    logs.delete(`s${shard}_3`);
    logs.delete(`s${shard}_4`);
    const genuineTtl = await verifyAllAuditShards({
      db: h.db,
      keyRing: h.keyRing,
      now: () => new Date(h.now()),
    });
    expect(genuineTtl.valid).toBe(true);

    // 5. Tampered checkpoint document in audit_checkpoints MUST NOT be silently ignored
    await h.db
      .collection("audit_checkpoints")
      .doc("cp_tampered")
      .set({
        checkpointId: "cp_tampered",
        shardHeads: {},
        rootHash: "0".repeat(64),
        signature: "invalid",
        keyVersion: "ec-p256-bad",
        anchoredExternally: false,
        createdAt: new Date(h.now() + 5_000).toISOString(),
      });
    const tamperedCp = await verifyAllAuditShards({
      db: h.db,
      keyRing: h.keyRing,
      now: () => new Date(h.now()),
    });
    expect(tamperedCp.valid).toBe(false);
    expect(tamperedCp.failedShards.some((f) => f.reason === "TAMPERED_CHECKPOINT_DOCUMENT")).toBe(
      true,
    );
  });

  it("DG-H2 & DG-M1: VerifyEmailForm/ResetPasswordForm preserve token across StrictMode double-effect and password inputs allow 512 UTF-16 chars", () => {
    const verifySrc = fs.readFileSync(
      path.resolve(process.cwd(), "src/components/auth/VerifyEmailForm.tsx"),
      "utf8",
    );
    const resetSrc = fs.readFileSync(
      path.resolve(process.cwd(), "src/components/auth/PasswordResetForms.tsx"),
      "utf8",
    );
    const signupSrc = fs.readFileSync(
      path.resolve(process.cwd(), "src/components/auth/SignupForm.tsx"),
      "utf8",
    );

    // StrictMode guard: never unconditionally overwrite token with empty string
    expect(verifySrc).not.toContain("setToken(extracted);");
    expect(resetSrc).not.toContain("setToken(extracted);");
    expect(verifySrc).toContain("resolveAuthErrorMessage");

    // Thai 64-128 grapheme passphrases exceed 128 UTF-16 code units -> maxLength must not be 128
    expect(signupSrc).not.toContain("maxLength={128}");
    expect(resetSrc).not.toContain("maxLength={128}");
    const thaiPass =
      "น้ำดื่มที่สะอาดปลอดภัยสำหรับทุกคนในวันนี้ ลมเย็นพัดผ่านทุ่งนาเขียวขจียามเช้า แสงแดดอ่อนส่องสะท้อนผิวน้ำใส ภูเขาสูงตระหง่านเคียงคู่ฟ้าสีคราม";
    expect(thaiPass.length).toBeGreaterThan(128);
    expect(validatePasswordPolicy(thaiPass).valid).toBe(true);
  });

  it("DG-M2: concurrent MFA lockout burst starting at count=7 invokes ZERO KMS calls inside Firestore runTransaction", async () => {
    const h = makeDgHarness();
    const meta = h.meta();

    await signupUser(
      {
        email: "mfa-race@sentineldesk.local",
        password: "Quantum-Harbor-Vault-8842!",
        displayName: "RaceUser",
        locale: "en",
      },
      meta,
      h.deps,
    );
    await verifyEmailToken(
      { token: h.tokens.consumeVerifyToken() ?? "", password: "Quantum-Harbor-Vault-8842!" },
      meta,
      h.deps,
    );
    const uid = Array.from(h.fake.store.get("users")?.keys() ?? [])[0] as string;

    const setup = await startTotpSetup({ uid, email: "mfa-race@sentineldesk.local" }, h.deps);
    if (!setup.ok) throw new Error("setup failed");
    const validCode = new OTPAuth.TOTP({
      issuer: "SentinelDesk",
      algorithm: "SHA1",
      digits: 6,
      period: 30,
      secret: OTPAuth.Secret.fromBase32(setup.secretBase32),
    }).generate({ timestamp: h.now() });
    await confirmTotpSetup(
      { uid, setupToken: setup.setupToken, code: validCode, issueSession: true },
      meta,
      h.deps,
    );

    const login = await loginWithPassword(
      { email: "mfa-race@sentineldesk.local", password: "Quantum-Harbor-Vault-8842!" },
      meta,
      h.deps,
    );
    if (!login.ok || login.nextStep !== "mfa_verify") throw new Error("expected mfa_verify");

    // Seed mfaFailedCount = 7 (below pre-tx threshold 8) and fire 3 concurrent bad codes -> crosses 10!
    await h.db.collection("users").doc(uid).update({ mfaFailedCount: 7 });
    const results = await Promise.all([
      verifyMfaChallenge(
        { challengeToken: login.challengeToken, method: "totp", code: "000001" },
        meta,
        h.deps,
      ),
      verifyMfaChallenge(
        { challengeToken: login.challengeToken, method: "totp", code: "000002" },
        meta,
        h.deps,
      ),
      verifyMfaChallenge(
        { challengeToken: login.challengeToken, method: "totp", code: "000003" },
        meta,
        h.deps,
      ),
    ]);

    expect(results.some((r) => !r.ok && r.status === 429 && r.code === "RATE_LIMITED")).toBe(true);
    expect(h.getKmsCallsInsideTx()).toBe(0);
  });

  it("DG-M3: rejects leetspeak + trailing-digit breached passwords", () => {
    for (const weak of [
      "P4ssw0rd12345",
      "W3lc0me12345",
      "Adm1n1234567",
      "Dr4g0n123456",
      "S3nt1n3ld3sk!2026",
    ]) {
      const res = validatePasswordPolicy(weak);
      expect(res.valid, `Expected ${weak} to fail`).toBe(false);
      if (!res.valid) {
        expect(res.reasons).toContain("COMMON_OR_BREACHED");
      }
    }
  });

  it("DG-M4: UpstashRateLimiter catches HTTP/network errors and fails closed with 429 instead of throwing 500", async () => {
    const rl = new UpstashRateLimiter({
      executeLimit: async () => {
        throw new Error("UpstashError: 503 Service Unavailable");
      },
    });
    const res = await rl.consume("loginIp", "203.0.113.10", { limit: 10, windowMs: 60_000 });
    expect(res.allowed).toBe(false);
    expect(res.remaining).toBe(0);
    expect(res.retryAfterSeconds).toBeGreaterThanOrEqual(1);
  });

  it("DG-M5 & DG-M7 & DG-L3: discoverable passkey hides lockout before sig verify, hardware replay returns INVALID_CHALLENGE (no false counter anomaly), and stale mfaChallengeToken rejected", async () => {
    const h = makeDgHarness();
    const meta = h.meta();

    await signupUser(
      {
        email: "hw-pk@sentineldesk.local",
        password: "Quantum-Harbor-Vault-9911!",
        displayName: "HwUser",
        locale: "en",
      },
      meta,
      h.deps,
    );
    await verifyEmailToken(
      { token: h.tokens.consumeVerifyToken() ?? "", password: "Quantum-Harbor-Vault-9911!" },
      meta,
      h.deps,
    );
    const uid = Array.from(h.fake.store.get("users")?.keys() ?? [])[0] as string;

    const regStart = await startPasskeyRegistration(
      { uid, email: "hw-pk@sentineldesk.local", displayName: "HwUser" },
      meta,
      h.deps,
    );
    if (!regStart.ok) throw new Error("regStart failed");
    const credId = "cred_hw_yubikey_01";
    await finishPasskeyRegistration(
      {
        uid,
        signedChallengeCookie: regStart.signedChallengeCookie,
        response: {
          id: credId,
          rawId: credId,
          type: "public-key",
        } as unknown as RegistrationResponseJSON,
        name: "YubiKey 5",
        issueSession: true,
      },
      meta,
      h.deps,
      async () => ({
        verified: true,
        registrationInfo: {
          fmt: "none",
          aaguid: "00000000-0000-0000-0000-000000000000",
          credentialType: "public-key",
          attestationObject: new Uint8Array([1]),
          userVerified: true,
          credentialDeviceType: "singleDevice",
          credentialBackedUp: false,
          origin: "https://sentineldesk.example",
          rpID: "sentineldesk.example",
          credential: {
            id: credId,
            publicKey: new Uint8Array(32).fill(7),
            counter: 1,
            transports: ["usb"],
          },
        },
      }),
    );

    // DG-M5: Lock account -> bogus discoverable assertion MUST return 401 (no lockout oracle!)
    await h.db
      .collection("users")
      .doc(uid)
      .update({ mfaFailedCount: 10, mfaLockedUntil: new Date(h.now() + 900_000).toISOString() });
    const optLocked = await startPasskeyAuthentication({}, meta, h.deps);
    if (!optLocked.ok) throw new Error("optLocked failed");
    const bogusAttempt = await finishPasskeyAuthentication(
      {
        signedChallengeCookie: optLocked.signedChallengeCookie,
        response: {
          id: credId,
          rawId: credId,
          type: "public-key",
        } as unknown as AuthenticationResponseJSON,
      },
      meta,
      h.deps,
      async () => ({ verified: false }) as never,
    );
    expect(bogusAttempt).toEqual({ ok: false, status: 401, code: "PASSKEY_VERIFICATION_FAILED" });

    // Unlock account -> DG-M7: Valid hardware passkey login (counter 1 -> 2), then replay exact assertion
    await h.db.collection("users").doc(uid).update({ mfaFailedCount: 0, mfaLockedUntil: null });
    const opt1 = await startPasskeyAuthentication({}, meta, h.deps);
    if (!opt1.ok) throw new Error("opt1 failed");
    const assertHw = () =>
      finishPasskeyAuthentication(
        {
          signedChallengeCookie: opt1.signedChallengeCookie,
          response: {
            id: credId,
            rawId: credId,
            type: "public-key",
          } as unknown as AuthenticationResponseJSON,
        },
        meta,
        h.deps,
        async () => ({
          verified: true,
          authenticationInfo: {
            credentialID: credId,
            newCounter: 2,
            userVerified: true,
            credentialDeviceType: "singleDevice",
            credentialBackedUp: false,
            origin: "https://sentineldesk.example",
            rpID: "sentineldesk.example",
          },
        }),
      );
    expect((await assertHw()).ok).toBe(true);

    // Replay MUST return INVALID_CHALLENGE (NOT PASSKEY_COUNTER_ANOMALY) and log zero anomaly alerts
    const replay = await assertHw();
    expect(replay).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });
    const anomalyLogs = Array.from(h.fake.store.get("audit_logs")?.values() ?? []).filter(
      (e) => e.eventType === "auth.mfa.passkey_counter_anomaly",
    );
    expect(anomalyLogs).toHaveLength(0);

    // DG-L3: Stale mfaChallengeToken after sessionVersion bump rejected at startPasskeyAuthentication
    const loginRes = await loginWithPassword(
      { email: "hw-pk@sentineldesk.local", password: "Quantum-Harbor-Vault-9911!" },
      meta,
      h.deps,
    );
    if (!loginRes.ok || loginRes.nextStep !== "mfa_verify") throw new Error("expected mfa_verify");
    await h.db.collection("users").doc(uid).update({ sessionVersion: 99 });
    const staleOpt = await startPasskeyAuthentication(
      { mfaChallengeToken: loginRes.challengeToken },
      meta,
      h.deps,
    );
    expect(staleOpt).toEqual({ ok: false, status: 401, code: "INVALID_CHALLENGE" });
  });

  it("DG-M6: verifyAccessToken tolerates <= 2s cross-instance clock skew without redirect-looping", async () => {
    const secretHex = "11".repeat(32);
    const baseMs = Date.UTC(2026, 11, 8, 12, 0, 10);
    vi.useFakeTimers();
    try {
      // Instance A's clock is 1.5s ahead when minting access JWT
      vi.setSystemTime(baseMs + 1_500);
      const token = await signAccessToken(
        {
          uid: "u_skew",
          sid: "sid_00000000-0000-4000-8000-000000000099",
          fid: "fam_skew",
          role: "user",
          sessionVersion: 1,
          uaHash: "a".repeat(64),
        },
        secretHex,
      );
      // Instance B verifies at baseMs (1.5s behind Instance A) -> must succeed without bouncing to /auth/resume
      vi.setSystemTime(baseMs);
      const verified = await verifyAccessToken(token, secretHex);
      expect(verified.uid).toBe("u_skew");
    } finally {
      vi.useRealTimers();
    }
  });

  it("DG-Low: KMS rejects empty-string CRC32C & bad response.name, and late mail worker cannot overwrite sent status", async () => {
    const keyResource = "projects/p/locations/global/keyRings/kr/cryptoKeys/k";
    const emptyCrcKms = new GcpKmsProvider({
      keyResource,
      client: {
        encrypt: async () => [
          {
            ciphertext: Buffer.from("ct"),
            name: `${keyResource}/cryptoKeyVersions/1`,
            verifiedPlaintextCrc32c: true,
            verifiedAdditionalAuthenticatedDataCrc32c: true,
            ciphertextCrc32c: { value: "" },
          },
        ],
        decrypt: async () => [{ plaintext: Buffer.alloc(32), plaintextCrc32c: { value: "" } }],
      },
    });
    await expect(emptyCrcKms.wrapKey(Buffer.alloc(32, 1))).rejects.toThrow(/CRC32C/);

    const badNameKms = new GcpKmsProvider({
      keyResource,
      client: {
        encrypt: async () => {
          const ct = Buffer.from("ct");
          return [
            {
              ciphertext: ct,
              name: "projects/evil/locations/global/keyRings/kr/cryptoKeys/k/cryptoKeyVersions/1",
              verifiedPlaintextCrc32c: true,
              verifiedAdditionalAuthenticatedDataCrc32c: true,
              ciphertextCrc32c: { value: String(crc32c(ct)) },
            },
          ];
        },
        decrypt: async () => [{ plaintext: Buffer.alloc(32) }],
      },
    });
    await expect(badNameKms.wrapKey(Buffer.alloc(32, 1))).rejects.toThrow(/Invalid kekVersion/);

    // Late worker catch must NOT overwrite already-"sent" email row
    const h = makeDgHarness();
    const prep = await prepareEncryptedEmail(h.deps.kms as KmsProvider, {
      toEmail: "late@sentineldesk.local",
      template: "verify_email",
      locale: "en",
      payload: {
        displayName: "Late",
        verifyUrl: "https://sentineldesk.example/en/auth/verify-email#token=abc",
      },
    });
    const outboxId = await h.db.runTransaction(async (tx) =>
      enqueuePreparedEmailInTransaction(tx, h.db, prep, h.now()),
    );
    await dispatchOutboxEntry(outboxId, {
      db: h.db,
      kms: h.deps.kms,
      fromEmail: "security@sentineldesk.example",
      now: h.deps.now,
      transport: {
        send: async () => {
          // Simulate Worker 2 already marking row as sent while Worker 1 hangs then throws
          await h.db.collection("email_outbox").doc(outboxId).update({
            status: "sent",
            payloadEnc: null,
            leaseUntil: null,
          });
          throw new Error("worker1 late timeout");
        },
      },
    });
    const finalDoc = h.fake.store.get("email_outbox")?.get(outboxId);
    expect(finalDoc?.status).toBe("sent");
  });
});
