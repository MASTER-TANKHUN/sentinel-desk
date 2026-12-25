import crypto from "node:crypto";
import { deleteApp, initializeApp } from "firebase-admin/app";
import { type Firestore, getFirestore } from "firebase-admin/firestore";
import * as OTPAuth from "otpauth";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  confirmEmailChange,
  getUserProfile,
  requestEmailChange,
  updateUserProfile,
} from "@/server/account/profile";
import {
  changeUserPassword,
  deleteOwnAccount,
  listActiveSessions,
  listPersonalAuditEvents,
  regenerateUserBackupCodes,
} from "@/server/account/settings";
import {
  exportAdminAuditLogs,
  getAdminOpsHealth,
  listAdminAuditLogs,
  listAdminUsers,
  runAdminAuditVerification,
  triggerAdminSafeOp,
  updateAdminUserRole,
  updateAdminUserStatus,
  verifySignedAdminAuditExport,
} from "@/server/admin/console";
import { appendAuditLog, verifyAllAuditShards } from "@/server/audit/log";
import { loginWithPassword } from "@/server/auth/login";
import { confirmTotpSetup, startTotpSetup } from "@/server/auth/mfa";
import { requireSessionCore, type VerifiedSession } from "@/server/auth/session";
import { signupUser, verifyEmailToken } from "@/server/auth/signup";
import { verifyStepUpReauth } from "@/server/auth/step-up";
import { createAsset } from "@/server/domain/assets";
import { buildAuditVerifyKeyRing } from "@/server/security/audit-signer";
import { verifyAndConsumeBackupCode } from "@/server/security/backup-codes";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { createTokenCapture, makeTestRequestMeta } from "../helpers/auth-test-meta";

const PROJECT_ID = "sentineldesk-local";
const EMULATOR_HOST = process.env.FIRESTORE_EMULATOR_HOST ?? "127.0.0.1:8085";

const META_OPTS = {
  ipHmacSecretHex: "77".repeat(32),
  uaKey: Buffer.from("88".repeat(32), "hex"),
};
const makeMeta = () => makeTestRequestMeta(META_OPTS);

async function clearEmulatorFirestore(): Promise<void> {
  const res = await fetch(
    `http://${EMULATOR_HOST}/emulator/v1/projects/${PROJECT_ID}/databases/(default)/documents`,
    { method: "DELETE" },
  );
  if (!res.ok) {
    throw new Error(`Failed to clear Firestore emulator: ${res.status}`);
  }
}

function totpCodeFor(secretBase32: string, nowMs: number): string {
  return new OTPAuth.TOTP({
    issuer: "SentinelDesk",
    algorithm: "SHA1",
    digits: 6,
    period: 30,
    secret: OTPAuth.Secret.fromBase32(secretBase32),
  }).generate({ timestamp: nowMs });
}

describe("Phase 4 Real Firestore Emulator Integration (Composite Indexes, Profile, Settings, PDPA, Super-Admin & 16-Shard Benchmark)", () => {
  let app: ReturnType<typeof initializeApp>;
  let db: Firestore;
  let signingPrivateKeyPem: string;
  let signingPublicKeyPem: string;
  let keyRing: ReadonlyMap<string, crypto.KeyObject>;

  beforeAll(() => {
    process.env.FIRESTORE_EMULATOR_HOST = EMULATOR_HOST;
    app = initializeApp({ projectId: PROJECT_ID }, `phase4-int-${Date.now()}`);
    db = getFirestore(app);
    db.settings({ ignoreUndefinedProperties: true });

    const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", {
      namedCurve: "prime256v1",
    });
    signingPrivateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    signingPublicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
    keyRing = buildAuditVerifyKeyRing(signingPublicKeyPem);
  });

  beforeEach(async () => {
    await clearEmulatorFirestore();
  });

  afterAll(async () => {
    await deleteApp(app);
  });

  it("verifies Modules 8, 9 & 11 end-to-end against real Firestore indexes, transactions, ECDSA audit verification, and 16-shard fan-out", async () => {
    let clockMs = Date.UTC(2026, 11, 25, 12, 0, 0);
    const tokens = createTokenCapture();
    const kms = new LocalKmsProvider({
      masterKeyHex: "aa".repeat(32),
      hkdfSaltHex: "bb".repeat(32),
    });
    const deps = {
      db,
      kms,
      rateLimiter: new LocalSlidingWindowRateLimiter(),
      signingPrivateKeyPem,
      jwtSecretHex: "66".repeat(32),
      csrfSecretHex: "44".repeat(32),
      emailHmacSecretHex: "99".repeat(32),
      ipHmacSecretHex: META_OPTS.ipHmacSecretHex,
      uaKey: META_OPTS.uaKey,
      refreshMacKey: Buffer.from("55".repeat(32), "hex"),
      totpReplayKey: Buffer.from("11".repeat(32), "hex"),
      backupCodeKey: Buffer.from("22".repeat(32), "hex"),
      webauthnCookieKey: Buffer.from("33".repeat(32), "hex"),
      webauthnSealKey: Buffer.from("44".repeat(32), "hex"),
      appBaseUrl: "http://localhost:3000",
      allowLocalTurnstileBypass: true,
      constantTimeFloorMs: 1,
      now: () => clockMs,
      onTokenIssued: tokens.onTokenIssued,
      verifyKeyRing: keyRing,
    };

    const meta = makeMeta();

    async function enrollOperator(email: string, name: string, password: string) {
      const s = await signupUser(
        { email, password, displayName: name, locale: "en", turnstileToken: "bypass" },
        meta,
        deps,
      );
      expect(s.ok).toBe(true);
      const vt = tokens.consumeVerifyToken() ?? "";
      const v = await verifyEmailToken({ token: vt, password }, meta, deps);
      expect(v.ok).toBe(true);
      if (!v.ok) throw new Error("verify failed");

      const setup = await startTotpSetup({ uid: v.uid, email }, deps);
      expect(setup.ok).toBe(true);
      if (!setup.ok) throw new Error("expected totp setup");

      const confirm = await confirmTotpSetup(
        {
          uid: v.uid,
          setupToken: setup.setupToken,
          code: totpCodeFor(setup.secretBase32, clockMs),
          issueSession: true,
        },
        meta,
        deps,
      );
      expect(confirm.ok).toBe(true);
      if (!confirm.ok || !confirm.tokens) throw new Error("expected tokens");

      const session = await requireSessionCore(
        { accessToken: confirm.tokens.accessToken, currentUaHash: meta.uaHash },
        { db, jwtSecretHex: deps.jwtSecretHex, now: deps.now },
      );
      return { session, secretBase32: setup.secretBase32, accessToken: confirm.tokens.accessToken };
    }

    const pw = "VaultHarbor#9482!Quartz";
    const adminOp = await enrollOperator("admin@sentineldesk.test", "Master T", pw);
    const aliceOp = await enrollOperator("alice@sentineldesk.test", "Alice Analyst", pw);

    // Bootstrap admin role on real Firestore
    await db.collection("users").doc(adminOp.session.uid).update({ role: "admin" });
    const adminSession: VerifiedSession = { ...adminOp.session, role: "admin" };

    // 1. Module 8: Profile CRUD + grapheme initials + Change-Email atomic email_index swap
    const updatedProfile = await updateUserProfile(
      aliceOp.session,
      {
        displayName: "ณิชา กีรติ",
        jobTitle: "AppSec Lead",
        bio: "Triage lead",
        locale: "th",
        avatarPreset: "forest",
      },
      meta,
      deps,
    );
    expect(updatedProfile.initials).toBe("ณิกี");
    expect((await getUserProfile(aliceOp.session.uid, deps))?.avatarPreset).toBe("forest");

    // Advance 6m so step-up is stale, then refresh via TOTP step-up
    clockMs += 6 * 60_000;
    const stepUpRes = await verifyStepUpReauth(
      {
        session: aliceOp.session,
        method: "totp",
        code: totpCodeFor(aliceOp.secretBase32, clockMs),
      },
      meta,
      deps,
    );
    expect(stepUpRes.ok).toBe(true);
    const freshAliceSession: VerifiedSession = {
      ...aliceOp.session,
      stepUpAt: stepUpRes.ok ? stepUpRes.stepUpAt : aliceOp.session.stepUpAt,
    };

    const emailReq = await requestEmailChange(
      freshAliceSession,
      { newEmail: "alice.new@sentineldesk.test", currentPassword: pw },
      meta,
      deps,
    );
    expect(emailReq.ok).toBe(true);
    const changeToken = tokens.consumeToken("change_email") ?? "";
    const emailConfirm = await confirmEmailChange(
      { token: changeToken, currentPassword: pw },
      meta,
      deps,
    );
    expect(emailConfirm.ok).toBe(true);
    expect((await getUserProfile(aliceOp.session.uid, deps))?.email).toBe(
      "alice.new@sentineldesk.test",
    );

    // 2. Module 9: Re-login with new email, Password Change, Backup Codes regen, Sessions, Personal Audit, PDPA Delete
    clockMs += 35_000;
    const relogin = await loginWithPassword(
      { email: "alice.new@sentineldesk.test", password: pw, turnstileToken: "bypass" },
      meta,
      deps,
    );
    expect(relogin.ok && relogin.nextStep === "mfa_verify").toBe(true);

    // Create a workspace asset for Alice before PDPA deletion
    const aliceDoc = (await db.collection("users").doc(aliceOp.session.uid).get()).data() as {
      sessionVersion: number;
      defaultWorkspaceId: string;
    };
    const aliceV2: VerifiedSession = {
      ...freshAliceSession,
      email: "alice.new@sentineldesk.test",
      sessionVersion: aliceDoc.sessionVersion,
      stepUpAt: new Date(clockMs).toISOString(),
    };
    await createAsset(
      {
        actor: {
          kind: "session",
          uid: aliceV2.uid,
          sid: aliceV2.sid,
          workspaceId: aliceV2.defaultWorkspaceId,
          role: "user",
          email: aliceV2.email,
          displayName: "ณิชา กีรติ",
          sessionVersion: aliceV2.sessionVersion,
        },
        reqMeta: meta,
      },
      {
        name: "Temp Asset",
        assetType: "api",
        environment: "production",
        criticality: "high",
        exposure: "internal",
        targetHost: "https://temp.internal",
      },
      { db, kms, rateLimiter: deps.rateLimiter, signingPrivateKeyPem },
    );

    // Backup code regeneration stores valid hashedCodes on Firestore
    const regen = await regenerateUserBackupCodes(aliceV2, meta, deps);
    expect(regen.backupCodes).toHaveLength(10);
    const storedHashes = (
      (await db.collection("users").doc(aliceV2.uid).get()).data() as {
        backupCodeHashes?: string[];
      }
    ).backupCodeHashes;
    expect(storedHashes).toHaveLength(10);
    expect(
      verifyAndConsumeBackupCode(
        aliceV2.uid,
        regen.backupCodes[0] ?? "",
        storedHashes ?? [],
        deps.backupCodeKey,
      ).valid,
    ).toBe(true);

    // Password change rotates session & enforces history
    const newPw = "ObsidianMesa#7291!Cedar";
    const pwRes = await changeUserPassword(
      aliceV2,
      { currentPassword: pw, newPassword: newPw },
      meta,
      deps,
    );
    expect(pwRes.ok).toBe(true);
    if (!pwRes.ok) throw new Error("expected pw change");
    const aliceV3 = await requireSessionCore(
      { accessToken: pwRes.tokens.accessToken, currentUaHash: meta.uaHash },
      { db, jwtSecretHex: deps.jwtSecretHex, now: deps.now },
    );

    const activeSessions = await listActiveSessions(aliceV3, deps);
    expect(activeSessions.length).toBeGreaterThanOrEqual(1);
    const personalAudit = await listPersonalAuditEvents(aliceV3, { limit: 10 }, deps);
    expect(personalAudit.items.length).toBeGreaterThan(0);

    // 3. Module 11: Real Firestore Composite Indexes for Admin Users, Audit Filters, Signed Export, Ops Health, Live Verifier
    const freshAdmin: VerifiedSession = {
      ...adminSession,
      stepUpAt: new Date(clockMs).toISOString(),
    };
    const activeUsers = await listAdminUsers(freshAdmin, { status: "active" }, meta, deps);
    expect(activeUsers.items.length).toBeGreaterThanOrEqual(2);
    const adminRoleUsers = await listAdminUsers(freshAdmin, { role: "admin" }, meta, deps);
    expect(adminRoleUsers.items.map((u) => u.uid)).toContain(freshAdmin.uid);

    // Suspend + Unsuspend Alice via Admin Console
    const suspended = await updateAdminUserStatus(freshAdmin, aliceV3.uid, "suspend", meta, deps);
    expect(suspended.user.status).toBe("suspended");
    const unsuspended = await updateAdminUserStatus(
      freshAdmin,
      aliceV3.uid,
      "unsuspend",
      meta,
      deps,
    );
    expect(unsuspended.user.status).toBe("active");

    // Promote + Demote Alice (and verify Last-Admin Guard protects freshAdmin)
    await updateAdminUserRole(freshAdmin, aliceV3.uid, "admin", meta, deps);
    await updateAdminUserRole(freshAdmin, aliceV3.uid, "user", meta, deps);
    await expect(
      updateAdminUserRole(freshAdmin, freshAdmin.uid, "user", meta, deps),
    ).rejects.toMatchObject({ code: "CANNOT_SELF_DEMOTE", status: 409 });

    // PDPA Account Deletion for Alice (after refreshing sv from admin ops)
    const aliceLatest = (await db.collection("users").doc(aliceV3.uid).get()).data() as {
      sessionVersion: number;
    };
    await deleteOwnAccount(
      {
        ...aliceV3,
        sessionVersion: aliceLatest.sessionVersion,
        stepUpAt: new Date(clockMs).toISOString(),
      },
      { currentPassword: newPw, confirmPhrase: "DELETE" },
      meta,
      deps,
    );
    expect((await db.collection("users").doc(aliceV3.uid).get()).exists).toBe(false);
    expect(
      (await db.collection("assets").where("workspaceId", "==", aliceV3.defaultWorkspaceId).get())
        .empty,
    ).toBe(true);
    // Pseudonymized audit logs retained!
    expect(
      (await db.collection("audit_logs").where("actorUid", "==", aliceV3.uid).limit(5).get()).empty,
    ).toBe(false);

    // 4. 16-Shard Multi-Actor Benchmark on Real Firestore Emulator
    const multiActorPromises = Array.from({ length: 16 }, (_, idx) =>
      appendAuditLog(
        {
          eventType: "benchmark.multi_actor.tick",
          actorUid: `bench_actor_${idx}`,
          targetType: "benchmark",
          targetId: `b_${idx}`,
          outcome: "success",
          ipHash: meta.ipHash,
          userAgentSummary: meta.userAgentSummary,
          requestId: `req_bench_${idx}`,
        },
        { db, signingPrivateKeyPem, now: () => new Date(clockMs + idx) },
      ),
    );
    const benchEntries = await Promise.all(multiActorPromises);
    const distinctShards = new Set(benchEntries.map((e) => e.shard));
    expect(distinctShards.size).toBeGreaterThanOrEqual(6);

    // Composite index queries on audit_logs (shard+seq, eventType+createdAt, actorUid+createdAt)
    const sampleShard = benchEntries[0]?.shard ?? 0;
    const byShard = await listAdminAuditLogs(freshAdmin, { shard: sampleShard }, meta, deps);
    expect(byShard.items.every((i) => i.shard === sampleShard)).toBe(true);
    const byEvent = await listAdminAuditLogs(
      freshAdmin,
      { eventType: "benchmark.multi_actor.tick" },
      meta,
      deps,
    );
    expect(byEvent.items.length).toBe(16);

    // Signed Admin Audit Export + Offline Verification
    const exported = await exportAdminAuditLogs(freshAdmin, "json", {}, meta, deps);
    expect(exported.format).toBe("json");
    if (exported.format === "json") {
      expect(verifySignedAdminAuditExport(exported.report, signingPublicKeyPem)).toBe(true);
    }

    // Ops Health + Safe Triggers + Live 16-Shard ECDSA Chain Verification
    const health = await getAdminOpsHealth(freshAdmin, meta, deps);
    expect(health.shards).toHaveLength(16);
    const cp = await triggerAdminSafeOp(freshAdmin, "create_audit_checkpoint", meta, deps);
    expect(cp.ok).toBe(true);
    const verified = await runAdminAuditVerification(freshAdmin, meta, deps);
    expect(verified.valid).toBe(true);
    expect(verified.totalChecked).toBeGreaterThan(20);
    const directVerify = await verifyAllAuditShards({ db, keyRing });
    expect(directVerify.valid).toBe(true);
  }, 60_000);
});
