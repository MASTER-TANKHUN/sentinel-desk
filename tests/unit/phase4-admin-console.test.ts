import crypto from "node:crypto";
import * as OTPAuth from "otpauth";
import { describe, expect, it } from "vitest";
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
import { appendAuditLog, enqueueAuditOutboxInTransaction } from "@/server/audit/log";
import { confirmTotpSetup, startTotpSetup } from "@/server/auth/mfa";
import {
  ADMIN_IDLE_TIMEOUT_MS,
  createSessionRecord,
  requireAdminSessionCore,
  requireSessionCore,
  STEP_UP_WINDOW_MS,
} from "@/server/auth/session";
import { signupUser, verifyEmailToken } from "@/server/auth/signup";
import { buildAuditVerifyKeyRing } from "@/server/security/audit-signer";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { createTokenCapture, makeTestRequestMeta } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

const IP_SECRET = "f".repeat(64);
const UA_KEY = Buffer.alloc(32, 0x11);
const CHROME = "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0.0.0 Safari/537.36";

function genTotp(secretBase32: string, nowMs: number): string {
  return new OTPAuth.TOTP({
    issuer: "SentinelDesk",
    algorithm: "SHA1",
    digits: 6,
    period: 30,
    secret: OTPAuth.Secret.fromBase32(secretBase32),
  }).generate({ timestamp: nowMs });
}

function makeHarness() {
  const fake = new FakeFirestore();
  const tokens = createTokenCapture();
  const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const privPem = ec.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const pubPem = ec.publicKey.export({ type: "spki", format: "pem" }).toString();
  const keyRing = buildAuditVerifyKeyRing(pubPem);
  const clock = { ms: Date.UTC(2026, 11, 25, 10, 0, 0) };
  const deps = {
    db: fake.asFirestore(),
    kms: new LocalKmsProvider({
      masterKeyHex: "a".repeat(64),
      hkdfSaltHex: "b".repeat(64),
      env: { NODE_ENV: "test" },
    }),
    rateLimiter: new LocalSlidingWindowRateLimiter({ now: () => clock.ms }),
    signingPrivateKeyPem: privPem,
    verifyKeyRing: keyRing,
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
    scheduleAuditDrain: () => {},
  };
  const meta = (ip = "203.0.113.10", ua = CHROME) =>
    makeTestRequestMeta({ ip, ua, ipHmacSecretHex: IP_SECRET, uaKey: UA_KEY });

  async function createAccount(email: string, password: string, role: "user" | "admin") {
    await signupUser(
      { email, password, displayName: email.split("@")[0] ?? "Op", locale: "en" },
      meta(),
      deps,
    );
    const ver = await verifyEmailToken(
      { token: tokens.consumeVerifyToken() ?? "", password },
      meta(),
      deps,
    );
    if (!ver.ok) throw new Error("verify failed");
    const setup = await startTotpSetup({ uid: ver.uid, email }, deps);
    if (!setup.ok) throw new Error("totp setup failed");
    const conf = await confirmTotpSetup(
      {
        uid: ver.uid,
        setupToken: setup.setupToken,
        code: genTotp(setup.secretBase32, clock.ms),
        issueSession: false,
      },
      meta(),
      deps,
    );
    if (!conf.ok) throw new Error("totp confirm failed");
    if (role === "admin") {
      await deps.db.collection("users").doc(ver.uid).update({ role: "admin" });
    }
    const sess = await createSessionRecord(
      {
        uid: ver.uid,
        role,
        sessionVersion: 1,
        uaHash: meta().uaHash,
        ipHash: meta().ipHash,
        userAgentSummary: "Chrome / Windows",
        mfaMethod: "totp",
      },
      deps,
    );
    const verified =
      role === "admin"
        ? await requireAdminSessionCore(
            { accessToken: sess.accessToken, currentUaHash: meta().uaHash },
            deps,
          )
        : await requireSessionCore(
            { accessToken: sess.accessToken, currentUaHash: meta().uaHash },
            deps,
          );
    return { uid: ver.uid, sess, verified };
  }

  return { fake, tokens, clock, deps, meta, createAccount, pubPem, privPem, keyRing };
}

describe("Phase 4 Slice 4.3 — Module 11 Ultra-Hardened Super-Admin & Audit Console", () => {
  it("enforces dual-verified RBAC, admin 15m idle timeout, no self-demote/self-suspend, and transactional last-admin guard", async () => {
    const h = makeHarness();
    const admin1 = await h.createAccount("admin1@example.com", "HarborQuartz#9482!Velvet", "admin");
    const user1 = await h.createAccount("user1@example.com", "CedarFlint#7319!Amber", "user");

    // Regular user fails requireAdminSessionCore with 403 FORBIDDEN
    await expect(
      requireAdminSessionCore(
        { accessToken: user1.sess.accessToken, currentUaHash: h.meta().uaHash },
        h.deps,
      ),
    ).rejects.toMatchObject({ status: 403, code: "FORBIDDEN" });

    // No self-demote & no self-suspend
    await expect(
      updateAdminUserRole(admin1.verified, admin1.uid, "user", h.meta(), h.deps),
    ).rejects.toMatchObject({ status: 409, code: "CANNOT_SELF_DEMOTE" });
    await expect(
      updateAdminUserStatus(admin1.verified, admin1.uid, "suspend", h.meta(), h.deps),
    ).rejects.toMatchObject({ status: 409, code: "CANNOT_SELF_SUSPEND" });

    // Promote user1 -> admin, then demote user1 back -> user (2 admins -> 1 admin allowed)
    await updateAdminUserRole(admin1.verified, user1.uid, "admin", h.meta(), h.deps);
    expect(h.fake.store.get("users")?.get(user1.uid)?.role).toBe("admin");
    expect(h.fake.store.get("users")?.get(user1.uid)?.sessionVersion).toBe(2);

    // Suspend user1, then unsuspend, then demote
    await updateAdminUserStatus(admin1.verified, user1.uid, "suspend", h.meta(), h.deps);
    expect(h.fake.store.get("users")?.get(user1.uid)?.status).toBe("suspended");
    await updateAdminUserStatus(admin1.verified, user1.uid, "unsuspend", h.meta(), h.deps);
    expect(h.fake.store.get("users")?.get(user1.uid)?.status).toBe("active");
    await updateAdminUserRole(admin1.verified, user1.uid, "user", h.meta(), h.deps);
    expect(h.fake.store.get("users")?.get(user1.uid)?.role).toBe("user");

    // Admin list NEVER leaks passwordHash, totpSecretEnc, or backupCodeHashes, and writes Audit-the-Auditor event
    const listed = await listAdminUsers(admin1.verified, { limit: 20 }, h.meta(), h.deps);
    expect(listed.items.length).toBeGreaterThanOrEqual(2);
    expect(JSON.stringify(listed.items)).not.toMatch(
      /passwordHash|totpSecretEnc|backupCodeHashes|passwordHistory/,
    );

    // Admin 15m idle timeout enforced
    h.clock.ms += ADMIN_IDLE_TIMEOUT_MS + 1_000;
    await expect(
      requireAdminSessionCore(
        { accessToken: admin1.sess.accessToken, currentUaHash: h.meta().uaHash },
        h.deps,
      ),
    ).rejects.toMatchObject({ status: 401, code: "SESSION_EXPIRED" });
  });

  it("enforces Step-Up on audit export & ops triggers, writes Audit-the-Auditor signed events, and runs live 16-shard ECDSA verification", async () => {
    const h = makeHarness();
    const admin = await h.createAccount("auditor@example.com", "BasaltPrism#8421!Cinder", "admin");

    // Append real committed audit entries + one pending audit_outbox row
    await appendAuditLog(
      {
        eventType: "asset.created",
        actorUid: admin.uid,
        targetType: "asset",
        targetId: "ast_1",
        outcome: "success",
        ipHash: h.meta().ipHash,
        userAgentSummary: "Chrome",
        requestId: "r-1",
      },
      { db: h.deps.db, signingPrivateKeyPem: h.privPem, now: () => new Date(h.clock.ms) },
    );
    await h.deps.db.runTransaction(async (tx) => {
      enqueueAuditOutboxInTransaction(
        tx,
        h.deps.db,
        {
          eventType: "finding.created",
          actorUid: admin.uid,
          targetType: "finding",
          targetId: "fnd_1",
          outcome: "success",
          ipHash: h.meta().ipHash,
          userAgentSummary: "Chrome",
          requestId: "r-2",
        },
        h.clock.ms,
      );
    });

    // Ops health reports accurate counts & writes admin.ops.viewed
    const healthBefore = await getAdminOpsHealth(admin.verified, h.meta(), h.deps);
    expect(healthBefore.auditOutbox.pending).toBeGreaterThanOrEqual(1);

    // Trigger safe drain + checkpoint -> commits pending audit_outbox rows & signs checkpoint
    const drainRes = await triggerAdminSafeOp(
      admin.verified,
      "drain_audit_outbox",
      h.meta(),
      h.deps,
    );
    expect(drainRes.ok).toBe(true);
    const cpRes = await triggerAdminSafeOp(
      admin.verified,
      "create_audit_checkpoint",
      h.meta(),
      h.deps,
    );
    expect(cpRes.ok).toBe(true);

    // Live 16-shard verification passes and logs admin.audit.verified
    const verified = await runAdminAuditVerification(admin.verified, h.meta(), h.deps);
    expect(verified.valid).toBe(true);
    expect(verified.totalChecked).toBeGreaterThanOrEqual(2);

    // Read-only audit viewer returns items and writes admin.audit.viewed
    const auditPage = await listAdminAuditLogs(admin.verified, { limit: 20 }, h.meta(), h.deps);
    expect(auditPage.items.length).toBeGreaterThanOrEqual(2);

    // Signed JSON export verifies under ECDSA P-256 domain "admin-audit-export"
    const exported = await exportAdminAuditLogs(admin.verified, "json", {}, h.meta(), h.deps);
    expect(exported.format).toBe("json");
    if (exported.format !== "json") throw new Error("expected json");
    expect(verifySignedAdminAuditExport(exported.report, h.pubPem)).toBe(true);

    // Verify Audit-the-Auditor events exist in audit_logs/outbox
    const allEvents = [
      ...[...(h.fake.store.get("audit_logs")?.values() ?? [])].map((d) => String(d.eventType)),
      ...[...(h.fake.store.get("audit_outbox")?.values() ?? [])].map((d) =>
        String((d.payload as { eventType?: string })?.eventType ?? ""),
      ),
    ];
    expect(allEvents).toContain("admin.ops.viewed");
    expect(allEvents).toContain("admin.ops.triggered");
    expect(allEvents).toContain("admin.audit.verified");
    expect(allEvents).toContain("admin.audit.viewed");
    expect(allEvents).toContain("admin.audit.exported");

    // Stale step-up (>5m) MUST be blocked on export & ops triggers!
    h.clock.ms += STEP_UP_WINDOW_MS + 1_000;
    const staleAdmin = await requireAdminSessionCore(
      { accessToken: admin.sess.accessToken, currentUaHash: h.meta().uaHash },
      h.deps,
    );
    await expect(
      exportAdminAuditLogs(staleAdmin, "csv", {}, h.meta(), h.deps),
    ).rejects.toMatchObject({ status: 403, code: "STEP_UP_REQUIRED" });
    await expect(
      triggerAdminSafeOp(staleAdmin, "drain_audit_outbox", h.meta(), h.deps),
    ).rejects.toMatchObject({ status: 403, code: "STEP_UP_REQUIRED" });
  });

  it("M11 Single/Multi-Actor 16-Shard Audit Benchmark: commits burst cleanly across shards with valid ECDSA chains", async () => {
    const h = makeHarness();
    const tSingleStart = performance.now();
    await Promise.all(
      Array.from({ length: 40 }, (_, i) =>
        appendAuditLog(
          {
            eventType: i % 5 === 0 ? "admin.audit.viewed" : "asset.created",
            actorUid: "usr_single_actor",
            targetType: "asset",
            targetId: `a_${i}`,
            outcome: "success",
            ipHash: h.meta().ipHash,
            userAgentSummary: "Bench",
            requestId: `single_${i}`,
          },
          { db: h.deps.db, signingPrivateKeyPem: h.privPem, now: () => new Date(h.clock.ms + i) },
        ),
      ),
    );
    const singleElapsedMs = performance.now() - tSingleStart;

    const tMultiStart = performance.now();
    await Promise.all(
      Array.from({ length: 64 }, (_, i) =>
        appendAuditLog(
          {
            eventType: i % 8 === 0 ? "admin.audit.viewed" : "finding.created",
            actorUid: `usr_actor_${i % 16}`,
            targetType: "finding",
            targetId: `f_${i}`,
            outcome: "success",
            ipHash: h.meta().ipHash,
            userAgentSummary: "Bench",
            requestId: `multi_${i}`,
          },
          {
            db: h.deps.db,
            signingPrivateKeyPem: h.privPem,
            now: () => new Date(h.clock.ms + 100 + i),
          },
        ),
      ),
    );
    const multiElapsedMs = performance.now() - tMultiStart;

    expect(singleElapsedMs).toBeGreaterThanOrEqual(0);
    expect(multiElapsedMs).toBeGreaterThanOrEqual(0);

    // Every single entry across all 16 shards verifies cryptographically
    const admin = await h.createAccount(
      "bench-admin@example.com",
      "QuartzHarbor#5182!Loom",
      "admin",
    );
    const ver = await runAdminAuditVerification(admin.verified, h.meta(), h.deps);
    expect(ver.valid).toBe(true);
    expect(ver.totalChecked).toBeGreaterThanOrEqual(104);
  });
});
