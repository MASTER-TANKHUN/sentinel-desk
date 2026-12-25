import "server-only";
import crypto from "node:crypto";
import type { Firestore } from "firebase-admin/firestore";
import {
  extractHostFromHostPort,
  getServerEnv,
  isLoopbackHost,
  isRealProductionRuntime,
} from "@/env";
import {
  type AuditAnchorSink,
  createSignedAuditCheckpoint,
  sweepPendingAuditOutbox,
  verifyAllAuditShards,
} from "@/server/audit/log";
import { hmacEmail, type RequestMeta } from "@/server/auth/helpers";
import type { UserDocument } from "@/server/auth/session";
import { createApiToken } from "@/server/domain/api-tokens";
import { createAsset } from "@/server/domain/assets";
import { createChecklist } from "@/server/domain/checklists";
import { createFinding, transitionFindingStatus } from "@/server/domain/findings";
import { createRemediation } from "@/server/domain/remediations";
import type { DomainActionContext, DomainDeps } from "@/server/domain/types";
import { getAdminDb } from "@/server/firebase/admin";
import { hashPassword } from "@/server/security/argon2";
import { buildAuditVerifyKeyRing } from "@/server/security/audit-signer";
import { generateBackupCodes } from "@/server/security/backup-codes";
import { buildTotpAad, encryptEnvelope } from "@/server/security/envelope";
import { HKDF_PURPOSES } from "@/server/security/hkdf";
import type { KmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { deriveServerPurposeKey, getKmsProvider } from "@/server/security/runtime";
import { generateTotpEnrollment } from "@/server/security/totp";

export interface SeededAccountInfo {
  uid: string;
  workspaceId: string;
  email: string;
  password: string;
  role: "admin" | "user";
  totpSecretBase32: string;
  backupCodes: string[];
}

export interface SeedLocalPentestResult {
  alreadySeeded: boolean;
  accounts: {
    admin: SeededAccountInfo;
    alice: SeededAccountInfo;
    bob: SeededAccountInfo;
  };
  alicePatToken: string;
  aliceEvidenceFindingId: string;
  bobFindingId: string;
  checkpointId: string;
  counts: {
    assets: number;
    findings: number;
    remediations: number;
    checklists: number;
    auditEntriesVerified: number;
  };
}

export interface SeedLocalOptions {
  db?: Firestore;
  kms?: KmsProvider;
  masterKeyHex?: string;
  hkdfSaltHex?: string;
  emailHmacSecret?: string;
  signingPrivateKeyPem?: string;
  signingPublicKeyPem?: string;
  anchorSink?: AuditAnchorSink | null;
  env?: Readonly<Record<string, string | undefined>>;
}

export const SEED_PASSWORDS = {
  admin: "AdminPentest#2026!Sentinel",
  alice: "AlicePentest#2026!Sentinel",
  bob: "BobPentest#2026!Sentinel",
} as const;

const SEED_REQ_META: RequestMeta = {
  clientIp: "127.0.0.1",
  ip64: "127.0.0.1",
  ipHash: crypto.createHash("sha256").update("seed-local:127.0.0.1").digest("hex"),
  uaHash: crypto.createHash("sha256").update("seed-local:cli").digest("hex"),
  userAgentSummary: "CLI / Automated",
  requestId: "req_seed_local_001",
};

/**
 * Hard fail-closed guard ensuring local pentest seeding NEVER executes on Vercel,
 * in real production mode, against cloud Firestore, or with Cloud KMS / GCP credentials.
 */
export function assertLocalSeedAllowed(
  env: Readonly<Record<string, string | undefined>> = process.env,
): void {
  if (env.VERCEL === "1" || env.VERCEL === "true" || env.VERCEL_ENV) {
    throw new Error("FATAL: scripts/seed-local.ts is forbidden on Vercel.");
  }
  if (isRealProductionRuntime(env)) {
    throw new Error(
      "FATAL: scripts/seed-local.ts is forbidden in real production runtime (set LOCAL_PENTEST_MODE=true locally).",
    );
  }
  if (env.LOCAL_PENTEST_MODE !== "true") {
    throw new Error("FATAL: LOCAL_PENTEST_MODE=true is required to run scripts/seed-local.ts.");
  }
  const emulatorHost = env.FIRESTORE_EMULATOR_HOST?.trim();
  if (!emulatorHost) {
    throw new Error(
      "FATAL: FIRESTORE_EMULATOR_HOST must be set (e.g. 127.0.0.1:8085) so seed-local never touches live cloud Firestore.",
    );
  }
  if (!isLoopbackHost(extractHostFromHostPort(emulatorHost))) {
    throw new Error(
      "FATAL: FIRESTORE_EMULATOR_HOST must point to a loopback address (127.0.0.1 / localhost / ::1) for seed-local.",
    );
  }
  if (env.KMS_PROVIDER === "gcp-kms") {
    throw new Error(
      "FATAL: KMS_PROVIDER must be 'local' for seed-local (never wrap seed credentials with production Cloud KMS).",
    );
  }
  if (env.GCP_SERVICE_ACCOUNT_JSON?.trim()) {
    throw new Error(
      "FATAL: GCP_SERVICE_ACCOUNT_JSON must not be set when running scripts/seed-local.ts.",
    );
  }
}

async function createSeedAccount(params: {
  db: Firestore;
  kms: KmsProvider;
  emailHmacSecret: string;
  backupKey: Buffer;
  uid: string;
  workspaceId: string;
  email: string;
  password: string;
  displayName: string;
  jobTitle: string;
  locale: "en" | "th";
  role: "admin" | "user";
  nowIso: string;
}): Promise<SeededAccountInfo> {
  const passwordHash = await hashPassword(params.password);
  const totp = await generateTotpEnrollment(params.email);
  const totpSecretEnc = await encryptEnvelope(
    totp.secretBase32,
    buildTotpAad(params.uid),
    params.kms,
  );
  const backup = generateBackupCodes(params.uid, params.backupKey);

  const userDoc: UserDocument = {
    uid: params.uid,
    email: params.email,
    passwordHash,
    passwordHistory: [passwordHash],
    defaultWorkspaceId: params.workspaceId,
    displayName: params.displayName,
    jobTitle: params.jobTitle,
    bio: "Local pentest seed operator.",
    avatarPreset: "slate",
    locale: params.locale,
    role: params.role,
    status: "active",
    sessionVersion: 1,
    emailVerified: true,
    mfaEnabled: true,
    mfaFailedCount: 0,
    mfaLockedUntil: null,
    totpSecretEnc,
    totpLastAcceptedStep: null,
    totpUsedHashes: [],
    backupCodeHashes: backup.hashedCodes,
    activeResetTokenHash: null,
    activeChangeEmailTokenHash: null,
    activeMfaDisableTokenHash: null,
    createdAt: params.nowIso,
    updatedAt: params.nowIso,
  };

  const emailIdxId = hmacEmail(params.email, params.emailHmacSecret);
  await params.db.runTransaction(async (tx) => {
    tx.create(params.db.collection("users").doc(params.uid), userDoc);
    tx.create(params.db.collection("workspaces").doc(params.workspaceId), {
      workspaceId: params.workspaceId,
      ownerId: params.uid,
      name: `${params.displayName} Workspace`,
      createdAt: params.nowIso,
      updatedAt: params.nowIso,
    });
    tx.create(params.db.collection("email_index").doc(emailIdxId), {
      uid: params.uid,
      status: "active",
      sessionVersion: 1,
      updatedAt: params.nowIso,
    });
  });

  return {
    uid: params.uid,
    workspaceId: params.workspaceId,
    email: params.email,
    password: params.password,
    role: params.role,
    totpSecretBase32: totp.secretBase32,
    backupCodes: backup.plaintextCodes,
  };
}

function makeSeedSessionCtx(account: SeededAccountInfo, displayName: string): DomainActionContext {
  return {
    actor: {
      kind: "session",
      uid: account.uid,
      sid: `sid_seed_${account.uid}`,
      workspaceId: account.workspaceId,
      role: account.role,
      email: account.email,
      displayName,
      sessionVersion: 1,
    },
    reqMeta: SEED_REQ_META,
  };
}

export async function seedLocalPentestData(
  options: SeedLocalOptions = {},
): Promise<SeedLocalPentestResult> {
  const envMap = options.env ?? process.env;
  assertLocalSeedAllowed(envMap);

  const db = options.db ?? getAdminDb();
  const kms = options.kms ?? getKmsProvider();
  const serverEnv = options.emailHmacSecret ? null : getServerEnv();
  const emailHmacSecret = options.emailHmacSecret ?? serverEnv?.EMAIL_HMAC_SECRET ?? "";
  const signingPrivateKeyPem =
    options.signingPrivateKeyPem ?? serverEnv?.AUDIT_SIGNING_PRIVATE_KEY_PEM;
  const signingPublicKeyPem =
    options.signingPublicKeyPem ?? serverEnv?.AUDIT_SIGNING_PUBLIC_KEY_PEM;

  const adminUid = "uid_seed_admin_01";
  const aliceUid = "uid_seed_alice_01";
  const bobUid = "uid_seed_bob_01";

  // RT2-03: Completion-sentinel idempotency guard — detect and fail loudly on interrupted partial seeds
  const sentinelRef = db.collection("_seed_meta").doc("local_v1");
  const [sentinelSnap, existingAdmin, existingAlice, existingBob] = await Promise.all([
    sentinelRef.get(),
    db.collection("users").doc(adminUid).get(),
    db.collection("users").doc(aliceUid).get(),
    db.collection("users").doc(bobUid).get(),
  ]);
  if (sentinelSnap.exists) {
    const emptyInfo = (
      uid: string,
      workspaceId: string,
      email: string,
      password: string,
      role: "admin" | "user",
    ): SeededAccountInfo => ({
      uid,
      workspaceId,
      email,
      password,
      role,
      totpSecretBase32: "(already seeded — clear emulator to regenerate secrets)",
      backupCodes: [],
    });
    return {
      alreadySeeded: true,
      accounts: {
        admin: emptyInfo(
          adminUid,
          "ws_seed_admin_01",
          "admin@sentineldesk.local",
          SEED_PASSWORDS.admin,
          "admin",
        ),
        alice: emptyInfo(
          aliceUid,
          "ws_seed_alice_01",
          "alice@sentineldesk.local",
          SEED_PASSWORDS.alice,
          "user",
        ),
        bob: emptyInfo(
          bobUid,
          "ws_seed_bob_01",
          "bob@sentineldesk.local",
          SEED_PASSWORDS.bob,
          "user",
        ),
      },
      alicePatToken: "",
      aliceEvidenceFindingId: "",
      bobFindingId: "",
      checkpointId: "",
      counts: { assets: 0, findings: 0, remediations: 0, checklists: 0, auditEntriesVerified: 0 },
    };
  }
  if (existingAdmin.exists || existingAlice.exists || existingBob.exists) {
    throw new Error(
      "FATAL: Partial local seed state detected (_seed_meta/local_v1 missing while seed users exist). Restart or clear the Firestore Emulator and rerun pnpm seed:local.",
    );
  }

  const nowIso = new Date().toISOString();
  const backupKey = deriveServerPurposeKey(
    HKDF_PURPOSES.BACKUP_CODE_HMAC,
    options.masterKeyHex,
    options.hkdfSaltHex,
  );

  const [admin, alice, bob] = await Promise.all([
    createSeedAccount({
      db,
      kms,
      emailHmacSecret,
      backupKey,
      uid: adminUid,
      workspaceId: "ws_seed_admin_01",
      email: "admin@sentineldesk.local",
      password: SEED_PASSWORDS.admin,
      displayName: "Super Admin",
      jobTitle: "Principal Security Operator",
      locale: "en",
      role: "admin",
      nowIso,
    }),
    createSeedAccount({
      db,
      kms,
      emailHmacSecret,
      backupKey,
      uid: aliceUid,
      workspaceId: "ws_seed_alice_01",
      email: "alice@sentineldesk.local",
      password: SEED_PASSWORDS.alice,
      displayName: "Alice Analyst",
      jobTitle: "Application Security Engineer",
      locale: "en",
      role: "user",
      nowIso,
    }),
    createSeedAccount({
      db,
      kms,
      emailHmacSecret,
      backupKey,
      uid: bobUid,
      workspaceId: "ws_seed_bob_01",
      email: "bob@sentineldesk.local",
      password: SEED_PASSWORDS.bob,
      displayName: "บ็อบ นักวิเคราะห์",
      jobTitle: "Security Triage Analyst",
      locale: "th",
      role: "user",
      nowIso,
    }),
  ]);

  const rateLimiter = new LocalSlidingWindowRateLimiter();
  const domainDeps: DomainDeps = { db, kms, rateLimiter, signingPrivateKeyPem };
  const aliceCtx = makeSeedSessionCtx(alice, "Alice Analyst");
  const bobCtx = makeSeedSessionCtx(bob, "บ็อบ นักวิเคราะห์");

  // 1. Seed Assets across Alice & Bob workspaces (for cross-tenant IDOR/BOLA testing)
  const aliceAssetApi = await createAsset(
    aliceCtx,
    {
      name: "Core Auth BFF Gateway",
      targetHost: "auth-bff.internal.example",
      assetType: "api",
      environment: "production",
      criticality: "critical",
      exposure: "internet",
      description: "Primary authentication BFF and token issuer.",
    },
    domainDeps,
  );
  const aliceAssetReport = await createAsset(
    aliceCtx,
    {
      name: "Compliance Reporting Worker",
      targetHost: "reporting-worker.internal.example",
      assetType: "infrastructure",
      environment: "staging",
      criticality: "high",
      exposure: "internal",
      description: "Generates CSV and signed JSON reports.",
    },
    domainDeps,
  );
  const bobAssetPortal = await createAsset(
    bobCtx,
    {
      name: "Bob Isolated Tenant Portal",
      targetHost: "tenant-bob.internal.example",
      assetType: "web_app",
      environment: "production",
      criticality: "high",
      exposure: "restricted",
      description: "Isolated workspace target belonging strictly to Bob.",
    },
    domainDeps,
  );

  // 2. Seed Findings covering multiple FSM states + KMS-sealed Restricted Evidence
  const aliceCrit = await createFinding(
    aliceCtx,
    {
      assetId: aliceAssetApi.id,
      title: "Unbound OAuth redirect parameter allows off-origin handoff",
      strideCategory: "spoofing",
      severity: "critical",
      cvssScore: 9.1,
      pocMarkdown: "1. Submit `next=//evil.example`.\n2. Confirm server normalizes and rejects.",
      restrictedEvidence:
        "SENTINELDESK-SEED-EVIDENCE: Authorization replay trace captured on staging auth-bff.",
      remediationSummary: "Enforce strict same-origin relative path allowlist before redirect.",
      dueDate: new Date(Date.now() + 7 * 24 * 60 * 60_000).toISOString(),
    },
    domainDeps,
  );
  const aliceCritTriaged = await transitionFindingStatus(
    aliceCtx,
    aliceCrit.id,
    { toStatus: "triaged", expectedVersion: aliceCrit.version },
    domainDeps,
  );
  await transitionFindingStatus(
    aliceCtx,
    aliceCrit.id,
    { toStatus: "in_remediation", expectedVersion: aliceCritTriaged.version },
    domainDeps,
  );

  const aliceMed = await createFinding(
    aliceCtx,
    {
      assetId: aliceAssetReport.id,
      title: "=cmd|' /C calc'!A0 — Legacy CSV export formula neutralization",
      strideCategory: "tampering",
      severity: "medium",
      cvssScore: 5.4,
      pocMarkdown: "Payload `=cmd|' /C calc'!A0` exported in title column.",
      restrictedEvidence: "SENTINELDESK-SEED-EVIDENCE: Sample CSV export diff.",
      remediationSummary: "Prefix formula-trigger characters with a single quote.",
    },
    domainDeps,
  );
  const med1 = await transitionFindingStatus(
    aliceCtx,
    aliceMed.id,
    { toStatus: "triaged", expectedVersion: aliceMed.version },
    domainDeps,
  );
  const med2 = await transitionFindingStatus(
    aliceCtx,
    aliceMed.id,
    { toStatus: "in_remediation", expectedVersion: med1.version },
    domainDeps,
  );
  const med3 = await transitionFindingStatus(
    aliceCtx,
    aliceMed.id,
    { toStatus: "mitigated", expectedVersion: med2.version },
    domainDeps,
  );
  await transitionFindingStatus(
    aliceCtx,
    aliceMed.id,
    { toStatus: "verified", expectedVersion: med3.version },
    domainDeps,
  );

  await createFinding(
    aliceCtx,
    {
      assetId: aliceAssetApi.id,
      title: "Missing explicit retry-after jitter on legacy webhook endpoint",
      strideCategory: "denial_of_service",
      severity: "low",
      cvssScore: 3.1,
      pocMarkdown: "Concurrent burst test observed synchronous retries.",
      remediationSummary: "Add exponential backoff with bounded jitter.",
    },
    domainDeps,
  );

  const bobFinding = await createFinding(
    bobCtx,
    {
      assetId: bobAssetPortal.id,
      title: "Bob Private Tenant Finding (Cross-Tenant BOLA Target)",
      strideCategory: "information_disclosure",
      severity: "high",
      cvssScore: 8.2,
      pocMarkdown: "Isolated finding belonging strictly to Bob's workspace.",
      restrictedEvidence: "SENTINELDESK-SEED-BOB-SECRET: Must return 404 to Alice.",
      remediationSummary: "Keep workspace ownership enforced inside every Firestore transaction.",
    },
    domainDeps,
  );

  // 3. Seed Remediations & Checklists
  await createRemediation(
    aliceCtx,
    {
      findingId: aliceCrit.id,
      title: "Deploy strict redirect sanitizer in proxy and auth routes",
      notes: "Cover protocol-relative //, backslash, and control-character inputs.",
      priority: "p0",
    },
    domainDeps,
  );
  await createRemediation(
    bobCtx,
    {
      findingId: bobFinding.id,
      title: "Verify cross-workspace 404 boundaries on all Bob endpoints",
      notes: "Confirm zero existence oracle.",
      priority: "p1",
    },
    domainDeps,
  );

  await createChecklist(
    aliceCtx,
    {
      assetId: aliceAssetApi.id,
      title: "OWASP ASVS 5.0 L2+L3 Pre-Release Verification",
      standard: "ASVS-5.0",
      items: [
        {
          id: "v6-mfa",
          title:
            "V6.3.3 — Phishing-resistant FIDO2 passkey or TOTP mandatory before workspace access",
          status: "pass",
        },
        {
          id: "v8-bola",
          title: "V8.2.1 — Uniform 404 cross-workspace BOLA enforcement inside transactions",
          status: "pass",
        },
        {
          id: "v16-audit",
          title: "V16.4.1 — 16-shard ECDSA P-256 tamper-evident audit chain verified",
          status: "pending",
        },
      ],
    },
    domainDeps,
  );

  // 4. Seed Scoped Read-Only PAT for Alice (for /api/v1/* scope & route boundary testing)
  const pat = await createApiToken(
    aliceCtx,
    {
      name: "Pentest Read-Only Findings Token",
      scopes: ["assets:read", "findings:read"],
      expiresInDays: 30,
    },
    domainDeps,
  );

  // 5. Drain all pending audit outbox records into the 16-shard ECDSA chain & create signed checkpoint
  await sweepPendingAuditOutbox({ db, signingPrivateKeyPem });
  const cp = await createSignedAuditCheckpoint({
    db,
    signingPrivateKeyPem,
    anchorSink: options.anchorSink,
  });
  const keyRing = signingPublicKeyPem ? buildAuditVerifyKeyRing(signingPublicKeyPem) : undefined;
  const verified = await verifyAllAuditShards({ db, keyRing });
  if (!verified.valid) {
    const summary = verified.failedShards.map((f) => `shard_${f.shard}:${f.reason}`).join(", ");
    throw new Error(`FATAL: Seeded audit chain failed integrity verification (${summary}).`);
  }

  // Write completion sentinel strictly last so interrupted runs are caught on retry
  await sentinelRef.set({
    version: "local_v1",
    seededAt: new Date().toISOString(),
    checkpointId: cp.checkpointId,
    auditEntriesVerified: verified.totalChecked,
  });

  return {
    alreadySeeded: false,
    accounts: { admin, alice, bob },
    alicePatToken: pat.rawToken,
    aliceEvidenceFindingId: aliceCrit.id,
    bobFindingId: bobFinding.id,
    checkpointId: cp.checkpointId,
    counts: {
      assets: 3,
      findings: 4,
      remediations: 2,
      checklists: 1,
      auditEntriesVerified: verified.totalChecked,
    },
  };
}
