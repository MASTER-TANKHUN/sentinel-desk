import crypto from "node:crypto";
import { deleteApp, initializeApp } from "firebase-admin/app";
import { type Firestore, getFirestore } from "firebase-admin/firestore";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { drainAuditOutboxEntry, verifyAllAuditShards } from "@/server/audit/log";
import {
  createApiToken,
  listApiTokens,
  revokeApiToken,
  verifyBearerPat,
} from "@/server/domain/api-tokens";
import { archiveAsset, createAsset, getAsset, listAssets } from "@/server/domain/assets";
import { createChecklist, listChecklists, updateChecklistItem } from "@/server/domain/checklists";
import { verifySignedFindingReport } from "@/server/domain/export";
import {
  createFinding,
  exportWorkspaceFindings,
  getFinding,
  listFindings,
  revealFindingEvidence,
  transitionFindingStatus,
} from "@/server/domain/findings";
import {
  createRemediation,
  listRemediations,
  updateRemediation,
} from "@/server/domain/remediations";
import type { DomainActor } from "@/server/domain/types";
import { buildAuditVerifyKeyRing } from "@/server/security/audit-signer";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { makeTestRequestMeta } from "../helpers/auth-test-meta";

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

function makeSession(uid: string, workspaceId: string): DomainActor {
  return {
    kind: "session",
    uid,
    sid: `sid_${uid}`,
    workspaceId,
    role: "user",
    email: `${uid}@example.com`,
    displayName: uid,
    sessionVersion: 1,
  };
}

describe("Phase 3 Real Firestore Emulator Integration (Composite Queries, BOLA 404, KMS Evidence, Audit Chain, PATs)", () => {
  let app: ReturnType<typeof initializeApp>;
  let db: Firestore;
  let signingPrivateKeyPem: string;
  let signingPublicKeyPem: string;
  let keyRing: ReadonlyMap<string, crypto.KeyObject>;

  beforeAll(() => {
    process.env.FIRESTORE_EMULATOR_HOST = EMULATOR_HOST;
    app = initializeApp({ projectId: PROJECT_ID }, `domain-int-${Date.now()}`);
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

  it("verifies full Phase 3 CRUD, composite index queries, cross-workspace BOLA 404, KMS reveal + signed audit verification, and Scoped PAT lifecycle on real Firestore", async () => {
    const outboxIds: string[] = [];
    const kms = new LocalKmsProvider({
      masterKeyHex: "aa".repeat(32),
      hkdfSaltHex: "bb".repeat(32),
    });
    const deps = {
      db,
      kms,
      rateLimiter: new LocalSlidingWindowRateLimiter(),
      signingPrivateKeyPem,
      scheduleAuditDrain: (id: string) => outboxIds.push(id),
    };

    // Seed active MFA-enrolled users for PAT verification
    await db.collection("users").doc("usr_alice").set({
      uid: "usr_alice",
      email: "alice@example.com",
      emailVerified: true,
      role: "user",
      status: "active",
      mfaEnabled: true,
      defaultWorkspaceId: "ws_alice",
      sessionVersion: 1,
    });
    await db.collection("users").doc("usr_bob").set({
      uid: "usr_bob",
      email: "bob@example.com",
      emailVerified: true,
      role: "user",
      status: "active",
      mfaEnabled: true,
      defaultWorkspaceId: "ws_bob",
      sessionVersion: 1,
    });

    const alice = { actor: makeSession("usr_alice", "ws_alice"), reqMeta: makeMeta() };
    const bob = { actor: makeSession("usr_bob", "ws_bob"), reqMeta: makeMeta() };

    // 1. Assets + pagination + BOLA 404
    const asset1 = await createAsset(
      alice,
      {
        name: "Core Payments API",
        targetHost: "https://payments.alice.internal",
        assetType: "api",
        environment: "production",
        criticality: "critical",
        exposure: "internet",
        description: "Primary API",
      },
      deps,
    );
    const asset2 = await createAsset(
      alice,
      {
        name: "Staging Worker",
        targetHost: "worker.staging.internal",
        assetType: "infrastructure",
        environment: "staging",
        criticality: "medium",
        exposure: "internal",
        description: "",
      },
      deps,
    );
    const page1 = await listAssets(alice, { limit: 1 }, deps);
    expect(page1.items).toHaveLength(1);
    expect(page1.nextCursor).toBeTruthy();
    const page2 = await listAssets(
      alice,
      { limit: 1, cursor: page1.nextCursor ?? undefined },
      deps,
    );
    expect(page2.items).toHaveLength(1);
    expect(page2.items[0]?.id).not.toBe(page1.items[0]?.id);
    await expect(getAsset(bob, asset1.id, deps)).rejects.toMatchObject({ status: 404 });

    // 2. Findings + KMS Restricted Evidence + FSM + Composite Filters + Signed Export
    const finding = await createFinding(
      alice,
      {
        assetId: asset1.id,
        title: "=SUM(1,2) IDOR in Payout Endpoint",
        strideCategory: "elevation_of_privilege",
        severity: "critical",
        cvssScore: 9.4,
        pocMarkdown: "## PoC\n`GET /payouts/foreign` returns 200.",
        restrictedEvidence: "REAL_EMULATOR_KMS_SECRET_42",
        remediationSummary: "",
        dueDate: "2026-12-31",
      },
      deps,
    );
    expect(finding.hasRestrictedEvidence).toBe(true);
    await expect(getFinding(bob, finding.id, deps)).rejects.toMatchObject({ status: 404 });

    const t1 = await transitionFindingStatus(
      alice,
      finding.id,
      { toStatus: "triaged", expectedVersion: 1 },
      deps,
    );
    const t2 = await transitionFindingStatus(
      alice,
      finding.id,
      { toStatus: "in_remediation", expectedVersion: t1.version },
      deps,
    );
    const t3 = await transitionFindingStatus(
      alice,
      finding.id,
      {
        toStatus: "mitigated",
        expectedVersion: t2.version,
        remediationSummary: "Enforced workspace ownership check inside transaction.",
      },
      deps,
    );
    const t4 = await transitionFindingStatus(
      alice,
      finding.id,
      { toStatus: "verified", expectedVersion: t3.version },
      deps,
    );
    expect(t4.status).toBe("verified");

    // Exercise ALL indexed filter variants against real Firestore
    expect((await listFindings(alice, { status: "verified" }, deps)).items).toHaveLength(1);
    expect((await listFindings(alice, { severity: "critical" }, deps)).items).toHaveLength(1);
    expect((await listFindings(alice, { assetId: asset1.id }, deps)).items).toHaveLength(1);

    // Reveal restricted evidence -> decrypts & writes ECDSA-signed audit entry
    const revealed = await revealFindingEvidence(alice, finding.id, deps);
    expect(revealed.plaintext).toBe("REAL_EMULATOR_KMS_SECRET_42");

    // Export CSV & Signed JSON
    const csvRes = await exportWorkspaceFindings(alice, "csv", deps);
    expect(csvRes.format === "csv" && csvRes.csv.includes("'=SUM(1,2)")).toBe(true);
    expect(csvRes.format === "csv" && !csvRes.csv.includes("REAL_EMULATOR_KMS_SECRET_42")).toBe(
      true,
    );
    const jsonRes = await exportWorkspaceFindings(alice, "json", deps);
    expect(
      jsonRes.format === "json" && verifySignedFindingReport(jsonRes.report, signingPublicKeyPem),
    ).toBe(true);

    // 3. Remediations + Checklists
    const rem = await createRemediation(
      alice,
      { findingId: finding.id, title: "Deploy DAL patch", notes: "PR #12", priority: "p0" },
      deps,
    );
    await updateRemediation(alice, rem.id, { status: "in_progress" }, deps);
    expect((await listRemediations(alice, { findingId: finding.id }, deps)).items).toHaveLength(1);
    expect((await listRemediations(alice, { status: "in_progress" }, deps)).items).toHaveLength(1);

    const chk = await createChecklist(
      alice,
      {
        assetId: asset1.id,
        title: "ASVS 5.0 V8",
        standard: "ASVS-5.0",
        items: [{ id: "v8.2", title: "BOLA 404", status: "pending" }],
      },
      deps,
    );
    await updateChecklistItem(alice, chk.id, { itemId: "v8.2", status: "pass" }, deps);
    expect((await listChecklists(alice, {}, deps)).items).toHaveLength(1);

    // 4. Scoped PATs
    const { token, rawToken } = await createApiToken(
      alice,
      { name: "Integration PAT", scopes: ["assets:read"], expiresInDays: 7 },
      deps,
    );
    expect(await listApiTokens(alice, deps)).toHaveLength(1);
    const patActor = await verifyBearerPat(rawToken, makeMeta(), deps);
    expect((await getAsset({ actor: patActor, reqMeta: makeMeta() }, asset1.id, deps)).id).toBe(
      asset1.id,
    );
    await expect(
      archiveAsset({ actor: patActor, reqMeta: makeMeta() }, asset2.id, deps),
    ).rejects.toMatchObject({ status: 403, code: "INSUFFICIENT_SCOPE" });

    await revokeApiToken(alice, token.id, deps);
    await expect(verifyBearerPat(rawToken, makeMeta(), deps)).rejects.toMatchObject({
      status: 401,
      code: "INVALID_API_TOKEN",
    });

    // 5. Drain all queued audit_outbox entries & verify full 16-shard ECDSA audit chain!
    for (const outboxId of outboxIds) {
      await drainAuditOutboxEntry(outboxId, { db, signingPrivateKeyPem });
    }
    const auditVerify = await verifyAllAuditShards({ db, keyRing });
    expect(auditVerify.valid).toBe(true);
    expect(auditVerify.totalChecked).toBeGreaterThanOrEqual(outboxIds.length + 1);
  });
});
