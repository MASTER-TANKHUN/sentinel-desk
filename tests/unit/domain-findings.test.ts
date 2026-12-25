import crypto from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { createAsset } from "@/server/domain/assets";
import { verifySignedFindingReport } from "@/server/domain/export";
import {
  createFinding,
  exportWorkspaceFindings,
  getFinding,
  listFindings,
  revealFindingEvidence,
  transitionFindingStatus,
  updateFinding,
} from "@/server/domain/findings";
import type { DomainActor } from "@/server/domain/types";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { makeTestRequestMeta } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

const TEST_META_OPTS = {
  ipHmacSecretHex: "11".repeat(32),
  uaKey: Buffer.from("22".repeat(32), "hex"),
};
const makeMeta = () => makeTestRequestMeta(TEST_META_OPTS);

function generateTestKeyPair(): { privatePem: string; publicPem: string } {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  return {
    privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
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

describe("Slice 3.2 — Findings DAL, Cross-Workspace Guard, Pre-Tx KMS Evidence, FSM & Signed Export", () => {
  it("enforces cross-workspace assetId guard, pre-encrypts evidence outside tx (zero KMS retries), and never leaks ciphertext", async () => {
    const fake = new FakeFirestore({ retryTransactionsOnce: true });
    const db = fake.asFirestore();
    const kms = new LocalKmsProvider({
      masterKeyHex: "aa".repeat(32),
      hkdfSaltHex: "bb".repeat(32),
    });
    const wrapSpy = vi.spyOn(kms, "wrapKey");
    const drained: string[] = [];
    const deps = {
      db,
      kms,
      rateLimiter: new LocalSlidingWindowRateLimiter(),
      scheduleAuditDrain: (id: string) => drained.push(id),
    };

    const alice = { actor: makeSession("usr_alice", "ws_alice"), reqMeta: makeMeta() };
    const bob = { actor: makeSession("usr_bob", "ws_bob"), reqMeta: makeMeta() };

    const aliceAsset = await createAsset(
      alice,
      {
        name: "Alice Core API",
        targetHost: "https://api.alice.test",
        assetType: "api",
        environment: "production",
        criticality: "critical",
        exposure: "internet",
        description: "",
      },
      deps,
    );
    const bobAsset = await createAsset(
      bob,
      {
        name: "Bob Private API",
        targetHost: "https://api.bob.test",
        assetType: "api",
        environment: "production",
        criticality: "high",
        exposure: "internal",
        description: "",
      },
      deps,
    );

    // Cross-workspace assetId injection MUST fail with 404 NOT_FOUND
    await expect(
      createFinding(
        alice,
        {
          assetId: bobAsset.id,
          title: "Cross-tenant link attempt",
          strideCategory: "information_disclosure",
          severity: "high",
          cvssScore: 7.5,
          pocMarkdown: "PoC",
          restrictedEvidence: "secret-should-not-save",
          remediationSummary: "",
        },
        deps,
      ),
    ).rejects.toMatchObject({ status: 404, code: "NOT_FOUND" });

    wrapSpy.mockClear();

    // Valid finding creation under retryTransactionsOnce: true -> KMS wrapKey called ONCE (pre-tx!)
    const created = await createFinding(
      alice,
      {
        assetId: aliceAsset.id,
        title: "SQL Injection in Report Filter",
        strideCategory: "tampering",
        severity: "critical",
        cvssScore: 9.8,
        pocMarkdown: "```http\nGET /reports?q=' OR 1=1--\n```",
        restrictedEvidence: "Raw dump: session=super-sensitive-evidence",
        remediationSummary: "",
      },
      deps,
    );

    expect(wrapSpy).toHaveBeenCalledTimes(1);
    expect(created.status).toBe("open");
    expect(created.version).toBe(1);
    expect(created.hasRestrictedEvidence).toBe(true);
    expect("restrictedEvidenceEnc" in created).toBe(false);
    expect(JSON.stringify(created)).not.toContain("super-sensitive-evidence");

    // Stored doc has encrypted envelope with AAD bound to workspaceId:assetId:findingId
    const stored = fake.store.get("findings")?.get(created.id);
    expect(stored?.restrictedEvidenceEnc).toBeDefined();
    expect(JSON.stringify(stored)).not.toContain("super-sensitive-evidence");

    // BOLA on getFinding, updateFinding, transitionFindingStatus returns 404
    await expect(getFinding(bob, created.id, deps)).rejects.toMatchObject({
      status: 404,
      code: "NOT_FOUND",
    });
    await expect(updateFinding(bob, created.id, { title: "Hijacked" }, deps)).rejects.toMatchObject(
      { status: 404, code: "NOT_FOUND" },
    );
    await expect(
      transitionFindingStatus(bob, created.id, { toStatus: "triaged", expectedVersion: 1 }, deps),
    ).rejects.toMatchObject({ status: 404, code: "NOT_FOUND" });

    // FSM progression + optimistic concurrency lock
    const triaged = await transitionFindingStatus(
      alice,
      created.id,
      { toStatus: "triaged", expectedVersion: 1 },
      deps,
    );
    expect(triaged.status).toBe("triaged");
    expect(triaged.version).toBe(2);

    // Stale version fails with 409 VERSION_CONFLICT
    await expect(
      transitionFindingStatus(
        alice,
        created.id,
        { toStatus: "in_remediation", expectedVersion: 1 },
        deps,
      ),
    ).rejects.toMatchObject({ status: 409, code: "VERSION_CONFLICT" });

    const inRem = await transitionFindingStatus(
      alice,
      created.id,
      { toStatus: "in_remediation", expectedVersion: 2 },
      deps,
    );
    expect(inRem.status).toBe("in_remediation");

    // Mitigated requires remediationSummary
    await expect(
      transitionFindingStatus(
        alice,
        created.id,
        { toStatus: "mitigated", expectedVersion: 3 },
        deps,
      ),
    ).rejects.toMatchObject({ status: 400, code: "REMEDIATION_SUMMARY_REQUIRED" });

    const mitigated = await transitionFindingStatus(
      alice,
      created.id,
      {
        toStatus: "mitigated",
        expectedVersion: 3,
        remediationSummary: "Switched to parameterized queries.",
      },
      deps,
    );
    const verified = await transitionFindingStatus(
      alice,
      created.id,
      { toStatus: "verified", expectedVersion: mitigated.version },
      deps,
    );
    expect(verified.status).toBe("verified");
    expect(verified.version).toBe(5);

    // Verified is terminal
    await expect(
      transitionFindingStatus(alice, created.id, { toStatus: "open", expectedVersion: 5 }, deps),
    ).rejects.toMatchObject({ status: 400, code: "INVALID_STATUS_TRANSITION" });

    // List filters work cleanly
    const byStatus = await listFindings(alice, { status: "verified", limit: 10 }, deps);
    expect(byStatus.items.map((x) => x.id)).toEqual([created.id]);
    const byAsset = await listFindings(alice, { assetId: aliceAsset.id, limit: 10 }, deps);
    expect(byAsset.items.map((x) => x.id)).toEqual([created.id]);
    const bySeverity = await listFindings(alice, { severity: "critical", limit: 10 }, deps);
    expect(bySeverity.items.map((x) => x.id)).toEqual([created.id]);
  });

  it("enforces session-only reveal, rate-limiting, audit-before-return (finding.evidence.reveal), and safe CSV/Signed JSON export", async () => {
    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    const kms = new LocalKmsProvider({
      masterKeyHex: "cc".repeat(32),
      hkdfSaltHex: "dd".repeat(32),
    });
    const { privatePem, publicPem } = generateTestKeyPair();
    const rateLimiter = new LocalSlidingWindowRateLimiter();
    const deps = {
      db,
      kms,
      rateLimiter,
      signingPrivateKeyPem: privatePem,
      scheduleAuditDrain: vi.fn(),
    };

    const alice = { actor: makeSession("usr_alice", "ws_alice"), reqMeta: makeMeta() };
    const bob = { actor: makeSession("usr_bob", "ws_bob"), reqMeta: makeMeta() };
    const patAlice = {
      actor: {
        kind: "pat" as const,
        uid: "usr_alice",
        workspaceId: "ws_alice",
        role: "user" as const,
        tokenId: "pat_1",
        scopes: new Set(["findings:read" as const, "findings:write" as const]),
      },
      reqMeta: makeMeta(),
    };

    const asset = await createAsset(
      alice,
      {
        name: "Auth BFF",
        targetHost: "https://bff.alice.test",
        assetType: "web_app",
        environment: "production",
        criticality: "critical",
        exposure: "internet",
        description: "",
      },
      deps,
    );

    const finding = await createFinding(
      alice,
      {
        assetId: asset.id,
        title: "=CMD|' /C calc'!A0 Reflected Formula",
        strideCategory: "spoofing",
        severity: "high",
        cvssScore: 8.1,
        pocMarkdown: "PoC text",
        restrictedEvidence: "JWT=eyJ.secret.payload",
        remediationSummary: "",
      },
      deps,
    );

    // PATs CANNOT reveal restricted evidence
    await expect(revealFindingEvidence(patAlice, finding.id, deps)).rejects.toMatchObject({
      status: 403,
      code: "SESSION_REQUIRED",
    });

    // Cross-workspace user gets 404
    await expect(revealFindingEvidence(bob, finding.id, deps)).rejects.toMatchObject({
      status: 404,
      code: "NOT_FOUND",
    });

    // Legitimate owner session reveals decrypted evidence AND writes ECDSA-signed finding.evidence.reveal audit event
    const revealed = await revealFindingEvidence(alice, finding.id, deps);
    expect(revealed.plaintext).toBe("JWT=eyJ.secret.payload");
    const auditLogs = Array.from(fake.store.get("audit_logs")?.values() ?? []);
    const revealEntry = auditLogs.find((e) => e.eventType === "finding.evidence.reveal");
    expect(revealEntry).toBeDefined();
    expect(revealEntry?.signature).toBeTruthy();
    expect(revealEntry?.targetId).toBe(finding.id);

    // Evidence reveal rate-limit (20/15m) blocks the 21st reveal
    for (let i = 0; i < 19; i++) {
      await revealFindingEvidence(alice, finding.id, deps);
    }
    await expect(revealFindingEvidence(alice, finding.id, deps)).rejects.toMatchObject({
      status: 429,
      code: "RATE_LIMITED",
    });

    // CSV export neutralizes formula & excludes restricted evidence
    const csvExport = await exportWorkspaceFindings(alice, "csv", deps);
    expect(csvExport.format).toBe("csv");
    if (csvExport.format === "csv") {
      expect(csvExport.csv).toContain(`"'=CMD|' /C calc'!A0 Reflected Formula"`);
      expect(csvExport.csv).not.toContain("eyJ.secret.payload");
    }

    // Signed JSON export verifies with public key & excludes restricted evidence
    const jsonExport = await exportWorkspaceFindings(alice, "json", deps);
    expect(jsonExport.format).toBe("json");
    if (jsonExport.format === "json") {
      expect(verifySignedFindingReport(jsonExport.report, publicPem)).toBe(true);
      expect(JSON.stringify(jsonExport.report)).not.toContain("eyJ.secret.payload");
    }
  });
});
