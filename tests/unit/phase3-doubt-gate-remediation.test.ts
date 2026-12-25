import crypto from "node:crypto";
import { NextRequest } from "next/server";
import { describe, expect, it, vi } from "vitest";
import { proxy } from "@/proxy";
import {
  createApiToken,
  listApiTokens,
  MAX_ACTIVE_PATS_PER_WORKSPACE,
  revokeApiToken,
  verifyBearerPat,
} from "@/server/domain/api-tokens";
import { createAsset } from "@/server/domain/assets";
import {
  hasForbiddenQueryToken,
  readBoundedJsonBody,
  requireDomainActor,
} from "@/server/domain/authz";
import {
  buildSignedFindingReport,
  sanitizeCsvCell,
  verifySignedFindingReport,
} from "@/server/domain/export";
import {
  createFinding,
  exportWorkspaceFindings,
  transitionFindingStatus,
  updateFinding,
} from "@/server/domain/findings";
import { buildSafeDetailNextPath } from "@/server/domain/page-session";
import { createRemediation, updateRemediation } from "@/server/domain/remediations";
import { isSafeTargetHost } from "@/server/domain/schemas";
import type { DomainActor } from "@/server/domain/types";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { makeTestRequestMeta } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

const META_OPTS = {
  ipHmacSecretHex: "19".repeat(32),
  uaKey: Buffer.from("29".repeat(32), "hex"),
};
const makeMeta = (ip = "198.51.100.44") => makeTestRequestMeta({ ...META_OPTS, ip });

function genEcPair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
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

describe("Phase 3 Doubt Gate Backend Security Remediation (H1-H3, M1-M6, L1)", () => {
  it("DG3-B-H1: throttles fake PAT spray by IP before touching Firestore or saturating per-token patApi bucket", async () => {
    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    const rateLimiter = new LocalSlidingWindowRateLimiter({ maxEntriesPerBucket: 50 });
    const deps = { db, rateLimiter, scheduleAuditDrain: vi.fn() };

    await db.collection("users").doc("usr_legit").set({
      uid: "usr_legit",
      email: "legit@example.com",
      emailVerified: true,
      role: "user",
      status: "active",
      mfaEnabled: true,
      defaultWorkspaceId: "ws_legit",
      sessionVersion: 1,
    });
    const legitCtx = {
      actor: makeSession("usr_legit", "ws_legit"),
      reqMeta: makeMeta("203.0.113.5"),
    };
    const { rawToken } = await createApiToken(
      legitCtx,
      { name: "Legit PAT", scopes: ["assets:read"], expiresInDays: 7 },
      deps,
    );

    // Attacker sprays 125 unique fake tokens from one IP -> MUST hit patApiIp 429 and NOT saturate patApi for legit user
    let hit429 = false;
    for (let i = 0; i < 125; i++) {
      const fakePat = `sd_live_${crypto.randomBytes(32).toString("base64url")}`;
      try {
        await verifyBearerPat(fakePat, makeMeta("198.51.100.99"), deps);
      } catch (err) {
        if ((err as { status?: number }).status === 429) {
          hit429 = true;
          break;
        }
      }
    }
    expect(hit429).toBe(true);

    // Legitimate PAT user from another IP STILL succeeds (patApi bucket was NOT polluted by fake tokens!)
    const verified = await verifyBearerPat(rawToken, makeMeta("203.0.113.5"), deps);
    expect(verified.workspaceId).toBe("ws_legit");
  });

  it("DG3-B-H2: prevents backdoor PAT hiding behind 50 revoked tokens and enforces active quota cleanly", async () => {
    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    let tick = Date.parse("2026-12-25T00:00:00.000Z");
    const rateLimiter = new LocalSlidingWindowRateLimiter();
    // Generous test rate limiter for creating >50 tokens in this quota/visibility test
    const allowAllLimiter = {
      consume: async () => ({
        allowed: true,
        limit: 1000,
        remaining: 999,
        resetAtMs: tick + 60_000,
        retryAfterSeconds: 0,
      }),
    };
    const deps = {
      db,
      rateLimiter: allowAllLimiter,
      now: () => {
        tick += 1_000;
        return new Date(tick);
      },
      scheduleAuditDrain: vi.fn(),
    };
    void rateLimiter;

    await db.collection("users").doc("usr_alice").set({
      uid: "usr_alice",
      status: "active",
      emailVerified: true,
      mfaEnabled: true,
      role: "user",
      defaultWorkspaceId: "ws_alice",
      sessionVersion: 1,
    });
    const alice = { actor: makeSession("usr_alice", "ws_alice"), reqMeta: makeMeta() };
    const first = await createApiToken(
      alice,
      { name: "Early Active PAT", scopes: ["assets:read"], expiresInDays: 365 },
      deps,
    );

    // Create and revoke 55 throwaway tokens
    for (let i = 0; i < 55; i++) {
      const temp = await createApiToken(
        alice,
        { name: `Temp ${i}`, scopes: ["assets:read"], expiresInDays: 7 },
        deps,
      );
      await revokeApiToken(alice, temp.token.id, deps);
    }

    // Active PAT MUST STILL be visible in listApiTokens (cannot be hidden by 55 revoked docs!)
    const visible = await listApiTokens(alice, deps);
    expect(visible.some((t) => t.id === first.token.id)).toBe(true);

    // Quota still counts the early active PAT: creating 24 more hits limit 25, 25th fails 409 MAX_TOKENS_EXCEEDED
    for (let i = 0; i < MAX_ACTIVE_PATS_PER_WORKSPACE - 1; i++) {
      await createApiToken(
        alice,
        { name: `Active ${i}`, scopes: ["assets:read"], expiresInDays: 7 },
        deps,
      );
    }
    await expect(
      createApiToken(
        alice,
        { name: "Over quota", scopes: ["assets:read"], expiresInDays: 7 },
        deps,
      ),
    ).rejects.toMatchObject({ status: 409, code: "MAX_TOKENS_EXCEEDED" });
  });

  it("DG3-B-H3 & M1: locks terminal verified Findings and Remediations against edits, enforces non-empty summary on mitigated, and checks expectedVersion on updateFinding", async () => {
    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    const deps = {
      db,
      kms: new LocalKmsProvider({ masterKeyHex: "aa".repeat(32), hkdfSaltHex: "bb".repeat(32) }),
      rateLimiter: new LocalSlidingWindowRateLimiter(),
      scheduleAuditDrain: vi.fn(),
    };
    await db.collection("users").doc("usr_alice").set({
      uid: "usr_alice",
      status: "active",
      emailVerified: true,
      mfaEnabled: true,
      role: "user",
      defaultWorkspaceId: "ws_alice",
      sessionVersion: 1,
    });
    const alice = { actor: makeSession("usr_alice", "ws_alice"), reqMeta: makeMeta() };

    const asset = await createAsset(
      alice,
      {
        name: "API",
        targetHost: "api.example.com",
        assetType: "api",
        environment: "production",
        criticality: "high",
        exposure: "internet",
        description: "",
      },
      deps,
    );
    const finding = await createFinding(
      alice,
      {
        assetId: asset.id,
        title: "Initial Finding",
        strideCategory: "tampering",
        severity: "high",
        cvssScore: 8.0,
        pocMarkdown: "poc",
        remediationSummary: "",
      },
      deps,
    );

    // Stale expectedVersion on updateFinding fails 409 VERSION_CONFLICT
    await expect(
      updateFinding(alice, finding.id, { title: "Stale edit", expectedVersion: 99 }, deps),
    ).rejects.toMatchObject({ status: 409, code: "VERSION_CONFLICT" });

    // Move to mitigated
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
      { toStatus: "mitigated", expectedVersion: t2.version, remediationSummary: "Patched DAL" },
      deps,
    );

    // Wiping remediationSummary on mitigated finding MUST fail 400 REMEDIATION_SUMMARY_REQUIRED
    await expect(
      updateFinding(
        alice,
        finding.id,
        { remediationSummary: "   ", expectedVersion: t3.version },
        deps,
      ),
    ).rejects.toMatchObject({ status: 400, code: "REMEDIATION_SUMMARY_REQUIRED" });

    // Transition to verified -> terminal immutable!
    const t4 = await transitionFindingStatus(
      alice,
      finding.id,
      { toStatus: "verified", expectedVersion: t3.version },
      deps,
    );
    await expect(
      updateFinding(
        alice,
        finding.id,
        { title: "Post-verify tamper", expectedVersion: t4.version },
        deps,
      ),
    ).rejects.toMatchObject({ status: 409, code: "FINDING_ALREADY_VERIFIED" });

    // Remediation terminal verified state cannot be mutated
    const rem = await createRemediation(
      alice,
      { findingId: finding.id, title: "Fix", notes: "n", priority: "p1" },
      deps,
    );
    await updateRemediation(alice, rem.id, { status: "in_progress" }, deps);
    await updateRemediation(alice, rem.id, { status: "completed" }, deps);
    await updateRemediation(alice, rem.id, { status: "verified" }, deps);
    await expect(
      updateRemediation(alice, rem.id, { title: "Tamper verified remediation" }, deps),
    ).rejects.toMatchObject({ status: 409, code: "REMEDIATION_ALREADY_VERIFIED" });
  });

  it("DG3-B-M2: signed finding report uses dedicated 'finding-report' domain, validates metadata/count, and supports rotated verify key ring", () => {
    const key1 = genEcPair();
    const key2 = genEcPair();
    const report = buildSignedFindingReport({
      workspaceId: "ws_1",
      exportedByUid: "usr_1",
      exportedAt: "2026-12-25T00:00:00.000Z",
      findings: [],
      totalCount: 0,
      complete: true,
      signingPrivateKeyPem: key1.privatePem,
    });

    // Supports verification via rotated key ring (active=key2, historical=key1)
    const verifyJson = JSON.stringify({ [report.keyVersion]: key1.publicPem });
    expect(verifySignedFindingReport(report, key2.publicPem, verifyJson)).toBe(true);

    // Tampered count or algorithm fails even if digest/sig untouched
    const badAlg = { ...report, algorithm: "RS256" as "ECDSA-P256-SHA256" };
    expect(verifySignedFindingReport(badAlg, key1.publicPem)).toBe(false);
  });

  it("DG3-B-M3, M4, M5, M6, L1: enforces UTF-8/Content-Length body checks, PAT edge guards, emailVerified, NaN expiry, Unicode CSV neutralization, IMDS targetHost denylist, and export rate limit", async () => {
    // M3: invalid UTF-8 returns 400 INVALID_JSON (not 500)
    const badUtf8 = new NextRequest("https://app.test/api/v1/assets", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: new Uint8Array([0xff, 0xfe]),
    });
    await expect(readBoundedJsonBody(badUtf8, 1024)).rejects.toMatchObject({
      status: 400,
      code: "INVALID_JSON",
    });

    const hexLen = new NextRequest("https://app.test/api/v1/assets", {
      method: "POST",
      headers: { "content-type": "application/json", "content-length": "0x10" },
      body: JSON.stringify({ a: 1 }),
    });
    await expect(readBoundedJsonBody(hexLen, 1024)).rejects.toMatchObject({
      status: 400,
      code: "INVALID_CONTENT_LENGTH",
    });

    // M4: query-string sd_live_ leakage under arbitrary param name & proxy API edge block
    expect(hasForbiddenQueryToken(new URL("https://app.test/api/v1/assets?k=sd_live_abc"))).toBe(
      true,
    );
    expect(hasForbiddenQueryToken(new URL("https://app.test/api/v1/assets?api-key=abc"))).toBe(
      true,
    );

    const blockedProxyReq = new NextRequest("https://app.test/api/auth/me", {
      method: "GET",
      headers: { authorization: "Bearer sd_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
    });
    const proxyRes = proxy(blockedProxyReq);
    expect(proxyRes.status).toBe(403);

    // M4: ambiguous PAT + sd_access cookie on /api/v1/* fails closed
    const dualCredReq = new NextRequest("https://app.test/api/v1/assets", {
      method: "GET",
      headers: {
        authorization: "Bearer sd_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        cookie: "sd_access=some.jwt.token",
      },
    });
    await expect(
      requireDomainActor(dualCredReq, { allowPat: true, verifyPat: vi.fn() }),
    ).rejects.toMatchObject({ status: 400, code: "AMBIGUOUS_CREDENTIALS" });

    // M4: strict media-type check rejects spoofed Content-Type on PAT POST
    const spoofedCtReq = new NextRequest("https://app.test/api/v1/assets", {
      method: "POST",
      headers: {
        authorization: "Bearer sd_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "content-type": "text/plain; x=application/json",
      },
      body: JSON.stringify({ name: "x" }),
    });
    await expect(
      requireDomainActor(spoofedCtReq, { allowPat: true, verifyPat: vi.fn() }),
    ).rejects.toMatchObject({ status: 415, code: "UNSUPPORTED_MEDIA_TYPE" });

    // M4: verifyBearerPat rejects unverified email and NaN expiresAt
    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    const deps = { db, rateLimiter: new LocalSlidingWindowRateLimiter() };
    await db.collection("users").doc("usr_unv").set({
      uid: "usr_unv",
      email: "u@example.com",
      emailVerified: false,
      role: "user",
      status: "active",
      mfaEnabled: true,
      defaultWorkspaceId: "ws_unv",
      sessionVersion: 1,
    });
    const unvCtx = { actor: makeSession("usr_unv", "ws_unv"), reqMeta: makeMeta() };
    const { token: unvTok, rawToken: unvRaw } = await createApiToken(
      unvCtx,
      { name: "Unv", scopes: ["assets:read"], expiresInDays: 7 },
      deps,
    );
    await expect(verifyBearerPat(unvRaw, makeMeta(), deps)).rejects.toMatchObject({ status: 401 });
    await db.collection("users").doc("usr_unv").update({ emailVerified: true });
    await db.collection("api_tokens").doc(unvTok.id).update({ expiresAt: "not-a-date" });
    await expect(verifyBearerPat(unvRaw, makeMeta(), deps)).rejects.toMatchObject({ status: 401 });

    // M5: Unicode format char & non-ASCII space CSV neutralization
    expect(sanitizeCsvCell('\u200B=HYPERLINK("https://evil.test")')).toBe(
      `'\u200B=HYPERLINK("https://evil.test")`,
    );
    expect(sanitizeCsvCell("\uFEFF=1+1")).toBe("'\uFEFF=1+1");
    expect(sanitizeCsvCell("\u00A0+2+2")).toBe("'\u00A0+2+2");

    // M6: targetHost rejects traversal, IMDS, bogus hex, and accepts valid host:port & CIDR
    expect(isSafeTargetHost("api.example.com:8443")).toBe(true);
    expect(isSafeTargetHost("10.0.4.0/24")).toBe(true);
    expect(isSafeTargetHost("2001:db8::/32")).toBe(true);
    expect(isSafeTargetHost("../../../etc/passwd")).toBe(false);
    expect(isSafeTargetHost("//169.254.169.254/latest/meta-data")).toBe(false);
    expect(isSafeTargetHost("http://169.254.169.254/latest/meta-data/")).toBe(false);
    expect(isSafeTargetHost("http://metadata.google.internal/")).toBe(false);
    expect(isSafeTargetHost("https://example.com/?q=<script>")).toBe(false);
    expect(isSafeTargetHost("dead:beef")).toBe(false);
    expect(isSafeTargetHost("999.999.999.999/999")).toBe(false);

    // L1: findingsExport rate limit trips after 15 exports
    const { privatePem } = genEcPair();
    const exportLimiter = new LocalSlidingWindowRateLimiter();
    const expDeps = { db, rateLimiter: exportLimiter, signingPrivateKeyPem: privatePem };
    const expCtx = { actor: makeSession("usr_exp", "ws_exp"), reqMeta: makeMeta() };
    for (let i = 0; i < 15; i++) {
      await exportWorkspaceFindings(expCtx, "csv", expDeps);
    }
    await expect(exportWorkspaceFindings(expCtx, "csv", expDeps)).rejects.toMatchObject({
      status: 429,
      code: "RATE_LIMITED",
    });

    // DG3-F-H1: Dynamic [id] nextPath sanitizer blocks traversal & query/hash injection
    expect(buildSafeDetailNextPath("en", "assets", "../../credits")).toBe("/en/app/assets");
    expect(buildSafeDetailNextPath("th", "findings", "find_123?evil=1#frag")).toBe(
      "/th/app/findings",
    );
    expect(
      buildSafeDetailNextPath("en", "findings", "find_11111111-1111-4111-8111-111111111111"),
    ).toBe("/en/app/findings/find_11111111-1111-4111-8111-111111111111");
  });
});
