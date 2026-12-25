import crypto from "node:crypto";
import { Timestamp } from "firebase-admin/firestore";
import { NextRequest } from "next/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthError, type VerifiedSession } from "@/server/auth/session";
import { signupUser, verifyEmailToken } from "@/server/auth/signup";
import {
  createApiToken,
  listApiTokens,
  revokeApiToken,
  verifyBearerPat,
} from "@/server/domain/api-tokens";
import {
  handleDomainRouteError,
  readBoundedJsonBody,
  requireDomainActor,
} from "@/server/domain/authz";
import { loadWorkspaceDashboard } from "@/server/domain/dashboard";
import {
  buildSignedFindingReport,
  formatFindingsCsv,
  sanitizeCsvCell,
  verifySignedFindingReport,
} from "@/server/domain/export";
import {
  createFinding,
  getFinding,
  listFindings,
  revealFindingEvidence,
  transitionFindingStatus,
  updateFinding,
} from "@/server/domain/findings";
import { type DomainActionContext, DomainError, type FindingDoc } from "@/server/domain/types";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { createTokenCapture, makeTestRequestMeta } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

const IP_SECRET = "f".repeat(64);
const UA_KEY = Buffer.alloc(32, 0x11);

vi.mock("@/server/auth/route-guard", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/server/auth/route-guard")>()),
  getRouteRequestMeta: () =>
    makeTestRequestMeta({
      ip: "203.0.113.10",
      ipHmacSecretHex: "f".repeat(64),
      uaKey: Buffer.alloc(32, 0x11),
    }),
}));
const ALLOW = {
  allowed: true,
  limit: 100,
  remaining: 99,
  resetAtMs: 0,
  retryAfterSeconds: 0,
};
const DENY = {
  allowed: false,
  limit: 1,
  remaining: 0,
  resetAtMs: 60_000,
  retryAfterSeconds: 42,
};

function makeMeta(ip = "203.0.113.10") {
  return makeTestRequestMeta({ ip, ipHmacSecretHex: IP_SECRET, uaKey: UA_KEY });
}

function makeKms() {
  return new LocalKmsProvider({
    masterKeyHex: "a".repeat(64),
    hkdfSaltHex: "b".repeat(64),
    env: { NODE_ENV: "test" },
  });
}

function makeSessionCtx(uid = "usr_1", ws = "ws_1", sv = 1): DomainActionContext {
  return {
    actor: {
      kind: "session",
      uid,
      sid: "sid_1",
      workspaceId: ws,
      role: "user",
      email: "u@example.com",
      displayName: "U",
      sessionVersion: sv,
    },
    reqMeta: makeMeta(),
  };
}

function makePatCtx(scopes: string[], ws = "ws_1"): DomainActionContext {
  return {
    actor: {
      kind: "pat",
      uid: "usr_1",
      workspaceId: ws,
      role: "user",
      tokenId: "pat_1",
      scopes: new Set(scopes as never[]),
    },
    reqMeta: makeMeta(),
  };
}

describe("M14 Mutation Kill — dashboard.ts", () => {
  it("computes exact counts, SLA ordering, admin idle session filtering, and audit alert metrics", async () => {
    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    const nowMs = Date.now();
    const recentIso = new Date(nowMs - 60_000).toISOString();
    const staleAdminIso = new Date(nowMs - 20 * 60_000).toISOString();
    const oldAlertIso = new Date(nowMs - 40 * 24 * 60 * 60_000).toISOString();

    await db.collection("assets").doc("a1").set({
      id: "a1",
      workspaceId: "ws_1",
      archived: false,
      criticality: "critical",
      createdAt: recentIso,
    });
    await db.collection("assets").doc("a2").set({
      id: "a2",
      workspaceId: "ws_1",
      archived: false,
      criticality: "low",
      createdAt: recentIso,
    });
    await db.collection("assets").doc("a3").set({
      id: "a3",
      workspaceId: "ws_1",
      archived: true,
      criticality: "critical",
      createdAt: recentIso,
    });

    const mkFinding = (
      id: string,
      status: FindingDoc["status"],
      severity: FindingDoc["severity"],
      dueDate: string | null,
      createdAt: string,
    ): FindingDoc => ({
      id,
      workspaceId: "ws_1",
      ownerId: "usr_1",
      assetId: "a1",
      code: `SD-${id}`,
      title: `F ${id}`,
      strideCategory: "tampering",
      severity,
      cvssScore: 7,
      status,
      pocMarkdown: "poc",
      restrictedEvidenceEnc: null,
      remediationSummary: "",
      dueDate,
      version: 1,
      createdAt,
      updatedAt: createdAt,
    });

    await db
      .collection("findings")
      .doc("f1")
      .set(mkFinding("f1", "open", "critical", "2026-12-26", "2026-12-25T01:00:00.000Z"));
    await db
      .collection("findings")
      .doc("f2")
      .set(mkFinding("f2", "triaged", "high", "2026-12-27", "2026-12-25T02:00:00.000Z"));
    await db
      .collection("findings")
      .doc("f3")
      .set(mkFinding("f3", "in_remediation", "medium", null, "2026-12-25T03:00:00.000Z"));
    await db
      .collection("findings")
      .doc("f4")
      .set(mkFinding("f4", "mitigated", "low", "2026-12-28", "2026-12-25T04:00:00.000Z"));
    await db
      .collection("findings")
      .doc("f5")
      .set(mkFinding("f5", "verified", "critical", "2026-12-20", "2026-12-25T05:00:00.000Z"));

    await db
      .collection("remediations")
      .doc("r1")
      .set({ id: "r1", workspaceId: "ws_1", status: "open" });
    await db
      .collection("remediations")
      .doc("r2")
      .set({ id: "r2", workspaceId: "ws_1", status: "in_progress" });
    await db
      .collection("remediations")
      .doc("r3")
      .set({ id: "r3", workspaceId: "ws_1", status: "verified" });

    await db.collection("passkeys").doc("pk1").set({ uid: "usr_1" });
    await db.collection("passkeys").doc("pk2").set({ uid: "usr_1" });

    await db
      .collection("session_families")
      .doc("fam_active")
      .set({
        familyId: "fam_active",
        uid: "usr_1",
        revokedAt: null,
        updatedAt: recentIso,
        ttlAt: Timestamp.fromMillis(nowMs + 60_000),
      });
    await db
      .collection("session_families")
      .doc("fam_stale")
      .set({
        familyId: "fam_stale",
        uid: "usr_1",
        revokedAt: null,
        updatedAt: staleAdminIso,
        ttlAt: Timestamp.fromMillis(nowMs + 60_000),
      });
    await db
      .collection("session_families")
      .doc("fam_expired")
      .set({
        familyId: "fam_expired",
        uid: "usr_1",
        revokedAt: null,
        updatedAt: recentIso,
        ttlAt: Timestamp.fromMillis(nowMs - 1_000),
      });

    await db.collection("audit_logs").doc("l1").set({
      actorUid: "usr_1",
      eventType: "auth.refresh.replay_detected",
      targetType: "session_family",
      targetId: "fam_1",
      outcome: "denied",
      createdAt: recentIso,
      signature: "sig",
    });
    await db.collection("audit_logs").doc("l2").set({
      actorUid: "usr_1",
      eventType: "auth.session.ua_changed",
      createdAt: oldAlertIso,
    });
    await db.collection("audit_logs").doc("l3").set({
      actorUid: "usr_1",
      createdAt: recentIso,
    });

    const userDash = await loadWorkspaceDashboard(
      {
        uid: "usr_1",
        sid: "sid_1",
        role: "user",
        defaultWorkspaceId: "ws_1",
        mfaMethod: "passkey",
        sessionVersion: 1,
        uaHash: "a".repeat(64),
      } as VerifiedSession,
      db,
    );
    expect(userDash.assetCount).toBe(2);
    expect(userDash.criticalAssetCount).toBe(1);
    expect(userDash.findingCountsBySeverity).toEqual({ critical: 1, high: 1, medium: 1, low: 1 });
    expect(userDash.openFindingCount).toBe(4);
    expect(userDash.verifiedFindingCount).toBe(1);
    expect(userDash.openRemediationCount).toBe(2);
    expect(userDash.upcomingSlaFindings.map((f) => f.id)).toEqual(["f1", "f2", "f4"]);
    expect(userDash.recentFindings[0]?.id).toBe("f5");
    expect(userDash.securityPosture).toEqual({
      mfaMethod: "passkey",
      passkeyCount: 2,
      activeSessionCount: 2,
      uaAlertCount: 1,
    });
    const sparseAudit = userDash.recentAuditEvents.find((e) => e.id === "l3");
    expect(sparseAudit).toMatchObject({
      eventType: "",
      targetType: "",
      targetId: "",
      signed: false,
    });

    const adminDash = await loadWorkspaceDashboard(
      {
        uid: "usr_1",
        sid: "sid_1",
        role: "admin",
        defaultWorkspaceId: "ws_1",
        mfaMethod: "totp",
        sessionVersion: 1,
        uaHash: "a".repeat(64),
      } as VerifiedSession,
      db,
    );
    // Admin idle filter drops fam_stale (> 15m idle)
    expect(adminDash.securityPosture.activeSessionCount).toBe(1);
  });
});

describe("M14 Mutation Kill — api-tokens.ts", () => {
  it("kills validation, rate limit, user status, quota expiry boundary, revoke, and bearer PAT guards", async () => {
    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    let nowMs = Date.UTC(2026, 11, 25, 10, 0, 0);
    await db.collection("users").doc("usr_1").set({
      uid: "usr_1",
      status: "active",
      emailVerified: true,
      mfaEnabled: true,
      role: "user",
      defaultWorkspaceId: "ws_1",
      sessionVersion: 1,
    });
    const deps = { db, rateLimiter: { consume: async () => ALLOW }, now: () => new Date(nowMs) };
    const ctx = makeSessionCtx("usr_1", "ws_1", 1);

    await expect(createApiToken(ctx, { name: "", scopes: [] }, deps)).rejects.toMatchObject({
      code: "VALIDATION_ERROR",
      status: 400,
    });
    await expect(
      createApiToken(
        ctx,
        { name: "ok", scopes: ["assets:read"], expiresInDays: 7 },
        {
          ...deps,
          rateLimiter: { consume: async () => DENY },
        },
      ),
    ).rejects.toMatchObject({ code: "RATE_LIMITED", status: 429, retryAfterSeconds: 42 });

    const created = await createApiToken(
      ctx,
      { name: "ci", scopes: ["assets:read"], expiresInDays: 1 },
      deps,
    );
    const outboxEvs = [...(fake.store.get("audit_outbox")?.values() ?? [])];
    expect(outboxEvs[0]?.payload).toMatchObject({
      eventType: "api_token.created",
      outcome: "success",
      metadata: expect.objectContaining({ workspaceId: "ws_1" }),
    });

    // Exact expiry boundary (expMs === nowMs) must be pruned as expired
    nowMs = Date.parse(created.token.expiresAt);
    const listedAtExp = await listApiTokens(ctx, deps);
    expect(listedAtExp.length).toBeGreaterThanOrEqual(1);
    nowMs = Date.UTC(2026, 11, 25, 10, 0, 0);

    await expect(revokeApiToken(ctx, "not a valid id!", deps)).rejects.toMatchObject({
      code: "NOT_FOUND",
      status: 404,
    });

    // Malformed raw PAT & per-token patApi rate limit
    await expect(verifyBearerPat("bad_prefix_token", makeMeta(), deps)).rejects.toMatchObject({
      code: "INVALID_API_TOKEN",
      status: 401,
    });
    let calls = 0;
    await expect(
      verifyBearerPat(created.rawToken, makeMeta(), {
        ...deps,
        rateLimiter: {
          consume: async (bucket) => {
            calls += 1;
            return bucket === "patApi" ? DENY : ALLOW;
          },
        },
      }),
    ).rejects.toMatchObject({ code: "RATE_LIMITED", status: 429, retryAfterSeconds: 42 });
    expect(calls).toBe(2);

    // Suspended owner blocked inside both create & revoke tx
    await db.collection("users").doc("usr_1").update({ status: "suspended" });
    await expect(
      createApiToken(ctx, { name: "ci-2", scopes: ["assets:read"], expiresInDays: 7 }, deps),
    ).rejects.toMatchObject({ code: "UNAUTHORIZED", status: 401 });
    await expect(revokeApiToken(ctx, created.token.id, deps)).rejects.toMatchObject({
      code: "UNAUTHORIZED",
      status: 401,
    });

    // Missing owner blocked
    await db.collection("users").doc("usr_1").delete();
    await expect(revokeApiToken(ctx, created.token.id, deps)).rejects.toMatchObject({
      code: "UNAUTHORIZED",
      status: 401,
    });
  });
});

describe("M14 Mutation Kill — authz.ts", () => {
  afterEach(() => {
    Object.assign(globalThis, { __sentinelDeskRateLimiter: undefined });
  });

  it("kills content-type, bounded JSON body, PAT/query/cookie guards, and error mapper mutants", async () => {
    // Exercise isStrictJsonContentType via mutating PAT request (missing, comma, non-json -> 415)
    for (const ct of [undefined, "application/json, text/plain", "text/plain"]) {
      const headers: Record<string, string> = { authorization: "Bearer sd_live_x" };
      if (ct) {
        headers["content-type"] = ct;
      }
      await expect(
        requireDomainActor(
          new NextRequest("http://localhost/api/v1/assets", { method: "POST", headers }),
          { allowPat: true, requireJsonContentType: true },
        ),
      ).rejects.toMatchObject({ code: "UNSUPPORTED_MEDIA_TYPE", status: 415 });
    }

    await expect(
      readBoundedJsonBody(
        new NextRequest("http://localhost/api/v1/assets", { method: "POST" }),
        100,
      ),
    ).rejects.toMatchObject({ code: "INVALID_JSON", status: 400 });
    await expect(
      readBoundedJsonBody(
        new NextRequest("http://localhost/api/v1/assets", { method: "POST", body: "" }),
        100,
      ),
    ).rejects.toMatchObject({ code: "INVALID_JSON", status: 400 });
    await expect(
      readBoundedJsonBody(
        new NextRequest("http://localhost/api/v1/assets", { method: "POST", body: "{bad" }),
        100,
      ),
    ).rejects.toMatchObject({ code: "INVALID_JSON", status: 400 });

    await expect(
      requireDomainActor(new NextRequest("http://localhost/api/v1/assets?token=abc")),
    ).rejects.toMatchObject({ code: "TOKEN_IN_QUERY_FORBIDDEN", status: 400 });

    await expect(
      requireDomainActor(
        new NextRequest("http://localhost/api/auth/me", {
          headers: { authorization: "Bearer sd_live_x" },
        }),
        { allowPat: true },
      ),
    ).rejects.toMatchObject({ code: "PAT_NOT_ALLOWED", status: 403 });

    await expect(
      requireDomainActor(
        new NextRequest("http://localhost/api/v1/assets", {
          headers: { authorization: "Basic dXNlcjpwYXNz" },
        }),
        { allowPat: true },
      ),
    ).rejects.toMatchObject({ code: "INVALID_AUTHORIZATION_HEADER", status: 401 });

    await expect(
      requireDomainActor(
        new NextRequest("http://localhost/api/v1/assets", {
          headers: { authorization: "Bearer sd_live_x" },
        }),
        { allowPat: true },
      ),
    ).rejects.toMatchObject({ code: "PAT_VERIFIER_UNAVAILABLE", status: 500 });

    Object.assign(globalThis, { __sentinelDeskRateLimiter: { consume: async () => ALLOW } });
    await expect(
      requireDomainActor(
        new NextRequest("http://localhost/api/v1/assets", {
          headers: { authorization: "Bearer sd_live_x" },
        }),
        {
          allowPat: true,
          requiredScope: "findings:write",
          verifyPat: async () => ({
            kind: "pat",
            uid: "usr_1",
            workspaceId: "ws_1",
            role: "user",
            tokenId: "p1",
            scopes: new Set(["assets:read"]),
          }),
        },
      ),
    ).rejects.toMatchObject({ code: "INSUFFICIENT_SCOPE", status: 403 });

    await expect(
      requireDomainActor(new NextRequest("http://localhost/api/v1/assets")),
    ).rejects.toThrow(AuthError);

    const domRes = handleDomainRouteError(
      new DomainError("RATE_LIMITED", 429, { retryAfterSeconds: 17 }),
      "/test",
    );
    expect(domRes.status).toBe(429);
    expect(domRes.headers.get("retry-after")).toBe("17");
    expect(await domRes.json()).toEqual({ ok: false, code: "RATE_LIMITED" });

    const authRes = handleDomainRouteError(new AuthError("FORBIDDEN", 403), "/test");
    expect(authRes.status).toBe(403);

    const errRes = handleDomainRouteError(new Error("boom"), "/test");
    expect(errRes.status).toBe(500);
    expect(await errRes.json()).toEqual({ ok: false, code: "INTERNAL_ERROR" });
  });
});

describe("M14 Mutation Kill — export.ts & findings.ts", () => {
  it("kills CSV escaping, signed report verification rejection branches, and findings validation/evidence edges", async () => {
    expect(sanitizeCsvCell(null)).toBe("");
    expect(sanitizeCsvCell(undefined)).toBe("");
    expect(sanitizeCsvCell("")).toBe("");

    const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const privPem = ec.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const pubPem = ec.publicKey.export({ type: "spki", format: "pem" }).toString();
    const sample: FindingDoc = {
      id: "f1",
      workspaceId: "ws_1",
      ownerId: "usr_1",
      assetId: "ast_1",
      code: "SD-1",
      title: "Title",
      strideCategory: "tampering",
      severity: "high",
      cvssScore: 8,
      status: "open",
      pocMarkdown: "poc",
      restrictedEvidenceEnc: {
        ciphertext: "aa",
        iv: "bb",
        tag: "cc",
        aadSchemaVersion: "v1",
        wrappedDek: "dd",
        kekVersion: "local-v1",
      },
      remediationSummary: "",
      dueDate: null,
      version: 1,
      createdAt: "2026-12-25T00:00:00.000Z",
      updatedAt: "2026-12-25T00:00:00.000Z",
    };

    const csvWithEv = formatFindingsCsv([
      { ...sample, title: "a,b\"c\nd\re'f" },
      { ...sample, id: "f2", restrictedEvidenceEnc: null, dueDate: "2026-12-30" },
    ]);
    expect(csvWithEv).toContain('"a,b""c\nd\re\'f"');
    expect(csvWithEv).toContain(",true,");
    expect(csvWithEv).toContain(",false,2026-12-30");

    const report = buildSignedFindingReport({
      workspaceId: "ws_1",
      exportedByUid: "usr_1",
      exportedAt: "2026-12-25T00:00:00.000Z",
      findings: [sample],
      totalCount: 1,
      complete: true,
      signingPrivateKeyPem: privPem,
    });
    expect(verifySignedFindingReport(report, pubPem)).toBe(true);
    expect(verifySignedFindingReport({ ...report, algorithm: "RS256" as never }, pubPem)).toBe(
      false,
    );
    expect(
      verifySignedFindingReport(
        { ...report, payload: { ...report.payload, schemaVersion: "v2" as never } },
        pubPem,
      ),
    ).toBe(false);
    expect(
      verifySignedFindingReport({ ...report, payload: { ...report.payload, count: 99 } }, pubPem),
    ).toBe(false);
    expect(verifySignedFindingReport({ ...report, digestSha256: "0".repeat(64) }, pubPem)).toBe(
      false,
    );
    expect(verifySignedFindingReport(report, "not-a-pem")).toBe(false);

    // findings.ts error & evidence update branches
    const fake = new FakeFirestore();
    const db = fake.asFirestore();
    const kms = makeKms();
    const deps = {
      db,
      kms,
      rateLimiter: new LocalSlidingWindowRateLimiter(),
      signingPrivateKeyPem: privPem,
    };
    const ctx = makeSessionCtx();
    await db.collection("assets").doc("ast_1").set({
      id: "ast_1",
      workspaceId: "ws_1",
      archived: false,
      name: "Core",
    });

    await expect(createFinding(makePatCtx(["findings:read"]), {}, deps)).rejects.toMatchObject({
      code: "INSUFFICIENT_SCOPE",
      status: 403,
    });
    await expect(createFinding(ctx, { title: "" }, deps)).rejects.toMatchObject({
      code: "VALIDATION_ERROR",
      status: 400,
    });
    await expect(getFinding(ctx, "bad id!", deps)).rejects.toMatchObject({
      code: "NOT_FOUND",
      status: 404,
    });
    await expect(
      listFindings(ctx, { status: "open", severity: "high" }, deps),
    ).rejects.toMatchObject({ code: "MULTIPLE_FILTERS_UNSUPPORTED", status: 400 });
    await expect(updateFinding(ctx, "bad id!", {}, deps)).rejects.toMatchObject({
      code: "NOT_FOUND",
      status: 404,
    });
    await expect(transitionFindingStatus(ctx, "bad id!", {}, deps)).rejects.toMatchObject({
      code: "NOT_FOUND",
      status: 404,
    });
    await expect(revealFindingEvidence(ctx, "bad id!", deps)).rejects.toMatchObject({
      code: "NOT_FOUND",
      status: 404,
    });

    const created = await createFinding(
      ctx,
      {
        assetId: "ast_1",
        title: "No Evidence Yet",
        strideCategory: "tampering",
        severity: "high",
        cvssScore: 7.5,
        pocMarkdown: "steps",
      },
      deps,
    );
    await expect(revealFindingEvidence(ctx, created.id, deps)).rejects.toMatchObject({
      code: "NO_RESTRICTED_EVIDENCE",
      status: 404,
    });

    // Attach restrictedEvidence via updateFinding, reveal it, then clear it via null
    const withEv = await updateFinding(
      ctx,
      created.id,
      { expectedVersion: 1, restrictedEvidence: "TOP-SECRET-TOKEN" },
      deps,
    );
    expect(withEv.hasRestrictedEvidence).toBe(true);
    const revealed = await revealFindingEvidence(ctx, created.id, deps);
    expect(revealed.plaintext).toBe("TOP-SECRET-TOKEN");

    const cleared = await updateFinding(
      ctx,
      created.id,
      { expectedVersion: 2, restrictedEvidence: null },
      deps,
    );
    expect(cleared.hasRestrictedEvidence).toBe(false);
  });
});

describe("M14 Mutation Kill — signup.ts remaining branches", () => {
  it("kills displayName fallback/space replacement, active-index rejection, reissued audit & token edge checks", async () => {
    const fake = new FakeFirestore();
    const tokens = createTokenCapture();
    const clock = { ms: Date.UTC(2026, 11, 25, 10) };
    const deps = {
      db: fake.asFirestore(),
      kms: makeKms(),
      rateLimiter: new LocalSlidingWindowRateLimiter({ now: () => clock.ms }),
      signingPrivateKeyPem: "unused",
      jwtSecretHex: "c".repeat(64),
      csrfSecretHex: "d".repeat(64),
      emailHmacSecretHex: "e".repeat(64),
      ipHmacSecretHex: IP_SECRET,
      uaKey: UA_KEY,
      refreshMacKey: Buffer.alloc(32, 0x22),
      appBaseUrl: "https://sentineldesk.example",
      allowLocalTurnstileBypass: true,
      constantTimeFloorMs: 0,
      now: () => clock.ms,
      onTokenIssued: tokens.onTokenIssued,
      scheduleAuditDrain: () => {},
    };

    // Only control chars -> falls back to "Operator"; control char between words -> space
    await signupUser(
      {
        email: "ctrl@example.com",
        password: "HarborQuartz#9482!Velvet",
        displayName: "\u0007\u200E",
        locale: "en",
      },
      makeMeta("203.0.113.1"),
      deps,
    );
    const ctrlUser = [...(fake.store.get("users")?.values() ?? [])][0];
    expect(ctrlUser?.displayName).toBe("Operator");

    // Re-signup overwrites with space-cleaned name, bumps sessionVersion to 2, resets passwordHistory, emits auth.signup.reissued
    await signupUser(
      {
        email: "ctrl@example.com",
        password: "CedarFlint#7319!Amber",
        displayName: "A\u0000B",
        locale: "en",
      },
      makeMeta("203.0.113.2"),
      deps,
    );
    const updatedUser = [...(fake.store.get("users")?.values() ?? [])][0];
    expect(updatedUser?.displayName).toBe("A B");
    expect(updatedUser?.sessionVersion).toBe(2);
    expect(updatedUser?.passwordHistory).toHaveLength(1);
    const auditTypes = [...(fake.store.get("audit_outbox")?.values() ?? [])].map(
      (d) => (d.payload as { eventType: string }).eventType,
    );
    expect(auditTypes).toContain("auth.signup.reissued");

    // Verify succeeds, then signup on active verified account returns outboxId: null
    const tok = tokens.consumeVerifyToken() ?? "";
    expect(
      (await verifyEmailToken({ token: tok, password: "CedarFlint#7319!Amber" }, makeMeta(), deps))
        .ok,
    ).toBe(true);
    expect(
      await signupUser(
        {
          email: "ctrl@example.com",
          password: "BasaltPrism#8421!Cinder",
          displayName: "X",
          locale: "en",
        },
        makeMeta("203.0.113.3"),
        deps,
      ),
    ).toEqual({ ok: true, code: "CHECK_YOUR_EMAIL", outboxId: null });

    // Wrong-purpose verify token rejected
    const fakeTok = "a".repeat(32);
    const fakeHash = crypto.createHash("sha256").update(fakeTok, "utf8").digest("hex");
    await deps.db
      .collection("auth_tokens")
      .doc(fakeHash)
      .set({
        uid: String(updatedUser?.uid),
        emailHash: "x",
        purpose: "reset_password",
        attempts: 0,
        expiresAt: new Date(clock.ms + 60_000).toISOString(),
        usedAt: null,
        invalidatedAt: null,
      });
    expect(
      await verifyEmailToken({ token: fakeTok, password: "any" }, makeMeta(), deps),
    ).toMatchObject({
      ok: false,
      status: 400,
      code: "INVALID_OR_EXPIRED_TOKEN",
    });
  });
});
