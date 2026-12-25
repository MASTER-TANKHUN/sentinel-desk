import crypto from "node:crypto";
import { NextRequest } from "next/server";
import { describe, expect, it } from "vitest";
import {
  assertPatScope,
  assertWorkspaceOwnership,
  hasForbiddenQueryToken,
  isPatBlockedPath,
  readBoundedJsonBody,
  requireSessionOnlyActor,
} from "@/server/domain/authz";
import {
  buildSignedFindingReport,
  formatFindingsCsv,
  sanitizeCsvCell,
  verifySignedFindingReport,
} from "@/server/domain/export";
import {
  ALLOWED_FINDING_TRANSITIONS,
  assertFindingTransition,
  assertRemediationTransition,
  createAssetSchema,
  createChecklistSchema,
  createFindingSchema,
  createPatSchema,
  createRemediationSchema,
  paginationQuerySchema,
  targetHostSchema,
  transitionFindingSchema,
  updateFindingSchema,
} from "@/server/domain/schemas";
import { type DomainActor, DomainError, type FindingDoc } from "@/server/domain/types";

function generateTestKeyPair(): { privatePem: string; publicPem: string } {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  return {
    privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

function makeSampleFinding(overrides: Partial<FindingDoc> = {}): FindingDoc {
  return {
    id: "find_11111111-1111-4111-8111-111111111111",
    workspaceId: "ws_alpha",
    ownerId: "usr_alpha",
    assetId: "asset_11111111-1111-4111-8111-111111111111",
    code: "SD-0001",
    title: "Broken Object Level Authorization on Invoice Export",
    strideCategory: "elevation_of_privilege",
    severity: "high",
    cvssScore: 8.2,
    status: "triaged",
    version: 2,
    pocMarkdown: "Send `GET /api/v1/invoices/other` with low-priv cookie.",
    remediationSummary: "",
    dueDate: "2026-12-31T00:00:00.000Z",
    createdAt: "2026-12-25T00:00:00.000Z",
    updatedAt: "2026-12-25T01:00:00.000Z",
    ...overrides,
  };
}

describe("Slice 3.0 — Domain Schemas, Anti-SSRF & Strict FSM", () => {
  it("validates targetHost purely syntactically and rejects unsafe schemes, credentials, and control chars", () => {
    expect(targetHostSchema.safeParse("api.sentineldesk.internal").success).toBe(true);
    expect(targetHostSchema.safeParse("https://app.example.com/v1").success).toBe(true);
    expect(targetHostSchema.safeParse("10.0.4.0/24").success).toBe(true);
    expect(targetHostSchema.safeParse("2001:db8::1").success).toBe(true);

    expect(targetHostSchema.safeParse("javascript:alert(1)").success).toBe(false);
    expect(targetHostSchema.safeParse("file:///etc/passwd").success).toBe(false);
    expect(targetHostSchema.safeParse("data:text/html,hi").success).toBe(false);
    expect(targetHostSchema.safeParse("https://user:secret@example.com").success).toBe(false);
    expect(targetHostSchema.safeParse("api.example.com\r\nX-Injected: 1").success).toBe(false);
    expect(targetHostSchema.safeParse("   ").success).toBe(false);
  });

  it("enforces strict Zod schemas (no unknown fields) across Assets, Findings, Remediations, Checklists, PATs, and Pagination", () => {
    expect(
      createAssetSchema.safeParse({
        name: "Core Auth API",
        targetHost: "https://auth.example.com",
        assetType: "api",
        environment: "production",
        criticality: "critical",
        exposure: "internet",
        description: "Primary BFF",
        extraEvilField: "injected",
      }).success,
    ).toBe(false);

    // updateFindingSchema MUST reject direct `status` tampering (status changes go through FSM transition endpoint only)
    expect(
      updateFindingSchema.safeParse({
        title: "Updated title",
        status: "verified",
      }).success,
    ).toBe(false);

    expect(
      createFindingSchema.safeParse({
        assetId: "asset_11111111-1111-4111-8111-111111111111",
        title: "Missing CSRF verification",
        strideCategory: "spoofing",
        severity: "critical",
        cvssScore: 9.1,
        pocMarkdown: "### PoC\nReplay POST without X-CSRF-Token.",
        restrictedEvidence: "Cookie: session=redacted-in-storage",
        remediationSummary: "",
      }).success,
    ).toBe(true);

    expect(
      createFindingSchema.safeParse({
        assetId: "asset_1",
        title: "Bad CVSS",
        strideCategory: "spoofing",
        severity: "critical",
        cvssScore: 10.5,
        pocMarkdown: "x",
      }).success,
    ).toBe(false);

    expect(
      transitionFindingSchema.safeParse({
        toStatus: "mitigated",
        expectedVersion: 1,
        remediationSummary: "Added workspace ownership assertion inside transaction.",
      }).success,
    ).toBe(true);

    expect(
      createRemediationSchema.safeParse({
        findingId: "find_11111111-1111-4111-8111-111111111111",
        title: "Patch DAL check",
        notes: "Enforce assertWorkspaceOwnership",
        priority: "p0",
      }).success,
    ).toBe(true);

    expect(
      createChecklistSchema.safeParse({
        title: "OWASP ASVS 5.0 V8 AuthZ",
        standard: "ASVS-5.0",
        items: [{ id: "v8.1", title: "Verify tenant isolation", status: "pending" }],
      }).success,
    ).toBe(true);

    expect(
      createPatSchema.safeParse({
        name: "CI Scanner",
        scopes: ["findings:read", "assets:read"],
        expiresInDays: 30,
      }).success,
    ).toBe(true);

    expect(
      createPatSchema.safeParse({
        name: "Overlong",
        scopes: ["findings:read"],
        expiresInDays: 999,
      }).success,
    ).toBe(false);

    expect(
      createPatSchema.safeParse({
        name: "Empty scopes",
        scopes: [],
        expiresInDays: 30,
      }).success,
    ).toBe(false);

    expect(paginationQuerySchema.safeParse({ limit: 50 }).success).toBe(true);
    expect(paginationQuerySchema.safeParse({ limit: 51 }).success).toBe(false);
    expect(paginationQuerySchema.safeParse({ limit: 0 }).success).toBe(false);
  });

  it("enforces strict server Finding FSM transitions and requires remediationSummary on mitigated/verified", () => {
    expect(ALLOWED_FINDING_TRANSITIONS.open).toEqual(["triaged"]);
    expect(ALLOWED_FINDING_TRANSITIONS.verified).toEqual([]);

    expect(() => assertFindingTransition("open", "triaged", "")).not.toThrow();
    expect(() => assertFindingTransition("triaged", "in_remediation", "")).not.toThrow();
    expect(() =>
      assertFindingTransition("in_remediation", "mitigated", "Patched DAL filter"),
    ).not.toThrow();
    expect(() =>
      assertFindingTransition("mitigated", "verified", "Patched DAL filter"),
    ).not.toThrow();
    expect(() =>
      assertFindingTransition("mitigated", "in_remediation", "Regression reproduced"),
    ).not.toThrow();

    // Disallowed stage skips & terminal reversals
    expect(() => assertFindingTransition("open", "verified", "shortcut")).toThrow(DomainError);
    expect(() => assertFindingTransition("open", "mitigated", "shortcut")).toThrow(DomainError);
    expect(() => assertFindingTransition("open", "in_remediation", "")).toThrow(DomainError);
    expect(() => assertFindingTransition("triaged", "verified", "shortcut")).toThrow(DomainError);
    expect(() => assertFindingTransition("verified", "open", "reopen")).toThrow(DomainError);
    expect(() => assertFindingTransition("open", "open", "")).toThrow(DomainError);

    // Missing remediation summary on mitigated / verified fails closed
    expect(() => assertFindingTransition("in_remediation", "mitigated", "   ")).toThrow(
      DomainError,
    );
    expect(() => assertFindingTransition("mitigated", "verified", "")).toThrow(DomainError);

    // Remediation FSM
    expect(() => assertRemediationTransition("open", "in_progress")).not.toThrow();
    expect(() => assertRemediationTransition("in_progress", "completed")).not.toThrow();
    expect(() => assertRemediationTransition("completed", "verified")).not.toThrow();
    expect(() => assertRemediationTransition("completed", "in_progress")).not.toThrow();
    expect(() => assertRemediationTransition("open", "verified")).toThrow(DomainError);
    expect(() => assertRemediationTransition("verified", "open")).toThrow(DomainError);
  });
});

describe("Slice 3.0 — Anti-CSV-Formula & ECDSA-Signed Finding Report Export", () => {
  it("neutralizes spreadsheet formula triggers (including leading whitespace/control chars) and escapes RFC 4180 quotes", () => {
    expect(sanitizeCsvCell("=CMD|' /C calc'!A0")).toBe("'=CMD|' /C calc'!A0");
    expect(sanitizeCsvCell("+1+1")).toBe("'+1+1");
    expect(sanitizeCsvCell("-2+3")).toBe("'-2+3");
    expect(sanitizeCsvCell("@SUM(A1:A2)")).toBe("'@SUM(A1:A2)");
    expect(sanitizeCsvCell("\t=1+1")).toBe("'\t=1+1");
    expect(sanitizeCsvCell('   =HYPERLINK("https://evil.test")')).toBe(
      `'   =HYPERLINK("https://evil.test")`,
    );
    expect(sanitizeCsvCell("normal text")).toBe("normal text");
    expect(sanitizeCsvCell("ช่องโหว่ระดับสูง")).toBe("ช่องโหว่ระดับสูง");
    expect(sanitizeCsvCell("null\0byte")).toBe("nullbyte");
  });

  it("formats findings CSV safely without ever emitting restrictedEvidenceEnc ciphertext or plaintext", () => {
    const f = makeSampleFinding({
      title: '=HYPERLINK("http://evil.test","click"), "quoted"',
      restrictedEvidenceEnc: {
        aadSchemaVersion: "v1",
        kekVersion: "local-v1",
        wrappedDek: "SUPER_SECRET_WRAPPED_DEK",
        iv: "iv",
        tag: "tag",
        ciphertext: "SUPER_SECRET_CIPHERTEXT",
      },
    });
    const csv = formatFindingsCsv([f]);
    const lines = csv.split("\r\n");
    expect(lines[0]).toBe(
      "code,title,severity,cvssScore,status,strideCategory,assetId,hasRestrictedEvidence,dueDate,updatedAt",
    );
    expect(lines[1]).toContain(`"'=HYPERLINK(""http://evil.test"",""click""), ""quoted"""`);
    expect(csv).not.toContain("SUPER_SECRET_WRAPPED_DEK");
    expect(csv).not.toContain("SUPER_SECRET_CIPHERTEXT");
    expect(csv).toContain(",true,");
  });

  it("creates and verifies an ECDSA P-256 signed finding report snapshot and detects single-character tampering", () => {
    const { privatePem, publicPem } = generateTestKeyPair();
    const finding = makeSampleFinding({
      restrictedEvidenceEnc: {
        aadSchemaVersion: "v1",
        kekVersion: "local-v1",
        wrappedDek: "SECRET_WRAPPED",
        iv: "iv",
        tag: "tag",
        ciphertext: "SECRET_CT",
      },
    });

    const report = buildSignedFindingReport({
      workspaceId: "ws_alpha",
      exportedByUid: "usr_alpha",
      exportedAt: "2026-12-25T10:00:00.000Z",
      findings: [finding],
      totalCount: 1,
      complete: true,
      signingPrivateKeyPem: privatePem,
    });

    expect(JSON.stringify(report)).not.toContain("SECRET_WRAPPED");
    expect(JSON.stringify(report)).not.toContain("SECRET_CT");
    expect(report.payload.findings[0]?.hasRestrictedEvidence).toBe(true);
    expect(verifySignedFindingReport(report, publicPem)).toBe(true);

    // Tampering any field breaks signature verification
    const tampered = structuredClone(report);
    const firstTampered = tampered.payload.findings[0];
    expect(firstTampered).toBeDefined();
    if (firstTampered) {
      firstTampered.cvssScore = 1.0;
    }
    expect(verifySignedFindingReport(tampered, publicPem)).toBe(false);
  });
});

describe("Slice 3.0 — Domain AuthZ, Workspace Isolation (404 BOLA), PAT Guards & Streaming Body Cap", () => {
  it("enforces indistinguishable 404 NOT_FOUND on missing or cross-workspace resources", () => {
    const owned = { id: "a1", workspaceId: "ws_alpha" };
    expect(assertWorkspaceOwnership(owned, "ws_alpha")).toBe(owned);

    for (const candidate of [null, undefined, { id: "a2", workspaceId: "ws_beta" }]) {
      try {
        assertWorkspaceOwnership(candidate, "ws_alpha");
        expect.unreachable("should throw DomainError 404");
      } catch (err) {
        expect(err).toBeInstanceOf(DomainError);
        expect((err as DomainError).status).toBe(404);
        expect((err as DomainError).code).toBe("NOT_FOUND");
      }
    }
  });

  it("enforces PAT scope gate and blocks PATs from session-only endpoints and /api/auth|settings|admin/*", () => {
    const patActor: DomainActor = {
      kind: "pat",
      uid: "usr_1",
      workspaceId: "ws_1",
      role: "user",
      tokenId: "pat_1",
      scopes: new Set(["assets:read", "findings:read"]),
    };
    const sessionActor: DomainActor = {
      kind: "session",
      uid: "usr_1",
      sid: "sid_1",
      workspaceId: "ws_1",
      role: "user",
      email: "u@example.com",
      displayName: "U",
      sessionVersion: 1,
    };

    expect(() => assertPatScope(patActor, "assets:read")).not.toThrow();
    expect(() => assertPatScope(patActor, "assets:write")).toThrow(DomainError);
    expect(() => assertPatScope(sessionActor, "assets:write")).not.toThrow();

    expect(() => requireSessionOnlyActor(sessionActor)).not.toThrow();
    expect(() => requireSessionOnlyActor(patActor)).toThrow(DomainError);

    // Hard deny list for PAT paths (including traversal & percent-encoding tricks)
    expect(isPatBlockedPath("/api/auth/login")).toBe(true);
    expect(isPatBlockedPath("/api/settings/password")).toBe(true);
    expect(isPatBlockedPath("/api/admin/users")).toBe(true);
    expect(isPatBlockedPath("/api/internal/cron/outbox-sweep")).toBe(true);
    expect(isPatBlockedPath("/api/v1/../auth/me")).toBe(true);
    expect(isPatBlockedPath("/api/v1/%2e%2e/admin/audit")).toBe(true);
    expect(isPatBlockedPath("/api/v1/assets")).toBe(false);
    expect(isPatBlockedPath("/api/v1/findings/find_123")).toBe(false);

    // Reject PAT passed in URL query string (ASVS V4.1)
    expect(hasForbiddenQueryToken(new URL("https://app.test/api/v1/assets?token=sd_live_x"))).toBe(
      true,
    );
    expect(
      hasForbiddenQueryToken(new URL("https://app.test/api/v1/assets?api_key=sd_live_x")),
    ).toBe(true);
    expect(hasForbiddenQueryToken(new URL("https://app.test/api/v1/assets?access_token=abc"))).toBe(
      true,
    );
    expect(hasForbiddenQueryToken(new URL("https://app.test/api/v1/assets?limit=20"))).toBe(false);
  });

  it("enforces streaming request body byte cap even without Content-Length header", async () => {
    const okReq = new NextRequest("https://app.test/api/v1/assets", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "API" }),
    });
    expect(await readBoundedJsonBody(okReq, 1024)).toEqual({ name: "API" });

    // Oversized Content-Length rejected immediately
    const bigHeaderReq = new NextRequest("https://app.test/api/v1/assets", {
      method: "POST",
      headers: { "content-type": "application/json", "content-length": "99999" },
      body: JSON.stringify({ name: "small" }),
    });
    await expect(readBoundedJsonBody(bigHeaderReq, 1024)).rejects.toMatchObject({
      status: 413,
      code: "PAYLOAD_TOO_LARGE",
    });

    // Oversized streamed body (no Content-Length) rejected while reading stream
    const oversizedPayload = JSON.stringify({ pad: "A".repeat(2048) });
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        const bytes = new TextEncoder().encode(oversizedPayload);
        controller.enqueue(bytes.subarray(0, 600));
        controller.enqueue(bytes.subarray(600));
        controller.close();
      },
    });
    const chunkedReq = new NextRequest("https://app.test/api/v1/assets", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: stream,
      duplex: "half",
    } as ConstructorParameters<typeof NextRequest>[1]);
    await expect(readBoundedJsonBody(chunkedReq, 1024)).rejects.toMatchObject({
      status: 413,
      code: "PAYLOAD_TOO_LARGE",
    });

    // Invalid JSON returns 400
    const badJsonReq = new NextRequest("https://app.test/api/v1/assets", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{not-json",
    });
    await expect(readBoundedJsonBody(badJsonReq, 1024)).rejects.toMatchObject({
      status: 400,
      code: "INVALID_JSON",
    });
  });
});
