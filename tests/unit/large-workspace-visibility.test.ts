import crypto from "node:crypto";
import { describe, expect, it } from "vitest";
import type { VerifiedSession } from "@/server/auth/session";
import { loadWorkspaceDashboard } from "@/server/domain/dashboard";
import { verifySignedFindingReport } from "@/server/domain/export";
import { exportWorkspaceFindings, listFindings, MAX_EXPORT_BYTES } from "@/server/domain/findings";
import { buildRscReadContext, loadListPage } from "@/server/domain/page-session";
import type { FindingDoc } from "@/server/domain/types";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { FakeFirestore } from "../helpers/fake-firestore";

const WS = "ws_1";
const SESSION = {
  uid: "usr_1",
  sid: "sid_1",
  role: "user",
  defaultWorkspaceId: WS,
  mfaMethod: "totp",
  sessionVersion: 1,
  uaHash: "a".repeat(64),
} as VerifiedSession;

async function setup(noise: number, pocMarkdown = "") {
  const fake = new FakeFirestore();
  const db = fake.asFirestore();
  const add = (i: number, extra: Partial<FindingDoc> = {}) => {
    const at = new Date(Date.UTC(2026, 11, 1) + i * 1_000).toISOString();
    const doc: FindingDoc = {
      id: `find_${String(i).padStart(5, "0")}`,
      workspaceId: WS,
      ownerId: "usr_1",
      assetId: "asset_1",
      code: `SD-${i}`,
      title: `noise ${i}`,
      strideCategory: "tampering",
      severity: "low",
      cvssScore: 1,
      status: "open",
      version: 1,
      pocMarkdown,
      restrictedEvidenceEnc: null,
      remediationSummary: "",
      dueDate: null,
      createdAt: at,
      updatedAt: at,
      ...extra,
    };
    return db
      .collection("findings")
      .doc(doc.id)
      .set({ ...doc });
  };
  await add(0, { severity: "critical", dueDate: "2026-12-05", title: "OVERDUE" });
  for (let i = 1; i <= noise; i++) await add(i);
  const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const deps = {
    db,
    rateLimiter: new LocalSlidingWindowRateLimiter(),
    signingPrivateKeyPem: ec.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
  const publicPem = ec.publicKey.export({ type: "spki", format: "pem" }).toString();
  return { db, deps, publicPem, ctx: buildRscReadContext(SESSION) };
}

describe("The oldest open critical stays visible as the workspace grows", () => {
  it("counts everything on the dashboard and lists the nearest SLA whatever its age", async () => {
    const h = await setup(600);
    const data = await loadWorkspaceDashboard(SESSION, h.db);
    expect(data.openFindingCount).toBe(601);
    expect(data.findingCountsBySeverity).toEqual({ critical: 1, high: 0, medium: 0, low: 600 });
    expect(data.upcomingSlaFindings.map((f) => f.title)).toEqual(["OVERDUE"]);
    expect(data.recentFindings).toHaveLength(6);
  });

  it("keeps a session alert on the dashboard after ordinary activity", async () => {
    const h = await setup(0);
    const log = (i: number, eventType: string) =>
      h.db
        .collection("audit_logs")
        .doc(`s1_${i}`)
        .set({
          actorUid: "usr_1",
          eventType,
          createdAt: new Date(Date.now() - 60_000 + i).toISOString(),
        });
    await log(0, "auth.refresh.replay_detected");
    for (let i = 1; i <= 50; i++) await log(i, "asset.created");
    expect((await loadWorkspaceDashboard(SESSION, h.db)).securityPosture.uaAlertCount).toBe(1);
  });

  it("reaches every finding by following the list pages and survives a stale cursor", async () => {
    const h = await setup(130);
    const seen = new Set<string>();
    let cursor: string | undefined;
    do {
      const page = await loadListPage(cursor, (c) =>
        listFindings(h.ctx, { status: "open", limit: 50, cursor: c }, h.deps),
      );
      for (const f of page.items) seen.add(f.id);
      cursor = page.nextCursor ?? undefined;
    } while (cursor);
    expect(seen.size).toBe(131);

    const stale = await loadListPage("not-a-cursor", (c) =>
      listFindings(h.ctx, { limit: 50, cursor: c }, h.deps),
    );
    expect(stale.items).toHaveLength(50);
  });
});

describe("A signed export says whether it is complete", () => {
  it("contains every finding past the old 500 cut-off", async () => {
    const h = await setup(520);
    const res = await exportWorkspaceFindings(h.ctx, "json", h.deps);
    if (res.format !== "json") throw new Error("format");
    expect(res.report.payload).toMatchObject({ count: 521, totalCount: 521, complete: true });
    expect(res.report.payload.findings.some((f) => f.title === "OVERDUE")).toBe(true);
    expect(verifySignedFindingReport(res.report, h.publicPem)).toBe(true);
  });

  it("signs complete=false instead of hiding what did not fit", async () => {
    const perFinding = 32_000;
    const h = await setup(Math.ceil(MAX_EXPORT_BYTES / perFinding) + 5, "x".repeat(perFinding));
    const res = await exportWorkspaceFindings(h.ctx, "json", h.deps);
    if (res.format !== "json") throw new Error("format");
    expect(res.complete).toBe(false);
    expect(res.count).toBeLessThan(res.totalCount);
    const forged = structuredClone(res.report);
    forged.payload.complete = true;
    expect(verifySignedFindingReport(res.report, h.publicPem)).toBe(true);
    expect(verifySignedFindingReport(forged, h.publicPem)).toBe(false);
  });
});
