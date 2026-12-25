import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { createAsset } from "@/server/domain/assets";
import {
  createFinding,
  getFinding,
  transitionFindingStatus,
  updateFinding,
} from "@/server/domain/findings";
import { ALLOWED_FINDING_TRANSITIONS } from "@/server/domain/schemas";
import { type DomainActor, DomainError, type FindingStatus } from "@/server/domain/types";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { makeTestRequestMeta } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

const META_OPTS = {
  ipHmacSecretHex: "33".repeat(32),
  uaKey: Buffer.from("44".repeat(32), "hex"),
};

interface ModelFinding {
  id: string;
  workspaceId: "ws_a" | "ws_b";
  status: FindingStatus;
  version: number;
  remediationSummary: string;
  hasRestrictedEvidence: boolean;
}

interface ModelState {
  assets: Record<"ws_a" | "ws_b", string>;
  findings: ModelFinding[];
}

interface RealSystem {
  fake: FakeFirestore;
  deps: {
    db: ReturnType<FakeFirestore["asFirestore"]>;
    kms: LocalKmsProvider;
    rateLimiter: LocalSlidingWindowRateLimiter;
    scheduleAuditDrain: (id: string) => void;
  };
  actors: Record<"ws_a" | "ws_b", DomainActor>;
}

const ALL_STATUSES: FindingStatus[] = [
  "open",
  "triaged",
  "in_remediation",
  "mitigated",
  "verified",
];

describe("Stage 3.5 Light DST — Finding FSM, Optimistic Locking & Cross-Workspace BOLA Invariants", () => {
  it("preserves FSM transition legality, monotonic version, and cross-workspace 404 isolation across randomized operation traces", async () => {
    const wsArb = fc.constantFrom<"ws_a" | "ws_b">("ws_a", "ws_b");
    const statusArb = fc.constantFrom<FindingStatus>(...ALL_STATUSES);

    const createCmdArb = fc
      .record({
        callerWs: wsArb,
        targetAssetWs: wsArb,
        hasEvidence: fc.boolean(),
      })
      .map(
        ({ callerWs, targetAssetWs, hasEvidence }): fc.AsyncCommand<ModelState, RealSystem> => ({
          check: (m) => m.findings.length < 6,
          run: async (m, r) => {
            const ctx = { actor: r.actors[callerWs], reqMeta: makeTestRequestMeta(META_OPTS) };
            const assetId = m.assets[targetAssetWs];
            if (callerWs !== targetAssetWs) {
              await expect(
                createFinding(
                  ctx,
                  {
                    assetId,
                    title: "Cross-workspace probe",
                    strideCategory: "tampering",
                    severity: "high",
                    cvssScore: 7.2,
                    pocMarkdown: "poc",
                    restrictedEvidence: hasEvidence ? "secret" : null,
                    remediationSummary: "",
                  },
                  r.deps,
                ),
              ).rejects.toMatchObject({ status: 404, code: "NOT_FOUND" });
              return;
            }
            const created = await createFinding(
              ctx,
              {
                assetId,
                title: `Finding ${m.findings.length + 1}`,
                strideCategory: "elevation_of_privilege",
                severity: "high",
                cvssScore: 8.0,
                pocMarkdown: "poc",
                restrictedEvidence: hasEvidence ? "secret-evidence" : null,
                remediationSummary: "",
              },
              r.deps,
            );
            expect(created.status).toBe("open");
            expect(created.version).toBe(1);
            expect(created.hasRestrictedEvidence).toBe(hasEvidence);
            m.findings.push({
              id: created.id,
              workspaceId: callerWs,
              status: "open",
              version: 1,
              remediationSummary: "",
              hasRestrictedEvidence: hasEvidence,
            });
          },
          toString: () => `CreateFinding(${callerWs}->${targetAssetWs}, ev=${hasEvidence})`,
        }),
      );

    const transitionCmdArb = fc
      .record({
        idx: fc.integer({ min: 0, max: 5 }),
        callerWs: wsArb,
        toStatus: statusArb,
        versionDelta: fc.constantFrom(-1, 0, 1),
        summary: fc.constantFrom("", "Applied fix in DAL"),
      })
      .map(
        ({
          idx,
          callerWs,
          toStatus,
          versionDelta,
          summary,
        }): fc.AsyncCommand<ModelState, RealSystem> => ({
          check: (m) => m.findings.length > 0,
          run: async (m, r) => {
            const target = m.findings[idx % m.findings.length];
            if (!target) return;
            const ctx = { actor: r.actors[callerWs], reqMeta: makeTestRequestMeta(META_OPTS) };
            const expectedVersion = Math.max(1, target.version + versionDelta);

            const runCall = () =>
              transitionFindingStatus(
                ctx,
                target.id,
                {
                  toStatus,
                  expectedVersion,
                  ...(summary ? { remediationSummary: summary } : {}),
                },
                r.deps,
              );

            if (callerWs !== target.workspaceId) {
              await expect(runCall()).rejects.toMatchObject({ status: 404, code: "NOT_FOUND" });
              return;
            }

            if (expectedVersion !== target.version) {
              await expect(runCall()).rejects.toMatchObject({
                status: 409,
                code: "VERSION_CONFLICT",
              });
              return;
            }

            const effectiveSummary = summary || target.remediationSummary;
            const edgeAllowed = ALLOWED_FINDING_TRANSITIONS[target.status].includes(toStatus);
            const summaryOk =
              (toStatus !== "mitigated" && toStatus !== "verified") ||
              effectiveSummary.trim().length > 0;

            if (!edgeAllowed) {
              await expect(runCall()).rejects.toThrow(DomainError);
              // Verify DB state did NOT mutate on rejected transition
              const checkDoc = await getFinding(ctx, target.id, r.deps);
              expect(checkDoc.status).toBe(target.status);
              expect(checkDoc.version).toBe(target.version);
              return;
            }

            if (!summaryOk) {
              await expect(runCall()).rejects.toMatchObject({
                status: 400,
                code: "REMEDIATION_SUMMARY_REQUIRED",
              });
              return;
            }

            const next = await runCall();
            target.status = toStatus;
            target.version += 1;
            target.remediationSummary = effectiveSummary;
            expect(next.status).toBe(target.status);
            expect(next.version).toBe(target.version);
          },
          toString: () =>
            `Transition(idx=${idx}, caller=${callerWs}, to=${toStatus}, dVer=${versionDelta})`,
        }),
      );

    const updateCmdArb = fc
      .record({
        idx: fc.integer({ min: 0, max: 5 }),
        callerWs: wsArb,
        newTitle: fc.constantFrom("Updated title A", "Updated title B"),
      })
      .map(
        ({ idx, callerWs, newTitle }): fc.AsyncCommand<ModelState, RealSystem> => ({
          check: (m) => m.findings.length > 0,
          run: async (m, r) => {
            const target = m.findings[idx % m.findings.length];
            if (!target) return;
            const ctx = { actor: r.actors[callerWs], reqMeta: makeTestRequestMeta(META_OPTS) };

            if (callerWs !== target.workspaceId) {
              await expect(
                updateFinding(ctx, target.id, { title: newTitle }, r.deps),
              ).rejects.toMatchObject({ status: 404, code: "NOT_FOUND" });
              return;
            }
            if (target.status === "verified") {
              await expect(
                updateFinding(
                  ctx,
                  target.id,
                  { title: newTitle, expectedVersion: target.version },
                  r.deps,
                ),
              ).rejects.toMatchObject({ status: 409, code: "FINDING_ALREADY_VERIFIED" });
              return;
            }
            const updated = await updateFinding(
              ctx,
              target.id,
              { title: newTitle, expectedVersion: target.version },
              r.deps,
            );
            target.version += 1;
            expect(updated.version).toBe(target.version);
            expect(updated.status).toBe(target.status);
            expect(updated.title).toBe(newTitle);
          },
          toString: () => `Update(idx=${idx}, caller=${callerWs})`,
        }),
      );

    const commandsArb = fc.commands([createCmdArb, transitionCmdArb, updateCmdArb], {
      maxCommands: 25,
    });

    await fc.assert(
      fc.asyncProperty(commandsArb, async (cmds) => {
        const fake = new FakeFirestore({ retryTransactionsOnce: true });
        const deps = {
          db: fake.asFirestore(),
          kms: new LocalKmsProvider({
            masterKeyHex: "ee".repeat(32),
            hkdfSaltHex: "ff".repeat(32),
          }),
          rateLimiter: new LocalSlidingWindowRateLimiter(),
          scheduleAuditDrain: () => {},
        };
        const actors: Record<"ws_a" | "ws_b", DomainActor> = {
          ws_a: {
            kind: "session",
            uid: "usr_a",
            sid: "sid_a",
            workspaceId: "ws_a",
            role: "user",
            email: "a@example.com",
            displayName: "A",
            sessionVersion: 1,
          },
          ws_b: {
            kind: "session",
            uid: "usr_b",
            sid: "sid_b",
            workspaceId: "ws_b",
            role: "user",
            email: "b@example.com",
            displayName: "B",
            sessionVersion: 1,
          },
        };

        const assetA = await createAsset(
          { actor: actors.ws_a, reqMeta: makeTestRequestMeta(META_OPTS) },
          {
            name: "Asset A",
            targetHost: "a.example",
            assetType: "api",
            environment: "production",
            criticality: "high",
            exposure: "internet",
            description: "",
          },
          deps,
        );
        const assetB = await createAsset(
          { actor: actors.ws_b, reqMeta: makeTestRequestMeta(META_OPTS) },
          {
            name: "Asset B",
            targetHost: "b.example",
            assetType: "api",
            environment: "production",
            criticality: "high",
            exposure: "internal",
            description: "",
          },
          deps,
        );

        const model: ModelState = {
          assets: { ws_a: assetA.id, ws_b: assetB.id },
          findings: [],
        };
        const real: RealSystem = { fake, deps, actors };
        await fc.asyncModelRun(() => ({ model, real }), cmds);
      }),
      { numRuns: 30 },
    );
  });
});
