import { describe, expect, it, vi } from "vitest";
import {
  archiveAsset,
  createAsset,
  getAsset,
  listAssets,
  updateAsset,
} from "@/server/domain/assets";
import { type DomainActor, DomainError } from "@/server/domain/types";
import { makeTestRequestMeta } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

const TEST_META_OPTS = {
  ipHmacSecretHex: "11".repeat(32),
  uaKey: Buffer.from("22".repeat(32), "hex"),
};
const makeMeta = () => makeTestRequestMeta(TEST_META_OPTS);

function makeSessionActor(uid: string, workspaceId: string): DomainActor {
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

function makePatActor(
  uid: string,
  workspaceId: string,
  scopes: Array<"assets:read" | "assets:write">,
): DomainActor {
  return {
    kind: "pat",
    uid,
    workspaceId,
    role: "user",
    tokenId: "pat_1",
    scopes: new Set(scopes),
  };
}

describe("Slice 3.1 — Assets DAL (Workspace Isolation, Anti-SSRF, Cursor Pagination & Audit Outbox)", () => {
  it("creates, reads, lists with cursor pagination, updates, and archives assets atomically with audit_outbox", async () => {
    const fake = new FakeFirestore({ retryTransactionsOnce: true });
    const db = fake.asFirestore();
    const drained: string[] = [];
    let tick = Date.parse("2026-12-25T10:00:00.000Z");
    const deps = {
      db,
      now: () => {
        tick += 1_000;
        return new Date(tick);
      },
      scheduleAuditDrain: vi.fn((id: string) => drained.push(id)),
    };

    const alice = { actor: makeSessionActor("usr_alice", "ws_alice"), reqMeta: makeMeta() };
    const bob = { actor: makeSessionActor("usr_bob", "ws_bob"), reqMeta: makeMeta() };

    const a1 = await createAsset(
      alice,
      {
        name: "Public API Gateway",
        targetHost: "https://api.alice.example",
        assetType: "api",
        environment: "production",
        criticality: "critical",
        exposure: "internet",
        description: "Primary ingress",
      },
      deps,
    );
    const a2 = await createAsset(
      alice,
      {
        name: "Internal Billing Service",
        targetHost: "billing.internal.corp",
        assetType: "infrastructure",
        environment: "internal",
        criticality: "high",
        exposure: "internal",
        description: "",
      },
      deps,
    );
    const a3 = await createAsset(
      alice,
      {
        name: "Mobile iOS App",
        targetHost: "ios.alice.example",
        assetType: "mobile",
        environment: "production",
        criticality: "medium",
        exposure: "internet",
        description: "",
      },
      deps,
    );
    const bobAsset = await createAsset(
      bob,
      {
        name: "Bob Secret Asset",
        targetHost: "secret.bob.internal",
        assetType: "api",
        environment: "production",
        criticality: "critical",
        exposure: "restricted",
        description: "",
      },
      deps,
    );

    expect(a1.workspaceId).toBe("ws_alice");
    expect(a1.archived).toBe(false);
    expect(drained.length).toBe(4);
    expect(fake.store.get("audit_outbox")?.size).toBe(4);

    // Same-workspace read works; foreign-workspace BOLA returns indistinguishable 404
    expect((await getAsset(alice, a1.id, deps)).name).toBe("Public API Gateway");
    await expect(getAsset(alice, bobAsset.id, deps)).rejects.toMatchObject({
      status: 404,
      code: "NOT_FOUND",
    });
    await expect(getAsset(alice, "asset_nonexistent_id", deps)).rejects.toMatchObject({
      status: 404,
      code: "NOT_FOUND",
    });

    // Cursor pagination (newest first: a3, a2, a1) never leaks Bob's asset
    const page1 = await listAssets(alice, { limit: 2 }, deps);
    expect(page1.items.map((x) => x.id)).toEqual([a3.id, a2.id]);
    expect(page1.nextCursor).toBeTruthy();

    const page2 = await listAssets(
      alice,
      { limit: 2, cursor: page1.nextCursor ?? undefined },
      deps,
    );
    expect(page2.items.map((x) => x.id)).toEqual([a1.id]);
    expect(page2.nextCursor).toBeNull();

    // Cross-workspace cursor injection rejected with 400 INVALID_CURSOR
    const forgedCursor = Buffer.from(JSON.stringify({ id: bobAsset.id }), "utf8").toString(
      "base64url",
    );
    await expect(
      listAssets(alice, { limit: 10, cursor: forgedCursor }, deps),
    ).rejects.toMatchObject({
      status: 400,
      code: "INVALID_CURSOR",
    });

    // Update & BOLA rejection on update/archive
    const updated = await updateAsset(
      alice,
      a1.id,
      { criticality: "high", description: "Hardened gateway" },
      deps,
    );
    expect(updated.criticality).toBe("high");
    expect(updated.description).toBe("Hardened gateway");

    await expect(updateAsset(bob, a1.id, { name: "Hijacked" }, deps)).rejects.toMatchObject({
      status: 404,
      code: "NOT_FOUND",
    });
    await expect(archiveAsset(bob, a1.id, deps)).rejects.toMatchObject({
      status: 404,
      code: "NOT_FOUND",
    });

    // Archive excludes asset from active list
    const archived = await archiveAsset(alice, a2.id, deps);
    expect(archived.archived).toBe(true);
    const activeOnly = await listAssets(alice, { limit: 10 }, deps);
    expect(activeOnly.items.map((x) => x.id)).toEqual([a3.id, a1.id]);

    const archivedOnly = await listAssets(alice, { limit: 10, archived: true }, deps);
    expect(archivedOnly.items.map((x) => x.id)).toEqual([a2.id]);
  });

  it("enforces PAT scopes (assets:read vs assets:write) strictly inside DAL", async () => {
    const fake = new FakeFirestore();
    const deps = { db: fake.asFirestore(), scheduleAuditDrain: vi.fn() };
    const readPat = {
      actor: makePatActor("usr_alice", "ws_alice", ["assets:read"]),
      reqMeta: makeMeta(),
    };
    const writePat = {
      actor: makePatActor("usr_alice", "ws_alice", ["assets:write"]),
      reqMeta: makeMeta(),
    };

    await expect(
      createAsset(
        readPat,
        {
          name: "Denied",
          targetHost: "denied.example",
          assetType: "api",
          environment: "production",
          criticality: "low",
          exposure: "internal",
          description: "",
        },
        deps,
      ),
    ).rejects.toThrow(DomainError);

    const created = await createAsset(
      writePat,
      {
        name: "Created via PAT",
        targetHost: "pat.example",
        assetType: "api",
        environment: "staging",
        criticality: "medium",
        exposure: "internal",
        description: "",
      },
      deps,
    );

    expect((await getAsset(readPat, created.id, deps)).id).toBe(created.id);
    await expect(listAssets(writePat, { limit: 10 }, deps)).rejects.toMatchObject({
      status: 403,
      code: "INSUFFICIENT_SCOPE",
    });
  });
});
