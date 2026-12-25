import { describe, expect, it, vi } from "vitest";
import {
  createApiToken,
  listApiTokens,
  revokeApiToken,
  verifyBearerPat,
} from "@/server/domain/api-tokens";
import { createAsset } from "@/server/domain/assets";
import {
  createChecklist,
  getChecklist,
  listChecklists,
  updateChecklistItem,
} from "@/server/domain/checklists";
import { createFinding } from "@/server/domain/findings";
import {
  createRemediation,
  getRemediation,
  listRemediations,
  updateRemediation,
} from "@/server/domain/remediations";
import type { DomainActor } from "@/server/domain/types";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { makeTestRequestMeta } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

const META_OPTS = {
  ipHmacSecretHex: "55".repeat(32),
  uaKey: Buffer.from("66".repeat(32), "hex"),
};
const makeMeta = () => makeTestRequestMeta(META_OPTS);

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

describe("Slice 3.3 — Remediations, Checklists & Scoped PATs DAL", () => {
  it("enforces cross-workspace findingId guard, remediation FSM, and checklist optional assetId guard", async () => {
    const fake = new FakeFirestore({ retryTransactionsOnce: true });
    const db = fake.asFirestore();
    const deps = {
      db,
      kms: new LocalKmsProvider({ masterKeyHex: "aa".repeat(32), hkdfSaltHex: "bb".repeat(32) }),
      rateLimiter: new LocalSlidingWindowRateLimiter(),
      scheduleAuditDrain: vi.fn(),
    };

    const alice = { actor: makeSession("usr_alice", "ws_alice"), reqMeta: makeMeta() };
    const bob = { actor: makeSession("usr_bob", "ws_bob"), reqMeta: makeMeta() };

    const aliceAsset = await createAsset(
      alice,
      {
        name: "Alice App",
        targetHost: "app.alice.test",
        assetType: "web_app",
        environment: "production",
        criticality: "high",
        exposure: "internet",
        description: "",
      },
      deps,
    );
    const bobAsset = await createAsset(
      bob,
      {
        name: "Bob App",
        targetHost: "app.bob.test",
        assetType: "web_app",
        environment: "production",
        criticality: "high",
        exposure: "internet",
        description: "",
      },
      deps,
    );
    const aliceFinding = await createFinding(
      alice,
      {
        assetId: aliceAsset.id,
        title: "Missing HSTS",
        strideCategory: "information_disclosure",
        severity: "medium",
        cvssScore: 5.3,
        pocMarkdown: "poc",
        remediationSummary: "",
      },
      deps,
    );

    // Cross-workspace findingId on Remediation MUST fail with 404
    await expect(
      createRemediation(
        bob,
        {
          findingId: aliceFinding.id,
          title: "Cross-tenant remediation",
          notes: "",
          priority: "p1",
        },
        deps,
      ),
    ).rejects.toMatchObject({ status: 404, code: "NOT_FOUND" });

    // Valid remediation CRUD + FSM
    const rem = await createRemediation(
      alice,
      {
        findingId: aliceFinding.id,
        title: "Enable HSTS preload header",
        notes: "Add max-age=63072000",
        priority: "p1",
        dueDate: "2026-12-31",
      },
      deps,
    );
    expect(rem.status).toBe("open");
    expect((await getRemediation(alice, rem.id, deps)).id).toBe(rem.id);
    await expect(getRemediation(bob, rem.id, deps)).rejects.toMatchObject({
      status: 404,
      code: "NOT_FOUND",
    });

    // Cannot skip open -> verified
    await expect(
      updateRemediation(alice, rem.id, { status: "verified" }, deps),
    ).rejects.toMatchObject({ status: 400, code: "INVALID_STATUS_TRANSITION" });

    const inProg = await updateRemediation(alice, rem.id, { status: "in_progress" }, deps);
    const completed = await updateRemediation(alice, inProg.id, { status: "completed" }, deps);
    const verified = await updateRemediation(alice, completed.id, { status: "verified" }, deps);
    expect(verified.status).toBe("verified");
    expect(verified.verifiedAt).toBeTruthy();

    const byFinding = await listRemediations(
      alice,
      { findingId: aliceFinding.id, limit: 10 },
      deps,
    );
    expect(byFinding.items.map((r) => r.id)).toEqual([rem.id]);

    // Checklist: cross-workspace assetId MUST fail with 404
    await expect(
      createChecklist(
        alice,
        {
          assetId: bobAsset.id,
          title: "Forged asset link",
          standard: "ASVS-5.0",
          items: [{ id: "v8.1", title: "AuthZ", status: "pending" }],
        },
        deps,
      ),
    ).rejects.toMatchObject({ status: 404, code: "NOT_FOUND" });

    // Duplicate item IDs rejected
    await expect(
      createChecklist(
        alice,
        {
          assetId: aliceAsset.id,
          title: "Dup IDs",
          standard: "ASVS-5.0",
          items: [
            { id: "v8.1", title: "One", status: "pending" },
            { id: "v8.1", title: "Two", status: "pending" },
          ],
        },
        deps,
      ),
    ).rejects.toMatchObject({ status: 400, code: "DUPLICATE_ITEM_ID" });

    // Valid checklist + item status update
    const chk = await createChecklist(
      alice,
      {
        assetId: aliceAsset.id,
        title: "OWASP ASVS 5.0 V8 Verification",
        standard: "ASVS-5.0",
        items: [
          { id: "v8.1", title: "Enforce workspace isolation", status: "pending" },
          { id: "v8.2", title: "Deny-by-default rules", status: "pass" },
        ],
      },
      deps,
    );
    expect((await getChecklist(alice, chk.id, deps)).items).toHaveLength(2);
    await expect(getChecklist(bob, chk.id, deps)).rejects.toMatchObject({
      status: 404,
      code: "NOT_FOUND",
    });

    const updatedChk = await updateChecklistItem(
      alice,
      chk.id,
      { itemId: "v8.1", status: "pass", notes: "Verified via emulator" },
      deps,
    );
    expect(updatedChk.items.find((i) => i.id === "v8.1")?.status).toBe("pass");
    expect((await listChecklists(alice, { limit: 10 }, deps)).items.map((c) => c.id)).toEqual([
      chk.id,
    ]);
  });

  it("issues SHA-256-hashed Scoped PATs (session-only), verifies active owner + rate limit, and blocks revoked/expired/suspended tokens", async () => {
    const fake = new FakeFirestore({ retryTransactionsOnce: true });
    const db = fake.asFirestore();
    let nowMs = Date.parse("2026-12-25T12:00:00.000Z");
    const rateLimiter = new LocalSlidingWindowRateLimiter({ now: () => nowMs });
    const drained: string[] = [];
    const deps = {
      db,
      rateLimiter,
      now: () => new Date(nowMs),
      scheduleAuditDrain: (id: string) => drained.push(id),
    };

    // Seed active user doc for owner check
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

    const { token, rawToken } = await createApiToken(
      alice,
      { name: "CI Triage Bot", scopes: ["assets:read", "findings:read"], expiresInDays: 7 },
      deps,
    );

    expect(rawToken.startsWith("sd_live_")).toBe(true);
    expect(token.prefix).toBe(rawToken.slice(0, 16));
    expect("tokenHash" in token).toBe(false);
    // Raw token MUST NEVER be stored in Firestore
    const storedTokenJson = JSON.stringify(
      Array.from(fake.store.get("api_tokens")?.values() ?? []),
    );
    expect(storedTokenJson).not.toContain(rawToken);

    // List hides tokenHash and rawToken
    const listed = await listApiTokens(alice, deps);
    expect(listed).toHaveLength(1);
    expect("tokenHash" in (listed[0] ?? {})).toBe(false);

    // Verify valid Bearer PAT
    const patActor = await verifyBearerPat(rawToken, makeMeta(), deps);
    expect(patActor.kind).toBe("pat");
    expect(patActor.workspaceId).toBe("ws_alice");
    expect(patActor.scopes.has("findings:read")).toBe(true);
    expect(patActor.scopes.has("findings:write")).toBe(false);

    // PATs CANNOT mint, list, or revoke PATs (session-only)
    const patCtx = { actor: patActor, reqMeta: makeMeta() };
    await expect(
      createApiToken(
        patCtx,
        { name: "Self-mint", scopes: ["assets:read"], expiresInDays: 7 },
        deps,
      ),
    ).rejects.toMatchObject({ status: 403, code: "SESSION_REQUIRED" });
    await expect(listApiTokens(patCtx, deps)).rejects.toMatchObject({
      status: 403,
      code: "SESSION_REQUIRED",
    });
    await expect(revokeApiToken(patCtx, token.id, deps)).rejects.toMatchObject({
      status: 403,
      code: "SESSION_REQUIRED",
    });

    // Suspended user invalidates PAT immediately
    await db.collection("users").doc("usr_alice").update({ status: "suspended" });
    await expect(verifyBearerPat(rawToken, makeMeta(), deps)).rejects.toMatchObject({
      status: 401,
      code: "INVALID_API_TOKEN",
    });
    await db.collection("users").doc("usr_alice").update({ status: "active" });

    // Cross-workspace revoke fails with 404
    await expect(revokeApiToken(bob, token.id, deps)).rejects.toMatchObject({
      status: 404,
      code: "NOT_FOUND",
    });

    // Owner revokes PAT -> immediate 401
    await revokeApiToken(alice, token.id, deps);
    await expect(verifyBearerPat(rawToken, makeMeta(), deps)).rejects.toMatchObject({
      status: 401,
      code: "INVALID_API_TOKEN",
    });

    // Expired PAT fails with 401
    const shortLived = await createApiToken(
      alice,
      { name: "Short", scopes: ["assets:read"], expiresInDays: 1 },
      deps,
    );
    nowMs += 2 * 24 * 60 * 60_000;
    await expect(verifyBearerPat(shortLived.rawToken, makeMeta(), deps)).rejects.toMatchObject({
      status: 401,
      code: "INVALID_API_TOKEN",
    });
  });
});
