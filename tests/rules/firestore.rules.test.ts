import fs from "node:fs";
import path from "node:path";
import {
  assertFails,
  initializeTestEnvironment,
  type RulesTestEnvironment,
} from "@firebase/rules-unit-testing";
import { collection, deleteDoc, doc, getDoc, getDocs, setDoc, updateDoc } from "firebase/firestore";
import { afterAll, beforeAll, beforeEach, describe, it } from "vitest";

const PROJECT_ID = "sentineldesk-rules-test";
const COLLECTIONS = [
  "users",
  "email_index",
  "passkeys",
  "workspaces",
  "sessions",
  "auth_tokens",
  "email_outbox",
  "mfa_challenges",
  "login_throttle",
  "assets",
  "findings",
  "remediations",
  "checklists",
  "api_tokens",
  "audit_logs",
  "audit_heads",
  "audit_checkpoints",
] as const;

let testEnv: RulesTestEnvironment;

describe("Firestore Security Rules — Zero-Client-DB Deny-All (Global Constraint #2)", () => {
  beforeAll(async () => {
    const rules = fs.readFileSync(path.resolve(process.cwd(), "firestore.rules"), "utf8");
    const [host, portStr] = (process.env.FIRESTORE_EMULATOR_HOST ?? "127.0.0.1:8085").split(":");
    testEnv = await initializeTestEnvironment({
      projectId: PROJECT_ID,
      firestore: {
        host: host ?? "127.0.0.1",
        port: Number(portStr ?? "8085"),
        rules,
      },
    });
  });

  beforeEach(async () => {
    await testEnv.clearFirestore();
    await testEnv.withSecurityRulesDisabled(async (ctx) => {
      const db = ctx.firestore();
      for (const col of COLLECTIONS) {
        await setDoc(doc(db, col, "seed-doc-1"), { seeded: true, ownerId: "user-alice" });
        await setDoc(doc(db, col, "seed-doc-1", "nested_items", "sub-1"), { secret: true });
      }
    });
  });

  afterAll(async () => {
    await testEnv.cleanup();
  });

  it("denies unauthenticated client get, list, create, update, delete, and subcollection access", async () => {
    const anonDb = testEnv.unauthenticatedContext().firestore();
    for (const col of COLLECTIONS) {
      await assertFails(getDoc(doc(anonDb, col, "seed-doc-1")));
      await assertFails(getDocs(collection(anonDb, col)));
      await assertFails(setDoc(doc(anonDb, col, "attacker-doc"), { hacked: true }));
      await assertFails(updateDoc(doc(anonDb, col, "seed-doc-1"), { hacked: true }));
      await assertFails(deleteDoc(doc(anonDb, col, "seed-doc-1")));
      await assertFails(getDoc(doc(anonDb, col, "seed-doc-1", "nested_items", "sub-1")));
      await assertFails(
        setDoc(doc(anonDb, col, "seed-doc-1", "nested_items", "sub-2"), { hacked: true }),
      );
    }
  });

  it("denies authenticated regular user client access across all collections and subcollections", async () => {
    const aliceDb = testEnv.authenticatedContext("user-alice", { role: "user" }).firestore();
    for (const col of COLLECTIONS) {
      await assertFails(getDoc(doc(aliceDb, col, "seed-doc-1")));
      await assertFails(getDocs(collection(aliceDb, col)));
      await assertFails(setDoc(doc(aliceDb, col, "alice-new"), { ownerId: "user-alice" }));
      await assertFails(updateDoc(doc(aliceDb, col, "seed-doc-1"), { title: "edited" }));
      await assertFails(deleteDoc(doc(aliceDb, col, "seed-doc-1")));
      await assertFails(getDoc(doc(aliceDb, col, "seed-doc-1", "nested_items", "sub-1")));
    }
  });

  it("denies client SDK access even with admin custom claims (Admin SDK server-only)", async () => {
    const adminClientDb = testEnv
      .authenticatedContext("user-admin", { role: "admin", admin: true })
      .firestore();
    for (const col of COLLECTIONS) {
      await assertFails(getDoc(doc(adminClientDb, col, "seed-doc-1")));
      await assertFails(getDocs(collection(adminClientDb, col)));
      await assertFails(setDoc(doc(adminClientDb, col, "admin-client-write"), { ok: true }));
      await assertFails(updateDoc(doc(adminClientDb, col, "seed-doc-1"), { role: "admin" }));
      await assertFails(deleteDoc(doc(adminClientDb, col, "seed-doc-1")));
      await assertFails(getDoc(doc(adminClientDb, col, "seed-doc-1", "nested_items", "sub-1")));
    }
  });
});
