import fs from "node:fs";
import path from "node:path";
import {
  assertFails,
  initializeTestEnvironment,
  type RulesTestEnvironment,
} from "@firebase/rules-unit-testing";
import { deleteObject, getBytes, ref, uploadString } from "firebase/storage";
import { afterAll, beforeAll, describe, it } from "vitest";

const PROJECT_ID = "sentineldesk-rules-test";
let testEnv: RulesTestEnvironment;

describe("Cloud Storage Security Rules — Deny-All (Global Constraint #2)", () => {
  beforeAll(async () => {
    const rules = fs.readFileSync(path.resolve(process.cwd(), "storage.rules"), "utf8");
    const [host, portStr] = (process.env.FIREBASE_STORAGE_EMULATOR_HOST ?? "127.0.0.1:9199").split(
      ":",
    );
    testEnv = await initializeTestEnvironment({
      projectId: PROJECT_ID,
      storage: {
        host: host ?? "127.0.0.1",
        port: Number(portStr ?? "9199"),
        rules,
      },
    });
  });

  afterAll(async () => {
    await testEnv.cleanup();
  });

  it("denies unauthenticated client uploads, downloads, and deletes", async () => {
    const storage = testEnv.unauthenticatedContext().storage();
    const target = ref(storage, "evidence/public.txt");
    await assertFails(uploadString(target, "attacker payload"));
    await assertFails(getBytes(target));
    await assertFails(deleteObject(target));
  });

  it("denies authenticated regular user and admin-claim client uploads/reads/deletes", async () => {
    const userStorage = testEnv.authenticatedContext("user-alice", { role: "user" }).storage();
    const adminStorage = testEnv
      .authenticatedContext("user-admin", { role: "admin", admin: true })
      .storage();

    for (const storage of [userStorage, adminStorage]) {
      const target = ref(storage, "users/user-alice/avatar.svg");
      await assertFails(uploadString(target, "<svg onload=alert(1)>"));
      await assertFails(getBytes(target));
      await assertFails(deleteObject(target));
    }
  });
});
