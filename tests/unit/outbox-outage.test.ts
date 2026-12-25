import { describe, expect, it } from "vitest";
import {
  type AuthEmailTemplate,
  enqueuePreparedEmailInTransaction,
  OUTBOX_RETRY_WINDOW_MS,
  prepareEncryptedEmail,
  sweepPendingOutbox,
} from "@/server/mail/outbox";
import { LocalKmsProvider } from "@/server/security/kms";
import { FakeFirestore } from "../helpers/fake-firestore";

const MINUTE = 60_000;
const START = Date.UTC(2026, 11, 25, 10);

function setup() {
  const fake = new FakeFirestore();
  const db = fake.asFirestore();
  const kms = new LocalKmsProvider({
    masterKeyHex: "a".repeat(64),
    hkdfSaltHex: "b".repeat(64),
    env: { NODE_ENV: "test" },
  });
  const state = { now: START, down: true, sends: 0, sent: [] as string[] };
  const enqueue = async (template: AuthEmailTemplate, toEmail = `${template}@example.com`) => {
    const prepared = await prepareEncryptedEmail(kms, {
      toEmail,
      template,
      locale: "en",
      payload: {
        displayName: "Ops",
        verifyUrl: "https://x.example/v",
        resetUrl: "https://x.example/r",
      },
    });
    return db.runTransaction(async (tx) =>
      enqueuePreparedEmailInTransaction(tx, db, prepared, state.now),
    );
  };
  const sweep = () =>
    sweepPendingOutbox({
      db,
      kms,
      fromEmail: "security@example.com",
      now: () => state.now,
      transport: {
        send: async (m) => {
          state.sends += 1;
          if (state.down) throw new Error("503 from provider");
          state.sent.push(m.template);
        },
      },
    });
  /** vercel.json runs the sweep every 5 minutes */
  const runCronFor = async (ms: number) => {
    for (const end = state.now + ms; state.now < end; ) {
      state.now += 5 * MINUTE;
      await sweep();
    }
  };
  const row = (id: string) => fake.store.get("email_outbox")?.get(id);
  return { state, enqueue, sweep, runCronFor, row };
}

describe("Mail outbox during a provider outage", () => {
  it("delivers security alerts and verify links after a 6-hour outage", async () => {
    const h = setup();
    await h.enqueue("password_changed_alert");
    await h.enqueue("verify_email");
    await h.sweep();
    await h.runCronFor(6 * 60 * MINUTE);
    expect(h.state.sent).toEqual([]);

    h.state.down = false;
    await h.runCronFor(6 * 60 * MINUTE);
    expect(h.state.sent.sort()).toEqual(["password_changed_alert", "verify_email"]);
  });

  it("backs off instead of hammering a provider that is down", async () => {
    const h = setup();
    await h.enqueue("password_changed_alert");
    await h.sweep();
    await h.runCronFor(24 * 60 * MINUTE);
    expect(h.state.sends).toBeLessThanOrEqual(14); // every sweep would be 289
  });

  it("stops at the end of each template's useful life and scrubs the payload", async () => {
    const h = setup();
    const reset = await h.enqueue("reset_password");
    const alert = await h.enqueue("mfa_changed_alert");
    await h.runCronFor(OUTBOX_RETRY_WINDOW_MS.reset_password);
    expect(h.row(reset)).toMatchObject({ status: "dead_letter", payloadEnc: null });
    expect(h.row(alert)?.status).toBe("failed");
    await h.runCronFor(OUTBOX_RETRY_WINDOW_MS.mfa_changed_alert);
    expect(h.row(alert)).toMatchObject({ status: "dead_letter", payloadEnc: null });
  });

  it("is not starved by rows that are still backing off", async () => {
    const h = setup();
    for (let i = 0; i < 30; i++) {
      await h.enqueue("mfa_locked_alert", `old${i}@example.com`);
    }
    await h.runCronFor(20 * MINUTE);
    h.state.down = false;
    await h.enqueue("verify_email");
    h.state.sent.length = 0;
    await h.sweep();
    expect(h.state.sent).toContain("verify_email");
  });
});
