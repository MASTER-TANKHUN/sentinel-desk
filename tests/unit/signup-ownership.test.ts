import { describe, expect, it } from "vitest";
import { loginWithPassword } from "@/server/auth/login";
import { signupUser, verifyEmailToken } from "@/server/auth/signup";
import type { AuthServiceDeps } from "@/server/auth/types";
import { renderAuthEmailTemplate, sweepPendingOutbox } from "@/server/mail/outbox";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { createTokenCapture, makeTestRequestMeta } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

const IP_SECRET = "f".repeat(64);
const UA_KEY = Buffer.alloc(32, 0x11);
const EMAIL = "ciso@victim-corp.example";
const ATTACKER_PW = "Attacker-Owned-Vault-71!";
const OWNER_PW = "Owners-Real-Secret-93?";

function setup() {
  const fake = new FakeFirestore();
  const tokens = createTokenCapture();
  const clock = { ms: Date.UTC(2026, 11, 25, 9) };
  const sent: Array<{ toEmail: string; text: string; html: string }> = [];
  const deps: AuthServiceDeps = {
    db: fake.asFirestore(),
    kms: new LocalKmsProvider({
      masterKeyHex: "a".repeat(64),
      hkdfSaltHex: "b".repeat(64),
      env: { NODE_ENV: "test" },
    }),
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
  const meta = (ip: string) =>
    makeTestRequestMeta({ ip, ipHmacSecretHex: IP_SECRET, uaKey: UA_KEY });
  const signup = (password: string, ip: string, displayName = "CISO") =>
    signupUser({ email: EMAIL, password, displayName, locale: "en" }, meta(ip), deps);
  const login = (password: string) =>
    loginWithPassword({ email: EMAIL, password }, meta("203.0.113.5"), deps);
  const deliver = () =>
    sweepPendingOutbox({
      db: deps.db,
      kms: deps.kms,
      fromEmail: "security@sentineldesk.example",
      now: () => clock.ms,
      transport: { send: async (m) => void sent.push(m) },
    });
  return { fake, tokens, clock, deps, meta, signup, login, deliver, sent };
}

describe("Signup ownership: the mailbox link never activates a password the owner did not choose", () => {
  it("keeps a pre-registered attacker password dead even when the owner opens the attacker's link", async () => {
    const h = setup();
    await h.signup(ATTACKER_PW, "198.51.100.66");
    const token = h.tokens.consumeVerifyToken() ?? "";

    expect(
      await verifyEmailToken({ token, password: OWNER_PW }, h.meta("203.0.113.5"), h.deps),
    ).toEqual({ ok: false, status: 400, code: "VERIFY_PASSWORD_MISMATCH" });
    expect(await h.login(ATTACKER_PW)).toMatchObject({ ok: false, code: "INVALID_CREDENTIALS" });
  });

  it("lets the owner's own signup win over an earlier pending one and sends them their own mail", async () => {
    const h = setup();
    await h.signup(ATTACKER_PW, "198.51.100.66");
    const attackerLink = h.tokens.consumeVerifyToken() ?? "";
    const own = await h.signup(OWNER_PW, "203.0.113.5", "Real CISO");
    expect(own.ok && Boolean(own.outboxId)).toBe(true);
    expect(h.fake.store.get("users")?.size).toBe(1);

    // Either mail works, but only together with the owner's password
    expect(
      await verifyEmailToken(
        { token: attackerLink, password: ATTACKER_PW },
        h.meta("198.51.100.66"),
        h.deps,
      ),
    ).toMatchObject({ code: "VERIFY_PASSWORD_MISMATCH" });
    const ownLink = h.tokens.consumeVerifyToken() ?? "";
    expect(
      (
        await verifyEmailToken(
          { token: ownLink, password: OWNER_PW },
          h.meta("203.0.113.5"),
          h.deps,
        )
      ).ok,
    ).toBe(true);
    expect(await h.login(ATTACKER_PW)).toMatchObject({ ok: false });
    expect(await h.login(OWNER_PW)).toMatchObject({ ok: true, nextStep: "mfa_setup" });
  });

  it("never lets a repeated signup touch a verified account", async () => {
    const h = setup();
    await h.signup(OWNER_PW, "203.0.113.5");
    const token = h.tokens.consumeVerifyToken() ?? "";
    await verifyEmailToken({ token, password: OWNER_PW }, h.meta("203.0.113.5"), h.deps);

    expect(await h.signup(ATTACKER_PW, "198.51.100.66")).toEqual({
      ok: true,
      code: "CHECK_YOUR_EMAIL",
      outboxId: null,
    });
    expect(await h.login(ATTACKER_PW)).toMatchObject({ ok: false });
    expect(await h.login(OWNER_PW)).toMatchObject({ ok: true });
  });

  it("does not let a repeated signup replace a suspended pending account", async () => {
    const h = setup();
    await h.signup(ATTACKER_PW, "198.51.100.66");
    const [uid, user] = [...(h.fake.store.get("users")?.entries() ?? [])][0] ?? [];
    h.fake.store.get("users")?.set(String(uid), { ...user, status: "suspended" });
    expect(await h.signup(OWNER_PW, "203.0.113.5")).toMatchObject({ ok: true, outboxId: null });
    expect(h.fake.store.get("users")?.size).toBe(1);
  });

  it("caps verification mail per mailbox without changing the public answer", async () => {
    const h = setup();
    const results = [];
    for (let i = 0; i < 5; i++) {
      results.push(await h.signup(ATTACKER_PW, `198.51.100.${i + 1}`));
    }
    expect(results.every((r) => r.ok && r.code === "CHECK_YOUR_EMAIL")).toBe(true);
    await h.deliver();
    expect(h.sent).toHaveLength(3);
  });

  it("sends no registrant-supplied text to an unproven mailbox and stores names without control characters", async () => {
    const h = setup();
    await h.signup(ATTACKER_PW, "198.51.100.66", "Pay now\nhttps://evil.example/x \u202Etxt");
    await h.deliver();
    expect(h.sent[0]?.toEmail).toBe(EMAIL);
    expect(`${h.sent[0]?.text}${h.sent[0]?.html}`).not.toContain("evil.example");
    const user = [...(h.fake.store.get("users")?.values() ?? [])][0];
    expect(String(user?.displayName)).not.toMatch(/\p{Cc}|\p{Cf}/u);
    for (const locale of ["en", "th"] as const) {
      const mail = renderAuthEmailTemplate("verify_email", locale, { displayName: "evil.example" });
      expect(mail.text + mail.html).not.toContain("evil.example");
    }
  });
});
