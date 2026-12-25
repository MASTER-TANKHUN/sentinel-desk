import { NextResponse } from "next/server";
import { describe, expect, it } from "vitest";
import { applyDeviceCookie, clearAllAuthCookies } from "@/server/auth/cookies";
import { issueDeviceToken, readDeviceId } from "@/server/auth/device";
import { loginWithPassword } from "@/server/auth/login";
import { confirmPasswordReset, requestPasswordReset } from "@/server/auth/password-reset";
import { signupUser, verifyEmailToken } from "@/server/auth/signup";
import { resolveAuthDeps } from "@/server/auth/types";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { createTokenCapture, makeTestRequestMeta } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

const IP_SECRET = "f".repeat(64);
const UA_KEY = Buffer.alloc(32, 0x11);
const EMAIL = "cfo@corp.example";
const PASSWORD = "VaultHarbor#9482!Quartz";
const DAY = 24 * 60 * 60_000;

async function setup() {
  const fake = new FakeFirestore();
  const tokens = createTokenCapture();
  const clock = { ms: Date.UTC(2026, 11, 25, 9) };
  const deps = {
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
  const home = "203.0.113.77";
  await signupUser(
    { email: EMAIL, password: PASSWORD, displayName: "CFO", locale: "en" },
    meta(home),
    deps,
  );
  const verified = await verifyEmailToken(
    { token: tokens.consumeVerifyToken() ?? "", password: PASSWORD },
    meta(home),
    deps,
  );
  if (!verified.ok) throw new Error("setup failed");
  const login = (password: string, ip: string, deviceToken?: string) =>
    loginWithPassword({ email: EMAIL, password, deviceToken }, meta(ip), deps);
  const attack = async () => {
    for (let net = 1; net <= 4; net++) {
      for (let i = 0; i < 5; i++) await login("wrong", `198.51.100.${net}`);
    }
  };
  const deviceKey = resolveAuthDeps(deps).deviceKey;
  return { clock, deps, meta, tokens, home, login, attack, uid: verified.uid, deviceKey };
}

describe("Strangers cannot lock an account's owner out", () => {
  it("lets a browser that signed in before through while the address is under attack", async () => {
    const h = await setup();
    const device = issueDeviceToken(h.uid, h.deviceKey, h.clock.ms);
    await h.attack();
    expect(await h.login(PASSWORD, h.home)).toMatchObject({ status: 429 }); // unknown browser
    expect(await h.login(PASSWORD, h.home, device)).toMatchObject({ ok: true });
  });

  it("does not let someone behind the same NAT spend the owner's attempts", async () => {
    const h = await setup();
    const device = issueDeviceToken(h.uid, h.deviceKey, h.clock.ms);
    for (let i = 0; i < 6; i++) await h.login("wrong", h.home);
    expect(await h.login(PASSWORD, h.home)).toMatchObject({ status: 429 });
    expect(await h.login(PASSWORD, h.home, device)).toMatchObject({ ok: true });
  });

  it("still caps guesses made with a stolen device cookie", async () => {
    const h = await setup();
    const device = issueDeviceToken(h.uid, h.deviceKey, h.clock.ms);
    const codes = [];
    for (let i = 0; i < 7; i++) codes.push(await h.login("wrong", `192.0.2.${i + 1}`, device));
    expect(codes.filter((r) => !r.ok && r.status === 401)).toHaveLength(5);
    expect(codes.at(-1)).toMatchObject({ status: 429 });
  });

  it("gives a locked-out owner on a new device a way back in through the mailbox", async () => {
    const h = await setup();
    await h.attack();
    await requestPasswordReset({ email: EMAIL, locale: "en" }, h.meta(h.home), h.deps);
    const reset = await confirmPasswordReset(
      { token: h.tokens.consumeResetToken() ?? "", newPassword: "Recovered-Vault-2026!x" },
      h.meta(h.home),
      h.deps,
    );
    if (!reset.ok) throw new Error(reset.code);
    expect(await h.login("Recovered-Vault-2026!x", h.home, reset.deviceToken)).toMatchObject({
      ok: true,
    });
  });

  it("ignores forged, foreign and expired device tokens", async () => {
    const h = await setup();
    const now = h.clock.ms;
    const good = issueDeviceToken(h.uid, h.deviceKey, now);
    expect(readDeviceId(good, h.uid, h.deviceKey, now)).toBeTruthy();
    expect(readDeviceId(good, "usr_other", h.deviceKey, now)).toBeNull();
    expect(readDeviceId(good, h.uid, Buffer.alloc(32, 9), now)).toBeNull();
    expect(readDeviceId(`${good.slice(0, -1)}0`, h.uid, h.deviceKey, now)).toSatisfy(
      (id) => id === null || good.endsWith("0"),
    );
    expect(readDeviceId(good, h.uid, h.deviceKey, now + 181 * DAY)).toBeNull();
    for (const junk of [undefined, "", "a.b.c", good.replace(".", "/")]) {
      expect(readDeviceId(junk, h.uid, h.deviceKey, now)).toBeNull();
    }
  });

  it("sets a hardened cookie that logout keeps", () => {
    const res = NextResponse.json({});
    applyDeviceCookie(res, "token", { NODE_ENV: "production" });
    clearAllAuthCookies(res, { NODE_ENV: "production" });
    const cookie = res.headers.getSetCookie().filter((c) => c.startsWith("__Host-sd_device="));
    expect(cookie).toHaveLength(1);
    expect(cookie[0]).toMatch(/^__Host-sd_device=token; Path=\/; .*Max-Age=15552000/);
    expect(cookie[0]).toMatch(/Secure/);
    expect(cookie[0]).toMatch(/HttpOnly/);
    expect(cookie[0]).toMatch(/SameSite=strict/i);
  });
});
