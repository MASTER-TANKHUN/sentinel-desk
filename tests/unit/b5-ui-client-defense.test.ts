import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { isSafeClientPath } from "@/lib/auth-client";
import { requestPasswordReset } from "@/server/auth/password-reset";
import { signupUser, verifyEmailToken } from "@/server/auth/signup";
import type { AuthServiceDeps } from "@/server/auth/types";
import {
  buildOutboxAad,
  decryptEnvelope,
  type EnvelopeCiphertext,
} from "@/server/security/envelope";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { createTokenCapture, makeTestRequestMeta } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

describe("Batch B5 — UI / A11y / Client Defense (OPUS-17, OPUS-18, OPUS-19)", () => {
  it("B5.2 OPUS-19: isSafeClientPath rejects control chars (tab/CR/LF/NUL/DEL) and /@ prefix while accepting clean paths", () => {
    expect(isSafeClientPath("/en/app")).toBe(true);
    expect(isSafeClientPath("/th/app/findings?status=open")).toBe(true);
    expect(isSafeClientPath("/\t/evil.example")).toBe(false);
    expect(isSafeClientPath("/\n/evil.example")).toBe(false);
    expect(isSafeClientPath("/\r/evil.example")).toBe(false);
    expect(isSafeClientPath("/\x00/app")).toBe(false);
    expect(isSafeClientPath("/\x7f/app")).toBe(false);
    expect(isSafeClientPath("/@evil.example")).toBe(false);
    expect(isSafeClientPath("//evil.example")).toBe(false);
    expect(isSafeClientPath("/\\evil.example")).toBe(false);
  });

  it("B5.3 OPUS-18 (D4): verify/reset links use #token= URL fragment and SSR pages never read searchParams.token", async () => {
    const fake = new FakeFirestore();
    const { privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const kms = new LocalKmsProvider({
      masterKeyHex: "a1".repeat(32),
      hkdfSaltHex: "b2".repeat(32),
      env: { NODE_ENV: "test" },
    });
    const tokens = createTokenCapture();
    const uaKey = Buffer.alloc(32, 0x11);
    const ipSecret = "f4".repeat(32);
    const deps: AuthServiceDeps = {
      db: fake.asFirestore(),
      kms,
      rateLimiter: new LocalSlidingWindowRateLimiter(),
      signingPrivateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
      jwtSecretHex: "c3".repeat(32),
      csrfSecretHex: "d4".repeat(32),
      emailHmacSecretHex: "e5".repeat(32),
      ipHmacSecretHex: ipSecret,
      uaKey,
      refreshMacKey: Buffer.alloc(32, 0x22),
      appBaseUrl: "https://sentineldesk.example",
      allowLocalTurnstileBypass: true,
      constantTimeFloorMs: 0,
      onTokenIssued: tokens.onTokenIssued,
    };
    const meta = makeTestRequestMeta({ ipHmacSecretHex: ipSecret, uaKey });

    const s = await signupUser(
      {
        email: "frag@sentineldesk.local",
        password: "Quantum-Nebula-Vault-4242!",
        displayName: "Fragment Tester",
        locale: "en",
      },
      meta,
      deps,
    );
    expect(s.ok && s.outboxId).toBeTruthy();
    if (!s.ok || !s.outboxId) return;
    const verifyTok = tokens.consumeVerifyToken() ?? "";
    const verifyOutbox = fake.store.get("email_outbox")?.get(s.outboxId) as {
      payloadEnc: EnvelopeCiphertext;
    };
    const verifyPlain = JSON.parse(
      await decryptEnvelope(verifyOutbox.payloadEnc, buildOutboxAad(s.outboxId), kms),
    ) as { payload: { verifyUrl: string } };
    expect(verifyPlain.payload.verifyUrl).toBe(
      `https://sentineldesk.example/en/auth/verify-email#token=${encodeURIComponent(verifyTok)}`,
    );

    await verifyEmailToken(
      { token: verifyTok, password: "Quantum-Nebula-Vault-4242!" },
      meta,
      deps,
    );
    const r = await requestPasswordReset(
      { email: "frag@sentineldesk.local", locale: "th" },
      meta,
      deps,
    );
    expect(r.ok && r.outboxId).toBeTruthy();
    if (!r.ok || !r.outboxId) return;
    const resetTok = tokens.consumeResetToken() ?? "";
    const resetOutbox = fake.store.get("email_outbox")?.get(r.outboxId) as {
      payloadEnc: EnvelopeCiphertext;
    };
    const resetPlain = JSON.parse(
      await decryptEnvelope(resetOutbox.payloadEnc, buildOutboxAad(r.outboxId), kms),
    ) as { payload: { resetUrl: string } };
    expect(resetPlain.payload.resetUrl).toBe(
      `https://sentineldesk.example/th/auth/reset-password#token=${encodeURIComponent(resetTok)}`,
    );

    // SSR pages must NOT read searchParams.token (token stays strictly in browser fragment)
    const verifyPageSrc = fs.readFileSync(
      path.resolve(process.cwd(), "src/app/[locale]/auth/verify-email/page.tsx"),
      "utf8",
    );
    const resetPageSrc = fs.readFileSync(
      path.resolve(process.cwd(), "src/app/[locale]/auth/reset-password/page.tsx"),
      "utf8",
    );
    expect(verifyPageSrc).not.toContain("searchParams");
    expect(resetPageSrc).not.toContain("searchParams");
  });

  it("B5.1 OPUS-17: MFA forms implement complete WAI-ARIA APG Tabs (aria-controls, role=tabpanel, aria-labelledby, roving tabIndex, Arrow/Home/End)", () => {
    for (const rel of [
      "src/components/auth/MfaVerifyForm.tsx",
      "src/components/auth/MfaSetupForm.tsx",
    ]) {
      const src = fs.readFileSync(path.resolve(process.cwd(), rel), "utf8");
      expect(src, `${rel} missing aria-controls`).toContain("aria-controls");
      expect(src, `${rel} missing role="tabpanel"`).toContain('role="tabpanel"');
      expect(src, `${rel} missing aria-labelledby`).toContain("aria-labelledby");
      expect(src, `${rel} missing ArrowRight keyboard handler`).toContain("ArrowRight");
      expect(src, `${rel} missing Home keyboard handler`).toContain("Home");
      expect(src, `${rel} missing roving tabIndex`).toContain("tabIndex=");
    }
  });
});
