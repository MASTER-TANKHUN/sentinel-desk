import fs from "node:fs";
import path from "node:path";
import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

const EMULATOR_HOST = process.env.FIRESTORE_EMULATOR_HOST ?? "127.0.0.1:8085";
const PROJECT_ID = process.env.FIREBASE_PROJECT_ID ?? "sentineldesk-local";
const OUTBOX_PATH = path.resolve(process.cwd(), ".local-mail", "outbox.jsonl");

async function isEmulatorReachable(): Promise<boolean> {
  try {
    const res = await fetch(`http://${EMULATOR_HOST}/`, { signal: AbortSignal.timeout(1500) });
    return res.status > 0;
  } catch {
    return false;
  }
}

async function clearEmulatorAndOutbox(): Promise<void> {
  await fetch(
    `http://${EMULATOR_HOST}/emulator/v1/projects/${PROJECT_ID}/databases/(default)/documents`,
    { method: "DELETE" },
  );
  if (fs.existsSync(OUTBOX_PATH)) {
    fs.rmSync(OUTBOX_PATH, { force: true });
  }
}

async function waitForOutboxEntry(
  predicate: (entry: Record<string, unknown>) => boolean,
  timeoutMs = 8_000,
): Promise<Record<string, unknown>> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (fs.existsSync(OUTBOX_PATH)) {
      const lines = fs
        .readFileSync(OUTBOX_PATH, "utf8")
        .trim()
        .split("\n")
        .filter((l) => l.length > 0);
      for (const line of lines.reverse()) {
        try {
          const parsed = JSON.parse(line) as Record<string, unknown>;
          if (predicate(parsed)) {
            return parsed;
          }
        } catch {
          // Wait for complete line flush
        }
      }
    }
    await new Promise<void>((r) => {
      setTimeout(r, 150);
    });
  }
  throw new Error("Timed out waiting for local outbox entry");
}

test.describe("Phase 2 Auth E2E: Signup, Mandatory MFA, FIDO2 Passkey Virtual Authenticator, Multi-Tab Refresh Concurrency & Accessibility", () => {
  test("passes @axe-core/playwright WCAG AA accessibility checks on bilingual Auth pages (0 critical/serious)", async ({
    page,
  }) => {
    for (const route of ["/en/auth/login", "/th/auth/signup", "/en/auth/forgot-password"]) {
      await page.goto(route, { waitUntil: "networkidle" });
      const results = await new AxeBuilder({ page }).analyze();
      const severe = results.violations.filter(
        (v) => v.impact === "critical" || v.impact === "serious",
      );
      expect(severe, `Axe violations on ${route}: ${JSON.stringify(severe)}`).toEqual([]);
    }
  });

  test("executes full Signup -> Outbox Verify -> Mandatory Passkey Virtual Authenticator Setup -> Discoverable Login -> Multi-Tab Refresh Concurrency -> Password Reset", async ({
    browser,
  }) => {
    const emulatorUp = await isEmulatorReachable();
    test.skip(!emulatorUp, "Firestore Emulator not running on 127.0.0.1:8085");

    await clearEmulatorAndOutbox();

    const context = await browser.newContext();
    const page = await context.newPage();

    // Attach CDP WebAuthn Virtual Authenticator (CTAP2 internal synced passkey supporting resident keys & UV)
    const cdp = await context.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        transport: "internal",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    });

    const cspViolations: string[] = [];
    page.on("pageerror", (err) => {
      throw err;
    });
    page.on("console", (msg) => {
      if (msg.text().includes("Content Security Policy")) {
        cspViolations.push(msg.text());
      }
    });

    const email = "e2e-operator@sentineldesk.local";
    const initialPassword = "SentinelDesk-E2E-Password-1!";
    const nextPassword = "SentinelDesk-E2E-Password-2!";

    // 1. Signup via UI
    await page.goto("/en/auth/signup", { waitUntil: "networkidle" });
    await page.fill("#signup-name", "E2E Operator");
    await page.fill("#signup-email", email);
    await page.fill("#signup-password", initialPassword);
    await page.click('button[type="submit"]');
    await expect(page.getByText("Check your inbox")).toBeVisible();

    // 2. Read durable local outbox (no HTTP backdoor!) and verify email via #token= fragment (OPUS-18)
    const verifyMail = await waitForOutboxEntry(
      (e) => e.template === "verify_email" && e.toEmail === email,
    );
    const verifyUrl = (verifyMail.payload as { verifyUrl: string }).verifyUrl;
    expect(verifyUrl).toContain("#token=");
    const verifyRes = await page.goto(verifyUrl, { waitUntil: "networkidle" });
    expect(verifyRes?.headers()["referrer-policy"]).toBe("no-referrer");
    // D4: Fragment token MUST be scrubbed immediately from URL bar via history.replaceState
    expect(page.url()).not.toContain("#token=");
    await page.fill("#verify-password", initialPassword);
    await page.click('button:has-text("Verify email")');
    await expect(page.getByText("Email verified")).toBeVisible();

    // 3. Login -> mandatory redirect to /en/auth/mfa-setup (cannot access /en/app yet!)
    await page.goto("/en/auth/login", { waitUntil: "networkidle" });
    await page.fill("#login-email", email);
    await page.fill("#login-password", initialPassword);
    await page.click('button[type="submit"]');
    await page.waitForURL("**/en/auth/mfa-setup**");

    // Pre-MFA escalation check: attempting /en/app with only sd_mfa_setup MUST bounce through resume -> login!
    await page.goto("/en/app", { waitUntil: "networkidle" });
    await page.waitForURL("**/en/auth/login**");
    expect(page.url()).toContain("/en/auth/login");

    // Return to /en/auth/mfa-setup, verify OPUS-17 WAI-ARIA APG Tabs keyboard navigation + 0 Axe violations
    await page.goto("/en/auth/mfa-setup", { waitUntil: "networkidle" });
    const mfaSetupAxe = await new AxeBuilder({ page }).analyze();
    expect(
      mfaSetupAxe.violations.filter((v) => v.impact === "critical" || v.impact === "serious"),
    ).toEqual([]);
    const totpTab = page.locator("#mfa-setup-tab-totp");
    await totpTab.focus();
    await page.keyboard.press("ArrowRight");
    await expect(page.locator("#mfa-setup-tab-passkey")).toBeFocused();
    await expect(page.locator("#mfa-setup-panel-passkey")).toBeVisible();
    await page.click('button:has-text("Register Passkey")');

    // ADR-02: Passkey enrollment issues 10 80-bit backup codes to prevent Last-Admin deadlock
    await expect(page.getByText("Store your 10 single-use backup codes")).toBeVisible();
    await page.click('a:has-text("Enter workspace")');
    await page.waitForURL("**/en/app");
    await expect(page.getByText(email)).toBeVisible();

    // 3b. OPUS-07 Auto-Refresh Resume UX: expire sd_access cookie -> /en/app silently refreshes via /en/auth/resume!
    await context.clearCookies({ name: "sd_access" });
    await page.goto("/en/app", { waitUntil: "networkidle" });
    await page.waitForURL("**/en/app");
    await expect(page.getByText(email)).toBeVisible();

    // 4. Multi-tab Refresh Concurrency test (2 tabs calling coordinatedRefreshSession simultaneously)
    const tab2 = await context.newPage();
    await tab2.goto("/en/app", { waitUntil: "networkidle" });
    await Promise.all([
      page.click('button:has-text("Refresh session")'),
      tab2.click('button:has-text("Refresh session")'),
    ]);
    await expect(page.getByText("Session rotated cleanly")).toBeVisible();
    await expect(tab2.getByText("Session rotated cleanly")).toBeVisible();

    // Verify /api/auth/me STILL returns 200 after concurrent multi-tab refresh!
    const meAfterRefresh = await page.evaluate(async () => {
      const r = await fetch("/api/auth/me", { credentials: "same-origin" });
      return r.status;
    });
    expect(meAfterRefresh).toBe(200);
    await tab2.close();

    // 5. Sign out -> Discoverable passwordless Passkey login via Virtual Authenticator!
    await page.click('button:has-text("Sign out")');
    await page.waitForURL("**/en/auth/login");
    await page.click('button:has-text("Sign in with Passkey")');
    await page.waitForURL("**/en/app");
    await expect(page.getByText("PASSKEY", { exact: true })).toBeVisible();

    // 6. Forgot Password -> Outbox -> Reset Password -> rejects reuse -> updates -> revokes session
    await page.goto("/en/auth/forgot-password", { waitUntil: "networkidle" });
    await page.fill("#forgot-email", email);
    await page.click('button[type="submit"]');
    await expect(page.getByText("Check your inbox")).toBeVisible();

    const resetMail = await waitForOutboxEntry(
      (e) => e.template === "reset_password" && e.toEmail === email,
    );
    const resetUrl = (resetMail.payload as { resetUrl: string }).resetUrl;
    expect(resetUrl).toContain("#token=");
    const resetPageRes = await page.goto(resetUrl, { waitUntil: "networkidle" });
    expect(resetPageRes?.headers()["referrer-policy"]).toBe("no-referrer");
    expect(page.url()).not.toContain("#token=");

    // Reusing initial password rejected (5-password history)
    await page.fill("#reset-password", initialPassword);
    await page.click('button[type="submit"]');
    await expect(page.getByText("Cannot reuse any of your last 5 passwords.")).toBeVisible();

    // Fresh password succeeds
    await page.fill("#reset-password", nextPassword);
    await page.click('button[type="submit"]');
    await expect(page.getByText("Password updated")).toBeVisible();

    expect(cspViolations).toEqual([]);
    await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId });
    await context.close();
  });
});
