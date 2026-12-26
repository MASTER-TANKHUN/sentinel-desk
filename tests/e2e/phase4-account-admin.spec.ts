import fs from "node:fs";
import path from "node:path";
import AxeBuilder from "@axe-core/playwright";
import { type Browser, type BrowserContext, expect, type Page, test } from "@playwright/test";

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
          // Wait for flush
        }
      }
    }
    await new Promise<void>((r) => {
      setTimeout(r, 150);
    });
  }
  throw new Error("Timed out waiting for local outbox entry");
}

async function promoteUserToAdminInEmulator(email: string): Promise<void> {
  const listRes = await fetch(
    `http://${EMULATOR_HOST}/v1/projects/${PROJECT_ID}/databases/(default)/documents/users`,
    { headers: { Authorization: "Bearer owner" } },
  );
  const body = (await listRes.json()) as {
    documents?: Array<{ name: string; fields?: { email?: { stringValue?: string } } }>;
  };
  const target = (body.documents ?? []).find((d) => d.fields?.email?.stringValue === email);
  if (!target) {
    throw new Error(`Could not find user ${email} in Firestore emulator`);
  }
  const patchRes = await fetch(
    `http://${EMULATOR_HOST}/v1/${target.name}?updateMask.fieldPaths=role`,
    {
      method: "PATCH",
      headers: {
        Authorization: "Bearer owner",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ fields: { role: { stringValue: "admin" } } }),
    },
  );
  if (!patchRes.ok) {
    throw new Error(`Failed to promote ${email} to admin: ${patchRes.status}`);
  }
}

async function onboardUserWithPasskey(
  browser: Browser,
  email: string,
  displayName: string,
  password: string,
): Promise<{ context: BrowserContext; page: Page }> {
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.addInitScript(() => {
    window.addEventListener("securitypolicyviolation", (event) => {
      (window as unknown as { __csp?: string[] }).__csp =
        (window as unknown as { __csp?: string[] }).__csp ?? [];
      (window as unknown as { __csp: string[] }).__csp.push(event.violatedDirective);
    });
  });

  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });

  await page.goto("/en/auth/signup", { waitUntil: "networkidle" });
  await page.fill("#signup-name", displayName);
  await page.fill("#signup-email", email);
  await page.fill("#signup-password", password);
  await page.click('button[type="submit"]');
  await expect(page.getByText("Check your inbox")).toBeVisible();

  const mail = await waitForOutboxEntry(
    (e) => e.template === "verify_email" && e.toEmail === email,
  );
  const verifyUrl = (mail.payload as { verifyUrl: string }).verifyUrl;
  await page.goto(verifyUrl, { waitUntil: "networkidle" });
  await page.fill("#verify-password", password);
  await page.click('button:has-text("Verify email")');
  await expect(page.getByText("Email verified")).toBeVisible();

  await page.goto("/en/auth/login", { waitUntil: "networkidle" });
  await page.fill("#login-email", email);
  await page.fill("#login-password", password);
  await page.click('button[type="submit"]');
  await page.waitForURL("**/en/auth/mfa-setup");

  await page.click("#mfa-setup-tab-passkey");
  await page.click('button:has-text("Register Passkey")');
  await expect(page.getByText("Store your 10 single-use backup codes")).toBeVisible();
  await page.click('a:has-text("Enter workspace")');
  await page.waitForURL("**/en/app");

  return { context, page };
}

async function assertCleanAxe(page: Page, route: string): Promise<void> {
  await page.goto(route, { waitUntil: "networkidle" });
  const axe = await new AxeBuilder({ page }).analyze();
  const severe = axe.violations.filter((v) => v.impact === "critical" || v.impact === "serious");
  expect(severe, `Axe violations on ${route}: ${JSON.stringify(severe)}`).toEqual([]);
}

test.describe("Phase 4 E2E: Profile, Change-Email, Security Settings, PDPA Delete, Super-Admin RBAC & Audit Console", () => {
  test("verifies Modules 8, 9 & 11 end-to-end with zero Axe critical/serious or CSP violations", async ({
    browser,
  }) => {
    const reachable = await isEmulatorReachable();
    test.skip(!reachable, `Firestore Emulator is not running at ${EMULATOR_HOST}`);
    await clearEmulatorAndOutbox();

    const ts = Date.now();
    const aliceEmail = `alice-p4-${ts}@sentineldesk.test`;
    const aliceNewEmail = `alice-p4-new-${ts}@sentineldesk.test`;
    const bobEmail = `bob-p4-${ts}@sentineldesk.test`;
    const pw = "VaultHarbor#9482!Quartz";
    const newPw = "GraniteShield#6143!Lotus";

    const alice = await onboardUserWithPasskey(browser, aliceEmail, "Alice Operator", pw);
    const bob = await onboardUserWithPasskey(browser, bobEmail, "Bob Operator", pw);

    try {
      // 1. Axe WCAG AA on bilingual Profile & Settings + Non-Admin 403 Admin view
      for (const route of [
        "/en/app/profile",
        "/th/app/profile",
        "/en/app/settings",
        "/th/app/settings",
        "/en/admin",
      ]) {
        await assertCleanAxe(alice.page, route);
      }

      // Non-admin visiting /en/admin sees 403 Forbidden screen & API returns 403
      await alice.page.goto("/en/admin", { waitUntil: "networkidle" });
      await expect(alice.page.getByText("Administrator access denied")).toBeVisible();
      const nonAdminApiStatus = await alice.page.evaluate(async () => {
        const res = await fetch("/api/admin/users", { credentials: "same-origin" });
        return res.status;
      });
      expect(nonAdminApiStatus).toBe(403);

      // 2. Module 8: Update Profile (Thai grapheme displayName + Forest preset)
      await alice.page.goto("/en/app/profile", { waitUntil: "networkidle" });
      await alice.page.getByLabel("Display name").fill("ณิชา กีรติ");
      await alice.page.getByLabel("Role / title").fill("Principal AppSec");
      await alice.page.getByRole("button", { name: "Forest" }).click();
      await alice.page.getByRole("button", { name: "Save profile" }).click();
      await expect(alice.page.getByText("Profile updated.")).toBeVisible();

      // Request Change-Email -> confirm via #token= link + password
      await alice.page.getByLabel("New email address").fill(aliceNewEmail);
      await alice.page.getByLabel("Current password").fill(pw);
      await alice.page.getByRole("button", { name: "Send confirmation link" }).click();
      await expect(alice.page.getByText("confirmation link valid for 30 minutes")).toBeVisible();

      const changeMail = await waitForOutboxEntry(
        (e) => e.template === "change_email_confirm" && e.toEmail === aliceNewEmail,
      );
      expect(JSON.stringify(changeMail.payload)).not.toContain("ณิชา");
      const confirmUrl = (changeMail.payload as { confirmUrl: string }).confirmUrl;

      await alice.page.goto(confirmUrl, { waitUntil: "networkidle" });
      await alice.page.fill("#confirm-email-password", pw);
      await alice.page.getByRole("button", { name: "Confirm new email" }).click();
      await expect(alice.page.getByText("Email address updated")).toBeVisible();

      // Re-sign in with new email via Passkey
      await alice.page.goto("/en/auth/login", { waitUntil: "networkidle" });
      await alice.page.getByRole("button", { name: "Sign in with Passkey" }).click();
      await alice.page.waitForURL("**/en/app");

      // 3. Module 9: Inline Step-Up (Passkey), Backup Code Regen, Password Change & Personal Audit
      await alice.page.goto("/en/app/settings", { waitUntil: "networkidle" });
      await alice.page.getByRole("button", { name: "Verify with Passkey" }).click();
      await expect(alice.page.getByText("Step-up active")).toBeVisible();

      await alice.page.getByRole("button", { name: "Regenerate 10 backup codes" }).click();
      await expect(alice.page.getByText("Store your new 80-bit backup codes")).toBeVisible();
      await alice.page.getByRole("button", { name: "Dismiss codes" }).click();

      await alice.page.getByLabel("Current password", { exact: true }).first().fill(pw);
      await alice.page.getByLabel("New password", { exact: true }).fill(newPw);
      await alice.page.getByLabel("Confirm new password", { exact: true }).fill(newPw);
      await alice.page.getByRole("button", { name: "Update password" }).click();
      await expect(
        alice.page.getByText("Password updated. Other devices and prior API tokens"),
      ).toBeVisible();

      // 4. Module 11: Promote Alice to Super-Admin in Emulator, re-auth via Passkey, inspect /admin & /admin/audit
      await promoteUserToAdminInEmulator(aliceNewEmail);
      await alice.page.getByRole("button", { name: "Sign out", exact: true }).click();
      await alice.page.waitForURL("**/en/auth/login");
      await alice.page.getByRole("button", { name: "Sign in with Passkey" }).click();
      await alice.page.waitForURL("**/en/app");

      // Admin nav link is visible for Admin
      await expect(alice.page.getByRole("link", { name: "Admin Console" })).toBeVisible();

      for (const adminRoute of ["/en/admin", "/en/admin/audit", "/th/admin/audit"]) {
        await assertCleanAxe(alice.page, adminRoute);
      }

      // Admin suspends Bob on /en/admin
      await alice.page.goto("/en/admin", { waitUntil: "networkidle" });
      const bobRow = alice.page.locator("tr", { hasText: bobEmail });
      await expect(bobRow).toBeVisible();
      await bobRow.getByRole("button", { name: "Suspend", exact: true }).click();
      await expect(alice.page.getByText("Account updated and recorded")).toBeVisible();
      await bobRow.getByRole("button", { name: "Unsuspend", exact: true }).click();
      await expect(bobRow.getByText("active", { exact: true })).toBeVisible();

      // Admin runs live 16-shard ECDSA verification + checkpoint on /en/admin/audit
      await alice.page.goto("/en/admin/audit", { waitUntil: "networkidle" });
      await alice.page.getByRole("button", { name: "Verify all 16 shards (ECDSA)" }).click();
      await expect(alice.page.getByText(/All 16 audit shards verified cleanly/)).toBeVisible();

      // A log too large for one request: the console keeps going and claims nothing before the last run
      const sentTokens: Array<string | undefined> = [];
      await alice.page.route("**/api/admin/audit/verify", async (route) => {
        const body = route.request().postDataJSON() as { resumeToken?: string } | null;
        sentTokens.push(body?.resumeToken);
        if (sentTokens.length === 2) {
          await expect(alice.page.getByText(/Not complete yet: 500 entries/)).toBeVisible();
          await expect(alice.page.getByText(/verified cleanly/)).toHaveCount(0);
        }
        const complete = sentTokens.length === 3;
        await route.fulfill({
          json: {
            ok: true,
            verification: {
              valid: complete,
              complete,
              totalChecked: sentTokens.length * 500,
              failedShards: [],
              ...(complete ? {} : { resumeToken: `t${sentTokens.length}` }),
            },
          },
        });
      });
      await alice.page.getByRole("button", { name: "Verify all 16 shards (ECDSA)" }).click();
      await expect(alice.page.getByText(/verified cleanly \(1500 entries/)).toBeVisible();
      await expect(alice.page.getByText(/Not complete yet/)).toHaveCount(0);
      expect(sentTokens).toEqual([undefined, "t1", "t2"]);
      await alice.page.unroute("**/api/admin/audit/verify");

      await alice.page.getByRole("button", { name: "Create signed checkpoint" }).click();
      await expect(alice.page.getByText("Operation completed and audited.")).toBeVisible();

      // 5. Module 9 PDPA Account Deletion for Bob (re-login Bob after admin suspend/unsuspend bumped sessionVersion)
      await bob.page.goto("/en/auth/login", { waitUntil: "networkidle" });
      await bob.page.getByRole("button", { name: "Sign in with Passkey" }).click();
      await bob.page.waitForURL("**/en/app");
      await bob.page.goto("/en/app/settings", { waitUntil: "networkidle" });
      await bob.page.getByLabel("Current password").last().fill(pw);
      await bob.page.getByLabel("Type DELETE to confirm").fill("DELETE");
      await bob.page.getByRole("button", { name: "Permanently delete account" }).click();
      await bob.page.waitForURL("**/en/auth/login");

      // Zero CSP violations on Alice's pages
      const cspViolations = await alice.page.evaluate(
        () => (window as unknown as { __csp?: string[] }).__csp ?? [],
      );
      expect(cspViolations).toEqual([]);
    } finally {
      await alice.context.close();
      await bob.context.close();
    }
  });
});
