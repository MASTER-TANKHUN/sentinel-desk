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

async function onboardUserWithPasskey(
  browser: Browser,
  email: string,
  displayName: string,
  password: string,
): Promise<{ context: BrowserContext; page: Page; cspViolations: string[] }> {
  const context = await browser.newContext();
  const page = await context.newPage();
  const cspViolations: string[] = [];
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

  return { context, page, cspViolations };
}

test.describe("Phase 3 Core Domain E2E: Assets, Findings FSM, Safe Markdown, KMS Reveal, PATs, Cross-Workspace BOLA 404 & Accessibility", () => {
  test("verifies end-to-end Modules 4-7, XSS/tracking-pixel defense, masked KMS reveal, Scoped PAT boundaries, Bob cross-tenant 404 BOLA, and Axe WCAG AA", async ({
    browser,
    baseURL,
  }) => {
    const reachable = await isEmulatorReachable();
    test.skip(!reachable, `Firestore Emulator is not running at ${EMULATOR_HOST}`);
    await clearEmulatorAndOutbox();

    const aliceEmail = `alice-${Date.now()}@sentineldesk.test`;
    const bobEmail = `bob-${Date.now()}@sentineldesk.test`;
    const pw = "VaultHarbor#9482!Quartz";

    const alice = await onboardUserWithPasskey(browser, aliceEmail, "Alice Operator", pw);
    const bob = await onboardUserWithPasskey(browser, bobEmail, "Bob Attacker", pw);

    try {
      // 1. Axe WCAG AA check on bilingual Dashboard (/en/app and /th/app) + Breaker #4 computed font check
      for (const route of ["/en/app", "/th/app", "/en/app/assets", "/en/app/tokens"]) {
        await alice.page.goto(route, { waitUntil: "networkidle" });
        const axe = await new AxeBuilder({ page: alice.page }).analyze();
        const severe = axe.violations.filter(
          (v) => v.impact === "critical" || v.impact === "serious",
        );
        expect(severe, `Axe violations on ${route}: ${JSON.stringify(severe)}`).toEqual([]);
      }
      await alice.page.goto("/en/app", { waitUntil: "networkidle" });
      const enBodyFont = await alice.page.evaluate(
        () => getComputedStyle(document.body).fontFamily,
      );
      expect(enBodyFont.toLowerCase()).not.toContain("times");
      expect(enBodyFont).toMatch(/manrope|system-ui|sans-serif/i);

      // 2. Module 5: Create an Asset
      await alice.page.goto("/en/app/assets", { waitUntil: "networkidle" });
      await alice.page.getByLabel("Asset name").fill("Core Billing API");
      await alice.page.getByLabel("Target host or URL").fill("https://billing.alice.internal");
      await alice.page.getByRole("button", { name: "Register asset" }).click();
      await expect(alice.page.getByRole("link", { name: "Core Billing API" })).toBeVisible();

      const assetHref = await alice.page
        .getByRole("link", { name: "Core Billing API" })
        .getAttribute("href");
      const assetId = assetHref?.split("/").at(-1) ?? "";
      expect(assetId).toMatch(/^asset_/);

      // 3. Module 6: Create a Finding with XSS payload, external image pixel, formula title & KMS Restricted Evidence
      const evidenceSecret = "RESTRICTED_KMS_TOKEN_77419";
      await alice.page.goto("/en/app/findings", { waitUntil: "networkidle" });
      await alice.page
        .getByLabel("Finding title")
        .fill('=CMD|"calc" Broken Access Control in Billing');
      await alice.page
        .getByLabel("PoC Markdown (raw HTML and external images are blocked)")
        .fill(
          "### Steps\n<script>window.__xss=1</script> ![px](https://evil.tracker/1x1.png) **confirmed**",
        );
      await alice.page
        .getByLabel("Restricted evidence (envelope-encrypted via KMS, masked by default)")
        .fill(evidenceSecret);
      await alice.page.getByRole("button", { name: "Create finding" }).click();

      const findingLink = alice.page.getByRole("link", {
        name: '=CMD|"calc" Broken Access Control in Billing',
      });
      await expect(findingLink).toBeVisible();
      const findingHref = await findingLink.getAttribute("href");
      const findingId = findingHref?.split("/").at(-1) ?? "";
      expect(findingId).toMatch(/^find_/);

      // Navigate to Finding Detail (Read Mode)
      await findingLink.click();
      await alice.page.waitForURL(`**/en/app/findings/${findingId}`);

      // Verify XSS did NOT execute, NO external <img> rendered, and Restricted Evidence is MASKED in initial DOM!
      const xssFlag = await alice.page.evaluate(
        () => (window as unknown as { __xss?: number }).__xss ?? 0,
      );
      expect(xssFlag).toBe(0);
      expect(await alice.page.locator("img").count()).toBe(0);
      const initialBodyText = (await alice.page.locator("body").textContent()) ?? "";
      expect(initialBodyText).not.toContain(evidenceSecret);

      // Verify stale step-up renders inline StepUpBox on Finding detail without losing context
      await alice.page.route(
        `**/api/v1/findings/${findingId}/evidence`,
        async (route) => {
          await route.fulfill({
            status: 403,
            contentType: "application/json",
            body: JSON.stringify({ ok: false, code: "STEP_UP_REQUIRED" }),
          });
        },
        { times: 1 },
      );
      await alice.page.getByRole("button", { name: "Reveal restricted evidence" }).click();
      await expect(
        alice.page.getByText(/Verify your authenticator code or passkey below/i).first(),
      ).toBeVisible();
      await expect(alice.page.getByText("Fresh Step-Up verification")).toBeVisible();
      await expect(
        alice.page.getByRole("button", { name: /Verify step-up|Verify with Passkey/i }),
      ).toBeVisible();
      expect((await alice.page.locator("body").textContent()) ?? "").not.toContain(evidenceSecret);

      // Reveal Restricted Evidence -> decrypts & returns signed audit SHA-256
      await alice.page.getByRole("button", { name: "Reveal restricted evidence" }).click();
      await expect(alice.page.getByText(evidenceSecret)).toBeVisible();
      await expect(alice.page.getByText("Audit SHA-256:")).toBeVisible();

      // Advance FSM: open -> triaged -> in_remediation -> mitigated (with summary) -> verified
      await alice.page.getByRole("button", { name: /Advance to: Triaged/i }).click();
      await expect(
        alice.page.getByRole("button", { name: /Advance to: In remediation/i }),
      ).toBeVisible();
      await alice.page.getByRole("button", { name: /Advance to: In remediation/i }).click();
      await expect(
        alice.page.getByRole("button", { name: /Advance to: Mitigated/i }),
      ).toBeVisible();
      await alice.page
        .getByLabel("Remediation summary")
        .fill("Enforced workspaceId equality inside transaction.");
      await alice.page.getByRole("button", { name: /Advance to: Mitigated/i }).click();
      await expect(alice.page.getByRole("button", { name: /Advance to: Verified/i })).toBeVisible();
      await alice.page.getByRole("button", { name: /Advance to: Verified/i }).click();
      await expect(alice.page.getByRole("button", { name: /Advance to: Verified/i })).toHaveCount(
        0,
      );
      await expect(alice.page.getByText("Verified").first()).toBeVisible();
      // Breaker #7: Recorded remediation summary remains visible after terminal verified transition
      await expect(alice.page.getByText("Recorded remediation summary")).toBeVisible();
      await expect(
        alice.page.getByText("Enforced workspaceId equality inside transaction."),
      ).toBeVisible();

      // Breaker #8: Workspace locale switcher preserves exact finding detail route (does NOT reset to /th/app)
      await alice.page.getByRole("link", { name: "ภาษาไทย" }).click();
      await alice.page.waitForURL(`**/th/app/findings/${findingId}`);
      await expect(alice.page.getByText("สรุปวิธีแก้ไขที่บันทึกไว้")).toBeVisible();

      // Verify CSV Anti-Formula & Signed JSON Exports exclude restricted evidence
      const csvCheck = await alice.page.evaluate(async () => {
        const r = await fetch("/api/v1/findings/export?format=csv", { credentials: "same-origin" });
        return {
          status: r.status,
          disposition: r.headers.get("content-disposition"),
          text: await r.text(),
        };
      });
      expect(csvCheck.status).toBe(200);
      expect(csvCheck.disposition).toContain("attachment");
      expect(csvCheck.text).toContain(`"'=CMD|""calc"" Broken Access Control in Billing"`);
      expect(csvCheck.text).not.toContain(evidenceSecret);

      const jsonCheck = await alice.page.evaluate(async () => {
        const r = await fetch("/api/v1/findings/export?format=json", {
          credentials: "same-origin",
        });
        return { status: r.status, body: await r.json() };
      });
      expect(jsonCheck.status).toBe(200);
      expect(jsonCheck.body.report.signature).toBeTruthy();
      expect(JSON.stringify(jsonCheck.body)).not.toContain(evidenceSecret);

      // 4. Module 7A & 7B: Remediation + Checklist
      await alice.page.goto("/en/app/remediations", { waitUntil: "networkidle" });
      await alice.page.getByLabel("Task title").fill("Ship tenant isolation fix");
      await alice.page.getByRole("button", { name: "Create task" }).click();
      await expect(alice.page.getByText("Ship tenant isolation fix")).toBeVisible();

      await alice.page.goto("/en/app/checklists", { waitUntil: "networkidle" });
      await alice.page.getByLabel("Checklist title").fill("Phase 3 ASVS Gate");
      await alice.page.getByRole("button", { name: "Create checklist" }).click();
      await expect(alice.page.getByText("Phase 3 ASVS Gate")).toBeVisible();

      // 5. Module 7C: Issue Scoped PAT (assets:read + findings:read) & verify API security boundaries
      await alice.page.goto("/en/app/tokens", { waitUntil: "networkidle" });
      await alice.page.getByLabel("Token label").fill("CI Readonly Scanner");
      await alice.page.getByRole("button", { name: "Generate token" }).click();
      await expect(alice.page.getByText("Copy this token now")).toBeVisible();

      const rawPat = ((await alice.page.locator("pre").first().textContent()) ?? "").trim();
      expect(rawPat.startsWith("sd_live_")).toBe(true);

      const origin = baseURL ?? "http://127.0.0.1:3000";
      // Valid Bearer GET -> 200
      const patRead = await fetch(`${origin}/api/v1/assets`, {
        headers: { Authorization: `Bearer ${rawPat}` },
      });
      expect(patRead.status).toBe(200);

      // Write with read-only PAT -> 403 INSUFFICIENT_SCOPE
      const patWrite = await fetch(`${origin}/api/v1/assets`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${rawPat}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          name: "Denied",
          targetHost: "x.test",
          assetType: "api",
          environment: "production",
          criticality: "low",
          exposure: "internal",
        }),
      });
      expect(patWrite.status).toBe(403);

      // Query string PAT -> 400 TOKEN_IN_QUERY_FORBIDDEN
      const patQuery = await fetch(`${origin}/api/v1/assets?token=${encodeURIComponent(rawPat)}`);
      expect(patQuery.status).toBe(400);

      // PAT blocked from restricted evidence reveal -> 403 PAT_NOT_ALLOWED
      const patReveal = await fetch(`${origin}/api/v1/findings/${findingId}/evidence`, {
        method: "POST",
        headers: { Authorization: `Bearer ${rawPat}` },
      });
      expect(patReveal.status).toBe(403);

      // PAT blocked from /api/app/tokens -> 403 PAT_NOT_ALLOWED
      const patTokens = await fetch(`${origin}/api/app/tokens`, {
        headers: { Authorization: `Bearer ${rawPat}` },
      });
      expect(patTokens.status).toBe(403);

      // Revoke PAT -> immediate 401
      await alice.page.getByRole("button", { name: "Revoke" }).click();
      await expect(alice.page.getByText("Revoked")).toBeVisible();
      const patAfterRevoke = await fetch(`${origin}/api/v1/assets`, {
        headers: { Authorization: `Bearer ${rawPat}` },
      });
      expect(patAfterRevoke.status).toBe(401);

      // 6. Cross-Workspace IDOR / BOLA Red-Team Attack by Bob -> ALL MUST RETURN 404!
      const bobBola = await bob.page.evaluate(
        async ({ aId, fId }) => {
          const rAsset = await fetch(`/api/v1/assets/${aId}`, { credentials: "same-origin" });
          const rFinding = await fetch(`/api/v1/findings/${fId}`, { credentials: "same-origin" });
          const csrfRes = await fetch("/api/auth/csrf", { credentials: "same-origin" });
          const csrfData = (await csrfRes.json()) as { csrfToken?: string };
          const rReveal = await fetch(`/api/v1/findings/${fId}/evidence`, {
            method: "POST",
            credentials: "same-origin",
            headers: { "X-CSRF-Token": csrfData.csrfToken ?? "" },
          });
          return {
            assetStatus: rAsset.status,
            findingStatus: rFinding.status,
            revealStatus: rReveal.status,
          };
        },
        { aId: assetId, fId: findingId },
      );
      expect(bobBola.assetStatus).toBe(404);
      expect(bobBola.findingStatus).toBe(404);
      expect(bobBola.revealStatus).toBe(404);

      const bobPageRes = await bob.page.goto(`/th/app/findings/${findingId}`, {
        waitUntil: "networkidle",
      });
      expect(bobPageRes?.status()).toBe(404);
      // Breaker #11: Localized workspace 404 preserves Thai copy & dashboard link inside workspace shell
      await expect(bob.page.getByText("ไม่พบข้อมูลที่ร้องขอ")).toBeVisible();
      await expect(bob.page.getByRole("link", { name: "กลับหน้าแดชบอร์ด" })).toBeVisible();

      const aliceCsp = await alice.page.evaluate(
        () => (window as unknown as { __csp?: string[] }).__csp ?? [],
      );
      expect(aliceCsp).toEqual([]);
    } finally {
      await alice.context.close();
      await bob.context.close();
    }
  });
});
