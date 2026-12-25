# Phase 6 Resilience, Red-Team Pentest & 3-Headed Audit Reconciliation (Plan Mutation M17)

> **Owner:** `Master T` (`https://github.com/MASTER-TANKHUN`)
> **Branch:** `feat/phase6-resilience-redteam-ops` (branched from `main` @ `702ffc3`)
> **Date:** 2026-12-25
> **Status:** **COMPLETE — ALL VERIFICATION GATES EXIT 0**

---

## 1. Phase 6 Deliverables Shipped
1. **Health & Resilience Endpoints (`M11` / `M17`):**
   - `GET /api/health` (`src/app/api/health/route.ts`): Minimal `200` liveness JSON (`{ ok: true, status: "alive", timestamp }`), `Cache-Control: no-store, private`, zero DB/KMS calls, zero runtime fingerprinting.
   - `GET /api/internal/health` (`src/app/api/internal/health/route.ts`, `src/server/internal/health.ts`): Constant-time Bearer-gated deep dependency readiness check (`HEALTH_CHECK_SECRET ?? CRON_SECRET`), lazy Admin Firestore resolution (init errors return `503 degraded`, never `500`), `5s` bounded timeouts, orphan `unwrapKey` suppression after `wrapKey` timeout, `30s` per-instance KMS probe memoization (bypassed via `?fresh=1`), and dead-letter queue counters.
2. **Fail-Closed Local Pentest Seeder (`scripts/seed-local.ts`, `src/server/internal/seed-local.ts`):**
   - Hard-refuses Vercel, real production runtime, missing `LOCAL_PENTEST_MODE=true`, non-loopback `FIRESTORE_EMULATOR_HOST`, `KMS_PROVIDER=gcp-kms`, and set `GCP_SERVICE_ACCOUNT_JSON`.
   - Seeds isolated Admin, Alice (EN), and Bob (TH) workspaces, KMS-sealed Restricted Evidence, formula-prefixed finding (`=cmd|' /C calc'!A0 — Legacy CSV export formula neutralization`), Alice's scoped read-only PAT, and an ECDSA-verified 16-shard audit chain + signed v2 checkpoint, writing completion sentinel `_seed_meta/local_v1` strictly last (failing loudly on partial seed state).
3. **Phase 6 Red-Team, Resilience & Remediation Test Suites:**
   - `tests/unit/phase6-resilience-faults.test.ts` (`9` tests): Public/internal health, `HEALTH_CHECK_SECRET` decoupling, Firestore/KMS/Upstash fault & timeout isolation, orphan `unwrapKey` suppression, seeder fail-closed guards & partial-seed detection.
   - `tests/unit/phase6-redteam-remediation.test.ts` (`7` tests): Regression proofs for `RT1-01`..`RT1-05`, `RT3-03`, `RT3-04`, `RT3-08`, and `RT3-09`.
   - `tests/e2e/phase6-redteam-pentest.spec.ts` (`5` end-to-end tests against `next start` + Real Firestore Emulator): Perimeter & live `/api/internal/health?fresh=1`, Account Pre-Hijacking & Anti-Enumeration, Multi-Device Refresh Replay Family Isolation, Cross-Tenant BOLA/Parent-Child Injection/PAT Boundaries/KMS Reveal/CSV Neutralization/Signed JSON Export/BFLA, and Super-Admin Self-Demote/Suspend `409` Guards + Live 16-Shard ECDSA Verify & Signed Audit Export.
4. **Operational, Compliance & Pentest Documentation:**
   - `docs/LOCAL-PENTEST-GUIDE.md`, `docs/VERCEL-PROD-CHECKLIST.md`, `docs/INCIDENT-RUNBOOK.md`, `docs/SPEC-TO-CODE-COMPLIANCE.md`, plus updated `Plan.md` (Plan Mutation **M17**, Crisp Monochrome Tech tokens, `Anuphan` Thai font, updated schema) and `PROGRESS.md`.

---

## 2. 3-Headed XHigh Red-Team Audit Remediation Ledger (`RT1-01`..`RT3-12`)

| ID | Head | Severity | Root Issue Found | Root-Cause Fix & Verification |
|---|---|---|---|---|
| `RT1-01` | CyberSec | **High** | `change_email` & `mfa_disable` tokens lacked `sessionVersion` binding and survived `revokeAllUserSessions`, `confirmPasswordReset`, and Admin `suspend`/`force_revoke`/`set_role` | Stored & verified `sessionVersion` in `profile.ts`/`settings.ts`; extracted shared `readActiveAuthTokensInTx`/`invalidateActiveAuthTokensInTx` in `session.ts` and wired into `revokeAllUserSessions`, `confirmPasswordReset`, `changeUserPassword`, `updateAdminUserStatus`, and `updateAdminUserRole` → `phase6-redteam-remediation.test.ts` |
| `RT1-02` | CyberSec | **Medium** | `confirmPasswordReset` & `confirmTotpSetup` ran Argon2id/KMS before atomically reserving an attempt slot; reset lacked per-token bucket | Added atomic pre-Argon2id/KMS attempt reservation (`attempts < 5`, burning `invalidatedAt` at 5) in `password-reset.ts` & `mfa.ts` + `resetPasswordToken` (`10/15m`, `33` total buckets) → `phase6-redteam-remediation.test.ts`, `b6-mutation-kill-auth-audit.test.ts` |
| `RT1-03` | CyberSec | **Medium** | Pre-checkpoint audit mass erasure could slip past verifier before 180d TTL expired | Persisted `firstCreatedAt` on `audit_heads`, upgraded checkpoints to v2 binding `createdAt` + shard `firstCreatedAt`/`lastCreatedAt` in ECDSA-signed `rootHash`, and enforced `MISSING_CHECKPOINT_ENTRY` / `PRE_CHECKPOINT_PREFIX_WIPED` inside retention while preserving genuine `> 180d` TTL pruning → `phase6-redteam-remediation.test.ts`, `b6-mutation-kill-auth-audit.test.ts` |
| `RT1-04` | CyberSec | **Low** | `TRUST_PROXY_MODE=whitelist` fell back to synthesized `TRUST_PROXY_IPS[0]` on missing/malformed/all-trusted XFF | Added `rejectFallbackToSocket: true` across `ip.ts`, `helpers.ts`, `route-guard.ts`, and `admin/guard.ts` so invalid whitelist XFF resolves to `"unknown"` → `phase6-redteam-remediation.test.ts` |
| `RT1-05` | CyberSec | **Low** | Read-only `/api/internal/health` shared privileged `CRON_SECRET` | Added optional distinct 64-hex `HEALTH_CHECK_SECRET` in `src/env.ts` & `src/server/internal/health.ts` (falling back to `CRON_SECRET` only when unset) → `phase6-resilience-faults.test.ts`, `phase6-redteam-remediation.test.ts` |
| `RT1-06` / `RT2-03` / `RT3-12` | All 3 | **Medium / Low** | `seed-local.ts` lacked `LOCAL_PENTEST_MODE=true`, loopback emulator, `gcp-kms`, and `GCP_SERVICE_ACCOUNT_JSON` refusals; partial seeds hid behind admin-only check; invalid admin `avatarPreset: "obsidian"`; unasserted `verified.valid`; missing formula title | Hardened `assertLocalSeedAllowed`, added `_seed_meta/local_v1` final completion sentinel + partial-seed failure, fixed `avatarPreset: "slate"`, asserted `verified.valid`, and added `=cmd|' /C calc'!A0` finding title → `phase6-resilience-faults.test.ts`, `phase6-redteam-pentest.spec.ts` |
| `RT2-01` / `RT3-01` | Bugs & SRE | **Critical / High** | `.github/workflows/ci.yml:103` used `127.0.0.1:3000` vs Playwright `localhost:3000`; Phase 6 E2E had 10 contract mismatches & shared `signupIp` bucket with Core E2E | Fixed `ci.yml` (`http://localhost:3000` + `pnpm outbox:sweep` smoke), fixed all 10 E2E contract assertions, split `test:e2e` into isolated `test:e2e:core` + `test:e2e:redteam` server processes without weakening `signupIp` → `15/15` E2E PASS |
| `RT2-02` / `RT3-10` | Bugs & SRE | **Medium** | `scheduleOutboxDispatch` inside `after()` could emit unhandled rejection on transient Firestore outage | Wrapped `dispatchOutboxEntry` in `try/catch` with `email_outbox_after_dispatch_deferred` warning in `route-guard.ts` + verified `pnpm outbox:sweep` CLI smoke on Emulator |
| `RT2-04` | Bugs & UX | **Medium** | `ThemeToggle` missing from Auth/App/Admin, dark-OS hydration icon flip, white Turnstile box in dark mode, root `not-found`/`global-error` ignored `sd_theme` | Pure-CSS zero-flash zero-hook inline-SVG `ThemeToggle` mounted via shared `src/app/[locale]/auth/layout.tsx`, `AppWorkspaceShell`, and `AdminLayout`; `TurnstileField` `MutationObserver` theme sync; `not-found.tsx` & `global-error.tsx` `sd_theme` sync (and shaved bundle down to **`181.97 KB`**!) |
| `RT2-05` / `RT3-05` | Bugs & SRE | **High / Medium** | `/api/internal/health` resolved `getAdminDb()` outside `runProbe`, could fire orphan `unwrapKey` after timeout, used 2.5s timeout < 3s Upstash timeout, and lacked KMS memoization | Lazy `resolveDb()` inside probes (`503` instead of `500`), timeout cancellation guard before `unwrapKey`, raised default timeout to `5_000ms`, added `30s` KMS probe memoization (`?fresh=1` bypass) → `phase6-resilience-faults.test.ts` |
| `RT2-06` | Bugs & UX | **Low** | PAT creation redirected to `/auth/login` on `STEP_UP_REQUIRED`, wiping form state | Embedded lazy `<StepUpBox>` inline in `PatManager.tsx` (`tokens/page.tsx`) preserving form inputs |
| `RT3-02` | SRE | **Critical** | Command Dashboard `count()` queries lacked 2 composite indexes in `firestore.indexes.json` | Added `assets(workspaceId, archived, criticality)` and `findings(workspaceId, severity, status)` (`30` total composite indexes) |
| `RT3-03` / `RT3-08` | SRE | **High / Medium** | Production boot guard allowed default `FIREBASE_PROJECT_ID=sentineldesk-local` and unchecked `AUDIT_VERIFY_PUBLIC_KEYS_JSON` | Rejected `sentineldesk-local` / `*-local` & service-account `project_id` mismatch in `assertFailClosedProductionConfig`; validated `AUDIT_VERIFY_PUBLIC_KEYS_JSON` via `buildAuditVerifyKeyRing` at boot → `phase6-redteam-remediation.test.ts` |
| `RT3-04` | SRE | **High** | 5 heavy routes lacked `maxDuration = 60`; `outbox-sweep` lacked combined time cap with PDPA reaper | Exported `dynamic = "force-dynamic"; maxDuration = 60;` on all 5 heavy routes; capped `outbox-sweep` sweeps to `35s` and passed `50s` total `deadlineMs` into resumable `sweepStrandedAccountDeletions` → `phase6-redteam-remediation.test.ts` |
| `RT3-06` / `RT3-07` / `RT3-11` | SRE | **High / Medium** | Doc drift across 5 ops/architecture docs | Reconciled `LOCAL-PENTEST-GUIDE.md`, `VERCEL-PROD-CHECKLIST.md`, `INCIDENT-RUNBOOK.md`, `SPEC-TO-CODE-COMPLIANCE.md`, `Plan.md`, and `PROGRESS.md` 100% against real code |
| `RT3-09` | SRE | **Medium** | `scan-client-bundle.ts` missed Cloud KMS, Resend, PAT, `HEALTH_CHECK_SECRET`, and SA JSON patterns | Added all 6 forbidden leak patterns to `scripts/scan-client-bundle.ts` → `phase6-redteam-remediation.test.ts` |

---

## 3. Fresh Verification Gate Proof (2026-12-25)

| Gate | Command | Result |
|---|---|---|
| **1. Format + Lint + Typecheck** | `npx biome lint .` (`292` files) + `pnpm lint:security` + `pnpm typecheck` | **Exit 0** — `0` errors, `0` warnings |
| **2. Unit + PBT + DST + Resilience** | `pnpm test:unit` | **Exit 0** — **`65/65` files, `387/387` tests** |
| **3. Firestore Deny-All Rules** | `pnpm exec firebase emulators:exec --only firestore "pnpm exec vitest run --config vitest.rules.config.ts tests/rules/firestore.rules.test.ts"` | **Exit 0** — **`1/1` file, `3/3` tests** (`storage.rules` unchanged; port `9199` occupied by user process) |
| **4. Real Emulator Integration** | `pnpm test:integration` | **Exit 0** — **`3/3` files, `3/3` tests** (`17.72s`) |
| **5. Prod Build + Bundle Scan** | `pnpm build && pnpm scan:bundle` | **Exit 0** — **`181.97 KB` gzipped** (`<= 190 KB` budget), `0` Firebase keys, `0` secrets, `0` `.map` |
| **6. Outbox CLI + Full Playwright E2E** | `pnpm exec firebase emulators:exec --only firestore "pnpm outbox:sweep && pnpm test:e2e"` (with ephemeral `HEALTH_CHECK_SECRET`) | **Exit 0** — `outbox:sweep` `{"ok":true,"dispatched":0,"failed":0}` + **`10/10` Core E2E** (`1.2m`) + **`5/5` Phase 6 Red-Team E2E** (`18.2s`) = **`15/15` PASS** |
