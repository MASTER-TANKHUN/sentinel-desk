# SentinelDesk — Project Progress & Cold-Start Handoff

> **Last Updated:** 2026-12-25
> **Current Milestone:** **ALL 6 PHASES (12/12 MODULES + M1–M17 + 3-HEADED XHIGH RED-TEAM REMEDIATION) COMPLETE ON `feat/phase6-resilience-redteam-ops` — READY FOR FINAL MERGE TO `main` & CLOUD DEPLOYMENT (`65/65` UNIT FILES `387/387` TESTS, `3/3` FIRESTORE RULES, `3/3` REAL EMULATOR, `181.97 KB <= 190 KB` BUNDLE, `15/15` PLAYWRIGHT E2E + `outbox:sweep` CLI SMOKE)**
> **Plan Mutations Recorded:** **M1–M3** (Doubt Gate 1), **M4–M6** (Doubt Gate 2), **M7–M10** (Opus 5.5 + Extra rev 2, Locked Decisions **D1–D7**), **M11** (Phase 4 Ultra-Hardened Super-Admin & Audit Console + Phases 3 & 6 Anti-Outage Resilience), **M12** (Phase 3 Core Domain & Doubt Gate Hardening), **M13** (Phase 3.5 Relentless Breaker Remediation — 13/13 Bugs Fixed), **M14** (Opus 5.6 Principal AppSec Audit + Findings #11–#17 + Locked Decisions **D8–D14** + Doubt Gate #1 & #2 11 Verified Fixes), **M15** (Phase 4 Modules 8, 9 & 11 + Dual Doubt Gate `DG4-01`–`DG4-16` 16 Verified Fixes), **M16** (Phase 5 Modules 10 & 12 Public SEO + Crisp Monochrome Tech + `Anuphan` + Dual Doubt Gate `DG5-01`–`DG5-16` 16 Verified Fixes), **M17** (Phase 6 Health/Resilience, Local Pentest Seeder, Red-Team E2E & 3-Headed XHigh Red-Team Remediation `RT1-01`..`RT3-12`).
> **Next Steps (Release Readiness):**
> 1. Review & merge `feat/phase6-resilience-redteam-ops` → `main` upon Master T's approval.
> 2. Follow [docs/VERCEL-PROD-CHECKLIST.md](./docs/VERCEL-PROD-CHECKLIST.md) to deploy all **30 composite indexes** + **8 TTL policies** + `firestore.rules`/`storage.rules` to GCP Staging FIRST, configure Vercel env vars (`GCP_SERVICE_ACCOUNT_JSON`, 7+1 distinct secrets incl. `HEALTH_CHECK_SECRET`, Cloud KMS, Upstash, Resend, Turnstile), and run `NV-1..3` + live `/api/internal/health?fresh=1` smoke.

---

## 1. Quick Context (Read First After `/compact` or New Session)
- **Product:** **SentinelDesk** — Ultra-Hardened Vulnerability, Findings & Remediation Triage Platform (12 modules, bilingual `en`/`th`, international SEO-ready).
- **Source-of-Truth Docs:**
  - [Plan.md](./Plan.md) — Locked Architecture including Plan Mutations **M1–M17**, ADRs 01–04, OWASP ASVS 5.0 L2 Full + L3 Application Controls, 12 Modules, Crisp Monochrome Tech + `Anuphan`, Firestore Collections + 30 composite indexes + 8 TTL policies.
  - [DESIGN.md](./DESIGN.md) — Visual System Contract (F8 Data Instrument / Lab + F10 Clean Utility, WCAG 2.2 AA Light/Dark tokens, Thai typography, motion rules).
  - [docs/PHASE1-AUDIT-RECONCILIATION.md](./docs/PHASE1-AUDIT-RECONCILIATION.md) — Doubt Gate 1 (`F01`–`F24`).
  - [docs/PHASE2-AUDIT-RECONCILIATION.md](./docs/PHASE2-AUDIT-RECONCILIATION.md) — Doubt Gate 2 (`P2-01`–`P2-23`).
  - [docs/OPUS-AUDIT-RECONCILIATION.md](./docs/OPUS-AUDIT-RECONCILIATION.md) — Opus 5.5 + Extra (`OPUS-01..24`, `F-03/04`, `X-01..04`, `SD-08/11`, `EX-*`, `CQ-*`) & Doubt Gate 3 (`DG-H1/H2`, `DG-M1..M7`) full remediation table & PoC proof.
  - [docs/PHASE3-AUDIT-RECONCILIATION.md](./docs/PHASE3-AUDIT-RECONCILIATION.md) — Phase 3 Core Domain, Doubt Gate (`DG3-B-H1..L1`, `DG3-F-H1..L4`, **M12**) & Phase 3.5 Relentless Breaker Remediation (`#1`–`#13`, **M13**) full remediation table & gate proof.
  - [docs/PHASE4-AUDIT-RECONCILIATION.md](./docs/PHASE4-AUDIT-RECONCILIATION.md) — Phase 4 Modules 8, 9 & 11 + Dual Doubt Gate Remediation (`DG4-01`–`DG4-16`, **M15**) full remediation table & gate proof.
  - [docs/PHASE5-AUDIT-RECONCILIATION.md](./docs/PHASE5-AUDIT-RECONCILIATION.md) — Phase 5 Modules 10 & 12 Bilingual Public SEO, Crisp Monochrome Tech De-Slop Redesign, `ThemeToggle`, `break-ui` + Dual Doubt Gate Remediation (`DG5-01`–`DG5-16`, **M16**) full remediation table & gate proof.
  - [docs/PHASE6-AUDIT-RECONCILIATION.md](./docs/PHASE6-AUDIT-RECONCILIATION.md) — Phase 6 Health/Resilience, Local Pentest Seeder, Red-Team E2E & 3-Headed XHigh Red-Team Remediation (`RT1-01`..`RT3-12`, **M17**) full ledger & fresh gate proof.
  - [docs/LOCAL-PENTEST-GUIDE.md](./docs/LOCAL-PENTEST-GUIDE.md), [docs/INCIDENT-RUNBOOK.md](./docs/INCIDENT-RUNBOOK.md), [docs/SPEC-TO-CODE-COMPLIANCE.md](./docs/SPEC-TO-CODE-COMPLIANCE.md), and [docs/VERCEL-PROD-CHECKLIST.md](./docs/VERCEL-PROD-CHECKLIST.md) — Local pentest runbook, incident playbooks, OWASP ASVS 5.0 compliance matrix, and Staging/Prod cloud checklist (30 composite indexes, 8 TTL policies, `HEALTH_CHECK_SECRET`, Cloud KMS CRC-32C, Upstash, Resend, `NV-1..3`).
- **Reference Security Baseline:** [MASTER-TANKHUN/SecureAuth](https://github.com/MASTER-TANKHUN/SecureAuth).

## 2. Hard Rules & Agreed Testing Ladder (Never Violate)
1. **Workspace Doc Rule:** Keep all plan, progress, and audit docs inside `c:\Users\OS\Downloads\firebase_CRUD_BestPractice\`.
2. **Creator Privacy Hard Rule (Global Constraint #9):** Use ONLY **`Master T`** and **`https://github.com/MASTER-TANKHUN`** everywhere; zero real legal name/PII.
3. **Zero Client Firebase Exposure (Global Constraint #1):** Never import `firebase` / `firebase/*` / `@firebase/*` outside `tests/rules/**`, and never define `NEXT_PUBLIC_FIREBASE_*`. `firestore.rules` & `storage.rules` stay 100% deny-all.
4. **TDD & Verification Iron Law:** Always `RED → Verify RED → Minimal GREEN → Verify GREEN`; run fresh commands to Exit 0 before claiming pass; never weaken security assertions or Stryker `break: 80`.
5. **Testing Ladder (4 Active Layers):**
   - **Layer 1:** Strict TDD (Unit + Real Firestore Emulator Rules/Integration + Playwright E2E + Axe WCAG AA + Client Bundle Scanner).
   - **Layer 2:** Memory-Safe **Stryker Mutation Testing (`>= 80%`)** (`NODE_OPTIONS=--max-old-space-size=1024`, `maxTestRunnerReuse: 15`, delete `.stryker-tmp` immediately after).
   - **Layer 3:** **Property-Based / Fuzzing (`fast-check`)** (`auth-pbt-dst.test.ts` + security parser/policy fuzzers).
   - **Layer 3.5:** **Light Deterministic Stateful Simulation (`fc.asyncModelRun`)** on critical security state machines (Auth multi-device/refresh/MFA/reset FSM + 16-shard audit chain in Phase 2; Finding FSM + RBAC/PAT in Phase 3).
   - **Doubt Gate:** 2 independent READ-ONLY adversarial subagents (Artifact + Contract only) on every security-boundary change.
6. **Gitignored Local-Only Paths (NEVER Commit):** `.env.local`, `Review/`, `corpus/`, `.local-mail/`, `.local-audit/`, `.stryker-tmp/`, `reports/`, `INTERNAL-AI-PENTEST-AUTHORIZATION.pdf`, `sentineldesk-auth-security-bundle.txt`.

---

## 3. Verified Local Toolchain & Operational Notes
| Tool / Asset | Verified Value | Notes |
|---|---|---|
| **Node.js** | `v26.13.1` Active LTS | Matches Vercel default; closes `CVE-2026-56848` |
| **npm / pnpm** | `11.20.0` / `11.5.0` | `pnpm-workspace.yaml` approves only required build scripts |
| **Java (JDK)** | Temurin OpenJDK `21.0.13.1+2-LTS` | `JAVA_HOME=C:\Program Files\Eclipse Adoptium\jdk-21.0.13.10002-hotspot\` |
| **Firebase CLI** | Global `15.0.0` / DevDep `15.37.0` | Firestore (`127.0.0.1:8085`), Storage (`127.0.0.1:9199`) |
| **Playwright Chromium** | Chrome for Testing `159.0.8154.6` | Runs against live `next start` + Firestore Emulator |
| **Git Author / Branch** | `Master T <MASTER-TANKHUN@users.noreply.github.com>` | `main` (merged `fix/opus-extra-remediation`, 8/8 gates green) |

> **Stryker Memory-Safe & Off-Drive-C Note (Verified 2026-12-25):** NEVER raise `maxTestRunnerReuse` above `15–25`! Keeping `maxTestRunnerReuse: 15` with `NODE_OPTIONS="--max-old-space-size=1024"`, `--concurrency 6`, and `--tempDirName "<off-C-SSD>\.stryker-tmp" --cleanTempDir always` (plus `TEMP`/`TMP` off Drive C) completed the full 34-file (`8,736` mutants, `incremental: false`) run in `58m 50s` at **`84.33%` (Exit 0)** with zero `C:\pagefile.sys` growth.

---

## 4. Opus 5.5 + Extra + Doubt Gate 3 Remediation Summary (2026-12-08)
All **7 batches (`B0`–`B7`)** from `RECONCILIATION_PLAN.md` rev 2 + **Doubt Gate 3** (`2 High`, `7 Medium`, `Low` polish) implemented and verified on `fix/opus-extra-remediation`:
- **B0 (Test Harness):** `FakeFirestore` Timestamp preservation, path-segment validation, reads-before-writes tx enforcement, 500-write tx cap, `DocumentSnapshot` `startAfter` cursors, `retryTransactionsOnce`; shared `tests/helpers/auth-test-meta.ts`.
- **B1 (Anti-Automation — M7):** Turnstile before per-email buckets + sequential `loginEmailIp` before `loginEmail` (`OPUS-01`, `DG-L1`); Upstash `timeout: 3_000` + bounded retry + `AbortSignal` + `try/catch` fail-closed `429` (`OPUS-05`, `DG-M4`); per-account `mfaFailedCount`/`mfaLockedUntil` (`10 → 15/30/60m`, alert email pre-encrypted outside tx, signed `auth.mfa.locked`, `OPUS-06`, `DG-M2`); stateless AES-256-GCM sealed cookie for discoverable passkey options + post-signature `webauthn_used` checked before hardware counter (`OPUS-08`, `DG-M5`, `DG-M7`); 18 NAT-safe buckets (`OPUS-09`); in-tx TOTP ciphertext identity check (`EX-G`).
- **B2 (Session Correctness — M8):** In-tx `txNowMs` + `-2000ms..5000ms` skew grace (`F-03`) + JWT `clockTolerance: 2` (`DG-M6`); normalized UA family (`ua:v2:`) + active-token soft-fail `auth.session.ua_changed` (`F-04`, D1=C); `revokedReason` suppresses false `replay_detected` (`X-04`); 30d non-admin absolute lifetime (`OPUS-12`, D2); `/[locale]/auth/resume` + `ResumeSession.tsx` StrictMode-safe loop-breaker (`OPUS-07`, `DG-M6`); `__Host-`/`__Secure-` cookie prefixes + unified `COOKIE_SPEC` (`OPUS-11`, `CQ-1`); strict UUID `sid` regex (`X-02`); fail-closed missing `session_families` (`EX-B`); skip rotated docs on revoke (`SD-08`); `.`/`..` → `private` (`EX-K`).
- **B3 (Data Lifecycle & Durability — M9):** `ttlAt: Timestamp` across all 8 expiring collections + `firestore.indexes.json` TTL `fieldOverrides` & `audit_outbox` index (`OPUS-04`); `sweepPendingOutbox` includes expired-lease `"sending"` + transactional late-worker `"sent"` guard + `dead_letter` scrub (`OPUS-02`, `DG-Low-4`); `CRON_SECRET` + `/api/internal/cron/[job]` + `vercel.json` (`OPUS-22`, D5); `verifyAllAuditShards` full checkpoint pagination + anti-rewind + non-expired pre-checkpoint contiguity + tampered checkpoint detection (`OPUS-03`, `DG-H1`); transactional `audit_outbox` + `after()` drain + cron fallback + atomic `writeSessionInTx` (`OPUS-15`, D6=B'); pure-TS Castagnoli CRC-32C (`crc32c.ts`, RFC 3720 verified) + full `GcpKmsProvider` CRC-32C checks + zero KMS calls inside any Firestore tx (`OPUS-20`, `DG-M2`).
- **B4 (MFA & Account Hygiene — M10):** Preserve `backupCodeHashes` on TOTP re-enroll (`X-01`); `expectedSessionVersion` in enrollment txs (`SD-11`); `confirmPasswordReset` marks `emailVerified: true` + `email_index.status = "active"` + clears `login_throttle` (`X-03`, `EX-N`); fixed IPv6 `hashIp` double-hashing (`OPUS-10`); required `NEXT_PUBLIC_TURNSTILE_SITE_KEY` in prod (`OPUS-13`); offline breached corpus + pre/post-stem leetspeak + QWERTY walk + `512B / 128 grapheme` caps + HTML `maxLength={512}` (`OPUS-14`, `EX-E`, `DG-M1`, `DG-M3`); passkey `\p{Cc}|\p{Cf}` strip (`EX-J`); bounded 16-entry audit PEM cache (`EX-I`); removed raw tokens from service results (`OPUS-24`).
- **B5 (UI / A11y / Client Defense):** WAI-ARIA APG Tabs + keyboard nav (`OPUS-17`); `#token=` fragment + `replaceState` scrub + React 19 StrictMode guard (`OPUS-18`, `DG-H2`); `isSafeClientPath` `/@` & `\p{Cc}` (`OPUS-19`); safe `readCsrfCookie`; dynamic `import("@simplewebauthn/browser")` (`CQ-7`).
- **B6 & B7 (Gates, CI, Governance & Cleanups):** Widened `stryker.config.mjs` (34 files, `incremental: false`), added `integration` + Playwright `e2e` jobs to `ci.yml`, added weekly `mutation.yml`, hardened `CODEOWNERS`, unified `jsonAuthError` (`CQ-2`) & `isRealProductionRuntime` (`CQ-4`), added `route-guard-and-proxy.test.ts`, `doubt-gate3-remediation.test.ts`, `b6-mutation-kill-widened.test.ts`, `b6-mutation-kill-security-infra.test.ts`, and `b6-mutation-kill-auth-audit.test.ts` — pushing the widened 34-file Stryker score from `72.74%` to **`84.33%` (Exit 0)**.

---

## 5. Fresh Verification Gate Results (2026-12-25 — Post Phase 6 / M17 3-Headed Red-Team Remediation)

| Gate | Command | Verified Result |
|---|---|---|
| **1. Format + Typecheck + Lint** | `npx biome lint .` (`292` files) + `pnpm lint:security` + `pnpm typecheck` | **Exit 0** — `0` errors, `0` warnings |
| **2. Unit + Stage 3 PBT + Stage 3.5 DST** | `pnpm test:unit` | **Exit 0** — **`65/65` files, `387/387` tests** (incl. Phase 6 health fault-injection, `RT1-01`..`RT3-09` remediation proofs, Crisp Monochrome Tech WCAG 2.2 AA contrast `>= 4.5:1` / `>= 3.0:1`, Phase 5 SEO/JSON-LD/`robots`/`sitemap`/`security.txt`) |
| **3. Firestore Rules** | `pnpm exec firebase emulators:exec --only firestore "pnpm exec vitest run --config vitest.rules.config.ts tests/rules/firestore.rules.test.ts"` | **Exit 0** — **`1/1` file, `3/3` tests** (100% deny-all; `storage.rules` unchanged, port `9199` occupied by user process) |
| **4. Real Firestore Emulator Integration** | `pnpm test:integration` | **Exit 0** — **`3/3` files, `3/3` passed** (`17.72s`: Auth, Core Domain, & Phase 4 composite indexes + 16-shard fan-out benchmark) |
| **5. Production Build & Bundle Scan** | `pnpm build && pnpm scan:bundle` | **Exit 0** — **`181.97 KB` gzipped** (`<= 190 KB` budget — incl. shared `auth/layout.tsx`, pure-CSS zero-hook `ThemeToggle` across all 4 zones, inline PAT `<StepUpBox>`), `0` Firebase keys, `0` secrets, `0` `.map` |
| **6. Outbox CLI + Full Playwright E2E** | `pnpm exec firebase emulators:exec --only firestore "pnpm outbox:sweep && pnpm test:e2e"` (with ephemeral `HEALTH_CHECK_SECRET`) | **Exit 0** — `outbox:sweep` `{"ok":true,"dispatched":0,"failed":0}` + **`10/10` Core E2E** (`1.2m`: Split CSP/Nonce, Passkey Virtual Authenticator, Multi-Tab Refresh, Domain CRUD/BOLA/KMS/PAT, Profile/Settings/PDPA/Admin, SEO/Axe AA Desktop+320px+Dark/`break-ui`) + **`5/5` Phase 6 Red-Team E2E** (`18.2s`: Live `/api/internal/health?fresh=1`, Pre-Hijacking, Multi-Device Replay Isolation, BOLA/Parent-Child/CSV Neutralization/Signed Export, Admin `409` Guards + Live 16-Shard ECDSA Verify) = **`15/15` PASS** |

> **Pre-Deploy Index Requirement (M9 + M14 + M15 + M17):** Deploy **all 30 composite indexes** declared in `firestore.indexes.json` and **all 8 `ttlAt` TTL policies** to `READY` / `ACTIVE` before rolling out application code (see `docs/VERCEL-PROD-CHECKLIST.md`).
