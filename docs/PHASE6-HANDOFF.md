# SentinelDesk — Cold-Start Handoff & Phase 6 Execution Blueprint

> **Last Updated:** 2026-12-25 (End of Day Handoff before `/compact`)
> **Current Branch:** `feat/phase5-seo-landing` (commit `b7a378b` + this handoff doc; branched from `main` @ `bf92e3a`)
> **Overall Status:** **All 12 functional modules complete** (Phases 0–4 merged into `main`; Phase 5 complete, visually approved except Thai font preference). **Only 1 final phase remains: Phase 6.**

---

## 1. Immediate First Action Next Session (Before Merging Phase 5 → `main`)

1. **Swap Thai Webfont (Master T Feedback):**
   - Master T approved the **Crisp Monochrome Tech (Vercel / GitHub Security)** redesign (`b7a378b`, Light `#ffffff`/`#f6f8fa`, Dark `#0b0d11`/`#12161d`, Monochrome CTA + Cobalt Signal, Light/Dark `ThemeToggle` with SSR `sd_theme` cookie) — **only wants a better Thai font** instead of `IBM Plex Sans Thai`.
   - Top Google Fonts Thai candidates compatible with `next/font/google` (zero external CDN leak, self-hosted by Next.js under `font-src 'self'`):
     - **`Anuphan`** (modern neo-grotesque Thai designed for clean tech UI — pairs best with `Archivo`/`Manrope`)
     - **`Noto_Sans_Thai`** (crisp neutral UI readability across dense security tables)
     - **`Prompt`** (geometric Thai sans — strong display headers)
   - Files to update when Master T picks the Thai font:
     - `src/app/[locale]/layout.tsx` (replace `IBM_Plex_Sans_Thai` import with chosen font, keep `variable: "--font-thai"`, `subsets: ["thai", "latin"]`)
     - `DESIGN.md` (update Typography section)
     - Re-run `pnpm build && pnpm scan:bundle` + `tests/e2e/phase5-public-seo-a11y.spec.ts` (note line 162 checks `monoFontFamily.toLowerCase().includes("thai")` — adjust if font name doesn't contain `"thai"`, e.g. `"anuphan"` or `"prompt"`!).
2. **Merge `feat/phase5-seo-landing` → `main` (Fast-Forward)** after Thai font sign-off.

---

## 2. Current Verified Baseline (All Gates Exit 0 on `feat/phase5-seo-landing`)

| Gate | Command | Last Verified Result |
|---|---|---|
| **Biome Lint** | `npx biome lint .` | Exit 0 (`283` files, 0 errors, 0 warnings) |
| **ESLint Security** | `pnpm lint:security` | Exit 0 (0 errors, 0 warnings) |
| **TypeScript 7** | `pnpm typecheck` | Exit 0 |
| **Unit + PBT + DST + Copy/Contrast** | `pnpm test:unit` | Exit 0 (`63/63` files, `371/371` tests — note: `security-ratelimit.test.ts:215` can jitter once under heavy CPU load) |
| **Firestore Security Rules** | `firebase emulators:exec --only firestore "pnpm exec vitest run --config vitest.rules.config.ts tests/rules/firestore.rules.test.ts"` | Exit 0 (`1/1` file, `3/3` tests; `storage.rules` untouched since Phase 0; port `9199` occupied by user process) |
| **Real Emulator Integration** | `pnpm test:integration` | Exit 0 (`3/3` suites: Auth, Core Domain, Phase 4 + 16-shard fan-out) |
| **Build + Bundle Scanner** | `pnpm build && pnpm scan:bundle` | Exit 0 (**`188.48 KB` gzipped** `<= 190 KB` budget, 0 Firebase keys, 0 secrets, 0 `.map`) |
| **Playwright E2E + Axe WCAG 2.2 AA + `break-ui`** | `firebase emulators:exec --only firestore "pnpm test:e2e"` | Exit 0 (`10/10` specs: Auth/Passkey/Concurrency, Domain/BOLA/KMS/PAT, Headers/CSP, Account/Admin/Audit, Public SEO/ThemeToggle/Desktop+320px+OS-Dark Axe/320–1440px+200% zoom `break-ui`) |

---

## 3. Phase 6 Complete Execution Blueprint (Final Phase Before Cloud Launch)

Branch to create after merging Phase 5 into `main`: `feat/phase6-resilience-redteam-ops`.

### Slice 6.1 — Anti-Outage Health & Dependency Resilience (M11)
1. **Public Liveness Endpoint (`src/app/api/health/route.ts`):**
   - `GET /api/health` → `200 { ok: true, status: "alive", timestamp }` (zero DB/KMS/Upstash calls, zero secrets/env info, `Cache-Control: no-store, private`, classified `"api"` by `proxy.ts`).
2. **Auth-Gated Deep Readiness Endpoint (`src/app/api/internal/health/route.ts`):**
   - Protected strictly by `Authorization: Bearer ${CRON_SECRET}` (constant-time `timingSafeEqual`, fail-closed `401`/`503` if unset or mismatch — same discipline as `/api/internal/cron/[job]`).
   - Runs bounded-timeout checks (`<= 3000ms` each) against Firestore (lightweight head read), `KmsProvider` health/config readiness (NEVER leaks keys or stacks), and Upstash/RateLimiter status; returns `200` when healthy or `503` degraded with safe component statuses (`ok | degraded | unconfigured`) + `requestId`.
3. **Fault-Injection Resilience Unit Tests (`tests/unit/phase6-resilience-faults.test.ts`):**
   - Tests `/api/health` & `/api/internal/health` (unauth 401, wrong Bearer 401, valid Bearer healthy 200, simulated Firestore/KMS/Upstash timeout → 503 degraded without leaking stack traces or secrets).
   - Tests bounded timeouts & fail-closed vs graceful degradation across Upstash timeout (`429`), Resend outage (`email_outbox` retry window + backoff), and KMS failure (clean `503` without corrupting Firestore state).

### Slice 6.2 — Local Pentest Seeder (`scripts/seed-local.ts`)
- Strictly refuses to run unless `NODE_ENV !== "production"` or `LOCAL_PENTEST_MODE=true` (and NEVER when `VERCEL=1` or real prod).
- Connects to Firestore Emulator (`FIRESTORE_EMULATOR_HOST=127.0.0.1:8085`), creates deterministic demo accounts & data (e.g., Super-Admin + Analyst Alice + Analyst Bob with distinct workspaces, verified emails, TOTP/passkey fixtures, sample Assets, Findings across all FSM states with KMS-sealed Restricted Evidence, Remediations, Checklists, Scoped PATs, and initial signed 16-shard Audit entries + Checkpoint).
- Prints clearly to stdout ONLY in local emulator mode (never commits credentials or writes secrets to public dirs).
- Add unit/smoke verification test ensuring `seed-local.ts` refuses real production env (`VERCEL=1` / missing emulator host).

### Slice 6.3 — Comprehensive Red-Team & Concurrency Playwright E2E Suite (`tests/e2e/phase6-redteam-pentest.spec.ts`)
Build a dedicated adversarial Red-Team E2E suite running against live `next start` + Firestore Emulator covering 40+ total assertions across all 12 modules:
- **Perimeter & Headers:** Split CSP zone isolation, `X-Forwarded-Host` / `Link` poisoning, encoded traversal (`/en/auth%2F..%2Fapp`, `/en/%61dmin`), `X-Robots-Tag: noindex` on `/auth/*`, `/app/*`, `/admin/*`, query-string token rejection (`?token=...`, `?api_key=...`), `Content-Type` enforcement, streaming body size cap (`413`).
- **Auth & Session Attacks:** Anti-enumeration on login/signup/forgot/change-email, signup pre-hijacking defense (wrong password at verify-email), MFA challenge replay & lockout, refresh token replay outside 5s grace window → per-device family revocation + ECDSA `auth.refresh.replay_detected` without kicking Device 2, `sessionVersion` global wipe on password reset/change, open redirect fuzzing on `?next=`.
- **AuthZ, BOLA, BFLA & PAT Abuse:** Cross-workspace IDOR (`404` on Assets/Findings/Evidence/Remediations/Checklists), cross-workspace parent-child injection (`assetId`/`findingId` mismatch → `404`), PAT rejected on `/api/auth/*`, `/api/app/*`, `/api/admin/*` (`403`), PAT scope enforcement (`findings:read` cannot `POST`), PAT revocation on password reset (`sessionVersion` binding), non-admin `403` on `/admin` & `/api/admin/*`, admin self-demote & last-admin guards.
- **Injection, Crypto & Audit Integrity:** Stored XSS & external tracking pixel stripping in Markdown PoC, CSV formula injection neutralization (`=`, `+`, `-`, `@`, `\t`, `\r`), JSON-LD `</script>` escaping, masked evidence default + signed `finding.evidence.reveal`, live 16-shard ECDSA chain verification + tamper detection.

### Slice 6.4 — Spec-to-Code Compliance & Operational Documentation
1. **`docs/LOCAL-PENTEST-GUIDE.md`:** Step-by-step instructions to start Firestore Emulator + `seed-local.ts` + `next start` (`LOCAL_PENTEST_MODE=true`), test accounts, outbox inspection (`.local-mail/outbox.jsonl`), and how to run the full Red-Team suite.
2. **`docs/VERCEL-PROD-CHECKLIST.md`:** Update/verify complete checklist including Staging Gate, **all 7 composite indexes** (must be `READY` before code rollout!), 8 TTL `fieldOverrides`, 7 distinct secrets (`CRON_SECRET`, `APP_MASTER_KEY`, `HKDF_SALT`, `JWT_SECRET`, `COOKIE_SIGNING_KEY`, `AUDIT_SIGNING_PRIVATE_KEY`, `TURNSTILE_SECRET_KEY`), Vercel OIDC ↔ Cloud KMS (`GCP_KMS_KEY_RESOURCE` + CRC32C), GCS WORM Audit Anchor, Upstash Redis, Resend domain DKIM/SPF, and `NV-1..3` staging verification checks.
3. **`docs/INCIDENT-RUNBOOK.md`:** Concrete incident response playbooks (stolen refresh token / mass session revocation, compromised PAT, KMS key rotation with lossless `kekVersion` re-wrap, audit shard tamper alert triage, email/audit outbox backlog recovery via `/admin/audit`, and emergency admin IP CIDR lockdown).
4. **Final Phase 6 Dual Independent Doubt Gate** + Full Verification Gates + Merge into `main` → Ready for real Firebase / GCP / Upstash / Resend connection & GitHub `sentinel-desk` release!

---

## 4. Operational Constraints & Environment Reference (Keep Always)

- **PowerShell 5.1 Prefix (required on every shell call):**
  ```powershell
  $env:Path = [System.Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [System.Environment]::GetEnvironmentVariable('Path','User'); $env:JAVA_HOME = [System.Environment]::GetEnvironmentVariable('JAVA_HOME','Machine')
  ```
- **Drive C Protection (`39.25 GB` free):** Always route `$env:TEMP` and `$env:TMP` to `E:\sentineldesk-phase6-tmp` and remove in `finally`. Never run full Stryker sweeps unless Master T explicitly asks.
- **Port `9199`:** Occupied by an existing user process — do NOT kill it; check `Get-NetTCPConnection -LocalPort 9199` before running `test:rules` and run `firestore.rules.test.ts` alone if busy.
- **Bundle Budget (`<= 190 KB` gzipped):** Currently **`188.48 KB`** (`1.52 KB` headroom). Phase 6 adds server-only APIs/scripts/tests/docs (`0 KB` client JS!).
- **Creator Privacy Hard Rule (Global Constraint #9):** Strictly **`Master T`** and **`https://github.com/MASTER-TANKHUN`** everywhere; zero real legal name or PII.
- **Zero Client Firebase Exposure (Global Constraint #1):** Zero `firebase`/`@firebase/*` outside `tests/rules/**`; zero `NEXT_PUBLIC_FIREBASE_*`; `firestore.rules` & `storage.rules` remain 100% `allow read, write: if false;`.
- **Pre-Deploy Composite Indexes (7 Total — Deploy to `READY` Before Code Rollout):**
  - M14: `audit_outbox(status, shard, createdAt)`, `email_outbox(status, nextAttemptAt)`, `audit_logs(actorUid, eventType, createdAt)`, `audit_logs(shard, seq DESC)`
  - M15: `users(status, createdAt DESC)`, `users(role, createdAt DESC)`, `session_families(uid, revokedAt, updatedAt DESC)`
- **Never Commit Gitignored Paths:** `.env.local`, `Review/`, `corpus/`, `.local-mail/`, `.local-audit/`, `.stryker-tmp/`, `reports/`.
