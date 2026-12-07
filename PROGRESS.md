# SentinelDesk — Project Progress & Cold-Start Handoff

> **Last Updated:** 2026-12-07
> **Current Milestone:** **PHASE 2 COMPLETE, HARDENED THROUGH DOUBT GATE 2 (`P2-01`–`P2-23`), STAGE 3 PBT + STAGE 3.5 LIGHT DST + STRYKER `81.79%` PASSED — COMMITTED ON `main` (READY FOR `/compact`)**
> **Active External Review Stage:** User-run full-system audit by **Opus 5.5** prepared in gitignored [Review/2026-12-07_Opus-5.5/PROMPT.md](./Review/2026-12-07_Opus-5.5/PROMPT.md).
> **Next Step After `/compact`:**
> 1. If user returns with findings from **Opus 5.5** (`Review/2026-12-07_Opus-5.5/`), independently verify every finding against real source files & installed SDKs, record any Plan Mutations in `Plan.md` first, fix verified issues via strict TDD, and re-verify all gates.
> 2. Once external review is clean/closed, begin **Phase 3 (Parallel 3A/3B: Dashboard, Assets, Findings FSM + Stage 3.5 DST, Remediations, Checklists, Scoped PATs, Workspace RBAC)**.

---

## 1. Quick Context (Read First After `/compact` or New Session)
- **Product:** **SentinelDesk** — Hardened Vulnerability, Findings & Remediation Triage Platform (12 modules, bilingual `en`/`th`, international SEO-ready).
- **Source-of-Truth Docs (always keep inside workspace folder):**
  - [Plan.md](./Plan.md) — Locked Architecture including Plan Mutations **M1–M3** (Doubt Gate 1) and **M4–M6** (Doubt Gate 2), ADRs 01–04, OWASP ASVS 5.0 L2 Full + L3 Application Controls, 12 Modules, 17+1 (`session_families`) Firestore Collections.
  - [DESIGN.md](./DESIGN.md) — Visual System Contract (F8 Data Instrument / Lab + F10 Clean Utility, WCAG 2.2 AA Light/Dark tokens, Thai typography, motion rules).
  - [docs/PHASE1-AUDIT-RECONCILIATION.md](./docs/PHASE1-AUDIT-RECONCILIATION.md) — Doubt Gate 1 reconciliation (`F01`–`F24`).
  - [docs/PHASE2-AUDIT-RECONCILIATION.md](./docs/PHASE2-AUDIT-RECONCILIATION.md) — Doubt Gate 2 reconciliation (`P2-01`–`P2-23`), SDK verifications (`@simplewebauthn/server@14.1.0`, `resend@6.41.0`, `@marsidev/react-turnstile@1.6.3`), Plan Mutations `M4`–`M6`, and 5-batch TDD plan.
  - [report.md](./report.md) — Reference pentest defense report motivating Zero-Client-DB, Zero-Oracle, Multi-layer Rate Limit, and DAL authorization.
- **Reference Security Baseline:** [MASTER-TANKHUN/SecureAuth](https://github.com/MASTER-TANKHUN/SecureAuth) — All 16 security controls + 14 audit checks carried forward.

## 2. Hard Rules & Agreed Testing Ladder (Never Violate)
1. **Workspace Doc Rule:** Keep all plan, progress, and audit docs inside `c:\Users\OS\Downloads\firebase_CRUD_BestPractice\`.
2. **Creator Privacy Hard Rule (Global Constraint #9):** NEVER write the creator's real legal name or PII anywhere in code, UI, metadata, JSON-LD, docs, or git commits. Use ONLY **`Master T`** and **`https://github.com/MASTER-TANKHUN`** (repo-local git author locked to `Master T <MASTER-TANKHUN@users.noreply.github.com>`).
3. **Zero Client Firebase Exposure (Global Constraint #1):** Never import `firebase` / `firebase/*` / `@firebase/*` outside `tests/rules/**`, and never define `NEXT_PUBLIC_FIREBASE_*`. `firestore.rules` & `storage.rules` stay 100% locked (`allow read, write: if false;`).
4. **TDD & Verification Iron Law:** Always write failing test first (`RED → Verify RED → Minimal GREEN → Verify GREEN`) and run fresh commands to Exit 0 before claiming pass.
5. **Agreed Testing & Verification Ladder (Approved by User):**
   - **Stage 1:** Strict TDD (Unit + Real Firestore Emulator Integration + Playwright E2E + Axe WCAG AA + Client Bundle Scanner).
   - **Stage 2:** Targeted Memory-Safe **Stryker Mutation Testing (`>= 80%`)** on `src/server/security/**` + `src/server/auth/**` (26 files).
   - **Stage 3:** **Property-Based Testing / Fuzzing (`fast-check`)** on parsers, redirect/markdown sanitizers, crypto/cookie codecs, password policy, IP/UA/CSRF helpers.
   - **Stage 3.5:** **Light Deterministic Stateful Simulation (`fc.asyncModelRun`)** on critical security state machines (Auth multi-device/refresh/MFA/reset FSM in Phase 2; Finding lifecycle & RBAC/PAT FSM in Phase 3).
   - **Doubt Gate:** 2 independent READ-ONLY adversarial subagents (Artifact + Contract only) + independent line-by-line & SDK verification before fixing.
   - *(Skip Full DST / Chaos Infra & Formal Verification TLA+/Lean as overkill for this project scope.)*
6. **Gitignored Local-Only Files (NEVER Commit):** `.env.local`, `INTERNAL-AI-PENTEST-AUTHORIZATION.pdf`, `sentineldesk-auth-security-bundle.txt`, `Review/`, `.local-mail/`, `.local-audit/`, `.stryker-tmp/`, `reports/`.

---

## 3. Verified Local Toolchain, Environment & Operational Notes
| Tool / Asset | Verified Value | Notes |
|---|---|---|
| **Node.js** | `v26.13.1` Active LTS | Matches Vercel default; closes `CVE-2026-56848` |
| **npm / pnpm** | `11.20.0` / `11.5.0` | `pnpm-workspace.yaml` approves only required build scripts |
| **Java (JDK)** | Temurin OpenJDK `21.0.13.1+2-LTS` | `JAVA_HOME=C:\Program Files\Eclipse Adoptium\jdk-21.0.13.10002-hotspot\` |
| **Firebase CLI** | Global `15.0.0` / DevDep `15.37.0` | Firestore (`127.0.0.1:8085`), Storage (`127.0.0.1:9199`), UI (`127.0.0.1:4005`) |
| **Playwright Chromium** | Chrome for Testing `159.0.8154.6` (`v1255`) | Installed locally; runs against live `next start` |
| **Local Secrets** | `.env.local` generated & gitignored | `LOCAL_PENTEST_MODE=true`, `FIRESTORE_EMULATOR_HOST=127.0.0.1:8085`, 6 distinct 256-bit hex secrets + ECDSA P-256 keypair |
| **Git Author (Repo-Local)** | `Master T <MASTER-TANKHUN@users.noreply.github.com>` | Branch: `main` (`03a130e` Phase 0 → `cfe278c`/`e4e6c08`/`e10858b` Phase 1 → Phase 2 commit) |

> **Windows Shell Reminder:** Refresh `PATH` and `JAVA_HOME` in fresh PowerShell shells:
> `$env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User"); $env:JAVA_HOME = [System.Environment]::GetEnvironmentVariable("JAVA_HOME","Machine")`

> **Stryker Memory-Safe Run Rule (Prevents Drive C Pagefile Swap Spike):**
> Native Rust `@node-rs/argon2` allocates `19.5 MiB` outside V8 per hash. Always run Stryker with:
> `$env:NODE_OPTIONS = "--max-old-space-size=1024"; pnpm test:mutation` (and delete `.stryker-tmp` immediately after).
> `vitest.stryker.config.ts` (`fileParallelism: false`, `maxWorkers: 1`, `auth-pbt-dst.test.ts` excluded from Stryker only — still runs in `pnpm test:unit`) + `stryker.config.mjs` (`concurrency: 4`, `timeoutMS: 4000`, `maxTestRunnerReuse: 15`) keeps Drive C rock-solid (`~27.3 GB` before/after).

---

## 4. Phase 0 & Phase 1 Completed Summary (Committed `03a130e` → `e10858b`)
- **Phase 0:** Next.js `16.4.6`, React `19.3.1`, TypeScript `7.0.2`, Tailwind `4.3.5`, Firebase Admin `14.5.1`, `@google-cloud/kms@6.3.0`, `@node-rs/argon2@2.2.2`, `jose@6.2.18`, `otpauth@9.6.0`, `@simplewebauthn/{server,browser}@14.x`, `zod@4.6.7`, `@upstash/ratelimit@2.2.3`, `next-intl@4.16.2`, `pino@10.4.0`, locked `firestore.rules` & `storage.rules` (`deny all`), 18 composite indexes, fail-closed `src/env.ts` + `src/instrumentation.ts`, SHA-pinned CI, Biome + ESLint Security (100% TS/TSX), `scripts/scan-client-bundle.ts`.
- **Phase 1:** Split CSP with per-request 128-bit nonce + `'strict-dynamic'` + `no-store, private` (**M1**), sanitized `src/proxy.ts` (blocks `X-Forwarded-Host`, double-slash `Link` poisoning, encoded route policy bypass), plus all 17 hardened modules in `src/server/security/*` (`headers`, `ip`, `hkdf`, `argon2`, `kms`, `envelope`, `jwt`, `totp`, `backup-codes` 80-bit **M2**, `csrf`, `rate-limit`, `redirect`, `password-policy`, `safe-markdown`, `audit-signer` **M3**, `turnstile`, `logger`). Hardened through 3-pass Doubt Gate 1 (`F01`–`F24`) + Post-Fix Regression Audit (`R1`–`R12`).

---

## 5. Phase 2 Completed Deliverables & Doubt Gate 2 Hardening (2026-12-07)

### Core Implementation + Doubt Gate 2 Fixes (`P2-01`–`P2-23`, Plan Mutations `M4`–`M6`)
1. **Infrastructure & Adapters:**
   - `src/server/firebase/admin.ts`: `globalThis`-cached Firebase Admin singleton safe across Next.js 16 Turbopack chunk boundaries.
   - `src/server/security/runtime.ts`: `getKmsProvider()`, `globalThis`-shared `getRateLimiter()`, `getAuditKeyRing()`, `deriveServerPurposeKey()`.
   - `src/server/audit/log.ts`: 16-shard transactional hash-chained writer (`audit_heads/shard_{0..15}`, `audit_logs/s{shard}_{seq}` + 180d `expiresAt`, ECDSA P-256 critical signing), default `LocalFileAuditAnchorSink` off-Vercel, 500-doc `startAfter` paginated `verifyAllAuditShards()` anchoring `seq > 1` from ECDSA-verified `audit_checkpoints` + asserting tail `(seq, entryHash)` against `audit_heads/shard_{N}` (`P2-17`).
   - `src/server/mail/outbox.ts` & `scripts/sweep-outbox.ts` (`pnpm outbox:sweep`): Transactional encrypted `email_outbox`, transactional `"sending"` 60s lease, terminal `"dead_letter"` at 5 failures, `payloadEnc: null` scrub on `"sent"`, `orderBy("createdAt", "asc")` sweep, `getServerEnv().EMAIL_FROM`, Resend `{ idempotencyKey: outboxId, signal: AbortSignal.timeout(10_000) }` (`P2-13`, **M6**).
2. **Hardened `SecureAuth` Core (`src/server/auth/*`):**
   - `cookies.ts` & `route-guard.ts`: `applyMfaSetupCookie` & `clearStaleAuthCookiesForMfaVerify` purge stale cookies; `resolveEnrollmentActor` fails closed `401` if `sd_access` + `sd_mfa_setup` coexist (`P2-02`) and enforces `assertStepUpFresh(session)` on all 4 post-MFA enrollment routes (`P2-03`); `verifyPreAuthRouteCsrf` accepts verified `sd_refresh` and `sd_mfa_setup` bindings (`P2-18`); `getRouteRequestMeta` forwards `socketIp` (`P2-09`) and `src/env.ts` forbids `TRUST_PROXY_MODE="none"` in real production.
   - `helpers.ts`: Streaming chunk-bounded `readBoundedJsonBody` (`request.body.getReader()`, immediate `413` cancel on byte cap — `P2-14`), `extractRequestMeta` `socketIp` passthrough, `hmacEmail`, `computeRefreshTokenMac`, `computeUaHash`.
   - `session.ts` & `refresh.ts`: Dedicated `session_families/{familyId}` tombstone collection (**M4**, `P2-05`) checked in `requireSessionCore` & `rotateRefreshToken` and revoked atomically inside refresh tx (closes concurrent-refresh TOCTOU); chunked batch revocation (`MAX_FIRESTORE_BATCH_WRITES = 400`, fixes Firestore 500-write batch crash); `requireMfaSetupSessionCore` rejects `user.mfaEnabled === true` (`P2-01`); `verifyRefreshCookieForSessionBinding` supports expired-access CSRF refresh & logout revocation (`P2-08`).
   - `signup.ts`: Atomic `email_index` (`pendingExpiresAt` 24h TTL + atomic reclamation of expired unverified reservations — `P2-16`) + `users` + `workspaces` + `auth_tokens` + `email_outbox`, zero enumeration, Turnstile `expectedAction`/`expectedHostname` (`P2-07`), `verifyEmailToken` checks `user.status === "active"` and `email_index.uid === tokenData.uid`.
   - `login.ts`: 15 expanded `ROUTE_RATE_LIMITS` (**M5**, `P2-06`: `loginEmailIp: 5`, `loginEmail: 20`, `forgotPasswordEmail: 5`, `verifyEmailIp: 15`, `resetPasswordIp: 10`, `passkeyOptionsIp: 20`, `mfaSetupUser: 10`, `csrfIp: 60`, etc.), Turnstile `expectedAction`/`expectedHostname`, `mfa_challenges.sessionVersion` binding (`P2-10`), `actorUid: null` on unauthenticated `auth.login.failed` (`P2-12`).
   - `mfa.ts`: Atomic `input.issueSession && user.mfaEnabled` abort (`P2-01`), `409 TOTP_ALREADY_ENABLED` guard (`P2-03`), 5-attempt cap on `totp_setup` (`P2-06`), in-tx `sessionVersion` + status re-verification (`P2-10`), `actorUid: null` on failed MFA verify (`P2-12`).
   - `passkeys.ts`: `@simplewebauthn/server@14.1.0` FIDO2 L3 — passes `counter: 0` to `verifyImpl` so cryptographic signature verification ALWAYS executes before our atomic Firestore tx enforces monotonic counter progression (`freshPk.counter > 0 && newCounter <= freshPk.counter` → ECDSA `auth.mfa.passkey_counter_anomaly` + `401`, `P2-04`); `MAX_PASSKEYS_PER_USER = 10` enforced pre-check + in-tx (`P2-19`); fail-closed `401 INVALID_CHALLENGE` on explicit invalid `mfaChallengeToken` + tx-returned `backupCodes` (`P2-15`); narrowed WebAuthn `transports` Zod enum.
   - `password-reset.ts`: O(1) atomic `users.activeResetTokenHash`, in-tx `freshUser.status` & `freshUser.passwordHash` re-check, atomic `sessionVersion` bump inside tx + chunked `revokeAllUserSessions(..., { bumpSessionVersion: false })` (`P2-11`), 5-attempt cap on `reset_password` (`P2-06`), Turnstile `expectedAction`/`expectedHostname` (`P2-07`).
3. **16 Auth API Routes & Bilingual UI (Modules 1–3 + `/app` DAL Gate):**
   - All 16 routes under `src/app/api/auth/*`, plus `TurnstileField.tsx` (`@marsidev/react-turnstile`), `auth-client.ts` (`isSafeClientPath`, `resolveAuthErrorMessage`, `coordinatedRefreshSession`), `auth-messages.ts`, `messages/{en,th}.json`, accessible `role="tablist"`/`role="tab"`/`aria-selected` in MFA forms, `AppSessionBar` `try/finally` logout (`P2-20`–`P2-23`).
4. **Tests Added in Phase 2:**
   - `tests/helpers/fake-firestore.ts` (real 500-write batch limit + `startAfter` cursor pagination)
   - `tests/unit/{infra-audit-outbox,auth-session-cookies,auth-flows,auth-mfa-passkeys,auth-hardening-edges,auth-rsc-wrappers,auth-doubt-gate2,auth-doubt-gate2-coverage,auth-mutation-kill,auth-pbt-dst}.test.ts` (includes **Stage 3 `fast-check` PBT** + **Stage 3.5 Light Deterministic Stateful Simulation** verifying 8 invariants + 16-shard ECDSA audit chain)
   - `tests/integration/auth-emulator.test.ts` (Real Firestore Emulator)
   - `tests/e2e/auth-concurrency-passkey.spec.ts` (Playwright CDP WebAuthn Virtual Authenticator + Multi-Tab Refresh + Axe WCAG AA)

### Final Verified Phase 2 Gate Results (All Exit 0 — 2026-12-07, Fresh Runs After Final Byte)
| Gate | Command | Verified Result |
|---|---|---|
| **Format + Typecheck + Lint** | `pnpm format && pnpm typecheck && pnpm lint` | **Exit 0** — Biome `137 files` (0 errors, 0 warnings), `tsc --noEmit`, ESLint Security (0 errors, 0 warnings) |
| **Unit + Stage 3 PBT + Stage 3.5 DST** | `pnpm test:unit` | **Exit 0** — **31/31 files, 167/167 tests passed** (`2.51s`) |
| **Stryker Mutation Gate (`>= 80%`)** | `$env:NODE_OPTIONS="--max-old-space-size=1024"; pnpm test:mutation` | **Exit 0 — `81.79%` total (`83.22%` covered)** across 26 files / 6,080 mutants (`4,899 killed`, `70 timeout` — `auth/*`: `82.53%`, `security/*`: `81.21%`); Drive C stable `27.32 → 27.31 GB` |
| **Real Firestore Emulator Integration** | `pnpm test:integration` | **Exit 0 — 1/1 passed** (`6.28s`, real Firestore Emulator) |
| **Production Build & Bundle Scan** | `pnpm build && pnpm scan:bundle` | **Exit 0 — `145.95 KB` gzipped** (`<= 190 KB` budget), **0 Firebase keys, 0 secrets, 0 `.map` files** |
| **Playwright E2E + Real Emulator** | `pnpm exec firebase emulators:exec --only firestore "pnpm test:e2e"` | **Exit 0 — 5/5 passed** (`13.4s`, CDP Passkey Virtual Authenticator + Multi-Tab Refresh + 0 Axe violations + Split CSP) |
| **Firestore & Storage Rules** | `pnpm test:rules` (unchanged `deny all` rules) | **Exit 0 — 2/2 files, 5/5 tests passed** |

---

## 6. Post-`/compact` Memory & Stage Checkpoint (2026-12-07)
- **Current Stage:** Phase 2 committed cleanly on `main`.
- **External Review Workspace (Gitignored, User-Run):**
  - `Review/2026-12-07_Opus-5.5/PROMPT.md` — Full-codebase (Phase 0–Phase 2) audit prompt for **Opus 5.5**; all Opus 5.5 outputs stay strictly inside `Review/2026-12-07_Opus-5.5/`.
- **Other Gitignored Local Artifacts:**
  - `INTERNAL-AI-PENTEST-AUTHORIZATION.pdf` (2-page bilingual live-deployment RoE/LoA; `PENDING DEPLOYMENT`, test-data-only unrestricted exploitation & chaining, only restriction = cloud/host provider AUP compliance).
  - `sentineldesk-auth-security-bundle.txt` (26-file `auth/*` + `security/*` snapshot).
- **What To Do Next Session:**
  1. Check with user whether **Opus 5.5** produced findings in `Review/2026-12-07_Opus-5.5/` to reconcile & fix via TDD first.
  2. Otherwise proceed to **Phase 3 (Core Domain: Dashboard, Assets, Findings FSM + Stage 3.5 DST, Remediations, Checklists, Scoped PATs, Workspace RBAC)**.
