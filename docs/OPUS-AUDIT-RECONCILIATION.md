# Opus 5.5 + Extra Audit & Doubt Gate 3 Reconciliation — SentinelDesk

> **Date:** 2026-12-08 (Finalized 2026-12-25)  
> **Owner:** `Master T` (`https://github.com/MASTER-TANKHUN`)  
> **Branch:** `fix/opus-extra-remediation` (from `main` `f725f40`, merged into `main`)  
> **Plan Mutations Recorded:** **M7–M10** (and **M11** for Phases 3–6 Super-Admin Console & Anti-Outage Resilience) in [Plan.md](../Plan.md)  
> **Locked Decisions:** **D1=C** · **D2=30d** · **D3=A** (offline breached corpus) · **D4=`#token=` + `replaceState`** · **D5=Vercel Cron + `CRON_SECRET`** · **D6=B'** (`audit_outbox` in tx + `after()` + cron fallback) · **D7=512 bytes / 128 graphemes**

---

## 1. Opus 5.5 + Extra Findings Reconciliation (Batches B0–B7)

| ID | Source | Final Sev | Verdict | Fix Summary | Regression Test(s) |
|---|---|---|---|---|---|
| **OPUS-01** | Opus + Extra F-01 | Medium | **Fixed (B1.1)** | Enforced `loginIp` → Turnstile (`expectedAction`/`expectedHostname`) → `loginEmailIp` + `login_throttle` → `loginEmail` (`src/server/auth/login.ts`). | `tests/unit/auth-flows.test.ts` (B1.1 OPUS-01) |
| **OPUS-02** | Opus | Medium | **Fixed (B3.2)** | `sweepPendingOutbox` queries `["pending", "failed", "sending"]` (transactional lease guard skips live leases); `dead_letter` scrubs `payloadEnc: null` and refreshes 30d `ttlAt` (`src/server/mail/outbox.ts`). | `tests/unit/b3-lifecycle-durability.test.ts` (B3.2) |
| **OPUS-03** | Opus | Medium | **Fixed (B3.4 + DG-H1)** | `loadVerifiedCheckpoints` reads `audit_checkpoint_heads/latest` + full `DocumentSnapshot` cursor pagination (no `limit(20)` cliff); `verifyAllAuditShards` anchors post-checkpoint tail from highest verified `cpSeq`, rejects head rewind (`HEAD_REWOUND_BELOW_CHECKPOINT`), rejects tampered checkpoint docs, enforces non-expired pre-checkpoint contiguity, and permits genuine >180d TTL pruning below verified checkpoints (`src/server/audit/log.ts`). | `tests/unit/auth-doubt-gate2.test.ts` (OPUS-03 B3.4), `tests/unit/doubt-gate3-remediation.test.ts` (DG-H1) |
| **OPUS-04** | Opus | Medium | **Fixed (B3.1)** | Added `ttlAtFromMs(ms)` (`src/server/firebase/admin.ts`) and parallel `ttlAt: Timestamp` across all 8 expiring collections; added 8 `"ttl": true` `fieldOverrides` + `audit_outbox(status, createdAt)` index in `firestore.indexes.json`; `session_families.ttlAt` extends on rotate and holds tombstone `>= max(session.expiresAt, now + 7d)` on revoke. | `tests/unit/b3-lifecycle-durability.test.ts` (B3.1), `tests/integration/auth-emulator.test.ts` |
| **OPUS-05** | Opus + Extra | Medium | **Fixed (B1.2 + DG-M4)** | `UpstashRateLimiter` sets explicit `timeout: 3_000`, bounded Redis `retry: { retries: 1 }` + `AbortSignal.timeout(3_000)` (prevents Node.js `unhandledRejection` crash), and fails **closed** (`429` + `Retry-After`) on `reason === "timeout"`, zero-limit timeout, or HTTP/network throws (`src/server/security/rate-limit.ts`). | `tests/unit/security-ratelimit.test.ts`, `tests/unit/doubt-gate3-remediation.test.ts` (DG-M4) |
| **OPUS-06** | Opus + Extra F-02 | Medium | **Fixed (B1.3 + DG-M2 + DG-M5)** | Added per-account `users.mfaFailedCount` / `mfaLockedUntil` enforced atomically inside `verifyMfaChallenge` and post-signature passkey commit tx (10 failures → 15m/30m/60m escalating lockout, `mfa_locked_alert` email pre-encrypted outside tx, ECDSA-signed `auth.mfa.locked`). | `tests/unit/auth-mfa-passkeys.test.ts` (OPUS-06), `tests/unit/doubt-gate3-remediation.test.ts` (DG-M2, DG-M5) |
| **OPUS-07** | Opus | Medium | **Fixed (B2.5 + DG-M6)** | Added `/[locale]/auth/resume` + `ResumeSession.tsx` (`coordinatedRefreshSession()` + StrictMode-safe `sessionStorage` loop-breaker) and updated `src/app/[locale]/app/page.tsx` to redirect 401 `AuthError` to `/auth/resume?next=`. | `tests/e2e/auth-concurrency-passkey.spec.ts` |
| **OPUS-08** | Opus | Medium | **Fixed (B1.4 + DG-M7)** | Discoverable passkey options seal `{ challenge, uaHash, expMs, flow }` into an AES-256-GCM cookie (`WEBAUTHN_CHALLENGE_SEAL` HKDF key, 0 Firestore writes); single-use `auth_tokens/{sha256("webauthn-used:v1:" + challenge)}` checked before hardware counter check and written only after signature verification (`src/server/auth/cookies.ts`, `src/server/auth/passkeys.ts`). | `tests/unit/auth-mfa-passkeys.test.ts` (OPUS-08), `tests/unit/doubt-gate3-remediation.test.ts` (DG-M7) |
| **F-03** | Extra | Medium | **Fixed (B2.1)** | Refresh grace window uses in-tx `txNowMs = deps.now()` and tolerates `-2000ms <= elapsed <= 5000ms` cross-instance clock skew (`src/server/auth/refresh.ts`), plus `clockTolerance: 2` in `verifyAccessToken`/`verifyMfaSetupToken` (`src/server/security/jwt.ts`). | `tests/unit/auth-doubt-gate2.test.ts` (F-03), `tests/unit/doubt-gate3-remediation.test.ts` (DG-M6) |
| **F-04** | Extra | Medium | **Fixed (B2.2, D1=C)** | Normalized UA family (`browserFamily|osFamily|mobile` under `ua:v2:`) in `computeUaHash` (`src/server/auth/helpers.ts`) + active-token mismatch soft-fail revoking only that `sid` with non-critical `auth.session.ua_changed` (`src/server/auth/refresh.ts`). | `tests/unit/auth-session-cookies.test.ts` (F-04) |
| **OPUS-09** | Opus + Extra F-05 | Low | **Fixed (B1.5)** | Re-keyed `refresh` per `sid` (5/m) + `refreshIp` (600/15m), `mfaVerify` per `challengeHash` (10/15m) + `mfaVerifyIp` (120/15m), `loginIp` (60/15m) across 18 NAT-safe buckets (`src/server/security/rate-limit.ts`). | `tests/unit/auth-mfa-passkeys.test.ts` (OPUS-09) |
| **OPUS-10** | Opus | Low | **Fixed (B4.4)** | Fixed `extractRequestMeta` (`src/server/auth/helpers.ts`) to hash raw `clientIp` and made `normalizeIpForRateLimit` (`src/server/security/ip.ts`) idempotent on IPv6 `/64` CIDRs. | `tests/unit/b4-mfa-account-hygiene.test.ts` (OPUS-10) |
| **OPUS-11** | Opus | Low | **Fixed (B2.6 + CQ-1)** | Added `__Host-sd_{access,mfa_setup,csrf}` and `__Secure-sd_{refresh,webauthn_ch}` in secure mode via unified `COOKIE_SPEC` (`src/server/auth/cookies.ts`, `src/lib/auth-client.ts`). | `tests/unit/auth-session-cookies.test.ts` (OPUS-11) |
| **OPUS-12** | Opus | Low | **Fixed (B2.4, D2)** | Enforced 30-day non-admin absolute session lifetime (`USER_ABSOLUTE_TIMEOUT_MS`) across `requireSessionCore` and `rotateRefreshToken` (`src/server/auth/session.ts`, `src/server/auth/refresh.ts`). | `tests/unit/auth-session-cookies.test.ts` (OPUS-12) |
| **OPUS-13** | Opus | Low | **Fixed (B4.5)** | Required `NEXT_PUBLIC_TURNSTILE_SITE_KEY` in `assertFailClosedProductionConfig` (`src/env.ts`). | `tests/unit/b4-mfa-account-hygiene.test.ts` (OPUS-13) |
| **OPUS-14** | Opus + Extra | Low | **Fixed (B4.6, D3=A + DG-M3)** | Added server-only offline breached corpus (`src/server/security/data/breached-corpus.ts`), leetspeak unmapping (both pre-stem and post-stem), QWERTY keyboard-walk/sequential/chunk-repeat detection, and external `isBreached` hook (`src/server/security/password-policy.ts`). | `tests/unit/b4-mfa-account-hygiene.test.ts`, `tests/unit/doubt-gate3-remediation.test.ts` (DG-M3) |
| **OPUS-15** | Opus + Extra F-09 | Low | **Fixed (B3.5, D6=B')** | Implemented transactional `audit_outbox` (`enqueueAuditOutboxInTransaction` + atomic 3-doc `drainAuditOutboxEntry` + `after()` `scheduleAuditOutboxDispatch` + cron sweep fallback) and atomic `writeSessionInTx` across MFA/passkey enrollment & verification. | `tests/unit/b3-lifecycle-durability.test.ts` (B3.5) |
| **OPUS-16** | Opus | Low | **Fixed (B6.1–B6.4)** | Widened `stryker.config.mjs` to all 34 files (`src/server/**/*.ts`, `src/proxy.ts`, `src/env.ts`, `incremental: false`, `break: 80`); added `test:integration` + Playwright `e2e` jobs to `.github/workflows/ci.yml` and weekly `.github/workflows/mutation.yml`; pushed full 34-file mutation score from `72.74%` to **`84.33%` (Exit 0)**. | `tests/unit/route-guard-and-proxy.test.ts`, `tests/unit/b6-mutation-kill-widened.test.ts`, `tests/unit/b6-mutation-kill-security-infra.test.ts`, `tests/unit/b6-mutation-kill-auth-audit.test.ts` |
| **X-01** | Extra | Low | **Fixed (B4.1)** | `confirmTotpSetup` preserves existing `backupCodeHashes` (returns `backupCodes: null` when already present); `MfaSetupForm.tsx` redirects cleanly when `backupCodes` is null. | `tests/unit/b4-mfa-account-hygiene.test.ts` (X-01) |
| **X-02** | Extra | Low | **Fixed (B2.7 + Info-2)** | Enforced strict UUID `^sid_[0-9a-f]{8}-...$` & secret regex in `parseRefreshCookieValue` (`src/server/auth/helpers.ts`), preventing `/` path traversal 500s. | `tests/unit/auth-session-cookies.test.ts` (X-02) |
| **X-03** | Extra | Low | **Fixed (B4.3)** | `confirmPasswordReset` reads `email_index/{emailHash}` before writes, sets `emailVerified: true` and `email_index.status = "active"`, and `verify_email` template includes bilingual "ignore this email" safety notice. | `tests/unit/b4-mfa-account-hygiene.test.ts` (X-03) |
| **X-04** | Extra + Opus | Low | **Fixed (B2.3)** | Stamped `revokedReason` (`logout`/`password_reset`/`admin`/`ua_changed`); `rotateRefreshToken` returns 401 without false family kill or critical `replay_detected` alert on explicit revocation. | `tests/unit/auth-session-cookies.test.ts` (X-04) |
| **SD-11** | Self (rev 2) | Low | **Fixed (B4.2)** | Passed `expectedSessionVersion` from `EnrollmentActor` into `confirmTotpSetup` & `finishPasskeyRegistration` and enforced inside business tx. | `tests/unit/b4-mfa-account-hygiene.test.ts` (SD-11) |
| **SD-08** | Self (rev 2) | Low | **Fixed (B2.9)** | Revocation sweeps (`revokeTokenFamily`, `revokeAllUserSessions`) skip already-rotated sessions (`!s.revokedAt && !s.rotatedAt`). | `tests/unit/auth-session-cookies.test.ts` (SD-08) |
| **EX-B** | Extra + Opus | Low | **Fixed (B2.8)** | Missing `session_families/{fid}` fails **closed** (`401`) across `requireSessionCore`, `verifyRefreshCookieForSessionBinding`, and `rotateRefreshToken`. | `tests/unit/auth-session-cookies.test.ts` (EX-B) |
| **EX-E (D7)** | Extra | Low | **Fixed (B4.6 + DG-M1)** | Raised caps to `512` UTF-8 bytes / `128` graphemes (`argon2.ts`, `password-policy.ts`, route Zod `.max(512)`, and HTML `maxLength={512}` on `SignupForm`/`ResetPasswordForm` so Thai passphrases never truncate). | `tests/unit/b4-mfa-account-hygiene.test.ts`, `tests/unit/doubt-gate3-remediation.test.ts` (DG-M1) |
| **OPUS-17** | Opus | Info | **Fixed (B5.1)** | Completed WAI-ARIA APG Tabs (`id`, `aria-controls`, `role="tabpanel"`, `aria-labelledby`, roving `tabIndex`, `ArrowRight`/`ArrowLeft`/`Home`/`End` focus) in `MfaVerifyForm` & `MfaSetupForm`, filtering by `availableMethods`. | `tests/unit/b5-ui-client-defense.test.ts`, `tests/e2e/auth-concurrency-passkey.spec.ts` |
| **OPUS-18** | Opus | Info | **Fixed (B5.3, D4 + DG-H2)** | Switched `verifyUrl`/`resetUrl` to `#token=`, dropped `searchParams` from both pages, added `extractAndScrubFragmentToken()` (`history.replaceState`), guarded StrictMode double-effect (`setToken((prev) => extracted || prev)`). | `tests/unit/b5-ui-client-defense.test.ts`, `tests/unit/doubt-gate3-remediation.test.ts` (DG-H2), `tests/e2e/auth-concurrency-passkey.spec.ts` |
| **OPUS-19** | Opus | Info | **Fixed (B5.2)** | Hardened `isSafeClientPath` (`src/lib/auth-client.ts`) to reject `\p{Cc}` control characters and `/@`. | `tests/unit/b5-ui-client-defense.test.ts` |
| **OPUS-20** | Opus | Info | **Fixed (B3.6 + DG-M2 + Low-3)** | Added pure-TS Castagnoli CRC-32C (`src/server/security/crc32c.ts`, RFC 3720 verified), enforced full request/response CRC-32C + `response.name` validation in `GcpKmsProvider`, and moved **all** KMS encrypt/decrypt calls outside Firestore `runTransaction` callbacks. | `tests/unit/b3-lifecycle-durability.test.ts` (B3.6), `tests/unit/doubt-gate3-remediation.test.ts` (DG-M2, DG-Low) |
| **OPUS-21** | Opus | Info | **Fixed (B6.3)** | Expanded `.github/CODEOWNERS` to cover `firestore.indexes.json`, `vercel.json`, `src/server/{audit,mail,firebase,internal}/`, `src/app/api/`, test configs, and `.github/`. | Repo config verified |
| **OPUS-22** | Opus | Info | **Fixed (B3.3, D5)** | Added `CRON_SECRET` (7th distinct secret, required in prod, banned from client bundle), `src/server/internal/cron.ts`, `src/app/api/internal/cron/[job]/route.ts` (SHA-256 + `timingSafeEqual`, explicit `no-store`), and `vercel.json`. | `tests/unit/b3-lifecycle-durability.test.ts` (B3.3), `tests/integration/auth-emulator.test.ts` |
| **OPUS-23** | Opus | Info | **Deferred (Phase 4)** | Step-up re-auth endpoint updating `stepUpAt` on active `sid` scheduled for Phase 4 Account Settings & Super-Admin Console (**M11**). | Tracked in `Plan.md` |
| **OPUS-24** | Opus | Info | **Fixed (B4.7)** | Removed `verificationToken`/`resetToken` from service return shapes; replaced with `deps.onTokenIssued?.(purpose, token)` test hook. | `tests/unit/b4-mfa-account-hygiene.test.ts` (OPUS-24) |
| **EX-G/H/I/J/K/N** | Extra | Info ×6 | **Fixed (B1–B4)** | In-tx `totpSecretEnc` ciphertext identity check (`EX-G`), non-admin `lastSeenAt` warn catch (`EX-H`), bounded 16-entry PEM cache (`EX-I`), passkey `\p{Cc}|\p{Cf}` strip (`EX-J`), `.`/`..` → `private` zone (`EX-K`), post-reset `login_throttle` clear (`EX-N`). | `tests/unit/b4-mfa-account-hygiene.test.ts`, `tests/unit/security-headers.test.ts` |
| **CQ-1/2/3/4/7** | Opus B7 | Info | **Fixed (B2–B7)** | Unified `COOKIE_SPEC` (`CQ-1`), `jsonAuthError` helper across all 13 auth routes (`CQ-2`), unified `drainOrScheduleAuditOutbox` (`CQ-3`), shared `isRealProductionRuntime` (`CQ-4`), dynamic `import("@simplewebauthn/browser")` (`CQ-7`, shrank bundle to `146.94 KB` gz). | `tests/unit/route-guard-and-proxy.test.ts`, `pnpm scan:bundle` |
| **Extra trailing `/`** | Extra | — | **Dismissed** | `resolveAuthDeps` (`src/server/auth/types.ts`) already strips trailing `/` from `appBaseUrl`. | Verified in `tests/unit/route-guard-and-proxy.test.ts` |
| **Extra rotation runbook** | Extra | Info | **Accepted** | Documented key rotation runbook in `docs/VERCEL-PROD-CHECKLIST.md` §4. | `docs/VERCEL-PROD-CHECKLIST.md` |
| **NV-1 / NV-2 / NV-3** | Opus | — | **Staging Gate** | Documented live Vercel/staging validation checklist in `docs/VERCEL-PROD-CHECKLIST.md` §5. | `docs/VERCEL-PROD-CHECKLIST.md` |

---

## 2. Doubt Gate 3 (2-Subagent Read-Only Adversarial Audit on M7–M10)

Two fresh-context read-only reviewers audited all M7–M10 changes and uncovered **2 High + 7 Medium + Low polish findings**, every one independently verified and fixed via strict TDD in `tests/unit/doubt-gate3-remediation.test.ts`:

- **DG-H1 (`src/server/audit/log.ts`):** Closed pre-checkpoint fresh-entry deletion (`UNEXPECTED_PRE_CHECKPOINT_GAP`), `cpSeq` deletion + history forgery (`MISSING_CHECKPOINT_ENTRY` + full intermediate checkpoint map), tampered checkpoint doc skipping (`TAMPERED_CHECKPOINT_DOCUMENT`), and switched cursors to `DocumentSnapshot`.
- **DG-H2 (`VerifyEmailForm.tsx`, `PasswordResetForms.tsx`):** Prevented React 19 StrictMode double-effect from clobbering `#token=` with `""` after `extractAndScrubFragmentToken()` scrubbed `window.location.hash`; wired `resolveAuthErrorMessage` in `VerifyEmailForm`.
- **DG-M1 (`SignupForm.tsx`, `PasswordResetForms.tsx`):** Raised `maxLength` from `128` to `512` so valid Thai 64–128 grapheme passphrases (>128 UTF-16 code units, <=512 UTF-8 bytes) are never silently truncated.
- **DG-M2 (`src/server/auth/mfa.ts`):** Removed the in-tx `enqueueEmailInTransaction` KMS fallback under concurrent MFA failure bursts; tx now aborts with `need_lock_email`, pre-encrypts outside tx, and retries once (0 KMS calls inside any tx).
- **DG-M3 (`src/server/security/password-policy.ts`):** Added post-stem `unleet(rootStem)` check so leetspeak + trailing-digit passwords (`P4ssw0rd12345`, `W3lc0me12345`, `S3nt1n3ld3sk!2026`) are rejected.
- **DG-M4 (`src/server/security/rate-limit.ts`):** Bounded Upstash Redis retries + `AbortSignal.timeout(3_000)` and wrapped `limit()` in `try/catch` fail-closed `429` (eliminating Node.js 26 `unhandledRejection` crashes and raw `500` error leaks).
- **DG-M5 (`src/server/auth/passkeys.ts`):** Removed unauthenticated pre-signature MFA lockout oracle on discoverable passkey verify (`boundUid === null`); lockout still enforced atomically post-signature.
- **DG-M6 (`jwt.ts`, `app/page.tsx`, `ResumeSession.tsx`):** Added `clockTolerance: 2` to JWT verification, restricted `app/page.tsx` redirect to `AuthError (401)`, and added StrictMode-safe `sessionStorage` loop-breaker (recording stamp only after `res.ok === true`, verified live by Playwright E2E).
- **DG-M7 (`src/server/auth/passkeys.ts`):** Checked `statelessUsedRef` before hardware counter comparison inside commit tx so replaying a used hardware passkey assertion returns `401 INVALID_CHALLENGE` without committing a false critical `auth.mfa.passkey_counter_anomaly` alert, plus `+5m` TTL skew cushion on `webauthn_used`.
- **Low/Info Polish:** Sequential `loginEmailIp` + `login_throttle` before global `loginEmail` + safe `login_throttle.update().catch()` (`login.ts`); `users/{uid}` check in `startPasskeyAuthentication` (`passkeys.ts`); strict `/^\d+$/` CRC32C parsing & `response.name` check (`kms.ts`); transactional late-worker `"sent"` guard (`outbox.ts`); explicit `Cache-Control: no-store, private` on cron route; safe `decodeURIComponent` in `readCsrfCookie` (`auth-client.ts`).

---

## 3. PoC Inversion Verification (`Review/2026-12-07_Opus-5.5/poc/`)

Running `pnpm exec vitest run --config Review/2026-12-07_Opus-5.5/poc/vitest.poc.config.ts` confirms:
- **10 / 10 real defect PoCs FAIL (all 10 exploits are DEAD):**
  - `OPUS-01` (IPv6 `ipHash` collapse) → **FAIL (Fixed)**
  - `OPUS-03` (stranded `sending` outbox row) → **FAIL (Fixed)**
  - `OPUS-04` (pre-Turnstile victim login lockout) → **FAIL (Fixed)**
  - `EXTRA F-03` (1.5s skew sibling refresh revoking family) → **FAIL (Fixed)**
  - `EXTRA F-04` (Chrome 130→131 false replay revocation) → **FAIL (Fixed)**
  - `EXTRA X-01` (TOTP overwriting backup codes) → **FAIL (Fixed)**
  - `EXTRA X-02` (`sid` with `/` throwing 500) → **FAIL (Fixed)**
  - `OPUS-05` (Upstash timeout fail-open) → **FAIL (Fixed)**
  - `OPUS-06` (15 wrong TOTP guesses without lockout) → **FAIL (Fixed)**
  - `OPUS-08` (25 unauthenticated passkey options creating 25 docs) → **FAIL (Fixed)**
- **2 remaining non-defect tests in `poc/` (expected to remain PASS):**
  1. `OPUS-04 (supporting)` probe: diagnostic probe now prints `FakeFirestore preserves Timestamp: true` (was `false` prior to B0.1).
  2. Draft PoC `OPUS-02` (`opus-findings.poc.test.ts:83-112`): creates a single checkpoint at `seq=3`, appends `seq=4` and `seq=5`, then deletes `1, 2, 3, 4` — **deleting uncheckpointed `seq=4`**. Because no signed checkpoint covers `seq=4`, that database state is **cryptographically indistinguishable from malicious deletion of an uncheckpointed audit log**; a sound verifier **MUST** return `valid: false`. All legitimate TTL-pruning cases below a verified checkpoint (`1..2`, non-contiguous expired gap `1,3`, pruning past older `cp1=3` under newer `cp2=6` with >20 checkpoints) pass `valid: true` in `tests/unit/auth-doubt-gate2.test.ts` and `tests/unit/doubt-gate3-remediation.test.ts`.

---

## 4. Fresh Verification Gate Results (2026-12-25)

| Gate | Command | Result |
|---|---|---|
| **Format + Typecheck + Lint** | `pnpm format && pnpm typecheck && pnpm lint` | **PASS (Exit 0)** — Biome `153` files (0 errors, 0 warnings), `tsc --noEmit`, ESLint Security (0/0) |
| **Unit + Stage 3 PBT + Stage 3.5 DST** | `pnpm test:unit` | **PASS (Exit 0)** — **`39/39` files, `246/246` tests** (`5.88s`) |
| **Firestore & Storage Rules** | `pnpm test:rules` | **PASS (Exit 0)** — **`2/2` files, `5/5` tests** (`6.81s`, 100% deny-all) |
| **Real Firestore Emulator Integration** | `pnpm test:integration` | **PASS (Exit 0)** — **`1/1` passed** (`6.55s`, atomic signup, `#token=` fragment, TTL `Timestamp`, `audit_outbox` + cron sweep/checkpoint) |
| **Production Build & Bundle Scan** | `pnpm build && pnpm scan:bundle` | **PASS (Exit 0)** — **`146.98 KB` gzipped** (`<= 190 KB`), 0 Firebase keys, 0 secrets (`CRON_SECRET` forbidden), 0 `.map` |
| **Playwright E2E + Real Emulator** | `firebase emulators:exec --only firestore "pnpm test:e2e"` | **PASS (Exit 0)** — **`5/5` passed** (`14.5s`, Axe 0 violations, `#token=` scrub, ARIA tabs, Passkey Virtual Auth, `/auth/resume` silent refresh, multi-tab concurrency, Split CSP) |
| **PoC Inversion Verification** | `vitest run --config Review/2026-12-07_Opus-5.5/poc/vitest.poc.config.ts` | **10/10 real defect PoCs FAIL (Fixed)** + 1 `Timestamp` probe (`true`) + 1 draft `OPUS-02` uncheckpointed-delete PoC (`1.22s`) |
| **Widened Stryker Mutation (`B6.1`, `break: 80`)** | `$env:NODE_OPTIONS="--max-old-space-size=1024"; pnpm exec stryker run --concurrency 6` | **PASS (Exit 0) — `84.33%` total (`85.46%` covered)** across all 34 files (`8,736` mutants, `incremental: false`, `7,273` killed + `90` timeout = `7,363 / 8,731` scored, `1,253` survived, `115` no-cov, `1` error; **+11.59 pp / +1,012 net kills** over `72.74%` baseline, `58m 50s`). |

