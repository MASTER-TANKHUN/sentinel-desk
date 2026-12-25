# SentinelDesk — Phase 4 Audit & Doubt Gate Reconciliation (`M15`)

> **Date:** 2026-12-25
> **Branch:** `feat/phase4-settings-admin` (from `main` @ `666dfd0`)
> **Scope:** Modules 8 (Profile & Change-Email), 9 (Settings, Step-Up `OPUS-23`, MFA Lifecycle, Active Sessions, Personal Audit, PDPA Deletion), and 11 (M11 Ultra-Hardened Super-Admin & Audit Console) + Dual Independent Read-Only Doubt Gate Remediation (`DG4-01`–`DG4-16`).

---

## 1. Delivered Capabilities

### Module 8 — User Profile & Zero-Enumeration Change-Email
- **Service & Routes:** [profile.ts](../src/server/account/profile.ts), [GET/PATCH /api/app/profile](../src/app/api/app/profile/route.ts), [POST /api/app/change-email](../src/app/api/app/change-email/route.ts), [POST /api/auth/confirm-email-change](../src/app/api/auth/confirm-email-change/route.ts).
- **UI:** [ProfilePanel.tsx](../src/components/account/ProfilePanel.tsx), [/[locale]/app/profile](../src/app/%5Blocale%5D/app/(browse)/profile/page.tsx), [/[locale]/auth/confirm-email-change](../src/app/%5Blocale%5D/auth/confirm-email-change/page.tsx) (`hideLocaleSwitch`, `#token=` scrub via `extractAndScrubFragmentToken`, `Referrer-Policy: no-referrer`).
- **Controls:** `Intl.Segmenter` grapheme-safe Thai/Latin initials, 6 WCAG-verified avatar presets, Step-Up (`<=5m`) + current password + constant-time Zero Enumeration + zero user-supplied text in `change_email_confirm` mail + 5-attempt cap + atomic `email_index` swap + `sessionVersion` bump killing PATs & device cookies + dual security alerts + ECDSA-signed `auth.email.changed`.

### Module 9 — Step-Up Re-Auth (`OPUS-23`), Settings, MFA, Sessions & PDPA Deletion
- **Service & Routes:** [step-up.ts](../src/server/auth/step-up.ts), [settings.ts](../src/server/account/settings.ts), [route-helpers.ts](../src/server/account/route-helpers.ts), `/api/auth/step-up`, `/api/auth/step-up/passkey-options`, `/api/app/settings/{password,passkeys,passkeys/[id],totp/disable,totp/disable/confirm,backup-codes,sessions,sessions/[familyId],audit,account}`.
- **UI:** [StepUpBox.tsx](../src/components/account/StepUpBox.tsx), [SettingsPanel.tsx](../src/components/account/SettingsPanel.tsx), [/[locale]/app/settings](../src/app/%5Blocale%5D/app/(browse)/settings/page.tsx), [/[locale]/auth/confirm-mfa-disable](../src/app/%5Blocale%5D/auth/confirm-mfa-disable/page.tsx).
- **Controls:** Strictly TOTP/Passkey Step-Up (never password/backup codes), 5-password history rotation preserving original `stepUpAt` and rotating current browser while revoking all other devices/PATs/device cookies, transactional Last-MFA-Factor Guard, anti-IDOR 404 on passkey/session IDs, PDPA 2-Stage Atomic Tombstone -> Idempotent Batch Delete (`<=400`/batch) + `outbox-sweep` cron reaper (`sweepStrandedAccountDeletions`) retaining pseudonymized `audit_logs` only, clearing auth + `device` cookies on delete.

### Module 11 — M11 Ultra-Hardened Super-Admin & Audit Console
- **Service & Routes:** [guard.ts](../src/server/admin/guard.ts), [console.ts](../src/server/admin/console.ts), `/api/admin/{users,users/[uid],audit,audit/export,audit/verify,ops}`.
- **UI:** [/[locale]/admin/layout.tsx](../src/app/%5Blocale%5D/admin/layout.tsx), [/[locale]/admin/page.tsx](../src/app/%5Blocale%5D/admin/page.tsx), [/[locale]/admin/audit/page.tsx](../src/app/%5Blocale%5D/admin/audit/page.tsx), [AdminUsersPanel.tsx](../src/components/admin/AdminUsersPanel.tsx), [AdminAuditOpsPanel.tsx](../src/components/admin/AdminAuditOpsPanel.tsx).
- **Controls:** 4-Layer Super-Admin Guard (query-token & PAT block, fail-closed boot-validated `ADMIN_ALLOWED_CIDRS` IPv4/IPv6 allowlist, dual-verified Admin L3 15m idle / 8h abs session with `React.cache()` deduplication, CSRF + Step-Up `<=5m` + fail-closed admin limiters), No Self-Suspend / No Self-Demote, transactional Last-Admin Guard, Read-Only 16-Shard Audit Viewer (zero delete/edit routes), Live `verifyAllAuditShards()`, Signed JSON/CSV Export (`"admin-audit-export"` domain, anti-CSV formula sanitization, compact wire JSON `<= 4 MiB`), Ops Health Inspector + Safe Ops triggers, Audit-the-Auditor signed `admin.*` events.

---

## 2. Dual Independent Read-Only Doubt Gate Remediation (`DG4-01`–`DG4-16`)

Two independent read-only adversarial auditors reviewed every Phase 4 file (Auditor #1: Account Security; Auditor #2: Super-Admin, Audit, Indexes & UI). All **16 verified findings** (5 High, 8 Medium, 3 Low) were closed via TDD:

| ID | Severity | Finding Summary | Root-Cause Fix & Verification |
|---|---|---|---|
| **DG4-01** | High | Active `reset_password` tokens survived `changeUserPassword` (`activeResetTokenHash: null` bypassed `!== null` guard) & `confirmEmailChange`; `requestPasswordReset` lacked in-tx email/sv check | Atomically invalidate `activeResetTokenHash`, `activeChangeEmailTokenHash`, `activeMfaDisableTokenHash` in `changeUserPassword` & `confirmEmailChange`; reject `activeResetTokenHash === null` & mismatched `sessionVersion` in `confirmPasswordReset`; check `user.email`/`sessionVersion` in `requestPasswordReset` tx (`phase4-doubt-gate-remediation.test.ts`). |
| **DG4-02** | High | Deterministic Zero-Enumeration oracle in `requestEmailChange` via personal audit log & prior token invalidation | Always invalidate prior `activeChangeEmailTokenHash` and enqueue identical `auth.email.change_requested` audit event (zero target metadata) even when target email is unavailable (`phase4-doubt-gate-remediation.test.ts`). |
| **DG4-03** | High | Interrupted PDPA Stage 2 permanently stranded user PII & bricked `email_index` while Stage 1 prematurely sent `"permanently deleted"` email | Moved `account_deleted_alert` enqueue into Stage 2 completion tx; extracted idempotent `completeAccountDeletion` + added `sweepStrandedAccountDeletions` cron reaper in `outbox-sweep` (`phase4-doubt-gate-remediation.test.ts`). |
| **DG4-04** | Medium | Passkey Step-Up passed `counter: passkey.counter` to `@simplewebauthn/server` (making `PASSKEY_COUNTER_ANOMALY` unreachable), omitted in-tx `mfaLockedUntil`/`emailVerified`/`mfaEnabled`/`expiresAt` checks, and left challenge unconsumed on failure | Passed `counter: 0` (mirroring `passkeys.ts`), atomically claimed single-use challenge before verification, and enforced full in-tx lockout & account-state checks returning `429` with `Retry-After` (`phase4-doubt-gate-remediation.test.ts`). |
| **DG4-05** | Medium | `changeUserPassword` omitted `stepUpAt` in `writeSessionInTx`, letting password rotation extend the 5-minute MFA step-up clock | Preserved `stepUpAt: session.stepUpAt` on rotated session (`phase4-doubt-gate-remediation.test.ts`). |
| **DG4-06** | Medium | `listActiveSessions` lacked `updatedAt DESC` ordering (>50 stale families hid live sessions), emitted ghost sessions when `sessions/{currentSid}` was missing, and checked admin idle against `fam.updatedAt` | Updated `session_families` index to `(uid ASC, revokedAt ASC, updatedAt DESC)`, queried newest first + always checked `session.familyId`, required live unrotated/unexpired `sessions/{currentSid}`, and checked admin idle against `sDoc.lastSeenAt` (`phase4-doubt-gate-remediation.test.ts`). |
| **DG4-07** | Medium | Missing dedicated fail-closed rate limit on Module 9 MFA mutations (`requestTotpDisable`, `confirmTotpDisable`, `regenerateUserBackupCodes`, `deleteUserPasskey`) & pre-validation KMS amplification | Added `mfaMutationUser` (10/15m, fail-closed), pre-validated `pkRef`/`tokenRef` ownership before calling Cloud KMS, and added `tx.update(userRef)` write-write serialization in `deleteUserPasskey` (`phase4-doubt-gate-remediation.test.ts`, `security-ratelimit.test.ts`). |
| **DG4-08** | Low | `verifyRouteCsrf` omitted `Cache-Control: no-store, private` on 403 error responses | Attached `Cache-Control: no-store, private` directly in `verifyRouteCsrf`. |
| **DG4-09** | High | `isIpAllowedByCidrs` failed OPEN on comma-only strings (`","`), mishandled RFC 4291 IPv4-mapped IPv6 CIDRs (`::ffff:10.0.0.0/104`), and lacked boot-time env validation | Failed closed when split entries are empty, inspected raw IP family before unwrapping mapped IPv6 (requiring `/96..128`), and added boot-time `validateAdminAllowedCidrs` check in `src/env.ts` (`phase4-doubt-gate-remediation.test.ts`). |
| **DG4-10** | High | `authRequestJson` skipped 401 silent refresh on session-authenticated `/api/auth/*` endpoints (`StepUpBox` & Passkey enrollment broke after 15m) & `"UNAUTHORIZED"` missing in error copy | Enabled one-shot `coordinatedRefreshSession()` retry on `/api/auth/step-up*`, `/api/auth/passkeys/register/*`, `/api/auth/mfa/totp/*` strictly when `code` is `UNAUTHORIZED`/`SESSION_EXPIRED`; added bilingual `"UNAUTHORIZED"` error copy. |
| **DG4-11** | Medium | `GET /api/admin/audit/export` pretty-printed JSON (`null, 2`), inflating 4.0 MiB exports to ~4.95 MiB (> Vercel 4.5 MiB limit) after logging `"success"` | Switched to compact `JSON.stringify(exported.report)` and reserved 64 KiB envelope headroom (`MAX_ADMIN_EXPORT_BYTES - 65_536`) (`phase4-doubt-gate-remediation.test.ts`). |
| **DG4-12** | Medium | Pre-transaction `email_index` lookup in `updateAdminUserStatus`/`updateAdminUserRole` risked silent `sessionVersion` drift if target changed email concurrently | Removed pre-tx read and derived `email_index` ref strictly inside `runTransaction` from fresh `target.email` (`phase4-doubt-gate-remediation.test.ts`). |
| **DG4-13** | Medium | `StepUpBox` kept stale green `"Step-up active"` badge when parent flipped `initialFresh={false}` on `403 STEP_UP_REQUIRED` | Synced `verifiedAt` to `null` via `useEffect` whenever `initialFresh` becomes `false`. |
| **DG4-14** | Medium | Re-enabling TOTP from `SettingsPanel` linked to `/auth/mfa-setup` which had no Step-Up UI when `stepUpAt` was stale | Appended `?next=/[locale]/app/settings` and wired lazy inline `StepUpBox` inside `MfaSetupForm` on `STEP_UP_REQUIRED`. |
| **DG4-15** | Medium | `AdminAuditOpsPanel` conflated draft filter controls with applied filter state for pagination/export and kept stale non-numeric values across mode switches | Separated `draftMode`/`draftValue` from `appliedMode`/`appliedValue` and cleared `draftValue` on every mode switch. |
| **DG4-16** | Low | `SettingsPanel` displayed stale revoked sessions after password change; `resolveAdminPageSession` ran duplicate auth/lastSeen writes across layout + page; `whitelist` mode synthesized proxy IP on missing XFF | Refreshed sessions immediately after password change, wrapped `requireAdminSession()` in `React.cache()`, and failed closed on missing XFF in `whitelist` mode for CIDR checks. |

---

## 3. Pre-Deploy Firestore Composite Index Requirements (Phase 4 / M15)

Deploy these **3 index updates** (`firestore.indexes.json`) to `READY` BEFORE rolling out Phase 4 code:
1. `users(status ASC, createdAt DESC)`
2. `users(role ASC, createdAt DESC)`
3. `session_families(uid ASC, revokedAt ASC, updatedAt DESC)` (replaces 2-field index)

---

## 4. Verification Gate Evidence (2026-12-25)

| Gate | Command | Result |
|---|---|---|
| **1. Biome Lint + ESLint Security + TypeScript 7** | `npx biome lint . && pnpm lint:security && pnpm typecheck` | **Exit 0** — 0 errors, 0 warnings across 273 files |
| **2. Unit + PBT + DST + Doubt Gate Suite** | `pnpm test:unit` | **Exit 0** — **62/62 files, 365/365 tests PASSED** (`6.99s`) |
| **3. Firestore Deny-All Rules** | `firebase emulators:exec --only firestore "pnpm exec vitest run --config vitest.rules.config.ts tests/rules/firestore.rules.test.ts"` | **Exit 0** — **1/1 file, 3/3 tests PASSED** (`storage.rules` unchanged; port 9199 occupied by user process) |
| **4. Real Firestore Emulator Integration** | `firebase emulators:exec --only firestore "pnpm exec vitest run --config vitest.integration.config.ts"` | **Exit 0** — **3/3 files, 3/3 suites PASSED** (`18.69s`: Auth, Domain, Phase 4 + 16-shard fan-out benchmark) |
| **5. Production Build & Client Bundle Scan** | `pnpm build && pnpm scan:bundle` | **Exit 0** — **189.29 KB gzipped** (`<= 190 KB` budget), 0 Firebase keys, 0 secrets, 0 `.map` |
| **6. Playwright Chromium E2E + Axe WCAG AA** | `firebase emulators:exec --only firestore "pnpm test:e2e"` | **Exit 0** — **7/7 passed** (`53.1s`, 0 critical/serious Axe violations across EN/TH Profile, Settings, Admin 403/200 & Audit Console, 0 CSP violations) |
