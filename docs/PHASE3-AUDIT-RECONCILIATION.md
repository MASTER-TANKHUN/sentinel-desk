# Phase 3 Core Domain & Doubt Gate Reconciliation — SentinelDesk

> **Date:** 2026-12-25  
> **Owner:** `Master T` (`https://github.com/MASTER-TANKHUN`)  
> **Branch:** `feat/phase3-core-domain` (merged into `main`)  
> **Scope:** Modules 4–7 (Dashboard, Assets, Findings FSM + Stage 3.5 DST + KMS Restricted Evidence + Signed Export, Remediations, Checklists, Scoped PATs `/api/v1/*`) + M11 Bilingual Error/Loading Boundaries  
> **Plan Mutation Recorded:** **M12** in [Plan.md](../Plan.md)

---

## 1. Phase 3 Doubt Gate Findings (2 Independent Read-Only Auditors — All Fixed via Strict TDD)

### Backend Security Auditor (0 Critical, 3 High, 6 Medium, 1 Low)

| ID | Sev | Finding | Fix Applied | Verification |
|---|---|---|---|---|
| **DG3-B-H1** | High | `verifyBearerPat` ignored `reqMeta` (no IP rate limit) and inserted every fake token into `patApi`, enabling unauthenticated bucket exhaustion DoS & Firestore read amplification. | Added IP-scoped `patApiIp` (`120/m`) **before** hashing/querying Firestore, and moved per-token `patApi` consumption to **after** lookup succeeds (`src/server/domain/api-tokens.ts`, `src/server/security/rate-limit.ts`). | `tests/unit/phase3-doubt-gate-remediation.test.ts` (DG3-B-H1) |
| **DG3-B-H2** | High | Creating/revoking >50 PATs hid earlier active PATs beyond `.limit(50)` and bypassed `MAX_ACTIVE_PATS_PER_WORKSPACE = 25` quota (plus non-transactional TOCTOU). | Added transactional `workspace_pat_quotas/{workspaceId}` active-ID map + `patCreateUser` (`20/15m`) limiter + `api_tokens(workspaceId, revokedAt, createdAt)` composite index so `listApiTokens` always lists all active PATs first. | `tests/unit/phase3-doubt-gate-remediation.test.ts` (DG3-B-H2) |
| **DG3-B-H3** | High | `updateFinding` allowed mutating terminal `verified` findings, clearing `remediationSummary` on `mitigated` findings, and lacked `expectedVersion` optimistic concurrency check. | Enforced immutable `verified` guard (`409 FINDING_ALREADY_VERIFIED`), non-empty `remediationSummary` on `mitigated`, and `expectedVersion` (`409 VERSION_CONFLICT`) inside `updateFinding`'s transaction (`src/server/domain/findings.ts`, `schemas.ts`). | `tests/unit/phase3-doubt-gate-remediation.test.ts` (DG3-B-H3), `domain-finding-fsm-dst.test.ts` |
| **DG3-B-M1** | Medium | `updateRemediation` allowed editing terminal `verified` remediations when `status` was omitted or unchanged. | Rejected any update to `verified` remediations inside tx with `409 REMEDIATION_ALREADY_VERIFIED` (`src/server/domain/remediations.ts`). | `tests/unit/phase3-doubt-gate-remediation.test.ts` (M1) |
| **DG3-B-M2** | Medium | Signed finding reports reused `"checkpoint"` ECDSA domain, skipped constant-time digest check, omitted algorithm/schema/count validation, and broke on key rotation. | Added dedicated `"finding-report"` domain to `AuditSignatureDomain` (`audit-signer.ts`), used `timingSafeEqualHex`, validated `algorithm`/`schemaVersion`/`count`, accepted `verifyPublicKeysJson`, and unconditionally stripped `restrictedEvidenceEnc` (`export.ts`). | `tests/unit/phase3-doubt-gate-remediation.test.ts` (DG3-B-M2) |
| **DG3-B-M3** | Medium | `readBoundedJsonBody` decoded UTF-8 outside `try/catch` (returning `500` on invalid UTF-8 bytes) and accepted non-decimal `Content-Length` (`0x10`). | Moved `TextDecoder` + stream reads into `try/catch` returning `400 INVALID_JSON` and enforced strict `/^\d+$/` on `Content-Length` (`src/server/domain/authz.ts`). | `tests/unit/phase3-doubt-gate-remediation.test.ts` (M3) |
| **DG3-B-M4** | Medium | PAT edge/dual-auth hardening: `NaN` expiry fail-open, missing `emailVerified`, substring `Content-Type`, PAT+cookie collision, no `/api/*` edge guard in `proxy.ts`. | Checked `Number.isFinite(expiresMs)` & `user.emailVerified`; enforced exact `application/json`; rejected coexisting `Authorization` + `sd_access` (`400 AMBIGUOUS_CREDENTIALS`); expanded query-token check to `sd_live_` values; enforced central API edge block in `src/proxy.ts`. | `tests/unit/phase3-doubt-gate-remediation.test.ts` (M4) |
| **DG3-B-M5** | Medium | Anti-CSV-Formula bypassed by Unicode format chars (`\u200B`, `\uFEFF`) or non-ASCII space (`\u00A0`). | Blocked `\p{Cf}` in `cleanText` (`schemas.ts`) and stripped `/^[\s\p{Cf}]+/u` when checking formula trigger characters in `sanitizeCsvCell` (`export.ts`). | `tests/unit/phase3-doubt-gate-remediation.test.ts` (M5) |
| **DG3-B-M6** | Medium | `isSafeTargetHost` accepted traversal paths, cloud IMDS endpoints (`169.254.169.254`, `metadata.google.internal`), bogus hex schemes, and rejected `host:port`. | Replaced permissive regex with strict RFC 1123 hostname (+ optional `:port`), `node:net` `isIP()` + CIDR bounds, strict `http(s)://` URL check (no query/hash/backslash), and explicit IMDS denylist (`schemas.ts`). | `tests/unit/phase3-doubt-gate-remediation.test.ts` (M6) |
| **DG3-B-L1** | Low | `GET /api/v1/findings/export` lacked a dedicated rate limiter and silently accepted unknown `format` query values. | Added `findingsExport` (`15/15m`) bucket and rejected invalid `format` values with `400 VALIDATION_ERROR`. | `tests/unit/phase3-doubt-gate-remediation.test.ts` (L1) |

### Frontend / RSC / i18n / M11 Auditor (0 Critical, 3 High, 5 Medium, 4 Low)

| ID | Sev | Finding | Fix Applied | Verification |
|---|---|---|---|---|
| **DG3-F-H1** | High | Raw `[id]` interpolated into `nextPath` on `assets/[id]` and `findings/[id]`, allowing traversal/query/hash injection into `/auth/resume?next=`. | Added `buildSafeDetailNextPath` validating `id` against `domainIdSchema` + `encodeURIComponent` (`src/server/domain/page-session.ts`). | `tests/unit/phase3-doubt-gate-remediation.test.ts` |
| **DG3-F-H2** | High | Hardcoded English strings in Thai locale (`<option>` labels, table headers, placeholders, ARIA labels, enum displays, `[Image blocked]`, `Audit SHA-256`). | Localized 100% of labels, placeholders, options, ARIA labels, and enum displays in `messages/en.json` & `messages/th.json` with exact recursive key parity (`copy-lint.test.ts`). | `tests/unit/copy-lint.test.ts` (3/3 PASS) |
| **DG3-F-H3** | High | M11 error/loading boundaries lacked Thai body copy, recovery links, `leading-[1.65]`, and `global-error.tsx` omitted `./globals.css`; parent `app/loading.tsx` caused Next.js streaming 200 on detail `notFound()`. | Imported `./globals.css` + bilingual Thai/EN + `<span lang="th">` + recovery links across `global-error.tsx`, `[locale]/error.tsx`, `[locale]/app/error.tsx`; moved `loading.tsx` into `(browse)` route group so detail pages return real HTTP `404` on BOLA. | `tests/e2e/domain-core-security.spec.ts` (real HTTP `404` PASS) |
| **DG3-F-M1..M5 & L1..L4** | Med/Low | Raw PAT inside `role="status"` without Dismiss button; missing `401` silent-refresh retry on `authRequestJson` & deep-link `nextPath` drop; Thai faux-italic `<em>` and `.font-mono-data` on Thai prose; 320px narrow grid overflows; missing skip link, `aria-current`, `scope="col"`, expired PAT badge, and row-specific button `aria-label`s. | Moved raw PAT out of `aria-live` + added Dismiss button; added 401 refresh retry in `auth-client.ts` + `x-sd-pathname` preservation; added `html[lang="th"] :is(em, i)` normal rule; switched mobile grids to `grid-cols-1 sm:grid-cols-2` + `[overflow-wrap:anywhere]`; added skip-to-main link, `WorkspaceNav` (`aria-current="page"`), `scope="col"`, expired badge, and unique `aria-label`s. | `tests/e2e/domain-core-security.spec.ts` (Axe WCAG AA 0 violations) |

---

## 2. Fresh Verification Gate Results (2026-12-25)

| Gate | Command | Result |
|---|---|---|
| **1. Format + Typecheck + Lint** | Biome + `tsc --noEmit` + `eslint .` | **PASS (Exit 0)** — 0 errors, 0 warnings |
| **2. Unit + Stage 3 PBT + Stage 3.5 DST** | `pnpm test:unit` | **PASS (Exit 0)** — **`45/45` files, `267/267` tests** (`3.38s`, incl. Auth DST + Finding FSM DST) |
| **3. Firestore & Storage Rules** | `pnpm test:rules` | **PASS (Exit 0)** — **`2/2` files, `5/5` tests** (`6.10s`, 100% deny-all) |
| **4. Real Firestore Emulator Integration** | `pnpm test:integration` | **PASS (Exit 0)** — **`2/2` files, `2/2` tests** (`8.53s`, Auth + Core Domain composite queries, KMS reveal, 16-shard ECDSA audit chain) |
| **5. Production Build & Bundle Scan** | `pnpm build && pnpm scan:bundle` | **PASS (Exit 0)** — **`168.18 KB` gzipped** (`<= 190 KB`), 0 Firebase keys, 0 secrets, 0 `.map` |
| **6. Playwright E2E + Real Emulator** | `firebase emulators:exec --only firestore "pnpm test:e2e"` | **PASS (Exit 0)** — **`6/6` passed** (`28.8s`, real HTTP `404` on cross-workspace BOLA, XSS/pixel block, KMS reveal, PAT boundaries, Axe WCAG AA 0 violations) |
