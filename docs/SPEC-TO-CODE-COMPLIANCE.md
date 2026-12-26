# SentinelDesk — Spec-to-Code Compliance & OWASP ASVS 5.0 Verification Matrix

> **Owner:** `Master T` (`https://github.com/MASTER-TANKHUN`)
> **Baseline:** `Plan.md` (v2.1 Locked Baseline + Plan Mutations **M1–M17**), OWASP ASVS 5.0 Level 2 Full + Level 3 Application Controls.

---

## 1. Global Constraints Compliance (#1–#9)

| # | Constraint | Enforced In Code | Automated Gate / Evidence |
|---|---|---|---|
| **1** | Zero Client Firebase Exposure | No `firebase`/`@firebase/*` outside `tests/rules/**`; zero `NEXT_PUBLIC_FIREBASE_*` | `scripts/scan-client-bundle.ts`, `tests/unit/bundle-scanner.test.ts`, `tests/unit/phase5-seo-public.test.ts` |
| **2** | 100% Locked Client Rules | `firestore.rules` & `storage.rules` (`allow read, write: if false;`); all DB access in `src/server/**` (`import "server-only"`) | `tests/rules/firestore.rules.test.ts`, `tests/rules/storage.rules.test.ts` |
| **3** | Fail-Closed Env & Prod Guard | `src/env.ts` (`assertFailClosedProductionConfig`, `validateServerCryptoMaterials`), `src/instrumentation.ts` | `tests/unit/phase0-smoke.test.ts`, `tests/unit/gcp-credentials.test.ts`, `tests/unit/phase6-redteam-remediation.test.ts` |
| **4** | Atomic Email Uniqueness & Durable Outbox | `email_index/{hmac}` (`tx.create`) + transactional `email_outbox` + `audit_outbox` + Vercel Cron `/api/internal/cron/[job]` | `tests/unit/signup-ownership.test.ts`, `tests/unit/outbox-outage.test.ts`, `tests/unit/infra-audit-outbox.test.ts` |
| **5** | TDD & Evidence Iron Law | Security/Crypto/Auth/FSM/DAL/Health covered by unit, PBT, DST, emulator & E2E suites | Fresh Exit 0 gate logs in `PROGRESS.md` & `docs/PHASE*-AUDIT-RECONCILIATION.md` |
| **6** | Zero Local HTTP Backdoor | Local mail writes exclusively to `.local-mail/outbox.jsonl` (gitignored); `scripts/seed-local.ts` refuses Vercel/prod/non-emulator | `src/server/mail/outbox.ts`, `tests/unit/phase6-resilience-faults.test.ts` |
| **7** | Measurable Perf, A11y & UI Gates | CI JS budget `<= 190 KB` (`188.48 KB`), WCAG contrast unit gate `>= 4.5:1` / `>= 3.0:1`, copy lint, Axe WCAG 2.2 AA, `break-ui` `320–1440px` + 200% zoom | `scripts/scan-client-bundle.ts`, `tests/unit/tokens-contrast.test.ts`, `tests/unit/copy-lint.test.ts`, `tests/e2e/phase5-public-seo-a11y.spec.ts` |
| **8** | Bilingual Human Copy (`en`/`th`) | Exact recursive key parity across `messages/en.json` & `messages/th.json`, `Anuphan` Thai font with `line-height: 1.65`, zero Thai italic/uppercase | `tests/unit/copy-lint.test.ts`, `src/app/globals.css`, `tests/e2e/phase5-public-seo-a11y.spec.ts` |
| **9** | Creator Privacy Hard Rule | Exclusively `Master T` and `https://github.com/MASTER-TANKHUN` across all source, SEO, JSON-LD, OG image, docs & git metadata | `src/lib/seo.ts`, `tests/unit/phase5-seo-public.test.ts` |

---

## 2. 12-Module Implementation Traceability

| # | Module | Routes | Primary Server Modules | Primary Tests |
|---|---|---|---|---|
| **1** | **Login & MFA Gate** | `/[locale]/auth/login`, `/mfa`, `/mfa-setup`, `/resume` | `src/server/auth/{login,mfa,passkeys,refresh,session,device}.ts` | `tests/e2e/auth-concurrency-passkey.spec.ts`, `tests/e2e/phase6-redteam-pentest.spec.ts` |
| **2** | **Signup & Verify Email** | `/[locale]/auth/signup`, `/verify-email` | `src/server/auth/signup.ts`, `src/server/mail/outbox.ts` | `tests/unit/signup-ownership.test.ts`, `tests/e2e/phase6-redteam-pentest.spec.ts` |
| **3** | **Password Reset** | `/[locale]/auth/forgot-password`, `/reset-password` | `src/server/auth/password-reset.ts` | `tests/unit/auth-flows.test.ts`, `tests/e2e/auth-concurrency-passkey.spec.ts` |
| **4** | **Command Dashboard** | `/[locale]/app` | `src/server/domain/dashboard.ts` | `tests/unit/large-workspace-visibility.test.ts`, `tests/e2e/domain-core-security.spec.ts` |
| **5** | **Assets CRUD** | `/[locale]/app/assets`, `/assets/[id]` | `src/server/domain/assets.ts` | `tests/unit/domain-assets.test.ts`, `tests/e2e/domain-core-security.spec.ts` |
| **6** | **Findings CRUD, FSM & KMS Evidence** | `/[locale]/app/findings`, `/findings/[id]` | `src/server/domain/{findings,export}.ts`, `src/server/security/envelope.ts` | `tests/unit/domain-findings.test.ts`, `tests/unit/domain-finding-fsm-dst.test.ts`, `tests/e2e/phase6-redteam-pentest.spec.ts` |
| **7** | **Remediations, Checklists & PATs** | `/[locale]/app/remediations`, `/checklists`, `/tokens`, `/api/v1/*` | `src/server/domain/{remediations,checklists,api-tokens}.ts` | `tests/unit/domain-remediations-checklists-pats.test.ts`, `tests/unit/pat-lifetime.test.ts` |
| **8** | **Profile & Change Email** | `/[locale]/app/profile`, `/auth/confirm-email-change` | `src/server/account/profile.ts` | `tests/unit/phase4-stepup-profile.test.ts`, `tests/e2e/phase4-account-admin.spec.ts` |
| **9** | **Security Settings & PDPA Delete** | `/[locale]/app/settings`, `/auth/confirm-mfa-disable` | `src/server/account/settings.ts`, `src/server/auth/step-up.ts` | `tests/unit/phase4-settings-pdpa.test.ts`, `tests/e2e/phase4-account-admin.spec.ts` |
| **10** | **Credits & Honest Scope** | `/[locale]/credits`, `/.well-known/security.txt` | `src/lib/seo.ts`, `src/app/[locale]/credits/page.tsx` | `tests/unit/phase5-seo-public.test.ts`, `tests/e2e/phase5-public-seo-a11y.spec.ts` |
| **11** | **Super-Admin & Audit Console** | `/[locale]/admin`, `/admin/audit`, `/api/admin/*` | `src/server/admin/{console,guard}.ts`, `src/server/audit/log.ts` | `tests/unit/phase4-admin-console.test.ts`, `tests/e2e/phase4-account-admin.spec.ts`, `tests/e2e/phase6-redteam-pentest.spec.ts` |
| **12** | **Public SEO Landing & Resilience** | `/[locale]`, `/robots.txt`, `/sitemap.xml`, `/opengraph-image`, `/api/health`, `/api/internal/health` | `src/lib/seo.ts`, `src/server/internal/{health,cron,seed-local}.ts` | `tests/unit/phase5-seo-public.test.ts`, `tests/unit/phase6-resilience-faults.test.ts`, `tests/unit/phase6-redteam-remediation.test.ts`, `tests/e2e/phase5-public-seo-a11y.spec.ts` |

---

## 3. OWASP ASVS 5.0 Verification Matrix

| ASVS 5.0 Chapter | Target | Verified Control Implementation | Automated Proof |
|---|---|---|---|
| **V1** Encoding & Sanitization | L2 | Zero raw HTML / external image Markdown AST (`safe-markdown.ts`), JSON-LD escaper (`seo.ts`), CSV formula neutralization (`export.ts`), mail HTML escaping (`outbox.ts`) | `security-markdown.test.ts`, `phase5-seo-public.test.ts`, `phase6-redteam-pentest.spec.ts` |
| **V2** Validation & Business Logic | L2 | Zod `.strict()` schemas, `10KB`/`128KB` streaming body caps, server Finding & Remediation FSM + optimistic concurrency (`expectedVersion`), cross-workspace parent-child checks | `domain-core.test.ts`, `domain-finding-fsm-dst.test.ts`, `phase6-redteam-pentest.spec.ts` |
| **V3** Web Frontend Security | L2 | Split Nonce CSP (`strict-dynamic`, zero `'unsafe-eval'` in prod), `X-Frame-Options: DENY`, HSTS preload, `Referrer-Policy: no-referrer` on token/API routes, Double-Submit HMAC CSRF + Origin check, ADR-01 full-document `<a>` cross-zone links | `security-headers.test.ts`, `security-csrf.test.ts`, `headers-csp.spec.ts`, `phase6-redteam-pentest.spec.ts` |
| **V4** API & Web Service | L2 | Strict `Content-Type: application/json`, PAT Bearer-only (query blocked `400`, non-`/api/v1/*` blocked `403`), cursor pagination (`<= 50`), **34 rate-limit buckets** (**31 fail-closed** security boundaries + **3 authenticated cost-control** `domainReadUser`/`domainWriteUser`/`pageRenderUser` fail-open on Redis outage) + IPv6 `/64` normalization | `security-ratelimit.test.ts`, `pat-lifetime.test.ts`, `phase6-redteam-remediation.test.ts`, `phase6-redteam-pentest.spec.ts` |
| **V6** Authentication | **L2 + L3** | Argon2id + cached dummy hash, NIST `>= 12` graphemes (`<= 512B` UTF-8) + offline breached corpus + 5-password history, mandatory MFA (TOTP 90s replay + 80-bit HKDF HMAC backup codes + FIDO2/WebAuthn Passkeys L3 V6.3.3), per-account MFA lockout, anti-enumeration, pre-hijacking defense | `security-argon2.test.ts`, `security-mfa.test.ts`, `signup-ownership.test.ts`, `auth-concurrency-passkey.spec.ts` |
| **V7** Session Management | **L2 + L3** | 15m JWT + per-device `familyId` rotating refresh token, `-2s..5s` clock-skew grace window, stolen-token family revocation (isolates other devices), `sessionVersion` global wipe, `ua:v2:` binding, 5m Step-Up Re-Auth, Admin 15m idle / 8h abs timeouts | `auth-pbt-dst.test.ts`, `refresh-lost-response.test.ts`, `phase6-redteam-pentest.spec.ts` |
| **V8** Authorization | L2 | Server DAL authz on every RSC & Route Handler, uniform `404` BOLA defense re-checked inside Firestore transactions, dual-verified Super-Admin RBAC + optional `ADMIN_ALLOWED_CIDRS` + no self-demote + last-admin guard | `phase4-routes-security.test.ts`, `firestore.rules.test.ts`, `phase6-redteam-pentest.spec.ts` |
| **V9** Self-Contained Tokens | L2 | Explicit JWT `type` (`"access"` vs `"mfa_setup"`), strict `HS256` allowlist, `iss`/`aud`/`exp`/`sid`/`fid`/`sessionVersion` verified against Firestore every request | `security-jwt.test.ts`, `auth-session-cookies.test.ts` |
| **V11** Cryptography | **L2 + L3** | AES-256-GCM envelope encryption with immutable `aadSchemaVersion` separated from `kekVersion`, HKDF-SHA256 purpose separation, Cloud KMS with Castagnoli CRC-32C (`GcpKmsProvider`), ECDSA P-256 domain-separated signing, `timingSafeEqual` | `security-envelope.test.ts`, `security-hkdf.test.ts`, `gcp-credentials.test.ts`, `phase6-resilience-faults.test.ts` |
| **V13** Configuration | L2 | Fail-closed boot env guard (`src/env.ts` incl. `FIREBASE_PROJECT_ID`, `AUDIT_VERIFY_PUBLIC_KEYS_JSON`, distinct `HEALTH_CHECK_SECRET`), `poweredByHeader: false`, `productionBrowserSourceMaps: false`, client bundle scanner (`<= 190 KB` + Cloud KMS/Resend/PAT/SA markers), GitHub CI + Dependabot + `CODEOWNERS` | `phase0-smoke.test.ts`, `phase6-redteam-remediation.test.ts`, `bundle-scanner.test.ts`, `.github/workflows/ci.yml` |
| **V14** Data Protection | L2 | `Cache-Control: no-store, private` on all nonced HTML/API routes, `X-Robots-Tag: noindex, nofollow` on `private`/`auth`/`auth_token`, masked evidence default + signed reveal audit, PDPA 2-stage deletion + bounded stranded reaper | `security-headers.test.ts`, `phase4-settings-pdpa.test.ts`, `phase5-public-seo-a11y.spec.ts` |
| **V16** Logging, Error & Resilience | L2 | 16-shard SHA-256 + ECDSA P-256 hash-chained audit log, atomic `audit_outbox` batched drain, v2 timestamp-bound signed checkpoints (detecting pre-checkpoint erasure while preserving 180d TTL pruning) + pluggable `AuditAnchorSink` extension point (custom GCS WORM sink for L3 ops), live snapshot-bounded chain verifier, Pino redacted JSON logs, `/api/health` + auth-gated `/api/internal/health` (`HEALTH_CHECK_SECRET ?? CRON_SECRET`, lazy init, 30s KMS memoization) | `audit-verifier-live-traffic.test.ts`, `audit-shard-drain.test.ts`, `phase6-resilience-faults.test.ts`, `phase6-redteam-remediation.test.ts`, `phase6-redteam-pentest.spec.ts` |
