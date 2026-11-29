# SentinelDesk — Project Progress & Cold-Start Handoff

> **Last Updated:** 2026-11-29
> **Current Phase:** **Phase 0 COMPLETE & HARDENED** (all 15 findings from the Unified 5-Skill Audit resolved via strict TDD)
> **Next Phase:** **Phase 1 — Perimeter (`src/proxy.ts` Split CSP) & Security/Crypto/KMS/RateLimit Core (TDD + `fast-check` PBT + Stryker ≥ 80% + Doubt Gate 1)**

---

## 1. Quick Context (Read First After `/compact` or New Session)
- **Product:** **SentinelDesk** — Hardened Vulnerability, Findings & Remediation Triage Platform (12 modules, bilingual `en`/`th`, SEO-ready).
- **Source-of-Truth Docs (always keep docs inside workspace folder):**
  - [Plan.md](./Plan.md) — v2.1+ Locked Architecture, ADRs 01–04, OWASP ASVS 5.0 L2 Full + L3 Application Controls (including WebAuthn Passkeys), 21 Core Skills + `ui-ux-award`, 12 Modules, 17 Firestore Collections.
  - [DESIGN.md](./DESIGN.md) — Visual System Contract (F8 Data Instrument / Lab + F10 Clean Utility, WCAG 2.2 AA Light/Dark tokens, Thai typography, motion rules).
  - [report.md](./report.md) — Reference pentest defense report motivating Zero-Client-DB, Zero-Oracle, Multi-layer Rate Limit, and DAL authorization.
- **Reference Security Baseline:** [MASTER-TANKHUN/SecureAuth](https://github.com/MASTER-TANKHUN/SecureAuth) — All 16 security controls + 14 audit checks are carried forward into SentinelDesk (Argon2id + cached dummy hash, JWT `sessionVersion` + `uaHash`, Per-Device `familyId` Rotating Refresh Tokens + Stolen-Token Family Revocation, Double-Submit HMAC CSRF + `SameSite=Strict`, TOTP 90s replay + O(1) HKDF HMAC backup codes, Password History last 5, Source-Based Throttling IPv6 `/64`, Async Email Outbox, ECDSA P-256 signed 16-shard audit log).

## 2. Hard Rules (Never Violate)
1. **Workspace Doc Rule:** Keep all plan, progress, and audit docs inside `c:\Users\OS\Downloads\firebase_CRUD_BestPractice\`.
2. **Creator Privacy Hard Rule (Global Constraint #9):** NEVER write the creator's real legal name or PII anywhere in code, UI, metadata, JSON-LD, docs, or git commits. Use ONLY **`Master T`** and **`https://github.com/MASTER-TANKHUN`**.
3. **Zero Client Firebase Exposure (Global Constraint #1):** Never import `firebase` / `firebase/*` / `@firebase/*` outside `tests/rules/**`, and never define `NEXT_PUBLIC_FIREBASE_*`.
4. **TDD & Evidence Iron Laws:** Always write failing test first (RED → Verify RED → Minimal GREEN → Verify GREEN) and run full verification commands before claiming pass.
5. **Subagent Budget Rule:** When spawning an auditor subagent, prefer **1 unified Neon Extra High (`Model: "inherit"`) subagent** reading multiple skills instead of fanning out 5 separate subagents, unless explicitly requested.

---

## 3. Verified Local Toolchain & Ports
| Tool | Verified Version / Path | Notes |
|---|---|---|
| **Node.js** | `v26.13.1` Active LTS | Upgraded from 22.14.0 (closes `CVE-2026-56848`, matches Vercel default) |
| **npm / pnpm** | `11.20.0` / `11.5.0` | `pnpm-workspace.yaml` approves only the 6 required build scripts |
| **Java (JDK)** | Temurin OpenJDK `21.0.13.1+2-LTS` | `JAVA_HOME=C:\Program Files\Eclipse Adoptium\jdk-21.0.13.10002-hotspot\` |
| **Firebase CLI** | Global `15.0.0` / DevDep `15.37.0` | Firestore Emulator jar (`v1.22.0`) & Storage Rules jar (`v1.1.3`) cached locally |
| **Emulator Ports** | Firestore `127.0.0.1:8085` · Storage `127.0.0.1:9199` · UI `127.0.0.1:4005` | Port `8080` was occupied by another host process |

---

## 4. Phase 0 Completion Status & Measured Baseline (2026-11-29)

### Completed Deliverables
- **Core Stack Installed:** `next@16.4.6`, `react@19.3.1`, `typescript@7.0.2`, `tailwindcss@4.3.5`, `firebase-admin@14.5.1`, `@google-cloud/kms@6.3.0`, `@node-rs/argon2@2.2.2`, `jose@6.2.18`, `otpauth@9.6.0`, `qrcode@1.5.4`, `@simplewebauthn/server@14.1.0`, `@simplewebauthn/browser@14.0.0`, `zod@4.6.7`, `@t3-oss/env-nextjs@0.13.11`, `@upstash/ratelimit@2.2.3`, `@upstash/redis@1.41.1`, `@marsidev/react-turnstile@1.6.3`, `next-intl@4.16.2`, `resend@6.41.0`, `pino@10.4.0`, `lucide-react@1.84.0`.
- **Testing & Lint Stack Installed:** `@biomejs/biome@2.6.9`, `eslint@10.16.0`, `eslint-plugin-security@4.2.1`, `@next/eslint-plugin-next@16.4.6`, `@babel/core@8.1.4`, `@babel/eslint-parser@8.1.2`, `@babel/preset-typescript@8.0.7`, `@babel/preset-react@8.0.1`, `vitest@5.1.2`, `fast-check@4.11.0`, `@stryker-mutator/core@10.1.1`, `@stryker-mutator/vitest-runner@10.1.1`, `@playwright/test@1.65.1`, `@axe-core/playwright@4.14.1`, `@firebase/rules-unit-testing@6.0.0`.
- **Hardened Configs & Guards:**
  - `src/env.ts` + `src/instrumentation.ts`: Memoized fail-closed boot guard (enforcing loopback in `LOCAL_PENTEST_MODE`, blocking `VERCEL_ENV` + pentest, enforcing prod KMS/HTTPS Upstash/RP_ID/Turnstile/Proxy/non-`.local` email/6 distinct hex keys/matched EC P-256 pair/zero `NEXT_PUBLIC_FIREBASE_*`).
  - `eslint.config.mjs`: Scans 100% of `.ts`/`.tsx` via Babel 8 preset alongside TypeScript 7.0.2.
  - `biome.json`: Blocks `firebase`, `firebase/*`, `@firebase/*` (except `tests/rules/**`), blocks `dangerouslySetInnerHTML` & `eval`, formats `messages/**/*.json`.
  - `vitest.config.ts` (`tests/unit`) isolated from `vitest.rules.config.ts` (`tests/rules`) so Stryker never touches emulators.
  - `firestore.rules` & `storage.rules` (`allow read, write: if false;`), `firestore.indexes.json` (18 composite indexes pre-registered).
  - `scripts/generate-secrets.ts`, `scripts/generate-audit-keys.ts` (SPKI DER fingerprint), `scripts/scan-client-bundle.ts` (11 secrets + `@firebase/` + `securetoken` + `.map` fail + `.html`/`.rsc` scan + `noModule` split + `<= 190 KB` modern gzip budget).
  - `.github/workflows/ci.yml` (40-char SHA-pinned Actions), `.github/dependabot.yml` (`daily` npm for `<= 48h` Critical SLA), `.github/CODEOWNERS`, `.gitignore` (`.env*`, `!.env.example`, `.local-audit/`, `.local-mail/`).
  - `src/app/not-found.tsx` (valid HTML shell), `src/app/.well-known/security.txt/route.ts` (env-driven RFC 9116), `src/app/[locale]/layout.tsx` (no root `NextIntlClientProvider`, variable `Archivo`/`Manrope`, localized `generateMetadata`).

### Latest Verified Gate Outputs (All Exit 0)
- `pnpm typecheck` (TS 7.0.2): **Exit 0** (321ms inside `next build`)
- `pnpm lint`: **Exit 0** — Biome checked 37 files in 12ms (**0 errors, 0 warnings**) + ESLint Security on 100% TS/TSX (**0 errors, 0 warnings**)
- `pnpm test:unit`: **Exit 0 — 7/7 files, 22/22 tests passed** (`phase0-smoke`, `eslint-security`, `phase0-foundation`, `bundle-scanner`, `perf-and-biome`, `tokens-contrast`, `copy-lint`)
- `pnpm test:rules`: **Exit 0 — 2/2 files, 5/5 tests passed** (Firestore 17 collections + subcollections + `get`/`list`/`create`/`update`/`delete` + Storage rules)
- `pnpm build && pnpm scan:bundle`: **Exit 0** — Modern JS `340.67 KB raw / 104.00 KB gzipped` (budget `<= 190 KB`), Legacy `noModule` polyfill `69.91 KB gzipped`, **0 leaks**, **0 `.map` files**
- Built HTML audit: `_not-found.html` valid `<!DOCTYPE html><html...><body` = **`True`** · Font preloads = **`2`** (down from 14) · Unused `tagline` serialized = **`False`** · Thai localized `<title>` = **`True`**

---

## 5. Resume Checklist — Next Session (Start Phase 1)

Execute Phase 1 strictly via **TDD (`test-driven-development`) + `fast-check` PBT + Stryker ≥ 80% + Doubt Gate 1**:

1. **Generate local `.env.local`** using `pnpm gen:secrets` and `pnpm gen:audit-keys` (strictly gitignored).
2. **Build `src/server/security/` (TDD per module, `import 'server-only'`):**
   - `ip.ts`: Trust-proxy whitelist (`none` / `vercel` / `whitelist`), IPv6 `/64` normalization, HMAC `ipHash`
   - `hkdf.ts`: Per-deployment `HKDF_SALT` key separation (`kek:<version>`, `backup-code-hmac`, `refresh-mac`, `ua-hmac`)
   - `argon2.ts`: `@node-rs/argon2` OWASP params + cached dummy hash + dynamic constant-time floor helper
   - `kms.ts` & `envelope.ts`: `KmsProvider` interface (`LocalKmsProvider` with versioned HKDF + `GcpKmsProvider` adapter) + AES-256-GCM Envelope Encryption with immutable `aadSchemaVersion` separated from `kekVersion` + rotation/rewrap test (`encrypt(v1) → rotate v2 → rewrapDekOnly → decrypt`) + explicit AAD builders for Findings (`v1:ws:asset:finding`), TOTP (`v1:totp:uid`), and Outbox (`v1:outbox:id`)
   - `jwt.ts`: `jose` Access JWT (`type: 'access'`, `sid`, `fid`, `uid`, `role`, `sessionVersion`, `uaHash`, 15m TTL) + distinct `type: 'mfa_setup'` token (rejected by standard `verifyAccessToken`)
   - `totp.ts` & `backup-codes.ts`: RFC 6238 `otpauth` + local SVG `qrcode` + 90s replay hash tracking + O(1) HKDF HMAC-SHA256 backup codes (`timingSafeEqual`)
   - `csrf.ts`: Double-Submit HMAC-SHA256 CSRF (`timingSafeEqual`) + `Origin` / `Sec-Fetch-Site` + `Content-Type: application/json` guard
   - `rate-limit.ts`: `RateLimiter` interface (Local Atomic Sliding Window + Upstash Redis adapter) + 8 route limiters + shared Contract Test Suite (20 concurrent bursts → `429`, 0 error `500`)
   - `redirect.ts`: `sanitizeRedirectPath()` with `fast-check` idempotence + adversarial vectors (`//evil.com`, `/\evil.com`, `https:evil.com`, `/%2F%2Fevil.com`, `javascript:alert(1)`)
   - `password-policy.ts`: NIST ≥ 12 chars + common breached password blocklist
   - `safe-markdown.ts`: Strict XSS-free parser/sanitizer (zero raw HTML, `https:`/`http:` only, **blocks external images** to prevent IP tracking pixels)
   - `audit-signer.ts`: ECDSA P-256 sign/verify using canonical SPKI DER `keyVersion` + `AUDIT_VERIFY_PUBLIC_KEYS_JSON` rotation map + 16-shard selector (authenticated by `actorUid`, unauthenticated by `hash(ipHash + ":" + requestId)`)
   - `turnstile.ts` & `logger.ts`: Cloudflare Turnstile verifier + Pino redacted JSON logger
3. **Build `src/proxy.ts` (Next.js 16 Split CSP & Headers — ADR-01):**
   - Strip untrusted headers (`x-user-id`, `x-role`, `x-nonce`, `x-middleware-subrequest`)
   - Public SEO routes (`/en`, `/th`, `/en/credits`, `/th/credits`): Static-compatible CSP
   - Dynamic routes (`/auth/*`, `/app/*`, `/admin/*`): Per-request CSP Nonce (`strict-dynamic`, Turnstile allowlist), `Cache-Control: no-store, private`, `Permissions-Policy`, `Referrer-Policy: no-referrer` on `/auth/reset-password` & `/auth/verify-email`
   - `next-intl` locale routing
4. **Phase 1 Exit Gates:**
   - `pnpm typecheck && pnpm lint && pnpm test:unit && pnpm test:mutation` (Stryker ≥ 80% on `src/server/security/**`)
   - `pnpm build && pnpm scan:bundle` + Playwright `next start` check confirming **0 `securitypolicyviolation`** and verified HTTP security headers
   - **Doubt Gate 1** (single unified Neon Extra High adversarial subagent reviewing Phase 1 security core before Phase 2)
