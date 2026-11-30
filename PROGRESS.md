# SentinelDesk — Project Progress & Cold-Start Handoff

> **Last Updated:** 2026-11-30
> **Current Phase:** **Phase 1 COMPLETE & DOUBT-GATE-1 + POST-FIX REGRESSION AUDIT VERIFIED** (all 17 `src/server/security/*` modules + `src/proxy.ts` + `src/env.ts` hardened through 3-pass Doubt Gate 1 `F01`–`F24` + Round 2 Post-Fix Regression Audit `R1`–`R12`)
> **Next Phase:** **Phase 2 — `SecureAuth` Engine on Firestore (`src/server/firebase/admin.ts` + `src/server/auth/*`) & Auth Modules 1–3 (`/auth/login`, `/auth/signup`, `/auth/mfa`, `/auth/mfa-setup`, `/auth/verify-email`, `/auth/forgot-password`, `/auth/reset-password`) + Playwright Concurrency & Passkey Virtual Authenticator Tests + Doubt Gate 2**

---

## 1. Quick Context (Read First After `/compact` or New Session)
- **Product:** **SentinelDesk** — Hardened Vulnerability, Findings & Remediation Triage Platform (12 modules, bilingual `en`/`th`, SEO-ready).
- **Source-of-Truth Docs (always keep docs inside workspace folder):**
  - [Plan.md](./Plan.md) — v2.1+ Locked Architecture (including Plan Mutations **M1–M3** from Doubt Gate 1), ADRs 01–04, OWASP ASVS 5.0 L2 Full + L3 Application Controls, 21 Core Skills + `ui-ux-award`, 12 Modules, 17 Firestore Collections.
  - [DESIGN.md](./DESIGN.md) — Visual System Contract (F8 Data Instrument / Lab + F10 Clean Utility, WCAG 2.2 AA Light/Dark tokens, Thai typography, motion rules).
  - [docs/PHASE1-AUDIT-RECONCILIATION.md](./docs/PHASE1-AUDIT-RECONCILIATION.md) — Full 3-pass Doubt Gate 1 reconciliation (Auditor #1 + Red-Team Hunter #2 + Independent Verifier #3) with verdicts on `F01`–`F24`, false-positive refutations, and 5-Batch TDD plan.
  - [report.md](./report.md) — Reference pentest defense report motivating Zero-Client-DB, Zero-Oracle, Multi-layer Rate Limit, and DAL authorization.
- **Reference Security Baseline:** [MASTER-TANKHUN/SecureAuth](https://github.com/MASTER-TANKHUN/SecureAuth) — All 16 security controls + 14 audit checks carried forward.

## 2. Hard Rules (Never Violate)
1. **Workspace Doc Rule:** Keep all plan, progress, and audit docs inside `c:\Users\OS\Downloads\firebase_CRUD_BestPractice\`.
2. **Creator Privacy Hard Rule (Global Constraint #9):** NEVER write the creator's real legal name or PII anywhere in code, UI, metadata, JSON-LD, docs, or git commits. Use ONLY **`Master T`** and **`https://github.com/MASTER-TANKHUN`** (repo-local git author locked to `Master T <MASTER-TANKHUN@users.noreply.github.com>`).
3. **Zero Client Firebase Exposure (Global Constraint #1):** Never import `firebase` / `firebase/*` / `@firebase/*` outside `tests/rules/**`, and never define `NEXT_PUBLIC_FIREBASE_*`.
4. **TDD & Evidence Iron Laws:** Always write failing test first (RED → Verify RED → Minimal GREEN → Verify GREEN) and run full verification commands before claiming pass.
5. **Doubt Gate & Verification Discipline:** Before moving to the next phase, run adversarial review (`doubt-driven-development`), independently verify findings against real source/SDKs (never blindly rubber-stamp — caught critical Cloud KMS `decrypt()` API refutation in `F12(a)`!), apply Plan Mutations in `Plan.md` before code changes, and keep `.env.local` strictly gitignored.

---

## 3. Verified Local Toolchain, Environment & Git State
| Tool / Asset | Verified Value | Notes |
|---|---|---|
| **Node.js** | `v26.13.1` Active LTS | Matches Vercel default; closes `CVE-2026-56848` |
| **npm / pnpm** | `11.20.0` / `11.5.0` | `pnpm-workspace.yaml` approves only the 6 required build scripts |
| **Java (JDK)** | Temurin OpenJDK `21.0.13.1+2-LTS` | `JAVA_HOME=C:\Program Files\Eclipse Adoptium\jdk-21.0.13.10002-hotspot\` |
| **Firebase CLI** | Global `15.0.0` / DevDep `15.37.0` | Firestore (`127.0.0.1:8085`), Storage (`127.0.0.1:9199`), UI (`127.0.0.1:4005`) |
| **Playwright Chromium** | Chrome for Testing `159.0.8154.6` (`v1255`) | Installed locally; runs against live `next start` |
| **Local Secrets** | `.env.local` generated & gitignored | `LOCAL_PENTEST_MODE=true`, `FIRESTORE_EMULATOR_HOST=127.0.0.1:8085`, 6 distinct 256-bit hex secrets + ECDSA P-256 keypair (no `NODE_ENV` override) |
| **Git Repository** | `main` branch initialized locally | Author: `Master T <MASTER-TANKHUN@users.noreply.github.com>` (`03a130e` Phase 0, `cfe278c` Phase 1 initial, `e4e6c08` Doubt Gate 1 fixes, plus Post-Fix Regression Audit `R1`–`R12` closeout commit) |

> **Windows Shell Reminder:** In fresh PowerShell shells, refresh PATH/JAVA_HOME before running commands:
> `$env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User"); $env:JAVA_HOME = [System.Environment]::GetEnvironmentVariable("JAVA_HOME","Machine")`

---

## 4. Phase 0 & Phase 1 Completed Deliverables & Measured Baseline (2026-11-30)

### Phase 0 (Hardened Foundation)
- Next.js `16.4.6` + React `19.3.1` + TypeScript `7.0.2` + Tailwind `4.3.5` + Firebase Admin `14.5.1` + `@google-cloud/kms@6.3.0` + `@node-rs/argon2@2.2.2` + `jose@6.2.18` + `otpauth@9.6.0` + `qrcode@1.5.4` + `@simplewebauthn/server@14.1.0` + `@simplewebauthn/browser@14.0.0` + `zod@4.6.7` + `@upstash/ratelimit@2.2.3` + `next-intl@4.16.2` + `pino@10.4.0`.
- `firestore.rules` & `storage.rules` (`allow read, write: if false;`), `firestore.indexes.json` (18 composite indexes).
- `src/env.ts` + `src/instrumentation.ts`: Fail-closed boot guard hardened in Phase 1 (enforces even-length 64+ hex secrets, Vercel preview + prod hosted checks, forbids `TRUST_PROXY_MODE=vercel` off-Vercel, validates `TRUST_PROXY_IPS` in `whitelist` mode, blocks `NEXT_PUBLIC_FIREBASE_*`).
- `next.config.ts`: `poweredByHeader: false`, `productionBrowserSourceMaps: false`, `images.remotePatterns: []`, plus universal fallback security headers (`X-Frame-Options`, `X-Content-Type-Options`, `Permissions-Policy`, `COOP`, `CORP`, `X-DNS-Prefetch-Control`).
- CI/Governance: SHA-pinned `.github/workflows/ci.yml`, daily `.github/dependabot.yml`, `.github/CODEOWNERS`, Biome `2.6.9`, ESLint `10.16.0` + Babel 8 + `eslint-plugin-security` covering 100% TS/TSX, `scripts/scan-client-bundle.ts`.

### Phase 1 (Perimeter & 17-Module Security/Crypto Core — Hardened Through 3-Pass Doubt Gate 1)
All 17 modules under `src/server/security/` (server-only except pure `headers.ts` shared with `proxy.ts`):
1. `headers.ts` & `src/proxy.ts` + `src/app/[locale]/layout.tsx`:
   - Split CSP with per-request 128-bit cryptographic nonce + `'strict-dynamic'` (zero `'unsafe-inline'` in `script-src`, zero `'unsafe-eval'` in prod, Turnstile allowlist ONLY on `/auth/*`, `default-src 'none'` on `/api/*` & `/.well-known/*`).
   - `Cache-Control: no-store, private` on all per-request nonced HTML/API responses (**Plan Mutation M1**).
   - Path canonicalization (`canonicalizeRoutePath` + `mostRestrictiveZone` post-`intlMiddleware`), fails closed to `"private"`, strips `x-user-id`, `x-role`, `x-nonce`, `x-request-id`, `x-next-intl-locale`, `x-forwarded-{host,proto,port}`, `content-security-policy`, `x-middleware-*`, `x-invoke-*`, `x-nextjs-*`.
   - Passes sanitized `NextRequest` to `intlMiddleware` & validates `Link` alternate header origin (blocks `X-Forwarded-Host` and `/en//evil.example` poisoning).
   - Tightened matcher (`_next/static/`, `_next/image(?:/|$)`, anchored `favicon.ico$`, `robots.txt$`, `sitemap.xml$`) — never bypasses `/api/*` or app routes ending in `.png`/`.svg`/`.ico`.
2. `ip.ts`: Trust-proxy `none`/`vercel`/`whitelist`, rejects bracketed/zoned IPv4, canonicalizes IPv4-mapped IPv6 (`::ffff:10.0.0.1`) and uppercase/uncompressed IPv6 hops in `whitelist` mode, masks IPv6 to `/64` for rate limiting, even-length HMAC `hashIp`.
3. `hkdf.ts`: `isValidHexSecret32B`, dedicated `HKDF_PURPOSES` (`BACKUP_CODE_HMAC`, `TOTP_REPLAY_HMAC`, `REFRESH_MAC`, `UA_HMAC`, `WEBAUTHN_CHALLENGE_COOKIE`), `kekInfo`, `hmacHex`, `timingSafeEqualHex`.
4. `argon2.ts`: OWASP Argon2id (`m=19456, t=2, p=1`), static precomputed OWASP dummy PHC hash (zero cold-start 2× timing spike, zero promise poisoning), UTF-8 byte-safe `truncateUtf8Bytes`, `withConstantTimeFloor` covering both success & error paths.
5. `kms.ts` & `envelope.ts`: `LocalKmsProvider` (runtime `VERCEL`/prod guard + versioned HKDF KEK wrap), `GcpKmsProvider` (strict `CryptoKey` regex rejecting `/cryptoKeyVersions/` in constructor, KMS `additionalAuthenticatedData`, `kekVersion` ownership check while passing `CryptoKey` name to Cloud KMS `decrypt()`, zeroization on error), strict AAD & base64url checks, lossless `rewrapEnvelopeDek` rotation (`v1 → v2 → v3`).
6. `jwt.ts`: Separate derived HMAC subkeys + RFC 8725 `typ` (`sd+access+jwt` vs `sd+mfa-setup+jwt`), `MAX_JWT_LENGTH = 4096`, `requiredClaims: ["exp", "iat", "sub"]`, `maxTokenAge`, single-string `aud` check, `isSafeInteger` on `sessionVersion`, TTL bounds on signing.
7. `totp.ts` & `backup-codes.ts`: RFC 6238 TOTP + local SVG QR + monotonic `lastAcceptedStep` guard (§5.2) + persistence-ready `nextUsedHashes`; **80-bit** (`XXXX-XXXX-XXXX-XXXX`, 10 CSPRNG bytes, zero modulo bias) `uid`-bound backup codes (**Plan Mutation M2**, ASVS 5.0 V6.4.2).
8. `csrf.ts`: Session-bound Double-Submit HMAC-SHA256 (`csrf:v1:${sessionBinding}:${nonce}`), exact RFC 6454 `Origin` match, `Sec-Fetch-Site: same-origin`, duplicate `Content-Type` comma rejection, HTTP(S)-only `allowedOrigin`.
9. `rate-limit.ts`: Per-bucket isolated `LocalSlidingWindowRateLimiter` (fail-closed saturation — never evicts active blocked keys; eliminates cross-bucket window wipe), `UpstashRateLimiter` (`encodeURIComponent` delimiter isolation + `MAX_CACHED_UPSTASH_LIMITERS = 64`), shared `validateRateLimitInputs` blocking `NaN`/`Infinity`/non-integers, 8 `ROUTE_RATE_LIMITS`.
10. `redirect.ts`: Multi-decode loop with full pre/post scheme check, rejects >3-layer encoding, rejects `//`, `\`, control chars, `/api/*`, `/_next/*`, and `/auth/*` loops; binary/encoded `fast-check` PBT idempotence verified.
11. `password-policy.ts`: `Intl.Segmenter` grapheme counting (Thai-safe, blocks combining-mark bypass), C0/C1/`\p{Cf}` control/format rejection, NFKC normalization, low-entropy guard, 90+ clean root stems + numeric sequences, deduplicated `reasons`.
12. `safe-markdown.ts`: Unified ASCII-space heading predicate + progress guard (eliminates 2-byte `"#\t"` OOM infinite loop), strict $O(N)$ linear paren/inline scanner (< 30ms on 32KB worst-case payloads), rejects control chars & phishing userinfo URLs, blocks all external images, strict `maxLength` bounds, full binary/Unicode `fast-check` PBT.
13. `audit-signer.ts`: `toJSON()`-aware `canonicalJson` (preserves `Date`/Firestore `Timestamp`, rejects `NaN`/`Infinity`/cycles/depth > 32), hashes `userAgentSummary`, domain-separated ECDSA P-256 signatures (`entry` vs `checkpoint`), case-insensitive `selectAuditShard`, hardened `verifyAuditShardChain` (mandatory critical-event ECDSA policy, genesis `seq === 1` + checkpoint `expectedStartSeq`, shard consistency, fail-closed sparse entries, strict lowercase 64-hex hashes — **Plan Mutation M3**).
14. `turnstile.ts` & `logger.ts`: Turnstile runtime `VERCEL`/prod bypass guard + `redirect: "error"` + JSON `null`/array guard + case-insensitive hostname; Pino deep cycle-safe recursive case-insensitive redaction (`hooks.logMethod`) covering objects, arrays, mixed-case headers, `Error` + `cause`, and SentinelDesk domain secrets + allowlisted `LOG_LEVEL`.

### Latest Verified Phase 1 Exit Gate Results (All Exit 0 — 2026-11-30, Post-Fix Regression Audit `R1`–`R12`)
| Gate | Command | Verified Result |
|---|---|---|
| **Typecheck** | `pnpm typecheck` | **Exit 0** (`tsc --noEmit`, TS `7.0.2`) |
| **Lint & Security** | `pnpm lint` | **Exit 0** — Biome `2.6.9` (71 files, **0 errors, 0 warnings**) + ESLint Security on 100% TS/TSX (**0 errors, 0 warnings**) |
| **Unit + Binary/Unicode PBT** | `pnpm test:unit` | **Exit 0** — **21/21 files, 113/113 tests passed** (0.97s) |
| **Stryker Mutation Gate** | `pnpm test:mutation` | **Exit 0** — **`80.67%` total (`82.61%` covered)** across 17 files / 3,380 mutants (`2,657 killed`, `69 timeout`, `>= 80%` threshold passed) |
| **Production Build & Bundle Scan** | `pnpm build && pnpm scan:bundle` | **Exit 0** — Modern JS `340.98 KB raw / 104.17 KB gzipped` (`<= 190 KB` budget), Legacy `noModule` `69.91 KB gzipped`, **0 leaks, 0 `.map` files** |
| **Playwright Live CSP/Headers E2E** | `pnpm test:e2e` | **Exit 0** — **3/3 Chromium tests passed** on live `next start` (**0 `securitypolicyviolation`**, **0 `pageerror`**, fresh per-request nonces, `no-store, private`, `X-Forwarded-Host` & `//evil.example` blocked, `/en/auth/%72eset-password` `no-referrer`, `/api/v1/assets/foo.png` & `/robots.txt/anything` protected) |
| **Firestore & Storage Rules** | `pnpm test:rules` (Phase 0 baseline, unchanged rules) | **Exit 0** — **2/2 files, 5/5 tests passed** (100% client `deny all`) |

---

## 5. Resume Checklist — Next Session (Start Phase 2: `SecureAuth` Engine + Modules 1–3)

Execute Phase 2 strictly via **TDD (`test-driven-development`) + Stryker ≥ 80% on `src/server/auth/**` + Playwright E2E + Doubt Gate 2**:

1. **Add `src/server/auth/**/*.ts` back into `stryker.config.mjs` `mutate`** once Phase 2 auth files exist.
2. **Firestore Admin & Core Repositories (`src/server/firebase/admin.ts`, `src/server/audit/log.ts`, `src/server/mail/outbox.ts`):**
   - `admin.ts`: Singleton `firebase-admin/app` + `firebase-admin/firestore` wired to `getServerEnv()` (connects to `127.0.0.1:8085` locally via `FIRESTORE_EMULATOR_HOST`, GCP service account / ADC in Prod).
   - `audit/log.ts`: 16-shard transactional hash-chained audit writer (`audit_heads/shard_{0..15}` + `audit_logs/s{shard}_{seq}` + `audit_checkpoints`) using `src/server/security/audit-signer.ts` + `AuditAnchorSink` (`.local-audit/` locally, GCS WORM Cron interface for Prod).
   - `mail/outbox.ts`: Transactional `email_outbox` writer (encrypts payload with `buildOutboxAad(outboxId)`), best-effort `after()` dispatcher (`local-outbox` appends to `.local-mail/outbox.jsonl` outside webroot; `resend` in Prod), plus idempotent retry sweep helper so emails survive process restarts.
3. **`SecureAuth` Core Engine (`src/server/auth/*`):**
   - `cookies.ts`: `HttpOnly`, `SameSite=Strict`, `Path=/`, `Secure` (except `ALLOW_INSECURE_LOCAL_COOKIES=true` in local dev/pentest) cookies (`sd_access`, `sd_refresh`, `sd_mfa_setup`, `sd_csrf`, `sd_webauthn_ch`).
   - `session.ts`: `requireSession()` (verifies `sd_access` JWT `sd+access+jwt`, checks Firestore `users/{uid}` `status === "active"` & `sessionVersion` match + `sessions/{sid}` active & `uaHash` match + Admin L3 timeouts `15m idle / 8h abs`), `requireAdminSession()` (dual-verified RBAC), `requireStepUp()` (`5m` window), `requireMfaSetupSession()` (`sd+mfa-setup+jwt` ONLY — rejected by `requireSession()`).
   - `signup.ts` & `verify-email.ts`: Atomic `email_index/{hmacNormalizedEmail}` reservation (`tx.create`) + `users/{uid}` + default `workspaces/{wsId}` + `auth_tokens` + `email_outbox` in ONE Firestore transaction; Zero Enumeration (`200 CHECK_YOUR_EMAIL`).
   - `login.ts` & `throttle.ts`: Source-based throttling (`login_throttle/{HMAC(email + ip64)}`) + route rate limits + Argon2id with static dummy hash + constant-time floor → issues `mfa_challenge` (if MFA enabled) or `mfa_setup` token (if MFA not yet configured — enforces ASVS 5.0 V6.3.3 mandatory MFA before `/app`!).
   - `refresh.ts`: Per-device `familyId` rotating opaque refresh token (256-bit + HKDF MAC) + server **Concurrency Grace Window `≤ 5s` (`graceHitCount ≤ 2`, `uaHash + sessionId` match → `409 REFRESH_IN_PROGRESS` without revoking sibling tabs/devices)** + **Stolen-Token Family Revocation** (revokes ONLY compromised `familyId` + ECDSA Critical Alert; does NOT kick mobile/other devices).
   - `mfa.ts` & `passkeys.ts`: TOTP enrollment (local SVG QR + `buildTotpAad(uid)` envelope encryption) + verification (monotonic `lastAcceptedStep` + `nextUsedHashes`), 80-bit `uid`-bound backup codes (provisioned on BOTH TOTP and Passkey enrollment to prevent Last-Admin deadlock), and **WebAuthn FIDO2 Passkeys** (`@simplewebauthn/server@14.1.0`: synced passkeys `counter === 0`, nullable `uid` discoverable challenges bound to signed `HttpOnly` cookie).
   - `password-reset.ts`: 256-bit single-use token + stale token rotation + transactional `email_outbox` + 5-password history check + bump `users/{uid}.sessionVersion` + revoke all sessions + alert email.
4. **Auth API Routes & Bilingual UI (Modules 1–3 under `/[locale]/auth/*`):**
   - `/auth/login`, `/auth/mfa`, `/auth/mfa-setup`, `/auth/signup`, `/auth/verify-email`, `/auth/forgot-password`, `/auth/reset-password`
   - Client cross-tab refresh coordination (`navigator.locks` + `BroadcastChannel`).
   - Apply `DESIGN.md` tokens (`--paper`, `--accent-fill`, Thai typography, `anti-ai-slop-ui`, zero `dangerouslySetInnerHTML`).
5. **Phase 2 Exit Gates:**
   - Unit + Firestore Emulator integration tests (simultaneous duplicate signup → 1 account, outbox survives restart, refresh concurrency grace window vs stolen replay isolation, Passkey Virtual Authenticator, TOTP replay/monotonic, 5-password history, zero enumeration).
   - Stryker ≥ 80% on `src/server/security/**` + `src/server/auth/**`.
   - Playwright E2E concurrency & WebAuthn Virtual Authenticator suite on `next start`.
   - **Doubt Gate 2** before Phase 3.
