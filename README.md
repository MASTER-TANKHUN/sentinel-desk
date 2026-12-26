# SentinelDesk

Hardened bilingual (`en` / `th`) **Vulnerability, Findings & Remediation Triage Platform** built on **Next.js 16 (App Router)**, **TypeScript 7**, and **Cloud Firestore** under a strict **Zero-Client-DB BFF architecture**.

Every browser request stops at the server boundary: `firestore.rules` and `storage.rules` deny **100% of direct client access**, zero Firebase client SDKs or `NEXT_PUBLIC_FIREBASE_*` keys ever enter the browser bundle, and every authorization, cryptographic, and audit boundary is enforced server-side.

> **Author:** Master T ([github.com/MASTER-TANKHUN](https://github.com/MASTER-TANKHUN))

---

## Architecture

```
Browser (0 Firebase SDKs · Split Per-Request Nonce CSP · HttpOnly __Host-/__Secure- Cookies)
   │
   ▼
Next.js 16 BFF (src/proxy.ts + Server Actions + Route Handlers, all server-only)
   ├── Auth & Sessions      Argon2id · Mandatory MFA (TOTP + FIDO2 Passkey) · 5m Step-Up · 24h Recovery Probation
   ├── Zero-DB Guards       Stateless JWT + Structural CSRF + Per-User/IP Upstash Rate Limits before Firestore reads
   ├── Core Domain DAL      Strict tenant/workspace ownership (404 on foreign IDs) · Optimistic concurrency FSM
   ├── Envelope Crypto      AES-256-GCM + AAD binding (workspace/asset/finding) wrapped by Google Cloud KMS (CRC-32C)
   ├── Audit Ledger         16-shard ECDSA P-256 hash-chained logs · Signed root checkpoints · Optional GCS WORM sink
   └── Durable Mail Outbox  Encrypted Firestore outbox · Exponential backoff · Resend transport
   │
   ▼
Cloud Firestore (firebase-admin server-only · firestore.rules = deny all · 30 composite indexes · 8 TTL policies)
```

---

## Security Controls (OWASP ASVS 5.0 L2 + Application-Layer L3)

| Domain | Implemented Controls |
|---|---|
| **Zero-Client-DB Perimeter** | `firestore.rules` & `storage.rules` hard deny-all (`allow read, write: if false`). CI client bundle scanner (`pnpm scan:bundle`) fails the build on any Firebase key, server secret, or source map in `.next/static/`. |
| **Authentication & MFA** | Argon2id (`64 MiB`, `t=3`), breached-password + context/leetspeak policy, constant-time anti-enumeration (`350 ms` prod floor), mandatory MFA (RFC 6238 TOTP with replay tracking + FIDO2 WebAuthn passkeys via `@simplewebauthn/server` + 80-bit HMAC backup codes), backup-code `mfa_enroll` scope + 24h recovery probation on newly enrolled recovery factors, and 72h self-service email-change rollback with monotonic token invalidation. |
| **Session & Token Defense** | 15m HS256 JWT + per-device rotating refresh token families with replay detection (revokes only the compromised device family), cross-tab Web Locks + BroadcastChannel coordination, `sessionVersion` global revocation (invalidates cookies and 365-day scoped PATs), UA-family binding, and 5-minute Step-Up re-auth for restricted evidence, PAT minting, account mutations, and Super-Admin ops. |
| **CSRF & Abuse Protection** | Exact-origin + `Sec-Fetch-Site: same-origin` + `application/json` + HMAC-signed double-submit cookie bound to `sid`. Zero-DB pre-checks reject forged requests before touching Firestore. 36 route/user/IP rate-limit buckets backed by fail-closed Upstash Redis (`3 s` timeout) + Cloudflare Turnstile. |
| **Cryptography & Evidence** | Restricted finding evidence is encrypted with per-record AES-256-GCM DEKs bound via immutable AAD (`v1:ws:asset:finding`), wrapped by Google Cloud KMS with Castagnoli CRC-32C verification. Revealing evidence requires fresh Step-Up and synchronously writes an ECDSA-signed audit entry. |
| **Tamper-Evident Audit** | 16-shard hash-chained audit logs signed with ECDSA P-256, resumable bounded 16-shard verifier (`resumeToken`), daily/hourly signed root checkpoints, optional isolated GCS WORM (`ifGenerationMatch=0`) external anchoring, and CSV formula-injection neutralization on exports. |
| **CSP, Headers & A11y** | Split strict CSP with fresh per-request nonces (`strict-dynamic`, zero `unsafe-inline` scripts), `Referrer-Policy: no-referrer` on token routes, `#token=` fragment scrubbing, bilingual `en`/`th` UI (`Anuphan` + `Inter` + `JetBrains Mono`), and WCAG 2.2 AA Light/Dark contrast. |

---

## Verification Suite

| Layer | Command | Coverage |
|---|---|---|
| **Typecheck & Lint** | `pnpm typecheck && npx biome lint . && pnpm lint:security` | TypeScript 7 strict + Biome + `eslint-plugin-security` |
| **Unit + Property-Based + DST** | `pnpm test:unit` | **72 files / 430 tests** (includes `fast-check` fuzzing and deterministic stateful simulation of Auth & Finding FSMs) |
| **Firestore Security Rules** | `pnpm test:rules` | Real Firestore & Storage emulators verifying 100% client deny-all |
| **Real Emulator Integration** | `pnpm test:integration` | **3 suites** verifying real Firestore transactions, composite indexes, outbox recovery, and 16-shard ECDSA verification |
| **Production Bundle Scanner** | `pnpm build && pnpm scan:bundle` | Enforces `<= 190 KB` gzipped modern JS budget, zero Firebase keys, zero secrets, zero `.map` files |
| **End-to-End & Red-Team** | `pnpm test:e2e` | **15 Playwright specs** (10 Core + 5 Red-Team pentest suites, WebAuthn Virtual Authenticator, multi-tab refresh, BOLA 404, Axe WCAG 2.2 AA) |
| **Mutation Testing** | `pnpm test:mutation` | Stryker across 34 security-critical modules (`>= 80%` threshold; verified at `84.33%`) |
| **Dependency Audit** | `pnpm audit --prod --audit-level=high` | 0 High/Critical production advisories |

---

## Local Quickstart

Requirements: **Node.js 26 LTS**, **pnpm 11+**, and **Java 21** (for Firebase Local Emulator Suite).

```bash
pnpm install
cp .env.example .env.local
pnpm gen:secrets
pnpm gen:audit-keys
```

Copy the generated secrets and ECDSA keypair into `.env.local`, then start the Firestore Emulator and app:

```bash
# Terminal 1 — Firestore Emulator (127.0.0.1:8085)
pnpm emulators

# Terminal 2 — Development server
pnpm dev
```

For local seeded accounts (Alice, Bob, Admin) and pentest workflows, see [docs/LOCAL-PENTEST-GUIDE.md](./docs/LOCAL-PENTEST-GUIDE.md).

---

## Cloud Deployment (Vercel + Firebase + GCP)

SentinelDesk enforces a **fail-closed production boot guard** (`src/env.ts` + `src/instrumentation.ts`) that refuses startup unless real Firestore credentials, Google Cloud KMS, Upstash Redis, Resend, Cloudflare Turnstile, HTTPS `APP_BASE_URL`, and distinct 256-bit secrets are configured.

Follow the full staging-first runbook in [docs/VERCEL-PROD-CHECKLIST.md](./docs/VERCEL-PROD-CHECKLIST.md):
1. Deploy `firestore.rules`, `firestore.indexes.json` (30 composite indexes + 8 `ttlAt` TTL policies), and `storage.rules`.
2. Provision a least-privilege GCP runtime service account (`roles/datastore.user` + single-key `roles/cloudkms.cryptoKeyEncrypterDecrypter`).
3. Configure Upstash Redis, Resend, Cloudflare Turnstile, and Vercel environment variables.
4. Verify `GET /api/health` and authenticated `GET /api/internal/health?fresh=1`.

---

## Documentation

- [Plan.md](./Plan.md) — Architecture, ADRs, threat model, and module specifications
- [DESIGN.md](./DESIGN.md) — Visual design system and WCAG 2.2 AA token contract
- [docs/VERCEL-PROD-CHECKLIST.md](./docs/VERCEL-PROD-CHECKLIST.md) — Production infrastructure and environment checklist
- [docs/INCIDENT-RUNBOOK.md](./docs/INCIDENT-RUNBOOK.md) — Key rotation, breach response, and audit verification playbooks
- [docs/SPEC-TO-CODE-COMPLIANCE.md](./docs/SPEC-TO-CODE-COMPLIANCE.md) — OWASP ASVS 5.0 compliance matrix
- [docs/LOCAL-PENTEST-GUIDE.md](./docs/LOCAL-PENTEST-GUIDE.md) — Local security testing guide
