# SentinelDesk — Vercel & GCP Production Deployment Checklist

> **Owner:** `Master T` (`https://github.com/MASTER-TANKHUN`)  
> **Applies to:** Phase 2 Hardened Baseline (`Plan.md` Plan Mutations **M1–M11**, Locked Decisions **D1–D7**)  
> **Fail-Closed Guarantee:** `src/env.ts` (`assertFailClosedProductionConfig` + `validateServerCryptoMaterials`) and `src/instrumentation.ts` refuse startup in production/Vercel if any mandatory secret, provider, or guard is missing or misconfigured.

---

## 1. Pre-Deploy Out-of-Band Infrastructure (GCP & Firebase)

1. **Firestore Security Rules & Storage Rules (100% Deny-All Client Perimeter):**
   - Deploy `firestore.rules` and `storage.rules` and verify zero `NEXT_PUBLIC_FIREBASE_*` environment variables exist in Vercel.
   - Command:
     ```bash
     firebase deploy --only firestore:rules,storage
     ```
2. **Firestore Composite Indexes & 8 TTL Policies (`OPUS-04`, `M9a`):**
   - `firestore.indexes.json` declares composite indexes (including `audit_outbox(status, createdAt)`) and `"ttl": true` `fieldOverrides` on `ttlAt` for all **8 expiring collections**:
     - `audit_logs` (180d retention)
     - `audit_outbox` (no `ttlAt` while `"pending"`; `+7d` once `"committed"`)
     - `sessions` (session `expiresAt`)
     - `session_families` (extended on every rotate to `>= newExpiresAt`; tombstone `>= max(session.expiresAt, now + 7d)` on revoke)
     - `auth_tokens` (email verify 24h, password reset 1h, TOTP setup 10m, WebAuthn challenge 5m, `webauthn_used` 5m + 5m skew cushion)
     - `mfa_challenges` (5m)
     - `login_throttle` (24h)
     - `email_outbox` (30d, refreshed on `"sent"` and `"dead_letter"`)
   - Deploy indexes & TTL policies BEFORE first production traffic:
     ```bash
     firebase deploy --only firestore:indexes
     ```
   - Verify in Firebase Console → Firestore → Time-to-live that all 8 `ttlAt` policies show `ACTIVE`.
3. **Google Cloud KMS (`ADR-04`, `OPUS-20`):**
   - Create symmetric CryptoKey (`KMS_PROVIDER=gcp-kms`, `GCP_KMS_KEY_RESOURCE=projects/<proj>/locations/<loc>/keyRings/<ring>/cryptoKeys/<key>`).
   - Grant the Vercel runtime service account **least-privilege** `roles/cloudkms.cryptoKeyEncrypterDecrypter` ONLY on that CryptoKey (no admin/destroy permissions).
   - Integrity check: `GcpKmsProvider` enforces Castagnoli **CRC-32C** verification on both request (`plaintextCrc32c`, `additionalAuthenticatedDataCrc32c`, `ciphertextCrc32c`) and response (`verifiedPlaintextCrc32c`, `verifiedAdditionalAuthenticatedDataCrc32c`, `ciphertextCrc32c`, `plaintextCrc32c`).
4. **Upstash Redis Rate Limiter (`OPUS-05`, `M7`):**
   - Provision dedicated Upstash Redis instance (`RATE_LIMIT_BACKEND=upstash`, `UPSTASH_REDIS_REST_URL=https://...`, `UPSTASH_REDIS_REST_TOKEN=...`).
   - **Alerting / Observability:** Configure log alerts on Pino warning events:
     - `upstash_ratelimit_timeout_fail_closed`
     - `upstash_ratelimit_error_fail_closed`
     Both fail **closed** (HTTP `429` + `Retry-After: 60`) with bounded Redis retry (`retries: 1`) + `AbortSignal.timeout(3000)` to prevent Node.js `unhandledRejection` crashes.
5. **Resend Transactional Mail (`ADR-03`, `OPUS-02`):**
   - Verify SPF, DKIM, and DMARC (`p=reject`) on the sending domain; set `MAILER_PROVIDER=resend`, `RESEND_API_KEY`, and `EMAIL_FROM` (non-`.local` verified domain).
6. **Cloudflare Turnstile (`OPUS-01`, `OPUS-13`):**
   - Create Turnstile widget bound strictly to the production hostname (`APP_BASE_URL` host).
   - Set **both** `TURNSTILE_SECRET_KEY` (server-only) and `NEXT_PUBLIC_TURNSTILE_SITE_KEY` (client widget — required by `assertFailClosedProductionConfig`).

---

## 2. Mandatory Vercel Environment Variables

Generate all **7 distinct 256-bit hex secrets** + ECDSA P-256 audit signing keypair via `pnpm tsx scripts/generate-secrets.ts` (never reuse any key across slots):

| Variable | Required in Prod | Notes |
|---|---|---|
| `NODE_ENV` | `production` | Auto-set by Vercel |
| `LOCAL_PENTEST_MODE` | `false` | Forbidden (`FATAL`) on Vercel |
| `ALLOW_INSECURE_LOCAL_COOKIES` | `false` | Enforces `__Host-` / `__Secure-` cookie prefixes |
| `APP_BASE_URL` | `https://<prod-domain>` | Canonical origin (never derived from `Host` header) |
| `WEBAUTHN_RP_ID` | `<prod-domain>` | Must match `APP_BASE_URL` host / registrable suffix |
| `WEBAUTHN_RP_NAME` | `SentinelDesk` | Passkey relying-party display name |
| `FIREBASE_PROJECT_ID` | `<gcp-project-id>` | Server-only Admin SDK |
| `GCP_SERVICE_ACCOUNT_JSON` | JSON string | Least-privilege Firestore + KMS service account |
| `APP_MASTER_KEY` | 64+ even hex | Distinct secret #1 |
| `HKDF_SALT` | 64+ even hex | Distinct secret #2 |
| `JWT_ACCESS_SECRET` | 64+ even hex | Distinct secret #3 |
| `CSRF_SECRET` | 64+ even hex | Distinct secret #4 |
| `IP_HMAC_SECRET` | 64+ even hex | Distinct secret #5 |
| `EMAIL_HMAC_SECRET` | 64+ even hex | Distinct secret #6 |
| `CRON_SECRET` | 64+ even hex | Distinct secret #7 — Vercel Cron `Authorization: Bearer` (`OPUS-22`, banned from client bundle) |
| `AUDIT_SIGNING_PRIVATE_KEY_PEM` | ECDSA P-256 PKCS#8 | Signs critical audit entries & hourly root checkpoints |
| `AUDIT_SIGNING_PUBLIC_KEY_PEM` | ECDSA P-256 SPKI | Must match private key (`validateServerCryptoMaterials`) |
| `AUDIT_VERIFY_PUBLIC_KEYS_JSON` | Optional JSON map | Retains prior public keys during zero-downtime key rotation |
| `TRUST_PROXY_MODE` | `vercel` (or `whitelist`) | `"none"` is `FATAL` in production; `"vercel"` uses `x-vercel-forwarded-for` |
| `KMS_PROVIDER` / `GCP_KMS_KEY_RESOURCE` | `gcp-kms` / resource path | Validated against strict CryptoKey regex |
| `RATE_LIMIT_BACKEND` / `UPSTASH_*` | `upstash` / `https://` + token | Fail-closed sliding window |
| `MAILER_PROVIDER` / `RESEND_API_KEY` / `EMAIL_FROM` | `resend` / key / verified domain | Idempotent outbox delivery |
| `TURNSTILE_SECRET_KEY` / `NEXT_PUBLIC_TURNSTILE_SITE_KEY` | Both required | Enforced before per-email rate limiters |

---

## 3. Vercel Cron Jobs (`vercel.json`, `OPUS-22`, `D5`)

Vercel automatically sends `Authorization: Bearer ${CRON_SECRET}` to the paths configured in `vercel.json`:

| Path | Schedule | Purpose |
|---|---|---|
| `/api/internal/cron/outbox-sweep` | `*/5 * * * *` | Sweeps pending/failed/expired-lease `email_outbox` rows AND pending `audit_outbox` rows |
| `/api/internal/cron/audit-checkpoint` | `0 * * * *` | Signs hourly 16-shard ECDSA P-256 Merkle/root audit checkpoint + updates `audit_checkpoint_heads/latest` |

**Verification after first deploy:**
- Confirm unauthenticated `GET /api/internal/cron/outbox-sweep` returns `401 UNAUTHORIZED` with `Cache-Control: no-store, private`.
- Confirm Vercel Cron dashboard logs `200 OK` on both schedules and Firestore `audit_checkpoints` + `audit_checkpoint_heads/latest` populate cleanly.

---

## 4. Migration & Operational Runbook Notes

- **One-Time Session Re-Login on M8 Deploy (`F-04` D1=C + `OPUS-11`):**
  - Moving `uaHash` to normalized UA family (`ua:v2:`) and switching production cookies to `__Host-sd_*` / `__Secure-sd_*` invalidates pre-upgrade sessions once on initial deploy. Plan deployment during a low-traffic window.
- **Secret Rotation Runbook (`Extra` Design Note):**
  - `AUDIT_SIGNING_*`: Supports zero-downtime rotation by keeping previous public keys in `AUDIT_VERIFY_PUBLIC_KEYS_JSON`.
  - `JWT_ACCESS_SECRET` / `CSRF_SECRET`: Rotating logs out active access sessions (refresh cookies remain valid unless `APP_MASTER_KEY`/`HKDF_SALT` rotate).
  - `EMAIL_HMAC_SECRET`: Rotating requires an offline maintenance window to re-index `email_index/{hmac}` documents.
- **Audit Log Alerting:**
  - Monitor Pino warnings `audit_outbox_after_drain_deferred` and `audit_outbox_inline_drain_deferred` — sustained backlog indicates Firestore/cron issues; pending `audit_outbox` rows omit `ttlAt` so zero events expire before draining.
  - Run `verifyAllAuditShards()` periodically (automated in Phase 4 Super-Admin Console `/admin/audit`, Plan Mutation **M11**).

---

## 5. Staging Validation Checklist (`NV-1`, `NV-2`, `NV-3`)

Record live staging measurements before opening production traffic:

- [ ] **NV-1 (Whitelist Proxy Trust — non-Vercel deployments only):** Send direct-origin request with forged `X-Forwarded-For: 1.2.3.4` and verify `getRouteRequestMeta` rejects/ignores untrusted hops. *(N/A on Vercel when `TRUST_PROXY_MODE=vercel`.)*
- [ ] **NV-2 (Constant-Time Timing Floor):** Measure p95 latency for known vs. unknown emails on `POST /api/auth/signup`, `POST /api/auth/login`, and `POST /api/auth/forgot-password` on staging; confirm `constantTimeFloorMs` (`350ms` in real prod) masks Argon2id/Firestore variance or raise floor accordingly.
- [ ] **NV-3 (`x-vercel-forwarded-for` Header Integrity):** On Vercel Preview, send spoofed `X-Forwarded-For` and `X-Forwarded-Host` headers and verify `extractClientIp` trusts only Vercel's edge-stamped `x-vercel-forwarded-for` and `proxy.ts` anchors redirects strictly to `APP_BASE_URL`.
