# SentinelDesk — Vercel & GCP Production Deployment Checklist

> **Owner:** `Master T` (`https://github.com/MASTER-TANKHUN`)
> **Applies to:** Complete 12-Module Production Baseline (`Plan.md` Phases 0–6, Plan Mutations **M1–M17**, Locked Decisions **D1–D14**)
> **Fail-Closed Guarantee:** `src/env.ts` (`assertFailClosedProductionConfig` + `validateServerCryptoMaterials`) and `src/instrumentation.ts` refuse startup in production/Vercel if any mandatory secret, provider, credential, CIDR syntax, or guard is missing or misconfigured.

---

## 1. Pre-Deploy Out-of-Band Infrastructure (GCP & Firebase — Staging Gate FIRST!)

> [!IMPORTANT]
> **Staging Gate Rule:** Deploy **all 30 composite indexes** declared in `firestore.indexes.json` and **all 8 TTL policies** to `READY` / `ACTIVE` **BEFORE** rolling out application code, otherwise Command Dashboard (`count()`), Domain cursor lists, Admin Users, and Audit Verifier queries fail immediately with `9 FAILED_PRECONDITION`.

1. **Firestore Security Rules & Storage Rules (100% Deny-All Client Perimeter):**
   - Deploy `firestore.rules` and `storage.rules` and verify zero `NEXT_PUBLIC_FIREBASE_*` environment variables exist in Vercel.
   - Command:
     ```bash
     firebase deploy --only firestore:rules,storage
     ```
2. **Firestore Composite Indexes (30 Total) & 8 TTL Policies (`M9`, `M14`, `M15`, `M17`):**
   - Deploy `firestore.indexes.json` BEFORE code rollout:
     ```bash
     firebase deploy --only firestore:indexes
     ```
   - Verify **all 30 composite indexes** in `firestore.indexes.json` show `READY` in Firebase Console → Firestore → Indexes — paying special attention to the critical dashboard, outbox, admin, and audit verifier indexes:
     1. `audit_outbox (status ASC, shard ASC, createdAt ASC)`
     2. `email_outbox (status ASC, nextAttemptAt ASC)`
     3. `audit_logs (actorUid ASC, eventType ASC, createdAt ASC)`
     4. `audit_logs (shard ASC, seq DESC)`
     5. `users (status ASC, createdAt DESC)`
     6. `users (role ASC, createdAt DESC)`
     7. `session_families (uid ASC, revokedAt ASC, updatedAt DESC)`
     8. `assets (workspaceId ASC, archived ASC, criticality ASC)` *(Command Dashboard)*
     9. `findings (workspaceId ASC, severity ASC, status ASC)` *(Command Dashboard)*
     *(Plus all remaining 21 Phase 3 domain cursor, filter, and PAT registry indexes declared in `firestore.indexes.json`.)*
   - Verify all **8 `ttlAt` TTL policies** show `ACTIVE` in Firebase Console → Firestore → Time-to-live:
     - `audit_logs` (180d retention), `audit_outbox` (`+7d` after `"committed"` / `"dead_letter"`, omitted while `"pending"`), `sessions`, `session_families`, `auth_tokens`, `mfa_challenges`, `login_throttle`, `email_outbox`.
3. **Google Cloud KMS (`ADR-04`, `OPUS-20`, `M14 #1`):**
   - Create symmetric CryptoKey (`KMS_PROVIDER=gcp-kms`, `GCP_KMS_KEY_RESOURCE=projects/<proj>/locations/<loc>/keyRings/<ring>/cryptoKeys/<key>`).
   - Grant the runtime service account **least-privilege** `roles/cloudkms.cryptoKeyEncrypterDecrypter` ONLY on that CryptoKey (zero admin/destroy permissions) + Firestore Datastore User.
   - **Vercel Credential Requirement:** Because Vercel Functions do not have a GCP metadata server, `GCP_SERVICE_ACCOUNT_JSON` is **mandatory** on Vercel today (`src/env.ts` boot guard enforces it); both Firestore Admin (`src/server/firebase/admin.ts`) and `GcpKmsProvider` (`src/server/security/kms.ts`) share `parseGcpServiceAccount(GCP_SERVICE_ACCOUNT_JSON)` and verify Castagnoli **CRC-32C** on encrypt & decrypt. *(Keyless Vercel OIDC → GCP Workload Identity Federation is a planned future infrastructure upgrade; `GOOGLE_APPLICATION_CREDENTIALS` is accepted on GCP-hosted runtimes.)*
4. **External Audit Checkpoint Anchoring (Optional Custom Extension Point for Full L3 Operations):**
   - The codebase ships the pluggable `AuditAnchorSink` interface (`src/server/audit/log.ts`) and local-dev file sink; to anchor hourly checkpoints to an external immutable **GCS Bucket Lock (WORM)** bucket in production, implement and inject a concrete GCS `AuditAnchorSink` in the `/api/internal/cron/audit-checkpoint` route.
5. **Upstash Redis Rate Limiter (`OPUS-05`, `M7`):**
   - Provision dedicated Upstash Redis (`RATE_LIMIT_BACKEND=upstash`, `UPSTASH_REDIS_REST_URL=https://...`, `UPSTASH_REDIS_REST_TOKEN=...`).
   - Alert on Pino warning events `upstash_ratelimit_timeout_fail_closed` and `upstash_ratelimit_error_fail_closed`.
6. **Resend Transactional Mail (`ADR-03`, `M14 D12`):**
   - Verify SPF, DKIM, and DMARC (`p=reject`) on the sending domain; set `MAILER_PROVIDER=resend`, `RESEND_API_KEY`, and **bare** `EMAIL_FROM` address (e.g. `security@sentineldesk.example` — no `Display Name <...>` wrapper, as `src/env.ts` validates with strict `z.string().email()` and rejects `.local`).
   - Outbox retries automatically with exponential backoff across per-template utility windows (`30m` change-email/reset, `24h` verify-email, `72h` security alerts).
7. **Cloudflare Turnstile (`OPUS-01`, `OPUS-13`):**
   - Bind widget strictly to `APP_BASE_URL` host; set both `TURNSTILE_SECRET_KEY` and `NEXT_PUBLIC_TURNSTILE_SITE_KEY`.

---

## 2. Mandatory Vercel Environment Variables

Generate **7 distinct 256-bit hex secrets** + ECDSA P-256 audit keypair via `pnpm gen:secrets` and `pnpm gen:audit-keys` (never reuse any key across slots):

| Variable | Required in Prod | Notes |
|---|---|---|
| `NODE_ENV` | `production` | Auto-set by Vercel |
| `LOCAL_PENTEST_MODE` | `false` | Forbidden (`FATAL`) on Vercel |
| `ALLOW_INSECURE_LOCAL_COOKIES` | `false` | Enforces `__Host-` / `__Secure-` prefixes |
| `APP_BASE_URL` | `https://<prod-domain>` | Canonical origin for redirects, `robots.txt`, `sitemap.xml`, `security.txt`, JSON-LD |
| `WEBAUTHN_RP_ID` | `<prod-domain>` | Must match `APP_BASE_URL` host / registrable suffix |
| `WEBAUTHN_RP_NAME` | `SentinelDesk` | Passkey relying-party display name |
| `FIREBASE_PROJECT_ID` | `<gcp-project-id>` | Server-only Firebase Admin SDK; boot guard rejects `"sentineldesk-local"` / `*-local` and verifies match with `GCP_SERVICE_ACCOUNT_JSON.project_id` |
| `GCP_SERVICE_ACCOUNT_JSON` | JSON string | **Required on Vercel** — shared by Firestore Admin & Cloud KMS |
| `APP_MASTER_KEY` | 64+ even hex | Distinct secret #1 |
| `HKDF_SALT` | 64+ even hex | Distinct secret #2 |
| `JWT_ACCESS_SECRET` | 64+ even hex | Distinct secret #3 |
| `CSRF_SECRET` | 64+ even hex | Distinct secret #4 |
| `IP_HMAC_SECRET` | 64+ even hex | Distinct secret #5 |
| `EMAIL_HMAC_SECRET` | 64+ even hex | Distinct secret #6 |
| `CRON_SECRET` | 64+ even hex | Distinct secret #7 — gates `/api/internal/cron/*` (and `/api/internal/health` only if `HEALTH_CHECK_SECRET` is unset) |
| `HEALTH_CHECK_SECRET` | Optional 64+ even hex (Recommended) | Distinct read-only secret #8 for external uptime monitors polling `GET /api/internal/health` (prevents sharing privileged `CRON_SECRET`) |
| `AUDIT_SIGNING_PRIVATE_KEY_PEM` | ECDSA P-256 PKCS#8 | Signs critical audit entries, checkpoints & report exports |
| `AUDIT_SIGNING_PUBLIC_KEY_PEM` | ECDSA P-256 SPKI | Verified to match private key at boot |
| `AUDIT_VERIFY_PUBLIC_KEYS_JSON` | Optional JSON map | Retains prior public keys during zero-downtime key rotation (validated at boot via `buildAuditVerifyKeyRing`) |
| `AUDIT_ANCHOR_GCS_BUCKET` / `AUDIT_ANCHOR_GCS_PREFIX` | Optional GCS bucket / prefix (Recommended) | External WORM bucket (with Bucket Lock retention policy) receiving create-only (`ifGenerationMatch=0`) signed checkpoint copies; default prefix `checkpoints` |
| `AUDIT_ANCHOR_SERVICE_ACCOUNT_JSON` | Required if bucket set | **Isolated** GCP service account with `roles/storage.objectCreator` ONLY on the WORM bucket (boot guard rejects reusing `GCP_SERVICE_ACCOUNT_JSON`) |
| `ADMIN_ALLOWED_CIDRS` | Optional CIDR list | Comma-separated IPv4/IPv6 CIDRs restricting `/admin` & `/api/admin/*` (boot-validated fail-closed) |
| `TRUST_PROXY_MODE` | `vercel` (or `whitelist`) | `"none"` is `FATAL` in production |
| `KMS_PROVIDER` / `GCP_KMS_KEY_RESOURCE` | `gcp-kms` / resource path | Validated against strict CryptoKey regex |
| `RATE_LIMIT_BACKEND` / `UPSTASH_*` | `upstash` / `https://` + token | Fail-closed sliding window (`3s` timeout) |
| `MAILER_PROVIDER` / `RESEND_API_KEY` / `EMAIL_FROM` | `resend` / key / bare verified email | Durable transactional outbox (`EMAIL_FROM` must be bare `addr@domain.tld`) |
| `TURNSTILE_SECRET_KEY` / `NEXT_PUBLIC_TURNSTILE_SITE_KEY` | Both required | Enforced before per-email rate limiters |

---

## 3. Vercel Cron Jobs & Post-Deploy Health Verification (`vercel.json`, `M11`, `M17`)

> [!NOTE]
> **Vercel Plan Requirement:** `vercel.json` declares `*/5 * * * *` and `0 * * * *` schedules and `maxDuration = 60` on heavy admin/export/deletion routes, which require **Vercel Pro** (Hobby supports at most one daily cron). On Hobby/non-Vercel hosts, trigger the same Bearer-authenticated `/api/internal/cron/*` routes from an external scheduler (Cloud Scheduler / GitHub Actions cron).

| Endpoint | Schedule / Caller | Expected Verification |
|---|---|---|
| `GET /api/health` | Public uptime monitor | `200 { ok: true, status: "alive" }` (`Cache-Control: no-store, private`) |
| `GET /api/internal/health` | Synthetic monitor (`Bearer ${HEALTH_CHECK_SECRET ?? CRON_SECRET}`) | Unauth → `401`; Authed → `200 { ok: true, state: "healthy" }` verifying live Firestore + Cloud KMS CRC-32C wrap/unwrap (`30s` memoized unless `?fresh=1`) + Upstash Redis with `5s` bounded timeouts |
| `GET /api/internal/cron/outbox-sweep` | `*/5 * * * *` (Vercel Cron, `Bearer ${CRON_SECRET}`) | Bounded (`35s` sweeps + `<= 15s` reaper inside `maxDuration = 60`): sweeps `email_outbox` + batches `audit_outbox` (100/tx) + reaps stranded PDPA deletions |
| `GET /api/internal/cron/audit-checkpoint` | `0 * * * *` (Vercel Cron, `Bearer ${CRON_SECRET}`) | Signs hourly v2 16-shard ECDSA P-256 root checkpoint (binding `createdAt` & shard head timestamps) + updates `audit_checkpoint_heads/latest` |

---

## 4. Staging Validation Checklist (`NV-1`, `NV-2`, `NV-3`) & Full L3 Organizational Scope

- [ ] **NV-1 (Whitelist Proxy Trust — non-Vercel only):** Send direct-origin request with forged `X-Forwarded-For: 1.2.3.4`; confirm untrusted hops are ignored. *(N/A on Vercel with `TRUST_PROXY_MODE=vercel`.)*
- [ ] **NV-2 (Constant-Time Timing Floor):** Measure p95 latency for known vs unknown emails on `/api/auth/signup`, `/api/auth/login`, and `/api/auth/forgot-password` on staging; confirm `constantTimeFloorMs` (`350ms`) masks variance.
- [ ] **NV-3 (`x-vercel-forwarded-for` & Canonical Host Integrity):** On Vercel Preview, send spoofed `X-Forwarded-For` and `X-Forwarded-Host`; confirm `extractClientIp` trusts only `x-vercel-forwarded-for` and `proxy.ts` anchors redirects to `APP_BASE_URL`.
- [ ] **Live `/api/internal/health` Smoke:** Confirm `firestore: ok`, `kms: ok` (real GCP Cloud KMS encrypt+decrypt CRC-32C!), and `rateLimiter: ok` (real Upstash Redis).
- [ ] **Public SEO Check:** Confirm `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`, and `/en` canonical/`hreflang` all emit `https://<prod-domain>` (never `localhost:3000`).
- [ ] **Out-of-Band L3 Organizational Controls (Honest Scope):** Independent third-party penetration test, Hardware HSM key ceremonies, cloud IAM separation of duties, GCS WORM bucket lock, 24/7 SOC/SIEM alerting, and vulnerability patch SLA (`Critical <= 48h`, `High <= 7d`).
