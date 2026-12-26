# SentinelDesk — Security Incident & Operations Runbook

> **Owner:** `Master T` (`https://github.com/MASTER-TANKHUN`)
> **Primary Operator Surfaces:** `/[locale]/admin` (User & Session Containment), `/[locale]/admin/audit` (16-Shard ECDSA Verifier & Outbox Recovery), `GET /api/internal/health` (Deep Dependency Readiness).

---

## 1. Alert Triage Matrix

| Signal / Event | Severity | Immediate Action |
|---|---|---|
| `auth.refresh.replay_detected` | **High** | Device `familyId` was already revoked automatically. Inspect actor's other sessions in `/admin`, contact user, and if account-wide compromise is suspected trigger **Force revoke** (bumps `sessionVersion`, kills all cookies + PATs). |
| `auth.mfa.locked` | **Medium** | Per-account MFA failure budget hit (10 failures → 15/30/60m lock). Inspect `/admin/audit` locked accounts & source throttles; verify whether password was compromised and advise password rotation. |
| Audit verification returns a non-empty `failedShards` | **Critical** | **Freeze write access / rotate DB credentials immediately.** Export signed audit snapshots (`GET /api/admin/audit/export?format=json`), compare `failedShards[].shard` + `failedIndex` + `reason` against external WORM checkpoints, and preserve Firestore snapshots for forensics. **Note:** `valid: false` with `complete: false` and an empty `failedShards` is an unfinished pass over a large log, not tampering; the console continues it by itself, and each unfinished request is recorded as `admin.audit.verify_incomplete`. |
| `/api/internal/health` returns `503 degraded` | **High** | Inspect `checks.{firestore,kms,rateLimiter}.status` (`degraded` vs `timeout`). Check GCP status, Cloud KMS IAM binding, or Upstash dashboard. Never disable fail-closed rate limiters or downgrade `KMS_PROVIDER` to `local`. |
| Sustained `audit_outbox` or `email_outbox` backlog / dead letters | **Medium** | Open `/admin/audit` → inspect queue counters → after upstream recovery (Firestore/Resend), trigger **Drain audit outbox** or **Sweep email outbox** to drain **retryable `pending`/`failed` rows** (fresh Step-Up required). **Note:** rows already marked terminal `dead_letter` cannot be replayed via UI/sweep (email `dead_letter` rows scrub `payloadEnc` once their utility window expires; audit `dead_letter` rows represent quarantined unbuildable poison payloads requiring engineering inspection in Firestore). |
| `admin_ip_cidr_denied` spike | **Medium** | Unauthorized source IP probed `/admin` or `/api/admin/*`. Confirm `ADMIN_ALLOWED_CIDRS` matches corporate VPN/egress CIDRs; audit whether an admin credential leaked. |

---

## 2. Playbook A — Compromised User Account or Leaked Personal Access Token (`sd_live_*`)

1. Sign in to `/en/admin` with a verified Super-Admin account and complete fresh Step-Up (`<= 5m` TOTP or FIDO2 Passkey).
2. Locate the affected account in **User Directory** (`/en/admin`):
   - If containment is needed while investigating: click **Suspend** (atomically sets `status = "suspended"`, increments `sessionVersion`, revokes active session families, invalidates all `sd_live_*` PATs, and logs signed `admin.user.suspended`).
   - If the user simply leaked a token/cookie and remains trusted: click **Force revoke** (increments `sessionVersion`, kills every active device session and PAT immediately, forces fresh password + MFA login).
3. Verify zero residual access by inspecting `/en/admin/audit` filtered by `Actor UID`.

---

## 3. Playbook B — Compromised Super-Admin Account / Emergency Admin Lockdown

1. If a second Super-Admin exists: immediately **Suspend** or **Demote** the compromised admin via `/en/admin` (note: self-demote and last-admin guards prevent accidental total lockout).
2. Immediately restrict or tighten `ADMIN_ALLOWED_CIDRS` in Vercel Environment Variables to the incident-response VPN CIDR and redeploy (boot-validated fail-closed).
3. Rotate `JWT_ACCESS_SECRET` and `CSRF_SECRET` if global session invalidation across all operators is required.
4. Run **Verify all 16 shards (ECDSA)** in `/en/admin/audit` and export signed audit logs (`admin.audit.*` records every admin view and export).

---

## 4. Playbook C — Cryptographic Key Rotation

### 4.1 Audit Signing Keypair (`AUDIT_SIGNING_*`) — Zero Downtime
1. Generate a new ECDSA P-256 keypair: `pnpm gen:audit-keys`.
2. Add the **previous** `AUDIT_SIGNING_PUBLIC_KEY_PEM` into `AUDIT_VERIFY_PUBLIC_KEYS_JSON` (`{ "<oldKeyVersion>": "<oldPublicPem>" }`).
3. Replace `AUDIT_SIGNING_PRIVATE_KEY_PEM` and `AUDIT_SIGNING_PUBLIC_KEY_PEM` with the new pair and redeploy.
4. Confirm `/admin/audit` → **Create signed checkpoint** succeeds and **Verify all 16 shards (ECDSA)** returns `valid: true` across both old and new `keyVersion` entries.

### 4.2 Cloud KMS KEK Rotation (`GCP_KMS_KEY_RESOURCE`) — Lossless
- Because `aadSchemaVersion` (`v1:ws:asset:finding`) is decoupled from `kekVersion` (`ADR-04`), creating a new primary CryptoKeyVersion in Google Cloud KMS requires **zero downtime and zero AAD changes**:
  - New encryptions automatically wrap DEKs under the new primary version.
  - Existing records unwrap seamlessly via Cloud KMS version resolution from ciphertext.
  - Re-wrapping legacy ciphertexts can be run offline using `rewrapEnvelopeDek()` (`src/server/security/envelope.ts`) without ever exposing plaintext.

### 4.3 Application Secrets
- `CRON_SECRET` / `HEALTH_CHECK_SECRET`: Rotate independently in Vercel env vars; Vercel Cron automatically adopts `CRON_SECRET` on next deployment. Update external uptime monitors with the dedicated read-only `HEALTH_CHECK_SECRET` for `GET /api/internal/health`.
- `JWT_ACCESS_SECRET` / `CSRF_SECRET`: Forces immediate access-token re-issuance / re-auth.
- `EMAIL_HMAC_SECRET`: Requires a planned maintenance window to recompute `email_index/{hmac}` document keys.

---

## 5. Playbook D — Outbox Backlog & Provider Outage Recovery

1. **Resend Mail Outage:** Outbox automatically retries `pending`/`failed` rows (and expired-lease `sending` rows) with exponential backoff within each template's utility window (`30m` reset/change-email/mfa-disable, `24h` verify-email, `72h` security alerts). Once Resend recovers, either wait for the 5-minute `/api/internal/cron/outbox-sweep` cron or click **Sweep email outbox** in `/en/admin/audit`. Once a row passes its utility window, it transitions to terminal `dead_letter` with `payloadEnc: null` (intentionally non-replayable; the user requests a fresh link).
2. **Firestore Contention / Audit Outbox Lag:** Pending `audit_outbox` rows have **no `ttlAt`**, so zero audit records are ever dropped during outages. Trigger **Drain audit outbox** in `/en/admin/audit` (drains 100 entries/tx per shard safely without holding business locks) and then run **Verify all 16 shards (ECDSA)**. Any row quarantined to `dead_letter` after 3 unbuildable payload failures must be investigated directly in Firestore/Pino logs (`audit_outbox_dead_letter`) rather than swept.
3. **Upstash Redis Outage:** All **31 security-boundary rate-limit buckets** (auth, signup, login, MFA, step-up, refresh, PATs, evidence reveal, exports, admin, account mutations) fail **closed** (`429` + `Retry-After: 5s` on timeout) to prevent credential stuffing and abuse during outage. Only the **3 authenticated cost-control buckets** (`domainReadUser`, `domainWriteUser`, `pageRenderUser`) fail open on backend unavailability so signed-in workspace reads/triage remain accessible during transient Redis blips (`src/server/domain/authz.ts`, `src/server/domain/page-session.ts`). Monitor `/api/internal/health` until `checks.rateLimiter.status === "ok"`.
