import "server-only";
import crypto from "node:crypto";
import { type GcpServiceAccount, normalizePem } from "@/env";
import { getSecurityLogger } from "@/server/security/logger";
import type { AuditAnchorSink, AuditCheckpointRecord } from "./log";

const GOOGLE_OAUTH_TOKEN_URL = "https://oauth2.googleapis.com/token";
const GCS_UPLOAD_BASE_URL = "https://storage.googleapis.com/upload/storage/v1/b";
const GCS_SCOPE = "https://www.googleapis.com/auth/devstorage.read_write";
const DEFAULT_ANCHOR_TIMEOUT_MS = 8_000;
const TOKEN_REFRESH_SKEW_MS = 60_000;

export interface GcsWormAuditAnchorOptions {
  bucket: string;
  prefix?: string;
  serviceAccount: GcpServiceAccount;
  fetchImpl?: typeof fetch;
  now?: () => number;
  timeoutMs?: number;
}

function toBase64Url(input: string | Buffer): string {
  return Buffer.from(input).toString("base64url");
}

function buildServiceAccountJwt(sa: GcpServiceAccount, nowMs: number): string {
  const iat = Math.floor(nowMs / 1000);
  const exp = iat + 3600;
  const header = toBase64Url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const payload = toBase64Url(
    JSON.stringify({
      iss: sa.client_email,
      sub: sa.client_email,
      aud: GOOGLE_OAUTH_TOKEN_URL,
      scope: GCS_SCOPE,
      iat,
      exp,
    }),
  );
  const signingInput = `${header}.${payload}`;
  const signer = crypto.createSign("RSA-SHA256");
  signer.update(signingInput);
  signer.end();
  const signature = signer.sign(normalizePem(sa.private_key)).toString("base64url");
  return `${signingInput}.${signature}`;
}

/**
 * External WORM audit checkpoint anchor writing create-only (`ifGenerationMatch=0`) JSON objects
 * into a retention-locked Google Cloud Storage bucket using a dedicated isolated service account
 * (`roles/storage.objectCreator` only — zero overwrite, delete, Firestore, or KMS access).
 *
 * Fail-soft by design: any upstream outage/timeout logs a warning and returns `false` so the
 * in-system Firestore checkpoint is never lost.
 */
export class GcsWormAuditAnchorSink implements AuditAnchorSink {
  private readonly bucket: string;
  private readonly prefix: string;
  private readonly serviceAccount: GcpServiceAccount;
  private readonly fetchImpl: typeof fetch;
  private readonly now: () => number;
  private readonly timeoutMs: number;
  private cachedToken: { accessToken: string; expiresAtMs: number } | null = null;

  constructor(options: GcsWormAuditAnchorOptions) {
    this.bucket = options.bucket.trim();
    this.prefix = (options.prefix ?? "checkpoints").trim().replace(/^\/+|\/+$/g, "");
    this.serviceAccount = options.serviceAccount;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.now = options.now ?? (() => Date.now());
    this.timeoutMs = options.timeoutMs ?? DEFAULT_ANCHOR_TIMEOUT_MS;
  }

  private async getAccessToken(forceRefresh = false): Promise<string> {
    const nowMs = this.now();
    if (
      !forceRefresh &&
      this.cachedToken &&
      nowMs + TOKEN_REFRESH_SKEW_MS < this.cachedToken.expiresAtMs
    ) {
      return this.cachedToken.accessToken;
    }

    const assertion = buildServiceAccountJwt(this.serviceAccount, nowMs);
    const body = new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion,
    });
    const res = await this.fetchImpl(GOOGLE_OAUTH_TOKEN_URL, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: body.toString(),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!res.ok) {
      throw new Error(`GCS OAuth token exchange failed with HTTP ${res.status}`);
    }
    const data = (await res.json()) as { access_token?: unknown; expires_in?: unknown };
    if (typeof data.access_token !== "string" || data.access_token.length === 0) {
      throw new Error("GCS OAuth token response missing access_token");
    }
    const expiresInSec =
      typeof data.expires_in === "number" && Number.isFinite(data.expires_in)
        ? Math.max(60, data.expires_in)
        : 3600;
    this.cachedToken = {
      accessToken: data.access_token,
      expiresAtMs: nowMs + expiresInSec * 1000,
    };
    return data.access_token;
  }

  async anchor(checkpoint: AuditCheckpointRecord): Promise<boolean> {
    const datePrefix = checkpoint.createdAt.slice(0, 10);
    const objectName = this.prefix
      ? `${this.prefix}/${datePrefix}/${checkpoint.checkpointId}.json`
      : `${datePrefix}/${checkpoint.checkpointId}.json`;
    const url = `${GCS_UPLOAD_BASE_URL}/${encodeURIComponent(this.bucket)}/o?uploadType=media&name=${encodeURIComponent(objectName)}&ifGenerationMatch=0`;

    const uploadOnce = async (accessToken: string): Promise<Response> =>
      this.fetchImpl(url, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${accessToken}`,
          "Content-Type": "application/json; charset=utf-8",
        },
        body: JSON.stringify(checkpoint),
        signal: AbortSignal.timeout(this.timeoutMs),
      });

    try {
      let res = await uploadOnce(await this.getAccessToken(false));
      // BUG-04: Evict cached bearer token and retry once on HTTP 401 so a revoked/rotated token
      // never causes a sticky ~59-minute anchoring blackout on warm instances.
      if (res.status === 401) {
        this.cachedToken = null;
        res = await uploadOnce(await this.getAccessToken(true));
      }
      if (!res.ok) {
        getSecurityLogger().warn(
          { status: res.status, bucket: this.bucket, checkpointId: checkpoint.checkpointId },
          "audit_checkpoint_gcs_anchor_failed",
        );
        return false;
      }
      return true;
    } catch (err) {
      getSecurityLogger().warn(
        {
          errName: err instanceof Error ? err.name : "UnknownError",
          bucket: this.bucket,
          checkpointId: checkpoint.checkpointId,
        },
        "audit_checkpoint_gcs_anchor_failed",
      );
      return false;
    }
  }
}
