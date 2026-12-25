import "server-only";
import type { Firestore } from "firebase-admin/firestore";
import type { RequestMeta } from "@/server/auth/helpers";
import type { EnvelopeCiphertext } from "@/server/security/envelope";
import type { UserRole } from "@/server/security/jwt";
import type { KmsProvider } from "@/server/security/kms";
import type { RateLimiter } from "@/server/security/rate-limit";

export const ALL_PAT_SCOPES = [
  "assets:read",
  "assets:write",
  "findings:read",
  "findings:write",
  "remediations:read",
  "remediations:write",
  "checklists:read",
  "checklists:write",
] as const;

export type PatScope = (typeof ALL_PAT_SCOPES)[number];

export type AssetType = "web_app" | "api" | "mobile" | "infrastructure" | "cloud" | "repository";
export type AssetEnvironment = "production" | "staging" | "development" | "internal";
export type AssetCriticality = "critical" | "high" | "medium" | "low";
export type AssetExposure = "internet" | "internal" | "restricted";

export type StrideCategory =
  | "spoofing"
  | "tampering"
  | "repudiation"
  | "information_disclosure"
  | "denial_of_service"
  | "elevation_of_privilege";

export type FindingSeverity = "critical" | "high" | "medium" | "low";
export type FindingStatus = "open" | "triaged" | "in_remediation" | "mitigated" | "verified";

export type RemediationStatus = "open" | "in_progress" | "completed" | "verified";
export type RemediationPriority = "p0" | "p1" | "p2" | "p3";

export type ChecklistStandard = "ASVS-5.0" | "OWASP-TOP-10" | "CUSTOM";
export type ChecklistItemStatus = "pending" | "pass" | "fail" | "na";

export class DomainError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryAfterSeconds?: number;

  constructor(code: string, status = 400, opts?: { message?: string; retryAfterSeconds?: number }) {
    super(opts?.message ?? code);
    this.name = "DomainError";
    this.code = code;
    this.status = status;
    this.retryAfterSeconds = opts?.retryAfterSeconds;
  }
}

export type DomainActor =
  | {
      kind: "session";
      uid: string;
      sid: string;
      workspaceId: string;
      role: UserRole;
      email: string;
      displayName: string;
      sessionVersion: number;
    }
  | {
      kind: "pat";
      uid: string;
      workspaceId: string;
      role: UserRole;
      tokenId: string;
      scopes: ReadonlySet<PatScope>;
    };

export interface DomainDeps {
  db?: Firestore;
  kms?: KmsProvider;
  rateLimiter?: RateLimiter;
  now?: () => Date;
  scheduleAuditDrain?: (outboxId: string) => void;
  signingPrivateKeyPem?: string;
}

export interface DomainActionContext {
  actor: DomainActor;
  reqMeta: RequestMeta;
}

export interface AssetDoc {
  id: string;
  workspaceId: string;
  ownerId: string;
  name: string;
  targetHost: string;
  assetType: AssetType;
  environment: AssetEnvironment;
  criticality: AssetCriticality;
  exposure: AssetExposure;
  description: string;
  archived: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface FindingDoc {
  id: string;
  workspaceId: string;
  ownerId: string;
  assetId: string;
  code: string;
  title: string;
  strideCategory: StrideCategory;
  severity: FindingSeverity;
  cvssScore: number;
  status: FindingStatus;
  version: number;
  pocMarkdown: string;
  restrictedEvidenceEnc?: EnvelopeCiphertext | null;
  remediationSummary: string;
  dueDate: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface PublicFindingView extends Omit<FindingDoc, "restrictedEvidenceEnc"> {
  hasRestrictedEvidence: boolean;
}

export function toPublicFindingView(finding: FindingDoc): PublicFindingView {
  const { restrictedEvidenceEnc, ...rest } = finding;
  return {
    ...rest,
    hasRestrictedEvidence: Boolean(restrictedEvidenceEnc),
  };
}

export interface RemediationDoc {
  id: string;
  workspaceId: string;
  ownerId: string;
  findingId: string;
  title: string;
  notes: string;
  status: RemediationStatus;
  priority: RemediationPriority;
  dueDate: string | null;
  verifiedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ChecklistItem {
  id: string;
  title: string;
  status: ChecklistItemStatus;
  notes?: string;
}

export interface ChecklistDoc {
  id: string;
  workspaceId: string;
  ownerId: string;
  assetId: string | null;
  title: string;
  standard: ChecklistStandard;
  items: ChecklistItem[];
  createdAt: string;
  updatedAt: string;
}

export interface ApiTokenDoc {
  id: string;
  workspaceId: string;
  ownerId: string;
  name: string;
  prefix: string;
  tokenHash: string;
  scopes: PatScope[];
  lastUsedAt: string | null;
  expiresAt: string;
  revokedAt: string | null;
  createdAt: string;
  /** `users.sessionVersion` at mint time. A password reset bumps it, which kills the token atomically. */
  ownerSessionVersion: number;
}

export type PublicApiTokenView = Omit<ApiTokenDoc, "tokenHash" | "ownerSessionVersion"> & {
  revokedByReset: boolean;
};

export function toPublicApiTokenView(
  token: ApiTokenDoc,
  currentSessionVersion: number,
): PublicApiTokenView {
  const { tokenHash: _hash, ownerSessionVersion, ...rest } = token;
  return { ...rest, revokedByReset: ownerSessionVersion !== currentSessionVersion };
}

export interface PaginatedResult<T> {
  items: T[];
  nextCursor: string | null;
}
