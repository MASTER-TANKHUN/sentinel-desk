import "server-only";
import crypto from "node:crypto";
import {
  buildAuditVerifyKeyRing,
  canonicalJson,
  signAuditHash,
  verifyAuditHashSignature,
} from "@/server/security/audit-signer";
import { timingSafeEqualHex } from "@/server/security/hkdf";
import { type FindingDoc, type PublicFindingView, toPublicFindingView } from "./types";

const FORMULA_TRIGGER_CHAR_RE = /^[=+\-@\t\r\n]/;
const LEADING_SPACE_OR_FORMAT_RE = /^[\s\p{Cf}]+/u;

/**
 * Neutralizes spreadsheet formula injection (CSV Injection / DDE / Excel / Sheets) per ASVS V1.5.
 * Prefixes `'` if the first char or first char after any whitespace / Unicode format char (`\p{Cf}`)
 * triggers spreadsheet formulas (DG3-B-M5).
 */
export function sanitizeCsvCell(raw: string | number | boolean | null | undefined): string {
  if (raw === null || raw === undefined) {
    return "";
  }
  const str = String(raw).replaceAll("\0", "");
  if (str.length === 0) {
    return "";
  }
  const strippedLeading = str.replace(LEADING_SPACE_OR_FORMAT_RE, "");
  if (FORMULA_TRIGGER_CHAR_RE.test(str) || FORMULA_TRIGGER_CHAR_RE.test(strippedLeading)) {
    return `'${str}`;
  }
  return str;
}

function escapeCsvField(cell: string): string {
  const safe = sanitizeCsvCell(cell);
  if (
    safe.includes(",") ||
    safe.includes('"') ||
    safe.includes("\n") ||
    safe.includes("\r") ||
    safe.includes("'")
  ) {
    return `"${safe.replaceAll('"', '""')}"`;
  }
  return safe;
}

function sanitizeFindingForExport(raw: FindingDoc | PublicFindingView): PublicFindingView {
  // Always strip restrictedEvidenceEnc unconditionally (DG3-B-M2)
  const rec = raw as FindingDoc & { hasRestrictedEvidence?: boolean };
  const base = toPublicFindingView(rec);
  if (typeof rec.hasRestrictedEvidence === "boolean") {
    return { ...base, hasRestrictedEvidence: rec.hasRestrictedEvidence };
  }
  return base;
}

const CSV_HEADERS = [
  "code",
  "title",
  "severity",
  "cvssScore",
  "status",
  "strideCategory",
  "assetId",
  "hasRestrictedEvidence",
  "dueDate",
  "updatedAt",
] as const;

export function formatFindingsCsv(findings: ReadonlyArray<FindingDoc | PublicFindingView>): string {
  const lines: string[] = [CSV_HEADERS.join(",")];
  for (const raw of findings) {
    const view = sanitizeFindingForExport(raw);
    const row = [
      escapeCsvField(view.code),
      escapeCsvField(view.title),
      escapeCsvField(view.severity),
      escapeCsvField(String(view.cvssScore)),
      escapeCsvField(view.status),
      escapeCsvField(view.strideCategory),
      escapeCsvField(view.assetId),
      view.hasRestrictedEvidence ? "true" : "false",
      escapeCsvField(view.dueDate ?? ""),
      escapeCsvField(view.updatedAt),
    ];
    lines.push(row.join(","));
  }
  return lines.join("\r\n");
}

export interface SignedFindingReportPayload {
  schemaVersion: "v1";
  workspaceId: string;
  exportedByUid: string;
  exportedAt: string;
  count: number;
  /** Findings in the workspace at export time; `complete` is false when some did not fit. Both are signed. */
  totalCount: number;
  complete: boolean;
  findings: PublicFindingView[];
}

export interface SignedFindingReport {
  payload: SignedFindingReportPayload;
  digestSha256: string;
  signature: string;
  keyVersion: string;
  algorithm: "ECDSA-P256-SHA256";
}

function computeReportDigest(payload: SignedFindingReportPayload): string {
  return crypto
    .createHash("sha256")
    .update(`sentineldesk:finding-report:v1\n${canonicalJson(payload)}`, "utf8")
    .digest("hex");
}

export function buildSignedFindingReport(params: {
  workspaceId: string;
  exportedByUid: string;
  exportedAt: string;
  findings: ReadonlyArray<FindingDoc | PublicFindingView>;
  totalCount: number;
  complete: boolean;
  signingPrivateKeyPem: string;
}): SignedFindingReport {
  const sanitizedFindings: PublicFindingView[] = params.findings.map(sanitizeFindingForExport);
  const payload: SignedFindingReportPayload = {
    schemaVersion: "v1",
    workspaceId: params.workspaceId,
    exportedByUid: params.exportedByUid,
    exportedAt: params.exportedAt,
    count: sanitizedFindings.length,
    totalCount: params.totalCount,
    complete: params.complete,
    findings: sanitizedFindings,
  };
  const digestSha256 = computeReportDigest(payload);
  const { signature, keyVersion } = signAuditHash(
    digestSha256,
    params.signingPrivateKeyPem,
    "finding-report",
  );
  return {
    payload,
    digestSha256,
    signature,
    keyVersion,
    algorithm: "ECDSA-P256-SHA256",
  };
}

export function verifySignedFindingReport(
  report: SignedFindingReport,
  publicKeyPem: string,
  verifyPublicKeysJson?: string,
): boolean {
  try {
    if (
      report.algorithm !== "ECDSA-P256-SHA256" ||
      report.payload?.schemaVersion !== "v1" ||
      !Array.isArray(report.payload.findings) ||
      report.payload.count !== report.payload.findings.length
    ) {
      return false;
    }
    const recomputed = computeReportDigest(report.payload);
    if (!timingSafeEqualHex(recomputed, report.digestSha256)) {
      return false;
    }
    const keyRing = buildAuditVerifyKeyRing(publicKeyPem, verifyPublicKeysJson);
    return verifyAuditHashSignature(
      recomputed,
      report.signature,
      report.keyVersion,
      keyRing,
      "finding-report",
    );
  } catch {
    return false;
  }
}
