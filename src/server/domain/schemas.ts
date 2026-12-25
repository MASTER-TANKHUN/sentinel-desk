import "server-only";
import { isIP } from "node:net";
import { z } from "zod";
import { MAX_MARKDOWN_LENGTH } from "@/server/security/safe-markdown";
import { ALL_PAT_SCOPES, DomainError, type FindingStatus, type RemediationStatus } from "./types";

export const DOMAIN_ID_RE = /^[a-z0-9][a-z0-9_-]{2,127}$/i;
export const MAX_RESTRICTED_EVIDENCE_BYTES = 16_384;
export const MAX_PAGINATION_LIMIT = 50;
export const DEFAULT_PAGINATION_LIMIT = 20;

const CONTROL_OR_FORMAT_RE = /[\p{Cc}\p{Cf}]/u;
const UNICODE_FORMAT_RE = /\p{Cf}/u;
const ISO_DATE_ONLY_RE = /^\d{4}-\d{2}-\d{2}$/;
const ISO_DATETIME_Z_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const ISO_DATETIME_MS_Z_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{1,3}Z$/;
const RFC1123_ALLOWED_CHARS_RE = /^[A-Za-z0-9-]+$/;
const STRICT_DIGITS_RE = /^\d+$/;

const BLOCKED_IMDS_HOSTS = new Set([
  "169.254.169.254",
  "169.254.170.2",
  "metadata.google.internal",
  "metadata.goog",
  "fd00:ec2::254",
  "[fd00:ec2::254]",
  "::ffff:169.254.169.254",
  "[::ffff:169.254.169.254]",
  "::ffff:a9fe:a9fe",
  "[::ffff:a9fe:a9fe]",
]);

function isBlockedImdsHost(rawHost: string): boolean {
  const normalized = rawHost.toLowerCase().replace(/^\[|\]$/g, "");
  return (
    BLOCKED_IMDS_HOSTS.has(normalized) ||
    BLOCKED_IMDS_HOSTS.has(`[${normalized}]`) ||
    normalized === "0251.0376.0251.0376"
  );
}

function isValidRfc1123Label(label: string): boolean {
  if (label.length === 0 || label.length > 63) {
    return false;
  }
  if (label.startsWith("-") || label.endsWith("-")) {
    return false;
  }
  return RFC1123_ALLOWED_CHARS_RE.test(label);
}

function isValidRfc1123Hostname(host: string): boolean {
  if (host.length === 0 || host.length > 253 || host.endsWith(".")) {
    return false;
  }
  const labels = host.split(".");
  if (labels.length === 0 || labels.every((l) => STRICT_DIGITS_RE.test(l))) {
    return false;
  }
  return labels.every(isValidRfc1123Label);
}

function isValidPort(rawPort: string): boolean {
  if (!STRICT_DIGITS_RE.test(rawPort) || rawPort.length > 5) {
    return false;
  }
  const port = Number(rawPort);
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

function isValidIpOrCidr(value: string): boolean {
  const slashIdx = value.indexOf("/");
  if (slashIdx === -1) {
    const ipVer = isIP(value);
    return ipVer !== 0 && !isBlockedImdsHost(value);
  }
  if (value.indexOf("/", slashIdx + 1) !== -1) {
    return false;
  }
  const addr = value.slice(0, slashIdx);
  const rawPrefix = value.slice(slashIdx + 1);
  if (!STRICT_DIGITS_RE.test(rawPrefix) || rawPrefix.length > 3) {
    return false;
  }
  const ipVer = isIP(addr);
  if (ipVer === 0 || isBlockedImdsHost(addr)) {
    return false;
  }
  const prefix = Number(rawPrefix);
  return ipVer === 4 ? prefix >= 0 && prefix <= 32 : prefix >= 0 && prefix <= 128;
}

function isValidIsoDateString(value: string): boolean {
  if (
    !ISO_DATE_ONLY_RE.test(value) &&
    !ISO_DATETIME_Z_RE.test(value) &&
    !ISO_DATETIME_MS_Z_RE.test(value)
  ) {
    return false;
  }
  return !Number.isNaN(Date.parse(value));
}

/**
 * Purely syntactic target validation (Anti-SSRF: never performs DNS lookup or HTTP probing).
 * Accepts strict RFC 1123 hostnames (+ optional :port), strict IPv4/IPv6/CIDR, or credential-free
 * http(s) URLs without query/fragment/backslash, denying cloud IMDS endpoints (DG3-B-M6).
 */
export function isSafeTargetHost(raw: string): boolean {
  const value = raw.trim();
  if (value.length === 0 || value.length > 255) {
    return false;
  }
  if (
    CONTROL_OR_FORMAT_RE.test(value) ||
    /\s/.test(value) ||
    value.includes("@") ||
    value.includes("\\")
  ) {
    return false;
  }

  if (value.includes("://")) {
    if (!value.startsWith("https://") && !value.startsWith("http://")) {
      return false;
    }
    try {
      const parsed = new URL(value);
      if (
        (parsed.protocol !== "https:" && parsed.protocol !== "http:") ||
        parsed.username !== "" ||
        parsed.password !== "" ||
        parsed.search !== "" ||
        parsed.hash !== "" ||
        parsed.hostname.length === 0 ||
        isBlockedImdsHost(parsed.hostname)
      ) {
        return false;
      }
      return true;
    } catch {
      return false;
    }
  }

  if (isValidIpOrCidr(value)) {
    return true;
  }

  // Breaker #12: Support bracketed [IPv6]:port targets while enforcing IMDS denylist & port bounds
  if (value.startsWith("[")) {
    const closeBracket = value.indexOf("]:");
    if (closeBracket === -1) {
      return false;
    }
    const ipv6Addr = value.slice(1, closeBracket);
    const port = value.slice(closeBracket + 2);
    return isIP(ipv6Addr) === 6 && !isBlockedImdsHost(ipv6Addr) && isValidPort(port);
  }

  const colonIdx = value.indexOf(":");
  if (colonIdx !== -1) {
    if (value.indexOf(":", colonIdx + 1) !== -1) {
      return false;
    }
    const host = value.slice(0, colonIdx);
    const port = value.slice(colonIdx + 1);
    const validHostOrIpv4 = isValidRfc1123Hostname(host) || isIP(host) === 4;
    return validHostOrIpv4 && !isBlockedImdsHost(host) && isValidPort(port);
  }

  return isValidRfc1123Hostname(value) && !isBlockedImdsHost(value);
}

export const targetHostSchema = z
  .string()
  .trim()
  .min(1)
  .max(255)
  .refine(isSafeTargetHost, { message: "INVALID_TARGET_HOST" });

export const domainIdSchema = z.string().regex(DOMAIN_ID_RE, "INVALID_ID");

const optionalDueDateSchema = z
  .string()
  .trim()
  .refine(isValidIsoDateString, "INVALID_DATE")
  .nullable()
  .optional();

function hasDisallowedControlChars(value: string): boolean {
  if (UNICODE_FORMAT_RE.test(value)) {
    return true;
  }
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (
      (code >= 0x00 && code <= 0x08) ||
      code === 0x0b ||
      code === 0x0c ||
      (code >= 0x0e && code <= 0x1f) ||
      code === 0x7f
    ) {
      return true;
    }
  }
  return false;
}

const cleanText = (min: number, max: number) =>
  z
    .string()
    .trim()
    .min(min)
    .max(max)
    .refine((v) => !hasDisallowedControlChars(v), "INVALID_CONTROL_CHARS");

export const assetTypeSchema = z.enum([
  "web_app",
  "api",
  "mobile",
  "infrastructure",
  "cloud",
  "repository",
]);
export const assetEnvironmentSchema = z.enum(["production", "staging", "development", "internal"]);
export const assetCriticalitySchema = z.enum(["critical", "high", "medium", "low"]);
export const assetExposureSchema = z.enum(["internet", "internal", "restricted"]);

export const createAssetSchema = z
  .object({
    name: cleanText(1, 120),
    targetHost: targetHostSchema,
    assetType: assetTypeSchema,
    environment: assetEnvironmentSchema,
    criticality: assetCriticalitySchema,
    exposure: assetExposureSchema,
    description: cleanText(0, 2000).default(""),
  })
  .strict();

export const updateAssetSchema = z
  .object({
    name: cleanText(1, 120).optional(),
    targetHost: targetHostSchema.optional(),
    assetType: assetTypeSchema.optional(),
    environment: assetEnvironmentSchema.optional(),
    criticality: assetCriticalitySchema.optional(),
    exposure: assetExposureSchema.optional(),
    description: cleanText(0, 2000).optional(),
    archived: z.boolean().optional(),
  })
  .strict()
  .refine((obj) => Object.keys(obj).length > 0, "EMPTY_UPDATE");

export const strideCategorySchema = z.enum([
  "spoofing",
  "tampering",
  "repudiation",
  "information_disclosure",
  "denial_of_service",
  "elevation_of_privilege",
]);

export const findingSeveritySchema = z.enum(["critical", "high", "medium", "low"]);
export const findingStatusSchema = z.enum([
  "open",
  "triaged",
  "in_remediation",
  "mitigated",
  "verified",
]);

const restrictedEvidenceInputSchema = z
  .string()
  .refine(
    (v) => Buffer.byteLength(v, "utf8") <= MAX_RESTRICTED_EVIDENCE_BYTES,
    "EVIDENCE_TOO_LARGE",
  )
  .nullable()
  .optional();

export const createFindingSchema = z
  .object({
    assetId: domainIdSchema,
    title: cleanText(3, 180),
    strideCategory: strideCategorySchema,
    severity: findingSeveritySchema,
    cvssScore: z
      .number()
      .finite()
      .min(0)
      .max(10)
      .transform((n) => Math.round(n * 10) / 10),
    pocMarkdown: z.string().max(MAX_MARKDOWN_LENGTH).default(""),
    restrictedEvidence: restrictedEvidenceInputSchema,
    remediationSummary: cleanText(0, 4000).default(""),
    dueDate: optionalDueDateSchema,
  })
  .strict();

// Direct `status` updates are strictly forbidden here — transitions MUST use `transitionFindingSchema`
export const updateFindingSchema = z
  .object({
    expectedVersion: z.number().int().min(1).optional(),
    title: cleanText(3, 180).optional(),
    strideCategory: strideCategorySchema.optional(),
    severity: findingSeveritySchema.optional(),
    cvssScore: z
      .number()
      .finite()
      .min(0)
      .max(10)
      .transform((n) => Math.round(n * 10) / 10)
      .optional(),
    pocMarkdown: z.string().max(MAX_MARKDOWN_LENGTH).optional(),
    restrictedEvidence: restrictedEvidenceInputSchema,
    remediationSummary: cleanText(0, 4000).optional(),
    dueDate: optionalDueDateSchema,
  })
  .strict()
  .refine((obj) => Object.keys(obj).some((k) => k !== "expectedVersion"), "EMPTY_UPDATE");

export const transitionFindingSchema = z
  .object({
    toStatus: findingStatusSchema,
    expectedVersion: z.number().int().min(1),
    remediationSummary: cleanText(0, 4000).optional(),
  })
  .strict();

export const remediationStatusSchema = z.enum(["open", "in_progress", "completed", "verified"]);
export const remediationPrioritySchema = z.enum(["p0", "p1", "p2", "p3"]);

export const createRemediationSchema = z
  .object({
    findingId: domainIdSchema,
    title: cleanText(3, 180),
    notes: cleanText(0, 4000).default(""),
    priority: remediationPrioritySchema,
    dueDate: optionalDueDateSchema,
  })
  .strict();

export const updateRemediationSchema = z
  .object({
    title: cleanText(3, 180).optional(),
    notes: cleanText(0, 4000).optional(),
    priority: remediationPrioritySchema.optional(),
    status: remediationStatusSchema.optional(),
    dueDate: optionalDueDateSchema,
  })
  .strict()
  .refine((obj) => Object.keys(obj).length > 0, "EMPTY_UPDATE");

export const checklistStandardSchema = z.enum(["ASVS-5.0", "OWASP-TOP-10", "CUSTOM"]);
export const checklistItemStatusSchema = z.enum(["pending", "pass", "fail", "na"]);

export const checklistItemSchema = z
  .object({
    id: z.string().regex(/^[a-z0-9._-]{1,64}$/i, "INVALID_ITEM_ID"),
    title: cleanText(1, 200),
    status: checklistItemStatusSchema,
    notes: cleanText(0, 1000).optional(),
  })
  .strict();

export const createChecklistSchema = z
  .object({
    assetId: domainIdSchema.nullable().optional(),
    title: cleanText(3, 160),
    standard: checklistStandardSchema,
    items: z.array(checklistItemSchema).min(1).max(100),
  })
  .strict();

export const updateChecklistItemSchema = z
  .object({
    itemId: z.string().regex(/^[a-z0-9._-]{1,64}$/i, "INVALID_ITEM_ID"),
    status: checklistItemStatusSchema,
    notes: cleanText(0, 1000).optional(),
  })
  .strict();

export const patScopeSchema = z.enum(ALL_PAT_SCOPES);

export const createPatSchema = z
  .object({
    name: cleanText(2, 80),
    scopes: z
      .array(patScopeSchema)
      .min(1)
      .max(ALL_PAT_SCOPES.length)
      .transform((arr) => Array.from(new Set(arr))),
    expiresInDays: z.number().int().min(1).max(365).default(90),
  })
  .strict();

export const paginationQuerySchema = z
  .object({
    limit: z.coerce
      .number()
      .int()
      .min(1)
      .max(MAX_PAGINATION_LIMIT)
      .default(DEFAULT_PAGINATION_LIMIT),
    cursor: z.string().min(1).max(512).optional(),
  })
  .strict();

export const ALLOWED_FINDING_TRANSITIONS: Readonly<
  Record<FindingStatus, readonly FindingStatus[]>
> = Object.freeze({
  open: ["triaged"],
  triaged: ["in_remediation"],
  in_remediation: ["mitigated"],
  mitigated: ["verified", "in_remediation"],
  verified: [],
});

export function assertFindingTransition(
  from: FindingStatus,
  to: FindingStatus,
  remediationSummary: string,
): void {
  const allowed = ALLOWED_FINDING_TRANSITIONS[from];
  if (!allowed.includes(to)) {
    throw new DomainError("INVALID_STATUS_TRANSITION", 400, {
      message: `Transition from ${from} to ${to} is not permitted.`,
    });
  }
  if ((to === "mitigated" || to === "verified") && remediationSummary.trim().length === 0) {
    throw new DomainError("REMEDIATION_SUMMARY_REQUIRED", 400, {
      message: "A non-empty remediation summary is required before marking mitigated or verified.",
    });
  }
}

export const ALLOWED_REMEDIATION_TRANSITIONS: Readonly<
  Record<RemediationStatus, readonly RemediationStatus[]>
> = Object.freeze({
  open: ["in_progress"],
  in_progress: ["completed", "open"],
  completed: ["verified", "in_progress"],
  verified: [],
});

export function assertRemediationTransition(from: RemediationStatus, to: RemediationStatus): void {
  if (from === to) {
    return;
  }
  const allowed = ALLOWED_REMEDIATION_TRANSITIONS[from];
  if (!allowed.includes(to)) {
    throw new DomainError("INVALID_STATUS_TRANSITION", 400, {
      message: `Remediation transition from ${from} to ${to} is not permitted.`,
    });
  }
}

const cursorPayloadSchema = z
  .object({
    id: domainIdSchema,
  })
  .strict();

export function encodePaginationCursor(docId: string): string {
  return Buffer.from(JSON.stringify({ id: docId }), "utf8").toString("base64url");
}

export function decodePaginationCursor(rawCursor: string): { id: string } {
  if (!/^[A-Za-z0-9_-]{1,512}$/.test(rawCursor)) {
    throw new DomainError("INVALID_CURSOR", 400);
  }
  try {
    const parsed = JSON.parse(Buffer.from(rawCursor, "base64url").toString("utf8")) as unknown;
    const validated = cursorPayloadSchema.safeParse(parsed);
    if (!validated.success) {
      throw new DomainError("INVALID_CURSOR", 400);
    }
    return validated.data;
  } catch (err) {
    if (err instanceof DomainError) {
      throw err;
    }
    throw new DomainError("INVALID_CURSOR", 400);
  }
}
