import type { FindingSeverity, FindingStatus } from "@/server/domain/types";

export interface DemoFindingFixture {
  readonly code: string;
  readonly titleKey: "demoItem1Title" | "demoItem2Title" | "demoItem3Title" | "demoItem4Title";
  readonly assetKey: "demoItem1Asset" | "demoItem2Asset" | "demoItem3Asset" | "demoItem4Asset";
  readonly strideKey: "spoofing" | "information_disclosure" | "tampering" | "repudiation";
  readonly severity: FindingSeverity;
  readonly cvss: string;
  readonly status: FindingStatus;
  readonly hasSealedEvidence: boolean;
}

/**
 * Curated static fixtures strictly for public SEO pages (ADR-01).
 * Public pages MUST NEVER connect to Firestore or read live tenant data.
 */
export const DEMO_FINDINGS_FIXTURES: readonly DemoFindingFixture[] = [
  {
    code: "SD-DEMO-014",
    titleKey: "demoItem1Title",
    assetKey: "demoItem1Asset",
    strideKey: "spoofing",
    severity: "critical",
    cvss: "9.1",
    status: "in_remediation",
    hasSealedEvidence: true,
  },
  {
    code: "SD-DEMO-021",
    titleKey: "demoItem2Title",
    assetKey: "demoItem2Asset",
    strideKey: "information_disclosure",
    severity: "high",
    cvss: "8.2",
    status: "triaged",
    hasSealedEvidence: true,
  },
  {
    code: "SD-DEMO-029",
    titleKey: "demoItem3Title",
    assetKey: "demoItem3Asset",
    strideKey: "tampering",
    severity: "medium",
    cvss: "5.4",
    status: "mitigated",
    hasSealedEvidence: true,
  },
  {
    code: "SD-DEMO-033",
    titleKey: "demoItem4Title",
    assetKey: "demoItem4Asset",
    strideKey: "repudiation",
    severity: "low",
    cvss: "3.7",
    status: "verified",
    hasSealedEvidence: false,
  },
] as const;

export interface AttackTraceSpec {
  readonly id: string;
  readonly titleKey: "trace1Title" | "trace2Title" | "trace3Title" | "trace4Title" | "trace5Title";
  readonly badgeKey: "trace1Badge" | "trace2Badge" | "trace3Badge" | "trace4Badge" | "trace5Badge";
  readonly vectorKey:
    | "trace1Vector"
    | "trace2Vector"
    | "trace3Vector"
    | "trace4Vector"
    | "trace5Vector";
  readonly boundaryKey:
    | "trace1Boundary"
    | "trace2Boundary"
    | "trace3Boundary"
    | "trace4Boundary"
    | "trace5Boundary";
  readonly enforcementKey:
    | "trace1Enforcement"
    | "trace2Enforcement"
    | "trace3Enforcement"
    | "trace4Enforcement"
    | "trace5Enforcement";
  readonly outcomeKey:
    | "trace1Outcome"
    | "trace2Outcome"
    | "trace3Outcome"
    | "trace4Outcome"
    | "trace5Outcome";
  readonly controlModule: string;
}

export const ATTACK_TRACE_SPECS: readonly AttackTraceSpec[] = [
  {
    id: "direct-firestore-sdk",
    titleKey: "trace1Title",
    badgeKey: "trace1Badge",
    vectorKey: "trace1Vector",
    boundaryKey: "trace1Boundary",
    enforcementKey: "trace1Enforcement",
    outcomeKey: "trace1Outcome",
    controlModule: "firestore.rules · storage.rules · scripts/scan-client-bundle.ts",
  },
  {
    id: "cross-tenant-idor",
    titleKey: "trace2Title",
    badgeKey: "trace2Badge",
    vectorKey: "trace2Vector",
    boundaryKey: "trace2Boundary",
    enforcementKey: "trace2Enforcement",
    outcomeKey: "trace2Outcome",
    controlModule: "src/server/domain/authz.ts · src/server/domain/findings.ts",
  },
  {
    id: "refresh-token-replay",
    titleKey: "trace3Title",
    badgeKey: "trace3Badge",
    vectorKey: "trace3Vector",
    boundaryKey: "trace3Boundary",
    enforcementKey: "trace3Enforcement",
    outcomeKey: "trace3Outcome",
    controlModule: "src/server/auth/refresh.ts · src/server/auth/session.ts",
  },
  {
    id: "xss-markdown-jsonld",
    titleKey: "trace4Title",
    badgeKey: "trace4Badge",
    vectorKey: "trace4Vector",
    boundaryKey: "trace4Boundary",
    enforcementKey: "trace4Enforcement",
    outcomeKey: "trace4Outcome",
    controlModule:
      "src/server/security/safe-markdown.ts · src/server/security/headers.ts · src/lib/seo.ts",
  },
  {
    id: "audit-tamper-aad-swap",
    titleKey: "trace5Title",
    badgeKey: "trace5Badge",
    vectorKey: "trace5Vector",
    boundaryKey: "trace5Boundary",
    enforcementKey: "trace5Enforcement",
    outcomeKey: "trace5Outcome",
    controlModule: "src/server/audit/log.ts · src/server/security/envelope.ts",
  },
] as const;

export interface StackLicenseSpec {
  readonly pkg: string;
  readonly roleKey:
    | "stackRoleNext"
    | "stackRoleReact"
    | "stackRoleTs"
    | "stackRoleTailwind"
    | "stackRoleFirebaseAdmin"
    | "stackRoleArgon2"
    | "stackRoleJose"
    | "stackRoleWebAuthn"
    | "stackRoleKms"
    | "stackRoleNextIntl"
    | "stackRoleZod"
    | "stackRoleLucide";
  readonly license: string;
}

export const STACK_LICENSE_SPECS: readonly StackLicenseSpec[] = [
  { pkg: "next", roleKey: "stackRoleNext", license: "MIT" },
  { pkg: "react / react-dom", roleKey: "stackRoleReact", license: "MIT" },
  { pkg: "typescript", roleKey: "stackRoleTs", license: "Apache-2.0" },
  { pkg: "tailwindcss", roleKey: "stackRoleTailwind", license: "MIT" },
  { pkg: "firebase-admin", roleKey: "stackRoleFirebaseAdmin", license: "Apache-2.0" },
  { pkg: "@node-rs/argon2", roleKey: "stackRoleArgon2", license: "MIT" },
  { pkg: "jose", roleKey: "stackRoleJose", license: "MIT" },
  { pkg: "@simplewebauthn/server", roleKey: "stackRoleWebAuthn", license: "MIT" },
  { pkg: "@google-cloud/kms", roleKey: "stackRoleKms", license: "Apache-2.0" },
  { pkg: "next-intl", roleKey: "stackRoleNextIntl", license: "MIT" },
  { pkg: "zod", roleKey: "stackRoleZod", license: "MIT" },
  { pkg: "lucide-react", roleKey: "stackRoleLucide", license: "ISC" },
] as const;
