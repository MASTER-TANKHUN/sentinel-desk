import "server-only";
import type { Firestore } from "firebase-admin/firestore";
import {
  ADMIN_IDLE_TIMEOUT_MS,
  type SessionFamilyDocument,
  type VerifiedSession,
} from "@/server/auth/session";
import { getAdminDb } from "@/server/firebase/admin";
import {
  type AssetDoc,
  type FindingDoc,
  type FindingSeverity,
  type PublicFindingView,
  type RemediationDoc,
  toPublicFindingView,
} from "./types";

export interface RecentAuditSummary {
  id: string;
  eventType: string;
  targetType: string;
  targetId: string;
  outcome: string;
  createdAt: string;
  signed: boolean;
}

export interface WorkspaceDashboardData {
  assetCount: number;
  criticalAssetCount: number;
  findingCountsBySeverity: Record<FindingSeverity, number>;
  openFindingCount: number;
  verifiedFindingCount: number;
  openRemediationCount: number;
  upcomingSlaFindings: PublicFindingView[];
  recentFindings: PublicFindingView[];
  securityPosture: {
    mfaMethod: VerifiedSession["mfaMethod"];
    passkeyCount: number;
    activeSessionCount: number;
    uaAlertCount: number;
  };
  recentAuditEvents: RecentAuditSummary[];
}

export async function loadWorkspaceDashboard(
  session: VerifiedSession,
  dbInput?: Firestore,
): Promise<WorkspaceDashboardData> {
  const db = dbInput ?? getAdminDb();
  const wsId = session.defaultWorkspaceId;

  const [assetsSnap, findingsSnap, remediationsSnap, passkeysSnap, sessionsSnap, auditSnap] =
    await Promise.all([
      db
        .collection("assets")
        .where("workspaceId", "==", wsId)
        .where("archived", "==", false)
        .orderBy("createdAt", "desc")
        .limit(100)
        .get(),
      db
        .collection("findings")
        .where("workspaceId", "==", wsId)
        .orderBy("createdAt", "desc")
        .limit(100)
        .get(),
      db
        .collection("remediations")
        .where("workspaceId", "==", wsId)
        .orderBy("createdAt", "desc")
        .limit(100)
        .get(),
      db
        .collection("passkeys")
        .where("uid", "==", session.uid)
        .orderBy("createdAt", "desc")
        .limit(20)
        .get(),
      db
        .collection("session_families")
        .where("uid", "==", session.uid)
        .where("revokedAt", "==", null)
        .limit(50)
        .get(),
      db
        .collection("audit_logs")
        .where("actorUid", "==", session.uid)
        .orderBy("createdAt", "desc")
        .limit(8)
        .get(),
    ]);

  const assets = assetsSnap.docs.map((d) => d.data() as AssetDoc);
  const findings = findingsSnap.docs.map((d) => toPublicFindingView(d.data() as FindingDoc));
  const remediations = remediationsSnap.docs.map((d) => d.data() as RemediationDoc);
  const families = sessionsSnap.docs.map((d) => d.data() as SessionFamilyDocument);

  const findingCountsBySeverity: Record<FindingSeverity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  let openFindingCount = 0;
  let verifiedFindingCount = 0;

  for (const f of findings) {
    if (f.status === "verified") {
      verifiedFindingCount += 1;
    } else {
      openFindingCount += 1;
      findingCountsBySeverity[f.severity] += 1;
    }
  }

  const upcomingSlaFindings = findings
    .filter((f) => f.status !== "verified" && f.dueDate !== null)
    .sort((a, b) => (a.dueDate ?? "").localeCompare(b.dueDate ?? ""))
    .slice(0, 5);

  const openRemediationCount = remediations.filter(
    (r) => r.status === "open" || r.status === "in_progress",
  ).length;

  // Breaker #3 (M13): Count active device session families (1 doc per login, immune to 15-min rotation churn)
  const nowMs = Date.now();
  const activeSessionCount = families.filter((f) => {
    if (f.revokedAt !== null) {
      return false;
    }
    if (f.ttlAt && typeof f.ttlAt.toMillis === "function" && f.ttlAt.toMillis() <= nowMs) {
      return false;
    }
    if (session.role === "admin") {
      const updatedMs = Date.parse(f.updatedAt);
      if (Number.isFinite(updatedMs) && nowMs - updatedMs > ADMIN_IDLE_TIMEOUT_MS) {
        return false;
      }
    }
    return true;
  }).length;

  const recentAuditEvents: RecentAuditSummary[] = auditSnap.docs.map((d) => {
    const data = d.data() as Record<string, unknown>;
    return {
      id: d.id,
      eventType: String(data.eventType ?? ""),
      targetType: String(data.targetType ?? ""),
      targetId: String(data.targetId ?? ""),
      outcome: String(data.outcome ?? ""),
      createdAt: String(data.createdAt ?? ""),
      signed: Boolean(data.signature),
    };
  });

  const uaAlertCount = recentAuditEvents.filter(
    (e) =>
      e.eventType === "auth.session.ua_changed" || e.eventType === "auth.refresh.replay_detected",
  ).length;

  return {
    assetCount: assets.length,
    criticalAssetCount: assets.filter((a) => a.criticality === "critical").length,
    findingCountsBySeverity,
    openFindingCount,
    verifiedFindingCount,
    openRemediationCount,
    upcomingSlaFindings,
    recentFindings: findings.slice(0, 6),
    securityPosture: {
      mfaMethod: session.mfaMethod,
      passkeyCount: passkeysSnap.size,
      activeSessionCount,
      uaAlertCount,
    },
    recentAuditEvents,
  };
}
