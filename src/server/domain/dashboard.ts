import "server-only";
import type { Firestore, Query } from "firebase-admin/firestore";
import {
  ADMIN_IDLE_TIMEOUT_MS,
  type SessionFamilyDocument,
  type VerifiedSession,
} from "@/server/auth/session";
import { getAdminDb } from "@/server/firebase/admin";
import {
  type FindingDoc,
  type FindingSeverity,
  type FindingStatus,
  type PublicFindingView,
  toPublicFindingView,
} from "./types";

const SEVERITIES: FindingSeverity[] = ["critical", "high", "medium", "low"];
const OPEN_FINDING_STATUSES: FindingStatus[] = ["open", "triaged", "in_remediation", "mitigated"];
const SESSION_ALERT_EVENTS = ["auth.session.ua_changed", "auth.refresh.replay_detected"];
const ALERT_WINDOW_MS = 30 * 24 * 60 * 60_000;

async function countOf(query: Query): Promise<number> {
  return (await query.count().get()).data().count;
}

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
  const inWorkspace = (collection: string) =>
    db.collection(collection).where("workspaceId", "==", wsId);
  const openFindings = () => inWorkspace("findings").where("status", "in", OPEN_FINDING_STATUSES);
  const activeAssets = () => inWorkspace("assets").where("archived", "==", false);
  const alertsSince = new Date(Date.now() - ALERT_WINDOW_MS).toISOString();

  // Totals come from count() so they stay true however large the workspace grows (and cost one read per
  // 1,000 matches). Only lists that are shown row by row are fetched, each by the index that orders it.
  const [
    assetCount,
    criticalAssetCount,
    severityCounts,
    verifiedFindingCount,
    openRemediationCount,
    slaSnap,
    recentSnap,
    passkeyCount,
    sessionsSnap,
    uaAlertCount,
    auditSnap,
  ] = await Promise.all([
    countOf(activeAssets()),
    countOf(activeAssets().where("criticality", "==", "critical")),
    Promise.all(SEVERITIES.map((sev) => countOf(openFindings().where("severity", "==", sev)))),
    countOf(inWorkspace("findings").where("status", "==", "verified")),
    countOf(inWorkspace("remediations").where("status", "in", ["open", "in_progress"])),
    // Matches firestore.indexes.json: findings(workspaceId, status, dueDate); the range skips null due dates
    openFindings().where("dueDate", ">", "").orderBy("dueDate", "asc").limit(5).get(),
    inWorkspace("findings").orderBy("createdAt", "desc").limit(6).get(),
    countOf(db.collection("passkeys").where("uid", "==", session.uid)),
    db
      .collection("session_families")
      .where("uid", "==", session.uid)
      .where("revokedAt", "==", null)
      .limit(50)
      .get(),
    // Matches firestore.indexes.json: audit_logs(actorUid, eventType, createdAt)
    countOf(
      db
        .collection("audit_logs")
        .where("actorUid", "==", session.uid)
        .where("eventType", "in", SESSION_ALERT_EVENTS)
        .where("createdAt", ">=", alertsSince),
    ),
    db
      .collection("audit_logs")
      .where("actorUid", "==", session.uid)
      .orderBy("createdAt", "desc")
      .limit(8)
      .get(),
  ]);

  const toView = (d: { data(): unknown }) => toPublicFindingView(d.data() as FindingDoc);
  const families = sessionsSnap.docs.map((d) => d.data() as SessionFamilyDocument);
  const findingCountsBySeverity = Object.fromEntries(
    SEVERITIES.map((sev, i) => [sev, severityCounts[i] ?? 0]),
  ) as Record<FindingSeverity, number>;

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

  return {
    assetCount,
    criticalAssetCount,
    findingCountsBySeverity,
    openFindingCount: severityCounts.reduce((sum, n) => sum + n, 0),
    verifiedFindingCount,
    openRemediationCount,
    upcomingSlaFindings: slaSnap.docs.map(toView),
    recentFindings: recentSnap.docs.map(toView),
    securityPosture: {
      mfaMethod: session.mfaMethod,
      passkeyCount,
      activeSessionCount,
      uaAlertCount,
    },
    recentAuditEvents,
  };
}
