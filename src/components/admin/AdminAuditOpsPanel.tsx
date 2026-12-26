"use client";

import { type FormEvent, useEffect, useRef, useState } from "react";
import { StepUpBox, type StepUpBoxCopy } from "@/components/account/StepUpBox";
import {
  authGetJson,
  authPostJson,
  authRequestJson,
  coordinatedRefreshSession,
  resolveAuthErrorMessage,
} from "@/lib/auth-client";
import type {
  AdminAuditEntryView,
  AdminAuditVerification,
  AdminOpsHealthSnapshot,
  AdminSafeOp,
} from "@/server/admin/console";

export interface AdminAuditOpsPanelCopy {
  opsHeading: string;
  auditOutboxLabel: string;
  emailOutboxLabel: string;
  pendingLabel: string;
  sendingLabel: string;
  failedLabel: string;
  deadLetterLabel: string;
  checkpointLabel: string;
  noCheckpoint: string;
  anchoredExternal: string;
  localOnly: string;
  lockedUsersHeading: string;
  noLockedUsers: string;
  throttlesHeading: string;
  noThrottles: string;
  shardsHeading: string;
  shardLabel: string;
  seqLabel: string;
  drainAuditButton: string;
  sweepEmailButton: string;
  createCheckpointButton: string;
  verifyChainButton: string;
  verifyingChain: string;
  chainValidNotice: string;
  chainInvalidNotice: string;
  chainPartialNotice: string;
  opSuccessNotice: string;
  exportCsvButton: string;
  exportJsonButton: string;
  exportFail: string;
  exportRateLimited: string;
  exportPartial: string;
  filterModeLabel: string;
  filterModeAll: string;
  filterModeShard: string;
  filterModeEvent: string;
  filterModeActor: string;
  filterValueLabel: string;
  applyFilter: string;
  clearFilter: string;
  ledgerHeading: string;
  noLogs: string;
  colShardSeq: string;
  colTime: string;
  colEvent: string;
  colActor: string;
  colTarget: string;
  colOutcome: string;
  colSignature: string;
  signedBadge: string;
  loadMore: string;
  loading: string;
  errors: Record<string, string>;
  stepUp: StepUpBoxCopy;
}

type FilterMode = "all" | "shard" | "eventType" | "actorUid";

function buildAuditParams(
  mode: FilterMode,
  value: string,
  extra: Record<string, string> = {},
): URLSearchParams {
  const params = new URLSearchParams(extra);
  const trimmed = value.trim();
  if (mode === "shard" && trimmed !== "") {
    params.set("shard", trimmed);
  } else if (mode === "eventType" && trimmed !== "") {
    params.set("eventType", trimmed);
  } else if (mode === "actorUid" && trimmed !== "") {
    params.set("actorUid", trimmed);
  }
  return params;
}

export function AdminAuditOpsPanel({
  adminHasTotp,
  adminHasPasskey,
  initialHealth,
  initialLogs,
  initialCursor,
  stepUpFresh,
  copy,
}: {
  adminHasTotp: boolean;
  adminHasPasskey: boolean;
  initialHealth: AdminOpsHealthSnapshot;
  initialLogs: AdminAuditEntryView[];
  initialCursor: string | null;
  stepUpFresh: boolean;
  copy: AdminAuditOpsPanelCopy;
}) {
  const [health, setHealth] = useState<AdminOpsHealthSnapshot>(initialHealth);
  const [logs, setLogs] = useState<AdminAuditEntryView[]>(initialLogs);
  const [cursor, setCursor] = useState<string | null>(initialCursor);
  // DG4-15: Separate draft form controls from applied filter used by pagination & export
  const [draftMode, setDraftMode] = useState<FilterMode>("all");
  const [draftValue, setDraftValue] = useState("");
  const [appliedMode, setAppliedMode] = useState<FilterMode>("all");
  const [appliedValue, setAppliedValue] = useState("");
  const [stepUpReady, setStepUpReady] = useState(stepUpFresh);

  const [busyOp, setBusyOp] = useState<string | null>(null);
  const [loadingLogs, setLoadingLogs] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [noticeMsg, setNoticeMsg] = useState<string | null>(null);
  const [verifyFailed, setVerifyFailed] = useState(false);
  const [unfinished, setUnfinished] = useState<{ token: string; checked: number } | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const errMsg = (code?: string) => resolveAuthErrorMessage(copy.errors, code);

  async function refreshHealth(): Promise<void> {
    const res = await authGetJson<{ health?: AdminOpsHealthSnapshot }>("/api/admin/ops");
    if (res.ok && res.data.health) {
      setHealth(res.data.health);
    }
  }

  async function fetchLogs(
    mode: FilterMode,
    value: string,
    nextCursor: string | null,
    append: boolean,
  ): Promise<void> {
    setLoadingLogs(true);
    setErrorMsg(null);
    try {
      const extra: Record<string, string> = { limit: "30" };
      if (nextCursor) extra.cursor = nextCursor;
      const params = buildAuditParams(mode, value, extra);
      const res = await authGetJson<{
        items?: AdminAuditEntryView[];
        nextCursor?: string | null;
      }>(`/api/admin/audit?${params.toString()}`);
      if (!res.ok) {
        setErrorMsg(errMsg(res.data.code));
        return;
      }
      const newItems = res.data.items;
      if (newItems) {
        setLogs((prev) => (append ? [...prev, ...newItems] : newItems));
      }
      setCursor(res.data.nextCursor ?? null);
    } catch {
      setErrorMsg(errMsg("GENERIC"));
    } finally {
      setLoadingLogs(false);
    }
  }

  async function onRunSafeOp(op: AdminSafeOp) {
    setBusyOp(op);
    setErrorMsg(null);
    setNoticeMsg(null);
    setVerifyFailed(false);
    try {
      const res = await authPostJson("/api/admin/ops", { op });
      if (!res.ok) {
        if (res.data.code === "STEP_UP_REQUIRED") setStepUpReady(false);
        setErrorMsg(errMsg(res.data.code));
        return;
      }
      setNoticeMsg(copy.opSuccessNotice);
      await refreshHealth();
    } catch {
      setErrorMsg(errMsg("GENERIC"));
    } finally {
      setBusyOp(null);
    }
  }

  async function onVerifyChain() {
    setBusyOp("verify");
    setErrorMsg(null);
    setNoticeMsg(null);
    setVerifyFailed(false);
    // A large log takes several requests. After an interruption the next click continues the same pass
    let resumeToken = unfinished?.token;
    try {
      do {
        const res = await authRequestJson<{ verification?: AdminAuditVerification }>(
          "POST",
          "/api/admin/audit/verify",
          resumeToken ? { resumeToken } : undefined,
        );
        if (!mountedRef.current) return;
        const v = res.data.verification;
        if (!res.ok || !v) {
          if (res.data.code === "STEP_UP_REQUIRED") setStepUpReady(false);
          if (res.data.code === "VERIFY_PASS_INVALID") setUnfinished(null);
          setErrorMsg(errMsg(res.data.code));
          return;
        }
        resumeToken = v.resumeToken;
        setUnfinished(resumeToken ? { token: resumeToken, checked: v.totalChecked } : null);
        if (v.failedShards.length > 0) {
          setVerifyFailed(true);
          setErrorMsg(
            copy.chainInvalidNotice
              .replace("{failed}", String(v.failedShards.length))
              .replace("{count}", String(v.totalChecked)),
          );
        } else if (v.valid) {
          setNoticeMsg(copy.chainValidNotice.replace("{count}", String(v.totalChecked)));
        }
      } while (resumeToken && mountedRef.current);
    } catch {
      if (mountedRef.current) setErrorMsg(errMsg("GENERIC"));
    } finally {
      if (mountedRef.current) setBusyOp(null);
    }
  }

  async function onExport(format: "csv" | "json", retried = false): Promise<void> {
    setBusyOp(`export_${format}`);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const params = buildAuditParams(appliedMode, appliedValue, { format });
      const res = await fetch(`/api/admin/audit/export?${params.toString()}`, {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store",
      });
      if (res.status === 401 && !retried) {
        const refreshed = await coordinatedRefreshSession();
        if (refreshed.ok) return onExport(format, true);
      }
      if (res.status === 429) {
        setErrorMsg(copy.exportRateLimited);
        return;
      }
      if (!res.ok) {
        const data = (await res.json().catch(() => ({}))) as { code?: string };
        if (data.code === "STEP_UP_REQUIRED") {
          setStepUpReady(false);
          setErrorMsg(errMsg(data.code));
          return;
        }
        setErrorMsg(copy.exportFail);
        return;
      }

      const blob = await res.blob();
      const objectUrl = URL.createObjectURL(blob);
      try {
        const a = document.createElement("a");
        a.href = objectUrl;
        a.download =
          format === "csv"
            ? "sentineldesk-audit-export.csv"
            : "sentineldesk-audit-export-signed.json";
        document.body.appendChild(a);
        a.click();
        a.remove();
      } finally {
        URL.revokeObjectURL(objectUrl);
      }
      if (res.headers.get("x-export-complete") === "false") {
        setNoticeMsg(
          copy.exportPartial
            .replace("{count}", res.headers.get("x-export-count") ?? "?")
            .replace("{total}", res.headers.get("x-export-total") ?? "?"),
        );
      }
    } catch {
      setErrorMsg(copy.exportFail);
    } finally {
      setBusyOp(null);
    }
  }

  function onApplyFilter(e: FormEvent) {
    e.preventDefault();
    setAppliedMode(draftMode);
    setAppliedValue(draftValue);
    void fetchLogs(draftMode, draftValue, null, false);
  }

  return (
    <div className="space-y-6">
      <StepUpBox
        hasTotp={adminHasTotp}
        hasPasskey={adminHasPasskey}
        initialFresh={stepUpReady}
        onVerified={() => setStepUpReady(true)}
        copy={copy.stepUp}
      />

      {errorMsg ? (
        <div
          role="alert"
          data-verify-failed={verifyFailed ? "true" : undefined}
          className="rounded-[4px] border border-[var(--sev-critical)] bg-[var(--paper-2)] px-3 py-2 text-xs text-[var(--sev-critical)]"
        >
          {errorMsg}
        </div>
      ) : null}

      {noticeMsg ? (
        <div
          role="status"
          className="rounded-[4px] border border-[var(--status-verified)] bg-[var(--paper-2)] px-3 py-2 text-xs font-medium text-[var(--status-verified)]"
        >
          {noticeMsg}
        </div>
      ) : null}

      {unfinished ? (
        <div
          role="status"
          className="rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper-2)] px-3 py-2 text-xs text-[var(--ink)]"
        >
          {copy.chainPartialNotice.replace("{count}", String(unfinished.checked))}
        </div>
      ) : null}

      {/* Ops Health Inspector & Safe Triggers */}
      <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="font-display text-base font-bold text-[var(--ink)]">{copy.opsHeading}</h2>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={busyOp !== null}
              onClick={onVerifyChain}
              className="btn-press rounded-[4px] bg-[var(--accent-fill)] px-3 py-1.5 text-xs font-semibold text-[var(--accent-contrast)] disabled:opacity-50"
            >
              {busyOp === "verify" ? copy.verifyingChain : copy.verifyChainButton}
            </button>
            <button
              type="button"
              disabled={busyOp !== null}
              onClick={() => onRunSafeOp("drain_audit_outbox")}
              className="btn-press rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper-2)] px-3 py-1.5 text-xs font-medium text-[var(--ink)] disabled:opacity-50"
            >
              {copy.drainAuditButton}
            </button>
            <button
              type="button"
              disabled={busyOp !== null}
              onClick={() => onRunSafeOp("sweep_email_outbox")}
              className="btn-press rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper-2)] px-3 py-1.5 text-xs font-medium text-[var(--ink)] disabled:opacity-50"
            >
              {copy.sweepEmailButton}
            </button>
            <button
              type="button"
              disabled={busyOp !== null}
              onClick={() => onRunSafeOp("create_audit_checkpoint")}
              className="btn-press rounded-[4px] border border-[var(--line-strong)] bg-[var(--surface)] px-3 py-1.5 text-xs font-medium text-[var(--ink)] disabled:opacity-50"
            >
              {copy.createCheckpointButton}
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <div className="rounded-[4px] border border-[var(--line)] bg-[var(--paper-2)] p-3.5 space-y-1">
            <h3 className="text-xs font-semibold text-[var(--muted)]">{copy.auditOutboxLabel}</h3>
            <p className="font-mono-data text-sm text-[var(--ink)]">
              {copy.pendingLabel}: <strong>{health.auditOutbox.pending}</strong> ·{" "}
              {copy.deadLetterLabel}: <strong>{health.auditOutbox.deadLetter}</strong>
            </p>
          </div>
          <div className="rounded-[4px] border border-[var(--line)] bg-[var(--paper-2)] p-3.5 space-y-1">
            <h3 className="text-xs font-semibold text-[var(--muted)]">{copy.emailOutboxLabel}</h3>
            <p className="font-mono-data text-sm text-[var(--ink)]">
              {copy.pendingLabel}: <strong>{health.emailOutbox.pending}</strong> ·{" "}
              {copy.sendingLabel}: <strong>{health.emailOutbox.sending}</strong> ·{" "}
              {copy.failedLabel}: <strong>{health.emailOutbox.failed}</strong> ·{" "}
              {copy.deadLetterLabel}: <strong>{health.emailOutbox.deadLetter}</strong>
            </p>
          </div>
          <div className="rounded-[4px] border border-[var(--line)] bg-[var(--paper-2)] p-3.5 space-y-1">
            <h3 className="text-xs font-semibold text-[var(--muted)]">{copy.checkpointLabel}</h3>
            {health.latestCheckpoint ? (
              <p className="font-mono-data text-xs text-[var(--ink)]">
                {health.latestCheckpoint.createdAt.slice(0, 19).replace("T", " ")} UTC (
                {health.latestCheckpoint.anchoredExternally
                  ? copy.anchoredExternal
                  : copy.localOnly}
                )
              </p>
            ) : (
              <p className="text-xs text-[var(--muted)]">{copy.noCheckpoint}</p>
            )}
          </div>
        </div>

        {/* 16 Shards Grid */}
        <div className="space-y-2">
          <h3 className="text-xs font-semibold text-[var(--muted)]">{copy.shardsHeading}</h3>
          <div className="grid grid-cols-4 gap-2 sm:grid-cols-8">
            {health.shards.map((s) => (
              <div
                key={s.shard}
                className="rounded-[4px] border border-[var(--line)] bg-[var(--paper-2)] px-2 py-1.5 text-center"
              >
                <div className="text-[10px] text-[var(--muted)]">
                  {copy.shardLabel} {s.shard}
                </div>
                <div className="font-mono-data text-xs font-semibold text-[var(--ink)]">
                  {copy.seqLabel} {s.lastSeq}
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <div className="rounded-[4px] border border-[var(--line)] bg-[var(--paper-2)] p-3.5 space-y-2">
            <h3 className="text-xs font-semibold text-[var(--ink)]">{copy.lockedUsersHeading}</h3>
            {health.mfaLockedUsers.length === 0 ? (
              <p className="text-xs text-[var(--muted)]">{copy.noLockedUsers}</p>
            ) : (
              <ul className="space-y-1 font-mono-data text-xs">
                {health.mfaLockedUsers.map((u) => (
                  <li key={u.uid}>
                    {u.email} ({u.mfaFailedCount} fails, until{" "}
                    {u.mfaLockedUntil.slice(0, 16).replace("T", " ")})
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="rounded-[4px] border border-[var(--line)] bg-[var(--paper-2)] p-3.5 space-y-2">
            <h3 className="text-xs font-semibold text-[var(--ink)]">{copy.throttlesHeading}</h3>
            {health.activeThrottles.length === 0 ? (
              <p className="text-xs text-[var(--muted)]">{copy.noThrottles}</p>
            ) : (
              <ul className="space-y-1 font-mono-data text-xs">
                {health.activeThrottles.map((t) => (
                  <li key={t.keyPrefix}>
                    {t.keyPrefix} ({t.failedCount} fails, until{" "}
                    {t.lockedUntil.slice(0, 16).replace("T", " ")})
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </section>

      {/* Read-Only Audit Ledger + Signed Export */}
      <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="font-display text-base font-bold text-[var(--ink)]">
            {copy.ledgerHeading}
          </h2>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={busyOp !== null}
              onClick={() => onExport("csv")}
              className="btn-press rounded-[4px] border border-[var(--line-strong)] bg-[var(--surface)] px-3 py-1.5 text-xs font-medium text-[var(--ink)] hover:bg-[var(--paper-2)] disabled:opacity-50"
            >
              {copy.exportCsvButton}
            </button>
            <button
              type="button"
              disabled={busyOp !== null}
              onClick={() => onExport("json")}
              className="btn-press rounded-[4px] border border-[var(--line-strong)] bg-[var(--surface)] px-3 py-1.5 text-xs font-medium text-[var(--ink)] hover:bg-[var(--paper-2)] disabled:opacity-50"
            >
              {copy.exportJsonButton}
            </button>
          </div>
        </div>

        <form onSubmit={onApplyFilter} className="flex flex-wrap items-end gap-3">
          <label className="block space-y-1 text-xs font-medium">
            <span>{copy.filterModeLabel}</span>
            <select
              value={draftMode}
              onChange={(e) => {
                const next = e.target.value as FilterMode;
                setDraftMode(next);
                setDraftValue("");
                if (next === "all") {
                  setAppliedMode("all");
                  setAppliedValue("");
                  void fetchLogs("all", "", null, false);
                }
              }}
              className="rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-1.5 text-xs text-[var(--ink)]"
            >
              <option value="all">{copy.filterModeAll}</option>
              <option value="shard">{copy.filterModeShard}</option>
              <option value="eventType">{copy.filterModeEvent}</option>
              <option value="actorUid">{copy.filterModeActor}</option>
            </select>
          </label>

          {draftMode !== "all" ? (
            <label className="block space-y-1 text-xs font-medium flex-1 min-w-[180px]">
              <span>{copy.filterValueLabel}</span>
              <input
                type={draftMode === "shard" ? "number" : "text"}
                min={draftMode === "shard" ? 0 : undefined}
                max={draftMode === "shard" ? 15 : undefined}
                required
                value={draftValue}
                onChange={(e) => setDraftValue(e.target.value)}
                className="font-mono-data w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-1.5 text-xs text-[var(--ink)]"
              />
            </label>
          ) : null}

          {draftMode !== "all" ? (
            <>
              <button
                type="submit"
                disabled={loadingLogs}
                className="btn-press rounded-[4px] bg-[var(--accent-fill)] px-3 py-1.5 text-xs font-semibold text-[var(--accent-contrast)]"
              >
                {copy.applyFilter}
              </button>
              <button
                type="button"
                onClick={() => {
                  setDraftMode("all");
                  setDraftValue("");
                  setAppliedMode("all");
                  setAppliedValue("");
                  void fetchLogs("all", "", null, false);
                }}
                className="rounded-[4px] border border-[var(--line)] bg-[var(--surface)] px-3 py-1.5 text-xs text-[var(--ink)]"
              >
                {copy.clearFilter}
              </button>
            </>
          ) : null}
        </form>

        {logs.length === 0 ? (
          <p className="text-sm text-[var(--muted)]">{copy.noLogs}</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-[var(--line-strong)] text-[var(--muted)]">
                  <th className="py-2 pr-3 font-medium">{copy.colShardSeq}</th>
                  <th className="py-2 pr-3 font-medium">{copy.colTime}</th>
                  <th className="py-2 pr-3 font-medium">{copy.colEvent}</th>
                  <th className="py-2 pr-3 font-medium">{copy.colActor}</th>
                  <th className="py-2 pr-3 font-medium">{copy.colTarget}</th>
                  <th className="py-2 pr-3 font-medium">{copy.colOutcome}</th>
                  <th className="py-2 font-medium">{copy.colSignature}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--line)]">
                {logs.map((item) => (
                  <tr key={item.id}>
                    <td className="font-mono-data py-2 pr-3 whitespace-nowrap text-[var(--muted)]">
                      #{item.shard}:{item.seq}
                    </td>
                    <td className="font-mono-data py-2 pr-3 whitespace-nowrap text-[var(--muted)]">
                      {item.createdAt.slice(0, 19).replace("T", " ")}
                    </td>
                    <td className="font-mono-data py-2 pr-3 text-[var(--ink)]">{item.eventType}</td>
                    <td className="font-mono-data py-2 pr-3 text-[var(--muted)]">
                      {item.actorUid ? `${item.actorUid.slice(0, 12)}…` : "system"}
                    </td>
                    <td className="font-mono-data py-2 pr-3 text-[var(--muted)]">
                      {item.targetType}:{item.targetId.slice(0, 16)}
                    </td>
                    <td className="py-2 pr-3">{item.outcome}</td>
                    <td className="py-2">
                      {item.signed ? (
                        <span className="rounded-[3px] border border-[var(--status-verified)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--status-verified)]">
                          {copy.signedBadge}
                        </span>
                      ) : (
                        <span className="text-[var(--muted)]">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {cursor ? (
          <button
            type="button"
            disabled={loadingLogs}
            onClick={() => fetchLogs(appliedMode, appliedValue, cursor, true)}
            className="btn-press rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper-2)] px-3 py-1.5 text-xs font-medium text-[var(--ink)] disabled:opacity-50"
          >
            {loadingLogs ? copy.loading : copy.loadMore}
          </button>
        ) : null}
      </section>
    </div>
  );
}
