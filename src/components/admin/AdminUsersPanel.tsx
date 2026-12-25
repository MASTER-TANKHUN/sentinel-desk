"use client";

import { useState } from "react";
import { StepUpBox, type StepUpBoxCopy } from "@/components/account/StepUpBox";
import { authGetJson, authRequestJson, resolveAuthErrorMessage } from "@/lib/auth-client";
import type { AdminUserSummary } from "@/server/admin/console";

export interface AdminUsersPanelCopy {
  filterLabel: string;
  filterAll: string;
  filterActive: string;
  filterSuspended: string;
  filterDeleting: string;
  filterAdmins: string;
  filterUsers: string;
  colEmail: string;
  colName: string;
  colRole: string;
  colStatus: string;
  colMfa: string;
  colActions: string;
  mfaLockedBadge: string;
  suspendButton: string;
  unsuspendButton: string;
  forceRevokeButton: string;
  promoteAdminButton: string;
  demoteUserButton: string;
  selfBadge: string;
  noUsers: string;
  loadMore: string;
  loading: string;
  actionSuccess: string;
  stepUpRequiredHint: string;
  errors: Record<string, string>;
  stepUp: StepUpBoxCopy;
}

type FilterOption = "all" | "active" | "suspended" | "deleting" | "admin" | "user";

function buildUsersQuery(filter: FilterOption, cursor?: string | null): string {
  const params = new URLSearchParams({ limit: "25" });
  if (filter === "active" || filter === "suspended" || filter === "deleting") {
    params.set("status", filter);
  } else if (filter === "admin" || filter === "user") {
    params.set("role", filter);
  }
  if (cursor) {
    params.set("cursor", cursor);
  }
  return `/api/admin/users?${params.toString()}`;
}

export function AdminUsersPanel({
  currentAdminUid,
  adminHasTotp,
  adminHasPasskey,
  initialUsers,
  initialCursor,
  stepUpFresh,
  copy,
}: {
  currentAdminUid: string;
  adminHasTotp: boolean;
  adminHasPasskey: boolean;
  initialUsers: AdminUserSummary[];
  initialCursor: string | null;
  stepUpFresh: boolean;
  copy: AdminUsersPanelCopy;
}) {
  const [users, setUsers] = useState<AdminUserSummary[]>(initialUsers);
  const [cursor, setCursor] = useState<string | null>(initialCursor);
  const [filter, setFilter] = useState<FilterOption>("all");
  const [loadingList, setLoadingList] = useState(false);
  const [busyUid, setBusyUid] = useState<string | null>(null);
  const [stepUpReady, setStepUpReady] = useState(stepUpFresh);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [noticeMsg, setNoticeMsg] = useState<string | null>(null);

  const errMsg = (code?: string) => resolveAuthErrorMessage(copy.errors, code);

  async function fetchUsers(
    nextFilter: FilterOption,
    nextCursor: string | null,
    append: boolean,
  ): Promise<void> {
    setLoadingList(true);
    setErrorMsg(null);
    try {
      const res = await authGetJson<{
        items?: AdminUserSummary[];
        nextCursor?: string | null;
      }>(buildUsersQuery(nextFilter, nextCursor));
      if (!res.ok) {
        setErrorMsg(errMsg(res.data.code));
        return;
      }
      const newItems = res.data.items;
      if (newItems) {
        setUsers((prev) => (append ? [...prev, ...newItems] : newItems));
      }
      setCursor(res.data.nextCursor ?? null);
    } catch {
      setErrorMsg(errMsg("GENERIC"));
    } finally {
      setLoadingList(false);
    }
  }

  async function mutateUser(
    uid: string,
    payload:
      | { action: "suspend" | "unsuspend" | "force_revoke" }
      | { action: "set_role"; role: "user" | "admin" },
  ) {
    setBusyUid(uid);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const res = await authRequestJson<{ user?: AdminUserSummary }>(
        "PATCH",
        `/api/admin/users/${encodeURIComponent(uid)}`,
        payload as unknown as Record<string, unknown>,
      );
      if (!res.ok || !res.data.user) {
        if (res.data.code === "STEP_UP_REQUIRED") setStepUpReady(false);
        setErrorMsg(errMsg(res.data.code));
        return;
      }
      const updatedUser = res.data.user;
      setUsers((prev) => prev.map((u) => (u.uid === uid ? updatedUser : u)));
      setNoticeMsg(copy.actionSuccess);
    } catch {
      setErrorMsg(errMsg("GENERIC"));
    } finally {
      setBusyUid(null);
    }
  }

  const nowMs = Date.now();

  return (
    <div className="space-y-6">
      <StepUpBox
        hasTotp={adminHasTotp}
        hasPasskey={adminHasPasskey}
        initialFresh={stepUpReady}
        onVerified={() => setStepUpReady(true)}
        copy={copy.stepUp}
      />

      {!stepUpReady ? (
        <p className="text-xs font-medium text-[var(--accent-ink)]">{copy.stepUpRequiredHint}</p>
      ) : null}

      {errorMsg ? (
        <div
          role="alert"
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

      <section className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <label className="inline-flex items-center gap-2 text-xs font-medium">
            <span>{copy.filterLabel}</span>
            <select
              value={filter}
              onChange={(e) => {
                const next = e.target.value as FilterOption;
                setFilter(next);
                void fetchUsers(next, null, false);
              }}
              className="rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-1.5 text-xs text-[var(--ink)]"
            >
              <option value="all">{copy.filterAll}</option>
              <option value="active">{copy.filterActive}</option>
              <option value="suspended">{copy.filterSuspended}</option>
              <option value="deleting">{copy.filterDeleting}</option>
              <option value="admin">{copy.filterAdmins}</option>
              <option value="user">{copy.filterUsers}</option>
            </select>
          </label>
        </div>

        {users.length === 0 ? (
          <p className="text-sm text-[var(--muted)]">{copy.noUsers}</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-[var(--line-strong)] text-[var(--muted)]">
                  <th className="py-2 pr-3 font-medium">{copy.colEmail}</th>
                  <th className="py-2 pr-3 font-medium">{copy.colName}</th>
                  <th className="py-2 pr-3 font-medium">{copy.colRole}</th>
                  <th className="py-2 pr-3 font-medium">{copy.colStatus}</th>
                  <th className="py-2 pr-3 font-medium">{copy.colMfa}</th>
                  <th className="py-2 font-medium">{copy.colActions}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--line)]">
                {users.map((u) => {
                  const isSelf = u.uid === currentAdminUid;
                  const isMfaLocked =
                    Boolean(u.mfaLockedUntil) && Date.parse(u.mfaLockedUntil ?? "") > nowMs;
                  const isDeleting = u.status === "deleting";
                  const rowBusy = busyUid === u.uid;

                  return (
                    <tr key={u.uid}>
                      <td className="font-mono-data py-3 pr-3 whitespace-nowrap">
                        <span>{u.email}</span>
                        {isSelf ? (
                          <span className="ml-1.5 rounded-[3px] border border-[var(--accent)] px-1.5 py-0.5 text-[10px] font-semibold text-[var(--accent-ink)]">
                            {copy.selfBadge}
                          </span>
                        ) : null}
                      </td>
                      <td className="py-3 pr-3 text-[var(--ink)]">{u.displayName}</td>
                      <td className="font-mono-data py-3 pr-3 uppercase">{u.role}</td>
                      <td className="py-3 pr-3">
                        <span
                          className={`rounded-[4px] border px-2 py-0.5 text-[11px] font-medium ${
                            u.status === "active"
                              ? "border-[var(--status-verified)] text-[var(--status-verified)]"
                              : "border-[var(--sev-critical)] text-[var(--sev-critical)]"
                          }`}
                        >
                          {u.status}
                        </span>
                      </td>
                      <td className="py-3 pr-3 whitespace-nowrap">
                        <span>{u.mfaEnabled ? (u.hasTotp ? "TOTP" : "Passkey") : "Off"}</span>
                        {isMfaLocked ? (
                          <span className="ml-1.5 rounded-[3px] border border-[var(--sev-critical)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--sev-critical)]">
                            {copy.mfaLockedBadge}
                          </span>
                        ) : null}
                      </td>
                      <td className="py-3">
                        <div className="flex flex-wrap gap-1.5">
                          {u.status === "active" ? (
                            <button
                              type="button"
                              disabled={rowBusy || isSelf || isDeleting}
                              onClick={() => mutateUser(u.uid, { action: "suspend" })}
                              className="rounded-[4px] border border-[var(--sev-critical)] bg-[var(--surface)] px-2 py-1 text-[11px] font-medium text-[var(--sev-critical)] disabled:opacity-40"
                            >
                              {copy.suspendButton}
                            </button>
                          ) : u.status === "suspended" ? (
                            <button
                              type="button"
                              disabled={rowBusy || isDeleting}
                              onClick={() => mutateUser(u.uid, { action: "unsuspend" })}
                              className="rounded-[4px] border border-[var(--status-verified)] bg-[var(--surface)] px-2 py-1 text-[11px] font-medium text-[var(--status-verified)] disabled:opacity-40"
                            >
                              {copy.unsuspendButton}
                            </button>
                          ) : null}

                          <button
                            type="button"
                            disabled={rowBusy || isDeleting}
                            onClick={() => mutateUser(u.uid, { action: "force_revoke" })}
                            className="rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper-2)] px-2 py-1 text-[11px] font-medium text-[var(--ink)] disabled:opacity-40"
                          >
                            {copy.forceRevokeButton}
                          </button>

                          {u.role === "user" ? (
                            <button
                              type="button"
                              disabled={rowBusy || isDeleting}
                              onClick={() =>
                                mutateUser(u.uid, { action: "set_role", role: "admin" })
                              }
                              className="rounded-[4px] border border-[var(--line-strong)] bg-[var(--surface)] px-2 py-1 text-[11px] font-medium text-[var(--ink)] disabled:opacity-40"
                            >
                              {copy.promoteAdminButton}
                            </button>
                          ) : (
                            <button
                              type="button"
                              disabled={rowBusy || isSelf || isDeleting}
                              onClick={() =>
                                mutateUser(u.uid, { action: "set_role", role: "user" })
                              }
                              className="rounded-[4px] border border-[var(--line-strong)] bg-[var(--surface)] px-2 py-1 text-[11px] font-medium text-[var(--ink)] disabled:opacity-40"
                            >
                              {copy.demoteUserButton}
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {cursor ? (
          <button
            type="button"
            disabled={loadingList}
            onClick={() => fetchUsers(filter, cursor, true)}
            className="btn-press rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper-2)] px-3 py-1.5 text-xs font-medium text-[var(--ink)] disabled:opacity-50"
          >
            {loadingList ? copy.loading : copy.loadMore}
          </button>
        ) : null}
      </section>
    </div>
  );
}
