"use client";

import { ArrowRight, Plus } from "lucide-react";
import { useRouter } from "next/navigation";
import { type FormEvent, useState, useTransition } from "react";
import { authRequestJson } from "@/lib/auth-client";
import type { RemediationStatus } from "@/server/domain/types";

export function CreateRemediationForm({
  findings,
  copy,
}: {
  findings: Array<{ id: string; code: string; title: string }>;
  copy: {
    createTitle: string;
    findingLabel: string;
    titleLabel: string;
    priorityLabel: string;
    dueDateLabel: string;
    notesLabel: string;
    submit: string;
    saving: string;
    errorGeneric: string;
  };
}) {
  const router = useRouter();
  const [findingId, setFindingId] = useState(findings[0]?.id ?? "");
  const [title, setTitle] = useState("");
  const [priority, setPriority] = useState("p1");
  const [dueDate, setDueDate] = useState("");
  const [notes, setNotes] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await authRequestJson("POST", "/api/v1/remediations", {
        findingId,
        title,
        priority,
        notes,
        dueDate: dueDate.trim() ? dueDate.trim() : null,
      });
      if (!res.ok) {
        setError(copy.errorGeneric);
        return;
      }
      setTitle("");
      setNotes("");
      setDueDate("");
      router.refresh();
    } catch {
      setError(copy.errorGeneric);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form
      onSubmit={onSubmit}
      className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5 space-y-4"
    >
      <h2 className="font-display text-base font-bold">{copy.createTitle}</h2>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <label className="block space-y-1 text-xs font-medium">
          <span>{copy.findingLabel}</span>
          <select
            required
            value={findingId}
            onChange={(e) => setFindingId(e.target.value)}
            className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-2.5 py-2 text-sm text-[var(--ink)]"
          >
            {findings.map((f) => (
              <option key={f.id} value={f.id}>
                {f.code} — {f.title}
              </option>
            ))}
          </select>
        </label>

        <label className="block space-y-1 text-xs font-medium">
          <span>{copy.titleLabel}</span>
          <input
            required
            minLength={3}
            maxLength={180}
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
          />
        </label>
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <label className="block space-y-1 text-xs font-medium">
          <span>{copy.priorityLabel}</span>
          <select
            value={priority}
            onChange={(e) => setPriority(e.target.value)}
            className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-2.5 py-2 text-sm text-[var(--ink)]"
          >
            <option value="p0">P0</option>
            <option value="p1">P1</option>
            <option value="p2">P2</option>
            <option value="p3">P3</option>
          </select>
        </label>

        <label className="block space-y-1 text-xs font-medium">
          <span>{copy.dueDateLabel}</span>
          <input
            type="text"
            placeholder="2026-12-31"
            value={dueDate}
            onChange={(e) => setDueDate(e.target.value)}
            className="font-mono-data w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
          />
        </label>
      </div>

      <label className="block space-y-1 text-xs font-medium">
        <span>{copy.notesLabel}</span>
        <textarea
          rows={2}
          maxLength={4000}
          value={notes}
          onChange={(e) => setNotes(e.target.value)}
          className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
        />
      </label>

      {error ? (
        <p role="alert" className="text-xs font-medium text-[var(--sev-critical)]">
          {error}
        </p>
      ) : null}

      <button
        type="submit"
        disabled={busy || !findingId}
        className="btn-press inline-flex items-center gap-1.5 rounded-[4px] bg-[var(--accent-fill)] px-4 py-2 text-xs font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
      >
        <Plus className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>{busy ? copy.saving : copy.submit}</span>
      </button>
    </form>
  );
}

const NEXT_REM_STATUS: Record<RemediationStatus, RemediationStatus | null> = {
  open: "in_progress",
  in_progress: "completed",
  completed: "verified",
  verified: null,
};

export function RemediationAdvanceButton({
  remediationId,
  remediationTitle,
  currentStatus,
  advancePrefix,
  statusLabels,
  errorLabel,
}: {
  remediationId: string;
  remediationTitle: string;
  currentStatus: RemediationStatus;
  advancePrefix: string;
  statusLabels: Record<RemediationStatus, string>;
  errorLabel: string;
}) {
  const router = useRouter();
  const [isRefreshing, startTransition] = useTransition();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const nextStatus = NEXT_REM_STATUS[currentStatus];

  if (!nextStatus) {
    return null;
  }

  async function onAdvance() {
    if (!nextStatus) return;
    setBusy(true);
    setError(null);
    try {
      const res = await authRequestJson(
        "PATCH",
        `/api/v1/remediations/${encodeURIComponent(remediationId)}`,
        { status: nextStatus },
      );
      if (!res.ok) {
        setError(errorLabel);
        return;
      }
      startTransition(() => {
        router.refresh();
      });
    } catch {
      setError(errorLabel);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="inline-flex shrink-0 flex-col items-end gap-1">
      <button
        type="button"
        disabled={busy || isRefreshing}
        aria-label={`${advancePrefix}: ${statusLabels[nextStatus]} (${remediationTitle})`}
        onClick={onAdvance}
        className="btn-press inline-flex items-center gap-1 rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper-2)] px-2.5 py-1 text-xs font-medium text-[var(--ink)] hover:border-[var(--accent)] disabled:opacity-60"
      >
        <ArrowRight className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>
          {advancePrefix}: {statusLabels[nextStatus]}
        </span>
      </button>
      {error ? (
        <span role="alert" className="text-xs text-[var(--sev-critical)]">
          {error}
        </span>
      ) : null}
    </div>
  );
}
