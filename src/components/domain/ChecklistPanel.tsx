"use client";

import { Plus } from "lucide-react";
import { useRouter } from "next/navigation";
import { type FormEvent, useState, useTransition } from "react";
import { authRequestJson } from "@/lib/auth-client";
import type { ChecklistItemStatus } from "@/server/domain/types";

export function CreateChecklistForm({
  assets,
  copy,
}: {
  assets: Array<{ id: string; name: string }>;
  copy: {
    createTitle: string;
    titleLabel: string;
    titlePlaceholder: string;
    standardLabel: string;
    standardCustom: string;
    assetLabel: string;
    noAsset: string;
    submit: string;
    saving: string;
    errorGeneric: string;
    templateItems: Array<{ id: string; title: string }>;
  };
}) {
  const router = useRouter();
  const [title, setTitle] = useState("");
  const [standard, setStandard] = useState<"ASVS-5.0" | "OWASP-TOP-10" | "CUSTOM">("ASVS-5.0");
  const [assetId, setAssetId] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await authRequestJson("POST", "/api/v1/checklists", {
        title,
        standard,
        assetId: assetId || null,
        items: copy.templateItems.map((item) => ({
          id: item.id,
          title: item.title,
          status: "pending",
        })),
      });
      if (!res.ok) {
        setError(copy.errorGeneric);
        return;
      }
      setTitle("");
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

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <label className="block space-y-1 text-xs font-medium">
          <span>{copy.titleLabel}</span>
          <input
            required
            minLength={3}
            maxLength={160}
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder={copy.titlePlaceholder}
            className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
          />
        </label>

        <label className="block space-y-1 text-xs font-medium">
          <span>{copy.standardLabel}</span>
          <select
            value={standard}
            onChange={(e) => setStandard(e.target.value as "ASVS-5.0" | "OWASP-TOP-10" | "CUSTOM")}
            className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-2.5 py-2 text-sm text-[var(--ink)]"
          >
            <option value="ASVS-5.0">OWASP ASVS 5.0</option>
            <option value="OWASP-TOP-10">OWASP Top 10</option>
            <option value="CUSTOM">{copy.standardCustom}</option>
          </select>
        </label>

        <label className="block space-y-1 text-xs font-medium">
          <span>{copy.assetLabel}</span>
          <select
            value={assetId}
            onChange={(e) => setAssetId(e.target.value)}
            className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-2.5 py-2 text-sm text-[var(--ink)]"
          >
            <option value="">{copy.noAsset}</option>
            {assets.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
          </select>
        </label>
      </div>

      {error ? (
        <p role="alert" className="text-xs font-medium text-[var(--sev-critical)]">
          {error}
        </p>
      ) : null}

      <button
        type="submit"
        disabled={busy}
        className="btn-press inline-flex items-center gap-1.5 rounded-[4px] bg-[var(--accent-fill)] px-4 py-2 text-xs font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
      >
        <Plus className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>{busy ? copy.saving : copy.submit}</span>
      </button>
    </form>
  );
}

const ITEM_STATUSES: ChecklistItemStatus[] = ["pending", "pass", "fail", "na"];

export function ChecklistItemStatusControl({
  checklistId,
  itemId,
  itemTitle,
  currentStatus,
  labels,
  errorLabel,
}: {
  checklistId: string;
  itemId: string;
  itemTitle: string;
  currentStatus: ChecklistItemStatus;
  labels: Record<ChecklistItemStatus, string>;
  errorLabel: string;
}) {
  const router = useRouter();
  const [isRefreshing, startTransition] = useTransition();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onChangeStatus(next: ChecklistItemStatus) {
    if (next === currentStatus) return;
    setBusy(true);
    setError(null);
    try {
      const res = await authRequestJson(
        "PATCH",
        `/api/v1/checklists/${encodeURIComponent(checklistId)}`,
        { itemId, status: next },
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
    <fieldset
      aria-label={`${itemId}: ${itemTitle}`}
      className="flex flex-wrap items-center gap-1 shrink-0 border-0 p-0 m-0"
    >
      {ITEM_STATUSES.map((st) => {
        const active = st === currentStatus;
        return (
          <button
            key={st}
            type="button"
            disabled={busy || isRefreshing}
            aria-pressed={active}
            onClick={() => onChangeStatus(st)}
            className={`rounded-[4px] border px-2 py-0.5 text-xs font-medium ${
              active
                ? "border-[var(--accent-fill)] bg-[var(--accent-fill)] text-[var(--accent-contrast)]"
                : "border-[var(--line)] bg-[var(--paper-2)] text-[var(--ink)] hover:border-[var(--line-strong)]"
            }`}
          >
            {labels[st]}
          </button>
        );
      })}
      {error ? (
        <span role="alert" className="text-xs text-[var(--sev-critical)]">
          {error}
        </span>
      ) : null}
    </fieldset>
  );
}
