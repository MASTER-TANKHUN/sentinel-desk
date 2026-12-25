"use client";

import { useRouter } from "next/navigation";
import { type FormEvent, useMemo, useState } from "react";
import { authPostJson, authRequestJson, resolveAuthErrorMessage } from "@/lib/auth-client";
import type { AvatarPreset, PublicUserProfile } from "@/server/account/profile";
import { StepUpBox, type StepUpBoxCopy } from "./StepUpBox";

const PRESET_BG: Record<AvatarPreset, string> = {
  slate: "#1E293B",
  vermilion: "#B91C1C",
  forest: "#166534",
  cobalt: "#1D4ED8",
  amber: "#92400E",
  plum: "#6B21A8",
};

const PRESET_ORDER: AvatarPreset[] = ["slate", "vermilion", "forest", "cobalt", "amber", "plum"];

function computeClientInitials(displayName: string): string {
  const cleaned = displayName
    .replace(/\p{Cc}|\p{Cf}/gu, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (!cleaned) return "OP";
  const words = cleaned.split(/\s+/).filter((w) => w.length > 0);
  if (typeof Intl !== "undefined" && "Segmenter" in Intl) {
    const seg = new Intl.Segmenter("und", { granularity: "grapheme" });
    const first = (w: string) => {
      for (const s of seg.segment(w)) return s.segment;
      return "";
    };
    if (words.length >= 2) {
      return `${first(words[0] ?? "")}${first(words[words.length - 1] ?? "")}`.toUpperCase();
    }
    return first(words[0] ?? "").toUpperCase() || "OP";
  }
  return cleaned.slice(0, 2).toUpperCase();
}

export interface ProfilePanelCopy {
  identityHeading: string;
  displayNameLabel: string;
  jobTitleLabel: string;
  jobTitlePlaceholder: string;
  bioLabel: string;
  bioPlaceholder: string;
  localeLabel: string;
  localeEn: string;
  localeTh: string;
  avatarPresetLabel: string;
  saveButton: string;
  saving: string;
  savedNotice: string;
  presets: Record<AvatarPreset, string>;
  emailHeading: string;
  currentEmailLabel: string;
  newEmailLabel: string;
  currentPasswordLabel: string;
  requestEmailChange: string;
  emailChangeHint: string;
  emailChangeQueued: string;
  stepUpHint: string;
  errors: Record<string, string>;
  stepUp: StepUpBoxCopy;
}

export function ProfilePanel({
  initialProfile,
  stepUpFresh,
  copy,
}: {
  initialProfile: PublicUserProfile;
  stepUpFresh: boolean;
  copy: ProfilePanelCopy;
}) {
  const router = useRouter();
  const [displayName, setDisplayName] = useState(initialProfile.displayName);
  const [jobTitle, setJobTitle] = useState(initialProfile.jobTitle);
  const [bio, setBio] = useState(initialProfile.bio);
  const [localePref, setLocalePref] = useState<"en" | "th">(initialProfile.locale);
  const [avatarPreset, setAvatarPreset] = useState<AvatarPreset>(initialProfile.avatarPreset);
  const [savingProfile, setSavingProfile] = useState(false);
  const [profileError, setProfileError] = useState<string | null>(null);
  const [profileSaved, setProfileSaved] = useState(false);

  const [newEmail, setNewEmail] = useState("");
  const [currentPassword, setCurrentPassword] = useState("");
  const [sendingEmail, setSendingEmail] = useState(false);
  const [emailError, setEmailError] = useState<string | null>(null);
  const [emailQueued, setEmailQueued] = useState(false);
  const [isStepUpReady, setIsStepUpReady] = useState(stepUpFresh);

  const liveInitials = useMemo(() => computeClientInitials(displayName), [displayName]);

  async function onSaveProfile(e: FormEvent) {
    e.preventDefault();
    setSavingProfile(true);
    setProfileError(null);
    setProfileSaved(false);
    try {
      const res = await authRequestJson<{ profile?: PublicUserProfile }>(
        "PATCH",
        "/api/app/profile",
        {
          displayName,
          jobTitle,
          bio,
          locale: localePref,
          avatarPreset,
        },
      );
      if (!res.ok) {
        setProfileError(resolveAuthErrorMessage(copy.errors, res.data.code));
        return;
      }
      setProfileSaved(true);
      router.refresh();
    } catch {
      setProfileError(copy.errors.GENERIC ?? "Request failed");
    } finally {
      setSavingProfile(false);
    }
  }

  async function onRequestEmailChange(e: FormEvent) {
    e.preventDefault();
    setSendingEmail(true);
    setEmailError(null);
    setEmailQueued(false);
    try {
      const res = await authPostJson("/api/app/change-email", {
        newEmail: newEmail.trim(),
        currentPassword,
      });
      if (!res.ok) {
        setEmailError(resolveAuthErrorMessage(copy.errors, res.data.code));
        if (res.data.code === "STEP_UP_REQUIRED") {
          setIsStepUpReady(false);
        }
        return;
      }
      setEmailQueued(true);
      setNewEmail("");
      setCurrentPassword("");
    } catch {
      setEmailError(copy.errors.GENERIC ?? "Request failed");
    } finally {
      setSendingEmail(false);
    }
  }

  return (
    <div className="space-y-6">
      <form
        onSubmit={onSaveProfile}
        className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5 space-y-4"
      >
        <div className="flex items-center gap-4">
          <div
            aria-hidden="true"
            style={{ backgroundColor: PRESET_BG[avatarPreset], color: "#FFFFFF" }}
            className="flex h-14 w-14 shrink-0 items-center justify-center rounded-[6px] font-display text-lg font-bold select-none"
          >
            {liveInitials}
          </div>
          <div className="min-w-0">
            <h2 className="font-display text-base font-bold text-[var(--ink)]">
              {copy.identityHeading}
            </h2>
            <p className="font-mono-data text-xs text-[var(--muted)] truncate">
              {initialProfile.email}
            </p>
          </div>
        </div>

        {profileError ? (
          <div
            role="alert"
            className="rounded-[4px] border border-[var(--sev-critical)] bg-[var(--paper-2)] px-3 py-2 text-xs text-[var(--sev-critical)]"
          >
            {profileError}
          </div>
        ) : null}

        {profileSaved ? (
          <div
            role="status"
            className="rounded-[4px] border border-[var(--status-verified)] bg-[var(--paper-2)] px-3 py-2 text-xs font-medium text-[var(--status-verified)]"
          >
            {copy.savedNotice}
          </div>
        ) : null}

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <label className="block space-y-1 text-xs font-medium">
            <span>{copy.displayNameLabel}</span>
            <input
              type="text"
              required
              minLength={1}
              maxLength={80}
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
            />
          </label>
          <label className="block space-y-1 text-xs font-medium">
            <span>{copy.jobTitleLabel}</span>
            <input
              type="text"
              maxLength={80}
              placeholder={copy.jobTitlePlaceholder}
              value={jobTitle}
              onChange={(e) => setJobTitle(e.target.value)}
              className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
            />
          </label>
        </div>

        <label className="block space-y-1 text-xs font-medium">
          <span>{copy.bioLabel}</span>
          <textarea
            rows={3}
            maxLength={300}
            placeholder={copy.bioPlaceholder}
            value={bio}
            onChange={(e) => setBio(e.target.value)}
            className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
          />
        </label>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <label className="block space-y-1 text-xs font-medium">
            <span>{copy.localeLabel}</span>
            <select
              value={localePref}
              onChange={(e) => setLocalePref(e.target.value === "th" ? "th" : "en")}
              className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
            >
              <option value="en">{copy.localeEn}</option>
              <option value="th">{copy.localeTh}</option>
            </select>
          </label>

          <fieldset className="space-y-1.5">
            <legend className="text-xs font-medium text-[var(--ink)]">
              {copy.avatarPresetLabel}
            </legend>
            <div className="flex flex-wrap gap-2">
              {PRESET_ORDER.map((preset) => (
                <button
                  key={preset}
                  type="button"
                  aria-pressed={avatarPreset === preset}
                  onClick={() => setAvatarPreset(preset)}
                  className={`inline-flex items-center gap-1.5 rounded-[4px] border px-2.5 py-1 text-xs font-medium ${
                    avatarPreset === preset
                      ? "border-[var(--accent)] bg-[var(--paper-2)] text-[var(--ink)] font-semibold"
                      : "border-[var(--line)] bg-[var(--surface)] text-[var(--muted)]"
                  }`}
                >
                  <span
                    aria-hidden="true"
                    style={{ backgroundColor: PRESET_BG[preset] }}
                    className="h-2.5 w-2.5 rounded-full"
                  />
                  <span>{copy.presets[preset]}</span>
                </button>
              ))}
            </div>
          </fieldset>
        </div>

        <button
          type="submit"
          disabled={savingProfile}
          className="btn-press rounded-[4px] bg-[var(--accent-fill)] px-4 py-2 text-xs font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
        >
          {savingProfile ? copy.saving : copy.saveButton}
        </button>
      </form>

      <StepUpBox
        hasTotp={initialProfile.hasTotp}
        hasPasskey={initialProfile.passkeyCount > 0}
        initialFresh={isStepUpReady}
        onVerified={() => setIsStepUpReady(true)}
        copy={copy.stepUp}
      />

      <form
        onSubmit={onRequestEmailChange}
        className="rounded-[6px] border border-[var(--line-strong)] bg-[var(--surface)] p-5 space-y-4"
      >
        <div className="space-y-1">
          <h2 className="font-display text-base font-bold text-[var(--ink)]">
            {copy.emailHeading}
          </h2>
          <p className="text-xs text-[var(--muted)] leading-[1.65]">{copy.emailChangeHint}</p>
        </div>

        {!isStepUpReady ? (
          <p className="text-xs font-medium text-[var(--accent-ink)]">{copy.stepUpHint}</p>
        ) : null}

        {emailError ? (
          <div
            role="alert"
            className="rounded-[4px] border border-[var(--sev-critical)] bg-[var(--paper-2)] px-3 py-2 text-xs text-[var(--sev-critical)]"
          >
            {emailError}
          </div>
        ) : null}

        {emailQueued ? (
          <div
            role="status"
            className="rounded-[4px] border border-[var(--status-verified)] bg-[var(--paper-2)] px-3 py-2 text-xs font-medium text-[var(--status-verified)]"
          >
            {copy.emailChangeQueued}
          </div>
        ) : null}

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <label className="block space-y-1 text-xs font-medium">
            <span>{copy.newEmailLabel}</span>
            <input
              type="email"
              required
              maxLength={254}
              autoComplete="email"
              value={newEmail}
              onChange={(e) => setNewEmail(e.target.value)}
              className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
            />
          </label>
          <label className="block space-y-1 text-xs font-medium">
            <span>{copy.currentPasswordLabel}</span>
            <input
              type="password"
              required
              maxLength={512}
              autoComplete="current-password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              className="w-full rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper)] px-3 py-2 text-sm text-[var(--ink)]"
            />
          </label>
        </div>

        <button
          type="submit"
          disabled={sendingEmail}
          className="btn-press rounded-[4px] bg-[var(--accent-fill)] px-4 py-2 text-xs font-semibold text-[var(--accent-contrast)] disabled:opacity-60"
        >
          {sendingEmail ? copy.saving : copy.requestEmailChange}
        </button>
      </form>
    </div>
  );
}
