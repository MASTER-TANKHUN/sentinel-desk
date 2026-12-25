"use client";

import { CheckSquare, KeyRound, LayoutDashboard, Server, ShieldAlert, Wrench } from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";

export type WorkspaceNavIconKey =
  | "dashboard"
  | "assets"
  | "findings"
  | "remediations"
  | "checklists"
  | "tokens"
  | "profile"
  | "settings"
  | "admin"
  | "audit";

export interface WorkspaceNavItem {
  href: string;
  label: string;
  icon: WorkspaceNavIconKey;
  exact?: boolean;
}

function NavIcon({ kind }: { kind: WorkspaceNavIconKey }) {
  const cls = "h-4 w-4 shrink-0 text-[var(--muted)]";
  switch (kind) {
    case "dashboard":
      return <LayoutDashboard className={cls} aria-hidden="true" />;
    case "assets":
      return <Server className={cls} aria-hidden="true" />;
    case "findings":
      return <ShieldAlert className={cls} aria-hidden="true" />;
    case "remediations":
      return <Wrench className={cls} aria-hidden="true" />;
    case "checklists":
      return <CheckSquare className={cls} aria-hidden="true" />;
    case "tokens":
      return <KeyRound className={cls} aria-hidden="true" />;
    case "profile":
      return <LayoutDashboard className={cls} aria-hidden="true" />;
    case "settings":
      return <Wrench className={cls} aria-hidden="true" />;
    case "admin":
      return <ShieldAlert className={cls} aria-hidden="true" />;
    case "audit":
      return <CheckSquare className={cls} aria-hidden="true" />;
  }
}

export function WorkspaceNav({
  ariaLabel,
  items,
}: {
  ariaLabel: string;
  items: WorkspaceNavItem[];
}) {
  const pathname = usePathname();

  return (
    <nav aria-label={ariaLabel} className="flex md:flex-col gap-1 overflow-x-auto">
      {items.map((item) => {
        const isCurrent = item.exact
          ? pathname === item.href
          : pathname === item.href || pathname.startsWith(`${item.href}/`);
        return (
          <Link
            key={item.href}
            href={item.href}
            aria-current={isCurrent ? "page" : undefined}
            className={`inline-flex shrink-0 items-center gap-2 rounded-[4px] px-3 py-2 text-sm font-medium border ${
              isCurrent
                ? "border-[var(--line-strong)] bg-[var(--paper-2)] text-[var(--ink)] font-semibold"
                : "border-transparent text-[var(--ink)] hover:bg-[var(--paper-2)] hover:border-[var(--line)]"
            }`}
          >
            <NavIcon kind={item.icon} />
            <span className="truncate">{item.label}</span>
          </Link>
        );
      })}
    </nav>
  );
}
