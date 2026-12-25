import Link from "next/link";

/** Forward-only pager over `nextCursor`, so no row of a list is ever out of reach. */
export function ListPager({
  basePath,
  query = {},
  nextCursor,
  isFirstPage,
  labels,
}: {
  basePath: string;
  query?: Record<string, string | undefined>;
  nextCursor: string | null;
  isFirstPage: boolean;
  labels: { aria: string; first: string; next: string };
}) {
  if (isFirstPage && !nextCursor) {
    return null;
  }
  const hrefFor = (cursor?: string) => {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries({ ...query, cursor })) {
      if (value) {
        params.set(key, value);
      }
    }
    const qs = params.toString();
    return qs ? `${basePath}?${qs}` : basePath;
  };
  const className =
    "rounded-[4px] border border-[var(--line-strong)] bg-[var(--surface)] px-3 py-1.5 text-xs font-medium text-[var(--ink)] hover:bg-[var(--paper-2)]";

  return (
    <nav aria-label={labels.aria} className="mt-4 flex flex-wrap gap-2">
      {!isFirstPage ? (
        <Link href={hrefFor()} className={className}>
          {labels.first}
        </Link>
      ) : null}
      {nextCursor ? (
        <Link href={hrefFor(nextCursor)} rel="next" className={className}>
          {labels.next}
        </Link>
      ) : null}
    </nav>
  );
}
