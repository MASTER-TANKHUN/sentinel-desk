export default function WorkspaceBrowseLoading() {
  return (
    <div role="status" aria-live="polite" className="space-y-4">
      <div className="h-7 w-64 rounded-[4px] border border-[var(--line)] bg-[var(--paper-2)]" />
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {["open", "verified", "assets", "remediations"].map((slot) => (
          <div
            key={slot}
            className="h-24 rounded-[6px] border border-[var(--line)] bg-[var(--surface)]"
          />
        ))}
      </div>
      <div className="h-48 rounded-[6px] border border-[var(--line)] bg-[var(--surface)]" />
      <span className="sr-only">
        Loading workspace data / <span lang="th">กำลังโหลดข้อมูลพื้นที่ทำงาน</span>
      </span>
    </div>
  );
}
