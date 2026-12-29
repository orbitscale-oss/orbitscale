import type { ReactNode } from "react";
import { cn } from "@/lib/utils";
import { Card } from "@/components/ui/card";
import { TableCell, TableHead } from "@/components/ui/table";

export type Tone = "ok" | "warn" | "bad" | "medium" | "info" | "neutral" | "accent";

const TONE: Record<Tone, { chip: string; dot: string; text: string }> = {
  ok: { chip: "border-ok/25 bg-ok/[0.08] text-ok", dot: "bg-ok", text: "text-ok" },
  warn: { chip: "border-high/25 bg-high/[0.08] text-high", dot: "bg-high", text: "text-high" },
  bad: { chip: "border-critical/25 bg-critical/[0.08] text-critical", dot: "bg-critical", text: "text-critical" },
  medium: { chip: "border-medium/25 bg-medium/[0.07] text-medium", dot: "bg-medium", text: "text-medium" },
  info: { chip: "border-border-strong bg-panel-2 text-foreground", dot: "bg-foreground", text: "text-foreground" },
  neutral: { chip: "border-border bg-panel text-muted", dot: "bg-muted-2", text: "text-muted" },
  accent: { chip: "border-foreground/25 bg-foreground/[0.07] text-foreground", dot: "bg-foreground", text: "text-foreground" },
};

export function statusTone(status?: string | null): Tone {
  switch ((status || "").toLowerCase()) {
    case "running":
    case "queued":
    case "approved":
    case "pending":
    case "pending_approval":
    case "syncing":
    case "verifying":
      return "warn";
    case "active":
    case "completed":
    case "succeeded":
    case "enabled":
    case "verified":
    case "online":
    case "healthy":
    case "ok":
      return "ok";
    case "failed":
    case "error":
    case "rejected":
    case "expired":
    case "suspended":
    case "offline":
      return "bad";
    case "cancelled":
    case "installed":
    case "disabled":
    case "draft":
      return "neutral";
    default:
      return "neutral";
  }
}

export function StatusChip({
  tone = "neutral", dot = true, children, className, title,
}: {
  tone?: Tone;
  dot?: boolean;
  children: ReactNode;
  className?: string;
  title?: string;
}) {
  const t = TONE[tone];
  return (
    <span
      title={title}
      className={cn(
        "inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-1 text-[11px] font-medium leading-none",
        t.chip,
        className,
      )}
    >
      {dot && <span className={cn("size-1.5 rounded-full", t.dot)} aria-hidden="true" />}
      {children}
    </span>
  );
}

export function MetaChip({ children, className, title }: { children: ReactNode; className?: string; title?: string }) {
  return (
    <span
      title={title}
      className={cn(
        "inline-flex max-w-full items-center gap-1 truncate rounded-md border border-border bg-panel px-2 py-1 text-[11px] leading-none text-muted",
        className,
      )}
    >
      {children}
    </span>
  );
}

export function SeverityChip({ severity, className }: { severity?: string | null; className?: string }) {
  const s = (severity || "unknown").toLowerCase();
  const tone: Tone = s === "critical" ? "bad" : s === "high" ? "warn" : s === "medium" ? "medium" : "neutral";
  return <StatusChip tone={tone} className={className}>{s}</StatusChip>;
}

export function StatCard({
  label, value, hint, icon, tone = "text-foreground", className,
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  icon?: ReactNode;
  tone?: string;
  className?: string;
}) {
  return (
    <Card className={cn("px-4 py-4", className)}>
      <div className="flex items-center justify-between gap-2">
        <span className="text-[12px] font-medium text-muted">{label}</span>
        {icon && <span className="text-muted-2 [&_svg]:size-4">{icon}</span>}
      </div>
      <div className={cn("mt-2.5 text-[25px] font-semibold leading-none tracking-[-0.025em] tnum", tone)}>{value}</div>
      {hint && <div className="mt-1.5 text-[11px] leading-snug text-muted-2">{hint}</div>}
    </Card>
  );
}

export function StatGrid({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cn("grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-4", className)}>{children}</div>;
}

export function TableShell({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cn("overflow-hidden rounded-xl border border-border bg-panel", className)}>{children}</div>;
}

export function Th({ className, children, ...props }: React.ThHTMLAttributes<HTMLTableCellElement>) {
  return (
    <TableHead
      className={cn(
        "h-11 whitespace-nowrap px-4 font-sans text-[11px] font-medium normal-case tracking-normal text-muted-2",
        className,
      )}
      {...props}
    >
      {children}
    </TableHead>
  );
}

export function Td({ className, children, ...props }: React.TdHTMLAttributes<HTMLTableCellElement>) {
  return (
    <TableCell className={cn("px-4 py-3 align-middle text-[12.5px] text-foreground", className)} {...props}>
      {children}
    </TableCell>
  );
}

export function Field({
  label, hint, children, className,
}: {
  label: string;
  hint?: string;
  children: ReactNode;
  className?: string;
}) {
  return (
    <label className={cn("grid gap-1.5", className)}>
      <span className="text-[12px] font-medium text-muted">{label}</span>
      {children}
      {hint && <span className="text-[11px] leading-snug text-muted-2">{hint}</span>}
    </label>
  );
}

export function Select({
  className, children, ...props
}: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select
      className={cn(
        "h-9 w-full rounded-[10px] border border-border bg-panel px-3 text-[13px] text-foreground outline-none transition-colors hover:border-border-strong focus-visible:border-[#008efa] focus-visible:ring-2 focus-visible:ring-[#008efa]/10 [&_option]:bg-panel",
        className,
      )}
      {...props}
    >
      {children}
    </select>
  );
}

export function FilterGroup({
  items, value, onChange, label, className,
}: {
  items: Array<{ value: string; label: string; count?: number }>;
  value: string;
  onChange: (value: string) => void;
  label: string;
  className?: string;
}) {
  return (
    <div role="group" aria-label={label} className={cn("inline-flex flex-wrap items-center gap-1 rounded-full border border-border bg-panel p-1", className)}>
      {items.map((item) => {
        const active = item.value === value;
        return (
          <button
            key={item.value}
            type="button"
            aria-pressed={active}
            onClick={() => onChange(item.value)}
            className={cn(
              "inline-flex h-7 items-center gap-1.5 rounded-full px-3 text-[12px] transition-colors",
              active ? "bg-raised font-medium text-foreground" : "text-muted hover:text-foreground",
            )}
          >
            {item.label}
            {item.count !== undefined && <span className={cn("text-[11px] tnum", active ? "text-muted" : "text-muted-2")}>{item.count}</span>}
          </button>
        );
      })}
    </div>
  );
}

export function TabBar({
  items, value, onChange, label, className,
}: {
  items: Array<{ value: string; label: string }>;
  value: string;
  onChange: (value: string) => void;
  label: string;
  className?: string;
}) {
  return (
    <div role="tablist" aria-label={label} className={cn("flex flex-wrap items-center gap-1 border-b border-border", className)}>
      {items.map((item) => {
        const active = item.value === value;
        return (
          <button
            key={item.value}
            type="button"
            role="tab"
            aria-selected={active}
            tabIndex={active ? 0 : -1}
            onClick={() => onChange(item.value)}
            onKeyDown={(e) => {
              if (!["ArrowRight", "ArrowLeft", "Home", "End"].includes(e.key)) return;
              e.preventDefault();
              const index = items.findIndex((entry) => entry.value === item.value);
              const next = e.key === "Home" ? 0
                : e.key === "End" ? items.length - 1
                : e.key === "ArrowRight" ? (index + 1) % items.length
                : (index - 1 + items.length) % items.length;
              onChange(items[next].value);
              const buttons = e.currentTarget.parentElement?.querySelectorAll<HTMLButtonElement>('[role="tab"]');
              buttons?.[next]?.focus();
            }}
            className={cn(
              "relative -mb-px inline-flex h-10 items-center rounded-t-md px-3.5 text-[13px] transition-colors",
              active ? "border-b-2 border-foreground font-medium text-foreground" : "border-b-2 border-transparent text-muted hover:text-foreground",
            )}
          >
            {item.label}
          </button>
        );
      })}
    </div>
  );
}

export function Meter({ value, tone, className }: { value: number; tone?: Tone; className?: string }) {
  const v = Math.max(0, Math.min(100, value));
  return (
    <div className={cn("h-1.5 w-full overflow-hidden rounded-full bg-panel-2", className)}>
      <div
        className={cn("h-full rounded-full transition-[width] duration-500", tone ? TONE[tone].dot : "bg-foreground")}
        style={{ width: `${v}%` }}
      />
    </div>
  );
}

export function CodePanel({ code, className, label }: { code: string; className?: string; label?: string }) {
  return (
    <div className={cn("overflow-hidden rounded-lg border border-border bg-panel", className)}>
      {label && <div className="bg-panel-2 px-3.5 py-2 font-mono text-[10px] font-medium uppercase tracking-[0.08em] text-muted-2">{label}</div>}
      <pre className="overflow-x-auto bg-panel p-3.5 font-mono text-[11.5px] leading-relaxed text-foreground">{code}</pre>
    </div>
  );
}

export function KeyValue({ label, children, className, stack = false }: { label: string; children: ReactNode; className?: string; stack?: boolean }) {
  if (stack) {
    return (
      <div className={cn("border-b border-border/60 py-2.5 last:border-0", className)}>
        <div className="text-[11.5px] text-muted-2">{label}</div>
        <div className="mt-0.5 break-words font-mono text-[11.5px] leading-relaxed text-foreground">{children}</div>
      </div>
    );
  }
  return (
    <div className={cn("flex items-start justify-between gap-4 border-b border-border/60 py-2 last:border-0", className)}>
      <span className="shrink-0 text-[12px] text-muted">{label}</span>
      <span className="min-w-0 break-words text-right font-mono text-[11.5px] leading-relaxed text-foreground">{children}</span>
    </div>
  );
}

export function SideNote({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div className={cn("flex items-start gap-2.5 rounded-lg border border-border bg-panel px-3.5 py-3 text-[12px] leading-relaxed text-muted", className)}>
      {children}
    </div>
  );
}

