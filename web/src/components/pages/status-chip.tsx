import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

export type ChipTone = "neutral" | "info" | "success" | "warning" | "danger" | "kev";

const TONE_CLASS: Record<ChipTone, string> = {
  neutral: "border-border bg-panel text-muted",
  info: "border-border-strong bg-panel-2 text-foreground",
  success: "border-ok/25 bg-ok/[0.08] text-ok",
  warning: "border-high/25 bg-high/[0.08] text-high",
  danger: "border-critical/25 bg-critical/[0.08] text-critical",
  kev: "border-kev/25 bg-kev/[0.08] text-kev",
};

export function StatusChip({
  tone = "neutral", dot = false, children, className, title,
}: {
  tone?: ChipTone;
  dot?: boolean;
  children: ReactNode;
  className?: string;
  title?: string;
}) {
  return (
    <span
      title={title}
      className={cn(
        "inline-flex h-6 items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 text-[11px] font-medium leading-none",
        TONE_CLASS[tone],
        className,
      )}
    >
      {dot && <span className="size-1.5 rounded-full bg-current" aria-hidden="true" />}
      {children}
    </span>
  );
}

const STATUS_TONE: Record<string, ChipTone> = {
  verified: "success",
  completed: "success",
  resolved: "success",
  closed: "success",
  healthy: "success",
  online: "success",
  running: "warning",
  queued: "warning",
  acknowledged: "warning",
  pending: "info",
  verifying: "info",
  new: "info",
  open: "danger",
  failed: "danger",
  expired: "danger",
  suspended: "danger",
  reachable: "danger",
  cancelled: "neutral",
  accepted_risk: "neutral",
  false_positive: "neutral",
  unknown: "neutral",
};

export function statusTone(status?: string | null): ChipTone {
  return STATUS_TONE[(status || "").toLowerCase()] ?? "neutral";
}

export function statusLabel(status?: string | null) {
  return (status || "unknown").replace(/_/g, " ");
}

const SEVERITY_TONE: Record<string, ChipTone> = {
  critical: "danger",
  high: "warning",
  medium: "neutral",
  low: "neutral",
  info: "neutral",
};

export function SeverityChip({ severity, className }: { severity?: string | null; className?: string }) {
  const key = (severity || "").toLowerCase();
  return (
    <StatusChip tone={SEVERITY_TONE[key] ?? "neutral"} className={className}>
      {key || "n/a"}
    </StatusChip>
  );
}
