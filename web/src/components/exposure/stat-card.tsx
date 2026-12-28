import type { ReactNode } from "react";
import { cn } from "@/lib/utils";
import { Card } from "@/components/ui/card";

export type StatTone = "default" | "critical" | "high" | "medium" | "ok" | "muted";

const toneText: Record<StatTone, string> = {
  default: "text-foreground",
  critical: "text-critical",
  high: "text-high",
  medium: "text-medium",
  ok: "text-ok",
  muted: "text-muted",
};

const toneIcon: Record<StatTone, string> = {
  default: "text-muted-2",
  critical: "text-critical",
  high: "text-high",
  medium: "text-medium",
  ok: "text-ok",
  muted: "text-muted-2",
};

export function StatCard({
  label, value, hint, tone = "default", icon, className,
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  tone?: StatTone;
  icon?: ReactNode;
  className?: string;
}) {
  return (
    <Card className={cn("p-4", className)}>
      <div className="flex items-center justify-between gap-2">
        <span className="text-[12px] font-medium text-muted">{label}</span>
        {icon ? <span className={cn("[&_svg]:size-4", toneIcon[tone])}>{icon}</span> : null}
      </div>
      <div className={cn("mt-2.5 text-[26px] font-semibold leading-none tracking-[-0.035em] tabular-nums", toneText[tone])}>
        {value}
      </div>
      {hint ? <div className="mt-2 text-[11px] leading-snug text-muted-2">{hint}</div> : null}
    </Card>
  );
}

export function StatGrid({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cn("grid gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6", className)}>{children}</div>;
}
