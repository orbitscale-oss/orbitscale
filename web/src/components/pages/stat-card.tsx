import type { ReactNode } from "react";
import { cn } from "@/lib/utils";
import { Card } from "@/components/ui/card";

const VALUE_TONE: Record<string, string> = {
  default: "text-foreground",
  danger: "text-critical",
  warning: "text-high",
  success: "text-ok",
  muted: "text-muted",
};

const ICON_TONE: Record<string, string> = {
  default: "text-muted",
  danger: "text-critical",
  warning: "text-high",
  success: "text-ok",
  muted: "text-muted-2",
};

export function StatCard({
  label, value, sub, icon, tone = "default", compact = false,
}: {
  label: string;
  value: string | number;
  sub?: string;
  icon: ReactNode;
  tone?: "default" | "danger" | "warning" | "success" | "muted";
  compact?: boolean;
}) {
  return (
    <Card className={cn("p-5", compact && "p-4")}>
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="text-[12px] font-medium text-muted">{label}</div>
          <div className={cn("mt-3 text-[28px] font-semibold leading-none tracking-[-0.04em] tabular-nums", VALUE_TONE[tone], compact && "mt-2.5 text-[23px]")}>
            {value}
          </div>
        </div>
        <span
          className={cn(
            "flex size-9 shrink-0 items-center justify-center rounded-[10px] border border-border bg-panel [&_svg]:size-4",
            ICON_TONE[tone],
            compact && "size-8",
          )}
        >
          {icon}
        </span>
      </div>
      {sub && <div className="mt-3 text-[11.5px] leading-snug text-muted-2">{sub}</div>}
    </Card>
  );
}
