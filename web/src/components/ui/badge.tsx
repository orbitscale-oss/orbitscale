import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center gap-1 rounded-[5px] border px-2 py-1 font-mono text-[9px] font-medium uppercase leading-none tracking-[0.08em]",
  {
    variants: {
      variant: {
        default: "border-border-strong bg-transparent text-muted",
        solid: "border-transparent bg-foreground text-background",
        outline: "border-border-strong bg-transparent text-foreground",
        muted: "border-border bg-panel-2 text-muted",
        critical: "border-critical/25 bg-critical/[0.07] text-critical",
        high: "border-high/25 bg-high/[0.07] text-high",
        medium: "border-medium/30 bg-medium/[0.09] text-medium",
        low: "border-border-strong bg-transparent text-muted",
        kev: "border-kev/25 bg-kev/[0.07] text-kev",
        ok: "border-ok/25 bg-ok/[0.07] text-ok",
      },
    },
    defaultVariants: { variant: "default" },
  },
);

interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement>, VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}

export function SeverityBadge({ severity, className }: { severity?: string | null; className?: string }) {
  const s = (severity || "").toLowerCase();
  const variant = s === "critical" ? "critical" : s === "high" ? "high" : s === "medium" ? "medium" : s === "low" ? "low" : "default";
  return <Badge variant={variant} className={className}>{s || "n/a"}</Badge>;
}

