import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

export function PageHeader({
  eyebrow, title, badge, description, actions, titleClassName,
}: {
  eyebrow?: string;
  title: string;
  badge?: ReactNode;
  description?: string;
  actions?: ReactNode;
  titleClassName?: string;
}) {
  return (
    <div className="flex flex-col gap-4 pb-6 sm:flex-row sm:items-end sm:justify-between">
      <div className="min-w-0">
        {eyebrow && <div className="mb-2 text-[10.5px] font-semibold uppercase tracking-[0.1em] text-[#008efa]">{eyebrow}</div>}
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <h1
            title={title}
            className={cn("text-[28px] font-normal leading-[1.1] tracking-[-0.03em] text-foreground sm:text-[30px]", titleClassName)}
          >
            {title}
          </h1>
          {badge}
        </div>
        {description && <p className="mt-2.5 max-w-2xl text-[13px] leading-relaxed text-muted">{description}</p>}
      </div>
      {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}
