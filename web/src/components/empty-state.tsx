import type { ReactNode } from "react";

export function EmptyState({
  title, description, action, icon,
}: {
  title: string;
  description?: string;
  action?: ReactNode;
  icon?: ReactNode;
}) {
  return (
    <div className="flex min-h-56 flex-col items-center justify-center gap-3 px-6 py-14 text-center">
      {icon && <div className="flex size-11 items-center justify-center rounded-full border border-border bg-panel text-muted-2 [&_svg]:size-5">{icon}</div>}
      <div className="text-[13px] font-medium text-foreground">{title}</div>
      {description && <p className="max-w-md text-[12px] leading-relaxed text-muted">{description}</p>}
      {action && <div className="pt-1">{action}</div>}
    </div>
  );
}
