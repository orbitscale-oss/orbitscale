import { cn } from "@/lib/utils";
import type { TaskMetricItem } from "@/lib/task-metrics";

function metricColumns(count: number): string {
  if (count <= 1) return "grid-cols-1";
  if (count === 2) return "grid-cols-2";
  if (count === 3) return "grid-cols-1 sm:grid-cols-3";
  if (count === 4) return "grid-cols-2 sm:grid-cols-4";
  if (count === 5) return "grid-cols-1 sm:grid-cols-5";
  return "grid-cols-2 sm:grid-cols-3 xl:grid-cols-6";
}

// Compact bordered metric strip matching the host intelligence stat boxes.
export function TaskMetricGrid({ items, className }: { items: TaskMetricItem[]; className?: string }) {
  if (items.length === 0) return null;
  return (
    <div
      className={cn(
        "grid gap-px overflow-hidden rounded-[13px] border border-border bg-border shadow-[0_1px_0_rgba(255,255,255,0.035),0_18px_48px_rgba(0,0,0,0.36)]",
        metricColumns(items.length),
        className,
      )}
    >
      {items.map((item) => (
        <div key={item.label} className="min-w-0 bg-panel px-4 py-2.5" title={item.hint || item.value}>
          <div className="micro truncate text-muted-2">{item.label}</div>
          <div className="mt-1.5 truncate font-mono text-[13.5px] leading-none text-foreground">{item.value}</div>
        </div>
      ))}
    </div>
  );
}
