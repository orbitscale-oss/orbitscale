import { useIsFetching } from "@tanstack/react-query";

export function ActivityBar() {
  const fetching = useIsFetching();
  if (fetching === 0) return null;
  return (
    <div className="pointer-events-none fixed inset-x-0 top-14 z-40 h-px overflow-hidden bg-panel-2">
      <div className="activity-bar h-full w-1/4 bg-foreground/50" />
    </div>
  );
}
