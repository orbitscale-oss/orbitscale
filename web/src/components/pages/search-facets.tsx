import { useQueries } from "@tanstack/react-query";
import { RotateCcw } from "lucide-react";
import { api } from "@/lib/api";
import { formatNumber } from "@/lib/format";
import { cn } from "@/lib/utils";
import { Skeleton } from "@/components/ui/skeleton";
import { Button } from "@/components/ui/button";

const FIELDS: { field: string; label: string; numeric?: boolean }[] = [
  { field: "port", label: "Port", numeric: true },
  { field: "product", label: "Product" },
  { field: "cve.severity", label: "CVE severity" },
  { field: "country", label: "Country" },
  { field: "asn", label: "ASN", numeric: true },
  { field: "http.server", label: "HTTP server" },
];

export function SearchFacets({
  query, onFilter, onClear, className,
}: {
  query: string;
  onFilter: (field: string, value: string | number) => void;
  onClear?: () => void;
  className?: string;
}) {
  const results = useQueries({
    queries: FIELDS.map((f) => ({
      queryKey: ["facet", f.field, query],
      queryFn: () => api.facets(f.field, query, 7),
      enabled: !!query,
      staleTime: 15000,
    })),
  });

  return (
    <div className={cn("divide-y divide-border/70", className)}>
      <div className="flex items-center justify-between px-4 py-3.5">
        <div>
          <div className="text-[12.5px] font-semibold text-foreground">Refine results</div>
          <div className="mt-0.5 text-[11px] text-muted-2">Add a facet to the query</div>
        </div>
        {onClear && (
          <Button variant="ghost" size="icon-sm" onClick={onClear} aria-label="Clear query" title="Clear query">
            <RotateCcw />
          </Button>
        )}
      </div>
      {FIELDS.map((f, i) => {
        const q = results[i];
        const data = q.data;
        const values = data?.values || [];
        if (!q.isLoading && values.length === 0) return null;
        return (
          <div key={f.field} className="px-4 py-4">
            <div className="mb-2 flex items-center justify-between gap-2">
              <span className="text-[11.5px] font-medium text-muted">{f.label}</span>
              {q.isFetching && <span className="size-1.5 animate-pulse rounded-full bg-muted-2" aria-hidden="true" />}
            </div>
            {q.isLoading ? (
              <div className="space-y-2"><Skeleton className="h-5" /><Skeleton className="h-5" /><Skeleton className="h-5" /></div>
            ) : (
              <div className="-mx-2 space-y-0.5">
                {values.map((v) => (
                  <button
                    key={String(v.value)}
                    type="button"
                    onClick={() => onFilter(f.field, v.value)}
                    className="group flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left transition-colors hover:bg-panel-2"
                  >
                    <span className="min-w-0 flex-1 truncate text-[12px] text-muted group-hover:text-foreground">
                      {f.field === "asn" ? `AS${v.value}` : String(v.value)}
                    </span>
                    <span className="shrink-0 text-[11px] tabular-nums text-muted-2">{formatNumber(v.count)}</span>
                  </button>
                ))}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
