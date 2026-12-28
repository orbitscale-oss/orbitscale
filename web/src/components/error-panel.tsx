import { AlertTriangle } from "lucide-react";
import { ApiError } from "@/lib/api";

export function ErrorPanel({ error }: { error: unknown }) {
  const e = error instanceof ApiError ? error : null;
  return (
    <div className="rounded-[5px] border border-critical/30 bg-critical/[0.04] px-4 py-3">
      <div className="flex items-start gap-2.5">
        <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-critical" />
        <div className="min-w-0">
          <div className="font-mono text-[10px] uppercase tracking-[0.12em] text-critical">
            {e?.code || "request failed"}
          </div>
          <div className="mt-1 text-[12px] leading-relaxed text-foreground/90">
            {e?.message || String(error)}
          </div>
          {e?.hint && <div className="mt-1 font-mono text-[10px] leading-relaxed text-muted">{e.hint}</div>}
          {typeof e?.position === "number" && <div className="mt-1 font-mono text-[9px] text-muted-2">position {e.position}</div>}
          {e?.requestId && <div className="mt-1 font-mono text-[9px] text-muted-2">req {e.requestId}</div>}
        </div>
      </div>
    </div>
  );
}
