import { useEffect, useRef, useState } from "react";
import { ArrowRight, Search } from "lucide-react";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

const EXAMPLES = [
  "vuln:true cve.severity:critical",
  "cve.kev:true",
  "port:443 has:cert",
  "product:nginx",
  "country:DE last_seen:<7d",
  "tls.expired:true",
];

export function SearchBar({
  defaultValue = "",
  onSubmit,
  placeholder = "port:443 product:nginx",
  large = false,
  autoFocus = false,
  showExamples = true,
}: {
  defaultValue?: string;
  onSubmit: (query: string) => void;
  placeholder?: string;
  large?: boolean;
  autoFocus?: boolean;
  showExamples?: boolean;
}) {
  const [value, setValue] = useState(defaultValue);
  const ref = useRef<HTMLInputElement>(null);

  useEffect(() => setValue(defaultValue), [defaultValue]);
  useEffect(() => {
    if (autoFocus) ref.current?.focus();
  }, [autoFocus]);

  return (
    <div className="w-full">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          onSubmit(value.trim());
        }}
        className={cn(
          "flex items-center gap-2.5 rounded-xl border border-border bg-panel pl-3.5 pr-2 shadow-[0_1px_0_rgba(255,255,255,0.03)] transition-colors focus-within:border-[#008efa] focus-within:ring-2 focus-within:ring-[#008efa]/10",
          large ? "h-14 sm:h-16" : "h-12",
        )}
      >
        <Search className={cn("shrink-0 text-muted-2", large ? "size-5" : "size-4")} aria-hidden="true" />
        <input
          ref={ref}
          data-search-input
          value={value}
          onChange={(e) => setValue(e.target.value)}
          placeholder={placeholder}
          spellCheck={false}
          autoComplete="off"
          aria-label="Search query"
          className={cn(
            "h-full min-w-0 flex-1 bg-transparent font-mono text-foreground outline-none placeholder:font-sans placeholder:text-muted-2",
            large ? "text-[15px]" : "text-[13px]",
          )}
        />
        <kbd className="hidden shrink-0 items-center rounded-md border border-border px-1.5 py-0.5 font-mono text-[10px] text-muted-2 sm:flex">
          ⌘K
        </kbd>
        <Button type="submit" variant="default" size={large ? "default" : "sm"} className="shrink-0">
          {large ? "Search" : "Run"} <ArrowRight />
        </Button>
      </form>
      {showExamples && (
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <span className="text-[11.5px] text-muted-2">Try</span>
          {EXAMPLES.map((ex) => (
            <button
              key={ex}
              type="button"
              onClick={() => {
                setValue(ex);
                onSubmit(ex);
              }}
              className="max-w-full truncate rounded-full border border-border bg-panel px-2.5 py-1 font-mono text-[11px] text-muted transition-colors hover:border-border-strong hover:bg-panel-2 hover:text-foreground"
            >
              {ex}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
