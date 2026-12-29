import { cn } from "@/lib/utils";

export function OrbitscaleMark({ className }: { className?: string }) {
  return <img src="/ui/logo.svg" className={cn("brand-logo shrink-0", className)} alt="" aria-hidden="true" />;
}

export function OrbitscaleLogotype({ className }: { className?: string }) {
  return (
    <div className={cn("flex items-center gap-2.5", className)}>
      <OrbitscaleMark className="size-7" />
      <span className="orbitscale-wordmark">orbitscale</span>
    </div>
  );
}

export function Wordmark({ className }: { className?: string }) {
  return (
    <div className={cn("flex items-center gap-2.5", className)}>
      <OrbitscaleMark className="size-8" />
      <div className="leading-none">
        <div className="text-[13px] font-semibold tracking-[0.02em] text-foreground">Orbitscale</div>
      </div>
    </div>
  );
}

