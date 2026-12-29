import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  ArrowRight, ArrowUpRight, Check, KeyRound, Sparkles,
} from "lucide-react";
import { OrbitscaleLogotype } from "@/components/brand";
import { trackEvent } from "@/lib/analytics";
import { ReconField } from "@/components/landing-recon-field";

const frameworks = [
  { name: "ARTEX", kind: "Offensive agent", description: "Autonomous multi-agent pentest with a live evidence graph." },
  { name: "Strix", kind: "Web & API", description: "White-box and black-box web and API exploitation agent." },
  { name: "PentAGI", kind: "Offensive agent", description: "Autonomous multi-agent penetration testing flows." },
  { name: "Shannon", kind: "Web & API", description: "Exploit-backed web app and API pentests, with source context." },
  { name: "Cairn", kind: "Reasoning", description: "Fact-graph exploration toward confirmed exposure hypotheses." },
  { name: "DeepSec", kind: "Code", description: "Source-backed security review of an authorized repository." },
  { name: "DeepAudit", kind: "Code", description: "Multi-agent source code audit for vulnerabilities and exploitable paths." },
  { name: "Metis", kind: "Code", description: "Repository-level code review and security analysis for authorized source." },
  { name: "Orbitscale Verify", kind: "Validation", description: "Built-in agentic harness that verifies framework findings with reports and PoCs." },
];

const validationCases = [
  {
    title: "Stack trace in API error",
    target: "api.example.com / graphql",
    verdict: "discarded",
    detail:
      "Falsification: the trace exposes internal paths, but no secret, control bypass, or attacker capability follows.",
    footer: "false positive · removed before reporting",
  },
  {
    title: "Exposed admin session endpoint",
    target: "admin.example.com / api/sessions",
    verdict: "confirmed",
    detail:
      "Forward analysis: an unauthenticated request mints an admin session and reads tenant records.",
    footer: "confirmed · request, response, and exploit path attached",
  },
];

const chainSteps = [
  { label: "Leaked service token in JS bundle", state: "observed" },
  { label: "Token authenticates to admin API", state: "confirmed" },
  { label: "Reads another tenant's records", state: "validated" },
];

const decoyEndpoints = [
  { path: "/api/v2/sessions", proto: "HTTP" },
  { path: "/admin/export", proto: "HTTP" },
  { path: ":2222/ssh", proto: "SSH" },
  { path: "/internal/metrics", proto: "HTTP" },
];

const honeypotSteps = [
  { title: "Observe", detail: "A scanner trace or visitor reveals a new path." },
  { title: "Generate", detail: "A matching decoy service and credentials are deployed." },
  { title: "Rotate", detail: "The old decoy retires and fingerprints are replaced." },
  { title: "Learn", detail: "Detection rules update for the next interaction." },
];

function useInView<T extends Element>() {
  const [node, setNode] = useState<T | null>(null);
  const [inView, setInView] = useState(() => typeof IntersectionObserver === "undefined");
  useEffect(() => {
    if (typeof IntersectionObserver === "undefined") {
      setInView(true);
      return;
    }
    if (!node) return;
    const observer = new IntersectionObserver(
      ([entry]) => setInView(Boolean(entry?.isIntersecting)),
      { rootMargin: "120px 0px" },
    );
    observer.observe(node);
    return () => observer.disconnect();
  }, [node]);
  return [setNode, inView] as const;
}

function useFlow(total: number, durationMs: number, active = true) {
  const [state, setState] = useState({ index: 0, progress: 0 });
  const elapsedRef = useRef(0);
  useEffect(() => {
    if (!active || window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    let raf = 0;
    let last = performance.now();
    let lastPaint = last;
    const tick = (now: number) => {
      const delta = Math.min(now - last, 250);
      last = now;
      elapsedRef.current = (elapsedRef.current + delta) % durationMs;
      if (now - lastPaint >= 66) {
        lastPaint = now;
        const elapsed = elapsedRef.current;
        const step = durationMs / total;
        const index = Math.max(0, Math.min(total - 1, Math.floor(elapsed / step)));
        const progress = (elapsed - index * step) / step;
        setState({ index, progress });
      }
      raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [total, durationMs, active]);
  return state;
}

function Segments({
  filled,
  total = 24,
  tone = "blue",
}: {
  filled: number;
  total?: number;
  tone?: "blue" | "white";
}) {
  return (
    <div className="flex items-center gap-[2px]">
      {Array.from({ length: total }, (_, index) => (
        <span
          key={index}
          className={`h-2.5 w-[3px] rounded-[1px] transition-colors duration-150 ${
            index < filled
              ? tone === "white"
                ? "bg-[#f1efe8]"
                : "bg-[#6fb2ff]"
              : "bg-white/[0.08]"
          }`}
        />
      ))}
    </div>
  );
}

function MicroChip({
  tone = "muted",
  children,
}: {
  tone?: "muted" | "blue" | "indigo" | "red" | "green";
  children: React.ReactNode;
}) {
  const tones: Record<string, string> = {
    muted: "border-white/10 bg-white/[0.03] text-white/45",
    blue: "border-[#008efa]/25 bg-[#008efa]/10 text-[#7fc0ff]",
    indigo: "border-[#008efa]/40 bg-[#0c2a4d] text-[#a8d4ff]",
    red: "border-[#f87171]/25 bg-[#f87171]/10 text-[#fca5a5]",
    green: "border-[#34d399]/25 bg-[#34d399]/10 text-[#6ee7b7]",
  };
  return (
    <span
      className={`shrink-0 rounded-[5px] border px-1.5 py-0.5 font-mono text-[8.5px] uppercase leading-none tracking-[0.07em] ${tones[tone]}`}
    >
      {children}
    </span>
  );
}

function MicroFooter({ count, active, index = "01" }: { count: number; active: number; index?: string }) {
  return (
    <div className="mt-4 flex items-center justify-between">
      <div className="flex items-end gap-1">
        {Array.from({ length: count }, (_, i) => (
          <span
            key={i}
            className={`w-[3px] rounded-[1px] transition-all duration-300 ${
              i === active
                ? "h-3.5 bg-[#f1efe8]"
                : i < active
                  ? "h-2.5 bg-white/60"
                  : "h-2.5 bg-white/15"
            }`}
          />
        ))}
      </div>
      <span className="font-mono text-[8px] tracking-[0.1em] text-white/25">{index}</span>
    </div>
  );
}

function MicroPanel({ children }: { children: React.ReactNode }) {
  return (
    <div className="rounded-[18px] border border-white/10 bg-[#0b0b0e] p-4 shadow-[0_30px_80px_rgba(0,0,0,0.5)] sm:p-5">
      {children}
    </div>
  );
}

function WaitlistForm({ source, align = "left" }: { source: string; align?: "left" | "center" }) {
  const [email, setEmail] = useState("");
  const [status, setStatus] = useState<"idle" | "loading" | "done" | "error">("idle");
  const [error, setError] = useState("");

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const value = email.trim().toLowerCase();
    if (!value) return;
    setStatus("loading");
    setError("");
    try {
      const res = await fetch("/v1/waitlist", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: value, source }),
      });
      const body = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error(body?.error?.message || "Could not join the waitlist.");
      }
      trackEvent("Waitlist Signup", { source });
      setEmail("");
      setStatus("done");
    } catch (err) {
      setStatus("error");
      setError(err instanceof Error ? err.message : "Could not join the waitlist.");
    }
  }

  if (status === "done") {
    return (
      <div
        className={`flex w-full max-w-[420px] items-center gap-2.5 rounded-[9px] border border-[#34d399]/30 bg-[#34d399]/10 px-3.5 py-3 text-[13px] text-[#a7f3d0] ${
          align === "center" ? "mx-auto justify-center" : ""
        }`}
      >
        <Check className="size-4 shrink-0" />
        You&apos;re on the waitlist. We&apos;ll be in touch.
      </div>
    );
  }

  return (
    <form onSubmit={submit} className={`w-full max-w-[420px] ${align === "center" ? "mx-auto" : ""}`}>
      <div className="flex flex-col gap-2 sm:flex-row">
        <input
          type="email"
          required
          value={email}
          onChange={(event) => setEmail(event.target.value)}
          placeholder="you@company.com"
          aria-label="Email address"
          disabled={status === "loading"}
          className="h-10 min-w-0 flex-1 rounded-[9px] border border-white/15 bg-white/[0.04] px-3.5 text-[13.5px] text-[#f1efe8] placeholder:text-white/30 focus:border-[#008efa] focus:outline-none disabled:opacity-60"
        />
        <button
          type="submit"
          disabled={status === "loading"}
          className="landing-btn landing-btn-primary justify-center disabled:opacity-60"
        >
          {status === "loading" ? "Joining..." : "Join waitlist"} <ArrowRight className="size-3.5" />
        </button>
      </div>
      {status === "error" && <div className="mt-2 text-[12px] text-[#fca5a5]">{error}</div>}
    </form>
  );
}

function Brand({ className = "" }: { className?: string }) {
  return (
    <Link to="/" className={`flex items-center gap-2.5 text-[#f1efe8] ${className}`} aria-label="Orbitscale home">
      <OrbitscaleLogotype />
    </Link>
  );
}

function Label({ children }: { children: React.ReactNode }) {
  return (
    <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#6fb2ff]">{children}</div>
  );
}

function ValidationDemo() {
  const [setRef, inView] = useInView<HTMLDivElement>();
  const { index: active, progress } = useFlow(validationCases.length, 6400, inView);
  const scan = Math.max(1, Math.round(progress * 22));
  return (
    <div ref={setRef}>
    <MicroPanel>
      <div className="overflow-hidden rounded-[12px] border border-white/10">
        <div className="flex items-center justify-between border-b border-white/10 px-3 py-2.5">
          <span className="font-mono text-[9px] uppercase tracking-[0.1em] text-[#6fb2ff]">
            [LIVE VALIDATION]
          </span>
        </div>
        <div className="flex items-center justify-between gap-3 border-b border-white/10 px-3 py-2.5">
          <span className="font-mono text-[9px] uppercase tracking-[0.08em] text-white/45">
            ANALYZING FINDINGS
          </span>
          <Segments filled={scan} total={22} />
        </div>
        <div className="space-y-2 p-2.5">
          {validationCases.map((item, index) => {
            const isActive = index === active;
            const discarded = item.verdict === "discarded";
            const [label, ...rest] = item.detail.split(": ");
            return (
              <div
                key={item.title}
                className={`overflow-hidden rounded-[10px] border transition-colors duration-500 ${
                  isActive ? "border-white/15 bg-white/[0.03]" : "border-white/[0.06]"
                }`}
              >
                <div className="flex items-center justify-between gap-2 border-b border-white/[0.06] px-3 py-2">
                  <span
                    className={`truncate text-[12.5px] font-medium tracking-[-0.01em] ${
                      discarded
                        ? "text-white/40 line-through decoration-white/20"
                        : "text-white/85"
                    }`}
                  >
                    <span className="mr-1.5 font-mono text-[9px] font-normal text-white/30">
                      {String(index + 1).padStart(2, "0")}
                    </span>
                    {item.title}
                  </span>
                  <MicroChip tone={discarded ? "muted" : "blue"}>
                    {discarded ? "discarded" : "confirmed"}
                  </MicroChip>
                </div>
                <div className="grid grid-cols-[96px_1fr] gap-x-3 gap-y-1.5 px-3 py-2.5">
                  <span className="pt-px font-mono text-[9px] uppercase leading-relaxed tracking-[0.06em] text-white/30">
                    target
                  </span>
                  <span className="font-mono text-[10px] text-white/55">{item.target}</span>
                  <span className="pt-px font-mono text-[9px] uppercase leading-relaxed tracking-[0.06em] text-white/30">
                    {label}
                  </span>
                  <span
                    className={`text-[12px] leading-relaxed transition-colors duration-500 ${
                      isActive ? "text-white/70" : "text-white/35"
                    }`}
                  >
                    {rest.join(": ") || item.detail}
                  </span>
                </div>
                {isActive && (
                  <div className="flex items-center gap-2 border-t border-white/[0.06] px-3 py-2">
                    <span
                      className={`size-1.5 rounded-full ${
                        discarded ? "bg-white/25" : "bg-[#6fb2ff]"
                      }`}
                    />
                    <span className="font-mono text-[8.5px] uppercase tracking-[0.06em] text-white/35">
                      {item.footer}
                    </span>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>
      <MicroFooter count={validationCases.length} active={active} index="01" />
    </MicroPanel>
    </div>
  );
}

function ChainDemo() {
  const [setRef, inView] = useInView<HTMLDivElement>();
  const totalFlows = chainSteps.length + 1;
  const { index: active, progress } = useFlow(totalFlows, 9200, inView);
  const scan = Math.max(1, Math.round(((active + progress) / totalFlows) * 30));
  return (
    <div ref={setRef}>
    <MicroPanel>
      <div className="overflow-hidden rounded-[12px] border border-white/10">
        <div className="flex items-center justify-between border-b border-white/10 px-3 py-2.5">
          <span className="font-mono text-[9px] uppercase tracking-[0.1em] text-[#6fb2ff]">
            [SCANNING]
          </span>
          <span className="font-mono text-[8.5px] uppercase tracking-[0.08em] text-white/30">
            3 traces · 151 events
          </span>
        </div>
        <div className="border-b border-white/10 px-3 py-2.5">
          <div className="flex items-center justify-between gap-3">
            <span className="text-[12px] font-medium tracking-[-0.01em] text-white/70">
              Custom Pi agent
              <span className="ml-1.5 font-mono text-[9px] font-normal uppercase tracking-[0.06em] text-white/30">
                building evidence graph
              </span>
            </span>
            <span className="font-mono text-[9px] uppercase tracking-[0.06em] text-[#6fb2ff]">run</span>
          </div>
          <div className="mt-2">
            <Segments filled={scan} total={30} />
          </div>
        </div>
        <div>
          {[
            ["PI WORKER-01 · ARTEX", "83 events", "green"],
            ["PI WORKER-02 · STRIX", "41 events", "green"],
            ["PI WORKER-03 · PENTAGI", "27 events", "green"],
          ].map(([name, meta, tone]) => (
            <div
              key={name}
              className="flex items-center justify-between gap-2 border-b border-white/[0.06] px-3 py-2 last:border-0"
            >
              <span className="font-mono text-[9.5px] uppercase tracking-[0.05em] text-white/50">
                {name}
              </span>
              <MicroChip tone={tone as "green"}>{meta}</MicroChip>
            </div>
          ))}
        </div>
      </div>

      <div className="mt-3 overflow-hidden rounded-[12px] border border-[#008efa]/30 bg-white/[0.02]">
        <div className="flex items-center justify-between gap-2 border-b border-white/[0.08] px-3 py-2.5">
          <span className="font-mono text-[9px] uppercase tracking-[0.1em] text-[#6fb2ff]">
            [CHAIN DETECTED]
          </span>
          <MicroChip tone="red">critical</MicroChip>
        </div>
        <div className="px-3 py-3 text-[13.5px] font-medium tracking-[-0.01em] text-[#f1efe8]">
          Credential leak → admin API → tenant data
        </div>
        <div>
          {chainSteps.map((step, index) => {
            const isActive = index === active - 1;
            return (
              <div
                key={step.label}
                className={`flex items-center justify-between gap-2 border-t border-white/[0.06] px-3 py-2 transition-colors duration-500 ${
                  isActive ? "bg-white/[0.03]" : ""
                }`}
              >
                <span className="flex min-w-0 items-center gap-2">
                  <span
                    className={`size-1.5 shrink-0 rounded-full transition-colors duration-500 ${
                      isActive ? "bg-[#6fb2ff]" : "bg-white/20"
                    }`}
                  />
                  <span
                    className={`truncate text-[12px] transition-colors duration-500 ${
                      isActive ? "text-white/80" : "text-white/35"
                    }`}
                  >
                    {step.label}
                  </span>
                </span>
                <MicroChip tone={step.state === "validated" ? "indigo" : step.state === "confirmed" ? "blue" : "muted"}>
                  {step.state}
                </MicroChip>
              </div>
            );
          })}
        </div>
        <div className="border-t border-white/[0.06] px-3 py-2 font-mono text-[8.5px] uppercase tracking-[0.06em] text-white/30">
          grounded in 12 trace events · evaluated by our pi agent
        </div>
      </div>
      <MicroFooter count={chainSteps.length + 1} active={active} index="02" />
    </MicroPanel>
    </div>
  );
}

function HoneypotDemo() {
  const [setRef, inView] = useInView<HTMLDivElement>();
  const { index: activeStep, progress } = useFlow(honeypotSteps.length, 10400, inView);
  const activeRow = activeStep % decoyEndpoints.length;
  const scan = Math.max(1, Math.round(((activeStep + progress) / honeypotSteps.length) * 18));
  const step = honeypotSteps[activeStep];
  return (
    <div ref={setRef}>
    <MicroPanel>
      <div className="mb-3 flex items-center justify-between">
        <span className="font-mono text-[9px] uppercase tracking-[0.1em] text-[#6fb2ff]">
          [HONEYPOT ACTIVE]
        </span>
        <span className="flex items-center gap-2 font-mono text-[8.5px] uppercase tracking-[0.08em] text-white/35">
          <span className="landing-pulse-dot size-1.5 rounded-full bg-[#6fb2ff]" />
          24/7
        </span>
      </div>

      <div className="grid gap-3 sm:grid-cols-2">
        <div className="overflow-hidden rounded-[12px] border border-white/10">
          <div className="flex items-center justify-between border-b border-white/10 px-2.5 py-2.5">
            <span className="font-mono text-[9px] uppercase tracking-[0.08em] text-white/45">
              ACTIVE DECOYS
            </span>
            <span className="font-mono text-[8.5px] uppercase tracking-[0.08em] text-white/30">
              4 deployed
            </span>
          </div>
          <div>
            {decoyEndpoints.map((endpoint, index) => {
              const isActive = index === activeRow;
              return (
                <div
                  key={endpoint.path}
                  className={`flex items-center justify-between gap-2 border-b border-white/[0.06] px-2.5 py-2 transition-colors duration-500 last:border-0 ${
                    isActive ? "bg-[#008efa]/[0.08]" : ""
                  }`}
                >
                  <span className="flex min-w-0 items-center gap-2">
                    <span
                      className={`size-1.5 shrink-0 rounded-full transition-colors duration-500 ${
                        isActive ? "bg-[#6fb2ff]" : "bg-white/20"
                      }`}
                    />
                    <span className="truncate font-mono text-[9.5px] text-white/60">
                      {endpoint.path}
                    </span>
                  </span>
                  <span className="flex shrink-0 items-center gap-1.5">
                    <MicroChip tone="muted">{endpoint.proto}</MicroChip>
                    <MicroChip tone={isActive ? "blue" : "muted"}>
                      {isActive ? "rotating" : "serving"}
                    </MicroChip>
                  </span>
                </div>
              );
            })}
          </div>
          <div className="border-t border-white/10 px-2.5 py-2">
            <Segments filled={scan} total={18} />
          </div>
        </div>

        <div className="overflow-hidden rounded-[12px] border border-white/10">
          <div className="flex items-center justify-between border-b border-white/10 px-2.5 py-2.5">
            <span className="font-mono text-[9px] uppercase tracking-[0.08em] text-white/45">
              LEARNING LOOP
            </span>
            <span className="font-mono text-[8.5px] uppercase tracking-[0.08em] text-white/30">
              repeats
            </span>
          </div>
          <div className="grid grid-cols-2 gap-1.5 p-2.5">
            {honeypotSteps.map((item, index) => {
              const isActive = index === activeStep;
              return (
                <div
                  key={item.title}
                  className={`rounded-[8px] border px-2 py-2 transition-colors duration-500 ${
                    isActive
                      ? "border-[#008efa]/40 bg-[#008efa]/10"
                      : "border-white/[0.07] opacity-50"
                  }`}
                >
                  <div
                    className={`font-mono text-[8.5px] uppercase tracking-[0.06em] ${
                      isActive ? "text-[#6fb2ff]" : "text-white/30"
                    }`}
                  >
                    0{index + 1}
                  </div>
                  <div
                    className={`mt-1 text-[11.5px] font-medium tracking-[-0.01em] ${
                      isActive ? "text-[#f1efe8]" : "text-white/50"
                    }`}
                  >
                    {item.title}
                  </div>
                </div>
              );
            })}
          </div>
          <div className="px-2.5 pb-2">
            <div className="h-1 overflow-hidden rounded-[2px] bg-white/[0.07]">
              <div
                className="h-full bg-[#008efa] transition-[width] duration-100 ease-linear"
                style={{ width: `${((activeStep + progress) / honeypotSteps.length) * 100}%` }}
              />
            </div>
          </div>
          <div className="flex h-[72px] flex-col justify-center overflow-hidden border-t border-white/10 px-2.5 py-2">
            <div className="font-mono text-[8.5px] uppercase tracking-[0.06em] text-white/30">NOW</div>
            <div className="mt-1 text-[12px] leading-relaxed text-white/65">{step.detail}</div>
          </div>
        </div>
      </div>

      <MicroFooter count={honeypotSteps.length} active={activeStep} index="03" />
    </MicroPanel>
    </div>
  );
}

export function LandingPage() {
  return (
    <div className="landing-root min-h-screen overflow-x-hidden">
      <header className="sticky top-0 z-50 px-3 pt-3 sm:px-5">
        <div className="landing-header mx-auto flex h-14 max-w-[1240px] items-center justify-between gap-4 rounded-full border border-white/10 bg-[#08080a]/85 px-4 backdrop-blur-xl sm:px-5 lg:grid lg:grid-cols-[1fr_auto_1fr]">
          <Brand className="justify-self-start" />
          <nav className="hidden items-center gap-6 text-[13.5px] text-[#a09c92] lg:flex">
            <a href="#platform" className="transition-colors hover:text-[#f1efe8]">Platform</a>
            <a href="#orchestrator" className="transition-colors hover:text-[#f1efe8]">Orchestrator</a>
            <a href="#frameworks" className="transition-colors hover:text-[#f1efe8]">Frameworks</a>
            <a href="#honeypots" className="transition-colors hover:text-[#f1efe8]">Honeypots</a>
            <a href="#models" className="transition-colors hover:text-[#f1efe8]">Models</a>
          </nav>
        </div>
      </header>

      <main>
        <section className="px-3 pb-4 pt-3 sm:px-5 sm:pb-6">
          <div className="relative mx-auto flex min-h-[calc(100svh-132px)] max-w-[1240px] flex-col items-center justify-center overflow-hidden rounded-[28px] border border-white/10 bg-[#0b0b0d] px-5 py-20 sm:px-8">
            <ReconField className="absolute inset-0 h-full w-full" />
            <div
              className="pointer-events-none absolute inset-0"
              aria-hidden="true"
              style={{
                background:
                  "radial-gradient(58% 46% at 50% 46%, rgba(11,11,13,0.94) 0%, rgba(11,11,13,0.62) 52%, rgba(11,11,13,0) 100%)",
              }}
            />

            <div className="landing-chip-float pointer-events-none absolute left-[5%] top-[20%] hidden rounded-full border border-white/10 bg-[#0b0b0d]/70 px-3 py-1.5 font-mono text-[9px] uppercase tracking-[0.12em] text-white/45 backdrop-blur xl:block">
              <span className="mr-1.5 inline-block size-1.5 rounded-full bg-[#6fb2ff]" />
              recon · 12 assets
            </div>
            <div className="landing-chip-float pointer-events-none absolute right-[6%] top-[24%] hidden rounded-full border border-white/10 bg-[#0b0b0d]/70 px-3 py-1.5 font-mono text-[9px] uppercase tracking-[0.12em] text-white/45 backdrop-blur xl:block" style={{ animationDelay: "-4s" }}>
              <span className="mr-1.5 inline-block size-1.5 rounded-full bg-[#f1efe8]" />
              worker-03 · scanning
            </div>
            <div className="landing-chip-float pointer-events-none absolute bottom-[21%] left-[9%] hidden rounded-full border border-white/10 bg-[#0b0b0d]/70 px-3 py-1.5 font-mono text-[9px] uppercase tracking-[0.12em] text-white/45 backdrop-blur xl:block" style={{ animationDelay: "-7s" }}>
              <span className="mr-1.5 inline-block size-1.5 rounded-full bg-[#6fb2ff]" />
              honeypot · rotating
            </div>
            <div className="landing-chip-float pointer-events-none absolute bottom-[24%] right-[8%] hidden rounded-full border border-white/10 bg-[#0b0b0d]/70 px-3 py-1.5 font-mono text-[9px] uppercase tracking-[0.12em] text-white/45 backdrop-blur xl:block" style={{ animationDelay: "-2s" }}>
              <span className="mr-1.5 inline-block size-1.5 rounded-full bg-[#3ba55d]" />
              finding · confirmed
            </div>

            <div className="relative z-10 flex max-w-[1040px] flex-col items-center text-center">
              <h1
                className="landing-rise text-[34px] font-normal leading-[0.95] tracking-[-0.055em] text-[#f1efe8] sm:text-[58px] lg:text-[80px]"
                style={{ animationDelay: "70ms" }}
              >
                Continuous offense
                <br />
                is the modern defense.
              </h1>
              <p
                className="landing-rise mt-7 max-w-[640px] text-[14px] leading-relaxed text-[#a09c92] sm:text-[15.5px]"
                style={{ animationDelay: "150ms" }}
              >
                Orbitscale runs autonomous security frameworks around the clock, falsifies the noise
                with live validation, and chains what survives into real attack paths.
              </p>
              <div
                className="landing-rise mt-9 flex w-full flex-col items-center gap-3"
                style={{ animationDelay: "220ms" }}
              >
                <WaitlistForm source="hero" align="center" />
                <a href="#platform" className="landing-btn landing-btn-ghost">
                  Explore the platform <ArrowUpRight className="size-4" />
                </a>
              </div>
            </div>
          </div>
        </section>

        <section className="px-5 py-10 sm:py-14">
          <div className="mx-auto max-w-[1240px]">
            <p className="text-center font-mono text-[10px] uppercase tracking-[0.2em] text-white/35">
              Nine frameworks. One control plane. Plus our own validation harness.
            </p>
            <div className="landing-marquee mt-7 overflow-hidden border-y border-white/10 py-5">
              <div className="landing-marquee-track">
                {[0, 1].map((copy) => (
                  <div key={copy} className="flex shrink-0 items-center" aria-hidden={copy === 1}>
                    {frameworks.map((framework, index) => (
                      <div key={`${copy}-${framework.name}`} className="flex items-center">
                        <span className="flex items-center gap-2.5 px-8 sm:px-10">
                          <span className="font-mono text-[10px] text-white/25">
                            {String(index + 1).padStart(2, "0")}
                          </span>
                          <span className="text-[17px] font-medium tracking-[-0.03em] text-[#d9d5cb] sm:text-[20px]">
                            {framework.name}
                          </span>
                        </span>
                        <span className="size-1 rounded-full bg-white/15" />
                      </div>
                    ))}
                  </div>
                ))}
              </div>
            </div>
          </div>
        </section>

        <section id="platform" className="px-5 py-16 sm:py-24">
          <div className="mx-auto grid max-w-[1240px] items-center gap-12 lg:grid-cols-[1fr_1.05fr] lg:gap-16">
            <div>
              <Label>Falsification engine</Label>
              <h2 className="mt-4 max-w-[560px] text-[30px] font-normal leading-[1.0] tracking-[-0.045em] text-[#f1efe8] sm:text-[44px]">
                A finding is a hypothesis.
                <span className="block text-[#6f6b62]">We try to break it.</span>
              </h2>
              <p className="mt-6 max-w-[520px] text-[14.5px] leading-relaxed text-[#a09c92]">
                Conventional tools spot a dangerous pattern and call it a vulnerability. Orbitscale starts
                at the attacker&apos;s entry point, reasons forward, then actively argues against itself.
                Unsupported assumptions and blocked paths are discarded before they reach you.
              </p>
              <div className="mt-8 space-y-0 border-t border-white/10">
                {[
                  ["Attacker-first forward analysis", "Entry point → trigger → effect → capability."],
                  ["Structured falsification", "Assumptions tested against real controls and response."],
                  ["Evidence-backed remediation", "Exact path, structural flaw, targeted change, retest."],
                ].map(([title, body], index) => (
                  <div key={title} className="grid grid-cols-[32px_1fr] gap-3 border-b border-white/10 py-4 sm:grid-cols-[40px_1fr_1fr] sm:items-baseline sm:gap-6">
                    <span className="font-mono text-[10px] text-white/30">{String(index + 1).padStart(2, "0")}</span>
                    <span className="text-[14px] font-medium tracking-[-0.02em] text-[#e6e2d8]">{title}</span>
                    <span className="col-start-2 text-[12.5px] leading-relaxed text-white/50 sm:col-start-3">{body}</span>
                  </div>
                ))}
              </div>
            </div>
            <div className="relative">
              <div className="pointer-events-none absolute -inset-6 -z-10 rounded-[32px] bg-[radial-gradient(60%_60%_at_50%_40%,rgba(0,142,250,0.12),transparent_70%)]" />
              <ValidationDemo />
            </div>
          </div>
        </section>

        <section id="orchestrator" className="border-t border-white/10 px-5 py-20 sm:py-28">
          <div className="mx-auto grid max-w-[1240px] items-center gap-12 lg:grid-cols-[1.05fr_1fr] lg:gap-16">
            <div className="order-2 lg:order-1">
              <ChainDemo />
            </div>
            <div className="order-1 lg:order-2">
              <Label>Orchestrator &amp; Pi agents</Label>
              <h2 className="mt-4 max-w-[540px] text-[30px] font-normal leading-[1.0] tracking-[-0.045em] text-[#f1efe8] sm:text-[44px]">
                Traces in.
                <span className="block text-[#6f6b62]">Attack chains out.</span>
              </h2>
              <p className="mt-6 max-w-[520px] text-[14.5px] leading-relaxed text-[#a09c92]">
                Our custom Pi agent launches scans across every selected framework and captures each
                event. Pi agent workers read the raw traces in parallel, and an evaluator merges
                duplicates and falsifies weak links into directional chains.
              </p>
              <div className="mt-8 grid gap-3 sm:grid-cols-2">
                {[
                  ["Custom Pi agent", "Runs the scan flow and captures every trace event."],
                  ["Pi agent workers", "Read traces in parallel and propose candidate chains."],
                  ["Evaluator", "Merges, dedupes, and falsifies weak links."],
                  ["Orchestrator", "Launches every selected framework on a verified scope."],
                ].map(([title, body]) => (
                  <div key={title} className="rounded-[12px] border border-white/10 bg-white/[0.025] p-4">
                    <div className="flex items-center gap-2 text-[13px] font-medium tracking-[-0.02em] text-[#e6e2d8]">
                      <Check className="size-3.5 text-[#6fb2ff]" />
                      {title}
                    </div>
                    <p className="mt-1.5 text-[12px] leading-relaxed text-white/45">{body}</p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </section>

        <section id="frameworks" className="border-t border-white/10 px-5 py-20 sm:py-28">
          <div className="mx-auto max-w-[1240px]">
            <div className="max-w-[760px]">
              <Label>Supported frameworks</Label>
              <h2 className="mt-4 text-[30px] font-normal leading-[1.0] tracking-[-0.045em] text-[#f1efe8] sm:text-[44px]">
                Every framework you need,
                <span className="block text-[#6f6b62]">already wired in.</span>
              </h2>
              <p className="mt-6 max-w-[600px] text-[14.5px] leading-relaxed text-[#a09c92]">
                Orbitscale is the infrastructure layer that lets you run every framework 24/7,
                with runtime, isolated workers, scoped egress, scheduling, and evidence import.
                We keep adding new frameworks and keep every adapter up to date as upstream ships.
              </p>
            </div>

            <div className="mt-12 grid gap-x-12 gap-y-10 border-t border-white/10 pt-2 lg:grid-cols-2">
              {[
                { title: "Web pentest & surface", items: frameworks.slice(0, 5) },
                { title: "Code review & white-box", items: frameworks.slice(5, 8) },
                { title: "Validation & proof", items: frameworks.slice(8) },
              ].map((group, groupIndex) => (
                <div key={group.title}>
                  <div className="flex items-baseline justify-between border-b border-white/10 pb-3 pt-4">
                    <span className="font-mono text-[10px] uppercase tracking-[0.16em] text-white/35">
                      {group.title}
                    </span>
                    <span className="font-mono text-[10px] text-white/25">
                      {String(group.items.length).padStart(2, "0")}
                    </span>
                  </div>
                  <div>
                    {group.items.map((framework, index) => (
                      <div
                        key={framework.name}
                        className="grid grid-cols-[28px_minmax(0,1fr)] gap-x-3 border-b border-white/[0.06] py-4 sm:grid-cols-[28px_142px_minmax(0,1fr)]"
                      >
                        <span className="pt-0.5 font-mono text-[10px] text-white/25">
                          {String((groupIndex === 0 ? 0 : 6) + index + 1).padStart(2, "0")}
                        </span>
                        <div className="min-w-0">
                          <div className="text-[15px] font-medium tracking-[-0.03em] text-[#f1efe8]">
                            {framework.name}
                          </div>
                          <div className="mt-0.5 font-mono text-[9px] uppercase tracking-[0.1em] text-white/30">
                            {framework.kind}
                          </div>
                        </div>
                        <p className="col-start-2 mt-1 text-[12px] leading-relaxed text-white/45 sm:col-start-3 sm:mt-0 sm:pt-0.5">
                          {framework.description}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </section>

        <section id="honeypots" className="border-t border-white/10 px-5 py-20 sm:py-28">
          <div className="mx-auto grid max-w-[1240px] items-center gap-12 lg:grid-cols-[1fr_1.05fr] lg:gap-16">
            <div>
              <Label>Agentic honeypots</Label>
              <h2 className="mt-4 max-w-[560px] text-[30px] font-normal leading-[1.0] tracking-[-0.045em] text-[#f1efe8] sm:text-[44px]">
                Honeypots that move
                <span className="block text-[#6f6b62]">while you sleep.</span>
              </h2>
              <p className="mt-6 max-w-[520px] text-[14.5px] leading-relaxed text-[#a09c92]">
                Agentic honeypots sit across your exposed surface as dynamic decoy services. They mutate
                routes, credentials, and responses based on the traces your scans and live traffic
                produce. Attackers never meet the same target twice, and every interaction feeds new
                detection.
              </p>
              <div className="mt-8 space-y-0 border-t border-white/10">
                {[
                  ["Dynamic by design", "Decoy services, routes and credentials rotate continuously."],
                  ["Learns from traces", "Every scan and visitor interaction updates the deception."],
                  ["Always on", "Runs 24/7 alongside the frameworks, inside your authorized scope."],
                  ["Token traps", "Exhaust attacker tokens, time, and compute with endless loops and decoy paths."],
                ].map(([title, body], index) => (
                  <div key={title} className="grid grid-cols-[32px_1fr] gap-3 border-b border-white/10 py-4 sm:grid-cols-[40px_1fr_1fr] sm:items-baseline sm:gap-6">
                    <span className="font-mono text-[10px] text-white/30">{String(index + 1).padStart(2, "0")}</span>
                    <span className="text-[14px] font-medium tracking-[-0.02em] text-[#e6e2d8]">{title}</span>
                    <span className="col-start-2 text-[12.5px] leading-relaxed text-white/50 sm:col-start-3">{body}</span>
                  </div>
                ))}
              </div>
            </div>
            <div className="relative">
              <div className="pointer-events-none absolute -inset-6 -z-10 rounded-[32px] bg-[radial-gradient(60%_60%_at_50%_40%,rgba(0,142,250,0.12),transparent_70%)]" />
              <HoneypotDemo />
            </div>
          </div>
        </section>

        <section id="models" className="border-t border-white/10 px-5 py-20 sm:py-28">
          <div className="mx-auto max-w-[1240px]">
            <div className="max-w-[760px]">
              <Label>Models &amp; access</Label>
              <h2 className="mt-4 text-[30px] font-normal leading-[1.0] tracking-[-0.045em] text-[#f1efe8] sm:text-[44px]">
                Use our API.
                <span className="block text-[#6f6b62]">Or bring your own.</span>
              </h2>
              <p className="mt-6 max-w-[600px] text-[14.5px] leading-relaxed text-[#a09c92]">
                Run on Orbitscale&apos;s built-in models, or connect your own key or existing
                subscription through an OpenAI-compatible endpoint.
              </p>
            </div>

            <div className="mt-12 grid gap-4 lg:grid-cols-2">
              <div className="flex flex-col rounded-[18px] border border-white/10 bg-[#0a0a0c] p-6 sm:p-8">
                <div className="flex items-center justify-between">
                  <span className="flex size-9 items-center justify-center rounded-[10px] border border-white/10 bg-white/[0.04] text-[#6fb2ff]">
                    <Sparkles className="size-4" />
                  </span>
                  <span className="rounded-full border border-white/10 px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.08em] text-white/40">
                    built in
                  </span>
                </div>
                <div className="mt-6 font-mono text-[10px] uppercase tracking-[0.14em] text-white/35">
                  Orbitscale API
                </div>
                <h3 className="mt-2 text-[20px] font-medium tracking-[-0.03em] text-[#f1efe8]">
                  Our models, ready to run.
                </h3>
                <div className="mt-6 flex flex-wrap gap-2">
                  {["DeepSeek v4.1 Flash 1214", "GLM 5.3", "GLM 5.4"].map((model) => (
                    <span
                      key={model}
                      className="rounded-full border border-white/10 bg-white/[0.04] px-3 py-1.5 font-mono text-[10px] text-white/70"
                    >
                      {model}
                    </span>
                  ))}
                </div>
                <div className="mt-6 space-y-2.5 border-t border-white/10 pt-5">
                  {["No keys to manage", "Same models across every framework", "No guardrail hits on security work"].map((point) => (
                    <div key={point} className="flex items-start gap-2.5 text-[12.5px] text-white/65">
                      <Check className="mt-0.5 size-3.5 shrink-0 text-[#6fb2ff]" />
                      {point}
                    </div>
                  ))}
                </div>
              </div>

              <div className="flex flex-col rounded-[18px] border border-white/10 bg-[#0a0a0c] p-6 sm:p-8">
                <div className="flex items-center justify-between">
                  <span className="flex size-9 items-center justify-center rounded-[10px] border border-white/10 bg-white/[0.04] text-[#6fb2ff]">
                    <KeyRound className="size-4" />
                  </span>
                  <span className="rounded-full border border-white/10 px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.08em] text-white/40">
                    BYOK
                  </span>
                </div>
                <div className="mt-6 font-mono text-[10px] uppercase tracking-[0.14em] text-white/35">
                  Bring your own
                </div>
                <h3 className="mt-2 text-[20px] font-medium tracking-[-0.03em] text-[#f1efe8]">
                  Your key, your subscription.
                </h3>
                <div className="mt-6 flex flex-wrap gap-2">
                  {["Anthropic Claude", "OpenAI-compatible", "Any provider key"].map((label) => (
                    <span
                      key={label}
                      className="rounded-full border border-white/10 bg-white/[0.04] px-3 py-1.5 font-mono text-[10px] text-white/70"
                    >
                      {label}
                    </span>
                  ))}
                </div>
                <div className="mt-6 space-y-2.5 border-t border-white/10 pt-5">
                  {["Use your existing Claude subscription", "Any OpenAI-compatible base URL", "Keys stored server-side"].map((point) => (
                    <div key={point} className="flex items-start gap-2.5 text-[12.5px] text-white/65">
                      <Check className="mt-0.5 size-3.5 shrink-0 text-[#6fb2ff]" />
                      {point}
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </section>

        <section id="waitlist" className="px-3 pb-6 sm:px-5 sm:pb-10">
          <div className="landing-cta relative mx-auto overflow-hidden rounded-[28px] border border-white/10 bg-[#0b0b0d] px-6 py-20 text-center sm:px-10 sm:py-28">
            <div className="relative z-10 mx-auto max-w-[900px]">
              <Label>Let the agents work</Label>
              <h2 className="landing-rise mt-5 text-[34px] font-normal leading-[0.97] tracking-[-0.05em] text-[#f1efe8] sm:text-[54px] lg:text-[66px]">
                Point us at a domain.
              </h2>
              <p className="mx-auto mt-6 max-w-[560px] text-[14.5px] leading-relaxed text-[#a09c92]">
                Authorize a scope and Orbitscale runs the frameworks, falsifies the noise, and hands you
                the evidence that matters.
              </p>
              <div className="relative z-10 mx-auto mt-9 flex max-w-[460px] justify-center">
                <WaitlistForm source="cta" align="center" />
              </div>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-white/10 px-5 py-8 sm:px-8">
        <div className="mx-auto flex max-w-[1240px] flex-col gap-5 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex flex-wrap items-center gap-3">
            <OrbitscaleLogotype className="text-[#f1efe8]" />
            <span className="inline-flex items-center gap-2 rounded-full border border-white/10 bg-white/[0.03] px-3 py-1.5 font-mono text-[9px] uppercase tracking-[0.1em] text-white/45">
              <span className="landing-pulse-dot size-1.5 rounded-full bg-[#3ba55d]" />
              All systems operational
            </span>
          </div>
          <span className="text-[11.5px] text-white/30">
            © {new Date().getFullYear()} Orbitscale. All rights reserved.
          </span>
        </div>
      </footer>
    </div>
  );
}
