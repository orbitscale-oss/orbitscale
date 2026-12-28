import type { ComponentType } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ArrowUpRight, Bot, Code2, Compass, Crosshair, ShieldAlert } from "lucide-react";
import { artexApi, cairnApi, deepauditApi, deepsecApi, metisApi, pentagiApi, shannonApi, strixApi } from "@/lib/api";
import { orbverifyApi } from "@/lib/orbverify-api";
import { CheckMarkButtonIcon } from "@/components/icons/check-mark-button";
import { PageHeader } from "@/components/page-header";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { StatusChip, type ChipTone } from "@/components/pages/status-chip";

function GitHubMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" fill="currentColor" className={className}>
      <path d="M12 .5C5.37.5 0 5.87 0 12.5c0 5.3 3.44 9.8 8.21 11.39.6.11.82-.26.82-.58 0-.29-.01-1.24-.02-2.25-3.34.73-4.04-1.42-4.04-1.42-.55-1.39-1.34-1.76-1.34-1.76-1.09-.75.08-.73.08-.73 1.21.09 1.84 1.24 1.84 1.24 1.07 1.84 2.81 1.31 3.5 1 .11-.78.42-1.31.76-1.61-2.67-.3-5.47-1.34-5.47-5.96 0-1.32.47-2.39 1.24-3.23-.12-.3-.54-1.53.12-3.18 0 0 1.01-.32 3.3 1.23a11.5 11.5 0 0 1 6.01 0c2.29-1.55 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.77.84 1.24 1.91 1.24 3.23 0 4.63-2.81 5.65-5.49 5.95.43.37.81 1.1.81 2.22 0 1.6-.01 2.89-.01 3.28 0 .32.21.7.82.58A12.01 12.01 0 0 0 24 12.5C24 5.87 18.63.5 12 .5Z" />
    </svg>
  );
}

type ProviderStatus = { configured: boolean; reachable: boolean };

function providerTone(status?: ProviderStatus): ChipTone {
  if (status?.reachable) return "success";
  if (status?.configured) return "warning";
  return "neutral";
}

function providerLabel(status?: ProviderStatus) {
  if (status?.reachable) return "ready";
  if (status?.configured) return "unreachable";
  return "unconfigured";
}

type ProviderCategory = "web" | "code" | "verify";
type Provider = {
  id: string;
  category: ProviderCategory;
  name: string;
  href: string;
  source: string;
  icon: ComponentType<{ className?: string }>;
  status?: ProviderStatus;
};

export function FrameworksPage() {
  const artex = useQuery({ queryKey: ["artex-status"], queryFn: artexApi.status, retry: false });
  const cairn = useQuery({ queryKey: ["cairn-status"], queryFn: cairnApi.status, retry: false });
  const pentagi = useQuery({ queryKey: ["pentagi-status"], queryFn: pentagiApi.status, retry: false });
  const strix = useQuery({ queryKey: ["strix-status"], queryFn: strixApi.status, retry: false });
  const shannon = useQuery({ queryKey: ["shannon-status"], queryFn: shannonApi.status, retry: false });
  const deepsec = useQuery({ queryKey: ["deepsec-status"], queryFn: deepsecApi.status, retry: false });
  const deepaudit = useQuery({ queryKey: ["deepaudit-status"], queryFn: deepauditApi.status, retry: false });
  const metis = useQuery({ queryKey: ["metis-status"], queryFn: metisApi.status, retry: false });
  const orbverify = useQuery({ queryKey: ["orbverify-status"], queryFn: orbverifyApi.status, retry: false });
  const providers: Provider[] = [
    { id: "artex", category: "web", name: "ARTEX", href: "/ops/artex", source: "https://github.com/BaaRai/ARTEX", icon: Crosshair, status: artex.data },
    { id: "cairn", category: "web", name: "Cairn", href: "/ops/frameworks/cairn", source: "https://github.com/oritera/Cairn", icon: Compass, status: cairn.data },
    { id: "pentagi", category: "web", name: "PentAGI", href: "/ops/frameworks/pentagi", source: "https://github.com/vxcontrol/pentagi", icon: Bot, status: pentagi.data },
    { id: "strix", category: "web", name: "Strix", href: "/ops/frameworks/strix", source: "https://github.com/usestrix/strix", icon: Bot, status: strix.data },
    { id: "shannon", category: "web", name: "Shannon", href: "/ops/frameworks/shannon", source: "https://github.com/KeygraphHQ/shannon", icon: ShieldAlert, status: shannon.data },
    { id: "deepsec", category: "code", name: "DeepSec", href: "/ops/frameworks/deepsec", source: "https://github.com/vercel-labs/deepsec", icon: Code2, status: deepsec.data },
    { id: "deepaudit", category: "code", name: "DeepAudit", href: "/ops/frameworks/deepaudit", source: "https://github.com/lintsinghua/DeepAudit", icon: Code2, status: deepaudit.data },
    { id: "metis", category: "code", name: "Metis", href: "/ops/frameworks/metis", source: "https://github.com/arm/metis", icon: Code2, status: metis.data },
    { id: "orbverify", category: "verify", name: "Orbitscale Verify", href: "/ops/frameworks/orbverify", source: "", icon: CheckMarkButtonIcon, status: orbverify.data },
  ];
  const sections: Array<{ id: ProviderCategory; title: string; description: string; providers: typeof providers }> = [
    {
      id: "web",
      title: "Web pentest & surface",
      description: "Black-box and web-facing offensive frameworks for authorized targets.",
      providers: providers.filter((provider) => provider.category === "web"),
    },
    {
      id: "code",
      title: "Code review & white-box",
      description: "Source-backed security review frameworks for authorized repositories.",
      providers: providers.filter((provider) => provider.category === "code"),
    },
    {
      id: "verify",
      title: "Validation & proof",
      description: "Our own agentic verification harness that consumes framework scan findings and produces validated verdicts, reports, and PoCs.",
      providers: providers.filter((provider) => provider.category === "verify"),
    },
  ];
  return (
    <div className="space-y-8 fade-in">
      <PageHeader
        title="Agent frameworks"
        description="Choose a framework to start a scoped task. Five web pentest frameworks, three code-review frameworks, and our built-in Orbitscale Verify validation harness."
      />
      {sections.map((section) => (
        <section key={section.id} className="space-y-3" aria-labelledby={`frameworks-${section.id}`}>
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <div>
              <h2 id={`frameworks-${section.id}`} className="text-[15px] font-medium text-foreground">
                {section.title}
                <span className="ml-2 font-mono text-[11px] text-muted-2">{section.providers.length}</span>
              </h2>
              <p className="mt-0.5 text-[11.5px] text-muted-2">{section.description}</p>
            </div>
          </div>
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {section.providers.map((provider) => (
              <Card key={provider.id}>
                <CardHeader className="items-center">
                  <div className="flex min-w-0 items-center gap-2">
                    <provider.icon className="size-4 shrink-0 text-muted" />
                    <CardTitle className="truncate text-[14px]">{provider.name}</CardTitle>
                    {provider.source ? (
                      <a
                        href={provider.source}
                        target="_blank"
                        rel="noreferrer"
                        aria-label={`${provider.name} source on GitHub`}
                        title={`${provider.name} source on GitHub`}
                        className="inline-flex size-6 shrink-0 items-center justify-center rounded-[6px] text-muted-2 transition-colors hover:bg-panel-2 hover:text-foreground"
                      >
                        <GitHubMark className="size-3.5" />
                      </a>
                    ) : (
                      <span className="rounded-[4px] border border-border px-1.5 py-0.5 font-mono text-[8.5px] uppercase tracking-[0.08em] text-muted-2">built-in</span>
                    )}
                  </div>
                  <StatusChip tone={providerTone(provider.status)}>{providerLabel(provider.status)}</StatusChip>
                </CardHeader>
                <CardContent>
                  <Link
                    to={provider.href}
                    className="flex items-center justify-between rounded-[8px] border border-border bg-panel px-3.5 py-2.5 text-[12px] text-foreground hover:bg-panel-2"
                  >
                    Open
                    <ArrowUpRight className="size-3.5 text-muted" />
                  </Link>
                </CardContent>
              </Card>
            ))}
          </div>
        </section>
      ))}
    </div>
  );
}
