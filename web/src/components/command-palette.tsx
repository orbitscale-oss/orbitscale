import { useNavigate } from "react-router-dom";
import { DashboardIcon } from "./icons/dashboard";
import { Bell, Crosshair, History, Radar, Rss, Search, Settings, ShieldAlert, Workflow } from "lucide-react";
import {
  CommandDialog, CommandEmpty, CommandGroup, CommandInput, CommandItem,
  CommandList, CommandSeparator, CommandShortcut,
} from "./ui/command";

const publicNav = [
  { path: "/search", label: "Search hosts", icon: Search },
  { path: "/cves", label: "CVE catalog", icon: ShieldAlert },
];

const operatorNav = [
  { path: "/ops", label: "System overview", icon: DashboardIcon },
  { path: "/onboarding", label: "Add a domain", icon: Radar },
  { path: "/search", label: "Search hosts", icon: Search },
  { path: "/cves", label: "CVE catalog", icon: ShieldAlert },
  { path: "/findings", label: "Findings", icon: ShieldAlert },
  { path: "/alerts", label: "Alerts", icon: Bell },
  { path: "/intel", label: "Intel feed", icon: Rss },
  { path: "/ops/orchestrator", label: "Orchestrator · cross-framework findings", icon: Workflow },
  { path: "/ops/frameworks", label: "Offensive frameworks", icon: Crosshair },
  { path: "/ops/feed", label: "Change feed", icon: History },
  { path: "/ops/settings", label: "Settings", icon: Settings },
];

const hunts = [
  { q: "vuln:true cve.severity:critical", label: "Critical vulnerable services" },
  { q: "cve.kev:true", label: "Known exploited CVEs" },
  { q: "port:443 has:cert tls.expired:true", label: "Expired TLS certificates" },
  { q: "port:22 product:OpenSSH", label: "Exposed OpenSSH" },
  { q: "vuln:true cve.epss:>0.5", label: "High EPSS exposure" },
  { q: "last_seen:>24h", label: "Seen in the last 24 hours" },
];

export function CommandPalette({ open, onOpenChange, mode = "public" }: { open: boolean; onOpenChange: (v: boolean) => void; mode?: "public" | "operator" }) {
  const navigate = useNavigate();
  const nav = mode === "operator" ? operatorNav : publicNav;
  const go = (path: string) => { onOpenChange(false); navigate(path); };
  const hunt = (q: string) => { onOpenChange(false); navigate(`/search?q=${encodeURIComponent(q)}`); };
  return (
    <CommandDialog open={open} onOpenChange={onOpenChange}>
      <CommandInput placeholder="Jump to a section or run a hunt…" />
      <CommandList>
        <CommandEmpty>No results.</CommandEmpty>
        <CommandGroup heading="Navigate">
          {nav.map((n) => (
            <CommandItem key={n.path} value={`${n.label} ${n.path}`} onSelect={() => go(n.path)}>
              <n.icon className="size-3.5 text-muted" />
              <span>{n.label}</span>
              <CommandShortcut>{n.path === "/" ? "dashboard" : n.path.replace("/ops", "ops").replace(/^\//, "")}</CommandShortcut>
            </CommandItem>
          ))}
        </CommandGroup>
        <CommandSeparator />
        <CommandGroup heading="Hunt">
          {hunts.map((h) => (
            <CommandItem key={h.q} value={`${h.label} ${h.q}`} onSelect={() => hunt(h.q)}>
              <ShieldAlert className="size-3.5 text-muted" />
              <span>{h.label}</span>
              <CommandShortcut className="max-w-[210px] truncate normal-case tracking-normal">{h.q}</CommandShortcut>
            </CommandItem>
          ))}
        </CommandGroup>
        <CommandSeparator />
        <CommandGroup heading="Actions">
          <CommandItem value="add domain" onSelect={() => go("/onboarding")}>
            <Radar className="size-3.5 text-muted" /><span>Add domain</span><CommandShortcut>domain</CommandShortcut>
          </CommandItem>
        </CommandGroup>
      </CommandList>
    </CommandDialog>
  );
}
