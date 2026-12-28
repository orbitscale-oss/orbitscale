import { lazy, Suspense, useEffect, useMemo, useState, type ComponentType } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import {
  Bell, Check, ChevronDown, Crosshair, History, KeyRound, LogOut, PanelLeft, Radar, Rss, Search,
  Settings, ShieldAlert, Workflow,
} from "lucide-react";
import { useActiveOrg, useSignOut } from "@/lib/auth";
import { cn } from "@/lib/utils";
import { OrbitscaleMark, Wordmark } from "./brand";
import { DashboardIcon } from "./icons/dashboard";
import { Button } from "./ui/button";
import { Sheet, SheetContent, SheetTitle } from "./ui/sheet";
import { ActivityBar } from "./activity-bar";

const CommandPalette = lazy(() => import("./command-palette").then((m) => ({ default: m.CommandPalette })));

function RouteFallback() {
  return (
    <div className="flex min-h-[45vh] items-center justify-center" role="status" aria-live="polite">
      <div className="font-mono text-[10px] uppercase tracking-[0.16em] text-muted-2">loading page</div>
    </div>
  );
}

type NavItem = {
  path: string;
  label: string;
  icon: ComponentType<{ className?: string }>;
  section: string;
  end?: boolean;
};

const navItems: NavItem[] = [
  { path: "/ops", label: "System overview", icon: DashboardIcon, section: "control plane", end: true },
  { path: "/onboarding", label: "Add domain", icon: Radar, section: "control plane" },
  { path: "/search", label: "Search", icon: Search, section: "control plane" },
  { path: "/cves", label: "CVE catalog", icon: Crosshair, section: "exposure" },
  { path: "/findings", label: "Findings", icon: ShieldAlert, section: "exposure" },
  { path: "/alerts", label: "Alerts", icon: Bell, section: "exposure" },
  { path: "/intel", label: "Intel feed", icon: Rss, section: "exposure" },
  { path: "/ops/orchestrator", label: "Orchestrator", icon: Workflow, section: "governance" },
  { path: "/ops/frameworks", label: "Frameworks", icon: Crosshair, section: "governance" },
  { path: "/ops/feed", label: "Feed", icon: History, section: "operations" },
  { path: "/ops/settings", label: "Settings", icon: Settings, section: "workspace" },
];

function RailItems() {
  return (
    <nav className="flex flex-1 flex-col items-center gap-1 overflow-y-auto py-3" aria-label="Primary">
      {navItems.map((item) => (
        <NavLink
          key={item.path}
          to={item.path}
          end={item.end}
          title={item.label}
          aria-label={item.label}
          className={({ isActive }) => cn(
            "console-rail-icon flex size-9 items-center justify-center transition-colors duration-150",
            isActive ? "bg-[#1c1d24] text-foreground shadow-[0_1px_0_rgba(255,255,255,0.04)_inset]" : "text-muted-2 hover:bg-panel-2 hover:text-foreground",
          )}
        >
          <item.icon className="size-[17px]" />
        </NavLink>
      ))}
    </nav>
  );
}

function NavItems({ onNavigate }: { onNavigate?: () => void }) {
  const location = useLocation();
  const isActive = (n: NavItem) => location.pathname === n.path
    || (n.end !== true && location.pathname.startsWith(n.path + "/"))
    || (n.path === "/ops/frameworks" && location.pathname.startsWith("/ops/artex"))
    || (n.path === "/ops/frameworks" && location.pathname.startsWith("/ops/frameworks") && !location.pathname.startsWith("/ops/orchestrator"));

  return (
    <>
      {navItems.map((n, index) => (
        <div key={n.path}>
          {navItems[index - 1]?.section !== n.section && (
            <div className="px-4 pb-1.5 pt-4 text-[10px] font-medium uppercase tracking-[0.1em] text-muted-2">{n.section}</div>
          )}
          <NavLink
            to={n.path}
            end={n.end ?? n.path === "/ops"}
            onClick={onNavigate}
            className={cn(
              "group mx-2 flex h-9 items-center gap-2.5 rounded-[10px] px-3 text-[12.5px] font-medium transition-colors duration-150",
              isActive(n)
                ? "bg-[#1c1d24] text-foreground shadow-[0_1px_0_rgba(255,255,255,0.04)_inset]"
                : "text-muted hover:bg-panel-2 hover:text-foreground",
            )}
          >
            <n.icon className="size-4 shrink-0 opacity-80" />
            <span>{n.label}</span>
          </NavLink>
        </div>
      ))}
    </>
  );
}

function usePageTitle(pathname: string) {
  return useMemo(() => {
    if (pathname === "/dashboard" || pathname === "/") return "Dashboard";
    if (pathname.startsWith("/onboarding")) return "Add domain";
    if (pathname.startsWith("/search")) return "Search";
    if (pathname.startsWith("/findings")) return "Findings";
    if (pathname.startsWith("/alerts")) return "Alerts";
    if (pathname.startsWith("/intel/")) return "Intel";
    if (pathname.startsWith("/intel")) return "Intel feed";
    if (pathname.startsWith("/cves/")) return "CVE";
    if (pathname.startsWith("/cves")) return "CVE catalog";
    if (pathname.startsWith("/host")) return "Host";
    if (pathname.startsWith("/ops/orchestrator")) return "Orchestrator";
    if (pathname.startsWith("/ops/frameworks") || pathname.startsWith("/ops/artex")) return "Frameworks";
    if (pathname.startsWith("/ops/feed")) return "Change feed";
    if (pathname.startsWith("/ops/settings")) return "System Settings";
    if (pathname.startsWith("/ops")) return "System overview";
    return "Workspace";
  }, [pathname]);
}

export function AppShell() {
  const [cmdOpen, setCmdOpen] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [navOpen, setNavOpen] = useState(false);
  const [accountOpen, setAccountOpen] = useState(false);
  const location = useLocation();
  const navigate = useNavigate();
  const { org, orgs, activeOrgId, setActiveOrg } = useActiveOrg();
  const signOut = useSignOut();
  const title = usePageTitle(location.pathname);

  useEffect(() => {
    document.title = `${title} · Orbitscale`;
  }, [title]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCmdOpen((v) => !v);
      }
      if (e.key === "/" && !cmdOpen) {
        const el = document.activeElement;
        const typing = el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement || el instanceof HTMLSelectElement;
        if (!typing) {
          e.preventDefault();
          navigate("/search");
          setTimeout(() => document.querySelector<HTMLInputElement>("[data-search-input]")?.focus(), 60);
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [cmdOpen, navigate]);

  return (
    <div className="console-shell flex min-h-screen bg-background">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-50 focus:bg-foreground focus:px-3 focus:py-1.5 focus:font-mono focus:text-[11px] focus:text-background">
        skip to content
      </a>
      <aside className={cn("fixed bottom-0 left-0 top-14 z-30 hidden w-14 flex-col border-r border-border bg-background md:flex", navOpen && "md:hidden")}>
        <RailItems />
        <div className="py-2">
          <button type="button" onClick={() => void signOut()} title="Sign out" aria-label="Sign out" className="console-rail-icon mx-auto flex size-9 items-center justify-center text-muted-2 transition-colors hover:bg-panel-2 hover:text-foreground"><LogOut className="size-[17px]" /></button>
        </div>
      </aside>

      {navOpen && (
        <aside className="fixed bottom-0 left-0 top-14 z-30 hidden w-[220px] border-r border-border bg-panel shadow-xl md:flex md:flex-col">
          <nav className="flex-1 overflow-y-auto py-1" aria-label="Expanded navigation"><NavItems /></nav>
          <button type="button" onClick={() => void signOut()} className="flex w-full items-center gap-2 border-t border-border px-4 py-3 text-[11.5px] text-muted-2 hover:bg-panel-2 hover:text-foreground">
            <LogOut className="size-3" /> sign out
          </button>
        </aside>
      )}

      <div className={cn("flex min-h-screen w-full flex-col pt-14", navOpen ? "md:pl-[224px]" : "md:pl-14")}>
        <div className="fixed left-0 top-0 z-50 flex h-14 w-12 items-center justify-center sm:w-14">
          <OrbitscaleMark className="size-7" />
        </div>
        <header className="app-header fixed inset-x-0 top-0 z-40 flex h-14 items-center gap-2 border-b border-border bg-background/85 py-0 pl-12 pr-3 backdrop-blur-xl sm:gap-3 sm:pl-16 sm:pr-6">
          {navOpen && <span className="hidden font-mono text-[10px] font-semibold tracking-[0.16em] text-foreground md:inline">ORBITSCALE</span>}
          <Button variant="ghost" size="icon-sm" className="hidden md:inline-flex" onClick={() => setNavOpen((v) => !v)} aria-label={navOpen ? "Collapse navigation" : "Expand navigation"}>
            <PanelLeft />
          </Button>
          <Button variant="ghost" size="icon-sm" className="md:hidden" onClick={() => setMobileOpen(true)} aria-label="Open navigation">
            <PanelLeft />
          </Button>
          <div className="flex min-w-0 flex-1 items-center gap-2 text-[13px]">
            <span className="hidden truncate text-muted-2 sm:inline">{org?.name || "orbitscale"}</span>
            <span className="hidden text-muted-2 sm:inline">/</span>
            <span className="truncate font-semibold tracking-[-0.01em] text-foreground">{title}</span>
          </div>
          <button
            type="button"
            onClick={() => setCmdOpen(true)}
            className="ml-auto hidden h-9 items-center gap-2 rounded-[10px] border border-border bg-background px-3.5 text-[12.5px] text-muted transition-colors duration-150 shadow-[0_1px_2px_rgba(9,9,11,0.05)] hover:border-border-strong hover:bg-panel sm:flex"
          >
            <Search className="size-3" /> jump / hunt
            <kbd className="ml-2 rounded-[5px] border border-border bg-panel-2 px-1.5 py-0.5 font-mono text-[9px] font-medium text-muted">⌘K</kbd>
          </button>
          <Button variant="ghost" size="icon-sm" className="ml-auto sm:hidden" onClick={() => setCmdOpen(true)} aria-label="Open command palette"><Search /></Button>

          <div className="relative ml-auto flex items-center gap-2 sm:ml-0">
            <div className="relative">
              {accountOpen && (
                <button
                  type="button"
                  aria-hidden="true"
                  tabIndex={-1}
                  onClick={() => setAccountOpen(false)}
                  className="fixed inset-0 z-30 cursor-default bg-transparent"
                />
              )}
              <button
                type="button"
                onClick={() => setAccountOpen((v) => !v)}
                aria-expanded={accountOpen}
                aria-haspopup="menu"
                className="flex h-9 max-w-[220px] items-center gap-2 rounded-[10px] border border-border bg-background pl-2.5 pr-6 text-left transition-colors duration-150 shadow-[0_1px_2px_rgba(9,9,11,0.05)] hover:border-border-strong hover:bg-panel"
              >
                <span className="flex size-6 items-center justify-center rounded-[8px] border border-border bg-primary-soft text-[#0b70d5]">
                  <KeyRound className="size-3 text-muted" />
                </span>
                <span className="hidden min-w-0 sm:block">
                  <span className="block truncate text-[11.5px] font-medium text-foreground">API key</span>
                  <span className="block truncate text-[10px] text-muted-2">{org?.name || "workspace"}</span>
                </span>
                <ChevronDown className="ml-1 mr-0.5 size-3 shrink-0 text-muted-2" />
              </button>
              {accountOpen && (
                <div role="menu" className="absolute right-0 top-10 z-40 w-56 rounded-[12px] border border-border bg-panel p-1.5 shadow-[0_16px_40px_rgba(0,0,0,0.5)]">
                  <div className="px-2.5 pb-2 pt-1.5">
                    <div className="truncate text-[12px] font-medium text-foreground">API key</div>
                    <div className="truncate text-[10.5px] text-muted-2">{org?.name || "no workspace"}</div>
                  </div>
                  {orgs.length > 1 && (
                    <div role="group" aria-label="Switch workspace" className="p-1">
                      <div className="px-1.5 pb-1 pt-1 text-[10px] font-medium uppercase tracking-[0.08em] text-muted-2">workspace</div>
                      {orgs.map((candidate) => (
                        <button
                          key={candidate.id}
                          role="menuitemradio"
                          type="button"
                          aria-checked={candidate.id === activeOrgId}
                          onClick={() => { setActiveOrg(candidate.id); setAccountOpen(false); }}
                          className="flex w-full items-center gap-2 rounded-[8px] px-2.5 py-1.5 text-left text-[12px] text-muted hover:bg-panel-2 hover:text-foreground"
                        >
                          <span className="min-w-0 flex-1 truncate">{candidate.name}</span>
                          {candidate.id === activeOrgId && <Check className="size-3 text-foreground" />}
                        </button>
                      ))}
                    </div>
                  )}
                  <button role="menuitem" type="button" onClick={() => { setAccountOpen(false); navigate("/onboarding"); }} className="flex w-full items-center gap-2 rounded-[8px] px-2.5 py-2 text-left text-[12px] text-muted hover:bg-panel-2 hover:text-foreground">
                    <Radar className="size-3.5" /> add domain
                  </button>
                  <button role="menuitem" type="button" onClick={() => { setAccountOpen(false); navigate("/ops/settings"); }} className="flex w-full items-center gap-2 rounded-[8px] px-2.5 py-2 text-left text-[12px] text-muted hover:bg-panel-2 hover:text-foreground">
                    <Settings className="size-3.5" /> settings
                  </button>
                  <button role="menuitem" type="button" onClick={() => { setAccountOpen(false); void signOut(); }} className="flex w-full items-center gap-2 px-2.5 py-2 text-left font-mono text-[10px] text-muted hover:bg-panel-2 hover:text-foreground">
                    <LogOut className="size-3.5" /> sign out
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>
        <ActivityBar />
        <main id="main" className="flex-1 bg-background px-4 py-6 sm:px-7 sm:py-8 lg:px-9">
          <div className="mx-auto w-full max-w-[1500px]">
            <Suspense fallback={<RouteFallback />}><Outlet /></Suspense>
          </div>
        </main>
      </div>

      <Sheet open={mobileOpen} onOpenChange={setMobileOpen}>
        <SheetContent className="w-[250px] border-r border-l-0 bg-panel p-0 sm:max-w-[250px]">
          <SheetTitle className="sr-only">Navigation</SheetTitle>
          <div className="flex h-14 shrink-0 items-center border-b border-border px-4"><Wordmark /></div>
          <nav aria-label="Mobile primary" className="flex-1 overflow-y-auto py-1"><NavItems onNavigate={() => setMobileOpen(false)} /></nav>
          <button type="button" onClick={() => void signOut()} className="flex w-full shrink-0 items-center gap-2 border-t border-border px-4 py-3 text-[11.5px] text-muted-2 hover:bg-panel-2 hover:text-foreground">
            <LogOut className="size-3" /> sign out
          </button>
        </SheetContent>
      </Sheet>
      {cmdOpen && (
        <Suspense fallback={null}>
          <CommandPalette open={cmdOpen} onOpenChange={setCmdOpen} mode="operator" />
        </Suspense>
      )}
    </div>
  );
}
