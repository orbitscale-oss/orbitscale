import { lazy, Suspense, useEffect, useState } from "react";
import { BrowserRouter, Navigate, Outlet, Route, Routes, useLocation } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import { ApiError, clearApiKey, getApiKey, onUnauthorized } from "@/lib/api";
import { useActiveOrg, useSession } from "@/lib/auth";
import { OrbitscaleMark } from "@/components/brand";

const AppShell = lazy(() => import("@/components/app-shell").then((m) => ({ default: m.AppShell })));
const Login = lazy(() => import("@/pages/login").then((m) => ({ default: m.Login })));
const LandingPage = lazy(() => import("@/pages/landing").then((m) => ({ default: m.LandingPage })));
const OnboardingPage = lazy(() => import("@/pages/onboarding").then((m) => ({ default: m.OnboardingPage })));
const Overview = lazy(() => import("@/pages/overview").then((m) => ({ default: m.Overview })));
const SearchPage = lazy(() => import("@/pages/search").then((m) => ({ default: m.SearchPage })));
const FindingsPage = lazy(() => import("@/pages/findings").then((m) => ({ default: m.FindingsPage })));
const ExposureFindingDetailPage = lazy(() => import("@/pages/findings").then((m) => ({ default: m.ExposureFindingDetailPage })));
const AlertsPage = lazy(() => import("@/pages/alerts").then((m) => ({ default: m.AlertsPage })));
const IntelPage = lazy(() => import("@/pages/intel").then((m) => ({ default: m.IntelPage })));
const IntelDetailPage = lazy(() => import("@/pages/intel-detail").then((m) => ({ default: m.IntelDetailPage })));
const FeedPage = lazy(() => import("@/pages/feed").then((m) => ({ default: m.FeedPage })));
const CVEsPage = lazy(() => import("@/pages/cves").then((m) => ({ default: m.CVEsPage })));
const CVEPage = lazy(() => import("@/pages/cve").then((m) => ({ default: m.CVEPage })));
const HostPage = lazy(() => import("@/pages/host").then((m) => ({ default: m.HostPage })));
const SettingsPage = lazy(() => import("@/pages/settings").then((m) => ({ default: m.SettingsPage })));
const ArtexPage = lazy(() => import("@/pages/artex").then((m) => ({ default: m.ArtexPage })));
const FrameworkTaskPage = lazy(() => import("@/pages/framework-task").then((m) => ({ default: m.FrameworkTaskPage })));
const FrameworkFindingPage = lazy(() => import("@/pages/framework-finding").then((m) => ({ default: m.FrameworkFindingPage })));
const FrameworksPage = lazy(() => import("@/pages/frameworks").then((m) => ({ default: m.FrameworksPage })));
const OrchestratorPage = lazy(() => import("@/pages/orchestrator").then((m) => ({ default: m.OrchestratorPage })));
const OrchestratorValidatePage = lazy(() => import("@/pages/orchestrator-validate").then((m) => ({ default: m.OrchestratorValidatePage })));
const OrchestratorOrchestratePage = lazy(() => import("@/pages/orchestrator-orchestrate").then((m) => ({ default: m.OrchestratorOrchestratePage })));
const OrchestratorChainsPage = lazy(() => import("@/pages/orchestrator-chains").then((m) => ({ default: m.OrchestratorChainsPage })));
const OrchestratorRunPage = lazy(() => import("@/pages/orchestrator-run").then((m) => ({ default: m.OrchestratorRunPage })));
const OrchestratorFindingPage = lazy(() => import("@/pages/orchestrator-finding").then((m) => ({ default: m.OrchestratorFindingPage })));
const PentagiPage = lazy(() => import("@/pages/pentagi").then((m) => ({ default: m.PentagiPage })));
const PentagiTaskPage = lazy(() => import("@/pages/pentagi-task").then((m) => ({ default: m.PentagiTaskPage })));
const PentagiReportPage = lazy(() => import("@/pages/pentagi-report").then((m) => ({ default: m.PentagiReportPage })));
const StrixPage = lazy(() => import("@/pages/strix").then((m) => ({ default: m.StrixPage })));
const StrixTaskPage = lazy(() => import("@/pages/strix-task").then((m) => ({ default: m.StrixTaskPage })));
const ShannonPage = lazy(() => import("@/pages/shannon").then((m) => ({ default: m.ShannonPage })));
const DeepsecPage = lazy(() => import("@/pages/deepsec").then((m) => ({ default: m.DeepsecPage })));
const DeepsecTaskPage = lazy(() => import("@/pages/deepsec-task").then((m) => ({ default: m.DeepsecTaskPage })));
const DeepauditPage = lazy(() => import("@/pages/deepaudit").then((m) => ({ default: m.DeepauditPage })));
const DeepauditTaskPage = lazy(() => import("@/pages/deepaudit-task").then((m) => ({ default: m.DeepauditTaskPage })));
const MetisPage = lazy(() => import("@/pages/metis").then((m) => ({ default: m.MetisPage })));
const MetisTaskPage = lazy(() => import("@/pages/metis-task").then((m) => ({ default: m.MetisTaskPage })));
const OrbverifyPage = lazy(() => import("@/pages/orbverify").then((m) => ({ default: m.OrbverifyPage })));
const OrbverifyTaskPage = lazy(() => import("@/pages/orbverify-task").then((m) => ({ default: m.OrbverifyTaskPage })));
const OrbverifyFindingPage = lazy(() => import("@/pages/orbverify-finding").then((m) => ({ default: m.OrbverifyFindingPage })));
const ShannonTaskPage = lazy(() => import("@/pages/shannon-task").then((m) => ({ default: m.ShannonTaskPage })));
const CairnPage = lazy(() => import("@/pages/cairn").then((m) => ({ default: m.CairnPage })));
const CairnTaskPage = lazy(() => import("@/pages/cairn-task").then((m) => ({ default: m.CairnTaskPage })));
const CairnFindingPage = lazy(() => import("@/pages/cairn-finding").then((m) => ({ default: m.CairnFindingPage })));

function BootScreen() {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center gap-4 bg-background" role="status" aria-live="polite">
      <OrbitscaleMark className="size-9 text-muted" />
      <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-muted-2">loading session</div>
    </div>
  );
}

function LandingRoute() {
  return <LandingPage />;
}

function LoginRoute({ onApiKey }: { onApiKey: (key: string) => void }) {
  const session = useSession();
  const hasKey = Boolean(getApiKey());
  if (session.data || hasKey) return <Navigate to="/ops" replace />;
  if (session.isLoading) return <BootScreen />;
  return <Login onApiKey={onApiKey} />;
}

function ProtectedLayout() {
  const session = useSession();
  const { ready } = useActiveOrg();
  const location = useLocation();
  const hasKey = Boolean(getApiKey());
  const sessionRejected = !session.isLoading && hasKey && (
    (session.error instanceof ApiError && session.error.status === 401)
    || Boolean(session.data && !session.data.authenticated)
  );
  useEffect(() => {
    if (sessionRejected) clearApiKey();
  }, [sessionRejected]);
  // Wait for the session and org selection before rendering pages. Their data
  // queries must carry the same active-org header.
  if (session.isLoading || !ready) return <BootScreen />;
  if (sessionRejected || (!session.data && !hasKey)) {
    return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  }
  return <Outlet />;
}

export default function App() {
  const queryClient = useQueryClient();
  const [, setApiKeyState] = useState(() => getApiKey());

  useEffect(() => onUnauthorized(() => {
    setApiKeyState("");
    queryClient.clear();
  }), [queryClient]);

  const onConnect = (key: string) => {
    setApiKeyState(key);
    queryClient.clear();
  };

  const basename = typeof window !== "undefined" && window.location.pathname.startsWith("/ui") ? "/ui" : "/";
  return (
    <BrowserRouter basename={basename}>
      <Suspense fallback={<BootScreen />}>
      <Routes>
        <Route index element={<LandingRoute />} />
        <Route path="login" element={<LoginRoute onApiKey={onConnect} />} />
        <Route path="auth/verify" element={<LoginRoute onApiKey={onConnect} />} />
        <Route path="auth/callback" element={<LoginRoute onApiKey={onConnect} />} />
        <Route element={<ProtectedLayout />}>
          <Route element={<AppShell />}>
            <Route path="dashboard" element={<Navigate to="/ops" replace />} />
            <Route path="onboarding" element={<OnboardingPage />} />
            <Route path="search" element={<SearchPage />} />
            <Route path="findings" element={<FindingsPage />} />
            <Route path="findings/:id" element={<ExposureFindingDetailPage />} />
            <Route path="alerts" element={<AlertsPage />} />
            <Route path="intel" element={<IntelPage />} />
            <Route path="intel/:id" element={<IntelDetailPage />} />
            <Route path="cves" element={<CVEsPage />} />
            <Route path="cves/:id" element={<CVEPage />} />
            <Route path="host/:ip" element={<HostPage />} />

            <Route path="ops" element={<Overview />} />
            <Route path="ops/frameworks" element={<FrameworksPage />} />
            <Route path="ops/orchestrator" element={<OrchestratorPage />} />
            <Route path="ops/orchestrator/validate" element={<OrchestratorValidatePage />} />
            <Route path="ops/orchestrator/orchestrate" element={<OrchestratorOrchestratePage />} />
            <Route path="ops/orchestrator/chains" element={<OrchestratorChainsPage />} />
            <Route path="ops/orchestrator/findings/:id" element={<OrchestratorFindingPage />} />
            <Route path="ops/orchestrator/:runId" element={<OrchestratorRunPage />} />
            <Route path="ops/frameworks/cairn" element={<CairnPage />} />
            <Route path="ops/frameworks/cairn/:taskId" element={<CairnTaskPage />} />
            <Route path="ops/frameworks/cairn/:taskId/findings/:findingId" element={<CairnFindingPage />} />
            <Route path="ops/frameworks/pentagi" element={<PentagiPage />} />
            <Route path="ops/frameworks/pentagi/:taskId" element={<PentagiTaskPage />} />
            <Route path="ops/frameworks/pentagi/:taskId/report" element={<PentagiReportPage />} />
            <Route path="ops/frameworks/pentagi/:taskId/findings/:findingId" element={<FrameworkFindingPage framework="pentagi" />} />
            <Route path="ops/frameworks/strix" element={<StrixPage />} />
            <Route path="ops/frameworks/strix/:taskId" element={<StrixTaskPage />} />
            <Route path="ops/frameworks/strix/:taskId/findings/:findingId" element={<FrameworkFindingPage framework="strix" />} />
            <Route path="ops/frameworks/shannon" element={<ShannonPage />} />
            <Route path="ops/frameworks/deepsec" element={<DeepsecPage />} />
            <Route path="ops/frameworks/deepsec/:taskId" element={<DeepsecTaskPage />} />
            <Route path="ops/frameworks/deepsec/:taskId/findings/:findingId" element={<FrameworkFindingPage framework="deepsec" />} />
            <Route path="ops/frameworks/deepaudit" element={<DeepauditPage />} />
            <Route path="ops/frameworks/deepaudit/:taskId" element={<DeepauditTaskPage />} />
            <Route path="ops/frameworks/deepaudit/:taskId/findings/:findingId" element={<FrameworkFindingPage framework="deepaudit" />} />
            <Route path="ops/frameworks/metis" element={<MetisPage />} />
            <Route path="ops/frameworks/metis/:taskId" element={<MetisTaskPage />} />
            <Route path="ops/frameworks/metis/:taskId/findings/:findingId" element={<FrameworkFindingPage framework="metis" />} />
            <Route path="ops/frameworks/orbverify" element={<OrbverifyPage />} />
            <Route path="ops/frameworks/orbverify/:taskId" element={<OrbverifyTaskPage />} />
            <Route path="ops/frameworks/orbverify/:taskId/findings/:findingId" element={<OrbverifyFindingPage />} />
            <Route path="ops/frameworks/shannon/:taskId" element={<ShannonTaskPage />} />
            <Route path="ops/frameworks/shannon/:taskId/findings/:findingId" element={<FrameworkFindingPage framework="shannon" />} />
            <Route path="ops/artex" element={<ArtexPage />} />
            <Route path="ops/artex/:taskId" element={<FrameworkTaskPage />} />
            <Route path="ops/artex/:taskId/findings/:findingId" element={<FrameworkFindingPage framework="artex" />} />
            <Route path="ops/feed" element={<FeedPage />} />
            <Route path="ops/settings" element={<SettingsPage />} />
          </Route>
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
      </Suspense>
    </BrowserRouter>
  );
}
