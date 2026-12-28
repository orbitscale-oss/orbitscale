import { Component, type ErrorInfo, type ReactNode } from "react";
import { AlertTriangle, RefreshCw } from "lucide-react";
import { OrbitscaleMark } from "./brand";
import { Button } from "./ui/button";

type State = { error: Error | null };

/**
 * Top-level safety net. The API can return unexpected partial data while the
 * exposure backend rolls out; a render failure should never leave a blank page.
 */
export class ErrorBoundary extends Component<{ children: ReactNode }, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    // eslint-disable-next-line no-console
    console.error("ui render error", error, info.componentStack);
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="flex min-h-screen flex-col items-center justify-center gap-4 bg-background px-6" role="alert">
        <OrbitscaleMark className="size-9 text-muted" />
        <div className="w-full max-w-md border border-border bg-panel p-5">
          <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-[0.14em] text-critical">
            <AlertTriangle className="size-3.5" /> ui error
          </div>
          <p className="mt-2 text-[12px] leading-relaxed text-muted">
            This view could not render. The API response may be incomplete. Your data was not changed.
          </p>
          <pre className="mt-3 max-h-32 overflow-auto whitespace-pre-wrap break-all rounded-[8px] border border-border bg-panel-2 p-2 font-mono text-[10px] text-muted-2">
            {this.state.error.message}
          </pre>
          <div className="mt-4 flex gap-2">
            <Button onClick={() => window.location.reload()}><RefreshCw /> reload</Button>
            <Button variant="ghost" onClick={() => { window.location.href = "/ui/"; }}>dashboard</Button>
          </div>
        </div>
      </div>
    );
  }
}
