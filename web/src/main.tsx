import React from "react";
import ReactDOM from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Toaster } from "sonner";
import "./fonts.css";
import "./index.css";
import App from "./App";
import { ErrorBoundary } from "./components/error-boundary";
import { ActiveOrgProvider } from "./lib/auth";


const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 0,
      staleTime: 30_000,
      gcTime: 5 * 60_000,
      refetchOnWindowFocus: false,
      refetchOnReconnect: false,
    },
  },
});

const rootElement = document.getElementById("root");
if (!rootElement) throw new Error("Root element not found");

ReactDOM.createRoot(rootElement).render(
  <React.StrictMode>
    <QueryClientProvider client={queryClient}>
      <ActiveOrgProvider>
        <ErrorBoundary>
          <App />
        </ErrorBoundary>
      </ActiveOrgProvider>
      <Toaster
        theme="dark"
        position="bottom-right"
        toastOptions={{
          style: {
            background: "#121216",
            border: "1px solid rgba(255,255,255,0.1)",
            color: "#f4f4f5",
            fontFamily: "Inter Variable, system-ui, sans-serif",
            fontSize: "12.5px",
            borderRadius: "12px",
            boxShadow: "0 16px 40px rgba(0,0,0,0.14)",
          },
        }}
      />
    </QueryClientProvider>
  </React.StrictMode>,
);
