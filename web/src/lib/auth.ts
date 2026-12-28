import { createContext, createElement, useCallback, useContext, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, clearApiKey, getActiveOrgID, onActiveOrgChange, setActiveOrgID } from "./api";
import type { Org } from "./types";

export const SESSION_KEY = ["session"] as const;

export function useSession() {
  return useQuery({
    queryKey: SESSION_KEY,
    queryFn: () => api.session(),
    retry: false,
    staleTime: 60_000,
    refetchInterval: (query) => (query.state.data ? 120_000 : false),
    refetchOnWindowFocus: true,
  });
}

type ActiveOrgContextValue = {
  org?: Org;
  orgs: Org[];
  activeOrgId: string;
  ready: boolean;
  setActiveOrg: (orgID: string) => void;
};

const ActiveOrgContext = createContext<ActiveOrgContextValue | null>(null);

/**
 * ActiveOrgProvider keeps the selected workspace in React state, persists it in
 * localStorage, and invalidates org-scoped queries after a switch. API requests
 * read the same persisted value and send X-Orbitscale-Org.
 */
export function ActiveOrgProvider({ children }: { children: ReactNode }) {
  const session = useSession();
  const queryClient = useQueryClient();
  const [selected, setSelected] = useState(() => getActiveOrgID());
  const [synced, setSynced] = useState(false);
  const orgs = session.data?.orgs ?? [];
  const org = useMemo(() => {
    if (!session.data) return undefined;
    const stored = selected || getActiveOrgID();
    return orgs.find((candidate) => candidate.id === stored) ?? session.data.org ?? orgs[0];
  }, [orgs, selected, session.data]);

  useEffect(() => {
    if (!session.data) {
      if (!session.isLoading) setSynced(true);
      return;
    }
    const id = org?.id ?? "";
    if (id !== getActiveOrgID()) setActiveOrgID(id);
    if (id !== selected) setSelected(id);
    setSynced(true);
  }, [org?.id, selected, session.data, session.isLoading]);

  useEffect(() => onActiveOrgChange(() => setSelected(getActiveOrgID())), []);

  const setActiveOrg = useCallback((orgID: string) => {
    setActiveOrgID(orgID);
    setSelected(orgID);
    queryClient.invalidateQueries({
      predicate: (query) => query.queryKey[0] !== SESSION_KEY[0],
    });
  }, [queryClient]);

  const value = useMemo<ActiveOrgContextValue>(() => ({
    org,
    orgs,
    activeOrgId: org?.id ?? "",
    ready: !session.isLoading && synced,
    setActiveOrg,
  }), [org, orgs, session.isLoading, setActiveOrg, synced]);

  return createElement(ActiveOrgContext.Provider, { value }, children);
}

export function useActiveOrg(): ActiveOrgContextValue {
  const context = useContext(ActiveOrgContext);
  if (!context) {
    throw new Error("useActiveOrg must be used inside ActiveOrgProvider");
  }
  return context;
}

export function useSignOut() {
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  return useCallback(() => {
    clearApiKey();
    setActiveOrgID("");
    queryClient.clear();
    navigate("/login", { replace: true });
  }, [navigate, queryClient]);
}
