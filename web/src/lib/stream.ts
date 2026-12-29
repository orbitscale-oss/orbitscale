import { useEffect, useRef, useState } from "react";
import { clearApiKey, getActiveOrgID, getApiKey, onActiveOrgChange } from "./api";

type SnapshotHandler = (data: unknown, event: string) => void;

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

/** Subscribe to an authenticated, tenant-scoped SSE snapshot feed. */
export function useLiveStream(path: string | null, onSnapshot: SnapshotHandler, enabled = true) {
  const [connected, setConnected] = useState(false);
  const [orgID, setOrgID] = useState(() => getActiveOrgID());
  const handlerRef = useRef(onSnapshot);
  handlerRef.current = onSnapshot;

  useEffect(() => onActiveOrgChange(() => setOrgID(getActiveOrgID())), []);

  useEffect(() => {
    if (!enabled || !path) {
      setConnected(false);
      return;
    }
    const controller = new AbortController();
    let stopped = false;
    let retryMS = 1000;
    let retryTimer: number | undefined;

    const connect = async () => {
      while (!stopped) {
        try {
          const headers = new Headers({ Accept: "text/event-stream" });
          const apiKey = getApiKey();
          if (apiKey) headers.set("Authorization", `Bearer ${apiKey}`);
          const activeOrg = orgID || getActiveOrgID();
          if (activeOrg) headers.set("X-Orbitscale-Org", activeOrg);
          const response = await fetch(path, {
            headers,
            credentials: "same-origin",
            signal: controller.signal,
          });
          if (response.status === 401 || response.status === 403 || response.status === 404) {
            if (response.status === 401 && getApiKey()) clearApiKey();
            stopped = true;
            setConnected(false);
            return;
          }
          if (!response.ok || !response.body) throw new Error(`stream HTTP ${response.status}`);
          setConnected(true);
          retryMS = 1000;
          const reader = response.body.getReader();
          const decoder = new TextDecoder();
          let buffer = "";
          while (!stopped) {
            const { value, done } = await reader.read();
            if (done) break;
            buffer = (buffer + decoder.decode(value, { stream: true })).replaceAll("\r\n", "\n");
            let boundary = buffer.indexOf("\n\n");
            while (boundary >= 0) {
              const frame = buffer.slice(0, boundary);
              buffer = buffer.slice(boundary + 2);
              boundary = buffer.indexOf("\n\n");
              let event = "message";
              const dataLines: string[] = [];
              for (const line of frame.split("\n")) {
                if (line.startsWith(":")) continue;
                if (line.startsWith("event:")) event = line.slice(6).trim();
                else if (line.startsWith("data:")) dataLines.push(line.slice(5).trim());
              }
              if (event === "end") {
                stopped = true;
                controller.abort();
                break;
              }
              if (event === "error" || dataLines.length === 0) continue;
              try {
                const payload: unknown = JSON.parse(dataLines.join("\n"));
                if (isRecord(payload)) {
                  const eventName = typeof payload.event === "string" ? payload.event : event;
                  handlerRef.current(payload.data, eventName);
                }
              } catch {
                // Ignore malformed frames; the next snapshot will recover.
              }
            }
          }
          if (stopped) return;
        } catch {
          if (stopped || controller.signal.aborted) return;
        }
        setConnected(false);
        await new Promise<void>((resolve) => {
          retryTimer = window.setTimeout(() => {
            retryTimer = undefined;
            resolve();
          }, retryMS);
        });
        retryMS = Math.min(retryMS * 2, 15000);
      }
    };
    void connect();
    return () => {
      stopped = true;
      if (retryTimer !== undefined) window.clearTimeout(retryTimer);
      controller.abort();
      setConnected(false);
    };
  }, [path, enabled, orgID]);

  return connected;
}
