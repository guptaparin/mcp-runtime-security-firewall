"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import type { WireEvent } from "./types";

const HEADERS = { "x-mcpfw-console": "1" };
const KEEP = 500;

export async function api<T>(path: string, method = "GET", body?: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/api/fw/${path}`, {
      method,
      headers: body === undefined ? HEADERS : { ...HEADERS, "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new Error("The console server is not responding.");
  }
  const data = await response.json().catch(() => null);
  if (!response.ok || data === null) throw new Error(data?.error ?? `Request failed (${response.status})`);
  return data as T;
}

/** Poll an endpoint. On failure the old data is dropped, so nothing stale looks current. */
export function usePoll<T>(path: string, everyMs = 2000) {
  const [state, setState] = useState<{ data: T | null; error: string }>({ data: null, error: "" });
  const latest = useRef(0);
  const refresh = useCallback(async () => {
    const ticket = ++latest.current;
    try {
      const data = await api<T>(path);
      if (ticket === latest.current) setState({ data, error: "" });
    } catch (e) {
      if (ticket === latest.current) setState({ data: null, error: (e as Error).message });
    }
  }, [path]);
  useEffect(() => {
    const first = setTimeout(refresh, 0);
    const timer = setInterval(refresh, everyMs);
    return () => {
      clearTimeout(first);
      clearInterval(timer);
    };
  }, [refresh, everyMs]);
  return { ...state, refresh };
}

/** The daemon's event stream. Read with fetch because EventSource cannot send our header. */
export function useWireStream() {
  const [events, setEvents] = useState<WireEvent[]>([]);
  const [state, setState] = useState<{ live: boolean; error: string }>({ live: false, error: "" });

  useEffect(() => {
    const abort = new AbortController();
    let last = 0;
    let newest = 0; // timestamp, to notice a restarted daemon reusing ids

    async function read() {
      const response = await fetch(`/api/fw/events/stream?after=${last}`, { headers: HEADERS, signal: abort.signal });
      if (!response.ok || !response.body) {
        const data = await response.json().catch(() => null);
        throw new Error(data?.error ?? `Stream failed (${response.status})`);
      }
      setState({ live: true, error: "" });
      const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
      let buffer = "";
      for (;;) {
        const { value, done } = await reader.read();
        if (done) throw new Error("The daemon closed the event stream.");
        buffer += value;
        const blocks = buffer.split("\n\n");
        buffer = blocks.pop() ?? "";
        const fresh: WireEvent[] = [];
        for (const block of blocks) {
          const data = block.split("\n").find((l) => l.startsWith("data: "));
          if (data) fresh.push(JSON.parse(data.slice(6)));
        }
        if (!fresh.length) continue;
        const restarted = fresh[0].id <= last && fresh[0].ts > newest;
        last = fresh[fresh.length - 1].id;
        newest = fresh[fresh.length - 1].ts;
        setEvents((old) => [...(restarted ? [] : old), ...fresh].slice(-KEEP));
      }
    }

    async function connect() {
      while (!abort.signal.aborted) {
        try {
          await read();
        } catch (e) {
          if (abort.signal.aborted) return;
          setState({ live: false, error: (e as Error).message });
          await new Promise((r) => setTimeout(r, 2000));
        }
      }
    }
    void connect();
    return () => abort.abort();
  }, []);

  return { events, ...state };
}
