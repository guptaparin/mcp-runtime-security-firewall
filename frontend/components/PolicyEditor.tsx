"use client";

import { useCallback, useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { PolicyDoc } from "@/lib/types";
import { Empty, Problem } from "./ui";

export function PolicyEditor() {
  const [doc, setDoc] = useState<PolicyDoc | null>(null);
  const [text, setText] = useState("");
  const [result, setResult] = useState<{ ok: boolean; message: string } | null>(null);
  const [checked, setChecked] = useState<string | null>(null); // the exact text that passed validation
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const fresh = await api<PolicyDoc>("policy");
      const clean = fresh.text.replace(/\r\n/g, "\n");
      setDoc(fresh);
      setText(clean);
      setChecked(null);
      setResult(fresh.error ? { ok: false, message: `The file on disk is invalid: ${fresh.error}` } : null);
    } catch (e) {
      setDoc(null);
      setResult({ ok: false, message: (e as Error).message });
    }
  }, []);

  useEffect(() => {
    const timer = setTimeout(load, 0);
    return () => clearTimeout(timer);
  }, [load]);

  async function validate() {
    setBusy(true);
    try {
      const check = await api<{ ok: boolean; error: string }>("policy/validate", "POST", { text });
      setChecked(check.ok ? text : null);
      setResult({ ok: check.ok, message: check.ok ? "Valid. You can save it." : check.error });
    } catch (e) {
      setResult({ ok: false, message: (e as Error).message });
    }
    setBusy(false);
  }

  async function save() {
    if (!doc) return;
    setBusy(true);
    try {
      await api("policy", "PUT", { text, base_digest: doc.digest });
      await load();
      setResult({ ok: true, message: "Saved. New rules apply to the next message." });
    } catch (e) {
      setResult({ ok: false, message: `Not saved: ${(e as Error).message}` });
    }
    setBusy(false);
  }

  if (!doc)
    return result ? (
      <>
        <Problem>{result.message}</Problem>
        <button className="btn m-4 self-start" onClick={load}>Try again</button>
      </>
    ) : (
      <Empty>Loading policy.</Empty>
    );

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex flex-wrap items-center gap-3 border-b border-rule px-4 py-2">
        <div className="min-w-0 flex-1">
          <p className="font-mono break-all">{doc.path}</p>
          <p className="text-dim">
            In force: <span className="font-mono">{doc.active_digest.slice(0, 16)}</span>. Changes to ml.variant and ml.threads need a daemon restart.
          </p>
        </div>
        <button className="btn" onClick={load} disabled={busy}>Reload from disk</button>
        <button className="btn" onClick={validate} disabled={busy}>Validate</button>
        <button className="btn" onClick={save} disabled={busy || checked !== text}>Save policy</button>
      </div>
      {result && (
        <p role="status" className={`border-b border-rule px-4 py-2 font-mono text-xs whitespace-pre-wrap ${result.ok ? "text-pass" : "text-block"}`}>
          {result.message}
        </p>
      )}
      <textarea
        aria-label="Policy YAML"
        spellCheck={false}
        value={text}
        onChange={(e) => {
          setText(e.target.value);
          setResult(null);
        }}
        className="min-h-[50dvh] flex-1 resize-none bg-ground p-4 font-mono text-xs leading-5"
      />
    </div>
  );
}
