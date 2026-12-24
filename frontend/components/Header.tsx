"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";
import { api, usePoll } from "@/lib/api";
import type { ChainReport, Status } from "@/lib/types";

const PAGES = [
  ["/", "Wire inspector"],
  ["/registry", "Policy and tools"],
  ["/playground", "Attack playground"],
  ["/lab", "Benchmark lab"],
] as const;

export function Header() {
  const here = usePathname();
  const { data: status, error } = usePoll<Status>("status");
  const [check, setCheck] = useState<{ report?: ChainReport; error?: string; at?: string } | "running" | null>(null);

  async function verify() {
    setCheck("running");
    const at = new Date().toLocaleTimeString();
    try {
      setCheck({ report: await api<ChainReport>("verify"), at });
    } catch (e) {
      setCheck({ error: (e as Error).message, at });
    }
  }

  return (
    <header className="border-b border-rule bg-panel">
      <div className="flex flex-wrap items-center gap-x-5 gap-y-1 px-4">
        <span className="font-mono font-semibold">mcpfw</span>
        <nav className="flex">
          {PAGES.map(([href, label]) => (
            <Link key={href} href={href} className="tab" aria-current={here === href ? "page" : undefined}>
              {label}
            </Link>
          ))}
        </nav>
        <div className="ml-auto flex flex-wrap items-center gap-4 py-1.5">
          {status ? (
            <>
              <span className="text-pass">Daemon connected</span>
              <span className="text-dim">
                {status.model ? (
                  <>Model <span className="font-mono">{status.model.slice(0, 8)}</span></>
                ) : (
                  <span className="text-flag">Model off, rules only</span>
                )}
              </span>
              <span className="text-dim">{status.receipts} receipts</span>
            </>
          ) : (
            <span className={error ? "text-block" : "text-dim"}>{error ? "Daemon offline" : "Connecting"}</span>
          )}
          <button className="btn" onClick={verify} disabled={!status || check === "running"}>
            {check === "running" ? "Verifying" : "Verify receipt chain"}
          </button>
        </div>
      </div>
      {error && <p role="alert" className="border-t border-block px-4 py-2 text-block">{error}</p>}
      {check && check !== "running" && !error && (
        <div role="status" className="flex items-start gap-4 border-t border-rule px-4 py-2">
          <div className={check.report?.ok ? "text-pass" : "text-block"}>
            {check.error && <p>Could not verify: {check.error}</p>}
            {check.report && (
              <p>
                {check.report.ok
                  ? `Chain intact: ${check.report.count} receipts, signatures and signed head check out`
                  : `Verification failed on ${check.report.count} receipts`}
                <span className="text-dim"> (checked {check.at})</span>
              </p>
            )}
            {check.report?.problems.slice(0, 20).map((p) => <p key={p} className="font-mono">{p}</p>)}
          </div>
          <button className="btn ml-auto" onClick={() => setCheck(null)}>Dismiss</button>
        </div>
      )}
    </header>
  );
}
