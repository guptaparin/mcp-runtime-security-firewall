"use client";

import { useState } from "react";
import { usePoll } from "@/lib/api";
import type { Approval } from "@/lib/types";
import { Approvals } from "./Approvals";
import { PolicyEditor } from "./PolicyEditor";
import { Tools } from "./Tools";

const TABS = ["Pinned tools", "Pending approvals", "Policy"] as const;

export function Registry() {
  const [tab, setTab] = useState<(typeof TABS)[number]>("Pinned tools");
  const waiting = usePoll<Approval[]>("approvals").data?.length;
  return (
    <>
      <div role="tablist" className="flex overflow-x-auto border-b border-rule px-1">
        {TABS.map((t) => (
          <button key={t} role="tab" aria-selected={t === tab} className="tab whitespace-nowrap" onClick={() => setTab(t)}>
            {t}
            {t === "Pending approvals" && waiting ? <span className="ml-1.5 text-flag">{waiting}</span> : null}
          </button>
        ))}
      </div>
      <div className="flex min-h-0 flex-1 flex-col overflow-auto">
        {tab === "Pinned tools" && <Tools />}
        {tab === "Pending approvals" && <Approvals />}
        {/* Kept mounted so switching tabs never throws away unsaved edits. */}
        <div className={tab === "Policy" ? "flex min-h-0 flex-1 flex-col" : "hidden"}>
          <PolicyEditor />
        </div>
      </div>
    </>
  );
}
