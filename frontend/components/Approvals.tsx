"use client";

import { useState } from "react";
import { api, usePoll } from "@/lib/api";
import type { Approval } from "@/lib/types";
import { Json } from "./Code";
import { Empty, Problem } from "./ui";

export function Approvals() {
  const { data, error, refresh } = usePoll<Approval[]>("approvals");
  const [failure, setFailure] = useState("");
  const [granted, setGranted] = useState("");
  const [busy, setBusy] = useState(false);

  async function grant(a: Approval) {
    setBusy(true);
    setFailure("");
    try {
      await api(`approvals/${a.id}/grant`, "POST");
      setGranted(`Approved ${a.server}/${a.tool} once. The agent has 10 minutes to retry the identical call.`);
    } catch (e) {
      setFailure((e as Error).message);
    }
    await refresh();
    setBusy(false);
  }

  return (
    <>
      {error && <Problem>{error}</Problem>}
      {failure && <Problem>Not approved: {failure}</Problem>}
      {granted && <p role="status" className="border-b border-rule px-4 py-2 text-pass">{granted}</p>}
      {data?.length === 0 && <Empty>No call is waiting. A call appears here when a tainted session tries to send or change data.</Empty>}
      {data?.map((a) => (
        <article key={a.id} className="border-b border-rule">
          <div className="flex flex-wrap items-start gap-4 px-4 py-2">
            <div className="min-w-0 flex-1">
              <p className="font-mono">{a.server}/{a.tool} <span className="text-dim">session {a.session}</span></p>
              <p className="text-dim">{a.reason}</p>
            </div>
            <button className="btn" disabled={busy || a.arguments === null} onClick={() => grant(a)}>
              Approve this call once
            </button>
          </div>
          {a.arguments === null ? (
            <Empty>The arguments for this call could not be read from the log, so it cannot be approved here.</Empty>
          ) : (
            <Json value={a.arguments} />
          )}
        </article>
      ))}
    </>
  );
}
