"use client";

import { useState } from "react";
import { api, usePoll } from "@/lib/api";
import { pretty } from "@/lib/diff";
import type { ToolPin } from "@/lib/types";
import { Diff, Json } from "./Code";
import { Empty, Problem } from "./ui";

const STATUS: Record<ToolPin["status"], string> = {
  approved: "text-pass",
  pending: "text-flag",
  quarantined: "text-block",
  revoked: "text-dim",
};
const ORDER: ToolPin["status"][] = ["quarantined", "pending", "revoked", "approved"];
const key = (t: ToolPin) => `${t.server_id}/${t.tool}`;

export function Tools() {
  const { data, error, refresh } = usePoll<ToolPin[]>("tools");
  const [picked, setPicked] = useState("");
  const [failure, setFailure] = useState("");
  const [busy, setBusy] = useState(false);
  const tools = [...(data ?? [])].sort((a, b) => ORDER.indexOf(a.status) - ORDER.indexOf(b.status));
  const tool = tools.find((t) => key(t) === picked) ?? tools[0];

  async function act(action: "approve" | "revoke", t: ToolPin) {
    setBusy(true);
    setFailure("");
    try {
      // Approval names the definition on screen; if the server changed it since, the daemon refuses.
      await api(`tools/${action}`, "POST", { server_id: t.server_id, tool: t.tool, current_hash: t.current_hash });
    } catch (e) {
      setFailure((e as Error).message);
    }
    await refresh();
    setBusy(false);
  }

  if (error) return <Problem>{error}</Problem>;
  if (!data) return <Empty>Loading tools.</Empty>;
  if (!tool) return <Empty>No tools pinned yet. They are pinned the first time a client lists them through the proxy.</Empty>;
  const changed = tool.hash !== tool.current_hash;

  return (
    <div className="grid min-h-0 flex-1 lg:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
      <ul className="min-h-0 overflow-auto border-rule max-lg:max-h-[40dvh] max-lg:border-b lg:border-r">
        {tools.map((t) => (
          <li key={key(t)} className="border-b border-rule">
            <button
              className={`block w-full px-4 py-1.5 text-left hover:bg-panel ${key(t) === key(tool) ? "bg-panel" : ""}`}
              aria-current={key(t) === key(tool)}
              onClick={() => {
                setPicked(key(t));
                setFailure("");
              }}
            >
              <span className="flex justify-between gap-3">
                <span className="truncate font-mono">{t.server}/{t.tool}</span>
                <span className={STATUS[t.status]}>{t.status}</span>
              </span>
              <span className="block truncate font-mono text-xs text-dim">sha256 {t.hash.slice(0, 24)}</span>
            </button>
          </li>
        ))}
      </ul>
      <section aria-label="Tool definition" className="min-h-0 overflow-auto">
        {failure && <Problem>Not changed: {failure}</Problem>}
        <div className="flex flex-wrap items-start gap-4 border-b border-rule px-4 py-2">
          <div className="min-w-0 flex-1">
            <p className="font-mono">{tool.server}/{tool.tool} <span className={`font-sans ${STATUS[tool.status]}`}>{tool.status}</span></p>
            {tool.reason && <p className="text-block">{tool.reason}</p>}
            <p className="font-mono text-xs break-all text-dim">pinned {tool.hash}</p>
            {changed && <p className="font-mono text-xs break-all text-block">listed now {tool.current_hash}</p>}
          </div>
          {(tool.status !== "approved" || changed) && (
            <button className="btn" disabled={busy} onClick={() => act("approve", tool)}>
              {changed ? "Approve new definition" : "Approve tool"}
            </button>
          )}
          {tool.status !== "revoked" && (
            <button className="btn text-block" disabled={busy} onClick={() => act("revoke", tool)}>Revoke tool</button>
          )}
        </div>
        {tool.status !== "approved" && (
          <p className="border-b border-rule px-4 py-1.5 text-dim">
            The agent sees an approved tool again the next time its client lists tools.
          </p>
        )}
        {changed ? (
          pretty(tool.definition) === pretty(tool.current_definition) ? (
            <>
              <p className="border-b border-rule px-4 py-1.5 text-flag">
                The two hashes differ only in text that is redacted before storage.
              </p>
              <Json value={tool.current_definition} />
            </>
          ) : (
            <Diff before={tool.definition} after={tool.current_definition} labels={["pinned definition", "definition listed now"]} />
          )
        ) : (
          <>
            {tool.status === "quarantined" && (
              <p className="border-b border-rule px-4 py-1.5 text-flag">The server lists the pinned definition again. It stays quarantined until you approve it.</p>
            )}
            <Json value={tool.definition} />
          </>
        )}
      </section>
    </div>
  );
}
