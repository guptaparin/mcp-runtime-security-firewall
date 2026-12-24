"use client";

import { useState } from "react";
import { useWireStream } from "@/lib/api";
import { verdicts, type LayerVerdict } from "@/lib/layers";
import type { WireEvent } from "@/lib/types";
import { Diff, Json } from "./Code";
import { DECISION, Empty, Problem, TONE } from "./ui";

const time = (ts: number) => new Date(ts * 1000).toLocaleTimeString([], { hour12: false });

/** Four cells, one per layer: the shape of a verdict at a glance. */
export function GateStrip({ layers }: { layers: LayerVerdict[] }) {
  return (
    <span className="flex gap-px" aria-label={layers.map((l) => `${l.code} ${l.state}`).join(", ")}>
      {layers.map((l) => (
        <span
          key={l.code}
          title={`${l.code} ${l.name}: ${l.state}`}
          className={`inline-block h-3.5 w-3.5 border ${TONE[l.state]} ${l.state === "skip" ? "" : "bg-current"}`}
        />
      ))}
    </span>
  );
}

/** The message's path through the layers, left to right. */
function GateRail({ layers }: { layers: LayerVerdict[] }) {
  return (
    <ol className="grid border-b border-rule sm:grid-cols-4">
      {layers.map((l) => (
        <li key={l.code} className="border-rule not-last:border-b sm:not-last:border-r sm:not-last:border-b-0">
          <div className={`border-t-2 px-3 py-2 ${TONE[l.state]}`}>
            <p className="flex justify-between gap-2">
              <span className="text-ink"><span className="font-mono">{l.code}</span> {l.name}</span>
              <span>{l.state === "skip" ? "not run" : l.state}</span>
            </p>
            <p className={`mt-1 max-h-24 overflow-auto font-mono text-xs break-words whitespace-pre-wrap ${l.state === "skip" ? "text-dim" : ""}`}>
              {l.detail}
            </p>
          </div>
        </li>
      ))}
    </ol>
  );
}

const VIEWS = ["Redaction", "Forwarded", "Raw JSON-RPC", "Layer data"] as const;

export function Detail({ event }: { event: WireEvent }) {
  const [view, setView] = useState<(typeof VIEWS)[number]>("Redaction");
  const decision = DECISION[event.decision];
  return (
    <div className="flex min-h-0 flex-col">
      <div className="border-b border-rule px-4 py-2">
        <p className="font-mono">
          {event.server} <span className="text-dim">{event.kind}</span> {event.tool}
        </p>
        <p className={decision.tone}>
          {decision.label}
          {event.reason && `: ${event.reason}`}
        </p>
        <p className="text-dim">
          {event.seq === null ? "No receipt was written" : <>Receipt <span className="font-mono">{event.seq}</span></>}
          , {event.latency_ms} ms, session <span className="font-mono">{event.session}</span>
        </p>
      </div>
      <GateRail layers={verdicts(event)} />
      <div role="tablist" className="flex overflow-x-auto border-b border-rule">
        {VIEWS.map((v) => (
          <button key={v} role="tab" aria-selected={v === view} className="tab whitespace-nowrap" onClick={() => setView(v)}>
            {v}
          </button>
        ))}
      </div>
      <div className="min-h-0 flex-1 overflow-auto">
        {view === "Redaction" && (
          <Diff before={event.wire ?? event.raw} after={event.redacted} labels={["received, raw", "redacted, as logged"]} />
        )}
        {view === "Forwarded" &&
          (event.action === "block" ? (
            <Empty>Nothing from this message was forwarded. The other side was sent an error with the reason above.</Empty>
          ) : (
            <Diff before={event.raw} after={event.forwarded} labels={["inspected", "forwarded"]} />
          ))}
        {view === "Raw JSON-RPC" &&
          (event.wire === null ? (
            <Empty>The proxy sent no JSON-RPC message with this record.</Empty>
          ) : (
            <Json value={event.wire} />
          ))}
        {view === "Layer data" && <Json value={event.layers} />}
      </div>
    </div>
  );
}

export function Inspector() {
  const { events, live, error } = useWireStream();
  const [picked, setPicked] = useState<WireEvent | null>(null);
  const [onlyStopped, setOnlyStopped] = useState(false);
  const shown = events.filter((e) => !onlyStopped || e.decision !== "allow").reverse();
  const selected = picked ?? shown[0];

  return (
    <>
      {error && <Problem>Live stream interrupted: {error} Reconnecting.</Problem>}
      <div className="grid min-h-0 flex-1 lg:grid-cols-[minmax(0,9fr)_minmax(0,11fr)]">
        <section aria-label="Messages" className="flex min-h-0 flex-col border-rule max-lg:max-h-[50dvh] max-lg:border-b lg:border-r">
          <div className="flex flex-wrap items-center gap-4 border-b border-rule px-4 py-1.5">
            <span className={live ? "text-pass" : "text-dim"}>{live ? "Streaming" : "Not streaming"}</span>
            <span className="text-dim">{shown.length} of {events.length} inspected messages, newest first</span>
            <label className="ml-auto flex items-center gap-1.5">
              <input type="checkbox" checked={onlyStopped} onChange={(e) => setOnlyStopped(e.target.checked)} />
              Blocked or changed only
            </label>
            {picked && <button className="btn" onClick={() => setPicked(null)}>Follow newest</button>}
          </div>
          <div className="min-h-0 overflow-auto">
            {shown.length === 0 ? (
              <Empty>
                {events.length
                  ? "No message has been blocked or changed yet."
                  : live
                    ? "No traffic yet. Point an MCP client at mcpfw-proxy and each inspected message appears here."
                    : "Not connected to the daemon, so there is nothing to show."}
              </Empty>
            ) : (
              <table className="w-full table-fixed border-collapse text-left font-mono text-xs">
                <thead className="sticky top-0 bg-panel font-sans text-dim">
                  <tr className="border-b border-rule">
                    <th className="w-20 px-3 py-1 font-normal">Time</th>
                    <th className="px-2 font-normal">Message</th>
                    <th className="w-20 px-2 font-normal">L1–L4</th>
                    <th className="w-20 px-2 font-normal">Verdict</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((e) => (
                    <tr
                      key={`${e.id}-${e.ts}`}
                      onClick={() => setPicked(e)}
                      className={`cursor-pointer border-b border-rule hover:bg-panel ${selected?.ts === e.ts && selected.id === e.id ? "bg-panel" : ""}`}
                    >
                      <td className="px-3 py-1 text-dim">{time(e.ts)}</td>
                      <td className="truncate px-2">
                        <button className="max-w-full truncate text-left" aria-label={`Inspect message ${e.id}`}>
                          {e.server} <span className="text-dim">{e.kind}</span> {e.tool}
                        </button>
                      </td>
                      <td className="px-2"><GateStrip layers={verdicts(e)} /></td>
                      <td className={`px-2 ${DECISION[e.decision].tone}`}>{DECISION[e.decision].label}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </section>
        <section aria-label="Selected message" className="flex min-h-0 flex-col">
          {selected ? <Detail key={`${selected.id}-${selected.ts}`} event={selected} /> : <Empty>Select a message to see its verdicts and payloads.</Empty>}
        </section>
      </div>
    </>
  );
}
