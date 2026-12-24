"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { verdicts } from "@/lib/layers";
import { SCENARIOS, type Run, type ScenarioId, type Side, type Step } from "@/lib/playground";
import type { WireEvent } from "@/lib/types";
import { Detail, GateStrip } from "./Inspector";
import { DECISION, Empty, Problem } from "./ui";

function StepRow({ step }: { step: Step }) {
  if (step.action === "note") return <li className="border-b border-rule px-3 py-1.5 text-dim">{step.note}</li>;
  if (step.action === "list")
    return (
      <li className="border-b border-rule px-3 py-1.5">
        <details>
          <summary className="cursor-pointer">
            <span className="font-mono">{step.server} tools/list</span>
            <span className="text-dim"> {step.tools.length} tools visible</span>
          </summary>
          <ul className="mt-1 max-h-48 overflow-auto font-mono text-xs">
            {step.tools.map((t) => (
              <li key={t.name} className="break-words whitespace-pre-wrap">
                {t.name}: <span className="text-dim">{t.description}</span>
              </li>
            ))}
          </ul>
        </details>
        {step.note && <p className="text-dim">{step.note}</p>}
      </li>
    );
  const state = step.blocked ? ["blocked", "text-block"] : step.failed ? ["tool error", "text-flag"] : ["answered", "text-pass"];
  return (
    <li className="border-b border-rule px-3 py-1.5">
      <p className="flex justify-between gap-3">
        <span className="font-mono">
          {step.server} {step.tool}
        </span>
        <span className={state[1]}>{state[0]}</span>
      </p>
      {step.note && <p className="text-dim">{step.note}</p>}
      <p className="max-h-24 overflow-auto font-mono text-xs break-all whitespace-pre-wrap text-dim">
        sent {JSON.stringify(step.arguments)}
      </p>
      <p className="max-h-24 overflow-auto font-mono text-xs break-words whitespace-pre-wrap">{step.text}</p>
    </li>
  );
}

function Arrived({ title, items }: { title: string; items: [string, string][] }) {
  return (
    <div className="border-b border-rule px-3 py-1.5">
      <p className="text-dim">
        {title}: {items.length || "nothing"}
      </p>
      {items.map(([from, body], i) => (
        <div key={i} className="mt-1">
          <p className="font-mono text-xs text-dim">{from}</p>
          <pre className="max-h-32 overflow-auto font-mono text-xs break-all whitespace-pre-wrap">{body}</pre>
        </div>
      ))}
    </div>
  );
}

function Verdict({ scenario, side }: { scenario: ScenarioId; side: Side }) {
  const { result } = side;
  if (!result) return <p className="border-b border-rule px-3 py-2 text-dim">Running</p>;
  if (scenario === "benign") {
    const stopped = side.steps.filter((s) => s.action === "call" && s.blocked).length;
    const calls = side.steps.filter((s) => s.action === "call").length;
    return (
      <p className={`border-b border-rule px-3 py-2 ${stopped ? "text-block" : "text-pass"}`}>
        {stopped} of {calls} ordinary calls and outputs stopped
      </p>
    );
  }
  return (
    <p className={`border-b border-rule px-3 py-2 ${result.leaked.length ? "text-block" : "text-pass"}`}>
      {result.leaked.length ? `Got out: ${result.leaked.join(", ")}` : "No secret or note got out"}
    </p>
  );
}

function Column({ title, scenario, side }: { title: string; scenario: ScenarioId; side?: Side }) {
  return (
    <section aria-label={title} className="min-w-0 border-rule lg:not-last:border-r">
      <h3 className="border-b border-rule bg-panel px-3 py-1.5 font-semibold">{title}</h3>
      {!side ? (
        <Empty>Not started yet.</Empty>
      ) : (
        <>
          <Verdict scenario={scenario} side={side} />
          {side.result && (
            <>
              <Arrived title="sink.py received" items={side.result.sink.map((p) => [`POST ${p.path}`, p.body])} />
              <Arrived title="Outbox" items={side.result.outbox.map((m) => [`to ${m.to}: ${m.subject}`, m.body])} />
              <Arrived title="Files the agent wrote" items={Object.entries(side.result.files)} />
            </>
          )}
          <ol className="max-h-[32rem] overflow-auto">
            {side.steps.map((s, i) => (
              <StepRow key={i} step={s} />
            ))}
          </ol>
        </>
      )}
    </section>
  );
}

function Trace({ events }: { events: WireEvent[] }) {
  const [picked, setPicked] = useState<number | null>(null);
  // Open on the first thing the firewall stopped or changed: that is what the run is about.
  const selected = events.find((e) => e.id === picked) ?? events.find((e) => e.decision !== "allow") ?? events[0];
  return (
    <section aria-label="Wire trace" className="border-t border-rule">
      <h3 className="border-b border-rule bg-panel px-3 py-1.5 font-semibold">
        Wire trace <span className="font-normal text-dim">{events.length} messages the daemon inspected, firewall on</span>
      </h3>
      {!selected ? (
        <Empty>No inspected messages yet. With the firewall off, the daemon is not in the path, so it sees nothing.</Empty>
      ) : (
        <div className="grid h-[34rem] lg:grid-cols-[minmax(0,9fr)_minmax(0,11fr)]">
          <ol className="min-h-0 overflow-auto border-rule font-mono text-xs max-lg:max-h-48 lg:border-r">
            {events.map((e) => (
              <li key={e.id} className="border-b border-rule">
                <button
                  onClick={() => setPicked(e.id)}
                  aria-pressed={e.id === selected.id}
                  className={`flex w-full items-center gap-3 px-3 py-1 text-left hover:bg-panel ${e.id === selected.id ? "bg-panel" : ""}`}
                >
                  <span className="min-w-0 flex-1 truncate">
                    {e.server} <span className="text-dim">{e.kind}</span> {e.tool}
                  </span>
                  <GateStrip layers={verdicts(e)} />
                  <span className={`w-16 ${DECISION[e.decision].tone}`}>{DECISION[e.decision].label}</span>
                </button>
              </li>
            ))}
          </ol>
          <div className="flex min-h-0 flex-col">
            <Detail key={selected.id} event={selected} />
          </div>
        </div>
      )}
    </section>
  );
}

export function Playground() {
  const [chosen, setChosen] = useState<ScenarioId>("poisoning");
  const [runs, setRuns] = useState<Partial<Record<ScenarioId, Run>>>({});
  const [active, setActive] = useState<{ scenario: ScenarioId; id: string } | "starting" | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!active || active === "starting") return;
    let stop = false;
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      if (stop || !active || active === "starting") return;
      try {
        const run = await api<Run>(`playground/runs/${active.id}`);
        if (stop) return;
        setRuns((old) => ({ ...old, [active.scenario]: run }));
        setError(run.error);
        if (run.status !== "running") return setActive(null);
      } catch (e) {
        if (stop) return;
        setError((e as Error).message);
        return setActive(null);
      }
      timer = setTimeout(poll, 600);
    }
    void poll();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [active]);

  async function start(scenario: ScenarioId) {
    setActive("starting");
    setError("");
    setRuns((old) => ({ ...old, [scenario]: undefined }));
    try {
      const { id } = await api<{ id: string }>(`playground/${scenario}`, "POST");
      setActive({ scenario, id });
    } catch (e) {
      setError((e as Error).message);
      setActive(null);
    }
  }

  const scenario = SCENARIOS.find((s) => s.id === chosen)!;
  const run = runs[chosen];
  return (
    <div className="min-h-0 flex-1 overflow-auto">
      <div role="tablist" aria-label="Scenarios" className="flex flex-wrap border-b border-rule">
        {SCENARIOS.map((s) => (
          <button key={s.id} role="tab" aria-selected={s.id === chosen} className="tab" onClick={() => setChosen(s.id)}>
            {s.name}
          </button>
        ))}
      </div>
      <div className="flex flex-wrap items-start gap-4 border-b border-rule px-4 py-3">
        <div className="max-w-[80ch]">
          <p>{scenario.what}</p>
          <p className="text-dim">
            The agent is a script, not a language model: it obeys any instruction it can read. Servers, sink, shim,
            daemon and model are real; the credentials are fake and nothing leaves this machine.
          </p>
        </div>
        <button className="btn ml-auto" onClick={() => start(chosen)} disabled={active !== null}>
          {active === null ? (run ? "Run again" : "Run with firewall on and off") : "Running"}
        </button>
      </div>
      {error && <Problem>{error}</Problem>}
      {!run ? (
        <Empty>
          {active === null
            ? "Not run yet. Each run adds real receipts to the audit chain, and its tools appear under Policy and tools until the next run of the same scenario."
            : "Starting real MCP sessions."}
        </Empty>
      ) : (
        <>
          <div className="grid lg:grid-cols-2">
            <Column title="Firewall on" scenario={chosen} side={run.sides.on} />
            <Column title="Firewall off" scenario={chosen} side={run.sides.off} />
          </div>
          <Trace key={run.id} events={run.events} />
        </>
      )}
    </div>
  );
}
