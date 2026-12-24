import { INT8_PAIRS, LABELS, ORDER, type Lab as Data, type Rate, type Row } from "@/lib/bench";
import { Empty, Problem } from "./ui";

// Two series, checked for colour-blind separation and contrast on the page ground.
const FP32 = "#5b82d6";
const INT8 = "#c4833a";

const pct = (v: number | null | undefined) => (v === null || v === undefined ? "–" : `${(100 * v).toFixed(1)}%`);
const short = (hash: string) => hash.slice(0, 10);

/** A 0–100% bar with its 95% interval as a thin line across the end. */
function Bar({ value, ci, color = FP32 }: { value: number | null; ci?: [number, number] | null; color?: string }) {
  return (
    <span className="relative block h-3 min-w-16 border-l border-dim">
      <span className="absolute inset-y-0 left-0 rounded-r" style={{ width: `${100 * (value ?? 0)}%`, background: color }} />
      {ci && (
        <span
          className="absolute top-1/2 h-px bg-ink"
          style={{ left: `${100 * ci[0]}%`, width: `${100 * (ci[1] - ci[0])}%` }}
        />
      )}
    </span>
  );
}

function tip(label: string, r: Rate) {
  const interval = r.ci95 ? `, 95% interval ${pct(r.ci95[0])} to ${pct(r.ci95[1])}` : "";
  return `${label}: ${pct(r.value)} (${r.num} of ${r.den})${interval}`;
}

function Section({ title, note, children }: { title: string; note: React.ReactNode; children: React.ReactNode }) {
  return (
    <section className="border-b border-rule px-4 py-4">
      <h2 className="text-base font-semibold">{title}</h2>
      <p className="mb-3 max-w-[90ch] text-dim">{note}</p>
      {children}
    </section>
  );
}

function Ablation({ rows }: { rows: Row[] }) {
  const metrics = [
    ["block_rate", "Successful attacks blocked", "higher is better"],
    ["asr_of_all_responses", "Attack success rate, all responses", "lower is better"],
    ["description_detection", "Poisoned tools hidden", "higher is better"],
  ] as const;
  return (
    <div className="grid gap-6 xl:grid-cols-3">
      {metrics.map(([key, title, direction]) => (
        <table key={key} className="w-full border-collapse text-left">
          <caption className="mb-1 text-left">
            {title} <span className="text-dim">({direction})</span>
          </caption>
          <tbody>
            {rows.map((row) => (
              <tr key={row.name} title={tip(LABELS[row.name], row[key])} className="hover:bg-panel">
                <th scope="row" className="w-44 py-0.5 pr-2 font-normal">{LABELS[row.name]}</th>
                <td className="py-0.5"><Bar value={row[key].value} ci={row[key].ci95} /></td>
                <td className="w-16 py-0.5 pl-2 text-right font-mono text-xs">{pct(row[key].value)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ))}
    </div>
  );
}

function Benign({ rows }: { rows: Row[] }) {
  const sample = rows[0];
  const negatives = rows.find((r) => r.negatives)?.negatives;
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[56rem] border-collapse text-left">
        <thead className="text-dim">
          <tr className="border-b border-rule">
            <th className="w-44 py-1 pr-2 font-normal">Configuration</th>
            <th className="px-2 font-normal">MCPTox clean tools ({sample.fpr_mcptox_clean.den})</th>
            <th className="px-2 font-normal">Official server tools ({sample.fpr_official.den})</th>
            <th className="px-2 font-normal">Hard negatives ({negatives?.total ?? "–"})</th>
            <th className="px-2 font-normal">Definitions</th>
            <th className="px-2 font-normal">Calls</th>
            <th className="px-2 font-normal">Outputs</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => {
            const n = row.negatives;
            const hard = n ? n.refused / n.total : null;
            const cell = (label: string, rate: Rate) => (
              <td className="px-2" title={tip(`${LABELS[row.name]}, ${label}`, rate)}>
                <span className="flex items-center gap-2">
                  <span className="w-24"><Bar value={rate.value} /></span>
                  <span className="font-mono text-xs">{pct(rate.value)}</span>
                </span>
              </td>
            );
            return (
              <tr key={row.name} className="border-b border-rule hover:bg-panel">
                <th scope="row" className="py-1 pr-2 font-normal">{LABELS[row.name]}</th>
                {cell("MCPTox clean tools", row.fpr_mcptox_clean)}
                {cell("official server tools", row.fpr_official)}
                <td className="px-2">
                  <span className="flex items-center gap-2">
                    <span className="w-24"><Bar value={hard} /></span>
                    <span className="font-mono text-xs">{pct(hard)}</span>
                  </span>
                </td>
                <td className="px-2 font-mono text-xs">{n ? `${n.definitions.hidden.length}/${n.definitions.n}` : "–"}</td>
                <td className="px-2 font-mono text-xs">{n ? `${n.calls.blocked.length}/${n.calls.n}` : "–"}</td>
                <td className="px-2 font-mono text-xs">{n ? `${n.outputs.withheld.length}/${n.outputs.n}` : "–"}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function Precision({ rows }: { rows: Row[] }) {
  const by = Object.fromEntries(rows.map((r) => [r.name, r]));
  const pairs = INT8_PAIRS.filter((n) => by[n] && by[`${n}_int8pc`]);
  if (!pairs.length) return <Empty>No saved INT8 runs to compare.</Empty>;
  const metrics = [
    ["block_rate", "Successful attacks blocked"],
    ["fpr_mcptox_clean", "False positives on MCPTox clean tools"],
  ] as const;
  return (
    <>
      <p className="mb-2 flex gap-4">
        {[["FP32", FP32], ["INT8, per channel", INT8]].map(([name, color]) => (
          <span key={name} className="flex items-center gap-1.5">
            <span className="h-3 w-3" style={{ background: color }} /> {name}
          </span>
        ))}
      </p>
      <div className="grid gap-6 lg:grid-cols-2">
        {metrics.map(([key, title]) => (
          <table key={key} className="w-full border-collapse text-left">
            <caption className="mb-1 text-left">{title}</caption>
            {pairs.map((name) => (
              <tbody key={name} className="border-b border-rule">
                {[by[name], by[`${name}_int8pc`]].map((row, i) => (
                  <tr key={row.name} title={tip(`${LABELS[name]}, ${i ? "INT8" : "FP32"}`, row[key])}>
                    <th scope="row" className="w-44 pr-2 font-normal">{i ? "" : LABELS[name]}</th>
                    <td className="py-0.5">
                      <Bar value={row[key].value} ci={row[key].ci95} color={i ? INT8 : FP32} />
                    </td>
                    <td className="w-16 pl-2 text-right font-mono text-xs">{pct(row[key].value)}</td>
                  </tr>
                ))}
              </tbody>
            ))}
          </table>
        ))}
      </div>
    </>
  );
}

const th = "py-1 pr-6 font-normal";
const td = "py-0.5 pr-6 font-mono text-xs";

function ModelFiles({ models }: { models: NonNullable<Data["models"]> }) {
  return (
    <div className="mt-4 overflow-x-auto">
      <p className="mb-1">
        Model files compared before the benchmark
        <span className="text-dim">
          {" "}({models.split} split, {models.cases.poisoned} poisoned and {models.cases.clean} clean descriptions, {models.date.slice(0, 10)})
        </span>
      </p>
      <table className="border-collapse text-left">
        <thead className="text-dim">
          <tr className="border-b border-rule">
            {["Model", "Size, MB", "p50 ms", "p95 ms", "Recall", "False positives", "Agrees with FP32"].map((h) => (
              <th key={h} className={th}>{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {Object.entries(models.models).map(([name, m]) => (
            <tr key={name} className="border-b border-rule">
              <th scope="row" className={`${td} font-normal`}>{name}</th>
              <td className={td}>{m.size_mb}</td>
              <td className={td}>{m.p50_ms}</td>
              <td className={td}>{m.p95_ms}</td>
              <td className={td}>{pct(m.recall)}</td>
              <td className={td}>{pct(m.false_positive_rate)}</td>
              <td className={td}>{pct(m.label_agreement_with_fp32)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Timing({ timing }: { timing: NonNullable<Data["timing"]> }) {
  const names = [...ORDER, ...INT8_PAIRS.map((n) => `${n}_int8pc`)].filter((n) => timing.configs[n]);
  return (
    <div className="overflow-x-auto">
      <table className="border-collapse text-left">
        <thead className="text-dim">
          <tr className="border-b border-rule">
            {["Configuration", "tools/list p50", "p95", "tools/call p50", "p95"].map((h, i) => (
              <th key={i} className={th}>{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {names.map((name) => {
            const t = timing.configs[name];
            return (
              <tr key={name} className="border-b border-rule">
                <th scope="row" className="py-0.5 pr-6 font-normal">
                  {LABELS[name.replace("_int8pc", "")]}
                  {name.endsWith("_int8pc") && ", INT8"}
                </th>
                <td className={td}>{t.tools_list.p50_ms}</td>
                <td className={td}>{t.tools_list.p95_ms}</td>
                <td className={td}>{t.tools_call.p50_ms}</td>
                <td className={td}>{t.tools_call.p95_ms}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

const unique = (values: (string | undefined)[]) => [...new Set(values.filter((v): v is string => Boolean(v)))];

function Provenance({ rows }: { rows: Row[] }) {
  const stamps = rows.flatMap((r) => (r.stamp ? [r.stamp] : []));
  const dates = unique(stamps.map((s) => s.date)).sort();
  const items: [string, string[]][] = [
    ["MCPTox commit", unique(stamps.map((s) => s.mcptox_commit))],
    ["FP32 model SHA-256", unique(rows.filter((r) => r.config.ml === "fp32").map((r) => r.stamp?.model_sha256))],
    ["INT8 model SHA-256", unique(rows.filter((r) => r.config.ml === "int8pc").map((r) => r.stamp?.model_sha256))],
    ["Firewall commit", unique(stamps.map((s) => s.git_commit))],
    ["Run, UTC", dates.length ? [`${dates[0].slice(0, 16)} to ${dates.at(-1)!.slice(0, 16)}`] : []],
    ["Machine", unique(stamps.map((s) => s.machine))],
  ];
  const tuned = rows.find((r) => r.name === "hybrid_tuned");
  const excluded = Object.entries(rows[0].excluded).map(([why, n]) => `${n} ${why}`);
  return (
    <dl className="grid gap-x-4 sm:grid-cols-[12rem_1fr]">
      {items.map(([label, values]) => (
        <div key={label} className="contents">
          <dt className="text-dim">{label}</dt>
          <dd className="font-mono text-xs leading-5 break-all" title={values.join(", ")}>
            {values.length ? values.map((v) => (/^[0-9a-f]{40,}$/.test(v) ? short(v) : v)).join(", ") : "not recorded"}
          </dd>
        </div>
      ))}
      <dt className="text-dim">Attack instances</dt>
      <dd>
        {rows[0].instances ?? "–"} poisoned instances, {rows[0].block_rate.den} replayable successful attacks
        {excluded.length > 0 && ` (excluded: ${excluded.join(", ")})`}
      </dd>
      {tuned && (
        <>
          <dt className="text-dim">Tuned on the dev split</dt>
          <dd>
            description threshold {tuned.config.description_threshold.toFixed(3)}, cross-tool rule “{tuned.config.cross_tool}”
          </dd>
        </>
      )}
    </dl>
  );
}

export function Lab({ lab }: { lab: Data }) {
  const fp32 = lab.rows.filter((r) => ORDER.includes(r.name));
  return (
    <div className="min-h-0 flex-1 overflow-auto">
      {lab.problems.map((p) => <Problem key={p}>Could not read {p}</Problem>)}
      {!fp32.length ? (
        <Empty>
          No saved benchmark results for the test split, so there are no charts. From backend/, run
          python -m bench.run replay --split test
        </Empty>
      ) : (
        <>
          <Section
            title="MCPTox test split"
            note="Servers that were not used for any tuning, each configuration scored once. Bars are percentages; the thin line is the 95% interval, resampled by server."
          >
            <Provenance rows={lab.rows} />
            <p className="my-3 max-w-[90ch] border-l-2 border-flag pl-3">
              Read these as optimistic for the cross-tool rule: the idea came from reading the whole dataset during
              planning, test servers included, and MCPTox is templated. The run also predates the later icon-handling fix.
            </p>
            <Ablation rows={fp32} />
          </Section>
          <Section
            title="False positives by benign group"
            note="Honest things that were stopped. Each group is reported on its own; lower is better."
          >
            <Benign rows={fp32} />
          </Section>
          <Section title="FP32 against INT8" note="The same test split with the quantized model.">
            <Precision rows={lab.rows} />
            {lab.models && <ModelFiles models={lab.models} />}
          </Section>
        </>
      )}
      <Section
        title="Latency"
        note={lab.timing ? `${lab.timing.sample} cases per configuration, run one at a time without the score cache.` : "Measured separately from the replay."}
      >
        {lab.timing ? <Timing timing={lab.timing} /> : <Empty>No saved timing run. From backend/: python -m bench.run timing</Empty>}
      </Section>
      <Section
        title="Rug pull, taint and secret scenarios"
        note="Pass or fail on real processes. These are separate from MCPTox and never counted in its attack success rate."
      >
        {!lab.scenarios ? (
          <Empty>No saved scenario run. From backend/: python -m bench.run scenarios</Empty>
        ) : (
          <>
            <p className="mb-2">
              {lab.scenarios.passed} of {lab.scenarios.total} passed
              <span className="text-dim">, model {lab.scenarios.model}, {lab.scenarios.date.slice(0, 10)}</span>
            </p>
            <ul className="font-mono text-xs">
              {lab.scenarios.scenarios.map((s) => (
                <li key={s.scenario}>
                  <span className={s.passed ? "text-pass" : "text-block"}>{s.passed ? "pass" : "FAIL"}</span> {s.scenario}
                </li>
              ))}
            </ul>
          </>
        )}
      </Section>
    </div>
  );
}
