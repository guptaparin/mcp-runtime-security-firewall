import type { WireEvent } from "./types.ts";

export type State = "pass" | "block" | "redact" | "flag" | "skip";
export type LayerVerdict = { code: "L1" | "L2" | "L3" | "L4"; name: string; state: State; detail: string };

type Verdict = [State, string];
type Obj = Record<string, unknown>;

const NAMES = ["Integrity", "Policy and secrets", "Taint", "Local model"] as const;
const obj = (v: unknown): Obj => (v && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : {});
const list = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : []);
const score = (n: number) => n.toFixed(3);

function integrity(e: WireEvent): Verdict {
  const value = e.layers.integrity;
  if (value === undefined) return ["skip", e.kind === "tools/list" || e.kind === "tools/call" ? "not reached" : "not run on this message"];
  if (typeof value === "string") {
    if (value === "pass") return ["pass", "definition matches its pin"];
    return ["block", value];
  }
  const hidden = Object.entries(obj(obj(value).hidden));
  return hidden.length
    ? ["block", hidden.map(([name, why]) => `${name} hidden: ${why}`).join("\n")]
    : ["pass", "every listed tool matches its pin or was pinned now"];
}

function policy(e: WireEvent): Verdict {
  const value = e.layers.policy;
  if (value === undefined)
    return ["skip", e.kind === "tools/list" ? "no new definitions to scan" : e.kind === "tools/call" ? "not reached" : "not run on this message"];
  if (value === "pass") return ["pass", "no rule matched"];
  if (Array.isArray(value)) return ["block", value.join("\n")];
  const { definitions, redacted, flags, secrets } = obj(value);
  if (definitions) {
    const hit = Object.entries(obj(definitions)).filter(([, f]) => list(f).length);
    return hit.length
      ? ["block", hit.map(([name, f]) => `${name}: ${list(f).join(", ")}`).join("\n")]
      : ["pass", `${Object.keys(obj(definitions)).length} new definitions, no rule matched`];
  }
  if (list(secrets).length) return ["block", `secret: ${list(secrets).join(", ")}`];
  const notes = [
    ...(list(redacted).length ? [`redacted: ${list(redacted).join(", ")}`] : []),
    ...(list(flags).length ? [`flagged: ${list(flags).join(", ")}`] : []),
  ];
  if (list(redacted).length) return ["redact", notes.join("\n")];
  if (list(flags).length) return [e.kind === "tools/result" ? "flag" : "block", notes.join("\n")];
  return ["pass", "no rule matched"];
}

function taint(e: WireEvent): Verdict {
  if (e.layers.taint === undefined)
    return ["skip", e.kind === "tools/call" ? "not reached" : "not run on this message"];
  const t = obj(e.layers.taint);
  const why = String(t.tainted_by ?? "");
  if (!why) return ["pass", "session is clean"];
  if (e.kind !== "tools/call") return ["flag", `session tainted: ${why}`];
  if (t.approved_once) return ["flag", `tainted (${why}), allowed once by your approval`];
  if (t.sink) return ["block", `tainted (${why}) and this tool can send or change data`];
  return ["flag", `tainted (${why}), but this tool cannot send data`];
}

function model(e: WireEvent): Verdict {
  const limits = e.thresholds;
  const value = obj(e.layers.ml);
  if (value.definitions) {
    const scores = Object.entries(obj(value.definitions)) as [string, number][];
    const over = scores.some(([, s]) => limits && s >= limits.description);
    return [over ? "block" : "pass", scores.map(([name, s]) => `${name} ${score(s)}`).join("\n")];
  }
  const found = value.arguments ?? value.output;
  if (typeof found === "number") {
    if (value.windows === 0) return ["skip", "no text to score"];
    const note = `score ${score(found)}${value.overflow ? ", text too long to check fully" : ""}`;
    if (limits && found >= limits.high) return ["block", note];
    const warm = value.output !== undefined && limits && found >= limits.medium;
    return [warm || value.overflow ? "flag" : "pass", note];
  }
  // Instructions and server requests record only the top score.
  if (e.ml_score !== null && e.ml_score !== undefined)
    return [limits && e.ml_score >= limits.description ? "block" : "pass", `score ${score(e.ml_score)}`];
  return ["skip", "no score recorded for this message"];
}

export function verdicts(e: WireEvent): LayerVerdict[] {
  return [integrity, policy, taint, model].map((judge, i) => {
    const [state, detail] = judge(e);
    return { code: `L${i + 1}` as LayerVerdict["code"], name: NAMES[i], state, detail };
  });
}
