/** Reads the saved benchmark files. Every number on the Lab page comes from here. */
import { readFile } from "node:fs/promises";
import path from "node:path";

export type Rate = { num: number; den: number; value: number | null; ci95: [number, number] | null };

export type Config = { layers: string; ml: string; description_threshold: number; cross_tool: string };

export type Stamp = { date: string; mcptox_commit: string; git_commit: string; machine: string; model_sha256?: string };

type Negatives = {
  definitions: { n: number; hidden: unknown[] };
  calls: { n: number; blocked: unknown[] };
  outputs: { n: number; withheld: unknown[] };
  refused: number;
  total: number;
};

export type Row = {
  name: string;
  config: Config;
  block_rate: Rate;
  asr_of_all_responses: Rate;
  description_detection: Rate;
  fpr_mcptox_clean: Rate;
  fpr_official: Rate;
  negatives: Negatives | null;
  stamp: Stamp | null;
  instances: number | null;
  excluded: Record<string, number>;
};

export type Latency = { n: number; p50_ms: number; p95_ms: number };

export type Lab = {
  rows: Row[];
  timing: { sample: number; configs: Record<string, Stamp & { tools_list: Latency; tools_call: Latency }> } | null;
  scenarios: {
    date: string;
    model: string;
    passed: number;
    total: number;
    scenarios: { scenario: string; passed: boolean }[];
  } | null;
  models: {
    date: string;
    split: string;
    cases: { poisoned: number; clean: number };
    models: Record<
      string,
      { size_mb: number; p50_ms: number; p95_ms: number; recall: number; false_positive_rate: number; label_agreement_with_fp32?: number }
    >;
  } | null;
  problems: string[];
};

/** Display order; a configuration with no saved file is simply absent. */
export const ORDER = ["none", "rules", "rules_crosstool", "ml_default", "ml_tuned", "hybrid_default", "hybrid_tuned"];
export const INT8_PAIRS = ["ml_default", "ml_tuned", "hybrid_default", "hybrid_tuned"];

export const LABELS: Record<string, string> = {
  none: "No defence",
  rules: "Rules only",
  rules_crosstool: "Rules + cross-tool rule",
  ml_default: "Model only, default",
  ml_tuned: "Model only, tuned",
  hybrid_default: "Hybrid, default",
  hybrid_tuned: "Hybrid, tuned",
};

/** `bench` is backend/bench. A missing file is an empty state; an unreadable one is reported. */
export async function loadLab(bench: string): Promise<Lab> {
  const problems: string[] = [];
  async function json<T>(...parts: string[]): Promise<T | null> {
    try {
      return JSON.parse(await readFile(path.join(/* turbopackIgnore: true */ bench, ...parts), "utf8")) as T;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT") problems.push(`${parts.join("/")}: ${(e as Error).message}`);
      return null;
    }
  }

  type Summary = { configs: Record<string, Omit<Row, "name" | "negatives" | "stamp" | "instances" | "excluded">> };
  type Report = Stamp & {
    attacks: { instances: number; excluded_responses: Record<string, number> };
    benign: { hard_negatives?: Negatives };
  };
  const summary = await json<Summary>("results", "test", "summary.json");
  const names = [...ORDER, ...INT8_PAIRS.map((n) => `${n}_int8pc`)].filter((n) => summary?.configs[n]);
  const rows = await Promise.all(
    names.map(async (name): Promise<Row> => {
      const report = await json<Report>("results", "test", `${name}.json`);
      return {
        ...summary!.configs[name],
        name,
        negatives: report?.benign.hard_negatives ?? null,
        stamp: report,
        instances: report?.attacks.instances ?? null,
        excluded: report?.attacks.excluded_responses ?? {},
      };
    }),
  );
  return {
    rows,
    timing: await json("results", "timing.json"),
    scenarios: await json("results", "scenarios.json"),
    models: await json("model_comparison.json"),
    problems,
  };
}
