import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { loadLab } from "./bench.ts";

const BENCH = path.join(import.meta.dirname, "..", "..", "backend", "bench");

test("rows carry exactly the saved numbers and their provenance", async () => {
  const lab = await loadLab(BENCH);
  const saved = JSON.parse(await readFile(path.join(BENCH, "results", "test", "summary.json"), "utf8"));
  assert.equal(lab.rows.length, Object.keys(saved.configs).length);
  for (const row of lab.rows) {
    assert.deepEqual(row.block_rate, saved.configs[row.name].block_rate);
    assert.ok(row.stamp?.mcptox_commit && row.stamp.date);
    assert.equal(Boolean(row.stamp.model_sha256), row.config.ml !== "off");
  }
  assert.deepEqual(lab.problems, []);
});

test("no result files means an empty lab, not an error", async () => {
  const lab = await loadLab(path.join(tmpdir(), "mcpfw-no-such-dir"));
  assert.deepEqual(lab, { rows: [], timing: null, scenarios: null, models: null, problems: [] });
});

test("a damaged file is reported by name", async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), "mcpfw-lab-"));
  t.after(() => rm(dir, { recursive: true }));
  await mkdir(path.join(dir, "results"));
  await writeFile(path.join(dir, "results", "timing.json"), "{half");
  const lab = await loadLab(dir);
  assert.equal(lab.timing, null);
  assert.match(lab.problems[0], /^results\/timing\.json: /);
});
