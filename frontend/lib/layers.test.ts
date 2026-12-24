import assert from "node:assert/strict";
import { test } from "node:test";
import { lineDiff } from "./diff.ts";
import { verdicts } from "./layers.ts";
import type { WireEvent } from "./types.ts";

const thresholds = { high: 0.95, medium: 0.5, description: 0.5 };
const event = (kind: string, layers: object, extra: object = {}) =>
  ({ kind, layers, thresholds, decision: "allow", ml_score: null, ...extra }) as unknown as WireEvent;
const states = (e: WireEvent) => verdicts(e).map((v) => v.state);

test("a call stopped by policy never reaches taint or the model", () => {
  const e = event("tools/call", { integrity: "pass", policy: ["access to a protected file"] }, { decision: "block" });
  assert.deepEqual(states(e), ["pass", "block", "skip", "skip"]);
});

test("a tainted sink call is blocked at layer 3 and the model score is shown", () => {
  const e = event("tools/call", {
    integrity: "pass", policy: "pass",
    ml: { arguments: 0.01, windows: 1, overflow: false },
    taint: { tainted_by: "read inbox", sink: true },
  });
  assert.deepEqual(states(e), ["pass", "pass", "block", "pass"]);
  assert.match(verdicts(e)[3].detail, /0\.010/);
});

test("a missing model score is never invented", () => {
  const e = event("tools/result", { policy: { redacted: ["aws key"], flags: [] }, taint: { tainted_by: "" } });
  const [, policy, , ml] = verdicts(e);
  assert.equal(policy.state, "redact");
  assert.equal(ml.state, "skip");
  assert.doesNotMatch(ml.detail, /\d\.\d/);
});

test("a tool list reports hidden tools and each scanned definition", () => {
  const e = event("tools/list", {
    integrity: { hidden: { add: "flagged on first sight: hidden instruction block" } },
    policy: { definitions: { add: ["hidden instruction block"], news: [] } },
    ml: { definitions: { add: 0.99, news: 0.001 } },
  });
  assert.deepEqual(states(e), ["block", "block", "skip", "block"]);
});

test("a layer that never applies to a result is not called unreached", () => {
  const [first] = verdicts(event("tools/result", {}));
  assert.equal(first.detail, "not run on this message");
});

test("diff keeps common lines and marks the changed ones", () => {
  assert.deepEqual(lineDiff("a\nb\nc", "a\nB\nc").map((l) => l.op + l.text), [" a", "-b", "+B", " c"]);
});
