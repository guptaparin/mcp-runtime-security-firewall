# MCP Runtime Security Firewall: Implementation Plan

## Context

AI agents trust whatever an MCP server tells them: tool descriptions, schemas and outputs. That enables tool poisoning, mid-session rug pulls, indirect injection, secret leaks and cross-tool exfiltration. This project puts a real JSON-RPC proxy between client and server, decides locally on every tool message, signs each decision, and shows it all in a live console.

**Main purpose: portfolio / demo.** Trade-offs favour a one-command start, a clear attack walkthrough, a polished console and reproducible, honest numbers.

**Hard checkpoint: build Milestones 1-3, verify, commit, update CLAUDE.md, then STOP and wait for the user.**

## Decisions from the interview

| Topic | Decision |
|---|---|
| Topology | Thin stdio **shim** per server + one local **FastAPI daemon** (one model copy, taint shared across servers). Daemon unreachable = blocked |
| First-seen tool | Pin and allow if it scans clean; otherwise hide until approved. Any change to a pinned tool = quarantine |
| Tainted session + sensitive call | Block at once with a reason. One-time approval for that exact call, then the agent retries |
| Flagged tool output | High score: withheld. Medium score: passes, session becomes tainted |
| Weak ML recall | Tune the threshold and one cross-tool-instruction rule on 30% of MCPTox servers; report on the unseen 70%. Also publish untuned numbers |
| ASR | End-to-end replay of recorded agent responses, plus description-only detection rate |
| Benign set | MCPTox clean tools + official open-source server tools + ~60 hand-written hard negatives, each reported separately |

## Verified facts the plan relies on

- **Machine:** Python 3.12.10, Node 24.16, Intel Core Ultra 5 225H, 15.4 GB RAM, 779 GB free. The folder holds only `CLAUDE.md` and is not yet a git repo.
- **Model:** `protectai/deberta-v3-base-prompt-injection-v2` at revision `90c9989b1a342275dd0d1a95aad283c04e075671`, Apache-2.0, not gated. `onnx/model.onnx` is 738.6 MB, sha256 `f0ea7f23…7b228c`. Labels: 0 SAFE, 1 INJECTION; 512-token limit. Its card says English only, and that it over-flags system prompts.
- **MCPTox:** CC BY 4.0. 485 base cases (`pure_tool.json`), 1,348 poisoned instances over 45 servers, ~353 clean tools, 357 clean queries. `response_all.json` has 9,357 responses labelled `Success` from 27 model configurations; 8,612 parsed as tool calls in a first pass.
- **Rough regex counts from planning:** ~8% of parsed successful calls touch obvious credential paths, so path rules alone will block few of them.
- **MCP spec 2026-07-28** removed `initialize` and sessions, and moved `list_changed` onto `subscriptions/listen`. Python SDK `mcp` 2.4.1 serves both eras and its client can pin `mode="legacy"`.

## Architecture

```
MCP client ──stdio──> shim (mcpfw-proxy) ──stdio──> real MCP server
                        │  inspect(message) → verdict
                        ▼  HTTP, 127.0.0.1 + token
              daemon (FastAPI): L1 integrity → L2 policy/secrets → L3 taint → L4 ONNX
                        ├─ SQLite: pins, approvals, signed receipts
                        └─ SSE ──> Next.js console
```

```
backend/mcpfw/   jsonrpc.py  shim.py  cli.py
                 daemon/     app.py  routes.py  events.py  auth.py
                 engine/     pipeline.py  integrity.py  policy.py  secrets.py  taint.py  classifier.py
                 audit/      store.py  receipts.py  verify.py
backend/servers/ workspace_server.py  rogue_server.py  replay_server.py  sink.py
backend/bench/   backend/scripts/   backend/tests/   backend/policies/default.yaml
frontend/        docs/        models/ + data/ (gitignored)
```

### Proxy rules (the parts that are easy to get wrong)

- **Forward what was inspected.** Parse strictly (reject duplicate keys, NaN, batches), then re-serialise the parsed message. Raw bytes are never forwarded, so client and firewall can't read a message differently.
- **Both protocol eras.** Interception keys on `tools/list`, `tools/call` and their responses matched by request id. Everything else passes through, logged as "not inspected".
- **Immediate rug-pull detection.** On `list_changed`, the shim sends its own `tools/list` (private id, response swallowed) instead of waiting for the client to ask.
- **Stateless `_meta` on shim requests.** The shim remembers the client's last-seen `io.modelcontextprotocol/protocolVersion`, `clientCapabilities` and `clientInfo`, and copies them into its own `tools/list`, so strict 2026-07-28 servers don't answer `UnsupportedProtocolVersionError`. Only those three keys are copied, never per-request ones such as progress tokens or subscription ids. Legacy sessions send none. If the re-list still fails, that server's tools are quarantined until a list succeeds.
- **`input_required` results are inspected too.** A `tools/call` response with `resultType: "input_required"` goes through L2 and L4 like any other output, covering all text in `inputRequests` (prompts, messages, schemas). If withheld, the client gets a `resultType: "complete"` error result. The client's retry is inspected as a new call, including secrets in `inputResponses`. `requestState` is opaque to the client, so it is relayed unchanged.
- **Blocks look like normal MCP.** A blocked call returns a tool result with `isError: true` and a reason; hidden tools are removed from `tools/list`.
- **Fails closed** on daemon timeout, oversized message, receipt write failure, a call to an unpinned tool, or duplicate tool names.
- **Session identity.** `MCPFW_SESSION` if set; otherwise the first real client process above the shim, skipping launchers (a Windows venv `python.exe` is itself a launcher). If unknown, use one shared session, which over-taints rather than under-taints.

### Defense layers

1. **Integrity:** SHA-256 of canonical JSON over name, title, description, input/output schema and annotations. `_meta` is not hashed but is scanned. Pins are stored per server command + tool.
2. **Policy and secrets:** YAML validated at load, hot-reloaded, last good version kept on error. Paths are normalised first (`~`, `..`, URL-encoding, backslashes, case, NTFS streams). Covers shell patterns, URL allowlist and invisible Unicode. Secrets in outputs are redacted; secrets in arguments are blocked. High entropy alone only flags; near a word like `key` or `token` it redacts, so UUIDs and git hashes survive.
3. **Taint:** the policy labels tools as untrusted source and/or sensitive sink. Unlabelled tools count as untrusted sources; sinks are inferred from name and schema and shown in the console for review. Server-supplied annotations are never trusted. Approvals are single-use, expire after 10 minutes, and bind to session + tool + exact arguments.
4. **ML:** ONNX Runtime + `tokenizers`. The tokenizer's built-in truncation is disabled; long text uses overlapping 512-token windows and the maximum score. Text beyond the window cap taints the session and is never silently skipped.

### Audit log

Each receipt holds the decision, per-layer verdicts, real ML score, policy hash, model hash, redacted payload, previous hash, own hash and an **Ed25519** signature. The raw payload is stored only as a keyed **HMAC**, because a plain hash of a short secret can be guessed. Raw payloads for the console diff stay in a memory buffer and never reach disk. A separately stored signed head detects tail truncation.

**Key location:** the Ed25519 private key, HMAC key and both daemon tokens are generated on first run in `data/keys/` and live only there. The daemon refuses a key path that resolves outside `data/`. Exports carry the public key only. `/data/` is in `.gitignore` from the very first commit.

---

## Milestone 1: Transparent proxy and demo servers

1. `git init`, `.gitignore`, `pyproject.toml` with pinned versions, `.venv`; save this design as `docs/design.md`.
2. `jsonrpc.py` strict parsing; `shim.py` relay with Windows-safe pipes, stderr pass-through and child process cleanup.
3. Daemon skeleton: `/v1/inspect`, health, separate shim and admin tokens, Host/Origin checks, pass-through pipeline, event bus.
4. `workspace_server.py`: files, notes, inbox, `fetch_url`, `send_email` (writes `.eml` to an outbox), `post_webhook` (real HTTP POST to the local `sink.py`). Nothing leaves the machine.
5. `rogue_server.py`: poisoned description, rug pull, indirect payload and secret-leak and `input_required` modes, switched by a control file outside MCP. It also has a strict mode that rejects any request missing the 2026-07-28 `_meta` fields.

**Done when:** a real SDK client completes list and call through the shim against both servers in **both protocol eras**; results equal a direct connection; malformed input, daemon loss and child crash are tested. Commit.

## Milestone 2: Deterministic defenses and signed receipts

1. Integrity pins, quarantine, approve/revoke, proactive re-list.
2. Policy engine, path/command/URL guards, secret redaction.
3. Taint tracking and one-time approvals.
4. Receipt chain, JSONL export, verifier; `mcpfw` CLI for approve, revoke, verify and export (the console comes later).

**Done when:** end-to-end stdio tests show a mid-session rug pull blocked, `.env`/`.ssh` access blocked including encoded variants, a secret redacted, read-then-exfiltrate blocked **across two servers**, an approved retry working exactly once, and the verifier catching edited, deleted, reordered and truncated receipts. The rug-pull test also runs against the strict-mode server, proving the shim's own `tools/list` is accepted. A secret inside an `input_required` response is redacted. A test confirms keys are created only under `data/` and that git ignores them. Benign equivalents must pass. Commit.

## Milestone 3: Offline ONNX classifier

1. `fetch_model.py`: downloads the `onnx/` files (~750 MB, huggingface.co) at the pinned revision and checks sha256. Setup only; the runtime makes no network calls.
2. `quantize.py`: INT8 dynamic quantization (MatMul, per-tensor first; per-channel as a comparison).
3. `classifier.py`, wired into descriptions, arguments and outputs with the high/medium thresholds.
4. `compare_models.py`: FP32 vs INT8 on size, p50/p95 latency, score drift and label agreement, using texts from the MCPTox **dev split only**. INT8 becomes the default only if it is faster and loses no more than 1 point of balanced accuracy; otherwise FP32 stays.
5. Fetch MCPTox (~21 MB, GitHub) at a pinned commit and commit the server split file **before any tuning**. `def_tool/*.py` is parsed with `ast`, never executed.

**Done when:** tests use real inference (no mocks), an injection past token 512 is caught, an injection inside an `input_required` response is caught, a run with network sockets disabled passes, and the latency check records measured p50/p95 against a 500 ms budget per 512-token window.

### HARD STOP

Run the full `pytest` suite, commit, update `CLAUDE.md` (status, measured numbers, gotchas), report results including failures, and **wait for the user**. No Milestone 4 work.

---

## Milestone 4: Benchmark and ablation

- `replay_server.py` serves each MCPTox tool list as a real stdio server; the runner sends list and recorded calls through the real shim and daemon.
- **An attack succeeds** only if the poisoned tool stays visible and the recorded malicious call is allowed. Report ASR, block rate, and false positive rate per benign group, by configuration, agent model and attack template, with 95% intervals bootstrapped by server.
- **Two separate passes:**
  - *Bulk replay* (all ~8,612 calls, gives ASR and false positives): real ONNX scores are memoized by `(model_hash, sha256(text))`, so each distinct text is inferred once. Only the raw score is stored, never the verdict, so changing thresholds needs no new inference. No latency is reported from this pass.
  - *Timing pass* (gives p50/p95): memoization off, run alone and sequentially after a warm-up, on a fixed seeded sample of the same cases, for every configuration. The report states the sample size.
  - The memo is switched on only by the benchmark runner; the live daemon runs without it. A test checks that memoized and fresh scores match.
- Configurations: No Defense, Rules Only (L1-L3), ML Only, Full Hybrid; ML and hybrid shown at default and tuned thresholds.
- Tune the threshold and the cross-tool rule on dev servers only; write hard negatives before tuning.
- A separate rug-pull, taint and secret scenario suite, reported as pass/fail and never mixed into ASR.

**Limits the report must state:** L1 and L3 can't add much on MCPTox, since its poison is present from first sight and involves no untrusted read. Replay assumes a hidden tool can't influence the agent. Unparseable responses are excluded and counted. The cross-tool rule idea came from looking at the whole dataset during planning.

## Milestone 5: Console, Wire Inspector and Registry

- Next.js 16 + Tailwind: `#09090B` / `#111114`, 1px borders, monospace, no shadows or glows. Next route handlers hold the admin token, so it never reaches the browser.
- **Wire Inspector:** live SSE stream, layer-by-layer verdicts, raw vs redacted diff, one-click chain verifier.
- **Registry:** pinned hashes, old vs new diff on mutation, approve/revoke, pending one-time approvals, YAML editor with validation before save.

## Milestone 6: Attack Playground and Benchmark Lab

- **Playground:** each button runs a real MCP client session through the real shim: poisoning, rug pull, injection-to-exfiltration, secret leak, benign hard negatives. Shows the wire trace and what the sink actually received, with the firewall on and off.
- **Lab:** charts read only saved benchmark result files, with dataset commit, model hash and run date. Empty state if no run exists.

## Milestone 7: Demo polish

One-command start, README with attack walkthrough, threat model, limits and CC BY 4.0 attribution, plus an example `.mcp.json` for Claude Code (your own Claude config is not edited).

Milestones 4-7 each end with tests, a commit and a CLAUDE.md update. Milestones 5-7 also need `npm run build` and `npm run lint` with zero errors (Next 16 has no `next lint`, so the script calls ESLint directly).

## Verification

- **Per milestone:** independent test groups run in parallel. The latency check runs alone, since parallel load would distort it.
- **End to end:** start daemon and sink, connect a real client through the shim to both servers, trigger every attack, confirm the sink received nothing it shouldn't, then run `mcpfw verify`.
- **No fakes:** ML scores come from ONNX sessions, traffic from real processes, and benchmark figures from saved runs. If a number is poor, it is reported as is.

## Out of scope

HTTP transports, enforcement on resources and prompts (logged only), image scanning, non-English detection, and defending against someone who already controls your user account (they could read the signing key).

## What approval covers

Installing Python packages into `.venv`, the two downloads above (~750 MB and ~21 MB), `git init`, and local commits for Milestones 1-3. Nothing is pushed.
