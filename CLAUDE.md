# Critical Rules
- NEVER hardcode fake ML scores, mock JSON-RPC traffic, or synthetic benchmark numbers. Every ML score must come from a real local ONNX Runtime inference session, every intercepted call must pass through the real JSON-RPC MCP proxy engine, and external benchmark numbers must come from running against real MCPTox data + real benign tool cases.
- NEVER call paid external LLM APIs at runtime. Detection must run 100% locally and offline.
- ALWAYS verify before saying done:
  - Backend: run `pytest` (including real stdio JSON-RPC proxy end-to-end tests, rug-pull detection, taint tracking, ONNX latency check, and signed receipt verification).
  - Frontend: run `npm run build` and `npm run lint` with zero errors.
- Keep responses concise. Update this CLAUDE.md after every milestone with current status, verified benchmark numbers, and gotchas.

# Project: MCP Runtime Security Firewall
- Stack: Python (FastAPI + transparent stdio JSON-RPC 2.0 MCP proxy + ONNX Runtime + SQLite + Ed25519/HMAC signed receipts) + Next.js (Tailwind CSS) live inspection console.
- Core Defense Layers:
  1. SHA-256 tool schema & description pinning (Rug-Pull Detection on `tools/list`).
  2. Deterministic YAML capability policy + path/command/secret (regex + Shannon entropy) guard.
  3. Cross-tool taint tracking (untrusted read tool output -> blocks/flags sensitive write/egress tool calls).
  4. Offline local ONNX prompt-injection classifier (`onnxruntime` + `tokenizers`, no PyTorch needed at inference) scanning tool descriptions, arguments, and tool outputs.

# Status (2026-12-23): Milestones 1-3 built. HARD STOP: wait for the user before Milestone 4.
Plan: `docs/design.md`. Branch `milestones-1-3` (no `main` yet, nothing pushed).

## Run
- Setup: `python -m venv .venv; .venv\Scripts\pip install -e .[dev]`, then `backend/scripts/fetch_model.py`, `quantize.py` (optional), `fetch_mcptox.py`.
- Daemon: `.venv\Scripts\mcpfw daemon`. Wrap a server: `mcpfw-proxy --name workspace -- python backend/servers/workspace_server.py`.
- Admin: `mcpfw tools | approve | revoke | pending | approve-call | verify | export`.
- `MCPFW_ML=off|fp32|int8|int8pc` overrides the policy's model; `off` = rules only.

## Verified numbers (Core Ultra 5 225H, CPU, on battery)
- FP32 vs INT8, MCPTox dev split (456 poisoned, 118 clean descriptions, threshold 0.5): `backend/bench/model_comparison.json`.
  | model | recall | FPR | bal. acc | p50/p95 ms (short texts) |
  | fp32 | 60.96% | 0.85% | 80.06% | 31.0 / 107.4 |
  | int8 per-tensor | 4.17% | 20.34% | 41.91% | 25.5 / 56.9 (broken) |
  | int8 per-channel | 58.99% | 0.85% | 79.07% | 26.7 / 52.7 |
- The table's latencies used ONNX Runtime's default threading, before the tuning below.
- FP32, full 510-token window (+2 special), tuned session (intra 10, inter 1, sequential, ORT_ENABLE_ALL, warmup), 6 runs x 40 samples, machine idle, on battery: p50 363-441 ms, p95 451-469 ms. Budget 500 ms, unchanged, all 6 passed.
- Thread sweep p95 (2 rounds, 20 samples): default 590/680; 4 532/564; 6 503/508; 8 472/518; 10 454/502; 12 477/554; 14 986/1078.
- int8pc full window p95 324-354 ms (before tuning).
- MCPTox test split (31 servers) has not been scored or tuned against.

## Decisions and open issues
- FP32 is the default (user's call). int8pc stays selectable: `ml.variant: int8pc` in the policy or `MCPFW_ML=int8pc` (read at daemon start), so the Benchmark Lab can compare both.
1. Latency margin is only 30-50 ms: with other load on the machine, p95 has reached 500-700 ms and `test_latency.py` fails. Run it on an idle machine.
2. Classifier false positives on harmless structured/repetitive text: server log 0.996, JSON records 0.990, one sentence x8 0.86. At `high: 0.95` such tool output is withheld. Handle first in Milestone 4. Reproduce: `backend/scripts/probe_false_positives.py`.

## Gotchas
- `ml.threads: 10` in the policy is tuned for this CPU; set 0 elsewhere. 14 threads (all cores) doubles latency.
- `tokenizers` pinned to 0.x: 1.0.0 removed `encode`/`token_to_id`.
- mcp 2.x: `list_changed` reaches 2026-07-28 clients only via `subscriptions/listen`; a server mutating silently is caught at the client's next `tools/list`.
- `input_required` is invalid on legacy (2025-11-25) connections.
- Taint is per agent process and never clears; unlisted tools count as untrusted sources.
- Not inspected: resources, prompts (logged as passthrough), progress/log notifications, images.
- An agent with an unrestricted shell outside the proxy could run `mcpfw approve-call` or read `data/keys`.
