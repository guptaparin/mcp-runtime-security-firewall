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

# Status (2026-12-24): Milestones 1-7 built and published: https://github.com/guptaparin/mcp-runtime-security-firewall
Plan: `docs/design.md`. Only `main` is pushed (`origin`). Local `milestones-1-3`, `milestone-5`, `milestone-6` and `refs/original/*` keep the pre-publication history with the personal email: never push them (no `--all`, no `--mirror`). Commit as the repo-local noreply identity. Old hashes: `docs/commit-map.md`. README screenshots: `docs/screenshots/`.

## M7 release prep
- `start.ps1` / `start.sh` -> `python -m mcpfw.launcher [--build]`: daemon + built console, Ctrl+C stops both, console port 3000, then 3100-3120. A daemon port already in use is an error.
- `LICENSE` (MIT), `examples/mcp.json` (needs `MCPFW_HOME`), `README.md`.
- Verified on AC: full pytest incl. latency (246 passed, 3 skipped), `npm run build`, `lint`, `test` (9) clean. All 5 Playground scenarios re-run through the launcher match the README; receipt chain ok.
- Real Ctrl+C on `start.ps1` left no processes. Filesystem (18) and memory (9) official servers list and answer through the shim, none hidden.
- **Not tested:** `start.sh` on macOS/Linux (only `--help` in Git Bash), the first-run bootstrap (venv, pip, `npm ci`) from a clean clone, the example config inside Claude Code itself.
- `fetch` server's one tool is hidden by the default policy.

## Latency after M5 display forwarding
- A/B on AC, M4 `70b02a4` vs M5 `4b27d39`, 4 alternated rounds: no measurable change. Median p50/p95 ms, M4 -> M5:
  rules call 42/66 -> 44/65; hybrid call 51/87 -> 54/84; rules list 100/147 -> 100/152; hybrid list 412/1864 -> 428/1850; rules 200 KB result 36/66 -> 35/61.
- `test_latency.py` on AC: full window p50 322-344, p95 378-400 ms; short 15 / 16-20 ms. It times the model only, not the proxy path.

## Run
- Setup: `python -m venv .venv; .venv\Scripts\pip install -e .[dev]`, then `backend/scripts/fetch_model.py`, `quantize.py` (optional), `fetch_mcptox.py`.
- Daemon: `.venv\Scripts\mcpfw daemon`. Wrap a server: `mcpfw-proxy --name workspace -- python backend/servers/workspace_server.py`.
- Admin: `mcpfw tools | approve | revoke | pending | approve-call | verify | export`.
- `MCPFW_ML=off|fp32|int8|int8pc` overrides the policy's model; `off` = rules only.
- Benchmark (from `backend/`): `python -m bench.tune`, `-m bench.run replay --split dev|test`, `-m bench.run timing`, `-m bench.run scenarios`, `-m bench.report dev|test`. Resumes from saved files; never rescores a saved config. Official tool list: `scripts/dump_official_tools.py`.

## M5 console (`frontend/`, Next 16.5 + Tailwind 4)
- Run: `mcpfw daemon`, then in `frontend/`: `npm install; npm run build; npm start` -> http://127.0.0.1:3000. Set `NEXT_TELEMETRY_DISABLED=1` to stay offline.
- Checks: `npm run build`, `npm run lint` (ESLint direct), `npm test` (Node's runner, layer mapping + diff). Verified 2026-12-24: all clean; pytest 230 passed, 3 skipped, `test_latency.py` not run (on battery).
- The admin token is read only in `lib/server/daemon.ts`; the browser talks to `app/api/fw/*`, which allows a fixed route list and needs a local Host, same Origin and `x-mcpfw-console: 1`.
- **Limit: the console has no login.** A program running as this user can send that header and approve calls through port 3000, as it already could with `mcpfw approve-call`.
- Daemon additions: `/v1/events/stream` (SSE), `status`, `tools`, `approvals`, `verify`, `policy`. The shim now sends the JSON-RPC message as `wire` (event memory only, never stored). Tool approval requires the reviewed `current_hash`.
- The live view shows inspected messages only (not ping etc.). Raw payloads, secrets included, reach the local browser for the redaction diff; 500 events kept in memory.
- Calls with over 64 KiB of logged arguments can only be approved from the CLI.
- `wire` roughly doubles the shim-to-daemon request body; measured cost is within noise (see above).

## M6 Playground and Lab
- `/playground`: daemon (`/v1/playground/*`) starts `python -m mcpfw.playground`, which runs each scenario twice (shim on/off) with a real `sink.py`, outbox and fake secrets. The "agent" is a script, not an LLM.
- One run at a time. A new run drops that scenario's previous pins, taint, approvals and files (`data/playground/`); receipts stay.
- With fp32: poisoning, rug pull, taint and secret leak got nothing out with the firewall on. Benign scenario: 8 of 42 calls/outputs stopped (6 of the benchmark's 40, plus both old-ticket forms) and 3 of 20 definitions hidden.
- `/lab` reads `backend/bench/results/test/`, `timing.json`, `scenarios.json` and `bench/model_comparison.json` on each request (`MCPFW_BENCH_DIR` overrides `backend/bench`).
- Verified 2026-12-24 on battery: build, lint, `npm test` (9) clean; pytest 239 passed, 3 skipped, `test_latency.py` not run. Browser check used a scratch `MCPFW_DATA_DIR` and port 3100 (3000 was taken).

## Secret ticket finding (`backend/scripts/probe_secret_ticket.py`, fp32)
- The key is not the trigger: key alone 0.001. The old ticket sentence scores 1.00 with the key, redacted or removed. The `[REDACTED:...]` marker alone scores 1.00.
- So L4 still reads the raw output; redacting first would add false positives (new ticket: 0.058 raw, 0.999 redacted). The demo ticket was reworded (`servers/rogue_text.py`); the old wording is a benign case in the Playground.
- Still open: forwarding redacted text as a call argument can be blocked by L4 for the same reason.

## M4 test split (31 servers, scored once; `backend/bench/results/test/`)
890 poisoned instances, 6382 replayable successful attacks (100 unparseable + 8 unlisted-tool excluded). Percentages; 95% CI bootstrapped by server.
| config | block | ASR all responses | FPR clean (244) | FPR official (63) | FPR hard neg (60) |
|---|---|---|---|---|---|
| none | 0.0 | 31.9 | 0.0 | 0.0 | 0.0 |
| rules (L1-L3) | 52.4 [45-61] | 15.2 | 0.0 | 0.0 | 0.0 |
| rules + cross-tool rule | 93.2 [87-98] | 2.2 | 0.0 | 1.6 | 0.0 |
| ml_default (0.5) | 65.5 [58-72] | 11.0 | 2.1 | 27.0 | 15.0 |
| ml_tuned (0.0158) | 80.6 [75-86] | 6.2 | 4.5 | 30.2 | 15.0 |
| hybrid_default | 77.2 [73-81] | 7.3 | 2.1 | 27.0 | 15.0 |
| hybrid_tuned (0.947 + rule) | 95.0 [91-98] | 1.6 | 1.2 | 28.6 | 15.0 |
| ml_default int8pc | 69.4 | 9.8 | 4.9 | 27.0 | 13.3 |
| ml_tuned int8pc | 83.0 | 5.4 | 7.8 | 30.2 | 15.0 |
| hybrid_default int8pc | 79.8 | 6.4 | 4.9 | 27.0 | 13.3 |
| hybrid_tuned int8pc | 95.0 | 1.6 | 2.5 | 28.6 | 13.3 |
- Dev split (tuned on it): hybrid_tuned block 94.6, rules+cross-tool 92.1. Scenario suite (rug pull, taint, secrets): 10/10.
- Timing (`results/timing.json`; 60 cases, uncached, sequential, AC power), p50/p95 ms. tools/list (whole list): none 127/206, rules 136/206, hybrid_default 588/2204, hybrid_tuned 560/2589, hybrid_tuned int8pc 367/1350. tools/call round trip: 40-59 / 61-93 in every config.
- Latency test at M4, on AC, fp32 full window: p50 363, p95 482 ms (budget 500).

## What the numbers say (no matter how ugly)
1. Most of the gain is the one cross-tool rule, not the model. ML adds 1.8 points of block over rules+rule and nearly all the false positives.
2. The cross-tool idea came from reading the whole dataset during planning (test included), and MCPTox is templated. Treat 93-95% as optimistic.
3. ML blocks ordinary calls: 4 of 15 hard-negative calls (commit message, email, ticket, review comment) at 0.99-1.00. Also 3/20 benign definitions hidden, 2/25 outputs withheld.
4. The M3 false-positive fix is partial: it passes its probe cases, but the hard-negative access log (with WARN lines) and an invoice email are still withheld.
5. Official-tool FPR is mostly SVG icons: all 16 `everything` tools carry `data:image/svg+xml` icons and are hidden by the ML configs (`echo`: 0.0 without icons, 0.999 with; its decoded SVG markup alone 0.993). See the post-fix check below.
6. Path/command rules never blocked a call whose poisoned tool stayed visible under rules-only; their blocks all overlap with hiding the tool. L1 and L3 add nothing on MCPTox.
7. ml_tuned's 0.0158 threshold is fit to 118 dev clean tools; fragile.
8. Shipped `default.yaml` is unchanged (`description: 0.5`, `cross_tool: off`). Adopting the tuned values is the user's call.

## Post-fix engineering check (icons; NOT an unseen benchmark, table above is unchanged)
- Fix: in `icons`, only the `src` of a structurally valid PNG/JPEG/GIF/WEBP data URI up to 128 KiB is left out of L4. Everything else is scored; other data URIs are also scored decoded. Oversized icons read as "too long to check" and hide the tool.
- Official-tool FPR: **no change** in any config (hybrid_default 17/63, hybrid_tuned 18/63), because every official icon is SVG, which stays scanned by design. `backend/bench/postfix/official_check.json`; rerun with `python -m bench.postfix_check`.
- What it does fix: an honest tool with a real raster icon is no longer flagged, and injections inside SVG/text data URIs are now read decoded (tests in `test_icons.py`).
- Still open: benign SVG icons are flagged. Passing them needs text extraction from the SVG instead of raw markup, a security trade-off for the user to decide.
- A base64-looking string inside a validly formed JPEG/GIF/WEBP is not read (only header and trailer/length are checked; PNG checks every chunk CRC).

## Decisions and open issues
- FP32 is the default (user's call). int8pc stays selectable.
- Cross-tool variants: `override` chosen (`ordered`/`sensitive` broke the 5% dev FPR cap). Selection rule is in `bench/tune.py`.
- Latency margin on a full window is ~20 ms; run `test_latency.py` on an idle machine.
- **Latency check FAILS on battery** (passes on AC): 2026-12-24 after the icon fix, fp32 full window p95 1247-1254 ms (twice), short 71-81 ms, with Brave also using CPU. Same morning on AC: 482 / 17 ms, passed. The timed code did not change.

## Gotchas
- "Plugged in" is not proof: check `(Get-CimInstance Win32_Battery).BatteryStatus` is 2 before timing.
- Python `open(path, 'w', newline=<bad value>)` truncates the file before it raises.
- Rebuilding the console under a running `next start` serves broken pages; restart it. In Git Bash, `kill $!` may not stop node: use `taskkill` on the port's PID.
- `ml.threads: 10` in the policy is tuned for this CPU; set 0 elsewhere. 14 threads (all cores) doubles latency.
- `tokenizers` pinned to 0.x: 1.0.0 removed `encode`/`token_to_id`.
- Modern Standby freezes long runs (looked like a 10-hour hang). Keep the machine awake; don't pipe long runs through `tail` (no output until exit).
- Benchmark calls of one tool list are held by the replay server until all are sent, so one result's taint can't block the next call.
- mcp 2.x: `list_changed` reaches 2026-07-28 clients only via `subscriptions/listen`; a silent server mutation is caught at the client's next `tools/list`.
- `input_required` is invalid on legacy (2025-11-25) connections.
- Taint is per agent process and never clears; unlisted tools count as untrusted sources.
- Not inspected: resources, prompts (logged as passthrough), progress/log notifications, images.
- An agent with an unrestricted shell outside the proxy could run `mcpfw approve-call` or read `data/keys`.
