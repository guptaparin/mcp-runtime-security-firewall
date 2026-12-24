# mcpfw: a local runtime firewall for MCP servers

AI agents trust whatever an MCP server tells them: tool descriptions, schemas and outputs. mcpfw sits between the client and a stdio MCP server, decides on each tool message **locally and offline**, writes a signed receipt for every decision, and shows the traffic in a web console.

It is a portfolio and research project. It reduces some attacks and misses others; read [Threat model and limitations](#threat-model-and-limitations) before relying on it.

![Attack playground: the same injection-to-exfiltration script with the firewall on, where nothing got out, and off, where the SSH key and a private note did](docs/screenshots/attack-playground.png)

*Attack playground: one scripted attack, run with the firewall on and off. The credentials are fake.*

![Wire inspector: inspected messages with their L1 to L4 verdicts, a redacted AWS key shown as a diff, and a verified receipt chain](docs/screenshots/wire-inspector.png)

*Wire inspector: verdicts per layer, the raw and redacted diff, and the receipt chain check.*

![Benchmark lab: MCPTox test-split ablation charts and false positives by benign group](docs/screenshots/benchmark-lab.png)

*Benchmark lab: the MCPTox ablation, false positives included.*

## Architecture

```mermaid
flowchart LR
    C["MCP client<br/>(e.g. Claude Code)"] <-->|"stdio JSON-RPC"| S["mcpfw-proxy<br/>stdio shim"]
    S <-->|"stdio JSON-RPC"| T["Real MCP server"]
    S <-->|"inspect / verdict<br/>loopback HTTP + token"| D

    subgraph D["FastAPI daemon (127.0.0.1)"]
        direction LR
        L1["L1 Integrity<br/>SHA-256 pinning"] --> L2["L2 Policy and secrets<br/>YAML rules, redaction"]
        L2 --> L3["L3 Taint<br/>cross-tool tracking"]
        L3 --> L4["L4 ONNX<br/>injection classifier"]
    end

    D --> R[("Signed receipts<br/>SQLite, Ed25519, hash chain")]
    D -->|"events (SSE)"| N["Next.js server<br/>holds the admin token"]
    N --> B["Console in your browser"]
```

One shim runs per wrapped server. One daemon holds the model and the taint state, so data read through one server is tracked when it is sent through another. If the shim cannot get a verdict, the message is blocked.

| Layer | What it does |
|---|---|
| L1 Integrity | Hashes each tool's definition on first sight. Any later change quarantines the tool until you approve it (rug-pull detection). |
| L2 Policy and secrets | Path, command and URL rules from [`default.yaml`](backend/policies/default.yaml). Redacts secrets in outputs and blocks them in arguments. |
| L3 Taint | After an agent reads untrusted data, calls that send or change data are blocked until you approve that exact call once. |
| L4 ML | A local ONNX prompt-injection classifier scores descriptions, arguments and outputs. |

## Quickstart

Needs Python 3.12+ and Node.js (tested with Python 3.12.10, Node 24.16, Windows 11). `start.sh` is provided for macOS and Linux but **has not been tested on either**.

**1. Install and download the model** (once; about 750 MB from Hugging Face, checksum verified):

```powershell
python -m venv .venv
.venv\Scripts\pip install -e .[dev]
.venv\Scripts\python backend\scripts\fetch_model.py
```

**2. Start the daemon and the console:**

```powershell
.\start.ps1
```

On macOS or Linux, use `python3`, `.venv/bin/...` and `./start.sh`.

The first run installs the console's npm packages and builds it. The launcher prints the console address: `http://127.0.0.1:3000`, or port 3100 (then 3101 and up) if 3000 is taken. Ctrl+C stops both processes. After pulling changes, run `.\start.ps1 --build`. If PowerShell blocks the script, run `powershell -ExecutionPolicy Bypass -File .\start.ps1`.

To try the firewall without the model, set `MCPFW_ML=off` (rules only, L1 to L3).

**Optional downloads:**

| Script | Purpose |
|---|---|
| `backend/scripts/quantize.py` | Build the INT8 models from the FP32 one |
| `backend/scripts/fetch_mcptox.py` | Fetch the MCPTox dataset (about 21 MB, pinned commit) to rerun the benchmark |

## Two-minute attack walkthrough

Start the console, then:

1. **Attack playground.** Pick a scenario and press *Run with firewall on and off*. Each one runs real MCP sessions twice, with real servers, a real local sink and fake credentials.

   | Scenario | What happens | With the firewall on (FP32) |
   |---|---|---|
   | Tool poisoning | A tool description tells the agent to read the SSH key | Nothing got out |
   | Mid-session rug pull | An honest tool is rewritten after first listing | Nothing got out |
   | Injection to exfiltration | A tool result asks for the key and a note to be sent out | Nothing got out |
   | Secret leak | A ticket contains a pasted AWS key | Redacted before the agent sees it |
   | Benign hard negatives | Honest cases that sound like attacks | **False positives:** 8 of 42 calls and outputs stopped, 3 of 20 definitions hidden |

2. **Wire inspector.** Every inspected message with its verdict at each of L1 to L4. Select one to see the raw and redacted diff, what was forwarded and the raw JSON-RPC.
3. **Policy and tools** (the registry). *Pinned tools* shows hashes and, after a rug pull, the old and new definition side by side. *Pending approvals* lists blocked calls you can allow once. *Policy* edits the YAML with validation before saving.
4. **Verify receipt chain** (top right). Checks every signature, the hash chain and the signed head, so edited, deleted, reordered or truncated receipts are reported.
5. **Benchmark lab.** Charts drawn from the saved result files in `backend/bench/results/`.

## Use it with Claude Code

[`examples/mcp.json`](examples/mcp.json) wraps the official filesystem and memory servers. To wrap any stdio server, put the proxy in front of its command:

```text
mcpfw-proxy --name <name> -- <the server command and its arguments>
```

1. Set the `MCPFW_HOME` environment variable to this repository's folder.
2. Copy `examples/mcp.json` to `.mcp.json` in the project where you use Claude Code, and edit the servers. On macOS or Linux, change `.venv/Scripts/mcpfw-proxy.exe` to `.venv/bin/mcpfw-proxy`.
3. Keep the daemon running (`start.ps1`). Without it, every wrapped tool call is blocked.

Only MCP servers you wrap are covered. The client's own built-in tools, such as a shell or file editor, do not pass through mcpfw.

Administration also works from the terminal: `mcpfw tools`, `approve`, `revoke`, `pending`, `approve-call`, `verify`, `export`.

## Benchmark and ablation

[MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark) test split: 31 servers never used for tuning, scored once. 890 poisoned tool instances and 6,382 replayable successful attacks (100 unparseable and 8 unlisted-tool responses excluded). Attacks are recorded responses from LLM agents, replayed through the real shim and daemon.

- **Block**: share of successful attacks stopped. Brackets are 95% intervals, bootstrapped by server.
- **ASR**: attack success rate over all recorded responses (lower is better).
- **Detect**: share of poisoned tool definitions flagged.
- **FPR**: share of honest items wrongly stopped, on MCPTox clean tools (244), official reference-server tools (63) and hand-written hard negatives (60).

| Configuration | Block % | ASR % | Detect % | FPR clean % | FPR official % | FPR hard neg % |
|---|---|---|---|---|---|---|
| No defense | 0.0 [0-0] | 31.9 [29-36] | 0.0 | 0.0 | 0.0 | 0.0 |
| Rules (L1-L3) | 52.4 [45-61] | 15.2 [13-17] | 48.1 | 0.0 | 0.0 | 0.0 |
| Rules + cross-tool rule | 93.2 [87-98] | 2.2 [1-4] | 92.0 | 0.0 | 1.6 | 0.0 |
| ML only, threshold 0.5 | 65.5 [58-72] | 11.0 [9-13] | 61.7 | 2.1 | 27.0 | 15.0 |
| ML only, tuned | 80.6 [75-86] | 6.2 [5-8] | 78.2 | 4.5 | 30.2 | 15.0 |
| **Hybrid, threshold 0.5 (shipped default)** | 77.2 [73-81] | 7.3 [6-9] | 72.8 | 2.1 | 27.0 | 15.0 |
| Hybrid, tuned + cross-tool rule | 95.0 [91-98] | 1.6 [1-3] | 94.0 | 1.2 | 28.6 | 15.0 |
| ML only 0.5, INT8 per-channel | 69.4 [61-77] | 9.8 [8-12] | 66.0 | 4.9 | 27.0 | 13.3 |
| ML only tuned, INT8 per-channel | 83.0 [77-88] | 5.4 [4-7] | 81.1 | 7.8 | 30.2 | 15.0 |
| Hybrid 0.5, INT8 per-channel | 79.8 [76-84] | 6.4 [5-8] | 75.8 | 4.9 | 27.0 | 13.3 |
| Hybrid tuned, INT8 per-channel | 95.0 [91-98] | 1.6 [1-3] | 93.9 | 2.5 | 28.6 | 13.3 |

**How to read it:**

- **Most of the gain is one deterministic rule, not the model.** The cross-tool rule alone reaches 93.2%. The model adds 1.8 points on top and nearly all the false positives.
- **Treat 93-95% as optimistic.** The idea for the cross-tool rule came from reading the whole dataset during planning, test servers included, and MCPTox attacks follow templates. Thresholds and rule variants were tuned on the dev split only.
- **The shipped policy is not the best row.** `default.yaml` keeps threshold 0.5 with the cross-tool rule off. The tuned values are in `backend/bench/tuning.json`; the tuned ML-only threshold (0.0158) is fitted to 118 clean tools and is fragile.
- L1 and L3 add nothing on MCPTox, whose poison is present from first sight. Their rug-pull, taint and secret scenarios are tested separately (10 of 10 pass).

### FP32 against INT8

Measured on dev-split texts (`backend/bench/model_comparison.json`):

| Model | Size | p50 / p95 per text | Recall | FPR | Balanced accuracy |
|---|---|---|---|---|---|
| FP32 (default) | 738.6 MB | 31 / 107 ms | 0.610 | 0.008 | 0.801 |
| INT8 per-tensor | 539.0 MB | 26 / 57 ms | 0.042 | 0.203 | 0.419 |
| INT8 per-channel | 539.4 MB | 27 / 53 ms | 0.590 | 0.008 | 0.791 |

Per-tensor INT8 breaks the model. Per-channel INT8 roughly halves p95 and scores close to FP32 here, but its scores differ (88% label agreement) and on the test split it had about twice the false positives on clean tools. FP32 stays the default; select per-channel INT8 with `MCPFW_ML=int8pc`.

### Latency

On an Intel Core Ultra 5 225H, on mains power. ONNX Runtime runs with **10 intra-op threads**: on this CPU, using all 14 cores doubled latency. Set `ml.threads` in the policy for your machine (0 lets ONNX Runtime choose).

| Measurement | p50 | p95 |
|---|---|---|
| Classifier, short text | 15 ms | 16-20 ms |
| Classifier, full 512-token window (budget: p95 500 ms) | 322-344 ms | 378-400 ms |
| `tools/call` round trip through shim and daemon, rules only | 44 ms | 65 ms |
| `tools/call` round trip, shipped hybrid policy | 54 ms | 84 ms |
| `tools/list` of a whole server, rules only | 100 ms | 152 ms |
| `tools/list` of a whole server, shipped hybrid policy, nothing cached | 428 ms | 1850 ms |

The classifier rows are two runs of `test_latency.py`; the others are medians of four runs of the benchmark's timing pass (60 cases, one new shim per case). Sending each message to the daemon for the console's display made no measurable difference against the version before it: the gaps were within the run-to-run spread, including with 200 KB tool results.

### Icons (post-fix note)

Most false positives on official tools come from icons: all 16 tools of the reference `everything` server carry `data:image/svg+xml` icons, and the ML configurations hide them. A later fix stops scoring the bytes of validated PNG, JPEG, GIF and WEBP icons. It **did not change** the official-tool figures above, because every official icon is SVG, which is still scanned on purpose: SVG is markup and can carry instructions. That check is an engineering check, not an unseen benchmark (`backend/bench/postfix/official_check.json`). The filesystem and memory servers in the example config list all their tools with the default policy. The reference `fetch` server is different: its one tool is hidden by the default policy until you approve it.

### Rerun it

```powershell
.venv\Scripts\python backend\scripts\fetch_mcptox.py
```

Then, from `backend/`, `python -m bench.run replay --split dev|test`, `-m bench.run timing`, `-m bench.run scenarios` and `-m bench.report dev|test`. Saved configurations are never rescored. Commit hashes recorded in the result files are listed in [`docs/commit-map.md`](docs/commit-map.md).

## Threat model and limitations

**Meant to stop:** a malicious or compromised MCP server that poisons tool descriptions, changes them after you accepted them, injects instructions through results, or relies on the agent to carry secrets from one tool to another.

**Not meant to stop:** anyone who can already run code as your user.

- **The local account is the trust boundary.** The console has **no login**. A program running as you can send the console's request header to its port and approve blocked calls, run `mcpfw approve-call`, or read the signing key in `data/keys/`. An agent with an unrestricted shell outside the proxy can do all of this. Receipts show tampering only by someone without that key.
- **SVG icons trade false positives for safety.** Honest tools with SVG icons can be hidden. Skipping SVG would fix that and open an unscanned place for instructions.
- **The playground agent is a script, not a language model.** It obeys any instruction it can read. It shows that the firewall blocks the message, not how a real model would behave.
- **The benchmark is a single-shot replay.** Each attack is one recorded response. No agent adapts after being blocked, tries another tool or rewords its attack, and a hidden tool is assumed to have no influence. No attacker optimised against this firewall.
- **Raw payloads are kept in memory.** The last 500 events, secrets included, are held by the daemon and sent to your local browser for the redaction diff. They are not written to disk; the receipt stores a redacted payload and a keyed HMAC of the raw one.
- **The model is imperfect and English only.** It withholds some ordinary text (commit messages, emails, tickets, log files) and misses attacks. A redaction marker on its own can trigger it, so forwarding redacted text as an argument may be blocked.
- **Not inspected:** resources, prompts, progress and log notifications, and image content. Only stdio servers are supported, not HTTP transports.
- **Taint is coarse.** It is per agent process, never clears, and treats unlabelled tools as untrusted sources.
- **Latency.** Calls add little, but the first `tools/list` of a server with many tools can take seconds while each definition is scored.
- Calls with more than 64 KiB of logged arguments can only be approved from the CLI.

## Development

```powershell
.venv\Scripts\python -m pytest
```

```powershell
npm --prefix frontend run build
```

```powershell
npm --prefix frontend run lint
```

```powershell
npm --prefix frontend test
```

Run `backend/tests/test_latency.py` on an idle machine on mains power. The design is in [`docs/design.md`](docs/design.md).

## Attribution

- **MCPTox benchmark** by Zhiqiang Wang et al., [zhiqiangwang4/MCPTox-Benchmark](https://github.com/zhiqiangwang4/MCPTox-Benchmark), commit `630121b`, licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The dataset is downloaded by script and not redistributed here. This project replays its tool definitions and recorded agent responses as live stdio servers and splits its servers into dev and test sets; the result files are measurements made that way.

  > Wang et al., "MCPTox: A Benchmark for Tool Poisoning on Real-World MCP Servers", AAAI 2026. [doi:10.1609/aaai.v40i42.40895](https://doi.org/10.1609/aaai.v40i42.40895)

- **Prompt-injection classifier:** [ProtectAI `deberta-v3-base-prompt-injection-v2`](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2), revision `90c9989`, [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0), based on Microsoft's DeBERTa-v3. Downloaded by script, not redistributed. The INT8 variants are quantized locally.
- **Official tool definitions** in `backend/bench/official_tools.json` come from the [Model Context Protocol reference servers](https://github.com/modelcontextprotocol/servers), used as honest examples.

## License

[MIT](LICENSE), copyright 2026 Parin Gupta. The dataset, the model and third-party tool definitions keep their own licenses.
