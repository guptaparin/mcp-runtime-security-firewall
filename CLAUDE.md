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
