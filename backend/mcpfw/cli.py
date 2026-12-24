"""mcpfw command line."""
from __future__ import annotations

import argparse
from pathlib import Path

from . import config
from .audit import verify
from .engine.pipeline import Pipeline


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcpfw")
    sub = parser.add_subparsers(dest="command", required=True)
    daemon = sub.add_parser("daemon", help="run the firewall daemon on 127.0.0.1")
    daemon.add_argument("--port", type=int, default=8765)
    sub.add_parser("tools", help="list pinned tools")
    for verb in ("approve", "revoke"):
        p = sub.add_parser(verb, help=f"{verb} a tool")
        p.add_argument("server")
        p.add_argument("tool")
    sub.add_parser("pending", help="list calls waiting for a one-time approval")
    sub.add_parser("approve-call", help="allow one blocked call, once").add_argument("id")
    check = sub.add_parser("verify", help="verify the signed receipt chain")
    check.add_argument("--export-file", type=Path, help="verify a JSONL export instead")
    sub.add_parser("export", help="export receipts as JSONL").add_argument("out", type=Path)
    args = parser.parse_args(argv)

    if args.command == "daemon":
        import uvicorn

        from .daemon.app import create_app

        uvicorn.run(create_app(config.data_dir()), host="127.0.0.1", port=args.port, log_level="warning",
                    timeout_graceful_shutdown=2)  # the console holds an event stream open
    elif args.command == "verify":
        report = verify.verify_export(args.export_file) if args.export_file else verify.verify(config.data_dir())
        print(f"{report.count} receipts: {'chain is intact' if report.ok else 'VERIFICATION FAILED'}")
        for problem in report.problems:
            print("  " + problem)
        return 0 if report.ok else 1
    elif args.command == "export":
        print(f"exported {verify.export(config.data_dir(), args.out)} receipts to {args.out}")
    else:
        firewall = Pipeline(config.data_dir())
        try:
            if args.command == "tools":
                for pin in firewall.pins.all():
                    print(pin["server"], pin["tool"], pin["status"], pin["hash"][:12], pin["reason"])
            elif args.command == "approve":
                firewall.approve_tool(args.server, args.tool)
            elif args.command == "revoke":
                firewall.revoke_tool(args.server, args.tool)
            elif args.command == "pending":
                for row in firewall.pending_approvals():
                    print(row["id"], row["session"], row["server"], row["tool"])
            else:
                firewall.approve_call(args.id)
        except KeyError as exc:
            print(exc.args[0])
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
