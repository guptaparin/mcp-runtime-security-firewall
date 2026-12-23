"""mcpfw command line."""
from __future__ import annotations

import argparse

from . import config


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcpfw")
    sub = parser.add_subparsers(dest="command", required=True)
    daemon = sub.add_parser("daemon", help="run the firewall daemon on 127.0.0.1")
    daemon.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)

    if args.command == "daemon":
        import uvicorn

        from .daemon.app import create_app

        uvicorn.run(create_app(config.data_dir()), host="127.0.0.1", port=args.port, log_level="warning")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
