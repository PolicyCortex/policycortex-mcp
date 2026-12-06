"""CLI entrypoint for policycortex-mcp."""

import argparse
import sys

from .server import run_demo, run_http, run_stdio


def main() -> None:
    parser = argparse.ArgumentParser(description="PolicyCortex Evidence Review MCP Server")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run a formatted human-readable self-test of all 3 MCP tools and exit",
    )
    parser.add_argument("--http", action="store_true", help="Serve Streamable HTTP instead of stdio")
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="HTTP bind port (default: 8765)")
    args = parser.parse_args()
    if args.demo:
        sys.exit(run_demo())
    if args.http:
        run_http(host=args.host, port=args.port)
    else:
        run_stdio()


if __name__ == "__main__":
    main()
