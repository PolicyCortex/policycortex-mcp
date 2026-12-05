"""CLI entrypoint for policycortex-mcp."""

import argparse

from .server import run_http, run_stdio


def main() -> None:
    parser = argparse.ArgumentParser(description="PolicyCortex Evidence Review MCP Server")
    parser.add_argument("--http", action="store_true", help="Serve Streamable HTTP instead of stdio")
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind host")
    parser.add_argument("--port", type=int, default=8765, help="HTTP bind port")
    args = parser.parse_args()
    if args.http:
        run_http(host=args.host, port=args.port)
    else:
        run_stdio()


if __name__ == "__main__":
    main()
