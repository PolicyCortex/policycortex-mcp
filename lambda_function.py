"""AWS Lambda entrypoint for https://policycortex.com/mcp."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

from policycortex_mcp.server import lambda_handler  # noqa: E402,F401
