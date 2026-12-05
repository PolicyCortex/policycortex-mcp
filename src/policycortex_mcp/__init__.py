"""PolicyCortex Model Context Protocol (MCP) package."""

from .server import SERVER_VERSION as __version__
from .server import lambda_handler, run_http, run_stdio

__all__ = ["__version__", "lambda_handler", "run_http", "run_stdio"]
