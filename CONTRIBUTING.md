# Contributing to PolicyCortex Evidence Review MCP

Thank you for your interest in contributing to `policycortex-mcp`.

## Development & Testing

This package uses Python 3.10+ with zero external runtime dependencies.

1. Fork and clone the repository.
2. Run the automated test suite before opening a pull request:
   ```bash
   python3 -m unittest discover -s tests -v
   ```
3. New features and bug fixes must include automated regression tests under `tests/`.
4. Keep the server strictly read-only; never introduce write credentials or mutation endpoints.
5. Sign off commits (`git commit -s`) and open a pull request against `main` with a clear description.
