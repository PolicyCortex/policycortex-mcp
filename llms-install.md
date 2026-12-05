# PolicyCortex Evidence Review MCP Installation Guide (llms-install.md)

## Option 1: Zero-Install Remote Streamable HTTP (Recommended)

Add the hosted read-only PolicyCortex MCP server directly to your MCP configuration:

```json
{
  "mcpServers": {
    "policycortex": {
      "type": "streamable-http",
      "url": "https://api.policycortex.com/mcp"
    }
  }
}
```

## Option 2: Local Python stdio Server (Zero External Dependencies)

Requires Python 3.10 or newer (standard library only, no API keys required for local exports or the built-in public sample package):

```bash
git clone https://github.com/PolicyCortex/policycortex-mcp.git
cd policycortex-mcp
pip install .
```

Then configure your MCP client:

```json
{
  "mcpServers": {
    "policycortex": {
      "command": "policycortex-mcp",
      "args": []
    }
  }
}
```

## Quick Verification Test

Ask the assistant:
`Call review_poam with use_public_sample=true, state="active", and severity="critical" to list the four critical findings in the PolicyCortex NIST SP 800-53 sample package.`
