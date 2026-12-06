# PolicyCortex Evidence Review MCP Server

[![PolicyCortex Evidence Review MCP server](https://glama.ai/mcp/servers/PolicyCortex/policycortex-mcp/badges/score.svg)](https://glama.ai/mcp/servers/PolicyCortex/policycortex-mcp)
[![PolicyCortex Evidence Review MCP connector](https://glama.ai/mcp/connectors/com.policycortex/evidence-review/badges/score.svg)](https://glama.ai/mcp/connectors/com.policycortex/evidence-review)
[![mcptry](https://mcptry.com/badge/com.policycortex/evidence-review)](https://mcptry.com/servers/com.policycortex/evidence-review)

Official read-only [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server for [PolicyCortex](https://policycortex.com), the cloud governance, Continuous ATO, Enterprise GRC, FinOps, and AI governance platform.

Built for compliance leads, security architects, and assessors across organizations that handle CUI, federal programs, national laboratories, healthcare organizations, and regulated enterprises.

## Try Online on Glama MCP Directory

PolicyCortex Evidence Review is indexed in the [Glama MCP Server Directory](https://glama.ai/mcp/servers/PolicyCortex/policycortex-mcp) and as a remote [Glama MCP Connector](https://glama.ai/mcp/connectors/com.policycortex/evidence-review). Before installing locally, you can:

- Browse the server's read-only compliance tools, schema annotations, and quality score on [Glama](https://glama.ai/mcp/servers/PolicyCortex/policycortex-mcp)
- Test `review_poam`, `verify_evidence_ledger`, and `lookup_policycortex_capabilities` interactively online using [MCP Inspector](https://glama.ai/mcp/inspector)

## Live Remote MCP Endpoint (Streamable HTTP)

Connect any MCP client (Claude, ChatGPT, Microsoft 365 Copilot, Cursor, VS Code, or Amazon Bedrock Agents) directly to the hosted read-only server with zero local setup:

- **Streamable HTTP URL:** `https://api.policycortex.com/mcp`
- **Discovery Manifest:** `https://policycortex.com/.well-known/mcp.json`
- **Public Sample ATO & POA&M Package:** [https://policycortex.com/sample-package](https://policycortex.com/sample-package)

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

## Local Installation (stdio or HTTP)

Requires only Python 3.10+ standard library (zero external runtime dependencies):

```bash
pip install git+https://github.com/PolicyCortex/policycortex-mcp.git
policycortex-mcp
```

## Read-Only Tools Exposed

All tools carry strict MCP safety annotations (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`):

1. **`review_poam`**: Inspect open, closed, pending-review, and risk-accepted findings in a PolicyCortex Plan of Action and Milestones (`POA&M`) JSON export, or set `use_public_sample: true` to query the official 16-record NIST SP 800-53 Moderate public sample package (`AC-8`, `IR-2`, `SI-7(1)`, `CP-6(1)`). Returns whole-file counts, control IDs, due dates, and JSON pointers.
2. **`verify_evidence_ledger`**: Run offline cryptographic `SHA3-256` hash-chain verification across a PolicyCortex `Evidence_History/ledger.jsonl` stream (`state_capture`, `change_record`, `declared_gap`, `agency_record`), verifying **Proof of State**, **Proof of Change**, and **Proof of Agency** without requiring a PolicyCortex account.
3. **`lookup_policycortex_capabilities`**: Query verified PolicyCortex compliance coverage across **NIST SP 800-53 Rev. 5**, **NIST SP 800-171 Rev. 2** (SPRS scoring), **CMMC Level 1 and Level 2**, **FedRAMP 20x**, **SOC 2**, **HIPAA**, **ISO/IEC 27001**, **CIS**, and **NIST AI RMF**, including 39 cloud evidence collectors (30 Azure, 9 AWS), SSP/SAR/POA&M and **OSCAL 1.1.2** generation, five bidirectional **eMASS** workbooks, and **ServiceNow** remediation ticket workflows.

## Example Prompts

- *"Using PolicyCortex Evidence Review, check the public sample POA&M and list all active critical findings with their NIST control IDs and scheduled completion dates."*
- *"Verify the SHA3-256 evidence ledger stream on the PolicyCortex public sample package and confirm the head digest."*
- *"How does PolicyCortex synchronize NIST SP 800-53 evidence and POA&M items with eMASS and ServiceNow remediation tickets?"*

## Platform & Procurement Links

- **PolicyCortex Website:** [https://policycortex.com](https://policycortex.com)
- **Public Sample ATO & eMASS Package:** [https://policycortex.com/sample-package](https://policycortex.com/sample-package)
- **Federal & RMF Overview:** [https://policycortex.com/federal](https://policycortex.com/federal)
- **NIST SP 800-171 & CMMC Overview:** [https://policycortex.com/cmmc](https://policycortex.com/cmmc)
- **Microsoft Marketplace Listing:** [PolicyCortex on Microsoft Marketplace](https://marketplace.microsoft.com/en-us/product/saas/pcg.policycortex-saas?tab=overview)
- **AWS Builder Center Write-Up:** [PolicyCortex on AWS Builder Center](https://builder.aws.com/content/3AedBqq7DChSK8JyDmuOwS0OnWJ/aideas-policycortex)
- **G2 Product Profile:** [PolicyCortex on G2](https://www.g2.com/products/policycortex/reviews)
- **Request an Evaluation:** [https://policycortex.com/contact](https://policycortex.com/contact)

Available as a US-hosted SaaS service or as a customer-operated installation supported in Azure Government, AWS GovCloud (US), Azure Commercial, and Kubernetes.
