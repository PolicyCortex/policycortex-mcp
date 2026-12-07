# PolicyCortex Evidence Review MCP Server

[![PolicyCortex Evidence Review MCP server](https://glama.ai/mcp/servers/PolicyCortex/policycortex-mcp/badges/score.svg)](https://glama.ai/mcp/servers/PolicyCortex/policycortex-mcp)
[![PolicyCortex Evidence Review MCP connector](https://glama.ai/mcp/connectors/com.policycortex/evidence-review/badges/score.svg)](https://glama.ai/mcp/connectors/com.policycortex/evidence-review)
[![mcptry](https://mcptry.com/badge/com.policycortex/evidence-review)](https://mcptry.com/servers/com.policycortex/evidence-review)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17616/badge)](https://www.bestpractices.dev/projects/17616)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24911850.svg)](https://doi.org/10.5281/zenodo.24911850)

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

## Local Testing & Installation (Zero Setup, Zero Dependencies)

Requires only Python 3.10+ standard library (zero external runtime dependencies and no `pip install` or `venv` required when running from a clone):

```bash
git clone https://github.com/PolicyCortex/policycortex-mcp.git
cd policycortex-mcp

# 1. Run a formatted human-readable self-test of all 3 MCP tools:
python3 -m policycortex_mcp --demo

# 2. Launch the visual MCP Inspector in your browser (stdio mode):
npx @modelcontextprotocol/inspector python3 -m policycortex_mcp

# 3. Or inspect the live AWS Lambda endpoint directly in MCP Inspector:
npx @modelcontextprotocol/inspector --transport http --server-url https://api.policycortex.com/mcp
```

Or install into a Python virtual environment:

```bash
python3 -m venv .venv && .venv/bin/pip install git+https://github.com/PolicyCortex/policycortex-mcp.git
.venv/bin/policycortex-mcp --demo
```

## Read-Only Tools Exposed

All tools carry strict MCP safety annotations (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`):

1. **`review_poam`**: Inspect open, closed, pending-review, and risk-accepted findings in a PolicyCortex Plan of Action and Milestones (`POA&M`) JSON export, or set `use_public_sample: true` to query the official 16-record NIST SP 800-53 Moderate public sample package (14 active: 1 critical `SC-7`, 7 high, 5 medium, 1 low; 2 closed: `SI-2` and `AC-6`). Returns whole-file counts, control IDs, detection dates, staggered scheduled completion dates, actual completion dates, remediation milestones, and JSON pointers.
2. **`verify_evidence_ledger`**: Run offline cryptographic `SHA3-256` hash-chain verification across all 725 records of the published sample `Evidence_History/ledger.jsonl` stream (`721 state_capture`, `2 change_record`, `1 agency_record`, `1 declared_gap`; head digest `3334927015d97d51691805ecd8a1e0185b0f18a8f95c99205a4d763566e96ecf`) or any user-supplied ledger stream, verifying **Proof of State**, **Proof of Change**, and **Proof of Agency** without requiring a PolicyCortex account.
3. **`lookup_policycortex_capabilities`**: Query verified PolicyCortex compliance coverage across **NIST SP 800-53 Rev. 5**, **NIST SP 800-171 Rev. 2** (SPRS scoring), **CMMC Level 1 and Level 2**, **FedRAMP 20x**, **SOC 2**, **HIPAA**, **ISO/IEC 27001**, **CIS**, and **NIST AI RMF**, including 39 cloud evidence collectors (30 Azure, 9 AWS), SSP/SAR/POA&M and **OSCAL 1.1.2** generation, five bidirectional **eMASS** workbooks, and **ServiceNow** remediation ticket workflows. Pass an optional `topic` filter (such as `eMASS`, `CMMC`, `OSCAL`, `FedRAMP`, `collectors`, `ServiceNow`, or `pricing`) to return only the matching capability section.

## Example Prompts

- *"Using PolicyCortex Evidence Review, check the public sample POA&M and list all active critical findings with their NIST control IDs and scheduled completion dates."*
- *"Verify the SHA3-256 evidence ledger stream on the PolicyCortex public sample package and confirm the head digest."*
- *"How does PolicyCortex synchronize NIST SP 800-53 evidence and POA&M items with eMASS and ServiceNow remediation tickets?"*

## Platform, Video Walkthroughs & Official Profiles

- **PolicyCortex Website:** [https://policycortex.com](https://policycortex.com)
- **Live 6-Minute Platform Walkthrough:** [https://policycortex.com/walkthrough](https://policycortex.com/walkthrough) ([Watch on YouTube](https://youtu.be/h6pC7cH_yDc))
- **54-Second Product Tour (YouTube):** [https://youtu.be/6spGjEzESSc](https://youtu.be/6spGjEzESSc)
- **Founder Introduction 4K (YouTube):** [https://youtu.be/x2MuMtHN3XY](https://youtu.be/x2MuMtHN3XY)
- **Public Sample ATO & SHA3-256 Package:** [https://policycortex.com/sample-package](https://policycortex.com/sample-package)
- **CSA STAR Level 1 CAIQ v4.1 (283 Controls):** [https://policycortex.com/downloads/policycortex-csa-caiq-v4.1.xlsx](https://policycortex.com/downloads/policycortex-csa-caiq-v4.1.xlsx)
- **Federal & RMF Overview:** [https://policycortex.com/federal](https://policycortex.com/federal)
- **NIST SP 800-171 & CMMC Overview:** [https://policycortex.com/solutions/cmmc-compliance](https://policycortex.com/solutions/cmmc-compliance)
- **Microsoft Commercial Marketplace (Transactable SaaS):** [PolicyCortex on Microsoft Marketplace](https://marketplace.microsoft.com/en-us/product/saas/pcg.policycortex-saas?tab=overview)
- **AWS Marketplace Seller Profile:** [PolicyCortex on AWS Marketplace](https://aws.amazon.com/marketplace/seller-profile?id=seller-zyth5mdpghve4)
- **LinkedIn (PolicyCortex):** [https://www.linkedin.com/company/policy-cortex/](https://www.linkedin.com/company/policy-cortex/)
- **YouTube (@PolicyCortex):** [https://www.youtube.com/@PolicyCortex](https://www.youtube.com/@PolicyCortex)
- **GitHub Organization:** [https://github.com/PolicyCortex](https://github.com/PolicyCortex)
- **Maintainer (Leonard Esere):** [GitHub (@NijTeck)](https://github.com/NijTeck) | [LinkedIn](https://www.linkedin.com/in/leonardesere/) | [YouTube (@leonardesere)](https://www.youtube.com/@leonardesere) | [DEV Community](https://dev.to/leonardesere)
- **CERN Zenodo Specification & Corpus (DOI):** [https://doi.org/10.5281/zenodo.24911850](https://doi.org/10.5281/zenodo.24911850)
- **OpenSSF Best Practices (100% Passing):** [https://www.bestpractices.dev/en/projects/17616](https://www.bestpractices.dev/en/projects/17616)
- **Crunchbase Profile:** [https://www.crunchbase.com/organization/policycortex](https://www.crunchbase.com/organization/policycortex)
- **Product Hunt:** [https://www.producthunt.com/products/policycortex](https://www.producthunt.com/products/policycortex)
- **AWS Builder Center Write-Up:** [PolicyCortex on AWS Builder Center](https://builder.aws.com/content/3AedBqq7DChSK8JyDmuOwS0OnWJ/aideas-policycortex)
- **G2 Product Profile:** [PolicyCortex on G2](https://www.g2.com/products/policycortex/reviews)
- **Request an Evaluation:** [https://policycortex.com/contact](https://policycortex.com/contact)

Available as a US-hosted SaaS service or as a customer-operated installation supported in Azure Government, AWS GovCloud (US), Azure Commercial, and Kubernetes.
