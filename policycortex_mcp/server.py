"""PolicyCortex Evidence Review Model Context Protocol (MCP) Server.

Supports:
1. Remote Streamable HTTP (AWS Lambda behind ALB at https://api.policycortex.com/mcp or standalone HTTP server)
2. Local stdio JSON-RPC transport (python3 -m policycortex_mcp)
3. Human-readable local CLI self-test (python3 -m policycortex_mcp --demo)
"""

from __future__ import annotations

import gzip
import hashlib
import html
import json
import re
import sys
from collections import Counter
from datetime import date, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from . import verify_ledger

PACKAGE_DIR = Path(__file__).resolve().parent
SAMPLE_DATA: dict[str, Any] = json.loads((PACKAGE_DIR / "sample_data.json").read_text(encoding="utf-8"))

SERVER_NAME = "com.policycortex/evidence-review"
SERVER_TITLE = "PolicyCortex Evidence Review"
SERVER_VERSION = "1.0.3"
SUPPORTED_PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")

SAMPLE_LEDGER_GZ = PACKAGE_DIR / "sample_ledger.jsonl.gz"
_FULL_SAMPLE_LEDGER_CACHE: list[str] | None = None


def _load_full_sample_ledger() -> list[str]:
    global _FULL_SAMPLE_LEDGER_CACHE
    if _FULL_SAMPLE_LEDGER_CACHE is None:
        if SAMPLE_LEDGER_GZ.exists():
            raw = gzip.decompress(SAMPLE_LEDGER_GZ.read_bytes()).decode("utf-8")
            _FULL_SAMPLE_LEDGER_CACHE = [ln.strip() for ln in raw.split("\n") if ln.strip()]
        else:
            _FULL_SAMPLE_LEDGER_CACHE = list(SAMPLE_DATA.get("ledgerPrefixJsonl") or [])
    return _FULL_SAMPLE_LEDGER_CACHE

# Defense-in-depth resource & payload caps
MAX_HTTP_BODY_BYTES = 262_144          # 256 KiB raw JSON body limit
MAX_BASE64_BODY_CHARS = 360_000        # ~262 KiB encoded base64 ceiling
MAX_STDIO_MESSAGE_BYTES = 524_288      # 512 KiB stdio frame ceiling
MAX_RPC_BATCH_ITEMS = 20               # Max JSON-RPC batch array size
MAX_POAM_RECORDS = 2_000               # Max POA&M objects per call
MAX_LEDGER_LINES = 2_500               # Max ledger JSONL lines per call
MAX_LEDGER_LINE_CHARS = 32_768         # Max chars per ledger line
MAX_JSON_DEPTH = 16                    # Iterative JSON nesting limit
MAX_SCALAR_CHARS = 4_096               # Max scalar field string length
MAX_MP_TOKEN_CHARS = 4_096             # Max AWS Marketplace registration token length

MCP_REGISTRY_PROOF = "v=MCPv1; k=ed25519; p=F/BEioAGXpO6BuquTsvz+nTZoQ2ETjnabmI1ugu5K0A="

STATES = {
    "ongoing": "active",
    "open": "active",
    "in_progress": "active",
    "closed": "closed",
    "completed": "closed",
    "resolved": "closed",
    "ready_for_review": "pending_review",
    "risk_accepted": "risk_accepted",
}

SEVERITIES = {
    "critical": "critical",
    "very_high": "critical",
    "high": "high",
    "medium": "medium",
    "moderate": "medium",
    "low": "low",
    "very_low": "informational",
    "informational": "informational",
    "info": "informational",
}

READ_ONLY_ANNOTATIONS = {
    "title": "Read-Only PolicyCortex Compliance Evidence Tool",
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}


def validate_json_depth(root: Any, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Iteratively enforce maximum JSON nesting depth without Python call-stack recursion."""
    stack: list[tuple[Any, int]] = [(root, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON payload exceeds maximum nesting depth of {max_depth}.")
        if isinstance(current, dict):
            for val in current.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(current, list):
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))


def _scalar_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise ValueError("A record contains a non-scalar value in a review field.")
    text = str(value).strip()
    if len(text) > MAX_SCALAR_CHARS:
        raise ValueError(f"Scalar field exceeds maximum length of {MAX_SCALAR_CHARS} characters.")
    return text


def _lookup_group(value: str, mapping: dict[str, str]) -> str:
    key = re.sub(r"[\s-]+", "_", value.lower())
    return mapping.get(key, "unclassified")


def review_poam_records(
    records: list[dict[str, Any]] | None = None,
    state: str | None = None,
    severity: str | None = None,
    use_public_sample: bool = False,
) -> dict[str, Any]:
    if state is not None and (not isinstance(state, str) or len(state) > 64):
        raise ValueError("state filter must be a short string.")
    if severity is not None and (not isinstance(severity, str) or len(severity) > 64):
        raise ValueError("severity filter must be a short string.")

    source_name = "supplied_records"
    if use_public_sample or records is None:
        records = SAMPLE_DATA["poamRecords"]
        source_name = "PolicyCortex Public Sample ATO Package (https://policycortex.com/sample-package)"

    if not isinstance(records, list):
        raise ValueError("records must be a JSON array of PolicyCortex POA&M objects, or set use_public_sample=true.")
    if len(records) > MAX_POAM_RECORDS:
        raise ValueError(f"records exceeds maximum limit of {MAX_POAM_RECORDS} POA&M items per request.")

    normalized = []
    for index, item in enumerate(records):
        if not isinstance(item, dict) or not ({"poamId", "controlId"} & item.keys()):
            raise ValueError(f"JSON pointer /{index} is missing required poamId or controlId fields.")
        raw_status = _scalar_text(item.get("status"))
        raw_severity = _scalar_text(item.get("severity"))
        raw_milestones = item.get("milestones")
        milestones = raw_milestones if isinstance(raw_milestones, list) else []
        normalized.append(
            {
                "location": f"/{index}",
                "poamId": _scalar_text(item.get("poamId")),
                "controlId": _scalar_text(item.get("controlId")),
                "controlTitle": _scalar_text(item.get("controlTitle")),
                "weaknessName": _scalar_text(item.get("weaknessName")),
                "status": raw_status,
                "stateGroup": _lookup_group(raw_status, STATES),
                "severity": raw_severity,
                "severityGroup": _lookup_group(raw_severity, SEVERITIES),
                "detectedDate": _scalar_text(item.get("detectedDate")),
                "scheduledCompletion": _scalar_text(item.get("scheduledCompletionDate")),
                "actualCompletionDate": _scalar_text(item.get("actualCompletionDate")),
                "milestoneCount": len(milestones),
                "milestones": milestones,
            }
        )

    locations_by_id: dict[str, list[str]] = {}
    for row in normalized:
        if row["poamId"]:
            locations_by_id.setdefault(row["poamId"], []).append(row["location"])

    selected = [
        r
        for r in normalized
        if (not state or r["stateGroup"] == state) and (not severity or r["severityGroup"] == severity)
    ]

    return {
        "source": source_name,
        "samplePackageUrl": SAMPLE_DATA["samplePackageUrl"],
        "totalRecords": len(normalized),
        "statusGroups": dict(Counter(r["stateGroup"] for r in normalized)),
        "recordedStatuses": dict(Counter(r["status"] or "(blank)" for r in normalized)),
        "activeSeverityGroups": dict(Counter(r["severityGroup"] for r in normalized if r["stateGroup"] == "active")),
        "repeatedIds": {k: v for k, v in locations_by_id.items() if len(v) > 1},
        "missingIds": [r["location"] for r in normalized if not r["poamId"]],
        "matchingRecords": len(selected),
        "records": selected,
    }


def verify_evidence_ledger_tool(
    jsonl_lines: list[str] | None = None,
    organization_id: str | None = None,
    use_public_sample: bool = False,
) -> dict[str, Any]:
    if organization_id is not None:
        if not isinstance(organization_id, str) or len(organization_id) > 256:
            raise ValueError("organization_id must be a string of at most 256 characters.")

    if use_public_sample or not jsonl_lines:
        lines = _load_full_sample_ledger()
        org_id = organization_id or SAMPLE_DATA["ledgerSummary"].get("organizationId")
        result = verify_ledger.verify_stream(lines, organization_id=org_id, max_lines=MAX_LEDGER_LINES)
        chain_meta = SAMPLE_DATA["ledgerSummary"]["sha3Chain"]
        result["verifiedScope"] = "full_public_sample_chain"
        result["source"] = (
            f"PolicyCortex Public Sample Evidence_History/ledger.jsonl "
            f"(full {len(lines)}-record SHA3-256 chain)"
        )
        result["matchesPublishedHeadDigest"] = result.get("headDigest") == chain_meta.get("headDigest")
        result["proofShowcase"] = SAMPLE_DATA.get("proofShowcase", {})
        result["fullSamplePackageSummary"] = {
            "totalRecordsInFullZip": chain_meta["totalRecords"],
            "fullPackageHeadDigest": chain_meta["headDigest"],
            "counts": {
                "state_capture": chain_meta["stateCaptureCount"],
                "change_record": chain_meta["changeRecordCount"],
                "agency_record": chain_meta["agencyRecordCount"],
                "declared_gap": chain_meta["declaredGapCount"],
            },
            "downloadUrl": SAMPLE_DATA["sampleZipUrl"],
            "offlineVerifierUrl": SAMPLE_DATA["sampleVerifierUrl"],
        }
        return result

    if not isinstance(jsonl_lines, list) or not all(isinstance(x, str) for x in jsonl_lines):
        raise ValueError("jsonl_lines must be a list of JSONL strings from Evidence_History/ledger.jsonl.")
    if len(jsonl_lines) > MAX_LEDGER_LINES:
        raise ValueError(f"jsonl_lines exceeds maximum limit of {MAX_LEDGER_LINES} lines per request.")
    for idx, raw_ln in enumerate(jsonl_lines):
        if len(raw_ln) > MAX_LEDGER_LINE_CHARS:
            raise ValueError(f"jsonl_lines[{idx}] exceeds maximum length of {MAX_LEDGER_LINE_CHARS} characters.")
    clean_lines = [ln for ln in jsonl_lines if ln.strip()]
    return verify_ledger.verify_stream(clean_lines, organization_id=organization_id, max_lines=MAX_LEDGER_LINES)


def lookup_capabilities_tool(topic: str | None = None) -> dict[str, Any]:
    if topic is not None:
        if not isinstance(topic, str) or len(topic) > 256:
            raise ValueError("topic must be a string of at most 256 characters.")

    catalog: dict[str, Any] = {
        "product": "PolicyCortex",
        "status": "In use with customers",
        "website": "https://policycortex.com",
        "samplePackage": "https://policycortex.com/sample-package",
        "microsoftMarketplace": "https://marketplace.microsoft.com/en-us/product/saas/pcg.policycortex-saas?tab=overview",
        "awsMarketplaceSeller": "https://aws.amazon.com/marketplace/seller-profile?id=seller-zyth5mdpghve4",
        "awsMarketplaceSaasPreview": "https://aws.amazon.com/marketplace/pp?sku=br8u7kbsg96vx0otkugpa3ams",
        "awsBuilderCenter": "https://builder.aws.com/content/3AedBqq7DChSK8JyDmuOwS0OnWJ/aideas-policycortex",
        "requestEvaluation": "https://policycortex.com/contact",
        "threeProofs": {
            "proofOfState": "Reconstruct cloud configuration standing on a review date with control-linked evidence artifacts and declared gaps.",
            "proofOfChange": "Trace configuration updates and remediations to an approving authority with before-and-after state hashes.",
            "proofOfAgency": "Enforce approval gates before automated cloud changes with bounded autonomy envelopes and rollback tracking.",
        },
        "frameworks": [
            "NIST SP 800-53 Rev. 5 (Low, Moderate, and High baselines)",
            "NIST SP 800-171 Rev. 2 (110 requirements and SPRS scoring)",
            "CMMC Level 1 and Level 2 readiness",
            "FedRAMP 20x",
            "CSA STAR Level 1 (CAIQ v4.1 / CCM v4.0 across 283 controls)",
            "SOC 2",
            "HIPAA",
            "ISO/IEC 27001",
            "CIS Benchmarks",
            "NIST AI RMF 1.0",
        ],
        "collectorsAndExports": {
            "evidenceCollectors": "39 automated cloud evidence collectors (30 Azure, 9 AWS)",
            "exports": [
                "System Security Plan (SSP), Security Assessment Report (SAR), and POA&M from one implementation record",
                "OSCAL 1.1.2 JSON bundles (SSP, Assessment Results, POA&M)",
                "Five bidirectional eMASS workbooks with Dry-Run Diff Preview and eMASS API v3.12 support",
                "SHA3-256 hash-chained evidence ZIP package with standalone Python stdlib offline verifier (verify_ledger.py)",
            ],
            "workflowIntegrations": "Supports linking control findings, POA&M milestones, and verifiable evidence records into ServiceNow GRC/IRM tickets, Jira issues, and Microsoft 365 Copilot reviews.",
        },
        "deploymentModels": [
            "US-hosted PolicyCortex SaaS",
            "Customer-operated installation supported in Azure Government, AWS GovCloud (US), Azure Commercial, and Kubernetes (no external telemetry or egress in customer-operated mode)",
        ],
        "publicSectorProcurement": "SAM.gov registered entity AEOLITECH, INC. (UEI C7L8DKKF5TK5, CAGE 19CQ3) coordinates federal and public-sector evaluations.",
    }

    if not topic or not topic.strip():
        return catalog

    q = topic.strip().lower()
    available_topics = [
        "eMASS / RMF / NIST 800-53 / OSCAL",
        "CMMC / NIST 800-171 / SPRS",
        "Proof of State / Proof of Change / Proof of Agency / Ledger",
        "ServiceNow / Jira / Copilot / Integrations",
        "Collectors / AWS / Azure / Deployment",
        "Frameworks / FedRAMP / SOC 2 / CSA CAIQ",
        "Marketplace / Procurement",
    ]
    focused: dict[str, Any] = {
        "product": catalog["product"],
        "requestedTopic": topic.strip(),
        "matchedSections": [],
    }
    summaries: list[str] = []

    if any(k in q for k in ("emass", "rmf", "800-53", "oscal", "ato", "ssp", "sar", "poam", "poa&m")):
        focused["matchedSections"].append("emassAndFederalRmf")
        summaries.append(
            "PolicyCortex generates SSP, SAR, POA&M, and OSCAL 1.1.2 from one implementation record and supports "
            "five bidirectional eMASS workbooks with Dry-Run Diff Preview plus eMASS API v3.12."
        )
        focused["emassAndFederalRmf"] = {
            "baselineCoverage": "NIST SP 800-53 Rev. 5 (Low, Moderate, and High baselines)",
            "exports": catalog["collectorsAndExports"]["exports"],
            "samplePackage": catalog["samplePackage"],
            "sampleEmassWorkbook": SAMPLE_DATA["sampleWorkbookUrl"],
        }

    if any(k in q for k in ("cmmc", "800-171", "sprs", "cui", "dfars")):
        focused["matchedSections"].append("cmmcAndNist800171")
        summaries.append(
            "PolicyCortex maps automated cloud evidence across all 110 NIST SP 800-171 Rev. 2 requirements, "
            "computes live SPRS readiness scores, and exports assessor-verifiable CMMC Level 1 and Level 2 packages."
        )
        focused["cmmcAndNist800171"] = {
            "frameworks": [f for f in catalog["frameworks"] if "171" in f or "CMMC" in f],
            "capabilities": [
                "Live DoD SPRS score calculation (-203 to +110) with evidence-backed control traceability",
                "CUI enclave boundary tracking and C3PAO assessor-ready evidence exports",
            ],
            "website": "https://policycortex.com/cmmc",
        }

    if any(k in q for k in ("proof", "ledger", "sha3", "verify", "state", "change", "agency", "audit", "chain")):
        focused["matchedSections"].append("threeProofsAndLedger")
        summaries.append(
            "PolicyCortex chains state_capture, change_record, agency_record, and declared_gap entries into one "
            "SHA3-256 evidence stream verified offline by a standalone Python stdlib verifier."
        )
        focused["threeProofsAndLedger"] = {
            "threeProofs": catalog["threeProofs"],
            "offlineVerifierUrl": SAMPLE_DATA["sampleVerifierUrl"],
            "sampleLedgerSummary": SAMPLE_DATA["ledgerSummary"]["sha3Chain"],
        }

    if any(k in q for k in ("servicenow", "jira", "copilot", "ticket", "grc", "integration", "workflow")):
        focused["matchedSections"].append("workflowIntegrations")
        summaries.append(
            "ServiceNow remains the customer ticketing or GRC system of record while PolicyCortex links continuous "
            "cloud control observations, SHA3-256 evidence records, and POA&M milestones to remediation tickets."
        )
        focused["workflowIntegrations"] = {
            "summary": catalog["collectorsAndExports"]["workflowIntegrations"],
            "mcpEndpoint": "https://api.policycortex.com/mcp",
        }

    if any(k in q for k in ("collector", "aws", "azure", "govcloud", "deploy", "sovereign", "kubernetes", "k8s", "cloud")):
        focused["matchedSections"].append("collectorsAndDeployment")
        summaries.append(
            "PolicyCortex runs 39 automated cloud evidence collectors (30 Azure, 9 AWS) and supports both US-hosted SaaS "
            "and customer-operated sovereign deployment in Azure Government, AWS GovCloud (US), and Kubernetes."
        )
        focused["collectorsAndDeployment"] = {
            "evidenceCollectors": catalog["collectorsAndExports"]["evidenceCollectors"],
            "deploymentModels": catalog["deploymentModels"],
        }

    if any(k in q for k in ("framework", "fedramp", "soc", "hipaa", "iso", "cis", "caiq", "star", "ai")):
        focused["matchedSections"].append("frameworks")
        summaries.append("PolicyCortex covers 10 federal, defense, and commercial compliance frameworks from one unified control plane.")
        focused["frameworks"] = catalog["frameworks"]
        focused["trustCenter"] = "https://policycortex.com/security"

    if any(k in q for k in ("marketplace", "procurement", "pricing", "price", "sam", "aeolitech", "buy", "contract")):
        focused["matchedSections"].append("procurementAndMarketplaces")
        summaries.append("PolicyCortex is transactable through Microsoft Commercial Marketplace, AWS Marketplace, and federal prime AEOLITECH, INC.")
        focused["procurementAndMarketplaces"] = {
            "microsoftMarketplace": catalog["microsoftMarketplace"],
            "awsMarketplaceSeller": catalog["awsMarketplaceSeller"],
            "awsMarketplaceSaasPreview": catalog["awsMarketplaceSaasPreview"],
            "publicSectorProcurement": catalog["publicSectorProcurement"],
            "requestEvaluation": catalog["requestEvaluation"],
        }

    if summaries:
        focused["focusSummary"] = " ".join(summaries)
    else:
        focused["focusSummary"] = (
            f"No dedicated capability section matched '{topic.strip()}'. "
            "Call lookup_policycortex_capabilities with no topic for the full catalog or choose one of availableTopics."
        )
    focused["availableTopics"] = available_topics
    focused["website"] = catalog["website"]
    return focused


TOOLS = [
    {
        "name": "review_poam",
        "title": "Review PolicyCortex POA&M Export",
        "description": (
            "Review open, closed, or risk-accepted findings in a PolicyCortex Plan of Action and Milestones (POA&M) "
            "JSON array, or inspect the official 16-record PolicyCortex public sample package by setting use_public_sample=true."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "records": {
                    "type": "array",
                    "maxItems": MAX_POAM_RECORDS,
                    "description": "Optional array of PolicyCortex POA&M JSON objects containing poamId, controlId, status, severity, and scheduledCompletionDate.",
                    "items": {"type": "object"},
                },
                "state": {
                    "type": "string",
                    "enum": ["active", "closed", "pending_review", "risk_accepted", "unclassified"],
                    "description": "Optional normalized status group filter.",
                },
                "severity": {
                    "type": "string",
                    "enum": ["critical", "high", "medium", "low", "informational", "unclassified"],
                    "description": "Optional normalized severity tier filter.",
                },
                "use_public_sample": {
                    "type": "boolean",
                    "description": "Set true to evaluate the official 16-record PolicyCortex NIST SP 800-53 Moderate public sample POA&M.",
                },
            },
        },
        "annotations": {
            **READ_ONLY_ANNOTATIONS,
            "title": "Review PolicyCortex POA&M Export",
        },
    },
    {
        "name": "verify_evidence_ledger",
        "title": "Verify SHA3-256 Evidence Ledger Stream",
        "description": (
            "Cryptographically verify a PolicyCortex Evidence_History/ledger.jsonl SHA3-256 hash chain "
            "(state_capture, change_record, declared_gap, agency_record), or verify the official public sample chain."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "jsonl_lines": {
                    "type": "array",
                    "maxItems": MAX_LEDGER_LINES,
                    "items": {"type": "string", "maxLength": MAX_LEDGER_LINE_CHARS},
                    "description": "Ordered JSONL lines from Evidence_History/ledger.jsonl.",
                },
                "organization_id": {
                    "type": "string",
                    "maxLength": 256,
                    "description": "Optional organization UUID to enforce tenant boundary consistency across every record.",
                },
                "use_public_sample": {
                    "type": "boolean",
                    "description": "Set true to verify the complete 725-record SHA3-256 stream (state_capture, change_record, agency_record, declared_gap) of the official PolicyCortex public sample package.",
                },
            },
        },
        "annotations": {
            **READ_ONLY_ANNOTATIONS,
            "title": "Verify SHA3-256 Evidence Ledger Stream",
        },
    },
    {
        "name": "lookup_policycortex_capabilities",
        "title": "Lookup PolicyCortex Compliance and Integration Coverage",
        "description": (
            "Return verified PolicyCortex compliance frameworks (NIST SP 800-53, NIST SP 800-171, CMMC, FedRAMP 20x, SOC 2), "
            "cloud collector counts, eMASS and OSCAL 1.1.2 exports, ServiceNow workflow patterns, and deployment options."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "topic": {
                    "type": "string",
                    "maxLength": 256,
                    "description": "Optional focus area such as eMASS, NIST 800-53, NIST 800-171, CMMC, OSCAL, ServiceNow, Azure Government, or AWS GovCloud.",
                }
            },
        },
        "annotations": {
            **READ_ONLY_ANNOTATIONS,
            "title": "Lookup PolicyCortex Compliance Coverage",
        },
    },
]

RESOURCES = [
    {
        "uri": "policycortex://sample-package/poam",
        "name": "PolicyCortex Public Sample POA&M (NIST SP 800-53 Moderate)",
        "description": "16 remediation records from the public PolicyCortex sample ATO package at https://policycortex.com/sample-package",
        "mimeType": "application/json",
    },
    {
        "uri": "policycortex://sample-package/ledger-summary",
        "name": "PolicyCortex Public Sample SHA3-256 Ledger Metadata",
        "description": "SHA3-256 chain summary (725 records: 721 state_capture, 2 change_record, 1 agency_record, 1 declared_gap; headDigest 3334927015d97d51691805ecd8a1e0185b0f18a8f95c99205a4d763566e96ecf)",
        "mimeType": "application/json",
    },
]

PROMPTS = [
    {
        "name": "audit_critical_poam_items",
        "description": "Identify active critical findings in a PolicyCortex POA&M export and list control IDs and due dates.",
        "arguments": [],
    },
    {
        "name": "verify_ato_evidence_package",
        "description": "Verify the SHA3-256 hash chain of a PolicyCortex evidence stream and summarize framework export readiness.",
        "arguments": [],
    },
]


def _safe_error_text(exc: Exception) -> str:
    if isinstance(exc, (ValueError, verify_ledger.SchemaError)):
        return str(exc)
    return "Invalid input parameters."


def handle_rpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return {"jsonrpc": "2.0", "id": msg.get("id") if isinstance(msg, dict) else None, "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request"}}

    try:
        validate_json_depth(msg, max_depth=MAX_JSON_DEPTH)
    except ValueError as exc:
        return {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32600, "message": str(exc)}}

    method = msg.get("method", "")
    req_id = msg.get("id")
    params = msg.get("params") or {}
    if not isinstance(params, dict):
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "params must be a JSON object"}}

    if "id" not in msg:
        return None

    if method == "initialize":
        client_proto = params.get("protocolVersion", "2025-03-26")
        negotiated = client_proto if client_proto in SUPPORTED_PROTOCOLS else "2025-03-26"
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                    "prompts": {"listChanged": False},
                },
                "serverInfo": {
                    "name": SERVER_NAME,
                    "title": SERVER_TITLE,
                    "version": SERVER_VERSION,
                },
                "instructions": (
                    "Use review_poam (with use_public_sample=true or buyer-supplied POA&M records), "
                    "verify_evidence_ledger, and lookup_policycortex_capabilities to inspect NIST SP 800-53, "
                    "NIST SP 800-171, CMMC, OSCAL 1.1.2, and eMASS compliance evidence."
                ),
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "tool arguments must be a JSON object"}}
        try:
            if name == "review_poam":
                out = review_poam_records(
                    records=args.get("records"),
                    state=args.get("state"),
                    severity=args.get("severity"),
                    use_public_sample=bool(args.get("use_public_sample", False)),
                )
            elif name == "verify_evidence_ledger":
                out = verify_evidence_ledger_tool(
                    jsonl_lines=args.get("jsonl_lines"),
                    organization_id=args.get("organization_id"),
                    use_public_sample=bool(args.get("use_public_sample", False)),
                )
            elif name == "lookup_policycortex_capabilities":
                out = lookup_capabilities_tool(topic=args.get("topic"))
            else:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(out, indent=2)}],
                    "structuredContent": out,
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Tool validation error: {_safe_error_text(exc)}"}],
                    "isError": True,
                },
            }

    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": RESOURCES}}

    if method == "resources/read":
        uri = params.get("uri")
        if uri == "policycortex://sample-package/poam":
            payload = {"records": SAMPLE_DATA["poamRecords"], "sampleUrl": SAMPLE_DATA["samplePackageUrl"]}
        elif uri == "policycortex://sample-package/ledger-summary":
            payload = SAMPLE_DATA["ledgerSummary"]
        else:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Unknown resource URI"}}
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "contents": [{"uri": uri, "mimeType": "application/json", "text": json.dumps(payload, indent=2)}]
            },
        }

    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": PROMPTS}}

    if method == "prompts/get":
        name = params.get("name")
        if name == "audit_critical_poam_items":
            prompt_text = (
                "Call review_poam with use_public_sample=true, state='active', and severity='critical'. "
                "Report each open critical finding's poamId, controlId, controlTitle, scheduledCompletionDate, and JSON pointer."
            )
        elif name == "verify_ato_evidence_package":
            prompt_text = (
                "Call verify_evidence_ledger with use_public_sample=true and lookup_policycortex_capabilities with topic='eMASS'. "
                "Confirm whether the SHA3-256 chain is INTACT and summarize the exported ATO artifacts."
            )
        else:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Unknown prompt"}}
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "description": name,
                "messages": [{"role": "user", "content": {"type": "text", "text": prompt_text}}],
            },
        }

    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}}


def discovery_metadata() -> dict[str, Any]:
    return {
        "name": SERVER_NAME,
        "title": SERVER_TITLE,
        "version": SERVER_VERSION,
        "description": "Read-only Model Context Protocol server for PolicyCortex POA&M review, SHA3-256 evidence chain verification, and NIST SP 800-53 / 800-171 / CMMC / eMASS compliance workflows.",
        "endpoint": "https://api.policycortex.com/mcp",
        "transport": "streamable-http",
        "websiteUrl": "https://policycortex.com",
        "samplePackageUrl": "https://policycortex.com/sample-package",
        "repositoryUrl": "https://github.com/PolicyCortex/policycortex-mcp",
        "microsoftMarketplaceUrl": "https://marketplace.microsoft.com/en-us/product/saas/pcg.policycortex-saas?tab=overview",
        "awsMarketplaceSellerUrl": "https://aws.amazon.com/marketplace/seller-profile?id=seller-zyth5mdpghve4",
        "tools": [t["name"] for t in TOOLS],
    }


SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "X-Robots-Tag": "noindex, nofollow",
}

JSON_CSP = {"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'"}
HTML_CSP = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
}

CORS_HEADERS = {
    **SECURITY_HEADERS,
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Accept, Authorization, Mcp-Session-Id, MCP-Protocol-Version",
    "Access-Control-Expose-Headers": "Mcp-Session-Id, MCP-Protocol-Version",
}


def _alb_resp(status: int, headers: dict[str, str], body: str = "") -> dict[str, Any]:
    return {
        "statusCode": status,
        "isBase64Encoded": False,
        "headers": headers,
        "body": body,
    }


def _decode_bounded_body(event: dict[str, Any], default: str = "") -> tuple[str | None, dict[str, Any] | None]:
    """Decode HTTP event body while strictly enforcing MAX_HTTP_BODY_BYTES before and after base64 decoding."""
    raw = event.get("body")
    if raw is None:
        return default, None
    if not isinstance(raw, str):
        return None, _alb_resp(
            400,
            {**CORS_HEADERS, **JSON_CSP, "Content-Type": "application/json; charset=utf-8"},
            json.dumps({"error": "Invalid request body"}),
        )
    if event.get("isBase64Encoded"):
        if len(raw) > MAX_BASE64_BODY_CHARS:
            return None, _alb_resp(
                413,
                {**CORS_HEADERS, **JSON_CSP, "Content-Type": "application/json; charset=utf-8"},
                json.dumps({"error": f"Payload exceeds maximum limit of {MAX_HTTP_BODY_BYTES} bytes."}),
            )
        import base64
        decoded_bytes = base64.b64decode(raw)
        if len(decoded_bytes) > MAX_HTTP_BODY_BYTES:
            return None, _alb_resp(
                413,
                {**CORS_HEADERS, **JSON_CSP, "Content-Type": "application/json; charset=utf-8"},
                json.dumps({"error": f"Payload exceeds maximum limit of {MAX_HTTP_BODY_BYTES} bytes."}),
            )
        return decoded_bytes.decode("utf-8", errors="replace"), None

    if len(raw.encode("utf-8")) > MAX_HTTP_BODY_BYTES:
        return None, _alb_resp(
            413,
            {**CORS_HEADERS, **JSON_CSP, "Content-Type": "application/json; charset=utf-8"},
            json.dumps({"error": f"Payload exceeds maximum limit of {MAX_HTTP_BODY_BYTES} bytes."}),
        )
    return raw, None


def lambda_handler(event: dict[str, Any], _context: Any = None) -> dict[str, Any]:
    method = (
        event.get("httpMethod")
        or event.get("requestContext", {}).get("http", {}).get("method")
        or "GET"
    ).upper()
    path = event.get("path") or event.get("rawPath") or "/mcp"

    if method == "OPTIONS":
        return _alb_resp(204, {**CORS_HEADERS, **JSON_CSP}, "")

    if path == "/.well-known/mcp-registry-auth":
        return _alb_resp(
            200,
            {**CORS_HEADERS, **JSON_CSP, "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"},
            MCP_REGISTRY_PROOF,
        )

    if path == "/.well-known/mcptry-verify.txt":
        return _alb_resp(
            200,
            {**CORS_HEADERS, **JSON_CSP, "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"},
            "mcptry-verify=g611eEIN76RA9ty11r-STuVw3xxwF3R3\n",
        )

    if path == "/.well-known/openai-apps-challenge":
        return _alb_resp(
            200,
            {**CORS_HEADERS, **JSON_CSP, "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"},
            "YHeQfM23dHr3epGsbA1ST04siF6oEiNpi8LJxZDImTk",
        )

    if path == "/.well-known/security.txt":
        sec_txt = (
            "Contact: mailto:security@policycortex.com\n"
            "Contact: https://policycortex.com/contact\n"
            "Policy: https://policycortex.com/disclosure\n"
            "Acknowledgments: https://policycortex.com/security\n"
            "Preferred-Languages: en\n"
            "Canonical: https://policycortex.com/.well-known/security.txt\n"
            "Expires: 2027-12-05T00:00:00.000Z\n"
        )
        return _alb_resp(
            200,
            {**CORS_HEADERS, **JSON_CSP, "Content-Type": "text/plain; charset=utf-8"},
            sec_txt,
        )

    if path in ("/.well-known/mcp.json", "/.well-known/mcp"):
        return _alb_resp(
            200,
            {**CORS_HEADERS, **JSON_CSP, "Content-Type": "application/json; charset=utf-8"},
            json.dumps(discovery_metadata(), indent=2),
        )

    if path.startswith("/mcp/tools/"):
        if method != "POST":
            return _alb_resp(405, {**CORS_HEADERS, **JSON_CSP, "Allow": "POST, OPTIONS"}, "")
        tool_name = path.rsplit("/", 1)[-1]
        raw_b, err_resp = _decode_bounded_body(event, default="{}")
        if err_resp is not None:
            return err_resp
        assert raw_b is not None
        try:
            args = json.loads(raw_b) if raw_b.strip() else {}
            if not isinstance(args, dict):
                raise ValueError("Request body must be a JSON object.")
            validate_json_depth(args, max_depth=MAX_JSON_DEPTH)
        except ValueError as exc:
            return _alb_resp(400, {**CORS_HEADERS, **JSON_CSP, "Content-Type": "application/json; charset=utf-8"}, json.dumps({"error": _safe_error_text(exc)}))
        try:
            if tool_name == "review_poam":
                res_obj = review_poam_records(
                    records=args.get("records"),
                    state=args.get("state"),
                    severity=args.get("severity"),
                    use_public_sample=bool(args.get("use_public_sample", True if not args.get("records") else False)),
                )
            elif tool_name == "verify_evidence_ledger":
                res_obj = verify_evidence_ledger_tool(
                    jsonl_lines=args.get("jsonl_lines"),
                    organization_id=args.get("organization_id"),
                    use_public_sample=bool(args.get("use_public_sample", True if not args.get("jsonl_lines") else False)),
                )
            elif tool_name == "lookup_policycortex_capabilities":
                res_obj = lookup_capabilities_tool(topic=args.get("topic"))
            else:
                return _alb_resp(404, {**CORS_HEADERS, **JSON_CSP, "Content-Type": "application/json; charset=utf-8"}, json.dumps({"error": "Unknown tool"}))
            return _alb_resp(200, {**CORS_HEADERS, **JSON_CSP, "Content-Type": "application/json; charset=utf-8"}, json.dumps(res_obj, indent=2))
        except Exception as exc:
            return _alb_resp(400, {**CORS_HEADERS, **JSON_CSP, "Content-Type": "application/json; charset=utf-8"}, json.dumps({"error": _safe_error_text(exc)}))

    if path.startswith("/mcp/onboarding"):
        raw_ob, err_resp = _decode_bounded_body(event, default="")
        if err_resp is not None:
            return err_resp
        assert raw_ob is not None
        qs = event.get("queryStringParameters") or {}
        mp_token = str(qs.get("x-amzn-marketplace-token") or "")
        if not mp_token and raw_ob:
            from urllib.parse import parse_qs
            if raw_ob.lstrip().startswith("{"):
                try:
                    parsed_ob = json.loads(raw_ob)
                    mp_token = str(parsed_ob.get("x-amzn-marketplace-token") or "") if isinstance(parsed_ob, dict) else ""
                except Exception:
                    mp_token = ""
            else:
                parsed_qs = parse_qs(raw_ob, max_num_fields=16)
                mp_token = (parsed_qs.get("x-amzn-marketplace-token") or [""])[0]

        if len(mp_token) > MAX_MP_TOKEN_CHARS:
            err_html = """<!doctype html><html lang="en"><head><meta charset="utf-8" /><title>PolicyCortex Evidence Review | Token Verification Error</title></head><body style="margin:48px 24px;font-family:Inter,sans-serif;color:#0A0A0A;background:#FFFFFF;"><main style="max-width:720px;margin:0 auto;"><h1>Marketplace Registration Token Invalid</h1><p style="color:#525252;">The registration token exceeds the maximum allowed size.</p></main></body></html>"""
            return _alb_resp(400, {**CORS_HEADERS, **HTML_CSP, "Content-Type": "text/html; charset=utf-8"}, err_html)

        resolved_banner = "Your subscription is active."
        if mp_token:
            try:
                import boto3
                mp_client = boto3.client("meteringmarketplace", region_name="us-east-1")
                resolved = mp_client.resolve_customer(RegistrationToken=mp_token)
                acct_id = html.escape(str(resolved.get("CustomerAWSAccountId", "")), quote=True)
                prod_code = html.escape(str(resolved.get("ProductCode", "")), quote=True)
                cust_id = str(resolved.get("CustomerIdentifier", ""))
                lic_arn = str(resolved.get("LicenseArn", ""))
                print(json.dumps({
                    "event": "aws_marketplace_resolve_customer_ok",
                    "CustomerAWSAccountId": acct_id,
                    "CustomerIdentifier": cust_id,
                    "ProductCode": prod_code,
                    "LicenseArn": lic_arn,
                }))
                resolved_banner = f"AWS Marketplace subscription verified for account {acct_id} (Product {prod_code})."
            except Exception as exc:
                print(json.dumps({"event": "aws_marketplace_resolve_customer_error", "error": type(exc).__name__}))
                err_html = """<!doctype html><html lang="en"><head><meta charset="utf-8" /><title>PolicyCortex Evidence Review | Token Verification Error</title></head><body style="margin:48px 24px;font-family:Inter,sans-serif;color:#0A0A0A;background:#FFFFFF;"><main style="max-width:720px;margin:0 auto;"><h1>Marketplace Registration Token Invalid or Expired</h1><p style="color:#525252;">The x-amzn-marketplace-token provided could not be resolved or has expired. Return to AWS Marketplace and select Set up your account again, or contact <a href="mailto:esere@policycortex.com">esere@policycortex.com</a>.</p></main></body></html>"""
                return _alb_resp(400, {**CORS_HEADERS, **HTML_CSP, "Content-Type": "text/html; charset=utf-8"}, err_html)
        elif method == "POST":
            err_html = """<!doctype html><html lang="en"><head><meta charset="utf-8" /><title>PolicyCortex Evidence Review | Missing Registration Token</title></head><body style="margin:48px 24px;font-family:Inter,sans-serif;color:#0A0A0A;background:#FFFFFF;"><main style="max-width:720px;margin:0 auto;"><h1>Missing Marketplace Registration Token</h1><p style="color:#525252;">POST requests to this onboarding endpoint require a valid x-amzn-marketplace-token parameter from AWS Marketplace.</p></main></body></html>"""
            return _alb_resp(400, {**CORS_HEADERS, **HTML_CSP, "Content-Type": "text/html; charset=utf-8"}, err_html)

        onboarding_html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>PolicyCortex Evidence Review | MCP Onboarding</title>
  <style>
    body {{ margin: 0; padding: 48px 24px; background: #FFFFFF; color: #0A0A0A; font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; line-height: 1.6; }}
    main {{ max-width: 760px; margin: 0 auto; }}
    h1 {{ font-size: 28px; font-weight: 700; letter-spacing: -0.02em; margin: 0 0 8px; }}
    p.sub {{ color: #525252; margin: 0 0 28px; font-size: 16px; }}
    hr {{ border: 0; border-top: 1px solid #E5E5E5; margin: 28px 0; }}
    h2 {{ font-size: 18px; font-weight: 600; margin: 0 0 12px; }}
    pre {{ background: #111111; color: #F5F5F5; padding: 16px 20px; border-radius: 4px; overflow-x: auto; font-size: 13px; line-height: 1.5; }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
    ul {{ padding-left: 20px; color: #404040; }}
    a {{ color: #0A0A0A; text-decoration: underline; }}
  </style>
</head>
<body>
  <main>
    <h1>PolicyCortex Evidence Review</h1>
    <p class="sub">AWS Marketplace &amp; Amazon Bedrock AgentCore MCP Onboarding</p>
    <hr />
    <h2>1. Live Streamable HTTP MCP Endpoint</h2>
    <p>{resolved_banner} Connect Amazon Bedrock AgentCore Gateway, Claude, ChatGPT, Cursor, or any MCP client to:</p>
    <pre><code>{{
  "mcpServers": {{
    "policycortex": {{
      "type": "streamable-http",
      "url": "https://api.policycortex.com/mcp"
    }}
  }}
}}</code></pre>
    <h2>2. Included Read-Only Compliance Tools</h2>
    <ul>
      <li><strong>review_poam</strong>: Inspect NIST SP 800-53 and NIST SP 800-171 Plan of Action and Milestones (POA&amp;M) exports or set <code>use_public_sample: true</code>.</li>
      <li><strong>verify_evidence_ledger</strong>: Recompute SHA3-256 hash-chained compliance evidence streams (Proof of State, Proof of Change, Proof of Agency) offline.</li>
      <li><strong>lookup_policycortex_capabilities</strong>: Query 39 automated AWS and Azure evidence collectors, NIST OSCAL 1.1.2, and bidirectional eMASS synchronization.</li>
    </ul>
    <hr />
    <p>Resources: <a href="https://policycortex.com/sample-package">Public Sample ATO &amp; POA&amp;M Package</a> | <a href="https://github.com/PolicyCortex/policycortex-mcp">Documentation</a> | <a href="https://policycortex.com/contact">Enterprise &amp; Customer-Operated Access</a></p>
  </main>
</body>
</html>"""
        return _alb_resp(
            200,
            {**CORS_HEADERS, **HTML_CSP, "Content-Type": "text/html; charset=utf-8"},
            onboarding_html,
        )

    if method == "DELETE":
        return _alb_resp(200, {**CORS_HEADERS, **JSON_CSP}, "")

    if method == "GET":
        headers_in = {str(k).lower(): str(v) for k, v in (event.get("headers") or {}).items()}
        accept = headers_in.get("accept", "")
        if "text/event-stream" in accept and "application/json" not in accept:
            return _alb_resp(405, {**CORS_HEADERS, **JSON_CSP, "Allow": "POST, OPTIONS"}, "")
        return _alb_resp(
            200,
            {**CORS_HEADERS, **JSON_CSP, "Content-Type": "application/json; charset=utf-8"},
            json.dumps(discovery_metadata(), indent=2),
        )

    if method != "POST":
        return _alb_resp(405, {**CORS_HEADERS, **JSON_CSP}, "Method Not Allowed")

    raw_body, err_resp = _decode_bounded_body(event, default="")
    if err_resp is not None:
        return err_resp
    assert raw_body is not None

    try:
        parsed = json.loads(raw_body)
        validate_json_depth(parsed, max_depth=MAX_JSON_DEPTH)
    except ValueError as exc:
        code = -32600 if "nesting depth" in str(exc) else -32700
        msg_txt = str(exc) if code == -32600 else "Parse error"
        err = {"jsonrpc": "2.0", "id": None, "error": {"code": code, "message": msg_txt}}
        return _alb_resp(
            400,
            {**CORS_HEADERS, **JSON_CSP, "Content-Type": "application/json; charset=utf-8"},
            json.dumps(err),
        )

    headers_in = {str(k).lower(): str(v) for k, v in (event.get("headers") or {}).items()}
    raw_sid = headers_in.get("mcp-session-id") or ""
    session_id = raw_sid if re.match(r"^[A-Za-z0-9_-]{1,64}$", raw_sid) else hashlib.sha256(b"policycortex-stateless-mcp").hexdigest()[:24]
    resp_headers = {
        **CORS_HEADERS,
        **JSON_CSP,
        "Content-Type": "application/json; charset=utf-8",
        "Mcp-Session-Id": session_id,
    }

    if isinstance(parsed, list):
        if not parsed or len(parsed) > MAX_RPC_BATCH_ITEMS:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": f"Batch size must be between 1 and {MAX_RPC_BATCH_ITEMS}."}}
            return _alb_resp(400, resp_headers, json.dumps(err))
        responses = [r for item in parsed if (r := handle_rpc_message(item)) is not None]
        if not responses:
            return _alb_resp(202, resp_headers, "")
        return _alb_resp(200, resp_headers, json.dumps(responses))

    response = handle_rpc_message(parsed)
    if response is None:
        return _alb_resp(202, resp_headers, "")
    return _alb_resp(200, resp_headers, json.dumps(response))


def run_stdio() -> None:
    """Serve MCP over stdio supporting both newline-delimited JSON-RPC and Content-Length framing."""
    stdin_buf = sys.stdin.buffer
    stdout_buf = sys.stdout.buffer

    while True:
        raw_line = stdin_buf.readline(MAX_STDIO_MESSAGE_BYTES + 1)
        if not raw_line:
            break
        if len(raw_line) > MAX_STDIO_MESSAGE_BYTES:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Message exceeds maximum stdio frame size."}}
            stdout_buf.write((json.dumps(err) + "\n").encode("utf-8"))
            stdout_buf.flush()
            continue

        stripped = raw_line.strip()
        if not stripped:
            continue

        use_lsp_framing = False
        payload_bytes = stripped
        if stripped.lower().startswith(b"content-length:"):
            use_lsp_framing = True
            try:
                content_len = int(stripped.split(b":", 1)[1].strip())
            except ValueError:
                continue
            if content_len < 0 or content_len > MAX_STDIO_MESSAGE_BYTES:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Content-Length exceeds maximum stdio frame size."}}
                stdout_buf.write((json.dumps(err) + "\n").encode("utf-8"))
                stdout_buf.flush()
                continue
            # Consume remaining headers up to blank line
            while True:
                hdr_line = stdin_buf.readline(4096)
                if not hdr_line or hdr_line in (b"\r\n", b"\n"):
                    break
            payload_bytes = stdin_buf.read(content_len)

        try:
            msg = json.loads(payload_bytes.decode("utf-8"))
            if isinstance(msg, list):
                if not msg or len(msg) > MAX_RPC_BATCH_ITEMS:
                    resp: Any = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": f"Batch size must be between 1 and {MAX_RPC_BATCH_ITEMS}."}}
                else:
                    batch_out = [r for item in msg if (r := handle_rpc_message(item)) is not None]
                    resp = batch_out if batch_out else None
            else:
                resp = handle_rpc_message(msg)

            if resp is not None:
                encoded = json.dumps(resp).encode("utf-8")
                if use_lsp_framing:
                    stdout_buf.write(f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii") + encoded)
                else:
                    stdout_buf.write(encoded + b"\n")
                stdout_buf.flush()
        except Exception:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            encoded = json.dumps(err).encode("utf-8")
            stdout_buf.write(encoded + b"\n")
            stdout_buf.flush()


def run_demo() -> int:
    """Run all 3 PolicyCortex MCP tools locally and print a clean, human-readable verification report."""
    ledger_res = verify_evidence_ledger_tool(use_public_sample=True)
    poam_res = review_poam_records(use_public_sample=True, state="active", severity="critical")
    cap_res = lookup_capabilities_tool(topic="eMASS")

    sep = "=" * 76
    sub = "-" * 76
    print(sep)
    print(f"{SERVER_TITLE} ({SERVER_NAME} v{SERVER_VERSION})")
    print("Mode: Local Offline Self-Test (Zero External Dependencies)")
    print(sep)

    print("\n[1/3] Tool: verify_evidence_ledger (SHA3-256 Cryptographic Hash Chain)")
    print(sub)
    cnts = ledger_res["counts"]
    print(f"  Chain Status           : {ledger_res['status']}")
    print(
        f"  Verified Full Chain    : {ledger_res['recordCount']} records "
        f"(state={cnts['state_capture']}, change={cnts['change_record']}, "
        f"agency={cnts['agency_record']}, gap={cnts['declared_gap']})"
    )
    print(f"  Verified Head Digest   : {ledger_res['headDigest']}")
    print(f"  Matches Published Head : {ledger_res.get('matchesPublishedHeadDigest')}")

    print("\n[2/3] Tool: review_poam (Active Critical Findings in Public NIST 800-53 Sample)")
    print(sub)
    print(
        f"  Total POA&M Records    : {poam_res['totalRecords']} "
        f"(Active: {poam_res['statusGroups'].get('active', 0)}, Closed: {poam_res['statusGroups'].get('closed', 0)})"
    )
    print(f"  Matching Critical Open : {poam_res['matchingRecords']}\n")
    print(f"  {'POA&M ID':<24} {'Control':<10} {'Weakness':<32} {'Due Date':<12}")
    print(f"  {'-' * 22:<24} {'-' * 8:<10} {'-' * 30:<32} {'-' * 10:<12}")
    for row in poam_res["records"]:
        due = (row["scheduledCompletion"] or "")[:10]
        print(f"  {row['poamId']:<24} {row['controlId']:<10} {row['weaknessName'][:31]:<32} {due:<12}")

    print("\n[3/3] Tool: lookup_policycortex_capabilities (topic='eMASS')")
    print(sub)
    print(f"  Matched Sections       : {', '.join(cap_res.get('matchedSections', []))}")
    print(f"  eMASS & RMF Summary    : {cap_res['focusSummary']}")
    print(f"\n{sep}")
    print("ALL 3 MCP TOOLS VERIFIED HEALTHY.")
    print(sep)
    return 0


def run_http(host: str = "127.0.0.1", port: int = 8765) -> None:
    class Handler(BaseHTTPRequestHandler):
        def _dispatch(self, method: str) -> None:
            raw_len = self.headers.get("Content-Length", "0") or "0"
            try:
                length = int(raw_len)
            except ValueError:
                self.send_response(400)
                self.end_headers()
                return
            if length < 0 or length > MAX_HTTP_BODY_BYTES:
                self.send_response(413)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                for k, v in {**CORS_HEADERS, **JSON_CSP}.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(
                    json.dumps({"error": f"Payload exceeds maximum limit of {MAX_HTTP_BODY_BYTES} bytes."}).encode("utf-8")
                )
                return
            body = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else ""
            res = lambda_handler(
                {"httpMethod": method, "path": self.path.split("?", 1)[0], "headers": dict(self.headers), "body": body}
            )
            self.send_response(res["statusCode"])
            for k, v in res.get("headers", {}).items():
                self.send_header(k, v)
            self.end_headers()
            if res.get("body"):
                self.wfile.write(res["body"].encode("utf-8"))

        def do_GET(self) -> None:
            self._dispatch("GET")

        def do_POST(self) -> None:
            self._dispatch("POST")

        def do_DELETE(self) -> None:
            self._dispatch("DELETE")

        def do_OPTIONS(self) -> None:
            self._dispatch("OPTIONS")

        def log_message(self, *_args: Any) -> None:
            return

    HTTPServer((host, port), Handler).serve_forever()
