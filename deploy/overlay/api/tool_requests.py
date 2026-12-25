"""Phase 3: Self-Expanding Tool Request API + Dockerfarm Arsenal Lookup.

When a user clicks "+ Find / Request" on a grayed-out vector in Flowsint's pivot menu:
  1. Tier 1 (Arsenal Lookup): checks which existing Dockerfarm tools (SpiderFoot, CVEngine,
     ARTEX, RedWitness, Xalgorix, DefectDojo, Recon-SocialMedia, REA, kali-arsenal) can
     already cover that (node_type, vector_id) gap.
  2. Tier 2 (Free / OSS Suggestions): suggests lightweight free APIs or Kali CLI tools.
  3. Tier 3 (Agent Queue): persists a structured request in Redis (``flowsint:tool_requests``)
     and optionally posts to ``TOOL_REQUEST_WEBHOOK_URL`` so Ronald's AI team (Orca /
     Antigravity / Claude / Codex / Hermes / OpenCode / Muse) can build, test, and deploy
     the enricher (or add the CLI tool to ``kali-arsenal``) with Ronald's approval.
"""

import json
import os
import time
import uuid
from typing import Any, Dict, List, Optional

import httpx
from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from app.api.deps import get_current_user
from flowsint_core.core.models import Profile

router = APIRouter()

REDIS_KEY = "flowsint:tool_requests"
MAX_STORED = 200

# Curated catalog of Ronald's Dockerfarm Arsenal + free OSS/Kali options per vector_id.
VECTOR_CATALOG: Dict[str, Dict[str, Any]] = {
    "finding_exploit": {
        "arsenal": [
            {"tool": "kali-arsenal (searchsploit / nuclei)", "where": "Dockerfarm kali-arsenal", "how": "Query Exploit-DB and Nuclei templates for the CVE/component"},
            {"tool": "CVEngine", "where": "Dockerfarm (tailnet)", "how": "Match Nuclei vulnerability templates against target"},
        ],
        "suggested": [
            {"name": "Exploit-DB / searchsploit", "type": "Kali CLI", "cost": "Free"},
            {"name": "GitHub PoC Search API (nomi-sec/PoC-in-GitHub)", "type": "Free JSON API", "cost": "Free"},
        ],
    },
    "crypto_attr": {
        "arsenal": [
            {"tool": "kali-arsenal (custom python)", "where": "Dockerfarm kali-arsenal", "how": "Query OFAC SDN sanctioned addresses and Chainabuse API"},
            {"tool": "SpiderFoot", "where": "Dockerfarm :2910", "how": "sfp_bitcoinabuse / sfp_blockchain modules"},
        ],
        "suggested": [
            {"name": "OFAC SDN Crypto List (Treasury XML/JSON)", "type": "Free Public Feed", "cost": "Free"},
            {"name": "Chainabuse / WalletExplorer", "type": "Free OSINT API", "cost": "Free"},
        ],
    },
    "crypto_osint": {
        "arsenal": [
            {"tool": "SpiderFoot", "where": "Dockerfarm :2910", "how": "Search web/paste/GitHub mentions of the wallet address"},
            {"tool": "kali-arsenal (custom python)", "where": "Dockerfarm kali-arsenal", "how": "GitHub Code Search + grep.app + paste index lookup"},
        ],
        "suggested": [
            {"name": "GitHub Code Search API (existing GITHUB_TOKEN)", "type": "Free API", "cost": "Free"},
            {"name": "IntelX / Ahmia / Web archive mentions", "type": "OSINT", "cost": "Free tier"},
        ],
    },
    "corp_people": {
        "arsenal": [
            {"tool": "SpiderFoot", "where": "Dockerfarm :2910", "how": "Email and public staff discovery for organization domains"},
            {"tool": "Recon-SocialMedia", "where": "Dockerfarm :2917", "how": "Social profile and org member correlation"},
        ],
        "suggested": [
            {"name": "GitHub Organization Members API (existing GITHUB_TOKEN)", "type": "Free API", "cost": "Free"},
            {"name": "SEC EDGAR / OpenCorporates Officers", "type": "Public Registry API", "cost": "Free"},
        ],
    },
    "corp_brand": {
        "arsenal": [
            {"tool": "Flowsint domain_to_tld_variants", "where": "Built-in (pivot via Org -> Domain)", "how": "Check lookalike TLD registrations once org domains are spawned"},
            {"tool": "Darkweb-Crawler / Crucix", "where": "Dockerfarm", "how": "Monitor brand/org mentions and darkweb chatter"},
        ],
        "suggested": [
            {"name": "dnstwist (in kali-arsenal)", "type": "Kali CLI", "cost": "Free"},
            {"name": "Hudson Rock / XposedOrNot Org Domain Pivot", "type": "Free API", "cost": "Free"},
        ],
    },
    "TA0001": {
        "arsenal": [
            {"tool": "CVEngine / ARTEX / RedWitness / Xalgorix", "where": "Dockerfarm", "how": "Active vulnerability validation and scanning"},
            {"tool": "kali-arsenal (nuclei / ffuf / nikto)", "where": "Dockerfarm kali-arsenal", "how": "Targeted exposure checks (authorization-gated)"},
        ],
        "suggested": [
            {"name": "Nuclei passive/exposure templates", "type": "Kali CLI", "cost": "Free"},
            {"name": "NVD + EPSS + CISA KEV", "type": "Free API", "cost": "Free"},
        ],
    },
    "TA0006": {
        "arsenal": [
            {"tool": "SpiderFoot", "where": "Dockerfarm :2910", "how": "Breach and leaked credential modules"},
            {"tool": "kali-arsenal (trufflehog / gitleaks)", "where": "Dockerfarm kali-arsenal", "how": "Scan public repos for exposed secrets"},
        ],
        "suggested": [
            {"name": "XposedOrNot / Hudson Rock", "type": "Free API", "cost": "Free"},
            {"name": "ProxyNova COMB / LeakCheck public", "type": "Free API", "cost": "Free"},
        ],
    },
    "TA0011": {
        "arsenal": [
            {"tool": "AbuseBox", "where": "Dockerfarm :2915", "how": "DNSBL and blocklist reputation checks"},
            {"tool": "kali-arsenal (custom python)", "where": "Dockerfarm kali-arsenal", "how": "Query ThreatFox, MalwareBazaar, Feodo Tracker"},
        ],
        "suggested": [
            {"name": "abuse.ch ThreatFox & Feodo Tracker", "type": "Free API", "cost": "Free"},
            {"name": "AlienVault OTX / GreyNoise Community", "type": "Free API", "cost": "Free"},
        ],
    },
    "id_comms": {
        "arsenal": [
            {"tool": "Recon-SocialMedia", "where": "Dockerfarm :2917", "how": "Messaging/social handle correlation"},
            {"tool": "kali-arsenal (holehe / phoneinfoga)", "where": "Dockerfarm kali-arsenal", "how": "Email account registration check (holehe) & phone OSINT"},
        ],
        "suggested": [
            {"name": "holehe (email-to-registered-sites)", "type": "Kali CLI / Python", "cost": "Free"},
            {"name": "libphonenumber / NumVerify", "type": "Python / Free API", "cost": "Free"},
        ],
    },
}

DEFAULT_CATALOG = {
    "arsenal": [
        {"tool": "SpiderFoot", "where": "Dockerfarm :2910", "how": "200+ passive OSINT modules across domains, IPs, emails, orgs, crypto"},
        {"tool": "kali-arsenal", "where": "Dockerfarm kali-arsenal", "how": "Install or build a custom Python/CLI tool and wrap it as a Flowsint overlay enricher"},
    ],
    "suggested": [
        {"name": "Custom Flowsint Overlay Enricher", "type": "Python (deploy/overlay/enrichers/)", "cost": "Free"},
    ],
}


class ToolRequestCreate(BaseModel):
    node_type: str = Field(..., min_length=1, max_length=64)
    node_label: Optional[str] = Field(None, max_length=256)
    vector_id: str = Field(..., min_length=1, max_length=64)
    vector_label: str = Field(..., min_length=1, max_length=128)
    vector_code: Optional[str] = Field(None, max_length=32)
    sketch_id: Optional[str] = Field(None, max_length=64)
    notes: Optional[str] = Field(None, max_length=1000)


def lookup_gap_recommendations(node_type: str, vector_id: str) -> Dict[str, Any]:
    entry = VECTOR_CATALOG.get(vector_id) or DEFAULT_CATALOG
    return {
        "arsenal_matches": list(entry["arsenal"]),
        "suggested_sources": list(entry["suggested"]),
    }


def build_agent_brief(req: ToolRequestCreate, req_id: str, recs: Dict[str, Any]) -> str:
    arsenal_str = ", ".join(m["tool"] for m in recs["arsenal_matches"]) or "None"
    sug_str = ", ".join(s["name"] for s in recs["suggested_sources"]) or "Research free OSS/API"
    target_part = f" (current node: {req.node_label})" if req.node_label else ""
    code_part = f"[{req.vector_code}] " if req.vector_code else ""
    return (
        f"Flowsint Tool Gap Request {req_id}: Need a Flowsint enricher for node type '{req.node_type}'{target_part} "
        f"under vector {code_part}{req.vector_label} ({req.vector_id}). "
        f"1) Check Dockerfarm arsenal first ({arsenal_str}). "
        f"2) Otherwise evaluate free API/Kali tool ({sug_str}) and install in kali-arsenal if CLI-based. "
        f"3) Build + pytest a Flowsint overlay enricher in deploy/overlay/enrichers/ and wait for Ronald's approval to deploy."
    )


def _redis_client():
    import redis

    return redis.from_url(
        os.environ.get("REDIS_URL", "redis://redis:6379/0"),
        socket_connect_timeout=2,
        socket_timeout=2,
        decode_responses=True,
    )


@router.post("")
def create_tool_request(
    payload: ToolRequestCreate,
    current_user: Profile = Depends(get_current_user),
):
    req_id = f"REQ-{uuid.uuid4().hex[:8].upper()}"
    recs = lookup_gap_recommendations(payload.node_type, payload.vector_id)
    brief = build_agent_brief(payload, req_id, recs)
    record: Dict[str, Any] = {
        "request_id": req_id,
        "created_at": int(time.time()),
        "requested_by": str(getattr(current_user, "email", None) or getattr(current_user, "id", "user")),
        "node_type": payload.node_type,
        "node_label": payload.node_label,
        "vector_id": payload.vector_id,
        "vector_label": payload.vector_label,
        "vector_code": payload.vector_code,
        "sketch_id": payload.sketch_id,
        "notes": payload.notes,
        "status": "queued",
        "arsenal_matches": recs["arsenal_matches"],
        "suggested_sources": recs["suggested_sources"],
        "agent_brief": brief,
    }

    queued = False
    try:
        r = _redis_client()
        r.lpush(REDIS_KEY, json.dumps(record))
        r.ltrim(REDIS_KEY, 0, MAX_STORED - 1)
        queued = True
    except Exception:
        queued = False

    webhook = (os.environ.get("TOOL_REQUEST_WEBHOOK_URL") or "").strip()
    webhook_sent = False
    if webhook:
        try:
            httpx.post(webhook, json=record, timeout=4.0)
            webhook_sent = True
        except Exception:
            webhook_sent = False

    record["queued_in_redis"] = queued
    record["webhook_sent"] = webhook_sent
    return record


@router.get("")
def list_tool_requests(
    limit: int = 50,
    current_user: Profile = Depends(get_current_user),
):
    cap = max(1, min(MAX_STORED, limit))
    items: List[Dict[str, Any]] = []
    try:
        r = _redis_client()
        for raw in r.lrange(REDIS_KEY, 0, cap - 1):
            try:
                items.append(json.loads(raw))
            except Exception:
                continue
    except Exception:
        pass
    return {"requests": items, "count": len(items)}
