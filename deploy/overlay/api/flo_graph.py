"""Graph-aware tools for Flo: read the sketch from Neo4j so the assistant can summarise thousands of nodes.

summarize_sketch: counts per type, which domains resolve today, the hosts whose names look sensitive, the findings
by severity, and the people, emails, devices and CVEs, kept small enough for one model turn.
query_graph: list nodes of one type, optionally filtered by a substring, with how many links each has.

Everything here only reads. Proposals for active enrichers live in flo_agent.py and need the human to type a code.
"""

import concurrent.futures as cf
import re
import socket
from typing import Any, Dict, List

from flowsint_core.core.graph.connection import Neo4jConnection

# Words in a host name that usually mean a non-public or high-value system.
SENSITIVE = re.compile(
    r"(^|[.-])(dev|devel|stage|stg|staging|test|uat|qa|sandbox|sbx|preprod|demo|beta|internal|intranet|admin|"
    r"vpn|remote|citrix|sso|adfs|auth|login|okta|owa|exchange|mail|autodiscover|passwordreset|reset|portal|"
    r"jenkins|git|gitlab|jira|confluence|grafana|kibana|elastic|prometheus|api|graphql|swagger|files?|ftp|sftp|"
    r"backup|db|sql|mongo|redis|s3|storage|liquidfiles|upload)([.-]|\d|$)",
    re.I,
)
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
# A hostname in a finding's component/title: `label(.label)*.tld`. An IPv4 address never matches (the last
# segment must be letters), so findings about an IP are not treated as findings about a non-resolving host.
_HOST_RE = re.compile(r"([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,})", re.I)


def _q(cypher: str, **params: Any) -> List[Dict[str, Any]]:
    return Neo4jConnection.get_instance().query(cypher, params)


def _resolves(host: str) -> bool:
    try:
        socket.setdefaulttimeout(3)
        return bool(socket.getaddrinfo(host, None))
    except Exception:
        return False


def summarize_sketch(sketch_id: str, max_resolve: int = 600) -> Dict[str, Any]:
    counts = _q("MATCH (n {sketch_id:$s}) RETURN n.nodeType AS t, count(*) AS c ORDER BY c DESC", s=sketch_id)
    rels = _q("MATCH (a {sketch_id:$s})-[r]->() RETURN type(r) AS t, count(*) AS c ORDER BY c DESC LIMIT 15", s=sketch_id)

    domains = [r["n"] for r in _q("MATCH (n:domain {sketch_id:$s}) RETURN n.nodeLabel AS n", s=sketch_id) if r["n"]]
    sample = sorted(domains, key=lambda d: (d.count("."), len(d)))[:max_resolve]
    with cf.ThreadPoolExecutor(max_workers=48) as ex:
        live_flags = list(ex.map(_resolves, sample))
    live = [d for d, ok in zip(sample, live_flags) if ok]
    sensitive_live = [d for d in live if SENSITIVE.search(d)]

    # Findings are now keyed on a stable finding_id label, with severity/title/component as node properties.
    # The serializer flattens a FlowsintType into dot-notation keys, so those fields are stored as
    # `nodeProperties.severity` etc. (backticked in Cypher). Fall back to parsing the old
    # "[Severity] title" label so findings stored before that change still summarise correctly.
    finding_rows = _q(
        "MATCH (n:finding {sketch_id:$s}) RETURN n.nodeLabel AS label, "
        "n.`nodeProperties.severity` AS severity, n.`nodeProperties.title` AS title, "
        "n.`nodeProperties.component` AS component",
        s=sketch_id,
    )
    findings = [r for r in finding_rows if r["label"]]

    def _severity(r: Dict[str, Any]) -> str:
        sev = str(r.get("severity") or "").strip().lower()
        if sev:
            return sev
        m = re.match(r"\s*\[(\w+)\]", r["label"] or "")
        return m.group(1).lower() if m else "info"

    by_sev: Dict[str, int] = {}
    for r in findings:
        sev = _severity(r)
        by_sev[sev] = by_sev.get(sev, 0) + 1
    live_set = set(live)

    # A finding about a host that does not resolve is noise; keep findings on live hosts or with no host in them.
    def _host_of(r: Dict[str, Any]) -> str:
        component = str(r.get("component") or "").strip()
        if component:
            m = _HOST_RE.search(component)
            return m.group(1).lower() if m else ""
        m = re.search(r"\]\s*([a-z0-9.-]+\.[a-z]{2,})", r["label"] or "", re.I)
        return m.group(1).lower() if m else ""

    def _title(r: Dict[str, Any]) -> str:
        return str(r.get("title") or "").strip() or r["label"]

    top_findings = sorted(
        [r for r in findings if not _host_of(r) or _host_of(r) in live_set or _host_of(r) not in domains],
        key=lambda r: SEV_ORDER.get(_severity(r), 5),
    )[:30]
    top_titles = [_title(r) for r in top_findings]

    def labels(t: str, limit: int = 25) -> List[str]:
        return [r["n"] for r in _q(f"MATCH (n:{t} {{sketch_id:$s}}) RETURN n.nodeLabel AS n LIMIT {int(limit)}", s=sketch_id)]

    return {
        "node_counts": {r["t"]: r["c"] for r in counts},
        "relationship_counts": {r["t"]: r["c"] for r in rels},
        "domains": {
            "total": len(domains),
            "checked_for_dns": len(sample),
            "resolve_today": len(live),
            "do_not_resolve": len(sample) - len(live),
            "sensitive_looking_live_hosts": sensitive_live[:60],
        },
        "findings": {"by_severity": by_sev, "top": top_titles},
        "emails": labels("email"),
        "usernames": labels("username"),
        "individuals": labels("individual"),
        "devices": labels("device"),
        "ips": labels("ip", 40),
        "open_ports": labels("openport", 40),
        "technologies": labels("technology", 40),
        "cves": labels("cve", 40),
        "note": "Hosts that do not resolve are usually expired certificate names or generated guesses; treat their findings as noise.",
    }


def query_graph(sketch_id: str, node_type: str, contains: str = "", limit: int = 50) -> Dict[str, Any]:
    t = re.sub(r"[^a-z]", "", (node_type or "").lower())
    if not t:
        return {"error": "node_type is required, e.g. domain, ip, finding, email, website, cve"}
    limit = max(1, min(int(limit or 50), 200))
    rows = _q(
        f"MATCH (n:{t} {{sketch_id:$s}}) WHERE $c = '' OR toLower(n.nodeLabel) CONTAINS toLower($c) "
        f"OPTIONAL MATCH (n)-[r]-() RETURN n.nodeLabel AS node, count(r) AS links ORDER BY links DESC, node LIMIT {limit}",
        s=sketch_id, c=contains or "",
    )
    return {"node_type": t, "contains": contains, "count": len(rows), "nodes": rows}
