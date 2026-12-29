"""Machines: one enricher that runs a whole investigation, the way a Maltego machine does.

A machine starts from the node it is run on and applies a list of enrichers (ROOT_STEPS). Every entity those
produce is then fed to the enrichers listed for its type in RULES, level by level, until max_depth. Each sub-enricher
writes its own nodes and relationships to the graph exactly as if it had been run by hand, so a machine's result
is a normal graph.

Guard rails: a depth limit, a cap on how many new entities per type move to the next level, de-duplication, and an
optional filter that skips CDN (Cloudflare) addresses, which describe the CDN and not the target. Active
enrichers (nmap, wafw00f) are never in a machine's lists; they only run when someone sets authorized=yes by hand.
"""

import asyncio
import ipaddress
import json
import os
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from flowsint_core.core.logger import Logger
from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.osint_base import ParamsEnricher
from flowsint_enrichers.registry import ENRICHER_REGISTRY

# Cloudflare's published ranges, used only if the live list cannot be fetched.
CLOUDFLARE_FALLBACK = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22", "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
    "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
]

IP_STEPS = [
    "ip_to_asn_ripestat", "ip_to_geo_ipwhois", "ip_to_organization_rdap", "ip_to_ports_internetdb", "ip_to_vulns_internetdb",
    "ip_to_technologies_internetdb", "ip_to_hostnames_internetdb", "ip_to_greynoise", "ip_to_otx",
    "ip_to_blacklist_abusebox", "ip_to_ports_shodan",
]
WEBSITE_STEPS = [
    "website_to_security_headers",
    "website_to_tls_sslscan",
    "website_to_technologies_whatweb",
    "website_to_wallets",
    "website_to_emails",
    "website_to_phones",
    "website_to_addresses",
    "website_to_organizations",
    "website_to_individuals",
    "website_to_social_accounts",
    "website_to_wp_authors",
]
SHARED_RULES: Dict[str, List[str]] = {
    "Ip": IP_STEPS,
    "Website": WEBSITE_STEPS,
    "ASN": ["asn_to_peers_peeringdb", "asn_to_prefixes_ripestat"],
    "Organization": [
        "organization_to_domains_crtsh_org",
        "organization_to_legal_entities_gleif",
        "organization_to_documents",
        "organization_to_devices_shodan",
    ],
    "Technology": [
        "technology_to_cves_hexbrain",
        "technology_to_eol",
        "technology_to_exploits_searchsploit",
    ],
    "Cve": [
        "cve_to_findings_defectdojo",
        "cve_to_epss_kev",
        "cve_to_exploits_searchsploit",
    ],
    "Email": [
        "email_to_username",
        "email_to_gravatar",
        "email_to_github_accounts",
        "email_to_pgp_identities",
        "email_to_holehe",
        "email_to_device_hudsonrock",
    ],
    "Username": ["username_to_profiles_public", "username_to_github_deep"],
}
# Outputs of these are leaves: not fed forward (archived URLs and code hits are not live targets).
NO_FOLLOW = {
    "domain_to_tld_variants", "domain_to_wayback_urls", "domain_to_github_code",
    "domain_to_urlscan_scans", "ip_to_ports_internetdb", "ip_to_ports_shodan",
}

# Subdomain prioritisation: high-value targets survive the per-type cap ahead of noisy CDN/static hosts.
_JUICY_LABEL_RE = re.compile(
    r"^(?:dev|stag|staging|test|uat|qa|preprod|demo|sandbox|internal|intranet|corp|admin|adm|manage|portal|"
    r"vpn|remote|citrix|rdp|ssh|jump|bastion|git|gitlab|jenkins|ci|build|jira|confluence|wiki|nexus|artifact|"
    r"sonar|grafana|kibana|elastic|prometheus|db|sql|mysql|postgres|mongo|redis|backup|bak|old|legacy|archive|"
    r"s3|storage|files|ftp|sftp|api|api-dev|graphql|auth|sso|login|idp|oauth|mail|smtp|imap|webmail|exchange|"
    r"owa|autodiscover|phpmyadmin|pma|cpanel|whm|status|monitor|nagios|zabbix|vcenter|esxi|printer|cam|iot)(?:[-_0-9].*)?$",
    re.IGNORECASE,
)
_NOISY_LABEL_RE = re.compile(r"^(?:www\d*|m|cdn\d*|static\d*|assets\d*|img\d*|images\d*|media\d*)$", re.IGNORECASE)


def sub_score(host: str) -> int:
    """Rank discovered subdomains so security-relevant hosts survive max_per_type."""
    parts = host.lower().strip(".").split(".")
    if not parts:
        return 0
    first = parts[0]
    score = max(0, 24 - len(first))
    if len(parts) > 3:
        score += 12
    if _JUICY_LABEL_RE.match(first):
        score += 100
    elif _NOISY_LABEL_RE.match(first):
        score -= 40
    return score


async def cdn_networks() -> List[Any]:
    nets: List[str] = []
    try:
        for ver in ("ips-v4", "ips-v6"):
            r = await oh.get(f"https://www.cloudflare.com/{ver}", timeout=10.0, retries=1)
            nets += [x.strip() for x in r.text.split() if "/" in x]
    except Exception:
        nets = []
    return [ipaddress.ip_network(n) for n in (nets or CLOUDFLARE_FALLBACK)]


class MachineEnricher(ParamsEnricher):
    """Not registered itself; concrete machines subclass it and add @flowsint_enricher."""

    ROOT_STEPS: List[str] = []
    RULES: Dict[str, List[str]] = {}
    # Per-step parameter overrides, e.g. keep archived-URL and code-search results small inside a machine.
    STEP_PARAMS: Dict[str, Dict[str, str]] = {}
    # Concurrency and per-step timeout so one slow source (e.g. OTX) never stalls the whole graph.
    MAX_CONCURRENCY: int = 12
    STEP_TIMEOUT: float = 35.0

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return [
            {"name": "max_depth", "type": "string", "description": "How many levels of enrichment to follow from the starting node. 4 reaches CVEs and your own findings for them.", "required": False, "default": "4"},
            {"name": "max_per_type", "type": "string", "description": "At most this many new entities of each type move on to the next level.", "required": False, "default": "12"},
            {
                "name": "skip_cdn_ips",
                "type": "select",
                "description": "Skip Cloudflare addresses: they describe the CDN, not the target.",
                "required": False,
                "default": "yes",
                "options": [{"label": "Yes", "value": "yes"}, {"label": "No", "value": "no"}],
            },
            {
                "name": "skip_steps",
                "type": "string",
                "description": "Optional comma-separated sub-enricher names to skip (used by the UI gear selector to save credits).",
                "required": False,
                "default": "",
            },
        ]

    def root_steps(self) -> List[str]:
        return list(self.ROOT_STEPS)

    def rules(self) -> Dict[str, List[str]]:
        return self.RULES

    def rules_for(self, depth: int, type_name: str) -> List[str]:
        return self.rules().get(type_name, [])

    def step_params(self) -> Dict[str, Dict[str, str]]:
        return self.STEP_PARAMS

    @staticmethod
    def _key(obj: Any) -> str:
        return type(obj).__name__ + json.dumps(obj.model_dump(mode="json", exclude={"nodeLabel"}), sort_keys=True, default=str)

    def _stop_requested(self, started_at: float) -> bool:
        """Check whether the user clicked Stop for this sketch after this machine started."""
        url = os.environ.get("REDIS_URL")
        if not url or not self.sketch_id:
            return False
        try:
            import redis

            r = redis.from_url(url, socket_connect_timeout=1, socket_timeout=1)
            raw = r.get(f"flowsint:stop:{self.sketch_id}")
            if raw is None:
                return False
            val = raw.decode() if isinstance(raw, bytes) else str(raw)
            return float(val) >= started_at
        except Exception:
            return False

    async def _run_step(self, sem: asyncio.Semaphore, name: str, item: Any, started_at: float = 0.0) -> Tuple[str, Any, List[Any]]:
        if started_at and self._stop_requested(started_at):
            return name, item, []
        async with sem:
            if started_at and self._stop_requested(started_at):
                return name, item, []
            try:
                sub = ENRICHER_REGISTRY.get_enricher(name, self.sketch_id, self.scan_id, vault=self.vault, params=dict(self.step_params().get(name, {})))
                raw = await asyncio.wait_for(sub.execute([item.model_dump(mode="json")]), timeout=self.STEP_TIMEOUT)
            except asyncio.TimeoutError:
                Logger.error(self.sketch_id, {"message": f"[machine] {name} timed out after {int(self.STEP_TIMEOUT)}s"})
                return name, item, []
            except Exception as e:  # a failing step must not stop the machine
                Logger.error(self.sketch_id, {"message": f"[machine] {name} failed: {e}"})
                return name, item, []
        out_cls = getattr(sub, "OutputType", None)
        outs: List[Any] = []
        for r in raw or []:
            if out_cls is not None and isinstance(r, out_cls):
                outs.append(r)
            elif isinstance(r, dict) and out_cls is not None:
                try:
                    outs.append(out_cls.model_validate(r))
                except Exception:
                    pass
        return name, item, outs

    async def run_machine(self, root: Any) -> Dict[str, Any]:
        max_depth = int(float(self.params.get("max_depth") or 4))
        cap = int(float(self.params.get("max_per_type") or 12))
        skip_cdn = str(self.params.get("skip_cdn_ips") or "yes") == "yes"
        raw_skip = str(self.params.get("skip_steps") or "")
        skip_steps = {s.strip() for s in raw_skip.split(",") if s.strip()}
        nets = await cdn_networks() if skip_cdn else []
        sem = asyncio.Semaphore(self.MAX_CONCURRENCY)
        rules = self.rules()
        visited = {self._key(root)}
        done_tasks = set()
        frontier: List[Tuple[Any, List[str]]] = [(root, [s for s in self.root_steps() if s not in skip_steps])]
        started_at = time.time()
        stats = {"steps": 0, "entities": 0, "skipped_cdn": 0, "levels": 0}
        for depth in range(max_depth):
            if self._stop_requested(started_at):
                stats["stopped"] = True
                break
            tasks = []
            for item, names in frontier:
                for n in names:
                    if n in skip_steps:
                        continue
                    tk = (n, self._key(item))
                    if tk not in done_tasks:
                        done_tasks.add(tk)
                        tasks.append(self._run_step(sem, n, item, started_at))
            if not tasks:
                break
            stats["levels"] = depth + 1
            running = [asyncio.create_task(coro) for coro in tasks]

            async def _watch_stop() -> None:
                while any(not t.done() for t in running):
                    if self._stop_requested(started_at):
                        for t in running:
                            if not t.done():
                                t.cancel()
                        return
                    await asyncio.sleep(0.5)

            watcher = asyncio.create_task(_watch_stop())
            raw_results = await asyncio.gather(*running, return_exceptions=True)
            watcher.cancel()
            results = [r for r in raw_results if isinstance(r, tuple)]
            stats["steps"] += len(results)
            if self._stop_requested(started_at):
                stats["stopped"] = True
                break
            candidates: Dict[str, List[Any]] = {}
            for name, item, outs in results:
                if name in NO_FOLLOW:
                    continue
                for o in outs:
                    k = self._key(o)
                    if k in visited:
                        continue
                    visited.add(k)
                    tname = type(o).__name__
                    if tname == "Ip" and nets:
                        try:
                            ip = ipaddress.ip_address(o.address)
                            if any(ip in n for n in nets):
                                stats["skipped_cdn"] += 1
                                continue
                        except ValueError:
                            continue
                    candidates.setdefault(tname, []).append(o)
            fresh: Dict[str, List[Any]] = {}
            for tname, items in candidates.items():
                if tname == "Domain" and len(items) > cap:
                    items = sorted(items, key=lambda d: sub_score(getattr(d, "domain", "")), reverse=True)
                fresh[tname] = items[:cap]
            stats["entities"] += sum(len(v) for v in fresh.values())
            frontier = [(o, self.rules_for(depth, t)) for t, items in fresh.items() for o in items if self.rules_for(depth, t)]
        return stats

    async def scan(self, data: List[Any]) -> List[Dict[str, Any]]:
        out = []
        for root in data:
            stats = await self.run_machine(root)
            out.append({"item": root, "stats": stats})
        return out

    def postprocess(self, results: List[Dict[str, Any]], input_data: Optional[List[Any]] = None) -> List[Any]:
        for r in results:
            s = r["stats"]
            self.log_graph_message(
                f"Machine {self.name()} finished on {getattr(r['item'], 'nodeLabel', r['item'])}: {s['steps']} enrichers run over {s['levels']} level(s), "
                f"{s['entities']} entities followed, {s['skipped_cdn']} CDN address(es) skipped."
            )
        return []  # every sub-enricher already wrote its own nodes and relationships
