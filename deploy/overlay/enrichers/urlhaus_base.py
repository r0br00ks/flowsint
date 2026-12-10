"""URLhaus (abuse.ch) lookups: the malware URLs seen on a host, or the record of one exact URL.

URLhaus tracks sites that serve malware; the Spamhaus DBL field it returns also flags phishing hosting
(`phishing_domain`, `abused_legit_phishing`), which is the only phishing signal here: URLhaus's own submission
policy excludes phishing sites. Every call needs a free Auth-Key (https://auth.abuse.ch) in the `Auth-Key`
header, so the enrichers built on this base declare the URLHAUS_AUTH_KEY vault secret.

API (https://urlhaus-api.abuse.ch), POST only:
  /v1/host/  form field `host` (domain, hostname or IPv4) -> {query_status, url_count, blacklists, urls[]}
  /v1/url/   form field `url`                             -> {query_status, url, blacklists, tags, payloads[]}
Both answer `query_status: no_results` when the target is unknown to URLhaus.
"""

import hashlib
from typing import Any, Dict, List

from flowsint_core.core.logger import Logger
from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_types.finding import Finding

API = "https://urlhaus-api.abuse.ch/v1"
# abuse.ch asks for fair use and publishes no number; one call a second keeps a batch well inside it.
LIMIT = oh.RateLimiter(1.0)

AUTH_PARAM = {
    "name": "URLHAUS_AUTH_KEY",
    "type": "vaultSecret",
    "description": "Free URLhaus Auth-Key from https://auth.abuse.ch. The API refuses every call without it.",
    "required": True,
}
MAX_PARAM = {
    "name": "max_results",
    "type": "string",
    "description": "Add at most this many findings per target (online URLs first, then the most recent).",
    "required": False,
    "default": "10",
}


def status_of(data: Dict[str, Any]) -> str:
    """URLhaus spells the field `query_status`; its own host example shows `query_staus`, so read both."""
    return str(data.get("query_status") or data.get("query_staus") or "")


def entries_of(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """A host query answers a list of URLs; a URL query answers the single URL itself."""
    urls = data.get("urls")
    if isinstance(urls, list):
        return [u for u in urls if isinstance(u, dict)]
    return [data] if data.get("url") else []


def _date_key(entry: Dict[str, Any]) -> str:
    return str(entry.get("date_added") or entry.get("firstseen") or "")


def _blacklists(entry: Dict[str, Any], fallback: Dict[str, Any]) -> Dict[str, Any]:
    own = entry.get("blacklists")
    return own if isinstance(own, dict) else fallback


def finding_for(target: str, entry: Dict[str, Any], blacklists: Dict[str, Any]) -> Finding:
    """One URLhaus entry as a Finding. The malware URL goes in `malware_url`, the host in `component`."""
    url = str(entry.get("url") or "")
    uid = str(entry.get("id") or hashlib.sha1(url.encode()).hexdigest()[:12])
    url_status = str(entry.get("url_status") or "unknown")
    dbl = str(blacklists.get("spamhaus_dbl") or "not listed")
    phishing = "phishing" in dbl
    return Finding(
        finding_id=f"urlhaus-{uid}",
        title=f"{'Phishing' if phishing else 'Malware'} URL ({url_status}): {url}"[:200],
        severity="High" if (url_status == "online" or phishing) else "Medium",
        status="Active" if url_status == "online" else "Offline",
        component=target,
        date=_date_key(entry) or None,
        url=str(entry.get("urlhaus_reference") or "") or None,
        source="URLhaus (abuse.ch)",
        # Finding allows extra properties; URLhaus reports these instead of a CVE.
        malware_url=url,
        threat=entry.get("threat"),
        tags=entry.get("tags") or None,
        reporter=entry.get("reporter"),
        url_status=url_status,
        spamhaus_dbl=dbl,
        surbl=str(blacklists.get("surbl") or "not listed"),
        phishing=phishing,
    )


class UrlhausEnricher(FetchEnricher):
    """Not registered itself; concrete enrichers subclass it and add @flowsint_enricher."""

    OutputType = Finding
    RELATIONSHIP = "HAS_FINDING"
    SOURCE = "URLhaus"
    ENDPOINT = f"{API}/host/"
    FIELD = "host"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return [AUTH_PARAM, MAX_PARAM]

    def target_of(self, item: Any) -> str:
        raise NotImplementedError

    def label_of(self, item: Any) -> str:
        return self.target_of(item)

    async def fetch(self, item: Any) -> Dict[str, Any]:
        key = self.get_secret("URLHAUS_AUTH_KEY")
        if not key:
            raise oh.SourceError("URLhaus refuses calls without an Auth-Key: get a free one at https://auth.abuse.ch and store it in the vault as URLHAUS_AUTH_KEY")
        target = self.target_of(item)
        await LIMIT.wait()
        data = await oh.post_json(self.ENDPOINT, data={self.FIELD: target}, headers={"Auth-Key": str(key)}, timeout=30.0, follow_redirects=False)
        if not isinstance(data, dict):
            raise oh.SourceError(f"URLhaus answered {type(data).__name__} instead of an object for {target}")
        status = status_of(data)
        if status == "no_results":
            return {"urls": [], "blacklists": {}}
        if status != "ok":
            raise oh.SourceError(f"URLhaus answered {status or 'no status'!r} for {target}")
        return data

    def build(self, item: Any, data: Dict[str, Any]) -> List[Finding]:
        cap = max(1, int(float(self.params.get("max_results") or 10)))
        target = self.target_of(item)
        host_blacklists = data.get("blacklists") if isinstance(data.get("blacklists"), dict) else {}
        entries = entries_of(data)
        # Online URLs first, newest first inside each group: those are the ones that still serve a payload.
        online = sorted((e for e in entries if e.get("url_status") == "online"), key=_date_key, reverse=True)
        rest = sorted((e for e in entries if e.get("url_status") != "online"), key=_date_key, reverse=True)
        out: List[Finding] = []
        seen: set = set()
        for entry in online + rest:
            finding = finding_for(target, entry, _blacklists(entry, host_blacklists))
            if finding.finding_id in seen:
                continue
            seen.add(finding.finding_id)
            out.append(finding)
            if len(out) >= cap:
                break
        if len(entries) > len(out):
            Logger.warn(self.sketch_id, {"message": f"[URLhaus] {target}: {len(entries)} URLs known, {len(out)} added (raise max_results to add more)"})
        return out
