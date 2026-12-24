"""PeeringDB network lookup: the organization that operates an autonomous system.

https://www.peeringdb.com/api/net?asn=N returns the network record for an ASN; its ``org_name`` is
the organization that operates it (the record also carries the network name, website and prefix
counts). The owning organization becomes an Organization node linked with OPERATED_BY. Free and
keyless; PeeringDB asks callers to identify themselves in the User-Agent, which osint_http already
does.
"""

from typing import Any, Dict, List, Optional

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.asn import ASN
from flowsint_types.organization import Organization

API = "https://www.peeringdb.com/api/net"
# Public API: one call every 2 s is polite and avoids throttling.
LIMIT = oh.RateLimiter(2.0)


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def organization_of(net: Dict[str, Any]) -> Optional[Organization]:
    """One PeeringDB net record as the owning Organization, or None without an org name."""
    name = str(net.get("org_name") or "").strip()
    if not name:
        return None
    return Organization(
        name=name,
        source="PeeringDB",
        net_name=net.get("name") or None,
        website=net.get("website") or None,
        asn=net.get("asn"),
        info_prefixes4=net.get("info_prefixes4"),
        info_prefixes6=net.get("info_prefixes6"),
        info_traffic=net.get("info_traffic"),
    )


@flowsint_enricher
class AsnToPeersPeeringdb(FetchEnricher):
    """[PeeringDB] The organization that operates an autonomous system, from its PeeringDB network record. Free and keyless."""

    InputType = ASN
    OutputType = Organization
    RELATIONSHIP = "OPERATED_BY"
    SOURCE = "PeeringDB"

    @classmethod
    def name(cls) -> str:
        return "asn_to_peers_peeringdb"

    @classmethod
    def category(cls) -> str:
        return "ASN"

    @classmethod
    def key(cls) -> str:
        return "asn_str"

    def label_of(self, item) -> str:
        return item.asn_str

    async def fetch(self, item) -> Dict[str, Any]:
        await LIMIT.wait()
        asn_number = item.number if item.number is not None else int(item.asn_str.lower().replace("as", ""))
        data = await oh.get_json(API, params={"asn": asn_number}, timeout=30.0)
        if not isinstance(data, dict) or not isinstance(data.get("data"), list):
            raise oh.SourceError("PeeringDB answered something that is not a net response")
        return data

    def build(self, item, data: Dict[str, Any]) -> List[Organization]:
        out: List[Organization] = []
        seen: set = set()
        for net in data.get("data") or []:
            if not isinstance(net, dict):
                continue
            try:
                org = organization_of(net)
            except Exception:
                continue  # a malformed record must not lose the others
            if org is None or org.name in seen:
                continue
            seen.add(org.name)
            out.append(org)
        return out


InputType = AsnToPeersPeeringdb.InputType
OutputType = AsnToPeersPeeringdb.OutputType
