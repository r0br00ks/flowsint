import re
from datetime import date
from typing import Any, Dict, List, Optional

from flowsint_enrichers import dns_doh
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.domain import Domain
from flowsint_types.finding import Finding

# Common multi-part public suffixes so we don't misclassify apex domains like example.co.uk as subdomains.
_TWO_PART_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "ne.jp",
    "or.jp", "com.br", "net.br", "org.br", "co.in", "net.in", "org.in", "co.za", "com.mx", "com.sg",
    "com.hk", "com.tw", "co.kr", "com.tr", "com.ar", "com.co", "com.pe", "com.cn", "com.my",
}


def _is_subdomain(domain: str) -> bool:
    parts = domain.lower().strip(".").split(".")
    if len(parts) <= 2:
        return False
    if len(parts) == 3 and ".".join(parts[-2:]) in _TWO_PART_TLDS:
        return False
    return True


def _txt(records: List[Dict[str, Any]]) -> List[str]:
    return [dns_doh.unquote_txt(r["data"]) for r in records if r["type"] == "TXT"]


@flowsint_enricher
class DomainToEmailSecurity(FetchEnricher):
    """[DNS] Checks SPF, DMARC, CAA and DNSSEC of a domain and reports the weak spots as findings."""

    InputType = Domain
    OutputType = Finding
    RELATIONSHIP = "HAS_FINDING"
    SOURCE = "DNS check"

    @classmethod
    def name(cls) -> str:
        return "domain_to_email_security"

    @classmethod
    def category(cls) -> str:
        return "Domain"

    @classmethod
    def key(cls) -> str:
        return "domain"

    def label_of(self, item) -> str:
        return item.domain

    async def fetch(self, item) -> Dict[str, Any]:
        d = item.domain
        apex, _ = await dns_doh.query(d, "TXT")
        dmarc, _ = await dns_doh.query(f"_dmarc.{d}", "TXT")
        mx, _ = await dns_doh.query(d, "MX")
        caa, _ = await dns_doh.query(d, "CAA")
        _, ad = await dns_doh.query(d, "DNSKEY", dnssec=True)
        return {
            "spf": [t for t in _txt(apex) if t.lower().startswith("v=spf1")],
            "dmarc": [t for t in _txt(dmarc) if t.lower().startswith("v=dmarc1")],
            "has_mx": bool(mx),
            "caa": [r for r in caa if r["type"] == "CAA"],
            "dnssec": ad,
        }

    def build(self, item, data: Dict[str, Any]) -> List[Finding]:
        d = item.domain.lower()
        today = date.today().isoformat()
        is_sub = _is_subdomain(d)
        # Subdomains without their own MX records inherit DMARC/CAA/DNSSEC from the apex;
        # flagging them creates hundreds of noise findings on large graphs.
        if is_sub and not data["has_mx"]:
            return []

        out: List[Finding] = []
        passing: List[str] = []

        def add(check: str, severity: str, title: str, detail: Optional[str] = None) -> None:
            out.append(
                Finding(
                    finding_id=f"dns-{d}-{check}",
                    title=title,
                    severity=severity,
                    status="Open" if severity != "Info" else "Info",
                    component=detail or d,
                    date=today,
                    source="DNS check",
                )
            )

        spf = data["spf"]
        if not spf:
            add("spf-missing", "Medium" if data["has_mx"] else "Low", f"{d}: no SPF record")
        elif len(spf) > 1:
            add("spf-multiple", "Medium", f"{d}: more than one SPF record (SPF fails when there are several)", " | ".join(spf))
        else:
            m = re.search(r"([+\-~?]?)all\b", spf[0])
            q = m.group(1) if m else ""
            if q == "+" or (m and q == ""):
                add("spf-allow-all", "High", f"{d}: SPF allows any sender (+all)", spf[0])
            elif q == "?":
                add("spf-neutral", "Medium", f"{d}: SPF ends in ?all, so it gives no protection", spf[0])
            elif q == "~":
                add("spf-softfail", "Low", f"{d}: SPF ends in ~all (soft fail); -all rejects spoofed mail", spf[0])
            elif q == "-":
                passing.append("SPF -all")
            if len(re.findall(r"\b(?:include|a|mx|ptr|exists|redirect)[:=]", spf[0])) > 10:
                add("spf-lookups", "Low", f"{d}: SPF may exceed the 10 DNS lookup limit", spf[0])

        dm = data["dmarc"]
        if not dm:
            if not is_sub:
                add("dmarc-missing", "Medium" if data["has_mx"] else "Low", f"{d}: no DMARC record")
        else:
            tags = dict(
                (k.strip().lower(), v.strip()) for k, _, v in (p.partition("=") for p in dm[0].split(";")) if k.strip()
            )
            pol = tags.get("p", "").lower()
            if pol == "none":
                add("dmarc-none", "Medium", f"{d}: DMARC policy is none (monitoring only, spoofed mail still delivered)", dm[0])
            elif pol in ("quarantine", "reject"):
                passing.append(f"DMARC p={pol}")
            if pol in ("quarantine", "reject") and tags.get("pct", "100") != "100":
                add("dmarc-pct", "Low", f"{d}: DMARC applies to only {tags['pct']}% of mail", dm[0])
            if "rua" not in tags:
                add("dmarc-no-rua", "Low", f"{d}: DMARC has no aggregate report address (rua)", dm[0])

        if not is_sub:
            if not data["caa"]:
                add("caa-missing", "Low", f"{d}: no CAA record, so any certificate authority may issue certificates")
            if not data["dnssec"]:
                add("dnssec-off", "Info", f"{d}: DNSSEC is not validating")
            else:
                passing.append("DNSSEC valid")

        if passing:
            self.log_graph_message(f"{d} DNS posture OK: {', '.join(passing)}")
        return out


InputType = DomainToEmailSecurity.InputType
OutputType = DomainToEmailSecurity.OutputType
