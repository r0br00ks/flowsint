"""GLEIF LEI search: the legal entities registered under an organization's name.

The Global LEI Index is free and needs no key (https://api.gleif.org/docs); GLEIF allows 60 requests a minute
per user. `filter[entity.legalName]` matches names that contain the search term; `filter[fulltext]` is fuzzier
and also matches addresses. GLEIF warns that fuzzy matching does not guarantee the LEI belongs to the entity
searched for, so the jurisdiction and legal name of each result are kept on the node for a human to check.
"""

from typing import Any, Dict, List, Optional

from flowsint_core.core.logger import Logger
from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.legal_entity import LegalEntity
from flowsint_types.organization import Organization

API = "https://api.gleif.org/api/v1/lei-records"
# 60 requests a minute per user; one call every 1.5 s stays well inside that.
LIMIT = oh.RateLimiter(1.5)
MAX_SIZE = 50

PARAMS = [
    {
        "name": "max_results",
        "type": "string",
        "description": "Ask GLEIF for at most this many LEI records (1-50).",
        "required": False,
        "default": "5",
    },
    {
        "name": "search_field",
        "type": "select",
        "description": "entity.legalName matches names containing the term. fulltext is fuzzier and also matches addresses, so it returns more noise.",
        "required": False,
        "default": "entity.legalName",
        "options": [
            {"label": "Legal name (exact-ish)", "value": "entity.legalName"},
            {"label": "Full text (fuzzy)", "value": "fulltext"},
        ],
    },
]


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _address(addr: Any) -> Optional[str]:
    """GLEIF splits an address into lines, city, region, postal code and country; the graph wants one string."""
    a = _dict(addr)
    lines = [str(x) for x in (a.get("addressLines") or []) if x]
    tail = ", ".join(str(x) for x in (a.get("city"), a.get("region"), a.get("postalCode"), a.get("country")) if x)
    parts = lines + ([tail] if tail else [])
    return ", ".join(parts) or None


def _legal_form(entity: Dict[str, Any]) -> Optional[str]:
    form = _dict(entity.get("legalForm"))
    return ", ".join(str(x) for x in (form.get("id"), form.get("other")) if x) or None


def _other_names(entity: Dict[str, Any]) -> Optional[List[str]]:
    names = [str(n.get("name")) for n in (entity.get("otherNames") or []) if isinstance(n, dict) and n.get("name")]
    return names or None


def legal_entity_of(record: Dict[str, Any]) -> Optional[LegalEntity]:
    """One JSON:API `lei-records` object as a LegalEntity, or None when it carries no LEI."""
    attrs = _dict(record.get("attributes"))
    entity = _dict(attrs.get("entity"))
    registration = _dict(attrs.get("registration"))
    lei = str(attrs.get("lei") or record.get("id") or "").strip()
    if not lei:
        return None
    legal_address = _dict(entity.get("legalAddress"))
    return LegalEntity(
        lei=lei,
        legal_name=_dict(entity.get("legalName")).get("name"),
        other_names=_other_names(entity),
        jurisdiction=entity.get("jurisdiction"),
        legal_form=_legal_form(entity),
        entity_status=entity.get("status"),
        registration_status=registration.get("status"),
        # GLEIF v1 spells these two `registeredAs` (the number, e.g. "HRB 32283") and `registeredAt`
        # (an object whose `id` is the registration authority, e.g. "RA000242"). Confirmed against the
        # official API examples (https://api.gleif.org/docs); they are NOT registrationNumber/registrationAuthority.
        registered_as=entity.get("registeredAs"),
        registration_authority=_dict(entity.get("registeredAt")).get("id"),
        country=legal_address.get("country"),
        legal_address=_address(legal_address),
        headquarters_address=_address(entity.get("headquartersAddress")),
        initial_registration_date=registration.get("initialRegistrationDate"),
        last_update_date=registration.get("lastUpdateDate"),
        next_renewal_date=registration.get("nextRenewalDate"),
        managing_lou=registration.get("managingLou") or registration.get("managingLOU"),
        source="GLEIF",
        url=_dict(record.get("links")).get("self"),
    )


@flowsint_enricher
class OrganizationToLegalEntitiesGleif(FetchEnricher):
    """[GLEIF] Legal Entity Identifiers registered for an organization name: legal name, jurisdiction, legal form, registration status and addresses from the Global LEI Index. Free and no key; GLEIF's name matching is fuzzy, so check the jurisdiction and legal name of each result before trusting it."""

    InputType = Organization
    OutputType = LegalEntity
    RELATIONSHIP = "HAS_LEI"
    SOURCE = "GLEIF"

    @classmethod
    def name(cls) -> str:
        return "organization_to_legal_entities_gleif"

    @classmethod
    def category(cls) -> str:
        return "Organization"

    @classmethod
    def key(cls) -> str:
        return "name"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return list(PARAMS)

    def target_of(self, item) -> str:
        name = item.name
        if isinstance(name, dict):  # Organization accepts a dict when it comes from a JSON import
            name = name.get("name") or name.get("nom_complet") or ""
        return str(name).strip()

    def label_of(self, item) -> str:
        return self.target_of(item)

    async def fetch(self, item) -> Dict[str, Any]:
        name = self.target_of(item)
        if not name:
            raise oh.SourceError("the organization has no name to search the LEI index for")
        size = min(max(1, int(float(self.params.get("max_results") or 5))), MAX_SIZE)
        field = "fulltext" if str(self.params.get("search_field") or "") == "fulltext" else "entity.legalName"
        await LIMIT.wait()
        data = await oh.get_json(
            API,
            params={f"filter[{field}]": name, "page[size]": str(size), "page[number]": "1"},
            timeout=30.0,
        )
        if not isinstance(data, dict) or not isinstance(data.get("data"), list):
            raise oh.SourceError("GLEIF answered something that is not a lei-records response")
        return data

    def build(self, item, data: Dict[str, Any]) -> List[LegalEntity]:
        out: List[LegalEntity] = []
        seen: set = set()
        for record in data.get("data") or []:
            if not isinstance(record, dict):
                continue
            try:
                entity = legal_entity_of(record)
            except Exception as e:  # one malformed record must not lose the others
                Logger.warn(self.sketch_id, {"message": f"[GLEIF] skipped a record for {self.label_of(item)}: {e}"})
                continue
            if entity is None or entity.lei in seen:
                continue
            seen.add(entity.lei)
            out.append(entity)
        total = _dict(_dict(data.get("meta")).get("pagination")).get("total")
        if isinstance(total, int) and total > len(out):
            Logger.warn(self.sketch_id, {"message": f"[GLEIF] {self.label_of(item)}: {total} LEI records match, {len(out)} added (raise max_results to add more)"})
        return out


InputType = OrganizationToLegalEntitiesGleif.InputType
OutputType = OrganizationToLegalEntitiesGleif.OutputType
