"""Organization -> exposed hosts and devices via Shodan host search (ParamsEnricher)."""

from flowsint_enrichers.device_search_base import _BaseShodanDeviceSearch
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.organization import Organization


def _org_name(item: Organization) -> str:
    name = item.name
    if isinstance(name, dict):
        name = name.get("name") or name.get("nom_complet") or ""
    return str(name or "").strip().replace('"', "")


@flowsint_enricher
class OrganizationToDevicesShodan(_BaseShodanDeviceSearch):
    """[Shodan] Exposed hosts, switches/routers, cameras, web servers, and databases attributed to an organization (ParamsEnricher: query_override, max_pages, country, port, extra_query)."""

    InputType = Organization
    RELATIONSHIP = "HAS_EXPOSED_HOST"

    @classmethod
    def name(cls) -> str:
        return "organization_to_devices_shodan"

    @classmethod
    def category(cls) -> str:
        return "Organization"

    @classmethod
    def key(cls) -> str:
        return "name"

    def label_of(self, item: Organization) -> str:
        return _org_name(item)

    def base_query(self, item: Organization) -> str:
        org = _org_name(item)
        return f'org:"{org}"' if org else ""


InputType = OrganizationToDevicesShodan.InputType
OutputType = OrganizationToDevicesShodan.OutputType
