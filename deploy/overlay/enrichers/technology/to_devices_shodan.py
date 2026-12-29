"""Technology -> exposed hosts and devices via Shodan host search (ParamsEnricher)."""

from flowsint_enrichers.device_search_base import _BaseShodanDeviceSearch
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.technology import Technology


@flowsint_enricher
class TechnologyToDevicesShodan(_BaseShodanDeviceSearch):
    """[Shodan] Public hosts, switches/routers, cameras, web servers, and databases running a technology/version (ParamsEnricher: query_override, max_pages, country, port, extra_query)."""

    InputType = Technology
    RELATIONSHIP = "EXPOSED_ON"

    @classmethod
    def name(cls) -> str:
        return "technology_to_devices_shodan"

    @classmethod
    def category(cls) -> str:
        return "Technology"

    @classmethod
    def key(cls) -> str:
        return "name"

    def label_of(self, item: Technology) -> str:
        return f"{item.name} {item.version}".strip() if item.version else (item.name or "")

    def base_query(self, item: Technology) -> str:
        name = str(item.name or "").strip().replace('"', "")
        ver = str(item.version or "").strip().replace('"', "")
        if not name:
            return ""
        return f'product:"{name}" "{ver}"' if ver else f'product:"{name}"'


InputType = TechnologyToDevicesShodan.InputType
OutputType = TechnologyToDevicesShodan.OutputType
