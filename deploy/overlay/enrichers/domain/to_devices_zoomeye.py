"""Domain -> exposed hosts and devices via ZoomEye host search (ParamsEnricher)."""

from flowsint_enrichers.device_search_base import _BaseZoomEyeDeviceSearch
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.domain import Domain


@flowsint_enricher
class DomainToDevicesZoomEye(_BaseZoomEyeDeviceSearch):
    """[ZoomEye] Exposed hosts, switches/routers, cameras, web servers, and databases matching a domain hostname (ParamsEnricher: query_override, max_pages, country, port, extra_query)."""

    InputType = Domain
    RELATIONSHIP = "HAS_EXPOSED_HOST"

    @classmethod
    def name(cls) -> str:
        return "domain_to_devices_zoomeye"

    @classmethod
    def category(cls) -> str:
        return "Domain"

    @classmethod
    def key(cls) -> str:
        return "domain"

    def label_of(self, item: Domain) -> str:
        return (item.domain or "").strip()

    def base_query(self, item: Domain) -> str:
        dom = (item.domain or "").strip().lower().replace('"', "")
        return f'hostname:"{dom}"' if dom else ""


InputType = DomainToDevicesZoomEye.InputType
OutputType = DomainToDevicesZoomEye.OutputType
