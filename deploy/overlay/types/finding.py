"""A vulnerability finding, keyed on a stable ``finding_id``.

.. note:: label migration (read before deploying over existing data)

    Findings created before this module switched ``nodeLabel`` to the ``finding_id`` are stored under
    the old ``"[Severity] title"`` label. The graph MERGEs on ``nodeLabel``, so those old-label nodes
    will **not** merge with new id-label nodes for the same finding: the first re-run after deploy
    creates one duplicate per existing finding and leaves the old node in place (one-time only, since
    every subsequent run merges on the stable id).

    A one-time manual cleanup, run by an operator against the Neo4j database, relabels the old nodes
    to their stable id (already stored as the ``nodeProperties.finding_id`` property) so they merge again:

    .. code-block:: cypher

        MATCH (n:finding)
        WHERE n.`nodeProperties.finding_id` IS NOT NULL AND n.nodeLabel <> n.`nodeProperties.finding_id`
        SET n.nodeLabel = n.`nodeProperties.finding_id`

    This module does **not** run that cleanup itself.
"""

from typing import Optional, Self

from pydantic import Field, model_validator

from .flowsint_base import FlowsintType
from .registry import flowsint_type


@flowsint_type
class Finding(FlowsintType):
    """A vulnerability finding recorded in a tracking system such as DefectDojo."""

    finding_id: str = Field(
        ...,
        description="Unique id of the finding, prefixed with its source (e.g. dojo-1915)",
        title="Finding ID",
        json_schema_extra={"primary": True},
    )
    title: Optional[str] = Field(None, description="Finding title", title="Title")
    severity: Optional[str] = Field(None, description="Severity (Critical, High, Medium, Low, Info)", title="Severity")
    status: Optional[str] = Field(None, description="Status such as Active or Mitigated", title="Status")
    cve: Optional[str] = Field(None, description="Related CVE id, if any", title="CVE")
    component: Optional[str] = Field(None, description="Affected package or component", title="Component")
    component_version: Optional[str] = Field(None, description="Version of the affected component", title="Component version")
    date: Optional[str] = Field(None, description="Date the finding was recorded", title="Date")
    url: Optional[str] = Field(None, description="Link to the finding in its source system", title="URL")
    source: Optional[str] = Field(None, description="System the finding came from", title="Source")

    @model_validator(mode="after")
    def compute_label(self) -> Self:
        # The label must be the stable finding_id: the graph MERGEs on nodeLabel, and a finding's
        # severity, status and title all change over its life (re-triaging, a URLhaus URL going
        # offline, a takedown). Embedding them would create a new node for the same finding on every
        # re-run. Severity/title/status stay on the node as properties.
        self.nodeLabel = self.finding_id
        return self
