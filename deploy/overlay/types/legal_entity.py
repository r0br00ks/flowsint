from typing import List, Optional, Self

from pydantic import Field, model_validator

from .flowsint_base import FlowsintType
from .registry import flowsint_type


@flowsint_type
class LegalEntity(FlowsintType):
    """A legal entity registered in the Global LEI Index (GLEIF).

    Flowsint's own Organization type is keyed on the name, so two companies that share a name would merge into
    one node. An LEI record is keyed on the LEI code, which identifies exactly one legal entity worldwide.
    """

    lei: str = Field(
        ...,
        description="20-character Legal Entity Identifier, e.g. 529900W18LQJJN6SJ336",
        title="LEI",
        json_schema_extra={"primary": True},
    )
    legal_name: Optional[str] = Field(None, description="Registered legal name", title="Legal name")
    other_names: Optional[List[str]] = Field(None, description="Former or other registered names", title="Other names")
    jurisdiction: Optional[str] = Field(None, description="Country of legal jurisdiction (ISO 3166-1)", title="Jurisdiction")
    legal_form: Optional[str] = Field(None, description="Entity legal form code (ISO 20275) or its description", title="Legal form")
    entity_status: Optional[str] = Field(None, description="Entity status, e.g. ACTIVE or INACTIVE", title="Entity status")
    registration_status: Optional[str] = Field(None, description="LEI registration status, e.g. ISSUED, LAPSED or RETIRED", title="Registration status")
    registered_as: Optional[str] = Field(None, description="Number the entity is registered under in its register", title="Registered as")
    registration_authority: Optional[str] = Field(None, description="Register that validated the entity", title="Registration authority")
    country: Optional[str] = Field(None, description="Country of the legal address", title="Country")
    legal_address: Optional[str] = Field(None, description="Legal address on record", title="Legal address")
    headquarters_address: Optional[str] = Field(None, description="Headquarters address on record", title="Headquarters address")
    initial_registration_date: Optional[str] = Field(None, description="When the LEI was first issued", title="First registered")
    last_update_date: Optional[str] = Field(None, description="When the record was last updated", title="Last updated")
    next_renewal_date: Optional[str] = Field(None, description="When the LEI has to be renewed", title="Next renewal")
    managing_lou: Optional[str] = Field(None, description="LEI of the issuer that manages this record", title="Managing LOU")
    source: Optional[str] = Field(None, description="System the record came from", title="Source")
    url: Optional[str] = Field(None, description="Link to the record in the source system", title="URL")

    @model_validator(mode="after")
    def compute_label(self) -> Self:
        # The label must be the LEI alone: the graph MERGEs on nodeLabel, and legal_name changes over
        # the life of a record (renames, rebrands), so embedding it would create a second node for the
        # same entity. The name stays on the node as a property.
        self.nodeLabel = self.lei
        return self
