"""An image or photograph entity for Visual / Media OSINT (EXIF, GPS, Gemini Geolocation, Reverse Search)."""

from typing import Optional, Self

from pydantic import Field, model_validator

from .flowsint_base import FlowsintType
from .registry import flowsint_type


@flowsint_type
class Image(FlowsintType):
    """An image or photo URL for metadata extraction, visual geolocation, and reverse image pivoting."""

    url: str = Field(
        ...,
        description="Direct URL of the image (e.g. https://example.com/photo.jpg)",
        title="Image URL",
        json_schema_extra={"primary": True},
    )
    title: Optional[str] = Field(None, description="Short title or caption", title="Title")
    sha256: Optional[str] = Field(None, description="SHA-256 hash of the image bytes", title="SHA-256")
    camera: Optional[str] = Field(None, description="Camera or phone make/model from EXIF", title="Camera")
    captured_at: Optional[str] = Field(None, description="Original capture timestamp from EXIF", title="Captured At")
    notes: Optional[str] = Field(None, description="Analyst notes", title="Notes")
    source: Optional[str] = Field(None, description="Where the image came from", title="Source")

    @model_validator(mode="after")
    def compute_label(self) -> Self:
        self.nodeLabel = self.url
        return self
