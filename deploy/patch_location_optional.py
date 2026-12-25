"""Make Location.city, Location.country, and Location.zip optional so Neo4j round-trips never crash.

GraphSerializer._clean_empty_values() strips empty strings before writing to Neo4j. When a GPS-only
or partial Location (e.g. from EXIF or Gemini Visual OSINT) is read back, upstream Location's
required city/country/zip fields raised Pydantic ValidationError (HTTP 500 on GET /graph).
Fails loudly (SystemExit — python -O safe) if upstream address.py drifts.
"""

import pathlib
import sys

OLD_FIELDS = '''    city: str = Field(..., description="City name", title="City")
    country: str = Field(..., description="Country name", title="Country")
    zip: str = Field(..., description="ZIP or postal code", title="ZIP/Postal Code")'''

NEW_FIELDS = '''    city: Optional[str] = Field(None, description="City name", title="City")
    country: Optional[str] = Field(None, description="Country name", title="Country")
    zip: Optional[str] = Field(None, description="ZIP or postal code", title="ZIP/Postal Code")'''

OLD_LABEL = '        self.nodeLabel = f"{self.address}, {self.city}, {self.country}"'
NEW_LABEL = '        self.nodeLabel = ", ".join(p for p in (self.address, self.city, self.country) if p) or self.address'


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"patch_location_optional.py: {message}")


def patch(root: pathlib.Path) -> None:
    p = root / "flowsint-types/src/flowsint_types/address.py"
    s = p.read_text()
    _require("city: Optional[str]" not in s, "already patched")
    _require(s.count(OLD_FIELDS) == 1, "upstream address.py fields changed")
    _require(s.count(OLD_LABEL) == 1, "upstream address.py compute_label changed")
    s = s.replace(OLD_FIELDS, NEW_FIELDS, 1).replace(OLD_LABEL, NEW_LABEL, 1)
    p.write_text(s)
    print("patched", p)


if __name__ == "__main__":
    patch(pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/app"))
