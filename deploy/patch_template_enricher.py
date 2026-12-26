"""Patch Flowsint's native YAML TemplateEnricher for safe, zero-rebuild UI plugins.

Fixes three upstream bugs in flowsint-core:
1. 1-to-many `is_array: true` fan-out: upstream `postprocess()` used `zip(input_data, results)`,
   silently dropping every output past `len(input_data)`. We track `(input_obj, output_obj)` pairs
   in `scan()` (while keeping `scan()`'s `List[Any]` return type) and iterate all pairs in `postprocess()`.
2. Hardcoded `"HAS_SOCIAL_ACCOUNT"` relationship: adds optional `output.relationship` on
   `TemplateOutput` and defaults to `HAS_<SNAKE_CASE_OUTPUT_TYPE>` (preserving `HAS_SOCIAL_ACCOUNT`
   for `SocialAccount`, while using `HAS_DOMAIN`, `HAS_IP`, `HAS_ORGANIZATION`, etc. for other types).
3. Single-field template variables: `_build_template_values()` now exposes all scalar input entity
   fields (e.g. `{{first_name}}`, `{{last_name}}`, `{{full_name}}`, `{{domain}}`) alongside the
   primary key, with vault secrets applied last so secrets cannot be shadowed.

Fails loudly (SystemExit — python -O safe) if upstream drifts.
"""

import pathlib
import sys

OLD_TYPES_OUTPUT = '''    array_path: Optional[str] = Field(
        default=None,
        description="Dot-notation path to array in response (e.g., 'data.results')",
    )'''

NEW_TYPES_OUTPUT = '''    array_path: Optional[str] = Field(
        default=None,
        description="Dot-notation path to array in response (e.g., 'data.results')",
    )
    relationship: Optional[str] = Field(
        default=None,
        description="Optional Neo4j relationship label (defaults to HAS_<OUTPUT_TYPE>)",
    )'''

OLD_INIT = '''        self._resolved_secrets: Dict[str, str] = {}
        self.raw_response: Dict[str, Any] | None = None'''

NEW_INIT = '''        self._resolved_secrets: Dict[str, str] = {}
        self._result_pairs: List[tuple[Any, Any]] = []
        self.raw_response: Dict[str, Any] | None = None'''

OLD_BUILD_VALUES = '''        # Add input key value
        key = self.template.input.key
        if hasattr(input_obj, key):
            values[key] = str(getattr(input_obj, key))

        # Add resolved secrets
        values.update(self._resolved_secrets)'''

NEW_BUILD_VALUES = '''        # Expose all non-empty scalar fields from the input entity (e.g. {{first_name}}, {{last_name}})
        if hasattr(input_obj, "model_dump"):
            for field_name, field_val in input_obj.model_dump().items():
                if field_val is not None and isinstance(field_val, (str, int, float, bool)):
                    values[field_name] = str(field_val)

        # Add input key value
        key = self.template.input.key
        if hasattr(input_obj, key):
            values[key] = str(getattr(input_obj, key))

        # Add resolved secrets last so input fields can never shadow secrets
        values.update(self._resolved_secrets)'''

OLD_SCAN_LOOP = '''        results: List[Any] = []

        async with httpx.AsyncClient() as client:
            for input_obj in values:
                try:
                    item_results = await self._process_single_input(client, input_obj)
                    results.extend(item_results)'''

NEW_SCAN_LOOP = '''        results: List[Any] = []
        self._result_pairs = []

        async with httpx.AsyncClient() as client:
            for input_obj in values:
                try:
                    item_results = await self._process_single_input(client, input_obj)
                    results.extend(item_results)
                    for out_item in item_results:
                        self._result_pairs.append((input_obj, out_item))'''

OLD_POSTPROCESS = '''    def postprocess(
        self, results: List[Any], input_data: Optional[List[Any]] = None
    ) -> List[Any]:
        """Log results and return them."""
        input_data = input_data or []
        for input, output in zip(input_data, results):
            self.create_node(input)
            self.create_node(output)
            self.create_relationship(input, output, "HAS_SOCIAL_ACCOUNT")
            self.log_graph_message(
                f"[{self.template.name.upper()}] {input.nodeLabel} -> {output.nodeLabel}"
            )
        return results'''

NEW_POSTPROCESS = '''    def postprocess(
        self, results: List[Any], input_data: Optional[List[Any]] = None
    ) -> List[Any]:
        """Create nodes and relationships for all 1-to-1 and 1-to-many outputs."""
        input_data = input_data or []
        if self._result_pairs:
            pairs = self._result_pairs
        elif len(input_data) == 1 and len(results) > 1:
            pairs = [(input_data[0], output) for output in results]
        else:
            pairs = list(zip(input_data, results))

        rel = getattr(self.template.output, "relationship", None)
        if not rel:
            out_type = (self.template.output.type or "RELATED").strip()
            snake = "".join(
                ("_" + ch if ch.isupper() and idx > 0 and not out_type[idx - 1].isupper() else ch)
                for idx, ch in enumerate(out_type)
            ).upper()
            rel = f"HAS_{snake}"

        for input_item, output in pairs:
            self.create_node(input_item)
            self.create_node(output)
            self.create_relationship(input_item, output, rel)
            self.log_graph_message(
                f"[{self.template.name.upper()}] {getattr(input_item, 'nodeLabel', input_item)} -> {getattr(output, 'nodeLabel', output)}"
            )
        return results'''


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"patch_template_enricher.py: {message}")


def patch(root: pathlib.Path) -> None:
    types_path = root / "flowsint-core/src/flowsint_core/templates/types.py"
    ts = types_path.read_text()
    _require("relationship: Optional[str]" not in ts, "types.py already patched")
    _require(ts.count(OLD_TYPES_OUTPUT) == 1, "upstream templates/types.py TemplateOutput changed")
    types_path.write_text(ts.replace(OLD_TYPES_OUTPUT, NEW_TYPES_OUTPUT, 1))
    print("patched", types_path)

    enr_path = root / "flowsint-core/src/flowsint_core/core/template_enricher.py"
    es = enr_path.read_text()
    _require("_result_pairs" not in es, "template_enricher.py already patched")
    _require(es.count(OLD_INIT) == 1, "upstream template_enricher.py __init__ changed")
    _require(es.count(OLD_BUILD_VALUES) == 1, "upstream template_enricher.py _build_template_values changed")
    _require(es.count(OLD_SCAN_LOOP) == 1, "upstream template_enricher.py scan changed")
    _require(es.count(OLD_POSTPROCESS) == 1, "upstream template_enricher.py postprocess changed")
    es = (
        es.replace(OLD_INIT, NEW_INIT, 1)
        .replace(OLD_BUILD_VALUES, NEW_BUILD_VALUES, 1)
        .replace(OLD_SCAN_LOOP, NEW_SCAN_LOOP, 1)
        .replace(OLD_POSTPROCESS, NEW_POSTPROCESS, 1)
    )
    enr_path.write_text(es)
    print("patched", enr_path)


if __name__ == "__main__":
    patch(pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/app"))
