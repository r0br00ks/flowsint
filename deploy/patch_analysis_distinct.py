"""Fix GET /api/analyses 500 error in Postgres caused by SELECT DISTINCT on a JSON column.

AnalysisRepository.get_accessible_by_user queries Analysis without any join and calls .distinct(),
which fails in PostgreSQL with ``could not identify an equality operator for type json`` because
Analysis.content is JSON (not JSONB). Removing .distinct() is safe because Analysis.id is the
primary key and there is no join. Fails the build loudly (SystemExit — python -O safe) on drift.
"""
import pathlib
import sys

ANCHOR = """        return (
            self._db.query(Analysis)
            .filter(Analysis.investigation_id.in_(inv_ids))
            .distinct()
            .all()
        )
"""
REPLACEMENT = """        return (
            self._db.query(Analysis)
            .filter(Analysis.investigation_id.in_(inv_ids))
            .all()
        )
"""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"patch_analysis_distinct.py: {message}")


def patch(root: pathlib.Path) -> None:
    p = root / "flowsint-core/src/flowsint_core/core/repositories/analysis_repository.py"
    s = p.read_text()
    if ANCHOR not in s:
        if REPLACEMENT in s:
            raise SystemExit("patch_analysis_distinct.py: already patched")
        raise SystemExit("patch_analysis_distinct.py: upstream analysis_repository.py changed; review this patch")
    _require(s.count(ANCHOR) == 1, "unexpected multiple anchors in analysis_repository.py")
    p.write_text(s.replace(ANCHOR, REPLACEMENT, 1))
    print("patched", p)


if __name__ == "__main__":
    patch(pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/app"))
