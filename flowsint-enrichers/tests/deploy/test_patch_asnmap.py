"""Tests for deploy/patch_asnmap.py — optional PDCP key, clear skip, tool-level guard.

All tool execution is mocked; no Docker daemon, binary or network is touched.
"""

import pytest

from flowsint_types.asn import ASN
from flowsint_types.cidr import CIDR
from flowsint_types.domain import Domain
from flowsint_types.ip import Ip
from flowsint_types.organization import Organization
from tests.deploy.helpers import copy_upstream, load_module, load_patch

TOOL_REL = "flowsint-enrichers/src/tools/network/asnmap.py"

# (module key, file, class, enricher name, one input, expected happy-path output)
CASES = [
    (
        "ip",
        "flowsint-enrichers/src/flowsint_enrichers/ip/to_asn.py",
        "IpToAsnEnricher",
        "ip_to_asn",
        Ip(address="192.0.2.1"),
        ASN(asn_str="AS64500"),
    ),
    (
        "domain",
        "flowsint-enrichers/src/flowsint_enrichers/domain/to_asn.py",
        "DomainToAsnEnricher",
        "domain_to_asn",
        Domain(domain="example.com"),
        ASN(asn_str="AS64500"),
    ),
    (
        "org",
        "flowsint-enrichers/src/flowsint_enrichers/organization/to_asn.py",
        "OrgToAsnEnricher",
        "org_to_asn",
        Organization(name="Example Org"),
        ASN(asn_str="AS64500"),
    ),
    (
        "asn",
        "flowsint-enrichers/src/flowsint_enrichers/asn/to_cidrs.py",
        "AsnToCidrsEnricher",
        "asn_to_cidrs",
        ASN(asn_str="AS64500"),
        CIDR(network="192.0.2.0/24"),
    ),
]

PAYLOAD = {
    "as_number": "AS64500",
    "as_name": "EXAMPLE-NET",
    "as_country": "US",
    "as_range": ["192.0.2.0/24"],
}

ALL_FILES = [c[1] for c in CASES] + [TOOL_REL]


def patched_enricher(tmp_path, case):
    _, rel, cls_name, _, _, _ = case
    root = copy_upstream(tmp_path, *ALL_FILES)
    load_patch("patch_asnmap").patch(root)
    mod = load_module(root, rel, f"e3_patched_{case[0]}_to_asn")
    return mod, getattr(mod, cls_name)


@pytest.mark.parametrize("case", CASES, ids=[c[0] for c in CASES])
def test_key_is_optional_after_patch(tmp_path, case):
    mod, cls = patched_enricher(tmp_path, case)
    schema = cls.get_params_schema()
    assert schema[0]["name"] == "PDCP_API_KEY"
    assert schema[0]["required"] is False
    assert cls.required_params() is False


@pytest.mark.asyncio
@pytest.mark.parametrize("case", CASES, ids=[c[0] for c in CASES])
async def test_scan_skips_with_clear_message_when_key_absent(
    tmp_path, monkeypatch, capsys, case
):
    mod, cls = patched_enricher(tmp_path, case)
    monkeypatch.delenv("PDCP_API_KEY", raising=False)

    class MustNotRun:
        def __init__(self):
            raise AssertionError("AsnmapTool must not run without a key")

    monkeypatch.setattr(mod, "AsnmapTool", MustNotRun)
    enricher = cls(sketch_id="s", scan_id="t")
    results = await enricher.scan([case[4]])

    assert results == []
    assert "PDCP_API_KEY is not set" in capsys.readouterr().out


@pytest.mark.asyncio
@pytest.mark.parametrize("case", CASES, ids=[c[0] for c in CASES])
async def test_scan_with_key_still_works(tmp_path, monkeypatch, case):
    mod, cls = patched_enricher(tmp_path, case)
    monkeypatch.setenv("PDCP_API_KEY", "dummy-test-key")
    calls = []

    class FakeAsnmapTool:
        def launch(self, item, type="domain", api_key=None):
            calls.append((item, type, api_key))
            return PAYLOAD

    monkeypatch.setattr(mod, "AsnmapTool", FakeAsnmapTool)
    enricher = cls(sketch_id="s", scan_id="t")
    results = await enricher.scan([case[4]])

    assert len(results) == 1
    expected = case[5]
    if isinstance(expected, ASN):
        assert results[0].number == 64500
        assert results[0].name == "EXAMPLE-NET"
    else:
        assert str(results[0].network) == str(expected.network)
    assert calls[0][2] == "dummy-test-key"


def patched_tool(tmp_path):
    root = copy_upstream(tmp_path, *ALL_FILES)
    load_patch("patch_asnmap").patch(root)
    return load_module(root, TOOL_REL, "tools.network.asnmap_e3")


def test_tool_raises_clear_error_without_key(tmp_path, monkeypatch):
    mod = patched_tool(tmp_path)
    monkeypatch.delenv("PDCP_API_KEY", raising=False)
    tool = mod.AsnmapTool.__new__(mod.AsnmapTool)  # skip the Docker daemon connection
    with pytest.raises(RuntimeError, match="PDCP_API_KEY"):
        tool.launch("example.com", type="domain")


def test_tool_falls_back_to_env_key(tmp_path, monkeypatch):
    mod = patched_tool(tmp_path)
    monkeypatch.setenv("PDCP_API_KEY", "dummy-test-key")
    seen = {}

    def fake_launch(
        self, command, volumes=None, timeout=30, environment=None, entrypoint=None
    ):
        seen["command"] = command
        seen["environment"] = environment
        return '{"as_number": "AS64500", "as_range": ["192.0.2.0/24"]}'

    monkeypatch.setattr(mod.DockerTool, "launch", fake_launch)
    tool = mod.AsnmapTool.__new__(mod.AsnmapTool)
    result = tool.launch("example.com", type="domain")

    assert seen["environment"] == {"PDCP_API_KEY": "dummy-test-key"}
    assert "-d example.com" in seen["command"]
    assert result["as_number"] == "AS64500"


def test_tool_validates_type_before_key(tmp_path, monkeypatch):
    mod = patched_tool(tmp_path)
    monkeypatch.delenv("PDCP_API_KEY", raising=False)
    tool = mod.AsnmapTool.__new__(mod.AsnmapTool)
    with pytest.raises(ValueError, match="Invalid type"):
        tool.launch("example.com", type="bogus")


def test_double_apply_fails_loudly(tmp_path):
    root = copy_upstream(tmp_path, *ALL_FILES)
    patch = load_patch("patch_asnmap").patch
    patch(root)
    with pytest.raises(SystemExit, match="already patched"):
        patch(root)


def test_changed_upstream_fails_loudly(tmp_path):
    root = copy_upstream(tmp_path, *ALL_FILES)
    p = root / CASES[0][1]
    p.write_text(
        p.read_text().replace(
            "The ProjectDiscovery Cloud Platform API key for asnmap.",
            "changed upstream",
        )
    )
    with pytest.raises(SystemExit, match="review this patch"):
        load_patch("patch_asnmap").patch(root)


def test_missing_asn_construction_fails_loudly(tmp_path):
    """The asn_str fix must never be silently skipped in a file expected to build ASN objects."""
    root = copy_upstream(tmp_path, *ALL_FILES)
    p = root / CASES[0][1]  # ip/to_asn.py builds ASN objects
    p.write_text(p.read_text().replace("asn = ASN(", "asn = make_asn("))
    with pytest.raises(SystemExit, match="expected ASN construction not found"):
        load_patch("patch_asnmap").patch(root)
