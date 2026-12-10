"""Unit tests for entities_in_properties: text harvesting and node creation."""

import asyncio
from unittest.mock import MagicMock, call

import pytest

from flowsint_enrichers.domain import to_entities_in_properties as eip
from flowsint_types.domain import Domain
from flowsint_types.email import Email
from flowsint_types.ip import Ip
from flowsint_types.website import Website

ETH = "0x52908400098527886E0F7030069857D2E4169EE7"


def enricher(**params):
    return eip.EntitiesInProperties(
        sketch_id="sketch-1",
        scan_id="scan-1",
        graph_service=MagicMock(),
        params=params,
    )


def test_texts_reads_nested_strings_and_skips_bookkeeping_keys():
    value = {
        "raw": "alpha",
        "whois": {"registrant": "beta", "nodeLabel": "skip-me"},
        "list": ["gamma", 7, None],
        "sketch_id": "skip-me-too",
    }

    assert eip._texts(value) == ["alpha", "beta", "gamma"]


def test_extract_finds_every_entity_kind_once():
    text = (
        "Contact sales@acme.org or https://portal.acme.net/login. "
        "IPv4 8.8.8.8 and private 192.168.1.5. "
        f"Wallet {ETH}. Asset bundle.js"
    )

    found = eip.extract(text)

    assert found["emails"] == ["sales@acme.org"]
    assert found["urls"] == ["https://portal.acme.net/login"]
    assert found["ips"] == ["8.8.8.8"]
    assert found["wallets"] == [ETH]
    assert "portal.acme.net" in found["domains"]
    assert "acme.org" in found["domains"]
    assert "bundle.js" not in found["domains"]
    assert "8.8.8.8" not in found["domains"]


def test_extract_deduplicates_repeated_values():
    found = eip.extract("a@acme.org and a@acme.org again")

    assert found["emails"] == ["a@acme.org"]
    assert found["domains"].count("acme.org") == 1


def test_type_name_of_recognises_a_domain_shaped_dict():
    assert eip._type_name_of({"domain": "acme.org", "root": True}) == "Domain"
    assert eip._type_name_of({"unrecognised": "value"}) is None


def test_preprocess_keeps_only_dict_items():
    enr = enricher()

    assert enr.preprocess([{"a": 1}, "text", 3]) == [{"a": 1}]


def test_scan_joins_all_node_text_before_extracting():
    enr = enricher()
    data = [{"nodeType": "whois", "nodeLabel": "acme.org", "raw": "mail a@acme.org"}]

    results = asyncio.run(enr.scan(data))

    assert results[0]["item"] is data[0]
    assert results[0]["found"]["emails"] == ["a@acme.org"]


def test_postprocess_creates_typed_nodes_and_relationships():
    enr = enricher()
    graph = enr.graph_service
    item = {"nodeType": "whois", "nodeLabel": "acme.org", "raw": "mail a@acme.org"}
    results = [{"item": item, "found": eip.extract("mail a@acme.org")}]

    out = enr.postprocess(results)

    assert len(out) == 1 and isinstance(out[0], Email)
    graph.create_node_from_flowsint_type.assert_called_once()
    graph.create_relationship.assert_called_once()
    _, kwargs = graph.create_relationship.call_args
    assert kwargs["rel_label"] == "MENTIONS_EMAIL"
    assert kwargs["from_obj"].nodeLabel == "acme.org"


def test_postprocess_honours_the_max_results_cap():
    enr = enricher(max_results="2")
    graph = enr.graph_service
    item = {"nodeType": "note", "nodeLabel": "note-1"}
    text = "a@acme.org b@acme.org c@acme.org"
    results = [{"item": item, "found": eip.extract(text)}]

    out = enr.postprocess(results)

    assert len(out) == 2
    assert graph.create_node_from_flowsint_type.call_count == 2


def test_postprocess_skips_a_value_equal_to_the_node_label():
    enr = enricher()
    item = {"nodeType": "email", "nodeLabel": "a@acme.org", "email": "a@acme.org"}
    found = {"emails": ["a@acme.org"], "urls": [], "ips": [], "wallets": [], "domains": []}
    results = [{"item": item, "found": found}]

    assert enr.postprocess(results) == []
    enr.graph_service.create_node_from_flowsint_type.assert_not_called()


def test_postprocess_without_a_known_type_adds_nodes_but_no_relationship():
    enr = enricher()
    item = {"nodeLabel": "mystery", "raw": "a@acme.org"}
    results = [{"item": item, "found": eip.extract("a@acme.org")}]

    out = enr.postprocess(results)

    # The email plus the address's own domain are both new nodes.
    assert len(out) == 2
    enr.graph_service.create_node_from_flowsint_type.assert_has_calls(
        [call(node_obj=obj) for obj in out]
    )
    enr.graph_service.create_relationship.assert_not_called()


def test_postprocess_builds_website_ip_and_domain_nodes():
    enr = enricher()
    item = {"nodeType": "note", "nodeLabel": "note-1"}
    text = "see https://portal.acme.net/ and 8.8.8.8 and acme.org"
    results = [{"item": item, "found": eip.extract(text)}]

    out = enr.postprocess(results)

    assert any(isinstance(o, Website) for o in out)
    assert any(isinstance(o, Ip) for o in out)
    assert any(isinstance(o, Domain) for o in out)


@pytest.mark.parametrize(
    "value,cls",
    [("a@acme.org", Email), ("8.8.8.8", Ip), ("acme.org", Domain)],
)
def test_extracted_values_are_valid_for_their_types(value, cls):
    if cls is Email:
        assert cls(email=value).email == value
    elif cls is Ip:
        assert cls(address=value).address == value
    else:
        assert cls(domain=value).domain == value
