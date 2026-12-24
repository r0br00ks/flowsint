"""Bitcoin address lookups through a free Esplora explorer, all mocked against the documented payloads."""

import asyncio
from typing import Any, Dict, List

import pytest

from conftest import SilentLogger
from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.crypto.to_bitcoin import CryptoWalletToBitcoinTransactions, balance_of
from flowsint_types.wallet import CryptoWallet

WALLET = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"  # legacy address, well-known test wallet
COUNTERPARTY = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"  # a second well-known test address
ETH = "0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae"

ADDRESS_INFO: Dict[str, Any] = {
    "address": WALLET,
    "chain_stats": {"funded_txo_count": 3, "funded_txo_sum": 150000, "spent_txo_count": 1, "spent_txo_sum": 50000, "tx_count": 3},
    "mempool_stats": {"funded_txo_count": 0, "funded_txo_sum": 0, "spent_txo_count": 0, "spent_txo_sum": 0, "tx_count": 0},
}

INCOMING: Dict[str, Any] = {
    "txid": "a" * 64,
    "fee": 1000,
    "size": 223,
    "weight": 892,
    "status": {"confirmed": True, "block_height": 800000, "block_hash": "b" * 64, "block_time": 1700000000},
    "vin": [{"is_coinbase": False, "prevout": {"scriptpubkey_address": COUNTERPARTY, "value": 80000}}],
    "vout": [{"scriptpubkey_address": WALLET, "value": 70000}, {"scriptpubkey_address": COUNTERPARTY, "value": 9000}],
}

OUTGOING: Dict[str, Any] = {
    "txid": "c" * 64,
    "fee": 2000,
    "size": 222,
    "weight": 888,
    "status": {"confirmed": True, "block_height": 800001, "block_hash": "d" * 64, "block_time": 1700001000},
    "vin": [{"prevout": {"scriptpubkey_address": WALLET, "value": 50000}}],
    "vout": [{"scriptpubkey_address": COUNTERPARTY, "value": 40000}, {"scriptpubkey_address": WALLET, "value": 8000}],
}

TXS = [INCOMING, OUTGOING]


def _stub_get(monkeypatch: pytest.MonkeyPatch, info: Any, txs: Any) -> List[Dict[str, Any]]:
    """Answers the address endpoint with `info` and the txs endpoint with `txs`; records every call."""
    calls: List[Dict[str, Any]] = []

    async def _get_json(url: str, **kwargs: Any) -> Any:
        calls.append({"url": url, **kwargs})
        return txs if url.endswith("/txs") else info

    monkeypatch.setattr(oh, "get_json", _get_json)
    return calls


def _run(enricher: Any, items: List[Any]) -> List[Any]:
    results = asyncio.run(enricher.scan(items))
    return enricher.postprocess(results, items)


# --- metadata ---------------------------------------------------------------------------
def test_metadata() -> None:
    assert CryptoWalletToBitcoinTransactions.name() == "cryptowallet_to_bitcoin_transactions"
    assert CryptoWalletToBitcoinTransactions.category() == "CryptoWallet"
    assert CryptoWalletToBitcoinTransactions.key() == "address"
    assert CryptoWalletToBitcoinTransactions.input_schema()["type"] == "CryptoWallet"
    assert CryptoWalletToBitcoinTransactions.output_schema()["type"] == "CryptoWalletTransaction"
    assert CryptoWalletToBitcoinTransactions.RELATIONSHIP == "SENT_TRANSACTION"


def test_no_api_key_is_declared() -> None:
    assert not any(p["type"] == "vaultSecret" for p in CryptoWalletToBitcoinTransactions.get_params_schema())


# --- fetch ------------------------------------------------------------------------------
def test_the_address_and_transactions_are_fetched(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _stub_get(monkeypatch, ADDRESS_INFO, TXS)

    asyncio.run(make_enricher(CryptoWalletToBitcoinTransactions, {}).scan([CryptoWallet(address=WALLET)]))

    assert calls[0]["url"] == f"https://blockstream.info/api/address/{WALLET}"
    assert calls[1]["url"] == f"https://blockstream.info/api/address/{WALLET}/txs"


def test_an_ethereum_address_is_refused_before_any_request(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _stub_get(monkeypatch, ADDRESS_INFO, TXS)

    results = asyncio.run(make_enricher(CryptoWalletToBitcoinTransactions, {}).scan([CryptoWallet(address=ETH)]))

    assert results[0]["ok"] is False
    assert calls == []
    assert "Ethereum" in " ".join(str(message) for _level, _sketch, message in SilentLogger.calls)


def test_a_non_bitcoin_address_is_refused_before_any_request(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _stub_get(monkeypatch, ADDRESS_INFO, TXS)

    results = asyncio.run(make_enricher(CryptoWalletToBitcoinTransactions, {}).scan([CryptoWallet(address="not-an-address")]))

    assert results[0]["ok"] is False
    assert calls == []


def test_an_alternate_explorer_is_honoured(make_enricher: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _stub_get(monkeypatch, ADDRESS_INFO, TXS)

    asyncio.run(make_enricher(CryptoWalletToBitcoinTransactions, {"api_url": "https://mempool.space/api"}).scan([CryptoWallet(address=WALLET)]))

    assert calls[0]["url"].startswith("https://mempool.space/api/address/")


# --- balance ----------------------------------------------------------------------------
def test_balance_is_funded_minus_spent_in_sats_and_btc() -> None:
    b = balance_of(ADDRESS_INFO)

    assert b["balance_sats"] == 100000
    assert b["balance_btc"] == 0.001
    assert b["total_received_btc"] == 0.0015
    assert b["total_sent_btc"] == 0.0005
    assert b["tx_count"] == 3
    assert b["confirmed_tx_count"] == 3
    assert b["unconfirmed_tx_count"] == 0


# --- build ------------------------------------------------------------------------------
def test_transactions_become_nodes_between_wallet_and_counterparty(make_enricher: Any, monkeypatch: pytest.MonkeyPatch, graph: Any) -> None:
    _stub_get(monkeypatch, ADDRESS_INFO, TXS)

    txs = _run(make_enricher(CryptoWalletToBitcoinTransactions, {}), [CryptoWallet(address=WALLET)])

    assert [t.hash for t in txs] == ["a" * 64, "c" * 64]
    incoming, outgoing = txs
    assert incoming.source.address == COUNTERPARTY and incoming.target.address == WALLET
    assert incoming.direction == "in"
    assert incoming.value == 0.0007
    assert incoming.block_number == 800000
    assert incoming.confirmed is True
    assert outgoing.source.address == WALLET and outgoing.target.address == COUNTERPARTY
    assert outgoing.direction == "out"
    assert outgoing.value == 0.00042
    assert outgoing.is_coinbase is False


def test_postprocess_writes_the_wallet_balance_and_relationships(make_enricher: Any, monkeypatch: pytest.MonkeyPatch, graph: Any) -> None:
    _stub_get(monkeypatch, ADDRESS_INFO, TXS)

    _run(make_enricher(CryptoWalletToBitcoinTransactions, {}), [CryptoWallet(address=WALLET)])

    wallet_nodes = [n for n in graph.nodes if isinstance(n, CryptoWallet) and n.address == WALLET]
    assert wallet_nodes, "the wallet node with its balance was not written"
    assert wallet_nodes[0].balance_btc == 0.001
    assert wallet_nodes[0].chain == "bitcoin"
    rels = [label for _from, _to, label in graph.relationships]
    assert rels.count("SENT_TRANSACTION") == 2
    assert rels.count("RECEIVED_BY") == 2


def test_no_transactions_means_only_the_wallet_node(make_enricher: Any, monkeypatch: pytest.MonkeyPatch, graph: Any) -> None:
    _stub_get(monkeypatch, ADDRESS_INFO, [])

    out = _run(make_enricher(CryptoWalletToBitcoinTransactions, {}), [CryptoWallet(address=WALLET)])

    assert out == []
    assert graph.relationships == []
    assert any(isinstance(n, CryptoWallet) and n.balance_btc == 0.001 for n in graph.nodes)
