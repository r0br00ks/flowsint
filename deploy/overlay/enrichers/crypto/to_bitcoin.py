"""Bitcoin address lookups through a free Esplora explorer (blockstream.info by default, mempool.space compatible).

Esplora needs no key (https://github.com/Blockstream/esplora/blob/master/API.md):
  GET /address/:address      -> {address, chain_stats, mempool_stats}   amounts in satoshis
  GET /address/:address/txs  -> newest first, up to 50 mempool plus the 25 latest confirmed transactions
Only Bitcoin addresses are accepted: an Ethereum address is refused before any request is made, so run
cryptowallet_to_transactions for those. The balance lands on the wallet node, the transactions become nodes
between the wallet and its counterparties.
"""

import re
from typing import Any, Dict, List, Optional, Tuple

from flowsint_enrichers import osint_http as oh
from flowsint_enrichers.osint_base import FetchEnricher
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.wallet import CryptoWallet, CryptoWalletTransaction

SATS = 100_000_000
# Permissive on purpose: the explorer is the authority on what is a valid address, this only keeps obvious
# non-Bitcoin addresses from being sent to it.
BTC_ADDRESS = re.compile(r"^(bc1[a-zA-HJ-NP-Z0-9]{11,87}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$")
ETH_ADDRESS = re.compile(r"^0x[a-fA-F0-9]{40}$")
# The public explorers ask for polite use and publish no number; one call a second keeps a batch well inside it.
LIMIT = oh.RateLimiter(1.0)

PARAMS = [
    {
        "name": "max_transactions",
        "type": "string",
        "description": "Add at most this many transactions (newest first). The explorer returns at most 75.",
        "required": False,
        "default": "25",
    },
    {
        "name": "api_url",
        "type": "url",
        "description": "Esplora API base URL. https://mempool.space/api serves the same endpoints.",
        "required": False,
        "default": "https://blockstream.info/api",
    },
]


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _num(source: Dict[str, Any], key: str) -> int:
    value = source.get(key)
    return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0


def _ins(tx: Dict[str, Any]) -> List[Tuple[str, int]]:
    """(address, satoshis) of every input whose previous output is known; coinbase inputs have none."""
    out: List[Tuple[str, int]] = []
    for vin in tx.get("vin") or []:
        prevout = _dict(_dict(vin).get("prevout"))
        address = prevout.get("scriptpubkey_address")
        if address:
            out.append((str(address), _num(prevout, "value")))
    return out


def _outs(tx: Dict[str, Any]) -> List[Tuple[str, int]]:
    """(address, satoshis) of every output that pays a plain address."""
    out: List[Tuple[str, int]] = []
    for vout in tx.get("vout") or []:
        entry = _dict(vout)
        address = entry.get("scriptpubkey_address")
        if address:
            out.append((str(address), _num(entry, "value")))
    return out


def _is_coinbase(tx: Dict[str, Any]) -> bool:
    return any(_dict(vin).get("is_coinbase") for vin in tx.get("vin") or [])


def balance_of(info: Dict[str, Any]) -> Dict[str, Any]:
    """Confirmed plus unconfirmed balance of an address, in satoshis and BTC."""
    chain, pool = _dict(info.get("chain_stats")), _dict(info.get("mempool_stats"))
    funded = _num(chain, "funded_txo_sum") + _num(pool, "funded_txo_sum")
    spent = _num(chain, "spent_txo_sum") + _num(pool, "spent_txo_sum")
    return {
        "balance_sats": funded - spent,
        "balance_btc": round((funded - spent) / SATS, 8),
        "total_received_btc": round(funded / SATS, 8),
        "total_sent_btc": round(spent / SATS, 8),
        "tx_count": _num(chain, "tx_count") + _num(pool, "tx_count"),
        "confirmed_tx_count": _num(chain, "tx_count"),
        "unconfirmed_tx_count": _num(pool, "tx_count"),
    }


def transaction_of(wallet: str, tx: Dict[str, Any], explorer: str) -> Optional[CryptoWalletTransaction]:
    """One Esplora transaction as seen from `wallet`: who sent, who received, and how much moved.

    `value` is the net movement for this wallet, so an incoming payment is the amount received and an outgoing
    one the amount sent; a transaction that only moves coins between the wallet's own outputs is 0.
    """
    txid = str(tx.get("txid") or "").strip()
    if not txid:
        return None
    status = _dict(tx.get("status"))
    ins, outs = _ins(tx), _outs(tx)
    received = sum(v for a, v in outs if a == wallet)
    sent = sum(v for a, v in ins if a == wallet)
    net = received - sent
    external_in = [a for a, _ in ins if a != wallet]
    external_out = [a for a, _ in outs if a != wallet]
    counterparty_in = external_in[0] if external_in else wallet
    counterparty_out = external_out[0] if external_out else wallet
    if net > 0:
        source, target, direction = counterparty_in, wallet, "in"
    elif net < 0:
        source, target, direction = wallet, counterparty_out, "out"
    else:
        source, target, direction = wallet, counterparty_out, "self"
    block_time, block_height = status.get("block_time"), status.get("block_height")
    return CryptoWalletTransaction(
        source=CryptoWallet(address=source),
        target=CryptoWallet(address=target),
        hash=txid,
        value=round(abs(net) / SATS, 8),
        timestamp=str(block_time) if block_time else None,
        block_number=block_height if isinstance(block_height, int) else None,
        block_hash=status.get("block_hash"),
        # CryptoWalletTransaction allows extra properties; these are what Esplora reports.
        direction=direction,
        received_btc=round(received / SATS, 8),
        sent_btc=round(sent / SATS, 8),
        fee_sats=_num(tx, "fee"),
        size=_num(tx, "size"),
        weight=_num(tx, "weight"),
        confirmed=bool(status.get("confirmed")),
        is_coinbase=_is_coinbase(tx),
        chain="bitcoin",
        explorer=explorer,
    )


@flowsint_enricher
class CryptoWalletToBitcoinTransactions(FetchEnricher):
    """[Blockstream Esplora] Balance and transactions of a Bitcoin address from a free explorer (blockstream.info, or mempool.space through api_url). No key needed. Reads the public ledger only: nothing is sent to the address. Sibling of cryptowallet_to_transactions, which does the same for Ethereum."""

    InputType = CryptoWallet
    OutputType = CryptoWalletTransaction
    RELATIONSHIP = "SENT_TRANSACTION"
    SOURCE = "Blockstream Esplora"

    @classmethod
    def name(cls) -> str:
        return "cryptowallet_to_bitcoin_transactions"

    @classmethod
    def category(cls) -> str:
        return "CryptoWallet"

    @classmethod
    def key(cls) -> str:
        return "address"

    @classmethod
    def icon(cls) -> str | None:
        return "cryptowallet"

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return list(PARAMS)

    def base_url(self) -> str:
        return str(self.params.get("api_url") or "https://blockstream.info/api").rstrip("/")

    def label_of(self, item) -> str:
        return item.address

    async def fetch(self, item) -> Dict[str, Any]:
        address = item.address.strip()
        if ETH_ADDRESS.match(address):
            raise oh.SourceError(f"{address} is an Ethereum address: use cryptowallet_to_transactions for it")
        if not BTC_ADDRESS.match(address):
            raise oh.SourceError(f"{address} does not look like a Bitcoin address, so no request was made")
        base = self.base_url()
        await LIMIT.wait()
        info = await oh.get_json(f"{base}/address/{address}", timeout=20.0)
        await LIMIT.wait()
        txs = await oh.get_json(f"{base}/address/{address}/txs", timeout=30.0)
        if not isinstance(info, dict) or not isinstance(txs, list):
            raise oh.SourceError(f"{base} answered something that is not an Esplora address response")
        return {"info": info, "txs": txs, "base": base}

    def build(self, item, data: Dict[str, Any]) -> List[CryptoWalletTransaction]:
        cap = max(1, int(float(self.params.get("max_transactions") or 25)))
        wallet, explorer = item.address.strip(), str(data.get("base") or "")
        out: List[CryptoWalletTransaction] = []
        seen: set = set()
        for tx in data.get("txs") or []:
            if not isinstance(tx, dict):
                continue
            try:
                made = transaction_of(wallet, tx, explorer)
            except Exception:
                continue  # a transaction the type refuses is dropped; the rest of the batch goes on
            if made is None or made.hash in seen:
                continue
            seen.add(made.hash)
            out.append(made)
            if len(out) >= cap:
                break
        return out

    def postprocess(self, results: List[Dict[str, Any]], input_data: Optional[List[Any]] = None) -> List[Any]:
        output: List[Any] = []
        for r in results:
            if not r["ok"]:
                continue
            wallet, data = r["item"], r["data"]
            balance = balance_of(_dict(data.get("info")))
            explorer = str(data.get("base") or "")
            # The wallet node keeps the balance; its properties are merged, so earlier data on the node survives.
            self.create_node(CryptoWallet(address=wallet.address, chain="bitcoin", explorer=explorer, **balance))
            txs = self.build(wallet, data)
            for tx in txs:
                self.create_node(tx.source)
                self.create_node(tx.target)
                self.create_node(tx)
                self.create_relationship(tx.source, tx, "SENT_TRANSACTION")
                self.create_relationship(tx, tx.target, "RECEIVED_BY")
                output.append(tx)
            self.log_graph_message(f"{wallet.address}: {balance['balance_btc']} BTC over {balance['tx_count']} transaction(s); {len(txs)} added from {explorer}.")
        return output


InputType = CryptoWalletToBitcoinTransactions.InputType
OutputType = CryptoWalletToBitcoinTransactions.OutputType
