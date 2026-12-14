# Sealed-Bid Auctions on a Mini Blockchain

A single-node blockchain prototype for sealed-bid auctions using a **commit-reveal** scheme. Built with Python and Streamlit for educational purposes.

## How it works

1. **Commit:** A bidder submits only `SHA256(auction_id || address || bid || salt)`. The bid amount stays hidden.
2. **Reveal:** When the bidding period ends, the bidder's browser tab automatically reveals the bid and salt. The chain checks that they match the commitment.
3. **Close:** The highest valid bid wins. On a tie, the earlier commitment wins. Bids that were never revealed are eliminated.

Every transaction is signed with ECDSA (SECP256k1). Each one is mined into its own block (Proof-of-Work, difficulty `000`) and stored in `ledger.json`.

## Setup

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/streamlit run app.py
```

Open http://localhost:8501. Use a separate browser tab for each user; each tab keeps its own wallet.

**Audit mode:** Open `http://localhost:8501/?audit=1`. The chain explorer then also shows Merkle roots and a tamper test that demonstrates how modifying an old block breaks the chain.

## Tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```

## Project structure

| File | Purpose |
|---|---|
| `crypto_utils.py` | SHA-256, salts, commitment hash, Merkle root |
| `wallet.py` | Key generation, address derivation, signing |
| `blockchain.py` | Blocks, Proof-of-Work, chain validation, ledger storage |
| `auction.py` | Auction state machine and bidding rules |
| `app.py` | Streamlit interface |
| `tests/test_core.py` | Unit tests |

