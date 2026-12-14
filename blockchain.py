"""Blok, Blokzincir, anında otomatik PoW madenciliği, zincir doğrulama ve ledger.json kalıcılığı.

Bu modül özel anahtar (sk) GÖRMEZ: her işlemi yalnızca pk, adres ve imza ile doğrular.
"""

import copy
import json
import os
import threading
import time

from crypto_utils import canonical_json, merkle_leaf, merkle_root, sha256_hex, transaction_hash
from wallet import address_from_public_key, verify_signature

DIFFICULTY = 3
TX_FIELDS = {"tx_id", "type", "auction_id", "sender_address", "public_key",
             "payload", "timestamp", "signature"}


class Block:
    def __init__(self, index, timestamp, previous_hash, transactions, nonce=0,
                 merkle_root_value=None, hash_value=None):
        self.index = index
        self.timestamp = timestamp
        self.previous_hash = previous_hash
        self.transactions = transactions
        self.merkle_root = merkle_root_value or self.compute_merkle_root()
        self.nonce = nonce
        self.hash = hash_value or self.compute_hash()

    def compute_merkle_root(self) -> str:
        """İşlemlerden Merkle kökünü yeniden hesaplar."""
        return merkle_root([merkle_leaf(tx) for tx in self.transactions])

    def compute_hash(self) -> str:
        """Blok özeti YALNIZCA başlık alanlarından hesaplanır.
        İşlemler başlığa merkle_root üzerinden bağlıdır."""
        header = {
            "index": self.index,
            "timestamp": self.timestamp,
            "previous_hash": self.previous_hash,
            "merkle_root": self.merkle_root,
            "nonce": self.nonce,
        }
        return sha256_hex(canonical_json(header))

    def mine(self, difficulty: int = DIFFICULTY) -> None:
        """Proof-of-Work: özet '000' ile başlayana kadar nonce artırılır."""
        prefix = "0" * difficulty
        self.nonce = 0
        self.hash = self.compute_hash()
        while not self.hash.startswith(prefix):
            self.nonce += 1
            self.hash = self.compute_hash()

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "previous_hash": self.previous_hash,
            "merkle_root": self.merkle_root,
            "nonce": self.nonce,
            "hash": self.hash,
            "transactions": self.transactions,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Block":
        return cls(data["index"], data["timestamp"], data["previous_hash"], data["transactions"],
                   data["nonce"], data["merkle_root"], data["hash"])


def verify_transaction(tx: dict) -> tuple:
    """İmza katmanı doğrulaması: alanlar, pk -> adres eşleşmesi, tx_id ve ECDSA imzası."""
    if not isinstance(tx, dict) or set(tx.keys()) != TX_FIELDS:
        return False, "İşlem zarfı eksik veya fazla alan içeriyor."
    if not isinstance(tx["payload"], dict):
        return False, "İşlem payload'ı sözlük olmalı."
    try:
        derived_address = address_from_public_key(tx["public_key"])
    except ValueError:
        return False, "Geçersiz açık anahtar."
    if derived_address != tx["sender_address"]:
        return False, "Açık anahtar gönderen adresiyle eşleşmiyor."
    if transaction_hash(tx) != tx["tx_id"]:
        return False, "tx_id işlem içeriğiyle uyuşmuyor (işlem değiştirilmiş)."
    if not verify_signature(tx["public_key"], tx["tx_id"], tx["signature"]):
        return False, "ECDSA imzası geçersiz."
    return True, "İmza geçerli."


def validate_blocks(blocks: list, difficulty: int = DIFFICULTY) -> list:
    """Her blok için ayrı rapor üretir: Merkle kökü, blok özeti, PoW, önceki blok bağı ve imzalar.
    Denetim modundaki Müdahale Testi aynı fonksiyonu kopyalanmış zincir üzerinde çalıştırır."""
    reports = []
    for i, block in enumerate(blocks):
        errors = []
        recomputed_merkle = block.compute_merkle_root()
        if recomputed_merkle != block.merkle_root:
            errors.append("Merkle kökü uyuşmuyor")
        recomputed_hash = block.compute_hash()
        if recomputed_hash != block.hash:
            errors.append("Blok özeti uyuşmuyor")
        if not block.hash.startswith("0" * difficulty):
            errors.append("PoW zorluğu sağlanmıyor")
        if i == 0:
            if block.previous_hash != "0" * 64:
                errors.append("Genesis bloğunun önceki özeti hatalı")
        elif block.previous_hash != blocks[i - 1].hash:
            errors.append("Önceki blok bağı kırık (previous_hash)")
        for tx in block.transactions:
            ok, message = verify_transaction(tx)
            if not ok:
                errors.append(f"İşlem {str(tx.get('tx_id', '?'))[:10]}…: {message}")
        reports.append({
            "index": block.index,
            "ok": not errors,
            "errors": errors,
            "recomputed_merkle": recomputed_merkle,
            "recomputed_hash": recomputed_hash,
        })
    return reports


class Blockchain:
    """Tek düğümlü ortak defter. Tüm sekmeler aynı nesneyi paylaşır (st.cache_resource)."""

    def __init__(self, ledger_path: str = "ledger.json", difficulty: int = DIFFICULTY):
        self.ledger_path = ledger_path
        self.difficulty = difficulty
        self.lock = threading.Lock()
        self.blocks = []
        if os.path.exists(ledger_path):
            self._load()
        else:
            self._create_genesis()
            self._save()

    def _create_genesis(self) -> None:
        genesis = Block(0, time.time(), "0" * 64, [])
        genesis.mine(self.difficulty)
        self.blocks = [genesis]

    def _load(self) -> None:
        with open(self.ledger_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        self.blocks = [Block.from_dict(b) for b in data["blocks"]]

    def _save(self) -> None:
        """Atomik yazım: önce geçici dosyaya yaz, sonra tek adımda yer değiştir."""
        tmp_path = self.ledger_path + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump({"difficulty": self.difficulty,
                       "blocks": [b.to_dict() for b in self.blocks]}, f, ensure_ascii=False, indent=2)
        os.replace(tmp_path, self.ledger_path)

    def get_blocks(self) -> list:
        """Okuma için zincirin anlık bir kopyası (başka sekme yazarken güvenli)."""
        with self.lock:
            return copy.deepcopy(self.blocks)

    def all_transactions(self) -> list:
        """(blok index, blok içi sıra, işlem) üçlüleri — ihale durumunu yeniden kurmak için."""
        result = []
        for block in self.get_blocks():
            for order, tx in enumerate(block.transactions):
                result.append((block.index, order, tx))
        return result

    def submit_transaction(self, tx: dict, rule_check=None) -> tuple:
        """Geçerli işlemi anında yeni bir bloğa kazıp deftere yazar.

        rule_check(chain_transactions, tx) -> (ok, mesaj): iş kuralları (auction.py).
        Kilit, doğrulama + kazma + kaydetme boyunca tutulur; iki sekme aynı anda
        gönderse bile kurallar tutarlı bir zincir durumu üzerinde kontrol edilir."""
        ok, message = verify_transaction(tx)
        if not ok:
            return False, message, None
        with self.lock:
            if rule_check is not None:
                chain_txs = [(b.index, order, t) for b in self.blocks
                             for order, t in enumerate(b.transactions)]
                ok, message = rule_check(chain_txs, tx)
                if not ok:
                    return False, message, None
            last = self.blocks[-1]
            block = Block(last.index + 1, time.time(), last.hash, [tx])
            block.mine(self.difficulty)
            self.blocks.append(block)
            self._save()
        return True, f"İşlem #{block.index} numaralı bloğa kazındı.", block

    def is_valid(self) -> bool:
        return all(r["ok"] for r in validate_blocks(self.get_blocks(), self.difficulty))
