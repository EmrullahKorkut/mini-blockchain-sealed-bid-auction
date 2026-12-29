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


def validate_blocks(blocks: list, difficulty: int = DIFFICULTY, rule_check=None) -> list:
    """Her blok için ayrı rapor üretir: Merkle kökü, blok özeti, PoW, önceki blok bağı,
    zaman sırası ve imzalar. rule_check verilirse işlemler iş kurallarına göre de baştan
    yeniden oynatılır (replay): her işlem, kendisinden önceki işlemler ve kendi bloğunun
    zamanı ile kontrol edilir. Böylece 'geçerli zincir' = 'kurallara uygun işlem geçmişi'.
    Denetim modundaki Müdahale Testi aynı fonksiyonu kopyalanmış zincir üzerinde çalıştırır."""
    reports = []
    history = []   # kural tekrarı için şimdiye kadarki (blok index, sıra, işlem) listesi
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
        else:
            if block.previous_hash != blocks[i - 1].hash:
                errors.append("Önceki blok bağı kırık (previous_hash)")
            if block.timestamp < blocks[i - 1].timestamp:
                errors.append("Blok zamanı önceki bloğun gerisinde")
        for order, tx in enumerate(block.transactions):
            ok, message = verify_transaction(tx)
            if not ok:
                errors.append(f"İşlem {str(tx.get('tx_id', '?'))[:10]}…: {message}")
            elif rule_check is not None:
                ok, message = rule_check(history, tx, block.timestamp)
                if not ok:
                    errors.append(f"Kural ihlali ({tx['type']}): {message}")
            history.append((block.index, order, tx))
        reports.append({
            "index": block.index,
            "ok": not errors,
            "errors": errors,
            "recomputed_merkle": recomputed_merkle,
            "recomputed_hash": recomputed_hash,
        })
    return reports


class InvalidChainError(Exception):
    """Diskteki defter doğrulamadan geçemedi; bozuk zincir üzerinde çalışılmaz."""

    def __init__(self, reports: list):
        self.reports = [r for r in reports if not r["ok"]]
        summary = "; ".join(f'Blok #{r["index"]}: {", ".join(r["errors"])}' for r in self.reports)
        super().__init__(f"Defter doğrulanamadı — {summary}")


class Blockchain:
    """Tek düğümlü ortak defter. Tüm sekmeler aynı nesneyi paylaşır (st.cache_resource).

    rule_check verilirse (auction.validate_rules) hem yeni işlemlerde hem de defter
    yüklenirken her işlem kurallara göre baştan yeniden oynatılır."""

    def __init__(self, ledger_path: str = "ledger.json", difficulty: int = DIFFICULTY, rule_check=None):
        self.ledger_path = ledger_path
        self.difficulty = difficulty
        self.rule_check = rule_check
        self.lock = threading.Lock()
        self.blocks = []
        self.load_error = None   # diskteki defter bozuksa InvalidChainError burada tutulur
        self.version = 0         # defter dışarıdan her yeniden yüklendiğinde artar
        if os.path.exists(ledger_path):
            self._load()
            # Gerçek bir düğüm gibi: devralınan zinciri önce doğrula, geçersizse reddet
            reports = validate_blocks(self.blocks, self.difficulty, self.rule_check)
            if not all(r["ok"] for r in reports):
                raise InvalidChainError(reports)
            self.file_signature = self._file_signature()
        else:
            self._create_genesis()
            self._save()

    def _create_genesis(self) -> None:
        genesis = Block(0, time.time(), "0" * 64, [])
        genesis.mine(self.difficulty)
        self.blocks = [genesis]

    def _read_file(self) -> list:
        with open(self.ledger_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return [Block.from_dict(b) for b in data["blocks"]]

    def _load(self) -> None:
        self.blocks = self._read_file()

    def _file_signature(self):
        """Dosyanın değişip değişmediğini anlamak için (değişme zamanı, boyut)."""
        try:
            stat = os.stat(self.ledger_path)
        except FileNotFoundError:
            return None
        return (stat.st_mtime_ns, stat.st_size)

    def _sync(self) -> None:
        """ledger.json dışarıdan değiştiyse (elle düzenleme, seed.py) yeniden okur ve doğrular.
        Geçerliyse bellekteki zincirin yerine geçer; geçersizse load_error dolar ve
        düğüm yeni işlem kabul etmez. Kilit tutulurken çağrılmalıdır."""
        signature = self._file_signature()
        if signature == self.file_signature:
            return
        self.file_signature = signature
        try:
            blocks = self._read_file()
        except FileNotFoundError:
            self.load_error = InvalidChainError([{"index": "—", "ok": False,
                                                  "errors": ["ledger.json bulunamadı"]}])
            return
        except (ValueError, KeyError, TypeError) as error:
            self.load_error = InvalidChainError([{"index": "—", "ok": False,
                                                  "errors": [f"ledger.json okunamadı ({error})"]}])
            return
        reports = validate_blocks(blocks, self.difficulty, self.rule_check)
        if all(r["ok"] for r in reports):
            self.blocks = blocks
            self.load_error = None
            self.version += 1
        else:
            self.load_error = InvalidChainError(reports)

    def reload_if_changed(self):
        """Defter dosyasını kontrol eder; bozuksa InvalidChainError, değilse None döndürür."""
        with self.lock:
            self._sync()
            return self.load_error

    def _save(self) -> None:
        """Atomik yazım: önce geçici dosyaya yaz, sonra tek adımda yer değiştir."""
        tmp_path = self.ledger_path + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump({"difficulty": self.difficulty,
                       "blocks": [b.to_dict() for b in self.blocks]}, f, ensure_ascii=False, indent=2)
        os.replace(tmp_path, self.ledger_path)
        self.file_signature = self._file_signature()   # kendi yazdığımız değişiklik "dış değişiklik" sayılmaz

    def get_blocks(self) -> list:
        """Okuma için zincirin anlık bir kopyası (başka sekme yazarken güvenli)."""
        with self.lock:
            self._sync()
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

        rule_check(chain_transactions, tx, now) -> (ok, mesaj): iş kuralları (auction.py).
        Kurallar, işlemin gireceği bloğun zaman damgasıyla (now) kontrol edilir; böylece
        zincir ileride baştan doğrulandığında aynı sonuç elde edilir.
        Kilit, doğrulama + kazma + kaydetme boyunca tutulur; iki sekme aynı anda
        gönderse bile kurallar tutarlı bir zincir durumu üzerinde kontrol edilir."""
        rule_check = rule_check or self.rule_check
        ok, message = verify_transaction(tx)
        if not ok:
            return False, message, None
        with self.lock:
            self._sync()
            if self.load_error is not None:
                return False, "Defter doğrulanamadı; düğüm yeni işlem kabul etmiyor.", None
            last = self.blocks[-1]
            # Blok zamanı hiçbir zaman bir önceki bloğun gerisinde kalmaz
            block_time = max(time.time(), last.timestamp)
            if rule_check is not None:
                chain_txs = [(b.index, order, t) for b in self.blocks
                             for order, t in enumerate(b.transactions)]
                ok, message = rule_check(chain_txs, tx, block_time)
                if not ok:
                    return False, message, None
            block = Block(last.index + 1, block_time, last.hash, [tx])
            block.mine(self.difficulty)
            self.blocks.append(block)
            self._save()
        return True, f"İşlem #{block.index} numaralı bloğa kazındı.", block

    def validate(self) -> list:
        """Zinciri kriptografi + iş kurallarıyla baştan doğrular ve blok raporlarını döndürür."""
        return validate_blocks(self.get_blocks(), self.difficulty, self.rule_check)

    def is_valid(self) -> bool:
        return all(r["ok"] for r in self.validate())
