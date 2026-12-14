"""Kriptografik yardımcı fonksiyonlar: SHA-256, salt, taahhüt özeti, görsel özeti ve Merkle kökü."""

import hashlib
import json
import secrets


def sha256_hex(data) -> str:
    """Verilen metnin veya baytların SHA-256 özetini hex olarak döndürür."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def canonical_json(obj) -> str:
    """Aynı veriden her zaman aynı metni üretmek için anahtarları sıralı, boşluksuz JSON."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def generate_salt() -> str:
    """Teklifi tahmin edilemez kılmak için 128-bit kriptografik rastgele salt üretir."""
    return secrets.token_hex(16)


def commitment_hash(auction_id: str, sender_address: str, bid_amount: int, salt: str) -> str:
    """Bağlayıcı taahhüt: auction_id ve gönderen adresi özete katılır,
    böylece başkasının taahhüdünü kopyalayıp başka ihalede/adreste kullanmak işe yaramaz."""
    return sha256_hex(f"{auction_id}||{sender_address}||{bid_amount}||{salt}")


def image_hash(image_bytes: bytes) -> str:
    """İhale fotoğrafının SHA-256 parmak izi (zincire yalnızca bu yazılır)."""
    return sha256_hex(image_bytes)


def transaction_hash(tx: dict) -> str:
    """İşlemin imzalanan özeti (tx_id). İmza ve tx_id alanları hesaba katılmaz."""
    body = {
        "type": tx["type"],
        "auction_id": tx["auction_id"],
        "sender_address": tx["sender_address"],
        "public_key": tx["public_key"],
        "payload": tx["payload"],
        "timestamp": tx["timestamp"],
    }
    return sha256_hex(canonical_json(body))


def merkle_leaf(tx: dict) -> str:
    """Merkle yaprağı: işlemin TÜM alanlarının (imza dahil) özeti.
    İşlemdeki tek bir karakter bile değişirse yaprak ve dolayısıyla kök değişir."""
    return sha256_hex(canonical_json(tx))


def merkle_root(leaf_hashes: list) -> str:
    """İkili Merkle ağacı kökü. Tek sayıda düğüm kalırsa sonuncusu kendisiyle eşleştirilir."""
    if not leaf_hashes:
        return sha256_hex("")
    level = list(leaf_hashes)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [sha256_hex(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]
