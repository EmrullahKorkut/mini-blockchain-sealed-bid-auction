"""Saf cüzdan katmanı: özel anahtar (sk) üretimi, sk -> pk -> adres türetme ve ECDSA imzalama.

Özel anahtar YALNIZCA bu modülde ve kullanıcının kendi oturumunda kullanılır;
blokzincire asla gönderilmez, ledger.json'a asla yazılmaz.
"""

import hashlib
import secrets
import time

from ecdsa import BadSignatureError, SECP256k1, SigningKey, VerifyingKey

from crypto_utils import sha256_hex, transaction_hash

CURVE_ORDER = SECP256k1.order


def generate_private_key() -> str:
    """Rastgele 256-bit özel anahtar (64 hex karakter). Eğri sırası aralığında olmalıdır."""
    while True:
        sk_int = int(secrets.token_hex(32), 16)
        if 1 <= sk_int < CURVE_ORDER:
            return f"{sk_int:064x}"


def public_key_from_private(sk_hex: str) -> str:
    """sk -> pk (SECP256k1, sıkıştırılmamış 64 baytlık x||y, hex)."""
    signing_key = SigningKey.from_string(bytes.fromhex(sk_hex), curve=SECP256k1)
    return signing_key.get_verifying_key().to_string().hex()


def address_from_public_key(pk_hex: str) -> str:
    """pk -> adres: 0x + SHA256(pk)[:40]. Tek yönlüdür, adresten pk bulunamaz."""
    return "0x" + sha256_hex(bytes.fromhex(pk_hex))[:40]


def is_valid_private_key(sk_hex: str) -> bool:
    """Kullanıcının girdiği sk geçerli bir 64 hex karakterli anahtar mı?"""
    try:
        if len(sk_hex) != 64:
            return False
        return 1 <= int(sk_hex, 16) < CURVE_ORDER
    except ValueError:
        return False


def sign_message(sk_hex: str, message: str) -> str:
    """Mesajı (bizde tx_id) ECDSA ile imzalar ve imzayı hex döndürür."""
    signing_key = SigningKey.from_string(bytes.fromhex(sk_hex), curve=SECP256k1)
    signature = signing_key.sign_deterministic(message.encode("utf-8"), hashfunc=hashlib.sha256)
    return signature.hex()


def verify_signature(pk_hex: str, message: str, signature_hex: str) -> bool:
    """Verify(pk, mesaj, imza). Bozuk veya sahte imzada False döner."""
    try:
        verifying_key = VerifyingKey.from_string(bytes.fromhex(pk_hex), curve=SECP256k1)
        return verifying_key.verify(bytes.fromhex(signature_hex), message.encode("utf-8"),
                                    hashfunc=hashlib.sha256)
    except (BadSignatureError, ValueError, AssertionError):
        return False


class Wallet:
    """Bir sekmenin aktif cüzdanı: sk, pk ve adres."""

    def __init__(self, sk_hex: str):
        if not is_valid_private_key(sk_hex):
            raise ValueError("Geçersiz özel anahtar (64 hex karakter olmalı).")
        self.sk = sk_hex.lower()
        self.pk = public_key_from_private(self.sk)
        self.address = address_from_public_key(self.pk)

    @classmethod
    def create(cls) -> "Wallet":
        """Yepyeni bir cüzdan oluşturur."""
        return cls(generate_private_key())

    def create_transaction(self, tx_type: str, auction_id: str, payload: dict) -> dict:
        """İşlem zarfını oluşturur, tx_id'yi hesaplar ve sk ile imzalar.
        Dönen sözlükte sk YOKTUR; yalnızca pk ve imza vardır."""
        tx = {
            "type": tx_type,
            "auction_id": auction_id,
            "sender_address": self.address,
            "public_key": self.pk,
            "payload": payload,
            "timestamp": time.time(),
        }
        tx["tx_id"] = transaction_hash(tx)
        tx["signature"] = sign_message(self.sk, tx["tx_id"])
        return tx
