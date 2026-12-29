"""Çoklu ihale durum makinesi (COMMIT -> REVEAL -> CLOSED) ve kenar durum kuralları.

İhale durumu ayrı bir yerde saklanmaz: zincirdeki işlemler baştan sona yeniden
oynatılarak (replay) her seferinde yeniden kurulur. Tek doğruluk kaynağı zincirdir.

Süreler: CREATE_AUCTION payload'ındaki commit_end ve reveal_end (Unix zamanı) dolunca
faz kendiliğinden ilerler. İhale sahibi CHANGE_PHASE ile bir fazı süresinden önce bitirebilir;
sıra her durumda COMMIT -> REVEAL -> CLOSED'dur.
"""

import re
import time

from crypto_utils import commitment_hash

COMMIT = "COMMIT"
REVEAL = "REVEAL"
CLOSED = "CLOSED"
NEXT_PHASE = {COMMIT: REVEAL, REVEAL: CLOSED}
PHASE_ORDER = [COMMIT, REVEAL, CLOSED]
PHASE_LABELS = {COMMIT: "Teklif Toplama", REVEAL: "Teklif Açma", CLOSED: "Kapandı"}

HEX64 = re.compile(r"^[0-9a-f]{64}$")


def effective_phase(auction: dict, now: float) -> str:
    """Zincirdeki faz ile süreye göre olması gereken fazdan hangisi daha ilerideyse o geçerlidir."""
    timed = COMMIT
    if auction["commit_end"] is not None and now >= auction["commit_end"]:
        timed = REVEAL
    if auction["reveal_end"] is not None and now >= auction["reveal_end"]:
        timed = CLOSED
    return max(auction["phase"], timed, key=PHASE_ORDER.index)


def build_auctions(chain_txs: list, now: float = None) -> dict:
    """(blok index, sıra, işlem) listesinden tüm ihalelerin `now` anındaki durumunu kurar."""
    now = time.time() if now is None else now
    auctions = {}
    for block_index, order, tx in chain_txs:
        aid = tx["auction_id"]
        payload = tx["payload"]
        if tx["type"] == "CREATE_AUCTION":
            auctions[aid] = {
                "auction_id": aid,
                "title": payload["title"],
                "description": payload.get("description", ""),
                "min_bid": payload["min_bid"],
                "image_path": payload.get("image_path"),
                "image_hash": payload.get("image_hash"),
                "commit_end": payload.get("commit_end"),
                "reveal_end": payload.get("reveal_end"),
                "creator_address": tx["sender_address"],
                "created_at": tx["timestamp"],
                "created_block": block_index,
                "phase": COMMIT,
                "commits": {},
                "reveals": {},
            }
        elif aid in auctions:
            auction = auctions[aid]
            sender = tx["sender_address"]
            if tx["type"] == "COMMIT":
                auction["commits"][sender] = {
                    "commitment_hash": payload["commitment_hash"],
                    "block_index": block_index,
                    "order": order,
                    "timestamp": tx["timestamp"],
                }
            elif tx["type"] == "REVEAL":
                auction["reveals"][sender] = {
                    "bid_amount": payload["bid_amount"],
                    "salt": payload["salt"],
                    "block_index": block_index,
                }
            elif tx["type"] == "CHANGE_PHASE":
                auction["phase"] = payload["new_phase"]

    # Süresi dolan fazları ilerlet ve geri sayım için mevcut fazın bitiş zamanını ekle
    for auction in auctions.values():
        auction["phase"] = effective_phase(auction, now)
        auction["phase_ends_at"] = {COMMIT: auction["commit_end"],
                                    REVEAL: auction["reveal_end"]}.get(auction["phase"])
    return auctions


def is_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def validate_rules(chain_txs: list, tx: dict, now: float = None) -> tuple:
    """Yeni işlemin iş kurallarına uygunluğunu zincirin o ana kadarki durumuna göre denetler.
    `now`, işlemin gireceği (ya da girdiği) bloğun zaman damgasıdır. İşlemin kendi
    (imzalayanın yazdığı) zamanı kullanılmaz; böylece geriye tarihli bir işlemle süresi
    dolmuş faza teklif sokulamaz. Zaman zincirden geldiği için aynı zincir her doğrulamada
    aynı sonucu verir."""
    now = time.time() if now is None else now
    auctions = build_auctions(chain_txs, now)
    tx_type = tx["type"]
    aid = tx["auction_id"]
    sender = tx["sender_address"]
    payload = tx["payload"]

    if tx_type == "CREATE_AUCTION":
        if not aid or aid in auctions:
            return False, "Bu ihale kimliği zaten kullanılıyor."
        if not str(payload.get("title", "")).strip():
            return False, "İhale başlığı boş olamaz."
        min_bid = payload.get("min_bid")
        if not isinstance(min_bid, int) or isinstance(min_bid, bool) or min_bid < 0:
            return False, "Taban fiyat negatif olmayan bir tam sayı olmalı."
        commit_end, reveal_end = payload.get("commit_end"), payload.get("reveal_end")
        if (commit_end is None) != (reveal_end is None):
            return False, "Teklif toplama ve açılış süreleri birlikte verilmeli."
        if commit_end is not None:
            if not (is_number(commit_end) and is_number(reveal_end)):
                return False, "Süreler sayısal zaman damgası olmalı."
            if commit_end <= now:
                return False, "Teklif toplama bitişi gelecekte olmalı."
            if reveal_end <= commit_end:
                return False, "Açılış bitişi, teklif toplama bitişinden sonra olmalı."
        img_hash = payload.get("image_hash")
        if img_hash is not None and not HEX64.match(str(img_hash)):
            return False, "Görsel özeti geçerli bir SHA-256 değil."
        return True, "İhale oluşturulabilir."

    if aid not in auctions:
        return False, "Böyle bir ihale bulunamadı."
    auction = auctions[aid]

    if tx_type == "COMMIT":
        if auction["phase"] != COMMIT:
            return False, "Teklif toplama fazı kapandı; artık taahhüt gönderilemez."
        if sender == auction["creator_address"]:
            return False, "İhale sahibi kendi ihalesine teklif veremez."
        if sender in auction["commits"]:
            return False, "Bu adres bu ihaleye zaten bir taahhüt gönderdi."
        if not HEX64.match(str(payload.get("commitment_hash", ""))):
            return False, "Taahhüt özeti geçerli bir SHA-256 değil."
        return True, "Taahhüt geçerli."

    if tx_type == "REVEAL":
        if auction["phase"] != REVEAL:
            return False, "İhale teklif açma fazında değil."
        if sender not in auction["commits"]:
            return False, "Bu adresin açılacak bir taahhüdü yok."
        if sender in auction["reveals"]:
            return False, "Bu adres teklifini zaten açtı."
        bid = payload.get("bid_amount")
        if not isinstance(bid, int) or isinstance(bid, bool):
            return False, "Teklif tutarı tam sayı olmalı."
        computed = commitment_hash(aid, sender, bid, payload.get("salt", ""))
        on_chain = auction["commits"][sender]["commitment_hash"]
        if computed != on_chain:
            return False, f"Özet uyuşmuyor. Hesaplanan: {computed} | Zincirdeki: {on_chain}"
        if bid < auction["min_bid"]:
            return False, f"Teklif ({bid}) taban fiyatın ({auction['min_bid']}) altında; geçersiz."
        return True, "Açılış geçerli."

    if tx_type == "CHANGE_PHASE":
        if sender != auction["creator_address"]:
            return False, "Fazı yalnızca ihale sahibi değiştirebilir."
        expected = NEXT_PHASE.get(auction["phase"])
        if expected is None:
            return False, "İhale kapandı; faz artık değiştirilemez."
        if payload.get("new_phase") != expected:
            return False, f"Geçersiz faz geçişi. {auction['phase']} fazından yalnızca {expected} fazına geçilebilir."
        return True, "Faz geçişi geçerli."

    return False, "Bilinmeyen işlem tipi."


def check_reveal(auction: dict, sender_address: str, bid_amount: int, salt: str) -> tuple:
    """Arayüzde yan yana göstermek için: (hesaplanan özet, zincirdeki özet)."""
    computed = commitment_hash(auction["auction_id"], sender_address, bid_amount, salt)
    on_chain = auction["commits"].get(sender_address, {}).get("commitment_hash")
    return computed, on_chain


def compute_result(auction: dict) -> dict:
    """Kapanmış ihalenin sonucu.
    - REVEAL yapmayanlar elenir.
    - En yüksek geçerli teklif kazanır; eşitlikte zincire daha erken giren COMMIT kazanır."""
    valid_bids = []
    for address, reveal in auction["reveals"].items():
        if reveal["bid_amount"] >= auction["min_bid"]:
            commit = auction["commits"][address]
            valid_bids.append({
                "address": address,
                "bid_amount": reveal["bid_amount"],
                "block_index": commit["block_index"],
                "order": commit["order"],
            })
    eliminated = [a for a in auction["commits"] if a not in auction["reveals"]]

    # Sıralama: teklif büyükten küçüğe, eşitlikte önce blok index, sonra blok içi sıra
    valid_bids.sort(key=lambda b: (-b["bid_amount"], b["block_index"], b["order"]))
    winner = valid_bids[0] if valid_bids else None
    return {"winner": winner, "ranking": valid_bids, "eliminated": eliminated}
