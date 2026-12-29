"""Demo verisi: defteri ve fotoğrafları siler, farklı fazlarda 6 örnek ihale oluşturur.

Çalıştırma (uygulama KAPALIYKEN):  python seed.py

Geçmiş, sahte bir saatle 3 gün öncesinden bugüne doğru "oynatılır": her işlem normal yoldan
(imza + kurallar + PoW) zincire girer, böylece süresi dolmuş ihaleler de geçerli bir geçmişe sahip olur.
Cüzdan anahtarları ve henüz açılmamış tekliflerin (tutar, salt) notları demo_wallets.txt dosyasına
yazılır; bu dosya .gitignore'dadır.
"""

import glob
import os
import time
from unittest import mock

from auction import CLOSED, build_auctions, compute_result, validate_rules
from blockchain import Blockchain
from crypto_utils import commitment_hash, generate_salt, image_hash
from wallet import Wallet

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LEDGER_PATH = os.environ.get("LEDGER_PATH", os.path.join(BASE_DIR, "ledger.json"))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
ASSETS_DIR = os.path.join(BASE_DIR, "assets", "demo")
NOTES_PATH = os.path.join(BASE_DIR, "demo_wallets.txt")

HOUR, DAY = 3600, 86400
NOW = time.time()


# --- Ürün görselleri (assets/demo, kaynaklar: assets/demo/KAYNAKLAR.md) ------------------

def save_image(filename: str) -> dict:
    """Demo fotoğrafını uploads/ altına kopyalar; payload'a yalnızca yol ve SHA-256 özeti girer."""
    with open(os.path.join(ASSETS_DIR, filename), "rb") as f:
        data = f.read()
    digest = image_hash(data)
    with open(os.path.join(UPLOAD_DIR, f"{digest}.jpg"), "wb") as f:
        f.write(data)
    return {"image_path": f"uploads/{digest}.jpg", "image_hash": digest}


# --- Senaryo -------------------------------------------------------------------------------

def main():
    # 1) Temizlik: defter ve eski fotoğraflar
    for path in (LEDGER_PATH, LEDGER_PATH + ".tmp"):
        if os.path.exists(path):
            os.remove(path)
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    for path in glob.glob(os.path.join(UPLOAD_DIR, "*")):
        os.remove(path)

    clock = {"t": NOW - 3 * DAY}
    patcher = mock.patch("time.time", side_effect=lambda: clock["t"])
    patcher.start()

    chain = Blockchain(LEDGER_PATH, rule_check=validate_rules)   # genesis: 3 gün önce
    people = {name: Wallet.create() for name in ("Ayşe", "Mehmet", "Zeynep", "Can", "Elif", "Burak")}
    secrets_notes = {}   # açılmamış teklifler: (isim, ihale) -> (tutar, salt)
    T0 = clock["t"]

    def at(t):
        assert t >= clock["t"], "olaylar zaman sırasıyla verilmeli"
        clock["t"] = t

    def send(name, tx_type, auction_id, payload, expect_ok=True):
        tx = people[name].create_transaction(tx_type, auction_id, payload)
        ok, message, _ = chain.submit_transaction(tx, validate_rules)
        if ok != expect_ok:
            raise SystemExit(f"Beklenmeyen sonuç: {name} {tx_type} {auction_id}: {message}")
        return ok

    def create(name, aid, title, description, min_bid, commit_end, reveal_end, image):
        payload = {"title": title, "description": description, "min_bid": min_bid,
                   "commit_end": int(commit_end), "reveal_end": int(reveal_end), **save_image(image)}
        send(name, "CREATE_AUCTION", aid, payload)

    def commit(name, aid, bid):
        salt = generate_salt()
        secrets_notes[(name, aid)] = (bid, salt)
        h = commitment_hash(aid, people[name].address, bid, salt)
        send(name, "COMMIT", aid, {"commitment_hash": h})

    def reveal(name, aid, expect_ok=True):
        bid, salt = secrets_notes[(name, aid)]
        if send(name, "REVEAL", aid, {"bid_amount": bid, "salt": salt}, expect_ok):
            del secrets_notes[(name, aid)]

    # İHL-1: Antika cep saati — sonuçlandı, eşit teklifte erken mühür kazanır, taban altı teklif elenir
    A1 = "IHL-1A2F7C01"
    at(T0 + 10 * 60)
    create("Ayşe", A1, "Antika cep saati",
           "1920'ler İsviçre yapımı, gümüş kasalı mekanik cep saati. Çalışır durumda, orijinal zinciriyle.",
           2000, T0 + 1 * DAY, T0 + 1.5 * DAY, "watch.jpg")
    # İHL-2: Yağlı boya tablo — sonuçlandı, ihale sahibi açılışı erken bitirir, açmayan elenir
    A2 = "IHL-2B8E4D02"
    at(T0 + 2 * HOUR)
    create("Mehmet", A2, "Yağlı boya manzara tablosu",
           "Albert Bierstadt'ın 'Sierra Nevada' (1868) tablosunun tuval üzerine yağlı boya reprodüksiyonu, 60×80 cm.",
           5000, T0 + 1 * DAY, T0 + 2 * DAY, "painting.jpg")
    at(T0 + 3 * HOUR);  commit("Mehmet", A1, 3500)
    at(T0 + 4 * HOUR);  commit("Zeynep", A1, 4200)
    at(T0 + 5 * HOUR);  commit("Ayşe", A2, 7500)
    # İHL-3: Plak koleksiyonu — sonuçlandı, kimse mührünü açmadı -> Kazanan Yok
    A3 = "IHL-3C9A1E03"
    at(T0 + 6 * HOUR)
    create("Zeynep", A3, "Vintage plak koleksiyonu",
           "70'ler ve 80'lerden 25 adet 33 devirlik plak. Kapaklar ve plaklar iyi durumda.",
           1500, T0 + 1.2 * DAY, T0 + 2.2 * DAY, "records.jpg")
    at(T0 + 8 * HOUR);  commit("Can", A1, 4200)        # Zeynep ile eşit, ama daha geç
    at(T0 + 9 * HOUR);  commit("Burak", A2, 9000)
    at(T0 + 10 * HOUR); commit("Elif", A1, 1500)       # taban fiyatın altında
    at(T0 + 12 * HOUR); commit("Elif", A2, 6200)
    at(T0 + 14 * HOUR); commit("Can", A3, 1800)

    # Açılış fazı (süre dolunca kendiliğinden başlar)
    at(T0 + 1.05 * DAY); reveal("Zeynep", A1)
    at(T0 + 1.08 * DAY); reveal("Mehmet", A1)
    at(T0 + 1.10 * DAY); reveal("Ayşe", A2)
    at(T0 + 1.12 * DAY); reveal("Can", A1)
    at(T0 + 1.15 * DAY); reveal("Elif", A1, expect_ok=False)   # taban altı: zincire girmez
    at(T0 + 1.20 * DAY); reveal("Elif", A2)
    # Burak (A2) ve Can (A3) mühürlerini açmaz
    at(T0 + 1.60 * DAY)
    send("Mehmet", "CHANGE_PHASE", A2, {"new_phase": CLOSED})   # süresinden önce kapatır

    # İHL-4: Satranç taşları — şu an açılış fazında, iki mühür hâlâ kapalı
    A4 = "IHL-4D3B6A04"
    at(T0 + 1.80 * DAY)
    create("Can", A4, "Ahşap satranç taşları",
           "El oyması, iki renk ahşap taş takımı. 32 taş, eksiksiz; tahta dahil değildir.",
           2500, NOW - 3 * HOUR, NOW + 1 * DAY, "chess.jpg")
    at(T0 + 1.90 * DAY); commit("Ayşe", A4, 2600)
    at(T0 + 2.10 * DAY); commit("Mehmet", A4, 3100)
    at(T0 + 2.30 * DAY); commit("Burak", A4, 2900)

    # İHL-5: Fotoğraf makinesi — teklif toplanıyor
    A5 = "IHL-5E7C2B05"
    at(NOW - 5 * HOUR + 1)
    create("Elif", A5, "Retro fotoğraf makinesi",
           "35 mm telemetreli film makinesi, sabit 38 mm f/1.8 objektif. Işık ölçer çalışıyor, askısıyla.",
           3000, NOW + 2 * DAY, NOW + 3 * DAY, "camera.jpg")
    at(NOW - 4 * HOUR); commit("Zeynep", A5, 3400)
    at(NOW - 3 * HOUR + 60); commit("Can", A5, 3750)

    # İHL-6: Seramik testi — teklif toplanıyor, kısa süreli
    A6 = "IHL-6F1D8C06"
    at(NOW - 1 * HOUR)
    create("Burak", A6, "El boyaması seramik testi",
           "Kulplu, sırlı ve el boyaması geleneksel desenli seramik testi, 18 cm. Müze reprodüksiyonu.",
           800, NOW + 6 * HOUR, NOW + 1 * DAY, "vase.jpg")
    at(NOW - 45 * 60); reveal("Ayşe", A4)          # satranç: açılış fazında ilk mühür açılır
    at(NOW - 30 * 60); commit("Mehmet", A6, 950)

    patcher.stop()

    # 2) Kontrol: zincir kurallarla baştan doğrulanır
    chain = Blockchain(LEDGER_PATH, rule_check=validate_rules)
    auctions = build_auctions(chain.all_transactions())
    names = {w.address: n for n, w in people.items()}
    print(f"Defter oluşturuldu: {len(chain.blocks)} blok, geçerli = {chain.is_valid()}")
    for aid, a in auctions.items():
        line = f"  {aid}  {a['title']:<28} {a['phase']:<7} {len(a['commits'])} mühür"
        if a["phase"] == CLOSED:
            winner = compute_result(a)["winner"]
            line += f"  ->  {names[winner['address']] + ' ' + str(winner['bid_amount']) + ' ₺' if winner else 'Kazanan Yok'}"
        print(line)

    # 3) Demo notları: cüzdanlar ve açılmamış teklifler
    with open(NOTES_PATH, "w", encoding="utf-8") as f:
        f.write("DEMO CÜZDANLARI — yalnızca bu yerel demo için (git'e eklenmez)\n\n")
        for name, w in people.items():
            f.write(f"{name}\n  adres: {w.address}\n  sk:    {w.sk}\n\n")
        f.write("AÇILMAMIŞ TEKLİFLER (elle açma formu için tutar + salt)\n\n")
        for (name, aid), (bid, salt) in secrets_notes.items():
            if auctions[aid]["phase"] == CLOSED:   # kapanmış ihalede açılmamış mühür artık işe yaramaz
                continue
            f.write(f"{name:<7} {aid}  {auctions[aid]['title']:<28} tutar: {bid:<6} salt: {salt}\n")
    print(f"Cüzdanlar ve gizli notlar: {NOTES_PATH}")


if __name__ == "__main__":
    main()
