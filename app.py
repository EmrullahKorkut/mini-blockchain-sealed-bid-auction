"""Mühür — kapalı zarf (commit-reveal) ihale arayüzü.

Çalıştırma:   streamlit run app.py
Denetim modu: http://localhost:8501/?audit=1
"""

import copy
import html
import json
import os
import secrets
import time
from datetime import datetime

import streamlit as st

from auction import (CLOSED, COMMIT, NEXT_PHASE, REVEAL, build_auctions, check_reveal,
                     compute_result, validate_rules)
from blockchain import Blockchain, InvalidChainError, validate_blocks
from crypto_utils import commitment_hash, generate_salt, image_hash
from wallet import Wallet, is_valid_private_key

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
# Varsayılan defter ledger.json; test/demo için LEDGER_PATH ortam değişkeniyle değiştirilebilir
LEDGER_PATH = os.environ.get("LEDGER_PATH", os.path.join(BASE_DIR, "ledger.json"))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

st.set_page_config(page_title="Mühür · Kapalı zarf ihale", page_icon="◉", layout="wide")

# Faz rozetleri: (kısa etiket, açıklama)
STATUS = {
    COMMIT: ("Teklif toplanıyor", "Teklifler mühürlü olarak kabul ediliyor"),
    REVEAL: ("Açılış fazı", "Teklif verenler mühürlerini açıyor"),
    CLOSED: ("Sonuçlandı", "İhale kapandı"),
}

# ---------------------------------------------------------------------------
# Stil
# ---------------------------------------------------------------------------

st.html("""
<style>
:root {
  --ink: #1B1B1A; --muted: #6E6C67; --faint: #9A978F;
  --line: #E2DFD8; --line-strong: #CFCBC2;
  --paper: #F7F6F3; --surface: #FFFFFF; --soft: #EFEDE8;
  --green: #1E6B4A; --green-bg: #E8F1EB;
  --amber: #9A5B00; --amber-bg: #FBF1DF;
  --red: #B42318; --red-bg: #FBEDEB;
}
header[data-testid="stHeader"], [data-testid="stDecoration"], #MainMenu, footer,
[data-testid="stElementToolbar"] { display: none !important; }
.block-container { max-width: 1180px; padding: 1.1rem 2rem 5rem; }
h1, h2, h3 { letter-spacing: -0.01em; }
h1 { font-size: 2.3rem !important; padding: 0 !important; }

/* Üst bar */
.st-key-scrolltop { display: none; }
.st-key-topbar { border-bottom: 1px solid var(--line); padding: .15rem 0 .9rem; margin-bottom: 1.8rem;
                 flex-wrap: nowrap !important; }
.st-key-topbar > div { flex-shrink: 0; }
.brand { display: flex; align-items: center; gap: .55rem; white-space: nowrap; margin-right: 1.4rem; }
.brand-name { font-family: "Source Serif Pro", "Source Serif 4", Georgia, serif;
              font-size: 1.4rem; font-weight: 600; letter-spacing: -.01em; line-height: 1; }
.audit-tag { font-size: .66rem; font-weight: 600; letter-spacing: .06em; text-transform: uppercase;
             color: var(--amber); background: var(--amber-bg); padding: 2px 7px; border-radius: 4px; }
[class*="st-key-nav_"] button { padding: .35rem .7rem !important; border-radius: 6px !important; min-height: 0 !important; }
[class*="st-key-nav_"] button p { color: var(--muted); font-weight: 500; font-size: .93rem; }
[class*="st-key-nav_"] button:hover { background: var(--soft) !important; }
[class*="st-key-nav_"] button:hover p { color: var(--ink); }
.st-key-wallet_menu button, .st-key-create_btn button { min-height: 2.35rem; }
@media (max-width: 720px) { .brand-sub, .st-key-nav_explorer { display: none; } }

/* Dosya yükleme alanının varsayılan İngilizce metinlerini Türkçeleştir */
[data-testid="stFileUploaderDropzone"] button p { font-size: 0 !important; }
[data-testid="stFileUploaderDropzone"] button p::after { content: "Dosya seç"; font-size: .9rem; }
[data-testid="stFileUploaderDropzoneInstructions"] span { font-size: 0 !important; }
[data-testid="stFileUploaderDropzoneInstructions"] span::after { content: "Sürükleyip bırakın · en fazla 10 MB · PNG, JPG, WEBP";
                                                                  font-size: .82rem; }

/* Açılabilir özet (hash) gösterimi */
.hx { display: inline-block; max-width: 100%; vertical-align: middle; }
.hx summary { list-style: none; cursor: pointer; display: inline-flex; align-items: center; gap: 6px; }
.hx summary::-webkit-details-marker { display: none; }
.hx summary::after { content: "Göster"; font-family: "Source Sans Pro", sans-serif; font-size: .68rem;
                     font-weight: 600; color: var(--muted); border: 1px solid var(--line); border-radius: 4px;
                     padding: 0 6px; line-height: 1.5; background: var(--surface); }
.hx summary:hover::after { color: var(--ink); border-color: var(--line-strong); }
.hx[open] summary .short { display: none; }
.hx[open] summary::after { content: "Gizle"; }
.hx-full { margin-top: 4px; font-size: .78rem; line-height: 1.45; }
.hx-full .mono { word-break: break-all; }
.tbl .hx-full { max-width: 22rem; }
.sel { user-select: all; cursor: text; }
.proof { display: flex; flex-direction: column; gap: 2px; margin-top: 8px; padding: 8px 10px;
         background: var(--paper); border: 1px solid var(--line); border-radius: 6px; }
.proof .k { font-size: .68rem; font-weight: 600; letter-spacing: .06em; text-transform: uppercase; color: var(--muted); }
.proof .ok { color: var(--green); font-size: .78rem; }
.proof .bad { color: var(--red); font-size: .78rem; }

/* Genel yardımcılar */
.eyebrow { font-size: .72rem; font-weight: 600; letter-spacing: .08em; text-transform: uppercase;
           color: var(--muted); }
.muted { color: var(--muted); }
.lead { color: var(--muted); font-size: 1.02rem; max-width: 560px; margin-top: .35rem; }
.mono { font-family: "Source Code Pro", ui-monospace, monospace; font-size: .8rem; word-break: break-all; }
.addr { font-family: "Source Code Pro", ui-monospace, monospace; font-size: .82rem; }
.you { font-size: .68rem; font-weight: 600; color: var(--ink); background: var(--soft);
       border-radius: 4px; padding: 1px 6px; margin-left: 6px; }

/* Durum rozetleri */
.status { display: inline-flex; align-items: center; gap: 6px; font-size: .76rem; font-weight: 600;
          padding: 3px 9px; border-radius: 999px; white-space: nowrap; }
.status::before { content: ""; width: 6px; height: 6px; border-radius: 50%; background: currentColor; }
.status-COMMIT { color: var(--green); background: var(--green-bg); }
.status-REVEAL { color: var(--amber); background: var(--amber-bg); }
.status-CLOSED { color: var(--muted); background: var(--soft); }

/* Özet istatistik şeridi */
.stats { display: grid; grid-template-columns: repeat(var(--n, 3), 1fr); border: 1px solid var(--line);
         border-radius: 8px; background: var(--surface); }
.stats > div { padding: .8rem 1rem; }
.stats > div + div { border-left: 1px solid var(--line); }
.stats .k { font-size: .75rem; color: var(--muted); }
.stats .v { font-size: 1.25rem; font-weight: 600; margin-top: 2px; font-variant-numeric: tabular-nums;
            white-space: nowrap; }
.stats[style*="--n:4"] .v { font-size: 1.1rem; }

/* İhale kartları: kartın tamamı tıklanabilir (görünmez buton kartın üstünü kaplar) */
[class*="st-key-card_"] { position: relative; background: var(--surface); border: 1px solid var(--line);
                          border-radius: 10px; overflow: hidden; gap: 0 !important; height: 100%;
                          transition: border-color .15s, box-shadow .15s, transform .15s; }
[class*="st-key-card_"]:hover { border-color: var(--line-strong); box-shadow: 0 10px 28px rgba(27,27,26,.08);
                                transform: translateY(-2px); }
[class*="st-key-card_"] [data-testid="stMarkdownContainer"] { margin-bottom: 0 !important; }
[class*="st-key-card_"] [data-testid="stImage"], [class*="st-key-card_"] .noimg { overflow: hidden; }
[class*="st-key-card_"] img { aspect-ratio: 4 / 3; object-fit: cover; width: 100% !important;
                              border-radius: 0 !important; display: block; transition: transform .4s ease; }
[class*="st-key-card_"]:hover img { transform: scale(1.03); }
[class*="st-key-card_"] [data-testid="stElementContainer"]:has(.stButton) {
    position: absolute; top: 0; left: 0; width: 100% !important; height: 100% !important; z-index: 3; }
[class*="st-key-card_"] .stButton, [class*="st-key-card_"] .stButton button {
    width: 100% !important; height: 100% !important; max-width: none !important; }
[class*="st-key-card_"] .stButton button { opacity: 0; cursor: pointer; }
[class*="st-key-card_"] .stButton button:focus-visible { opacity: 1; background: transparent;
                                                         box-shadow: inset 0 0 0 2px var(--ink); }
[class*="st-key-card_"] .stButton button p { display: none; }
.noimg { aspect-ratio: 4 / 3; background: var(--soft); display: flex; flex-direction: column;
         align-items: center; justify-content: center; color: var(--faint); font-size: .8rem; gap: 6px; }
.card-body { padding: 14px 16px 16px; }
.lot { font-size: .72rem; letter-spacing: .06em; color: var(--muted); font-weight: 600; }
.card-title { font-family: "Source Serif Pro", "Source Serif 4", Georgia, serif; font-size: 1.22rem;
              font-weight: 500; margin: 8px 0 14px; line-height: 1.3;
              white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.card-meta { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; border-top: 1px solid var(--line); padding-top: 12px; }
.card-meta .k { font-size: .72rem; color: var(--muted); }
.card-meta .v { font-weight: 600; font-variant-numeric: tabular-nums; margin-top: 1px; }
.card-meta .r { text-align: right; }
.card-foot { display: flex; justify-content: space-between; align-items: center; font-size: .76rem;
             color: var(--muted); margin-top: 12px; }
.card-foot .mine { color: var(--ink); font-weight: 600; }
.urgent { color: var(--red); }
.card-top { display: flex; justify-content: space-between; align-items: center; gap: 8px; }

/* Boş durum */
.empty { border: 1px dashed var(--line-strong); border-radius: 10px; padding: 3.5rem 1rem; text-align: center; }
.empty h3 { font-size: 1.3rem !important; margin-bottom: .3rem; }

/* Detay sayfası */
.st-key-hero img { border-radius: 10px; aspect-ratio: 4 / 3; object-fit: cover; border: 1px solid var(--line); }
.hero-noimg { aspect-ratio: 4 / 3; border-radius: 10px; border: 1px solid var(--line); }
.verify { display: flex; align-items: center; gap: 8px; font-size: .8rem; color: var(--muted); margin-top: 2px; }
.verify b { color: var(--green); font-weight: 600; }
.verify.bad b { color: var(--red); }
.title-xl { font-family: "Source Serif Pro", "Source Serif 4", Georgia, serif; font-size: 2.2rem;
            font-weight: 500; line-height: 1.15; margin: .35rem 0 .6rem; letter-spacing: -.01em; }
.seller { font-size: .85rem; color: var(--muted); }
.price-k { font-size: .78rem; color: var(--muted); }
.price-v { font-size: 1.9rem; font-weight: 600; font-variant-numeric: tabular-nums; line-height: 1.2; }

.steps { display: flex; list-style: none; padding: 0; margin: 1.1rem 0 1.2rem; }
.steps li { flex: 1; position: relative; padding-top: 16px; font-size: .78rem; color: var(--faint); margin: 0; }
.steps li::before { content: ""; position: absolute; top: 4px; left: 0; right: 0; height: 2px; background: var(--line); }
.steps li::after { content: ""; position: absolute; top: 0; left: 0; width: 10px; height: 10px;
                   border-radius: 50%; background: var(--surface); border: 2px solid var(--line-strong); box-sizing: border-box; }
.steps li.done::before { background: var(--ink); }
.steps li:last-child::before { display: none; }
.steps li.done::after { background: var(--ink); border-color: var(--ink); }
.steps li.current::after { border-color: var(--ink); background: var(--surface); box-shadow: 0 0 0 3px var(--soft); }
.steps li.done, .steps li.current { color: var(--ink); }
.steps li.current b { font-weight: 700; }
.steps b { display: block; font-weight: 600; }

.st-key-actionbox { background: var(--surface); border: 1px solid var(--line); border-radius: 10px; padding: 1.1rem 1.2rem 1.2rem; }
.box-title { font-weight: 600; font-size: 1.02rem; }
.box-text { color: var(--muted); font-size: .86rem; margin-top: 2px; }
.kv { display: grid; grid-template-columns: 110px 1fr; gap: 6px 12px; font-size: .84rem; margin: .4rem 0 0; }
.kv dt, .kv dd { font-size: .84rem !important; margin: 0 !important; padding: 0 !important; }
.kv dt { color: var(--muted); font-weight: 400 !important; }
.steps li { padding-left: 0 !important; }
.result { border: 1px solid var(--line); border-left: 3px solid var(--ink); background: var(--surface);
          border-radius: 8px; padding: .9rem 1.1rem; margin-top: .2rem; }
.result .amount { font-size: 1.5rem; font-weight: 600; font-variant-numeric: tabular-nums; }
.hashpair { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-top: .4rem; }
.hashpair div { border-radius: 6px; padding: .55rem .7rem; font-size: .74rem; }
.hashpair .bad { background: var(--red-bg); color: var(--red); }
.hashpair .ok { background: var(--green-bg); color: var(--green); }
.hashpair span { display: block; font-family: "Source Sans Pro", sans-serif; font-weight: 600; margin-bottom: 2px; }

/* Tablolar */
.tbl-wrap { border: 1px solid var(--line); border-radius: 10px; overflow: hidden; background: var(--surface); }
.tbl { width: 100%; border-collapse: collapse; font-size: .85rem; }
.tbl th { text-align: left; font-weight: 600; font-size: .74rem; color: var(--muted); background: #FBFAF8;
          padding: .6rem .9rem; border-bottom: 1px solid var(--line); white-space: nowrap; }
.tbl td { padding: .65rem .9rem; border-bottom: 1px solid var(--line); vertical-align: middle; }
.tbl tr:last-child td { border-bottom: 0; }
.tbl .r { text-align: right; font-variant-numeric: tabular-nums; }
.tbl .hl td { background: #FBFAF8; }
.tag { font-size: .72rem; font-weight: 600; padding: 2px 8px; border-radius: 4px; white-space: nowrap; }
.tag-sealed { background: var(--soft); color: var(--muted); }
.tag-open { background: var(--green-bg); color: var(--green); }
.tag-out { background: var(--red-bg); color: var(--red); }
.tag-win { background: var(--ink); color: #fff; }
.tag-type { background: var(--soft); color: var(--ink); font-family: "Source Code Pro", monospace; font-weight: 500; }

/* Müdahale testi zincir şeridi */
.chainstrip { display: flex; align-items: center; overflow-x: auto; padding: 4px 0 10px; }
.chainstrip .blk { flex: 0 0 auto; min-width: 128px; border: 1px solid var(--line); background: var(--surface);
                   border-radius: 8px; padding: .55rem .7rem; font-size: .78rem; }
.chainstrip .blk b { display: block; font-size: .85rem; }
.chainstrip .blk.bad { border-color: var(--red); background: var(--red-bg); color: var(--red); }
.chainstrip .link { flex: 0 0 22px; height: 2px; background: var(--line-strong); }
.chainstrip .link.bad { background: var(--red); }
.errs { font-size: .82rem; color: var(--red); margin: .2rem 0 0; padding-left: 1.1rem; }
</style>
""")

# ---------------------------------------------------------------------------
# Ortak zincir (tüm sekmeler) ve sekmeye özel oturum durumu
# ---------------------------------------------------------------------------


@st.cache_resource
def get_chain() -> Blockchain:
    """Tüm tarayıcı sekmeleri aynı Blockchain nesnesini paylaşır.
    Defter yüklenirken kriptografi + ihale kurallarıyla baştan doğrulanır."""
    return Blockchain(LEDGER_PATH, rule_check=validate_rules)


def ledger_signature():
    try:
        stat = os.stat(LEDGER_PATH)
        return (stat.st_mtime_ns, stat.st_size)
    except FileNotFoundError:
        return None


@st.fragment(run_every=2)
def ledger_watch():
    """Hata ekranında: defter dosyası yeniden değişirse (düzeltildi, seed.py) sayfayı yeniden dene."""
    if ledger_signature() != st.session_state.broken_signature:
        st.rerun()


def show_chain_error(error: InvalidChainError) -> None:
    # Bozuk zincir üzerinde ihale sonucu hesaplanmaz; düğüm çalışmayı reddeder
    st.error("**Defter doğrulanamadı.** `ledger.json` dosyası değiştirilmiş ya da kurallara aykırı "
             "işlem içeriyor; bu yüzden uygulama bu zinciri kabul etmiyor.")
    for report in error.reports:
        st.markdown(f"- **Blok #{report['index']}:** {', '.join(report['errors'])}")
    st.session_state.broken_signature = ledger_signature()
    ledger_watch()
    st.stop()


try:
    chain = get_chain()
except InvalidChainError as error:
    show_chain_error(error)
# Defter dosyası dışarıdan değiştiyse yeniden okunur ve baştan doğrulanır
load_error = chain.reload_if_changed()
if load_error is not None:
    show_chain_error(load_error)
st.session_state.chain_version = chain.version


def chain_guard() -> None:
    """Otomatik yenilenen parçaların başında çağrılır: defter dışarıdan değiştiyse
    ya da bozulduysa yalnızca parçayı değil tüm sayfayı yeniden çizer."""
    if chain.reload_if_changed() is not None or st.session_state.chain_version != chain.version:
        st.rerun()


AUDIT = st.query_params.get("audit") == "1"

# Her sekmenin cüzdanı ve gizli notları yalnızca o sekmenin oturumunda tutulur
st.session_state.setdefault("wallet", None)
st.session_state.setdefault("notes", {})          # auction_id -> {bid_amount, salt}
st.session_state.setdefault("view", "list")       # list | detail | explorer
st.session_state.setdefault("selected", None)
st.session_state.setdefault("new_sk", None)
st.session_state.setdefault("toast", None)
st.session_state.setdefault("action_error", None)
st.session_state.setdefault("detail_phase", None)


# ---------------------------------------------------------------------------
# Küçük yardımcılar
# ---------------------------------------------------------------------------

def esc(text) -> str:
    """Kullanıcı girdisini HTML içine güvenle basmak için."""
    return html.escape(str(text))


def tl(amount: int) -> str:
    """1250 -> '1.250 ₺'"""
    return f"{amount:,}".replace(",", ".") + " ₺"


def short(address: str) -> str:
    return f"{address[:6]}…{address[-4:]}" if address else "-"


def who(address: str, me: str = None) -> str:
    """Kısaltılmış adres + 'Göster' düğmesi; açılınca tam adres görünür (hx ile aynı yapı)."""
    you = '<span class="you">Siz</span>' if me and address == me else ""
    return (f'<details class="hx"><summary title="Tam adresi göster"><span class="addr short">{short(address)}</span>'
            f'</summary><div class="hx-full"><span class="mono sel">{address}</span></div></details>{you}')


def hx(value: str, n: int = 12, extra: str = "") -> str:
    """Kısaltılmış özet + 'Göster' düğmesi. Açılınca tam değer görünür ve tek tıkla seçilir
    (kopyalamak için). Saf HTML <details> olduğu için JavaScript gerektirmez."""
    return (f'<details class="hx"><summary title="Tam değeri göster"><span class="mono short">{value[:n]}…</span>'
            f'</summary><div class="hx-full"><span class="mono sel">{value}</span>{extra}</div></details>')


def commit_proof(auction_id: str, address: str, reveal: dict, on_chain: str) -> str:
    """Açılmış teklifte herkesin kendisinin tekrarlayabileceği doğrulama satırı."""
    computed = commitment_hash(auction_id, address, reveal["bid_amount"], reveal["salt"])
    ok = computed == on_chain
    mark = ('<b class="ok">✓ Zincirdeki mühürle eşleşiyor</b>' if ok
            else '<b class="bad">✗ Zincirdeki mühürle eşleşmiyor</b>')
    return (f'<div class="proof"><span class="k">Doğrulama</span>'
            f'<span class="mono sel">SHA256("{esc(auction_id)}||{address}||{reveal["bid_amount"]}||{esc(reveal["salt"])}")</span>'
            f'<span class="mono">= {computed}</span>{mark}</div>')


def fmt_time(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%d.%m.%Y %H:%M")


def ago(ts: float) -> str:
    seconds = int(time.time() - ts)
    if seconds < 60:
        return f"{max(seconds, 0)} sn önce"
    if seconds < 3600:
        return f"{seconds // 60} dk önce"
    if seconds < 86400:
        return f"{seconds // 3600} sa önce"
    return fmt_time(ts)


def countdown(deadline) -> str:
    """Bitiş zamanına kalan süreyi okunur biçimde döndürür; son dakikada kırmızı."""
    if deadline is None:
        return "Süresiz"
    left = int(deadline - time.time())
    if left <= 0:
        return "Doldu"
    days, rem = divmod(left, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, seconds = divmod(rem, 60)
    if days:
        text = f"{days} gün {hours} sa"
    elif hours:
        text = f"{hours} sa {minutes} dk"
    elif minutes:
        text = f"{minutes} dk {seconds:02d} sn"
    else:
        text = f"{seconds} sn"
    return f'<span class="urgent">{text}</span>' if left < 60 else text


def status_pill(phase: str) -> str:
    return f'<span class="status status-{phase}">{STATUS[phase][0]}</span>'


def md(markup: str) -> None:
    st.markdown(markup, unsafe_allow_html=True)


def my_address():
    return st.session_state.wallet.address if st.session_state.wallet else None


def get_auctions() -> dict:
    return build_auctions(chain.all_transactions())


def go(view: str, selected=None) -> None:
    st.session_state.view = view
    st.session_state.selected = selected
    st.session_state.action_error = None
    st.session_state.scroll_top = True
    st.rerun()


def scroll_to_top() -> None:
    """Sayfa değişince görünümü en üste taşır (Streamlit kaydırma konumunu varsayılan olarak korur)."""
    with st.container(key="scrolltop"):
        st.iframe(f"<script>/*{time.time()}*/ window.parent.document"
                  ".querySelector('[data-testid=stMain]')?.scrollTo(0, 0);</script>", height=1)


def send(tx_type: str, auction_id: str, payload: dict):
    """Aktif cüzdanla imzala ve zincire gönder. Geçerliyse blok anında kazılır."""
    tx = st.session_state.wallet.create_transaction(tx_type, auction_id, payload)
    return chain.submit_transaction(tx, validate_rules)


def auto_reveal() -> bool:
    """Açılış fazına geçmiş ihalelerde bu sekmede saklanan (tutar, salt) ile REVEAL işlemini
    otomatik imzalayıp gönderir. Gizli değerler sekmeden hiç çıkmaz; işlemi teklif verenin
    kendi cüzdanı imzalar. Bir şey gönderildiyse True döner."""
    wallet = st.session_state.wallet
    notes = st.session_state.notes
    if wallet is None or not notes:
        return False
    auctions = get_auctions()
    changed = False
    for aid, note in notes.items():
        auction = auctions.get(aid)
        if note.get("done") or note.get("error") or auction is None or auction["phase"] != REVEAL:
            continue
        if wallet.address in auction["reveals"] or wallet.address not in auction["commits"]:
            note["done"] = True
            continue
        ok, message, block = send("REVEAL", aid, {"bid_amount": note["bid_amount"], "salt": note["salt"]})
        if ok:
            note["done"] = True
            st.session_state.toast = f'Mührünüz otomatik açıldı · {auction["title"]} · Blok #{block.index}'
        else:
            note["error"] = message
        changed = True
    return changed


@st.fragment(run_every=2)
def auto_reveal_worker():
    """Hangi sayfada olunursa olunsun iki saniyede bir açılması gereken mühür var mı diye bakar."""
    chain_guard()
    if auto_reveal():
        st.rerun()


def image_file(auction: dict):
    path = auction.get("image_path")
    full = os.path.join(BASE_DIR, path) if path else None
    return full if full and os.path.exists(full) else None


NO_IMAGE_ICON = ('<svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
                 'stroke-width="1.5"><rect x="3" y="4" width="18" height="16" rx="2"/>'
                 '<circle cx="9" cy="10" r="2"/><path d="M21 17l-5-5-9 8"/></svg>')

SEAL_LOGO = ('<svg width="30" height="30" viewBox="0 0 30 30" aria-hidden="true">'
             '<circle cx="15" cy="15" r="14" fill="#1B1B1A"/>'
             '<circle cx="15" cy="15" r="10.5" fill="none" stroke="#F7F6F3" stroke-width="1" stroke-dasharray="1.6 1.6"/>'
             '<text x="15" y="19.6" text-anchor="middle" font-family="Georgia, serif" font-size="13" '
             'fill="#F7F6F3">M</text></svg>')


# ---------------------------------------------------------------------------
# Diyaloglar
# ---------------------------------------------------------------------------

COMMIT_DURATIONS = {120: "2 dakika", 300: "5 dakika", 900: "15 dakika", 3600: "1 saat",
                    86400: "1 gün", 259200: "3 gün", 604800: "7 gün"}
REVEAL_DURATIONS = {60: "1 dakika", 180: "3 dakika", 600: "10 dakika", 3600: "1 saat", 86400: "1 gün"}


@st.dialog("Yeni ihale oluştur", width="medium")
def new_auction_dialog():
    st.caption("İhale, cüzdanınızla imzalanıp zincire yazılır. Yayınlandıktan sonra bilgileri değiştirilemez.")
    title = st.text_input("Ürün adı", max_chars=80, placeholder="Örn. 1960'lar mekanik cep saati")
    description = st.text_area("Açıklama", max_chars=500, height=110,
                               placeholder="Durumu, ölçüleri, varsa sertifikası…")
    min_bid = st.number_input("Taban fiyat (₺)", min_value=0, value=1000, step=50)
    c1, c2 = st.columns(2)
    commit_secs = c1.selectbox("Teklif toplama süresi", list(COMMIT_DURATIONS), index=2,
                               format_func=COMMIT_DURATIONS.get)
    reveal_secs = c2.selectbox("Açılış süresi", list(REVEAL_DURATIONS), index=1,
                               format_func=REVEAL_DURATIONS.get,
                               help="Teklif verenlerin mühürlerini açması için tanınan süre. "
                                    "Mühürler teklif verenin sekmesi açıksa otomatik açılır.")
    photo = st.file_uploader("Fotoğraf", type=["png", "jpg", "jpeg", "webp"],
                             help="Fotoğraf sunucuda saklanır; zincire yalnızca SHA-256 özeti yazılır.")
    if st.button("İhaleyi yayınla", type="primary", width="stretch"):
        if not title.strip():
            st.error("Ürün adı boş bırakılamaz.")
            return
        # Süreler zincire mutlak bitiş zamanı olarak yazılır; fazlar bu zamanlarda kendiliğinden ilerler
        commit_end = int(time.time()) + commit_secs
        payload = {"title": title.strip(), "description": description.strip(), "min_bid": int(min_bid),
                   "commit_end": commit_end, "reveal_end": commit_end + reveal_secs}
        if photo is not None:
            data = photo.getvalue()
            digest = image_hash(data)
            rel_path = f"uploads/{digest}{os.path.splitext(photo.name)[1].lower()}"
            with open(os.path.join(BASE_DIR, rel_path), "wb") as f:
                f.write(data)
            payload["image_path"] = rel_path
            payload["image_hash"] = digest
        auction_id = "IHL-" + secrets.token_hex(4).upper()
        ok, message, block = send("CREATE_AUCTION", auction_id, payload)
        if ok:
            st.session_state.toast = f"İhale yayınlandı · Blok #{block.index}"
            go("detail", auction_id)
        else:
            st.error(message)


@st.dialog("Cüzdanınız hazır", dismissible=False)
def private_key_dialog():
    md('<div class="box-text" style="font-size:.9rem">Aşağıdaki özel anahtar cüzdanınızın tek erişim '
       'yoludur. Sunucuda saklanmaz ve kaybedilirse kurtarılamaz. Aynı cüzdanı başka bir sekmede '
       'açmak için bu anahtarı kullanın.</div>')
    st.code(st.session_state.new_sk, language=None, wrap_lines=True)
    md(f'<div class="seller" style="margin:-.2rem 0 .6rem">Adres: {who(st.session_state.wallet.address)}</div>')
    saved = st.checkbox("Özel anahtarımı güvenli bir yere kaydettim")
    if st.button("Devam et", type="primary", width="stretch", disabled=not saved):
        st.session_state.new_sk = None
        st.rerun()


# ---------------------------------------------------------------------------
# Üst bar
# ---------------------------------------------------------------------------

# Cüzdan işlemleri callback olarak çalışır: böylece işlemden sonra menü (popover) kapatılabilir
def set_wallet(wallet, new_sk=None) -> None:
    st.session_state.wallet = wallet
    st.session_state.new_sk = new_sk
    st.session_state.notes = {}
    st.session_state.action_error = None
    st.session_state.wallet_menu = False


def create_wallet_cb() -> None:
    wallet = Wallet.create()
    set_wallet(wallet, new_sk=wallet.sk)


def open_wallet_cb() -> None:
    sk = st.session_state.get("sk_input", "").strip().lower().removeprefix("0x")
    if is_valid_private_key(sk):
        st.session_state.sk_input = ""
        st.session_state.sk_error = False
        set_wallet(Wallet(sk))
    else:
        st.session_state.sk_error = True


def disconnect_cb() -> None:
    set_wallet(None)


def wallet_menu():
    wallet = st.session_state.wallet
    label = short(wallet.address) if wallet else "Cüzdan bağla"
    menu = st.popover(label, icon=":material/account_balance_wallet:", width="content",
                      key="wallet_menu", on_change="rerun")
    if wallet is None:
        with menu:
            md('<div class="box-title">Cüzdan bağla</div>'
               '<div class="box-text">Cüzdan yalnızca bu sekmede etkindir.</div>')
            st.button("Yeni cüzdan oluştur", type="primary", width="stretch", on_click=create_wallet_cb)
            md('<div class="muted" style="text-align:center;font-size:.78rem;margin:.2rem 0">veya</div>')
            st.text_input("Özel anahtar", type="password", placeholder="64 karakterlik hex anahtar",
                          key="sk_input")
            if st.session_state.get("sk_error"):
                md('<div style="color:var(--red);font-size:.8rem;margin:-.3rem 0 .4rem">'
                   'Geçerli bir özel anahtar değil.</div>')
            st.button("Anahtarla aç", width="stretch", on_click=open_wallet_cb)
    else:
        with menu:
            md(f'<div class="eyebrow">Bağlı cüzdan</div>'
               f'<div style="margin:.35rem 0 .1rem">{who(wallet.address)}</div>')
            st.code(wallet.address, language=None)
            md(f'<div class="eyebrow">Açık anahtar</div>'
               f'<div class="muted" style="margin:.25rem 0 .6rem">{hx(wallet.pk, 24)}</div>')
            with st.expander("Özel anahtarı göster"):
                st.caption("Bu anahtarı kimseyle paylaşmayın.")
                st.code(wallet.sk, language=None)
            st.button("Bağlantıyı kes", icon=":material/logout:", width="stretch", on_click=disconnect_cb)


def top_bar():
    active = "explorer" if st.session_state.view == "explorer" else "list"
    # Etkin menü öğesi koyu yazı ve hafif zeminle gösterilir
    st.html(f"<style>.st-key-nav_{active} button {{ background: var(--soft) !important; }}"
            f".st-key-nav_{active} button p {{ color: var(--ink) !important; font-weight: 600 !important; }}</style>")

    # Solda logo + menü, sağda cüzdan + İhale oluştur (esnek yatay satır)
    with st.container(key="topbar", horizontal=True, vertical_alignment="center", gap="small"):
        audit = '<span class="audit-tag">Denetim modu</span>' if AUDIT else ""
        st.markdown(f'<div class="brand">{SEAL_LOGO}<span class="brand-name">Mühür</span>{audit}</div>',
                    unsafe_allow_html=True, width="content")
        if st.button("İhaleler", type="tertiary", key="nav_list"):
            go("list")
        if st.button("Zincir gezgini", type="tertiary", key="nav_explorer"):
            go("explorer")
        st.space("stretch")
        wallet_menu()
        if st.button("İhale oluştur", type="primary", icon=":material/add:", key="create_btn"):
            if st.session_state.wallet is None:
                st.toast("İhale oluşturmak için önce cüzdan bağlayın.", icon=":material/info:")
            else:
                new_auction_dialog()


# ---------------------------------------------------------------------------
# İhale listesi
# ---------------------------------------------------------------------------

FILTERS = {"Tümü": None, "Teklif toplanıyor": COMMIT, "Açılış fazı": REVEAL, "Sonuçlanan": CLOSED}


def card_deadline(auction: dict) -> tuple:
    """Kartın sağ alt bilgisi: aktif fazın kalan süresi ya da kazanan teklif."""
    phase = auction["phase"]
    if phase == CLOSED:
        winner = compute_result(auction)["winner"]
        return "Kazanan teklif", tl(winner["bid_amount"]) if winner else "Yok"
    return "Kalan süre", countdown(auction["phase_ends_at"])


def auction_card(auction: dict, me):
    aid = auction["auction_id"]
    with st.container(key=f"card_{aid}"):
        img = image_file(auction)
        if img:
            st.image(img, width="stretch")
        else:
            md(f'<div class="noimg">{NO_IMAGE_ICON}Görsel yok</div>')
        if me == auction["creator_address"]:
            mine = '<span class="mine">Sizin ihaleniz</span>'
        elif me in auction["commits"]:
            mine = '<span class="mine">Teklifiniz var</span>'
        else:
            mine = ""
        label, value = card_deadline(auction)
        md(f'''<div class="card-body">
  <div class="card-top"><span class="lot">LOT {esc(aid)}</span>{status_pill(auction["phase"])}</div>
  <div class="card-title" title="{esc(auction["title"])}">{esc(auction["title"])}</div>
  <div class="card-meta">
    <div><div class="k">Taban fiyat</div><div class="v">{tl(auction["min_bid"])}</div></div>
    <div class="r"><div class="k">{label}</div><div class="v">{value}</div></div>
  </div>
  <div class="card-foot"><span>{len(auction["commits"])} mühürlü teklif</span>{mine}</div>
</div>''')
        # Görünmez buton kartın tamamını kaplar: kartın herhangi bir yerine tıklamak ihaleyi açar
        if st.button(f"{auction['title']} ihalesini incele", key=f"open_{aid}"):
            go("detail", aid)


@st.fragment(run_every=2)
def auction_grid(phase_filter):
    chain_guard()
    auctions = sorted(get_auctions().values(), key=lambda a: a["created_at"], reverse=True)
    visible = [a for a in auctions if phase_filter is None or a["phase"] == phase_filter]
    if not auctions:
        md(f'''<div class="empty">{SEAL_LOGO}<h3>Henüz ihale yok</h3>
<div class="muted">Cüzdan bağlayıp <b>İhale oluştur</b> ile ilk ihaleyi başlatabilirsiniz.</div></div>''')
        return
    if not visible:
        md('<div class="empty"><h3>Bu filtrede ihale yok</h3>'
           '<div class="muted">Başka bir durum seçmeyi deneyin.</div></div>')
        return
    me = my_address()
    columns = st.columns(3, gap="medium")
    for i, auction in enumerate(visible):
        with columns[i % 3]:
            auction_card(auction, me)


@st.fragment(run_every=2)
def home_stats():
    chain_guard()
    auctions = get_auctions().values()
    active = sum(1 for a in auctions if a["phase"] != CLOSED)
    sealed = sum(len(a["commits"]) for a in auctions)
    height = len(chain.get_blocks()) - 1
    md(f'''<div class="stats" style="--n:3">
<div><div class="k">Aktif ihale</div><div class="v">{active}</div></div>
<div><div class="k">Mühürlü teklif</div><div class="v">{sealed}</div></div>
<div><div class="k">Son blok</div><div class="v">#{height}</div></div></div>''')


def list_view():
    left, right = st.columns([1.5, 1], vertical_alignment="bottom", gap="large")
    with left:
        md('<div class="eyebrow">Kapalı zarf açık artırma</div>')
        st.markdown("# Güncel ihaleler")
        md('<div class="lead">Teklifler mühürlenerek verilir; açılış fazına kadar kimse tutarı göremez. '
           'Her işlem imzalı olarak zincire yazılır.</div>')
    with right:
        home_stats()
    st.write("")
    choice = st.segmented_control("Durum", list(FILTERS), default="Tümü", key="filter",
                                  label_visibility="collapsed")
    auction_grid(FILTERS.get(choice or "Tümü"))


# ---------------------------------------------------------------------------
# İhale detayı
# ---------------------------------------------------------------------------

def end_text(deadline, default: str) -> str:
    """Adım göstergesi için bitiş saati: bugünse yalnızca saat, değilse tarih + saat."""
    if deadline is None:
        return default
    dt = datetime.fromtimestamp(deadline)
    same_day = dt.date() == datetime.now().date()
    return f'{dt.strftime("%H:%M" if same_day else "%d.%m %H:%M")} bitiş'


def steps_html(auction: dict) -> str:
    phase = auction["phase"]
    order = [COMMIT, REVEAL, CLOSED]
    texts = {COMMIT: ("Teklif toplama", end_text(auction["commit_end"], "Mühürlü teklifler")),
             REVEAL: ("Açılış", end_text(auction["reveal_end"], "Mühürler açılır")),
             CLOSED: ("Sonuç", "Kazanan belirlenir")}
    current = order.index(phase)
    items = []
    for i, p in enumerate(order):
        cls = "done" if i < current or phase == CLOSED else ("current" if i == current else "todo")
        items.append(f'<li class="{cls}"><b>{texts[p][0]}</b>{texts[p][1]}</li>')
    return f'<ol class="steps">{"".join(items)}</ol>'


def phase_guard(auction: dict) -> None:
    """Faz başka bir sekmede değiştiyse işlem kutusunu da yenilemek için tüm sayfayı yeniden çiz."""
    if auction["phase"] != st.session_state.detail_phase:
        st.rerun()


@st.fragment(run_every=2)
def detail_summary(auction_id: str):
    chain_guard()
    auction = get_auctions()[auction_id]
    phase_guard(auction)
    md(steps_html(auction))
    cells = [("Taban fiyat", tl(auction["min_bid"])),
             ("Mühürlü teklif", len(auction["commits"])),
             ("Açılan teklif", len(auction["reveals"]))]
    if auction["phase"] != CLOSED:
        cells.append(("Kalan süre", countdown(auction["phase_ends_at"])))
    md(f'<div class="stats" style="--n:{len(cells)}">'
       + "".join(f'<div><div class="k">{k}</div><div class="v">{v}</div></div>' for k, v in cells)
       + "</div>")
    if auction["phase"] == CLOSED:
        result = compute_result(auction)
        st.write("")
        if result["winner"]:
            w = result["winner"]
            md(f'''<div class="result"><div class="eyebrow">Kazanan teklif</div>
<div class="amount">{tl(w["bid_amount"])}</div>
<div class="seller">{who(w["address"], my_address())} · taahhüt Blok #{w["block_index"]}</div></div>''')
        else:
            md('<div class="result" style="border-left-color:var(--faint)"><div class="eyebrow">Sonuç</div>'
               '<div class="amount">Kazanan yok</div>'
               '<div class="seller">Taban fiyatı karşılayan açılmış teklif bulunmuyor.</div></div>')


@st.fragment(run_every=2)
def bid_history(auction_id: str):
    chain_guard()
    auction = get_auctions()[auction_id]
    phase_guard(auction)
    me = my_address()
    st.markdown("### Teklif kayıtları")
    if not auction["commits"]:
        md('<div class="tbl-wrap"><div style="padding:1.4rem;text-align:center" class="muted">'
           'Henüz teklif verilmedi.</div></div>')
        return
    winner = None
    if auction["phase"] == CLOSED and compute_result(auction)["winner"]:
        winner = compute_result(auction)["winner"]["address"]
    rows = []
    commits = sorted(auction["commits"].items(), key=lambda kv: (kv[1]["block_index"], kv[1]["order"]))
    for address, commit in commits:
        reveal = auction["reveals"].get(address)
        if address == winner:
            tag = '<span class="tag tag-win">Kazanan</span>'
        elif reveal:
            tag = '<span class="tag tag-open">Açıldı</span>'
        elif auction["phase"] == CLOSED:
            tag = '<span class="tag tag-out">Elendi</span>'
        else:
            tag = '<span class="tag tag-sealed">Mühürlü</span>'
        amount = tl(reveal["bid_amount"]) if reveal else '<span class="muted">••••</span>'
        row_cls = ' class="hl"' if address == me else ""
        rows.append(f'<tr{row_cls}><td>{who(address, me)}</td><td>{ago(commit["timestamp"])}</td>'
                    f'<td>#{commit["block_index"]}</td>'
                    f'<td class="muted">{hx(commit["commitment_hash"], 14, commit_proof(auction_id, address, reveal, commit["commitment_hash"]) if reveal else "")}</td>'
                    f'<td>{tag}</td><td class="r">{amount}</td></tr>')
    md('<div class="tbl-wrap"><table class="tbl"><thead><tr><th>Teklif veren</th><th>Zaman</th>'
       '<th>Blok</th><th>Taahhüt özeti</th><th>Durum</th><th class="r">Tutar</th></tr></thead>'
       f'<tbody>{"".join(rows)}</tbody></table></div>')


def box_header(title: str, text: str = "") -> None:
    md(f'<div class="box-title">{title}</div>' + (f'<div class="box-text">{text}</div>' if text else ""))


def show_action_error() -> None:
    err = st.session_state.action_error
    if not err:
        return
    st.error(err["message"])
    if err.get("computed"):
        md(f'''<div class="hashpair">
<div class="bad"><span>Girdiğiniz değerlerden hesaplanan</span><div class="mono">{err["computed"]}</div></div>
<div class="ok"><span>Zincirdeki taahhüt</span><div class="mono">{err["on_chain"]}</div></div></div>''')


def creator_actions(auction: dict):
    phase = auction["phase"]
    timed = auction["phase_ends_at"] is not None
    if phase == COMMIT:
        box_header("Bu ihale size ait",
                   ("Teklif toplama süresi dolunca açılış fazı kendiliğinden başlar. "
                    "İsterseniz teklif toplamayı şimdi bitirebilirsiniz." if timed else
                    "Teklif toplamayı bitirdiğinizde teklif verenler mühürlerini açabilir.")
                   + " Kendi ihalenize teklif veremezsiniz.")
    elif phase == REVEAL:
        box_header("Açılış fazı sürüyor",
                   f'{len(auction["reveals"])} / {len(auction["commits"])} teklif açıldı. '
                   + ("Süre dolunca ihale kendiliğinden sonuçlanır; açılmayan teklifler elenir." if timed else
                      "Sonuçlandırdığınızda açılmayan teklifler elenir."))
    else:
        box_header("İhale sonuçlandı", "Bu ihalenin fazı artık değiştirilemez.")
        return
    labels = {REVEAL: "Teklif toplamayı şimdi bitir", CLOSED: "İhaleyi şimdi sonuçlandır"}
    next_phase = NEXT_PHASE[phase]
    st.write("")
    # Süreli ihalede erken bitirmek isteğe bağlı bir işlem olduğu için ikincil buton
    if st.button(labels[next_phase], type="secondary" if timed else "primary", width="stretch"):
        ok, message, block = send("CHANGE_PHASE", auction["auction_id"], {"new_phase": next_phase})
        if ok:
            st.session_state.toast = f"Faz güncellendi · Blok #{block.index}"
            st.session_state.action_error = None
        else:
            st.session_state.action_error = {"message": message}
        st.rerun()


def receipt(auction: dict, address: str, note) -> None:
    commit = auction["commits"][address]
    rows = [("Taahhüt", hx(commit["commitment_hash"], 20)),
            ("Blok", f'#{commit["block_index"]}')]
    if note:
        rows = [("Teklif", f'<b>{tl(note["bid_amount"])}</b>'),
                ("Salt", f'<span class="mono">{note["salt"]}</span>')] + rows
    md('<dl class="kv">' + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in rows) + "</dl>")


def bidder_actions(auction: dict, address: str):
    aid = auction["auction_id"]
    phase = auction["phase"]
    note = st.session_state.notes.get(aid)
    committed = address in auction["commits"]
    revealed = address in auction["reveals"]

    if phase == COMMIT and not committed:
        box_header("Mühürlü teklif ver",
                   f'En az {tl(auction["min_bid"])}. Tutarınız zincire yazılmaz; yalnızca mühür özeti yazılır.')
        with st.form(f"commit_{aid}", border=False):
            bid = st.number_input("Teklif tutarı (₺)", min_value=int(auction["min_bid"]),
                                  value=int(auction["min_bid"]), step=50)
            if st.form_submit_button("Teklifi mühürle", type="primary", width="stretch",
                                     icon=":material/lock:"):
                salt = generate_salt()
                ok, message, block = send("COMMIT", aid, {"commitment_hash": commitment_hash(aid, address, int(bid), salt)})
                if ok:
                    st.session_state.notes[aid] = {"bid_amount": int(bid), "salt": salt}
                    st.session_state.toast = f"Teklifiniz mühürlendi · Blok #{block.index}"
                    st.session_state.action_error = None
                else:
                    st.session_state.action_error = {"message": message}
                st.rerun()
        show_action_error()

    elif phase == COMMIT:
        if note:
            box_header("Teklifiniz mühürlendi",
                       "Açılış fazı başladığında mührünüz bu sekmeden otomatik olarak açılır. "
                       "Sekmeyi kapatırsanız aşağıdaki tutar ve salt ile elle açabilirsiniz; "
                       "bu iki değer yalnızca bu sekmede saklanır.")
        else:
            box_header("Teklifiniz mühürlendi",
                       "Bu sekmede teklif bilgileriniz yok. Açılış fazında, teklif verirken "
                       "kaydettiğiniz tutar ve salt ile mührünüzü elle açmanız gerekecek.")
        receipt(auction, address, note)

    elif phase == REVEAL and not committed:
        box_header("Teklif toplama sona erdi", "Bu ihaleye teklif vermediniz.")

    elif phase == REVEAL and not revealed:
        if note and note.get("error"):
            reason = f'Otomatik açma başarısız oldu: {esc(note["error"])}'
        else:
            reason = "Bu sekmede teklif bilgileriniz bulunmadığı için mührü otomatik açamadık."
        box_header("Mührünüzü elle açın",
                   f"{reason} Teklif verirken kaydettiğiniz tutar ve salt değerini girin; "
                   "değerler mühürle birebir eşleşmelidir.")
        with st.form(f"reveal_{aid}", border=False):
            bid = st.number_input("Teklif tutarı (₺)", min_value=0,
                                  value=int(note["bid_amount"]) if note else 0, step=50)
            salt = st.text_input("Salt", value=note["salt"] if note else "",
                                 placeholder="Teklif verirken oluşturulan 32 karakterlik değer")
            if st.form_submit_button("Mührü aç", type="primary", width="stretch", icon=":material/lock_open:"):
                salt = salt.strip()
                ok, message, block = send("REVEAL", aid, {"bid_amount": int(bid), "salt": salt})
                if ok:
                    st.session_state.toast = f"Teklifiniz açıldı · Blok #{block.index}"
                    st.session_state.action_error = None
                else:
                    computed, on_chain = check_reveal(auction, address, int(bid), salt)
                    mismatch = computed != on_chain
                    st.session_state.action_error = {
                        "message": "Mühür eşleşmedi. Tutar veya salt hatalı." if mismatch else message,
                        "computed": computed if mismatch else None,
                        "on_chain": on_chain,
                    }
                st.rerun()
        show_action_error()

    elif phase == REVEAL:
        box_header("Teklifiniz açıldı", f'Açılan tutar: <b>{tl(auction["reveals"][address]["bid_amount"])}</b>. '
                   + ("Açılış süresi dolunca sonuç ilan edilir." if auction["phase_ends_at"] else
                      "İhale sahibinin sonuçlandırmasını bekleyin."))

    else:  # CLOSED
        result = compute_result(auction)
        if not committed:
            box_header("İhale sonuçlandı", "Bu ihaleye katılmadınız.")
        elif result["winner"] and result["winner"]["address"] == address:
            box_header("Tebrikler, ihaleyi kazandınız",
                       f'Kazanan teklifiniz: <b>{tl(result["winner"]["bid_amount"])}</b>.')
        elif address in result["eliminated"]:
            box_header("Teklifiniz elendi", "Açılış fazında mührünüzü açmadığınız için teklifiniz değerlendirilmedi.")
        else:
            box_header("Teklifiniz kazanmadı", "Daha yüksek ya da daha erken mühürlenmiş eşit bir teklif kazandı.")


def detail_view(auction_id: str):
    auction = get_auctions().get(auction_id)
    if st.button("Tüm ihaleler", type="tertiary", icon=":material/arrow_back:"):
        go("list")
    if auction is None:
        st.error("İhale bulunamadı.")
        return
    st.session_state.detail_phase = auction["phase"]

    left, right = st.columns([1.1, 1], gap="large")
    with left:
        with st.container(key="hero"):
            img = image_file(auction)
            if img:
                st.image(img, width="stretch")
            else:
                md(f'<div class="noimg hero-noimg">{NO_IMAGE_ICON}Görsel yok</div>')
        if auction.get("image_hash"):
            file_digest = None
            if img:
                with open(img, "rb") as f:
                    file_digest = image_hash(f.read())
            intact = file_digest == auction["image_hash"]
            cls, label = ("", "Görsel doğrulandı") if intact else (" bad", "Görsel zincirdeki özetle eşleşmiyor")
            detail = (f'<div class="proof"><span class="k">Dosyadan hesaplanan SHA-256</span>'
                      f'<span class="mono sel">{file_digest or "Dosya bulunamadı"}</span></div>')
            md(f'<div class="verify{cls}"><b>{label}</b><span class="muted">SHA-256</span>'
               f'{hx(auction["image_hash"], 16, detail)}</div>')
        if auction["description"]:
            st.markdown("### Açıklama")
            md(f'<div style="white-space:pre-line">{esc(auction["description"])}</div>')

    with right:
        md(f'''<div class="card-top" style="justify-content:flex-start;gap:12px">
<span class="lot">LOT {esc(auction_id)}</span>{status_pill(auction["phase"])}</div>
<div class="title-xl">{esc(auction["title"])}</div>
<div class="seller">Satıcı {who(auction["creator_address"], my_address())}
 · {fmt_time(auction["created_at"])} · Blok #{auction["created_block"]}</div>''')
        detail_summary(auction_id)
        wallet = st.session_state.wallet
        # Sonuçlanmış ihalede cüzdansız ziyaretçiye gösterilecek bir işlem yok
        if not (wallet is None and auction["phase"] == CLOSED):
            action_box(auction, wallet)

    st.write("")
    bid_history(auction_id)


def action_box(auction: dict, wallet) -> None:
    st.write("")
    with st.container(key="actionbox"):
        if wallet is None and auction["phase"] == COMMIT:
            box_header("Teklif vermek için cüzdan bağlayın",
                       "Sağ üstteki <b>Cüzdan bağla</b> menüsünden yeni bir cüzdan oluşturabilir "
                       "ya da özel anahtarınızla giriş yapabilirsiniz.")
        elif wallet is None:
            box_header("Teklif toplama sona erdi",
                       "Bu ihaleye teklif verdiyseniz mührünüzü açmak için cüzdanınızı bağlayın.")
        elif wallet.address == auction["creator_address"]:
            creator_actions(auction)
            show_action_error()
        else:
            bidder_actions(auction, wallet.address)


# ---------------------------------------------------------------------------
# Zincir gezgini + gizli denetim modu (?audit=1)
# ---------------------------------------------------------------------------

def tx_label(block) -> str:
    if not block.transactions:
        return '<span class="tag tag-type">GENESIS</span>'
    return f'<span class="tag tag-type">{esc(block.transactions[0]["type"])}</span>'


def blocks_table(blocks: list):
    rows = []
    for b in reversed(blocks):
        tx = b.transactions[0] if b.transactions else None
        auction_cell = esc(tx["auction_id"]) if tx else '<span class="muted">—</span>'
        sender = who(tx["sender_address"], my_address()) if tx else '<span class="muted">—</span>'
        merkle = f'<td class="muted">{hx(b.merkle_root, 10)}</td>' if AUDIT else ""
        rows.append(f'<tr><td><b>#{b.index}</b></td><td>{ago(b.timestamp)}</td><td>{tx_label(b)}</td>'
                    f'<td>{auction_cell}</td><td>{sender}</td><td>{hx(b.hash, 12)}</td>'
                    f'{merkle}<td class="r">{f"{b.nonce:,}".replace(",", ".")}</td></tr>')
    merkle_th = "<th>Merkle kökü</th>" if AUDIT else ""
    md('<div class="tbl-wrap"><table class="tbl"><thead><tr><th>Blok</th><th>Zaman</th><th>İşlem</th>'
       f'<th>İhale</th><th>Gönderen</th><th>Blok özeti</th>{merkle_th}<th class="r">Nonce</th></tr></thead>'
       f'<tbody>{"".join(rows)}</tbody></table></div>')


@st.fragment(run_every=2)
def explorer_live():
    chain_guard()
    blocks = chain.get_blocks()
    reports = validate_blocks(blocks, chain.difficulty, validate_rules)
    valid = all(r["ok"] for r in reports)
    tx_count = sum(len(b.transactions) for b in blocks)
    state = ('<span style="color:var(--green)">Doğrulandı</span>' if valid
             else '<span style="color:var(--red)">Bozuk</span>')
    md(f'''<div class="stats" style="--n:4">
<div><div class="k">Blok yüksekliği</div><div class="v">#{blocks[-1].index}</div></div>
<div><div class="k">Toplam işlem</div><div class="v">{tx_count}</div></div>
<div><div class="k">İş kanıtı</div><div class="v">{"0" * chain.difficulty}…</div></div>
<div><div class="k">Zincir bütünlüğü</div><div class="v">{state}</div></div></div>''')
    st.write("")
    if not valid:
        st.error("Zincir doğrulaması başarısız: " +
                 "; ".join(f'Blok #{r["index"]}: {", ".join(r["errors"])}' for r in reports if not r["ok"]))
    st.markdown("### Son bloklar")
    blocks_table(blocks)


def block_inspector(blocks: list):
    st.markdown("### Blok ayrıntısı")
    index = st.selectbox("Blok", range(len(blocks) - 1, -1, -1), format_func=lambda i: f"Blok #{i}",
                         label_visibility="collapsed")
    b = blocks[index]
    rows = [("Blok", f"#{b.index}"), ("Zaman", fmt_time(b.timestamp)),
            ("Blok özeti", f'<span class="mono">{b.hash}</span>'),
            ("Önceki özet", f'<span class="mono">{b.previous_hash}</span>'),
            ("Nonce", str(b.nonce)), ("İşlem sayısı", str(len(b.transactions)))]
    if AUDIT:
        rows.insert(4, ("Merkle kökü", f'<span class="mono">{b.merkle_root}</span>'))
    md('<div class="tbl-wrap" style="padding:.9rem 1.1rem"><dl class="kv" style="grid-template-columns:120px 1fr">'
       + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in rows) + "</dl></div>")
    if AUDIT and b.transactions:
        st.write("")
        st.json(b.transactions, expanded=False)


def chain_strip(blocks: list, reports: list) -> str:
    parts = []
    for i, (b, r) in enumerate(zip(blocks, reports)):
        if i:
            broken_link = any("previous_hash" in e for e in r["errors"])
            parts.append(f'<div class="link{" bad" if broken_link else ""}"></div>')
        parts.append(f'<div class="blk{"" if r["ok"] else " bad"}"><b>#{b.index}</b>'
                     f'<span class="mono">{b.hash[:10]}…</span></div>')
    return f'<div class="chainstrip">{"".join(parts)}</div>'


def tamper_panel():
    blocks = chain.get_blocks()
    md('<div class="box-text" style="margin-bottom:.8rem">Geçmiş bir bloğun verisini değiştirin ve '
       'zincirin bu değişikliği nasıl yakaladığını görün. Test, defterin bellekteki bir kopyasında '
       'çalışır; ortak <span class="mono">ledger.json</span> değişmez.</div>')
    if len(blocks) < 2:
        st.info("Müdahale testi için zincirde en az bir işlem bloğu olmalı.")
        return
    left, right = st.columns([1, 1.25], gap="large")
    with left:
        index = st.selectbox("Değiştirilecek blok", range(1, len(blocks)),
                             format_func=lambda i: f'Blok #{i} · {blocks[i].transactions[0]["type"]} · '
                                                   f'{blocks[i].transactions[0]["auction_id"]}')
        original = blocks[index].transactions[0]["payload"]
        edited = st.text_area("İşlem verisi (payload)", json.dumps(original, indent=2, ensure_ascii=False),
                              height=190, key=f"tamper_{index}")
        remine = st.checkbox("Saldırgan Merkle kökünü yeniden hesaplasın ve bloğu yeniden kazsın")
        run = st.button("Değişikliği uygula ve doğrula", type="primary", width="stretch")
    with right:
        if not run:
            st.markdown("##### Mevcut zincir")
            reports = validate_blocks(blocks, chain.difficulty, validate_rules)
            md(chain_strip(blocks, reports))
            return
        try:
            new_payload = json.loads(edited)
        except json.JSONDecodeError:
            st.error("Geçerli bir JSON değil.")
            return
        tampered = copy.deepcopy(blocks)
        target = tampered[index]
        target.transactions[0]["payload"] = new_payload
        if remine:
            target.merkle_root = target.compute_merkle_root()
            target.mine(chain.difficulty)
        reports = validate_blocks(tampered, chain.difficulty, validate_rules)
        if all(r["ok"] for r in reports):
            st.success("Veri değiştirilmedi; zincir geçerli.")
        else:
            st.error("Zincir kırıldı. Değişiklik tespit edildi.")
        st.markdown("##### Değiştirilen zincir")
        md(chain_strip(tampered, reports))
        r = reports[index]

        def cmp_row(name, stored, recomputed):
            ok = stored == recomputed
            mark = '<span class="tag tag-open">Eşleşiyor</span>' if ok else '<span class="tag tag-out">Uyuşmuyor</span>'
            return (f'<tr><td>{name}</td><td>{hx(stored, 12)}</td>'
                    f'<td>{hx(recomputed, 12)}</td><td>{mark}</td></tr>')

        rows = cmp_row("Merkle kökü", target.merkle_root, r["recomputed_merkle"])
        rows += cmp_row("Blok özeti", target.hash, r["recomputed_hash"])
        if index + 1 < len(tampered):
            rows += cmp_row(f"Blok #{index + 1} → önceki özet", tampered[index + 1].previous_hash, target.hash)
        md('<div class="tbl-wrap"><table class="tbl"><thead><tr><th>Kontrol</th><th>Kayıtlı</th>'
           f'<th>Yeniden hesaplanan</th><th>Sonuç</th></tr></thead><tbody>{rows}</tbody></table></div>')
        broken = [x for x in reports if not x["ok"]]
        if broken:
            items = "".join(f'<li><b>Blok #{x["index"]}:</b> {esc(", ".join(x["errors"]))}</li>' for x in broken)
            md(f'<ul class="errs" style="margin-top:.8rem">{items}</ul>')


def explorer_view():
    md('<div class="eyebrow">Tek düğümlü defter</div>')
    st.markdown("# Zincir gezgini")
    md('<div class="lead">Her işlem gönderildiği anda yeni bir bloğa kazınır. Bloklar özetleriyle '
       'birbirine bağlıdır; geçmişteki tek bir değişiklik tüm zinciri geçersiz kılar.</div>')
    st.write("")
    if AUDIT:
        tab_blocks, tab_inspect, tab_tamper = st.tabs(["Bloklar", "Blok ayrıntısı", "Müdahale testi"])
        with tab_blocks:
            explorer_live()
        with tab_inspect:
            block_inspector(chain.get_blocks())
        with tab_tamper:
            tamper_panel()
    else:
        explorer_live()
        st.write("")
        block_inspector(chain.get_blocks())


# ---------------------------------------------------------------------------
# Sayfa
# ---------------------------------------------------------------------------

top_bar()
auto_reveal()          # sayfa çizilmeden önce bekleyen mühür varsa aç
auto_reveal_worker()   # sayfa açık dururken faz değişirse de aç

if st.session_state.get("scroll_top"):
    st.session_state.scroll_top = False
    scroll_to_top()
if st.session_state.new_sk:
    private_key_dialog()
if st.session_state.toast:
    st.toast(st.session_state.toast, icon=":material/check_circle:")
    st.session_state.toast = None

if st.session_state.view == "detail" and st.session_state.selected:
    detail_view(st.session_state.selected)
elif st.session_state.view == "explorer":
    explorer_view()
else:
    list_view()
