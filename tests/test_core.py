"""Kriptografi, zincir ve ihale kenar durum testleri.

Çalıştırma:  python -m unittest discover -s tests -v
"""

import copy
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from auction import CLOSED, COMMIT, REVEAL, build_auctions, compute_result, validate_rules  # noqa: E402
from blockchain import Block, Blockchain, InvalidChainError, validate_blocks, verify_transaction  # noqa: E402
from crypto_utils import (commitment_hash, generate_salt, merkle_root,  # noqa: E402
                          sha256_hex)
from wallet import (Wallet, address_from_public_key, generate_private_key,  # noqa: E402
                    is_valid_private_key, public_key_from_private, sign_message,
                    verify_signature)


class CryptoTests(unittest.TestCase):
    def test_sha256_known_value(self):
        self.assertEqual(sha256_hex("abc"),
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_salt_is_random_128_bit(self):
        a, b = generate_salt(), generate_salt()
        self.assertEqual(len(a), 32)
        self.assertNotEqual(a, b)

    def test_commitment_binds_auction_and_address(self):
        base = commitment_hash("A1", "0xabc", 100, "s")
        self.assertEqual(base, sha256_hex("A1||0xabc||100||s"))
        self.assertNotEqual(base, commitment_hash("A2", "0xabc", 100, "s"))
        self.assertNotEqual(base, commitment_hash("A1", "0xdef", 100, "s"))
        self.assertNotEqual(base, commitment_hash("A1", "0xabc", 101, "s"))
        self.assertNotEqual(base, commitment_hash("A1", "0xabc", 100, "t"))

    def test_merkle_root(self):
        h = [sha256_hex(x) for x in "abc"]
        self.assertEqual(merkle_root([h[0]]), h[0])
        self.assertEqual(merkle_root(h[:2]), sha256_hex(h[0] + h[1]))
        # Tek sayıda yaprakta son yaprak kendisiyle eşlenir
        expected = sha256_hex(sha256_hex(h[0] + h[1]) + sha256_hex(h[2] + h[2]))
        self.assertEqual(merkle_root(h), expected)
        self.assertEqual(merkle_root([]), sha256_hex(""))


class WalletTests(unittest.TestCase):
    def test_key_derivation_is_deterministic(self):
        sk = generate_private_key()
        self.assertTrue(is_valid_private_key(sk))
        w1, w2 = Wallet(sk), Wallet(sk)
        self.assertEqual(w1.pk, w2.pk)
        self.assertEqual(w1.address, w2.address)
        self.assertEqual(w1.address, "0x" + sha256_hex(bytes.fromhex(w1.pk))[:40])
        self.assertEqual(len(w1.address), 42)

    def test_invalid_private_key_rejected(self):
        for bad in ["", "xyz", "00" * 32, "ff" * 32, "ab" * 31]:
            self.assertFalse(is_valid_private_key(bad))
        with self.assertRaises(ValueError):
            Wallet("1234")

    def test_sign_and_verify(self):
        sk = generate_private_key()
        pk = public_key_from_private(sk)
        sig = sign_message(sk, "mesaj")
        self.assertTrue(verify_signature(pk, "mesaj", sig))
        self.assertFalse(verify_signature(pk, "mesaj2", sig))
        other_pk = public_key_from_private(generate_private_key())
        self.assertFalse(verify_signature(other_pk, "mesaj", sig))
        self.assertFalse(verify_signature(pk, "mesaj", "00" * 64))

    def test_transaction_does_not_contain_private_key(self):
        w = Wallet.create()
        tx = w.create_transaction("COMMIT", "A1", {"commitment_hash": "0" * 64})
        self.assertNotIn(w.sk, json.dumps(tx))
        self.assertTrue(verify_transaction(tx)[0])


class ChainTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger = os.path.join(self.tmp.name, "ledger.json")
        self.chain = Blockchain(self.ledger)

    def tearDown(self):
        self.tmp.cleanup()

    def submit(self, tx):
        return self.chain.submit_transaction(tx, validate_rules)


class BlockchainTests(ChainTestBase):
    def test_genesis_and_pow(self):
        blocks = self.chain.get_blocks()
        self.assertEqual(len(blocks), 1)
        self.assertTrue(blocks[0].hash.startswith("000"))
        self.assertTrue(self.chain.is_valid())

    def test_valid_tx_is_mined_immediately_and_persisted(self):
        w = Wallet.create()
        ok, _, block = self.submit(w.create_transaction(
            "CREATE_AUCTION", "A1", {"title": "Saat", "min_bid": 10}))
        self.assertTrue(ok)
        self.assertEqual(block.index, 1)
        self.assertTrue(block.hash.startswith("000"))
        self.assertEqual(block.previous_hash, self.chain.get_blocks()[0].hash)
        reloaded = Blockchain(self.ledger)
        self.assertEqual(len(reloaded.get_blocks()), 2)
        self.assertTrue(reloaded.is_valid())
        with open(self.ledger, encoding="utf-8") as f:
            self.assertNotIn(w.sk, f.read())

    def test_block_hash_uses_only_header(self):
        b = Block(1, 123.0, "0" * 64, [{"x": 1}])
        b2 = Block(1, 123.0, "0" * 64, [{"x": 2}], merkle_root_value=b.merkle_root)
        self.assertEqual(b.compute_hash(), b2.compute_hash())

    def test_public_key_address_mismatch_rejected(self):
        a, b = Wallet.create(), Wallet.create()
        tx = a.create_transaction("CREATE_AUCTION", "A1", {"title": "X", "min_bid": 1})
        tx["sender_address"] = b.address
        ok, msg, _ = self.submit(tx)
        self.assertFalse(ok)
        self.assertIn("eşleşmiyor", msg)

    def test_forged_signature_rejected(self):
        a, b = Wallet.create(), Wallet.create()
        tx = a.create_transaction("CREATE_AUCTION", "A1", {"title": "X", "min_bid": 1})
        tx["signature"] = sign_message(b.sk, tx["tx_id"])
        self.assertFalse(self.submit(tx)[0])

    def test_modified_payload_rejected(self):
        a = Wallet.create()
        tx = a.create_transaction("CREATE_AUCTION", "A1", {"title": "X", "min_bid": 1})
        tx["payload"]["min_bid"] = 0
        self.assertFalse(self.submit(tx)[0])

    def test_tampering_breaks_chain(self):
        a = Wallet.create()
        self.submit(a.create_transaction("CREATE_AUCTION", "A1", {"title": "X", "min_bid": 1}))
        self.submit(a.create_transaction("CREATE_AUCTION", "A2", {"title": "Y", "min_bid": 1}))
        blocks = self.chain.get_blocks()
        blocks[1].transactions[0]["payload"]["min_bid"] = 999
        reports = validate_blocks(blocks)
        self.assertFalse(reports[1]["ok"])
        self.assertTrue(any("Merkle" in e for e in reports[1]["errors"]))
        # Saldırgan Merkle'ı ve bloğu yeniden hesaplasa bile sonraki blok bağı kopar
        blocks[1].merkle_root = blocks[1].compute_merkle_root()
        blocks[1].mine()
        reports = validate_blocks(blocks)
        self.assertTrue(any("previous_hash" in e for e in reports[2]["errors"]))
        # Asıl defter değişmedi
        self.assertTrue(self.chain.is_valid())


class AuctionTests(ChainTestBase):
    def setUp(self):
        super().setUp()
        self.creator = Wallet.create()
        self.alice = Wallet.create()
        self.bob = Wallet.create()
        self.carol = Wallet.create()
        ok, _, _ = self.submit(self.creator.create_transaction(
            "CREATE_AUCTION", "A1", {"title": "Tablo", "min_bid": 100}))
        self.assertTrue(ok)

    def auction(self):
        return build_auctions(self.chain.all_transactions())["A1"]

    def commit(self, wallet, bid, salt="tuz", aid="A1"):
        h = commitment_hash(aid, wallet.address, bid, salt)
        return self.submit(wallet.create_transaction("COMMIT", aid, {"commitment_hash": h}))

    def reveal(self, wallet, bid, salt="tuz"):
        return self.submit(wallet.create_transaction(
            "REVEAL", "A1", {"bid_amount": bid, "salt": salt}))

    def phase(self, new_phase, wallet=None):
        return self.submit((wallet or self.creator).create_transaction(
            "CHANGE_PHASE", "A1", {"new_phase": new_phase}))

    def test_duplicate_auction_id_rejected(self):
        ok, _, _ = self.submit(self.alice.create_transaction(
            "CREATE_AUCTION", "A1", {"title": "Kopya", "min_bid": 1}))
        self.assertFalse(ok)

    def test_creator_cannot_bid(self):
        ok, msg, _ = self.commit(self.creator, 500)
        self.assertFalse(ok)
        self.assertIn("kendi ihalesine", msg)

    def test_one_commit_per_address(self):
        self.assertTrue(self.commit(self.alice, 150)[0])
        self.assertFalse(self.commit(self.alice, 200)[0])

    def test_commit_to_unknown_auction_rejected(self):
        self.assertFalse(self.commit(self.alice, 150, aid="YOK")[0])

    def test_copied_commitment_cannot_be_revealed_by_other(self):
        self.commit(self.alice, 150, salt="gizli")
        copied = self.auction()["commits"][self.alice.address]["commitment_hash"]
        self.submit(self.bob.create_transaction("COMMIT", "A1", {"commitment_hash": copied}))
        self.phase(REVEAL)
        ok, msg, _ = self.reveal(self.bob, 150, salt="gizli")
        self.assertFalse(ok)
        self.assertIn("Özet uyuşmuyor", msg)

    def test_only_creator_changes_phase_in_order(self):
        self.assertFalse(self.phase(REVEAL, self.alice)[0])
        self.assertFalse(self.phase(CLOSED)[0])       # faz atlanamaz
        self.assertTrue(self.phase(REVEAL)[0])
        self.assertFalse(self.phase(COMMIT)[0])       # geri dönülemez
        self.assertTrue(self.phase(CLOSED)[0])
        self.assertFalse(self.phase(CLOSED)[0])       # kapandıktan sonra değişmez

    def test_commit_after_commit_phase_rejected(self):
        self.phase(REVEAL)
        self.assertFalse(self.commit(self.alice, 150)[0])

    def test_reveal_rules(self):
        self.commit(self.alice, 150)
        self.assertFalse(self.reveal(self.alice, 150)[0])  # COMMIT fazında açılamaz
        self.phase(REVEAL)
        self.assertFalse(self.reveal(self.bob, 150)[0])    # taahhüdü yok
        ok, msg, _ = self.reveal(self.alice, 151)          # yanlış tutar
        self.assertFalse(ok)
        self.assertIn("Hesaplanan", msg)
        self.assertIn("Zincirdeki", msg)
        self.assertTrue(self.reveal(self.alice, 150)[0])
        self.assertFalse(self.reveal(self.alice, 150)[0])  # ikinci REVEAL reddedilir

    def test_reveal_below_min_bid_invalid(self):
        self.commit(self.alice, 50)
        self.phase(REVEAL)
        ok, msg, _ = self.reveal(self.alice, 50)
        self.assertFalse(ok)
        self.assertIn("taban", msg)

    def test_no_winner_when_nobody_reveals(self):
        self.commit(self.alice, 150)
        self.phase(REVEAL)
        self.phase(CLOSED)
        result = compute_result(self.auction())
        self.assertIsNone(result["winner"])
        self.assertEqual(result["eliminated"], [self.alice.address])

    def test_highest_bid_wins_and_non_revealers_eliminated(self):
        self.commit(self.alice, 150)
        self.commit(self.bob, 300)
        self.commit(self.carol, 1000)
        self.phase(REVEAL)
        self.reveal(self.alice, 150)
        self.reveal(self.bob, 300)
        self.phase(CLOSED)
        result = compute_result(self.auction())
        self.assertEqual(result["winner"]["address"], self.bob.address)
        self.assertEqual(result["eliminated"], [self.carol.address])

    def test_tie_goes_to_earliest_commit(self):
        self.commit(self.bob, 200)    # Bob önce taahhüt eder
        self.commit(self.alice, 200)
        self.phase(REVEAL)
        self.reveal(self.alice, 200)  # Alice önce açsa bile
        self.reveal(self.bob, 200)
        self.phase(CLOSED)
        self.assertEqual(compute_result(self.auction())["winner"]["address"], self.bob.address)

    def test_state_is_rebuilt_from_ledger(self):
        self.commit(self.alice, 150)
        reloaded = Blockchain(self.ledger)
        auction = build_auctions(reloaded.all_transactions())["A1"]
        self.assertIn(self.alice.address, auction["commits"])
        self.assertEqual(auction["creator_address"], self.creator.address)


class TimedAuctionTests(ChainTestBase):
    """Süreli ihaleler: zaman sahte bir saatle ilerletilir."""

    def setUp(self):
        super().setUp()
        # Sahte saat genesis bloğundan sonra başlar (blok zamanları geriye gidemez)
        self.clock = self.chain.get_blocks()[0].timestamp + 1
        patcher = mock.patch("time.time", side_effect=lambda: self.clock)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.creator, self.alice, self.bob = Wallet.create(), Wallet.create(), Wallet.create()
        ok, msg, _ = self.submit(self.creator.create_transaction("CREATE_AUCTION", "T1", {
            "title": "Süreli", "min_bid": 100,
            "commit_end": self.clock + 60, "reveal_end": self.clock + 120}))
        self.assertTrue(ok, msg)

    def phase(self):
        return build_auctions(self.chain.all_transactions())["T1"]["phase"]

    def commit(self, wallet, bid):
        h = commitment_hash("T1", wallet.address, bid, "tuz")
        return self.submit(wallet.create_transaction("COMMIT", "T1", {"commitment_hash": h}))

    def reveal(self, wallet, bid):
        return self.submit(wallet.create_transaction("REVEAL", "T1", {"bid_amount": bid, "salt": "tuz"}))

    def test_phases_advance_automatically(self):
        self.assertTrue(self.commit(self.alice, 150)[0])
        self.assertEqual(self.phase(), COMMIT)
        self.clock += 61                                  # teklif toplama süresi doldu
        self.assertEqual(self.phase(), REVEAL)
        self.assertFalse(self.commit(self.bob, 200)[0])   # geç kalan teklif reddedilir
        self.assertTrue(self.reveal(self.alice, 150)[0])  # CHANGE_PHASE olmadan açılabilir
        self.clock += 60                                  # açılış süresi doldu
        self.assertEqual(self.phase(), CLOSED)
        auction = build_auctions(self.chain.all_transactions())["T1"]
        self.assertEqual(compute_result(auction)["winner"]["address"], self.alice.address)

    def test_reveal_after_deadline_rejected(self):
        self.commit(self.alice, 150)
        self.clock += 121
        self.assertFalse(self.reveal(self.alice, 150)[0])

    def test_creator_can_end_phase_early(self):
        self.commit(self.alice, 150)
        ok, _, _ = self.submit(self.creator.create_transaction("CHANGE_PHASE", "T1", {"new_phase": REVEAL}))
        self.assertTrue(ok)
        self.assertEqual(self.phase(), REVEAL)
        self.assertFalse(self.commit(self.bob, 200)[0])
        self.clock += 121
        self.assertEqual(self.phase(), CLOSED)

    def test_expired_phase_cannot_be_changed_manually(self):
        self.clock += 61   # zaten REVEAL; COMMIT -> REVEAL geçişi artık anlamsız
        ok, _, _ = self.submit(self.creator.create_transaction("CHANGE_PHASE", "T1", {"new_phase": REVEAL}))
        self.assertFalse(ok)

    def test_backdated_transaction_rejected(self):
        tx = self.alice.create_transaction("COMMIT", "T1", {
            "commitment_hash": commitment_hash("T1", self.alice.address, 150, "tuz")})
        self.clock += 61   # işlem süre içinde imzalandı ama süre dolduktan sonra gönderildi
        self.assertFalse(self.submit(tx)[0])

    def test_invalid_deadlines_rejected(self):
        cases = [
            {"commit_end": self.clock - 1, "reveal_end": self.clock + 60},   # geçmişte
            {"commit_end": self.clock + 60, "reveal_end": self.clock + 60},  # açılış süresi yok
            {"commit_end": self.clock + 60},                                 # biri eksik
            {"commit_end": "yarın", "reveal_end": "sonra"},                  # sayı değil
        ]
        for i, extra in enumerate(cases):
            payload = {"title": "X", "min_bid": 1, **extra}
            ok, _, _ = self.submit(self.creator.create_transaction("CREATE_AUCTION", f"B{i}", payload))
            self.assertFalse(ok, extra)

    def test_replay_is_deterministic_over_time(self):
        # Zincir, kurallar bloğun kendi zamanıyla kontrol edildiği için yıllar sonra da geçerlidir
        self.commit(self.alice, 150)
        self.clock += 61
        self.reveal(self.alice, 150)
        self.clock += 10_000_000
        reloaded = Blockchain(self.ledger, rule_check=validate_rules)
        self.assertTrue(reloaded.is_valid())

    def test_late_commit_with_forged_block_time_detected(self):
        # Saldırgan süre dolduktan sonraki bir zamanla bloğu kendisi kazarsa replay yakalar
        tx = self.alice.create_transaction("COMMIT", "T1", {
            "commitment_hash": commitment_hash("T1", self.alice.address, 150, "tuz")})
        last = self.chain.blocks[-1]
        forged = Block(last.index + 1, self.clock + 61, last.hash, [tx])
        forged.mine()
        reports = validate_blocks(self.chain.blocks + [forged], rule_check=validate_rules)
        self.assertFalse(reports[-1]["ok"])
        self.assertTrue(any("Kural ihlali" in e for e in reports[-1]["errors"]))


class LedgerLoadTests(ChainTestBase):
    """Defter yüklenirken zincir baştan doğrulanır; bozuk zincir kabul edilmez."""

    def setUp(self):
        super().setUp()
        self.creator, self.alice = Wallet.create(), Wallet.create()
        self.submit(self.creator.create_transaction("CREATE_AUCTION", "A1", {"title": "Saat", "min_bid": 100}))

    def append_forged_block(self, tx, timestamp=None):
        """Kurallar atlanarak, imzası ve PoW'u doğru bir blok doğrudan deftere eklenir."""
        last = self.chain.blocks[-1]
        block = Block(last.index + 1, last.timestamp + 1 if timestamp is None else timestamp, last.hash, [tx])
        block.mine()
        self.chain.blocks.append(block)
        self.chain._save()

    def test_valid_ledger_loads_with_rules(self):
        reloaded = Blockchain(self.ledger, rule_check=validate_rules)
        self.assertTrue(reloaded.is_valid())

    def test_edited_ledger_file_rejected_on_load(self):
        with open(self.ledger, encoding="utf-8") as f:
            data = json.load(f)
        data["blocks"][1]["transactions"][0]["payload"]["min_bid"] = 1
        with open(self.ledger, "w", encoding="utf-8") as f:
            json.dump(data, f)
        with self.assertRaises(InvalidChainError) as ctx:
            Blockchain(self.ledger, rule_check=validate_rules)
        self.assertEqual(ctx.exception.reports[0]["index"], 1)

    def test_rule_violation_in_ledger_rejected_on_load(self):
        # İhale sahibinin kendi ihalesine teklifi: imza ve PoW geçerli, kural geçersiz
        h = commitment_hash("A1", self.creator.address, 500, "tuz")
        self.append_forged_block(self.creator.create_transaction("COMMIT", "A1", {"commitment_hash": h}))
        # Yalnızca kriptografi bakılsaydı zincir "geçerli" görünürdü
        self.assertTrue(all(r["ok"] for r in validate_blocks(self.chain.blocks)))
        with self.assertRaises(InvalidChainError) as ctx:
            Blockchain(self.ledger, rule_check=validate_rules)
        self.assertTrue(any("Kural ihlali" in e for e in ctx.exception.reports[0]["errors"]))

    def test_duplicate_commit_in_ledger_rejected(self):
        h = commitment_hash("A1", self.alice.address, 150, "tuz")
        self.assertTrue(self.submit(self.alice.create_transaction("COMMIT", "A1", {"commitment_hash": h}))[0])
        self.append_forged_block(self.alice.create_transaction("COMMIT", "A1", {"commitment_hash": h}))
        with self.assertRaises(InvalidChainError):
            Blockchain(self.ledger, rule_check=validate_rules)

    def test_block_time_going_backwards_detected(self):
        h = commitment_hash("A1", self.alice.address, 150, "tuz")
        tx = self.alice.create_transaction("COMMIT", "A1", {"commitment_hash": h})
        self.append_forged_block(tx, timestamp=self.chain.blocks[-1].timestamp - 100)
        reports = validate_blocks(self.chain.blocks)
        self.assertTrue(any("zamanı" in e for e in reports[-1]["errors"]))


class LedgerReloadTests(ChainTestBase):
    """Uygulama çalışırken ledger.json dışarıdan değişirse yeniden okunur ve doğrulanır."""

    def setUp(self):
        super().setUp()
        self.chain = Blockchain(self.ledger, rule_check=validate_rules)
        self.creator = Wallet.create()
        self.submit(self.creator.create_transaction("CREATE_AUCTION", "A1", {"title": "Saat", "min_bid": 100}))

    def rewrite(self, change):
        with open(self.ledger, encoding="utf-8") as f:
            data = json.load(f)
        change(data)
        with open(self.ledger, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.utime(self.ledger, ns=(time.time_ns(), time.time_ns() + 1))   # değişiklik zamanı kesin farklı olsun

    def test_own_writes_do_not_trigger_reload(self):
        self.assertIsNone(self.chain.reload_if_changed())
        self.assertEqual(self.chain.version, 0)

    def test_valid_external_ledger_is_loaded(self):
        # Başka bir düğüm/araç (ör. seed.py) geçerli yeni bir defter yazar
        other = Blockchain(os.path.join(self.tmp.name, "other.json"), rule_check=validate_rules)
        w = Wallet.create()
        other.submit_transaction(w.create_transaction("CREATE_AUCTION", "B1", {"title": "Vazo", "min_bid": 5}),
                                 validate_rules)
        other.submit_transaction(w.create_transaction("CREATE_AUCTION", "B2", {"title": "Tablo", "min_bid": 5}),
                                 validate_rules)
        os.replace(other.ledger_path, self.ledger)
        self.assertIsNone(self.chain.reload_if_changed())
        self.assertEqual(self.chain.version, 1)
        auctions = build_auctions(self.chain.all_transactions())
        self.assertEqual(set(auctions), {"B1", "B2"})

    def test_tampered_ledger_blocks_new_transactions(self):
        self.rewrite(lambda d: d["blocks"][1]["transactions"][0]["payload"].update(min_bid=1))
        self.assertIsInstance(self.chain.reload_if_changed(), InvalidChainError)
        ok, msg, _ = self.submit(self.creator.create_transaction(
            "CREATE_AUCTION", "A2", {"title": "X", "min_bid": 1}))
        self.assertFalse(ok)
        self.assertIn("doğrulanamadı", msg)
        # Bozuk dosya bellekteki geçerli zincirin yerine geçmez
        self.assertEqual(build_auctions(self.chain.all_transactions())["A1"]["min_bid"], 100)

    def test_unreadable_ledger_reported(self):
        with open(self.ledger, "w", encoding="utf-8") as f:
            f.write("{bozuk json")
        self.assertIsInstance(self.chain.reload_if_changed(), InvalidChainError)

    def test_recovers_when_ledger_is_fixed(self):
        with open(self.ledger, encoding="utf-8") as f:
            good = f.read()
        self.rewrite(lambda d: d["blocks"][1]["transactions"][0]["payload"].update(min_bid=1))
        self.assertIsNotNone(self.chain.reload_if_changed())
        with open(self.ledger, "w", encoding="utf-8") as f:
            f.write(good)
        os.utime(self.ledger, ns=(time.time_ns(), time.time_ns() + 2))
        self.assertIsNone(self.chain.reload_if_changed())
        self.assertTrue(self.submit(self.creator.create_transaction(
            "CREATE_AUCTION", "A2", {"title": "X", "min_bid": 1}))[0])


if __name__ == "__main__":
    unittest.main()
