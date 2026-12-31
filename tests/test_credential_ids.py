import json

from lootlib import records
from lootlib.prov import TOOL
from tests.helpers import EngagementCase

NT = "8846f7eaee8fb117ad06bdd830b7586c"


class CredentialIds(EngagementCase):
    def credential(self, **fields):
        rec = records.new("credential")
        for name, value in {"principal": "baela", "realm": "dragonpit.lab.test", **fields}.items():
            ref = {"blob": "sha256:00", "span": [0, len(value.encode())], "quote": value, "origin": TOOL}
            records.set_field(rec, name, value, ref)
        return rec

    def legacy_plaintext(self, secret):
        rec = self.credential(secret=secret)
        records.put_all(self.eng, [rec])
        [held] = self.all()
        path = records._path(self.eng, held["id"])
        held["id"] = f"credential:dragonpit.lab.test\\baela+{records._sha8(secret)}"
        legacy = records._path(self.eng, held["id"])
        path.rename(legacy)
        legacy.write_text(json.dumps(held))
        return held, legacy

    def test_plaintext_and_hashes_with_identical_text_have_distinct_ids(self):
        for kind, value in (("ntlm", NT), ("lm", NT), ("bcrypt", "$2b$synthetic")):
            with self.subTest(kind=kind):
                plain = self.credential(secret=value)
                hashed = self.credential(secret_hash=value, hash_type=kind)
                self.assertNotEqual(records.make_id(plain), records.make_id(hashed))
                self.assertIn("+plain-", records.make_id(plain))

    def test_nt_ids_and_unknown_password_ids_keep_their_existing_form(self):
        hashed = self.credential(secret_hash=NT, hash_type="ntlm")
        self.assertEqual(records.make_id(hashed), f"credential:dragonpit.lab.test\\baela+{records._sha8(NT)}")
        self.assertEqual(records.make_id(self.credential()), "credential:dragonpit.lab.test\\baela")
        combined = self.credential(secret="password", secret_hash=NT, hash_type="ntlm")
        self.assertEqual(records.make_id(combined), records.make_id(hashed))

    def test_plaintext_ids_cannot_collide_with_a_literal_marker_in_the_password(self):
        values = (NT, "plain-" + NT, "hash:" + NT, "plain:" + NT)
        ids = {records.make_id(self.credential(secret=value)) for value in values}
        self.assertEqual(len(ids), len(values))

    def test_legacy_plaintext_is_moved_before_an_equal_hash_text_is_written(self):
        old, path = self.legacy_plaintext(NT)
        counts = records.put_all(self.eng, [self.credential(secret_hash=NT, hash_type="ntlm")])
        self.assertEqual(counts, (1, 1))
        self.assertEqual(len(self.all()), 2)
        plain = next(r for r in self.all() if "secret" in r)
        hashed = next(r for r in self.all() if "secret_hash" in r)
        self.assertEqual((plain["secret"], plain["prov"]), (NT, old["prov"]))
        self.assertNotIn("secret_hash", plain)
        self.assertNotIn("secret", hashed)
        self.assertEqual(json.loads(path.read_text())["id"], hashed["id"])
        self.assertEqual(hashed["secret_hash"], NT)

    def test_legacy_plaintext_migration_removes_the_old_file_and_runs_once(self):
        old, path = self.legacy_plaintext("password")
        self.assertEqual(records.put_all(self.eng, []), (0, 1))
        [plain] = self.all()
        self.assertFalse(path.exists())
        self.assertEqual(plain["prov"], old["prov"])
        self.assertIn("+plain-", plain["id"])
        self.assertEqual(records.put_all(self.eng, []), (0, 0))

    def test_legacy_plaintext_still_joins_its_matching_nt_hash(self):
        _, path = self.legacy_plaintext("password")
        self.assertEqual(records.put_all(self.eng, [self.credential(secret_hash=NT, hash_type="ntlm")]), (0, 1))
        [rec] = self.all()
        self.assertFalse(path.exists())
        self.assertEqual((rec["secret"], rec["secret_hash"]), ("password", NT))

    def test_legacy_and_current_plaintext_copies_merge_during_migration(self):
        old, path = self.legacy_plaintext("password")
        current = dict(old, id=records.make_id(old), ext={"newer": "kept"})
        records._path(self.eng, current["id"]).write_text(json.dumps(current))
        self.assertEqual(records.put_all(self.eng, []), (0, 1))
        [rec] = self.all()
        self.assertFalse(path.exists())
        self.assertEqual(rec["ext"], {"newer": "kept"})
        self.assertEqual(rec["prov"], old["prov"])
