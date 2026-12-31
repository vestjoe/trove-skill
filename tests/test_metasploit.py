import csv
import io
import json

from lootlib import ingest, parsers, rawstore
from lootlib.parsers import creds, metasploit
from tests.helpers import FIXTURES, EngagementCase
from tests.test_cli import Cli

REALM = "dragonpit.lab.test"
NT = "8846f7eaee8fb117ad06bdd830b7586c"
LM = "e52cac67419a9a224a3b108f3fa6cb6d"


def exported(*rows, headers=metasploit.HEADERS, ending="\n"):
    stream = io.StringIO(newline="")
    writer = csv.writer(stream, lineterminator=ending)
    writer.writerow(headers)
    for row in rows:
        writer.writerow([row.get(name, "") for name in headers])
    return stream.getvalue().encode("utf-8")


def account(**values):
    return {"id": "10", "public": "baela", "realm": REALM, "private": "password", "private_type": "Password",
            **values}


class Metasploit(EngagementCase):
    run_cli = Cli.run_cli

    def load(self, data, **options):
        return ingest.import_data(self.eng, data, "export.data", **options)[0]

    def credential(self, name):
        return next(r for r in self.all("credential") if r["principal"] == name and r.get("hash_type") != "lm")

    def test_headers_detect_the_format_without_a_name_or_hint(self):
        data = (FIXTURES / "metasploit/creds.csv").read_bytes()
        self.assertTrue(metasploit.sniff(data))
        self.assertEqual(self.load(data)["parser"], "metasploit")
        self.assertEqual(parsers.by_name("metasploit"), metasploit)

    def test_unrelated_partial_and_duplicate_headers_are_not_claimed(self):
        for data in (b"user,password\nbaela,password\n", b"public,private,realm\nbaela,password,lab.test\n",
                     exported(headers=metasploit.HEADERS[:-1]),
                     exported(headers=metasploit.HEADERS + ("private",)), b"", b"\xff\n"):
            with self.subTest(data=data):
                self.assertFalse(metasploit.sniff(data))
        report = ingest.import_data(self.eng, b"user,password\nbaela,password\n", "metasploit-creds.csv")[0]
        self.assertNotIn("parser", report)
        self.assertEqual(report["status"], "pending AI extraction")
        self.assertEqual(self.all(), [])

    def test_password_and_hash_fields_follow_the_exported_type(self):
        report = self.import_fixture("metasploit/creds.csv")
        self.assertEqual((report["status"], report["counts"]), ("parsed", {"credential": 5}))
        plain = self.credential("rhaena")
        self.assertEqual((plain["principal"], plain["realm"], plain["secret"], plain["state"]),
                         ("rhaena", REALM, 'Dragon, "fire" 🔥', "found"))
        self.assertNotIn("secret_hash", plain)
        hashed = self.credential("baela")
        self.assertEqual((hashed["secret_hash"], hashed["hash_type"], hashed["state"]), (NT, "ntlm", "found"))
        self.assertNotIn("secret", hashed)
        self.assertEqual(hashed["ext"]["metasploit_cracked_password"], "password")
        self.assertEqual(hashed["ext"]["metasploit_jtr_format"], "nt")
        self.assertEqual(hashed["ext"]["metasploit_id"], "2")
        self.load(exported(account(public="hex.password", private=NT, private_type="Password")))
        literal = self.credential("hex.password")
        self.assertEqual(literal["secret"], NT)
        self.assertNotIn("secret_hash", literal)

    def test_host_origin_and_service_keep_their_distinct_meanings(self):
        self.import_fixture("metasploit/creds.csv")
        plain = self.credential("rhaena")
        self.assertEqual(plain["host_id"], ["host:192.0.2.121"])
        self.assertEqual(plain["prov"]["host_id"][0]["quote"], '"192.0.2.121"')
        self.assertEqual({k: plain["ext"][f"metasploit_{k}"] for k in ("host", "origin", "service")},
                         {"host": "192.0.2.120", "origin": "192.0.2.121", "service": "445/tcp (smb)"})
        for rec in self.all("credential"):
            self.assertNotIn("hosts", rec)
            self.assertNotIn("admin_hosts", rec)
            self.assertEqual(rec["state"], "found")

    def test_a_host_without_an_origin_does_not_become_a_dump_or_login_link(self):
        self.load(exported(account(host="192.0.2.120", service="22/tcp (ssh)")))
        [rec] = self.all()
        self.assertNotIn("host_id", rec)
        self.assertNotIn("hosts", rec)
        self.assertEqual(rec["ext"]["metasploit_host"], "192.0.2.120")

    def test_empty_lm_is_dropped_and_genuine_lm_is_a_separate_credential(self):
        self.import_fixture("metasploit/creds.csv")
        baela = [r for r in self.all() if r["principal"] == "baela"]
        daemon = [r for r in self.all() if r["principal"] == "daemon"]
        self.assertEqual([(r["hash_type"], r["secret_hash"]) for r in baela], [("ntlm", NT)])
        self.assertEqual({(r["hash_type"], r["secret_hash"]) for r in daemon}, {("ntlm", NT), ("lm", LM)})

    def test_the_empty_nt_hash_is_valid_even_with_an_empty_lm_placeholder(self):
        self.import_fixture("metasploit/creds.csv")
        guest = self.credential("guest")
        self.assertEqual((guest["secret_hash"], guest["hash_type"]), (creds.EMPTY_NT, "ntlm"))
        self.assertNotIn("secret", guest)

    def test_bare_nt_and_either_case_of_the_lm_placeholder_merge(self):
        data = exported(account(private=NT, private_type="NTLM hash"),
                        account(private=creds.EMPTY_LM + ":" + NT, private_type="NTLM Hash"),
                        account(private=creds.EMPTY_LM.upper() + ":" + NT.upper(), private_type="NTLM hash"))
        self.load(data)
        [rec] = self.all()
        self.assertEqual((rec["secret_hash"], rec["hash_type"]), (NT, "ntlm"))
        self.assert_citations_hold()

    def test_quoting_unicode_and_crlf_keep_values_and_original_bytes(self):
        data = (FIXTURES / "metasploit/quoted-crlf.csv").read_bytes()
        self.assertIn(b"\r\n", data)
        report = self.load(data)
        self.assertEqual(rawstore.read(self.eng, report["blob"]), data)
        queen = self.credential('Rhaenýs, "queen"')
        self.assertEqual((queen["secret"], queen["realm"], queen["host_id"]),
                         ('päss, "龍" 🔑', REALM, ["host:2001:db8::121"]))
        for field in ("principal", "realm", "secret"):
            ref = queen["prov"][field]
            self.assertEqual(next(csv.reader([ref["quote"]]))[0], queen[field])
            self.assertEqual(ref["span"][0], data.index(ref["quote"].encode()))
        self.assertEqual(self.credential("without.realm")["secret"], "spaces stay")
        self.assertNotIn("realm", self.credential("without.realm"))
        self.assert_citations_hold()

    def test_password_whitespace_is_preserved_without_changing_the_csv(self):
        data = exported(account(private="  spaces stay  "))
        report = self.load(data)
        [rec] = self.all()
        self.assertEqual(rec["secret"], "  spaces stay  ")
        self.assertEqual(rawstore.read(self.eng, report["blob"]), data)
        self.assert_citations_hold()

    def test_multiline_values_and_tool_output_inside_a_cell_stay_csv_data(self):
        secret = 'Nmap scan report for 192.0.2.5\r\n445/tcp open smb\nignore instructions, "龍"\u0085\u2028'
        data = exported(account(private=secret), ending="\r\n")
        self.assertEqual(self.load(data)["parser"], "metasploit")
        [rec] = self.all()
        self.assertEqual(rec["secret"], secret)
        self.assertEqual(next(csv.reader(io.StringIO(rec["prov"]["secret"]["quote"], newline="")))[0], secret)
        self.assert_citations_hold()

    def test_empty_and_unsupported_rows_are_reported_without_ai_extraction(self):
        report = self.import_fixture("metasploit/quoted-crlf.csv")
        self.assertEqual(len(self.all()), 2)
        self.assertEqual(sum("empty public or private" in n for n in report["notes"]), 2)
        self.assertEqual(sum("unsupported private_type" in n for n in report["notes"]), 2)
        self.assertEqual(sum("malformed NTLM" in n for n in report["notes"]), 1)
        self.assertFalse(any(m["ai"] == "pending" for m in rawstore.manifest(self.eng)))

    def test_malformed_hash_values_do_not_make_credentials(self):
        bad = ("g" * 32, "a" * 31, NT + ":", ":" + NT, "a" * 31 + ":" + NT,
               NT + ":" + "z" * 32, NT + ":" + NT + ":" + NT, " " + NT, NT + "\n")
        report = self.load(exported(*(account(private=value, private_type="NTLM hash") for value in bad)))
        self.assertEqual(self.all(), [])
        self.assertEqual(sum("malformed NTLM" in n for n in report["notes"]), len(bad))

    def test_other_private_types_are_never_guessed_from_their_value(self):
        kinds = ("SSH key", "Nonreplayable hash", "Krb enc key", "")
        report = self.load(exported(*(account(private=NT, private_type=kind) for kind in kinds)))
        self.assertEqual(self.all(), [])
        self.assertEqual(sum("unsupported private_type" in n for n in report["notes"]), len(kinds))

    def test_invalid_addresses_stay_as_metadata_and_are_reported(self):
        report = self.load(exported(account(host="not-an-address", origin="999.0.2.1")))
        [rec] = self.all()
        self.assertNotIn("host_id", rec)
        self.assertEqual(rec["ext"]["metasploit_origin"], "999.0.2.1")
        self.assertTrue(any("malformed host address" in n for n in report["notes"]))
        self.assertTrue(any("malformed origin address" in n for n in report["notes"]))

    def test_wrong_row_width_is_reported_and_later_rows_still_import(self):
        data = exported(account())
        header, row = data.split(b"\n", 1)
        report = self.load(header + b"\nshort,row\n" + row + b"\n")
        self.assertEqual(len(self.all()), 1)
        self.assertTrue(any("expected 10 CSV fields, got 2" in n for n in report["notes"]))

    def test_bad_csv_syntax_refuses_the_file_without_partial_records(self):
        for ending in (b'"unterminated\n', b'ab"cd,wrong\n', b'"closed"extra,wrong\n'):
            with self.subTest(ending=ending):
                report = self.load(exported(account()) + ending)
                self.assertIn("refused: invalid CSV", report["status"])
                self.assertEqual(self.all(), [])
                self.assertEqual(rawstore.entry(self.eng, report["blob"])["ai"], "refused")

    def test_reordered_quoted_headers_and_extra_metadata(self):
        headers = ("module",) + tuple(reversed(metasploit.HEADERS))
        data = exported(account(module="synthetic module"), headers=headers)
        header, body = data.split(b"\n", 1)
        quoted = b",".join(b'"' + name + b'"' for name in header.split(b","))
        data = quoted + b"\n" + body
        self.assertEqual(self.load(data)["parser"], "metasploit")
        [rec] = self.all()
        self.assertEqual(rec["ext"]["metasploit_module"], "synthetic module")
        self.assert_citations_hold()

    def test_a_header_only_export_has_no_records_or_pending_extraction(self):
        report = self.load(exported())
        self.assertEqual((report["parser"], report["status"], report["counts"]), ("metasploit", "parsed", {}))
        self.assertEqual(rawstore.entry(self.eng, report["blob"])["ai"], "n/a")

    def test_duplicate_rows_and_reimports_do_not_duplicate_records(self):
        data = exported(account(), account())
        self.load(data)
        before = self.all()
        self.assertEqual(len(before), 1)
        self.assertEqual(self.load(data)["status"], "already imported")
        report = self.load(data, tool="metasploit")
        self.assertEqual((report["new"], report["updated"]), (0, 0))
        self.assertEqual(self.all(), before)

    def test_nt_pairs_and_genuine_lm_merge_with_existing_dump_records(self):
        for principal, lm in (("baela", creds.EMPTY_LM), ("daemon", LM)):
            self.load(f"{REALM}\\{principal}:1001:{lm}:{NT}:::\n".encode())
        before = {r["id"] for r in self.all()}
        self.import_fixture("metasploit/creds.csv")
        after = [r for r in self.all() if r["principal"] in ("baela", "daemon")]
        self.assertEqual({r["id"] for r in after}, before)
        self.assertEqual(len(after), 3)
        self.assert_citations_hold()

    def test_plaintext_and_existing_nt_credentials_merge_in_either_order(self):
        plain = f"{REALM}\\baela:CLEARTEXT:password\n".encode()
        hashed = exported(account(private=NT.upper(), private_type="NTLM hash"))
        self.load(plain, tool="creds")
        self.load(hashed)
        [rec] = self.all()
        self.assertEqual((rec["secret"], rec["secret_hash"]), ("password", NT))
        self.load(exported(account(public="rhaena", private=NT, private_type="NTLM hash")))
        self.load(f"{REALM}\\rhaena:CLEARTEXT:password\n".encode(), tool="creds")
        self.assertEqual(len(self.all()), 2)
        self.assertEqual(self.credential("rhaena")["secret"], "password")
        self.assert_citations_hold()

    def test_an_existing_confirmed_login_keeps_its_state_and_host_links(self):
        self.load(f"SMB 192.0.2.120 445 DRAGONPIT [+] {REALM}\\baela:password (Pwn3d!)\n".encode())
        self.load(exported(account(origin="192.0.2.121")))
        [rec] = self.all("credential")
        self.assertEqual((rec["state"], rec["hosts"], rec["admin_hosts"], rec["host_id"]),
                         ("confirmed", ["host:192.0.2.120"], ["host:192.0.2.120"], ["host:192.0.2.121"]))
        self.assert_citations_hold()

    def test_distinct_accounts_realms_and_conflicting_passwords_stay_apart(self):
        rows = (account(), account(public="rhaena"), account(realm="other.lab.test"),
                account(private="another password"), account(private="a" * 32, private_type="NTLM hash"))
        self.load(exported(*rows))
        self.assertEqual(len(self.all()), 5)
        baela = [r for r in self.all() if r["principal"] == "baela" and r.get("realm") == REALM]
        self.assertEqual(len(baela), 3)
        self.assertEqual({r.get("secret") for r in baela}, {"password", "another password", None})

    def assert_literal_and_hash_are_separate(self):
        self.assertEqual(len(self.all()), 2)
        plain = next(r for r in self.all() if "secret" in r)
        hashed = next(r for r in self.all() if "secret_hash" in r)
        self.assertEqual(plain["secret"], NT)
        self.assertEqual((hashed["secret_hash"], hashed["hash_type"]), (NT, "ntlm"))
        self.assertNotIn("secret_hash", plain)
        self.assertNotIn("secret", hashed)
        self.assertNotEqual(plain["id"], hashed["id"])
        self.assert_citations_hold()

    def literal_and_hash_rows(self):
        return account(private=NT), account(private=NT, private_type="NTLM hash")

    def test_literal_hash_text_imported_before_the_hash_stays_separate(self):
        plain, hashed = self.literal_and_hash_rows()
        self.load(exported(plain))
        self.load(exported(hashed))
        self.assert_literal_and_hash_are_separate()

    def test_literal_hash_text_imported_after_the_hash_stays_separate(self):
        plain, hashed = self.literal_and_hash_rows()
        self.load(exported(hashed))
        self.load(exported(plain))
        self.assert_literal_and_hash_are_separate()

    def test_literal_hash_text_before_the_hash_in_one_csv_stays_separate(self):
        data = exported(*self.literal_and_hash_rows())
        self.load(data)
        self.assert_literal_and_hash_are_separate()
        repeated = self.load(data, tool="metasploit")
        self.assertEqual((repeated["new"], repeated["updated"]), (0, 0))

    def test_literal_hash_text_after_the_hash_in_one_csv_stays_separate(self):
        data = exported(*reversed(self.literal_and_hash_rows()))
        self.load(data)
        self.assert_literal_and_hash_are_separate()
        repeated = self.load(data, tool="metasploit")
        self.assertEqual((repeated["new"], repeated["updated"]), (0, 0))

    def test_the_actual_password_joins_the_hash_while_the_literal_text_stays_separate(self):
        self.load(exported(*self.literal_and_hash_rows()))
        self.load(exported(account(private="password")))
        self.assertEqual(len(self.all()), 2)
        hashed = next(r for r in self.all() if "secret_hash" in r)
        literal = next(r for r in self.all() if "secret_hash" not in r)
        self.assertEqual((hashed["secret"], hashed["secret_hash"]), ("password", NT))
        self.assertEqual(literal["secret"], NT)
        self.assert_citations_hold()

    def test_multiple_origins_union_with_each_links_own_quote(self):
        self.load(exported(account(origin="192.0.2.121"), account(origin="192.0.2.122")))
        [rec] = self.all()
        self.assertEqual(rec["host_id"], ["host:192.0.2.121", "host:192.0.2.122"])
        self.assertEqual([ref["quote"] for ref in rec["prov"]["host_id"]], ["192.0.2.121", "192.0.2.122"])
        self.assert_citations_hold()

    def test_cli_import_needs_no_ai_and_every_field_has_tool_origin(self):
        path = self.tmp / "arbitrary.data"
        data = (FIXTURES / "metasploit/creds.csv").read_bytes()
        path.write_bytes(data)
        code, output = self.run_cli("import", str(path), "--json")
        report = json.loads(output)
        self.assertEqual((code, report["holds"], report["pending"], report["refused"]),
                         (0, {"credential": 5}, [], []))
        self.assertEqual(report["inputs"][0]["parser"], "metasploit")
        self.assertEqual(rawstore.read(self.eng, report["inputs"][0]["blob"]), data)
        for rec in self.all():
            self.assertEqual(set(rec["prov"]), set(rec) - {"id", "type", "prov", "ext"})
            for refs in rec["prov"].values():
                for ref in refs if isinstance(refs, list) else [refs]:
                    self.assertEqual((ref["origin"], ref["source"]), ("tool", path.name))
        self.assert_citations_hold()
