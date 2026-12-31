import copy
import hashlib
import json
import xml.etree.ElementTree as ET
from unittest import mock

from lootlib import ingest, rawstore, records
from lootlib.parsers import Input, ParserError, nmap
from tests import CORPUS, SAMPLES, test_cli
from tests.helpers import FIXTURES, EngagementCase

FIXTURE = "nmap/nmap-nse.xml"
SHORT_XML = b'''<?xml version="1.0"?><nmaprun><host><address addr="192.0.2.80" addrtype="ipv4"/>
<ports><port portid="80" protocol="tcp"><state state="open"/>
<service name="http" product="Synthetic server" version="1.0"/>
<script id="short-script" output="Hi &amp; bye"/>
<script id="structured-only"><elem key="label">Visible leaf</elem></script>
</port></ports></host></nmaprun>'''
COMBINED = {
    "tag": "script",
    "attrs": {"id": "future-unfamiliar-script", "output": 'First <line> & café ☃\nsecond\t"quoted"'},
    "content": [
        {"tag": "table", "attrs": {"key": "outer"}, "content": [
            {"tag": "elem", "attrs": {"key": "same"}, "content": ["first & one"]},
            {"tag": "elem", "attrs": {"key": "same"}, "content": ["second"]},
            {"tag": "table", "attrs": {}, "content": [
                {"tag": "elem", "attrs": {}, "content": ["未命名"]},
                {"tag": "elem", "attrs": {"key": ""}, "content": []},
                {"tag": "table", "attrs": {"key": "nested"}, "content": [
                    {"tag": "elem", "attrs": {"key": "empty"}, "content": []},
                ]},
            ]},
        ]},
        {"tag": "elem", "attrs": {}, "content": ["start & <raw> tail"]},
    ],
}


class NmapNse(EngagementCase):
    run_cli = test_cli.Cli.run_cli

    def observations(self, rid):
        return records.load_all(self.eng)[rid]["ext"]["nmap_scripts"]

    def test_port_and_host_results_belong_to_their_actual_targets(self):
        report = self.import_fixture(FIXTURE)
        self.assertEqual((report["parser"], report["counts"]), ("nmap", {"host": 2, "service": 3, "note": 2}))
        port = self.observations("service:192.0.2.160-tcp-80")
        self.assertEqual([s["scope"] for s in port], ["port", "port"])
        self.assertEqual([s["script"]["attrs"]["id"] for s in port], ["http-title", "future-unfamiliar-script"])
        self.assertEqual(port[0]["script"], {"tag": "script", "attrs": {
            "id": "http-title", "output": "A synthetic portal"}, "content": []})
        [udp] = self.observations("service:192.0.2.160-udp-80")
        self.assertEqual(udp["script"]["attrs"]["output"], "UDP observation")
        [other] = self.observations("service:192.0.2.161-tcp-80")
        self.assertEqual(other["script"], port[0]["script"])
        self.assertNotEqual(other["evidence"]["span"], port[0]["evidence"]["span"])
        host = self.observations("host:192.0.2.160")
        self.assertEqual([s["scope"] for s in host], ["host"] * 3)
        self.assertEqual([s["script"]["attrs"]["id"] for s in host], ["host-meta", "empty-result", "no-output"])
        [other_host] = self.observations("host:192.0.2.161")
        self.assertEqual(other_host["script"]["attrs"], {"id": "host-meta", "output": "other host"})

    def test_run_results_have_scan_scope_and_never_a_host_link(self):
        report = self.import_fixture(FIXTURE)
        notes = {r["ext"]["nmap_scripts"][0]["scope"]: r for r in self.all("note")}
        self.assertEqual(set(notes), {"prescript", "postscript"})
        for scope, note in notes.items():
            self.assertNotIn("host_id", note)
            self.assertNotIn("service_id", note)
            self.assertEqual(note["tags"], ["nmap", "nse"])
            self.assertEqual(note["text"], f"Nmap NSE {scope} results from {report['blob']}")
            self.assertTrue(all(s["scope"] == scope for s in note["ext"]["nmap_scripts"]))
        pre = notes["prescript"]["ext"]["nmap_scripts"]
        self.assertEqual([s["script"]["attrs"]["id"] for s in pre], ["scope-check", "pre-structure"])
        self.assertEqual(pre[0]["script"]["attrs"]["output"], "Run <ready> & café")
        post = notes["postscript"]["ext"]["nmap_scripts"]
        self.assertEqual(post[0]["script"], {"tag": "script", "attrs": {
            "id": "scope-check", "output": "Run complete\nNo host association"}, "content": [
                {"tag": "elem", "attrs": {"key": "summary"}, "content": ["2 hosts"]}]})

    def test_unfamiliar_script_keeps_nested_ordered_content_and_decoded_text(self):
        self.import_fixture(FIXTURE)
        self.assertEqual(self.observations("service:192.0.2.160-tcp-80")[1]["script"], COMBINED)

    def test_missing_and_empty_output_attributes_do_not_hide_structured_results(self):
        self.import_fixture(FIXTURE)
        host = self.observations("host:192.0.2.160")
        self.assertEqual(host[0]["script"], {"tag": "script", "attrs": {"id": "host-meta"}, "content": [
            {"tag": "table", "attrs": {"key": "names"}, "content": [
                {"tag": "elem", "attrs": {}, "content": ["one"]},
                {"tag": "elem", "attrs": {}, "content": ["two"]}]}]})
        self.assertEqual(host[1]["script"], {"tag": "script", "attrs": {
            "id": "empty-result", "output": ""}, "content": []})
        self.assertEqual(host[2]["script"], {"tag": "script", "attrs": {"id": "no-output"}, "content": [
            {"tag": "elem", "attrs": {"key": "empty"}, "content": []}]})
        pre = next(r for r in self.all("note") if "prescript" in r["text"])["ext"]["nmap_scripts"]
        self.assertEqual(pre[1]["script"], {"tag": "script", "attrs": {
            "id": "pre-structure", "output": ""}, "content": [
                {"tag": "table", "attrs": {}, "content": [
                    {"tag": "elem", "attrs": {"key": "ready"}, "content": ["yes"]}]}]})

    def test_original_bytes_and_each_script_reference_survive_entities_and_unicode(self):
        data = (FIXTURES / FIXTURE).read_bytes()
        report = self.import_fixture(FIXTURE)
        self.assertEqual(rawstore.read(self.eng, report["blob"]), data)
        self.assertEqual(report["blob"], "sha256:" + hashlib.sha256(data).hexdigest())
        observations = [s for r in self.all() for s in r.get("ext", {}).get("nmap_scripts", [])]
        self.assertEqual(len(observations), 11)
        for observation in observations:
            with self.subTest(script=observation["script"]["attrs"]["id"]):
                ref = observation["evidence"]
                start, end = ref["span"]
                self.assertEqual((ref["blob"], ref["origin"], ref["source"]),
                                 (report["blob"], "tool", "nmap-nse.xml"))
                self.assertEqual(data[start:end].decode(), ref["quote"])
                self.assertEqual(ET.fromstring(ref["quote"]).attrib, observation["script"]["attrs"])
        combined = self.observations("service:192.0.2.160-tcp-80")[1]["evidence"]
        opening = '<script id="future-unfamiliar-script" output="First'.encode()
        start = data.index(opening)
        end = data.index(b"</script>", start) + len(b"</script>")
        self.assertEqual(combined["span"], [start, end])
        self.assertIn("&lt;line&gt; &amp; café ☃&#10;", combined["quote"])
        self.assertIn("<![CDATA[<raw>]]>", combined["quote"])
        self.assert_citations_hold()

    def test_identical_imports_and_forced_reads_under_another_name_do_not_duplicate(self):
        data = (FIXTURES / FIXTURE).read_bytes()
        self.import_fixture(FIXTURE)
        before = copy.deepcopy(self.all())
        self.assertEqual(self.import_fixture(FIXTURE)["status"], "already imported")
        again = self.import_fixture(FIXTURE, "nmap")
        self.assertEqual((again["new"], again["updated"]), (0, 0))
        ingest.import_data(self.eng, data, "another-name.xml", tool="nmap")
        self.assertEqual({r["id"] for r in self.all()}, {r["id"] for r in before})
        for old in before:
            self.assertEqual(self.observations(old["id"]), old["ext"]["nmap_scripts"])

    def test_later_scans_keep_changed_and_repeated_observations_with_each_source(self):
        data = (FIXTURES / FIXTURE).read_bytes()
        first = ingest.import_data(self.eng, data, "first.xml")[0]
        later = data.replace(b'start="1760000000"', b'start="1760000002"').replace(
            b'output="A synthetic portal"', b'output="Changed portal"').replace(b"<elem>two</elem>", b"<elem>three</elem>")
        second = ingest.import_data(self.eng, later, "later.xml")[0]
        port = self.observations("service:192.0.2.160-tcp-80")
        self.assertEqual([s["script"]["attrs"]["output"] for s in port], [
            "A synthetic portal", COMBINED["attrs"]["output"], "Changed portal", COMBINED["attrs"]["output"]])
        self.assertEqual([s["evidence"]["blob"] for s in port], [first["blob"]] * 2 + [second["blob"]] * 2)
        self.assertEqual([s["evidence"]["source"] for s in port], ["first.xml"] * 2 + ["later.xml"] * 2)
        host = self.observations("host:192.0.2.160")
        self.assertEqual(len(host), 6)
        self.assertEqual([s["script"]["content"][0]["content"][1]["content"] for s in (host[0], host[3])],
                         [["two"], ["three"]])
        self.assertEqual(len(self.all("note")), 4)
        for observation in port:
            ref = observation["evidence"]
            source = rawstore.read(self.eng, ref["blob"])
            self.assertEqual(source[slice(*ref["span"])].decode(), ref["quote"])
        ingest.import_data(self.eng, later, "later.xml", tool="nmap")
        self.assertEqual(len(self.observations("service:192.0.2.160-tcp-80")), 4)

    def test_repeated_script_elements_in_one_scan_keep_their_distinct_positions(self):
        data = (FIXTURES / FIXTURE).read_bytes()
        script = b'<script id="http-title" output="A synthetic portal"/>'
        data = data.replace(script, script + script, 1)
        ingest.import_data(self.eng, data, "repeated.xml")
        port = self.observations("service:192.0.2.160-tcp-80")
        self.assertEqual(len(port), 3)
        self.assertEqual(port[0]["script"], port[1]["script"])
        self.assertEqual(port[0]["evidence"]["span"], [data.index(script), data.index(script) + len(script)])
        self.assertEqual(port[1]["evidence"]["span"], [data.index(script) + len(script),
                                                    data.index(script) + 2 * len(script)])
        ingest.import_data(self.eng, data, "repeated.xml", tool="nmap")
        self.assertEqual(self.observations("service:192.0.2.160-tcp-80"), port)

    def test_crlf_text_normalises_as_xml_while_references_keep_original_bytes(self):
        data = (FIXTURES / FIXTURE).read_bytes().replace(b"\n", b"\r\n")
        data = data.replace(b"<elem>one</elem>", "<elem>雪\r\n&amp; ice\r\n</elem>".encode())
        report = ingest.import_data(self.eng, data, "crlf.xml")[0]
        self.assertEqual(rawstore.read(self.eng, report["blob"]), data)
        host = self.observations("host:192.0.2.160")
        elem = host[0]["script"]["content"][0]["content"][0]
        self.assertEqual(elem, {"tag": "elem", "attrs": {}, "content": ["雪\n& ice\n"]})
        ref = host[0]["evidence"]
        self.assertIn("雪\r\n&amp; ice\r\n", ref["quote"])
        self.assertEqual(data[slice(*ref["span"])].decode(), ref["quote"])
        self.assertEqual(self.observations("service:192.0.2.160-tcp-80")[1]["script"], COMBINED)

    def test_run_only_results_do_not_invent_targets_or_interpret_reported_claims(self):
        data = b'''<?xml version="1.0"?>
<nmaprun scanner="nmap"><prescript><script id="unfamiliar" output="192.0.2.160:80 vulnerable admin:password"/></prescript>
<postscript><script id="unfamiliar"><elem>192.0.2.161</elem></script></postscript></nmaprun>'''
        report = ingest.import_data(self.eng, data, "run-only.xml")[0]
        self.assertEqual(report["counts"], {"note": 2})
        self.assertEqual({r["type"] for r in self.all()}, {"note"})
        for note in self.all():
            self.assertNotIn("host_id", note)
            self.assertEqual(note["prov"]["text"]["origin"], "tool")
        self.assert_citations_hold()

    def test_text_around_nested_elements_stays_in_document_order(self):
        data = b'''<?xml version="1.0"?><nmaprun><prescript><script id="mixed-text">
<table>before<elem>inside</elem>after<table/><elem>last</elem>end</table>
</script></prescript></nmaprun>'''
        ingest.import_data(self.eng, data, "mixed-text.xml")
        [note] = self.all()
        [observation] = note["ext"]["nmap_scripts"]
        self.assertEqual(observation["script"]["content"], ["\n", {
            "tag": "table", "attrs": {}, "content": [
                "before", {"tag": "elem", "attrs": {}, "content": ["inside"]}, "after",
                {"tag": "table", "attrs": {}, "content": []},
                {"tag": "elem", "attrs": {}, "content": ["last"]}, "end",
            ]}, "\n"])

    def test_a_scan_without_scripts_updates_services_without_erasing_earlier_evidence(self):
        self.import_fixture(FIXTURE)
        before = self.observations("service:192.0.2.160-tcp-80")
        data = b'''<?xml version="1.0"?><nmaprun><host><address addr="192.0.2.160" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="80"><state state="closed"/><service version="2.0"/>
</port></ports></host></nmaprun>'''
        ingest.import_data(self.eng, data, "no-scripts.xml")
        port = records.load_all(self.eng)["service:192.0.2.160-tcp-80"]
        self.assertEqual((port["state"], port["version"], port["product"]), ("closed", "2.0", "Lab server"))
        self.assertEqual(port["ext"]["nmap_scripts"], before)

    def test_full_results_are_searchable_and_returned_by_normal_json_inspection(self):
        code, output = self.run_cli("import", str(FIXTURES / FIXTURE), "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output)["pending"], [])
        code, output = self.run_cli("find", "--where", "id=service:192.0.2.160-tcp-80", "--json")
        self.assertEqual(code, 0)
        [service] = json.loads(output)["records"]
        self.assertEqual(service["ext"]["nmap_scripts"][1]["script"], COMBINED)
        code, output = self.run_cli("find", "未命名", "--json")
        self.assertEqual(json.loads(output)["total"], 1)
        code, output = self.run_cli("find", "--type", "note", "--json")
        self.assertEqual(json.loads(output)["total"], 2)
        self.assertEqual({s["scope"] for r in json.loads(output)["records"]
                          for s in r["ext"]["nmap_scripts"]}, {"prescript", "postscript"})
        code, output = self.run_cli("find", "--where", "id=service:192.0.2.160-tcp-80")
        self.assertEqual(code, 0)
        self.assertIn("--json has it whole", output)
        self.assertNotIn("未命名", output)

    def test_text_inspection_shows_each_script_id_output_content_and_source(self):
        ingest.import_data(self.eng, SHORT_XML, "short.xml")
        code, output = self.run_cli("find", "--type", "service")
        self.assertEqual(code, 0)
        self.assertRegex(output, r"nse +short-script \(port\) +\[tool, short.xml\]")
        self.assertRegex(output, r"output +Hi & bye")
        self.assertRegex(output, r"nse +structured-only \(port\) +\[tool, short.xml\]")
        self.assertRegex(output, r"content +[^\n]*Visible leaf")
        self.assertNotIn("--json has it whole", output)
        self.assertNotIn("nmap_scripts=[", output)

    def test_text_inspection_shows_host_and_scan_scopes(self):
        self.import_fixture(FIXTURE)
        for kind, script_id, scope in (("host", "host-meta", "host"), ("note", "scope-check", "prescript"),
                                       ("note", "scope-check", "postscript")):
            with self.subTest(scope=scope):
                code, output = self.run_cli("find", "--type", kind)
                self.assertEqual(code, 0)
                self.assertRegex(output, rf"nse +{script_id} \({scope}\) +\[tool, nmap-nse.xml\]")

    def test_clipping_one_script_output_does_not_hide_other_results_or_empty_values(self):
        long_value = b"x" * 140 + b"-complete-output"
        data = SHORT_XML.replace(b"Hi &amp; bye", long_value).replace(
            b"</port>", b'<script id="empty-output" output=""/><script id="absent-output"/></port>')
        ingest.import_data(self.eng, data, "long.xml")
        code, output = self.run_cli("find", "--type", "service")
        self.assertEqual(code, 0)
        self.assertIn("x" * 60 + "… (156 chars; --json has it whole)", output)
        self.assertNotIn("-complete-output", output)
        self.assertRegex(output, r"nse +structured-only \(port\)")
        self.assertIn("Visible leaf", output)
        self.assertRegex(output, r"nse +empty-output \(port\)[^\n]*\n +output +\(empty\)")
        self.assertRegex(output, r"nse +absent-output \(port\)")
        code, full = self.run_cli("find", "--type", "service", "--json")
        self.assertEqual(code, 0)
        [service] = json.loads(full)["records"]
        scripts = service["ext"]["nmap_scripts"]
        self.assertEqual(scripts[0]["script"]["attrs"]["output"], long_value.decode())
        self.assertEqual(scripts[2]["script"]["attrs"]["output"], "")
        self.assertNotIn("output", scripts[3]["script"]["attrs"])

    def test_each_historical_observation_shows_its_own_source_in_text(self):
        ingest.import_data(self.eng, SHORT_XML, "first.xml")
        ingest.import_data(self.eng, SHORT_XML.replace(b"Hi &amp; bye", b"Later result"), "later.xml")
        code, output = self.run_cli("find", "--type", "service")
        self.assertEqual(code, 0)
        self.assertRegex(output, r"nse +short-script \(port\) +\[tool, first.xml\]")
        self.assertRegex(output, r"nse +short-script \(port\) +\[tool, later.xml\]")
        self.assertIn("Hi & bye", output)
        self.assertIn("Later result", output)

    def test_search_uses_decoded_values_without_xml_escapes_or_evidence_metadata(self):
        report = ingest.import_data(self.eng, SHORT_XML, "metadataonly.xml")[0]
        for query in ("short-script", "Hi & bye", "structured-only", "label", "Visible leaf"):
            with self.subTest(query=query):
                code, output = self.run_cli("find", query, "--type", "service", "--json")
                self.assertEqual(code, 0)
                self.assertEqual([r["id"] for r in json.loads(output)["records"]], ["service:192.0.2.80-tcp-80"])
        for query in ("amp", "metadataonly", "evidence", "origin", "span", "quote", "blob", "sha256", "tool",
                      "attrs", "content", "scope", "tag", "id", "output", "elem",
                      report["blob"].removeprefix("sha256:")):
            with self.subTest(query=query):
                code, output = self.run_cli("find", query, "--type", "service", "--json")
                self.assertEqual(code, 0)
                self.assertEqual(json.loads(output)["records"], [])
        [service] = self.all("service")
        first = service["ext"]["nmap_scripts"][0]
        self.assertEqual(first["script"]["attrs"]["output"], "Hi & bye")
        self.assertIn("&amp;", first["evidence"]["quote"])
        self.assertEqual(first["evidence"]["source"], "metadataonly.xml")
        self.assert_citations_hold()

    def test_search_traverses_nested_attribute_values_and_unicode_text(self):
        self.import_fixture(FIXTURE)
        for query in ("future-unfamiliar-script", "outer", "same", "first & one", "未命名", "café ☃"):
            with self.subTest(query=query):
                code, output = self.run_cli("find", query, "--where", "id=service:192.0.2.160-tcp-80", "--json")
                self.assertEqual(code, 0)
                self.assertEqual(json.loads(output)["total"], 1)
        self.assertEqual(self.observations("service:192.0.2.160-tcp-80")[1]["script"], COMBINED)

    def test_forced_cli_reimport_upgrades_legacy_records_without_duplicates_or_new_blobs(self):
        path = self.tmp / "before-nse.xml"
        path.write_bytes(SHORT_XML)
        with mock.patch.object(nmap, "_scripts", return_value=None):
            code, output = self.run_cli("import", str(path), "--json")
        self.assertEqual(code, 0)
        blob = json.loads(output)["inputs"][0]["blob"]
        self.assertEqual({r["id"] for r in self.all()}, {"host:192.0.2.80", "service:192.0.2.80-tcp-80"})
        self.assertTrue(all("nmap_scripts" not in r["ext"] for r in self.all()))
        before = records.load_all(self.eng)["service:192.0.2.80-tcp-80"]
        code, output = self.run_cli("import", str(path), "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output)["inputs"][0]["status"], "already imported")
        self.assertEqual(records.load_all(self.eng)[before["id"]], before)
        code, output = self.run_cli("import", str(path), "--tool", "nmap", "--json")
        self.assertEqual(code, 0)
        report = json.loads(output)
        self.assertEqual((report["new"], report["updated"], report["pending"], report["refused"]), (0, 1, [], []))
        service = records.load_all(self.eng)[before["id"]]
        self.assertEqual([service[k] for k in ("host_id", "port", "protocol", "name", "product", "version", "state")],
                         ["host:192.0.2.80", 80, "tcp", "http", "Synthetic server", "1.0", "open"])
        self.assertEqual(service["prov"], before["prov"])
        scripts = service["ext"]["nmap_scripts"]
        self.assertEqual([s["script"]["attrs"]["id"] for s in scripts], ["short-script", "structured-only"])
        self.assertEqual(scripts[0]["script"]["attrs"]["output"], "Hi & bye")
        self.assertEqual({s["evidence"]["blob"] for s in scripts}, {blob})
        self.assertEqual(rawstore.read(self.eng, blob), SHORT_XML)
        self.assertEqual(len(rawstore.manifest(self.eng)), 1)
        code, output = self.run_cli("import", str(path), "--tool", "nmap", "--json")
        self.assertEqual(code, 0)
        report = json.loads(output)
        self.assertEqual((report["new"], report["updated"]), (0, 0))
        self.assertEqual(records.load_all(self.eng)[before["id"]], service)
        self.assert_citations_hold()

    def test_nse_evidence_preserves_host_service_os_and_version_fields(self):
        self.import_fixture(FIXTURE)
        held = records.load_all(self.eng)
        host = held["host:192.0.2.160"]
        self.assertEqual((host["ip"], host["hostnames"], host["os"], host["state"], host["ext"]["os_accuracy"]),
                         ("192.0.2.160", ["nse.lab.test"], "Synthetic OS", "up", "98"))
        port = held["service:192.0.2.160-tcp-80"]
        self.assertEqual([port[k] for k in ("host_id", "port", "protocol", "state", "name", "product", "version")],
                         ["host:192.0.2.160", 80, "tcp", "open", "http", "Lab server", "1.2"])
        self.assertEqual(port["ext"]["extrainfo"], "synthetic")
        self.assertEqual(self.all("finding"), [])
        self.assertEqual(self.all("credential"), [])

    def test_captured_nmap_scripts_are_evidence_without_script_specific_interpretation(self):
        ingest.import_path(self.eng, SAMPLES / "lab/nmap-full.xml")
        ftp = self.observations("service:10.99.56.10-tcp-21")
        self.assertEqual(ftp[0]["script"]["attrs"], {"id": "ftp-anon", "output":
                         "Anonymous FTP login allowed (FTP code 230)"})
        http = self.observations("service:10.99.56.10-tcp-80")
        self.assertEqual(http[0]["script"]["content"], [
            {"tag": "elem", "attrs": {"key": "title"}, "content": ["Trove Lab Portal"]}, "\n"])
        smb = self.observations("host:10.99.56.11")
        self.assertEqual(smb[0]["script"]["attrs"]["id"], "smb2-security-mode")
        self.assertEqual(smb[0]["script"]["content"][0], {"tag": "table", "attrs": {"key": "3:1:1"},
                         "content": ["\n", {"tag": "elem", "attrs": {},
                                            "content": ["Message signing enabled but not required"]}, "\n"]})
        self.assertEqual(self.all("finding"), [])
        self.assertEqual(self.all("credential"), [])
        self.assert_citations_hold()

    def test_captured_postscript_mentions_hosts_but_stays_at_scan_scope(self):
        report = ingest.import_path(self.eng, CORPUS / "scans/goad-full.xml")[0]
        [note] = self.all("note")
        self.assertNotIn("host_id", note)
        [observation] = note["ext"]["nmap_scripts"]
        self.assertEqual((observation["scope"], observation["script"]["attrs"]["id"]),
                         ("postscript", "clock-skew"))
        content = observation["script"]["content"][0]
        self.assertEqual((content["tag"], content["attrs"]), ("table", {"key": "0s"}))
        self.assertEqual([elem["content"] for elem in content["content"] if isinstance(elem, dict)], [
            ["192.168.56.12 (meereen.essos.local)"], ["192.168.56.11 (winterfell.north.sevenkingdoms.local)"],
            ["192.168.56.10 (kingslanding.sevenkingdoms.local)"], ["192.168.56.22 (castelblack.north.sevenkingdoms.local)"],
            ["192.168.56.23 (braavos.essos.local)"],
        ])
        self.assertEqual(observation["evidence"]["blob"], report["blob"])
        self.assertEqual(self.all("finding"), [])
        self.assertEqual(self.all("credential"), [])
        self.assert_citations_hold()

    def test_truncated_xml_still_refuses_the_whole_input_without_partial_records(self):
        data = (FIXTURES / FIXTURE).read_bytes().split(b"</host>", 1)[0]
        with self.assertRaisesRegex(ParserError, "not readable nmap XML: not well-formed XML"):
            nmap.parse(Input("sha256:test", data, "broken.xml"))
        report = ingest.import_data(self.eng, data, "broken.xml")[0]
        self.assertTrue(report["status"].startswith("refused:"))
        self.assertEqual(self.all(), [])
        self.assertEqual(rawstore.entry(self.eng, report["blob"])["ai"], "refused")
        self.assertEqual(rawstore.read(self.eng, report["blob"]), data)
