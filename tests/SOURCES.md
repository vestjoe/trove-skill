# Fixture sources

Where the fixtures built from a tool's source, the test databases and the single-parser lab captures came from; the other files under `tests/fixtures/` are earlier tool-output samples and hand-written notes. Each file listed under "Built from source" is written line by line from the format string in the tool's published source, at the commit or file and line named, with invented lab values. Kept outside `tests/fixtures/` because every file there is imported by the end-to-end tests.

## Built from source

| File | Built from |
|---|---|
| `netexec/nxc-sam.txt` | NetExec `89a698d` `smb.py` `sam()`; impacket SAM line `"%s:%d:%s:%s:::"` |
| `netexec/nxc-ntds.txt` | NetExec `smb.py` `ntds()`, `(status=…)` suffix removed; impacket `75938fc` NTDS line `"%s:%s:%s:%s:::"` (`secretsdump.py:3072-3074`) |
| `netexec/nxc-pth.txt` | NetExec `smb.py:572-605` `hash_login` (`-H LM:NT` keeps the NT part); the masked line is `audit_mode = *` (`config.py:55-57`) |
| `netexec/nxc-pth-ntds.txt`, `netexec/nxc-shares-then-sam.txt`, `netexec/nxc-pth-refused.txt` | the same format strings as one log holds them: pass-the-hash then `--ntds`; `--shares` (`smb.py:1752-1761`) then `--sam`; a refused hash login (`smb.py:614-616`) |
| `netexec/nxc-kali-proxychains.txt` | kali-defaults `3267d7c` `.zshrc:100` prompt; proxychains-ng `aa87f65` `core.c`, `main.c`; NetExec `98a4679` `smb.py:559`, `logger.py:87-90`; rich `9d8f9a3` traceback panel |
| `netexec/nxc-log-riverrun.log` | NetExec `98a4679` `--log` header and line format (`logger.py:177-199`); banner `smb.py:333`, login `:539`, SAM dump `:2281-2319` |
| `creds/secretsdump-cleartext.txt` | impacket `75938fc` `secretsdump.py`: LSA banner `:2291`, DefaultPassword `:2316-2331`, NTDS `:CLEARTEXT:` `:3173`; `[*]` prefix `logger.py:34-38` |
| `metasploit/creds.csv`, `metasploit/quoted-crlf.csv` | Metasploit Framework `master`, verified 2026-12-31: [`creds.rb`](https://github.com/rapid7/metasploit-framework/blob/master/lib/msf/ui/console/command_dispatcher/creds.rb) `creds_search` (`:320`, `:438-491`) supplies the 10 headers and each row's public, private, realm, human-readable private type, service and cracked password; `build_service_info` (`:301-307`) formats the service; `filter_cred_cores` (`:557-584`) distinguishes the origin host from the login/service host and omits login status. [`Rex::Text::Table`](https://github.com/rapid7/rex-text/blob/master/lib/rex/text/table.rb) `to_csv` (`:154-164`) writes the unquoted header, quotes every data cell, doubles embedded quotes and replaces line breaks and whitespace runs. Both files are synthetic, with invented accounts under `dragonpit.lab.test` and documentation addresses `192.0.2.120-122` and `2001:db8::120-121`. The second file uses CRLF as a transport variant. Empty fields, a public-only row, an unsupported SSH key type and an intentionally malformed NTLM value exercise reporting. Inline CSV variants in `test_metasploit.py` also exercise reordered headers, extra metadata and embedded line breaks; these are parser robustness cases, not claims about the exporter's output. No live Metasploit capture is included; it isn't installed in the Docker lab. |
| `creds/secretsdump-autologon-offline.txt` | the same, offline: DefaultPassword under `(Unknown User)` (`:2095`) |
| `creds/secretsdump-lsa-online.txt` | impacket `75938fc` `secretsdump.py`: `$MACHINE.ACC` keys `:2475`, `plain_password_hex` `:2378`, NT line `:2367`; `NL$KM` hexdump (`structure.py:647-667`) |
| `creds/secretsdump-cached-riverrun.txt` | impacket `75938fc` cached logon `"%s/%s:$DCC2$%s#%s#%s: (%s)"` (`:2262-2269`) |
| `creds/RIVERRUN_192.168.56.24_2026-10-17_091204.sam` | NetExec `98a4679` SAM dump file (`connection.py:216-220`); the same lines as `nxc-log-riverrun.log` |
| `creds/hashcat-session.txt` | hashcat `8e16328` `terminal.c`: start `:268`, status screen `:3772-4654`, `Started:`/`Stopped:` `:295-296` |
| `creds/getnpusers-request.txt` | impacket `GetNPUsers.py` `printTable` `:52-66`, then the `$krb5asrep$` line `:196-198` |
| `creds/Responder-Session.log` | Responder `424fbe5` session log format (`settings.py:364`, `utils.py:104-106`); `Client :`, `Username :`, `Hash :` (`utils.py:462-475`) |
| `creds/westerlands.ntds` | impacket `75938fc` NTDS line `"%s:%s:%s:%s:::"` (`secretsdump.py:3072-3074`), as `-outputfile` writes it (no banner) |
| `creds/westerlands-hashes.txt` | Responder `424fbe5` NetNTLMv2 `user::DOMAIN:challenge:proof:blob` (`utils.py:462-475`, the `Hash :` value); impacket `GetNPUsers.py` `$krb5asrep$23$user@REALM:checksum$edata2` (`:196-198`) |
| `creds/john-show-ntds.txt` | John `37bebbe` (bleeding-jumbo) `john --show --format=NT westerlands.ntds`: `login:password` then the input line after the hash, rid put back in front (`loader.c:573,624-630,2411-2420`); summary `john.c:1131-1136`; the password holds a `:` |
| `creds/john-show-netntlmv2.txt` | John `37bebbe` `--show --format=netntlmv2 westerlands-hashes.txt`: l0phtcrack branch (`loader.c:632-641`), `source` is `DOMAIN:challenge:proof:blob` (`:573`, `:2418-2420`); one hash loaded, so `0 left` |
| `creds/john-show-asrep.txt` | John `37bebbe` `--show --format=krb5asrep westerlands-hashes.txt`: the line splits at the first `:` (`loader.c:514-515`), so the login is `$krb5asrep$23$user@REALM` and nothing follows the password (`krb5_asrep_common_plug.c:60-118`) |
| `nmap/naabu-basic.xml`, `nmap/naabu-basic.gnmap` | naabu v2.7.0 `pkg/runner/output_nmap.go`: `writeNmapXML` (`xml.Header`, `<!DOCTYPE nmaprun>`, two-space indent, state `open`) and `writeGreppable` (`# Naabu %s scan initiated`, `Host: %s (%s)\tPorts:`, `%d/open/%s//%s//%s/`, `# Naabu done at`) |
| `naabu/naabu-sunspear.json` | naabu v2.3.0 `v2/pkg/runner/output.go` `jsonResult` (embedded `Result` then `port`, `protocol`, `tls`; `host` only when it differs from `ip`) |
| `naabu/naabu-pyke-sv.json` | naabu v2.7.0 `pkg/runner/output.go` `jsonResult` with `-sV` service fields (`pkg/port/port.go` `Service`), written to the `-o` file |
| `nmap/masscan-basic.xml` | masscan `8e6b3b0` `out-xml.c`: `xml_out_open`, `xml_out_status`, `xml_out_banner` (a banner is its own `<host>`), `xml_out_close`; `\r\n` line ends |
| `nmap/masscan-basic.gnmap` | masscan `8e6b3b0` `out-grepable.c`: `Timestamp: %llu\tHost: %s ()\tPorts: …` with the service from `tcp_service_name(port)`, banner line `Host: %s ()\tPort: %u\tService: %s\tBanner: %s` |
| `masscan/masscan-list.txt`, `masscan/masscan.json`, `masscan/masscan.ndjson`, `masscan/masscan-screen.txt` | masscan `8e6b3b0` `out-text.c` (`-oL`), `out-json.c` (`-oJ`, `,` line before every record but the first), `out-ndjson.c` (`-oD`), `output.c` `output_report_status`/`output_report_banner` (screen, padded to 79 columns, ARP with MAC and vendor); banner escaping `\xNN` / `\u00NN`; the same scan as `nmap/masscan-basic.*` |
| `nmap/nmap-verbose-os.nmap` | nmap `f06480d` `-v -d` lines (`nmap.cc`, `output.cc`, `scan_engine.cc`, `osscan.cc`, `timing.cc`, `tcpip.cc`), checked against a real nmap 7.98 run |
| `nuclei/nuclei-highgarden.jsonl`, `nuclei/nuclei-highgarden.json`, `nuclei/nuclei-highgarden.txt`, `nuclei/nuclei-highgarden-screen.log` | nuclei v3.11.1 `a8c88fe` `pkg/output/output.go` `ResultEvent` (key order, `port` a string, `matcher-status` always written), `pkg/utils/json` (compact, `<` and `>` escaped), `pkg/output/format_screen.go` (`[id:matcher] [matched|failed] [type] [severity] target [extracts] [meta]`, `-ts` prefix), `pkg/reporting/exporters` (`-je`: one array line, as in the lab capture), `internal/runner/banner.go` and gologger `[INF]`/`[WRN]` lines; one line in the pre-3.1 shape (`host` a URL, no `port`; string `author` and `tags`); checked against the lab captures in `samples/lab/` |
| `hydra/hydra-stormsend.txt` | Hydra `707c822` (v9.8dev) `-o` text: header `# %s %s run at %s on %s %s (%s …)` (`hydra.c:4106-4109`), found line `[%d][%s] host: %s   login: %s   password: %s` (`:4394`) |
| `hydra/hydra-dragonstone-console.txt` | Hydra `707c822` console through `tee` (no colour, `:2727-2728`): banner `:2382-2384`, `starting at` `:2753`, `[DATA]` `:4046-4067`, found line with `misc:` `:4376` (since `79f7d52`, in v9.6 and v9.7), summary `:4607-4609`, `finished at` `:4684`; one login reported with four passwords, the false positive `hydra_skip_user` (`:2146`) leaves to tasks already in flight |
| `hydra/hydra-ftp.json` | Hydra `707c822` `-b json` (`:2619-2629`): head `:4089-4103`, result `:4377-4383`, tail `:4686-4690` |
| `kerbrute/kerbrute-userenum-vale.txt` | kerbrute `9cfb81e` `userenum --dc 192.168.56.90` through `tee`: banner `main.go:9`, `util/banner.go:5-14` (source build: `dev (n/a)`, `util/version.go:9-10`); log prefix and colour `util/log.go:15-17` (go-logging `970db52` `log_nix.go:30-36,101-109`, no tty check); `Using KDC(s):` and `\t%s\n` `cmd/setup.go:52-55`, the KDC given without a port gets `:88` (gokrb5 `7297460` `v8/config/krb5conf.go:381-388`), and Go's `log.Output` puts the colour reset on a line of its own; `VALID USERNAME` `cmd/worker.go:101,108`; AS-REP dump `session/session.go:180`, hash `util/hash.go:10-15`; `Done!` `cmd/userenum.go:78` |
| `kerbrute/kerbrute-spray-vale.txt` | kerbrute `9cfb81e` `passwordspray --dc 192.168.56.90` through `tee`: as above, `VALID LOGIN` `cmd/worker.go:76,82`, `VALID LOGIN WITH ERROR` with `User's password has expired` `cmd/worker.go:80`, `session/errors.go:52-54`; `Done!` `cmd/passwordspray.go:100` |
| `kerbrute/kerbrute-o-vale.txt` | kerbrute `v1.0.3` (`9dad6e1`) `passwordspray -o`: no-colour format `util/log.go:18-20,24-31`, no banner; `VALID LOGIN` `cmd/worker.go:76,79` at that tag; the password holds a `:` |

HIGHGARDEN (192.168.56.70, 2001:db8:5eed::70), 192.168.56.71, BRAAVOS's 192.168.56.72 (nuclei; the account margaery.tyrell), 192.168.56.50, .51, .53 and 2001:db8:5eed::52 (masscan), OLDTOWN (192.168.56.40), SUNSPEAR (192.168.56.43, 2001:db8:5eed::43), PYKE (192.168.56.45), 192.168.56.41, .42 and .44, RIVERRUN (192.168.56.24), 192.168.56.25, STORMSEND (192.168.56.80), DRAGONSTONE (192.168.56.81), 192.168.56.82 (Hydra) and the accounts jojen.reed, meera.reed, osha, davos.seaworth, gendry, podrick.payne and brienne.tarth (Hydra), the domain vale.sevenkingdoms.local with its KDC 192.168.56.90 the accounts robin.arryn, mya.stone, yohn.royce, lothor.brune and harrold.hardyng (kerbrute) and the domain westerlands.sevenkingdoms.local (NetBIOS WESTERLANDS) with the accounts kevan.lannister, addam.marbrand, lancel.lannister, jeyne.westerling and tyrek.lannister (John) are invented and held by no other fixture.

## Synthetic XML

`nmap/nmap-nse.xml` is hand-written synthetic XML, not a captured scan. Its `script`, `table` and `elem` shapes follow the existing Nmap 7.95 captures in `samples/lab/nmap-full.xml`. All hostnames and documentation addresses (`192.0.2.160` and `.161`) are invented. It covers host, TCP/UDP port, prescript and postscript scopes; arbitrary ids; missing and empty output; repeated keys; unnamed and nested elements; entities, Unicode, multiline output and empty values. Mixed text and CDATA exercise XML preservation rather than claim a particular NSE script emits them. Inline variants in `test_nmap_nse.py` cover later scans, repeated observations, CRLF and truncated XML. The synthetic `SHORT_XML` uses the invented address `192.0.2.80` for per-script text inspection, decoded-only searches and forced re-imports of legacy records; legacy setup disables script extraction while preserving the original bytes and core imports. Expected decoded values and target associations are specified independently in the tests. The captured lab XML also remains a direct regression input, unchanged.

## Databases

`tests/databases/` holds SQL that each test turns into a database, so no binary is committed. The tables are those NetExec v1.5.1 (`c7dc286b`) and Responder v3.2.2.0 (`424fbe5`) create. DREADFORT (10.10.10.23), KARHOLD (10.10.10.24), OLDBOX (192.168.56.31) and the accounts roose.bolton, ramsay.snow, svc_gpp, hodor and gilly are invented; rickon.stark matches `netexec/nxc-cred-check.txt` so the two import together.

| File | Built from |
|---|---|
| `nxc-smb.sql` | `nxc/protocols/smb/database.py:42-190`; `smb.py:273-283` `add_host`, `:1479` `add_share` |
| `nxc-winrm.sql` | `nxc/protocols/winrm/database.py:20-70` |
| `nxc-ldap.sql` | `nxc/protocols/ldap/database.py:19-46` (no relations, so Trove has no reader for it) |
| `responder.sql` | Responder `utils.py:410-450` (`CreateResponderDb`, `SaveToDb`); meera.reed's row is the capture in `creds/Responder-Session.log` |

## Single-parser captures

Real output from run 2 in `tests/corpus/SOURCES.md`, with the same values replaced.

| File | Command |
|---|---|
| `netexec/nxc-sam-goad.log` | `netexec smb 192.168.56.22 -u goadmin -p … -d north.sevenkingdoms.local --sam --log …` |
| `netexec/nxc-failed-login.txt` | `netexec smb 192.168.56.10 -u brandon.stark -p 'NotThePassword1'` |
| `netexec/nxc-pth-lmnt-refused.txt` | `netexec smb 192.168.56.23 -u goadmin -H '<LM>:<NT>' --local-auth` (refused) |
| `nmap/nmap-os-verbose.gnmap` | `nmap -sV -O --traceroute -v -oA … 192.168.56.11 192.168.56.22` (nmap 7.80 crashed after writing all three files) |
| `bloodhound/north_default_20261019142903_bloodhound.zip` | `bloodhound-ce-python -d north.sevenkingdoms.local -u brandon.stark -p … -ns 192.168.56.11 --zip` (default collection: no object properties) |

## Captures from other projects

Real tool output published under an open licence, kept in `tests/samples/` so the end-to-end imports of `tests/fixtures/` do not include it. Each file is as published.

| File | Source |
|---|---|
| `samples/masscan/rzlab-masscan.xml` | runZeroInc/runZeroHound `f19aafa` `examples/rzlab-masscan.xml`: a masscan `-oX --banners` scan of runZero's lab (private addresses). MIT License, Copyright (c) 2025-2026 runZero, Inc |

## Lab captures

`samples/lab/` is one run of `tests/lab/capture.sh` (masscan 1.3.2, naabu 2.7.0, Nmap 7.95) against the Docker lab in `tests/lab/` (10.99.56.10–.12; see its README). Files are as written, except that `masscan.bin` (binary), `naabu.txt` (plain `host:port`) and an empty `naabu -p u:…` result are not kept. The `nuclei*` files come from a later run with nuclei 3.11.1 and nuclei-templates v10.5.0 (MIT; the template names, descriptions and references in them are the templates'); the coloured screen capture is not kept. In that run nuclei's SMB and SNMP templates fired for 10.99.56.11 in the text runs but not in the `-j` run.

| File | Command (in the scanner container) |
|---|---|
| `masscan.{xml,gnmap,txt,json,ndjson}` | `masscan 10.99.56.10,10.99.56.11,10.99.56.12 -p1-65535,U:53,U:123,U:161,U:11211 --banners --source-ip 10.99.56.250 --rate 2000 --wait 5 -oB masscan.bin`, then `masscan --readscan masscan.bin -oX/-oG/-oL/-oJ/-oD …` |
| `masscan-screen.txt` | the same with `-p21-25,53,80,443,445,6379,8080,U:161` and no `-o`, screen and errors saved (`> … 2>&1`) |
| `naabu.json`, `naabu-names.json`, `naabu-sv.json` | `naabu -host <addresses or lab-*.lab.test names> [-r 10.99.56.11] -p 21,22,23,25,53,80,123,139,161,443,445,6379,8080,11211 -silent [-sV] -json -o …` |
| `naabu.xml`, `naabu.gnmap` | the same with `-sV -oX naabu.xml -oG naabu.gnmap` |
| `nmap-full.*`, `nmap-udp.*` | `nmap -sV -sC -p <the same ports> -oA nmap-full <addresses>`; `nmap -sU -sV -p53,123,161,11211 -oA nmap-udp <addresses>` |
| `nuclei.jsonl`, `nuclei.json` | `nuclei -duc -ni -ud /opt/nuclei-templates -t …/ssl -t …/network -t …/javascript -t …/http/technologies -t …/http/misconfiguration -rl 50 -l nuclei-targets.txt -silent -j -o nuclei.jsonl -je nuclei.json`; the targets are the three addresses and `http://10.99.56.12:8080` |
| `nuclei.txt` | the same with `-silent -o nuclei.txt` |
| `nuclei-ms.txt` | `nuclei -duc -ni -ud /opt/nuclei-templates -t …/ssl -t …/network -rl 50 -l nuclei-targets.txt -silent -ms -ts -o nuclei-ms.txt` |
| `nuclei-names.jsonl` | `nuclei -duc -ni -ud /opt/nuclei-templates -t …/ssl -t …/network -t …/javascript -t …/http/technologies -t …/http/misconfiguration -rl 50 -l nuclei-names.txt -silent -j -or -o nuclei-names.jsonl`; the targets are the three `lab-*.lab.test` names |
| `nuclei-screen.txt` | `nuclei -duc -ni -ud /opt/nuclei-templates -t …/ssl -t …/network -t …/javascript -t …/http/technologies -t …/http/misconfiguration -rl 50 -l nuclei-targets.txt -nc`, screen and errors saved (`> … 2>&1`) |

`samples/lab-creds/` is one run of `tests/lab/capture.sh creds` (Hydra v9.8dev `707c822`, kerbrute `9cfb81e` and v1.0.3, impacket `75938fc`, John 1.9.0-jumbo-1+bleeding `37bebbe`) against lab-web and the Samba domain controller lab-dc (`arbor.lab.test`, 10.99.56.13). Files are as written. `tests/test_lab_creds.py` reads them. kerbrute `9cfb81e` given `-o` left the file empty (0 bytes) while its screen showed both logins, so only v1.0.3's `-o` file is kept.

| File | Command (in the creds container) |
|---|---|
| `hydra-ssh.txt` | `hydra -L web-users.txt -P web-passwords.txt -t 4 -o hydra-ssh.txt ssh://10.99.56.10` |
| `hydra-ftp.json` | `hydra -L web-users.txt -P web-passwords.txt -b json -o hydra-ftp.json ftp://10.99.56.10` |
| `hydra-ftp-console.txt` | `hydra -L web-users.txt -P web-passwords.txt ftp://10.99.56.10 \| tee hydra-ftp-console.txt` |
| `kerbrute-userenum.txt` | `kerbrute userenum -d arbor.lab.test --dc 10.99.56.13 users.txt \| tee kerbrute-userenum.txt` |
| `kerbrute-spray.txt` | `kerbrute passwordspray -d arbor.lab.test --dc 10.99.56.13 users.txt Spring-Lab-26 \| tee kerbrute-spray.txt` |
| `kerbrute-o.txt` | kerbrute v1.0.3 `passwordspray -d arbor.lab.test --dc 10.99.56.13 -o kerbrute-o.txt users.txt Spring-Lab-26` |
| `getnpusers.txt` | `GetNPUsers.py arbor.lab.test/ -usersfile users.txt -no-pass -dc-ip 10.99.56.13 \| tee getnpusers.txt` |
| `netntlmv2.txt` | the hash line of `smbserver.py -debug -smb2support share /tmp` while `smbclient //10.99.56.6/share -W ARBOR -U rowan.ash%… -c ls` logs in |
| `arbor.ntds` | not a tool's output: `dc/lab.py ntds` on lab-dc writes each account in secretsdump's NTDS line format, since secretsdump cannot replicate from Samba |
| `john-show-nt.txt`, `john-show-left.txt` | `john --pot=john.pot --format=NT --wordlist=wordlist.txt arbor.ntds`, then `john --pot=john.pot --show --format=NT arbor.ntds > john-show-nt.txt`, and `--show=left` |
| `john-show-krb5asrep.txt` | the same with `--format=krb5asrep getnpusers.txt` |
| `john-show-netntlmv2.txt` | the same with `--format=netntlmv2 netntlmv2.txt` |
