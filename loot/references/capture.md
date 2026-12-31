# Saving tool output for Trove

One way to save each tool's output, chosen from the tool's own save options so
Trove reads all of it. Give the user the row for their tool when they ask how to
save output, or when a file of a tool Trove reads went to AI extraction whole.

| Tool | Save it like this | Import |
|---|---|---|
| nmap | `nmap -sC -sV -oA scans/<name> <targets>` | `scans/<name>.xml` |
| masscan | `sudo masscan <targets> -p1-65535 --banners --source-ip <unused-ip> -oX scans/<name>.xml` | the `.xml` |
| naabu | `naabu -host <targets> -p - -json -o scans/<name>.json` | the `.json` |
| nuclei | `nuclei -l targets.txt -j -o scans/<name>.jsonl` | the `.jsonl` |
| NetExec | set `log_mode = True` in `~/.nxc/nxc.conf` once, or add `--log nxc/<what>.log` to one run | `~/.nxc/logs/`, or the `.log` |
| NetExec database | make a workspace per engagement first: `nxcdb`, then `workspace create <name>` | `~/.nxc/workspaces/<name>/` |
| Metasploit | `creds -o creds.csv` in msfconsole | the `.csv` |
| secretsdump | `secretsdump.py '<domain>/<user>:<pass>@<ip>' \| tee dumps/secretsdump-<ip>.txt` | the `.txt` |
| GetUserSPNs, GetNPUsers | `GetUserSPNs.py -request -dc-ip <ip> <domain>/<user>:<pass> \| tee roast/spns-<domain>.txt` | the `.txt` |
| hashcat | crack with the potfile on (the default), or `--potfile-path loot.pot` | the potfile, before or after the dump that holds the hashes |
| John the Ripper | `john --show --format=<format> <hashfile> > john/show-<name>.txt` | the `.txt` and the hash file, in either order |
| Hydra | `hydra -L users.txt -P passwords.txt -o hydra/<ip>-<service>.txt <service>://<ip>` | the `.txt` |
| kerbrute | `kerbrute passwordspray -d <domain> --dc <dc-ip> users.txt '<password>' \| tee kerbrute/spray-<domain>.txt` | the `.txt` |
| Responder | run it as usual | `Responder-Session.log` and `Responder.db` in the `logs/` folder of Responder's install |
| BloodHound | `bloodhound-ce-python -d <domain> -u <user> -p <pass> -ns <dc-ip> -c All --zip` | the `.zip` |
| certipy | `certipy find -u <user>@<domain> -p <pass> -dc-ip <ip> -json -output adcs/<domain>` | `adcs/<domain>_Certipy.json` |

Why these, and what to avoid:

- **NetExec** `log_mode = True` makes every run write the log that `--log`
  writes: every screen line, plain text, plus the command that ran, under
  `~/.nxc/logs/<date>/`. Import the whole `~/.nxc/logs/` folder. Its `sam/`,
  `lsa/` and `ntds/` files hold hashes with no host; each joins the account the
  log names, unless several hosts hold that hash or it is the empty password's.
  A dump file imported without its log stays apart and says so. The log has
  no colour even when NetExec runs in a terminal; a `script` or tmux recording
  of the same run keeps the colour codes, and Trove sends those lines to the AI.
  Table output Trove has no reader for (`--users`, `--loggedon-users`) also goes
  to the AI, line by line.
- **NetExec database**: NetExec also keeps every host, credential, login and
  admin right it finds in `~/.nxc/workspaces/<name>/smb.db` (and `winrm.db`,
  `mssql.db`). Every run goes into the `default` workspace unless another is
  made, so a `default` database can hold hosts and passwords from earlier
  labs; the import counts its hosts by range so that shows. `--lsa` secrets
  are not in the database; import the logs for those. `ldap.db` and `ssh.db`
  are not read.
- **masscan** has no default ports, so give `-p`. `--banners` needs
  `--source-ip` set to an unused address in the lab range (or a firewall rule
  dropping `--source-port`'s replies); otherwise the OS resets the connection
  before a banner comes back. Its default rate is 100 packets a second; raise
  `--rate` carefully over a VPN. It needs root. Every text format reads:
  `-oX`, `-oG`, `-oL`, `-oJ`, `-oD` and the screen. `-oB` does not; convert it
  with `masscan --readscan <file> -oX <name>.xml`. Each banner is kept on its
  port; masscan's banner type (`title`, `X509`) is not a service name.
- **naabu** `-json` writes one line per open port with its protocol; the
  plain `host:port` lines do not say TCP or UDP, so they go to the AI. On
  naabu 2.7 or later `-oX` or `-oG` reads as well; avoid `-csv`. By default it
  scans only the top 100 ports, which miss 5985, 636, 3268 and 9389, hence
  `-p -`. It records no service names unless `-sV` finds nmap's probe file.
  Since 2.3.3 it uses a connect scan; a SYN scan (`-s s`) needs root and falls
  back with `Routing could not be determined` over a lab VPN. Over a VPN, lower
  `-rate` or add `-verify` so dropped probes do not hide open ports.
  Scanning by name, naabu uses public resolvers: add `-r <lab-dns-ip>`. Its UDP
  scan (`-p u:53`) found nothing in a test lab where `nmap -sU` found DNS and SNMP.
- **nuclei** `-j -o` writes one JSON line per result, with the address it
  reached, the template's name and nuclei's severity; Trove makes each result a
  finding on that host and port, the severity kept as nuclei's. `-o` text and
  the screen read too, but name no address when the target was a name, so
  those results wait until a scan names that host; save the screen with `-nc`,
  since coloured lines go to the AI. `-je` reads; `-me` markdown and `-se`
  SARIF do not (SARIF drops the port). `-or` leaves out each request and
  response, making the file much smaller; Trove does not read them. nuclei
  3.11 and later replace cookies and auth headers in them with `***`. Add
  `-ni` in a lab without internet: its out-of-band checks call public servers.
  Over a VPN, lower `-rl` (150 requests a second by default). Update templates
  with `nuclei -ut` before the run, not during it. `-ms` failed results make
  no finding.
- **Hydra** `-o` keeps only the found lines, after a header with the command
  that ran; `-b json` reads as well, and so does the screen, coloured or not.
  Each found line is a confirmed login with its host and port. Give the target
  as an IP: Hydra writes it as typed, and a name joins only a host a scan
  already holds under that name. Hydra writes no domain, so pass
  `--tool hydra --realm <domain>` when the user names it. Several passwords for
  one login on one host and port make no credential; tell the user it looks
  like a false positive (a wrong failure string, or a server that takes any
  password) rather than a password.
- **kerbrute**: save the screen with `tee`; builds after v1.0.3 leave the `-o`
  file empty. `VALID LOGIN` is a confirmed login and `VALID USERNAME` an
  account, both with the domain from `-d`; no host, since a Kerberos login
  holds for the domain. `VALID LOGIN WITH ERROR` is confirmed too: tell the
  user an expired password has to be changed before it can be used.
  v1.0.3's `-o` file writes an expired password as a plain `VALID LOGIN`,
  without `WITH ERROR` and the reason, so Trove can't tell the user. The
  screen saved with `tee` keeps it. A
  `userenum` line with `KDC_ERR_KEY_EXPIRED` is an account whose password has
  expired.
- **Metasploit**: `creds -o creds.csv` exports the credential database. Trove
  recognises the CSV headers and reads `Password` and `NTLM hash` rows. The
  origin address links the credential to the host it came from; `host` and
  `service` stay in export metadata. A database row proves no successful
  authentication. Other private types, blank accounts or secrets and malformed
  hashes are reported and kept in the original CSV. `cracked_password` stays in
  metadata and doesn't change the credential's secret or state. Metasploit's
  CSV exporter can replace whitespace in values; Trove keeps what it exports.
- **secretsdump** has no save option that records the target, so save the
  screen, with or without `-outputfile`: its `.ntds` file holds the same
  accounts with no domain or host, and its SAM and LSA files lose the sections
  Trove reads. Leave out `-ts` (its timestamps hide them). A SAM dump is tied to its host through the
  dumped machine account's name, so import a scan that names the host too.
- **GetUserSPNs** with `-outputfile` stops printing the hashes, so save the
  screen instead. It asks for RC4 tickets, so AES-only accounts fail with
  `KDC_ERR_ETYPE_NOSUPP` and write nothing; NetExec's `ldap … --kerberoasting
  <file>` gets their `$krb5tgs$18$` hashes.
- **hashcat** potfile lines are `hash:password`; Trove joins each to the account
  whose hash it is. Other `--outfile-format` choices drop the hash or the
  password; `--outfile-format 1,3` writes the password as hex, which cannot be
  told from a hex password.
- **John** `--show` prints the password in place of the hash. Trove joins a
  dump line (`DOMAIN\user:password:rid:lm:nt:::`, cracked with `--format=NT`;
  a line with a non-blank LM column is skipped), a NetNTLM line and an AS-REP
  line (`$krb5asrep$…user@REALM:password`). It does not read `user:password`
  (give John the dump line instead), `?:password` (kerberoast: use hashcat) or
  `--show=left` (import the hash file).
- **Responder** colours its screen output even when piped; its session log is
  the same lines without colour, with the client's address. It is written in
  the `logs/` folder next to `Responder.py`, not where Responder was run. The per-capture
  `logs/*-NTLMv2-*.txt` files name the client only in the file name. `Responder.db`
  holds the same captures plus any cleartext password, each with its client.
- **BloodHound** needs `-c All` (or at least object properties): without them
  users carry no account name and Trove records none. SharpHound's default zip
  works; do not set `--zippassword`. NetExec's `--bloodhound` defaults to
  `-c Default`, so pass `-c All`.
- **certipy** `find` output reads the same saved with `-json`, `-text`, or
  `-stdout | tee` (with or without `-vulnerable`). Each weakness it flags lands
  on the CA's host, found by the CA's DNS name, so import a scan or NetExec
  output that names that host as well; until then the weaknesses wait.

Getting the run to work (seen in a GOAD lab run):

- Kerberos tools need the domain's name to resolve. Without it they fail with
  `Connection error (<DOMAIN>:88)`, which names neither DNS nor the cause; map
  each domain's FQDN to its DC in `/etc/hosts`, or point DNS at the DC.
- ldapdomaindump and adidnsdump fail with `unsupported hash type MD4` on
  OpenSSL 3 (Ubuntu 22.04 and later): enable OpenSSL's legacy provider.
- The account with RID 500 may be renamed: read the RID in the SAM dump
  (`<name>:500:…`) before passing the hash, rather than trying `Administrator`.
- Leave your own address out of SMB sweeps while Responder runs: its fake SMB
  server answers as an invented Windows host, and Trove records it as one.
- impacket installed with pip or pipx is `secretsdump.py`; Kali's package is
  `impacket-secretsdump`; the rows above use the pip names.
