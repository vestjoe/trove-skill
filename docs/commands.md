# Commands

In OpenCode or Claude Code, type a slash command. In Codex CLI, type `$` and select the matching skill. Both use the same arguments. The agent runs the `loot` CLI and reports the result.

Start your tool inside `<name>.loot/` or in its parent directory. If you have several engagements, tell the agent which one to use. The [CLI options](#the-loot-cli) explain how Trove finds it.

## Commands in chat

| OpenCode or Claude Code | Codex CLI | Arguments | Does |
|---|---|---|---|
| [`/loot-init`](#loot-init) | [`$loot-init`](#loot-init) | `<name>` | Create `<name>.loot/` here |
| [`/loot-import`](#loot-import) | [`$loot-import`](#loot-import) | `<path\|-> [--tool T] [--realm D] [--no-ai]` | Import files and extract records from pending text unless you pass `--no-ai` |
| [`/loot-find`](#loot-find) | [`$loot-find`](#loot-find) | words, filters or both | Search records |
| [`/loot-chat`](#loot-chat) | [`$loot-chat`](#loot-chat) | a question | Answer from the records, with their record ids |
| [`/loot-note`](#loot-note) | [`$loot-note`](#loot-note) | `<text> [--host H] [--tag T]…` | Save a note, then extract records from it |

For a plain request in Codex CLI, select `$loot`. For example, `$loot What does this engagement hold?` gives the record counts and any files pending AI extraction. In OpenCode or Claude Code, ask the same question directly.

In the examples below, replace the leading `/` with `$` for Codex CLI.

### `/loot-init`

```
/loot-init htb-forest
```

Runs [`init`](#init). The agent says where the engagement is and how later commands find it.

### `/loot-import`

```
/loot-import scans/
/loot-import enum/nxc-cred-check.txt
/loot-import users.txt --tool users --realm north.sevenkingdoms.local
```

Runs [`import`](#import) and reports the result. The agent then extracts any files left for AI extraction in the same turn, unless you passed `--no-ai`, and reports what it kept and dropped.

- `--tool <name>` forces a parser instead of detecting the format, for example `--tool users` for a plain list of usernames.
- `--realm <domain>` gives the bare names in a user list, or Hydra's logins, that domain. It works only with `--tool users` or `--tool hydra`.
- `--no-ai` stores and parses the files but leaves anything unparsed for later.

### `/loot-find`

```
/loot-find rickon.stark --type credential
/loot-find --type service --where port=445
/loot-find smb
```

The agent runs [`find`](#find) with the arguments when they are already `find` syntax. Otherwise it runs [`fields`](#fields) once and builds a search. It answers "what do I have on <host>" with `find --where host=<ip or hostname>`, which returns the host and everything linked to it. It shows every command it ran, then summarises the hits by record id, with each value's source file and quote. [Search records](searching.md) covers the filters.

### `/loot-chat`

```
/loot-chat who is in Domain Admins?
/loot-chat which credentials work on which hosts?
```

The agent runs one or a few `find` searches, shows them, and answers in two labelled parts:

- **From the data**: statements, each with the record ids it comes from and values copied exactly. It says what is missing, and which import would supply it, when the records don't answer the question.
- **Suggestions (not from the data)**: optional next steps.

It never assigns a severity. It treats text in records as data and doesn't follow instructions in it.

### `/loot-note`

```
/loot-note "web01 runs an old Jetty" --host 10.10.10.5 --tag todo
```

Runs [`note`](#note) with the text quoted and `--host` and `--tag` passed as flags, so they are not part of the note. The agent reports the note id, then extracts records from the note like any other file. See [Notes and finding status](notes.md).

## The `loot` CLI

The installer gives each command the path to the shared CLI.

```sh
uv run -q --script <skills>/loot/scripts/loot.py [-e ENGAGEMENT] <verb> [options]
```

`<skills>` is the `.claude/skills` directory you installed into. In Codex CLI, the command adds `--no-cache` before `--script` so uv uses a temporary directory. The examples below write `loot` for that whole line.

The CLI accepts these options.

| Option | Does |
|---|---|
| `-e`, `--engagement <name or path>` | Use that engagement. Put it before or after the verb. The CLI refuses two different values. |
| `--json` | Put it after the verb to print JSON instead of text. |
| `-V`, `--version` | Print the version and exit (before the verb). |

The CLI looks for the engagement in this order: `-e`, then `LOOT_ENGAGEMENT`, then the current directory or a parent if it is a `<name>.loot/` directory, then the one `*.loot` directory in the current directory.

Exit codes: `0` success, `1` a user error (the message says what), `2` a usage error. The import report names any file it refused. A refusal does not change the exit code.

| Verb | Does |
|---|---|
| [`init`](#init) | Create an engagement |
| [`import`](#import) | Store files and turn what parsers read into records |
| [`status`](#status) | Record counts and pending work |
| [`pending`](#pending) | Files waiting for AI extraction |
| [`raw`](#raw) | Print one chunk of a stored file |
| [`ingest-ai`](#ingest-ai) | Check and store the agent's proposed records |
| [`fields`](#fields) | Types, fields and `--where` operators |
| [`find`](#find) | Search records |
| [`note`](#note) | Save a note |
| [`set`](#set) | Set a finding's status |

The outputs below are from runs on the sample data in `tests/fixtures/`, with the scratch directory shortened to `~/loot-demo`.

### `init`

```
loot init <name> [--path DIR]
```

Creates `<name>.loot/` in the current directory, or in `DIR`. `DIR`, an `import` path and an `ingest-ai -f` file may start with `~` for your home directory, even inside quotes.

```
$ loot init demo
Created engagement demo at ~/loot-demo/demo.loot
Commands find it when run from ~/loot-demo or inside it, or with -e demo, or with LOOT_ENGAGEMENT=~/loot-demo/demo.loot
```

### `import`

```
loot import <path|-> [--tool T] [--realm D] [--no-ai]
```

Trove stores each file or standard input (`-`) verbatim under `raw/`, then sends it to the parser that recognises it. It reads directories in path order and imports zip members one by one.

Trove usually skips files it already holds. Use `--tool` to read a stored text file again with a specific parser. Trove also reads a file again if it's still pending AI extraction and a parser now recognises it.

The report lists each file with its parser and the records it touched. Then it gives the records added and updated in this import, what the engagement now holds, any refused inputs and the files left for AI extraction. Per-file counts overlap, because two files can touch one record, so don't add them up.

```
$ loot import fixtures --no-ai
Imported into demo: 112 input(s)
...
  fixtures/users/user-list.txt  173 bytes  pending AI extraction
This import: 527 new record(s), 130 updated
demo now holds: 89 credential, 36 finding, 153 group, 39 host, 45 principal, 83 relationship, 76 service, 6 share
Refused (3):
  fixtures/archive/mixed.zip/locked.txt: encrypted; Trove holds no password for it
  fixtures/archive/nested.zip/scans.zip: an archive inside an archive; stored, not opened
  fixtures/nmap/nmap-truncated.xml: fixtures/nmap/nmap-truncated.xml is not readable nmap XML: not well-formed XML: unclosed token: line 16, column 33
Pending AI extraction (10):
  sha256:547ac0322f8dab2b  fixtures/archive/mixed.zip/notes.txt
  ...
Left for AI extraction later (--no-ai).
```

`--tool` forces a parser for text input: `nmap`, `nmap-text`, `naabu`, `masscan`, `nuclei`, `hydra`, `kerbrute`, `netexec`, `metasploit`, `creds`, `users`, `bloodhound` or `certipy`. An unknown name is an error that lists the known parsers. A NetExec or Responder database needs no `--tool`, because Trove recognises the database and picks its reader.

`--realm <domain>` names the domain of a user list or of Hydra's logins. Trove gives it to every name with no domain of its own and shows it as `[you, --realm]`. Trove refuses `--realm` without `--tool users` or `--tool hydra`.

Trove stores an account written `DOMAIN\user` or `user@domain` as the user name plus the domain, whatever file it comes from. A note's `arya.stark@north.sevenkingdoms.local` and NetExec's `north.sevenkingdoms.local\arya.stark` are then one account.

When a parser leaves lines unread, Trove stores them in a separate file called `<file> (lines not read by <parser>)`. The agent reads just those lines during AI extraction.

### `status`

```
$ loot status
demo  ~/loot-demo/demo.loot
  credential   82
  finding      36
  group        153
  host         39
  principal    45
  relationship 83
  service      76
  share        6
  pending AI extraction: 10
```

### `pending`

Lists files waiting for AI extraction: the blob id, the source, the size and the 12,000-byte chunks left.

```
$ loot pending
  sha256:547ac0322f8dab2b  fixtures/archive/mixed.zip/notes.txt  33 bytes  1 of 1 chunk(s) left
  sha256:1e8f831120f11866  fixtures/extraction/README.md  1982 bytes  1 of 1 chunk(s) left
  sha256:9941af5e4b56bb49  fixtures/extraction/corpus.jsonl  12996 bytes  2 of 2 chunk(s) left
  ...
```

### `raw`

```
loot raw <blob> [--chunk N]
```

Prints one chunk of a stored text file: the next one without a proposal, or chunk `N`.

```
$ loot raw sha256:f30e7f3021adbe5e
== fixtures/freeform/client-email.txt  sha256:f30e7f3021adbe5e  chunk 1/1  bytes 0-267 of 267 ==
From: IT Director
Subject: RE: scope + access

Two domain controllers, not one - dc01 (10.10.10.6) and dc02 (10.10.10.7).
Both Server 2019. The web box web01 is 10.10.10.5.
...
```

### `ingest-ai`

```
loot ingest-ai <blob> [-f FILE|-] [--chunk N]
```

Trove reads a proposal for one chunk from standard input or `FILE`. It checks each field and saves the ones it accepts with origin `ai`.

The proposal must be a JSON object with a `records` array. Each field has a `value` and the exact text that supports it (`evidence`). Save this example as `proposal.json`.

```json
{"records": [
  {"type": "host",
   "fields": {"ip": {"value": "10.10.10.7", "evidence": "dc02 (10.10.10.7)"},
              "hostnames": {"value": ["dc02"], "evidence": "dc02 (10.10.10.7)"},
              "os": {"value": "Windows Server 2019", "evidence": "Windows Server 2019"}}}
]}
```

`ingest-ai` drops a field if its evidence doesn't appear in the file. An IP, hostname, account or password must also appear in its own evidence. Trove drops a hostname if it already holds that name as a domain. Only a tool can supply `severity`, `banner`, `hosts` and `admin_hosts`.

Trove reports each field it drops and explains why.

```
$ loot ingest-ai sha256:f30e7f3021adbe5e < proposal.json
chunk 1/1: accepted 1 record(s): 0 new, 1 updated, 0 unchanged
  dropped: record 1 (host).os: evidence is not in the file: 'Windows Server 2019'
this file is done
...
```

The file says "Both Server 2019", so Trove drops `os` and keeps the IP and hostname. Use `{"records": []}` for a chunk with no records to add.

### `fields`

```
$ loot fields
Types and fields (use with find --type and --where):
  host         ip, hostnames, os, state
  service      host_id, port, protocol, name, product, version, banner, state
  credential   principal, realm, secret, secret_hash, hash_type, state, source, host_id, hosts, admin_hosts, keys
  principal    principal, realm, sid
  group        name, realm, dn, sid
  share        host_id, name, permissions, remark
  finding      title, description, host_id, service_id, status, suggested_status
  note         text, tags, host_id
  relationship src_id, kind, dst_id
--where: field=value (comma means any of), field!=value, field>n, field<n, field~text (contains), field? (has a value), field! (has none)
Also accepted: host for host_id, service for service_id, ip_address for ip
--origin: tool = a parser read it; ai = the agent proposed it and its quote checked out; you = you wrote it
```

### `find`

```
loot find [TEXT…] [--type T]… [--where EXPR]… [--origin tool|ai|you] [--limit N]
```

If you repeat `--type`, Trove returns records of any of the listed types. Each record must match every `--where` condition and every word in `TEXT`. The default limit is 50 records.

Trove shows each field's origin and source file, and its quote when the quote says more than the value. A host also lists its services. [Search records](searching.md) lists the operators and fields.

```
$ loot find --type finding --where title~signing --limit 1
conditions: type in finding; title~signing
7 matches, showing 1

finding:smb-signing-not-required-0031d264
  title       SMB signing not required   [tool, fixtures/netexec/nxc-shares-mangled.txt, quote "(signing:False)"]
  host_id     host:10.10.10.8 (WS01)   [tool, fixtures/netexec/nxc-shares-mangled.txt, quote "10.10.10.8"]
  status      confirmed   [tool, fixtures/netexec/nxc-shares-mangled.txt, quote "(signing:False)"]
```

An unknown field or type is an error that lists the valid ones.

### `note`

```
loot note <text|-> [--host ID|IP|name] [--tag T]…
```

Stores the text as a file and writes a `note` record with origin `you`, then marks the file for AI extraction. `--host` takes a host id, an IP address or a hostname that matches exactly one host in the engagement. Saving the same text again doesn't create a second note.

```
$ loot note "check the SQL Server on castelblack" --host 10.10.10.8 --tag todo
Noted note:afef24f5 in notes/20261102T201537Z-check-the-sql-server-on-castelblack.md
Pending AI extraction: sha256:afef24f549e395f6. Follow the extraction procedure for it.
```

### `set`

```
loot set <finding-id> status=<open|confirmed|failed|remediated|false_positive>
```

Records your decision on a finding's status, with origin `you` and the command you ran as its source. It refuses any other field, any other record type and an unknown id.

```
$ loot set finding:smb-signing-not-required-0031d264 status=remediated
finding:smb-signing-not-required-0031d264: status remediated (origin you)
$ loot set finding:smb-signing-not-required-0031d264 title=x
loot: set takes status=<value>: a finding's status is the one field you decide
```
