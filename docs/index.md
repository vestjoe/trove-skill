# Trove

Trove is an agent skill for CTF and training labs. It works in OpenCode, Claude Code and Codex CLI. You give it tool output and notes, and Trove keeps them in one engagement directory and turns them into records. Each value in a record names the file it came from and quotes the text Trove read it from. The agent answers your questions from those records.

- Parsers read the output of nmap, masscan, naabu, nuclei, NetExec, secretsdump, kerberoast and AS-REP tools, hashcat, John the Ripper, Hydra, kerbrute, Responder, BloodHound and certipy, and zips of any of these. [Tools Trove reads](tools.md) lists the formats.
- The agent reads text Trove marks for AI extraction, such as notes and scratch logs. It proposes records with a quote for each value. Trove drops a value if its quote isn't in the file.
- Every field says who stated it: `tool` (a parser), `ai` (the agent, quote checked) or `you` (a note you wrote or a finding status you set).

![The tools Trove reads, grouped as scans, logins, hashes, cracked passwords and directory data, each with the records it makes, plus notes and other files that the agent reads. Trove keeps their records in one engagement directory, <name>.loot/.](assets/diagrams/tool-map-light.svg#only-light)
![The tools Trove reads, grouped as scans, logins, hashes, cracked passwords and directory data, each with the records it makes, plus notes and other files that the agent reads. Trove keeps their records in one engagement directory, <name>.loot/.](assets/diagrams/tool-map-dark.svg#only-dark)

The skill is named `loot`. Use `/loot-*` in OpenCode or Claude Code and `$loot-*` in Codex CLI. Trove uses only the Python standard library and runs on Linux and macOS. It doesn't support Windows yet.

## Example

Import the sample data in `tests/fixtures/`, then run `/loot-find rickon.stark --type credential`. In Codex CLI, start the request with `$loot-find` instead. The agent summarises the search results. Each value shows its origin and source file, and its quote when the quote says more than the value.

```
north.acme.local\rickon.stark   (id credential:north.acme.local\rickon.stark+plain-b72c5ada)
  principal   rickon.stark   [tool, fixtures/netexec/nxc-spray.txt]
  realm       north.acme.local   [tool, fixtures/netexec/nxc-spray.txt]
  secret      Winter2022   [tool, fixtures/netexec/nxc-spray.txt]
  state       confirmed   [tool, fixtures/netexec/nxc-spray.txt, quote "[+] north.acme.local\rickon.stark:Winter2022"]
  hosts       host:10.10.10.6 (dc01.lab.local)   [tool, fixtures/netexec/nxc-cred-check.txt, quote "10.10.10.6      445    WINTERFELL       [+] north.acme.local\rickon.stark:Winter2022"]
              host:10.10.10.8 (WS01)   [tool, fixtures/netexec/nxc-cred-check.txt, quote "10.10.10.8      445    CASTELBLACK      [+] north.acme.local\rickon.stark:Winter2022"]
```

## Where to go next

- [Install](install.md) Trove and check the install on the sample data.
- Follow the [walkthrough](tutorial.md): one host in a GOAD lab, from a scan to your own notes.
- Look up the [commands](commands.md) and how to [save each tool's output](tools.md).
- Read [how Trove works](how-it-works.md): engagements, records and where each value comes from.

Trove is MIT licensed. The source, [contributing guide](https://github.com/vestjoe/trove-skill/blob/main/CONTRIBUTING.md) and [security policy](https://github.com/vestjoe/trove-skill/blob/main/SECURITY.md) are on [GitHub](https://github.com/vestjoe/trove-skill).
