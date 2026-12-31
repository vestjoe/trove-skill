<p align="center">
  <picture>
    <!-- The colour mark's outline is near-black, so it disappears on a dark
         page. GitHub's dark theme gets the cream monochrome mark instead. -->
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/trove-mark-mono-light.svg">
    <img src="docs/brand/trove-mark.svg" alt="Trove" width="160">
  </picture>
</p>

# Trove

Trove is an agent skill for CTF and training labs. It works in OpenCode, Claude Code and Codex CLI. Trove turns tool output and notes into searchable records in one engagement directory. Each value links back to the exact text it came from.

- Parsers read output from nmap, masscan, naabu, nuclei, NetExec, Metasploit, Hydra, kerbrute, secretsdump, hashcat, John the Ripper, Responder, BloodHound and certipy. They also read kerberoast and AS-REP hashes, user lists and zip archives of these files. See [which formats Trove reads](https://vestjoe.github.io/trove-skill/tools/).
- The agent reads text Trove marks for AI extraction, such as notes and scratch logs. It proposes records with a quote for each value. Trove drops a value if its quote isn't in the file.
- Every field says who stated it: `tool` (a parser), `ai` (the agent, quote checked) or `you` (a note you wrote).

The skill is named `loot`. Use `/loot-*` in OpenCode or Claude Code and `$loot-*` in Codex CLI. Trove uses only the Python standard library and runs on Linux and macOS. It doesn't support Windows yet. See the [documentation](https://vestjoe.github.io/trove-skill/) and [design](docs/SPEC.md).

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

## Requirements

- [uv](https://docs.astral.sh/uv/) on your `PATH` (it fetches Python 3.11+ if you don't have it):

  ```sh
  curl -LsSf https://astral.sh/uv/install.sh | sh
  ```

- [OpenCode](https://opencode.ai), [Claude Code](https://claude.com/claude-code) or [Codex CLI](https://developers.openai.com/codex/cli/).
- git, to clone this repository.

## Install

Clone the repository and run the installer from it:

```sh
git clone https://github.com/vestjoe/trove-skill.git
cd trove-skill
```

| Tool | Scope | Command |
|---|---|---|
| OpenCode | all projects | `./install.sh --opencode --global` |
| OpenCode | one project | `./install.sh --opencode --project /path/to/project` |
| Claude Code | all projects | `./install.sh --claude --global` |
| Claude Code | one project | `./install.sh --claude --project /path/to/project` |
| Codex CLI | all projects | `./install.sh --codex --global` |
| Codex CLI | one project | `./install.sh --codex --project /path/to/project` |

All three tools share one copy of `loot` in `.claude/skills/loot`. For Codex CLI, the installer links `.agents/skills/loot` to that copy and adds five command skills. Run the installer again with the same options to update.

Restart your tool. In Codex CLI, type `$loot` to pick a skill or ask a question such as `$loot What does this engagement hold?`

## Documentation

The full documentation is at <https://vestjoe.github.io/trove-skill/>:

- [Verify your install](https://vestjoe.github.io/trove-skill/install/#verify-your-install) on the sample data, and [uninstall](https://vestjoe.github.io/trove-skill/install/#uninstall).
- [Walkthrough](https://vestjoe.github.io/trove-skill/tutorial/): one host in a GOAD lab, from a scan to your own notes.
- [Commands](https://vestjoe.github.io/trove-skill/commands/) and [the tools Trove reads](https://vestjoe.github.io/trove-skill/tools/), with how to save each tool's output.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) to report bugs or send changes, and [SECURITY.md](SECURITY.md) to report a vulnerability privately.

## License

MIT; see [LICENSE](LICENSE). The parsers are clean-room work from each tool's own output format. faraday-plugins (GPL-3.0) served only as a behaviour reference, and none of its code is in Trove.
