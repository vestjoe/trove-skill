# Troubleshooting

**Codex CLI can't find a command.** Open `/skills` and look for `loot` and the five `loot-*` skills. If they're missing, check the [install scope](install.md#run-the-installer) and restart Codex CLI. In chat, use `$` for Trove commands, for example `$loot-init demo`.

**"no engagement here".** Start your tool in the directory that holds `<name>.loot/` or anywhere inside `<name>.loot/`. To create an engagement, run `/loot-init <name>` or, in Codex CLI, `$loot-init <name>`.

**A file is refused.** Trove stores encrypted zip members, nested zips and files a parser fails on, but doesn't read them. The import report names each one and says why.

**A file is pending AI extraction.** Unless you passed `--no-ai`, the agent extracts pending files in the same turn as the import. Ask "extract the pending files" to run it later.

**Values are waiting.** Some records need another file first: a SAM dump needs a scan that names its host, and a certipy weakness needs the CA's host. The input waits, and Trove reads it again after every later import, so import order doesn't change the result. [How Trove works](how-it-works.md) shows a dump that waits for its scan.

**A credential is missing.** Guest-fallback logins, failed logins and masked (`********`) secrets never become credentials. The import report says how many there were.

**A tool fails in the lab.** [Getting the run to work](tools.md#getting-the-run-to-work) lists known lab failures and their fixes, for example Kerberos tools failing with `Connection error` on port 88.
