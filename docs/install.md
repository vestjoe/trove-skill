# Install

## Requirements

- [uv](https://docs.astral.sh/uv/) on your `PATH` (it fetches Python 3.11+ if you don't have it):

    ```sh
    curl -LsSf https://astral.sh/uv/install.sh | sh
    ```

- [OpenCode](https://opencode.ai) or [Claude Code](https://claude.com/claude-code).
- git, to clone this repository.

## Run the installer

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

The skill goes in a `.claude/skills/loot` directory, which both OpenCode and Claude Code read. The commands go where each tool looks for them. Running the installer again updates an existing install. It refuses to overwrite a `.claude/skills/loot` directory that isn't a Trove install.

Restart OpenCode or Claude Code afterwards so it picks up the new commands.

## Verify your install

Use a new scratch directory so earlier imports don't affect the results. From the repository root, copy the synthetic and lab data into it.

```sh
mkdir ~/loot-demo
cp -R tests/fixtures ~/loot-demo/fixtures
```

If you installed Trove for one project, repeat the [install command](#run-the-installer) with `--project ~/loot-demo` for this check.

Start OpenCode or Claude Code in the scratch directory. For Claude Code, replace `opencode` with `claude`.

```sh
cd ~/loot-demo
opencode
```

Run these five commands in order.

1. `/loot-init demo`

    Check that Trove creates `~/loot-demo/demo.loot/`. The agent tells you how later commands find it.

2. `/loot-import fixtures`

    Trove reads 88 files and counts 110 inputs including zip members. The [import report](commands.md#import) lists 3 refusals and 10 inputs pending AI extraction.

    In the same turn, the agent reads 7 whole files and the unread lines from 3 others. It reports what Trove kept and dropped. Two hosts share the name `dc01`, so Trove may drop a link that uses that name alone.

3. `/loot-find smb`

    Look for services on ports 445 and 139 and findings such as "SMB signing not required". Check that the agent gives the source file for each result.

4. `/loot-chat "which credentials work on which hosts?"`

    Under **From the data**, check for 10 credential records with a confirmed login on at least one host. The agent gives the record id and hosts for each. Five records also list hosts where the login had admin access (`admin_hosts`).

    If the agent mentions a claim from the sample notes, it should identify the note as the source. A note alone can't confirm a login.

5. `/loot-note "jon.snow kerberoast hash still uncracked" --host 10.10.10.6 --tag todo`

    Check that the agent reports a `note:` id. Run `/loot-find --type note` and look for `host_id host:10.10.10.6` and the tag `todo`. The note text should contain neither `--host` nor `--tag`.

When you're done, remove the scratch directory you created for this check.

## Uninstall

Remove what the installer added:

| Tool | Scope | Remove |
|---|---|---|
| OpenCode | all projects | `~/.claude/skills/loot` and `~/.config/opencode/commands/loot-*.md` |
| OpenCode | one project | `DIR/.claude/skills/loot` and `DIR/.opencode/commands/loot-*.md` |
| Claude Code | all projects | `~/.claude/skills/loot` and `~/.claude/skills/loot-*` |
| Claude Code | one project | `DIR/.claude/skills/loot` and `DIR/.claude/skills/loot-*` |

For example, for Claude Code on all projects:

```sh
rm -r ~/.claude/skills/loot ~/.claude/skills/loot-*
```

Install and uninstall never touch your `<name>.loot/` engagement directories.

