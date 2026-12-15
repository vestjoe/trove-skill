# Install

## Requirements

- [uv](https://docs.astral.sh/uv/) on your `PATH` (it fetches Python 3.11+ if you don't have it):

    ```sh
    curl -LsSf https://astral.sh/uv/install.sh | sh
    ```

- [OpenCode](https://opencode.ai), [Claude Code](https://claude.com/claude-code) or [Codex CLI](https://developers.openai.com/codex/cli/).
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
| Codex CLI | all projects | `./install.sh --codex --global` |
| Codex CLI | one project | `./install.sh --codex --project /path/to/project` |

If you use several tools, run the installer once for each. They share one copy of Trove in `.claude/skills/loot` under your home or project directory. The installer refuses to overwrite an unrelated skill there.

For Codex CLI, the installer links `.agents/skills/loot` to that copy and adds five command skills alongside the link. If a link already points to the shared copy, the installer keeps it. If another skill or link occupies one of those paths, the installer stops and names the path.

Choose one scope for Codex CLI. If you install Trove globally and in the same project, Codex can list each skill twice.

To update, repeat the install command for each tool. Restart the tool afterwards.

## Verify your install

Use a new scratch directory so earlier imports don't affect the results. From the repository root, copy the synthetic and lab data into it.

```sh
mkdir ~/loot-demo
cp -R tests/fixtures ~/loot-demo/fixtures
```

If you installed Trove for one project, repeat the [install command](#run-the-installer) with `--project ~/loot-demo` for this check.

Start OpenCode, Claude Code or Codex CLI in the scratch directory. For Claude Code, replace `opencode` with `claude`. For Codex CLI, use `codex`.

```sh
cd ~/loot-demo
opencode
```

In Codex CLI, open `/skills` and look for `loot` and the five `loot-*` skills. Enter the commands below in the chat, replacing the initial `/` with `$`. For example, start with `$loot-init demo`.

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

For a global install, start in your home directory. For a project install, start in the project directory.

Remove the five commands named `loot-init`, `loot-import`, `loot-find`, `loot-chat` and `loot-note` for the tool you want to uninstall.

| Tool | What to remove |
|---|---|
| OpenCode | The five `.md` files in `.config/opencode/commands/` for a global install or `.opencode/commands/` for a project install |
| Claude Code | The five command directories in `.claude/skills/` |
| Codex CLI | The five command directories in `.agents/skills/` |

For Codex CLI, check where the link points.

```sh
readlink .agents/skills/loot
```

If it points to your shared Trove directory, remove the link.

```sh
unlink .agents/skills/loot
```

If no other tool uses this copy, remove `.claude/skills/loot`. Keep your `<name>.loot/` engagement directories.

