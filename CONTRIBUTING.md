# Contributing to Trove

Build only what [the spec](docs/SPEC.md) requires. For a new feature, open an issue first that describes the problem it solves.

Security problems go through [SECURITY.md](SECURITY.md), not public issues.

## Reporting bugs

Open an issue with:

- the Trove version (`loot.py --version`), OS and tool (OpenCode, Claude Code or Codex CLI);
- the command you ran and what it printed;
- what you expected instead;
- for a parser bug, a minimal input file that reproduces it.

Attach only synthetic or lab data, never output from a real engagement.

## Development

You need [uv](https://docs.astral.sh/uv/) and git.

```sh
git clone https://github.com/vestjoe/trove-skill.git
cd trove-skill
uv run --python 3.11 python -m unittest discover -s tests -t .
```

To try a change, install it into a scratch project with `./install.sh --opencode --project DIR`, `./install.sh --claude --project DIR` or `./install.sh --codex --project DIR`. Follow [Verify your install](docs/install.md#verify-your-install). In Codex CLI, check that `/skills` lists `loot` and all five command skills. Use `$loot-*` in place of `/loot-*`.

To build the documentation in `site/`, run `uvx --python 3.11 zensical@0.0.74 build --clean --strict`. To preview it, run `uvx --python 3.11 zensical@0.0.74 serve`.

## Coding standards

- Follow the [spec's requirements for Python and dependencies](docs/SPEC.md#decisions).
- Add a comment only when the code can't express the point. Keep it to two lines at most. Omit narration, banners, commented-out code and TODOs.
- Use at most four lines per docstring. Say what the function does, what it takes and what it refuses.
- Explain why a rule exists in the spec or the commit message.

## Pull requests

1. Branch from `main` and keep one change per pull request. For phased work, use one branch (`phase-N-<name>`) and one pull request per phase.
2. Follow the [coding standards](#coding-standards).
3. Add or update tests. A new parser or format adds a fixture under `tests/fixtures/` and its source in `tests/SOURCES.md`, and, when the tool can run in the Docker lab in `tests/lab/`, a real capture under `tests/samples/` with a test that imports it. A new capture of the GOAD lab adds to `tests/corpus/goad/` and its command to `tests/corpus/SOURCES.md`.
4. Update the spec in the same pull request if you change the scope, layout, data format, CLI or commands. For changes to user-visible behaviour, update both the spec and the relevant page in `docs/`. Follow [docs/STYLE.md](docs/STYLE.md) when writing documentation.
5. Run the tests. CI runs them on Linux and must pass before merge.

Use only synthetic or lab data for tests. Keep real hosts, credentials, client names and personal data out of the repository and its history.

## License

Contributions are licensed under the [MIT License](LICENSE).
