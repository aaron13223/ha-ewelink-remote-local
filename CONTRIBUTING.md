# Contributing

## Setup

```bash
python3.14 -m venv .venv
.venv/bin/pip install -r requirements_dev.txt
.venv/bin/pre-commit install
```

Run everything CI runs:

```bash
.venv/bin/ruff check . && .venv/bin/ruff format --check . && .venv/bin/mypy && .venv/bin/python -m pytest -q
```

## Code style

The integration follows [Home Assistant's core code standards](https://developers.home-assistant.io/docs/development_guidelines).
Tooling enforces most of it; the config lives in `pyproject.toml`.

| Area | Standard | Enforced by |
|---|---|---|
| Layout and formatting | [PEP 8](https://peps.python.org/pep-0008/), 88 columns, Black-compatible | `ruff format` |
| Lint | pyflakes, pycodestyle, bugbear, bandit, simplify, pyupgrade, … | `ruff check` |
| Imports | sorted (isort), `from __future__ import annotations` first | `ruff check` (`I`) |
| Types | full annotations ([PEP 484](https://peps.python.org/pep-0484/)), modern syntax (`list[str]`, `X \| None`) | `mypy --strict` |
| Docstrings | [PEP 257](https://peps.python.org/pep-0257/), [Google style](https://google.github.io/styleguide/pyguide.html#38-comments-and-docstrings) | `ruff check` (`D`) |

### Docstrings

Python's equivalent of JSDoc is the docstring: a string literal as the first statement of a module, class or
function, readable at runtime (`help()`) and by documentation tools.

- **Every** module, class, and public function/method has one. Private helpers get at least one line.
- The first line is a one-sentence **summary in the imperative mood** ending with a period
  (`"""Decode one raw BLE advertisement."""`, not `"""This function decodes..."""`).
- For anything non-trivial, add sections after a blank line. Don't repeat the type hints; describe meaning,
  units, ranges and edge cases:

```python
def is_new(self, packet: R5Packet) -> bool:
    """Record ``packet`` and report whether it starts a new press.

    Args:
        packet: A decoded packet from any input source.

    Returns:
        ``True`` if the packet differs from the last one seen for the same
        remote, ``False`` if it is a repeat.

    Raises:
        ValueError: Only if it actually can; omit the section otherwise.
    """
```

- Dataclasses and other data holders list fields under `Attributes:`.
- Module docstrings say what the module is for and anything a reader needs before the code (e.g. where the
  protocol is documented).
- Module-level constants may have a docstring on the line after them.

### Comments

- Explain **why**: constraints, protocol facts, Home Assistant quirks, non-obvious trade-offs. Never restate the
  code.
- Describe the code as it is now. History (dates, "used to", ticket or phase names) belongs in commit messages
  and the changelog.
- `TODO(username): ...` with an owner, or open an issue instead.
- Suppressions are specific and justified: `# noqa: BLE001 - decode() must never raise`,
  `# type: ignore[attr-defined]  # reason`.

### Home Assistant specifics

- No blocking I/O in the event loop; use `@callback` for sync functions that run in it.
- Logging: `_LOGGER = logging.getLogger(__name__)`, lazy `%s` args, no f-strings in log calls, no trailing period.
- User-facing text goes in `strings.json` (and `translations/en.json`), never hard-coded.

## Tests

- New behavior comes with tests (`tests/`, pytest + `pytest-homeassistant-custom-component`).
- Tests use synthetic packets from `tests/ewelink_remote_local/packets.py` or captured fixtures.

## Commits

[Conventional Commits](https://www.conventionalcommits.org/): `type(scope): summary` in the imperative,
≤ 72 characters, e.g. `fix(listener): drop packets without raw data`. Types: `feat`, `fix`, `docs`, `refactor`,
`test`, `ci`, `chore`. Breaking changes: `feat!:` plus a `BREAKING CHANGE:` footer.

## Versioning and releases

[Semantic Versioning](https://semver.org/): `MAJOR.MINOR.PATCH`.

- **MAJOR**: breaking for users: entity IDs/unique IDs, event types, config-entry data, or dropping an HA version.
- **MINOR**: new features, backwards compatible (new model, new diagnostic, new option).
- **PATCH**: bug fixes and internal changes with no user-visible behavior change.

Release steps:
1. Move the `[Unreleased]` entries in `CHANGELOG.md` under a new `[X.Y.Z] - YYYY-MM-DD` heading
   ([Keep a Changelog](https://keepachangelog.com/)) and update the compare links.
2. Set `"version"` in `custom_components/ewelink_remote_local/manifest.json` to `X.Y.Z`.
3. Commit `chore(release): vX.Y.Z`, wait for CI to pass, then tag `vX.Y.Z` and publish a GitHub release
   with the changelog section as notes. HACS installs from releases.
