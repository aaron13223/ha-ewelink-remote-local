# Development

## Tests

```bash
python -m venv .venv
.venv/bin/pip install -r requirements_dev.txt
.venv/bin/python -m pytest -q
```

Coding, commit and release conventions are in [CONTRIBUTING.md](../CONTRIBUTING.md). `pyproject.toml` sets `asyncio_mode=auto` and `pythonpath=.`. The suite covers the decoder (including real captured
packets in `tests/ewelink_remote_local/fixtures*.json`), config flow, replay/dedupe rules, entities, diagnostics,
the HCI monitor parser and BPF filter, and the tools.

CI (`.github/workflows/validate.yml`) runs hassfest, the HACS validator, ruff, mypy and the test suite.

`tests/ewelink_remote_local/packets.py::make_r5_raw(...)` builds valid advertisements for tests.

## Tools (`tools/`, stdlib-only)

| Tool | Use |
|---|---|
| `r5decode.py` | decode one advertisement given as hex |
| `hci_mon.py` | minimal read-only btmon. Run as root on the machine with the adapter (e.g. inside the HA container): `python3 hci_mon.py --duration 600 --addr 66:55:44:33:22:11 --out capture.jsonl` |
| `hci_analyze.py` | summarize a capture: presses, copies per press, counter gaps, optional latency vs. HA events |
| `hci_to_fixtures.py` | turn selected presses from a capture into test fixtures |
| `lint_automations.py` | reject invalid `event_type` values in automation YAML |

## Local files

Anything site-specific (credentials, captures, backups, your own automations and notes) belongs in `local/` or
`.env`, both gitignored. See `.env.example`.
