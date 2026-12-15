#!/usr/bin/env python3
"""Convert selected presses from an hci_mon.py JSONL capture into fixture entries.

Entries use the same schema as tests/ewelink_remote_local/fixtures.json:
  {"name": <label>, "source": "hci_mon", "raw_hex": <first copy>, "expected": {..}|null}
and are appended to the JSON file given with --out. The repository's real
fixtures.json is refused as a target; copy/merge intentionally by hand.

Usage:
  hci_to_fixtures.py capture.jsonl --out new_fixtures.json --count 42 --count 43 \
      --label idle_first
  hci_to_fixtures.py capture.jsonl --out new_fixtures.json --all --label soak
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
from pathlib import Path

try:
    from hci_analyze import ACTION_NAMES, decode, group_presses, load_jsonl
except ImportError:  # imported as tools.hci_to_fixtures
    from tools.hci_analyze import ACTION_NAMES, decode, group_presses, load_jsonl

ROOT = Path(__file__).resolve().parent.parent
REAL_FIXTURES = (ROOT / "tests" / "ewelink_remote_local" / "fixtures.json").resolve()


def sanitize_label(label: str | None) -> str | None:
    if label is None:
        return None
    cleaned = re.sub(r"[^a-zA-Z0-9]+", "_", label.strip()).strip("_").lower()
    return cleaned or None


def fixture_name(press: dict, label: str | None = None) -> str:
    action = ACTION_NAMES.get(press["action"], str(press["action"]))
    suffix = f"b{press['button']}_{action}"
    lab = sanitize_label(label)
    if lab:
        return f"hci_{lab}_count{press['count']}_{suffix}"
    return f"hci_press_{press['count']}_{suffix}"


def make_fixture(press: dict, *, label: str | None = None, name: str | None = None) -> dict:
    """Build one fixtures.json-compatible entry from the first copy of a press."""
    raw_hex = press["copies"][0]["raw_hex"]
    pkt = decode(bytes.fromhex(raw_hex))
    expected = dataclasses.asdict(pkt) if pkt is not None else None
    entry: dict = {
        "name": name or fixture_name(press, label),
        "source": "hci_mon",
        "raw_hex": raw_hex,
        "expected": expected,
    }
    return entry


def select_presses(
    presses: list[dict],
    counts: list[int] | None = None,
    *,
    all_presses: bool = False,
) -> tuple[list[dict], list[int]]:
    """Select presses chronologically by press counter. Returns (selected, missing_counts)."""
    if all_presses or not counts:
        return list(presses), []
    wanted = set(counts)
    selected = [p for p in presses if p["count"] in wanted]
    found = {p["count"] for p in selected}
    missing = [c for c in counts if c not in found]
    return selected, missing


def append_fixtures(path: str | Path, entries: list[dict]) -> list[dict]:
    """Append entries to a fixtures JSON file, creating it if absent.

    Refuses duplicate names and refuses to write the real fixtures.json.
    Returns the full resulting list.
    """
    target = Path(path)
    resolved = target.resolve()
    if resolved == REAL_FIXTURES:
        raise ValueError(f"refusing to modify the repository fixtures file {REAL_FIXTURES}")
    existing: list[dict] = []
    if target.exists():
        text = target.read_text(encoding="utf-8").strip()
        if text:
            data = json.loads(text)
            if not isinstance(data, list):
                raise ValueError(f"{target} does not contain a JSON list")
            existing = data
    existing_names = {e.get("name") for e in existing if isinstance(e, dict)}
    new_names = [e["name"] for e in entries]
    dupes = sorted({n for n in new_names if n in existing_names})
    if dupes:
        raise ValueError(f"duplicate fixture name(s): {', '.join(dupes)}")
    if len(set(new_names)) != len(new_names):
        seen: set[str] = set()
        dupes_new: set[str] = set()
        for n in new_names:
            if n in seen:
                dupes_new.add(n)
            seen.add(n)
        raise ValueError(f"duplicate fixture name(s) in selection: {', '.join(sorted(dupes_new))}")
    combined = existing + list(entries)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(combined, indent=2) + "\n", encoding="utf-8")
    return combined


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Convert selected R5 presses from an hci_mon.py JSONL capture "
        "into fixtures.json-schema entries with source='hci_mon'.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("capture", help="hci_mon.py JSONL capture")
    p.add_argument("--out", required=True, help="fixtures JSON file to append to")
    p.add_argument("--count", type=int, action="append", default=[], help="press counter to include (repeatable)")
    p.add_argument("--all", action="store_true", help="include every press in the capture")
    p.add_argument("--label", help="label used in fixture names, e.g. idle_first")
    p.add_argument("--addr", help="filter adv reports to this BLE address")
    p.add_argument("--remote-id", help="filter to one R5 remote_id (8 hex)")
    p.add_argument("--dry-run", action="store_true", help="print entries without writing")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.count and not args.all:
        print("error: select presses with --count N (repeatable) or --all", file=sys.stderr)
        return 2
    records = load_jsonl(args.capture)
    presses = group_presses(records, addr=args.addr, remote_id=args.remote_id)
    selected, missing = select_presses(presses, args.count, all_presses=args.all)
    if missing:
        print(f"error: no press with counter(s) {missing} in capture", file=sys.stderr)
        return 1
    entries = [make_fixture(p, label=args.label) for p in selected]
    if args.dry_run:
        print(json.dumps(entries, indent=2))
        return 0
    try:
        combined = append_fixtures(args.out, entries)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"appended {len(entries)} fixture(s) to {args.out} (total {len(combined)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
