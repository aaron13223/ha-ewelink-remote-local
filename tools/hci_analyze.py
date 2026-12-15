#!/usr/bin/env python3
"""Analyze an hci_mon.py JSONL capture: group R5 adverts into presses and measure latency.

Reads the JSON Lines written by tools/hci_mon.py, decodes every R5 advert,
groups copies by the R5 press counter, and reports per press:
  - copies seen at HCI, first/last HCI timestamp (epoch and local time)
  - optionally, with --events, copies reaching the HA callback and latency
    (first event time - first HCI report time)
It also reports gaps in the press counter (presses lost at the radio) and the
scan filter_dup values seen in LE_Set_Scan_Enable / LE_Set_Extended_Scan_Enable.

--events accepts either:
  * JSON Lines, each object with ts/time/timestamp (epoch or ISO),
    count (optional), remote_id (optional), button (optional), action or
    event_type (single_press/double_press/long_press or Single Click/...).
    HA websocket event style {"event_type": ..., "data": {"count": ..}} works.
  * Home Assistant log text lines with a leading
    "YYYY-MM-DD HH:MM:SS.mmm" timestamp containing count=N, button=N (or
    button_N) and single_press/double_press/long_press (or "Single Click").

Usage:
  hci_analyze.py capture.jsonl [--events events.jsonl|home-assistant.log]
                  [--addr AA:BB:CC:DD:EE:FF] [--remote-id 70369702] [--json]
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime
import importlib.util
from itertools import pairwise
import json
import os
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
_DECODE_PATH = ROOT / "custom_components" / "ewelink_remote_local" / "decode.py"
_spec = importlib.util.spec_from_file_location("_ewelink_decode", _DECODE_PATH)
if _spec is None or _spec.loader is None:  # pragma: no cover
    raise RuntimeError(f"cannot load decoder from {_DECODE_PATH}")
_decode_mod = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("_ewelink_decode", _decode_mod)
_spec.loader.exec_module(_decode_mod)

decode = _decode_mod.decode
R5Packet = _decode_mod.R5Packet

ACTION_NAMES = {0: "single", 1: "double", 2: "long"}
ACTION_BY_NAME = {
    "single_press": 0,
    "single click": 0,
    "single_click": 0,
    "single": 0,
    "double_press": 1,
    "double click": 1,
    "double_click": 1,
    "double": 1,
    "long_press": 2,
    "long click": 2,
    "long_click": 2,
    "long": 2,
}


# ---------------------------------------------------------------------------
# Capture loading / grouping
# ---------------------------------------------------------------------------


def load_jsonl_lines(lines: Iterable[object]) -> list[dict[str, Any]]:
    """Parse JSON Lines, skipping blank and malformed lines.

    Args:
        lines: Iterable of text lines, possibly containing non-string items.

    Returns:
        Parsed JSON objects (only dict values are kept).
    """
    out: list[dict[str, Any]] = []
    for line in lines:
        if not isinstance(line, str):
            continue
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def load_jsonl(path: str | os.PathLike[str]) -> list[dict[str, Any]]:
    """Load a JSON Lines capture file.

    Args:
        path: Path to the JSONL capture.

    Returns:
        Parsed JSON objects from the file.
    """
    with Path(path).open(encoding="utf-8") as fh:
        return load_jsonl_lines(fh)


def group_presses(
    records: list[dict[str, Any]],
    *,
    addr: str | None = None,
    remote_id: str | None = None,
) -> list[dict[str, Any]]:
    """Group decoded R5 adv records into presses keyed by (remote_id, press counter).

    Returns presses ordered by first HCI timestamp. Each press has:
      remote_id, count, button, action, cmd, seq, rand, model, version,
      copies: [{ts, rssi, kind, raw_hex, packet}], first_ts, last_ts.
    """
    want_addr = addr.upper() if addr else None
    want_remote = remote_id.lower() if remote_id else None
    by_key: dict[tuple[str, int], dict[str, Any]] = {}
    for rec in records:
        if rec.get("type") not in (None, "adv"):
            continue
        if want_addr and str(rec.get("addr", "")).upper() != want_addr:
            continue
        data_hex = rec.get("data")
        if not isinstance(data_hex, str):
            continue
        try:
            raw = bytes.fromhex(data_hex)
        except ValueError:
            continue
        pkt = decode(raw)
        if pkt is None:
            continue
        if want_remote and pkt.remote_id != want_remote:
            continue
        ts = rec.get("ts")
        if ts is None:
            continue
        try:
            ts_f = float(ts)
        except (TypeError, ValueError):
            continue
        key = (pkt.remote_id, pkt.count)
        press = by_key.get(key)
        if press is None:
            press = {
                "remote_id": pkt.remote_id,
                "count": pkt.count,
                "button": pkt.button,
                "action": pkt.action,
                "cmd": pkt.cmd,
                "seq": pkt.seq,
                "rand": pkt.rand,
                "model": pkt.model,
                "version": pkt.version,
                "copies": [],
            }
            by_key[key] = press
        press["copies"].append(
            {
                "ts": ts_f,
                "rssi": rec.get("rssi"),
                "kind": rec.get("kind"),
                "raw_hex": raw.hex(),
                "packet": pkt,
            }
        )
    presses = []
    for press in by_key.values():
        press["copies"].sort(key=lambda c: c["ts"])
        press["first_ts"] = press["copies"][0]["ts"]
        press["last_ts"] = press["copies"][-1]["ts"]
        press["copies_at_hci"] = len(press["copies"])
        presses.append(press)
    presses.sort(key=lambda p: p["first_ts"])
    return presses


def find_gaps(presses: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Find missing press-counter values between chronologically consecutive presses.

    Args:
        presses: Grouped press records.

    Returns:
        Gap records with the missing counter values and timestamps.
    """
    by_remote: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for press in sorted(presses, key=lambda p: p["first_ts"]):
        by_remote[press["remote_id"]].append(press)
    gaps: list[dict[str, Any]] = []
    for rid, plist in by_remote.items():
        for prev, cur in pairwise(plist):
            delta = (cur["count"] - prev["count"]) & 0xFF
            if delta in (0, 1):
                continue
            missing = [(prev["count"] + i) & 0xFF for i in range(1, delta)]
            gaps.append(
                {
                    "remote_id": rid,
                    "from": prev["count"],
                    "to": cur["count"],
                    "lost": delta - 1,
                    "missing": missing,
                    "from_ts": prev["first_ts"],
                    "to_ts": cur["first_ts"],
                }
            )
    return gaps


def scan_commands(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return the scan command records in capture order."""
    return [r for r in records if r.get("type") == "cmd" and "name" in r]


def filter_dup_values(records: list[dict[str, Any]]) -> list[int]:
    """Return the distinct filter_dup values seen, sorted."""
    vals = {
        int(r["filter_dup"])
        for r in records
        if r.get("type") == "cmd" and r.get("filter_dup") is not None
    }
    return sorted(vals)


# ---------------------------------------------------------------------------
# Event timeline parsing and matching
# ---------------------------------------------------------------------------

_LOG_TS_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)
_COUNT_RE = re.compile(r"\bcount\s*[=:]\s*[\"]?(\d+)\b")
_BUTTON_RE = re.compile(r"\bbutton[ _=:]*([1-6])\b", re.IGNORECASE)
_REMOTE_BUTTON_RE = re.compile(r"([0-9a-fA-F]{8})_button_\d+")
_REMOTE_RE = re.compile(r"\bremote(?:_id)?\s*[=:]\s*([0-9a-fA-F]{8})\b", re.IGNORECASE)


def parse_timestamp(value: Any) -> float | None:
    """Parse epoch seconds (number or numeric string) or an ISO datetime."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if not isinstance(value, str):
        return None
    s = value.strip().replace(",", ".")
    if not s:
        return None
    try:
        return float(s)
    except ValueError:
        pass
    try:
        iso = s[:-1] + "+00:00" if s.endswith("Z") else s
        return datetime.fromisoformat(iso).timestamp()
    except ValueError:
        return None


def _parse_action(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value <= 2 else None
    if isinstance(value, str):
        return ACTION_BY_NAME.get(value.strip().lower())
    return None


def _parse_event_obj(obj: dict[str, Any]) -> dict[str, Any] | None:
    raw_data = obj.get("data")
    data: dict[str, Any] = raw_data if isinstance(raw_data, dict) else {}
    merged: dict[str, Any] = {**data, **{k: v for k, v in obj.items() if k != "data"}}
    ts = parse_timestamp(
        merged.get(
            "ts",
            merged.get("time", merged.get("timestamp", merged.get("time_fired"))),
        )
    )
    if ts is None:
        return None
    count = merged.get("count")
    if count is not None:
        try:
            count = int(count)
        except (TypeError, ValueError):
            count = None
    remote = merged.get("remote_id") or merged.get("remote")
    entity_id = merged.get("entity_id")
    if isinstance(entity_id, str):
        m = re.search(r"_([0-9a-fA-F]{8})_button_(\d+)", entity_id)
        if m:
            remote = remote or m.group(1)
            if merged.get("button") is None:
                merged["button"] = int(m.group(2))
    button = merged.get("button")
    if button is not None:
        try:
            button = int(button)
        except (TypeError, ValueError):
            button = None
    action = _parse_action(merged.get("action"))
    if action is None:
        action = _parse_action(merged.get("event_type"))
    if count is None and (button is None or action is None):
        return None
    return {
        "ts": ts,
        "count": count,
        "remote_id": remote.lower() if isinstance(remote, str) else None,
        "button": button,
        "action": action,
        "raw": json.dumps(obj, separators=(",", ":")),
    }


def parse_event_line(line: str) -> dict[str, Any] | None:
    """Parse one event-timeline line (JSON object or HA log line). Returns None to skip."""
    s = line.strip()
    if not s:
        return None
    if s.startswith("{"):
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            return None
        return _parse_event_obj(obj) if isinstance(obj, dict) else None
    m = _LOG_TS_RE.match(s)
    if not m:
        return None
    ts = parse_timestamp(m.group("ts"))
    if ts is None:
        return None
    rest = s[m.end() :]
    count_m = _COUNT_RE.search(rest)
    count = int(count_m.group(1)) if count_m else None
    button_m = _BUTTON_RE.search(rest) or re.search(r"_button_([1-6])\b", rest)
    button = int(button_m.group(1)) if button_m else None
    remote = None
    rm = _REMOTE_BUTTON_RE.search(rest) or _REMOTE_RE.search(rest)
    if rm:
        remote = next(g for g in rm.groups() if g).lower()
    action = None
    low = rest.lower()
    for name in (
        "single_press",
        "double_press",
        "long_press",
        "single click",
        "double click",
        "long click",
    ):
        if name in low:
            action = ACTION_BY_NAME[name]
            break
    if count is None and (button is None or action is None):
        return None
    return {
        "ts": ts,
        "count": count,
        "remote_id": remote,
        "button": button,
        "action": action,
        "raw": s,
    }


def load_events(path: str | os.PathLike[str]) -> list[dict[str, Any]]:
    """Load an event timeline from JSON Lines or Home Assistant log text.

    Args:
        path: Path to the events file.

    Returns:
        Parsed events sorted by timestamp.
    """
    events: list[dict[str, Any]] = []
    with Path(path).open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            ev = parse_event_line(line)
            if ev is not None:
                events.append(ev)
    events.sort(key=lambda e: e["ts"])
    return events


def match_events(
    presses: list[dict[str, Any]], events: list[dict[str, Any]]
) -> tuple[dict[tuple[str, int], list[dict[str, Any]]], list[dict[str, Any]]]:
    """Match callback/event timeline entries to presses by (remote_id, count).

    Falls back to button/action/window matching when an event has no count.
    Returns (matches keyed by (remote_id, count), unmatched events).
    """
    matched: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    unmatched: list[dict[str, Any]] = []
    by_count: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for p in presses:
        by_count[p["count"]].append(p)
    for ev in events:
        target = None
        ev_count = ev.get("count")
        ev_remote = ev.get("remote_id")
        ev_button = ev.get("button")
        ev_action = ev.get("action")
        ev_ts = ev.get("ts")
        if ev_count is not None:
            candidates = by_count.get(ev_count, [])
            if ev_remote:
                candidates = [p for p in candidates if p["remote_id"] == ev_remote]
            if ev_button is not None:
                matching_btn = [p for p in candidates if p["button"] == ev_button]
                candidates = matching_btn or candidates
            if len(candidates) > 1 and ev_ts is not None:
                # Deferred wrap duplicate: pick the press closest in time at or before event.
                before = [p for p in candidates if p["first_ts"] <= ev_ts]
                pool = before or candidates
                target = min(pool, key=lambda p: abs(ev_ts - p["first_ts"]))
            elif candidates:
                target = candidates[0]
        if (
            target is None
            and ev_count is None
            and ev_button is not None
            and ev_ts is not None
        ):
            candidates = [
                p
                for p in presses
                if p["button"] == ev_button
                and (ev_action is None or p["action"] == ev_action)
                and (ev_remote is None or p["remote_id"] == ev_remote)
                and p["first_ts"] <= ev_ts
                and ev_ts - p["first_ts"] <= 5.0
                and not matched.get((p["remote_id"], p["count"]))
            ]
            if candidates:
                target = min(candidates, key=lambda p: abs(ev_ts - p["first_ts"]))
        if target is None:
            unmatched.append(ev)
        else:
            matched[(target["remote_id"], target["count"])].append(ev)
    return matched, unmatched


def analyze(
    records: list[dict[str, Any]],
    events: list[dict[str, Any]] | None = None,
    *,
    addr: str | None = None,
    remote_id: str | None = None,
) -> dict[str, Any]:
    """Group presses, find gaps, and optionally match event timings.

    Args:
        records: Parsed hci_mon.py JSONL records.
        events: Optional parsed HA event timeline.
        addr: Filter advertising reports to this BLE address.
        remote_id: Filter to one R5 remote_id.

    Returns:
        Analysis result mapping with presses, gaps, scan commands, and events.
    """
    presses = group_presses(records, addr=addr, remote_id=remote_id)
    gaps = find_gaps(presses)
    cmds = scan_commands(records)
    dups = filter_dup_values(records)
    unmatched: list[dict[str, Any]] = []
    if events is not None:
        matched, unmatched = match_events(presses, events)
        for p in presses:
            evs = matched.get((p["remote_id"], p["count"]), [])
            p["callback_copies"] = len(evs)
            if evs:
                p["latency_ms"] = round(
                    (evs[0].get("ts", p["first_ts"]) - p["first_ts"]) * 1000.0, 3
                )
                p["latencies_ms"] = [
                    round((e.get("ts", p["first_ts"]) - p["first_ts"]) * 1000.0, 3)
                    for e in evs
                ]
            else:
                p["latency_ms"] = None
                p["latencies_ms"] = []
    return {
        "presses": presses,
        "gaps": gaps,
        "scan_commands": cmds,
        "filter_dups": dups,
        "unmatched_events": unmatched,
    }


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------


def _fmt_time(ts: float | None) -> str:
    if ts is None:
        return "-"
    dt = datetime.fromtimestamp(ts)
    return dt.strftime("%Y-%m-%d %H:%M:%S.") + f"{dt.microsecond // 1000:03d}"


def format_report(result: dict[str, Any], verbose: bool = False) -> str:
    """Render an analysis result as a human-readable report.

    Args:
        result: Result mapping returned by ``analyze``.
        verbose: Include every scan command record.

    Returns:
        Multi-line report text.
    """
    lines: list[str] = []
    cmds = result["scan_commands"]
    lines.append(f"scan commands: {len(cmds)}")
    if verbose:
        for c in cmds:
            extras = {
                k: v
                for k, v in c.items()
                if k not in ("type", "ts", "opcode", "name", "params", "phys")
            }
            if "phys" in c:
                extras["phys"] = c["phys"]
            lines.append(f"  {_fmt_time(c.get('ts'))} {c.get('name')} {extras}")
    lines.append(f"scan filter_dup values seen: {result['filter_dups']}")

    presses = result["presses"]
    lines.append(f"presses at HCI: {len(presses)}")
    for p in presses:
        base = (
            f"count={p['count']:3d} remote={p['remote_id']} button={p['button']} "
            f"action={ACTION_NAMES.get(p['action'], p['action'])} "
            f"HCI_copies={p['copies_at_hci']:2d} "
            f"first={_fmt_time(p['first_ts'])} last={_fmt_time(p['last_ts'])} "
            f"span={(p['last_ts'] - p['first_ts']) * 1000.0:.1f}ms"
        )
        if "callback_copies" in p:
            lat = p["latency_ms"]
            lat_s = "none" if lat is None else f"{lat:.1f}ms"
            base += f" callback_copies={p['callback_copies']} latency={lat_s}"
        lines.append(base)

    gaps = result["gaps"]
    lines.append(f"press counter gaps: {len(gaps)}")
    for g in gaps:
        missing = ",".join(str(x) for x in g["missing"])
        lines.append(
            f"  GAP remote={g['remote_id']} {g['from']} -> {g['to']}: "
            f"{g['lost']} press(es) lost at the radio (missing {missing}) "
            f"between {_fmt_time(g['from_ts'])} and {_fmt_time(g['to_ts'])}"
        )
    if result["unmatched_events"]:
        lines.append(f"unmatched events: {len(result['unmatched_events'])}")
        for ev in result["unmatched_events"]:
            raw = ev.get("raw", json.dumps(ev, separators=(",", ":"), default=str))
            lines.append(f"  {_fmt_time(ev.get('ts'))} {raw}")
    return "\n".join(lines)


def _jsonable_press(p: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in p.items() if k != "copies"}
    out["copies"] = [{k: v for k, v in c.items() if k != "packet"} for c in p["copies"]]
    return out


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser.

    Returns:
        Configured argument parser.
    """
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("capture", help="hci_mon.py JSONL capture")
    p.add_argument("--events", help="HA log or event timeline (JSONL / log lines)")
    p.add_argument("--addr", help="filter adv reports to this BLE address")
    p.add_argument("--remote-id", help="filter to one R5 remote_id (8 hex)")
    p.add_argument(
        "--verbose", action="store_true", help="print every scan command record"
    )
    p.add_argument("--json", action="store_true", help="emit the analysis as JSON")
    return p


def main(argv: list[str] | None = None) -> int:
    """Run the analyzer CLI.

    Args:
        argv: Command-line arguments; defaults to ``sys.argv[1:]``.

    Returns:
        Process exit code.
    """
    args = build_parser().parse_args(argv)
    records = load_jsonl(args.capture)
    events = load_events(args.events) if args.events else None
    result = analyze(records, events, addr=args.addr, remote_id=args.remote_id)
    if args.json:
        payload = {
            k: ([_jsonable_press(p) for p in v] if k == "presses" else v)
            for k, v in result.items()
        }
        print(json.dumps(payload, indent=2))
    else:
        print(format_report(result, verbose=args.verbose))
    return 0


if __name__ == "__main__":
    sys.exit(main())
