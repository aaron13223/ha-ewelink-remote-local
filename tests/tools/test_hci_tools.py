"""Tests for the offline debugging tools.

Covers tools/hci_mon.py, tools/hci_analyze.py, and tools/hci_to_fixtures.py,
using only synthetic byte strings from packets.py.
"""

from __future__ import annotations

import dataclasses
from datetime import datetime
import importlib.util
import json
import os
from pathlib import Path
import socket
import struct
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


packets = _load(
    "r5_packets_test", ROOT / "tests" / "ewelink_remote_local" / "packets.py"
)
hci_mon = _load("hci_mon_test", ROOT / "tools" / "hci_mon.py")
import hci_analyze  # noqa: E402
import hci_to_fixtures  # noqa: E402

from custom_components.ewelink_remote_local.decode import decode  # noqa: E402

# ---------------------------------------------------------------------------
# Synthetic HCI monitor packet builders
# ---------------------------------------------------------------------------


def _addr_le(addr: str) -> bytes:
    return bytes.fromhex(addr.replace(":", ""))[::-1]


def monitor_cmd(opcode: int, prm: bytes) -> bytes:
    p = struct.pack("<HB", opcode, len(prm)) + prm
    return struct.pack("<HHH", 2, 0, len(p)) + p


def monitor_le_event(subevent: int, body: bytes) -> bytes:
    inner = bytes([subevent]) + body
    evt = bytes([0x3E, len(inner)]) + inner
    return struct.pack("<HHH", 3, 0, len(evt)) + evt


def legacy_report(evt: int, addr_type: int, addr: str, data: bytes, rssi: int) -> bytes:
    return (
        bytes([evt, addr_type])
        + _addr_le(addr)
        + bytes([len(data)])
        + data
        + struct.pack("<b", rssi)
    )


def legacy_event(reports: list[bytes]) -> bytes:
    return monitor_le_event(0x02, bytes([len(reports)]) + b"".join(reports))


def ext_report(
    *,
    event_type: int = 0x0013,
    addr_type: int = 1,
    addr: str = "66:55:44:33:22:11",
    primary_phy: int = 1,
    secondary_phy: int = 0,
    adv_sid: int = 0xFF,
    tx_power: int = 127,
    rssi: int = -60,
    periodic_interval: int = 0,
    direct_addr_type: int = 0,
    direct_addr: str = "00:00:00:00:00:00",
    data: bytes = b"",
) -> bytes:
    return (
        struct.pack("<H", event_type)
        + bytes([addr_type])
        + _addr_le(addr)
        + bytes([primary_phy, secondary_phy, adv_sid])
        + struct.pack("<b", tx_power)
        + struct.pack("<b", rssi)
        + struct.pack("<H", periodic_interval)
        + bytes([direct_addr_type])
        + _addr_le(direct_addr)
        + bytes([len(data)])
        + data
    )


def ext_event(reports: list[bytes]) -> bytes:
    return monitor_le_event(0x0D, bytes([len(reports)]) + b"".join(reports))


# ---------------------------------------------------------------------------
# hci_mon: command decoding
# ---------------------------------------------------------------------------


def test_decode_scan_parameters_command():
    prm = struct.pack("<BHHBB", 0, 0x0060, 0x0030, 1, 0)
    recs = hci_mon.parse_monitor_packet(monitor_cmd(0x200B, prm), 1000.5)
    assert len(recs) == 1
    r = recs[0]
    assert r["type"] == "cmd"
    assert r["opcode"] == "0x200b"
    assert r["name"] == "LE_Set_Scan_Parameters"
    assert r["ts"] == 1000.5
    assert r["scan_type"] == 0 and r["mode"] == "passive"
    assert r["interval"] == 0x60 and r["interval_ms"] == 60.0
    assert r["window"] == 0x30 and r["window_ms"] == 30.0
    assert r["own_address_type"] == 1
    assert r["filter_policy"] == 0
    assert r["params"] == prm.hex()


def test_decode_scan_enable_filter_dup():
    for enable, filter_dup in ((1, 1), (1, 0), (0, 1)):
        prm = bytes([enable, filter_dup])
        recs = hci_mon.parse_monitor_packet(monitor_cmd(0x200C, prm), 1.0)
        assert len(recs) == 1
        r = recs[0]
        assert r["name"] == "LE_Set_Scan_Enable"
        assert r["enable"] == enable
        assert r["filter_dup"] == filter_dup


def test_decode_extended_scan_parameters():
    # scan_phys 0x05 = LE 1M (bit 0) + LE Coded (bit 2)
    prm = (
        bytes([0, 1, 0x05])
        + struct.pack("<BHH", 0, 0x0060, 0x0030)
        + struct.pack("<BHH", 1, 0x0050, 0x0020)
    )
    recs = hci_mon.parse_monitor_packet(monitor_cmd(0x2041, prm), 2.0)
    assert len(recs) == 1
    r = recs[0]
    assert r["name"] == "LE_Set_Extended_Scan_Parameters"
    assert r["own_address_type"] == 0
    assert r["filter_policy"] == 1
    assert r["scan_phys"] == 0x05
    assert [p["phy"] for p in r["phys"]] == ["1m", "coded"]
    assert r["phys"][0]["scan_type"] == 0
    assert r["phys"][0]["interval_ms"] == 60.0
    assert r["phys"][0]["window_ms"] == 30.0
    assert r["phys"][1]["scan_type"] == 1 and r["phys"][1]["mode"] == "active"
    assert r["phys"][1]["interval_ms"] == 50.0
    assert r["phys"][1]["window_ms"] == 20.0


def test_decode_extended_scan_enable():
    prm = struct.pack("<BBHH", 1, 1, 0, 0)
    recs = hci_mon.parse_monitor_packet(monitor_cmd(0x2042, prm), 3.0)
    assert len(recs) == 1
    r = recs[0]
    assert r["name"] == "LE_Set_Extended_Scan_Enable"
    assert r["enable"] == 1
    assert r["filter_dup"] == 1
    assert r["duration"] == 0 and r["period"] == 0


def test_unrelated_commands_are_ignored():
    # e.g. LE_Set_Advertising_Parameters / HCI Reset
    prm = bytes(
        [
            0x03,
            0x0C,
            0x00,  # HCI Reset
        ]
    )
    assert hci_mon.decode_command(0x0C03, prm) is None
    recs = hci_mon.parse_monitor_packet(monitor_cmd(0x0C03, prm), 1.0)
    assert recs == []


# ---------------------------------------------------------------------------
# hci_mon: advertising report parsing
# ---------------------------------------------------------------------------


def test_parse_legacy_adv_reports():
    raw = packets.make_r5_raw(count=42, button=3, action=1, rand=17)
    addr = "66:55:44:33:22:11"
    other = packets.make_r5_raw(count=9, button=1, action=0)
    evt = legacy_event(
        [
            legacy_report(0x00, 0x01, addr, raw, -70),
            legacy_report(0x03, 0x00, "AA:BB:CC:DD:EE:FF", other, -42),
        ]
    )
    recs = hci_mon.parse_monitor_packet(evt, 123.456)
    assert len(recs) == 2
    r0, r1 = recs
    assert r0["type"] == "adv" and r0["kind"] == "legacy"
    assert r0["ts"] == 123.456
    assert r0["event_type"] == 0x00
    assert r0["addr_type"] == 0x01
    assert r0["addr"] == addr
    assert r0["rssi"] == -70
    assert r0["data"] == raw.hex()
    assert r0["data_len"] == len(raw)
    assert decode(bytes.fromhex(r0["data"])).count == 42
    assert r1["addr"] == "AA:BB:CC:DD:EE:FF"
    assert r1["rssi"] == -42


def test_parse_extended_adv_report():
    raw = packets.make_r5_raw(count=7, button=2, action=2, rand=0xA5)
    addr = "66:55:44:33:22:11"
    evt = ext_event(
        [
            ext_report(
                event_type=0x0013,
                addr=addr,
                primary_phy=1,
                secondary_phy=2,
                adv_sid=0x05,
                tx_power=-4,
                rssi=-61,
                periodic_interval=0x0010,
                direct_addr_type=1,
                direct_addr="11:22:33:44:55:66",
                data=raw,
            )
        ]
    )
    recs = hci_mon.parse_monitor_packet(evt, 50.0)
    assert len(recs) == 1
    r = recs[0]
    assert r["type"] == "adv" and r["kind"] == "ext"
    assert r["ts"] == 50.0
    assert r["event_type"] == 0x0013
    assert r["addr_type"] == 1
    assert r["addr"] == addr
    assert r["primary_phy"] == 1
    assert r["secondary_phy"] == 2
    assert r["adv_sid"] == 5
    assert r["tx_power"] == -4
    assert r["rssi"] == -61
    assert r["periodic_adv_interval"] == 0x0010
    assert r["direct_addr_type"] == 1
    assert r["direct_addr"] == "11:22:33:44:55:66"
    assert r["data"] == raw.hex()
    assert decode(bytes.fromhex(r["data"])).count == 7


def _make_cmsg(level: int, ctype: int, payload: bytes) -> bytes:
    ptr = struct.calcsize("P")
    hdr_fmt = "=Qii" if ptr == 8 else "=Iii"
    hdr_size = struct.calcsize(hdr_fmt)
    cmsg = struct.pack(hdr_fmt, hdr_size + len(payload), level, ctype) + payload
    pad = (-len(cmsg)) % ptr
    return cmsg + b"\x00" * pad


def _make_timestamp_cmsg(sec: int, usec: int) -> bytes:
    ptr = struct.calcsize("P")
    tv_fmt = "=qq" if ptr == 8 else "=ii"
    return _make_cmsg(1, 29, struct.pack(tv_fmt, sec, usec))


def test_parse_cmsg_timestamp():
    # plain SCM_TIMESTAMP (level SOL_SOCKET=1, type SO_TIMESTAMP=29)
    cmsg = _make_timestamp_cmsg(1765791234, 123456)
    assert hci_mon.parse_cmsg_timestamp(cmsg) == pytest.approx(1765791234.123456)
    assert hci_mon.parse_cmsg_timestamp(cmsg + b"\x00" * 8) == pytest.approx(
        1765791234.123456
    )
    # skips an unrelated cmsg ahead of the timestamp cmsg
    other = _make_cmsg(6, 1, struct.pack("=i", 7))
    assert hci_mon.parse_cmsg_timestamp(other + cmsg) == pytest.approx(
        1765791234.123456
    )
    # missing / wrong / malformed cmsgs
    assert hci_mon.parse_cmsg_timestamp(b"") is None
    assert hci_mon.parse_cmsg_timestamp(b"\x01\x02") is None
    assert hci_mon.parse_cmsg_timestamp(_make_cmsg(1, 1, b"\x00" * 16)) is None
    assert hci_mon.parse_cmsg_timestamp(_make_cmsg(6, 29, b"\x00" * 16)) is None
    # claimed length larger than the buffer
    bad = struct.pack(
        "=Qii" if struct.calcsize("P") == 8 else "=Iii",
        999,
        1,
        29,
    )
    assert hci_mon.parse_cmsg_timestamp(bad) is None


def test_ts_src_propagates_to_all_record_types():
    raw = packets.make_r5_raw(count=1)
    adv = legacy_event([legacy_report(0, 1, "66:55:44:33:22:11", raw, -50)])
    adv_recs = hci_mon.parse_monitor_packet(adv, 100.0, "kernel")
    assert adv_recs and adv_recs[0]["ts"] == 100.0
    assert adv_recs[0]["ts_src"] == "kernel"
    cmd = monitor_cmd(0x200C, bytes([1, 1]))
    cmd_recs = hci_mon.parse_monitor_packet(cmd, 101.0, "recv")
    assert cmd_recs and cmd_recs[0]["ts_src"] == "recv"


def test_truncated_and_unknown_packets_never_raise():
    assert hci_mon.parse_monitor_packet(b"", 1.0) == []
    assert hci_mon.parse_monitor_packet(b"\x01\x02", 1.0) == []
    # truncated legacy report: claims 5 reports, no bytes
    assert hci_mon.parse_monitor_packet(monitor_le_event(0x02, b"\x05"), 1.0) == []
    # truncated ext report: claims 1 report, 10 bytes
    assert (
        hci_mon.parse_monitor_packet(
            monitor_le_event(0x0D, b"\x01" + b"\x00" * 10), 1.0
        )
        == []
    )
    # unrelated monitor opcode
    assert hci_mon.parse_monitor_packet(struct.pack("<HHH", 4, 0, 0), 1.0) == []


# ---------------------------------------------------------------------------
# hci_analyze: grouping, gaps, filter_dup, events
# ---------------------------------------------------------------------------


def _adv_record(ts, raw, *, addr="66:55:44:33:22:11", rssi=-60, kind="legacy"):
    return {
        "type": "adv",
        "ts": ts,
        "kind": kind,
        "addr": addr,
        "rssi": rssi,
        "data": raw.hex(),
    }


def test_group_presses_by_counter():
    raw_a1 = packets.make_r5_raw(count=42, button=3, action=1, rand=1)
    raw_a2 = packets.make_r5_raw(count=42, button=3, action=1, rand=2)
    raw_a3 = packets.make_r5_raw(count=42, button=3, action=1, rand=3)
    raw_b = packets.make_r5_raw(count=43, button=3, action=0, rand=4)
    non_r5 = bytes.fromhex("02010603e0ff")
    records = [
        _adv_record(100.20, raw_a3),
        _adv_record(100.00, raw_a1),
        _adv_record(100.05, raw_a2, rssi=-75),
        _adv_record(100.10, non_r5),
        _adv_record(105.00, raw_b),
        {
            "type": "cmd",
            "ts": 99.0,
            "name": "LE_Set_Scan_Enable",
            "enable": 1,
            "filter_dup": 1,
        },
    ]
    presses = hci_analyze.group_presses(records)
    assert [p["count"] for p in presses] == [42, 43]
    p42 = presses[0]
    assert p42["remote_id"] == "70369702"
    assert p42["button"] == 3 and p42["action"] == 1
    assert p42["copies_at_hci"] == 3
    assert [c["ts"] for c in p42["copies"]] == [100.00, 100.05, 100.20]
    assert p42["first_ts"] == 100.00 and p42["last_ts"] == 100.20
    assert p42["copies"][1]["rssi"] == -75
    assert presses[1]["count"] == 43 and presses[1]["copies_at_hci"] == 1


def test_group_presses_filters_addr_and_remote():
    raw = packets.make_r5_raw(count=5, remote_id="deadbeef")
    records = [
        _adv_record(1.0, raw, addr="66:55:44:33:22:11"),
        _adv_record(2.0, raw, addr="AA:BB:CC:DD:EE:FF"),
    ]
    assert (
        len(hci_analyze.group_presses(records, addr="66:55:44:33:22:11")[0]["copies"])
        == 1
    )
    assert hci_analyze.group_presses(records, remote_id="70369702") == []
    assert len(hci_analyze.group_presses(records, remote_id="DEADBEEF")) == 1


def test_find_gaps_and_counter_wrap():
    def fake(count, first_ts):
        return {
            "remote_id": "70369702",
            "count": count,
            "first_ts": first_ts,
            "last_ts": first_ts,
        }

    presses = [fake(c, float(i)) for i, c in enumerate([123, 126, 128, 159])]
    gaps = hci_analyze.find_gaps(presses)
    assert [(g["from"], g["to"], g["lost"]) for g in gaps] == [
        (123, 126, 2),
        (126, 128, 1),
        (128, 159, 30),
    ]
    assert gaps[0]["missing"] == [124, 125]
    assert gaps[2]["missing"][0] == 129 and gaps[2]["missing"][-1] == 158

    # 255 -> 0 is continuous; 0 -> 3 loses 1 and 2
    wrap = [fake(254, 0.0), fake(255, 1.0), fake(0, 2.0), fake(3, 3.0)]
    gaps = hci_analyze.find_gaps(wrap)
    assert len(gaps) == 1
    assert gaps[0]["from"] == 0 and gaps[0]["to"] == 3 and gaps[0]["lost"] == 2
    assert gaps[0]["missing"] == [1, 2]


def test_filter_dup_values_from_scan_commands():
    records = [
        {
            "type": "cmd",
            "ts": 1.0,
            "name": "LE_Set_Scan_Enable",
            "enable": 1,
            "filter_dup": 1,
        },
        {
            "type": "cmd",
            "ts": 2.0,
            "name": "LE_Set_Scan_Enable",
            "enable": 1,
            "filter_dup": 0,
        },
        {
            "type": "cmd",
            "ts": 3.0,
            "name": "LE_Set_Extended_Scan_Enable",
            "enable": 1,
            "filter_dup": 1,
        },
        {"type": "cmd", "ts": 4.0, "name": "LE_Set_Scan_Parameters", "mode": "passive"},
        {"type": "adv", "ts": 5.0, "data": ""},
    ]
    assert hci_analyze.filter_dup_values(records) == [0, 1]
    assert len(hci_analyze.scan_commands(records)) == 4


def test_analyze_with_events_latency_and_unmatched():
    raw10 = packets.make_r5_raw(count=10, button=1, action=0)
    raw12 = packets.make_r5_raw(count=12, button=1, action=0)
    records = [
        _adv_record(100.00, raw10),
        _adv_record(100.10, raw10),
        _adv_record(100.20, raw10),
        _adv_record(110.00, raw12),
        {
            "type": "cmd",
            "ts": 99.0,
            "name": "LE_Set_Scan_Enable",
            "enable": 1,
            "filter_dup": 1,
        },
    ]
    events = [
        {"ts": 100.45, "count": 10, "remote_id": "70369702", "button": 1, "action": 0},
        {"ts": 110.80, "count": 12, "remote_id": "70369702", "button": 1, "action": 0},
        {"ts": 120.0, "count": 99, "remote_id": "70369702"},
    ]
    result = hci_analyze.analyze(records, events)
    p10, p12 = result["presses"]
    assert p10["copies_at_hci"] == 3
    assert p10["callback_copies"] == 1
    assert p10["latency_ms"] == pytest.approx(450.0, abs=0.01)
    assert p12["copies_at_hci"] == 1
    assert p12["latency_ms"] == pytest.approx(800.0, abs=0.01)
    assert len(result["gaps"]) == 1 and result["gaps"][0]["lost"] == 1
    assert result["gaps"][0]["missing"] == [11]
    assert result["filter_dups"] == [1]
    assert len(result["unmatched_events"]) == 1
    report = hci_analyze.format_report(result)
    assert "scan filter_dup values seen: [1]" in report
    assert "press counter gaps: 1" in report
    assert "latency=450.0ms" in report


def test_parse_events_ha_log_and_json_lines():
    log_line = (
        "2026-12-15 19:30:12.345 WARNING custom_components.x: "
        "event 70369702_button_3 single_press count=42"
    )
    ev = hci_analyze.parse_event_line(log_line)
    assert ev is not None
    expected_ts = datetime(2026, 12, 15, 19, 30, 12, 345000).timestamp()
    assert ev["ts"] == pytest.approx(expected_ts)
    assert ev["count"] == 42
    assert ev["remote_id"] == "70369702"
    assert ev["button"] == 3
    assert ev["action"] == 0

    jline = json.dumps(
        {
            "event_type": "double_press",
            "time_fired": "2026-12-15T19:30:12.345+05:30",
            "data": {"count": 7, "button": 2, "remote_id": "70369702"},
        }
    )
    ev2 = hci_analyze.parse_event_line(jline)
    assert ev2 is not None
    assert ev2["count"] == 7 and ev2["button"] == 2 and ev2["action"] == 1
    assert ev2["remote_id"] == "70369702"

    assert hci_analyze.parse_event_line("unrelated line") is None
    assert hci_analyze.parse_event_line("") is None


def test_load_jsonl_lines_skips_garbage():
    lines = ['{"a": 1}', "", "not json", '{"b": 2}', "  "]
    assert hci_analyze.load_jsonl_lines(lines) == [{"a": 1}, {"b": 2}]


# ---------------------------------------------------------------------------
# hci_to_fixtures
# ---------------------------------------------------------------------------


def _make_press(count=42, button=3, action=1, *, n_copies=2, ts=100.0):
    recs = [
        _adv_record(
            ts + i * 0.05,
            packets.make_r5_raw(count=count, button=button, action=action, rand=17 + i),
        )
        for i in range(n_copies)
    ]
    return hci_analyze.group_presses(recs)[0]


def test_make_fixture_schema_and_label():
    press = _make_press(count=42, button=3, action=1, n_copies=3)
    entry = hci_to_fixtures.make_fixture(press, label="idle first")
    assert set(entry) == {"name", "source", "raw_hex", "expected"}
    assert entry["source"] == "hci_mon"
    assert entry["name"] == "hci_idle_first_count42_b3_double"
    raw = bytes.fromhex(entry["raw_hex"])
    assert raw.hex() == entry["raw_hex"]
    # first copy of the press is used
    assert entry["raw_hex"] == press["copies"][0]["raw_hex"]
    assert entry["expected"] == dataclasses.asdict(decode(raw))
    assert entry["expected"]["count"] == 42
    assert entry["expected"]["button"] == 3
    assert entry["expected"]["action"] == 1

    unlabeled = hci_to_fixtures.make_fixture(press)
    assert unlabeled["name"] == "hci_press_42_b3_double"
    assert unlabeled["source"] == "hci_mon"


def test_select_presses_counts():
    presses = [_make_press(count=c) for c in (1, 2, 3)]
    selected, missing = hci_to_fixtures.select_presses(presses, [3, 1])
    assert [p["count"] for p in selected] == [1, 3]
    assert missing == []
    selected, missing = hci_to_fixtures.select_presses(presses, [2, 9])
    assert [p["count"] for p in selected] == [2]
    assert missing == [9]
    all_sel, missing = hci_to_fixtures.select_presses(presses, [], all_presses=True)
    assert len(all_sel) == 3 and missing == []


def test_append_fixtures_to_target_and_refuse_real(tmp_path):
    press42 = _make_press(count=42, button=3, action=1)
    press43 = _make_press(count=43, button=1, action=0)
    entry42 = hci_to_fixtures.make_fixture(press42, label="idle_first")
    entry43 = hci_to_fixtures.make_fixture(press43, label="burst")

    out = tmp_path / "fixtures_out.json"
    # start with an existing entry
    existing = [
        {
            "name": "existing",
            "source": "synthetic",
            "raw_hex": "02",
            "expected": None,
        }
    ]
    out.write_text(json.dumps(existing), encoding="utf-8")
    combined = hci_to_fixtures.append_fixtures(out, [entry42, entry43])
    assert [e["name"] for e in combined] == [
        "existing",
        entry42["name"],
        entry43["name"],
    ]
    loaded = json.loads(out.read_text(encoding="utf-8"))
    assert loaded == combined
    assert loaded[1]["source"] == "hci_mon"

    # duplicate name refused and file unchanged
    with pytest.raises(ValueError):
        hci_to_fixtures.append_fixtures(out, [entry42])
    assert json.loads(out.read_text(encoding="utf-8")) == combined

    # the real fixtures.json is never a valid target
    with pytest.raises(ValueError):
        hci_to_fixtures.append_fixtures(hci_to_fixtures.REAL_FIXTURES, [entry42])


def test_cli_end_to_end_convert(tmp_path):
    raw1 = packets.make_r5_raw(count=42, button=3, action=1, rand=17)
    raw2 = packets.make_r5_raw(count=42, button=3, action=1, rand=18)
    recs = [_adv_record(100.0, raw1), _adv_record(100.1, raw2)]
    capture = tmp_path / "cap.jsonl"
    capture.write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
    out = tmp_path / "out.json"

    rc = hci_to_fixtures.main(
        [str(capture), "--out", str(out), "--count", "42", "--label", "bed_first"]
    )
    assert rc == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert len(data) == 1
    assert data[0]["source"] == "hci_mon"
    assert data[0]["name"] == "hci_bed_first_count42_b3_double"
    assert data[0]["raw_hex"] == raw1.hex()
    assert data[0]["expected"] == dataclasses.asdict(decode(raw1))

    # selecting a missing count fails without touching the output
    rc = hci_to_fixtures.main([str(capture), "--out", str(out), "--count", "99"])
    assert rc == 1
    assert len(json.loads(out.read_text(encoding="utf-8"))) == 1


# ---------------------------------------------------------------------------
# hci_mon: classic BPF kernel filter
# ---------------------------------------------------------------------------


def _run_script_filter(program, packets: list[bytes]) -> list[bytes]:
    """Attach a BPF program to a real AF_UNIX datagram socket and send packets."""
    recv_sock, send_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        hci_mon.attach_filter(recv_sock.fileno(), program)
        recv_sock.settimeout(0.05)
        for packet in packets:
            send_sock.send(packet)
        received: list[bytes] = []
        while True:
            try:
                received.append(recv_sock.recv(65536))
            except TimeoutError:
                break
        return received
    finally:
        recv_sock.close()
        send_sock.close()


def test_script_build_adv_filter_structure():
    prog = hci_mon.build_adv_filter(["66:55:44:33:22:11"], include_commands=True)
    assert len(prog) == 28 + 26 * 1
    assert prog[-1] == (0x06, 0, 0, 0)
    assert prog[-2] == (0x06, 0, 0, 0xFFFF)
    assert all(len(i) == 4 and 0 <= i[1] <= 255 and 0 <= i[2] <= 255 for i in prog)
    assert {i[3] for i in prog if i[0] == 0x06} == {0, 0xFFFF}
    with pytest.raises(ValueError):
        hci_mon.build_adv_filter(["nope"], False)


def test_build_adv_filter_identical_between_script_and_integration():
    from custom_components.ewelink_remote_local import hci_monitor

    cases = [
        ([], False),
        ([], True),
        (["66:55:44:33:22:11"], False),
        (["66:55:44:33:22:11"], True),
        (["66:55:44:33:22:11", "aa:bb:cc:dd:ee:ff"], True),
        ([f"00:00:00:00:00:{i:02X}" for i in range(8)], False),
    ]
    for addresses, include_commands in cases:
        assert hci_mon.build_adv_filter(
            addresses, include_commands
        ) == hci_monitor.build_adv_filter(addresses, include_commands)


def test_script_kernel_filter_with_commands():
    addr = "66:55:44:33:22:11"
    other = "AA:BB:CC:DD:EE:FF"
    raw = packets.make_r5_raw(count=5, button=1, action=0)
    r5_legacy = legacy_event([legacy_report(0, 1, addr, raw, -60)])
    r5_ext = ext_event([ext_report(addr=addr, data=raw)])
    other_legacy = legacy_event([legacy_report(0, 1, other, raw, -60)])
    other_ext = ext_event([ext_report(addr=other, data=raw)])
    non_adv = monitor_le_event(0x99, bytes([1]) + legacy_report(0, 1, addr, raw, -60))
    cmd = monitor_cmd(0x200B, struct.pack("<BHHBB", 0, 0x60, 0x30, 1, 0))
    acl = struct.pack("<HHH", 5, 0, 4) + b"\x00\x00\x00\x00"
    truncated = r5_legacy[:14]  # address bytes are incomplete
    first_ok = legacy_event(
        [legacy_report(0, 1, addr, raw, -60), legacy_report(0, 1, other, raw, -60)]
    )
    first_other = ext_event(
        [ext_report(addr=other, data=raw), ext_report(addr=addr, data=raw)]
    )
    sent = [
        r5_legacy,
        r5_ext,
        other_legacy,
        other_ext,
        non_adv,
        cmd,
        acl,
        truncated,
        first_ok,
        first_other,
    ]
    program = hci_mon.build_adv_filter([addr], include_commands=True)
    assert _run_script_filter(program, sent) == [
        r5_legacy,
        r5_ext,
        cmd,
        first_ok,
    ]


def test_script_kernel_filter_without_commands_drops_commands():
    addr = "66:55:44:33:22:11"
    raw = packets.make_r5_raw(count=6, button=2, action=1)
    r5_legacy = legacy_event([legacy_report(0, 1, addr, raw, -60)])
    cmd = monitor_cmd(0x200C, bytes([1, 1]))
    program = hci_mon.build_adv_filter([addr], include_commands=False)
    assert _run_script_filter(program, [r5_legacy, cmd]) == [r5_legacy]


def test_script_attach_filter_rejects_non_socket():
    read_fd, write_fd = os.pipe()
    try:
        with pytest.raises(OSError):
            hci_mon.attach_filter(
                read_fd, hci_mon.build_adv_filter(["66:55:44:33:22:11"], True)
            )
    finally:
        os.close(read_fd)
        os.close(write_fd)


def test_no_bpf_flag():
    parser = hci_mon.build_parser()
    args = parser.parse_args(
        ["--duration", "1", "--addr", "66:55:44:33:22:11", "--no-bpf"]
    )
    assert args.no_bpf is True
    assert parser.parse_args(["--duration", "1"]).no_bpf is False
