"""Tests for the read-only HCI monitor-socket reader and its listener feed.

SYNTHETIC PACKETS: every HCI advertisement packet built here is synthetic,
derived from ``tests/ewelink_remote_local/packets.py::make_r5_raw`` or from
``fixtures.json`` entries whose ``source`` is ``"synthetic"``. Real captures
from ``tools/hci_mon.py`` (source="hci_mon") will be added later.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import socket
import struct
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest
from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import issue_registry as ir

from custom_components.ewelink_remote_local.const import (
    DOMAIN,
    EVENT_DOUBLE,
    EVENT_SINGLE,
    R5_ADDRESS,
)
from custom_components.ewelink_remote_local.diagnostics import (
    async_get_config_entry_diagnostics,
)
from custom_components.ewelink_remote_local import hci_monitor as hci_monitor_module
from custom_components.ewelink_remote_local.hci_monitor import (
    ISSUE_HCI_MONITOR_UNAVAILABLE,
    AdvReport,
    HciMonitor,
    attach_filter,
    build_adv_filter,
    filter_reports,
    parse_le_advertising_reports,
    parse_monitor_packet,
)
from tests.ewelink_remote_local.bt_helpers import (
    inject_bluetooth_service_info,
    make_service_info,
)
from tests.ewelink_remote_local.packets import make_r5_raw

REMOTE_ID = "70369702"
OTHER_ADDRESS = "AA:BB:CC:DD:EE:FF"
FIXTURES = Path(__file__).with_name("fixtures.json")


def _address_le(address: str) -> bytes:
    """Return the 6 little-endian address bytes HCI uses."""
    return bytes.fromhex(address.replace(":", ""))[::-1]


def _legacy_report(
    raw: bytes,
    *,
    address: str = R5_ADDRESS,
    rssi: int = -62,
    event_type: int = 0,
    addr_type: int = 0,
) -> bytes:
    """Build one synthetic LE Advertising Report entry (subevent 0x02)."""
    return (
        bytes([event_type, addr_type])
        + _address_le(address)
        + bytes([len(raw)])
        + raw
        + struct.pack("<b", rssi)
    )


def _extended_report(
    raw: bytes,
    *,
    address: str = R5_ADDRESS,
    rssi: int = -55,
    event_type: int = 0x0003,
    addr_type: int = 1,
) -> bytes:
    """Build one synthetic LE Extended Advertising Report entry (subevent 0x0D)."""
    return (
        struct.pack("<H", event_type)
        + bytes([addr_type])
        + _address_le(address)
        + bytes([0, 0, 0, 0])  # primary PHY, secondary PHY, SID, TX power
        + struct.pack("<b", rssi)
        + struct.pack("<H", 0)  # periodic advertising interval
        + bytes([0])  # direct address type
        + b"\x00" * 6  # direct address
        + bytes([len(raw)])
        + raw
    )


def _monitor_packet(
    subevent: int,
    reports: list[bytes],
    *,
    opcode: int = 3,
    index: int = 0,
) -> bytes:
    """Wrap synthetic advertising report entries in a monitor packet."""
    body = bytes([len(reports)]) + b"".join(reports)
    params = bytes([subevent]) + body
    event = bytes([0x3E, len(params)]) + params
    return struct.pack("<HHH", opcode, index, len(event)) + event


def _legacy_packet(*reports: bytes, **kwargs: Any) -> bytes:
    """Build a synthetic monitor packet carrying legacy adv report(s)."""
    return _monitor_packet(0x02, list(reports), **kwargs)


def _extended_packet(*reports: bytes, **kwargs: Any) -> bytes:
    """Build a synthetic monitor packet carrying extended adv report(s)."""
    return _monitor_packet(0x0D, list(reports), **kwargs)


async def _settle(hass: HomeAssistant, write_fd: int, packet: bytes) -> None:
    """Write one monitor packet to the fake socket and let the loop read it."""
    os.write(write_fd, packet)
    for _ in range(5):
        await asyncio.sleep(0)
    await hass.async_block_till_done()


def test_parse_legacy_adv_report_from_synthetic_fixture() -> None:
    """Parse a legacy LE Advertising Report built from a synthetic fixture."""
    fixtures = json.loads(FIXTURES.read_text())
    fixture = next(item for item in fixtures if item["name"] == "button_1_single")
    assert fixture["source"] == "synthetic"
    raw = bytes.fromhex(fixture["raw_hex"])

    packet = _legacy_packet(
        _legacy_report(raw, rssi=-61, event_type=0, addr_type=0)
    )
    reports = parse_monitor_packet(packet, timestamp=123.5)

    assert reports == [
        AdvReport(
            address=R5_ADDRESS,
            raw=raw,
            rssi=-61,
            timestamp=123.5,
            event_type=0,
            extended=False,
        )
    ]


def test_parse_legacy_multiple_reports_and_filter_addresses() -> None:
    """Multiple reports parse in order and filter_reports keeps only R5."""
    raw_r5 = make_r5_raw(remote_id=REMOTE_ID, button=2, action=1, count=10)
    raw_other = b"\x02\x01\x06"
    packet = _legacy_packet(
        _legacy_report(raw_r5, rssi=-70),
        _legacy_report(
            raw_other, address=OTHER_ADDRESS, rssi=-80, event_type=3
        ),
    )

    reports = parse_monitor_packet(packet, timestamp=42.0)
    assert [report.address for report in reports] == [R5_ADDRESS, OTHER_ADDRESS]
    assert [report.rssi for report in reports] == [-70, -80]
    assert reports[1].event_type == 3
    assert reports[1].raw == raw_other

    filtered = filter_reports(reports, [R5_ADDRESS.lower()])
    assert len(filtered) == 1
    assert filtered[0].raw == raw_r5
    assert filtered[0].timestamp == 42.0


def test_parse_extended_adv_report() -> None:
    """Parse an LE Extended Advertising Report (subevent 0x0D)."""
    raw = make_r5_raw(remote_id=REMOTE_ID, button=3, action=1, count=11)
    packet = _extended_packet(
        _extended_report(raw, rssi=-55, event_type=0x0013)
    )

    reports = parse_monitor_packet(packet, timestamp=7.25)
    assert reports == [
        AdvReport(
            address=R5_ADDRESS,
            raw=raw,
            rssi=-55,
            timestamp=7.25,
            event_type=0x0013,
            extended=True,
        )
    ]


def test_parse_malformed_and_non_event_packets_never_raise() -> None:
    """Truncated input, command packets and unknown subevents yield []."""
    raw = make_r5_raw()
    valid = _legacy_packet(_legacy_report(raw))

    assert parse_monitor_packet(b"", timestamp=1.0) == []
    assert parse_monitor_packet(valid[:3], timestamp=1.0) == []
    assert parse_monitor_packet(valid[:10], timestamp=1.0) == []
    assert parse_monitor_packet(valid[:-1], timestamp=1.0) == []
    # Monitor opcode 2 is a command packet, not an event.
    assert parse_monitor_packet(_legacy_packet(_legacy_report(raw), opcode=2)) == []
    # Unknown LE meta subevent.
    assert parse_monitor_packet(_monitor_packet(0x99, [_legacy_report(raw)])) == []
    assert parse_le_advertising_reports(b"") == []
    assert parse_le_advertising_reports(b"\x3e\x00") == []
    assert parse_le_advertising_reports(b"\x04\x02\x02\x00") == []


async def test_listener_filters_other_addresses_via_pipe(
    hass: HomeAssistant,
    bluetooth_enabled,
    mock_config_entry,
    monkeypatch,
    capture_event_states,
) -> None:
    """A non-R5 address in an HCI packet is parsed but not fed to the listener."""
    read_fd, write_fd = os.pipe()
    monkeypatch.setattr(HciMonitor, "_open_monitor_socket", lambda self: read_fd)
    try:
        entry = mock_config_entry()
        entry.add_to_hass(hass)
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()

        entity_id = er.async_get(hass).async_get_entity_id(
            "event", DOMAIN, f"{REMOTE_ID}_button_1"
        )
        assert entity_id is not None
        fired = capture_event_states(entity_id)

        raw_other = make_r5_raw(remote_id=REMOTE_ID, button=1, count=5)
        packet = _legacy_packet(
            _legacy_report(raw_other, address=OTHER_ADDRESS, rssi=-50)
        )
        await _settle(hass, write_fd, packet)

        assert fired == []
        hci = hass.data[DOMAIN].diagnostics()["hci"]
        assert hci["status"] == "running"
        assert hci["available"] is True
        assert hci["reports"] == 1
        assert hci["accepted"] == 0
    finally:
        os.close(write_fd)


async def test_hci_socket_failure_creates_issue_and_callback_still_works(
    hass: HomeAssistant,
    bluetooth_enabled,
    mock_config_entry,
    monkeypatch,
    caplog,
    capture_event_states,
) -> None:
    """Socket open failure logs once, creates a repair issue, callback still works."""
    caplog.set_level(logging.WARNING, logger="custom_components.ewelink_remote_local")

    def _deny(self: HciMonitor) -> int:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(HciMonitor, "_open_monitor_socket", _deny)

    entry = mock_config_entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    issue = ir.async_get(hass).async_get_issue(
        DOMAIN, ISSUE_HCI_MONITOR_UNAVAILABLE
    )
    assert issue is not None
    assert issue.translation_key == ISSUE_HCI_MONITOR_UNAVAILABLE
    assert (
        caplog.text.count("Bluetooth HCI monitor unavailable") == 1
    ), caplog.text

    entity_id = er.async_get(hass).async_get_entity_id(
        "event", DOMAIN, f"{REMOTE_ID}_button_1"
    )
    assert entity_id is not None
    fired = capture_event_states(entity_id)

    raw = make_r5_raw(remote_id=REMOTE_ID, button=1, action=0, count=3)
    inject_bluetooth_service_info(hass, make_service_info(raw))
    await hass.async_block_till_done()

    assert len(fired) == 1
    assert fired[0][0] == EVENT_SINGLE
    assert fired[0][1].get("count") == 3

    diagnostics = await async_get_config_entry_diagnostics(hass, entry)
    listener_diag = diagnostics["listener"]
    assert listener_diag["counters"]["hci_only"] == 0
    hci = listener_diag["hci"]
    assert hci["status"] == "unavailable"
    assert hci["available"] is False
    assert "Permission denied" in hci["error"]


@pytest.fixture
def hci_pipe(
    monkeypatch,
) -> Generator[int, None, None]:
    """Patch HciMonitor to read from a pipe and yield the write fd."""
    read_fd, write_fd = os.pipe()
    monkeypatch.setattr(HciMonitor, "_open_monitor_socket", lambda self: read_fd)
    yield write_fd
    try:
        os.close(write_fd)
    except OSError:
        pass


async def test_same_press_from_hci_and_callback_yields_one_event(
    hass: HomeAssistant,
    bluetooth_enabled,
    mock_config_entry,
    hci_pipe,
    capture_event_states,
) -> None:
    """Same press from HCI first and callback later -> one event, hci_only 0."""
    entry = mock_config_entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    entity_id = er.async_get(hass).async_get_entity_id(
        "event", DOMAIN, f"{REMOTE_ID}_button_1"
    )
    assert entity_id is not None
    fired = capture_event_states(entity_id)

    raw = make_r5_raw(remote_id=REMOTE_ID, button=1, action=0, count=7)
    packet = _legacy_packet(_legacy_report(raw, rssi=-60))
    await _settle(hass, hci_pipe, packet)

    assert len(fired) == 1
    assert fired[0][0] == EVENT_SINGLE
    assert fired[0][1].get("count") == 7
    listener = hass.data[DOMAIN]
    # First delivery came from HCI; callback has not delivered it yet.
    assert listener.diagnostics()["counters"]["hci_only"] == 1

    inject_bluetooth_service_info(hass, make_service_info(raw))
    await hass.async_block_till_done()

    assert len(fired) == 1
    diagnostics = await async_get_config_entry_diagnostics(hass, entry)
    listener_diag = diagnostics["listener"]
    assert listener_diag["counters"]["duplicates"] == 1
    assert listener_diag["counters"]["dispatched"] == 1
    assert listener_diag["counters"]["hci_only"] == 0
    assert listener_diag["hci"]["status"] == "running"
    assert listener_diag["hci"]["reports"] == 1
    assert listener_diag["hci"]["accepted"] == 1


async def test_hci_only_press_fires_event_and_counters(
    hass: HomeAssistant,
    bluetooth_enabled,
    mock_config_entry,
    hci_pipe,
    capture_event_states,
) -> None:
    """A press seen only via HCI fires one event and increments hci_only."""
    entry = mock_config_entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    entity_id = er.async_get(hass).async_get_entity_id(
        "event", DOMAIN, f"{REMOTE_ID}_button_2"
    )
    assert entity_id is not None
    fired = capture_event_states(entity_id)

    raw = make_r5_raw(remote_id=REMOTE_ID, button=2, action=1, count=8)
    packet = _legacy_packet(_legacy_report(raw, rssi=-58))
    await _settle(hass, hci_pipe, packet)

    assert len(fired) == 1
    assert fired[0][0] == EVENT_DOUBLE
    assert fired[0][1].get("count") == 8

    diagnostics = await async_get_config_entry_diagnostics(hass, entry)
    listener_diag = diagnostics["listener"]
    assert listener_diag["counters"]["dispatched"] == 1
    assert listener_diag["counters"]["hci_only"] == 1
    assert listener_diag["hci"]["last_report"]["address"] == R5_ADDRESS
    assert listener_diag["hci"]["last_report"]["rssi"] == -58
    assert listener_diag["hci"]["last_report"]["length"] == len(raw)


async def test_callback_first_then_hci_duplicate_counts_no_hci_only(
    hass: HomeAssistant,
    bluetooth_enabled,
    mock_config_entry,
    hci_pipe,
    capture_event_states,
) -> None:
    """Callback-first press followed by an HCI copy fires once, hci_only 0."""
    entry = mock_config_entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    entity_id = er.async_get(hass).async_get_entity_id(
        "event", DOMAIN, f"{REMOTE_ID}_button_3"
    )
    assert entity_id is not None
    fired = capture_event_states(entity_id)

    raw = make_r5_raw(remote_id=REMOTE_ID, button=3, action=0, count=12)
    inject_bluetooth_service_info(hass, make_service_info(raw))
    await hass.async_block_till_done()

    await _settle(hass, hci_pipe, _legacy_packet(_legacy_report(raw)))

    assert len(fired) == 1
    listener = hass.data[DOMAIN]
    counters = listener.diagnostics()["counters"]
    assert counters["dispatched"] == 1
    assert counters["duplicates"] == 1
    assert counters["hci_only"] == 0


async def test_malformed_packet_does_not_desync_following_valid_packet(
    hass: HomeAssistant,
    bluetooth_enabled,
    mock_config_entry,
    hci_pipe,
    capture_event_states,
) -> None:
    """A truncated/mismatched packet is skipped without desyncing the next one."""
    entry = mock_config_entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    entity_id = er.async_get(hass).async_get_entity_id(
        "event", DOMAIN, f"{REMOTE_ID}_button_1"
    )
    assert entity_id is not None
    fired = capture_event_states(entity_id)

    raw = make_r5_raw(remote_id=REMOTE_ID, button=1, action=0, count=14)
    valid = _legacy_packet(_legacy_report(raw, rssi=-60))
    truncated = valid[:-3]  # header length no longer matches read size
    await _settle(hass, hci_pipe, truncated)
    assert fired == []

    await _settle(hass, hci_pipe, valid)
    assert len(fired) == 1
    assert fired[0][0] == EVENT_SINGLE
    assert fired[0][1].get("count") == 14

    hci = hass.data[DOMAIN].diagnostics()["hci"]
    assert hci["malformed"] == 1
    assert hci["reports"] == 1
    assert hci["accepted"] == 1


async def test_unload_stops_hci_monitor(
    hass: HomeAssistant,
    bluetooth_enabled,
    mock_config_entry,
    hci_pipe,
) -> None:
    """Unloading the last entry stops the HCI monitor and removes its reader."""
    entry = mock_config_entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    listener = hass.data[DOMAIN]
    assert listener.diagnostics()["hci"]["status"] == "running"

    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()

    assert listener.diagnostics()["hci"]["status"] == "stopped"
    assert listener.diagnostics()["hci"]["available"] is False


# ---------------------------------------------------------------------------
# Classic BPF kernel filter
# ---------------------------------------------------------------------------

def _command_packet(
    opcode: int = 0x200B,
    prm: bytes = bytes([0x00]) + struct.pack("<HHBB", 0x0060, 0x0030, 1, 0),
) -> bytes:
    """Build a synthetic HCI monitor command packet (monitor opcode 2)."""
    payload = struct.pack("<HB", opcode, len(prm)) + prm
    return struct.pack("<HHH", 2, 0, len(payload)) + payload


def _run_filtered(
    program: list[tuple[int, int, int, int]],
    packets: list[bytes],
) -> list[bytes]:
    """Attach ``program`` to a real AF_UNIX datagram socket and send packets."""
    recv_sock, send_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        attach_filter(recv_sock.fileno(), program)
        recv_sock.settimeout(0.05)
        for packet in packets:
            send_sock.send(packet)
        received: list[bytes] = []
        while True:
            try:
                received.append(recv_sock.recv(65536))
            except socket.timeout:
                break
        return received
    finally:
        recv_sock.close()
        send_sock.close()


def test_build_adv_filter_structure() -> None:
    """Program length, jump fields and final RET instructions are well formed."""
    for addresses, include_commands in (
        ([], False),
        ([R5_ADDRESS], False),
        ([R5_ADDRESS], True),
        ([R5_ADDRESS, OTHER_ADDRESS], False),
    ):
        program = build_adv_filter(addresses, include_commands)
        assert len(program) == 28 + 26 * len(addresses)
        assert all(
            len(insn) == 4
            and 0 <= insn[1] <= 255
            and 0 <= insn[2] <= 255
            and 0 <= insn[3] <= 0xFFFFFFFF
            for insn in program
        )
        # Classic BPF must end in a RET; the drop happens after the last
        # address block, whose match ends in RET 0xFFFF.
        assert program[-1] == (0x06, 0, 0, 0)
        if addresses:
            assert program[-2] == (0x06, 0, 0, 0xFFFF)
        # Only the two intended return values appear.
        returns = {insn[3] for insn in program if insn[0] == 0x06}
        assert returns == ({0, 0xFFFF} if addresses else {0})
    with pytest.raises(ValueError):
        build_adv_filter(["not-an-address"], False)


def test_kernel_filter_accepts_only_wanted_adverts() -> None:
    """The kernel keeps R5 legacy/extended reports and drops everything else."""
    raw = make_r5_raw(remote_id=REMOTE_ID, button=1, action=0, count=20)
    legacy_r5 = _legacy_packet(_legacy_report(raw, rssi=-60))
    ext_r5 = _extended_packet(_extended_report(raw, rssi=-55))
    legacy_other = _legacy_packet(_legacy_report(raw, address=OTHER_ADDRESS))
    ext_other = _extended_packet(_extended_report(raw, address=OTHER_ADDRESS))
    non_adv_event = _monitor_packet(0x99, [_legacy_report(raw)])
    non_le_event = struct.pack("<HHH", 3, 0, 4) + bytes([0x0E, 2, 0, 0])
    command = _command_packet()
    acl = struct.pack("<HHH", 5, 0, 4) + b"\x00\x00\x00\x00"
    # Truncated inside the address: reads past the packet must drop it.
    truncated = legacy_r5[:14]
    # Only the FIRST report address is checked.
    first_ok = _legacy_packet(
        _legacy_report(raw, rssi=-60),
        _legacy_report(raw, address=OTHER_ADDRESS, rssi=-70),
    )
    first_other = _extended_packet(
        _extended_report(raw, address=OTHER_ADDRESS, rssi=-70),
        _extended_report(raw, rssi=-55),
    )
    packets = [
        legacy_r5,
        ext_r5,
        legacy_other,
        ext_other,
        non_adv_event,
        non_le_event,
        command,
        acl,
        truncated,
        first_ok,
        first_other,
    ]

    program = build_adv_filter([R5_ADDRESS], include_commands=False)
    assert _run_filtered(program, packets) == [legacy_r5, ext_r5, first_ok]


def test_kernel_filter_include_commands() -> None:
    """include_commands=True additionally accepts opcode-2 command packets."""
    raw = make_r5_raw(remote_id=REMOTE_ID, button=2, action=1, count=21)
    legacy_r5 = _legacy_packet(_legacy_report(raw))
    other = _legacy_packet(_legacy_report(raw, address=OTHER_ADDRESS))
    command = _command_packet(0x200C, bytes([1, 1]))
    acl = struct.pack("<HHH", 5, 0, 0)
    packets = [legacy_r5, other, command, acl]

    program = build_adv_filter([R5_ADDRESS], include_commands=True)
    assert _run_filtered(program, packets) == [legacy_r5, command]


def test_kernel_filter_supports_multiple_addresses_and_rejects_high_byte() -> None:
    """Eight addresses all match; opcode byte 1 must be zero for LE16."""
    addresses = [f"00:00:00:00:00:{i:02X}" for i in range(8)]
    raw = b"\x02\x01\x06"
    packets = [
        _legacy_packet(_legacy_report(raw, address=address))
        for address in addresses
    ]
    program = build_adv_filter(addresses, include_commands=False)
    assert _run_filtered(program, packets) == packets

    # Byte 0 == 3 but byte 1 != 0 is not monitor opcode 3 (LE16).
    fake_event = (
        struct.pack("<HHH", 0x0103, 0, len(_legacy_packet(_legacy_report(raw))[6:]))
        + _legacy_packet(_legacy_report(raw))[6:]
    )
    assert _run_filtered(
        build_adv_filter([R5_ADDRESS], include_commands=False), [fake_event]
    ) == []


async def test_hci_monitor_attaches_kernel_filter_on_socket(
    hass: HomeAssistant,
    bluetooth_enabled,
    mock_config_entry,
    monkeypatch,
    capture_event_states,
) -> None:
    """HciMonitor attaches the filter; unwanted packets never reach Python."""
    recv_sock, send_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    recv_fd = recv_sock.detach()
    recv_sock.close()
    monkeypatch.setattr(HciMonitor, "_open_monitor_socket", lambda self: recv_fd)
    entry = mock_config_entry()
    entry.add_to_hass(hass)
    try:
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()

        entity_id = er.async_get(hass).async_get_entity_id(
            "event", DOMAIN, f"{REMOTE_ID}_button_1"
        )
        assert entity_id is not None
        fired = capture_event_states(entity_id)

        raw = make_r5_raw(remote_id=REMOTE_ID, button=1, action=0, count=30)
        other = _legacy_packet(_legacy_report(raw, address=OTHER_ADDRESS))
        command = _command_packet(0x200C, bytes([1, 1]))
        wanted = _legacy_packet(_legacy_report(raw, rssi=-61))
        send_sock.send(other)
        send_sock.send(command)
        send_sock.send(wanted)
        for _ in range(5):
            await asyncio.sleep(0)
        await hass.async_block_till_done()

        hci = hass.data[DOMAIN].diagnostics()["hci"]
        assert hci["status"] == "running"
        assert hci["kernel_filter"] is True
        # Only the wanted packet survived the kernel filter, so Python did
        # not parse the other-address report or the command at all.
        assert hci["reports"] == 1
        assert hci["accepted"] == 1
        assert hci["malformed"] == 0
        assert len(fired) == 1
        assert fired[0][0] == EVENT_SINGLE
        assert fired[0][1].get("count") == 30
    finally:
        send_sock.close()
        try:
            await hass.config_entries.async_unload(entry.entry_id)
        except Exception:  # noqa: BLE001 - teardown best effort
            pass


async def test_hci_filter_attach_failure_logs_debug_and_continues(
    hass: HomeAssistant,
    bluetooth_enabled,
    mock_config_entry,
    hci_pipe,
    monkeypatch,
    caplog,
    capture_event_states,
) -> None:
    """A failed setsockopt is logged at debug and the Python filter still works."""
    caplog.set_level(
        logging.DEBUG,
        logger="custom_components.ewelink_remote_local.hci_monitor",
    )

    def _fail(fd: int, program: list[tuple[int, int, int, int]]) -> None:
        raise OSError(95, "Operation not supported")

    monkeypatch.setattr(hci_monitor_module, "attach_filter", _fail)

    entry = mock_config_entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    hci = hass.data[DOMAIN].diagnostics()["hci"]
    assert hci["status"] == "running"
    assert hci["kernel_filter"] is False
    assert "Could not attach HCI monitor BPF filter" in caplog.text

    entity_id = er.async_get(hass).async_get_entity_id(
        "event", DOMAIN, f"{REMOTE_ID}_button_1"
    )
    assert entity_id is not None
    fired = capture_event_states(entity_id)
    raw = make_r5_raw(remote_id=REMOTE_ID, button=1, action=0, count=31)
    await _settle(hass, hci_pipe, _legacy_packet(_legacy_report(raw)))
    assert len(fired) == 1
    assert fired[0][1].get("count") == 31


async def test_pipe_fallback_reports_kernel_filter_false(
    hass: HomeAssistant,
    bluetooth_enabled,
    mock_config_entry,
    hci_pipe,
) -> None:
    """With a non-socket fd (test pipe) attaching fails and is reported false."""
    entry = mock_config_entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    hci = hass.data[DOMAIN].diagnostics()["hci"]
    assert hci["status"] == "running"
    assert hci["kernel_filter"] is False
