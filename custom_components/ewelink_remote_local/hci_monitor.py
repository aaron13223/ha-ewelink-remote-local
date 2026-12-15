"""Read-only HCI monitor-socket reader for eWeLink BLE remote advertisements.

Uses the Linux ``HCI_CHANNEL_MONITOR`` mechanism. Pure packet parsing lives at
the top of this module (no I/O, easy to unit-test); the socket/event-loop glue
is in ``HciMonitor`` below.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Iterable
import contextlib
import ctypes
from dataclasses import dataclass
import logging
import os
import struct
import time
from typing import Any

from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import issue_registry as ir

from .const import DOMAIN, R5_ADDRESS

_LOGGER = logging.getLogger(__name__)

ISSUE_HCI_MONITOR_UNAVAILABLE = "hci_monitor_unavailable"

# Linux sockaddr_hci / HCI monitor constants.
_AF_BLUETOOTH = 31
_BTPROTO_HCI = 1
_HCI_CHANNEL_MONITOR = 2
_HCI_DEV_NONE = 0xFFFF
_SOCK_RAW = 3
_SOCK_NONBLOCK = 0o4000
_SOCK_CLOEXEC = 0o2000000

# HCI monitor header: opcode LE16, index LE16, length LE16.
_MONITOR_HEADER_LEN = 6
# HCI monitor packet opcodes.
_HCI_MONITOR_OP_COMMAND = 2
_HCI_MONITOR_OP_EVENT = 3
_HCI_EV_LE_META = 0x3E
_LE_META_ADV_REPORT = 0x02
_LE_META_EXT_ADV_REPORT = 0x0D
# LE Meta event header: event code plus parameter length.
_LE_META_HEADER_LEN = 2
# Socket read bounds: cap reads per loop callback and bytes per read.
_MAX_PACKETS_PER_READ = 256
_SOCKET_READ_SIZE = 65536

# Legacy advertising report layout offsets (relative to the report start).
_LEGACY_REPORT_BASE_LEN = 10
_LEGACY_ADDR_OFFSET = 2
_LEGACY_DATA_LEN_OFFSET = 8
_LEGACY_DATA_OFFSET = 9

# Extended advertising report layout offsets (relative to the report start).
_EXT_REPORT_BASE_LEN = 24
_EXT_ADDR_OFFSET = 3
_EXT_RSSI_OFFSET = 13
_EXT_DATA_LEN_OFFSET = 23
_EXT_DATA_OFFSET = 24


class _SockaddrHci(ctypes.Structure):
    """Linux struct sockaddr_hci."""

    _fields_ = [
        ("family", ctypes.c_ushort),
        ("dev", ctypes.c_ushort),
        ("channel", ctypes.c_ushort),
    ]


# Classic BPF / socket filter constants (linux/filter.h).
_SOL_SOCKET = 1
_SO_ATTACH_FILTER = 26


# Classic BPF instruction opcodes (linux/filter.h).
_BPF_LD_B_ABS = 0x30  # BPF_LD | BPF_B | BPF_ABS
_BPF_JA = 0x05  # BPF_JMP | BPF_JA
_BPF_JEQ_K = 0x15  # BPF_JMP | BPF_JEQ | BPF_K
_BPF_RET_K = 0x06  # BPF_RET | BPF_K
_BPF_RET_DROP = 0
_BPF_RET_ACCEPT = 0xFFFF


class _SockFilter(ctypes.Structure):
    """Linux struct sock_filter."""

    _fields_ = [
        ("code", ctypes.c_ushort),
        ("jt", ctypes.c_ubyte),
        ("jf", ctypes.c_ubyte),
        ("k", ctypes.c_uint32),
    ]


class _SockFprog(ctypes.Structure):
    """Linux struct sock_fprog."""

    _fields_ = [
        ("len", ctypes.c_ushort),
        ("filter", ctypes.POINTER(_SockFilter)),
    ]


def build_adv_filter(
    addresses: list[str],
    include_commands: bool,
) -> list[tuple[int, int, int, int]]:
    """Build a classic BPF filter accepting wanted LE adverts and commands.

    Packet layout of an HCI monitor packet: 6-byte header (opcode LE16 at
    [0..1], index LE16, length LE16) followed by the HCI payload. Opcode 3 is
    an HCI event, opcode 2 an HCI command. Accepts LE Advertising Report
    (subevent 0x02) and LE Extended Advertising Report (0x0D) events whose
    first report address is in ``addresses``; when ``include_commands`` is
    true also accepts every opcode-2 command packet.

    Args:
        addresses: Bluetooth addresses in colon-separated form.
        include_commands: Whether to accept HCI command monitor packets too.

    Returns:
        BPF instructions as ``(code, jt, jf, k)`` tuples; returns 0 to drop and
        0xFFFF to accept the whole packet.

    Raises:
        ValueError: If any address is not a colon-separated 6-byte address.
    """

    def insn(code: int, k: int, jt: int = 0, jf: int = 0) -> tuple[int, int, int, int]:
        """Return one BPF instruction tuple."""
        return (code, jt, jf, k)

    def address_le(addr: str) -> bytes:
        """Convert a colon-separated address to little-endian bytes."""
        parts = addr.split(":")
        if len(parts) != 6 or any(len(part) != 2 for part in parts):
            raise ValueError(f"invalid Bluetooth address: {addr!r}")
        try:
            raw = bytes(int(part, 16) for part in parts)
        except ValueError as err:
            raise ValueError(f"invalid Bluetooth address: {addr!r}") from err
        return raw[::-1]

    wanted = [address_le(address) for address in addresses]
    drop = insn(_BPF_RET_K, _BPF_RET_DROP)
    accept = insn(_BPF_RET_K, _BPF_RET_ACCEPT)
    prog: list[tuple[int, int, int, int]] = [
        insn(_BPF_LD_B_ABS, 0),  # 0: A = monitor opcode low byte
        insn(
            _BPF_JEQ_K, _HCI_MONITOR_OP_EVENT, jt=0, jf=1
        ),  # 1: event? -> 2, else -> 3
        insn(_BPF_JA, 6),  # 2: jump to event section (index 9)
        insn(
            _BPF_JEQ_K, _HCI_MONITOR_OP_COMMAND, jt=1, jf=0
        ),  # 3: command? -> 5, else -> 4
        drop,  # 4: drop other monitor opcodes
        insn(_BPF_LD_B_ABS, 1),  # 5: A = monitor opcode high byte
        insn(_BPF_JEQ_K, 0, jt=0, jf=1),  # 6: LE16 high byte 0? -> 7, else -> 8
        accept if include_commands else drop,  # 7: accept/drop commands
        drop,  # 8: drop opcode high byte != 0
        insn(_BPF_LD_B_ABS, 1),  # 9: event path: opcode high byte
        insn(_BPF_JEQ_K, 0, jt=1, jf=0),  # 10: == 0? -> 12, else -> 11
        drop,  # 11
        insn(_BPF_LD_B_ABS, 6),  # 12: event code
        insn(_BPF_JEQ_K, _HCI_EV_LE_META, jt=1, jf=0),  # 13: LE meta? -> 15, else -> 14
        drop,  # 14
        insn(_BPF_LD_B_ABS, 8),  # 15: LE meta subevent
        insn(_BPF_JEQ_K, _LE_META_ADV_REPORT, jt=0, jf=1),  # 16: legacy adv? -> 17
        insn(_BPF_JA, 0),  # 17: patched to legacy block
        insn(_BPF_JEQ_K, _LE_META_EXT_ADV_REPORT, jt=0, jf=1),  # 18: extended? -> 19
        insn(_BPF_JA, 0),  # 19: patched to extended block
        drop,  # 20
    ]

    def append_report_match(addr_offset: int) -> None:
        """Append address matching blocks for the first advertising report."""
        # num_reports at byte 9 must be non-zero.
        prog.append(insn(_BPF_LD_B_ABS, 9))
        prog.append(insn(_BPF_JEQ_K, 0, jt=0, jf=1))
        prog.append(drop)
        for address in wanted:
            base = len(prog)
            # 6 byte loads + 6 JEQs + 1 accept RET = 13 instructions per address.
            for i in range(6):
                prog.append(insn(_BPF_LD_B_ABS, addr_offset + i))
                jeq_index = len(prog)
                # On mismatch skip the rest of this block (and its RET) to
                # the next address block: base + 13 is the block end.
                jf = base + 13 - (jeq_index + 1)
                prog.append(insn(_BPF_JEQ_K, address[i], jt=0, jf=jf))
            prog.append(accept)

    legacy_start = len(prog)
    prog[17] = insn(_BPF_JA, legacy_start - 18)
    append_report_match(12)  # legacy: [12..17] is the first report address
    ext_start = len(prog)
    prog[19] = insn(_BPF_JA, ext_start - 20)
    append_report_match(13)  # extended: [13..18] is the first report address
    prog.append(drop)
    return prog


def attach_filter(fd: int, program: list[tuple[int, int, int, int]]) -> None:
    """Attach a classic BPF program to ``fd`` via SO_ATTACH_FILTER.

    Args:
        fd: Open monitor socket file descriptor.
        program: BPF instructions as ``(code, jt, jf, k)`` tuples.

    Raises:
        OSError: If the kernel rejects the filter.
    """
    libc = ctypes.CDLL(None, use_errno=True)
    setsockopt = libc.setsockopt
    setsockopt.argtypes = [
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    setsockopt.restype = ctypes.c_int
    filters = (_SockFilter * len(program))(
        *[_SockFilter(code, jt, jf, k) for code, jt, jf, k in program]
    )
    sock_fprog = _SockFprog(len(program), filters)
    ctypes.set_errno(0)
    if (
        setsockopt(
            fd,
            _SOL_SOCKET,
            _SO_ATTACH_FILTER,
            ctypes.byref(sock_fprog),
            ctypes.sizeof(sock_fprog),
        )
        < 0
    ):
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


@dataclass(frozen=True, slots=True)
class AdvReport:
    """One parsed BLE advertising report from an HCI monitor packet.

    Attributes:
        address: Uppercase colon-separated Bluetooth address.
        raw: Raw AD payload, the same bytes as `BluetoothServiceInfoBleak.raw`.
        rssi: Received signal strength in dBm.
        timestamp: `time.time()` when the monitor packet was read.
        event_type: HCI advertising event type or event type bitmask.
        extended: Whether this came from an extended advertising report.
    """

    address: str
    raw: bytes
    rssi: int
    timestamp: float
    event_type: int = 0
    extended: bool = False


def format_address(addr_le: bytes) -> str:
    """Convert 6 little-endian address bytes to uppercase colon-separated form.

    Args:
        addr_le: Address bytes in little-endian order.

    Returns:
        Address such as ``AA:BB:CC:DD:EE:FF``.
    """
    return ":".join(f"{byte:02X}" for byte in reversed(addr_le))


def parse_le_advertising_reports(
    event_payload: bytes,
    *,
    timestamp: float = 0.0,
) -> list[AdvReport]:
    """Parse an HCI LE Meta event payload (starting with event code 0x3E).

    Accepts legacy LE Advertising Report subevent 0x02 and LE Extended
    Advertising Report subevent 0x0D.

    Args:
        event_payload: Complete HCI LE Meta event including the event code and
            parameter length byte.
        timestamp: Timestamp to attach to every parsed report.

    Returns:
        Parsed reports in packet order, or an empty list for anything else or
        for truncated/malformed input. Never raises.
    """
    try:
        if (
            len(event_payload) < _LE_META_HEADER_LEN
            or event_payload[0] != _HCI_EV_LE_META
        ):
            return []
        param_len = event_payload[1]
        if len(event_payload) < _LE_META_HEADER_LEN + param_len:
            return []
        params = event_payload[_LE_META_HEADER_LEN : _LE_META_HEADER_LEN + param_len]
        if not params:
            return []
        subevent = params[0]
        body = params[1:]
        if subevent == _LE_META_ADV_REPORT:
            return _parse_legacy_adv_reports(body, timestamp)
        if subevent == _LE_META_EXT_ADV_REPORT:
            return _parse_extended_adv_reports(body, timestamp)
    except Exception:  # noqa: BLE001 - malformed input must never crash the loop
        return []
    return []


def _parse_legacy_adv_reports(body: bytes, timestamp: float) -> list[AdvReport]:
    """Parse legacy LE Advertising Report entries."""
    if not body:
        return []
    reports: list[AdvReport] = []
    count = body[0]
    offset = 1
    for _ in range(count):
        if offset + _LEGACY_REPORT_BASE_LEN > len(body):
            break
        event_type = body[offset]
        addr_le = body[offset + _LEGACY_ADDR_OFFSET : offset + _LEGACY_ADDR_OFFSET + 6]
        data_len = body[offset + _LEGACY_DATA_LEN_OFFSET]
        if offset + _LEGACY_REPORT_BASE_LEN + data_len > len(body):
            break
        raw = bytes(
            body[offset + _LEGACY_DATA_OFFSET : offset + _LEGACY_DATA_OFFSET + data_len]
        )
        rssi_offset = offset + _LEGACY_DATA_OFFSET + data_len
        rssi = struct.unpack_from("<b", body, rssi_offset)[0]
        reports.append(
            AdvReport(
                address=format_address(addr_le),
                raw=raw,
                rssi=rssi,
                timestamp=timestamp,
                event_type=event_type,
                extended=False,
            )
        )
        offset += _LEGACY_REPORT_BASE_LEN + data_len
    return reports


def _parse_extended_adv_reports(body: bytes, timestamp: float) -> list[AdvReport]:
    """Parse LE Extended Advertising Report entries."""
    if not body:
        return []
    reports: list[AdvReport] = []
    count = body[0]
    offset = 1
    for _ in range(count):
        if offset + _EXT_REPORT_BASE_LEN > len(body):
            break
        event_type = struct.unpack_from("<H", body, offset)[0]
        addr_le = body[offset + _EXT_ADDR_OFFSET : offset + _EXT_ADDR_OFFSET + 6]
        rssi = struct.unpack_from("<b", body, offset + _EXT_RSSI_OFFSET)[0]
        data_len = body[offset + _EXT_DATA_LEN_OFFSET]
        if offset + _EXT_REPORT_BASE_LEN + data_len > len(body):
            break
        raw = bytes(
            body[offset + _EXT_DATA_OFFSET : offset + _EXT_DATA_OFFSET + data_len]
        )
        reports.append(
            AdvReport(
                address=format_address(addr_le),
                raw=raw,
                rssi=rssi,
                timestamp=timestamp,
                event_type=event_type,
                extended=True,
            )
        )
        offset += _EXT_REPORT_BASE_LEN + data_len
    return reports


def parse_monitor_packet(
    packet: bytes,
    *,
    timestamp: float = 0.0,
) -> list[AdvReport]:
    """Parse one HCI monitor packet (6-byte header + HCI event payload).

    Args:
        packet: Complete monitor packet as read from the socket.
        timestamp: Timestamp to attach to every parsed report.

    Returns:
        Parsed advertising reports, or an empty list for non-event, truncated
        or malformed packets. Never raises.
    """
    try:
        if len(packet) < _MONITOR_HEADER_LEN:
            return []
        opcode, _index, length = struct.unpack_from("<HHH", packet, 0)
        if opcode != _HCI_MONITOR_OP_EVENT:
            return []
        if len(packet) < _MONITOR_HEADER_LEN + length:
            return []
        payload = packet[_MONITOR_HEADER_LEN : _MONITOR_HEADER_LEN + length]
        return parse_le_advertising_reports(payload, timestamp=timestamp)
    except Exception:  # noqa: BLE001 - malformed input must never crash the loop
        return []


def filter_reports(
    reports: Iterable[AdvReport],
    addresses: Collection[str],
) -> list[AdvReport]:
    """Return only reports whose address matches one of ``addresses``.

    Args:
        reports: Reports to filter.
        addresses: Allowed Bluetooth addresses; matching is case-insensitive.

    Returns:
        Reports whose address is in ``addresses``, in input order.
    """
    wanted = {address.upper() for address in addresses}
    return [report for report in reports if report.address in wanted]


class HciMonitor:
    """Non-blocking HCI monitor-socket reader feeding parsed advertisements."""

    def __init__(
        self,
        hass: HomeAssistant,
        on_report: Callable[[AdvReport], None],
        addresses: Collection[str] = (R5_ADDRESS,),
    ) -> None:
        """Initialize the monitor.

        Args:
            hass: Home Assistant instance whose event loop reads the socket.
            on_report: Callback invoked for each matching advertising report.
            addresses: Bluetooth addresses to accept from parsed reports.
        """
        self.hass = hass
        self._on_report = on_report
        self._addresses = {address.upper() for address in addresses}
        self._fd: int | None = None
        self._kernel_filter = False
        self._status = "stopped"
        self._error: str | None = None
        self._failure_logged = False
        self._reports = 0
        self._accepted = 0
        self._malformed = 0
        self._last_report: AdvReport | None = None

    @property
    def status(self) -> str:
        """Return "stopped", "running" or "unavailable"."""
        return self._status

    @property
    def available(self) -> bool:
        """Return whether the monitor socket is running."""
        return self._status == "running"

    async def async_start(self) -> None:
        """Open the monitor socket and register it with the event loop."""
        if self._status == "running":
            return
        try:
            fd = self._open_monitor_socket()
        except Exception as err:  # noqa: BLE001 - OSError/PermissionError/AttributeError on non-Linux
            self._mark_unavailable(err)
            return
        self._kernel_filter = False
        try:
            attach_filter(
                fd,
                build_adv_filter(sorted(self._addresses), include_commands=False),
            )
            self._kernel_filter = True
        except Exception as err:  # noqa: BLE001 - Python-side filter remains as backstop
            _LOGGER.debug("Could not attach HCI monitor BPF filter: %s", err)
        try:
            os.set_blocking(fd, False)
            self.hass.loop.add_reader(fd, self._handle_readable)
        except Exception as err:  # noqa: BLE001 - fall back to callback path
            with contextlib.suppress(OSError):
                os.close(fd)
            self._mark_unavailable(err)
            return
        self._fd = fd
        self._status = "running"
        self._error = None
        ir.async_delete_issue(self.hass, DOMAIN, ISSUE_HCI_MONITOR_UNAVAILABLE)

    def _mark_unavailable(self, err: BaseException) -> None:
        """Record failure, log once, and create a repair issue."""
        self._status = "unavailable"
        self._error = str(err)
        if self._failure_logged:
            return
        self._failure_logged = True
        _LOGGER.warning(
            "Bluetooth HCI monitor unavailable (%s); falling back to the "
            "Bluetooth callback only",
            err,
        )
        ir.async_create_issue(
            self.hass,
            DOMAIN,
            ISSUE_HCI_MONITOR_UNAVAILABLE,
            is_fixable=False,
            severity=ir.IssueSeverity.WARNING,
            translation_key=ISSUE_HCI_MONITOR_UNAVAILABLE,
        )

    def _open_monitor_socket(self) -> int:
        """Open and bind a read-only HCI monitor socket via libc.

        Python's socket module does not expose AF_BLUETOOTH/BTPROTO_HCI on all
        builds, so this calls libc directly. Kept as a separate method so tests
        can substitute a pipe fd.
        """
        libc = ctypes.CDLL(None, use_errno=True)
        sock_fn = libc.socket
        bind_fn = libc.bind
        ctypes.set_errno(0)
        fd: int = sock_fn(
            _AF_BLUETOOTH,
            _SOCK_RAW | _SOCK_NONBLOCK | _SOCK_CLOEXEC,
            _BTPROTO_HCI,
        )
        if fd < 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))
        addr = _SockaddrHci(_AF_BLUETOOTH, _HCI_DEV_NONE, _HCI_CHANNEL_MONITOR)
        ctypes.set_errno(0)
        if bind_fn(fd, ctypes.byref(addr), ctypes.sizeof(addr)) < 0:
            err = ctypes.get_errno()
            os.close(fd)
            raise OSError(err, os.strerror(err))
        return fd

    @callback
    def _handle_readable(self) -> None:
        """Read available packets from the monitor socket and parse them.

        The HCI monitor socket is message-oriented: each read returns exactly
        one monitor packet (oversize packets are truncated by the kernel, not
        continued), so never carry partial bytes across reads.
        """
        fd = self._fd
        if fd is None:
            return
        for _ in range(_MAX_PACKETS_PER_READ):
            try:
                data = os.read(fd, _SOCKET_READ_SIZE)
            except BlockingIOError:
                return
            except OSError as err:
                self._close_fd()
                self._mark_unavailable(err)
                return
            if not data:
                self._close_fd()
                return
            self._process_packet(data)

    def _process_packet(self, packet: bytes) -> None:
        """Parse one monitor packet and fan out matching reports."""
        if len(packet) < _MONITOR_HEADER_LEN:
            self._malformed += 1
            return
        _opcode, _index, length = struct.unpack_from("<HHH", packet, 0)
        if _MONITOR_HEADER_LEN + length != len(packet):
            self._malformed += 1
            return
        now = time.time()
        reports = parse_monitor_packet(packet, timestamp=now)
        self._reports += len(reports)
        for report in filter_reports(reports, self._addresses):
            self._accepted += 1
            self._last_report = report
            self._on_report(report)

    def _close_fd(self) -> None:
        """Remove the loop reader and close the socket fd."""
        fd = self._fd
        if fd is None:
            return
        self._fd = None
        self._kernel_filter = False
        # The loop may already be closing during shutdown; cleanup is best effort.
        with contextlib.suppress(Exception):
            self.hass.loop.remove_reader(fd)
        with contextlib.suppress(OSError):
            os.close(fd)

    def stop(self) -> None:
        """Stop reading and release the socket (safe to call repeatedly)."""
        self._close_fd()
        if self._status == "running":
            self._status = "stopped"

    def diagnostics(self) -> dict[str, Any]:
        """Return HCI monitor status and counters for diagnostics.

        Returns:
            Monitor status, configuration and counters, with the most recent
            accepted report summarized or ``None``.
        """
        last_report = None
        if self._last_report is not None:
            last_report = {
                "address": self._last_report.address,
                "rssi": self._last_report.rssi,
                "timestamp": self._last_report.timestamp,
                "length": len(self._last_report.raw),
            }
        return {
            "status": self._status,
            "available": self.available,
            "kernel_filter": self._kernel_filter,
            "error": self._error,
            "addresses": sorted(self._addresses),
            "reports": self._reports,
            "accepted": self._accepted,
            "malformed": self._malformed,
            "last_report": last_report,
        }
