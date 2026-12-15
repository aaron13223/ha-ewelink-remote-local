#!/usr/bin/env python3
"""Minimal read-only btmon: log LE advertising reports and scan commands from HCI_CHANNEL_MONITOR.

Output is JSON Lines (one JSON object per line): every LE Advertising Report
(legacy subevent 0x02 and extended subevent 0x0D) plus the four scan commands
that determine duplicate filtering (0x200B, 0x200C, 0x2041, 0x2042), with
decoded fields.

Usage:
  hci_mon.py <seconds> [addr]                    # legacy positional form
  hci_mon.py --duration 600 --addr AA:BB:CC:DD:EE:FF --out capture.jsonl

Stdlib only; read-only (opens one HCI monitor socket and reads from it).
SO_TIMESTAMP is enabled on the socket and timestamps come from the kernel
SCM_TIMESTAMP ancillary data via recvmsg(), so queued reads under bursts keep
their kernel receive times instead of being skewed by user-space read time.
If the kernel omits the cmsg, the local receive time is used and ts_src is
"recv". Otherwise ts_src is "kernel".
"""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import ctypes
import json
import os
from pathlib import Path
import select
import struct
import sys
import time
from typing import Any

AF_BLUETOOTH, BTPROTO_HCI, HCI_CHANNEL_MONITOR, HCI_DEV_NONE = 31, 1, 2, 0xFFFF
SOL_SOCKET, SO_TIMESTAMP = 1, 29
_PTR_SIZE = struct.calcsize("P")
_CMSG_HDR_FMT = "=Qii" if _PTR_SIZE == 8 else "=Iii"
_CMSG_HDR_SIZE = struct.calcsize(_CMSG_HDR_FMT)
_TIMEVAL_FMT = "=qq" if _PTR_SIZE == 8 else "=ii"
_TIMEVAL_SIZE = struct.calcsize(_TIMEVAL_FMT)
_CMSG_ALIGN = _PTR_SIZE

CMD_NAMES = {
    0x200B: "LE_Set_Scan_Parameters",
    0x200C: "LE_Set_Scan_Enable",
    0x2041: "LE_Set_Extended_Scan_Parameters",
    0x2042: "LE_Set_Extended_Scan_Enable",
}


def fmt_addr(b6: bytes) -> str:
    """Format a 6-byte little-endian Bluetooth address as AA:BB:CC:DD:EE:FF."""
    return ":".join(f"{x:02X}" for x in reversed(b6))


def _scan_mode(scan_type: int) -> str:
    return "active" if scan_type else "passive"


def decode_command(
    opcode: int,
    prm: bytes,
    ts: float | None = None,
    ts_src: str | None = None,
) -> dict[str, Any] | None:
    """Decode one of the four LE scan commands; return None for other opcodes."""
    name = CMD_NAMES.get(opcode)
    if name is None:
        return None
    rec: dict[str, Any] = {
        "type": "cmd",
        "opcode": f"0x{opcode:04x}",
        "name": name,
        "params": prm.hex(),
    }
    if ts is not None:
        rec["ts"] = ts
    if ts_src is not None:
        rec["ts_src"] = ts_src
    try:
        if opcode == 0x200B:  # LE_Set_Scan_Parameters
            if len(prm) >= 7:
                scan_type, interval, window, own_addr_type, filter_policy = (
                    struct.unpack_from("<BHHBB", prm)
                )
                rec.update(
                    {
                        "scan_type": scan_type,
                        "mode": _scan_mode(scan_type),
                        "interval": interval,
                        "interval_ms": interval * 0.625,
                        "window": window,
                        "window_ms": window * 0.625,
                        "own_address_type": own_addr_type,
                        "filter_policy": filter_policy,
                    }
                )
        elif opcode == 0x200C:  # LE_Set_Scan_Enable
            if len(prm) >= 2:
                rec.update({"enable": prm[0], "filter_dup": prm[1]})
        elif opcode == 0x2041:  # LE_Set_Extended_Scan_Parameters
            if len(prm) >= 3:
                own_addr_type, filter_policy, scan_phys = prm[0], prm[1], prm[2]
                phys = []
                o = 3
                for bit, phy_name in ((0, "1m"), (2, "coded")):
                    if scan_phys & (1 << bit) and len(prm) >= o + 5:
                        st, iv, wn = struct.unpack_from("<BHH", prm, o)
                        phys.append(
                            {
                                "phy": phy_name,
                                "scan_type": st,
                                "mode": _scan_mode(st),
                                "interval": iv,
                                "interval_ms": iv * 0.625,
                                "window": wn,
                                "window_ms": wn * 0.625,
                            }
                        )
                        o += 5
                rec.update(
                    {
                        "own_address_type": own_addr_type,
                        "filter_policy": filter_policy,
                        "scan_phys": scan_phys,
                        "phys": phys,
                    }
                )
        elif opcode == 0x2042 and len(prm) >= 6:  # LE_Set_Extended_Scan_Enable
            enable, filter_dup, duration, period = struct.unpack_from("<BBHH", prm)
            rec.update(
                {
                    "enable": enable,
                    "filter_dup": filter_dup,
                    "duration": duration,
                    "period": period,
                }
            )
    except (struct.error, IndexError):
        pass
    return rec


def parse_legacy_adv(
    q: bytes, ts: float | None = None, ts_src: str | None = None
) -> list[dict[str, Any]]:
    """Parse the payload of LE Advertising Report subevent 0x02 (q starts with num_reports)."""
    out: list[dict[str, Any]] = []
    if len(q) < 1:
        return out
    n = q[0]
    o = 1
    for _ in range(n):
        if len(q) < o + 10:
            break
        evt, addr_type = q[o], q[o + 1]
        a6 = q[o + 2 : o + 8]
        dl = q[o + 8]
        if len(q) < o + 10 + dl:
            break
        data = q[o + 9 : o + 9 + dl]
        rssi = struct.unpack_from("<b", q, o + 9 + dl)[0]
        rec: dict[str, Any] = {
            "type": "adv",
            "kind": "legacy",
            "event_type": evt,
            "addr_type": addr_type,
            "addr": fmt_addr(a6),
            "rssi": rssi,
            "data_len": dl,
            "data": data.hex(),
        }
        if ts is not None:
            rec["ts"] = ts
        if ts_src is not None:
            rec["ts_src"] = ts_src
        out.append(rec)
        o += 10 + dl
    return out


def parse_ext_adv(
    q: bytes, ts: float | None = None, ts_src: str | None = None
) -> list[dict[str, Any]]:
    """Parse the payload of LE Extended Advertising Report subevent 0x0D."""
    out: list[dict[str, Any]] = []
    if len(q) < 1:
        return out
    n = q[0]
    o = 1
    for _ in range(n):
        if len(q) < o + 24:
            break
        event_type = struct.unpack_from("<H", q, o)[0]
        addr_type = q[o + 2]
        a6 = q[o + 3 : o + 9]
        primary_phy = q[o + 9]
        secondary_phy = q[o + 10]
        adv_sid = q[o + 11]
        tx_power = struct.unpack_from("<b", q, o + 12)[0]
        rssi = struct.unpack_from("<b", q, o + 13)[0]
        periodic_interval = struct.unpack_from("<H", q, o + 14)[0]
        direct_addr_type = q[o + 16]
        direct_a6 = q[o + 17 : o + 23]
        dl = q[o + 23]
        if len(q) < o + 24 + dl:
            break
        data = q[o + 24 : o + 24 + dl]
        rec: dict[str, Any] = {
            "type": "adv",
            "kind": "ext",
            "event_type": event_type,
            "addr_type": addr_type,
            "addr": fmt_addr(a6),
            "primary_phy": primary_phy,
            "secondary_phy": secondary_phy,
            "adv_sid": adv_sid,
            "tx_power": tx_power,
            "rssi": rssi,
            "periodic_adv_interval": periodic_interval,
            "direct_addr_type": direct_addr_type,
            "direct_addr": fmt_addr(direct_a6),
            "data_len": dl,
            "data": data.hex(),
        }
        if ts is not None:
            rec["ts"] = ts
        if ts_src is not None:
            rec["ts_src"] = ts_src
        out.append(rec)
        o += 24 + dl
    return out


def parse_monitor_packet(
    data: bytes, ts: float | None = None, ts_src: str | None = None
) -> list[dict[str, Any]]:
    """Parse one HCI monitor packet into JSON-records (empty if not relevant/truncated).

    Header: little-endian u16 opcode, u16 index, u16 payload length.
    opcode 2 = HCI command, opcode 3 = HCI event (LE meta events carry adverts).
    """
    records: list[dict[str, Any]] = []
    if len(data) < 6:
        return records
    try:
        op, _index, ln = struct.unpack_from("<HHH", data)
        p = data[6 : 6 + ln] if ln else data[6:]
    except struct.error:
        return records
    if op == 2 and len(p) >= 3:  # HCI command
        cop, plen = struct.unpack_from("<HB", p)
        prm = p[3 : 3 + plen]
        rec = decode_command(cop, prm, ts, ts_src)
        if rec is not None:
            records.append(rec)
    elif op == 3 and len(p) >= 3 and p[0] == 0x3E:  # LE meta event
        sub = p[2]
        q = p[3:]
        if sub == 0x02:
            records.extend(parse_legacy_adv(q, ts, ts_src))
        elif sub == 0x0D:
            records.extend(parse_ext_adv(q, ts, ts_src))
    return records


def parse_cmsg_timestamp(control: bytes) -> float | None:
    """Extract the kernel SCM_TIMESTAMP from recvmsg() ancillary data control bytes.

    Returns epoch seconds (timeval sec + usec/1e6) or None if no SO_TIMESTAMP
    cmsg is present. Handles multiple cmsgs and pointer-size dependent header.
    """
    o = 0
    while len(control) - o >= _CMSG_HDR_SIZE:
        try:
            clen, level, ctype = struct.unpack_from(_CMSG_HDR_FMT, control, o)
        except struct.error:
            return None
        if clen < _CMSG_HDR_SIZE or o + clen > len(control):
            return None
        if (
            level == SOL_SOCKET
            and ctype == SO_TIMESTAMP
            and clen >= _CMSG_HDR_SIZE + _TIMEVAL_SIZE
        ):
            try:
                raw_timeval = struct.unpack_from(
                    _TIMEVAL_FMT, control, o + _CMSG_HDR_SIZE
                )
            except struct.error:
                return None
            sec, usec = int(raw_timeval[0]), int(raw_timeval[1])
            return sec + usec / 1_000_000.0
        step = (clen + _CMSG_ALIGN - 1) & ~(_CMSG_ALIGN - 1)
        if step <= 0:
            return None
        o += step
    return None


class _Iovec(ctypes.Structure):
    _fields_ = [("iov_base", ctypes.c_void_p), ("iov_len", ctypes.c_size_t)]


class _Msghdr(ctypes.Structure):
    _fields_ = [
        ("msg_name", ctypes.c_void_p),
        ("msg_namelen", ctypes.c_uint32),
        ("msg_iov", ctypes.POINTER(_Iovec)),
        ("msg_iovlen", ctypes.c_size_t),
        ("msg_control", ctypes.c_void_p),
        ("msg_controllen", ctypes.c_size_t),
        ("msg_flags", ctypes.c_int),
    ]


def recv_with_timestamp(libc: ctypes.CDLL, fd: int) -> tuple[bytes, float | None]:
    """Read one packet with recvmsg() and return (data, kernel_timestamp_or_None)."""
    buf = ctypes.create_string_buffer(4096)
    ctrl = ctypes.create_string_buffer(256)
    iov = _Iovec(ctypes.cast(buf, ctypes.c_void_p), len(buf))
    msg = _Msghdr()
    msg.msg_iov = ctypes.pointer(iov)
    msg.msg_iovlen = 1
    msg.msg_control = ctypes.cast(ctrl, ctypes.c_void_p)
    msg.msg_controllen = len(ctrl)
    n = libc.recvmsg(fd, ctypes.byref(msg), 0)
    if n < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    data = buf.raw[:n]
    ts = None
    if msg.msg_controllen:
        ts = parse_cmsg_timestamp(ctrl.raw[: msg.msg_controllen])
    return data, ts


class _SockaddrHci(ctypes.Structure):
    _fields_ = [
        ("family", ctypes.c_ushort),
        ("dev", ctypes.c_ushort),
        ("channel", ctypes.c_ushort),
    ]


# Classic BPF / socket filter constants (linux/filter.h).
SO_ATTACH_FILTER = 26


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
    true also accepts every opcode-2 command packet. Returns 0 to drop and
    0xFFFF to accept the whole packet.
    """
    bpf_ld_b_abs = 0x30  # BPF_LD | BPF_B | BPF_ABS
    bpf_ja = 0x05  # BPF_JMP | BPF_JA
    bpf_jeq_k = 0x15  # BPF_JMP | BPF_JEQ | BPF_K
    bpf_ret_k = 0x06  # BPF_RET | BPF_K

    def insn(code: int, k: int, jt: int = 0, jf: int = 0) -> tuple[int, int, int, int]:
        return (code, jt, jf, k)

    def address_le(addr: str) -> bytes:
        parts = addr.split(":")
        if len(parts) != 6 or any(len(part) != 2 for part in parts):
            raise ValueError(f"invalid Bluetooth address: {addr!r}")
        try:
            raw = bytes(int(part, 16) for part in parts)
        except ValueError as err:
            raise ValueError(f"invalid Bluetooth address: {addr!r}") from err
        return raw[::-1]

    wanted = [address_le(address) for address in addresses]
    drop = insn(bpf_ret_k, 0)
    accept = insn(bpf_ret_k, 0xFFFF)
    prog: list[tuple[int, int, int, int]] = [
        insn(bpf_ld_b_abs, 0),  # 0: A = monitor opcode low byte
        insn(bpf_jeq_k, 3, jt=0, jf=1),  # 1: event? -> 2, else -> 3
        insn(bpf_ja, 6),  # 2: jump to event section (index 9)
        insn(bpf_jeq_k, 2, jt=1, jf=0),  # 3: command? -> 5, else -> 4
        drop,  # 4: drop other monitor opcodes
        insn(bpf_ld_b_abs, 1),  # 5: A = monitor opcode high byte
        insn(bpf_jeq_k, 0, jt=0, jf=1),  # 6: LE16 high byte 0? -> 7, else -> 8
        accept if include_commands else drop,  # 7: accept/drop commands
        drop,  # 8: drop opcode high byte != 0
        insn(bpf_ld_b_abs, 1),  # 9: event path: opcode high byte
        insn(bpf_jeq_k, 0, jt=1, jf=0),  # 10: == 0? -> 12, else -> 11
        drop,  # 11
        insn(bpf_ld_b_abs, 6),  # 12: event code
        insn(bpf_jeq_k, 0x3E, jt=1, jf=0),  # 13: LE meta? -> 15, else -> 14
        drop,  # 14
        insn(bpf_ld_b_abs, 8),  # 15: LE meta subevent
        insn(bpf_jeq_k, 0x02, jt=0, jf=1),  # 16: legacy adv? -> 17, else -> 18
        insn(bpf_ja, 0),  # 17: patched to legacy block
        insn(bpf_jeq_k, 0x0D, jt=0, jf=1),  # 18: extended adv? -> 19, else -> 20
        insn(bpf_ja, 0),  # 19: patched to extended block
        drop,  # 20
    ]

    def append_report_match(addr_offset: int) -> None:
        # num_reports at byte 9 must be non-zero.
        prog.append(insn(bpf_ld_b_abs, 9))
        prog.append(insn(bpf_jeq_k, 0, jt=0, jf=1))
        prog.append(drop)
        for address in wanted:
            base = len(prog)
            # 6 byte loads + 6 JEQs + 1 accept RET = 13 instructions per address.
            for i in range(6):
                prog.append(insn(bpf_ld_b_abs, addr_offset + i))
                jeq_index = len(prog)
                # On mismatch skip the rest of this block (and its RET) to
                # the next address block: base + 13 is the block end.
                jf = base + 13 - (jeq_index + 1)
                prog.append(insn(bpf_jeq_k, address[i], jt=0, jf=jf))
            prog.append(accept)

    legacy_start = len(prog)
    prog[17] = insn(bpf_ja, legacy_start - 18)
    append_report_match(12)  # legacy: [12..17] is the first report address
    ext_start = len(prog)
    prog[19] = insn(bpf_ja, ext_start - 20)
    append_report_match(13)  # extended: [13..18] is the first report address
    prog.append(drop)
    return prog


def attach_filter(fd: int, program: list[tuple[int, int, int, int]]) -> None:
    """Attach a classic BPF program to ``fd`` via SO_ATTACH_FILTER."""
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
            SOL_SOCKET,
            SO_ATTACH_FILTER,
            ctypes.byref(sock_fprog),
            ctypes.sizeof(sock_fprog),
        )
        < 0
    ):
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def open_monitor_socket() -> int:
    """Open and bind a read-only HCI monitor socket. Raises OSError on failure."""
    libc = ctypes.CDLL(None, use_errno=True)
    # SOCK_RAW | SOCK_CLOEXEC (3 | 02000000 on Linux)
    fd: int = libc.socket(AF_BLUETOOTH, 3 | 0o2000000, BTPROTO_HCI)
    if fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    sa = _SockaddrHci(AF_BLUETOOTH, HCI_DEV_NONE, HCI_CHANNEL_MONITOR)
    if libc.bind(fd, ctypes.byref(sa), ctypes.sizeof(sa)) < 0:
        err = ctypes.get_errno()
        os.close(fd)
        raise OSError(err, os.strerror(err))
    # Ask the kernel to attach SCM_TIMESTAMP to each recvmsg(); non-fatal if refused.
    on = ctypes.c_int(1)
    libc.setsockopt(fd, SOL_SOCKET, SO_TIMESTAMP, ctypes.byref(on), ctypes.sizeof(on))
    return fd


def _ts_str(t: float) -> str:
    return time.strftime("%H:%M:%S", time.localtime(t)) + f".{int(t * 1000) % 1000:03d}"


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser.

    Returns:
        Configured argument parser.
    """
    p = argparse.ArgumentParser(
        description="Log LE advertising reports and scan commands as JSON Lines "
        "from the Linux HCI monitor socket (read-only, stdlib only)."
    )
    p.add_argument(
        "duration_pos",
        nargs="?",
        type=float,
        help="seconds to capture (legacy positional)",
    )
    p.add_argument("--duration", type=float, help="seconds to capture")
    p.add_argument(
        "addr_pos", nargs="?", help="optional single address filter (legacy positional)"
    )
    p.add_argument(
        "--addr",
        action="append",
        default=[],
        help="address filter, repeatable (AA:BB:CC:DD:EE:FF)",
    )
    p.add_argument("--out", help="write JSON Lines to this file (default: stdout)")
    p.add_argument(
        "--stat-interval",
        type=float,
        default=60.0,
        help="progress interval in seconds (stderr)",
    )
    p.add_argument(
        "--no-bpf",
        action="store_true",
        help="do not attach the kernel BPF filter (read all packets, filter in user space)",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    """Run the HCI monitor capture and write JSON Lines records.

    Args:
        argv: Command-line arguments; defaults to ``sys.argv[1:]``.

    Returns:
        Process exit code.
    """
    args = build_parser().parse_args(argv)
    dur = args.duration if args.duration is not None else args.duration_pos
    if dur is None:
        print(
            "error: duration is required (positional seconds or --duration)",
            file=sys.stderr,
        )
        return 2
    addrs = {a.upper() for a in args.addr}
    if args.addr_pos:
        addrs.add(args.addr_pos.upper())

    try:
        fd = open_monitor_socket()
    except OSError as exc:
        print(f"socket/bind failed: {exc}", file=sys.stderr)
        return 1

    kernel_filter = False
    if addrs and not args.no_bpf:
        try:
            attach_filter(fd, build_adv_filter(sorted(addrs), include_commands=True))
            kernel_filter = True
        except (OSError, ValueError) as exc:
            print(
                f"warning: BPF filter not attached ({exc}); reading all packets",
                file=sys.stderr,
            )

    with ExitStack() as stack:
        out_fh = (
            stack.enter_context(Path(args.out).open("w", encoding="utf-8"))
            if args.out
            else sys.stdout
        )
        status = sys.stderr
        libc = ctypes.CDLL(None, use_errno=True)

        def emit(rec: dict[str, Any]) -> None:
            out_fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
            out_fh.flush()

        end = time.time() + dur
        total_all = 0
        total_logged = 0
        last_stat = time.time()
        watching = ", ".join(sorted(addrs)) if addrs else "all addresses"
        print(
            f"{_ts_str(time.time())} monitor started for {dur}s, watching {watching} "
            f"(kernel filter: {'on' if kernel_filter else 'off'})",
            file=status,
            flush=True,
        )
        adv_stat_label = (
            "adv/min from all devices passing kernel filter"
            if kernel_filter
            else "adv/min from all devices"
        )
        try:
            while time.time() < end:
                remaining = max(0.0, min(1.0, end - time.time()))
                r, _, _ = select.select([fd], [], [], remaining)
                if time.time() - last_stat > args.stat_interval:
                    print(
                        f"{_ts_str(time.time())} stat: {total_all} {adv_stat_label}, "
                        f"{total_logged} logged",
                        file=status,
                        flush=True,
                    )
                    total_all = 0
                    total_logged = 0
                    last_stat = time.time()
                if not r:
                    continue
                try:
                    d, kernel_ts = recv_with_timestamp(libc, fd)
                except OSError:
                    break
                if not d:
                    continue
                if kernel_ts is not None:
                    ts, ts_src = kernel_ts, "kernel"
                else:
                    ts, ts_src = time.time(), "recv"
                for rec in parse_monitor_packet(d, ts, ts_src):
                    if rec["type"] == "adv":
                        total_all += 1
                        if addrs and rec["addr"].upper() not in addrs:
                            continue
                    emit(rec)
                    total_logged += 1
        finally:
            os.close(fd)
            print(f"{_ts_str(time.time())} monitor finished", file=status, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
