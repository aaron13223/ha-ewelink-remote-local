"""Pure-Python decoder and deduplicator for SONOFF R5 eWeLink-Remote BLE adverts.

Packet format: see docs/protocol.md. Stdlib only; no Home Assistant imports.
"""
from __future__ import annotations

from dataclasses import dataclass

MODELS: dict[int, str] = {6: "R5"}

# 16-byte payload obfuscation table from tools/r5decode.py.
ENCODE_TABLE = bytes.fromhex("4192532AFCABCE260D1E99780022 99DE".replace(" ", ""))
COMP_ID = b"\xff\xff"                  # raw[5:7]
FIXED = bytes.fromhex("EE1BC878F64A")  # raw[7:13]


@dataclass(frozen=True, slots=True)
class R5Packet:
    model_type: int
    model: str
    version: int
    count: int
    remote_id: str  # 8 lowercase hex chars
    cmd: int
    button: int     # 1..6
    action: int     # 0 single, 1 double, 2 long
    seq: str
    rand: int


def decode(raw: bytes | None) -> R5Packet | None:
    """Decode one raw BLE advertisement. Returns None for anything else; never raises."""
    try:
        if raw is None:
            return None
        if isinstance(raw, (bytearray, memoryview)):
            data = bytes(raw)
        elif isinstance(raw, bytes):
            data = raw
        else:
            return None
        if len(data) < 29 or data[3] != 0x1B or data[5:7] != COMP_ID or data[7:13] != FIXED:
            return None
        x = bytes(a ^ b for a, b in zip(data[13:29], ENCODE_TABLE, strict=True))
        rand = x[15]
        y = x[:7] + bytes(b ^ rand for b in x[7:15])
        model_type = y[0]
        model = MODELS.get(model_type)
        if model is None:
            return None
        button = y[9] + 1
        action = y[10]
        if not 1 <= button <= 6 or not 0 <= action <= 2:
            return None
        return R5Packet(
            model_type=model_type,
            model=model,
            version=y[1],
            count=y[2],
            remote_id=y[3:7].hex(),
            cmd=y[8],
            button=button,
            action=action,
            seq=y[11:14].hex(),
            rand=rand,
        )
    except Exception:
        return None


class Deduper:
    """Drop repeated copies of the same press, per remote, independent of BLE source."""

    def __init__(self) -> None:
        self._last: dict[str, tuple[int, int, int, int]] = {}

    def is_new(self, packet: R5Packet) -> bool:
        key = (packet.cmd, packet.button, packet.action, packet.count)
        previous = self._last.get(packet.remote_id)
        self._last[packet.remote_id] = key
        return key != previous

    def forget(self, remote_id: str) -> None:
        self._last.pop(remote_id, None)

    def snapshot(self) -> dict[str, tuple[int, int, int, int]]:
        return dict(self._last)
