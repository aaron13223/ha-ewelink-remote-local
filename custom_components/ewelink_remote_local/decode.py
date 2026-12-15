"""Decoder and deduplicator for eWeLink BLE remote advertisements.

The payload is obfuscated with a fixed XOR table plus one random byte per
packet; see ``docs/protocol.md`` for the byte layout. This module is stdlib-only
and has no Home Assistant imports, so it can be tested and reused on its own.
"""

from __future__ import annotations

from dataclasses import dataclass

MODELS: dict[int, str] = {6: "R5"}
"""Known ``type`` byte values mapped to model names."""

ENCODE_TABLE = bytes.fromhex("4192532AFCABCE260D1E99780022 99DE".replace(" ", ""))
"""XOR table applied to the 16 payload bytes ``raw[13:29]``."""
COMP_ID = b"\xff\xff"
"""Company ID expected at ``raw[5:7]``."""
FIXED = bytes.fromhex("EE1BC878F64A")
"""Fixed tag expected at ``raw[7:13]``."""

_MIN_LENGTH = 29
_AD_TYPE_OFFSET = 3
_AD_TYPE = 0x1B


@dataclass(frozen=True, slots=True)
class R5Packet:
    """One decoded button press advertisement.

    Attributes:
        model_type: Raw ``type`` byte (6 for the R5).
        model: Model name from `MODELS`.
        version: Firmware/protocol version byte.
        count: Press counter; identical for all copies of one press.
        remote_id: Remote ID as 8 lowercase hex chars; stable per remote.
        cmd: Command byte.
        button: Button number, 1 (top left) to 6 (bottom right).
        action: 0 single press, 1 double press, 2 long press.
        seq: Sequence bytes as 6 lowercase hex chars.
        rand: Per-packet random byte used in the obfuscation.
    """

    model_type: int
    model: str
    version: int
    count: int
    remote_id: str
    cmd: int
    button: int
    action: int
    seq: str
    rand: int


def decode(raw: bytes | bytearray | memoryview | None) -> R5Packet | None:
    """Decode one raw BLE advertisement.

    Args:
        raw: The complete advertisement bytes as received from the controller.

    Returns:
        The decoded packet, or ``None`` if ``raw`` is not a valid advertisement
        from a supported eWeLink remote. Never raises.
    """
    try:
        if isinstance(raw, (bytearray, memoryview)):
            data = bytes(raw)
        elif isinstance(raw, bytes):
            data = raw
        else:
            return None
        if (
            len(data) < _MIN_LENGTH
            or data[_AD_TYPE_OFFSET] != _AD_TYPE
            or data[5:7] != COMP_ID
            or data[7:13] != FIXED
        ):
            return None
        x = bytes(a ^ b for a, b in zip(data[13:29], ENCODE_TABLE, strict=True))
        rand = x[15]
        y = x[:7] + bytes(b ^ rand for b in x[7:15])
        model = MODELS.get(y[0])
        if model is None:
            return None
        button = y[9] + 1
        action = y[10]
        if not 1 <= button <= 6 or not 0 <= action <= 2:
            return None
        return R5Packet(
            model_type=y[0],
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
    except Exception:  # noqa: BLE001 - contract: decode() never raises
        return None


class Deduper:
    """Drop repeated copies of the same press.

    A remote sends each press 10-18 times, and the same copy may also arrive
    through more than one input (Bluetooth callback, HCI monitor, several
    adapters). Copies share ``(cmd, button, action, count)``, so only the last
    such tuple per remote needs to be remembered.
    """

    def __init__(self) -> None:
        """Initialize an empty deduplicator."""
        self._last: dict[str, tuple[int, int, int, int]] = {}

    def is_new(self, packet: R5Packet) -> bool:
        """Record ``packet`` and report whether it starts a new press.

        Args:
            packet: A decoded packet from any input source.

        Returns:
            ``True`` if the packet differs from the last one seen for the same
            remote, ``False`` if it is a repeat.
        """
        key = (packet.cmd, packet.button, packet.action, packet.count)
        previous = self._last.get(packet.remote_id)
        self._last[packet.remote_id] = key
        return key != previous

    def forget(self, remote_id: str) -> None:
        """Drop the remembered state for ``remote_id``."""
        self._last.pop(remote_id, None)

    def snapshot(self) -> dict[str, tuple[int, int, int, int]]:
        """Return a copy of the per-remote state, for diagnostics."""
        return dict(self._last)
