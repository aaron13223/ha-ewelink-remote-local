"""Tests for custom_components.ewelink_remote_local.decode (plain pytest, no HA)."""

from __future__ import annotations

import dataclasses
import importlib.util
import json
from pathlib import Path
import random
import sys

import pytest

from custom_components.ewelink_remote_local.decode import (
    MODELS,
    Deduper,
    R5Packet,
    decode,
)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

# Load tests/ewelink_remote_local/packets.py directly (independent of any conftest/__init__).
_spec = importlib.util.spec_from_file_location("r5_packets", HERE / "packets.py")
assert _spec is not None and _spec.loader is not None
packets = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(packets)

# Reference decoder from tools/, imported via sys.path as required.
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
import r5decode  # noqa: E402

FIXTURES_PATH = HERE / "fixtures.json"
with FIXTURES_PATH.open(encoding="utf-8") as fh:
    FIXTURES: list[dict] = json.load(fh)

PACKET_FIELDS = {f.name for f in dataclasses.fields(R5Packet)}


def _fixture_ids(cases: list[dict]) -> list[str]:
    return [c["name"] for c in cases]


def _pkt(
    remote_id="70369702",
    button=1,
    action=0,
    count=1,
    *,
    cmd=0,
    rand=0x5A,
    tail=b"\x00\x00",
    version=1,
    seq="000000",
):
    raw = packets.make_r5_raw(
        remote_id=remote_id,
        button=button,
        action=action,
        count=count,
        version=version,
        cmd=cmd,
        seq=seq,
        rand=rand,
        tail=tail,
    )
    p = decode(raw)
    assert isinstance(p, R5Packet)
    return p


# ---------------------------------------------------------------------------
# Contract shape
# ---------------------------------------------------------------------------


def test_module_contract_shape():
    assert MODELS == {6: "R5"}
    assert [f.name for f in dataclasses.fields(R5Packet)] == [
        "model_type",
        "model",
        "version",
        "count",
        "remote_id",
        "cmd",
        "button",
        "action",
        "seq",
        "rand",
    ]
    assert R5Packet.__dataclass_params__.frozen is True
    assert hasattr(R5Packet, "__slots__")
    p = _pkt()
    with pytest.raises(dataclasses.FrozenInstanceError):
        p.button = 2  # type: ignore[misc]
    with pytest.raises(AttributeError):
        p.extra = 1  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def test_fixture_file_is_synthetic_labeled_list():
    assert isinstance(FIXTURES, list) and FIXTURES
    names = [c["name"] for c in FIXTURES]
    assert len(names) == len(set(names))
    for case in FIXTURES:
        assert set(case) == {"name", "source", "raw_hex", "expected"}
        assert case["source"] == "synthetic"
        assert isinstance(case["raw_hex"], str)
        raw = bytes.fromhex(case["raw_hex"])
        assert raw.hex() == case["raw_hex"]
        if case["expected"] is not None:
            assert set(case["expected"]) == PACKET_FIELDS


@pytest.mark.parametrize("case", FIXTURES, ids=_fixture_ids(FIXTURES))
def test_fixture_decode(case: dict):
    raw = bytes.fromhex(case["raw_hex"])
    got = decode(raw)
    expected = case["expected"]
    if expected is None:
        assert got is None
    else:
        assert isinstance(got, R5Packet)
        assert dataclasses.asdict(got) == expected
        assert got.model == MODELS[got.model_type]
        assert 1 <= got.button <= 6
        assert 0 <= got.action <= 2
        assert len(got.remote_id) == 8 and got.remote_id == got.remote_id.lower()
        int(got.remote_id, 16)
        assert len(got.seq) == 6 and got.seq == got.seq.lower()
        int(got.seq, 16)


def test_fixture_coverage_requirements():
    names = {c["name"] for c in FIXTURES}
    by_name = {c["name"]: c for c in FIXTURES}
    # single/double/long on every button
    for button in range(1, 7):
        for action_name in ("single", "double", "long"):
            case = by_name[f"button_{button}_{action_name}"]
            exp = case["expected"]
            assert exp is not None
            assert exp["button"] == button
            assert exp["action"] == {"single": 0, "double": 1, "long": 2}[action_name]
    assert "first_press_count_1" in names
    assert by_name["first_press_count_1"]["expected"]["count"] == 1

    # 18-copy duplicate burst: same (cmd, button, action, count), varying rand and tail
    burst = [by_name[f"dup_burst_copy_{i:02d}"] for i in range(1, 19)]
    burst_expected = [c["expected"] for c in burst]
    assert all(e is not None for e in burst_expected)
    assert (
        len({(e["cmd"], e["button"], e["action"], e["count"]) for e in burst_expected})
        == 1
    )
    assert len({e["rand"] for e in burst_expected}) == 18
    assert len({c["raw_hex"][-4:] for c in burst}) == 18
    assert all(c["raw_hex"][-4:] != "0000" for c in burst)

    # malformed type 146 and other rejects
    for reject_name in (
        "malformed_type_146",
        "short_empty",
        "short_1_byte",
        "short_header_only_13",
        "short_28_bytes_truncated",
        "non_r5_ibeacon_advert",
        "non_r5_generic_advert",
        "wrong_header_byte3_not_1b",
        "wrong_header_comp_id_not_ffff",
        "wrong_header_fixed_byte7_bad",
        "invalid_button_0",
        "invalid_button_7",
        "invalid_action_3",
    ):
        assert reject_name in names
        assert by_name[reject_name]["expected"] is None
    assert (
        r5decode.decode(bytes.fromhex(by_name["malformed_type_146"]["raw_hex"]))["type"]
        == 146
    )
    # minimum accepted length
    assert len(bytes.fromhex(by_name["min_length_29_no_tail"]["raw_hex"])) == 29
    assert by_name["min_length_29_no_tail"]["expected"] is not None
    # counter progression, wrap and reset
    assert by_name["fast_press_count_10"]["expected"]["count"] == 10
    assert by_name["fast_press_count_11"]["expected"]["count"] == 11
    assert by_name["counter_255"]["expected"]["count"] == 255
    assert by_name["counter_wrap_0"]["expected"]["count"] == 0
    assert by_name["counter_reset_to_1"]["expected"]["count"] == 1


# ---------------------------------------------------------------------------
# Input types, garbage, fuzz
# ---------------------------------------------------------------------------


def test_decode_accepts_bytes_like():
    valid_cases = [c for c in FIXTURES if c["expected"] is not None][:5]
    assert valid_cases
    for case in valid_cases:
        raw = bytes.fromhex(case["raw_hex"])
        expected = dataclasses.asdict(decode(raw))
        assert dataclasses.asdict(decode(bytearray(raw))) == expected
        assert dataclasses.asdict(decode(memoryview(raw))) == expected
        assert decode(bytearray(raw[:28])) is None
        assert decode(memoryview(raw[:28])) is None
    assert decode(bytearray(b"")) is None
    assert decode(memoryview(b"")) is None


def test_decode_handles_weird_inputs_without_raising():
    weird = [
        None,
        b"",
        bytearray(),
        memoryview(b""),
        "",
        "hello",
        0,
        1,
        -1,
        123456789,
        [],
        {},
        set(),
        object(),
        b"\x00" * 29,
        b"\xff" * 31,
        3.14,
        True,
    ]
    for value in weird:
        assert decode(value) is None  # type: ignore[arg-type]


def test_truncations_below_minimum_length_are_rejected():
    raw = packets.make_r5_raw(remote_id="70369702", button=1, action=0, count=1)
    for n in range(29):
        assert decode(raw[:n]) is None
    assert decode(raw[:29]) is not None
    assert decode(raw) is not None


def test_fuzz_decode_never_raises():
    rng = random.Random(0xF00D)
    # Uniform random bytes, every length 0..64.
    for length in range(65):
        for _ in range(20):
            raw = bytes(rng.randrange(256) for _ in range(length))
            pkt = decode(raw)
            assert pkt is None or isinstance(pkt, R5Packet)
    # Valid R5 header + random body, every length 0..64.
    header = packets.HEADER
    for length in range(65):
        for _ in range(20):
            body_len = max(0, length - len(header))
            raw = (header + bytes(rng.randrange(256) for _ in range(body_len)))[:length]
            pkt = decode(raw)
            assert pkt is None or isinstance(pkt, R5Packet)
    # Random single-byte mutations of a valid packet.
    base = bytearray(
        packets.make_r5_raw(remote_id="70369702", button=3, action=1, count=8)
    )
    for i in range(len(base)):
        for _ in range(4):
            mutated = bytearray(base)
            mutated[i] = rng.randrange(256)
            pkt = decode(bytes(mutated))
            assert pkt is None or isinstance(pkt, R5Packet)


# ---------------------------------------------------------------------------
# Parity with tools/r5decode.py
# ---------------------------------------------------------------------------


def test_parity_with_reference_on_random_valid_packets():
    rng = random.Random(0xC0FFEE)
    for _ in range(500):
        remote_id = bytes(rng.randrange(256) for _ in range(4)).hex()
        button = rng.randint(1, 6)
        action = rng.randint(0, 2)
        count = rng.randrange(256)
        version = rng.randrange(256)
        cmd = rng.randrange(256)
        seq = bytes(rng.randrange(256) for _ in range(3)).hex()
        rand = rng.randrange(256)
        tail = bytes(rng.randrange(256) for _ in range(2))
        raw = packets.make_r5_raw(
            remote_id=remote_id,
            button=button,
            action=action,
            count=count,
            model_type=6,
            version=version,
            cmd=cmd,
            seq=seq,
            rand=rand,
            tail=tail,
        )
        # Vary total length: 29 (header+payload only), 31 (normal), up to 35.
        variant_choice = rng.randrange(3)
        if variant_choice == 0:
            candidate = raw[:29]
        elif variant_choice == 1:
            candidate = raw
        else:
            candidate = raw + bytes(
                rng.randrange(256) for _ in range(rng.randint(1, 4))
            )

        ref = r5decode.decode(candidate)
        assert ref is not None
        pkt = decode(candidate)
        assert pkt is not None
        got = dataclasses.asdict(pkt)
        assert got == {
            "model_type": ref["type"],
            "model": r5decode.MODELS[ref["type"]],
            "version": ref["version"],
            "count": ref["count"],
            "remote_id": ref["addr"],
            "cmd": ref["cmd"],
            "button": ref["button"],
            "action": ref["action"],
            "seq": ref["seq"],
            "rand": ref["rand"],
        }
        # And the reference agrees with the generator inputs.
        assert got["model_type"] == 6
        assert got["model"] == "R5"
        assert got["version"] == version
        assert got["count"] == count
        assert got["remote_id"] == remote_id
        assert got["cmd"] == cmd
        assert got["button"] == button
        assert got["action"] == action
        assert got["seq"] == seq
        assert got["rand"] == rand


def test_reference_accepts_semantically_invalid_packets_but_decode_rejects_them():
    rng = random.Random(0xBAD5EED)
    for _ in range(150):
        kind = rng.choice(("model", "button", "action"))
        kwargs = {
            "remote_id": "70369702",
            "button": rng.randint(1, 6),
            "action": rng.randint(0, 2),
            "count": rng.randrange(256),
            "rand": rng.randrange(256),
        }
        if kind == "model":
            kwargs["model_type"] = rng.choice([0, 1, 2, 5, 7, 146, 255])
        elif kind == "button":
            kwargs["button"] = rng.choice([0, 7, 8, 12, 255])
        else:
            kwargs["action"] = rng.randint(3, 255)
        raw = packets.make_r5_raw(**kwargs)
        ref = r5decode.decode(raw)
        assert ref is not None  # reference only checks the header
        assert decode(raw) is None


# ---------------------------------------------------------------------------
# Deduper
# ---------------------------------------------------------------------------


def _burst_packets() -> list[tuple[R5Packet, str]]:
    burst = [c for c in FIXTURES if c["name"].startswith("dup_burst_copy_")]
    burst.sort(key=lambda c: c["name"])
    assert len(burst) == 18
    out = []
    for case in burst:
        pkt = decode(bytes.fromhex(case["raw_hex"]))
        assert pkt is not None
        out.append((pkt, case["raw_hex"]))
    return out


def test_deduper_drops_18_copy_burst_to_one():
    items = _burst_packets()
    assert len({p.rand for p, _ in items}) == 18  # different rand
    assert len({raw[-4:] for _, raw in items}) == 18  # different tail
    d = Deduper()
    results = [d.is_new(p) for p, _ in items]
    assert results == [True] + [False] * 17
    assert sum(results) == 1


def test_deduper_new_count_passes_and_old_count_returns_as_new():
    d = Deduper()
    assert d.is_new(_pkt(count=10)) is True
    assert d.is_new(_pkt(count=11)) is True
    assert d.is_new(_pkt(count=10)) is True  # differs from last seen (11)
    assert d.is_new(_pkt(count=10)) is False


def test_deduper_same_count_different_button_action_or_cmd_passes():
    d = Deduper()
    assert d.is_new(_pkt(button=1, count=5)) is True
    assert d.is_new(_pkt(button=2, count=5)) is True
    assert d.is_new(_pkt(button=2, count=5)) is False

    d = Deduper()
    assert d.is_new(_pkt(action=0, count=5)) is True
    assert d.is_new(_pkt(action=1, count=5)) is True
    assert d.is_new(_pkt(action=1, count=5)) is False

    d = Deduper()
    assert d.is_new(_pkt(cmd=0, count=5)) is True
    assert d.is_new(_pkt(cmd=1, count=5)) is True
    assert d.is_new(_pkt(cmd=1, count=5)) is False


def test_deduper_two_remotes_are_independent():
    d = Deduper()
    a = _pkt(remote_id="70369702", count=5)
    b = _pkt(remote_id="deadbeef", count=5)
    assert d.is_new(a) is True
    assert d.is_new(b) is True
    assert d.is_new(a) is False
    assert d.is_new(b) is False
    assert d.is_new(_pkt(remote_id="deadbeef", count=6)) is True
    assert d.is_new(a) is False  # last tuple for a still (0, 1, 0, 5)


def test_deduper_counter_wrap_255_to_0_passes():
    d = Deduper()
    assert d.is_new(_pkt(count=255)) is True
    assert d.is_new(_pkt(count=0)) is True
    assert d.is_new(_pkt(count=0)) is False
    assert d.is_new(_pkt(count=255)) is True


def test_deduper_counter_reset_to_1_passes():
    d = Deduper()
    assert d.is_new(_pkt(count=50)) is True
    assert d.is_new(_pkt(count=1)) is True
    assert d.is_new(_pkt(count=1)) is False


def test_deduper_same_press_interleaved_from_two_sources_fires_once():
    d = Deduper()
    other = _pkt(remote_id="deadbeef", button=4, action=2, count=9, rand=0x11)
    # 18 copies of the same press alternating between two BLE sources (different
    # rand/tail, same decoded fields), interleaved with another remote's press.
    results = []
    for i in range(18):
        copy = _pkt(
            remote_id="70369702",
            button=2,
            action=2,
            count=9,
            rand=(0x20 if i % 2 == 0 else 0x80) + i % 7,
            tail=bytes([i, 0xFF - i]),
        )
        results.append(d.is_new(copy))
        if i == 4:
            results.append(d.is_new(other))
            results.append(
                d.is_new(
                    _pkt(remote_id="deadbeef", button=4, action=2, count=9, rand=0x99)
                )
            )
    assert results.count(True) == 2  # once for 70369702, once for deadbeef
    assert results[0] is True
    assert all(r is False for r in results[1:5])
    assert results[5] is True
    assert results[6] is False
    assert all(r is False for r in results[7:])


def test_deduper_forget_resets_only_that_remote():
    d = Deduper()
    p = _pkt(remote_id="70369702", count=5)
    q = _pkt(remote_id="deadbeef", count=5)
    assert d.is_new(p) is True
    assert d.is_new(q) is True
    assert d.is_new(p) is False
    d.forget("70369702")
    assert "70369702" not in d.snapshot()
    assert "deadbeef" in d.snapshot()
    assert d.is_new(p) is True
    assert d.is_new(p) is False
    assert d.is_new(q) is False
    d.forget("unknown-id")  # no-op
    assert d.is_new(p) is False


def test_deduper_snapshot_shape_and_is_a_copy():
    d = Deduper()
    assert d.snapshot() == {}
    p = _pkt(remote_id="70369702", button=3, action=1, count=42, cmd=7)
    assert d.is_new(p) is True
    snap = d.snapshot()
    assert isinstance(snap, dict)
    assert snap == {"70369702": (7, 3, 1, 42)}
    for key, value in snap.items():
        assert isinstance(key, str)
        assert isinstance(value, tuple) and len(value) == 4
        assert all(isinstance(v, int) for v in value)

    q = _pkt(remote_id="deadbeef", button=6, action=2, count=0, cmd=1)
    assert d.is_new(q) is True
    assert d.is_new(p) is False  # duplicate keeps the same recorded tuple
    snap = d.snapshot()
    assert snap == {"70369702": (7, 3, 1, 42), "deadbeef": (1, 6, 2, 0)}

    snap["70369702"] = (0, 0, 0, 0)
    snap["bogus"] = (1, 1, 1, 1)
    assert d.snapshot() == {"70369702": (7, 3, 1, 42), "deadbeef": (1, 6, 2, 0)}
    assert d.is_new(p) is False
