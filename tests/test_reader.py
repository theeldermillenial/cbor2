from __future__ import annotations

import math
import struct
from binascii import unhexlify
from typing import Any

import pytest
from hypothesis import given

from cbor2 import (
    CBORDecodeEOF,
    CBORDecodeError,
    CBORSimpleValue,
    CBORToken,
    CBORTokenReader,
    dumps,
    loads,
    undefined,
)

from .hypothesis_strategies import compound_types_strategy


def tokens(payload: str, **kwargs: Any) -> list[CBORToken]:
    return list(CBORTokenReader(unhexlify(payload), **kwargs))


def summary(token: CBORToken) -> tuple[Any, ...]:
    return (
        token.major_type,
        token.subtype,
        token.argument,
        token.value,
        token.start,
        token.end,
        token.head_length,
        token.indefinite,
        token.preferred,
    )


@pytest.mark.parametrize(
    "payload, expected",
    [
        pytest.param("00", (0, 0, 0, 0, 0, 1, 1, False, True), id="uint0"),
        pytest.param("17", (0, 23, 23, 23, 0, 1, 1, False, True), id="uint23"),
        pytest.param("1818", (0, 24, 24, 24, 0, 2, 2, False, True), id="uint24"),
        pytest.param("1801", (0, 24, 1, 1, 0, 2, 2, False, False), id="uint1_wide"),
        pytest.param("190100", (0, 25, 256, 256, 0, 3, 3, False, True), id="uint256"),
        pytest.param("1900ff", (0, 25, 255, 255, 0, 3, 3, False, False), id="uint255_wide"),
        pytest.param("1a00010000", (0, 26, 65536, 65536, 0, 5, 5, False, True), id="uint65536"),
        pytest.param(
            "1b0000000100000000",
            (0, 27, 2**32, 2**32, 0, 9, 9, False, True),
            id="uint2_32",
        ),
        pytest.param(
            "1b00000000ffffffff",
            (0, 27, 2**32 - 1, 2**32 - 1, 0, 9, 9, False, False),
            id="uint2_32_minus_1_wide",
        ),
        pytest.param(
            "1bffffffffffffffff",
            (0, 27, 2**64 - 1, 2**64 - 1, 0, 9, 9, False, True),
            id="uint_max",
        ),
        pytest.param("20", (1, 0, 0, -1, 0, 1, 1, False, True), id="nint"),
        pytest.param(
            "3bffffffffffffffff",
            (1, 27, 2**64 - 1, -(2**64), 0, 9, 9, False, True),
            id="nint_min",
        ),
        pytest.param("43010203", (2, 3, 3, b"\x01\x02\x03", 0, 4, 1, False, True), id="bytes"),
        pytest.param(
            "5803010203", (2, 24, 3, b"\x01\x02\x03", 0, 5, 2, False, False), id="bytes_wide"
        ),
        pytest.param("6449455446", (3, 4, 4, "IETF", 0, 5, 1, False, True), id="text"),
        pytest.param("83", (4, 3, 3, None, 0, 1, 1, False, True), id="array"),
        pytest.param("9f", (4, 31, None, None, 0, 1, 1, True, True), id="array_indef"),
        pytest.param("a1", (5, 1, 1, None, 0, 1, 1, False, True), id="map"),
        pytest.param("bf", (5, 31, None, None, 0, 1, 1, True, True), id="map_indef"),
        pytest.param("5f", (2, 31, None, None, 0, 1, 1, True, True), id="bytes_indef"),
        pytest.param("7f", (3, 31, None, None, 0, 1, 1, True, True), id="text_indef"),
        pytest.param("c2", (6, 2, 2, None, 0, 1, 1, False, True), id="tag2"),
        pytest.param("d802", (6, 24, 2, None, 0, 2, 2, False, False), id="tag2_wide"),
        pytest.param("f4", (7, 20, 20, False, 0, 1, 1, False, True), id="false"),
        pytest.param("f5", (7, 21, 21, True, 0, 1, 1, False, True), id="true"),
        pytest.param("f6", (7, 22, 22, None, 0, 1, 1, False, True), id="null"),
        pytest.param("f7", (7, 23, 23, undefined, 0, 1, 1, False, True), id="undefined"),
        pytest.param("ff", (7, 31, None, None, 0, 1, 1, False, True), id="break"),
        pytest.param("f93c00", (7, 25, 0x3C00, 1.0, 0, 3, 3, False, True), id="half"),
        pytest.param(
            "fa47c35000", (7, 26, 0x47C35000, 100000.0, 0, 5, 5, False, True), id="single"
        ),
        pytest.param(
            "fa3f800000", (7, 26, 0x3F800000, 1.0, 0, 5, 5, False, False), id="single_reducible"
        ),
        pytest.param(
            "fb3ff199999999999a",
            (7, 27, 0x3FF199999999999A, 1.1, 0, 9, 9, False, True),
            id="double",
        ),
        pytest.param(
            "fb3ff0000000000000",
            (7, 27, 0x3FF0000000000000, 1.0, 0, 9, 9, False, False),
            id="double_reducible",
        ),
    ],
)
def test_token(payload: str, expected: tuple[Any, ...]) -> None:
    reader = CBORTokenReader(unhexlify(payload))
    token = reader.read_token()
    assert summary(token) == expected
    assert reader.position == token.end
    assert reader.at_end


def test_simple_values() -> None:
    first, second = tokens("e0f820")
    assert first.value == CBORSimpleValue(0)
    assert second.value == CBORSimpleValue(32)
    assert second.argument == 32
    assert second.head_length == 2


@pytest.mark.parametrize(
    "payload, preferred",
    [
        pytest.param("f97e00", True, id="half_nan"),
        pytest.param("fa7fc00000", False, id="single_nan_reducible"),
        pytest.param("fa7fc00001", True, id="single_nan_payload"),
        pytest.param("fb7ff8000000000000", False, id="double_nan_reducible"),
        pytest.param("fa80000000", False, id="single_negative_zero"),
        pytest.param("fb8000000000000000", False, id="double_negative_zero"),
        pytest.param("fa7f800000", False, id="single_infinity"),
        pytest.param("fa33800000", False, id="single_half_subnormal"),
        pytest.param("fa33000000", True, id="single_below_half_range"),
        pytest.param("fb3e70000000000000", False, id="double_half_subnormal"),
        pytest.param("fb47efffffe0000000", False, id="double_single_max"),
        pytest.param("fb47effffff0000000", True, id="double_needs_double"),
    ],
)
def test_float_preferred(payload: str, preferred: bool) -> None:
    (token,) = tokens(payload)
    assert token.preferred is preferred
    data = unhexlify(payload)
    expected = struct.unpack(">" + {3: "e", 5: "f", 9: "d"}[len(data)], data[1:])[0]
    if math.isnan(expected):
        assert math.isnan(token.value)
    else:
        assert token.value == expected
        assert math.copysign(1, token.value) == math.copysign(1, expected)


def test_offsets_and_slicing() -> None:
    data = unhexlify("8301a2616101616282020343010203")
    reader = CBORTokenReader(data)
    assert [(t.start, t.end) for t in reader] == [
        (0, 1),
        (1, 2),
        (2, 3),
        (3, 5),
        (5, 6),
        (6, 8),
        (8, 9),
        (9, 10),
        (10, 11),
        (11, 15),
    ]
    reader.position = 2
    start, end = reader.skip_item()
    assert (start, end) == (2, 11)
    assert loads(data[start:end]) == {"a": 1, "b": [2, 3]}


def test_eof_empty() -> None:
    reader = CBORTokenReader(b"")
    assert reader.at_end
    assert list(reader) == []
    with pytest.raises(CBORDecodeEOF, match="premature end of data") as exc:
        reader.read_token()
    assert exc.value.offset == 0


def test_start_and_end() -> None:
    data = unhexlify("ff0102ff")
    reader = CBORTokenReader(data, 1, 3)
    assert [t.value for t in reader] == [1, 2]
    assert reader.position == 3
    with pytest.raises(StopIteration):
        next(reader)


@pytest.mark.parametrize(
    "start, end, message",
    [
        pytest.param(0, 5, r"end \(5\) is past the end of the data \(4 bytes\)", id="end"),
        pytest.param(3, 2, r"start \(3\) is past end \(2\)", id="start"),
    ],
)
def test_bad_bounds(start: int, end: int, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        CBORTokenReader(b"\x00" * 4, start, end)


def test_position_setter() -> None:
    reader = CBORTokenReader(b"\x01\x02")
    reader.position = 1
    assert reader.read_token().value == 2
    with pytest.raises(ValueError, match="past end"):
        reader.position = 3


def test_peek_does_not_advance() -> None:
    reader = CBORTokenReader(b"\x01\x02")
    assert reader.peek_token().value == 1
    assert reader.position == 0
    assert reader.read_token().value == 1
    assert reader.peek_token().value == 2


def test_buffer_input() -> None:
    reader = CBORTokenReader(memoryview(bytearray(b"\x63abc")))
    assert reader.read_token().value == "abc"
    assert reader.data == b"\x63abc"


def test_wrong_input_type() -> None:
    with pytest.raises(TypeError, match="a bytes-like object is required, not 'str'"):
        CBORTokenReader("abc")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "payload, offset",
    [
        pytest.param("18", 0, id="argument"),
        pytest.param("011900", 1, id="argument_later"),
        pytest.param("4301", 0, id="bytes_payload"),
        pytest.param("8263616263", 5, id="item_missing_in_array"),
    ],
)
def test_eof(payload: str, offset: int) -> None:
    reader = CBORTokenReader(unhexlify(payload))
    with pytest.raises(CBORDecodeEOF, match="premature end of data") as exc:
        if payload.startswith("82"):
            reader.skip_item()
        else:
            list(reader)
    assert exc.value.offset == offset


@pytest.mark.parametrize(
    "payload, offset, message",
    [
        pytest.param("1c", 0, "reserved additional information value 28", id="ai28"),
        pytest.param("011e", 1, "reserved additional information value 30", id="ai30"),
        pytest.param("1f", 0, "indefinite length is not allowed for major type 0", id="uint"),
        pytest.param("3f", 0, "indefinite length is not allowed for major type 1", id="nint"),
        pytest.param("df", 0, "indefinite length is not allowed for major type 6", id="tag"),
        pytest.param("f81f", 0, "invalid two-byte encoding of simple value 31", id="simple"),
        pytest.param("62c328", 0, "invalid UTF-8 in text string", id="utf8"),
    ],
)
def test_malformed_token(payload: str, offset: int, message: str) -> None:
    reader = CBORTokenReader(unhexlify(payload))
    with pytest.raises(CBORDecodeError, match=message) as exc:
        list(reader)
    assert exc.value.offset == offset
    assert f"(at offset {offset})" in str(exc.value)
    assert reader.position == offset


@pytest.mark.parametrize(
    "payload, offset",
    [
        pytest.param("1801", 0, id="uint"),
        pytest.param("813900ff", 1, id="nint_in_array"),
        pytest.param("5800", 0, id="bytes_length"),
        pytest.param("d80a00", 0, id="tag"),
        pytest.param("fa3f800000", 0, id="float"),
    ],
)
def test_reject_non_preferred(payload: str, offset: int) -> None:
    data = unhexlify(payload)
    loads(data)  # accepted by default
    reader = CBORTokenReader(data, allow_non_preferred=False)
    assert not reader.allow_non_preferred
    with pytest.raises(CBORDecodeError, match="non-preferred serialization") as exc:
        list(reader)
    assert exc.value.offset == offset
    with pytest.raises(CBORDecodeError, match="non-preferred serialization"):
        CBORTokenReader(data, allow_non_preferred=False).skip_item()


@pytest.mark.parametrize("payload", ["5f4101ff", "7f6161ff", "9fff", "bfff"])
def test_reject_indefinite(payload: str) -> None:
    reader = CBORTokenReader(unhexlify(payload), allow_indefinite=False)
    assert not reader.allow_indefinite
    with pytest.raises(CBORDecodeError, match="indefinite length but it has been disabled") as exc:
        reader.read_token()
    assert exc.value.offset == 0
    with pytest.raises(CBORDecodeError, match="indefinite length but it has been disabled"):
        reader.skip_item()


@pytest.mark.parametrize(
    "payload",
    [
        "00",
        "8301820203820405",
        "9f018202039f0405ffff",
        "bf61610161629f0203ffff",
        "a26161016162820203",
        "5f42010243030405ff",
        "7f657374726561646d696e67ff",
        "c249010000000000000000",
        "d9d9f7d8208201f97e00",
        "80",
        "a0",
        "5fff",
        "9f9f9fffffff",
    ],
)
def test_skip_item(payload: str) -> None:
    data = unhexlify(payload) + b"\x17"
    reader = CBORTokenReader(data)
    assert reader.skip_item() == (0, len(data) - 1)
    assert reader.read_token().value == 23


@pytest.mark.parametrize(
    "payload, offset, message",
    [
        pytest.param("ff", 0, "break code encountered where a data item was expected", id="top"),
        pytest.param("8201ff", 2, "break code encountered", id="definite_array"),
        pytest.param("c1ff", 1, "break code encountered", id="tag"),
        pytest.param("bf01ff", 2, "missing value for key in indefinite-length map", id="map"),
        pytest.param(
            "5f6161ff", 1, "invalid chunk .* in indefinite-length byte string", id="text_chunk"
        ),
        pytest.param(
            "7f5f41ffff", 1, "invalid chunk .* in indefinite-length text string", id="nested"
        ),
        pytest.param("5f01ff", 1, "invalid chunk", id="int_chunk"),
        pytest.param("8301021c", 3, "reserved additional information value 28", id="ai28"),
    ],
)
def test_skip_item_malformed(payload: str, offset: int, message: str) -> None:
    reader = CBORTokenReader(unhexlify(payload))
    with pytest.raises(CBORDecodeError, match=message) as exc:
        reader.skip_item()
    assert exc.value.offset == offset
    assert reader.position == 0


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param("8301", id="array"),
        pytest.param("9f01", id="array_indef"),
        pytest.param("a101", id="map"),
        pytest.param("c1", id="tag"),
        pytest.param("5f41", id="bytes_indef"),
        pytest.param("5f4101", id="bytes_indef_unterminated"),
    ],
)
def test_skip_item_truncated(payload: str) -> None:
    with pytest.raises(CBORDecodeEOF):
        CBORTokenReader(unhexlify(payload)).skip_item()


def test_skip_item_huge_length() -> None:
    # A claimed length far beyond the input must fail cleanly rather than allocate
    with pytest.raises(CBORDecodeEOF):
        CBORTokenReader(unhexlify("9bffffffffffffffff00")).skip_item()
    with pytest.raises(CBORDecodeEOF):
        CBORTokenReader(unhexlify("bbffffffffffffffff0000")).skip_item()
    with pytest.raises(CBORDecodeEOF):
        CBORTokenReader(unhexlify("5bffffffffffffffff00")).skip_item()


@pytest.mark.parametrize(
    "head, tail",
    [
        pytest.param(b"\x81", b"", id="array"),
        pytest.param(b"\x9f", b"\xff", id="array_indef"),
        pytest.param(b"\xa1\x00", b"", id="map"),
        pytest.param(b"\xbf\x00", b"\xff", id="map_indef"),
        pytest.param(b"\xd9\x03\xe8", b"", id="tag"),
    ],
)
def test_skip_item_deep_nesting(head: bytes, tail: bytes) -> None:
    depth = 1_000_000
    data = head * depth + b"\x00" + tail * depth
    reader = CBORTokenReader(data)
    assert reader.skip_item() == (0, len(data))


@given(compound_types_strategy)
def test_tokens_cover_input(value: Any) -> None:
    data = dumps(value)
    reader = CBORTokenReader(data)
    covered = b"".join(data[token.start : token.end] for token in reader)
    assert covered == data
    assert CBORTokenReader(data).skip_item() == (0, len(data))
    # The encoder always uses preferred serialization for heads it writes itself
    assert all(token.preferred or token.major_type == 7 for token in CBORTokenReader(data))


def test_repr() -> None:
    (token,) = tokens("1801")
    assert repr(token) == (
        "CBORToken(major_type=0, subtype=24, argument=1, value=1, start=0, end=2, "
        "head_length=2, indefinite=False, preferred=False)"
    )
    assert token.is_break is False
    assert tokens("ff")[0].is_break is True
    assert repr(CBORTokenReader(b"\x00")) == "<CBORTokenReader position=0 end=1>"
