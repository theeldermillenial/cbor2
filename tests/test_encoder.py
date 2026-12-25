import json
import os
import platform
import re
import subprocess
import sys
import textwrap
from binascii import unhexlify
from collections import OrderedDict
from collections.abc import Mapping, Sequence, Set
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from email.mime.text import MIMEText
from fractions import Fraction
from io import BytesIO
from ipaddress import (
    IPv4Address,
    IPv4Interface,
    IPv4Network,
    IPv6Address,
    IPv6Interface,
    IPv6Network,
)
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from _pytest.fixtures import FixtureRequest, SubRequest
from hypothesis import given

from cbor2 import (
    CBOREncodeError,
    CBOREncoder,
    CBOREncodeValueError,
    CBORPreEncoded,
    CBORSimpleValue,
    CBORTag,
    dump,
    dumps,
    loads,
    shareable_encoder,
    undefined,
)

from .hypothesis_strategies import compound_types_strategy

if sys.hexversion < 51314855:
    from cbor2 import frozendict


class TestFpAttribute:
    def test_none(self) -> None:
        with pytest.raises(ValueError, match=r"fp must be a writable file-like object"):
            CBOREncoder(None)  # type: ignore[arg-type]

    def test_not_writable(self, tmp_path: Path) -> None:
        # Test for fp not being writable
        path = tmp_path.joinpath("foo.cbor")
        path.touch()
        with (
            pytest.raises(ValueError, match=r"fp must be a writable file-like object"),
            path.open("rb") as fp,
        ):
            CBOREncoder(fp)

    def test_delete(self) -> None:
        decoder = CBOREncoder(BytesIO())
        with pytest.raises(AttributeError):
            del decoder.fp


def test_default_attr() -> None:
    with BytesIO() as stream:
        encoder = CBOREncoder(stream)
        assert encoder.default is None
        with pytest.raises(TypeError):
            encoder.default = 1  # type: ignore[assignment]
        with pytest.raises(AttributeError):
            del encoder.default


def test_timezone_attr() -> None:
    with BytesIO() as stream:
        encoder = CBOREncoder(stream)
        assert encoder.timezone is None
        with pytest.raises(TypeError):
            encoder.timezone = 1  # type: ignore[assignment]
        with pytest.raises(AttributeError):
            del encoder.timezone


def test_write() -> None:
    with BytesIO() as stream:
        encoder = CBOREncoder(stream)
        encoder.write(b"foo")
        assert stream.getvalue() == b"foo"
        with pytest.raises(TypeError):
            encoder.write(1)  # type: ignore[arg-type]


def test_encode_length() -> None:
    fp = BytesIO()
    encoder = CBOREncoder(fp)

    def reset_encoder() -> None:
        nonlocal fp, encoder
        fp = BytesIO()
        encoder = CBOREncoder(fp)

    encoder.encode_length(0, 1)
    assert fp.getvalue() == b"\x01"

    # Array of size 2
    reset_encoder()
    encoder.encode_length(4, 2)
    assert fp.getvalue() == b"\x82"

    # Array of indefinite size
    reset_encoder()
    encoder.encode_length(4, None)
    assert fp.getvalue() == b"\x9f"

    # Map of size 0
    reset_encoder()
    encoder.encode_length(5, 0)
    assert fp.getvalue() == b"\xa0"

    # Map of indefinite size
    reset_encoder()
    encoder.encode_length(5, None)
    assert fp.getvalue() == b"\xbf"

    # Indefinite container break
    reset_encoder()
    encoder.encode_break()
    assert fp.getvalue() == b"\xff"


def test_canonical_attr() -> None:
    # Another test purely for coverage in the C variant
    with BytesIO() as stream:
        enc = CBOREncoder(stream)
        assert not enc.canonical
        enc = CBOREncoder(stream, canonical=True)
        assert enc.canonical


@pytest.mark.parametrize(
    "value, expected",
    [
        (0, "00"),
        (1, "01"),
        (10, "0a"),
        (23, "17"),
        (24, "1818"),
        (100, "1864"),
        (1000, "1903e8"),
        (1000000, "1a000f4240"),
        (1000000000000, "1b000000e8d4a51000"),
        (18446744073709551615, "1bffffffffffffffff"),
        (18446744073709551616, "c249010000000000000000"),
        (-18446744073709551616, "3bffffffffffffffff"),
        (-18446744073709551617, "c349010000000000000000"),
        (-1, "20"),
        (-10, "29"),
        (-100, "3863"),
        (-1000, "3903e7"),
    ],
)
def test_integer(value: int, expected: str) -> None:
    assert dumps(value) == unhexlify(expected)


@pytest.mark.parametrize(
    "value, expected",
    [
        (1.1, "fb3ff199999999999a"),
        (1.0e300, "fb7e37e43c8800759c"),
        (-4.1, "fbc010666666666666"),
        (float("inf"), "f97c00"),
        (float("nan"), "f97e00"),
        (float("-inf"), "f9fc00"),
    ],
)
def test_float(value: float, expected: str) -> None:
    assert dumps(value) == unhexlify(expected)


@pytest.mark.parametrize(
    "value, expected",
    [
        (b"", "40"),
        (b"\x01\x02\x03\x04", "4401020304"),
    ],
)
def test_bytestring(value: bytes, expected: str) -> None:
    assert dumps(value) == unhexlify(expected)


def test_bytearray() -> None:
    expected = unhexlify("4401020304")
    assert dumps(bytearray(b"\x01\x02\x03\x04")) == expected


@pytest.mark.parametrize(
    "value, expected",
    [
        ("", "60"),
        ("a", "6161"),
        ("IETF", "6449455446"),
        ('"\\', "62225c"),
        ("\u00fc", "62c3bc"),
        ("\u6c34", "63e6b0b4"),
    ],
)
def test_string(value: str, expected: str) -> None:
    assert dumps(value) == unhexlify(expected)


@pytest.fixture(
    params=[
        pytest.param((False, "f4"), id="false"),
        pytest.param((True, "f5"), id="true"),
        pytest.param((None, "f6"), id="null"),
        pytest.param((undefined, "f7"), id="undefined"),
    ]
)
def special_values(request: FixtureRequest) -> tuple[object, str]:
    value, expected = request.param
    if value == "undefined":
        value = undefined

    return value, expected


def test_special(special_values: tuple[object, str]) -> None:
    value, expected = special_values
    assert dumps(value) == unhexlify(expected)


@pytest.fixture(params=[(0, "e0"), (2, "e2"), (23, "f7"), (32, "f820")])
def simple_values(request: SubRequest) -> tuple[CBORSimpleValue, str]:
    value, expected = request.param
    return CBORSimpleValue(value), expected


def test_simple_value(simple_values: tuple[CBORSimpleValue, str]) -> None:
    value, expected = simple_values
    assert dumps(value) == unhexlify(expected)


def test_simple_val_as_key() -> None:
    payload = {CBORSimpleValue(99): 1}
    result = dumps(payload)
    assert result == unhexlify("A1F86301")


#
# Tests for extension tags
#


@pytest.mark.parametrize(
    "value, as_timestamp, expected",
    [
        pytest.param(
            datetime(2013, 3, 21, 20, 4, 0, tzinfo=timezone.utc),
            False,
            "c074323031332d30332d32315432303a30343a30305a",
            id="datetime/utc",
        ),
        pytest.param(
            datetime(2013, 3, 21, 20, 4, 0, 380841, tzinfo=timezone.utc),
            False,
            "c0781b323031332d30332d32315432303a30343a30302e3338303834315a",
            id="datetime+micro/utc",
        ),
        pytest.param(
            datetime(2013, 3, 21, 22, 4, 0, tzinfo=timezone(timedelta(hours=2))),
            False,
            "c07819323031332d30332d32315432323a30343a30302b30323a3030",
            id="datetime/eet",
        ),
        pytest.param(
            datetime(2013, 3, 21, 20, 4, 0),
            False,
            "c074323031332d30332d32315432303a30343a30305a",
            id="naive",
        ),
        pytest.param(
            datetime(2013, 3, 21, 20, 4, 0, tzinfo=timezone.utc),
            True,
            "c11a514b67b0",
            id="timestamp/utc",
        ),
        pytest.param(
            datetime(2013, 3, 21, 20, 4, 0, 123456, tzinfo=timezone.utc),
            True,
            "c1fb41d452d9ec07e6b4",
            id="timestamp+micro/utc",
        ),
        pytest.param(
            datetime(2013, 3, 21, 22, 4, 0, tzinfo=timezone(timedelta(hours=2))),
            True,
            "c11a514b67b0",
            id="timestamp/eet",
        ),
        pytest.param(
            datetime(1969, 12, 31, 0, 0, 0, tzinfo=timezone.utc),
            True,
            "c13a0001517f",
            id="timestamp/pre-epoch",
        ),
        pytest.param(
            datetime(2200, 1, 1, 0, 0, 0, tzinfo=timezone.utc),
            True,
            "c11b00000001b09e1900",
            id="timestamp/post-2106",
        ),
    ],
)
def test_datetime(value: datetime, as_timestamp: bool, expected: str) -> None:
    assert dumps(value, datetime_as_timestamp=as_timestamp, timezone=timezone.utc) == unhexlify(
        expected
    )


@pytest.mark.parametrize(
    "value, as_timestamp, expected",
    [
        pytest.param(
            date(2013, 3, 21),
            False,
            "d903ec6a323031332d30332d3231",
            id="date/string",
        ),
        pytest.param(
            date(2018, 12, 31),
            True,
            "d8641945e8",
            id="date/timestamp",
        ),
    ],
)
def test_date(value: date, as_timestamp: bool, expected: str) -> None:
    assert dumps(value, datetime_as_timestamp=as_timestamp) == unhexlify(expected)


def test_date_as_datetime() -> None:
    expected = unhexlify("c074323031332d30332d32315430303a30303a30305a")
    assert dumps(date(2013, 3, 21), timezone=timezone.utc, date_as_datetime=True) == expected


def test_naive_datetime() -> None:
    """Test that naive datetimes are gracefully rejected when no timezone has been set."""
    with pytest.raises(
        CBOREncodeError,
        match=r"naive datetime encountered and no default timezone has been set",
    ):
        dumps(datetime(2013, 3, 21))


@pytest.mark.parametrize(
    "value, expected",
    [
        pytest.param(Decimal("14.123"), "c4822219372b", id="normal"),
        pytest.param(Decimal("-14.123"), "C4822239372A", id="negative"),
        pytest.param(Decimal("NaN"), "f97e00", id="nan"),
        pytest.param(Decimal("Infinity"), "f97c00", id="inf"),
        pytest.param(Decimal("-Infinity"), "f9fc00", id="neginf"),
    ],
)
def test_decimal(value: Decimal, expected: str) -> None:
    assert dumps(value) == unhexlify(expected)


@pytest.mark.parametrize(
    "value, expected",
    [
        (3.1 + 2.1j, "d9a7f882fb4008cccccccccccdfb4000cccccccccccd"),
        (1.0e300j, "d9a7f882fb0000000000000000fb7e37e43c8800759c"),
        (0.0j, "d9a7f882fb0000000000000000fb0000000000000000"),
        (complex(float("inf"), float("inf")), "d9a7f882f97c00f97c00"),
        (complex(float("inf"), 0.0), "d9a7f882f97c00fb0000000000000000"),
        (complex(float("nan"), float("inf")), "d9a7f882f97e00f97c00"),
    ],
)
def test_complex(value: complex, expected: str) -> None:
    assert dumps(value) == unhexlify(expected)


def test_rational() -> None:
    assert dumps(Fraction(2, 5)) == unhexlify("d81e820205")


def test_regex() -> None:
    expected = unhexlify("d8236d68656c6c6f2028776f726c6429")
    assert dumps(re.compile("hello (world)")) == expected


def test_regex_bytes_pattern() -> None:
    expected = unhexlify("d8234d68656c6c6f2028776f726c6429")
    encoded = dumps(re.compile(rb"hello (world)"))
    assert encoded == expected
    assert loads(encoded) == re.compile(rb"hello (world)")


def test_mime() -> None:
    expected = unhexlify(
        "d824787b436f6e74656e742d547970653a20746578742f706c61696e3b20636861727365743d2269736f2d38"
        "3835392d3135220a4d494d452d56657273696f6e3a20312e300a436f6e74656e742d5472616e736665722d456"
        "e636f64696e673a2071756f7465642d7072696e7461626c650a0a48656c6c6f203d413475726f"
    )
    message = MIMEText("Hello \u20acuro", "plain", "iso-8859-15")
    assert dumps(message) == expected


def test_uuid() -> None:
    expected = unhexlify("d825505eaffac8b51e480581277fdcc7842faf")
    assert dumps(UUID(hex="5eaffac8b51e480581277fdcc7842faf")) == expected


@pytest.mark.parametrize(
    "value, expected",
    [
        pytest.param(IPv4Address("192.0.2.1"), "d83444c0000201", id="ipv4addr"),
        pytest.param(IPv4Network("192.0.2.0/24"), "d83482181843c00002", id="ipv4net"),
        pytest.param(IPv4Interface("192.0.2.1/24"), "d8348244c00002011818", id="ipv4if"),
        pytest.param(
            IPv6Address("2001:0db8:1234:deed:beef:cafe:face:feed"),
            "d8365020010db81234deedbeefcafefacefeed",
            id="ipv6addr",
        ),
        pytest.param(
            IPv6Network("2001:db8:1234::/48"),
            "d8368218304620010db81234",
            id="ipv6net",
        ),
        pytest.param(
            IPv6Interface("fe80::202:2ff:ffff:fe03:303%eth0/64"),
            "d8368350fe8000000000020202fffffffe03030318404465746830",
            id="ipv6if",
        ),
    ],
)
def test_ipaddress(value: object, expected: str) -> None:
    assert dumps(value) == unhexlify(expected)


def test_custom_tag() -> None:
    expected = unhexlify("d917706548656c6c6f")
    assert dumps(CBORTag(6000, "Hello")) == expected


def test_cyclic_array() -> None:
    """Test that an array that contains itself can be serialized with value sharing enabled."""
    expected = unhexlify("d81c81d81c81d81d00")
    a: list[list[Any]] = [[]]
    a[0].append(a)
    assert dumps(a, value_sharing=True) == expected


def test_cyclic_array_nosharing() -> None:
    """Test that serializing a cyclic structure w/o value sharing will blow up gracefully."""
    a: list[list[Any]] = []
    a.append(a)
    with pytest.raises(CBOREncodeValueError, match=r"cyclic data structure detected"):
        dumps(a)


def test_cyclic_map() -> None:
    """Test that a dict that contains itself can be serialized with value sharing enabled."""
    expected = unhexlify("d81ca100d81d00")
    a: dict[int, dict[int, Any]] = {}
    a[0] = a
    assert dumps(a, value_sharing=True) == expected


def test_cyclic_map_nosharing() -> None:
    """Test that serializing a cyclic structure w/o value sharing will fail gracefully."""
    a: dict[int, dict[int, Any]] = {}
    a[0] = a
    with pytest.raises(CBOREncodeValueError, match=r"cyclic data structure detected"):
        dumps(a)


def test_cyclic_tag() -> None:
    """Test that a self-referential tag (constructible by the decoder via tags 28 and 29) can be
    re-encoded with value sharing, reproducing the original stream."""
    expected = unhexlify("d81cd9ff00d81d00")
    obj = loads(expected)
    assert dumps(obj, value_sharing=True) == expected


def test_cyclic_tag_nosharing() -> None:
    """Test that encoding a self-referential tag w/o value sharing fails gracefully instead of
    crashing the interpreter."""
    obj = loads(unhexlify("d81cd9ff00d81d00"))
    with pytest.raises(CBOREncodeValueError, match=r"cyclic data structure detected"):
        dumps(obj)


def test_deeply_nested_tags() -> None:
    """Test that encoding tags nested deeper than the maximum depth raises an error instead of
    overflowing the C stack (GHSA-ffh5-vwcq-7ccw).

    Upstream 6.3.0 caps nested ``encode()`` calls at 400. This fork encodes tags from an explicit
    stack instead, so 401 nested tags encode, and the nesting is bounded by ``max_depth``.
    """
    obj: Any = None
    for _ in range(401):
        obj = CBORTag(6000, obj)

    assert dumps(obj) == unhexlify("d91770" * 401 + "f6")
    with pytest.raises(
        CBOREncodeValueError, match=r"maximum container nesting depth \(400\) exceeded"
    ):
        dumps(obj, max_depth=400)


def test_self_referential_tag_in_containers() -> None:
    """Test that a self-referential tag nested in an array and a map is detected as a cycle
    without value sharing and written as a shared reference with it (GHSA-ffh5-vwcq-7ccw)."""
    tag = loads(unhexlify("d81cd9ff00d81d00"))
    assert tag.value is tag
    with pytest.raises(CBOREncodeValueError, match=r"cyclic data structure detected"):
        dumps([{"a": tag}])

    encoded = dumps([tag], value_sharing=True)
    assert encoded == unhexlify("d81c81d81cd9ff00d81d01")
    decoded = loads(encoded)
    assert decoded[0].value is decoded[0]


def test_same_tag_twice_not_cyclic() -> None:
    """Test that the same CBORTag object can appear twice outside of a cycle."""
    tag = CBORTag(6000, [1])
    assert dumps([tag, tag]) == unhexlify("82d917708101d9177081" + "01")


@pytest.mark.skipif(
    sys.implementation.name == "pypy" and "CI" in os.environ,
    reason="stack overflow on CI's coverage-instrumented PyPy build",
)
def test_maximum_nested_tags() -> None:
    """Test that the deepest tag nesting the decoder accepts can also be encoded."""
    expected = unhexlify("d9ff00" * 400 + "00")
    assert dumps(loads(expected)) == expected


@pytest.mark.parametrize(
    "value_sharing, expected",
    [
        pytest.param(False, "828080", id="nosharing"),
        pytest.param(True, "d81c82d81c80d81d01", id="sharing"),
    ],
)
def test_not_cyclic_same_object(value_sharing: bool, expected: str) -> None:
    """Test that the same shareable object can be included twice if not in a cyclic structure."""
    a: list[Any] = []
    b = [a, a]
    assert dumps(b, value_sharing=value_sharing) == unhexlify(expected)


def test_unsupported_type() -> None:
    with pytest.raises(CBOREncodeError, match=r"cannot encode type <class 'function'>"):
        dumps(lambda: None)


def test_default() -> None:
    class DummyType:
        def __init__(self, state: object):
            self.state = state

    def default_encoder(encoder: CBOREncoder, value: Any) -> None:
        encoder.encode(value.state)

    expected = unhexlify("820305")
    obj = DummyType([3, 5])
    serialized = dumps(obj, default=default_encoder)
    assert serialized == expected


def test_default_cyclic() -> None:
    class DummyType:
        def __init__(self, value: object = None):
            self.value = value

    @shareable_encoder
    def default_encoder(encoder: CBOREncoder, value: Any) -> None:
        state = encoder.encode_to_bytes(value.value)
        encoder.encode(CBORTag(3000, state))

    # Tags are now registered as shareable too, so each encoded tag gains a tag 28 marker
    expected = unhexlify("d81cd81cd90bb84bd81cd81cd90bb843d81d00")
    obj = DummyType()
    obj2 = DummyType(obj)
    obj.value = obj2
    serialized = dumps(obj, value_sharing=True, default=default_encoder)
    assert serialized == expected


def test_encode_to_bytes_string_referencing() -> None:
    """
    Strings encoded via encode_to_bytes() from a default hook must not be added to
    the outer string reference namespace: a reference to such a string would then
    fail to resolve, resolve to a wrong value, or shift the indices of the outer
    namespace.
    """

    class DummyType:
        def __init__(self, value: object = None):
            self.value = value

    def default_encoder(encoder: CBOREncoder, value: Any) -> None:
        if isinstance(value, DummyType):
            state = encoder.encode_to_bytes(value.value)
            encoder.encode(CBORTag(3000, state))

    obj = {"x": DummyType(["aaaa"]), "y": "aaaa"}
    serialized = dumps(obj, string_referencing=True, default=default_encoder)
    result = loads(serialized)
    assert result["y"] == "aaaa"
    assert result["x"] == CBORTag(3000, dumps(["aaaa"], string_referencing=True))


def test_encode_to_bytes_standalone_string_references() -> None:
    """
    The bytes returned by encode_to_bytes() must form a standalone CBOR item, so
    any string references within them must resolve against a namespace contained
    in those bytes, not the outer one.
    """

    class DummyType:
        def __init__(self, value: object = None):
            self.value = value

    def default_encoder(encoder: CBOREncoder, value: Any) -> None:
        if isinstance(value, DummyType):
            state = encoder.encode_to_bytes(value.value)
            encoder.encode(CBORTag(3000, state))

    obj = [DummyType(["aaaa"]), DummyType(["aaaa"])]
    serialized = dumps(obj, string_referencing=True, default=default_encoder)
    result = loads(serialized)
    assert result[0] == result[1]
    assert loads(result[1].value) == ["aaaa"]


def test_encode_to_bytes_top_level_string_referencing() -> None:
    """
    A top-level call to encode_to_bytes() with string referencing enabled keeps
    producing a self-contained string reference namespace.
    """
    encoder = CBOREncoder(BytesIO(), string_referencing=True)
    state = encoder.encode_to_bytes(["aaaa", "aaaa"])
    assert state == dumps(["aaaa", "aaaa"], string_referencing=True)
    assert loads(state) == ["aaaa", "aaaa"]


def test_dump_to_file(tmp_path: Path) -> None:
    path = tmp_path / "testdata.cbor"
    with path.open("wb") as fp:
        dump([1, 10], fp)

    assert path.read_bytes() == b"\x82\x01\x0a"


@pytest.mark.parametrize(
    "value, expected",
    [
        pytest.param({}, "a0", id="empty"),
        pytest.param(
            OrderedDict([(b"a", b""), (b"b", b"")]), "A2416140416240", id="bytes in order"
        ),
        pytest.param(
            OrderedDict([(b"b", b""), (b"a", b"")]), "A2416140416240", id="bytes out of order"
        ),
        pytest.param(OrderedDict([("a", ""), ("b", "")]), "a2616160616260", id="text in order"),
        pytest.param(
            OrderedDict([("b", ""), ("a", "")]), "a2616160616260", id="text out of order"
        ),
        pytest.param(
            OrderedDict([(b"00001", ""), (b"002", "")]),
            "A2433030326045303030303160",
            id="byte length",
        ),
        pytest.param(OrderedDict([(255, 0), (2, 0)]), "a2020018ff00", id="integer keys"),
        pytest.param(frozendict([(b"a", b""), (b"b", b"")]), "A2416140416240", id="frozendict"),
    ],
)
def test_ordered_map(value: object, expected: str) -> None:
    assert dumps(value, canonical=True) == unhexlify(expected)


@pytest.mark.parametrize(
    "value, expected",
    [
        pytest.param(3.5, "F94300", id="float 16"),
        pytest.param(100000.0, "FA47C35000", id="float 32"),
        pytest.param(3.8, "FB400E666666666666", id="float 64"),
        pytest.param(float("inf"), "f97c00", id="inf"),
        pytest.param(float("nan"), "f97e00", id="nan"),
        pytest.param(float("-inf"), "f9fc00", id="-inf"),
        pytest.param(
            float.fromhex("0x1.0p-24"),
            "f90001",
            id="float 16 minimum positive subnormal",
        ),
        pytest.param(
            float.fromhex("0x1.4p-24"),
            "fa33a00000",
            id="mantissa o/f to 32",
        ),
        pytest.param(
            float.fromhex("0x1.ff8p-63"),
            "fa207fc000",
            id="exponent o/f to 32",
        ),
        pytest.param(1e300, "fb7e37e43c8800759c", id="oversize float"),
    ],
)
def test_minimal_floats(value: float, expected: str) -> None:
    assert dumps(value, canonical=True) == unhexlify(expected)


def test_tuple_key() -> None:
    assert dumps({(2, 1): ""}) == unhexlify("a182020160")


def test_dict_key() -> None:
    assert dumps({frozendict({2: 1}): ""}) == unhexlify("a1a1020160")


@pytest.mark.parametrize(
    "frozen",
    [
        pytest.param(False, id="set"),
        pytest.param(True, id="frozenset"),
    ],
)
def test_set(frozen: bool) -> None:
    value: Set[str] = {"a", "b", "c"}
    if frozen:
        value = frozenset(value)

    serialized = dumps(value)
    assert len(serialized) == 10
    assert serialized.startswith(unhexlify("d9010283"))


@pytest.mark.parametrize(
    "frozen",
    [
        pytest.param(False, id="set"),
        pytest.param(True, id="frozenset"),
    ],
)
def test_canonical_set(frozen: bool) -> None:
    value: Set[str] = {"y", "x", "aa", "a"}
    if frozen:
        value = frozenset(value)

    serialized = dumps(value, canonical=True)
    assert serialized == unhexlify("d9010284616161786179626161")


@pytest.mark.parametrize(
    "value, expected",
    [
        pytest.param(
            {"y": frozenset({5}), (1, 2): "x"},
            "d81ca26179d90102d81c8105d81c8201026178",
            id="map",
        ),
        pytest.param(
            frozenset({(1, 2), (3, 4)}),
            "d90102d81c82d81c820102d81c820304",
            id="set",
        ),
    ],
)
def test_canonical_value_sharing_container_keys(value: object, expected: str) -> None:
    # The throwaway encoding used to sort the keys must not register them as shared values, or
    # the actual encoding emits references to shareables that were never written to the stream
    encoded = dumps(value, canonical=True, value_sharing=True)
    assert encoded == unhexlify(expected)
    assert loads(encoded) == value


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("", id="empty string"),
        pytest.param("a", id="short string"),
        pytest.param("abcde", id="long string"),
        pytest.param(b"\x01\x02\x03\x04", id="bytestring"),
        pytest.param(["a", "bb", "a", "bb"], id="array of short strings"),
        pytest.param(["a", "bb", "ccc", "dddd", "a", "bb"], id="no repeated long strings"),
        pytest.param(
            {"a": "m", "bb": "nn", "e": "m", "ff": "nn"}, id="dict with short keys and strings"
        ),
        pytest.param(
            {"a": "m", "bb": "nn", "ccc": "ooo", "dddd": "pppp", "e": "m", "ff": "nn"},
            id="dict with no repeated long strings",
        ),
    ],
)
def test_encode_stringrefs_unchanged(value: object) -> None:
    expected = dumps(value)
    if isinstance(value, (list, dict)):
        expected = b"\xd9\x01\x00" + expected

    assert dumps(value, string_referencing=True) == expected


def test_encode_stringrefs_array() -> None:
    value = ["aaaa", "aaaa", "bbbb", "aaaa", "bbbb"]
    equivalent = [
        "aaaa",
        CBORTag(25, 0),
        "bbbb",
        CBORTag(25, 0),
        CBORTag(25, 1),
    ]
    assert dumps(value, string_referencing=True) == b"\xd9\x01\x00" + dumps(equivalent)


def test_encode_stringrefs_dict() -> None:
    value = {"aaaa": "mmmm", "bbbb": "bbbb", "cccc": "aaaa", "mmmm": "aaaa"}
    expected = unhexlify(
        "d90100a46461616161646d6d6d6d6462626262d819026463636363d81900d81901d81900"
    )
    assert dumps(value, string_referencing=True, canonical=True) == expected


def test_encode_stringrefs_datetime() -> None:
    value = [datetime(2026, 1, 19, tzinfo=timezone.utc), "abc", "abc"]
    expected = unhexlify("D9010083C074323032362D30312D31395430303A30303A30305A63616263D81901")
    assert dumps(value, string_referencing=True) == expected


def test_encode_stringrefs_non_ascii() -> None:
    # "€€" is 2 code points but 6 UTF-8 bytes; the reference threshold is measured in
    # encoded bytes, so it must be registered (index 0) just like the decoder counts it
    value = ["€€", "abc", "abc"]
    encoded = dumps(value, string_referencing=True)
    expected = unhexlify("d901008366e282ace282ac63616263d81901")
    assert encoded == expected
    assert loads(encoded) == value


def test_encode_stringrefs_bytearray() -> None:
    # A bytearray goes on the wire as a plain byte string, so the decoder registers it in
    # the namespace and the encoder has to occupy the same index (0 here)
    value = [bytearray(b"abcd"), "efgh", "efgh"]
    encoded = dumps(value, string_referencing=True)
    expected = unhexlify("d901008344616263646465666768d81901")
    assert encoded == expected
    assert loads(encoded) == [b"abcd", "efgh", "efgh"]


def test_encode_stringrefs_repeated_bytearray() -> None:
    value = [bytearray(b"abcd"), bytearray(b"abcd"), b"abcd"]
    encoded = dumps(value, string_referencing=True)
    expected = unhexlify("d90100834461626364d81900d81900")
    assert encoded == expected
    assert loads(encoded) == [b"abcd", b"abcd", b"abcd"]


def test_encode_stringrefs_nested_namespace_matches_spec_example() -> None:
    # The worked nested example published in the stringref spec
    # (http://cbor.schmorp.de/stringref), with its documented decoding.
    #
    #   d90100 85   256([
    #   63616161      "aaa",
    #   d81900        25(0),          -> "aaa"
    #   d90100 83     256([
    #   63626262        "bbb",
    #   63616161        "aaa",
    #   d81901          25(1)         -> "aaa"
    #                 ]),
    #   d90100 82     256([
    #   63636363        "ccc",
    #   d81900          25(0)         -> "ccc"
    #                 ]),
    #   d81900        25(0)           -> "aaa"
    #               ])
    SPEC_NESTED_EXAMPLE = unhexlify(
        "d901008563616161d81900d90100836362626263616161d81901d901008263636363d81900d81900"
    )
    SPEC_NESTED_DECODED = ["aaa", "aaa", ["bbb", "aaa", "aaa"], ["ccc", "ccc"], "aaa"]

    # Inside the first inner namespace "aaa" is index 1, not index 0 as it is outside.
    value = [
        "aaa",
        "aaa",
        CBORTag(256, ["bbb", "aaa", "aaa"]),
        CBORTag(256, ["ccc", "ccc"]),
        "aaa",
    ]
    encoded = dumps(value, string_referencing=True)
    assert encoded == SPEC_NESTED_EXAMPLE
    assert loads(encoded) == SPEC_NESTED_DECODED


def test_encode_stringrefs_nested_namespace_restores_outer() -> None:
    # The nested namespace must not consume an outer index, so "aaaa" is still outer index 0.
    value = [CBORTag(256, ["aaaa"]), "aaaa", "aaaa"]
    encoded = dumps(value, string_referencing=True)
    assert loads(encoded) == [["aaaa"], "aaaa", "aaaa"]


@pytest.mark.parametrize(
    "tag",
    [
        pytest.param(-1, id="too small"),
        pytest.param(2**64, id="too large"),
        pytest.param("f", id="wrong type"),
    ],
)
def test_invalid_tag(tag: object) -> None:
    with pytest.raises(TypeError):
        dumps(CBORTag(tag, "value"))  # type: ignore[arg-type]


def test_largest_tag() -> None:
    expected = unhexlify("dbffffffffffffffff6176")
    assert dumps(CBORTag(2**64 - 1, "v")) == expected


@given(compound_types_strategy)
def test_invariant_encode_decode(val: object) -> None:
    """
    Tests that an encode and decode is invariant (the value is the same after
    undergoing an encode and decode)
    """
    assert loads(dumps(val)) == val


def test_indefinite_containers() -> None:
    expected = b"\x82\x00\x01"
    assert dumps([0, 1]) == expected

    expected = b"\x9f\x00\x01\xff"
    assert dumps([0, 1], indefinite_containers=True) == expected
    assert dumps([0, 1], indefinite_containers=True, canonical=True) == expected

    expected = b"\xa0"
    assert dumps({}) == expected

    expected = b"\xbf\xff"
    assert dumps({}, indefinite_containers=True) == expected
    assert dumps({}, indefinite_containers=True, canonical=True) == expected


class TestEncoderReuse:
    """
    Tests for correct behavior when reusing CBOREncoder instances.
    """

    def test_encoder_reuse_resets_shared_containers(self) -> None:
        """
        Shared container tracking should be scoped to a single encode operation,
        not persist across multiple encodes on the same encoder instance.
        """
        fp = BytesIO()
        encoder = CBOREncoder(fp, value_sharing=True)
        shared_obj = ["hello"]

        # First encode: object is tracked in shared containers
        encoder.encode([shared_obj, shared_obj])

        # Second encode on new fp: should produce valid standalone CBOR
        # (not a sharedref pointing to stale first-encode data)
        encoder.fp = fp = BytesIO()
        encoder.encode(shared_obj)
        second_output = fp.getvalue()

        # The second output must be decodable on its own
        result = loads(second_output)
        assert result == ["hello"]

    def test_encoder_reuse_after_failed_encode(self) -> None:
        """
        A failed encode must not leave the encoder mid-operation: the next encode should
        flush its output and start with clean shared container tracking.
        """
        fp = BytesIO()
        encoder = CBOREncoder(fp, value_sharing=True)
        shared_obj = ["hello"]
        with pytest.raises(CBOREncodeError):
            encoder.encode([shared_obj, object()])

        encoder.encode(shared_obj)
        assert fp.getvalue() == dumps(shared_obj, value_sharing=True)

    def test_encode_to_bytes_resets_shared_containers(self) -> None:
        """
        encode_to_bytes should also reset shared container tracking between calls.
        """
        fp = BytesIO()
        encoder = CBOREncoder(fp, value_sharing=True)
        shared_obj = ["hello"]

        # First encode
        result_bytes = encoder.encode_to_bytes([shared_obj, shared_obj])
        assert result_bytes == unhexlify("d81c82d81c816568656c6c6fd81d01")

        # Second encode should produce valid standalone CBOR
        result_bytes = encoder.encode_to_bytes(shared_obj)
        result = loads(result_bytes)
        assert result == ["hello"]

    def test_encoder_hook_does_not_reset_state(self) -> None:
        """
        When a custom encoder hook calls encode(), the shared container
        tracking should be preserved (not reset mid-operation).
        """

        class Custom:
            def __init__(self, value: object):
                self.value = value

        def custom_encoder(encoder: CBOREncoder, obj: Any) -> None:
            # Hook encodes the wrapped value
            encoder.encode(obj.value)

        # Encode a Custom wrapping a list
        data = dumps(Custom(["a", "b"]), default=custom_encoder)

        # Verify the output decodes correctly
        result = loads(data)
        assert result == ["a", "b"]

        # Test nested Custom objects - hook should work recursively
        data2 = dumps(Custom(Custom(["x"])), default=custom_encoder)
        result2 = loads(data2)
        assert result2 == ["x"]


class TestPreEncoded:
    def test_splice(self) -> None:
        # The non-preferred encoding 0x1801 of the integer 1 is kept as is
        value = [CBORPreEncoded(b"\x18\x01"), {"k": CBORPreEncoded(unhexlify("9f01ff"))}]
        assert dumps(value) == unhexlify("821801a1616b9f01ff")

    def test_top_level(self) -> None:
        assert dumps(CBORPreEncoded(b"\xf6")) == b"\xf6"

    def test_dump_to_file(self) -> None:
        fp = BytesIO()
        dump([CBORPreEncoded(b"\x00" * 5000)], fp)
        assert fp.getvalue() == unhexlify("81") + b"\x00" * 5000

    def test_tag_content(self) -> None:
        assert dumps(CBORTag(24, CBORPreEncoded(b"\x01"))) == unhexlify("d81801")

    def test_canonical_map_key(self) -> None:
        # Keys are sorted by their encoded bytes, pre-encoded keys included
        value = {CBORPreEncoded(b"\x18\x01"): "wide", 2: "two"}
        assert dumps(value, canonical=True) == unhexlify("a2026374776f18016477696465")

    def test_bytes_like(self) -> None:
        pre_encoded = CBORPreEncoded(memoryview(bytearray(b"\x01")))
        assert pre_encoded.data == b"\x01"
        assert bytes(pre_encoded) == b"\x01"

    def test_type_error(self) -> None:
        with pytest.raises(TypeError, match="a bytes-like object is required, not 'str'"):
            CBORPreEncoded("01")  # type: ignore[arg-type]

    def test_equality_and_hash(self) -> None:
        assert CBORPreEncoded(b"\x01") == CBORPreEncoded(b"\x01")
        assert CBORPreEncoded(b"\x01") != CBORPreEncoded(b"\x02")
        assert CBORPreEncoded(b"\x01") != b"\x01"
        assert hash(CBORPreEncoded(b"\x01")) == hash(b"\x01")
        assert repr(CBORPreEncoded(b"\x01")) == "CBORPreEncoded(b'\\x01')"

    def test_encoders_override(self) -> None:
        def encode_as_null(encoder: CBOREncoder, value: CBORPreEncoded) -> None:
            encoder.encode(None)

        assert dumps(CBORPreEncoded(b"\x01"), encoders={CBORPreEncoded: encode_as_null}) == b"\xf6"


# Runs in a subprocess, so that a native stack overflow cannot take the test run down with it.
# The value is encoded in a thread with an 8 MB stack: the recursive encoder used to overflow
# such a stack at a few thousand levels (as a swallowed RecursionError or an interpreter abort).
DEEP_NESTING_SCRIPT = textwrap.dedent(
    """
    import json, sys, threading
    from collections.abc import Mapping, Sequence
    from cbor2 import CBORTag, dumps, loads

    kind, depth, options = sys.argv[1], int(sys.argv[2]), json.loads(sys.argv[3])

    def build():
        value = "leaf"
        for _ in range(depth):
            if kind == "array":
                value = [value]
            elif kind == "map":
                value = {"k": value}
            elif kind == "tag":
                value = CBORTag(1000, value)
            elif kind == "frozenset":
                value = frozenset({value})
            else:
                value = [1, {"k": CBORTag(1000, (value, "leaf"))}]
        return value

    def same(a, b):
        # Iterative structural comparison (== would recurse)
        stack = [(a, b)]
        while stack:
            a, b = stack.pop()
            if isinstance(a, CBORTag):
                if not isinstance(b, CBORTag) or a.tag != b.tag:
                    return False
                stack.append((a.value, b.value))
            elif isinstance(a, Mapping):
                if not isinstance(b, Mapping) or list(a) != list(b):
                    return False
                stack.extend((a[key], b[key]) for key in a)
            elif isinstance(a, (Sequence, frozenset)) and not isinstance(a, str):
                if type(b) not in (list, tuple, set, frozenset) or len(a) != len(b):
                    return False
                stack.extend(zip(a, b))
            elif a != b:
                return False
        return True

    def run():
        value = build()
        try:
            encoded = dumps(value, **options)
        except BaseException as exc:
            print(f"{type(exc).__name__}: {exc}", flush=True)
            return
        decoded = loads(encoded, max_depth=4 * depth + 10)
        print("round trip ok" if same(value, decoded) else "round trip MISMATCH", flush=True)

    threading.stack_size(8 * 1024 * 1024)
    thread = threading.Thread(target=run)
    thread.start()
    thread.join()
    """
)


# The deep nesting checks run in a subprocess with its own thread stack size
needs_subprocess = pytest.mark.skipif(
    sys.platform == "emscripten", reason="Subprocesses are unavailable on Emscripten"
)
# Pyodide's WebAssembly call stack is far smaller than a native thread stack
deep_python_containers = pytest.mark.skipif(
    sys.platform == "emscripten",
    reason="Pyodide's WebAssembly call stack overflows while CPython frees the deeply nested "
    "Python containers this test builds",
)


def run_deep_nesting_script(kind: str, depth: int, **options: object) -> str:
    result = subprocess.run(
        [sys.executable, "-c", DEEP_NESTING_SCRIPT, kind, str(depth), json.dumps(options)],
        capture_output=True,
        check=False,
        text=True,
        timeout=600,
    )
    assert result.returncode == 0, result.stderr[-2000:]
    assert "Exception ignored" not in result.stderr, result.stderr[-2000:]
    return result.stdout.strip()


@needs_subprocess
@pytest.mark.parametrize("kind", ["array", "map", "tag", "frozenset", "mixed"])
def test_deep_nesting(kind: str) -> None:
    # Containers and tags are encoded from an explicit stack, so the nesting depth is limited
    # only by max_depth (not by the native stack), and the output decodes back to the same value
    depth = 300_000 if kind == "mixed" else 1_000_000
    assert run_deep_nesting_script(kind, depth, max_depth=4 * depth + 10) == "round trip ok"


@pytest.mark.parametrize(
    "options",
    [
        pytest.param({"canonical": True}, id="canonical"),
        pytest.param({"value_sharing": True}, id="value_sharing"),
        pytest.param({"string_referencing": True}, id="string_referencing"),
        pytest.param({"indefinite_containers": True}, id="indefinite_containers"),
    ],
)
@needs_subprocess
def test_deep_nesting_options(options: dict[str, bool]) -> None:
    assert run_deep_nesting_script("mixed", 300_000, max_depth=1_200_010, **options) == (
        "round trip ok"
    )


@needs_subprocess
@pytest.mark.skipif(
    platform.python_implementation() == "PyPy",
    reason="PyPy's C API emulation aborts on deep recursion through extension modules",
)
def test_deep_recursion_through_hook() -> None:
    # A default hook that calls encode() for the wrapped value recurses through Python; that is
    # bounded by the interpreter's recursion limit and must raise RecursionError cleanly.
    # (The thread gets 64 MB because the test suite may run against an unoptimized build, such as
    # the editable install CI measures coverage with, whose native frames are several times larger:
    # about 1,000 levels of this recursion then need more than 8 MB. An optimized build stays
    # well within 8 MB.)
    script = textwrap.dedent(
        """
        import threading
        from cbor2 import dumps

        class Wrapper:
            def __init__(self, value):
                self.value = value

        def run():
            value = None
            for _ in range(100_000):
                value = Wrapper(value)
            try:
                dumps(value, default=lambda encoder, obj: encoder.encode(obj.value))
            except RecursionError:
                print("RecursionError", flush=True)

        threading.stack_size(64 * 1024 * 1024)
        thread = threading.Thread(target=run)
        thread.start()
        thread.join()
        """
    )
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, check=False, text=True, timeout=600
    )
    assert result.returncode == 0, result.stderr[-2000:]
    assert "Exception ignored" not in result.stderr, result.stderr[-2000:]
    assert result.stdout.strip() == "RecursionError"


@deep_python_containers
def test_deep_nesting_error_restores_state() -> None:
    # A failure deep inside nested containers must unwind every level: the next item encoded
    # with the same encoder starts a fresh string reference namespace and shared value registry
    fp = BytesIO()
    encoder = CBOREncoder(fp, string_referencing=True, value_sharing=True)
    value: object = [object()]
    for _ in range(10_000):
        value = [{"key": CBORTag(1000, value)}]

    with pytest.raises(CBOREncodeError, match="cannot encode type"):
        encoder.encode(value)

    # (Output already flushed to fp before the failure stays there)
    item = ["abc", "abc", ["abc"]]
    encoder.encode(item)
    assert fp.getvalue().endswith(dumps(item, string_referencing=True, value_sharing=True))


def test_isinstance_error_propagates() -> None:
    # An error raised while checking whether a value is a mapping or a sequence used to be
    # printed as "Exception ignored" and then discarded
    class Broken:
        @property  # type: ignore[misc]
        def __class__(self) -> type:
            raise ValueError("broken __class__")

    with pytest.raises(ValueError, match="broken __class__"):
        dumps(Broken())


def test_encode_array_and_map_type_checks() -> None:
    encoder = CBOREncoder(BytesIO())
    with pytest.raises(TypeError, match="expected a sequence"):
        encoder.encode_array(1)  # type: ignore[arg-type]

    with pytest.raises(TypeError, match="expected a mapping"):
        encoder.encode_map([])  # type: ignore[arg-type]


def test_encode_container_methods() -> None:
    fp = BytesIO()
    encoder = CBOREncoder(fp)
    encoder.encode_array([1, [2]])
    encoder.encode_map({"a": [1]})
    encoder.encode_semantic(1000, [1])
    encoder.encode_set({1})
    encoder.encode_frozenset(frozenset({2}))
    assert fp.getvalue() == unhexlify("82018102a161618101d903e88101d901028101d901028102")


@needs_subprocess
def test_c_only_hook_recursion() -> None:
    # A hook that is itself a C function re-enters the encoder without any Python frame in
    # between; that must still raise RecursionError instead of overflowing the native stack.
    # (64 MB thread for the same reason as in test_deep_recursion_through_hook: an unoptimized
    # build uses several KB of native stack per level.)
    script = textwrap.dedent(
        """
        import functools, threading
        from cbor2 import CBOREncoder, dumps

        def run():
            for options in (
                {"default": CBOREncoder.encode},
                {"encoders": {object: functools.partial(CBOREncoder.encode)}},
            ):
                try:
                    dumps(object(), **options)
                except RecursionError:
                    print("RecursionError", flush=True)

        threading.stack_size(64 * 1024 * 1024)
        thread = threading.Thread(target=run)
        thread.start()
        thread.join()
        """
    )
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, check=False, text=True, timeout=600
    )
    assert result.returncode == 0, result.stderr[-2000:]
    assert result.stdout.split() == ["RecursionError"] * 2


@deep_python_containers
def test_max_depth_default() -> None:
    assert CBOREncoder(BytesIO()).max_depth == 100_000
    value: object = 0
    for _ in range(100_000):
        value = [value]

    assert len(dumps(value)) == 100_001
    with pytest.raises(
        CBOREncodeValueError, match=r"maximum container nesting depth \(100000\) exceeded"
    ):
        dumps([value])

    assert len(dumps([value], max_depth=100_001)) == 100_002


@pytest.mark.parametrize(
    "kind, levels_per_step",
    [
        pytest.param("array", 1, id="array"),
        pytest.param("map", 1, id="map"),
        pytest.param("tag", 1, id="tag"),
        pytest.param("frozenset", 2, id="frozenset"),
        pytest.param("bignum", 1, id="bignum"),
        pytest.param("uuid", 1, id="uuid"),
    ],
)
def test_max_depth_levels(kind: str, levels_per_step: int) -> None:
    # Arrays, maps and semantic tags count one level each (a set is tag 258 around an array), the
    # same way the decoder's max_depth counts them, so the output of an encoder with a given
    # max_depth decodes with the same max_depth
    value: object = "leaf"
    for _ in range(5):
        if kind == "map":
            value = {"k": value}
        elif kind == "tag":
            value = CBORTag(1000, value)
        elif kind == "frozenset":
            value = frozenset([value])
        else:
            value = [value]

    if kind in ("bignum", "uuid"):
        # A tag around a scalar (tag 2 for a bignum, tag 37 for a UUID) is a level as well
        value = [[[[[2**70 if kind == "bignum" else UUID(int=1)]]]]]
        levels = 6
    else:
        levels = 5 * levels_per_step

    encoded = dumps(value, max_depth=levels)
    assert loads(encoded, max_depth=levels) == value
    with pytest.raises(CBOREncodeValueError, match=rf"nesting depth \({levels - 1}\) exceeded"):
        dumps(value, max_depth=levels - 1)


@pytest.mark.parametrize(
    "options",
    [
        pytest.param({}, id="plain"),
        pytest.param({"canonical": True}, id="canonical"),
        pytest.param({"string_referencing": True, "value_sharing": True}, id="references"),
        pytest.param({"indefinite_containers": True}, id="indefinite"),
    ],
)
def test_max_depth_error_leaves_encoder_usable(options: dict[str, Any]) -> None:
    # The error is raised before anything of the offending container is written; the levels
    # already open are unwound and the partial output dropped, so the encoder can be reused
    fp = BytesIO()
    encoder = CBOREncoder(fp, max_depth=10, **options)
    value: object = "abc"
    for _ in range(11):
        value = {"abc": [value, "abc", CBORTag(1000, b"abc")]}

    with pytest.raises(CBOREncodeValueError, match=r"nesting depth \(10\) exceeded"):
        encoder.encode(value)

    assert fp.getvalue() == b""
    item: list[object] = ["abc"]
    for _ in range(9):
        item = [item, "abc"]

    encoder.encode(item)
    assert fp.getvalue() == dumps(item, **options)


def test_max_depth_spans_hooks() -> None:
    # Levels opened by an encoders hook that calls back into the encoder count as well
    value: object = 0
    for _ in range(50):
        value = [value]

    fp = BytesIO()
    encoder = CBOREncoder(
        fp, max_depth=20, encoders={list: lambda encoder, obj: encoder.encode_array(obj)}
    )
    with pytest.raises(CBOREncodeValueError, match=r"nesting depth \(20\) exceeded"):
        encoder.encode(value)

    encoder.encode([[1]])
    assert fp.getvalue() == b"\x81\x81\x01"


@pytest.mark.parametrize("kind", ["sequence", "mapping"])
def test_infinite_nesting(kind: str) -> None:
    # A container that produces a fresh instance of itself as its element nests forever; that
    # used to grow the encoder's stack until memory ran out, and now stops at max_depth
    class InfiniteSequence(Sequence[object]):
        def __len__(self) -> int:
            return 1

        def __getitem__(self, index: Any) -> Any:
            if index == 0:
                return InfiniteSequence()

            raise IndexError

    class InfiniteMapping(Mapping[int, object]):
        def __len__(self) -> int:
            return 1

        def __iter__(self) -> Any:
            yield 0

        def __getitem__(self, key: int) -> object:
            return InfiniteMapping()

    value = InfiniteSequence() if kind == "sequence" else InfiniteMapping()
    with pytest.raises(CBOREncodeValueError, match=r"nesting depth \(100000\) exceeded"):
        dumps(value)

    with pytest.raises(CBOREncodeValueError, match=r"nesting depth \(1000\) exceeded"):
        dumps(value, max_depth=1000)


def test_tagged_scalar_respects_encoders_hook() -> None:
    # The content of a tag around a plain bytes/str/int/float still goes through an encoders
    # hook registered for its type, as it did before (here: the bignum payload)
    def encode_bytes_as_hex(encoder: CBOREncoder, value: bytes) -> None:
        encoder.encode_string(value.hex())

    assert dumps(2**70, encoders={bytes: encode_bytes_as_hex}) == unhexlify(
        "c272343030303030303030303030303030303030"
    )
