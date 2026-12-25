"""Tag-30 rationals decode as the Haskell ledger decodes them.

The vectors in tests/haskell/rational_vectors.json are tag-30 items, well formed or
not, with the verdict of cardano-ledger-binary's ``decodeRational`` at protocol
version 10, recorded from the cardano-node 11.2.4 libraries (see
tests/haskell/gen_rational_vectors.py). The answers are frozen, so these tests need
neither Docker nor the oracle.

Haskell (cardano-ledger-binary ``Decoding/Decoder.hs:518-526``,
``decodeRationalWithoutTag``; ``Plain.hs:159-168``, ``decodeRationalWithTag``): the
content is a definite or indefinite array, every element is read with cborg's
``decodeInteger``, then there must be exactly two, then the denominator must not be
zero, and the value is ``n % d``. cbor2 accepts exactly what Haskell accepts, with the
same value, and refuses the rest with Haskell's text after its own
"error decoding rational: ".

cborg decides on the encoded heads (cborg 0.2.10.0 ``tryConsumeInteger``,
``Codec/CBOR/Read.hs:1758-1849``): an element is an integer head or a bignum whose tag head
is the single byte 0xc2 or 0xc3 around a definite-length byte string (any length width,
empty included). A tag 2 or 3 written with a longer head, a bignum around indefinite-length
bytes or a non-byte string, and any other tag around an element or the array (the
self-describe tag 55799, shareable 28, string namespace 256) are refused, and the vectors
cover every such form. Outside tag 30 cbor2 keeps reading those as RFC 8949 says.
"""

import json
from fractions import Fraction
from io import BytesIO
from pathlib import Path
from typing import Any

import pytest

from cbor2 import CBORDecodeEOF, CBORDecodeError, CBORDecoder, CBORTag, loads

VECTORS = json.loads((Path(__file__).parent / "haskell" / "rational_vectors.json").read_text())[
    "vectors"
]


def test_vectors_recorded() -> None:
    names = {v["name"] for v in VECTORS}
    assert len(VECTORS) == len(names)
    # The bignum head grid (2 tags x 5 head forms x 15 payloads x 2 positions) and three
    # bignums in indefinite arrays
    assert sum(" head) " in v["name"] for v in VECTORS) == 300 + 3


@pytest.mark.parametrize("vector", VECTORS, ids=lambda v: v["name"])
def test_verdict_and_value_match_haskell(vector: dict[str, Any]) -> None:
    raw = bytes.fromhex(vector["cbor"])
    if vector["haskell_ok"]:
        n, d = vector["haskell_value"]
        decoded = loads(raw)
        assert type(decoded) is Fraction
        assert (decoded.numerator, decoded.denominator) == (n, d)
    else:
        with pytest.raises(CBORDecodeError):
            loads(raw)


@pytest.mark.parametrize(
    "vector", [v for v in VECTORS if not v["haskell_ok"]], ids=lambda v: v["name"]
)
def test_error_text_matches_haskell(vector: dict[str, Any]) -> None:
    with pytest.raises(CBORDecodeError) as exc:
        loads(bytes.fromhex(vector["cbor"]))
    assert str(exc.value) == "error decoding rational: " + vector["haskell_error"]


@pytest.mark.parametrize(
    "payload, expected",
    [
        pytest.param("d8024105", 5, id="tag 2 with a 2-byte head"),
        pytest.param("da000000034105", -6, id="tag 3 with a 5-byte head"),
        pytest.param("c25f41004105ff", 5, id="bignum around indefinite bytes"),
        pytest.param("c25fff", 0, id="bignum around empty indefinite bytes"),
        pytest.param("d9d9f701", 1, id="self-describe tag"),
        pytest.param("82d802410582c25f4105ffd9d9f701", [5, [5, 1]], id="in arrays"),
        pytest.param("d8638201d8024105", CBORTag(99, [1, 5]), id="in another tag"),
    ],
)
def test_heads_outside_tag_30_unchanged(payload: str, expected: object) -> None:
    # The head checks belong to tag 30 alone: elsewhere these are valid RFC 8949 items
    assert loads(bytes.fromhex(payload)) == expected


def test_rational_after_refused_forms_elsewhere() -> None:
    # A tag 30 after (or inside) items that tag 30 itself would refuse
    assert loads(bytes.fromhex("83d8024105d81e820102c25f41ffff")) == [5, Fraction(1, 2), 255]
    assert loads(bytes.fromhex("d9d9f7d81e820102")) == Fraction(1, 2)
    assert loads(bytes.fromhex("d81cd81e820102")) == Fraction(1, 2)


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param("9b80000000000000000102", id="array length 2^63"),
        pytest.param("c25b8000000000000000", id="bignum bytes length 2^63"),
        pytest.param("82c25bffffffffffffffff02", id="bignum bytes length 2^64 - 1 in an array"),
    ],
)
def test_lengths_outside_tag_30_unchanged(payload: str) -> None:
    # Only tag 30 refuses a length that cborg cannot read as an Int: elsewhere the decoder
    # still runs out of input looking for the content, or on a 32-bit build reports a length
    # beyond the address space, as before
    with pytest.raises(CBORDecodeError) as exc:
        loads(bytes.fromhex(payload))
    assert isinstance(exc.value, CBORDecodeEOF) or "exceeds the system address space" in str(
        exc.value
    )


@pytest.mark.parametrize(
    "payload, text",
    [
        pytest.param("d81e9b80000000000000000102", "expected list len or indef", id="array"),
        pytest.param("d81e82c25b800000000000000002", "expected integer", id="bignum"),
    ],
)
def test_length_refused_from_a_stream(payload: str, text: str) -> None:
    # The same refusal when the decoder reads a file object rather than a buffer
    with pytest.raises(CBORDecodeError) as exc:
        CBORDecoder(BytesIO(bytes.fromhex(payload))).decode()
    assert not isinstance(exc.value, CBORDecodeEOF)
    assert str(exc.value) == "error decoding rational: " + text


def test_semantic_decoder_for_tag_30_sees_any_heads() -> None:
    # A tag 30 entry in semantic_decoders replaces the built-in decoder, head checks included
    def decode(value: object, immutable: bool) -> object:
        return ("caller", value)

    raw = bytes.fromhex("d81e82d8024105c25f4102ff")
    assert loads(raw, semantic_decoders={30: decode}) == ("caller", [5, 2])
