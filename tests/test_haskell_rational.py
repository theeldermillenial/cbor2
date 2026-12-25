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
"""

import json
from fractions import Fraction
from pathlib import Path

import pytest

from cbor2 import CBORDecodeError, loads

VECTORS = json.loads((Path(__file__).parent / "haskell" / "rational_vectors.json").read_text())[
    "vectors"
]

# A bignum element whose bytes are an indefinite-length string: cborg's decodeInteger
# reads a bignum's bytes definite only, but cbor2 hands the rational decoder the
# integer, not its encoding, so it cannot tell. (A bignum like that is valid CBOR, and
# Plutus data takes it.) Cardano decoders that need the distinction track it
# themselves; pycardano's fork does.
INDEFINITE_BIGNUM = {
    "[bignum(indefinite bytes) 1, 2]",
    "[1, bignum(indefinite bytes) 2]",
}
# The self-describe tag 55799 around an element or the array: cbor2 drops it while
# decoding (RFC 8949 section 3.4.6), before the rational decoder sees the value, but
# cborg never skips a tag, so Haskell refuses both. pycardano's fork keeps the tag
# while it decodes a ledger value and refuses them as Haskell does.
SELF_DESCRIBE = {"[tag 55799 1, 2]", "tag 55799 [1, 2]"}
# An element that is a malformed tag cbor2 decodes itself (a bignum around a text
# string or an integer): cbor2's bignum decoder fails first, with its own text.
INNER_TAG_TEXT = {"[bignum(text), 2]", "[bignum(uint), 2]"}


def _params(rows):
    return [
        pytest.param(
            v,
            id=v["name"],
            marks=[pytest.mark.xfail(strict=True, reason="indefinite bignum bytes")]
            if v["name"] in INDEFINITE_BIGNUM
            else (
                [pytest.mark.xfail(strict=True, reason="self-describe tag dropped")]
                if v["name"] in SELF_DESCRIBE
                else []
            ),
        )
        for v in rows
    ]


def test_vectors_recorded() -> None:
    names = {v["name"] for v in VECTORS}
    assert INDEFINITE_BIGNUM | INNER_TAG_TEXT | SELF_DESCRIBE <= names
    assert len(VECTORS) == len(names)


@pytest.mark.parametrize("vector", _params(VECTORS))
def test_verdict_and_value_match_haskell(vector) -> None:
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
    "vector",
    [
        v
        for v in VECTORS
        if not v["haskell_ok"]
        and v["name"] not in INDEFINITE_BIGNUM | INNER_TAG_TEXT | SELF_DESCRIBE
    ],
    ids=lambda v: v["name"],
)
def test_error_text_matches_haskell(vector) -> None:
    with pytest.raises(CBORDecodeError) as exc:
        loads(bytes.fromhex(vector["cbor"]))
    assert str(exc.value) == "error decoding rational: " + vector["haskell_error"]
