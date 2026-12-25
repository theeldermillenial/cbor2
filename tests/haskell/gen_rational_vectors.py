"""Record the Haskell ledger's verdict on tag-30 rationals, for test_haskell_rational.py.

Each vector is a CBOR tag 30 whose content is well formed or not: null, bool, float,
string, bytes, nested tags and arrays as an element, the wrong number of elements,
a zero or negative denominator, bignums, definite and indefinite arrays. The Haskell
verdict comes from the ledger oracle of the vibe-node project
(``infra/ledger-oracle``), a small program linked against the exact library set of
cardano-node 11.2.4 (cardano-ledger-binary 1.10.1.0, cborg 0.2.10.0). Its
``decode_primitive`` op runs ``decodeFullDecoder`` of ``decodeRational`` at protocol
version 10: ``allowTag 30 >> decodeRationalWithoutTag`` (cardano-ledger-binary
``Decoding/Decoder.hs:464-526``), the same reading of the array as
``Plain.decodeRationalWithTag`` (``Plain.hs:159-168``), which the ledger's
``BoundedRatio`` fields (pool margins, voting thresholds, protocol parameter ratios)
use below version 12.

The answers are written to ``rational_vectors.json`` next to this file; the tests
read only that JSON, so they need neither Docker nor the oracle.

Regenerate (needs Docker and the oracle image)::

    python tests/haskell/gen_rational_vectors.py

``--check`` compares the oracle's answers with the committed file instead.
``--fuzz N [--seed S]`` sends N random tag-30 inputs (seeded) to the oracle and to
the installed cbor2 and reports every verdict or text disagreement; nothing is
written.
"""

from __future__ import annotations

import json
import os
import random
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

ORACLE_IMAGE = os.environ.get("LEDGER_ORACLE_IMAGE", "vibe-node/ledger-oracle:11.2.4-m757r")
VERSION = 10
OUT = Path(__file__).with_name("rational_vectors.json")


def h(major: int, v: int) -> bytes:
    if v < 24:
        return bytes([major << 5 | v])
    for ai, n in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if v < (1 << (8 * n)):
            return bytes([major << 5 | ai]) + v.to_bytes(n, "big")
    raise ValueError(v)


def u(v: int) -> bytes:
    return h(0, v)


def n(v: int) -> bytes:
    return h(1, -1 - v)


def bs(b: bytes) -> bytes:
    return h(2, len(b)) + b


def text(s: str) -> bytes:
    return h(3, len(s.encode())) + s.encode()


def arr(*xs: bytes) -> bytes:
    return h(4, len(xs)) + b"".join(xs)


def indef(*xs: bytes) -> bytes:
    return b"\x9f" + b"".join(xs) + b"\xff"


def tag(t: int, x: bytes) -> bytes:
    return h(6, t) + x


def bignum(v: int) -> bytes:
    if v >= 0:
        return tag(2, bs(v.to_bytes(max(1, (v.bit_length() + 7) // 8), "big")))
    w = -1 - v
    return tag(3, bs(w.to_bytes(max(1, (w.bit_length() + 7) // 8), "big")))


NULL, TRUE, FALSE, UNDEF = b"\xf6", b"\xf5", b"\xf4", b"\xf7"
HALF_1, HALF_2 = b"\xf9\x3c\x00", b"\xf9\x40\x00"
SINGLE_HALF = b"\xfa\x3f\x00\x00\x00"
DOUBLE_HALF = b"\xfb\x3f\xe0\x00\x00\x00\x00\x00\x00"
INDEF_BIGNUM_1 = tag(2, b"\x5f" + bs(b"\x01") + b"\xff")
INDEF_BIGNUM_2 = tag(2, b"\x5f" + bs(b"\x02") + b"\xff")


# Tag heads for a bignum (tag 2 or 3): cborg's decodeInteger takes only the 1-byte form
# (0xc2, 0xc3); the longer forms carry the same tag number.
BIGNUM_HEADS: dict[str, Callable[[int], bytes]] = {
    "1-byte": lambda t: bytes([0xC0 | t]),
    "d8": lambda t: b"\xd8" + t.to_bytes(1, "big"),
    "d9": lambda t: b"\xd9" + t.to_bytes(2, "big"),
    "da": lambda t: b"\xda" + t.to_bytes(4, "big"),
    "db": lambda t: b"\xdb" + t.to_bytes(8, "big"),
}
# Bignum payloads: definite byte strings (minimal and longer length heads, empty) and
# indefinite ones (one chunk, two chunks, none), and payloads that are not byte strings.
BIGNUM_PAYLOADS = {
    "bytes 05": b"\x41\x05",
    "bytes 0005": b"\x42\x00\x05",
    "empty bytes": b"\x40",
    "bytes(len 58) 05": b"\x58\x01\x05",
    "bytes(len 59) 05": b"\x59\x00\x01\x05",
    "bytes(len 5a) 05": b"\x5a\x00\x00\x00\x01\x05",
    "bytes(len 5b) 05": b"\x5b" + (1).to_bytes(8, "big") + b"\x05",
    "indefinite bytes [05]": b"\x5f\x41\x05\xff",
    "indefinite bytes [00, 05]": b"\x5f\x41\x00\x41\x05\xff",
    "indefinite bytes []": b"\x5f\xff",
    "indefinite bytes [empty]": b"\x5f\x40\xff",
    "text": text("a"),
    "uint": u(5),
    "array": arr(u(5)),
    "bignum": tag(2, bs(b"\x05")),
}


def bignum_head_contents() -> dict[str, bytes]:
    """Every bignum tag head form around every payload, as numerator and as denominator."""
    out = {}
    for t in (2, 3):
        for head_name, head in BIGNUM_HEADS.items():
            for payload_name, payload in BIGNUM_PAYLOADS.items():
                item = head(t) + payload
                name = f"tag {t} ({head_name} head) {payload_name}"
                out[f"[{name}, 2]"] = arr(item, u(2))
                out[f"[1, {name}]"] = arr(u(1), item)
    return out


def other_head_contents() -> dict[str, bytes]:
    """Heads around or in place of an element or the array that cbor2 resolves itself."""
    return {
        "[shareable 1, 2]": arr(tag(28, u(1)), u(2)),
        "[1, shareable 2]": arr(u(1), tag(28, u(2))),
        "[shareable bignum 1, 2]": arr(tag(28, bignum(1)), u(2)),
        "shareable [1, 2]": tag(28, arr(u(1), u(2))),
        "[1, tag 55799 bignum 2]": arr(u(1), tag(55799, bignum(2))),
        "[tag 256 1, 2]": arr(tag(256, u(1)), u(2)),
        "tag 256 [1, 2]": tag(256, arr(u(1), u(2))),
        "[1, break]": b"\x82\x01\xff",
        "[break, 2]": b"\x82\xff\x02",
        "[reserved 1c, 2]": arr(b"\x1c", u(2)),
        "[1, reserved 3e]": arr(u(1), b"\x3e"),
        "[uint indefinite 1f, 2]": arr(b"\x1f", u(2)),
        "array head reserved 9c": b"\x9c",
        "[_ 1, tag 2 (d8 head) bytes 02]": indef(u(1), b"\xd8\x02\x41\x02"),
        "[_ tag 3 (1-byte head) bytes 01, 2]": indef(tag(3, bs(b"\x01")), u(2)),
        "[_ 1, tag 2 (1-byte head) indefinite bytes []]": indef(u(1), b"\xc2\x5f\xff"),
    }


def length_contents() -> dict[str, bytes]:
    """Lengths that cborg reads as an Int and refuses when they do not fit (64-bit build).

    The array of tag 30 (``tryConsumeListLenOrIndef`` 0x9b) and a bignum's byte string
    (``readBytes64``) fail before any content is read; a length that fits but runs past the
    input is "end of input", which cbor2 reports as end of stream instead, so it is not here.
    """
    big, top = (1 << 63).to_bytes(8, "big"), ((1 << 64) - 1).to_bytes(8, "big")
    return {
        "array length 2^63, then 1, 2": b"\x9b" + big + u(1) + u(2),
        "array length 2^64 - 1, then 1, 2": b"\x9b" + top + u(1) + u(2),
        "[bignum(bytes length 2^63), 2]": arr(b"\xc2\x5b" + big, u(2)),
        "[1, negative bignum(bytes length 2^64 - 1)]": arr(u(1), b"\xc3\x5b" + top),
        "[_ 1, bignum(bytes length 2^63)]": indef(u(1), b"\xc2\x5b" + big),
    }


def contents() -> dict[str, bytes]:
    """Name -> the content of tag 30."""
    return {
        **_base_contents(),
        **bignum_head_contents(),
        **other_head_contents(),
        **length_contents(),
    }


def _base_contents() -> dict[str, bytes]:
    return {
        "[1, null]": arr(u(1), NULL),
        "[null, 2]": arr(NULL, u(2)),
        "[null, null]": arr(NULL, NULL),
        "[1, undefined]": arr(u(1), UNDEF),
        "[1, true]": arr(u(1), TRUE),
        "[true, 2]": arr(TRUE, u(2)),
        "[false, 1]": arr(FALSE, u(1)),
        "[1, half 2.0]": arr(u(1), HALF_2),
        "[half 1.0, 2]": arr(HALF_1, u(2)),
        "[half 1.0, null]": arr(HALF_1, NULL),
        "[single 0.5, 1]": arr(SINGLE_HALF, u(1)),
        "[double 0.5, 2]": arr(DOUBLE_HALF, u(2)),
        "[1, bytes]": arr(u(1), bs(b"\x02")),
        "[bytes, 2]": arr(bs(b"\x01"), u(2)),
        '["1/2", null]': arr(text("1/2"), NULL),
        '["1", 2]': arr(text("1"), u(2)),
        '[1, "2"]': arr(u(1), text("2")),
        "[[1], 2]": arr(arr(u(1)), u(2)),
        "[{}, 2]": arr(b"\xa0", u(2)),
        "[30([1, 2]), 1]": arr(tag(30, arr(u(1), u(2))), u(1)),
        "[1, 30([1, 2])]": arr(u(1), tag(30, arr(u(1), u(2)))),
        "[1, 2, 3]": arr(u(1), u(2), u(3)),
        "[0, 1, 1]": arr(u(0), u(1), u(1)),
        "[1, 2, null]": arr(u(1), u(2), NULL),
        "[1, 0, 3]": arr(u(1), u(0), u(3)),
        "[1]": arr(u(1)),
        "[]": arr(),
        "[_ ]": indef(),
        "[_ 1]": indef(u(1)),
        "[_ 1, 2]": indef(u(1), u(2)),
        "[_ 1, 2, 3]": indef(u(1), u(2), u(3)),
        "[_ 1, null]": indef(u(1), NULL),
        "[_ 1, 0]": indef(u(1), u(0)),
        "[1, 0]": arr(u(1), u(0)),
        "[0, 0]": arr(u(0), u(0)),
        "[-1, 0]": arr(n(-1), u(0)),
        "[1, bignum 0]": arr(u(1), tag(2, bs(b""))),
        "[1, -2]": arr(u(1), n(-2)),
        "[-1, -2]": arr(n(-1), n(-2)),
        "[0, -1]": arr(u(0), n(-1)),
        "[-1, 2]": arr(n(-1), u(2)),
        "[-2, -2]": arr(n(-2), n(-2)),
        "[1, 2]": arr(u(1), u(2)),
        "[2, 4]": arr(u(2), u(4)),
        "[1, 1]": arr(u(1), u(1)),
        "[0, 1]": arr(u(0), u(1)),
        "[3, 2]": arr(u(3), u(2)),
        "[bignum 1, bignum 2]": arr(bignum(1), bignum(2)),
        "[negative bignum -1, -2]": arr(tag(3, bs(b"\x00")), n(-2)),
        "[2^64, 2^65]": arr(bignum(1 << 64), bignum(1 << 65)),
        "[1, 2^64]": arr(u(1), bignum(1 << 64)),
        "[-2^64 - 1, 3]": arr(bignum(-(1 << 64) - 1), u(3)),
        "[uint64 1, 2]": arr(b"\x1b" + (1).to_bytes(8, "big"), u(2)),
        "[2^64 - 1, 2^64 - 1]": arr(u((1 << 64) - 1), u((1 << 64) - 1)),
        "[-2^64, 1]": arr(n(-(1 << 64)), u(1)),
        "[bignum(indefinite bytes) 1, 2]": arr(INDEF_BIGNUM_1, u(2)),
        "[1, bignum(indefinite bytes) 2]": arr(u(1), INDEF_BIGNUM_2),
        "[bignum(text), 2]": arr(tag(2, text("a")), u(2)),
        "[bignum(uint), 2]": arr(tag(2, u(1)), u(2)),
        "[tag 4 decimal, 2]": arr(tag(4, arr(n(-1), u(5))), u(2)),
        "[1, tag 4 decimal]": arr(u(1), tag(4, arr(n(-1), u(5)))),
        "[1, tag 5 bigfloat]": arr(u(1), tag(5, arr(u(1), u(1)))),
        "[1, tag 0 datetime]": arr(u(1), tag(0, text("2020-01-01T00:00:00Z"))),
        "[1, tag 1 epoch]": arr(u(1), tag(1, u(2))),
        "[tag 99 1, 2]": arr(tag(99, u(1)), u(2)),
        "[tag 258 [], 2]": arr(tag(258, arr()), u(2)),
        "[tag 55799 1, 2]": arr(tag(55799, u(1)), u(2)),
        "tag 55799 [1, 2]": tag(55799, arr(u(1), u(2))),
        "uint 1": u(1),
        "null": NULL,
        "bytes": bs(b"\x01\x02"),
        "text": text("1/2"),
        "map {1: 2}": b"\xa1\x01\x02",
        "half 0.5": b"\xf9\x38\x00",
        "30([1, 2])": tag(30, arr(u(1), u(2))),
    }


def ask_oracle(cbors: list[bytes]) -> list[dict[str, Any]]:
    reqs = [
        json.dumps(
            {
                "id": i,
                "op": "decode_primitive",
                "decoder": "rational",
                "version": VERSION,
                "cbor": c.hex(),
            }
        )
        for i, c in enumerate(cbors)
    ]
    p = subprocess.run(
        ["docker", "run", "--rm", "-i", ORACLE_IMAGE, "serve"],
        input="\n".join(reqs) + "\n",
        capture_output=True,
        text=True,
        timeout=3600,
        check=True,
    )
    answers = {a["id"]: a for a in map(json.loads, p.stdout.splitlines())}
    return [answers[i] for i in range(len(cbors))]


_FAILURE = re.compile(r'DeserialiseFailure \d+ "(.*)"', re.DOTALL)


def verdict(answer: dict[str, Any]) -> dict[str, Any]:
    if answer["ok"]:
        return {"haskell_ok": True, "haskell_value": answer["value"]["rational"]}
    error = answer["error"]
    if error["kind"] != "DeserialiseFailure":
        # Leftover input or an oracle error: not a verdict on the rational itself.
        raise RuntimeError(f"unexpected oracle answer: {answer}")
    match = _FAILURE.fullmatch(error["text"])
    if match is None:
        raise RuntimeError(f"unexpected oracle error text: {answer}")
    text_ = json.loads('"' + match.group(1) + '"')
    return {"haskell_ok": False, "haskell_error": text_}


def oracle_version() -> str:
    p = subprocess.run(
        ["docker", "run", "--rm", ORACLE_IMAGE, "--version"],
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )
    return p.stdout.strip()


def build() -> dict[str, Any]:
    names = contents()
    cbors = [tag(30, c) for c in names.values()]
    vectors = [
        dict(name=name, cbor=c.hex(), **verdict(a))
        for name, c, a in zip(names, cbors, ask_oracle(cbors))
    ]
    return {
        "oracle": {
            "description": (
                "vibe-node ledger oracle (infra/ledger-oracle), linked against the "
                "cardano-node 11.2.4 library set; op decode_primitive, decoder rational "
                "(decodeFullDecoder of decodeRational)"
            ),
            "protocol_version": VERSION,
            "version": oracle_version(),
        },
        "vectors": vectors,
    }


def _cbor2_verdict(raw: bytes) -> dict[str, Any]:
    import cbor2

    try:
        value = cbor2.loads(raw)
    except cbor2.CBORDecodeError as exc:
        return {"ok": False, "text": str(exc).removeprefix("error decoding rational: ")}
    return {"ok": True, "value": [value.numerator, value.denominator]}


def _random_item(rng: random.Random, depth: int = 0) -> bytes:
    pick = rng.randrange(14 if depth < 2 else 9)
    if pick == 0:
        return u(rng.choice([0, 1, 2, 23, 24, 255, 256, (1 << 32), (1 << 64) - 1]))
    if pick == 1:
        return n(-rng.choice([1, 2, 24, 256, (1 << 32), 1 << 64]))
    if pick == 2:
        return bignum(rng.choice([0, 1, 1 << 64, -(1 << 64) - 1, -1, 7]))
    if pick == 3:
        return rng.choice([NULL, TRUE, FALSE, UNDEF])
    if pick == 4:
        return rng.choice([HALF_1, HALF_2, SINGLE_HALF, DOUBLE_HALF])
    if pick == 5:
        return rng.choice([bs(b""), bs(b"\x01"), text("1"), text("")])
    if pick == 6:
        if rng.random() < 0.5:
            return rng.choice([INDEF_BIGNUM_1, tag(3, b"\x5f\xff"), tag(2, text("a"))])
        # A bignum head form around a payload, or a tag cbor2 resolves itself around an item
        if rng.random() < 0.7:
            head = rng.choice(list(BIGNUM_HEADS.values()))(rng.choice([2, 3]))
            return head + rng.choice(list(BIGNUM_PAYLOADS.values()))
        return tag(rng.choice([28, 256, 55799]), _random_item(rng, depth + 1))
    if pick == 7:
        # A uint written with a longer head than needed.
        v = rng.randrange(1, 300)
        return b"\x1a" + v.to_bytes(4, "big")
    if pick == 8:
        return u(rng.randrange(0, 5))
    if pick == 9:
        return tag(rng.choice([4, 5, 30, 99, 258]), _random_content(rng, depth + 1))
    if pick == 10:
        return arr(*[_random_item(rng, depth + 1) for _ in range(rng.randrange(3))])
    if pick == 11:
        return b"\xa0"
    if pick == 12:
        return tag(1, u(0))
    return indef(*[_random_item(rng, depth + 1) for _ in range(rng.randrange(3))])


def _random_content(rng: random.Random, depth: int = 0) -> bytes:
    size = rng.choices([0, 1, 2, 3, 4], weights=[1, 2, 12, 2, 1])[0]
    items = [_random_item(rng, depth) for _ in range(size)]
    if rng.random() < 0.08:
        return _random_item(rng, depth)
    return (indef if rng.random() < 0.25 else arr)(*items)


def fuzz(count: int, seed: int) -> int:
    rng = random.Random(seed)
    cbors = list(dict.fromkeys(tag(30, _random_content(rng)) for _ in range(count)))
    answers = ask_oracle(cbors)
    disagree = verdicts = texts = 0
    for raw, a in zip(cbors, answers):
        try:
            hv = verdict(a)
        except RuntimeError:
            continue
        verdicts += 1
        ours = _cbor2_verdict(raw)
        if ours["ok"] != hv["haskell_ok"]:
            disagree += 1
            print("verdict", raw.hex(), hv, ours)
        elif not ours["ok"] and ours["text"] != hv["haskell_error"]:
            texts += 1
            print("text", raw.hex(), hv, ours)
        elif ours["ok"] and ours["value"] != hv["haskell_value"]:
            disagree += 1
            print("value", raw.hex(), hv, ours)
    print(
        f"seed {seed}: {len(cbors)} distinct inputs, {verdicts} verdicts, "
        f"{disagree} verdict or value disagreements, {texts} text disagreements"
    )
    return 1 if disagree or texts else 0


def main(argv: list[str]) -> int:
    if "--fuzz" in argv:
        count = int(argv[argv.index("--fuzz") + 1])
        seed = int(argv[argv.index("--seed") + 1]) if "--seed" in argv else 0
        return fuzz(count, seed)
    data = build()
    if "--check" in argv:
        old = json.loads(OUT.read_text())
        if old["vectors"] != data["vectors"]:
            print("oracle answers differ from", OUT.name)
            return 1
        print("oracle answers match", OUT.name)
        return 0
    OUT.write_text(json.dumps(data, indent=1) + "\n")
    print(f"wrote {len(data['vectors'])} vectors to {OUT.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
