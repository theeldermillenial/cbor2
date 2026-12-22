"""
Record the encoder's output for a corpus of values, and compare two such recordings.

This is used to check that a change to the encoder keeps its output byte-identical: install the
old build in one environment and the new build in another, record with each, then diff::

    PYTHONHASHSEED=0 old-env/bin/python scripts/compare_encoder_output.py record old.txt \\
        --tests old-checkout/tests
    PYTHONHASHSEED=0 new-env/bin/python scripts/compare_encoder_output.py record new.txt \\
        --tests old-checkout/tests
    python scripts/compare_encoder_output.py diff old.txt new.txt

Both recordings must run the same test files, so ``--tests`` points at the old checkout's tests
for both builds: the new checkout's tests may use options or behaviour the old build does not
have (so the old build fails them), and any tests added or changed by the change would make the
two recordings cover different cases.

The corpus has two parts:

* ``tests``: every ``dumps()``/``dump()`` call made while the test suite runs (with a fixed
  Hypothesis seed), keyed by test id and call number
* ``random``: seeded random values (nested containers, shared and cyclic references, repeated
  strings, tags, sets, standard library types, pre-encoded items, ``default``/``encoders`` hooks)
  encoded with each combination of options below, through ``dumps()``, ``dump()`` and a reused
  ``CBOREncoder``

Each line of a recording is ``<case id>\t<hex output>`` or ``<case id>\tERR <type>: <message>``.
``PYTHONHASHSEED`` must be the same for both recordings, as it decides the iteration order of
sets. Before Python 3.12 the hash of ``None`` is derived from its address, so a set that contains
``None`` can still iterate in a different order in two runs of the same build: compare on 3.12 or
later, or decode the differing outputs to confirm that only such a set's order changed.
"""

from __future__ import annotations

import argparse
import random
import re
from collections import OrderedDict
from collections.abc import Callable, Iterator
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from fractions import Fraction
from io import BytesIO
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from pathlib import Path
from typing import Any
from uuid import UUID

import cbor2
from cbor2 import (
    CBOREncoder,
    CBORPreEncoded,
    CBORSimpleValue,
    CBORTag,
    shareable_encoder,
    undefined,
)

OPTION_SETS: list[dict[str, Any]] = [
    {},
    {"canonical": True},
    {"value_sharing": True},
    {"string_referencing": True},
    {"indefinite_containers": True},
    {"canonical": True, "string_referencing": True},
    {"value_sharing": True, "string_referencing": True},
    {"canonical": True, "value_sharing": True, "indefinite_containers": True},
    {"datetime_as_timestamp": True, "date_as_datetime": True},
]


class Custom:
    """Encoded by the ``default`` hook."""

    def __init__(self, value: object) -> None:
        self.value = value


class Point:
    """Encoded by an ``encoders`` hook."""

    def __init__(self, x: int, y: object) -> None:
        self.x = x
        self.y = y


class Node:
    """Encoded by a ``shareable_encoder``-wrapped ``default`` hook (may be cyclic)."""

    def __init__(self, value: object) -> None:
        self.value = value
        self.next: Node | None = None


@shareable_encoder
def encode_node(encoder: CBOREncoder, node: Node) -> None:
    encoder.encode(CBORTag(3000, [node.value, node.next]))


def default_hook(encoder: CBOREncoder, value: object) -> None:
    if isinstance(value, Node):
        encode_node(encoder, value)
    elif isinstance(value, Custom):
        encoder.encode_semantic(4000, [value.value, "custom"])
    else:
        raise TypeError(f"cannot encode {type(value).__name__}")


def encode_point(encoder: CBOREncoder, point: Point) -> None:
    encoder.encode_length(4, 2)
    encoder.encode(point.x)
    encoder.encode(point.y)


HOOKS: dict[str, Any] = {"default": default_hook, "encoders": {Point: encode_point}}


def random_scalar(rng: random.Random, strings: list[str]) -> object:
    kind = rng.randrange(30)
    if kind == 0:
        return rng.randrange(-30, 30)
    elif kind == 1:
        return rng.randrange(-(2**70), 2**70)
    elif kind == 2:
        return rng.choice([0, 23, 24, 255, 256, 65535, 65536, 2**32 - 1, 2**32, 2**64 - 1, 2**64])
    elif kind == 3:
        return -rng.choice([1, 24, 25, 256, 257, 65536, 65537, 2**32, 2**64, 2**64 + 1])
    elif kind == 4:
        return rng.choice([0.0, -0.0, 1.5, 0.1, 65504.0, 1e300, float("inf"), float("-inf")])
    elif kind == 5:
        return rng.uniform(-1e6, 1e6)
    elif kind == 6:
        return float("nan")
    elif kind == 7:
        return rng.choice(strings)
    elif kind == 8:
        return "".join(chr(rng.randrange(0x20, 0x3000)) for _ in range(rng.randrange(12)))
    elif kind == 9:
        return rng.randbytes(rng.randrange(40))
    elif kind == 10:
        return rng.choice(strings).encode()
    elif kind == 11:
        return bytearray(rng.randbytes(rng.randrange(8)))
    elif kind == 12:
        return rng.choice([True, False, None, undefined])
    elif kind == 13:
        return CBORSimpleValue(rng.choice([0, 19, 32, 100, 255]))
    elif kind == 14:
        return datetime(2000 + rng.randrange(30), 1 + rng.randrange(12), 1, tzinfo=timezone.utc)
    elif kind == 15:
        return datetime(2020, 5, 17, 3, 4, 5, rng.randrange(10**6), timezone(timedelta(hours=2)))
    elif kind == 16:
        return date(1970 + rng.randrange(100), 1 + rng.randrange(12), 1 + rng.randrange(28))
    elif kind == 17:
        return Decimal(rng.choice(["1.1", "-0.000123", "1e30", "NaN", "Infinity", "-Infinity"]))
    elif kind == 18:
        return Fraction(rng.randrange(-100, 100), rng.randrange(1, 100))
    elif kind == 19:
        return UUID(bytes=rng.randbytes(16))
    elif kind == 20:
        return rng.choice(
            [
                IPv4Address("192.0.2.1"),
                IPv6Address("2001:db8::1"),
                IPv4Network("192.0.2.0/24"),
                IPv6Network("2001:db8::/32"),
            ]
        )
    elif kind == 21:
        return re.compile(rng.choice(["a+b", "[0-9]{3}", "^x$"]))
    elif kind == 22:
        return complex(rng.randrange(10), rng.randrange(10))
    elif kind == 23:
        return CBORPreEncoded(
            rng.choice([b"\x18\x01", b"\x9f\x01\xff", b"\xf6", b"\xa1\x61a\x01", b"\xc1\x00"])
        )
    elif kind == 24:
        return Custom(rng.choice(strings))
    elif kind == 25:
        return Point(rng.randrange(100), rng.choice(strings))
    elif kind == 26:
        return Node(rng.randrange(100))
    else:
        return rng.choice(strings)


def random_key(rng: random.Random, strings: list[str]) -> object:
    kind = rng.randrange(8)
    if kind == 0:
        return rng.randrange(-1000, 1000)
    elif kind == 1:
        return rng.randbytes(rng.randrange(6))
    elif kind == 2:
        return tuple(rng.choice(strings) for _ in range(rng.randrange(3)))
    elif kind == 3:
        return frozenset(rng.randrange(50) for _ in range(rng.randrange(4)))
    elif kind == 4:
        return CBORTag(rng.randrange(100, 200), rng.choice(strings))
    elif kind == 5:
        return rng.choice([True, False, None])
    else:
        return rng.choice(strings)


def random_value(rng: random.Random, strings: list[str], depth: int, pool: list[object]) -> object:
    if depth <= 0 or rng.random() < 0.3:
        return random_scalar(rng, strings)

    if pool and rng.random() < 0.1:
        # Reuse an earlier container, so that value sharing has something to share
        return rng.choice(pool)

    kind = rng.randrange(10)
    size = rng.randrange(5)
    value: object
    if kind in (0, 1):
        value = [random_value(rng, strings, depth - 1, pool) for _ in range(size)]
    elif kind == 2:
        value = tuple(random_value(rng, strings, depth - 1, pool) for _ in range(size))
    elif kind in (3, 4):
        value = {
            random_key(rng, strings): random_value(rng, strings, depth - 1, pool)
            for _ in range(size)
        }
    elif kind == 5:
        value = OrderedDict(
            (rng.choice(strings), random_value(rng, strings, depth - 1, pool)) for _ in range(size)
        )
    elif kind == 6:
        items = {random_key(rng, strings) for _ in range(size)}
        value = set(items) if rng.random() < 0.5 else frozenset(items)
    elif kind == 7:
        tag = rng.choice([6, 24, 100, 256, 258, 1000, 55799, 2**32, 2**64 - 1])
        value = CBORTag(tag, random_value(rng, strings, depth - 1, pool))
    elif kind == 8:
        value = Custom(random_value(rng, strings, depth - 1, pool))
    else:
        value = Point(rng.randrange(10), random_value(rng, strings, depth - 1, pool))

    if isinstance(value, (list, dict, OrderedDict)):
        pool.append(value)
    return value


def deep_value(rng: random.Random, depth: int) -> object:
    value: object = rng.choice([None, 1, "leaf", b"leaf", []])
    for _ in range(depth):
        kind = rng.randrange(5)
        if kind == 0:
            value = [value]
        elif kind == 1:
            value = {"k": value}
        elif kind == 2:
            value = CBORTag(rng.randrange(1000, 2000), value)
        elif kind == 3:
            value = (value, "leaf")
        else:
            value = [1, {"a": value, "b": "leaf"}]
    return value


def random_corpus(seed: int, count: int) -> Iterator[tuple[str, object]]:
    rng = random.Random(seed)
    strings = ["", "a", "ab", "abc", "abcd", "hello", "hello world", "ünïcödé", "x" * 30]
    strings += [f"s{n:03}" for n in range(300)]
    for index in range(count):
        if index % 50 == 49:
            yield f"deep{index}", deep_value(rng, rng.randrange(50, 1000))
        else:
            pool: list[object] = []
            value = random_value(rng, strings, rng.randrange(1, 6), pool)
            if pool and rng.random() < 0.05:
                # A cycle: only encodable with value sharing
                container = rng.choice(pool)
                if isinstance(container, list):
                    container.append(container)
                elif isinstance(container, dict):
                    container["cycle"] = container

            yield f"random{index}", value


def outcome(func: Callable[[], bytes]) -> str:
    try:
        return func().hex()
    except Exception as exc:
        return f"ERR {type(exc).__name__}: {exc}"


def record_random(seed: int, count: int) -> Iterator[tuple[str, str]]:
    for case_id, value in random_corpus(seed, count):
        for option_index, options in enumerate(OPTION_SETS):
            kwargs = dict(options, **HOOKS)
            yield f"{case_id}/o{option_index}/dumps", outcome(lambda: cbor2.dumps(value, **kwargs))

        # dump() to a file, and an encoder reused for two items (state must reset in between)
        def dump_to_file() -> bytes:
            fp = BytesIO()
            cbor2.dump(value, fp, value_sharing=True, string_referencing=True, **HOOKS)
            return fp.getvalue()

        def reuse_encoder() -> bytes:
            fp = BytesIO()
            encoder = CBOREncoder(fp, value_sharing=True, string_referencing=True, **HOOKS)
            for item in (value, ["abc", value]):
                try:
                    encoder.encode(item)
                except Exception as exc:  # noqa: PERF203
                    fp.write(f"[{type(exc).__name__}]".encode())
            return fp.getvalue()

        yield f"{case_id}/dump", outcome(dump_to_file)
        yield f"{case_id}/reuse", outcome(reuse_encoder)


def record_tests(test_dir: Path) -> list[tuple[str, str]]:
    import pytest

    records: list[tuple[str, str]] = []
    state = {"test": "", "call": 0}
    original_dumps, original_dump = cbor2.dumps, cbor2.dump

    def wrap(name: str, call: Callable[[], bytes]) -> bytes:
        state["call"] += 1
        case_id = f"{state['test']}#{state['call']}/{name}"
        try:
            result = call()
        except Exception as exc:
            records.append((case_id, f"ERR {type(exc).__name__}: {exc}"))
            raise

        records.append((case_id, result.hex()))
        return result

    def dumps(obj: object, **kwargs: Any) -> bytes:
        return wrap("dumps", lambda: original_dumps(obj, **kwargs))

    def dump(obj: object, fp: Any, **kwargs: Any) -> None:
        def call() -> bytes:
            original_dump(obj, fp, **kwargs)
            return fp.getvalue() if isinstance(fp, BytesIO) else b""

        wrap("dump", call)

    class Recorder:
        def pytest_configure(self) -> None:
            # Patch before the test modules are imported, so that their imports pick it up
            cbor2.dumps = dumps
            cbor2.dump = dump

        def pytest_runtest_setup(self, item: Any) -> None:
            state["test"] = item.nodeid
            state["call"] = 0

    try:
        exit_code = pytest.main(
            [str(test_dir), "-q", "-p", "no:cacheprovider", "--hypothesis-seed=0"],
            plugins=[Recorder()],
        )
    finally:
        cbor2.dumps, cbor2.dump = original_dumps, original_dump

    if exit_code != 0:
        raise SystemExit(f"the test suite failed (exit code {exit_code})")

    return records


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    subparsers = parser.add_subparsers(dest="command", required=True)
    record = subparsers.add_parser("record", help="record the output of the installed cbor2")
    record.add_argument("output", type=Path)
    record.add_argument("--seed", type=int, default=20261222)
    record.add_argument("--count", type=int, default=5000, help="number of random values")
    record.add_argument("--tests", type=Path, default=Path(__file__).parent.parent / "tests")
    diff = subparsers.add_parser("diff", help="compare two recordings")
    diff.add_argument("old", type=Path)
    diff.add_argument("new", type=Path)
    args = parser.parse_args()

    if args.command == "record":
        lines = [f"{case_id}\t{result}" for case_id, result in record_tests(args.tests)]
        lines += [
            f"{case_id}\t{result}" for case_id, result in record_random(args.seed, args.count)
        ]
        args.output.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"recorded {len(lines)} cases to {args.output}")
    else:
        old = dict(line.split("\t", 1) for line in args.old.read_text("utf-8").splitlines())
        new = dict(line.split("\t", 1) for line in args.new.read_text("utf-8").splitlines())
        if old.keys() != new.keys():
            raise SystemExit(
                f"the recordings cover different cases: {len(old.keys() - new.keys())} only in "
                f"{args.old}, {len(new.keys() - old.keys())} only in {args.new}"
            )

        differences = [case_id for case_id in old if old[case_id] != new[case_id]]
        for case_id in differences[:20]:
            print(f"{case_id}:\n  old: {old[case_id][:200]}\n  new: {new[case_id][:200]}")

        errors = sum(result.startswith("ERR ") for result in old.values())
        print(f"compared {len(old)} cases ({errors} of them errors): {len(differences)} differ")
        if differences:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
