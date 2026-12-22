Basic usage
===========

.. py:currentmodule:: cbor2

Serializing and deserializing with cbor2 is pretty straightforward::

    from cbor2 import dump, dumps, load, loads

    # Serialize an object as a bytestring
    data = dumps(['hello', 'world'])

    # Deserialize a bytestring
    obj = loads(data)

    # Efficiently deserialize from a file
    with open('input.cbor', 'rb') as fp:
        obj = load(fp)

    # Efficiently serialize an object to a file
    with open('output.cbor', 'wb') as fp:
        dump(obj, fp)

Some data types, however, require extra considerations, as detailed below.

Decoding concatenated objects
-----------------------------

A CBOR sequence consists of encoded objects concatenated without separators. To decode
one object at a time, use a :class:`CBORDecoder` and check for EOF **between** objects:

.. code-block:: python
    :name: sequence-reader

    from cbor2 import CBORDecoder

    def decode_sequence(fp):
        decoder = CBORDecoder(fp)
        while fp.peek(1):
            yield decoder.decode()

For a file containing a CBOR sequence:

.. code-block:: python
    :name: sequence-file

    with open("sequence.cbor", "rb") as fp:
        for value in decode_sequence(fp):
            print(value)

For bytes already in memory, wrap :class:`io.BytesIO` to provide ``peek()``:

.. code-block:: python
    :name: sequence-memory

    from io import BufferedReader, BytesIO
    from cbor2 import dumps

    data = dumps(1) + dumps("hello") + dumps(None)
    with BufferedReader(BytesIO(data)) as fp:
        print(list(decode_sequence(fp)))  # [1, 'hello', None]

This recipe expects a blocking binary :class:`io.BufferedReader`, such as the file returned
by ``open(path, "rb")``. Check and decode through the same buffered stream, not its underlying
raw stream. On seekable streams, the decoder may read ahead and then seek back after each
object; on non-seekable streams, it reads only the bytes needed for that object.

An empty stream yields no objects. Do not catch :exc:`CBORDecodeEOF` to end the loop:
EOF during an object means truncated data and must remain an error. Malformed objects likewise
raise :exc:`CBORDecodeError`. This is not a recipe for non-blocking input: a temporary lack of
bytes is not the end of the sequence.

Date/time handling
------------------

The CBOR specification does not support naïve datetimes (that is, datetimes where ``tzinfo`` is
missing). When the encoder encounters such a datetime, it needs to know which timezone it belongs
to. To this end, you can specify a default timezone by passing a :class:`~datetime.tzinfo` instance
to :func:`dump`/:func:`dumps` call as the ``timezone`` argument.
Decoded datetimes are always timezone aware.

By default, datetimes are serialized in a manner that retains their timezone offsets. You can
optimize the data stream size by passing ``datetime_as_timestamp=False`` to
:func:`dump`/:func:`dumps`, but this causes the timezone offset
information to be lost.

In versions prior to 4.2 the encoder would convert a ``datetime.date`` object into a
``datetime.datetime`` prior to writing. This can cause confusion on decoding so this has been
disabled by default in the next version. The behaviour can be re-enabled as follows::

    from cbor2 import dumps
    from datetime import date, timezone

    # Serialize dates as datetimes
    encoded = dumps(date(2019, 10, 28), timezone=timezone.utc, date_as_datetime=True)

A default timezone offset must be provided also.

Cyclic (recursive) data structures
----------------------------------

If the encoder encounters a shareable object (ie. list or dict) that it has seen before, it will
by default raise :exc:`CBOREncodeError` indicating that a cyclic reference has been
detected and value sharing was not enabled. CBOR has, however, an extension specification that
allows the encoder to reference a previously encoded value without processing it again. This makes
it possible to serialize such cyclic references, but value sharing has to be enabled by passing
``value_sharing=True`` to :func:`dump`/:func:`dumps`.

.. warning:: Support for value sharing is rare in other CBOR implementations, so think carefully
    whether you want to enable it. It also causes some line overhead, as all potentially shareable
    values must be tagged as such.

String references
-----------------

When ``string_referencing=True`` is passed to
:func:`dump`/:func:`dumps`, if the encoder would encode a string that
it has previously encoded and where a reference would be shorter than the encoded string, it
instead encodes a reference to the nth sufficiently long string already encoded.

.. warning:: Support for string referencing is rare in other CBOR implementations, so think
    carefully whether you want to enable it.

Decoder support for semantic tags
---------------------------------

Below is a list of supported semantic tags for decoding.

===== ======================================== ====================================================
Tag   Semantics                                Python type(s)
===== ======================================== ====================================================
0     Standard datetime string                 :class:`datetime.datetime`
1     Epoch-based datetime                     :class:`datetime.datetime`
2     Positive bignum                          :class:`int`
3     Negative bignum                          :class:`int`
4     Decimal fraction                         :class:`decimal.Decimal`
5     Bigfloat                                 :class:`decimal.Decimal`
25    String reference                         :class:`str` / :class:`bytes`
28    Mark shared value                        N/A
29    Reference shared value                   N/A
30    Rational number                          :class:`fractions.Fraction`
35    Regular expression                       :class:`re.Pattern` (result of ``re.compile(...)``)
36    MIME message                             :class:`email.message.Message`
37    Binary UUID                              :class:`uuid.UUID`
52    IPv4 address/network                     :class:`ipaddress.IPv4Address`,
                                               :class:`ipaddress.IPv4Network` or
                                               :class:`ipaddress.IPv4Interface`
54    IPv6 address/network                     :class:`ipaddress.IPv6Address`,
                                               :class:`ipaddress.IPv6Network` or
                                               :class:`ipaddress.IPv6Interface`
100   Epoch-based date                         :class:`datetime.date`
256   String reference namespace               N/A
258   Set of unique items                      :class:`set`
260   Network address (**DEPRECATED**)         :class:`ipaddress.IPv4Address` or
                                               :class:`ipaddress.IPv4Address`
261   Network prefix (**DEPRECATED)**)         :class:`ipaddress.IPv4Network`,
                                               :class:`ipaddress.IPv4Interface`,
                                               :class:`ipaddress.IPv6Network` or
                                               :class:`ipaddress.IPv6Interface`
1004  ISO formatted date string                :class:`datetime.date`
43000 Single complex number                    :class:`complex`
55799 Self-Described CBOR                      object
===== ======================================== ====================================================

Any unsupported semantic tags encountered by the decoder will be decoded as :class:`CBORTag`
objects.

Encoder support for built-in CBOR types
---------------------------------------

Below is the list of Python types encoded as various major CBOR tags or special
values.

================================= ========= ===============================
Python type                       Major tag Subtype
================================= ========= ===============================
:class:`int`                      0 or 1
:class:`bytes`                    2
:class:`bytearray`                2
:class:`str`                      3
:class:`list`                     4
:class:`tuple`                    4
:class:`collections.abc.Sequence` 4
:class:`dict`                     5
:class:`collections.abc.Mapping`  5
:class:`bool`                     7         20 (``False``) or 21 (``True``)
:data:`None`                      7         22
:data:`undefined`                 7         23
:class:`float`                    7         27
================================= ========= ===============================

Encoder semantic tag support
----------------------------

Below is the list of Python types and the semantic tags they're encoded as.

================================= =========================================
Python type                       Semantic tag
================================= =========================================
:class:`complex`                  43000
:class:`datetime.datetime`        0 or 1, depending on the
                                  ``datetime_as_timestamp`` setting
:class:`datetime.date`            1004, 100, 1 or 0, depending on the
                                  ``date_as_datetime`` and
                                  ``datetime_as_timestamp`` settings
:class:`decimal.Decimal`          4 (unless NaN or infinities, which are
                                  encoded as floats)
:class:`fractions.Fraction`       30
:class:`frozenset`                258
:class:`re.Pattern`               35
:class:`email.mime.text.MIMEText` 35
:class:`ipaddress.IPv4Address`    52
:class:`ipaddress.IPv4Interface`  52
:class:`ipaddress.IPv4Network`    52
:class:`ipaddress.IPv6Address`    54
:class:`ipaddress.IPv6Interface`  54
:class:`ipaddress.IPv6Network`    54
:class:`set`                      258
:class:`uuid.UUID`                37
================================= =========================================

If you want to write a file that is detected as CBOR by the Unix ``file`` utility, wrap your data
in a :class:`CBORTag` object like so::

    from cbor2 import dump, CBORTag

    with open('output.cbor', 'wb') as fp:
        dump(CBORTag(55799, obj), fp)

This will be ignored on decode and the original data content will be returned.

Strict decoding
---------------

By default, the decoder accepts every well-formed CBOR data item, however it is encoded. The
following options make it stricter. Each of them is off by default.

``allow_indefinite=False``
    Rejects indefinite-length strings, arrays and maps.

``allow_non_preferred=False``
    Rejects any head whose argument (an integer, a length, a tag number or a simple value) is not
    encoded in the fewest possible bytes, and any float that could have been encoded in fewer
    bytes without changing its value (compared bit for bit, so the sign of zero and NaN payloads
    count). These are the head-level rules of preferred serialization in
    `RFC 8949 section 4.1 <https://www.rfc-editor.org/rfc/rfc8949.html#section-4.1>`_. The rule
    that integers fitting in major types 0 and 1 should not be encoded as bignums (tags 2 and 3)
    is not checked.

``allow_trailing_data=False`` (:func:`loads` only)
    Rejects input that has more bytes after the decoded data item.

``duplicate_keys``
    Decides what happens when a key occurs more than once in the same map
    (`RFC 8949 section 5.6 <https://www.rfc-editor.org/rfc/rfc8949.html#section-5.6>`_):

    * ``"last"`` (the default): each occurrence replaces the previous value
    * ``"first"``: later occurrences are ignored
    * ``"error"``: a :exc:`CBORDecodeError` is raised (the same as ``allow_duplicate_keys=False``)
    * a callable: called as ``hook(key, kept_value, new_value)`` for every repeated key; its
      return value is kept, and an exception it raises aborts decoding. This can be used to
      record duplicates while decoding on.

    When ``duplicate_keys`` is given, it also applies to the elements of sets (semantic tag
    258), each element counting as a key mapped to itself. Without it, sets keep collapsing equal
    elements silently, as before.

Errors raised by these checks report the absolute byte offset of the offending head in their
message and in an ``offset`` attribute::

    >>> from cbor2 import CBORDecodeError, loads
    >>> try:
    ...     loads(bytes.fromhex("82011801"), allow_non_preferred=False)
    ... except CBORDecodeError as exc:
    ...     print(exc, exc.offset)
    error decoding unsigned integer: non-preferred serialization: argument 1 encoded in 1 bytes (at offset 2) 2

The decoder keeps an explicit stack instead of recursing, so the nesting depth of the input is
limited only by the ``max_depth`` option (400 by default), which can be raised as far as memory
allows.

Reading tokens
--------------

:class:`CBORTokenReader` reads a buffer one token at a time instead of decoding whole values.
A token is the head of a data item (plus the payload of a definite-length string), reported as a
:class:`CBORToken` with its major type, argument, decoded scalar value, absolute ``start`` and
``end`` offsets, the number of bytes in its head and whether it is indefinite-length or uses
preferred serialization. Containers are not assembled: an array head is followed by the tokens of
its items, an indefinite-length string by its chunks and a break stop code. This is the building
block for decoders that need rules of their own, or the exact bytes of a data item (for example to
hash them)::

    >>> from cbor2 import CBORTokenReader
    >>> data = bytes.fromhex("8201a1616102")
    >>> reader = CBORTokenReader(data)
    >>> [(token.major_type, token.argument, token.value) for token in reader]
    [(4, 2, None), (0, 1, 1), (5, 1, None), (3, 1, 'a'), (0, 2, 2)]
    >>> reader.position = 2
    >>> start, end = reader.skip_item()
    >>> data[start:end]
    b'\xa1aa\x02'

:meth:`CBORTokenReader.skip_item` consumes one complete data item, however deeply nested, without
building any values and returns its offsets. The reader accepts ``allow_indefinite`` and
``allow_non_preferred`` like the decoder; its errors carry an ``offset`` attribute, and a failed
read leaves the position unchanged.

Splicing pre-encoded data
-------------------------

Wrap already encoded CBOR in :class:`CBORPreEncoded` to have the encoder copy it into the output
verbatim, wherever the wrapper appears in the encoded value::

    >>> from cbor2 import CBORPreEncoded, dumps
    >>> dumps([1, CBORPreEncoded(bytes.fromhex("1802"))]).hex()
    '82011802'

This preserves the exact bytes of items that are covered by a hash or signature, or that were
encoded by other means. The bytes are not checked, so they should hold exactly one well-formed
data item. Pre-encoded data takes no part in value sharing or string referencing.

Preferred and canonical serialization
-------------------------------------

The encoder always writes integer arguments, lengths and tag numbers in their shortest form, and
writes strings, arrays and maps with definite lengths unless ``indefinite_containers=True``.
Floats are written as doubles (8 bytes) unless ``canonical=True``, which writes each float in the
shortest of the half, single and double formats that holds it exactly; NaN is always written as
the half-precision quiet NaN ``f97e00`` and infinities in half precision. ``canonical=True``
also sorts map keys and set elements by the length of their encoding first and then by the
encoded bytes (the "canonical CBOR" ordering of RFC 7049 section 3.9). This is not the bytewise
lexicographic key order of the core deterministic encoding of RFC 8949 section 4.2.1, so callers
that need that order (or any order of their own) should pass the keys in that order with
``canonical=False``, which keeps the iteration order of the mapping.

Nesting depth
-------------

Like the decoder, the encoder keeps an explicit stack instead of recursing, so the depth of the
values it can encode does not depend on the size of the native stack. It is limited by the
``max_depth`` option of :func:`dumps`, :func:`dump` and :class:`CBOREncoder` instead, which
defaults to 100,000 levels. A value nested deeper raises :exc:`CBOREncodeValueError` ("maximum
container nesting depth (100000) exceeded") before anything of the offending container is written;
the levels already open are unwound, so the encoder can be used again afterwards. This holds for
the outermost :meth:`~CBOREncoder.encode` call: a hook that catches the error from a nested
:meth:`~CBOREncoder.encode` and carries on leaves the array and map heads that the nested call
already wrote in the output, as with any other error a hook catches.

``max_depth`` counts arrays, maps and semantic tags (including those the encoder writes for
standard types, such as tag 2 around a bignum; a set is tag 258 around an array, so two levels)
much as the decoder's ``max_depth`` does, but the two counts are not identical. The encoder also
counts empty containers, which the decoder does not, so it is the stricter of the two there. The
decoder counts two tags the encoder does not: the string namespace tag 256 that
``string_referencing=True`` puts around the outermost container (one extra level), and the
shareable tag 28 that ``value_sharing=True`` puts around each set's array (one extra level per
nested set). Output written with those options may need a larger ``max_depth`` to read back.

The limit exists for containers that never end: a custom :class:`~collections.abc.Sequence` or
:class:`~collections.abc.Mapping` whose element is a fresh instance of itself has no cycle for the
encoder to detect, and would otherwise grow the stack until memory runs out. Each open level
costs a 48-byte stack frame plus the iterator over its container and, without value sharing, a
cycle detection entry: about 200 bytes for nested lists, and 400 to 1,300 bytes for a lazily
generated container whose instances the encoder keeps alive. With the default, such a value fails
after roughly 0.1 to 0.2 seconds and 40 to 130 MB in our measurements, while values more than ten
times deeper than the recursive encoder could handle (it failed below 10,000 levels on an 8 MB
stack) still encode. Pass a larger
``max_depth`` to encode deeper values, for example ``max_depth=1_000_000`` for a million nested
lists, and raise the decoder's ``max_depth`` accordingly to read them back.

Recursion that goes through Python code, such as an ``encoders`` or ``default`` hook calling
:meth:`CBOREncoder.encode` for a nested value, is bounded by the interpreter's recursion limit
and raises :exc:`RecursionError` when that is exceeded. Levels opened by such hooks count towards
``max_depth`` as well.

Use Cases
---------

Here are some things that the cbor2 library could be (and in some cases, is being) used for:

- Experimenting with network protocols based on CBOR encoding
- Designing new data storage formats
- Submitting binary documents to ElasticSearch without base64 encoding overhead
- Storing and validating file metadata in a secure backup system
- RPC which supports Decimals with low overhead
