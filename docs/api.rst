API reference
=============

Encoding
--------

.. autofunction:: cbor2.dumps
.. autofunction:: cbor2.dump
.. autoclass:: cbor2.CBOREncoder
.. autodecorator:: cbor2.shareable_encoder

Decoding
--------

.. autofunction:: cbor2.loads
.. autofunction:: cbor2.load
.. autoclass:: cbor2.CBORDecoder
.. autodecorator:: cbor2.shareable_decoder
.. autoclass:: cbor2.CBORTokenReader
    :members: peek_token, read_token, skip_item, position, end, at_end, data
.. autoclass:: cbor2.CBORToken
    :members:

Types
-----

.. autoclass:: cbor2.CBORSimpleValue
.. autoclass:: cbor2.CBORTag
.. autoclass:: cbor2.CBORPreEncoded
.. autoclass:: cbor2.frozendict
.. data:: cbor2.undefined

    A singleton representing the CBOR "undefined" value.

Type aliases
------------

.. type:: SemanticDecoderCallback
    :canonical: ~collections.abc.Callable[[Any, bool], Any]

    The common type of callbacks accepted in the ``semantic_decoders`` decoder option.
.. type:: ShareableDecoderInitializer
    :canonical: ~collections.abc.Callable[[bool], tuple[Any, ShareableDecoderCallback]]

    A two-phase decoder callback accepted in the ``semantic_decoders`` decoder option.
.. type:: ShareableDecoderCallback
    :canonical: ~collections.abc.Callable[[Any], Any]

    Type of the callback returned by a :type:`ShareableDecoderInitializer`
.. type:: ObjectHook
    :canonical: ~collections.abc.Callable[[collections.abc.Mapping[Any, Any]], Any]

    Type of the callback needed for the ``object_hook`` decoder option.
.. type:: ArrayHook
    :canonical: ~collections.abc.Callable[[collections.abc.Sequence[Any], bool], Any]

    Type of the callback needed for the ``array_hook`` decoder option.
.. type:: IndefiniteStringHook
    :canonical: ~collections.abc.Callable[[bytes | str, tuple[int, ...]], Any]

    Type of the callback needed for the ``indefinite_string_hook`` decoder option.
.. type:: IndefiniteMapHook
    :canonical: ~collections.abc.Callable[[collections.abc.Mapping[Any, Any]], Any]

    Type of the callback needed for the ``indefinite_map_hook`` decoder option.
.. type:: DuplicateKeyHook
    :canonical: ~collections.abc.Callable[[Any, Any, Any], Any]

    Type of a callable passed as the ``duplicate_keys`` decoder option.
.. type:: DuplicateKeys
    :canonical: ~typing.Literal["error", "first", "last"] | DuplicateKeyHook

    The values accepted by the ``duplicate_keys`` decoder option.
.. type:: TagHook
    :canonical: ~collections.abc.Callable[[CBORTag], Any]

    Type of the callback needed for the ``tag_hook`` decoder option.
.. type:: EncoderHook
    :canonical: ~collections.abc.Callable[[CBOREncoder, Any], Any]

    Type of the callback needed for the ``default`` encoder option.

Exceptions
----------

.. autoexception:: cbor2.CBORError
.. autoexception:: cbor2.CBOREncodeError
.. autoexception:: cbor2.CBOREncodeTypeError
.. autoexception:: cbor2.CBOREncodeValueError
.. autoexception:: cbor2.CBORDecodeError
.. autoexception:: cbor2.CBORDecodeEOF
