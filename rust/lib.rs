#![allow(clippy::too_many_arguments)]

mod decoder;
mod encoder;
mod reader;
mod types;
mod utils;

use pyo3::prelude::pymodule;

/// A Python module implemented in Rust.
#[pymodule]
mod _cbor2 {
    use crate::types::decode_error_at;
    use pyo3::buffer::PyBuffer;
    use pyo3::exceptions::PyTypeError;
    use pyo3::prelude::*;
    use pyo3::sync::PyOnceLock;
    use pyo3::types::{PyBytes, PyMapping};
    use std::mem::take;

    #[pymodule_export]
    use crate::encoder::CBOREncoder;

    #[pymodule_export]
    use crate::encoder::shareable_encoder;

    #[pymodule_export]
    use crate::decoder::CBORDecoder;

    #[pymodule_export]
    use crate::decoder::shareable_decoder;

    #[pymodule_export]
    use crate::reader::CBORToken;

    #[pymodule_export]
    use crate::reader::CBORTokenReader;

    #[pymodule_export]
    use crate::types::CBORTag;

    #[pymodule_export]
    use crate::types::CBORPreEncoded;

    #[pymodule_export]
    use crate::types::CBORSimpleValue;

    #[cfg(not(Py_3_15))]
    #[pymodule_export]
    use crate::types::FrozenDict;

    use crate::types::UndefinedType;

    #[pymodule_export]
    use crate::types::CBORError;

    #[pymodule_export]
    use crate::types::CBOREncodeError;

    #[pymodule_export]
    use crate::types::CBOREncodeTypeError;

    #[pymodule_export]
    use crate::types::CBOREncodeValueError;

    #[pymodule_export]
    use crate::types::CBORDecodeError;

    #[pymodule_export]
    use crate::types::CBORDecodeEOF;

    pub static SYS_MAXSIZE: PyOnceLock<u64> = PyOnceLock::new();
    pub static UNDEFINED: PyOnceLock<Py<UndefinedType>> = PyOnceLock::new();
    pub static BREAK_MARKER: PyOnceLock<Py<PyAny>> = PyOnceLock::new();

    ///  Deserialize an object from an open file.
    ///
    /// :param fp: the file to read from (any file-like object opened for reading in binary mode)
    /// :param tag_hook:
    ///     callable that takes 2 arguments: the decoder instance, and the :class:`.CBORTag`
    ///     to be decoded. This callback is invoked for any tags for which there is no
    ///     specific decoder. The return value is substituted for the :class:`.CBORTag`
    ///     object in the deserialized output
    /// :param object_hook:
    ///     callable that takes 2 arguments: the decoder instance, and a dictionary. This
    ///     callback is invoked for each deserialized :class:`dict` object. The return value
    ///     is substituted for the dict in the deserialized output.
    /// :param array_hook:
    ///     callable that takes 2 arguments: the decoded array (a :class:`list`, or a
    ///     :class:`tuple` when ``immutable`` is true), and a boolean that is :data:`True` if
    ///     the array used indefinite-length encoding. This callback is invoked for each
    ///     deserialized array, and its return value is substituted for the array in the
    ///     deserialized output. It allows callers to preserve the distinction between
    ///     definite- and indefinite-length arrays, which is otherwise lost after decoding.
    /// :param indefinite_string_hook:
    ///     callable that takes 2 arguments: the decoded string (a :class:`bytes` for a byte
    ///     string, or a :class:`str` for a text string), and a :class:`tuple` holding the
    ///     length in bytes of each chunk, in encoding order. This callback is invoked only for
    ///     strings that used indefinite-length encoding, and its return value is substituted
    ///     for the string in the deserialized output. Definite-length strings never invoke it.
    /// :param indefinite_map_hook:
    ///     callable that takes 1 argument: the decoded map (a :class:`dict`, or a
    ///     :class:`frozendict` when it is decoded as immutable). This callback is invoked only
    ///     for maps that used indefinite-length encoding, before ``object_hook``, and its
    ///     return value is substituted for the map (and passed to ``object_hook``, if set).
    ///     Definite-length maps never invoke it.
    /// :param semantic_decoders:
    ///     An optional mapping for overriding the decoding for select semantic tags.
    ///     The value is a mapping of semantic tags (integers) to callables that take
    ///     the decoder instance as the sole argument.
    /// :param str_errors:
    ///     determines how to handle unicode decoding errors (see the `Error Handlers`_
    ///     section in the standard library documentation for details)
    /// :param read_size: minimum amount of bytes to read at once
    ///     (ignored if ``fp`` is not seekable)
    /// :param max_depth:
    ///     maximum allowed depth for nested containers
    /// :param allow_indefinite:
    ///     if :data:`False`, raise a :exc:`CBORDecodeError` when encountering an indefinite-length
    ///     string or container in the input stream
    /// :param allow_duplicate_keys:
    ///     if :data:`False`, raise a :exc:`CBORDecodeError` when a map key that has already been
    ///     decoded in the same map is encountered
    /// :param duplicate_keys:
    ///     what to do when a map key occurs more than once in the same map: ``"error"``,
    ///     ``"first"``, ``"last"`` or a callable (see :class:`CBORDecoder`)
    /// :param allow_non_preferred:
    ///     if :data:`False`, raise a :exc:`CBORDecodeError` when encountering a head or float
    ///     that does not use preferred serialization (see :class:`CBORDecoder`)
    /// :param strict_hashable_types:
    ///     if :data:`True`, raise a :exc:`CBORDecodeError` when a map key or a set element is
    ///     anything other than a text string or a byte string (this prevents attackers from
    ///     crafting maps or sets with colliding hashes as a denial-of-service attack)
    /// :param immutable:
    ///     if :data:`True`, return immutable objects (e.g. :class:`frozenset` and :class:`tuple`)
    ///     instead of mutable objects (e.g. :class:`list` and :class:`dict`)
    /// :return:
    ///     the deserialized object
    ///
    /// .. _Error Handlers: https://docs.python.org/3/library/codecs.html#error-handlers
    #[pyfunction]
    #[pyo3(signature = (
        fp,
        *,
        tag_hook = None,
        object_hook = None,
        array_hook = None,
        indefinite_string_hook = None,
        indefinite_map_hook = None,
        semantic_decoders = None,
        str_errors = "strict",
        read_size = 4096,
        max_depth = 400,
        allow_indefinite = true,
        allow_duplicate_keys = true,
        duplicate_keys = None,
        allow_non_preferred = true,
        strict_hashable_types = false,
        immutable = false,
    ))]
    fn load<'py>(
        py: Python<'py>,
        fp: &Bound<'py, PyAny>,
        tag_hook: Option<&Bound<'py, PyAny>>,
        object_hook: Option<&Bound<'py, PyAny>>,
        array_hook: Option<&Bound<'py, PyAny>>,
        indefinite_string_hook: Option<&Bound<'py, PyAny>>,
        indefinite_map_hook: Option<&Bound<'py, PyAny>>,
        semantic_decoders: Option<&Bound<'py, PyMapping>>,
        str_errors: &str,
        read_size: usize,
        max_depth: usize,
        allow_indefinite: bool,
        allow_duplicate_keys: bool,
        duplicate_keys: Option<&Bound<'py, PyAny>>,
        allow_non_preferred: bool,
        strict_hashable_types: bool,
        immutable: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let mut decoder = CBORDecoder::new(
            py,
            fp,
            tag_hook,
            object_hook,
            array_hook,
            indefinite_string_hook,
            indefinite_map_hook,
            semantic_decoders,
            str_errors,
            read_size,
            max_depth,
            allow_indefinite,
            allow_duplicate_keys,
            duplicate_keys,
            allow_non_preferred,
            strict_hashable_types,
        )?;
        decoder.decode(py, immutable)
    }

    /// Deserialize an object from a bytestring.
    ///
    /// :param data:
    ///     the bytestring (or any object implementing the buffer protocol) to deserialize
    ///
    ///     .. note:: Types other than :class:`bytes` will be converted to :class:`bytes`, involving
    ///               memory copying.
    /// :param tag_hook:
    ///     callable that takes 2 arguments: the decoder instance, and the :class:`.CBORTag`
    ///     to be decoded. This callback is invoked for any tags for which there is no
    ///     built-in decoder. The return value is substituted for the :class:`.CBORTag`
    ///     object in the deserialized output
    /// :param object_hook:
    ///     callable that takes 2 arguments: the decoder instance, and a dictionary. This
    ///     callback is invoked for each deserialized :class:`dict` object. The return value
    ///     is substituted for the dict in the deserialized output.
    /// :param array_hook:
    ///     callable that takes 2 arguments: the decoded array (a :class:`list`, or a
    ///     :class:`tuple` when ``immutable`` is true), and a boolean that is :data:`True` if
    ///     the array used indefinite-length encoding. This callback is invoked for each
    ///     deserialized array, and its return value is substituted for the array in the
    ///     deserialized output. It allows callers to preserve the distinction between
    ///     definite- and indefinite-length arrays, which is otherwise lost after decoding.
    /// :param indefinite_string_hook:
    ///     callable that takes 2 arguments: the decoded string (a :class:`bytes` for a byte
    ///     string, or a :class:`str` for a text string), and a :class:`tuple` holding the
    ///     length in bytes of each chunk, in encoding order. This callback is invoked only for
    ///     strings that used indefinite-length encoding, and its return value is substituted
    ///     for the string in the deserialized output. Definite-length strings never invoke it.
    /// :param indefinite_map_hook:
    ///     callable that takes 1 argument: the decoded map (a :class:`dict`, or a
    ///     :class:`frozendict` when it is decoded as immutable). This callback is invoked only
    ///     for maps that used indefinite-length encoding, before ``object_hook``, and its
    ///     return value is substituted for the map (and passed to ``object_hook``, if set).
    ///     Definite-length maps never invoke it.
    /// :param semantic_decoders:
    ///     An optional mapping for overriding the decoding for select semantic tags.
    ///     The value is a mapping of semantic tags (integers) to callables that take
    ///     the decoder instance as the sole argument.
    /// :param str_errors:
    ///     determines how to handle unicode decoding errors (see the `Error Handlers`_
    ///     section in the standard library documentation for details)
    /// :param max_depth:
    ///     maximum allowed depth for nested containers
    /// :param allow_indefinite:
    ///     if :data:`False`, raise a :exc:`CBORDecodeError` when encountering an indefinite-length
    ///     string or container in the input stream
    /// :param allow_duplicate_keys:
    ///     if :data:`False`, raise a :exc:`CBORDecodeError` when a map key that has already been
    ///     decoded in the same map is encountered
    /// :param duplicate_keys:
    ///     what to do when a map key occurs more than once in the same map: ``"error"``,
    ///     ``"first"``, ``"last"`` or a callable (see :class:`CBORDecoder`)
    /// :param allow_non_preferred:
    ///     if :data:`False`, raise a :exc:`CBORDecodeError` when encountering a head or float
    ///     that does not use preferred serialization (see :class:`CBORDecoder`)
    /// :param allow_trailing_data:
    ///     if :data:`False`, raise a :exc:`CBORDecodeError` when ``data`` holds more bytes after
    ///     the decoded data item
    /// :param strict_hashable_types:
    ///     if :data:`True`, raise a :exc:`CBORDecodeError` when a map key or a set element is
    ///     anything other than a text string or a byte string (this prevents attackers from
    ///     crafting maps or sets with colliding hashes as a denial-of-service attack)
    /// :param immutable:
    ///     if :data:`True`, return immutable objects (e.g. :class:`frozenset` and :class:`tuple`)
    ///     instead of mutable objects (e.g. :class:`list` and :class:`dict`)
    /// :return:
    ///     the deserialized object
    ///
    /// .. _Error Handlers: https://docs.python.org/3/library/codecs.html#error-handlers
    #[pyfunction]
    #[pyo3(signature = (
        data,
        *,
        tag_hook = None,
        object_hook = None,
        array_hook = None,
        indefinite_string_hook = None,
        indefinite_map_hook = None,
        semantic_decoders = None,
        str_errors = "strict",
        max_depth = 400,
        allow_indefinite = true,
        allow_duplicate_keys = true,
        duplicate_keys = None,
        allow_non_preferred = true,
        allow_trailing_data = true,
        strict_hashable_types = false,
        immutable = false,
    ))]
    fn loads<'py>(
        py: Python<'py>,
        data: &Bound<'py, PyAny>,
        tag_hook: Option<&Bound<'py, PyAny>>,
        object_hook: Option<&Bound<'py, PyAny>>,
        array_hook: Option<&Bound<'py, PyAny>>,
        indefinite_string_hook: Option<&Bound<'py, PyAny>>,
        indefinite_map_hook: Option<&Bound<'py, PyAny>>,
        semantic_decoders: Option<&Bound<'py, PyMapping>>,
        str_errors: &str,
        max_depth: usize,
        allow_indefinite: bool,
        allow_duplicate_keys: bool,
        duplicate_keys: Option<&Bound<'py, PyAny>>,
        allow_non_preferred: bool,
        allow_trailing_data: bool,
        strict_hashable_types: bool,
        immutable: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let bytes = if let Ok(bytes) = data.cast::<PyBytes>() {
            bytes.clone()
        } else if let Ok(pybuf) = PyBuffer::<u8>::get(data) {
            PyBytes::new_with(py, pybuf.item_count(), |target| {
                pybuf.copy_to_slice(py, target)
            })?
        } else {
            return Err(PyTypeError::new_err(format!(
                "a bytes-like object is required, not '{}'",
                data.get_type().qualname()?
            )));
        };

        let mut decoder = CBORDecoder::new_internal(
            py,
            None,
            Some(bytes),
            tag_hook,
            object_hook,
            array_hook,
            indefinite_string_hook,
            indefinite_map_hook,
            semantic_decoders,
            str_errors,
            0,
            max_depth,
            allow_indefinite,
            allow_duplicate_keys,
            duplicate_keys,
            allow_non_preferred,
            strict_hashable_types,
        )?;
        let value = decoder.decode(py, immutable)?;
        let trailing = decoder.unread_bytes();
        if !allow_trailing_data && trailing > 0 {
            return Err(decode_error_at(
                py,
                &format!("{trailing} bytes of trailing data after the data item"),
                decoder.consumed_bytes(),
                false,
            ));
        }
        Ok(value)
    }

    /// Serialize an object to a file.
    ///
    /// :param obj:
    ///     the object to serialize
    /// :param fp:
    ///     the file to write to (any file-like object opened for writing in binary mode)
    /// :param datetime_as_timestamp:
    ///     set to ``True`` to serialize datetimes as UNIX timestamps (this makes datetimes
    ///     more concise on the wire, but loses the timezone information)
    /// :param timezone:
    ///     the default timezone to use for serializing naive datetimes; if this is not
    ///     specified naive datetimes will throw a :exc:`ValueError` when encoding is attempted
    /// :param value_sharing:
    ///     set to ``True`` to allow more efficient serializing of repeated values
    ///     and, more importantly, cyclic data structures, at the cost of extra
    ///     line overhead
    /// :param encoders:
    ///     An optional mapping for overriding the encoding for select Python types.
    ///     Each key in this mapping should be a Python type object, and the value a callable
    ///     that takes two arguments: the encoder object and the object to encode.
    /// :param default:
    ///     a callable that is called by the encoder with two arguments (the encoder
    ///     instance and the value being encoded) when no suitable encoder has been found,
    ///     and should use the methods on the encoder to encode any objects it wants to add
    ///     to the data stream
    /// :param canonical:
    ///     when ``True``, use "canonical" CBOR representation; this typically involves
    ///     sorting maps, sets, etc. into a pre-determined order ensuring that
    ///     serializations are comparable without decoding
    /// :param date_as_datetime:
    ///     set to ``True`` to serialize date objects as datetimes (CBOR tag 0), which was
    ///     the default behavior in previous releases (cbor2 <= 4.1.2).
    /// :param string_referencing:
    ///     set to ``True`` to allow more efficient serializing of repeated string values
    /// :param indefinite_containers:
    ///     encode containers as indefinite (use stop code instead of specifying length)
    /// :param max_depth:
    ///     maximum number of nested arrays, maps and semantic tags (a set counts as two: tag 258
    ///     and its array); a deeper value raises :exc:`CBOREncodeValueError`
    #[pyfunction]
    #[pyo3(signature = (
        obj,
        fp,
        *,
        datetime_as_timestamp = false,
        timezone = None,
        value_sharing = false,
        encoders = None,
        default = None,
        canonical = false,
        date_as_datetime = false,
        string_referencing = false,
        indefinite_containers = false,
        max_depth = 100000
    ))]
    fn dump<'py>(
        py: Python<'py>,
        obj: &Bound<'py, PyAny>,
        fp: &Bound<'py, PyAny>,
        datetime_as_timestamp: bool,
        timezone: Option<&Bound<'py, PyAny>>,
        value_sharing: bool,
        encoders: Option<&Bound<'py, PyMapping>>,
        default: Option<&Bound<'py, PyAny>>,
        canonical: bool,
        date_as_datetime: bool,
        string_referencing: bool,
        indefinite_containers: bool,
        max_depth: usize,
    ) -> PyResult<()> {
        let encoder = CBOREncoder::new(
            fp,
            datetime_as_timestamp,
            timezone,
            value_sharing,
            encoders,
            default,
            canonical,
            date_as_datetime,
            string_referencing,
            indefinite_containers,
            max_depth,
        )?;
        let instance = Bound::new(py, encoder)?;
        CBOREncoder::encode(&instance, obj)
    }

    /// Serialize an object to a bytestring.
    ///
    /// :param obj:
    ///     the object to serialize
    /// :param datetime_as_timestamp:
    ///     set to ``True`` to serialize datetimes as UNIX timestamps (this makes datetimes
    ///     more concise on the wire, but loses the timezone information)
    /// :param timezone:
    ///     the default timezone to use for serializing naive datetimes; if this is not
    ///     specified naive datetimes will throw a :exc:`ValueError` when encoding is
    ///     attempted
    /// :param value_sharing:
    ///     set to ``True`` to allow more efficient serializing of repeated values
    ///     and, more importantly, cyclic data structures, at the cost of extra
    ///     line overhead
    /// :param encoders:
    ///     An optional mapping for overriding the encoding for select Python types.
    ///     Each key in this mapping should be a Python type object, and the value a callable
    ///     that takes two arguments: the encoder object and the object to encode.
    /// :param default:
    ///     a callable that is called by the encoder with two arguments (the encoder
    ///     instance and the value being encoded) when no suitable encoder has been found,
    ///     and should use the methods on the encoder to encode any objects it wants to add
    ///     to the data stream
    /// :param canonical:
    ///     when ``True``, use "canonical" CBOR representation; this typically involves
    ///     sorting maps, sets, etc. into a pre-determined order ensuring that
    ///     serializations are comparable without decoding
    /// :param date_as_datetime:
    ///     set to ``True`` to serialize date objects as datetimes (CBOR tag 0), which was
    ///     the default behavior in previous releases (cbor2 <= 4.1.2).
    /// :param string_referencing:
    ///     set to ``True`` to allow more efficient serializing of repeated string values
    /// :param indefinite_containers:
    ///     encode containers as indefinite (use stop code instead of specifying length)
    /// :param max_depth:
    ///     maximum number of nested arrays, maps and semantic tags (a set counts as two: tag 258
    ///     and its array); a deeper value raises :exc:`CBOREncodeValueError`
    /// :return: the serialized output
    #[pyfunction]
    #[pyo3(signature = (
        obj,
        *,
        datetime_as_timestamp = false,
        timezone = None,
        value_sharing = false,
        encoders = None,
        default = None,
        canonical = false,
        date_as_datetime = false,
        string_referencing = false,
        indefinite_containers = false,
        max_depth = 100000
    ))]
    fn dumps<'py>(
        py: Python<'py>,
        obj: &Bound<'py, PyAny>,
        datetime_as_timestamp: bool,
        timezone: Option<&Bound<'_, PyAny>>,
        value_sharing: bool,
        encoders: Option<&Bound<'py, PyMapping>>,
        default: Option<&Bound<'_, PyAny>>,
        canonical: bool,
        date_as_datetime: bool,
        string_referencing: bool,
        indefinite_containers: bool,
        max_depth: usize,
    ) -> PyResult<Vec<u8>> {
        let encoder = CBOREncoder::new_internal(
            None,
            datetime_as_timestamp,
            timezone,
            value_sharing,
            encoders,
            default,
            canonical,
            date_as_datetime,
            string_referencing,
            indefinite_containers,
            max_depth,
        )?;
        let instance = Bound::new(py, encoder)?;
        CBOREncoder::encode(&instance, obj)?;
        Ok(take(&mut instance.borrow_mut().buffer))
    }

    #[pymodule_init]
    fn init(m: &Bound<'_, PyModule>) -> PyResult<()> {
        // Register cbor2.FrozenDict as a Mapping subclass
        let py = m.py();

        #[cfg(not(Py_3_15))]
        {
            let frozen_dict_type = py.get_type::<FrozenDict>();
            py.import("collections.abc")?
                .getattr("Mapping")?
                .call_method1("register", (frozen_dict_type,))?;
        }

        let undefined = Bound::new(py, UndefinedType)?;
        m.add("undefined", undefined.clone())?;
        UNDEFINED.get_or_init(py, || undefined.unbind());

        BREAK_MARKER.get_or_try_init(py, || {
            py.import("builtins")?
                .getattr("object")?
                .call0()
                .map(Bound::unbind)
        })?;
        SYS_MAXSIZE.get_or_try_init(py, || py.import("sys")?.getattr("maxsize")?.extract())?;

        Ok(())
    }
}
