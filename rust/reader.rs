//! A token-level CBOR reader.
//!
//! [`CBORTokenReader`] walks an in-memory buffer one data item head at a time and reports each
//! head as a [`CBORToken`] with its absolute byte offsets, the width of its encoded argument and
//! whether it uses preferred serialization (RFC 8949 section 4.1). Unlike [`CBORDecoder`], it
//! builds no containers, so callers can implement their own decoding rules on top of it and slice
//! the original bytes of any data item (for example to hash them).
//!
//! [`CBORDecoder`]: crate::decoder::CBORDecoder

use crate::_cbor2::UNDEFINED;
use crate::types::{CBORSimpleValue, decode_error_at};
use half::f16;
use pyo3::IntoPyObjectExt;
use pyo3::buffer::PyBuffer;
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyString};

/// Why a head could not be read.
pub enum HeadError {
    /// The input ends before the head (or the payload of a definite-length string) does.
    Eof { offset: usize, needed: usize },
    /// The input is not well-formed, or breaks one of the reader's strictness options.
    Invalid { offset: usize, message: String },
}

impl HeadError {
    fn into_pyerr(self, py: Python<'_>) -> PyErr {
        match self {
            HeadError::Eof { offset, needed } => decode_error_at(
                py,
                &format!("premature end of data (needed {needed} more bytes)"),
                offset,
                true,
            ),
            HeadError::Invalid { offset, message } => decode_error_at(py, &message, offset, false),
        }
    }
}

/// The parsed head of a data item.
#[derive(Clone, Copy)]
pub struct Head {
    pub major_type: u8,
    pub subtype: u8,
    /// The argument, or `None` for an indefinite-length head or a break stop code.
    pub argument: Option<u64>,
    /// Number of bytes in the head: 1 plus the width of the argument (0, 1, 2, 4 or 8).
    pub head_length: usize,
    /// Whether the head uses the preferred (shortest) serialization of its argument.
    pub preferred: bool,
}

impl Head {
    #[inline]
    pub fn is_break(&self) -> bool {
        self.major_type == 7 && self.subtype == 31
    }

    #[inline]
    pub fn is_indefinite(&self) -> bool {
        self.subtype == 31 && (2..=5).contains(&self.major_type)
    }
}

/// Returns whether an argument read with the given additional information (0-27) is encoded in the
/// fewest possible bytes.
#[inline]
pub fn argument_is_preferred(subtype: u8, value: u64) -> bool {
    match subtype {
        24 => value >= 24,
        25 => value > 0xff,
        26 => value > 0xffff,
        27 => value > 0xffff_ffff,
        _ => true,
    }
}

/// Returns whether a float encoded in the given width could not have been encoded in a shorter
/// one without changing its value (bit for bit, so NaN payloads and the sign of zero count).
pub fn float_is_preferred(subtype: u8, bits: u64) -> bool {
    match subtype {
        26 => {
            let value = f32::from_bits(bits as u32);
            f16::from_f32(value).to_f32().to_bits() != value.to_bits()
        }
        27 => {
            // Any double that survives a round trip through single precision has a shorter
            // encoding (single, or half if that is exact too)
            let value = f64::from_bits(bits);
            ((value as f32) as f64).to_bits() != value.to_bits()
        }
        _ => true,
    }
}

/// Parses the head of the data item at `offset`.
///
/// This checks everything RFC 8949 requires of a head on its own: additional information values
/// 28-30 are reserved, an indefinite length is only valid for major types 2-5 (and as the break
/// stop code in major type 7), and a two-byte simple value must be at least 32. With
/// `allow_indefinite` false, indefinite-length heads are rejected; with `allow_non_preferred`
/// false, heads whose argument (or float value) could have been encoded in fewer bytes are
/// rejected. A break stop code is returned as a head; whether it is allowed where it appears is
/// up to the caller.
pub fn parse_head(
    data: &[u8],
    offset: usize,
    end: usize,
    allow_indefinite: bool,
    allow_non_preferred: bool,
) -> Result<Head, HeadError> {
    if offset >= end {
        return Err(HeadError::Eof { offset, needed: 1 });
    }
    let initial_byte = data[offset];
    let major_type = initial_byte >> 5;
    let subtype = initial_byte & 31;
    let (argument, width) = match subtype {
        0..24 => (Some(subtype as u64), 0usize),
        24..28 => {
            let width = 1usize << (subtype - 24);
            let start = offset + 1;
            if end - start < width {
                return Err(HeadError::Eof {
                    offset,
                    needed: width - (end - start),
                });
            }
            let mut argument = 0u64;
            for byte in &data[start..start + width] {
                argument = (argument << 8) | *byte as u64;
            }
            (Some(argument), width)
        }
        28..31 => {
            return Err(HeadError::Invalid {
                offset,
                message: format!(
                    "reserved additional information value {subtype} in initial byte 0x{initial_byte:02x}"
                ),
            });
        }
        _ => {
            match major_type {
                0 | 1 | 6 => {
                    return Err(HeadError::Invalid {
                        offset,
                        message: format!(
                            "indefinite length is not allowed for major type {major_type}"
                        ),
                    });
                }
                2..=5 if !allow_indefinite => {
                    return Err(HeadError::Invalid {
                        offset,
                        message: "encountered indefinite length but it has been disabled"
                            .to_string(),
                    });
                }
                _ => {}
            }
            (None, 0)
        }
    };

    let preferred = match (major_type, argument) {
        (7, Some(bits)) if subtype >= 25 => float_is_preferred(subtype, bits),
        (7, Some(value)) if subtype == 24 => {
            if value < 32 {
                return Err(HeadError::Invalid {
                    offset,
                    message: format!("invalid two-byte encoding of simple value {value}"),
                });
            }
            true
        }
        (_, Some(value)) => argument_is_preferred(subtype, value),
        (_, None) => true,
    };
    if !preferred && !allow_non_preferred {
        let message = if major_type == 7 {
            format!("non-preferred serialization: float in {width} bytes could be encoded in fewer")
        } else {
            format!(
                "non-preferred serialization: argument {} of major type {major_type} encoded in \
                 {width} bytes",
                argument.unwrap()
            )
        };
        return Err(HeadError::Invalid { offset, message });
    }

    Ok(Head {
        major_type,
        subtype,
        argument,
        head_length: 1 + width,
        preferred,
    })
}

/// Returns the end offset of the payload of a definite-length string whose head ends at
/// `payload_start`, or an EOF error.
#[inline]
fn string_payload_end(
    head: &Head,
    head_offset: usize,
    payload_start: usize,
    end: usize,
) -> Result<usize, HeadError> {
    let length = head.argument.unwrap();
    let available = (end - payload_start) as u64;
    if length > available {
        let needed = length - available;
        return Err(HeadError::Eof {
            offset: head_offset,
            needed: usize::try_from(needed).unwrap_or(usize::MAX),
        });
    }
    Ok(payload_start + length as usize)
}

enum SkipFrame {
    /// A definite-length array or map, or a tag, with this many data items still to come
    Definite(u128),
    /// An indefinite-length array (false) or map (true) and the number of items read so far
    Indefinite(bool, u64),
    /// An indefinite-length string of this major type, which may only contain definite-length
    /// strings of the same major type
    String(u8),
}

/// Skips the data item at `offset` and returns the offset just past its end.
///
/// The walk keeps an explicit stack instead of recursing, so nesting depth is bounded only by the
/// input size. It checks well-formedness (RFC 8949 section 3 and appendix C) but does not
/// validate the content of text strings or tags.
pub fn skip_item(
    data: &[u8],
    offset: usize,
    end: usize,
    allow_indefinite: bool,
    allow_non_preferred: bool,
) -> Result<usize, HeadError> {
    let mut stack: Vec<SkipFrame> = Vec::new();
    let mut position = offset;
    loop {
        let head = parse_head(data, position, end, allow_indefinite, allow_non_preferred)?;
        let head_offset = position;
        position += head.head_length;

        if let Some(SkipFrame::String(string_major_type)) = stack.last() {
            let string_major_type = *string_major_type;
            if head.is_break() {
                stack.pop();
            } else if head.major_type == string_major_type && !head.is_indefinite() {
                position = string_payload_end(&head, head_offset, position, end)?;
                continue;
            } else {
                let kind = if string_major_type == 2 {
                    "byte"
                } else {
                    "text"
                };
                return Err(HeadError::Invalid {
                    offset: head_offset,
                    message: format!(
                        "invalid chunk (initial byte 0x{:02x}) in indefinite-length {kind} string",
                        data[head_offset]
                    ),
                });
            }
        } else if head.is_break() {
            match stack.last() {
                Some(SkipFrame::Indefinite(is_map, count)) => {
                    if *is_map && count % 2 == 1 {
                        return Err(HeadError::Invalid {
                            offset: head_offset,
                            message: "missing value for key in indefinite-length map".to_string(),
                        });
                    }
                    stack.pop();
                }
                _ => {
                    return Err(HeadError::Invalid {
                        offset: head_offset,
                        message: "break code encountered where a data item was expected"
                            .to_string(),
                    });
                }
            }
        } else {
            match (head.major_type, head.argument) {
                (2 | 3, Some(_)) => {
                    position = string_payload_end(&head, head_offset, position, end)?;
                }
                (2 | 3, None) => {
                    stack.push(SkipFrame::String(head.major_type));
                    continue;
                }
                (4 | 5, None) => {
                    stack.push(SkipFrame::Indefinite(head.major_type == 5, 0));
                    continue;
                }
                (4, Some(length)) if length > 0 => {
                    stack.push(SkipFrame::Definite(length as u128));
                    continue;
                }
                (5, Some(length)) if length > 0 => {
                    stack.push(SkipFrame::Definite(2 * length as u128));
                    continue;
                }
                (6, _) => {
                    stack.push(SkipFrame::Definite(1));
                    continue;
                }
                _ => {}
            }
        }

        // A data item has been completed: count it against the enclosing containers
        loop {
            match stack.last_mut() {
                None => return Ok(position),
                Some(SkipFrame::Definite(remaining)) => {
                    *remaining -= 1;
                    if *remaining > 0 {
                        break;
                    }
                    stack.pop();
                }
                Some(SkipFrame::Indefinite(_, count)) => {
                    *count += 1;
                    break;
                }
                Some(SkipFrame::String(_)) => unreachable!("strings only contain chunks"),
            }
        }
    }
}

/// A single CBOR token: the head of a data item, together with the payload of a definite-length
/// byte or text string.
///
/// Tokens are produced by :class:`CBORTokenReader`.
#[pyclass(frozen, get_all, module = "cbor2")]
pub struct CBORToken {
    /// The major type (0-7).
    major_type: u8,
    /// The additional information (the low 5 bits of the initial byte, 0-31).
    subtype: u8,
    /// The argument of the head: the integer value, length, tag number, simple value or the raw
    /// bits of a float. :data:`None` for an indefinite-length head and the break stop code.
    argument: Option<u64>,
    /// The decoded value: an :class:`int` (major types 0 and 1), :class:`bytes` or :class:`str`
    /// (definite-length strings), :data:`False`, :data:`True`, :data:`None`,
    /// :data:`~cbor2.undefined`, a :class:`float` or a :class:`CBORSimpleValue` (major type 7).
    /// :data:`None` for array, map and tag heads, the heads of indefinite-length strings and the
    /// break stop code.
    value: Py<PyAny>,
    /// The absolute offset of the initial byte.
    start: usize,
    /// The absolute offset just past the token (past the payload, for a definite-length string).
    end: usize,
    /// The number of bytes in the head: 1, 2, 3, 5 or 9.
    head_length: usize,
    /// :data:`True` if this is the head of an indefinite-length string, array or map.
    indefinite: bool,
    /// :data:`True` if the head uses preferred serialization: the argument is encoded in as few
    /// bytes as possible, and a float could not have been encoded in fewer bytes without changing
    /// its value. Indefinite-length heads count as preferred here; see :attr:`indefinite`.
    preferred: bool,
}

#[pymethods]
impl CBORToken {
    /// :data:`True` if this is the break stop code (``0xff``).
    #[getter]
    fn is_break(&self) -> bool {
        self.major_type == 7 && self.subtype == 31
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let argument = match self.argument {
            Some(argument) => argument.to_string(),
            None => "None".to_string(),
        };
        Ok(format!(
            "CBORToken(major_type={}, subtype={}, argument={}, value={}, start={}, end={}, \
             head_length={}, indefinite={}, preferred={})",
            self.major_type,
            self.subtype,
            argument,
            self.value.bind(py).repr()?,
            self.start,
            self.end,
            self.head_length,
            if self.indefinite { "True" } else { "False" },
            if self.preferred { "True" } else { "False" },
        ))
    }
}

/// Reads CBOR from a buffer one token at a time.
///
/// Each token is the head of a data item, with its absolute byte offsets, the encoded width of
/// its argument and whether it is indefinite-length or non-preferred. The reader does not
/// assemble containers: arrays, maps and tags are reported as heads that are followed by the
/// tokens of their contents, and indefinite-length strings as a head, the chunk tokens and the
/// break stop code. This makes it possible to apply decoding rules the decoder does not have and
/// to slice the exact bytes of any data item out of the input.
///
/// Iterating over the reader yields every remaining token up to ``end``.
///
/// :param data: the CBOR data (any bytes-like object; non-:class:`bytes` input is copied)
/// :param start: the offset at which to start reading
/// :param end: the offset at which the input ends (default: the end of ``data``)
/// :param allow_indefinite:
///     if :data:`False`, raise a :exc:`CBORDecodeError` when encountering an indefinite-length
///     string or container
/// :param allow_non_preferred:
///     if :data:`False`, raise a :exc:`CBORDecodeError` when encountering a head whose argument
///     is not encoded in the fewest possible bytes, or a float that could have been encoded in
///     fewer bytes without changing its value (RFC 8949 section 4.1)
///
/// Errors raised by the reader are :exc:`CBORDecodeError` (:exc:`CBORDecodeEOF` when the input
/// ends early) with an ``offset`` attribute holding the absolute offset of the offending head.
/// A failed read leaves :attr:`position` unchanged.
#[pyclass(module = "cbor2")]
pub struct CBORTokenReader {
    data: Py<PyBytes>,
    /// The absolute offset of the next token. It may be set to any offset up to :attr:`end`.
    #[pyo3(get)]
    position: usize,
    /// The offset at which the input ends.
    #[pyo3(get)]
    end: usize,
    #[pyo3(get)]
    allow_indefinite: bool,
    #[pyo3(get)]
    allow_non_preferred: bool,
}

impl CBORTokenReader {
    fn parse_token<'py>(&self, py: Python<'py>) -> PyResult<CBORToken> {
        let data = self.data.bind(py).as_bytes();
        let start = self.position;
        let head = parse_head(
            data,
            start,
            self.end,
            self.allow_indefinite,
            self.allow_non_preferred,
        )
        .map_err(|e| e.into_pyerr(py))?;
        let payload_start = start + head.head_length;
        let mut end = payload_start;
        let value: Bound<'py, PyAny> = match (head.major_type, head.argument) {
            (0, Some(value)) => value.into_bound_py_any(py)?,
            (1, Some(value)) => (-1i128 - value as i128).into_bound_py_any(py)?,
            (2, Some(_)) => {
                end = string_payload_end(&head, start, payload_start, self.end)
                    .map_err(|e| e.into_pyerr(py))?;
                PyBytes::new(py, &data[payload_start..end]).into_any()
            }
            (3, Some(_)) => {
                end = string_payload_end(&head, start, payload_start, self.end)
                    .map_err(|e| e.into_pyerr(py))?;
                match std::str::from_utf8(&data[payload_start..end]) {
                    Ok(text) => PyString::new(py, text).into_any(),
                    Err(e) => {
                        return Err(decode_error_at(
                            py,
                            &format!("invalid UTF-8 in text string: {e}"),
                            start,
                            false,
                        ));
                    }
                }
            }
            (7, Some(argument)) => match head.subtype {
                20 => false.into_bound_py_any(py)?,
                21 => true.into_bound_py_any(py)?,
                22 => py.None().into_bound(py),
                23 => UNDEFINED
                    .get(py)
                    .unwrap()
                    .clone_ref(py)
                    .into_bound(py)
                    .into_any(),
                25 => f16::from_bits(argument as u16)
                    .to_f64()
                    .into_bound_py_any(py)?,
                26 => (f32::from_bits(argument as u32) as f64).into_bound_py_any(py)?,
                27 => f64::from_bits(argument).into_bound_py_any(py)?,
                _ => Bound::new(py, CBORSimpleValue(argument as u8))?.into_any(),
            },
            _ => py.None().into_bound(py),
        };
        Ok(CBORToken {
            major_type: head.major_type,
            subtype: head.subtype,
            argument: head.argument,
            value: value.unbind(),
            start,
            end,
            head_length: head.head_length,
            indefinite: head.is_indefinite(),
            preferred: head.preferred,
        })
    }
}

#[pymethods]
impl CBORTokenReader {
    #[new]
    #[pyo3(signature = (data, start = 0, end = None, *, allow_indefinite = true, allow_non_preferred = true))]
    fn new(
        data: &Bound<'_, PyAny>,
        start: usize,
        end: Option<usize>,
        allow_indefinite: bool,
        allow_non_preferred: bool,
    ) -> PyResult<Self> {
        let py = data.py();
        let bytes = if let Ok(bytes) = data.cast::<PyBytes>() {
            bytes.clone()
        } else if let Ok(buffer) = PyBuffer::<u8>::get(data) {
            PyBytes::new_with(py, buffer.item_count(), |target| {
                buffer.copy_to_slice(py, target)
            })?
        } else {
            return Err(PyTypeError::new_err(format!(
                "a bytes-like object is required, not '{}'",
                data.get_type().qualname()?
            )));
        };
        let length = bytes.as_bytes().len();
        let end = end.unwrap_or(length);
        if end > length {
            return Err(PyValueError::new_err(format!(
                "end ({end}) is past the end of the data ({length} bytes)"
            )));
        }
        if start > end {
            return Err(PyValueError::new_err(format!(
                "start ({start}) is past end ({end})"
            )));
        }
        Ok(Self {
            data: bytes.unbind(),
            position: start,
            end,
            allow_indefinite,
            allow_non_preferred,
        })
    }

    /// The data being read (:class:`bytes`).
    #[getter]
    fn data(&self, py: Python<'_>) -> Py<PyBytes> {
        self.data.clone_ref(py)
    }

    #[setter]
    fn set_position(&mut self, position: usize) -> PyResult<()> {
        if position > self.end {
            return Err(PyValueError::new_err(format!(
                "position ({position}) is past end ({})",
                self.end
            )));
        }
        self.position = position;
        Ok(())
    }

    /// :data:`True` if every byte up to :attr:`end` has been read.
    #[getter]
    fn at_end(&self) -> bool {
        self.position >= self.end
    }

    /// Return the next token without consuming it.
    ///
    /// :rtype: CBORToken
    /// :raises CBORDecodeEOF: if the input ends before the token does
    /// :raises CBORDecodeError: if the token is not well-formed or breaks a strictness option
    fn peek_token(&self, py: Python<'_>) -> PyResult<CBORToken> {
        self.parse_token(py)
    }

    /// Read the next token and advance past it.
    ///
    /// For a definite-length byte or text string, this also consumes its payload. For any other
    /// head, only the head is consumed and the contents follow as further tokens.
    ///
    /// :rtype: CBORToken
    /// :raises CBORDecodeEOF: if the input ends before the token does
    /// :raises CBORDecodeError: if the token is not well-formed or breaks a strictness option
    fn read_token(&mut self, py: Python<'_>) -> PyResult<CBORToken> {
        let token = self.parse_token(py)?;
        self.position = token.end;
        Ok(token)
    }

    /// Skip one complete data item, including all of its nested contents.
    ///
    /// The item is checked for well-formedness (and against the strictness options) without
    /// building any values; text strings are not checked for valid UTF-8. Nesting depth is not
    /// limited: the reader keeps an explicit stack instead of recursing.
    ///
    /// :return: the absolute ``(start, end)`` offsets of the item, so that ``data[start:end]``
    ///     holds its exact encoding
    /// :rtype: tuple[int, int]
    /// :raises CBORDecodeEOF: if the input ends before the item does
    /// :raises CBORDecodeError: if the item is not well-formed or breaks a strictness option
    fn skip_item(&mut self, py: Python<'_>) -> PyResult<(usize, usize)> {
        let start = self.position;
        let end = skip_item(
            self.data.bind(py).as_bytes(),
            start,
            self.end,
            self.allow_indefinite,
            self.allow_non_preferred,
        )
        .map_err(|e| e.into_pyerr(py))?;
        self.position = end;
        Ok((start, end))
    }

    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__(&mut self, py: Python<'_>) -> PyResult<Option<CBORToken>> {
        if self.position >= self.end {
            return Ok(None);
        }
        self.read_token(py).map(Some)
    }

    fn __repr__(&self) -> String {
        format!(
            "<CBORTokenReader position={} end={}>",
            self.position, self.end
        )
    }
}
