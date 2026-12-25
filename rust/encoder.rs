use crate::types::{
    CBOREncodeError, CBOREncodeValueError, CBORPreEncoded, CBORSimpleValue, CBORTag, UndefinedType,
};
use crate::utils::PyImportable;
use bigdecimal::BigDecimal;
use bigdecimal::num_bigint::BigInt;
use half::f16;
use pyo3::exceptions::{PyLookupError, PyRuntimeError, PyTypeError, PyValueError};
use pyo3::ffi;
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{
    PyBool, PyByteArray, PyBytes, PyCFunction, PyComplex, PyDict, PyFloat, PyFrozenSet, PyInt,
    PyIterator, PyList, PyMapping, PyNone, PySequence, PySet, PyString, PyTuple, PyType,
};
use pyo3::{IntoPyObjectExt, Py, PyAny, intern, pyclass};
#[cfg(not(any(Py_3_14, PyPy)))]
use std::cell::Cell;
use std::collections::HashMap;
use std::mem::{swap, take};

type EncoderFn = fn(&Bound<CBOREncoder>, &Bound<PyAny>) -> PyResult<()>;
type EncoderLookupVec = Vec<(Py<PyType>, EncoderFn)>;

static DATETIME_COMBINE_FUNC: PyImportable = PyImportable::new("datetime", "datetime.combine");
static TZINFO_TYPE: PyImportable = PyImportable::new("datetime", "tzinfo");
static SORTED_FUNC: PyImportable = PyImportable::new("builtins", "sorted");
static ZERO_TIME: PyOnceLock<Py<PyAny>> = PyOnceLock::new();
static STDLIB_ENCODERS: PyOnceLock<EncoderLookupVec> = PyOnceLock::new();

/// The string reference tables of an enclosing namespace, set aside while a nested
/// stringref-namespace (tag 256) is being encoded.
type OuterReferences = Box<(HashMap<String, usize>, HashMap<Vec<u8>, usize>)>;

/// What has to be undone when an array or map is finished (successfully or not).
struct ContainerClose {
    /// The value of ``string_namespacing`` before the container was opened.
    old_string_namespacing: bool,
    /// The ``id()`` that was registered for cycle detection when value sharing is off, and has
    /// to be unregistered again once the container is done.
    unshare_id: Option<usize>,
}

/// What has to be undone when a semantic tag's content is finished (successfully or not).
struct TagClose {
    old_string_referencing: bool,
    outer_references: Option<OuterReferences>,
    /// The ``id()`` of a :class:`CBORTag` registered for cycle detection when value sharing is
    /// off, unregistered again once its content is done (``None`` for tags the encoder writes
    /// itself, such as 258 around a set)
    unshare_id: Option<usize>,
}

/// One open container or tag on the encoder's explicit stack.
///
/// The encoder used to recurse natively once per nesting level, so a deeply nested value
/// exhausted the thread's stack: depending on where that happened, the RecursionError was either
/// swallowed (and printed as "Exception ignored") or the interpreter aborted with "Unrecoverable
/// stack overflow". Arrays, maps, sets and tags are now encoded from this heap-allocated stack
/// instead, so the nesting depth is limited by the encoder's ``max_depth`` rather than by the
/// native stack. (A frame is 48 bytes on 64-bit platforms; each open level also keeps an iterator
/// over its container alive and, without value sharing, a cycle-detection entry.)
enum Frame<'py> {
    Array {
        items: Bound<'py, PyIterator>,
        indefinite: bool,
        close: ContainerClose,
    },
    Map {
        items: Bound<'py, PyIterator>,
        /// The value of the current item, to be encoded once its key is done
        pending_value: Option<Bound<'py, PyAny>>,
        indefinite: bool,
        close: ContainerClose,
    },
    Tag {
        /// The tag content, taken when it is encoded
        value: Option<Bound<'py, PyAny>>,
        close: TagClose,
    },
}

/// The outcome of registering a container for value sharing / cycle detection.
enum Shared {
    /// The container has to be encoded; ``Some(id)`` must be unregistered afterwards
    Body(Option<usize>),
    /// A reference to an earlier occurrence was written in place of the container
    Referenced,
}

/// Guards a re-entrant run of the encoding loop with ``Py_EnterRecursiveCall``.
///
/// The loop itself no longer recurses, but it can still be re-entered: from an
/// ``encoders``/``default`` hook that calls :meth:`CBOREncoder.encode`, or from the sort key used
/// for canonical maps and sets. Without a check, runaway recursion through those paths would
/// overflow the native stack instead of raising :exc:`RecursionError`.
///
/// On CPython 3.14 and later (and on PyPy) every run is checked: ``Py_EnterRecursiveCall`` there
/// measures the remaining native stack, so the check is exact and costs nothing in depth.
///
/// On CPython 3.10 to 3.13 it decrements a counter. A hook written in Python is already counted
/// by the interpreter once per nesting step (3.10 and 3.11 share the counter with Python frames;
/// 3.12 and 3.13 count each call from C into Python against their C recursion limit), and
/// counting the encoding loop as well would halve the nesting depth reachable through hooks on
/// 3.10 and 3.11. So a run is only counted when no Python frame was entered since the enclosing
/// run on this thread started, i.e. for re-entries through C code alone: the canonical sort key
/// (``sorted()`` calling :meth:`encode_sortable_key`), or a hook that is itself a C function such
/// as ``default=CBOREncoder.encode``. Such a re-entry uses about 1 KiB of native stack, more than
/// the C frames 3.12 and 3.13 calibrated their 10,000-call limit for (8 MiB at 800 bytes), so
/// there it is counted :data:`C_ONLY_REENTRY_COST` times.
struct RecursionGuard {
    /// How many times ``Py_EnterRecursiveCall`` was entered (and has to be left again)
    counted: usize,
    /// The Python frame of the enclosing run (``None`` if this is the outermost run on this
    /// thread), restored when this run ends
    #[cfg(not(any(Py_3_14, PyPy)))]
    outer_frame: Option<*mut ffi::PyFrameObject>,
}

/// See :class:`RecursionGuard`
#[cfg(all(Py_3_12, not(any(Py_3_14, PyPy))))]
const C_ONLY_REENTRY_COST: usize = 4;
#[cfg(not(any(Py_3_12, PyPy)))]
const C_ONLY_REENTRY_COST: usize = 1;

#[cfg(not(any(Py_3_14, PyPy)))]
thread_local! {
    /// The Python frame that the innermost active run of the encoding loop on this thread was
    /// entered from (``None`` while no run is active)
    static RUN_FRAME: Cell<Option<*mut ffi::PyFrameObject>> = const { Cell::new(None) };
}

impl RecursionGuard {
    /// Enter ``Py_EnterRecursiveCall`` ``times`` times; on failure, leave the ones entered.
    fn count(py: Python<'_>, times: usize) -> PyResult<usize> {
        for entered in 0..times {
            // SAFETY: the token proves we are attached to the interpreter; the message is a
            // static NUL-terminated string
            if unsafe { ffi::Py_EnterRecursiveCall(c" in CBOREncoder.encode".as_ptr()) } != 0 {
                for _ in 0..entered {
                    // SAFETY: paired with a successful Py_EnterRecursiveCall above
                    unsafe { ffi::Py_LeaveRecursiveCall() }
                }
                return Err(PyErr::fetch(py));
            }
        }
        Ok(times)
    }

    #[cfg(any(Py_3_14, PyPy))]
    fn enter(py: Python<'_>) -> PyResult<Self> {
        Ok(Self {
            counted: Self::count(py, 1)?,
        })
    }

    #[cfg(not(any(Py_3_14, PyPy)))]
    fn enter(py: Python<'_>) -> PyResult<Self> {
        // SAFETY: we are attached to the interpreter; the result is a borrowed reference that is
        // only compared, never dereferenced
        let frame = unsafe { ffi::PyEval_GetFrame() };
        let outer_frame = RUN_FRAME.get();
        // Count this run only if it was entered from the same Python frame as the enclosing run
        // (there is no Python frame in between for the interpreter to count)
        let c_only = outer_frame.is_some_and(|outer| outer == frame || frame.is_null());
        let counted = if c_only {
            Self::count(py, C_ONLY_REENTRY_COST)?
        } else {
            0
        };
        RUN_FRAME.set(Some(frame));
        Ok(Self {
            counted,
            outer_frame,
        })
    }
}

impl Drop for RecursionGuard {
    fn drop(&mut self) {
        #[cfg(not(any(Py_3_14, PyPy)))]
        RUN_FRAME.set(self.outer_frame);
        for _ in 0..self.counted {
            // SAFETY: paired with a successful Py_EnterRecursiveCall in enter()
            unsafe { ffi::Py_LeaveRecursiveCall() }
        }
    }
}

/// Wrap the given encoder function to gracefully handle cyclic data
/// structures.
///
/// If value sharing is enabled, this marks the given value shared in the
/// datastream on the first call. If the value has already been passed to this
/// method, a reference marker is instead written to the data stream and the
/// wrapped function is not called.
///
/// If value sharing is disabled, only infinite recursion protection is done.
#[pyfunction]
#[pyo3(signature = (wraps, /))]
pub fn shareable_encoder<'py>(
    py: Python<'py>,
    wraps: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyCFunction>> {
    // `wraps` is the original Python function
    let wraps = wraps.clone().unbind();
    PyCFunction::new_closure(
        py,
        None, // no module
        None, // no qualified name override
        move |args: &Bound<'_, PyTuple>, _kwargs: Option<&Bound<'_, PyDict>>| -> PyResult<()> {
            let py = args.py();
            let encoder = args.get_item(0)?.cast_into::<CBOREncoder>()?;
            let value = args.get_item(1)?;
            CBOREncoder::encode_shared(&encoder, &value, || {
                wraps.call1(py, (&encoder, &value)).map(|_| ())
            })
        },
    )
}

/// The CBOREncoder class implements a fully featured CBOR encoder with several extensions for
/// handling shared references, big integers, rational numbers, and so on. Typically, the class is
/// not used directly, but the dump() and dumps() functions are called to indirectly construct and
/// use the class.
///
/// When the class is constructed manually, the main entry points are :meth:`encode` and
/// :meth:`encode_to_bytes`.
///
/// :param fp:
///     the file to write to (any file-like object opened for writing in binary mode)
/// :param datetime_as_timestamp:
///     set to :data:`True` to serialize datetimes as UNIX timestamps (this makes datetimes
///     more concise on the wire, but loses the timezone information)
/// :param timezone:
///     the default timezone to use for serializing naive datetimes; if this is not
///     specified naive datetimes will throw a :exc:`ValueError` when encoding is
///     attempted
/// :param value_sharing:
///     set to :data:`True` to allow more efficient serializing of repeated values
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
///     when :data:`True`, use "canonical" CBOR representation; this typically involves
///     sorting maps, sets, etc. into a pre-determined order ensuring that
///     serializations are comparable without decoding
/// :param date_as_datetime:
///     set to :data:`True` to serialize date objects as datetimes (CBOR tag 0), which was
///     the default behavior in previous releases (cbor2 <= 4.1.2).
/// :param string_referencing:
///     set to :data:`True` to allow more efficient serializing of repeated string values
/// :param indefinite_containers:
///     encode containers as indefinite (use stop code instead of specifying length)
/// :param max_depth:
///     maximum number of nested arrays, maps and semantic tags (a set counts as two: tag 258 and
///     its array); a deeper value raises :exc:`CBOREncodeValueError`
#[pyclass(module = "cbor2")]
pub struct CBOREncoder {
    fp: Option<Py<PyAny>>,

    #[pyo3(get)]
    datetime_as_timestamp: bool,

    timezone: Option<Py<PyAny>>,

    #[pyo3(get)]
    value_sharing: bool,

    default: Option<Py<PyAny>>,

    #[pyo3(get)]
    canonical: bool,

    #[pyo3(get)]
    date_as_datetime: bool,

    #[pyo3(get)]
    string_referencing: bool,

    #[pyo3(get)]
    string_namespacing: bool,

    #[pyo3(get)]
    indefinite_containers: bool,

    encoders: Option<Py<PyMapping>>,
    write_method: Option<Py<PyAny>>,
    pub buffer: Vec<u8>,
    shared_containers: HashMap<usize, (Py<PyAny>, Option<Py<PyInt>>)>,
    string_references: HashMap<String, usize>,
    bytes_references: HashMap<Vec<u8>, usize>,
    encode_depth: usize,

    /// The maximum number of nested arrays, maps and semantic tags
    #[pyo3(get)]
    max_depth: usize,

    /// The number of arrays, maps and semantic tags currently open, across all (re-entrant) runs
    /// of the encoding loop
    nesting_depth: usize,
}

const MAX_BUFFER_SIZE: usize = 4096;

impl CBOREncoder {
    pub fn new_internal(
        fp: Option<&Bound<'_, PyAny>>,
        datetime_as_timestamp: bool,
        timezone: Option<&Bound<'_, PyAny>>,
        value_sharing: bool,
        encoders: Option<&Bound<'_, PyMapping>>,
        default: Option<&Bound<'_, PyAny>>,
        canonical: bool,
        date_as_datetime: bool,
        string_referencing: bool,
        indefinite_containers: bool,
        max_depth: usize,
    ) -> PyResult<Self> {
        let mut instance = Self {
            fp: None,
            datetime_as_timestamp,
            timezone: None,
            value_sharing,
            default: None,
            canonical,
            date_as_datetime,
            string_referencing,
            string_namespacing: string_referencing,
            indefinite_containers,
            encoders: encoders.map(|e| e.clone().unbind()),
            write_method: None,
            buffer: Vec::new(),
            shared_containers: HashMap::new(),
            string_references: HashMap::new(),
            bytes_references: HashMap::new(),
            encode_depth: 0,
            max_depth,
            nesting_depth: 0,
        };
        if let Some(fp) = fp {
            instance.set_fp(fp)?;
        }
        instance.set_timezone(timezone)?;
        instance.set_default(default)?;
        Ok(instance)
    }

    /// Register ``obj`` for value sharing (when enabled) or cycle detection (when not).
    ///
    /// If value sharing is enabled, this marks the value shared in the data stream the first time
    /// it is seen, and writes a reference to it on later occurrences. If value sharing is
    /// disabled, the value is registered until :meth:`unshare` is called with the returned id, so
    /// that a cycle raises an error instead of recursing forever.
    fn begin_shared(slf: &Bound<'_, Self>, obj: &Bound<'_, PyAny>) -> PyResult<Shared> {
        let py = slf.py();
        let value_sharing = slf.borrow().value_sharing;
        let value_id = obj.as_ptr() as usize;

        let mut this = slf.borrow_mut();
        match this.shared_containers.get(&value_id) {
            None => {
                if value_sharing {
                    // Mark the container as shareable
                    let next_index = PyInt::new(py, this.shared_containers.len()).unbind();
                    this.shared_containers
                        .insert(value_id, (obj.clone().unbind(), Some(next_index)));
                    this.encode_length(py, 6, Some(28))?;
                    Ok(Shared::Body(None))
                } else {
                    this.shared_containers
                        .insert(value_id, (obj.clone().unbind(), None));
                    Ok(Shared::Body(Some(value_id)))
                }
            }
            Some((_, None)) => Err(CBOREncodeValueError::new_err(
                "cyclic data structure detected",
            )),
            Some((_, Some(index))) => {
                // Generate a reference to the previous index instead of
                // encoding this again
                let value = index.clone_ref(py);
                this.encode_length(py, 6, Some(29))?;
                drop(this);
                Self::encode_int(slf, value.bind(py))?;
                Ok(Shared::Referenced)
            }
        }
    }

    fn unshare(slf: &Bound<'_, Self>, unshare_id: Option<usize>) {
        if let Some(value_id) = unshare_id {
            slf.borrow_mut().shared_containers.remove(&value_id);
        }
    }

    /// Wrap the given encoder function to gracefully handle cyclic data structures (see
    /// :meth:`begin_shared`). Used by :func:`shareable_encoder`.
    fn encode_shared(
        slf: &Bound<'_, Self>,
        obj: &Bound<'_, PyAny>,
        f: impl FnOnce() -> PyResult<()>,
    ) -> PyResult<()> {
        match Self::begin_shared(slf, obj)? {
            Shared::Referenced => Ok(()),
            Shared::Body(unshare_id) => {
                let result = f();
                Self::unshare(slf, unshare_id);
                result
            }
        }
    }

    /// Call the given function with value sharing disabled in the encoder.
    fn disable_value_sharing<T>(slf: &Bound<'_, Self>, f: impl FnOnce() -> T) -> T {
        let mut this = slf.borrow_mut();
        let old_value_sharing = this.value_sharing;
        this.value_sharing = false;
        drop(this);
        let result = f();
        slf.borrow_mut().value_sharing = old_value_sharing;
        result
    }

    /// Call the given function with string referencing disabled in the encoder.
    fn disable_string_referencing<T>(slf: &Bound<'_, Self>, f: impl FnOnce() -> T) -> T {
        let mut this = slf.borrow_mut();
        let old_string_referencing = this.string_referencing;
        this.string_referencing = false;
        drop(this);
        let result = f();
        slf.borrow_mut().string_referencing = old_string_referencing;
        result
    }

    fn write_internal(&mut self, py: Python<'_>, data: &[u8]) -> PyResult<()> {
        if data.len() > MAX_BUFFER_SIZE {
            self.flush(py)?;
        }
        self.buffer.extend_from_slice(data);
        self.maybe_flush(py)
    }

    fn write_byte(&mut self, py: Python<'_>, data: u8) -> PyResult<()> {
        self.buffer.push(data);
        self.maybe_flush(py)
    }

    fn flush(&mut self, py: Python<'_>) -> PyResult<()> {
        if let Some(write_method) = &self.write_method {
            write_method.call1(py, (&*self.buffer,))?;
            self.buffer.clear();
        }
        Ok(())
    }

    fn maybe_flush(&mut self, py: Python<'_>) -> PyResult<()> {
        if self.encode_depth == 0 || (self.fp.is_some() && self.buffer.len() >= MAX_BUFFER_SIZE) {
            self.flush(py)
        } else {
            Ok(())
        }
    }

    fn maybe_stringref(slf: &Bound<'_, Self>, value: &Bound<'_, PyAny>) -> PyResult<bool> {
        let py = slf.py();
        let mut this = slf.borrow_mut();
        let (index, is_string, length) = if let Ok(py_string) = value.cast::<PyString>() {
            let string: String = py_string.extract()?;
            (
                this.string_references.get(&string).copied(),
                true,
                string.len(),
            )
        } else {
            let bytes: Vec<u8> = value.cast::<PyBytes>()?.extract()?;
            (
                this.bytes_references.get(&bytes).copied(),
                false,
                bytes.len(),
            )
        };
        match index {
            Some(index) => {
                drop(this);
                Self::encode_semantic(slf, 25, PyInt::new(py, index).as_any())?;
                Ok(true)
            }
            None => {
                let next_index = this.string_references.len() + this.bytes_references.len();
                let is_referenced = match next_index {
                    ..24 => length >= 3,
                    24..256 => length >= 4,
                    256..65536 => length >= 5,
                    65536..=4294967295 => length >= 7,
                    _ => length >= 11,
                };

                if is_referenced {
                    if is_string {
                        this.string_references.insert(value.extract()?, next_index);
                    } else {
                        this.bytes_references.insert(value.extract()?, next_index);
                    }
                }

                Ok(false)
            }
        }
    }

    //
    // The encoding loop. Scalars are written as they are met; arrays, maps, sets and semantic
    // tags push a frame onto an explicit, heap-allocated stack instead of recursing, so that the
    // nesting depth of the encoded value is not limited by the native stack.
    //

    /// Run the encoding loop until everything pushed by ``start`` (and by the values nested in
    /// it) has been written.
    ///
    /// When an error occurs, every frame that is still open is closed, innermost first, exactly
    /// as the recursive encoder used to unwind: the value-sharing registrations, the string
    /// namespacing and string referencing flags and the encoding depth are restored.
    fn run<'py>(
        slf: &Bound<'py, Self>,
        start: impl FnOnce(&mut Vec<Frame<'py>>) -> PyResult<()>,
    ) -> PyResult<()> {
        let _guard = RecursionGuard::enter(slf.py())?;
        let mut stack: Vec<Frame<'py>> = Vec::new();
        start(&mut stack)?;
        while let Some(frame) = stack.last_mut() {
            let result = match Self::next_child(frame) {
                Ok(Some(child)) => Self::encode_item(slf, &child, &mut stack),
                Ok(None) => {
                    let frame = stack.pop().expect("the stack is not empty");
                    Self::close_frame(slf, frame, Ok(()))
                }
                Err(e) => Err(e),
            };
            if result.is_err() {
                let mut result = result;
                while let Some(frame) = stack.pop() {
                    result = Self::close_frame(slf, frame, result);
                }
                return result;
            }
        }
        Ok(())
    }

    /// Raise :exc:`CBOREncodeValueError` if opening one more array, map or semantic tag would
    /// exceed ``max_depth``. Called before anything of the container or tag has been written.
    ///
    /// ``nesting_depth`` is incremented when a container or tag is opened (in
    /// :meth:`open_container` and :meth:`open_semantic`) and decremented when it is closed (in
    /// :meth:`close_container` and :meth:`restore_semantic`), on success and on error alike.
    fn check_depth(&self) -> PyResult<()> {
        if self.nesting_depth >= self.max_depth {
            Err(CBOREncodeValueError::new_err(format!(
                "maximum container nesting depth ({}) exceeded",
                self.max_depth
            )))
        } else {
            Ok(())
        }
    }

    /// Return the next value to encode inside the given frame, or ``None`` if it is complete.
    fn next_child<'py>(frame: &mut Frame<'py>) -> PyResult<Option<Bound<'py, PyAny>>> {
        match frame {
            Frame::Array { items, .. } => items.next().transpose(),
            Frame::Map {
                items,
                pending_value,
                ..
            } => {
                if let Some(value) = pending_value.take() {
                    return Ok(Some(value));
                }
                match items.next() {
                    None => Ok(None),
                    Some(item) => {
                        let (key, value): (Bound<'py, PyAny>, Bound<'py, PyAny>) =
                            item?.extract()?;
                        *pending_value = Some(value);
                        Ok(Some(key))
                    }
                }
            }
            Frame::Tag { value, .. } => Ok(value.take()),
        }
    }

    /// Finish a frame: write the break code of an indefinite container (if nothing failed) and
    /// undo the state changes made when the frame was opened. Errors are passed through.
    fn close_frame(slf: &Bound<'_, Self>, frame: Frame<'_>, result: PyResult<()>) -> PyResult<()> {
        match frame {
            Frame::Array {
                indefinite, close, ..
            }
            | Frame::Map {
                indefinite, close, ..
            } => {
                let result = result.and_then(|()| {
                    if indefinite {
                        Self::encode_break(slf)
                    } else {
                        Ok(())
                    }
                });
                Self::close_container(slf, close, result)
            }
            Frame::Tag { close, .. } => {
                let result = Self::finish_encode(slf, result);
                Self::restore_semantic(slf, close);
                result
            }
        }
    }

    /// Encode one value: scalars are written immediately, containers and tags are opened and
    /// pushed onto ``stack``. On error nothing is left on the stack by this call.
    fn encode_item<'py>(
        slf: &Bound<'py, Self>,
        obj: &Bound<'py, PyAny>,
        stack: &mut Vec<Frame<'py>>,
    ) -> PyResult<()> {
        // Look up the Python type object of the object to be encoded
        let py = slf.py();
        let this = slf.borrow();

        if let Some(encoders) = &this.encoders {
            match encoders.bind(py).get_item(obj.get_type()) {
                Ok(encoder) => {
                    drop(this);
                    return encoder.call1((slf, obj)).map(|_| ());
                }
                Err(e) if e.is_instance_of::<PyLookupError>(py) => {}
                Err(e) => return Err(e),
            }
        }

        // Look up the type in the encoders dict, and if no encoder callback was found, check for
        // special types. If all else fails, fall back to the default encoder callback, if one was
        // provided. Otherwise, raise CBOREncoderError.
        drop(this);
        if let Ok(obj) = obj.cast::<PyBytes>() {
            Self::encode_bytes(slf, obj)
        } else if let Ok(obj) = obj.cast::<PyString>() {
            Self::encode_string(slf, obj)
        } else if let Ok(obj) = obj.cast::<PyBool>() {
            Self::encode_bool(slf, obj)
        } else if let Ok(obj) = obj.cast::<PyInt>() {
            Self::encode_int(slf, obj)
        } else if let Ok(obj) = obj.cast::<PyFloat>() {
            Self::encode_float(slf, obj)
        } else if let Ok(obj) = obj.cast::<PyComplex>() {
            Self::encode_complex(slf, obj)
        } else if let Ok(obj) = obj.cast::<PyByteArray>() {
            Self::encode_bytearray(slf, obj)
        } else if obj.is_none() {
            Self::encode_none(slf)
        } else if obj.is_exact_instance_of::<UndefinedType>() {
            Self::encode_undefined(slf)
        } else if Self::is_mapping(obj)? {
            Self::open_map(slf, obj, stack)
        } else if Self::is_sequence(obj)? {
            Self::open_array(slf, obj, stack)
        } else if obj.is_instance_of::<PySet>() || obj.is_instance_of::<PyFrozenSet>() {
            Self::open_set(slf, obj, stack)
        } else if let Ok(simple_value) = obj.cast::<CBORSimpleValue>() {
            Self::encode_simple_value(slf, simple_value)
        } else if let Ok(tag) = obj.cast::<CBORTag>() {
            let (tag, value) = {
                let tag = tag.borrow();
                (tag.tag, tag.value.bind(py).clone())
            };
            // A CBORTag is registered like an array or map (upstream 6.3.0, GHSA-ffh5-vwcq-7ccw),
            // so a self-referential tag, which the decoder builds from tags 28 and 29, is written
            // as a shared reference with value sharing on and raises "cyclic data structure
            // detected" with it off, instead of being unrolled until max_depth is reached.
            // The depth is checked first so that nothing is written for a tag that is too deep.
            slf.borrow().check_depth()?;
            match Self::begin_shared(slf, obj)? {
                Shared::Referenced => Ok(()),
                Shared::Body(unshare_id) => {
                    Self::open_semantic(slf, tag, &value, stack, unshare_id)
                }
            }
        } else if let Ok(pre_encoded) = obj.cast::<CBORPreEncoded>() {
            // Splice the pre-encoded data item into the output verbatim
            let data = pre_encoded.get().data.bind(py);
            slf.borrow_mut().write_internal(py, data.as_bytes())
        } else {
            Self::encode_other(slf, obj)
        }
    }

    /// ``isinstance(obj, collections.abc.Mapping)``, propagating any error from the check.
    ///
    /// (``Bound::cast::<PyMapping>()`` reports such errors as "Exception ignored" and carries
    /// on, which is how a RecursionError raised inside the check used to get lost.)
    fn is_mapping(obj: &Bound<'_, PyAny>) -> PyResult<bool> {
        Ok(obj.is_instance_of::<PyDict>() || obj.is_instance(&obj.py().get_type::<PyMapping>())?)
    }

    /// ``isinstance(obj, collections.abc.Sequence)``, propagating any error from the check.
    fn is_sequence(obj: &Bound<'_, PyAny>) -> PyResult<bool> {
        Ok(obj.is_instance_of::<PyList>()
            || obj.is_instance_of::<PyTuple>()
            || obj.is_instance(&obj.py().get_type::<PySequence>())?)
    }

    /// Write the head of an array or map: the stringref namespace tag (when string referencing
    /// is on and this is the outermost container) and the value-sharing marker or reference.
    ///
    /// Returns ``None`` if a reference to an earlier occurrence was written instead, in which
    /// case the container has no body.
    fn open_container(
        slf: &Bound<'_, Self>,
        obj: &Bound<'_, PyAny>,
    ) -> PyResult<Option<ContainerClose>> {
        let old_string_namespacing = {
            let this = slf.borrow();
            this.check_depth()?;
            this.string_namespacing
        };
        if old_string_namespacing {
            // Create a new string reference domain
            slf.borrow_mut().encode_length(slf.py(), 6, Some(256))?;
        }

        {
            let mut this = slf.borrow_mut();
            this.string_namespacing = false;
            this.nesting_depth += 1;
        }
        match Self::begin_shared(slf, obj) {
            Ok(Shared::Body(unshare_id)) => Ok(Some(ContainerClose {
                old_string_namespacing,
                unshare_id,
            })),
            result => {
                let mut this = slf.borrow_mut();
                this.string_namespacing = old_string_namespacing;
                this.nesting_depth -= 1;
                result.map(|_| None)
            }
        }
    }

    fn close_container(
        slf: &Bound<'_, Self>,
        close: ContainerClose,
        result: PyResult<()>,
    ) -> PyResult<()> {
        Self::unshare(slf, close.unshare_id);
        let mut this = slf.borrow_mut();
        this.string_namespacing = close.old_string_namespacing;
        this.nesting_depth -= 1;
        result
    }

    /// Open an array (the caller has checked that ``obj`` is a sequence).
    fn open_array<'py>(
        slf: &Bound<'py, Self>,
        obj: &Bound<'py, PyAny>,
        stack: &mut Vec<Frame<'py>>,
    ) -> PyResult<()> {
        let Some(close) = Self::open_container(slf, obj)? else {
            return Ok(());
        };
        let head = || -> PyResult<(Bound<'py, PyIterator>, bool)> {
            // SAFETY: the caller checked isinstance(obj, collections.abc.Sequence)
            let sequence = unsafe { obj.cast_unchecked::<PySequence>() };
            let indefinite = slf.borrow().indefinite_containers;
            let length = if !indefinite {
                Some(sequence.len()? as u64)
            } else {
                None
            };
            slf.borrow_mut().encode_length(slf.py(), 4, length)?;
            Ok((sequence.try_iter()?, indefinite))
        };
        match head() {
            Ok((items, indefinite)) => {
                stack.push(Frame::Array {
                    items,
                    indefinite,
                    close,
                });
                Ok(())
            }
            Err(e) => Self::close_container(slf, close, Err(e)),
        }
    }

    /// Open a map (the caller has checked that ``obj`` is a mapping).
    fn open_map<'py>(
        slf: &Bound<'py, Self>,
        obj: &Bound<'py, PyAny>,
        stack: &mut Vec<Frame<'py>>,
    ) -> PyResult<()> {
        let Some(close) = Self::open_container(slf, obj)? else {
            return Ok(());
        };
        let head = || -> PyResult<(Bound<'py, PyIterator>, bool)> {
            let py = slf.py();
            // SAFETY: the caller checked isinstance(obj, collections.abc.Mapping)
            let mapping = unsafe { obj.cast_unchecked::<PyMapping>() };
            let indefinite = slf.borrow().indefinite_containers;
            let length = if !indefinite {
                Some(mapping.len()? as u64)
            } else {
                None
            };
            slf.borrow_mut().encode_length(py, 5, length)?;

            let mut items = mapping.call_method0("items")?.try_iter()?;
            if slf.borrow().canonical {
                // Reorder keys according to Canonical CBOR specification where they're sorted
                // by the length of the CBOR encoded value first, and only then by the lexical order
                let kwargs = PyDict::new(py);
                kwargs.set_item("key", slf.getattr("encode_sortable_item")?)?;
                items = SORTED_FUNC
                    .get(py)?
                    .call((items,), Some(&kwargs))?
                    .try_iter()?;
            }
            Ok((items, indefinite))
        };
        match head() {
            Ok((items, indefinite)) => {
                stack.push(Frame::Map {
                    items,
                    pending_value: None,
                    indefinite,
                    close,
                });
                Ok(())
            }
            Err(e) => Self::close_container(slf, close, Err(e)),
        }
    }

    /// Open a set or frozenset as semantic tag 258 wrapping an array of its elements (sorted by
    /// their encoding in canonical mode).
    fn open_set<'py>(
        slf: &Bound<'py, Self>,
        obj: &Bound<'py, PyAny>,
        stack: &mut Vec<Frame<'py>>,
    ) -> PyResult<()> {
        // (Checked here as well, so that a set that is too deep is not sorted first)
        slf.borrow().check_depth()?;
        let py = slf.py();
        let content = if slf.borrow().canonical {
            let kwargs = PyDict::new(py);
            kwargs.set_item("key", slf.getattr("encode_sortable_key")?)?;
            SORTED_FUNC.get(py)?.call((obj,), Some(&kwargs))?
        } else if let Ok(set) = obj.cast::<PySet>() {
            PyTuple::new(py, set)?.into_any()
        } else {
            PyTuple::new(py, obj.cast::<PyFrozenSet>()?)?.into_any()
        };
        Self::open_semantic(slf, 258, &content, stack, None)
    }

    /// Write the head of a semantic tag and push its content onto the stack.
    ///
    /// ``unshare_id`` is the cycle-detection registration of the :class:`CBORTag` being opened,
    /// if any; it is undone when the tag is closed, or here if the tag cannot be opened.
    fn open_semantic<'py>(
        slf: &Bound<'py, Self>,
        tag: u64,
        value: &Bound<'py, PyAny>,
        stack: &mut Vec<Frame<'py>>,
        unshare_id: Option<usize>,
    ) -> PyResult<()> {
        let close = {
            let mut this = slf.borrow_mut();
            if let Err(e) = this.check_depth() {
                drop(this);
                Self::unshare(slf, unshare_id);
                return Err(e);
            }
            this.nesting_depth += 1;
            let old_string_referencing = this.string_referencing;
            // A nested stringref-namespace (tag 256) starts its own index space, so the outer
            // namespace has to be set aside for the duration of the tagged value and restored
            // afterwards -- otherwise the emitted references index the outer namespace while
            // the decoder resolves them against the inner one.
            let outer_references = if tag == 256 {
                this.string_referencing = true;
                Some(Box::new((
                    take(&mut this.string_references),
                    take(&mut this.bytes_references),
                )))
            } else {
                None
            };
            TagClose {
                old_string_referencing,
                outer_references,
                unshare_id,
            }
        };
        if let Err(e) = slf.borrow_mut().encode_length(slf.py(), 6, Some(tag)) {
            Self::restore_semantic(slf, close);
            return Err(e);
        }

        // The content counts as a nested encode() call, as it did in the recursive encoder
        slf.borrow_mut().encode_depth += 1;
        stack.push(Frame::Tag {
            value: Some(value.clone()),
            close,
        });
        Ok(())
    }

    fn restore_semantic(slf: &Bound<'_, Self>, close: TagClose) {
        Self::unshare(slf, close.unshare_id);
        let mut this = slf.borrow_mut();
        this.nesting_depth -= 1;
        this.string_referencing = close.old_string_referencing;
        if let Some(references) = close.outer_references {
            let (strings, bytes) = *references;
            this.string_references = strings;
            this.bytes_references = bytes;
        }
    }

    /// The tail of :meth:`encode`: leave one encoding level and, at the outermost level, reset
    /// the per-item state and flush the output (or drop the partial output of a failed item).
    fn finish_encode(slf: &Bound<'_, Self>, result: PyResult<()>) -> PyResult<()> {
        let mut this = slf.borrow_mut();
        this.encode_depth -= 1;
        if this.encode_depth == 0 {
            this.shared_containers.clear();
            this.string_references.clear();
            this.bytes_references.clear();
            if result.is_ok() {
                this.flush(slf.py())?;
            } else {
                // Drop the partial output of the failed item so it does not end up in front of
                // the next item written to the stream
                this.buffer.clear();
            }
        }
        result
    }

    /// Encode a value of a standard library type with a registered encoder, or hand it to the
    /// ``default`` hook.
    fn encode_other(slf: &Bound<'_, Self>, obj: &Bound<'_, PyAny>) -> PyResult<()> {
        let py = slf.py();
        let obj_type = obj.get_type();
        let stdlib_encoders =
            STDLIB_ENCODERS.get_or_try_init(py, || -> PyResult<EncoderLookupVec> {
                Ok(vec![
                    (
                        py.import("datetime")?
                            .getattr("datetime")?
                            .cast_into()?
                            .unbind(),
                        CBOREncoder::encode_datetime,
                    ),
                    (
                        py.import("datetime")?
                            .getattr("date")?
                            .cast_into()?
                            .unbind(),
                        CBOREncoder::encode_date,
                    ),
                    (
                        py.import("decimal")?
                            .getattr("Decimal")?
                            .cast_into()?
                            .unbind(),
                        CBOREncoder::encode_decimal,
                    ),
                    (
                        py.import("fractions")?
                            .getattr("Fraction")?
                            .cast_into()?
                            .unbind(),
                        CBOREncoder::encode_rational,
                    ),
                    (
                        py.import("uuid")?.getattr("UUID")?.cast_into()?.unbind(),
                        CBOREncoder::encode_uuid,
                    ),
                    (
                        py.import("re")?.getattr("Pattern")?.cast_into()?.unbind(),
                        CBOREncoder::encode_regexp,
                    ),
                    (
                        py.import("ipaddress")?
                            .getattr("IPv4Address")?
                            .cast_into()?
                            .unbind(),
                        CBOREncoder::encode_ipv4_address,
                    ),
                    (
                        py.import("ipaddress")?
                            .getattr("IPv4Network")?
                            .cast_into()?
                            .unbind(),
                        CBOREncoder::encode_ipv4_network,
                    ),
                    (
                        py.import("ipaddress")?
                            .getattr("IPv4Interface")?
                            .cast_into()?
                            .unbind(),
                        CBOREncoder::encode_ipv4_interface,
                    ),
                    (
                        py.import("ipaddress")?
                            .getattr("IPv6Address")?
                            .cast_into()?
                            .unbind(),
                        CBOREncoder::encode_ipv6_address,
                    ),
                    (
                        py.import("ipaddress")?
                            .getattr("IPv6Network")?
                            .cast_into()?
                            .unbind(),
                        CBOREncoder::encode_ipv6_network,
                    ),
                    (
                        py.import("ipaddress")?
                            .getattr("IPv6Interface")?
                            .cast_into()?
                            .unbind(),
                        CBOREncoder::encode_ipv6_interface,
                    ),
                    (
                        py.import("email.mime.text")?
                            .getattr("MIMEText")?
                            .cast_into()?
                            .unbind(),
                        CBOREncoder::encode_mime,
                    ),
                ])
            })?;
        for (pytype, callback) in stdlib_encoders {
            if obj_type.is(pytype) {
                return callback(slf, obj);
            }
        }

        let default = slf.borrow().default.as_ref().map(|d| d.clone_ref(py));
        if let Some(default) = default {
            default.call1(py, (slf, obj)).map(|_| ())
        } else {
            Err(CBOREncodeError::new_err(format!(
                "cannot encode type {obj_type}"
            )))
        }
    }
}

#[pymethods]
impl CBOREncoder {
    #[new]
    #[pyo3(signature = (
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
    pub fn new(
        fp: &Bound<'_, PyAny>,
        datetime_as_timestamp: bool,
        timezone: Option<&Bound<'_, PyAny>>,
        value_sharing: bool,
        encoders: Option<&Bound<'_, PyMapping>>,
        default: Option<&Bound<'_, PyAny>>,
        canonical: bool,
        date_as_datetime: bool,
        string_referencing: bool,
        indefinite_containers: bool,
        max_depth: usize,
    ) -> PyResult<Self> {
        CBOREncoder::new_internal(
            Some(fp),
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
        )
    }

    #[getter]
    fn fp(&self, py: Python<'_>) -> Option<Py<PyAny>> {
        self.fp.as_ref().map(|fp| fp.clone_ref(py))
    }

    #[setter]
    fn set_fp(&mut self, fp: &Bound<'_, PyAny>) -> PyResult<()> {
        let result = fp.call_method0("writable");
        if let Ok(writable) = &result
            && writable.is_truthy()?
        {
            // Before replacing the file pointer, flush any pending writes and clear state
            if let Some(existing_fp) = &self.fp
                && !fp.is(existing_fp)
            {
                self.flush(fp.py())?;
                self.shared_containers.clear();
                self.string_references.clear();
                self.bytes_references.clear();
            }

            self.write_method = Some(fp.getattr("write")?.unbind());
            self.fp = Some(fp.clone().unbind());
            Ok(())
        } else {
            let exc = PyValueError::new_err("fp must be a writable file-like object");
            exc.set_cause(fp.py(), result.err());
            Err(exc)
        }
    }

    #[getter]
    fn timezone(&self, py: Python<'_>) -> Option<Py<PyAny>> {
        self.timezone
            .as_ref()
            .map(|timezone| timezone.clone_ref(py))
    }

    #[setter]
    fn set_timezone(&mut self, timezone: Option<&Bound<'_, PyAny>>) -> PyResult<()> {
        if let Some(timezone) = timezone {
            let py = timezone.py();
            if !timezone.is_instance(&TZINFO_TYPE.get(py)?)? {
                return Err(PyErr::new::<PyTypeError, _>(
                    "timezone must be a tzinfo object",
                ));
            }

            self.timezone = Some(timezone.clone().unbind());
        } else {
            self.timezone = None;
        }
        Ok(())
    }

    #[getter]
    fn default(&self, py: Python<'_>) -> Option<Py<PyAny>> {
        self.default.as_ref().map(|default| default.clone_ref(py))
    }

    #[setter]
    fn set_default(&mut self, default: Option<&Bound<'_, PyAny>>) -> PyResult<()> {
        if let Some(default) = default {
            if !default.is_callable() {
                return Err(PyErr::new::<PyTypeError, _>("default must be callable"));
            }

            self.default = Some(default.clone().unbind());
        } else {
            self.default = None;
        }
        Ok(())
    }

    /// Write bytes to the data stream.
    ///
    /// :param buf: the bytes to write
    /// :returns: the number of bytes written
    ///
    /// .. note:: During the encoding of an object, this method may write the given bytes to the
    ///    internal buffer without flushing to the actual output stream. When called outside the
    ///    encoding process, it is equivalent to ``encoder.fp.write(...)``.
    #[pyo3(signature = (buf, /))]
    fn write<'py>(&mut self, py: Python<'py>, buf: Vec<u8>) -> PyResult<usize> {
        if self.encode_depth == 0 {
            if self.write_method.is_none() {
                return Err(PyRuntimeError::new_err("fp not set"));
            }

            assert_eq!(self.buffer.len(), 0, "The buffer should have been empty");
            let write = self.write_method.as_ref().unwrap();
            write.bind(py).call1((&buf,))?.extract()
        } else {
            let buf_len = buf.len();
            self.write_internal(py, &buf)?;
            Ok(buf_len)
        }
    }

    fn encode_value<'py>(slf: &Bound<'py, Self>, obj: &Bound<'py, PyAny>) -> PyResult<()> {
        Self::run(slf, |stack| Self::encode_item(slf, obj, stack))
    }

    /// Encode the given object using CBOR.
    ///
    /// :param obj: the object to encode
    #[pyo3(signature = (obj, /))]
    pub fn encode(slf: &Bound<'_, Self>, obj: &Bound<'_, PyAny>) -> PyResult<()> {
        slf.borrow_mut().encode_depth += 1;
        let result = Self::encode_value(slf, obj);
        Self::finish_encode(slf, result)
    }

    /// Encode the given object to a byte buffer and return its value as bytes.
    ///
    /// This method was intended to be used from the ``default`` hook when an
    /// object needs to be encoded separately from the rest but while still
    /// taking advantage of the shared value registry.
    ///
    /// :param obj: the object to encode
    #[pyo3(signature = (obj, /))]
    pub fn encode_to_bytes<'py>(
        slf: &Bound<'py, Self>,
        obj: &Bound<'py, PyAny>,
    ) -> PyResult<Vec<u8>> {
        let py = slf.py();
        let mut this = slf.borrow_mut();
        let mut write_method: Option<Py<PyAny>> = None;
        let mut buffer: Vec<u8> = Vec::new();
        swap(&mut this.write_method, &mut write_method);
        swap(&mut this.buffer, &mut buffer);
        // The nested encoding must start a new string namespace
        let old_string_namespacing = this.string_namespacing;
        let outer_references = if this.string_referencing {
            this.string_namespacing = true;
            Some((
                take(&mut this.string_references),
                take(&mut this.bytes_references),
            ))
        } else {
            None
        };
        drop(this);

        let result = Self::encode(slf, obj);

        this = slf.borrow_mut();
        this.flush(py)?;
        this.string_namespacing = old_string_namespacing;
        if let Some((strings, bytes)) = outer_references {
            this.string_references = strings;
            this.bytes_references = bytes;
        }
        swap(&mut this.write_method, &mut write_method);
        swap(&mut this.buffer, &mut buffer);
        result.map(|_| buffer)
    }

    /// Takes a key and calculates the length of its optimal byte
    /// representation, along with the representation itself.
    /// This is used as the sorting key in CBOR's canonical representations.
    fn encode_sortable_key<'py>(
        slf: &Bound<'py, Self>,
        key: &Bound<'py, PyAny>,
    ) -> PyResult<(usize, Bound<'py, PyAny>)> {
        Self::disable_value_sharing(slf, || {
            Self::disable_string_referencing(slf, || {
                let encoded = Self::encode_to_bytes(slf, key)?;
                let py_bytes = PyBytes::new(slf.py(), encoded.as_slice());
                Ok((encoded.len(), py_bytes.into_any()))
            })
        })
    }

    /// Takes a (key, value) tuple and calculates the length of its optimal byte
    /// representation, along with the representation itself.
    /// This is used as the sorting key in CBOR's canonical representations.
    ///
    /// :param item: a (key, value) tuple
    fn encode_sortable_item<'py>(
        slf: &Bound<'py, Self>,
        item: &Bound<'py, PyTuple>,
    ) -> PyResult<(usize, Bound<'py, PyAny>)> {
        let key = item.get_item(0)?;
        Self::encode_sortable_key(slf, &key)
    }

    fn encode_length(
        &mut self,
        py: Python<'_>,
        major_tag: u8,
        length: Option<u64>,
    ) -> PyResult<()> {
        let major_tag = major_tag << 5;
        match length {
            Some(len) => match len {
                ..24 => self.write_byte(py, major_tag | len as u8),
                24..256 => {
                    self.write_byte(py, major_tag | 24)?;
                    self.write_internal(py, &(len as u8).to_be_bytes())
                }
                256..65536 => {
                    self.write_byte(py, major_tag | 25)?;
                    self.write_internal(py, &(len as u16).to_be_bytes())
                }
                65536..=4294967295 => {
                    self.write_byte(py, major_tag | 26)?;
                    self.write_internal(py, &(len as u32).to_be_bytes())
                }
                _ => {
                    self.write_byte(py, major_tag | 27)?;
                    self.write_internal(py, &len.to_be_bytes())
                }
            },
            None => {
                // Indefinite
                self.write_byte(py, major_tag | 31)
            }
        }
    }

    fn encode_string(slf: &Bound<'_, Self>, obj: &Bound<'_, PyString>) -> PyResult<()> {
        let py = slf.py();
        let string_referencing = slf.borrow().string_referencing;

        // If string referencing is enabled, check if this string already has an index,
        // and emit a string reference instead if it does
        if string_referencing && Self::maybe_stringref(slf, obj)? {
            return Ok(());
        }

        let mut this = slf.borrow_mut();
        let encoded = obj.to_str()?.as_bytes();
        this.encode_length(py, 3, Some(encoded.len() as u64))?;
        this.write_internal(py, encoded)
    }

    fn encode_bytes(slf: &Bound<'_, Self>, obj: &Bound<'_, PyBytes>) -> PyResult<()> {
        let py = slf.py();
        let string_referencing = slf.borrow().string_referencing;

        // If string referencing is enabled, check if this string already has an index,
        // and emit a string reference instead if it does
        if string_referencing && Self::maybe_stringref(slf, obj)? {
            return Ok(());
        }

        let mut this = slf.borrow_mut();
        let bytes = obj.as_bytes();
        this.encode_length(py, 2, Some(bytes.len() as u64))?;
        this.write_internal(py, bytes)
    }

    fn encode_bytearray(slf: &Bound<'_, Self>, obj: &Bound<'_, PyByteArray>) -> PyResult<()> {
        let py = slf.py();
        let string_referencing = slf.borrow().string_referencing;
        let bytes = obj.to_vec();

        // A bytearray is written out as a byte string, so it shares the string reference
        // namespace with bytes objects
        if string_referencing && Self::maybe_stringref(slf, PyBytes::new(py, &bytes).as_any())? {
            return Ok(());
        }

        let mut this = slf.borrow_mut();
        this.encode_length(py, 2, Some(bytes.len() as u64))?;
        this.write_internal(py, &bytes)
    }

    fn encode_array<'py>(slf: &Bound<'py, Self>, obj: &Bound<'py, PyAny>) -> PyResult<()> {
        if !Self::is_sequence(obj)? {
            return Err(PyTypeError::new_err(format!(
                "expected a sequence, got {}",
                obj.get_type()
            )));
        }
        Self::run(slf, |stack| Self::open_array(slf, obj, stack))
    }

    fn encode_map<'py>(slf: &Bound<'py, Self>, obj: &Bound<'py, PyAny>) -> PyResult<()> {
        if !Self::is_mapping(obj)? {
            return Err(PyTypeError::new_err(format!(
                "expected a mapping, got {}",
                obj.get_type()
            )));
        }
        Self::run(slf, |stack| Self::open_map(slf, obj, stack))
    }

    fn encode_break(slf: &Bound<'_, Self>) -> PyResult<()> {
        // Break stop code for indefinite containers
        slf.borrow_mut().write_byte(slf.py(), 0xff)
    }

    fn encode_int(slf: &Bound<'_, Self>, obj: &Bound<'_, PyInt>) -> PyResult<()> {
        let py = slf.py();
        if let Ok(value) = obj.extract::<u64>() {
            slf.borrow_mut().encode_length(py, 0, Some(value))
        } else if let Ok(value) = obj.extract::<i64>() {
            // Negative integers within 64-bit range; encodes -value - 1
            slf.borrow_mut().encode_length(py, 1, Some((!value) as u64))
        } else if obj.ge(18446744073709551616_i128)? {
            let (_, payload) = obj.extract::<BigInt>()?.to_bytes_be();
            let py_payload = PyBytes::new(py, &payload);
            Self::encode_semantic(slf, 2, py_payload.as_any())
        } else if obj.lt(-18446744073709551616_i128)? {
            let mut value = obj.extract::<BigInt>()?;
            value = -value - 1;
            let (_, payload) = value.to_bytes_be();
            let py_payload = PyBytes::new(py, &payload);
            Self::encode_semantic(slf, 3, py_payload.as_any())
        } else if obj.ge(0)? {
            let value: u64 = obj.extract()?;
            slf.borrow_mut().encode_length(py, 0, Some(value))
        } else {
            let value = obj.add(1)?.abs()?.extract::<u64>()?;
            slf.borrow_mut().encode_length(py, 1, Some(value))
        }
    }

    fn encode_bool(slf: &Bound<'_, Self>, obj: &Bound<'_, PyBool>) -> PyResult<()> {
        slf.borrow_mut()
            .write_byte(slf.py(), if obj.is_true() { b'\xf5' } else { b'\xf4' })
    }

    fn encode_none(slf: &Bound<'_, Self>) -> PyResult<()> {
        slf.borrow_mut().write_byte(slf.py(), b'\xf6')
    }

    fn encode_undefined(slf: &Bound<'_, Self>) -> PyResult<()> {
        slf.borrow_mut().write_byte(slf.py(), b'\xf7')
    }

    /// Encode a value with a semantic tag.
    ///
    /// :param tag: a numeric tag value
    /// :param value: the object to be encoded
    fn encode_semantic<'py>(
        slf: &Bound<'py, Self>,
        tag: u64,
        value: &Bound<'py, PyAny>,
    ) -> PyResult<()> {
        // Fast path for a tag around a plain bytes, str, int or float (bignums, string
        // references, timestamps, UUIDs, IP addresses...): no frame or loop is needed for that.
        // Tag 256 changes the string referencing state, and an ``encoders`` hook may override
        // the content's type, so those take the general path.
        if tag != 256 && slf.borrow().encoders.is_none() {
            let leaf: Option<EncoderFn> = if value.is_exact_instance_of::<PyBytes>() {
                Some(|slf, value| Self::encode_bytes(slf, value.cast()?))
            } else if value.is_exact_instance_of::<PyString>() {
                Some(|slf, value| Self::encode_string(slf, value.cast()?))
            } else if value.is_exact_instance_of::<PyInt>() {
                Some(|slf, value| Self::encode_int(slf, value.cast()?))
            } else if value.is_exact_instance_of::<PyFloat>() {
                Some(|slf, value| Self::encode_float(slf, value.cast()?))
            } else {
                None
            };
            if let Some(leaf) = leaf {
                // The same steps as open_semantic() followed by the loop and close_frame()
                {
                    let mut this = slf.borrow_mut();
                    this.check_depth()?;
                    this.encode_length(slf.py(), 6, Some(tag))?;
                    this.encode_depth += 1;
                    this.nesting_depth += 1;
                }
                let result = leaf(slf, value);
                slf.borrow_mut().nesting_depth -= 1;
                return Self::finish_encode(slf, result);
            }
        }
        Self::run(slf, |stack| {
            Self::open_semantic(slf, tag, value, stack, None)
        })
    }

    fn encode_set<'py>(slf: &Bound<'py, Self>, obj: &Bound<'py, PySet>) -> PyResult<()> {
        // Semantic tag 258
        Self::run(slf, |stack| Self::open_set(slf, obj.as_any(), stack))
    }

    fn encode_frozenset<'py>(
        slf: &Bound<'py, Self>,
        obj: &Bound<'py, PyFrozenSet>,
    ) -> PyResult<()> {
        // Semantic tag 258
        Self::run(slf, |stack| Self::open_set(slf, obj.as_any(), stack))
    }

    //
    // Semantic decoders (major tag 6)
    //

    fn encode_datetime(slf: &Bound<'_, Self>, obj: &Bound<'_, PyAny>) -> PyResult<()> {
        let py = slf.py();

        let inner_encode_datetime = |aware_datetime: &Bound<'_, PyAny>| -> PyResult<()> {
            let datetime_as_timestamp = slf.borrow().datetime_as_timestamp;
            match datetime_as_timestamp {
                false => {
                    let formatted = aware_datetime
                        .call_method0(intern!(py, "isoformat"))?
                        .call_method1(
                            intern!(py, "replace"),
                            (intern!(py, "+00:00"), intern!(py, "Z")),
                        )?;
                    Self::encode_semantic(slf, 0, formatted.as_any())
                }
                true => {
                    let py_timestamp = aware_datetime.call_method0(intern!(py, "timestamp"))?;

                    // If the timestamp can be converted to an integer without loss, encode that
                    // integer instead
                    let timestamp_float: f64 = py_timestamp.extract()?;
                    let timestamp_int: i64 = timestamp_float as i64;
                    let arg: Bound<'_, PyAny> = if timestamp_int as f64 == timestamp_float {
                        PyInt::new(py, timestamp_int).into_any()
                    } else {
                        py_timestamp
                    };
                    Self::encode_semantic(slf, 1, &arg)
                }
            }
        };

        if obj.getattr("tzinfo")?.is_none() {
            // value is a naive datetime (no time zone)
            let timezone = slf.borrow().timezone.as_ref().map(|tz| tz.clone_ref(py));
            match timezone {
                Some(timezone) => {
                    let kwargs = PyDict::new(py);
                    kwargs.set_item("tzinfo", timezone)?;
                    let value = obj.call_method("replace", (), Some(&kwargs))?;
                    inner_encode_datetime(&value)
                }
                None => Err(CBOREncodeError::new_err(
                    "naive datetime encountered and no default timezone has been set",
                )),
            }
        } else {
            inner_encode_datetime(obj)
        }
    }

    fn encode_date(slf: &Bound<'_, Self>, obj: &Bound<'_, PyAny>) -> PyResult<()> {
        // Semantic tag 100
        let (date_as_datetime, datetime_as_timestamp) = {
            let this = slf.borrow();
            (this.date_as_datetime, this.datetime_as_timestamp)
        };

        if date_as_datetime {
            // Encode a datetime with a zeroed-out time portion
            let py = slf.py();
            let time_zero = ZERO_TIME.get_or_try_init(py, || {
                Ok::<_, PyErr>(py.import("datetime")?.getattr("time")?.call0()?.unbind())
            })?;
            let value = DATETIME_COMBINE_FUNC.get(py)?.call1((obj, time_zero))?;
            Self::encode_datetime(slf, &value)
        } else if datetime_as_timestamp {
            // Encode a date as a number of days since the Unix epoch
            // The baseline has to be adjusted as date.toordinal() returns the number of days from
            // the beginning of the ISO calendar
            let days_since_epoch: i32 = obj.call_method0("toordinal")?.extract()?;
            let adjusted_delta = PyInt::new(slf.py(), days_since_epoch - 719163);
            Self::encode_semantic(slf, 100, &adjusted_delta)
        } else {
            let datestring = obj.call_method0("isoformat")?;
            Self::encode_semantic(slf, 1004, &datestring)
        }
    }

    fn encode_rational(slf: &Bound<'_, Self>, obj: &Bound<'_, PyAny>) -> PyResult<()> {
        // Semantic tag 30
        let numerator = obj.getattr("numerator")?;
        let denominator = obj.getattr("denominator")?;
        Self::disable_value_sharing(slf, || {
            let tuple = PyTuple::new(slf.py(), &[numerator, denominator])?;
            Self::encode_semantic(slf, 30, &tuple)
        })
    }

    fn encode_regexp(slf: &Bound<'_, Self>, obj: &Bound<'_, PyAny>) -> PyResult<()> {
        // Semantic tag 35
        let pattern = obj.getattr("pattern")?;
        Self::encode_semantic(slf, 35, &pattern)
    }

    fn encode_mime(slf: &Bound<'_, Self>, obj: &Bound<'_, PyAny>) -> PyResult<()> {
        // Semantic tag 36
        let string = obj.call_method0("as_string")?;
        Self::encode_semantic(slf, 36, &string)
    }

    fn encode_uuid(slf: &Bound<'_, Self>, obj: &Bound<'_, PyAny>) -> PyResult<()> {
        // Semantic tag 37
        let bytes = obj.getattr("bytes")?;
        Self::encode_semantic(slf, 37, &bytes)
    }

    fn encode_decimal(slf: &Bound<'_, Self>, obj: &Bound<'_, PyAny>) -> PyResult<()> {
        if obj.call_method0("is_nan")?.is_truthy()? {
            slf.borrow_mut()
                .write_internal(slf.py(), &[0xf9, 0x7e, 0x00])
        } else if obj.call_method0("is_infinite")?.is_truthy()? {
            let signed = obj.call_method0("is_signed")?.is_truthy()?;
            let middle = if signed { 0xfc } else { 0x7c };
            slf.borrow_mut()
                .write_internal(slf.py(), &[0xf9, middle, 0x00])
        } else {
            let py = slf.py();
            let decimal: BigDecimal = obj.extract()?;
            let (digits, exp) = decimal.as_bigint_and_exponent();
            let py_exp = (-exp).into_bound_py_any(py)?;
            let py_digits = digits.into_bound_py_any(py)?;
            let parts = PyTuple::new(py, &[py_exp, py_digits])?;
            Self::encode_semantic(slf, 4, &parts)
        }
    }

    fn encode_ipv4_address(slf: &Bound<'_, Self>, obj: &Bound<'_, PyAny>) -> PyResult<()> {
        // Semantic tag 52
        Self::encode_semantic(slf, 52, &obj.getattr("packed")?)
    }

    fn encode_ipv4_network(slf: &Bound<'_, Self>, obj: &Bound<'_, PyAny>) -> PyResult<()> {
        // Semantic tag 52
        let packed_addr = obj
            .getattr("network_address")?
            .getattr("packed")?
            .call_method1("rstrip", (b"\x00",))?;
        let prefixlen = obj.getattr("prefixlen")?;
        let elements = PyTuple::new(slf.py(), &[prefixlen, packed_addr])?;
        Self::encode_semantic(slf, 52, &elements)
    }

    fn encode_ipv4_interface(slf: &Bound<'_, Self>, obj: &Bound<'_, PyAny>) -> PyResult<()> {
        // Semantic tag 52
        let packed_addr = obj.getattr("packed")?;
        let prefixlen = obj.getattr("network")?.getattr("prefixlen")?;
        let elements = PyTuple::new(slf.py(), [packed_addr, prefixlen])?;
        Self::encode_semantic(slf, 52, &elements)
    }

    fn encode_ipv6_address(slf: &Bound<'_, Self>, obj: &Bound<'_, PyAny>) -> PyResult<()> {
        // Semantic tag 54
        let packed_addr = obj.getattr("packed")?;
        let scope_id = obj.getattr("scope_id")?;
        if scope_id.is_none() {
            Self::encode_semantic(slf, 54, &obj.getattr("packed")?)
        } else {
            // Scoped (addr, prefixlen, scope ID)
            let scope_id = scope_id.str()?;
            let none = PyNone::get(slf.py());
            let elements = PyTuple::new(
                slf.py(),
                [&packed_addr, &none, &scope_id.encode_utf8()?.into_any()],
            )?;
            Self::encode_semantic(slf, 54, &elements)
        }
    }

    fn encode_ipv6_network(slf: &Bound<'_, Self>, obj: &Bound<'_, PyAny>) -> PyResult<()> {
        // Semantic tag 54
        let py = slf.py();
        let packed_addr = obj
            .getattr("network_address")?
            .getattr("packed")?
            .call_method1("rstrip", (b"\x00",))?;
        let prefixlen = obj.getattr("prefixlen")?;
        let elements = PyTuple::new(py, [prefixlen, packed_addr])?;
        Self::encode_semantic(slf, 54, &elements)
    }

    fn encode_ipv6_interface(slf: &Bound<'_, Self>, obj: &Bound<'_, PyAny>) -> PyResult<()> {
        // Semantic tag 54
        let packed_addr = obj.getattr("packed")?;
        let prefixlen = obj.getattr("network")?.getattr("prefixlen")?;
        let scope_id = obj.getattr("scope_id")?;
        let elements = PyList::new(slf.py(), [packed_addr, prefixlen])?;
        if !scope_id.is_none() {
            elements.append(scope_id.cast_into::<PyString>()?.encode_utf8()?)?;
        }
        Self::encode_semantic(slf, 54, &elements)
    }

    //
    // Special encoders (major tag 7)
    //

    fn encode_simple_value(
        slf: &Bound<'_, Self>,
        obj: &Bound<'_, CBORSimpleValue>,
    ) -> PyResult<()> {
        let py = slf.py();
        let value = obj.get().0;
        if value < 24 {
            slf.borrow_mut().write_byte(py, 0xe0 | value)
        } else {
            slf.borrow_mut().write_internal(py, &[0xf8, value])
        }
    }

    fn encode_float(slf: &Bound<'_, Self>, obj: &Bound<'_, PyFloat>) -> PyResult<()> {
        let py = slf.py();
        let value = obj.extract::<f64>()?;
        if value.is_nan() {
            slf.borrow_mut().write_internal(py, &[0xf9, 0x7e, 0x00])
        } else if value.is_infinite() {
            let middle = if value.is_sign_positive() { 0x7c } else { 0xfc };
            slf.borrow_mut().write_internal(py, &[0xf9, middle, 0x00])
        } else {
            if slf.borrow().canonical {
                // Find the shortest form that did not lose precision with the cast
                let value_32 = value as f32;
                if value_32 as f64 == value {
                    let value_16 = f16::from_f32(value_32);
                    return if value_16.to_f32() == value_32 {
                        slf.borrow_mut().write_byte(py, 0xf9)?;
                        slf.borrow_mut().write_internal(py, &value_16.to_be_bytes())
                    } else {
                        slf.borrow_mut().write_byte(py, 0xfa)?;
                        slf.borrow_mut().write_internal(py, &value_32.to_be_bytes())
                    };
                }
            }
            slf.borrow_mut().write_byte(py, 0xfb)?;
            slf.borrow_mut().write_internal(py, &value.to_be_bytes())
        }
    }

    fn encode_complex(slf: &Bound<'_, Self>, obj: &Bound<'_, PyComplex>) -> PyResult<()> {
        let tuple = PyTuple::new(slf.py(), [obj.real(), obj.imag()])?;
        Self::encode_semantic(slf, 43000, tuple.as_any())
    }
}
