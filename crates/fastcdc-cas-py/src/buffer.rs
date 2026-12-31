//! Zero-`unsafe` PEP-3118 buffer bridge for GIL-released Rust operations.
//!
//! Targets GIL-enabled CPython `>= 3.12` via the `cp312-abi3` Limited API.
//!
//! Soundness boundary across `py.detach(...)`:
//! - **Zero-copy (`ByteInput::ZeroCopy`):** permitted ONLY when the input is an
//!   **exact** `PyBytes` (`cast_exact::<PyBytes>()`) OR a C-contiguous 1D
//!   single-byte read-only `memoryview` whose `.obj` chain (walking `PyMemoryView`
//!   wrappers up to depth 16) terminates at an **exact** `PyBytes` AND whose
//!   full range `[view_base, view_end)` lies inside `[root_base, root_end)`.
//!   Because `ByteInput<'py>` lives on the caller's stack outside `py.detach`,
//!   `&root.as_bytes()[start..end]` is a plain `Send + Sync` Rust `&[u8]` slice
//!   whose backing `PyBytes` stays alive until the GIL is reacquired — requiring
//!   zero `unsafe` code!
//! - **Safe copy (`ByteInput::Owned`):** mandatory for `bytearray`,
//!   `memoryview(bytearray)`, `memoryview(bytearray).toreadonly()` (which can be
//!   mutated concurrently via the underlying `bytearray`), `array('B')`, `mmap`,
//!   PEP-688 `bytes` subclasses, and non-contiguous/strided 1D single-byte views.
//! - **Fail-closed rejection:** multi-byte formats (`item_size != 1`, e.g.
//!   `array('I')`) and multi-dimensional views (`ndim > 1`) raise
//!   `InvalidConfigError`; released/closed `memoryview` objects propagate
//!   CPython's `ValueError`.

use crate::InvalidConfigError;
use pyo3::buffer::PyBuffer;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyMemoryView};

const MAX_MEMORYVIEW_CHAIN_DEPTH: usize = 16;

/// Immutable byte input extracted from any 1D single-byte Python buffer exporter.
pub(crate) enum ByteInput<'py> {
    ZeroCopy {
        root: Bound<'py, PyBytes>,
        start: usize,
        end: usize,
    },
    Owned(Vec<u8>),
}

impl<'py> ByteInput<'py> {
    /// Extract bytes from `obj`, taking a zero-copy slice when strictly proven
    /// immutable (`exact PyBytes` root) and copying safely under the GIL otherwise.
    pub(crate) fn extract(py: Python<'py>, obj: &Bound<'py, PyAny>) -> PyResult<Self> {
        // 1. Fast path: exact `bytes` (rejects PEP-688 subclasses with custom `__buffer__`).
        if let Ok(b) = obj.cast_exact::<PyBytes>() {
            let end = b.as_bytes().len();
            return Ok(Self::ZeroCopy {
                root: b.clone(),
                start: 0,
                end,
            });
        }

        // 2. Acquire PEP-3118 single-byte buffer view under the GIL.
        let buf = match PyBuffer::<u8>::get(obj) {
            Ok(b) => b,
            Err(err) => {
                // Preserve ValueError for closed/released memoryview objects.
                if err.is_instance_of::<PyValueError>(py) {
                    return Err(err);
                }
                return Err(InvalidConfigError::new_err(format!(
                    "expected 1D single-byte buffer (bytes, bytearray, memoryview, array('B'), or mmap): {err}"
                )));
            }
        };

        // 3. Reject multi-dimensional or multi-byte element views fail-closed.
        if buf.dimensions() > 1 {
            let dims = buf.dimensions();
            drop(buf);
            return Err(InvalidConfigError::new_err(format!(
                "expected 1D byte buffer, got {dims}D view"
            )));
        }
        if buf.item_size() != 1 {
            let item_size = buf.item_size();
            drop(buf);
            return Err(InvalidConfigError::new_err(format!(
                "expected single-byte buffer (item_size=1), got item_size={item_size}"
            )));
        }

        // 4. Zero-copy iff readonly + C-contiguous + `.obj` chain terminates at exact `PyBytes`
        //    AND full `[view_base, view_end)` lies strictly within `[root_base, root_end)`.
        if buf.readonly() && buf.is_c_contiguous() {
            if let Some(root_bytes) = find_exact_pybytes_root(obj) {
                let len = buf.len_bytes();
                if len == 0 {
                    drop(buf);
                    return Ok(Self::ZeroCopy {
                        root: root_bytes,
                        start: 0,
                        end: 0,
                    });
                }
                let root_slice = root_bytes.as_bytes();
                let root_base = root_slice.as_ptr() as usize;
                let view_base = buf.buf_ptr() as usize;
                if let (Some(root_end), Some(view_end)) = (
                    root_base.checked_add(root_slice.len()),
                    view_base.checked_add(len),
                ) {
                    if view_base >= root_base && view_end <= root_end {
                        let start = view_base - root_base;
                        let end = start + len;
                        // Release PyBuffer while holding the GIL (PyBuffer::drop handles release).
                        drop(buf);
                        return Ok(Self::ZeroCopy {
                            root: root_bytes,
                            start,
                            end,
                        });
                    }
                }
            }
        }

        // 5. All mutable, `.toreadonly()`-over-mutable, non-exact-bytes, or strided views
        //    are safely copied under the GIL (respecting PEP-3118 strides natively).
        let copied = buf.to_vec(py)?;
        drop(buf);
        Ok(Self::Owned(copied))
    }

    /// Borrow an immutable byte slice (`Send + Sync`) safe to read across `py.detach(...)`.
    #[inline]
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::ZeroCopy { root, start, end } => &root.as_bytes()[*start..*end],
            Self::Owned(v) => v.as_slice(),
        }
    }

    /// Returns `true` iff this input was extracted via the zero-copy path.
    #[inline]
    pub(crate) fn is_zero_copy(&self) -> bool {
        matches!(self, Self::ZeroCopy { .. })
    }
}

/// Walk a `PyMemoryView` `.obj` chain (bounded to `MAX_MEMORYVIEW_CHAIN_DEPTH`)
/// and return the root object ONLY if it is an exact `PyBytes`.
fn find_exact_pybytes_root<'py>(obj: &Bound<'py, PyAny>) -> Option<Bound<'py, PyBytes>> {
    let mut cur: Bound<'py, PyAny> = obj.clone();
    for _ in 0..MAX_MEMORYVIEW_CHAIN_DEPTH {
        if let Ok(exact_bytes) = cur.cast_exact::<PyBytes>() {
            return Some(exact_bytes.clone());
        }
        if cur.cast_exact::<PyMemoryView>().is_err() {
            return None;
        }
        cur = cur.getattr("obj").ok()?;
    }
    cur.cast_exact::<PyBytes>().ok().cloned()
}
