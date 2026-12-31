//! Zero-`unsafe` PyO3 (`cp312-abi3`) bindings for `fastcdc-cas-core`.
//!
//! - Zero-copy PEP-3118 buffer slicing strictly for exact `PyBytes` and
//!   `PyBytes`-backed C-contiguous `memoryview`s; safe under-GIL copy for
//!   mutable, `.toreadonly()`, subclassed, and strided single-byte buffers.
//! - Strict lock ordering: no code path ever waits on `self.inner` (`Mutex`) or
//!   `RepoLock` (`flock`) while holding the Python GIL.
//! - Thread-local re-entrancy guard (`IN_STREAM_CALLBACK`) prevents same-thread
//!   `put_stream`/`get_stream` callbacks from deadlocking `Mutex` or `flock`.

mod buffer;

use buffer::ByteInput;
use fastcdc_cas_core::fsync::{create_unique_temp, sync_dir};
use fastcdc_cas_core::{
    active_backend, CasStore as CoreStore, ChunkerConfig, Error as CoreError, FastCdcChunker,
    FileChangeKind, GcPlan, GcPolicy, ImportOptions, PackPlanAction, PackPlanEntry, RepackPlan,
    RepackPolicy, ScrubCategory, ScrubConfig, ScrubReport, ScrubSeverity, SnapshotDiff, SnapshotId,
    SnapshotKind, StoreConfig, StreamChunker as CoreStreamChunker, DEFAULT_MAX_IMPORT_BYTES,
};
use pyo3::create_exception;
use pyo3::exceptions::{PyException, PyRuntimeError, PyTypeError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PyString};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::PathBuf;
use std::sync::Mutex;

create_exception!(_native, FastCdcError, PyException);
create_exception!(_native, InvalidConfigError, FastCdcError);
create_exception!(_native, CorruptionError, FastCdcError);
create_exception!(_native, PathTraversalError, FastCdcError);
create_exception!(_native, SnapshotNotFoundError, FastCdcError);
create_exception!(_native, DictionaryError, FastCdcError);

thread_local! {
    static IN_STREAM_CALLBACK: Cell<bool> = const { Cell::new(false) };
}

fn check_not_in_stream_callback() -> PyResult<()> {
    if IN_STREAM_CALLBACK.with(Cell::get) {
        return Err(PyRuntimeError::new_err(
            "re-entrant CasStore call inside put_stream/get_stream callback is not permitted",
        ));
    }
    Ok(())
}

struct StreamCallbackGuard {
    prev: bool,
}

impl StreamCallbackGuard {
    fn enter() -> Self {
        let prev = IN_STREAM_CALLBACK.with(|c| c.replace(true));
        Self { prev }
    }
}

impl Drop for StreamCallbackGuard {
    fn drop(&mut self) {
        IN_STREAM_CALLBACK.with(|c| c.set(self.prev));
    }
}

fn map_err(err: CoreError) -> PyErr {
    match err {
        CoreError::InvalidConfig(m) => InvalidConfigError::new_err(m),
        CoreError::Corruption(m) => CorruptionError::new_err(m),
        CoreError::PathTraversal(m) => PathTraversalError::new_err(m),
        CoreError::SnapshotNotFound(m) => SnapshotNotFoundError::new_err(m),
        CoreError::ChunkNotFound(m) => CorruptionError::new_err(format!("chunk not found: {m}")),
        CoreError::Dictionary(m) => DictionaryError::new_err(m),
        CoreError::Serialization(m) => FastCdcError::new_err(m),
        CoreError::Io(e) => PyErr::from(e),
    }
}

fn validate_path_str(path: &str) -> PyResult<PathBuf> {
    if path.is_empty() || path.contains('\0') {
        return Err(InvalidConfigError::new_err(
            "path must be non-empty and must not contain NUL bytes",
        ));
    }
    Ok(PathBuf::from(path))
}

fn extract_tags(tags: Option<BTreeMap<String, String>>) -> BTreeMap<String, String> {
    tags.unwrap_or_default()
}

fn pack_plan_entries_to_py<'py>(
    py: Python<'py>,
    entries: &[PackPlanEntry],
) -> PyResult<Bound<'py, PyList>> {
    let list = PyList::empty(py);
    for e in entries {
        let d = PyDict::new(py);
        d.set_item("pack_id", e.pack_id)?;
        d.set_item("filename", &e.filename)?;
        d.set_item("entry_count", e.entry_count)?;
        d.set_item("live_entries", e.live_entries)?;
        d.set_item("dead_entries", e.dead_entries)?;
        d.set_item("file_bytes", e.file_bytes)?;
        d.set_item("live_raw_bytes", e.live_raw_bytes)?;
        d.set_item(
            "action",
            match e.action {
                PackPlanAction::Keep => "keep",
                PackPlanAction::Compact => "compact",
                PackPlanAction::Delete => "delete",
            },
        )?;
        list.append(d)?;
    }
    Ok(list)
}

fn gc_plan_to_py(py: Python<'_>, plan: GcPlan) -> PyResult<Bound<'_, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("generation", plan.generation)?;
    d.set_item("live_chunks", plan.live_chunks)?;
    d.set_item("dead_chunks", plan.dead_chunks)?;
    d.set_item("packs_to_keep", plan.packs_to_keep)?;
    d.set_item("packs_to_compact", plan.packs_to_compact)?;
    d.set_item("packs_to_delete", plan.packs_to_delete)?;
    d.set_item("dicts_to_delete", plan.dicts_to_delete)?;
    d.set_item("orphaned_files", plan.orphaned_files)?;
    d.set_item("stale_temp_files", plan.stale_temp_files)?;
    d.set_item(
        "estimated_reclaimable_bytes",
        plan.estimated_reclaimable_bytes,
    )?;
    d.set_item("roaring_bitmap_bytes", plan.roaring_bitmap_bytes)?;
    d.set_item("packs", pack_plan_entries_to_py(py, &plan.packs)?)?;
    Ok(d)
}

fn repack_plan_to_py(py: Python<'_>, plan: RepackPlan) -> PyResult<Bound<'_, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("packs_to_keep", plan.packs_to_keep)?;
    d.set_item("packs_to_compact", plan.packs_to_compact)?;
    d.set_item("packs_to_coalesce", plan.packs_to_coalesce)?;
    d.set_item("packs_to_delete", plan.packs_to_delete)?;
    d.set_item("planned_input_bytes", plan.planned_input_bytes)?;
    d.set_item("chunks_to_copy_verbatim", plan.chunks_to_copy_verbatim)?;
    d.set_item("chunks_to_reencode", plan.chunks_to_reencode)?;
    d.set_item("dicts_to_delete", plan.dicts_to_delete)?;
    d.set_item("orphaned_files", plan.orphaned_files)?;
    d.set_item("stale_temp_files", plan.stale_temp_files)?;
    d.set_item("budget_capped", plan.budget_capped)?;
    d.set_item("packs", pack_plan_entries_to_py(py, &plan.packs)?)?;
    Ok(d)
}

fn snapshot_diff_to_py(py: Python<'_>, diff: SnapshotDiff) -> PyResult<Bound<'_, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("base_id", diff.base_id.to_hex())?;
    d.set_item("target_id", diff.target_id.to_hex())?;
    d.set_item(
        "kind",
        match diff.kind {
            SnapshotKind::Blob => "blob",
            SnapshotKind::Directory => "directory",
        },
    )?;
    d.set_item("base_merkle_root", diff.base_merkle_root)?;
    d.set_item("target_merkle_root", diff.target_merkle_root)?;
    d.set_item("files_added", diff.files_added)?;
    d.set_item("files_removed", diff.files_removed)?;
    d.set_item("files_modified", diff.files_modified)?;
    d.set_item("files_mode_changed", diff.files_mode_changed)?;
    d.set_item("files_unchanged", diff.files_unchanged)?;
    d.set_item("unique_chunks_base", diff.unique_chunks_base)?;
    d.set_item("unique_chunks_target", diff.unique_chunks_target)?;
    d.set_item("unique_chunks_shared", diff.unique_chunks_shared)?;
    d.set_item(
        "unique_chunks_only_in_target",
        diff.unique_chunks_only_in_target,
    )?;
    d.set_item(
        "bytes_to_transfer_incremental",
        diff.bytes_to_transfer_incremental,
    )?;

    let entries = PyList::empty(py);
    for e in diff.entries {
        let ed = PyDict::new(py);
        ed.set_item("rel_path", e.rel_path)?;
        ed.set_item(
            "kind",
            match e.kind {
                FileChangeKind::Added => "added",
                FileChangeKind::Removed => "removed",
                FileChangeKind::Modified => "modified",
                FileChangeKind::ModeChanged => "mode_changed",
            },
        )?;
        ed.set_item("old_size", e.old_size)?;
        ed.set_item("new_size", e.new_size)?;
        ed.set_item("old_mode", e.old_mode)?;
        ed.set_item("new_mode", e.new_mode)?;
        ed.set_item("shared_chunks", e.shared_chunks)?;
        ed.set_item("added_chunks", e.added_chunks)?;
        ed.set_item("removed_chunks", e.removed_chunks)?;
        ed.set_item("delta_bytes_added", e.delta_bytes_added)?;
        ed.set_item("reused_bytes", e.reused_bytes)?;
        entries.append(ed)?;
    }
    d.set_item("entries", entries)?;
    Ok(d)
}

fn scrub_report_to_py(py: Python<'_>, report: ScrubReport) -> PyResult<Bound<'_, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("ok", report.ok)?;
    d.set_item("generation", report.generation)?;
    d.set_item("threads_used", report.threads_used)?;
    d.set_item("packs_scrubbed", report.packs_scrubbed)?;
    d.set_item("dicts_scrubbed", report.dicts_scrubbed)?;
    d.set_item("snapshots_scrubbed", report.snapshots_scrubbed)?;
    d.set_item("chunks_scrubbed", report.chunks_scrubbed)?;
    d.set_item("bytes_scrubbed", report.bytes_scrubbed)?;
    d.set_item("orphan_files_found", report.orphan_files_found)?;
    d.set_item("stale_temp_files_found", report.stale_temp_files_found)?;
    d.set_item("findings_truncated", report.findings_truncated)?;
    d.set_item("elapsed_ms", report.elapsed_ms)?;

    let findings = PyList::empty(py);
    for f in report.findings {
        let fd = PyDict::new(py);
        fd.set_item(
            "severity",
            match f.severity {
                ScrubSeverity::Error => "error",
                ScrubSeverity::Warning => "warning",
            },
        )?;
        fd.set_item(
            "category",
            match f.category {
                ScrubCategory::CurrentPointer => "current_pointer",
                ScrubCategory::Manifest => "manifest",
                ScrubCategory::Dictionary => "dictionary",
                ScrubCategory::PackIndex => "pack_index",
                ScrubCategory::PackPayloadCrc => "pack_payload_crc",
                ScrubCategory::PackPayloadDecompress => "pack_payload_decompress",
                ScrubCategory::PackPayloadBlake3 => "pack_payload_blake3",
                ScrubCategory::SnapshotRecipe => "snapshot_recipe",
                ScrubCategory::MissingChunk => "missing_chunk",
                ScrubCategory::BudgetExceeded => "budget_exceeded",
                ScrubCategory::OrphanFile => "orphan_file",
                ScrubCategory::StaleTempFile => "stale_temp_file",
            },
        )?;
        fd.set_item("pack_id", f.pack_id)?;
        fd.set_item("chunk_id", f.chunk_id)?;
        fd.set_item("snapshot_id", f.snapshot_id)?;
        fd.set_item("path", f.path)?;
        fd.set_item("message", f.message)?;
        findings.append(fd)?;
    }
    d.set_item("findings", findings)?;
    Ok(d)
}

/// Adapter bridging a Python `.read(n)` object to `std::io::Read` across `py.detach`.
struct PyReadAdapter {
    reader: Py<PyAny>,
    read_size: usize,
    stash: Vec<u8>,
    stash_pos: usize,
    py_err: Option<PyErr>,
}

impl PyReadAdapter {
    fn new(reader: Py<PyAny>, read_size: usize) -> Self {
        Self {
            reader,
            read_size,
            stash: Vec::new(),
            stash_pos: 0,
            py_err: None,
        }
    }
}

impl Read for PyReadAdapter {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.stash_pos < self.stash.len() {
            let avail = self.stash.len() - self.stash_pos;
            let n = avail.min(buf.len());
            buf[..n].copy_from_slice(&self.stash[self.stash_pos..self.stash_pos + n]);
            self.stash_pos += n;
            if self.stash_pos == self.stash.len() {
                self.stash.clear();
                self.stash_pos = 0;
            }
            return Ok(n);
        }

        let ask = self.read_size.max(1);
        Python::attach(|py| {
            let _cb = StreamCallbackGuard::enter();
            let obj = match self.reader.bind(py).call_method1("read", (ask,)) {
                Ok(v) => v,
                Err(err) => {
                    self.py_err = Some(err);
                    return Err(io::Error::other("python reader.read() raised an exception"));
                }
            };
            if obj.is_none() {
                self.py_err = Some(InvalidConfigError::new_err(
                    "reader.read() returned None; expected bytes-like object",
                ));
                return Err(io::Error::other("reader.read() returned None"));
            }
            if obj.is_instance_of::<PyString>() {
                self.py_err = Some(PyTypeError::new_err(
                    "reader.read() returned str; expected bytes-like object",
                ));
                return Err(io::Error::other("reader.read() returned str"));
            }
            let input = match ByteInput::extract(py, &obj) {
                Ok(i) => i,
                Err(err) => {
                    self.py_err = Some(err);
                    return Err(io::Error::other("reader.read() returned invalid buffer"));
                }
            };
            let slice = input.as_slice();
            if slice.is_empty() {
                return Ok(0);
            }
            let n = slice.len().min(buf.len());
            buf[..n].copy_from_slice(&slice[..n]);
            if slice.len() > n {
                self.stash.clear();
                self.stash.extend_from_slice(&slice[n..]);
                self.stash_pos = 0;
            }
            Ok(n)
        })
    }
}

/// Adapter bridging a Python `.write(bytes)` object to `std::io::Write` across `py.detach`.
struct PyWriteAdapter {
    writer: Py<PyAny>,
    py_err: Option<PyErr>,
}

impl PyWriteAdapter {
    fn new(writer: Py<PyAny>) -> Self {
        Self {
            writer,
            py_err: None,
        }
    }
}

const PY_WRITE_MAX_WINDOW: usize = 256 * 1024;

impl Write for PyWriteAdapter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // Adaptive bounded window keeps total copies O(n) even against writers
        // returning tiny short writes (e.g., 1 byte per call).
        let mut window_cap = buf.len().min(PY_WRITE_MAX_WINDOW);
        let mut offset = 0usize;
        while offset < buf.len() {
            let end = (offset + window_cap).min(buf.len());
            let window = &buf[offset..end];
            let step = Python::attach(|py| {
                let _cb = StreamCallbackGuard::enter();
                // Always hand Python a fresh `bytes` copy (never a view over Rust memory).
                let py_bytes = PyBytes::new(py, window);
                let res = match self.writer.bind(py).call_method1("write", (py_bytes,)) {
                    Ok(v) => v,
                    Err(err) => {
                        self.py_err = Some(err);
                        return Err(io::Error::other(
                            "python writer.write() raised an exception",
                        ));
                    }
                };
                let written_isize = match res.extract::<isize>() {
                    Ok(n) => n,
                    Err(_) => {
                        self.py_err = Some(FastCdcError::new_err(
                            "writer.write() must return a positive integer byte count",
                        ));
                        return Err(io::Error::other("writer.write() returned non-int"));
                    }
                };
                let window_len = window.len();
                if written_isize <= 0 || (written_isize as usize) > window_len {
                    self.py_err = Some(FastCdcError::new_err(format!(
                        "writer.write() returned invalid byte count {written_isize} (expected 1..={window_len})"
                    )));
                    return Err(io::Error::other("writer.write() returned invalid count"));
                }
                Ok(written_isize as usize)
            })?;
            offset += step;
            if step < window.len() {
                window_cap = step.max(1);
            } else if window_cap < PY_WRITE_MAX_WINDOW {
                window_cap = window_cap.saturating_mul(2).min(PY_WRITE_MAX_WINDOW);
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Python::attach(|py| {
            let _cb = StreamCallbackGuard::enter();
            let bound = self.writer.bind(py);
            if bound.hasattr("flush").unwrap_or(false) {
                if let Err(err) = bound.call_method0("flush") {
                    self.py_err = Some(err);
                    return Err(io::Error::other(
                        "python writer.flush() raised an exception",
                    ));
                }
            }
            Ok(())
        })
    }
}

/// Return the fastest SIMD FastCDC backend active on the current CPU.
#[pyfunction]
fn active_simd_backend() -> &'static str {
    active_backend().as_str()
}

/// Inspect how a Python buffer object is extracted (`"zero_copy"` or `"copied"`).
#[pyfunction]
fn _buffer_mode(py: Python<'_>, data: &Bound<'_, PyAny>) -> PyResult<&'static str> {
    let input = ByteInput::extract(py, data)?;
    if input.is_zero_copy() {
        Ok("zero_copy")
    } else {
        Ok("copied")
    }
}

/// Partition `data` (any 1D single-byte buffer) into content-defined `(offset, length)` spans.
#[pyfunction]
#[pyo3(signature = (data, min_size=4096, avg_size=16384, max_size=65536, normalization=2))]
fn chunk_bytes(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    min_size: usize,
    avg_size: usize,
    max_size: usize,
    normalization: u32,
) -> PyResult<Vec<(usize, usize)>> {
    let input = ByteInput::extract(py, data)?;
    let cfg = ChunkerConfig::new(min_size, avg_size, max_size, normalization).map_err(map_err)?;
    let chunker = FastCdcChunker::new(cfg).map_err(map_err)?;
    let slice = input.as_slice();
    let spans = py.detach(|| {
        chunker
            .chunk_iter(slice)
            .map(|c| (c.offset, c.length))
            .collect::<Vec<_>>()
    });
    Ok(spans)
}

/// Partition a sequence of 1D single-byte buffers under a single GIL release.
#[pyfunction]
#[pyo3(signature = (buffers, min_size=4096, avg_size=16384, max_size=65536, normalization=2))]
fn chunk_bytes_batch(
    py: Python<'_>,
    buffers: &Bound<'_, PyAny>,
    min_size: usize,
    avg_size: usize,
    max_size: usize,
    normalization: u32,
) -> PyResult<Vec<Vec<(usize, usize)>>> {
    let cfg = ChunkerConfig::new(min_size, avg_size, max_size, normalization).map_err(map_err)?;
    let chunker = FastCdcChunker::new(cfg).map_err(map_err)?;

    let iter = buffers
        .try_iter()
        .map_err(|_| InvalidConfigError::new_err("buffers must be an iterable of byte buffers"))?;
    let mut inputs: Vec<ByteInput<'_>> = Vec::new();
    for item in iter {
        let obj = item?;
        inputs.push(ByteInput::extract(py, &obj)?);
    }

    let slices: Vec<&[u8]> = inputs.iter().map(ByteInput::as_slice).collect();
    let results = py.detach(|| {
        slices
            .iter()
            .map(|s| {
                chunker
                    .chunk_iter(s)
                    .map(|c| (c.offset, c.length))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
    });
    Ok(results)
}

/// Incremental streaming FastCDC chunker emitting bit-identical boundaries to `chunk_bytes`.
#[pyclass(name = "StreamChunker")]
struct PyStreamChunker {
    cfg: ChunkerConfig,
    inner: Mutex<Option<CoreStreamChunker>>,
}

#[pymethods]
impl PyStreamChunker {
    #[new]
    #[pyo3(signature = (min_size=4096, avg_size=16384, max_size=65536, normalization=2))]
    fn new(
        min_size: usize,
        avg_size: usize,
        max_size: usize,
        normalization: u32,
    ) -> PyResult<Self> {
        let cfg =
            ChunkerConfig::new(min_size, avg_size, max_size, normalization).map_err(map_err)?;
        let sc = CoreStreamChunker::new(cfg).map_err(map_err)?;
        Ok(Self {
            cfg,
            inner: Mutex::new(Some(sc)),
        })
    }

    fn feed<'py>(&self, py: Python<'py>, data: &Bound<'_, PyAny>) -> PyResult<Bound<'py, PyList>> {
        let input = ByteInput::extract(py, data)?;
        let slice = input.as_slice();
        let chunks = py.detach(|| -> PyResult<Vec<Vec<u8>>> {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| PyRuntimeError::new_err("StreamChunker mutex poisoned"))?;
            let sc = guard.as_mut().ok_or_else(|| {
                FastCdcError::new_err("StreamChunker already finished; call reset() before feed()")
            })?;
            Ok(sc.feed(slice))
        })?;
        let list = PyList::empty(py);
        for c in chunks {
            list.append(PyBytes::new(py, &c))?;
        }
        Ok(list)
    }

    fn finish<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let chunks = py.detach(|| -> PyResult<Vec<Vec<u8>>> {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| PyRuntimeError::new_err("StreamChunker mutex poisoned"))?;
            match guard.take() {
                Some(sc) => Ok(sc.finish()),
                None => Ok(Vec::new()),
            }
        })?;
        let list = PyList::empty(py);
        for c in chunks {
            list.append(PyBytes::new(py, &c))?;
        }
        Ok(list)
    }

    fn reset(&self, py: Python<'_>) -> PyResult<()> {
        py.detach(|| {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| PyRuntimeError::new_err("StreamChunker mutex poisoned"))?;
            *guard = Some(CoreStreamChunker::new(self.cfg).map_err(map_err)?);
            Ok(())
        })
    }
}

/// Crash-safe FastCDC content-addressed packfile store handle.
#[pyclass(name = "NativeCasStore")]
struct PyCasStore {
    inner: Mutex<Option<CoreStore>>,
}

impl PyCasStore {
    fn with_store<T, F>(&self, f: F) -> PyResult<T>
    where
        F: FnOnce(&mut CoreStore) -> fastcdc_cas_core::Result<T>,
    {
        check_not_in_stream_callback()?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| PyRuntimeError::new_err("store mutex poisoned"))?;
        let store = guard
            .as_mut()
            .ok_or_else(|| FastCdcError::new_err("CasStore has been closed"))?;
        f(store).map_err(map_err)
    }
}

#[pymethods]
impl PyCasStore {
    #[new]
    #[pyo3(signature = (
        path,
        min_size=4096,
        avg_size=16384,
        max_size=65536,
        normalization=2,
        compression_level=3,
        pack_target_bytes=16 * 1024 * 1024
    ))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        py: Python<'_>,
        path: &str,
        min_size: usize,
        avg_size: usize,
        max_size: usize,
        normalization: u32,
        compression_level: i32,
        pack_target_bytes: u64,
    ) -> PyResult<Self> {
        check_not_in_stream_callback()?;
        let root = validate_path_str(path)?;
        let chunker =
            ChunkerConfig::new(min_size, avg_size, max_size, normalization).map_err(map_err)?;
        let cfg = StoreConfig {
            chunker,
            compression_level,
            pack_target_bytes,
        };
        cfg.validate().map_err(map_err)?;
        let store = py
            .detach(move || CoreStore::open_or_create(&root, cfg))
            .map_err(map_err)?;
        Ok(Self {
            inner: Mutex::new(Some(store)),
        })
    }

    fn close(&self, py: Python<'_>) -> PyResult<()> {
        check_not_in_stream_callback()?;
        py.detach(|| {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| PyRuntimeError::new_err("store mutex poisoned"))?;
            *guard = None;
            Ok(())
        })
    }

    #[pyo3(signature = (data, tags=None))]
    fn put_bytes(
        &self,
        py: Python<'_>,
        data: &Bound<'_, PyAny>,
        tags: Option<BTreeMap<String, String>>,
    ) -> PyResult<String> {
        let input = ByteInput::extract(py, data)?;
        let tag_map = extract_tags(tags);
        let slice = input.as_slice();
        let id = py.detach(|| self.with_store(|s| s.put_bytes(slice, tag_map)))?;
        Ok(id.to_hex())
    }

    #[pyo3(signature = (items, tags=None))]
    fn put_bytes_batch(
        &self,
        py: Python<'_>,
        items: &Bound<'_, PyAny>,
        tags: Option<BTreeMap<String, String>>,
    ) -> PyResult<Vec<String>> {
        let iter = items.try_iter().map_err(|_| {
            InvalidConfigError::new_err("items must be an iterable of byte buffers")
        })?;
        let mut inputs: Vec<ByteInput<'_>> = Vec::new();
        for item in iter {
            let obj = item?;
            inputs.push(ByteInput::extract(py, &obj)?);
        }
        let tag_map = extract_tags(tags);
        let slices: Vec<&[u8]> = inputs.iter().map(ByteInput::as_slice).collect();
        let ids = py.detach(|| self.with_store(|s| s.put_bytes_batch(&slices, tag_map)))?;
        Ok(ids.into_iter().map(|id| id.to_hex()).collect())
    }

    fn get_bytes<'py>(&self, py: Python<'py>, snapshot_id: &str) -> PyResult<Bound<'py, PyBytes>> {
        let id = SnapshotId::from_hex(snapshot_id).map_err(map_err)?;
        let data = py.detach(|| self.with_store(|s| s.get_bytes(&id)))?;
        Ok(PyBytes::new(py, &data))
    }

    fn get_bytes_batch<'py>(
        &self,
        py: Python<'py>,
        snapshot_ids: Vec<String>,
    ) -> PyResult<Bound<'py, PyList>> {
        let mut parsed = Vec::with_capacity(snapshot_ids.len());
        for hex in &snapshot_ids {
            parsed.push(SnapshotId::from_hex(hex).map_err(map_err)?);
        }
        let blobs = py.detach(|| self.with_store(|s| s.get_bytes_batch(&parsed)))?;
        let list = PyList::empty(py);
        for b in blobs {
            list.append(PyBytes::new(py, &b))?;
        }
        Ok(list)
    }

    #[pyo3(signature = (reader, read_size=262144, tags=None))]
    fn put_stream(
        &self,
        py: Python<'_>,
        reader: &Bound<'_, PyAny>,
        read_size: usize,
        tags: Option<BTreeMap<String, String>>,
    ) -> PyResult<String> {
        check_not_in_stream_callback()?;
        if read_size == 0 {
            return Err(InvalidConfigError::new_err("read_size must be >= 1"));
        }
        if !reader.hasattr("read")? {
            return Err(InvalidConfigError::new_err(
                "reader must expose a .read(n) method",
            ));
        }
        let tag_map = extract_tags(tags);
        let mut adapter = PyReadAdapter::new(reader.clone().unbind(), read_size);
        let res = py.detach(|| self.with_store(|s| s.put_reader(&mut adapter, tag_map)));
        if let Some(py_err) = adapter.py_err.take() {
            return Err(py_err);
        }
        let id = res?;
        Ok(id.to_hex())
    }

    fn get_stream(
        &self,
        py: Python<'_>,
        snapshot_id: &str,
        writer: &Bound<'_, PyAny>,
    ) -> PyResult<u64> {
        check_not_in_stream_callback()?;
        let id = SnapshotId::from_hex(snapshot_id).map_err(map_err)?;
        if !writer.hasattr("write")? {
            return Err(InvalidConfigError::new_err(
                "writer must expose a .write(data) method",
            ));
        }
        let mut adapter = PyWriteAdapter::new(writer.clone().unbind());
        let res = py.detach(|| self.with_store(|s| s.read_blob_to_writer(&id, &mut adapter)));
        if let Some(py_err) = adapter.py_err.take() {
            return Err(py_err);
        }
        res
    }

    #[pyo3(signature = (path, tags=None))]
    fn put_directory(
        &self,
        py: Python<'_>,
        path: &str,
        tags: Option<BTreeMap<String, String>>,
    ) -> PyResult<String> {
        let dir = validate_path_str(path)?;
        let tag_map = extract_tags(tags);
        let id = py.detach(|| self.with_store(|s| s.put_directory(&dir, tag_map)))?;
        Ok(id.to_hex())
    }

    fn restore_directory<'py>(
        &self,
        py: Python<'py>,
        snapshot_id: &str,
        dest: &str,
    ) -> PyResult<Bound<'py, PyDict>> {
        let id = SnapshotId::from_hex(snapshot_id).map_err(map_err)?;
        let dest_path = validate_path_str(dest)?;
        let stats = py.detach(|| self.with_store(|s| s.restore_directory(&id, &dest_path)))?;
        let d = PyDict::new(py);
        d.set_item("snapshot_id", stats.snapshot_id.to_hex())?;
        d.set_item("files_restored", stats.files_restored)?;
        d.set_item("bytes_restored", stats.bytes_restored)?;
        Ok(d)
    }

    #[pyo3(signature = (max_samples=1000, dict_size=65536))]
    fn train_dictionary<'py>(
        &self,
        py: Python<'py>,
        max_samples: usize,
        dict_size: usize,
    ) -> PyResult<Bound<'py, PyDict>> {
        let meta = py.detach(|| self.with_store(|s| s.train_dictionary(max_samples, dict_size)))?;
        let d = PyDict::new(py);
        d.set_item("id", meta.id)?;
        d.set_item("filename", meta.filename)?;
        d.set_item("blake3", meta.blake3)?;
        d.set_item("size_bytes", meta.size_bytes)?;
        d.set_item("sample_count", meta.sample_count)?;
        d.set_item("created_at_epoch_ms", meta.created_at_epoch_ms)?;
        Ok(d)
    }

    fn list_snapshots<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let snaps = py.detach(|| self.with_store(|s| s.list_snapshots()))?;
        let list = PyList::empty(py);
        for s in snaps {
            let d = PyDict::new(py);
            d.set_item("id", s.id.to_hex())?;
            d.set_item(
                "kind",
                match s.kind {
                    SnapshotKind::Blob => "blob",
                    SnapshotKind::Directory => "directory",
                },
            )?;
            d.set_item("total_bytes", s.total_bytes)?;
            d.set_item("chunk_count", s.chunk_count)?;
            d.set_item("file_count", s.file_count)?;
            d.set_item("created_at_epoch_ms", s.created_at_epoch_ms)?;
            d.set_item("tags", s.tags)?;
            d.set_item("merkle_root", s.merkle_root)?;
            list.append(d)?;
        }
        Ok(list)
    }

    fn delete_snapshot(&self, py: Python<'_>, snapshot_id: &str) -> PyResult<()> {
        let id = SnapshotId::from_hex(snapshot_id).map_err(map_err)?;
        py.detach(|| self.with_store(|s| s.delete_snapshot(&id)))
    }

    #[pyo3(signature = (repack_threshold=0.25))]
    fn gc<'py>(&self, py: Python<'py>, repack_threshold: f64) -> PyResult<Bound<'py, PyDict>> {
        let policy = GcPolicy { repack_threshold };
        policy.validate().map_err(map_err)?;
        let st = py.detach(|| self.with_store(|s| s.gc(policy)))?;
        let d = PyDict::new(py);
        d.set_item("live_chunks", st.live_chunks)?;
        d.set_item("dead_chunks", st.dead_chunks)?;
        d.set_item("packs_kept", st.packs_kept)?;
        d.set_item("packs_repacked", st.packs_repacked)?;
        d.set_item("packs_created", st.packs_created)?;
        d.set_item("packs_deleted", st.packs_deleted)?;
        d.set_item("dicts_deleted", st.dicts_deleted)?;
        d.set_item("snapshots_orphaned_deleted", st.snapshots_orphaned_deleted)?;
        d.set_item("manifests_pruned", st.manifests_pruned)?;
        d.set_item("temp_files_cleaned", st.temp_files_cleaned)?;
        d.set_item("bytes_before", st.bytes_before)?;
        d.set_item("bytes_after", st.bytes_after)?;
        d.set_item("bytes_reclaimed", st.bytes_reclaimed)?;
        d.set_item("roaring_bitmap_bytes", st.roaring_bitmap_bytes)?;
        Ok(d)
    }

    #[pyo3(signature = (repack_threshold=0.25))]
    fn plan_gc<'py>(&self, py: Python<'py>, repack_threshold: f64) -> PyResult<Bound<'py, PyDict>> {
        let policy = GcPolicy { repack_threshold };
        policy.validate().map_err(map_err)?;
        let plan = py.detach(|| self.with_store(|s| s.plan_gc(policy)))?;
        gc_plan_to_py(py, plan)
    }

    #[pyo3(signature = (
        target_pack_bytes=None,
        min_pack_fill_ratio=0.50,
        repack_threshold=0.25,
        recompress_with_active_dict=false,
        max_bytes_budget=None,
        sweep_orphans=true
    ))]
    #[allow(clippy::too_many_arguments)]
    fn plan_repack<'py>(
        &self,
        py: Python<'py>,
        target_pack_bytes: Option<u64>,
        min_pack_fill_ratio: f64,
        repack_threshold: f64,
        recompress_with_active_dict: bool,
        max_bytes_budget: Option<u64>,
        sweep_orphans: bool,
    ) -> PyResult<Bound<'py, PyDict>> {
        let policy = RepackPolicy {
            target_pack_bytes,
            min_pack_fill_ratio,
            repack_threshold,
            recompress_with_active_dict,
            max_bytes_budget,
            sweep_orphans,
        };
        policy.validate().map_err(map_err)?;
        let plan = py.detach(|| self.with_store(|s| s.plan_repack(policy)))?;
        repack_plan_to_py(py, plan)
    }

    #[pyo3(signature = (
        target_pack_bytes=None,
        min_pack_fill_ratio=0.50,
        repack_threshold=0.25,
        recompress_with_active_dict=false,
        max_bytes_budget=None,
        sweep_orphans=true
    ))]
    #[allow(clippy::too_many_arguments)]
    fn repack<'py>(
        &self,
        py: Python<'py>,
        target_pack_bytes: Option<u64>,
        min_pack_fill_ratio: f64,
        repack_threshold: f64,
        recompress_with_active_dict: bool,
        max_bytes_budget: Option<u64>,
        sweep_orphans: bool,
    ) -> PyResult<Bound<'py, PyDict>> {
        let policy = RepackPolicy {
            target_pack_bytes,
            min_pack_fill_ratio,
            repack_threshold,
            recompress_with_active_dict,
            max_bytes_budget,
            sweep_orphans,
        };
        policy.validate().map_err(map_err)?;
        let st = py.detach(|| self.with_store(|s| s.repack(policy)))?;
        let d = PyDict::new(py);
        d.set_item("live_chunks", st.live_chunks)?;
        d.set_item("dead_chunks", st.dead_chunks)?;
        d.set_item("chunks_copied_verbatim", st.chunks_copied_verbatim)?;
        d.set_item("chunks_reencoded", st.chunks_reencoded)?;
        d.set_item("packs_kept", st.packs_kept)?;
        d.set_item("packs_repacked", st.packs_repacked)?;
        d.set_item("packs_coalesced", st.packs_coalesced)?;
        d.set_item("packs_created", st.packs_created)?;
        d.set_item("packs_deleted", st.packs_deleted)?;
        d.set_item("dicts_deleted", st.dicts_deleted)?;
        d.set_item("snapshots_orphaned_deleted", st.snapshots_orphaned_deleted)?;
        d.set_item("manifests_pruned", st.manifests_pruned)?;
        d.set_item("temp_files_cleaned", st.temp_files_cleaned)?;
        d.set_item("bytes_before", st.bytes_before)?;
        d.set_item("bytes_after", st.bytes_after)?;
        d.set_item("bytes_reclaimed", st.bytes_reclaimed)?;
        d.set_item("roaring_bitmap_bytes", st.roaring_bitmap_bytes)?;
        Ok(d)
    }

    fn merkle_root(&self, py: Python<'_>, snapshot_id: &str) -> PyResult<String> {
        let id = SnapshotId::from_hex(snapshot_id).map_err(map_err)?;
        py.detach(|| self.with_store(|s| s.snapshot_merkle_root(&id)))
    }

    fn diff_snapshots<'py>(
        &self,
        py: Python<'py>,
        base_snapshot_id: &str,
        target_snapshot_id: &str,
    ) -> PyResult<Bound<'py, PyDict>> {
        let base_id = SnapshotId::from_hex(base_snapshot_id).map_err(map_err)?;
        let target_id = SnapshotId::from_hex(target_snapshot_id).map_err(map_err)?;
        let diff = py.detach(|| self.with_store(|s| s.diff_snapshots(&base_id, &target_id)))?;
        snapshot_diff_to_py(py, diff)
    }

    #[pyo3(signature = (snapshot_id, dest_path, base_snapshot_id=None))]
    fn export_snapshot<'py>(
        &self,
        py: Python<'py>,
        snapshot_id: &str,
        dest_path: &str,
        base_snapshot_id: Option<&str>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let snap_id = SnapshotId::from_hex(snapshot_id).map_err(map_err)?;
        let base_id = match base_snapshot_id {
            Some(hex) => Some(SnapshotId::from_hex(hex).map_err(map_err)?),
            None => None,
        };
        let out_path = validate_path_str(dest_path)?;
        let stats = py.detach(|| {
            self.with_store(|s| {
                let parent = out_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| std::path::Path::new("."));
                let (file, tmp_path) = create_unique_temp(parent, "bundle")?;
                let res = (|| -> fastcdc_cas_core::Result<_> {
                    let mut bw = BufWriter::with_capacity(256 * 1024, file);
                    let st = s.export_snapshot_stream(&snap_id, base_id.as_ref(), &mut bw)?;
                    bw.flush()?;
                    let inner = bw.into_inner().map_err(|e| CoreError::Io(e.into_error()))?;
                    inner.sync_all()?;
                    Ok(st)
                })();
                match res {
                    Ok(st) => {
                        if let Err(err) = fs::rename(&tmp_path, &out_path) {
                            let _ = fs::remove_file(&tmp_path);
                            return Err(CoreError::Io(err));
                        }
                        sync_dir(parent)?;
                        Ok(st)
                    }
                    Err(e) => {
                        let _ = fs::remove_file(&tmp_path);
                        Err(e)
                    }
                }
            })
        })?;
        let d = PyDict::new(py);
        d.set_item("snapshot_id", stats.snapshot_id.to_hex())?;
        d.set_item(
            "base_snapshot_id",
            stats.base_snapshot_id.map(|b| b.to_hex()),
        )?;
        d.set_item("merkle_root", stats.merkle_root)?;
        d.set_item("chunks_exported", stats.chunks_exported)?;
        d.set_item("chunks_skipped_from_base", stats.chunks_skipped_from_base)?;
        d.set_item("chunks_reencoded_portable", stats.chunks_reencoded_portable)?;
        d.set_item("stream_bytes", stats.stream_bytes)?;
        Ok(d)
    }

    #[pyo3(signature = (src_path, expected_snapshot_id=None, max_total_bytes=Some(DEFAULT_MAX_IMPORT_BYTES)))]
    fn import_snapshot<'py>(
        &self,
        py: Python<'py>,
        src_path: &str,
        expected_snapshot_id: Option<&str>,
        max_total_bytes: Option<u64>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let in_path = validate_path_str(src_path)?;
        let expected_id = match expected_snapshot_id {
            Some(hex) => Some(SnapshotId::from_hex(hex).map_err(map_err)?),
            None => None,
        };
        let opts = ImportOptions {
            expected_snapshot_id: expected_id,
            max_total_bytes: max_total_bytes.filter(|&b| b > 0),
        };
        let stats = py.detach(|| {
            self.with_store(|s| {
                let file = fs::File::open(&in_path)?;
                let br = BufReader::with_capacity(256 * 1024, file);
                s.import_snapshot_stream(br, opts)
            })
        })?;
        let d = PyDict::new(py);
        d.set_item("snapshot_id", stats.snapshot_id.to_hex())?;
        d.set_item("merkle_root", stats.merkle_root)?;
        d.set_item("chunks_imported", stats.chunks_imported)?;
        d.set_item("chunks_reused_existing", stats.chunks_reused_existing)?;
        d.set_item("packs_created", stats.packs_created)?;
        d.set_item("stream_bytes", stats.stream_bytes)?;
        Ok(d)
    }

    #[pyo3(signature = (deep=true, threads=0, check_orphans=true, max_findings=1024))]
    fn scrub<'py>(
        &self,
        py: Python<'py>,
        deep: bool,
        threads: usize,
        check_orphans: bool,
        max_findings: usize,
    ) -> PyResult<Bound<'py, PyDict>> {
        let cfg = ScrubConfig {
            deep,
            threads,
            check_orphans,
            max_findings,
        };
        cfg.validate().map_err(map_err)?;
        let report = py.detach(|| self.with_store(|s| s.scrub(cfg)))?;
        scrub_report_to_py(py, report)
    }

    #[pyo3(signature = (deep=true))]
    fn verify<'py>(&self, py: Python<'py>, deep: bool) -> PyResult<Bound<'py, PyDict>> {
        let vr = py.detach(|| self.with_store(|s| s.verify(deep)))?;
        let d = PyDict::new(py);
        d.set_item("ok", vr.ok)?;
        d.set_item("generation", vr.generation)?;
        d.set_item("packs_verified", vr.packs_verified)?;
        d.set_item("dicts_verified", vr.dicts_verified)?;
        d.set_item("snapshots_verified", vr.snapshots_verified)?;
        d.set_item("chunks_deep_verified", vr.chunks_deep_verified)?;
        Ok(d)
    }

    fn stats<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let st = py.detach(|| self.with_store(|s| s.stats()))?;
        let d = PyDict::new(py);
        d.set_item("generation", st.generation)?;
        d.set_item("snapshot_count", st.snapshot_count)?;
        d.set_item("pack_count", st.pack_count)?;
        d.set_item("dict_count", st.dict_count)?;
        d.set_item("active_dict_id", st.active_dict_id)?;
        d.set_item("unique_chunk_count", st.unique_chunk_count)?;
        d.set_item("logical_bytes", st.logical_bytes)?;
        d.set_item("total_pack_bytes", st.total_pack_bytes)?;
        d.set_item("total_disk_bytes", st.total_disk_bytes)?;
        d.set_item("dedup_ratio", st.dedup_ratio)?;
        Ok(d)
    }
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(active_simd_backend, m)?)?;
    m.add_function(wrap_pyfunction!(_buffer_mode, m)?)?;
    m.add_function(wrap_pyfunction!(chunk_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(chunk_bytes_batch, m)?)?;
    m.add_class::<PyStreamChunker>()?;
    m.add_class::<PyCasStore>()?;
    m.add("FastCdcError", m.py().get_type::<FastCdcError>())?;
    m.add(
        "InvalidConfigError",
        m.py().get_type::<InvalidConfigError>(),
    )?;
    m.add("CorruptionError", m.py().get_type::<CorruptionError>())?;
    m.add(
        "PathTraversalError",
        m.py().get_type::<PathTraversalError>(),
    )?;
    m.add(
        "SnapshotNotFoundError",
        m.py().get_type::<SnapshotNotFoundError>(),
    )?;
    m.add("DictionaryError", m.py().get_type::<DictionaryError>())?;
    Ok(())
}
