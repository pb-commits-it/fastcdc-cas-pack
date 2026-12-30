//! Safe PyO3 (`cp312-abi3`) bindings for `fastcdc-cas-core`.
//!
//! All heavy CPU/I/O operations copy or own immutable buffers before calling
//! `py.detach(...)`, contain zero `unsafe` blocks, reject NUL bytes in
//! path arguments, and map every Rust error to typed Python exceptions.

use fastcdc_cas_core::{
    active_backend, CasStore as CoreStore, ChunkerConfig, Error as CoreError, FastCdcChunker,
    GcPolicy, SnapshotId, StoreConfig,
};
use pyo3::create_exception;
use pyo3::exceptions::{PyException, PyRuntimeError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

create_exception!(_native, FastCdcError, PyException);
create_exception!(_native, InvalidConfigError, FastCdcError);
create_exception!(_native, CorruptionError, FastCdcError);
create_exception!(_native, PathTraversalError, FastCdcError);
create_exception!(_native, SnapshotNotFoundError, FastCdcError);
create_exception!(_native, DictionaryError, FastCdcError);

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

fn extract_owned_bytes(obj: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    if let Ok(b) = obj.cast::<PyBytes>() {
        return Ok(b.as_bytes().to_vec());
    }
    // Safely copy mutable bytearray / sequence before any GIL release.
    obj.extract::<Vec<u8>>()
        .map_err(|_| InvalidConfigError::new_err("expected bytes or bytearray buffer"))
}

fn extract_tags(tags: Option<BTreeMap<String, String>>) -> BTreeMap<String, String> {
    tags.unwrap_or_default()
}

/// Return the fastest SIMD FastCDC backend active on the current CPU.
#[pyfunction]
fn active_simd_backend() -> &'static str {
    active_backend().as_str()
}

/// Partition `data` (`bytes` or `bytearray`) into content-defined `(offset, length)` spans.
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
    let owned = extract_owned_bytes(data)?;
    let cfg = ChunkerConfig::new(min_size, avg_size, max_size, normalization).map_err(map_err)?;
    let chunker = FastCdcChunker::new(cfg).map_err(map_err)?;
    let spans = py.detach(move || {
        chunker
            .chunk_iter(&owned)
            .map(|c| (c.offset, c.length))
            .collect::<Vec<_>>()
    });
    Ok(spans)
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

    fn close(&self) -> PyResult<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| PyRuntimeError::new_err("store mutex poisoned"))?;
        *guard = None;
        Ok(())
    }

    #[pyo3(signature = (data, tags=None))]
    fn put_bytes(
        &self,
        py: Python<'_>,
        data: &Bound<'_, PyAny>,
        tags: Option<BTreeMap<String, String>>,
    ) -> PyResult<String> {
        let owned = extract_owned_bytes(data)?;
        let tag_map = extract_tags(tags);
        let id = py.detach(|| self.with_store(|s| s.put_bytes(&owned, tag_map)))?;
        Ok(id.to_hex())
    }

    fn get_bytes<'py>(&self, py: Python<'py>, snapshot_id: &str) -> PyResult<Bound<'py, PyBytes>> {
        let id = SnapshotId::from_hex(snapshot_id).map_err(map_err)?;
        let data = py.detach(|| self.with_store(|s| s.get_bytes(&id)))?;
        Ok(PyBytes::new(py, &data))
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
                    fastcdc_cas_core::SnapshotKind::Blob => "blob",
                    fastcdc_cas_core::SnapshotKind::Directory => "directory",
                },
            )?;
            d.set_item("total_bytes", s.total_bytes)?;
            d.set_item("chunk_count", s.chunk_count)?;
            d.set_item("file_count", s.file_count)?;
            d.set_item("created_at_epoch_ms", s.created_at_epoch_ms)?;
            d.set_item("tags", s.tags)?;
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
    m.add_function(wrap_pyfunction!(chunk_bytes, m)?)?;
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
