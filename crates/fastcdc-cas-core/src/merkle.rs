//! Domain-separated BLAKE3 binary Merkle trees, preimage- and position-bound
//! inclusion proofs, and semantic snapshot diffs.

use crate::hash::{bytes_to_hex, hex_to_bytes32, ChunkId, SnapshotId};
use crate::manifest::{SnapshotFileEntry, SnapshotKind, SnapshotRecipe};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};

/// Prefix-free domain separation tags (all differ at byte 12: C/E/F/N/R).
pub const MERKLE_EMPTY_TAG: &[u8] = b"FCDC_MERKLE_EMPTY_V1";
pub const MERKLE_CHUNK_TAG: &[u8] = b"FCDC_MERKLE_CHUNK_V1";
pub const MERKLE_FILE_TAG: &[u8] = b"FCDC_MERKLE_FILE_V1";
pub const MERKLE_NODE_TAG: &[u8] = b"FCDC_MERKLE_NODE_V1";
pub const MERKLE_ROOT_TAG: &[u8] = b"FCDC_MERKLE_ROOT_V1";

#[inline]
fn hash_internal_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(MERKLE_NODE_TAG);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

#[inline]
fn wrap_merkle_root(leaf_count: usize, tree_root: [u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(MERKLE_ROOT_TAG);
    h.update(&(leaf_count as u64).to_le_bytes());
    h.update(&tree_root);
    *h.finalize().as_bytes()
}

/// Binary Merkle reduction with standard odd-node promotion (never duplicating trailing leaves),
/// wrapped in `FCDC_MERKLE_ROOT_V1 || u64_le(leaf_count) || tree_root` to bind both tree shape
/// and leaf index into the final root.
fn reduce_merkle_leaves(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        let empty = *blake3::hash(MERKLE_EMPTY_TAG).as_bytes();
        return wrap_merkle_root(0, empty);
    }
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i + 1 < level.len() {
            next.push(hash_internal_node(&level[i], &level[i + 1]));
            i += 2;
        }
        if i < level.len() {
            // Odd trailing node promotes directly without duplication.
            next.push(level[i]);
        }
        level = next;
    }
    wrap_merkle_root(leaves.len(), level[0])
}

/// Compute the domain-separated BLAKE3 Merkle root over an ordered slice of chunk IDs.
pub fn compute_chunks_merkle_root(chunks: &[ChunkId]) -> [u8; 32] {
    let leaves: Vec<[u8; 32]> = chunks
        .iter()
        .map(|cid| {
            let mut h = blake3::Hasher::new();
            h.update(MERKLE_CHUNK_TAG);
            h.update(cid.as_bytes());
            *h.finalize().as_bytes()
        })
        .collect();
    reduce_merkle_leaves(&leaves)
}

fn hash_file_leaf_preimage(
    rel_path: &str,
    size: u64,
    mode: u32,
    file_blake3: &[u8; 32],
    chunks_merkle_root: &[u8; 32],
) -> Result<[u8; 32]> {
    if rel_path.contains('\0') {
        return Err(Error::PathTraversal(
            "Merkle leaf rel_path must not contain NUL bytes".into(),
        ));
    }
    let path_len = u32::try_from(rel_path.len())
        .map_err(|_| Error::Corruption("rel_path length exceeds u32::MAX".into()))?;
    let mut h = blake3::Hasher::new();
    h.update(MERKLE_FILE_TAG);
    h.update(&path_len.to_le_bytes());
    h.update(rel_path.as_bytes());
    h.update(&size.to_le_bytes());
    h.update(&mode.to_le_bytes());
    h.update(file_blake3);
    h.update(chunks_merkle_root);
    Ok(*h.finalize().as_bytes())
}

/// Compute the domain-separated BLAKE3 leaf digest for a single [`SnapshotFileEntry`].
pub fn compute_entry_leaf(entry: &SnapshotFileEntry) -> Result<[u8; 32]> {
    let file_blake3 = hex_to_bytes32(&entry.file_blake3)
        .map_err(|_| Error::Corruption("invalid file_blake3 in snapshot entry".into()))?;
    let chunks_root = compute_chunks_merkle_root(&entry.chunks);
    hash_file_leaf_preimage(
        &entry.rel_path,
        entry.size,
        entry.mode,
        &file_blake3,
        &chunks_root,
    )
}

/// Compute the canonical domain-separated BLAKE3 Merkle root for a [`SnapshotRecipe`].
pub fn compute_snapshot_merkle_root(recipe: &SnapshotRecipe) -> Result<[u8; 32]> {
    let mut leaves = Vec::with_capacity(recipe.entries.len());
    for entry in &recipe.entries {
        leaves.push(compute_entry_leaf(entry)?);
    }
    Ok(reduce_merkle_leaves(&leaves))
}

/// Preimage- and position-bound Merkle inclusion proof for a single file entry
/// in a snapshot recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProof {
    pub rel_path: String,
    pub size: u64,
    pub mode: u32,
    pub file_blake3: String,
    pub chunks_merkle_root: String,
    pub leaf_index: usize,
    pub leaf_count: usize,
    pub siblings: Vec<String>,
}

impl MerkleProof {
    /// Construct a Merkle inclusion proof for `recipe.entries[leaf_index]`.
    pub fn build(recipe: &SnapshotRecipe, leaf_index: usize) -> Result<Self> {
        let leaf_count = recipe.entries.len();
        if leaf_index >= leaf_count {
            return Err(Error::InvalidConfig(format!(
                "leaf_index {leaf_index} out of bounds for recipe with {leaf_count} entries"
            )));
        }

        let mut level = Vec::with_capacity(leaf_count);
        for entry in &recipe.entries {
            level.push(compute_entry_leaf(entry)?);
        }

        let mut siblings = Vec::new();
        let mut idx = leaf_index;
        while level.len() > 1 {
            let width = level.len();
            if !(idx == width - 1 && (width % 2) == 1) {
                let sib_idx = if idx % 2 == 0 { idx + 1 } else { idx - 1 };
                siblings.push(bytes_to_hex(&level[sib_idx]));
            }
            let mut next = Vec::with_capacity(width.div_ceil(2));
            let mut i = 0;
            while i + 1 < width {
                next.push(hash_internal_node(&level[i], &level[i + 1]));
                i += 2;
            }
            if i < width {
                next.push(level[i]);
            }
            idx /= 2;
            level = next;
        }

        let entry = &recipe.entries[leaf_index];
        let chunks_root = compute_chunks_merkle_root(&entry.chunks);
        Ok(Self {
            rel_path: entry.rel_path.clone(),
            size: entry.size,
            mode: entry.mode,
            file_blake3: entry.file_blake3.clone(),
            chunks_merkle_root: bytes_to_hex(&chunks_root),
            leaf_index,
            leaf_count,
            siblings,
        })
    }

    /// Recompute the leaf hash from its full preimage and verify inclusion at
    /// exact `(leaf_index, leaf_count)` against `expected_root`.
    pub fn verify(&self, expected_root: &[u8; 32]) -> bool {
        if self.leaf_count == 0 || self.leaf_index >= self.leaf_count {
            return false;
        }
        let Ok(file_blake3) = hex_to_bytes32(&self.file_blake3) else {
            return false;
        };
        let Ok(chunks_root) = hex_to_bytes32(&self.chunks_merkle_root) else {
            return false;
        };
        let Ok(mut cur) = hash_file_leaf_preimage(
            &self.rel_path,
            self.size,
            self.mode,
            &file_blake3,
            &chunks_root,
        ) else {
            return false;
        };

        let mut idx = self.leaf_index;
        let mut width = self.leaf_count;
        let mut sib_iter = self.siblings.iter();

        while width > 1 {
            if idx == width - 1 && (width % 2) == 1 {
                // Odd trailing node promoted without consuming a sibling.
            } else {
                let Some(sib_hex) = sib_iter.next() else {
                    return false;
                };
                let Ok(sib) = hex_to_bytes32(sib_hex) else {
                    return false;
                };
                cur = if idx % 2 == 0 {
                    hash_internal_node(&cur, &sib)
                } else {
                    hash_internal_node(&sib, &cur)
                };
            }
            idx /= 2;
            width = width.div_ceil(2);
        }

        if sib_iter.next().is_some() {
            return false;
        }

        let computed_root = wrap_merkle_root(self.leaf_count, cur);
        computed_root == *expected_root
    }
}

/// Kind of file-level difference between two snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileChangeKind {
    Added,
    Removed,
    Modified,
    ModeChanged,
}

/// Per-file semantic diff entry between a base and target snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDiffEntry {
    pub rel_path: String,
    pub kind: FileChangeKind,
    pub old_size: Option<u64>,
    pub new_size: Option<u64>,
    pub old_mode: Option<u32>,
    pub new_mode: Option<u32>,
    pub shared_chunks: usize,
    pub added_chunks: usize,
    pub removed_chunks: usize,
    pub delta_bytes_added: u64,
    pub reused_bytes: u64,
}

/// Semantic snapshot diff including chunk-level deduplication reuse accounting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotDiff {
    pub base_id: SnapshotId,
    pub target_id: SnapshotId,
    pub kind: SnapshotKind,
    pub base_merkle_root: String,
    pub target_merkle_root: String,
    pub files_added: usize,
    pub files_removed: usize,
    pub files_modified: usize,
    pub files_mode_changed: usize,
    pub files_unchanged: usize,
    pub unique_chunks_base: usize,
    pub unique_chunks_target: usize,
    pub unique_chunks_shared: usize,
    pub unique_chunks_only_in_target: usize,
    pub bytes_to_transfer_incremental: u64,
    pub entries: Vec<FileDiffEntry>,
}
