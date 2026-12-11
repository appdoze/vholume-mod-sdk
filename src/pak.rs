//! Zero-unsafe Unreal Engine 5.4 `.pak` (v11) archive reader, Oodle/Zlib extractor,
//! and `_P.pak` override archive builder.
//!
//! Designed for streaming reads against multi-gigabyte base paks (`VHOLUME-Windows.pak` ~5.7 GB)
//! without loading the archive into RAM, and producing byte-accurate UE 5.4 v11 `_P.pak` override
//! archives (with FNV1a-64 `PathHashIndex`, hierarchical `FullDirectoryIndex`, and SHA-1 hashes).

use crate::cache::encode_hex;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub const PAK_MAGIC: u32 = 0x5A6F_12E1;
pub const PAK_VERSION_11: u32 = 11;
pub const PAK_FOOTER_SIZE_V11: usize = 221;
pub const DEFAULT_MOUNT_POINT: &str = "../../../";

#[derive(Debug, Clone, Serialize)]
pub struct PakBlock {
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PakEntryMeta {
    /// Normalized forward-slash path relative to the pak mount point (e.g. `VHOLUME/Content/...`).
    pub path: String,
    /// Byte offset of the inline `FPakEntry` record in the `.pak` file.
    pub offset: u64,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    /// Compression method index (`0` = None, `1..` = index into `compression_methods`).
    pub compression_method: u32,
    pub compression_name: String,
    pub encrypted: bool,
    pub compression_block_size: u32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub blocks: Vec<PakBlock>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PakInfo {
    pub path: String,
    pub size_bytes: u64,
    pub version: u32,
    pub mount_point: String,
    pub entry_count: usize,
    pub encrypted_index: bool,
    pub compression_methods: Vec<String>,
    pub index_offset: u64,
    pub index_size: u64,
    pub index_hash_hex: String,
    pub index_hash_valid: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PakWriteReport {
    pub path: String,
    pub size_bytes: usize,
    pub entry_count: usize,
    pub mount_point: String,
    pub index_hash_hex: String,
}

/// Streaming UE5 `.pak` (v11) archive reader. Keeps only the parsed index in memory.
pub struct PakArchive {
    path: PathBuf,
    file_size: u64,
    version: u32,
    mount_point: String,
    encrypted_index: bool,
    compression_methods: Vec<String>,
    index_offset: u64,
    index_size: u64,
    index_hash: [u8; 20],
    index_hash_valid: bool,
    entries: Vec<PakEntryMeta>,
    by_lower: BTreeMap<String, usize>,
}

impl PakArchive {
    /// Open and index a UE5 `.pak` file (streaming: reads only the footer + index).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let p = path.as_ref();
        let mut file = File::open(p).map_err(|e| format!("open pak {}: {e}", p.display()))?;
        let file_size = file
            .metadata()
            .map_err(|e| format!("stat pak {}: {e}", p.display()))?
            .len();
        if file_size < PAK_FOOTER_SIZE_V11 as u64 {
            return Err(format!("pak file too small ({file_size} bytes)"));
        }

        // Parse 221-byte v11 footer (16 GUID + 1 enc + 4 magic + 4 ver + 8 off + 8 sz + 20 sha1 + 160 methods)
        file.seek(SeekFrom::Start(file_size - PAK_FOOTER_SIZE_V11 as u64))
            .map_err(|e| format!("seek footer: {e}"))?;
        let mut footer = [0u8; PAK_FOOTER_SIZE_V11];
        file.read_exact(&mut footer)
            .map_err(|e| format!("read footer: {e}"))?;

        let encrypted_index = footer[16] != 0;
        let magic = read_u32_le(&footer, 17);
        if magic != PAK_MAGIC {
            return Err(format!(
                "invalid pak magic 0x{magic:08X} (expected 0x{PAK_MAGIC:08X}) in {}",
                p.display()
            ));
        }
        let version = read_u32_le(&footer, 21);
        if version != PAK_VERSION_11 {
            return Err(format!(
                "unsupported pak version {version} (expected UE5 pak v11) in {}",
                p.display()
            ));
        }
        if encrypted_index {
            return Err("encrypted pak index is not supported".into());
        }
        let index_offset = read_u64_le(&footer, 25);
        let index_size = read_u64_le(&footer, 33);
        let mut index_hash = [0u8; 20];
        index_hash.copy_from_slice(&footer[41..61]);

        let mut compression_methods = Vec::new();
        for i in 0..5 {
            let slot = &footer[61 + i * 32..61 + (i + 1) * 32];
            let nul = slot.iter().position(|&b| b == 0).unwrap_or(32);
            let name = String::from_utf8_lossy(&slot[..nul]).trim().to_string();
            if !name.is_empty() {
                compression_methods.push(name);
            }
        }

        if index_offset + index_size > file_size {
            return Err(format!(
                "corrupt pak index bounds (0x{index_offset:X} + 0x{index_size:X} > 0x{file_size:X})"
            ));
        }

        // Read Primary Index
        file.seek(SeekFrom::Start(index_offset))
            .map_err(|e| format!("seek primary index: {e}"))?;
        let mut idx_bytes = vec![0u8; index_size as usize];
        file.read_exact(&mut idx_bytes)
            .map_err(|e| format!("read primary index: {e}"))?;
        let index_hash_valid = sha1(&idx_bytes) == index_hash;

        let mut cur = 0usize;
        let mount_point = read_fstring(&idx_bytes, &mut cur)?;
        let _num_entries = read_i32_at(&idx_bytes, &mut cur)?;
        let _path_hash_seed = read_u64_at(&idx_bytes, &mut cur)?;

        let has_path_hash = read_i32_at(&idx_bytes, &mut cur)?;
        if has_path_hash != 0 {
            let ph_off = read_u64_at(&idx_bytes, &mut cur)?;
            let ph_sz = read_u64_at(&idx_bytes, &mut cur)?;
            let mut ph_hash = [0u8; 20];
            read_exact_slice(&idx_bytes, &mut cur, &mut ph_hash)?;
            if ph_off + ph_sz > file_size {
                return Err("corrupt PathHashIndex bounds".into());
            }
        }

        let has_full_dir = read_i32_at(&idx_bytes, &mut cur)?;
        let (fdi_off, fdi_sz, fdi_hash) = if has_full_dir != 0 {
            let off = read_u64_at(&idx_bytes, &mut cur)?;
            let sz = read_u64_at(&idx_bytes, &mut cur)?;
            let mut h = [0u8; 20];
            read_exact_slice(&idx_bytes, &mut cur, &mut h)?;
            (Some(off), Some(sz), Some(h))
        } else {
            (None, None, None)
        };

        let encoded_len = read_i32_at(&idx_bytes, &mut cur)? as usize;
        if cur + encoded_len > idx_bytes.len() {
            return Err("truncated EncodedPakEntries".into());
        }
        let encoded_entries = &idx_bytes[cur..cur + encoded_len];
        cur += encoded_len;
        let _unencoded_files_count = read_i32_at(&idx_bytes, &mut cur)?;

        // Read FullDirectoryIndex to recover all paths -> encoded entry offsets
        let mut entries = Vec::new();
        let mut by_lower = BTreeMap::new();

        if let (Some(off), Some(sz), Some(expected_h)) = (fdi_off, fdi_sz, fdi_hash) {
            if off + sz > file_size {
                return Err("corrupt FullDirectoryIndex bounds".into());
            }
            file.seek(SeekFrom::Start(off))
                .map_err(|e| format!("seek FullDirectoryIndex: {e}"))?;
            let mut fdi = vec![0u8; sz as usize];
            file.read_exact(&mut fdi)
                .map_err(|e| format!("read FullDirectoryIndex: {e}"))?;
            if sha1(&fdi) != expected_h {
                return Err("FullDirectoryIndex SHA-1 mismatch".into());
            }

            let mut fc = 0usize;
            let dir_count = read_i32_at(&fdi, &mut fc)? as usize;
            for _ in 0..dir_count {
                let dir_name = read_fstring(&fdi, &mut fc)?;
                let file_count = read_i32_at(&fdi, &mut fc)? as usize;
                for _ in 0..file_count {
                    let fname = read_fstring(&fdi, &mut fc)?;
                    let enc_off = read_i32_at(&fdi, &mut fc)?;
                    if enc_off < 0 || (enc_off as usize) >= encoded_entries.len() {
                        continue;
                    }
                    let full_path = join_pak_dir(&dir_name, &fname);
                    let meta = decode_encoded_entry(
                        encoded_entries,
                        enc_off as usize,
                        full_path,
                        &compression_methods,
                    )?;
                    let idx = entries.len();
                    by_lower.insert(meta.path.to_ascii_lowercase(), idx);
                    entries.push(meta);
                }
            }
        }

        entries.sort_by(|a, b| a.path.cmp(&b.path));
        by_lower.clear();
        for (i, e) in entries.iter().enumerate() {
            by_lower.insert(e.path.to_ascii_lowercase(), i);
        }

        Ok(Self {
            path: p.to_path_buf(),
            file_size,
            version,
            mount_point,
            encrypted_index,
            compression_methods,
            index_offset,
            index_size,
            index_hash,
            index_hash_valid,
            entries,
            by_lower,
        })
    }

    pub fn info(&self) -> PakInfo {
        PakInfo {
            path: self.path.display().to_string(),
            size_bytes: self.file_size,
            version: self.version,
            mount_point: self.mount_point.clone(),
            entry_count: self.entries.len(),
            encrypted_index: self.encrypted_index,
            compression_methods: self.compression_methods.clone(),
            index_offset: self.index_offset,
            index_size: self.index_size,
            index_hash_hex: encode_hex(&self.index_hash),
            index_hash_valid: self.index_hash_valid,
        }
    }

    pub fn entries(&self) -> &[PakEntryMeta] {
        &self.entries
    }

    pub fn mount_point(&self) -> &str {
        &self.mount_point
    }

    pub fn list(&self, filter: Option<&str>, limit: Option<usize>) -> Vec<&PakEntryMeta> {
        let needle = filter.map(|s| s.to_ascii_lowercase());
        let mut out: Vec<&PakEntryMeta> = self
            .entries
            .iter()
            .filter(|e| match &needle {
                Some(n) => e.path.to_ascii_lowercase().contains(n),
                None => true,
            })
            .collect();
        if let Some(lim) = limit {
            out.truncate(lim);
        }
        out
    }

    /// Look up an entry by path (case-insensitive, backslash/leading-slash tolerant).
    pub fn find(&self, path: &str) -> Option<&PakEntryMeta> {
        let norm = normalize_pak_path(path).to_ascii_lowercase();
        if let Some(&idx) = self.by_lower.get(&norm) {
            return Some(&self.entries[idx]);
        }
        // Convenience fallback: allow `/Game/...` or `Content/...` suffix matching
        let stripped = norm.strip_prefix("game/").map(|s| format!("vholume/content/{s}"));
        if let Some(alt) = stripped {
            if let Some(&idx) = self.by_lower.get(&alt) {
                return Some(&self.entries[idx]);
            }
        }
        None
    }

    /// Read and decompress an entry's full uncompressed payload bytes.
    pub fn read_entry(&self, path: &str) -> Result<Vec<u8>, String> {
        let meta = self
            .find(path)
            .ok_or_else(|| format!("asset '{}' not found in {}", path, self.path.display()))?;
        if meta.encrypted {
            return Err(format!("asset '{}' is encrypted", meta.path));
        }

        let mut file = File::open(&self.path)
            .map_err(|e| format!("open pak {}: {e}", self.path.display()))?;

        // Read inline FPakEntry header at meta.offset to find exact data start & compression blocks
        file.seek(SeekFrom::Start(meta.offset))
            .map_err(|e| format!("seek entry {}: {e}", meta.path))?;

        let mut fixed = [0u8; 48];
        file.read_exact(&mut fixed)
            .map_err(|e| format!("read entry header: {e}"))?;
        let _inline_off = read_u64_le(&fixed, 0);
        let inline_comp_sz = read_u64_le(&fixed, 8);
        let inline_uncomp_sz = read_u64_le(&fixed, 16);
        let inline_method = read_u32_le(&fixed, 24);
        let mut expected_sha1 = [0u8; 20];
        expected_sha1.copy_from_slice(&fixed[28..48]);

        let mut inline_blocks: Vec<PakBlock> = Vec::new();
        if inline_method != 0 {
            let mut cnt_b = [0u8; 4];
            file.read_exact(&mut cnt_b)
                .map_err(|e| format!("read block count: {e}"))?;
            let bcnt = u32::from_le_bytes(cnt_b) as usize;
            let mut bbuf = vec![0u8; bcnt * 16];
            file.read_exact(&mut bbuf)
                .map_err(|e| format!("read blocks: {e}"))?;
            for i in 0..bcnt {
                inline_blocks.push(PakBlock {
                    start: read_u64_le(&bbuf, i * 16),
                    end: read_u64_le(&bbuf, i * 16 + 8),
                });
            }
        }

        let mut tail5 = [0u8; 5];
        file.read_exact(&mut tail5)
            .map_err(|e| format!("read entry flags: {e}"))?;
        let flags = tail5[0];
        let block_size = u32::from_le_bytes([tail5[1], tail5[2], tail5[3], tail5[4]]) as usize;
        if (flags & 1) != 0 {
            return Err(format!("asset '{}' has encrypted flag set", meta.path));
        }

        let data_start = file.stream_position().map_err(|e| e.to_string())?;
        let comp_sz = if inline_comp_sz > 0 {
            inline_comp_sz
        } else {
            meta.compressed_size
        };
        let uncomp_sz = if inline_uncomp_sz > 0 {
            inline_uncomp_sz
        } else {
            meta.uncompressed_size
        };

        if inline_method == 0 {
            let mut raw = vec![0u8; comp_sz as usize];
            file.read_exact(&mut raw)
                .map_err(|e| format!("read payload for '{}': {e}", meta.path))?;
            if expected_sha1 != [0u8; 20] && sha1(&raw) != expected_sha1 {
                return Err(format!("SHA-1 mismatch reading uncompressed '{}'", meta.path));
            }
            return Ok(raw);
        }

        let method_name = self
            .compression_methods
            .get((inline_method - 1) as usize)
            .map(String::as_str)
            .unwrap_or("Unknown");

        // In Pak v11, block offsets are relative to meta.offset (the start of the inline FPakEntry)
        let blocks = if !inline_blocks.is_empty() {
            inline_blocks
        } else {
            meta.blocks.clone()
        };
        if blocks.is_empty() {
            return Err(format!("compressed asset '{}' has no compression blocks", meta.path));
        }

        let mut out = Vec::with_capacity(uncomp_sz as usize);
        let mut remaining = uncomp_sz as usize;

        for (bi, blk) in blocks.iter().enumerate() {
            let blk_len = (blk.end - blk.start) as usize;
            let abs_pos = meta.offset + blk.start;
            let read_pos = if abs_pos >= data_start {
                abs_pos
            } else {
                blk.start
            };
            file.seek(SeekFrom::Start(read_pos))
                .map_err(|e| format!("seek block {bi}: {e}"))?;
            let mut cbuf = vec![0u8; blk_len];
            file.read_exact(&mut cbuf)
                .map_err(|e| format!("read block {bi}: {e}"))?;

            let expected_block_uncomp = if block_size > 0 {
                remaining.min(block_size)
            } else {
                remaining
            };

            match method_name.to_ascii_lowercase().as_str() {
                "oodle" => {
                    let mut dec = vec![0u8; expected_block_uncomp];
                    let mut extractor = oozextract::Extractor::new();
                    let written = extractor
                        .read_from_slice(&cbuf, &mut dec)
                        .map_err(|e| format!("Oodle decompress '{}' block {bi}: {e:?}", meta.path))?;
                    out.extend_from_slice(&dec[..written]);
                    remaining = remaining.saturating_sub(written);
                }
                "zlib" => {
                    let dec = miniz_oxide::inflate::decompress_to_vec_zlib(&cbuf)
                        .map_err(|e| format!("Zlib decompress '{}' block {bi}: {e:?}", meta.path))?;
                    let n = dec.len();
                    out.extend_from_slice(&dec);
                    remaining = remaining.saturating_sub(n);
                }
                other => {
                    return Err(format!(
                        "unsupported pak compression method '{other}' in '{}'",
                        meta.path
                    ));
                }
            }
        }

        if out.len() != uncomp_sz as usize {
            return Err(format!(
                "decompressed size mismatch for '{}': got {}, expected {}",
                meta.path,
                out.len(),
                uncomp_sz
            ));
        }
        Ok(out)
    }

    /// Extract a single asset from the `.pak` to a file on disk.
    pub fn extract_to(&self, pak_path: &str, out_path: impl AsRef<Path>) -> Result<usize, String> {
        let bytes = self.read_entry(pak_path)?;
        let out = out_path.as_ref();
        if let Some(parent) = out.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
            }
        }
        fs::write(out, &bytes).map_err(|e| format!("write {}: {e}", out.display()))?;
        Ok(bytes.len())
    }
}

/// Zero-unsafe UE 5.4 Pak v11 (`_P.pak`) override archive builder.
#[derive(Debug, Clone)]
pub struct PakBuilder {
    mount_point: String,
    files: BTreeMap<String, Vec<u8>>,
}

impl Default for PakBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl PakBuilder {
    pub fn new() -> Self {
        Self {
            mount_point: DEFAULT_MOUNT_POINT.into(),
            files: BTreeMap::new(),
        }
    }

    pub fn mount_point(mut self, mp: impl Into<String>) -> Self {
        self.mount_point = mp.into();
        self
    }

    /// Add an in-memory file at `pak_path` (e.g. `"VHOLUME/Content/Blueprints/MyMod.uasset"`).
    pub fn add_file(&mut self, pak_path: impl Into<String>, bytes: Vec<u8>) -> &mut Self {
        let norm = normalize_pak_path(&pak_path.into());
        self.files.insert(norm, bytes);
        self
    }

    /// Add a file from disk into the pak at `pak_path`.
    pub fn add_disk_file(
        &mut self,
        pak_path: impl Into<String>,
        disk_path: impl AsRef<Path>,
    ) -> Result<&mut Self, String> {
        let data = fs::read(disk_path.as_ref())
            .map_err(|e| format!("read {}: {e}", disk_path.as_ref().display()))?;
        self.add_file(pak_path, data);
        Ok(self)
    }

    /// Recursively add all files from `disk_dir`, optionally prefixed with `pak_prefix`.
    pub fn add_directory(
        &mut self,
        disk_dir: impl AsRef<Path>,
        pak_prefix: &str,
    ) -> Result<&mut Self, String> {
        let root = disk_dir.as_ref();
        if !root.is_dir() {
            return Err(format!("not a directory: {}", root.display()));
        }
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let rd = fs::read_dir(&dir).map_err(|e| format!("readdir {}: {e}", dir.display()))?;
            for entry in rd {
                let entry = entry.map_err(|e| e.to_string())?;
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.is_file() {
                    let rel = p
                        .strip_prefix(root)
                        .map_err(|e| e.to_string())?
                        .to_string_lossy()
                        .replace('\\', "/");
                    let pak_path = if pak_prefix.is_empty() {
                        rel
                    } else {
                        format!("{}/{}", pak_prefix.trim_end_matches('/'), rel)
                    };
                    self.add_disk_file(pak_path, &p)?;
                }
            }
        }
        Ok(self)
    }

    /// Build a complete, verified UE 5.4 Pak v11 archive in memory.
    pub fn build_bytes(&self) -> Result<Vec<u8>, String> {
        if self.files.is_empty() {
            return Err("cannot build an empty .pak archive".into());
        }

        let mut out = Vec::new();
        let mut entry_records: Vec<(String, u64, u64)> = Vec::with_capacity(self.files.len());

        // 1. Write per-file 53-byte inline FPakEntry headers + uncompressed payloads
        for (path, data) in &self.files {
            let offset = out.len() as u64;
            let sz = data.len() as u64;
            let hash = sha1(data);

            out.extend_from_slice(&0u64.to_le_bytes()); // inline offset = 0
            out.extend_from_slice(&sz.to_le_bytes()); // compressed size
            out.extend_from_slice(&sz.to_le_bytes()); // uncompressed size
            out.extend_from_slice(&0u32.to_le_bytes()); // compression_method = 0 (None)
            out.extend_from_slice(&hash); // 20-byte SHA-1
            out.push(0u8); // flags = 0
            out.extend_from_slice(&0u32.to_le_bytes()); // compression_block_size = 0
            out.extend_from_slice(data);

            entry_records.push((path.clone(), offset, sz));
        }

        // 2. Encode compact EncodedPakEntries + gather PathHashIndex & FullDirectoryIndex
        let mut encoded_entries: Vec<u8> = Vec::new();
        let mut path_hashes: Vec<(u64, i32)> = Vec::with_capacity(entry_records.len());
        let mut dirs: BTreeMap<String, Vec<(String, i32)>> = BTreeMap::new();
        let mut all_dir_names: BTreeSet<String> = BTreeSet::new();
        all_dir_names.insert("/".into());

        for (path, offset, sz) in &entry_records {
            let enc_off = encoded_entries.len() as i32;

            let off_32 = *offset <= u32::MAX as u64;
            let sz_32 = *sz <= u32::MAX as u64;
            let mut flags: u32 = 0;
            if off_32 {
                flags |= 1 << 31;
            }
            if sz_32 {
                flags |= (1 << 30) | (1 << 29);
            }
            encoded_entries.extend_from_slice(&flags.to_le_bytes());
            if off_32 {
                encoded_entries.extend_from_slice(&(*offset as u32).to_le_bytes());
            } else {
                encoded_entries.extend_from_slice(&offset.to_le_bytes());
            }
            if sz_32 {
                encoded_entries.extend_from_slice(&(*sz as u32).to_le_bytes());
            } else {
                encoded_entries.extend_from_slice(&sz.to_le_bytes());
            }

            path_hashes.push((fnv1a_ue5(path, 0), enc_off));

            let (dir, fname) = split_pak_dir_and_file(path);
            // Register all ancestor directories like UnrealPak does
            let mut prefix = String::new();
            for part in dir.trim_matches('/').split('/').filter(|s| !s.is_empty()) {
                prefix.push_str(part);
                prefix.push('/');
                all_dir_names.insert(prefix.clone());
            }
            dirs.entry(dir).or_default().push((fname, enc_off));
        }

        // 3. Serialize PathHashIndex
        let mut path_hash_buf = Vec::new();
        path_hash_buf.extend_from_slice(&(path_hashes.len() as i32).to_le_bytes());
        for (h, off) in &path_hashes {
            path_hash_buf.extend_from_slice(&h.to_le_bytes());
            path_hash_buf.extend_from_slice(&off.to_le_bytes());
        }
        let path_hash_sha1 = sha1(&path_hash_buf);

        // 4. Serialize FullDirectoryIndex
        let mut full_dir_buf = Vec::new();
        full_dir_buf.extend_from_slice(&(all_dir_names.len() as i32).to_le_bytes());
        for d in &all_dir_names {
            write_fstring(&mut full_dir_buf, d);
            let files = dirs.get(d).map(Vec::as_slice).unwrap_or(&[]);
            full_dir_buf.extend_from_slice(&(files.len() as i32).to_le_bytes());
            for (fname, enc_off) in files {
                write_fstring(&mut full_dir_buf, fname);
                full_dir_buf.extend_from_slice(&enc_off.to_le_bytes());
            }
        }
        let full_dir_sha1 = sha1(&full_dir_buf);

        // 5. Compute exact offsets for Primary Index -> PathHashIndex -> FullDirectoryIndex
        let primary_index_offset = out.len() as u64;
        // Build primary index with placeholder offsets first to measure its exact byte length
        let primary_len = build_primary_index(
            &self.mount_point,
            entry_records.len() as i32,
            0,
            0,
            path_hash_buf.len() as u64,
            &path_hash_sha1,
            0,
            full_dir_buf.len() as u64,
            &full_dir_sha1,
            &encoded_entries,
        )
        .len() as u64;

        let path_hash_offset = primary_index_offset + primary_len;
        let full_dir_offset = path_hash_offset + path_hash_buf.len() as u64;

        let primary_index = build_primary_index(
            &self.mount_point,
            entry_records.len() as i32,
            0,
            path_hash_offset,
            path_hash_buf.len() as u64,
            &path_hash_sha1,
            full_dir_offset,
            full_dir_buf.len() as u64,
            &full_dir_sha1,
            &encoded_entries,
        );
        let primary_sha1 = sha1(&primary_index);

        out.extend_from_slice(&primary_index);
        out.extend_from_slice(&path_hash_buf);
        out.extend_from_slice(&full_dir_buf);

        // 6. Write 221-byte v11 footer
        let mut footer = [0u8; PAK_FOOTER_SIZE_V11];
        // [0..16] = encryption_key_guid (0)
        // [16] = b_encrypted_index (0)
        footer[17..21].copy_from_slice(&PAK_MAGIC.to_le_bytes());
        footer[21..25].copy_from_slice(&PAK_VERSION_11.to_le_bytes());
        footer[25..33].copy_from_slice(&primary_index_offset.to_le_bytes());
        footer[33..41].copy_from_slice(&(primary_index.len() as u64).to_le_bytes());
        footer[41..61].copy_from_slice(&primary_sha1);
        // [61..221] = 5 * 32-byte compression method names (all zero = uncompressed)
        out.extend_from_slice(&footer);

        Ok(out)
    }

    /// Atomically build and write the `.pak` archive to `out_path`.
    pub fn write_to(&self, out_path: impl AsRef<Path>) -> Result<PakWriteReport, String> {
        let p = out_path.as_ref();
        let bytes = self.build_bytes()?;
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
            }
        }
        let tmp = p.with_extension("pak.tmp");
        fs::write(&tmp, &bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        fs::rename(&tmp, p).map_err(|e| format!("atomic rename {}: {e}", p.display()))?;

        let idx_hash = &bytes[bytes.len() - PAK_FOOTER_SIZE_V11 + 41..bytes.len() - PAK_FOOTER_SIZE_V11 + 61];
        Ok(PakWriteReport {
            path: p.display().to_string(),
            size_bytes: bytes.len(),
            entry_count: self.files.len(),
            mount_point: self.mount_point.clone(),
            index_hash_hex: encode_hex(idx_hash),
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn build_primary_index(
    mount_point: &str,
    num_entries: i32,
    path_hash_seed: u64,
    ph_off: u64,
    ph_sz: u64,
    ph_sha1: &[u8; 20],
    fdi_off: u64,
    fdi_sz: u64,
    fdi_sha1: &[u8; 20],
    encoded_entries: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::new();
    write_fstring(&mut buf, mount_point);
    buf.extend_from_slice(&num_entries.to_le_bytes());
    buf.extend_from_slice(&path_hash_seed.to_le_bytes());

    buf.extend_from_slice(&1i32.to_le_bytes()); // has PathHashIndex
    buf.extend_from_slice(&ph_off.to_le_bytes());
    buf.extend_from_slice(&ph_sz.to_le_bytes());
    buf.extend_from_slice(ph_sha1);

    buf.extend_from_slice(&1i32.to_le_bytes()); // has FullDirectoryIndex
    buf.extend_from_slice(&fdi_off.to_le_bytes());
    buf.extend_from_slice(&fdi_sz.to_le_bytes());
    buf.extend_from_slice(fdi_sha1);

    buf.extend_from_slice(&(encoded_entries.len() as i32).to_le_bytes());
    buf.extend_from_slice(encoded_entries);
    buf.extend_from_slice(&0i32.to_le_bytes()); // legacy Files count = 0
    buf
}

fn decode_encoded_entry(
    buf: &[u8],
    start: usize,
    path: String,
    compression_methods: &[String],
) -> Result<PakEntryMeta, String> {
    let mut c = start;
    let flags = read_u32_at(buf, &mut c)?;
    let offset_32 = (flags & (1 << 31)) != 0;
    let uncomp_32 = (flags & (1 << 30)) != 0;
    let size_32 = (flags & (1 << 29)) != 0;
    let compression_method = (flags >> 23) & 0x3F;
    let encrypted = ((flags >> 22) & 1) != 0;
    let block_count = ((flags >> 6) & 0xFFFF) as usize;
    let mut comp_block_size = (flags & 0x3F) << 11;

    if (flags & 0x3F) == 0x3F {
        comp_block_size = read_u32_at(buf, &mut c)?;
    }

    let offset = if offset_32 {
        read_u32_at(buf, &mut c)? as u64
    } else {
        read_u64_at(buf, &mut c)?
    };
    let uncompressed_size = if uncomp_32 {
        read_u32_at(buf, &mut c)? as u64
    } else {
        read_u64_at(buf, &mut c)?
    };
    let compressed_size = if compression_method != 0 {
        if size_32 {
            read_u32_at(buf, &mut c)? as u64
        } else {
            read_u64_at(buf, &mut c)?
        }
    } else {
        uncompressed_size
    };

    if block_count == 1 && !encrypted {
        comp_block_size = uncompressed_size as u32;
    }

    let mut blocks = Vec::new();
    if block_count > 0 && compression_method != 0 {
        let base_data_off = 53u64 + 4 + (block_count as u64) * 16;
        if block_count == 1 {
            blocks.push(PakBlock {
                start: base_data_off,
                end: base_data_off + compressed_size,
            });
        } else {
            let mut b_off = base_data_off;
            for _ in 0..block_count {
                let b_sz = read_u32_at(buf, &mut c)? as u64;
                blocks.push(PakBlock {
                    start: b_off,
                    end: b_off + b_sz,
                });
                b_off += if encrypted { (b_sz + 15) & !15 } else { b_sz };
            }
        }
    }

    let compression_name = if compression_method == 0 {
        "None".into()
    } else {
        compression_methods
            .get((compression_method - 1) as usize)
            .cloned()
            .unwrap_or_else(|| format!("Method({compression_method})"))
    };

    Ok(PakEntryMeta {
        path,
        offset,
        compressed_size,
        uncompressed_size,
        compression_method,
        compression_name,
        encrypted,
        compression_block_size: comp_block_size,
        blocks,
    })
}

/// Unreal Engine 5 FNV1a-64 path hash over UTF-16LE lowercase path bytes.
pub fn fnv1a_ue5(path: &str, seed: u64) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64.wrapping_add(seed);
    for ch in path.to_lowercase().encode_utf16() {
        let [lo, hi] = ch.to_le_bytes();
        h ^= lo as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        h ^= hi as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Pure-Rust zero-unsafe RFC 3174 SHA-1 implementation (used by UE5 `.pak` entry & index hashes).
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let (chunks, _) = padded.as_chunks::<64>();
    for block in chunks {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn normalize_pak_path(path: &str) -> String {
    let s = path.replace('\\', "/");
    s.trim_start_matches('/').to_string()
}

fn join_pak_dir(dir: &str, file: &str) -> String {
    let d = dir.trim_start_matches('/');
    if d.is_empty() {
        file.to_string()
    } else if d.ends_with('/') {
        format!("{d}{file}")
    } else {
        format!("{d}/{file}")
    }
}

fn split_pak_dir_and_file(path: &str) -> (String, String) {
    match path.rfind('/') {
        Some(idx) => (path[..=idx].to_string(), path[idx + 1..].to_string()),
        None => ("/".into(), path.to_string()),
    }
}

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ])
}

fn read_i32_at(b: &[u8], cur: &mut usize) -> Result<i32, String> {
    if *cur + 4 > b.len() {
        return Err("unexpected EOF reading i32 in pak".into());
    }
    let v = i32::from_le_bytes([b[*cur], b[*cur + 1], b[*cur + 2], b[*cur + 3]]);
    *cur += 4;
    Ok(v)
}

fn read_u32_at(b: &[u8], cur: &mut usize) -> Result<u32, String> {
    read_i32_at(b, cur).map(|v| v as u32)
}

fn read_u64_at(b: &[u8], cur: &mut usize) -> Result<u64, String> {
    if *cur + 8 > b.len() {
        return Err("unexpected EOF reading u64 in pak".into());
    }
    let v = read_u64_le(b, *cur);
    *cur += 8;
    Ok(v)
}

fn read_exact_slice(b: &[u8], cur: &mut usize, dst: &mut [u8]) -> Result<(), String> {
    if *cur + dst.len() > b.len() {
        return Err("unexpected EOF reading slice in pak".into());
    }
    dst.copy_from_slice(&b[*cur..*cur + dst.len()]);
    *cur += dst.len();
    Ok(())
}

fn read_fstring(b: &[u8], cur: &mut usize) -> Result<String, String> {
    let n = read_i32_at(b, cur)?;
    if n == 0 {
        return Ok(String::new());
    }
    if n > 0 {
        let len = n as usize;
        if *cur + len > b.len() {
            return Err("unexpected EOF reading UTF-8 FString in pak".into());
        }
        let s = String::from_utf8_lossy(&b[*cur..*cur + len - 1]).into_owned();
        *cur += len;
        Ok(s)
    } else {
        let count = (-n) as usize;
        let byte_len = count * 2;
        if *cur + byte_len > b.len() {
            return Err("unexpected EOF reading UTF-16 FString in pak".into());
        }
        let slice = &b[*cur..*cur + byte_len - 2];
        let u16s: Vec<u16> = slice
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        *cur += byte_len;
        Ok(String::from_utf16_lossy(&u16s))
    }
}

fn write_fstring(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    buf.extend_from_slice(&((bytes.len() + 1) as i32).to_le_bytes());
    buf.extend_from_slice(bytes);
    buf.push(0);
}

/// Base64 encode/decode helpers (zero-dependency RFC 4648) for HTTP API & `.vmod.json` custom assets.
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return Err("invalid base64 length".into());
    }
    let val = |b: u8| -> Result<u32, String> {
        match b {
            b'A'..=b'Z' => Ok((b - b'A') as u32),
            b'a'..=b'z' => Ok((b - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((b - b'0' + 52) as u32),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(format!("invalid base64 byte 0x{b:02X}")),
        }
    };
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.as_chunks::<4>().0 {
        let c0 = val(chunk[0])?;
        let c1 = val(chunk[1])?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        let c2 = if pad2 { 0 } else { val(chunk[2])? };
        let c3 = if pad3 { 0 } else { val(chunk[3])? };
        let n = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
        out.push(((n >> 16) & 0xFF) as u8);
        if !pad2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if !pad3 {
            out.push((n & 0xFF) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha1_rfc3174_vectors() {
        assert_eq!(encode_hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(encode_hex(&sha1(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            encode_hex(&sha1(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn test_ue5_fnv1a_matches_real_unrealpak() {
        assert_eq!(
            fnv1a_ue5("VHOLUME/Content/Blueprints/BP_NoAudioDebug.uasset", 0),
            0xDE01_DEE4_D57F_AC37
        );
        assert_eq!(
            fnv1a_ue5("VHOLUME/Content/Blueprints/BP_NoAudioDebug.uexp", 0),
            0xED10_0064_61BF_A8D2
        );
    }

    #[test]
    fn test_pak_builder_and_reader_roundtrip() {
        let mut builder = PakBuilder::new();
        builder
            .add_file("VHOLUME/Config/DefaultExample.ini", b"[Example]\nValue=42\n".to_vec())
            .add_file("VHOLUME/Content/Blueprints/TestAsset.uasset", vec![0xC1, 0x83, 0x2A, 0x9E, 1, 2, 3, 4]);

        let tmp = std::env::temp_dir().join("vholume_sdk_unit_roundtrip_P.pak");
        let rep = builder.write_to(&tmp).expect("write pak");
        assert_eq!(rep.entry_count, 2);

        let pak = PakArchive::open(&tmp).expect("open built pak");
        let info = pak.info();
        assert_eq!(info.version, 11);
        assert!(info.index_hash_valid);
        assert_eq!(info.entry_count, 2);
        assert_eq!(
            pak.read_entry("VHOLUME/Config/DefaultExample.ini").unwrap(),
            b"[Example]\nValue=42\n"
        );
        assert_eq!(
            pak.read_entry("vholume\\content\\blueprints\\testasset.uasset").unwrap(),
            vec![0xC1, 0x83, 0x2A, 0x9E, 1, 2, 3, 4]
        );
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn test_base64_roundtrip() {
        let samples: &[&[u8]] = &[b"", b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar", &[0, 255, 128, 1, 2]];
        for s in samples {
            assert_eq!(decode_base64(&encode_base64(s)).unwrap(), *s);
        }
    }
}
