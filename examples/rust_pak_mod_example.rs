//! Example: Inspect VHOLUME-Windows.pak (streaming 5.7 GB archive in ~20 ms), extract an Oodle
//! compressed asset in memory, and build a verified UE 5.4 `_P.pak` override archive.
//!
//! Run with:
//!   cargo run --release --example rust_pak_mod_example

use vholume_mod_sdk::{resolve_pak_path, PakArchive, PakBuilder};

fn main() -> Result<(), String> {
    // 1. Open VHOLUME-Windows.pak (reads only the footer + index, never loads 5.7 GB into RAM)
    let pak_path = resolve_pak_path(None)?;
    let pak = PakArchive::open(&pak_path)?;
    let info = pak.info();
    println!(
        "Opened {} (UE5 pak v{}, {} entries, compression={:?}, index_sha1_valid={})",
        info.path, info.version, info.entry_count, info.compression_methods, info.index_hash_valid
    );

    // 2. Search and decompress an asset from the base pak in memory
    let matches = pak.list(Some("uplugin"), Some(5));
    if let Some(first) = matches.first() {
        let bytes = pak.read_entry(&first.path)?;
        println!(
            "Extracted '{}' ({} compressed -> {} uncompressed bytes, method={})",
            first.path, first.compressed_size, bytes.len(), first.compression_name
        );
    }

    // 3. Build a valid UE 5.4 _P.pak override archive in memory
    let mut builder = PakBuilder::new();
    builder.add_file(
        "VHOLUME/Config/ExampleModMarker.ini",
        b"[ExampleMod]\nCreatedBy=vholume-mod-sdk\n".to_vec(),
    );
    let pak_bytes = builder.build_bytes()?;
    println!(
        "Built verified UE 5.4 _P.pak in memory ({} bytes, ready to write to VHOLUME/Content/Paks/).",
        pak_bytes.len()
    );
    Ok(())
}
