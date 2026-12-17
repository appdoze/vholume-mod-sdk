//! Local file edits for a single locked manager operation.
//! Keep before-images until the state file has been atomically replaced.
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    }
    let mut file =
        fs::File::create_new(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    if let Err(e) = file.write_all(bytes) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(format!("write {}: {e}", path.display()));
    }
    Ok(())
}

pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let mut name = path.as_os_str().to_owned();
    name.push(format!(
        ".{}-{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let tmp = PathBuf::from(name);
    write_new(&tmp, bytes)?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("replace {}: {e}", path.display())
    })
}

#[derive(Default)]
pub(crate) struct FileEdits(Vec<(PathBuf, Option<Vec<u8>>)>);

impl FileEdits {
    /// The final fallible step in the closure should be the atomic state write.
    pub fn run(f: impl FnOnce(&mut Self) -> Result<(), String>) -> Result<(), String> {
        let mut edits = Self::default();
        f(&mut edits).map_err(|err| {
            let mut failures = Vec::new();
            for (path, old) in edits.0.into_iter().rev() {
                let result = match old {
                    Some(data) => atomic_write(&path, &data),
                    None => fs::remove_file(&path)
                        .map_err(|e| format!("remove {}: {e}", path.display())),
                };
                if let Err(e) = result {
                    failures.push(e);
                }
            }
            if failures.is_empty() {
                format!("Operation rolled back: {err}")
            } else {
                format!("{err}. Rollback incomplete: {}", failures.join(", "))
            }
        })
    }

    pub fn put(&mut self, path: &Path, bytes: &[u8], allow_replace: bool) -> Result<(), String> {
        let old = if allow_replace && path.try_exists().map_err(|e| e.to_string())? {
            let old = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
            atomic_write(path, bytes)?;
            Some(old)
        } else {
            // Enforce ownership even if another program created a file after planning.
            write_new(path, bytes)?;
            None
        };
        self.0.push((path.to_owned(), old));
        Ok(())
    }

    pub fn remove(&mut self, path: &Path) -> Result<bool, String> {
        if !path.try_exists().map_err(|e| e.to_string())? {
            return Ok(false);
        }
        let old = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        fs::remove_file(path).map_err(|e| format!("remove {}: {e}", path.display()))?;
        self.0.push((path.to_owned(), Some(old)));
        Ok(true)
    }
}

#[test]
fn late_error_restores_replaced_and_deleted_files_and_removes_new_files() {
    let root = std::env::temp_dir().join(format!(
        "{}-edits-{}",
        env!("CARGO_PKG_NAME"),
        std::process::id()
    ));
    fs::create_dir(&root).unwrap();
    let a = root.join("a");
    let b = root.join("b");
    let c = root.join("c");
    fs::write(&a, b"old").unwrap();
    fs::write(&b, b"keep").unwrap();
    let err = FileEdits::run(|edits| {
        edits.put(&a, b"changed", true)?;
        edits.remove(&b)?;
        edits.put(&c, b"new", false)?;
        edits.put(&a, b"never", false)
    })
    .unwrap_err();
    assert!(err.contains("rolled back"));
    assert_eq!(fs::read(&a).unwrap(), b"old");
    assert_eq!(fs::read(&b).unwrap(), b"keep");
    assert!(!c.exists());
    fs::remove_dir_all(root).unwrap();
}
