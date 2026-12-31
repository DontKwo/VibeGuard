use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use vibeguard_policy::hash_file_sha256;

/// Resolves the user's Downloads directory across desktop OSes when present.
pub fn default_downloads_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    let base = std::env::var_os("USERPROFILE").map(PathBuf::from);
    #[cfg(not(target_os = "windows"))]
    let base = std::env::var_os("HOME").map(PathBuf::from);

    base.map(|root| root.join("Downloads"))
        .filter(|path| path.is_dir())
}

/// Captures a bounded SHA-256 snapshot of files in `dir` for before/after installer comparison.
pub fn capture_directory_snapshot(dir: &Path, max_files: usize) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    let entries = std::fs::read_dir(dir).map_err(|err| err.to_string())?;
    for item in entries.flatten().take(max_files) {
        let path = item.path();
        if path.is_file()
            && let Ok(hash) = hash_file_sha256(&path)
        {
            map.insert(path.to_string_lossy().into_owned(), hash);
        }
    }
    Ok(map)
}
