//! Project storage: JSONL append/read, atomic JSON writes with 10 backups,
//! reverse tail reads for the in-memory ring.

use crate::types::CaptureRecord;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const BACKUPS: usize = 10;

pub struct ProjectStore {
    pub data_dir: PathBuf,
    pub active: String,
}

/// Per-kind ID counters. Capture/note/alert/magic/magic_hit are independent.
#[derive(Default)]
pub struct Ids {
    pub capture: std::sync::atomic::AtomicU64,
    pub note: std::sync::atomic::AtomicU64,
    pub alert: std::sync::atomic::AtomicU64,
    pub magic: std::sync::atomic::AtomicU64,
    pub magic_hit: std::sync::atomic::AtomicU64,
}

impl Ids {
    pub fn next(&self, kind: &str) -> u64 {
        use std::sync::atomic::Ordering;
        match kind {
            "capture" => self.capture.fetch_add(1, Ordering::Relaxed) + 1,
            "note" => self.note.fetch_add(1, Ordering::Relaxed) + 1,
            "alert" => self.alert.fetch_add(1, Ordering::Relaxed) + 1,
            "magic" => self.magic.fetch_add(1, Ordering::Relaxed) + 1,
            _ => self.magic_hit.fetch_add(1, Ordering::Relaxed) + 1,
        }
    }

    /// Raise counters above the maximum IDs already present on disk.
    pub fn sync(&self, store: &ProjectStore) {
        use std::sync::atomic::Ordering;
        self.capture.store(
            max_id_in_jsonl(&store.file("traffic/capture.jsonl")),
            Ordering::Relaxed,
        );
        self.note.store(
            max_id_in_jsonl(&store.file("notes.jsonl")),
            Ordering::Relaxed,
        );
        self.alert.store(
            max_id_in_jsonl(&store.file("alerts.jsonl")),
            Ordering::Relaxed,
        );
        self.magic.store(
            max_id_in_jsonl(&store.file("magic.jsonl")),
            Ordering::Relaxed,
        );
        self.magic_hit.store(
            max_id_in_jsonl(&store.file("magic_hits.jsonl")),
            Ordering::Relaxed,
        );
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '))
        && name != "."
        && name != ".."
}

impl ProjectStore {
    /// Open storage rooted at `<data_dir>/projects`, creating/selecting `default`.
    pub fn init(data_dir: &Path) -> std::io::Result<Self> {
        let mut store = ProjectStore {
            data_dir: data_dir.to_path_buf(),
            active: "default".to_string(),
        };
        std::fs::create_dir_all(store.projects_dir())?;
        if store.list().is_empty() {
            store.create("default")?;
        }
        store.active = "default".to_string();
        std::fs::create_dir_all(store.dir())?;
        store.ensure_project_json("default")?;
        Ok(store)
    }

    pub fn projects_dir(&self) -> PathBuf {
        self.data_dir.join("projects")
    }

    pub fn list(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.projects_dir())
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().is_dir())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| valid_name(n))
            .collect();
        names.sort();
        names
    }

    pub fn create(&mut self, name: &str) -> std::io::Result<()> {
        if !valid_name(name) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid project name",
            ));
        }
        let dir = self.projects_dir().join(name);
        std::fs::create_dir_all(&dir)?;
        self.ensure_project_json(name)?;
        Ok(())
    }

    fn ensure_project_json(&self, name: &str) -> std::io::Result<()> {
        let path = self.projects_dir().join(name).join("project.json");
        if !path.exists() {
            let json = serde_json::json!({
                "name": name,
                "created_ts": crate::util::now_ms(),
                "version": env!("CARGO_PKG_VERSION"),
            });
            write_json_atomic(&path, &json)?;
        }
        Ok(())
    }

    pub fn switch(&mut self, name: &str) -> std::io::Result<()> {
        if !self.list().contains(&name.to_string()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "project not found",
            ));
        }
        std::fs::create_dir_all(self.projects_dir().join(name))?;
        self.active = name.to_string();
        self.ensure_project_json(name)?;
        Ok(())
    }

    pub fn dir(&self) -> PathBuf {
        self.projects_dir().join(&self.active)
    }

    pub fn file(&self, rel: &str) -> PathBuf {
        self.dir().join(rel)
    }

    pub fn append_jsonl<T: Serialize>(&self, rel: &str, item: &T) {
        let path = self.file(rel);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let line = match serde_json::to_string(item) {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!("serialize for {rel} failed: {e}");
                return;
            }
        };
        let res = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .and_then(|mut f| f.write_all(format!("{line}\n").as_bytes()));
        if let Err(e) = res {
            tracing::warn!("append to {} failed: {e}", path.display());
        }
    }

    /// Read a JSONL file, skipping unparsable lines (e.g. a torn final line).
    pub fn read_jsonl<T: DeserializeOwned>(&self, path: &Path) -> Vec<T> {
        read_jsonl_file(path).0
    }

    pub fn read_json<T: DeserializeOwned>(&self, rel: &str) -> Option<T> {        let path = self.file(rel);
        let text = std::fs::read_to_string(&path).ok()?;
        match serde_json::from_str::<T>(&text) {
            Ok(v) => Some(v),
            Err(e) => {
                tracing::warn!("parse {} failed: {e}", path.display());
                None
            }
        }
    }

    /// Load at most `max` captures from the tail of `capture.jsonl`,
    /// newest last (so the ring ends with the newest record).
    pub fn load_ring(&self, max: usize) -> Vec<CaptureRecord> {
        let path = self.file("traffic/capture.jsonl");
        let lines = read_tail_lines(&path, max);
        let mut out = Vec::with_capacity(lines.len());
        let mut bad = 0usize;
        for line in lines {
            match serde_json::from_str::<CaptureRecord>(&line) {
                Ok(r) => out.push(r),
                Err(_) => bad += 1,
            }
        }
        if bad > 0 {
            tracing::warn!("ring restore skipped {bad} unparsable capture lines");
        }
        out
    }

    /// Recursive file list with sizes under the active project.
    pub fn sizes(&self) -> Vec<(PathBuf, u64)> {        let mut out = Vec::new();
        collect_sizes(&self.dir(), &mut out);
        out.sort_by(|a, b| b.1.cmp(&a.1));
        out
    }

    pub fn sync_ids(&self, ids: &Ids) {
        ids.sync(self);
    }
}

fn collect_sizes(dir: &Path, out: &mut Vec<(PathBuf, u64)>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_sizes(&path, out);
        } else if let Ok(meta) = entry.metadata() {
            out.push((path, meta.len()));
        }
    }
}

/// Highest `id` value in a JSONL file, streaming (no body retained).
pub fn max_id_in_jsonl(path: &Path) -> u64 {
    let Ok(file) = File::open(path) else {
        return 0;
    };
    let mut max = 0u64;
    let mut reader = std::io::BufReader::new(file);
    let mut line = String::new();
    while reader.read_line(&mut line).unwrap_or(0) > 0 {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim()) {
            if let Some(id) = v.get("id").and_then(|i| i.as_u64()) {
                max = max.max(id);
            }
        }
        line.clear();
    }
    max
}

pub fn read_jsonl_file<T: DeserializeOwned>(path: &Path) -> (Vec<T>, usize) {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => return (Vec::new(), 0),
    };
    let mut out = Vec::new();
    let mut bad = 0usize;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<T>(line) {
            Ok(v) => out.push(v),
            Err(_) => bad += 1,
        }
    }
    if bad > 0 {
        tracing::warn!("{}: skipped {bad} unparsable lines", path.display());
    }
    (out, bad)
}

/// Read the last `max_lines` lines of a file without loading the whole file.
/// Returns them oldest-first. A partial first line is dropped when we started
/// reading mid-file.
pub fn read_tail_lines(path: &Path, max_lines: usize) -> Vec<String> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return Vec::new(),
    };
    let len = match file.metadata() {
        Ok(m) => m.len(),
        Err(_) => return Vec::new(),
    };
    if len == 0 || max_lines == 0 {
        return Vec::new();
    }
    const CHUNK: u64 = 64 * 1024;
    let mut chunks: Vec<Vec<u8>> = Vec::new();
    let mut newlines = 0usize;
    let mut pos = len;
    while pos > 0 && newlines <= max_lines {
        let size = CHUNK.min(pos);
        pos -= size;
        let mut buf = vec![0u8; size as usize];
        if file.seek(SeekFrom::Start(pos)).is_err() || file.read_exact(&mut buf).is_err() {
            break;
        }
        newlines += buf.iter().filter(|b| **b == b'\n').count();
        chunks.push(buf);
    }
    let mut all = Vec::with_capacity(chunks.iter().map(|c| c.len()).sum());
    for chunk in chunks.iter().rev() {
        all.extend_from_slice(chunk);
    }
    let text = String::from_utf8_lossy(&all);
    let mut lines: Vec<&str> = text.split('\n').filter(|l| !l.is_empty()).collect();
    if pos > 0 && !lines.is_empty() {
        lines.remove(0);
    }
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].iter().map(|s| s.to_string()).collect()
}

pub fn write_json_atomic<T: Serialize + ?Sized>(path: &Path, value: &T) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    let data = serde_json::to_vec_pretty(value)?;
    std::fs::write(&tmp, data)?;
    rotate_backups(path);
    std::fs::rename(&tmp, path)
}

/// Atomically rewrite a JSONL file (one JSON object per line).
pub fn write_jsonl_atomic<T: Serialize>(path: &Path, items: &[T]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    let mut data = Vec::new();
    for item in items {
        data.extend_from_slice(&serde_json::to_vec(item)?);
        data.push(b'\n');
    }
    std::fs::write(&tmp, data)?;
    rotate_backups(path);
    std::fs::rename(&tmp, path)
}

/// Keep `<file>.bak.1` (previous content) .. `<file>.bak.10`.
pub fn rotate_backups(path: &Path) {
    if !path.exists() {
        return;
    }
    let bak = |i: usize| PathBuf::from(format!("{}.bak.{i}", path.display()));
    let _ = std::fs::remove_file(bak(BACKUPS));
    for i in (1..BACKUPS).rev() {
        if bak(i).exists() {
            let _ = std::fs::rename(bak(i), bak(i + 1));
        }
    }
    let _ = std::fs::copy(path, bak(1));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Note;
    use std::path::Path;

    fn tmp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "furtex-store-{tag}-{}",
            crate::auth::random_id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn broken_jsonl_lines_are_skipped() {
        let dir = tmp_dir("jsonl");
        let file = dir.join("notes.jsonl");
        std::fs::write(
            &file,
            "{\"id\":1,\"ts\":0,\"kind\":\"manual\",\"title\":\"a\",\"body\":\"b\"}\n\
             not json at all\n\
             {\"id\":2,\"ts\":0,\"kind\":\"manual\",\"title\":\"c\",\"body\":\"d\"}\n\
             {\"id\":3,\"ts\":0,\"ki",
        )
        .unwrap();
        let (notes, bad) = read_jsonl_file::<Note>(&file);
        assert_eq!(notes.len(), 2);
        assert_eq!((notes[0].id, notes[1].id), (1, 2));
        assert_eq!(bad, 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tail_reader_returns_newest_lines() {
        let dir = tmp_dir("tail");
        let file = dir.join("capture.jsonl");
        let mut content = String::new();
        for i in 1..=100 {
            content.push_str(&format!("{{\"id\":{i}}}\n"));
        }
        std::fs::write(&file, content).unwrap();
        let lines = read_tail_lines(&file, 10);
        assert_eq!(lines.len(), 10);
        assert_eq!(lines[0], "{\"id\":91}");
        assert_eq!(lines[9], "{\"id\":100}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn backups_rotate_to_ten() {        let dir = tmp_dir("bak");
        let path = dir.join("sitemap.json");
        for i in 0..13 {
            write_json_atomic(&path, &serde_json::json!({ "i": i })).unwrap();
        }
        assert!(path.exists());
        assert!(Path::new(&format!("{}.bak.1", path.display())).exists());
        assert!(Path::new(&format!("{}.bak.10", path.display())).exists());
        assert!(!Path::new(&format!("{}.bak.11", path.display())).exists());
        let text = std::fs::read_to_string(format!("{}.bak.1", path.display())).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["i"], 11, "bak.1 holds the previous version");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ids_sync_per_kind_on_project_switch() {
        let dir = tmp_dir("ids");
        let mut store = ProjectStore::init(&dir).unwrap();
        store.create("p").unwrap();
        store.switch("p").unwrap();
        std::fs::create_dir_all(store.file("traffic")).unwrap();
        std::fs::write(store.file("traffic/capture.jsonl"), "{\"id\":9}\n").unwrap();
        std::fs::write(store.file("notes.jsonl"), "{\"id\":5}\n").unwrap();
        std::fs::write(store.file("alerts.jsonl"), "{\"id\":7}\n").unwrap();
        std::fs::write(store.file("magic.jsonl"), "{\"id\":3}\n").unwrap();
        std::fs::write(store.file("magic_hits.jsonl"), "{\"id\":4}\n").unwrap();
        let ids = Ids::default();
        ids.sync(&store);
        assert_eq!(ids.next("capture"), 10);
        assert_eq!(ids.next("note"), 6);
        assert_eq!(ids.next("alert"), 8);
        assert_eq!(ids.next("magic"), 4);
        assert_eq!(ids.next("magic_hit"), 5);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
