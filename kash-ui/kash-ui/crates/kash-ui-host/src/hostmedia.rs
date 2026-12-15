//! Host-side stand-in for the kernel's media backend: serves files from `crates/preview/media/` (generated test pictures and clips)
//! through the same `kash_ui_core::media::MediaBackend` trait the kernel implements over its VFS.
use kash_ui_core::icons::FileKind;
use kash_ui_core::media::{MediaBackend, Reader};
use kash_ui_core::vfs::Node;
use std::io::{Read, Seek, SeekFrom};

pub const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/media");

pub struct FileReader { f: std::fs::File, len: u64 }
impl Reader for FileReader {
    fn len(&self) -> u64 { self.len }
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> usize { if self.f.seek(SeekFrom::Start(off)).is_err() { return 0; } self.f.read(buf).unwrap_or(0) }
}

#[derive(Default)]
pub struct HostMedia;
impl MediaBackend for HostMedia {
    fn name(&self) -> &str { "host files (preview)" }
    fn open(&mut self, path: &str) -> Option<Box<dyn Reader>> {
        if path.contains("..") { return None; }
        let f = std::fs::File::open(format!("{}/{}", ROOT, path)).ok()?;
        let len = f.metadata().ok()?.len();
        Some(Box::new(FileReader { f, len }))
    }
}

/// The demo tree with the Pictures / Videos folders replaced by what is really on disk (real names and sizes).
pub fn tree_with_real_media() -> Node {
    let mut root = kash_ui_core::vfs::demo_tree();
    for folder in ["Pictures", "Videos"] {
        let Some(n) = root.children.iter_mut().find(|c| c.name == folder) else { continue };
        n.children.clear();
        let mut names: Vec<_> = std::fs::read_dir(format!("{}/{}", ROOT, folder)).map(|d| d.filter_map(|e| e.ok()).collect()).unwrap_or_default();
        names.sort_by_key(|e| e.file_name());
        for e in names {
            let name = e.file_name().to_string_lossy().to_string();
            let kind = if folder == "Pictures" { FileKind::Image } else { FileKind::Video };
            n.children.push(Node { name, kind, size: e.metadata().map(|m| m.len()).unwrap_or(0), date: "Today", children: Vec::new(), content: Vec::new() });
        }
    }
    root
}
