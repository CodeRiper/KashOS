//! The file tree the shell shows (Files, the Dock's folder stacks, Spotlight, the photo / video viewers) and the
//! “All Files” access gate.
//!
//! * [`Vfs`] is a *snapshot* the kernel hands over (`Desktop::load_fs`). Until it does, a demo tree stands in so every screen has
//!   something to show. The UI never invents files in a real tree.
//! * [`Access`] is the unlock state of the whole-filesystem view. The UI check (`verify_local`) is a demo of the flow — the kernel
//!   must be the one that verifies the passphrase and grants the namespace (`kernel_verify = true` + `UiEvent::AllFilesAuth`),
//!   and must refuse paths outside the home folders while the gate is shut. Hiding things in the UI is not a security boundary.
use alloc::string::String;
use alloc::vec::Vec;
use crate::icons::FileKind;
use crate::registry::{AppClass, Registry};

/// One file or folder. `date` is display text (“Today”, “Oct 10”), `size` is bytes, folders have `children`.
#[derive(Clone, Debug)]
pub struct Node {
    pub name: String,
    pub kind: FileKind,
    pub size: u64,
    pub date: &'static str,
    pub children: Vec<Node>,
    pub content: Vec<u8>,
}

impl Node {
    pub fn new_folder(name: &str) -> Node {
        Node {
            name: String::from(name),
            kind: FileKind::Folder,
            size: 0,
            date: "Today",
            children: Vec::new(),
            content: Vec::new(),
        }
    }

    pub fn new_file(name: &str, kind: FileKind, content: Vec<u8>) -> Node {
        let size = content.len() as u64;
        Node {
            name: String::from(name),
            kind,
            size,
            date: "Today",
            children: Vec::new(),
            content,
        }
    }
}

fn d(name: &str, date: &'static str, ch: Vec<Node>) -> Node { Node { name: String::from(name), kind: FileKind::Folder, size: 0, date, children: ch, content: Vec::new() } }
fn f(name: &str, kind: FileKind, size: u64, date: &'static str) -> Node { Node { name: String::from(name), kind, size, date, children: Vec::new(), content: Vec::new() } }
fn f_txt(name: &str, text: &str, date: &'static str) -> Node {
    let bytes = text.as_bytes().to_vec();
    let size = bytes.len() as u64;
    Node { name: String::from(name), kind: FileKind::Text, size, date, children: Vec::new(), content: bytes }
}

fn reg_folder(c: AppClass) -> Node {
    let r = Registry::new();
    let ch: Vec<Node> = r.apps.iter().filter(|a| a.class == c).map(|a| f(&a.name, c.file_kind(), a.size, a.date)).collect();
    d(c.folder(), "Oct 9", ch)
}

/// Top-level folders the normal Files app shows. Everything else needs the All Files gate.
pub const HOME_VISIBLE: [&str; 10] = ["Applications", "CLI Applications", "Drivers", "Desktop", "Documents", "Downloads", "Pictures", "Music", "Videos", "personal"];

/// Is this top-level folder behind the All Files gate?
pub fn is_gated(top: &str) -> bool { !HOME_VISIBLE.contains(&top) }

/// Filesystem tree (KashFS mounted zones + persistent storage).
pub fn demo_tree() -> Node {
    d("Kash HD", "Today", alloc::vec![
        reg_folder(AppClass::Gui),
        reg_folder(AppClass::Cli),
        reg_folder(AppClass::Driver),
        d("personal", "Today", alloc::vec![
            f("test.txt", FileKind::Text, 23, "Today"),
        ]),
        d("Desktop", "Today", alloc::vec![
            f("capture-0412.pcap", FileKind::Pcap, 48_300_000, "Today"), f("Screenshot 2026-10-11.png", FileKind::Image, 2_410_000, "Today"),
            f("todo.txt", FileKind::Text, 1_024, "Yesterday"),
        ]),
        d("Documents", "Oct 10", alloc::vec![
            d("Reports", "Oct 10", alloc::vec![
                f("VAPT-mediaxis.pdf", FileKind::Pdf, 3_420_000, "Oct 2"), f("fleet-scan-summary.pdf", FileKind::Pdf, 1_870_000, "Aug 18"),
                f("sortex-env-exposure.pdf", FileKind::Pdf, 912_000, "Aug 18"),
            ]),
            d("Source", "Oct 8", alloc::vec![
                f("main.rs", FileKind::Code, 6_100, "Oct 8"), f("kvault.rs", FileKind::Code, 41_300, "Oct 6"), f("space.rs", FileKind::Code, 28_900, "Oct 6"),
                f("Cargo.toml", FileKind::Text, 612, "Oct 3"),
            ]),
            f("Phantom-Architecture.pdf", FileKind::Pdf, 5_240_000, "Sep 22"), f("Resume.docx", FileKind::Doc, 184_000, "Sep 30"),
            f("CTF-notes.txt", FileKind::Text, 9_300, "Oct 1"),
        ]),
        d("Downloads", "Today", alloc::vec![
            f("phantom-kernel.iso", FileKind::Iso, 11_300_000, "Today"), f("tools.zip", FileKind::Archive, 220_000_000, "Oct 9"),
            f("wordlists.zip", FileKind::Archive, 1_400_000_000, "Sep 28"), f("kali-nethunter.iso", FileKind::Iso, 3_800_000_000, "Sep 5"),
        ]),
        d("Pictures", "Oct 5", alloc::vec![
            f("golden-gate.png", FileKind::Image, 4_800_000, "Oct 5"), f("hud-concept.png", FileKind::Image, 2_100_000, "Oct 2"),
            f("desk-setup.jpg", FileKind::Image, 3_300_000, "Sep 20"), f("logo-ghost.png", FileKind::Image, 310_000, "Sep 18"),
            f("lab-rack.jpg", FileKind::Image, 5_900_000, "Sep 3"),
        ]),
        d("Music", "Aug 30", alloc::vec![
            f("Midnight City.mp3", FileKind::Audio, 8_100_000, "Aug 30"), f("Resonance.mp3", FileKind::Audio, 6_900_000, "Aug 30"),
            f("Nightcall.mp3", FileKind::Audio, 9_400_000, "Aug 30"),
        ]),
        d("Videos", "Oct 12", alloc::vec![
            f("boot-sequence.avi", FileKind::Video, 4_200_000, "Oct 12"), f("lab-walkthrough.mp4", FileKind::Video, 148_000_000, "Oct 4"),
            f("ctf-finals.mkv", FileKind::Video, 612_000_000, "Sep 14"),
        ]),
        // ── behind the All Files gate ──
        d("Users", "Today", alloc::vec![ d("Shared", "Oct 1", alloc::vec![]) ]),
        d("System", "Today", alloc::vec![
            f("phantom-kernel", FileKind::App, 2_400_000, "Today"), f("kcore.cap", FileKind::Doc, 80_000, "Today"), f("kvault.img", FileKind::Archive, 536_870_912, "Today"),
        ]),
        { let mut v = d("Vault", "Today", alloc::vec![]); v.kind = FileKind::Vault; v },
    ])
}

/// The tree plus a revision counter (bumped on `set_root`, so caches can notice).
#[derive(Clone, Debug)]
pub struct Vfs { pub root: Node, pub rev: u32 }

impl Vfs {
    pub fn demo() -> Vfs { Vfs { root: demo_tree(), rev: 1 } }
    pub fn set_root(&mut self, root: Node) { self.root = root; self.rev = self.rev.wrapping_add(1); }
    /// Populate `/Users/<login>` directories dynamically from `Users` (`UserAccountStore`).
    pub fn sync_users(&mut self, users: &crate::users::Users) {
        let shared = d("Shared", "Oct 1", alloc::vec![]);
        let mut children = alloc::vec![];
        for u in users.list.iter() {
            children.push(d(&u.login, "Today", alloc::vec![]));
        }
        children.push(shared);
        if let Some(users_node) = self.root.children.iter_mut().find(|c| c.name == "Users") {
            users_node.children = children;
            self.rev = self.rev.wrapping_add(1);
        }
    }
    /// Walk `path` from the root; stops at the deepest folder that exists.
    pub fn node<'a>(&'a self, path: &[String]) -> &'a Node {
        let mut n = &self.root;
        for p in path { if let Some(c) = n.children.iter().find(|c| &c.name == p) { n = c; } else { break; } }
        n
    }
    pub fn exists(&self, path: &[String]) -> bool {
        let mut n = &self.root;
        for p in path { match n.children.iter().find(|c| &c.name == p) { Some(c) => n = c, None => return false } }
        true
    }
    /// Children of `path`. With `all == false` the gated top-level folders are left out.
    pub fn list(&self, path: &[String], all: bool) -> Vec<Node> {
        let n = self.node(path);
        n.children.iter().filter(|c| all || !path.is_empty() || !is_gated(&c.name)).cloned().collect()
    }
    /// Resolve a `/`-separated path string to its parts.
    pub fn parts(p: &str) -> Vec<String> { p.split('/').filter(|s| !s.is_empty()).map(String::from).collect() }

    /// Mutable walk to the folder at `path`.
    pub fn node_mut<'a>(&'a mut self, path: &[String]) -> &'a mut Node {
        let mut n = &mut self.root;
        for p in path {
            if let Some(idx) = n.children.iter().position(|c| &c.name == p) {
                n = &mut n.children[idx];
            } else {
                break;
            }
        }
        n
    }

    /// Create a new folder at `path`.
    pub fn mkdir(&mut self, path: &[String], name: &str) -> Result<(), &'static str> {
        let parent = self.node_mut(path);
        if parent.children.iter().any(|c| c.name == name) {
            return Err("directory already exists");
        }
        parent.children.push(Node::new_folder(name));
        self.rev = self.rev.wrapping_add(1);
        Ok(())
    }

    /// Write a file with content at `path`.
    pub fn write_file(&mut self, path: &[String], name: &str, content: Vec<u8>) -> Result<(), &'static str> {
        let parent = self.node_mut(path);
        if let Some(existing) = parent.children.iter_mut().find(|c| c.name == name) {
            existing.size = content.len() as u64;
            existing.content = content;
            existing.date = "Today";
        } else {
            let kind = if name.ends_with(".rs") || name.ends_with(".py") || name.ends_with(".sh") || name.ends_with(".c") {
                FileKind::Code
            } else if name.ends_with(".png") || name.ends_with(".jpg") {
                FileKind::Image
            } else if name.ends_with(".pdf") {
                FileKind::Pdf
            } else {
                FileKind::Text
            };
            parent.children.push(Node::new_file(name, kind, content));
        }
        self.rev = self.rev.wrapping_add(1);
        Ok(())
    }

    /// Read file content at `path`.
    pub fn read_file(&self, path: &[String], name: &str) -> Option<&[u8]> {
        let parent = self.node(path);
        parent.children.iter().find(|c| c.name == name).map(|c| c.content.as_slice())
    }

    /// Remove a file or folder at `path`.
    pub fn remove(&mut self, path: &[String], name: &str) -> Result<(), &'static str> {
        if is_protected_dir(path) {
            return Err("read-only system location");
        }
        let parent = self.node_mut(path);
        if let Some(idx) = parent.children.iter().position(|c| c.name == name) {
            parent.children.remove(idx);
            self.rev = self.rev.wrapping_add(1);
            Ok(())
        } else {
            Err("no such file or directory")
        }
    }

    /// Rename a file or folder inside `path`.
    pub fn rename_entry(&mut self, path: &[String], old_name: &str, new_name: &str) -> Result<(), &'static str> {
        if is_protected_dir(path) {
            return Err("read-only system location");
        }
        let clean = new_name.trim();
        if clean.is_empty() || clean.contains('/') || clean == "." || clean == ".." {
            return Err("invalid name");
        }
        let parent = self.node_mut(path);
        if parent.children.iter().any(|c| c.name == clean) {
            return Err("name already exists");
        }
        let Some(entry) = parent.children.iter_mut().find(|c| c.name == old_name) else {
            return Err("item not found");
        };
        entry.name = String::from(clean);
        entry.date = "Today";
        self.rev = self.rev.wrapping_add(1);
        Ok(())
    }

    /// Deep-copy an entry from `src_dir/name` into `dst_dir` (collision-safe `"<name> copy"`).
    pub fn copy_entry(&mut self, src_dir: &[String], name: &str, dst_dir: &[String]) -> Result<String, &'static str> {
        if is_protected_dir(dst_dir) {
            return Err("destination is read-only");
        }
        let src_node = self
            .node(src_dir)
            .children
            .iter()
            .find(|c| c.name == name)
            .cloned()
            .ok_or("source item not found")?;
        let dst = self.node_mut(dst_dir);
        let mut final_name = src_node.name.clone();
        if dst.children.iter().any(|c| c.name == final_name) {
            let mut n = 1usize;
            loop {
                let cand = if n == 1 {
                    alloc::format!("{} copy", src_node.name)
                } else {
                    alloc::format!("{} copy {}", src_node.name, n)
                };
                if !dst.children.iter().any(|c| c.name == cand) {
                    final_name = cand;
                    break;
                }
                n += 1;
            }
        }
        let mut cloned = src_node;
        cloned.name = final_name.clone();
        cloned.date = "Today";
        dst.children.push(cloned);
        self.rev = self.rev.wrapping_add(1);
        Ok(final_name)
    }

    /// Move an entry from `src_dir/name` into `dst_dir` (atomic inside in-RAM snapshot).
    pub fn move_entry(&mut self, src_dir: &[String], name: &str, dst_dir: &[String]) -> Result<String, &'static str> {
        if is_protected_dir(src_dir) || is_protected_dir(dst_dir) {
            return Err("read-only system location");
        }
        if src_dir == dst_dir {
            return Ok(String::from(name));
        }
        // Prevent moving a folder into itself or a descendant.
        if dst_dir.starts_with(src_dir) && dst_dir.get(src_dir.len()).map(|s| s.as_str()) == Some(name) {
            return Err("cannot move folder into itself");
        }
        let created = self.copy_entry(src_dir, name, dst_dir)?;
        let _ = self.remove(src_dir, name);
        Ok(created)
    }

    /// Populate `/Drivers`, `/CLI Applications`, and `/Applications` from live microkernel telemetry.
    pub fn sync_live_system(
        &mut self,
        pds: &[crate::backend::PdInfo],
        hw: Option<&crate::backend::HardwareTelemetry>,
        storage: Option<&crate::backend::StorageInfo>,
    ) {
        // 1. Live kernel Protection Domains & hardware drivers inside `/Drivers`.
        let mut drv_nodes: Vec<Node> = Vec::new();
        for p in pds {
            let mut n = Node::new_file(
                &p.name,
                FileKind::Driver,
                alloc::format!(
                    "PID {} · Tier {} · State {} · Memory {} KiB · Caps {}\n",
                    p.pid, p.tier, p.state, p.mem_quota_kib, p.caps
                )
                .into_bytes(),
            );
            n.size = (p.mem_quota_kib as u64).saturating_mul(1024);
            drv_nodes.push(n);
        }
        if let Some(h) = hw {
            if h.has_e1000 && !drv_nodes.iter().any(|n| n.name == h.nic_name && !h.nic_name.is_empty()) {
                let nm = if h.nic_name.is_empty() { "e1000-nic" } else { &h.nic_name };
                drv_nodes.push(f(nm, FileKind::Driver, 0, "Live"));
            }
            if h.has_xhci {
                let nm = if h.usb_hid_name.is_empty() { "xhci-usb" } else { &h.usb_hid_name };
                if !drv_nodes.iter().any(|n| n.name == nm) {
                    drv_nodes.push(f(nm, FileKind::Driver, 0, "Live"));
                }
            }
            if h.has_ahci {
                if !drv_nodes.iter().any(|n| n.name == "ahci-sata") {
                    drv_nodes.push(f("ahci-sata", FileKind::Driver, 0, "Live"));
                }
            }
            if h.has_ps2_kbd {
                drv_nodes.push(f("ps2-keyboard", FileKind::Driver, 0, "Live"));
            }
            if h.has_ps2_mouse {
                drv_nodes.push(f("ps2-mouse", FileKind::Driver, 0, "Live"));
            }
        }
        if let Some(st) = storage {
            if st.disk_present && !st.disk_model.is_empty() {
                let mut n = f(&st.disk_model, FileKind::Driver, st.total_bytes, "Live");
                n.content = alloc::format!("Disk: {} · Total {} bytes · KashFS {} bytes\n", st.disk_model, st.total_bytes, st.kashfs_bytes).into_bytes();
                drv_nodes.push(n);
            }
        }
        if !drv_nodes.is_empty() {
            if let Some(dn) = self.root.children.iter_mut().find(|c| c.name == "Drivers") {
                dn.children = drv_nodes;
            }
        }

        // 2. Real KashShell built-in CLI tools inside `/CLI Applications`.
        let builtins: &[(&str, &str)] = &[
            ("help", "List all KashShell commands"),
            ("ls", "List files in current KashFS/VFS directory"),
            ("cat", "Print file contents"),
            ("mkdir", "Create directory"),
            ("rm", "Remove file or directory"),
            ("cp", "Copy file or directory"),
            ("mv", "Move or rename file"),
            ("ps", "Show live seL4 protection domains"),
            ("mem", "Show live Untyped RAM totals"),
            ("caps", "Inspect current CNode capability slots"),
            ("net", "Show live network & gateway status"),
            ("storage", "Show live KashFS & disk info"),
            ("hw", "Show detected CPU, GPU, NIC, USB hardware"),
            ("useradd", "Create local user account"),
            ("userdel", "Delete local user account"),
            ("usermod", "Modify user groups or admin role"),
            ("passwd", "Change passphrase or --duress secret"),
            ("su", "Switch active user session"),
            ("sudo", "Run privileged command (5-min ticket)"),
            ("id", "Print current user ID & groups"),
            ("whoami", "Print active username"),
            ("uname", "Print KashOS & seL4 version"),
            ("lock", "Lock screen & zeroize session keys"),
            ("wipe", "Emergency crypto-erase"),
            ("clear", "Clear terminal output"),
        ];
        if let Some(cn) = self.root.children.iter_mut().find(|c| c.name == "CLI Applications") {
            cn.children = builtins
                .iter()
                .map(|(nm, desc)| Node::new_file(nm, FileKind::Exec, alloc::format!("{}: {}\n", nm, desc).into_bytes()))
                .collect();
        }
        self.rev = self.rev.wrapping_add(1);
    }
}

/// Returns `true` for read-only kernel/system roots that cannot be deleted or mutated from Files.
pub fn is_protected_dir(path: &[String]) -> bool {
    matches!(
        path.first().map(|s| s.as_str()),
        Some("System" | "Drivers" | "Applications" | "CLI Applications")
    )
}

// ─────────────────────────── All Files gate ───────────────────────────

/// Minutes of inactivity before the gate shuts again (index into this, see `Access::idle_opt`).
pub const IDLE_MINUTES: [i64; 4] = [2, 5, 15, 60];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccessEvent {
    /// The user entered a passphrase and asked the kernel to verify it (only when `kernel_verify` is on).
    AuthRequest { login: String, passphrase: String },
    /// The gate opened. The kernel should expose the full namespace to this session.
    Unlocked,
    /// The gate shut (manual, idle timeout, screen lock, sign-out). The kernel must withdraw the namespace.
    Locked,
    /// Wrong passphrase (consecutive failures since the last success).
    Denied(u32),
    /// The duress passphrase was typed: unlock the decoy tree instead.
    Duress,
}

#[derive(Clone, Debug)]
pub struct Access {
    pub unlocked: bool,
    /// unix seconds at which the unlock lapses if nothing touches it
    pub expires: i64,
    /// index into `IDLE_MINUTES`
    pub idle_opt: usize,
    /// ask the kernel to verify (UI waits for `Desktop::all_files_result`) instead of checking locally (demo)
    pub kernel_verify: bool,
    /// a kernel verdict is awaited
    pub pending: bool,
    pub fails: u32,
    /// unix seconds until which new attempts are refused
    pub locked_until: i64,
    /// lock again when the screen locks
    pub lock_with_screen: bool,
    pub events: Vec<AccessEvent>,
}

impl Access {
    pub fn new() -> Access { Access { unlocked: false, expires: 0, idle_opt: 1, kernel_verify: false, pending: false, fails: 0, locked_until: 0, lock_with_screen: true, events: Vec::new() } }
    pub fn idle_secs(&self) -> i64 { IDLE_MINUTES[self.idle_opt.min(IDLE_MINUTES.len() - 1)] * 60 }
    pub fn grant(&mut self, now: i64) { self.unlocked = true; self.expires = now + self.idle_secs(); self.fails = 0; self.locked_until = 0; self.pending = false; self.events.push(AccessEvent::Unlocked); }
    /// Any use of the whole-filesystem view pushes the deadline out.
    pub fn touch(&mut self, now: i64) { if self.unlocked { self.expires = now + self.idle_secs(); } }
    pub fn lock(&mut self) { if self.unlocked { self.unlocked = false; self.events.push(AccessEvent::Locked); } self.pending = false; }
    pub fn expired(&self, now: i64) -> bool { self.unlocked && now >= self.expires }
    pub fn deny(&mut self, now: i64) {
        self.fails += 1; self.pending = false;
        self.events.push(AccessEvent::Denied(self.fails));
        // 5 wrong in a row → refuse for 30 s, doubling with every further failure (capped at 10 min)
        if self.fails >= 5 { let k = (self.fails - 5).min(5); self.locked_until = now + (30i64 << k).min(600); }
    }
    pub fn lockout_left(&self, now: i64) -> i64 { (self.locked_until - now).max(0) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Vec<String> { Vfs::parts(s) }

    #[test]
    fn home_view_hides_gated_folders() {
        let fs = Vfs::demo();
        let home: Vec<String> = fs.list(&[], false).iter().map(|n| n.name.clone()).collect();
        for g in ["System", "Vault", "Users"] { assert!(!home.iter().any(|n| n == g), "{} must be gated", g); }
        for v in ["Documents", "Pictures", "Videos", "Downloads"] { assert!(home.iter().any(|n| n == v), "{} should be visible", v); }
        let all: Vec<String> = fs.list(&[], true).iter().map(|n| n.name.clone()).collect();
        for g in ["System", "Vault", "Users"] { assert!(all.iter().any(|n| n == g)); }
        assert!(is_gated("System") && !is_gated("Documents"));
    }

    #[test]
    fn paths_resolve_and_missing_ones_do_not() {
        let fs = Vfs::demo();
        assert!(fs.exists(&p("Documents/Reports/VAPT-mediaxis.pdf")));
        assert!(!fs.exists(&p("Documents/nope")));
        assert_eq!(fs.node(&p("Pictures")).children.len(), 5);
        assert_eq!(Vfs::parts("/a//b/"), alloc::vec![String::from("a"), String::from("b")]);
    }

    #[test]
    fn set_root_bumps_rev() {
        let mut fs = Vfs::demo(); let r = fs.rev;
        fs.set_root(Node::new_folder("x"));
        assert_ne!(fs.rev, r); assert!(fs.list(&[], true).is_empty());
    }

    #[test]
    fn gate_grants_expires_and_locks_with_events() {
        let mut a = Access::new();
        assert!(!a.unlocked && !a.expired(1000));
        a.grant(1000);
        assert!(a.unlocked && a.expires == 1000 + 5 * 60);
        assert!(!a.expired(1000 + 299)); assert!(a.expired(1000 + 300));
        a.touch(1200); assert_eq!(a.expires, 1200 + 300);
        a.lock(); assert!(!a.unlocked);
        a.lock(); // second lock is silent
        assert_eq!(a.events, alloc::vec![AccessEvent::Unlocked, AccessEvent::Locked]);
        a.touch(5000); assert!(!a.unlocked, "touch never opens the gate");
    }

    #[test]
    fn five_failures_lock_out_with_growing_delay() {
        let mut a = Access::new();
        for i in 0..4 { a.deny(100 + i); assert_eq!(a.lockout_left(100 + i), 0); }
        a.deny(104); assert_eq!(a.lockout_left(104), 30);
        a.deny(105); assert_eq!(a.lockout_left(105), 60);
        for _ in 0..10 { a.deny(200); }
        assert_eq!(a.lockout_left(200), 600, "capped at 10 minutes");
        a.grant(900); assert_eq!(a.fails, 0); assert_eq!(a.lockout_left(900), 0);
    }

    #[test]
    fn idle_options_are_minutes() {
        let mut a = Access::new();
        a.idle_opt = 0; assert_eq!(a.idle_secs(), 120);
        a.idle_opt = 3; assert_eq!(a.idle_secs(), 3600);
        a.idle_opt = 99; assert_eq!(a.idle_secs(), 3600, "out-of-range index is clamped");
    }

    #[test]
    fn real_crud_copy_cut_move_rename_delete_and_live_sync() {
        let mut fs = Vfs::demo();
        let docs = p("Documents");
        let desk = p("Desktop");
        fs.mkdir(&docs, "Projects").unwrap();
        fs.write_file(&p("Documents/Projects"), "notes.txt", b"hello kashos".to_vec()).unwrap();
        let dup = fs.copy_entry(&p("Documents/Projects"), "notes.txt", &p("Documents/Projects")).unwrap();
        assert_eq!(dup, "notes.txt copy");
        assert_eq!(fs.read_file(&p("Documents/Projects"), &dup), Some(b"hello kashos".as_slice()));
        fs.rename_entry(&p("Documents/Projects"), &dup, "renamed.txt").unwrap();
        assert!(fs.exists(&p("Documents/Projects/renamed.txt")));
        let moved = fs.move_entry(&p("Documents/Projects"), "renamed.txt", &desk).unwrap();
        assert_eq!(moved, "renamed.txt");
        assert!(!fs.exists(&p("Documents/Projects/renamed.txt")));
        assert_eq!(fs.read_file(&desk, "renamed.txt"), Some(b"hello kashos".as_slice()));
        assert!(fs.remove(&p("System"), "phantom-kernel").is_err());
        assert!(fs.copy_entry(&desk, "renamed.txt", &p("Drivers")).is_err());
        assert!(fs.move_entry(&docs, "Projects", &p("Documents/Projects")).is_err());
        fs.remove(&desk, "renamed.txt").unwrap();
        assert!(!fs.exists(&p("Desktop/renamed.txt")));
        let pds = alloc::vec![crate::backend::PdInfo {
            pid: 3, name: String::from("storage-pd"), tier: 1, state: String::from("ACTIVE"), mem_quota_kib: 4096, caps: 12,
        }];
        fs.sync_live_system(&pds, None, None);
        assert!(fs.exists(&p("Drivers/storage-pd")));
        assert!(fs.exists(&p("CLI Applications/ls")));
        assert!(fs.exists(&p("CLI Applications/useradd")));
    }
}
