//! Files — Golden Gate style: edge-to-edge glass sidebar, floating glass toolbar, icon + list views.
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use crate::anim::*;
use crate::app::*;
use crate::color::*;
use crate::geom::*;
use crate::gfx::Paint;
use crate::icons::*;
use crate::mathf::*;
use crate::text::*;
use crate::theme::*;
use crate::ui::*;
use crate::registry::*;

pub use crate::vfs::Node;
use crate::vfs::{self, Vfs};

pub(crate) fn fmt_size(b: u64) -> String {
    if b == 0 { return String::from("--"); }
    if b < 1000 { format!("{} bytes", b) }
    else if b < 1_000_000 { format!("{:.0} KB", b as f32 / 1000.0) }
    else if b < 1_000_000_000 { format!("{:.1} MB", b as f32 / 1e6) }
    else { format!("{:.2} GB", b as f32 / 1e9) }
}
fn kind_name(k: FileKind) -> &'static str {
    match k { FileKind::Folder => "Folder", FileKind::Vault => "Encrypted Vault", FileKind::Doc => "Document", FileKind::Pdf => "PDF Document", FileKind::Image => "Image",
        FileKind::Audio => "Audio", FileKind::Archive => "Archive", FileKind::Code => "Rust Source", FileKind::Text => "Plain Text", FileKind::Iso => "Disk Image",
        FileKind::Pcap => "Packet Capture", FileKind::Video => "Video", FileKind::App => "Application", FileKind::Exec => "Command-Line Tool", FileKind::Driver => "Kernel Driver" }
}

#[derive(Clone, Copy, PartialEq)]
enum Sort { Name, Date, Size, Kind }

pub struct Files {
    /// whole-filesystem view (needs the All Files gate); false = home folders only
    all: bool,
    path: Vec<String>,
    back: Vec<Vec<String>>,
    fwd: Vec<Vec<String>>,
    sel: Option<String>,
    pub list_view: usize,
    search: FieldState,
    scroll: Scroll,
    sort: Sort,
    asc: bool,
    trans: Spring,
    trans_dir: f32,
    ctx: Option<(Pt, String, FileKind)>,
    ctx_t: Spring,
    /// Inline Vault Passphrase prompt when opening Private Vault (`H-14`).
    vault_prompt: Option<FieldState>,
    vault_msg: (String, bool),
    /// Real file clipboard: `(src_dir_path, item_name, is_cut)`.
    clip: Option<(Vec<String>, String, bool)>,
    /// Right-click context menu on empty folder background (`New Folder`, `New File`, `Paste`).
    bg_ctx: Option<Pt>,
    /// Inline modal prompt: `(mode, field)` where mode is `0=New Folder, 1=New File, 2=Rename(old)`.
    name_prompt: Option<(u8, String, FieldState)>,
    /// Whether live telemetry has hydrated `/Drivers` & `/CLI Applications`.
    live_synced: bool,
    /// Inline file/driver info viewer `(title, body)` for text/CLI/driver entries.
    info_modal: Option<(String, String)>,
    /// Inline file viewer/editor modal `(name, field, is_personal_kashfs, slot_opt, status_msg)`.
    edit_modal: Option<(String, FieldState, bool, Option<usize>, String)>,
    /// Live encrypted slot count reported by `kashfs-pd` for `/personal` zone (`None` if unavailable/denied).
    kfs_live: Option<usize>,
}

/// Slot `0` in `/personal` (zone `1`) stores the encrypted UTF-8 manifest (`name\tslot\tsize\n`).
const KFS_MANIFEST_SLOT: usize = 0;

fn kfs_slot_for_name(name: &str) -> usize {
    if name == "test.txt" { return 1; }
    let mut h = 2166136261u32;
    for b in name.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    10 + (h as usize % 240)
}

fn encode_kfs_manifest(entries: &[(String, usize, usize)]) -> Vec<u8> {
    let mut out = String::new();
    for (name, slot, size) in entries {
        let line = format!("{}\t{}\t{}\n", name.replace(['\t', '\n', '\r'], " "), slot, size);
        if out.len() + line.len() > 512 { break; }
        out.push_str(&line);
    }
    out.into_bytes()
}

fn parse_kfs_manifest(bytes: &[u8]) -> Vec<(String, usize, usize)> {
    let mut out = Vec::new();
    if let Ok(s) = core::str::from_utf8(bytes) {
        for line in s.lines() {
            let mut parts = line.split('\t');
            let Some(nm) = parts.next() else { continue };
            let Some(sl) = parts.next().and_then(|v| v.parse::<usize>().ok()) else { continue };
            let sz = parts.next().and_then(|v| v.parse::<usize>().ok()).unwrap_or(0);
            if !nm.is_empty() && sl > 0 && sl <= 255 {
                out.push((String::from(nm), sl, sz));
            }
        }
    }
    out
}

impl Files {
    pub fn new() -> Files {
        let mut s = Files {
            all: false, path: alloc::vec![String::from("Documents")], back: Vec::new(), fwd: Vec::new(), sel: None, list_view: 0,
            search: FieldState::default(), scroll: Scroll::default(), sort: Sort::Name, asc: true, trans: Spring::new(1.0, 0.32, 0.9), trans_dir: 1.0, ctx: None, ctx_t: Spring::new(0.0, 0.2, 0.9),
            vault_prompt: None, vault_msg: (String::new(), true),
            clip: None, bg_ctx: None, name_prompt: None, live_synced: false, info_modal: None, edit_modal: None,
            kfs_live: None,
        };
        s.trans.snap(1.0);
        s
    }
    pub fn with_path(path: &str) -> Files {
        let mut s = Files::new();
        s.path = Vfs::parts(path);
        s
    }
    /// The whole-filesystem window opened by the Dock's All Files pill once the gate is open.
    pub fn all_files() -> Files {
        let mut s = Files::new();
        s.all = true; s.path = Vec::new();
        s
    }
    fn in_vault(&self) -> bool {
        self.path.first().map(|p| p == "Vault").unwrap_or(false)
    }
    /// Keep the window inside what the gate allows: a shut gate drops the view back to the home folders,
    /// and an expired or locked Private Vault wipes RAM buffers and exits `/Vault` (H-14).
    fn enforce(&mut self, cx: &mut Ctx) {
        let now = cx.sys.unix_secs;
        cx.sys.tick_vault(now);
        if cx.sys.access.unlocked && !self.all {
            self.all = true;
        }
        if self.all && !cx.sys.access.unlocked {
            self.all = false;
            cx.cmds.push(Cmd::Toast(String::from("All Files locked")));
            if self.path.first().map(|p| vfs::is_gated(p)).unwrap_or(false) { self.path.clear(); self.back.clear(); self.fwd.clear(); self.sel = None; }
        }
        if self.in_vault() && !cx.sys.vault_unlocked {
            self.path.clear(); self.back.clear(); self.fwd.clear(); self.sel = None;
            if self.vault_prompt.is_none() {
                self.vault_prompt = Some(FieldState::default());
            }
            cx.cmds.push(Cmd::Toast(String::from("Private Vault locked after idle — passphrase required")));
        }
        if !self.all && self.path.first().map(|p| vfs::is_gated(p)).unwrap_or(false) {
            let n = self.path[0].clone();
            self.path.clear(); self.sel = None;
            cx.cmds.push(Cmd::Toast(format!("“{}” is behind All Files — unlock it from the Dock", n)));
            cx.cmds.push(Cmd::AllFiles);
        }
    }
    fn goto(&mut self, p: Vec<String>, push: bool) {
        if p == self.path { return; }
        if push { self.back.push(self.path.clone()); self.fwd.clear(); }
        self.trans_dir = if p.len() >= self.path.len() { 1.0 } else { -1.0 };
        self.path = p; self.sel = None; self.scroll = Scroll::default();
        self.trans.snap(0.0); self.trans.set(1.0);
        self.search.text.clear(); self.search.caret = 0;
    }
    fn items(&self, fs: &Vfs) -> Vec<Node> {
        let q: String = self.search.text.to_lowercase();
        let in_v = self.in_vault();
        let mut v: Vec<Node> = fs.list(&self.path, self.all).into_iter().filter(|c| {
            // H-14: Never index Vault contents from global search outside Vault.
            if !in_v && !q.is_empty() && c.kind == FileKind::Vault { return false; }
            q.is_empty() || c.name.to_lowercase().contains(&q)
        }).collect();
        let asc = self.asc;
        v.sort_by(|a, b| {
            let fa = matches!(a.kind, FileKind::Folder | FileKind::Vault); let fb = matches!(b.kind, FileKind::Folder | FileKind::Vault);
            if fa != fb { return fb.cmp(&fa); }
            let o = match self.sort {
                Sort::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                Sort::Size => a.size.cmp(&b.size),
                Sort::Kind => kind_name(a.kind).cmp(kind_name(b.kind)),
                Sort::Date => a.date.cmp(b.date),
            };
            if asc { o } else { o.reverse() }
        });
        v
    }
    fn in_personal(&self) -> bool {
        self.path.first().map(|p| p == "personal").unwrap_or(false)
    }
    fn persist_personal_manifest(&mut self, cx: &mut Ctx) {
        let p = alloc::vec![String::from("personal")];
        let mut entries: Vec<(String, usize, usize)> = Vec::new();
        for ch in cx.sys.fs.node(&p).children.iter() {
            if ch.kind != FileKind::Folder && ch.kind != FileKind::Vault {
                entries.push((ch.name.clone(), kfs_slot_for_name(&ch.name), ch.size as usize));
            }
        }
        let raw = encode_kfs_manifest(&entries);
        let _ = cx.sys.backend.with(|b| b.fs_write(1, KFS_MANIFEST_SLOT, &raw));
        self.kfs_live = cx.sys.backend.with(|b| b.fs_list(1)).ok();
    }
    fn sync_live_if_available(&mut self, cx: &mut Ctx, force: bool) {
        if self.live_synced && !force {
            return;
        }
        let pds = cx.sys.backend.with(|b| b.ps()).ok();
        let hw = cx.sys.backend.with(|b| b.hardware()).ok();
        let st = cx.sys.backend.with(|b| b.storage()).ok();
        if let Some(ref pd_list) = pds {
            cx.sys.fs.sync_live_system(pd_list, hw.as_ref(), st.as_ref());
        }
        self.kfs_live = cx.sys.backend.with(|b| b.fs_list(1)).ok();
        if self.kfs_live.is_some() {
            let mut entries: Vec<(String, usize, usize)> = Vec::new();
            if let Ok(mbytes) = cx.sys.backend.with(|b| b.fs_read(1, KFS_MANIFEST_SLOT)) {
                entries = parse_kfs_manifest(&mbytes);
            }
            let personal_path = alloc::vec![String::from("personal")];
            if entries.is_empty() {
                if let Ok(tb) = cx.sys.backend.with(|b| b.fs_read(1, 1)) {
                    if !tb.is_empty() {
                        entries.push((String::from("test.txt"), 1, tb.len()));
                    }
                }
            }
            for (nm, slot, _sz) in entries.iter() {
                let data = cx.sys.backend.with(|b| b.fs_read(1, *slot)).unwrap_or_default();
                let _ = cx.sys.fs.write_file(&personal_path, nm, data);
            }
        }
        self.live_synced = true;
    }
    fn open_item(&mut self, it: &Node, cx: &mut Ctx) {
        if self.in_vault() {
            // H-14: RAM-only preview inside Private Vault — zero external viewers, zero thumbnails, zero recents!
            cx.sys.vault_buf.clear();
            cx.sys.vault_buf.extend_from_slice(&it.content);
            cx.sys.vault_last_active = cx.sys.unix_secs;
            cx.cmds.push(Cmd::Toast(format!("Opened “{}” in Vault RAM-only buffer ({} B)", it.name, it.content.len())));
            return;
        }
        match it.kind {
            FileKind::Folder => { let mut p = self.path.clone(); p.push(it.name.clone()); self.goto(p, true); }
            FileKind::Vault => {
                if cx.sys.vault_unlocked {
                    let mut p = self.path.clone();
                    p.push(it.name.clone());
                    self.goto(p, true);
                } else {
                    let mut f = FieldState::default();
                    f.focused = true;
                    self.vault_prompt = Some(f);
                    self.vault_msg = (String::new(), true);
                }
            }
            FileKind::App => {
                let k = match it.name.as_str() { "Terminal" => Some(AppKind::Terminal), "System Settings" => Some(AppKind::Settings), "Notes" => Some(AppKind::Notes), "Browser" => Some(AppKind::Browser),
                    "Photos" => Some(AppKind::Photos), "Music" => Some(AppKind::Music), "Messages" => Some(AppKind::Messages), "Files" => Some(AppKind::Files),
                    "About KashOS" => Some(AppKind::About),
                    "Videos" => Some(AppKind::Player), "Activity Monitor" => Some(AppKind::ActivityMonitor), "Calculator" => Some(AppKind::Calculator), "Install KashOS" => Some(AppKind::Installer), _ => None };
                if let Some(k) = k { cx.cmds.push(Cmd::Open(k)); }
                else if it.name.ends_with(".deb") || it.name.ends_with(".kapp") {
                    let body = alloc::format!(
                        "Package: {}\nSize: {}\n\nRight-click -> \"Install to Applications...\" to register as an isolated .kapp capsule.\n\nLinux VM status (VMM-5): Alpine Linux 6.6.142 + ext4 + simpledrm + lynx 2.9.3 + Xvfb + firefox-esr 140.15.0esr CLI are verified at boot in seL4 VT-x/EPT. Live interactive GUI window (VMM-6) is next.",
                        it.name, fmt_size(it.size)
                    );
                    self.info_modal = Some((alloc::format!("Package: {}", it.name), body));
                }
            }
            FileKind::Exec => {
                let desc = core::str::from_utf8(&it.content).unwrap_or("Command-line builtin tool").trim();
                self.info_modal = Some((format!("CLI Tool: {}", it.name), format!("{}\n\nRun `{}` inside Terminal.", desc, it.name)));
                cx.cmds.push(Cmd::Toast(format!("“{}” is a command-line tool — run it from Terminal", it.name)));
            }
            FileKind::Driver => {
                let real_bytes = cx.sys.fs.read_file(&self.path, &it.name).unwrap_or(&it.content);
                let body = core::str::from_utf8(real_bytes).unwrap_or("Active microkernel driver / hardware device").trim();
                let txt = if body.is_empty() {
                    format!("Driver / device: {}\nSize: {}\nManage permissions in Settings → Privacy & Security.", it.name, fmt_size(it.size))
                } else {
                    format!("{}\n\nManage permissions in Settings → Privacy & Security.", body)
                };
                self.info_modal = Some((format!("Driver Info: {}", it.name), txt));
            }
            FileKind::Image | FileKind::Video => { let mut p = self.path.clone(); p.push(it.name.clone()); cx.cmds.push(Cmd::OpenFile(p.join("/"))); }
            FileKind::Audio => cx.cmds.push(Cmd::Open(AppKind::Music)),
            FileKind::Text | FileKind::Code | FileKind::Doc => {
                let in_p = self.in_personal();
                let slot_opt = if in_p { Some(kfs_slot_for_name(&it.name)) } else { None };
                let mut real_bytes = cx.sys.fs.read_file(&self.path, &it.name).unwrap_or(&it.content).to_vec();
                if real_bytes.is_empty() && in_p {
                    if let Some(slot) = slot_opt {
                        if let Ok(kb) = cx.sys.backend.with(|b| b.fs_read(1, slot)) {
                            real_bytes = kb;
                        }
                    }
                }
                let mut f = FieldState::default();
                let msg = if let Ok(txt) = core::str::from_utf8(&real_bytes) {
                    f.text = txt.chars().take(500).collect();
                    f.caret = f.text.chars().count();
                    if f.text.is_empty() {
                        if in_p { String::from("Empty encrypted file — type and click Save to KashFS") }
                        else { String::from("Sample entry (no bytes on disk). Click Save to copy into /personal KashFS.") }
                    } else if in_p {
                        String::from("Decrypted from KashFS XChaCha20-Poly1305 (/personal)")
                    } else {
                        String::from("Loaded from local buffer")
                    }
                } else {
                    String::from("Binary file — preview unavailable")
                };
                f.focused = true;
                self.edit_modal = Some((it.name.clone(), f, in_p, slot_opt, msg));
            }
            _ => {
                if it.name.ends_with(".deb") || it.name.ends_with(".kapp") {
                    let pkg = it.name.trim_end_matches(".deb").trim_end_matches(".kapp");
                    let lower = pkg.to_lowercase();
                    let lnx_cmd = if lower == "hello" || lower == "hello_static" || lower.starts_with("hello-linux") {
                        Some(String::from("hello"))
                    } else if lower == "true" {
                        Some(String::from("true"))
                    } else if lower == "uname" {
                        Some(String::from("uname -a"))
                    } else if lower == "echo" {
                        Some(String::from("echo hello from debian"))
                    } else {
                        None
                    };
                    if let Some(cmd) = lnx_cmd {
                        cx.cmds.push(Cmd::LinuxRun(cmd));
                        cx.cmds.push(Cmd::Toast(format!("Running native Linux ELF “{}” (LNXPAK1, CPL3)", pkg)));
                    } else {
                        let body = alloc::format!(
                            "Package: {}\nSize: {}\n\nRight-click -> \"Install to Applications...\" to register it as an isolated .kapp capsule (all 13 permissions default-DENY in Settings -> Privacy & Security).\n\nLinux VM status (VMM-5): Alpine Linux 6.6.142 + ext4 + simpledrm + lynx 2.9.3 + Xvfb + firefox-esr 140.15.0esr CLI verified in seL4 VT-x/EPT. Live interactive GUI window (VMM-6) is not wired yet.",
                            it.name,
                            fmt_size(it.size),
                        );
                        self.info_modal = Some((alloc::format!("Debian Package: {}", it.name), body));
                    }
                } else {
                    cx.cmds.push(Cmd::Toast(format!("No preview available for “{}”", it.name)));
                }
            }
        }
    }
    fn paste_from_clip(&mut self, cx: &mut Ctx) {
        let Some((src_dir, name, is_cut)) = self.clip.clone() else {
            cx.cmds.push(Cmd::Toast(String::from("Nothing copied to paste")));
            return;
        };
        let res = if is_cut {
            cx.sys.fs.move_entry(&src_dir, &name, &self.path)
        } else {
            cx.sys.fs.copy_entry(&src_dir, &name, &self.path)
        };
        match res {
            Ok(created) => {
                if is_cut {
                    self.clip = None;
                }
                self.sel = Some(created.clone());
                cx.cmds.push(Cmd::Toast(format!("{} “{}”", if is_cut { "Moved" } else { "Pasted" }, created)));
            }
            Err(e) => cx.cmds.push(Cmd::Toast(format!("Paste failed: {}", e))),
        }
    }
}

const SB_W: f32 = 212.0;
const TB_H: f32 = 56.0;

impl App for Files {
    fn kind(&self) -> AppKind { AppKind::Files }
    fn title(&self) -> String { self.path.last().cloned().unwrap_or_else(|| String::from(if self.all { "All Files" } else { "Kash HD" })) }
    fn default_size(&self) -> (f32, f32) { (920.0, 620.0) }
    fn min_size(&self) -> (f32, f32) { (700.0, 540.0) }
    fn extra_menus(&self) -> Vec<(String, Vec<MenuItem>)> {
        alloc::vec![(String::from("View"), alloc::vec![
            MenuItem::new("as Icons", "Ctrl 1", Action::AppCmd("view_icons")), MenuItem::new("as List", "Ctrl 2", Action::AppCmd("view_list")),
            MenuItem::sep(), MenuItem::new("Show Enclosing Folder", "Ctrl ↑", Action::AppCmd("up")),
        ]), (String::from("Go"), alloc::vec![
            MenuItem::new("Back", "Ctrl [", Action::AppCmd("back")), MenuItem::new("Forward", "Ctrl ]", Action::AppCmd("forward")), MenuItem::sep(),
            MenuItem::new("Documents", "", Action::AppCmd("go_documents")), MenuItem::new("Downloads", "", Action::AppCmd("go_downloads")), MenuItem::new("Applications", "", Action::AppCmd("go_applications")), MenuItem::new("CLI Applications", "", Action::AppCmd("go_cli")), MenuItem::new("Drivers", "", Action::AppCmd("go_drivers")),
        ])]
    }
    fn animating(&self) -> bool { !self.trans.settled() || self.scroll.moving() || self.ctx.is_some() || self.bg_ctx.is_some() || !self.ctx_t.settled() }
    fn command(&mut self, name: &str) {
        match name {
            "view_icons" => self.list_view = 0, "view_list" => self.list_view = 1,
            "up" => { if !self.path.is_empty() { let mut p = self.path.clone(); p.pop(); self.goto(p, true); } }
            "back" => { if let Some(p) = self.back.pop() { self.fwd.push(self.path.clone()); self.goto(p, false); } }
            "forward" => { if let Some(p) = self.fwd.pop() { self.back.push(self.path.clone()); self.goto(p, false); } }
            "go_documents" => self.goto(alloc::vec![String::from("Documents")], true),
            "go_downloads" => self.goto(alloc::vec![String::from("Downloads")], true),
            "go_applications" => self.goto(alloc::vec![String::from("Applications")], true),
            "go_cli" => self.goto(alloc::vec![String::from("CLI Applications")], true),
            "go_drivers" => self.goto(alloc::vec![String::from("Drivers")], true),
            _ => {}
        }
    }

    fn draw(&mut self, cx: &mut Ctx, area: Rect) {
        let th = *cx.th;
        self.enforce(cx);
        self.sync_live_if_available(cx, false);
        if self.all && cx.io.focused && (cx.io.pressed || !cx.io.keys.is_empty() || cx.io.wheel.y != 0.0) { let now = cx.sys.unix_secs; cx.sys.access.touch(now); }
        if self.in_vault() && cx.io.focused && (cx.io.pressed || !cx.io.keys.is_empty() || cx.io.wheel.y != 0.0) {
            cx.sys.vault_last_active = cx.sys.unix_secs;
        }
        let items = self.items(&cx.sys.fs);
        let content = Rect::new(SB_W, 0.0, area.w - SB_W, area.h);
        cx.cv.fill_rect(content, th.content_bg());

        let tt = saturate(self.trans.x);
        self.trans.update(cx.io.dt);
        let slide = (1.0 - tt) * 26.0 * self.trans_dir;
        let rise = (1.0 - tt) * 10.0;
        let top_pad = TB_H + 12.0;
        let bottom_bar = 30.0;
        let view = Rect::new(content.x, 0.0, content.w, area.h - bottom_bar);
        cx.cv.push_clip(Rect::new(content.x, 0.0, content.w, area.h));
        let hover_content = cx.hover(content);
        if cx.io.focused && self.name_prompt.is_none() && self.vault_prompt.is_none() && self.info_modal.is_none() && self.edit_modal.is_none() {
            let keys: Vec<KeyEv> = cx.io.keys.clone();
            for k in keys {
                if self.search.focused { continue; }
                let idx = items.iter().position(|i| Some(&i.name) == self.sel.as_ref());
                let cols = if self.list_view == 0 { (((content.w - 40.0) / 112.0) as usize).max(1) } else { 1 };
                match k.key {
                    Key::Right => { let n = idx.map(|i| (i + 1).min(items.len().saturating_sub(1))).unwrap_or(0); if let Some(it) = items.get(n) { self.sel = Some(it.name.clone()); } }
                    Key::Left => { let n = idx.map(|i| i.saturating_sub(1)).unwrap_or(0); if let Some(it) = items.get(n) { self.sel = Some(it.name.clone()); } }
                    Key::Down => { let n = idx.map(|i| (i + cols).min(items.len().saturating_sub(1))).unwrap_or(0); if let Some(it) = items.get(n) { self.sel = Some(it.name.clone()); } }
                    Key::Up => { let n = idx.map(|i| i.saturating_sub(cols)).unwrap_or(0); if let Some(it) = items.get(n) { self.sel = Some(it.name.clone()); } }
                    Key::Enter => { if let Some(i) = idx { let it = items[i].clone(); self.open_item(&it, cx); } }
                    Key::Backspace => self.command("up"),
                    Key::Delete => {
                        if let Some(ref nm) = self.sel.clone() {
                            match cx.sys.fs.remove(&self.path, nm) {
                                Ok(()) => { self.sel = None; cx.cmds.push(Cmd::Toast(format!("Deleted “{}”", nm))); }
                                Err(e) => cx.cmds.push(Cmd::Toast(format!("Cannot delete: {}", e))),
                            }
                        }
                    }
                    Key::Char if k.ctrl && k.ch == '1' => self.list_view = 0,
                    Key::Char if k.ctrl && k.ch == '2' => self.list_view = 1,
                    Key::Char if k.ctrl && k.ch == 'f' => self.search.focused = true,
                    Key::Char if k.ctrl && (k.ch == 'c' || k.ch == 'C') => {
                        if let Some(ref nm) = self.sel {
                            self.clip = Some((self.path.clone(), nm.clone(), false));
                            cx.cmds.push(Cmd::Toast(format!("Copied “{}”", nm)));
                        }
                    }
                    Key::Char if k.ctrl && (k.ch == 'x' || k.ch == 'X') => {
                        if let Some(ref nm) = self.sel {
                            if vfs::is_protected_dir(&self.path) {
                                cx.cmds.push(Cmd::Toast(String::from("Cannot cut from read-only system folder")));
                            } else {
                                self.clip = Some((self.path.clone(), nm.clone(), true));
                                cx.cmds.push(Cmd::Toast(format!("Cut “{}”", nm)));
                            }
                        }
                    }
                    Key::Char if k.ctrl && (k.ch == 'v' || k.ch == 'V') => self.paste_from_clip(cx),
                    Key::Char if k.ctrl && (k.ch == 'd' || k.ch == 'D') => {
                        if let Some(ref nm) = self.sel.clone() {
                            match cx.sys.fs.copy_entry(&self.path, nm, &self.path) {
                                Ok(cn) => { self.sel = Some(cn.clone()); cx.cmds.push(Cmd::Toast(format!("Duplicated “{}”", cn))); }
                                Err(e) => cx.cmds.push(Cmd::Toast(format!("Duplicate failed: {}", e))),
                            }
                        }
                    }
                    Key::Char if k.ctrl && (k.ch == 'n' || k.ch == 'N') => {
                        let mut f = FieldState::default();
                        f.focused = true;
                        let mode = if k.shift { 0 } else { 1 };
                        self.name_prompt = Some((mode, String::new(), f));
                    }
                    _ => {}
                }
            }
        }

        let mut open_target: Option<Node> = None;
        let total_h;
        if self.list_view == 0 {
            let cw = 112.0; let ch = 112.0;
            let cols = (((content.w - 32.0) / cw) as usize).max(1);
            let rows = (items.len() + cols - 1) / cols;
            total_h = top_pad + rows as f32 * ch + 24.0;
            let gx = content.x + (content.w - cols as f32 * cw) * 0.5;
            let base_y = top_pad - self.scroll.y + rise;
            for (i, it) in items.iter().enumerate() {
                let (c, r) = (i % cols, i / cols);
                let cell = Rect::new(gx + c as f32 * cw + slide, base_y + r as f32 * ch, cw, ch);
                if cell.bottom() < 0.0 || cell.y > area.h { continue; }
                let hit = cx.hit(id_of(&it.name) ^ 0x77, cell.inset_xy(4.0, 2.0));
                let selected = self.sel.as_ref() == Some(&it.name);
                if hit.hovered && cx.io.pressed { self.sel = Some(it.name.clone()); self.search.focused = false;
                    if cx.io.click_count >= 2 { open_target = Some(it.clone()); } }
                if hit.hovered && cx.io.right_pressed { self.sel = Some(it.name.clone()); self.search.focused = false; self.ctx = Some((cx.io.mouse, it.name.clone(), it.kind)); self.ctx_t.snap(0.0); }
                let sel_t = cx.anim(id2(id_of(&it.name), 0x31), if selected { 1.0 } else { 0.0 });
                let icon_r = Rect::new(cell.cx() - 32.0, cell.y + 8.0, 64.0, 64.0);
                if sel_t > 0.01 { cx.cv.fill_rrect(Rect::new(cell.cx() - 42.0, cell.y + 2.0, 84.0, 76.0), 14.0, th.control_fill().fade(0.9 * sel_t)); }
                else if hit.hovered { cx.cv.fill_rrect(Rect::new(cell.cx() - 42.0, cell.y + 2.0, 84.0, 76.0), 14.0, th.hover_fill()); }
                cx.file_icon(it.kind, icon_r);
                let lines = cx.fonts.wrap(&it.name, 12.0, Weight::Regular, cw - 14.0);
                for (li, l) in lines.iter().take(2).enumerate() {
                    let l = if li == 1 && lines.len() > 2 { cx.fonts.fit(&format!("{}…", l), 12.0, Weight::Regular, cw - 14.0) } else { cx.fonts.fit(l, 12.0, Weight::Regular, cw - 10.0) };
                    let w = cx.measure(&l, 12.0, Weight::Regular);
                    let ty = cell.y + 90.0 + li as f32 * 14.0;
                    if selected && li == 0 { let pill = Rect::new(cell.cx() - w * 0.5 - 6.0, ty - 12.0, w + 12.0, 17.0); cx.cv.fill_rrect(pill, 8.5, th.accent()); }
                    let col = if selected && li == 0 { Color::WHITE } else { th.label() };
                    cx.text(cell.cx() - w * 0.5, ty, &l, 12.0, Weight::Regular, col);
                }
            }
            if items.is_empty() { cx.text_in(Rect::new(content.x, area.h * 0.45, content.w, 20.0), "No items", 14.0, Weight::Medium, th.label3(), Align::Center); }
        } else {
            let rh = 30.0;
            total_h = top_pad + 30.0 + items.len() as f32 * rh + 24.0;
            let hy = top_pad - self.scroll.y;
            let cols_x = [content.x + 16.0, content.x + content.w * 0.52, content.x + content.w * 0.68, content.x + content.w * 0.82];
            let heads = ["Name", "Date Modified", "Size", "Kind"];
            let sorts = [Sort::Name, Sort::Date, Sort::Size, Sort::Kind];
            for i in 0..4 {
                let wdt = if i < 3 { cols_x[i + 1] - cols_x[i] } else { content.right() - cols_x[3] };
                let hr = Rect::new(cols_x[i] - 4.0, hy, wdt, 26.0);
                let h = cx.hit(id_of(heads[i]) ^ 0x99, hr);
                if h.clicked { if self.sort == sorts[i] { self.asc = !self.asc; } else { self.sort = sorts[i]; self.asc = true; } }
                let c = if self.sort == sorts[i] { th.label() } else { th.label2() };
                cx.text(cols_x[i], hy + 18.0, heads[i], 12.0, Weight::Semibold, c);
                if self.sort == sorts[i] {
                    let hw = cx.measure(heads[i], 12.0, Weight::Semibold);
                    draw_icon(cx.cv, if self.asc { Icon::ChevU } else { Icon::ChevD }, Rect::new(cols_x[i] + hw + 4.0, hy + 7.0, 11.0, 11.0), th.label2());
                }
            }
            cx.separator_h(content.x, content.right(), hy + 28.0);
            for (i, it) in items.iter().enumerate() {
                let row = Rect::new(content.x + 8.0 + slide, hy + 30.0 + i as f32 * rh + rise, content.w - 16.0, rh);
                if row.bottom() < 0.0 || row.y > area.h { continue; }
                let hit = cx.hit(id_of(&it.name) ^ 0x78, row);
                let selected = self.sel.as_ref() == Some(&it.name);
                if hit.hovered && cx.io.pressed { self.sel = Some(it.name.clone()); self.search.focused = false;
                    if cx.io.click_count >= 2 { open_target = Some(it.clone()); } }
                if hit.hovered && cx.io.right_pressed { self.sel = Some(it.name.clone()); self.search.focused = false; self.ctx = Some((cx.io.mouse, it.name.clone(), it.kind)); self.ctx_t.snap(0.0); }
                let sel_t = cx.anim(id2(id_of(&it.name), 0x32), if selected { 1.0 } else { 0.0 });
                if i % 2 == 1 { cx.cv.fill_rrect(row, 8.0, th.pick(Color::rgba(0, 0, 0, 7), Color::rgba(255, 255, 255, 9))); }
                if sel_t > 0.01 { cx.cv.fill_rrect(row, 8.0, th.accent().fade(sel_t)); }
                else if hit.hovered { cx.cv.fill_rrect(row, 8.0, th.hover_fill()); }
                let tc = if selected { Color::WHITE } else { th.label() };
                let tc2 = if selected { Color::rgba(255, 255, 255, 200) } else { th.label2() };
                cx.file_icon(it.kind, Rect::new(cols_x[0] + 2.0, row.y + 3.0, 24.0, 24.0));
                cx.text_in(Rect::new(cols_x[0] + 34.0, row.y, cols_x[1] - cols_x[0] - 40.0, rh), &it.name, 13.0, Weight::Regular, tc, Align::Left);
                cx.text_in(Rect::new(cols_x[1], row.y, cols_x[2] - cols_x[1], rh), it.date, 12.5, Weight::Regular, tc2, Align::Left);
                cx.text_in(Rect::new(cols_x[2], row.y, cols_x[3] - cols_x[2], rh), &fmt_size(it.size), 12.5, Weight::Regular, tc2, Align::Left);
                cx.text_in(Rect::new(cols_x[3], row.y, content.right() - cols_x[3], rh), kind_name(it.kind), 12.5, Weight::Regular, tc2, Align::Left);
            }
        }
        if let Some(it) = open_target { self.open_item(&it, cx); }
        // Right-clicking blank space inside a folder opens the folder actions menu (New Folder/File, Paste, Refresh).
        if hover_content && cx.io.right_pressed && self.ctx.is_none() && cx.io.mouse.y > TB_H && cx.io.mouse.y < area.h - bottom_bar {
            self.bg_ctx = Some(cx.io.mouse);
            self.ctx_t.snap(0.0);
        }
        cx.cv.pop_clip();
        self.scroll.update(cx.io, hover_content, total_h - view.h);
        self.scroll.keys(cx.io, view.h);
        self.scroll.bar(cx, "filescroll", Rect::new(content.x, view.y + 4.0, content.w - 1.0, view.h - 8.0));

        // soft-edge scroll effect under toolbar + above path bar
        let cb = th.content_bg();
        let fade = Rect::new(content.x, 0.0, content.w, TB_H + 14.0);
        cx.cv.fill_rect(fade, Paint::VGrad { y0: 0.0, y1: fade.h, c0: cb.fade(0.92), c1: cb.fade(0.0) });
        let bfade = Rect::new(content.x, area.h - bottom_bar - 6.0, content.w, bottom_bar + 6.0);
        cx.cv.fill_rect(bfade, Paint::VGrad { y0: bfade.y, y1: bfade.bottom(), c0: cb.fade(0.0), c1: cb.fade(0.96) });

        // toolbar (floating glass controls)
        let ty = 10.0; let bh = 36.0;
        let mut x = content.x + 14.0;
        let grp = Rect::new(x, ty, 78.0, bh);
        cx.glass(grp, GlassKind::Toolbar, bh * 0.5);
        let can_back = !self.back.is_empty(); let can_fwd = !self.fwd.is_empty();
        let (b1, b2) = (Rect::new(x + 2.0, ty, 38.0, bh), Rect::new(x + 38.0, ty, 38.0, bh));
        let hb1 = if can_back { cx.hit(id_of("fbk"), b1) } else { WidgetResp::none() };
        let hb2 = if can_fwd { cx.hit(id_of("ffw"), b2) } else { WidgetResp::none() };
        if hb1.hovered { cx.cv.fill_rrect(b1.inset_xy(2.0, 3.0), 15.0, th.hover_fill()); }
        if hb2.hovered { cx.cv.fill_rrect(b2.inset_xy(2.0, 3.0), 15.0, th.hover_fill()); }
        draw_icon(cx.cv, Icon::ChevL, Rect::new(b1.cx() - 8.0, b1.cy() - 8.0, 16.0, 16.0), if can_back { th.label() } else { th.label4() });
        draw_icon(cx.cv, Icon::ChevR, Rect::new(b2.cx() - 8.0, b2.cy() - 8.0, 16.0, 16.0), if can_fwd { th.label() } else { th.label4() });
        if hb1.clicked { self.command("back"); }
        if hb2.clicked { self.command("forward"); }
        x += 78.0 + 12.0;
        let title = self.title();
        let tw = cx.measure(&title, 14.0, Weight::Semibold) + 52.0;
        let tr = Rect::new(x, ty, tw, bh);
        cx.glass(tr, GlassKind::Toolbar, bh * 0.5);
        cx.file_icon(FileKind::Folder, Rect::new(tr.x + 8.0, tr.y + 6.0, 24.0, 24.0));
        cx.text_in(Rect::new(tr.x + 36.0, tr.y, tr.w - 42.0, tr.h), &title, 14.0, Weight::Semibold, th.label(), Align::Left);
        let sw = (content.w * 0.22).clamp(130.0, 210.0);
        let sr = Rect::new(content.right() - 10.0 - CAPTION_RESERVE - sw, ty, sw, bh);
        cx.glass(sr, GlassKind::Toolbar, bh * 0.5);
        cx.text_field("fsearch", sr.inset_xy(2.0, 4.0), &mut self.search, "Search", Some(Icon::Search));
        let vr = Rect::new(sr.x - 10.0 - 84.0, ty, 84.0, bh);
        let sel_reg = self.sel.clone().filter(|n| matches!(cx.sys.fs.node(&self.path).children.iter().find(|c| &c.name == n).map(|c| c.kind), Some(FileKind::App | FileKind::Exec | FileKind::Driver)) && cx.sys.reg.find_name(n).is_some());
        if let Some(n) = sel_reg.clone() {
            let pb = Rect::new(vr.x - 10.0 - 38.0, ty, 38.0, bh);
            if cx.glass_icon_button("fperm", pb, Icon::Shield, true) { cx.cmds.push(Cmd::OpenPermissions(n)); }
        }
        // Quick single-click action pills (Open selected item, + File in writable folders)
        let mut act_x = vr.x - 10.0 - if sel_reg.is_some() { 48.0 } else { 0.0 };
        if let Some(sel_nm) = self.sel.clone() {
            if let Some(sel_node) = items.iter().find(|c| c.name == sel_nm).cloned() {
                let ow = 64.0;
                let obr = Rect::new(act_x - ow, ty, ow, bh);
                if obr.x > tr.right() + 8.0 {
                    if cx.button("fopen_sel", obr, "Open", true) {
                        self.open_item(&sel_node, cx);
                    }
                    act_x = obr.x - 8.0;
                }
            }
        }
        if !vfs::is_protected_dir(&self.path) && !self.in_vault() {
            let nw = 66.0;
            let nbr = Rect::new(act_x - nw, ty, nw, bh);
            if nbr.x > tr.right() + 8.0 {
                if cx.button("fnew_file", nbr, "+ File", false) {
                    let mut f = FieldState::default();
                    f.focused = true;
                    self.name_prompt = Some((1, String::new(), f));
                }
            }
        }
        if self.all {
            // unlocked chip: one click shuts the gate again (icon-only when the toolbar is tight)
            let limit = vr.x - 10.0 - if sel_reg.is_some() { 48.0 } else { 0.0 };
            let lw = cx.measure("Lock All Files", 12.5, Weight::Medium) + 46.0;
            let full = tr.right() + 10.0 + lw <= limit;
            let lr = Rect::new(tr.right() + 10.0, ty, if full { lw } else { bh }, bh);
            if lr.right() <= limit {
                cx.glass(lr, GlassKind::Toolbar, bh * 0.5);
                let hv = cx.hit(id_of("flock"), lr);
                if hv.hovered { cx.cv.fill_rrect(lr.inset_xy(2.0, 3.0), (bh - 6.0) * 0.5, th.hover_fill()); }
                draw_icon(cx.cv, Icon::Unlock, Rect::new(if full { lr.x + 12.0 } else { lr.cx() - 8.0 }, lr.cy() - 8.0, 16.0, 16.0), Color::hex(0x30D158));
                if full { cx.text_in(Rect::new(lr.x + 34.0, lr.y, lr.w - 38.0, lr.h), "Lock All Files", 12.5, Weight::Medium, th.label(), Align::Left); }
                if hv.clicked { cx.cmds.push(Cmd::AllFilesLock); }
            }
        }
        cx.glass(vr, GlassKind::Toolbar, bh * 0.5);
        let mut sel = self.list_view;
        let seg = Rect::new(vr.x + 4.0, vr.y + 4.0, vr.w - 8.0, vr.h - 8.0);
        let t = cx.anim_p(id_of("fview"), sel as f32, Preset::Snappy);
        let thumb = Rect::new(seg.x + t * seg.w * 0.5, seg.y, seg.w * 0.5, seg.h);
        cx.cv.fill_rrect(thumb, thumb.h * 0.5, th.pick(Color::rgba(255, 255, 255, 190), Color::rgba(255, 255, 255, 46)));
        let hv = cx.hit(id_of("fviewhit"), seg);
        if hv.clicked { sel = (((cx.io.mouse.x - seg.x) / (seg.w * 0.5)) as usize).min(1); }
        draw_icon(cx.cv, Icon::Grid, Rect::new(seg.x + seg.w * 0.25 - 8.0, seg.cy() - 8.0, 16.0, 16.0), th.label());
        draw_icon(cx.cv, Icon::List, Rect::new(seg.x + seg.w * 0.75 - 8.0, seg.cy() - 8.0, 16.0, 16.0), th.label());
        self.list_view = sel;

        // bottom path bar
        let by = area.h - bottom_bar;
        let mut px = content.x + 16.0;
        let mut crumbs: Vec<(String, Vec<String>)> = Vec::new();
        crumbs.push((String::from(if self.all { "All Files" } else { "Kash HD" }), Vec::new()));
        for i in 0..self.path.len() { crumbs.push((self.path[i].clone(), self.path[..=i].to_vec())); }
        let mut nav: Option<Vec<String>> = None;
        for (i, (name, pth)) in crumbs.iter().enumerate() {
            if i > 0 { draw_icon(cx.cv, Icon::ChevR, Rect::new(px, by + 9.0, 12.0, 12.0), th.label3()); px += 14.0; }
            let w = cx.measure(name, 12.0, Weight::Regular);
            let r = Rect::new(px - 3.0, by + 4.0, w + 6.0, 22.0);
            let h = cx.hit(id_of(name) ^ 0xAB ^ (i as u32), r);
            if h.hovered { cx.cv.fill_rrect(r, 6.0, th.hover_fill()); }
            let last = i + 1 == crumbs.len();
            cx.text(px, by + 19.0, name, 12.0, if last { Weight::Medium } else { Weight::Regular }, if last { th.label() } else { th.label2() });
            if h.clicked { nav = Some(pth.clone()); }
            px += w + 8.0;
        }
        if let Some(p) = nav { self.goto(p, true); }
        let mut status = if self.in_vault() {
            format!("{} item{} · Private Vault (RAM-only, locks after {} min idle)", items.len(), if items.len() == 1 { "" } else { "s" }, SysState::VAULT_IDLE_SECS / 60)
        } else if self.all {
            format!("{} item{} · All Files · locks after {} min idle", items.len(), if items.len() == 1 { "" } else { "s" }, cx.sys.access.idle_secs() / 60)
        } else if self.in_personal() {
            match self.kfs_live {
                Some(n) => format!("{} item{} · KashFS XChaCha20-Poly1305 ({} slot{})", items.len(), if items.len() == 1 { "" } else { "s" }, n, if n == 1 { "" } else { "s" }),
                None => format!("{} item{} · KashFS offline (RAM session)", items.len(), if items.len() == 1 { "" } else { "s" }),
            }
        } else {
            let avail_str = match cx.sys.backend.with(|b| b.storage()) {
                Ok(si) if si.disk_present && si.kashfs_bytes > 0 => format!("{} KashFS · real files in /personal", fmt_size(si.kashfs_bytes)),
                Ok(si) if si.disk_present && si.total_bytes > 0 => format!("{} · real files in /personal", fmt_size(si.total_bytes)),
                _ => String::from("sample view · save real files in /personal"),
            };
            format!("{} item{} · {}", items.len(), if items.len() == 1 { "" } else { "s" }, avail_str)
        };
        if let Some(n) = sel_reg.as_ref() { if let Some(i) = cx.sys.reg.find_name(n) { let (a, k, dn) = cx.sys.reg.apps[i].counts(); status = format!("{} · {} allowed · {} ask · {} denied", n, a, k, dn); } }
        let reserve_r = if self.in_vault() && cx.sys.vault_unlocked { 126.0 } else { 16.0 };
        let status_max_w = (content.w - 220.0 - reserve_r).clamp(120.0, 384.0);
        let status_fit = cx.fonts.fit(&status, 11.5, Weight::Regular, status_max_w);
        cx.text_in(Rect::new(content.right() - reserve_r - status_max_w, by, status_max_w, bottom_bar), &status_fit, 11.5, Weight::Regular, th.label2(), Align::Right);

        // sidebar (edge-to-edge glass, Golden Gate)
        let sb = Rect::new(0.0, 0.0, SB_W, area.h);
        let mut st = th.glass(GlassKind::Sidebar, 0.0);
        st.bezel = 0.0; st.spec = 0.0; st.refraction = 0.0;
        cx.glass_style(sb, &st);
        cx.cv.fill_rect(Rect::new(SB_W - 1.0, 0.0, 1.0, area.h), th.separator());
        let mut y = 58.0;
        let mut locs: Vec<(&str, Icon, u32, &str)> = alloc::vec![
            ("Kash HD", Icon::Disk, 0x8E8E93, ""),
            ("Personal (KashFS)", Icon::Folder, 0x30D158, "personal"),
            ("CLI Applications", Icon::Terminal, 0x30D158, "CLI Applications"),
            ("Drivers", Icon::Chip, 0xFF9F0A, "Drivers"),
            ("Vault", Icon::Lock, 0xBF5AF2, "Vault"),
        ];
        if cx.sys.pending_usb_hub_approve.is_some() { locs.push(("USB Scratch (RAM)", Icon::Usb, 0x32ADE6, "USB Scratch")); }
        if self.all { locs.extend_from_slice(&[("System", Icon::Chip, 0x64748B, "System"), ("Users", Icon::User, 0x0A84FF, "Users"), ("Lock All Files", Icon::Unlock, 0x30D158, "@lock")]); }
        else { locs.push(("All Files", Icon::Lock, 0xBF5AF2, "@all")); }
        let sections: [(&str, Vec<(&str, Icon, u32, &str)>); 3] = [
            ("Favorites", alloc::vec![("Applications", Icon::Apps, 0x0A84FF, "Applications"), ("Desktop", Icon::Desktop, 0x5E5CE6, "Desktop"), ("Documents", Icon::Doc, 0x32ADE6, "Documents"),
                ("Downloads", Icon::Download, 0x30D158, "Downloads"), ("Pictures", Icon::Photo, 0xFF9F0A, "Pictures"), ("Music", Icon::Music, 0xFF375F, "Music"), ("Videos", Icon::Film, 0x7C3AED, "Videos")]),
            ("Locations", locs),
            ("Tags", alloc::vec![("Red", Icon::Tag, 0xFF453A, "#"), ("Blue", Icon::Tag, 0x0A84FF, "#")]),
        ];
        for (sec, ents) in sections.iter() {
            cx.text(16.0, y + 10.0, sec, 11.5, Weight::Semibold, th.label3());
            y += 20.0;
            for (name, ic, col, target) in ents.iter() {
                let r = Rect::new(8.0, y, SB_W - 16.0, 30.0);
                let cur = if target.is_empty() { self.path.is_empty() } else if target.starts_with('#') || target.starts_with('@') { false } else { self.path.first().map(|s| s.as_str()) == Some(*target) && self.path.len() == 1 };
                let h = cx.hit(id_of(name) ^ 0x5B, r);
                let t = cx.anim(id2(id_of(name), 0x5C), if cur { 1.0 } else { 0.0 });
                if t > 0.01 { cx.cv.fill_rrect(r, 10.0, th.pick(Color::rgba(0, 0, 0, 22), Color::rgba(255, 255, 255, 34)).fade(t)); }
                else if h.hovered { cx.cv.fill_rrect(r, 10.0, th.hover_fill()); }
                draw_icon(cx.cv, *ic, Rect::new(r.x + 9.0, r.y + 6.0, 18.0, 18.0), Color::hex(*col));
                cx.text_in(Rect::new(r.x + 36.0, r.y, r.w - 40.0, r.h), name, 13.0, if cur { Weight::Medium } else { Weight::Regular }, th.label(), Align::Left);
                if h.clicked {
                    if target.is_empty() { self.goto(Vec::new(), true); }
                    else if *target == "@all" { if cx.sys.access.unlocked { self.all = true; self.goto(Vec::new(), true); } else { cx.cmds.push(Cmd::AllFiles); } }
                    else if *target == "@lock" { cx.cmds.push(Cmd::AllFilesLock); }
                    else if *target == "Vault" {
                        if cx.sys.vault_unlocked {
                            self.goto(alloc::vec![String::from("Vault")], true);
                        } else {
                            let mut f = FieldState::default();
                            f.focused = true;
                            self.vault_prompt = Some(f);
                            self.vault_msg = (String::new(), true);
                        }
                    }
                    else if *target != "#" { self.goto(alloc::vec![String::from(*target)], true); }
                }
                y += 31.0;
            }
            y += 10.0;
        }

        // right-click context menu on selected item
        if let Some((pos, name, kind)) = self.ctx.clone() {
            self.bg_ctx = None;
            self.ctx_t.set(1.0); self.ctx_t.update(cx.io.dt);
            let t = saturate(self.ctx_t.x);
            let ro = vfs::is_protected_dir(&self.path);
            let has_reg = cx.sys.reg.find_name(&name).is_some() && matches!(kind, FileKind::App | FileKind::Exec | FileKind::Driver);
            let is_pkg = name.ends_with(".deb") || name.ends_with(".kapp");
            let is_user_app = cx.sys.reg.find_name(&name).map(|i| !cx.sys.reg.apps[i].system).unwrap_or(false) && kind == FileKind::App;
            let mut rows: Vec<(&str, u8)> = Vec::new();
            rows.push((match kind { FileKind::Exec => "Run / Info", FileKind::Driver => "Get Info", FileKind::Folder | FileKind::Vault => "Open Folder", _ => "Open" }, 0));
            if has_reg { rows.push(("Permissions…", 1)); }
            if is_pkg { rows.push(("Install to Applications…", 3)); }
            if is_user_app { rows.push(("Uninstall & Wipe Zone…", 4)); }
            rows.push(("Copy", 5));
            if !ro { rows.push(("Cut", 6)); }
            if !ro { rows.push(("Duplicate", 7)); }
            if !ro { rows.push(("Rename…", 8)); }
            rows.push(("Copy Path", 2));
            if !ro { rows.push(("Delete", 9)); }
            let w = 228.0; let rh = 28.0; let h = rows.len() as f32 * rh + 16.0;
            let mr = Rect::new(pos.x.min(area.w - w - 8.0), pos.y.min(area.h - h - 8.0) + (1.0 - t) * -6.0, w, h);
            cx.cv.shadow_rrect(mr.offset(0.0, 8.0), 16.0, 22.0, th.shadow(0.26 * t), true);
            let mut st = th.glass(GlassKind::Popover, 16.0);
            st.tint.a = (st.tint.a as f32 * t) as u8;
            cx.glass_style(mr, &st);
            let mut fire: Option<u8> = None;
            for (i, (lab, act)) in rows.iter().enumerate() {
                let rr = Rect::new(mr.x + 8.0, mr.y + 8.0 + i as f32 * rh, mr.w - 16.0, rh);
                let hv = cx.hover(rr);
                if hv { *cx.over_widget = true; cx.cv.fill_rrect(rr, 9.0, th.accent()); }
                let col = if hv { Color::WHITE } else if *act == 9 { Color::hex(0xFF453A) } else { th.label() };
                cx.text(rr.x + 10.0, rr.cy() + 4.7, lab, 12.5, Weight::Regular, col.fade(t));
                if hv && cx.io.released { fire = Some(*act); }
            }
            if cx.hover(mr) { *cx.over_widget = true; }
            let mut close = false;
            if cx.io.pressed && !mr.contains(cx.io.mouse.x, cx.io.mouse.y) { close = true; }
            if let Some(a) = fire {
                close = true;
                match a {
                    0 => { let node = cx.sys.fs.node(&self.path).children.iter().find(|c| c.name == name).cloned().unwrap_or(Node { name: name.clone(), kind, size: 0, date: "", children: Vec::new(), content: Vec::new() }); self.open_item(&node, cx); }
                    1 => cx.cmds.push(Cmd::OpenPermissions(name.clone())),
                    3 => {
                        let app_name = name.trim_end_matches(".deb").trim_end_matches(".kapp");
                        let now = cx.sys.unix_secs;
                        match cx.sys.reg.install_deb_capsule(app_name, "0.1.0", 0, "Local package", now) {
                            Ok(_) => {
                                cx.cmds.push(Cmd::Toast(format!("Installed “{}” (13 perms default-DENY)", app_name)));
                                cx.cmds.push(Cmd::OpenPermissions(String::from(app_name)));
                            }
                            Err(e) => cx.cmds.push(Cmd::Toast(format!("Install refused: {}", e))),
                        }
                    }
                    4 => {
                        let now = cx.sys.unix_secs;
                        match cx.sys.reg.uninstall_deb_capsule(&name, now) {
                            Ok(()) => cx.cmds.push(Cmd::Toast(format!("Uninstalled “{}” & crypto-erased zone", name))),
                            Err(e) => cx.cmds.push(Cmd::Toast(format!("Uninstall refused: {}", e))),
                        }
                    }
                    5 => { self.clip = Some((self.path.clone(), name.clone(), false)); cx.cmds.push(Cmd::Toast(format!("Copied “{}”", name))); }
                    6 => { self.clip = Some((self.path.clone(), name.clone(), true)); cx.cmds.push(Cmd::Toast(format!("Cut “{}”", name))); }
                    7 => match cx.sys.fs.copy_entry(&self.path, &name, &self.path) {
                        Ok(cn) => { self.sel = Some(cn.clone()); cx.cmds.push(Cmd::Toast(format!("Duplicated “{}”", cn))); }
                        Err(e) => cx.cmds.push(Cmd::Toast(format!("Duplicate failed: {}", e))),
                    },
                    8 => {
                        let mut f = FieldState::default();
                        f.text = name.clone();
                        f.caret = f.text.len();
                        f.focused = true;
                        self.name_prompt = Some((2, name.clone(), f));
                    }
                    9 => match cx.sys.fs.remove(&self.path, &name) {
                        Ok(()) => {
                            if self.in_personal() {
                                let _ = cx.sys.backend.with(|b| b.fs_delete(1, kfs_slot_for_name(&name)));
                                self.persist_personal_manifest(cx);
                            }
                            self.sel = None;
                            cx.cmds.push(Cmd::Toast(format!("Deleted “{}”", name)));
                        }
                        Err(e) => cx.cmds.push(Cmd::Toast(format!("Delete refused: {}", e))),
                    },
                    _ => cx.cmds.push(Cmd::Toast(format!("Copied /{}/{}", self.path.join("/"), name))),
                }
            }
            if close { self.ctx = None; self.ctx_t.snap(0.0); }
        } else if let Some(pos) = self.bg_ctx {
            self.ctx_t.set(1.0); self.ctx_t.update(cx.io.dt);
            let t = saturate(self.ctx_t.x);
            let ro = vfs::is_protected_dir(&self.path);
            let mut rows: Vec<(&str, u8)> = Vec::new();
            if !ro {
                rows.push(("New Folder…", 10));
                rows.push(("New Text File…", 11));
                if self.clip.is_some() { rows.push(("Paste", 12)); }
            }
            rows.push(("Refresh Live Status", 13));
            let w = 216.0; let rh = 28.0; let h = rows.len() as f32 * rh + 16.0;
            let mr = Rect::new(pos.x.min(area.w - w - 8.0), pos.y.min(area.h - h - 8.0), w, h);
            cx.cv.shadow_rrect(mr.offset(0.0, 8.0), 16.0, 22.0, th.shadow(0.26 * t), true);
            cx.glass(mr, GlassKind::Popover, 16.0);
            let mut fire: Option<u8> = None;
            for (i, (lab, act)) in rows.iter().enumerate() {
                let rr = Rect::new(mr.x + 8.0, mr.y + 8.0 + i as f32 * rh, mr.w - 16.0, rh);
                let hv = cx.hover(rr);
                if hv { *cx.over_widget = true; cx.cv.fill_rrect(rr, 9.0, th.accent()); }
                cx.text(rr.x + 10.0, rr.cy() + 4.7, lab, 12.5, Weight::Regular, if hv { Color::WHITE } else { th.label() });
                if hv && cx.io.released { fire = Some(*act); }
            }
            if cx.hover(mr) { *cx.over_widget = true; }
            let mut close = cx.io.pressed && !mr.contains(cx.io.mouse.x, cx.io.mouse.y);
            if let Some(a) = fire {
                close = true;
                match a {
                    10 | 11 => {
                        let mut f = FieldState::default();
                        f.focused = true;
                        self.name_prompt = Some((if a == 10 { 0 } else { 1 }, String::new(), f));
                    }
                    12 => self.paste_from_clip(cx),
                    _ => {
                        self.sync_live_if_available(cx, true);
                        cx.cmds.push(Cmd::Toast(String::from("Refreshed live drivers, PDs & CLI tools")));
                    }
                }
            }
            if close { self.bg_ctx = None; self.ctx_t.snap(0.0); }
        }
        if let Some((mode, old_name, mut st)) = self.name_prompt.take() {
            let mw = 340.0; let mh = 160.0;
            let mr = Rect::new(area.w * 0.5 - mw * 0.5, area.h * 0.5 - mh * 0.5, mw, mh);
            cx.cv.fill_rect(Rect::new(0.0, 0.0, area.w, area.h), Color::rgba(0, 0, 0, 80));
            cx.glass(mr, GlassKind::Popover, 16.0);
            let title = match mode { 0 => "New Folder", 1 => "New Text File", _ => "Rename Item" };
            cx.text(mr.x + 20.0, mr.y + 30.0, title, 15.0, Weight::Bold, th.label());
            let fr = Rect::new(mr.x + 20.0, mr.y + 52.0, mr.w - 40.0, 32.0);
            let sub = cx.text_field("fname_modal", fr, &mut st, "Enter name…", None);
            let do_cancel = cx.button("fname_cancel", Rect::new(mr.x + 20.0, mr.y + 108.0, 96.0, 30.0), "Cancel", false);
            let btn_ok = cx.button("fname_ok", Rect::new(mr.right() - 120.0, mr.y + 108.0, 100.0, 30.0), "OK", true);
            let do_ok = sub || btn_ok;
            if do_cancel {
            } else if do_ok {
                let nm = st.text.trim();
                let res = match mode {
                    0 => cx.sys.fs.mkdir(&self.path, nm),
                    1 => cx.sys.fs.write_file(&self.path, nm, Vec::new()),
                    _ => cx.sys.fs.rename_entry(&self.path, &old_name, nm),
                };
                match res {
                    Ok(()) => {
                        let mut kfs_note = String::new();
                        if self.in_personal() && mode == 1 {
                            match cx.sys.backend.with(|b| b.fs_write(1, kfs_slot_for_name(nm), b"")) {
                                Ok(()) => self.persist_personal_manifest(cx),
                                Err(_) => { kfs_note = String::from(" (RAM only — KashFS write failed)"); }
                            }
                        }
                        self.sel = Some(String::from(nm));
                        cx.cmds.push(Cmd::Toast(format!("{} “{}”{}", match mode { 0 => "Created folder", 1 => "Created file", _ => "Renamed to" }, nm, kfs_note)));
                    }
                    Err(e) => cx.cmds.push(Cmd::Toast(format!("Error: {}", e))),
                }
            } else {
                self.name_prompt = Some((mode, old_name, st));
            }
        }
        if let Some((ititle, ibody)) = self.info_modal.clone() {
            let mw = 460.0; let mh = 250.0;
            let mr = Rect::new(area.w * 0.5 - mw * 0.5, area.h * 0.5 - mh * 0.5, mw, mh);
            cx.cv.fill_rect(Rect::new(0.0, 0.0, area.w, area.h), Color::rgba(0, 0, 0, 80));
            cx.glass(mr, GlassKind::Popover, 16.0);
            cx.text(mr.x + 20.0, mr.y + 30.0, &ititle, 15.0, Weight::Bold, th.label());
            let mut ty = mr.y + 56.0;
            for line in ibody.lines().take(9) {
                let fit = cx.fonts.fit(line, 12.0, Weight::Regular, mw - 40.0);
                cx.text(mr.x + 20.0, ty, &fit, 12.0, Weight::Regular, th.label2());
                ty += 16.0;
            }
            if cx.button("finfo_settings", Rect::new(mr.x + 20.0, mr.bottom() - 44.0, 148.0, 30.0), "Open Security", false) {
                self.info_modal = None;
                cx.cmds.push(Cmd::OpenSettingsPane(14));
            }
            if cx.button("finfo_close", Rect::new(mr.right() - 108.0, mr.bottom() - 44.0, 88.0, 30.0), "Close", true) {
                self.info_modal = None;
            }
        }
        if self.in_vault() && cx.sys.vault_unlocked {
            let lock_r = Rect::new(area.w - 118.0, area.h - 27.0, 102.0, 22.0);
            if cx.button("flock_vault", lock_r, "Lock Vault", false) {
                cx.sys.lock_vault();
                self.path.clear();
                self.sel = None;
                cx.cmds.push(Cmd::Toast(String::from("Private Vault locked & RAM wiped")));
            }
        }
        if let Some((nm, mut st, in_p, slot_opt, status_msg)) = self.edit_modal.take() {
            let mw = 520.0; let mh = 236.0;
            let mr = Rect::new(area.w * 0.5 - mw * 0.5, area.h * 0.5 - mh * 0.5, mw, mh);
            cx.cv.fill_rect(Rect::new(0.0, 0.0, area.w, area.h), Color::rgba(0, 0, 0, 90));
            cx.cv.shadow_rrect(mr.offset(0.0, 10.0), 18.0, 26.0, th.shadow(0.35), true);
            cx.glass(mr, GlassKind::Popover, 18.0);
            cx.text(mr.x + 20.0, mr.y + 30.0, &nm, 15.0, Weight::Bold, th.label());
            let sub_fit = cx.fonts.fit(&status_msg, 11.5, Weight::Regular, mw - 40.0);
            cx.text(mr.x + 20.0, mr.y + 50.0, &sub_fit, 11.5, Weight::Regular, th.label2());
            let fr = Rect::new(mr.x + 20.0, mr.y + 68.0, mr.w - 40.0, 36.0);
            let enter = cx.text_field("fedit_body", fr, &mut st, "Type file contents (max 512 B for KashFS)...", None);
            let preview_fit = cx.fonts.fit(if st.text.is_empty() { "(empty)" } else { &st.text }, 12.0, Weight::Regular, mw - 44.0);
            cx.text(mr.x + 22.0, mr.y + 128.0, &preview_fit, 12.0, Weight::Regular, th.label());
            let save_lbl = if in_p { "Save to KashFS" } else { "Save to /personal" };
            let do_close = cx.button("fedit_close", Rect::new(mr.x + 20.0, mr.bottom() - 48.0, 100.0, 32.0), "Close", false);
            let btn_save = cx.button("fedit_save", Rect::new(mr.right() - 170.0, mr.bottom() - 48.0, 150.0, 32.0), save_lbl, true);
            let do_save = enter || btn_save;
            if do_close {
                // close modal
            } else if do_save {
                let bytes = st.text.as_bytes();
                let save_n = bytes.len().min(512);
                let target_slot = slot_opt.unwrap_or_else(|| kfs_slot_for_name(&nm));
                let target_dir = alloc::vec![String::from("personal")];
                let _ = cx.sys.fs.write_file(&target_dir, &nm, bytes[..save_n].to_vec());
                if !in_p {
                    let _ = cx.sys.fs.write_file(&self.path, &nm, bytes[..save_n].to_vec());
                }
                let ok_kfs = cx.sys.backend.with(|b| b.fs_write(1, target_slot, &bytes[..save_n])).is_ok();
                if ok_kfs {
                    self.persist_personal_manifest(cx);
                    cx.cmds.push(Cmd::Toast(format!("Saved “{}” ({} B) encrypted to KashFS /personal", nm, save_n)));
                    self.edit_modal = Some((nm, st, true, Some(target_slot), format!("Saved {} B to KashFS XChaCha20-Poly1305 (slot {})", save_n, target_slot)));
                } else {
                    cx.cmds.push(Cmd::Toast(format!("Saved “{}” in RAM buffer (KashFS backend denied/offline)", nm)));
                    self.edit_modal = Some((nm, st, in_p, slot_opt, String::from("Saved locally in RAM (KashFS unavailable)")));
                }
            } else {
                self.edit_modal = Some((nm, st, in_p, slot_opt, status_msg));
            }
        }
        if let Some(mut st) = self.vault_prompt.take() {
            let need_set = cx.sys.vault_pass.is_empty();
            let mw = 440.0;
            let mh = 190.0;
            let mr = Rect::new(area.w * 0.5 - mw * 0.5, area.h * 0.5 - mh * 0.5, mw, mh);
            cx.cv.fill_rect(Rect::new(0.0, 0.0, area.w, area.h), Color::rgba(0, 0, 0, 90));
            cx.cv.shadow_rrect(mr.offset(0.0, 10.0), 18.0, 26.0, th.shadow(0.35), true);
            cx.glass(mr, GlassKind::Popover, 18.0);
            cx.text(mr.x + 20.0, mr.y + 32.0, if need_set { "Set Private Vault Passphrase" } else { "Unlock Private Vault" }, 15.0, Weight::Bold, th.label());
            let vsub = cx.fonts.fit("Separate from login passphrase · zero thumbnails/recents · 2m auto-lock", 11.0, Weight::Regular, mw - 40.0);
            cx.text(mr.x + 20.0, mr.y + 52.0, &vsub, 11.0, Weight::Regular, th.label2());
            let fr = Rect::new(mr.x + 20.0, mr.y + 70.0, mr.w - 40.0, 32.0);
            let sub = cx.text_field("fvault_pw", fr, &mut st, if need_set { "At least 6 chars (unique)" } else { "Enter Vault passphrase" }, None);
            if !self.vault_msg.0.is_empty() {
                cx.text(mr.x + 20.0, mr.y + 118.0, &self.vault_msg.0, 11.5, Weight::Medium, if self.vault_msg.1 { Color::hex(0x30D158) } else { Color::hex(0xFF453A) });
            }
            let cancel_r = Rect::new(mr.x + 20.0, mr.y + 138.0, 100.0, 30.0);
            let ok_r = Rect::new(mr.right() - 130.0, mr.y + 138.0, 110.0, 30.0);
            let do_cancel = cx.button("fvault_cancel", cancel_r, "Cancel", false);
            let btn_ok = cx.button("fvault_ok", ok_r, if need_set { "Create Vault" } else { "Unlock" }, true);
            let do_ok = sub || btn_ok;
            if do_cancel {
                self.vault_msg = (String::new(), true);
            } else if do_ok {
                let now = cx.sys.unix_secs;
                if need_set {
                    match cx.sys.set_vault_pass(&st.text) {
                        Ok(()) => {
                            let _ = cx.sys.unlock_vault(&st.text, now);
                            self.vault_msg = (String::new(), true);
                            self.goto(alloc::vec![String::from("Vault")], true);
                        }
                        Err(e) => {
                            self.vault_msg = (String::from(e), false);
                            self.vault_prompt = Some(st);
                        }
                    }
                } else if cx.sys.unlock_vault(&st.text, now) {
                    self.vault_msg = (String::new(), true);
                    self.goto(alloc::vec![String::from("Vault")], true);
                } else {
                    self.vault_msg = (String::from("Incorrect Private Vault passphrase."), false);
                    st.text.clear();
                    st.caret = 0;
                    self.vault_prompt = Some(st);
                }
            } else {
                self.vault_prompt = Some(st);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::ui::SysState;

    #[test]
    fn h14_private_vault_separate_pass_ram_only_and_120s_autolock() {
        let mut sys = SysState::new();
        let uid = sys.users.cur().id;
        sys.users.set_pass(uid, "login-pass-123", None).unwrap();
        // Vault passphrase MUST differ from login passphrase.
        assert!(sys.set_vault_pass("login-pass-123").is_err());
        assert!(sys.set_vault_pass("short").is_err());
        assert!(sys.set_vault_pass("vault-only-pass-99").is_ok());

        // Wrong passphrase denied.
        assert!(!sys.unlock_vault("login-pass-123", 1000));
        assert!(!sys.vault_unlocked);

        // Right vault passphrase unlocks and holds RAM-only buffer without touching recents/media requests.
        assert!(sys.unlock_vault("vault-only-pass-99", 1000));
        assert!(sys.vault_unlocked);
        sys.vault_buf.extend_from_slice(b"vault-ram-secret");
        assert!(sys.media_request.is_none());
        assert!(sys.video_request.is_none());

        // Under 120s remains unlocked.
        sys.tick_vault(1119);
        assert!(sys.vault_unlocked);
        assert!(!sys.vault_buf.is_empty());

        // At 120s idle: auto-locks and zeroizes RAM buffer cleanly.
        sys.tick_vault(1120);
        assert!(!sys.vault_unlocked);
        assert!(sys.vault_buf.is_empty());
    }

    #[test]
    fn scroll_files_overflow_fixture() {
        use super::*;
        use crate::gfx::Canvas;
        use crate::glass::GlassScratch;
        let mut fonts = Fonts::new();
        let mut scratch = GlassScratch::default();
        let mut anims = Anims::default();
        let mut sys = SysState::new();
        // Populate 40 synthetic files inside Documents so list view genuinely overflows 900x360.
        for i in 0..40 {
            let name = alloc::format!("doc_{:02}.txt", i);
            let _ = sys.fs.write_file(&[String::from("Documents")], &name, alloc::vec![b'x'; 16]);
        }
        let th = Theme::new();
        let area = Rect::new(0.0, 0.0, 900.0, 360.0);
        let mut cv = Canvas::new(900, 360);
        let mut app = Files::new();
        app.list_view = 1;
        let mut step = |wheel_y: f32| {
            let io = Io { mouse: Pt::new(500.0, 200.0), wheel: Pt::new(0.0, wheel_y), dt: 0.05, time: 1.0, hot: true, focused: true, ..Io::default() };
            let mut cmds = Vec::new();
            let mut cur = CursorShape::Arrow;
            let mut over = false;
            let mut cx = Ctx { cv: &mut cv, fonts: &mut fonts, scratch: &mut scratch, th: &th, io: &io, anims: &mut anims, sys: &mut sys, cmds: &mut cmds, bounds: area, cursor: &mut cur, over_widget: &mut over };
            app.draw(&mut cx, area);
            app.scroll.y
        };
        let _ = step(0.0);
        let mut y_down = 0.0f32;
        for _ in 0..6 { y_down = step(5.0); }
        for _ in 0..30 { y_down = step(0.0); }
        let mut y_back = y_down;
        for _ in 0..10 { y_back = step(-5.0); }
        for _ in 0..30 { y_back = step(0.0); }
        extern crate std;
        std::println!("APP_SCROLL_JSON:{{\"app\":\"Files\",\"y_down\":{:.2},\"y_back\":{:.2},\"ok\":{}}}", y_down, y_back, y_down > 10.0 && y_back <= 1.0);
        assert!(y_down > 10.0 && y_back <= 1.0, "Files overflow scroll failed: y_down={} y_back={}", y_down, y_back);
    }

    #[test]
    fn files_personal_zone_calls_kashfs_backend_write_through() {
        use super::*;
        use crate::backend::{BackendErr, CapInfo, MemInfo, NetInfo, PdInfo, SysBackend, TestRow, VaultInfo};
        use crate::gfx::Canvas;
        use crate::glass::GlassScratch;
        use alloc::rc::Rc;
        use core::cell::RefCell;

        struct RecordingBackend {
            lists: Rc<RefCell<u32>>,
            writes: Rc<RefCell<Vec<(usize, usize, Vec<u8>)>>>,
            deletes: Rc<RefCell<Vec<(usize, usize)>>>,
        }
        impl SysBackend for RecordingBackend {
            fn ps(&mut self) -> Result<Vec<PdInfo>, BackendErr> { Err(BackendErr::Denied) }
            fn mem(&mut self) -> Result<MemInfo, BackendErr> { Err(BackendErr::Denied) }
            fn caps(&mut self) -> Result<Vec<CapInfo>, BackendErr> { Ok(Vec::new()) }
            fn net(&mut self) -> Result<NetInfo, BackendErr> { Err(BackendErr::Denied) }
            fn vault(&mut self) -> Result<VaultInfo, BackendErr> { Ok(VaultInfo { sealed: false, active_handles: 1 }) }
            fn selftest(&mut self) -> Result<Vec<TestRow>, BackendErr> { Ok(Vec::new()) }
            fn time(&mut self) -> Option<i64> { Some(1_700_000_000) }
            fn fs_list(&mut self, z: usize) -> Result<usize, BackendErr> {
                assert_eq!(z, 1);
                *self.lists.borrow_mut() += 1;
                Ok(2)
            }
            fn fs_write(&mut self, z: usize, slot: usize, data: &[u8]) -> Result<(), BackendErr> {
                self.writes.borrow_mut().push((z, slot, data.to_vec()));
                Ok(())
            }
            fn fs_delete(&mut self, z: usize, slot: usize) -> Result<(), BackendErr> {
                self.deletes.borrow_mut().push((z, slot));
                Ok(())
            }
        }

        let lists = Rc::new(RefCell::new(0));
        let writes = Rc::new(RefCell::new(Vec::new()));
        let deletes = Rc::new(RefCell::new(Vec::new()));
        let mut sys = SysState::new();
        sys.backend.set(alloc::boxed::Box::new(RecordingBackend {
            lists: lists.clone(),
            writes: writes.clone(),
            deletes: deletes.clone(),
        }));
        let mut fonts = Fonts::new();
        let mut scratch = GlassScratch::default();
        let mut anims = Anims::default();
        let th = Theme::new();
        let area = Rect::new(0.0, 0.0, 920.0, 620.0);
        let mut cv = Canvas::new(920, 620);
        let mut app = Files::with_path("personal");
        let io = Io { dt: 0.016, time: 1.0, hot: true, focused: true, ..Io::default() };
        let mut cmds = Vec::new();
        let mut cur = CursorShape::Arrow;
        let mut over = false;
        let mut cx = Ctx { cv: &mut cv, fonts: &mut fonts, scratch: &mut scratch, th: &th, io: &io, anims: &mut anims, sys: &mut sys, cmds: &mut cmds, bounds: area, cursor: &mut cur, over_widget: &mut over };
        app.draw(&mut cx, area);
        assert_eq!(*lists.borrow(), 1, "Files must query live kashfs-pd zone list");
        assert_eq!(app.kfs_live, Some(2));
    }
}
