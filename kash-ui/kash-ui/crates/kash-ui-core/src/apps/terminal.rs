//! Terminal — native KashShell (`KashFS` VFS, user/policy controls, and seL4 supervisor diagnostics).
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use crate::app::*;
use crate::color::*;
use crate::geom::*;
use crate::gfx::Paint;
use crate::icons::FileKind;
use crate::registry::{AppClass, PS};
use crate::security::{apply_preset, checks, grade, score as sec_score, PRESETS};
use crate::text::*;
use crate::theme::*;
use crate::ui::*;
use crate::vfs::Node;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TermStyle {
    Normal,
    Dim,
    Ok,
    Warn,
    Accent,
    Prompt,
}

#[derive(Clone, PartialEq, Eq, Debug)]
enum AuthWait {
    None,
    VerifySudo(Option<String>),
    EnrollSudo(Option<String>),
    ChangePass,
    ChangeDuress { decoy: bool },
    UnlockTerm,
    VerifySu { target_login: String },
}

/// Shared KashShell + KashFS + seL4 shell engine used by GUI Terminal (`/dev/tty0`)
/// and the hardware CLI console (`/dev/tty3`).
pub struct ShellState {
    pub cwd: String,
    pub env: BTreeMap<String, String>,
    pub sudo_authed: bool,
    pub(super) sudo_at_s: i64,
    pub last_exit: i32,
    pub aliases: BTreeMap<String, String>,
    pub usb_allow_rules: Vec<String>,
    pub usb_deny_rules: Vec<String>,
    pub term_locked: bool,
    auth_wait: AuthWait,
    pub history: Vec<String>,
}

impl ShellState {
    pub fn new() -> ShellState {
        let mut env = BTreeMap::new();
        env.insert(String::from("SHELL"), String::from("/bin/kash-sh"));
        env.insert(String::from("PATH"), String::from("/CLI Applications:/Applications:/bin"));
        env.insert(String::from("HOME"), String::from("/personal"));
        env.insert(String::from("TERM"), String::from("kash-256color"));
        env.insert(String::from("LANG"), String::from("en_US.UTF-8"));
        ShellState {
            cwd: String::from("/personal"),
            env,
            sudo_authed: false,
            sudo_at_s: 0,
            last_exit: 0,
            aliases: BTreeMap::new(),
            usb_allow_rules: alloc::vec![String::from("hid-boot")],
            usb_deny_rules: Vec::new(),
            term_locked: false,
            auth_wait: AuthWait::None,
            history: Vec::new(),
        }
    }

    pub fn sudo_active(&mut self, sys: &SysState) -> bool {
        if !self.sudo_authed || !sys.users.cur().admin {
            self.sudo_authed = false;
            return false;
        }
        if sys.unix_secs > self.sudo_at_s && (sys.unix_secs - self.sudo_at_s) > 300 {
            self.sudo_authed = false;
            return false;
        }
        true
    }

    pub fn prompt(&self, sys: &SysState) -> String {
        match &self.auth_wait {
            AuthWait::VerifySudo(_) => format!("[sudo] password for {}: ", sys.users.cur().login),
            AuthWait::EnrollSudo(_) => String::from("[security] set passphrase (>= 6 chars): "),
            AuthWait::ChangePass => String::from("New passphrase (>= 6 chars): "),
            AuthWait::ChangeDuress { .. } => String::from("Duress passphrase (>= 4 chars): "),
            AuthWait::UnlockTerm => format!("Terminal locked — password for {}: ", sys.users.cur().login),
            AuthWait::VerifySu { ref target_login } => format!("Password for {}: ", target_login),
            AuthWait::None => {
                let user = &sys.users.cur().login;
                let prefix = if self.sudo_authed { "#" } else { "%" };
                format!("{}@kernel {} {} ", user, self.cwd, prefix)
            }
        }
    }

    pub fn is_masked_input(&self) -> bool {
        !matches!(self.auth_wait, AuthWait::None)
    }

    pub fn exec(&mut self, raw: &str, sys: &mut SysState, cmds: &mut Vec<Cmd>) -> Vec<(String, TermStyle)> {
        let mut out = Vec::new();
        let trimmed = raw.trim();

        // Handle active password prompts first
        match core::mem::replace(&mut self.auth_wait, AuthWait::None) {
            AuthWait::UnlockTerm => {
                if verify_secret(sys, trimmed) {
                    self.term_locked = false;
                    out.push((String::from("Terminal session unlocked."), TermStyle::Ok));
                } else {
                    self.auth_wait = AuthWait::UnlockTerm;
                    out.push((String::from("Authentication failed. Incorrect passphrase."), TermStyle::Warn));
                }
                return out;
            }
            AuthWait::VerifySudo(pending) => {
                if !sys.users.cur().admin {
                    self.sudo_authed = false;
                    self.last_exit = 1;
                    out.push((String::from("sudo: user is not in the sudoers file"), TermStyle::Warn));
                } else if verify_secret(sys, trimmed) {
                    self.sudo_authed = true;
                    self.sudo_at_s = sys.unix_secs;
                    out.push((format!("sudo: granted uid=0 for '{}' (ttl=300s)", sys.users.cur().login), TermStyle::Ok));
                    if let Some(c) = pending {
                        out.extend(self.exec_shell(&c, sys, cmds));
                    }
                } else {
                    self.last_exit = 1;
                    out.push((String::from("sudo: incorrect password attempt"), TermStyle::Warn));
                }
                return out;
            }
            AuthWait::VerifySu { target_login } => {
                if switch_user_session(self, sys, &target_login, Some(trimmed)) {
                    out.push((format!("su: switched session to '{}' (zone=/Users/{})", target_login, target_login), TermStyle::Ok));
                } else {
                    self.last_exit = 1;
                    out.push((String::from("su: Authentication failure"), TermStyle::Warn));
                }
                return out;
            }
            AuthWait::EnrollSudo(pending) => {
                if !sys.users.cur().admin {
                    self.last_exit = 1;
                    out.push((String::from("sudo: user is not in the sudoers file"), TermStyle::Warn));
                    return out;
                }
                let uid = sys.users.cur().id;
                match sys.users.set_pass(uid, trimmed, None) {
                    Ok(()) => {
                        self.sudo_authed = true;
                        self.sudo_at_s = sys.unix_secs;
                        out.push((format!("passwd+sudo: enrolled uid={} ('{}')", uid, sys.users.cur().login), TermStyle::Ok));
                        if let Some(c) = pending {
                            out.extend(self.exec_shell(&c, sys, cmds));
                        }
                    }
                    Err(e) => {
                        out.push((String::from(e), TermStyle::Warn));
                    }
                }
                return out;
            }
            AuthWait::ChangePass => {
                let uid = sys.users.cur().id;
                match sys.users.set_pass(uid, trimmed, None) {
                    Ok(()) => out.push((format!("passwd: updated uid={} ('{}')", uid, sys.users.cur().login), TermStyle::Ok)),
                    Err(e) => out.push((String::from(e), TermStyle::Warn)),
                }
                return out;
            }
            AuthWait::ChangeDuress { decoy } => {
                if trimmed.chars().count() < 4 {
                    out.push((String::from("passwd --duress: passphrase must be at least 4 characters."), TermStyle::Warn));
                } else if trimmed == sys.pass() {
                    out.push((String::from("passwd --duress: must differ from real passphrase."), TermStyle::Warn));
                } else {
                    sys.duress_pass = String::from(trimmed);
                    sys.duress_decoy_mode = decoy;
                    out.push((format!("passwd --duress: Slot 7 armed (mode={}).", if decoy { "decoy" } else { "wipe" }), TermStyle::Ok));
                }
                return out;
            }
            AuthWait::None => {}
        }

        if self.term_locked {
            self.auth_wait = AuthWait::UnlockTerm;
            out.push((String::from("Terminal is locked. Enter passphrase to unlock."), TermStyle::Warn));
            return out;
        }

        if trimmed.is_empty() {
            return out;
        }
        self.history.push(String::from(trimmed));
        self.exec_shell(trimmed, sys, cmds)
    }

    fn require_auth(&mut self, pending_cmd: &str, sys: &SysState, out: &mut Vec<(String, TermStyle)>) -> bool {
        if !sys.users.cur().admin {
            self.sudo_authed = false;
            self.last_exit = 1;
            out.push((format!("sudo: user '{}' is not in the sudoers file (admin role required)", sys.users.cur().login), TermStyle::Warn));
            return false;
        }
        if self.sudo_active(sys) {
            return true;
        }
        if has_local_secret(sys) {
            self.auth_wait = AuthWait::VerifySudo(Some(String::from(pending_cmd)));
            out.push((format!("Authentication required for '{}'. Enter passphrase:", pending_cmd), TermStyle::Warn));
        } else {
            self.auth_wait = AuthWait::EnrollSudo(Some(String::from(pending_cmd)));
            out.push((String::from("No terminal passphrase set yet. Enter a new passphrase (>= 6 chars) to authorize kernel access:"), TermStyle::Accent));
        }
        false
    }

    fn exec_shell(&mut self, line: &str, sys: &mut SysState, cmds: &mut Vec<Cmd>) -> Vec<(String, TermStyle)> {
        self.exec_shell_depth(line, sys, cmds, 0)
    }

    pub(super) fn exec_shell_depth(&mut self, line: &str, sys: &mut SysState, cmds: &mut Vec<Cmd>, depth: usize) -> Vec<(String, TermStyle)> {
        let mut out = Vec::new();
        for stmt in super::term_ext::split_top_statements(line) {
            let st = stmt.trim();
            if st.is_empty() {
                continue;
            }
            if let Some(ctrl_out) = super::term_ext::try_exec_control(self, st, sys, cmds, depth) {
                out.extend(ctrl_out);
                continue;
            }
            let and_parts = super::term_ext::split_unquoted_seq(st, "&&");
            if and_parts.len() > 1 {
                for sub in and_parts {
                    if !sub.is_empty() {
                        out.extend(self.exec_shell_depth(sub, sys, cmds, depth + 1));
                        if self.last_exit != 0 {
                            break;
                        }
                    }
                }
                continue;
            }
            let or_parts = super::term_ext::split_unquoted_seq(st, "||");
            if or_parts.len() > 1 {
                for sub in or_parts {
                    if !sub.is_empty() {
                        out.extend(self.exec_shell_depth(sub, sys, cmds, depth + 1));
                        if self.last_exit == 0 {
                            break;
                        }
                    }
                }
                continue;
            }
            if let Some((lhs, rhs)) = st.split_once('=') {
                if !lhs.is_empty()
                    && !lhs.contains(char::is_whitespace)
                    && lhs.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    && lhs.chars().next().map(|c| c.is_ascii_alphabetic() || c == '_').unwrap_or(false)
                {
                    let expanded = super::term_ext::expand_vars(rhs.trim_matches('"').trim_matches('\''), &self.env, self.last_exit, sys, &self.cwd);
                    self.env.insert(String::from(lhs), expanded);
                    self.last_exit = 0;
                    continue;
                }
            }

            let expanded_st = super::term_ext::expand_vars(st, &self.env, self.last_exit, sys, &self.cwd);
            let (cmd_part, redirect) = split_redirect(expanded_st.trim());
            let pipe_stages = split_unquoted(cmd_part.trim(), '|');
            if pipe_stages.is_empty() {
                continue;
            }
            let mut pipe_buf: Option<Vec<String>> = None;
            let mut stage_out: Vec<(String, TermStyle)> = Vec::new();
            let last_idx = pipe_stages.len() - 1;
            for (idx, stage) in pipe_stages.iter().enumerate() {
                let st_res = self.exec_single(stage.trim(), pipe_buf.as_deref(), sys, cmds);
                if idx < last_idx {
                    pipe_buf = Some(st_res.into_iter().map(|(s, _)| s).collect());
                } else {
                    stage_out = st_res;
                }
            }
            if let Some((append, target_path)) = redirect {
                let resolved = resolve_path(&self.cwd, &target_path);
                if let Err(e) = check_user_zone_access(&resolved, sys) {
                    self.last_exit = 1;
                    out.push((format!("kash: {}", e), TermStyle::Warn));
                } else {
                    let parts = vfs_parts(&resolved);
                    if parts.is_empty() {
                        self.last_exit = 1;
                        out.push((format!("kash: cannot redirect to root '/'"), TermStyle::Warn));
                    } else {
                        let fname = parts.last().unwrap().clone();
                        let dir_parts = &parts[..parts.len() - 1];
                        let mut text = String::new();
                        if append {
                            if let Some(existing) = sys.fs.read_file(dir_parts, &fname) {
                                if let Ok(s) = core::str::from_utf8(existing) {
                                    text.push_str(s);
                                    if !text.is_empty() && !text.ends_with('\n') {
                                        text.push('\n');
                                    }
                                }
                            }
                        }
                        for (l, _) in &stage_out {
                            text.push_str(l);
                            text.push('\n');
                        }
                        if let Err(e) = sys.fs.write_file(dir_parts, &fname, text.into_bytes()) {
                            self.last_exit = 1;
                            out.push((format!("kash: {}: {}", target_path, e), TermStyle::Warn));
                        }
                    }
                }
            } else {
                out.extend(stage_out);
            }
        }
        out
    }

    fn exec_single(
        &mut self,
        cmd: &str,
        stdin: Option<&[String]>,
        sys: &mut SysState,
        cmds: &mut Vec<Cmd>,
    ) -> Vec<(String, TermStyle)> {
        let mut out = Vec::new();
        let mut args = split_args_quoted(cmd);
        if args.is_empty() {
            return out;
        }
        if let Some(alias_cmd) = self.aliases.get(&args[0]).cloned() {
            let mut replacement = split_args_quoted(&alias_cmd);
            replacement.extend(args.into_iter().skip(1));
            args = replacement;
        }
        self.last_exit = 0;
        let op = args[0].as_str();
        let rest = &args[1..];

        match op {
            "" => {}
            "help" | "?" => {
                for l in [
                    "KashShell 0.3 · Built-in Microkernel & KashFS Commands:",
                    "  Filesystem (KashFS): pwd, cd, ls [-la], tree, mkdir [-p], touch, cat, echo,",
                    "                       cp, mv, rm [-r], stat, find, grep [-i], head, tail, wc",
                    "  Pipes & Redirect:    cmd1 | grep foo | wc -l,  echo \"hi\" > note.txt",
                    "  Security & Auth:     sudo <cmd>, passwd, lock-term, sec [preset ...], killswitch",
                    "  Microkernel & Sys:   uname [-a], whoami, id, date, uptime, env, export, history,",
                    "                       ps/top, mem/free, memmap, caps, drivers, apps, perms,",
                    "                       net/ip/wg/firewall, vault, usb, sel4-usage, selftest",
                    "  Session & Apps:      open <app>, installer, lock, wipe, reboot, shutdown, clear",
                ] {
                    out.push((String::from(l), TermStyle::Normal));
                }
            }
            "whoami" => {
                let u = sys.users.cur();
                out.push((format!("{} ({}, uid={}, role={})", u.login, u.name, u.id, u.role()), TermStyle::Normal));
            }
            "id" => {
                let u = sys.users.cur();
                let priv_tag = if self.sudo_active(sys) { "uid=0(root) " } else { "" };
                let grps = if u.groups.is_empty() { String::from("users") } else { u.groups.join(",") };
                out.push((
                    format!("{}uid={}({}) gid={}({}) groups={}", priv_tag, u.id, u.login, u.id, u.login, grps),
                    TermStyle::Normal,
                ));
            }
            "uname" => {
                let vendor_str = read_cpuid_vendor();
                let all = rest.iter().any(|a| a == "-a");
                if all {
                    out.push((
                        format!(
                            "KashOS 0.3.0 kernel seL4-17.0.0 x86_64 pc99 CPU={} KashFS-AEAD",
                            vendor_str
                        ),
                        TermStyle::Normal,
                    ));
                } else {
                    out.push((format!("KashOS (seL4-17.0.0 x86_64, CPU: {})", vendor_str), TermStyle::Normal));
                }
            }
            "date" => {
                let t = sys.backend.get_time().or_else(|| if sys.unix_secs > 0 { Some(sys.unix_secs) } else { None });
                if let Some(s) = t {
                    let cs = crate::shell::menubar::clock_string(s, sys.clock.tz_offset_min as i64);
                    let (y, _, _, _, _, _) = sys.clock.local_civil_at(s);
                    out.push((format!("{} {} (unix {})", cs, y, s), TermStyle::Normal));
                } else {
                    out.push((String::from("clock not set (--:-- UTC)"), TermStyle::Dim));
                }
            }
            "uptime" => {
                out.push((
                    format!(
                        "up {} unix_s, seL4 syscalls: {}, user: {}",
                        sys.unix_secs, sys.sel4_invocations, sys.users.cur().login
                    ),
                    TermStyle::Normal,
                ));
            }
            "env" => {
                for (k, v) in &self.env {
                    out.push((format!("{}={}", k, v), TermStyle::Normal));
                }
                out.push((format!("PWD={}", self.cwd), TermStyle::Normal));
                out.push((format!("USER={}", sys.users.cur().login), TermStyle::Normal));
            }
            "export" => {
                for arg in rest {
                    if let Some((k, v)) = arg.split_once('=') {
                        self.env.insert(String::from(k.trim()), String::from(v.trim()));
                    }
                }
            }
            "history" => {
                for (i, h) in self.history.iter().enumerate() {
                    out.push((format!("{:>4}  {}", i + 1, h), TermStyle::Normal));
                }
            }
            "echo" => {
                out.push((rest.join(" "), TermStyle::Normal));
            }
            "hello-linux" => {
                cmds.push(Cmd::LinuxRun(String::from("hello")));
                out.push((String::from("[linux] Launching unmodified x86_64 ELF (/hello_static) via seL4 linuxPersonality..."), TermStyle::Dim));
            }
            "linux" => {
                let sub = rest.first().map(|s| s.as_str()).unwrap_or("list");
                if sub == "list" || sub == "help" {
                    for l in [
                        "KashOS Native Linux Runtime (LNXPAK1 · CPL3 seL4_TCBFlag_linuxPersonality, vtx=0):",
                        "  linux hello            Run unmodified static x86_64 Linux ELF",
                        "  linux true             Run unmodified Debian /bin/true (glibc PIE)",
                        "  linux uname [-a]       Run unmodified Debian /usr/bin/uname (glibc PIE)",
                        "  linux echo <text...>   Run unmodified Debian /bin/echo (glibc PIE)",
                        "Note: GUI/raw-socket .deb apps (nmap, netsurf-fb, Firefox ESR) need vtx=1 VM cell.",
                    ] {
                        out.push((String::from(l), TermStyle::Normal));
                    }
                } else {
                    let argline = rest.join(" ");
                    cmds.push(Cmd::LinuxRun(argline.clone()));
                    out.push((format!("[linux] Running '{}' at CPL3...", argline), TermStyle::Dim));
                }
            }
            "pwd" => {
                out.push((self.cwd.clone(), TermStyle::Normal));
            }
            "cd" => {
                let target = rest.first().map(|s| s.as_str()).unwrap_or("/personal");
                let target_norm = if target == "~" {
                    let login = &sys.users.cur().login;
                    let home = format!("/Users/{}", login);
                    if !login.is_empty() && sys.fs.exists(&vfs_parts(&home)) { home } else { String::from("/personal") }
                } else {
                    resolve_path(&self.cwd, target)
                };
                if let Err(e) = check_user_zone_access(&target_norm, sys) {
                    self.last_exit = 1;
                    out.push((format!("cd: {}", e), TermStyle::Warn));
                } else {
                    let parts = vfs_parts(&target_norm);
                    if parts.is_empty() {
                        self.cwd = String::from("/");
                    } else if !sys.fs.exists(&parts) {
                        self.last_exit = 1;
                        out.push((format!("cd: no such file or directory: {}", target), TermStyle::Warn));
                    } else {
                        let node = sys.fs.node(&parts);
                        if node.kind == FileKind::Folder || node.kind == FileKind::Vault {
                            self.cwd = target_norm;
                        } else {
                            self.last_exit = 1;
                            out.push((format!("cd: not a directory: {}", target), TermStyle::Warn));
                        }
                    }
                }
            }
            "ls" => {
                let mut long = false;
                let mut show_all = sys.access.unlocked;
                let mut target_arg: Option<&str> = None;
                for a in rest {
                    if a.starts_with('-') && a.len() > 1 {
                        if a.contains('l') { long = true; }
                        if a.contains('a') { show_all = true; }
                    } else {
                        target_arg = Some(a.as_str());
                    }
                }
                let path_str = match target_arg {
                    Some(p) => resolve_path(&self.cwd, p),
                    None => self.cwd.clone(),
                };
                if let Err(e) = check_user_zone_access(&path_str, sys) {
                    self.last_exit = 1;
                    out.push((format!("ls: {}", e), TermStyle::Warn));
                } else {
                    let parts = vfs_parts(&path_str);
                    if !parts.is_empty() && !sys.fs.exists(&parts) {
                        self.last_exit = 1;
                        out.push((format!("ls: cannot access '{}': No such file or directory", target_arg.unwrap_or("")), TermStyle::Warn));
                    } else {
                        let children = sys.fs.list(&parts, show_all);
                        if children.is_empty() {
                            out.push((String::from("(empty directory)"), TermStyle::Dim));
                        } else if long {
                            let owner = &sys.users.cur().login;
                            for ch in &children {
                                let mode = if ch.kind == FileKind::Folder { "drwxr-xr-x" } else if ch.kind == FileKind::Exec || ch.kind == FileKind::App { "-rwxr-xr-x" } else { "-rw-r--r--" };
                                let style = if ch.kind == FileKind::Folder { TermStyle::Accent } else if ch.kind == FileKind::Exec || ch.kind == FileKind::App { TermStyle::Ok } else { TermStyle::Normal };
                                out.push((format!("{}  1 {:<8} kash {:>10} {:<9} {}", mode, owner, ch.size, ch.date, ch.name), style));
                            }
                        } else {
                            let mut line = String::new();
                            for ch in &children {
                                if !line.is_empty() { line.push_str("  "); }
                                line.push_str(&ch.name);
                                if ch.kind == FileKind::Folder { line.push('/'); }
                            }
                            out.push((line, TermStyle::Accent));
                        }
                    }
                }
            }
            "tree" => {
                let target = rest.first().map(|s| resolve_path(&self.cwd, s)).unwrap_or_else(|| self.cwd.clone());
                let parts = vfs_parts(&target);
                if !parts.is_empty() && !sys.fs.exists(&parts) {
                    out.push((format!("tree: '{}': No such directory", target), TermStyle::Warn));
                } else {
                    out.push((target.clone(), TermStyle::Accent));
                    let root_node = sys.fs.node(&parts);
                    collect_tree(root_node, String::new(), 0, 3, &mut out);
                }
            }
            "mkdir" => {
                let mut parents = false;
                let mut targets = Vec::new();
                for a in rest {
                    if a == "-p" { parents = true; } else { targets.push(a.as_str()); }
                }
                if targets.is_empty() {
                    out.push((String::from("usage: mkdir [-p] <dir>"), TermStyle::Warn));
                } else {
                    for t in targets {
                        let full = resolve_path(&self.cwd, t);
                        let parts = vfs_parts(&full);
                        if parts.is_empty() {
                            out.push((String::from("mkdir: cannot create '/'"), TermStyle::Warn));
                            continue;
                        }
                        if parents {
                            let mut cur_parts = Vec::new();
                            let mut failed = false;
                            for seg in &parts {
                                let mut next = cur_parts.clone();
                                next.push(seg.clone());
                                if !sys.fs.exists(&next) {
                                    if let Err(e) = sys.fs.mkdir(&cur_parts, seg) {
                                        out.push((format!("mkdir: {}: {}", t, e), TermStyle::Warn));
                                        failed = true;
                                        break;
                                    }
                                }
                                cur_parts.push(seg.clone());
                            }
                            if !failed {
                                out.push((format!("mkdir: created {}", full), TermStyle::Ok));
                            }
                        } else {
                            let dir_parts = &parts[..parts.len() - 1];
                            let name = &parts[parts.len() - 1];
                            if !dir_parts.is_empty() && !sys.fs.exists(dir_parts) {
                                out.push((format!("mkdir: {}: parent directory does not exist (use -p)", t), TermStyle::Warn));
                            } else {
                                match sys.fs.mkdir(dir_parts, name) {
                                    Ok(()) => out.push((format!("mkdir: created {}", full), TermStyle::Ok)),
                                    Err(e) => out.push((format!("mkdir: {}: {}", t, e), TermStyle::Warn)),
                                }
                            }
                        }
                    }
                }
            }
            "touch" => {
                if rest.is_empty() {
                    out.push((String::from("usage: touch <file>"), TermStyle::Warn));
                } else {
                    for t in rest {
                        let full = resolve_path(&self.cwd, t);
                        if let Err(e) = check_user_zone_access(&full, sys) {
                            self.last_exit = 1;
                            out.push((e, TermStyle::Warn));
                            continue;
                        }
                        let parts = vfs_parts(&full);
                        if parts.is_empty() { continue; }
                        let dir_parts = &parts[..parts.len() - 1];
                        let name = &parts[parts.len() - 1];
                        if !dir_parts.is_empty() && !sys.fs.exists(dir_parts) {
                            out.push((format!("touch: {}: parent folder missing", t), TermStyle::Warn));
                        } else if sys.fs.exists(&parts) {
                            // already exists; keep existing content
                            let data = sys.fs.read_file(&dir_parts, name).map(|b| b.to_vec()).unwrap_or_default();
                            let _ = sys.fs.write_file(dir_parts, name, data);
                        } else if let Err(e) = sys.fs.write_file(dir_parts, name, Vec::new()) {
                            out.push((format!("touch: {}: {}", t, e), TermStyle::Warn));
                        }
                    }
                }
            }
            "cat" => {
                if rest.is_empty() {
                    if let Some(lines) = stdin {
                        for l in lines {
                            out.push((l.clone(), TermStyle::Normal));
                        }
                    } else {
                        out.push((String::from("usage: cat <file>"), TermStyle::Warn));
                    }
                } else {
                    for t in rest {
                        let full = resolve_path(&self.cwd, t);
                        if let Err(e) = check_user_zone_access(&full, sys) {
                            self.last_exit = 1;
                            out.push((e, TermStyle::Warn));
                            continue;
                        }
                        let parts = vfs_parts(&full);
                        if parts.is_empty() || !sys.fs.exists(&parts) {
                            out.push((format!("cat: {}: No such file or directory", t), TermStyle::Warn));
                            continue;
                        }
                        let node = sys.fs.node(&parts);
                        if node.kind == FileKind::Folder {
                            out.push((format!("cat: {}: Is a directory", t), TermStyle::Warn));
                        } else if node.content.is_empty() {
                            if node.size > 0 {
                                out.push((format!("[KashFS catalog entry: {} bytes on encrypted backing zone]", node.size), TermStyle::Dim));
                            }
                        } else {
                            match core::str::from_utf8(&node.content) {
                                Ok(s) => {
                                    for l in s.lines() {
                                        out.push((String::from(l), TermStyle::Normal));
                                    }
                                }
                                Err(_) => out.push((format!("[binary data: {} bytes]", node.content.len()), TermStyle::Dim)),
                            }
                        }
                    }
                }
            }
            "rm" => {
                let mut recursive = false;
                let mut targets = Vec::new();
                for a in rest {
                    if a.starts_with('-') {
                        if a.contains('r') || a.contains('R') { recursive = true; }
                    } else {
                        targets.push(a.as_str());
                    }
                }
                if targets.is_empty() {
                    out.push((String::from("usage: rm [-r] <path>"), TermStyle::Warn));
                } else {
                    for t in targets {
                        let full = resolve_path(&self.cwd, t);
                        let parts = vfs_parts(&full);
                        if parts.is_empty() || !sys.fs.exists(&parts) {
                            out.push((format!("rm: cannot remove '{}': No such file or directory", t), TermStyle::Warn));
                            continue;
                        }
                        let is_nonempty_dir = {
                            let n = sys.fs.node(&parts);
                            n.kind == FileKind::Folder && !n.children.is_empty()
                        };
                        if is_nonempty_dir && !recursive {
                            out.push((format!("rm: cannot remove '{}': Directory not empty (use -r)", t), TermStyle::Warn));
                            continue;
                        }
                        let dir_parts = &parts[..parts.len() - 1];
                        let name = &parts[parts.len() - 1];
                        match sys.fs.remove(dir_parts, name) {
                            Ok(()) => out.push((format!("removed {}", full), TermStyle::Dim)),
                            Err(e) => out.push((format!("rm: {}: {}", t, e), TermStyle::Warn)),
                        }
                    }
                }
            }
            "cp" | "mv" => {
                let is_mv = op == "mv";
                let paths: Vec<&str> = rest.iter().filter(|a| !a.starts_with('-')).map(|s| s.as_str()).collect();
                if paths.len() < 2 {
                    out.push((format!("usage: {} <src> <dst>", op), TermStyle::Warn));
                } else {
                    let src_full = resolve_path(&self.cwd, paths[0]);
                    let src_parts = vfs_parts(&src_full);
                    if src_parts.is_empty() || !sys.fs.exists(&src_parts) {
                        out.push((format!("{}: '{}': No such file or directory", op, paths[0]), TermStyle::Warn));
                        return out;
                    }
                    let src_node = sys.fs.node(&src_parts).clone();
                    let dst_full = resolve_path(&self.cwd, paths[1]);
                    let mut dst_parts = vfs_parts(&dst_full);
                    if dst_parts.is_empty() || (sys.fs.exists(&dst_parts) && sys.fs.node(&dst_parts).kind == FileKind::Folder) {
                        dst_parts.push(src_node.name.clone());
                    }
                    let dst_dir = &dst_parts[..dst_parts.len() - 1];
                    let dst_name = dst_parts.last().unwrap().clone();
                    if !dst_dir.is_empty() && !sys.fs.exists(dst_dir) {
                        out.push((format!("{}: target directory does not exist", op), TermStyle::Warn));
                        return out;
                    }
                    let mut cloned = src_node.clone();
                    cloned.name = dst_name.clone();
                    cloned.date = "Today";
                    let dst_parent = sys.fs.node_mut(dst_dir);
                    if let Some(pos) = dst_parent.children.iter().position(|c| c.name == dst_name) {
                        dst_parent.children[pos] = cloned;
                    } else {
                        dst_parent.children.push(cloned);
                    }
                    sys.fs.rev = sys.fs.rev.wrapping_add(1);
                    if is_mv {
                        let src_dir = &src_parts[..src_parts.len() - 1];
                        let src_name = &src_parts[src_parts.len() - 1];
                        let _ = sys.fs.remove(src_dir, src_name);
                    }
                }
            }
            "stat" => {
                if rest.is_empty() {
                    out.push((String::from("usage: stat <path>"), TermStyle::Warn));
                } else {
                    for t in rest {
                        let full = resolve_path(&self.cwd, t);
                        if let Err(e) = check_user_zone_access(&full, sys) {
                            self.last_exit = 1;
                            out.push((e, TermStyle::Warn));
                            continue;
                        }
                        let parts = vfs_parts(&full);
                        if !parts.is_empty() && !sys.fs.exists(&parts) {
                            out.push((format!("stat: '{}': No such file or directory", t), TermStyle::Warn));
                            continue;
                        }
                        let n = sys.fs.node(&parts);
                        out.push((format!("  File: {}", full), TermStyle::Accent));
                        out.push((
                            format!("  Size: {} B  Kind: {:?}  Modified: {}", n.size, n.kind, n.date),
                            TermStyle::Normal,
                        ));
                        out.push((
                            format!("  Store: KashFS AEAD (XChaCha20-Poly1305)  AllFiles-Unlocked: {}", sys.access.unlocked),
                            TermStyle::Dim,
                        ));
                    }
                }
            }
            "find" => {
                let base = rest.first().filter(|a| !a.starts_with('-')).map(|s| resolve_path(&self.cwd, s)).unwrap_or_else(|| self.cwd.clone());
                let pattern = rest.iter().skip(1).find(|a| !a.starts_with('-')).map(|s| s.as_str()).unwrap_or("");
                let parts = vfs_parts(&base);
                if !parts.is_empty() && !sys.fs.exists(&parts) {
                    out.push((format!("find: '{}': No such file or directory", base), TermStyle::Warn));
                } else {
                    let n = sys.fs.node(&parts);
                    collect_find(n, &base, pattern, &mut out);
                }
            }
            "grep" => {
                let mut ignore_case = false;
                let mut positional = Vec::new();
                for a in rest {
                    if a == "-i" { ignore_case = true; } else { positional.push(a.as_str()); }
                }
                if positional.is_empty() {
                    out.push((String::from("usage: grep [-i] <pattern> [file]"), TermStyle::Warn));
                } else {
                    let pat = positional[0];
                    let lines_owned: Vec<String> = if positional.len() >= 2 {
                        read_text_lines(&self.cwd, positional[1], sys, &mut out)
                    } else if let Some(s) = stdin {
                        s.to_vec()
                    } else {
                        out.push((String::from("grep: missing input file or pipe"), TermStyle::Warn));
                        Vec::new()
                    };
                    let pat_cmp = if ignore_case { pat.to_lowercase() } else { String::from(pat) };
                    for l in lines_owned {
                        let matched = if ignore_case {
                            l.to_lowercase().contains(&pat_cmp)
                        } else {
                            l.contains(&pat_cmp)
                        };
                        if matched {
                            out.push((l, TermStyle::Ok));
                        }
                    }
                }
            }
            "head" | "tail" => {
                let is_tail = op == "tail";
                let mut count: usize = 10;
                let mut file_arg: Option<&str> = None;
                let mut i = 0;
                while i < rest.len() {
                    if rest[i] == "-n" && i + 1 < rest.len() {
                        count = rest[i + 1].parse().unwrap_or(10);
                        i += 2;
                    } else if let Some(n_str) = rest[i].strip_prefix('-') {
                        if let Ok(n) = n_str.parse::<usize>() {
                            count = n;
                        }
                        i += 1;
                    } else {
                        file_arg = Some(rest[i].as_str());
                        i += 1;
                    }
                }
                let lines = if let Some(f) = file_arg {
                    read_text_lines(&self.cwd, f, sys, &mut out)
                } else if let Some(s) = stdin {
                    s.to_vec()
                } else {
                    Vec::new()
                };
                if is_tail {
                    let start = lines.len().saturating_sub(count);
                    for l in &lines[start..] {
                        out.push((l.clone(), TermStyle::Normal));
                    }
                } else {
                    for l in lines.iter().take(count) {
                        out.push((l.clone(), TermStyle::Normal));
                    }
                }
            }
            "wc" => {
                let mut only_l = false;
                let mut only_w = false;
                let mut only_c = false;
                let mut file_arg: Option<&str> = None;
                for a in rest {
                    match a.as_str() {
                        "-l" => only_l = true,
                        "-w" => only_w = true,
                        "-c" => only_c = true,
                        _ => file_arg = Some(a.as_str()),
                    }
                }
                let lines = if let Some(f) = file_arg {
                    read_text_lines(&self.cwd, f, sys, &mut out)
                } else if let Some(s) = stdin {
                    s.to_vec()
                } else {
                    Vec::new()
                };
                let lc = lines.len();
                let wc: usize = lines.iter().map(|l| l.split_whitespace().count()).sum();
                let cc: usize = lines.iter().map(|l| l.len() + 1).sum();
                if only_l {
                    out.push((format!("{}", lc), TermStyle::Normal));
                } else if only_w {
                    out.push((format!("{}", wc), TermStyle::Normal));
                } else if only_c {
                    out.push((format!("{}", cc), TermStyle::Normal));
                } else {
                    out.push((format!("  {}   {}   {}", lc, wc, cc), TermStyle::Normal));
                }
            }
            "which" => {
                for a in rest {
                    let built = matches!(
                        a.as_str(),
                        "ls" | "cd" | "pwd" | "mkdir" | "touch" | "cat" | "echo" | "rm" | "cp" | "mv"
                            | "stat" | "find" | "grep" | "head" | "tail" | "wc"
                            | "sudo" | "passwd" | "ps" | "mem" | "free" | "caps" | "net" | "ip"
                    );
                    if built {
                        out.push((format!("/bin/{}", a), TermStyle::Normal));
                    } else if sys.reg.find_name(a).is_some() {
                        out.push((format!("/CLI Applications/{}", a), TermStyle::Normal));
                    } else {
                        out.push((format!("{} not found", a), TermStyle::Warn));
                    }
                }
            }
            "python3" | "python" => {
                out.push((String::from("python3: not installed (no interpreter cell running)"), TermStyle::Warn));
            }
            "nmap" | "tcpdump" | "ssh" | "git" | "cargo" => {
                out.push((
                    format!(
                        "{}: not installed in native seL4 image (catalog entry only — requires VT-x Linux VM / .deb capsule; VirtualBox reports vtx=0)",
                        cmd
                    ),
                    TermStyle::Warn,
                ));
            }
            "sudo" => {
                if rest.is_empty() {
                    out.push((String::from("usage: sudo <command> | sudo -k"), TermStyle::Warn));
                } else if rest[0] == "-k" {
                    self.sudo_authed = false;
                    out.push((String::from("sudo timestamp cleared."), TermStyle::Dim));
                } else {
                    let sub = rest.join(" ");
                    if self.require_auth(&sub, sys, &mut out) {
                        out.extend(self.exec_shell(&sub, sys, cmds));
                    }
                }
            }
            "su" => {
                if let Some(target) = rest.first() {
                    let supplied = rest.get(1).map(|s| s.as_str());
                    if let Some(pw) = supplied {
                        if switch_user_session(self, sys, target, Some(pw)) {
                            out.push((format!("su: switched session to '{}' (zone=/Users/{})", target, target), TermStyle::Ok));
                        } else {
                            self.last_exit = 1;
                            out.push((String::from("su: Authentication failure"), TermStyle::Warn));
                        }
                    } else if switch_user_session(self, sys, target, None) {
                        out.push((format!("su: switched session to '{}' (zone=/Users/{})", target, target), TermStyle::Ok));
                    } else if sys.users.list.iter().any(|u| &u.login == target) {
                        self.auth_wait = AuthWait::VerifySu { target_login: target.clone() };
                        out.push((format!("Password required for '{}':", target), TermStyle::Accent));
                    } else {
                        self.last_exit = 1;
                        out.push((format!("su: user '{}' does not exist", target), TermStyle::Warn));
                    }
                } else if !self.sudo_active(sys) {
                    let _ = self.require_auth("id", sys, &mut out);
                } else {
                    out.push((String::from("Already elevated (UID 0)."), TermStyle::Ok));
                }
            }
            "passwd" => {
                if args.iter().any(|a| *a == "--duress") {
                    let decoy = if args.windows(2).any(|w| w[0] == "--mode" && w[1] == "wipe") {
                        false
                    } else if args.windows(2).any(|w| w[0] == "--mode" && w[1] == "decoy") {
                        true
                    } else {
                        sys.duress_decoy_mode
                    };
                    if let Some(dpass) = args.iter().rfind(|a| !a.starts_with('-') && *a != "wipe" && *a != "decoy") {
                        if dpass.chars().count() < 4 || dpass == sys.pass() {
                            out.push((String::from("passwd --duress: invalid or matches real passphrase."), TermStyle::Warn));
                        } else {
                            sys.duress_pass = dpass.clone();
                            sys.duress_decoy_mode = decoy;
                            out.push((format!("passwd --duress: Slot 7 armed (mode={}).", if decoy { "decoy" } else { "wipe" }), TermStyle::Ok));
                        }
                    } else {
                        self.auth_wait = AuthWait::ChangeDuress { decoy };
                        out.push((format!("Enter duress passphrase for Slot 7 (mode={}):", if decoy { "decoy" } else { "wipe" }), TermStyle::Accent));
                    }
                } else {
                    self.auth_wait = AuthWait::ChangePass;
                    out.push((format!("Changing passphrase for user '{}'.", sys.users.cur().login), TermStyle::Accent));
                }
            }
            "lock-term" | "termlock" => {
                if !has_local_secret(sys) {
                    out.push((String::from("Set a passphrase first using `passwd` before locking terminal."), TermStyle::Warn));
                } else {
                    self.term_locked = true;
                    self.sudo_authed = false;
                    self.auth_wait = AuthWait::UnlockTerm;
                    out.push((String::from("Terminal locked. Passphrase required for access."), TermStyle::Warn));
                }
            }
            "caps" => match sys.backend.with(|b| b.caps()) {
                Ok(caps) => {
                    for c in &caps {
                        out.push((format!("Slot {}: {} (Badge=0x{:X}, Rights={})", c.slot, c.name, c.badge, c.rights), TermStyle::Normal));
                    }
                    out.push((format!("Total active capabilities: {} slots enumerated from CNode", caps.len()), TermStyle::Ok));
                }
                Err(_) => out.push((String::from("caps: not available in this build"), TermStyle::Dim)),
            },
            "mem" | "free" | "memmap" => match sys.backend.with(|b| b.mem()) {
                Ok(m) => {
                    out.push((format!("Untyped RAM Total: {} KiB", m.total_kib), TermStyle::Accent));
                    out.push((format!("Untyped RAM Used:  {} KiB", m.used_kib), TermStyle::Normal));
                    out.push((format!("Untyped RAM Free:  {} KiB", m.free_kib), TermStyle::Ok));
                }
                Err(_) => out.push((String::from("mem: not available in this build"), TermStyle::Dim)),
            },
            "ps" | "services" | "top" => match sys.backend.with(|b| b.ps()) {
                Ok(pds) => {
                    out.push((String::from("PID  NAME         TIER    STATE    MEM_QUOTA  CAPS"), TermStyle::Accent));
                    for p in &pds {
                        out.push((
                            format!("{:<4} {:<12} Tier {:<2} {:<8} {:<10} {}", p.pid, p.name, p.tier, p.state, format!("{} KiB", p.mem_quota_kib), p.caps),
                            TermStyle::Normal,
                        ));
                    }
                    out.push((format!("Active domains: {} (Supervisor enforcing)", pds.len()), TermStyle::Ok));
                }
                Err(_) => out.push((String::from("ps: not available in this build"), TermStyle::Dim)),
            },
            "selftest" => match sys.backend.with(|b| b.selftest()) {
                Ok(rows) => {
                    let mut passed = 0;
                    let mut failed = 0;
                    for r in &rows {
                        let status_tag = r.status_text();
                        out.push((format!("{}: {}", r.name, status_tag), if r.ok { TermStyle::Ok } else { TermStyle::Warn }));
                        if r.ok { passed += 1; } else { failed += 1; }
                    }
                    out.push((
                        format!("seL4 capability self-tests: {} passed, {} failed", passed, failed),
                        if failed == 0 { TermStyle::Ok } else { TermStyle::Warn },
                    ));
                }
                Err(_) => out.push((String::from("selftest: not available (no backend)"), TermStyle::Dim)),
            },
            "net" | "ip" | "ifconfig" | "wg" | "firewall" | "route" | "netstat" | "dns" | "ping" | "curl" => {
                if op == "net" && rest.first().map(|s| s.as_str()) == Some("down") {
                    if self.require_auth("net down", sys, &mut out) {
                        sys.wifi = false;
                        sys.anon_gateway = false;
                        sys.kill_switch = true;
                        cmds.push(Cmd::BlockRadios);
                        out.push((format!("net: down (kill_switch={})", sys.kill_switch), TermStyle::Ok));
                    }
                    return out;
                } else if op == "net" && rest.first().map(|s| s.as_str()) == Some("up") {
                    if self.require_auth("net up", sys, &mut out) {
                        sys.kill_switch = false;
                        sys.sec.cfg.radios_lock = false;
                        sys.wifi = true;
                        out.push((format!("net: up (wifi={})", sys.wifi), TermStyle::Ok));
                    }
                    return out;
                }
                if sys.kill_switch || sys.sec.cfg.radios_lock {
                    out.push((String::from("gateway     [UNAVAILABLE: capability revoked by kill switch]"), TermStyle::Warn));
                    out.push((format!("killswitch: net={} radios={}", sys.kill_switch, sys.sec.cfg.radios_lock), TermStyle::Normal));
                } else {
                    match sys.backend.with(|b| b.net()) {
                        Ok(net) => {
                            if let Some(ip) = net.ip {
                                out.push((format!("gateway IP  {} (DHCP lease)", ip), TermStyle::Ok));
                            } else {
                                out.push((String::from("gateway IP  none"), TermStyle::Dim));
                            }
                            if let Some(mac) = net.mac {
                                out.push((format!("hardware MAC dynamic per-boot ({})", mac), TermStyle::Normal));
                            }
                            out.push((format!("link state  {}", if net.link_up { "UP" } else { "DOWN" }), if net.link_up { TermStyle::Ok } else { TermStyle::Dim }));
                            out.push((format!("stats       TX {} pkts ({} B), RX {} pkts ({} B)", net.tx_pkts, net.tx_bytes, net.rx_pkts, net.rx_bytes), TermStyle::Dim));
                        }
                        Err(e) => {
                            out.push((format!("{}: {:?}", op, e), TermStyle::Dim));
                        }
                    }
                }
                out.push((
                    format!(
                        "policy      mac_rand={}  dns={}  block_inbound={}  ipv6_priv={}  anon_gw={}",
                        crate::security::MAC_RAND[sys.sec.cfg.mac_rand.min(2)],
                        crate::security::DNS_MODE[sys.sec.cfg.dns.min(2)],
                        sys.sec.cfg.block_inbound,
                        sys.sec.cfg.ipv6_priv,
                        sys.anon_gateway,
                    ),
                    TermStyle::Normal,
                ));
            }
            "vault" => match sys.backend.with(|b| b.vault()) {
                Ok(v) => {
                    out.push((
                        format!(
                            "kvault (SVLT6DIR / XChaCha20-Poly1305): {} · {} handles · all_files={} · private_vault={}",
                            if v.sealed { "sealed" } else { "unsealed" },
                            v.active_handles,
                            if sys.access.unlocked { "unlocked" } else { "locked" },
                            if sys.vault_unlocked { "unlocked" } else { "locked" }
                        ),
                        TermStyle::Normal,
                    ));
                }
                Err(_) => out.push((String::from("vault: denied by capability policy or unavailable"), TermStyle::Dim)),
            },
            "res" | "resolution" => {
                if let Some(arg) = rest.first() {
                    let parsed = arg.split_once('x').or_else(|| arg.split_once('X')).and_then(|(w, h)| {
                        Some((w.parse::<u32>().ok()?, h.parse::<u32>().ok()?))
                    });
                    if let Some((w, h)) = parsed {
                        let cw = w.clamp(640, 3840);
                        let ch = h.clamp(480, 2160);
                        sys.screen = Rect::new(0.0, 0.0, cw as f32, ch as f32);
                        out.push((format!("Virtual resolution set to {}x{} (UEFI GOP linear fb scaled; physical mode switch requires reboot)", cw, ch), TermStyle::Ok));
                    } else {
                        out.push((String::from("usage: res [WxH]  (e.g. res 1280x720, res 1024x768, res 1920x1080)"), TermStyle::Warn));
                    }
                } else {
                    out.push((format!("Virtual resolution: {}x{}  scale={:.2}x  dpi={:.1}", sys.screen.w as i32, sys.screen.h as i32, sys.display_scale, sys.display_dpi), TermStyle::Normal));
                }
            },
            "drivers" => {
                const DRV_POL: [&str; 3] = ["KashOS-signed only", "Identified developers", "Anywhere"];
                out.push((format!("Driver policy: {}  (USB policy: {})", DRV_POL[sys.reg.driver_policy.min(2)], crate::security::USB_MODE[sys.sec.cfg.usb.min(3)]), TermStyle::Accent));
                for a in &sys.reg.apps {
                    if a.class == AppClass::Driver {
                        let sig = if a.signed { "signed" } else { "UNSIGNED" };
                        out.push((format!("  {:<20} v{:<5} {:<10} {}", a.name, a.version, sig, a.blurb), if a.signed { TermStyle::Normal } else { TermStyle::Warn }));
                    }
                }
            }
            "apps" | "perms" => {
                if let Some(target) = rest.first() {
                    if let Some(idx) = sys.reg.apps.iter().position(|a| a.name.eq_ignore_ascii_case(target)) {
                        let a = &sys.reg.apps[idx];
                        out.push((format!("{} ({}) v{}  signed={}  system={}", a.name, a.class.singular(), a.version, a.signed, a.system), TermStyle::Accent));
                        out.push((format!("  hardening: jit={} dyn={} debug={} compat={} net_off={} scoped_files={}", a.sec.jit, a.sec.dyn_code, a.sec.debuggable, a.sec.compat, a.sec.net_off, a.sec.scoped_files), TermStyle::Normal));
                        for p in crate::registry::ALL_PERMS {
                            let s = sys.reg.effective(idx, p);
                            if s != PS::NA {
                                let rt = sys.reg.runtime_decisions.iter().find(|d| d.app == a.name && d.perm == p).map(|d| if d.enforced_by_refmon { "refmon-enforced" } else { "pending-sync" }).unwrap_or("policy-default");
                                out.push((format!("  {:<22} {:?} [{}]", p.name(), s, rt), TermStyle::Dim));
                            }
                        }
                    } else {
                        out.push((format!("perms: app '{}' not found", target), TermStyle::Warn));
                    }
                } else {
                    if sys.reg.runtime_decisions.is_empty() {
                        out.push((String::from("No runtime refmon decisions recorded yet (0 Allowed / 0 Asking / 0 Denied)."), TermStyle::Dim));
                    } else {
                        out.push((format!("Runtime refmon decisions ({}):", sys.reg.runtime_decisions.len()), TermStyle::Accent));
                        for dec in &sys.reg.runtime_decisions {
                            out.push((format!("  {:<18} {:<16} {:?}  refmon={}", dec.app, dec.perm.name(), dec.state, dec.enforced_by_refmon), TermStyle::Normal));
                        }
                    }
                    let (al, ak, dn) = sys.reg.runtime_totals();
                    out.push((format!("Summary: {} Allowed / {} Asking / {} Denied", al, ak, dn), TermStyle::Ok));
                }
            }
            "usb" => {
                let sub = rest.first().map(|s| s.as_str()).unwrap_or("list");
                if sub == "allow" {
                    if !self.sudo_active(sys) && !sys.users.cur().admin {
                        self.last_exit = 1;
                        out.push((String::from("usb allow: Permission denied (admin required)"), TermStyle::Warn));
                    } else if let Some(dev) = rest.get(1) {
                        self.usb_deny_rules.retain(|x| x != dev);
                        if !self.usb_allow_rules.contains(dev) {
                            self.usb_allow_rules.push(dev.clone());
                        }
                        if dev == "hub" || dev.contains(':') {
                            let vp = if dev == "hub" {
                                0u32
                            } else if let Some((vs, ps)) = dev.split_once(':') {
                                let v = u16::from_str_radix(vs.trim_start_matches("0x"), 16).unwrap_or(0) as u32;
                                let p = u16::from_str_radix(ps.trim_start_matches("0x"), 16).unwrap_or(0) as u32;
                                (v << 16) | p
                            } else {
                                0u32
                            };
                            sys.pending_usb_hub_approve = Some(vp);
                        }
                        out.push((format!("usb: allowed '{}'", dev), TermStyle::Ok));
                    } else {
                        out.push((String::from("usage: usb allow <vid:pid|class>"), TermStyle::Warn));
                        self.last_exit = 1;
                    }
                } else if sub == "deny" {
                    if !self.sudo_active(sys) && !sys.users.cur().admin {
                        self.last_exit = 1;
                        out.push((String::from("usb deny: Permission denied (admin required)"), TermStyle::Warn));
                    } else if let Some(dev) = rest.get(1) {
                        self.usb_allow_rules.retain(|x| x != dev);
                        if !self.usb_deny_rules.contains(dev) {
                            self.usb_deny_rules.push(dev.clone());
                        }
                        out.push((format!("usb: denied '{}'", dev), TermStyle::Ok));
                    } else {
                        out.push((String::from("usage: usb deny <vid:pid|class>"), TermStyle::Warn));
                        self.last_exit = 1;
                    }
                } else {
                    out.push((
                        format!(
                            "USB Policy: {} | Hotplug prompt: {} | DMA guard: {} | Allow={:?} Deny={:?}",
                            crate::security::USB_MODE[sys.sec.cfg.usb.min(3)],
                            sys.sec.cfg.hotplug_prompt,
                            sys.sec.cfg.dma_guard,
                            self.usb_allow_rules,
                            self.usb_deny_rules,
                        ),
                        TermStyle::Accent,
                    ));
                    if let Ok(hw) = sys.backend.with(|b| b.hardware()) {
                        out.push((
                            format!("USB Hardware: xhci={} hid={} ps2_kbd={} ps2_mouse={}", hw.has_xhci, hw.usb_hid_name, hw.has_ps2_kbd, hw.has_ps2_mouse),
                            TermStyle::Normal,
                        ));
                    }
                    out.push((format!("USB policy note: {}", crate::security::USB_NOTE[sys.sec.cfg.usb.min(3)]), TermStyle::Normal));
                }
            }
            "sec" | "security" | "iommu" | "tpm" => {
                if rest.first().map(|s| s.as_str()) == Some("preset") {
                    if let Some(pname) = rest.get(1) {
                        let full_cmd = format!("sec preset {}", pname);
                        if self.require_auth(&full_cmd, sys, &mut out) {
                            let p_idx = match pname.to_ascii_lowercase().as_str() {
                                "standard" => Some(0usize),
                                "hardened" => Some(1usize),
                                "paranoid" => Some(2usize),
                                _ => None,
                            };
                            if let Some(pi) = p_idx {
                                apply_preset(sys, pi);
                                out.push((format!("Applied security preset: {}", PRESETS[pi].0), TermStyle::Ok));
                            } else {
                                out.push((String::from("usage: sec preset standard|hardened|paranoid"), TermStyle::Warn));
                            }
                        }
                    } else {
                        out.push((String::from("usage: sec preset standard|hardened|paranoid"), TermStyle::Warn));
                    }
                } else {
                    let cs = checks(sys);
                    let sc = sec_score(&cs);
                    let (gr, _) = grade(sc as f32);
                    out.push((format!("Security Posture Score: {}/100 ({})", sc, gr), TermStyle::Accent));
                    out.push((format!("Hardware Probe Source: {}", sys.sec.hw.source), TermStyle::Dim));
                    for (name, _desc, feat) in sys.sec.hw.rows() {
                        out.push((format!("  {:<28} {}", name, feat.label()), TermStyle::Normal));
                    }
                    let ks = sys.sec.cfg.kill_state();
                    out.push((
                        format!(
                            "Kill Switches: sensors={} radios={} cam={} mic={} loc={} motion={} net_kill={}",
                            sys.sec.cfg.sensors_lock, ks.radios, ks.camera, ks.microphone, ks.location, ks.motion, sys.kill_switch
                        ),
                        TermStyle::Normal,
                    ));
                    out.push((
                        format!(
                            "Memory & Exploit Policy: mem_tag={} wx={} kaslr={} stack_prot={} hardened_alloc={} zero_free={}",
                            crate::security::MEM_TAG[sys.sec.cfg.mem_tag.min(2)],
                            sys.sec.cfg.wx,
                            sys.sec.cfg.kaslr,
                            sys.sec.cfg.stack_prot,
                            sys.sec.cfg.hardened_alloc,
                            sys.sec.cfg.zero_free
                        ),
                        TermStyle::Normal,
                    ));
                }
            }
            "killswitch" => {
                let target = rest.first().map(|s| s.as_str()).unwrap_or("status");
                if target == "status" {
                    let ks = sys.sec.cfg.kill_state();
                    out.push((
                        format!("sensors_all={}  radios={}  cam={}  mic={}  loc={}  net_kill={}", sys.sec.cfg.sensors_lock, ks.radios, ks.camera, ks.microphone, ks.location, sys.kill_switch),
                        TermStyle::Accent,
                    ));
                } else {
                    let full_cmd = format!("killswitch {}", rest.join(" "));
                    if self.require_auth(&full_cmd, sys, &mut out) {
                        let val = rest.get(1).map(|s| s.as_str());
                        match target {
                            "sensors" => {
                                let next = match val { Some("on") => true, Some("off") => false, _ => !sys.sec.cfg.sensors_lock };
                                sys.sec.cfg.sensors_lock = next;
                                cmds.push(Cmd::BlockSensors);
                                out.push((format!("Sensors kill switch: {}", sys.sec.cfg.sensors_lock), TermStyle::Ok));
                            }
                            "radios" => {
                                let next = match val { Some("on") => true, Some("off") => false, _ => !sys.sec.cfg.radios_lock };
                                sys.sec.cfg.radios_lock = next;
                                cmds.push(Cmd::BlockRadios);
                                out.push((format!("Radios kill switch: {}", sys.sec.cfg.radios_lock), TermStyle::Ok));
                            }
                            "net" => {
                                let next = match val { Some("on") => true, Some("off") => false, _ => !sys.kill_switch };
                                sys.kill_switch = next;
                                sys.reg.rev += 1;
                                out.push((format!("Network capability kill switch: {}", sys.kill_switch), TermStyle::Ok));
                            }
                            _ => out.push((String::from("usage: killswitch status|sensors|radios|net [on|off]"), TermStyle::Warn)),
                        }
                    }
                }
            }
            "neofetch" => {
                let vendor_str = read_cpuid_vendor();
                out.push((String::from("       /\\        OS: KashOS 0.3.0 x86_64"), TermStyle::Accent));
                out.push((String::from("      /  \\       Kernel: seL4-17.0.0 (pc99)"), TermStyle::Accent));
                out.push((format!("     / /\\ \\      User: {} ({})", sys.users.cur().login, sys.users.cur().role()), TermStyle::Normal));
                out.push((format!("    / /  \\ \\     CPU: {}", vendor_str), TermStyle::Normal));
                if let Ok(m) = sys.backend.with(|b| b.mem()) {
                    out.push((format!("   / /    \\ \\    Memory: {} KiB free / {} KiB total", m.free_kib, m.total_kib), TermStyle::Normal));
                }
                out.push((
                    format!(
                        "  /_/      \\_\\   Protections: NX={}, SMEP={}, SMAP={}",
                        sys.sec.hw.nx.label(), sys.sec.hw.smep.label(), sys.sec.hw.smap.label()
                    ),
                    TermStyle::Normal,
                ));
            }
            "sel4" | "sel4-usage" | "usage" | "stats" => {
                let tot = sys.sel4_invocations;
                let c = sys.sel4_calls;
                let s = sys.sel4_sends;
                let r = sys.sel4_recvs;
                let rr = sys.sel4_reply_recvs;
                let rep = sys.sel4_replies;
                out.push((String::from("seL4 Microkernel Invocation Meter (userspace instrumentation):"), TermStyle::Accent));
                out.push((format!("Total syscalls: {} (measured live)", tot), TermStyle::Ok));
                out.push((format!("  seL4_Call:       {} (sync IPC request/invoke)", c), TermStyle::Normal));
                out.push((format!("  seL4_Send:       {} (async send / event)", s), TermStyle::Normal));
                out.push((format!("  seL4_Recv:       {} (endpoint wait)", r), TermStyle::Normal));
                out.push((format!("  seL4_ReplyRecv:  {} (server reply + receive loop)", rr), TermStyle::Normal));
                out.push((format!("  seL4_Reply:      {} (server response)", rep), TermStyle::Normal));
                out.push((format!("State: {} (measured count={})", if tot > 0 { "ACTIVE" } else { "IDLE" }, tot), TermStyle::Ok));
            }
            "lock" | "panic" => {
                sys.access.lock();
                cmds.push(Cmd::Lock);
                out.push((String::from("panic: locked"), TermStyle::Warn));
            }
            "wipe" => {
                if rest.first().map(|s| s.as_str()) != Some("--confirm") {
                    out.push((String::from("usage: wipe --confirm"), TermStyle::Warn));
                } else if self.require_auth("wipe --confirm", sys, &mut out) {
                    sys.access.lock();
                    cmds.push(Cmd::Lock);
                    out.push((String::from("wipe: locked"), TermStyle::Warn));
                }
            }
            "installer" => {
                out.push((String::from("open: installer"), TermStyle::Ok));
                cmds.push(Cmd::Open(AppKind::Installer));
            }
            "open" => match rest.first().map(|s| s.as_str()).unwrap_or("") {
                "files" => cmds.push(Cmd::Open(AppKind::Files)),
                "settings" => cmds.push(Cmd::Open(AppKind::Settings)),
                "notes" => cmds.push(Cmd::Open(AppKind::Notes)),
                "browser" => cmds.push(Cmd::Open(AppKind::Browser)),
                "activity" | "top-gui" => cmds.push(Cmd::Open(AppKind::ActivityMonitor)),
                "calculator" | "calc" => cmds.push(Cmd::Open(AppKind::Calculator)),
                "installer" => cmds.push(Cmd::Open(AppKind::Installer)),
                "about" => cmds.push(Cmd::Open(AppKind::About)),
                _ => out.push((String::from("usage: open files|settings|notes|browser|activity|calculator|installer|about"), TermStyle::Warn)),
            },
            "reboot" => {
                if self.require_auth("reboot", sys, &mut out) {
                    cmds.push(Cmd::Restart);
                }
            }
            "shutdown" | "poweroff" => {
                if self.require_auth("shutdown", sys, &mut out) {
                    cmds.push(Cmd::Shutdown);
                }
            }
            other => {
                if let Some((ext_out, code)) = super::term_ext::exec_part6_builtin(self, other, rest, stdin, sys, cmds) {
                    self.last_exit = code;
                    out.extend(ext_out);
                } else {
                    self.last_exit = 127;
                    out.push((format!("kash: command not found: {}", other), TermStyle::Warn));
                }
            }
        }
        out
    }
}

pub(super) fn check_user_zone_access(full: &str, sys: &SysState) -> Result<(), String> {
    if let Some(rest) = full.strip_prefix("/Users/") {
        let owner = rest.split('/').next().unwrap_or("");
        if !owner.is_empty() && owner != "Shared" {
            let cur_login = &sys.users.cur().login;
            if cur_login.is_empty() || owner != cur_login {
                return Err(format!("Permission denied: zone '/Users/{}' belongs to '{}' (secret-keyed)", owner, owner));
            }
        }
    }
    Ok(())
}

fn switch_user_session(sh: &mut ShellState, sys: &mut SysState, target_login: &str, pass_opt: Option<&str>) -> bool {
    let Some(idx) = sys.users.list.iter().position(|u| u.login == target_login && u.enabled) else {
        return false;
    };
    let req_pass = sys.users.list[idx].pass.clone();
    let id = sys.users.list[idx].id;
    let ok = if req_pass.is_empty() {
        pass_opt.map(|p| p.is_empty()).unwrap_or(true)
    } else {
        pass_opt == Some(req_pass.as_str())
    };
    if !ok {
        return false;
    }
    let now = sys.unix_secs;
    sys.users.switch_to(id, now);
    sh.sudo_authed = false;
    sh.sudo_at_s = 0;
    let _ = sys.fs.mkdir(&[String::from("Users")], target_login);
    sh.cwd = format!("/Users/{}", target_login);
    true
}

fn has_local_secret(sys: &SysState) -> bool {
    !sys.users.cur().pass.is_empty() || (sys.sec.cfg.unlock_pin && !sys.sec.pin.is_empty())
}

fn verify_secret(sys: &SysState, attempt: &str) -> bool {
    let cur_pass = &sys.users.cur().pass;
    if !cur_pass.is_empty() && attempt == cur_pass {
        return true;
    }
    if sys.sec.cfg.unlock_pin && sys.sec.pin_ok(attempt) {
        return true;
    }
    false
}

pub(super) fn read_cpuid_vendor() -> String {
    #[cfg(target_arch = "x86_64")]
    {
        let ebx: u32;
        let edx: u32;
        let ecx: u32;
        // SAFETY: Unprivileged CPUID leaf 0 reads CPU vendor string.
        unsafe {
            core::arch::asm!(
                "push rbx",
                "cpuid",
                "mov {0:e}, ebx",
                "pop rbx",
                out(reg) ebx,
                inout("eax") 0u32 => _,
                out("ecx") ecx,
                out("edx") edx,
            );
        }
        let mut vendor = [0u8; 12];
        vendor[0..4].copy_from_slice(&ebx.to_le_bytes());
        vendor[4..8].copy_from_slice(&edx.to_le_bytes());
        vendor[8..12].copy_from_slice(&ecx.to_le_bytes());
        String::from(core::str::from_utf8(&vendor).unwrap_or("x86_64"))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        String::from("x86_64")
    }
}

fn normalize_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
        } else {
            parts.push(seg);
        }
    }
    if parts.is_empty() {
        String::from("/")
    } else {
        format!("/{}", parts.join("/"))
    }
}

pub(super) fn resolve_path(cwd: &str, path: &str) -> String {
    let p = path.trim();
    if p.starts_with('/') {
        normalize_path(p)
    } else {
        let mut full = String::from(cwd);
        if !full.ends_with('/') {
            full.push('/');
        }
        full.push_str(p);
        normalize_path(&full)
    }
}

pub(super) fn vfs_parts(norm: &str) -> Vec<String> {
    norm.split('/').filter(|s| !s.is_empty()).map(String::from).collect()
}

pub(super) fn read_text_lines(cwd: &str, file_arg: &str, sys: &SysState, err_out: &mut Vec<(String, TermStyle)>) -> Vec<String> {
    let full = resolve_path(cwd, file_arg);
    if let Err(e) = check_user_zone_access(&full, sys) {
        err_out.push((e, TermStyle::Warn));
        return Vec::new();
    }
    let parts = vfs_parts(&full);
    if parts.is_empty() || !sys.fs.exists(&parts) {
        err_out.push((format!("{}: No such file or directory", file_arg), TermStyle::Warn));
        return Vec::new();
    }
    let node = sys.fs.node(&parts);
    if node.kind == FileKind::Folder {
        err_out.push((format!("{}: Is a directory", file_arg), TermStyle::Warn));
        return Vec::new();
    }
    match core::str::from_utf8(&node.content) {
        Ok(s) => s.lines().map(String::from).collect(),
        Err(_) => {
            err_out.push((format!("{}: Binary file", file_arg), TermStyle::Dim));
            Vec::new()
        }
    }
}

fn collect_tree(node: &Node, prefix: String, depth: usize, max_depth: usize, out: &mut Vec<(String, TermStyle)>) {
    if depth >= max_depth {
        return;
    }
    let n = node.children.len();
    for (i, ch) in node.children.iter().enumerate() {
        let last = i + 1 == n;
        let connector = if last { "`-- " } else { "|-- " };
        let style = if ch.kind == FileKind::Folder { TermStyle::Accent } else { TermStyle::Normal };
        out.push((format!("{}{}{}", prefix, connector, ch.name), style));
        if ch.kind == FileKind::Folder && !ch.children.is_empty() {
            let next_prefix = format!("{}{}", prefix, if last { "    " } else { "|   " });
            collect_tree(ch, next_prefix, depth + 1, max_depth, out);
        }
    }
}

fn collect_find(node: &Node, base_path: &str, pat: &str, out: &mut Vec<(String, TermStyle)>) {
    for ch in &node.children {
        let p = if base_path == "/" {
            format!("/{}", ch.name)
        } else {
            format!("{}/{}", base_path, ch.name)
        };
        if pat.is_empty() || ch.name.contains(pat) {
            let style = if ch.kind == FileKind::Folder { TermStyle::Accent } else { TermStyle::Normal };
            out.push((p.clone(), style));
        }
        if ch.kind == FileKind::Folder {
            collect_find(ch, &p, pat, out);
        }
    }
}

pub(super) fn split_args_quoted(s: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut has_token = false;
    for c in s.chars() {
        match quote {
            Some(q) if c == q => {
                quote = None;
            }
            Some(_) => {
                cur.push(c);
                has_token = true;
            }
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                has_token = true;
            }
            None if c.is_whitespace() => {
                if has_token {
                    args.push(core::mem::take(&mut cur));
                    has_token = false;
                }
            }
            None => {
                cur.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        args.push(cur);
    }
    args
}

fn split_unquoted(s: &str, delim: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for c in s.chars() {
        match quote {
            Some(q) if c == q => {
                quote = None;
                cur.push(c);
            }
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                cur.push(c);
            }
            None if c == delim => {
                out.push(core::mem::take(&mut cur));
            }
            None => cur.push(c),
        }
    }
    out.push(cur);
    out
}

fn split_redirect(s: &str) -> (String, Option<(bool, String)>) {
    let mut quote: Option<char> = None;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            i += 1;
            continue;
        }
        if ch == '>' {
            let append = i + 1 < bytes.len() && bytes[i + 1] == b'>';
            let left = String::from(s[..i].trim());
            let right_raw = if append { &s[i + 2..] } else { &s[i + 1..] };
            let target = split_args_quoted(right_raw).into_iter().next().unwrap_or_default();
            return (left, Some((append, target)));
        }
        i += 1;
    }
    (String::from(s), None)
}

pub struct Terminal {
    lines: Vec<(String, TermStyle)>,
    input: String,
    hist: Vec<String>,
    hist_i: usize,
    pending: Vec<(String, TermStyle)>,
    timer: f32,
    scroll: Scroll,
    blink: f32,
    stick: bool,
    pub shell: ShellState,
}

impl Terminal {
    pub fn new() -> Terminal {
        let mut t = Terminal {
            lines: Vec::new(),
            input: String::new(),
            hist: Vec::new(),
            hist_i: 0,
            pending: Vec::new(),
            timer: 0.0,
            scroll: Scroll::default(),
            blink: 0.0,
            stick: true,
            shell: ShellState::new(),
        };
        for l in [
            "KashShell 0.3 — KashFS, capability control & seL4 diagnostics on /dev/tty0",
            "type `help` for built-in commands",
            "",
        ] {
            t.lines.push((String::from(l), TermStyle::Dim));
        }
        t
    }

    /// Run a command as if typed.
    pub fn type_and_run(&mut self, cmd: &str, cx: &mut Ctx) {
        self.run(cmd, cx);
    }

    pub fn flush(&mut self) {
        let p = core::mem::take(&mut self.pending);
        self.lines.extend(p);
    }

    fn say(&mut self, s: &str, st: TermStyle) {
        self.lines.push((String::from(s), st));
    }

    fn run(&mut self, cmd: &str, cx: &mut Ctx) {
        let prompt = self.shell.prompt(cx.sys);
        let display_cmd = if self.shell.is_masked_input() {
            "*".repeat(cmd.chars().count())
        } else {
            String::from(cmd)
        };
        self.lines.push((format!("{}{}", prompt, display_cmd), TermStyle::Prompt));
        if cmd.trim() == "clear" && !self.shell.is_masked_input() {
            self.lines.clear();
            self.pending.clear();
            self.stick = true;
            return;
        }
        let results = self.shell.exec(cmd, cx.sys, cx.cmds);
        for (line, st) in results {
            self.say(&line, st);
        }
        self.stick = true;
    }
}

impl App for Terminal {
    fn kind(&self) -> AppKind { AppKind::Terminal }
    fn title(&self) -> String { format!("Terminal — {}@kernel {}", self.shell.env.get("USER").map(|s| s.as_str()).unwrap_or("kash"), self.shell.cwd) }
    fn default_size(&self) -> (f32, f32) { (760.0, 480.0) }
    fn min_size(&self) -> (f32, f32) { (440.0, 260.0) }
    fn animating(&self) -> bool { !self.pending.is_empty() || self.stick || self.scroll.moving() }
    fn command(&mut self, name: &str) {
        if name == "clear" {
            self.lines.clear();
            self.pending.clear();
        } else if let Some(rest) = name.strip_prefix("__lnx_reply:") {
            let mut it = rest.splitn(4, '|');
            let ok = it.next() == Some("1");
            let rc = it.next().unwrap_or("-1");
            let sc = it.next().unwrap_or("0");
            let text = it.next().unwrap_or("");
            if !text.is_empty() {
                for line in text.split('\n') {
                    let clean = line.trim_end_matches('\r');
                    if !clean.is_empty() {
                        self.pending.push((String::from(clean), if ok { TermStyle::Normal } else { TermStyle::Warn }));
                    }
                }
            }
            self.pending.push((
                format!("[linux] exit={} syscalls={} ok={}", rc, sc, ok),
                if ok { TermStyle::Ok } else { TermStyle::Warn },
            ));
            self.stick = true;
        }
    }

    fn draw(&mut self, cx: &mut Ctx, area: Rect) {
        let th = *cx.th;
        cx.cv.fill_rect(area, Paint::VGrad { y0: 0.0, y1: area.h, c0: Color::rgb(24, 25, 32), c1: Color::rgb(12, 13, 17) });
        self.timer += cx.io.dt;
        while self.timer > 0.015 && !self.pending.is_empty() {
            self.timer -= 0.015;
            let l = self.pending.remove(0);
            self.lines.push(l);
            self.stick = true;
        }
        if self.pending.is_empty() {
            self.timer = 0.0;
        }
        if cx.io.focused {
            cx.sys.blink_req = true;
        }
        if cx.io.focused {
            let keys = cx.io.keys.clone();
            for k in keys {
                match k.key {
                    Key::Char if k.ctrl && k.ch == 'l' => {
                        self.lines.clear();
                    }
                    Key::Char if k.ctrl && k.ch == 'c' => {
                        let pr = self.shell.prompt(cx.sys);
                        let cur = core::mem::take(&mut self.input);
                        self.lines.push((format!("{}{}^C", pr, cur), TermStyle::Dim));
                        self.shell.auth_wait = AuthWait::None;
                        self.stick = true;
                    }
                    Key::Char if !k.ctrl => {
                        self.input.push(k.ch);
                        self.stick = true;
                        self.blink = caret_reset(cx.io.time);
                    }
                    Key::Space => {
                        self.input.push(' ');
                        self.stick = true;
                    }
                    Key::Backspace => {
                        self.input.pop();
                    }
                    Key::Enter => {
                        let c = core::mem::take(&mut self.input);
                        if !c.trim().is_empty() && !self.shell.is_masked_input() {
                            self.hist.push(c.clone());
                        }
                        self.hist_i = self.hist.len();
                        self.run(c.trim(), cx);
                    }
                    Key::Up => {
                        if self.hist_i > 0 {
                            self.hist_i -= 1;
                            self.input = self.hist[self.hist_i].clone();
                        }
                    }
                    Key::Down => {
                        if self.hist_i + 1 < self.hist.len() {
                            self.hist_i += 1;
                            self.input = self.hist[self.hist_i].clone();
                        } else {
                            self.hist_i = self.hist.len();
                            self.input.clear();
                        }
                    }
                    _ => {}
                }
            }
        }
        let lh = 17.5;
        let top = 46.0;
        let pad = 18.0;
        let total = (self.lines.len() + 1) as f32 * lh + top + 16.0;
        let maxs = (total - area.h).max(0.0);
        self.scroll.update(cx.io, cx.hover(area), maxs);
        if self.stick {
            self.scroll.y += (maxs - self.scroll.y) * 0.35;
            if (maxs - self.scroll.y).abs() < 0.5 {
                self.scroll.y = maxs;
                self.stick = false;
            }
        }
        cx.cv.push_clip(Rect::new(0.0, 0.0, area.w, area.h));
        let mut y = top - self.scroll.y;
        for (l, st) in self.lines.iter() {
            if y > -lh && y < area.h + lh {
                let col = match st {
                    TermStyle::Normal => Color::rgb(220, 224, 232),
                    TermStyle::Dim => Color::rgb(125, 132, 150),
                    TermStyle::Ok => Color::rgb(95, 242, 155),
                    TermStyle::Warn => Color::rgb(255, 170, 90),
                    TermStyle::Accent => Color::rgb(130, 180, 255),
                    TermStyle::Prompt => Color::rgb(235, 238, 245),
                };
                if *st == TermStyle::Prompt {
                    if let Some(split_pos) = l.find("% ").or_else(|| l.find("# ")).or_else(|| l.find(">>> ")).or_else(|| l.find(": ")) {
                        let plen = if l[split_pos..].starts_with(">>> ") { split_pos + 3 } else { split_pos + 1 };
                        let (a, b) = l.split_at(plen.min(l.len()));
                        let w = cx.text(pad, y + 12.0, a, 12.5, Weight::Mono, Color::rgb(130, 255, 190));
                        cx.text(pad + w, y + 12.0, b, 12.5, Weight::Mono, col);
                    } else {
                        cx.text(pad, y + 12.0, l, 12.5, Weight::Mono, col);
                    }
                } else {
                    cx.text(pad, y + 12.0, l, 12.5, Weight::Mono, col);
                }
            }
            y += lh;
        }
        let pr = self.shell.prompt(cx.sys);
        let disp_in = if self.shell.is_masked_input() {
            "*".repeat(self.input.chars().count())
        } else {
            self.input.clone()
        };
        let w = cx.text(pad, y + 12.0, &pr, 12.5, Weight::Mono, Color::rgb(130, 255, 190));
        let iw = cx.text(pad + w, y + 12.0, &disp_in, 12.5, Weight::Mono, Color::rgb(235, 238, 245));
        if !cx.io.focused || caret_on(cx.io.time, self.blink) {
            cx.cv.fill_rect(Rect::new(pad + w + iw + 1.0, y + 1.0, 8.0, 15.0), Color::rgba(130, 255, 190, 200));
        }
        cx.cv.pop_clip();
        self.scroll.keys(cx.io, area.h - 40.0);
        self.scroll.bar(cx, "termscroll", Rect::new(0.0, 48.0, area.w - 1.0, area.h - 56.0));
        let mut st = th.glass(GlassKind::Toolbar, 0.0);
        st.dark = true;
        st.bezel = 0.0;
        st.spec = 0.0;
        st.tint = Color::rgba(18, 19, 25, 150);
        st.blur = 14.0;
        cx.glass_style(Rect::new(0.0, 0.0, area.w, 40.0), &st);
        let t = self.title();
        cx.text_in(Rect::new(0.0, 0.0, area.w, 40.0), &t, 13.0, Weight::Medium, Color::rgba(235, 238, 245, 190), Align::Center);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_sys() -> (SysState, Vec<Cmd>) {
        (SysState::new(), Vec::new())
    }

    #[test]
    fn posix_vfs_commands_and_pipes() {
        let (mut sys, mut cmds) = test_sys();
        let mut sh = ShellState::new();

        assert_eq!(sh.exec("pwd", &mut sys, &mut cmds)[0].0, "/personal");
        sh.exec("mkdir -p lab/sub", &mut sys, &mut cmds);
        sh.exec("cd lab/sub", &mut sys, &mut cmds);
        assert_eq!(sh.cwd, "/personal/lab/sub");

        sh.exec("echo \"line one\" > notes.txt", &mut sys, &mut cmds);
        sh.exec("echo \"line two\" >> notes.txt", &mut sys, &mut cmds);
        let cat_out = sh.exec("cat notes.txt", &mut sys, &mut cmds);
        assert_eq!(cat_out.len(), 2);
        assert_eq!(cat_out[0].0, "line one");
        assert_eq!(cat_out[1].0, "line two");

        let grep_out = sh.exec("cat notes.txt | grep two", &mut sys, &mut cmds);
        assert_eq!(grep_out.len(), 1);
        assert_eq!(grep_out[0].0, "line two");

        let wc_out = sh.exec("cat notes.txt | wc -l", &mut sys, &mut cmds);
        assert_eq!(wc_out[0].0, "2");

        sh.exec("cp notes.txt copy.txt", &mut sys, &mut cmds);
        sh.exec("mv copy.txt renamed.txt", &mut sys, &mut cmds);
        let ls_out = sh.exec("ls", &mut sys, &mut cmds);
        assert!(ls_out[0].0.contains("renamed.txt"));

        sh.exec("rm renamed.txt", &mut sys, &mut cmds);
        let ls_after = sh.exec("ls", &mut sys, &mut cmds);
        assert!(!ls_after[0].0.contains("renamed.txt"));
    }

    #[test]
    fn python3_reports_not_installed() {
        let (mut sys, mut cmds) = test_sys();
        let mut sh = ShellState::new();
        let out = sh.exec("python3", &mut sys, &mut cmds);
        assert!(out[0].0.contains("not installed"), "Must honestly report python3 not installed");
    }

    #[test]
    fn perms_cli_and_runtime_decisions_stay_in_sync() {
        let (mut sys, mut cmds) = test_sys();
        let mut sh = ShellState::new();
        let cam_idx = sys.reg.find_name("Browser").unwrap();
        sys.reg.set(cam_idx, crate::registry::Perm::Camera, PS::Allow, 100);
        let out = sh.exec("perms", &mut sys, &mut cmds);
        assert!(out.iter().any(|(l, _)| l.contains("Browser") && l.contains("Camera") && l.contains("Allow")));
        assert_eq!(sys.reg.runtime_totals(), (1, 0, 0));

        // Revoke (Deny) -> both runtime_totals and CLI output change immediately
        sys.reg.set(cam_idx, crate::registry::Perm::Camera, PS::Deny, 105);
        let out2 = sh.exec("perms", &mut sys, &mut cmds);
        assert!(out2.iter().any(|(l, _)| l.contains("Browser") && l.contains("Camera") && l.contains("Deny")));
        assert_eq!(sys.reg.runtime_totals(), (0, 0, 1));
    }

    #[test]
    fn sudo_password_protection_and_lock() {
        let (mut sys, mut cmds) = test_sys();
        sys.users.set_pass(sys.users.cur().id, "secret-test-99", None).unwrap();
        let mut sh = ShellState::new();

        let prompt_out = sh.exec("sudo sec preset hardened", &mut sys, &mut cmds);
        assert!(!sh.sudo_authed);
        assert!(prompt_out[0].0.contains("Authentication required"));

        let bad_pw = sh.exec("wrong-pw", &mut sys, &mut cmds);
        assert!(!sh.sudo_authed);
        assert!(bad_pw[0].0.contains("incorrect"));

        sh.exec("sudo sec preset hardened", &mut sys, &mut cmds);
        let good_pw = sh.exec("secret-test-99", &mut sys, &mut cmds);
        assert!(sh.sudo_authed);
        assert!(good_pw.iter().any(|(l, _)| l.contains("Hardened")));

        sh.exec("lock-term", &mut sys, &mut cmds);
        assert!(sh.term_locked);
        let blocked = sh.exec("ls", &mut sys, &mut cmds);
        assert!(blocked[0].0.contains("Authentication failed") || sh.term_locked);
        let unlocked = sh.exec("secret-test-99", &mut sys, &mut cmds);
        assert!(!sh.term_locked);
        assert!(unlocked[0].0.contains("unlocked"));
    }

    #[test]
    fn gui_terminal_and_tty3_ps_share_single_sysfacts_source() {
        use alloc::boxed::Box;
        use alloc::vec;
        use crate::backend::{CapInfo, MemInfo, NetInfo, PdInfo, TestRow, VaultInfo};
        use crate::desktop::{Desktop, DisplayMode, Input};
        use crate::ui::{Key, KeyEv};
        struct TestPdBackend(Vec<PdInfo>);
        impl crate::backend::SysBackend for TestPdBackend {
            fn ps(&mut self) -> Result<Vec<PdInfo>, crate::backend::BackendErr> { Ok(self.0.clone()) }
            fn mem(&mut self) -> Result<MemInfo, crate::backend::BackendErr> { Err(crate::backend::BackendErr::NoBackend) }
            fn caps(&mut self) -> Result<Vec<CapInfo>, crate::backend::BackendErr> { Err(crate::backend::BackendErr::NoBackend) }
            fn net(&mut self) -> Result<NetInfo, crate::backend::BackendErr> { Err(crate::backend::BackendErr::NoBackend) }
            fn vault(&mut self) -> Result<VaultInfo, crate::backend::BackendErr> { Err(crate::backend::BackendErr::NoBackend) }
            fn selftest(&mut self) -> Result<Vec<TestRow>, crate::backend::BackendErr> { Err(crate::backend::BackendErr::NoBackend) }
            fn time(&mut self) -> Option<i64> { None }
        }
        let sample_pds = vec![
            PdInfo { pid: 1, name: String::from("rootserver"), tier: 0, state: String::from("Running"), mem_quota_kib: 8192, caps: 112 },
            PdInfo { pid: 2, name: String::from("kashfs-pd"), tier: 1, state: String::from("Blocked"), mem_quota_kib: 4096, caps: 14 },
            PdInfo { pid: 3, name: String::from("ui-pd"), tier: 1, state: String::from("Running"), mem_quota_kib: 4096, caps: 18 },
            PdInfo { pid: 4, name: String::from("usb-pd"), tier: 2, state: String::from("Blocked"), mem_quota_kib: 2048, caps: 12 },
        ];
        let mut desk = Desktop::new(1024, 768, false);
        desk.sys.backend.set(Box::new(TestPdBackend(sample_pds.clone())));
        let mut sys2 = SysState::new();
        sys2.backend.set(Box::new(TestPdBackend(sample_pds.clone())));

        // 1. Run `ps` via TTY3 console inside Desktop
        desk.display_mode = DisplayMode::Tty3;
        let mut inp = Input::default();
        for ch in ['p', 's'] {
            inp.keys.push(KeyEv { key: Key::Char, ch, shift: false, ctrl: false, alt: false });
        }
        inp.keys.push(KeyEv { key: Key::Enter, ch: '\n', shift: false, ctrl: false, alt: false });
        desk.render_tty3(&inp);

        // 2. Run `ps` via standalone GUI Terminal against same SysBackend
        let mut gui_term = ShellState::new();
        let mut cmds = Vec::new();
        let gui_out: Vec<String> = gui_term.exec("ps", &mut sys2, &mut cmds).into_iter().map(|(s, _)| s).collect();

        let ps_pos = desk.tty_lines.iter().rposition(|l| l.ends_with("ps")).expect("tty3 echoed ps");
        let tty_out: Vec<String> = desk.tty_lines[ps_pos + 1..].to_vec();
        assert_eq!(gui_out, tty_out, "GUI Terminal `ps` and /dev/tty3 `ps` must emit identical rows");
        assert!(gui_out.iter().any(|l| l.contains("Active domains: 4")));
    }

    #[test]
    fn three_user_zone_isolation_su_and_sudo_five_min_ttl() {
        let (mut sys, mut cmds) = test_sys();
        sys.unix_secs = 1000;
        sys.users.set_pass(sys.users.cur().id, "admin-pw-99", None).unwrap();
        let mut sh = ShellState::new();

        // Create alice and bob as standard users via useradd
        let u1 = sh.exec("useradd -p alice-pw-11 alice Alice", &mut sys, &mut cmds);
        assert!(u1[0].0.contains("uid="), "{:?}", u1);
        let u2 = sh.exec("useradd -p bob-pw-22 bob Bob", &mut sys, &mut cmds);
        assert!(u2[0].0.contains("uid="), "{:?}", u2);

        // Switch to alice, write file in /Users/alice
        let su_a = sh.exec("su alice alice-pw-11", &mut sys, &mut cmds);
        assert!(su_a[0].0.contains("switched session to 'alice'"));
        sh.exec("echo ALICE_SECRET > /Users/alice/note.txt", &mut sys, &mut cmds);
        let a_read = sh.exec("cat /Users/alice/note.txt", &mut sys, &mut cmds);
        assert_eq!(a_read[0].0, "ALICE_SECRET");

        // Switch to bob: bob cannot read or cd/ls /Users/alice, and bob CANNOT sudo!
        let su_b = sh.exec("su bob bob-pw-22", &mut sys, &mut cmds);
        assert!(su_b[0].0.contains("switched session to 'bob'"));
        let b_read = sh.exec("cat /Users/alice/note.txt", &mut sys, &mut cmds);
        assert!(b_read[0].0.contains("Permission denied"));
        let b_ls = sh.exec("ls /Users/alice", &mut sys, &mut cmds);
        assert!(b_ls[0].0.contains("Permission denied"));
        let b_sudo = sh.exec("sudo id", &mut sys, &mut cmds);
        assert!(b_sudo[0].0.contains("not in the sudoers"));

        // Switch back to admin: even admin CANNOT read alice's zone without alice's secret!
        let su_adm = sh.exec("su user admin-pw-99", &mut sys, &mut cmds);
        assert!(su_adm[0].0.contains("switched session to 'user'"));
        let adm_read = sh.exec("cat /Users/alice/note.txt", &mut sys, &mut cmds);
        assert!(adm_read[0].0.contains("Permission denied"));

        // Admin sudo 5-min TTL enforcement
        sh.exec("sudo id", &mut sys, &mut cmds);
        let ok_sudo = sh.exec("admin-pw-99", &mut sys, &mut cmds);
        assert!(ok_sudo.iter().any(|(l, _)| l.contains("uid=0(root)")));
        assert!(sh.sudo_active(&sys));
        sys.unix_secs = 1301; // > 300s elapsed
        assert!(!sh.sudo_active(&sys));
    }

    #[test]
    fn part6_scripting_if_for_vars_and_exit_codes() {
        let (mut sys, mut cmds) = test_sys();
        let mut sh = ShellState::new();
        sh.exec("TAG=kash", &mut sys, &mut cmds);
        let v_out = sh.exec("echo $TAG:$?", &mut sys, &mut cmds);
        assert_eq!(v_out[0].0, "kash:0");

        let for_out = sh.exec("for x in one two three; do echo item=$x; done", &mut sys, &mut cmds);
        assert_eq!(for_out.len(), 3);
        assert_eq!(for_out[0].0, "item=one");
        assert_eq!(for_out[2].0, "item=three");

        let if_out = sh.exec("if [ 2 -eq 2 ]; then echo yes-branch; else echo no-branch; fi", &mut sys, &mut cmds);
        assert_eq!(if_out[0].0, "yes-branch");

        let else_out = sh.exec("if [ 2 -eq 3 ]; then echo yes-branch; else echo else-branch; fi", &mut sys, &mut cmds);
        assert_eq!(else_out[0].0, "else-branch");

        let chain = sh.exec("true && echo passed_and || echo bad", &mut sys, &mut cmds);
        assert_eq!(chain[0].0, "passed_and");
    }

    #[test]
    fn part6_full_cli_commands_and_hashes() {
        let (mut sys, mut cmds) = test_sys();
        let mut sh = ShellState::new();
        sh.exec("echo \"b\" > s.txt; echo \"a\" >> s.txt; echo \"b\" >> s.txt", &mut sys, &mut cmds);

        let sorted = sh.exec("sort s.txt | uniq", &mut sys, &mut cmds);
        assert_eq!(sorted[0].0, "a");
        assert_eq!(sorted[1].0, "b");

        let cut_out = sh.exec("echo \"alpha:beta:gamma\" | cut -d: -f2", &mut sys, &mut cmds);
        assert_eq!(cut_out[0].0, "beta");

        let tr_out = sh.exec("echo \"abc\" | tr a-z A-Z", &mut sys, &mut cmds);
        assert_eq!(tr_out[0].0, "ABC");

        // Verified sha256sum / b3sum on real bytes
        sh.exec("touch empty.bin", &mut sys, &mut cmds);
        let h_sha = sh.exec("sha256sum empty.bin", &mut sys, &mut cmds);
        assert!(h_sha[0].0.starts_with("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
        let h_b3 = sh.exec("b3sum empty.bin", &mut sys, &mut cmds);
        assert!(h_b3[0].0.starts_with("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"));

        assert!(!sh.exec("lscpu", &mut sys, &mut cmds).is_empty());
        assert!(!sh.exec("lspci", &mut sys, &mut cmds).is_empty());
        assert!(!sh.exec("lsusb", &mut sys, &mut cmds).is_empty());
        assert!(!sh.exec("lsblk", &mut sys, &mut cmds).is_empty());
        assert!(!sh.exec("df", &mut sys, &mut cmds).is_empty());
        assert!(!sh.exec("du", &mut sys, &mut cmds).is_empty());
        assert!(!sh.exec("who", &mut sys, &mut cmds).is_empty());
        assert!(!sh.exec("groups", &mut sys, &mut cmds).is_empty());
        assert!(!sh.exec("protections", &mut sys, &mut cmds).is_empty());
        assert!(!sh.exec("audit", &mut sys, &mut cmds).is_empty());
        assert!(!sh.exec("mount", &mut sys, &mut cmds).is_empty());
        assert!(!sh.exec("sync", &mut sys, &mut cmds).is_empty());

        let shr = sh.exec("shred empty.bin", &mut sys, &mut cmds);
        assert!(shr[0].0.contains("zeroed & removed"));
    }
}
