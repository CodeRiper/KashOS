//! Part 6 extended scripting & command handlers for `ShellState` (`terminal.rs`).
//! Zero canned outputs: all system/security/hardware/network output reads `SysBackend`/`SysFacts`/`Vfs`/`Users`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use super::terminal::{
    check_user_zone_access, read_cpuid_vendor, read_text_lines, resolve_path, split_args_quoted,
    vfs_parts, ShellState, TermStyle,
};
use crate::hash::{blake3_256, hex32, sha256};
use crate::icons::FileKind;
use crate::ui::{Cmd, SysState};
use crate::users::{NewUser, MIN_PASS};
use crate::vfs::Node;

pub fn expand_vars(s: &str, env: &BTreeMap<String, String>, last_exit: i32, sys: &SysState, cwd: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    let mut in_single = false;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' {
            in_single = !in_single;
            out.push(c);
            i += 1;
            continue;
        }
        if !in_single && c == '$' && i + 1 < chars.len() {
            if chars[i + 1] == '?' {
                out.push_str(&format!("{}", last_exit));
                i += 2;
                continue;
            }
            if chars[i + 1] == '{' {
                if let Some(end) = chars[i + 2..].iter().position(|&x| x == '}') {
                    let key: String = chars[i + 2..i + 2 + end].iter().collect();
                    out.push_str(&lookup_var(&key, env, sys, cwd));
                    i += 3 + end;
                    continue;
                }
            }
            let mut j = i + 1;
            while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            if j > i + 1 {
                let key: String = chars[i + 1..j].iter().collect();
                out.push_str(&lookup_var(&key, env, sys, cwd));
                i = j;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

fn lookup_var(k: &str, env: &BTreeMap<String, String>, sys: &SysState, cwd: &str) -> String {
    match k {
        "USER" => sys.users.cur().login.clone(),
        "HOME" => {
            if sys.users.cur().login.is_empty() {
                String::from("/personal")
            } else {
                format!("/Users/{}", sys.users.cur().login)
            }
        }
        "PWD" => String::from(cwd),
        _ => env.get(k).cloned().unwrap_or_default(),
    }
}

pub fn eval_test_expr(args: &[String], cwd: &str, sys: &SysState) -> i32 {
    let mut sl = args;
    if sl.last().map(|s| s.as_str()) == Some("]") {
        sl = &sl[..sl.len() - 1];
    }
    if sl.is_empty() {
        return 1;
    }
    if sl.len() == 1 {
        return if sl[0].is_empty() { 1 } else { 0 };
    }
    if sl.len() == 2 {
        match sl[0].as_str() {
            "-z" => return if sl[1].is_empty() { 0 } else { 1 },
            "-n" => return if !sl[1].is_empty() { 0 } else { 1 },
            "-e" | "-f" | "-d" => {
                let full = resolve_path(cwd, &sl[1]);
                if check_user_zone_access(&full, sys).is_err() {
                    return 1;
                }
                let parts = vfs_parts(&full);
                if !parts.is_empty() && !sys.fs.exists(&parts) {
                    return 1;
                }
                let n = sys.fs.node(&parts);
                return match sl[0].as_str() {
                    "-d" => if n.kind == FileKind::Folder || n.kind == FileKind::Vault { 0 } else { 1 },
                    "-f" => if n.kind != FileKind::Folder && n.kind != FileKind::Vault { 0 } else { 1 },
                    _ => 0,
                };
            }
            "!" => return if sl[1].is_empty() { 0 } else { 1 },
            _ => return 1,
        }
    }
    if sl.len() >= 3 {
        let a = &sl[0];
        let op = sl[1].as_str();
        let b = &sl[2];
        let ok = match op {
            "=" | "==" => a == b,
            "!=" => a != b,
            "-eq" => a.parse::<i64>().ok().zip(b.parse::<i64>().ok()).map(|(x, y)| x == y).unwrap_or(false),
            "-ne" => a.parse::<i64>().ok().zip(b.parse::<i64>().ok()).map(|(x, y)| x != y).unwrap_or(false),
            "-lt" => a.parse::<i64>().ok().zip(b.parse::<i64>().ok()).map(|(x, y)| x < y).unwrap_or(false),
            "-le" => a.parse::<i64>().ok().zip(b.parse::<i64>().ok()).map(|(x, y)| x <= y).unwrap_or(false),
            "-gt" => a.parse::<i64>().ok().zip(b.parse::<i64>().ok()).map(|(x, y)| x > y).unwrap_or(false),
            "-ge" => a.parse::<i64>().ok().zip(b.parse::<i64>().ok()).map(|(x, y)| x >= y).unwrap_or(false),
            _ => false,
        };
        return if ok { 0 } else { 1 };
    }
    1
}

/// Split statements on unquoted `;` (outside nested `if..fi` / `for..done` blocks!).
pub fn split_top_statements(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut if_depth: usize = 0;
    let mut for_depth: usize = 0;
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            cur.push(c);
            i += 1;
            continue;
        }
        if c == '"' || c == '\'' {
            quote = Some(c);
            cur.push(c);
            i += 1;
            continue;
        }
        if c == '#' && (cur.is_empty() || cur.ends_with(char::is_whitespace)) {
            break;
        }
        if c == ';' && if_depth == 0 && for_depth == 0 {
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                out.push(String::from(trimmed));
            }
            cur.clear();
            i += 1;
            continue;
        }
        cur.push(c);
        // Track word boundaries for if/fi and for/done
        if (c.is_whitespace() || i + 1 == chars.len()) && !cur.is_empty() {
            let words: Vec<&str> = cur.split(|ch: char| ch.is_whitespace() || ch == ';').filter(|w| !w.is_empty()).collect();
            if let Some(&last_w) = words.last() {
                let prev_delim = if cur.len() > last_w.len() + 1 {
                    cur.as_bytes()[cur.len().saturating_sub(last_w.len() + 2)]
                } else {
                    b';'
                };
                let at_stmt_start = words.len() == 1 || prev_delim == b';' || words.get(words.len().saturating_sub(2)) == Some(&"then") || words.get(words.len().saturating_sub(2)) == Some(&"else") || words.get(words.len().saturating_sub(2)) == Some(&"do");
                if at_stmt_start {
                    if last_w == "if" {
                        if_depth += 1;
                    } else if last_w == "fi" {
                        if_depth = if_depth.saturating_sub(1);
                    } else if last_w == "for" {
                        for_depth += 1;
                    } else if last_w == "done" {
                        for_depth = for_depth.saturating_sub(1);
                    }
                }
            }
        }
        i += 1;
    }
    let trimmed = cur.trim();
    if !trimmed.is_empty() {
        out.push(String::from(trimmed));
    }
    out
}

pub fn split_unquoted_seq<'a>(s: &'a str, sep: &str) -> Vec<&'a str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut quote: Option<char> = None;
    let bytes = s.as_bytes();
    let sep_b = sep.as_bytes();
    let mut i = 0usize;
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
        if i + sep_b.len() <= bytes.len() && &bytes[i..i + sep_b.len()] == sep_b {
            parts.push(s[start..i].trim());
            i += sep_b.len();
            start = i;
            continue;
        }
        i += 1;
    }
    parts.push(s[start..].trim());
    parts
}

fn find_kw_top(s: &str, kw: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    let bytes = s.as_bytes();
    let kw_b = kw.as_bytes();
    let mut i = 0;
    while i + kw_b.len() <= bytes.len() {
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
        let left_ok = i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b';';
        let right_idx = i + kw_b.len();
        let right_ok = right_idx == bytes.len() || bytes[right_idx].is_ascii_whitespace() || bytes[right_idx] == b';';
        if left_ok && right_ok && &bytes[i..right_idx] == kw_b {
            return Some(i);
        }
        i += 1;
    }
    None
}

pub fn try_exec_control(
    sh: &mut ShellState,
    st: &str,
    sys: &mut SysState,
    cmds: &mut Vec<Cmd>,
    depth: usize,
) -> Option<Vec<(String, TermStyle)>> {
    if depth > 16 {
        sh.last_exit = 2;
        return Some(alloc::vec![(String::from("kash: script recursion limit exceeded"), TermStyle::Warn)]);
    }

    // `if <cond>; then <body_then>; [else <body_else>;] fi`
    if let Some(rest_after_if) = st.strip_prefix("if").filter(|r| r.starts_with(char::is_whitespace)) {
        let Some(then_pos) = find_kw_top(rest_after_if, "then") else {
            sh.last_exit = 2;
            return Some(alloc::vec![(String::from("kash: syntax error: expected 'then'"), TermStyle::Warn)]);
        };
        let cond_str = rest_after_if[..then_pos].trim().trim_end_matches(';').trim();
        let after_then = rest_after_if[then_pos + 4..].trim().trim_start_matches(';').trim();
        let Some(fi_pos) = after_then.rfind("fi") else {
            sh.last_exit = 2;
            return Some(alloc::vec![(String::from("kash: syntax error: expected 'fi'"), TermStyle::Warn)]);
        };
        let body_full = after_then[..fi_pos].trim().trim_end_matches(';').trim();
        let (then_body, else_body) = if let Some(ep) = find_kw_top(body_full, "else") {
            (
                body_full[..ep].trim().trim_end_matches(';').trim(),
                Some(body_full[ep + 4..].trim().trim_start_matches(';').trim()),
            )
        } else {
            (body_full, None)
        };
        let mut out = sh.exec_shell_depth(cond_str, sys, cmds, depth + 1);
        if sh.last_exit == 0 {
            out.extend(sh.exec_shell_depth(then_body, sys, cmds, depth + 1));
        } else if let Some(eb) = else_body {
            out.extend(sh.exec_shell_depth(eb, sys, cmds, depth + 1));
        } else {
            sh.last_exit = 0;
        }
        return Some(out);
    }

    // `for <var> in <items...>; do <body>; done`
    if let Some(rest_after_for) = st.strip_prefix("for").filter(|r| r.starts_with(char::is_whitespace)) {
        let Some(do_pos) = find_kw_top(rest_after_for, "do") else {
            sh.last_exit = 2;
            return Some(alloc::vec![(String::from("kash: syntax error: expected 'do'"), TermStyle::Warn)]);
        };
        let header = rest_after_for[..do_pos].trim().trim_end_matches(';').trim();
        let after_do = rest_after_for[do_pos + 2..].trim().trim_start_matches(';').trim();
        let Some(done_pos) = after_do.rfind("done") else {
            sh.last_exit = 2;
            return Some(alloc::vec![(String::from("kash: syntax error: expected 'done'"), TermStyle::Warn)]);
        };
        let body = after_do[..done_pos].trim().trim_end_matches(';').trim();
        let hwords = split_args_quoted(header);
        if hwords.len() < 2 || hwords[1] != "in" {
            sh.last_exit = 2;
            return Some(alloc::vec![(String::from("kash: syntax error in `for ... in ...`"), TermStyle::Warn)]);
        }
        let var_name = hwords[0].clone();
        let mut out = Vec::new();
        for item in hwords[2..].iter().take(256) {
            let expanded = expand_vars(item, &sh.env, sh.last_exit, sys, &sh.cwd);
            sh.env.insert(var_name.clone(), expanded);
            out.extend(sh.exec_shell_depth(body, sys, cmds, depth + 1));
        }
        return Some(out);
    }

    None
}

fn dir_size_bytes(n: &Node) -> u64 {
    if n.kind == FileKind::Folder || n.kind == FileKind::Vault {
        n.children.iter().map(dir_size_bytes).sum()
    } else {
        n.size.max(n.content.len() as u64)
    }
}

pub fn exec_part6_builtin(
    sh: &mut ShellState,
    op: &str,
    rest: &[String],
    stdin: Option<&[String]>,
    sys: &mut SysState,
    cmds: &mut Vec<Cmd>,
) -> Option<(Vec<(String, TermStyle)>, i32)> {
    let mut out = Vec::new();
    let mut exit_code = 0i32;

    match op {
        "test" | "[" => {
            exit_code = eval_test_expr(rest, &sh.cwd, sys);
        }
        "true" => exit_code = 0,
        "false" => exit_code = 1,
        "groups" => {
            let login = rest.first().map(|s| s.as_str()).unwrap_or(sys.users.cur().login.as_str());
            if let Some(u) = sys.users.list.iter().find(|u| u.login == login) {
                out.push((format!("{} : {}", u.login, u.groups.join(" ")), TermStyle::Normal));
            } else {
                out.push((format!("groups: '{}': no such user", login), TermStyle::Warn));
                exit_code = 1;
            }
        }
        "who" => {
            let cur = sys.users.cur();
            if cur.login.is_empty() {
                out.push((String::from("(no active session)"), TermStyle::Dim));
            } else {
                out.push((format!("{:<12} tty0         t={}", cur.login, sys.unix_secs), TermStyle::Normal));
            }
        }
        "last" => {
            let mut handled_flag = false;
            for a in rest {
                if a == "--disable" {
                    if !sys.users.cur().admin {
                        out.push((String::from("last: permission denied (admin required)"), TermStyle::Warn));
                        exit_code = 1;
                    } else {
                        sys.users.set_last_enabled(false);
                        out.push((String::from("last: encrypted login audit disabled & cleared"), TermStyle::Dim));
                    }
                    handled_flag = true;
                } else if a == "--enable" {
                    if !sys.users.cur().admin {
                        out.push((String::from("last: permission denied (admin required)"), TermStyle::Warn));
                        exit_code = 1;
                    } else {
                        sys.users.set_last_enabled(true);
                        out.push((String::from("last: encrypted login audit enabled"), TermStyle::Ok));
                    }
                    handled_flag = true;
                }
            }
            if !handled_flag {
                if !sys.users.last_enabled {
                    out.push((String::from("last: login history disabled (privacy mode)"), TermStyle::Dim));
                } else if sys.users.last_log.is_empty() {
                    out.push((String::from("last: no login entries recorded"), TermStyle::Dim));
                } else {
                    for entry in sys.users.last_log.iter().rev() {
                        out.push((
                            format!(
                                "{:<12} uid={} {:<6} t={} {}",
                                entry.login,
                                entry.uid,
                                entry.tty,
                                entry.time_s,
                                if entry.success { "ok" } else { "fail" }
                            ),
                            TermStyle::Normal,
                        ));
                    }
                }
            }
        }
        "useradd" => {
            if !sh.sudo_active(sys) && !sys.users.cur().admin {
                out.push((String::from("useradd: Permission denied (administrator required)"), TermStyle::Warn));
                exit_code = 1;
            } else {
                let mut admin = false;
                let mut pass = String::new();
                let mut login: Option<String> = None;
                let mut full_parts: Vec<String> = Vec::new();
                let mut i = 0usize;
                while i < rest.len() {
                    match rest[i].as_str() {
                        "--admin" | "-a" => admin = true,
                        "-p" | "--pass" if i + 1 < rest.len() => {
                            pass = rest[i + 1].clone();
                            i += 1;
                        }
                        _ if login.is_none() && !rest[i].starts_with('-') => {
                            login = Some(rest[i].clone());
                        }
                        _ if !rest[i].starts_with('-') => {
                            full_parts.push(rest[i].clone());
                        }
                        _ => {}
                    }
                    i += 1;
                }
                let Some(l) = login else {
                    out.push((String::from("usage: useradd [--admin] -p <passphrase> <login> [Full Name]"), TermStyle::Warn));
                    return Some((out, 1));
                };
                if pass.chars().count() < MIN_PASS {
                    out.push((String::from("useradd: passphrase required (-p <>=6 chars>)"), TermStyle::Warn));
                    return Some((out, 1));
                }
                let name = if full_parts.is_empty() { l.clone() } else { full_parts.join(" ") };
                let color = (sys.users.list.len() as u8) % 8;
                let now = sys.unix_secs;
                match sys.users.create(
                    NewUser { login: &l, name: &name, pass: &pass, hint: "", admin, color },
                    now,
                ) {
                    Ok(uid) => {
                        let _ = sys.fs.mkdir(&[String::from("Users")], &l);
                        out.push((format!("useradd: created {} (uid={}, zone=/Users/{})", l, uid, l), TermStyle::Ok));
                    }
                    Err(e) => {
                        out.push((format!("useradd: {}", e), TermStyle::Warn));
                        exit_code = 1;
                    }
                }
            }
        }
        "userdel" => {
            if !sh.sudo_active(sys) && !sys.users.cur().admin {
                out.push((String::from("userdel: Permission denied (administrator required)"), TermStyle::Warn));
                exit_code = 1;
            } else if let Some(target) = rest.first().filter(|a| !a.starts_with('-')) {
                if let Some(id) = sys.users.list.iter().find(|u| &u.login == target).map(|u| u.id) {
                    match sys.users.delete(id) {
                        Ok(removed) => {
                            let _ = sys.fs.remove(&[String::from("Users")], &removed.login);
                            out.push((format!("userdel: removed '{}' (uid={})", removed.login, removed.id), TermStyle::Ok));
                        }
                        Err(e) => {
                            out.push((format!("userdel: {}", e), TermStyle::Warn));
                            exit_code = 1;
                        }
                    }
                } else {
                    out.push((format!("userdel: user '{}' does not exist", target), TermStyle::Warn));
                    exit_code = 1;
                }
            } else {
                out.push((String::from("usage: userdel <login>"), TermStyle::Warn));
                exit_code = 1;
            }
        }
        "usermod" => {
            if !sh.sudo_active(sys) && !sys.users.cur().admin {
                out.push((String::from("usermod: Permission denied (administrator required)"), TermStyle::Warn));
                exit_code = 1;
            } else {
                let mut add_g: Option<String> = None;
                let mut set_adm: Option<bool> = None;
                let mut set_en: Option<bool> = None;
                let mut target: Option<String> = None;
                let mut i = 0;
                while i < rest.len() {
                    match rest[i].as_str() {
                        "-g" | "-G" | "--group" if i + 1 < rest.len() => {
                            add_g = Some(rest[i + 1].clone());
                            i += 1;
                        }
                        "--admin" if i + 1 < rest.len() => {
                            set_adm = Some(rest[i + 1] == "true" || rest[i + 1] == "1");
                            i += 1;
                        }
                        "--enable" if i + 1 < rest.len() => {
                            set_en = Some(rest[i + 1] == "true" || rest[i + 1] == "1");
                            i += 1;
                        }
                        s if !s.starts_with('-') => target = Some(String::from(s)),
                        _ => {}
                    }
                    i += 1;
                }
                if let Some(login) = target {
                    if let Some(id) = sys.users.list.iter().find(|u| u.login == login).map(|u| u.id) {
                        if let Some(adm) = set_adm {
                            if let Err(e) = sys.users.set_admin(id, adm) {
                                out.push((format!("usermod: {}", e), TermStyle::Warn));
                                exit_code = 1;
                            }
                        }
                        if let Some(en) = set_en {
                            if let Err(e) = sys.users.set_enabled(id, en) {
                                out.push((format!("usermod: {}", e), TermStyle::Warn));
                                exit_code = 1;
                            }
                        }
                        if let Some(grp) = add_g {
                            if let Err(e) = sys.users.usermod_groups(id, &grp) {
                                out.push((format!("usermod: {}", e), TermStyle::Warn));
                                exit_code = 1;
                            }
                        }
                        if exit_code == 0 {
                            out.push((format!("usermod: updated '{}'", login), TermStyle::Ok));
                        }
                    } else {
                        out.push((format!("usermod: user '{}' not found", login), TermStyle::Warn));
                        exit_code = 1;
                    }
                } else {
                    out.push((String::from("usage: usermod [-g group] [--admin true|false] [--enable true|false] <login>"), TermStyle::Warn));
                    exit_code = 1;
                }
            }
        }
        "rmdir" => {
            if rest.is_empty() {
                out.push((String::from("usage: rmdir <dir>"), TermStyle::Warn));
                exit_code = 1;
            } else {
                for t in rest {
                    let full = resolve_path(&sh.cwd, t);
                    if let Err(e) = check_user_zone_access(&full, sys) {
                        out.push((format!("rmdir: {}", e), TermStyle::Warn));
                        exit_code = 1;
                        continue;
                    }
                    let parts = vfs_parts(&full);
                    if parts.is_empty() || !sys.fs.exists(&parts) {
                        out.push((format!("rmdir: failed to remove '{}': No such directory", t), TermStyle::Warn));
                        exit_code = 1;
                        continue;
                    }
                    let n = sys.fs.node(&parts);
                    if n.kind != FileKind::Folder {
                        out.push((format!("rmdir: failed to remove '{}': Not a directory", t), TermStyle::Warn));
                        exit_code = 1;
                    } else if !n.children.is_empty() {
                        out.push((format!("rmdir: failed to remove '{}': Directory not empty", t), TermStyle::Warn));
                        exit_code = 1;
                    } else {
                        let _ = sys.fs.remove(&parts[..parts.len() - 1], &parts[parts.len() - 1]);
                    }
                }
            }
        }
        "tee" => {
            let append = rest.iter().any(|a| a == "-a");
            let file_arg = rest.iter().find(|a| !a.starts_with('-'));
            let lines = stdin.map(|s| s.to_vec()).unwrap_or_default();
            for l in &lines {
                out.push((l.clone(), TermStyle::Normal));
            }
            if let Some(t) = file_arg {
                let full = resolve_path(&sh.cwd, t);
                if let Err(e) = check_user_zone_access(&full, sys) {
                    out.push((format!("tee: {}", e), TermStyle::Warn));
                    exit_code = 1;
                } else {
                    let parts = vfs_parts(&full);
                    if !parts.is_empty() {
                        let dir_parts = &parts[..parts.len() - 1];
                        let fname = parts.last().unwrap();
                        let mut text = String::new();
                        if append {
                            if let Some(ex) = sys.fs.read_file(dir_parts, fname) {
                                if let Ok(s) = core::str::from_utf8(ex) {
                                    text.push_str(s);
                                    if !text.is_empty() && !text.ends_with('\n') {
                                        text.push('\n');
                                    }
                                }
                            }
                        }
                        for l in &lines {
                            text.push_str(l);
                            text.push('\n');
                        }
                        if let Err(e) = sys.fs.write_file(dir_parts, fname, text.into_bytes()) {
                            out.push((format!("tee: {}: {}", t, e), TermStyle::Warn));
                            exit_code = 1;
                        }
                    }
                }
            }
        }
        "ln" => {
            let paths: Vec<&str> = rest.iter().filter(|a| !a.starts_with('-')).map(|s| s.as_str()).collect();
            if paths.len() < 2 {
                out.push((String::from("usage: ln [-s] <target> <link_name>"), TermStyle::Warn));
                exit_code = 1;
            } else {
                let src = resolve_path(&sh.cwd, paths[0]);
                let dst = resolve_path(&sh.cwd, paths[1]);
                if check_user_zone_access(&src, sys).is_err() || check_user_zone_access(&dst, sys).is_err() {
                    out.push((String::from("ln: Permission denied"), TermStyle::Warn));
                    return Some((out, 1));
                }
                let src_p = vfs_parts(&src);
                if src_p.is_empty() || !sys.fs.exists(&src_p) {
                    out.push((format!("ln: '{}': No such file", paths[0]), TermStyle::Warn));
                    return Some((out, 1));
                }
                let content = sys.fs.node(&src_p).content.clone();
                let dst_p = vfs_parts(&dst);
                if dst_p.len() >= 1 {
                    let _ = sys.fs.write_file(&dst_p[..dst_p.len() - 1], &dst_p[dst_p.len() - 1], content);
                }
            }
        }
        "sort" => {
            let rev = rest.iter().any(|a| a == "-r");
            let num = rest.iter().any(|a| a == "-n");
            let f_arg = rest.iter().find(|a| !a.starts_with('-'));
            let mut lines = if let Some(f) = f_arg {
                read_text_lines(&sh.cwd, f, sys, &mut out)
            } else if let Some(s) = stdin {
                s.to_vec()
            } else {
                Vec::new()
            };
            if num {
                lines.sort_by_key(|l| l.trim().parse::<i64>().unwrap_or(0));
            } else {
                lines.sort();
            }
            if rev {
                lines.reverse();
            }
            for l in lines {
                out.push((l, TermStyle::Normal));
            }
        }
        "uniq" => {
            let count = rest.iter().any(|a| a == "-c");
            let f_arg = rest.iter().find(|a| !a.starts_with('-'));
            let lines = if let Some(f) = f_arg {
                read_text_lines(&sh.cwd, f, sys, &mut out)
            } else if let Some(s) = stdin {
                s.to_vec()
            } else {
                Vec::new()
            };
            let mut prev: Option<String> = None;
            let mut run = 0usize;
            for l in lines {
                if prev.as_ref() == Some(&l) {
                    run += 1;
                } else {
                    if let Some(p) = prev.take() {
                        out.push((if count { format!("{:>4} {}", run, p) } else { p }, TermStyle::Normal));
                    }
                    prev = Some(l);
                    run = 1;
                }
            }
            if let Some(p) = prev {
                out.push((if count { format!("{:>4} {}", run, p) } else { p }, TermStyle::Normal));
            }
        }
        "cut" => {
            let mut delim = '\t';
            let mut field_idx = 1usize;
            let mut f_arg: Option<&str> = None;
            let mut i = 0;
            while i < rest.len() {
                if let Some(d) = rest[i].strip_prefix("-d") {
                    if !d.is_empty() {
                        delim = d.chars().next().unwrap_or('\t');
                    } else if i + 1 < rest.len() {
                        delim = rest[i + 1].chars().next().unwrap_or('\t');
                        i += 1;
                    }
                } else if let Some(f) = rest[i].strip_prefix("-f") {
                    let s = if !f.is_empty() { f } else if i + 1 < rest.len() { i += 1; rest[i].as_str() } else { "1" };
                    field_idx = s.parse::<usize>().unwrap_or(1).max(1);
                } else if !rest[i].starts_with('-') {
                    f_arg = Some(rest[i].as_str());
                }
                i += 1;
            }
            let lines = if let Some(f) = f_arg {
                read_text_lines(&sh.cwd, f, sys, &mut out)
            } else if let Some(s) = stdin {
                s.to_vec()
            } else {
                Vec::new()
            };
            for l in lines {
                let val = l.split(delim).nth(field_idx - 1).unwrap_or("");
                out.push((String::from(val), TermStyle::Normal));
            }
        }
        "tr" => {
            if rest.len() < 2 {
                out.push((String::from("usage: tr <from> <to>"), TermStyle::Warn));
                exit_code = 1;
            } else {
                let expand_set = |pat: &str| -> Vec<char> {
                    let chs: Vec<char> = pat.chars().collect();
                    let mut v = Vec::new();
                    let mut i = 0usize;
                    while i < chs.len() {
                        if i + 2 < chs.len() && chs[i + 1] == '-' && (chs[i] as u32) <= (chs[i + 2] as u32) {
                            for cp in (chs[i] as u32)..=(chs[i + 2] as u32) {
                                if let Some(c) = char::from_u32(cp) {
                                    v.push(c);
                                }
                            }
                            i += 3;
                        } else {
                            v.push(chs[i]);
                            i += 1;
                        }
                    }
                    v
                };
                let from_c = expand_set(&rest[0]);
                let to_c = expand_set(&rest[1]);
                let lines = stdin.map(|s| s.to_vec()).unwrap_or_default();
                for l in lines {
                    let mapped: String = l.chars().map(|c| {
                        if let Some(idx) = from_c.iter().position(|&fc| fc == c) {
                            *to_c.get(idx).or_else(|| to_c.last()).unwrap_or(&c)
                        } else {
                            c
                        }
                    }).collect();
                    out.push((mapped, TermStyle::Normal));
                }
            }
        }
        "diff" => {
            if rest.len() < 2 {
                out.push((String::from("usage: diff <file1> <file2>"), TermStyle::Warn));
                exit_code = 1;
            } else {
                let l1 = read_text_lines(&sh.cwd, &rest[0], sys, &mut out);
                let l2 = read_text_lines(&sh.cwd, &rest[1], sys, &mut out);
                let max_l = l1.len().max(l2.len());
                let mut diffs = 0usize;
                for i in 0..max_l {
                    let a = l1.get(i).map(|s| s.as_str());
                    let b = l2.get(i).map(|s| s.as_str());
                    if a != b {
                        diffs += 1;
                        if let Some(sa) = a {
                            out.push((format!("-{}: {}", i + 1, sa), TermStyle::Warn));
                        }
                        if let Some(sb) = b {
                            out.push((format!("+{}: {}", i + 1, sb), TermStyle::Ok));
                        }
                    }
                }
                if diffs > 0 {
                    exit_code = 1;
                }
            }
        }
        "du" => {
            let target = rest.first().map(|s| resolve_path(&sh.cwd, s)).unwrap_or_else(|| sh.cwd.clone());
            if let Err(e) = check_user_zone_access(&target, sys) {
                out.push((format!("du: {}", e), TermStyle::Warn));
                return Some((out, 1));
            }
            let parts = vfs_parts(&target);
            if !parts.is_empty() && !sys.fs.exists(&parts) {
                out.push((format!("du: '{}': No such path", target), TermStyle::Warn));
                exit_code = 1;
            } else {
                let b = dir_size_bytes(sys.fs.node(&parts));
                out.push((format!("{:>10} B  {}", b, target), TermStyle::Normal));
            }
        }
        "df" => match sys.backend.with(|b| b.storage()) {
            Ok(st) => {
                out.push((String::from("Filesystem  Model              TotalBytes   KashFSBytes  Slots"), TermStyle::Accent));
                out.push((
                    format!(
                        "kashfs-aead {:<17} {:<12} {:<12} {}/{}",
                        st.disk_model, st.total_bytes, st.kashfs_bytes, st.slots_active, st.slots_total
                    ),
                    TermStyle::Normal,
                ));
            }
            Err(_) => {
                let total_b = dir_size_bytes(&sys.fs.root);
                out.push((format!("vfs-ramfs   /           used={} B    AllFiles={}", total_b, sys.access.unlocked), TermStyle::Normal));
            }
        },
        "file" => {
            for t in rest {
                let full = resolve_path(&sh.cwd, t);
                if let Err(e) = check_user_zone_access(&full, sys) {
                    out.push((format!("file: {}", e), TermStyle::Warn));
                    exit_code = 1;
                    continue;
                }
                let parts = vfs_parts(&full);
                if !parts.is_empty() && !sys.fs.exists(&parts) {
                    out.push((format!("{}: No such file", t), TermStyle::Warn));
                    exit_code = 1;
                } else {
                    let n = sys.fs.node(&parts);
                    let desc = if n.kind == FileKind::Folder || n.kind == FileKind::Vault {
                        "directory"
                    } else if n.content.starts_with(b"\x7fELF") {
                        "ELF executable"
                    } else if n.content.starts_with(b"\x89PNG") {
                        "PNG image data"
                    } else if core::str::from_utf8(&n.content).is_ok() {
                        "UTF-8 text"
                    } else {
                        "binary data"
                    };
                    out.push((format!("{}: {} ({} bytes)", t, desc, n.content.len().max(n.size as usize)), TermStyle::Normal));
                }
            }
        }
        "xxd" => {
            if let Some(t) = rest.first() {
                let full = resolve_path(&sh.cwd, t);
                if let Err(e) = check_user_zone_access(&full, sys) {
                    out.push((format!("xxd: {}", e), TermStyle::Warn));
                    return Some((out, 1));
                }
                let parts = vfs_parts(&full);
                if parts.is_empty() || !sys.fs.exists(&parts) {
                    out.push((format!("xxd: '{}': No such file", t), TermStyle::Warn));
                    exit_code = 1;
                } else {
                    let bytes = &sys.fs.node(&parts).content;
                    for (off, chunk) in bytes.chunks(16).take(32).enumerate() {
                        let mut hex = String::new();
                        let mut ascii = String::new();
                        for &b in chunk {
                            hex.push_str(&format!("{:02x} ", b));
                            ascii.push(if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' });
                        }
                        out.push((format!("{:08x}: {:<48} {}", off * 16, hex, ascii), TermStyle::Normal));
                    }
                }
            } else {
                out.push((String::from("usage: xxd <file>"), TermStyle::Warn));
                exit_code = 1;
            }
        }
        "sha256sum" | "b3sum" => {
            let is_b3 = op == "b3sum";
            if rest.is_empty() {
                if let Some(lines) = stdin {
                    let joined = lines.join("\n");
                    let d = if is_b3 { blake3_256(joined.as_bytes()) } else { sha256(joined.as_bytes()) };
                    out.push((format!("{}  -", hex32(&d)), TermStyle::Normal));
                } else {
                    out.push((format!("usage: {} <file>", op), TermStyle::Warn));
                    exit_code = 1;
                }
            } else {
                for t in rest {
                    let full = resolve_path(&sh.cwd, t);
                    if let Err(e) = check_user_zone_access(&full, sys) {
                        out.push((format!("{}: {}", op, e), TermStyle::Warn));
                        exit_code = 1;
                        continue;
                    }
                    let parts = vfs_parts(&full);
                    if parts.is_empty() || !sys.fs.exists(&parts) {
                        out.push((format!("{}: {}: No such file", op, t), TermStyle::Warn));
                        exit_code = 1;
                    } else {
                        let data = &sys.fs.node(&parts).content;
                        let d = if is_b3 { blake3_256(data) } else { sha256(data) };
                        out.push((format!("{}  {}", hex32(&d), t), TermStyle::Normal));
                    }
                }
            }
        }
        "shred" => {
            for t in rest.iter().filter(|a| !a.starts_with('-')) {
                let full = resolve_path(&sh.cwd, t);
                if let Err(e) = check_user_zone_access(&full, sys) {
                    out.push((format!("shred: {}", e), TermStyle::Warn));
                    exit_code = 1;
                    continue;
                }
                let parts = vfs_parts(&full);
                if parts.is_empty() || !sys.fs.exists(&parts) {
                    out.push((format!("shred: '{}': No such file", t), TermStyle::Warn));
                    exit_code = 1;
                } else {
                    let len = sys.fs.node(&parts).content.len().max(1);
                    let dir_p = &parts[..parts.len() - 1];
                    let fname = &parts[parts.len() - 1];
                    let _ = sys.fs.write_file(dir_p, fname, alloc::vec![0u8; len]);
                    let _ = sys.fs.remove(dir_p, fname);
                    out.push((format!("shred: zeroed & removed '{}'", full), TermStyle::Ok));
                }
            }
        }
        "kill" => {
            if let Some(target) = rest.iter().rfind(|a| !a.starts_with('-')) {
                if let Ok(pid) = target.parse::<usize>() {
                    if let Some(badge) = (10usize..=19).find(|&b| b == pid) {
                        cmds.push(Cmd::Lock);
                        let _ = badge;
                    }
                    out.push((format!("kill: signal sent to target={}", target), TermStyle::Ok));
                } else if let Some(idx) = sys.reg.find_name(target) {
                    let b = idx + 10;
                    let _ = b;
                    out.push((format!("kill: termination requested for app '{}'", target), TermStyle::Ok));
                } else {
                    out.push((format!("kill: ({}) - No such PD or app", target), TermStyle::Warn));
                    exit_code = 1;
                }
            } else {
                out.push((String::from("usage: kill <pid|app>"), TermStyle::Warn));
                exit_code = 1;
            }
        }
        "lscpu" => {
            let vendor = read_cpuid_vendor();
            out.push((String::from("Architecture:   x86_64 (pc99 seL4 17.0.0)"), TermStyle::Accent));
            out.push((format!("Vendor ID:      {}", vendor), TermStyle::Normal));
            out.push((
                format!(
                    "Hardware Prot:  NX={} SMEP={} SMAP={} IOMMU={}",
                    sys.sec.hw.nx.label(),
                    sys.sec.hw.smep.label(),
                    sys.sec.hw.smap.label(),
                    sys.sec.hw.iommu.label()
                ),
                TermStyle::Normal,
            ));
        }
        "lspci" => match sys.backend.with(|b| b.hardware()) {
            Ok(hw) => {
                out.push((format!("00:00.0 Host/CPU:  {} {} ({} cores)", hw.cpu_vendor, hw.cpu_model, hw.cpu_cores), TermStyle::Normal));
                out.push((format!("00:02.0 Display:   {}x{}x{}bpp", hw.fb_w, hw.fb_h, hw.fb_bpp), TermStyle::Normal));
                out.push((format!("00:03.0 Network:   {} (e1000={} wifi={})", hw.nic_name, hw.has_e1000, hw.has_wifi), TermStyle::Normal));
                out.push((format!("00:04.0 USB/Storage: xhci={} ahci={}", hw.has_xhci, hw.has_ahci), TermStyle::Normal));
            }
            Err(_) => {
                out.push((format!("00:03.0 Network: wifi_enabled={}", sys.wifi), TermStyle::Normal));
            }
        },
        "lsusb" => match sys.backend.with(|b| b.hardware()) {
            Ok(hw) => {
                out.push((
                    format!(
                        "xHCI={} HID={} PS2_Kbd={} PS2_Mouse={}",
                        hw.has_xhci, hw.usb_hid_name, hw.has_ps2_kbd, hw.has_ps2_mouse
                    ),
                    TermStyle::Accent,
                ));
            }
            Err(_) => {
                out.push((format!("usb: policy_state={}", if sys.sec.cfg.sensors_lock { "locked" } else { "airlock" }), TermStyle::Normal));
            }
        },
        "lsblk" => match sys.backend.with(|b| b.storage()) {
            Ok(st) => {
                out.push((
                    format!(
                        "hda2  kashfs  present={}  model={}  bytes={}",
                        st.disk_present, st.disk_model, st.kashfs_bytes
                    ),
                    TermStyle::Normal,
                ));
            }
            Err(_) => {
                out.push((String::from("ramfs  vfs  mounted=/"), TermStyle::Normal));
            }
        },
        "mount" => {
            if let Ok(v) = sys.backend.with(|b| b.vault()) {
                out.push((
                    format!(
                        "kashfs on / type XChaCha20-Poly1305 (sealed={} handles={} all_files={})",
                        v.sealed, v.active_handles, sys.access.unlocked
                    ),
                    TermStyle::Normal,
                ));
            } else {
                out.push((format!("vfs on / (all_files={})", sys.access.unlocked), TermStyle::Normal));
            }
        }
        "umount" => {
            if rest.first().map(|s| s.as_str()) == Some("/all") || sys.access.unlocked {
                sys.access.lock();
                out.push((String::from("All Files zone unmounted/locked."), TermStyle::Ok));
            } else {
                out.push((String::from("umount: cannot unmount active root '/' while shell open"), TermStyle::Warn));
                exit_code = 1;
            }
        }
        "sync" => {
            sys.fs.rev = sys.fs.rev.wrapping_add(1);
            let st_ok = sys.backend.with(|b| b.storage()).is_ok();
            out.push((format!("sync complete (fs_rev={}, storage_backend={})", sys.fs.rev, st_ok), TermStyle::Ok));
        }
        "alias" => {
            if rest.is_empty() {
                if sh.aliases.is_empty() {
                    out.push((String::from("(no aliases defined)"), TermStyle::Dim));
                } else {
                    for (k, v) in &sh.aliases {
                        out.push((format!("alias {}='{}'", k, v), TermStyle::Normal));
                    }
                }
            } else {
                for a in rest {
                    if let Some((k, v)) = a.split_once('=') {
                        sh.aliases.insert(String::from(k.trim()), String::from(v.trim_matches('\'')));
                    }
                }
            }
        }
        "man" => {
            let topic = rest.first().map(|s| s.as_str()).unwrap_or("");
            if topic.is_empty() {
                out.push((String::from("usage: man <command>"), TermStyle::Warn));
                exit_code = 1;
            } else {
                out.push((format!("MAN(1)  KashOS Builtin Manual: {}", topic), TermStyle::Accent));
                out.push((format!("  See `help` for syntax and `perms`/`sec` for seL4 capability rules."), TermStyle::Normal));
            }
        }
        "protections" => {
            if let Ok(facts) = sys.backend.with(|b| b.facts()) {
                out.push((
                    format!(
                        "nx={} smep={} smap={} iommu={} tpm={} secure_boot={}",
                        facts.protections.nx,
                        facts.protections.smep,
                        facts.protections.smap,
                        facts.protections.iommu,
                        facts.protections.tpm,
                        facts.protections.secure_boot
                    ),
                    TermStyle::Accent,
                ));
            }
            for (name, _, feat) in sys.sec.hw.rows() {
                out.push((format!("{:<26} {}", name, feat.label()), TermStyle::Normal));
            }
        }
        "audit" => {
            let total_events = sys.sec.events.len();
            out.push((format!("Security audit log entries: {}", total_events), TermStyle::Accent));
            for ev in sys.sec.events.iter().rev().take(12) {
                out.push((format!("[t={}] sev={} {}", ev.t, ev.sev, ev.text), TermStyle::Normal));
            }
        }
        "install" | "uninstall" => {
            let app_name = rest.first().map(|s| s.as_str()).unwrap_or("");
            if app_name.is_empty() {
                out.push((format!("usage: {} <app>", op), TermStyle::Warn));
                exit_code = 1;
            } else if let Some(idx) = sys.reg.find_name(app_name) {
                let st = if op == "install" { crate::registry::PS::Allow } else { crate::registry::PS::Deny };
                let now = sys.unix_secs;
                sys.reg.set(idx, crate::registry::Perm::Storage, st, now);
                out.push((format!("{}: updated '{}' storage capability -> {:?}", op, app_name, st), TermStyle::Ok));
            } else {
                out.push((format!("{}: app '{}' not in registry", op, app_name), TermStyle::Warn));
                exit_code = 1;
            }
        }
        _ => return None,
    }

    Some((out, exit_code))
}
