//! # kash-sandbox
//!
//! Builds the **bubblewrap** command line that runs one Linux app inside its own sandbox
//! (inside its cell). It runs in the guest, in the small launcher that the permission broker
//! talks to, and it is also used by tests and tools on the host.
//!
//! The idea: *the sandbox is built from what the app has been granted right now*. A
//! permission that is not granted does not exist inside the sandbox:
//!
//! * no network permission: no `--share-net`, so the app gets an empty network namespace
//!   (not even `localhost` reaches anything outside). GrapheneOS's network permission works
//!   the same way: the app sees a network that is simply down;
//! * no storage-scope permission: that directory is not mounted at all;
//! * a read-only scope: mounted read-only;
//! * everything else (the rest of the file system, other apps' data, `/proc` of the host,
//!   `/dev`, the D-Bus and SSH-agent sockets, `$HOME`) is never mounted.
//!
//! Always on, no way to turn them off: all namespaces unshared, `--die-with-parent`,
//! `--new-session` (blocks terminal-injection attacks), all capabilities dropped, an empty
//! environment, a private `/tmp`.
//!
//! This crate only produces the argument list. Starting the process, loading the compiled
//! seccomp filter and enabling Landlock are the launcher's job (see `docs/APP_SANDBOX.md`).

#![forbid(unsafe_code)]

use kash_perm::{
    env_is_allowed, mount_path_is_allowed, scope_path_is_allowed, AppKind, AppManifest,
    DisplayMode, Effective, Permission, ScopeId,
};

/// Facts about the guest that the manifest cannot know.
#[derive(Clone, Copy, Debug)]
pub struct RenderCtx<'a> {
    /// Host path of the Wayland socket made for this app (restricted by the compositor's
    /// security-context protocol, if it has one).
    pub wayland_socket: &'a str,
    /// Where the runtime directory appears inside the sandbox, for example `/run/user/1000`.
    pub runtime_dir: &'a str,
    /// Host path of this app's *private* Xwayland socket (only for `IsolatedXwayland`).
    pub xwayland_socket: Option<&'a str>,
    /// An inherited file descriptor with the compiled seccomp filter, if any.
    pub seccomp_fd: Option<u32>,
    /// Does this `bwrap` have `--disable-userns` (bubblewrap 0.8 or newer)? If not, rely on
    /// the seccomp filter to block `CLONE_NEWUSER`.
    pub disable_userns_supported: bool,
}

/// Why a command line could not be produced.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RenderError {
    /// Native apps are sandboxed by capabilities, not by bubblewrap.
    NotALinuxApp,
    /// No program given.
    EmptyProgram,
    /// The program path is not absolute or contains control characters.
    BadProgram,
    /// The runtime directory is not under `/run/user/`.
    BadRuntimeDir,
    /// A socket path is malformed, or points at the shared X11 socket directory.
    BadSocketPath,
    /// `IsolatedXwayland` needs a socket in the context.
    MissingXwaylandSocket,
    /// A storage-scope path is not acceptable. (Checked again here even though the manifest
    /// was validated: the last line of defence must not trust the previous one.)
    BadScopePath,
    /// An extra read-only mount is not acceptable.
    ForbiddenMount,
    /// An environment variable is not acceptable.
    BadEnv,
}

fn add(args: &mut Vec<String>, items: &[&str]) {
    for i in items {
        args.push((*i).to_string());
    }
}

fn socket_path_ok(p: &str) -> bool {
    p.len() < 256
        && p.starts_with('/')
        && !p.split('/').any(|c| c == "..")
        && !p.chars().any(char::is_control)
        && !p.starts_with("/tmp/.X11-unix")
}

fn runtime_dir_ok(p: &str) -> bool {
    p.len() < 128
        && p.starts_with("/run/user/")
        && !p.ends_with('/')
        && !p.split('/').any(|c| c == "..")
        && !p.chars().any(char::is_control)
}

/// Render the `bwrap` command line for one launch of `app`.
///
/// `eff` must come from the permission broker (`Broker::effective`) at the moment of the
/// launch. `program` is the command to run inside the sandbox; `program[0]` must be an
/// absolute path.
pub fn render_bwrap(
    app: &AppManifest,
    eff: &Effective,
    ctx: &RenderCtx<'_>,
    program: &[&str],
) -> Result<Vec<String>, RenderError> {
    if app.kind != AppKind::Linux {
        return Err(RenderError::NotALinuxApp);
    }
    let Some(first) = program.first() else {
        return Err(RenderError::EmptyProgram);
    };
    if !first.starts_with('/') || first.chars().any(char::is_control) {
        return Err(RenderError::BadProgram);
    }
    if !runtime_dir_ok(ctx.runtime_dir) {
        return Err(RenderError::BadRuntimeDir);
    }
    if !socket_path_ok(ctx.wayland_socket) {
        return Err(RenderError::BadSocketPath);
    }
    if app.scopes.iter().any(|s| !scope_path_is_allowed(s.path)) {
        return Err(RenderError::BadScopePath);
    }
    if app.sandbox.ro_mounts.iter().any(|m| !mount_path_is_allowed(m)) {
        return Err(RenderError::ForbiddenMount);
    }
    if app.sandbox.env.iter().any(|(n, v)| !env_is_allowed(n, v)) {
        return Err(RenderError::BadEnv);
    }

    let network = eff.allows(Permission::Network);
    let lock_userns = !app.sandbox.nested_userns && ctx.disable_userns_supported;
    let mut a: Vec<String> = Vec::new();

    // ---- isolation that is always on ----------------------------------------------------
    add(&mut a, &["bwrap", "--unshare-all"]);
    if lock_userns {
        // --disable-userns needs a user namespace of our own.
        add(&mut a, &["--unshare-user"]);
    }
    if network {
        add(&mut a, &["--share-net"]);
    }
    add(&mut a, &["--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv"]);

    // ---- environment: nothing from the outside, only what we set -----------------------
    add(&mut a, &["--setenv", "PATH", "/usr/bin:/bin"]);
    add(&mut a, &["--setenv", "HOME", "/tmp/home"]);
    add(&mut a, &["--setenv", "XDG_RUNTIME_DIR", ctx.runtime_dir]);
    for &(name, value) in app.sandbox.env {
        add(&mut a, &["--setenv", name, value]);
    }

    // ---- the minimum file system ------------------------------------------------------
    add(&mut a, &["--ro-bind", "/usr", "/usr"]);
    add(&mut a, &["--symlink", "usr/bin", "/bin"]);
    add(&mut a, &["--symlink", "usr/lib", "/lib"]);
    add(&mut a, &["--symlink", "usr/sbin", "/sbin"]);
    add(&mut a, &["--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache"]);
    add(&mut a, &["--ro-bind-try", "/etc/fonts", "/etc/fonts"]);
    add(&mut a, &["--ro-bind-try", "/etc/localtime", "/etc/localtime"]);
    if network {
        add(&mut a, &["--ro-bind-try", "/etc/ssl/certs", "/etc/ssl/certs"]);
        add(&mut a, &["--ro-bind-try", "/etc/resolv.conf", "/etc/resolv.conf"]);
    }
    add(&mut a, &["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]);
    add(&mut a, &["--dir", "/tmp/home", "--dir", ctx.runtime_dir]);

    // ---- the screen ------------------------------------------------------------------
    match app.sandbox.display {
        DisplayMode::Wayland => {
            let dest = format!("{}/wayland-0", ctx.runtime_dir);
            add(&mut a, &["--setenv", "WAYLAND_DISPLAY", "wayland-0"]);
            add(&mut a, &["--ro-bind", ctx.wayland_socket, &dest]);
        }
        DisplayMode::IsolatedXwayland => {
            let x = ctx.xwayland_socket.ok_or(RenderError::MissingXwaylandSocket)?;
            if !socket_path_ok(x) {
                return Err(RenderError::BadSocketPath);
            }
            add(&mut a, &["--setenv", "DISPLAY", ":0"]);
            add(&mut a, &["--dir", "/tmp/.X11-unix"]);
            add(&mut a, &["--ro-bind", x, "/tmp/.X11-unix/X0"]);
        }
    }

    // ---- extra read-only files from the manifest -------------------------------------
    for &m in app.sandbox.ro_mounts {
        add(&mut a, &["--ro-bind", m, m]);
    }

    // ---- storage scopes: only the ones granted right now ------------------------------
    for (i, scope) in app.scopes.iter().enumerate() {
        let Ok(n) = u8::try_from(i) else {
            continue;
        };
        if !eff.allows(Permission::Storage(ScopeId(n))) {
            continue;
        }
        let flag = if scope.write { "--bind" } else { "--ro-bind" };
        add(&mut a, &[flag, scope.path, scope.path]);
    }

    // ---- last lines of defence -------------------------------------------------------
    if lock_userns {
        add(&mut a, &["--disable-userns"]);
    }
    if let Some(fd) = ctx.seccomp_fd {
        add(&mut a, &["--seccomp", &fd.to_string()]);
    }
    add(&mut a, &["--chdir", "/tmp/home"]);
    add(&mut a, program);
    Ok(a)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
    use super::*;
    use kash_perm::reference::{APPS, CLOCK};
    use kash_perm::{PERM_SLOTS, SandboxProfile};

    const SOCKET: &str = "/run/kash/app/wayland-0";
    const RUNTIME: &str = "/run/user/1000";
    const PROGRAM: [&str; 2] = ["/usr/bin/app", "--flag"];

    fn ctx() -> RenderCtx<'static> {
        RenderCtx {
            wayland_socket: SOCKET,
            runtime_dir: RUNTIME,
            xwayland_socket: None,
            seccomp_fd: None,
            disable_userns_supported: true,
        }
    }

    fn eff_from_mask(mask: u32) -> Effective {
        let mut e = Effective::none();
        for slot in 0..PERM_SLOTS {
            if mask & (1 << slot) != 0 {
                e = e.with(Permission::from_slot(slot).unwrap());
            }
        }
        e
    }

    fn has(args: &[String], s: &str) -> bool {
        args.iter().any(|a| a == s)
    }

    fn has_seq(args: &[String], seq: &[&str]) -> bool {
        args.windows(seq.len()).any(|w| w.iter().zip(seq).all(|(a, b)| a == b))
    }

    /// All `(src, dst)` pairs that follow `flag`.
    fn pairs(args: &[String], flag: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for i in 0..args.len() {
            if args[i] == flag && i + 2 < args.len() {
                out.push((args[i + 1].clone(), args[i + 2].clone()));
            }
        }
        out
    }

    const BASE_FLAGS: [&str; 5] =
        ["--unshare-all", "--die-with-parent", "--new-session", "--clearenv", "bwrap"];

    #[test]
    fn the_isolation_is_always_there() {
        let mail = APPS[0];
        let a = render_bwrap(&mail, &Effective::none(), &ctx(), &PROGRAM).unwrap();
        for f in BASE_FLAGS {
            assert!(has(&a, f), "missing {f}");
        }
        assert!(has_seq(&a, &["--cap-drop", "ALL"]));
        assert_eq!(a[0], "bwrap");
        // The command comes last, unchanged, after the working directory.
        assert_eq!(&a[a.len() - 2..], ["/usr/bin/app", "--flag"]);
        assert!(has_seq(&a, &["--chdir", "/tmp/home", "/usr/bin/app", "--flag"]));
        // The environment is cleared before anything is set.
        let clear = a.iter().position(|x| x == "--clearenv").unwrap();
        let first_set = a.iter().position(|x| x == "--setenv").unwrap();
        assert!(clear < first_set);
    }

    #[test]
    fn network_only_when_granted() {
        let mail = APPS[0];
        let off = render_bwrap(&mail, &Effective::none(), &ctx(), &PROGRAM).unwrap();
        assert!(!has(&off, "--share-net"));
        assert!(!has(&off, "/etc/resolv.conf"));
        assert!(!has(&off, "/etc/ssl/certs"));
        let on = render_bwrap(
            &mail,
            &Effective::none().with(Permission::Network),
            &ctx(),
            &PROGRAM,
        )
        .unwrap();
        assert!(has(&on, "--share-net"));
        assert!(has(&on, "/etc/resolv.conf"));
    }

    #[test]
    fn storage_scopes_appear_only_when_granted_and_keep_their_mode() {
        let mail = APPS[0]; // read-write scope
        let pdf = APPS[1]; // read-only scope
        let scope0 = Permission::Storage(ScopeId(0));
        let none = render_bwrap(&mail, &Effective::none(), &ctx(), &PROGRAM).unwrap();
        assert!(!has(&none, "/home/user/Mail"));
        let rw = render_bwrap(&mail, &Effective::none().with(scope0), &ctx(), &PROGRAM).unwrap();
        assert!(has_seq(&rw, &["--bind", "/home/user/Mail", "/home/user/Mail"]));
        let ro = render_bwrap(&pdf, &Effective::none().with(scope0), &ctx(), &PROGRAM).unwrap();
        assert!(has_seq(&ro, &["--ro-bind", "/home/user/Documents", "/home/user/Documents"]));
        assert!(!has_seq(&ro, &["--bind", "/home/user/Documents", "/home/user/Documents"]));
        // The other app's folder is never mounted.
        assert!(!has(&ro, "/home/user/Mail"));
    }

    #[test]
    fn nested_user_namespaces_only_for_browsers() {
        let mail = APPS[0];
        let web = APPS[2];
        let a = render_bwrap(&mail, &Effective::none(), &ctx(), &PROGRAM).unwrap();
        assert!(has(&a, "--disable-userns") && has(&a, "--unshare-user"));
        let b = render_bwrap(&web, &Effective::none(), &ctx(), &PROGRAM).unwrap();
        assert!(!has(&b, "--disable-userns"));
        // An old bubblewrap without the option: leave it out (the seccomp filter must cover it).
        let old = RenderCtx { disable_userns_supported: false, ..ctx() };
        let c = render_bwrap(&mail, &Effective::none(), &old, &PROGRAM).unwrap();
        assert!(!has(&c, "--disable-userns"));
    }

    #[test]
    fn seccomp_descriptor_is_passed_on() {
        let c = RenderCtx { seccomp_fd: Some(9), ..ctx() };
        let a = render_bwrap(&APPS[0], &Effective::none(), &c, &PROGRAM).unwrap();
        assert!(has_seq(&a, &["--seccomp", "9"]));
        let b = render_bwrap(&APPS[0], &Effective::none(), &ctx(), &PROGRAM).unwrap();
        assert!(!has(&b, "--seccomp"));
    }

    #[test]
    fn display_modes() {
        let w = render_bwrap(&APPS[0], &Effective::none(), &ctx(), &PROGRAM).unwrap();
        assert!(has_seq(&w, &["--ro-bind", SOCKET, "/run/user/1000/wayland-0"]));
        assert!(has_seq(&w, &["--setenv", "WAYLAND_DISPLAY", "wayland-0"]));
        assert!(!has(&w, "DISPLAY"));

        let x_app = AppManifest {
            sandbox: SandboxProfile { display: DisplayMode::IsolatedXwayland, ..APPS[0].sandbox },
            ..APPS[0]
        };
        assert_eq!(
            render_bwrap(&x_app, &Effective::none(), &ctx(), &PROGRAM),
            Err(RenderError::MissingXwaylandSocket)
        );
        let xc = RenderCtx { xwayland_socket: Some("/run/kash/app/X0"), ..ctx() };
        let x = render_bwrap(&x_app, &Effective::none(), &xc, &PROGRAM).unwrap();
        assert!(has_seq(&x, &["--ro-bind", "/run/kash/app/X0", "/tmp/.X11-unix/X0"]));
        assert!(has_seq(&x, &["--setenv", "DISPLAY", ":0"]));
        assert!(!has(&x, "WAYLAND_DISPLAY"));
        // The host's shared X11 socket directory can never be the source.
        let shared = RenderCtx { xwayland_socket: Some("/tmp/.X11-unix/X0"), ..ctx() };
        assert_eq!(
            render_bwrap(&x_app, &Effective::none(), &shared, &PROGRAM),
            Err(RenderError::BadSocketPath)
        );
    }

    #[test]
    fn bad_inputs_are_refused() {
        let mail = APPS[0];
        let e = Effective::none();
        assert_eq!(
            render_bwrap(&APPS[4], &e, &ctx(), &PROGRAM),
            Err(RenderError::NotALinuxApp)
        );
        assert_eq!(APPS[4].id, CLOCK);
        assert_eq!(render_bwrap(&mail, &e, &ctx(), &[]), Err(RenderError::EmptyProgram));
        for p in ["app", "./app", "", "/usr/bin/a\nb"] {
            assert_eq!(render_bwrap(&mail, &e, &ctx(), &[p]), Err(RenderError::BadProgram), "{p:?}");
        }
        for rd in ["/tmp", "/run/user/", "/run/user/1000/", "/run/user/../etc", "/run/usr/1"] {
            let c = RenderCtx { runtime_dir: rd, ..ctx() };
            assert_eq!(render_bwrap(&mail, &e, &c, &PROGRAM), Err(RenderError::BadRuntimeDir), "{rd}");
        }
        for s in ["wayland-0", "/run/../etc/passwd", "/tmp/.X11-unix/X0", "/run/a\0b"] {
            let c = RenderCtx { wayland_socket: s, ..ctx() };
            assert_eq!(render_bwrap(&mail, &e, &c, &PROGRAM), Err(RenderError::BadSocketPath), "{s:?}");
        }
    }

    #[test]
    fn the_renderer_does_not_trust_an_unvalidated_manifest() {
        let mail = APPS[0];
        let e = Effective::none();
        let evil_mount = AppManifest {
            sandbox: SandboxProfile { ro_mounts: &["/etc"], ..mail.sandbox },
            ..mail
        };
        assert_eq!(render_bwrap(&evil_mount, &e, &ctx(), &PROGRAM), Err(RenderError::ForbiddenMount));
        let evil_env = AppManifest {
            sandbox: SandboxProfile { env: &[("LD_PRELOAD", "/x.so")], ..mail.sandbox },
            ..mail
        };
        assert_eq!(render_bwrap(&evil_env, &e, &ctx(), &PROGRAM), Err(RenderError::BadEnv));
        static HOME: [kash_perm::StorageScope; 1] = [kash_perm::StorageScope {
            volume: kash_policy::VolumeId(2),
            write: true,
            path: "/home/user",
        }];
        let evil_scope = AppManifest { scopes: &HOME, ..mail };
        assert_eq!(render_bwrap(&evil_scope, &e, &ctx(), &PROGRAM), Err(RenderError::BadScopePath));
    }

    /// Exhaustive: all 2^11 permission combinations for every Linux app.
    #[test]
    fn invariants_hold_for_every_permission_combination() {
        for app in APPS.iter().filter(|a| a.kind == AppKind::Linux) {
            for mask in 0..(1u32 << PERM_SLOTS) {
                let eff = eff_from_mask(mask);
                let a = render_bwrap(app, &eff, &ctx(), &PROGRAM).unwrap();

                // Always-on isolation.
                for f in BASE_FLAGS {
                    assert!(has(&a, f));
                }
                assert!(has_seq(&a, &["--cap-drop", "ALL"]));
                for banned in ["--dev-bind", "--dev-bind-try", "--bind-try", "--privileged"] {
                    assert!(!has(&a, banned), "{banned}");
                }

                // The network exists only with the grant.
                assert_eq!(has(&a, "--share-net"), eff.allows(Permission::Network));

                // Writable binds: exactly the granted read-write scopes, source == destination.
                let rw = pairs(&a, "--bind");
                let expected_rw: Vec<(String, String)> = app
                    .scopes
                    .iter()
                    .enumerate()
                    .filter(|(i, s)| s.write && eff.allows(Permission::Storage(ScopeId(*i as u8))))
                    .map(|(_, s)| (s.path.to_string(), s.path.to_string()))
                    .collect();
                assert_eq!(rw, expected_rw);

                // Read-only binds: the fixed base, the sockets, the manifest mounts and
                // the granted read-only scopes. Nothing else, and never "/".
                let mut allowed_ro: Vec<String> =
                    vec!["/usr".into(), SOCKET.into()];
                allowed_ro.extend(app.sandbox.ro_mounts.iter().map(|m| m.to_string()));
                for (i, s) in app.scopes.iter().enumerate() {
                    if !s.write && eff.allows(Permission::Storage(ScopeId(i as u8))) {
                        allowed_ro.push(s.path.to_string());
                    }
                }
                for (src, _) in pairs(&a, "--ro-bind") {
                    assert_ne!(src, "/");
                    assert!(allowed_ro.contains(&src), "unexpected ro-bind of {src}");
                }

                // A scope that was not granted does not appear anywhere.
                for (i, s) in app.scopes.iter().enumerate() {
                    if !eff.allows(Permission::Storage(ScopeId(i as u8))) {
                        assert!(!has(&a, s.path), "ungranted scope {} mounted", s.path);
                    }
                }

                // The environment: only what the launcher and the manifest set.
                let mut names: Vec<String> =
                    pairs(&a, "--setenv").into_iter().map(|(n, _)| n).collect();
                names.sort();
                let mut expected: Vec<String> = vec![
                    "HOME".into(),
                    "PATH".into(),
                    "WAYLAND_DISPLAY".into(),
                    "XDG_RUNTIME_DIR".into(),
                ];
                expected.extend(app.sandbox.env.iter().map(|(n, _)| n.to_string()));
                expected.sort();
                assert_eq!(names, expected);

                // The command is last, unchanged.
                assert_eq!(&a[a.len() - 2..], ["/usr/bin/app", "--flag"]);
            }
        }
    }
}
