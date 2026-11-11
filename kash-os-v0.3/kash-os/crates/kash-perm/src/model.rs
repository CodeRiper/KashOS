//! App manifests, sandbox profiles and the rules that keep them honest.

use kash_abi::CellId;
use kash_policy::{Cap, CellKind, CellSpec, Hardware, Policy, Proto, Sensor, VolumeId};

/// Most apps one system may declare.
pub const MAX_APPS: usize = 32;
/// Most storage scopes per app.
pub const MAX_SCOPES: usize = 4;
/// Number of permission slots per app: seven fixed kinds plus the storage scopes.
pub const PERM_SLOTS: usize = 7 + MAX_SCOPES;

/// Identifies an app.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AppId(pub u16);

/// Index of one of an app's storage scopes (`0..MAX_SCOPES`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ScopeId(pub u8);

/// Something an app can ask for. Everything starts denied.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Permission {
    /// Use the network (through the cell's firewall profile and route).
    Network,
    /// Record from the microphone.
    Microphone,
    /// Use the camera.
    Camera,
    /// Read motion sensors.
    Motion,
    /// Play sound.
    Audio,
    /// Read the clipboard. (Writing to another cell is always a user gesture.)
    ClipboardRead,
    /// Keep running while it is not in the foreground.
    Background,
    /// Access one storage scope: a single directory the user picked.
    Storage(ScopeId),
}

impl Permission {
    /// Position in an app's permission table, or `None` for a scope number out of range.
    pub fn slot(self) -> Option<usize> {
        match self {
            Permission::Network => Some(0),
            Permission::Microphone => Some(1),
            Permission::Camera => Some(2),
            Permission::Motion => Some(3),
            Permission::Audio => Some(4),
            Permission::ClipboardRead => Some(5),
            Permission::Background => Some(6),
            Permission::Storage(ScopeId(n)) => {
                let n = usize::from(n);
                if n < MAX_SCOPES {
                    Some(7 + n)
                } else {
                    None
                }
            }
        }
    }

    /// The permission stored at a slot.
    pub fn from_slot(slot: usize) -> Option<Self> {
        match slot {
            0 => Some(Permission::Network),
            1 => Some(Permission::Microphone),
            2 => Some(Permission::Camera),
            3 => Some(Permission::Motion),
            4 => Some(Permission::Audio),
            5 => Some(Permission::ClipboardRead),
            6 => Some(Permission::Background),
            s if s >= 7 && s < PERM_SLOTS => {
                u8::try_from(s - 7).ok().map(|n| Permission::Storage(ScopeId(n)))
            }
            _ => None,
        }
    }

    /// Sensors get an indicator in the trusted UI while they are in use.
    pub const fn is_sensor(self) -> bool {
        matches!(self, Permission::Microphone | Permission::Camera | Permission::Motion)
    }
}

/// A storage scope: one directory (inside the cell's own file system) that the app may see.
/// The rest of the file system does not exist for it. (GrapheneOS calls this "Storage
/// Scopes".)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StorageScope {
    /// Which volume of the cell it lives on. Must be a volume the cell was given.
    pub volume: VolumeId,
    /// Read-write (`true`) or read-only (`false`).
    pub write: bool,
    /// Absolute directory path inside the guest, for example `/home/user/Documents/Taxes`.
    pub path: &'static str,
}

/// What kind of program an app is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AppKind {
    /// A native Rust program: its own protection domain, sandboxed by capabilities.
    Native,
    /// A Linux program (Debian package or Flatpak) inside a `Vm` cell.
    Linux,
}

/// How a Linux app reaches the screen. There is no "shared X11" option on purpose: any X11
/// client can read every other client's keystrokes and windows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DisplayMode {
    /// A Wayland socket made for this app (use a compositor that supports the
    /// security-context protocol so the app gets a restricted socket).
    Wayland,
    /// A private, rootless Xwayland instance for this one app (for old X11 programs).
    IsolatedXwayland,
}

/// Which compiled seccomp filter to load. The filters themselves are built in the guest
/// image (see `docs/APP_SANDBOX.md`); the manifest only names one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SeccompProfile {
    /// Almost nothing: compute and file I/O.
    Strict,
    /// A normal desktop application.
    Desktop,
    /// A web browser (needs more, for its own sandbox).
    Browser,
}

/// The sandbox a Linux app runs in. There is deliberately **no** option to turn off
/// namespaces, capability dropping or `no_new_privs`: those are always on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SandboxProfile {
    /// How it gets a screen.
    pub display: DisplayMode,
    /// Which syscall filter.
    pub seccomp: SeccompProfile,
    /// Allow the app to create its own user namespaces (browsers need this for their own
    /// sandbox). Everyone else gets none.
    pub nested_userns: bool,
    /// Extra read-only directories (fonts, icons, a runtime). Never a whole system tree.
    pub ro_mounts: &'static [&'static str],
    /// Extra environment variables. The environment is otherwise empty.
    pub env: &'static [(&'static str, &'static str)],
}

/// One app.
#[derive(Clone, Copy, Debug)]
pub struct AppManifest {
    /// Its ID.
    pub id: AppId,
    /// A unique, non-empty name.
    pub name: &'static str,
    /// Native or Linux.
    pub kind: AppKind,
    /// The cell it runs in. A Linux app must be in a `Vm` cell, a native app in a `Service`.
    pub cell: CellId,
    /// Everything it may ever ask for. Anything not listed is refused without even a prompt.
    pub requests: &'static [Permission],
    /// Its storage scopes. `Permission::Storage(ScopeId(n))` refers to `scopes[n]`.
    pub scopes: &'static [StorageScope],
    /// Its sandbox (used for Linux apps).
    pub sandbox: SandboxProfile,
}

/// Why an app list was rejected.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AppError {
    /// More than `MAX_APPS`.
    TooManyApps,
    /// Empty name.
    EmptyName(AppId),
    /// Two apps share an ID.
    DuplicateId(AppId),
    /// Two apps share a name.
    DuplicateName(AppId),
    /// The cell does not exist.
    UnknownCell {
        /// The app.
        app: AppId,
        /// The missing cell.
        cell: CellId,
    },
    /// Linux apps belong in `Vm` cells and native apps in `Service` cells.
    WrongCellKind(AppId),
    /// More than `MAX_SCOPES` scopes.
    TooManyScopes(AppId),
    /// A scope path is malformed, too broad (a whole home directory), hidden (`.ssh`) or in a
    /// forbidden place.
    BadScopePath(AppId),
    /// An extra read-only mount is malformed or forbidden.
    ForbiddenMount(AppId),
    /// An environment variable is malformed or dangerous (`LD_*`, `DISPLAY`, a socket...).
    BadEnv(AppId),
    /// The same permission is listed twice.
    DuplicateRequest(AppId),
    /// A storage permission names a scope that does not exist.
    BadScopeRef(AppId),
    /// The app asks for something its cell's policy does not allow.
    AboveCeiling {
        /// The app.
        app: AppId,
        /// The permission.
        perm: Permission,
    },
}

// ---------------------------------------------------------------------------------------
// Path and environment safety
// ---------------------------------------------------------------------------------------

/// Whole directory trees that no app may ever be given.
const FORBIDDEN_TREES: [&str; 14] = [
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/var/run",
    "/root",
    "/boot",
    "/tmp/.X11-unix",
    "/etc/shadow",
    "/etc/ssh",
    "/etc/ssl/private",
    "/var/lib/docker",
    "/var/lib/containerd",
    "/var/lib/flatpak",
];

/// Directories that may not be mounted *as a whole* (their sub-directories may).
const FORBIDDEN_EXACT: [&str; 8] = ["/home", "/usr", "/etc", "/var", "/tmp", "/lib", "/bin", "/sbin"];

/// Environment variables a manifest may not set: the launcher controls them, or they point
/// at sockets and libraries that break the sandbox.
const FORBIDDEN_ENV: [&str; 10] = [
    "DISPLAY",
    "XAUTHORITY",
    "SSH_AUTH_SOCK",
    "DBUS_SESSION_BUS_ADDRESS",
    "GPG_AGENT_INFO",
    "PATH",
    "HOME",
    "XDG_RUNTIME_DIR",
    "WAYLAND_DISPLAY",
    "TERM",
];

fn under(path: &str, tree: &str) -> bool {
    path.strip_prefix(tree)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn well_formed(path: &str) -> bool {
    if path.len() > 255 {
        return false;
    }
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    rest.split('/').all(|c| {
        !c.is_empty() && c != "." && c != ".." && !c.chars().any(|ch| ch.is_control())
    })
}

/// Is this path in a place no sandbox may expose (system trees, sockets, secrets)?
pub fn is_forbidden_mount(path: &str) -> bool {
    FORBIDDEN_EXACT.iter().any(|f| path == *f) || FORBIDDEN_TREES.iter().any(|t| under(path, t))
}

fn is_whole_home(path: &str) -> bool {
    match path.strip_prefix("/home/") {
        Some(rest) => rest.split('/').count() < 2, // "/home/alice" is the whole home directory
        None => false,
    }
}

fn has_hidden_component(path: &str) -> bool {
    path.split('/').any(|c| c.starts_with('.'))
}

/// Is this an acceptable storage-scope directory? It must be absolute and clean, not in a
/// forbidden place, not a whole home directory, and have no hidden component (those are
/// where keys and tokens live: `.ssh`, `.gnupg`, `.mozilla`, ...).
pub fn scope_path_is_allowed(path: &str) -> bool {
    well_formed(path)
        && !is_forbidden_mount(path)
        && !is_whole_home(path)
        && !has_hidden_component(path)
}

/// Is this an acceptable extra read-only mount? (Absolute, clean, and not a system tree.)
pub fn mount_path_is_allowed(path: &str) -> bool {
    well_formed(path) && !is_forbidden_mount(path)
}

/// Is this an acceptable environment variable for a manifest?
pub fn env_is_allowed(name: &str, value: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && !name.starts_with("LD_")
        && !FORBIDDEN_ENV.iter().any(|f| *f == name)
        && value.len() <= 1024
        && !value.chars().any(|c| c.is_control())
}

// ---------------------------------------------------------------------------------------
// Ceiling and validation
// ---------------------------------------------------------------------------------------

fn has_sensor(cell: &CellSpec, sensor: Sensor) -> bool {
    cell.caps.iter().any(|c| matches!(c, Cap::Sensor(s) if *s == sensor))
}

/// May an app in this cell ever have this permission? This is the **ceiling**: the cell's
/// policy decides, not the app and not the user.
pub fn ceiling_allows(cell: &CellSpec, app: &AppManifest, perm: Permission) -> bool {
    match perm {
        Permission::Network => cell.caps.iter().any(|c| matches!(c, Cap::Net { .. })),
        Permission::Microphone => has_sensor(cell, Sensor::Microphone),
        Permission::Camera => has_sensor(cell, Sensor::Camera),
        Permission::Motion => has_sensor(cell, Sensor::Motion),
        Permission::Audio => {
            cell.caps.iter().any(|c| matches!(c, Cap::Hardware(Hardware::Audio)))
        }
        Permission::ClipboardRead => cell
            .caps
            .iter()
            .any(|c| matches!(c, Cap::Peer { proto: Proto::Clipboard, .. })),
        Permission::Background => true,
        Permission::Storage(ScopeId(n)) => match app.scopes.get(usize::from(n)) {
            Some(scope) => cell.caps.iter().any(|c| {
                matches!(c, Cap::Storage { volume, write }
                    if *volume == scope.volume && (*write || !scope.write))
            }),
            None => false,
        },
    }
}

/// Check every app against the cell policy. A list that fails must never ship.
pub fn validate_apps(policy: &Policy<'_>, apps: &[AppManifest]) -> Result<(), AppError> {
    if apps.len() > MAX_APPS {
        return Err(AppError::TooManyApps);
    }
    for (i, app) in apps.iter().enumerate() {
        if app.name.is_empty() {
            return Err(AppError::EmptyName(app.id));
        }
        for other in apps.iter().skip(i + 1) {
            if other.id == app.id {
                return Err(AppError::DuplicateId(app.id));
            }
            if other.name == app.name {
                return Err(AppError::DuplicateName(app.id));
            }
        }
        let cell = policy
            .cell(app.cell)
            .ok_or(AppError::UnknownCell { app: app.id, cell: app.cell })?;
        match (app.kind, cell.kind) {
            (AppKind::Linux, CellKind::Vm) | (AppKind::Native, CellKind::Service) => {}
            _ => return Err(AppError::WrongCellKind(app.id)),
        }
        if app.scopes.len() > MAX_SCOPES {
            return Err(AppError::TooManyScopes(app.id));
        }
        if app.scopes.iter().any(|s| !scope_path_is_allowed(s.path)) {
            return Err(AppError::BadScopePath(app.id));
        }
        if app.sandbox.ro_mounts.iter().any(|m| !mount_path_is_allowed(m)) {
            return Err(AppError::ForbiddenMount(app.id));
        }
        if app.sandbox.env.iter().any(|(n, v)| !env_is_allowed(n, v)) {
            return Err(AppError::BadEnv(app.id));
        }
        for (j, perm) in app.requests.iter().enumerate() {
            if app.requests.iter().skip(j + 1).any(|p| p == perm) {
                return Err(AppError::DuplicateRequest(app.id));
            }
            if let Permission::Storage(ScopeId(n)) = *perm {
                if usize::from(n) >= app.scopes.len() {
                    return Err(AppError::BadScopeRef(app.id));
                }
            }
            if !ceiling_allows(cell, app, *perm) {
                return Err(AppError::AboveCeiling { app: app.id, perm: *perm });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
    use super::*;
    use crate::reference::{APPS, CLOCK, MAIL, PDF, VIEWER, WEB};
    use kash_policy::reference as cells;

    fn policy() -> Policy<'static> {
        cells::POLICY
    }

    fn only(app: AppManifest) -> Result<(), AppError> {
        validate_apps(&policy(), &[app])
    }

    #[test]
    fn the_reference_apps_are_valid() {
        assert_eq!(validate_apps(&policy(), &APPS), Ok(()));
        assert_eq!(validate_apps(&policy(), &[]), Ok(()));
    }

    #[test]
    fn slots_round_trip() {
        for slot in 0..PERM_SLOTS {
            let p = Permission::from_slot(slot).unwrap();
            assert_eq!(p.slot(), Some(slot));
        }
        assert_eq!(Permission::from_slot(PERM_SLOTS), None);
        assert_eq!(Permission::Storage(ScopeId(MAX_SCOPES as u8)).slot(), None);
        assert!(Permission::Camera.is_sensor());
        assert!(!Permission::Network.is_sensor());
    }

    #[test]
    fn identity_and_cell_rules() {
        let base = APPS[0];
        assert_eq!(
            validate_apps(&policy(), &[base, AppManifest { name: "other", ..base }]),
            Err(AppError::DuplicateId(base.id))
        );
        assert_eq!(
            validate_apps(&policy(), &[base, AppManifest { id: AppId(77), ..base }]),
            Err(AppError::DuplicateName(base.id))
        );
        assert_eq!(
            only(AppManifest { name: "", ..base }),
            Err(AppError::EmptyName(base.id))
        );
        assert_eq!(
            only(AppManifest { cell: CellId(200), ..base }),
            Err(AppError::UnknownCell { app: base.id, cell: CellId(200) })
        );
        // A Linux app cannot live in a service cell, and a native app cannot live in a VM.
        assert_eq!(
            only(AppManifest { cell: cells::UI, ..base }),
            Err(AppError::WrongCellKind(base.id))
        );
        let native = APPS[4];
        assert_eq!(native.id, CLOCK);
        assert_eq!(
            only(AppManifest { cell: cells::PERSONAL, ..native }),
            Err(AppError::WrongCellKind(native.id))
        );
        // Not even a driver VM can host an app.
        assert_eq!(
            only(AppManifest { cell: cells::USBVM, ..base }),
            Err(AppError::WrongCellKind(base.id))
        );
    }

    #[test]
    fn a_manifest_cannot_ask_for_more_than_its_cell_allows() {
        // The disposable cell has no sensors and no storage.
        let viewer = APPS[3];
        assert_eq!(viewer.id, VIEWER);
        let ask = |requests: &'static [Permission], perm: Permission| {
            assert_eq!(
                only(AppManifest { requests, ..viewer }),
                Err(AppError::AboveCeiling { app: viewer.id, perm })
            );
        };
        ask(&[Permission::Microphone], Permission::Microphone);
        ask(&[Permission::Camera], Permission::Camera);
        ask(&[Permission::Motion], Permission::Motion);
        ask(&[Permission::Audio], Permission::Audio);
        // A native app in the UI cell has no network grant.
        let clock = APPS[4];
        assert_eq!(
            only(AppManifest { requests: &[Permission::Network], ..clock }),
            Err(AppError::AboveCeiling { app: clock.id, perm: Permission::Network })
        );
        // The PDF viewer's scope is read-only: it cannot be widened to read-write unless the
        // cell itself has a read-write grant (here it does), but a scope on a volume the cell
        // was never given is above the ceiling.
        let pdf = APPS[1];
        assert_eq!(pdf.id, PDF);
        static OTHER_VOLUME: [StorageScope; 1] = [StorageScope {
            volume: VolumeId(99),
            write: false,
            path: "/home/user/Documents",
        }];
        assert_eq!(
            only(AppManifest { scopes: &OTHER_VOLUME, ..pdf }),
            Err(AppError::AboveCeiling { app: pdf.id, perm: Permission::Storage(ScopeId(0)) })
        );
    }

    #[test]
    fn request_list_rules() {
        let mail = APPS[0];
        assert_eq!(mail.id, MAIL);
        assert_eq!(
            only(AppManifest {
                requests: &[Permission::Network, Permission::Network],
                ..mail
            }),
            Err(AppError::DuplicateRequest(mail.id))
        );
        assert_eq!(
            only(AppManifest { requests: &[Permission::Storage(ScopeId(1))], ..mail }),
            Err(AppError::BadScopeRef(mail.id))
        );
        assert_eq!(
            only(AppManifest { requests: &[Permission::Storage(ScopeId(9))], ..mail }),
            Err(AppError::BadScopeRef(mail.id))
        );
    }

    #[test]
    fn scope_paths_are_checked() {
        for good in [
            "/home/user/Documents",
            "/home/user/Documents/Taxes 2026",
            "/data/shared/project",
            "/srv/www",
        ] {
            assert!(scope_path_is_allowed(good), "{good}");
        }
        for bad in [
            "",
            "/",
            "relative/path",
            "/home",
            "/home/user", // the whole home directory
            "/home/user/",
            "/home/user/.ssh",
            "/home/user/Documents/.git",
            "/home/user/../root",
            "/home/user//Documents",
            "/home/user/./Documents",
            "/etc",
            "/etc/ssh/keys",
            "/proc/1/mem",
            "/dev/dri",
            "/run/user/1000/bus",
            "/var/run/docker.sock",
            "/tmp",
            "/tmp/.X11-unix/X0",
            "/usr",
            "/root/notes",
            "/home/user/tab\tname",
        ] {
            assert!(!scope_path_is_allowed(bad), "accepted {bad:?}");
        }
        // Similar-looking names are not confused with forbidden trees.
        assert!(scope_path_is_allowed("/devices/lab"));
        assert!(scope_path_is_allowed("/process/results"));
    }

    #[test]
    fn manifests_with_bad_paths_or_env_are_rejected() {
        let mail = APPS[0];
        static WHOLE_HOME: [StorageScope; 1] =
            [StorageScope { volume: cells::V_PERSONAL, write: true, path: "/home/user" }];
        assert_eq!(
            only(AppManifest { scopes: &WHOLE_HOME, ..mail }),
            Err(AppError::BadScopePath(mail.id))
        );
        let bad_mount = SandboxProfile { ro_mounts: &["/etc"], ..mail.sandbox };
        assert_eq!(
            only(AppManifest { sandbox: bad_mount, ..mail }),
            Err(AppError::ForbiddenMount(mail.id))
        );
        let sock = SandboxProfile { ro_mounts: &["/run/user/1000/bus"], ..mail.sandbox };
        assert_eq!(
            only(AppManifest { sandbox: sock, ..mail }),
            Err(AppError::ForbiddenMount(mail.id))
        );
        const BAD_ENVS: [&[(&str, &str)]; 7] = [
            &[("LD_PRELOAD", "/tmp/evil.so")],
            &[("DISPLAY", ":0")],
            &[("SSH_AUTH_SOCK", "/tmp/agent")],
            &[("lower", "x")],
            &[("1BAD", "x")],
            &[("", "x")],
            &[("OK", "line\nbreak")],
        ];
        for env in BAD_ENVS {
            let p = SandboxProfile { env, ..mail.sandbox };
            assert_eq!(
                only(AppManifest { sandbox: p, ..mail }),
                Err(AppError::BadEnv(mail.id)),
                "{env:?}"
            );
        }
        assert!(env_is_allowed("LANG", "C.UTF-8"));
        assert!(env_is_allowed("MOZ_ENABLE_WAYLAND", "1"));
    }

    #[test]
    fn too_many_apps_and_scopes() {
        let base = APPS[0];
        let many: std::vec::Vec<AppManifest> = (0..=MAX_APPS as u16)
            .map(|i| AppManifest { id: AppId(i), ..base })
            .collect();
        assert_eq!(validate_apps(&policy(), &many), Err(AppError::TooManyApps));
        static FIVE: [StorageScope; 5] =
            [StorageScope { volume: cells::V_PERSONAL, write: false, path: "/data/a" }; 5];
        assert_eq!(
            only(AppManifest { scopes: &FIVE, ..base }),
            Err(AppError::TooManyScopes(base.id))
        );
    }

    #[test]
    fn the_web_app_can_use_sensors_in_its_own_cell() {
        let web = APPS[2];
        assert_eq!(web.id, WEB);
        assert!(web.requests.contains(&Permission::Camera));
        assert!(web.sandbox.nested_userns); // browsers need it for their own sandbox
        assert!(!APPS[0].sandbox.nested_userns); // nobody else gets it
    }
}
