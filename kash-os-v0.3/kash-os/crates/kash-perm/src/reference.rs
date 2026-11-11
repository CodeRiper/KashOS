//! Example apps for the reference cell policy (`kash_policy::reference`).
//!
//! They show the pattern: ask for as little as possible, keep storage scopes narrow, give
//! network only to apps that need it, and give nobody sensors by default.

use kash_policy::reference::{BROWSER, DISPOSABLE, PERSONAL, UI, V_BROWSER, V_PERSONAL};

use crate::model::{
    AppId, AppKind, AppManifest, DisplayMode, Permission, SandboxProfile, ScopeId, SeccompProfile,
    StorageScope,
};

/// A mail client.
pub const MAIL: AppId = AppId(1);
/// A PDF viewer (no network, ever).
pub const PDF: AppId = AppId(2);
/// A web browser.
pub const WEB: AppId = AppId(3);
/// A viewer for untrusted files in the disposable cell.
pub const VIEWER: AppId = AppId(4);
/// A native Rust clock widget.
pub const CLOCK: AppId = AppId(5);

const MAIL_SCOPES: [StorageScope; 1] =
    [StorageScope { volume: V_PERSONAL, write: true, path: "/home/user/Mail" }];
const PDF_SCOPES: [StorageScope; 1] =
    [StorageScope { volume: V_PERSONAL, write: false, path: "/home/user/Documents" }];
const WEB_SCOPES: [StorageScope; 1] =
    [StorageScope { volume: V_BROWSER, write: true, path: "/home/user/Downloads" }];

const DESKTOP: SandboxProfile = SandboxProfile {
    display: DisplayMode::Wayland,
    seccomp: SeccompProfile::Desktop,
    nested_userns: false,
    ro_mounts: &["/usr/share/fonts", "/usr/share/icons"],
    env: &[("LANG", "C.UTF-8")],
};

const STRICT: SandboxProfile = SandboxProfile {
    display: DisplayMode::Wayland,
    seccomp: SeccompProfile::Strict,
    nested_userns: false,
    ro_mounts: &["/usr/share/fonts"],
    env: &[("LANG", "C.UTF-8")],
};

const BROWSER_SANDBOX: SandboxProfile = SandboxProfile {
    display: DisplayMode::Wayland,
    seccomp: SeccompProfile::Browser,
    nested_userns: true,
    ro_mounts: &["/usr/share/fonts"],
    env: &[("LANG", "C.UTF-8"), ("MOZ_ENABLE_WAYLAND", "1")],
};

/// The example apps. The order matters to the tests: mail, pdf, web, viewer, clock.
pub static APPS: [AppManifest; 5] = [
    AppManifest {
        id: MAIL,
        name: "mail",
        kind: AppKind::Linux,
        cell: PERSONAL,
        requests: &[Permission::Network, Permission::Storage(ScopeId(0))],
        scopes: &MAIL_SCOPES,
        sandbox: DESKTOP,
    },
    AppManifest {
        id: PDF,
        name: "pdf-viewer",
        kind: AppKind::Linux,
        cell: PERSONAL,
        requests: &[Permission::Storage(ScopeId(0))],
        scopes: &PDF_SCOPES,
        sandbox: STRICT,
    },
    AppManifest {
        id: WEB,
        name: "web-browser",
        kind: AppKind::Linux,
        cell: BROWSER,
        requests: &[
            Permission::Network,
            Permission::Microphone,
            Permission::Camera,
            Permission::Audio,
            Permission::Storage(ScopeId(0)),
        ],
        scopes: &WEB_SCOPES,
        sandbox: BROWSER_SANDBOX,
    },
    AppManifest {
        id: VIEWER,
        name: "file-viewer",
        kind: AppKind::Linux,
        cell: DISPOSABLE,
        requests: &[Permission::Network],
        scopes: &[],
        sandbox: STRICT,
    },
    AppManifest {
        id: CLOCK,
        name: "clock",
        kind: AppKind::Native,
        cell: UI,
        requests: &[Permission::Background],
        scopes: &[],
        sandbox: STRICT,
    },
];
