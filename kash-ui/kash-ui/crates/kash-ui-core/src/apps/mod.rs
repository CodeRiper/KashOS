#[cfg(any(feature = "app-files", feature = "app-photos", feature = "app-terminal", feature = "desktop"))]
pub mod files;
#[cfg(any(feature = "app-settings", feature = "desktop"))]
pub mod settings;
#[cfg(any(feature = "app-terminal", feature = "desktop"))]
pub mod terminal;
#[cfg(any(feature = "app-terminal", feature = "desktop"))]
pub mod term_ext;
#[cfg(any(feature = "app-notes", feature = "app-photos", feature = "app-settings", feature = "desktop"))]
pub mod misc;
#[cfg(any(feature = "app-photos", feature = "app-settings", feature = "desktop"))]
pub mod photos;
#[cfg(any(feature = "app-player", feature = "desktop"))]
pub mod player;
#[cfg(any(feature = "app-about", feature = "desktop"))]
pub mod about;
#[cfg(any(feature = "app-tools", feature = "desktop"))]
pub mod tools;
#[cfg(any(feature = "app-settings", feature = "desktop"))]
pub mod privacy;
#[cfg(any(feature = "app-settings", feature = "desktop"))]
pub mod panes;
#[cfg(any(feature = "app-settings", feature = "desktop"))]
pub mod stylepanes;
#[cfg(any(feature = "app-settings", feature = "desktop"))]
pub mod lockpanes;
#[cfg(any(feature = "app-settings", feature = "desktop"))]
pub mod secpanes;
#[cfg(any(feature = "app-photos", feature = "app-browser", feature = "app-settings", feature = "desktop"))]
pub mod sensor;
#[cfg(any(feature = "app-settings", feature = "desktop"))]
pub mod userpane;
#[cfg(any(feature = "app-browser", feature = "desktop"))]
pub mod browser;
#[cfg(any(feature = "app-settings", feature = "desktop"))]
pub mod widgetpane;
#[cfg(any(feature = "app-installer", feature = "desktop"))]
pub mod installer;

/// Instantiate any built-in legacy `kash_ui_core::app::App` implementation.
#[cfg(feature = "full-apps")]
pub fn make_app(k: crate::ui::AppKind) -> alloc::boxed::Box<dyn crate::app::App> {
    use alloc::boxed::Box;
    use crate::ui::AppKind;
    match k {
        AppKind::Files => Box::new(files::Files::new()),
        AppKind::Settings => Box::new(settings::Settings::new()),
        AppKind::Terminal => Box::new(terminal::Terminal::new()),
        AppKind::About => Box::new(about::About::new()),
        AppKind::Notes => Box::new(misc::Notes::new()),
        AppKind::Browser => Box::new(browser::Browser::new()),
        AppKind::Photos => Box::new(photos::Photos::new()),
        AppKind::Music => Box::new(misc::Music::new()),
        AppKind::Messages => Box::new(misc::Messages::new()),
        AppKind::ActivityMonitor => Box::new(tools::ActivityMonitor::new()),
        AppKind::Calculator => Box::new(tools::Calculator::new()),
        AppKind::Player => Box::new(player::Player::new()),
        AppKind::Installer => Box::new(installer::InstallerApp::new()),
    }
}
