//! Browser engine pieces that don't draw anything: URLs, the network contract, an HTML-subset parser, layout, the
//! built-in pages and the saved browser data. The window itself is `apps/browser.rs`.
pub mod url;
pub mod net;
pub mod privacy;
pub mod html;
pub mod layout;
pub mod store;
pub mod pages;
pub mod tab;
