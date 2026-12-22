//! Kash UI — a `no_std` (+alloc) macOS-"Golden Gate"-style desktop with Liquid Glass.
#![no_std]
extern crate alloc;

pub mod mathf;
pub mod geom;
pub mod color;
pub mod gfx;
pub mod anim;
pub mod raster;
pub mod text;
pub mod glass;
pub mod comp;
pub mod theme;
pub mod wallpaper;
pub mod icons;
pub mod ui;
pub mod registry;
pub mod security;
pub mod hash;
pub mod users;
pub mod vfs;
pub mod media;
pub mod web;
pub mod app;
pub mod apps;
pub mod cursor;
#[cfg(any(feature = "desktop", test))]
pub mod pointer;
pub mod wm;
pub mod shell;
#[cfg(any(feature = "desktop", test))]
pub mod desktop;
pub mod dlist;
pub mod backend;
