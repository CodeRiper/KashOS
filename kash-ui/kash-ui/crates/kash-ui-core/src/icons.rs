//! Procedural vector icons (original artwork, SF-Symbols-like monoline glyphs on a 24-unit grid,
//! plus coloured app tiles and file-type icons). No bitmap assets.
use alloc::vec::Vec;
use crate::color::*;
use crate::geom::*;
use crate::gfx::*;
use crate::mathf::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Icon {
    Search, ChevL, ChevR, ChevD, ChevU, Grid, List, Columns, Gear, Wifi, Battery, Bluetooth, Sound, Moon, Sun, Display, Folder, Doc,
    Download, Desktop, Apps, Photo, Music, Trash, Home, Cloud, Lock, Shield, Bell, Globe, User, Keyboard, Mouse, Palette, Sliders,
    Plus, Minus, Check, Close, Share, Star, Tag, Network, Chip, Eye, Bolt, Power, Clock, Info, Terminal, Cursor, Airdrop, Dock, Wallpaper,
    Accessibility, Disk, Ghost, Key, Pencil, Radar, Siri, Focus, Brightness, Back, Camera, Mic, Pin, Usb, Cpu, Trash2, Rocket, Clipboard, Warn, EyeOff, Reboot, Scan, Tap, Incognito,
    Play, Pause, SkipB, SkipF, RotL, RotR, ZoomIn, ZoomOut, Expand, Film, Unlock, Repeat, Shuffle,
}

pub fn draw_icon(cv: &mut Canvas, ic: Icon, r: Rect, c: Color) {
    let s = r.w.min(r.h) / 24.0;
    let ox = r.cx() - 12.0 * s; let oy = r.cy() - 12.0 * s;
    let p = |x: f32, y: f32| Pt::new(ox + x * s, oy + y * s);
    let w = (1.7 * s).max(1.15);
    let ln = |cv: &mut Canvas, a: (f32, f32), b: (f32, f32), ww: f32| cv.line(p(a.0, a.1), p(b.0, b.1), ww, c);
    let rr = |x: f32, y: f32, ww: f32, hh: f32| Rect::new(ox + x * s, oy + y * s, ww * s, hh * s);
    let d2r = |d: f32| d * PI / 180.0;
    match ic {
        Icon::Search => { cv.ring(ox + 10.5 * s, oy + 10.5 * s, 6.2 * s, w, c); ln(cv, (15.2, 15.2), (20.5, 20.5), w); }
        Icon::ChevL => { cv.polyline(&[p(14.5, 5.5), p(8.0, 12.0), p(14.5, 18.5)], w * 1.15, c); }
        Icon::ChevR => { cv.polyline(&[p(9.5, 5.5), p(16.0, 12.0), p(9.5, 18.5)], w * 1.15, c); }
        Icon::ChevD => { cv.polyline(&[p(5.5, 9.0), p(12.0, 15.5), p(18.5, 9.0)], w * 1.15, c); }
        Icon::ChevU => { cv.polyline(&[p(5.5, 15.0), p(12.0, 8.5), p(18.5, 15.0)], w * 1.15, c); }
        Icon::Back => { cv.polyline(&[p(11.0, 5.0), p(4.5, 12.0), p(11.0, 19.0)], w, c); ln(cv, (5.0, 12.0), (19.5, 12.0), w); }
        Icon::Grid => { for (x, y) in [(3.5, 3.5), (13.5, 3.5), (3.5, 13.5), (13.5, 13.5)] { cv.fill_rrect(rr(x, y, 7.0, 7.0), 2.0 * s, c); } }
        Icon::List => { for y in [5.5, 12.0, 18.5] { cv.fill_circle(ox + 4.5 * s, oy + y * s, 1.3 * s, c); ln(cv, (8.5, y), (20.5, y), w); } }
        Icon::Columns => { cv.stroke_rrect(rr(3.0, 4.0, 18.0, 16.0), 3.0 * s, w, c); ln(cv, (9.0, 4.5), (9.0, 19.5), w * 0.8); ln(cv, (15.0, 4.5), (15.0, 19.5), w * 0.8); }
        Icon::Gear => {
            cv.ring(ox + 12.0 * s, oy + 12.0 * s, 6.3 * s, 3.0 * s, c);
            for i in 0..8 { let a = i as f32 * PI / 4.0; let (cx, sy) = (cos(a), sin(a)); cv.line(p(12.0 + cx * 7.6, 12.0 + sy * 7.6), p(12.0 + cx * 10.0, 12.0 + sy * 10.0), 3.2 * s, c); }
        }
        Icon::Wifi => {
            for (rad, ww) in [(4.2f32, w * 1.05), (8.2, w * 1.05), (12.2, w * 1.05)] { cv.arc(ox + 12.0 * s, oy + 19.0 * s, rad * s, d2r(228.0), d2r(312.0), ww, c); }
            cv.fill_circle(ox + 12.0 * s, oy + 18.6 * s, 1.5 * s, c);
        }
        Icon::Battery => {
            cv.stroke_rrect(rr(1.5, 6.5, 18.0, 11.0), 3.2 * s, w * 0.8, c.fade(0.6));
            cv.fill_rrect(rr(3.4, 8.4, 11.6, 7.2), 1.6 * s, c);
            cv.fill_rrect(rr(20.5, 10.2, 1.8, 3.6), 0.9 * s, c.fade(0.6));
        }
        Icon::Bluetooth => { cv.polyline(&[p(6.5, 8.0), p(17.0, 16.0), p(12.0, 20.5), p(12.0, 3.5), p(17.0, 8.0), p(6.5, 16.0)], w, c); }
        Icon::Sound => {
            cv.fill_poly(&[p(3.5, 9.5), p(7.5, 9.5), p(12.0, 5.5), p(12.0, 18.5), p(7.5, 14.5), p(3.5, 14.5)], c);
            cv.arc(ox + 12.5 * s, oy + 12.0 * s, 4.2 * s, d2r(-48.0), d2r(48.0), w, c);
            cv.arc(ox + 12.5 * s, oy + 12.0 * s, 7.6 * s, d2r(-48.0), d2r(48.0), w, c);
        }
        Icon::Moon => {
            // crescent: outer circle minus an offset inner circle
            let (c1, r1, c2, r2) = ((11.0f32, 12.5f32), 8.6f32, (16.2f32, 8.6f32), 7.4f32);
            let mut outer: alloc::vec::Vec<Pt> = alloc::vec::Vec::new();
            let mut inner: alloc::vec::Vec<Pt> = alloc::vec::Vec::new();
            for i in 0..72 {
                let a = i as f32 * (6.2831853 / 72.0);
                let (px, py) = (c1.0 + r1 * cos(a), c1.1 + r1 * sin(a));
                if (px - c2.0) * (px - c2.0) + (py - c2.1) * (py - c2.1) > r2 * r2 { outer.push(p(px, py)); }
                let (qx, qy) = (c2.0 + r2 * cos(a), c2.1 + r2 * sin(a));
                if (qx - c1.0) * (qx - c1.0) + (qy - c1.1) * (qy - c1.1) < r1 * r1 { inner.push(p(qx, qy)); }
            }
            // outer arc is contiguous but may wrap; rotate so the sequence starts after the largest angular gap
            let n = outer.len();
            if n > 2 {
                let mut start = 0; let mut best = 0.0f32;
                for i in 0..n { let a = outer[i]; let b = outer[(i + 1) % n]; let d = (a.x - b.x) * (a.x - b.x) + (a.y - b.y) * (a.y - b.y); if d > best { best = d; start = (i + 1) % n; } }
                outer.rotate_left(start);
                // inner arc: order so it runs from the outer's end back to its start
                let ni = inner.len();
                if ni > 2 {
                    let mut s2 = 0; let mut b2 = 0.0f32;
                    for i in 0..ni { let a = inner[i]; let b = inner[(i + 1) % ni]; let d = (a.x - b.x) * (a.x - b.x) + (a.y - b.y) * (a.y - b.y); if d > b2 { b2 = d; s2 = (i + 1) % ni; } }
                    inner.rotate_left(s2);
                    let last = outer[n - 1];
                    let e0 = (inner[0].x - last.x) * (inner[0].x - last.x) + (inner[0].y - last.y) * (inner[0].y - last.y);
                    let e1 = (inner[ni - 1].x - last.x) * (inner[ni - 1].x - last.x) + (inner[ni - 1].y - last.y) * (inner[ni - 1].y - last.y);
                    if e1 < e0 { inner.reverse(); }
                    outer.extend(inner);
                    cv.fill_poly(&outer, c);
                }
            }
        }
        Icon::Sun | Icon::Brightness => {
            cv.fill_circle(ox + 12.0 * s, oy + 12.0 * s, 4.3 * s, c);
            for i in 0..8 { let a = i as f32 * PI / 4.0; cv.line(p(12.0 + cos(a) * 7.4, 12.0 + sin(a) * 7.4), p(12.0 + cos(a) * 9.6, 12.0 + sin(a) * 9.6), w, c); }
        }
        Icon::Display | Icon::Desktop => { cv.stroke_rrect(rr(2.5, 4.5, 19.0, 12.5), 2.6 * s, w, c); ln(cv, (8.5, 20.0), (15.5, 20.0), w); ln(cv, (12.0, 17.0), (12.0, 20.0), w); }
        Icon::Dock => { cv.stroke_rrect(rr(2.5, 4.5, 19.0, 15.0), 3.0 * s, w, c); cv.fill_rrect(rr(6.0, 14.5, 12.0, 3.4), 1.7 * s, c); }
        Icon::Folder => { cv.fill_rrect(rr(2.5, 4.5, 8.5, 6.0), 2.0 * s, c); cv.fill_rrect(rr(2.5, 7.5, 19.0, 12.5), 3.0 * s, c); }
        Icon::Doc => { cv.stroke_rrect(rr(5.0, 2.8, 14.0, 18.4), 2.8 * s, w, c); ln(cv, (8.5, 9.5), (15.5, 9.5), w * 0.8); ln(cv, (8.5, 13.0), (15.5, 13.0), w * 0.8); ln(cv, (8.5, 16.5), (12.5, 16.5), w * 0.8); }
        Icon::Download => { ln(cv, (12.0, 3.5), (12.0, 15.0), w); cv.polyline(&[p(6.8, 10.2), p(12.0, 15.4), p(17.2, 10.2)], w, c); ln(cv, (4.8, 20.0), (19.2, 20.0), w); }
        Icon::Apps => { cv.stroke_rrect(rr(3.0, 3.0, 18.0, 18.0), 5.0 * s, w, c); ln(cv, (8.0, 16.0), (12.0, 7.5), w); ln(cv, (12.0, 7.5), (16.0, 16.0), w); ln(cv, (9.2, 13.0), (14.8, 13.0), w); }
        Icon::Photo => { cv.stroke_rrect(rr(2.8, 4.5, 18.4, 15.0), 3.0 * s, w, c); cv.fill_circle(ox + 8.4 * s, oy + 9.6 * s, 1.7 * s, c); cv.polyline(&[p(3.5, 17.5), p(9.5, 12.5), p(13.0, 15.5), p(15.5, 13.2), p(20.5, 17.5)], w, c); }
        Icon::Music => { cv.fill_circle(ox + 7.8 * s, oy + 17.2 * s, 3.0 * s, c); cv.fill_circle(ox + 17.2 * s, oy + 15.2 * s, 3.0 * s, c); ln(cv, (10.4, 16.8), (10.4, 5.0), w); ln(cv, (19.8, 14.8), (19.8, 3.5), w); ln(cv, (10.4, 5.5), (19.8, 3.8), w * 1.8); }
        Icon::Trash => { ln(cv, (4.0, 6.5), (20.0, 6.5), w); ln(cv, (9.2, 3.8), (14.8, 3.8), w); cv.stroke_rrect(rr(6.0, 8.5, 12.0, 12.2), 2.4 * s, w, c); ln(cv, (10.0, 11.5), (10.0, 17.5), w * 0.8); ln(cv, (14.0, 11.5), (14.0, 17.5), w * 0.8); }
        Icon::Home => { cv.polyline(&[p(3.5, 11.5), p(12.0, 4.0), p(20.5, 11.5)], w, c); cv.polyline(&[p(6.0, 10.0), p(6.0, 19.5), p(18.0, 19.5), p(18.0, 10.0)], w, c); }
        Icon::Cloud => { cv.fill_circle(ox + 8.0 * s, oy + 14.0 * s, 4.4 * s, c); cv.fill_circle(ox + 13.0 * s, oy + 10.5 * s, 5.2 * s, c); cv.fill_circle(ox + 17.5 * s, oy + 14.5 * s, 3.9 * s, c); cv.fill_rrect(rr(8.0, 13.5, 10.0, 5.0), 2.5 * s, c); }
        Icon::Unlock => { cv.fill_rrect(rr(5.0, 10.5, 14.0, 10.5), 3.0 * s, c); cv.arc(ox + 12.0 * s, oy + 10.5 * s, 4.3 * s, d2r(180.0), d2r(360.0), w * 1.1, c); ln(cv, (7.7, 10.5), (7.7, 9.0), w * 1.1); ln(cv, (16.3, 10.5), (16.3, 5.5), w * 1.1); }
        Icon::Play => { cv.fill_poly(&[p(7.0, 4.5), p(19.5, 12.0), p(7.0, 19.5)], c); }
        Icon::Pause => { cv.fill_rrect(rr(6.0, 4.5, 4.2, 15.0), 1.4 * s, c); cv.fill_rrect(rr(13.8, 4.5, 4.2, 15.0), 1.4 * s, c); }
        Icon::SkipB => { cv.fill_poly(&[p(19.5, 5.0), p(9.0, 12.0), p(19.5, 19.0)], c); cv.fill_rrect(rr(4.2, 5.0, 3.2, 14.0), 1.2 * s, c); }
        Icon::SkipF => { cv.fill_poly(&[p(4.5, 5.0), p(15.0, 12.0), p(4.5, 19.0)], c); cv.fill_rrect(rr(16.6, 5.0, 3.2, 14.0), 1.2 * s, c); }
        Icon::RotR => { cv.arc(ox + 12.0 * s, oy + 12.5 * s, 7.2 * s, d2r(-80.0), d2r(200.0), w * 1.1, c); cv.fill_poly(&[p(6.1, 7.6), p(7.7, 11.0), p(2.8, 9.2)], c); }
        Icon::RotL => { cv.arc(ox + 12.0 * s, oy + 12.5 * s, 7.2 * s, d2r(-20.0), d2r(260.0), w * 1.1, c); cv.fill_poly(&[p(17.9, 7.6), p(16.3, 11.0), p(21.2, 9.2)], c); }
        Icon::ZoomIn => { cv.ring(ox + 10.5 * s, oy + 10.5 * s, 6.2 * s, w, c); ln(cv, (15.2, 15.2), (20.5, 20.5), w); ln(cv, (7.8, 10.5), (13.2, 10.5), w * 0.9); ln(cv, (10.5, 7.8), (10.5, 13.2), w * 0.9); }
        Icon::ZoomOut => { cv.ring(ox + 10.5 * s, oy + 10.5 * s, 6.2 * s, w, c); ln(cv, (15.2, 15.2), (20.5, 20.5), w); ln(cv, (7.8, 10.5), (13.2, 10.5), w * 0.9); }
        Icon::Expand => { for (a, b, d) in [((4.0, 9.0), (4.0, 4.0), (9.0, 4.0)), ((15.0, 4.0), (20.0, 4.0), (20.0, 9.0)), ((20.0, 15.0), (20.0, 20.0), (15.0, 20.0)), ((9.0, 20.0), (4.0, 20.0), (4.0, 15.0))] { cv.polyline(&[p(a.0, a.1), p(b.0, b.1), p(d.0, d.1)], w * 1.1, c); } }
        Icon::Film => { cv.stroke_rrect(rr(3.0, 4.5, 18.0, 15.0), 3.0 * s, w, c); ln(cv, (7.8, 5.0), (7.8, 19.0), w * 0.8); ln(cv, (16.2, 5.0), (16.2, 19.0), w * 0.8); for y in [8.2, 12.0, 15.8] { ln(cv, (3.6, y), (7.2, y), w * 0.8); ln(cv, (16.8, y), (20.4, y), w * 0.8); } }
        Icon::Repeat => { cv.polyline(&[p(5.0, 11.0), p(5.0, 8.0), p(8.0, 6.0), p(18.0, 6.0)], w, c); cv.fill_poly(&[p(16.0, 3.0), p(20.5, 6.0), p(16.0, 9.0)], c); cv.polyline(&[p(19.0, 13.0), p(19.0, 16.0), p(16.0, 18.0), p(6.0, 18.0)], w, c); cv.fill_poly(&[p(8.0, 15.0), p(3.5, 18.0), p(8.0, 21.0)], c); }
        Icon::Shuffle => { cv.polyline(&[p(3.5, 7.0), p(8.0, 7.0), p(15.0, 17.0), p(18.5, 17.0)], w, c); cv.polyline(&[p(3.5, 17.0), p(8.0, 17.0), p(10.0, 14.2)], w, c); cv.polyline(&[p(13.0, 9.8), p(15.0, 7.0), p(18.5, 7.0)], w, c); cv.fill_poly(&[p(18.0, 4.5), p(21.5, 7.0), p(18.0, 9.5)], c); cv.fill_poly(&[p(18.0, 14.5), p(21.5, 17.0), p(18.0, 19.5)], c); }
        Icon::Lock => { cv.fill_rrect(rr(5.0, 10.5, 14.0, 10.5), 3.0 * s, c); cv.arc(ox + 12.0 * s, oy + 10.5 * s, 4.3 * s, d2r(180.0), d2r(360.0), w * 1.1, c); ln(cv, (7.7, 10.5), (7.7, 9.0), w * 1.1); ln(cv, (16.3, 10.5), (16.3, 9.0), w * 1.1); }
        Icon::Shield => { let pts = [p(12.0, 2.8), p(19.5, 5.8), p(19.0, 12.2), p(15.5, 17.8), p(12.0, 21.0), p(8.5, 17.8), p(5.0, 12.2), p(4.5, 5.8)]; cv.fill_poly(&pts, c); }
        Icon::Bell => { cv.arc(ox + 12.0 * s, oy + 10.5 * s, 5.8 * s, d2r(180.0), d2r(360.0), w * 1.2, c); ln(cv, (6.2, 10.5), (5.2, 16.5), w * 1.2); ln(cv, (17.8, 10.5), (18.8, 16.5), w * 1.2); ln(cv, (4.2, 17.0), (19.8, 17.0), w * 1.2); cv.fill_circle(ox + 12.0 * s, oy + 19.8 * s, 1.7 * s, c); }
        Icon::Globe => { cv.ring(ox + 12.0 * s, oy + 12.0 * s, 8.8 * s, w, c); ln(cv, (3.4, 12.0), (20.6, 12.0), w * 0.8); cv.arc(ox + 4.0 * s, oy + 12.0 * s, 10.0 * s, d2r(-52.0), d2r(52.0), w * 0.8, c); cv.arc(ox + 20.0 * s, oy + 12.0 * s, 10.0 * s, d2r(128.0), d2r(232.0), w * 0.8, c); }
        Icon::User => { cv.fill_circle(ox + 12.0 * s, oy + 8.0 * s, 4.2 * s, c); cv.fill_rrect(rr(4.5, 14.5, 15.0, 6.8), 3.4 * s, c); }
        Icon::Keyboard => { cv.stroke_rrect(rr(2.0, 6.0, 20.0, 12.5), 3.0 * s, w, c); for x in [6.0, 9.7, 13.4, 17.1] { cv.fill_circle(ox + x * s, oy + 10.2 * s, 0.95 * s, c); } for x in [7.8, 11.5, 15.2] { cv.fill_circle(ox + x * s, oy + 13.0 * s, 0.95 * s, c); } ln(cv, (8.0, 15.7), (16.0, 15.7), w * 0.8); }
        Icon::Mouse => { cv.stroke_rrect(rr(6.5, 2.8, 11.0, 18.4), 5.5 * s, w, c); ln(cv, (12.0, 3.5), (12.0, 10.0), w * 0.8); }
        Icon::Palette => { cv.ring(ox + 12.0 * s, oy + 12.0 * s, 8.8 * s, w, c); for (x, y) in [(8.0, 9.5), (12.0, 7.5), (16.0, 9.5), (8.0, 14.5)] { cv.fill_circle(ox + x * s, oy + y * s, 1.4 * s, c); } }
        Icon::Sliders | Icon::Focus => { for (y, x) in [(6.5, 8.0), (12.0, 16.0), (17.5, 10.0)] { ln(cv, (3.5, y), (20.5, y), w * 0.9); cv.fill_circle(ox + x * s, oy + y * s, 2.5 * s, c); } }
        Icon::Plus => { ln(cv, (12.0, 5.0), (12.0, 19.0), w * 1.1); ln(cv, (5.0, 12.0), (19.0, 12.0), w * 1.1); }
        Icon::Minus => { ln(cv, (5.0, 12.0), (19.0, 12.0), w * 1.1); }
        Icon::Check => { cv.polyline(&[p(5.0, 12.8), p(10.0, 17.5), p(19.0, 6.8)], w * 1.3, c); }
        Icon::Close => { ln(cv, (6.0, 6.0), (18.0, 18.0), w * 1.1); ln(cv, (18.0, 6.0), (6.0, 18.0), w * 1.1); }
        Icon::Share => { ln(cv, (12.0, 3.5), (12.0, 14.5), w); cv.polyline(&[p(8.0, 7.2), p(12.0, 3.2), p(16.0, 7.2)], w, c); cv.polyline(&[p(8.0, 10.5), p(5.5, 10.5), p(5.5, 20.5), p(18.5, 20.5), p(18.5, 10.5), p(16.0, 10.5)], w, c); }
        Icon::Star => { let mut pts = Vec::new(); for i in 0..10 { let a = -PI / 2.0 + i as f32 * PI / 5.0; let rad = if i % 2 == 0 { 9.5 } else { 4.1 }; pts.push(p(12.0 + cos(a) * rad, 12.4 + sin(a) * rad)); } cv.fill_poly(&pts, c); }
        Icon::Tag => { cv.fill_poly(&[p(3.5, 4.5), p(12.5, 4.5), p(21.0, 13.0), p(13.0, 21.0), p(4.5, 12.5)], c); }
        Icon::Network => { for (x, y) in [(12.0, 5.0), (5.5, 18.0), (18.5, 18.0)] { cv.fill_circle(ox + x * s, oy + y * s, 2.5 * s, c); } ln(cv, (12.0, 5.0), (5.5, 18.0), w * 0.8); ln(cv, (12.0, 5.0), (18.5, 18.0), w * 0.8); ln(cv, (5.5, 18.0), (18.5, 18.0), w * 0.8); }
        Icon::Chip => { cv.fill_rrect(rr(6.0, 6.0, 12.0, 12.0), 2.6 * s, c); for t in [8.5, 12.0, 15.5] { ln(cv, (t, 3.0), (t, 6.0), w * 0.8); ln(cv, (t, 18.0), (t, 21.0), w * 0.8); ln(cv, (3.0, t), (6.0, t), w * 0.8); ln(cv, (18.0, t), (21.0, t), w * 0.8); } }
        Icon::Eye => { cv.arc(ox + 12.0 * s, oy + 21.0 * s, 13.0 * s, d2r(240.0), d2r(300.0), w, c); cv.arc(ox + 12.0 * s, oy + 3.0 * s, 13.0 * s, d2r(60.0), d2r(120.0), w, c); cv.fill_circle(ox + 12.0 * s, oy + 12.0 * s, 3.2 * s, c); }
        Icon::Bolt => { cv.fill_poly(&[p(13.5, 2.5), p(5.5, 13.5), p(11.0, 13.5), p(9.5, 21.5), p(18.5, 9.8), p(12.5, 9.8)], c); }
        Icon::Power => { cv.arc(ox + 12.0 * s, oy + 12.5 * s, 7.6 * s, d2r(-60.0), d2r(240.0), w * 1.1, c); ln(cv, (12.0, 3.2), (12.0, 11.5), w * 1.2); }
        Icon::Clock => { cv.ring(ox + 12.0 * s, oy + 12.0 * s, 8.8 * s, w, c); ln(cv, (12.0, 7.0), (12.0, 12.0), w); ln(cv, (12.0, 12.0), (15.5, 14.0), w); }
        Icon::Info => { cv.ring(ox + 12.0 * s, oy + 12.0 * s, 8.8 * s, w, c); cv.fill_circle(ox + 12.0 * s, oy + 7.8 * s, 1.2 * s, c); ln(cv, (12.0, 11.0), (12.0, 17.0), w * 1.1); }
        Icon::Terminal => { cv.stroke_rrect(rr(2.5, 4.0, 19.0, 16.0), 3.0 * s, w, c); cv.polyline(&[p(7.0, 9.5), p(10.5, 12.0), p(7.0, 14.5)], w, c); ln(cv, (12.5, 15.0), (17.0, 15.0), w); }
        Icon::Cursor => { cv.fill_poly(&[p(6.0, 3.5), p(6.0, 19.0), p(10.2, 15.0), p(13.0, 21.0), p(15.4, 19.9), p(12.7, 14.0), p(18.5, 14.0)], c); }
        Icon::Airdrop => { for rad in [3.5f32, 7.0, 10.5] { cv.arc(ox + 12.0 * s, oy + 13.0 * s, rad * s, d2r(200.0), d2r(340.0), w, c); } cv.fill_circle(ox + 12.0 * s, oy + 13.0 * s, 1.6 * s, c); }
        Icon::Wallpaper => { cv.stroke_rrect(rr(3.0, 4.0, 18.0, 16.0), 3.0 * s, w, c); cv.polyline(&[p(3.8, 16.5), p(9.0, 11.0), p(13.0, 15.0), p(16.0, 12.5), p(20.2, 16.5)], w, c); cv.fill_circle(ox + 16.0 * s, oy + 8.5 * s, 1.5 * s, c); }
        Icon::Accessibility => { cv.ring(ox + 12.0 * s, oy + 12.0 * s, 9.0 * s, w, c); cv.fill_circle(ox + 12.0 * s, oy + 7.5 * s, 1.4 * s, c); ln(cv, (7.0, 10.5), (17.0, 10.5), w); ln(cv, (12.0, 10.5), (12.0, 14.5), w); ln(cv, (12.0, 14.5), (9.5, 18.5), w); ln(cv, (12.0, 14.5), (14.5, 18.5), w); }
        Icon::Disk => { cv.stroke_rrect(rr(3.0, 6.5, 18.0, 11.0), 3.0 * s, w, c); cv.fill_circle(ox + 17.0 * s, oy + 12.0 * s, 1.1 * s, c); ln(cv, (6.5, 12.0), (12.0, 12.0), w * 0.8); }
        Icon::Ghost => { draw_ghost(cv, r, c, Color::CLEAR); }
        Icon::Key => { cv.ring(ox + 8.0 * s, oy + 12.0 * s, 4.3 * s, w, c); ln(cv, (12.3, 12.0), (21.0, 12.0), w); ln(cv, (18.0, 12.0), (18.0, 15.5), w); ln(cv, (15.2, 12.0), (15.2, 14.6), w); }
        Icon::Pencil => { cv.fill_poly(&[p(5.0, 19.0), p(6.0, 14.5), p(16.5, 4.0), p(20.0, 7.5), p(9.5, 18.0)], c); }
        Icon::Radar => { cv.ring(ox + 12.0 * s, oy + 12.0 * s, 9.0 * s, w, c); cv.ring(ox + 12.0 * s, oy + 12.0 * s, 4.5 * s, w, c); ln(cv, (12.0, 12.0), (18.5, 5.5), w); }
        Icon::Camera => { cv.stroke_rrect(rr(3.0, 7.0, 18.0, 13.0), 3.5 * s, w, c); cv.ring(ox + 12.0 * s, oy + 13.5 * s, 3.6 * s, w, c); cv.polyline(&[p(8.5, 7.0), p(10.0, 4.5), p(14.0, 4.5), p(15.5, 7.0)], w, c); }
        Icon::Mic => { cv.stroke_rrect(rr(9.0, 3.0, 6.0, 11.0), 3.0 * s, w, c); cv.polyline(&[p(6.0, 11.0), p(6.2, 13.0), p(8.2, 16.2), p(12.0, 17.6), p(15.8, 16.2), p(17.8, 13.0), p(18.0, 11.0)], w, c); ln(cv, (12.0, 17.6), (12.0, 21.0), w); ln(cv, (9.0, 21.0), (15.0, 21.0), w); }
        Icon::Pin => { cv.ring(ox + 12.0 * s, oy + 9.5 * s, 5.6 * s, w, c); cv.polyline(&[p(7.9, 13.4), p(12.0, 21.0), p(16.1, 13.4)], w, c); cv.fill_circle(ox + 12.0 * s, oy + 9.5 * s, 1.9 * s, c); }
        Icon::Usb => { ln(cv, (12.0, 5.0), (12.0, 19.0), w); cv.fill_circle(ox + 12.0 * s, oy + 20.2 * s, 2.0 * s, c); cv.polyline(&[p(12.0, 14.5), p(7.0, 11.5), p(7.0, 9.0)], w, c); cv.polyline(&[p(12.0, 11.0), p(17.0, 8.0), p(17.0, 7.0)], w, c); cv.fill_rect(rr(5.6, 6.0, 2.8, 2.8), c); cv.fill_circle(ox + 17.0 * s, oy + 5.8 * s, 1.9 * s, c); cv.fill_poly(&[p(9.6, 5.6), p(12.0, 2.0), p(14.4, 5.6)], c); }
        Icon::Cpu => { cv.stroke_rrect(rr(6.0, 6.0, 12.0, 12.0), 2.6 * s, w, c); cv.fill_rrect(rr(9.5, 9.5, 5.0, 5.0), 1.2 * s, c); for t in [9.0, 15.0] { ln(cv, (t, 3.0), (t, 6.0), w * 0.8); ln(cv, (t, 18.0), (t, 21.0), w * 0.8); ln(cv, (3.0, t), (6.0, t), w * 0.8); ln(cv, (18.0, t), (21.0, t), w * 0.8); } }
        Icon::Trash2 => { ln(cv, (5.0, 7.0), (19.0, 7.0), w); cv.polyline(&[p(7.0, 7.0), p(8.0, 20.0), p(16.0, 20.0), p(17.0, 7.0)], w, c); ln(cv, (9.5, 7.0), (9.5, 4.5), w); ln(cv, (14.5, 7.0), (14.5, 4.5), w); ln(cv, (9.5, 4.5), (14.5, 4.5), w); }
        Icon::Rocket => { cv.fill_poly(&[p(12.0, 2.5), p(16.5, 8.0), p(15.5, 15.5), p(8.5, 15.5), p(7.5, 8.0)], c); cv.fill_poly(&[p(7.5, 11.0), p(4.0, 16.0), p(8.5, 15.0)], c); cv.fill_poly(&[p(16.5, 11.0), p(20.0, 16.0), p(15.5, 15.0)], c); cv.fill_poly(&[p(10.0, 17.0), p(12.0, 21.5), p(14.0, 17.0)], c); }
        Icon::Clipboard => { cv.stroke_rrect(rr(5.0, 4.5, 14.0, 16.5), 2.8 * s, w, c); cv.fill_rrect(rr(8.6, 2.6, 6.8, 4.2), 1.8 * s, c); ln(cv, (8.5, 11.5), (15.5, 11.5), w * 0.9); ln(cv, (8.5, 15.2), (13.0, 15.2), w * 0.9); }
        Icon::Warn => { cv.polyline(&[p(12.0, 3.8), p(21.0, 19.6), p(3.0, 19.6), p(12.0, 3.8)], w * 1.05, c); ln(cv, (12.0, 9.6), (12.0, 14.2), w * 1.15); cv.fill_circle(ox + 12.0 * s, oy + 16.9 * s, 1.15 * s, c); }
        Icon::EyeOff => { cv.arc(ox + 12.0 * s, oy + 21.0 * s, 13.0 * s, d2r(240.0), d2r(300.0), w, c); cv.arc(ox + 12.0 * s, oy + 3.0 * s, 13.0 * s, d2r(60.0), d2r(120.0), w, c); cv.fill_circle(ox + 12.0 * s, oy + 12.0 * s, 2.6 * s, c); ln(cv, (4.5, 20.0), (19.5, 4.0), w * 1.2); }
        Icon::Reboot => { cv.arc(ox + 12.0 * s, oy + 12.0 * s, 7.6 * s, d2r(-40.0), d2r(250.0), w * 1.1, c); cv.fill_poly(&[p(19.2, 3.6), p(20.6, 10.6), p(13.8, 9.4)], c); }
        Icon::Scan => { for (x, y, dx, dy) in [(4.0f32, 4.0f32, 1.0f32, 1.0f32), (20.0, 4.0, -1.0, 1.0), (4.0, 20.0, 1.0, -1.0), (20.0, 20.0, -1.0, -1.0)] { ln(cv, (x, y), (x + 5.0 * dx, y), w * 1.1); ln(cv, (x, y), (x, y + 5.0 * dy), w * 1.1); } ln(cv, (7.5, 12.0), (16.5, 12.0), w); }
        Icon::Tap => { cv.ring(ox + 12.0 * s, oy + 12.0 * s, 3.0 * s, w, c); cv.ring(ox + 12.0 * s, oy + 12.0 * s, 7.0 * s, w * 0.9, c.fade(0.7)); cv.ring(ox + 12.0 * s, oy + 12.0 * s, 10.6 * s, w * 0.8, c.fade(0.4)); }
        Icon::Incognito => { cv.fill_poly(&[p(7.2, 4.2), p(16.8, 4.2), p(18.2, 10.2), p(5.8, 10.2)], c); ln(cv, (3.0, 10.8), (21.0, 10.8), w * 1.25); cv.ring(ox + 7.6 * s, oy + 16.6 * s, 3.1 * s, w * 1.05, c); cv.ring(ox + 16.4 * s, oy + 16.6 * s, 3.1 * s, w * 1.05, c); ln(cv, (10.7, 16.0), (13.3, 16.0), w); }
        Icon::Siri => { for (i, h) in [4.0f32, 9.0, 14.0, 9.0, 4.0].iter().enumerate() { let x = 4.5 + i as f32 * 3.8; ln(cv, (x, 12.0 - h * 0.5), (x, 12.0 + h * 0.5), 2.4 * s); } }
    }
}

/// The Phantom ghost mark. `eye` colour punches the eyes (use the tile background).
/// Legacy name kept for call sites: draws the KashOS mark in one colour.
pub fn draw_ghost(cv: &mut Canvas, r: Rect, body: Color, _eye: Color) { draw_kash_mark(cv, r, body, None); }

pub fn tile(cv: &mut Canvas, r: Rect, top: Color, bottom: Color) { tile_ex(cv, r, top, bottom, 1.0); }

/// `light` scales the top/bottom glow and rim (≈0.5 for dark-mode tiles).
pub fn tile_ex(cv: &mut Canvas, r: Rect, top: Color, bottom: Color, light: f32) {
    let n = 5.0;
    let s = r.w / 64.0;
    cv.fill_squircle(r, n, Paint::VGrad { y0: r.y, y1: r.bottom(), c0: top.lighten(0.05), c1: bottom.darken(0.07) });
    // soft top light (radial, fades to nothing — no hard edge)
    cv.fill_squircle(r, n, Paint::Radial { c: Pt::new(r.cx(), r.y - r.h * 0.12), r: r.w * 0.95, c0: Color::rgba(255, 255, 255, (84.0 * light) as u8), c1: Color::rgba(255, 255, 255, 0) });
    // reflected light bouncing up from the bottom edge
    cv.fill_squircle(r, n, Paint::Radial { c: Pt::new(r.cx(), r.bottom() + r.h * 0.10), r: r.w * 0.72, c0: Color::rgba(255, 255, 255, (46.0 * light) as u8), c1: Color::rgba(255, 255, 255, 0) });
    // rim: one hairline that hugs the edge — bright catch-light on top, fading through nothing at mid-height to a soft shade at the bottom
    let lw = (1.15 * s).max(0.9);
    cv.stroke_squircle(r, n, lw, Paint::VGrad3 { y0: r.y, y1: r.bottom(),
        c0: Color::rgba(255, 255, 255, (125.0 * light.min(1.0)) as u8), c1: Color::rgba(128, 128, 128, 0), c2: Color::rgba(0, 0, 0, 58) });
    // inner whisper just inside the rim (gives the edge a little thickness)
    cv.stroke_squircle(r.inset(lw), n, lw * 0.8, Color::rgba(255, 255, 255, 20));
}

/// macOS-27-style glass over a squircle tile: a refracted bezel that hugs the edge (bright top, faint bottom), a soft sheen over the upper half and a caustic line near the lower edge.
/// Every layer is clipped to the squircle by construction (gradients fill the squircle itself; strokes follow its edge) — no seams, no clip rectangles.
pub fn glass_finish(cv: &mut Canvas, r: Rect, dark: bool) {
    let n = 5.0;
    let s = r.w / 64.0;
    let bw = (1.0 * s).max(0.9);
    let (a0, a1, a2) = if dark { (74u8, 22u8, 14u8) } else { (104, 30, 22) };
    cv.stroke_squircle(r, n, bw, Paint::VGrad3 { y0: r.y, y1: r.bottom(), c0: Color::rgba(255, 255, 255, a0), c1: Color::rgba(255, 255, 255, a1), c2: Color::rgba(255, 255, 255, a2) });
    cv.fill_squircle(r, n, Paint::VGrad { y0: r.y, y1: r.y + r.h * 0.52, c0: Color::rgba(255, 255, 255, if dark { 30 } else { 46 }), c1: Color::rgba(255, 255, 255, 0) });
    cv.stroke_squircle(r.inset(bw), n, bw, Paint::VGrad { y0: r.y + r.h * 0.74, y1: r.bottom(), c0: Color::rgba(255, 255, 255, 0), c1: Color::rgba(255, 255, 255, if dark { 40 } else { 50 }) });
}

/// Draw a glyph with a soft 3-step drop shadow underneath (gives icons depth).
fn depth(cv: &mut Canvas, s: f32, shadow: Color, f: &dyn Fn(&mut Canvas, f32, Option<Color>)) {
    for (k, a) in [(0.8f32, 0.50f32), (1.8, 0.32), (3.0, 0.18)] { f(cv, k * s, Some(shadow.fade(a * (shadow.a as f32 / 255.0)))); }
    f(cv, 0.0, None);
}

// ───────────────────────── KashOS logo ("A" Aperture Mark) ─────────────────────────
fn bezier3(p0: Pt, p1: Pt, p2: Pt, p3: Pt, t: f32) -> Pt {
    let u = 1.0 - t;
    let uu = u * u;
    let tt = t * t;
    let uuu = uu * u;
    let ttt = tt * t;
    let a = 3.0 * uu * t;
    let b = 3.0 * u * tt;
    Pt::new(
        uuu * p0.x + a * p1.x + b * p2.x + ttt * p3.x,
        uuu * p0.y + a * p1.y + b * p2.y + ttt * p3.y,
    )
}

fn skyfold_grad_at(svg_x: f32, svg_y: f32) -> Color {
    // Linear gradient from (302, 724) to (703, 262)
    let dx = 703.0 - 302.0;
    let dy = 262.0 - 724.0;
    let len2 = dx * dx + dy * dy;
    let t = (((svg_x - 302.0) * dx + (svg_y - 724.0) * dy) / len2).clamp(0.0, 1.0);
    if t <= 0.44 {
        Color::hex(0x6f8fa9).mix(Color::hex(0xd9e8f2), t / 0.44)
    } else if t <= 0.72 {
        Color::hex(0xd9e8f2).mix(Color::hex(0xffffff), (t - 0.44) / 0.28)
    } else {
        Color::hex(0xffffff).mix(Color::hex(0x96bad4), (t - 0.72) / 0.28)
    }
}

/// Animated Aperture "A" logo mark matching the user's SVG geometry (`viewBox="0 0 1024 1024"`).
/// `wing_dx` shifts left/right wings symmetrically (`-wing_dx` left, `+wing_dx` right, in 0..1024 SVG units).
/// `mark_sx` scales the overall mark horizontally (`1.0` at rest), `hor_sx`/`hor_sy`/`hor_alpha` animate the horizon crossbar.
pub fn draw_kash_aperture_anim(
    cv: &mut Canvas,
    r: Rect,
    alpha: f32,
    wing_dx: f32,
    mark_sx: f32,
    hor_sx: f32,
    hor_sy: f32,
    hor_alpha: f32,
    solid_tint: Option<Color>,
) {
    if alpha <= 0.002 {
        return;
    }
    // Crop SVG 0..1024 tightly around artwork bounds (x ~ 252..772, y ~ 252..772) so mark fills `r` neatly
    let dim = r.w.min(r.h);
    let scale = dim / 540.0;
    let cx = r.cx();
    let cy = r.cy();
    let map_pt = |sx: f32, sy: f32, extra_dx: f32, sx_mul: f32, sy_mul: f32| -> Pt {
        let nx = (sx - 512.0 + extra_dx) * sx_mul;
        let ny = (sy - 515.0) * sy_mul;
        Pt::new(cx + nx * scale, cy + ny * scale)
    };
    let sw = (84.0 * scale * (0.45 + 0.55 * mark_sx)).max(1.5);
    let steps = if dim > 48.0 { 16 } else { 8 };

    // Left and right curved wings
    let draw_wing = |cv: &mut Canvas, p0: (f32, f32), p1: (f32, f32), p2: (f32, f32), p3: (f32, f32), dx: f32| {
        let q0 = Pt::new(p0.0, p0.1);
        let q1 = Pt::new(p1.0, p1.1);
        let q2 = Pt::new(p2.0, p2.1);
        let q3 = Pt::new(p3.0, p3.1);
        let mut prev_svg = q0;
        let mut prev_pt = map_pt(q0.x, q0.y, dx, mark_sx, 1.0);
        for i in 1..=steps {
            let t = i as f32 / steps as f32;
            let cur_svg = bezier3(q0, q1, q2, q3, t);
            let cur_pt = map_pt(cur_svg.x, cur_svg.y, dx, mark_sx, 1.0);
            let mid_svg_x = (prev_svg.x + cur_svg.x) * 0.5;
            let mid_svg_y = (prev_svg.y + cur_svg.y) * 0.5;
            let col = match solid_tint {
                Some(tc) => tc.fade(alpha),
                None => skyfold_grad_at(mid_svg_x, mid_svg_y).fade(alpha),
            };
            cv.line(prev_pt, cur_pt, sw, col);
            prev_svg = cur_svg;
            prev_pt = cur_pt;
        }
    };

    draw_wing(cv, (319.0, 733.0), (402.0, 628.0), (451.0, 489.0), (496.0, 297.0), -wing_dx);
    draw_wing(cv, (707.0, 733.0), (624.0, 628.0), (575.0, 489.0), (530.0, 297.0), wing_dx);

    // Horizon arch crossbar
    let ha = (alpha * hor_alpha).clamp(0.0, 1.0);
    if ha > 0.01 {
        let hsx = hor_sx * mark_sx;
        let m_h = |sx: f32, sy: f32| -> Pt {
            // Horizon arch center around (512, 661)
            let nx = (sx - 512.0) * hsx;
            let ny = (sy - 661.0) * hor_sy + (661.0 - 515.0);
            Pt::new(cx + nx * scale, cy + ny * scale)
        };
        let mut pts: alloc::vec::Vec<Pt> = alloc::vec::Vec::with_capacity(32);
        let segs = if dim > 48.0 { 10 } else { 5 };
        // Top arch: 328,633 -> 512,608 -> 697,633
        for i in 0..=segs {
            let t = i as f32 / segs as f32;
            let p = bezier3(Pt::new(328.0, 633.0), Pt::new(384.0, 617.0), Pt::new(446.0, 608.0), Pt::new(512.0, 608.0), t);
            pts.push(m_h(p.x, p.y));
        }
        for i in 1..=segs {
            let t = i as f32 / segs as f32;
            let p = bezier3(Pt::new(512.0, 608.0), Pt::new(579.0, 608.0), Pt::new(641.0, 617.0), Pt::new(697.0, 633.0), t);
            pts.push(m_h(p.x, p.y));
        }
        // Right rounded cap: 697,633 -> 675,715
        for i in 1..=4 {
            let t = i as f32 / 4.0;
            let p = bezier3(Pt::new(697.0, 633.0), Pt::new(719.0, 639.0), Pt::new(733.0, 661.0), Pt::new(728.0, 683.0), t);
            pts.push(m_h(p.x, p.y));
        }
        for i in 1..=4 {
            let t = i as f32 / 4.0;
            let p = bezier3(Pt::new(728.0, 683.0), Pt::new(723.0, 707.0), Pt::new(699.0, 722.0), Pt::new(675.0, 715.0), t);
            pts.push(m_h(p.x, p.y));
        }
        // Bottom arch: 675,715 -> 512,693 -> 350,715
        for i in 1..=segs {
            let t = i as f32 / segs as f32;
            let p = bezier3(Pt::new(675.0, 715.0), Pt::new(625.0, 701.0), Pt::new(570.0, 693.0), Pt::new(512.0, 693.0), t);
            pts.push(m_h(p.x, p.y));
        }
        for i in 1..=segs {
            let t = i as f32 / segs as f32;
            let p = bezier3(Pt::new(512.0, 693.0), Pt::new(455.0, 693.0), Pt::new(400.0, 701.0), Pt::new(350.0, 715.0), t);
            pts.push(m_h(p.x, p.y));
        }
        // Left rounded cap: 350,715 -> 328,633
        for i in 1..=4 {
            let t = i as f32 / 4.0;
            let p = bezier3(Pt::new(350.0, 715.0), Pt::new(326.0, 722.0), Pt::new(302.0, 708.0), Pt::new(296.0, 684.0), t);
            pts.push(m_h(p.x, p.y));
        }
        for i in 1..=3 {
            let t = i as f32 / 4.0;
            let p = bezier3(Pt::new(296.0, 684.0), Pt::new(291.0, 661.0), Pt::new(305.0, 639.0), Pt::new(328.0, 633.0), t);
            pts.push(m_h(p.x, p.y));
        }
        let paint = match solid_tint {
            Some(tc) => Paint::Solid(tc.fade(ha)),
            None => Paint::Linear {
                p0: m_h(294.0, 656.0),
                p1: m_h(516.0, 656.0),
                c0: Color::hex(0x7199b8).fade(ha),
                c1: Color::hex(0xeff8ff).fade(ha),
            },
        };
        if dim >= 20.0 {
            cv.fill_poly(&pts, paint);
        } else {
            // Crisp bar fallback at tiny menu-bar sizes
            let hl = m_h(330.0, 661.0);
            let hr = m_h(695.0, 661.0);
            let col = solid_tint.unwrap_or_else(|| Color::hex(0xd9e8f2)).fade(ha);
            cv.line(hl, hr, (sw * 0.85).max(1.5), col);
        }
    }
}

/// The KashOS mark: the curved "A" Aperture emblem.
/// Drawn in monochrome `c` when `node` is `None` (menu bar / shadows), or in skyfold gradient when `node` is `Some(_)`.
pub fn draw_kash_mark(cv: &mut Canvas, r: Rect, c: Color, node: Option<Color>) {
    let solid = if node.is_some() { None } else { Some(c) };
    let alpha = c.a as f32 / 255.0;
    draw_kash_aperture_anim(cv, r, alpha, 0.0, 1.0, 1.0, 1.0, 1.0, solid);
}

/// App-icon style badge of the logo (used for About, boot, exports).
pub fn kash_badge(cv: &mut Canvas, r: Rect, dark: bool) {
    let s = r.w / 64.0;
    if dark {
        tile_ex(cv, r, Color::hex(0x162235), Color::hex(0x05070A), 0.65);
    } else {
        tile_ex(cv, r, Color::hex(0x284366), Color::hex(0x0B131E), 0.90);
    }
    // Subtle obsidian-sky halo behind the mark
    cv.fill_squircle(r, 5.0, Paint::Radial {
        c: Pt::new(r.cx(), r.cy() - 2.0 * s),
        r: 28.0 * s,
        c0: Color::rgba(169, 200, 219, if dark { 42 } else { 64 }),
        c1: Color::rgba(5, 7, 10, 0),
    });
    let g = Rect::new(r.x + 8.0 * s, r.y + 8.0 * s, 48.0 * s, 48.0 * s);
    for (k, a) in [(0.9f32, 0.45f32), (1.9, 0.28), (3.1, 0.14)] {
        draw_kash_mark(cv, g.offset(0.0, k * s), Color::rgba(4, 8, 16, (255.0 * a) as u8), None);
    }
    draw_kash_mark(cv, g, Color::WHITE, Some(Color::hex(0x96bad4)));
}

pub fn app_icon(cv: &mut Canvas, kind: crate::ui::AppKind, r: Rect) { app_icon_t(cv, kind, r, false); }

/// App icons in light or dark appearance (dark = deep glass tiles with luminous glyphs).
pub fn app_icon_t(cv: &mut Canvas, kind: crate::ui::AppKind, r: Rect, dark: bool) {
    use crate::ui::AppKind::*;
    let s = r.w / 64.0;
    let lt = if dark { 0.55 } else { 1.0 };
    let g = |dx: f32, dy: f32, ww: f32, hh: f32| Rect::new(r.x + dx * s, r.y + dy * s, ww * s, hh * s);
    let c = |l: u32, d: u32| Color::hex(if dark { d } else { l });
    match kind {
        Files => {
            tile_ex(cv, r, c(0x86D8FF, 0x35537F), c(0x1763E6, 0x09132A), lt);
            let fr = g(11.0, 15.0, 42.0, 34.0);
            cv.shadow_rrect(fr.offset(0.0, 2.5 * s), 6.0 * s, 5.0 * s, Color::rgba(0, 30, 90, if dark { 150 } else { 90 }), false);
            cv.fill_rrect(g(11.0, 15.0, 18.0, 10.0), 4.5 * s, if dark { Color::hex(0x4DA6FF).fade(0.75) } else { Color::rgba(255, 255, 255, 170) });
            cv.fill_rrect(g(11.0, 19.5, 42.0, 29.5), 6.0 * s, if dark { Color::hex(0x3B8CFF).fade(0.8) } else { Color::rgba(255, 255, 255, 150) });
            let front = g(11.0, 24.0, 42.0, 25.0);
            cv.fill_rrect(front, 6.0 * s, Paint::VGrad { y0: front.y, y1: front.bottom(), c0: c(0xFFFFFF, 0x9CE0FF), c1: c(0xD3E6FF, 0x3F8CFF) });
            cv.fill_rect(Rect::new(front.x + 4.0 * s, front.y + 0.4 * s, front.w - 8.0 * s, 1.0 * s), Color::rgba(255, 255, 255, if dark { 150 } else { 255 }));
        }
        Settings => {
            tile_ex(cv, r, c(0xE3E7EE, 0x4A505C), c(0x7D8594, 0x14161C), lt);
            let gr = g(9.0, 9.0, 46.0, 46.0);
            if dark {
                draw_icon(cv, Icon::Gear, gr.offset(0.0, -1.0 * s), Color::rgba(255, 255, 255, 40));
                depth(cv, s, Color::rgba(0, 0, 0, 200), &|cv, off, col| { if let Some(cc) = col { draw_icon(cv, Icon::Gear, gr.offset(0.0, off), cc); } });
                draw_icon(cv, Icon::Gear, gr, Color::hex(0xD5DAE4));
                cv.fill_circle(r.cx(), r.cy(), 6.2 * s, Paint::VGrad { y0: r.cy() - 6.0 * s, y1: r.cy() + 6.0 * s, c0: Color::hex(0x5A606D), c1: Color::hex(0x23262D) });
                cv.ring(r.cx(), r.cy(), 6.2 * s, 0.9 * s, Color::rgba(255, 255, 255, 50));
            } else {
                draw_icon(cv, Icon::Gear, gr.offset(0.0, 1.3 * s), Color::rgba(255, 255, 255, 190));
                depth(cv, s, Color::rgba(0, 0, 0, 120), &|cv, off, col| { if let Some(cc) = col { draw_icon(cv, Icon::Gear, gr.offset(0.0, off), cc); } });
                draw_icon(cv, Icon::Gear, gr, Color::hex(0x3B404B));
                cv.fill_circle(r.cx(), r.cy(), 6.2 * s, Paint::VGrad { y0: r.cy() - 6.0 * s, y1: r.cy() + 6.0 * s, c0: Color::hex(0xCDD2DB), c1: Color::hex(0x8A92A1) });
                cv.ring(r.cx(), r.cy(), 6.2 * s, 0.9 * s, Color::rgba(0, 0, 0, 70));
            }
        }
        Terminal => {
            tile_ex(cv, r, c(0x3B404D, 0x2A2E39), c(0x08090C, 0x040507), lt);
            for (k, col) in [0xFF5F57u32, 0xFEBC2E, 0x28C840].iter().enumerate() { cv.fill_circle(r.x + (12.0 + k as f32 * 6.4) * s, r.y + 11.5 * s, 2.1 * s, Color::hex(*col).fade(0.9)); }
            let p = |x: f32, y: f32| Pt::new(r.x + x * s, r.y + y * s);
            let green = Color::hex(0x5BF29B);
            cv.polyline(&[p(16.0, 26.0), p(28.0, 35.0), p(16.0, 44.0)], 9.0 * s, green.fade(0.16));
            cv.line(p(33.0, 45.0), p(47.0, 45.0), 9.0 * s, green.fade(0.16));
            cv.polyline(&[p(16.0, 26.0), p(28.0, 35.0), p(16.0, 44.0)], 4.4 * s, green);
            cv.line(p(33.0, 45.0), p(47.0, 45.0), 4.4 * s, green);
        }
        Browser => {
            tile_ex(cv, r, c(0x7AD9FF, 0x1F3F70), c(0x1558E0, 0x050D20), lt);
            let (cx, cy) = (r.cx(), r.cy());
            let ring = if dark { Color::hex(0x7CC2FF) } else { Color::rgba(255, 255, 255, 240) };
            cv.fill_circle(cx, cy, 23.0 * s, Paint::VGrad { y0: cy - 23.0 * s, y1: cy + 23.0 * s, c0: Color::rgba(255, 255, 255, if dark { 30 } else { 52 }), c1: Color::rgba(255, 255, 255, 6) });
            cv.ring(cx, cy, 22.0 * s, 2.6 * s, ring);
            for k in 0..24 {
                let a = k as f32 * PI / 12.0; let major = k % 6 == 0;
                let (r0, r1) = (if major { 15.5 } else { 17.8 }, 19.6);
                cv.line(Pt::new(cx + cos(a) * r0 * s, cy + sin(a) * r0 * s), Pt::new(cx + cos(a) * r1 * s, cy + sin(a) * r1 * s), (if major { 1.7 } else { 0.9 }) * s, ring.fade(if major { 0.95 } else { 0.55 }));
            }
            let ux = 0.7071f32;
            let tip_r = Pt::new(cx + 12.5 * s, cy - 12.5 * s); let tip_w = Pt::new(cx - 12.5 * s, cy + 12.5 * s);
            let sd = Pt::new(5.2 * s * ux, 5.2 * s * ux);
            let (a1, a2) = (Pt::new(cx - sd.x, cy - sd.y), Pt::new(cx + sd.x, cy + sd.y));
            cv.fill_poly(&[Pt::new(tip_r.x, tip_r.y + 1.6 * s), Pt::new(a1.x, a1.y + 1.6 * s), Pt::new(a2.x, a2.y + 1.6 * s)], Color::rgba(0, 20, 80, 90));
            cv.fill_poly(&[tip_r, a1, a2], Color::hex(0xFF453A));
            cv.fill_poly(&[tip_w, a1, a2], Color::rgba(255, 255, 255, 245));
            cv.fill_circle(cx, cy, 2.2 * s, Color::hex(0xE8EEF8)); cv.ring(cx, cy, 2.2 * s, 0.7 * s, Color::rgba(0, 0, 0, 60));
        }
        Notes => {
            tile_ex(cv, r, c(0xFFFFFF, 0x3A3A40), c(0xEFEBDD, 0x131315), lt);
            cv.push_clip(g(0.0, 0.0, 64.0, 19.0));
            cv.fill_squircle(r, 5.0, Paint::VGrad { y0: r.y, y1: r.y + 19.0 * s, c0: c(0xFFDB6B, 0xF5C02A), c1: c(0xFFBE1A, 0xC98F00) });
            cv.fill_rect(g(0.0, 17.8, 64.0, 1.2), Color::rgba(160, 100, 0, 70));
            cv.pop_clip();
            let lc = if dark { Color::rgba(255, 255, 255, 56) } else { Color::rgba(60, 60, 70, 46) };
            for i in 0..4 { cv.fill_rrect(g(11.0, 28.0 + i as f32 * 8.2, 42.0, 2.2), 1.1 * s, lc); }
            cv.fill_rrect(g(11.0, 28.0 + 3.0 * 8.2, 24.0, 2.2), 1.1 * s, lc);
        }
        Photos => {
            tile_ex(cv, r, c(0xFFFFFF, 0x34363F), c(0xE6E9EF, 0x0B0C10), lt);
            let cols = [0xFF6B5E_u32, 0xFFA21F, 0xFFD60A, 0x34D65F, 0x38BDF2, 0x5E6BFF, 0xC261F5, 0xFF3D78];
            for (i, col) in cols.iter().enumerate() {
                let a = i as f32 * PI / 4.0 - PI / 2.0;
                cv.fill_circle(r.cx() + cos(a) * 11.4 * s, r.cy() + sin(a) * 11.4 * s, 10.8 * s, Paint::Radial { c: Pt::new(r.cx() + cos(a) * 14.0 * s, r.cy() + sin(a) * 14.0 * s), r: 11.0 * s, c0: Color::hex(*col).fade(0.92), c1: Color::hex(*col).fade(if dark { 0.70 } else { 0.62 }) });
            }
            cv.fill_circle(r.cx(), r.cy(), 6.0 * s, Color::rgba(255, 255, 255, if dark { 70 } else { 120 }));
        }
        Music => {
            tile_ex(cv, r, c(0xFF8196, 0x55202C), c(0xDE1038, 0x12050A), lt);
            let gr = g(13.0, 12.0, 38.0, 38.0);
            depth(cv, s, Color::rgba(if dark { 0 } else { 90 }, 0, if dark { 0 } else { 20 }, 255), &|cv, off, col| { if let Some(cc) = col { draw_icon(cv, Icon::Music, gr.offset(0.0, off), cc); } });
            draw_icon(cv, Icon::Music, gr, if dark { Color::hex(0xFF6B8A) } else { Color::WHITE });
        }
        Player => {
            tile_ex(cv, r, c(0xB69CFF, 0x3A2A6E), c(0x5B34E0, 0x0E0A24), lt);
            let b = g(11.0, 16.0, 42.0, 32.0);
            cv.shadow_rrect(b.offset(0.0, 2.5 * s), 9.0 * s, 5.0 * s, Color::rgba(30, 10, 90, if dark { 170 } else { 110 }), false);
            cv.fill_rrect(b, 9.0 * s, Paint::VGrad { y0: b.y, y1: b.bottom(), c0: c(0xFFFFFF, 0x7A5CFF), c1: c(0xDCD2FF, 0x3B22B8) });
            cv.fill_poly(&[Pt::new(r.x + 28.0 * s, r.y + 25.0 * s), Pt::new(r.x + 28.0 * s, r.y + 39.0 * s), Pt::new(r.x + 41.0 * s, r.y + 32.0 * s)], c(0x5B34E0, 0xFFFFFF));
        }
        Messages => {
            tile_ex(cv, r, c(0x78F58A, 0x1F4A30), c(0x0FAE45, 0x05120A), lt);
            let b = g(10.0, 13.0, 44.0, 31.0);
            cv.shadow_rrect(b.offset(0.0, 2.5 * s), 15.0 * s, 5.0 * s, Color::rgba(0, 70, 20, if dark { 160 } else { 100 }), false);
            cv.fill_poly(&[Pt::new(r.x + 17.0 * s, r.y + 38.0 * s), Pt::new(r.x + 13.0 * s, r.y + 51.0 * s), Pt::new(r.x + 29.0 * s, r.y + 42.0 * s)], c(0xE3F8E8, 0x1DB954));
            cv.fill_rrect(b, 15.5 * s, Paint::VGrad { y0: b.y, y1: b.bottom(), c0: c(0xFFFFFF, 0x6BF590), c1: c(0xE3F8E8, 0x17B84C) });
        }
        ActivityMonitor => {
            tile_ex(cv, r, c(0x565B68, 0x2C3038), c(0x0A0B0E, 0x040506), lt);
            let p = |x: f32, y: f32| Pt::new(r.x + x * s, r.y + y * s);
            for k in 0..4 { cv.fill_rect(g(10.0, 16.0 + k as f32 * 10.5, 44.0, 0.9), Color::rgba(255, 255, 255, 22)); }
            let pts = [p(8.0, 38.0), p(19.0, 38.0), p(24.0, 22.0), p(31.0, 48.0), p(37.0, 28.0), p(41.0, 38.0), p(56.0, 38.0)];
            let gcol = Color::hex(0x5BF29B);
            cv.polyline(&pts, 8.0 * s, gcol.fade(0.16));
            cv.polyline(&pts, 3.6 * s, gcol);
        }
        Calculator => {
            tile_ex(cv, r, c(0x7A808C, 0x3A3E48), c(0x23262D, 0x0C0D10), lt);
            cv.fill_rrect(g(9.0, 9.0, 46.0, 15.0), 4.0 * s, Color::rgba(0, 0, 0, if dark { 150 } else { 120 }));
            cv.fill_rrect(g(36.0, 13.0, 15.0, 2.6), 1.3 * s, Color::rgba(255, 255, 255, 190));
            for j in 0..3 { for i in 0..4 {
                let col = if i == 3 { Color::hex(0xFF9F0A) } else if j == 0 { Color::hex(0xA5A8B1) } else { Color::hex(0x5A5E69) };
                cv.fill_rrect(g(9.0 + i as f32 * 12.0, 28.0 + j as f32 * 9.6, 10.0, 7.6), 3.0 * s, col);
            } }
        }
        Installer => {
            tile_ex(cv, r, c(0x3B8CFF, 0x1A3566), c(0x0047AB, 0x0A1426), lt);
            let d_box = g(12.0, 12.0, 40.0, 40.0);
            depth(cv, s, Color::rgba(0, 30, 80, 200), &|cv, off, col| { if let Some(cc) = col { draw_icon(cv, Icon::Disk, d_box.offset(0.0, off), cc); } });
            draw_icon(cv, Icon::Disk, d_box, if dark { Color::hex(0x64D2FF) } else { Color::WHITE });
            cv.fill_circle(r.x + 46.0 * s, r.y + 18.0 * s, 6.0 * s, Color::hex(0x30D158));
            draw_icon(cv, Icon::Check, Rect::new(r.x + 41.5 * s, r.y + 13.5 * s, 9.0 * s, 9.0 * s), Color::WHITE);
        }
        About => { kash_badge(cv, r, dark); }
    }
}

pub fn draw_folder_glyph(cv: &mut Canvas, r: Rect, c: Color) {
    cv.fill_rrect(Rect::new(r.x, r.y, r.w * 0.45, r.h * 0.34), r.h * 0.12, c.fade(0.9));
    cv.fill_rrect(Rect::new(r.x, r.y + r.h * 0.16, r.w, r.h * 0.84), r.h * 0.14, c);
}

pub fn trash_icon(cv: &mut Canvas, r: Rect, full: bool) { trash_icon_t(cv, r, full, false); }
pub fn trash_icon_t(cv: &mut Canvas, r: Rect, full: bool, dark: bool) {
    let lt = if dark { 0.55 } else { 1.0 };
    if dark { tile_ex(cv, r, Color::hex(0x4C5260), Color::hex(0x14171D), lt); } else { tile_ex(cv, r, Color::hex(0xEEF1F7), Color::hex(0x98A1B3), lt); }
    let s = r.w / 64.0;
    let _lt = if dark { 0.55 } else { 1.0 };
    let gr = Rect::new(r.x + 12.0 * s, r.y + 11.0 * s, 40.0 * s, 40.0 * s);
    if !dark { draw_icon(cv, Icon::Trash, gr.offset(0.0, 1.2 * s), Color::rgba(255, 255, 255, 170)); }
    for (k, a) in [(0.8f32, 28u8), (1.8, 18), (3.0, 10)] { draw_icon(cv, Icon::Trash, gr.offset(0.0, k * s), Color::rgba(0, 0, 0, if dark { a * 3 } else { a })); }
    draw_icon(cv, Icon::Trash, gr, if dark { Color::rgba(222, 228, 240, 245) } else { Color::rgba(52, 60, 78, 240) });
    if full { cv.fill_circle(r.right() - 12.0 * s, r.y + 12.0 * s, 6.0 * s, Color::hex(0xFF453A)); }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FileKind { Folder, Doc, Pdf, Image, Audio, Archive, Code, Text, Iso, Pcap, App, Vault, Exec, Driver, Video }

pub fn file_icon(cv: &mut Canvas, kind: FileKind, r: Rect) {
    let s = r.w.min(r.h) / 64.0;
    let ox = r.cx() - 32.0 * s; let oy = r.cy() - 32.0 * s;
    let g = |dx: f32, dy: f32, ww: f32, hh: f32| Rect::new(ox + dx * s, oy + dy * s, ww * s, hh * s);
    match kind {
        FileKind::Folder | FileKind::Vault => {
            let back = Color::hex(0x2F8BEF); let front_t = Color::hex(0x6CC1FF); let front_b = Color::hex(0x2E8CF2);
            cv.shadow_rrect(g(4.0, 12.0, 56.0, 44.0).offset(0.0, 2.0 * s), 6.0 * s, 4.0 * s, Color::rgba(0, 20, 60, 40), false);
            cv.fill_rrect(g(4.0, 9.0, 24.0, 16.0), 5.0 * s, back);
            cv.fill_rrect(g(4.0, 15.0, 56.0, 40.0), 6.0 * s, back.darken(0.1));
            cv.fill_rrect(g(4.0, 20.0, 56.0, 36.0), 6.0 * s, Paint::VGrad { y0: oy + 20.0 * s, y1: oy + 56.0 * s, c0: front_t, c1: front_b });
            cv.fill_rect(g(6.0, 20.6, 52.0, 1.2), Color::rgba(255, 255, 255, 90));
            if kind == FileKind::Vault { draw_icon(cv, Icon::Lock, g(22.0, 26.0, 20.0, 20.0), Color::rgba(255, 255, 255, 235)); }
        }
        _ => {
            let (lc, glyph): (Color, Option<Icon>) = match kind {
                FileKind::Pdf => (Color::hex(0xEF4444), None),
                FileKind::Doc => (Color::hex(0x2F7BF5), None),
                FileKind::Text => (Color::hex(0x8E8E93), None),
                FileKind::Code => (Color::hex(0xF97316), None),
                FileKind::Archive => (Color::hex(0xA855F7), None),
                FileKind::Iso => (Color::hex(0x14B8A6), None),
                FileKind::Pcap => (Color::hex(0x10B981), None),
                FileKind::App => (Color::hex(0x6366F1), Some(Icon::Ghost)),
                FileKind::Exec => (Color::hex(0x30D158), Some(Icon::Terminal)),
                FileKind::Driver => (Color::hex(0xFF9F0A), Some(Icon::Chip)),
                FileKind::Audio => (Color::hex(0xFF2D55), Some(Icon::Music)),
                FileKind::Image => (Color::hex(0x32ADE6), Some(Icon::Photo)),
                FileKind::Video => (Color::hex(0x7C3AED), Some(Icon::Film)),
                _ => (Color::hex(0x888888), None),
            };
            let page = g(11.0, 4.0, 42.0, 56.0);
            cv.shadow_rrect(page.offset(0.0, 2.0 * s), 6.0 * s, 4.0 * s, Color::rgba(0, 0, 0, 38), false);
            if kind == FileKind::Image {
                cv.fill_rrect(page, 6.0 * s, Paint::Linear { p0: Pt::new(page.x, page.y), p1: Pt::new(page.right(), page.bottom()), c0: Color::hex(0xFFB36B), c1: Color::hex(0x7C5CFF) });
                cv.fill_circle(page.x + page.w * 0.7, page.y + page.h * 0.3, 6.0 * s, Color::rgba(255, 255, 255, 200));
                cv.fill_poly(&[Pt::new(page.x, page.bottom()), Pt::new(page.x + page.w * 0.4, page.y + page.h * 0.55), Pt::new(page.x + page.w * 0.7, page.bottom() - page.h * 0.2), Pt::new(page.right(), page.bottom() - page.h * 0.35), Pt::new(page.right(), page.bottom() - 6.0 * s), Pt::new(page.right() - 6.0 * s, page.bottom())], Color::rgba(20, 20, 60, 110));
                cv.stroke_rrect(page, 6.0 * s, 1.0, Color::rgba(255, 255, 255, 120));
            } else {
                cv.fill_rrect(page, 6.0 * s, Paint::VGrad { y0: page.y, y1: page.bottom(), c0: Color::hex(0xFFFFFF), c1: Color::hex(0xEEF0F4) });
                cv.stroke_rrect(page, 6.0 * s, 1.0, Color::rgba(0, 0, 0, 40));
                cv.fill_poly(&[Pt::new(page.right() - 12.0 * s, page.y), Pt::new(page.right(), page.y + 12.0 * s), Pt::new(page.right() - 12.0 * s, page.y + 12.0 * s)], Color::rgba(0, 0, 0, 28));
                if let Some(ic) = glyph {
                    draw_icon(cv, ic, g(20.0, 20.0, 24.0, 24.0), lc);
                } else {
                    for i in 0..3 { cv.fill_rrect(g(18.0, 16.0 + i as f32 * 6.0, 22.0 - i as f32 * 4.0, 2.2), 1.1 * s, Color::rgba(0, 0, 0, 36)); }
                    cv.fill_rrect(g(11.0, 40.0, 42.0, 14.0), 3.0 * s, lc);
                }
            }
        }
    }
}


// ───────────────────────── icon cache ─────────────────────────
use alloc::collections::BTreeMap;

/// Pre-rendered icon: premultiplied ARGB (a<<24 | r<<16 | g<<8 | b).
pub struct IconBmp { pub n: i32, pub px: alloc::vec::Vec<u32> }

const LEVELS: [i32; 7] = [32, 48, 64, 96, 128, 192, 256];

#[derive(Default)]
pub struct IconCache { map: BTreeMap<(u16, i32), IconBmp> }

impl IconCache {
    pub fn new() -> IconCache { IconCache { map: BTreeMap::new() } }
    pub fn bytes(&self) -> usize { self.map.values().map(|b| b.px.capacity() * 4 + 48).sum() }

    fn level_for(px: f32) -> i32 {
        if px <= 32.0 { return 32; }
        if px <= 104.0 { return 64; }
        for l in LEVELS.iter() { if (*l as f32) >= px * 0.70 { return *l; } }
        *LEVELS.last().unwrap()
    }

    /// Draw cached icon `key` (rendered lazily by `paint` onto a transparent square) into `dest`.
    pub fn draw(&mut self, cv: &mut Canvas, key: u16, dest: Rect, alpha: f32, paint: &dyn Fn(&mut Canvas, Rect)) {
        self.draw_ex(cv, key, dest, alpha, false, paint);
    }

    pub fn draw_ex(&mut self, cv: &mut Canvas, key: u16, dest: Rect, alpha: f32, fast: bool, paint: &dyn Fn(&mut Canvas, Rect)) {
        if dest.w < 1.0 || dest.h < 1.0 { return; }
        let level = Self::level_for(dest.w.max(dest.h));
        if !self.map.contains_key(&(key, level)) {
            let mut c = Canvas::new(level, level);
            let r = Rect::new(0.0, 0.0, level as f32, level as f32);
            c.clear(Color::BLACK); paint(&mut c, r);
            let on_black: alloc::vec::Vec<u32> = c.px.clone();
            c.clear(Color::WHITE); paint(&mut c, r);
            let mut px = alloc::vec::Vec::with_capacity(on_black.len());
            for (a, b) in on_black.iter().zip(c.px.iter()) {
                // on black: C = c*α ; on white: W = c*α + (1-α)  ⇒ α = 1 - (W - C)
                let (ar, ag, ab) = ((*a >> 16) & 255, (*a >> 8) & 255, *a & 255);
                let (br, bg, bb) = ((*b >> 16) & 255, (*b >> 8) & 255, *b & 255);
                let d = ((br - ar.min(br)) + (bg - ag.min(bg)) + (bb - ab.min(bb))) / 3;
                let al = 255 - d.min(255);
                px.push((al << 24) | (ar.min(al) << 16) | (ag.min(al) << 8) | ab.min(al));
            }
            self.map.insert((key, level), IconBmp { n: level, px });
        }
        let bmp = self.map.get(&(key, level)).unwrap();
        if fast {
            cv.blit_icon_fast(bmp, dest, alpha);
        } else {
            cv.blit_icon(bmp, dest, alpha);
        }
    }
}

impl Canvas {
    /// Fast 1-tap nearest fixed-point icon blit for live animations (renders full 4-tap bilinear at rest).
    pub fn blit_icon_fast(&mut self, bmp: &IconBmp, dest: Rect, alpha: f32) {
        let clip = self.clip();
        let bb = IRect::from_rect_outer(&dest).intersect(&clip);
        if bb.is_empty() { return; }
        let n = bmp.n;
        let nn = n as usize;
        let a256 = (saturate(alpha) * 256.0) as u32;
        if a256 == 0 { return; }
        let sx = n as f32 / dest.w;
        let sy = n as f32 / dest.h;
        let maxi = (n - 1).max(0);
        let dfx = (sx * 65536.0) as i64;
        let mut xa = bb.x0;
        let mut xb = bb.x1;
        while xa < xb && ((((xa as f32 + 0.5 - dest.x) * sx) as i32) < 0) { xa += 1; }
        while xb > xa && ((((xb as f32 - 0.5 - dest.x) * sx) as i32) > maxi) { xb -= 1; }
        if xb <= xa { return; }
        let fx_start = (((xa as f32 + 0.5 - dest.x) * sx) * 65536.0) as i64;
        let full_alpha = a256 >= 256;
        let max_u_fp = (maxi as i64) << 16;
        let fx_end = fx_start + ((xb - xa - 1) as i64) * dfx;
        let safe_row = fx_start >= 0 && fx_end <= max_u_fp;
        for y in bb.y0..bb.y1 {
            let sy_i = ((((y as f32 + 0.5 - dest.y) * sy) as i32).clamp(0, maxi)) as usize;
            let srow = &bmp.px[sy_i * nn..sy_i * nn + nn];
            let drow = (y * self.w) as usize;
            let dst_sl = &mut self.px[drow + xa as usize..drow + xb as usize];
            let mut fx_fp = fx_start;
            if full_alpha && safe_row {
                for dp in dst_sl.iter_mut() {
                    let p = srow[(fx_fp >> 16) as usize];
                    fx_fp += dfx;
                    let a = p >> 24;
                    if a == 0 { continue; }
                    if a == 255 {
                        *dp = p & 0x00FF_FFFF;
                    } else {
                        let ia = 255 - a;
                        let d = *dp;
                        let drb = ((d & 0x00FF_00FF) * ia) >> 8;
                        let dg = ((d & 0x0000_FF00) * ia) >> 8;
                        *dp = ((p & 0x00FF_00FF) + (drb & 0x00FF_00FF)) | ((p & 0x0000_FF00) + (dg & 0x0000_FF00));
                    }
                }
            } else {
                for dp in dst_sl.iter_mut() {
                    let sx_i = ((fx_fp >> 16) as i32).clamp(0, maxi) as usize;
                    fx_fp += dfx;
                    let p = srow[sx_i];
                    let a = p >> 24;
                    if a == 0 { continue; }
                    if full_alpha && a == 255 {
                        *dp = p & 0x00FF_FFFF;
                        continue;
                    }
                    let ea = if full_alpha { a } else { (a * a256) >> 8 };
                    let ia = 255 - ea;
                    let (pr, pg, pb) = if full_alpha {
                        ((p >> 16) & 255, (p >> 8) & 255, p & 255)
                    } else {
                        ((((p >> 16) & 255) * a256) >> 8, (((p >> 8) & 255) * a256) >> 8, ((p & 255) * a256) >> 8)
                    };
                    let d = *dp;
                    let tr = ((d >> 16) & 255) * ia + 127;
                    let tg = ((d >> 8) & 255) * ia + 127;
                    let tb = (d & 255) * ia + 127;
                    let nr = (pr + ((tr + 1 + (tr >> 8)) >> 8)).min(255);
                    let ng = (pg + ((tg + 1 + (tg >> 8)) >> 8)).min(255);
                    let nb = (pb + ((tb + 1 + (tb >> 8)) >> 8)).min(255);
                    *dp = (nr << 16) | (ng << 8) | nb;
                }
            }
        }
    }

    /// Bilinear blit of a premultiplied icon into float `dest` (fixed-point inner loop).
    pub fn blit_icon(&mut self, bmp: &IconBmp, dest: Rect, alpha: f32) {
        let clip = self.clip();
        let bb = IRect::from_rect_outer(&dest).intersect(&clip);
        if bb.is_empty() { return; }
        let n = bmp.n;
        let nn = n as usize;
        let sx = n as f32 / dest.w;
        let sy = n as f32 / dest.h;
        let a256 = (saturate(alpha) * 256.0) as u32;
        if a256 == 0 { return; }
        let maxq = (n - 1) * 256 - 1;
        let dfx = (sx * 65536.0) as i64;
        let fx_start = (((bb.x0 as f32 + 0.5 - dest.x) * sx - 0.5) * 65536.0) as i64;
        for y in bb.y0..bb.y1 {
            let fy = ((((y as f32 + 0.5 - dest.y) * sy - 0.5) * 256.0) as i32).clamp(0, maxq);
            let y0 = (fy >> 8) as usize;
            let ty = (fy & 255) as u32;
            let ity = 256 - ty;
            let r0 = y0 * nn;
            let r1 = (y0 + 1) * nn;
            let row = (y * self.w) as usize;
            let mut fx_fp = fx_start;
            for x in bb.x0..bb.x1 {
                let fx = ((fx_fp >> 8) as i32).clamp(0, maxq);
                fx_fp += dfx;
                let x0 = (fx >> 8) as usize;
                let tx = (fx & 255) as u32;
                let itx = 256 - tx;
                let p00 = bmp.px[r0 + x0];
                let p10 = bmp.px[r0 + x0 + 1];
                let p01 = bmp.px[r1 + x0];
                let p11 = bmp.px[r1 + x0 + 1];
                let w00 = itx * ity;
                let w10 = tx * ity;
                let w01 = itx * ty;
                let w11 = tx * ty;
                let a = ((p00 >> 24) * w00 + (p10 >> 24) * w10 + (p01 >> 24) * w01 + (p11 >> 24) * w11) >> 16;
                if a == 0 { continue; }
                let r = (((p00 >> 16) & 255) * w00 + ((p10 >> 16) & 255) * w10 + ((p01 >> 16) & 255) * w01 + ((p11 >> 16) & 255) * w11) >> 16;
                let g = (((p00 >> 8) & 255) * w00 + ((p10 >> 8) & 255) * w10 + ((p01 >> 8) & 255) * w01 + ((p11 >> 8) & 255) * w11) >> 16;
                let b = ((p00 & 255) * w00 + (p10 & 255) * w10 + (p01 & 255) * w01 + (p11 & 255) * w11) >> 16;
                let a = (a * a256) >> 8;
                let i = row + x as usize;
                if a >= 255 {
                    let r = ((r * a256) >> 8).min(255);
                    let g = ((g * a256) >> 8).min(255);
                    let b = ((b * a256) >> 8).min(255);
                    self.px[i] = (r << 16) | (g << 8) | b;
                    continue;
                }
                let ia = 255 - a;
                let r = (r * a256) >> 8;
                let g = (g * a256) >> 8;
                let b = (b * a256) >> 8;
                let d = self.px[i];
                let tr = ((d >> 16) & 255) * ia + 127;
                let tg = ((d >> 8) & 255) * ia + 127;
                let tb = (d & 255) * ia + 127;
                let nr = (r + ((tr + 1 + (tr >> 8)) >> 8)).min(255);
                let ng = (g + ((tg + 1 + (tg >> 8)) >> 8)).min(255);
                let nb = (b + ((tb + 1 + (tb >> 8)) >> 8)).min(255);
                self.px[i] = (nr << 16) | (ng << 8) | nb;
            }
        }
    }
}

pub fn app_key(k: crate::ui::AppKind) -> u16 { k as u16 }
pub fn file_key(k: FileKind) -> u16 { 100 + k as u16 }

/// Launchpad tile: silver glass with a 3×3 grid of tiny coloured app squares.
pub fn launchpad_icon(cv: &mut Canvas, r: Rect, dark: bool) {
    let s = r.w / 64.0;
    if dark { tile_ex(cv, r, Color::hex(0x5A6072), Color::hex(0x161922), 0.55); } else { tile_ex(cv, r, Color::hex(0xF1F4FA), Color::hex(0x98A2B8), 1.0); }
    let cols = [0xFF5F57u32, 0xFFBD2E, 0x30D158, 0x0A84FF, 0xBF5AF2, 0xFF375F, 0x64D2FF, 0xFF9F0A, 0x5E5CE6];
    for (i, c) in cols.iter().enumerate() {
        let (cx_, cy_) = ((i % 3) as f32, (i / 3) as f32);
        let q = Rect::new(r.x + (13.0 + cx_ * 13.2) * s, r.y + (13.0 + cy_ * 13.2) * s, 11.0 * s, 11.0 * s);
        cv.shadow_rrect(q.offset(0.0, 0.8 * s), 3.2 * s, 1.5 * s, Color::rgba(0, 0, 0, if dark { 120 } else { 50 }), false);
        cv.fill_rrect(q, 3.2 * s, Paint::VGrad { y0: q.y, y1: q.bottom(), c0: Color::hex(*c).lighten(0.18), c1: Color::hex(*c) });
    }
}

/// Downloads stack tile: blue glass with a white down-arrow.
pub fn downloads_icon(cv: &mut Canvas, r: Rect, dark: bool) {
    let s = r.w / 64.0;
    if dark { tile_ex(cv, r, Color::hex(0x2C5F9E), Color::hex(0x0A1B36), 0.55); } else { tile_ex(cv, r, Color::hex(0x7FD3FF), Color::hex(0x1670F0), 1.0); }
    let gr = Rect::new(r.x + 13.0 * s, r.y + 11.0 * s, 38.0 * s, 38.0 * s);
    for (k, a) in [(0.8f32, 70u8), (1.8, 45), (3.0, 24)] { draw_icon(cv, Icon::Download, gr.offset(0.0, k * s), Color::rgba(0, 20, 80, a)); }
    draw_icon(cv, Icon::Download, gr, if dark { Color::hex(0x9ED8FF) } else { Color::WHITE });
}

/// Folder-stack tile (Documents / Pictures): the same squircle glass tile as every other Dock icon, carrying a white folder with the content glyph on its front.
pub fn folder_tile(cv: &mut Canvas, r: Rect, glyph: Icon, top: Color, bottom: Color, dark: bool) {
    let s = r.w / 64.0;
    tile_ex(cv, r, top, bottom, if dark { 0.55 } else { 1.0 });
    let g = |dx: f32, dy: f32, ww: f32, hh: f32| Rect::new(r.x + dx * s, r.y + dy * s, ww * s, hh * s);
    let tab = g(14.0, 15.5, 19.0, 11.0);
    let body = g(14.0, 20.0, 36.0, 27.0);
    let sh = bottom.darken(0.55);
    cv.shadow_rrect(body.offset(0.0, 1.6 * s), 5.0 * s, 3.2 * s, sh.fade(if dark { 0.55 } else { 0.38 }), false);
    cv.fill_rrect(tab, 3.6 * s, Color::rgba(255, 255, 255, if dark { 150 } else { 190 }));
    cv.fill_rrect(body, 5.0 * s, Paint::VGrad { y0: body.y, y1: body.bottom(), c0: Color::rgba(255, 255, 255, 250), c1: Color::rgba(255, 255, 255, if dark { 205 } else { 226 }) });
    let gl = g(23.0, 25.0, 18.0, 18.0);
    draw_icon(cv, glyph, gl, bottom.mix(Color::BLACK, 0.12).fade(0.92));
}
/// Documents tile colours (light, dark).
pub fn docs_tile(cv: &mut Canvas, r: Rect, dark: bool) {
    if dark { folder_tile(cv, r, Icon::Doc, Color::hex(0x8A5A22), Color::hex(0x2E1A08), true) } else { folder_tile(cv, r, Icon::Doc, Color::hex(0xFFD27A), Color::hex(0xF07A10), false) }
}
/// Pictures tile colours (light, dark).
pub fn pics_tile(cv: &mut Canvas, r: Rect, dark: bool) {
    if dark { folder_tile(cv, r, Icon::Photo, Color::hex(0x7A3A86), Color::hex(0x24103A), true) } else { folder_tile(cv, r, Icon::Photo, Color::hex(0xFF9CC0), Color::hex(0x8A4DF2), false) }
}
/// All Files tile: violet while locked, green once unlocked, with a lock glyph.
pub fn allfiles_tile(cv: &mut Canvas, r: Rect, open: bool, dark: bool) {
    let s = r.w / 64.0;
    let (t, b) = match (open, dark) {
        (false, false) => (Color::hex(0xD59BFF), Color::hex(0x5B4FE0)),
        (false, true) => (Color::hex(0x6D3FA6), Color::hex(0x1A1342)),
        (true, false) => (Color::hex(0x8BE8A2), Color::hex(0x1B9A50)),
        (true, true) => (Color::hex(0x2F7D4A), Color::hex(0x0B2E1A)),
    };
    tile_ex(cv, r, t, b, if dark { 0.55 } else { 1.0 });
    let gr = Rect::new(r.cx() - 16.0 * s, r.cy() - 16.0 * s, 32.0 * s, 32.0 * s);
    let ic = if open { Icon::Unlock } else { Icon::Lock };
    for (k, a) in [(0.8f32, 70u8), (1.8, 44), (3.0, 22)] { draw_icon(cv, ic, gr.offset(0.0, k * s), b.darken(0.6).fade(a as f32 / 255.0 * if dark { 1.6 } else { 1.0 })); }
    draw_icon(cv, ic, gr, if dark { Color::rgba(240, 244, 255, 245) } else { Color::WHITE });
}
/// Native KashOS glossy squircle icon for Firefox ESR (Linux VM).
pub fn firefox_esr_tile(cv: &mut Canvas, r: Rect, dark: bool) {
    let s = r.w / 64.0;
    let lt = if dark { 0.62 } else { 1.0 };
    // Deep twilight-indigo glass tile matching native Dock proportions & sheen
    let c0 = Color::hex(if dark { 0x3D2673 } else { 0x4E3394 });
    let c1 = Color::hex(if dark { 0x0B0B1F } else { 0x16143D });
    tile_ex(cv, r, c0, c1, lt);
    let (cx, cy) = (r.cx(), r.cy() + 1.0 * s);
    // Soft ambient halo beneath the globe
    cv.fill_circle(cx, cy + 1.5 * s, 22.0 * s, Paint::Radial {
        c: Pt::new(cx, cy + 1.5 * s),
        r: 22.0 * s,
        c0: Color::rgba(255, 110, 40, if dark { 68 } else { 52 }),
        c1: Color::rgba(0, 0, 0, 0),
    });
    // Outer sweeping magenta-to-coral flame crescent
    cv.arc(cx - 0.5 * s, cy + 0.5 * s, 18.2 * s, 0.35, 5.25, 7.2 * s, Color::hex(0xE82864));
    // Mid luminous fiery orange wrap
    cv.arc(cx - 0.2 * s, cy + 0.2 * s, 16.5 * s, 0.65, 5.10, 6.2 * s, Color::hex(0xFF6B1A));
    // Inner glowing amber-gold swirl highlight
    cv.arc(cx - 0.8 * s, cy - 0.5 * s, 14.8 * s, 1.35, 4.70, 4.0 * s, Color::hex(0xFFD038));
    // Glowing curled tail tip (top-left flame peak)
    cv.fill_circle(cx - 11.5 * s, cy - 12.2 * s, 5.2 * s, Paint::Radial {
        c: Pt::new(cx - 12.0 * s, cy - 13.0 * s),
        r: 5.5 * s,
        c0: Color::hex(0xFFE169),
        c1: Color::hex(0xFF7B24),
    });
    cv.fill_poly(&[
        Pt::new(cx - 17.0 * s, cy - 15.8 * s),
        Pt::new(cx - 10.2 * s, cy - 16.2 * s),
        Pt::new(cx - 14.8 * s, cy - 8.2 * s),
    ], Color::hex(0xFFB332));
    // Rich cobalt-to-violet shaded inner globe
    let gr = 12.2 * s;
    cv.fill_circle(cx + 0.8 * s, cy + 0.6 * s, gr, Paint::Radial {
        c: Pt::new(cx - 3.0 * s, cy - 3.8 * s),
        r: gr * 1.35,
        c0: Color::hex(0x7898FF),
        c1: Color::hex(0x2A2380),
    });
    // Subtle sunlit top specular highlight on the globe
    cv.arc(cx + 0.8 * s, cy + 0.6 * s, gr - 1.2 * s, 3.65, 5.35, 1.2 * s, Color::rgba(255, 255, 255, 130));
    // Curled orange fox snout/arm hugging right side of the globe
    cv.arc(cx + 2.0 * s, cy - 1.0 * s, 11.2 * s, -0.55, 1.05, 3.6 * s, Color::hex(0xFF8C24));
    // Crisp top ear peak (upper-right glow)
    cv.fill_poly(&[
        Pt::new(cx + 5.5 * s, cy - 10.5 * s),
        Pt::new(cx + 12.0 * s, cy - 18.0 * s),
        Pt::new(cx + 13.8 * s, cy - 7.5 * s),
    ], Color::hex(0xFF7B1F));
    cv.fill_poly(&[
        Pt::new(cx + 7.2 * s, cy - 10.8 * s),
        Pt::new(cx + 11.3 * s, cy - 15.6 * s),
        Pt::new(cx + 12.2 * s, cy - 8.8 * s),
    ], Color::hex(0xFFD147));
}
/// Native KashOS glossy squircle icon for Lynx (Linux VM text browser).
pub fn lynx_tile(cv: &mut Canvas, r: Rect, dark: bool) {
    let s = r.w / 64.0;
    let lt = if dark { 0.60 } else { 1.0 };
    tile_ex(cv, r, Color::hex(if dark { 0x1D5D73 } else { 0x2DD4BF }), Color::hex(if dark { 0x071C26 } else { 0x0E7490 }), lt);
    let gr = Rect::new(r.x + 14.0 * s, r.y + 14.0 * s, 36.0 * s, 36.0 * s);
    draw_icon(cv, Icon::Terminal, gr.offset(0.0, 1.5 * s), Color::rgba(0, 20, 40, 110));
    draw_icon(cv, Icon::Terminal, gr, Color::WHITE);
}
