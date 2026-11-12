//! Window-manager maths — auto-tiling layouts, snap zones, Snap Layouts, caption-button geometry, workspace helpers.
//! Everything here is a pure function of numbers so it is unit-tested (`cargo test -p kash-ui`); `desktop.rs` only applies the results.
use alloc::vec::Vec;
use crate::geom::*;
use crate::shell::style::CaptionStyle;

// ═════════════════════════════════════════ auto-tiling ═════════════════════════════════════════

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TileMode { Off, /// one big window left, the rest stacked on the right
    MasterStack, Columns, Rows, Grid, /// dwindle: every window takes half of what is left
    Spiral }
impl TileMode {
    pub const ALL: [TileMode; 6] = [TileMode::Off, TileMode::MasterStack, TileMode::Columns, TileMode::Rows, TileMode::Grid, TileMode::Spiral];
    pub fn from_u8(v: u8) -> TileMode { *Self::ALL.get(v as usize).unwrap_or(&TileMode::Off) }
    pub fn name(self) -> &'static str { match self { TileMode::Off => "Off", TileMode::MasterStack => "Master", TileMode::Columns => "Columns", TileMode::Rows => "Rows", TileMode::Grid => "Grid", TileMode::Spiral => "Spiral" } }
}

fn split_even(area: Rect, n: usize, gap: f32, horizontal: bool) -> Vec<Rect> {
    let nf = n as f32;
    let total = if horizontal { area.w } else { area.h };
    let each = ((total - gap * (nf - 1.0)) / nf).max(1.0);
    (0..n).map(|i| { let o = i as f32 * (each + gap); if horizontal { Rect::new(area.x + o, area.y, each, area.h) } else { Rect::new(area.x, area.y + o, area.w, each) } }).collect()
}

/// Rectangles for `n` windows inside `area`, `gap` apart. `ratio` = master share for `MasterStack`.
pub fn tile(mode: TileMode, area: Rect, n: usize, gap: f32, ratio: f32) -> Vec<Rect> {
    if n == 0 || mode == TileMode::Off { return Vec::new(); }
    if n == 1 { return alloc::vec![area]; }
    match mode {
        TileMode::Off => Vec::new(),
        TileMode::Columns => split_even(area, n, gap, true),
        TileMode::Rows => split_even(area, n, gap, false),
        TileMode::MasterStack => {
            let mw = ((area.w - gap) * ratio.clamp(0.2, 0.8)).max(1.0);
            let mut v = alloc::vec![Rect::new(area.x, area.y, mw, area.h)];
            let side = Rect::new(area.x + mw + gap, area.y, (area.w - mw - gap).max(1.0), area.h);
            v.extend(split_even(side, n - 1, gap, false));
            v
        }
        TileMode::Grid => {
            let cols = { let mut c = 1usize; while c * c < n { c += 1; } c };
            let rows = (n + cols - 1) / cols;
            let row_rects = split_even(area, rows, gap, false);
            let mut v = Vec::with_capacity(n);
            for (r, rr) in row_rects.iter().enumerate() {
                let in_row = if r + 1 == rows { n - cols * (rows - 1) } else { cols };
                v.extend(split_even(*rr, in_row, gap, true));
            }
            v
        }
        TileMode::Spiral => {
            let mut v = Vec::with_capacity(n);
            let mut rest = area;
            for i in 0..n {
                if i + 1 == n { v.push(rest); break; }
                if rest.w >= rest.h {
                    let w = ((rest.w - gap) * 0.5).max(1.0);
                    v.push(Rect::new(rest.x, rest.y, w, rest.h));
                    rest = Rect::new(rest.x + w + gap, rest.y, (rest.w - w - gap).max(1.0), rest.h);
                } else {
                    let h = ((rest.h - gap) * 0.5).max(1.0);
                    v.push(Rect::new(rest.x, rest.y, rest.w, h));
                    rest = Rect::new(rest.x, rest.y + h + gap, rest.w, (rest.h - h - gap).max(1.0));
                }
            }
            v
        }
    }
}

// ═════════════════════════════════════════ snap zones ═════════════════════════════════════════

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Zone { Left, Right, Top, Bottom, TopLeft, TopRight, BottomLeft, BottomRight, LeftThird, CenterThird, RightThird, LeftTwoThirds, RightTwoThirds, Center, Max }
impl Zone {
    pub fn name(self) -> &'static str {
        match self { Zone::Left => "Left half", Zone::Right => "Right half", Zone::Top => "Top half", Zone::Bottom => "Bottom half", Zone::TopLeft => "Top left", Zone::TopRight => "Top right",
            Zone::BottomLeft => "Bottom left", Zone::BottomRight => "Bottom right", Zone::LeftThird => "Left third", Zone::CenterThird => "Centre third", Zone::RightThird => "Right third",
            Zone::LeftTwoThirds => "Left two thirds", Zone::RightTwoThirds => "Right two thirds", Zone::Center => "Centre", Zone::Max => "Maximise" }
    }
}

/// Rectangle of a snap zone inside the work `area` (neighbouring zones are `gap` apart, the screen-side keeps `area`'s margin).
pub fn zone_rect(z: Zone, area: Rect, gap: f32) -> Rect {
    let (x, y, w, h) = (area.x, area.y, area.w, area.h);
    let hw = (w - gap) * 0.5; let hh = (h - gap) * 0.5;
    let tw = (w - 2.0 * gap) / 3.0;
    match z {
        Zone::Max => area,
        Zone::Left => Rect::new(x, y, hw, h), Zone::Right => Rect::new(x + hw + gap, y, hw, h),
        Zone::Top => Rect::new(x, y, w, hh), Zone::Bottom => Rect::new(x, y + hh + gap, w, hh),
        Zone::TopLeft => Rect::new(x, y, hw, hh), Zone::TopRight => Rect::new(x + hw + gap, y, hw, hh),
        Zone::BottomLeft => Rect::new(x, y + hh + gap, hw, hh), Zone::BottomRight => Rect::new(x + hw + gap, y + hh + gap, hw, hh),
        Zone::LeftThird => Rect::new(x, y, tw, h), Zone::CenterThird => Rect::new(x + tw + gap, y, tw, h), Zone::RightThird => Rect::new(x + 2.0 * (tw + gap), y, tw, h),
        Zone::LeftTwoThirds => Rect::new(x, y, tw * 2.0 + gap, h), Zone::RightTwoThirds => Rect::new(x + tw + gap, y, tw * 2.0 + gap, h),
        Zone::Center => { let (cw, ch) = (w * 0.62, h * 0.72); Rect::new(x + (w - cw) * 0.5, y + (h - ch) * 0.5, cw, ch) }
    }
}

/// Which zone does dragging a title bar with the pointer at `p` select? Edges snap to halves, corners to quarters, the top edge maximises.
/// `top` = first usable y (below the bar), `corner` = size of the corner hot zones.
pub fn edge_zone(p: Pt, screen: Rect, top: f32, corner: f32) -> Option<Zone> {
    let near_l = p.x <= screen.x + 5.0; let near_r = p.x >= screen.right() - 6.0;
    let near_t = p.y <= top + 6.0; let near_b = p.y >= screen.bottom() - 6.0;
    if !(near_l || near_r || near_t || near_b) { return None; }
    let in_top = p.y <= top + corner; let in_bot = p.y >= screen.bottom() - corner;
    if near_l && in_top && !near_b { return Some(Zone::TopLeft); }
    if near_r && in_top && !near_b { return Some(Zone::TopRight); }
    if (near_l && in_bot) || (near_b && p.x <= screen.x + corner) { return Some(Zone::BottomLeft); }
    if (near_r && in_bot) || (near_b && p.x >= screen.right() - corner) { return Some(Zone::BottomRight); }
    if near_t { return Some(Zone::Max); }
    if near_l { return Some(Zone::Left); }
    if near_r { return Some(Zone::Right); }
    None
}

// ═════════════════════════════════════════ Snap Layouts ═════════════════════════════════════════

/// A Windows-11-style snap layout: zones in unit coordinates of the work area (x, y, w, h).
pub struct SnapLayout { pub name: &'static str, pub zones: &'static [[f32; 4]] }
pub const SNAP_LAYOUTS: [SnapLayout; 6] = [
    SnapLayout { name: "Halves", zones: &[[0.0, 0.0, 0.5, 1.0], [0.5, 0.0, 0.5, 1.0]] },
    SnapLayout { name: "Two thirds · one third", zones: &[[0.0, 0.0, 0.667, 1.0], [0.667, 0.0, 0.333, 1.0]] },
    SnapLayout { name: "Three columns", zones: &[[0.0, 0.0, 0.333, 1.0], [0.333, 0.0, 0.334, 1.0], [0.667, 0.0, 0.333, 1.0]] },
    SnapLayout { name: "Main · two stacked", zones: &[[0.0, 0.0, 0.5, 1.0], [0.5, 0.0, 0.5, 0.5], [0.5, 0.5, 0.5, 0.5]] },
    SnapLayout { name: "Focus centre", zones: &[[0.0, 0.0, 0.25, 1.0], [0.25, 0.0, 0.5, 1.0], [0.75, 0.0, 0.25, 1.0]] },
    SnapLayout { name: "Quarters", zones: &[[0.0, 0.0, 0.5, 0.5], [0.5, 0.0, 0.5, 0.5], [0.0, 0.5, 0.5, 0.5], [0.5, 0.5, 0.5, 0.5]] },
];

fn close(a: f32, b: f32) -> bool { (a - b).abs() < 0.002 }

/// Zone rectangles of layout `idx` inside `area`; each inner edge is pulled in by `gap / 2`.
pub fn layout_rects(idx: usize, area: Rect, gap: f32) -> Vec<Rect> {
    let l = &SNAP_LAYOUTS[idx.min(SNAP_LAYOUTS.len() - 1)];
    l.zones.iter().map(|z| {
        let (x0, y0, x1, y1) = (z[0], z[1], z[0] + z[2], z[1] + z[3]);
        let g = gap * 0.5;
        let l_ = if close(x0, 0.0) { 0.0 } else { g }; let t_ = if close(y0, 0.0) { 0.0 } else { g };
        let r_ = if close(x1, 1.0) { 0.0 } else { g }; let b_ = if close(y1, 1.0) { 0.0 } else { g };
        Rect::new(area.x + x0 * area.w + l_, area.y + y0 * area.h + t_, (z[2] * area.w - l_ - r_).max(1.0), (z[3] * area.h - t_ - b_).max(1.0))
    }).collect()
}

/// Geometry of the Snap Layouts flyout hanging below a maximise button: the panel and, per layout, its cell.
pub const FLY_COLS: usize = 3;
pub const FLY_CELL: (f32, f32) = (104.0, 70.0);
pub fn flyout(anchor: Rect, screen: Rect) -> (Rect, Vec<Rect>) {
    let pad = 12.0; let gap = 10.0;
    let rows = (SNAP_LAYOUTS.len() + FLY_COLS - 1) / FLY_COLS;
    let w = FLY_COLS as f32 * FLY_CELL.0 + (FLY_COLS as f32 - 1.0) * gap + pad * 2.0;
    let h = rows as f32 * FLY_CELL.1 + (rows as f32 - 1.0) * gap + pad * 2.0;
    let x = (anchor.cx() - w * 0.5).clamp(screen.x + 8.0, (screen.right() - w - 8.0).max(screen.x + 8.0));
    let y = (anchor.bottom() + 6.0).min((screen.bottom() - h - 8.0).max(screen.y));
    let panel = Rect::new(x, y, w, h);
    let cells = (0..SNAP_LAYOUTS.len()).map(|i| { let (c, r) = (i % FLY_COLS, i / FLY_COLS); Rect::new(x + pad + c as f32 * (FLY_CELL.0 + gap), y + pad + r as f32 * (FLY_CELL.1 + gap), FLY_CELL.0, FLY_CELL.1) }).collect();
    (panel, cells)
}

// ═════════════════════════════════════════ caption buttons ═════════════════════════════════════════

/// (minimise, maximise, close) hit rectangles in window-local coordinates for a window `w` px wide.
/// Right-hand styles stay inside the `CAPTION_RESERVE` (128 px) apps leave free at the top-right.
pub fn caption_rects(style: CaptionStyle, w: f32) -> [Rect; 3] {
    match style {
        CaptionStyle::Classic => { let bw = crate::desktop::CAPTION_BTN_W; let gx = w - 8.0 - bw * 3.0; [Rect::new(gx, 2.0, bw, 30.0), Rect::new(gx + bw, 2.0, bw, 30.0), Rect::new(gx + 2.0 * bw, 2.0, bw, 30.0)] }
        CaptionStyle::Harmony => { let (bw, bh) = (34.0, 28.0); let gap = 4.0; let gx = w - 12.0 - bw * 3.0 - gap * 2.0; [Rect::new(gx, 9.0, bw, bh), Rect::new(gx + bw + gap, 9.0, bw, bh), Rect::new(gx + 2.0 * (bw + gap), 9.0, bw, bh)] }
        // traffic lights: close · minimise · zoom, left to right
        CaptionStyle::Traffic => { let s = 14.0; let gap = 8.0; [Rect::new(14.0 + s + gap, 16.0, s, s), Rect::new(14.0 + 2.0 * (s + gap), 16.0, s, s), Rect::new(14.0, 16.0, s, s)] }
    }
}
/// Does this style keep its buttons in the top-right corner (so apps' reserved area applies)?
pub fn caption_on_right(style: CaptionStyle) -> bool { style != CaptionStyle::Traffic }

// ═════════════════════════════════════════ workspaces ═════════════════════════════════════════

/// Next workspace index when moving `dir` (±1) from `cur` among `count`; wraps if asked.
pub fn step_ws(cur: usize, count: usize, dir: i32, wrap: bool) -> usize {
    if count <= 1 { return 0; }
    let n = cur as i32 + dir;
    if n < 0 { if wrap { count - 1 } else { 0 } } else if n as usize >= count { if wrap { 0 } else { count - 1 } } else { n as usize }
}

/// Workspace count for the overview: dynamic mode keeps exactly one empty workspace at the end.
pub fn ws_count(dynamic: bool, fixed: usize, highest_used: Option<usize>, cur: usize, max: usize) -> usize {
    let used = highest_used.map(|h| h + 1).unwrap_or(0);
    let n = if dynamic { used.max(cur + 1) + 1 } else { fixed.max(used).max(cur + 1) };
    n.clamp(1, max)
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: Rect = Rect { x: 8.0, y: 36.0, w: 1424.0, h: 800.0 };
    fn overlap(a: &Rect, b: &Rect) -> f32 { let i = a.intersect(b); i.w * i.h }
    fn inside(r: &Rect, a: &Rect) -> bool { r.x >= a.x - 0.01 && r.y >= a.y - 0.01 && r.right() <= a.right() + 0.01 && r.bottom() <= a.bottom() + 0.01 }

    #[test]
    fn every_tile_mode_stays_inside_without_overlap() {
        for mode in TileMode::ALL.iter().copied().filter(|m| *m != TileMode::Off) {
            for gap in [0.0f32, 8.0, 16.0] {
                for n in 1..=9usize {
                    let v = tile(mode, A, n, gap, 0.55);
                    assert_eq!(v.len(), n, "{:?} n={}", mode, n);
                    for (i, r) in v.iter().enumerate() {
                        assert!(inside(r, &A), "{:?} n={} gap={} #{} {:?}", mode, n, gap, i, r);
                        assert!(r.w > 20.0 && r.h > 20.0);
                        for (j, s) in v.iter().enumerate().skip(i + 1) { assert!(overlap(r, s) < 0.5, "{:?} n={} gap={} overlap {} {}", mode, n, gap, i, j); }
                    }
                }
            }
        }
    }
    #[test]
    fn tiles_without_gap_cover_the_whole_area() {
        for mode in TileMode::ALL.iter().copied().filter(|m| *m != TileMode::Off) {
            for n in 1..=9usize {
                let cov: f32 = tile(mode, A, n, 0.0, 0.5).iter().map(|r| r.w * r.h).sum();
                assert!((cov - A.w * A.h).abs() < A.w * A.h * 0.002, "{:?} n={} cov={}", mode, n, cov);
            }
        }
    }
    #[test]
    fn gaps_are_respected() {
        for mode in TileMode::ALL.iter().copied().filter(|m| *m != TileMode::Off) {
            let v = tile(mode, A, 5, 12.0, 0.5);
            for (i, r) in v.iter().enumerate() { for s in v.iter().skip(i + 1) { assert!(overlap(&r.inset(-5.9), &s.inset(-5.9)) < 0.5, "{:?} gap too small", mode); } }
        }
    }
    #[test]
    fn master_stack_shape() {
        let v = tile(TileMode::MasterStack, A, 3, 8.0, 0.6);
        assert!(v[0].h == A.h && v[0].w > v[1].w);
        assert!((v[1].w - v[2].w).abs() < 0.01 && v[1].y < v[2].y);
        assert_eq!(tile(TileMode::Off, A, 3, 8.0, 0.6).len(), 0);
        assert_eq!(tile(TileMode::Grid, A, 1, 8.0, 0.6)[0], A);
    }
    #[test]
    fn zones_fit_and_do_not_overlap() {
        use Zone::*;
        for z in [Left, Right, Top, Bottom, TopLeft, TopRight, BottomLeft, BottomRight, LeftThird, CenterThird, RightThird, LeftTwoThirds, RightTwoThirds, Center, Max] { assert!(inside(&zone_rect(z, A, 8.0), &A), "{:?}", z); }
        assert!(overlap(&zone_rect(Left, A, 8.0), &zone_rect(Right, A, 8.0)) < 0.5);
        assert!(overlap(&zone_rect(TopLeft, A, 8.0), &zone_rect(BottomRight, A, 8.0)) < 0.5);
        assert!(overlap(&zone_rect(LeftThird, A, 8.0), &zone_rect(RightTwoThirds, A, 8.0)) < 0.5);
        let r = zone_rect(Left, A, 0.0); assert!((r.w - A.w * 0.5).abs() < 0.01);
    }
    #[test]
    fn edge_zone_picks_halves_corners_and_max() {
        let s = Rect::new(0.0, 0.0, 1440.0, 900.0);
        assert_eq!(edge_zone(Pt::new(2.0, 400.0), s, 30.0, 60.0), Some(Zone::Left));
        assert_eq!(edge_zone(Pt::new(1439.0, 400.0), s, 30.0, 60.0), Some(Zone::Right));
        assert_eq!(edge_zone(Pt::new(700.0, 3.0), s, 30.0, 60.0), Some(Zone::Max));
        assert_eq!(edge_zone(Pt::new(2.0, 40.0), s, 30.0, 60.0), Some(Zone::TopLeft));
        assert_eq!(edge_zone(Pt::new(1439.0, 20.0), s, 30.0, 60.0), Some(Zone::TopRight));
        assert_eq!(edge_zone(Pt::new(2.0, 898.0), s, 30.0, 60.0), Some(Zone::BottomLeft));
        assert_eq!(edge_zone(Pt::new(1439.0, 897.0), s, 30.0, 60.0), Some(Zone::BottomRight));
        assert_eq!(edge_zone(Pt::new(700.0, 450.0), s, 30.0, 60.0), None);
        assert_eq!(edge_zone(Pt::new(700.0, 898.0), s, 30.0, 60.0), None);
        // no bar (top = 0)
        assert_eq!(edge_zone(Pt::new(700.0, 4.0), s, 0.0, 60.0), Some(Zone::Max));
    }
    #[test]
    fn snap_layouts_tile_the_area() {
        for (i, l) in SNAP_LAYOUTS.iter().enumerate() {
            let v = layout_rects(i, A, 0.0);
            assert_eq!(v.len(), l.zones.len());
            let cov: f32 = v.iter().map(|r| r.w * r.h).sum();
            assert!((cov - A.w * A.h).abs() < A.w * A.h * 0.01, "layout {} covers {}", i, cov);
            let g = layout_rects(i, A, 10.0);
            for (a, r) in g.iter().enumerate() { assert!(inside(r, &A)); for s in g.iter().skip(a + 1) { assert!(overlap(r, s) < 0.5); } }
        }
    }
    #[test]
    fn flyout_stays_on_screen() {
        let s = Rect::new(0.0, 0.0, 1440.0, 900.0);
        for ax in [10.0f32, 700.0, 1430.0] {
            let (p, cells) = flyout(Rect::new(ax, 6.0, 40.0, 30.0), s);
            assert!(p.x >= 0.0 && p.right() <= s.right() && p.bottom() <= s.bottom() && p.y > 30.0);
            assert_eq!(cells.len(), SNAP_LAYOUTS.len());
            for c in cells.iter() { assert!(inside(c, &p)); }
        }
    }
    #[test]
    fn caption_buttons_fit_the_reserved_corner() {
        for st in CaptionStyle::ALL {
            let r = caption_rects(st, 700.0);
            for (i, a) in r.iter().enumerate() { assert!(a.x >= 0.0 && a.right() <= 700.0 + 0.01 && a.y >= 0.0, "{:?}", st); for b in r.iter().skip(i + 1) { assert!(overlap(a, b) < 0.01, "{:?} overlap", st); } }
            if caption_on_right(st) { for a in r.iter() { assert!(a.x >= 700.0 - crate::app::CAPTION_RESERVE, "{:?} outside reserve", st); } }
        }
    }
    #[test]
    fn workspace_stepping_and_counts() {
        assert_eq!(step_ws(0, 4, -1, true), 3); assert_eq!(step_ws(3, 4, 1, true), 0);
        assert_eq!(step_ws(0, 4, -1, false), 0); assert_eq!(step_ws(3, 4, 1, false), 3); assert_eq!(step_ws(1, 1, 1, true), 0);
        // dynamic: windows on ws 0 and 2, standing on 2 → 4 workspaces (one empty at the end)
        assert_eq!(ws_count(true, 1, Some(2), 2, 8), 4);
        assert_eq!(ws_count(true, 1, None, 0, 8), 2);
        assert_eq!(ws_count(false, 3, Some(0), 0, 8), 3);
        assert_eq!(ws_count(false, 3, Some(5), 0, 8), 6);
        assert_eq!(ws_count(true, 1, Some(9), 9, 8), 8);
    }
}
