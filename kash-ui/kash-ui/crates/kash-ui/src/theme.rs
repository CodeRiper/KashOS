//! Design tokens: light/dark (smoothly blended), accent colours, Liquid-Glass presets.
use crate::color::*;
use crate::glass::GlassStyle;
use crate::mathf::*;

pub const ACCENTS: [(&str, Color, Color); 9] = [
    ("Blue", Color::rgb(0, 122, 255), Color::rgb(10, 132, 255)),
    ("Purple", Color::rgb(175, 82, 222), Color::rgb(191, 90, 242)),
    ("Pink", Color::rgb(255, 45, 85), Color::rgb(255, 55, 95)),
    ("Red", Color::rgb(255, 59, 48), Color::rgb(255, 69, 58)),
    ("Orange", Color::rgb(255, 149, 0), Color::rgb(255, 159, 10)),
    ("Yellow", Color::rgb(255, 204, 0), Color::rgb(255, 214, 10)),
    ("Green", Color::rgb(40, 205, 65), Color::rgb(48, 209, 88)),
    ("Teal", Color::rgb(48, 176, 199), Color::rgb(64, 200, 224)),
    ("Graphite", Color::rgb(142, 142, 147), Color::rgb(152, 152, 157)),
];

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum GlassKind { Dock, MenuBar, Sidebar, Toolbar, Popover, Control, Tooltip, /// Fully see-through glass: no white rim, barely any tint (dock, Spotlight).
    Clear }

#[derive(Clone, Copy, Debug)]
pub struct Theme {
    /// 0 = light, 1 = dark (animated for a smooth cross-fade).
    pub dark_t: f32,
    pub accent_light: Color,
    pub accent_dark: Color,
    /// Liquid Glass: 0 = fully tinted … 1 = fully clear (Golden Gate slider).
    pub clarity: f32,
    /// glass tuning (0..1, 0.5 = the stock look): blur radius, edge refraction, specular highlight
    pub blur_k: f32,
    pub refr_k: f32,
    pub shine_k: f32,
    /// per-surface transparency (0..1, 0.5 = stock, 0 = nearly invisible, 1 = frosted): menu bar, windows (sidebars/toolbars),
    /// menus & popovers, controls, widgets/overview (`GlassKind::Clear`)
    pub surf_k: [f32; 5],
    pub reduce_transparency: bool,
}

impl Theme {
    pub fn new() -> Theme {
        Theme { dark_t: 0.0, accent_light: ACCENTS[0].1, accent_dark: ACCENTS[0].2, clarity: 0.55, blur_k: 0.5, refr_k: 0.5, shine_k: 0.5, surf_k: [0.5; 5], reduce_transparency: false }
    }
    #[inline] pub fn is_dark(&self) -> bool { self.dark_t > 0.5 }
    #[inline] pub fn pick(&self, l: Color, d: Color) -> Color { l.mix(d, self.dark_t) }
    pub fn accent(&self) -> Color { self.accent_light.mix(self.accent_dark, self.dark_t) }

    pub fn label(&self) -> Color { self.pick(Color::rgba(0, 0, 0, 224), Color::rgba(255, 255, 255, 235)) }
    pub fn label2(&self) -> Color { self.pick(Color::rgba(60, 60, 67, 153), Color::rgba(235, 235, 245, 150)) }
    pub fn label3(&self) -> Color { self.pick(Color::rgba(60, 60, 67, 90), Color::rgba(235, 235, 245, 85)) }
    pub fn label4(&self) -> Color { self.pick(Color::rgba(60, 60, 67, 48), Color::rgba(235, 235, 245, 40)) }
    pub fn separator(&self) -> Color { self.pick(Color::rgba(0, 0, 0, 26), Color::rgba(255, 255, 255, 28)) }
    pub fn content_bg(&self) -> Color { self.pick(Color::rgb(255, 255, 255), Color::rgb(30, 30, 33)) }
    pub fn window_bg(&self) -> Color { self.pick(Color::rgb(243, 243, 247), Color::rgb(36, 36, 40)) }
    pub fn group_bg(&self) -> Color { self.pick(Color::rgb(255, 255, 255), Color::rgb(48, 48, 53)) }
    pub fn control_fill(&self) -> Color { self.pick(Color::rgba(0, 0, 0, 14), Color::rgba(255, 255, 255, 30)) }
    pub fn control_fill_hi(&self) -> Color { self.pick(Color::rgba(0, 0, 0, 28), Color::rgba(255, 255, 255, 52)) }
    pub fn hover_fill(&self) -> Color { self.pick(Color::rgba(0, 0, 0, 12), Color::rgba(255, 255, 255, 20)) }
    pub fn on_accent(&self) -> Color { Color::WHITE }
    pub fn field_bg(&self) -> Color { self.pick(Color::rgba(0, 0, 0, 10), Color::rgba(255, 255, 255, 22)) }
    pub fn shadow(&self, a: f32) -> Color { Color::rgba(0, 0, 0, (a * (1.0 + 0.6 * self.dark_t) * 255.0).min(255.0) as u8) }

    /// Liquid Glass preset, driven by the clarity slider.
    /// Which of the five transparency sliders governs a surface.
    pub fn surface_of(kind: GlassKind) -> usize {
        match kind { GlassKind::MenuBar => 0, GlassKind::Sidebar | GlassKind::Toolbar => 1, GlassKind::Popover | GlassKind::Tooltip => 2, GlassKind::Control => 3, GlassKind::Dock | GlassKind::Clear => 4 }
    }
    /// Tint-alpha and blur multipliers for a transparency slider value (0.5 = 1.0 × 1.0).
    pub fn transparency_factors(k: f32) -> (f32, f32) {
        let k = saturate(k);
        (if k < 0.5 { 0.1 + 1.8 * k } else { 1.0 + (k - 0.5) * 2.8 }, 0.55 + 0.9 * k)
    }
    /// Glass for a surface, with the user's per-surface transparency applied.
    pub fn glass(&self, kind: GlassKind, radius: f32) -> GlassStyle {
        let mut g = self.glass_raw(kind, radius);
        if !self.reduce_transparency {
            let (ta, bl) = Theme::transparency_factors(self.surf_k[Theme::surface_of(kind)]);
            if (ta - 1.0).abs() > 0.001 || (bl - 1.0).abs() > 0.001 { g.tint.a = ((g.tint.a as f32) * ta).min(255.0) as u8; g.blur = (g.blur * bl).min(40.0); }
        }
        g
    }
    /// Glass without the per-surface transparency sliders (the Dock applies its own).
    pub fn glass_raw(&self, kind: GlassKind, radius: f32) -> GlassStyle {
        let c = if self.reduce_transparency { 0.0 } else { self.clarity };
        let dk = self.dark_t;
        let mut g = GlassStyle::new(radius);
        g.dark = self.is_dark();
        let tint = Color::rgb(250, 250, 253).mix(Color::rgb(24, 25, 30), dk);
        let (ta_clear, ta_tint, blur_clear, blur_tint) = match kind {
            GlassKind::Dock => (0.10, 0.52, 9.0, 18.0),
            GlassKind::MenuBar => (0.06, 0.45, 12.0, 20.0),
            GlassKind::Sidebar => (0.30, 0.78, 14.0, 24.0),
            GlassKind::Toolbar => (0.14, 0.62, 10.0, 18.0),
            GlassKind::Popover => (0.34, 0.80, 16.0, 26.0),
            GlassKind::Control => (0.14, 0.50, 6.0, 12.0),
            GlassKind::Tooltip => (0.30, 0.72, 10.0, 16.0),
            GlassKind::Clear => (0.12, 0.34, 11.0, 18.0),
        };
        let ta = lerp(ta_tint, ta_clear, c);
        let ta = if self.is_dark() { ta * 0.9 } else { ta };
        g.tint = Color { a: (saturate(ta) * 255.0) as u8, ..tint };
        g.blur = lerp(blur_tint, blur_clear, c);
        g.saturation = lerp(1.15, 1.75, c);
        g.refraction = lerp(0.35, 1.0, c);
        g.spec = lerp(0.55, 1.0, c);
        g.bezel = match kind {
            GlassKind::Dock => 14.0, GlassKind::MenuBar => 8.0, GlassKind::Sidebar => 10.0,
            GlassKind::Toolbar => 9.0, GlassKind::Popover => 12.0, GlassKind::Control => 8.0, GlassKind::Tooltip => 8.0, GlassKind::Clear => 10.0,
        };
        if kind == GlassKind::Clear { g.spec = 0.0; g.saturation = lerp(1.1, 1.35, c); }
        // user tuning (Settings → Appearance → Liquid Glass): 0.5 leaves the stock look untouched
        g.blur = (g.blur * (0.25 + 1.5 * saturate(self.blur_k))).min(40.0);
        g.refraction *= 2.0 * saturate(self.refr_k);
        g.spec = (g.spec * 2.0 * saturate(self.shine_k)).min(1.4);
        if self.reduce_transparency { g.refraction = 0.0; g.bezel = 0.0; g.blur = 24.0; g.tint.a = 235; }
        g
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transparency_slider_is_stock_in_the_middle_and_monotonic() {
        let (a, b) = Theme::transparency_factors(0.5);
        assert!((a - 1.0).abs() < 1e-6 && (b - 1.0).abs() < 1e-6);
        let mut last = (0.0f32, 0.0f32);
        for i in 0..=20 { let f = Theme::transparency_factors(i as f32 / 20.0); assert!(f.0 >= last.0 && f.1 >= last.1); last = f; }
        assert!(Theme::transparency_factors(0.0).0 < 0.2 && Theme::transparency_factors(1.0).0 > 2.0);
    }

    #[test]
    fn each_surface_slider_moves_only_its_own_glass() {
        let stock = Theme::new();
        let mut t = Theme::new(); t.surf_k[2] = 0.0; // menus & popovers → clear
        assert!(t.glass(GlassKind::Popover, 10.0).tint.a < stock.glass(GlassKind::Popover, 10.0).tint.a);
        assert_eq!(t.glass(GlassKind::MenuBar, 0.0).tint.a, stock.glass(GlassKind::MenuBar, 0.0).tint.a);
        assert_eq!(t.glass(GlassKind::Sidebar, 0.0).tint.a, stock.glass(GlassKind::Sidebar, 0.0).tint.a);
        // the raw style ignores the sliders (the Dock applies its own)
        assert_eq!(t.glass_raw(GlassKind::Popover, 10.0).tint.a, stock.glass_raw(GlassKind::Popover, 10.0).tint.a);
        // Reduce transparency wins over every slider
        let mut r = Theme::new(); r.reduce_transparency = true; r.surf_k = [0.0; 5];
        assert_eq!(r.glass(GlassKind::Popover, 10.0).tint.a, 235);
    }
}
