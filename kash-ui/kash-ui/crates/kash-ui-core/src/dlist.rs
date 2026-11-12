//! IPC Display List primitives rendered solely inside trusted `ui-pd` compositor windows.
use alloc::string::String;
use alloc::vec::Vec;
use crate::color::Color;
use crate::geom::Rect;
use crate::text::Weight;
use crate::ui::Ctx;

#[derive(Clone, Debug, PartialEq)]
pub enum DlistOp {
    FillRect { x: f32, y: f32, w: f32, h: f32, rgb: u32 },
    Text { x: f32, y: f32, rgb: u32, text: String },
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AppDisplayList {
    pub badge: u32,
    pub seq: u32,
    pub ops: Vec<DlistOp>,
}

pub fn draw_banner(dl: &AppDisplayList, cx: &mut Ctx, ox: f32, oy: f32, _max_w: f32) {
    for op in &dl.ops {
        match op {
            DlistOp::FillRect { x, y, w, h, rgb } => {
                cx.cv.fill_rrect(
                    Rect::new(ox + *x, oy + *y, *w, *h),
                    6.0,
                    Color::hex(*rgb),
                );
            }
            DlistOp::Text { x, y, rgb, text } => {
                cx.text(ox + *x, oy + *y, text, 11.5, Weight::Mono, Color::hex(*rgb));
            }
        }
    }
}
