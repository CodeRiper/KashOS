//! Settings → Widgets: choose how widgets are shown (off, Windows-style flyout, HarmonyOS desktop cards) and which ones each shows.
use alloc::format;
use alloc::string::String;
use crate::geom::*;
use crate::shell::style::*;
use crate::shell::widgetkit::*;
use crate::shell::widgets::cards_that_fit;
use crate::text::*;
use crate::ui::*;
use crate::apps::settings::Settings;

impl Settings {
    pub(crate) fn pane_widgets(&mut self, cx: &mut Ctx, f: &mut Form) {
        cx.heading(f, "Widgets");
        let mut s = cx.sys.shell.clone();
        let mut g = cx.group_begin(f, 1, 52.0);
        {
            let r = cx.group_row(&mut g);
            let lc = cx.th.label();
            cx.text(r.x + 14.0, r.cy() + 4.7, "Show widgets as", 13.5, Weight::Regular, lc);
            let w = (f.w - 28.0 - 150.0).clamp(190.0, 300.0);
            let mut cur = s.widgets as usize;
            if cx.segmented("wp_style", Rect::new(r.right() - 14.0 - w, r.cy() - 14.0, w, 28.0), &["Off", "Flyout", "Cards"], &mut cur) { s.widgets = WidgetStyle::ALL[cur.min(2)]; s.preset = 3; cx.sys.shell = s.clone(); }
        }
        cx.caption(f, "Flyout: Windows 11 style panel (taskbar button or Ctrl Alt W). Cards: HarmonyOS style cards on the desktop. Both can be customized separately below.");

        let mut ws = core::mem::take(&mut cx.sys.wid);
        // follow the active style until the person picks a list themselves
        if ws.pane_seen != cx.sys.shell.widgets as u8 { ws.pane_seen = cx.sys.shell.widgets as u8; if cx.sys.shell.widgets != WidgetStyle::Off { ws.pane_cards = cx.sys.shell.widgets == WidgetStyle::Cards; } }
        let cards = ws.pane_cards;
        cx.heading(f, "Edit the list for");
        let mut g = cx.group_begin(f, 1, 52.0);
        {
            let r = cx.group_row(&mut g);
            let lc = cx.th.label();
            cx.text(r.x + 14.0, r.cy() + 4.7, "Layout", 13.5, Weight::Regular, lc);
            let w = (f.w - 28.0 - 150.0).clamp(190.0, 300.0);
            let mut cur = cards as usize;
            if cx.segmented("wp_which", Rect::new(r.right() - 14.0 - w, r.cy() - 14.0, w, 28.0), &["Flyout", "Desktop cards"], &mut cur) { ws.pane_cards = cur == 1; }
        }
        f.y += 0.0;
        let cards = ws.pane_cards;
        cx.heading(f, if cards { "Shown on the desktop" } else { "Shown in the flyout" });
        let mut g = cx.group_begin(f, WKind::ALL.len(), 52.0);
        for k in WKind::ALL {
            let mut on = ws.has(cards, k);
            let sub = if cards { let (c, r) = k.units(); format!("{} · {}×{}", k.blurb(), c, r) } else { String::from(k.blurb()) };
            if cx.row_toggle(&mut g, &format!("wp_{}", k.key()), k.name(), &sub, &mut on) { ws.toggle(cards, k); }
        }
        if cards {
            let screen = Rect::new(0.0, 0.0, cx.sys.screen.w, cx.sys.screen.h);
            let list = ws.cards.clone();
            let fit = cards_that_fit(&list, screen);
            if fit < list.len() { cx.caption(f, &format!("Only {} of {} cards fit on this screen — the rest stay hidden until you turn something off. Cards fill row by row from the top-left; a wider screen shows a second column.", fit, list.len())); }
            else { cx.caption(f, &format!("All {} cards fit on this screen. Cards fill row by row from the top-left; sizes are shown after each name (columns × rows).", list.len())); }
        } else {
            cx.caption(f, "In the flyout, tap Customize to remove widgets, move them left or right, or add more from a list.");
        }

        let y = f.y;
        if cx.button("wp_reset", Rect::new(f.x, y, 150.0, 30.0), "Reset this list", false) { ws.reset(cards); }
        if cx.button("wp_none", Rect::new(f.x + 160.0, y, 150.0, 30.0), "Remove all", false) { ws.list_mut(cards).clear(); }
        f.y += 44.0;
        let y = f.y;
        if cx.button("wp_clear", Rect::new(f.x, y, 200.0, 30.0), "Clear to-do list and note", false) { ws.todo.clear(); for n in ws.note.iter_mut() { n.text.clear(); n.caret = 0; } }
        f.y += 44.0;
        cx.caption(f, "Real data only: the clock, calendar, security score, sensor switches and notifications come from the system itself, and the System widget says “not reported” when the kernel has not supplied RAM, CPU or battery numbers. There is no weather, news or stock widget because nothing here could know those. Timer and stopwatch count the time the shell is given; to-do and note are saved with the widget layout.");
        cx.sys.wid = ws;
    }
}
