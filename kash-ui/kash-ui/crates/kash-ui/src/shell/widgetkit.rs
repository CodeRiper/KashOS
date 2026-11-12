//! The widget set: which widgets the flyout and the desktop cards show, and the small amount of state a few of them keep
//! (to-do list, sticky note, timer, stopwatch, world-clock zones). Drawing lives in `widgets.rs`.
//!
//! Nothing here invents data. Clock, calendar, timer and stopwatch run off the clock/dt the host feeds the shell; security,
//! privacy, sensors, notifications and controls read the live system state; the System widget shows what the UI itself holds
//! plus whatever RAM / CPU / battery numbers the kernel reports through `Desktop::set_host_stats` (and says so when it reports none).
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use crate::icons::Icon;
use crate::shell::style::WidgetStyle;
use crate::ui::FieldState;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WKind { Clock, Calendar, Security, Privacy, Sensors, Notifs, Controls, System, Timer, Stopwatch, World, Todo, Note, Launch, Search }

impl WKind {
    pub const ALL: [WKind; 15] = [WKind::Clock, WKind::Calendar, WKind::Security, WKind::Privacy, WKind::Sensors, WKind::Notifs, WKind::Controls, WKind::System,
        WKind::Timer, WKind::Stopwatch, WKind::World, WKind::Todo, WKind::Note, WKind::Launch, WKind::Search];
    pub fn name(self) -> &'static str {
        match self {
            WKind::Clock => "Clock", WKind::Calendar => "Calendar", WKind::Security => "Security score", WKind::Privacy => "Privacy", WKind::Sensors => "Sensor switches",
            WKind::Notifs => "Notifications", WKind::Controls => "Quick controls", WKind::System => "System", WKind::Timer => "Timer", WKind::Stopwatch => "Stopwatch",
            WKind::World => "World clocks", WKind::Todo => "To-do list", WKind::Note => "Sticky note", WKind::Launch => "Quick launch", WKind::Search => "Web search",
        }
    }
    pub fn blurb(self) -> &'static str {
        match self {
            WKind::Clock => "Digital and analog time", WKind::Calendar => "Month view you can page through", WKind::Security => "Live score from the Security Center",
            WKind::Privacy => "Camera, microphone and access count", WKind::Sensors => "Block camera, mic, location, motion, radios", WKind::Notifs => "Latest notifications",
            WKind::Controls => "Brightness, volume, Wi-Fi, Bluetooth", WKind::System => "UI memory, windows, uptime, kernel stats", WKind::Timer => "Countdown with 1, 5 and 10 minute presets",
            WKind::Stopwatch => "Start, stop, reset", WKind::World => "Time in other places (no daylight-saving zones)", WKind::Todo => "Tasks you tick off; kept across restarts",
            WKind::Note => "Three lines of text; kept across restarts", WKind::Launch => "Browser, Files, Terminal, Notes, Calculator, Settings", WKind::Search => "Search the web or open a URL in the Browser",
        }
    }
    pub fn icon(self) -> Icon {
        match self {
            WKind::Clock => Icon::Clock, WKind::Calendar => Icon::Grid, WKind::Security => Icon::Shield, WKind::Privacy => Icon::Eye, WKind::Sensors => Icon::Camera,
            WKind::Notifs => Icon::Bell, WKind::Controls => Icon::Sliders, WKind::System => Icon::Cpu, WKind::Timer => Icon::Bolt, WKind::Stopwatch => Icon::Clock,
            WKind::World => Icon::Globe, WKind::Todo => Icon::Check, WKind::Note => Icon::Pencil, WKind::Launch => Icon::Apps, WKind::Search => Icon::Search,
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            WKind::Clock => "clock", WKind::Calendar => "calendar", WKind::Security => "security", WKind::Privacy => "privacy", WKind::Sensors => "sensors", WKind::Notifs => "notifs",
            WKind::Controls => "controls", WKind::System => "system", WKind::Timer => "timer", WKind::Stopwatch => "stopwatch", WKind::World => "world", WKind::Todo => "todo",
            WKind::Note => "note", WKind::Launch => "launch", WKind::Search => "search",
        }
    }
    pub fn from_key(k: &str) -> Option<WKind> { WKind::ALL.iter().copied().find(|w| w.key() == k) }
    /// Size in desktop-card units: (columns 1..=2, rows 1..=2).
    pub fn units(self) -> (u8, u8) {
        match self {
            WKind::Security | WKind::Privacy | WKind::Timer | WKind::Stopwatch => (1, 1),
            WKind::Calendar | WKind::Todo => (2, 2),
            _ => (2, 1),
        }
    }
}

/// Time zones without daylight saving, so a fixed offset is always right: (name, minutes from UTC).
pub const ZONES: [(&str, i32); 21] = [
    ("Kolkata", 330), ("Dubai", 240), ("Singapore", 480), ("Tokyo", 540), ("Shanghai", 480), ("Dhaka", 360), ("Karachi", 300), ("Bangkok", 420), ("Jakarta", 420),
    ("Moscow", 180), ("Nairobi", 180), ("Riyadh", 180), ("Lagos", 60), ("UTC", 0), ("Reykjavik", 0), ("São Paulo", -180), ("Bogotá", -300), ("Lima", -300),
    ("Mexico City", -360), ("Phoenix", -420), ("Honolulu", -600),
];

pub const MAX_TODO: usize = 6;
pub const MAX_TEXT: usize = 56;
pub const TIMER_PRESETS: [u32; 3] = [60, 300, 600];

#[derive(Clone, Debug)]
pub struct WidgetSet {
    /// shown in the Windows-style flyout, in order
    pub panel: Vec<WKind>,
    /// shown as HarmonyOS desktop cards, in order
    pub cards: Vec<WKind>,
    /// the flyout is in “customize” mode (remove / reorder badges and the add list)
    pub edit: bool,
    /// which list the Settings pane edits: false = flyout, true = desktop cards
    pub pane_cards: bool,
    /// the widget style the Settings pane last synced its list choice to (not saved)
    pub pane_seen: u8,
    /// months the calendar is paged away from today
    pub cal_off: i32,
    /// the three world-clock rows (indices into `ZONES`)
    pub zones: [u8; 3],
    pub todo: Vec<(String, bool)>,
    pub todo_in: FieldState,
    pub note: [FieldState; 3],
    pub search: FieldState,
    pub timer_len: u32,
    pub timer_left: f32,
    pub timer_run: bool,
    pub timer_done: bool,
    pub sw_acc: f32,
    pub sw_run: bool,
    /// last text handed to the host (see `Desktop::take_widget_state`)
    pub saved: String,
}

impl Default for WidgetSet { fn default() -> WidgetSet { WidgetSet::new() } }

impl WidgetSet {
    pub fn new() -> WidgetSet {
        let mut w = WidgetSet {
            panel: Vec::new(), cards: Vec::new(), edit: false, pane_cards: false, pane_seen: 255, cal_off: 0, zones: [0, 3, 13], todo: Vec::new(), todo_in: FieldState::default(),
            note: [FieldState::default(), FieldState::default(), FieldState::default()], search: FieldState::default(),
            timer_len: 300, timer_left: 300.0, timer_run: false, timer_done: false, sw_acc: 0.0, sw_run: false, saved: String::new(),
        };
        w.reset(false); w.reset(true);
        w
    }
    pub fn defaults(cards: bool) -> Vec<WKind> {
        if cards { alloc::vec![WKind::Clock, WKind::Security, WKind::Privacy, WKind::Notifs] }
        else { alloc::vec![WKind::Calendar, WKind::Security, WKind::Privacy, WKind::Controls, WKind::Notifs] }
    }
    pub fn reset(&mut self, cards: bool) { let d = WidgetSet::defaults(cards); if cards { self.cards = d } else { self.panel = d } }
    pub fn list(&self, cards: bool) -> &Vec<WKind> { if cards { &self.cards } else { &self.panel } }
    pub fn list_mut(&mut self, cards: bool) -> &mut Vec<WKind> { if cards { &mut self.cards } else { &mut self.panel } }
    pub fn has(&self, cards: bool, k: WKind) -> bool { self.list(cards).contains(&k) }
    /// Add the widget at the end, or remove it. Returns true when it is now shown.
    pub fn toggle(&mut self, cards: bool, k: WKind) -> bool {
        let l = self.list_mut(cards);
        if let Some(i) = l.iter().position(|x| *x == k) { l.remove(i); false } else { l.push(k); true }
    }
    /// Swap the widget at `i` with its neighbour (−1 earlier, +1 later).
    pub fn shift(&mut self, cards: bool, i: usize, d: i32) {
        let l = self.list_mut(cards);
        let j = i as i32 + d;
        if j >= 0 && (j as usize) < l.len() && i < l.len() { l.swap(i, j as usize); }
    }
    /// A text field of a widget has the keyboard.
    pub fn typing(&self) -> bool { self.todo_in.focused || self.search.focused || self.note.iter().any(|f| f.focused) }
    pub fn unfocus(&mut self) { self.todo_in.focused = false; self.search.focused = false; for f in self.note.iter_mut() { f.focused = false; } }
    pub fn stopwatch_secs(&self) -> f32 { self.sw_acc }

    /// Advance the timer and stopwatch by `dt` seconds. Returns true on the frame the timer reaches zero.
    pub fn tick(&mut self, dt: f32) -> bool {
        let dt = dt.clamp(0.0, 1.0);
        if self.sw_run { self.sw_acc += dt; }
        if self.timer_run {
            self.timer_left -= dt;
            if self.timer_left <= 0.0 { self.timer_left = 0.0; self.timer_run = false; self.timer_done = true; return true; }
        }
        false
    }
    /// What the running timer / stopwatch currently *shows* (stopwatch tenth, timer whole second). The desktop repaints a live card when this
    /// changes — keying on the wall-clock instead leaves the tenth digit up to 100 ms stale relative to a full redraw.
    pub fn live_sig(&self) -> u64 {
        let sw = if self.sw_run { (self.sw_acc * 10.0) as u64 } else { 0 };
        let tm = if self.timer_run { crate::mathf::ceil(self.timer_left.max(0.0)) as u64 } else { 0 };
        sw ^ (tm << 40)
    }
    /// Does something visible need frames at 10 Hz right now?
    pub fn live(&self, style: WidgetStyle, panel_open: bool) -> bool {
        let running = |l: &Vec<WKind>| (self.sw_run && l.contains(&WKind::Stopwatch)) || (self.timer_run && l.contains(&WKind::Timer));
        match style { WidgetStyle::Panel => panel_open && running(&self.panel), WidgetStyle::Cards => running(&self.cards), WidgetStyle::Off => false }
    }

    // ───────────────────────── persistence ─────────────────────────
    fn clean(s: &str) -> String { s.chars().map(|c| if c == '\t' || c == '\n' || c == '\r' { ' ' } else { c }).collect() }
    pub fn to_text(&self) -> String {
        let mut o = String::new();
        let list = |l: &Vec<WKind>| l.iter().map(|k| k.key()).collect::<Vec<_>>().join(",");
        o.push_str(&format!("panel\t{}\ncards\t{}\n", list(&self.panel), list(&self.cards)));
        o.push_str(&format!("zones\t{},{},{}\ntimer\t{}\n", self.zones[0], self.zones[1], self.zones[2], self.timer_len));
        for (t, d) in self.todo.iter() { o.push_str(&format!("todo\t{}\t{}\n", if *d { 1 } else { 0 }, WidgetSet::clean(t))); }
        for (i, f) in self.note.iter().enumerate() { if !f.text.is_empty() { o.push_str(&format!("note\t{}\t{}\n", i, WidgetSet::clean(&f.text))); } }
        o
    }
    /// Restore what `to_text` wrote. Unknown or damaged lines are skipped.
    pub fn from_text(&mut self, text: &str) {
        let mut todo: Vec<(String, bool)> = Vec::new();
        let mut note: [String; 3] = [String::new(), String::new(), String::new()];
        for line in text.lines() {
            let p: Vec<&str> = line.splitn(3, '\t').collect();
            match p.as_slice() {
                ["panel", v] | ["cards", v] => {
                    let l: Vec<WKind> = v.split(',').filter_map(WKind::from_key).fold(Vec::new(), |mut a, k| { if !a.contains(&k) { a.push(k); } a });
                    if p[0] == "panel" { self.panel = l } else { self.cards = l }
                }
                ["zones", v] => {
                    let z: Vec<u8> = v.split(',').filter_map(|x| x.parse::<u8>().ok()).filter(|x| (*x as usize) < ZONES.len()).collect();
                    if z.len() == 3 { self.zones = [z[0], z[1], z[2]]; }
                }
                ["timer", v] => { if let Ok(n) = v.parse::<u32>() { if (1..=24 * 3600).contains(&n) { self.timer_len = n; self.timer_left = n as f32; self.timer_run = false; self.timer_done = false; } } }
                ["todo", d, t] => { if todo.len() < MAX_TODO && !t.is_empty() { todo.push((t.chars().take(MAX_TEXT).collect(), *d == "1")); } }
                ["note", i, t] => { if let Ok(i) = i.parse::<usize>() { if i < 3 { note[i] = t.chars().take(MAX_TEXT).collect(); } } }
                _ => {}
            }
        }
        self.todo = todo;
        for (i, n) in note.into_iter().enumerate() { self.note[i].caret = n.chars().count(); self.note[i].text = n; self.note[i].focused = false; }
        self.saved = self.to_text();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn toggle_and_shift() {
        let mut w = WidgetSet::new();
        assert!(w.has(false, WKind::Calendar) && !w.has(false, WKind::Timer));
        assert!(w.toggle(false, WKind::Timer)); assert_eq!(*w.panel.last().unwrap(), WKind::Timer);
        assert!(!w.toggle(false, WKind::Timer) && !w.has(false, WKind::Timer));
        let (a, b) = (w.panel[0], w.panel[1]); w.shift(false, 0, 1); assert_eq!((w.panel[0], w.panel[1]), (b, a));
        w.shift(false, 0, -1); // off the start: nothing happens
        assert_eq!((w.panel[0], w.panel[1]), (b, a));
    }
    #[test] fn timer_and_stopwatch_count_dt() {
        let mut w = WidgetSet::new();
        w.sw_run = true; for _ in 0..30 { w.tick(0.1); } assert!((w.sw_acc - 3.0).abs() < 1e-3);
        w.timer_len = 2; w.timer_left = 2.0; w.timer_run = true;
        let mut fired = 0; for _ in 0..30 { if w.tick(0.1) { fired += 1; } }
        assert_eq!(fired, 1); assert!(w.timer_done && !w.timer_run && w.timer_left == 0.0);
    }
    #[test] fn live_sig_changes_exactly_when_the_shown_digit_does() {
        let mut w = WidgetSet::new();
        assert_eq!(w.live_sig(), 0, "nothing running → constant");
        w.sw_run = true; let s0 = w.live_sig();
        w.tick(0.04); assert_eq!(w.live_sig(), s0, "same tenth");
        w.tick(0.07); assert_ne!(w.live_sig(), s0, "crossed a tenth");
        w.sw_run = false; w.timer_len = 5; w.timer_left = 5.0; w.timer_run = true; let t0 = w.live_sig();
        w.tick(0.5); assert_eq!(w.live_sig(), t0, "4.5 still shows 5");
        w.tick(0.6); assert_ne!(w.live_sig(), t0, "3.9 shows 4");
    }
    #[test] fn state_round_trips_and_survives_garbage() {
        let mut w = WidgetSet::new();
        w.toggle(true, WKind::Todo); w.zones = [1, 2, 3]; w.timer_len = 600;
        w.todo.push((String::from("buy milk"), false)); w.todo.push((String::from("tab\tin text"), true));
        w.note[1].text = String::from("hello");
        let t = w.to_text();
        let mut v = WidgetSet::new(); v.from_text(&t);
        assert_eq!(v.cards, w.cards); assert_eq!(v.zones, [1, 2, 3]); assert_eq!(v.timer_len, 600);
        assert_eq!(v.todo.len(), 2); assert_eq!(v.todo[1], (String::from("tab in text"), true)); assert_eq!(v.note[1].text, "hello");
        assert_eq!(v.to_text(), v.saved);
        let mut g = WidgetSet::new(); g.from_text("panel\tnope,clock,clock\nzones\t99,1,2\ntodo\tx\ntimer\t0\n\u{0}\u{1}\nnote\t7\tx");
        assert_eq!(g.panel, alloc::vec![WKind::Clock]); assert_eq!(g.zones, [0, 3, 13]); assert!(g.todo.is_empty());
    }
    #[test] fn every_kind_round_trips_its_key() { for k in WKind::ALL { assert_eq!(WKind::from_key(k.key()), Some(k)); } }
}
