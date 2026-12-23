//! The part of the Usage tab above its list: a tile per period, and a graph of
//! the chosen one. The numbers are read when a round of counting ends or a
//! choice changes, never per frame.

use std::ops::Range;

use eframe::egui::{
    self, pos2, vec2, Align2, Color32, CornerRadius, FontId, Id, Painter, Pos2, Rangef, Rect, Response, Sense, Shape,
    Stroke, StrokeKind, Ui, WidgetInfo, WidgetType,
};

use crate::i18n::t;
use crate::model::Settings;
use crate::nettrace::Bytes;
use crate::usage::{self, Pick, Span, Usage, GB};

use super::list::single_line;
use super::shell;
use super::theme;
use super::view::format_bytes;

const MARGIN: f32 = 12.0;
const GAP: f32 = 8.0;
/// Height left for the list before the graph gives way in a small window.
const LIST_ROOM: f32 = 124.0;
const CHART_MIN: f32 = 72.0;
const CHART_MAX: f32 = 190.0;

/// One line of the list. An empty path is the traffic of no known program.
pub struct Program {
    pub path: String,
    pub bytes: Bytes,
}

impl Program {
    pub fn name(&self, filenames_only: bool) -> &str {
        if self.path.is_empty() {
            t("Other traffic")
        } else if filenames_only {
            self.path.rsplit('\\').next().unwrap_or(&self.path)
        } else {
            &self.path
        }
    }
}

/// What the tab shows, worked out by `Panel::refresh`.
#[derive(Default)]
struct Shown {
    on: bool,
    tiles: [Bytes; 3],
    limit_gb: u64,
    title: String,
    /// There is usage from before this period.
    earlier: bool,
    bars: Vec<Bytes>,
    /// Under the graph, and in its tooltips.
    labels: Vec<String>,
    names: Vec<String>,
    speed: Bytes,
    /// In place of an empty graph.
    empty: String,
    note: String,
    error: bool,
}

pub struct Panel {
    span: Span,
    /// Periods before the current one.
    back: i64,
    /// Path of the program in the graph, which is everything when None.
    pick: Option<String>,
    pub programs: Vec<Program>,
    shown: Shown,
}

impl Default for Panel {
    fn default() -> Self {
        Self { span: Span::Day, back: 0, pick: None, programs: Vec::new(), shown: Shown::default() }
    }
}

impl Panel {
    pub fn refresh(&mut self, usage: &Usage, settings: &Settings, admin: bool) {
        let today = usage::today();
        let month_start = settings.usage_month_start;
        let days = self.span.days(today, self.back, month_start);
        let mut shown = Shown { on: settings.usage, limit_gb: settings.usage_limit_gb, ..Default::default() };
        usage.read(|now| {
            let history = now.history;
            let sum = history.sum(&days);
            shown.tiles = Span::ALL.map(|span| history.total(&span.days(today, 0, month_start)));
            shown.earlier = days.start > history.since;
            shown.speed = now.speed;
            self.programs = history
                .programs(&sum)
                .into_iter()
                .filter(|(_, _, bytes)| bytes.total() > 0)
                .map(|(_, path, bytes)| Program { path: path.to_string(), bytes })
                .collect();
            // Only the remainder: nothing was told apart, so there is no list to show.
            if self.programs.iter().all(|p| p.path.is_empty()) {
                self.programs.clear();
            }
            let pick = self.pick.as_ref().and_then(|path| history.find(path));
            if pick.is_none() {
                self.pick = None;
            }
            shown.bars = history.bars(&days, pick.unwrap_or(Pick::All));
            shown.empty = if self.span == Span::Day && history.is_daily(days.start) {
                format!("Usage by the hour is kept for {} days.", usage::HOURLY_DAYS)
            } else {
                "Nothing counted in this period.".into()
            };
            shown.title = self.title(&days, sum.total, settings.show_filenames_only);
            shown.note = note(history.since, sum.lan, admin, settings.usage);
            if let Some(err) = now.error {
                shown.note = format!("Usage cannot be saved: {err}");
                shown.error = true;
            }
        });
        for at in 0..shown.bars.len() as i64 {
            let (label, name) = match self.span {
                Span::Day => (shell::hour(at), format!("{} \u{2013} {}", shell::hour(at), shell::hour((at + 1) % 24))),
                Span::Week => (shell::weekday(days.start + at), shell::month_day(days.start + at)),
                Span::Month => (usage::civil(days.start + at).2.to_string(), shell::month_day(days.start + at)),
            };
            shown.labels.push(label);
            shown.names.push(name);
        }
        self.shown = shown;
    }

    /// "Last week, December 14 – December 20", and the traffic of what is
    /// picked when no tile says it.
    fn title(&self, days: &Range<i64>, total: Bytes, filenames_only: bool) -> String {
        let period = match (self.span, self.back) {
            (Span::Day, 0) => t("Today"),
            (Span::Day, 1) => t("Yesterday"),
            (Span::Week, 0) => t("This week"),
            (Span::Week, 1) => t("Last week"),
            (Span::Month, 0) => t("This month"),
            (Span::Month, 1) => t("Last month"),
            _ => "",
        };
        let mut title = shell::month_day(days.start);
        if self.span != Span::Day {
            title.push_str(&format!(" \u{2013} {}", shell::month_day(days.end - 1)));
        }
        if usage::civil(days.start).0 != usage::civil(usage::today()).0 {
            title.push_str(&format!(" {}", usage::civil(days.end - 1).0));
        }
        if !period.is_empty() {
            title = format!("{period}, {title}");
        }
        match &self.pick {
            Some(path) => {
                let found = self.programs.iter().find(|p| p.path.eq_ignore_ascii_case(path));
                let missing = Program { path: path.clone(), bytes: Bytes::default() };
                let program = found.unwrap_or(&missing);
                format!("{title} \u{b7} {}: {}", program.name(filenames_only), format_bytes(program.bytes.total()))
            }
            None if self.back > 0 => format!("{title}: {}", format_bytes(total.total())),
            None => title,
        }
    }

    /// The list row of the picked program.
    pub fn picked_row(&self) -> Option<usize> {
        let pick = self.pick.as_ref()?;
        self.programs.iter().position(|p| p.path.eq_ignore_ascii_case(pick))
    }

    /// Show one program in the graph, or everything again with None.
    pub fn pick_row(&mut self, row: Option<usize>) {
        self.pick = row.and_then(|row| self.programs.get(row)).map(|p| p.path.clone());
    }

    /// Draw the panel. True when a choice was made and the numbers need reading again.
    pub fn show(&mut self, ui: &mut Ui, accent: Color32) -> bool {
        let line = |size: f32| ui.fonts(|f| f.row_height(&theme::body(size)));
        let (small, display, caption) = (line(theme::SMALL), line(theme::DISPLAY), line(theme::CAPTION));
        let full = ui.available_size();
        let tiles_height = 7.0 + small + display + small + 9.0;
        let bar_height = small + 16.0;
        let note_height = caption + 9.0;
        let fixed = MARGIN + tiles_height + bar_height + note_height;
        let room = full.y - fixed - LIST_ROOM;
        let chart_height = if room < CHART_MIN { 0.0 } else { room.min(CHART_MAX.max(full.y * 0.3)) };

        let spacing = std::mem::replace(&mut ui.spacing_mut().item_spacing.y, 0.0);
        let (area, _) = ui.allocate_exact_size(vec2(full.x, fixed + chart_height), Sense::hover());
        ui.spacing_mut().item_spacing.y = spacing;
        let area = area.shrink2(vec2(MARGIN, 0.0));
        let row = |top: f32, height: f32| Rect::from_min_size(pos2(area.left(), top), vec2(area.width(), height));
        let tiles = row(area.top() + MARGIN, tiles_height);
        let bar = row(tiles.bottom(), bar_height);
        let chart = row(bar.bottom(), chart_height);
        let note = row(chart.bottom(), note_height);

        let mut changed = false;
        let width = (tiles.width() - GAP * 2.0) / 3.0;
        for (index, span) in Span::ALL.into_iter().enumerate() {
            let left = tiles.left() + (width + GAP) * index as f32;
            let rect = Rect::from_min_size(pos2(left, tiles.top()), vec2(width, tiles_height));
            if self.tile(ui, rect, index, span, accent).clicked() {
                (self.span, self.back) = (span, 0);
                changed = true;
            }
        }
        changed |= self.bar(ui, bar);
        if chart_height > 0.0 {
            self.chart(ui, chart);
        }
        let color = if self.shown.error { theme::danger() } else { theme::text_muted() };
        let galley = single_line(ui.painter(), &self.shown.note, theme::body(theme::CAPTION), color, note.width());
        let cut = galley.elided;
        ui.painter().galley(pos2(note.left(), note.top() + 2.0), galley, color);
        if cut {
            ui.interact(note, Id::new("usage_note"), Sense::hover()).on_hover_text(&self.shown.note);
        }
        changed
    }

    fn tile(&self, ui: &Ui, rect: Rect, index: usize, span: Span, accent: Color32) -> Response {
        let bytes = self.shown.tiles[index];
        let mut label = match span {
            Span::Day => t("Today"),
            Span::Week => t("This week"),
            Span::Month => t("This month"),
        }
        .to_string();
        let limit = (span == Span::Month && self.shown.limit_gb > 0)
            .then(|| bytes.total() as f32 / (self.shown.limit_gb as f32 * GB as f32));
        if let Some(part) = limit {
            label.push_str(&format!(" \u{b7} {}% of {} GB", (part * 100.0).floor(), self.shown.limit_gb));
        }
        let (total, down, up) = (format_bytes(bytes.total()), format_bytes(bytes.down), format_bytes(bytes.up));
        let selected = self.span == span;
        let response = ui.interact(rect, Id::new(("usage_tile", index)), Sense::click());
        response.widget_info(|| {
            let text = format!("{label}: {total}, {} {down}, {} {up}", t("Download"), t("Upload"));
            WidgetInfo::selected(WidgetType::SelectableLabel, true, selected, text)
        });

        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 6.0, theme::chrome());
        if response.hovered() {
            painter.rect_filled(rect, 6.0, theme::hover());
        }
        let edge = if selected { Stroke::new(2.0_f32, theme::accent_ink(accent)) } else { Stroke::new(1.0_f32, theme::border()) };
        painter.rect_stroke(rect, 6.0, edge, StrokeKind::Inside);
        let inner = rect.shrink2(vec2(MARGIN, 0.0));
        let mut y = rect.top() + 7.0;
        let texts = [
            (&label, theme::body(theme::SMALL), theme::text_muted()),
            (&total, theme::semibold(theme::DISPLAY), theme::text()),
        ];
        for (text, font, color) in texts {
            let galley = single_line(&painter, text, font, color, inner.width());
            let height = galley.size().y;
            painter.galley(pos2(inner.left(), y), galley, color);
            y += height;
        }
        let (down_color, up_color) = colors();
        let mut x = inner.left();
        for (text, color) in [(down, down_color), (up, up_color)] {
            x += key(&painter, pos2(x, y), color, &text, inner.right() - x) + 12.0;
        }
        if let Some(part) = limit {
            // Along the bottom edge, so the text lines up with the other tiles.
            let track = Rect::from_x_y_ranges(inner.x_range(), rect.bottom() - 6.0..=rect.bottom() - 3.0);
            painter.rect_filled(track, 1.5, theme::border());
            let color = if part >= 1.0 { theme::danger() } else { theme::text() };
            let filled = Rect::from_min_size(track.min, vec2(track.width() * part.clamp(0.0, 1.0), track.height()));
            painter.rect_filled(filled, 1.5, color);
        }
        response
    }

    /// Steps to earlier and later periods, the period's name, and the legend.
    fn bar(&mut self, ui: &Ui, rect: Rect) -> bool {
        let mut changed = false;
        let size = vec2(26.0, 24.0);
        let center = rect.center().y;
        for (index, step) in [1, -1].into_iter().enumerate() {
            let button = Rect::from_min_size(pos2(rect.left() + 28.0 * index as f32, center - size.y / 2.0), size);
            let enabled = if step > 0 { self.shown.earlier } else { self.back > 0 };
            if step_button(ui, button, step > 0, enabled) {
                self.back += step;
                changed = true;
            }
        }

        let painter = ui.painter();
        let (down_color, up_color) = colors();
        let names = [(t("Download"), self.shown.speed.down, down_color), (t("Upload"), self.shown.speed.up, up_color)];
        let left = rect.left() + 28.0 * 2.0 + 6.0;
        let font = theme::body(theme::SMALL);
        let measure = |text: &str| painter.layout_no_wrap(text.into(), font.clone(), Color32::WHITE).size().x;
        // The current speeds go first when there is no room for both.
        let title_width = painter.layout_no_wrap(self.shown.title.clone(), theme::semibold(theme::BODY), Color32::WHITE).size().x;
        let mut legend: Vec<(String, Color32)> = Vec::new();
        for with_speed in [true, false] {
            legend = names
                .iter()
                .map(|(name, speed, color)| match with_speed && self.shown.on {
                    true => (format!("{name} {}/s", format_bytes(*speed)), *color),
                    false => (name.to_string(), *color),
                })
                .collect();
            let width: f32 = legend.iter().map(|(text, _)| measure(text) + KEY + 14.0).sum();
            if left + title_width + 16.0 + width <= rect.right() {
                break;
            }
        }
        let width: f32 = legend.iter().map(|(text, _)| measure(text) + KEY).sum::<f32>() + 14.0;
        let mut x = rect.right() - width;
        let title_room = x - 16.0 - left;
        let text_top = center - ui.fonts(|f| f.row_height(&font)) / 2.0;
        for (text, color) in &legend {
            x += key(painter, pos2(x, text_top), *color, text, f32::INFINITY) + 14.0;
        }
        let galley = single_line(painter, &self.shown.title, theme::semibold(theme::BODY), theme::text(), title_room);
        painter.galley(pos2(left, center - galley.size().y / 2.0), galley, theme::text());
        changed
    }

    /// Stacked bars, download below upload, with a tooltip per bar.
    fn chart(&self, ui: &Ui, rect: Rect) {
        let shown = &self.shown;
        let painter = ui.painter_at(rect.expand2(vec2(MARGIN, 0.0)));
        let caption = theme::body(theme::CAPTION);
        let text_height = ui.fonts(|f| f.row_height(&caption));
        let muted = theme::text_muted();
        let max = shown.bars.iter().map(|b| b.total()).max().unwrap_or(0);
        if max == 0 {
            painter.text(rect.center(), Align2::CENTER_CENTER, &shown.empty, theme::body(theme::BODY), muted);
            return;
        }
        let tick = axis_step(max);
        let top = max.div_ceil(tick).saturating_mul(tick);
        let ticks: Vec<_> = (0..=top / tick)
            .map(|n| (n * tick, painter.layout_no_wrap(axis_label(n * tick), caption.clone(), muted)))
            .collect();
        let gutter = ticks.iter().map(|(_, galley)| galley.size().x).fold(0.0, f32::max) + 8.0;
        let plot = Rect::from_min_max(
            pos2(rect.left() + gutter, rect.top() + text_height / 2.0),
            pos2(rect.right(), rect.bottom() - text_height - 4.0),
        );
        let y = |bytes: u64| plot.bottom() - plot.height() * (bytes as f64 / top as f64) as f32;
        for (value, galley) in ticks {
            let line = y(value).round() + 0.5;
            painter.hline(plot.x_range(), line, Stroke::new(1.0_f32, theme::border()));
            painter.galley(pos2(plot.left() - 8.0 - galley.size().x, line - galley.size().y / 2.0), galley, muted);
        }

        let slot = plot.width() / shown.bars.len() as f32;
        let response = ui.interact(plot, Id::new("usage_chart"), Sense::hover());
        response.widget_info(|| WidgetInfo::labeled(WidgetType::Label, true, format!("Usage graph, {}", shown.title)));
        let hovered = response.hover_pos().map(|pos| (((pos.x - plot.left()) / slot) as usize).min(shown.bars.len() - 1));
        let (down_color, up_color) = colors();
        let bar_width = (slot * 0.7).clamp(2.0, 24.0);
        for (index, bytes) in shown.bars.iter().enumerate() {
            let left = plot.left() + slot * index as f32;
            if hovered == Some(index) {
                painter.rect_filled(Rect::from_x_y_ranges(left..=left + slot, plot.y_range()), 0.0, theme::hover());
            }
            let bar = Rangef::new(left + (slot - bar_width) / 2.0, left + (slot + bar_width) / 2.0);
            let (middle, end) = (y(bytes.down), y(bytes.total()));
            let rounded = CornerRadius { nw: 2, ne: 2, sw: 0, se: 0 };
            // Too thin for the gap between them: one color says enough.
            let split = middle - end >= 3.0;
            if bytes.down > 0 || (bytes.up > 0 && !split) {
                let color = if split || bytes.down >= bytes.up { down_color } else { up_color };
                let height = if split { middle } else { end };
                let edge = height.min(plot.bottom() - 1.0);
                let corners = if split { CornerRadius::ZERO } else { rounded };
                painter.rect_filled(Rect::from_x_y_ranges(bar, edge..=plot.bottom()), corners, color);
            }
            if split {
                let gap = if bytes.down > 0 { 1.0 } else { 0.0 };
                painter.rect_filled(Rect::from_x_y_ranges(bar, end..=middle - gap), rounded, up_color);
            }
        }

        let widest = shown.labels.iter().map(|l| painter.layout_no_wrap(l.clone(), caption.clone(), muted).size().x).fold(0.0, f32::max);
        let every = [1, 2, 3, 5, 6, 10, 12].into_iter().find(|n| slot * *n as f32 >= widest + 10.0).unwrap_or(12);
        for (index, label) in shown.labels.iter().enumerate().step_by(every) {
            let x = plot.left() + slot * (index as f32 + 0.5);
            painter.text(pos2(x, plot.bottom() + 3.0), Align2::CENTER_TOP, label, caption.clone(), muted);
        }

        if let Some(index) = hovered {
            let bytes = shown.bars[index];
            egui::show_tooltip_at_pointer(ui.ctx(), ui.layer_id(), Id::new("usage_tip"), |ui| {
                ui.label(egui::RichText::new(&shown.names[index]).font(theme::semibold(theme::BODY)));
                for (name, value) in [(t("Download"), bytes.down), (t("Upload"), bytes.up), (t("Total"), bytes.total())] {
                    ui.label(format!("{name}: {}", format_bytes(value)));
                }
            });
        }
    }
}

/// What the numbers cover, under the graph.
fn note(since: i64, lan: Bytes, admin: bool, on: bool) -> String {
    if !on {
        return "Counting is off. Turn it on in Settings > Usage.".into();
    }
    let since = shell::month_day(since);
    if !admin {
        return format!(
            "Counted while Firebreak runs, since {since}. Without administrator rights, local network traffic is included."
        );
    }
    let lan = format_bytes(lan.total());
    format!("Counted while Firebreak runs, since {since}. Local network traffic in this period, not included: {lan}.")
}

/// Download and upload. The two stay apart with any color vision, and at 3:1 on
/// the list background, which the Windows accent color cannot promise.
fn colors() -> (Color32, Color32) {
    if theme::is_dark() {
        (Color32::from_rgb(0x2F, 0x8F, 0xD0), Color32::from_rgb(0xC9, 0x72, 0x2E))
    } else {
        (Color32::from_rgb(0x00, 0x67, 0xA3), Color32::from_rgb(0xB8, 0x5C, 0x1E))
    }
}

/// Width of a legend square and the gap after it.
const KEY: f32 = 13.0;

/// A color square and its text, at most `room` wide. Returns the width used.
fn key(painter: &Painter, at: Pos2, color: Color32, text: &str, room: f32) -> f32 {
    if room < KEY * 2.0 {
        return 0.0;
    }
    let font: FontId = theme::body(theme::SMALL);
    let galley = single_line(painter, text, font, theme::text_muted(), room - KEY);
    let size = galley.size();
    let square = Rect::from_center_size(pos2(at.x + 4.0, at.y + size.y / 2.0 + 0.5), vec2(8.0, 8.0));
    painter.rect_filled(square, 2.0, color);
    painter.galley(pos2(at.x + KEY, at.y), galley, theme::text_muted());
    KEY + size.x
}

fn step_button(ui: &Ui, rect: Rect, earlier: bool, enabled: bool) -> bool {
    let name = if earlier { "Earlier" } else { "Later" };
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let response = ui.interact(rect, Id::new(("usage_step", earlier)), sense);
    response.widget_info(|| WidgetInfo::labeled(WidgetType::Button, enabled, name));
    let color = if enabled { theme::text() } else { theme::text_muted().gamma_multiply(0.5) };
    if enabled && response.hovered() {
        ui.painter().rect_filled(rect, 4.0, theme::hover());
    }
    let (c, side) = (rect.center(), if earlier { 1.0 } else { -1.0 });
    let points = vec![c + vec2(2.5 * side, -5.0), c + vec2(-2.5 * side, 0.0), c + vec2(2.5 * side, 5.0)];
    ui.painter().add(Shape::line(points, Stroke::new(1.5_f32, color)));
    enabled && response.on_hover_text(name).clicked()
}

/// A round distance between grid lines that puts at most three above zero.
fn axis_step(max: u64) -> u64 {
    let mut unit = 1u64;
    loop {
        for step in [1, 2, 5, 10, 20, 50, 128, 256, 512] {
            let step = unit.saturating_mul(step);
            if step.saturating_mul(3) >= max {
                return step;
            }
        }
        unit = unit.saturating_mul(1024);
    }
}

/// "512 MB", "1.5 GB", and 0 without a unit.
fn axis_label(bytes: u64) -> String {
    if bytes == 0 {
        "0".into()
    } else {
        format_bytes(bytes).replace(".0 ", " ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grid_lines_are_round_and_few() {
        const MB: u64 = 1 << 20;
        for (max, step, top) in [
            (1, 1, "1 B"),
            (700 * MB, 256 * MB, "768 MB"),
            (1500 * MB, 512 * MB, "1.5 GB"),
            (1600 * MB, GB, "2 GB"),
            (12 * GB, 5 * GB, "15 GB"),
            (2000 * GB, 1024 * GB, "2 TB"),
        ] {
            assert_eq!(axis_step(max), step, "{max}");
            assert_eq!(axis_label(max.div_ceil(step) * step), top);
        }
        assert_eq!(axis_label(0), "0");
    }

    #[test]
    fn programs_have_names() {
        let program = |path: &str| Program { path: path.into(), bytes: Bytes::default() };
        assert_eq!(program(r"C:\Apps\a.exe").name(true), "a.exe");
        assert_eq!(program(r"C:\Apps\a.exe").name(false), r"C:\Apps\a.exe");
        assert_eq!(program("System").name(true), "System");
        assert_eq!(program("").name(true), "Other traffic");
    }
}
