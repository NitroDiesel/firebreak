//! Rule editor, app properties, settings, about, and the filtering confirmation.

use crate::i18n::{recommended, t, t_as};
use eframe::egui::{self, Align, Color32, Layout, RichText, Ui};

use crate::model::{
    protocol_label, AppItem, AppKind, BlocklistGroup, BlocklistState, Direction,
    Profile, Rule, RuleAction, RuleOrigin, Search, APP_NAME, APP_VERSION,
};
use crate::rules::parse_rule_list;

use super::theme;

pub const PROTOCOLS: [u8; 10] = [0, 6, 17, 1, 58, 2, 47, 50, 51, 41];
pub const TIMERS: [(u64, &str); 8] = [
    (5 * 60, "5 minutes"),
    (10 * 60, "10 minutes"),
    (30 * 60, "30 minutes"),
    (60 * 60, "1 hour"),
    (2 * 60 * 60, "2 hours"),
    (4 * 60 * 60, "4 hours"),
    (12 * 60 * 60, "12 hours"),
    (24 * 60 * 60, "1 day"),
];

pub enum Dialog {
    Rule(RuleDraft),
    App(usize),
    Settings,
    About,
    Confirm(Ask),
}

/// What the open dialog asks the window to do this frame.
pub enum Effect {
    None,
    Close,
    /// The profile was edited in place; save and reinstall filters.
    Changed,
    /// A setting that does not affect filters changed; save only.
    Saved,
    Error(String),
    SaveRule(Box<Rule>, Option<usize>),
    /// Ask this in place of the dialog.
    Ask(Ask),
    /// The confirmation was accepted; the flag is "until reboot" for filtering.
    Accept(Ask, bool),
}

pub struct RuleDraft {
    index: Option<usize>,
    readonly: bool,
    rule: Rule,
    app_filter: String,
}

impl RuleDraft {
    pub fn new(apps: Vec<String>) -> Self {
        Self {
            index: None,
            readonly: false,
            rule: Rule {
                name: String::new(),
                remote: String::new(),
                local: String::new(),
                direction: Direction::Outbound,
                action: RuleAction::Permit,
                protocol: 0,
                enabled: true,
                origin: RuleOrigin::User,
                apps,
                services: false,
                kernel: false,
                readonly: false,
            },
            app_filter: String::new(),
        }
    }

    /// A rule for one blocked connection, from a notification.
    pub fn for_connection(app: String, remote: String, protocol: u8, inbound: bool) -> Self {
        let mut draft = Self::new(vec![app]);
        draft.rule.remote = remote;
        draft.rule.protocol = protocol;
        if inbound {
            draft.rule.direction = Direction::Inbound;
        }
        draft
    }

    pub fn edit(index: usize, rule: &Rule) -> Self {
        Self {
            index: Some(index),
            readonly: rule.readonly || rule.origin != RuleOrigin::User,
            rule: rule.clone(),
            app_filter: String::new(),
        }
    }

    /// Why the rule cannot be saved yet, if anything.
    fn problem(&self) -> Option<String> {
        let rule = &self.rule;
        for text in [&rule.remote, &rule.local] {
            if let Err(err) = parse_rule_list(text) {
                return Some(format!("Syntax error in rule! {}", err.0));
            }
        }
        if rule.name.trim().is_empty() {
            return Some("Enter a rule name.".into());
        }
        let empty = rule.remote.trim().is_empty()
            && rule.local.trim().is_empty()
            && rule.protocol == 0
            && rule.apps.is_empty()
            && !rule.services
            && !rule.kernel;
        empty.then(|| "Add an address, port, protocol, or app.".into())
    }
}

/// Space between a dialog and the window edge.
const DIALOG_INSET: f32 = 24.0;
const DIALOG_MARGIN: f32 = 16.0;
/// Title row (26), its spacing, the gap under it, and the frame stroke.
const DIALOG_TITLE: f32 = 54.0;
/// The gap above the footer and its row of buttons.
const DIALOG_FOOTER: f32 = 42.0;

/// The part of a dialog its closure is asked to draw.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    /// Scrolls when the window is too small for it.
    Body,
    /// The buttons, always in view under the body.
    Footer,
}

/// A dialog over the main window. It is modal, as in the C build: keyboard
/// focus stays inside and the window behind does not react. Escape and the
/// close button close it. It is `width` wide, or narrower in a small window.
/// `add` draws the body, which scrolls when it does not fit, then the footer.
fn dialog(ctx: &egui::Context, title: &str, width: f32, open: &mut bool, mut add: impl FnMut(&mut Ui, Part)) {
    let screen = ctx.screen_rect().shrink(DIALOG_INSET);
    let frame = egui::Frame::window(&ctx.style()).inner_margin(DIALOG_MARGIN as i8);
    let id = egui::Id::new("dialog").with(title);
    // An area lays out inside last frame's size, starting from 600 x 400; starting
    // from the whole window lets a tall dialog measure itself instead of scrolling.
    let area = egui::Modal::default_area(id).default_size(screen.size());
    let modal = egui::Modal::new(id)
        .area(area)
        .frame(frame)
        .backdrop_color(Color32::from_black_alpha(if theme::is_dark() { 90 } else { 40 }))
        .show(ctx, |ui| {
            ui.set_width(width.min(screen.width() - DIALOG_MARGIN * 2.0));
            ui.set_max_height(screen.height() - DIALOG_MARGIN * 2.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(title).font(theme::semibold(theme::TITLE)));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if close_button(ui).clicked() {
                        *open = false;
                    }
                });
            });
            ui.add_space(8.0);
            egui::ScrollArea::vertical()
                .max_height(dialog_room(ui.ctx()))
                .show(ui, |ui| {
                    // A gutter, so fields do not run under the scroll bar.
                    egui::Frame::NONE
                        .inner_margin(egui::Margin { right: 12, ..Default::default() })
                        .show(ui, |ui| add(ui, Part::Body));
                });
            ui.add_space(10.0);
            add(ui, Part::Footer);
        });
    let escape = ctx.input(|i| i.key_pressed(egui::Key::Escape));
    if escape && modal.is_top_modal && !modal.any_popup_open {
        *open = false;
    }
}

/// Height a dialog can give its body in the current window.
fn dialog_room(ctx: &egui::Context) -> f32 {
    ctx.screen_rect().height() - DIALOG_INSET * 2.0 - DIALOG_MARGIN * 2.0 - DIALOG_TITLE - DIALOG_FOOTER
}

/// The close button in a dialog or notification header: 24 px, named for screen readers.
pub(super) fn close_button(ui: &mut Ui) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(24.0, 24.0), egui::Sense::click());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, t("Close")));
    let lit = response.hovered() || response.has_focus();
    if lit {
        ui.painter().rect_filled(rect, 4.0, theme::overlay(1.1));
    }
    let c = rect.center();
    let stroke = egui::Stroke::new(1.5_f32, if lit { theme::text() } else { theme::text_muted() });
    ui.painter().line_segment([c + egui::vec2(-4.5, -4.5), c + egui::vec2(4.5, 4.5)], stroke);
    ui.painter().line_segment([c + egui::vec2(-4.5, 4.5), c + egui::vec2(4.5, -4.5)], stroke);
    response.on_hover_text(t("Close"))
}

/// A row of buttons aligned to the trailing edge, one line tall.
fn footer(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        ui.with_layout(Layout::right_to_left(Align::Center), add);
    });
}

/// A footer with only Close.
fn close_footer(ui: &mut Ui, effect: &mut Effect) {
    footer(ui, |ui| {
        if ui.button(t("Close")).clicked() {
            *effect = Effect::Close;
        }
    });
}

pub fn rule_editor(ctx: &egui::Context, draft: &mut RuleDraft, profile: &Profile, accent: Color32) -> Effect {
    let mut effect = Effect::None;
    let mut open = true;
    let title = match (draft.index, draft.readonly) {
        (None, _) => t("Create rule"),
        (Some(_), true) => t("Rule"),
        (Some(_), false) => "Edit rule",
    };
    dialog(ctx, title, 560.0, &mut open, |ui, part| {
        if part == Part::Footer {
            rule_footer(ui, draft, accent, &mut effect);
            return;
        }
        let readonly = draft.readonly;
        let rule = &mut draft.rule;
        egui::Grid::new("rule_fields")
            .num_columns(2)
            .spacing([14.0, 10.0])
            .min_col_width(80.0)
            .show(ui, |ui| {
                ui.add_enabled_ui(!readonly, |ui| ui.label(t("Name")));
                ui.add_enabled(!readonly, egui::TextEdit::singleline(&mut rule.name).desired_width(f32::INFINITY));
                ui.end_row();

                ui.label(t("Action"));
                ui.add_enabled_ui(!readonly, |ui| {
                    ui.horizontal(|ui| {
                        ui.radio_value(&mut rule.action, RuleAction::Permit, t("Allow"));
                        ui.radio_value(&mut rule.action, RuleAction::Block, t("Block"));
                    });
                });
                ui.end_row();

                ui.label(t("Direction"));
                ui.add_enabled_ui(!readonly, |ui| {
                    egui::ComboBox::from_id_salt("direction")
                        .selected_text(rule.direction.label())
                        .width(160.0)
                        .show_ui(ui, |ui| {
                            for dir in [Direction::Outbound, Direction::Inbound, Direction::Any] {
                                ui.selectable_value(&mut rule.direction, dir, dir.label());
                            }
                        });
                });
                ui.end_row();

                ui.label(t("Protocol"));
                ui.add_enabled_ui(!readonly, |ui| {
                    egui::ComboBox::from_id_salt("protocol")
                        .selected_text(protocol_label(rule.protocol))
                        .width(160.0)
                        .show_ui(ui, |ui| {
                            for proto in PROTOCOLS {
                                ui.selectable_value(&mut rule.protocol, proto, protocol_label(proto));
                            }
                        });
                });
                ui.end_row();

                ui.label(t("Remote"));
                ui.add_enabled(
                    !readonly,
                    egui::TextEdit::singleline(&mut rule.remote)
                        .hint_text(if readonly { "" } else { "192.168.0.0/16; 10.0.0.1-10.0.0.9; 443; [::1]" })
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();

                ui.label(t("Local"));
                ui.add_enabled(
                    !readonly,
                    egui::TextEdit::singleline(&mut rule.local)
                        .hint_text(if readonly { "" } else { "Ports or addresses, separated by ;" })
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();
            });

        ui.add_space(10.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(t("Apps")).font(theme::semibold(theme::BODY)));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut draft.app_filter)
                        .hint_text("Find app")
                        .desired_width(200.0),
                );
            });
        });
        ui.label(
            RichText::new(crate::i18n::t_as(
                "If there is no apps selected, then rule will be applied for all apps.",
                "With no apps selected, the rule applies to all apps.",
            ))
                .small()
                .color(theme::text_muted()),
        );
        ui.add_space(4.0);
        // Built-in rules keep their addresses, but apps can be assigned, as in the C build.
        app_checklist(ui, &mut draft.rule, profile, &draft.app_filter, false);

        ui.add_space(8.0);
        ui.checkbox(&mut draft.rule.enabled, "Enable this rule");
    });
    if !open {
        effect = Effect::Close;
    }
    effect
}

/// Why the rule cannot be saved, then Cancel and Save.
fn rule_footer(ui: &mut Ui, draft: &RuleDraft, accent: Color32, effect: &mut Effect) {
    let problem = draft.problem();
    footer(ui, |ui| {
        if ui.button("Cancel").clicked() {
            *effect = Effect::Close;
        }
        let can_save = problem.is_none() || draft.readonly;
        let save = egui::Button::new(RichText::new(t("Save")).color(theme::text_on(accent))).fill(accent);
        if ui.add_enabled(can_save, save).clicked() {
            let mut rule = draft.rule.clone();
            rule.name = rule.name.trim().to_string();
            rule.remote = rule.remote.trim().to_string();
            rule.local = rule.local.trim().to_string();
            *effect = Effect::SaveRule(Box::new(rule), draft.index);
        }
        // Parser errors can quote the entire endpoint. Give them only the space left by the buttons.
        if let Some(problem) = problem {
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                ui.add(egui::Label::new(RichText::new(problem).color(theme::danger())).truncate());
            });
        }
    });
}

fn app_checklist(ui: &mut Ui, rule: &mut Rule, profile: &Profile, filter: &str, readonly: bool) {
    egui::Frame::NONE
        .fill(theme::surface())
        .stroke(egui::Stroke::new(1.0_f32, theme::border()))
        .corner_radius(6)
        .inner_margin(6)
        .show(ui, |ui| {
            // Shorter in a small window, so the editor keeps its buttons in view.
            let height = (dialog_room(ui.ctx()) - 330.0).clamp(72.0, 190.0);
            egui::ScrollArea::vertical()
                .max_height(height)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.add_enabled_ui(!readonly, |ui| {
                        if rule.kernel || rule.services {
                            ui.checkbox(&mut rule.kernel, "System (kernel)");
                            ui.checkbox(&mut rule.services, "All services");
                        }
                        let search = Search::new(filter);
                        let mut apps: Vec<&AppItem> = profile
                            .apps
                            .iter()
                            .filter(|app| search.matches(&[&app.display_name, &app.path]))
                            .collect();
                        apps.sort_by_cached_key(|app| (app_order(app), app.display_name.to_lowercase()));
                        for app in apps {
                            let position = rule.apps.iter().position(|p| p.eq_ignore_ascii_case(&app.path));
                            let mut checked = position.is_some();
                            let label = format!("{}  ·  {}", app.display_name, kind_label(app.kind));
                            if ui.checkbox(&mut checked, label).on_hover_text(&app.path).changed() {
                                match position {
                                    Some(i) => {
                                        rule.apps.remove(i);
                                    }
                                    None => rule.apps.push(app.path.clone()),
                                }
                            }
                        }
                        // Paths in the rule that are not in the app list any more.
                        let known = |path: &String| profile.apps.iter().any(|a| a.path.eq_ignore_ascii_case(path));
                        let mut remove = None;
                        for (i, path) in rule.apps.iter().enumerate().filter(|(_, p)| !known(p)) {
                            let mut checked = true;
                            if ui.checkbox(&mut checked, format!("{path}  ·  not found")).changed() {
                                remove = Some(i);
                            }
                        }
                        if let Some(i) = remove {
                            rule.apps.remove(i);
                        }
                    });
                });
        });
}

fn app_order(app: &AppItem) -> u8 {
    match app.kind {
        AppKind::System => 0,
        AppKind::Regular => 1,
        AppKind::Service => 2,
        AppKind::Uwp => 3,
    }
}

fn kind_label(kind: AppKind) -> &'static str {
    match kind {
        AppKind::Regular => "app",
        AppKind::System => "system",
        AppKind::Service => "service",
        AppKind::Uwp => "UWP",
    }
}

pub fn app_properties(ctx: &egui::Context, index: usize, profile: &mut Profile) -> Effect {
    let mut effect = Effect::None;
    let mut open = true;
    let Some(app) = profile.apps.get(index).cloned() else {
        return Effect::Close;
    };
    dialog(ctx, "App", 480.0, &mut open, |ui, part| {
        if part == Part::Footer {
            ui.horizontal(|ui| {
                if app.kind == AppKind::Regular && ui.button(t("Open containing folder")).clicked() {
                    super::shell::reveal(&app.path);
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.button(t("Close")).clicked() {
                        effect = Effect::Close;
                    }
                });
            });
            return;
        }
        ui.label(RichText::new(&app.display_name).font(theme::semibold(theme::TITLE)));
        // System and services show a name only; their "path" repeats it.
        if !app.path.eq_ignore_ascii_case(&app.display_name) {
            ui.label(RichText::new(&app.path).small().color(theme::text_muted()));
        }
        ui.add_space(10.0);

        let item = &mut profile.apps[index];
        egui::Grid::new("app_fields").num_columns(2).spacing([14.0, 10.0]).show(ui, |ui| {
            ui.label(t("Comments"));
            if ui
                .add(egui::TextEdit::singleline(&mut item.comment).desired_width(f32::INFINITY))
                .lost_focus()
            {
                effect = Effect::Changed;
            }
            ui.end_row();

            ui.label("Access");
            if ui.checkbox(&mut item.enabled, "Allow network access").changed() {
                if !item.enabled {
                    item.timer_until = 0;
                }
                effect = Effect::Changed;
            }
            ui.end_row();

            ui.label("");
            if ui.checkbox(&mut item.pinned, "Keep in list (pinned)").changed() {
                effect = Effect::Changed;
            }
            ui.end_row();

            ui.label(t("Timer"));
            let current = if item.has_timer() {
                format!("Until {}", super::shell::format_time(item.timer_until))
            } else {
                "Off".into()
            };
            egui::ComboBox::from_id_salt("timer").selected_text(current).width(200.0).show_ui(ui, |ui| {
                if ui.selectable_label(!item.has_timer(), "Off").clicked() {
                    // Ending a running timer blocks the app again (henrypp/simplewall#2159).
                    if item.has_timer() {
                        item.enabled = false;
                    }
                    item.timer_until = 0;
                    effect = Effect::Changed;
                }
                for (secs, label) in TIMERS {
                    if ui.selectable_label(false, label).clicked() {
                        item.enabled = true;
                        item.timer_until = crate::model::now_unix() + secs;
                        effect = Effect::Changed;
                    }
                }
            });
            ui.end_row();
        });

        ui.add_space(10.0);
        ui.label(RichText::new(t("User rules")).font(theme::semibold(theme::BODY)));
        let users: Vec<usize> = (0..profile.rules.len())
            .filter(|i| profile.rules[*i].origin == RuleOrigin::User)
            .collect();
        egui::Frame::NONE
            .fill(theme::surface())
            .stroke(egui::Stroke::new(1.0_f32, theme::border()))
            .corner_radius(6)
            .inner_margin(6)
            .show(ui, |ui| {
                egui::ScrollArea::vertical().max_height(160.0).auto_shrink([false, true]).show(ui, |ui| {
                    if users.is_empty() {
                        ui.label(RichText::new("No user rules yet.").color(theme::text_muted()));
                    }
                    for i in users {
                        let rule = &mut profile.rules[i];
                        let position = rule.apps.iter().position(|p| p.eq_ignore_ascii_case(&app.path));
                        let mut checked = position.is_some();
                        let label = format!("{}  ·  {}", rule.name, rule.action.label());
                        if ui.checkbox(&mut checked, label).changed() {
                            match position {
                                Some(p) => {
                                    rule.apps.remove(p);
                                }
                                None => rule.apps.push(app.path.clone()),
                            }
                            effect = Effect::Changed;
                        }
                    }
                });
            });

    });
    if !open {
        effect = Effect::Close;
    }
    effect
}

/// Task Scheduler state for the General page. Reading it runs schtasks, so the
/// window reads it once, when Settings first opens.
#[derive(Clone, Copy)]
pub struct Startup {
    pub autorun: bool,
    pub skip_uac: bool,
}

impl Startup {
    pub fn read() -> Self {
        Self {
            autorun: crate::autorun::autorun_enabled(),
            skip_uac: crate::autorun::skip_uac_enabled(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Page {
    #[default]
    General,
    Appearance,
    Filters,
    Blocklist,
    Security,
    Connections,
    Usage,
    Notifications,
    Logging,
}

impl Page {
    const ALL: [Page; 9] = [
        Page::General,
        Page::Appearance,
        Page::Filters,
        Page::Blocklist,
        Page::Security,
        Page::Connections,
        Page::Usage,
        Page::Notifications,
        Page::Logging,
    ];

    fn label(self) -> &'static str {
        match self {
            Page::General => t("General"),
            Page::Appearance => "Appearance",
            Page::Filters => "Filters",
            Page::Blocklist => t("Blocklist"),
            Page::Security => t("Security"),
            Page::Connections => t("Connections"),
            Page::Usage => t("Usage"),
            Page::Notifications => t("Notifications"),
            Page::Logging => t("Packets log"),
        }
    }
}

/// Settings with a page list on the left, like the C build's settings dialog.
/// Filter options return `Changed` (save and reinstall); the rest return `Saved`.
pub fn settings(ctx: &egui::Context, profile: &mut Profile, startup: &mut Startup) -> Effect {
    let mut effect = Effect::None;
    let mut open = true;
    let page_id = egui::Id::new("settings_page");
    let mut page: Page = ctx.data(|d| d.get_temp(page_id)).unwrap_or_default();
    // The page keeps one height, so the dialog does not jump between pages.
    let page_height = (dialog_room(ctx) - 24.0).clamp(160.0, 400.0);
    dialog(ctx, t("Settings"), 620.0, &mut open, |ui, part| {
        if part == Part::Footer {
            close_footer(ui, &mut effect);
            return;
        }
        ui.horizontal_top(|ui| {
            ui.vertical(|ui| {
                ui.set_width(140.0);
                for p in Page::ALL {
                    let selected = page == p;
                    let text = RichText::new(p.label()).color(if selected { theme::text() } else { theme::text_muted() });
                    if ui.add_sized([140.0, 28.0], egui::SelectableLabel::new(selected, text)).clicked() {
                        page = p;
                    }
                }
            });
            // A fixed-height divider; ui.separator() here would stretch the window to the screen.
            let (line, _) = ui.allocate_exact_size(egui::vec2(9.0, page_height), egui::Sense::hover());
            ui.painter().vline(line.center().x, line.y_range(), egui::Stroke::new(1.0_f32, theme::border()));
            ui.vertical(|ui| {
                ui.set_width(ui.available_width());
                let s = &mut profile.settings;
                let mut filters = false;
                let mut saved = false;
                // A fixed height, so the window does not jump between pages or outgrow the main window.
                egui::ScrollArea::vertical()
                    .id_salt(page.label())
                    .min_scrolled_height(page_height)
                    .max_height(page_height)
                    .auto_shrink([false, false])
                    .show(ui, |ui| match page {
                    Page::General => {
                        section(ui, "Startup");
                        let mut autorun = startup.autorun;
                        if ui.checkbox(&mut autorun, t("Load on system startup")).changed() {
                            match crate::autorun::set_autorun(autorun) {
                                Ok(()) => startup.autorun = autorun,
                                Err(err) => effect = Effect::Error(err),
                            }
                        }
                        saved |= ui.checkbox(&mut s.start_minimized, t("Start minimized")).changed();
                        let mut skip_uac = startup.skip_uac;
                        if ui.checkbox(&mut skip_uac, "Skip UAC warning").changed() {
                            match crate::autorun::set_skip_uac(skip_uac) {
                                Ok(()) => startup.skip_uac = skip_uac,
                                Err(err) => effect = Effect::Error(err),
                            }
                        }
                        hint(ui, "Both use Task Scheduler with highest privileges, so no UAC prompt appears.");
                        section(ui, t("Language"));
                        let current = if s.language.is_empty() { "English" } else { s.language.as_str() };
                        egui::ComboBox::from_id_salt("language")
                            .selected_text(current.to_string())
                            .width(220.0)
                            .show_ui(ui, |ui| {
                                for name in crate::i18n::languages() {
                                    let value = if name == "English" { String::new() } else { name.to_string() };
                                    if ui.selectable_label(s.language == value, name).clicked() && s.language != value {
                                        s.language = value;
                                        saved = true;
                                    }
                                }
                            });
                        section(ui, t("Apps"));
                        saved |= ui
                            .checkbox(&mut s.app_monitor, t("Monitor apps changing"))
                            .changed();
                        saved |= ui.checkbox(&mut s.check_updates, t("Periodically check for updates (recommended)")).changed();
                        section(ui, "Window");
                        saved |= ui.checkbox(&mut s.always_on_top, t("Always on top")).changed();
                        saved |= ui.checkbox(&mut s.show_filenames_only, t("Show filenames only")).changed();
                        saved |= ui
                            .checkbox(&mut s.tray_single_click, t("Single click on tray icon to open"))
                            .changed();
                        saved |= ui.checkbox(&mut s.confirm_exit, t("Show confirmation dialog on exit")).changed();
                        if let Some(path) = crate::profile::user_path() {
                            ui.add_space(10.0);
                            hint(ui, &format!("Profile: {}", path.display()));
                        }
                    }
                    Page::Appearance => {
                        section(ui, "Theme");
                        ui.horizontal(|ui| {
                            for (value, label) in [(0, "Same as Windows"), (1, "Dark"), (2, "Light")] {
                                saved |= ui.radio_value(&mut s.theme, value, label).changed();
                            }
                        });
                        section(ui, t("Highlighting"));
                        saved |= ui.checkbox(&mut s.highlighting, "Color list rows").changed();
                        ui.add_enabled_ui(s.highlighting, |ui| {
                            let rows: [(&mut bool, &str, Color32); 6] = [
                                (&mut s.highlight_invalid, "Missing files and rules with errors", theme::FILL_INVALID),
                                (&mut s.highlight_connection, "Apps with an active connection", theme::FILL_CONNECTION),
                                (&mut s.highlight_signed, "Signed apps", theme::FILL_SIGNED),
                                (&mut s.highlight_special, "Rules for specific apps", theme::FILL_SPECIAL),
                                (&mut s.highlight_undelete, "Pinned apps", theme::FILL_UNDELETE),
                                (&mut s.highlight_system, "System apps and services", theme::FILL_SYSTEM),
                            ];
                            for (value, label, color) in rows {
                                ui.horizontal(|ui| {
                                    let (rect, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
                                    ui.painter().rect_filled(rect, 3.0, color);
                                    saved |= ui.checkbox(value, label).changed();
                                });
                            }
                        });
                    }
                    Page::Filters => {
                        section(ui, t("Allow"));
                        filters |= ui
                            .checkbox(&mut s.allow_loopback, recommended(t("Allow loopback connections for all")))
                            .changed();
                        filters |= ui
                            .checkbox(&mut s.allow_ipv6, recommended(t("Allow IPv6 redirections (6to4) for all")))
                            .changed();
                        filters |= ui.checkbox(&mut s.allow_lan, "Allow local network (LAN)").changed();
                        saved |= ui
                            .checkbox(&mut s.wu_fix, t("Allow Windows Update"))
                            .on_hover_text("Runs the Windows Update services from wusvc.exe, a copy of svchost.exe, and allows it.")
                            .changed();
                        filters |= ui
                            .checkbox(&mut s.user_allows_override_blocklist, "User rules take priority over the blocklist")
                            .changed();
                        section(ui, t("Block"));
                        filters |= ui
                            .checkbox(&mut s.block_outbound, recommended(t("Block outbound connections for all")))
                            .changed();
                        filters |= ui
                            .checkbox(&mut s.block_inbound, recommended(t("Block inbound connections for all")))
                            .changed();
                        filters |= ui
                            .checkbox(&mut s.stealth_mode, recommended(t_as("Prevent port scanning", "Use stealth mode")))
                            .on_hover_text("Do not answer port scans, so this PC does not show up in them.")
                            .changed();
                        filters |= ui
                            .checkbox(&mut s.boot_time_filters, recommended(t("Enable boot-time filters")))
                            .on_hover_text("Filter from the moment Windows starts, before the firewall engine loads.")
                            .changed();
                        ui.add_enabled_ui(s.boot_time_filters, |ui| {
                            filters |= ui
                                .checkbox(&mut s.allow_ip_forwarding, t("Allow IP forwarding"))
                                .on_hover_text("Needed for Mobile Hotspot, Internet Connection Sharing, and NAT for virtual machines.")
                                .changed();
                        });
                        filters |= ui
                            .checkbox(&mut s.internal_rules_disabled, "Disable internal rules")
                            .on_hover_text("Install only your own rules; the system rules and blocklist are skipped.")
                            .changed();
                    }
                    Page::Blocklist => {
                        section(ui, t("Blocklist"));
                        egui::Grid::new(t("blocklist")).num_columns(2).spacing([14.0, 8.0]).show(ui, |ui| {
                            for group in BlocklistGroup::all() {
                                ui.label(group.label());
                                let mut state = s.blocklist(group);
                                ui.horizontal(|ui| {
                                    for option in BlocklistState::all() {
                                        ui.selectable_value(&mut state, option, group.option_label(option));
                                    }
                                });
                                if state != s.blocklist(group) {
                                    s.set_blocklist(group, state);
                                    filters = true;
                                }
                                ui.end_row();
                            }
                        });
                    }
                    Page::Security => {
                        section(ui, "Files");
                        saved |= ui.checkbox(&mut s.check_signatures, t("Check apps for digital signatures")).changed();
                        ui.add_enabled_ui(s.check_signatures, |ui| {
                            saved |= ui
                                .checkbox(&mut s.check_revocation, "Check certificate revocation online (slower)")
                                .changed();
                        });
                        hint(ui, "Signed apps are shown in green, with the signer in the tooltip.");
                        ui.add_space(6.0);
                        saved |= ui
                            .checkbox(&mut s.check_hashes, t("Check apps for sha-256 hash"))
                            .changed();
                        hint(ui, "Takes a SHA-256 of each allowed app and compares it every 10 minutes.");
                    }
                    Page::Connections => {
                        section(ui, t("Connections"));
                        saved |= ui
                            .checkbox(&mut s.network_monitor, "Monitor connections (refresh every 2 seconds)")
                            .changed();
                        saved |= ui
                            .checkbox(&mut s.show_wait_connections, "Show connections waiting to close")
                            .changed();
                        saved |= ui
                            .checkbox(&mut s.resolve_hostnames, t("Resolve network addresses"))
                            .changed();
                        saved |= ui
                            .checkbox(&mut s.udp_traffic, "Measure UDP/QUIC traffic")
                            .on_hover_text("Counts UDP bytes per socket through a kernel network trace. TCP traffic is always measured.")
                            .changed();
                        hint(ui, "Apps with an active connection are shown in pink while monitoring is on.");
                        hint(ui, "Download, upload, and total show on the Connections tab when Firebreak runs as administrator.");
                    }
                    Page::Usage => {
                        section(ui, t("Usage"));
                        saved |= ui.checkbox(&mut s.usage, "Count network usage").changed();
                        hint(ui, "Counted only while Firebreak runs, in the window or in the tray. Usage per app needs administrator rights.");
                        ui.add_enabled_ui(s.usage, |ui| {
                            section(ui, "Month");
                            ui.horizontal(|ui| {
                                ui.label("Begins on day");
                                saved |= ui.add(egui::DragValue::new(&mut s.usage_month_start).range(1..=28)).changed();
                            });
                            ui.horizontal(|ui| {
                                ui.label("Monthly limit");
                                let limit = egui::DragValue::new(&mut s.usage_limit_gb).range(0..=100_000).suffix(" GB");
                                saved |= ui.add(limit).changed();
                            });
                            hint(ui, "Warns at 80% and at 100% of the limit. 0 means no limit.");
                        });
                        section(ui, "History");
                        if ui.button("Clear usage history\u{2026}").clicked() {
                            effect = Effect::Ask(Ask::ClearUsage);
                        }
                    }
                    Page::Notifications => {
                        section(ui, t("Notifications"));
                        saved |= ui.checkbox(&mut s.notifications, t("Enable packets notifications")).changed();
                        ui.add_enabled_ui(s.notifications, |ui| {
                            saved |= ui.checkbox(&mut s.notifications_sound, t("Enable notifications sound")).changed();
                            saved |= ui
                                .checkbox(
                                    &mut s.notifications_fullscreen_silent,
                                    t("Enable silent-mode when full screen app in foreground"),
                                )
                                .changed();
                            ui.horizontal(|ui| {
                                ui.label("Do not repeat for the same app within");
                                saved |= ui
                                    .add(egui::DragValue::new(&mut s.notifications_timeout).range(0..=86_400).suffix(" s"))
                                    .changed();
                            });
                        });
                        hint(ui, "A notification appears when an app that is not allowed tries to connect.");
                    }
                    Page::Logging => {
                        section(ui, t("Packets log"));
                        saved |= ui.checkbox(&mut s.log_to_file, t("Enable packets logging to a file")).changed();
                        ui.add_enabled_ui(s.log_to_file, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(t("Maximum log size: (kB)"));
                                saved |= ui
                                    .add(egui::DragValue::new(&mut s.log_size_limit_kb).range(0..=1_048_576))
                                    .changed();
                            });
                        });
                        let ui_log = format!("{} ({})", t("Enable packets logging interface"), t("session only"));
                        saved |= ui.checkbox(&mut s.log_ui, ui_log).changed();
                        section(ui, t("Exclude"));
                        saved |= ui
                            .checkbox(&mut s.log_exclude_stealth, "Port scans blocked by stealth mode")
                            .changed();
                        hint(ui, &format!("Log file: {}", crate::log::log_path().display()));
                    }
                });
                if filters {
                    effect = Effect::Changed;
                } else if saved && matches!(effect, Effect::None) {
                    effect = Effect::Saved;
                }
            });
        });
    });
    ctx.data_mut(|d| d.insert_temp(page_id, page));
    if !open {
        effect = Effect::Close;
    }
    effect
}

fn hint(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).small().color(theme::text_muted()));
}

fn section(ui: &mut Ui, title: &str) {
    ui.add_space(6.0);
    ui.label(RichText::new(title).font(theme::semibold(theme::BODY)).color(theme::text()));
    ui.add_space(2.0);
}

pub fn about(ctx: &egui::Context, logo: &egui::TextureHandle) -> Effect {
    let mut effect = Effect::None;
    let mut open = true;
    dialog(ctx, t("About"), 380.0, &mut open, |ui, part| {
        if part == Part::Footer {
            close_footer(ui, &mut effect);
            return;
        }
        ui.horizontal(|ui| {
            ui.add(egui::Image::new((logo.id(), egui::vec2(48.0, 48.0))));
            ui.vertical(|ui| {
                ui.label(RichText::new(format!("{APP_NAME} {APP_VERSION}")).font(theme::semibold(theme::DISPLAY)));
                ui.label(RichText::new("Based on simplewall by Henry++").color(theme::text_muted()));
                ui.label(RichText::new("Rust port by NitroDiesel").color(theme::text_muted()));
                ui.label(RichText::new("GNU General Public License v3").small().color(theme::text_muted()));
            });
        });
        ui.add_space(10.0);
        ui.hyperlink_to("github.com/NitroDiesel/firebreak", crate::update::REPO_URL);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            ui.label("Original:");
            ui.hyperlink_to("github.com/henrypp/simplewall", "https://github.com/henrypp/simplewall");
        });
    });
    if !open {
        effect = Effect::Close;
    }
    effect
}

/// A question asked before something hard to undo.
#[derive(Clone, Copy)]
pub enum Ask {
    /// Enable (true) or disable filtering, with the C build's wording.
    Filters(bool),
    /// Purge this many unused apps (henrypp/simplewall#2109: say what it does).
    PurgeUnused(usize),
    ClearLog,
    ClearUsage,
    /// Delete the app or user rule with this index on the current tab.
    Delete(usize),
    /// Close while this many app timers are still running.
    CloseWithTimers(usize),
    /// Exit while filters are on (ConfirmExit2).
    Exit,
}

pub fn confirm(ctx: &egui::Context, ask: Ask, accent: Color32) -> Effect {
    let mut effect = Effect::None;
    let (title, body, action) = match ask {
        Ask::Filters(true) => (
            "Enable filtering?".to_string(),
            t("This will deny network access to apps as defined by the current configuration. Continue?").to_string(),
            t("Enable filtering"),
        ),
        Ask::Filters(false) => (
            "Disable filtering?".to_string(),
            t("This will restore network access for all apps that are currently blocked. Continue?").to_string(),
            t("Disable filtering"),
        ),
        Ask::PurgeUnused(count) => (
            format!("Remove {count} unused {}?", if count == 1 { "app" } else { "apps" }),
            "This removes the apps shown in red: those whose files are missing from disk, and allowed apps whose filter cannot be installed. Pinned apps, services, and store apps stay.".to_string(),
            if count == 1 { "Remove app" } else { "Remove apps" },
        ),
        Ask::ClearLog => (
            "Clear the log?".to_string(),
            "This deletes firebreak.csv and empties the Packets log.".to_string(),
            "Clear log",
        ),
        Ask::ClearUsage => (
            "Clear the usage history?".to_string(),
            "This forgets all network usage counted so far and starts again from zero.".to_string(),
            "Clear history",
        ),
        Ask::Exit => (
            "Exit Firebreak?".to_string(),
            t("Installed filters will continue to work even if you exit. Continue?").to_string(),
            t("Exit"),
        ),
        Ask::Delete(_) => (
            t("Delete selected item(s)?").to_string(),
            "This cannot be undone.".to_string(),
            t("Delete"),
        ),
        Ask::CloseWithTimers(count) => (
            "End running timers?".to_string(),
            format!(
                "Timers only run while Firebreak is open. Closing now blocks the {count} app(s) that have a timer, so they do not keep network access."
            ),
            "End timers and close",
        ),
    };
    let modal = egui::Modal::new(egui::Id::new("confirm")).show(ctx, |ui| {
        ui.set_width(420.0);
        ui.label(RichText::new(title).font(theme::semibold(theme::TITLE)));
        ui.add_space(6.0);
        ui.label(body);
        // t("Do not ask again") for the exit question, as the C build offers.
        let quiet_id = egui::Id::new("confirm_quiet");
        let mut quiet = ui.data(|d| d.get_temp::<bool>(quiet_id)).unwrap_or(false);
        if matches!(ask, Ask::Exit) {
            ui.add_space(8.0);
            ui.checkbox(&mut quiet, t("Do not ask again"));
            ui.data_mut(|d| d.insert_temp(quiet_id, quiet));
        }
        ui.add_space(14.0);
        footer(ui, |ui| {
            let primary = egui::Button::new(RichText::new(action).color(theme::text_on(accent))).fill(accent);
            if ui.add(primary).clicked() {
                effect = Effect::Accept(ask, matches!(ask, Ask::Exit) && quiet);
            }
            if matches!(ask, Ask::Filters(true)) && ui.button("Until reboot").clicked() {
                effect = Effect::Accept(ask, true);
            }
            if ui.button("Cancel").clicked() {
                effect = Effect::Close;
            }
        });
    });
    if modal.should_close() && matches!(effect, Effect::None) {
        effect = Effect::Close;
    }
    effect
}
