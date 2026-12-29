// theme-lint: 0
// Modified by APIzero for ZDA. See NOTICE.
//! A bounded bytecode and package browser. The existing MCP server owns the
//! input, results and sweep. Navigation stores selectors, never whole pages.

use crate::mcp::dex::{Managed, Page, Request, Screen};
use crate::mcp::tools::Status;
use crate::remote::Remote;
use crate::theme::{DARK, text, tokens, widgets};
use crate::worker::Worker;
use egui::{Context, Ui};

#[derive(Clone, Copy, Debug)]
enum Travel {
    Forward,
    Back,
    Replace,
}

pub struct Browser {
    home: Request,
    page: Page,
    /// Length of the verified MethodDef / function inventory. Export tables
    /// and code pages have independent totals and must not change this bound.
    managed_count: Option<usize>,
    history: Vec<Request>,
    search: String,
    remote: Remote<Page>,
    travel: Travel,
    error: Option<String>,
    running: bool,
    revision: u64,
}

impl std::fmt::Debug for Browser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Browser")
            .field("request", &self.page.request)
            .field("pending", &self.remote.pending())
            .finish_non_exhaustive()
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        self.remote.cancel();
    }
}

impl Browser {
    pub fn new(page: Page) -> Self {
        let managed_count = match (&page.request.screen, &page.status) {
            (Screen::ManagedMethods(_), Status::Complete) => Some(page.total),
            // A CLR directory may contain mixed native/IL methods or a
            // malformed body while still having a usable MethodDef table.
            (Screen::ManagedMethods(Managed::Cil), Status::Partial) if page.total > 0 => {
                Some(page.total)
            }
            _ => None,
        };
        Self {
            managed_count,
            home: page.request.clone(),
            page,
            history: Vec::new(),
            search: String::new(),
            remote: Remote::default(),
            travel: Travel::Replace,
            error: None,
            running: false,
            revision: 0,
        }
    }

    pub fn apple(&self) -> bool {
        self.home.screen == Screen::Apple
    }

    pub fn jvm(&self) -> bool {
        matches!(
            self.home.screen,
            Screen::JvmClasses { .. } | Screen::JvmMethods
        )
    }

    pub(crate) fn managed(&self) -> Option<Managed> {
        if let Screen::ManagedMethods(kind) = self.home.screen {
            Some(kind)
        } else {
            None
        }
    }

    pub(crate) fn cil(&self) -> bool {
        self.managed() == Some(Managed::Cil)
    }

    pub(crate) fn slices(binary_id: String, worker: &Worker, ctx: &Context) -> Self {
        let request = Request::apple(binary_id);
        let mut browser = Self::new(Page {
            request: request.clone(),
            title: "Universal Mach-O".into(),
            status: Status::Preparing,
            notes: Vec::new(),
            rows: Vec::new(),
            total: 0,
            next: None,
            next_window: None,
            pending: 0,
        });
        browser.request(worker, ctx, request, Travel::Replace);
        browser
    }

    pub fn busy(&self) -> bool {
        self.remote.pending() || self.running
    }

    pub fn summary(&self) -> String {
        if self.running {
            let operation = match self.page.request.screen {
                Screen::NativeSweep { .. } => "Native sweep",
                Screen::JvmSweep { .. } => "JVM sweep",
                Screen::ManagedSweep { kind, .. } => kind.sweep(),
                Screen::Package { .. } => "APK analysis",
                _ => "DEX sweep",
            };
            return format!("{operation}  ·  {} pending", self.page.pending);
        }
        if self.remote.pending() {
            return if self.apple() {
                "Reading Apple image"
            } else if self.jvm() {
                "Reading JVM data"
            } else if let Some(kind) = self.managed() {
                kind.title()
            } else {
                "Reading Android data"
            }
            .into();
        }
        format!("{}  ·  {}", self.page.title, self.page.status.label())
    }

    fn request(&mut self, worker: &Worker, ctx: &Context, target: Request, travel: Travel) {
        self.travel = travel;
        self.error = None;
        self.remote.request(ctx, worker, move |worker, current| {
            target.read(None, &mut |tool, args| {
                if !current() {
                    return Err("Navigation cancelled.".into());
                }
                worker.call(tool, args, current)
            })
        });
    }

    fn receive(&mut self, result: Result<Page, String>) {
        match result {
            Ok(page) => {
                match self.travel {
                    Travel::Forward => {
                        if self.history.len() == 128 {
                            self.history.remove(0);
                        }
                        self.history.push(self.page.request.clone());
                    }
                    Travel::Back => {
                        self.history.pop();
                    }
                    Travel::Replace => {}
                }
                if self.running
                    && page.pending >= self.page.pending
                    && page.pending > 0
                    && matches!(
                        self.page.request.screen,
                        Screen::Sweep { .. }
                            | Screen::JvmSweep { .. }
                            | Screen::ManagedSweep { .. }
                            | Screen::NativeSweep { .. }
                            | Screen::Package { .. }
                    )
                {
                    self.running = false;
                    self.error = Some(
                        "No new results in this slice. Refresh to check other workers.".into(),
                    );
                }
                if page.pending == 0 {
                    self.running = false;
                }
                self.page = page;
                self.revision = self.revision.wrapping_add(1);
            }
            Err(message) => {
                self.running = false;
                self.error = Some(message);
            }
        }
    }

    pub fn poll(&mut self, ctx: &Context, worker: &Worker) {
        if let Some(result) = self.remote.poll() {
            self.receive(result);
        }
        if self.running && !self.remote.pending() {
            let mut target = self.page.request.clone();
            if let Screen::Sweep { advance, .. }
            | Screen::JvmSweep { advance, .. }
            | Screen::ManagedSweep { advance, .. }
            | Screen::NativeSweep { advance, .. }
            | Screen::Package { advance } = &mut target.screen
            {
                *advance = true;
                self.request(worker, ctx, target, Travel::Replace);
            } else {
                self.running = false;
            }
        }
    }

    pub fn show(&mut self, ui: &mut Ui, worker: &Worker) {
        egui::Frame::NONE
            .fill(DARK.bg_panel)
            .inner_margin(tokens::S5)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                let mut go = None;
                let busy = self.busy();
                let request = &self.page.request;
                let apple = self.apple();
                let jvm = self.jvm();
                let managed = self.managed();
                let image = matches!(request.screen, Screen::AppleImage { .. });
                let archive = self.home.screen == Screen::Archive;
                let package = matches!(request.screen, Screen::Package { .. });
                let sweep = matches!(
                    request.screen,
                    Screen::Sweep { .. }
                        | Screen::JvmSweep { .. }
                        | Screen::NativeSweep { .. }
                        | Screen::ManagedSweep { .. }
                );
                let dex = matches!(
                    request.screen,
                    Screen::Methods { .. }
                        | Screen::Classes
                        | Screen::Code { .. }
                        | Screen::Sweep { .. }
                );
                let code = matches!(
                    request.screen,
                    Screen::Code { .. }
                        | Screen::JvmCode { .. }
                        | Screen::ManagedCode { .. }
                        | Screen::NativeCode { .. }
                        | Screen::JniCode { .. }
                );
                ui.horizontal_wrapped(|ui| {
                    ui.label(text::header(if apple {
                        "Apple"
                    } else if jvm {
                        "JVM"
                    } else if let Some(kind) = managed {
                        kind.label()
                    } else if archive {
                        "APK"
                    } else {
                        "Dalvik"
                    }));
                    if ui
                        .add_enabled(!busy && !self.history.is_empty(), widgets::action("Back"))
                        .clicked()
                        && let Some(previous) = self.history.last()
                    {
                        go = Some((previous.clone(), Travel::Back));
                    }
                    if ui
                        .add_enabled(
                            !busy && request != &self.home,
                            widgets::action(if apple {
                                "Images"
                            } else if managed == Some(Managed::Wasm) {
                                "Functions"
                            } else if self.home.screen == Screen::JvmMethods
                                || managed == Some(Managed::Cil)
                            {
                                "Methods"
                            } else if archive {
                                "Members"
                            } else {
                                "Classes"
                            }),
                        )
                        .clicked()
                    {
                        go = Some((self.home.clone(), Travel::Forward));
                    }
                    if archive
                        && !package
                        && ui
                            .add_enabled(!busy, widgets::action("APK analysis"))
                            .clicked()
                    {
                        go = Some((
                            self.home.source.request(Screen::Package { advance: false }),
                            Travel::Forward,
                        ));
                    }
                    if dex
                        && request.source.member.is_some()
                        && request.screen != Screen::Classes
                        && ui.add_enabled(!busy, widgets::action("Classes")).clicked()
                    {
                        go = Some((request.source.request(Screen::Classes), Travel::Forward));
                    }
                    if dex
                        && !sweep
                        && ui
                            .add_enabled(!busy, widgets::action("DEX sweep"))
                            .clicked()
                    {
                        go = Some((
                            request.source.request(Screen::Sweep {
                                sweep_id: None,
                                advance: false,
                            }),
                            Travel::Forward,
                        ));
                    }
                    if let Some(kind) = managed {
                        if !sweep
                            && self.managed_count.is_some()
                            && ui
                                .add_enabled(!busy, widgets::action(kind.sweep()))
                                .clicked()
                        {
                            go = Some((
                                self.home.source.request(Screen::ManagedSweep {
                                    kind,
                                    sweep_id: None,
                                    advance: false,
                                }),
                                Travel::Forward,
                            ));
                        }
                        if kind == Managed::Wasm {
                            for (caption, imports) in [("Imports", true), ("Exports", false)] {
                                if ui.add_enabled(!busy, widgets::action(caption)).clicked() {
                                    go = Some((
                                        self.home.source.request(Screen::WasmLinks { imports }),
                                        Travel::Forward,
                                    ));
                                }
                            }
                        }
                    }
                    if jvm
                        && code
                        && self.home.screen != Screen::JvmMethods
                        && ui.add_enabled(!busy, widgets::action("Methods")).clicked()
                    {
                        go = Some((request.source.request(Screen::JvmMethods), Travel::Forward));
                    }
                    if jvm
                        && !sweep
                        && ui
                            .add_enabled(!busy, widgets::action("JVM sweep"))
                            .clicked()
                    {
                        let sweep_id = match &self.home.screen {
                            Screen::JvmClasses { sweep_id } => Some(sweep_id.clone()),
                            _ => None,
                        };
                        go = Some((
                            self.home.source.request(Screen::JvmSweep {
                                sweep_id,
                                advance: false,
                            }),
                            Travel::Forward,
                        ));
                    }
                    if image {
                        for (caption, swift) in
                            [("Objective-C classes", false), ("Swift types", true)]
                        {
                            if ui.add_enabled(!busy, widgets::action(caption)).clicked() {
                                go = Some((
                                    request.source.request(Screen::AppleTypes { swift }),
                                    Travel::Forward,
                                ));
                            }
                        }
                    }
                    if sweep || package || apple && !code {
                        if ui.add_enabled(!busy, widgets::action("Refresh")).clicked() {
                            go = Some((request.clone(), Travel::Replace));
                        }
                        if self.page.pending > 0
                            && !busy
                            && ui
                                .add(widgets::primary(if package {
                                    "Run this window"
                                } else {
                                    "Run remaining"
                                }))
                                .clicked()
                        {
                            self.running = true;
                            ui.ctx().request_repaint();
                        }
                    }
                    if busy {
                        ui.spinner();
                        if self.running {
                            if ui.add(widgets::action("Pause after slice")).clicked() {
                                self.running = false;
                            }
                        } else if ui.add(widgets::action("Cancel read")).clicked() {
                            self.remote.cancel();
                        }
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    if let Some(kind) = managed {
                        let hint = if kind == Managed::Cil {
                            "Token, e.g. 0x06000001"
                        } else {
                            "Function index"
                        };
                        let input = ui.add(
                            egui::TextEdit::singleline(&mut self.search)
                                .hint_text(hint)
                                .char_limit(16)
                                .desired_width(164.0),
                        );
                        let selector = self
                            .managed_count
                            .and_then(|total| kind.parse(&self.search, total));
                        let enter =
                            input.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        let open =
                            ui.add_enabled(!busy && selector.is_some(), widgets::action("Open"));
                        if !busy
                            && (enter || open.clicked())
                            && let Some(selector) = selector
                        {
                            go = Some((
                                self.home.source.request(kind.code(selector, None)),
                                Travel::Forward,
                            ));
                        }
                    } else if !apple && !jvm {
                        let input = ui.add(
                            egui::TextEdit::singleline(&mut self.search)
                                .hint_text("Exact method name")
                                .char_limit(256)
                                .desired_width(ui.available_width().clamp(80.0, 320.0) * 0.8),
                        );
                        let can_search =
                            !busy && (1..=256).contains(&self.search.encode_utf16().count());
                        let enter =
                            input.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        let search = ui.add_enabled(
                            can_search,
                            widgets::action(if archive { "Search APK" } else { "Search DEX" }),
                        );
                        if can_search && (enter || search.clicked()) {
                            go = Some((
                                self.home.source.request(Screen::Search {
                                    name: self.search.clone(),
                                    member_offset: None,
                                }),
                                Travel::Forward,
                            ));
                        }
                    }
                    if !image && let Some(name) = &request.source.member {
                        ui.add(egui::Label::new(text::caption(name)).truncate())
                            .on_hover_text(name);
                    }
                });
                widgets::rule(ui);
                ui.horizontal_wrapped(|ui| {
                    let color = match self.page.status {
                        Status::Complete => DARK.ok,
                        Status::Failed => DARK.bad,
                        Status::Partial | Status::Unsupported => DARK.warn,
                        _ => DARK.text_muted,
                    };
                    ui.label(text::subheader(self.page.status.label()).color(color));
                    ui.add(egui::Label::new(text::header(&self.page.title)).truncate())
                        .on_hover_text(&self.page.title);
                });
                ui.horizontal_wrapped(|ui| {
                    let total = self.page.total;
                    let start = request.offset + usize::from(total != 0);
                    let end = request.offset + self.page.rows.len();
                    let range = if matches!(request.screen, Screen::Jni { .. }) {
                        format!("Declaration {start} of {total}")
                    } else {
                        format!("{start}–{end} of {total}")
                    };
                    ui.label(text::caption(range));
                    if let Some(next) = &self.page.next
                        && ui
                            .add_enabled(!busy, widgets::action("Next page"))
                            .clicked()
                    {
                        go = Some((next.clone(), Travel::Forward));
                    }
                    if let Some(next) = &self.page.next_window
                        && ui
                            .add_enabled(
                                !busy,
                                widgets::action(
                                    if matches!(next.screen, Screen::JvmHandlers { .. }) {
                                        "Exception table"
                                    } else if matches!(
                                        next.screen,
                                        Screen::ManagedCode {
                                            kind: Managed::Cil,
                                            ..
                                        }
                                    ) {
                                        "Control flow"
                                    } else if matches!(
                                        next.screen,
                                        Screen::ManagedCode {
                                            kind: Managed::Wasm,
                                            ..
                                        }
                                    ) {
                                        "Operators"
                                    } else if image {
                                        "Native functions"
                                    } else if package {
                                        "JNI matches"
                                    } else {
                                        "Next members"
                                    },
                                ),
                            )
                            .clicked()
                    {
                        go = Some((next.clone(), Travel::Forward));
                    }
                    if ui
                        .add(widgets::small_action(
                            if apple && request.source.member.is_some() {
                                "Copy image ID"
                            } else if jvm && request.source.member.is_some() {
                                "Copy class ID"
                            } else {
                                "Copy file ID"
                            },
                        ))
                        .on_hover_text(&request.source.id)
                        .clicked()
                    {
                        ui.ctx().copy_text(request.source.id.clone());
                    }
                    if let Screen::JniCode {
                        export,
                        pin: Some(pin),
                    } = &request.screen
                        && ui
                            .add_enabled(!busy, widgets::action("Native code"))
                            .clicked()
                    {
                        go = Some((
                            request.source.request(Screen::NativeCode {
                                address: export.address.clone(),
                                pin: pin.clone(),
                            }),
                            Travel::Forward,
                        ));
                    }
                    let pin = match &request.screen {
                        Screen::Code { pin: Some(pin), .. }
                        | Screen::JvmCode { pin: Some(pin), .. }
                        | Screen::ManagedCode { pin: Some(pin), .. }
                        | Screen::JvmHandlers { pin, .. }
                        | Screen::JniCode { pin: Some(pin), .. }
                        | Screen::NativeCode { pin, .. } => Some(("Copy artifact ID", pin)),
                        Screen::Binding { pin, .. } => Some(("Copy binding ID", pin)),
                        Screen::Resources { pin, .. } => Some(("Copy resource ID", pin)),
                        Screen::NativeSweep { pin, .. }
                        | Screen::JvmClasses { sweep_id: pin }
                        | Screen::ManagedSweep {
                            sweep_id: Some(pin),
                            ..
                        }
                        | Screen::JvmSweep {
                            sweep_id: Some(pin),
                            ..
                        } => Some(("Copy sweep ID", pin)),
                        Screen::Sweep {
                            sweep_id: Some(pin),
                            ..
                        } => Some(("Copy sweep ID", pin)),
                        _ => None,
                    };
                    if let Some((caption, id)) = pin
                        && ui
                            .add(widgets::small_action(caption))
                            .on_hover_text(id)
                            .clicked()
                    {
                        ui.ctx().copy_text(id.clone());
                    }
                });
                if let Some(message) = &self.error {
                    ui.label(text::ui(text::display_label(message)).color(DARK.bad));
                }
                widgets::rule(ui);
                egui::ScrollArea::vertical()
                    .id_salt(("dex-page", self.revision))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for note in &self.page.notes {
                            ui.label(text::caption(note).color(DARK.text_muted));
                        }
                        if self.page.rows.is_empty() {
                            let message = match &request.screen {
                                Screen::AppleImage { .. } => {
                                    "No library dependencies on this page."
                                }
                                Screen::Apple => "No Apple images on this page.",
                                Screen::Search { .. } => {
                                    "No exact matches in the members searched."
                                }
                                Screen::ManagedCode { evidence: true, .. } => {
                                    "No evidence rows were saved."
                                }
                                Screen::ManagedCode {
                                    evidence: false, ..
                                } => "No pseudocode rows were saved.",
                                Screen::Code { .. } | Screen::JvmCode { .. } => {
                                    "No pseudocode rows were saved for this method."
                                }
                                Screen::JniCode { .. } => {
                                    "Open Native code to inspect the original pseudocode."
                                }
                                _ => "No entries on this page.",
                            };
                            ui.label(text::ui(message).color(DARK.text_muted));
                        }
                        for (index, row) in self.page.rows.iter().enumerate() {
                            ui.push_id(index, |ui| {
                                if code {
                                    let detail =
                                        text::code_meta(&row.detail).color(DARK.text_muted);
                                    if let Some(next) = &row.next
                                        && matches!(next.screen, Screen::JvmSwitch { .. })
                                    {
                                        ui.add(egui::Label::new(detail).truncate())
                                            .on_hover_text(&row.detail);
                                        if ui
                                            .add_enabled(
                                                !busy,
                                                widgets::action("View switch cases"),
                                            )
                                            .clicked()
                                        {
                                            go = Some((next.clone(), Travel::Forward));
                                        }
                                    } else {
                                        ui.label(detail);
                                    }
                                    ui.add(
                                        egui::Label::new(text::code(&row.label))
                                            .wrap()
                                            .selectable(true),
                                    );
                                } else {
                                    if let Some(next) = &row.next {
                                        let button = egui::Button::new(text::code(&row.label))
                                            .frame_when_inactive(false)
                                            .truncate();
                                        if ui
                                            .add_enabled(!busy, button)
                                            .on_hover_text(&row.label)
                                            .clicked()
                                        {
                                            go = Some((next.clone(), Travel::Forward));
                                        }
                                    } else {
                                        ui.add(egui::Label::new(text::code(&row.label)).truncate())
                                            .on_hover_text(&row.label);
                                    }
                                    ui.add(
                                        egui::Label::new(
                                            text::caption(&row.detail).color(DARK.text_muted),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(&row.detail);
                                }
                                ui.add_space(tokens::S3);
                            });
                        }
                    });
                if let Some((target, travel)) = go {
                    self.running = false;
                    self.request(worker, ui.ctx(), target, travel);
                }
            });
    }
}

#[cfg(test)]
#[path = "managed_tests.rs"]
mod managed_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AppState;
    use crate::worker::{Event, ServerSettings};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    fn classes() -> Page {
        let request = Request::root("a".repeat(64), false);
        request.read(None, &mut |_,_| Ok(serde_json::json!({
            "binary_id":"a".repeat(64),"observed":{"kind":"dex","dex":{
                "header":{"version":"041"},"status":"partial","classes":{
                    "items":[{"index":0,"class_def_offset":156,"descriptor":{"value":"LWidget;"}}],
                    "start":0,"total":1
                }
            }}
        }))).unwrap()
    }

    pub(super) fn frame(browser: &mut Browser, worker: &Worker, width: f32) -> Vec<String> {
        let ctx = Context::default();
        crate::theme::install(&ctx);
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(width, 700.0),
            )),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input.clone(), |ui| browser.show(ui, worker));
        output.textures_delta.clear();
        let output = ctx.run_ui(input, |ui| browser.show(ui, worker));
        output
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn the_android_page_ignores_a_stale_open_and_keeps_the_last_good_page_on_error() {
        let mut state = AppState::default();
        state.begin_open("first".into(), 1);
        state.begin_open("current".into(), 2);
        let opened = |generation| Event::DexOpened {
            generation,
            page: Box::new(classes()),
            elapsed: Duration::ZERO,
        };
        state.apply(opened(1));
        assert!(state.binary.as_ref().unwrap().dex.is_none());
        state.apply(opened(2));
        let binary = state.binary.as_mut().unwrap();
        assert!(binary.functions.is_empty() && !binary.loading);
        let browser = binary.dex.as_mut().unwrap();
        browser.receive(Err("Damaged member".into()));
        assert_eq!(browser.page.rows[0].label, "LWidget;");
        let (worker, _) = Worker::new(|| {});
        for width in [420.0, 1200.0] {
            let lines = frame(browser, &worker, width);
            for expected in ["LWidget;", "DEX sweep", "Damaged member", "Search DEX"] {
                assert!(
                    lines.iter().any(|s| s.contains(expected)),
                    "{width} {expected} {lines:?}"
                );
            }
        }
    }

    fn open_state(
        worker: &Worker,
        events: &std::sync::mpsc::Receiver<Event>,
        path: &Path,
        store: &Path,
    ) -> AppState {
        let settings = ServerSettings {
            executable: PathBuf::from(std::env::var_os("ZDA_GUI_MCP").expect("set ZDA_GUI_MCP")),
            store: store.to_owned(),
            jobs: None,
        };
        let mut state = AppState::default();
        let generation = worker.open(settings, path.into());
        state.begin_open(path.into(), generation);
        loop {
            let event = events
                .recv_timeout(Duration::from_secs(60))
                .expect("no GUI response");
            let done = matches!(
                event,
                Event::DexOpened { .. }
                    | Event::FunctionsFailed { .. }
                    | Event::FunctionsDone { .. }
            );
            state.apply(event);
            if done {
                break;
            }
        }
        state
    }

    pub(super) fn open(
        worker: &Worker,
        events: &std::sync::mpsc::Receiver<Event>,
        path: &Path,
        store: &Path,
    ) -> AppState {
        let state = open_state(worker, events, path, store);
        let binary = state.binary.as_ref().unwrap();
        assert!(binary.dex.is_some(), "{:?}", binary.error);
        state
    }

    pub(super) fn navigate(browser: &mut Browser, worker: &Worker, ctx: &Context, target: Request) {
        browser.request(worker, ctx, target, Travel::Forward);
        wait_for_page(browser, worker, ctx);
    }

    pub(super) fn wait_for_page(browser: &mut Browser, worker: &Worker, ctx: &Context) {
        let started = Instant::now();
        while browser.busy() {
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "navigation timed out"
            );
            browser.poll(ctx, worker);
            if browser.busy() {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        assert!(browser.error.is_none(), "{:?}", browser.error);
    }

    #[test]
    #[ignore = "requires ZDA_GUI_MCP and ZDA_GUI_JVM_HANDLERS from jvm-locals/check_handlers.py"]
    fn live_jvm_handlers_read_every_saved_row_from_the_same_method() {
        let dir = tempfile::tempdir().unwrap();
        let class = PathBuf::from(
            std::env::var_os("ZDA_GUI_JVM_HANDLERS").expect("set ZDA_GUI_JVM_HANDLERS"),
        );
        let (worker, events) = Worker::new(|| {});
        worker.set_private_session(true);
        let ctx = Context::default();
        let mut browser = open(&worker, &events, &class, &dir.path().join("store"))
            .binary
            .unwrap()
            .dex
            .unwrap();
        let request = browser.page.rows[1].next.clone().unwrap();
        navigate(&mut browser, &worker, &ctx, request);
        assert_eq!(browser.page.status, Status::Complete);
        let Screen::JvmCode { pin: Some(pin), .. } = browser.page.request.screen.clone() else {
            panic!("expected a pinned method");
        };
        for width in [420., 1200.] {
            let visible = frame(&mut browser, &worker, width);
            assert!(
                visible.iter().any(|s| s.contains("Exception table")),
                "{width} {visible:?}"
            );
        }
        let target = browser.page.next_window.clone().unwrap();
        navigate(&mut browser, &worker, &ctx, target);
        let mut seen = 0;
        loop {
            assert!(
                matches!(&browser.page.request.screen,Screen::JvmHandlers{pin:id,method:1,..} if id==&pin)
            );
            assert_eq!(browser.page.total, 132);
            assert_eq!(browser.page.request.offset, seen);
            for row in &browser.page.rows {
                assert!(row.label.contains("catch java/lang/ArithmeticException"));
                assert!(row.detail.starts_with(&format!("Entry #{seen}  ")));
                seen += 1;
            }
            let Some(next) = browser.page.next.clone() else {
                break;
            };
            assert_eq!(next.offset, seen);
            navigate(&mut browser, &worker, &ctx, next);
        }
        assert_eq!(seen, 132);
        for width in [420., 1200.] {
            let visible = frame(&mut browser, &worker, width);
            assert!(
                visible.iter().any(|s| s.contains("Copy artifact ID")),
                "{width} {visible:?}"
            );
        }
    }

    #[test]
    #[ignore = "requires ZDA_GUI_MCP and ZDA_GUI_JVM_SWITCH from jvm-locals/check_switches.py"]
    fn live_jvm_switches_follow_all_pages_from_the_pinned_method() {
        let dir = tempfile::tempdir().unwrap();
        let class =
            PathBuf::from(std::env::var_os("ZDA_GUI_JVM_SWITCH").expect("set ZDA_GUI_JVM_SWITCH"));
        let (worker, events) = Worker::new(|| {});
        worker.set_private_session(true);
        let ctx = Context::default();
        let store = dir.path().join("store");
        for (method, total, first, last) in [
            (1, 257, "-128 →", "128 →"),
            (2, 131, "-2147483648 →", "2147483647 →"),
        ] {
            let mut browser = open(&worker, &events, &class, &store)
                .binary
                .unwrap()
                .dex
                .unwrap();
            let request = browser.page.rows[method].next.clone().unwrap();
            navigate(&mut browser, &worker, &ctx, request);
            assert!(matches!(
                browser.page.request.screen,
                Screen::JvmCode { pin: Some(_), .. }
            ));
            assert_eq!(browser.page.status, Status::Partial);
            for width in [420., 1200.] {
                let visible = frame(&mut browser, &worker, width);
                assert!(
                    visible.iter().any(|s| s.contains("View switch cases")),
                    "{width} {visible:?}"
                );
            }
            let target = browser
                .page
                .rows
                .iter()
                .find_map(|r| r.next.clone())
                .unwrap();
            assert!(matches!(target.screen, Screen::JvmSwitch { pc: 1, .. }));
            navigate(&mut browser, &worker, &ctx, target);
            assert_eq!(browser.page.total, total);
            assert!(browser.page.notes[0].contains("default →"));
            assert!(browser.page.rows[0].label.starts_with(first));
            let mut seen = browser.page.rows.len();
            while let Some(next) = browser.page.next.clone() {
                assert_eq!(next.offset, seen);
                navigate(&mut browser, &worker, &ctx, next);
                seen += browser.page.rows.len();
            }
            assert_eq!(seen, total);
            assert!(browser.page.rows.last().unwrap().label.starts_with(last));
            assert!(
                frame(&mut browser, &worker, 1200.)
                    .iter()
                    .any(|s| s.contains("default →"))
            );
        }
    }

    #[test]
    #[ignore = "requires ZDA_GUI_MCP and ZDA_GUI_JVM_SAMPLES from jvm-locals"]
    fn live_jvm_classes_archives_and_pins() {
        let dir = tempfile::tempdir().unwrap();
        let root = PathBuf::from(
            std::env::var_os("ZDA_GUI_JVM_SAMPLES").expect("set ZDA_GUI_JVM_SAMPLES"),
        );
        let (worker, events) = Worker::new(|| {});
        worker.set_private_session(true);
        let ctx = Context::default();
        let store = dir.path().join("store");
        let visit = |browser: &mut Browser, index: usize| {
            let target = browser.page.rows[index].next.clone().unwrap();
            navigate(browser, &worker, &ctx, target);
        };
        let next = |browser: &mut Browser| {
            let target = browser.page.next.clone().expect("next page");
            navigate(browser, &worker, &ctx, target);
        };
        let load = |name: &str| {
            open(&worker, &events, &root.join(name), &store)
                .binary
                .unwrap()
                .dex
                .unwrap()
        };

        let mut class = load("Page.class");
        assert!(class.jvm());
        assert_eq!(class.page.total, 32);
        for width in [420.0, 1200.0] {
            let visible = frame(&mut class, &worker, width);
            for expected in ["JVM sweep", "first(I)I", "Next page", "Copy file ID"] {
                assert!(
                    visible.iter().any(|line| line.contains(expected)),
                    "{width} {expected} {visible:?}"
                );
            }
            assert!(
                !visible
                    .iter()
                    .any(|line| line.contains("DEX") || line.contains("Android"))
            );
        }
        next(&mut class);
        assert_eq!(class.page.request.offset, 24);
        assert_eq!(class.page.rows.last().unwrap().label, "p29()I");
        let home = class.home.clone();
        navigate(&mut class, &worker, &ctx, home);
        visit(&mut class, 1);
        assert_eq!(class.page.status, Status::Complete);
        assert_eq!(class.page.total, 61);
        let Screen::JvmCode {
            pin: Some(first),
            method: 1,
            pc: 0,
        } = class.page.request.screen.clone()
        else {
            panic!("missing JVM artifact or initial bytecode offset")
        };
        next(&mut class);
        next(&mut class);
        assert!(
            matches!(&class.page.request.screen, Screen::JvmCode {pin:Some(pin),method:1,pc:144} if pin==&first)
        );
        assert_eq!(class.page.request.offset, 48);
        assert!(class.page.next.is_none());
        assert!(class.page.rows.last().unwrap().detail.contains("ireturn"));

        let mut bad = load("unassigned/LocalProbe.class");
        visit(&mut bad, 1);
        assert_eq!(bad.page.status, Status::Failed);
        assert!(bad.page.notes.iter().any(|line| line.contains("local 1")));
        assert!(bad.page.rows.iter().any(|row| row.label.contains("opaque")));
        let mut forms = load("java17-plain/LocalForms.class");
        let no_body = forms
            .page
            .rows
            .iter()
            .position(|r| r.detail.contains("no Code"))
            .unwrap();
        visit(&mut forms, no_body);
        assert_eq!(forms.page.status.label(), "absent");
        assert!(forms.page.rows.is_empty());

        let mut jar = load("local-paths.jar");
        assert_eq!(jar.page.total, 6);
        let Screen::JvmClasses { sweep_id } = jar.home.screen.clone() else {
            panic!("expected archive")
        };
        let first = jar.page.rows[1].next.clone().unwrap();
        let variant = jar.page.rows[4].next.clone().unwrap();
        assert_ne!(first.source.id, variant.source.id);
        assert!(
            variant
                .source
                .member
                .as_deref()
                .unwrap()
                .contains("versions/17")
        );
        navigate(&mut jar, &worker, &ctx, variant.clone());
        assert_eq!(jar.page.total, 9);
        visit(&mut jar, 5);
        assert_eq!(jar.page.status, Status::Complete);
        assert!(
            jar.page
                .notes
                .iter()
                .any(|n| n.contains("ArithmeticException")),
            "{:?}",
            jar.page.notes
        );
        let handler = jar.page.request.clone();
        let sweep = jar.home.source.request(Screen::JvmSweep {
            sweep_id: Some(sweep_id.clone()),
            advance: false,
        });
        navigate(&mut jar, &worker, &ctx, sweep.clone());
        assert_eq!(jar.page.pending, 42);
        jar.running = true;
        wait_for_page(&mut jar, &worker, &ctx);
        assert_eq!(jar.page.pending, 0);
        assert!(
            jar.page
                .notes
                .iter()
                .any(|n| n.contains("38 complete") && n.contains("4 unsupported"))
        );
        next(&mut jar);
        let index = jar
            .page
            .rows
            .iter()
            .position(|r| {
                r.next
                    .as_ref()
                    .is_some_and(|p| p.source.id == handler.source.id && p.screen == handler.screen)
            })
            .unwrap();
        visit(&mut jar, index);
        assert_eq!(jar.page.request.screen, handler.screen);
        let mut reopened = load("local-paths.jar");
        assert_eq!(reopened.home, jar.home);
        navigate(&mut reopened, &worker, &ctx, sweep);
        assert_eq!(reopened.page.pending, 0);

        let direct = load("java17-plain/LocalPaths.class").home.source.id.clone();
        for sample in ["single.zip", "single.jmod"] {
            let mut archive = load(sample);
            assert_eq!(archive.page.total, 1);
            visit(&mut archive, 0);
            assert_eq!(archive.page.total, 9);
            assert_eq!(archive.page.request.source.id, direct);
        }
        let mut mixed = load("mixed.zip");
        assert_eq!(mixed.page.status, Status::Partial);
        assert_eq!(mixed.page.total, 26);
        assert!(mixed.page.rows[0].next.is_none());
        let good = mixed.page.rows[1].next.clone().unwrap();
        next(&mut mixed);
        assert_eq!(mixed.page.rows.len(), 2);
        let late = mixed.page.rows[1].next.clone().unwrap();
        assert_eq!(late.source.id, good.source.id);
        assert_ne!(late.source.member, good.source.member);
        visit(&mut mixed, 1);
        assert_eq!(mixed.page.total, 9);
    }

    #[test]
    #[ignore = "requires ZDA_GUI_MCP and the generated ZDA_GUI_DEX_CORPUS"]
    fn live_android_browser_against_staged_files_and_the_real_server() {
        let dir = tempfile::tempdir().unwrap();
        let corpus =
            PathBuf::from(std::env::var_os("ZDA_GUI_DEX_CORPUS").expect("set ZDA_GUI_DEX_CORPUS"));
        let (worker, events) = Worker::new(|| {});
        worker.set_private_session(true);
        let ctx = Context::default();
        let store = dir.path().join("store");
        let mut state = open(
            &worker,
            &events,
            &corpus.join("041-split/classes.dex"),
            &store,
        );
        let browser = state.binary.as_mut().unwrap().dex.as_mut().unwrap();
        assert_eq!(browser.page.total, 2);
        let peer = browser
            .page
            .rows
            .iter()
            .find(|r| r.label == "LPeer;")
            .unwrap()
            .next
            .clone()
            .unwrap();
        navigate(browser, &worker, &ctx, peer);
        let target = browser
            .page
            .rows
            .iter()
            .find(|r| r.label.contains("mix("))
            .unwrap()
            .next
            .clone()
            .unwrap();
        navigate(browser, &worker, &ctx, target);
        assert_eq!(browser.page.status, Status::Complete);
        assert!(
            browser
                .page
                .rows
                .iter()
                .any(|r| r.label.contains("xor_int"))
        );
        assert!(
            frame(browser, &worker, 1100.0)
                .iter()
                .any(|s| s.contains("xor_int"))
        );
        let sweep = browser.home.source.request(Screen::Sweep {
            sweep_id: None,
            advance: false,
        });
        navigate(browser, &worker, &ctx, sweep);
        assert_eq!(browser.page.total, 16);
        browser.running = true;
        let started = Instant::now();
        while browser.busy() {
            assert!(started.elapsed() < Duration::from_secs(60));
            browser.poll(&ctx, &worker);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(browser.error.is_none(), "{:?}", browser.error);
        assert_eq!(browser.page.pending, 0);
        assert!(browser.page.notes[0].contains("15 complete"));
        let refresh = browser.page.request.clone();
        navigate(browser, &worker, &ctx, refresh);
        let row = browser
            .page
            .rows
            .iter()
            .find(|r| r.label.contains("absent"))
            .unwrap()
            .next
            .clone()
            .unwrap();
        navigate(browser, &worker, &ctx, row);
        assert!(browser.page.rows.is_empty());
        assert_eq!(browser.page.status.label(), "absent");
        drop(state);

        let mut state = open(&worker, &events, &corpus.join("members.apk"), &store);
        let browser = state.binary.as_mut().unwrap().dex.as_mut().unwrap();
        assert_eq!(browser.page.total, 3);
        let child = browser.page.rows[0].next.clone().unwrap();
        navigate(browser, &worker, &ctx, child);
        assert_eq!(
            browser.page.request.source.member.as_deref(),
            Some("classes3.dex")
        );
        let find = browser.home.source.request(Screen::Search {
            name: "mix".into(),
            member_offset: None,
        });
        navigate(browser, &worker, &ctx, find);
        assert_eq!(browser.page.total, 4);
        assert_eq!(browser.page.status, Status::Partial);
        assert!(
            browser
                .page
                .notes
                .iter()
                .any(|n| n.contains("classes2.dex"))
        );
        let from_apk = browser.page.rows[3].next.clone().unwrap();
        navigate(browser, &worker, &ctx, from_apk);
        assert!(
            browser
                .page
                .rows
                .iter()
                .any(|r| r.label.contains("xor_int"))
        );
        worker.stop_server();
    }

    #[test]
    #[ignore = "requires ZDA_GUI_MCP and ZDA_GUI_APK_FIXTURE from the JNI comparison"]
    fn live_apk_package_members_bindings_and_native_pins() {
        let dir = tempfile::tempdir().unwrap();
        let apk = PathBuf::from(
            std::env::var_os("ZDA_GUI_APK_FIXTURE").expect("set ZDA_GUI_APK_FIXTURE"),
        );
        let (worker, events) = Worker::new(|| {});
        worker.set_private_session(true);
        let ctx = Context::default();
        let mut state = open(&worker, &events, &apk, &dir.path().join("store"));
        let browser = state.binary.as_mut().unwrap().dex.as_mut().unwrap();
        let package = browser
            .home
            .source
            .request(Screen::Package { advance: false });
        navigate(browser, &worker, &ctx, package.clone());
        assert_eq!(browser.page.total, 8);
        assert_eq!(browser.page.pending, 63);
        assert_eq!(browser.page.status, Status::Partial);
        let target = |name: &str| {
            browser
                .page
                .rows
                .iter()
                .find(|r| r.label == name)
                .unwrap()
                .next
                .clone()
                .unwrap()
        };
        let manifest = target("AndroidManifest.xml");
        let resources = target("resources.arsc");
        let native = target("lib/arm64-v8a/libprobe.so");
        let jni = browser.page.next_window.clone().unwrap();
        for width in [420.0, 1200.0] {
            assert!(
                frame(browser, &worker, width)
                    .iter()
                    .any(|s| s.contains("AndroidManifest"))
            );
        }
        navigate(browser, &worker, &ctx, manifest);
        assert_eq!(browser.page.total, 17);
        assert!(
            browser
                .page
                .notes
                .iter()
                .any(|s| s.contains("zword.fixture"))
        );
        assert!(
            browser
                .page
                .rows
                .iter()
                .any(|r| r.label.contains("0x7f010000"))
        );
        navigate(browser, &worker, &ctx, resources);
        assert_eq!(browser.page.total, 14);
        assert!(
            browser
                .page
                .rows
                .iter()
                .any(|r| r.label.contains("Zword JNI probe"))
        );
        navigate(browser, &worker, &ctx, jni);
        assert_eq!(browser.page.total, 10);
        assert_eq!(browser.page.rows.len(), 4);
        let next = browser.page.next.clone().unwrap();
        let binding = browser.page.rows[0].next.clone().unwrap();
        navigate(browser, &worker, &ctx, binding);
        assert_eq!(browser.page.status, Status::Complete);
        assert!(
            browser
                .page
                .rows
                .iter()
                .any(|r| r.detail.contains("Java_zword_fixture_"))
        );
        let typed = browser
            .page
            .rows
            .iter()
            .find(|r| r.label == "View typed JNI code")
            .unwrap()
            .next
            .clone()
            .unwrap();
        navigate(browser, &worker, &ctx, typed);
        assert_eq!(browser.page.status, Status::Complete);
        assert_eq!(browser.page.total, 3);
        assert!(browser.page.rows[0].label.contains("JNIEnv*"));
        assert!(browser.page.rows[1].label.contains("return"));
        assert!(browser.page.rows[1].detail.contains("native line"));
        let selected = &browser.page.request;
        let Screen::JniCode {
            export,
            pin: Some(artifact),
        } = &selected.screen
        else {
            panic!("JNI view did not retain the original native pin");
        };
        let raw = selected.source.request(Screen::NativeCode {
            address: export.address.clone(),
            pin: artifact.clone(),
        });
        let saved = selected.clone();
        for width in [420.0, 1200.0] {
            let visible = frame(browser, &worker, width);
            assert!(visible.iter().any(|s| s.contains("Native code")));
        }
        navigate(browser, &worker, &ctx, raw);
        assert!(browser.page.rows[0].label.starts_with("uint64_t"));
        navigate(browser, &worker, &ctx, saved);
        assert!(browser.page.rows[0].label.contains("JNIEnv*"));
        navigate(browser, &worker, &ctx, next);
        assert_eq!(browser.page.request.offset, 1);
        navigate(browser, &worker, &ctx, native);
        assert_eq!(browser.page.pending, 9);
        browser.running = true;
        let started = Instant::now();
        while browser.busy() {
            assert!(started.elapsed() < Duration::from_secs(60));
            browser.poll(&ctx, &worker);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(browser.error.is_none(), "{:?}", browser.error);
        assert_eq!(browser.page.pending, 0);
        let code = browser
            .page
            .rows
            .iter()
            .find(|r| r.label.ends_with("_mix"))
            .unwrap()
            .next
            .clone()
            .unwrap();
        navigate(browser, &worker, &ctx, code);
        assert!(browser.page.rows.iter().any(|r| r.label.contains("return")));
        navigate(browser, &worker, &ctx, package);
        assert_eq!(browser.page.pending, 54);
        worker.stop_server();
    }

    #[test]
    #[ignore = "requires ZDA_GUI_MCP and ZDA_GUI_APPLE_SAMPLES from the runtime comparison"]
    fn live_apple_images_metadata_sweeps_and_universal_selection() {
        let dir = tempfile::tempdir().unwrap();
        let root = PathBuf::from(
            std::env::var_os("ZDA_GUI_APPLE_SAMPLES").expect("set ZDA_GUI_APPLE_SAMPLES"),
        );
        let (worker, events) = Worker::new(|| {});
        worker.set_private_session(true);
        let ctx = Context::default();
        let store = dir.path().join("store");
        let ipa = root.join("Bearings.ipa");
        let mut state = open(&worker, &events, &ipa, &store);
        let browser = state.binary.as_mut().unwrap().dex.as_mut().unwrap();
        assert!(browser.apple());
        assert_eq!(browser.page.total, 4);
        assert_eq!(browser.page.status, Status::Partial);
        let parent = browser.home.source.id.clone();
        for width in [420.0, 1200.0] {
            let visible = frame(browser, &worker, width);
            assert!(
                visible.iter().any(|n| n.contains("Bearings.app")),
                "{visible:?}"
            );
            assert!(
                !visible
                    .iter()
                    .any(|n| n.contains("Search DEX") || n.contains("APK analysis"))
            );
        }
        let main = browser.page.rows[0].next.clone().unwrap();
        let framework = browser.page.rows[2].next.clone().unwrap();
        let library = browser.page.rows[1].next.clone().unwrap();
        navigate(browser, &worker, &ctx, main);
        assert_eq!(browser.page.rows.len(), 2);
        assert!(browser.page.rows[0].detail.contains("_rotated"));
        assert!(browser.page.rows[1].detail.contains("_gauge"));
        let matched = browser.page.rows[0].next.clone().unwrap();
        assert_eq!(matched.source.id, framework.source.id);
        assert_eq!(matched.screen, framework.screen);
        navigate(browser, &worker, &ctx, matched);
        assert!(browser.page.notes.iter().any(|n| n.contains("7 types")));
        for width in [420.0, 1200.0] {
            let visible = frame(browser, &worker, width);
            for expected in [
                "Objective-C classes",
                "Swift types",
                "Native functions",
                "Copy image ID",
            ] {
                assert!(
                    visible.iter().any(|n| n.contains(expected)),
                    "{expected} {visible:?}"
                );
            }
        }
        navigate(
            browser,
            &worker,
            &ctx,
            framework
                .source
                .request(Screen::AppleTypes { swift: false }),
        );
        assert_eq!(browser.page.total, 1);
        assert_eq!(browser.page.rows[0].label, "ZWCompass");
        let class = browser.page.rows[0].next.clone().unwrap();
        navigate(browser, &worker, &ctx, class);
        assert_eq!(browser.page.total, 3);
        let method = browser
            .page
            .rows
            .iter()
            .find(|r| r.label.contains("quarter"))
            .unwrap()
            .next
            .clone()
            .unwrap();
        navigate(browser, &worker, &ctx, method);
        assert!(matches!(
            browser.page.request.screen,
            Screen::NativeCode { .. }
        ));
        assert!(!browser.page.rows.is_empty());
        navigate(
            browser,
            &worker,
            &ctx,
            framework.source.request(Screen::AppleTypes { swift: true }),
        );
        assert_eq!(browser.page.total, 7);
        let accessor = browser
            .page
            .rows
            .iter()
            .find(|r| r.label == "Directions.Compass")
            .unwrap()
            .next
            .clone()
            .unwrap();
        navigate(browser, &worker, &ctx, accessor);
        assert!(matches!(
            browser.page.request.screen,
            Screen::NativeCode { .. }
        ));
        assert_eq!(browser.page.request.source.id, framework.source.id);
        navigate(browser, &worker, &ctx, library);
        let sweep = browser.page.next_window.clone().unwrap();
        navigate(browser, &worker, &ctx, sweep);
        assert!(matches!(
            browser.page.request.screen,
            Screen::NativeSweep { .. }
        ));
        assert_eq!(browser.page.pending, 1);
        browser.running = true;
        wait_for_page(browser, &worker, &ctx);
        assert_eq!(browser.page.pending, 0);
        assert!(
            browser.page.rows[0].detail.contains("graph complete"),
            "{:?}",
            browser.page.rows
        );
        let pinned = browser.page.rows[0].next.clone().unwrap();
        navigate(browser, &worker, &ctx, pinned);
        assert!(browser.page.rows.iter().any(|r| r.label.contains("return")));
        let zip = dir.path().join("Bearings.zip");
        std::fs::copy(&ipa, &zip).unwrap();
        let zipped = open(&worker, &events, &zip, &store);
        let app = zipped.binary.as_ref().unwrap().dex.as_ref().unwrap();
        assert!(app.apple());
        assert_eq!(app.home.source.id, parent);
        let universal = open_state(&worker, &events, &root.join("UniversalDirections"), &store);
        let binary = universal.binary.as_ref().unwrap();
        assert!(
            binary.dex.is_none() && !binary.functions.is_empty(),
            "{:?}",
            binary.error
        );
        let id = binary
            .universal_binary_id
            .clone()
            .expect("verified parent selection");
        assert_ne!(Some(&id), binary.binary_id.as_ref());
        let mut slices = Browser::slices(id, &worker, &ctx);
        wait_for_page(&mut slices, &worker, &ctx);
        assert_eq!(slices.page.total, 2);
        assert!(slices.page.rows[0].label.contains("x86_64"));
        assert!(slices.page.rows[1].label.contains("arm64"));
        let second = slices.page.rows[1].next.clone().unwrap();
        navigate(&mut slices, &worker, &ctx, second);
        assert!(slices.page.rows[0].detail.contains("unresolved"));
        assert!(slices.page.rows[0].next.is_none());
        worker.stop_server();
    }
}
