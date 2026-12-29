// theme-lint: 0
// Modified by APIzero for ZDA. See NOTICE.
//! Real Worker, MCP process, store, egui layout and generated language fixtures.
use super::tests::{frame, navigate, open, wait_for_page};
use super::*;
use crate::worker::Event;
use std::path::PathBuf;
use std::time::Duration;

fn fixture(key: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(key).expect(key))
}

fn buttons(browser: &mut Browser, worker: &Worker, expected: &[&str]) {
    for width in [420., 1200.] {
        let visible = frame(browser, worker, width);
        for caption in expected {
            assert!(
                visible.iter().any(|line| line.contains(caption)),
                "{width} {caption} {visible:?}"
            );
        }
    }
}

fn prepare(browser: &mut Browser, worker: &Worker, ctx: &Context) {
    let target = browser.home.source.request(Screen::ManagedSweep {
        kind: browser.managed().unwrap(),
        sweep_id: None,
        advance: false,
    });
    navigate(browser, worker, ctx, target);
}

fn follow_code(
    browser: &mut Browser,
    worker: &Worker,
    ctx: &Context,
    evidence: bool,
) -> (String, usize) {
    let Screen::ManagedCode {
        pin: Some(pin),
        selector,
        ..
    } = browser.page.request.screen.clone()
    else {
        panic!("no saved result")
    };
    let mut seen = 0;
    loop {
        assert_eq!(browser.page.status, Status::Complete);
        assert_eq!(browser.page.request.offset, seen);
        assert!(matches!(&browser.page.request.screen, Screen::ManagedCode {
            selector: index, pin: Some(id), evidence: raw, ..
        } if *index == selector && *id == pin && *raw == evidence));
        seen += browser.page.rows.len();
        let Some(next) = browser.page.next.clone() else {
            break;
        };
        if !evidence || browser.managed() == Some(Managed::Wasm) {
            assert!(matches!(
                next.screen,
                Screen::ManagedCode {
                    next_byte: Some(_),
                    ..
                }
            ));
        }
        navigate(browser, worker, ctx, next);
    }
    assert_eq!(seen, browser.page.total);
    (pin, seen)
}

#[test]
#[ignore = "requires ZDA_GUI_MCP and ZDA_GUI_MANAGED_CIL from cil-control/fixtures.py"]
fn live_managed_cil_switches_native_view_without_losing_bytecode_history() {
    let dir = tempfile::tempdir().unwrap();
    let path = fixture("ZDA_GUI_MANAGED_CIL");
    let (worker, events) = Worker::new(|| {});
    worker.set_private_session(true);
    let ctx = Context::default();
    let mut state = open(&worker, &events, &path, &dir.path().join("store"));
    let binary = state.binary.as_mut().unwrap();
    let id = binary.binary_id.clone().unwrap();
    assert!(binary.managed_pe());
    let b = binary.dex.as_mut().unwrap();
    assert_eq!(b.page.total, 18);
    buttons(b, &worker, &["CIL sweep", "Copy file ID"]);
    let apply = b.page.rows[9].next.clone().unwrap();
    let main = b
        .page
        .rows
        .iter()
        .find(|r| r.label.ends_with("Main"))
        .unwrap()
        .next
        .clone()
        .unwrap();
    let abstract_method = b.page.rows[0].next.clone().unwrap();
    navigate(b, &worker, &ctx, abstract_method);
    assert_eq!(b.page.status.label(), "absent");
    assert!(b.page.rows.is_empty());
    navigate(b, &worker, &ctx, apply);
    assert!(
        b.page
            .rows
            .iter()
            .any(|r| r.label.contains("cil.constrained.call("))
    );
    buttons(b, &worker, &["Control flow", "Copy artifact ID"]);
    let (pin, count) = follow_code(b, &worker, &ctx, false);
    assert_eq!(count, 4);
    let flow = b.page.next_window.clone().unwrap();
    navigate(b, &worker, &ctx, flow);
    assert_eq!(b.page.status, Status::Complete);
    assert_ne!(
        b.page.request.screen,
        Managed::Cil.code(0x0600_000a, Some(pin.clone()))
    );
    assert!(b.page.rows.iter().all(|r| r.detail.contains("file")));
    prepare(b, &worker, &ctx);
    b.running = true;
    wait_for_page(b, &worker, &ctx);
    assert_eq!(b.page.pending, 0);
    assert_eq!(b.page.rows.len(), 18);
    assert!(b.page.rows[0].label.contains("absent"));
    assert_eq!(
        b.page.rows[9].next.as_ref().unwrap().screen,
        Managed::Cil.code(0x0600_000a, Some(pin))
    );
    navigate(b, &worker, &ctx, main);
    // The .NET 8 Release fixture has 97 instructions and 98 transfers.
    // Keep the page checks valid for other compiler versions as well.
    let (code, lines) = follow_code(b, &worker, &ctx, false);
    assert!(lines > 2 * 24);
    let flow = b.page.next_window.clone().unwrap();
    navigate(b, &worker, &ctx, flow);
    let (control, edges) = follow_code(b, &worker, &ctx, true);
    assert_ne!(control, code);
    assert!(edges > 2 * 24);
    let end = b.page.request.clone();
    let history = b.history.clone();
    binary.toggle_pe_view(&worker);
    assert!(binary.loading && binary.dex.is_none());
    while state.binary.as_ref().unwrap().loading {
        let event = events.recv_timeout(Duration::from_secs(60)).unwrap();
        assert!(!matches!(event, Event::FunctionsFailed { .. }), "{event:?}");
        state.apply(event);
    }
    let binary = state.binary.as_mut().unwrap();
    assert_eq!(binary.binary_id.as_ref(), Some(&id));
    binary.toggle_pe_view(&worker);
    let b = binary.dex.as_ref().unwrap();
    assert_eq!(b.page.request, end);
    assert_eq!(b.history, history);
    binary.toggle_pe_view(&worker);
    assert!(!binary.loading && binary.dex.is_none());
    // A native failure is local to its own view.
    let generation = binary.generation;
    state.apply(Event::FunctionsFailed {
        generation,
        message: "native index interrupted".into(),
    });
    let binary = state.binary.as_mut().unwrap();
    assert!(binary.error.is_some());
    binary.toggle_pe_view(&worker);
    assert!(binary.error.is_none());
    assert_eq!(binary.dex.as_ref().unwrap().page.request, end);
    binary.toggle_pe_view(&worker);
    assert_eq!(binary.error.as_deref(), Some("native index interrupted"));
}

#[test]
#[ignore = "requires ZDA_GUI_MCP and ZDA_GUI_MANAGED from wasm-sweep/modules.mjs"]
fn live_managed_wasm_views_page_independently_and_resume_the_same_sweep() {
    let dir = tempfile::tempdir().unwrap();
    let path = fixture("ZDA_GUI_MANAGED").join("Module.wasm");
    let store = dir.path().join("store");
    let (worker, events) = Worker::new(|| {});
    worker.set_private_session(true);
    let ctx = Context::default();
    let load = || {
        open(&worker, &events, &path, &store)
            .binary
            .unwrap()
            .dex
            .unwrap()
    };
    let mut b = load();
    assert_eq!(b.managed(), Some(Managed::Wasm));
    buttons(
        &mut b,
        &worker,
        &["Wasm sweep", "Imports", "Exports", "Copy file ID"],
    );
    let source = b.home.source.clone();
    assert_eq!(b.page.total, 131);
    let first = b.page.rows[1].next.clone().unwrap();
    navigate(
        &mut b,
        &worker,
        &ctx,
        source.request(Screen::WasmLinks { imports: true }),
    );
    assert_eq!(b.page.total, 1);
    assert!(b.page.next.is_none());
    assert_eq!(b.page.rows[0].label, "env.adjust");
    let external = b.page.rows[0].next.clone().unwrap();
    navigate(&mut b, &worker, &ctx, external);
    assert_eq!(b.page.status, Status::Unsupported);
    assert!(b.page.rows.is_empty());
    navigate(
        &mut b,
        &worker,
        &ctx,
        source.request(Screen::WasmLinks { imports: false }),
    );
    let mut seen = 0;
    loop {
        assert_eq!(b.page.request.offset, seen);
        for row in &b.page.rows {
            let target = if seen < 130 { seen + 1 } else { seen - 129 };
            assert_eq!(
                row.next.as_ref().unwrap().screen,
                Managed::Wasm.code(target.try_into().unwrap(), None)
            );
            seen += 1;
        }
        let Some(next) = b.page.next.clone() else {
            break;
        };
        navigate(&mut b, &worker, &ctx, next);
    }
    assert_eq!(seen, 171);
    assert_eq!(b.page.rows.last().unwrap().label, "alias40");
    navigate(&mut b, &worker, &ctx, first);
    buttons(
        &mut b,
        &worker,
        &["Operators", "Next page", "Copy artifact ID"],
    );
    let (pin, count) = follow_code(&mut b, &worker, &ctx, false);
    assert_eq!(count, 101);
    let raw = b.page.next_window.clone().unwrap();
    navigate(&mut b, &worker, &ctx, raw);
    let (other, operators) = follow_code(&mut b, &worker, &ctx, true);
    assert_ne!(other, pin);
    assert_eq!(operators, count);
    prepare(&mut b, &worker, &ctx);
    assert_eq!(b.page.pending, 130);
    let plan = b.page.request.clone();
    let mut slice = plan.clone();
    if let Screen::ManagedSweep { advance, .. } = &mut slice.screen {
        *advance = true;
    }
    navigate(&mut b, &worker, &ctx, slice);
    assert_eq!(b.page.pending, 98);
    assert_eq!(b.page.request, plan);
    drop(b);
    let mut b = load();
    prepare(&mut b, &worker, &ctx);
    assert_eq!(b.page.request, plan);
    assert_eq!(b.page.pending, 98);
    b.running = true;
    wait_for_page(&mut b, &worker, &ctx);
    assert_eq!(b.page.pending, 0);
    assert_eq!(b.page.status, Status::Partial);
    assert!(b.page.rows[0].next.is_none());
    assert_eq!(
        b.page.rows[1].next.as_ref().unwrap().screen,
        Managed::Wasm.code(1, Some(pin))
    );
    let mut pins = std::collections::HashSet::new();
    loop {
        for row in &b.page.rows {
            if let Some(Request {
                screen: Screen::ManagedCode { pin: Some(pin), .. },
                ..
            }) = &row.next
            {
                assert!(pins.insert(pin.clone()));
            }
        }
        let Some(next) = b.page.next.clone() else {
            break;
        };
        navigate(&mut b, &worker, &ctx, next);
    }
    assert_eq!(pins.len(), 130);
}

#[test]
#[ignore = "requires ZDA_GUI_MCP and ZDA_GUI_MANAGED from wasm-sweep/modules.mjs"]
fn live_managed_wasm_body_failure_keeps_valid_neighbors_and_component_diagnostic() {
    let dir = tempfile::tempdir().unwrap();
    let (worker, events) = Worker::new(|| {});
    worker.set_private_session(true);
    let ctx = Context::default();
    for (name, status, count) in [
        ("Empty", Status::Complete, 0),
        ("Imports", Status::Unsupported, 1),
        ("Broken", Status::Partial, 4),
        ("Component", Status::Unsupported, 0),
    ] {
        let path = fixture("ZDA_GUI_MANAGED").join(format!("{name}.wasm"));
        let mut b = open(&worker, &events, &path, &dir.path().join("store"))
            .binary
            .unwrap()
            .dex
            .unwrap();
        assert_eq!(b.page.total, count);
        if name == "Component" {
            assert_eq!(b.page.status, status);
            assert!(b.managed_count.is_none());
            assert!(b.page.notes.iter().any(|s| s.contains("component model")));
            continue;
        }
        assert_eq!(b.page.status, Status::Complete);
        if name == "Broken" {
            assert!(b.page.notes.iter().any(|s| s.contains("Body validation")));
        }
        prepare(&mut b, &worker, &ctx);
        if b.page.pending > 0 {
            b.running = true;
            wait_for_page(&mut b, &worker, &ctx);
        }
        assert_eq!(b.page.status, status);
        assert_eq!(b.page.rows.len(), count);
        if name == "Broken" {
            let targets = b.page.rows[1..]
                .iter()
                .map(|r| r.next.clone().unwrap())
                .collect::<Vec<_>>();
            for (target, expected) in
                targets
                    .into_iter()
                    .zip([Status::Complete, Status::Failed, Status::Complete])
            {
                navigate(&mut b, &worker, &ctx, target);
                assert_eq!(b.page.status, expected);
            }
        }
    }
}
