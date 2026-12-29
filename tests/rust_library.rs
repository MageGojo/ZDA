// Modified by APIzero for ZDA. See NOTICE.
//! Public API contracts exercised as a downstream Rust client.
use std::{
    fs,
    io::{self, Read},
};

#[cfg(zda_analyzer)]
use zda::{Analyzer, CodeId, Function, RowStatus, SweepId};
use zda::{Binary, Engine, Page, Result, artifact::ArtifactKind};

#[path = "common/native_fixtures.rs"]
mod fixtures;
use fixtures::Scratch;
#[cfg(feature = "cil")]
#[path = "common/cil_fixture.rs"]
mod cil_fixture;
#[cfg(feature = "jvm")]
#[path = "common/class_fixture.rs"]
mod class_fixture;
#[cfg(feature = "dex")]
#[allow(dead_code)]
#[path = "common/dex_fixture.rs"]
mod dex_fixture;

#[test]
fn host_owns_the_store_and_can_share_handles() -> Result<()> {
    fn shared<T: Clone + Send + Sync>() {}
    shared::<Engine>();
    shared::<Binary>();
    let temp = Scratch::new("sdk-ingest");
    let store = temp.0.join("data");
    let engine = Engine::with_limit(&store, 8)?;
    let bytes = b"\0asm\x01\0\0\0";
    let source = fixtures::write(&temp.0, bytes);
    let input = engine.open(&source)?;
    let root = zda::store::ImportRootAnchor::new(&temp.0)?;
    let confined = engine.open_under(&root, &source)?;
    assert_eq!(confined.id(), input.id());
    assert!(engine.open_under(&root, store.join("objects")).is_err());
    assert_eq!(input.size(), 8);
    assert_eq!(input.kind(), ArtifactKind::Wasm);
    #[cfg(all(zda_analyzer, not(feature = "wasm")))]
    {
        let error = input.analyzer().unwrap_err();
        let missing = error.downcast_ref::<zda::MissingFeature>().unwrap();
        assert_eq!(missing.kind, input.kind());
        assert_eq!(missing.feature, "wasm");
    }
    assert_eq!(engine.open_bytes(bytes)?.id(), input.id());
    assert_eq!(engine.open_reader(&bytes[..])?.id(), input.id());
    let copy = input.clone();
    fs::write(&source, b"changed")?;
    assert_eq!(copy.inspect()?.kind, ArtifactKind::Wasm);
    assert_ne!(engine.open(&source)?.id(), input.id());
    fs::remove_file(source)?;
    assert_eq!(
        Engine::new(&store)?
            .open_id(&input.id().to_uppercase())?
            .id(),
        input.id()
    );
    assert!(engine.open_id("../data").is_err());
    assert!(Engine::with_limit(&store, 7)?.open_id(input.id()).is_err());
    assert!(Engine::with_limit(&store, 0).is_err());
    assert!(input.inspect_page(Page::new(0, 0)).is_err());
    assert!(input.inspect_page(Page::new(usize::MAX, 1)).is_err());
    Ok(())
}

#[test]
fn interrupted_short_and_failing_streams_are_bounded() -> Result<()> {
    struct Reader {
        pos: usize,
        fail: bool,
    }
    impl Read for Reader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            self.pos += 1;
            match self.pos {
                1 => Err(io::ErrorKind::Interrupted.into()),
                2 | 3 => {
                    buf[0] = self.pos as u8;
                    Ok(1)
                }
                _ if self.fail => Err(io::Error::other("broken stream")),
                _ => Ok(0),
            }
        }
    }
    let temp = Scratch::new("sdk-stream");
    let engine = Engine::with_limit(&temp.0, 2)?;
    let mut overflow = io::Cursor::new([1, 2, 3, 4, 5, 6]);
    assert!(engine.open_bytes(&[1, 2, 3]).is_err());
    assert!(engine.open_reader(&mut overflow).is_err());
    assert_eq!(overflow.position(), 3);
    assert!(engine.open_reader(Reader { pos: 0, fail: true }).is_err());
    assert!(!engine.store().join("objects").exists());
    assert!(
        fs::read_dir(engine.store().join("staging"))?
            .next()
            .is_none()
    );
    let input = engine.open_reader(Reader {
        pos: 0,
        fail: false,
    })?;
    assert_eq!(input.id(), engine.open_bytes(&[2, 3])?.id());
    Ok(())
}

#[cfg(zda_analyzer)]
fn round_trip(
    engine: &Engine,
    input: &Binary,
    selector: Function,
    analyzer: Analyzer,
) -> Result<CodeId> {
    assert!(Engine::analyzers().contains(&analyzer));
    assert_eq!(input.analyzer()?, analyzer);
    let evidence = input.evidence(selector, Page::new(0, 1))?;
    let raw = serde_json::to_value(&evidence)?;
    assert_eq!(raw["kind"], serde_json::to_value(analyzer)?);
    let _ = evidence.next_offset();
    let code = input.decompile_page(selector, Page::new(0, 1))?;
    assert!(!code.status().is_empty());
    assert!(!code.text().is_empty(), "{code:?}");
    let pin: CodeId = serde_json::from_slice(&serde_json::to_vec(&code.pin())?)?;
    assert_eq!(pin.binary_id, input.id());
    assert_eq!(pin.function, selector);
    let reopened = Engine::new(engine.store())?;
    let mut lines = Vec::new();
    for page in reopened.code_pages(&pin, Page::new(0, 1)) {
        let page = page?;
        assert_eq!(page.pin(), pin);
        lines.extend(page.lines().map(str::to_owned));
    }
    let mut bytes = Vec::new();
    reopened.write_code(&pin, &mut bytes)?;
    assert_eq!(bytes, lines.join("\n").as_bytes());
    assert_eq!(input.decompile_text(selector)?, lines.join("\n"));
    assert_eq!(input.decompile(selector)?.pin(), pin);
    let mut invalid = pin.clone();
    invalid.artifact_id = "0".repeat(64);
    assert!(reopened.read_code(&invalid, Page::default()).is_err());
    {
        let mut bad_page = reopened.code_pages(&pin, Page::new(0, 0));
        assert!(bad_page.next().unwrap().is_err());
        assert!(bad_page.next().is_none());
    }
    let plan = input.sweep()?;
    assert_eq!(plan.id().analyzer, analyzer);
    assert!(plan.progress()?.total() > 0);
    assert!(plan.run_slice(0).is_err());
    assert!(plan.run_all(0).is_err());
    use std::ops::ControlFlow;
    let initial = plan.progress()?.pending();
    let mut pending = 0;
    for page in plan.pages(Page::default()) {
        for row in page?.rows() {
            if row.status == RowStatus::Pending {
                assert!(row.diagnostic.is_none() && row.pin().is_none());
                pending += 1;
            }
        }
    }
    assert_eq!(pending, initial);
    let paused = plan.run_with_progress(1, |_| ControlFlow::Break(()))?;
    assert_eq!(paused.pending(), initial);
    assert!(
        plan.run_with_progress(0, |_| ControlFlow::Continue(()))
            .is_err()
    );
    let mut updates = Vec::new();
    let progress = plan.run_with_progress(1, |p| {
        updates.push(p.pending());
        if updates.len() == 1 {
            ControlFlow::Continue(())
        } else {
            ControlFlow::Break(())
        }
    })?;
    assert_eq!(updates.first(), Some(&initial));
    assert_eq!(updates.last(), Some(&progress.pending()));
    assert_eq!(updates.len(), if initial > 0 { 2 } else { 1 });
    let key: SweepId = serde_json::from_slice(&serde_json::to_vec(plan.id())?)?;
    drop(plan);
    let plan = reopened.resume(&key)?;
    assert_eq!(plan.progress()?.pending(), progress.pending());
    let done = plan.run_all(2)?;
    assert!(done.is_finished());
    let counts = done.counts();
    let check = plan.integrity(Page::default())?;
    assert_eq!(check.total, counts.total);
    assert!(!check.entries.is_empty());
    assert!(
        check
            .entries
            .iter()
            .all(|entry| entry.integrity != zda::engine::ResultIntegrity::Invalid)
    );
    assert_eq!(
        counts.total,
        counts.complete + counts.partial + counts.unsupported + counts.failed
    );
    let mut count = 0;
    let mut found = false;
    let mut outcomes = [0usize; 4];
    for page in plan.pages(Page::new(0, 1)) {
        let page = page?;
        count += page.rows().len();
        for row in page.rows() {
            let slot = match row.status {
                RowStatus::Pending => panic!("a finished plan must have no pending rows"),
                RowStatus::Complete => 0,
                RowStatus::Partial => 1,
                RowStatus::Unsupported | RowStatus::Absent => 2,
                RowStatus::Failed => 3,
            };
            outcomes[slot] += 1;
        }
        for saved in page.pins() {
            assert_eq!(reopened.read_code(&saved, Page::default())?.pin(), saved);
            if saved.function == selector {
                assert_eq!(saved.binary_id, input.id());
                found = true;
            }
        }
    }
    assert!(found);
    assert_eq!(count, done.total());
    assert_eq!(
        outcomes,
        [
            counts.complete,
            counts.partial,
            counts.unsupported,
            counts.failed
        ]
    );
    assert_eq!(input.decompile_all()?.id(), &key);
    Ok(pin)
}

#[cfg(feature = "wasm")]
fn wasm_sample() -> Vec<u8> {
    // Two void functions. The first is long enough to exercise continuation.
    let mut bytes = b"\0asm\x01\0\0\0\x01\x04\x01\x60\0\0\x03\x03\x02\0\0".to_vec();
    bytes.extend([10, 71, 2, 66, 0]);
    bytes.extend([1; 64]);
    bytes.extend([0x0b, 2, 0, 0x0b]);
    bytes
}

#[cfg(feature = "wasm")]
#[test]
fn wasm_pages_resume_without_the_input() -> Result<()> {
    let temp = Scratch::new("sdk-wasm");
    let engine = Engine::new(&temp.0)?;
    let input = engine.open_bytes(&wasm_sample())?;
    assert!(input.inspect()?.wasm.is_some());
    let function = Function::Wasm { index: 0 };
    assert!(input.decompile(function)?.next_offset().is_some());
    let pin = round_trip(&engine, &input, function, Analyzer::Wasm)?;
    let id = input.sweep()?.id().clone();
    let mut wrong = pin.clone();
    wrong.function = Function::Wasm { index: 1 };
    assert!(engine.read_code(&wrong, Page::default()).is_err());
    let path = zda::store::open_snapshot(engine.store(), input.id())?;
    let moved = path.with_extension("detached");
    fs::rename(&path, &moved)?;
    let new_engine = Engine::new(&temp.0)?;
    assert!(new_engine.open_id(&pin.binary_id).is_err());
    assert_eq!(new_engine.read_code(&pin, Page::default())?.pin(), pin);
    let detached = new_engine.resume(&id)?;
    assert!(detached.progress()?.is_finished());
    assert!(
        detached
            .run_with_progress(1, |_| std::ops::ControlFlow::Continue(()))?
            .is_finished()
    );
    let mut text = Vec::new();
    new_engine.write_code(&pin, &mut text)?;
    assert!(!text.is_empty());
    Ok(())
}

#[cfg(feature = "dex")]
#[test]
fn dex_method_and_absent_body_stay_distinct() -> Result<()> {
    let temp = Scratch::new("sdk-dex");
    let engine = Engine::new(&temp.0)?;
    let input = engine.open_bytes(&dex_fixture::fixture())?;
    assert!(input.inspect()?.dex.is_some());
    assert_eq!(input.find_dex_method("a")?["total"], 1);
    let selector = Function::Dex {
        class_index: 0,
        method_index: 0,
    };
    round_trip(&engine, &input, selector, Analyzer::Dex)?;
    let absent = input.decompile(Function::Dex {
        class_index: 0,
        method_index: 1,
    })?;
    assert_eq!(absent.status(), "absent");
    let page = input.sweep()?.page(Page::default())?;
    let row = page
        .rows()
        .find(|row| row.function == absent.pin().function)
        .unwrap();
    assert_eq!(row.status, RowStatus::Absent);
    assert_eq!(serde_json::to_value(row)?["status"], "absent");
    assert_eq!(row.pin(), Some(absent.pin()));
    Ok(())
}

#[cfg(feature = "cil")]
#[test]
fn managed_pe_chooses_method_tokens() -> Result<()> {
    let temp = Scratch::new("sdk-cil");
    let engine = Engine::new(&temp.0)?;
    let input = engine.open_bytes(&cil_fixture::synthetic_managed_pe(4))?;
    assert!(input.inspect()?.clr.is_some());
    assert_eq!(
        input
            .cil_graph(0x06000001, Page::default())?
            .artifact
            .metadata
            .token,
        0x06000001
    );
    let selector = Function::Cil { token: 0x06000001 };
    round_trip(&engine, &input, selector, Analyzer::Cil)?;
    Ok(())
}

#[cfg(feature = "jvm")]
#[test]
fn class_sweep_and_direct_selection_agree() -> Result<()> {
    let temp = Scratch::new("sdk-jar");
    let engine = Engine::new(&temp.0)?;
    let bytes = class_fixture::class_with_method(b"()I", &[3, 0xac], &[0; 4]);
    let input = engine.open_bytes(&bytes)?;
    let selector = Function::Jvm { method_index: 0 };
    round_trip(&engine, &input, selector, Analyzer::Jvm)?;
    Ok(())
}

#[cfg(all(feature = "jvm", feature = "archive"))]
#[test]
fn jar_results_retain_the_class_id_and_member_origin() -> Result<()> {
    use std::io::{Cursor, Write};
    let temp = Scratch::new("sdk-jar-origins");
    let engine = Engine::new(&temp.0)?;
    let bytes = class_fixture::class_with_method(b"()I", &[3, 0xac], &[0; 4]);
    let input = engine.open_bytes(&bytes)?;
    let pin = input.decompile(Function::Jvm { method_index: 0 })?.pin();
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    for name in ["one/A.class", "two/B.class"] {
        zip.start_file(name, options)?;
        zip.write_all(&bytes)?;
    }
    let archive = engine.open_bytes(&zip.finish()?.into_inner())?;
    let matches = archive.zip_entries("B.class", Page::default())?;
    assert_eq!(matches.entries[0].index, 1);
    let (child, origin) = archive.zip_member_with_origin(1)?;
    assert_eq!(child.id(), input.id());
    assert_eq!(engine.read_origin(&origin)?["index"], 1);
    assert_ne!(archive.zip_member_with_origin(0)?.1, origin);
    assert!(archive.zip_member(2).is_err());
    let plan = archive.decompile_all()?;
    assert_eq!(plan.progress()?.total(), 2);
    assert_eq!(
        serde_json::to_value(plan.classes(Page::default())?)?["entries"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let pins = plan.page(Page::default())?.pins().collect::<Vec<_>>();
    assert_eq!(pins, [pin.clone(), pin]);
    Ok(())
}

#[cfg(feature = "native")]
#[test]
fn native_symbols_queries_and_evidence_use_one_store() -> Result<()> {
    use zda::decomp_store::SemanticDocument;
    let temp = Scratch::new("sdk-native");
    let engine = Engine::new(&temp.0)?;
    let input = engine.open_bytes(&fixtures::elf64())?;
    assert_eq!(input.kind(), ArtifactKind::Elf);
    let address = 0x400100;
    assert_eq!(input.resolve_function("main")?.address, address);
    assert!(input.resolve_function("not_present").is_err());
    let pin = round_trip(&engine, &input, address.into(), Analyzer::Native)?;
    assert_eq!(input.decompile_named("main")?.pin(), pin);
    assert_eq!(input.decompile_entry()?.pin(), pin);
    assert_eq!(
        input
            .decompile_many([address, 0x400110])
            .collect::<Result<Vec<_>>>()?
            .len(),
        2
    );
    assert!(input.functions()?.to_string().contains("main"));
    assert!(input.find_function("mai")?.to_string().contains("main"));
    assert!(
        input
            .find_string("zword")?
            .to_string()
            .to_ascii_lowercase()
            .contains("zword")
    );
    assert!(input.strings(Page::default())?.total > 0);
    assert!(serde_json::to_string(&input.imports(Page::default())?)?.contains("puts"));
    assert!(serde_json::to_string(&input.exports(Page::default())?)?.contains("exported_fn"));
    for reply in [
        input.xrefs("main")?,
        input.callers(address)?,
        input.callees("main")?,
        input.function_at(address)?,
    ] {
        assert!(reply.is_object());
    }
    assert!(!input.instructions(address, 2)?.instructions.is_empty());
    let _ = input.classes()?;
    let _ = engine.read_diagnostics(&pin, Page::default())?;
    let graph = engine.read_graph(&pin, Page::default())?;
    assert_eq!(graph.address, address);
    assert!(graph.instruction_count > 0);
    for document in [SemanticDocument::Ir, SemanticDocument::Ssa] {
        assert!(engine.read_semantics(&pin, document, 0, 128)?.page_bytes > 0);
    }
    let key = input.sweep()?.id().clone();
    let original = zda::store::open_snapshot(engine.store(), input.id())?;
    fs::rename(&original, original.with_extension("detached"))?;
    let detached = Engine::new(&temp.0)?.resume(&key)?;
    assert!(detached.run_slice(1)?.is_finished());
    assert!(detached.run_all(1)?.is_finished());
    Ok(())
}

#[cfg(feature = "native")]
#[test]
fn raw_image_views_keep_the_original_snapshot() -> Result<()> {
    use zda::RawLayout;
    let temp = Scratch::new("sdk-mapping");
    let engine = Engine::new(&temp.0)?;
    let flash = include_bytes!("fixtures/arm32_semantics/cortexm-O2.bin");
    let parent = engine.open_bytes(flash)?;
    let original = parent.id().to_owned();
    let base = 0x0800_0000;
    let (view, report) = parent.map_raw(RawLayout::CortexM { base })?;
    assert_ne!(view.id(), original);
    assert_eq!(view.kind(), ArtifactKind::RawFirmwareView);
    assert_eq!(report["view"]["parent_binary_id"], original);
    assert_eq!(report["view"]["base"], base);
    assert_eq!(engine.open_id(view.id())?.kind(), view.kind());
    assert_eq!(engine.open_bytes(flash)?.id(), original);
    assert!(parent.map_raw(RawLayout::CortexM { base: 1 }).is_err());
    let input = engine.open_bytes(&[0x90, 0xc3])?;
    let (com, report) = input.map_raw(RawLayout::DosCom { emulate_x87: false })?;
    assert_eq!(report["binary_id"], com.id());
    assert_eq!(com.kind(), ArtifactKind::RawFirmwareView);
    Ok(())
}
