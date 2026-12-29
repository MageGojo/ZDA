// Modified by APIzero for ZDA. See NOTICE.
use super::*;
use crate::analysis::{
    AnalysisStatus, BoundaryConfidence, ExceptionCallSite, ExceptionCleanupEvidence,
    HANDLER_PROVENANCE_PREFIX, InstructionRecord, Limits, PeExceptionScopeEvidence,
    PeExceptionScopeWitness, PeFh4Catch, PeFh4Evidence,
};
use crate::decompile::{DecompilationStatus, pipeline, profile};

const ENTRY: u64 = 0x1_4000_1000;
const JOIN: u64 = ENTRY + 0xc;
const CONTINUATION: u64 = ENTRY + 0x11;
const FUNCLET: u64 = 0x1_4000_3000;

fn record(address: u64, bytes: &[u8], flow: &str, successors: &[u64]) -> InstructionRecord {
    InstructionRecord {
        address,
        size: bytes.len() as u32,
        bytes: crate::analysis::RecordBytes::new(&bytes),
        text: String::new(),
        flow: flow.to_owned().into(),
        successors: successors.into(),
        thumb_it: None,
        jump_table: None,
        go_call: None,
        pe_import: None,
        xbe_kernel_import: None,
    }
}

fn fh4(continuations: &[u64]) -> PeExceptionScopeEvidence {
    let witness = |address| PeExceptionScopeWitness {
        address,
        file_offset: address - 0x1_4000_0000,
        bytes: "1180501c06001905".to_owned(),
    };
    PeExceptionScopeEvidence {
        kind: "fh4".to_owned(),
        language_data_address: 0x1_4000_4000,
        language_data_file_offset: 0x4000,
        language_handler_address: 0x1_4000_5000,
        handler_slot_address: None,
        termination_callbacks: Vec::new(),
        witnesses: vec![witness(0x1_4000_4000)],
        fh3_unresolved_catches: Vec::new(),
        fh4: Some(PeFh4Evidence {
            function_info_address: 0x1_4000_4004,
            unwind_actions: Vec::new(),
            catch_continuations: continuations
                .iter()
                .map(|&continuation_address| PeFh4Catch {
                    catch_function_address: FUNCLET,
                    continuation_address,
                    protected_ranges: vec![ENTRY + 4..ENTRY + 0xa],
                    record: witness(0x1_4000_4010),
                })
                .collect(),
            unsupported: Vec::new(),
        }),
    }
}

/// `sub rsp, 28h; call 140002000h; nop; xor eax, eax; add rsp, 28h; ret`
/// as one ordinary block, and a catch continuation after it that the FH4
/// record names: `<head>; jmp` to the `add rsp, 28h` inside that block.
fn function(head: &[u8]) -> FunctionGraph {
    assert_eq!(head.len(), 5);
    let ordinary = Block {
        start: ENTRY,
        instructions: vec![
            record(ENTRY, &[0x48, 0x83, 0xec, 0x28], "next", &[ENTRY + 4]),
            record(
                ENTRY + 4,
                &[0xe8, 0xf7, 0x0f, 0x00, 0x00],
                "call",
                &[ENTRY + 9],
            ),
            record(ENTRY + 9, &[0x90], "next", &[ENTRY + 0xa]),
            record(ENTRY + 0xa, &[0x33, 0xc0], "next", &[JOIN]),
            record(JOIN, &[0x48, 0x83, 0xc4, 0x28], "next", &[JOIN + 4]),
            record(JOIN + 4, &[0xc3], "return", &[]),
        ],
        successors: smallvec::SmallVec::new(),
    };
    let detached = Block {
        start: CONTINUATION,
        instructions: vec![
            record(CONTINUATION, head, "next", &[CONTINUATION + 5]),
            record(CONTINUATION + 5, &[0xeb, 0xf4], "branch", &[JOIN]),
        ],
        successors: smallvec::smallvec![JOIN],
    };
    FunctionGraph {
        schema_version: 1,
        stage: "reachable_disassembly".to_owned(),
        format: "pe".to_owned(),
        architecture: "x86_64".to_owned(),
        arm_mode: None,
        entry: ENTRY,
        limits: Limits {
            max_instructions: 64,
            max_blocks: 16,
        },
        status: AnalysisStatus::Partial,
        boundary_confidence: BoundaryConfidence::Verified,
        instruction_count: 8,
        blocks: vec![ordinary],
        exception_cleanup: Some(Box::new(ExceptionCleanup {
            evidence: ExceptionCleanupEvidence {
                ordinary_block_count: 1,
                code_end: ENTRY + 0x18,
                descriptor_file_offset: 0x6000,
                descriptor_bytes: "001000001810000000400000".to_owned(),
                lsda_address: None,
                lsda_file_offset: None,
                macho_lsda_type_table: None,
                pe_scope_table: Some(fh4(&[CONTINUATION])),
                go_recovery: None,
                call_sites: Vec::new(),
                status: AnalysisStatus::Partial,
                call_targets: Vec::new(),
            },
            blocks: vec![detached],
        })),
        call_targets: vec![0x1_4000_2000],
        warnings: vec![
            format!("{HANDLER_PROVENANCE_PREFIX}0x140005000 is named by an import"),
            CONTINUATION_ENTRY_WARNING.to_owned(),
        ],
    }
}

/// `mov eax, 1`
const MOV_EAX_1: [u8; 5] = [0xb8, 0x01, 0x00, 0x00, 0x00];
/// `lea rax, [rbx+rbx+1]`
const MOV_EAX_EBX: [u8; 5] = [0x48, 0x8d, 0x44, 0x1b, 0x01];

fn run(graph: &FunctionGraph) -> crate::decompile::Decompilation {
    pipeline::run(graph, &pipeline::Context::current()).decompilation
}

#[test]
fn fh3_names_unresolved_catch_routines_without_inventing_a_continuation() {
    let mut graph = function(&MOV_EAX_1);
    graph.instruction_count = 6;
    graph.warnings = vec!["Windows FH3 catch continuations are not decoded".into()];
    let cleanup = graph.exception_cleanup.as_deref_mut().unwrap();
    cleanup.blocks.clear();
    let scope = cleanup.evidence.pe_scope_table.as_mut().unwrap();
    scope.kind = "fh3_catch".into();
    scope.fh4 = None;
    scope.fh3_unresolved_catches = vec![FUNCLET, FUNCLET + 0x20];
    let result = run(&graph);
    assert_eq!(result.status, DecompilationStatus::Partial);
    assert_eq!(
        result.confidence.as_ref().unwrap().min,
        crate::decompile::confidence::Confidence::Low
    );
    let text = result.text();
    for address in [FUNCLET, FUNCLET + 0x20] {
        let mention = format!("FH3 catch handler at 0x{address:x}");
        assert_eq!(text.matches(&mention).count(), 1, "{text}");
        assert!(
            result
                .unknowns
                .iter()
                .any(|u| u.address == Some(address) && u.reason.contains(&mention))
        );
        assert!(!text.contains(&format!("sub_{address:x}(")), "{text}");
    }
    let old = pipeline::run(
        &graph,
        &pipeline::Context::for_profile(profile::outputs_026()),
    )
    .decompilation;
    assert!(!old.text().contains("FH3 catch handler"));
    let scope = graph
        .exception_cleanup
        .as_deref_mut()
        .unwrap()
        .evidence
        .pe_scope_table
        .as_mut()
        .unwrap();
    scope.fh3_unresolved_catches.clear();
    assert!(!run(&graph).text().contains("FH3 catch handler"));
}

/// The same twin offsets as `current()` over row `base`.
fn current_over(base: profile::ProfileId) -> &'static profile::SemanticProfile {
    let current = profile::current();
    profile::profile(current.id - profile::base_profile_id(current.id) + base)
        .expect("a twin with the offsets of current()")
}

/// The dispatcher before row 73: the same twin offsets over row 72.
fn run_before(graph: &FunctionGraph) -> crate::decompile::Decompilation {
    let before = current_over(profile::X86_PACKED_CONVERT_PROFILE);
    assert_eq!(
        profile::base_profile_id(before.id),
        profile::X86_PACKED_CONVERT_PROFILE
    );
    pipeline::run(graph, &pipeline::Context::for_profile(before)).decompilation
}

fn reasons(decompilation: &crate::decompile::Decompilation) -> Vec<&str> {
    decompilation
        .unknowns
        .iter()
        .map(|unknown| unknown.reason.as_str())
        .collect()
}

#[test]
fn a_catch_continuation_is_rendered_as_a_routine_after_the_body() {
    let graph = function(&MOV_EAX_1);
    assert!(has_continuations(&graph));
    let selected = profile::for_graph(profile::current(), &graph);
    assert!(selected.renders_pe_catch_continuations());
    assert_eq!(selected.ir_schema, 48);

    let before = run_before(&graph);
    assert_eq!(before.status, DecompilationStatus::Partial);
    assert!(reasons(&before).contains(&"source IR coverage is partial"));
    assert!(!before.text().contains("exception continuation"));

    let now = run(&graph);
    let text = now.text();
    assert_eq!(now.status, DecompilationStatus::Complete, "{text}\n{now:?}");
    assert!(now.unknowns.is_empty(), "{:?}", now.unknowns);
    // The body is the text the earlier dispatcher gives, line for line.
    let body = before.lines.len();
    assert!(now.lines.len() > body);
    for (old, new) in before.lines.iter().zip(&now.lines) {
        assert_eq!(old.text, new.text);
    }
    // Then the notes and the routine.
    let tail: Vec<&str> = now.lines[body..]
        .iter()
        .map(|line| line.text.as_str())
        .collect();
    assert!(
        tail[0].starts_with("// exception continuation 0x140001011:"),
        "{text}"
    );
    let notes = tail.join("\n");
    assert!(
        notes.contains(
            "// observed: FH4 handler record at 0x140004010 (file offset 0x4010, bytes 1180501c06001905) of FuncInfo 0x140004004 names catch funclet 0x140003000"
        ),
        "{text}"
    );
    assert!(
        notes.contains("try region at 0x140001004..0x14000100a"),
        "{text}"
    );
    assert!(notes.contains("// inferred: when the catch funclet returns"));
    assert!(notes.contains("assumed and not checked"));
    assert!(
        notes.contains("exception_continuation_140001011("),
        "{text}"
    );
    assert!(!notes.contains("sub_140001011"), "{text}");
    assert!(notes.contains("return 1;"), "{text}");
    // A routine's lines cite their instructions and carry no tokens.
    assert!(now.lines[body..].iter().all(|line| line.tokens.is_empty()));
    assert!(
        now.lines[body..]
            .iter()
            .filter_map(|line| line.source.as_ref())
            .all(|source| source.address >= JOIN)
    );
}

#[test]
fn a_register_the_continuation_reads_first_is_named() {
    let now = run(&function(&MOV_EAX_EBX));
    let text = now.text();
    assert_eq!(now.status, DecompilationStatus::Complete, "{text}");
    // A register the convention preserves is named, not listed.
    assert!(
        text.ends_with(
            "uint64_t exception_continuation_140001011() {\n    return rbx + rbx + 1;\n}"
        ),
        "{text}"
    );
}

#[test]
fn what_the_handler_data_leaves_open_stays_a_reason() {
    // Metadata the reader could not decode.
    let mut graph = function(&MOV_EAX_1);
    graph
        .warnings
        .push("Windows FH4 metadata: FH4 catch has no explicit continuation address".to_owned());
    let now = run(&graph);
    assert_eq!(now.status, DecompilationStatus::Partial);
    assert!(reasons(&now).contains(&"source IR coverage is partial"));
    assert!(now.text().contains("exception_continuation_140001011("));

    // A callback inside the owner.
    let mut graph = function(&MOV_EAX_1);
    graph.warnings.push(
        "Windows exception callback at 0x140001011 lies inside its owner 0x140001000..0x140001018 or a fragment chained to it: it is code of this function that only an exception reaches (1 such callbacks)"
            .to_owned(),
    );
    assert_eq!(run(&graph).status, DecompilationStatus::Partial);

    // A warning of the detached traversal the pipeline does not account for.
    let mut graph = function(&MOV_EAX_1);
    graph.warnings.push(format!(
        "{DETACHED_WARNING_PREFIX}decode failed at 0x140001016"
    ));
    let now = run(&graph);
    assert_eq!(now.status, DecompilationStatus::Partial);
    assert!(reasons(&now).contains(&"source IR coverage is partial"));

    // One it does account for, in the routine as in the body.
    let mut graph = function(&MOV_EAX_1);
    graph.warnings.push(format!(
        "{DETACHED_WARNING_PREFIX}unresolved indirect call at 0x140009999"
    ));
    let now = run(&graph);
    assert_eq!(now.status, DecompilationStatus::Complete, "{}", now.text());

    // Without the warning that the analysis gives such a graph, nothing
    // selects row 73. Its call selects row 75, which would render a
    // continuation as row 73 does, but there is none to render.
    let mut graph = function(&MOV_EAX_1);
    graph.warnings.pop();
    assert!(!has_continuations(&graph));
    let selected = profile::for_graph(profile::current(), &graph);
    assert_ne!(
        profile::base_profile_id(selected.id),
        profile::PE_CATCH_CONTINUATION_PROFILE
    );
    assert!(super::sections(&graph).is_empty());
    assert!(!run(&graph).text().contains("exception continuation"));
    graph.blocks[0].instructions[1].flow = "next".into();
    assert!(!profile::for_graph(profile::current(), &graph).renders_pe_catch_continuations());
}

#[test]
fn a_continuation_that_cannot_be_cut_out_is_named_and_partial() {
    // The record names an address no decoded instruction starts at.
    let mut graph = function(&MOV_EAX_1);
    let cleanup = graph.exception_cleanup.as_mut().unwrap();
    cleanup.evidence.pe_scope_table = Some(fh4(&[CONTINUATION, CONTINUATION + 1]));
    let now = run(&graph);
    let text = now.text();
    assert_eq!(now.status, DecompilationStatus::Partial);
    assert!(
        reasons(&now).contains(
            &"exception continuation is not rendered: no decoded instruction starts at 0x140001012"
        ),
        "{:?}",
        now.unknowns
    );
    assert!(text.contains("exception_continuation_140001011("), "{text}");
    assert!(
        text.contains("// exception continuation 0x140001012: code of this function that only an exception reaches; not rendered: no decoded instruction starts at 0x140001012"),
        "{text}"
    );

    // A routine that is partial itself: its jump leaves the decoded blocks.
    let mut graph = function(&MOV_EAX_1);
    let cleanup = graph.exception_cleanup.as_mut().unwrap();
    cleanup.blocks[0].instructions[1] = record(
        CONTINUATION + 5,
        &[0xeb, 0x10],
        "branch",
        &[CONTINUATION + 0x17],
    );
    cleanup.blocks[0].successors = smallvec::smallvec![CONTINUATION + 0x17];
    let now = run(&graph);
    assert_eq!(now.status, DecompilationStatus::Partial, "{}", now.text());
    assert!(
        reasons(&now)
            .iter()
            .any(|reason| reason.starts_with("in an exception continuation: ")),
        "{:?}",
        now.unknowns
    );
}

#[test]
fn routines_are_cut_so_that_no_instruction_is_in_two_blocks() {
    let graph = function(&MOV_EAX_1);
    let sections = sections(&graph);
    let [section] = sections.as_slice() else {
        panic!("one continuation");
    };
    assert_eq!(section.address, CONTINUATION);
    let routine = section.graph.as_ref().unwrap();
    assert_eq!(routine.entry, CONTINUATION);
    assert!(routine.exception_cleanup.is_none());
    assert!(
        !routine
            .warnings
            .iter()
            .any(|w| w == CONTINUATION_ENTRY_WARNING)
    );
    // The rest of the ordinary block from the jump target, and the detached block.
    let shape: Vec<(u64, usize, &[u64])> = routine
        .blocks
        .iter()
        .map(|block| (block.start, block.instructions.len(), &block.successors[..]))
        .collect();
    assert_eq!(shape, [(JOIN, 2, &[][..]), (CONTINUATION, 2, &[JOIN][..])]);
    assert_eq!(routine.instruction_count, 4);

    // A second continuation inside the first one's blocks cuts them.
    let mut two = function(&MOV_EAX_1);
    two.exception_cleanup
        .as_mut()
        .unwrap()
        .evidence
        .pe_scope_table = Some(fh4(&[CONTINUATION, JOIN + 4]));
    let sections = super::sections(&two);
    assert_eq!(sections.len(), 2);
    let ret = sections[0].graph.as_ref().unwrap();
    assert_eq!(sections[0].address, JOIN + 4);
    assert_eq!(ret.blocks.len(), 1);
    assert_eq!(ret.blocks[0].instructions.len(), 1);

    // A loop back into the block the continuation is cut from.
    let mut looped = function(&MOV_EAX_1);
    let cleanup = looped.exception_cleanup.as_mut().unwrap();
    cleanup.evidence.pe_scope_table = Some(fh4(&[JOIN]));
    looped.blocks[0].successors = smallvec::smallvec![ENTRY + 9];
    let sections = super::sections(&looped);
    let routine = sections[0].graph.as_ref().unwrap();
    let shape: Vec<(u64, usize, &[u64])> = routine
        .blocks
        .iter()
        .map(|block| (block.start, block.instructions.len(), &block.successors[..]))
        .collect();
    assert_eq!(
        shape,
        [(ENTRY + 9, 2, &[JOIN][..]), (JOIN, 2, &[ENTRY + 9][..])]
    );

    // Reaching the entry again, a duplicated block and too many
    // continuations are refused.
    let mut reenters = function(&MOV_EAX_1);
    reenters.blocks[0].successors = smallvec::smallvec![ENTRY];
    let sections = super::sections(&reenters);
    assert_eq!(
        sections[0].graph.as_ref().unwrap_err(),
        "the continuation reaches the function's entry again"
    );
    let mut duplicated = function(&MOV_EAX_1);
    let copy = duplicated.blocks[0].clone();
    duplicated
        .exception_cleanup
        .as_mut()
        .unwrap()
        .blocks
        .push(copy);
    assert!(super::sections(&duplicated)[0].graph.is_err());
    let mut many = function(&MOV_EAX_1);
    let all: Vec<u64> = (0..MAX_SECTIONS as u64 + 3)
        .map(|i| CONTINUATION + i)
        .collect();
    many.exception_cleanup
        .as_mut()
        .unwrap()
        .evidence
        .pe_scope_table = Some(fh4(&all));
    let sections = super::sections(&many);
    assert_eq!(sections.len(), MAX_SECTIONS + 3);
    assert!(
        sections[MAX_SECTIONS]
            .graph
            .as_ref()
            .unwrap_err()
            .contains("more than 64")
    );
    assert_eq!(run(&many).status, DecompilationStatus::Partial);
}

#[test]
fn a_c_scope_target_is_a_continuation_too_and_other_images_are_not() {
    let mut graph = function(&MOV_EAX_1);
    let cleanup = graph.exception_cleanup.as_mut().unwrap();
    let scope = cleanup.evidence.pe_scope_table.as_mut().unwrap();
    scope.kind = "c_scope".to_owned();
    scope.fh4 = None;
    cleanup.evidence.status = AnalysisStatus::Complete;
    cleanup.evidence.call_sites = vec![ExceptionCallSite {
        protected_start: ENTRY + 4,
        protected_end: ENTRY + 0xa,
        landing_pad: Some(CONTINUATION),
        action: None,
        file_offset: 0x4008,
        bytes: "04100000091000000100000011100000".to_owned(),
    }];
    let now = run(&graph);
    let text = now.text();
    assert_eq!(now.status, DecompilationStatus::Complete, "{text}");
    assert!(
        text.contains("// observed: C scope table at 0x140004000 of the language handler 0x140005000 names this target for 0x140001004..0x14000100a (record at file offset 0x4008, bytes 04100000091000000100000011100000)"),
        "{text}"
    );
    assert!(text.contains("rax then holds the exception code"), "{text}");
    assert!(!text.contains("catch funclet"), "{text}");
    assert!(!text.contains("// not analyzed"), "{text}");
    // A filter that is a function is named and keeps the function partial;
    // the routine is rendered all the same.
    let mut filtered = graph.clone();
    filtered
        .exception_cleanup
        .as_mut()
        .unwrap()
        .evidence
        .call_sites[0]
        .bytes = "04100000091000003012000011100000".to_owned();
    let now = run(&filtered);
    let text = now.text();
    assert_eq!(now.status, DecompilationStatus::Partial);
    assert_eq!(
        reasons(&now),
        [
            "the exception filter at RVA 0x1230 of a C scope record is not analyzed: it decides whether the handler runs and can resume the guarded code with a changed context"
        ]
    );
    assert!(text.contains("exception_continuation_140001011("), "{text}");
    assert!(
        text.contains("// not analyzed: the exception filter at RVA 0x1230"),
        "{text}"
    );
    filtered
        .exception_cleanup
        .as_mut()
        .unwrap()
        .evidence
        .call_sites[0]
        .bytes = "0410".to_owned();
    assert_eq!(
        reasons(&run(&filtered)),
        ["the bytes of a C scope record do not give its filter"]
    );
    // A detached traversal that was partial without saying why is a gap.
    let mut silent = graph.clone();
    silent.exception_cleanup.as_mut().unwrap().evidence.status = AnalysisStatus::Partial;
    let now = run(&silent);
    assert_eq!(now.status, DecompilationStatus::Partial);
    assert!(reasons(&now).contains(&"source IR coverage is partial"));

    for (format, architecture) in [("elf", "x86_64"), ("pe", "aarch64"), ("macho", "x86_64")] {
        let mut other = function(&MOV_EAX_1);
        other.format = format.to_owned();
        other.architecture = architecture.to_owned();
        assert!(!has_continuations(&other), "{format} {architecture}");
        assert!(super::sections(&other).is_empty());
    }
    let mut none = function(&MOV_EAX_1);
    none.exception_cleanup
        .as_mut()
        .unwrap()
        .evidence
        .pe_scope_table = Some(fh4(&[]));
    assert!(!has_continuations(&none));
    none.exception_cleanup = None;
    assert!(!has_continuations(&none));
}

/// Two proofs of catch funclets that throw again, of three funclets and of
/// one: a line each, in front of the continuations, which stay as they are.
#[test]
fn catch_funclets_that_throw_again_are_counted_in_front_of_the_continuations() {
    let mut graph = function(&MOV_EAX_1);
    let before = run(&graph).text();
    graph.warnings.extend([
        format!("{HANDLER_PROVENANCE_PREFIX}FH4 catch funclet at 0x{FUNCLET:x} rethrows through _CxxThrowException with both arguments null and has no normal continuation (3 proved catch funclets)"),
        format!("{HANDLER_PROVENANCE_PREFIX}FH4 catch funclet at 0x140003400 rethrows through a local CRT routine and KERNEL32!RaiseException with a noncontinuable C++ exception record and has no normal continuation (1 proved catch funclets)"),
    ]);
    let text = run(&graph).text();
    let notes: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("// exception handler"))
        .collect();
    assert_eq!(
        notes,
        [
            "// exception handlers: an exception raised in this function can enter one of 3 catch funclets, the first at 0x140003000, functions of their own, which throw it again and never come back here",
            "// exception handler: an exception raised in this function can enter the catch funclet 0x140003400, a function of its own, which throws it again and never comes back here",
        ]
    );
    let continuation = text.find("exception_continuation_").unwrap();
    assert!(
        text.rfind("// exception handler").unwrap() < continuation,
        "{text}"
    );
    let rest: Vec<&str> = text
        .lines()
        .filter(|line| !line.starts_with("// exception handler"))
        .collect();
    assert_eq!(rest, before.lines().collect::<Vec<_>>());
}

/// The fixture with the call in its ordinary block replaced by a five-byte
/// `nop dword [rax+rax]`.
fn function_without_call(head: &[u8]) -> FunctionGraph {
    let mut graph = function(head);
    let call = &mut graph.blocks[0].instructions[1];
    call.bytes = crate::analysis::RecordBytes::from_hex("0f1f440000").unwrap();
    call.flow = "next".into();
    graph.call_targets.clear();
    graph
}

#[test]
fn a_continuation_with_a_call_selects_row_75_and_keeps_its_routine() {
    let graph = function(&MOV_EAX_1);
    assert!(has_continuations(&graph));
    assert!(profile::graph_has_pe_x64_call(&graph));
    // Today's dispatcher gives row 81, which renders what row 75 does.
    let selected = profile::for_graph(profile::current(), &graph);
    assert_eq!(
        profile::base_profile_id(selected.id),
        profile::X86_GUARD_DISPATCH_PROFILE
    );
    assert!(selected.renders_pe_catch_continuations());
    assert!(selected.carries_registers_through_loads());
    let callees = crate::decompile::calls::NoCallees;
    assert_eq!(
        profile::for_graph_with_callees(profile::current(), &graph, &callees),
        selected
    );
    let now = run(&graph);
    let text = now.text();
    assert_eq!(now.status, DecompilationStatus::Complete, "{text}");
    assert!(text.contains("exception_continuation_140001011("), "{text}");
    assert!(text.contains("return 1;"), "{text}");
    // Row 73 (sweep v114) still selects and renders as it did: the saved
    // v114 text of this graph is what row 73 gives it today, and row 75
    // gives the same text where no load is carried to a call.
    let row_73 = profile::for_graph(current_over(profile::PE_CATCH_CONTINUATION_PROFILE), &graph);
    assert_eq!(
        profile::base_profile_id(row_73.id),
        profile::PE_CATCH_CONTINUATION_PROFILE
    );
    // The same twin offsets over the two rows. Row 73 shows no XMM values.
    assert!(!row_73.renders_xmm_values());
    assert_eq!(
        selected.id - row_73.id,
        profile::X86_GUARD_DISPATCH_PROFILE - profile::PE_CATCH_CONTINUATION_PROFILE
    );
    let v114 = pipeline::run(&graph, &pipeline::Context::for_profile(row_73)).decompilation;
    assert!(v114.text().contains("exception_continuation_140001011("));
    assert_eq!(v114.status, DecompilationStatus::Complete);
    let v116 = pipeline::run(&graph, &pipeline::Context::for_profile(selected)).decompilation;
    assert_eq!(v116.text(), text);
    assert_eq!(v114.text(), v116.text());
}

#[test]
fn a_continuation_without_a_call_keeps_row_73() {
    let graph = function_without_call(&MOV_EAX_1);
    assert!(has_continuations(&graph));
    assert!(!profile::graph_has_pe_x64_call(&graph));
    let selected = profile::for_graph(profile::current(), &graph);
    assert_eq!(
        profile::base_profile_id(selected.id),
        profile::PE_CATCH_CONTINUATION_PROFILE
    );
    assert_eq!(
        profile::for_graph(current_over(profile::PE_CATCH_CONTINUATION_PROFILE), &graph),
        selected
    );
    assert!(selected.renders_pe_catch_continuations());
    assert!(!selected.carries_registers_through_loads());
    let now = run(&graph);
    assert!(
        now.text().contains("exception_continuation_140001011("),
        "{}",
        now.text()
    );

    // A call only inside the continuation counts: its routine is
    // decompiled under the function's profile.
    let mut graph = function_without_call(&MOV_EAX_1);
    let head = &mut graph.exception_cleanup.as_mut().unwrap().blocks[0].instructions[0];
    head.bytes = crate::analysis::RecordBytes::from_hex("e8eaffffff").unwrap();
    head.flow = "call".into();
    assert!(profile::graph_has_pe_x64_call(&graph));
    assert_eq!(
        profile::base_profile_id(profile::for_graph(profile::current(), &graph).id),
        profile::X86_GUARD_DISPATCH_PROFILE
    );
    // Detached blocks of a graph without a rendered continuation do not.
    graph.warnings.pop();
    assert!(!has_continuations(&graph));
    assert!(!profile::graph_has_pe_x64_call(&graph));
}

/// A continuation whose code branches to an unrelated `if` arm, and, after
/// a call that does not return in that arm, another continuation's entry.
/// The first continuation's routine must not absorb the second's code.
fn two_continuations() -> FunctionGraph {
    const JOIN: u64 = ENTRY + 0x10;
    const H: u64 = ENTRY + 0x20;
    const H_ELSE: u64 = H + 8;
    const THROW: u64 = ENTRY + 0x30;
    const CATCH2: u64 = THROW + 5;
    let entry = Block {
        start: ENTRY,
        instructions: vec![
            record(ENTRY, &[0x48, 0x83, 0xec, 0x28], "next", &[ENTRY + 4]),
            record(ENTRY + 4, &[0x90], "next", &[ENTRY + 5]),
            record(ENTRY + 5, &[0xeb, 0x09], "branch", &[JOIN]),
        ],
        successors: smallvec::smallvec![JOIN],
    };
    let join = Block {
        start: JOIN,
        instructions: vec![
            record(JOIN, &[0x48, 0x83, 0xc4, 0x28], "next", &[JOIN + 4]),
            record(JOIN + 4, &[0xc3], "return", &[]),
        ],
        successors: smallvec::SmallVec::new(),
    };
    let head = Block {
        start: H,
        instructions: vec![
            record(H, &[0x48, 0x3d, 0xf7, 0xff, 0xff, 0xff], "next", &[H + 6]),
            record(H + 6, &[0x73, 0x08], "conditional_branch", &[THROW, H_ELSE]),
        ],
        successors: smallvec::smallvec![THROW, H_ELSE],
    };
    let otherwise = Block {
        start: H_ELSE,
        instructions: vec![record(H_ELSE, &[0xeb, 0xe6], "branch", &[JOIN])],
        successors: smallvec::smallvec![JOIN],
    };
    let arm = Block {
        start: THROW,
        instructions: vec![record(
            THROW,
            &[0xe8, 0xcb, 0x0f, 0x00, 0x00],
            "call",
            &[CATCH2],
        )],
        successors: smallvec::smallvec![CATCH2],
    };
    // The second continuation is a block of its own, as the analyzer's
    // continuation leader split makes it.
    let catch2 = Block {
        start: CATCH2,
        instructions: vec![
            record(
                CATCH2,
                &[0xb8, 0x01, 0x00, 0x00, 0x00],
                "next",
                &[CATCH2 + 5],
            ),
            record(CATCH2 + 5, &[0xc3], "return", &[]),
        ],
        successors: smallvec::SmallVec::new(),
    };
    FunctionGraph {
        schema_version: 1,
        stage: "reachable_disassembly".to_owned(),
        format: "pe".to_owned(),
        architecture: "x86_64".to_owned(),
        arm_mode: None,
        entry: ENTRY,
        limits: Limits {
            max_instructions: 64,
            max_blocks: 16,
        },
        status: AnalysisStatus::Partial,
        boundary_confidence: BoundaryConfidence::Verified,
        instruction_count: 11,
        blocks: vec![entry, join],
        exception_cleanup: Some(Box::new(ExceptionCleanup {
            evidence: ExceptionCleanupEvidence {
                ordinary_block_count: 2,
                code_end: ENTRY + 0x300,
                descriptor_file_offset: 0x6000,
                descriptor_bytes: "001000001810000000400000".to_owned(),
                lsda_address: None,
                lsda_file_offset: None,
                macho_lsda_type_table: None,
                pe_scope_table: Some(fh4(&[H, CATCH2])),
                go_recovery: None,
                call_sites: Vec::new(),
                status: AnalysisStatus::Partial,
                call_targets: Vec::new(),
            },
            blocks: vec![head, otherwise, arm, catch2],
        })),
        call_targets: vec![0x1_4000_2000],
        warnings: vec![CONTINUATION_ENTRY_WARNING.to_owned()],
    }
}

#[test]
fn a_continuation_ends_where_another_continuation_starts() {
    const H: u64 = ENTRY + 0x20;
    const THROW: u64 = ENTRY + 0x30;
    const CATCH2: u64 = THROW + 5;
    let graph = two_continuations();
    let sections = sections(&graph);
    let [head, catch] = sections.as_slice() else {
        panic!("two continuations");
    };
    assert_eq!((head.address, catch.address), (H, CATCH2));
    // The first continuation's arm ends at the second continuation: the
    // call before the catch body gets no fallthrough into it.
    let first = head.graph.as_ref().unwrap();
    let arm = first
        .blocks
        .iter()
        .find(|block| block.start == THROW)
        .expect("the arm");
    assert_eq!(arm.instructions.len(), 1, "{:?}", arm.instructions);
    assert_eq!(arm.successors[..], [CATCH2]);
    assert!(
        !first
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .any(|instruction| instruction.address == CATCH2),
        "the catch body is not part of the first routine"
    );
    // The catch continuation still shows its own code.
    let catch_graph = catch.graph.as_ref().unwrap();
    assert!(
        catch_graph
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .any(|instruction| instruction.address == CATCH2),
    );
    assert!(
        catch_graph
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .any(|instruction| instruction.address == CATCH2 + 5),
    );
    // No instruction is rendered in two routines.
    let first_addresses: Vec<u64> = first
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .map(|instruction| instruction.address)
        .collect();
    for instruction in catch_graph
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
    {
        assert!(
            !first_addresses.contains(&instruction.address),
            "0x{:x} is in both routines",
            instruction.address
        );
    }

    let now = run(&graph);
    let text = now.text();
    let head_name = format!("exception_continuation_{H:x}(");
    let catch_name = format!("exception_continuation_{CATCH2:x}(");
    let head_start = text.find(&head_name).unwrap_or_else(|| panic!("{text}"));
    let catch_start = text.find(&catch_name).unwrap_or_else(|| panic!("{text}"));
    assert!(head_start < catch_start, "{text}");
    // The arm's text stops at the call; the catch body is not printed
    // under the unrelated branch.
    let head_text = &text[head_start..catch_start];
    assert!(!head_text.contains("return 1;"), "{head_text}");
    assert!(text[catch_start..].contains("return 1;"), "{text}");
    // An edge into another continuation is not free: the function stays
    // partial and says where the routine goes.
    assert_eq!(now.status, DecompilationStatus::Partial, "{text}");
    let reason = format!(
        "the recovered control flow at exception continuation 0x{H:x} reaches exception continuation 0x{CATCH2:x}; its code is analyzed as a separate routine, and the transfer is not modeled"
    );
    assert!(
        reasons(&now).contains(&reason.as_str()),
        "{:?}",
        now.unknowns
    );
}

#[test]
fn call_protection_uses_the_instruction_and_the_original_owner() {
    use crate::decompile::provenance::CallProtection;
    let mut graph = function(&MOV_EAX_1);
    let before = pipeline::run(
        &graph,
        &pipeline::Context::for_profile(profile::revision_3()),
    );
    assert!(before.provenance.unwrap().calls[0].protection.is_none());
    let out = pipeline::run(&graph, &pipeline::Context::current());
    let doc = out.provenance.unwrap();
    let call = &doc.calls[0];
    assert_eq!(call.address, ENTRY + 4);
    let Some(CallProtection::Fh4 {
        handlers,
        truncated: false,
    }) = call.protection.as_deref()
    else {
        panic!("missing FH4 call evidence: {call:?}")
    };
    assert_eq!(handlers.len(), 1);
    assert_eq!(handlers[0].handler, FUNCLET);
    assert_eq!(handlers[0].continuation, CONTINUATION);
    assert_eq!(handlers[0].protected, ENTRY + 4..ENTRY + 0xa);
    let encoded = serde_json::to_vec(call).unwrap();
    assert_eq!(
        serde_json::from_slice::<crate::decompile::provenance::StoredCall>(&encoded).unwrap(),
        *call
    );

    let change = |g: &mut FunctionGraph, range, dest| {
        let table = g
            .exception_cleanup
            .as_deref_mut()
            .unwrap()
            .evidence
            .pe_scope_table
            .as_mut()
            .unwrap();
        let h = &mut table.fh4.as_mut().unwrap().catch_continuations[0];
        h.protected_ranges = vec![range];
        h.continuation_address = dest;
    };
    for (range, dest) in [
        (ENTRY..ENTRY + 4, CONTINUATION),
        (ENTRY + 5..ENTRY + 10, CONTINUATION),
        (ENTRY - 1..ENTRY + 10, CONTINUATION),
        (ENTRY..ENTRY + 10, ENTRY + 0x18),
    ] {
        change(&mut graph, range, dest);
        assert!(CallProtection::collect(&graph, profile::current()).is_empty());
    }
    change(&mut graph, ENTRY..ENTRY + 10, CONTINUATION);
    assert_eq!(CallProtection::collect(&graph, profile::current()).len(), 1);
    graph.blocks[0].instructions[1].flow = "indirect_call".into();
    assert_eq!(CallProtection::collect(&graph, profile::current()).len(), 1);
    graph.entry += 1;
    assert!(CallProtection::collect(&graph, profile::current()).is_empty());
}

#[test]
fn check_the_body_and_exception_routine_and_reject_any_changed_suffix() {
    use crate::decompile::{
        calls::NoCallees,
        structure_check::{self, TextCheck},
    };
    let graph = function(&MOV_EAX_1);
    let context = pipeline::Context::current();
    let (mut out, checks) = structure_check::run_with_routines(&graph, &context, &NoCallees);
    assert_eq!(out.decompilation.text(), run(&graph).text());
    assert_eq!(checks.routine_count(), 1);
    assert_eq!(
        checks.check(&out, 0..16),
        TextCheck::Passed { compared: 32 }
    );
    assert_eq!(
        checks.check_abi(&out, 0..16),
        TextCheck::Passed { compared: 32 }
    );
    assert!(matches!(
        structure_check::check(&out.ir, &out, 0..16),
        TextCheck::Failed(_)
    ));
    let last = out.decompilation.lines.last_mut().unwrap();
    last.text.push_str(" return 7;");
    assert!(matches!(checks.check(&out, 0..4), TextCheck::Failed(_)));
    out.decompilation.lines.pop();
    assert!(matches!(checks.check_abi(&out, 0..4), TextCheck::Failed(_)));
}

#[test]
fn check_fh3_notes_even_when_there_is_no_detached_routine() {
    use crate::decompile::{
        calls::NoCallees,
        structure_check::{self, TextCheck},
    };
    let mut graph = function(&MOV_EAX_1);
    graph.instruction_count = 6;
    let cleanup = graph.exception_cleanup.as_deref_mut().unwrap();
    cleanup.blocks.clear();
    let scope = cleanup.evidence.pe_scope_table.as_mut().unwrap();
    scope.kind = "fh3_catch".into();
    scope.fh4 = None;
    scope.fh3_unresolved_catches = vec![FUNCLET];
    let (mut out, checks) =
        structure_check::run_with_routines(&graph, &pipeline::Context::current(), &NoCallees);
    assert_eq!(checks.routine_count(), 0);
    assert_eq!(
        checks.check(&out, 0..16),
        TextCheck::Passed { compared: 16 }
    );
    out.decompilation
        .lines
        .last_mut()
        .unwrap()
        .text
        .push_str("changed");
    assert!(matches!(checks.check(&out, 0..4), TextCheck::Failed(_)));
}

#[test]
fn scoped_exception_evidence_survives_relabeling_and_single_line_pages() {
    use crate::decompile::{
        literals::{StringEncoding, StringEvidence},
        origin::Basis,
        provenance::{
            Provenance, RoutineKind, StoredRoutine, StoredString, StringUsePage, SwitchUsePage,
            routines::relabel,
        },
        tokens::{EntityRef, Token, TokenKind},
    };
    let graph = function(&MOV_EAX_1);
    let out = pipeline::run(&graph, &pipeline::Context::current());
    let mut saved = *out.provenance.unwrap();
    let range = saved.routines[0].annotations.scope;
    assert_eq!(range.entry, CONTINUATION);
    assert_eq!(range.kind, RoutineKind::Continuation);
    let mut body = out.decompilation;
    assert_eq!(body.library_types.as_ref().unwrap().routines, [range]);
    assert!(
        body.lines[range.first_line]
            .text
            .contains("exception_continuation_")
    );
    assert_eq!(range.first_line + range.line_count, body.lines.len());
    assert!(!range.contains(range.first_line - 1));
    assert!(!range.contains(body.lines.len()));
    assert!(!range.intersects(usize::MAX, 1));

    let mut child = saved.clone();
    child.routines.clear();
    child.entry = 0x1000;
    child.instructions = vec![(0x1000, 3, 1), (0x1003, 2, 1)];
    child.origins = vec![vec![], vec![0], vec![1]];
    body.entry = child.entry;
    body.library_types = None;
    let (from, to) = routine_names_of(Kind::Continuation, body.entry);
    let literal = "\"春天 sub_1000\"";
    let text = format!("sub_1000({literal}, sub_10000()); // sub_1000");
    let literal_start = text.find(literal).unwrap() as u32;
    let mut line = comment(text.clone());
    let token = |kind, start, len, origin| Token {
        kind,
        start,
        len,
        origin,
        basis: Basis::Observed,
        origin_truncated: false,
        entity: None,
        assumption: None,
    };
    line.tokens = vec![
        token(TokenKind::Function, 0, 8, 1),
        Token {
            entity: Some(EntityRef::Address { address: 0x2000 }),
            ..token(TokenKind::String, literal_start, literal.len() as u16, 1)
        },
        token(
            TokenKind::Function,
            text.find("sub_10000").unwrap() as u32,
            9,
            1,
        ),
    ];
    let mut header = comment("switch (x) {".into());
    header.tokens = vec![token(TokenKind::Keyword, 0, 6, 2)];
    body.lines = vec![line, header];
    child.strings = vec![StoredString {
        line: 0,
        start: literal_start,
        address: 0x2000,
        value: 3,
        evidence: StringEvidence {
            encoding: StringEncoding::Utf8,
            byte_len: (literal.len() - 2) as u32,
            zero_after: Some(true),
            slice: None,
            wide_prototype: false,
            truncated: false,
        },
        arguments: vec![],
        arguments_truncated: false,
        stores: vec![],
        stores_truncated: false,
    }];
    let mut stored = StoredRoutine::capture(&body, &child, Kind::Continuation, 9, &from, &to);
    stored.shift(3);
    saved.routines = vec![stored];
    let saved: Provenance = serde_json::from_slice(&serde_json::to_vec(&saved).unwrap()).unwrap();
    let mut first = comment(relabel(&body.lines[0], &from, &to));
    assert_eq!(
        first.text,
        format!("{to}({literal}, sub_10000()); // sub_1000")
    );
    let strings = |row: &crate::decompile::SourceLine| {
        StringUsePage::from_lines(12, std::slice::from_ref(row), Some(13), Some(&saved)).uses
    };
    let items = strings(&first);
    let [site] = items.as_slice() else {
        panic!("expected a single resolved child string")
    };
    assert_eq!(
        (site.line, site.routine, site.rendered.as_str()),
        (12, Some(0x1000), literal)
    );
    assert_eq!(site.instructions, [0x1000]);
    let d = site.details.as_ref().unwrap();
    assert_eq!(
        (d.line, d.start),
        (12, first.text.find(literal).unwrap() as u32)
    );
    first.text = first.text.replace("春天", "秋天");
    assert!(strings(&first).is_empty());

    let second = [comment("switch (x) {".into())];
    let pages = |i| SwitchUsePage::from_lines(i, &second, None, Some(&saved)).uses;
    let switches = pages(13);
    let [site] = switches.as_slice() else {
        panic!("expected a single resolved child switch")
    };
    assert_eq!(
        (site.line, site.routine, site.instruction),
        (13, Some(0x1000), Some(0x1003))
    );
    assert!(pages(12).is_empty() && pages(14).is_empty());
}

/// A split FuncInfo, two states, one protected interval, two catches.
/// The typed catch may return to either continuation.
fn fh4_search_graph() -> FunctionGraph {
    let mut graph = function(&[0xb8, 1, 0, 0, 0]);
    let scope = graph
        .exception_cleanup
        .as_mut()
        .unwrap()
        .evidence
        .pe_scope_table
        .as_mut()
        .unwrap();
    let witness = |rva: u64, bytes: &str| PeExceptionScopeWitness {
        address: ENTRY - 0x1000 + rva,
        file_offset: rva,
        bytes: bytes.to_owned(),
    };
    let typed = witness(0x4051, "2200600000003000002224");
    let fallback = witness(0x405c, "11801030000022");
    scope.witnesses = vec![
        witness(0x4000, "04400000182040"),
        witness(0x4007, "00003040000040400000"),
        witness(0x4020, "040808"),
        witness(0x4030, "0200000250400000"),
        witness(0x4040, "0408020c00"),
        witness(0x4050, "04"),
        typed.clone(),
        fallback.clone(),
    ];
    let rows = &mut scope.fh4.as_mut().unwrap().catch_continuations;
    rows[0].record = typed;
    rows.push(PeFh4Catch {
        continuation_address: CONTINUATION + 1,
        ..rows[0].clone()
    });
    rows.push(PeFh4Catch {
        record: fallback,
        catch_function_address: FUNCLET + 16,
        ..rows[0].clone()
    });
    graph
}

#[test]
fn verified_fh4_queries_types_once_and_never_selects_a_return_pc() {
    use crate::decompile::provenance::{
        CallProtection, CatchMatch, ExceptionDecision::*, ExceptionFacts,
    };
    let graph = fh4_search_graph();
    let facts = |answer: Option<bool>| ExceptionFacts::Cpp {
        matches: answer
            .into_iter()
            .map(|matched| CatchMatch {
                record: ENTRY + 0x3051,
                matched,
            })
            .collect(),
    };
    let old = CallProtection::collect(&graph, profile::revision_5());
    let current = CallProtection::collect(&graph, profile::current());
    let old = &old[&(ENTRY + 4)];
    assert!(!serde_json::to_string(old).unwrap().contains("search"));
    assert_eq!(old.select(&facts(None)).decision, IncompleteTable);
    let scope = &current[&(ENTRY + 4)];
    let typed = ENTRY + 0x3051;
    let other = ENTRY + 0x305c;
    assert_eq!(
        scope.select(&facts(None)).decision,
        NeedMatch {
            record: typed,
            descriptor: ENTRY + 0x5000
        }
    );
    assert_eq!(
        scope.select(&facts(Some(true))).decision,
        SelectCatch {
            record: typed,
            handler: FUNCLET
        }
    );
    let miss = scope.select(&facts(Some(false)));
    assert_eq!(miss.examined, [typed, other]);
    assert_eq!(
        miss.decision,
        SelectCatch {
            record: other,
            handler: FUNCLET + 16
        }
    );
    let incomplete =
        |s: &CallProtection| assert_eq!(s.select(&facts(Some(false))).decision, IncompleteTable);
    let mut truncated = scope.clone();
    if let CallProtection::Fh4 { truncated, .. } = &mut truncated {
        *truncated = true;
    }
    incomplete(&truncated);
    for case in 0..7 {
        let mut broken = fh4_search_graph();
        let t = broken
            .exception_cleanup
            .as_mut()
            .unwrap()
            .evidence
            .pe_scope_table
            .as_mut()
            .unwrap();
        let fh = t.fh4.as_mut().unwrap();
        match case {
            0 => {
                t.witnesses.remove(1);
            }
            1 => {
                fh.catch_continuations.pop();
            }
            2 => fh.catch_continuations[0].protected_ranges[0].end += 1,
            3 => fh.catch_continuations[2].record.file_offset += 1,
            4 => fh.unsupported.push("missing catch".into()),
            5 => t.witnesses[1].bytes.replace_range(..2, "01"),
            _ => {
                let mut w = t.witnesses[2].clone();
                w.bytes = "00".into();
                t.witnesses.push(w);
            }
        }
        incomplete(&CallProtection::collect(&broken, profile::current())[&(ENTRY + 4)]);
    }
}
