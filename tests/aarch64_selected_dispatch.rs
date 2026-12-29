// Modified by APIzero for ZDA. See NOTICE.
//! A sparse selector established by data flow, without a branch guard.
mod common;

use anyhow::Result;
use common::{Scratch, corpus::*};
use zda::{
    analysis::{AnalysisStatus, FunctionGraph, Limits, analyze_function},
    decompile::{DecompilationStatus, eval, pipeline},
    image::Image,
    jump_table::{JumpTableEvidence, SelectorProof},
};

const START: u64 = ELF_BASE + ELF_TEXT_OFFSET as u64;
const RET: u32 = 0xd65f03c0;
const NOP: u32 = 0xd503201f;
const CASE: usize = 15;
const JUMP: usize = CASE - 1;

fn adr(register: u32, delta: usize) -> u32 {
    let n = u32::try_from(delta).unwrap();
    assert!(n < 1 << 20);
    0x10000000 | ((n & 3) << 29) | ((n >> 2) << 5) | register
}

// x0 < 1 ? 0 : x0 < 2 ? 1 : x0 < 4 ? 2 : 4 (unsigned W0).
// Row 3 deliberately points outside executable data. Following the whole
// interval either loses this dispatch or invents an out-of-range transfer.
fn fixture(width: usize, bridge: bool, change: impl FnOnce(&mut [u32])) -> (Vec<u8>, usize) {
    let mut code = [
        0x7100101f,                            // cmp w0,#4
        0x5280004a,                            // mov w10,#2
        0x52800089,                            // mov w9,#4
        0x1a893149,                            // csel w9,w10,w9,lo
        0x7100081f,                            // cmp w0,#2
        0x1a9f2528,                            // csinc w8,w9,wzr,hs
        0x7100041f,                            // cmp w0,#1
        0x1a8833e8,                            // csel w8,wzr,w8,lo
        if bridge { 0x540001e0 } else { NOP }, // b.eq to the last ret
        NOP,
        0,           // adr x9,table
        adr(10, 16), // adr x10,case0
        match width {
            1 => 0x3868692b, // ldrb w11,[x9,x8]
            2 => 0x7868792b, // ldrh w11,[x9,x8,lsl #1]
            4 => 0xb8a8792b, // ldrsw x11,[x9,x8,lsl #2]
            _ => unreachable!(),
        },
        if width == 4 { 0x8b0b014a } else { 0x8b0b094a }, // add x10,x10,x11[,lsl #2]
        0xd61f0140,                                       // br x10
        0x52800160,
        RET, // 11
        0x528002c0,
        RET, // 22
        0x52800420,
        RET, // 33
        0x52800580,
        RET, // 44
        RET,
    ];
    let table = [0u32, 2, 4, 255, 6]
        .into_iter()
        .flat_map(|index| {
            let delta = if width == 4 { index * 4 } else { index };
            delta.to_le_bytes()[..width].to_vec()
        })
        .collect();
    let size = code.len() * 4;
    let mut elf = elf64(
        183,
        &vec![0; size],
        &[("dispatch".to_owned(), 0, size as u64)],
        vec![ElfSection {
            name: ".rodata",
            kind: 1,
            flags: 2,
            data: table,
        }],
        false,
    );
    let offset = elf.extra[0].0;
    code[10] = adr(9, offset - ELF_TEXT_OFFSET - 10 * 4);
    change(&mut code);
    for (i, w) in code.into_iter().enumerate() {
        le32(&mut elf.bytes, ELF_TEXT_OFFSET + i * 4, w);
    }
    (elf.bytes, offset)
}

fn analyze(bytes: &[u8]) -> Result<FunctionGraph> {
    analyze_at(bytes, START)
}

fn analyze_at(bytes: &[u8], entry: u64) -> Result<FunctionGraph> {
    let scratch = Scratch::new("selected-dispatch");
    let path = scratch.file("switch.bin", bytes);
    analyze_function(
        &Image::open(&path)?,
        entry,
        Limits {
            max_instructions: 256,
            max_blocks: 64,
        },
    )
}

#[test]
fn constant_arms_bound_a_sparse_indirect_branch() -> Result<()> {
    for width in [1, 2, 4] {
        for bridge in [false, true] {
            let (bytes, offset) = fixture(width, bridge, |_| {});
            let graph = analyze(&bytes)?;
            assert_eq!(
                graph.status,
                AnalysisStatus::Complete,
                "width={width} bridge={bridge} {:?}",
                graph.warnings
            );
            let jump = graph
                .blocks
                .iter()
                .flat_map(|b| &b.instructions)
                .find(|r| r.address == START + JUMP as u64 * 4)
                .unwrap();
            let table = jump.jump_table.as_ref().unwrap();
            assert_eq!(table.table_file_offset, offset as u64);
            assert_eq!(table.default_address, None);
            assert!(table.assumptions.is_empty());
            assert_eq!(table.entries.len(), 4);
            for (ordinal, (row, index)) in table.entries.iter().zip([0, 1, 2, 4]).enumerate() {
                assert_eq!(row.index, index);
                let at = offset + width * index as usize;
                assert_eq!(row.file_offset, at as u64);
                assert_eq!(row.entry_address, ELF_BASE + at as u64);
                assert_eq!(
                    row.bytes,
                    bytes[at..at + width]
                        .iter()
                        .map(|v| format!("{v:02x}"))
                        .collect::<String>()
                );
                assert_eq!(row.target_address, START + (CASE + ordinal * 2) as u64 * 4);
                assert!(jump.successors.contains(&row.target_address));
            }
            assert!(table.selector_proof.is_some());
            let serialized = serde_json::to_vec(&graph)?;
            let reopened: FunctionGraph = serde_json::from_slice(&serialized)?;
            assert_eq!(serde_json::to_vec(&reopened)?, serialized);
        }
    }
    Ok(())
}

#[test]
fn an_unknown_arm_clobber_bad_target_or_new_predecessor_refuses_the_proof() -> Result<()> {
    for (at, word) in [
        (1, NOP),         // one selection arm comes from the caller
        (2, 0x52800809),  // w9 = 64, past the small-set budget
        (7, 0x1a8333e8),  // csel w8,wzr,w3,lo
        (8, 0xaa0303e8),  // mov x8,x3
        (8, 0xb9400008),  // ldr w8,[x0]
        (9, 0x52800068),  // mov w8,#3
        (11, adr(8, 16)), // overwrites the selector before the load
        (12, 0x3866692b), // uses x6 instead of x8
        (13, 0x8b0b014a), // incorrect shift
        (14, 0xd61f0160), // br x11
        (15, 0x17fffffa), // one case bypasses the selector and re-enters the setup
    ] {
        let (bytes, _) = fixture(1, true, |words| words[at] = word);
        let graph = analyze(&bytes)?;
        assert_eq!(graph.status, AnalysisStatus::Partial, "{at}: {word:x}");
        assert!(
            graph
                .blocks
                .iter()
                .flat_map(|b| &b.instructions)
                .all(|r| r.jump_table.is_none())
        );
    }
    let (mut bytes, offset) = fixture(1, false, |_| {});
    bytes[offset + 4] = 0xff;
    assert_eq!(analyze(&bytes)?.status, AnalysisStatus::Partial);
    Ok(())
}

fn check_rendered(graph: &FunctionGraph) {
    let output = pipeline::run(graph, &pipeline::Context::current());
    let text = output.decompilation.text();
    assert!(text.contains("switch ("), "{text}");
    for index in [0, 1, 2, 4] {
        assert!(text.contains(&format!("case {index}:")), "{text}");
    }
    for absent in ["case 3:", "default:", "__jump_indirect"] {
        assert!(!text.contains(absent), "{text}");
    }
    assert_eq!(
        output.decompilation.status,
        DecompilationStatus::Complete,
        "{text}"
    );
    let emitted = output.emitted.as_ref().expect("tree");
    let function = output.ssa.hir().expect("native HIR");
    for seed in 1..=8 {
        let ir = eval::run_ir_with_image(&output.ir, seed, 64, &emitted.tree.image).unwrap();
        let tree = eval::run_tree(function, &emitted.tree, &emitted.calls, seed, 1024).unwrap();
        eval::check_refines_tree(&ir, &tree).unwrap_or_else(|e| panic!("seed {seed}: {e}\n{text}"));
    }
}

#[test]
fn a_sparse_selection_never_executes_the_hole_in_an_elf_or_a_pe() -> Result<()> {
    for width in [1, 2, 4] {
        for bridge in [false, true] {
            let (bytes, offset) = fixture(width, bridge, |_| {});
            check_rendered(&analyze(&bytes)?);
            let code = &bytes[ELF_TEXT_OFFSET..ELF_TEXT_OFFSET + 24 * 4];
            let mut pe = pe(true, 0xaa64, code);
            pe.bytes[pe.directories..pe.directories + 128].fill(0);
            let pos = pe.rdata + 0x350;
            pe.bytes[pos..pos + 5 * width].copy_from_slice(&bytes[offset..offset + 5 * width]);
            le32(&mut pe.bytes, 0x400 + 10 * 4, adr(9, 0x1350 - 10 * 4));
            let graph = analyze_at(&pe.bytes, 0x1_4000_1000)?;
            assert_eq!(
                graph.status,
                AnalysisStatus::Complete,
                "{:?}",
                graph.warnings
            );
            let table = graph
                .blocks
                .iter()
                .flat_map(|b| &b.instructions)
                .find_map(|i| i.jump_table.as_deref())
                .expect("table");
            assert_eq!(table.table_file_offset, pos as u64);
            assert_eq!(table.table_address, 0x1_4000_2350);
            check_rendered(&graph);
            // A valid byte pattern in a writable section cannot prove a destination.
            le32(&mut pe.bytes, pe.sections + 40 + 36, 0xc000_0040);
            assert_eq!(
                analyze_at(&pe.bytes, 0x1_4000_1000)?.status,
                AnalysisStatus::Partial
            );
        }
    }
    Ok(())
}

#[test]
fn inconsistent_citations_leave_an_indirect_jump() -> Result<()> {
    let (bytes, _) = fixture(1, false, |_| {});
    let first = analyze(&bytes)?;
    check_rendered(&first);
    let corruptions: &[fn(&mut JumpTableEvidence)] = &[
        |e| e.entries[0].bytes = "02".into(),
        |e| e.entries[1].entry_address += 1,
        |e| e.entries[2].file_offset += 1,
        |e| e.entries[3].target_address -= 4,
        |e| e.entries[3].index = 3,
        |e| e.selector = "x7".into(),
        |e| e.target_base = None,
        |e| e.default_address = Some(START),
        |e| e.guard_address -= 4,
        |e| e.encoding = "aarch64_absolute_u64".into(),
        |e| {
            if let Some(SelectorProof::ConditionalSelection { values, .. }) = &mut e.selector_proof
            {
                values[3] = 3;
            }
        },
        |e| {
            if let Some(SelectorProof::ConditionalSelection {
                definition_addresses,
                ..
            }) = &mut e.selector_proof
            {
                definition_addresses[0] += 4;
            }
        },
    ];
    let mut accepted = Vec::new();
    for (index, change) in corruptions.iter().enumerate() {
        let mut graph = first.clone();
        let jump = graph
            .blocks
            .iter_mut()
            .flat_map(|b| &mut b.instructions)
            .find_map(|i| i.jump_table.as_deref_mut())
            .expect("table");
        change(jump);
        let output = pipeline::run(&graph, &pipeline::Context::current());
        if output.decompilation.text().contains("switch (")
            || output.decompilation.status == DecompilationStatus::Complete
        {
            accepted.push(index);
        }
    }
    assert!(
        accepted.is_empty(),
        "inconsistent proofs accepted: {accepted:?}"
    );
    Ok(())
}

#[test]
fn two_rows_can_share_a_destination_without_losing_either_label() -> Result<()> {
    let (mut bytes, offset) = fixture(2, false, |_| {});
    bytes[offset + 4..offset + 6].fill(0);
    let graph = analyze(&bytes)?;
    assert_eq!(graph.status, AnalysisStatus::Complete);
    check_rendered(&graph);
    let jump = graph
        .blocks
        .iter()
        .flat_map(|b| &b.instructions)
        .find(|i| i.jump_table.is_some())
        .unwrap();
    assert_eq!(jump.successors.len(), 3);
    Ok(())
}

#[test]
fn a_single_cset_has_exactly_two_alternatives() -> Result<()> {
    let (bytes, _) = fixture(1, false, |words| {
        words[0..6].fill(NOP);
        words[7] = 0x1a9f07e8; // csinc w8,wzr,wzr,eq
    });
    let graph = analyze(&bytes)?;
    assert_eq!(graph.status, AnalysisStatus::Complete);
    let output = pipeline::run(&graph, &pipeline::Context::current());
    let text = output.decompilation.text();
    assert!(
        text.contains("case 0:") && text.contains("case 1:"),
        "{text}"
    );
    assert_eq!(
        output.decompilation.status,
        DecompilationStatus::Complete,
        "{text}"
    );
    Ok(())
}
