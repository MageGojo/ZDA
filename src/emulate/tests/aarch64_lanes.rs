// Modified by apizero for ZDA. See NOTICE.
//! Revision 2, including pre-instruction reads and exception flags.
use super::*;
use crate::decompile::profile;
use crate::ir::{self, LiftStatus, arm64e_x1_tests::graph};

const SCHEMA: u32 = ir::AARCH64_PE_GAPS_IR_SCHEMA_VERSION;

fn checked_lift(word: u32) -> Vec<Effect> {
    let mut g = graph(word, CODE, "next");
    let mut tail = graph(0xd65f03c0, CODE + 4, "return");
    g.blocks[0]
        .instructions
        .append(&mut tail.blocks[0].instructions);
    g.instruction_count += 1;
    let live = ir::lift_for_execution(&g, SCHEMA);
    let instr = &live.blocks[0].instructions[0];
    assert_eq!(instr.status, LiftStatus::Exact, "{word:08x}");
    let selected = profile::for_graph(profile::current(), &g);
    // The four scalar FMADD-family encodings already have a lift. They also
    // guard the operand order of the shared fused arithmetic helper.
    if word & 0xff80_0000 != 0x1f00_0000 {
        assert_eq!(selected.output_revision(), 2, "{word:08x}");
    }
    let text = ir::lift_function_for_profile(&g, selected);
    assert_eq!(
        text.blocks[0].instructions[0].effects, instr.effects,
        "{word:08x}"
    );
    let native = crate::decompile::ssa_build::build(&live, &Default::default())
        .unwrap_or_else(|e| panic!("native SSA {word:08x}: {e:?}"));
    native
        .function
        .validate()
        .unwrap_or_else(|e| panic!("invalid HIR {word:08x}: {e:?}"));
    for effect in &instr.effects {
        let legacy = crate::ssa::effect_variables(effect, SCHEMA);
        // Older schema-47 intrinsics such as ADDW are native-only.
        if !matches!(effect,Effect::Write{value:ir::Value::Aarch64Intrinsic{op,..},..}
            if !matches!(op,ir::Aarch64IntrinsicOp::IntegerLanes{..}))
        {
            assert!(legacy.is_some(), "SSA {word:08x}: {effect:?}");
        }
    }
    eval::check_widths(&instr.effects).1.unwrap();
    let encoded = serde_json::to_vec(&instr.effects).unwrap();
    let roundtrip: Vec<Effect> = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(roundtrip, instr.effects);
    roundtrip
}

fn execute(effects: &[Effect], v: [u128; 3], flags: u32) -> (u128, u32) {
    let mut state = Machine::default();
    for (i, input) in v.into_iter().enumerate() {
        state.set_of(&ir::aarch64_v(i as u32), input);
    }
    state.set("fpsr", flags.into());
    let mut mem = Memory::new(Loader::new(None), 4096, 4096);
    let mut exec = Exec::new(
        &state,
        &mut mem,
        CODE + 4,
        false,
        1,
        eval::Writes::default(),
    );
    exec.run(effects).unwrap();
    let (_, _, _, mut writes) = exec.finish();
    eval::commit(&mut writes, &mut state, &mut mem, true).unwrap();
    assert_eq!(state.register_of(&ir::aarch64_v(1)), v[1]);
    assert_eq!(state.register_of(&ir::aarch64_v(2)), v[2]);
    (
        state.register_of(&ir::aarch64_v(0)),
        state.register("fpsr") as u32,
    )
}

#[test]
fn only_matching_graphs_use_the_new_revision() {
    let g = graph(0x6e22_1420, CODE, "next"); // urhadd v0.16b, v1.16b, v2.16b
    let old = profile::for_graph(profile::revision_1(), &g);
    let new = profile::for_graph(profile::current(), &g);
    assert_eq!(
        new.id ^ old.id,
        profile::OUTPUT_REVISION_1 ^ profile::OUTPUT_REVISION_2
    );
    assert_eq!(profile::profile(old.id), Some(old));
    assert_eq!(profile::profile(new.id), Some(new));
    let base = new.id & !profile::OUTPUT_REVISION_MASK;
    assert!(profile::profile(base | profile::OUTPUT_REVISION_4).is_some());
    // Revisions through 7 are defined. The next ordinary revision is reserved.
    assert!(profile::profile(base | (8 << 7)).is_none());
    let old_ir = ir::lift_function_for_profile(&g, old);
    assert_eq!(old_ir.blocks[0].instructions[0].status, LiftStatus::Opaque);
    assert_eq!(
        ir::lift_function_for_schema(&g, SCHEMA).blocks[0].instructions[0].status,
        LiftStatus::Opaque
    );
    for word in [
        0xd503_201f,
        0x2e62_d420,
        0x0ee2_6c20,
        0x0ee1_4820,
        0x0ee2_8020,
        0xffff_ffff,
    ] {
        let g = graph(word, CODE, "next");
        assert!(!ir::graph_has_aarch64_lane_arithmetic(&g), "{word:08x}");
        assert_eq!(
            profile::for_graph(profile::revision_1(), &g).id,
            profile::for_graph(profile::current(), &g).id
        );
    }
}

#[test]
fn integer_lanes_wrap_extend_and_clear_the_upper_half() {
    // 8-bit signed minimum. An inactive high half is cleared.
    assert_eq!(
        execute(&checked_lift(0x0e22_6c20), [!0, 0x7f80, 0x8000], 1),
        (0x8080, 1)
    );
    // URHADD rounds up before narrowing. Adding 255 and 254 must not wrap.
    assert_eq!(
        execute(&checked_lift(0x6e22_1420), [0, !0, !0 - 1], 0),
        (!0, 0)
    );
    // UMLAL2 reads v0.b[8] = 2 and v0.h[0] = 65535 before writing v0.
    assert_eq!(
        execute(
            &checked_lift(0x6e22_8000),
            [(2 << 64) | 65535, 0, 3 << 64],
            0
        ),
        ((2 << 64) | 5, 0)
    );
    // SMLAL sign-extends its narrow operands, then adds modulo 2^32.
    assert_eq!(
        execute(&checked_lift(0x0e62_8020), [2, 65535, 4], 0),
        (0xffff_fffe, 0)
    );
    // ADDP Dd, Vn.2D
    assert_eq!(
        execute(
            &checked_lift(0x5ef1_b820),
            [!0, (2 << 64) | u64::MAX as u128, 0],
            0
        ),
        (1, 0)
    );
}

#[test]
fn narrowing_preserves_low_half_and_sticky_saturation() {
    const QC: u32 = 1 << 27;
    // SQXTN2 of [-129, 128, 0, ...] merges [-128, 127, ...] into its own high half.
    assert_eq!(
        execute(&checked_lift(0x4e21_4800), [0x0080_ff7f, 0, 0], 1),
        ((0x7f80 << 64) | 0x0080_ff7f, QC | 1)
    );
    assert_eq!(
        execute(&checked_lift(0x0e21_4820), [!0, 0x007f_ff80, 0], QC),
        (0x7f80, QC)
    );
    assert_eq!(
        execute(&checked_lift(0x0e21_4820), [!0, 0x007f_ff80, 0], 0),
        (0x7f80, 0)
    );
    assert_eq!(
        execute(&checked_lift(0x6e21_2800), [0x0100_ffff, 0, 0], 0),
        ((0xff00 << 64) | 0x0100_ffff, QC)
    );
}

#[test]
fn floating_pair_add_uses_both_lanes_only() {
    // FADDP v0.4s, v1.4s, v2.4s. Adjacent pairs precede the other source.
    let pack = |lanes: [f32; 4]| {
        lanes.into_iter().enumerate().fold(0_u128, |v, (i, f)| {
            v | (u128::from(f.to_bits()) << (32 * i))
        })
    };
    assert_eq!(
        execute(
            &checked_lift(0x6e22_d420),
            [!0, pack([1., 2., 4., 8.]), pack([3., -2., 4., -8.])],
            0
        ),
        (pack([3., 12., 1., -4.]), 0)
    );
    let pair = ((1.25f32.to_bits() as u128) << 32) | (-1.5f32).to_bits() as u128;
    assert_eq!(
        execute(
            &checked_lift(0x7e30_d820),
            [!0, pair | (u128::MAX << 64), 0],
            0
        ),
        ((-0.25f32).to_bits() as u128, 0)
    );
    let pair = ((1.25f64.to_bits() as u128) << 64) | 2.5f64.to_bits() as u128;
    assert_eq!(
        execute(&checked_lift(0x7e70_d820), [!0, pair, 0], 0),
        (3.75f64.to_bits() as u128, 0)
    );
}

#[test]
#[ignore = "generate the independent observations with benchmarks/output-revision-2/lanes.py"]
fn compare_qemu_lane_observations() {
    // Fixed-size observations only. The test reads data and never runs guest binaries.
    let path = std::env::var_os("ZDA_A64_LANE_CASES").expect("path to generated observations");
    check_lane_observations(&std::fs::read(path).unwrap(), 8343, 12);
    if let Some(stress) = std::env::var_os("ZDA_A64_HALF_CASES") {
        check_lane_observations(&std::fs::read(stress).unwrap(), 490, 512);
    }
}

fn check_lane_observations(data: &[u8], encodings: usize, trials: usize) {
    assert_eq!(data.len(), encodings * trials * 96);
    let mut seen = std::collections::HashSet::new();
    for group in data.chunks_exact(trials * 96) {
        let word = u32::from_le_bytes(group[..4].try_into().unwrap());
        assert!(seen.insert(word));
        let lifted = checked_lift(word);
        for (i, row) in group.as_chunks::<96>().0.iter().enumerate() {
            let int = |pos: usize| u32::from_le_bytes(row[pos..pos + 4].try_into().unwrap());
            let vector = |pos: usize| u128::from_le_bytes(row[pos..pos + 16].try_into().unwrap());
            assert_eq!(int(0), word);
            let actual = execute(&lifted, [vector(16), vector(32), vector(48)], int(4));
            assert_eq!(actual, (vector(64), int(80)), "word {word:08x}, case {i}");
        }
    }
    assert_eq!(seen.len(), encodings);
}

#[test]
fn elf_conversions_match_the_established_macho_effects_and_preserve_old_profiles() {
    for word in [
        0x5e21_d820,
        0x7ee1_b820,
        0x4e61_d820,
        0x6e21_d862,
        0x0ea1_b8a4,
        0x6ee1_b8e6,
        0x6ea2_d420,
        0x1e22_0420,
        0x1e62_0430,
    ] {
        let mut g = graph(word, CODE, "next");
        let expected = ir::lift_aarch64_gap(word).unwrap();
        g.format = "elf".into();
        let old = profile::for_graph(profile::revision_1(), &g);
        let current = profile::for_graph(profile::current(), &g);
        let before = ir::lift_function_for_profile(&g, old);
        let after = ir::lift_function_for_profile(&g, current);
        assert_eq!(
            before.blocks[0].instructions[0].status,
            LiftStatus::Opaque,
            "{word:08x}"
        );
        assert_eq!(
            after.blocks[0].instructions[0].effects, expected,
            "{word:08x}"
        );
        assert_eq!(
            after.blocks[0].instructions[0].status,
            LiftStatus::Exact,
            "{word:08x}"
        );
    }
}

#[test]
fn indexed_and_dot_products_read_the_selected_group_before_writing() {
    // MUL v0.8h,v1.8h,v2.h[7]. The last index bit must not select V18.
    assert_eq!(
        execute(&checked_lift(0x4f72_8820), [!0, 4, 7 << 112], 0),
        (28, 0)
    );
    // SDOT V0.4S,V1.16B,V2.4B[0] with a negative factor and an accumulator.
    assert_eq!(
        execute(&checked_lift(0x4f82_e020), [3, 0x0200000004, 0xff], 1),
        (0xffff_fffe_ffff_ffff, 1)
    );
    // SMLSL V0.2D,V1.2S,V18.S[3] must retain the high register bit.
    let [
        Effect::Write {
            value: ir::Value::Aarch64Intrinsic { operands, op },
            ..
        },
    ] = &checked_lift(0x0fb2_6820)[..]
    else {
        panic!()
    };
    assert_eq!(
        operands[1],
        ir::Value::Read {
            location: Box::new(ir::Location::Register {
                slice: ir::RegisterSlice {
                    root: ir::aarch64_v(18),
                    bits: 128,
                    low_bit: 0
                }
            })
        }
    );
    assert!(op.name().ends_with("_lane3"));
}

#[test]
fn floating_selected_elements_are_not_host_vector_broadcasts() {
    let pack = |f: f32| u128::from(f.to_bits());
    let v = [pack(5.), pack(2.), pack(3.) << 96];
    // Even a 64-bit vector operation can read lane 3 of a 128-bit register.
    assert_eq!(execute(&checked_lift(0x0fa2_1820), v, 0), (pack(11.), 0));
    assert_eq!(execute(&checked_lift(0x5fa2_5820), v, 0), (pack(-1.), 0));
    let v = [pack(5.), pack(2.), pack(3.)];
    for (word, expected) in [
        (0x1f02_0020, 11.),
        (0x1f02_8020, -1.),
        (0x1f22_0020, -11.),
        (0x1f22_8020, 1.),
        (0x1e22_8820, -6.),
    ] {
        assert_eq!(execute(&checked_lift(word), v, 0), (pack(expected), 0));
    }
    let bits = pack(1.);
    assert_eq!(
        execute(&checked_lift(0x0f03_f600), [!0, 0, 0], 1),
        (bits | (bits << 32), 1)
    );
    // min and max of different signed zeros are independent of argument order.
    let negative = pack(-0.);
    for regs in [[!0, negative, 0], [!0, 0, negative]] {
        assert_eq!(execute(&checked_lift(0x4ea2_f420), regs, 0), (negative, 0));
        assert_eq!(execute(&checked_lift(0x4e22_f420), regs, 0), (0, 0));
    }
}

#[test]
fn indexed_inputs_reject_misaligned_slices_and_reserved_encodings() {
    for word in [
        0x0fc2_1020,
        0x4fe2_1020,
        0x5fe2_1020,
        0x0e62_f420,
        0x0f02_8020,
        0x2f03_f600,
    ] {
        assert!(
            !ir::graph_has_aarch64_lane_arithmetic(&graph(word, CODE, "next")),
            "{word:08x}"
        );
    }
    for low_bit in [1, 16, 97, 128] {
        for word in [0x4fa2_1820, 0x5fa2_1820] {
            let mut bad = checked_lift(word);
            let slice = match &mut bad[0] {
                Effect::Aarch64VectorFloat { operands, .. } => &mut operands[2],
                Effect::Aarch64Float { operands, .. } => {
                    let ir::Value::Read { location } = &mut operands[1] else {
                        panic!()
                    };
                    let ir::Location::Register { slice } = location.as_mut() else {
                        panic!()
                    };
                    slice
                }
                _ => panic!(),
            };
            slice.low_bit = low_bit;
            assert!(crate::ssa::effect_variables(&bad[0], SCHEMA).is_none());
            assert!(crate::decompile::ssa_build::registers_of(&bad[0]).is_none());
        }
    }
}

#[test]
fn vector_products_and_saturating_lanes_use_old_inputs_and_keep_qc() {
    let run = |word, v, flags| execute(&checked_lift(word), v, flags);
    let qc = 1 << 27;
    // MLA and MLS v0.4s, v1.4s, v2.4s wrap within each lane.
    assert_eq!(run(0x4ea2_9420, [1, 0xffff_ffff, 2], 1), (0xffff_ffff, 1));
    assert_eq!(run(0x6ea2_9420, [0, 2, 1], 0), (0xffff_fffe, 0));
    // SQADD d0,d1,d2 on signed overflow and a preexisting sticky flag.
    let max = i64::MAX as u128;
    assert_eq!(run(0x5ee2_0c20, [u128::MAX, max, 1], 1), (max, qc | 1));
    assert_eq!(run(0x5ee2_0c20, [0, 1, 2], qc), (3, qc));
    // UQSUB must clamp underflow, with independent adjacent lanes.
    assert_eq!(run(0x6ea2_2c20, [0, 7 << 32, 1], 0), (7 << 32, qc));
    // SQRDMULH h0,h1,h2 saturates at the singular minimum pair.
    assert_eq!(run(0x7e62_b420, [0, 0x8000, 0x8000], 0), (0x7fff, qc));
    assert_eq!(run(0x7e62_b420, [0, 1, 0x4000], 0), (1, 0));
}

#[test]
fn rounding_before_narrowing_and_zeroing_have_distinct_effects() {
    const QC: u32 = 1 << 27;
    let words = 0x0800_07fb_fffc_fff8;
    // SQRSHRUN2 reads all of Q0 before replacing just the high half.
    assert_eq!(
        execute(&checked_lift(0x6f0d_8c00), [words, 0, 0], 1),
        ((0xffff_0000 << 64) | words, QC | 1)
    );
    // RSHRN wraps and clears the upper half, with no saturation effect.
    assert_eq!(
        execute(&checked_lift(0x0f0d_8c20), [!0, 0xfffc_0004, 0], 1),
        (1, 1)
    );
    // RADDHN rounds the full sum before taking its high half.
    assert_eq!(
        execute(
            &checked_lift(0x2e22_4020),
            [!0, 0xffff_007f, 0x0001_0001],
            0
        ),
        (1, 0)
    );
    // SRSRA preserves the other lanes and wraps each accumulation separately.
    assert_eq!(
        execute(&checked_lift(0x4f0d_3420), [0x1ff, 4, 0], 0),
        (0x100, 0)
    );
}

#[test]
fn signed_low_byte_variable_shifts_handle_ties_and_extreme_counts() {
    const QC: u32 = 1 << 27;
    let signed = checked_lift(0x5ee2_5420);
    let unsigned = checked_lift(0x7ee2_5420);
    let sat = checked_lift(0x7ee2_5c20);
    let full = u128::from(u64::MAX);
    assert_eq!(execute(&signed, [!0, full - 2, 0x1ff], QC), (full, QC));
    assert_eq!(execute(&unsigned, [!0, full, 0xc0], 0), (1, 0));
    assert_eq!(execute(&unsigned, [!0, full, 0xbf], 0), (0, 0));
    assert_eq!(execute(&signed, [!0, full, 0x80], 0), (0, 0));
    assert_eq!(execute(&sat, [0, 0, 127], 1), (0, 1));
    assert_eq!(execute(&sat, [0, full, 64], 1), (full, QC | 1));
    assert_eq!(execute(&sat, [0, full, 63], QC), (full, QC));
}

#[test]
fn shifts_refuse_reserved_forms_and_inconsistent_status_operands() {
    use ir::{Aarch64IntegerLanes as Op, Aarch64IntrinsicOp, Aarch64LaneShift as Shift};
    for word in [
        0x0fe2_5420, // non-scalar one-lane D encoding
        0x5e22_5420, // non-saturating SRSHL has no scalar B form
        0x5f0d_8c20, // scalar RSHRN
        0x0f40_9c20, // narrowing from a reserved 128-bit element
        0x2ee2_4020, // high-half add with reserved size 11
        0x1f0d_9c20, // invalid scalar Q bit for the shift class
    ] {
        assert_eq!(Shift::decode(word), None, "{word:08x}");
    }
    let make = |function, status| Aarch64IntrinsicOp::IntegerLanes {
        operation: Op::Shift { function, status },
    };
    let round = Shift::decode(0x0f0d_8c20).unwrap();
    assert!(make(round, false).valid());
    assert!(!make(round, true).valid());
    for amount in [0, 9, u8::MAX] {
        let overlong = Shift::Narrow {
            bits: 64,
            lane: 8,
            amount,
            round: true,
            conversion: None,
        };
        assert!(!make(overlong, false).valid());
    }
    let mut effects = checked_lift(0x6f0d_8c00);
    let Effect::Write {
        value: ir::Value::Aarch64Intrinsic { operands, .. },
        ..
    } = &mut effects[0]
    else {
        panic!()
    };
    let ir::Value::Read { location } = &mut operands[1] else {
        panic!()
    };
    let ir::Location::Register { slice } = location.as_mut() else {
        panic!()
    };
    assert_eq!(slice.root, "fpsr");
    slice.root = ir::aarch64_v(1);
    assert!(crate::ssa::effect_variables(&effects[0], SCHEMA).is_none());
    assert!(crate::decompile::ssa_build::registers_of(&effects[0]).is_none());
}

#[test]
fn half_element_uses_three_index_bits_and_four_register_bits() {
    let word = 0x4f32_9820; // fmul v0.8h, v1.8h, v2.h[7]
    let effects = checked_lift(word);
    let Effect::Aarch64VectorFloat {
        op,
        bits,
        lane_bits,
        operands,
        destination,
    } = &effects[0]
    else {
        panic!()
    };
    let operand = operands.last().unwrap();
    assert_eq!(operand.root.as_str(), "v2");
    assert_eq!((operand.bits, operand.low_bit), (16, 112));
    assert_eq!((*bits, *lane_bits), (128, 16));
    let ones = 0x3c00_3c00_3c00_3c00_3c00_3c00_3c00_3c00;
    let twos = 0x4000_4000_4000_4000_4000_4000_4000_4000;
    assert_eq!(execute(&effects, [0, ones, 0x4000 << 112], 1), (twos, 1));
    for (reg, lo) in [(16, 112), (31, 0), (2, 113), (2, 128), (2, 17)] {
        let mut bad = operands.clone();
        let last = bad.last_mut().unwrap();
        last.root = ir::aarch64_v(reg);
        last.low_bit = lo;
        assert!(!op.valid_operands(*bits, *lane_bits, &bad, destination));
    }
    assert!(!ir::Aarch64VectorFloatOp::ConvertFromSigned.valid_operands(
        128,
        16,
        &operands[..1],
        destination
    ));
    let g = graph(word, CODE, "next");
    let old = profile::for_graph(profile::revision_1(), &g);
    assert_eq!(
        ir::lift_function_for_profile(&g, old).blocks[0].instructions[0].status,
        LiftStatus::Opaque
    );
}

#[test]
fn binary16_upper_conversion_preserves_the_low_half_and_rejects_non_default_modes() {
    let narrow = checked_lift(0x4e21_6820);
    let widen = checked_lift(0x4e21_7820);
    let old = 0x7e11_0000_8000_7bff;
    let src = 0x7f80_0000_bf80_0000_3fc0_0000_3f80_0000;
    let (result, flags) = execute(&narrow, [old, src, 0], 1 << 27);
    assert_eq!(result, (0x7c00_bc00_3e00_3c00 << 64) | old);
    assert_eq!(execute(&widen, [0, result, 0], flags), (src, 1 << 27));
    for bit in [19, 22, 24, 25, 26] {
        let mut machine = Machine::default();
        machine.set("fpcr", 1 << bit);
        let mut mem = Memory::new(Loader::new(None), 4096, 4096);
        let mut exec = Exec::new(
            &machine,
            &mut mem,
            CODE + 4,
            false,
            1,
            eval::Writes::default(),
        );
        assert!(exec.run(&narrow).is_err());
    }
}
