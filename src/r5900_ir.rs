// Modified by apizero for ZDA. See NOTICE.
//! Checked Emotion Engine effects. Scalar destinations update only the low
//! 64 bits of the 128-bit GPR; quadword transfers use all 128 bits.
//! The IR makes no EABI call assumption. A separate SSA check handles a
//! subset of ordinary scalar calls under an explicit assumption.

use iced_x86::FlowControl;

use crate::analysis::{Block, InstructionRecord, MIPS_BEFORE_SLOT, MIPS_SLOT_END};
use crate::ir::R5900PackedOp;
use crate::ir::{
    BinaryOp, ControlTarget, Effect, EffectiveAddress, EffectiveAddressParts, InstructionIr,
    LiftStatus, Location, MipsPredicate, R5900_CONDITIONAL_MOVE_IR_SCHEMA_VERSION,
    R5900_FLOAT_MEMORY_IR_SCHEMA_VERSION, R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION, RegisterSlice,
    SelectCondition, Value, decode_hex_into, opaque, r5900_gpr_slice as slice,
};
use crate::mips::{BranchCondition, Control, Decoded};
use crate::r5900::accumulator::{Form, R5900AccumulatorOp};
use crate::r5900::packed::Inputs;

#[cfg(test)]
#[path = "r5900/accumulator_tests.rs"]
mod accumulator_tests;
#[path = "r5900_float.rs"]
pub(crate) mod float;
#[path = "r5900_merge.rs"]
mod merge;
#[cfg(test)]
#[path = "r5900/packed_tests.rs"]
mod packed_tests;
#[path = "r5900/vu.rs"]
pub(crate) mod vu;
#[path = "r5900/vu_math.rs"]
pub(crate) mod vu_math;
#[cfg(test)]
#[path = "r5900/vu_tests.rs"]
mod vu_tests;

fn constant(value: u64, bits: u16) -> Value {
    Value::Constant { value, bits }
}

fn read(location: Location) -> Value {
    Value::Read {
        location: Box::new(location),
    }
}

fn reg(index: u8, bits: u8) -> Value {
    if index == 0 {
        constant(0, u16::from(bits))
    } else {
        read(Location::Register {
            slice: slice(index, bits),
        })
    }
}

fn write(destination: Location, value: Value) -> Effect {
    Effect::Write {
        destination,
        value,
        zero_extend_upper: false,
    }
}

fn put(index: u8, value: Value) -> Effect {
    if index == 0 {
        Effect::Nop
    } else {
        write(
            Location::Register {
                slice: slice(index, 64),
            },
            value,
        )
    }
}

fn binary(op: BinaryOp, left: Value, right: Value, bits: u16) -> Value {
    Value::Binary {
        op,
        left: Box::new(left),
        right: Box::new(right),
        bits,
    }
}

fn extend(value: Value, bits: u16, signed: bool) -> Value {
    Value::Extend {
        value: Box::new(value),
        bits,
        signed,
    }
}

fn less_than(mut left: Value, mut right: Value, signed: bool) -> Value {
    use BinaryOp::{And, Or, ShiftRight, Subtract, Xor};
    // Signed ordering becomes unsigned ordering after both sign bits flip.
    if signed {
        left = binary(Xor, left, constant(1 << 63, 64), 64);
        right = binary(Xor, right, constant(1 << 63, 64), 64);
    }
    let not = |value| binary(Xor, value, constant(u64::MAX, 64), 64);
    let generate = binary(And, not(left.clone()), right.clone(), 64);
    let propagate = not(binary(Xor, left.clone(), right.clone(), 64));
    let difference = binary(Subtract, left, right, 64);
    let borrow = binary(Or, generate, binary(And, propagate, difference, 64), 64);
    binary(ShiftRight, borrow, constant(63, 64), 64)
}

fn address(base: u8, offset: i16) -> EffectiveAddress {
    EffectiveAddress::from(EffectiveAddressParts {
        segment: None,
        linear_bits: None,
        base: (base != 0).then(|| slice(base, 32)),
        index: None,
        index_signed: false,
        scale: 1,
        displacement: if base == 0 { 0 } else { i64::from(offset) },
        address_bits: 32,
        absolute: (base == 0).then(|| u64::from(i32::from(offset) as u32)),
    })
}

fn instruction(
    record: &InstructionRecord,
    status: LiftStatus,
    effects: Vec<Effect>,
) -> InstructionIr {
    InstructionIr {
        address: record.address,
        size: record.size,
        bytes: record.bytes.as_str().into(),
        status,
        effects,
        pe_import: None,
    }
}

fn decode(record: &InstructionRecord) -> Option<(u32, Decoded)> {
    let mut bytes = [0; 4];
    (record.size == 4 && decode_hex_into(&record.bytes, &mut bytes) == Some(4))
        .then(|| crate::r5900::decode(record.address, &bytes))
        .flatten()
        .map(|decoded| (u32::from_le_bytes(bytes), decoded))
}

#[cfg(test)]
fn scalar(record: &InstructionRecord, schema_version: u32) -> InstructionIr {
    ordinary(record, schema_version, false)
}

fn ordinary(record: &InstructionRecord, schema_version: u32, normal_path: bool) -> InstructionIr {
    if record.flow == "r5900_syscall_resume" {
        return opaque(
            record,
            "R5900 kernel syscall effects and return are unverified",
        );
    }
    let Some((word, decoded)) = decode(record) else {
        return opaque(record, "unrecognized R5900 instruction");
    };
    if decoded.control.is_some() || decoded.flow != FlowControl::Next {
        return opaque(record, "R5900 control effect or exception is unresolved");
    }
    let rs = ((word >> 21) & 31) as u8;
    let rt = ((word >> 16) & 31) as u8;
    let rd = ((word >> 11) & 31) as u8;
    let sa = ((word >> 6) & 31) as u64;
    let imm = word as u16;
    let signed = i64::from(imm as i16) as u64;
    let op = word >> 26;
    let conditional_moves = schema_version >= R5900_CONDITIONAL_MOVE_IR_SCHEMA_VERSION;
    let register_binary = |operator, bits: u8| {
        let value = binary(operator, reg(rs, bits), reg(rt, bits), u16::from(bits));
        put(
            rd,
            if bits == 32 {
                extend(value, 64, true)
            } else {
                value
            },
        )
    };
    let immediate = |operator, bits: u8, value| {
        let value = binary(
            operator,
            reg(rs, bits),
            constant(value, u16::from(bits)),
            u16::from(bits),
        );
        put(
            rt,
            if bits == 32 {
                extend(value, 64, true)
            } else {
                value
            },
        )
    };
    let mut status = LiftStatus::Exact;
    let effect = match op {
        0 => match word & 63 {
            function @ (0x0a | 0x0b) if conditional_moves && sa == 0 => put(
                rd,
                Value::Select {
                    condition: SelectCondition::R5900 {
                        register: rt,
                        nonzero: function == 0x0b,
                    },
                    when_true: Box::new(reg(rs, 64)),
                    when_false: Box::new(reg(rd, 64)),
                    bits: 64,
                },
            ),
            // A trapping signed operation writes these bits only on its
            // successful path. Keep the overflow exception unresolved.
            function @ (0x20 | 0x22 | 0x2c | 0x2e) if normal_path && sa == 0 => {
                status = LiftStatus::Partial;
                let operator = if function & 2 == 0 {
                    BinaryOp::Add
                } else {
                    BinaryOp::Subtract
                };
                register_binary(operator, if function >= 0x2c { 64 } else { 32 })
            }
            0x21 => register_binary(BinaryOp::Add, 32),
            0x23 => register_binary(BinaryOp::Subtract, 32),
            0x2d => register_binary(BinaryOp::Add, 64),
            0x2f => register_binary(BinaryOp::Subtract, 64),
            0x24 => register_binary(BinaryOp::And, 64),
            0x25 => register_binary(BinaryOp::Or, 64),
            0x26 => register_binary(BinaryOp::Xor, 64),
            0x27 => put(
                rd,
                binary(
                    BinaryOp::Xor,
                    binary(BinaryOp::Or, reg(rs, 64), reg(rt, 64), 64),
                    constant(u64::MAX, 64),
                    64,
                ),
            ),
            0x2a | 0x2b => put(rd, less_than(reg(rs, 64), reg(rt, 64), word & 63 == 0x2a)),
            shift @ (0 | 2 | 3 | 4 | 6 | 7 | 0x14 | 0x16 | 0x17 | 0x38 | 0x3a | 0x3b | 0x3c
            | 0x3e | 0x3f) => {
                let bits = if shift < 8 { 32 } else { 64 };
                let operator = match shift & 3 {
                    0 => BinaryOp::ShiftLeft,
                    2 => BinaryOp::ShiftRight,
                    _ => BinaryOp::ShiftArithmeticRight,
                };
                let count = if matches!(shift, 4 | 6 | 7 | 0x14 | 0x16 | 0x17) {
                    binary(
                        BinaryOp::And,
                        reg(rs, bits),
                        constant(u64::from(bits - 1), u16::from(bits)),
                        u16::from(bits),
                    )
                } else {
                    constant(sa + if shift >= 0x3c { 32 } else { 0 }, u16::from(bits))
                };
                let value = binary(operator, reg(rt, bits), count, u16::from(bits));
                put(
                    rd,
                    if bits == 32 {
                        extend(value, 64, true)
                    } else {
                        value
                    },
                )
            }
            _ => return opaque(record, "R5900 instruction effects are unmodeled"),
        },
        8 | 0x18 if normal_path => {
            status = LiftStatus::Partial;
            if op == 8 {
                immediate(BinaryOp::Add, 32, signed & u64::from(u32::MAX))
            } else {
                immediate(BinaryOp::Add, 64, signed)
            }
        }
        0x09 => immediate(BinaryOp::Add, 32, signed & u64::from(u32::MAX)),
        0x0a | 0x0b => put(rt, less_than(reg(rs, 64), constant(signed, 64), op == 0x0a)),
        0x19 => immediate(BinaryOp::Add, 64, signed),
        0x0c => immediate(BinaryOp::And, 64, u64::from(imm)),
        0x0d => immediate(BinaryOp::Or, 64, u64::from(imm)),
        0x0e => immediate(BinaryOp::Xor, 64, u64::from(imm)),
        0x0f => put(
            rt,
            constant(((u32::from(imm) << 16) as i32 as i64) as u64, 64),
        ),
        0x1a | 0x1b | 0x22 | 0x26 | 0x2a | 0x2c | 0x2d | 0x2e if normal_path => {
            use crate::ir::R5900MergeOp::*;
            let op = match op {
                0x1a => Ldl,
                0x1b => Ldr,
                0x22 => Lwl,
                0x26 => Lwr,
                0x2a => Swl,
                0x2c => Sdl,
                0x2d => Sdr,
                _ => Swr,
            };
            status = LiftStatus::Partial;
            Effect::R5900Merge {
                op,
                base: rs,
                offset: imm as i16,
                register: rt,
            }
        }
        0x1e | 0x1f if schema_version >= R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION => {
            // The EE masks the low four bits after forming the address.
            // This effect describes the successful memory access.
            let effective = Value::Address {
                address: address(rs, imm as i16),
                bits: 32,
            };
            Effect::R5900Quadword {
                address: Box::new(binary(
                    BinaryOp::And,
                    effective,
                    constant(0xffff_fff0, 32),
                    32,
                )),
                register: rt,
                store: op == 0x1f,
            }
        }
        0x31 | 0x39 if schema_version >= R5900_FLOAT_MEMORY_IR_SCHEMA_VERSION => {
            let offset = imm as i16;
            if rs == 0 && offset % 4 != 0 {
                return opaque(record, "R5900 COP1 memory address is statically misaligned");
            }
            // Describe the nonfaulting transfer while leaving COP1
            // availability and the exceptional memory path unresolved.
            status = LiftStatus::Partial;
            let memory = Location::Memory {
                address: address(rs, offset),
                bits: 32,
            };
            let register = Location::Register {
                slice: RegisterSlice {
                    root: format!("r5900_f{rt}").into(),
                    low_bit: 0,
                    bits: 32,
                },
            };
            if op == 0x31 {
                write(register, read(memory))
            } else {
                write(memory, read(register))
            }
        }
        0x20 | 0x21 | 0x23 | 0x24 | 0x25 | 0x27 | 0x28 | 0x29 | 0x2b | 0x37 | 0x3f => {
            let bits = match op {
                0x20 | 0x24 | 0x28 => 8,
                0x21 | 0x25 | 0x29 => 16,
                0x23 | 0x27 | 0x2b => 32,
                _ => 64,
            };
            let offset = imm as i16;
            // Ordinary memory effects describe the nonfaulting continuation.
            if bits > 8 && (rs != 0 || i32::from(offset) % i32::from(bits / 8) != 0) {
                status = LiftStatus::Partial;
            }
            let address = address(rs, offset);
            let memory = Location::Memory {
                address: address.clone(),
                bits,
            };
            if matches!(op, 0x28 | 0x29 | 0x2b | 0x3f) {
                write(memory, reg(rt, bits as u8))
            } else if rt == 0 {
                Effect::DiscardLoad { address, bits }
            } else {
                let value = read(memory);
                put(
                    rt,
                    if bits == 64 {
                        value
                    } else {
                        extend(value, 64, op <= 0x23)
                    },
                )
            }
        }
        _ => return opaque(record, "R5900 instruction effects are unmodeled"),
    };
    instruction(record, status, vec![effect])
}

fn comparison(condition: BranchCondition) -> (MipsPredicate, u8, u8) {
    match condition {
        BranchCondition::Equal(a, b) => (MipsPredicate::Eq, a, b),
        BranchCondition::NotEqual(a, b) => (MipsPredicate::Ne, a, b),
        BranchCondition::LessThanZero(a) => (MipsPredicate::Lt, a, 0),
        BranchCondition::GreaterEqualZero(a) => (MipsPredicate::Ge, a, 0),
        BranchCondition::LessEqualZero(a) => (MipsPredicate::Le, a, 0),
        BranchCondition::GreaterThanZero(a) => (MipsPredicate::Gt, a, 0),
    }
}

fn scratch(root: &str, bits: u8) -> Location {
    Location::Register {
        slice: RegisterSlice {
            root: root.into(),
            low_bit: 0,
            bits,
        },
    }
}

/// Holds the target of a jump through a register over the delay slot.
const TARGET: &str = "r5900_latched_target";

fn latch_target(register: u8) -> Effect {
    write(scratch(TARGET, 32), reg(register, 32))
}

/// Whether `effect` keeps the return address for the return behind the delay
/// slot, as `jr $ra` does.
pub(crate) fn keeps_return_address(effect: &Effect) -> bool {
    *effect == latch_target(31)
}

fn jump(address: u64) -> Effect {
    Effect::Branch {
        target: ControlTarget::Direct { address },
        condition: None,
    }
}

pub(crate) const SHIFT_AMOUNT: &str = "r5900_sa";

impl R5900PackedOp {
    /// Validate the input contract for deserialized IR before SSA or
    /// evaluation. GPR zero must be an explicit constant.
    pub(crate) fn valid_operands(self, operands: &[Value]) -> bool {
        let widths = self.operand_bits();
        if operands.len() != widths.len() {
            return false;
        }
        operands
            .iter()
            .zip(widths)
            .enumerate()
            .all(|(index, (operand, &width))| {
                let sa = self == Self::Qfsrv && index == 2;
                match operand {
                    Value::Constant { value, bits } if *bits == width && !sa => {
                        if width == 8 {
                            *value < 32
                        } else {
                            *value == 0
                        }
                    }
                    Value::Read { location } if width != 8 => {
                        let Location::Register { slice } = location.as_ref() else {
                            return false;
                        };
                        if slice.low_bit != 0 || u16::from(slice.bits) != width {
                            return false;
                        }
                        if sa {
                            slice.root == SHIFT_AMOUNT
                        } else {
                            matches!(
                                crate::ir::r5900_register_index(&slice.root, "r5900_r"),
                                Some(1..=31)
                            )
                        }
                    }
                    _ => false,
                }
            })
    }
}

fn packed_result(op: R5900PackedOp, word: u32, rs: u8, rt: u8, rd: u8) -> Effect {
    if rd == 0 {
        return Effect::Nop;
    }
    let operands = match op.inputs() {
        Inputs::Pair => vec![reg(rs, 128), reg(rt, 128)],
        Inputs::RtRs => vec![reg(rt, 128), reg(rs, 128)],
        Inputs::Rs => vec![reg(rs, 64)],
        Inputs::Rt => vec![reg(rt, 128)],
        Inputs::Shift => vec![reg(rt, 128), constant(u64::from(word >> 6 & 31), 8)],
        Inputs::Funnel => vec![reg(rs, 128), reg(rt, 128), read(scratch(SHIFT_AMOUNT, 64))],
    };
    debug_assert!(op.valid_operands(&operands));
    write(
        Location::Register {
            slice: slice(rd, op.result_bits() as u8),
        },
        Value::R5900Packed { op, operands },
    )
}

// Output revision 1. HI/LO and HI1/LO1 are independently writable
// 64-bit halves. Even MULTU sign-extends each resulting 32-bit word.
fn extended(record: &InstructionRecord, schema: u32, enabled: bool) -> InstructionIr {
    let base = ordinary(record, schema, enabled);
    if !enabled || base.status != LiftStatus::Opaque || record.flow == "r5900_syscall_resume" {
        return base;
    }
    let Some((word, decoded)) = decode(record) else {
        return base;
    };
    if decoded.control.is_some() || decoded.flow != FlowControl::Next {
        return base;
    }
    // EE Core Instruction Set Manual, p. 121. Neither synchronization
    // instruction can appear in a delay slot, including a separate block
    // for a taken branch-likely slot. Keep old profiles opaque.
    if matches!(word, 0x0000_000f | 0x0000_040f)
        && record.flow == "next"
        && schema >= R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION
    {
        return instruction(
            record,
            LiftStatus::Exact,
            vec![Effect::R5900Sync {
                pipeline: word & 0x400 != 0,
            }],
        );
    }
    let op = word >> 26;
    if matches!(op, 0x12 | 0x36 | 0x3e) {
        return vu::lift(word)
            .or_else(|| vu_math::lift(word))
            .map_or(base, |effect| {
                instruction(record, LiftStatus::Partial, vec![effect])
            });
    }
    if op == 0x11 {
        return float::lift(word).map_or(base, |effect| {
            instruction(record, LiftStatus::Partial, vec![effect])
        });
    }
    if !matches!(op, 0 | 1 | 0x1c) {
        return base;
    }
    let rs = ((word >> 21) & 31) as u8;
    let rt = ((word >> 16) & 31) as u8;
    let rd = ((word >> 11) & 31) as u8;
    if op == 1 && matches!(rt, 24 | 25) {
        // MTSAB/H have scheduling restrictions. Record the shift count
        // on the defined path only. MTSA needs a saved MFSA token.
        let (mask, shift) = if rt == 24 { (15, 3) } else { (7, 4) };
        let index = binary(BinaryOp::And, reg(rs, 64), constant(mask, 64), 64);
        let index = binary(
            BinaryOp::Xor,
            index,
            constant(u64::from(word) & mask, 64),
            64,
        );
        let count = binary(BinaryOp::ShiftLeft, index, constant(shift, 64), 64);
        return instruction(
            record,
            LiftStatus::Partial,
            vec![write(scratch(SHIFT_AMOUNT, 64), count)],
        );
    }
    if let Some(packed) = R5900PackedOp::decode(word) {
        let status = if packed == R5900PackedOp::Qfsrv {
            LiftStatus::Partial
        } else {
            LiftStatus::Exact
        };
        return instruction(
            record,
            status,
            vec![packed_result(packed, word, rs, rt, rd)],
        );
    }
    if let Some(op) = R5900AccumulatorOp::decode(word) {
        let operands = match op.form() {
            Form::From if rd == 0 => {
                return instruction(record, LiftStatus::Exact, vec![Effect::Nop]);
            }
            Form::From => Vec::new(),
            Form::To => vec![reg(rs, 128)],
            Form::Product | Form::Divide => vec![reg(rs, 128), reg(rt, 128)],
        };
        let status = if op.restricted() {
            LiftStatus::Partial
        } else {
            LiftStatus::Exact
        };
        let effect = Effect::R5900Accumulator {
            op,
            operands,
            destination: (rd != 0).then_some(rd),
        };
        return instruction(record, status, vec![effect]);
    }
    if op == 1 {
        return base;
    }
    let code = word & 0x7ff;
    // MADD and MADDU address the first accumulator even though they
    // share the MMI major opcode with MADD1 and MADDU1.
    let (hi, lo) = if op == 0 || matches!(code, 0 | 1) {
        ("r5900_hi", "r5900_lo")
    } else {
        ("r5900_hi1", "r5900_lo1")
    };
    let effects = match code {
        0x10 | 0x12 if rs == 0 && rt == 0 => vec![put(
            rd,
            read(scratch(if code == 0x10 { hi } else { lo }, 64)),
        )],
        0x11 | 0x13 if rt == 0 && rd == 0 => vec![write(
            scratch(if code == 0x11 { hi } else { lo }, 64),
            reg(rs, 64),
        )],
        0x1a | 0x1b if rd == 0 => {
            // EE DIV[U][1]. Both halves are sign extended independently
            // even in the unsigned form. The arithmetic has no result
            // assumed on a zero divisor or signed quotient overflow.
            let divide = |remainder| {
                extend(
                    Value::MipsDivide {
                        left: Box::new(reg(rs, 32)),
                        right: Box::new(reg(rt, 32)),
                        signed: code == 0x1a,
                        remainder,
                    },
                    64,
                    true,
                )
            };
            return instruction(
                record,
                LiftStatus::Partial,
                vec![
                    write(scratch(lo, 64), divide(false)),
                    write(scratch(hi, 64), divide(true)),
                ],
            );
        }
        0x18 | 0x19 | 0 | 1 | 0x20 | 0x21 if op == 0x1c || matches!(code, 0x18 | 0x19) => {
            let signed = code & 1 == 0;
            let mut product = binary(
                BinaryOp::Multiply,
                extend(reg(rs, 32), 64, signed),
                extend(reg(rt, 32), 64, signed),
                64,
            );
            if !matches!(code, 0x18 | 0x19) {
                // The previous accumulator is HI[31:0] concatenated
                // with LO[31:0], excluding both replicated sign words.
                let high = binary(
                    BinaryOp::ShiftLeft,
                    read(scratch(hi, 64)),
                    constant(32, 64),
                    64,
                );
                let low = binary(
                    BinaryOp::And,
                    read(scratch(lo, 64)),
                    constant(u64::from(u32::MAX), 64),
                    64,
                );
                let accumulator = binary(BinaryOp::Or, high, low, 64);
                product = binary(BinaryOp::Add, accumulator, product, 64);
            }
            let half = |v| extend(extend(v, 32, false), 64, true);
            let low = half(product.clone());
            let high = half(binary(BinaryOp::ShiftRight, product, constant(32, 64), 64));
            let mut effects = vec![
                write(scratch(lo, 64), low.clone()),
                write(scratch(hi, 64), high),
            ];
            if rd != 0 {
                effects.push(put(rd, low));
            }
            // The EE specification requires word-valued operands.
            return instruction(record, LiftStatus::Partial, effects);
        }
        0x489 | 0x4c9 | 0x4a9 | 0x4e9 if op == 0x1c => {
            if rd == 0 {
                return instruction(record, LiftStatus::Exact, vec![Effect::Nop]);
            }
            let op = match code {
                0x489 => BinaryOp::And,
                0x4c9 => BinaryOp::Xor,
                _ => BinaryOp::Or,
            };
            let mut result = binary(op, reg(rs, 128), reg(rt, 128), 128);
            if code == 0x4e9 {
                let ones = extend(constant(u64::MAX, 64), 128, true);
                result = binary(BinaryOp::Xor, result, ones, 128);
            }
            vec![write(
                Location::Register {
                    slice: slice(rd, 128),
                },
                result,
            )]
        }
        _ => return base,
    };
    instruction(record, LiftStatus::Exact, effects)
}

/// Recover normal-path effects only for instructions matching both the
/// original encoding and the entire emitted operand list. A fault is
/// still possible and the lift stays partial. Never bless a call's
/// clobbers as just the effects of its delay slot.
pub(crate) fn defined_domain_partial(row: &InstructionIr) -> bool {
    if row.status != LiftStatus::Partial || row.size != 4 {
        return false;
    }
    let mut bytes = [0; 4];
    if decode_hex_into(&row.bytes, &mut bytes) != Some(4) {
        return false;
    }
    let word = u32::from_le_bytes(bytes);
    if let Some(check) = float::branch(word, row.address) {
        return row.effects.as_slice() == [check];
    }
    match word >> 26 {
        8 | 0x11 | 0x12 | 0x18 | 0x36 | 0x3e => {}
        1 if matches!((word >> 16) & 31, 24 | 25) => {}
        0x1c if word & 0x7ff == 0x6e8 => {}
        0x1c if R5900AccumulatorOp::decode(word).is_some_and(R5900AccumulatorOp::restricted) => {}
        0x1a | 0x1b | 0x22 | 0x26 | 0x2a | 0x2c | 0x2d | 0x2e => {}
        0 if matches!(word & 0x7ff, 0x20 | 0x22 | 0x2c | 0x2e) => {}
        0x21 | 0x23 | 0x25 | 0x27 | 0x29 | 0x2b | 0x37 | 0x3f if (word >> 21) & 31 != 0 => {}
        0 | 0x1c if matches!(word & 0x7ff, 0x18..=0x1b) => {}
        0x1c if matches!(word & 0x7ff, 0 | 1 | 0x20 | 0x21) => {}
        _ => return false,
    };
    let effects = match row.effects.as_slice() {
        [
            Effect::MipsDelaySlot { transfer_address },
            middle @ ..,
            Effect::MipsReturn { .. }
            | Effect::Branch {
                condition: None, ..
            }
            | Effect::MipsBranch { .. },
        ] if transfer_address.checked_add(4) == Some(row.address) => middle,
        [
            middle @ ..,
            Effect::Branch {
                condition: None,
                target: ControlTarget::Direct { .. },
            },
        ] => middle,
        all => all,
    };
    let record = replay_record(row.address, &bytes);
    let expected = extended(&record, R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION, true);
    expected.status == LiftStatus::Partial && effects == expected.effects
}

fn replay_record(address: u64, bytes: &[u8; 4]) -> InstructionRecord {
    InstructionRecord {
        address,
        bytes: crate::analysis::RecordBytes::new(bytes),
        size: 4,
        text: String::new(),
        flow: "next".into(),
        successors: Default::default(),
        go_call: None,
        pe_import: None,
        thumb_it: None,
        jump_table: None,
        xbe_kernel_import: None,
    }
}

/// Live-in integer lanes of a straight-line EE leaf through its JR $ra
/// slot. An EE scalar write replaces the entire low doubleword, even if
/// the corresponding SSA node also carries the old high doubleword.
/// Stop on any transfer, conditional assignment or non-scalar operation
/// outside this small proof. A truncated scan never reports zero reads.
pub(crate) fn scalar_arguments(entry: u64, bytes: &[u8]) -> Option<u32> {
    let mut returning = false;
    let mut read = 0u32;
    let mut written = 0u32;
    for (index, raw) in bytes.as_chunks::<4>().0.iter().take(96).enumerate() {
        let pc = entry.checked_add(4 * index as u64)?;
        let word = u32::from_le_bytes(*raw);
        let decoded = crate::r5900::decode(pc, raw)?;
        if !returning && word == 0x03e0_0008 && written & (1 << 31) == 0 {
            returning = true;
            continue;
        }
        let op = word >> 26;
        if decoded.flow != FlowControl::Next
            || decoded.control.is_some()
            || !matches!(op,0 | 8..=15 | 0x18 | 0x19 | 0x20 | 0x21 | 0x23..=0x25 | 0x27..=0x29 | 0x2b | 0x37 | 0x3f)
            || (op == 0 && matches!(word & 63, 0x0a | 0x0b))
        {
            return None;
        }
        let row = extended(
            &replay_record(pc, raw),
            R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION,
            true,
        );
        if !scalar_slot(&row) {
            return None;
        }
        read |= decoded.reads & !written;
        written |= decoded.writes;
        if returning {
            return Some((read >> 4) & 0xff);
        }
    }
    None
}

/// Only a prefilter. Always verify the whole effect list from the word.
pub(crate) fn vu_word(row: &InstructionIr) -> bool {
    let mut raw = [0u8; 4];
    row.size == 4
        && decode_hex_into(&row.bytes, &mut raw) == Some(4)
        && matches!(u32::from_le_bytes(raw) >> 26, 0x12 | 0x36 | 0x3e)
}

fn scalar_slot(row: &InstructionIr) -> bool {
    (row.status == LiftStatus::Exact || !vu_word(row) && defined_domain_partial(row))
        && row
            .effects
            .iter()
            .all(|effect| matches!(effect, Effect::Nop | Effect::Write { .. }))
}

/// Only the output layer assumes an ordinary scalar call. Keep the
/// original two IR rows (including the target latch and slot) untouched.
/// Rebuild both from the raw words before trusting any of their operands.
pub(crate) fn scalar_delay_call(before: &InstructionIr, slot: &InstructionIr, schema: u32) -> bool {
    if schema < R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION
        || before.status != LiftStatus::Exact
        || slot.status != LiftStatus::Partial
        || before.size != 4
        || slot.size != 4
        || before.address & 3 != 0
        || before.address > i32::MAX as u64 - 8
        || before.address + 4 != slot.address
        || before.pe_import.is_some()
        || slot.pe_import.is_some()
        || !matches!(slot.effects.last(), Some(Effect::Call { .. }))
    {
        return false;
    }
    let mut call_bytes = [0; 4];
    let mut slot_bytes = [0; 4];
    if decode_hex_into(&before.bytes, &mut call_bytes) != Some(4)
        || decode_hex_into(&slot.bytes, &mut slot_bytes) != Some(4)
    {
        return false;
    }
    let first = replay_record(before.address, &call_bytes);
    let last = replay_record(slot.address, &slot_bytes);
    let (Some((word, call)), Some((_, delayed))) = (decode(&first), decode(&last)) else {
        return false;
    };
    match call.control {
        Some(Control::Direct { link: Some(31) }) if word >> 26 == 3 => {
            // A link to a nearby PC may only materialize an address.
            if call
                .target
                .is_none_or(|target| target == slot.address || target == slot.address + 4)
            {
                return false;
            }
        }
        Some(Control::Indirect {
            register: 1..=30,
            link: Some(31),
        }) if word & 0xfc1f_ffff == 0x0000_f809 => {}
        _ => return false,
    }
    if delayed.control.is_some()
        || delayed.flow != FlowControl::Next
        || delayed.writes & crate::mips::register_mask(31) != 0
    {
        return false;
    }
    let scalar = extended(&last, schema, true);
    if !scalar_slot(&scalar) {
        return false;
    }
    let [start, end] = pair(&first, &last, schema, true);
    before.effects == start.effects && slot.effects == end.effects
}

fn pair(
    record: &InstructionRecord,
    slot: &InstructionRecord,
    schema_version: u32,
    revision_1: bool,
) -> [InstructionIr; 2] {
    let mut after = extended(slot, schema_version, revision_1);
    let unknown = || {
        [
            opaque(
                record,
                "R5900 delay-slot control or conditional link is unmodeled",
            ),
            extended(slot, schema_version, revision_1),
        ]
    };
    let (Some((word, decoded)), Some((_, slot_decoded))) = (decode(record), decode(slot)) else {
        return unknown();
    };
    if slot_decoded.control.is_some() || slot_decoded.flow != FlowControl::Next {
        return unknown();
    }
    let mut before = Vec::new();
    let mut status = LiftStatus::Exact;
    let (commit, link) = match decoded.control {
        Some(Control::Coprocessor { likely: false }) if revision_1 => {
            let (Some(check), Some(target)) = (float::branch(word, record.address), decoded.target)
            else {
                return unknown();
            };
            before.push(check);
            status = LiftStatus::Partial;
            (float::after_delay(word, target), None)
        }
        Some(Control::Direct { link }) => {
            let Some(address) = decoded.target else {
                return unknown();
            };
            (
                if link.is_some() {
                    Effect::Call {
                        target: ControlTarget::Direct { address },
                    }
                } else {
                    jump(address)
                },
                link,
            )
        }
        Some(Control::Indirect { register, link }) => {
            before.push(latch_target(register));
            let value = read(scratch(TARGET, 32));
            let target = ControlTarget::Indirect {
                value: value.clone(),
            };
            (
                match decoded.flow {
                    FlowControl::Return => Effect::MipsReturn { target: value },
                    FlowControl::IndirectCall => Effect::Call { target },
                    _ => Effect::Branch {
                        target,
                        condition: None,
                    },
                },
                link,
            )
        }
        Some(Control::Conditional {
            condition,
            link: None,
        }) => {
            let Some(target) = decoded.target else {
                return unknown();
            };
            let (predicate, lhs, rhs) = comparison(condition);
            let left = scratch("r5900_latched_left", 64);
            let right = scratch("r5900_latched_right", 64);
            before.push(write(left.clone(), reg(lhs, 64)));
            before.push(write(right.clone(), reg(rhs, 64)));
            (
                Effect::MipsBranch {
                    target,
                    predicate,
                    left: read(left),
                    right: Box::new(read(right)),
                },
                None,
            )
        }
        _ => return unknown(),
    };
    if let Some(link) = link {
        let return_pc = (record.address as u32).wrapping_add(8);
        if return_pc > i32::MAX as u32 {
            return unknown();
        }
        before.push(put(link, constant(u64::from(return_pc), 64)));
        after.status = LiftStatus::Partial;
    }
    after.effects.insert(
        0,
        Effect::MipsDelaySlot {
            transfer_address: record.address,
        },
    );
    after.effects.push(commit);
    [instruction(record, status, before), after]
}

#[cfg(test)]
fn lift_block(block: &Block, schema_version: u32) -> Vec<InstructionIr> {
    lift_block_for_profile(block, schema_version, false)
}

pub(super) fn lift_block_for_profile(
    block: &Block,
    schema_version: u32,
    revision_1: bool,
) -> Vec<InstructionIr> {
    let mut lifted = Vec::with_capacity(block.instructions.len());
    let mut rows = block.instructions.iter().peekable();
    while let Some(record) = rows.next() {
        if record.flow == MIPS_BEFORE_SLOT
            && let Some(slot) = rows.peek()
            && slot.flow == MIPS_SLOT_END
            && record.address.checked_add(4) == Some(slot.address)
        {
            lifted.extend(pair(
                record,
                rows.next().expect("checked slot"),
                schema_version,
                revision_1,
            ));
        } else if revision_1
            && record.flow == "conditional_branch"
            && let Some((word, decoded)) = decode(record)
            && decoded.control == Some(Control::Coprocessor { likely: true })
            && let Some(check) = float::branch(word, record.address)
            && record.successors.contains(&(record.address + 4))
        {
            lifted.push(instruction(record, LiftStatus::Partial, vec![check]));
        } else if record.flow == "conditional_branch"
            && let Some((word, decoded)) = decode(record)
            && crate::r5900::is_branch_likely(word)
            && let Some(Control::Conditional {
                condition,
                link: None,
            }) = decoded.control
            && let Some(slot) = record.address.checked_add(4)
            && record.successors.contains(&slot)
        {
            let (predicate, lhs, rhs) = comparison(condition);
            // The implicit next PC is the taken slot. On the annulled
            // path, jump over that slot to PC+8, using the inverse
            // condition. Earlier plans encoded PC+4 as both edges.
            let (predicate, target) = if revision_1 {
                (
                    predicate.inverse(),
                    u64::from((record.address as u32).wrapping_add(8)),
                )
            } else {
                (predicate, slot)
            };
            lifted.push(instruction(
                record,
                LiftStatus::Exact,
                vec![Effect::MipsBranch {
                    target,
                    predicate,
                    left: reg(lhs, 64),
                    right: Box::new(reg(rhs, 64)),
                }],
            ));
        } else {
            let mut result = extended(record, schema_version, revision_1);
            // A branch-likely taken slot forms its own block.
            if record.flow == MIPS_SLOT_END
                && let [target] = record.successors.as_slice()
            {
                result.effects.push(jump(*target));
            }
            lifted.push(result);
        }
    }
    lifted
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompile::eval::{Exit, Machine, run_ir};
    use crate::decompile::ssa_build::tests::function;
    use crate::ir::IrBlock;

    const PRE_CONDITIONAL_MOVES: u32 = R5900_CONDITIONAL_MOVE_IR_SCHEMA_VERSION - 1;

    #[test]
    fn r5900_sync_survives_ssa_and_refuses_a_delay_slot() {
        use crate::decompile::{eval, ssa_build};
        let schema = R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION;
        for (word, pipeline, expected) in [
            (0x0000_000f, false, "__r5900_sync_l"),
            (0x0000_040f, true, "__r5900_sync_p"),
        ] {
            let mut insn = record(word);
            assert_eq!(extended(&insn, schema, false).status, LiftStatus::Opaque);
            let row = extended(&insn, schema, true);
            assert_eq!(row.status, LiftStatus::Exact);
            assert_eq!(row.effects, [Effect::R5900Sync { pipeline }]);
            let mut ir = function(vec![IrBlock {
                start: insn.address,
                successors: vec![insn.address + 4],
                instructions: vec![row],
            }]);
            ir.schema_version = schema;
            ir.entry = insn.address;
            let hir = ssa_build::build(&ir, &Default::default()).unwrap().function;
            let names: Vec<_> = (0..hir.values.len())
                .filter_map(|i| hir.fence(i as _).map(|fence| fence.intrinsic()))
                .collect();
            assert_eq!(names, [expected]);
            let source = eval::run_ir(&ir, 42, 8).unwrap();
            let built = eval::run_hir(&hir, 42, 8).unwrap();
            eval::check_refines(&source, &built).unwrap();
            insn.flow = MIPS_SLOT_END.into();
            assert_eq!(extended(&insn, schema, true).status, LiftStatus::Opaque);
            assert_eq!(
                extended(&record(word | 0x800), schema, true).status,
                LiftStatus::Opaque
            );
        }
    }

    pub(super) fn record(word: u32) -> InstructionRecord {
        InstructionRecord {
            address: 0x100000,
            size: 4,
            bytes: crate::analysis::RecordBytes::from_hex(&format!("{:08x}", word.swap_bytes()))
                .unwrap(),
            text: String::new(),
            flow: "next".into(),
            successors: smallvec::smallvec![0x100004],
            thumb_it: None,
            jump_table: None,
            go_call: None,
            pe_import: None,
            xbe_kernel_import: None,
        }
    }

    #[test]
    fn r5900_bc1_samples_c_before_the_slot_and_annuls_only_likely_misses() {
        let schema = R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION;
        for variant in 0..4 {
            let word = 0x4500_0003 | variant << 16;
            let likely = variant >= 2;
            let mut branch = record(word);
            let pc = branch.address;
            let mut slot = record(0x2402_0007); // addiu v0,zero,7
            slot.address = pc + 4;
            slot.flow = MIPS_SLOT_END.into();
            let taken = pc + 16;
            let fall = pc + 8;
            let blocks = if likely {
                branch.flow = "conditional_branch".into();
                branch.successors = smallvec::smallvec![slot.address, fall];
                slot.successors = smallvec::smallvec![taken];
                vec![
                    Block {
                        start: pc,
                        successors: branch.successors.clone(),
                        instructions: vec![branch],
                    },
                    Block {
                        start: slot.address,
                        successors: slot.successors.clone(),
                        instructions: vec![slot],
                    },
                ]
            } else {
                branch.flow = MIPS_BEFORE_SLOT.into();
                slot.successors = smallvec::smallvec![taken, fall];
                vec![Block {
                    start: pc,
                    successors: slot.successors.clone(),
                    instructions: vec![branch, slot],
                }]
            };
            assert_eq!(lift_block(&blocks[0], schema)[0].status, LiftStatus::Opaque);
            for c in [false, true] {
                let mut rows = blocks
                    .iter()
                    .map(|block| IrBlock {
                        start: block.start,
                        successors: block.successors.to_vec(),
                        instructions: lift_block_for_profile(block, schema, true),
                    })
                    .collect::<Vec<_>>();
                assert!(defined_domain_partial(&rows[0].instructions[0]));
                let mut tampered = rows[0].instructions[0].clone();
                tampered.effects.push(Effect::Nop);
                assert!(!defined_domain_partial(&tampered));
                let mut setup = record(0);
                setup.address = pc - 4;
                // Leave every other FCR31 bit high. A full-register
                // != 0 test gives the wrong answer on half the cases.
                let status = |c: bool| {
                    write(
                        scratch(float::STATUS, 32),
                        constant(if c { 0xffff_ffff } else { 0xff7f_ffff }, 32),
                    )
                };
                rows[0].start = setup.address;
                rows[0].instructions.insert(
                    0,
                    instruction(
                        &setup,
                        LiftStatus::Exact,
                        vec![status(c), put(2, constant(5, 64))],
                    ),
                );
                if !likely {
                    let effects = &mut rows[0].instructions[2].effects;
                    assert!(
                        matches!(effects.last(), Some(Effect::MipsBranch { left, .. })
                        if *left == read(scratch("r5900_fcr31_latched", 32)))
                    );
                    effects.insert(1, status(!c));
                }
                let mut ir = function(rows);
                ir.entry = setup.address;
                ir.schema_version = schema;
                let trace = run_ir(&ir, 3, 4).unwrap();
                let jumps = c == (variant & 1 == 1);
                assert_eq!(
                    trace.exit,
                    Exit::Leave {
                        target: if jumps { taken } else { fall }
                    }
                );
                assert_eq!(
                    trace.machine.register("r5900_r2").unwrap() as u64,
                    if !likely || jumps { 7 } else { 5 }
                );
            }
        }
        for word in [0x4100_0003, 0x4901_0003, 0x4504_0003] {
            assert!(float::branch(word, 0x100000).is_none());
        }
    }

    #[test]
    fn r5900_likely_reads_the_entire_low_doubleword() {
        let schema = R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION;
        // BEQL a0,zero, taken. If a0 != 0 the slot is bypassed.
        let mut branch = record(0x5080_0003);
        let pc = branch.address;
        branch.flow = "conditional_branch".into();
        branch.successors = smallvec::smallvec![pc + 4, pc + 8];
        let block = Block {
            start: pc,
            successors: branch.successors.clone(),
            instructions: vec![branch],
        };
        for value in [0, 1, 1 << 32, 1 << 63] {
            let mut checked = lift_block_for_profile(&block, schema, true);
            let mut setup = record(0);
            setup.address = pc - 4;
            checked.insert(
                0,
                instruction(&setup, LiftStatus::Exact, vec![put(4, constant(value, 64))]),
            );
            let mut ir = function(vec![IrBlock {
                start: setup.address,
                successors: block.successors.to_vec(),
                instructions: checked,
            }]);
            ir.entry = setup.address;
            ir.schema_version = schema;
            assert_eq!(
                run_ir(&ir, 3, 2).unwrap().exit,
                Exit::Leave {
                    target: pc + if value == 0 { 4 } else { 8 }
                }
            );
        }
    }

    #[test]
    fn r5900_scalar_argument_reads_stop_at_overwrites_and_include_the_return_slot() {
        let mask = |words: &[u32]| {
            let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
            scalar_arguments(0x401000, &bytes)
        };
        let ret = 0x03e0_0008;
        assert_eq!(mask(&[ret, 0x0085_1021]), Some(3));
        assert_eq!(mask(&[0x2405_0009, ret, 0x0085_1021]), Some(1));
        assert_eq!(mask(&[0x24a5_0009, ret, 0x0085_1021]), Some(3));
        assert_eq!(mask(&[ret, 0x008b_1021]), Some(0x81));
        assert_eq!(mask(&[ret, 0x8ca2_0004]), Some(2));
        assert_eq!(mask(&[ret, 0x2402_0001, 0x0085_1021]), Some(0));
        for case in [
            &[ret][..],
            &[ret, ret],
            &[0x0c04_0100, 0, ret, 0],
            &[0x2400_0000, 0x00a4_280a, ret, 0],
            &[ret, 0x7085_14a9],
            &[ret, 0x7c85_0004],
            &[0x241f_0001, ret, 0],
            &[ret, 0xac04_0001],
        ] {
            assert_eq!(mask(case), None, "{case:x?}");
        }
        let mut far = vec![0; 95];
        far.extend([ret, 0]);
        assert_eq!(mask(&far), None);
    }

    #[test]
    fn r5900_scalar_calls_require_both_original_words_and_effects() {
        let schema = R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION;
        let build = |word, slot| {
            let mut delay = record(slot);
            delay.address += 4;
            pair(&record(word), &delay, schema, true)
        };
        for call in [0x0c04_0040, 0x0320_f809] {
            for slot in [0, 0x2484_0007, 0xaca4_0004, 0x8ca4_0000, 0x03e0_2021] {
                let [before, after] = build(call, slot);
                assert!(
                    scalar_delay_call(&before, &after, schema),
                    "{call:x} {slot:x} {after:?}"
                );
                assert!(!scalar_delay_call(&before, &after, schema - 1));
                let mut wrong = before.clone();
                wrong.effects.clear();
                assert!(!scalar_delay_call(&wrong, &after, schema));
                let mut wrong = after.clone();
                wrong.bytes = record(0x2484_0008).bytes.as_str().into();
                assert!(!scalar_delay_call(&before, &wrong, schema));
                let mut wrong = after.clone();
                wrong.effects.insert(1, Effect::Nop);
                assert!(!scalar_delay_call(&before, &wrong, schema));
                let mut wrong = after.clone();
                wrong.address += 4;
                assert!(!scalar_delay_call(&before, &wrong, schema));
            }
        }
        for (call, slot) in [
            (0x0c04_0001, 0),
            (0x0c04_0002, 0), // a slot or its continuation
            (0x0320_8009, 0),
            (0x03e0_f809, 0),           // another link, source aliases link
            (0x0c04_0040, 0x241f_0001), // overwrites the link
            (0x0c04_0040, 0x03e0_0008),
            (0x0c04_0040, 0x0000_000c), // nested return or trap
            (0x0c04_0040, 0xac04_0001), // unconditionally unaligned
        ] {
            let [before, after] = build(call, slot);
            assert!(
                !scalar_delay_call(&before, &after, schema),
                "{call:x} {slot:x}"
            );
        }
    }

    #[test]
    fn r5900_defined_domain_validates_the_full_transfer_and_rejects_call_slots() {
        for opcode in [0x21, 0x23, 0x25, 0x27, 0x29, 0x2b, 0x37, 0x3f] {
            let word = opcode << 26 | 4 << 21 | 5 << 16 | 8;
            let mut row = extended(&record(word), R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION, true);
            assert!(defined_domain_partial(&row), "{word:08x}");
            row.bytes = record(word | 1).bytes.as_str().into();
            assert!(!defined_domain_partial(&row));
            row.bytes = record(word).bytes.as_str().into();
            row.effects.insert(
                0,
                Effect::MipsDelaySlot {
                    transfer_address: row.address - 4,
                },
            );
            row.effects.push(Effect::MipsReturn {
                target: reg(31, 32),
            });
            assert!(defined_domain_partial(&row));
            row.effects.pop();
            row.effects.push(Effect::Call {
                target: ControlTarget::Direct { address: 0x1130 },
            });
            assert!(!defined_domain_partial(&row));
        }
        let fixed = scalar(
            &record(0xac05_0001),
            R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION,
        );
        assert!(!defined_domain_partial(&fixed));
    }

    #[test]
    fn r5900_cop1_word_transfers_preserve_low_bits_and_guard_the_encoding() {
        let schema = R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION;
        for (word, dst, width, src) in [
            (0x4484_6000, "r5900_f12", 32, "r5900_r4"),   // mtc1
            (0x4600_6086, "r5900_f2", 32, "r5900_f12"),   // mov.s
            (0x4402_1000, "r5900_r2", 64, "r5900_f2"),    // mfc1
            (0x4442_f800, "r5900_r2", 64, "r5900_fcr31"), // cfc1
            (0x4442_0000, "r5900_r2", 64, "r5900_fcr0"),
        ] {
            let row = extended(&record(word), schema, true);
            assert!(defined_domain_partial(&row), "{word:08x}");
            assert_eq!(
                extended(&record(word), schema, false).status,
                LiftStatus::Opaque
            );
            let [
                Effect::Write {
                    destination: Location::Register { slice },
                    value,
                    zero_extend_upper: false,
                },
            ] = row.effects.as_slice()
            else {
                panic!("{row:?}")
            };
            assert_eq!(slice.root, dst);
            assert_eq!((slice.low_bit, slice.bits), (0, width));
            for seed in 0..64 {
                let m = Machine::new(seed);
                let input = m.register(src).unwrap() as u32;
                let v = if width == 32 {
                    u64::from(input)
                } else {
                    input as i32 as i64 as u64
                };
                assert_eq!(m.value(value).unwrap(), Some(u128::from(v)));
            }
        }
        for reserved in [
            0x4442_1000,
            0x4484_6001,
            0x460c_0804,
            0x4601_0086,
            0x460e_605a,
        ] {
            let row = extended(&record(reserved), schema, true);
            assert_eq!(row.status, LiftStatus::Opaque, "{reserved:08x}");
            assert!(!defined_domain_partial(&row));
        }
    }

    #[test]
    fn r5900_cop1_contract_retains_operand_order_accumulator_and_flags() {
        use std::collections::BTreeSet;
        let schema = R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION;
        for (word, mnemonic, sources, output) in [
            (0x460e_6001, "sub_s", "r5900_f12,r5900_f14", "r5900_f0"),
            (0x460c_7001, "sub_s", "r5900_f14,r5900_f12", "r5900_f0"),
            (0x460c_6002, "mul_s", "r5900_f12,r5900_f12", "r5900_f0"),
            (0x460c_0004, "sqrt_s", "r5900_f12", "r5900_f0"),
            (0x460e_601a, "mula_s", "r5900_f12,r5900_f14", "r5900_acc"),
            (
                0x4612_801c,
                "madd_s",
                "r5900_acc,r5900_f16,r5900_f18",
                "r5900_f0",
            ),
            (0x460e_6034, "c_lt_s", "r5900_f12,r5900_f14", ""),
            (0x4680_6020, "cvt_s_w", "r5900_f12", "r5900_f0"),
        ] {
            let mut row = extended(&record(word), schema, true);
            assert!(defined_domain_partial(&row), "{row:?}");
            let [
                Effect::R5900Float {
                    op,
                    operands,
                    destination,
                },
            ] = row.effects.as_mut_slice()
            else {
                panic!("{word:08x}")
            };
            assert_eq!(op.mnemonic(), mnemonic);
            assert_eq!(
                operands
                    .iter()
                    .map(|s| &*s.root)
                    .collect::<Vec<_>>()
                    .join(","),
                sources
            );
            assert_eq!(destination.as_ref().map_or("", |s| &*s.root), output);
            let mut reads = BTreeSet::new();
            let writes = op
                .access(operands, destination.as_ref(), &mut reads)
                .unwrap();
            assert!(reads.contains(writes.last().unwrap()));
            assert_eq!(writes.len(), if output.is_empty() { 1 } else { 2 });
            operands[0].low_bit += 1;
            assert!(
                op.access(operands, destination.as_ref(), &mut reads)
                    .is_none()
            );
            assert!(!defined_domain_partial(&row));
        }
    }

    #[test]
    fn r5900_mult_and_mult1_use_distinct_halves_and_sign_extend_words() {
        for pipe in [0u32, 0x1c << 26] {
            for signed in [false, true] {
                let w = pipe | 4 << 21 | 5 << 16 | 2 << 11 | if signed { 0x18 } else { 0x19 };
                let row = extended(&record(w), R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION, true);
                assert!(defined_domain_partial(&row), "{row:?}");
                assert_eq!(
                    scalar(&record(w), R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION).status,
                    LiftStatus::Opaque
                );
                for seed in 0..64 {
                    let machine = Machine::new(seed);
                    let operand = |name| {
                        let n = machine.register(name).unwrap() as u32;
                        if signed {
                            (n as i32 as i64) as u64
                        } else {
                            u64::from(n)
                        }
                    };
                    let product = operand("r5900_r4").wrapping_mul(operand("r5900_r5"));
                    let lo = (product as i32 as i64) as u64;
                    let hi = ((product >> 32) as i32 as i64) as u64;
                    for (effect, (root, result)) in row.effects.iter().zip([
                        (if pipe == 0 { "r5900_lo" } else { "r5900_lo1" }, lo),
                        (if pipe == 0 { "r5900_hi" } else { "r5900_hi1" }, hi),
                        ("r5900_r2", lo),
                    ]) {
                        let Effect::Write {
                            destination: Location::Register { slice },
                            value,
                            ..
                        } = effect
                        else {
                            panic!()
                        };
                        assert_eq!(slice.root, root);
                        assert_eq!(machine.value(value).unwrap(), Some(u128::from(result)));
                    }
                }
            }
        }
    }

    #[test]
    fn r5900_divide_and_accumulate_preserve_banks_and_word_signs() {
        for (major, suffix, add) in [(0u32, "", 0), (0x1c << 26, "1", 0x20)] {
            for signed in [false, true] {
                let divide = major | 4 << 21 | 5 << 16 | if signed { 0x1a } else { 0x1b };
                let madd = 0x1c << 26 | 4 << 21 | 5 << 16 | 2 << 11 | add | u32::from(!signed);
                let lift =
                    |word| extended(&record(word), R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION, true);
                let d = lift(divide);
                let a = lift(madd);
                assert!(defined_domain_partial(&d), "{d:?}");
                assert!(defined_domain_partial(&a), "{a:?}");
                assert!(!defined_domain_partial(&lift(divide | 2 << 11)));
                let lo = format!("r5900_lo{suffix}");
                let hi = format!("r5900_hi{suffix}");
                for seed in 0..64 {
                    let machine = Machine::new(seed);
                    let word = |root: &str| machine.register(root).unwrap() as u32;
                    let as_int = |v: u32| {
                        if signed {
                            i64::from(v as i32)
                        } else {
                            i64::from(v)
                        }
                    };
                    let left = as_int(word("r5900_r4"));
                    let right = as_int(word("r5900_r5"));
                    let prior = u64::from(word(&hi)) << 32 | u64::from(word(&lo));
                    let sum = prior.wrapping_add(left.wrapping_mul(right) as u64);
                    let check = |effect: &Effect, root: &str, expected: u32| {
                        let Effect::Write {
                            destination: Location::Register { slice },
                            value,
                            ..
                        } = effect
                        else {
                            panic!()
                        };
                        assert_eq!(slice.root, root);
                        assert_eq!(
                            machine.value(value).unwrap(),
                            Some(u128::from(expected as i32 as i64 as u64))
                        );
                    };
                    check(&a.effects[0], &lo, sum as u32);
                    check(&a.effects[1], &hi, (sum >> 32) as u32);
                    check(&a.effects[2], "r5900_r2", sum as u32);
                    if right != 0 && !(signed && left == i64::from(i32::MIN) && right == -1) {
                        check(&d.effects[0], &lo, (left / right) as u32);
                        check(&d.effects[1], &hi, (left % right) as u32);
                    }
                }
                let zero = lift(divide & !(31 << 16));
                assert_eq!(zero.status, LiftStatus::Partial);
                for effect in zero.effects {
                    let Effect::Write { value, .. } = effect else {
                        panic!()
                    };
                    assert!(Machine::new(1).value(&value).unwrap().is_none());
                }
            }
        }
    }

    #[test]
    fn r5900_packed_logic_uses_both_64_bit_halves() {
        for seed in 0..32 {
            let m = Machine::new(seed);
            let a = m.register("r5900_r4").unwrap();
            let b = m.register("r5900_r5").unwrap();
            for (code, result) in [
                (0x489, a & b),
                (0x4c9, a ^ b),
                (0x4a9, a | b),
                (0x4e9, !(a | b)),
            ] {
                let word = 0x7085_1000 | code;
                let row = extended(&record(word), R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION, true);
                let [
                    Effect::Write {
                        destination: Location::Register { slice },
                        value,
                        ..
                    },
                ] = row.effects.as_slice()
                else {
                    panic!("{row:?}")
                };
                assert_eq!(slice.bits, 128);
                assert_eq!(m.value(value).unwrap(), Some(result));
            }
        }
    }

    #[test]
    fn scalar_addition_distinguishes_word_sign_extension_and_doubleword() {
        for seed in 0..100 {
            let machine = Machine::new(seed);
            let input = machine.register("r5900_r3").unwrap() as u64;
            for (word, expected) in [
                (
                    0x2462_ffff,
                    (input as u32).wrapping_sub(1) as i32 as i64 as u64,
                ),
                (0x6462_ffff, input.wrapping_sub(1)),
                (0x3c02_ffff, 0xffff_ffff_ffff_0000),
            ] {
                let lifted = scalar(&record(word), PRE_CONDITIONAL_MOVES);
                let [
                    Effect::Write {
                        destination: Location::Register { slice },
                        value,
                        zero_extend_upper: false,
                    },
                ] = lifted.effects.as_slice()
                else {
                    panic!("0x{word:08x} did not preserve the scalar GPR slice");
                };
                assert_eq!(lifted.status, LiftStatus::Exact);
                assert_eq!((slice.root_bits(), slice.low_bit, slice.bits), (128, 0, 64));
                assert_eq!(machine.value(value).unwrap(), Some(u128::from(expected)));
            }
        }
    }

    #[test]
    fn unresolved_alignment_and_quad_memory_remain_explicit() {
        let row = scalar(&record(0xfc62_0008), PRE_CONDITIONAL_MOVES); // sd v0,8(v1)
        assert_eq!(row.status, LiftStatus::Partial);
        assert!(matches!(row.effects.as_slice(), [Effect::Write {
            destination: Location::Memory { address, bits: 64 }, .. }]
            if address.base.as_ref().is_some_and(|slice| slice.bits == 32)));
        let row = scalar(&record(0x7c40_0000), PRE_CONDITIONAL_MOVES); // sq zero,0(v0)
        assert_eq!(row.status, LiftStatus::Opaque);
    }

    #[test]
    fn comparison_uses_the_full_low_doubleword() {
        for seed in 0..100 {
            let machine = Machine::new(seed);
            let lhs = machine.register("r5900_r3").unwrap() as u64;
            let rhs = machine.register("r5900_r4").unwrap() as u64;
            for (word, expected) in [
                (0x0064_102a, (lhs as i64) < (rhs as i64)),
                (0x0064_102b, lhs < rhs),
                (0x2c62_ffff, lhs < u64::MAX),
            ] {
                let lifted = scalar(&record(word), PRE_CONDITIONAL_MOVES);
                let [Effect::Write { value, .. }] = lifted.effects.as_slice() else {
                    panic!("0x{word:08x} did not lower a comparison");
                };
                assert_eq!(lifted.status, LiftStatus::Exact);
                assert_eq!(machine.value(value).unwrap(), Some(u128::from(expected)));
            }
        }
    }

    #[test]
    fn original_conditional_moves_use_only_the_low_doubleword() {
        // Original HOEPS2 words at the recorded addresses, including a
        // zero source and a destination that aliases the condition.
        for (word, address, destination, source, test, nonzero) in [
            (0x0082_180a, 0x1011d4, 3, 4, 2, false),
            (0x0043_400b, 0x1007f4, 8, 2, 3, true),
            (0x0005_180a, 0x10765c, 3, 0, 5, false),
            (0x0050_800a, 0x13bec4, 16, 2, 16, false),
        ] {
            let mut raw = record(word);
            raw.address = address;
            let lifted = scalar(&raw, R5900_CONDITIONAL_MOVE_IR_SCHEMA_VERSION);
            assert_eq!(lifted.status, LiftStatus::Exact);
            let old = scalar(&raw, PRE_CONDITIONAL_MOVES);
            assert_eq!(old.status, LiftStatus::Opaque);
            assert!(matches!(
                old.effects.as_slice(),
                [Effect::Opaque { reason }] if reason == "R5900 instruction effects are unmodeled"
            ));
            assert_eq!(
                scalar(
                    &record(word | 0x40),
                    R5900_CONDITIONAL_MOVE_IR_SCHEMA_VERSION,
                )
                .status,
                LiftStatus::Opaque
            );

            let seed = 3;
            let initial = Machine::new(seed);
            let destination_root = format!("r5900_r{destination}");
            let initial_destination = initial.register(&destination_root).unwrap();
            let high = initial_destination & (u128::MAX << 64);
            let copied = if source == 0 {
                0
            } else {
                initial.register(&format!("r5900_r{source}")).unwrap() as u64
            };
            assert_ne!(high, 0);
            assert_ne!(
                initial.register(&format!("r5900_r{test}")).unwrap() >> 64,
                0
            );
            for value in [0, 1 << 63] {
                let mut setup = record(0);
                setup.address = address - 4;
                let mut ir = function(vec![IrBlock {
                    start: setup.address,
                    successors: vec![],
                    instructions: vec![
                        instruction(
                            &setup,
                            LiftStatus::Exact,
                            vec![put(test, constant(value, 64))],
                        ),
                        lifted.clone(),
                    ],
                }]);
                ir.entry = setup.address;
                ir.schema_version = R5900_CONDITIONAL_MOVE_IR_SCHEMA_VERSION;
                let trace = run_ir(&ir, seed, 4).unwrap();
                let low = if (value != 0) == nonzero {
                    copied
                } else if destination == test {
                    value
                } else {
                    initial_destination as u64
                };
                assert_eq!(
                    trace.machine.register(&destination_root),
                    Some(high | u128::from(low))
                );
            }
        }

        let null_destination = scalar(
            &record(0x0082_000a),
            R5900_CONDITIONAL_MOVE_IR_SCHEMA_VERSION,
        );
        assert_eq!(null_destination.status, LiftStatus::Exact);
        assert!(matches!(null_destination.effects.as_slice(), [Effect::Nop]));
    }

    #[test]
    fn conditional_move_in_delay_slot_uses_latched_branch_and_retains_high_half() {
        let mut branch = record(0x1100_0003); // beq t0,zero,+3
        branch.flow = MIPS_BEFORE_SLOT.to_owned().into();
        let mut slot = record(0x0043_400b); // movn t0,v0,v1
        slot.address = branch.address + 4;
        slot.flow = MIPS_SLOT_END.to_owned().into();
        let taken = branch.address + 16;
        let fallthrough = branch.address + 8;
        slot.successors = smallvec::smallvec![taken, fallthrough];
        let code = Block {
            start: branch.address,
            instructions: vec![branch, slot.clone()],
            successors: slot.successors.clone(),
        };
        let legacy = lift_block(&code, PRE_CONDITIONAL_MOVES);
        assert_eq!(legacy[1].status, LiftStatus::Opaque);
        let mut current = lift_block(&code, R5900_CONDITIONAL_MOVE_IR_SCHEMA_VERSION);
        assert_eq!(current[1].status, LiftStatus::Exact);

        let mut setup = record(0);
        setup.address = code.start - 4;
        current.insert(
            0,
            instruction(
                &setup,
                LiftStatus::Exact,
                vec![put(8, constant(0, 64)), put(3, constant(1 << 63, 64))],
            ),
        );
        let mut ir = function(vec![IrBlock {
            start: setup.address,
            successors: code.successors.to_vec(),
            instructions: current,
        }]);
        ir.entry = setup.address;
        ir.schema_version = R5900_CONDITIONAL_MOVE_IR_SCHEMA_VERSION;
        let seed = 3;
        let initial = Machine::new(seed);
        let high = initial.register("r5900_r8").unwrap() & (u128::MAX << 64);
        let low = initial.register("r5900_r2").unwrap() as u64;
        assert_ne!(high, 0);
        assert_ne!(low, 0);
        let trace = run_ir(&ir, seed, 4).unwrap();
        assert_eq!(trace.exit, Exit::Leave { target: taken });
        assert_eq!(
            trace.machine.register("r5900_r8"),
            Some(high | u128::from(low))
        );

        // A branch-likely taken slot is a separate block.
        slot.successors = smallvec::smallvec![taken];
        let standalone = Block {
            start: slot.address,
            successors: slot.successors.clone(),
            instructions: vec![slot],
        };
        assert_eq!(
            lift_block(&standalone, PRE_CONDITIONAL_MOVES)[0].status,
            LiftStatus::Opaque
        );
        let lifted = lift_block(&standalone, R5900_CONDITIONAL_MOVE_IR_SCHEMA_VERSION);
        assert_eq!(lifted[0].status, LiftStatus::Exact);
        assert!(matches!(
            lifted[0].effects.as_slice(),
            [Effect::Write { value: Value::Select { .. }, .. }, Effect::Branch {
                target: ControlTarget::Direct { address }, condition: None
            }] if *address == taken
        ));
    }

    #[test]
    fn original_cop1_memory_words_move_raw_fpr_bits_on_nonfaulting_paths() {
        // HOEPS2 LWC1 f0,-32748(gp) and SWC1 f20,380(sp).
        for (word, pc, base, offset, fpr, load) in [
            (0xc780_8014, 0x10067c, "r5900_r28", -32748, "r5900_f0", true),
            (0xe7b4_017c, 0x10039c, "r5900_r29", 380, "r5900_f20", false),
        ] {
            let mut original = record(word);
            original.address = pc;
            for schema in [
                PRE_CONDITIONAL_MOVES,
                R5900_CONDITIONAL_MOVE_IR_SCHEMA_VERSION,
            ] {
                let legacy = scalar(&original, schema);
                assert_eq!(legacy.status, LiftStatus::Opaque);
                assert!(matches!(
                    legacy.effects.as_slice(),
                    [Effect::Opaque { reason }] if reason == "R5900 instruction effects are unmodeled"
                ));
            }
            let lifted = scalar(&original, R5900_FLOAT_MEMORY_IR_SCHEMA_VERSION);
            assert_eq!(lifted.status, LiftStatus::Partial);
            assert_eq!(
                (lifted.address, lifted.bytes.as_str()),
                (pc, &*original.bytes.as_str())
            );
            let [
                Effect::Write {
                    destination,
                    value: Value::Read { location: source },
                    zero_extend_upper: false,
                },
            ] = lifted.effects.as_slice()
            else {
                panic!("expected a 32-bit COP1 transfer");
            };
            let (register, memory) = if load {
                (destination, source.as_ref())
            } else {
                (source.as_ref(), destination)
            };
            assert!(matches!(register, Location::Register { slice }
                if slice.root == fpr && slice.root_bits() == 32
                    && slice.low_bit == 0 && slice.bits == 32));
            assert!(matches!(memory, Location::Memory { address, bits: 32 }
                if address.address_bits == 32 && address.displacement == offset
                    && address.absolute.is_none()
                    && address.base.as_ref().is_some_and(|slice|
                        slice.root == base && slice.low_bit == 0 && slice.bits == 32)));
        }
    }

    #[test]
    fn cop1_absolute_addresses_wrap_at_32_bits_and_require_word_alignment() {
        let aligned = scalar(&record(0xc400_fffc), R5900_FLOAT_MEMORY_IR_SCHEMA_VERSION);
        assert_eq!(aligned.status, LiftStatus::Partial);
        assert!(matches!(aligned.effects.as_slice(), [
            Effect::Write { value: Value::Read { location }, .. }
        ] if matches!(location.as_ref(), Location::Memory { address, bits: 32 }
            if address.address_bits == 32 && address.base.is_none()
                && address.absolute == Some(0xffff_fffc))));

        for word in [0xc400_fffe, 0xe400_0003] {
            let misaligned = scalar(&record(word), R5900_FLOAT_MEMORY_IR_SCHEMA_VERSION);
            assert_eq!(misaligned.status, LiftStatus::Opaque);
            assert!(matches!(
                misaligned.effects.as_slice(),
                [Effect::Opaque { reason }] if reason == "R5900 COP1 memory address is statically misaligned"
            ));
        }
    }

    #[test]
    fn original_swc1_delay_slot_retains_store_and_pending_call() {
        // Original HOEPS2 JAL at 0x100694 and SWC1 f0,0(sp) at 0x100698.
        let mut caller = record(0x0c05_a8bc);
        caller.address = 0x100694;
        caller.flow = MIPS_BEFORE_SLOT.to_owned().into();
        let mut slot = record(0xe7a0_0000);
        slot.address = 0x100698;
        slot.flow = MIPS_SLOT_END.to_owned().into();
        slot.successors = smallvec::smallvec![0x10069c];
        let code = Block {
            start: caller.address,
            successors: slot.successors.clone(),
            instructions: vec![caller, slot],
        };
        let rows = lift_block(&code, R5900_FLOAT_MEMORY_IR_SCHEMA_VERSION);
        assert_eq!(rows[1].status, LiftStatus::Partial);
        assert!(matches!(
            rows[1].effects.as_slice(),
            [
                Effect::MipsDelaySlot { transfer_address: 0x100694 },
                Effect::Write {
                    destination: Location::Memory { bits: 32, .. },
                    value: Value::Read { location },
                    ..
                },
                Effect::Call { target: ControlTarget::Direct { address: 0x16a2f0 } }
            ] if matches!(location.as_ref(), Location::Register { slice } if slice.root == "r5900_f0")
        ));
    }

    #[test]
    fn original_quadword_memory_words_use_the_new_schema_only() {
        // Original HOEPS2 SQ zero,0(v0) and LQ s0,0(a0) in the EE .text.
        for (word, pc, base, rt, store) in [
            (0x7c40_0000, 0x10001c, 2, 0, true),
            (0x7890_0000, 0x1df424, 4, 16, false),
        ] {
            let mut original = record(word);
            original.address = pc;
            for schema in [
                PRE_CONDITIONAL_MOVES,
                R5900_CONDITIONAL_MOVE_IR_SCHEMA_VERSION,
                R5900_FLOAT_MEMORY_IR_SCHEMA_VERSION,
            ] {
                let legacy = scalar(&original, schema);
                assert_eq!(legacy.status, LiftStatus::Opaque);
                assert!(matches!(
                    legacy.effects.as_slice(),
                    [Effect::Opaque { reason }] if reason == "R5900 instruction effects are unmodeled"
                ));
            }
            let current = scalar(&original, R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION);
            assert_eq!(current.status, LiftStatus::Exact);
            assert_eq!(
                (current.address, current.bytes.as_str()),
                (pc, &*original.bytes.as_str())
            );
            let [
                Effect::R5900Quadword {
                    address: effective,
                    register,
                    store: transfer_is_store,
                },
            ] = current.effects.as_slice()
            else {
                panic!("expected an EE quadword transfer");
            };
            assert_eq!((*register, *transfer_is_store), (rt, store));
            assert!(matches!(effective.as_ref(), Value::Binary {
                op: BinaryOp::And, left, right, bits: 32,
            } if matches!(left.as_ref(), Value::Address { address, bits: 32 }
                if address.address_bits == 32 && address.displacement == 0
                    && address.absolute.is_none()
                    && address.base.as_ref().is_some_and(|actual| *actual == slice(base, 32)))
                && matches!(right.as_ref(), Value::Constant { value: 0xffff_fff0, bits: 32 })));
        }
    }

    #[test]
    fn quadword_address_masks_the_wrapping_sum() {
        for (word, base_value, expected) in [
            (0x7884_001f, 0xaaaa_bbbb_ffff_fff2, 0x0000_0010), // lq a0,31(a0)
            (0x7c80_fffd, 0xbbbb_aaaa_0000_0002, 0xffff_fff0), // sq zero,-3(a0)
            (0x7800_ffff, 0x1234_5678_9abc_def0, 0xffff_fff0), // lq zero,-1(zero)
        ] {
            let setup = record(0);
            let mut ir = function(vec![IrBlock {
                start: setup.address,
                successors: vec![],
                instructions: vec![instruction(
                    &setup,
                    LiftStatus::Exact,
                    vec![put(4, constant(base_value, 64))],
                )],
            }]);
            ir.entry = setup.address;
            ir.schema_version = R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION;
            let trace = run_ir(&ir, 3, 2).unwrap();
            let current = scalar(&record(word), R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION);
            let [Effect::R5900Quadword { address, .. }] = current.effects.as_slice() else {
                panic!("expected a quadword access, including for GPR zero");
            };
            assert_eq!(current.status, LiftStatus::Exact);
            assert_eq!(trace.machine.value(address).unwrap(), Some(expected));
        }
    }

    #[test]
    fn original_quadword_load_remains_in_the_taken_likely_slot() {
        // Original HOEPS2 BEQL v0,zero and LQ v1,0(a1) in its taken slot.
        let mut branch = record(0x5040_001a);
        branch.address = 0x1eaec4;
        branch.flow = "conditional_branch".into();
        branch.successors = smallvec::smallvec![0x1eaec8, 0x1eaecc];
        let conditional = Block {
            start: branch.address,
            successors: branch.successors.clone(),
            instructions: vec![branch],
        };
        let branch = lift_block(&conditional, R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION);
        assert!(matches!(
            branch[0].effects.as_slice(),
            [Effect::MipsBranch {
                target: 0x1eaec8,
                ..
            }]
        ));

        let mut slot = record(0x78a3_0000);
        slot.address = 0x1eaec8;
        slot.flow = MIPS_SLOT_END.to_owned().into();
        slot.successors = smallvec::smallvec![0x1eaf30];
        let taken_slot = Block {
            start: slot.address,
            successors: slot.successors.clone(),
            instructions: vec![slot],
        };
        let lifted = lift_block(&taken_slot, R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION);
        assert_eq!(lifted[0].status, LiftStatus::Exact);
        assert!(matches!(
            lifted[0].effects.as_slice(),
            [
                Effect::R5900Quadword {
                    register: 3,
                    store: false,
                    ..
                },
                Effect::Branch {
                    target: ControlTarget::Direct { address: 0x1eaf30 },
                    condition: None
                },
            ]
        ));
    }

    #[test]
    fn quadword_load_in_an_indirect_jump_slot_keeps_the_latched_target() {
        let mut jump = record(0x0040_0008); // jr v0
        jump.flow = MIPS_BEFORE_SLOT.to_owned().into();
        let mut slot = record(0x78a2_0000); // lq v0,0(a1)
        slot.address = jump.address + 4;
        slot.flow = MIPS_SLOT_END.to_owned().into();
        let block = Block {
            start: jump.address,
            successors: smallvec::smallvec![],
            instructions: vec![jump, slot],
        };
        let lifted = lift_block(&block, R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION);
        assert_eq!(lifted[0].status, LiftStatus::Exact);
        assert_eq!(lifted[1].status, LiftStatus::Exact);
        assert!(matches!(
            lifted[0].effects.as_slice(),
            [Effect::Write { destination: Location::Register { slice }, .. }]
                if slice.root == "r5900_latched_target"
        ));
        assert!(matches!(
            lifted[1].effects.as_slice(),
            [
                Effect::MipsDelaySlot { transfer_address: 0x100000 },
                Effect::R5900Quadword { register: 2, store: false, .. },
                Effect::Branch { target: ControlTarget::Indirect { value: Value::Read { location } }, condition: None },
            ] if matches!(location.as_ref(), Location::Register { slice } if slice.root == "r5900_latched_target")
        ));
    }
}
