// Modified by APIzero for ZDA. See NOTICE.
//! Scalar effects for 16-bit x86 in NE modules and real-mode DOS programs.
//!
//! The module mirrors [`super::x86_32_ir`] for the real-addressed 16-bit
//! decoder: the same operand model over iced-x86's `Instruction`, with
//! 16-bit register roots (`ax`, `sp`, `bp`, ...), a 16-bit stack pointer,
//! and near branches that wrap within the instruction's 64 KiB segment
//! window exactly as the analysis traversal does.

use iced_x86::{
    Code, ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind,
    Register,
};

use super::{
    BinaryOp, ControlTarget, Effect, EffectiveAddress, EffectiveAddressParts, FlagRule,
    InstructionIr, LiftStatus, Location, RegisterSlice, SelectCondition, Value, X86BitCountOp,
    binary, binary_constant, decode_hex_into, location_bits, opaque, operand_immediate, read,
    unsupported, x86_core,
};
use crate::analysis::InstructionRecord;

pub(super) fn lift_record(record: &InstructionRecord, _schema_version: u32) -> InstructionIr {
    lift_dos(record, None)
}

pub(super) fn lift_dos(
    record: &InstructionRecord,
    mut services: Option<&mut crate::dos::Services>,
) -> InstructionIr {
    let mut bytes = [0; 15];
    let Some(length) = decode_hex_into(&record.bytes, &mut bytes) else {
        return opaque(record, "invalid source byte encoding");
    };
    if length == 0 || length > bytes.len() || length != record.size as usize {
        return opaque(
            record,
            "source byte length does not match instruction record",
        );
    }
    if let Some(state) = services.as_deref_mut()
        && record.pe_import.is_none()
        && let Some(emu) = crate::dos::Emulated::from_record(record)
    {
        state.step(&emu.instruction, record.address);
        return InstructionIr {
            address: record.address,
            size: record.size,
            bytes: record.bytes.as_str().into(),
            status: LiftStatus::Partial,
            effects: vec![Effect::X86System {
                op: super::X86SystemOp::DosMachine(crate::dos::MachineOp::Emulated {
                    vector: emu.vector,
                    op: emu.op,
                }),
            }],
            pe_import: None,
        };
    }
    let instruction =
        Decoder::with_ip(16, &bytes[..length], record.address, DecoderOptions::NONE).decode();
    if instruction.is_invalid() || instruction.len() != length {
        return opaque(
            record,
            "source bytes do not decode to the recorded 16-bit instruction",
        );
    }
    let real_mode = services.is_some();
    let (status, effects) = if real_mode
        && let Some(xfer) = record.pe_import.as_ref()
        && xfer.target.table == crate::pe_metadata::PeImportTable::DosSegment
    {
        // DOS adds the load segment to both CS and relocated immediates.
        // The difference is constant, the runtime value of CS is not.
        if let Some(s) = services {
            *s = crate::dos::Services::default();
        }
        let Some(dest) = register_slice(instruction.op0_register(), true) else {
            return opaque(record, "invalid DOS segment destination");
        };
        if instruction.code() != Code::Mov_r16_imm16
            || length != 3
            || record.address.checked_add(1) != Some(xfer.use_site.slot_address)
            || xfer.target.slot_address != crate::dos::address(instruction.immediate16(), 0)
        {
            return opaque(record, "inconsistent DOS segment relocation");
        }
        let value = relocated_segment(record.address, instruction.immediate16());
        (
            LiftStatus::Exact,
            vec![write(Location::Register { slice: dest }, value)],
        )
    } else if let Some(interrupt) = services.and_then(|s| s.step(&instruction, record.address)) {
        (
            LiftStatus::Partial,
            vec![Effect::X86System {
                op: super::X86SystemOp::DosInterrupt(interrupt),
            }],
        )
    } else if real_mode && let Some(op) = crate::dos::MachineOp::decode(&instruction) {
        (
            LiftStatus::Partial,
            vec![Effect::X86System {
                op: super::X86SystemOp::DosMachine(op),
            }],
        )
    } else {
        lift(record, &instruction, real_mode)
    };
    InstructionIr {
        address: record.address,
        size: record.size,
        bytes: record.bytes.as_str().into(),
        status,
        effects,
        pe_import: None,
    }
}

fn relocated_segment(pc: u64, segment: u16) -> Value {
    // CS and the target are relative to the same unknown load paragraph.
    let delta = segment.wrapping_sub((pc >> 16) as u16);
    let cs = read(Location::Register {
        slice: full_register("cs", true),
    });
    if delta == 0 {
        cs
    } else {
        binary_constant(BinaryOp::Add, cs, u64::from(delta), 16)
    }
}

fn lift(
    record: &InstructionRecord,
    instruction: &Instruction,
    real_mode: bool,
) -> (LiftStatus, Vec<Effect>) {
    if real_mode
        && !instruction.has_lock_prefix()
        && let Some((op, element_bits)) = x86_core::string_operation(instruction.code())
        && matches!(element_bits, 8 | 16)
        && (0..instruction.op_count()).all(|i| {
            matches!(
                instruction.op_kind(i),
                OpKind::MemorySegSI | OpKind::MemoryESDI | OpKind::Register
            )
        })
    {
        use super::{X86Repeat, X86WordSegment};
        let source_segment = match instruction.segment_prefix() {
            Register::None | Register::DS => X86WordSegment::Ds,
            Register::ES if op.reads_source_index() => X86WordSegment::Es,
            Register::SS if op.reads_source_index() => X86WordSegment::Ss,
            Register::CS if op.reads_source_index() => X86WordSegment::Cs,
            _ => return unsupported("unsupported segment override on a DOS string operation"),
        };
        let repeat = match (instruction.has_rep_prefix(), instruction.has_repne_prefix()) {
            (false, false) => X86Repeat::None,
            (true, false) if op.compares() => X86Repeat::WhileEqual,
            (true, false) => X86Repeat::Count,
            (false, true) if op.compares() => X86Repeat::WhileNotEqual,
            _ => return unsupported("unsupported repeat prefix on a DOS string operation"),
        };
        return (
            LiftStatus::Exact,
            vec![Effect::X86WordString {
                op,
                element_bits,
                repeat,
                source_segment,
            }],
        );
    }
    if instruction.has_lock_prefix()
        || instruction.has_rep_prefix()
        || instruction.has_repne_prefix()
    {
        return unsupported("atomic or repeat prefix semantics are not modeled");
    }
    let operands = Operands {
        instruction,
        real_mode,
    };
    if real_mode && let Some(effects) = real_mode_effects(operands, record) {
        return (LiftStatus::Exact, effects);
    }
    match instruction.flow_control() {
        // A far call or far jump whose inline 4-byte pointer a relocation
        // record patches: the transfer names the target — an internal
        // address, or an import the decompiler names.
        FlowControl::Call | FlowControl::UnconditionalBranch
            if matches!(instruction.code(), Code::Call_ptr1616 | Code::Jmp_ptr1616) =>
        {
            let Some(transfer) = record.pe_import.as_deref() else {
                return unsupported("far call or jump target is not modeled for 16-bit x86");
            };
            // The analysis attaches the record only to a 5-byte far transfer
            // whose inline pointer (one byte in) a relocation patches.
            let pointer = record.address + 1;
            if transfer.use_site.slot_address != pointer {
                return unsupported("far call or jump target is not modeled for 16-bit x86");
            }
            let target = if transfer.target.library.text.is_empty() {
                // An internal target: the linearized address the loader
                // writes into the pointer.
                ControlTarget::Direct {
                    address: transfer.target.slot_address,
                }
            } else {
                // An import: the transfer goes through the far pointer the
                // loader patches, as a PE call goes through its IAT slot.
                ControlTarget::Indirect {
                    value: read(patched_far_pointer(pointer)),
                }
            };
            if matches!(instruction.code(), Code::Call_ptr1616) {
                return (
                    LiftStatus::Partial,
                    vec![
                        Effect::Call { target },
                        Effect::Opaque {
                            reason: "16-bit call stack and ABI effects are not modeled".to_owned(),
                        },
                    ],
                );
            }
            let mut effects = Vec::new();
            if real_mode && let ControlTarget::Direct { address } = &target {
                effects.push(write(
                    Location::Register {
                        slice: full_register("cs", true),
                    },
                    relocated_segment(record.address, (address >> 16) as u16),
                ));
            }
            effects.push(Effect::Branch {
                target,
                condition: None,
            });
            return (LiftStatus::Exact, effects);
        }
        FlowControl::ConditionalBranch
            if instruction.condition_code() != ConditionCode::None
                && instruction.op0_kind() == OpKind::NearBranch16 =>
        {
            return (
                LiftStatus::Exact,
                vec![Effect::Branch {
                    target: direct_target(record, instruction),
                    condition: Some(format!("{:?}", instruction.condition_code())),
                }],
            );
        }
        FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => {
            let target = match (instruction.code(), instruction.op0_kind()) {
                (_, OpKind::NearBranch16) => Some(direct_target(record, instruction)),
                (Code::Jmp_rm16, OpKind::Register | OpKind::Memory) => operands
                    .value(0, 16)
                    .map(|value| ControlTarget::Indirect { value }),
                _ => None,
            };
            return match target {
                Some(target) => (
                    LiftStatus::Exact,
                    vec![Effect::Branch {
                        target,
                        condition: None,
                    }],
                ),
                None => unsupported("branch target is not modeled"),
            };
        }
        FlowControl::Call if instruction.op0_kind() == OpKind::NearBranch16 => {
            return (
                LiftStatus::Partial,
                vec![
                    Effect::Call {
                        target: direct_target(record, instruction),
                    },
                    Effect::Opaque {
                        reason: "16-bit call stack and ABI effects are not modeled".to_owned(),
                    },
                ],
            );
        }
        FlowControl::IndirectCall
            if instruction.code() == Code::Call_rm16
                || real_mode && instruction.code() == Code::Call_m1616 =>
        {
            // A writable far pointer has a runtime CS:IP. Preserve both
            // words without inventing an image-relative code reference.
            let bits = if instruction.code() == Code::Call_m1616 {
                32
            } else {
                16
            };
            let Some(value) = operands.value(0, bits) else {
                return unsupported("call target operand is not modeled for 16-bit x86");
            };
            return (
                LiftStatus::Partial,
                vec![
                    Effect::Call {
                        target: ControlTarget::Indirect { value },
                    },
                    Effect::Opaque {
                        reason: "16-bit call stack and ABI effects are not modeled".to_owned(),
                    },
                ],
            );
        }
        FlowControl::Return => {
            // A real-mode far return consumes IP then CS, followed by
            // the optional callee-cleanup bytes. The ordinary Return
            // effect accounts for IP. Explicitly model the other word.
            if real_mode && matches!(instruction.code(), Code::Retfw | Code::Retfw_imm16) {
                let extra = if instruction.code() == Code::Retfw {
                    0
                } else {
                    instruction.immediate16()
                };
                let Some(stack_pop_bytes) = extra.checked_add(2) else {
                    return unsupported("far return stack adjustment exceeds 16 bits");
                };
                return (
                    LiftStatus::Exact,
                    vec![
                        write(
                            Location::Register {
                                slice: full_register("cs", true),
                            },
                            read(stack_memory("sp", 16, 2, true)),
                        ),
                        Effect::Return { stack_pop_bytes },
                    ],
                );
            }
            let stack_pop_bytes = match instruction.code() {
                Code::Retnw => 0,
                Code::Retnw_imm16 => instruction.immediate16(),
                // A far return also pops CS, and IRET pops CS and FLAGS: the
                // return effect has no form for those, so they stay
                // unsupported rather than lifted as a near return.
                _ => return unsupported("return form is not modeled for 16-bit x86"),
            };
            return (LiftStatus::Exact, vec![Effect::Return { stack_pop_bytes }]);
        }
        FlowControl::Next => {}
        _ => return unsupported("control flow form is not modeled for 16-bit x86"),
    }

    let effects = match instruction.mnemonic() {
        Mnemonic::Nop => Some(vec![Effect::Nop]),
        Mnemonic::Mov => lift_mov(operands),
        Mnemonic::Movsx | Mnemonic::Movzx => lift_extend(operands),
        Mnemonic::Lea => lift_lea(operands),
        Mnemonic::Push => lift_push(operands),
        Mnemonic::Pop => lift_pop(operands),
        Mnemonic::Leave if instruction.code() == Code::Leavew => Some(lift_leave(real_mode)),
        Mnemonic::Add => lift_binary(operands, BinaryOp::Add, FlagRule::X86Add, true),
        Mnemonic::Sub => lift_binary(operands, BinaryOp::Subtract, FlagRule::X86Subtract, true),
        Mnemonic::Cmp => lift_binary(operands, BinaryOp::Subtract, FlagRule::X86Subtract, false),
        Mnemonic::Test => lift_binary(operands, BinaryOp::And, FlagRule::X86Logic, false),
        Mnemonic::And => lift_binary(operands, BinaryOp::And, FlagRule::X86Logic, true),
        Mnemonic::Or => lift_binary(operands, BinaryOp::Or, FlagRule::X86Logic, true),
        Mnemonic::Xor => lift_binary(operands, BinaryOp::Xor, FlagRule::X86Logic, true),
        _ => lift_integer(operands),
    };
    match effects {
        Some(effects) => (LiftStatus::Exact, effects),
        None => unsupported("instruction or operand form is not modeled for 16-bit x86"),
    }
}

/// These forms are admitted only in the DOS format. Saved NE analyses
/// retain the subset of instructions their profiles promised.
fn real_mode_effects(operands: Operands<'_>, record: &InstructionRecord) -> Option<Vec<Effect>> {
    use super::{X86BitUpdate, X86Flag};
    let insn = operands.instruction;
    if insn.op_count() == 1
        && matches!(
            insn.mnemonic(),
            Mnemonic::Mul | Mnemonic::Imul | Mnemonic::Div | Mnemonic::Idiv
        )
    {
        use crate::dos::Arithmetic;
        let operand = operands.location(0)?;
        let bits = location_bits(&operand);
        if !matches!(bits, 8 | 16) {
            return None;
        }
        let op = match insn.mnemonic() {
            Mnemonic::Mul => Arithmetic::Mul,
            Mnemonic::Imul => Arithmetic::Imul,
            Mnemonic::Div => Arithmetic::Div,
            _ => Arithmetic::Idiv,
        };
        return Some(vec![Effect::X86WordArithmetic {
            op,
            operand: read(operand),
            bits,
        }]);
    }
    let reg = |root: &str| Location::Register {
        slice: full_register(root, true),
    };
    match insn.code() {
        Code::Jmp_m1616 => {
            let value = operands.value(0, 32)?;
            let high = binary_constant(BinaryOp::ShiftRight, value.clone(), 16, 32);
            return Some(vec![
                write(
                    reg("cs"),
                    Value::Extend {
                        value: Box::new(high),
                        bits: 16,
                        signed: false,
                    },
                ),
                Effect::Branch {
                    target: ControlTarget::Indirect { value },
                    condition: None,
                },
            ]);
        }
        Code::Jcxz_rel8_16
        | Code::Loop_rel8_16_CX
        | Code::Loope_rel8_16_CX
        | Code::Loopne_rel8_16_CX => {
            let mut effects = Vec::with_capacity(2);
            let decrement = insn.mnemonic() != Mnemonic::Jcxz;
            if decrement {
                effects.push(write(
                    reg("cx"),
                    binary_constant(BinaryOp::Subtract, read(reg("cx")), 1, 16),
                ));
            }
            let ControlTarget::Direct { address: target } = direct_target(record, insn) else {
                return None;
            };
            effects.push(Effect::X86CountBranch {
                target,
                counter: full_register("cx", true),
                decrement,
                zero_flag: match insn.mnemonic() {
                    Mnemonic::Loope => Some(true),
                    Mnemonic::Loopne => Some(false),
                    _ => None,
                },
            });
            return Some(effects);
        }
        Code::Lds_r16_m1616 | Code::Les_r16_m1616 => {
            // Both halves use the original address even for LDS BX,[BX].
            let destination = operands.location(0)?;
            let Location::Memory { address, bits: 32 } = operands.location(1)? else {
                return None;
            };
            let mut high = address.clone().into_parts();
            if let Some(abs) = high.absolute {
                if abs > 0xfffc {
                    return None;
                }
                high.absolute = Some(abs + 2);
            } else {
                high.displacement = i64::from((high.displacement as i16).wrapping_add(2));
            }
            let upper = reg(if insn.mnemonic() == Mnemonic::Lds {
                "ds"
            } else {
                "es"
            });
            return Some(vec![
                write(destination, read(Location::Memory { address, bits: 16 })),
                write(
                    upper,
                    read(Location::Memory {
                        address: high.into(),
                        bits: 16,
                    }),
                ),
            ]);
        }
        Code::Enterw_imm16_imm8 if insn.immediate8_2nd() & 31 == 0 => {
            return Some(vec![
                write(stack_memory("sp", 16, -2, true), read(reg("bp"))),
                write(
                    reg("bp"),
                    binary_constant(BinaryOp::Subtract, read(reg("sp")), 2, 16),
                ),
                adjust_stack_pointer(BinaryOp::Subtract, u64::from(insn.immediate16()) + 2, true),
            ]);
        }
        Code::Pushaw | Code::Popaw => {
            let push = insn.code() == Code::Pushaw;
            let mut effects = Vec::with_capacity(9);
            for (i, root) in ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"]
                .into_iter()
                .enumerate()
            {
                let offset = (i as i64 + 1) * 2;
                if push {
                    effects.push(write(
                        stack_memory("sp", 16, -offset, true),
                        read(reg(root)),
                    ));
                } else if root != "sp" {
                    effects.push(write(
                        reg(root),
                        read(stack_memory("sp", 16, 16 - offset, true)),
                    ));
                }
            }
            effects.push(adjust_stack_pointer(
                if push {
                    BinaryOp::Subtract
                } else {
                    BinaryOp::Add
                },
                16,
                true,
            ));
            return Some(effects);
        }
        _ => {}
    }
    let (flag, update) = match insn.mnemonic() {
        Mnemonic::Clc => (X86Flag::Carry, X86BitUpdate::Reset),
        Mnemonic::Stc => (X86Flag::Carry, X86BitUpdate::Set),
        Mnemonic::Cmc => (X86Flag::Carry, X86BitUpdate::Complement),
        Mnemonic::Cld => (X86Flag::Direction, X86BitUpdate::Reset),
        Mnemonic::Std => (X86Flag::Direction, X86BitUpdate::Set),
        Mnemonic::Rol => return lift_shift(operands, BinaryOp::RotateLeft),
        Mnemonic::Ror => return lift_shift(operands, BinaryOp::RotateRight),
        Mnemonic::Rcl | Mnemonic::Rcr => {
            let destination = operands.location(0)?;
            let bits = location_bits(&destination);
            if !matches!(bits, 8 | 16) {
                return None;
            }
            let count = operands.value(1, 8)?;
            // Like the other 16-bit shifts, assume 286+ count masking.
            // A memory access that may be suppressed needs a conditional
            // memory effect. The existing RCL/RCR IR cannot express it.
            if matches!(destination, Location::Memory { .. })
                && !matches!(count, Value::Constant { value, .. }
                    if (value & 31) % (u64::from(bits) + 1) != 0)
            {
                return None;
            }
            if matches!(count, Value::Constant { value, .. } if value & 31 == 0) {
                return Some(vec![Effect::Nop]);
            }
            return Some(vec![Effect::X86RotateCarry {
                destination,
                count,
                left: insn.mnemonic() == Mnemonic::Rcl,
                bits,
            }]);
        }
        _ => return None,
    };
    Some(vec![Effect::X86FlagUpdate { flag, update }])
}

fn lift_integer(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    use Mnemonic::*;
    match instruction.mnemonic() {
        Adc => lift_with_carry(operands, BinaryOp::Add, FlagRule::X86AddCarry),
        Sbb => lift_with_carry(operands, BinaryOp::Subtract, FlagRule::X86SubtractBorrow),
        Shl | Sal => lift_shift(operands, BinaryOp::X86ShiftLeft),
        Shr => lift_shift(operands, BinaryOp::X86ShiftRight),
        Sar => lift_shift(operands, BinaryOp::X86ShiftArithmeticRight),
        Inc | Dec | Neg | Not => lift_unary(operands),
        Imul => lift_imul(operands),
        Xchg => lift_xchg(operands),
        Bsf | Bsr => lift_bit_scan(operands),
        Cbw => lift_sign_extension(operands.real_mode, Register::AL, Register::AX),
        Cwd => lift_sign_extension(operands.real_mode, Register::AX, Register::DX),
        Seto | Setno | Setb | Setae | Sete | Setne | Setbe | Seta | Sets | Setns | Setp | Setnp
        | Setl | Setge | Setle | Setg => lift_conditional(operands, true),
        Cmovo | Cmovno | Cmovb | Cmovae | Cmove | Cmovne | Cmovbe | Cmova | Cmovs | Cmovns
        | Cmovp | Cmovnp | Cmovl | Cmovge | Cmovle | Cmovg => lift_conditional(operands, false),
        _ => None,
    }
}

fn lift_with_carry(operands: Operands<'_>, op: BinaryOp, rule: FlagRule) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let right = operands.value(1, location_bits(&destination))?;
    Some(x86_core::carry_arithmetic(destination, right, op, rule))
}

fn lift_shift(operands: Operands<'_>, op: BinaryOp) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let count = operands.value(1, 8)?;
    let constant_count = match &count {
        Value::Constant { value, .. } => Some(value & 31),
        _ => None,
    };
    let is_memory = matches!(destination, Location::Memory { .. });
    // The IR has no way to express a memory write conditional on the masked count.
    if is_memory && constant_count.is_none_or(|count| count == 0) {
        return None;
    }
    if constant_count == Some(0) {
        return Some(vec![Effect::Nop]);
    }
    let value = read(destination.clone());
    Some(arithmetic_effects16(
        destination,
        op,
        value,
        count,
        Some(
            if matches!(op, BinaryOp::RotateLeft | BinaryOp::RotateRight) {
                FlagRule::X86Rotate
            } else {
                FlagRule::X86Shift
            },
        ),
    ))
}

fn lift_unary(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let destination = operands.location(0)?;
    let bits = location_bits(&destination);
    let value = read(destination.clone());
    let one = Value::Constant { value: 1, bits };
    let (op, left, right, rule) = match instruction.mnemonic() {
        Mnemonic::Inc => (BinaryOp::Add, value, one, Some(FlagRule::X86Increment)),
        Mnemonic::Dec => (BinaryOp::Subtract, value, one, Some(FlagRule::X86Decrement)),
        Mnemonic::Neg => (
            BinaryOp::Subtract,
            Value::Constant { value: 0, bits },
            value,
            Some(FlagRule::X86Subtract),
        ),
        Mnemonic::Not => (
            BinaryOp::Xor,
            value,
            Value::Constant {
                value: !0u64 >> (64 - bits),
                bits,
            },
            None,
        ),
        _ => return None,
    };
    Some(arithmetic_effects16(destination, op, left, right, rule))
}

fn lift_imul(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let operand_count = instruction.op_count();
    if !matches!(operand_count, 2 | 3) {
        return None;
    }
    let destination @ Location::Register { .. } = operands.location(0)? else {
        return None;
    };
    let bits = location_bits(&destination);
    let left = operands.value(operand_count - 2, bits)?;
    let right = operands.value(operand_count - 1, bits)?;
    Some(arithmetic_effects16(
        destination,
        BinaryOp::Multiply,
        left,
        right,
        Some(FlagRule::X86SignedMultiply),
    ))
}

fn lift_xchg(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let first = operands.location(0)?;
    let second = operands.location(1)?;
    let (Location::Register { slice: left }, Location::Register { slice: right }) =
        (&first, &second)
    else {
        // The memory form is implicitly locked.
        return None;
    };
    Some(x86_core::exchange_registers(left.clone(), right.clone()))
}

fn lift_bit_scan(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let Location::Register { slice: destination } = operands.location(0)? else {
        return None;
    };
    let source = operands.value(1, u16::from(destination.bits))?;
    let op = if instruction.mnemonic() == Mnemonic::Bsf {
        X86BitCountOp::ForwardScan
    } else {
        X86BitCountOp::ReverseScan
    };
    Some(vec![Effect::X86BitCount {
        op,
        destination,
        source,
    }])
}

fn lift_sign_extension(real_mode: bool, low: Register, high: Register) -> Option<Vec<Effect>> {
    Some(x86_core::sign_extend_register(
        register_slice(low, real_mode)?,
        register_slice(high, real_mode)?,
    ))
}

fn lift_conditional(operands: Operands<'_>, set_byte: bool) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let bits = location_bits(&destination);
    let (when_true, when_false) = if set_byte {
        (
            Value::Constant { value: 1, bits },
            Value::Constant { value: 0, bits },
        )
    } else {
        (operands.value(1, bits)?, read(destination.clone()))
    };
    let condition = SelectCondition::X86 {
        code: format!("{:?}", operands.instruction.condition_code()),
    };
    Some(vec![write(
        destination,
        Value::Select {
            condition,
            when_true: Box::new(when_true),
            when_false: Box::new(when_false),
            bits,
        },
    )])
}

fn lift_mov(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let value = operands.value(1, location_bits(&destination))?;
    Some(vec![write(destination, value)])
}

fn lift_extend(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let destination @ Location::Register { .. } = operands.location(0)? else {
        return None;
    };
    let source = operands.location(1)?;
    let bits = location_bits(&destination);
    let value = Value::Extend {
        value: Box::new(read(source)),
        bits,
        signed: instruction.mnemonic() == Mnemonic::Movsx,
    };
    Some(vec![write(destination, value)])
}

fn lift_lea(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let destination = operands.location(0)?;
    let address = effective_address(instruction, None, operands.real_mode)?;
    let bits = location_bits(&destination);
    Some(vec![write(destination, Value::Address { address, bits })])
}

fn lift_binary(
    operands: Operands<'_>,
    op: BinaryOp,
    rule: FlagRule,
    writes_result: bool,
) -> Option<Vec<Effect>> {
    let destination = operands.location(0)?;
    let bits = location_bits(&destination);
    let left = read(destination.clone());
    let right = operands.value(1, bits)?;
    if writes_result {
        Some(arithmetic_effects16(
            destination,
            op,
            left,
            right,
            Some(rule),
        ))
    } else {
        Some(vec![Effect::Flags {
            op,
            rule,
            left,
            right,
            bits,
        }])
    }
}

fn arithmetic_effects16(
    destination: Location,
    op: BinaryOp,
    left: Value,
    right: Value,
    rule: Option<FlagRule>,
) -> Vec<Effect> {
    let bits = location_bits(&destination);
    match rule {
        Some(rule) => vec![
            write(destination, binary(op, left.clone(), right.clone(), bits)),
            Effect::Flags {
                op,
                rule,
                left,
                right,
                bits,
            },
        ],
        None => vec![write(destination, binary(op, left, right, bits))],
    }
}

fn lift_push(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let bytes = -instruction.stack_pointer_increment();
    if bytes != 2 {
        return None;
    }
    let bits = (bytes * 8) as u16;
    let value = operands.value(0, bits)?;
    Some(vec![
        write(
            stack_memory("sp", bits, -i64::from(bytes), operands.real_mode),
            value,
        ),
        adjust_stack_pointer(BinaryOp::Subtract, bytes as u64, operands.real_mode),
    ])
}

fn lift_pop(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let instruction = operands.instruction;
    let bytes = instruction.stack_pointer_increment();
    if bytes != 2 {
        return None;
    }
    let bits = (bytes * 8) as u16;
    let mut destination = operands.location(0)?;
    if location_bits(&destination) != bits {
        return None;
    }
    let mut effects = Vec::with_capacity(2);
    match &mut destination {
        Location::ComputedByte { .. } => return None,
        Location::Register { slice } if slice.root == root_name("sp", operands.real_mode) => {
            if slice.bits != 16 {
                return None;
            }
            // The load replaces the incremented stack pointer.
        }
        Location::Memory { address, .. } => {
            // POP addresses its destination using the incremented SP.
            if address
                .base
                .as_ref()
                .is_some_and(|base| base.root == root_name("sp", operands.real_mode))
            {
                address.displacement += i64::from(bytes);
            }
            effects.push(adjust_stack_pointer(
                BinaryOp::Add,
                bytes as u64,
                operands.real_mode,
            ));
        }
        Location::Register { .. } => {
            effects.push(adjust_stack_pointer(
                BinaryOp::Add,
                bytes as u64,
                operands.real_mode,
            ));
        }
    }
    effects.push(write(
        destination,
        read(stack_memory("sp", bits, 0, operands.real_mode)),
    ));
    Some(effects)
}

fn lift_leave(real_mode: bool) -> Vec<Effect> {
    if real_mode {
        let bp = Location::Register {
            slice: full_register("bp", true),
        };
        return vec![
            write(
                Location::Register {
                    slice: full_register("sp", true),
                },
                binary_constant(BinaryOp::Add, read(bp.clone()), 2, 16),
            ),
            write(bp, read(stack_memory("bp", 16, 0, true))),
        ];
    }
    x86_core::leave(full_register("bp", false), full_register("sp", false))
}

fn adjust_stack_pointer(op: BinaryOp, bytes: u64, real_mode: bool) -> Effect {
    let stack_pointer = Location::Register {
        slice: full_register("sp", real_mode),
    };
    write(
        stack_pointer.clone(),
        binary_constant(op, read(stack_pointer), bytes, 16),
    )
}

fn stack_memory(base: &str, bits: u16, displacement: i64, real_mode: bool) -> Location {
    Location::Memory {
        address: EffectiveAddress::from(EffectiveAddressParts {
            segment: real_mode.then(|| "SS".to_owned()),
            base: Some(full_register(base, real_mode)),
            index: None,
            index_signed: false,
            scale: 1,
            displacement,
            address_bits: 16,
            linear_bits: real_mode.then_some(32),
            absolute: None,
        }),
        bits,
    }
}

fn write(destination: Location, value: Value) -> Effect {
    Effect::Write {
        destination,
        value,
        zero_extend_upper: false,
    }
}

/// The direct target of a 16-bit near branch. The analysis traversal wraps
/// the same target into the instruction's 64 KiB segment window, so the
/// graph and the IR agree on where the branch goes.
fn direct_target(record: &InstructionRecord, instruction: &Instruction) -> ControlTarget {
    let base = record.address & !0xffff;
    let target = instruction.near_branch_target();
    ControlTarget::Direct {
        address: base | (target.wrapping_sub(base) & 0xffff),
    }
}

#[derive(Clone, Copy)]
struct Operands<'a> {
    instruction: &'a Instruction,
    real_mode: bool,
}

impl Operands<'_> {
    fn value(self, operand: u32, bits: u16) -> Option<Value> {
        match self.location(operand) {
            Some(location) => (location_bits(&location) == bits).then(|| read(location)),
            None => operand_immediate(self.instruction, operand, bits),
        }
    }

    fn location(self, operand: u32) -> Option<Location> {
        let instruction = self.instruction;
        match instruction.op_kind(operand) {
            OpKind::Register => Some(Location::Register {
                slice: register_slice(instruction.op_register(operand), self.real_mode)?,
            }),
            OpKind::Memory => {
                // A segment override names the segment the access goes
                // through; the base is still unknown until the module is
                // loaded, so the address keeps the segment for the
                // decompiler's segment model.
                let segment = match instruction.segment_prefix() {
                    Register::None
                        if self.real_mode && instruction.memory_segment() == Register::SS =>
                    {
                        Some("ss")
                    }
                    Register::None | Register::DS if self.real_mode => Some("ds"),
                    // DS is the default segment except through BP, whose
                    // default is SS: there the override is kept.
                    Register::DS
                        if matches!(instruction.memory_base(), Register::BP | Register::EBP) =>
                    {
                        Some("ds")
                    }
                    Register::ES => Some("es"),
                    Register::CS => Some("cs"),
                    Register::SS => Some("ss"),
                    Register::FS => Some("fs"),
                    Register::GS => Some("gs"),
                    _ => None,
                };
                let bits = instruction.memory_size().size().checked_mul(8)?;
                if !matches!(bits, 8 | 16 | 32) {
                    return None;
                }
                Some(Location::Memory {
                    address: effective_address(instruction, segment, self.real_mode)?,
                    bits: bits as u16,
                })
            }
            _ => None,
        }
    }
}

fn effective_address(
    instruction: &Instruction,
    segment: Option<&str>,
    real_mode: bool,
) -> Option<EffectiveAddress> {
    let base = match instruction.memory_base() {
        Register::None => None,
        register => Some(register_slice(register, real_mode)?),
    };
    let index = match instruction.memory_index() {
        Register::None => None,
        register => Some(register_slice(register, real_mode)?),
    };
    let raw_displacement = instruction.memory_displacement32();
    let (address_bits, displacement, absolute) = match base.as_ref().or(index.as_ref()) {
        Some(register) if register.bits == 16 => (16, i64::from(raw_displacement as i16), None),
        Some(_) => return None,
        None => match instruction.memory_displ_size() {
            2 => (16, 0, Some(u64::from(raw_displacement as u16))),
            _ => return None,
        },
    };
    Some(EffectiveAddress::from(EffectiveAddressParts {
        segment: segment.map(|s| root_name(s, real_mode).to_owned()),
        base,
        index,
        index_signed: false,
        scale: instruction.memory_index_scale(),
        displacement,
        address_bits,
        // The segment base is unknown and segment plus offset is a 24-bit
        // (286) or 32-bit (386) linear address, not a 16-bit one.
        linear_bits: segment.map(|_| 32),
        absolute,
    }))
}

/// The 4-byte far pointer inside a far call or far jump, which a relocation
/// record patches at load time. Its address is the linearized place.
fn patched_far_pointer(pointer: u64) -> Location {
    Location::Memory {
        address: EffectiveAddress::from(EffectiveAddressParts {
            segment: None,
            base: None,
            index: None,
            index_signed: false,
            scale: 1,
            displacement: 0,
            address_bits: 32,
            linear_bits: None,
            absolute: Some(pointer),
        }),
        bits: 32,
    }
}

// DOS uses distinct word roots. The lower-case SP name is also an
// AArch64 register, and NE profiles already serialize those older roots.
fn root_name(root: &str, real_mode: bool) -> &str {
    if !real_mode {
        return root;
    }
    match root {
        "ax" => "AX",
        "bx" => "BX",
        "cx" => "CX",
        "dx" => "DX",
        "si" => "SI",
        "di" => "DI",
        "sp" => "SP",
        "bp" => "BP",
        "ss" => "SS",
        "ds" => "DS",
        "es" => "ES",
        "cs" => "CS",
        _ => root,
    }
}

fn register_slice(register: Register, real_mode: bool) -> Option<RegisterSlice> {
    let (root, low_bit) = match register {
        Register::AX => ("ax", 0),
        Register::CX => ("cx", 0),
        Register::DX => ("dx", 0),
        Register::BX => ("bx", 0),
        Register::SP => ("sp", 0),
        Register::BP => ("bp", 0),
        Register::SI => ("si", 0),
        Register::DI => ("di", 0),
        Register::AL => ("ax", 0),
        Register::CL => ("cx", 0),
        Register::DL => ("dx", 0),
        Register::BL => ("bx", 0),
        Register::AH => ("ax", 8),
        Register::CH => ("cx", 8),
        Register::DH => ("dx", 8),
        Register::BH => ("bx", 8),
        // Segment registers move between a general-purpose register and the
        // segment itself (`mov ax,ds`, `push ds`, ...). They are 16-bit and
        // have no byte-level access.
        Register::DS => ("ds", 0),
        Register::ES => ("es", 0),
        Register::SS => ("ss", 0),
        Register::CS => ("cs", 0),
        _ => return None,
    };
    let bits = if matches!(
        register,
        Register::DS | Register::ES | Register::SS | Register::CS
    ) {
        16
    } else {
        (register.size() * 8) as u8
    };
    if !matches!(bits, 8 | 16) {
        return None;
    }
    Some(RegisterSlice {
        root: root_name(root, real_mode).into(),
        low_bit,
        bits,
    })
}

fn full_register(root: &str, real_mode: bool) -> RegisterSlice {
    RegisterSlice {
        root: root_name(root, real_mode).into(),
        low_bit: 0,
        bits: 16,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe_import_calls::PeImportTransfer;

    fn lift_hex(bytes: &str) -> InstructionIr {
        lift_record(
            &InstructionRecord {
                address: 0x10010,
                size: (bytes.len() / 2) as u32,
                bytes: crate::analysis::RecordBytes::from_hex(&bytes.to_owned()).unwrap(),
                text: String::new(),
                flow: Default::default(),
                successors: smallvec::SmallVec::new(),
                jump_table: None,
                go_call: None,
                thumb_it: None,
                pe_import: None,
                xbe_kernel_import: None,
            },
            0,
        )
    }

    #[test]
    fn mov_immediate_writes_a_sixteen_bit_register_slice() {
        let instruction = lift_hex("b83412");
        assert_eq!(instruction.status, LiftStatus::Exact);
        let [
            Effect::Write {
                destination: Location::Register { slice },
                value: Value::Constant { value, bits: 16 },
                ..
            },
        ] = instruction.effects.as_slice()
        else {
            panic!("unexpected effects: {:?}", instruction.effects);
        };
        assert_eq!((slice.root.as_str(), slice.bits), ("ax", 16));
        assert_eq!(*value, 0x1234);
    }

    #[test]
    fn memory_operands_use_sixteen_bit_addressing() {
        let instruction = lift_hex("8b07");
        assert_eq!(instruction.status, LiftStatus::Exact);
        let [
            Effect::Write {
                value: Value::Read { location },
                ..
            },
        ] = instruction.effects.as_slice()
        else {
            panic!("unexpected operand: {:?}", instruction.effects);
        };
        let Location::Memory { address, bits: 16 } = location.as_ref() else {
            panic!("unexpected operand: {location:?}");
        };
        assert_eq!(address.address_bits, 16);
        assert_eq!(
            address.base.as_ref().map(|reg| reg.root.as_str()),
            Some("bx")
        );
    }

    #[test]
    fn near_branch_targets_wrap_within_the_segment_window() {
        let branch = |address: u64, bytes: &str| -> InstructionIr {
            lift_record(
                &InstructionRecord {
                    address,
                    size: 2,
                    bytes: crate::analysis::RecordBytes::from_hex(&bytes.to_owned()).unwrap(),
                    text: String::new(),
                    flow: Default::default(),
                    successors: smallvec::SmallVec::new(),
                    jump_table: None,
                    go_call: None,
                    thumb_it: None,
                    pe_import: None,
                    xbe_kernel_import: None,
                },
                0,
            )
        };
        let inside = branch(0x10010, "ebf2");
        assert_eq!(inside.status, LiftStatus::Exact);
        let [Effect::Branch { target, .. }] = inside.effects.as_slice() else {
            panic!("unexpected effects: {:?}", inside.effects);
        };
        // 0x10010 + 2 - 14 = 0x10004, inside the window.
        assert_eq!(target, &ControlTarget::Direct { address: 0x10004 });

        // A backward jump from near the segment base wraps inside the
        // window: 0x10002 + 2 - 14 = -10, which is 0x1fff6 within the
        // segment whose base is 0x10000.
        let wrapped = branch(0x10002, "ebf2");
        let [Effect::Branch { target, .. }] = wrapped.effects.as_slice() else {
            panic!("unexpected effects: {:?}", wrapped.effects);
        };
        assert_eq!(target, &ControlTarget::Direct { address: 0x1FFF6 });
    }

    #[test]
    fn returns_and_pushes_use_the_sixteen_bit_stack() {
        let ret = lift_hex("c3");
        assert_eq!(ret.status, LiftStatus::Exact);
        assert!(matches!(
            ret.effects.as_slice(),
            [Effect::Return { stack_pop_bytes: 0 }]
        ));

        let ret_imm = lift_hex("c20c00");
        assert!(matches!(
            ret_imm.effects.as_slice(),
            [Effect::Return {
                stack_pop_bytes: 12
            }]
        ));

        let push = lift_hex("50");
        assert_eq!(push.status, LiftStatus::Exact);
        let [
            Effect::Write {
                destination: Location::Memory { address, .. },
                ..
            },
            Effect::Write {
                destination: Location::Register { slice },
                ..
            },
        ] = push.effects.as_slice()
        else {
            panic!("unexpected push effects: {:?}", push.effects);
        };
        assert_eq!(slice.root, "sp");
        assert_eq!(address.displacement, -2);
        assert_eq!(address.address_bits, 16);
    }

    #[test]
    fn keeps_unmodeled_control_explicit() {
        // The entry stub of a Windows 3.x module: a far call whose target
        // is patched by a relocation record.
        assert_eq!(lift_hex("9affff0000").status, LiftStatus::Opaque);
        // A 66-prefix is not valid in 16-bit mode, DOS interrupts are not
        // modeled, and a far jump leaves the segment's window.
        for bytes in ["66b83412", "cd21", "ea34120000"] {
            assert_eq!(lift_hex(bytes).status, LiftStatus::Opaque, "{bytes}");
        }
    }

    fn lift_at(address: u64, bytes: &str, transfer: Option<PeImportTransfer>) -> InstructionIr {
        lift_record(
            &InstructionRecord {
                address,
                size: (bytes.len() / 2) as u32,
                bytes: crate::analysis::RecordBytes::from_hex(&bytes.to_owned()).unwrap(),
                text: String::new(),
                flow: Default::default(),
                successors: smallvec::SmallVec::new(),
                jump_table: None,
                go_call: None,
                thumb_it: None,
                pe_import: transfer.map(Box::new),
                xbe_kernel_import: None,
            },
            0,
        )
    }

    #[test]
    fn unmodeled_sixteen_bit_forms_stay_opaque() {
        for bytes in [
            "cb",             // retf
            "ca0400",         // retf 4
            "cf",             // iret
            "66b878563412",   // mov eax, imm32 (operand-size prefix)
            "678b03",         // mov ax, [ebx] (address-size prefix)
            "678b0578563412", // mov ax, [disp32]
            "a4",             // movsb
            "f3a4",           // rep movsb
            "f0ff07",         // lock inc word [bx]
            "ad",             // lodsw
            "cd21",           // int 21h
            "e3fe",           // jcxz
            "e2fe",           // loop
            "c41e3412",       // les bx, [0x1234]
            "ff1f",           // call far [bx]
            "ff2f",           // jmp far [bx]
            "f7e3",           // mul bx
            "d1c0",           // rol ax, 1
            "e460",           // in al, 0x60
            "fa",             // cli
            "c8040000",       // enter 4, 0
            "6650",           // push eax
            "66e800000100",   // call rel32
        ] {
            let lifted = lift_hex(bytes);
            assert_eq!(
                lifted.status,
                LiftStatus::Opaque,
                "{bytes}: {:?}",
                lifted.effects
            );
        }
    }

    #[test]
    fn byte_halves_and_segment_overrides_keep_their_place() {
        let l_b412 = lift_hex("b412");
        let [
            Effect::Write {
                destination: Location::Register { slice },
                ..
            },
        ] = l_b412.effects.as_slice()
        else {
            panic!("mov ah, 0x12");
        };
        assert_eq!(
            (slice.root.as_str(), slice.low_bit, slice.bits),
            ("ax", 8, 8)
        );
        let l_b012 = lift_hex("b012");
        let [
            Effect::Write {
                destination: Location::Register { slice },
                ..
            },
        ] = l_b012.effects.as_slice()
        else {
            panic!("mov al, 0x12");
        };
        assert_eq!(
            (slice.root.as_str(), slice.low_bit, slice.bits),
            ("ax", 0, 8)
        );
        // es: mov ax, [bx]
        let lifted = lift_hex("268b07");
        let [
            Effect::Write {
                value: Value::Read { location },
                ..
            },
        ] = lifted.effects.as_slice()
        else {
            panic!("{:?}", lifted.effects);
        };
        let Location::Memory { address, .. } = location.as_ref() else {
            panic!("{location:?}");
        };
        assert_eq!(address.segment.as_deref(), Some("es"));
        assert_eq!(address.linear_bits, Some(32));
        // ds: mov ax, [bp+2] keeps DS (BP's default is SS); plain [bp+2]
        // and ds: [bx] keep the default.
        for (bytes, segment) in [("3e8b4602", Some("ds")), ("8b4602", None), ("3e8b07", None)] {
            let lifted = lift_hex(bytes);
            let [
                Effect::Write {
                    value: Value::Read { location },
                    ..
                },
            ] = lifted.effects.as_slice()
            else {
                panic!("{bytes}: {:?}", lifted.effects);
            };
            let Location::Memory { address, .. } = location.as_ref() else {
                panic!("{location:?}");
            };
            assert_eq!(address.segment.as_deref(), segment, "{bytes}");
        }
        // mov ds, ax writes the segment register.
        let l_8ed8 = lift_hex("8ed8");
        let [
            Effect::Write {
                destination: Location::Register { slice },
                ..
            },
        ] = l_8ed8.effects.as_slice()
        else {
            panic!("mov ds, ax");
        };
        assert_eq!((slice.root.as_str(), slice.bits), ("ds", 16));
    }

    #[test]
    fn relocated_far_transfers_name_their_target() {
        use crate::ne::NeRelocation;
        let pointer = 0x1_0011;
        let import = NeRelocation::Import {
            library: "KERNEL".to_owned(),
            name: None,
            ordinal: Some(91),
        };
        let internal = NeRelocation::Internal { address: 0x2_0040 };
        let transfer =
            |target: &NeRelocation| crate::analysis::ne_relocation_transfer(pointer, target);
        // A far call to an import goes through the patched pointer.
        let call = lift_at(0x1_0010, "9affff0000", Some(transfer(&import)));
        assert_eq!(call.status, LiftStatus::Partial);
        let Some(Effect::Call {
            target:
                ControlTarget::Indirect {
                    value: Value::Read { location },
                },
        }) = call.effects.first()
        else {
            panic!("{:?}", call.effects);
        };
        let Location::Memory { address, bits: 32 } = location.as_ref() else {
            panic!("{location:?}");
        };
        assert_eq!(address.absolute, Some(pointer));
        // An internal far call and far jump go to the resolved address.
        let call = lift_at(0x1_0010, "9affff0000", Some(transfer(&internal)));
        assert!(matches!(
            call.effects.first(),
            Some(Effect::Call {
                target: ControlTarget::Direct { address: 0x2_0040 }
            })
        ));
        let jump = lift_at(0x1_0010, "eaffff0000", Some(transfer(&internal)));
        assert!(matches!(
            jump.effects.as_slice(),
            [Effect::Branch {
                target: ControlTarget::Direct { address: 0x2_0040 },
                condition: None
            }]
        ));
        // A record that names another place is not used.
        let wrong = lift_at(0x1_0020, "9affff0000", Some(transfer(&import)));
        assert_eq!(wrong.status, LiftStatus::Opaque);
    }
}
