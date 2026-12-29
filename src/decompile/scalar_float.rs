// Modified by apizero for ZDA. See NOTICE.
//! Semantic bit 118. A scalar SSE instruction keeps the upper lanes of
//! its destination. Only narrow a register when every use of its value
//! reads the same low lane. Keep the bit representation at memory edges
//! and the instruction's MXCSR control input, including DAZ and FTZ.
//!
//! The original proof is local to one returning block. Output revision one
//! also accepts a small branch tree, checking every return and every use on
//! both arms. Unknown uses, joins, calls, mixed precision and visible
//! exception flags keep the original whole-register text throughout.

use super::*;
use crate::decompile::hir::{Status, VarId};
use crate::ir::{CallConvention, X86FloatOp};

/// Keep unrelated graphs on their existing artifact keys. This is only
/// a prefilter: the proof below checks the lifted instructions.
pub(crate) fn candidate(graph: &crate::analysis::FunctionGraph) -> bool {
    matches!(&graph.blocks[..], [block] if block.instructions.len() <= 256
        && block.instructions.iter().any(|insn| matches!(insn.bytes.as_slice(),
            [0xf2 | 0xf3, 0x0f, 0x58 | 0x59 | 0x5c | 0x5e, _, ..]
            | [0xf2 | 0xf3, 0x40..=0x4f, 0x0f, 0x58 | 0x59 | 0x5c | 0x5e, _, ..])))
}

/// A separate prefilter leaves the bit-118 selection of old artifacts
/// untouched. The byte budget counts both arms, including their exits.
pub(crate) fn branch_candidate(graph: &crate::analysis::FunctionGraph) -> bool {
    graph.architecture == "x86_64"
        && graph.blocks.len() <= 16
        && graph
            .blocks
            .iter()
            .map(|b| b.instructions.len())
            .sum::<usize>()
            <= 256
        && graph
            .blocks
            .iter()
            .flat_map(|b| &b.instructions)
            .any(|insn| {
                matches!(
                    insn.bytes.as_slice(),
                    [0xf2 | 0xf3, 0x0f, 0x58 | 0x59 | 0x5c..=0x5f, _, ..]
                        | [
                            0xf2 | 0xf3,
                            0x40..=0x4f,
                            0x0f,
                            0x58 | 0x59 | 0x5c..=0x5f,
                            _,
                            ..
                        ]
                )
            })
}

#[derive(Clone, Copy)]
struct Arithmetic {
    helper: &'static str,
    control: ValueId,
    left: ValueId,
    /// None for a memory source.
    right: Option<ValueId>,
}

pub(super) struct Plan {
    bits: u16,
    params: Vec<VarId>,
    locals: Vec<bool>,
    scalar: Vec<bool>,
    effects: Vec<Option<Arithmetic>>,
}

impl Plan {
    pub(super) fn ty(&self) -> &'static str {
        if self.bits == 32 { "float" } else { "double" }
    }

    pub(super) fn local(&self, var: VarIx) -> Option<&'static str> {
        self.locals[var as usize].then(|| self.ty())
    }

    pub(super) fn param(&self, place: ParamPlace) -> Option<&'static str> {
        matches!(place, ParamPlace::Register(var) if self.params.contains(&var)).then(|| self.ty())
    }

    fn scalar(&self, value: ValueId) -> bool {
        self.scalar[value as usize]
    }

    /// Extracts of scalar results must go directly to same-width stores.
    fn stored(&self, function: &Function, id: ValueId) -> Option<ValueId> {
        match function.value(id).op {
            Op::Extract { lo: 0, v } if self.scalar(v) && function.value(id).bits == self.bits => {
                Some(v)
            }
            _ => None,
        }
    }

    fn input(&mut self, f: &Function, summary: &FunctionSummary, id: ValueId) -> Option<()> {
        let value = f.value(id);
        if value.bits != 128 || value.tainted {
            return None;
        }
        match value.op {
            Op::LiveIn(var) => {
                let param = summary
                    .params
                    .iter()
                    .find(|p| p.place == ParamPlace::Register(var))?;
                if param.confidence == Confidence::Low
                    || !float_parameter(summary.convention, &param.name)
                {
                    return None;
                }
                if !self.params.contains(&var) {
                    self.params.push(var);
                }
                self.scalar[id as usize] = true;
            }
            Op::Result { .. } if self.scalar(id) => {}
            // A MOVSS or MOVSD from memory clears the high lanes.
            Op::Ext { signed: false, v }
                if f.value(v).bits == self.bits && matches!(f.value(v).op, Op::Load { .. }) => {}
            Op::Const(_) => {}
            _ => return None,
        }
        Some(())
    }

    fn arithmetic(
        &mut self,
        f: &Function,
        summary: &FunctionSummary,
        id: ValueId,
        revised: bool,
    ) -> Option<()> {
        let Op::Intrinsic { name, args } = &f.value(id).op else {
            return None;
        };
        let IntrinsicDef::Effect {
            effect,
            reads,
            writes,
            ..
        } = f.intrinsics.get(*name as usize)?
        else {
            return None;
        };
        let Effect::X86Float {
            op,
            bits,
            register,
            integer_bits: None,
            source,
        } = effect.as_ref()
        else {
            return None;
        };
        use X86FloatOp::{Add, Divide, Maximum, Minimum, Multiply, Subtract};
        let helper = match (*op, *bits) {
            (Add, 32) => "zw_addss",
            (Subtract, 32) => "zw_subss",
            (Multiply, 32) => "zw_mulss",
            (Divide, 32) => "zw_divss",
            (Add, 64) => "zw_addsd",
            (Subtract, 64) => "zw_subsd",
            (Multiply, 64) => "zw_mulsd",
            (Divide, 64) => "zw_divsd",
            (Minimum, 32) if revised => "zw_minss",
            (Maximum, 32) if revised => "zw_maxss",
            (Minimum, 64) if revised => "zw_minsd",
            (Maximum, 64) if revised => "zw_maxsd",
            _ => return None,
        };
        if self.bits != 0 && self.bits != *bits {
            return None;
        }
        self.bits = *bits;
        // condense_status drops both the read and the write only after
        // proving the cumulative exception flags are dead.
        let [result] = writes.as_slice() else {
            return None;
        };
        if !f.var_is(*result, &register.root)
            || reads.iter().any(|&var| f.var_is(var, "mxcsr_status"))
        {
            return None;
        }
        let read = |root: &str| {
            reads
                .iter()
                .zip(args.iter())
                .find(|&(&var, _)| f.var_is(var, root))
                .map(|(_, &arg)| arg)
        };
        let control = read("mxcsr")?;
        if !matches!(f.value(control).op, Op::LiveIn(var) if f.var_is(var, "mxcsr")) {
            return None;
        }
        let left = read(&register.root)?;
        self.input(f, summary, left)?;
        let IrValue::Read { location } = source else {
            return None;
        };
        let right = match location.as_ref() {
            Location::Register { slice }
                if slice.low_bit == 0 && u16::from(slice.bits) == *bits =>
            {
                let input = read(&slice.root)?;
                self.input(f, summary, input)?;
                Some(input)
            }
            Location::Memory {
                address,
                bits: width,
            } if width == bits
                && address.segment.is_none()
                && address.linear_bits.is_none()
                && address.address_bits == 64
                && [&address.base, &address.index]
                    .into_iter()
                    .flatten()
                    .all(|slice| {
                        slice.low_bit == 0 && slice.bits == 64 && read(&slice.root).is_some()
                    }) =>
            {
                None
            }
            _ => return None,
        };
        self.effects[id as usize] = Some(Arithmetic {
            helper,
            control,
            left,
            right,
        });
        Some(())
    }

    /// Reject the whole spelling if even one use reads a high lane, needs
    /// the integer representation, or observes more than the scalar result.
    pub(super) fn prove(
        f: &Function,
        tree: &Tree,
        summary: &FunctionSummary,
        revised: bool,
    ) -> Option<Self> {
        if f.blocks.len() > (if revised { 16 } else { 1 })
            || !f
                .blocks
                .iter()
                .any(|b| matches!(b.term, Terminator::Return { .. }))
            || f.blocks.iter().any(|b| !b.phis.is_empty())
        {
            return None;
        }
        // xmm_results::discharge removes a resolved return issue but
        // leaves the initial SSA status intact. Require every issue to
        // have been discharged and the original IR to be exact.
        if !matches!(f.status, Status::Complete | Status::Partial)
            || f.issues.iter().any(|issue| {
                !revised
                    || issue.kind != crate::decompile::hir::IssueKind::SecondFloatResultNotProven
            })
            || f.omitted_issues != 0
            || f.values.len() > 4096
            || !matches!(
                summary.convention,
                Some(CallConvention::SysvAmd64 | CallConvention::MicrosoftX64)
            )
        {
            return None;
        }
        let mut plan = Plan {
            bits: 0,
            params: Vec::new(),
            locals: vec![false; tree.vars.len()],
            scalar: vec![false; f.values.len()],
            effects: vec![None; f.values.len()],
        };
        let mut stored = vec![false; f.values.len()];
        let mut pending: Vec<_> = tree.nodes.iter().rev().collect();
        while let Some(node) = pending.pop() {
            if revised {
                match node {
                    Node::If { then_, else_, .. } => {
                        pending.extend(else_.iter().rev());
                        pending.extend(then_.iter().rev());
                        continue;
                    }
                    Node::Stmt(_) | Node::Label(_) | Node::Exit { .. } => {}
                    _ => return None,
                }
            }
            let Node::Stmt(Stmt::Effect { value, binds }) = node else {
                continue;
            };
            if let Op::Store { v, .. } = f.value(*value).op {
                stored[v as usize] = true;
                continue;
            }
            plan.arithmetic(f, summary, *value, revised)?;
            // A visible mxcsr_status output keeps the full intrinsic.
            let mut shown = binds
                .iter()
                .filter_map(|&bind| tree.var(bind).map(|var| (bind, var)));
            let (bind, var) = shown.next()?;
            if shown.next().is_some()
                || tree.vars[var as usize].web
                || !matches!(f.value(bind).op, Op::Result { of, index: 0 } if of == *value)
            {
                return None;
            }
            plan.scalar[bind as usize] = true;
            plan.locals[var as usize] = true;
        }
        if plan.bits == 0 {
            return None;
        }
        for &id in f.blocks.iter().flat_map(|b| &b.body) {
            let value = f.value(id);
            if let Some(arithmetic) = plan.effects[id as usize] {
                let Op::Intrinsic { args, .. } = &value.op else {
                    return None;
                };
                if args.iter().any(|&arg| {
                    plan.scalar(arg) && arg != arithmetic.left && Some(arg) != arithmetic.right
                }) {
                    return None;
                }
            } else if plan.stored(f, id).is_some() {
                if value.uses != 1 || tree.var(id).is_some() || !stored[id as usize] {
                    return None;
                }
            } else {
                let mut other_use = false;
                value
                    .op
                    .for_each_operand(|arg| other_use |= plan.scalar(arg));
                if other_use {
                    return None;
                }
            }
        }
        for block in &f.blocks {
            let mut second = None;
            let returned = match &block.term {
                Terminator::Return { values, .. } => {
                    let returned = emit::float_returned(f, values);
                    if let Some(result) = returned
                        && (!plan.scalar(result)
                            || emit::float_returned_lane(f, values)?.bits() != plan.bits)
                    {
                        return None;
                    }
                    if revised
                        && returned.is_some()
                        && summary.convention == Some(CallConvention::SysvAmd64)
                    {
                        second = values.iter().find_map(|&(loc, id)| {
                            matches!(loc, RetLoc::Left(var) if f.var_is(var, "xmm1")).then_some(id)
                        });
                        if second.is_some_and(|id| !plan.scalar(id)) {
                            return None;
                        }
                    }
                    returned
                }
                Terminator::Jump(_) | Terminator::Branch { .. } if revised => None,
                _ => return None,
            };
            let mut escaped = false;
            block.term.for_each_operand(|arg| {
                escaped |= plan.scalar(arg) && Some(arg) != returned && Some(arg) != second
            });
            if escaped {
                return None;
            }
        }
        Some(plan)
    }
}

impl Printer<'_> {
    fn scalar_operand(&mut self, line: &mut Line, value: ValueId, plan: &Plan, effect: ValueId) {
        if plan.scalar(value) {
            self.operand(line, value, TERNARY + 1);
            return;
        }
        let inner = match self.function.value(value).op {
            Op::Ext { v, .. } if self.tree.var(value).is_none() => {
                self.cite(line, value);
                v
            }
            _ => value,
        };
        let mut input = self.function.value(value);
        if input.origin == EMPTY_ORIGIN {
            input = self.function.value(effect);
        }
        self.token(
            line,
            plan.bit_reader(),
            TokenKind::Intrinsic,
            input.origin,
            input.basis,
        );
        line.text.push('(');
        if self.bits(inner) > plan.bits {
            self.cast(line, inner, &type_name(plan.bits));
            self.operand(line, inner, UNARY);
        } else {
            self.operand(line, inner, TERNARY + 1);
        }
        line.text.push(')');
    }

    pub(super) fn scalar_arithmetic(
        &mut self,
        line: &mut Line,
        id: ValueId,
        source: &IrValue,
        reads: &[VarId],
        args: &[ValueId],
    ) -> bool {
        let Some(plan) = self.scalar else {
            return false;
        };
        let Some(op) = plan.effects[id as usize] else {
            return false;
        };
        let value = self.function.value(id);
        self.token(
            line,
            op.helper,
            TokenKind::Intrinsic,
            value.origin,
            value.basis,
        );
        line.text.push('(');
        self.operand(line, op.control, TERNARY + 1);
        line.text.push_str(", ");
        self.scalar_operand(line, op.left, plan, id);
        line.text.push_str(", ");
        if let Some(right) = op.right {
            self.scalar_operand(line, right, plan, id);
        } else {
            self.token(
                line,
                plan.bit_reader(),
                TokenKind::Intrinsic,
                value.origin,
                value.basis,
            );
            line.text.push('(');
            let shown = self.source_operand_as(line, id, source, plan.bits, reads, args, false, "");
            debug_assert!(
                shown,
                "memory operand checked when admitting the arithmetic"
            );
            line.text.push(')');
        }
        line.text.push(')');
        true
    }

    pub(super) fn scalar_store(&mut self, line: &mut Line, store: ValueId, value: ValueId) -> bool {
        let Some(plan) = self.scalar else {
            return false;
        };
        let Some(input) = plan.stored(self.function, value) else {
            return false;
        };
        let helper = if plan.bits == 32 {
            "zw_bits32"
        } else {
            "zw_bits64"
        };
        self.cite(line, value);
        self.call_like(line, store, helper, &[input]);
        true
    }
}

impl Plan {
    fn bit_reader(&self) -> &'static str {
        if self.bits == 32 {
            "zw_as_float"
        } else {
            "zw_as_double"
        }
    }
}
