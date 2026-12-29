// Modified by APIzero for ZDA. See NOTICE.
//! Code of an instruction set whose calling convention this program does not
//! know, as that of the PlayStation 2 and of the Cell processors.
//!
//! Nothing says there which registers hold parameters and where a result is.
//! Revision 1 can show observed register values on selected targets. They
//! have low confidence and stay local to that function. Older profiles can
//! lose instructions used only to compute a return value.

use super::abi::AbiId;
use super::hir::{Function, IssueKind, Status};
use super::pipeline::GraphSideInfo;
use super::profile::SemanticProfile;
use super::ssa_build::registers_of;
use crate::ir::{Effect, FunctionIr};

pub(super) fn shows_registers(side: &GraphSideInfo) -> bool {
    (side.format == "elf" && side.architecture == crate::mips::R5900_ARCHITECTURE)
        || (side.format == "raw_firmware" && crate::retro::Cpu::parse(&side.architecture).is_some())
        || crate::dos::is_real_mode(&side.format)
}

/// List only incoming values used by the printed body. In particular
/// these are not argument positions to propagate to callers.
pub(super) fn register_inputs(
    function: &Function,
    table: &super::calls::CallTable,
    summary: &mut super::summary::FunctionSummary,
) {
    use super::{
        confidence::Confidence,
        hir::Op,
        summary::{Param, ParamPlace},
    };
    let used = super::summary::printed_uses(function, table);
    for (id, value) in function.values.iter().enumerate() {
        let Op::LiveIn(var) = value.op else {
            continue;
        };
        if !used[id] {
            continue;
        }
        let crate::ssa::Variable::Register { root } = &function.vars[usize::from(var)].variable
        else {
            continue;
        };
        let name = root.as_str();
        if !(crate::retro::lift::bits(name).is_some()
            || name.starts_with("r5900_r")
            || name.starts_with("r5900_f")
            || crate::ir::r5900_ir::vu::bits(name).is_some()
            || name.starts_with("r5900_hi")
            || name.starts_with("r5900_lo")
            || name == crate::ir::r5900_ir::SHIFT_AMOUNT
            || name == crate::ir::r5900_ir::float::ACC
            || matches!(
                name,
                "AX" | "BX" | "CX" | "DX" | "BP" | "SP" | "SI" | "DI" | "CS" | "DS" | "ES" | "SS"
            ))
        {
            continue;
        }
        if !summary
            .inputs
            .iter()
            .any(|p| p.place == ParamPlace::Register(var))
        {
            summary.inputs.push(Param {
                place: ParamPlace::Register(var),
                name: name.to_owned(),
                confidence: Confidence::Low,
            });
        }
    }
    summary.inputs.sort_by_key(|p| {
        let rank = p
            .name
            .strip_prefix("r5900_r")
            .and_then(|n| n.parse::<u8>().ok())
            .unwrap_or(u8::MAX);
        (rank, p.name.clone())
    });
}

/// Whether nothing is known of how a function of `ir` is called. The 68000
/// family has a rule of its own (`m68k_results`).
fn is_unknown(ir: &FunctionIr, side: &GraphSideInfo, profile: &SemanticProfile) -> bool {
    super::calls::function_convention(ir, Some(side), profile).is_none()
        && AbiId::default_for(&side.format, &side.architecture).is_none()
        && crate::m68k::Abi::for_architecture(&side.architecture).is_none()
}

/// Makes `function`, built from `ir`, partial where its calling convention is
/// not known and it uses a register: that may be a parameter or a result. One
/// that only returns has neither.
pub(super) fn settle(
    ir: &FunctionIr,
    side: Option<&GraphSideInfo>,
    profile: &SemanticProfile,
    function: &mut Function,
) {
    if !side.is_some_and(|side| is_unknown(ir, side, profile)) {
        return;
    }
    let instructions = ir.blocks.iter().flat_map(|block| &block.instructions);
    let returns = |effect: &&Effect| {
        matches!(
            effect,
            Effect::RegisterReturn { .. }
                | Effect::MipsReturn { .. }
                | Effect::MipsDelaySlot { .. }
                | Effect::Nop
        ) || crate::ir::mips_delay::keeps_return_address(effect)
            || crate::ir::r5900_ir::keeps_return_address(effect)
    };
    // Where a return finds its address is no parameter, and nothing is used by
    // the empty instruction behind it.
    let effects = instructions.flat_map(|one| &one.effects);
    let uses = effects.filter(|effect| !returns(effect)).any(|effect| {
        registers_of(effect).is_none_or(|(reads, writes)| !reads.is_empty() || !writes.is_empty())
    });
    if uses {
        let entry = function.entry;
        let reason = if profile.has_revision_1() && side.is_some_and(shows_registers) {
            IssueKind::RegisterConventionUnknown
        } else {
            IssueKind::ConventionNotKnown
        };
        super::m68k_results::add_issue(function, reason, entry);
        function.status = Status::Partial;
    }
}
