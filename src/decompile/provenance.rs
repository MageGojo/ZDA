// Modified by apizero for ZDA. See NOTICE.
//! The provenance document a native profile stores beside its pseudocode.
//!
//! It is what an offline reader needs to resolve a token: the instruction
//! table, the origin sets the tokens cite, and what became of every
//! instruction no token cites. It also keeps the function's summary, one
//! row per recovered call and the assumptions and issues of the function.
//! The SSA values themselves are not stored: they are rebuilt from the
//! pinned graph by running the profile again.
//!
//! The document fills the manifest's `ssa` slot under SSA schema 9.

use serde::{Deserialize, Serialize};

use crate::analysis::BoundaryConfidence;
use crate::ir::CallConvention;
use crate::ssa::SsaStatus;

use super::SourceLine;
mod calls;
pub use calls::{CallInput, CallInputs, CallProducer, CallUse, InputSource, KnownLow};
mod flow;
pub use flow::{
    FlowGuard, FlowOutcome, FlowPath, FlowStop, MemoryStep, PointerDispatch, ValueFlow,
};
mod dispatch_evidence;
pub use dispatch_evidence::{DispatchFacts, FixedSlot, ObservedTarget};
mod forwarding;
pub use forwarding::XmmForward;
mod protection;
pub use protection::{CallProtection, CatchType, Fh3Candidate, Fh4Candidate, ThrowInfo, ThrowType};
mod selection;
pub use selection::{
    CatchMatch, ExceptionDecision, ExceptionFacts, ExceptionSelection, FilterResult,
};
pub(in crate::decompile) mod routines;
pub use routines::{RoutineAnnotations, RoutineKind, RoutineScope, StoredRoutine};
mod strings;
mod switches;
use super::calls::{ArgPlace, CallTable, CalleeKind, Source};
use super::confidence::{Confidence, ConfidenceSummary};
use super::hir::{Assumption, Elimination, Fate, Function, Issue};
use super::origin::{EMPTY_ORIGIN, InsnIx, OriginId};
use super::summary::FunctionSummary;
pub use strings::{
    StoredString, StringArgument, StringStore, StringUse, StringUsePage, StringWrite,
};
pub use switches::{
    StoredSwitch, SwitchArm, SwitchDefault, SwitchSource, SwitchUse, SwitchUsePage,
};

/// What became of an instruction, as a number in the instruction table.
/// The numbers are part of the stored format and append-only.
pub fn fate_code(fate: Fate) -> u8 {
    match fate {
        Fate::Lowered => 0,
        Fate::NoEffect => 1,
        Fate::Opaque => 2,
        Fate::Unreachable => 3,
        Fate::Eliminated { reason } => match reason {
            Elimination::Dead => 4,
            Elimination::Forwarded => 5,
            Elimination::NeverExecuted => 6,
            Elimination::Unobserved => 7,
            Elimination::Structured => 8,
            Elimination::OutputLimit => 9,
        },
    }
}

/// Whether a fate code records an instruction no token needs to cite.
pub fn is_recorded_without_token(code: u8) -> bool {
    matches!(code, 1 | 3..=9)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredCall {
    /// Address of the call or jump instruction.
    pub address: u64,
    pub kind: CalleeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Direct target address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<u64>,
    /// Import slot the transfer goes through, with the file offset of the
    /// slot and the library that the import table names for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import_slot: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import_slot_file_offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub library: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub convention: Option<CallConvention>,
    pub arity: Source,
    pub arguments: u8,
    /// Evidence for the displayed positions, including gaps and inferred
    /// register inputs. Absent for older or over-budget calls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inputs: Option<CallInputs>,
    /// Possible pointer values, never an assertion that they are executable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub indirect: Option<Box<ValueFlow>>,
    /// Ordered list of catchable types at a statically identified throw site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub throw_info: Option<Box<ThrowInfo>>,
    /// Fixed slot, possibly with a different value at execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_slot: Option<Box<FixedSlot>>,
    /// A two-load table access, independent of the dynamic pointer value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatch: Option<Box<PointerDispatch>>,
    /// Physical register transfer only. Does not add a prototype or argument.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xmm_forward: Option<Box<XmmForward>>,
    /// Candidate exception actions covering this call instruction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection: Option<Box<CallProtection>>,
    /// Lowest confidence among the shown arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lowest_confidence: Option<Confidence>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tail: bool,
    /// The convention's return register, when the function set it for
    /// this call and nothing else reads the value: the text shows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carried_register: Option<String>,
    /// The call is taken to be a stack-cookie check that leaves the
    /// return register as it was.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub keeps_result: bool,
    /// The callee is the Microsoft x64 stack probe, recognised from its
    /// code: the call keeps every register and `carried_register` holds
    /// the size. With a constant size the text does not print it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stack_probe: bool,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Counts {
    pub blocks: u32,
    pub values: u32,
    pub phis: u32,
    pub variables: u32,
    pub tokens: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Provenance {
    pub schema_version: u32,
    pub source_schema_version: u32,
    pub entry: u64,
    pub status: SsaStatus,
    pub boundary_confidence: BoundaryConfidence,
    /// One row per instruction: address, size in bytes and fate code.
    /// An origin set lists positions in this table.
    pub instructions: Vec<(u64, u32, u8)>,
    /// The origin sets tokens cite, by the identifier tokens use. Set zero
    /// is empty.
    pub origins: Vec<Vec<InsnIx>>,
    /// Sets that were cut to their size bound.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub truncated_origins: Vec<OriginId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<FunctionSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub calls: Vec<StoredCall>,
    /// Selected load witnesses in this routine's own SSA namespace.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memory: Vec<ValueFlow>,
    /// Typed views of printed literals when the probe and SSA identity are
    /// both available. Ordered by line and UTF-8 byte offset.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub strings: Vec<StoredString>,
    /// Distinct structured switches ordered by dispatch address.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub switches: Vec<StoredSwitch>,
    /// A fixed row supplies exactly one destination.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixed_table_jumps: Vec<super::switch::FixedTableJump>,
    /// Resolved evidence in independently lifted PE exception sections.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routines: Vec<StoredRoutine>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assumptions: Vec<Assumption>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issues: Vec<Issue>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub omitted_issues: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<ConfidenceSummary>,
    pub counts: Counts,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

impl Provenance {
    pub fn members(&self, origin: OriginId) -> &[InsnIx] {
        self.origins.get(origin as usize).map_or(&[], Vec::as_slice)
    }

    /// Check that every instruction is cited by a token of `lines` or has
    /// a recorded fate that needs none. Returns the first instruction that
    /// is neither.
    pub fn uncited(&self, lines: &[SourceLine]) -> Option<u64> {
        let mut cited = vec![false; self.instructions.len()];
        for token in lines.iter().flat_map(|line| &line.tokens) {
            for &instruction in self.members(token.origin) {
                if let Some(slot) = cited.get_mut(instruction as usize) {
                    *slot = true;
                }
            }
        }
        self.instructions
            .iter()
            .zip(&cited)
            .find(|((_, _, fate), cited)| !**cited && !is_recorded_without_token(*fate))
            .map(|((address, _, _), _)| *address)
    }
}

/// Build the stored document of a function and renumber the origins of
/// its lines to the sets the document keeps.
#[allow(clippy::too_many_arguments)]
pub fn build(
    function: &Function,
    calls: &CallTable,
    summary: Option<FunctionSummary>,
    confidence: Option<ConfidenceSummary>,
    lines: &mut [SourceLine],
    schema_version: u32,
    status: SsaStatus,
    counts: Counts,
) -> Provenance {
    let strings = strings::collect(function, calls, lines);
    // Keep exactly the sets some token cites, in identifier order.
    let mut renamed = vec![EMPTY_ORIGIN; function.origins.len()];
    let mut used = vec![false; function.origins.len()];
    for token in lines.iter().flat_map(|line| &line.tokens) {
        if let Some(slot) = used.get_mut(token.origin as usize) {
            *slot = true;
        }
    }
    let mut origins = vec![Vec::new()];
    let mut truncated_origins = Vec::new();
    for (id, _) in used.iter().enumerate().skip(1).filter(|(_, used)| **used) {
        renamed[id] = origins.len() as OriginId;
        if function.origins.truncated(id as OriginId) {
            truncated_origins.push(origins.len() as OriginId);
        }
        origins.push(function.origins.members(id as OriginId).to_vec());
    }
    for token in lines.iter_mut().flat_map(|line| &mut line.tokens) {
        token.origin = renamed
            .get(token.origin as usize)
            .copied()
            .unwrap_or(EMPTY_ORIGIN);
    }
    let stored_calls = calls
        .calls
        .iter()
        .map(|call| {
            let import = call
                .import
                .and_then(|index| function.imports.get(index as usize));
            StoredCall {
                address: function
                    .insns
                    .get(call.instruction as usize)
                    .map_or(0, |insn| insn.address),
                kind: call.kind,
                name: call.name.clone(),
                target: call.target,
                import_slot: import
                    .map(|import| import.target.slot_address)
                    .or(call.slot),
                import_slot_file_offset: import.map(|import| import.target.iat_file_offset),
                library: import.map(|import| import.target.library.text.clone()),
                convention: call.convention,
                arity: call.arity,
                arguments: call.args.len().min(usize::from(u8::MAX)) as u8,
                inputs: None,
                indirect: None,
                dispatch: None,
                fixed_slot: None,
                throw_info: None,
                xmm_forward: None,
                protection: None,
                lowest_confidence: call.lowest_confidence(),
                tail: call.tail,
                carried_register: call.carried.and_then(|carried| match carried.place {
                    ArgPlace::Register(var) => Some(function.var_name(var)),
                    ArgPlace::Stack { .. } => None,
                }),
                keeps_result: call.keeps_result,
                stack_probe: call.stack_probe,
            }
        })
        .collect();
    Provenance {
        schema_version,
        source_schema_version: function.source_schema_version,
        entry: function.entry,
        status,
        boundary_confidence: function.boundary_confidence,
        instructions: function
            .insns
            .iter()
            .map(|insn| (insn.address, insn.size, fate_code(insn.fate)))
            .collect(),
        origins,
        truncated_origins,
        summary,
        calls: stored_calls,
        memory: Vec::new(),
        strings,
        switches: Vec::new(),
        fixed_table_jumps: Vec::new(),
        routines: Vec::new(),
        assumptions: function.assumptions.clone(),
        issues: function.issues.clone(),
        omitted_issues: function.omitted_issues,
        confidence,
        counts,
    }
}
