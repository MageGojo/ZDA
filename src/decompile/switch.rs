// Modified by APIzero for ZDA. See NOTICE.
//! Switch statements from recovered jump tables.
//!
//! The graph records a jump table as evidence: the table's address, the
//! bytes of every entry and the destination each entry decodes to. The
//! HIR keeps the dispatch as an indirect jump through a computed address
//! with the destinations as its inferred successors. A dispatch becomes a
//! `switch` on a selector value when two things are shown:
//!
//! * The only way into the dispatch block is the in-range arm of a guard
//!   that compares the selector with a constant, so that on entry the
//!   selector is one of `0 ..= high` (unsigned).
//! * For each of those selector values, the dispatch's target expression,
//!   evaluated with the selector set to that value and every load served
//!   from the table's recorded bytes, is the destination the evidence
//!   records for that entry, and that destination starts one of the
//!   jump's inferred successors.
//!
//! Unoptimized code keeps the selector in memory: the guard compares the
//! variable there and the dispatch reads it again. Under the
//! unoptimized-switches layer (`PassSet::UNOPTIMIZED_SWITCHES`) a load of
//! the guard's selector, at the same width, from an address computed the
//! same way and in the same memory state (no store or call in between), is
//! the selector too: both loads read the same bytes. A fence between the two
//! (`memory_order`) says that another thread may have written them: the
//! loads are then two values, as behind a store. A load whose memory
//! state is a store of its width to an address computed the same way reads
//! the stored value (Clang keeps the selector in a frame slot it stores in
//! the guard's block). The dispatch's own read of the selector is then the
//! one the switch shows.
//!
//! Clang's hardened arm64e dispatch also clamps the row after the guard
//! (`cmp x16, #N; csel x16, x16, xzr, ls`). The guarded readers record
//! such a table with the guard's default; under the guarded clamp layer
//! (`PassSet::GUARDED_CLAMPS`, semantic profile bit 73) the comparison and
//! selection of the clamp are evaluated too, for each value the guard
//! admits, as they are for a table the clamped reader records. Without the
//! layer the dispatch stays an indirect jump, as every earlier profile
//! shows it.
//!
//! The case labels are then exactly the values the guard admits, so the
//! switch needs no default: no other value reaches it. What the switch
//! takes for granted is what the jump table evidence does: memory at the
//! table holds the file's bytes when the jump runs. The bytes it read are
//! kept with the switch, so that evaluators can serve them as read-only
//! image memory.

use std::collections::{BTreeMap, HashMap};

use crate::ir::BinaryOp;
use crate::jump_table::{JumpTableEvidence, SelectorProof};

use super::hir::{BlockId, Function, IntrinsicDef, Op, Pred, Terminator, ValueId};
use super::id_hash::IdMap;
use super::memory_order::Fence;

/// Most selector values one recovered switch covers.
pub const MAX_CASES: u64 = 1024;
/// Most operations of a target expression evaluated per selector value.
const MAX_EXPRESSION_NODES: usize = 64;
/// Most bytes one load of a table entry reads.
const MAX_LOAD_BYTES: u64 = 16;

/// How a displayed selector relates to a table's normalized index.
/// If the tested value was x - N, labels are shown on x and `first`
/// is N at the same integer width. The raw table may perform another
/// transformation (for example a byte remapping) after this index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SwitchOffset {
    /// Original pre-remapping index in this function's SSA.
    pub index: ValueId,
    /// Bit pattern of the displayed selector for index zero.
    pub first: u64,
}

/// A dispatch simplified to a single target by a constant table load.
/// All addresses are image virtual addresses. The jump table in the
/// instruction record still contains the full list of candidate rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FixedTableJump {
    pub instruction: u64,
    pub table: u64,
    pub index: u32,
    pub slot: u64,
    pub target: u64,
}

/// A dispatch recovered as a switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Switch {
    /// The value compared at the guard, which the switch tests.
    pub sel: ValueId,
    /// The guard block whose in-range arm is the dispatch.
    pub guard: BlockId,
    /// Each selector value with the block it continues in, by value.
    pub cases: Vec<(u64, BlockId)>,
    /// Table bytes the target expression read, by address.
    pub image: Vec<(u64, u8)>,
    /// The evidence takes something beyond its bytes for granted.
    pub assumed: bool,
    /// The selector is read at the jump, so nothing defined in front of it
    /// may take over its variable (`emit::coalesce`, semantic profile bit
    /// 89). The jump itself reads only the address, which is often computed in
    /// the selector's register.
    pub read_at_jump: bool,
    /// A verified prefix, with the original indirect target for all other indices.
    pub residual: Option<ValueId>,
    /// The selector has folded to one slot address. Only that one
    /// edge is executable and the emitter can use an ordinary jump.
    pub fixed: Option<FixedTableJump>,
}

impl Switch {
    /// Re-express the dispatch before a fixed-width add or subtract.
    /// Translation modulo 2^bits is a bijection, including across zero.
    /// Apply it after replaying the original target, before liveness and
    /// coalescing, so the new selector is live at the actual jump. The
    /// original guard, residual expression and table reads do not change.
    pub(super) fn restore_keys(&mut self, function: &Function) -> Option<SwitchOffset> {
        let index = self.sel;
        let (sel, add) = unbiased(function, index)?;
        let raw = function.value(index);
        let value = function.value(sel);
        if !matches!(raw.bits, 8 | 16 | 32 | 64)
            || value.bits != raw.bits
            || value.class != super::hir::Class::Int
            || raw.class != value.class
            || matches!(value.op, Op::Const(_) | Op::Unknown { .. })
        {
            return None;
        }
        let mask = mask(raw.bits) as u64;
        let first = add.wrapping_neg() as u64 & mask;
        if first == 0 || self.cases.iter().any(|&(k, _)| k > mask) {
            return None;
        }
        for (key, _) in &mut self.cases {
            *key = key.wrapping_add(first) & mask;
        }
        self.sel = sel;
        Some(SwitchOffset { index, first })
    }

    /// A row can land on the guard's out-of-range destination after
    /// overwriting a register used by that destination. Keep the guard
    /// separate when the two incoming edges do not carry identical values.
    /// Using the dispatch as its own guard is the ordinary layout for a
    /// switch whose bounds check is represented by a separate branch.
    pub(super) fn separate_default_inputs(&mut self, function: &Function, dispatch: BlockId) {
        if self.guard == dispatch {
            return;
        }
        let Terminator::Branch { then_, else_, .. } = function.blocks[self.guard as usize].term
        else {
            return;
        };
        let default = if then_ == dispatch {
            else_
        } else if else_ == dispatch {
            then_
        } else {
            return;
        };
        if !self.cases.iter().any(|&(_, dest)| dest == default) {
            return;
        }
        for &phi in &function.blocks[default as usize].phis {
            let Op::Phi { ref inputs, .. } = function.value(phi).op else {
                continue;
            };
            let input = |source| {
                inputs
                    .iter()
                    .find(|(from, _)| *from == source)
                    .map(|(_, v)| *v)
            };
            if !matches!((input(self.guard),input(dispatch)), (Some(a),Some(b)) if a==b) {
                self.guard = dispatch;
                return;
            }
        }
    }
}

/// The switches of a function, by dispatch block.
pub type Switches = IdMap<BlockId, Switch>;

fn mask(bits: u16) -> u128 {
    if bits >= 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    }
}

/// The values of the selector's width for which the guard sends control to
/// the dispatch, as `0 ..= high`, when they are such an interval.
fn admitted(function: &Function, guard: BlockId, dispatch: BlockId) -> Option<(ValueId, u64)> {
    let Terminator::Branch { cond, then_, else_ } = &function.blocks.get(guard as usize)?.term
    else {
        return None;
    };
    if then_ == else_ {
        return None;
    }
    // Whether the dispatch is reached when the condition holds.
    let when = if *then_ == dispatch {
        true
    } else if *else_ == dispatch {
        false
    } else {
        return None;
    };
    let Op::Cmp { pred, a, b } = function.values.get(*cond as usize)?.op else {
        return None;
    };
    let constant = |id: ValueId| match function.values.get(id as usize)?.op {
        Op::Const(constant) => Some(constant),
        _ => None,
    };
    // `x pred c`, with the constant on the right.
    let (x, c, pred) = match (constant(a), constant(b)) {
        (None, Some(c)) => (a, c, pred),
        (Some(c), None) => (
            b,
            c,
            match pred {
                Pred::Ult => Pred::Ugt,
                Pred::Ule => Pred::Uge,
                Pred::Ugt => Pred::Ult,
                Pred::Uge => Pred::Ule,
                _ => return None,
            },
        ),
        _ => return None,
    };
    let bits = function.value(x).bits;
    if bits == 0 || bits > 64 {
        return None;
    }
    let c = c & mask(bits);
    // The predicate that holds exactly where the dispatch is reached.
    let pred = if when {
        pred
    } else {
        match pred {
            Pred::Ult => Pred::Uge,
            Pred::Ule => Pred::Ugt,
            Pred::Ugt => Pred::Ule,
            Pred::Uge => Pred::Ult,
            _ => return None,
        }
    };
    let high = match pred {
        // x < c: 0 ..= c - 1, empty for c = 0.
        Pred::Ult => c.checked_sub(1)?,
        // x <= c: 0 ..= c.
        Pred::Ule => c,
        _ => return None,
    };
    Some((x, u64::try_from(high).ok()?))
}

/// The table bytes, by address, from the evidence.
fn table_bytes(evidence: &JumpTableEvidence) -> Option<HashMap<u64, u8>> {
    let mut bytes = HashMap::new();
    if let Some(remap) = &evidence.index_remap {
        if remap.bytes.len() != evidence.entries.len().checked_mul(2)?
            || evidence.entries.len() > MAX_CASES as usize
        {
            return None;
        }
        insert_bytes(&mut bytes, remap.address, &remap.bytes, true)?;
    }
    for entry in &evidence.entries {
        if entry.bytes.len() > 32 {
            return None;
        }
        insert_bytes(
            &mut bytes,
            entry.entry_address,
            &entry.bytes,
            evidence.index_remap.is_some(),
        )?;
    }
    Some(bytes)
}

fn insert_bytes(
    image: &mut HashMap<u64, u8>,
    address: u64,
    text: &str,
    reject_conflicts: bool,
) -> Option<()> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    for (index, pair) in text.as_bytes().chunks_exact(2).enumerate() {
        let byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
        let address = address.checked_add(index as u64)?;
        if image.insert(address, byte).is_some_and(|old| old != byte) && reject_conflicts {
            return None;
        }
    }
    Some(())
}

/// Evaluates a target expression with the selector fixed and loads served
/// from the table.
struct Evaluate<'a> {
    function: &'a Function,
    sel: ValueId,
    /// With the unoptimized-switches layer, the memory state and address of
    /// the selector when it is a load: another load of the same address in
    /// the same memory state reads the selector again.
    reload: Option<(ValueId, ValueId)>,
    /// The first load that read the selector again.
    reloaded: Option<ValueId>,
    /// With the layer, a load from the store that made its memory state
    /// reads the stored value.
    forward: bool,
    value: u128,
    table: &'a HashMap<u64, u8>,
    /// The table bytes read so far, by address.
    read: BTreeMap<u64, u8>,
    nodes: usize,
    memo: IdMap<ValueId, u128>,
    /// For a clamped table ([`crate::aarch64_jump_table::CLAMPED_ENCODING`])
    /// only: comparisons and selections are evaluated too, so that the
    /// clamp `sel <= N ? sel : 0` reads the row it picks.
    selects: bool,
    /// The table is addressed from the value the selector was made from
    /// (`x`, where the selector is `x - 97`), as a byte table right after
    /// its jump is: that value and the constant added to it.
    unbiased: Option<(ValueId, u128)>,
}

/// The value and constant whose sum `sel` is.
fn unbiased(function: &Function, sel: ValueId) -> Option<(ValueId, u128)> {
    let constant = |id: ValueId| match function.value(id).op {
        Op::Const(constant) => Some(constant.get()),
        _ => None,
    };
    match function.value(sel).op {
        Op::Bin(BinaryOp::Add, a, b) => Some((a, constant(b)?)),
        Op::Bin(BinaryOp::Subtract, a, b) => Some((a, constant(b)?.wrapping_neg())),
        _ => None,
    }
}

/// Most operations compared when two address expressions are matched.
pub(super) const MAX_SAME_NODES: usize = 16;

/// Whether `a` and `b` compute the same value: the same value, or the same
/// pure operation on operands that are the same, within `budget`
/// operations.
pub(super) fn same_value(function: &Function, a: ValueId, b: ValueId, budget: &mut usize) -> bool {
    if a == b {
        return true;
    }
    if *budget == 0 {
        return false;
    }
    *budget -= 1;
    let (Some(x), Some(y)) = (
        function.values.get(a as usize),
        function.values.get(b as usize),
    ) else {
        return false;
    };
    if x.bits != y.bits {
        return false;
    }
    match (&x.op, &y.op) {
        (Op::Const(p), Op::Const(q)) => p == q,
        (Op::Bin(p, a1, b1), Op::Bin(q, a2, b2)) => {
            p == q
                && same_value(function, *a1, *a2, budget)
                && same_value(function, *b1, *b2, budget)
        }
        (Op::Ext { signed: p, v: u }, Op::Ext { signed: q, v: w }) => {
            p == q && same_value(function, *u, *w, budget)
        }
        (Op::Extract { lo: p, v: u }, Op::Extract { lo: q, v: w }) => {
            p == q && same_value(function, *u, *w, budget)
        }
        (Op::SlotAddr(p), Op::SlotAddr(q)) => p == q,
        // The same bytes: one memory state, one address.
        (Op::Load { mem: p, addr: u }, Op::Load { mem: q, addr: w }) => {
            p == q && same_value(function, *u, *w, budget)
        }
        _ => false,
    }
}

impl Evaluate<'_> {
    /// Whether `id` reads the selector again: a load of the selector's
    /// width from the address the selector was loaded from, in the memory
    /// state it was loaded in, so that nothing the function does can have
    /// changed the bytes between the two.
    fn reloads(&self, id: ValueId) -> bool {
        let Some((mem, addr)) = self.reload else {
            return false;
        };
        let Some(value) = self.function.values.get(id as usize) else {
            return false;
        };
        let Op::Load {
            mem: at,
            addr: from,
        } = value.op
        else {
            return false;
        };
        at == mem
            && value.bits == self.function.value(self.sel).bits
            && same_value(self.function, from, addr, &mut { MAX_SAME_NODES })
    }

    /// With the layer, the value a load reads straight from the store that
    /// made its memory state: a store of the load's width to an address
    /// computed the same way. Unoptimized code keeps the selector in a frame
    /// slot it stored just before the guard (Clang's `mov [rbp-0x10], rcx`).
    fn stored(&self, mem: ValueId, addr: ValueId, bits: u16) -> Option<ValueId> {
        if !self.forward {
            return None;
        }
        let Op::Store { addr: to, v, .. } = self.function.values.get(mem as usize)?.op else {
            return None;
        };
        (self.function.value(v).bits == bits
            && same_value(self.function, addr, to, &mut { MAX_SAME_NODES }))
        .then_some(v)
    }

    /// With the layer, the value of `id` when the selector fixes it: `id`
    /// computes the selector, or what the selector extends (a zero or sign
    /// extension keeps its operand in its low bits).
    fn fixed(&self, id: ValueId) -> Option<u128> {
        if !self.forward {
            return None;
        }
        let bits = self.function.values.get(id as usize)?.bits;
        let mut at = self.sel;
        for _ in 0..4 {
            if same_value(self.function, at, id, &mut { MAX_SAME_NODES }) {
                return Some(self.value & mask(bits));
            }
            let Op::Ext { v, .. } = self.function.values.get(at as usize)?.op else {
                return None;
            };
            at = v;
        }
        None
    }

    fn eval(&mut self, id: ValueId) -> Option<u128> {
        if id == self.sel {
            return Some(self.value & mask(self.function.value(id).bits));
        }
        if let Some((base, bias)) = self.unbiased
            && id == base
        {
            return Some(self.value.wrapping_sub(bias) & mask(self.function.value(id).bits));
        }
        if self.reloads(id) {
            self.reloaded.get_or_insert(id);
            return Some(self.value & mask(self.function.value(id).bits));
        }
        if let Some(value) = self.fixed(id) {
            return Some(value);
        }
        if let Some(&known) = self.memo.get(&id) {
            return Some(known);
        }
        self.nodes += 1;
        if self.nodes > MAX_EXPRESSION_NODES {
            return None;
        }
        let value = self.function.values.get(id as usize)?;
        let bits = value.bits;
        if bits == 0 || bits > 64 {
            return None;
        }
        let result = match &value.op {
            Op::Const(constant) => constant.get(),
            Op::Bin(op, a, b) => {
                let (a, b) = (self.eval(*a)?, self.eval(*b)?);
                match op {
                    BinaryOp::Add => a.wrapping_add(b),
                    BinaryOp::Subtract => a.wrapping_sub(b),
                    BinaryOp::Multiply => a.wrapping_mul(b),
                    BinaryOp::Xor => a ^ b,
                    BinaryOp::And => a & b,
                    BinaryOp::Or => a | b,
                    BinaryOp::ShiftLeft => {
                        if b >= u128::from(bits) {
                            0
                        } else {
                            a << b
                        }
                    }
                    BinaryOp::ShiftRight => {
                        if b >= u128::from(bits) {
                            0
                        } else {
                            a >> b
                        }
                    }
                    _ => return None,
                }
            }
            Op::Not(a) => !self.eval(*a)?,
            Op::Neg(a) => self.eval(*a)?.wrapping_neg(),
            Op::Ext { signed, v } => {
                let from = self.function.value(*v).bits;
                let operand = self.eval(*v)?;
                if *signed && from > 0 && from < 128 && (operand >> (from - 1)) & 1 == 1 {
                    operand | !mask(from)
                } else {
                    operand
                }
            }
            Op::Extract { lo, v } => self.eval(*v)?.checked_shr(u32::from(*lo))?,
            Op::Cmp { pred, a, b } if self.selects => {
                let (a, b) = (self.eval(*a)?, self.eval(*b)?);
                u128::from(match pred {
                    Pred::Eq => a == b,
                    Pred::Ne => a != b,
                    Pred::Ult => a < b,
                    Pred::Ule => a <= b,
                    Pred::Ugt => a > b,
                    Pred::Uge => a >= b,
                    _ => return None,
                })
            }
            Op::Select { c, t, f } if self.selects => {
                if self.eval(*c)? != 0 {
                    self.eval(*t)?
                } else {
                    self.eval(*f)?
                }
            }
            Op::Load { mem, addr } if self.stored(*mem, *addr, bits).is_some() => {
                let stored = self.stored(*mem, *addr, bits)?;
                self.eval(stored)?
            }
            Op::Load { addr, .. } => {
                let address = u64::try_from(self.eval(*addr)?).ok()?;
                let size = u64::from(bits / 8);
                if bits % 8 != 0 || size == 0 || size > MAX_LOAD_BYTES {
                    return None;
                }
                let mut loaded = 0u128;
                for index in 0..size {
                    let at = address.checked_add(index)?;
                    let byte = *self.table.get(&at)?;
                    self.read.insert(at, byte);
                    loaded |= u128::from(byte) << (8 * index);
                }
                loaded
            }
            _ => return None,
        };
        let result = result & mask(bits);
        self.memo.insert(id, result);
        Some(result)
    }
}

/// Whether a fence that no load passes stands between the selector `sel` and
/// the end of `dispatch`. The text keeps the order of the two loads there,
/// so the second may read another value. A selector from a block before
/// `guard` counts every such fence of the function.
fn fenced(function: &Function, guard: BlockId, dispatch: BlockId, sel: ValueId) -> bool {
    let holds = |fence: Fence| fence.holds_reads();
    let guard = &function.blocks[guard as usize].body;
    let Some(compared) = guard.iter().position(|&id| id == sel) else {
        return function
            .intrinsics
            .iter()
            .any(|known| matches!(known, IntrinsicDef::Fence { fence } if holds(*fence)));
    };
    let dispatch = &function.blocks[dispatch as usize].body;
    guard[compared..]
        .iter()
        .chain(dispatch)
        .any(|&id| function.fence(id).is_some_and(holds))
}

/// Is the projection of the incoming value to the width of the
/// comparison identical to the value the incoming guard checked?
fn checked_low_bits(f: &Function, input: ValueId, checked: ValueId, bits: u16) -> bool {
    let incoming = f.value(input);
    if incoming.bits < bits || f.value(checked).bits != bits {
        return false;
    }
    if input == checked {
        return true;
    }
    let equal = |x, y| same_value(f, x, y, &mut { MAX_SAME_NODES });
    let tested = &f.value(checked).op;
    if let Op::Extract { lo: 0, v } = *tested
        && equal(v, input)
    {
        return true;
    }
    if let Op::Ext { v, signed } = incoming.op {
        if f.value(v).bits == bits && equal(v, checked) {
            return true;
        }
        if let Op::Ext {
            signed: other,
            v: source,
        } = *tested
            && signed == other
            && equal(source, v)
        {
            return true;
        }
    }
    false
}

/// Return the selector or the PHI of the separately checked selectors.
/// A shared rounded table can have an inclusive shortcut and a strict
/// loop exit. Keep both guards in place and check their union here.
fn admitted_on_every_way(
    function: &Function,
    dispatch: BlockId,
    padded: bool,
    rounded_limit: Option<u64>,
) -> Option<(ValueId, u64)> {
    let block = function.blocks.get(dispatch as usize)?;
    let mut ways = Vec::with_capacity(block.preds.len());
    for &guard in &block.preds {
        if guard == dispatch {
            return None;
        }
        // The PE reader rechecks the prologue bytes and the untouched
        // selector. Leave stack reloads and address formation on this
        // path and keep the original order for the selector PHI.
        let way = if padded
            && let Some(b) = function.blocks.get(guard as usize)
            && let Terminator::Jump(next) = b.term
            && next == dispatch
            && b.phis.is_empty()
            && let [source] = b.preds.as_slice()
        {
            admitted(function, *source, guard)?
        } else {
            admitted(function, guard, dispatch)?
        };
        ways.push(way);
    }
    let (sel, first) = *ways.first()?;
    let high = if let Some(limit) = rounded_limit {
        if ways.iter().filter(|(_, high)| *high == limit).count() + 1 != ways.len()
            || !ways
                .iter()
                .any(|(_, high)| high.checked_add(1) == Some(limit))
        {
            return None;
        }
        limit
    } else {
        if ways.iter().any(|&(_, other)| other != first) {
            return None;
        }
        first
    };
    if ways.iter().all(|&(other, _)| other == sel) {
        return Some((sel, high));
    }
    let joins = |phi: &ValueId| match &function.value(*phi).op {
        Op::Phi { inputs, .. } => {
            let inputs = inputs.iter().map(|&(_, value)| value);
            inputs.eq(ways.iter().map(|&(sel, _)| sel))
        }
        _ => false,
    };
    if let Some(phi) = block.phis.iter().copied().find(joins) {
        return Some((phi, high));
    }
    if !padded || ways.len() != 2 {
        return None;
    }
    // CMP ecx reads only the low dword of a 64-bit register PHI. A
    // zero-extended byte may have separate 32-bit and 64-bit SSA users.
    // Select the actual dword read in this block. Never substitute the
    // full PHI when a predecessor leaves its upper bits unconstrained.
    let width = function.value(sel).bits;
    if ways
        .iter()
        .any(|&(checked, _)| function.value(checked).bits != width)
    {
        return None;
    }
    for &read in &block.body {
        let val = function.value(read);
        let Op::Extract { lo: 0, v } = val.op else {
            continue;
        };
        if val.bits != width || !block.phis.contains(&v) {
            continue;
        }
        let Op::Phi { ref inputs, .. } = function.value(v).op else {
            continue;
        };
        if inputs.len() == ways.len()
            && inputs.iter().zip(&block.preds).zip(&ways).all(
                |((&(from, input), &pred), &(checked, _))| {
                    from == pred && checked_low_bits(function, input, checked, width)
                },
            )
        {
            return Some((read, high));
        }
    }
    // When both comparisons used a low word but the address reads the
    // full PHI, there need not be a second extraction in this block.
    // Prove the extension on every path, and match PHI inputs to the
    // checks by predecessor as well as by SSA identity.
    for &phi in &block.phis {
        let Op::Phi { ref inputs, .. } = function.value(phi).op else {
            continue;
        };
        if inputs.len() == ways.len()
            && fits_index(function, phi, width, high, &mut { MAX_SAME_NODES })
            && inputs.iter().zip(&block.preds).zip(&ways).all(
                |((&(from, input), &pred), &(checked, _))| {
                    from == pred && checked_low_bits(function, input, checked, width)
                },
            )
        {
            return Some((phi, high));
        }
    }
    None
}

fn fits_index(f: &Function, id: ValueId, bits: u16, high: u64, budget: &mut usize) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget -= 1;
    let Some(value) = f.values.get(id as usize) else {
        return false;
    };
    if value.bits != 64 || value.class != super::hir::Class::Int || !matches!(bits, 8 | 16 | 32) {
        return false;
    }
    let positive = high < 1u64 << (bits - 1);
    match &value.op {
        Op::Const(n) => n.get() <= mask(bits),
        Op::Ext { signed, v } => {
            let width = f.value(*v).bits;
            width > 0 && width <= bits && (!*signed || positive)
        }
        Op::Phi { inputs, .. } => {
            !inputs.is_empty()
                && inputs
                    .iter()
                    .all(|&(_, input)| fits_index(f, input, bits, high, budget))
        }
        Op::Select { t, f: other, .. } => {
            fits_index(f, *t, bits, high, budget) && fits_index(f, *other, bits, high, budget)
        }
        _ => {
            positive
                && super::readable_text::sign_extension(f, id, |_| false)
                    .is_some_and(|(_, from)| from <= bits)
        }
    }
}

/// Extra facts for PE x64 targets simplified independently of their guards.
/// A low-word check alone cannot constrain a 64-bit address. Every incoming
/// path must give the same upper bits throughout the admitted range.
fn index_source(f: &Function, sel: ValueId, high: u64) -> Option<(ValueId, u128)> {
    let checked = f.values.get(sel as usize)?;
    if !matches!(checked.bits, 8 | 16 | 32 | 64) || checked.class != super::hir::Class::Int {
        return None;
    }
    if let Some((base, add)) = unbiased(f, sel) {
        let source = f.values.get(base as usize)?;
        return (checked.bits == source.bits && checked.class == source.class)
            .then_some((base, add));
    }
    let Op::Extract { v, lo: 0 } = checked.op else {
        return None;
    };
    fits_index(f, v, checked.bits, high, &mut { MAX_SAME_NODES }).then_some((v, 0))
}

/// The switch of one dispatch block, if it is shown as described above.
/// With `reloads`, a load of the guard's selector from the same address in
/// the same memory state is the selector too: unoptimized code compares a
/// variable in memory and reads it again for the dispatch. With `clamps`
/// (the guarded clamp layer) a guarded table's target expression is
/// evaluated through comparisons and selections, as a clamped table's is.
fn recover_one(
    function: &Function,
    dispatch: BlockId,
    evidence: &JumpTableEvidence,
    reloads: bool,
    clamps: bool,
    current: bool,
) -> Option<Switch> {
    // The HIR rule below proves a condition on an incoming branch; a table
    // without a default may use a mask or a finite selection. A clamped table has
    // no default either (a row above its bound is row 0), and is shown as
    // a switch only where a guard before it admits no row above the bound,
    // with the clamp evaluated for each admitted value.
    if evidence.encoding == crate::jump_table::PE_PREFIX {
        return recover_prefix(function, dispatch, evidence, current);
    }
    let clamped = evidence.encoding == crate::aarch64_jump_table::CLAMPED_ENCODING;
    if matches!(
        evidence.selector_proof,
        Some(SelectorProof::ConditionalSelection { .. })
    ) {
        return recover_selected(function, dispatch, evidence);
    }
    if evidence.default_address.is_none() && !clamped {
        return recover_masked(function, dispatch, evidence);
    }
    let block = function.blocks.get(dispatch as usize)?;
    let Terminator::IndirectJump {
        target, targets, ..
    } = &block.term
    else {
        return None;
    };
    let (guard, (sel, high)) = match block.preds.as_slice() {
        &[guard] if guard != dispatch => (guard, admitted(function, guard, dispatch)?),
        // The recovery has read a bound on each way. No arm of one guard is
        // the switch then, so the dispatch block stands in as for a mask.
        [_, _, ..]
            if !evidence.reentry_guards.is_empty() && evidence.encoding.starts_with("x86_32_") =>
        {
            (
                dispatch,
                admitted_on_every_way(function, dispatch, false, None)?,
            )
        }
        [_, _, ..]
            if current
                && evidence.alternate_guard_address.is_some()
                && evidence.encoding == crate::jump_table::PE_ROUNDED
                && block.preds.len() == evidence.reentry_guards.len() + 2 =>
        {
            let Some(SelectorProof::RoundedUnsigned {
                input_upper_bound, ..
            }) = &evidence.selector_proof
            else {
                return None;
            };
            (
                dispatch,
                admitted_on_every_way(function, dispatch, false, Some(*input_upper_bound))?,
            )
        }
        [_, _]
            if evidence.alternate_guard_address.is_some()
                && (evidence.index_remap.is_some()
                    || (current && evidence.encoding == "x86_64_rip_relative_i32"))
                && evidence.encoding.starts_with("x86_64_") =>
        {
            (
                dispatch,
                admitted_on_every_way(function, dispatch, true, None)?,
            )
        }
        _ => return None,
    };
    if high >= MAX_CASES {
        return None;
    }
    if evidence.encoding == crate::dos::switches::ENCODING {
        return near_switch(function, dispatch, guard, sel, high, evidence);
    }
    let reloads = reloads && !fenced(function, guard, dispatch, sel);
    let rounded = match &evidence.selector_proof {
        Some(SelectorProof::RoundedUnsigned {
            input_upper_bound,
            addend,
            mask,
            shift,
            ..
        }) => {
            if *input_upper_bound != high {
                return None;
            }
            Some((*addend, *mask, u32::from(*shift)))
        }
        _ if high.checked_add(1)? > evidence.entries.len() as u64 => return None,
        _ => None,
    };
    let destination: HashMap<u64, u64> = evidence
        .entries
        .iter()
        .map(|entry| (u64::from(entry.index), entry.target_address))
        .collect();
    let table = table_bytes(evidence)?;
    let reload = match function.value(sel).op {
        Op::Load { mem, addr } if reloads => Some((mem, addr)),
        _ => None,
    };
    let mut read = BTreeMap::new();
    let mut reloaded = None;
    let mut cases = Vec::new();
    let source = if current && evidence.encoding.starts_with("x86_64_") {
        index_source(function, sel, high)
    } else {
        crate::gba_flow::CaseHelper::of_encoding(&evidence.encoding)
            .and_then(|_| unbiased(function, sel))
    };
    for value in 0..=high {
        let row = match rounded {
            Some((addend, mask, shift)) => {
                (value.checked_add(addend)? & mask).checked_shr(shift)?
            }
            None => value,
        };
        let expected = *destination.get(&row)?;
        let mut evaluate = Evaluate {
            function,
            sel,
            reload,
            reloaded,
            forward: reloads,
            value: u128::from(value),
            table: &table,
            read: std::mem::take(&mut read),
            nodes: 0,
            memo: Default::default(),
            selects: clamped || clamps,
            unbiased: source,
        };
        let address = evaluate.eval(*target)?;
        read = evaluate.read;
        reloaded = evaluate.reloaded;
        if address != u128::from(expected) {
            return None;
        }
        let next = targets
            .iter()
            .copied()
            .find(|&next| function.blocks[next as usize].start == expected)?;
        cases.push((value, next));
    }
    Some(Switch {
        // The dispatch's own read of the selector, which the dispatch shows
        // and nothing else reads: printed where the switch is, as the
        // source's `switch (x)` reads `x` there.
        sel: reloaded.unwrap_or(sel),
        guard,
        cases,
        image: read.into_iter().collect(),
        assumed: !evidence.assumptions.is_empty(),
        read_at_jump: false,
        residual: None,
        fixed: None,
    })
}

/// For DOS the jump result is only an IP, and the address of the word
/// uses the runtime CS. Prove the complete expression in that window
/// before interpreting a row as an image address. Never substitute a
/// guessed load paragraph into the rest of the function.
fn near_switch(
    function: &Function,
    dispatch: BlockId,
    guard: BlockId,
    sel: ValueId,
    high: u64,
    evidence: &JumpTableEvidence,
) -> Option<Switch> {
    use crate::ssa::Variable;
    let block = function.blocks.get(dispatch as usize)?;
    let Terminator::IndirectJump {
        target, targets, ..
    } = &block.term
    else {
        return None;
    };
    let base = block.start & !0xffff;
    let table = evidence.table_address;
    let word = |id| function.value(id).bits == 16;
    let constant = |id, n| matches!(function.value(id).op, Op::Const(c) if c.get()==n);
    if !word(sel)
        || !word(*target)
        || evidence.entries.len() as u64 != high + 1
        || evidence.target_base != Some(base)
        || table & !0xffff != base
        || (table & 0xffff) + 2 * (high + 1) > 0x10000
        || evidence.index_remap.is_some()
        || evidence.selector_proof.is_some()
        || evidence.assumptions.is_empty()
    {
        return None;
    }
    let Op::Load { addr, .. } = function.value(*target).op else {
        return None;
    };
    let Op::Bin(BinaryOp::Add, a, b) = function.value(addr).op else {
        return None;
    };
    let is_cs = |id| {
        let Op::Bin(BinaryOp::ShiftLeft, ext, shift) = function.value(id).op else {
            return false;
        };
        let Op::Ext { v, signed: false } = function.value(ext).op else {
            return false;
        };
        let Op::LiveIn(var) = function.value(v).op else {
            return false;
        };
        word(v)
            && function.value(id).bits == 32
            && constant(shift, 4)
            && matches!(&function.vars[var as usize].variable,Variable::Register{root} if root=="CS")
    };
    let offset = if is_cs(a) {
        b
    } else if is_cs(b) {
        a
    } else {
        return None;
    };
    let Op::Ext { v, signed: false } = function.value(offset).op else {
        return None;
    };
    if !word(v) || function.value(addr).bits != 32 {
        return None;
    }
    let displacement = u128::from(table & 0xffff);
    let twice = match function.value(v).op {
        _ if displacement == 0 => v,
        Op::Bin(BinaryOp::Add, x, y) if constant(y, displacement) => x,
        Op::Bin(BinaryOp::Add, x, y) if constant(x, displacement) => y,
        _ => return None,
    };
    if !word(twice) {
        return None;
    }
    match function.value(twice).op {
        Op::Bin(BinaryOp::Add, x, y) if x == sel && y == sel => {}
        Op::Bin(BinaryOp::ShiftLeft | BinaryOp::X86ShiftLeft, x, n)
            if x == sel && constant(n, 1) => {}
        Op::Bin(BinaryOp::Multiply, x, n) if x == sel && constant(n, 2) => {}
        _ => return None,
    }
    let bytes = table_bytes(evidence)?;
    let mut image = Vec::new();
    let mut cases = Vec::new();
    for (index, row) in evidence.entries.iter().enumerate() {
        let at = table + 2 * index as u64;
        if row.entry_address != at || row.index as usize != index || row.bytes.len() != 4 {
            return None;
        }
        let pair = [*bytes.get(&at)?, *bytes.get(&(at + 1))?];
        let dest = base | u64::from(u16::from_le_bytes(pair));
        if row.target_address != dest {
            return None;
        }
        let next = targets
            .iter()
            .copied()
            .find(|&b| function.blocks[b as usize].start == dest)?;
        cases.push((index as u64, next));
        image.extend([(at, pair[0]), (at + 1, pair[1])]);
    }
    Some(Switch {
        sel,
        guard,
        cases,
        image,
        assumed: true,
        read_at_jump: false,
        residual: None,
        fixed: None,
    })
}

/// The switch of an x86 dispatch whose selector the code masks to its
/// low bits instead of guarding it (`jump_table::DispatchForms::masked`,
/// issue #16): `x & (2^k - 1)` takes each of `0 ..= 2^k - 1` and no other
/// value, whatever `x` is, and the table has a row for each, so the case
/// labels are those values and the switch needs no default.
///
/// The selector is the AND of the dispatch's target expression whose
/// constant is that mask; the evidence of such a table has no default and
/// exactly `2^k` rows. Every value is then checked as for a guarded table:
/// the target expression, evaluated with the selector set to it and loads
/// served from the table's bytes, is the destination of its row. Only the
/// masked readers (`general::infer_masked` and `unguarded::infer`
/// in `jump_table`, and `i386_jump_table`) make x86 evidence without a
/// default or a selector proof, and only in their own profiles, so no earlier
/// graph changes its text.
fn recover_masked(
    function: &Function,
    dispatch: BlockId,
    evidence: &JumpTableEvidence,
) -> Option<Switch> {
    if !evidence.encoding.starts_with("x86_")
        || evidence.index_remap.is_some()
        || evidence.selector_proof.is_some()
    {
        return None;
    }
    let count = evidence.entries.len() as u64;
    if count < 2 || !count.is_power_of_two() || count > MAX_CASES {
        return None;
    }
    let block = function.blocks.get(dispatch as usize)?;
    let Terminator::IndirectJump {
        target, targets, ..
    } = &block.term
    else {
        return None;
    };
    let sel = masked_selector(function, *target, count - 1)?;
    replay_unguarded(
        function,
        dispatch,
        evidence,
        sel,
        *target,
        targets,
        0..count,
    )
}

/// The jump target is fully determined by a constant address into a
/// verified table. Re-evaluate the entire target, substituting only that
/// same numeric address. Require exactly the selected four bytes, no
/// dynamic operands and no extra assumption about a preserved base.
fn fixed_entry(
    function: &Function,
    dispatch: BlockId,
    evidence: &JumpTableEvidence,
    slot: ValueId,
    target: ValueId,
    targets: &[BlockId],
) -> Option<Switch> {
    if evidence.assumptions.as_slice() != [crate::jump_table::PE_PREFIX_OPEN] {
        return None;
    }
    let value = function.values.get(slot as usize)?;
    let Op::Const(c) = value.op else { return None };
    if value.bits != 64 {
        return None;
    }
    let address = u64::try_from(c.get()).ok()?;
    let offset = address.checked_sub(evidence.table_address)?;
    if !offset.is_multiple_of(4) {
        return None;
    }
    let index = usize::try_from(offset / 4).ok()?;
    let row = evidence.entries.get(index)?;
    if row.entry_address != address {
        return None;
    }
    let bytes = table_bytes(evidence)?;
    let mut check = Evaluate {
        function,
        sel: slot,
        reload: None,
        reloaded: None,
        forward: false,
        value: c.get(),
        table: &bytes,
        read: BTreeMap::new(),
        nodes: 0,
        memo: Default::default(),
        selects: false,
        unbiased: None,
    };
    if check.eval(target)? != u128::from(row.target_address)
        || check.read.len() != 4
        || !check
            .read
            .keys()
            .copied()
            .eq(address..address.checked_add(4)?)
    {
        return None;
    }
    let mut possible = targets.iter().copied().filter(|&id| {
        function
            .blocks
            .get(id as usize)
            .is_some_and(|block| block.start == row.target_address)
    });
    let dest = possible.next()?;
    if possible.next().is_some() {
        return None;
    }
    let current = function.blocks.get(dispatch as usize)?;
    let last = current
        .first_insn
        .checked_add(current.insn_count.checked_sub(1)?)?;
    let instruction = function.insns.get(last as usize)?.address;
    Some(Switch {
        sel: slot,
        guard: dispatch,
        cases: vec![(index as u64, dest)],
        image: check.read.into_iter().collect(),
        assumed: false,
        read_at_jump: false,
        residual: None,
        fixed: Some(FixedTableJump {
            instruction,
            table: evidence.table_address,
            index: u32::try_from(index).ok()?,
            slot: address,
            target: row.target_address,
        }),
    })
}

/// A candidate table prefix carries no upper bound. Locate the exact
/// 64-bit index used by the dword load. Substituting each physical index
/// must reproduce the corresponding destination using the cited bytes
/// alone. The target expression remains live for every other index.
fn recover_prefix(
    function: &Function,
    dispatch: BlockId,
    evidence: &JumpTableEvidence,
    current: bool,
) -> Option<Switch> {
    if evidence.assumptions.is_empty()
        || evidence.default_address.is_some()
        || evidence.selector_proof.is_some()
        || evidence.index_remap.is_some()
        || evidence.target_base.is_some()
        || !(3..=crate::jump_table::MAX_PE_PREFIX).contains(&evidence.entries.len())
        || evidence.entries.iter().enumerate().any(|(i, row)| {
            row.index as usize != i
                || row.bytes.len() != 8
                || evidence.table_address.checked_add(4 * i as u64) != Some(row.entry_address)
        })
    {
        return None;
    }
    let Terminator::IndirectJump {
        target, targets, ..
    } = &function.blocks.get(dispatch as usize)?.term
    else {
        return None;
    };
    let constant = |id: ValueId, expected: u64| {
        function
            .values
            .get(id as usize)
            .is_some_and(|v| matches!(v.op, Op::Const(c) if c.get()==u128::from(expected)))
    };
    let mut pending = vec![*target];
    let mut visited = Vec::new();
    while let Some(id) = pending.pop() {
        if visited.contains(&id) {
            continue;
        }
        if visited.len() >= MAX_EXPRESSION_NODES {
            return None;
        }
        visited.push(id);
        let value = function.values.get(id as usize)?;
        match value.op {
            Op::Bin(_, a, b) => pending.extend([a, b]),
            Op::Ext { v, .. } | Op::Extract { v, .. } | Op::Not(v) | Op::Neg(v) => pending.push(v),
            Op::Load { addr, .. } if value.bits == 32 => {
                if current && matches!(function.values.get(addr as usize)?.op, Op::Const(_)) {
                    return fixed_entry(function, dispatch, evidence, addr, *target, targets);
                }
                let Op::Bin(BinaryOp::Add, a, b) = function.values.get(addr as usize)?.op else {
                    continue;
                };
                let scaled = if constant(a, evidence.table_address) {
                    b
                } else if constant(b, evidence.table_address) {
                    a
                } else {
                    continue;
                };
                let sel = match function.values.get(scaled as usize)?.op {
                    Op::Bin(BinaryOp::Multiply, x, n) if constant(n, 4) => x,
                    Op::Bin(BinaryOp::Multiply, n, x) if constant(n, 4) => x,
                    Op::Bin(BinaryOp::ShiftLeft, x, n) if constant(n, 2) => x,
                    _ => continue,
                };
                let index = function.values.get(sel as usize)?;
                if index.bits != 64 || matches!(index.op, Op::Const(_) | Op::Unknown { .. }) {
                    return None;
                }
                let mut switch = replay_unguarded(
                    function,
                    dispatch,
                    evidence,
                    sel,
                    *target,
                    targets,
                    0..evidence.entries.len() as u64,
                )?;
                if switch.image.len() != evidence.entries.len() * 4
                    || targets
                        .iter()
                        .any(|id| !switch.cases.iter().any(|(_, dest)| dest == id))
                {
                    return None;
                }
                switch.residual = Some(*target);
                return Some(switch);
            }
            _ => {}
        }
    }
    None
}

/// In either form there is no guard block. Evaluate the target separately
/// for every justifiable value, using only the cited table bytes.
fn replay_unguarded(
    function: &Function,
    dispatch: BlockId,
    evidence: &JumpTableEvidence,
    sel: ValueId,
    target: ValueId,
    targets: &[BlockId],
    values: impl Iterator<Item = u64>,
) -> Option<Switch> {
    let destination: HashMap<u64, u64> = evidence
        .entries
        .iter()
        .map(|entry| (u64::from(entry.index), entry.target_address))
        .collect();
    let table = table_bytes(evidence)?;
    let mut read = BTreeMap::new();
    let mut cases = Vec::with_capacity(evidence.entries.len());
    for value in values {
        let expected = *destination.get(&value)?;
        let mut evaluate = Evaluate {
            function,
            sel,
            reload: None,
            reloaded: None,
            forward: false,
            value: u128::from(value),
            table: &table,
            read: std::mem::take(&mut read),
            nodes: 0,
            memo: Default::default(),
            selects: false,
            unbiased: None,
        };
        let address = evaluate.eval(target)?;
        read = evaluate.read;
        if address != u128::from(expected) {
            return None;
        }
        let next = targets.iter().copied().find(|&next| {
            function
                .blocks
                .get(next as usize)
                .is_some_and(|b| b.start == expected)
        })?;
        cases.push((value, next));
    }
    Some(Switch {
        sel,
        // No guard: the dispatch block stands in, which no guard's arm is.
        guard: dispatch,
        cases,
        image: read.into_iter().collect(),
        assumed: !evidence.assumptions.is_empty(),
        read_at_jump: false,
        residual: None,
        fixed: None,
    })
}

/// Collect a selector's constant alternatives independently from the
/// machine proof. No assumptions about which comparison is true. The
/// depth and total work share a small budget even for cyclic input.
fn selected_values(function: &Function, id: ValueId, left: &mut usize, intel: bool) -> Option<u64> {
    *left = left.checked_sub(1)?;
    let value = function.values.get(id as usize)?;
    if !(1..=64).contains(&value.bits) {
        return None;
    }
    let mut choices = |v| selected_values(function, v, left, intel);
    let bits = match value.op {
        Op::Const(c) => 1u64.checked_shl(u32::try_from(c.get()).ok()?)?,
        Op::Select { t, f, .. } => choices(t)? | choices(f)?,
        Op::Ext { v, signed: false } | Op::Extract { v, lo: 0 } => choices(v)?,
        Op::Cmp { .. } => 3,
        Op::Cond { .. } if intel => 3,
        Op::Phi { ref inputs, .. } if intel && !inputs.is_empty() => {
            let mut union = 0;
            for &(_, value) in inputs {
                union |= choices(value)?;
            }
            union
        }
        Op::Insert { lo: 0, into, v } if intel && function.values.get(v as usize)?.bits >= 8 => {
            // Each input set contains only values below 64. Replacing
            // the low byte therefore overwrites every nonzero bit.
            choices(into)?;
            choices(v)?
        }
        Op::Bin(BinaryOp::Add, a, b) if intel => {
            let left = choices(a)?;
            if a == b {
                // Two uses of the same SSA value always agree. A
                // Cartesian product would add spurious alternatives.
                let mut input = left;
                let mut doubled = 0;
                while input != 0 {
                    doubled |= 1u64.checked_shl(input.trailing_zeros() * 2)?;
                    input &= input - 1;
                }
                doubled
            } else {
                let right = choices(b)?;
                let (input, offset) = if left.is_power_of_two() {
                    (right, left.trailing_zeros())
                } else if right.is_power_of_two() {
                    (left, right.trailing_zeros())
                } else {
                    return None;
                };
                if input.leading_zeros() < offset {
                    return None;
                }
                input << offset
            }
        }
        Op::Bin(BinaryOp::Add, a, b) => {
            let a = choices(a)?;
            let b = choices(b)?;
            let base = match (a, b) {
                (2, v) | (v, 2) => v,
                _ => return None,
            };
            if base >> 63 != 0 {
                return None;
            }
            base << 1
        }
        _ => return None,
    };
    let high = 63 - bits.leading_zeros();
    (u128::from(high) <= mask(value.bits)).then_some(bits)
}

fn selected_selector(
    function: &Function,
    target: ValueId,
    expected: u64,
    intel: bool,
) -> Option<ValueId> {
    let mut pending = vec![target];
    let mut seen = Vec::new();
    let mut found = None;
    while let Some(id) = pending.pop() {
        if seen.contains(&id) {
            continue;
        }
        if seen.len() == MAX_EXPRESSION_NODES {
            return None;
        }
        seen.push(id);
        match function.values.get(id as usize)?.op {
            // CSINC with two zero operands (CSET) can already have
            // simplified to a comparison with the values zero and one.
            Op::Select { .. } | Op::Cmp { .. } | Op::Phi { .. } | Op::Cond { .. } => {
                let mut left = MAX_EXPRESSION_NODES;
                if selected_values(function, id, &mut left, intel) == Some(expected)
                    && found.replace(id).is_some()
                {
                    return None;
                }
            }
            Op::Bin(_, a, b) => pending.extend([a, b]),
            Op::Ext { v, .. } | Op::Extract { v, .. } => pending.push(v),
            Op::Load { addr, .. } => pending.push(addr),
            _ => {}
        }
    }
    found
}

fn recover_selected(
    function: &Function,
    dispatch: BlockId,
    evidence: &JumpTableEvidence,
) -> Option<Switch> {
    let Some(SelectorProof::ConditionalSelection {
        values,
        definition_addresses,
    }) = &evidence.selector_proof
    else {
        return None;
    };
    if evidence.default_address.is_some()
        || evidence.index_remap.is_some()
        || !(2..=64).contains(&values.len())
        || values.len() != evidence.entries.len()
        || !values.windows(2).all(|v| v[0] < v[1])
        || *values.last()? >= 64
        || definition_addresses.last() != Some(&evidence.guard_address)
        || definition_addresses.len() > 64
        || !evidence.reentry_guards.is_empty()
        || evidence.alternate_guard_address.is_some()
    {
        return None;
    }
    let intel = evidence.encoding == "x86_64_rip_relative_i32";
    let width: u64 = match evidence.encoding.as_str() {
        "x86_64_rip_relative_i32" if evidence.target_base.is_none() => 4,
        _ if evidence.target_base.is_none_or(|base| base % 4 != 0) => return None,
        "aarch64_pc_relative_u8_scaled4" => 1,
        "aarch64_pc_relative_u16_scaled4" => 2,
        "aarch64_pc_relative_i32" => 4,
        _ => return None,
    };
    let mut expected = 0u64;
    for (entry, &index) in evidence.entries.iter().zip(values) {
        let offset = width * u64::from(index);
        if entry.index != index
            || entry.bytes.len() != width as usize * 2
            || entry.file_offset != evidence.table_file_offset.checked_add(offset)?
            || entry.entry_address != evidence.table_address.checked_add(offset)?
        {
            return None;
        }
        expected |= 1u64 << index;
    }
    let Terminator::IndirectJump {
        target, targets, ..
    } = &function.blocks.get(dispatch as usize)?.term
    else {
        return None;
    };
    let sel = selected_selector(function, *target, expected, intel)?;
    replay_unguarded(
        function,
        dispatch,
        evidence,
        sel,
        *target,
        targets,
        values.iter().copied().map(u64::from),
    )
}

/// The one value of the expression at `target` that is `x & low` for a
/// value `x` that is no constant, within `MAX_EXPRESSION_NODES` operations.
/// `None` when there is none, or more than one.
fn masked_selector(function: &Function, target: ValueId, low: u64) -> Option<ValueId> {
    let mut pending = vec![target];
    let mut seen = Vec::new();
    let mut found = None;
    while let Some(id) = pending.pop() {
        if seen.contains(&id) {
            continue;
        }
        if seen.len() == MAX_EXPRESSION_NODES {
            return None;
        }
        seen.push(id);
        let value = function.values.get(id as usize)?;
        let constant = |operand: ValueId| match function.values.get(operand as usize)?.op {
            Op::Const(constant) => Some(constant.get()),
            _ => None,
        };
        match &value.op {
            Op::Bin(BinaryOp::And, a, b) => {
                let masked = match (constant(*a), constant(*b)) {
                    (None, Some(c)) | (Some(c), None) => c & mask(value.bits) == u128::from(low),
                    _ => false,
                };
                if masked {
                    if found.is_some_and(|known| known != id) {
                        return None;
                    }
                    found = Some(id);
                } else {
                    pending.extend([*a, *b]);
                }
            }
            Op::Bin(_, a, b) => pending.extend([*a, *b]),
            Op::Not(a) | Op::Neg(a) => pending.push(*a),
            Op::Ext { v, .. } | Op::Extract { v, .. } => pending.push(*v),
            Op::Load { addr, .. } => pending.push(*addr),
            _ => {}
        }
    }
    found
}

/// The switches of a function from the jump tables of its graph.
pub fn recover(function: &Function, jump_tables: &[(u64, JumpTableEvidence)]) -> Switches {
    recover_with(function, jump_tables, false, false)
}

/// [`recover`], with `reloads` (the unoptimized-switches layer) also
/// accepting a dispatch that loads the guard's selector again, and
/// `clamps` (the guarded clamp layer) one that clamps its row after the
/// guard.
pub fn recover_with(
    function: &Function,
    jump_tables: &[(u64, JumpTableEvidence)],
    reloads: bool,
    clamps: bool,
) -> Switches {
    recover_for_output(function, jump_tables, reloads, clamps, true)
}

pub(super) fn recover_for_output(
    function: &Function,
    jump_tables: &[(u64, JumpTableEvidence)],
    reloads: bool,
    clamps: bool,
    current: bool,
) -> Switches {
    let mut switches = Default::default();
    if jump_tables.is_empty() {
        return switches;
    }
    for (index, block) in function.blocks.iter().enumerate() {
        if !matches!(&block.term, Terminator::IndirectJump { targets, .. } if !targets.is_empty())
            || block.insn_count == 0
        {
            continue;
        }
        let last = block.first_insn + block.insn_count - 1;
        let Some(address) = function.insns.get(last as usize).map(|insn| insn.address) else {
            continue;
        };
        let Some((_, evidence)) = jump_tables.iter().find(|(jump, _)| *jump == address) else {
            continue;
        };
        if let Some(switch) = recover_one(
            function,
            index as BlockId,
            evidence,
            reloads,
            clamps,
            current,
        ) {
            switches.insert(index as BlockId, switch);
        }
    }
    switches
}

#[cfg(test)]
#[path = "switch_tests.rs"]
pub(crate) mod tests;
