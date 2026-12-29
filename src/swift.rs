// Modified by apizero for ZDA. See NOTICE.
//! Swift reflection and runtime metadata of a Mach-O image, read as
//! observed data.
//!
//! Layouts are the Swift ABI's (`docs/ABI/TypeMetadata.rst`,
//! `include/swift/ABI/Metadata.h`, `include/swift/RemoteInspection/Records.h`):
//! context descriptors listed by `__swift5_types`, field descriptors in
//! `__swift5_fieldmd`, associated-type, builtin-type, capture,
//! multi-payload-enum and accessible-function records, protocol and
//! protocol-conformance descriptors, the entry point, and class vtables and
//! override tables. Every reference is a 32-bit self-relative offset; an
//! indirect one (low bit set) points to a pointer slot read through the
//! image's [`PointerSource`].
//!
//! Records are walked with count and size limits, every read is inside a
//! copied section, and parent chains are depth-bounded. A record that does
//! not read whole keeps its fields and a `partial` / `failed` state.
//! Mangled type names are demangled with [`crate::demangle_swift`]; a name
//! the demangler does not cover is kept raw with an explicit state.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::demangle_swift::{self, Demangled};
use crate::macho_meta::{MachoMeta, MetaStatus, PointerSource, PtrRead};

/// Records read from one section.
pub const MAX_RECORDS: usize = 262_144;
/// Fields, cases, requirements or vtable entries of one record.
pub const MAX_MEMBERS: u32 = 65_536;
/// Per-image ceilings for repeated descriptors and expanded strings.
pub const MAX_TOTAL_MEMBERS: usize = 1 << 20;
pub const MAX_NAME_BYTES: usize = 64 << 20;

#[derive(Debug, Clone, Copy)]
pub struct ParseLimits {
    /// Total materialized fields, methods, overrides, associated types and captures.
    pub total_members: usize,
    /// Work budget for name bytes, including nested symbolic resolutions.
    pub name_bytes: usize,
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            total_members: MAX_TOTAL_MEMBERS,
            name_bytes: MAX_NAME_BYTES,
        }
    }
}
/// Parent links followed for one qualified name.
pub const MAX_PARENT_DEPTH: usize = 32;
/// Problems kept per record.
const MAX_PROBLEMS: usize = 8;
/// Symbolic references resolved inside one another for one mangled name: a
/// name refers to a context, an extension context names its extended type by
/// another mangled name, and so on. Compiler output nests once (a type
/// extended in another module); a descriptor that names itself would
/// otherwise recurse until the stack ends, because every resolution starts
/// a fresh parent walk.
pub const MAX_SYMBOLIC_NESTING: usize = 8;
/// Symbolic references resolved for one top-level mangled name, nested ones
/// included. A 4,096-byte name holds at most 819 references, so this never
/// cuts a name whose references do not themselves fan out.
pub const MAX_SYMBOLIC_STEPS: u32 = 1_024;

/// Context descriptor kinds (`ContextDescriptorKind`).
pub fn kind_name(kind: u8) -> &'static str {
    match kind {
        0 => "module",
        1 => "extension",
        2 => "anonymous",
        3 => "protocol",
        4 => "opaque_type",
        16 => "class",
        17 => "struct",
        18 => "enum",
        _ => "unknown",
    }
}

/// A mangled type name with its demangling.
#[derive(Debug, Clone, Serialize)]
pub struct TypeName {
    /// The mangled bytes, symbolic references shown as `\x01{target}`.
    pub mangled: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub demangled: Option<String>,
    /// `swift`, `swift_partial` or `none`.
    pub state: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct SwiftField {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_name: Option<TypeName>,
    pub is_var: bool,
    pub indirect_case: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SwiftMethod {
    /// `MethodDescriptorFlags` kind: method, init, getter, setter, modify,
    /// read.
    pub kind: &'static str,
    pub instance: bool,
    pub dynamic: bool,
    pub is_async: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub implementation: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SwiftOverride {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub implementation: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SwiftType {
    pub address: u64,
    pub kind: &'static str,
    pub name: Option<String>,
    /// Module-qualified name built from the parent chain.
    pub qualified_name: Option<String>,
    pub flags: u32,
    pub generic: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_function: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub superclass: Option<TypeName>,
    pub fields: Vec<SwiftField>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_descriptor: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub vtable: Vec<SwiftMethod>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub overrides: Vec<SwiftOverride>,
    pub status: MetaStatus,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SwiftProtocol {
    pub address: u64,
    pub name: Option<String>,
    pub qualified_name: Option<String>,
    pub requirements: u32,
    pub requirements_in_signature: u32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub associated_types: Vec<String>,
    pub status: MetaStatus,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SwiftConformance {
    pub address: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// `TypeReferenceKind`.
    pub type_reference: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conforming_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub witness_table: Option<u64>,
    pub flags: u32,
    pub retroactive: bool,
    pub conditional_requirements: u32,
    pub status: MetaStatus,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AssociatedTypes {
    pub address: u64,
    pub conforming_type: Option<TypeName>,
    pub protocol: Option<TypeName>,
    pub types: Vec<(String, Option<TypeName>)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BuiltinType {
    pub address: u64,
    pub type_name: Option<TypeName>,
    pub size: u32,
    pub alignment: u32,
    pub stride: u32,
    pub extra_inhabitants: u32,
    pub bitwise_takable: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CaptureDescriptor {
    pub address: u64,
    pub captures: Vec<Option<TypeName>>,
    pub metadata_sources: u32,
    pub bindings: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccessibleFunction {
    pub address: u64,
    pub name: Option<String>,
    pub function_type: Option<TypeName>,
    pub function: Option<u64>,
    pub flags: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct MultiPayloadEnum {
    pub address: u64,
    pub type_name: Option<TypeName>,
    pub size_words: u32,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SwiftMetadata {
    pub status: Option<MetaStatus>,
    pub types: Vec<SwiftType>,
    pub protocols: Vec<SwiftProtocol>,
    pub conformances: Vec<SwiftConformance>,
    pub associated_types: Vec<AssociatedTypes>,
    pub builtin_types: Vec<BuiltinType>,
    pub captures: Vec<CaptureDescriptor>,
    pub accessible_functions: Vec<AccessibleFunction>,
    pub multi_payload_enums: Vec<MultiPayloadEnum>,
    /// Field descriptors not reached from a listed type.
    pub other_field_descriptors: u64,
    pub typeref_names: u64,
    pub reflection_strings: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_point: Option<u64>,
    pub sections: BTreeMap<String, u64>,
    pub warnings: Vec<String>,
}

struct Parser<'a> {
    meta: &'a MachoMeta,
    pointers: &'a dyn PointerSource,
    warnings: BTreeSet<String>,
    /// Field descriptors already reached from a type.
    fields_seen: BTreeSet<u64>,
    members_left: usize,
    name_bytes_left: Cell<usize>,
    names_cut: Cell<bool>,
    /// Symbolic resolutions currently open (see [`MAX_SYMBOLIC_NESTING`]).
    nesting: Cell<usize>,
    /// Symbolic resolutions made for the current top-level name.
    steps: Cell<u32>,
    /// Symbolic references refused by either limit.
    symbolic_cut: Cell<u64>,
}

struct Problems {
    list: Vec<String>,
    status: MetaStatus,
}

impl Problems {
    fn new() -> Self {
        Self {
            list: Vec::new(),
            status: MetaStatus::Complete,
        }
    }

    fn add(&mut self, problem: impl Into<String>) {
        self.status = self.status.worst(MetaStatus::Partial);
        if self.list.len() < MAX_PROBLEMS {
            self.list.push(problem.into());
        }
    }
}

impl<'a> Parser<'a> {
    fn members(&mut self, count: u64, record: Option<&mut Problems>) -> u64 {
        let keep = count.min(self.members_left as u64);
        self.members_left -= keep as usize;
        if keep < count {
            let note = "Swift total member limit reached";
            self.warnings.insert(note.into());
            if let Some(problems) = record {
                problems.add(note);
            }
        }
        keep
    }

    fn keep_name(&self, bytes: usize) -> Option<()> {
        if self.names_cut.get() {
            return None;
        }
        let Some(left) = self.name_bytes_left.get().checked_sub(bytes.max(1)) else {
            self.names_cut.set(true);
            return None;
        };
        self.name_bytes_left.set(left);
        Some(())
    }

    /// Target of a relative pointer that may be indirect (low bit set):
    /// the address, or the name of the import an indirect slot is bound to.
    fn indirectable(&self, field: u64) -> Option<Result<u64, String>> {
        let offset = self.meta.i32(field)?;
        if offset == 0 {
            return None;
        }
        let target = field.checked_add_signed(i64::from(offset & !1))?;
        if offset & 1 == 0 {
            return Some(Ok(target));
        }
        match self.pointers.read_ptr(target) {
            PtrRead::Target { address, .. } => Some(Ok(address)),
            PtrRead::Bind {
                symbol: Some(symbol),
                ..
            } if !symbol.is_empty() => {
                self.keep_name(symbol.len())?;
                Some(Err(symbol))
            }
            _ => None,
        }
    }

    /// A mangled type name at `address`, with symbolic references resolved
    /// to context descriptor names.
    fn type_name(&self, address: u64) -> Option<TypeName> {
        if self.names_cut.get() {
            return None;
        }
        let section = self.meta.section_at(address)?;
        let data = section.data.as_ref()?;
        let start = usize::try_from(address - section.address).ok()?;
        let tail = data.get(start..)?;
        let length = demangle_swift::mangled_name_length(&tail[..tail.len().min(4096)])?;
        self.keep_name(length)?;
        let bytes = &tail[..length];
        if self.nesting.get() == 0 {
            self.steps.set(0);
        }
        let resolver = |kind: u8, target: u64| self.resolve_symbolic(kind, target);
        let demangled = demangle_swift::demangle_type(bytes, address, Some(&resolver));
        let mut mangled = String::new();
        let mut at = 0;
        while at < bytes.len() {
            match bytes[at] {
                0x01..=0x17 if at + 5 <= bytes.len() => {
                    let offset = i32::from_le_bytes(bytes[at + 1..at + 5].try_into().ok()?);
                    let target = address
                        .checked_add(at as u64 + 1)?
                        .checked_add_signed(i64::from(offset))?;
                    mangled.push_str(&format!("\\x{:02x}{{{target:#x}}}", bytes[at]));
                    at += 5;
                }
                0x18..=0x1f => {
                    mangled.push_str(&format!("\\x{:02x}{{..}}", bytes[at]));
                    at += 9;
                }
                byte => {
                    mangled.push(byte as char);
                    at += 1;
                }
            }
        }
        self.keep_name(
            mangled.len().saturating_sub(length) + demangled.text().map_or(0, str::len),
        )?;
        Some(TypeName {
            mangled,
            state: demangled.state(),
            demangled: demangled.text().map(str::to_owned),
        })
    }

    /// The name a symbolic reference of `kind` to `target` stands for.
    ///
    /// Resolving one can read another mangled name (an extension's extended
    /// type), whose references come back here; the nesting and step limits
    /// are carried across that re-entry. A refused reference leaves the
    /// outer name partially demangled and is counted in `symbolic_cut`.
    fn resolve_symbolic(&self, kind: u8, target: u64) -> Option<String> {
        let nesting = self.nesting.get();
        let steps = self.steps.get();
        if nesting >= MAX_SYMBOLIC_NESTING || steps >= MAX_SYMBOLIC_STEPS {
            self.symbolic_cut.set(self.symbolic_cut.get() + 1);
            return None;
        }
        self.nesting.set(nesting + 1);
        self.steps.set(steps + 1);
        let name = match kind {
            0x01 => self.context_name(target, 0),
            0x02 => match self.pointers.read_ptr(target) {
                PtrRead::Target { address, .. } => self.context_name(address, 0),
                PtrRead::Bind { symbol, .. } => {
                    symbol.map(|symbol| match demangle_swift::demangle(&symbol) {
                        Demangled::Full(text) => text
                            .strip_prefix("nominal type descriptor for ")
                            .unwrap_or(&text)
                            .to_owned(),
                        _ => symbol,
                    })
                }
                _ => None,
            },
            _ => None,
        };
        self.nesting.set(nesting);
        let name = name?;
        self.keep_name(name.len())?;
        Some(name)
    }

    fn relative_type_name(&self, field: u64) -> Option<TypeName> {
        let target = self.meta.relative_nonnull(field)??;
        self.type_name(target)
    }

    fn relative_string(&self, field: u64) -> Option<String> {
        if self.names_cut.get() {
            return None;
        }
        let target = self.meta.relative_nonnull(field)??;
        let text = self.meta.c_string(target)?;
        self.keep_name(text.len())?;
        Some(text.to_owned())
    }

    /// The qualified name of the context descriptor at `address`, from its
    /// parent chain (modules, types, extensions of their extended type).
    fn context_name(&self, address: u64, depth: usize) -> Option<String> {
        if depth > MAX_PARENT_DEPTH || self.names_cut.get() {
            return None;
        }
        address.checked_add(12)?;
        let flags = self.meta.u32(address)?;
        let kind = (flags & 0x1f) as u8;
        let parent = match self.indirectable(address + 4) {
            Some(Ok(parent)) => self.context_name(parent, depth + 1),
            Some(Err(symbol)) => Some(symbol),
            None => None,
        };
        let own = match kind {
            0 | 3 | 16..=18 => self.relative_string(address + 8),
            1 => {
                // An extension names its extended type by a mangled name.
                return self
                    .relative_type_name(address + 8)
                    .and_then(|name| name.demangled)
                    .or(parent);
            }
            2 => return parent,
            _ => None,
        }?;
        Some(match parent {
            Some(parent) if kind != 0 => {
                self.keep_name(parent.len().checked_add(1 + own.len())?)?;
                format!("{parent}.{own}")
            }
            _ => own,
        })
    }

    fn field_descriptor(&mut self, address: u64, problems: &mut Problems) -> Vec<SwiftField> {
        let mut out = Vec::new();
        if address.checked_add(16).is_none() {
            problems.add("field descriptor address overflows");
            return out;
        }
        let (Some(kind), Some(size), Some(count)) = (
            self.meta.u16(address + 8),
            self.meta.u16(address + 10),
            self.meta.u32(address + 12),
        ) else {
            problems.add(format!(
                "field descriptor {address:#x} is outside the copied sections"
            ));
            return out;
        };
        let _ = kind;
        if size < 12 || count > MAX_MEMBERS {
            problems.add(format!(
                "field descriptor {address:#x} has record size {size} and {count} fields"
            ));
            return out;
        }
        if self
            .meta
            .bytes(address + 16, usize::from(size) * count as usize)
            .is_none()
        {
            problems.add(format!(
                "field records of {address:#x} run past their section"
            ));
            return out;
        }
        for index in 0..self.members(u64::from(count), Some(problems)) {
            let record = address + 16 + index * u64::from(size);
            let flags = self.meta.u32(record).unwrap_or(0);
            let name = self.relative_string(record + 8);
            let type_name = self.relative_type_name(record + 4);
            let Some(name) = name else {
                problems.add(format!("field {index} of {address:#x} has no name"));
                continue;
            };
            out.push(SwiftField {
                name,
                type_name,
                indirect_case: flags & 1 != 0,
                is_var: flags & 2 != 0,
            });
        }
        out
    }

    fn type_descriptor(&mut self, address: u64) -> SwiftType {
        let mut problems = Problems::new();
        let flags = self.meta.u32(address).unwrap_or(0);
        let kind = (flags & 0x1f) as u8;
        let generic = flags & 0x80 != 0;
        let mut ty = SwiftType {
            address,
            kind: kind_name(kind),
            name: None,
            qualified_name: None,
            flags,
            generic,
            access_function: None,
            superclass: None,
            fields: Vec::new(),
            field_descriptor: None,
            vtable: Vec::new(),
            overrides: Vec::new(),
            status: MetaStatus::Complete,
            problems: Vec::new(),
        };
        if self.meta.bytes(address, 20).is_none() {
            problems.add(format!(
                "type descriptor {address:#x} is outside the copied sections"
            ));
            ty.status = MetaStatus::Failed;
            ty.problems = problems.list;
            return ty;
        }
        if !matches!(kind, 16..=18) {
            problems.add(format!(
                "__swift5_types lists a {} descriptor",
                kind_name(kind)
            ));
            ty.status = MetaStatus::Unsupported;
            ty.problems = problems.list;
            return ty;
        }
        ty.name = self.relative_string(address + 8);
        if ty.name.is_none() {
            problems.add("type descriptor has no name");
        }
        ty.qualified_name = self.context_name(address, 0);
        ty.access_function = self.meta.relative_nonnull(address + 12).flatten();
        ty.field_descriptor = self.meta.relative_nonnull(address + 16).flatten();
        if let Some(fields) = ty.field_descriptor {
            ty.fields = self.field_descriptor(fields, &mut problems);
            self.fields_seen.insert(fields);
        }
        if kind == 16 {
            self.class_members(address, flags, &mut ty, &mut problems);
        }
        ty.status = problems.status;
        ty.problems = problems.list;
        ty
    }

    /// Superclass, vtable and override table of a class descriptor.
    fn class_members(
        &mut self,
        address: u64,
        flags: u32,
        ty: &mut SwiftType,
        problems: &mut Problems,
    ) {
        if self.meta.bytes(address, 44).is_none() {
            problems.add("class descriptor is incomplete");
            return;
        }
        ty.superclass = self.relative_type_name(address + 20);
        let kind_flags = flags >> 16;
        // Fixed fields: superclass, negative/positive size, immediate
        // members, fields, field offset vector offset.
        let mut cursor = address + 44;
        if ty.generic {
            // TypeGenericContextDescriptorHeader: instantiation cache and
            // default pattern (8 bytes), then GenericContextDescriptorHeader.
            let header = cursor + 8;
            let (Some(params), Some(requirements), Some(generic_flags)) = (
                self.meta.u16(header),
                self.meta.u16(header + 2),
                self.meta.u16(header + 6),
            ) else {
                problems.add("generic header is outside the copied sections");
                return;
            };
            if generic_flags != 0 {
                problems.add("generic context with packs or values: vtable not read");
                return;
            }
            let bytes = 8 + ((u64::from(params) + 3) & !3) + u64::from(requirements) * 12;
            if self.meta.bytes(header, bytes as usize).is_none() {
                problems.add("generic arguments or requirements are outside the copied sections");
                return;
            }
            cursor = header + bytes;
        }
        if cursor.checked_add(24).is_none() {
            problems.add("class member address overflows");
            return;
        }
        if kind_flags & (1 << 13) != 0 {
            cursor += 4; // resilient superclass
        }
        match kind_flags & 3 {
            1 => cursor += 12, // singleton metadata initialization
            2 => cursor += 4,  // foreign metadata initialization
            0 => {}
            _ => {
                problems.add("unknown metadata initialization kind");
                return;
            }
        }
        if kind_flags & (1 << 15) != 0 {
            let (Some(_offset), Some(size)) = (self.meta.u32(cursor), self.meta.u32(cursor + 4))
            else {
                problems.add("vtable header is outside the copied sections");
                return;
            };
            if size > MAX_MEMBERS || self.meta.bytes(cursor + 8, size as usize * 8).is_none() {
                problems.add(format!("vtable of {size} entries is not readable"));
                return;
            }
            for index in 0..self.members(u64::from(size), Some(problems)) {
                let entry = cursor + 8 + index * 8;
                let method_flags = self.meta.u32(entry).unwrap_or(0);
                ty.vtable.push(SwiftMethod {
                    kind: match method_flags & 0xf {
                        0 => "method",
                        1 => "init",
                        2 => "getter",
                        3 => "setter",
                        4 => "modify",
                        5 => "read",
                        _ => "unknown",
                    },
                    instance: method_flags & 0x10 != 0,
                    dynamic: method_flags & 0x20 != 0,
                    is_async: method_flags & 0x40 != 0,
                    implementation: self.meta.relative_nonnull(entry + 4).flatten(),
                });
            }
            cursor += 8 + u64::from(size) * 8;
        }
        if kind_flags & (1 << 14) != 0 {
            let Some(count) = self.meta.u32(cursor) else {
                problems.add("override table is outside the copied sections");
                return;
            };
            if count > MAX_MEMBERS
                || cursor
                    .checked_add(4)
                    .and_then(|at| self.meta.bytes(at, count as usize * 12))
                    .is_none()
            {
                problems.add(format!("override table of {count} entries is not readable"));
                return;
            }
            for index in 0..self.members(u64::from(count), Some(problems)) {
                let entry = cursor + 4 + index * 12;
                let class = match self.indirectable(entry) {
                    Some(Ok(target)) => self.context_name(target, 0),
                    Some(Err(symbol)) => Some(symbol),
                    None => None,
                };
                let method = match self.indirectable(entry + 4) {
                    Some(Ok(target)) => Some(target),
                    _ => None,
                };
                ty.overrides.push(SwiftOverride {
                    class,
                    method,
                    implementation: self.meta.relative_nonnull(entry + 8).flatten(),
                });
            }
        }
    }

    fn protocol(&mut self, address: u64) -> SwiftProtocol {
        let mut problems = Problems::new();
        let flags = self.meta.u32(address).unwrap_or(0);
        let mut protocol = SwiftProtocol {
            address,
            name: None,
            qualified_name: None,
            requirements: 0,
            requirements_in_signature: 0,
            associated_types: Vec::new(),
            status: MetaStatus::Complete,
            problems: Vec::new(),
        };
        if self.meta.bytes(address, 24).is_none() || flags & 0x1f != 3 {
            problems.add(format!(
                "{address:#x} is not a readable protocol descriptor"
            ));
            protocol.status = MetaStatus::Failed;
            protocol.problems = problems.list;
            return protocol;
        }
        protocol.name = self.relative_string(address + 8);
        protocol.qualified_name = self.context_name(address, 0);
        protocol.requirements_in_signature = self.meta.u32(address + 12).unwrap_or(0);
        protocol.requirements = self.meta.u32(address + 16).unwrap_or(0);
        if let Some(names) = self.relative_string(address + 20) {
            let names = names.split(' ').filter(|n| !n.is_empty());
            let keep = self.members(names.clone().count() as u64, Some(&mut problems));
            protocol.associated_types = names.take(keep as usize).map(str::to_owned).collect();
        }
        if protocol.name.is_none() {
            problems.add("protocol descriptor has no name");
        }
        protocol.status = problems.status;
        protocol.problems = problems.list;
        protocol
    }

    fn conformance(&mut self, address: u64) -> SwiftConformance {
        let mut problems = Problems::new();
        let flags = self.meta.u32(address + 12).unwrap_or(0);
        let reference = (flags >> 3) & 7;
        let mut conformance = SwiftConformance {
            address,
            protocol: None,
            type_reference: match reference {
                0 => "direct_type_descriptor",
                1 => "indirect_type_descriptor",
                2 => "direct_objc_class_name",
                3 => "indirect_objc_class",
                _ => "unknown",
            },
            conforming_type: None,
            witness_table: None,
            flags,
            retroactive: flags & (1 << 6) != 0,
            conditional_requirements: (flags >> 8) & 0xff,
            status: MetaStatus::Complete,
            problems: Vec::new(),
        };
        if self.meta.bytes(address, 16).is_none() {
            problems.add(format!(
                "conformance {address:#x} is outside the copied sections"
            ));
            conformance.status = MetaStatus::Failed;
            conformance.problems = problems.list;
            return conformance;
        }
        conformance.protocol = match self.indirectable(address) {
            Some(Ok(target)) => self.context_name(target, 0),
            Some(Err(symbol)) => Some(
                demangle_swift::demangle(&symbol)
                    .text()
                    .map(|text| {
                        text.trim_start_matches("protocol descriptor for ")
                            .to_owned()
                    })
                    .unwrap_or(symbol),
            ),
            None => None,
        };
        let type_field = address + 4;
        conformance.conforming_type = match reference {
            0 => self
                .meta
                .relative_nonnull(type_field)
                .flatten()
                .and_then(|target| self.context_name(target, 0)),
            1 => self
                .meta
                .relative_nonnull(type_field)
                .flatten()
                .and_then(|slot| self.pointers.read_ptr(slot).target())
                .and_then(|target| self.context_name(target, 0)),
            2 => self.relative_string(type_field),
            3 => self
                .meta
                .relative_nonnull(type_field)
                .flatten()
                .and_then(|slot| match self.pointers.read_ptr(slot) {
                    PtrRead::Bind {
                        symbol: Some(symbol),
                        ..
                    } if !symbol.is_empty() => {
                        self.keep_name(symbol.len())?;
                        Some(symbol)
                    }
                    _ => None,
                }),
            _ => None,
        };
        conformance.witness_table = self.meta.relative_nonnull(address + 8).flatten();
        if conformance.protocol.is_none() {
            problems.add("protocol reference is not readable");
        }
        if conformance.conforming_type.is_none() {
            problems.add("conforming type reference is not readable");
        }
        conformance.status = problems.status;
        conformance.problems = problems.list;
        conformance
    }

    /// The three record families have different low-bit contracts.
    fn relative_list(&mut self, name: &str) -> Vec<u64> {
        let mut out = Vec::new();
        let mut visited = 0usize;
        for section in self.meta.sections_named(name) {
            if section.data.is_none() {
                self.warnings.insert(format!("{name} was not read"));
                continue;
            }
            if !section.size.is_multiple_of(4) {
                self.warnings
                    .insert(format!("{name} ends with an incomplete relative pointer"));
            }
            for index in 0..section.size / 4 {
                if visited >= MAX_RECORDS {
                    self.warnings.insert(format!("{name} record limit reached"));
                    return out;
                }
                visited += 1;
                let field = section.address + index * 4;
                let target = self.meta.i32(field).and_then(|raw| match name {
                    // TargetTypeMetadataRecord carries a TypeReferenceKind.
                    "__swift5_types" => {
                        let target = field.checked_add_signed(i64::from(raw & !3))?;
                        match raw & 3 {
                            0 => Some(target),
                            1 => self.pointers.read_ptr(target).target(),
                            _ => None,
                        }
                    }
                    // TargetProtocolRecord reserves the second low bit.
                    "__swift5_protos" if raw & 2 == 0 => self.indirectable(field)?.ok(),
                    // TargetProtocolConformanceRecord is a direct pointer.
                    // A misaligned target is not an indirect type reference.
                    "__swift5_proto" => field
                        .checked_add_signed(i64::from(raw))
                        .filter(|target| target.is_multiple_of(4)),
                    _ => None,
                });
                // Descriptors are read at fixed offsets from their start: an
                // address in the top 64 KiB cannot hold one and would wrap.
                match target.filter(|target| target.checked_add(0x1_0000).is_some()) {
                    Some(target) => out.push(target),
                    None if self.warnings.len() < 64 => {
                        self.warnings
                            .insert(format!("{name} entry {field:#x} is not resolvable"));
                    }
                    None => {}
                }
            }
        }
        out
    }

    /// Variable-size records packed in a section, walked by `size_of`.
    fn records(
        &mut self,
        name: &str,
        mut size_of: impl FnMut(&Self, u64) -> Option<u64>,
    ) -> Vec<u64> {
        let mut out = Vec::new();
        let sections: Vec<(u64, u64)> = self
            .meta
            .sections_named(name)
            .filter(|section| section.data.is_some())
            .map(|section| (section.address, section.size))
            .collect();
        for (start, size) in sections {
            let mut at = start;
            let Some(end) = start.checked_add(size) else {
                self.warnings
                    .insert(format!("{name} address range overflows"));
                continue;
            };
            while at < end {
                if out.len() >= MAX_RECORDS {
                    self.warnings.insert(format!("{name} record limit reached"));
                    return out;
                }
                match at.checked_add(16).and_then(|_| size_of(self, at)) {
                    Some(length) if length > 0 && length <= end - at => {
                        out.push(at);
                        at += length;
                    }
                    _ => {
                        self.warnings
                            .insert(format!("{name} record at {at:#x} is malformed"));
                        break;
                    }
                }
            }
        }
        out
    }
}

/// Read the Swift metadata of `meta` with `pointers`.
pub fn parse(meta: &MachoMeta, pointers: &dyn PointerSource) -> SwiftMetadata {
    parse_with_limits(meta, pointers, ParseLimits::default())
}

/// Parse with caller-supplied limits up to the per-image ceilings.
pub fn parse_with_limits(
    meta: &MachoMeta,
    pointers: &dyn PointerSource,
    limits: ParseLimits,
) -> SwiftMetadata {
    let mut out = SwiftMetadata::default();
    for section in &meta.sections {
        if section.name.starts_with("__swift5_") {
            let total = out.sections.entry(section.name.clone()).or_default();
            let sum = total.checked_add(section.size);
            if sum.is_none() && out.warnings.len() < 16 {
                out.warnings
                    .push(format!("{} section sizes overflow", section.name));
            }
            *total = sum.unwrap_or(u64::MAX);
            if section.data.is_none() && section.size > 0 && out.warnings.len() < 16 {
                out.warnings.push(format!("{} was not read", section.name));
            }
        }
    }
    if out.sections.is_empty() {
        return out;
    }
    let mut parser = Parser {
        meta,
        pointers,
        warnings: BTreeSet::new(),
        fields_seen: BTreeSet::new(),
        members_left: limits.total_members.min(MAX_TOTAL_MEMBERS),
        name_bytes_left: Cell::new(limits.name_bytes.min(MAX_NAME_BYTES)),
        names_cut: Cell::new(false),
        nesting: Cell::new(0),
        steps: Cell::new(0),
        symbolic_cut: Cell::new(0),
    };
    let mut status = MetaStatus::Complete;
    for address in parser.relative_list("__swift5_types") {
        let ty = parser.type_descriptor(address);
        status = status.worst(ty.status.min(MetaStatus::Partial));
        out.types.push(ty);
    }
    for address in parser.relative_list("__swift5_protos") {
        let protocol = parser.protocol(address);
        status = status.worst(protocol.status.min(MetaStatus::Partial));
        out.protocols.push(protocol);
    }
    for address in parser.relative_list("__swift5_proto") {
        let conformance = parser.conformance(address);
        status = status.worst(conformance.status.min(MetaStatus::Partial));
        out.conformances.push(conformance);
    }
    let fields = parser.records("__swift5_fieldmd", |p, at| {
        let size = u64::from(p.meta.u16(at + 10)?);
        let count = u64::from(p.meta.u32(at + 12)?);
        (count <= u64::from(MAX_MEMBERS)).then_some(16 + size * count)
    });
    out.other_field_descriptors = fields
        .iter()
        .filter(|address| !parser.fields_seen.contains(address))
        .count() as u64;
    for address in parser.records("__swift5_assocty", |p, at| {
        let count = u64::from(p.meta.u32(at + 8)?);
        let size = u64::from(p.meta.u32(at + 12)?);
        (count <= u64::from(MAX_MEMBERS) && size >= 8).then_some(16 + size * count)
    }) {
        let count = u64::from(meta.u32(address + 8).unwrap_or(0));
        let size = u64::from(meta.u32(address + 12).unwrap_or(8));
        let types = (0..parser.members(count, None))
            .map(|index| {
                let record = address + 16 + index * size;
                (
                    parser.relative_string(record).unwrap_or_default(),
                    parser.relative_type_name(record + 4),
                )
            })
            .collect();
        out.associated_types.push(AssociatedTypes {
            address,
            conforming_type: parser.relative_type_name(address),
            protocol: parser.relative_type_name(address + 4),
            types,
        });
    }
    for address in parser.records("__swift5_builtin", |_, _| Some(20)) {
        let flags = meta.u32(address + 8).unwrap_or(0);
        out.builtin_types.push(BuiltinType {
            address,
            type_name: parser.relative_type_name(address),
            size: meta.u32(address + 4).unwrap_or(0),
            alignment: flags & 0xffff,
            bitwise_takable: flags & (1 << 16) != 0,
            stride: meta.u32(address + 12).unwrap_or(0),
            extra_inhabitants: meta.u32(address + 16).unwrap_or(0),
        });
    }
    for address in parser.records("__swift5_capture", |p, at| {
        let captures = u64::from(p.meta.u32(at)?);
        let sources = u64::from(p.meta.u32(at + 4)?);
        (captures <= u64::from(MAX_MEMBERS) && sources <= u64::from(MAX_MEMBERS))
            .then_some(12 + captures * 4 + sources * 8)
    }) {
        let captures = u64::from(meta.u32(address).unwrap_or(0));
        out.captures.push(CaptureDescriptor {
            address,
            captures: (0..parser.members(captures, None))
                .map(|index| parser.relative_type_name(address + 12 + index * 4))
                .collect(),
            metadata_sources: meta.u32(address + 4).unwrap_or(0),
            bindings: meta.u32(address + 8).unwrap_or(0),
        });
    }
    for address in parser.records("__swift5_acfuncs", |_, _| Some(20)) {
        out.accessible_functions.push(AccessibleFunction {
            address,
            name: parser
                .meta
                .relative_nonnull(address)
                .flatten()
                .and_then(|target| parser.type_name(target))
                .map(|name| name.demangled.unwrap_or(name.mangled)),
            function_type: parser.relative_type_name(address + 8),
            function: meta.relative_nonnull(address + 12).flatten(),
            flags: meta.u32(address + 16).unwrap_or(0),
        });
    }
    for address in parser.records("__swift5_mpenum", |p, at| {
        // The contents' first word is `size << 16 | flags`, size counting
        // every contents word including itself.
        let size_flags = p.meta.u32(at + 4)?;
        Some(4 + u64::from(size_flags >> 16).max(1) * 4)
    }) {
        out.multi_payload_enums.push(MultiPayloadEnum {
            address,
            type_name: parser.relative_type_name(address),
            size_words: meta.u32(address + 4).unwrap_or(0) >> 16,
        });
    }
    out.typeref_names = parser
        .records("__swift5_typeref", |p, at| {
            let section = p.meta.section_at(at)?;
            let data = section.data.as_ref()?;
            let start = usize::try_from(at - section.address).ok()?;
            let tail = data.get(start..)?;
            demangle_swift::mangled_name_length(tail).map(|length| length as u64 + 1)
        })
        .into_iter()
        .filter(|&at| meta.bytes(at, 1) != Some(&[0]))
        .count() as u64;
    out.reflection_strings = parser
        .records("__swift5_reflstr", |p, at| {
            p.meta.c_string(at).map(|text| text.len() as u64 + 1)
        })
        .into_iter()
        .filter(|&at| meta.bytes(at, 1) != Some(&[0]))
        .count() as u64;
    if let Some(entry) = meta.section("__swift5_entry") {
        if entry.size >= 4 {
            out.entry_point = meta.relative_nonnull(entry.address).flatten();
        }
        if out.entry_point.is_none() {
            parser
                .warnings
                .insert("__swift5_entry is not a readable relative entry point".into());
        }
    }
    let cut = parser.symbolic_cut.get();
    if cut != 0 {
        parser.warnings.insert(format!(
            "{cut} symbolic references were not resolved: more than \
             {MAX_SYMBOLIC_NESTING} nested inside one another or more than \
             {MAX_SYMBOLIC_STEPS} under one name; those names are partial"
        ));
    }
    if parser.names_cut.get() {
        out.warnings.push("Swift name byte budget exhausted".into());
    }
    if !parser.warnings.is_empty() || !out.warnings.is_empty() {
        status = status.worst(MetaStatus::Partial);
    }
    if pointers.describe() == crate::macho_meta::CHAINED_FIXUPS_UNSUPPORTED {
        status = status.worst(MetaStatus::Partial);
        out.warnings
            .push(crate::macho_meta::CHAINED_FIXUPS_UNSUPPORTED.to_owned());
    }
    out.warnings.extend(parser.warnings.into_iter().take(64));
    out.warnings.extend(meta.warnings.iter().take(16).cloned());
    out.status = Some(status);
    out
}

impl SwiftMetadata {
    /// Functions this metadata names: type metadata access functions and
    /// the entry point. Vtable implementations stay unnamed: the
    /// descriptor does not name the method.
    pub fn named_functions(&self) -> Vec<(u64, String)> {
        let mut out = Vec::new();
        for ty in &self.types {
            if let (Some(address), Some(name)) = (ty.access_function, ty.qualified_name.as_ref()) {
                out.push((address, format!("type metadata accessor for {name}")));
            }
        }
        if let Some(entry) = self.entry_point {
            out.push((entry, "main".to_owned()));
        }
        out.sort();
        out.dedup_by_key(|row| row.0);
        out
    }
}
