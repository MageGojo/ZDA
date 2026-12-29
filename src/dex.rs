// Modified by APIzero for ZDA. See NOTICE.
//! Bounded Android DEX metadata and raw Dalvik code units.
//! Format: https://source.android.com/docs/core/runtime/dex-format

use serde::{Deserialize, Serialize};
use std::{collections::HashSet, ops::Range, sync::Arc};

mod input;
pub(crate) use input::FORMAT_LIMIT;
pub use input::{DexBytes, DexFile, FORMAT_BYTES};

#[path = "dalvik.rs"]
mod dalvik;
pub(crate) use dalvik::{
    ArrayWidthCheck, COVERAGE as INSTRUCTION_COVERAGE, visit_located_method, visit_method,
};
pub(crate) use dalvik::{Code, open_method};
pub use dalvik::{
    DexIndexKind, DexInstruction, DexInstructionPage, DexInstructionRows, DexOperandIndex,
    DexPayload, DexTarget, DexTargetKind, method_instructions,
};

const HEADER_SIZE: usize = 0x70;
const CONTAINER_HEADER_SIZE: usize = 0x78;
pub(crate) const COMPACT_HEADER_SIZE: usize = 0x88;
const MAX_LOGICAL_FILES: usize = 1024;
pub const MAX_ROWS: usize = 64;
pub const MAX_CODE_UNITS: usize = 2048;
const MAX_NAME_UNITS: usize = 256;
const MAX_REFERENCE_DESCRIPTOR_UNITS: usize = 4096;
pub(crate) const REFERENCE_BUDGET: &str = "DEX type descriptor exceeds the validation budget";
const MAX_PARAMETER_TYPES: usize = 8;
const MAX_CLASS_MEMBERS: usize = 131_072;
const MAX_INVENTORIED_METHODS: usize = 1_000_000;

const INSPECTION_LIMIT: &str = "DEX header and requested class definitions and method IDs only. Method IDs may refer to external methods. Parameter descriptors are bounded previews. Checksums, map entries, and unrequested records are unverified.";
const CLASS_LIMIT: &str = "Requested encoded methods in direct-then-virtual order. Code offsets are encoded references. Method bodies require a separate request.";
const LOOKUP_LIMIT: &str = "Exact names of encoded methods in class-definition and direct-then-virtual order. External method IDs are excluded. Parameter descriptors are bounded previews. Code offsets are encoded references; method bodies are unverified.";
const CODE_LIMIT: &str = "Raw 16-bit Dalvik code units, including any inline payload data. Instruction boundaries, debug information, exception handlers, and bytecode semantics are unverified.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DexStatus {
    Partial,
    Unsupported,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DexIssue {
    pub offset: Option<usize>,
    pub message: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DexTable {
    pub count: usize,
    pub offset: usize,
    pub record_size: usize,
}

impl DexTable {
    fn entry(self, index: usize) -> Option<usize> {
        (index < self.count).then(|| self.offset + index * self.record_size)
    }

    fn end(self) -> usize {
        self.offset + self.count * self.record_size
    }
}

/// Logical DEX 041 tables use local ID spaces. Class selectors and the
/// inspection cursor are ordinals across the physical file in header order.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct DexContainerPosition {
    pub container_size: usize,
    pub header_offset: usize,
    pub first_class_index: usize,
    pub first_method_ordinal: usize,
}

/// ART Compact DEX 001 extension. These fields retain the encoded values.
/// Item offsets returned by the reader always refer to the physical snapshot.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct CompactDexHeader {
    pub feature_flags: u32,
    pub debug_info_offsets_pos: usize,
    pub debug_info_offsets_table_offset: usize,
    pub debug_info_base: u32,
    pub owned_data_begin: usize,
    pub owned_data_end: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DexHeader {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compact: Option<CompactDexHeader>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<DexContainerPosition>,
    pub version: String,
    pub file_size: usize,
    pub header_size: usize,
    pub checksum: u32,
    /// SHA-1 signature bytes as encoded in the DEX header.
    pub signature: [u8; 20],
    pub endian_tag: u32,
    pub link_size: usize,
    pub link_offset: usize,
    pub map_offset: usize,
    pub string_ids: DexTable,
    pub type_ids: DexTable,
    pub proto_ids: DexTable,
    pub field_ids: DexTable,
    pub method_ids: DexTable,
    pub class_defs: DexTable,
    pub data_offset: usize,
    pub data_size: usize,
}

impl DexHeader {
    fn tables(&self) -> [DexTable; 6] {
        [
            self.string_ids,
            self.type_ids,
            self.proto_ids,
            self.field_ids,
            self.method_ids,
            self.class_defs,
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DexName {
    pub string_index: u32,
    pub string_id_offset: usize,
    pub string_data_offset: usize,
    pub utf16_size: u32,
    pub value: String,
    pub truncated: bool,
    /// Display text replaces isolated UTF-16 surrogates.
    pub lossy: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DexClass {
    /// Physical header of the local type, method and string pools in DEX 041.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dex_header_offset: Option<usize>,
    pub index: usize,
    pub class_def_offset: usize,
    pub class_type_index: u32,
    pub descriptor: DexName,
    pub access_flags: u32,
    pub superclass_type_index: Option<u32>,
    pub interfaces_offset: usize,
    pub source_file_string_index: Option<u32>,
    pub annotations_offset: usize,
    pub class_data_offset: usize,
    pub static_values_offset: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DexMethodId {
    /// Data base of a Compact DEX definition, including its compact code header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compact_data_offset: Option<usize>,
    /// When present, this physical offset qualifies the local encoded ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dex_header_offset: Option<usize>,
    pub index: u32,
    pub method_id_offset: usize,
    pub class_type_index: u32,
    pub class_descriptor: DexName,
    pub name: DexName,
    pub prototype_index: u32,
    pub prototype_id_offset: usize,
    pub shorty: DexName,
    pub return_type_index: u32,
    pub return_descriptor: DexName,
    pub parameters_offset: usize,
    pub parameter_count: usize,
    pub parameter_types: Vec<DexParameterType>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DexParameterType {
    pub type_list_entry_offset: usize,
    pub type_index: u32,
    pub descriptor: DexName,
}

#[derive(Debug, Clone, Serialize)]
pub struct DexPage<T> {
    pub start: usize,
    pub total: usize,
    pub next_start: Option<usize>,
    pub items: Vec<T>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DexInspection {
    pub status: DexStatus,
    pub issue: Option<DexIssue>,
    pub coverage: &'static str,
    pub header: Option<DexHeader>,
    /// DEX 041 only. Paged with the same start and limit as the class page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logical_headers: Option<DexPage<DexHeader>>,
    pub classes: Option<DexPage<DexClass>>,
    pub methods: Option<DexPage<DexMethodId>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DexMethodKind {
    Direct,
    Virtual,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DexDefinedMethod {
    pub ordinal: usize,
    pub kind: DexMethodKind,
    pub encoded_method_offset: usize,
    pub encoded_method_size: usize,
    pub method: DexMethodId,
    pub access_flags: u32,
    pub code_item_offset: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DexClassMethods {
    pub status: DexStatus,
    pub issue: Option<DexIssue>,
    pub coverage: &'static str,
    pub class: Option<DexClass>,
    pub methods: Option<DexPage<DexDefinedMethod>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DexDefinedMethodMatch {
    pub class_index: usize,
    pub method_index: u32,
    #[serde(flatten)]
    pub definition: DexDefinedMethod,
}

#[derive(Debug, Clone, Serialize)]
pub struct DexDefinedMethodMatches {
    pub status: DexStatus,
    pub issue: Option<DexIssue>,
    pub coverage: &'static str,
    pub methods: Option<DexPage<DexDefinedMethodMatch>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DexCodeItem {
    pub offset: usize,
    pub registers_size: u16,
    pub ins_size: u16,
    pub outs_size: u16,
    pub tries_size: u16,
    pub debug_info_offset: usize,
    pub instruction_bytes_offset: usize,
    pub instruction_code_units: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DexCodePage {
    pub status: DexStatus,
    pub issue: Option<DexIssue>,
    pub coverage: &'static str,
    pub class_index: usize,
    pub method: Option<DexDefinedMethod>,
    pub code_item: Option<DexCodeItem>,
    pub units: Option<DexPage<u16>>,
}

pub(crate) type ReadResult<T> = Result<T, (DexStatus, DexIssue)>;

fn failure(offset: usize, message: &'static str) -> (DexStatus, DexIssue) {
    (
        DexStatus::Failed,
        DexIssue {
            offset: Some(offset),
            message,
        },
    )
}

fn unsupported(offset: usize, message: &'static str) -> (DexStatus, DexIssue) {
    (
        DexStatus::Unsupported,
        DexIssue {
            offset: Some(offset),
            message,
        },
    )
}

pub fn recognizes(bytes: &[u8]) -> bool {
    bytes.starts_with(b"dex\n") || bytes.starts_with(b"cdex")
}

pub fn inspect<'a>(
    bytes: impl Into<DexBytes<'a>>,
    class_start: usize,
    class_count: usize,
    method_start: usize,
    method_count: usize,
) -> DexInspection {
    let bytes = bytes.into();
    let mut result = DexInspection {
        status: DexStatus::Partial,
        issue: None,
        coverage: INSPECTION_LIMIT,
        header: None,
        logical_headers: None,
        classes: None,
        methods: None,
    };
    let parsed = (|| {
        let files = Dex::files(bytes)?;
        let first = &files[0].header;
        result.header = Some(first.clone());
        if first.container.is_some() {
            result.logical_headers = Some(page(
                class_start,
                class_count,
                files.len(),
                MAX_ROWS,
                |ordinal| Ok(files[ordinal].header.clone()),
            )?);
        }
        let last = &files[files.len() - 1];
        result.classes = Some(page(
            class_start,
            class_count,
            last.classes().end,
            MAX_ROWS,
            |index| class_owner(&files, index)?.class(index),
        )?);
        result.methods = Some(page(
            method_start,
            method_count,
            last.methods().end,
            MAX_ROWS,
            |ordinal| {
                let dex = &files[files.partition_point(|file| file.methods().end <= ordinal)];
                dex.method((ordinal - dex.methods().start) as u32)
            },
        )?);
        Ok(())
    })();
    if let Err((status, issue)) = parsed {
        result.status = status;
        result.issue = Some(issue);
    }
    result
}

pub fn class_methods<'a>(
    bytes: impl Into<DexBytes<'a>>,
    class_index: usize,
    start: usize,
    count: usize,
) -> DexClassMethods {
    let bytes = bytes.into();
    let mut result = DexClassMethods {
        status: DexStatus::Partial,
        issue: None,
        coverage: CLASS_LIMIT,
        class: None,
        methods: None,
    };
    let parsed = (|| {
        let files = Dex::files(bytes)?;
        let dex = class_owner(&files, class_index)?;
        let class = dex.class(class_index)?;
        result.class = Some(class.clone());
        let mut members = dex.members(&class)?;
        let end = page_end(start, count, members.total(), MAX_ROWS);
        let mut items = Vec::new();
        if start < end {
            while let Some(encoded) = members.next()? {
                if encoded.ordinal >= start {
                    items.push(dex.defined_method(encoded)?);
                }
                if encoded.ordinal + 1 == end {
                    break;
                }
            }
        }
        result.methods = Some(finish_page(start, end, members.total(), items));
        Ok(())
    })();
    if let Err((status, issue)) = parsed {
        result.status = status;
        result.issue = Some(issue);
    }
    result
}

pub fn find_defined_methods<'a>(
    bytes: impl Into<DexBytes<'a>>,
    name: &str,
    class_descriptor: Option<&str>,
    start: usize,
    count: usize,
) -> DexDefinedMethodMatches {
    let bytes = bytes.into();
    let mut result = DexDefinedMethodMatches {
        status: DexStatus::Partial,
        issue: None,
        coverage: LOOKUP_LIMIT,
        methods: None,
    };
    let parsed = (|| {
        let name_units: Vec<_> = name.encode_utf16().take(MAX_NAME_UNITS + 1).collect();
        if !(1..=MAX_NAME_UNITS).contains(&name_units.len())
            || class_descriptor.is_some_and(|descriptor| {
                !descriptor.starts_with('L')
                    || !descriptor.ends_with(';')
                    || descriptor.encode_utf16().take(MAX_NAME_UNITS + 1).count() > MAX_NAME_UNITS
            })
            || count == 0
        {
            return Err((
                DexStatus::Failed,
                DexIssue {
                    offset: None,
                    message: "Expected a method name, an optional Lpackage/Class; descriptor (each at most 256 UTF-16 units), and a positive page size",
                },
            ));
        }
        let files = Dex::files(bytes)?;
        if files.last().unwrap().classes().end > MAX_INVENTORIED_METHODS {
            return Err(unsupported(
                96,
                "DEX class inventory exceeds the scan limit",
            ));
        }
        let mut matched_ids = HashSet::new();
        let mut scanned = 0;
        let mut items = Vec::new();
        let page_end = start.saturating_add(count.min(MAX_ROWS));
        for dex in &files {
            let mut class_types = HashSet::new();
            for class_index in dex.classes() {
                let class = dex.class(class_index)?;
                if !class_types.insert(class.class_type_index) {
                    return Err(failure(
                        class.class_def_offset,
                        "duplicate DEX class definition",
                    ));
                }
                if let Some(descriptor) = class_descriptor
                    && (class.descriptor.truncated
                        || class.descriptor.lossy
                        || class.descriptor.value != descriptor)
                {
                    continue;
                }
                let mut members = dex.members(&class)?;
                if members.total() > MAX_INVENTORIED_METHODS - scanned {
                    return Err(unsupported(
                        class.class_data_offset,
                        "DEX method inventory exceeds the scan limit",
                    ));
                }
                scanned += members.total();
                while let Some(method) = members.next()? {
                    if !dex.method_name_matches(method.method_index, &name_units)? {
                        continue;
                    }
                    let ordinal = matched_ids.len();
                    if !matched_ids.insert((dex.header_offset(), method.method_index)) {
                        return Err(failure(method.offset, "duplicate encoded DEX method ID"));
                    }
                    if (start..page_end).contains(&ordinal) {
                        items.push(DexDefinedMethodMatch {
                            class_index,
                            method_index: method.method_index,
                            definition: dex.defined_method(method)?,
                        });
                    }
                }
            }
        }
        let total = matched_ids.len();
        result.methods = Some(finish_page(start, page_end.min(total), total, items));
        Ok(())
    })();
    if let Err((status, issue)) = parsed {
        result.status = status;
        result.issue = Some(issue);
    }
    result
}

#[cfg(any(test, feature = "full"))]
pub(crate) struct JniClassMethods {
    #[cfg(feature = "full")]
    pub class_def_offset: usize,
    pub declaration: Option<DexDefinedMethod>,
    pub initializer: Option<DexDefinedMethod>,
    pub overloaded: bool,
    pub multiple_initializers: bool,
}

#[cfg(any(test, feature = "full"))]
/// Disambiguate a JNI method and its class initializer without allocating
/// prototypes for every method of the declaring class.
pub(crate) fn jni_class_methods<'a>(
    bytes: impl Into<DexBytes<'a>>,
    class_index: usize,
    method_index: u32,
) -> ReadResult<JniClassMethods> {
    let bytes = bytes.into();
    const MAX_CLASSES: usize = 16_384;
    const MAX_METHODS: usize = 4096;
    let files = Dex::files(bytes)?;
    let dex = class_owner(&files, class_index)?;
    let class = dex.class(class_index)?;
    if files.last().unwrap().classes().end > MAX_CLASSES {
        return Err(unsupported(
            class.class_def_offset,
            "DEX class inventory exceeds the JNI proof limit",
        ));
    }
    for file in &files {
        let allows_spaces = matches!(file.header.version.as_str(), "040" | "041");
        for index in file.classes() {
            let at = file
                .header
                .class_defs
                .entry(index - file.classes().start)
                .ok_or_else(|| {
                    failure(file.header_offset() + 96, "DEX class table limits disagree")
                })?;
            let other = file.descriptor(bytes.u32(at)?, at)?;
            if other.truncated {
                return Err(unsupported(
                    at,
                    "DEX class descriptor exceeds the JNI proof limit",
                ));
            }
            if !other.value.starts_with('L') || descriptor_shorty(&other, allows_spaces).is_err() {
                return Err(failure(at, "invalid DEX class descriptor for JNI proof"));
            }
            if index != class_index && other.value == class.descriptor.value {
                return Err(unsupported(at, "duplicate DEX declaring class"));
            }
        }
    }
    let mut members = dex.members(&class)?;
    if members.total() > MAX_METHODS {
        return Err(unsupported(
            class.class_data_offset,
            "DEX class method inventory exceeds the JNI proof limit",
        ));
    }
    let method_name = |index| dex.method_name(index);
    let selected_name = method_name(method_index)?;
    let mut selected = JniClassMethods {
        #[cfg(feature = "full")]
        class_def_offset: class.class_def_offset,
        declaration: None,
        initializer: None,
        overloaded: false,
        multiple_initializers: false,
    };
    let mut signatures = HashSet::new();
    let mut seen = HashSet::new();
    while let Some(encoded) = members.next()? {
        if !seen.insert(encoded.method_index) {
            return Err(failure(encoded.offset, "duplicate encoded DEX method ID"));
        }
        let name = method_name(encoded.method_index)?;
        if name.truncated || name.lossy {
            return Err(unsupported(
                encoded.offset,
                "incomplete DEX name in selected JNI class",
            ));
        }
        let native_overload =
            encoded.access_flags & 0x100 != 0 && name.value == selected_name.value;
        if !native_overload && encoded.method_index != method_index && name.value != "<clinit>" {
            continue;
        }
        let method = dex.defined_method(encoded)?;
        if native_overload {
            // JNI long names include the parameter descriptors, never the
            // return type. Equal argument lists cannot select a unique target.
            let params = &method.method.parameter_types;
            if params.len() != method.method.parameter_count
                || params
                    .iter()
                    .any(|p| p.descriptor.lossy || p.descriptor.truncated)
            {
                return Err(unsupported(
                    encoded.offset,
                    "incomplete JNI parameter descriptors",
                ));
            }
            let signature: Vec<_> = params.iter().map(|p| p.descriptor.value.clone()).collect();
            if !signatures.insert(signature) {
                return Err(unsupported(
                    encoded.offset,
                    "ambiguous JNI parameter descriptors",
                ));
            }
        }
        if method.method.class_type_index != class.class_type_index
            || method.method.class_descriptor != class.descriptor
        {
            return Err(failure(
                encoded.offset,
                "JNI method owner differs from its class",
            ));
        }
        if encoded.method_index == method_index {
            selected.declaration = Some(method);
        } else if name.value == "<clinit>" && selected.initializer.replace(method).is_some() {
            selected.multiple_initializers = true;
        }
    }
    selected.overloaded = signatures.len() > 1;
    Ok(selected)
}

pub fn method_code<'a>(
    bytes: impl Into<DexBytes<'a>>,
    class_index: usize,
    method_index: u32,
    unit_start: usize,
    unit_count: usize,
) -> DexCodePage {
    let bytes = bytes.into();
    read_method_code(bytes, class_index, unit_start, unit_count, None, |dex| {
        let class = dex.class(class_index)?;
        let mut members = dex.members(&class)?;
        // Both the direct and virtual lists restart their delta at zero.
        // A second definition would make this selector ambiguous.
        let mut found = None;
        while let Some(encoded) = members.next()? {
            if encoded.method_index == method_index && found.replace(encoded).is_some() {
                return Err(failure(
                    encoded.offset,
                    "duplicate DEX encoded method in class definition",
                ));
            }
        }
        found.ok_or_else(|| {
            failure(
                class.class_def_offset,
                "method ID is not defined in this class",
            )
        })
    })
}

/// A method observed in an encoded class member list. Use with the same bytes
/// supplied to `method_inventory`.
#[derive(Debug)]
pub(crate) struct DexMethodLocator {
    class_index: u32,
    // Validated once during inventory. A sweep never rescans preceding headers.
    header_offset: u32,
    fixed: Option<Arc<ContainerSections>>,
    encoded: EncodedMethod,
}

impl DexMethodLocator {
    fn open<'a>(&self, bytes: DexBytes<'a>) -> ReadResult<Dex<'a>> {
        let mut dex = Dex::parse_at(bytes, self.header_offset as usize)?;
        dex.fixed = self.fixed.clone();
        Ok(dex)
    }

    pub(crate) fn selector(&self) -> (u32, u32) {
        (self.class_index, self.encoded.method_index)
    }

    #[cfg(feature = "full")]
    pub(crate) fn is_native(&self) -> bool {
        self.encoded.access_flags & 0x100 != 0
    }

    #[cfg(feature = "full")]
    pub(crate) fn has_code(&self) -> bool {
        self.encoded.code_item_offset.is_some()
    }

    #[cfg(feature = "full")]
    pub(crate) fn is_abstract(&self) -> bool {
        self.encoded.access_flags & 0x400 != 0
    }
}

#[cfg(feature = "full")]
type ClassVisitor<'a> = &'a mut dyn FnMut(Option<&str>);

#[cfg(feature = "full")]
pub(crate) fn file_headers(
    bytes: DexBytes<'_>,
    visit_class: Option<ClassVisitor<'_>>,
) -> ReadResult<Vec<DexHeader>> {
    let files = Dex::files(bytes)?;
    if let Some(visit) = visit_class {
        // Visit definitions, including classes with no methods. Type IDs
        // alone would count references to external classes as definitions.
        for file in &files {
            let allows_spaces = matches!(file.header.version.as_str(), "040" | "041");
            for index in file.classes() {
                let name = file.class(index)?.descriptor;
                let valid =
                    name.value.starts_with('L') && descriptor_shorty(&name, allows_spaces).is_ok();
                visit(valid.then_some(name.value.as_str()));
            }
        }
    }
    Ok(files.into_iter().map(|file| file.header).collect())
}

pub(crate) fn method_inventory<'a>(
    bytes: impl Into<DexBytes<'a>>,
) -> ReadResult<Vec<DexMethodLocator>> {
    let bytes = bytes.into();
    let files = Dex::files(bytes)?;
    if files.last().unwrap().classes().end > MAX_INVENTORIED_METHODS {
        return Err(unsupported(
            96,
            "DEX class inventory exceeds the scan limit",
        ));
    }
    let mut inventory = Vec::new();
    for dex in &files {
        let mut class_types = HashSet::new();
        for class_index in dex.classes() {
            let class = dex.class(class_index)?;
            if !class_types.insert(class.class_type_index) {
                return Err(failure(
                    class.class_def_offset,
                    "duplicate DEX class definition",
                ));
            }
            let mut members = dex.members(&class)?;
            if members.total() > MAX_INVENTORIED_METHODS - inventory.len() {
                return Err(unsupported(
                    class.class_data_offset,
                    "DEX method inventory exceeds the scan limit",
                ));
            }
            let start = inventory.len();
            while let Some(encoded) = members.next()? {
                inventory.push(DexMethodLocator {
                    class_index: class_index as u32,
                    header_offset: dex.header_offset() as u32,
                    fixed: dex.fixed.clone(),
                    encoded,
                });
            }
            let class_methods = &mut inventory[start..];
            class_methods.sort_unstable_by_key(|locator| locator.encoded.method_index);
            for pair in class_methods.windows(2) {
                if pair[0].selector() == pair[1].selector() {
                    return Err(failure(
                        pair[0].encoded.offset.max(pair[1].encoded.offset),
                        "duplicate DEX encoded method in class definition",
                    ));
                }
            }
        }
    }
    Ok(inventory)
}

pub(crate) fn located_method_code(bytes: DexBytes<'_>, locator: &DexMethodLocator) -> DexCodePage {
    read_method_code(
        bytes,
        locator.class_index as usize,
        0,
        0,
        Some(locator),
        |_| Ok(locator.encoded),
    )
}

fn read_method_code(
    bytes: DexBytes<'_>,
    class_index: usize,
    unit_start: usize,
    unit_count: usize,
    locator: Option<&DexMethodLocator>,
    locate: impl FnOnce(&Dex<'_>) -> ReadResult<EncodedMethod>,
) -> DexCodePage {
    let mut result = DexCodePage {
        status: DexStatus::Partial,
        issue: None,
        coverage: CODE_LIMIT,
        class_index,
        method: None,
        code_item: None,
        units: None,
    };
    let parsed = (|| {
        let files;
        let located;
        let dex = if let Some(locator) = locator {
            located = locator.open(bytes)?;
            &located
        } else {
            files = Dex::files(bytes)?;
            class_owner(&files, class_index)?
        };
        let encoded = locate(dex)?;
        result.method = Some(dex.defined_method(encoded)?);
        if let Some(offset) = encoded.code_item_offset {
            let item = dex.code_item(offset, encoded.method_index)?;
            let units_start = item.instruction_bytes_offset;
            result.units = Some(page(
                unit_start,
                unit_count,
                item.instruction_code_units,
                MAX_CODE_UNITS,
                |index| dex.bytes.u16(units_start + index * 2),
            )?);
            result.code_item = Some(item);
        }
        Ok(())
    })();
    if let Err((status, issue)) = parsed {
        result.status = status;
        result.issue = Some(issue);
    }
    result
}

fn page_end(start: usize, count: usize, total: usize, cap: usize) -> usize {
    start.saturating_add(count.min(cap)).min(total)
}

fn finish_page<T>(start: usize, end: usize, total: usize, items: Vec<T>) -> DexPage<T> {
    DexPage {
        start,
        total,
        next_start: (end < total).then_some(end),
        items,
    }
}

fn page<T>(
    start: usize,
    count: usize,
    total: usize,
    cap: usize,
    mut read: impl FnMut(usize) -> ReadResult<T>,
) -> ReadResult<DexPage<T>> {
    let end = page_end(start, count, total, cap);
    let items = (start..end).map(&mut read).collect::<ReadResult<_>>()?;
    Ok(finish_page(start, end, total, items))
}

struct Dex<'a> {
    bytes: DexBytes<'a>,
    header: DexHeader,
    data_start: usize,
    data_end: usize,
    fixed: Option<Arc<ContainerSections>>,
}

/// Fixed sections in a physical 041 snapshot. Every header can point
/// forward, so local bounds alone cannot protect the next file's tables.
/// Built once per inventory and reused by each worker in a sweep.
#[derive(Debug)]
struct ContainerSections(Vec<Range<usize>>);

impl ContainerSections {
    fn collect(files: &[Dex<'_>]) -> ReadResult<Arc<Self>> {
        let mut ranges = Vec::with_capacity(files.len() * 8);
        for dex in files {
            let header = &dex.header;
            let start = dex.header_offset();
            ranges.push((start, start + header.header_size, 0, 1));
            for (kind, table) in header.tables().into_iter().enumerate() {
                if table.count > 0 {
                    ranges.push((table.offset, table.end(), kind + 1, table.record_size));
                }
            }
            let map = header.map_offset;
            let count = dex.bytes.u32(map)? as usize;
            if count > (dex.data_end - map - 4) / 12 {
                return Err(failure(map, "DEX map list exceeds the container"));
            }
            ranges.push((map, map + 4 + count * 12, 7, 1));
        }
        ranges.sort_unstable();
        let mut fixed: Vec<Range<usize>> = Vec::with_capacity(ranges.len());
        let mut previous = 0;
        for (start, end, kind, width) in ranges {
            if let Some(last) = fixed.last_mut()
                && start < last.end
            {
                // Two ID pools may share all or part of the same records.
                // A map can only be shared from its actual length field.
                if previous != kind
                    || kind == 0
                    || (start - last.start) % width != 0
                    || (kind == 7 && start != last.start)
                {
                    return Err(failure(start, "DEX container fixed sections overlap"));
                }
                last.end = last.end.max(end);
            } else {
                fixed.push(start..end);
                previous = kind;
            }
        }
        Ok(Arc::new(Self(fixed)))
    }
}

fn class_owner<'s, 'a>(files: &'s [Dex<'a>], index: usize) -> ReadResult<&'s Dex<'a>> {
    files
        .get(files.partition_point(|file| file.classes().end <= index))
        .ok_or_else(|| failure(96, "DEX class index out of range"))
}

pub(crate) struct DalvikReferences<'a>(Dex<'a>);

pub(crate) struct DalvikFieldRef {
    pub class_descriptor: DexName,
    pub name: DexName,
    pub descriptor: DexName,
}

pub(crate) struct DalvikMethodRef {
    pub class_descriptor: DexName,
    pub name: DexName,
    pub prototype: DalvikPrototype,
}

pub(crate) struct DalvikPrototype {
    pub index: u16,
    // Omit the display string if it would be ambiguous or too large.
    // Slot validation still uses the whole prototype.
    pub descriptor: Option<String>,
    pub parameter_kinds: Vec<DalvikValueKind>,
    pub return_kind: DalvikValueKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DalvikValueKind {
    Void,
    Scalar,
    Wide,
    Object,
}

impl<'a> DalvikReferences<'a> {
    pub(crate) fn data_bounds(&self, offset: usize) -> Range<usize> {
        self.0.data_start..self.0.item_end(offset)
    }

    #[cfg(test)]
    pub(crate) fn parse(bytes: &'a [u8]) -> Result<Self, &'static str> {
        Self::at_header(bytes, None)
    }

    pub(crate) fn at_header(
        bytes: impl Into<DexBytes<'a>>,
        offset: Option<usize>,
    ) -> Result<Self, &'static str> {
        let bytes = bytes.into();
        if bytes.len() >= 8
            && bytes.array::<8>(0).map_err(|(_, issue)| issue.message)? == *b"dex\n041\0"
        {
            return Dex::files(bytes)
                .map_err(|(_, issue)| issue.message)?
                .into_iter()
                .find(|file| file.header_offset() == offset.unwrap_or(0))
                .map(Self)
                .ok_or("unknown DEX logical header offset");
        }
        Dex::parse_at(bytes, offset.unwrap_or(0))
            .map(Self)
            .map_err(|(_, issue)| issue.message)
    }

    pub(crate) fn at_locator(
        bytes: impl Into<DexBytes<'a>>,
        locator: &DexMethodLocator,
    ) -> Result<Self, &'static str> {
        locator
            .open(bytes.into())
            .map(Self)
            .map_err(|(_, issue)| issue.message)
    }

    pub(crate) fn string(
        &self,
        index: u32,
        operand_offset: usize,
    ) -> Result<DexName, &'static str> {
        self.0
            .string(index, operand_offset)
            .map_err(|(_, issue)| issue.message)
    }

    pub(crate) fn type_descriptor(
        &self,
        index: u32,
        operand_offset: usize,
    ) -> Result<DexName, &'static str> {
        self.checked_descriptor(index, operand_offset)
            .map(|(descriptor, _)| descriptor)
    }

    fn checked_descriptor(
        &self,
        index: u32,
        operand_offset: usize,
    ) -> Result<(DexName, u8), &'static str> {
        let descriptor = self
            .0
            .descriptor(index, operand_offset)
            .map_err(|(_, issue)| issue.message)?;
        let shorty = self.checked_shorty(&descriptor, operand_offset)?;
        Ok((descriptor, shorty))
    }

    fn checked_shorty(
        &self,
        descriptor: &DexName,
        operand_offset: usize,
    ) -> Result<u8, &'static str> {
        let allows_spaces = matches!(self.0.header.version.as_str(), "040" | "041");
        if descriptor.truncated {
            if descriptor.utf16_size as usize > MAX_REFERENCE_DESCRIPTOR_UNITS {
                return Err(REFERENCE_BUDGET);
            }
            let full = self
                .0
                .string_with_limit(
                    descriptor.string_index,
                    operand_offset,
                    MAX_REFERENCE_DESCRIPTOR_UNITS,
                )
                .map_err(|(_, issue)| issue.message)?;
            descriptor_shorty(&full, allows_spaces)
        } else {
            descriptor_shorty(descriptor, allows_spaces)
        }
    }

    /// Check the selected definition using the already decoded previews. For
    /// arguments beyond the preview, resolve the actual type IDs in the list.
    pub(crate) fn check_definition(&self, method: &DexMethodId) -> Result<(), &'static str> {
        let at = method.method_id_offset;
        if !method.class_descriptor.value.starts_with('L') {
            return Err("DEX class definition has a non-class descriptor");
        }
        self.checked_shorty(&method.class_descriptor, at)?;
        let result =
            self.checked_shorty(&method.return_descriptor, method.prototype_id_offset + 4)?;
        let shorty = &method.shorty;
        if shorty.utf16_size as usize != method.parameter_count + 1
            || shorty.lossy
            || shorty.value.as_bytes().first() != Some(&result)
        {
            return Err("DEX prototype shorty does not match the descriptors");
        }
        if shorty.truncated {
            return Err(REFERENCE_BUDGET);
        }
        if shorty.value.len() != method.parameter_count + 1 {
            return Err("DEX prototype shorty does not match the descriptors");
        }
        for (ordinal, &kind) in shorty.value.as_bytes()[1..].iter().enumerate() {
            let entry = method.parameters_offset + 4 + ordinal * 2;
            let expected = match method.parameter_types.get(ordinal) {
                Some(parameter) => self.checked_shorty(&parameter.descriptor, entry)?,
                None => {
                    self.checked_descriptor(
                        u32::from(
                            self.0
                                .bytes
                                .u16(entry)
                                .map_err(|(_, issue)| issue.message)?,
                        ),
                        entry,
                    )?
                    .1
                }
            };
            if kind == b'V' || kind != expected {
                return Err("DEX prototype shorty does not match the parameter descriptors");
            }
        }
        Ok(())
    }

    pub(crate) fn field(
        &self,
        index: u32,
        operand_offset: usize,
    ) -> Result<DalvikFieldRef, &'static str> {
        let dex = &self.0;
        let offset = dex
            .header
            .field_ids
            .entry(index as usize)
            .ok_or_else(|| failure(operand_offset, "DEX field index out of range"))
            .map_err(|(_, issue)| issue.message)?;
        let class_descriptor = self.type_descriptor(
            u32::from(dex.bytes.u16(offset).map_err(|(_, issue)| issue.message)?),
            offset,
        )?;
        if !class_descriptor.value.starts_with('L') {
            return Err("DEX field definer is not a class descriptor");
        }
        let descriptor = self.type_descriptor(
            u32::from(
                dex.bytes
                    .u16(offset + 2)
                    .map_err(|(_, issue)| issue.message)?,
            ),
            offset + 2,
        )?;
        if descriptor.value == "V" {
            return Err("DEX field descriptor is void");
        }
        Ok(DalvikFieldRef {
            class_descriptor,
            name: self.string(
                dex.bytes
                    .u32(offset + 4)
                    .map_err(|(_, issue)| issue.message)?,
                offset + 4,
            )?,
            descriptor,
        })
    }

    pub(crate) fn method(
        &self,
        index: u32,
        operand_offset: usize,
    ) -> Result<DalvikMethodRef, &'static str> {
        let dex = &self.0;
        let offset = dex
            .header
            .method_ids
            .entry(index as usize)
            .ok_or_else(|| failure(operand_offset, "DEX method index out of range"))
            .map_err(|(_, issue)| issue.message)?;
        let class_descriptor = self.type_descriptor(
            u32::from(dex.bytes.u16(offset).map_err(|(_, issue)| issue.message)?),
            offset,
        )?;
        if !class_descriptor.value.starts_with(['L', '[']) {
            return Err("DEX method definer is not a reference descriptor");
        }
        let proto_index = dex
            .bytes
            .u16(offset + 2)
            .map_err(|(_, issue)| issue.message)?;
        Ok(DalvikMethodRef {
            class_descriptor,
            prototype: self.prototype(proto_index)?,
            name: self.string(
                dex.bytes
                    .u32(offset + 4)
                    .map_err(|(_, issue)| issue.message)?,
                offset + 4,
            )?,
        })
    }

    pub(crate) fn prototype(&self, index: u16) -> Result<DalvikPrototype, &'static str> {
        // Leave room for JSON quoting, two escaped names and up to 255
        // argument slots in a single persisted instruction row.
        const DISPLAY_BYTES: usize = 512;
        let dex = &self.0;
        let proto = dex
            .header
            .proto_ids
            .entry(usize::from(index))
            .ok_or("DEX prototype index out of range")?;
        let shorty = self.string(
            dex.bytes.u32(proto).map_err(|(_, issue)| issue.message)?,
            proto,
        )?;
        let (result, return_shorty) = self.checked_descriptor(
            dex.bytes
                .u32(proto + 4)
                .map_err(|(_, issue)| issue.message)?,
            proto + 4,
        )?;
        let list = dex
            .data_pointer(proto + 8)
            .map_err(|(_, issue)| issue.message)?;
        let count = dex
            .type_list_count(list)
            .map_err(|(_, issue)| issue.message)?;
        if count > usize::from(u8::MAX) {
            return Err("DEX prototype exceeds the Dalvik invoke parameter limit");
        }
        let shorty_bytes = shorty.value.as_bytes();
        if shorty.truncated
            || shorty.lossy
            || shorty_bytes.len() != count + 1
            || shorty_bytes.first() != Some(&return_shorty)
        {
            return Err("DEX prototype shorty does not match the descriptors");
        }
        let mut descriptor =
            (!result.truncated && !result.lossy && result.value.len() + 2 <= DISPLAY_BYTES)
                .then(|| String::from("("));
        let mut parameter_kinds = Vec::with_capacity(count);
        for (ordinal, &shorty_byte) in shorty_bytes[1..].iter().enumerate() {
            let entry = list + 4 + ordinal * 2;
            let (parameter, parameter_shorty) = self.checked_descriptor(
                u32::from(dex.bytes.u16(entry).map_err(|(_, issue)| issue.message)?),
                entry,
            )?;
            if parameter_shorty == b'V' || parameter_shorty != shorty_byte {
                return Err("DEX prototype shorty does not match the parameter descriptors");
            }
            if let Some(text) = &mut descriptor {
                if parameter.truncated
                    || parameter.lossy
                    || text.len() + parameter.value.len() + 1 + result.value.len() > DISPLAY_BYTES
                {
                    descriptor = None;
                } else {
                    text.push_str(&parameter.value);
                }
            }
            parameter_kinds.push(dalvik_value_kind(parameter_shorty));
        }
        if let Some(text) = &mut descriptor {
            text.push(')');
            text.push_str(&result.value);
        }
        Ok(DalvikPrototype {
            index,
            descriptor,
            parameter_kinds,
            return_kind: dalvik_value_kind(return_shorty),
        })
    }

    #[cfg(any(test, feature = "full"))]
    pub(crate) fn method_id(&self, index: u32) -> Result<DexMethodId, &'static str> {
        self.0.method(index).map_err(|(_, issue)| issue.message)
    }
}

fn descriptor_shorty(descriptor: &DexName, allows_spaces: bool) -> Result<u8, &'static str> {
    if descriptor.truncated || descriptor.lossy {
        return Err("DEX type descriptor cannot be read in full");
    }
    let bytes = descriptor.value.as_bytes();
    let dimensions = bytes.iter().take_while(|&&byte| byte == b'[').count();
    match &bytes[dimensions..] {
        [b'V'] if dimensions == 0 => Ok(b'V'),
        [kind @ (b'Z' | b'B' | b'S' | b'C' | b'I' | b'J' | b'F' | b'D')] if dimensions == 0 => {
            Ok(*kind)
        }
        [b'Z' | b'B' | b'S' | b'C' | b'I' | b'J' | b'F' | b'D'] if dimensions <= 255 => Ok(b'L'),
        [b'L', .., b';']
            if dimensions <= 255
                && descriptor.value[dimensions + 1..bytes.len() - 1]
                    .split('/')
                    .all(|component| is_simple_name(component, allows_spaces)) =>
        {
            Ok(b'L')
        }
        _ => Err("invalid DEX type descriptor"),
    }
}

fn is_simple_name(name: &str, allows_spaces: bool) -> bool {
    !name.is_empty()
        && name.chars().all(|ch| match ch {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '$' | '-' | '_' => true,
            ' ' | '\u{00a0}' | '\u{2000}'..='\u{200a}' | '\u{202f}' => allows_spaces,
            '\u{00a1}'..='\u{1fff}'
            | '\u{2010}'..='\u{2027}'
            | '\u{2030}'..='\u{d7ff}'
            | '\u{e000}'..='\u{ffef}'
            | '\u{10000}'..='\u{10ffff}' => true,
            _ => false,
        })
}

fn dalvik_value_kind(shorty: u8) -> DalvikValueKind {
    match shorty {
        b'V' => DalvikValueKind::Void,
        b'J' | b'D' => DalvikValueKind::Wide,
        b'L' => DalvikValueKind::Object,
        _ => DalvikValueKind::Scalar,
    }
}

impl<'a> Dex<'a> {
    fn header_offset(&self) -> usize {
        self.header.container.map_or(0, |c| c.header_offset)
    }

    fn classes(&self) -> std::ops::Range<usize> {
        let start = self.header.container.map_or(0, |c| c.first_class_index);
        start..start + self.header.class_defs.count
    }

    fn methods(&self) -> std::ops::Range<usize> {
        let start = self.header.container.map_or(0, |c| c.first_method_ordinal);
        start..start + self.header.method_ids.count
    }

    /// Keep physical offsets intact when logical files share later data.
    fn files(bytes: impl Into<DexBytes<'a>>) -> ReadResult<smallvec::SmallVec<[Self; 1]>> {
        let bytes = bytes.into();
        let mut files = smallvec::SmallVec::<[Self; 1]>::new();
        let (mut offset, mut classes, mut methods) = (0, 0usize, 0usize);
        loop {
            if files.len() >= MAX_LOGICAL_FILES {
                return Err(unsupported(
                    offset,
                    "DEX logical file count exceeds the scan limit",
                ));
            }
            let mut dex = Self::parse_at(bytes, offset)?;
            if let Some(position) = &mut dex.header.container {
                position.first_class_index = classes;
                position.first_method_ordinal = methods;
            }
            classes = classes
                .checked_add(dex.header.class_defs.count)
                .ok_or_else(|| unsupported(offset + 96, "DEX class ordinal overflow"))?;
            methods = methods
                .checked_add(dex.header.method_ids.count)
                .ok_or_else(|| unsupported(offset + 88, "DEX method ordinal overflow"))?;
            // parse_at checked that this advances within the snapshot.
            offset += dex.header.file_size;
            let single = dex.header.container.is_none();
            files.push(dex);
            if single || offset == bytes.len() {
                if !single {
                    let fixed = ContainerSections::collect(&files)?;
                    for file in &mut files {
                        file.fixed = Some(Arc::clone(&fixed));
                    }
                }
                return Ok(files);
            }
        }
    }

    fn parse_at(bytes: DexBytes<'a>, base: usize) -> ReadResult<Self> {
        let remaining = bytes
            .len()
            .checked_sub(base)
            .ok_or_else(|| failure(base, "missing DEX header"))?;
        let header = bytes.window(base..base + remaining.min(COMPACT_HEADER_SIZE))?;
        let raw = &*header;
        if base != 0 && !raw.starts_with(b"dex\n041\0") {
            return Err(failure(base, "expected a DEX 041 continuation header"));
        }
        let Some(magic) = raw.get(..8) else {
            return Err(failure(base, "truncated DEX magic"));
        };
        let compact = magic.starts_with(b"cdex");
        if !(compact || magic.starts_with(b"dex\n"))
            || magic[7] != 0
            || !magic[4..7].iter().all(u8::is_ascii_digit)
        {
            return Err(failure(base, "invalid DEX magic"));
        }
        let version = match &magic[4..7] {
            b"001" if compact => "001",
            _ if compact => return Err(unsupported(base + 4, "unsupported Compact DEX version")),
            b"035" => "035",
            b"037" => "037",
            b"038" => "038",
            b"039" => "039",
            b"040" => "040",
            b"041" => "041",
            _ => return Err(unsupported(base + 4, "DEX version is unsupported")),
        };
        let shared = version == "041";
        let expected_size = if compact {
            COMPACT_HEADER_SIZE
        } else if shared {
            CONTAINER_HEADER_SIZE
        } else {
            HEADER_SIZE
        };
        if raw.len() < expected_size {
            return Err(failure(base, "truncated DEX header"));
        }
        let endian_tag = read_u32(raw, 40);
        match endian_tag {
            0x1234_5678 => {}
            0x7856_3412 => return Err(unsupported(base + 40, "reverse-endian DEX is unsupported")),
            _ => return Err(failure(base + 40, "invalid DEX endian tag")),
        }
        let file_size = read_u32(raw, 32) as usize;
        if file_size < expected_size
            || file_size > remaining
            || (!shared && !compact && file_size != remaining)
            || (shared && file_size < remaining && !file_size.is_multiple_of(4))
        {
            return Err(failure(
                base + 32,
                "DEX file size does not match the supplied bytes",
            ));
        }
        let header_size = read_u32(raw, 36) as usize;
        if header_size != expected_size {
            return Err(failure(base + 36, "invalid DEX header size"));
        }
        let container = if shared {
            let container_size = read_u32(raw, 112) as usize;
            if container_size != bytes.len() {
                return Err(failure(
                    base + 112,
                    "DEX container size does not match the supplied bytes",
                ));
            }
            if read_u32(raw, 116) as usize != base {
                return Err(failure(
                    base + 116,
                    "DEX header offset does not match its position",
                ));
            }
            Some(DexContainerPosition {
                container_size,
                header_offset: base,
                first_class_index: 0,
                first_method_ordinal: 0,
            })
        } else {
            None
        };
        let header_end = base + header_size;
        let table_limit = if compact { file_size } else { bytes.len() };
        let table = |at, record_size| -> ReadResult<DexTable> {
            let count = read_u32(raw, at) as usize;
            let offset = read_u32(raw, at + 4) as usize;
            match count {
                0 if offset == 0 => {}
                0 => {
                    return Err(failure(
                        base + at + 4,
                        "empty DEX table has a nonzero offset",
                    ));
                }
                _ if offset < header_end
                    || offset % 4 != 0
                    || offset > table_limit
                    || count > (table_limit - offset) / record_size =>
                {
                    return Err(failure(
                        base + at + 4,
                        "DEX table alignment or range is invalid",
                    ));
                }
                _ => {}
            }
            Ok(DexTable {
                count,
                offset,
                record_size,
            })
        };
        let data_size = read_u32(raw, 104) as usize;
        let data_offset = read_u32(raw, 108) as usize;
        // Preserve the raw fields in the report. Version 041 retires both.
        let (data_start, data_end) = if shared {
            (header_end, bytes.len())
        } else if compact {
            // ART stores identifier tables in the main section. A VDEX may
            // supply the shared data separately, outside the current snapshot.
            if data_offset < file_size || data_offset % 4 != 0 || data_size % 4 != 0 {
                return Err(failure(108, "invalid Compact DEX data layout"));
            }
            if bytes.len() == file_size && data_size != 0 {
                return Err(unsupported(
                    108,
                    "Compact DEX requires its external data section",
                ));
            }
            let end = data_offset
                .checked_add(data_size)
                .filter(|&end| end <= bytes.len())
                .ok_or_else(|| failure(108, "truncated Compact DEX data section"))?;
            (data_offset, end)
        } else {
            if data_offset < header_end
                || data_offset % 4 != 0
                || data_size % 4 != 0
                || data_offset > file_size
                || data_size > file_size - data_offset
            {
                return Err(failure(base + 108, "invalid DEX data section range"));
            }
            (data_offset, data_offset + data_size)
        };
        let compact = if compact {
            let extension = CompactDexHeader {
                feature_flags: read_u32(raw, 112),
                debug_info_offsets_pos: read_u32(raw, 116) as usize,
                debug_info_offsets_table_offset: read_u32(raw, 120) as usize,
                debug_info_base: read_u32(raw, 124),
                owned_data_begin: read_u32(raw, 128) as usize,
                owned_data_end: read_u32(raw, 132) as usize,
            };
            if extension.feature_flags & !1 != 0 {
                return Err(unsupported(112, "unknown Compact DEX feature flags"));
            }
            if extension.owned_data_begin > extension.owned_data_end
                || extension.owned_data_end > data_size
            {
                return Err(failure(128, "invalid Compact DEX owned data range"));
            }
            Some(extension)
        } else {
            None
        };
        let data_base = if compact.is_some() { data_start } else { 0 };
        let map_offset = data_pointer(data_base, read_u32(raw, 52), base + 52)?;
        if map_offset < data_start
            || map_offset % 4 != 0
            || map_offset.checked_add(4).is_none_or(|end| end > data_end)
        {
            return Err(failure(base + 52, "invalid DEX map offset"));
        }
        let link_size = read_u32(raw, 44) as usize;
        let link_offset = data_pointer(data_base, read_u32(raw, 48), base + 48)?;
        if (link_size == 0 && link_offset != 0)
            || (link_size != 0
                && (link_offset < header_end
                    || link_offset.checked_add(link_size).is_none_or(|end| {
                        end > if compact.is_some() {
                            data_end
                        } else {
                            bytes.len()
                        }
                    })))
        {
            return Err(failure(base + 48, "invalid DEX link section range"));
        }
        let header = DexHeader {
            compact,
            container,
            version: version.into(),
            file_size,
            header_size,
            checksum: read_u32(raw, 8),
            signature: raw[12..32].try_into().unwrap(),
            endian_tag,
            link_size,
            link_offset,
            map_offset,
            string_ids: table(56, 4)?,
            type_ids: table(64, 4)?,
            proto_ids: table(72, 12)?,
            field_ids: table(80, 8)?,
            method_ids: table(88, 8)?,
            class_defs: table(96, 32)?,
            data_offset,
            data_size,
        };
        let mut tables = header.tables();
        if shared {
            // A shared pool may follow a later header's local tables.
            tables.sort_unstable_by_key(|table| table.offset);
        }
        let mut table_end = header_end;
        for table in tables {
            if table.count != 0 {
                if table.offset < table_end
                    || (!shared && table.end() > data_start)
                    || (shared && (table.offset..table.end()).contains(&map_offset))
                {
                    return Err(failure(
                        table.offset,
                        "DEX identifier and class tables overlap or are out of order",
                    ));
                }
                table_end = table.end();
            }
        }
        Ok(Self {
            bytes,
            header,
            data_start,
            data_end,
            fixed: None,
        })
    }

    // A variable-length cursor is bounded by the next section, including
    // a later logical header or an identifier pool shared by several files.
    fn item_end(&self, offset: usize) -> usize {
        if let Some(fixed) = &self.fixed {
            let index = fixed.0.partition_point(|range| range.end <= offset);
            if let Some(next) = fixed.0.get(index) {
                return next.start;
            }
        }
        self.data_end
    }

    fn data_base(&self) -> usize {
        if self.header.compact.is_some() {
            self.data_start
        } else {
            0
        }
    }

    fn data_pointer(&self, at: usize) -> ReadResult<usize> {
        data_pointer(self.data_base(), self.bytes.u32(at)?, at)
    }

    fn data(&self, offset: usize, bytes: usize, alignment: usize) -> ReadResult<()> {
        let end = self.item_end(offset);
        if offset < self.data_start
            || offset % alignment != 0
            || offset > end
            || bytes > end - offset
        {
            return Err(failure(
                offset,
                "DEX data item alignment or range is invalid",
            ));
        }
        Ok(())
    }

    fn string(&self, index: u32, source: usize) -> ReadResult<DexName> {
        self.string_with_limit(index, source, MAX_NAME_UNITS)
    }

    fn string_with_limit(
        &self,
        index: u32,
        source: usize,
        max_units: usize,
    ) -> ReadResult<DexName> {
        let (id, mut reader) = self.string_data(index, source)?;
        let offset = reader.at;
        let utf16_size = reader.uleb()?;
        let truncated = utf16_size as usize > max_units;
        let limit = (utf16_size as usize).min(max_units);
        let mut units = Vec::with_capacity(limit);
        for _ in 0..limit {
            units.push(reader.mutf_unit()?);
        }
        if !truncated {
            reader.require_string_end()?;
        }
        // Preserve a trailing surrogate pair at the display boundary when it is complete.
        if truncated
            && units
                .last()
                .is_some_and(|unit| (0xd800..=0xdbff).contains(unit))
        {
            units.pop();
        }
        let mut lossy = false;
        let value = char::decode_utf16(units)
            .map(|unit| match unit {
                Ok(ch) => ch,
                Err(_) => {
                    lossy = true;
                    char::REPLACEMENT_CHARACTER
                }
            })
            .collect();
        Ok(DexName {
            string_index: index,
            string_id_offset: id,
            string_data_offset: offset,
            utf16_size,
            value,
            truncated,
            lossy,
        })
    }

    fn string_data(&self, index: u32, source: usize) -> ReadResult<(usize, Cursor<'a>)> {
        let id = self
            .header
            .string_ids
            .entry(index as usize)
            .ok_or_else(|| failure(source, "DEX string index out of range"))?;
        let offset = self.data_pointer(id)?;
        self.data(offset, 1, 1)?;
        Ok((
            id,
            Cursor {
                bytes: self
                    .bytes
                    .sub(0..self.item_end(offset))
                    .ok_or_else(|| failure(offset, "invalid DEX item end"))?,
                at: offset,
            },
        ))
    }

    fn descriptor(&self, index: u32, source: usize) -> ReadResult<DexName> {
        let id = self
            .header
            .type_ids
            .entry(index as usize)
            .ok_or_else(|| failure(source, "DEX type index out of range"))?;
        self.string(self.bytes.u32(id)?, id)
    }

    fn class(&self, index: usize) -> ReadResult<DexClass> {
        let offset = self
            .header
            .class_defs
            .entry(
                index
                    .checked_sub(self.classes().start)
                    .unwrap_or(usize::MAX),
            )
            .ok_or_else(|| failure(self.header_offset() + 96, "DEX class index out of range"))?;
        let class_type_index = self.bytes.u32(offset)?;
        let superclass_type_index = optional_index(self.bytes.u32(offset + 8)?);
        if superclass_type_index.is_some_and(|index| index as usize >= self.header.type_ids.count) {
            return Err(failure(
                offset + 8,
                "DEX superclass type index out of range",
            ));
        }
        let source_file_string_index = optional_index(self.bytes.u32(offset + 16)?);
        if source_file_string_index
            .is_some_and(|index| index as usize >= self.header.string_ids.count)
        {
            return Err(failure(
                offset + 16,
                "DEX source file string index out of range",
            ));
        }
        let interfaces_offset = self.data_pointer(offset + 12)?;
        self.type_list_count(interfaces_offset)?;
        let annotations_offset = self.data_pointer(offset + 20)?;
        let class_data_offset = self.data_pointer(offset + 24)?;
        let static_values_offset = self.data_pointer(offset + 28)?;
        for (at, minimum, alignment) in [
            (annotations_offset, 16, 4),
            (class_data_offset, 4, 1),
            (static_values_offset, 1, 1),
        ] {
            if at != 0 {
                self.data(at, minimum, alignment)?;
            }
        }
        Ok(DexClass {
            dex_header_offset: self.header.container.map(|c| c.header_offset),
            index,
            class_def_offset: offset,
            class_type_index,
            descriptor: self.descriptor(class_type_index, offset)?,
            access_flags: self.bytes.u32(offset + 4)?,
            superclass_type_index,
            interfaces_offset,
            source_file_string_index,
            annotations_offset,
            class_data_offset,
            static_values_offset,
        })
    }

    fn type_list_count(&self, offset: usize) -> ReadResult<usize> {
        if offset == 0 {
            return Ok(0);
        }
        self.data(offset, 4, 4)?;
        let count = self.bytes.u32(offset)? as usize;
        if count > (self.item_end(offset) - offset - 4) / 2 {
            return Err(failure(offset, "DEX type list exceeds the data section"));
        }
        Ok(count)
    }

    fn method(&self, index: u32) -> ReadResult<DexMethodId> {
        let offset = self.method_id_offset(index)?;
        let class_type_index = u32::from(self.bytes.u16(offset)?);
        let prototype_index = u32::from(self.bytes.u16(offset + 2)?);
        let name_index = self.bytes.u32(offset + 4)?;
        let prototype_id_offset = self
            .header
            .proto_ids
            .entry(prototype_index as usize)
            .ok_or_else(|| failure(offset + 2, "DEX prototype index out of range"))?;
        let shorty_index = self.bytes.u32(prototype_id_offset)?;
        let return_type_index = self.bytes.u32(prototype_id_offset + 4)?;
        let parameters_offset = self.data_pointer(prototype_id_offset + 8)?;
        let parameter_count = self.type_list_count(parameters_offset)?;
        let mut parameter_types = Vec::with_capacity(parameter_count.min(MAX_PARAMETER_TYPES));
        for i in 0..parameter_count.min(MAX_PARAMETER_TYPES) {
            let type_list_entry_offset = parameters_offset + 4 + i * 2;
            let type_index = u32::from(self.bytes.u16(type_list_entry_offset)?);
            parameter_types.push(DexParameterType {
                type_list_entry_offset,
                type_index,
                descriptor: self.descriptor(type_index, type_list_entry_offset)?,
            });
        }
        Ok(DexMethodId {
            compact_data_offset: self.header.compact.map(|_| self.data_start),
            dex_header_offset: self.header.container.map(|c| c.header_offset),
            index,
            method_id_offset: offset,
            class_type_index,
            class_descriptor: self.descriptor(class_type_index, offset)?,
            name: self.string(name_index, offset + 4)?,
            prototype_index,
            prototype_id_offset,
            shorty: self.string(shorty_index, prototype_id_offset)?,
            return_type_index,
            return_descriptor: self.descriptor(return_type_index, prototype_id_offset + 4)?,
            parameters_offset,
            parameter_count,
            parameter_types,
        })
    }

    fn method_id_offset(&self, index: u32) -> ReadResult<usize> {
        self.header
            .method_ids
            .entry(index as usize)
            .ok_or_else(|| failure(self.header_offset() + 88, "DEX method ID out of range"))
    }

    #[cfg(any(test, feature = "full"))]
    fn method_name(&self, index: u32) -> ReadResult<DexName> {
        let at = self.method_id_offset(index)? + 4;
        self.string(self.bytes.u32(at)?, at)
    }

    fn method_name_matches(&self, index: u32, expected: &[u16]) -> ReadResult<bool> {
        let at = self.method_id_offset(index)? + 4;
        let (_, mut reader) = self.string_data(self.bytes.u32(at)?, at)?;
        if reader.uleb()? as usize != expected.len() {
            return Ok(false);
        }
        let mut matched = true;
        for &unit in expected {
            matched &= reader.mutf_unit()? == unit;
        }
        reader.require_string_end()?;
        Ok(matched)
    }

    fn members(&self, class: &DexClass) -> ReadResult<Members<'a>> {
        let offset = class.class_data_offset;
        let mut members = Members {
            source: self.bytes,
            data_base: self.data_base(),
            reader: Cursor {
                bytes: self
                    .bytes
                    .sub(0..self.item_end(offset))
                    .ok_or_else(|| failure(offset, "invalid DEX item end"))?,
                at: offset,
            },
            class_type_index: class.class_type_index,
            method_table: self.header.method_ids,
            direct: 0,
            virtual_count: 0,
            ordinal: 0,
            previous: 0,
        };
        if offset == 0 {
            return Ok(members);
        }
        let static_fields = members.reader.uleb()? as usize;
        let instance_fields = members.reader.uleb()? as usize;
        members.direct = members.reader.uleb()? as usize;
        members.virtual_count = members.reader.uleb()? as usize;
        let fields = static_fields
            .checked_add(instance_fields)
            .ok_or_else(|| failure(offset, "DEX class field count overflows"))?;
        let methods = members
            .direct
            .checked_add(members.virtual_count)
            .ok_or_else(|| failure(offset, "DEX class method count overflows"))?;
        if fields > self.header.field_ids.count || methods > self.header.method_ids.count {
            return Err(failure(
                offset,
                "DEX class member count exceeds the relevant ID table",
            ));
        }
        if fields.saturating_add(methods) > MAX_CLASS_MEMBERS {
            return Err(unsupported(
                offset,
                "DEX class exceeds the member scan limit",
            ));
        }
        if fields * 2 + methods * 3 > members.reader.bytes.len() - members.reader.at {
            return Err(failure(offset, "DEX class members exceed the data section"));
        }
        for field_count in [static_fields, instance_fields] {
            let mut previous = 0;
            for ordinal in 0..field_count {
                let at = members.reader.at;
                previous = delta_index(previous, members.reader.uleb()?, ordinal == 0, at)?;
                let field = self
                    .header
                    .field_ids
                    .entry(previous as usize)
                    .ok_or_else(|| failure(at, "DEX field index out of range"))?;
                if u32::from(self.bytes.u16(field)?) != class.class_type_index {
                    return Err(failure(
                        field,
                        "DEX field owner differs from the class definition",
                    ));
                }
                members.reader.uleb()?;
            }
        }
        Ok(members)
    }

    fn defined_method(&self, encoded: EncodedMethod) -> ReadResult<DexDefinedMethod> {
        if let Some(offset) = encoded.code_item_offset {
            if self.header.compact.is_some() {
                self.data(offset, 4, 2)?;
            } else {
                self.data(offset, 16, 4)?;
            }
        }
        Ok(DexDefinedMethod {
            ordinal: encoded.ordinal,
            kind: encoded.kind,
            encoded_method_offset: encoded.offset,
            encoded_method_size: encoded.size,
            method: self.method(encoded.method_index)?,
            access_flags: encoded.access_flags,
            code_item_offset: encoded.code_item_offset,
        })
    }

    fn code_item(&self, offset: usize, method_index: u32) -> ReadResult<DexCodeItem> {
        let item = if let Some(compact) = self.header.compact {
            self.compact_code(offset, method_index, compact)?
        } else {
            self.data(offset, 16, 4)?;
            DexCodeItem {
                offset,
                registers_size: self.bytes.u16(offset)?,
                ins_size: self.bytes.u16(offset + 2)?,
                outs_size: self.bytes.u16(offset + 4)?,
                tries_size: self.bytes.u16(offset + 6)?,
                debug_info_offset: self.bytes.u32(offset + 8)? as usize,
                instruction_bytes_offset: offset + 16,
                instruction_code_units: self.bytes.u32(offset + 12)? as usize,
            }
        };
        if item.instruction_code_units > (self.data_end - item.instruction_bytes_offset) / 2 {
            return Err(failure(
                if self.header.compact.is_some() {
                    offset + 2
                } else {
                    offset + 12
                },
                "DEX instruction code units exceed the data section",
            ));
        }
        self.data(
            item.instruction_bytes_offset,
            item.instruction_code_units * 2,
            2,
        )?;
        if item.ins_size > item.registers_size {
            return Err(failure(
                offset + 2,
                "DEX incoming registers exceed the register file",
            ));
        }
        if item.debug_info_offset != 0 {
            self.data(item.debug_info_offset, 1, 1)?;
        }
        if item.tries_size != 0 {
            let code_end = item.instruction_bytes_offset + item.instruction_code_units * 2;
            let padding = code_end % 4;
            self.data(code_end, padding + usize::from(item.tries_size) * 8 + 1, 2)?;
            if padding != 0 && self.bytes.u16(code_end)? != 0 {
                return Err(failure(
                    code_end,
                    "DEX exception table alignment padding is nonzero",
                ));
            }
        }
        Ok(item)
    }

    fn compact_code(
        &self,
        offset: usize,
        method_index: u32,
        header: CompactDexHeader,
    ) -> ReadResult<DexCodeItem> {
        self.data(offset, 4, 2)?;
        let fields = self.bytes.u16(offset)?;
        let counts = self.bytes.u16(offset + 2)?;
        // The recorded offset points past the optional preheader. Consume
        // extension words backwards in the order used by ART's reader.
        let mut start = offset;
        let mut previous = || {
            start = start
                .checked_sub(2)
                .ok_or_else(|| failure(offset, "truncated Compact DEX preheader"))?;
            self.data(start, 2, 2)?;
            self.bytes.u16(start)
        };
        let mut units = u32::from(counts >> 5);
        if counts & 16 != 0 {
            let low = u32::from(previous()?);
            let high = u32::from(previous()?);
            units = units
                .checked_add((high << 16) | low)
                .ok_or_else(|| failure(offset + 2, "Compact DEX instruction count overflows"))?;
        }
        let mut field = |shift: u32, flag: u16| {
            let small = (fields >> shift) & 15;
            let extra = if counts & flag != 0 { previous()? } else { 0 };
            small
                .checked_add(extra)
                .ok_or_else(|| failure(offset, "Compact DEX code field overflows"))
        };
        let locals = field(12, 1)?;
        let ins_size = field(8, 2)?;
        let registers_size = locals
            .checked_add(ins_size)
            .ok_or_else(|| failure(offset, "Compact DEX register count overflows"))?;
        Ok(DexCodeItem {
            offset,
            registers_size,
            ins_size,
            outs_size: field(4, 4)?,
            tries_size: field(0, 8)?,
            debug_info_offset: self.compact_debug_offset(header, method_index as usize)?,
            instruction_bytes_offset: offset + 4,
            instruction_code_units: units as usize,
        })
    }

    fn compact_debug_offset(&self, header: CompactDexHeader, index: usize) -> ReadResult<usize> {
        // One table entry selects a block of sixteen methods. The presence
        // mask is big-endian even though the block offsets are little-endian.
        let base = self
            .data_start
            .checked_add(header.debug_info_offsets_pos)
            .ok_or_else(|| failure(116, "Compact DEX debug offset overflows"))?;
        self.data(base, 2, 4)?;
        let table = base
            .checked_add(header.debug_info_offsets_table_offset)
            .ok_or_else(|| failure(120, "Compact DEX debug table overflows"))?;
        let blocks = self.header.method_ids.count.div_ceil(16);
        self.data(table, blocks * 4, 4)?;
        let block = index / 16;
        let entry = table + block * 4;
        let relative = self.bytes.u32(entry)? as usize;
        let next = if block + 1 == blocks {
            header.debug_info_offsets_table_offset
        } else {
            self.bytes.u32(entry + 4)? as usize
        };
        if next > header.debug_info_offsets_table_offset || relative >= next || next - relative < 2
        {
            return Err(failure(entry, "invalid Compact DEX debug block bounds"));
        }
        let mut reader = Cursor {
            bytes: self
                .bytes
                .sub(0..base + next)
                .ok_or_else(|| failure(base, "invalid DEX debug range"))?,
            at: base + relative,
        };
        let mask = u16::from_be_bytes([reader.byte()?, reader.byte()?]);
        let bit = index % 16;
        if mask & (1 << bit) == 0 {
            return Ok(0);
        }
        let mut current = header.debug_info_base;
        for _ in 0..(mask << (15 - bit)).count_ones() {
            // ART encodes descending offsets with unsigned modular deltas.
            current = current.wrapping_add(reader.uleb()?);
            if current == 0 || current as usize >= self.header.data_size {
                return Err(failure(
                    reader.at,
                    "invalid Compact DEX debug information offset",
                ));
            }
        }
        Ok(self.data_start + current as usize)
    }
}

#[derive(Debug, Clone, Copy)]
struct EncodedMethod {
    ordinal: usize,
    kind: DexMethodKind,
    offset: usize,
    size: usize,
    method_index: u32,
    access_flags: u32,
    code_item_offset: Option<usize>,
}

struct Members<'a> {
    source: DexBytes<'a>,
    data_base: usize,
    reader: Cursor<'a>,
    class_type_index: u32,
    method_table: DexTable,
    direct: usize,
    virtual_count: usize,
    ordinal: usize,
    previous: u32,
}

impl Members<'_> {
    fn total(&self) -> usize {
        self.direct + self.virtual_count
    }

    fn next(&mut self) -> ReadResult<Option<EncodedMethod>> {
        let ordinal = self.ordinal;
        if ordinal == self.total() {
            return Ok(None);
        }
        let first = ordinal == 0 || ordinal == self.direct;
        let offset = self.reader.at;
        let base = if first { 0 } else { self.previous };
        let method_index = delta_index(base, self.reader.uleb()?, first, offset)?;
        let method = self
            .method_table
            .entry(method_index as usize)
            .ok_or_else(|| failure(offset, "DEX class method index out of range"))?;
        if u32::from(self.source.u16(method)?) != self.class_type_index {
            return Err(failure(
                method,
                "DEX method owner differs from the class definition",
            ));
        }
        let access_flags = self.reader.uleb()?;
        let code_offset_field = self.reader.at;
        let code_offset = data_pointer(self.data_base, self.reader.uleb()?, code_offset_field)?;
        if (code_offset == 0) != (access_flags & (0x100 | 0x400) != 0) {
            return Err(failure(
                code_offset_field,
                "DEX method code offset disagrees with native or abstract flags",
            ));
        }
        let kind = if ordinal < self.direct {
            DexMethodKind::Direct
        } else {
            DexMethodKind::Virtual
        };
        self.ordinal += 1;
        self.previous = method_index;
        Ok(Some(EncodedMethod {
            ordinal,
            kind,
            offset,
            size: self.reader.at - offset,
            method_index,
            access_flags,
            code_item_offset: (code_offset != 0).then_some(code_offset),
        }))
    }
}

fn delta_index(previous: u32, delta: u32, first: bool, offset: usize) -> ReadResult<u32> {
    if !first && delta == 0 {
        return Err(failure(
            offset,
            "DEX encoded member indexes are not strictly increasing",
        ));
    }
    previous
        .checked_add(delta)
        .ok_or_else(|| failure(offset, "DEX encoded member index overflows"))
}

fn optional_index(value: u32) -> Option<u32> {
    (value != u32::MAX).then_some(value)
}

struct Cursor<'a> {
    bytes: DexBytes<'a>,
    at: usize,
}

impl Cursor<'_> {
    fn byte(&mut self) -> ReadResult<u8> {
        if self.at >= self.bytes.len() {
            return Err(failure(self.at, "truncated DEX data item"));
        }
        let [value] = self.bytes.array(self.at)?;
        self.at += 1;
        Ok(value)
    }

    fn require_string_end(&mut self) -> ReadResult<()> {
        if self.byte()? != 0 {
            return Err(failure(
                self.at - 1,
                "DEX string size does not match its terminator",
            ));
        }
        Ok(())
    }

    fn uleb(&mut self) -> ReadResult<u32> {
        let start = self.at;
        let mut value = 0;
        for shift in [0, 7, 14, 21, 28] {
            let byte = self.byte()?;
            if shift == 28 && byte > 0x0f {
                return Err(failure(start, "DEX ULEB128 overflows 32 bits"));
            }
            value |= u32::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        unreachable!()
    }

    fn continuation(&mut self) -> ReadResult<u16> {
        let byte = self.byte()?;
        if byte & 0xc0 != 0x80 {
            return Err(failure(self.at - 1, "invalid DEX MUTF-8 continuation byte"));
        }
        Ok(u16::from(byte & 0x3f))
    }

    fn mutf_unit(&mut self) -> ReadResult<u16> {
        let at = self.at;
        let first = u16::from(self.byte()?);
        let unit = match first {
            1..=0x7f => first,
            0xc0..=0xdf => ((first & 0x1f) << 6) | self.continuation()?,
            0xe0..=0xef => {
                ((first & 0x0f) << 12) | (self.continuation()? << 6) | self.continuation()?
            }
            _ => return Err(failure(at, "invalid DEX MUTF-8 leading byte")),
        };
        if (first == 0xc0 && unit != 0)
            || (first != 0xc0 && (0xc0..=0xdf).contains(&first) && unit < 0x80)
            || (first >= 0xe0 && unit < 0x800)
        {
            return Err(failure(at, "overlong DEX MUTF-8 encoding"));
        }
        Ok(unit)
    }
}

// Zero denotes the absence of a data item in both encodings.
fn data_pointer(base: usize, encoded: u32, at: usize) -> ReadResult<usize> {
    if encoded == 0 {
        return Ok(0);
    }
    base.checked_add(encoded as usize)
        .ok_or_else(|| failure(at, "DEX data offset overflows"))
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

#[cfg(test)]
#[path = "../tests/common/dex_fixture.rs"]
mod fixtures;

#[cfg(test)]
pub(crate) mod tests {
    pub(crate) use super::fixtures::{compact_fixture, container_fixture, fixture};
    use super::{fixtures::write_u32, *};

    fn reference_fixture(parameter_count: u8) -> Vec<u8> {
        let mut bytes = vec![0; 1200];
        bytes[..8].copy_from_slice(b"dex\n039\0");
        for (offset, value) in [
            (32, 1200),
            (36, 112),
            (40, 0x1234_5678),
            (52, 192),
            (56, 6),
            (60, 112),
            (64, 4),
            (68, 136),
            (72, 1),
            (76, 152),
            (80, 1),
            (84, 164),
            (88, 1),
            (92, 172),
            (104, 1020),
            (108, 180),
            (112, 196),
            (116, 208),
            (120, 212),
            (124, 216),
            (128, 220),
            (132, 224),
            (136, 0),
            (140, 1),
            (144, 2),
            (148, 3),
            (152, 5),
            (156, 3),
            (160, 512),
            (168, 4),
            (176, 4),
        ] {
            write_u32(&mut bytes, offset, value);
        }
        bytes[166] = 2;
        bytes[196..206].copy_from_slice(b"\x08LWidget;\0");
        bytes[208..211].copy_from_slice(b"\x01I\0");
        bytes[212..215].copy_from_slice(b"\x01J\0");
        bytes[216..220].copy_from_slice(b"\x02[J\0");
        bytes[220..223].copy_from_slice(b"\x01a\0");
        let shorty_size = usize::from(parameter_count) + 1;
        let mut shorty_offset = 225;
        bytes[224] = shorty_size as u8;
        if shorty_size >= 128 {
            bytes[224] = (shorty_size as u8 & 0x7f) | 0x80;
            bytes[225] = (shorty_size >> 7) as u8;
            shorty_offset += 1;
        }
        bytes[shorty_offset] = b'L';
        write_u32(&mut bytes, 512, u32::from(parameter_count));
        for ordinal in 0..usize::from(parameter_count) {
            let (index, shorty) = [(1, b'I'), (2, b'J'), (3, b'L')][ordinal % 3];
            bytes[516 + 2 * ordinal] = index;
            bytes[shorty_offset + 1 + ordinal] = shorty;
        }
        bytes
    }

    #[test]
    fn dalvik_reference_metadata_preserves_provenance_and_full_parameter_list() {
        let bytes = reference_fixture(255);
        let refs = DalvikReferences::parse(&bytes).unwrap();
        let field = refs.field(0, 1112).unwrap();
        assert_eq!(field.class_descriptor.value, "LWidget;");
        assert_eq!(field.descriptor.value, "J");
        assert_eq!(field.name.string_index, 4);
        assert_eq!(field.name.string_id_offset, 128);
        assert_eq!(field.name.string_data_offset, 220);
        let method = refs.method(0, 1112).unwrap();
        assert_eq!(method.class_descriptor.value, "LWidget;");
        assert_eq!(method.name.value, "a");
        assert_eq!(method.prototype.parameter_kinds.len(), 255);
        assert_eq!(
            method.prototype.parameter_kinds[252..],
            [
                DalvikValueKind::Scalar,
                DalvikValueKind::Wide,
                DalvikValueKind::Object
            ]
        );
        assert_eq!(method.prototype.return_kind, DalvikValueKind::Object);
    }

    #[test]
    fn dalvik_reference_metadata_rejects_bad_indexes_and_mismatched_shorty() {
        let mut bytes = reference_fixture(11);
        bytes[235] = b'D';
        let refs = DalvikReferences::parse(&bytes).unwrap();
        assert_eq!(
            refs.string(6, 1112).err(),
            Some("DEX string index out of range")
        );
        assert_eq!(
            refs.type_descriptor(4, 1112).err(),
            Some("DEX type index out of range")
        );
        assert_eq!(
            refs.field(1, 1112).err(),
            Some("DEX field index out of range")
        );
        assert_eq!(
            refs.method(1, 1112).err(),
            Some("DEX method index out of range")
        );
        assert_eq!(
            refs.method(0, 1112).err(),
            Some("DEX prototype shorty does not match the parameter descriptors")
        );
    }

    #[test]
    fn dalvik_reference_metadata_validates_long_descriptors_beyond_the_preview() {
        let mut bytes = reference_fixture(1);
        bytes.resize(1536, 0);
        write_u32(&mut bytes, 32, 1536);
        write_u32(&mut bytes, 104, 1536 - 180);
        write_u32(&mut bytes, 112, 1200);
        // 300 UTF-16 units consisting of the class prefix, name, and semicolon.
        bytes[1200..1203].copy_from_slice(b"\xac\x02L");
        bytes[1203..1501].fill(b'a');
        bytes[1501] = b';';
        let refs = DalvikReferences::parse(&bytes).unwrap();
        let descriptor = refs.type_descriptor(0, 1112).unwrap();
        assert_eq!(descriptor.utf16_size, 300);
        assert_eq!(descriptor.string_data_offset, 1200);
        assert_eq!(descriptor.value.len(), MAX_NAME_UNITS);
        assert!(descriptor.truncated);
        assert!(refs.method(0, 1112).is_ok());

        bytes[1501] = b'!';
        let refs = DalvikReferences::parse(&bytes).unwrap();
        assert_eq!(
            refs.type_descriptor(0, 1112).err(),
            Some("invalid DEX type descriptor")
        );

        bytes[1200..1202].copy_from_slice(b"\x81\x20");
        let refs = DalvikReferences::parse(&bytes).unwrap();
        assert_eq!(refs.type_descriptor(0, 1112).err(), Some(REFERENCE_BUDGET));
    }

    #[test]
    fn compact_dex_rebases_references_and_decodes_halfword_aligned_code() {
        let bytes = compact_fixture();
        let report = inspect(&bytes, 0, 2, 0, 2);
        assert!(report.issue.is_none(), "{:?}", report.issue);
        let class = &report.classes.unwrap().items[0];
        assert_eq!(class.descriptor.value, "LWidget;");
        assert_eq!(
            (class.class_def_offset, class.class_data_offset),
            (188, 244)
        );
        assert_eq!(class.descriptor.string_data_offset, 224);
        let matches = find_defined_methods(&bytes, "a", None, 0, 1)
            .methods
            .unwrap();
        assert_eq!(matches.items[0].definition.code_item_offset, Some(270));
        let page = method_instructions(&bytes, 0, 0, 0, 8);
        assert!(page.issue.is_none(), "{:?}", page.issue);
        let code = page.code_item.unwrap();
        assert_eq!(
            (code.instruction_bytes_offset, code.instruction_code_units),
            (274, 3)
        );
        assert_eq!(
            (code.registers_size, code.ins_size, code.debug_info_offset),
            (1, 0, 305)
        );
        assert_eq!(page.instructions.unwrap().items[1].file_offset, 278);
        assert_eq!(method_inventory(&bytes).unwrap().len(), 2);
        assert!(method_code(&bytes, 0, 1, 0, 1).code_item.is_none());
    }

    #[test]
    fn compact_dex_distinguishes_external_data_bad_ranges_and_incomplete_code() {
        let bytes = compact_fixture();
        assert_eq!(
            inspect(&bytes[..220], 0, 1, 0, 1).status,
            DexStatus::Unsupported
        );
        for end in (0..bytes.len()).filter(|&end| end != 220) {
            assert_eq!(
                inspect(&bytes[..end], 0, 1, 0, 1).status,
                DexStatus::Failed,
                "{end}"
            );
        }
        for (at, value) in [
            (32, 128),
            (36, 112),
            (52, 224),
            (108, 216),
            (132, 225),
            (128, 225),
        ] {
            let mut broken = bytes.clone();
            write_u32(&mut broken, at, value);
            assert_eq!(
                inspect(&broken, 0, 2, 0, 2).status,
                DexStatus::Failed,
                "{at}"
            );
        }
        for (at, value) in [
            (116, 224),
            (120, u32::MAX),
            (124, 224),
            (432, 4),
            (212, u32::MAX),
        ] {
            let mut broken = bytes.clone();
            write_u32(&mut broken, at, value);
            assert_eq!(
                method_code(&broken, 0, 0, 0, 1).status,
                DexStatus::Failed,
                "{at}"
            );
        }
        let mut broken = bytes.clone();
        // Move the class name out of the way so the failing read really is
        // the second extension word just before the start of the data area.
        broken.copy_within(224..234, 280);
        write_u32(&mut broken, 136, 60);
        broken[250] = 2;
        broken[224] = 0x10;
        let result = method_code(&broken, 0, 0, 0, 1);
        assert_eq!(result.status, DexStatus::Failed);
        assert_eq!(result.issue.unwrap().offset, Some(218));
        let mut broken = bytes;
        broken[272] |= 1;
        broken[268..270].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(method_code(&broken, 0, 0, 0, 1).status, DexStatus::Failed);
    }

    #[test]
    fn compact_dex_debug_blocks_bound_variable_deltas_and_reset_the_base() {
        let original = compact_fixture();
        // Extend the two method IDs to 18. Method 16 is the first entry
        // in the second block and becomes our selected definition.
        let mut bytes = vec![0; original.len() + 128];
        bytes[..188].copy_from_slice(&original[..188]);
        bytes[300..].copy_from_slice(&original[172..]);
        for (at, value) in [
            (32, 348),
            (88, 18),
            (100, 316),
            (108, 348),
            (116, 184),
            (120, 16),
            (124, 120),
        ] {
            write_u32(&mut bytes, at, value);
        }
        bytes[348 + 28] = 16;
        let base = 348 + 184;
        // Bits 0, 1, 8 and 15. The second delta is -2 encoded modulo 2^32.
        bytes[base..base + 13].copy_from_slice(&[
            0x81, 0x03, 5, 0xfe, 0xff, 0xff, 0xff, 0x0f, 4, 2, 0x00, 0x01, 42,
        ]);
        write_u32(&mut bytes, base + 20, 10);
        let files = Dex::files(&bytes).unwrap();
        let dex = &files[0];
        let compact = dex.header.compact.unwrap();
        for (method, expected) in [
            (0, 125),
            (1, 123),
            (2, 0),
            (7, 0),
            (8, 127),
            (15, 129),
            (16, 162),
            (17, 0),
        ] {
            let offset = dex.compact_debug_offset(compact, method).unwrap();
            assert_eq!(offset, if expected == 0 { 0 } else { 348 + expected });
        }
        let code = method_code(&bytes, 0, 16, 0, 1).code_item.unwrap();
        assert_eq!(code.debug_info_offset, 348 + 162);
        drop(files);

        // A big-endian mask can still refer to entries past a short block.
        // Reading them must stop before the following block's mask.
        write_u32(&mut bytes, base + 20, 8);
        let files = Dex::files(&bytes).unwrap();
        assert!(files[0].compact_debug_offset(compact, 8).is_err());
        assert_eq!(
            files[0].compact_debug_offset(compact, 1).unwrap(),
            348 + 123
        );
    }

    #[test]
    fn compact_dex_decodes_all_preheader_fields_and_lengths() {
        let mut bytes = compact_fixture();
        bytes.resize(220 + 5000, 0);
        write_u32(&mut bytes, 104, 5000);
        for (i, word) in [16u16, 32, 48, 64, 0, 2048, 0x1234, (3 << 5) | 31]
            .iter()
            .enumerate()
        {
            bytes[258 + i * 2..260 + i * 2].copy_from_slice(&word.to_le_bytes());
        }
        let page = method_code(&bytes, 0, 0, 0, 1);
        assert!(page.issue.is_none(), "{:?}", page.issue);
        let code = page.code_item.unwrap();
        assert_eq!(
            (
                code.registers_size,
                code.ins_size,
                code.outs_size,
                code.tries_size
            ),
            (115, 50, 35, 20)
        );
        assert_eq!(code.instruction_code_units, 2051);
        bytes[266] = 1; // another 65536 units are outside the data area
        assert_eq!(method_code(&bytes, 0, 0, 0, 1).status, DexStatus::Failed);
    }

    #[test]
    fn every_standard_dex_version_reaches_the_method_decoder() {
        for version in [b"035", b"037", b"038", b"039", b"040"] {
            let mut bytes = fixture();
            bytes[4..7].copy_from_slice(version);
            let decoded = method_instructions(&bytes, 0, 0, 0, 8);
            assert!(decoded.issue.is_none(), "{version:?}: {:?}", decoded.issue);
            assert_eq!(decoded.code_item.unwrap().instruction_code_units, 3);
        }
    }

    #[test]
    fn dex041_shared_data_and_repeated_method_ids_use_the_owning_header() {
        let bytes = container_fixture();
        let info = inspect(&bytes, 0, 1, 1, 2);
        assert!(info.issue.is_none(), "{:?}", info.issue);
        let classes = info.classes.unwrap();
        assert_eq!((classes.total, classes.next_start), (2, Some(1)));
        assert_eq!(classes.items[0].descriptor.value, "LWidget;");
        let methods = info.methods.unwrap();
        assert_eq!((methods.total, methods.next_start), (4, Some(3)));
        assert_eq!(methods.items[0].index, 1);
        assert_eq!(methods.items[1].index, 0);
        assert_eq!(methods.items[1].class_descriptor.value, "LGidget;");
        let found = find_defined_methods(&bytes, "a", None, 0, 1)
            .methods
            .unwrap();
        assert_eq!((found.total, found.next_start), (2, Some(1)));
        assert_eq!(
            found.items[0].definition.method.name.string_data_offset,
            601
        );
        let second = find_defined_methods(&bytes, "a", None, 1, 1)
            .methods
            .unwrap();
        assert_eq!(
            (second.items[0].class_index, second.items[0].method_index),
            (1, 0)
        );
        assert_eq!(class_methods(&bytes, 1, 0, 8).class.unwrap().index, 1);
        assert_eq!(
            method_code(&bytes, 1, 0, 0, 8)
                .code_item
                .unwrap()
                .instruction_bytes_offset,
            636
        );
        assert_eq!(
            method_inventory(&bytes)
                .unwrap()
                .iter()
                .map(DexMethodLocator::selector)
                .collect::<Vec<_>>(),
            [(0, 0), (0, 1), (1, 0), (1, 1)]
        );
    }

    #[test]
    fn dex041_checks_physical_offsets_and_ignores_obsolete_data_bounds() {
        let mut bytes = container_fixture();
        // These fields carry no bounds in 041. Even their sum can overflow.
        write_u32(&mut bytes, 104, u32::MAX);
        write_u32(&mut bytes, 108, u32::MAX);
        let second = inspect(&bytes, 1, 1, 0, 0);
        let headers = second.logical_headers.unwrap();
        assert_eq!((headers.total, headers.next_start), (2, None));
        let position = headers.items[0].container.unwrap();
        assert_eq!(
            (position.header_offset, position.container_size),
            (384, 768)
        );
        assert_eq!(
            (position.first_class_index, position.first_method_ordinal),
            (1, 2)
        );
        assert_eq!(
            second.classes.unwrap().items[0].dex_header_offset,
            Some(384)
        );
        assert_eq!(
            DalvikReferences::at_header(&bytes, Some(0))
                .unwrap()
                .data_bounds(236),
            120..260
        );
        for (at, value) in [
            (32, 0),
            (32, 116),
            (32, 383),
            (32, u32::MAX),
            (36, 112),
            (112, 384),
            (116, 4),
            (384, 0),
            (384 + 32, 0),
            (384 + 32, 388),
            (384 + 112, 384),
            (384 + 116, 0),
            (384 + 52, 260),
            (384 + 60, 120),
            (384 + 60, 384),
            (384 + 68, 384 + 120),
            (384 + 100, u32::MAX - 3),
        ] {
            let mut broken = bytes.clone();
            write_u32(&mut broken, at, value);
            let report = inspect(&broken, 0, 1, 0, 1);
            assert_eq!(report.status, DexStatus::Failed, "{at} {value}");
            assert!(report.issue.is_some());
            assert!(method_inventory(&broken).is_err());
        }
        // A reference from the second pool to the first is a backward
        // reference even if its bytes are a valid string in that other file.
        write_u32(&mut bytes, 384 + 120, 204);
        assert_eq!(class_methods(&bytes, 1, 0, 2).status, DexStatus::Failed);
        assert!(class_methods(&bytes, 0, 0, 2).issue.is_none());
        assert_eq!(
            method_code(&bytes, usize::MAX, 0, 0, 1).status,
            DexStatus::Failed
        );
    }

    #[test]
    fn dex041_rejects_intersections_with_another_logical_files_fixed_sections() {
        for (at, value) in [(60, 384), (60, 384 + 136), (52, 384), (52, 384 + 204 - 4)] {
            let mut bytes = container_fixture();
            write_u32(&mut bytes, at, value);
            assert_eq!(
                inspect(&bytes, 0, 0, 0, 0).status,
                DexStatus::Failed,
                "{at} {value}"
            );
        }
        let mut bytes = container_fixture();
        // A class list that looks empty only because it points into the
        // zeroed checksum field of the next header must not pass inventory.
        write_u32(&mut bytes, 196, 384 + 8);
        assert!(method_inventory(&bytes).is_err());
        let mut bytes = container_fixture();
        // A string that starts in data but borrows its last byte and zero
        // terminator from the following map is not a valid item.
        write_u32(&mut bytes, 120, 259);
        bytes[259] = 1;
        assert_eq!(inspect(&bytes, 0, 1, 0, 0).status, DexStatus::Failed);
        let mut bytes = container_fixture();
        // The body also cannot consume the following map.
        write_u32(&mut bytes, 248, 6);
        let inventory = method_inventory(&bytes).unwrap();
        assert_eq!(method_code(&bytes, 0, 0, 0, 1).status, DexStatus::Failed);
        assert_eq!(
            located_method_code((&bytes).into(), &inventory[0]).status,
            DexStatus::Failed
        );
        let mut shared = container_fixture();
        // Genuine shared table of the same type, with data beyond it.
        write_u32(&mut shared, 60, 384 + 120);
        assert!(inspect(&shared, 0, 2, 0, 4).issue.is_none());
        assert_eq!(method_inventory(&shared).unwrap().len(), 4);
    }

    #[test]
    fn dex041_bounds_header_walk_and_keeps_single_header_coordinates() {
        let mut one = container_fixture();
        one.truncate(384);
        write_u32(&mut one, 112, 384);
        write_u32(&mut one, 128, 217);
        assert_eq!(method_inventory(&one).unwrap().len(), 2);
        for end in 0..one.len() {
            assert_eq!(inspect(&one[..end], 0, 1, 0, 1).status, DexStatus::Failed);
        }
        let mut many = one.repeat(MAX_LOGICAL_FILES + 1);
        let size = many.len() as u32;
        for (index, file) in many.chunks_exact_mut(384).enumerate() {
            let offset = index as u32 * 384;
            write_u32(file, 112, size);
            write_u32(file, 116, offset);
            for at in [52, 60, 68, 76, 92, 100] {
                write_u32(file, at, offset + read_u32(file, at));
            }
        }
        let report = inspect(&many, 0, 1, 0, 1);
        assert_eq!(report.status, DexStatus::Unsupported);
        assert_eq!(report.issue.unwrap().offset, Some(MAX_LOGICAL_FILES * 384));
    }

    #[test]
    fn dex041_jni_proof_checks_owners_across_all_local_type_pools() {
        let mut bytes = container_fixture();
        let result = jni_class_methods(&bytes, 1, 1).unwrap();
        let declaration = result.declaration.unwrap();
        assert_eq!(declaration.method.class_descriptor.value, "LGidget;");
        assert_eq!(declaration.method.dex_header_offset, Some(384));
        let references =
            DalvikReferences::at_header(&bytes, declaration.method.dex_header_offset).unwrap();
        assert_eq!(
            references.method(1, 0).unwrap().class_descriptor.value,
            "LGidget;"
        );
        bytes[384 + 206] = b'W';
        assert!(matches!(
            jni_class_methods(&bytes, 1, 1),
            Err((DexStatus::Unsupported, _))
        ));
    }

    #[test]
    fn definition_checks_parameter_descriptors_beyond_the_display_preview() {
        let mut bytes = reference_fixture(10);
        let refs = DalvikReferences::parse(&bytes).unwrap();
        let method = refs.method_id(0).unwrap();
        assert_eq!(method.parameter_types.len(), MAX_PARAMETER_TYPES);
        refs.check_definition(&method).unwrap();
        bytes[516 + 2 * 9] = 2; // J instead of I
        let refs = DalvikReferences::parse(&bytes).unwrap();
        assert_eq!(
            refs.check_definition(&refs.method_id(0).unwrap())
                .unwrap_err(),
            "DEX prototype shorty does not match the parameter descriptors"
        );
    }

    #[test]
    fn pages_identifiers_defined_methods_and_code_units() {
        let bytes = fixture();
        let info = inspect(&bytes, 0, 1, 0, 1);
        assert_eq!(info.status, DexStatus::Partial);
        assert_eq!(info.header.unwrap().version, "039");
        let class = &info.classes.unwrap().items[0];
        assert_eq!(class.descriptor.value, "LWidget;");
        assert_eq!(
            (class.class_def_offset, class.class_data_offset),
            (164, 216)
        );
        let ids = info.methods.unwrap();
        assert_eq!(ids.next_start, Some(1));
        assert_eq!(ids.items[0].name.value, "a");
        assert_eq!(ids.items[0].return_descriptor.value, "V");
        let defined = class_methods(&bytes, 0, 1, 1).methods.unwrap();
        assert_eq!(defined.total, 2);
        assert_eq!(defined.next_start, None);
        assert_eq!(defined.items[0].kind, DexMethodKind::Virtual);
        assert_eq!(defined.items[0].encoded_method_offset, 224);
        assert_eq!(defined.items[0].method.name.value, "b");
        let native = method_code(&bytes, 0, 1, 0, 10);
        assert_eq!(native.status, DexStatus::Partial);
        assert!(native.method.unwrap().code_item_offset.is_none());
        assert!(native.units.is_none());

        let code = method_code(&bytes, 0, 0, 1, 1);
        let header = code.code_item.unwrap();
        assert_eq!((header.offset, header.instruction_bytes_offset), (228, 244));
        let first = code.units.unwrap();
        assert_eq!(first.items, [0]);
        assert_eq!(first.next_start, Some(2));
        let last = method_code(&bytes, 0, 0, 2, usize::MAX).units.unwrap();
        assert_eq!(last.items, [0x0e]);
        assert_eq!(last.next_start, None);
    }

    #[test]
    fn exact_method_lookup_returns_defined_selectors_and_pages_same_name_matches() {
        let mut bytes = fixture();
        let lookup = |bytes: &[u8], name, class, start| {
            let result = find_defined_methods(bytes, name, class, start, 1);
            assert_eq!(result.status, DexStatus::Partial, "{:?}", result.issue);
            assert!(result.issue.is_none());
            result.methods.unwrap()
        };
        let first = lookup(&bytes, "a", Some("LWidget;"), 0);
        assert_eq!(first.total, 1);
        assert_eq!(first.next_start, None);
        assert_eq!(
            (first.items[0].class_index, first.items[0].method_index),
            (0, 0)
        );
        assert_eq!(first.items[0].definition.code_item_offset, Some(228));
        assert_eq!(
            first.items[0].definition.method.return_descriptor.value,
            "V"
        );
        assert_eq!(lookup(&bytes, "A", None, 0).total, 0);
        assert_eq!(lookup(&bytes, "a", Some("LUnrelated;"), 0).total, 0);
        assert!(
            lookup(&bytes, "b", None, 0).items[0]
                .definition
                .code_item_offset
                .is_none()
        );

        // Both observed method IDs now have the same name.
        write_u32(&mut bytes, 160, 2);
        let first = lookup(&bytes, "a", None, 0);
        assert_eq!((first.total, first.next_start), (2, Some(1)));
        let second = lookup(&bytes, "a", None, 1);
        assert_eq!((second.total, second.next_start), (2, None));
        assert_eq!(second.items[0].method_index, 1);
        assert!(lookup(&bytes, "a", None, usize::MAX).items.is_empty());

        // Remove the virtual definition; the same-named ID remains present.
        bytes[219] = 0;
        let defined = lookup(&bytes, "a", None, 0);
        assert_eq!(defined.total, 1);
        assert_eq!(defined.items[0].method_index, 0);
        assert_eq!(inspect(&bytes, 0, 0, 0, 2).methods.unwrap().total, 2);

        let mut malformed = fixture();
        malformed[211] = b'!';
        let rejected = find_defined_methods(&malformed, "a", None, 0, 1);
        assert_eq!(rejected.status, DexStatus::Failed);
        assert_eq!(rejected.issue.unwrap().offset, Some(211));
        assert!(rejected.methods.is_none());
        assert_eq!(lookup(&malformed, "aa", None, 0).total, 0);
    }

    #[test]
    fn inventories_sorted_selectors_and_preserves_targeted_instruction_diagnostics() {
        let mut sorted = fixture();
        sorted[220] = 1;
        sorted[224] = 0;
        assert_eq!(
            method_inventory(&sorted)
                .unwrap()
                .iter()
                .map(DexMethodLocator::selector)
                .collect::<Vec<_>>(),
            [(0, 0), (0, 1)]
        );

        let mut duplicate = sorted.clone();
        duplicate[224] = 1;
        assert_eq!(
            method_inventory(&duplicate).unwrap_err(),
            failure(224, "duplicate DEX encoded method in class definition")
        );

        let direct = method_code(&duplicate, 0, 1, 0, 1);
        assert_eq!(direct.status, DexStatus::Failed);
        assert_eq!(direct.issue.unwrap().offset, Some(224));

        let mut invalid_size = fixture();
        write_u32(&mut invalid_size, 240, u32::MAX);
        let mut invalid_opcode = fixture();
        invalid_opcode[246] = 0xe3;
        let mut invalid_offset = fixture();
        invalid_offset[222] = 0xe5;
        for bytes in [
            fixture(),
            sorted,
            invalid_size,
            invalid_opcode,
            invalid_offset,
        ] {
            for locator in method_inventory(&bytes).unwrap() {
                let (class_index, method_index) = locator.selector();
                for max_rows in [0, 1, 3, 10] {
                    let mut targeted_rows = Vec::new();
                    let targeted = visit_method(
                        &bytes,
                        class_index as usize,
                        method_index,
                        ArrayWidthCheck::Reference,
                        Some(max_rows),
                        |row| {
                            targeted_rows.push(row);
                            Ok::<(), ()>(())
                        },
                    )
                    .unwrap();
                    let mut located_rows = Vec::new();
                    let located = visit_located_method(
                        &bytes,
                        &locator,
                        ArrayWidthCheck::Reference,
                        max_rows,
                        |row| {
                            located_rows.push(row);
                            Ok::<(), ()>(())
                        },
                    )
                    .unwrap();
                    assert_eq!(
                        serde_json::to_value((targeted, targeted_rows)).unwrap(),
                        serde_json::to_value((located, located_rows)).unwrap()
                    );
                }
            }
        }
    }

    #[test]
    fn differentiates_unsupported_and_invalid_inputs() {
        assert!(recognizes(b"cdex001\0"));
        assert_eq!(inspect(b"dex\n041\0", 0, 1, 0, 1).status, DexStatus::Failed);
        assert_eq!(inspect(b"cdex001\0", 0, 1, 0, 1).status, DexStatus::Failed);
        for magic in [b"cdex002\0", b"dex\n999\0"] {
            assert_eq!(inspect(magic, 0, 1, 0, 1).status, DexStatus::Unsupported);
        }
        let mut bytes = fixture();
        write_u32(&mut bytes, 40, 0x7856_3412);
        assert_eq!(inspect(&bytes, 0, 1, 0, 1).status, DexStatus::Unsupported);

        let bytes = fixture();
        for end in 0..bytes.len() {
            assert_eq!(inspect(&bytes[..end], 0, 1, 0, 1).status, DexStatus::Failed);
        }
        let mut bytes = fixture();
        write_u32(&mut bytes, 60, u32::MAX);
        assert_eq!(inspect(&bytes, 0, 1, 0, 1).status, DexStatus::Failed);
        let mut bytes = fixture();
        write_u32(&mut bytes, 240, u32::MAX);
        let malformed = method_code(&bytes, 0, 0, 0, 10);
        assert_eq!(malformed.status, DexStatus::Failed);
        assert_eq!(malformed.issue.unwrap().offset, Some(240));
        assert!(malformed.units.is_none());
    }

    #[test]
    fn handles_modified_utf8_and_rejects_overflowing_uleb() {
        let mut reader = Cursor {
            bytes: (&[0xc0, 0x80, 0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80]).into(),
            at: 0,
        };
        let units = [
            reader.mutf_unit().unwrap(),
            reader.mutf_unit().unwrap(),
            reader.mutf_unit().unwrap(),
        ];
        assert_eq!(String::from_utf16(&units).unwrap(), "\0😀");
        let mut reader = Cursor {
            bytes: (&[0xff, 0xff, 0xff, 0xff, 0x10]).into(),
            at: 0,
        };
        assert_eq!(reader.uleb().unwrap_err().0, DexStatus::Failed);
    }
}
