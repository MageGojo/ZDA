// Modified by apizero for ZDA. See NOTICE.
//! Evidence for a selected conventional JNI export. Runtime registration and
//! class-loader selection are outside the static proof.

use crate::android_jni_ioctl::{self, AndroidIoctlEvidence};
use crate::dex::{self, DalvikReferences, DexDefinedMethod, DexMethodId, DexName, DexStatus};
use object::read::elf::{FileHeader, ProgramHeader, SectionHeader, Sym};
use object::{LittleEndian, ReadRef, elf};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

const MAX_ELF_BYTES: usize = 64 * 1024 * 1024;
const MAX_TABLE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SECTIONS: u16 = 4096;
const MAX_SEGMENTS: u16 = 1024;

pub struct BindingInput<'a> {
    pub dex_member: &'a str,
    pub elf_member: &'a str,
    pub class_index: usize,
    pub method_index: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingStatus {
    Complete,
    Unsupported,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeResolution {
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BindingEvidence {
    /// Complete covers only the selected static declaration, loader, and export.
    pub status: BindingStatus,
    pub diagnostic: Option<String>,
    pub runtime_resolution: RuntimeResolution,
    pub declaration: Option<DeclaredSignature>,
    pub loader: Option<LoaderEvidence>,
    pub candidate: Option<NativeCandidate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub android_ioctl: Option<AndroidIoctlEvidence>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeclaredSignature {
    pub class_index: usize,
    pub class_def_offset: usize,
    pub method: DexDefinedMethod,
    pub prototype: String,
    pub return_type: String,
    pub jni_signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoaderEvidence {
    pub method_index: u32,
    /// Version 1 retained the initializer index without its checked prototype.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initializer: Option<DexMethodId>,
    pub library: String,
    pub code_file_offset: usize,
    pub code_bytes: Vec<u8>,
    pub literal: DexName,
    pub callee: DexMethodId,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeCandidate {
    pub abi: String,
    pub symbol: String,
    /// Code address normalized for the native analysis entry.
    pub address: String,
    /// Original ELF value when ARM bit zero selects Thumb at the entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_value: Option<String>,
    pub size: u64,
    pub symbol_file_offset: u64,
    pub symbol_name_file_offset: u64,
    pub code_file_offset: u64,
    pub entry_bytes: Vec<u8>,
}

struct Refusal(BindingStatus, &'static str);

fn unsupported(reason: &'static str) -> Refusal {
    Refusal(BindingStatus::Unsupported, reason)
}

fn failed(reason: &'static str) -> Refusal {
    Refusal(BindingStatus::Failed, reason)
}

/// Build evidence from the selected, already verified DEX and ELF bytes.
/// The caller authenticates archive origins and ensures both members share
/// the same parent. A complete result does not select a runtime implementation.
pub fn build<'a>(
    dex_bytes: impl Into<dex::DexBytes<'a>>,
    elf_bytes: &[u8],
    input: BindingInput<'_>,
) -> BindingEvidence {
    if elf_bytes.len() > MAX_ELF_BYTES {
        return unbound().refused(unsupported("selected JNI input exceeds the byte budget"));
    }
    prepare(
        dex_bytes.into(),
        input.dex_member,
        input.class_index,
        input.method_index,
    )
    .bind(elf_bytes, input.elf_member)
}

fn unbound() -> BindingEvidence {
    BindingEvidence {
        status: BindingStatus::Unsupported,
        diagnostic: None,
        runtime_resolution: RuntimeResolution::Unknown,
        declaration: None,
        loader: None,
        candidate: None,
        android_ioctl: None,
    }
}

impl BindingEvidence {
    fn refused(mut self, Refusal(status, reason): Refusal) -> Self {
        self.status = status;
        self.diagnostic = Some(reason.into());
        self
    }
}

/// One checked declaration may have an export in several ABI libraries.
/// Only a matched ELF export can promote the evidence to complete.
pub(crate) struct Prepared {
    pub(crate) evidence: BindingEvidence,
    names: Option<ExportNames>,
}

impl Prepared {
    pub(crate) fn bind(&self, elf_bytes: &[u8], member: &str) -> BindingEvidence {
        let mut evidence = self.evidence.clone();
        let (Some(names), Some(loader)) = (&self.names, &evidence.loader) else {
            return evidence;
        };
        if elf_bytes.len() > MAX_ELF_BYTES {
            return evidence.refused(unsupported("selected JNI input exceeds the byte budget"));
        }
        let found = selected_abi(member, &loader.library)
            .and_then(|(abi, machine)| export_at(elf_bytes, abi, machine, names.clone()));
        match found {
            Ok(candidate) => {
                evidence.android_ioctl = android_jni_ioctl::prove(elf_bytes, &candidate);
                evidence.candidate = Some(candidate);
                evidence.status = BindingStatus::Complete;
                evidence
            }
            Err(reason) => evidence.refused(reason),
        }
    }
}

pub(crate) fn prepare(
    dex_bytes: dex::DexBytes<'_>,
    dex_member: &str,
    class_index: usize,
    method_index: u32,
) -> Prepared {
    let mut evidence = unbound();
    match build_selected(
        dex_bytes,
        dex_member,
        class_index,
        method_index,
        &mut evidence,
    ) {
        Ok(names) => Prepared {
            evidence,
            names: Some(names),
        },
        Err(reason) => Prepared {
            evidence: evidence.refused(reason),
            names: None,
        },
    }
}

fn canonical_dex_member(member: &str) -> bool {
    crate::artifact::apk_dex_ordinal(member).is_some()
}

fn build_selected(
    dex_bytes: dex::DexBytes<'_>,
    dex_member: &str,
    class_index: usize,
    method_index: u32,
    evidence: &mut BindingEvidence,
) -> Result<ExportNames, Refusal> {
    if dex_bytes.len() as u64 > dex::FORMAT_BYTES {
        return Err(unsupported("selected JNI input exceeds the byte budget"));
    }
    if !canonical_dex_member(dex_member) {
        return Err(unsupported("expected a canonical root classes*.dex member"));
    }
    let class = dex::jni_class_methods(dex_bytes, class_index, method_index).map_err(
        |(status, issue)| match status {
            DexStatus::Unsupported => unsupported(issue.message),
            _ => failed(issue.message),
        },
    )?;
    let chosen = class
        .declaration
        .as_ref()
        .ok_or_else(|| unsupported("selected method ID is absent from the declaring class"))?;
    if chosen.access_flags & 0x100 == 0 {
        return Err(unsupported("selected DEX declaration lacks ACC_NATIVE"));
    }
    if chosen.code_item_offset.is_some() || chosen.access_flags & 0x400 != 0 {
        return Err(failed(
            "native declaration has conflicting code or access flags",
        ));
    }

    let refs =
        DalvikReferences::at_header(dex_bytes, chosen.method.dex_header_offset).map_err(failed)?;
    refs.method(method_index, chosen.encoded_method_offset)
        .map_err(failed)?;
    let declaration = declared_signature(class_index, class.class_def_offset, chosen)?;
    let method_name = &chosen.method.name.value;
    let class_name = &chosen.method.class_descriptor.value;
    evidence.declaration = Some(declaration);
    let short = named_export(class_name, method_name)
        .ok_or_else(|| unsupported("unsupported JNI class or method spelling"))?;
    let long = long_export(&short, &chosen.method);
    let names = ExportNames {
        short,
        long,
        overloaded: class.overloaded,
    };

    if class.multiple_initializers {
        return Err(unsupported("multiple class initializers are ambiguous"));
    }
    let initializer = class
        .initializer
        .as_ref()
        .ok_or_else(|| unsupported("class lacks a direct constant library initializer"))?;
    let loader = constant_loader(dex_bytes, &refs, class_index, initializer)?;
    evidence.loader = Some(loader);
    Ok(names)
}

/// The caller verifies the descriptors and shorty in the declaring pool.
/// Nested arrays are arrays of references, including int[][] and byte[][].
pub(crate) fn jni_type(descriptor: &str) -> Option<&'static str> {
    match descriptor {
        "V" => Some("void"),
        "Z" => Some("jboolean"),
        "B" => Some("jbyte"),
        "C" => Some("jchar"),
        "S" => Some("jshort"),
        "I" => Some("jint"),
        "J" => Some("jlong"),
        "F" => Some("jfloat"),
        "D" => Some("jdouble"),
        "[Z" => Some("jbooleanArray"),
        "[B" => Some("jbyteArray"),
        "[C" => Some("jcharArray"),
        "[S" => Some("jshortArray"),
        "[I" => Some("jintArray"),
        "[J" => Some("jlongArray"),
        "[F" => Some("jfloatArray"),
        "[D" => Some("jdoubleArray"),
        "Ljava/lang/String;" => Some("jstring"),
        "Ljava/lang/Class;" => Some("jclass"),
        "Ljava/lang/Throwable;" => Some("jthrowable"),
        value if value.starts_with('L') && value.ends_with(';') => Some("jobject"),
        value if value.starts_with("[L") || value.starts_with("[[") => Some("jobjectArray"),
        _ => None,
    }
}

fn full_name(value: &DexName) -> bool {
    !value.truncated && !value.lossy
}

fn declared_signature(
    class_index: usize,
    class_def_offset: usize,
    method: &DexDefinedMethod,
) -> Result<DeclaredSignature, Refusal> {
    let id = &method.method;
    if !full_name(&id.name)
        || !full_name(&id.class_descriptor)
        || !full_name(&id.return_descriptor)
        || id.parameter_count != id.parameter_types.len()
        || id.parameter_types.iter().any(|p| !full_name(&p.descriptor))
    {
        return Err(unsupported("incomplete DEX prototype or name"));
    }
    let ret = jni_type(&id.return_descriptor.value)
        .ok_or_else(|| unsupported("unrecognized JNI return type"))?;
    let mut parameters = vec!["JNIEnv*"];
    parameters.push(if method.access_flags & 8 != 0 {
        "jclass"
    } else {
        "jobject"
    });
    let mut prototype = String::from("(");
    for parameter in &id.parameter_types {
        let descriptor = &parameter.descriptor.value;
        let kind = jni_type(descriptor)
            .filter(|_| descriptor != "V")
            .ok_or_else(|| unsupported("unrecognized JNI parameter type"))?;
        prototype.push_str(descriptor);
        parameters.push(kind);
    }
    prototype.push(')');
    prototype.push_str(&id.return_descriptor.value);
    Ok(DeclaredSignature {
        class_index,
        class_def_offset,
        method: method.clone(),
        prototype,
        return_type: ret.into(),
        jni_signature: format!("{ret} ({})", parameters.join(", ")),
    })
}

#[derive(Clone)]
struct ExportNames {
    short: String,
    long: Option<String>,
    overloaded: bool,
}

// JNI names are escaped per UTF-16 code unit. Do not admit an unescaped
// leading digit 0..3 where it could be taken as part of an escape.
fn escape_into(export: &mut String, name: &str) -> Option<()> {
    let mut after_separator = true;
    for unit in name.encode_utf16() {
        match unit {
            0x30..=0x33 if after_separator => return None,
            0x30..=0x39 | 0x41..=0x5a | 0x61..=0x7a => export.push(char::from(unit as u8)),
            0x2f => export.push('_'),
            0x5f => export.push_str("_1"),
            0x3b => export.push_str("_2"),
            0x5b => export.push_str("_3"),
            _ => write!(export, "_0{unit:04x}").ok()?,
        }
        if export.len() > 512 {
            return None;
        }
        after_separator = unit == 0x2f;
    }
    Some(())
}

fn named_export(class: &str, method: &str) -> Option<String> {
    let class = class.strip_prefix('L')?.strip_suffix(';')?;
    if class.split('/').any(str::is_empty)
        || method.is_empty()
        || method.contains(['/', ';', '[', '.', '<', '>', '\0'])
    {
        return None;
    }
    let mut name = String::from("Java_");
    escape_into(&mut name, class)?;
    name.push('_');
    escape_into(&mut name, method)?;
    Some(name)
}

fn long_export(short: &str, id: &DexMethodId) -> Option<String> {
    let mut name = format!("{short}__");
    for parameter in &id.parameter_types {
        escape_into(&mut name, &parameter.descriptor.value)?;
    }
    (name.len() <= 512).then_some(name)
}

fn constant_loader(
    bytes: dex::DexBytes<'_>,
    refs: &DalvikReferences<'_>,
    class: usize,
    initializer: &DexDefinedMethod,
) -> Result<LoaderEvidence, Refusal> {
    let m = &initializer.method;
    refs.check_definition(m).map_err(|reason| {
        if reason == dex::REFERENCE_BUDGET {
            unsupported(reason)
        } else {
            failed(reason)
        }
    })?;
    if !matches!(initializer.kind, dex::DexMethodKind::Direct)
        || initializer.access_flags & 0x10008 != 0x10008
        || m.parameter_count != 0
        || m.return_descriptor.value != "V"
    {
        return Err(unsupported(
            "class initializer does not have the expected static prototype",
        ));
    }
    let page = dex::method_instructions(bytes, class, m.index, 0, 8);
    if let Some(issue) = page.issue {
        return Err(match page.status {
            DexStatus::Unsupported => unsupported(issue.message),
            _ => failed(issue.message),
        });
    }
    let item = page
        .code_item
        .ok_or_else(|| unsupported("class initializer has no DEX code"))?;
    let raw = page
        .instructions
        .ok_or_else(|| unsupported("class initializer has no decoded DEX instructions"))?;
    let [literal, invoke, ret] = raw.items.as_slice() else {
        return Err(unsupported(
            "class initializer is outside the literal-load proof",
        ));
    };
    if raw.next_unit_start.is_some()
        || raw.total_code_units != item.instruction_code_units
        || item.tries_size != 0
        || item.ins_size != 0
        || item.outs_size == 0
        || !matches!(literal.opcode_unit as u8, 0x1a | 0x1b)
        || ret.opcode_unit != 0x000e
    {
        return Err(unsupported(
            "class initializer is outside the literal-load proof",
        ));
    }
    let register = literal.opcode_unit >> 8;
    let args = bytes
        .u16(invoke.file_offset + 4)
        .map_err(|_| failed("missing Dalvik invoke register bytes"))?;
    let same_register = match invoke.opcode_unit as u8 {
        0x71 => (invoke.opcode_unit >> 12) == 1 && (args & 15) == register,
        0x77 => (invoke.opcode_unit >> 8) == 1 && args == register,
        _ => false,
    };
    if !same_register || register >= item.registers_size {
        return Err(unsupported(
            "library literal does not flow into one static invoke argument",
        ));
    }
    let name_index = literal
        .index
        .as_ref()
        .filter(|index| matches!(index.kind, dex::DexIndexKind::String))
        .ok_or_else(|| failed("missing original Dalvik loader string index"))?;
    let target_index = invoke
        .index
        .as_ref()
        .filter(|index| matches!(index.kind, dex::DexIndexKind::Method))
        .ok_or_else(|| failed("missing original Dalvik loader method index"))?;
    let literal = refs
        .string(name_index.value, literal.file_offset)
        .map_err(failed)?;
    let callee = refs.method_id(target_index.value).map_err(failed)?;
    refs.method(callee.index, invoke.file_offset)
        .map_err(failed)?;
    if callee.class_descriptor.value != "Ljava/lang/System;"
        || callee.name.value != "loadLibrary"
        || callee.return_descriptor.value != "V"
        || callee.parameter_count != 1
        || callee.parameter_types[0].descriptor.value != "Ljava/lang/String;"
    {
        return Err(unsupported(
            "literal invoke is not System.loadLibrary(String): void",
        ));
    }
    if !full_name(&literal)
        || literal.value.is_empty()
        || literal.value.len() > 128
        || !literal
            .value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(unsupported(
            "library name is outside the exact literal proof",
        ));
    }
    let code_start = item.instruction_bytes_offset;
    let code_end = code_start + 2 * item.instruction_code_units;
    Ok(LoaderEvidence {
        method_index: m.index,
        initializer: Some(m.clone()),
        library: literal.value.clone(),
        code_file_offset: code_start,
        code_bytes: bytes
            .window(code_start..code_end)
            .map_err(|(_, issue)| failed(issue.message))?
            .into_owned(),
        literal,
        callee,
    })
}

fn selected_abi<'a>(member: &'a str, library: &str) -> Result<(&'a str, elf::Machine), Refusal> {
    let (abi, filename) = member
        .strip_prefix("lib/")
        .and_then(|member| member.split_once('/'))
        .ok_or_else(|| unsupported("expected an exact lib/<ABI>/lib<name>.so member"))?;
    if filename != format!("lib{library}.so") {
        return Err(unsupported(
            "ELF member does not match the exact library literal",
        ));
    }
    abi_machine(abi)
        .map(|m| (abi, m))
        .ok_or_else(|| unsupported("ABI is outside the selected static JNI proof"))
}

pub(crate) fn abi_machine(abi: &str) -> Option<elf::Machine> {
    match abi {
        "arm64-v8a" => Some(elf::EM_AARCH64),
        "armeabi-v7a" => Some(elf::EM_ARM),
        "x86" => Some(elf::EM_386),
        "x86_64" => Some(elf::EM_X86_64),
        _ => None,
    }
}

fn export_at(
    bytes: &[u8],
    abi: &str,
    machine: elf::Machine,
    names: ExportNames,
) -> Result<NativeCandidate, Refusal> {
    match (machine, bytes.get(..6)) {
        (elf::EM_ARM | elf::EM_386, Some(b"\x7fELF\x01\x01")) => {
            elf_export::<elf::FileHeader32<LittleEndian>>(bytes, abi, machine, names)
        }
        (elf::EM_AARCH64 | elf::EM_X86_64, Some(b"\x7fELF\x02\x01")) => {
            elf_export::<elf::FileHeader64<LittleEndian>>(bytes, abi, machine, names)
        }
        _ => Err(unsupported(
            "ELF class or byte order does not match the selected ABI",
        )),
    }
}

fn elf_export<Elf: FileHeader<Endian = LittleEndian>>(
    bytes: &[u8],
    abi: &str,
    machine: elf::Machine,
    names: ExportNames,
) -> Result<NativeCandidate, Refusal> {
    let endian = LittleEndian;
    let header = Elf::parse(bytes).map_err(|_| failed("invalid ELF header"))?;
    if !header.is_little_endian()
        || header.e_machine(endian) != machine
        || header.e_type(endian) != elf::ET_DYN
    {
        return Err(unsupported(
            "ELF machine, byte order, or type does not match the selected ABI",
        ));
    }
    if !(1..=MAX_SECTIONS).contains(&header.e_shnum(endian))
        || !(1..=MAX_SEGMENTS).contains(&header.e_phnum(endian))
    {
        return Err(unsupported(
            "ELF tables are absent or exceed the JNI proof limits",
        ));
    }
    let sections = header
        .section_headers(endian, bytes)
        .map_err(|_| failed("invalid ELF section table"))?;
    let mut dynsym = sections
        .iter()
        .enumerate()
        .filter(|(_, section)| section.sh_type(endian) == elf::SHT_DYNSYM);
    let (table_index, table) = dynsym
        .next()
        .ok_or_else(|| unsupported("ELF has no original dynamic symbol table"))?;
    if dynsym.next().is_some() {
        return Err(unsupported("ELF contains multiple dynamic symbol tables"));
    }
    let strings = sections
        .get(table.sh_link(endian) as usize)
        .filter(|section| section.sh_type(endian) == elf::SHT_STRTAB)
        .ok_or_else(|| failed("invalid dynamic symbol string table"))?;
    let table_size: u64 = table.sh_size(endian).into();
    let names_size: u64 = strings.sh_size(endian).into();
    let table_offset: u64 = table.sh_offset(endian).into();
    let names_offset: u64 = strings.sh_offset(endian).into();
    if table_size > MAX_TABLE_BYTES || names_size > MAX_TABLE_BYTES {
        return Err(unsupported(
            "ELF dynamic symbol or string table exceeds the JNI proof limit",
        ));
    }
    let row_size = std::mem::size_of::<Elf::Sym>() as u64;
    if table.sh_entsize(endian).into() != row_size || !table_size.is_multiple_of(row_size) {
        return Err(failed("invalid dynamic symbol entry size"));
    }
    let rows = bytes
        .read_slice_at::<Elf::Sym>(table_offset, (table_size / row_size) as usize)
        .map_err(|_| failed("invalid original dynamic symbol bytes"))?;
    let string_bytes = bytes
        .read_bytes_at(names_offset, names_size)
        .map_err(|_| failed("invalid original dynamic string bytes"))?;
    let mut short = None;
    let mut long = None;
    let mut duplicate_long = false;
    for (index, symbol) in rows.iter().enumerate() {
        let name_index = symbol.st_name(endian) as usize;
        let rest = string_bytes
            .get(name_index..)
            .filter(|rest| !rest.is_empty())
            .ok_or_else(|| failed("invalid dynamic symbol name offset"))?;
        let exact = |name: &str| {
            rest.strip_prefix(name.as_bytes())
                .is_some_and(|suffix| suffix.first() == Some(&0))
        };
        let value = (index, name_index, symbol);
        if exact(&names.short) {
            if short.replace(value).is_some() || names.overloaded {
                return Err(unsupported("ambiguous exact JNI short name"));
            }
        } else if names.long.as_deref().is_some_and(exact) {
            duplicate_long |= long.replace(value).is_some();
        }
    }
    // The VM attempts the short spelling before the parameter-qualified
    // one. Ambiguity at the preferred spelling cannot be resolved statically.
    let (name, (index, name_index, symbol)) = match (short, long, names.long) {
        (Some(found), _, _) => (names.short, found),
        (None, Some(found), Some(name)) if !duplicate_long => (name, found),
        (None, Some(_), _) => return Err(unsupported("ambiguous exact JNI long name")),
        (None, None, None) => return Err(unsupported("JNI long name exceeds the proof limits")),
        _ => return Err(unsupported("no exact JNI export in the selected library")),
    };
    let value: u64 = symbol.st_value(endian).into();
    let address = if machine == elf::EM_ARM {
        value & !1
    } else {
        value
    };
    let size: u64 = symbol.st_size(endian).into();
    let section = symbol
        .st_shndx(endian)
        .index()
        .and_then(|index| sections.get(usize::from(index)));
    if symbol.st_type() != elf::STT_FUNC
        || symbol.st_bind() != elf::STB_GLOBAL
        || symbol.st_other().visibility() != elf::STV_DEFAULT
        || symbol.st_shndx(endian) == elf::SHN_UNDEF
        || size == 0
    {
        return Err(unsupported(
            "named JNI symbol is not a defined visible global function",
        ));
    }
    let section =
        section.ok_or_else(|| unsupported("JNI export lacks an original code section"))?;
    let mut versions = sections.iter().filter(|section| {
        section.sh_type(endian) == elf::SHT_GNU_VERSYM
            && section.sh_link(endian) as usize == table_index
    });
    if let Some(version) = versions.next() {
        let version_offset: u64 = version.sh_offset(endian).into();
        let version_at = version_offset
            .checked_add(2 * index as u64)
            .filter(|_| 2 * (index as u64 + 1) <= version.sh_size(endian).into())
            .ok_or_else(|| failed("invalid JNI symbol version row"))?;
        if versions.next().is_some()
            || bytes
                .read_bytes_at(version_at, 2)
                .map_err(|_| failed("invalid JNI symbol version bytes"))?
                != [1, 0]
        {
            return Err(unsupported(
                "JNI export version or visibility is outside the proof",
            ));
        }
    }
    let flags = section.sh_flags(endian);
    let required = elf::SHF_ALLOC | elf::SHF_EXECINSTR;
    if section.sh_type(endian) != elf::SHT_PROGBITS
        || flags & required != required
        || flags.contains(elf::SHF_COMPRESSED)
    {
        return Err(unsupported(
            "JNI export is outside original executable section bytes",
        ));
    }
    let section_delta = address
        .checked_sub(section.sh_addr(endian).into())
        .filter(|delta| {
            delta
                .checked_add(size)
                .is_some_and(|end| end <= section.sh_size(endian).into())
        })
        .ok_or_else(|| unsupported("JNI symbol extent is outside its original code section"))?;
    let section_offset: u64 = section.sh_offset(endian).into();
    let code_file_offset = section_offset
        .checked_add(section_delta)
        .ok_or_else(|| failed("JNI code offset overflows"))?;
    let segments = header
        .program_headers(endian, bytes)
        .map_err(|_| failed("invalid ELF program headers"))?;
    let mut mapped = segments
        .iter()
        .filter(|seg| seg.p_type(endian) == elf::PT_LOAD && seg.p_flags(endian).contains(elf::PF_X))
        .filter_map(|seg| {
            let delta = address.checked_sub(seg.p_vaddr(endian).into())?;
            let end = delta.checked_add(size)?;
            let offset: u64 = seg.p_offset(endian).into();
            (end <= seg.p_filesz(endian).into() && end <= seg.p_memsz(endian).into())
                .then(|| offset.checked_add(delta))
                .flatten()
        });
    if mapped.next() != Some(code_file_offset) || mapped.next().is_some() {
        return Err(unsupported(
            "JNI symbol section and executable LOAD mapping disagree",
        ));
    }
    let code = bytes
        .read_bytes_at(code_file_offset, size)
        .map_err(|_| failed("truncated original JNI code bytes"))?;
    Ok(NativeCandidate {
        abi: abi.into(),
        symbol: name,
        address: format!("0x{address:x}"),
        symbol_value: (value != address).then(|| format!("0x{value:x}")),
        size,
        symbol_file_offset: table_offset + row_size * index as u64,
        symbol_name_file_offset: names_offset + name_index as u64,
        code_file_offset,
        entry_bytes: code[..code.len().min(16)].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_static_initializer_with_a_bad_shorty_cannot_prove_a_binding() {
        let mut bytes = dex::tests::fixture();
        // This prototype still returns void, but its shorty now refers to "a".
        bytes[136..140].copy_from_slice(&2u32.to_le_bytes());
        let mut init = dex::class_methods(&bytes, 0, 0, 1)
            .methods
            .unwrap()
            .items
            .remove(0);
        init.access_flags |= 0x10000;
        let refs = DalvikReferences::parse(&bytes).unwrap();
        assert!(matches!(
            constant_loader((&bytes).into(), &refs, 0, &init),
            Err(Refusal(BindingStatus::Failed, reason)) if reason.contains("shorty")
        ));
    }

    #[test]
    fn native_overloads_require_distinguishable_arguments() {
        let mut bytes = dex::tests::fixture();
        // An ordinary Java method of the same name does not need a JNI export.
        bytes[160..164].copy_from_slice(&2u32.to_le_bytes());
        assert!(!dex::jni_class_methods(&bytes, 0, 1).unwrap().overloaded);
        // Two native declarations with identical parameters would collide
        // even at the long spelling, independent of method ID and receiver.
        bytes[221..224].copy_from_slice(&[0x89, 2, 0]);
        assert!(matches!(dex::jni_class_methods(&bytes, 0, 1),
            Err((DexStatus::Unsupported, issue)) if issue.message.contains("ambiguous")));
    }

    #[test]
    fn references_arrays_and_parameter_qualified_exports_follow_jni() {
        for (descriptor, expected) in [
            ("[I", "jintArray"),
            ("[[B", "jobjectArray"),
            ("[Ljava/lang/String;", "jobjectArray"),
            ("Ljava/lang/String;", "jstring"),
            ("Ljava/lang/Class;", "jclass"),
            ("Ljava/lang/Throwable;", "jthrowable"),
            ("Ltest/Name;", "jobject"),
        ] {
            assert_eq!(jni_type(descriptor), Some(expected));
        }
        let mut name = String::new();
        escape_into(&mut name, "[Ljava/lang/String;[[B").unwrap();
        assert_eq!(name, "_3Ljava_lang_String_2_3_3B");
        assert_eq!(
            named_export("Ltest/Name;", "a_\u{1f642}").as_deref(),
            Some("Java_test_Name_a_1_0d83d_0de42")
        );
        assert!(named_export("Ltest/1Name;", "a").is_none());
        assert!(named_export("Ltest/Class;", "2a").is_none());
        assert!(named_export("Ltest/Class;", "<init>").is_none());
        assert!(named_export("Ltest/Class;", &"_".repeat(256)).is_none());
        assert!(selected_abi("lib/armeabi-v7a/libprobe.so", "probe").is_ok());
        assert!(selected_abi("lib/x86/libprobe.so", "probe").is_ok());
    }

    #[test]
    fn canonical_members_and_jni_short_names() {
        assert!(canonical_dex_member("classes14.dex"));
        assert!(canonical_dex_member("classes.dex"));
        for name in [
            "classes01.dex",
            "classes1.dex",
            "nested/classes.dex",
            "classes+.dex",
        ] {
            assert!(!canonical_dex_member(name), "{name}");
        }
        assert_eq!(
            named_export("Lcom/acme/Foo_Bar$Impl;", "f_n").as_deref(),
            Some("Java_com_acme_Foo_1Bar_00024Impl_f_1n"),
        );
        assert_ne!(
            named_export("Lone/Example;", "call"),
            named_export("Ltwo/Example;", "call"),
        );
        assert!(named_export("Linvalid;", "foo/bar").is_none());
        assert!(selected_abi("lib/arm64-v8a/libtermux.so", "termux").is_ok());
        assert!(selected_abi("lib/arm64-v8a/other/libtermux.so", "termux").is_err());
        assert!(selected_abi("lib/arm64-v8a/libnottermux.so", "termux").is_err());
    }
}
