// Modified by APIzero for ZDA. See NOTICE.
//! Objective-C and Swift metadata of an opened image, and the bounded,
//! paged answers of the `metadata` agent query (CLI `zda metadata`, MCP
//! tool `metadata`).
//!
//! Every answer labels what is observed (names, selectors, type encodings,
//! method and ivar tables, Swift descriptors: bytes of the image read by
//! the layouts of the runtimes) and what is inferred (that an IMP or a
//! Swift access function starts a function whose extent discovery infers;
//! which code sends a selector, which comes from the reference index).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{Result, ensure};
use serde_json::{Value, json};

use crate::demangle_swift::{self, Demangled};
use crate::image::Image;
use crate::macho_meta::{MachoMeta, MetaStatus, pointer_source};
use crate::objc::{self, ClassTarget, ObjcClass, ObjcMetadata, ObjcMethod};
use crate::swift::{self, SwiftMetadata};

pub const DEFAULT_LIMIT: usize = 32;
pub const MAX_LIMIT: usize = 256;
/// Longest header-and-load-commands area read.
const MAX_HEADER_BYTES: usize = 1024 * 1024;
/// Parsed images one process keeps.
const MAX_CACHED: usize = 4;

/// The metadata of one image.
pub struct ImageMetadata {
    pub meta: MachoMeta,
    pub objc: ObjcMetadata,
    pub swift: SwiftMetadata,
}

/// Which runtime's metadata names a function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedBy {
    Objc,
    Swift,
}

impl ImageMetadata {
    /// Discovery and name indexes should not turn missing runtime records
    /// into an exhaustive set of functions.
    pub(crate) fn incomplete_note(&self) -> Option<String> {
        let cut = |status: Option<MetaStatus>| status.is_some_and(|s| s != MetaStatus::Complete);
        if !cut(self.objc.status) && !cut(self.swift.status) && self.meta.warnings.is_empty() {
            return None;
        }
        let detail = self
            .meta
            .warnings
            .first()
            .or(self.objc.warnings.first())
            .or(self.swift.warnings.first())
            .map_or("some records could not be read", String::as_str);
        Some(format!("Mach-O runtime metadata is incomplete: {detail}"))
    }

    /// Functions the runtime metadata names, by address: Objective-C method
    /// IMPs and `objc_msgSend$sel` stubs, then Swift type metadata access
    /// functions and the Swift entry point at addresses Objective-C does
    /// not name. Only addresses inside an instruction section are kept.
    pub fn named_functions(&self) -> Vec<(u64, String, NamedBy)> {
        let mut out: Vec<(u64, String, NamedBy)> = self
            .objc
            .method_functions(&self.meta)
            .into_iter()
            .map(|(address, name)| (address, name, NamedBy::Objc))
            .collect();
        let objc: std::collections::HashSet<u64> = out.iter().map(|row| row.0).collect();
        let code = |address: u64| {
            self.meta.sections.iter().any(|section| {
                section.flags & 0x8000_0400 != 0
                    && address >= section.address
                    && address - section.address < section.size
            })
        };
        for (address, name) in self.swift.named_functions() {
            if code(address) && !objc.contains(&address) {
                out.push((address, name, NamedBy::Swift));
            }
        }
        out.sort_by_key(|row| row.0);
        out
    }
}

fn hex(address: u64) -> String {
    format!("0x{address:x}")
}

/// Read the metadata of a Mach-O image. `Ok(None)` for other formats.
pub fn read_image(image: &Image) -> Result<Option<ImageMetadata>, String> {
    // A dyld cache view reads its pointers through the cache slide info.
    if let Some(result) = crate::dyld_meta::read_image(image) {
        return result;
    }
    if image.info.format != "macho" {
        return Ok(None);
    }
    let header_segment = image
        .info
        .segments
        .iter()
        .filter(|segment| segment.file_size > 0)
        .min_by_key(|segment| segment.file_offset)
        .ok_or("the image has no file-backed segment")?;
    let base = header_segment.address;
    let read = |address: u64, length: usize| -> Option<Vec<u8>> {
        let mapped = image.read_mapped_bytes(address, length).ok()?;
        if image.info.encryption.as_ref().is_some_and(|r| {
            mapped.file_offset < r.file_offset.saturating_add(r.size)
                && r.file_offset < mapped.file_offset.saturating_add(length as u64)
        }) {
            return None;
        }
        Some(mapped.bytes)
    };
    let first = read(base, 32).ok_or("the Mach-O header is not readable")?;
    let commands = u32::from_le_bytes(first[20..24].try_into().unwrap_or([0; 4])) as usize;
    let end = 32_usize
        .checked_add(commands)
        .ok_or("load command size overflows")?;
    ensure_size(end)?;
    let mut header = Vec::with_capacity(end);
    while header.len() < end {
        let length = (end - header.len()).min(4096);
        let at = base
            .checked_add(header.len() as u64)
            .ok_or("load command address overflows")?;
        let chunk = read(at, length).ok_or("load commands are not readable")?;
        header.extend_from_slice(&chunk);
    }
    let mut reader = |address: u64, length: usize| read(address, length);
    let meta = MachoMeta::parse(&header, &mut reader)?;
    let fixups = image.macho_fixups();
    let pointers = pointer_source(&meta, fixups.as_deref());
    let objc = objc::parse(&meta, pointers.as_ref());
    let swift = swift::parse(&meta, pointers.as_ref());
    drop(pointers);
    Ok(Some(ImageMetadata { meta, objc, swift }))
}

fn ensure_size(size: usize) -> Result<(), String> {
    if size > MAX_HEADER_BYTES {
        return Err("Mach-O load commands exceed the metadata limit".into());
    }
    Ok(())
}

type Cached = (String, Arc<Result<Option<ImageMetadata>, String>>);

/// The metadata of a stored binary, parsed once per process.
pub fn for_binary(binary_id: &str, image: &Image) -> Arc<Result<Option<ImageMetadata>, String>> {
    static CACHE: OnceLock<Mutex<Vec<Cached>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(Vec::new()));
    if let Some((_, hit)) = cache
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .iter()
        .find(|(id, _)| id == binary_id)
    {
        return hit.clone();
    }
    let parsed = Arc::new(read_image(image));
    let mut cache = cache.lock().unwrap_or_else(|error| error.into_inner());
    if cache.len() >= MAX_CACHED {
        cache.remove(0);
    }
    cache.push((binary_id.to_owned(), parsed.clone()));
    parsed
}

/// One `metadata` request.
#[derive(Debug, Clone, Default)]
pub struct Request {
    /// summary, classes, class, categories, protocols, protocol, selectors, imp,
    /// senders, swift_types, swift_type, swift_protocols,
    /// swift_conformances, demangle.
    pub kind: String,
    /// The class, method (`-[Class sel]`), selector, Swift type or symbol
    /// the kind asks about.
    pub name: Option<String>,
    /// Case-insensitive substring filter for list kinds.
    pub filter: Option<String>,
    pub offset: usize,
    pub limit: usize,
    /// Methods shown per `classes` row. Defaults to three. Zero requests
    /// the compact class rows with counts only.
    pub methods: Option<usize>,
}

const DEFAULT_SAMPLE_METHODS: usize = 3;
const MAX_SAMPLE_METHODS: usize = 32;
const MAX_SAMPLE_SELECTOR_BYTES: usize = 256;

pub const KINDS: &[&str] = &[
    "summary",
    "classes",
    "class",
    "categories",
    "protocols",
    "protocol",
    "selectors",
    "imp",
    "senders",
    "swift_types",
    "swift_type",
    "swift_protocols",
    "swift_conformances",
    "demangle",
];

const PROVENANCE: &str = "Observed: names, selectors, type encodings, method/ivar/property/protocol tables, class and super references and Swift descriptors, read from the image by the objc4 and Swift ABI layouts. Inferred: that a method IMP or Swift access function starts a function (its extent comes from discovery) and which code sends a selector (from the reference index).";

fn status_name(status: Option<MetaStatus>) -> Value {
    match status {
        Some(status) => json!(status),
        None => json!("absent"),
    }
}

fn matches(filter: Option<&str>, text: &str) -> bool {
    filter.is_none_or(|filter| text.to_lowercase().contains(filter))
}

/// A spelling does not uniquely identify an Objective-C descriptor. Keep
/// the addresses on ambiguous pages and never splice different owners'
/// method tables together.
fn unique_objc<'a, T: 'a>(
    mut records: impl Iterator<Item = (&'a T, u64)> + Clone,
    wanted: &str,
    request: &Request,
    out: &mut Value,
) -> Option<&'a T> {
    let all = records.clone();
    let Some((first, address)) = records.next() else {
        out["status"] = json!("not_found");
        out["message"] = json!(format!(
            "no {0} named {wanted} in the {0} lists",
            request.kind
        ));
        return None;
    };
    if !records.any(|(_, other)| other != address) {
        return Some(first);
    }
    let (shown, total, next) = match_page(all, request.offset, request.limit);
    out["status"] = json!("partial");
    out["message"] = json!(format!(
        "Multiple Objective-C {} records match this name.",
        request.kind
    ));
    out["total"] = json!(total);
    out["next_offset"] = json!(next);
    out["candidates"] = shown
        .into_iter()
        .map(|(_, addr)| json!({"name":wanted,"address":hex(addr)}))
        .collect();
    None
}

/// Count every match but allocate output only for the requested page.
/// Map expensive JSON values after this step.
fn match_page<T>(
    rows: impl Iterator<Item = T>,
    offset: usize,
    limit: usize,
) -> (Vec<T>, usize, Option<usize>) {
    let mut shown = Vec::new();
    let mut total = 0;
    for row in rows {
        if total >= offset && shown.len() < limit {
            shown.push(row);
        }
        total += 1;
    }
    let end = offset.saturating_add(shown.len());
    (shown, total, (end < total).then_some(end))
}

fn preview<'a, T>(
    rows: &'a [T],
    path: &str,
    truncated: &mut serde_json::Map<String, Value>,
) -> &'a [T] {
    if rows.len() > MAX_NESTED_ROWS && truncated.len() < MAX_TRUNCATION_NOTES {
        truncated.insert(path.to_owned(), json!(rows.len()));
    }
    &rows[..rows.len().min(MAX_NESTED_ROWS)]
}

/// Nested lists kept per answer row (ivars, properties, protocols, method
/// selectors, Swift fields and vtables): one record of a hostile image
/// cannot make an answer unbounded.
pub const MAX_NESTED_ROWS: usize = MAX_LIMIT;
/// Truncation notes kept per answer.
const MAX_TRUNCATION_NOTES: usize = 32;

/// Cut every array inside `value` to [`MAX_NESTED_ROWS`] rows and note each
/// cut in `truncated` as `path: full length`.
fn cap_arrays(
    value: &mut Value,
    path: &str,
    depth: usize,
    truncated: &mut serde_json::Map<String, Value>,
) {
    if depth > 8 {
        return;
    }
    match value {
        Value::Array(rows) => {
            if rows.len() > MAX_NESTED_ROWS {
                if truncated.len() < MAX_TRUNCATION_NOTES {
                    truncated.insert(path.to_owned(), json!(rows.len()));
                }
                rows.truncate(MAX_NESTED_ROWS);
            }
            for (index, row) in rows.iter_mut().enumerate() {
                cap_arrays(row, &format!("{path}[{index}]"), depth + 1, truncated);
            }
        }
        Value::Object(fields) => {
            for (key, field) in fields.iter_mut() {
                let child = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                cap_arrays(field, &child, depth + 1, truncated);
            }
        }
        _ => {}
    }
}

fn target_json(target: &ClassTarget) -> Value {
    match target {
        ClassTarget::Local { address, name } => {
            json!({"kind": "local", "address": hex(*address), "name": name})
        }
        ClassTarget::OtherImage { address, name } => {
            json!({"kind": "other_image", "address": hex(*address), "name": name})
        }
        ClassTarget::Imported { symbol, name } => {
            json!({"kind": "imported", "symbol": symbol, "name": name})
        }
        ClassTarget::Null => json!({"kind": "none"}),
        ClassTarget::Unresolved { reason } => json!({"kind": "unresolved", "reason": reason}),
    }
}

fn method_json(class: &str, category: Option<&str>, is_class: bool, method: &ObjcMethod) -> Value {
    json!({
        "name": objc::method_name(class, category, is_class, &method.selector),
        "selector": method.selector,
        "imp": method.imp.map(hex),
        "types": method.types,
        "signature": method.signature,
    })
}

fn own_methods(class: &ObjcClass) -> impl Iterator<Item = (bool, &ObjcMethod)> {
    class
        .methods
        .instance
        .iter()
        .map(|method| (false, method))
        .chain(class.methods.class.iter().map(|method| (true, method)))
}

fn implementations(
    objc: &ObjcMetadata,
) -> impl Iterator<Item = (&str, Option<&str>, bool, &ObjcMethod)> {
    let classes = objc.classes.iter().flat_map(|c| {
        let name = c.name.as_deref().unwrap_or("?");
        own_methods(c).map(move |(is_class, m)| (name, None, is_class, m))
    });
    classes.chain(objc.categories.iter().flat_map(|c| {
        let name = c.class.name().unwrap_or("?");
        let label = c.name.as_deref();
        c.methods
            .instance
            .iter()
            .map(move |m| (name, label, false, m))
            .chain(c.methods.class.iter().map(move |m| (name, label, true, m)))
    }))
}

fn method_sample(is_class: bool, method: &ObjcMethod) -> Value {
    let end = method
        .selector
        .floor_char_boundary(MAX_SAMPLE_SELECTOR_BYTES);
    let mut row = json!({
        "selector": &method.selector[..end],
        "imp": method.imp.map(hex),
    });
    if is_class {
        row["class_method"] = json!(true);
    }
    if end < method.selector.len() {
        row["selector_truncated"] = json!(true);
    }
    row
}

fn class_row(class: &ObjcClass) -> Value {
    json!({
        "name": class.name,
        "address": hex(class.address),
        "superclass": class.superclass.name(),
        "instance_methods": class.methods.instance.len(),
        "class_methods": class.methods.class.len(),
        "ivars": class.ivars.len(),
        "properties": class.properties.len(),
        "protocols": class.protocols.len(),
        "swift_class": class.swift,
        "status": class.status,
    })
}

/// Parse `-[Class sel]`, `+[Class sel]` or `-[Class(Category) sel]`.
pub fn parse_method_name(text: &str) -> Option<(bool, &str, Option<&str>, &str)> {
    let is_class = match text.as_bytes().first()? {
        b'-' => false,
        b'+' => true,
        _ => return None,
    };
    let inner = text.get(1..)?.strip_prefix('[')?.strip_suffix(']')?;
    let (owner, selector) = inner.split_once(' ')?;
    let (class, category) = match owner.split_once('(') {
        Some((class, rest)) => (class, Some(rest.strip_suffix(')')?)),
        None => (owner, None),
    };
    Some((is_class, class, category, selector))
}

/// Answer a request from the metadata of one image. `binary_id` is echoed.
pub fn answer(binary_id: &str, md: &ImageMetadata, request: &Request) -> Result<Value> {
    ensure!(
        (1..=MAX_LIMIT).contains(&request.limit),
        "limit must be between 1 and {MAX_LIMIT}"
    );
    let objc = &md.objc;
    let swift = &md.swift;
    let filter = request.filter.as_deref().map(str::to_lowercase);
    let filter = filter.as_deref();
    let mut truncated = serde_json::Map::new();
    let (offset, limit) = (request.offset, request.limit);
    let name = request.name.as_deref();
    let need_name = || -> Result<&str> {
        name.ok_or_else(|| anyhow::anyhow!("kind {} needs --name", request.kind))
    };
    let mut out = json!({
        "binary_id": binary_id,
        "kind": request.kind,
        "architecture": md.meta.architecture(),
        "objc_status": status_name(objc.status),
        "swift_status": status_name(swift.status),
        "pointer_decoding": objc.pointers,
        "provenance": PROVENANCE,
    });
    match request.kind.as_str() {
        "summary" => {
            out["objc"] = json!({
                "classes": objc.classes.len(),
                "categories": objc.categories.len(),
                "protocols": objc.protocols.len(),
                "selector_references": objc.selrefs.len(),
                "class_references": objc.classrefs.len(),
                "super_references": objc.superrefs.len(),
                "msgsend_stubs": objc.stubs.len(),
                "methods": objc.classes.iter().map(|c| c.methods.instance.len() + c.methods.class.len()).sum::<usize>()
                    + objc.categories.iter().map(|c| c.methods.instance.len() + c.methods.class.len()).sum::<usize>(),
                "declared_list_entries": objc.declared,
                "image_info": objc.image_info,
                "warnings": objc.warnings.iter().take(16).collect::<Vec<_>>(),
            });
            out["swift"] = json!({
                "types": swift.types.len(),
                "protocols": swift.protocols.len(),
                "conformances": swift.conformances.len(),
                "associated_type_records": swift.associated_types.len(),
                "builtin_types": swift.builtin_types.len(),
                "capture_descriptors": swift.captures.len(),
                "accessible_functions": swift.accessible_functions.len(),
                "multi_payload_enums": swift.multi_payload_enums.len(),
                "sections": swift.sections,
                "entry_point": swift.entry_point.map(hex),
                "warnings": swift.warnings.iter().take(16).collect::<Vec<_>>(),
            });
            out["status"] = json!("complete");
            out["next"] = json!(
                "kind classes|categories|protocols|selectors|swift_types|swift_protocols|swift_conformances lists; class|protocol|swift_type shows one; imp finds -[Class sel]; senders finds the code sending a selector; demangle decodes a Swift symbol."
            );
        }
        "classes" => {
            let sample = request.methods.unwrap_or(DEFAULT_SAMPLE_METHODS);
            ensure!(
                sample <= MAX_SAMPLE_METHODS,
                "methods must be between 0 and {MAX_SAMPLE_METHODS}"
            );
            let rows = objc
                .classes
                .iter()
                .filter(|c| matches(filter, c.name.as_deref().unwrap_or("")));
            // A larger sample returns fewer classes per page. The default
            // sample still allows the full class-page limit.
            let limit = limit.min(MAX_LIMIT * DEFAULT_SAMPLE_METHODS / sample.max(1));
            let (shown, total, next) = match_page(rows, offset, limit);
            out["total"] = json!(total);
            out["next_offset"] = json!(next);
            if sample == 0 {
                out["classes"] = shown.iter().map(|c| class_row(c)).collect();
            } else {
                // Check uniqueness across the full image, including a
                // namesake on a later page. Only page names need storage.
                let mut owners: HashMap<&str, Option<u64>> = shown
                    .iter()
                    .filter_map(|c| Some((c.name.as_deref()?, Some(c.address))))
                    .collect();
                for c in &objc.classes {
                    if let Some(name) = c.name.as_deref()
                        && let Some(address) = owners.get_mut(name)
                        && *address != Some(c.address)
                    {
                        *address = None;
                    }
                }
                let category_owners: HashSet<&str> = objc
                    .categories
                    .iter()
                    .filter(|c| !c.methods.instance.is_empty() || !c.methods.class.is_empty())
                    .filter_map(|c| c.class.name())
                    .filter(|name| owners.contains_key(*name))
                    .collect();
                out["classes"] = shown
                    .iter()
                    .map(|class| {
                        let mut row = class_row(class);
                        let methods: Vec<_> = own_methods(class)
                            .take(sample)
                            .map(|(is_class, method)| method_sample(is_class, method))
                            .collect();
                        let own_count = class.methods.instance.len() + class.methods.class.len();
                        if class.name.as_deref().is_some_and(|name| {
                            !name.is_empty()
                                && owners.get(name) == Some(&Some(class.address))
                                && (methods.len() < own_count || category_owners.contains(name))
                        }) {
                            row["methods_next_offset"] = json!(methods.len());
                        }
                        row["methods"] = json!(methods);
                        row
                    })
                    .collect();
                out["methods_note"] = json!(
                    "Samples contain the class's observed methods. Use kind class with the same \
                     name and methods_next_offset to continue through its methods and categories."
                );
            }
            out["status"] = json!("complete");
        }
        "class" => {
            let wanted = need_name()?;
            let records = objc
                .classes
                .iter()
                .filter(|c| c.name.as_deref() == Some(wanted))
                .map(|c| (c, c.address));
            let Some(class) = unique_objc(records, wanted, request, &mut out) else {
                return Ok(apply_coverage(out, md, request));
            };
            let own = own_methods(class).map(|(is_class, m)| (None, is_class, m));
            let categories = objc
                .categories
                .iter()
                .filter(|c| c.class.name() == Some(wanted))
                .flat_map(|c| {
                    let label = c.name.as_deref();
                    c.methods
                        .instance
                        .iter()
                        .map(move |m| (label, false, m))
                        .chain(c.methods.class.iter().map(move |m| (label, true, m)))
                });
            let (shown, total, next) = match_page(own.chain(categories), offset, limit);
            let (chain, cycle) = objc.superclass_chain(class.address);
            out["class"] = json!({
                "name": class.name,
                "address": hex(class.address),
                "metaclass": class.metaclass.map(hex),
                "superclass": target_json(&class.superclass),
                "superclass_chain": chain,
                "superclass_cycle": cycle,
                "swift_class": class.swift,
                "root": class.root,
                "instance_size": class.instance_size,
                "ro_flags": class.ro_flags,
                "relative_method_lists": class.relative_methods,
                "protocols": preview(&class.protocols, "class.protocols", &mut truncated),
                "ivars": preview(&class.ivars, "class.ivars", &mut truncated).iter().map(|ivar| json!({
                    "name": ivar.name,
                    "type": ivar.decoded_type.as_deref().or(ivar.types.as_deref()),
                    "encoding": ivar.types,
                    "offset": ivar.offset,
                    "offset_variable": ivar.offset_slot.map(hex),
                    "size": ivar.size,
                })).collect::<Vec<_>>(),
                "properties": preview(&class.properties, "class.properties", &mut truncated),
                "class_properties": preview(&class.class_properties, "class.class_properties", &mut truncated),
                "status": class.status,
                "problems": class.problems,
            });
            if class.method_lists_of_other_images != 0 {
                out["class"]["method_lists_of_other_images"] =
                    json!(class.method_lists_of_other_images);
            }
            out["methods_total"] = json!(total);
            out["methods"] = shown
                .into_iter()
                .map(|(category, is_class, method)| method_json(wanted, category, is_class, method))
                .collect();
            out["next_offset"] = json!(next);
            out["status"] = json!(if class.status == MetaStatus::Complete {
                "complete"
            } else {
                "partial"
            });
        }
        "categories" => {
            let (shown, total, next) = match_page(
                objc.categories.iter().filter(|c| {
                    matches(
                        filter,
                        &format!(
                            "{}({})",
                            c.class.name().unwrap_or("?"),
                            c.name.as_deref().unwrap_or("")
                        ),
                    )
                }),
                offset,
                limit,
            );
            let rows: Vec<Value> = shown.into_iter()
                .enumerate().map(|(i,c)| {
                    let class = c.class.name().unwrap_or("?");
                    let count = c.methods.instance.len() + c.methods.class.len();
                    if count > MAX_NESTED_ROWS && truncated.len() < MAX_TRUNCATION_NOTES {
                        truncated.insert(format!("categories[{i}].methods"),json!(count));
                    }
                    let label = c.name.as_deref();
                    json!({
                        "name": c.name,
                        "address": hex(c.address),
                        "class": target_json(&c.class),
                        "methods": c.methods.instance.iter().map(|m| method_json(class, label, false, m))
                            .chain(c.methods.class.iter().map(|m| method_json(class, label, true, m)))
                            .take(MAX_LIMIT)
                            .collect::<Vec<_>>(),
                        "protocols": preview(&c.protocols,&format!("categories[{i}].protocols"), &mut truncated),
                        "properties": preview(&c.properties,&format!("categories[{i}].properties"), &mut truncated),
                        "status": c.status,
                        "problems": c.problems,
                    })
                })
                .collect();
            out["total"] = json!(total);
            out["categories"] = Value::Array(rows);
            out["next_offset"] = json!(next);
            out["status"] = json!("complete");
        }
        "protocols" => {
            let (shown, total, next) = match_page(
                objc.protocols
                    .iter()
                    .filter(|p| matches(filter, p.name.as_deref().unwrap_or(""))),
                offset,
                limit,
            );
            let rows: Vec<Value> = shown.into_iter()
                .enumerate().map(|(i,p)| json!({
                    "name": p.name,
                    "address": hex(p.address),
                    "protocols": preview(&p.protocols,&format!("protocols[{i}].protocols"), &mut truncated),
                    "required_instance": preview(&p.required.instance,&format!("protocols[{i}].required_instance"), &mut truncated).iter().map(|m| &m.selector).collect::<Vec<_>>(),
                    "required_class": preview(&p.required.class,&format!("protocols[{i}].required_class"), &mut truncated).iter().map(|m| &m.selector).collect::<Vec<_>>(),
                    "optional_instance": preview(&p.optional.instance,&format!("protocols[{i}].optional_instance"), &mut truncated).iter().map(|m| &m.selector).collect::<Vec<_>>(),
                    "optional_class": preview(&p.optional.class,&format!("protocols[{i}].optional_class"), &mut truncated).iter().map(|m| &m.selector).collect::<Vec<_>>(),
                    "status": p.status,
                }))
                .collect();
            out["total"] = json!(total);
            out["protocols"] = Value::Array(rows);
            out["next_offset"] = json!(next);
            out["status"] = json!("complete");
        }
        "protocol" => {
            let wanted = need_name()?;
            let records = objc
                .protocols
                .iter()
                .filter(|p| p.name.as_deref() == Some(wanted))
                .map(|p| (p, p.address));
            let Some(protocol) = unique_objc(records, wanted, request, &mut out) else {
                return Ok(apply_coverage(out, md, request));
            };
            let groups = [
                (true, false, &protocol.required.instance),
                (true, true, &protocol.required.class),
                (false, false, &protocol.optional.instance),
                (false, true, &protocol.optional.class),
            ];
            let methods_total: usize = groups.iter().map(|(_, _, list)| list.len()).sum();
            let methods: Vec<Value> = groups
                .into_iter()
                .flat_map(|(required, class_method, list)| {
                    list.iter()
                        .map(move |method| (required, class_method, method))
                })
                .skip(offset)
                .take(limit)
                .map(|(required, class_method, method)| {
                    json!({
                        "selector": method.selector,
                        "types": method.types,
                        "extended_types": method.extended_types,
                        "signature": method.signature,
                        "required": required,
                        "class_method": class_method,
                    })
                })
                .collect();
            let end = offset.min(methods_total) + methods.len();
            out["protocol"] = json!({
                "name": protocol.name,
                "address": hex(protocol.address),
                "protocols": preview(&protocol.protocols, "protocol.protocols", &mut truncated),
                "properties": preview(&protocol.properties, "protocol.properties", &mut truncated),
                "flags": protocol.flags,
                "status": protocol.status,
                "problems": protocol.problems,
            });
            out["methods_total"] = json!(methods_total);
            out["methods"] = json!(methods);
            out["next_offset"] = json!((end < methods_total).then_some(end));
            out["status"] = json!(protocol.status);
        }
        "selectors" => {
            let (shown, total, next) = match_page(
                objc.selrefs.iter().filter(|(_, s)| matches(filter, s)),
                offset,
                limit,
            );
            let rows: Vec<Value> = shown.into_iter()
                .map(|(slot, s)| json!({"selector": s, "selector_reference": hex(*slot), "arguments": crate::objc_types::selector_arguments(s)}))
                .collect();
            out["total"] = json!(total);
            out["selectors"] = Value::Array(rows);
            out["next_offset"] = json!(next);
            out["status"] = json!("complete");
        }
        "imp" => {
            let wanted = need_name()?;
            let Some((is_class, class, category, selector)) = parse_method_name(wanted) else {
                out["status"] = json!("invalid");
                out["message"] = json!(
                    "name must look like -[Class selector], +[Class selector] or -[Class(Category) selector]"
                );
                return Ok(out);
            };
            let matches = implementations(objc).filter(|(owner, label, class_method, method)| {
                *owner == class
                    && (category.is_none() || category == *label)
                    && *class_method == is_class
                    && method.selector == selector
            });
            let (rows, total, next) = match_page(matches, offset, limit);
            out["total"] = json!(total);
            out["next_offset"] = json!(next);
            out["status"] = json!(if total == 0 { "not_found" } else { "complete" });
            out["implementations"] = rows
                .into_iter()
                .map(|(name, label, is_class, m)| method_json(name, label, is_class, m))
                .collect();
        }
        "senders" => {
            let wanted = need_name()?;
            let (slots, slot_count, _) = match_page(
                objc.selrefs.iter().filter(|(_, s)| s.as_str() == wanted),
                offset,
                limit,
            );
            let (stubs, stub_count, _) = match_page(
                objc.stubs
                    .iter()
                    .filter(|s| s.selector.as_deref() == Some(wanted)),
                offset,
                limit,
            );
            let (methods, method_count, _) = match_page(
                implementations(objc).filter(|(_, _, _, m)| m.selector == wanted),
                offset,
                limit,
            );
            let span = slot_count.max(stub_count).max(method_count);
            let end = offset.saturating_add(limit);
            out["selector"] = json!(wanted);
            out["selector_references"] = slots.into_iter().map(|(a, _)| json!(hex(*a))).collect();
            out["msgsend_stubs"] = stubs.into_iter().map(|s| json!(hex(s.address))).collect();
            out["implementations"] = methods
                .into_iter()
                .map(|(name, label, is_class, m)| method_json(name, label, is_class, m))
                .collect();
            out["totals"] = json!({"selector_references":slot_count, "msgsend_stubs":stub_count, "implementations":method_count});
            out["next_offset"] = json!((end < span).then_some(end));
            out["status"] = json!(if slot_count == 0 && stub_count == 0 {
                "not_found"
            } else {
                "complete"
            });
        }
        "swift_types" => {
            let (shown, total, next) = match_page(
                swift.types.iter().filter(|t| {
                    matches(
                        filter,
                        t.qualified_name
                            .as_deref()
                            .or(t.name.as_deref())
                            .unwrap_or(""),
                    )
                }),
                offset,
                limit,
            );
            let rows: Vec<Value> = shown
                .into_iter()
                .map(|t| {
                    json!({
                        "name": t.qualified_name.as_deref().or(t.name.as_deref()),
                        "kind": t.kind,
                        "descriptor": hex(t.address),
                        "generic": t.generic,
                        "fields": t.fields.len(),
                        "vtable_entries": t.vtable.len(),
                        "access_function": t.access_function.map(hex),
                        "status": t.status,
                    })
                })
                .collect();
            out["total"] = json!(total);
            out["types"] = Value::Array(rows);
            out["next_offset"] = json!(next);
            out["status"] = json!("complete");
        }
        "swift_type" => {
            let wanted = need_name()?;
            let matches = || {
                swift.types.iter().filter(|t| {
                    t.qualified_name.as_deref() == Some(wanted) || t.name.as_deref() == Some(wanted)
                })
            };
            let found = matches().next();
            if let Some(first) = found
                && matches().any(|t| t.address != first.address)
            {
                let (shown, total, next) = match_page(matches(), offset, limit);
                out["status"] = json!("partial");
                out["message"] =
                    json!("Multiple Swift descriptors match. Use a unique qualified name.");
                out["total"] = json!(total);
                out["next_offset"] = json!(next);
                out["candidates"] = shown
                    .into_iter()
                    .map(|t| {
                        json!({
                            "name": t.qualified_name.as_ref().or(t.name.as_ref()),
                            "descriptor": hex(t.address)
                        })
                    })
                    .collect();
                return Ok(out);
            }
            match found {
                Some(t) => {
                    let mut value = json!({
                        "address":t.address, "descriptor":hex(t.address), "kind":t.kind,
                        "name":t.name, "qualified_name":t.qualified_name, "flags":t.flags,
                        "generic":t.generic, "access_function":t.access_function.map(hex),
                        "fields":preview(&t.fields, "type.fields", &mut truncated),
                        "status":t.status,
                    });
                    if let Some(superclass) = &t.superclass {
                        value["superclass"] = json!(superclass);
                    }
                    if let Some(address) = t.field_descriptor {
                        value["field_descriptor"] = json!(address);
                    }
                    if !t.vtable.is_empty() {
                        value["vtable"] = json!(preview(&t.vtable, "type.vtable", &mut truncated));
                    }
                    if !t.overrides.is_empty() {
                        value["overrides"] =
                            json!(preview(&t.overrides, "type.overrides", &mut truncated));
                    }
                    if !t.problems.is_empty() {
                        value["problems"] =
                            json!(preview(&t.problems, "type.problems", &mut truncated));
                    }
                    if let Some(rows) = value["vtable"].as_array_mut() {
                        for (row, method) in rows.iter_mut().zip(&t.vtable) {
                            row["implementation"] = json!(method.implementation.map(hex));
                        }
                    }
                    let conformances: Vec<&str> = swift
                        .conformances
                        .iter()
                        .filter(|c| {
                            t.qualified_name.as_deref().is_some_and(|name| {
                                !name.is_empty() && c.conforming_type.as_deref() == Some(name)
                            })
                        })
                        .filter_map(|c| c.protocol.as_deref())
                        .collect();
                    value["conformances"] =
                        json!(preview(&conformances, "type.conformances", &mut truncated));
                    out["type"] = value;
                    out["status"] = json!(if t.status == MetaStatus::Complete {
                        "complete"
                    } else {
                        "partial"
                    });
                }
                None => {
                    out["status"] = json!("not_found");
                    out["message"] =
                        json!(format!("no Swift type named {wanted} in __swift5_types"));
                }
            }
        }
        "swift_protocols" => {
            let (shown, total, next) = match_page(
                swift
                    .protocols
                    .iter()
                    .filter(|p| matches(filter, p.qualified_name.as_deref().unwrap_or(""))),
                offset,
                limit,
            );
            out["total"] = json!(total);
            out["protocols"] = serde_json::to_value(&shown)?;
            out["next_offset"] = json!(next);
            out["status"] = json!("complete");
        }
        "swift_conformances" => {
            let (shown, total, next) = match_page(
                swift.conformances.iter().filter(|c| {
                    matches(
                        filter,
                        &format!(
                            "{} : {}",
                            c.conforming_type.as_deref().unwrap_or(""),
                            c.protocol.as_deref().unwrap_or("")
                        ),
                    )
                }),
                offset,
                limit,
            );
            out["total"] = json!(total);
            out["conformances"] = serde_json::to_value(&shown)?;
            out["next_offset"] = json!(next);
            out["status"] = json!("complete");
        }
        "demangle" => {
            let wanted = need_name()?;
            let result = demangle_swift::demangle(wanted);
            out["symbol"] = json!(wanted);
            out["state"] = json!(match &result {
                Demangled::Full(_) => "demangled",
                Demangled::Partial { .. } => "partially_demangled",
                Demangled::NotSwift => "not_swift",
            });
            match result {
                Demangled::Full(text) => out["demangled"] = json!(text),
                Demangled::Partial { reason, .. } => out["reason"] = json!(reason),
                Demangled::NotSwift => {}
            }
            out["status"] = json!("complete");
        }
        other => {
            out["status"] = json!("invalid");
            out["message"] = json!(format!("unknown kind {other}; kinds: {}", KINDS.join(", ")));
        }
    }
    cap_arrays(&mut out, "", 0, &mut truncated);
    if !truncated.is_empty() {
        out["truncated"] = Value::Object(truncated);
        out["truncated_note"] = json!(format!(
            "Lists inside a record are cut to {MAX_NESTED_ROWS} rows; truncated gives each cut list's full length."
        ));
    }
    Ok(apply_coverage(out, md, request))
}

/// An empty result is conclusive only for a fully read metadata source.
/// A failure to decode one runtime need not prevent queries of the other.
fn apply_coverage(mut out: Value, md: &ImageMetadata, request: &Request) -> Value {
    if out.get("next_offset").is_some() {
        out["offset"] = json!(request.offset);
    }
    if request.kind == "demangle" || out["status"] == "invalid" {
        return out;
    }
    let status = match request.kind.as_str() {
        "summary" => match (md.objc.status, md.swift.status) {
            (Some(MetaStatus::Complete), Some(MetaStatus::Complete)) => Some(MetaStatus::Complete),
            (None, other) | (other, None) => other,
            _ => Some(MetaStatus::Partial),
        },
        kind if kind.starts_with("swift_") => md.swift.status,
        _ => md.objc.status,
    };
    if !md.meta.warnings.is_empty() {
        out["metadata_warnings"] = json!(md.meta.warnings.iter().take(16).collect::<Vec<_>>());
    }
    if status == Some(MetaStatus::Unsupported) {
        out["status"] = json!("unsupported");
        out["message"] = json!(crate::macho_meta::CHAINED_FIXUPS_UNSUPPORTED);
    } else if (matches!(status, Some(MetaStatus::Partial | MetaStatus::Failed))
        || out.get("truncated").is_some()
        || (status.is_none() && !md.meta.warnings.is_empty()))
        && matches!(out["status"].as_str(), Some("complete" | "not_found"))
    {
        let absent = out["status"] == "not_found";
        out["status"] = json!("partial");
        out["note"] = json!(if absent {
            "No match in the readable records. Incomplete metadata prevents ruling out a match."
        } else {
            "Some metadata was not read or displayed in full. Check the runtime status, warnings and truncation counts."
        });
    }
    out
}

/// The answer for an image that is not Mach-O or whose metadata failed.
pub fn absent(binary_id: &str, request: &Request, error: Option<&str>) -> Value {
    if request.kind == "demangle" {
        // Demangling needs no image metadata.
        let empty = ImageMetadata {
            meta: MachoMeta::default(),
            objc: ObjcMetadata::default(),
            swift: SwiftMetadata::default(),
        };
        if let Ok(value) = answer(binary_id, &empty, request) {
            return value;
        }
    }
    match error {
        Some(error) => json!({
            "binary_id": binary_id,
            "kind": request.kind,
            "status": "failed",
            "message": error,
        }),
        None => json!({
            "binary_id": binary_id,
            "kind": request.kind,
            "status": "unsupported",
            "message": "Objective-C and Swift metadata are read from Mach-O images only",
        }),
    }
}
