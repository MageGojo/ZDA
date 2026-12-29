// Modified by APIzero for ZDA. See NOTICE.
//! Compare all pinned methods with the existing local .NET PEReader oracle.
//! No assembly is loaded or executed by this reader.
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use zda::{cil_pseudocode_store as store, cil_sweep::Runner, clr};

fn check_bytes(hex: &str, data: &[u8]) {
    let digits = b"0123456789abcdef";
    assert_eq!(hex.len(), 2 * data.len());
    for (pair, &byte) in hex.as_bytes().chunks_exact(2).zip(data) {
        assert_eq!(pair[0], digits[(byte >> 4) as usize]);
        assert_eq!(pair[1], digits[(byte & 15) as usize]);
    }
}

fn check_method(method: &clr::ClrMethod, reference: &Value, data: &[u8]) -> usize {
    assert_eq!(reference["token"], method.token);
    assert_eq!(reference["name"].as_str(), method.name.as_deref());
    assert_eq!(reference["rva"], method.rva);
    let expected = &reference["body"];
    if expected.is_null() {
        assert!(method.body.is_none() && method.rva == 0 && method.body_status == "absent");
        return 0;
    }
    let body = method.body.as_ref().expect("local method body");
    let at = method.file_offset.unwrap();
    let code = body.code_file_offset;
    assert_eq!(expected["file_offset"], at);
    assert_eq!(expected["code_file_offset"], code);
    assert_eq!(code - at, body.header_size);
    check_bytes(expected["header_hex"].as_str().unwrap(), &data[at..code]);
    check_bytes(
        expected["code_hex"].as_str().unwrap(),
        &data[code..code + body.code_size],
    );
    assert_eq!(expected["max_stack"], body.max_stack);
    assert_eq!(expected["locals_initialized"], body.initializes_locals);
    assert_eq!(
        expected["local_signature_token"].as_u64().unwrap_or(0),
        body.local_signature_token as u64
    );
    let regions = expected["exception_regions"].as_array().unwrap();
    assert_eq!(
        regions.len(),
        body.exception_regions.len(),
        "EH count for {:#x}",
        method.token
    );
    for (r, saved) in regions.iter().zip(&body.exception_regions) {
        assert_eq!(r["kind"], saved.kind);
        assert_eq!(r["try_offset"], saved.try_il_offset);
        assert_eq!(r["try_length"], saved.try_length);
        assert_eq!(r["handler_offset"], saved.handler_il_offset);
        assert_eq!(r["handler_length"], saved.handler_length);
        assert_eq!(r["catch_token"], json!(saved.catch_type_token));
        assert_eq!(r["filter_offset"], json!(saved.filter_il_offset));
    }
    regions.len()
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let root = Path::new(&args[1]);
    let id = &args[2];
    let plan = &args[3];
    let raw = fs::read(&args[4]).unwrap();
    let oracle: Value = serde_json::from_slice(&fs::read(&args[5]).unwrap()).unwrap();
    assert_eq!(oracle["schema"], "zda.cil.oracle.v1");
    assert_eq!(oracle["input_sha256"].as_str(), Some(id.as_str()));
    let expected = oracle["methods"].as_array().unwrap();
    let mut rows = BufReader::new(fs::File::open(&args[6]).unwrap()).lines();
    let version = args[7].parse::<u32>().unwrap();
    let runner = Runner::open(root, id, plan).unwrap();
    let mut methods = 0usize;
    let mut regions = 0usize;
    let mut pages = 0usize;
    let mut sweep_pages = 0usize;
    let mut instructions = 0usize;
    let mut code_bytes = 0usize;
    let mut uncovered = 0usize;
    let mut missing_bytes = 0usize;
    let mut shortened = 0usize;
    let mut diagnostics = BTreeMap::<String, usize>::new();
    runner
        .visit_pages(97, |page| {
            assert_eq!(page.binary_id, *id);
            assert_eq!(page.sweep_id, *plan);
            assert_eq!(page.offset, methods);
            let listing = clr::inspect(&raw, page.offset, 97)?;
            assert_eq!(listing.total_methods, expected.len());
            assert_eq!(listing.methods.len(), page.entries.len());
            assert_eq!(listing.next, page.next_offset);
            sweep_pages += 1;
            for (entry, method) in page.entries.into_iter().zip(listing.methods) {
                let row: Value = serde_json::from_str(&rows.next().unwrap()?)?;
                assert_eq!(row, serde_json::to_value(&entry)?);
                let token = entry.token;
                assert_eq!(token, method.token);
                assert_eq!(token as usize, 0x0600_0001 + methods);
                let reference = &expected[methods];
                regions += check_method(&method, reference, &raw);
                methods += 1;
                let result = entry.result.expect("pending");
                let pin = result.artifact_id.expect("missing pin");
                let ops = reference["body"]["instructions"]
                    .as_array()
                    .map_or(&[][..], |v| v.as_slice());
                let mut offset = 0;
                let mut bytes = 0;
                let mut previous_meta = None;
                loop {
                    let page = store::page(root, id, token, &pin, offset, 53)?;
                    assert_eq!(page.offset, offset);
                    assert_eq!(page.artifact.artifact_id, pin);
                    let meta = page.artifact.metadata;
                    assert_eq!(meta.binary_id, *id);
                    assert_eq!(meta.token, token);
                    assert_eq!(meta.schema_version, version);
                    assert_eq!(meta.input_size as usize, raw.len());
                    assert_eq!(meta.status, row["result"]["status"]);
                    let source = meta.source.as_ref().expect("missing source");
                    assert_eq!(source.method_rva, method.rva);
                    assert_eq!(source.method_name, method.name);
                    assert_eq!(source.method_file_offset, method.file_offset);
                    assert_eq!(source.body_status, method.body_status);
                    let body = method.body.as_ref();
                    assert_eq!(source.code_file_offset, body.map(|b| b.code_file_offset));
                    assert_eq!(source.code_size, body.map(|b| b.code_size));
                    assert_eq!(source.max_stack, body.map(|b| b.max_stack));
                    assert_eq!(
                        source.initializes_locals,
                        body.map(|b| b.initializes_locals)
                    );
                    if let Some(old) = &previous_meta {
                        assert_eq!(old, &serde_json::to_value(&meta)?);
                    } else {
                        if page.next_offset.is_some() {
                            previous_meta = Some(serde_json::to_value(&meta)?);
                        }
                        for msg in &meta.diagnostics {
                            let tail = msg
                                .strip_prefix("IL_")
                                .and_then(|s| s.split_once(": "))
                                .map_or(msg.as_str(), |(_, t)| t);
                            *diagnostics
                                .entry(tail.chars().take(180).collect())
                                .or_default() += 1;
                        }
                    }
                    pages += 1;
                    for line in &page.lines {
                        let op = &ops[offset];
                        assert_eq!(line.il_offset, bytes);
                        assert_eq!(line.file_offset, source.code_file_offset.unwrap() + bytes);
                        assert_eq!(op["offset"], bytes);
                        assert_eq!(
                            op["opcode"], line.mnemonic,
                            "token {token:#x} IL_{bytes:04x}"
                        );
                        let encoded = op["bytes"].as_str().unwrap();
                        assert_eq!(encoded.len(), line.size * 2);
                        let span = &raw[line.file_offset..line.file_offset + line.size];
                        check_bytes(encoded, span);
                        let opcode = if span[0] == 0xfe {
                            0xfe00 | span[1] as u16
                        } else {
                            span[0] as u16
                        };
                        assert_eq!(line.opcode, opcode);
                        if line.bytes_hex.is_empty() {
                            assert_eq!(line.mnemonic, "switch");
                            assert_ne!(meta.status, "complete");
                            shortened += 1;
                        } else {
                            assert_eq!(encoded, line.bytes_hex);
                        }
                        bytes += line.size;
                        offset += 1;
                    }
                    if let Some(next) = page.next_offset {
                        assert!(next == offset && !page.lines.is_empty() && next < meta.line_count);
                        continue;
                    }
                    assert_eq!(offset, meta.line_count);
                    assert_eq!(bytes, meta.decoded_bytes);
                    let total = source.code_size.unwrap_or_default();
                    if offset != ops.len() || bytes != total {
                        assert_ne!(meta.status, "complete");
                    }
                    if method.body.is_none() {
                        assert_eq!(meta.status, "absent");
                    }
                    uncovered += ops.len() - offset;
                    missing_bytes += total - bytes;
                    instructions += offset;
                    code_bytes += bytes;
                    break;
                }
            }
            Ok(())
        })
        .unwrap();
    assert!(rows.next().is_none());
    assert_eq!(methods, expected.len());
    println!(
        "{}",
        json!({"methods":methods,"instructions":instructions,"code_bytes":code_bytes,
        "uncovered_instructions":uncovered,"uncovered_bytes":missing_bytes,"shortened_hex":shortened,
        "exception_regions":regions,"sweep_pages":sweep_pages,"method_pages":pages,"diagnostics":diagnostics})
    );
}
