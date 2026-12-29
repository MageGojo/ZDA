// Modified by APIzero for ZDA. See NOTICE.
//! Check the public Rust readers against CLI selectors and a local JDK 17 index.
//! The temporary binary input is the output of JdkMethods.java.
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use zda::{jvm_store, jvm_sweep::Runner};

#[cfg(handler_pages)]
mod read_handlers;

fn word(reader: &mut impl Read) -> usize {
    let mut value = [0; 4];
    reader.read_exact(&mut value).unwrap();
    u32::from_be_bytes(value) as usize
}

fn field(reader: &mut impl Read) -> Vec<u8> {
    let n = word(reader);
    assert!(n <= 65535);
    let mut raw = vec![0; n];
    reader.read_exact(&mut raw).unwrap();
    raw
}

struct Name {
    pool_index: usize,
    start: usize,
    len: usize,
    value: String,
}

impl Name {
    fn read(reader: &mut impl Read) -> Self {
        Self {
            pool_index: word(reader),
            start: word(reader),
            len: word(reader),
            value: String::from_utf8(field(reader)).unwrap(),
        }
    }

    fn check(&self, actual: &zda::jvm::JvmName) {
        assert_eq!(actual.constant_pool_index as usize, self.pool_index);
        assert_eq!(
            (actual.file_offset, actual.byte_length),
            (self.start, self.len)
        );
        assert!(!actual.lossy);
        let mut units = 0;
        let mut end = 0;
        for ch in self.value.chars() {
            units += ch.len_utf16();
            if units > 256 {
                break;
            }
            end += ch.len_utf8();
        }
        assert_eq!(actual.truncated, end < self.value.len());
        assert_eq!(actual.value, self.value[..end]);
    }
}

fn check_hex(hex: &str, bytes: &[u8]) {
    let digits = b"0123456789abcdef";
    assert_eq!(hex.len(), 2 * bytes.len().min(1024));
    for (pair, &byte) in hex.as_bytes().chunks_exact(2).zip(bytes) {
        assert_eq!(pair[0], digits[usize::from(byte >> 4)]);
        assert_eq!(pair[1], digits[usize::from(byte & 15)]);
    }
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let root = Path::new(&args[1]);
    let runner = Runner::open(root, &args[2], &args[3]).unwrap();
    let mut reference = BufReader::new(File::open(&args[4]).unwrap());
    let mut selectors = BufReader::new(File::open(&args[5]).unwrap()).lines();
    #[cfg(handler_pages)]
    let mut handlers = read_handlers::Handlers::open(Path::new(&args[4]));
    let mut methods = 0;
    let mut pages = 0;
    let mut instructions = 0;
    let mut code_bytes = 0;
    let mut short_bodies = 0;
    let mut missing_instructions = 0;
    let mut missing_bytes = 0;
    let mut preview_shortened = 0;
    let mut names_shortened = 0;
    let mut diagnostics = BTreeMap::<String, usize>::new();

    runner
        .visit_pages(113, |page| {
            assert_eq!(page.offset, methods);
            assert_eq!(page.binary_id, args[2]);
            assert_eq!(page.sweep_id, args[3]);
            for row in page.entries {
                let result = row.result.unwrap();
                let pin = result.artifact_id.unwrap();
                let status = format!("{:?}", result.status).to_lowercase();
                let id = &row.class_binary_id;
                let index = row.method_index;
                let selector = format!("{} {id} {index} {status} {pin}", row.class_ordinal);
                assert_eq!(
                    selectors.next().unwrap().unwrap(),
                    selector,
                    "row {methods}"
                );
                let method_offset = word(&mut reference);
                let name = Name::read(&mut reference);
                let descriptor = Name::read(&mut reference);
                let start = word(&mut reference);
                let body = field(&mut reference);
                assert_eq!(status == "absent", body.is_empty(), "{selector}");
                let mut pc = 0;
                let mut offset = 0;
                loop {
                    let page = jvm_store::page(root, id, index, &pin, offset, 64)?;
                    pages += 1;
                    assert_eq!(page.offset, offset);
                    let meta = page.artifact.metadata;
                    assert_eq!(page.artifact.artifact_id, pin);
                    assert_eq!(meta.binary_id, *id);
                    assert_eq!(meta.method_index, index);
                    assert_eq!(meta.status, status);
                    let method = meta.method.as_ref().unwrap();
                    assert_eq!(method.file_offset, method_offset, "{selector}");
                    name.check(&method.name);
                    descriptor.check(&method.descriptor);
                    if offset == 0 {
                        #[cfg(handler_pages)]
                        handlers.verify(root, &meta, &pin, start + body.len());
                        names_shortened += usize::from(method.name.truncated)
                            + usize::from(method.descriptor.truncated);
                    }
                    assert!(meta.decoded_bytes <= body.len());
                    if meta.decoded_bytes < body.len() {
                        assert_eq!(status, "partial", "{selector}");
                        let reason = format!(
                            "decoded {} of {} code bytes",
                            meta.decoded_bytes,
                            body.len()
                        );
                        assert!(meta.diagnostics.contains(&reason), "{selector}");
                    }
                    if let Some(code) = &method.code {
                        assert_eq!((code.file_offset, code.byte_length), (start, body.len()));
                    } else {
                        assert!(body.is_empty());
                    }
                    if offset == 0 {
                        for message in meta.diagnostics {
                            let kind =
                                message
                                    .split_once(": ")
                                    .map_or(&*message, |(prefix, rest)| {
                                        if prefix.starts_with('L') {
                                            rest
                                        } else {
                                            &*message
                                        }
                                    });
                            *diagnostics.entry(kind.to_owned()).or_default() += 1;
                        }
                    }
                    for line in page.lines {
                        let mut raw = [0; 2];
                        reference.read_exact(&mut raw)?;
                        let n = u16::from_be_bytes(raw) as usize;
                        assert_eq!(line.offset, pc, "{selector}");
                        assert_eq!(line.file_offset, start + pc);
                        assert_eq!(line.byte_length, n, "{selector} pc {pc}");
                        assert_eq!(line.opcode, body[pc]);
                        check_hex(&line.bytes_hex, &body[pc..pc + n]);
                        if n > 1024 {
                            preview_shortened += 1;
                            assert_ne!(status, "complete");
                        }
                        pc += n;
                        instructions += 1;
                        offset += 1;
                    }
                    if let Some(next) = page.next_offset {
                        assert!(next > page.offset);
                        assert_eq!(next, offset);
                    } else {
                        assert_eq!(meta.line_count, offset);
                        assert_eq!(meta.decoded_bytes, pc, "{selector}");
                        break;
                    }
                }
                code_bytes += pc;
                if pc < body.len() {
                    // Count the whole missing suffix using the JDK boundaries. The
                    // caller saves the report and returns a failure for any gap.
                    short_bodies += 1;
                    missing_bytes += body.len() - pc;
                    while pc < body.len() {
                        let mut raw = [0; 2];
                        reference.read_exact(&mut raw)?;
                        let n = u16::from_be_bytes(raw) as usize;
                        assert!(n > 0);
                        pc += n;
                        missing_instructions += 1;
                    }
                }
                assert_eq!(pc, body.len(), "{selector}");
                methods += 1;
            }
            Ok(())
        })
        .unwrap();
    assert!(selectors.next().is_none() && reference.fill_buf().unwrap().is_empty());
    print!(
        "{methods} {pages} {instructions} {code_bytes} {preview_shortened} {names_shortened} {short_bodies} {missing_instructions} {missing_bytes}"
    );
    #[cfg(handler_pages)]
    handlers.finish();
    println!();
    for (message, count) in diagnostics {
        println!("{count} {message:?}");
    }
}
