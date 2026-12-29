// Modified by apizero for ZDA. See NOTICE.
//! Check every JDK switch against both public Rust views of the same class.
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use zda::jvm::{self, JvmOperand};

fn number(reader: &mut impl Read) -> i32 {
    let mut word = [0; 4];
    reader.read_exact(&mut word).unwrap();
    i32::from_be_bytes(word)
}

fn size(reader: &mut impl Read) -> usize {
    usize::try_from(number(reader)).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    let mut data = BufReader::new(File::open(std::env::args().nth(1).unwrap()).unwrap());
    let mut classes = 0;
    let mut methods = 0;
    let mut kinds = [0; 2];
    let mut alignments = [0; 4];
    let mut entries = 0;
    let mut backward = 0;
    let mut pages = 0;
    let mut empty = 0;
    let mut largest = 0;
    let mut over_preview = 0;
    let mut over_text = 0;
    let mut over_hex = 0;
    loop {
        let length = size(&mut data);
        if length == 0 {
            break;
        }
        assert!(length <= 64 << 20);
        let mut bytes = vec![0; length];
        data.read_exact(&mut bytes).unwrap();
        classes += 1;
        let mut seen = BTreeSet::new();
        loop {
            let index = number(&mut data);
            if index == -1 {
                break;
            }
            let index = usize::try_from(index).unwrap();
            let origin = size(&mut data);
            let code_length = size(&mut data);
            let pc = size(&mut data);
            let n = size(&mut data);
            let fallback = i64::from(number(&mut data));
            let count = size(&mut data);
            assert!(count <= 65535 / 4 && pc + n <= code_length);
            let pairs: Vec<_> = (0..count)
                .map(|_| (number(&mut data), i64::from(number(&mut data))))
                .collect();
            seen.insert(index);
            let raw = jvm::method_jvm(&bytes, index, pc, 1).unwrap();
            let instruction = &raw.instructions[0];
            assert!(raw.error.is_none());
            assert_eq!(instruction.offset, pc);
            assert_eq!(instruction.file_offset, origin + pc);
            assert_eq!(instruction.byte_length, n);
            let Some(JvmOperand::Switch {
                default_target_offset,
                case_count,
                cases,
            }) = &instruction.operand
            else {
                panic!("no switch at method {index}, pc {pc}");
            };
            assert_eq!(*case_count, count);
            assert_eq!(*default_target_offset, fallback);
            assert_eq!(cases.len(), count.min(16));
            for (case, &pair) in cases.iter().zip(&pairs) {
                assert_eq!((case.key, case.target_offset), pair);
            }
            let opcode = bytes[origin + pc];
            assert_eq!(opcode, instruction.opcode);
            let (header, width) = match opcode {
                0xaa => (12, 4),
                0xab => (8, 8),
                _ => unreachable!(),
            };
            kinds[(opcode - 0xaa) as usize] += 1;
            let aligned = (pc + 1).next_multiple_of(4);
            alignments[aligned - pc - 1] += 1;
            assert_eq!(aligned + header + width * count, pc + n);
            largest = largest.max(count);
            empty += usize::from(count == 0);
            over_preview += usize::from(count > 16);
            over_text += usize::from(count > 96);
            over_hex += usize::from(n > 1024);
            backward += usize::from(fallback < pc as i64);
            let mut offset = 0;
            loop {
                let page = jvm::switch_cases(&bytes, index, pc, offset, 19).unwrap();
                pages += 1;
                assert_eq!((page.method_index, page.offset), (index, pc));
                assert_eq!(page.file_offset, origin + pc);
                assert_eq!(page.byte_length, n);
                assert_eq!(page.code_length, code_length);
                assert_eq!(page.opcode, opcode);
                assert!(page.error.is_none());
                assert_eq!(page.default_target_offset, fallback);
                assert_eq!(page.default_is_instruction, Some(true));
                let pos = origin + aligned;
                assert_eq!(page.default_file_offset, pos);
                assert_eq!(page.default_bytes_hex, hex(&bytes[pos..pos + 4]));
                assert_eq!((page.case_offset, page.case_count), (offset, count));
                assert_eq!(page.cases.len(), (count - offset).min(19));
                assert_eq!((page.invalid_targets, page.unverified_targets), (0, 0));
                for entry in page.cases {
                    assert_eq!(entry.index, offset);
                    assert_eq!((entry.key, entry.target_offset), pairs[offset]);
                    assert_eq!(entry.target_is_instruction, Some(true));
                    let pos = pos + header + width * offset;
                    assert_eq!(entry.file_offset, pos);
                    assert_eq!(entry.bytes_hex, hex(&bytes[pos..pos + width]));
                    backward += usize::from(entry.target_offset < pc as i64);
                    entries += 1;
                    offset += 1;
                }
                assert_eq!(page.next_case_offset, (offset < count).then_some(offset));
                if offset == count {
                    break;
                }
            }
        }
        assert!(!seen.is_empty());
        methods += seen.len();
    }
    assert!(data.fill_buf().unwrap().is_empty());
    let [dense, sparse] = kinds;
    let [pad0, pad1, pad2, pad3] = alignments;
    println!(
        "{classes} {methods} {dense} {sparse} {entries} {pages} {largest} {empty} \
        {over_preview} {over_text} {over_hex} {backward} {pad0} {pad1} {pad2} {pad3}"
    );
}
