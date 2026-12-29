// Modified by APIzero for ZDA. See NOTICE.
//! Hand-assembled, non-executed inputs for issues #168 and #88.
use super::*;

fn sites(id: &str, store: &str, target: &str) -> Vec<(String, String)> {
    let refs = zda(&[
        "xrefs",
        id,
        target,
        "--store",
        store,
        "--budget-ms",
        "60000",
    ]);
    let mut rows: Vec<_> = refs["references"]
        .as_array()
        .unwrap_or_else(|| panic!("{refs}"))
        .iter()
        .map(|r| {
            (
                r["source"].as_str().unwrap().to_owned(),
                r["kind"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    rows.sort();
    rows
}

#[test]
fn retro_mos_vectors_calls_zero_page_and_cmos() {
    let root = scratch("retro-mos");
    let path = root.join("rom.bin");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let mut rom = [0xea; 256];
    // Reset calls load_value. The apparent call after RTS is unreachable.
    rom[0..10].copy_from_slice(&[0x20, 0x10, 0xff, 0x85, 0x33, 0x60, 0x20, 0x77, 0xff, 0x60]);
    rom[16..22].copy_from_slice(&[0xa9, 42, 0x8d, 0x23, 0x81, 0x60]);
    rom[32] = 0x40; // RTI
    rom[48..56].copy_from_slice(&[0xa2, 3, 0x74, 0xff, 0x80, 1, 0x00, 0x60]); // STZ $ff,X then BRA
    rom[64..76].copy_from_slice(&[
        0xa5, 0x20, 0xc9, 3, 0xf0, 3, 0xa9, 0xff, 0x60, 0xa9, 0, 0x60,
    ]);
    rom[80..94].copy_from_slice(&[
        0xa2, 0, 0xbd, 0, 0x90, 0x9d, 0, 0x20, 0xe8, 0xe0, 4, 0xd0, 0xf5, 0x60,
    ]);
    rom[250..].copy_from_slice(&[0x20, 0xff, 0, 0xff, 0x20, 0xff]);
    fs::write(&path, rom).unwrap();
    let path = path.to_str().unwrap();
    let select = |arch| {
        zda(&[
            "firmware",
            "select",
            path,
            "--store",
            store,
            "--arch",
            arch,
            "--base",
            "0xff00",
            "--vectors",
        ])
    };
    let mos = select("6502");
    let id = mos["binary_id"].as_str().unwrap();
    assert_eq!(mos["view"]["entry"], 0xff00);
    assert_eq!(mos["view"]["entries"][0]["slot"], 252);
    assert_eq!(mos["view"]["segments"][1]["executable"], false);
    let plan = zda(&["sweep-prepare", id, "--store", store]);
    assert_eq!(plan["candidate_count"], 3, "{plan}");
    let call = zda(&[
        "callers",
        id,
        "0xff10",
        "--store",
        store,
        "--budget-ms",
        "60000",
    ]);
    assert!(call.to_string().contains("0xff00"), "{call}");
    assert_eq!(
        sites(id, store, "0x33"),
        [("0xff03".into(), "data_write".into())]
    );
    assert_eq!(
        sites(id, store, "0x8123"),
        [("0xff12".into(), "data_write".into())]
    );
    let result = zda(&["decompile", id, "0xff10", "--store", store]);
    let text = result["pseudocode"].as_str().unwrap();
    assert!(
        text.contains("uint8_t sub_ff10()")
            && text.contains("return 0x2a")
            && text.contains("g_8123 = 0x2a"),
        "{text}"
    );
    let cmos = zda(&[
        "firmware",
        "select",
        path,
        "--store",
        store,
        "--arch",
        "65c02",
        "--base",
        "0xff00",
        "--vectors",
        "--entry",
        "0xff30",
    ]);
    assert_ne!(cmos["binary_id"], mos["binary_id"]);
    let id = cmos["binary_id"].as_str().unwrap();
    assert_eq!(
        sites(id, store, "0x2"),
        [("0xff32".into(), "data_write".into())]
    );
    let text = zda(&["decompile", id, "0xff30", "--store", store]);
    assert!(
        !text["pseudocode"].as_str().unwrap().contains("__opaque"),
        "{text}"
    );
    for (entry, tokens) in [
        ("0xff40", ["if (", "return 0xff", "== 3"]),
        ("0xff50", ["while (", "!= 4", "0x2000"]),
    ] {
        let result = zda(&["decompile", id, entry, "--store", store, "--assume-entry"]);
        let text = result["pseudocode"].as_str().unwrap();
        assert!(
            tokens.iter().all(|token| text.contains(token)) && !text.contains("__opaque"),
            "{text}"
        );
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn retro_8051_division_reaches_pseudocode_and_keeps_device_reads() {
    let root = scratch("retro-div");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let input = root.join("arith.bin");
    for (bytes, want) in [
        (&[0x75, 0xf0, 3, 0x84, 0x22][..], " / "),
        (&[0x84, 0x22], "__undefined_8051_quotient"),
        (&[0x75, 0xf0, 0, 0x84, 0x22], "__undefined_8051_quotient"),
        (&[0x84, 0xe5, 0xf0, 0x22], "__undefined_8051_remainder"),
        (&[0x74, 0x45, 0x24, 0x58, 0xd4, 0x22], "return 3;"),
        (&[0x90, 0x12, 0x34, 0xe0, 0xe0, 0xf0, 0x22], "xdata_1234"),
    ] {
        fs::write(&input, bytes).unwrap();
        let result = zda(&[
            "firmware",
            "select",
            input.to_str().unwrap(),
            "--arch",
            "8051",
            "--store",
            store,
        ]);
        let answer = zda(&[
            "decompile",
            result["binary_id"].as_str().unwrap(),
            "0x0",
            "--store",
            store,
        ]);
        let text = answer["pseudocode"].as_str().unwrap();
        assert!(
            text.contains(want) && !text.contains("__opaque") && !text.contains("mips"),
            "{bytes:x?} {text}"
        );
        if want == "xdata_1234" {
            assert_eq!(text.matches("= xdata_1234;").count(), 2, "{text}");
            assert_eq!(text.matches("xdata_1234 = ").count(), 1, "{text}");
        }
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn retro_register_evidence_requires_every_incoming_path() {
    let root = scratch("retro-join");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let input = root.join("join.bin");
    let select = |cpu: &str, bytes: &[u8]| {
        fs::write(&input, bytes).unwrap();
        let selected = zda(&[
            "firmware",
            "select",
            input.to_str().unwrap(),
            "--arch",
            cpu,
            "--store",
            store,
        ]);
        selected["binary_id"].as_str().unwrap().to_owned()
    };
    for (bytes, source) in [
        // An equal or unequal definition on the not-taken edge of JZ.
        (
            &[0x90, 0x12, 0x34, 0x60, 3, 0x90, 0x12, 0x34, 0xe0, 0x22][..],
            Some("0x8"),
        ),
        (
            &[0x90, 0x12, 0x34, 0x60, 3, 0x90, 0x12, 0x35, 0xe0, 0x22],
            None,
        ),
        // DJNZ back to MOVX, with and without a loop-carried DPTR update.
        (&[0x90, 0x12, 0x34, 0xe0, 0xdf, 0xfd, 0x22], Some("0x3")),
        (&[0x90, 0x12, 0x34, 0xe0, 0xa3, 0xdf, 0xfc, 0x22], None),
        // A call may change DPTR.
        (&[0x90, 0x12, 0x34, 0x12, 0, 8, 0xe0, 0x22, 0x22], None),
    ] {
        let id = select("8051", bytes);
        let refs = sites(&id, store, "0x11234");
        let expected: Vec<_> = source
            .map(|s| (s.to_owned(), "data_read".to_owned()))
            .into_iter()
            .collect();
        assert_eq!(refs, expected, "{bytes:x?}");
        let answer = zda(&["decompile", &id, "0x0", "--store", store]);
        let text = answer["pseudocode"].as_str().unwrap();
        assert_eq!(
            text.contains("xdata_1234"),
            source.is_some(),
            "{bytes:x?} {text}"
        );
    }
    for (op, guarded) in [(0xea, false), (0xf8, true), (0x28, true)] {
        // CLD / BEQ skip / NOP, SED or PLP / ADC #1 / RTS
        let id = select("6502", &[0xd8, 0xf0, 1, op, 0x69, 1, 0x60]);
        let answer = zda(&["decompile", &id, "0x0", "--store", store]);
        let text = answer["pseudocode"].as_str().unwrap();
        assert_eq!(text.contains("__mos6502_adc"), guarded, "{op:#x}: {text}");
        assert!(!text.contains("__opaque"), "{op:#x}: {text}");
    }
    for (cpu, bytes, op) in [
        ("6502", &[0x69, 0x27, 0x60][..], "__mos6502_adc"),
        ("65c02", &[0xf8, 0xf2, 0xff, 0x60], "__w65c02_sbc"),
    ] {
        let id = select(cpu, bytes);
        let answer = zda(&["decompile", &id, "0x0", "--store", store]);
        let text = answer["pseudocode"].as_str().unwrap();
        assert!(
            text.contains(op)
                && text.contains("mos_d=")
                && text.contains("mos_operand=")
                && text.contains("return ")
                && !text.contains("__opaque"),
            "{text}"
        );
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn retro_8051_separate_spaces_and_selected_bank() {
    let root = scratch("retro-8051");
    let path = root.join("banks.bin");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let mut rom = vec![0xa5; 0x20000];
    rom[..4].copy_from_slice(&[0x12, 0x80, 0, 0x22]); // common LCALL 8000 / RET
    rom[0x8000..0x8004].copy_from_slice(&[0x74, 7, 0x22, 0xa5]);
    rom[0x18000..0x18013].copy_from_slice(&[
        0x90, 0x12, 0x34, 0xe0, 0x44, 1, 0xf0, 0xa3, 0xf0, // DPTR reads, writes and increment
        0x78, 0x90, 0xf6, 0xf5, 0x90, // @R0 reaches upper IDATA, direct 90 is P1
        0x22, 0x90, 0x12, 0x34, 0xf0, // no reference after return
    ]);
    fs::write(&path, rom).unwrap();
    let path = path.to_str().unwrap();
    let select = |bank| {
        zda(&[
            "firmware", "select", path, "--arch", "8051", "--store", store, "--map", "0:0:4",
            "--map", bank,
        ])
    };
    let first = select("0x8000:0x8000:0x8000");
    let second = select("0x18000:0x8000:0x8000");
    assert_ne!(first["binary_id"], second["binary_id"]);
    let id = second["binary_id"].as_str().unwrap();
    let plan = zda(&["sweep-prepare", id, "--store", store]);
    assert_eq!(plan["candidate_count"], 2, "{plan}");
    assert_eq!(
        sites(id, store, "0x11234"),
        [
            ("0x8003".into(), "data_read".into()),
            ("0x8006".into(), "data_write".into())
        ]
    );
    assert_eq!(
        sites(id, store, "0x11235"),
        [("0x8008".into(), "data_write".into())]
    );
    assert_eq!(
        sites(id, store, "0x20090"),
        [("0x800b".into(), "data_write".into())]
    );
    assert_eq!(
        sites(id, store, "0x30090"),
        [("0x800c".into(), "data_write".into())]
    );
    assert!(sites(first["binary_id"].as_str().unwrap(), store, "0x11234").is_empty());
    let answer = zda(&["decompile", id, "0x8000", "--store", store]);
    let text = answer["pseudocode"].as_str().unwrap();
    for address in ["xdata_1234", "xdata_1235", "idata_90", "sfr_p1"] {
        assert!(text.contains(address), "{address}: {text}");
    }
    let bad = zda_fails(&["firmware", "inspect", path, "--arch", "8051"]);
    assert!(bad.contains("16-bit"), "{bad}");
    let bad = zda_fails(&[
        "firmware",
        "inspect",
        path,
        "--arch",
        "8051",
        "--map",
        "0:0:128",
        "--map",
        "512:100:128",
    ]);
    assert!(bad.contains("overlap"), "{bad}");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn retro_keil_follows_only_reachable_common_trampolines() {
    let root = scratch("keil");
    let path = root.join("banked.bin");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let mut rom = [0xa5; 192];
    rom[0..4].copy_from_slice(&[0x12, 0, 0x40, 0x22]); // call code in the selected bank
    rom[16..22].copy_from_slice(&[0x90, 0, 0x50, 2, 0, 0x30]); // ?B_BANK2
    rom[24..29].copy_from_slice(&[0x90, 0, 0x60, 1, 0x38]); // ?B_BANK1 using AJMP
    rom[32..38].copy_from_slice(&[0x90, 0, 0x68, 2, 0, 0x30]); // similar, unreachable
    rom[48] = 0x22;
    rom[56] = 0x22;
    rom[64..68].copy_from_slice(&[0x12, 0, 0x10, 0x22]); // call into bank 2
    rom[96..99].copy_from_slice(&[0x74, 42, 0x22]);
    rom[128] = 0x22;
    rom[144..152].copy_from_slice(&[0x90, 0x23, 0x45, 0xe0, 0x12, 0, 0x18, 0x22]);
    fs::write(&path, rom).unwrap();
    let path = path.to_str().unwrap();
    let args = [
        "--arch",
        "8051",
        "--store",
        store,
        "--map",
        "0:0:64",
        "--map",
        "bank:2:128:64:64:0x30",
        "--map",
        "bank:1:64:64:64:0x38",
    ];
    let select = |operation| zda(&[&["firmware", operation, path][..], &args].concat());
    let info = select("inspect");
    let result = select("select");
    assert_eq!(info["transfers"], result["transfers"]);
    assert_eq!(result["coverage"]["truncated"], false);
    let transfers = result["transfers"].as_array().unwrap();
    assert_eq!(transfers.len(), 2, "{result}");
    for (row, from, at, to, target, file) in [
        (&transfers[0], 1, 64, 2, 80, 144),
        (&transfers[1], 2, 84, 1, 96, 96),
    ] {
        assert_eq!(row["from_bank"], from);
        assert_eq!(row["call_site"], at);
        assert_eq!(row["to_bank"], to);
        assert_eq!(row["target"], target);
        assert_eq!(row["target_file_offset"], file);
    }
    let banks = result["banks"].as_array().unwrap();
    assert_eq!(banks[0]["bank"], 1);
    let first = banks[0]["binary_id"].as_str().unwrap();
    let second = banks[1]["binary_id"].as_str().unwrap();
    assert_ne!(first, second);
    assert_eq!(
        sites(second, store, "0x12345"),
        [("0x53".into(), "data_read".into())]
    );
    assert!(sites(first, store, "0x12345").is_empty());
    assert_eq!(banks[1]["view"]["entries"].as_array().unwrap().len(), 1);
    assert_eq!(banks[1]["view"]["entries"][0]["name"], "keil_target");
    let answer = zda(&["decompile", first, "0x60", "--store", store]);
    assert!(
        answer["pseudocode"]
            .as_str()
            .unwrap()
            .contains("return 0x2a"),
        "{answer}"
    );
    // The saved mapping is revalidated against the actual trampoline
    // in the common area, even when the caller supplies the view directly.
    let view: zda::raw_firmware::RawFirmwareView =
        serde_json::from_value(banks[1]["view"].clone()).unwrap();
    let reopen = |v| zda::image::Image::open_raw_firmware(std::path::Path::new(path), v);
    assert!(reopen(&view).is_ok());
    let mut wrong = view.clone();
    wrong.entries[0].address += 1;
    assert!(reopen(&wrong).is_err());
    let mut wrong = view.clone();
    wrong.entries[0].slot = Some(u64::MAX);
    assert!(reopen(&wrong).is_err());
    let mut wrong = view.clone();
    wrong.segments[1].file_offset = 1;
    assert!(reopen(&wrong).is_err());
    let mut wrong = view.clone();
    wrong.keil.as_mut().unwrap().helper = 0x38;
    assert!(reopen(&wrong).is_err());
    let mut wrong = view.clone();
    wrong.version = 1;
    wrong.architecture = "arm".into();
    assert!(reopen(&wrong).is_err());
    // A helper address cannot identify two different banks.
    let message = zda_fails(
        &[
            &["firmware", "inspect", path][..],
            &args[..9],
            &["bank:1:64:64:64:0x30"],
        ]
        .concat(),
    );
    assert!(message.contains("duplicate"), "{message}");
    // Changing the jump to an undeclared helper removes both links.
    rom[21] = 0x31;
    fs::write(path, rom).unwrap();
    assert_eq!(select("inspect")["transfers"], serde_json::json!([]));
    assert!(reopen(&view).is_err());
    // An unmapped direct jump and a computed jump both make the
    // traversal partial, even if no bank transfer was observed.
    for jump in [[0x02, 0x00, 0x80], [0x73, 0x00, 0x00]] {
        rom[..3].copy_from_slice(&jump);
        fs::write(path, rom).unwrap();
        let incomplete = select("inspect");
        assert_eq!(incomplete["status"], "partial");
        assert_eq!(incomplete["coverage"]["unresolved"], 2);
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn retro_limits_entry_point_and_unmapped_reset() {
    let root = scratch("retro-invalid");
    let path = root.join("short.bin");
    fs::write(&path, [0x60, 0, 0, 0, 0, 0, 0]).unwrap();
    let path = path.to_str().unwrap();
    for (args, phrase) in [
        (
            &["--arch", "6502", "--base", "0xfff9", "--vectors"][..],
            "reset vector",
        ),
        (&["--arch", "6502", "--base", "0xfffa"], "16-bit"),
        (
            &["--arch", "8051", "--base", "0x41", "--entry", "0x40"],
            "outside",
        ),
        (
            &["--arch", "8051", "--map", "0xffffffffffffffff:0:5"],
            "exceed",
        ),
        (&["--arch", "65c02", "--map", "0:0:5"], "8051"),
    ] {
        let message = zda_fails(&[&["firmware", "inspect", path][..], args].concat());
        assert!(message.contains(phrase), "{message}");
    }
    let ok = zda(&[
        "firmware", "inspect", path, "--arch", "8051", "--base", "0x41", "--entry", "0x43",
    ]);
    assert_eq!(ok["entry"], 0x43);
    fs::remove_dir_all(root).unwrap();
}
