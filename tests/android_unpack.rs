// Modified by APIzero for ZDA. See NOTICE.
//! End-to-end comparison on the repository's Java fixtures only. D8/R8
//! build the controls. All test wrappers are ordinary data archives, with
//! no executable loader. No Android application is run.
#![cfg(feature = "cli")]

use anyhow::{Context, Result, ensure};
use flate2::{
    Compression,
    write::{GzEncoder, ZlibEncoder},
};
use serde_json::{Value, json};
use std::{
    env, fs,
    io::{Cursor, Write},
    path::{Path, PathBuf},
    process::Command,
};
use zda::{dex_pseudocode_store, dex_sweep, store};

fn run(cmd: &mut Command) -> Result<Vec<u8>> {
    let result = cmd.output()?;
    ensure!(
        result.status.success(),
        "{cmd:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(result.stdout)
}

fn sdk_inputs(dir: &Path) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let tools = PathBuf::from(env::var_os("ZDA_BUILD_TOOLS").context("set ZDA_BUILD_TOOLS")?);
    let sdk = env::var_os("ZDA_ANDROID_JAR").context("set ZDA_ANDROID_JAR")?;
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("benchmarks/dex-compat");
    let classes = dir.join("classes");
    fs::create_dir(&classes)?;
    run(Command::new("javac")
        .args(["--release", "8", "-d"])
        .arg(&classes)
        .arg(src.join("Probe.java"))
        .arg(src.join("TypedCalls.java")))?;
    let rules = dir.join("rules.pro");
    fs::write(
        &rules,
        "-dontshrink\n-dontoptimize\n-keep,allowobfuscation class ** { *; }\n",
    )?;
    let compile = |name: &str, tool: &str, files: &[&str]| -> Result<Vec<u8>> {
        let dest = dir.join(name);
        fs::create_dir(&dest)?;
        let mut cmd = Command::new("java");
        cmd.arg("-cp")
            .arg(tools.join("lib/d8.jar"))
            .arg(format!("com.android.tools.r8.{tool}"))
            .args(["--release", "--min-api", "28", "--output"])
            .arg(&dest);
        if tool == "R8" {
            cmd.arg("--lib")
                .arg(&sdk)
                .arg("--pg-conf")
                .arg(&rules)
                .arg("--pg-map-output")
                .arg(dir.join("mapping.txt"));
        }
        run(cmd.args(files.iter().map(|p| classes.join(p))))?;
        Ok(fs::read(dest.join("classes.dex"))?)
    };
    let outer = compile("outer", "D8", &["zword/calls/TypedCalls.class"])?;
    let classes = ["Probe.class", "Peer.class"];
    let original = compile("original", "D8", &classes)?;
    let renamed = compile("renamed", "R8", &classes)?;
    let mapping = fs::read_to_string(dir.join("mapping.txt"))?;
    for name in ["Probe", "Peer"] {
        let key = format!("{name} -> ");
        let remapped = mapping
            .lines()
            .find_map(|l| l.strip_prefix(&key))
            .context("missing mapping")?;
        assert_ne!(remapped.trim_end_matches(':'), name);
    }
    Ok((outer, original, renamed))
}

fn archive(entries: &[(&str, &[u8])]) -> Result<Vec<u8>> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for &(name, bytes) in entries {
        writer.start_file(
            name,
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated),
        )?;
        writer.write_all(bytes)?;
    }
    Ok(writer.finish()?.into_inner())
}

fn gzip(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut buf = GzEncoder::new(Vec::new(), Compression::default());
    buf.write_all(bytes)?;
    Ok(buf.finish()?)
}

fn run_case(root: &Path, name: &str, input: &[u8]) -> Result<(PathBuf, Value)> {
    let case = root.join(name);
    fs::create_dir(&case)?;
    let path = case.join("input.bin");
    fs::write(&path, input)?;
    let store = case.join("store");
    let output = run(Command::new(env!("CARGO_BIN_EXE_zda"))
        .arg("apk-unpack")
        .arg("--path")
        .arg(path)
        .arg("--store")
        .arg(&store)
        .args(["--workers", "2"]))?;
    fs::write(case.join("report.json"), &output)?;
    Ok((store, serde_json::from_slice(&output)?))
}

// Reopen all saved rows. Compare separate stores so the plain input cannot
// supply the unpacked run with an already completed sweep.
fn pins(store: &Path, sweep: &Value, bytes: &[u8]) -> Result<Vec<String>> {
    let id = sweep["binary_id"].as_str().unwrap();
    assert_eq!(fs::read(store::open_snapshot(store, id)?)?, bytes);
    let r = dex_sweep::Runner::open(store, id, sweep["sweep_id"].as_str().unwrap())?;
    let page = r.read_page(0, 128)?;
    assert!(page.next_offset.is_none());
    let mut pins = Vec::new();
    for e in page.entries {
        let pin = e.result.unwrap().artifact_id.unwrap();
        let mut offset = 0;
        loop {
            let p = dex_pseudocode_store::page(
                store,
                id,
                e.class_index as usize,
                e.method_index,
                &pin,
                offset,
                64,
            )?;
            for row in &p.lines {
                assert!(!row.text.is_empty());
                let end = row.file_offset + 2 * row.code_units;
                assert_eq!(
                    row.bytes_hex,
                    bytes[row.file_offset..end]
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
                );
            }
            if let Some(next) = p.next_offset {
                offset = next;
            } else {
                assert_eq!(p.artifact.metadata.line_count, offset + p.lines.len());
                break;
            }
        }
        pins.push(pin);
    }
    Ok(pins)
}

#[test]
#[ignore = "requires local Android build-tools, android.jar and JDK"]
fn owned_standard_containers() -> Result<()> {
    let root = PathBuf::from(
        env::var_os("ZDA_UNPACK_OUT").context("set ZDA_UNPACK_OUT to a new directory")?,
    );
    fs::create_dir(&root)?;
    let (outer, d8, r8) = sdk_inputs(&root)?;
    let mut outcomes = Vec::new();
    for (label, data) in [("d8", d8), ("r8", r8)] {
        let (control, base) = run_case(&root, &format!("{label}-direct"), &data)?;
        let sweep = &base["dex"][0]["sweep"];
        let expected = pins(&control, sweep, &data)?;
        assert_eq!(expected.len(), 16);
        assert_eq!(sweep["complete"], 15);
        assert_eq!(base["dex_definitions"]["native"], 1);
        let wrap = |name: &str, bytes: &[u8]| archive(&[("classes.dex", &outer), (name, bytes)]);
        let feature = archive(&[("classes.dex", &data)])?;
        let zipped = archive(&[("feature/dex/classes.dex", &data)])?;
        let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
        z.write_all(&data)?;
        let gzip_data = gzip(&data)?;
        let inner = archive(&[("assets/body.dat", &gzip_data)])?;
        for (layout, input) in [
            ("multidex", wrap("classes2.dex", &data)?),
            ("opaque-name", wrap("assets/data.bin", &data)?),
            ("jar", wrap("assets/feature.jar", &feature)?),
            ("gzip", wrap("assets/chunk", &gzip_data)?),
            ("zlib", wrap("assets/chunk", &z.finish()?)?),
            ("zip-gzip-zip-gzip", wrap("assets/asset", &gzip(&inner)?)?),
            ("split-apk", archive(&[("splits/feature.apk", &feature)])?),
            ("bundle-path", zipped),
            (
                "duplicate",
                archive(&[
                    ("assets/a", &feature),
                    ("assets/b", &feature),
                    ("assets/c", &data),
                ])?,
            ),
        ] {
            let name = format!("{label}-{layout}");
            let (store, result) = run_case(&root, &name, &input)?;
            assert_eq!(result["problem_count"], 0, "{name}: {}", result["issues"]);
            let hits: Vec<_> = result["dex"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|r| r["sweep"]["binary_id"] == sweep["binary_id"])
                .collect();
            assert_eq!(hits.len(), 1, "{name}");
            let found = &hits[0]["sweep"];
            assert_eq!(pins(&store, found, &data)?, expected, "{name}");
            assert_eq!(found["complete"], 15);
            assert_eq!(found["pending"], 0);
            let legacy = store::android_apk::FullOptions::default().analyze(
                &store,
                result["binary_id"].as_str().unwrap(),
                |_| Ok(()),
            )?;
            let total = result["root_methods"]["complete"].as_u64().unwrap()
                + result["non_root_methods"]["complete"].as_u64().unwrap();
            outcomes.push(json!({"input":label,"layout":layout,"byte_identical":true,
                "matched_pins":expected.len(),"payload_complete":found["complete"],
                "before_complete":legacy.dex_methods.complete,"after_complete":total}));
            println!(
                "{name}: payload 15/15, pins 16/16, total complete {} -> {total}",
                legacy.dex_methods.complete
            );
        }
        let mut truncated = gzip_data;
        truncated.pop();
        for (layout, body) in [
            ("opaque", b"unrecognized test data".to_vec()),
            ("truncated", truncated),
        ] {
            let (store, report) = run_case(
                &root,
                &format!("{label}-{layout}"),
                &wrap("assets/data", &body)?,
            )?;
            assert_eq!(report["non_root_methods"]["complete"], 0);
            assert_eq!(report["root_methods"]["complete"], 4);
            assert_eq!(report["dex"].as_array().unwrap().len(), 1);
            assert!(store::open_snapshot(&store, sweep["binary_id"].as_str().unwrap()).is_err());
            if layout == "truncated" {
                assert_eq!(report["problem_count"], 1);
            }
            outcomes.push(json!({"input":label,"layout":layout,"payload_complete":0,
                "false_positive":false,"problems":report["problem_count"]}));
        }
    }
    fs::write(
        root.join("coverage.json"),
        serde_json::to_vec_pretty(&outcomes)?,
    )?;
    Ok(())
}
