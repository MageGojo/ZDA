// Modified by apizero for ZDA. See NOTICE.
//! Build a compact, image-local index from native pipeline results.
//! Usage: native_behavior IMAGE HEX_ENTRIES_FILE NAME_PREFIX [DEPTH]
use std::{
    env, fs,
    io::{self, Write},
    path::PathBuf,
};
use zda::{
    analysis::{Limits, analyze_function},
    decompile::{
        behavior::{Program, Routine},
        callees::CalleeNames,
        pipeline::{self, Context},
    },
    image::Image,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1);
    let path = PathBuf::from(args.next().ok_or("missing image")?);
    let entries = fs::read_to_string(args.next().ok_or("missing entry list")?)?;
    let prefix = args
        .next()
        .ok_or("missing name prefix")?
        .into_string()
        .map_err(|_| "expected UTF-8 prefix")?;
    let depth = args
        .next()
        .map(|a| a.to_string_lossy().parse())
        .transpose()?
        .unwrap_or(2);
    let image = Image::open(&path)?;
    let names = CalleeNames::build(&image, Some((&env::current_dir()?, &path)));
    let mut program = Program::default();
    let mut omitted = Vec::new();
    for line in entries
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let entry = u64::from_str_radix(line.trim_start_matches("0x"), 16)?;
        let graph = match analyze_function(
            &image,
            entry,
            Limits {
                max_blocks: 2048,
                max_instructions: 8192,
            },
        ) {
            Ok(graph) => graph,
            Err(e) => {
                omitted.push((entry, e.to_string()));
                continue;
            }
        };
        let out = pipeline::run_with(&graph, &Context::current(), &names);
        if let Some(r) = Routine::from_output(&out) {
            program.insert(r);
        } else {
            omitted.push((entry, "no emitted native body".into()));
        }
    }
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    // Stream the routine records independently to avoid a second copy of the index.
    for r in program.routines() {
        serde_json::to_writer(&mut stdout, &("routine", r))?;
        writeln!(stdout)?;
    }
    serde_json::to_writer(&mut stdout, &("trace", program.trace(&prefix, depth)))?;
    writeln!(stdout)?;
    serde_json::to_writer(&mut stdout, &("bindings", program.bindings()))?;
    writeln!(stdout)?;
    serde_json::to_writer(&mut stdout, &("states", program.states()))?;
    writeln!(stdout)?;
    serde_json::to_writer(&mut stdout, &("omitted", omitted))?;
    writeln!(stdout)?;
    stdout.flush()?;
    Ok(())
}
