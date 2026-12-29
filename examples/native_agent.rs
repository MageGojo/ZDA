// Modified by apizero for ZDA. See NOTICE.
//! Run with --no-default-features --features native --example native_agent.
//! Optional arguments are a private store directory, a file to read and
//! a hexadecimal virtual address. With an address, emit annotations on
//! stderr as JSON lines. An optional fourth argument supplies a pinned
//! exception or indirect-branch observation. Only pseudocode goes to stdout.
use std::{
    io::{Read, Write},
    path::PathBuf,
};
use zda::{
    CodeId, Engine, Page, Result,
    decompile::provenance::{DispatchFacts, ExceptionFacts},
};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    pin: CodeId,
    routine: Option<u64>,
    call: u64,
    #[serde(default)]
    tail: bool,
    facts: Facts,
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Facts {
    Exception(ExceptionFacts),
    Indirect(DispatchFacts),
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let store = args
        .next()
        .map(PathBuf::from)
        .unwrap_or_else(|| ".zda-example".into());
    let engine = Engine::new(store)?;
    let binary = match args.next() {
        Some(path) => engine.open(path)?,
        None => engine.open_bytes(include_bytes!("../tests/fixtures/every_kind/x64.elf"))?,
    };
    let address = args.next();
    let observation = args
        .next()
        .map(|path| -> Result<Observation> {
            let mut bytes = Vec::new();
            std::fs::File::open(path)?
                .take(16385)
                .read_to_end(&mut bytes)?;
            anyhow::ensure!(bytes.len() <= 16384, "observation too large");
            Ok(serde_json::from_slice(&bytes)?)
        })
        .transpose()?;
    anyhow::ensure!(args.next().is_none(), "unexpected arguments");
    let preview = match &address {
        Some(text) => {
            let text = text.to_string_lossy();
            let digits = text
                .strip_prefix("0x")
                .or_else(|| text.strip_prefix("0X"))
                .unwrap_or(&text);
            binary.decompile(u64::from_str_radix(digits, 16)?)?
        }
        None => binary.decompile_entry()?,
    };
    if address.is_some() {
        let pin = preview.pin();
        if let Some(event) = &observation {
            anyhow::ensure!(event.pin == pin, "observation does not match this pin");
        }
        let mut selection = None;
        // Reading the graph once also works when both views are requested.
        let graph = engine.read_graph(&pin, Page::new(0, 1))?;
        let cleanup = graph.exception_cleanup.as_ref();
        let summary = serde_json::json!({
            "status": preview.status(),
            "pin": &pin,
            "fh3": cleanup.and_then(|e| e.pe_fh3()),
            "c_scope": cleanup.and_then(|e| e.pe_c_scope()),
            "fixed_table_jumps": engine.read_fixed_table_jumps(&pin)?,
        });
        eprintln!("{summary}");
        let mut out = std::io::stdout().lock();
        for page in engine.annotated_native_pages(&pin, Page::new(0, 128)) {
            let page = page?;
            let mut notes = page.annotations;
            if let Some(event) = &observation {
                for call in notes.calls.iter().filter(|c| {
                    c.routine == event.routine
                        && c.site.source.address == event.call
                        && c.site.tail == event.tail
                }) {
                    let detail = call
                        .details
                        .as_ref()
                        .ok_or_else(|| anyhow::anyhow!("no unique call details"))?;
                    let result = match &event.facts {
                        Facts::Exception(facts) => {
                            anyhow::ensure!(
                                !event.tail,
                                "tail calls have no local exception selection"
                            );
                            let scope = detail.protection.as_ref().ok_or_else(|| {
                                anyhow::anyhow!("no unique protection for this call")
                            })?;
                            serde_json::json!({"call":event.call,"routine":event.routine,"exception_selection":scope.select(facts)})
                        }
                        Facts::Indirect(facts) => {
                            let observed = detail.observed_target(facts).ok_or_else(|| {
                                anyhow::anyhow!("inconsistent or unsupported branch observation")
                            })?;
                            serde_json::json!({"call":event.call,"routine":event.routine,"observed_target":observed})
                        }
                    };
                    anyhow::ensure!(
                        selection.as_ref().is_none_or(|r| r == &result),
                        "ambiguous call observation"
                    );
                    selection = Some(result);
                }
            }
            // The declaration report belongs to the function as a whole.
            if notes.offset != 0 {
                notes.types = None;
            }
            // Keep the scope on every intersecting page. Its declarations
            // and fixed dispatches only need to be printed once.
            for r in &mut notes.routines {
                if r.scope.first_line < notes.offset {
                    r.types = None;
                    r.fixed_table_jumps.clear();
                    r.memory.clear();
                }
            }
            eprintln!("{}", serde_json::to_string(&notes)?);
            for (index, line) in page.lines.iter().enumerate() {
                if notes.offset != 0 || index != 0 {
                    out.write_all(b"\n")?;
                }
                out.write_all(line.text.as_bytes())?;
            }
        }
        out.flush()?;
        if observation.is_some() {
            let result = selection
                .ok_or_else(|| anyhow::anyhow!("call not found in the selected routine"))?;
            eprintln!("{result}");
        }
        return Ok(());
    } else {
        eprintln!("status = {}", preview.status());
    }
    // Stream every page to stdout without building one large string.
    engine.write_code(&preview.pin(), std::io::stdout().lock())
}
