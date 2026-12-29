// Modified by apizero for ZDA. See NOTICE.
//! Run with --no-default-features --features wasm --example wasm_agent.
use std::ops::ControlFlow;
use std::path::PathBuf;
use zda::{Engine, Function, Result};

// (module (func (result i32) i32.const 42))
const MODULE: &[u8] =
    b"\0asm\x01\0\0\0\x01\x05\x01\x60\0\x01\x7f\x03\x02\x01\0\x0a\x06\x01\x04\0\x41\x2a\x0b";

fn main() -> Result<()> {
    let store = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| ".zda-example".into());
    let engine = Engine::new(store)?;
    let binary = engine.open_bytes(MODULE)?;
    let preview = binary.decompile(Function::Wasm { index: 0 })?;
    println!("{}", serde_json::to_string(&preview)?);

    // Persist the ID in the host and resume against the same store.
    let plan = binary.sweep()?;
    let saved = serde_json::to_string(plan.id())?;
    let resumed = engine.resume(&serde_json::from_str(&saved)?)?;
    resumed.run_with_progress(1, |progress| {
        eprintln!("pending {} of {}", progress.pending(), progress.total());
        ControlFlow::Continue(())
    })?;
    Ok(())
}
