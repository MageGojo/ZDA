// Modified by apizero for ZDA. See NOTICE.
//! In-process binary analysis for Rust applications and AI hosts.
//!
//! Start with [`Engine`]. Import a path, bytes or a stream, inspect a
//! [`Binary`], and use its selector or an existing result ID. All operations
//! use the same content-addressed store as the CLI. No service is started.
//!
//! # Choosing features
//!
//! Disable the default `cli` and `mcp` features when embedding the library.
//! Choose one or more of `native`, `wasm`, `jvm`, `dex` and `cil`. Add `archive`
//! for ZIP members, or use `jar` for JVM classes in archives. `bytecode`
//! includes all four bytecode backends and archives. `decompile` combines
//! `bytecode` with `native`. `full` includes all library extensions.
//!
//! ```toml
//! [dependencies]
//! zda = { path = "../ZDA", default-features = false, features = ["wasm"] }
//! ```
//!
//! # Reading a function
//!
//! A single call returns a bounded page. Check its status before presenting
//! the result. Use `Engine::write_code` to stream every line, or save the
//! returned pin and retrieve subsequent pages with `Engine::read_code`.
//!
//! ```no_run
//! # fn main() -> zda::Result<()> {
//! # #[cfg(feature = "wasm")]
//! # {
//! use zda::{Engine, Function};
//! let engine = Engine::new(".zda")?;
//! let binary = engine.open("module.wasm")?;
//! let code = binary.decompile(Function::Wasm { index: 0 })?;
//! println!("{}\n{}", code.status(), code.text());
//! # }
//! # Ok(())
//! # }
//! ```
//!
//! The format-specific modules remain public for lower-level callers.

// `unsafe` is denied for the whole package by `[lints.rust]` in Cargo.toml.
// Test builds are exempt: the emulator tests run fixed instruction bytes on
// the host CPU and the import-path tests call libc to set up fixtures.
#![cfg_attr(test, allow(unsafe_code))]
// Shared test fixtures are included with `#[path]` by more than one test
// module in this crate; each inclusion is a distinct module by design.
#![cfg_attr(test, allow(clippy::duplicate_mod))]

/// With the `mimalloc` feature, mimalloc is the global allocator of every
/// zda executable. Allocation is a quarter to a third of a whole-binary
/// sweep's cycles under the system allocator (benchmarks/results/
/// speed-profile-1); mimalloc cuts sweep CPU by 10 to 17% and raises peak
/// RSS by 24 to 46% (speed-batch7), so it is off by default. It is compiled
/// from the C source vendored in `libmimalloc-sys`, with no network access
/// at build time. Analysis output does not depend on the allocator. The
/// fuzz crate does not enable the feature, so the sanitizers see every
/// allocation there.
#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(feature = "native")]
/// The version that is part of every stored identity: the analyzer version
/// in a manifest, the name of a semantic cache entry, a graph analyzer name
/// and a sweep profile name. An artifact ID is a digest over these, so it
/// changes with this string.
///
/// A build of the package uses the package version. The unit tests of this
/// library use `RECORDED_UNDER` instead, the package version their recorded
/// artifact IDs, sweep keys and manifests were made with, so those tests
/// compare real IDs whatever the package version is now. The names are
/// compile-time constants joined with `concat!`, which is why the version
/// is chosen here and not passed to each derivation as an argument.
/// `a_real_build_names_its_artifacts_after_the_package_version` in
/// `tests/sweep_run_to_completion.rs` checks the names a real build stores.
#[cfg(not(test))]
macro_rules! identity_version {
    () => {
        env!("CARGO_PKG_VERSION")
    };
}
#[cfg(feature = "native")]
#[cfg(test)]
macro_rules! identity_version {
    () => {
        "0.1.0"
    };
}

#[cfg(feature = "native")]
/// The package version the recorded artifact IDs in this library's unit
/// tests were made with. Changing it invalidates every one of them.
#[cfg(test)]
pub(crate) const RECORDED_UNDER: &str = identity_version!();

#[cfg(feature = "native")]
mod aarch64;
#[cfg(feature = "native")]
mod aarch64_ext;
#[cfg(feature = "native")]
mod aarch64_jump_table;
#[cfg(feature = "full")]
pub mod aea;
#[cfg(feature = "full")]
pub mod aea_crypto;
#[cfg(feature = "full")]
pub mod aea_reader;
#[cfg(feature = "native")]
pub mod analysis;
#[cfg(feature = "full")]
pub mod android_jni;
#[cfg(feature = "full")]
pub mod android_jni_ioctl;
#[cfg(feature = "full")]
pub mod android_jni_render;
#[cfg(feature = "full")]
pub mod android_resource_store;
#[cfg(feature = "full")]
pub mod android_resources;
#[cfg(feature = "full")]
pub mod apfs;
#[cfg(feature = "full")]
pub mod apfs_file;
#[cfg(feature = "full")]
pub mod apple_archive;
#[cfg(feature = "full")]
pub mod ar_archive;
#[cfg(feature = "native")]
mod arm32;
#[cfg(feature = "native")]
mod arm32_plt;
pub mod artifact;
#[cfg(feature = "native")]
pub mod batch_pack;
#[cfg(feature = "native")]
pub mod callee_effects;
#[cfg(target_os = "macos")]
pub mod macos_path_trust;
// Uses FFI the standard library does not cover (SUP-A1).
#[cfg(feature = "native")]
#[allow(unsafe_code)]
pub mod capsule;
#[cfg(feature = "native")]
pub mod catalog;
#[cfg(feature = "native")]
mod cell_decode;
#[cfg(feature = "native")]
mod cell_ppu;
#[cfg(feature = "native")]
mod cell_spu;
#[cfg(feature = "cil")]
mod cil_pseudocode;
#[cfg(feature = "cil")]
pub mod cil_pseudocode_store;
#[cfg(feature = "cil")]
pub mod cil_store;
#[cfg(feature = "cil")]
pub mod cil_sweep;
#[cfg(feature = "cil")]
pub mod clr;
#[cfg(feature = "native")]
pub mod coff_obj;
#[cfg(feature = "full")]
pub mod cryptex;
#[cfg(feature = "full")]
pub mod cryptex_agent;
#[cfg(feature = "dex")]
mod dalvik_calls;
#[cfg(feature = "dex")]
mod dalvik_exceptions;
#[cfg(feature = "dex")]
mod dalvik_float;
#[cfg(feature = "dex")]
mod dalvik_flow;
#[cfg(feature = "dex")]
mod dalvik_pseudocode;
#[cfg(feature = "dex")]
mod dalvik_refs;
#[cfg(feature = "full")]
pub mod decmpfs;
#[cfg(feature = "native")]
pub mod decomp_store;
#[cfg(feature = "native")]
pub mod decompile;
#[cfg(feature = "native")]
pub mod demangle_msvc;
#[cfg(feature = "native")]
pub mod demangle_swift;
#[cfg(feature = "dex")]
pub mod dex;
#[cfg(feature = "dex")]
pub mod dex_pseudocode_store;
#[cfg(feature = "dex")]
pub mod dex_store;
#[cfg(feature = "dex")]
pub mod dex_sweep;
#[cfg(feature = "native")]
pub mod discovery;
#[cfg(any(feature = "native", feature = "cil"))]
mod display_text;
#[cfg(feature = "full")]
pub mod dmg;
#[cfg(feature = "native")]
mod dyld_analysis;
#[cfg(feature = "native")]
pub mod dyld_cache;
#[cfg(zda_commands)]
pub mod dyld_cli;
#[cfg(feature = "native")]
pub mod dyld_code;
#[cfg(feature = "native")]
pub mod dyld_inplace;
#[cfg(feature = "native")]
pub mod dyld_macho;
#[cfg(feature = "native")]
pub mod dyld_meta;
#[cfg(feature = "native")]
pub mod dyld_objc;
#[cfg(feature = "native")]
pub mod dyld_query;
#[cfg(feature = "native")]
pub mod dyld_reader;
#[cfg(feature = "native")]
pub mod dyld_slide;
#[cfg(feature = "native")]
pub mod dyld_sparse;
#[cfg(feature = "native")]
pub mod dyld_symbols;
#[cfg(feature = "native")]
pub mod dyld_view;
#[cfg(feature = "native")]
mod dyld_warm;
#[cfg(feature = "native")]
mod elf_aps2;
#[cfg(feature = "native")]
pub mod elf_rel;
pub mod engine;
pub use anyhow::{Error, Result};
pub use artifact::{ArtifactInfo, ArtifactKind};
#[cfg(zda_analyzer)]
pub use engine::{
    Analyzer, CodeId, CodePage, Counts, EvidencePage, Function, IntegrityEntry, IntegrityPage,
    MissingFeature, Progress, ResultIntegrity, RowStatus, Sweep, SweepId, SweepPage, SweepRow,
};
pub use engine::{Binary, Engine, Page};
#[cfg(feature = "native")]
pub use engine::{NativeAnnotations, NativePage, RawLayout};
pub use store::ImportRootAnchor;
#[cfg(zda_analyzer)]
pub use sweep::SweepStatus;
#[cfg(feature = "native")]
mod elf_relr;
#[cfg(feature = "native")]
pub mod fileset_view;
#[cfg(feature = "native")]
pub mod function_definitions;
#[cfg(feature = "native")]
pub mod function_index;
#[cfg(feature = "native")]
mod go_moduledata;
#[cfg(feature = "native")]
pub mod go_pclntab;
#[cfg(feature = "native")]
mod go_pe;
#[cfg(feature = "native")]
mod graph_codec;
#[cfg(feature = "full")]
pub mod hfs;
#[cfg(feature = "native")]
pub mod ident;
#[cfg(feature = "native")]
pub mod image;
#[cfg(feature = "native")]
pub mod img4;
#[cfg(feature = "full")]
pub mod img4_decode;
// Apple boot-chain, SEP and platform firmware formats.
#[cfg(feature = "full")]
pub mod build_manifest;
#[cfg(feature = "full")]
pub mod build_manifest_plist;
#[cfg(feature = "full")]
pub mod devicetree;
#[cfg(feature = "native")]
pub mod firmware_base;
#[cfg(feature = "native")]
mod i386_jump_table;
#[cfg(feature = "native")]
mod i386_plt;
#[cfg(feature = "full")]
pub mod i64;
#[cfg(feature = "native")]
pub mod iboot;
#[cfg(feature = "full")]
pub mod iboot_symbols;
#[cfg(feature = "full")]
pub mod im4m;
#[cfg(feature = "full")]
mod im4m_der;
#[cfg(feature = "full")]
mod im4m_digest;
#[cfg(feature = "full")]
pub mod img4_crypt;
#[cfg(feature = "full")]
mod img4_crypt_aes;
#[cfg(feature = "native")]
pub mod instruction_window;
mod io_stats;
#[cfg(feature = "full")]
pub mod ipsw;
#[cfg(feature = "native")]
pub mod ir;
#[cfg(feature = "native")]
pub mod iso9660;
#[cfg(any(feature = "dex", feature = "native"))]
pub mod isolation;
#[cfg(feature = "native")]
pub mod jump_table;
#[cfg(feature = "jvm")]
pub mod jvm;
#[cfg(feature = "jvm")]
mod jvm_archive;
#[cfg(feature = "jvm")]
mod jvm_dynamic;
#[cfg(feature = "jvm")]
mod jvm_ops;
#[cfg(feature = "jvm")]
mod jvm_pseudocode;
#[cfg(feature = "jvm")]
pub mod jvm_store;
#[cfg(feature = "jvm")]
pub mod jvm_sweep;
#[cfg(feature = "native")]
pub mod kernel_fixups;
#[cfg(feature = "full")]
pub mod kernel_query;
#[cfg(feature = "native")]
pub mod kernel_symbols;
#[cfg(feature = "native")]
pub mod kernelcache;
#[cfg(feature = "native")]
mod leb128;
#[cfg(feature = "native")]
mod libid;
#[cfg(feature = "native")]
mod line_codec;
#[cfg(feature = "native")]
pub mod lookup;
#[cfg(feature = "full")]
pub mod lzbitmap;
#[cfg(feature = "full")]
pub mod lzvn;
#[cfg(feature = "native")]
pub mod macho_fileset;
#[cfg(feature = "native")]
pub mod macho_fixups;
#[cfg(feature = "native")]
mod macho_unwind;
#[cfg(feature = "native")]
pub mod mcp_json;
#[cfg(feature = "native")]
mod mips;
#[cfg(feature = "native")]
mod mips_ir;
#[cfg(feature = "full")]
pub mod orbis_pkg;
#[cfg(feature = "full")]
pub mod playstation_pkg;
#[cfg(feature = "full")]
pub mod playstation_sfo;
#[cfg(feature = "native")]
mod prospero_fixups;
#[cfg(feature = "full")]
pub mod ps_tim;
#[cfg(feature = "full")]
pub mod ps_vag;
#[cfg(feature = "native")]
mod psx;
#[cfg(feature = "full")]
pub mod xa_audio;
// Objective-C and Swift metadata (objc-swift track).
#[cfg(feature = "native")]
/// Saved annotations (batch 10, track annot).
pub mod annotations;
#[cfg(feature = "native")]
/// C++ class recovery (batch 10b, track cpp).
pub mod classes;
#[cfg(feature = "native")]
pub mod data_refs;
#[cfg(feature = "emulate")]
pub mod emulate;
#[cfg(feature = "native")]
pub mod gba;
#[cfg(feature = "native")]
mod gba_flow;
#[cfg(feature = "native")]
mod gba_frame;
#[cfg(feature = "native")]
mod gba_ir;
#[cfg(feature = "native")]
mod gba_rom;
#[cfg(feature = "native")]
mod gba_view;
#[cfg(feature = "native")]
pub mod macho_meta;
#[cfg(feature = "native")]
pub mod macho_meta_query;
#[cfg(feature = "native")]
pub mod macho_slice_view;
#[cfg(feature = "native")]
pub mod native_preview;
#[cfg(feature = "native")]
pub mod native_view;
#[cfg(feature = "native")]
mod nav_file;
#[cfg(feature = "native")]
mod nav_format;
#[cfg(feature = "native")]
pub mod objc;
#[cfg(feature = "native")]
pub mod objc_types;
#[cfg(feature = "native")]
pub mod onecall;
#[cfg(feature = "full")]
pub mod pbzx;
#[cfg(feature = "full")]
pub mod pbzx_xz;
#[cfg(feature = "native")]
pub mod pe_header;
#[cfg(feature = "native")]
pub mod pe_import_calls;
#[cfg(feature = "native")]
pub mod pe_metadata;
#[cfg(feature = "native")]
pub mod pe_resource_links;
#[cfg(feature = "native")]
pub mod pe_resources;
#[cfg(feature = "native")]
pub mod quick_refs;
#[cfg(feature = "native")]
mod r5900;
#[cfg(feature = "native")]
pub mod raw_firmware;
#[cfg(zda_commands)]
pub mod raw_firmware_cli;
#[cfg(feature = "native")]
#[cfg(test)]
mod recursion_probe;
#[cfg(feature = "native")]
pub mod references;
#[cfg(feature = "native")]
mod riscv;
#[cfg(feature = "native")]
mod riscv_ir;
#[cfg(feature = "native")]
mod riscv_jump_table;
#[cfg(feature = "full")]
pub mod rtkit;
#[cfg(feature = "native")]
mod rules;
#[cfg(feature = "full")]
pub mod secret;
#[cfg(feature = "native")]
mod selector_trace;
#[cfg(any(feature = "native", feature = "dex", feature = "jvm", feature = "cil"))]
mod semantic_pack;
#[cfg(feature = "full")]
pub mod sep;
#[cfg(feature = "full")]
pub mod slb2;
pub mod snapshot_verify;
// Uses FFI the standard library does not cover (SUP-A1).
#[cfg(feature = "native")]
#[allow(unsafe_code)]
pub mod source_index;
#[cfg(feature = "source")]
mod source_rust;
#[cfg(feature = "source")]
pub mod source_symbols;
#[cfg(feature = "native")]
pub mod ssa;
// Uses FFI the standard library does not cover (SUP-A1).
#[allow(unsafe_code)]
pub mod store;
#[cfg(feature = "native")]
pub mod strings;
#[cfg(zda_analyzer)]
#[cfg_attr(not(feature = "native"), path = "sweep/records.rs")]
pub mod sweep;
#[cfg(zda_analyzer)]
mod sweep_results;
#[cfg(feature = "native")]
pub mod swift;
#[cfg(feature = "native")]
pub mod symbols;
#[cfg(test)]
#[path = "../tests/common/native_fixtures.rs"]
pub(crate) mod test_fixtures;
#[cfg(feature = "native")]
pub mod thread_starts;
#[cfg(feature = "native")]
mod thumb_it;
#[cfg(feature = "full")]
pub mod trustcache;
#[cfg(feature = "native")]
mod unwind_fragments;
#[cfg(feature = "native")]
pub mod vita;
#[cfg(feature = "wasm")]
pub mod wasm;
#[cfg(feature = "wasm")]
mod wasm_pseudocode;
#[cfg(feature = "wasm")]
mod wasm_scalar;
#[cfg(feature = "wasm")]
pub mod wasm_store;
#[cfg(feature = "wasm")]
pub mod wasm_sweep;
#[cfg(feature = "native")]
pub mod wiiu_rpx;
// The principal rules and the operator override compile everywhere; the
// checks themselves are Windows only.
pub mod windows_path_trust;
#[cfg(feature = "native")]
pub mod x86_32_abi;
#[cfg(feature = "native")]
pub mod x86_32_results;
#[cfg(feature = "native")]
pub mod xbe;
#[cfg(feature = "native")]
pub mod xdvdfs;
#[cfg(feature = "native")]
pub mod xnu_plist;
#[cfg(feature = "native")]
pub mod xnu_tables;
// Code and data search (batch 10, search track).
#[cfg(feature = "search")]
pub mod search;

// Comparing two builds (batch 10 diff track).
#[cfg(feature = "bindiff")]
pub mod bindiff;
// IDA and Ghidra interchange (batch 10, interop track).
#[cfg(feature = "native")]
pub mod interop;
// Types and debug info (batch 10, types track).
#[cfg(feature = "native")]
pub mod types;

// A client of a live debug server (batch 10b, debug track).
#[cfg(feature = "debugger")]
pub mod debugger;
// More processors: PowerPC (batch 10b, procs track).
#[cfg(feature = "native")]
mod power;
#[cfg(feature = "native")]
mod power_ir;
#[cfg(feature = "native")]
mod power_plt;

// Patching a binary (batch 10b, patch track).
// Uses FFI the standard library does not cover (SUP-A1).
#[cfg(feature = "patch")]
#[allow(unsafe_code)]
pub mod patch;
// More processors: SPARC (batch 10b, sparcetc track).
#[cfg(feature = "native")]
mod sparc;
#[cfg(feature = "native")]
mod sparc_ir;
// More processors: AVR (batch 10b, sparcetc track).
#[cfg(feature = "native")]
mod avr;
#[cfg(feature = "native")]
mod avr_ir;
#[cfg(feature = "native")]
mod retro;
// More processors: Xtensa (batch 10b, sparcetc track).
#[cfg(feature = "native")]
mod xtensa;
#[cfg(feature = "native")]
mod xtensa_ir;
// More processors: Motorola 68000 family (raw images, Mega Drive ROMs).
#[cfg(feature = "native")]
mod m68k;
#[cfg(feature = "native")]
mod m68k_ir;
// More processors: big-endian MIPS, 32 and 64 bit (batch 10b, mipsbe track).
#[cfg(feature = "native")]
mod mips64;
#[cfg(feature = "native")]
mod mips64_ir;
// Library function signatures (batch 10b, libsig track).
#[cfg(feature = "native")]
pub mod libsig;
// 16-bit NE (New Executable) format for Windows 3.x and OS/2 1.x.
#[cfg(feature = "native")]
pub mod dos;
#[cfg(feature = "native")]
pub mod ne;
// Text inside long string runs (batch 12, losses track).
#[cfg(feature = "native")]
pub mod string_runs;
