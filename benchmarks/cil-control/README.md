<!-- Modified by APIzero for ZDA. See NOTICE. -->
# CIL method, transfer and sweep checks

These checks use the public CLI, MCP server and Rust readers. The test
programs build the sample assemblies in temporary directories.

## Method validation

Pseudocode v6 and control flow v2 check lexical exception transfers and
evaluation stack depths. Version 7 adds prefix-chain checks, including
branch targets at the start of the chain. It models supported memory
prefixes, block operations, constrained calls and method pointers. See
the [architecture guide](../../docs/architecture.md).

The comparisons read older pins, resume an older plan and prepare a
separate plan for current semantics. A transfer can be encoded accurately
and still be illegal. `edge_rows_complete` describes the stored rows.
Use `status`, `error` and the pseudocode diagnostics for legality. The
transfer reader alone does not infer evaluation stack heights, types or
method attributes.

## Reproduction

Use a new path for each output. Use the indicated historical binaries
for the baseline, with `zda` and `zda-mcp` of the same build in
each current directory. Reports record executable hashes. On Windows
append `.exe` to the stand-alone CLI arguments. Python 3.10 or later,
Rust 1.98.1 and the local .NET 8 SDK suffice. No NuGet package source is
needed. Run from this directory.

```sh
python verify.py "$CLI_V5" "$BIN_V6" eh6.json --version 6
python verify.py "$CLI_V5" "$BIN_V7" eh7.json --version 7
python check_prefixes.py "$CLI_V6" "$BIN_V7" prefixes.json

python fixtures.py out-eh
python fixtures.py out-prefix --prefixes
python verify.py "$CLI_V5" "$BIN_V7" eh-reuse.json --samples out-eh/samples
python check_prefixes.py "$CLI_V6" "$BIN_V7" prefix-reuse.json --samples out-prefix/samples
python runtime_oracle.py oracle --runtime "$DOTNET_RUNTIME"
python check_runtime.py "$BIN_V7/zda" "$DOTNET_RUNTIME" oracle runtime.json \
  --version 7 --workers 4 --rlib "$ZDA_RLIB" --serde-json "$SERDE_JSON_RLIB"
```

The last command needs matching Rust libraries from the same Cargo
target directory. A previously compiled `read_sweep.rs` can be supplied
with `--reader`. Use the corresponding v6 CLI, libraries and `--version 6`
for the old corpus. For desktop integration set `ZDA_GUI_MCP` to the
server executable and `ZDA_GUI_MANAGED_CIL` to
`out-prefix/samples/PrefixCases.dll`. From the repository root run
`cargo test --manifest-path gui/Cargo.toml --locked --lib live_managed_cil -- --ignored`.
The test opens the PE through the worker, checks pins, follows multiple
code and transfer pages and returns from the native index with the
managed history intact. It renders egui frames offscreen.
