<!-- Modified by apizero for ZDA. See NOTICE. -->
# Core WebAssembly and whole-run measurements

## Coverage and behavior

`modules.mjs` directly encodes five small modules. Node v24.14.0
(V8 13.6.233.17-node.41) validates the files and executes only the
valid core modules. Each oracle records original instruction bytes,
export behavior and SHA-256. The baseline CLI prepares a sliced plan
and processes one eligible function. The current CLI continues the
same plan with four workers, emits all result pages, then reopens it
with a single worker. The MCP process uses a separate store. It
advances by bounded requests and checks the same ordered rows,
operator pages, pseudocode, statuses, offsets and artifact IDs.

## Reproduction

Run in this directory with Python 3.10 or newer. Use a fresh output
path. Provide the earlier sliced CLI, a directory containing the current
CLI and MCP server, and an optimized CLI built with
`cargo build --locked --release --bin zda`. The executable arguments
on Windows include `.exe`. No Node packages are required.

```sh
node modules.mjs samples
python verify.py "$SLICED_CLI" "$BIN_DIR" checks.json --samples samples
python measure.py "$RELEASE_CLI" wasm samples/Module.wasm timings.json
python measure.py "$RELEASE_CLI" cil "$DOTNET_RUNTIME/System.Collections.dll" cil.json
```

Omit `--samples` to regenerate the inputs in a temporary directory.
To run the offscreen desktop tests, set `ZDA_GUI_MCP` to the server
and `ZDA_GUI_MANAGED` to the generated sample directory. At the
repository root run `cargo test --manifest-path gui/Cargo.toml --locked
--lib live_managed_wasm -- --ignored`. The tests follow the separate
export and function tables, validate independent raw and pseudocode
pins, stop after 32 locals, reopen with 98 pending, and ensure a failing
body leaves its neighbors accessible.
