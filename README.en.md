<!-- Modified by apizero for ZDA. See NOTICE. -->
<p align="center"><img src="docs/assets/zda-logo.png" width="108" alt="ZDA"></p>

<h1 align="center">ZDA · 零析</h1>

<p align="center"><strong>Zero Disassembler &amp; Analyzer</strong> · apizero</p>
<p align="center"><a href="README.md">简体中文</a> · <a href="docs/cli-reference.md">CLI reference</a> · <a href="#desktop">Desktop</a> · <a href="#disclaimer">Disclaimer</a></p>

ZDA is an open-source binary analysis engine and decompiler written in Rust. Start with a string, a symbol or an address, follow the references and check the resulting pseudocode against the original instructions. The command line, Rust API, optional desktop and MCP server can share a local analysis store.

apizero maintains ZDA independently. The project derives from [Zword by Patrick Saif and contributors](https://github.com/sai2fast/zword).

## Build from source

Install [Rust](https://rustup.rs/) and a system linker. The repository pins Rust 1.98.1. See the [platform requirements](docs/install.md#build-from-source).

```sh
git clone https://github.com/MageGojo/ZDA.git
cd ZDA
cargo install --locked --path . --bin zda --bin zda-mcp
zda --version
```

Use a program you built or have permission to inspect. This example assumes a retained symbol named `main`. You can also supply a function address.

```sh
zda inspect ./sample.elf
zda find-function ./sample.elf main
zda decompile ./sample.elf main --text
zda callers ./sample.elf main
```

The CLI writes JSON by default. Check the status and diagnostics of each result. `inspect` reads the file directly. The next three commands import the file on first use and keep copies of inputs and analysis data in `.zda`. Pass `--store` to those commands to choose a protected location.

## Desktop

Build both programs into the same directory so that the GUI can locate its server.

```sh
cargo build --locked --release --bin zda-mcp --target-dir gui/target
cargo build --locked --release --manifest-path gui/Cargo.toml --target-dir gui/target
```

Run `gui\target\release\zda-gui.exe` on Windows or `./gui/target/release/zda-gui` on macOS or Linux. See the [desktop guide](gui/README.md) for navigation and platform dependencies.

## MCP and Rust

For a local stdio server, place authorized inputs in a separate directory and start `zda-mcp --store .zda --import-root ./samples`. Use absolute paths in [client configuration files](examples/mcp/README.md). Run `zda-mcp setup --print` to preview setup changes. Check your client's data-sharing settings before sending results to a model.

To embed the library, select only the formats you need. For native code, use the following dependency from a sibling project.

```toml
[dependencies]
zda = { path = "../ZDA", default-features = false, features = ["native"] }
```

See the [Rust examples](examples), [analysis workflow](docs/agent-workflow.md) and [pseudocode semantics](docs/pseudocode-semantics.md). The engine supports native and selected firmware formats, DEX, JVM, CIL and Wasm. Coverage varies by file format and instruction set.

## Verification and origin

```sh
cargo test --locked --lib --test rust_library
cargo test --locked --manifest-path gui/Cargo.toml
```

ZDA retains the commit history of [the Zword 0.2.6 source snapshot](https://github.com/sai2fast/zword/tree/9c99967111a889da95b594ac0f092c4118b0bfb3) and the changes in [upstream PR 217](https://github.com/sai2fast/zword/pull/217). Historical [benchmarks](benchmarks/README.md) and [release notes](CHANGELOG.md) credited to Zword apply to the specified upstream builds. Measure this checkout separately.

See the [Apache License 2.0](LICENSE), [attribution notice](NOTICE), [dependency licenses](licenses) and [GUI notices](gui/NOTICES.md). For security reports, read [SECURITY.md](SECURITY.md).

## Disclaimer

Use ZDA only on files you own or are authorized to analyze. Respect applicable law, licenses, privacy and third-party rights. Do not use ZDA for unauthorized access or data theft.

Decompiled output is an inference and can be incomplete or wrong. Verify important conclusions against the original bytes and independent evidence. Isolate untrusted files and protect local inputs, credentials and stored analysis.

This software is provided “as is” without warranties to the extent permitted by law. Sections 7 and 8 of the [Apache License 2.0](LICENSE) describe the warranty disclaimer, limitations of liability and applicable exceptions.
