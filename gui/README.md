<!-- Modified by apizero for ZDA. See NOTICE. -->
# ZDA desktop 0.2.6 preview

ZDA's desktop preview is an optional egui client for static analysis.
Build the GUI and the matching MCP server from this checkout as described in the [ZDA build guide](../README.en.md#desktop). Keep their notices with any redistributed binaries.

For an isolated workspace, run this command from the build output folder.

```powershell
$trial = Join-Path $env:LOCALAPPDATA 'ZDATrial'
.\zda-gui.exe --profile "$trial\profile" --store "$trial\store"
```

Use the **zda-mcp** executable from the same revision of ZDA. The desktop starts it over stdio or attaches
to an existing session under the same user account. Choose an absolute path
in **File → Settings** to override discovery. Otherwise the desktop looks
beside itself, then in absolute directories on `PATH`.

## Walkthrough

1. Choose **Open a binary**, press **Ctrl+O**, or drop a file on the window. Try `C:\Windows\System32\where.exe`. The desktop stages a copy of the selected file for static analysis. Its parent folder stays outside the import root.
2. Pick a function. **Ctrl+P** searches by name or address, **Ctrl+G** jumps to an address and **Ctrl+F** filters the current list. Press Escape to leave a field. **Alt+Left** and **Alt+Right** revisit earlier selections.
3. Click a pseudocode line to inspect its cited instructions. The bytes are observed. Function boundaries, names and pseudocode can be inferred. Check the index and function status separately. An incomplete search can miss results.
4. Use **References**, **Strings**, **Hex** and **Graph** to follow evidence. The IR, SSA and HIR views report which documents the engine can supply. **Analyze** starts a background sweep. A running sweep can be cancelled.
5. Choose **Annotate** to rename or comment. If another client edits the same revision, reload and check its change before saving. Close and reopen the app to restore the workspace. A changed file needs confirmation.

## Apple images in the source build

Open an IPA to browse its images. An ordinary ZIP enters this view if
one of the first 24 directory matches for `Info.plist` names a supported
Apple bundle. A Universal Mach-O still opens its default function list.
Choose **Browse all slices** to inspect every slice, then **Return to
functions** to keep working in the original selection.

Open an image to see its source, runtime counts and dependencies. Choose
a resolved library to follow its static candidate. Use **Objective-C
classes** to inspect method implementations and **Swift types** to open
a metadata accessor where its address is available. **Native functions**
prepares a sweep of this image. **Run remaining** processes it in slices.
Graph status and assumptions appear beside the pseudocode result.
The package page shows bounded symbol samples. For every admitted image,
use [the full CLI stream](../docs/cli-reference.md#apple-application-bundles-and-universal-mach-o).

## Managed PE and WebAssembly in the source build

Build the desktop and MCP server from the same checkout. The first
inspection verifies the staged digest. For a PE with CLR metadata,
select a MethodDef or enter its hexadecimal token, such as `0x0600000a`.
The code page shows IL and file offsets, instruction bytes and stack
depths. **Control flow** opens a separate saved transfer artifact.
Look for its status and exception boundaries. Abstract methods may
show `absent`. **Native functions** opens the original PE index on
demand. **CIL methods** returns to the same page and history.
A PE without CLR metadata goes directly to the native view.

For a core WebAssembly module, select a function by decimal index or
choose **Imports** or **Exports**. Aliases can point to one body.
A complete directory still requires individual body validation.
**Operators** opens the saved operand and control stack evidence.
Imports lack local bodies and can make the sweep partial. Components
show an unsupported diagnostic and have no core sweep.

**CIL sweep** and **Wasm sweep** use the original file ID. **Run
remaining** advances by up to 32 items per request. **Pause after
slice** lets the current request finish. Reopen the same file and
choose the sweep to continue from the saved index. **Refresh** checks
other workers. Use **Copy sweep ID** and **Copy artifact ID** to inspect
the same results through the CLI or MCP. See the [CIL checks](../benchmarks/cil-control/README.md)
and [Wasm checks](../benchmarks/wasm-sweep/README.md).

## Java classes and archives in the source build

Opening a local class shows its indexed methods and descriptors. For a
JAR, JMOD 1.0 or ZIP with a matching class entry, choose the member by
its directory index. Variants with the same class name retain separate
origins. The GUI follows verified snapshot IDs and never treats an entry
name as a host path. A Universal Mach-O with the same first four bytes as
a Java class keeps the native slice selector.

Select a method to inspect its original byte offsets, instructions,
pseudocode, handlers and diagnostics. Abstract and native declarations
can show `absent`. On a `tableswitch` or `lookupswitch` row select
**View switch cases** to inspect signed keys, target PCs, the default and
the original encodings. Case pages remain available beyond the text
preview. The case view preserves any invalid or unverified targets.

Choose **Exception table** on a method with handlers to follow the saved
search order. Each row shows the protected range, exclusive end, handler
target, file position and catch type or catch-all. The view shows how
many entries the pin retained. Older pins can contain only a prefix.

**JVM sweep** targets the file opened in this tab,
including all admitted variants in an archive. **Run remaining** commits
at most 32 methods per request. **Pause after slice** stops before the
next request. Reopen the file with the same store for saved progress,
or use **Refresh** to see other workers. Method pages can copy the
artifact ID. Class and sweep pages distinguish member issues from method
coverage. See the [fixture and live GUI checks](../benchmarks/jvm-locals/README.md).

## Android inputs in the source build

Build both the desktop and the engine from the same checkout. Opening a
local DEX or APK stages the file and uses the engine's verified snapshot.
Browse classes and declared methods, or search for an exact method name.
An APK search can span several member windows. Check skipped members and
continue through the pages. Opening a method shows the saved Dalvik
pseudocode and its byte evidence. A native declaration can lack a body.
A DEX sweep covers the selected physical DEX, including its logical
headers. Start or pause bounded slices and reopen the same input to
continue saved work. The desktop does not execute the input.

For an APK choose **APK analysis** to view selected entries and their
status in archive order. **Run this window** advances the DEX and native
plans for the visible members. Open the manifest or table to inspect
binary XML and resource records. For a DEX declaration, **JNI matches**
shows static export candidates by ABI. **View typed JNI code** applies
the saved declaration to the native artifact. **Native code** returns
to the original pseudocode. A partial view retains its native diagnostics.
The desktop uses bounded requests. For unattended processing of all
selected members, use [`apk-analyze --all`](../docs/cli-reference.md)
with the same store.

## Share a session

When a local session is available, select it on the start screen or use `--attach SESSION`. **Ask Agent** copies a prompt to the clipboard. It sends no message. A connected agent can follow the selection and request navigation. Agent edits are marked. Closing an attached window leaves the owning server running.

Without a store override, Windows uses `%LOCALAPPDATA%\zda\store`. Other clients using that folder share stored analysis and annotations. Choose a different folder under **File → Settings** to separate them. The session visibility setting controls discovery of the live connection. It leaves the store unchanged.

## Build from source

Run these commands from the root of the 0.2.6 source tree. The engine
and GUI use separate Cargo workspaces and lock files. Both commands put
their executables in `gui/target/release` so the GUI can find the server.

### Windows

Install the Windows GNU Rust toolchain and put the MinGW-w64 bin directory
on PATH. In PowerShell, run

```powershell
cargo +stable-x86_64-pc-windows-gnu build --locked --release --bin zda-mcp --target-dir gui/target
cargo +stable-x86_64-pc-windows-gnu build --locked --release --manifest-path gui/Cargo.toml --target-dir gui/target
.\gui\target\release\zda-gui.exe
```

### macOS and Linux

These are source builds only. This preview has been tested on Windows.
On macOS install the Xcode command line tools. On Linux install a C linker
and the [desktop runtime libraries and file portal](DEVELOPMENT.md).

```sh
cargo build --locked --release --bin zda-mcp --target-dir gui/target
cargo build --locked --release --manifest-path gui/Cargo.toml --target-dir gui/target
./gui/target/release/zda-gui
```

See [development and platform setup](DEVELOPMENT.md), [live checks](scripts/README.md)
and [Windows notices](NOTICES.md). From `gui/`, run `cargo fmt --all --check` and
`cargo test --locked --release`. Repeat the tests with `--features qa` and
run the ignored live checks separately. Distribute only the default build.
