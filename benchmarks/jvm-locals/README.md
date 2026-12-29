<!-- Modified by APIzero for ZDA. See NOTICE. -->
# JVM locals, archives and durable results

The v3 renderer rejects three invalid local-slot uses that v2 called
`complete`. This is an instruction-level check of categories and definite
assignment. Full JVM verification, class loading constraints, reference
hierarchies, uninitialized objects, legacy subroutines and stack map
verification remain outside this contract.

## Class and execution checks

Use an old v2 CLI, the current CLI and MCP from the same build directory,
Python 3.10+ with assertions, and a JDK 17 containing `javap` and JMODs.
The before binaries for timing use release mode. The samples depend on
the JDK version. Write each record to a new filename.

```sh
python3 verify.py "$JDK/bin" "$OLD/zda" "$NEW" local.json
python3 jdk_corpus.py "$JDK/bin" "$OLD/zda" "$NEW/zda" library.json
python3 measure_jdk.py "$JDK/bin" "$V2/zda" "$V3/zda" disk.json --repetitions 16
TMPDIR=/dev/shm python3 measure_jdk.py "$JDK/bin" "$V2/zda" "$V3/zda" ram.json --repetitions 24
python3 measure_render.py "$JDK/bin" "$SERDE_RLIB" renderer.json
```

`SERDE_RLIB` names the locked release `libserde-*.rlib` under
`release/deps`. The timing drivers use GNU time on Linux.

## Desktop checks

From the repository root, set `ZDA_GUI_MCP` to the absolute server
executable and `ZDA_GUI_JVM_SAMPLES` to a new absolute directory.

```sh
python3 benchmarks/jvm-locals/fixtures.py "$JDK/bin" "$ZDA_GUI_JVM_SAMPLES"
cargo test --locked --manifest-path gui/Cargo.toml --lib -- live_jvm_classes_archives_and_pins --ignored
```

## Archive inputs

Run these comparisons in this directory with a CLI built before the
archive changes and the updated binaries.

```sh
python3 check_archives.py "$JDK/bin" "$PRE_ARCHIVE/zda" "$NEW" archives.json
TMPDIR=/dev/shm python3 check_archives.py "$JDK/bin" "$PRE_ARCHIVE/zda" "$NEW" large.json --include-base
```

## Ordered exception tables

The v5 renderer stopped at 64 entries. On a generated 132-entry table
the inline method preview also exceeded the default MCP budget for
reading lines. Profile v6 visits the full table within its limits and
stores subsequent handler rows alongside the instruction chunks.
Method replies carry a prefix. Use the saved table reader to obtain
the declared count, the number actually saved and the original order.

## Module and handler checks

Use CPython with assertions enabled, matching Rust dependencies and a
local JDK 17. Run from this directory. Set `BIN` to the directory with
both CLI and server. Set `RLIB` to its matching `deps/libzda-*.rlib`.
The JDK helper reads trusted local modules and requires the JDK 17
internal class-file API. It never distributes class bytes or loads the
module's target classes. Choose new report paths on each run.

```sh
python3 full_sweep.py "$JDK/bin" "$BIN/zda" "$RLIB" full.json --workers 1 4 0
python3 check_jdk_switches.py "$JDK/bin" "$RLIB" tables.json
python3 check_switches.py "$JDK/bin" "$BIN" switches.json
python3 check_v4.py "$JDK/bin" "$V3/zda" "$BIN" records.json --current-version 6
python3 check_padding.py "$JDK/bin" "$V4/zda" "$BIN" padding.json
python3 check_invocations.py "$JDK/bin" "$V4/zda" "$BIN" calls.json
python3 check_handlers.py "$JDK/bin" "$V5/zda" "$BIN" handlers.json
python3 all_modules.py "$JDK/bin" "$BIN/zda" "$RLIB" modules.json --workers 4
python3 measure_jdk.py "$JDK/bin" "$V3_OLD/zda" "$V3_ALL/zda" timing.json --full --include-pages --repetitions 16
```

The final command uses GNU time on Linux. Repeat with `TMPDIR=/dev/shm`
for tmpfs. Mode `0` in the full-sweep driver starts two synchronized
clients with two workers apiece. Use `--workers 4` for a single run.


For a v5 comparison, pass `--skip-handlers` to `all_modules.py`. Pass
`--current-version 5` to the local, record, invocation and padding checks.
To supply the live handler test, run the following from this directory
with `ZDA_GUI_JVM_HANDLERS` set to an absolute path ending in
`ManyHandlers.class` in a fresh parent directory.

```sh
python3 -c 'from check_handlers import *; import os; p = Path(os.environ["ZDA_GUI_JVM_HANDLERS"]); p.parent.mkdir(parents=True); assert fixture(Path(os.environ["JDK"]) / "bin", p.parent) == p'
```

## Per-batch JVM staging

Set `BEFORE` and `AFTER` to the two CLI builds to compare.

```sh
python3 measure_store.py "$JDK/bin" "$AFTER" report.json --before "$BEFORE" \
    --workers 4 --classes 32 --methods 4 --repetitions 12
```
