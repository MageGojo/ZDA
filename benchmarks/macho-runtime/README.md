<!-- Modified by APIzero for ZDA. See NOTICE. -->
# Mach-O runtime metadata

## Independent address checks

The [source files](fixtures) are small, local programs. The library
contains Swift structs, enums, a generic type, two protocols, an
associated type and two conformances. Two namespaces both contain a type
named `Point` with different fields. The Objective-C part has a root
class, an ivar, a protocol, two methods and a category with a third
method. The application and widget link the library and a C dylib.

The [expected manifest](expected-manifest.json) pins source and binary
digests for the dispatch checks. The generated samples cover iOS arm64
and macOS arm64 and x86-64, with two optimization settings and both
classic dyld info and chained fixups. The checker compares the addresses
of Swift and Objective-C declarations with an independent symbol listing.

### Reproduce

From the project root on a host with Python 3.10+, Swift, LLVM tools
and `ld64.lld` on PATH, use a new output directory for each run.
`--linker` can name the Darwin driver bundled with Rust. See the
[Swift Linux installation guide](https://www.swift.org/install/linux/tarball/)
for toolchain signature verification. The development tools are separate
from the core Rust dependencies.

```sh
cargo build --locked --bin zda --bin zda-mcp
suite=benchmarks/macho-runtime
ld="$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld64.lld"
python3 "$suite/build_samples.py" /tmp/zw-fixtures --linker "$ld"
python3 "$suite/check_runtime.py" /tmp/zw-fixtures target/debug /tmp/zw-results.json \
  --save-symbols /tmp/zw-symbols.json
```

Use `--baseline` on an earlier build to record which ambiguous names it
selects. Copy the complete fixture directory and symbol file to another
host. Use `--symbols PATH` in place of `--save-symbols PATH` there.
A different build can have different addresses, so regenerate the
listing when the manifest changes.

## Apple package checks

The [package checker](check_package.py) reads the four iOS variants
from the same build. It uses the saved IPA for the optimized chained
variant, creates three sibling ZIPs and opens the two-slice macOS
Universal library. These are test containers for static analysis.

```sh
samples=/tmp/zw-fixtures
python3 benchmarks/macho-runtime/check_package.py "$samples" target/debug /tmp/zw-package.json \
  --save-reference /tmp/zw-package-llvm.json
cargo test --locked --test apple_bundle --test objc_metadata --test swift_metadata
ZDA_GUI_MCP="$PWD/target/debug/zda-mcp" ZDA_GUI_APPLE_SAMPLES="$samples" \
  cargo test --locked --manifest-path gui/Cargo.toml --lib -- live_apple --ignored
```

On another host, use `--reference /tmp/zw-package-llvm.json` in place
of `--save-reference` and the exact same build folder. The desktop
test uses the staged input, the real MCP server and headless egui.
It checks IPA, ZIP, the default Universal view, both slices, native
pins, framework navigation, an Objective-C method and a Swift accessor.

## Package replay and input identity

To compare package reuse across builds, set `before`, `after` and
`first_full` to the CLI paths and reuse the same sample directory.

```sh
python3 benchmarks/macho-runtime/measure_package.py "$before" "$after" "$samples" \
  /tmp/zw-reuse.json --first-full "$first_full" --repetitions 15
cargo test --locked --test apple_bundle
cargo test --locked --lib a_repaired_snapshot_preserves_the_verified_native_plan
```

## Selector page cost

Build the metadata test with its counting allocator in separate target
directories. Pass the two executable paths to the driver.

```sh
CARGO_PROFILE_TEST_DEBUG=0 cargo test --locked --test macho_metadata_pages --no-run
python3 benchmarks/macho-runtime/measure_pages.py "$old_test" "$new_test" /tmp/zw-pages.json
```

## Shared-cache expansion

The allocation test `shared_selectors_have_a_budget_before_symbol_insertion`
in [parser_alloc_limits](../../tests/parser_alloc_limits.rs) constructs a
cache with repeated class slots and aliased lists.

Run the allocation and shared-cache regressions from the project root.

```sh
cargo test --locked --test parser_alloc_limits shared_selectors_have -- --nocapture --test-threads 1
cargo test --locked --test dyld_cache_support --test macho_fixups --test objc_metadata --test swift_metadata
```

The encrypted-range tests use synthetic clear bytes with a load-command
declaration and an unprotected control. They check refusal of affected
records and preservation of unrelated results. No decryption is tested.

## Sparse ARM64 switches

The dispatch checker uses the `Directions.Bearing` enum setter to verify
that the two indexed loads select rows 0, 1, 2 and 4. Row 3 would enter
a trap. Use the exact toolchain versions in the expected manifest.

Use debug binaries built with Rust 1.98.1 and `CARGO_PROFILE_DEV_DEBUG=0`.
The baseline is the same workspace before enabling finite selectors.
The commands below exercise both ARM64 and Intel with the current checker.

`bin_dir` must contain both `zda` and `zda-mcp`. Use a fresh output
directory. The `--execute` option is for the local trusted fixtures only.

```sh
lld="$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld"
python3 benchmarks/macho-runtime/check_dispatch.py "$samples" "$bin_dir" \
  "$out/dispatch.json" --before "$old_cli" --save-listing "$out/listing.json" \
  --execute --lld "$lld" --qemu "$qemu_dir/qemu-aarch64" --qemu-x86-64 "$qemu_dir/qemu-x86_64"
python3 benchmarks/macho-runtime/check_dispatch.py "$samples" "$bin_dir" \
  "$out/readback.json" --listing "$out/listing.json"
cargo test --locked --test aarch64_selected_dispatch
```

The second command reuses the listing without running the fixture.

## Intel Mac switches and Swift returns

The two optimized Intel versions of the same setter each have two
signed, RIP-relative 32-bit tables. A low-byte SETcc, scaled address
calculation, conditional move and join produce the set {0, 1, 2, 4}.

The checker decodes the selected displacements and excludes the trap
row. These Rust tests also check return evidence and replay of earlier plans.

```sh
cargo test --locked --lib -- jump_table:: intel_swift_ dispatch_keys:: pre_selection_intel_plans
cargo test --locked --no-fail-fast --lib --bins --tests -- --test-threads=3
```
