<!-- Modified by apizero for ZDA. See NOTICE. -->
# Android DEX compatibility and behavioral checks

This directory exercises ZDA's own reader, decoder, pseudocode, persistent
pins, resumable sweeps and APK search. All sample source is here. The SDK,
JVM and Python are test tools only. No APK from a third party is needed.

## Reproduce

Use a JDK with `java` and `javac` on PATH, Android SDK Build Tools 35.0.0
and Python 3.10 or newer with assertions enabled. From the repository root,
choose new output paths on each run. The following example uses Linux and
the default Cargo target directory.

```sh
cargo build --locked --release --bin zda --bin zda-mcp
suite=benchmarks/dex-compat
out=$(mktemp -d)
tools="$ANDROID_HOME/build-tools/35.0.0"
python3 "$suite/build.py" "$tools" "$out/corpus"
python3 "$suite/check.py" target/release/zda "$out/corpus" "$out/check.json"
python3 "$suite/check_mcp.py" target/release/zda target/release/zda-mcp "$out/corpus"
ZDA_GUI_MCP="$PWD/target/release/zda-mcp" ZDA_GUI_DEX_CORPUS="$out/corpus" \
  cargo test --manifest-path gui/Cargo.toml --locked --lib \
  live_android_browser_against_staged_files_and_the_real_server -- --ignored
```

`build.py` also accepts the Windows build-tools directory. Point `check.py`
at the Windows CLI and set the two environment variables to absolute Windows
paths for the desktop test. The stdio comparison uses the project's existing
[scorecard client](../scorecard/mcpclient.py) on Linux. The historical
`--before-cli-search` switch only omits comparison with the then missing
`dex-find` command. Use it with a build that already supports DEX 041.

For timing on Linux, keep both release binaries and install GNU time at
`/usr/bin/time`. Build from the same toolchain with `cargo build --locked
--release --bin zda`. Record any changes to the profile, dependency set
or CPU allocation.

```sh
python3 "$suite/build.py" "$tools" "$out/large" --large
python3 "$suite/measure.py" "$before" "$after" "$out/large/classes.dex" \
  "$out/pairs.json" --repetitions 11
python3 "$suite/measure.py" "$before" "$after" "$out/large/classes.dex" \
  "$out/resume.json" --repetitions 3 --resume-pairs 100
```

## Sample and checks

- `Probe.java` and `Oracle.java` were compiled with javac 17.0.19,
  `--release 8`. D8 8.6.2-dev (build `abaab469b5ebd4dd2bb91ba0ed6f45277faae4ca`)
  compiled Probe and Peer. The JVM executed Oracle. The JSON reports contain
  source, tool, input and executable hashes, SDK options and logical offsets.
- DEX 035, 037, 038 and 039 use minimum API 19, 24, 26 and 28. The 040
  probe is a retagged 039 with updated signature and checksum. It exercises
  version acceptance only. Both 041 samples use the D8 experimental container
  flag. The debug build takes the 035 output and a main-dex list. Its two
  headers at 0 and 1148 share 32 string IDs starting at physical byte 1268.
  A different SDK can change the layout or decline to write these containers.
- `dexdump -d` supplies method owner, name, prototype, code offset, size,
  instruction location and mnemonic. Each file has 16 definitions, including
  one bodyless native declaration. Check all 86 decoded rows, including switch
  data, against the listing and raw bytes. Confirm saved line provenance,
  pins and statuses using separate stores for direct requests and sweeps.
  Run three methods, then resume with two workers. Compare all pages.
- `replay.py` evaluates a limited syntax of the emitted text, including
  register operations, both switch shapes, signed arithmetic, long shifts,
  float bit results, array mutation, an in-corpus static call and the
  division-by-zero catch path using saved handlers. Each procedure gets
  the same 15 × 15 input grid. No `eval`, execution of input DEX or device
  runtime is involved. Unrecognized operations, wrong results and missing
  probes fail the check. The comparison excludes both constructors, two
  string-returning methods and the native declaration per file.
- `members.apk` is a test ZIP with out-of-order entries for healthy 039,
  truncated 035 and healthy split 041. It is not installable. Check four
  exact `mix` matches one at a time, provenance, member error isolation,
  the selected child, and CLI/MCP parity. Also compare 32 single-method
  and sweep pins through real stdio for the two 041 inputs.

## Static DEX container checks

The [Rust integration test](../../tests/android_unpack.rs) builds the local
[Probe](Probe.java) with D8 and with R8 name obfuscation. It uses
[TypedCalls](TypedCalls.java) as a separate outer DEX. From the repository
root, set these environment variables to the SDK and a fresh output folder.

```sh
export ZDA_BUILD_TOOLS="$ANDROID_HOME/build-tools/35.0.0"
export ZDA_ANDROID_JAR="$ANDROID_HOME/platforms/android-35/android.jar"
export ZDA_UNPACK_OUT="$PWD/target/unpack-check"
cargo test --locked --no-default-features --features cli --test android_unpack -- --ignored --nocapture
```

The test compares the bytes and all 16 method pins to each compiler's
standalone control in an independent store. It checks nine layouts per
compiler, plus unknown data and a truncated stream. The outputs include
`coverage.json` and a separate report for each case. The fixtures model
static archive layouts without a runtime loader or a commercial protector.
R8 renaming remains visible in the output.

The implementation takes inspiration from [JADX's file header checks](https://github.com/skylot/jadx/blob/master/jadx-plugins/jadx-dex-input/src/main/java/jadx/plugins/input/dex/DexFileLoader.java)
and [bundletool APK sets](https://developer.android.com/tools/bundletool).
The production reader uses Rust crates already linked by ZDA.

## Dalvik v10 call signatures

Run the focused check with a JDK and a local Android SDK build-tools directory.
The optional previous executable must use an older Dalvik profile.

```sh
python check_typed_calls.py "$ZDA" "$BUILD_TOOLS" --previous "$PREVIOUS_ZDA"
```

The check compiles [TypedCalls.java](TypedCalls.java) with D8 at API 26 and
28. It compares every instruction offset, mnemonic and byte span with
`dexdump` and the input. It checks the two reference IDs, receiver, wide
arguments and result consumers for `invoke-polymorphic` and its range form.
It also compares targeted and swept artifact IDs and can reopen every older
pin from the same store. No Android application runs during the check.

## ART-produced Compact DEX

The optional [adapter](art_probe.cc) is a standalone test program built
against the [Android 14 ART source](https://deb.debian.org/debian/pool/main/a/android-platform-art/).
It calls the upstream writer with a real container, requests the upstream
IR comparison and reopens the two sections through ART. Its TSV gives the
class, local ID, physical code and instruction offsets, length, frame sizes,
try count and debug offset. It only accepts one input DEX. It does not
supply dequickening, the standard ART verifier for compact files, device
execution or a VDEX loader. No C++ sources or tools enter Cargo.

Reproduction uses Ubuntu 24.04 x86-64, Clang 18.1.3, libstdc++ 13,
Python 3, zlib development files, patch, GNU tar and xz. Obtain the
`14.0.0+r15.orig.tar.xz` and matching `14.0.0+r15-4.debian.tar.xz`
from the linked package directory. Keep the original archive names.
The [build helper](build_art_probe.sh) checks both SHA-256 values before
unpacking into a fresh directory. It applies the Debian packaging patches
and makes the iterator subtraction method const for libstdc++ compatibility.
The host tracing implementation is ART's own `palette_fake.cc`.
No output writers or reader semantics were patched. Use the following
steps with `archives` set to the directory containing the two tarballs and
`out`, `suite` and the SDK corpus from above.

```sh
mkdir "$out/packages" "$out/sysroot"
(
  cd "$out/packages"
  apt-get download android-libbase-dev android-liblog-dev android-libnativehelper-dev \
    android-libziparchive-dev android-platform-system-core-headers \
    android-libbase android-liblog android-libziparchive
  for package in ./*.deb; do dpkg-deb -x "$package" "$out/sysroot"; done
)
bash "$suite/build_art_probe.sh" "$archives" "$out/sysroot" "$out/host"
"$out/host/art_probe" "$out/corpus/039/classes.dex" "$out/small-cdex"
"$out/host/art_probe" "$out/large/classes.dex" "$out/large-cdex"
python3 "$suite/check.py" target/release/zda "$out/corpus" "$out/checked-art.json" \
  --compact "$out/small-cdex" --large-compact "$out/large-cdex" \
  --large-reference "$out/large"
```

## JNI bindings on four Android ABIs

Use the SDK platform for API 35, AAPT2, D8, a JDK, Clang with Android
targets, LLD, GNU readelf and Python. Continue from the first example on
Linux. Choose a new output folder and report. If needed, pass the full
path to `ld.lld` with `--lld` in the build step.

```sh
"$tools/aapt2" compile --dir "$suite/res" -o "$out/jni-res.zip"
"$tools/aapt2" link -I "$ANDROID_HOME/platforms/android-35/android.jar" \
    --manifest "$suite/AndroidManifest.xml" "$out/jni-res.zip" -o "$out/jni-base.apk"
python3 "$suite/build_jni.py" "$tools/lib/d8.jar" "$out/jni-base.apk" "$out/jni" \
    --second "$out/corpus/041-split/classes.dex"
python3 "$suite/check_jni.py" target/release/zda "$out/jni" "$out/jni.json" \
    --server target/release/zda-mcp
```

## Compiled Android XML and resource IDs

Use the SDK tools and API 35 platform from the JNI comparison. The
external reference listing is temporary. Do not check it into the tree.
The capture and verification commands can run on different hosts with
the same SDK input. The second command verifies the input hashes.

```sh
jar="$ANDROID_HOME/platforms/android-35/android.jar"
python3 "$suite/check_xml.py" "$jar" "$out/oracle.json" --capture "$tools/aapt2"
python3 "$suite/check_xml.py" "$jar" "$out/observed.json" \
    --verify target/release/zda --reference "$out/oracle.json"
python3 "$suite/check_resources.py" target/release/zda target/release/zda-mcp \
    "$out/jni/main.apk" "$out/resources.json"
```

## JNI views and return values

Continue from the four-ABI JNI build with the split 041 second member.
Run the following only with these locally built fixtures and results.
The return check compiles and executes test code. Do not pass untrusted
libraries, output or other pseudocode to it. QEMU user mode is a test
tool and provides no security isolation.

```sh
python3 "$suite/check_apk.py" target/release/zda target/release/zda-mcp \
    "$out/jni" "$out/apk.json" --views "$out/views.json"
python3 "$suite/check_native_returns.py" "$out/jni" "$out/views.json" \
    "$out/returns.json" --qemu /path/to/qemu-user/bin --lld /path/to/ld.lld
ZDA_GUI_MCP="$PWD/target/release/zda-mcp" ZDA_GUI_APK_FIXTURE="$out/jni/main.apk" \
  cargo test --manifest-path gui/Cargo.toml --locked --lib \
  live_apk_package_members_bindings_and_native_pins -- --ignored
```

## Whole APK analysis

```sh
python3 "$suite/check_apk_all.py" target/release/zda "$out/jni" \
    "$out/all.json" --d8 "$tools/lib/d8.jar"
```

`check_apk_all.py` uses distinct stores for windows of five members
and seven declarations and for `apk-analyze --all --workers 2`. A new
process reopens the latter by digest with one worker. The checker
compares member metadata, sweep progress, origins, selectors, JNI
candidates and summary counts. It checks invocation counters and
diagnostics separately. The CLI emits records in ZIP order. The
summary counts physical entries and declaration occurrences. Code
counts are per distinct sweep including repeated content only once.

### Throughput and resume cost

Use two release builds and the generated inputs above to compare bounded
APK windows with whole-APK streaming.

```sh
python3 "$suite/measure_apk.py" "$before" "$after" "$out/jni/main.apk" \
  "$out/perf.json" --large "$out/large/classes.dex" --repetitions 10
```
