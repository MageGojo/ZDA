<!-- Modified by APIzero for ZDA. See NOTICE. -->
# AArch64 native checks

The corpus is built locally from the C and C++ in this directory. The CLI tests use the same ELF files for both runs. They check every named function against the corresponding sweep result, including the content ID, and reject incomplete text or unreported gaps. They do not execute the ELF files.

## Function coverage

Use Clang with the AArch64 target, Python 3 and a Rust toolchain containing `rust-lld`. These commands assume a Linux host. To compare an earlier checkout, append `--before /path/to/older/zda`.

```sh
cargo build --locked --release --bin zda
python3 benchmarks/output-revision-2/quality.py target/release/zda
```

The loop set builds 15 functions with six compiler configurations. The shift set builds 10 C kernels using freestanding NEON intrinsics in Clang, with a normal loop and a separately unrolled variant. The half set builds 10 binary16 kernels with and without unrolling, including indexed inputs, fused products and conversion of the upper half of a vector. It requires Clang with the AArch64 FP16 intrinsics. The cleanup set builds 10 C++ functions at two optimization levels and includes unwind paths. The report separates pseudocode completion from completion of every intermediate stage. A routine using an inferred calling convention can have complete pseudocode with an incomplete intermediate stage. A matching ID establishes reproducibility between entry points. It does not prove source equivalence.

For both the shift and half sets the check also requires a complete graph, IR and SSA and one exact rendering for each recorded instruction. When register use determines the result class, the text must disclose the AAPCS64 assumption and confidence must fall below high. The report counts both these assumptions and unresolved integer result decisions. All kernels can run zero iterations, so the incoming V0 can reach the return unchanged. A kernel that uses V0 for a store and also returns its last value could have identical code.

## Instruction values

Use `qemu-aarch64` or `qemu-aarch64-static` for the independent observations. The generator runs only the static assembly program it constructs. Choose a new output path on each run.

```sh
work=$(mktemp -d)
python3 benchmarks/output-revision-2/lanes.py --output "$work/lanes.bin"
python3 benchmarks/output-revision-2/lanes.py --half-stress --output "$work/half.bin"
ZDA_A64_LANE_CASES="$work/lanes.bin" ZDA_A64_HALF_CASES="$work/half.bin" \
  cargo test --locked --lib \
  compare_qemu_lane_observations -- --ignored
```

The main set uses 12 cases per encoding. The optional second file tests each of the 490 half-precision encodings with 512 inputs including signed zeros, infinities, NaNs, overflowing values, subnormals and deterministic random bit patterns. These cases include repeated inputs from the main set. The test checks result bytes and FPSR at the default FPCR. A separate unit test exercises each binary16 pattern and the neighbors of every finite conversion midpoint. See [vector FADD](https://www.scs.stanford.edu/~zyedidia/arm64/fadd_advsimd.html), [FMLA by element](https://www.scs.stanford.edu/~zyedidia/arm64/fmla_advsimd_elt.html), [FCVTN](https://www.scs.stanford.edu/~zyedidia/arm64/fcvtn_advsimd.html), [FCVTL](https://www.scs.stanford.edu/~zyedidia/arm64/fcvtl_advsimd.html) and [Arm floating-point pseudocode](https://www.scs.stanford.edu/~zyedidia/arm64/shared_pseudocode.html).

The generator covers lane widths, lane selection, destination aliasing, signed and unsigned arithmetic, saturation and floating-point edge cases. Every legal narrowing shift amount has an observation in both vector forms. Rounding, truncation, preserved destination lanes and sticky QC are checked independently of the pseudocode formatting. The shift tests follow the A64 descriptions of [SQRSHRUN](https://www.scs.stanford.edu/~zyedidia/arm64/sqrshrun_advsimd.html), [SRSHL](https://www.scs.stanford.edu/~zyedidia/arm64/srshl_advsimd.html), [SQRSHL](https://www.scs.stanford.edu/~zyedidia/arm64/sqrshl_advsimd.html) and [RADDHN](https://www.scs.stanford.edu/~zyedidia/arm64/raddhn_advsimd.html). The Rust test compares raw register bits and the selected status bits specified for each case. It does not certify every floating-point environment or exception flag. See [Arm rounding halving add](https://support.arm.com/documentation/ddi0602/2025-06/SIMD-FP-Instructions/SRHADD--Signed-rounding-halving-add-), [Arm signed saturating narrow](https://support.arm.com/documentation/ddi0602/2022-06/SIMD-FP-Instructions/SQXTN--SQXTN2--Signed-saturating-extract-Narrow-?lang=en), [indexed floating-point multiply-add](https://www.scs.stanford.edu/~zyedidia/arm64/fmla_advsimd_elt.html) and the [AAPCS64 result convention](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst#result-return).

## Mixed arguments and result ambiguity

Run the separate ABI check with the same tools.

```sh
python3 benchmarks/output-revision-2/abi.py target/release/zda
```

The check builds three libraries at each of two optimization levels without debug information. The exported names are fixed. One alternative moves an integer parameter ahead of a floating-point parameter and updates its caller. Another changes a void loop and its caller to return the final pointer. The script compares the complete linked libraries byte for byte. The equality observations depend on the compiler. When two libraries match, instructions alone cannot decide between the two source declarations.

For each of the 16 original functions the CLI and the sweep must agree on status and artifact ID. The mixed call checks require the integer value and both floating-point operands, with a separate diagnostic about parameter order. The indirect call must retain its uncertainty marker. The output records whether the loop and its caller show a return value and whether that decision was flagged as uncertain. These observations are separate from the function coverage counts above.
