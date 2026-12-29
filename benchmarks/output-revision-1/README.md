<!-- Modified by APIzero for ZDA. See NOTICE. -->
# 原生代码与反编译输出回归测试

使用 [0.2.6 源码快照](https://github.com/MageGojo/ZDA/tree/9c99967111a889da95b594ac0f092c4118b0bfb3) 构建基线。基线和候选版本使用独立的输出目录。以下命令从候选项目根目录运行，需要 Linux 和启用断言的 Python 3.10 或更高版本。

```sh
cargo test --locked --tests --no-fail-fast
cargo check --locked --manifest-path fuzz-local/Cargo.toml --bin zfuzz
cargo build --locked --bin zda --bin zda-mcp
python3 -B benchmarks/output-revision-1/run.py \
  --zda target/debug/zda --mcp target/debug/zda-mcp
```

快速检查使用生成的短指令序列和受控结构，并通过 MCP 标准输入输出验证 DOS、6502、65C02 和 8051 样本。传入 `--baseline` 可做跨版本检查。可选的编译器样本需要 GCC、G++、Clang、Clang++、GNU strip、Rust 工具链中的 rust-lld 和支持 Arm 目标的 LLVM 工具。

```sh
samples=$(mktemp -d)
sh benchmarks/output-revision-1/build-fixtures.sh "$samples"
python3 -B benchmarks/output-revision-1/run.py \
  --baseline "$BASELINE_ZDA" --zda target/debug/zda \
  --mcp target/debug/zda-mcp --pe-image "$SCALE_PE" \
  --pe32-dir tests/fixtures/classes --mixed "$samples/mixed.bin" \
  --gcc-dir "$samples" --optimizer-dir "$samples" --thumb-dir "$samples" \
  --macho-dir "$samples" --class-dir "$samples"
```

`BASELINE_ZDA` 指向上述原始提交的本地 CLI。`SCALE_PE` 指向由 [scale.c](scale.c) 构建的受信任 MSVC x64 PE 样本，具有导出的 `scale`、`score`、`wide`、`discount` 和 `read_changing`。可省去 `--pe-image`，此时没有这组浮点、原型和分页检查。`--pe32-dir` 使用原仓库的两份 PE32 夹具。测试不执行待分析样本，也不上传样本。

每次运行在新的 `output-check-*` 目录写出 `summary.json` 和 `report.json`。后者包含各函数的实际文本和状态。`--work-root` 可指定保存位置。编译器、优化参数和链接器变化可以改变生成的二进制、地址和断言结果。复现实验时请同时核对样本哈希。
