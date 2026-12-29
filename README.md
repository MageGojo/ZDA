<!-- Modified by APIzero for ZDA. See NOTICE. -->
<p align="center"><img src="docs/assets/zda-logo.png" width="108" alt="ZDA 标志"></p>

<h1 align="center">ZDA · 零析</h1>

<p align="center"><strong>Zero Disassembler &amp; Analyzer</strong> · APIzero</p>
<p align="center">用 Rust 构建的开源二进制分析与反编译工具</p>
<p align="center"><a href="README.en.md">English</a> · <a href="docs/rust-library.md">Rust 接口</a> · <a href="docs/cli-reference.md">命令参考</a> · <a href="#桌面端">桌面端</a> · <a href="#免责声明">免责声明</a></p>

ZDA 可以从一条字符串、一个地址或一个函数名开始，找出引用它的代码，再把伪代码对应到原始指令。你可以在本地终端查看结果，在桌面端沿调用链追踪，也可以把 Rust 库嵌入自己的程序，或让支持 MCP 的客户端读取同一份分析结果。

本项目由 **APIzero** 独立维护，源自 [Patrick Saif 和贡献者的 Zword](https://github.com/sai2fast/zword)。上游项目与本项目各自发布，互不代表。

## 快速开始

需要 Git、[Rust 工具链](https://rustup.rs/) 和系统链接器。仓库固定使用 Rust 1.98.1。Windows、macOS 和 Linux 的环境要求见[构建说明](docs/install.md#build-from-source)。

```sh
git clone https://github.com/MageGojo/ZDA.git
cd ZDA
cargo install --locked --path . --bin zda --bin zda-mcp
zda --version
```

以下示例假设你有一个自行编译、保留了 `main` 符号的程序 `sample.elf`。换成你的文件路径即可。没有函数名时，可以把已知的函数起始地址传给 `decompile`。

```sh
zda inspect ./sample.elf
zda find-function ./sample.elf main
zda decompile ./sample.elf main --text
zda callers ./sample.elf main
```

命令默认输出 JSON。`inspect` 直接读取文件。上面的其他三个命令会在首次使用路径时导入文件，在当前目录的 `.zda` 中保存输入副本和分析结果。可用 `--store` 为这些命令指定其他存储位置。处理敏感文件时，请选择访问受限的本地目录。[从未知文件开始](docs/quickstart.md#start-with-an-unfamiliar-file)一节介绍了如何定位入口。检查输出中的 `status` 和诊断信息，尤其是标为 `partial` 的结果。

## 选择使用方式

| 入口 | 适用场景 | 说明 |
| --- | --- | --- |
| `zda` | 查找函数、字符串、交叉引用，批量分析文件 | [命令与输出](docs/cli-reference.md) |
| `zda-gui` | 对照伪代码、指令、十六进制和控制流图 | [桌面端指南](gui/README.md) |
| `zda-mcp` | 将本地分析结果接入支持 MCP 的客户端 | [配置示例](examples/mcp/README.md) |
| `zda` Rust crate | 按需选择分析模块，分页读取结果与证据 | [库使用指南](docs/rust-library.md) |

### 桌面端

从仓库根目录构建。将程序放在同一输出目录，桌面端即可找到配套的 MCP 服务。

```sh
cargo build --locked --release --bin zda-mcp --target-dir gui/target
cargo build --locked --release --manifest-path gui/Cargo.toml --target-dir gui/target
```

Windows 启动 `gui\target\release\zda-gui.exe`，macOS 或 Linux 启动 `./gui/target/release/zda-gui`。

### MCP

将需要处理且有权分析的文件单独放入 `samples` 目录。下面的命令通过标准输入输出提供服务。配置客户端时请使用绝对路径。

```sh
mkdir samples
zda-mcp --store .zda --import-root ./samples
```

更多配置见 [MCP 接入指南](docs/quickstart-agents.md)。连接前可运行 `zda-mcp setup --print` 预览客户端配置变更。根据客户端和模型的部署方式，发送给模型的分析内容可能会离开本机。接入前请检查数据处理和访问权限。

### Rust 库

在相邻项目的 `Cargo.toml` 中按需启用模块。以下配置支持原生程序分析，省去 CLI 和 MCP 依赖。

```toml
[dependencies]
zda = { path = "../ZDA", default-features = false, features = ["native"] }
```

可运行的例子包括[原生程序](examples/native_agent.rs)、[跨函数行为](examples/native_behavior.rs)和 [WebAssembly](examples/wasm_agent.rs)。

## 分析范围与验证

- **原生程序和固件**覆盖 ELF、PE、Mach-O 及部分裸固件、DOS 和早期处理器格式。见[固件与早期架构](docs/retro-analysis.md)。
- **字节码与应用包**包括 DEX、JVM、CIL、Wasm，以及 APK 和 Apple 应用包中的可识别成员。各格式支持的操作不同。
- **结果复核**可以依据保存的指令、地址和输入字节检查推断。见[伪代码语义](docs/pseudocode-semantics.md)和[分析流程](docs/agent-workflow.md)。

```sh
cargo test --locked --lib --test rust_library
cargo test --locked --manifest-path gui/Cargo.toml
```

[Benchmarks](benchmarks/README.md) 和[历史变更记录](CHANGELOG.md)中署名 Zword 的结果属于上游对应版本。评估 ZDA 时应使用当前提交重新测量。当前请从源码构建。有关后续发布包的验证方式，见[包格式与校验](docs/install.md#prebuilt-binaries)。

## 来源与许可

ZDA 基于 [Zword 0.2.6 的源码提交](https://github.com/sai2fast/zword/tree/9c99967111a889da95b594ac0f092c4118b0bfb3)，包含 [0xleft99 提交的扩展与修复](https://github.com/sai2fast/zword/pull/217)。仓库保留原作者的提交历史、版权与归属声明。项目采用 [Apache License 2.0](LICENSE)，详见 [NOTICE](NOTICE)。第三方组件和字体遵循各自的许可证，见[依赖许可](licenses)与[桌面端声明](gui/NOTICES.md)。

提交问题前请移除私密样本和凭据。涉及安全漏洞时请参阅[安全报告说明](SECURITY.md)。

## 免责声明

ZDA 供软件维护、互操作性研究、教学及经授权的安全分析使用。请仅分析你拥有或已获准分析的文件，并遵守适用法律、许可协议和数据保护要求。请勿使用本项目进行未经授权的访问、窃取数据或侵犯他人权益。

反编译结果是根据输入推断的近似表示，可能包含错误或遗漏。重要结论应对照原始字节和独立证据复核。处理不可信文件时请使用隔离环境，并自行保护样本、分析记录和凭据。

本软件按「现状」提供。在适用法律允许的范围内，作者及贡献者不作明示或默示保证。责任限制及例外以 [Apache License 2.0 第 7、8 条](LICENSE)和适用法律为准。
