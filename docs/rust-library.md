<!-- Modified by apizero for ZDA. See NOTICE. -->
# 在 Rust 程序里使用 ZDA

ZDA 在调用方进程内运行。宿主指定存储目录、输入和要分析的函数，可以直接拿到结构化结果、伪代码和证据，无需启动服务。使用 Rust 1.98 或更高版本。

如果要把同一镜像内的调用链、对象生存期、字段状态和 Qt 注册关系交给 AI 分析，见[跨函数行为索引](native-behavior.md)。

## 只引入需要的能力

在调用方的 `Cargo.toml` 中填写本地仓库路径。只分析原生可执行文件或动态库时，最小配置如下。

```toml
[dependencies]
zda = { path = "../ZDA", default-features = false, features = ["native"] }
```

**保留 `default-features = false`。** 默认配置启用 `cli` 和 `mcp`，用来兼容现有命令。Cargo 会合并同一依赖的 feature。如果其他依赖也打开了默认功能，可以在宿主项目里用 `cargo tree -e features -i zda` 找到来源。桌面应用独立于这个 crate，库构建和源代码包都排除了 GUI。

| 需要处理的输入或任务 | `features` | 编译范围 |
| --- | --- | --- |
| 只导入、识别、按 ID 重新打开 | `[]` | 基础存储和文件识别 |
| ZIP 目录与按索引选取成员 | `["archive"]` | ZIP 支持 |
| WebAssembly | `["wasm"]` | Wasm 分析器 |
| 单个 DEX | `["dex"]` | DEX 分析器 |
| 从 APK 中选取某个 DEX | `["dex", "archive"]` | ZIP 成员选择和 DEX 分析 |
| 单个 Java class | `["jvm"]` | JVM 分析器 |
| JAR 中的类 | `["jar"]` | `jvm` 和 `archive` |
| .NET 托管 PE | `["cil"]` | CIL 分析器 |
| 全部字节码 | `["bytecode"]` | `wasm`、`dex`、`jar`、`cil` |
| ELF、原生 PE、Mach-O、固件等 | `["native"]` | 原生分析与反编译，不引入 ZIP 或字节码分析器 |
| 原生与全部字节码 | `["decompile"]` | `native` 和 `bytecode` |
| 完整分析库，包括 APK 和 Apple 应用包分析 | `["full"]` | 全部分析器、容器和扩展，不含 CLI、MCP 及 GUI |

原生分析扩展可以分别开启。`search`、`bindiff`、`emulate`、`debugger`、`source` 各自启用 `native`。`patch` 复用 `bindiff`。只有启用 `source` 或依赖它的功能时，才会编译 Rust 源码语法解析依赖。`mimalloc` 会设置全局分配器，由宿主按需选择。

## 从一个函数开始

```rust
fn main() -> zda::Result<()> {
    let engine = zda::Engine::new(".zda")?;
    let binary = engine.open("sample.elf")?;
    let page = binary.decompile_entry()?;
    eprintln!("status = {}", page.status());
    engine.write_code(&page.pin(), std::io::stdout().lock())
}
```

如果已知函数名，可用 `binary.decompile_named("main")?`。如果已知函数入口虚拟地址，可用 `binary.decompile(0x401000_u64)?`。没有入口点的库可以先用 `functions_page`、`find_function` 或 `resolve_function` 选取具体函数。

也可以直接给出 `Function`。编译时只会保留已启用的枚举变体。

| 写法 | 参数含义 |
| --- | --- |
| `Function::Native { address: 0x401000 }` | 函数入口的虚拟地址 |
| `Function::Wasm { index: 0 }` | 含导入函数的模块索引 |
| `Function::Dex { class_index: 0, method_index: 1 }` | 类索引和该 DEX 的全局方法索引 |
| `Function::Jvm { method_index: 0 }` | 单个 class 内的方法索引 |
| `Function::Cil { token: 0x06000001 }` | MethodDef 元数据令牌 |

`decompile` 返回首个分页，默认最多 32 行。`page.text()` 只拼接当前页。需要全部文本可用 `binary.decompile_text(function)?`，大函数建议用 `engine.write_code(&page.pin(), writer)?` 逐页写出。`decompile_many` 惰性处理多个选择器，调用方可为每个函数单独处理错误。

## 给 AI 宿主返回有限结果

```rust
use zda::{Engine, Function, Page, Result};

fn preview(engine: &Engine, bytes: &[u8]) -> Result<zda::CodeId> {
    let input = engine.open_bytes(bytes)?;
    let function = Function::Wasm { index: 0 };
    let page = input.decompile_page(function, Page::new(0, 8))?;
    println!("{}\n{}", page.status(), page.text());
    let pin = page.pin();
    if let Some(offset) = page.next_offset() {
        let next = engine.read_code(&pin, Page::new(offset, 8))?;
        println!("{}", next.text());
    }
    Ok(pin)
}
```

- `Engine::new` 接收宿主控制的私有目录。`Engine::with_limit(root, max_input_bytes)` 可额外限制输入大小。复用或克隆 `Engine` 可以共享缓存。
- `open` 读路径，`open_bytes` 读内存，`open_reader` 读实现 `Read` 的流，`open_id` 重开同一存储中的快照。对外部请求指定的路径，用 `open_under` 和 `zda::ImportRootAnchor` 限定导入根目录。
- `binary.inspect()?` 读取元数据。启用任一分析器后，`Engine::analyzers()` 列出已编译的后端，`binary.analyzer()?` 给出自动选择。对可识别但缺少相应 feature 的输入，可以用 `error.downcast_ref::<zda::MissingFeature>()` 读取 `kind` 和 `feature`。混合模式 PE 在启用 CIL 时优先识别托管部分，也可用 `sweep_as` 明确选择后端。
- `Function` 使用带 `kind` 的 JSON 对象，例如 `{"kind":"wasm","index":0}`。`CodePage`、`EvidencePage`、`Progress` 等支持 Serde 序列化。宿主若要调用 `serde_json`，需自行声明 `serde_json = "1"`。
- 保存完整的 `CodeId`，包括子文件 ID、函数选择器和产物 ID。`engine.code_pages(&pin, Page::default())` 可遍历同一份结果。`binary.evidence(function, page)` 可按页读取依据。

## 一次读取原生函数的类型、字符串和多路分支

只需 `native`。先用 `binary.decompile(va)?` 选中虚拟地址，或用
`binary.decompile_entry()?` 取入口，再把结果的 `pin()` 传给下面的函数。
`pin` 标识生成这份文本的具体产物。跨页读取时即使同一地址又做了分析，
也能保持引用一致。请把文件路径当作输入数据处理，无需运行目标程序。

```rust
use zda::{CodeId, Engine, Page, Result};

fn inspect_function(engine: &Engine, pin: &CodeId) -> Result<()> {
    let mut offset = 0;
    loop {
        let page = engine.read_native_annotations(pin, Page::new(offset, 128))?;
        if offset == 0 && let Some(types) = &page.types {
            for t in &types.inferred {
                println!("{} {} {} ({})", t.kind, t.name, t.ty, t.role);
            }
            for o in &types.register_outputs {
                println!("{} {} bits {:?}", o.register, o.bits, o.read_after_call);
            }
        }
        for s in &page.strings {
            println!("{} {:#x} {}", s.line, s.address, s.rendered);
            if let Some(d) = &s.details {
                for a in &d.arguments {
                    println!("  call {:#x} argument {} {:?}", a.call, a.position, a.confidence);
                }
            }
        }
        for site in &page.switches {
            if let Some(d) = &site.details {
                println!("{:#x} {:?} {:?}", d.instruction, d.source, d.default);
                for arm in &d.cases {
                    println!("  {:?} -> {:?}", arm.values, arm.target);
                }
            }
        }
        let Some(next) = page.next_offset else { break };
        offset = next;
    }
    Ok(())
}
```

如果宿主同时要代码和标注，可以用 `annotated_native_pages` 一次读出两者。
迭代器持有当前产物的已校验清单，每个代码块仍按原规则校验。
只有遇到需要证据的令牌才会加载来源文档，整个迭代过程最多加载一次。
读取错误会结束迭代。分开查询单页时仍可用 `read_native_annotations`。

```rust
use zda::{CodeId, Engine, Page, Result};

fn show(engine: &Engine, pin: &CodeId) -> Result<()> {
    for item in engine.annotated_native_pages(pin, Page::new(0, 128)) {
        let page = item?;
        let notes = page.annotations;
        for s in &notes.strings {
            let line = &page.lines[s.line - notes.offset];
            println!("{:#x} {}", s.address, line.text);
        }
        if notes.offset == 0 && let Some(types) = notes.types {
            for layout in &types.layouts {
                if let Some(f) = layout.field_at(8) {
                    println!("{} + {} {} ({} bits)", layout.name, f.offset, f.ty, f.bits);
                    for a in &f.accesses {
                        println!("  {:?} {} bits {:x?}", a.kind, a.bits, a.instructions);
                    }
                }
            }
        }
    }
    Ok(())
}
```

`field_at` 只匹配字段的起始偏移。`min_bytes` 是最后一个已观察字段的末尾，
`frame_bytes` 记录推断出的栈槽范围，可包含相邻对齐空间，不能据此确定源代码对象的 `sizeof`。字段存储位宽和各次访问位宽可以不同。
`accesses[].value` 对应字段令牌的 `EntityRef::Value`。同一次跨字段写入可以有多条引用。
`instructions` 为推导来源，可能包含地址计算指令。记录的截断情况分别见
`layouts_truncated`、`accesses_truncated` 和 `origins_truncated`。

页偏移、行号和参数位置从 0 开始。令牌的 `start` 和 `len` 是该行内的
UTF-8 字节位置和长度。即使当前页没有匹配项，也要使用 `next_offset` 继续。
`types` 描述整个函数，每页均可获取。发送给模型时可以只保留首份。
只需要某一类标注时可用 `read_switches` 或 `read_string_uses`。

| 想知道什么 | 读哪些字段 |
| --- | --- |
| 某个值进入哪个分支 | `details.case(value)` 查找对应位宽的无符号位模式，负数先按 `bits` 截断。`target` 可以为空。`dispatch_index(value)` 给出表重映射之前的索引。 |
| 表外输入怎样处理 | `default` 为 `Indirect` 时保留原间接跳转，未恢复的值仍需另查。`Absent` 表示未显示默认分支。简化成固定跳转的表项用 `engine.read_fixed_table_jumps(pin)?`。 |
| 哪个实参或内存对象使用了字符串 | `details.arguments` 记录直接实参。`stores` 记录指针写入、可选的长度写入以及 `passed_by_address`。关注各自的截断标志。 |
| 字符串究竟有多长 | `evidence.byte_len` 是显示截断前的字节数。`zero_after` 单独报告末尾零字节的观测。`slice` 区分普通长度和可能带标志位的原始值。后者保留原整数，不足以确定源语言类型。 |
| 某个类型是否有依据 | `types.variables`、`memory`、`inferred`、`conflicts` 和 `not_rendered` 分开记录。字段偏移和只读视图来自已观察到的访问，名称为合成名。 |
| 调用者还读了什么 | `register_outputs` 标记有调用者读取证据的额外 RDX 输出或完整 XMM0 计算结果。`bits` 表示保留的生产端宽度。只有能指出具体调用位置时才有 `read_after_call`。 |
| 哪个调用产生了这个实参 | 查看 `calls[].details.inputs.positions[]` 的 `source`、`instructions` 和 `producers`。每个来源记录调用指令地址、已知目标和结果寄存器。分支合流时可能有多个候选。 |
| 被调函数是否真的读取参数 | `callee_read` 为真表示确认读取，为假表示已排除读取，缺失表示证据不足。`incomplete` 描述参数位置是否齐全。某个位置的值仍可能依赖未知量，需另查 `depends_on_unknown`。 |
| 某次调用抛出异常会走哪里 | `calls[].details.protection` 按指令地址列出 C 作用域、FH3 状态和完整展开时的清理顺序，或 FH4 的候选处理和续接地址。实际选择取决于运行时。 |
| 间接调用可能读到哪个地址 | `calls[].details.indirect.paths` 按路径给出条件、读写来源和结果。`call_result` 可追到生成指针的调用，`symbolic` 和 `open` 保留动态依赖。先检查 `truncated`，常量只表示可能的指针数值。 |
| 间接调用经过哪个槽位 | `details.dispatch` 给出表指针和槽位两次加载的位置。若基址来自先前调用的寄存器结果，`base_producer` 给出调用指令和寄存器。`slot` 和 `base_argument` 从 0 开始，文本中的实参从 1 开始。`depends_on_unknown` 提醒输入仍有未知量。槽位本身不能证明类名和实际目标地址。 |
| 哪些地址可以从文件读取 | 查看 `details.fixed_slot`。`slot` 是固定槽地址。`image_target` 仅说明文件中的初值落在可执行区，运行时仍可能改变。 |
| 哪些参数位有独立证据 | `inputs.positions[].known_low` 给出低位表达式和位宽。高位仍可能未知。`copied_by_callee` 表明被调函数进入后复制了该向量寄存器。 |
| 哪里能看到类型名 | `protection.handlers[].catch_type` 给出捕获声明，`details.throw_info.catchable` 给出抛出点元数据中的有序可捕获类型。两端保留描述符地址。 |
| 两次调用间是否复制了 XMM0 | `details.xmm_forward` 记录上一次调用、复制指令、目标寄存器编号和低位宽度。若实参已显示，`shown_input_bits` 说明显示位宽。整寄存器复制不能单独确定标量类型。 |
| 实参依赖哪次内存写入 | 将 `inputs.positions[].reads` 中的编号与本例程的 `memory[].value` 对应。主函数的 `memory` 在第一页，独立处理段的证据在 `routines[].memory`。 |
| 哪些代码受异常处理保护 | `engine.read_pe_fh3(pin)?` 可用 `scope_at(ip)` 查询状态和保护范围。`engine.read_pe_c_scope(pin)?` 读取 C 的过滤和清理记录。两者也可从同一次 `read_graph` 取得。 |

PE x64 输出修订版 4 增加了调用实参和异常证据。用 `line` 和 `site.address`
定位调用。异常续接段和处理函数分别有自己的 `routine`，其 SSA 编号只在本段有效。
修订版 5 将标量来源和内存来源分开记录。标量追踪在加载处停止，内存追踪在
普通顺序访问假设下检查此前写入。先看每条路径的 `guards`，再看 `reads` 里的
`store` 和 `disjoint_stores`。若遇到部分覆盖、潜在别名或中间调用，就保留未知值。
修订版 6 用 `private_frame_skips` 标出凭 Win64 私有栈空间排除的写入。即使已排除这些写入，
仍应查看 `outcome` 判断是否找到了完整写入来源。
旧产物、证据有歧义或证据文档超过 8 MiB 时，`details` 可能为空。
调用方仍可保留文本、原始令牌和已有的指令位置。结果为 `partial` 时应保留不确定性。
`complete` 也可以依赖推断的调用约定。各项证据的范围见
[原生输出语义](pseudocode-semantics.md#pe-x64-output-revision-6)。

[可运行的示例](../examples/native_agent.rs) 接收存储目录、输入路径和十六进制 VA。
提供 VA 时标准输出为伪代码，标准错误为函数信息和分页标注的 JSONL。

### 按一次异常的观测结果做选择

库中可对本次调用的 `CallProtection` 使用 `select(&facts)`。示例程序可再传入第四个参数，
指定一个不超过 16 KiB 的 JSON 文件。首次运行后，把首行的完整 `pin`、调用指令
`site.address` 和保护记录的 VA 保存在同一份观测中。以下 Python 片段展示如何从
已解析的首行 `head` 和一条带函数过滤器的 `call` 构造输入。

```python
import json
from pathlib import Path

row = call["details"]["protection"]["rows"][0]
event = dict(pin=head["pin"], call=call["site"]["address"], routine=call.get("routine"),
             facts=dict(kind="seh", filters=[dict(record=row["record_address"], result=1)]))
Path("event.json").write_text(json.dumps(event), encoding="utf-8")
```

`result=1` 在这里是用于检查的假设。实际回放应填写当次过滤器返回值，可用
`continuable` 补充异常是否允许继续执行。普通 C++ 抛出使用
`{"kind":"cpp","matches":[{"record":1234,"matched":false}]}`，把 1234 换成
`handler_record`。类型匹配由运行时提供。缺少观测时保留空数组。
修订版 6 的 PE x64 和 COFF 批量请求与单函数请求使用相同的调用位置记录。
FH4 记录经原始字节复核后会带有 `handlers[].search`。
同一条记录有两个续接地址时只提供一次匹配结果。缺少前置类型判断时会返回
`need_match`。表不完整时会返回 `incomplete_table`。

异常回放在标准错误末尾另写一行 `exception_selection`。查看 `examined` 和 `decision`。
`need_filter`、`need_match` 表示还缺哪一项，`select_catch` 给出的地址是捕获函数入口。
该函数是否返回、返回哪条续接路径、恢复哪些寄存器仍需单独判断。回放不会执行目标程序，
也不会修改保存的反编译结果。

修订版 7 允许同一个第四参数文件携带一条间接分支观测。保留对应的
`pin`、`call`、`routine`，尾调用另外填写 `"tail":true`。把 `facts`
替换为同一次调用的观测。下表中指令地址与保存的 VA 对齐。

| `facts.kind` | 必填字段 |
| --- | --- |
| `dispatch` | `table_load` 和 `slot_load` 为两次加载指令的 VA。`table` 为第一次读到的表指针。`slot_address` 为第二次加载的实际地址。 |
| `slot` | `slot_load` 为加载指令 VA。`slot_address` 为消除重定位偏移后的固定槽 VA。 |

两种情况都需填写槽内读到的 `slot_value` 和实际分支目的地 `branch_target`。
两者须在同一地址空间内且相等。表访问还核对 `table + offset`，拒绝回绕、
槽地址未对齐或访问路径有未知依赖的情况。标准错误最后一行的 `observed_target`
只适用于调用者提供的这次观测。接口不采集执行轨迹，也不能鉴别观测来源的真实性。
未提供观测时，可从 `fixed_slot.image_target` 读取文件中的代码指针初值。
若已识别为控制流保护的中转函数，应继续检查伪代码给出的转发目标表达式。

`memory[].paths[].reads[].store_byte_offset` 表示从较宽写入的哪个字节开始取值。
字段缺失和偏移为零含义不同。字段存在时只使用从该位置开始的 `bits` 位，不能直接
把整次写入视为读出的指针。
若希望直接保存 JSONL，先编译再运行示例，以免混入 Cargo 的编译日志。

```powershell
cargo build --locked --no-default-features --features native --example native_agent
$build = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }
& "$build/debug/examples/native_agent.exe" .zda-example sample.exe 0x140001000 1> function.c 2> evidence.jsonl
```

## 整文件分析与断点续跑

最短调用是 `let plan = binary.decompile_all()?;`。需要控制每次占用的工作量时，可以在创建任务后保存 `SweepId`。

```rust
use std::ops::ControlFlow;
use zda::{Binary, Engine, Page, Result};

fn analyze(engine: &Engine, binary: &Binary) -> Result<()> {
    let plan = binary.sweep()?;
    let id = plan.id().clone();
    let state = plan.run_slice(8)?;
    eprintln!("pending {} of {}", state.pending(), state.total());

    let resumed = engine.resume(&id)?;
    let state = resumed.run_with_progress(8, |p| {
        eprintln!("pending {} of {}", p.pending(), p.total());
        ControlFlow::Continue(())
    })?;
    eprintln!("{:?}", state.counts());

    for page in resumed.pages(Page::default()) {
        for row in page?.rows() {
            eprintln!("{:?} {:?}", row.function, row.status);
            let Some(pin) = row.pin() else {
                eprintln!("{:?}", row.diagnostic);
                continue;
            };
            let code = engine.read_code(&pin, Page::new(0, 8))?;
            println!("{} {}", code.status(), code.text());
        }
    }
    Ok(())
}
```

- `run_slice` 和 `run_with_progress` 每批接受 1 到 32 项。回调在调用线程上执行，返回 `ControlFlow::Break(())` 可以暂停。若一轮没有进展，控制权也会交回宿主，请检查 `pending()`。
- `run_all(workers)` 支持各分析器通用的 1 到 4 个工作线程。进程重启后，使用同一存储目录和原样持久化的 `SweepId` 调用 `resume`。
- `pending() == 0` 表示没有待处理项。覆盖质量要看 `counts()` 中的 `complete`、`partial`、`unsupported`、`failed`。`pins()` 只返回有可读产物的项。统计全部结果要遍历 `rows()`，校验已保存产物可用 `integrity`。
- `SweepRow::status` 使用 `RowStatus`，取值包括 `Pending`、`Complete`、`Partial`、`Unsupported`、`Failed` 和 `Absent`。没有方法体的项在合计中归入 `unsupported`，单项仍标记为 `Absent`。即使没有可读产物，也能通过 `row.diagnostic` 获取已保存的失败说明。

## 容器和深入查询

| 任务 | 入口 |
| --- | --- |
| ZIP、APK、JAR 选取成员 | `zip_entries`、`zip_member`、`zip_member_with_origin`、`Engine::read_origin`。使用目录返回的原始索引区分重名项 |
| Mach-O、fileset、dyld 和固件 | `macho_slice`、`fileset_image`、`dyld_image`、`Engine::open_sparse_dyld`、`firmware` |
| 裸数据映射 | `map_raw` 配合 `RawLayout`，返回独立视图和映射报告，保留原始快照 |
| 整包分析 | `apk`、`apk_all`、`apple_bundle`、`apple_bundle_all`，需启用 `full` |
| 调用与引用 | `xrefs`、`callers`、`callees`、`find_string`、`strings`、`imports`、`exports` |
| 原生指令与数据流 | `instructions`、`value_origin`、`value_uses`、`caller_arguments`、`with_session` |
| 原生产物 | `Engine::read_graph`、`Engine::read_diagnostics`、`Engine::read_semantics` |
| 字节码细节 | `find_dex_method`、`search_dex`、`read_dex_handlers`、`jvm_switch`、`cil_graph` |

对 ZIP 输入，启用 `jvm` 和 `archive` 后可以直接扫描其中的类。处理 APK 中的 DEX 时，先通过 `zip_entries` 选中目标 `classes*.dex`，再在 `zip_member` 返回的 `Binary` 上调用 `sweep`。这样可单独分析一个成员。

## 在仓库中验证

下面两个示例自带小型测试输入。存储目录参数可自行指定。原生示例还接受第二个参数作为输入文件路径。

```sh
cargo run --locked --no-default-features --features wasm --example wasm_agent -- .zda-example
cargo run --locked --no-default-features --features native --example native_agent -- .zda-example
python scripts/check-library-features.py
python scripts/check-library-features.py --check --test wasm native decompile
cargo doc --no-deps --lib --no-default-features --features decompile
```

依赖检查脚本核对实际启用的普通依赖和构建依赖。`Cargo.lock` 可能列出其他配置可选的包。要看某个宿主真正编译的依赖，可以在宿主项目里运行 `cargo tree -e normal,build`。最终体积取决于宿主调用的 API、目标平台和发布配置。
