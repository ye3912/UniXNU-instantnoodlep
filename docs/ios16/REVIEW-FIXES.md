# 审核整改结果（F1–F6）

日期：2026-11-13。审核对象：`REVIEW-RESULT.md`。本轮只改必要的实现与验证链，重跑构建并重算产物；
未刷机、未启动、未做设备测试。

## 总览

| 项 | 结论 | 证据 |
| --- | --- | --- |
| F1 9000 类型检查 | 已改：只对真正的 void 指针放宽，其余保留 pointee 签名检查 | 正负对照 `kalloc-tests/` + `test-kalloc-semantics.py`：布局不同/大小不同均被拒绝，void*/精确类型通过 |
| F2 9002 kernelContent | 已改：完整回移接收端（3 处读）与生产端（2 处写），与 10063 一致 | `check-kernelcontent.py`：reads=3 init=1 trap=1，生成 dispatch 使用 `rpc.kernelContent` |
| F3 脚本掩盖失败 | 已改：构建脚本返回真实状态；验证脚本断言并含负向对照 | `run-build.sh` 返回 unixnu 状态；`verify-artifacts.sh` + `verify-macho.py` 断言页常量/架构/符号；截断文件必须失败 |
| F4 kext 解析 | 已改：解析真实 plist 片段，按顶层数组计数 | 239 顶层（228 可执行 / 9 codeless / 2 其他），830 personality，嵌套标识 514；JSON 已重建 |
| F5 页粒度 | 已改：加入 `-D__ARM_16K_PG__` 并重建，用产物页常量证明 | 上一版是 4 KiB（已自曝）；新版 `arm_hardware_page_size == 16384`，raw 与 prelink 均断言 |
| F6 复现链 | 已改：标准构建与历史生成器分开，生成器不再 checkout/可拒绝 | `REPRODUCE.md`；`fix-board-archives.py` 只读断言+原子写；`setup-ios16-profile.py` 拒绝重置；`check-series-manifest.py` |

## F1：9000 的语义修正

旧版把 `__typeof__(*(ptr))` 换成 `__typeof__(ptr)`，等于比较“指针 granule”，不同布局也会通过。
新版在 `osfmk/kern/kalloc.h` 末尾加入（`extern "C++"` 内，避免头文件被 `extern "C"` 包含时模板无 C++ 链接）：

- `__kalloc_pointee<P>`：从指针类型取出 pointee（`U*` → `U`，含 cv 形式）；
- `__kalloc_type_is_compatible_ptr<T, P>`：`pointee` 与 `T` 或 `void` 做 `__builtin_xnu_types_compatible`；
- 宏改为 `__kalloc_type_is_compatible_ptr<type, __typeof__(ptr)>::value`，是常量表达式，可用于 `_Static_assert`。

对照测试（用内核自己的编译记录与 clang）：

```
bad_layout.cpp:  rc=1  expected fail  OK   (PtrOnly 与 TwoU64 布局不同 → 拒绝)
bad_size.cpp:    rc=1  expected fail  OK   (OneU32 与 TwoU64 大小不同 → 拒绝)
ok_void_exact.cpp: rc=0 expected pass OK   (void*/const void* 与精确类型 → 通过)
```

注意：`void*` 的兼容分支仍然等价于“void 与任何类型兼容”，这是 Apple 原宏在 Apple clang 下的实际语义
（`*(void*)` 求值为 void），不是新增的放宽。

## F2：9002 的接收链

`iokit/Kernel/IOUserServer.cpp` 按 10063 的四处写法回移：

1. `OSMetaClassBase::Invoke`：`message = rpc.kernelContent;`
2. `IOUserServer::kernelDispatch`：同上（替换 `IORPCMessageFromMach(rpc.message, false)`）
3. 入口构造：`IORPC rpc = { …, .kernelContent = message };`
4. trap 路径：`rpc.kernelContent = message;`
5. `IOUserServer::rpc`：`message = rpc.kernelContent;`

生成的 `IOService.iig.cpp` 使用 `rpc.kernelContent`，现在生产端已赋值。**仍未运行 DriverKit 客户端**，
所以这是源码级接通，不是运行验收。

## F3：构建/验证脚本

- `run-build.sh`：`tee` 后用 `${PIPESTATUS[0]}` 取 `unixnu` 状态并 `exit` 该值；每轮把
  `kernel.log`、`kernel-bootstrap.log`、`prelink.log`、`archive-*.log`、`component-*.log`
  复制到 `logs/round-<UTC>/`，后续轮次不再覆盖。
- `verify-macho.py`：解析 Mach-O 头、段、`_arm_hardware_page_size`（经 `llvm-nm` 定位），
  断言 `cputype/cpusubtype`、页粒度、段对齐（排除 `__LINKEDIT` 与 prelink 工具按 4 KiB 填充的
  `__PRELINK_INFO`）、符号数、Darwin 22.6.0 字符串。
- `verify-artifacts.sh`：`set -euo pipefail`，先跑 raw 再跑 prelink，然后检查 prelink 报告；
  最后把 raw 截成 64 字节交给同一个解析器，**必须失败**。
- 旧的 `verify-kernel.sh` 删除（被上面两个脚本取代）。

## F4：供体解析

`kernelcache_facts.py` 不再假设 `<?xml`，而是从 `<dict>` 片段用 ElementTree 读取（支持十六进制
`<integer>` 与 `ID` 属性）。计数规则：

| 指标 | 值 |
| --- | ---: |
| `_PrelinkInfoDictionary` 顶层条目 | 239 |
| 可执行模块 | 228 |
| codeless 组件 | 9 |
| 其他 | 2 |
| `IOKitPersonalities` 字典 | 830 |
| 嵌套 `CFBundleIdentifier` 出现 | 514（总出现 753） |

`DONOR-VERIFICATION.md` 已用同一脚本重建；旧的“753 kext”说法删除。

## F5：页粒度

- 8796 的机器标志没有 16 KiB；上一版内核实际是 4 KiB（`verify` 当时就能看出来，只是没做）。
- 现在 defconfig 显式 `-D__ARM_16K_PG__`，重建后产物断言：
  - raw：`page_size=16384 symbols=49368`
  - prelink：`page_size=16384 symbols=49368`
- `PAGE-GRANULARITY-AUDIT.md` 改写：不再用段对齐证明粒度，并说明 arch profile 的 `page_size`
  是无人消费的元数据。

## F6：复现链

- `REPRODUCE.md`：A 节是标准构建（固定提交 + 新输出目录 + 断言），B 节是历史一次性生成器清单，
  每项写明起始状态与拒绝条件。
- `fix-board-archives.py`：不再 `git checkout`，只读断言现状，原子写，状态不符退出 2。
- `setup-ios16-profile.py`：series 已含 9000+ 时拒绝运行（除非 `--force`）。
- `check-series-manifest.py`：405/405 条数、文件存在、SHA-256 一致；半套状态会被拒绝。

## 本轮产物（重建后）

| 产物 | 字节 | SHA-256 |
| --- | ---: | --- |
| 原生内核 | 17,564,864 | `aff7f43b491f379118955b09af9192319342fd24a0a0ffb2ad4014589d99ad88` |
| prelink 候选 | 55,422,976 | `9155fd3ea620aab71fa9e5db0351dea975450027a35a6bf6e6dd7617de5ad107` |

`unixnu build kernel` 退出码 0；日志轮次 `logs/round-20261112T175424Z/`。

## 仍未做

- 没有设备运行/串口；prelink 候选仍 `loadable=false`。
- DriverKit 路径只做源码级检查，没有运行。
- 闭源模块逐项 ABI 版本未重验。
- P2–P7 未开始。

## 第二轮审核补记（F4 / F3 / F6）

- **F4 IDREF**：`plist_fragment.py` 现在建立 `ID -> element` 表并解析 `IDREF`（含环检测）。
  供体 12,498 个引用全部解析、0 缺失；`_PrelinkExecutableSourceAddr` 228、执行大小 228、
  `OSBundleLibraries` 231、`CFBundleVersion` 239，此前丢失的字段已恢复。顶层 239 的计数不变。
- **F3 摘要绑定**：`verify-artifacts.sh` 现在断言 `kernel.json.candidate_sha256`/`candidate_bytes`
  等于磁盘上的 `kernel.macho`，`native_sha256` 等于当前原生内核，`original_sha256` 等于固定的
  20H392 kernelcache 摘要；混轮产物会被拒绝。
- **F6 pin**：`REPRODUCE.md` 的规划仓 pin 改为包含检查脚本的提交（见文件内表格），
  设备/核心仓 pin 保持代码提交；构建只依赖代码仓。
