# P1 构建报告：iOS 16.7.16 / 20H392 最小内核（第一次真实构建）

日期：2026-11-12（UTC）。本轮产出是**一次真实构建的完整日志和第一条硬错误**，不是可启动镜像。
没有刷写、没有启动、没有串口采集。

## 1. 命令与配置

```sh
cd /home/ye3912/unixnu-work/UniXNU-ios16
./unixnu defconfig instantnoodlep_ios16_defconfig \
  -D /home/ye3912/unixnu-work/UniXNU-instantnoodlep-ios16 \
  --out /home/ye3912/unixnu-out-ios16-p1
./unixnu build kernel -D ... --out ... -j 8
```

| 项目 | 值 |
| --- | --- |
| profile | `ios-16.7.16-20H392`（本 worktree `profiles/os/`，分支 `codex/ipados-to-ios`） |
| XNU | Apple OSS `xnu-8796.141.3`，commit `1b191cb58250d0705d8a51287127505aa4bc0789` |
| Darwin | 22.6.0 |
| 架构 | arm64（供体 kernelcache cpusubtype 0，非 arm64e） |
| CPU 页 | 16 KiB（供体段对齐实测，见 `PAGE-GRANULARITY-AUDIT.md`） |
| 补丁 | 399 个，来自 GF 8T ios16 快照，CRLF→LF 后按数字序应用；全部应用成功 |
| 打补丁后的树 | `/home/ye3912/unixnu-out-ios16-p1/instantnoodlep/ios-16.7.16-20H392/instantnoodlep_ios16/tree/.cache/xnu-work`，HEAD `1b191cb`，工作区 303 个改动/新增 |
| 源码 defconfig | `instantnoodlep_ios16_defconfig`（最小：平台/CPU/timer/PAN/crypto bootstrap） |
| 归档 | `archives = []`（P1 不链接 UFS/显示/AES/GPU 归档） |

## 2. 结果

| 阶段 | 结果 | 证据 |
| --- | --- | --- |
| 供体/feeds 解析 | 通过 | `logs/` 之外由 driver 打印 |
| 399 补丁应用 | 全部成功 | 日志中 `kernel: patch 0000…` 到 `0420…` 连续 |
| libdispatch / libcc_kext 预构建 | 通过 | `Non-fat file: …libfirehose_kernel.a is architecture: arm64` |
| XNU 编译 | 进行到 `libsa`/`bsd`，随后命中硬错误 | 见下 |
| 第二轮（带归档） | 未进入编译，缺 corecrypto 归档 | 见 §4 |

## 3. 第一条真实失败（工具链缺口）

```
libsa/bootstrap.cpp:38  →  IOLib.h:980  IOOverrideTypedOperators(T)
IOLib.h:862 __IOOverrideTypedOperators → IOFreeType(mem, type)
kalloc.h:831 KALLOC_TYPE_ASSERT_COMPATIBLE_POINTER(void *mem, type)
kalloc.h:827 __builtin_xnu_types_compatible(__typeof__(*(ptr)), type)
error: indirection not permitted on operand of type 'void *'
```

- 触发点：`iokit/IOKit/IOLib.h:980`（`IOTypedOperatorsMixin` 展开到 `IOFreeType`，实参是 `void *`）。
- 原因：kalloc.h 用 `_Pragma("clang diagnostic ignored \"-Wvoid-ptr-dereference\"")` 容忍 `__typeof__(*(void *))`；
  本机工具链是 upstream clang 24（`/opt/unixnu-linux/llvm/bin/clang`），该诊断已是**硬错误**，pragma 不再生效。
- 交叉验证：同一宏在多份 TU（`bsd/sys/mount_internal.h`、`iokit/Kernel/IOUserServer.cpp` 等）重复报出，
  共 9 条 `indirection not permitted`，说明不是单点代码错误，而是工具链行为差异。
- 已排除的猜测：不是 `-Werror`（日志中 `BUILD_WERROR=0`），不是补丁应用错位（补丁全绿），
  不是 16 KiB 页配置（错误在 C++ 头文件展开，与页粒度无关）。

**这是本轮要保留的第一条真实失败**；修复需要一个 Linux 工具链适配补丁（把 `*(void *)` 的
类型断言换成不触发该诊断的等价写法），本轮未擅自改动 Apple 头语义。

日志是 8 路并行 make 的交错输出，同一处的最小复现保存在本目录：

```
$ clang++ --target=arm64-apple-ios17.0 -std=c++17 -fsyntax-only repro-void-typeof.cpp
repro-void-typeof.cpp:14:57: error: indirection not permitted on operand of type 'void *'
```

复现件把 `kalloc.h` 的 pragma 和 `__typeof__(*(void *))` 原样搬进一个 30 行的模板，
结果相同：**pragma 抑制无效**。

## 4. 第二阻塞（归档）

第一轮 bootstrap 失败后 driver 继续，第二轮在 `build-xnu-4k-baseline.sh:570` 停下：

```
test -f "$CRYPTO_ARCHIVE" failed
```

原因：`CONFIG_XNU_BUILD_ARCHIVES=n` 时不会生成 corecrypto/pthread 归档，而内核链接需要它们。
设备仓原有的归档脚本是 10063 系列产物；要接到 8796 需要先完成 ABI 审计（见 `gf-patch-audit.md`
的 `generic-build` 33 个补丁与 `PRELINK-FACTS.md` 的 roots 闭包）。

## 5. 本轮已确认的事实

- 399 个补丁能在干净 `xnu-8796.141.3` 上顺序应用（唯一前置处理：CRLF→LF）。
- XNU 能在本机 Linux 工具链下编译到 `libsa` 之后，链接阶段需要设备归档。
- 设备 defconfig 在配置拼接中位于 profile 片段之后，会覆盖 profile 的 `=n`；iOS 需要自己的
  `instantnoodlep_ios16_defconfig`（已加入）。
- prelink 参数可以从供体直接推导：slide `-0x1EFFCDC8000`、AMFI 初始化 `0xfffffff005703c54`
  （见 `PRELINK-FACTS.md`），profile 已写入。

## 6. 证据文件

| 文件 | 字节 | SHA-256 |
| --- | ---: | --- |
| `logs/kernel-bootstrap.log`（完整，留在输出树） | 407,370,824 | `9ae0ba79f0a4e3f7d325642f2c74734b67ac00de8557514c1ead7ce8723a2f61` |
| `logs/kernel.log`（第二轮） | 136 | `fa72ee4fb81f4072a36b622e6cf4ad4dd8cf938772c90caca7f20c5616f9b1b9` |
| `kernel-bootstrap-excerpt.log`（本目录，首错窗口+尾部，原始交错） | — | — |
| `repro-void-typeof.cpp` / `repro-output.txt`（最小复现） | — | — |
| `kernel-second-pass.log`（本目录） | — | — |

输出树：`/home/ye3912/unixnu-out-ios16-p1/instantnoodlep/ios-16.7.16-20H392/instantnoodlep_ios16`（未提交；日志过大，只提交摘录与哈希）。

## 7. 未完成 / 未验证

- 没有可用内核镜像；没有 prelink 产物；没有符号表文件。
- 没有验证 `emit_prelink` 对新内核的根闭包（需要先有内核产物）。
- 没有设备启动、触摸、显示、UFS、GPU 任一验收。
- 没有把 8T 板级代码替换成 IN2020 等价物（这是 P1→P2 的主要工作量，见审计第 4 节）。
