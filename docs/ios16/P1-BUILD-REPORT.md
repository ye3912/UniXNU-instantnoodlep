# P1 构建报告：iOS 16.7.16 / 20H392 最小内核（审核整改后，16 KiB）

日期：2026-11-13。本报告只记录当前已提交状态能复现的结果。审核整改的细节见
`REVIEW-FIXES.md`；标准构建命令见 `REPRODUCE.md`。

## 1. 最终产物

| 产物 | 字节 | SHA-256 |
| --- | ---: | --- |
| 原生内核（带符号）`mach.development.bcm2837.unstripped` | 17,564,864 | `aff7f43b491f379118955b09af9192319342fd24a0a0ffb2ad4014589d99ad88` |
| prelink 候选 `kernel/kernel.macho` | 55,422,976 | `9155fd3ea620aab71fa9e5db0351dea975450027a35a6bf6e6dd7617de5ad107` |
| prelink 报告 `kernel/kernel.json` | 5,560,712 | — |

输出根：`/home/ye3912/unixnu-out-ios16-p1/instantnoodlep/ios-16.7.16-20H392/instantnoodlep_ios16`
日志轮次：`logs/round-20261112T175424Z/`（每轮不再覆盖）

## 2. 验证（`verify-artifacts.sh`，退出码 0）

```
OK mach.development.bcm2837.unstripped: page_size=16384 symbols=49368 segments=18
OK kernel.macho: page_size=16384 symbols=49368 segments=18
components: 12 interfaces: 7 relocations: {'kernel': 15906, 'component': 6726}
negative control rejected the truncated file (expected)
ALL CHECKS PASSED
```

- 架构：Mach-O `cputype 0x0100000C`、`cpusubtype 0`（普通 arm64，非 arm64e）。
- 页粒度：**`arm_hardware_page_size == 16384`**，raw 与 prelink 都断言；不再用段对齐推断。
- 版本串：`Darwin Kernel Version 22.6.0`。
- prelink：12 组件 + 7 个 `com.apple.kpi.*`；候选自报 `loadable=false`。

## 3. 补丁（405 条，末尾 6 条为本轮适配）

| 补丁 | 版本 | 作用 |
| --- | --- | --- |
| `9000-ios16-linux-clang-void-typeof.patch` | v4 | pointee 类型特征：只有真正的 `void *` 走兼容分支，其余保留签名检查 |
| `9001-ios16-drop-8t-board-sources.patch` | v1 | 从 `iokit/conf/files.arm64` 移除 15 个 `Kebab*` 构建条目 |
| `9002-ios16-iig-kernelcontent.patch` | v2 | 完整回移 `kernelContent`：3 处接收读、2 处生产写（与 10063 一致） |
| `9003-ios16-backport-cflags-extra.patch` | v1 | 回填 `CFLAGS_EXTRA` 钩子 |
| `9004-ios16-open-arm-asm-pmap.patch` | v1 | BCM2837 启用 `NOS_ARM_ASM`/`NOS_ARM_PMAP` |
| `9005-ios16-in2020-ml-enable-monitor.patch` | v1 | `ml_enable_monitor` 的 IN2020 空实现 |

配置：`instantnoodlep_ios16_defconfig` 含 `-D__ARM_16K_PG__`、`-DIN2020_BOARD=1`、
`-Wno-incompatible-pointer-types`、`CONFIG_XNU_LIBPTHREAD_REVISION=d8c4e3c2…`；
`feeds.toml` 固定 libpthread-519。

## 4. 构建轮次（保留的失败）

| 轮 | 第一条失败/结果 |
| --- | --- |
| 1 | 设备 defconfig 覆盖 profile 的 `=n`，NativeRamBlock 门禁 |
| 2 | `__typeof__(*(void *))` 被 upstream clang 24 拒绝 |
| 3 | 旧编译记录跳过 bootstrap（无效轮次） |
| 4 | `KebabFramebuffer.cpp` 被无条件编译 |
| 5 | `IORPC` 缺 `kernelContent` |
| 6 | 缺 `CFLAGS_EXTRA` 钩子 / 缺 `nos_arm_asm`/`nos_arm_pmap` |
| 7 | 仅剩 `_ml_enable_monitor` |
| 8 | 首次成功（4 KiB 页，审核发现） |
| 9（整改） | 9000 v2 引入模板链接/常量求值问题，逐轮修正为 v4 |
| 10 | **成功：16 KiB 页**，验证脚本全部通过 |

## 5. 未完成

- 没有设备运行、没有串口、没有启动镜像；候选 `loadable=false`。
- DriverKit 只做源码级接线检查，未运行客户端。
- 闭源模块 ABI 未逐项重验；P2–P7 未开始。
