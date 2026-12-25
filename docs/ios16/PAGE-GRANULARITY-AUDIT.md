# 页粒度审计（P1，审核后修订）

日期：2026-11-13（审核整改轮）。目标是分清四种“页/块”，并给出**目标 CPU 粒度的可复现证明**，
而不是靠段对齐推断。

## 1. 结论

- **目标与自建内核都按 16 KiB CPU 页构建**，但依据是编译宏与产物里的页常量，不是段对齐。
- **上一轮（out-ios16-p1 第一版）实际是 4 KiB**：BCM2837 的机器标志没有 `-D__ARM_16K_PG__`，
  我的旧文档把“段 0x4000 对齐”当成了 16 KiB 证明。审核 F5 指出后已加入该标志并重建。
- 16 KiB 对齐是 4 KiB 对齐的超集，不能单独证明 translation granule；本文件不再这样论证。

## 2. 选择机制（8796 源码）

`osfmk/arm64/proc_reg.h`：

```c
#ifdef __ARM_16K_PG__
#define ARM_PGSHIFT 14
#else
#define ARM_PGSHIFT 12
#endif
```

- `makedefs/MakeInc.def` 里只有 KEBAB 机器标志带 `-D__ARM_16K_PG__`
  （`MACHINE_FLAGS_ARM64_KEBAB = -DARM64_BOARD_CONFIG_KEBAB -D__ARM_16K_PG__ -DKEBAB`）。
- BCM2837 的 `.CFLAGS` 原本没有它；IN2020 的 iOS defconfig 现在通过
  `CONFIG_XNU_EXTRA_CFLAGS` 显式加入 `-D__ARM_16K_PG__`。

这不是“共享 arch profile 的 page_size 生效”：`profiles/arch/arm64/profile.toml` 的
`page_size = 4096` 是元数据，仓库里没有任何脚本读取它（`grep -rn page_size scripts/unixnu/`
无消费端）。本 iOS profile 没有覆盖它，文档也不再把 4096 与 16384 的冲突写成“profile 已写 16384”。

## 3. 产物级证明（可复现）

`analysis/ios16-migration/verify-artifacts.sh` 对最终内核断言：

1. Mach-O `cputype == 0x0100000C`、`cpusubtype == 0`（普通 arm64）。
2. 有内容的映射段按期望粒度对齐（4096/16384 参数化）。
3. 从 `LC_SYMTAB` 解析 `_arm_hardware_page_size`，读其初值必须等于期望页大小；
   `_page_size`、`_page_shift` 一并校验（16 KiB 时 shift 必须是 14）。
4. 负向对照：把内核截断成 64 字节，同一解析器必须失败。

`arm_hardware_page_size` 的定义在 `osfmk/arm/pmap/pmap.c`：
`const unsigned int arm_hardware_page_size = ARM_PGBYTES;`，所以它是编译期粒度的直接产物。

## 4. 其余三种“页/块”

| 项目 | 值 | 证据 |
| --- | --- | --- |
| APFS 块 | 4096 | `file` 对两个 Cryptex 成员的判定；与 CPU 页无关 |
| UFS 逻辑块 | 4096 | 板级 `board.toml` `[userdata] lba_bytes = 4096`，GPT 边界实测 |
| GPU SMMU 页 | 本轮未重测 | iPadOS 工程是 4 KiB 映射语境；16 KiB CPU 页下的 BO/映射必须 P6 重验 |

## 5. 对后续阶段的影响

- P1 产物现在是 16 KiB 内核；若要让内核改用 4 KiB，必须先证明与 20H392 闭源模块和 pager 接口兼容，
  不能只在 defconfig 里删标志。
- 预链接 slide 必须保持 0x4000 的整数倍（`emit_prelink` 只检查 4096，本 profile 用 16 KiB 对齐值）。
- 早期启动（P2）的页表/TCR 初始化与 loader 交接约定仍需真机证据，本轮没有设备侧数据。

## 6. 证据文件

- `20H392-kernelcache.macho.json`（供体段与 239 个顶层条目）
- `verify-artifacts.sh` 的输出（页常量断言、负向对照）
- 构建树的 `.CFLAGS`（应含 `-D__ARM_16K_PG__`）
