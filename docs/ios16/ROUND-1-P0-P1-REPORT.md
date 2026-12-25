# 第一轮实施记录：P0 → P1（2026-11-12）

本文件记录 `IPADOS-TO-IOS-IN2020.md` 中「第一轮实施范围」的执行结果。
计划状态**没有**被改成完成：P2 及以后未开始；P1 已达成本轮可验证的门槛，但产物未经设备运行。

## 1. 交付物与证据

| 交付 | 位置 | 证据 |
| --- | --- | --- |
| 独立源码基线 | `/home/ye3912/unixnu-work/UniXNU-instantnoodlep-ios16`，分支 `codex/ipados-to-ios`，`9e4e136` | 277 个跟踪文件；`SOURCE-INVENTORY.md` + `SHA256SUMS` |
| 8T 补丁审计 | `gf-patch-audit.md/.json` | 399 条全部归类：generic 33 / shared-conditional 122 / board-specific 224 / unconditional-shared 20 |
| 供体核验 | `DONOR-VERIFICATION.md` | 7/7 成员摘要一致；kernelcache `2ec297ba…`；753 kext；C: 仅 9.8 GiB |
| 页粒度审计 | `PAGE-GRANULARITY-AUDIT.md` | 供体与自建内核的映射段均 0x4000 对齐；APFS/UFS 4096 |
| prelink 事实 | `PRELINK-FACTS.md` | slide `-0x1EFFCDC8000`；AMFI `0xfffffff005703c54`；roots 闭包 18 |
| iOS profile | UniXNU worktree `UniXNU-ios16`，分支 `codex/ipados-to-ios` | `profiles/os/ios-16.7.16-20H392/profile.toml` |
| 设备侧输入 | 设备仓 `codex/ipados-to-ios` | 405 个补丁（399 供体 + 6 个 IN2020 适配）、iOS defconfig、feeds 固定、`docs/ios16/` |
| 内核产物 | `/home/ye3912/unixnu-out-ios16-p1/.../kernel/kernel.macho` | 55,422,976 字节，SHA-256 `9155fd3e…`；原生内核 17,564,864 字节 `aff7f43b…`，49,368 个符号，16 KiB 页 |

## 2. 计划门槛逐条对照

| 门槛（P0/P1） | 结论 | 依据 |
| --- | --- | --- |
| 源码提交、补丁顺序、供体身份/摘要、路径可追溯 | 达成 | 三个仓库各有提交；补丁按数字序；供体 7/7 |
| 不含闭源卷及凭据的提交 | 达成 | 四个 `.bin` 在 `.gitignore`，哈希入清单；固件缓存未解引用 |
| 建 `ios-16.7.16-20H392`，XNU 8796.141.3、arm64、prelink | 达成 | profile + `emit_prelink` 成功产出 12 组件/7 接口候选 |
| 原生内核、符号、版本、页粒度可读 | 达成（审核整改后） | Mach-O arm64；49,368 符号；`Darwin Kernel Version 22.6.0`；`arm_hardware_page_size == 16384` 由验证脚本断言 |
| 目标架构与所有闭源模块一致 | 部分 | 架构与页粒度一致（arm64/16 KiB）；逐模块 ABI 版本未重验（P3/P6） |
| 首个完整构建日志留存 | 达成 | `logs/kernel.log`（94 KB）、`kernel-bootstrap.log`（204 MB）、归档与 prelink 日志 |

## 3. 失败轮次与适配（含审核整改）

1. defconfig 覆盖 profile 片段的 `=n` → 专用 iOS defconfig。
2. upstream clang 24 把 `__typeof__(*(void *))` 当硬错误 → `9000` 适配。
3. 8T 的 15 个板级源被无条件编译 → `9001` 移出构建清单。
4. 新 iig 生成 `rpc.kernelContent`，8796 的 `IORPC` 没有 → `9002` 回移字段。
5. 8796 缺 `CFLAGS_EXTRA` 钩子，板级编译开关静默失效 → `9003` 回填。
6. 8796 的 BCM2837 不含 `nos_arm_asm`/`nos_arm_pmap`，缓存/first_phys 未定义 → `9004` 启用；
   `ml_enable_monitor` 只在 KEBAB 下定义 → `9005` 给 IN2020 空实现。

另有两处版本对齐：libpthread 固定到 `libpthread-519`（519.120.4 调用 8796 不存在的回调）；
prelink 的内核输入改指实际产物 `.unstripped`（8796 构建不产 `.noctf`）。

## 4. 边界

- prelink 候选 `loadable=false`、`runtime_qualified=false`；**没有设备运行**，没有镜像，没有刷机命令。
- IN2020 的板级实现（平台专家、UFS、触摸、显示、GPU、用户态）尚未编写；本轮只是把 8T 板级代码
  移出构建，并让 Darwin 22 内核在本机工具链下完整构建与预链接。
- P2–P7 未开始。

## 5. 审核整改（2026-11-13）

F1–F6 的处理见 `REVIEW-FIXES.md`：9000 改为 pointee 类型特征并通过正负对照；
9002 回移完整 kernelContent 接收链；构建/验证脚本改为返回真实状态并断言；供体计数改为 239 顶层模块；
页粒度由 4 KiB 修正为 16 KiB 并加产物断言；复现链拆分为标准构建与一次性生成器。
