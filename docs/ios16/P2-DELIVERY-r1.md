# P2 候选 r1：iOS 16 最小启动镜像（未上机）

日期：2026-11-13。这是一个**可临时启动的候选**，不是已验收镜像。没有在设备上运行过；
下面所有“预期”都不是观测结果。

## 1. 交付

| 项目 | 值 |
| --- | --- |
| Windows 路径 | `C:\Users\29664\Documents\ChatGPT\ios\analysis\ios16-migration\builds\p2-r1\boot-instantnoodlep-ios16-p2-r1.img` |
| 字节 | 93,888,512（89.5 MiB，< 96 MiB boot 分区） |
| SHA-256 | `f745a55c44f7e483a9683b016140ab9d54fb2436bc72715f5e7bc059f8230606` |
| payload 内核 | `9155fd3ea620aab71fa9e5db0351dea975450027a35a6bf6e6dd7617de5ad107`（P1 的 8796 / 16 KiB prelink 候选） |
| 固件 FD | `a9bbe587b3b03ea08bf81b5da5d33df1cb4b7fa8e98b1d422538973d86d547e2`（本轮重新构建，3 MiB；edk2 用 `unixnu-out-beta/feeds/mu_basecore-8f10084c`，本输出根的 feed 缺 `DxeCpuExceptionHandlerLibAdv.inf`） |
| 供应商 DTB | `74b114b184d6ba4125352b173f618e7ce235b3db459c34202fdb7135a9177dcb` |
| 内核参数 | `-v serial=3 debug=0x14e` |
| ADT | 板级键（`instantnoodlep`），**没有 model/target-type 身份**（P5 才接入 iPhone10,3） |
| 信任缓存 / Data | 未包含（本阶段不需要；也不写内部 UFS） |

## 2. 本轮唯一变量

相对已接受的 iPadOS 镜像，这一版把 **OS 换成了 iOS 16.7.16 的 XNU 8796 内核**（16 KiB 页、
prelink 候选），固件、供应商 DTB、启动链和分区都不变；payload 去掉了 panic screen、
trust cache 和 Data seed，内核参数收到最小集。

## 3. 上机步骤（由你操作）

```powershell
fastboot devices
fastboot boot "C:\Users\29664\Documents\ChatGPT\ios\analysis\ios16-migration\builds\p2-r1\boot-instantnoodlep-ios16-p2-r1.img"
```

- 这是 `fastboot boot` 临时加载，不写 boot 分区；断电/重启即回原系统。
- 串口按你已有的 `Capture-UniXNU` 流程抓；本版固件与原镜像相同，端口枚举应与之前一致。
- 如果停在黑屏或直接回 fastboot，先把完整串口日志留下；不要反复改参数重试。

## 4. 预期（未验证，按 P2 门槛写）

1. UEFI → DarwinBoot → 内核入口，串口出现 Darwin 22 的早期输出。
2. 若到 BSD 初始化，会出现 `bsd_init` 相关检查点；这正是 P2 要看的门槛。
3. panic 时串口应打印 panic 串（本版没有屏幕 panic 绘制，也没有 panic 屏补丁）。
4. 出现异常后应能返回 fastboot（按键组合或重新 `fastboot boot` 原镜像）。

任何一条没有出现，都按“第一条真实失败”记录：停在哪个检查点、最后一行串口、屏幕状态。

## 5. 回退

- 本镜像不写分区，回退就是重启/重新 `fastboot boot` 已接受镜像：
  `C:\Users\29664\Documents\ChatGPT\ios\analysis\gpu-ownerdata\h4c-metal-ownerdata\boot-instantnoodlep-metal-ownerdata.img`
  （SHA-256 `2316d4eec266c1138768e7427381d5750b7981a4cada3f622eefa346103c130e`）。
- 不要为本轮重置 Data 或改分区。

## 6. 已知限制（不因“能出镜像”而降级）

- ADT 没有 iPhone 身份；kernelext/MobileGestalt 相关路径在 P5 前不成立。
- 没有 trust cache：原版 kext 校验链在 P3/P4 前不完整。
- 没有 Data；本阶段不挂 ` /private/var`。
- 内核是**开源 asm/pmap**（NOS_ARM_ASM/NOS_ARM_PMAP）的 16 KiB 构建，缓存/pmap 语义与 Apple 闭源实现不同，
  P2 本身就是验证这一点。
- 没有验证 panic 屏幕、UFS、显示、触摸、GPU。

## 7. 证据

- `builds/p2-r1/boot.json`、`builds/p2-r1/payload.json`（构建器输出）
- 构建日志：`/home/ye3912/unixnu-out-ios16-p1/instantnoodlep/ios-16.7.16-20H392/instantnoodlep_ios16/logs/`
  （`firmware.log` 为本轮 UEFI 重建；第一次因 edk2 feed 缺模块失败，第二次用
  `--edk2 /home/ye3912/unixnu-out-beta/feeds/mu_basecore-8f10084c` 通过）
- 设备仓 `board.toml` 的本轮改动：`panic_screen=false`、`packed_data_ramdisk=false`、最小 kernel_args。
- 本轮镜像内 kernel（112 字节 shim 之后）SHA-256：`702ab670e98c13e903de8dec4a661b2b6a9719a26dc2d52c63ca2e42579c676b`。
