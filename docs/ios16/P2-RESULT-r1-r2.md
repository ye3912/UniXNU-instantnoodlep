# P2 结果 r1（首次上机）与 r2 修正

日期：2026-11-13。r1 是第一次设备结果；r2 只改回固件 FD，其余与 r1 相同。

## 1. r1 观测（用户提供的 UEFI 日志）

日志：`C:\Users\29664\Downloads\instantnoodlep-20190100-000108..log`

- DXE 正常，`UniXNURamDiskDxe` 报告：device tree `0xAA5FE000`（725,271 字节）、initrd `0xAA7FF000`（`0x5800000`）、FAT 安装成功。
- `DarwinBoot.efi`、`UniXNUDxe.efi` 已加载；BDS `Booting UniXNU`，`UniXNU.efi` 加载到 `0x99E1A000`。
- **之后日志结束**：没有 DarwinBoot 的 `IN2020-MAP` 行，没有内核输出。
- 已知的旧错误仍在（`QcomChargerDxeLA` Not Found、`AcpiPlatform` 0x1），与已接受镜像相同，不是本轮新变量。

对照：11-12 的已接受 iPadOS 启动日志在同一位置之后有 104 行 `IN2020-MAP`。所以分界点是
UniXNU → DarwinBoot，而不是更早的 UEFI 阶段。

## 2. r1 的变量错误（我的问题）

r1 交付时用的 FD 是 `a9bbe587…`。这个 FD 是我**在原 `Mu-Silicium-beta/Build` 里重新构建**得到的，
不是已接受镜像使用的那一份。事后从已接受镜像 `2316d4ee…` 的 gzip 内核段（112 字节 shim 之后）
解出内嵌 FD，其 SHA-256 为：

```
c7c077d597bfd9a5be8ae005bd08e731f2a63ddd281683b25830e5a469b38cdd
```

这正是我重建前原树 Build 里的那一份。也就是说 r1 把“固件”也换了，违反了“本轮唯一变量”。

处理：
- 原树 `Mu-Silicium-beta/Build/.../SILICIUM_UEFI.fd` 已按字节恢复为 `c7c077d5…`。
- 源文件未被我修改（`git status` 的 7 个改动都是 11-09 之前已有的）。
- `Build/` 下的其余编译产物仍是我这次构建的版本；它们不进 git，可按需重建。
- 以后的 UEFI 构建只使用独立副本 `/home/ye3912/unixnu-work/Mu-Silicium-ios16`。

## 3. r2（修正后的候选）

| 项目 | 值 |
| --- | --- |
| 镜像 | `C:\Users\29664\Documents\ChatGPT\ios\analysis\ios16-migration\builds\p2-r2\boot-instantnoodlep-ios16-p2-r2.img` |
| 字节 | 93,888,512 |
| SHA-256 | `56f93fadd929bdfd564a75a4e221b7a980e3055cc1490e15e7053fd5ee0a5876` |
| 固件 FD | `c7c077d5…`（已接受镜像内嵌的那一份） |
| 供应商 DTB | `74b114b1…`（未变） |
| payload 内核 | `9155fd3e…`（P1 的 8796 / 16 KiB） |
| 内核参数 | `-v serial=3 debug=0x14e` |

与 r1 的唯一差别：FD 从 `a9bbe587…` 换回 `c7c077d5…`。payload、内核、DTB、参数完全相同。

## 4. 上机

```powershell
fastboot devices
fastboot boot "C:\Users\29664\Documents\ChatGPT\ios\analysis\ios16-migration\builds\p2-r2\boot-instantnoodlep-ios16-p2-r2.img"
```

期望与判读：

1. 先看 UEFI 日志里是否重新出现 `IN2020-MAP … end count=…`（说明 DarwinBoot 被启动）。
2. 再看串口（CDC）是否出现 Darwin 22 的内核输出。
3. 如果 `IN2020-MAP` 出现但内核没起来，第一条失败就落在 DarwinBoot → 内核入口；
   如果 `IN2020-MAP` 仍不出现，问题在 UniXNU → DarwinBoot，与内核无关。

回退：不写分区；重启或 `fastboot boot` 已接受镜像
（`2316d4ee…`，路径见 P2-DELIVERY-r1.md）。

## 5. 边界

- 仍未验收 P2；r2 也没有设备结果。
- ADT 无 iPhone 身份、无 trust cache、无 Data（与 r1 相同）。
- 未修改 `Mu-Silicium-beta` 的源码；Build 产物的一次覆盖已记录并部分恢复。
