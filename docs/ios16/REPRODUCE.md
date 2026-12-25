# 复现说明（P1，审核后修订）

本文件分开两件事：**标准构建**（对已提交状态，任何人可重跑）和**历史一次性生成脚本**
（只用于从供体基线生成当前状态，不能在当前 checkout 上重跑）。

## A. 标准构建（不涉及任何生成器）

固定输入：

| 输入 | 值 |
| --- | --- |
| 设备仓 `UniXNU-instantnoodlep-ios16` | 分支 `codex/ipados-to-ios`，提交 `475f234d79f763d706a96d0bb4e4983a995281b6` |
| UniXNU worktree `UniXNU-ios16` | 分支 `codex/ipados-to-ios`，提交 `71f73b962ea36125be3eaf95599601d8a9e03bd3` |
| 规划仓 | 分支 `codex/ipados-to-ios`，提交 `b76d680aa88dcae98985a34b31dc3e35f0ef17a9` |
| 供体 kernelcache | `/home/ye3912/unixnu-out-ios16/ipsw/20H392/kernelcache.decompressed`，SHA-256 `2ec297bac95bcba01046fd0148e97e7e5885c05a6c18827f39f534ba375c1221` |
| 工具链 | `/opt/unixnu-linux`（`clang-24`、migcom、iig、lzfse） |
| SoC 仓 | `/home/ye3912/unixnu-work/UniXNU-sm8250-common`（device `feeds.toml` 的 local 源） |

命令：

```sh
cd /home/ye3912/unixnu-work/UniXNU-ios16
python3 -I /mnt/c/Users/29664/Documents/ChatGPT/ios/analysis/ios16-migration/check-series-manifest.py

./unixnu defconfig instantnoodlep_ios16_defconfig \
  -D /home/ye3912/unixnu-work/UniXNU-instantnoodlep-ios16 \
  --out /home/ye3912/unixnu-out-ios16-p1

./unixnu fetch -D /home/ye3912/unixnu-work/UniXNU-instantnoodlep-ios16 \
  --out /home/ye3912/unixnu-out-ios16-p1      # 仅当 feeds 缓存不存在

bash /mnt/c/Users/29664/Documents/ChatGPT/ios/analysis/ios16-migration/run-build.sh \
  /tmp/ios16-build.log 8

bash /mnt/c/Users/29664/Documents/ChatGPT/ios/analysis/ios16-migration/verify-artifacts.sh \
  /home/ye3912/unixnu-out-ios16-p1/instantnoodlep/ios-16.7.16-20H392/instantnoodlep_ios16
```

`run-build.sh` 返回 `unixnu` 的真实退出码，并把驱动日志复制到
`logs/round-<UTC>/`；`verify-artifacts.sh` 用断言检查摘要、架构、页常量、符号数与
prelink 报告，并包含一个必须失败的截断文件负向对照。

## B. 历史一次性脚本（不要对当前 checkout 重跑）

这些脚本从“供体 399 补丁 + 原始 board.toml”生成当前的设备仓状态。它们各自限定了起始状态；
不满足时应当拒绝运行，而不是覆盖已有改动。

| 脚本 | 起始状态 | 说明 |
| --- | --- | --- |
| `make-source-baseline.sh` | beta 树（非 git） | 建立独立快照；**只在空目标目录**运行 |
| `make-git-baseline.sh` | 快照目录 | 初始化基线提交；只在首次运行 |
| `fix-inventory.sh` | 基线提交 | 修正清单描述并 amend 首次提交 |
| `setup-ios16-profile.py` | 基线提交 | 写入 profile 与 399 补丁系列；当前系列已含 9000+，脚本会拒绝（除非 `--force`） |
| `setup-ios16-defconfig.py` | 基线提交 | 写入 iOS defconfig 与 board archives |
| `fix-board-archives.py` | 基线提交（旧 include + `archives = []`） | 现在不触碰 git、原子写入；状态不符即拒绝 |
| `add-*.py`（9000–9005） | 逐次在前一补丁之后 | 生成/更新补丁并维护 manifest；`9000`、`9002` 为审核整改版（v3/v2） |
| `pin-libpthread-519.py` | 基线提交 | 固定 feeds 的 libpthread 并加 builder 覆盖 |
| `build_report.py`、`donor_report.py`、`attempt4_excerpt.py`、`finalize-*.py` | 有构建/供体产物时 | 只生成文档，不改源码 |

配套检查：`check-series-manifest.py` 断言 series 与 manifest 的条数、文件存在性和 SHA-256 一致，
可用来发现“半套 series/manifest”。

## C. 环境边界

- 本机 C: 只剩约 9.8 GiB；WSL 的 895 GiB 是虚拟盘内部容量，不代表宿主剩余空间。
- 标准构建复用 `/home/ye3912/unixnu-out-ios16-p1` 下的 feeds 缓存；换新输出根会重新 fetch。
- 本流程不刷机、不启动设备；`kernel.macho` 不是启动镜像。
