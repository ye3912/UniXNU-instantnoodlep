# 20H392 供体核验与空间预算

本轮只读核验。没有解码卷、没有挂载、没有写入设备。

## 1. 供体身份

| 项目 | 值 |
| --- | --- |
| 目录 | `/home/ye3912/unixnu-out-ios16/ipsw/20H392` |
| 目标 | iOS 16.7.16 / 20H392 / iPhone10,3（D22AP）/ arm64 |
| 文件总数 | 15 |
| 总字节 | 7,553,619,756 (7.0 GiB) |
| 供体 manifest 来源 | 每个成员旁的 `<member>.json`（component/member/size/sha256/source） |

## 2. 摘要复核（本轮重算）

| 组件 | 文件 | 字节 | manifest SHA-256 | 重算 SHA-256 | 结论 |
| --- | --- | ---: | --- | --- | --- |
| Cryptex1,SystemOS | `087-86593-047.dmg` | 2,743,074,816 | `9cd738f3b0169055…` | `9cd738f3b0169055…` | 一致 |
| Cryptex1,SystemTrustCache | `087-86593-047.dmg.trustcache` | 1,511 | `9cc478fe3525e268…` | `9cc478fe3525e268…` | 一致 |
| OS | `087-86698-044.dmg` | 4,730,814,044 | `80f426d5b8fca855…` | `80f426d5b8fca855…` | 一致 |
| StaticTrustCache | `087-86698-044.dmg.trustcache` | 66,289 | `63e01c03b31e1532…` | `63e01c03b31e1532…` | 一致 |
| Cryptex1,AppOS | `087-86715-047.dmg` | 10,485,760 | `391f2df322c3172b…` | `391f2df322c3172b…` | 一致 |
| DeviceTree | `DeviceTree.d22ap.im4p` | 33,719 | `480e8b0888949b41…` | `480e8b0888949b41…` | 一致 |
| KernelCache | `kernelcache.release.iphone10b` | 18,204,358 | `2d6a13d040aaf87c…` | `2d6a13d040aaf87c…` | 一致 |

结论：7/7 个成员与 manifest 一致；无不一致。

这证明文件身份与摘要可追溯，不证明卷可挂载、UUID 正确或用户态可启动。

## 3. 容器与内核事实（本轮实测）

| 成员 | `file` 结果 |
| --- | --- |
| `087-86698-044.dmg` | lzfse encoded, lzvn compressed |
| `087-86593-047.dmg` | Apple File System (APFS), blocksize 4096 |
| `087-86715-047.dmg` | Apple File System (APFS), blocksize 4096 |
| `087-86593-047.dmg.trustcache` | data；前 24 字节 `308205e31604494d3450160474726373160131048205d002`（DER/IMG4 包装，不是裸 trust cache 的 `true` 头） |
| `087-86698-044.dmg.trustcache` | data；前 24 字节 `30830102ec1604494d345016047472737416013104830102`（DER/IMG4 包装，不是裸 trust cache 的 `true` 头） |
| `kernelcache.decompressed` | Mach-O 64-bit arm64 executable, flags:<NOUNDEFS|PIE> |

| 内核属性 | 值 |
| --- | --- |
| SHA-256 | `2ec297bac95bcba01046fd0148e97e7e5885c05a6c18827f39f534ba375c1221` |
| Mach-O UUID | `28e24ce2ba1c38b1ac56c0be08a077bc` |
| cputype / cpusubtype | 16777228 (0x100000c) / 0 |
| filetype | 2 (MH_EXECUTE) |
| __TEXT vmaddr | 0xfffffff007004000 |
| 非 16 KiB 对齐的段 | ['__LINKEDIT'] |
| 预链接顶层条目 | 239（可执行 228 / codeless 9 / 其他 2） |
| IOKitPersonalities 字典 | 830 |
| 嵌套 CFBundleIdentifier 出现次数 | 514（总出现 753，不能当作模块数） |
| IDREF 引用 / 已解析 / 缺失 | 12498 / 12498 / 0 |
| 有源地址 / 有执行大小 / 有依赖字典 / 有版本 | 228 / 228 / 231 / 239 |

cpusubtype 0 表示普通 arm64；arm64e 的内核会带 PAC 子类型。

## 4. 空间预算

| 项目 | 数值 |
| --- | ---: |
| 供体已占用（WSL 磁盘内） | 7.0 GiB |
| WSL 根文件系统可用 | 893.3 GiB |
| Windows C: 可用 | 4.6 GiB（/mnt/c） |
| 现有 iPadOS 构建树（参考峰值） | 737 MiB（build 551 MiB + .cache 183 MiB） |
| 现有 3 GiB OwnerData | 3 GiB 参考值，只用于旧基线 |

**关键约束：C: 只剩约 9.8 GiB。** WSL 的 896 GiB “可用”是虚拟磁盘内部容量，
不等于宿主可用空间；虚拟磁盘增长仍要落在 C:。因此：

- P0/P1 只做源码、profile 和最小内核构建（数百 MiB 级），仍在预算内。
- P3 解码 OS（4.7 GB 压缩）与 SystemOS（2.7 GB）再加新 Data，不能继续放在 C:；
  必须先迁到独立磁盘，或在解包前给出精确峰值并取得用户确认。
- 早期 P2 用可丢弃 RAM Data，不写内部 UFS，不占用持久卷预算。

## 5. 本轮未验证

- OS/SystemOS/AppOS 未解码、未挂载；卷 UUID、APFS 容器关系、dyld 缓存文件均未核对（P3）。
- trust cache 只核对了外层文件摘要与 `file` 类型，没有解出条目、没有与 kernelcache 的 cdhash 关联。
- 没有 BuildManifest 级身份复核（供体由 GF 板的 `fetch_donor.py` 按 D22AP 选择）。
- 没有设备启动、没有刷写、没有串口采集。

## 6. 复现

```sh
python3 -I analysis/ios16-migration/kernelcache_facts.py kernelcache.decompressed \
  --json analysis/ios16-migration/20H392-kernelcache.macho.json
python3 -I analysis/ios16-migration/donor_report.py
sha256sum kernelcache.decompressed                   # 2ec297ba…c1221
```

