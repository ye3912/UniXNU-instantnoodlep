# UniXNU-instantnoodlep

OnePlus 8 Pro (`IN2020` / `instantnoodlep`, Qualcomm SM8250 / `kona`) device repository following the official [UniXNU repository layout](https://unixnu.com/zh/contributing/repository).

Runs **iOS 16.7.16 (`20H392`, `D22AP`, `arm64`, 4 KiB pages)** directly from UEFI (`boot_a`, 96 MiB) with persistent Direct-UFS `/private/var`.

> **Chinese summary / 中文简介**：一加 8 Pro（`IN2020` / `instantnoodlep`，骁龙 865 `SM8250`）的 UniXNU 标准格式 2 设备仓库，当前硬件基线为 **`r400-sm8250-final`**（已完成 8 核 SMP、120 Hz 显示、Adreno 650 **NativeMetal** 零 Vulkan 直出、Wi-Fi、蓝牙、立体声外放、真实麦克风录音及**免脚本全自动 VoLTE 双向通话**；`r406`–`r409` HAL 与 `r502` 基线已同步，旧版 Turnip/AdrenoMetal 补丁仅作历史归档）。不包含任何 Apple 闭源二进制或厂商固件，请在本地自行提取并在 `proprietary-files.txt` 校验哈希。

## Current Hardware Status (`r400-sm8250-final`)

| Subsystem | Status | Notes |
| --- | --- | --- |
| Boot & Storage | Working | UEFI -> DarwinBoot -> XNU 8796 (`4 KiB`), Direct-UFS `/private/var` persistent |
| CPU / SMP / Thermal | Working | 8-core Cortex-A77/A55, TSENS + CPUFreq governor |
| Display & Touch | Working | 120 Hz DPU + TE IRQ, sRGB gamut, touch + hardware buttons + dual `IST8801` Alert Slider |
| GPU | Working | Adreno 650v2 (`0x06050002`), zero-Vulkan **`NativeMetal`** ([`ye3912/NativeMetal-a650-ios16`](https://github.com/ye3912/NativeMetal-a650-ios16)) + `gmem_a650` + pinned Mesa `85fda3b36405` `ir3` Wave 1+2+3 (`patches/mesa/mesa-85fda-ir3-opt.patch`, upstreamed in [`UniXNU/NativeMetal#154`](https://github.com/UniXNU/NativeMetal/pull/154)) + async no-`fsync` & in-memory LRU shader/PSO caches |
| Wi-Fi & Bluetooth | Working | `QCA6390` Wi-Fi (`en0=1`) and Bluetooth HCI |
| Audio & Microphone | Working | Dual `TFA9874` (`0x34`/`0x35`) stereo speakers + `WCD9380` / Bolero `DMIC2/3` live mic (`state=0xc`) |
| Baseband & VoLTE | Working (WIP UI) | External `SDX55M` PCIe MHI, LTE data (`pdp_ip0`) + IMS (`pdp_ip1`), autonomous `QMI_IMSRTP (0x28)` + SM8250 hardware AMR-WB/AMR-NB RTP + RFC 4733 DTMF. Tested live on China Telecom `460/11` (MT AMR-WB `tx=763/rx=133(194fr)` + MO AMR-NB `tx=269/rx=169fr`, `err=0/0 drop=0`). |
| Known WIP | In Progress | In-call volume attenuation slider, speakerphone toggle UI (currently greyed out), earpiece vs bottom speaker routing, and final Track C debug cleanup + 500s soak. |

## Repository Layout

| Path | Contents |
| --- | --- |
| `board.toml` | Format 2 board specification (`SM8250`, `ios-16.7.16-20H392`) |
| `porting.toml` | Per-subsystem porting record and `r400` hardware evidence |
| `feeds.toml` | Pinned `ye3912/UniXNU-sm8250-common`, `libpthread`, and `UniXNU/QcomBaseband` |
| `unixnu.lock` | Locked upstream source commits |
| `configs/` | `instantnoodlep_defconfig`, `instantnoodlep_ios16_defconfig` |
| `dts/instantnoodlep.dts` | Board device tree (memory map, splash reservation, UFS) |
| `patches/xnu-8796-20H392/` | XNU 8796 (`20H392`) kernel patch series |
| `patches/unixnu/` | Clean patch over pinned `UniXNU/UniXNU` (`066c8d8315f8`) |
| `patches/xnu-prelink/` | Native page-size metadata alignment patch (`3128d17`) |
| `patches/mesa/` | Mesa `85fda3b36405` `ir3` Wave 1+2+3 patch (`mesa-85fda-ir3-opt.patch`) for `NativeMetal`, Mesa 27 backport (`08-ir3-a650-r502.patch`), and legacy `r285`–`r310` Turnip patches (`01`–`07`) |
| `patches/adreno-metal/` | Legacy `r238`–`r289` AdrenoMetal/Turnip iOS 16 patches (superseded by [`ye3912/NativeMetal-a650-ios16`](https://github.com/ye3912/NativeMetal-a650-ios16) in `r467+`/`r502+`) |
| `drivers/Sm8250Ufs/` | Open-source SM8250 UFS driver sources (no `.bin` blobs) |
| `drivers/QcomBasebandVolte/` | Freestanding SM8250 VoLTE RTP/RTCP/AMR/DTMF header + ASan/UBSan host unit tests |
| `hal/` | CoreAudio `ShengAudioPlugIn` + `ShengAudioAbi.h` / `ShengAudioService.cpp` |
| `package/` | Board services (`kits/instantnoodlep` in build tree) |
| `tools/entry-probe/` | Reproducible `r400` & `r502` kernel/image build chain (`in2020_final_r400.py`, `in2020_final_r502.py`, `build_r502_addon.py`, ALS/SLPI/QRTR & `IN2020*.cpp/.h/.inc` native sources) |
| `scripts/` | `bootstrap-deps.sh`, `test-volte-rtp.sh`, `package.sh`, `data-seed/`, and board build helpers |
| `proprietary-files.txt` | SHA-256 manifest of all required local proprietary inputs |

## Related Repositories (UniXNU Multi-Repo Layout)

- SoC common: [`ye3912/UniXNU-sm8250-common`](https://github.com/ye3912/UniXNU-sm8250-common)
- UEFI platform overlay: [`ye3912/uefi-instantnoodlep`](https://github.com/ye3912/uefi-instantnoodlep)
- Upstream `UniXNU`: [`UniXNU/UniXNU`](https://github.com/UniXNU/UniXNU) (`066c8d8315f8`)
- GPU (`NativeMetal`, zero-Vulkan A650): [`ye3912/NativeMetal-a650-ios16`](https://github.com/ye3912/NativeMetal-a650-ios16) (`a650-ios16`)
- Upstream `NativeMetal` PR (generic `ir3` + async disk cache): [`UniXNU/NativeMetal#154`](https://github.com/UniXNU/NativeMetal/pull/154)
- Upstream `QcomBaseband`: [`UniXNU/QcomBaseband`](https://github.com/UniXNU/QcomBaseband) (`22109ca67af7`)

## Build & Boot Guide / 编译与启动

### 1. Bootstrap pinned upstream repositories

```sh
git clone https://github.com/ye3912/UniXNU-instantnoodlep.git
cd UniXNU-instantnoodlep
./scripts/bootstrap-deps.sh ..
```

### 2. Run host unit tests (no device or IPSW required)

```sh
./scripts/test-volte-rtp.sh
./scripts/package.sh --dry-run
```

### 3. Stage your locally extracted proprietary inputs

Extract the inputs listed in [proprietary-files.txt](proprietary-files.txt) from your own OnePlus 8 Pro and legally obtained iOS 16.7.16 (`20H392`) IPSW into `.cache/`:

- `.cache/ipsw/20H392/087-86715-047.dmg` and `.trustcache`
- `.cache/firmware/data-seed/data-20H392.dbr` and `gpuaddon-ios16.bin` (rebuildable via `.github/workflows/data-seed/metal-data-seed-20h392-r310.yml`)
- `.cache/firmware/audio-hal/ShengAudio.driver/` (rebuildable from `hal/` on macOS SDK)
- `.cache/firmware/bt-userspace/` and `.cache/firmware/commcenter-compat/`
- UEFI inputs for `../uefi-instantnoodlep/scripts/setup-mu-silicium.sh`

Environment variables (`IN2020_QCOM_BASEBAND_DIR`, `UNIXNU_SCRIPTS_DIR`, `IN2020_AUDIO_HAL_DIR`, `IN2020_BT_USERSPACE_DIR`, `IN2020_CC_COMPAT_DIR`, `IN2020_DATA_SEED_DIR`, `IN2020_APP_CRYPTEX_DMG`, `IN2020_APP_TC_PATH`, `IN2020_BT_MAC`) override default paths cleanly.

### 4. Build, package, and flash (`boot_a`, 96 MiB max)

```sh
# Build kernel, package payload, wire EFI handoff, and verify invariants
./scripts/package.sh --stage all

# Flash strictly to boot_a (keep boot_b untouched!)
fastboot set_active a
fastboot flash boot_a /path/to/boot-instantnoodlep-ios16-p2-r400-sm8250-final.img
fastboot reboot
```

> **Note**: Booting `r400` writes persistently to Direct-UFS `/private/var`. Never boot older unrelated builds against the same persistent `/private/var`. Never write NV/EFS via DIAG.

## Credits

Built on top of the open-source [UniXNU](https://github.com/UniXNU) ecosystem, [Project-Silicium/Mu-Silicium](https://github.com/Project-Silicium/Mu-Silicium), [Mesa3D Turnip](https://gitlab.freedesktop.org/mesa/mesa), and `apple-oss-distributions`. All commits in this repository are authored by `ye3912`.

## License

BSD-2-Clause-Patent. See [LICENSE](LICENSE).
