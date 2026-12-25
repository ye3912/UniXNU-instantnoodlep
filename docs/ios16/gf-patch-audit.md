# OnePlus 8T (kebab) XNU 16 KiB patch series - classification for an IN2020 port

Read-only audit. No source tree, device repo or phone was modified. The only
files written are this one and `gf-patch-audit.json` next to it.

## 1. Provenance

| Item | Value |
|---|---|
| Patch directory | `C:/Users/29664/Documents/ChatGPT/ios/analysis/desktop-r39/reference/gf/patches/xnu-8796-kebab` |
| Patch files | 399 (`NNNN-*.patch`) |
| Apply order | numeric filename order of the `NNNN-` prefix (this is the order the series is applied) |
| Base XNU | tag `xnu-8796.141.3`, commit `1b191cb58250d0705d8a51287127505aa4bc0789` |
| Reference worktree | `/home/ye3912/unixnu-out-ios16/gf-kebab-20H392-reference` (all 399 applied as working-tree changes on `1b191cb`; 300 dirty paths) |
| GF device repo | `C:/Users/29664/Documents/ChatGPT/ios/analysis/desktop-r39/reference/gf` |
| GF commit | `d5c9c62db752f225a288b88959d3754edc94138a` ("fix: restore native edge gestures with real touch origin metadata") |
| GF worktree state | clean (`git status --porcelain` empty) |
| GF license | BSD-2-Clause-Patent (`LICENSE`) |

Two format facts that matter for any re-derivation:

* **314 of the 399 patches carry no `diff --git` header** and start directly at
  `--- a/X` / `+++ b/Y`. A parser keyed on `diff --git` sees nothing in them.
* **All 399 files are CRLF.** Line content must have its trailing `\r` stripped
  before any comparison with a worktree file.

## 2. Method

1. Each patch: byte length, SHA-256, section list, created/deleted paths,
   added-line count, count of added lines containing `kebab` (case-insensitive),
   whether it creates a kebab-named file.
2. Sections are delimited by the `--- a/` + `+++ b/` pair, falling back to
   nothing else, because of the mixed format above.
3. **Gating is measured, not guessed.** For every added kebab-bearing line in a
   shared (non-kebab-named) file, the line is located by exact content in the
   *final* patched file and the preprocessor/Makefile conditional stack is
   replayed up to that point in that file. A line counts as *gated* only when the
   innermost enclosing KEBAB test selects the KEBAB branch at that line. Line
   numbers from the hunk header are deliberately not used: the series' hunks are
   not cumulative on the base commit, so hunk line numbers drift.
4. Buckets, first match wins:
   1. **generic-build** - no touched path is kebab-named and no added line
      mentions KEBAB/kebab anywhere (code, comment or string).
   2. **board-specific** - no shared path is touched at all.
   3. **unconditional-shared** - a shared *code* file gains a kebab-bearing,
      non-comment, non-directive line outside any KEBAB conditional.
   4. **shared-conditional** - a shared file gains gated kebab content, or gains
      a KEBAB conditional directive itself (the change is board-gated even when
      the gated lines carry no kebab token, e.g. `#if defined(KEBAB)` wrapping a
      plain `#define`).
   5. **unconditional-shared** - a shared file gains a kebab comment *and* added
      code in the same section with no KEBAB conditional: a board edit whose only
      label is a comment.
   6. **board-specific** - everything else (kebab sources/headers plus build
      manifest registration).

Severity for bucket (d): `build-breaking` = needs a symbol/header only the kebab
tree provides, so another board cannot compile or link; `behaviour` = compiles
for another board but changes its build or runtime behaviour; `text-only` = the
kebab reference is only inside a string literal.

## 3. Bucket summary

| Bucket | Count | Total bytes | First | Last |
|---|---:|---:|---:|---:|
| generic-build | 33 | 112,127 | 0001 | 0384 |
| shared-conditional | 122 | 6,367,311 | 0000 | 0419 |
| board-specific | 224 | 4,916,999 | 0025 | 0420 |
| unconditional-shared | 20 | 377,916 | 0031 | 0366 |
| **Total** | **399** | **11,774,353** | 0000 | 0420 |

Sum check (second pass, read back from the JSON): 33 + 122 + 224 + 20 = **399**,
and the bucket byte totals sum to 11,774,353, equal to the per-patch byte sum.
Three SHA-256 values were re-computed with `sha256sum` and match the JSON
(0000 `a1c2ff98…b8049`, 0180 `27a84047…f8785`, 0420 `35ca1e00…e7984`).

Series totals: 405 distinct touched paths, 289 created paths, 0 touched paths
missing from the reference worktree.

### generic-build (33) - reuse as-is on another SM8250 board

`0001, 0002, 0003, 0006, 0007, 0008, 0009, 0011, 0012, 0013, 0014, 0015, 0016,
0017, 0018, 0019, 0021, 0022, 0024, 0026, 0029, 0030, 0036, 0043, 0051, 0141,
0155, 0156, 0160, 0162, 0231, 0336, 0384`

These are Darwin-22 / non-Apple-toolchain enablement: SDK-root decoupling, C++
flag dependencies, open-source asm/pmap selection, export-list filtering, kpc
stubs, Apple-internal header stubs, clang flag backports, and a few generic
runtime fixes. None of them names kebab in a path or in an added line.

Filename is not evidence: **9 patches whose filename says `kebab` are generic**
(`0051, 0141, 0155, 0156, 0160, 0162, 0231, 0336, 0384`) - e.g.
`0051-kebab-builtin-sha256` only adds a built-in SHA-256 path to
`corecrypto_sha2.c`. Conversely 20 patches with neutral names carry kebab code in
shared files (section 3d). Classification must stay on paths and lines.

Note on `0019`: it is generic by the stated rule (no kebab mention) but it adds
`NegroniPlatformExpert.cpp` behind `#if defined(ARM64_BOARD_CONFIG_NEGRONI)` and
matches `oneplus,negroni`. It is a reusable *pattern*, not a drop-in for a third
board; see the boot list below.

### shared-conditional (122)

Shared XNU files whose kebab content sits behind `#if defined(KEBAB)` or a
Makefile `ifneq (...,KEBAB)` test, plus patches that add such a conditional
around otherwise plain content. Representative patches: 0000 (machine config),
0032 (PSCI SMP), 0033 (SGI classify), 0042 (kprintf to framebuffer), 0082/0084/
0085 (HFS register, mountroot, unsealed root), 0099/0104 (KDP over USB), 0100/
0102 (codesign, dyld shared cache), 0129/0133/0139 (fwlog, root volume, keys),
0140 (copyout diagnostics, 57 gated lines), 0216 (SM8250 SMP/IRQ hardening),
0279, 0282, 0368, 0383, 0419.

The useful property: these are *generic files with board-gated content*. Another
board can keep the file changes and either set that board's own gate or delete
the gated block.

### board-specific (224)

Kebab-named sources, headers, configs and their build registration:
`bsd/dev/kebab_*.c`, `iokit/Kernel/arm/Kebab*.cpp`,
`pexpert/pexpert/arm64/KEBAB.h`, `config/MASTER.arm64.kebab`,
`bsd/kebab_hfs/`, `bsd/pthread/kebab_libpthread/`. These are the files an IN2020
port replaces wholesale.

Caveat worth knowing: 8 board-specific patches also contain shared-file hunks
with no kebab mention at all (`0093, 0173` twice, `0233, 0381, 0391, 0395, 0400`).
Their shared hunks are generic and should be split out, not discarded with the
kebab half.

### unconditional-shared (20) - the dangerous set

Shared code gains board content with no KEBAB guard. Listed explicitly, with
severity and the line that carries it.

| # | Patch | Severity | Evidence (path: line) |
|---:|---|---|---|
| 0031 | 0031-gic-vtimer-kebab.patch | behaviour | `pexpert/pexpert/arm/protos.h: SERIAL_KEBAB_FBCON=0x20` (plus 23 gated lines) |
| 0034 | 0034-early-framebuffer-console.patch | build-breaking | `osfmk/arm64/arm_vm_init.c: #include <arm64/kebab_early.h>`; 27 unguarded calls to `kebab_early_mark()` in `arm_init.c`, `arm_vm_init.c`, `debug.c`, `pe_serial.c`; manifest `osfmk/conf/files.arm64: osfmk/arm64/kebab_early.c standard` |
| 0037 | 0037-stage-markers.patch | behaviour | `osfmk/arm64/start.s` - removes the KEBAB stage-marker block from shared boot asm, comment-only label |
| 0038 | 0038-arm-init-probe.patch | build-breaking | `osfmk/arm/arm_init.c: kebab_early_mark(21, "PE_create_console done");` and 6 more call sites |
| 0041 | 0041-link-address-block-aligned.patch | behaviour | `makedefs/MakeInc.def` - changes `ARM64_PLKSEG_ADDR`/`ARM64_LINK_ADDR` for kebab's 32 MiB L2 blocks, no guard |
| 0050 | 0050-kebab-bearssl-sha1.patch | build-breaking | `libkern/crypto/corecrypto_sha1.c: #include "kebab_bearssl.h"`; 20 unguarded lines replace corecrypto SHA-1 with BearSSL |
| 0052 | 0052-kebab-bearssl-md5.patch | build-breaking | `libkern/crypto/corecrypto_md5.c: #include "kebab_bearssl.h"`; 20 unguarded lines |
| 0053 | 0053-kebab-bearssl-sha512.patch | build-breaking | `libkern/crypto/corecrypto_sha2.c: #include "kebab_bearssl.h"`; 15 unguarded lines |
| 0055 | 0055-kebab-bearssl-aes-cbc.patch | build-breaking | `libkern/crypto/corecrypto_aes.c: extern const struct ccmode_cbc kebab_aes_cbc_encrypt;`; 6 unguarded lines redirect CBC to `kebab_aes_cbc_*` |
| 0087 | 0087-kebab-exec-trace.patch | behaviour | `bsd/kern/mach_loader.c: #define KEBAB_TRACE() do { } while (0)` plus 19 unguarded `KEBAB_TRACE();` call sites |
| 0134 | 0134-kebab-panic-recovery.patch | behaviour | `osfmk/kern/debug.c` - kebab-labelled edit to the shared panic path, comment-only label |
| 0136 | 0136-kebab-exec-diag.patch | behaviour | `bsd/kern/kern_exec.c: #define KEBAB_UNIX_STACK_LOG(res) do { } while (0)`; 5 unguarded call sites in the non-kebab branch |
| 0145 | 0145-kebab-system-console.patch | behaviour | `bsd/dev/arm/cons.c: kebab_console_route(void)` - static helper defined unconditionally (body gated), 14 gated call sites |
| 0152 | 0152-kebab-cs-platform-flag.patch | behaviour | `bsd/kern/kern_exec.c` - unconditional `CS_SIGNED` propagation from `load_result.platform_binary`, kebab named only in comments |
| 0154 | 0154-kebab-cs-signed.patch | behaviour | `bsd/kern/kern_exec.c: imgp->ip_csflags |= CS_SIGNED;` outside any guard |
| 0158 | 0158-kebab-ufs-iomedia.patch | behaviour | `iokit/IOKit/storage/IOBlockStorageDevice.h` and `IOMedia.h` - whole-header replacement with the iOS 16.7.16 ABI layout, no KEBAB guard (the file's own comment says the prelinked IOStorageFamily drives the layout) |
| 0161 | 0161-kebab-prelink-index-bypass.patch | behaviour | `osfmk/kern/kalloc.c: if (PE_parse_boot_argn("kebab_prelink_index", ...))` - boot-arg branch in shared allocator |
| 0163 | 0163-kebab-prelink-mfree-round.patch | text-only | `osfmk/arm64/machine_routines.c: printf("KEBAB PRELINK: ...")` - diagnostic string only |
| 0365 | 0365-kebab-capture-complete-loader-memory-map.patch | build-breaking | `osfmk/arm/arm_init.c: #include <arm64/kebab_boot_memory.h>`; 26 unguarded lines add `kebab_boot_memory_*` |
| 0366 | 0366-kebab-admit-owned-discontiguous-memory-banks.patch | build-breaking | `osfmk/arm/arm_init.c: SECURITY_READ_ONLY_LATE(static kebab_memory_record) kebab_owned_memory[KBM_MAX_BANKS];`; 60 unguarded lines, also touches `arm_vm_init.c` |

Reading of this list:

* The truly blocking ones for another board are the build-breaking rows: the four
  BearSSL patches (shared corecrypto now includes `kebab_bearssl.h` and calls
  `kebab_br_*`), 0034/0038/0365/0366 (shared `arm_init.c` / `arm_vm_init.c`
  require `kebab_early.[ch]` and `kebab_boot_memory.h`), and 0041's link address.
  Any port that copies this tree must either keep those kebab files or unwind
  those hunks.
* `0087`, `0136`, `0145` are macro/`#else`-branch or static-helper residues: they
  compile for another board (the macro expands to `do { } while (0)`, the helper
  returns false), but they are still unguarded kebab tokens in shared files.
* `0037`, `0041`, `0134`, `0152`, `0158` are board edits whose only kebab label is
  a comment; a mechanical grep for `KEBAB` in code would miss them. They are
  listed here because they change shared behaviour without a gate.

### Anomalies: duplicate and gaps (verified, not assumed)

* **Duplicate**: `0173` appears twice -
  `0173-kebab-iokit-driver-lifecycle.patch` and
  `0173-z-kebab-prelink-storage-inputs.patch`. Both are present and distinct; the
  numeric order sorts the plain one first.
* **Gaps** (no file exists for these numbers):
  `0004, 0005, 0010, 0020, 0045, 0047, 0049, 0054, 0063, 0064, 0065, 0066, 0067,
  0068, 0069, 0075, 0076, 0077, 0078, 0079, 0095, 0124, 0172`.
  That is 23 missing numbers in the range 0000-0420: 421 numbers - 23 gaps = 398
  distinct numbers, +1 duplicate = 399 files.
* Correction to the list supplied with the task: **0034-0037 do exist** (early
  framebuffer console, fb address, fb address everywhere, stage markers), and
  **0010, 0020 and 0172 are also missing** but were not in that list.

## 4. Patches judged necessary for a minimal first boot of a *different* SM8250 board

36 patches, numeric order. "Replace for IN2020" states only what the patch text
shows (paths, guards, board strings, base addresses); it makes no claim about
hardware behaviour beyond that. This is a judgement set, not a build result.

| # | Patch | Bucket | Replace for IN2020 |
|---:|---|---|---|
| 0000 | kebab-machine-config | shared-conditional | New `config/MASTER.arm64.<board>`, new `MACHINE_FLAGS_ARM64_<BOARD>` in `makedefs/MakeInc.def`, and a new `pexpert/.../board_config.h` branch replacing `#elif defined (KEBAB)`. |
| 0001 | kernel-sdk-root | generic-build | Nothing - `KERNEL_SDKROOT` decoupling is board-neutral. |
| 0002 | local-availability | generic-build | Nothing. |
| 0003 | cxx-flag-dependencies | generic-build | Nothing (conf `Makefile.template` C++ flag deps). |
| 0006 | source-pthread-bootstrap | generic-build | Nothing. |
| 0007 | source-corecrypto14-bootstrap | generic-build | Nothing. |
| 0008 | architectural-timer-entry | generic-build | Nothing (`start.s` timer entry). |
| 0009 | non-apple-iommu-bootstrap | generic-build | Nothing. |
| 0011 | new-clang-auto-var-init | generic-build | Nothing. |
| 0013 | non-pac-build-fixes | generic-build | Nothing (`pmap.h` build fixes). |
| 0014 | open-source-asm-pmap | generic-build | Reuse the `nos_arm_asm` / `nos_arm_pmap` knobs, add them to the new board's master config. |
| 0015 | drop-apple-soc-exports | generic-build | Nothing. |
| 0016 | kmem-rng | generic-build | Nothing. |
| 0017 | kernel-hmac-prng | generic-build | Nothing. |
| 0023 | non-pac-arm64-arch | shared-conditional | Change `ifneq ($(CURRENT_MACHINE_CONFIG),KEBAB)` to the new board config name. |
| 0024 | kpc-stubs | generic-build | Nothing (kpc disabled for non-Apple PMU). |
| 0026 | stub-apple-internal-headers | generic-build | Nothing. |
| 0028 | kebab-board-header | board-specific | Replace `pexpert/pexpert/arm64/KEBAB.h` - GIC base, IRQ/PPI numbers, timer and serial device ids live here. |
| 0029 | pmap-phys-truncation | generic-build | Nothing. |
| 0031 | gic-vtimer-kebab | unconditional-shared | Replace the GIC and vtimer constants; also remove the unguarded `SERIAL_KEBAB_FBCON` from `pexpert/arm/protos.h` or rename it for the new board. |
| 0032 | psci-smp-kebab | shared-conditional | Copy `KebabCPU.cpp` as the new board CPU driver, replace `IONameMatch 'oneplus,kebab'` and the CPU/PSCI ids; the patch itself notes A76 and CPU_OFF are still separate work. |
| 0033 | sgi-classify-gic-diagnostic | shared-conditional | Nothing required (guarded diagnostics in `sleh.c` / `pe_fiq.c`); keep the gate. |
| 0034 | early-framebuffer-console | unconditional-shared | Replace `kebab_early.c/.h` and every unguarded `kebab_early_mark()` / fbcon device match in `arm_init.c`, `arm_vm_init.c`, `debug.c`, `pe_serial.c`, or swap this for a UART console path. |
| 0036 | fb-address-everywhere | generic-build | Nothing (address plumbing in `arm_vm_init.c` / `start.s`). |
| 0042 | kprintf-to-framebuffer | shared-conditional | Keep the gated `#if defined(KEBAB)` block, point it at the IN2020 console. |
| 0043 | bootstrap-breadcrumbs | generic-build | Nothing (optional instrumentation). |
| 0060 | kebab-platform-expert | shared-conditional | Replace `KebabPlatformExpert.cpp` and the `'oneplus,kebab'` / `IOClass = KebabPlatformExpert` entries; the generic 0019 PE is the template. |
| 0070 | kebab-ufs-driver | board-specific | Replace the SoC-specific half of `bsd/dev/kebab_ufs.c` (controller base, PHY, clocks, regulators). |
| 0071 | kebab-ufs-build | board-specific | Rename the `bsd/conf/files` entry to the new driver file. |
| 0072 | ufs-rootdev | shared-conditional | Keep the gated rootdev hook, point it at the new UFS device. |
| 0080 | hfs-sources | board-specific | Keep the Apple OSS HFS+ sources, rename/relocate `bsd/kebab_hfs` and its `kebab_hfs_iokit.c` glue. |
| 0081 | hfs-build | shared-conditional | Rename `KEBAB_HFS` option and `KEBAB_HFS_ROOT`/`OBJS` in `bsd/conf/Makefile.template` + `config/MASTER`. |
| 0082 | hfs-register | shared-conditional | Keep the gated registration in `bsd_init.c`. |
| 0083 | mockfs-macho | shared-conditional | Keep the `#if defined(KEBAB)` branches in `mockfs_vfsops.c` (exec from the mock root). |
| 0091 | usb-cdc-acm | board-specific | Replace `bsd/dev/kebab_usb.c` hardware layer (USB controller base, PHY, role switch). |
| 0092 | usb-console | shared-conditional | Keep the gated `bsd_init.c` hookup, point it at the new USB driver. |

Next tier (not needed to reach a console + root mount, but expected soon after):
`0018` trust-cache runtime, `0021` pid hibernate, `0073` builtin libpthread
(199 KB vendored drop), `0084` mountroot trace, `0085` unsealed root, `0093`
display/framebuffer, `0094` console mute, `0061`/`0062` init and max-CPU traces.
Touch (`0098`-`0121`, `0316`-`0320`, `0418`-`0420`), codesign/dyld-cache
(`0100`-`0104`, `0136`-`0162`), APFS/FileVault (`0213`-`0272`) and the UIKit/CA
servo (`0361`-`0420`) are all later-stage.

## 5. Porting consequence

The reusable surface for IN2020 is: all 33 generic-build patches, plus the shared
half of 122 shared-conditional patches (keep the file change, re-gate it), plus
the generic shared hunks hidden inside 8 board-specific patches. The replace
surface is the 224 board-specific patches and the kebab halves of the
shared-conditional ones. The 20 unconditional-shared patches are the ones that
must be read line by line, because nothing in the build flags them: 8 are
build-breaking for a tree without the kebab files, 11 change shared behaviour
quietly, and 1 is a diagnostic string.

## 6. Verification performed

* Bucket counts re-read from the JSON and summed: 33 + 122 + 224 + 20 = 399.
* Byte totals re-read from the JSON: 11,774,353, equal to the per-patch sum.
* Three SHA-256 values independently recomputed with `sha256sum` and matched.
* 0 touched paths are missing from the reference worktree; 289 created paths all
  resolve there.
* Gating was computed against the final patched file, not the hunk headers; 43
  added kebab lines could not be resolved by exact content (later patches rewrote
  them) and 0 were ambiguous - those 43 are counted separately in the JSON as
  `kebab_gate_absent` and were checked by hand only where they could change a
  bucket.
* No build, no boot, no device access was performed. Patch application order and
  the "all 399 applied" state of the reference worktree are taken as given.
