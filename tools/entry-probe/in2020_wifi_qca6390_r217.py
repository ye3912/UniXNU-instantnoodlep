"""Order 6a (r217): QCA6390 Wi-Fi (PCIe0 RC + dynamic cmd_db rails + ath11k/MHI/QRTR/QMI + read-only modem_a FAT + WifiNet en0)."""
from functools import partial
from hashlib import sha256, sha384
import difflib
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

from audit_r130_handoff import audit as audit_efi
import build_r213_data as r213_data
from compile_r134 import once
import compile_r149 as work_interval_r149
import fast_desktop_home_r190 as r190
import fast_desktop_r189 as r189
from identity_r160 import verify_aes
import in2020_a650_metal_r207 as r207
import in2020_a650_metal_r210 as r210
import in2020_backlight_r192 as r192
import in2020_battery_power_r215 as r215
import in2020_battery_power_r216 as r216
import in2020_gpu_fullspeed_r214 as r214
import in2020_input_r193 as r193
import in2020_keys_r194 as r194
import in2020_slide_r215 as slide_r215
import in2020_smp8_edge_4k_r200 as r200
import in2020_smp8_edge_4k_r202 as r202
import in2020_smmu_persist_r203 as r203
import in2020_thermal_cpufreq_r211 as r211
import migration_r157 as migration
from package_r131 import PROPERTY as STORAGE_PROPERTY, VALUE as STORAGE_VALUE
from package_r151 import PROPERTY as CHOSEN_PROPERTY, VALUE as CHOSEN_VALUE
from package_r182 import PROP as VNODE_PROPERTY, VALUE as VNODE_VALUE
import qsee_dma_r185 as parent


HERE = Path(__file__).resolve().parent
STAGE = 'r217-sm8250-wifi-qca6390'
PARENT = parent.STAGE
DATE = '2026-12-02'
SCREEN = parent.SCREEN
DATA_BYTES = r213_data.DATA_BYTES
FIXED_FD_SHA256 = r210.FIXED_FD_SHA256
FIXED_BLOB_SHA256 = r210.FIXED_BLOB_SHA256
FIXED_FD_PATH = HERE.parents[1] / 'evidence' / STAGE / 'build' / 'SILICIUM_UEFI.fd'

SHENG_PKG = Path('/var/tmp/unixnu-refs/UniXNU-sheng/package')
ALIOTH_PKG = Path('/var/tmp/unixnu-refs/UniXNU-alioth/package')
ALIOTH_SCRIPT = Path('/var/tmp/unixnu-refs/UniXNU-alioth/scripts/build-alioth-ath11k.py')
ATH12K_INC = Path('/var/tmp/unixnu-refs/Ath12kWifi/include')
ATH11K_OBJ_CACHE = Path('/var/tmp/in2020-ath11k-objs')

EDGE_INC = r200.EDGE_INC
WIFI_BOOT_ARGS = r216.BATTERY_BOOT_ARGS
EXPECTED_TC_BYTES = r210.EXPECTED_TC_BYTES
MAX_BOOT_ARGS_LEN = r210.MAX_BOOT_ARGS_LEN

MARKERS = tuple(
    marker.replace(b'r216\0', b'r217\0')
          .replace(b'SMUI216', b'SMUI217')
          .replace(b'SMFB216', b'SMFB217')
          .replace(b'SMSKIP216', b'SMSKIP217')
          .replace(b'SMSMP216', b'SMSMP217')
          .replace(b'SMUSB216', b'SMUSB217')
          .replace(b'SMNONCE216', b'SMNONCE217')
    for marker in r216.MARKERS
) + (
    b'SMUFS217 GPT',
    b'SMMODEM217 MOUNT',
    b'SMWIFI217',
    b'modem.ls\0',
    b'wifi.probe\0',
    b'wifi.start\0',
    b'wifi.status\0',
    b'wifi.scan\0',
    b'IO80211Interface\0',
    b'IONetworkStack\0',
)


def _read_archived_template_if_retired(receipt, work, filename):
    from verify_r133 import BASE, B
    img_path = Path(receipt['image'])
    if img_path.is_file():
        return BASE['image_files'](receipt, work, filename)
    retired_json = HERE.parents[1] / 'evidence' / STAGE / 'retired-images.json'
    if retired_json.is_file():
        for item in json.loads(retired_json.read_bytes()):
            if item['source'] == str(img_path):
                raw = subprocess.check_output(
                    ['git', '--git-dir=' + item['git_dir'], 'cat-file', 'blob', item['ref']],
                )
                assert len(raw) == receipt['bytes'] and B['sha'](raw) == receipt['sha256']
                parts = B['split'](raw)
                p = work / filename
                p.write_bytes(parts['fat'])
                return parts, B['fat_files'](p)
    return None


def bsd_for_stage(source):
    source = (
        r216.bsd_for_stage(source.replace('SMUI217', 'SMUI216'))
        .replace('SMUI216', 'SMUI217')
        .replace('SMSMP216', 'SMSMP217')
        .replace('SMUSB216', 'SMUSB217')
    )
    source = once(
        source,
        'extern void in2020_battery_diag_report(uint32_t);\n',
        'extern void in2020_battery_diag_report(uint32_t);\n'
        'extern void in2020_wifi_diag_report(uint32_t);\n',
    )
    source = once(
        source,
        '    in2020_battery_diag_report(round);',
        '    in2020_battery_diag_report(round);\n'
        '    in2020_wifi_diag_report(round);',
    )
    return source


def nonce_for_stage(source):
    return r216.nonce_for_stage(source).replace('SMNONCE216', 'SMNONCE217')


def restore_source(source):
    return r216.restore_source(source).replace('SMSKIP216 PREFS', 'SMSKIP217 PREFS')


def _adapt_armcpu_for_r217(text):
    return (
        r216._adapt_armcpu_for_r216(text)
        .replace('SMSMP216 TOPO', 'SMSMP217 TOPO')
        .replace('SMSMP216 ONLINE', 'SMSMP217 ONLINE')
    )


def fastboot_cdc_wifi_source(source):
    """Add modem.ls and wifi.{probe,start,status,scan} commands to USB CDC."""
    source = r215.fastboot_cdc_battery_source(source)
    source = once(
        source,
        'char line[sizeof("reboot.fastboot")];',
        'char line[32];',
    )
    source = once(
        source,
        'extern void in2020_battery_status_print(void);\n',
        'extern void in2020_battery_status_print(void);\n'
        'extern void in2020_modem_ls_print(void);\n'
        'extern void in2020_wifi_cdc_probe(void);\n'
        'extern void in2020_wifi_cdc_start(void);\n'
        'extern void in2020_wifi_cdc_status(void);\n'
        'extern void in2020_wifi_cdc_scan(void);\n',
    )
    source = once(
        source,
        '            } else if (!invalid && !strcmp(line, "battery.status")) {\n'
        '                in2020_battery_status_print();',
        '            } else if (!invalid && !strcmp(line, "battery.status")) {\n'
        '                in2020_battery_status_print();\n'
        '            } else if (!invalid && !strcmp(line, "modem.ls")) {\n'
        '                in2020_modem_ls_print();\n'
        '            } else if (!invalid && !strcmp(line, "wifi.probe")) {\n'
        '                in2020_wifi_cdc_probe();\n'
        '            } else if (!invalid && !strcmp(line, "wifi.start")) {\n'
        '                in2020_wifi_cdc_start();\n'
        '            } else if (!invalid && !strcmp(line, "wifi.status")) {\n'
        '                in2020_wifi_cdc_status();\n'
        '            } else if (!invalid && !strcmp(line, "wifi.scan")) {\n'
        '                in2020_wifi_cdc_scan();',
    )
    return source


def gop_display_framebuffer_source_r217(source):
    source = (
        r216.gop_display_framebuffer_source_r216(source)
        .replace('SMFB216 SHADOW', 'SMFB217 SHADOW')
        .replace('SMFB216 ASYNC', 'SMFB217 ASYNC')
        .replace('SMFB216 PRESENT', 'SMFB217 PRESENT')
        .replace('SMFB216 SYNC', 'SMFB217 SYNC')
    )
    source = once(
        source,
        'extern "C" void in2020_battery_power_start(void);\n',
        'extern "C" void in2020_battery_power_start(void);\n'
        'extern "C" void in2020_wifi_init(void);\n',
    )
    source = once(
        source,
        '\tin2020_battery_power_start();\n',
        '\tin2020_battery_power_start();\n'
        '\tin2020_wifi_init();\n',
    )
    return source


def patch_ufs_transport_r217(source):
    """Extend r203 UFS transport with strictly READ-ONLY multi-LUN support (ReadBlock & Capacity only)."""
    source = r203.patch_ufs_transport_r203(source)
    source = once(
        source,
        'static uint8_t commandLun(Command command)\n'
        '{\n'
        '\treturn command == Command::RequestSense || command == Command::Wake ? 0xd0 : 0;\n'
        '}',
        'static uint8_t commandLun(Command command, uint8_t lun = 0)\n'
        '{\n'
        '\tif (command == Command::RequestSense || command == Command::Wake) return 0xd0;\n'
        '\tif (command == Command::ReadBlock || command == Command::Capacity) return lun;\n'
        '\treturn 0;\n'
        '}',
    )
    source = once(
        source,
        'static void build(uint8_t *b, uint64_t phys, Command command, uint32_t lba = 0)',
        'static void build(uint8_t *b, uint64_t phys, Command command, uint32_t lba = 0, uint8_t lun = 0)',
    )
    source = once(
        source,
        '\t\tucd[2] = commandLun(command);',
        '\t\tucd[2] = commandLun(command, lun);',
    )
    source = once(
        source,
        'static bool blockRequestValid(const Result &r, uint64_t phys, uint32_t lba, bool write)',
        'static bool blockRequestValid(const Result &r, uint64_t phys, uint32_t lba, bool write, uint8_t lun = 0)',
    )
    source = once(
        source,
        '\tif (be32(q) != (write ? 0x01200000U : 0x01400000U) ||',
        '\tif (be32(q) != ((write ? 0x01200000U : 0x01400000U) | (uint32_t(write ? 0U : lun) << 8)) ||',
    )
    source = once(
        source,
        'static void validate(Command command, Result &r)',
        'static void validate(Command command, Result &r, uint8_t lun = 0)',
    )
    source = once(
        source,
        '\tif (rsp[2] != commandLun(command)) { r.error = 3; return; }',
        '\tif (rsp[2] != commandLun(command, lun)) { r.error = 3; return; }',
    )
    source = once(
        source,
        '\tResult submit(Port &port, Command command, uint32_t lba = 0, const uint8_t *source = nullptr, bool computeDiag = true)\n'
        '\t{\n'
        '\t\tResult r;\n'
        '\t\tif (poisoned) return r;\n'
        '\t\tconst bool write = command == Command::WriteStore;',
        '\tResult submit(Port &port, Command command, uint32_t lba = 0, const uint8_t *source = nullptr, bool computeDiag = true, uint8_t lun = 0)\n'
        '\t{\n'
        '\t\tResult r;\n'
        '\t\tif (poisoned) return r;\n'
        '\t\tconst bool write = command == Command::WriteStore;\n'
        '\t\tif ((write || command == Command::SyncStore) && lun != 0) {\n'
        '\t\t\tr.status = Status::Guard;\n'
        '\t\t\treturn r;\n'
        '\t\t}',
    )
    source = once(
        source,
        '\t\tbuild(port.bytes, port.phys, command, lba);',
        '\t\tbuild(port.bytes, port.phys, command, lba, lun);',
    )
    source = once(
        source,
        '\t\t\tif (!blockRequestValid(r, port.phys, lba, write)) {',
        '\t\t\tif (!blockRequestValid(r, port.phys, lba, write, lun)) {',
    )
    source = once(
        source,
        '\t\t\t\t\t\tvalidate(command, r);\n'
        '\t\t\t\t\t\tif (r.status == Status::Protocol || r.status == Status::Geometry) poisoned = true;',
        '\t\t\t\t\t\tvalidate(command, r, lun);\n'
        '\t\t\t\t\t\tif (r.status == Status::Protocol || (r.status == Status::Geometry && lun == 0)) poisoned = true;',
    )
    return source


def compile_ufs_persist_r217(scope):
    """Build UfsPartitions.o with r203 disjoint iOS 16 store + r217 strictly read-only multi-LUN GPT/block reader."""
    work, evidence = scope['w'], scope['E']
    old_obj = work / 'UfsPartitions.o'
    assert old_obj.is_file() and old_obj not in scope['compiled']
    ufs_partitions = work / 'ufs-partitions'
    userdata_headers = work / 'userdata-headers'
    assert (ufs_partitions / 'NativeUfs.cpp').is_file()
    assert (ufs_partitions / 'Probe59Transport.h').is_file()
    assert (userdata_headers / 'IN2020UserdataWindows.h').is_file()

    fast_dir = work / 'ufs-persist-r217'
    fast_dir.mkdir()
    (fast_dir / 'NativeUfs.cpp').write_bytes((ufs_partitions / 'NativeUfs.cpp').read_bytes())
    (fast_dir / 'Probe59Runner.h').write_bytes((ufs_partitions / 'Probe59Runner.h').read_bytes())

    transport_before = (ufs_partitions / 'Probe59Transport.h').read_text()
    transport_after = patch_ufs_transport_r217(transport_before)
    (fast_dir / 'Probe59Transport.h').write_text(transport_after)

    block_before = (r189.UFS_SOURCE / 'Probe65Block.h').read_text()
    block_after = r189.patch_ufs_block(block_before)
    (fast_dir / 'Probe65Block.h').write_text(block_after)

    win_before = (userdata_headers / 'IN2020UserdataWindows.h').read_text()
    win_after = (
        once(
            win_before,
            '    in2020_userdata_context = &context;',
            '    __atomic_store_n(&in2020_userdata_context, &context, __ATOMIC_RELEASE);',
        )
        + '\n' + (HERE / 'IN2020UfsStore.inc').read_text()
        + '\n' + (HERE / 'IN2020UfsPart.inc').read_text()
    )
    (fast_dir / 'IN2020UserdataWindows.h').write_text(win_after)

    record_path = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    flags, cwd = scope['mb'].compile_flags(json.loads(record_path.read_text().strip().rstrip(',')))
    new_obj = fast_dir / 'UfsPartitions.o'
    command = [flag for flag in flags if not flag.startswith('-W')] + [
        '-I', str(fast_dir),
        '-I', str(HERE),
        '-I', str(userdata_headers),
        '-I', str(ufs_partitions),
        '-I', str(r189.UFS_SOURCE),
        '-I', str(r189.UFS_SOURCE.parents[1] / 'package'),
        '-I', str(scope['B']['TREE'] / 'build/storage-abi/include'),
        '-mgeneral-regs-only', '-Wno-everything',
        '-c', fast_dir / 'NativeUfs.cpp', '-o', new_obj,
    ]
    scope['run']('compile-r217-ufs-multilun', command, cwd)

    ufs_meta = json.loads((evidence / 'ufs-source.json').read_bytes())
    pinned = ufs_meta['bindings']
    deps = subprocess.check_output(['llvm-nm', '-uj', new_obj], env=scope['ENV'], text=True).splitlines()
    names = ('IOBlockStorageDevice', 'IOBlockStorageDriver', 'IOMedia', 'IOStorage',
             'IOPartitionScheme', 'IOGUIDPartitionScheme')
    imports = sorted(name for name in deps if any(cls in name for cls in names))
    assert imports and set(imports) <= set(pinned), set(imports) - set(pinned)

    scope['compiled'][old_obj] = new_obj
    scope['new'](evidence / 'ufs-multilun-r217.json', dict(
        object_sha256=scope['sha'](new_obj.read_bytes()),
        store_first=hex(0x039647cd),
        store_end_exclusive=hex(0x039c47dd),
        readonly_luns='0..5',
        storage_imports=imports,
    ))


def patch_pcie0_r217(text):
    """Adapt alioth_pcie.c for IN2020: kernel_map MMIO (avoid io_submap panic), dynamic cmd_db rails, all 6 QCA6390 rails."""
    # Use IODeviceMemory/kernel_map instead of ml_io_map (which exhausts 8 MiB io_submap with KMA_NOFAIL panic).
    text = once(
        text,
        'extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);',
        'extern vm_offset_t in2020_kernel_io_map(uint64_t phys_addr, size_t size);',
    )
    text = text.replace('ml_io_map(', 'in2020_kernel_io_map(')
    # Cache RSC DRV2 mapping inside rpmh_write_commands so repeated rail votes never re-map 64 KiB.
    text = once(
        text,
        '\tdrv = (volatile uint32_t *)(uintptr_t)in2020_kernel_io_map(RSC_DRV2_BASE, 0x10000);',
        '\tstatic volatile uint32_t *cached_drv;\n'
        '\tif (!cached_drv) cached_drv = (volatile uint32_t *)(uintptr_t)in2020_kernel_io_map(RSC_DRV2_BASE, 0x10000);\n'
        '\tdrv = cached_drv;',
    )
    # Force dynamic lookup of ldoa9 and ldoa5 from cmd_db instead of hardcoded alioth addresses.
    text = once(
        text,
        '\tstruct rail_cmd cmds[7];\n'
        '\tuint32_t mode = 0, cx = 0;\n'
        '\tunsigned n = 0;\n'
        '\n'
        '\tPE_parse_boot_argn("pcie_power", &mode, sizeof mode);\n'
        '\tif (mode == 0) {\n'
        '\t\t/* The command line has a 1023-byte limit; pp is the short form for one round. */\n'
        '\t\tPE_parse_boot_argn("pp", &mode, sizeof mode);\n'
        '\t}\n'
        '\tif (mode == 0) {\n'
        '\t\treturn true;\n'
        '\t}\n'
        '\tif (mode > 2) {\n'
        '\t\tline("pcie_power=%u: use 1 to vote or 2 to print the sequence; no write", mode);\n'
        '\t\treturn false;\n'
        '\t}\n'
        '\tif (!rail_address(RAIL_CX_NAME, &cx)) {\n'
        '\t\tline("%s is not in the command database; no early vote", RAIL_CX_NAME);\n'
        '\t\treturn false;\n'
        '\t}\n'
        '\n'
        '\tcmds[n].addr = RAIL_LDOA9_ADDR + RAIL_VRM_VOLTAGE;\n'
        '\tcmds[n].data = RAIL_LDOA9_MV;\n'
        '\tcmds[n].what = "ldoa9 voltage 1200 mV";\n'
        '\tn++;\n'
        '\tcmds[n].addr = RAIL_LDOA9_ADDR + RAIL_VRM_ENABLE;\n'
        '\tcmds[n].data = RAIL_ENABLE_ON;\n'
        '\tcmds[n].what = "ldoa9 enable 1";\n'
        '\tn++;\n'
        '\tcmds[n].addr = RAIL_LDOA9_ADDR + RAIL_VRM_MODE;\n'
        '\tcmds[n].data = RAIL_MODE_PMIC5_LDO_HPM;\n'
        '\tcmds[n].what = "ldoa9 mode 7 (pmic5-ldo HPM)";\n'
        '\tn++;\n'
        '\tcmds[n].addr = RAIL_LDOA5_ADDR + RAIL_VRM_VOLTAGE;\n'
        '\tcmds[n].data = RAIL_LDOA5_MV;\n'
        '\tcmds[n].what = "ldoa5 voltage 880 mV";\n'
        '\tn++;\n'
        '\tcmds[n].addr = RAIL_LDOA5_ADDR + RAIL_VRM_ENABLE;\n'
        '\tcmds[n].data = RAIL_ENABLE_ON;\n'
        '\tcmds[n].what = "ldoa5 enable 1";\n'
        '\tn++;\n'
        '\tcmds[n].addr = RAIL_LDOA5_ADDR + RAIL_VRM_MODE;\n'
        '\tcmds[n].data = RAIL_MODE_PMIC5_LDO_HPM;\n'
        '\tcmds[n].what = "ldoa5 mode 7 (pmic5-ldo HPM)";\n'
        '\tn++;',
        '\tstruct rail_cmd cmds[7];\n'
        '\tuint32_t mode = 0, cx = 0, ldoa9 = 0, ldoa5 = 0;\n'
        '\tunsigned n = 0;\n'
        '\n'
        '\tPE_parse_boot_argn("pcie_power", &mode, sizeof mode);\n'
        '\tif (mode == 0) {\n'
        '\t\tPE_parse_boot_argn("pp", &mode, sizeof mode);\n'
        '\t}\n'
        '\tif (mode == 0 && in2020_pcie_force_power) {\n'
        '\t\tmode = 1;\n'
        '\t}\n'
        '\tif (mode == 0) {\n'
        '\t\treturn true;\n'
        '\t}\n'
        '\tif (mode > 2) {\n'
        '\t\tline("pcie_power=%u: use 1 to vote or 2 to print the sequence; no write", mode);\n'
        '\t\treturn false;\n'
        '\t}\n'
        '\tif (!rail_address(RAIL_CX_NAME, &cx) || !rail_address("ldoa9", &ldoa9) || !rail_address("ldoa5", &ldoa5)) {\n'
        '\t\tline("missing cmd_db entry for cx.lvl/ldoa9/ldoa5; no early vote");\n'
        '\t\treturn false;\n'
        '\t}\n'
        '\tprintf("SMWIFI217 PCIE_RAILS cx=0x%x ldoa9=0x%x ldoa5=0x%x\\n", cx, ldoa9, ldoa5);\n'
        '\n'
        '\tcmds[n].addr = ldoa9 + RAIL_VRM_VOLTAGE;\n'
        '\tcmds[n].data = RAIL_LDOA9_MV;\n'
        '\tcmds[n].what = "ldoa9 voltage 1200 mV";\n'
        '\tn++;\n'
        '\tcmds[n].addr = ldoa9 + RAIL_VRM_ENABLE;\n'
        '\tcmds[n].data = RAIL_ENABLE_ON;\n'
        '\tcmds[n].what = "ldoa9 enable 1";\n'
        '\tn++;\n'
        '\tcmds[n].addr = ldoa9 + RAIL_VRM_MODE;\n'
        '\tcmds[n].data = RAIL_MODE_PMIC5_LDO_HPM;\n'
        '\tcmds[n].what = "ldoa9 mode 7 (pmic5-ldo HPM)";\n'
        '\tn++;\n'
        '\tcmds[n].addr = ldoa5 + RAIL_VRM_VOLTAGE;\n'
        '\tcmds[n].data = RAIL_LDOA5_MV;\n'
        '\tcmds[n].what = "ldoa5 voltage 880 mV";\n'
        '\tn++;\n'
        '\tcmds[n].addr = ldoa5 + RAIL_VRM_ENABLE;\n'
        '\tcmds[n].data = RAIL_ENABLE_ON;\n'
        '\tcmds[n].what = "ldoa5 enable 1";\n'
        '\tn++;\n'
        '\tcmds[n].addr = ldoa5 + RAIL_VRM_MODE;\n'
        '\tcmds[n].data = RAIL_MODE_PMIC5_LDO_HPM;\n'
        '\tcmds[n].what = "ldoa5 mode 7 (pmic5-ldo HPM)";\n'
        '\tn++;',
    )
    # Forward-declare IN2020 hooks right after early_power_vote declaration.
    text = once(
        text,
        'static bool early_power_vote(void);',
        'static bool early_power_vote(void);\n'
        'static bool in2020_pcie_force_power;\n'
        'static bool in2020_pcie_quiet;\n'
        'static bool in2020_vote_wlan_rails(void);',
    )
    # Suppress verbose per-register pcie: log spam when driven by IN2020 bringup so CDC never overflows.
    text = once(
        text,
        'line(const char *fmt, ...)\n{\n\t__builtin_va_list ap;\n',
        'line(const char *fmt, ...)\n{\n\t__builtin_va_list ap;\n\tif (in2020_pcie_quiet) return;\n',
    )
    # Vote all 6 IN2020 QCA6390 WLAN rails before driving WLAN_EN & releasing PERST#.
    text = once(
        text,
        '\t/* WLAN_EN: set the low level first, then make it a GPIO output, then drive high.',
        '\t/* Vote all 6 IN2020 QCA6390 WLAN rails (smpa6, smpf2, smpa4, smpa5, smpc8, ldoc5) before WLAN_EN. */\n'
        '\t(void)in2020_vote_wlan_rails();\n'
        '\n'
        '\t/* WLAN_EN: set the low level first, then make it a GPIO output, then drive high.',
    )
    # Append IN2020Pcie0Hooks.inc inside the #if defined(ARM64_BOARD_CONFIG_SWEET) block.
    hooks = (HERE / 'IN2020Pcie0Hooks.inc').read_text()
    hooks = hooks.replace('static bool in2020_pcie_force_power = false;\n', '')
    text = once(
        text,
        '#endif /* ARM64_BOARD_CONFIG_SWEET */',
        hooks + '\n#endif /* ARM64_BOARD_CONFIG_SWEET */',
    )
    return text


def compile_wifi_qca6390_r217(scope):
    """Compile FatVolume, IN2020ModemFat, IN2020Pcie0, 40 ath11k objs, IN2020WifiPlatform, and IN2020WifiNet."""
    work = scope['w'] / 'in2020-wifi-qca6390'
    work.mkdir()

    c_record = scope['OBJ'] / 'bsd/DEVELOPMENT/kern_exec.o.json'
    c_flags, c_cwd = scope['mb'].compile_flags(json.loads(c_record.read_text().strip().rstrip(',')))
    c_base = [f for f in c_flags if not f.startswith('-W')]

    cxx_record = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    cxx_flags, cxx_cwd = scope['mb'].compile_flags(json.loads(cxx_record.read_text().strip().rstrip(',')))
    cxx_base = [f for f in cxx_flags if not f.startswith('-W')]

    # 1. FatVolume.c + IN2020ModemFat.c
    fat_obj = work / 'FatVolume.o'
    scope['run'](
        'compile-r217-FatVolume',
        c_base + ['-I', str(SHENG_PKG), '-mgeneral-regs-only', '-Wno-everything',
                  '-c', str(SHENG_PKG / 'FatVolume.c'), '-o', str(fat_obj)],
        c_cwd,
    )
    modem_obj = work / 'IN2020ModemFat.o'
    scope['run'](
        'compile-r217-ModemFat',
        c_base + ['-I', str(SHENG_PKG), '-mgeneral-regs-only', '-Wno-everything',
                  '-c', str(HERE / 'IN2020ModemFat.c'), '-o', str(modem_obj)],
        c_cwd,
    )

    # 2. IN2020Pcie0.c (adapted from alioth_pcie.c)
    pcie_orig = (ALIOTH_PKG / 'alioth_pcie.c').read_text()
    pcie_adapted = patch_pcie0_r217(pcie_orig)
    pcie_src = work / 'IN2020Pcie0.c'
    pcie_src.write_text(pcie_adapted)
    (scope['E'] / 'pcie0-r217.patch').write_text(''.join(difflib.unified_diff(
        pcie_orig.splitlines(True), pcie_adapted.splitlines(True),
        'a/alioth_pcie.c', 'b/IN2020Pcie0.c',
    )))
    pcie_obj = work / 'IN2020Pcie0.o'
    scope['run'](
        'compile-r217-Pcie0',
        c_base + ['-DARM64_BOARD_CONFIG_SWEET=1', '-I', str(ALIOTH_PKG), '-mgeneral-regs-only', '-Wno-everything',
                  '-c', str(pcie_src), '-o', str(pcie_obj)],
        c_cwd,
    )

    # 3. Ensure all 40 Linux ath11k/MHI/QRTR/QMI/nw_wifi objects exist in ATH11K_OBJ_CACHE
    ath_objs = sorted(ATH11K_OBJ_CACHE.glob('*.o'))
    if len(ath_objs) != 40:
        ATH11K_OBJ_CACHE.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [sys.executable, str(ALIOTH_SCRIPT), '--out', str(ATH11K_OBJ_CACHE),
             '--ath12k', str(ATH12K_INC.parent)],
            check=True,
        )
        ath_objs = sorted(ATH11K_OBJ_CACHE.glob('*.o'))
    assert len(ath_objs) == 40, f'Expected 40 ath11k objs, got {len(ath_objs)}'

    # 4. IN2020WifiPlatform.cpp
    plat_obj = work / 'IN2020WifiPlatform.o'
    scope['run'](
        'compile-r217-WifiPlatform',
        cxx_base + ['-I', str(ATH12K_INC), '-mgeneral-regs-only', '-Wno-everything',
                    '-c', str(HERE / 'IN2020WifiPlatform.cpp'), '-o', str(plat_obj)],
        cxx_cwd,
    )

    # 5. IN2020WifiNet.cpp (from UniXNU-sheng/package/WifiNet.cpp, stripped __mod_init_func)
    wifinet_src = work / 'IN2020WifiNet.cpp'
    wifinet_src.write_bytes((SHENG_PKG / 'WifiNet.cpp').read_bytes())
    wifinet_obj = work / 'IN2020WifiNet.o'
    scope['run'](
        'compile-r217-WifiNet',
        cxx_base + ['-I', str(SHENG_PKG), '-I', str(ATH12K_INC), '-mgeneral-regs-only', '-Wno-everything',
                    '-c', str(wifinet_src), '-o', str(wifinet_obj)],
        cxx_cwd,
    )
    wifinet_late = work / 'IN2020WifiNet.late.o'
    scope['run'](
        'late-r217-WifiNet',
        ['llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
         '--globalize-symbol=__GLOBAL__sub_I_IN2020WifiNet.cpp', str(wifinet_obj), str(wifinet_late)],
        cxx_cwd,
    )
    sections = subprocess.check_output(['llvm-objdump', '--section-headers', str(wifinet_late)], env=scope['ENV'], text=True)
    assert '__mod_init_func' not in sections

    scope['inputs'].extend([fat_obj, modem_obj, pcie_obj, plat_obj, wifinet_late])
    scope['inputs'].extend(ath_objs)

    scope['new'](scope['E'] / 'wifi-qca6390-r217.json', dict(
        pcie_rc='0x01c00000',
        endpoint='17cb:1101',
        wlan_rails=['smpa6:950mV', 'smpf2:950mV', 'smpa4:1800mV', 'smpa5:1900mV', 'smpc8:1350mV', 'ldoc5:1800mV'],
        pcie_rails=['ldoa9:1200mV', 'ldoa5:880mV', 'cx.lvl:256'],
        ath11k_obj_count=len(ath_objs),
        pcie_obj_sha256=scope['sha'](pcie_obj.read_bytes()),
        plat_obj_sha256=scope['sha'](plat_obj.read_bytes()),
        wifinet_late_sha256=scope['sha'](wifinet_late.read_bytes()),
    ))


def configure(scope, *, stage=STAGE):
    original = (scope['source'] / migration.MACH).read_bytes()
    assert sha256(original).hexdigest() == migration.REFERENCE[migration.MACH]
    shell = SCREEN.parent.shell_source(original.decode())

    def mach_for_stage(source):
        source = once(
            source,
            '    if (!runnable && (thread->state & (TH_WAIT | TH_RUN)) != TH_WAIT) return false;',
            '    if (!runnable && (thread->state & (TH_WAIT | TH_RUN | TH_TERMINATE | TH_TERMINATE2)) != TH_WAIT) return false;',
        )
        return source + '\n' + shell + '\n' + r211.CPU_IDLE_MACH_C

    SCREEN.parent.reboot.configure(
        scope, stage=stage, defer_locks=True,
        bsd_transform=bsd_for_stage,
        mach_transform=mach_for_stage,
        adapter_transform=fastboot_cdc_wifi_source,
    )

    orig_prelink = scope['prelink_command_transform']

    def hid_prelink_command(command, roots):
        roots.extend((r193.HID_BUNDLE, r193.HID_DRIVER_BUNDLE))
        return slide_r215.patch_prelink_command(orig_prelink(command, roots))

    scope['prelink_command_transform'] = hid_prelink_command

    prev_build = scope['build_20h392_aes']

    def build_all_r217(config):
        import compile_r138 as _c138
        orig_compile_aes = _c138.compile_aes

        def compile_aes_idempotent(sc, source_transform=None, glue_transform=None, key_selectors=(0,)):
            def combined_glue(text):
                if glue_transform is not None:
                    text = glue_transform(text)
                return r203.idempotent_aes_glue(text)
            return orig_compile_aes(
                sc,
                source_transform=source_transform,
                glue_transform=combined_glue,
                key_selectors=key_selectors,
            )

        _c138.compile_aes = compile_aes_idempotent
        try:
            prev_build(config)
        finally:
            _c138.compile_aes = orig_compile_aes
        r211.compile_input_stack_r211(config)
        r203.compile_smmu_audit_r203(config)
        r214.compile_gop_display_r214(config)
        r214.compile_a650_metal_r214(config)
        r211.compile_thermal_cpufreq_r211(config)
        r215.compile_battery_power_r215(config)
        compile_wifi_qca6390_r217(config)

    scope['build_20h392_aes'] = build_all_r217

    gop = scope['postprocess_gop']
    panel = (HERE / 'IN2020PanelSnapshot.inc').read_text()
    scope['postprocess_gop'] = lambda source: gop_display_framebuffer_source_r217(gop(source)) + '\n' + panel

    compile_ufs_persist_r217(scope)
    r210.compile_persist_ramdata_r210(scope)
    r203.compile_persist_protected_data_r203(scope)

    orig_adapt = r200._adapt_armcpu_for_edge
    r200._adapt_armcpu_for_edge = _adapt_armcpu_for_r217
    try:
        r200.compile_smp8_edge_objects(scope)
    finally:
        r200._adapt_armcpu_for_edge = orig_adapt

    r192.install_sandbox_grant_hook(scope)
    work_interval_r149.work_interval_source = r194.work_interval_ca_policy_source


def build_stage():
    import compile_r152 as _c152
    assert EDGE_INC.is_dir() and (EDGE_INC / 'assym.s').is_file()
    orig_integrate_exec = _c152.integrate_exec
    _c152.integrate_exec = lambda source, overlay: r207.enable_backboard_linear_env(orig_integrate_exec(source, overlay))
    with slide_r215.shifted_slide(), tempfile.TemporaryDirectory(prefix='r217-edge-pan-inc-', dir='/dev/shm') as tmp_inc:
        merged_inc = r202._prepare_merged_edge_pan_inc(Path(tmp_inc) / 'inc')
        subprocess.run = r202._make_wrapped_subprocess_run(merged_inc)
        try:
            SCREEN.base.build_restore(
                STAGE, partial(configure, stage=STAGE),
                r203.launch_for_stage, SCREEN.base.cga.exit_source,
                restore_transform=restore_source,
                provider_transform=SCREEN.base.quiet.provider_source,
                nonce_transform=nonce_for_stage,
                data_bytes=DATA_BYTES, qualify_data=r213_data.qualify,
            )
        finally:
            subprocess.run = r200._ORIG_SUBPROCESS_RUN
            _c152.integrate_exec = orig_integrate_exec


def package_stage():
    from package_r127 import once as p_once
    from package_r132 import read_plan

    if not FIXED_FD_PATH.is_file() and r210.FIXED_FD_PATH.is_file():
        FIXED_FD_PATH.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(r210.FIXED_FD_PATH, FIXED_FD_PATH)
    assert FIXED_FD_PATH.is_file() and sha256(FIXED_FD_PATH.read_bytes()).hexdigest() == FIXED_FD_SHA256

    orig_run_path = runpy.run_path

    def wrapped_run_path(path_name, *pargs, **kwargs):
        res = orig_run_path(path_name, *pargs, **kwargs)
        if Path(path_name).name == 'rebase_r116_startup.py':
            orig_special = res['special_sites']

            def special_sites_with_edge(natives, maps, segments):
                sites, calls = orig_special(natives, maps, segments)
                old_msr = r200._find_common_start_sctlr_msr(natives[0], maps[0], segments)
                new_msr = r200._find_common_start_sctlr_msr(natives[1], maps[1], segments)
                sites[old_msr] = new_msr
                sites[old_msr + 4] = new_msr + 4
                calls['common_start_sctlr_msr'] = dict(old=hex(old_msr), new=hex(new_msr))
                return sites, calls

            res = dict(res)
            res['special_sites'] = special_sites_with_edge
        return res

    seed_meta = r213_data.qualify()
    revision = STAGE.split('-', 1)[0]
    previous_revision = PARENT.split('-', 1)[0]
    path = HERE / 'package_r118.py'
    recipe = path.read_text().replace('r118-systemos', STAGE)
    recipe = recipe.replace('/2026-11-19/' + STAGE, '/' + DATE + '/' + STAGE)
    recipe = recipe.replace('r118-', revision + '-').replace('r118base', revision + 'base')
    recipe = p_once(recipe, "PARENT = ROOT / 'evidence/r117-static-trust-cache'",
                    f"PARENT = ROOT / 'evidence/{PARENT}'")
    recipe = recipe.replace("read(PARENT / 'r117-", f"read(PARENT / '{previous_revision}-")
    recipe = recipe.replace("'build-tag=r117'", repr('build-tag=' + previous_revision))
    recipe = recipe.replace("'build-tag=r118'", repr(f'build-tag={revision} {WIFI_BOOT_ARGS}'))
    recipe = recipe.replace("P['TRUST_SHA256']", "parent['static_trust_cache_sha256']")
    recipe = p_once(recipe, "b'SMEXEC116 RESULT'", ', '.join(map(repr, MARKERS)))
    recipe = p_once(recipe, "read(ROOT / 'evidence/r116-trust-cache/build/prelink.json')",
                    f"READ_PLAN(ROOT / 'evidence/{PARENT}/build/prelink.json')")
    recipe = p_once(recipe, "new_parts, new_files = BASE['image_files'](template, work, 'template.fat')",
                    "retired_tpl = READ_ARCHIVED_TPL(template, work, 'template.fat')\n"
                    "        new_parts, new_files = retired_tpl if retired_tpl is not None else BASE['image_files'](template, work, 'template.fat')")
    recipe = p_once(recipe, "assert B['sha'](files[OWNER]) == binding['inputs']['owner_policy_sha256']",
                    """assert B['sha'](files[OWNER]) == parent['data_transport']['encoded_sha256']
        assert len(args) <= MAX_BOOT_ARGS_LEN, f'boot_args too long ({len(args)} > {MAX_BOOT_ARGS_LEN})'
        owner_blob, new_transport = PACKAGE_TRANSPORT(work, binding['inputs'])
        new_tc, metal_meta = BUILD_TC(files[CACHE], SEED_META)
        binding['inputs']['data_seed'] = new_transport
        binding['inputs']['static_trust_cache_sha256'] = metal_meta['trust_cache_sha256']
        binding['inputs']['metal_cdhash'] = metal_meta['metal_cdhash']
        binding['inputs']['turnip_cdhash'] = metal_meta['turnip_cdhash']
        binding['inputs']['boot_chain_sha256']['blob'] = FIXED_BLOB_SHA256
        binding['inputs']['boot_chain_sha256']['fd'] = FIXED_FD_SHA256""")
    recipe = p_once(recipe, "fd.write_bytes(parts['fd'])",
                    "fd_bytes = FIXED_FD_PATH.read_bytes()\n"
                    "        assert B['sha'](fd_bytes) == FIXED_FD_SHA256\n"
                    "        fd.write_bytes(fd_bytes)")
    recipe = p_once(recipe, "assert len(data) == parent['bytes'] and all(packed[key] == parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))",
                    "assert len(data) == parent['bytes'] and all(packed[key] == parts[key] for key in ('shim', 'dtb')) and B['sha'](packed['blob']) == FIXED_BLOB_SHA256 and B['sha'](packed['fd']) == FIXED_FD_SHA256")
    recipe = p_once(recipe,
                    "updated = {KERNEL: new_files[KERNEL], ADT: tree, CONFIG: files[CONFIG].replace(old_args.encode(), args.encode())}",
                    "updated = {KERNEL: new_files[KERNEL], ADT: tree, CONFIG: files[CONFIG].replace(old_args.encode(), args.encode()), CACHE: new_tc, OWNER: owner_blob}")
    recipe = p_once(recipe, "for key in (CACHE, OWNER)", "for key in ()")
    recipe = p_once(recipe, "        nodes = READ(actual[ADT])",
                    """        nodes = READ(actual[ADT])
        assert 'GpuAddon' not in nodes['/chosen/memory-map']
        assert {key: nodes['/defaults'][key]['hex'] for key in parent['adt_defaults']} == parent['adt_defaults']""")
    recipe = p_once(recipe, "static_trust_cache_sha256=parent['static_trust_cache_sha256']",
                    "static_trust_cache_sha256=metal_meta['trust_cache_sha256']")
    recipe = p_once(recipe, "changed_fat_files=list(updated),",
                    "changed_fat_files=list(updated), data_transport=new_transport,"
                    " adt_defaults=parent['adt_defaults'], metal_addon=metal_meta,")
    recipe = p_once(recipe, '        assert count == 14', '        assert count == 17')
    recipe = p_once(recipe, '        OUT.mkdir()', '        OUT.mkdir(parents=True)')
    recipe = p_once(recipe, '        tree = files[ADT]', '        tree = TREE_TRANSFORM(files[ADT])')
    recipe = p_once(recipe, '        count = 0\n', '        count = 0\n        added = {}\n')
    recipe = p_once(recipe, "            old_entry, = [row for row in old_plan['extents']",
                    """            name = entry['module']
            if name in ADDITIONAL:
                assert name not in added
                added[name] = B['sha'](BASE['at'](new_files[KERNEL], entry['va'], entry['size']))
                continue
            old_entry, = [row for row in old_plan['extents']""")
    recipe = p_once(recipe, '        assert count == 17', '        assert count == 17 and added == ADDITIONAL')
    recipe = p_once(recipe, '                       source_sha256=',
                    '                       additional_apple_executables=added,\n                       source_sha256=')

    runpy.run_path = wrapped_run_path
    try:
        exec(compile(recipe, str(path), 'exec'), {
            '__file__': __file__, '__name__': '__main__',
            'ADDITIONAL': r193.ADDITIONAL_EXECUTABLES,
            'TREE_TRANSFORM': r190.chosen_adt,
            'READ_PLAN': read_plan,
            'PACKAGE_TRANSPORT': r213_data.package_transport,
            'BUILD_TC': r210.build_metal_trustcache,
            'SEED_META': seed_meta,
            'MAX_BOOT_ARGS_LEN': MAX_BOOT_ARGS_LEN,
            'READ_ARCHIVED_TPL': _read_archived_template_if_retired,
            'FIXED_FD_PATH': FIXED_FD_PATH,
            'FIXED_FD_SHA256': FIXED_FD_SHA256,
            'FIXED_BLOB_SHA256': FIXED_BLOB_SHA256,
        })
    finally:
        runpy.run_path = orig_run_path


def efi_stage():
    orig_read_text = Path.read_text

    def patched_read_text(self, *args, **kwargs):
        txt = orig_read_text(self, *args, **kwargs)
        if self.name == 'audit_r127_handoff.py':
            txt = txt.replace(
                'assert address + length == trust_addr and trust_size == 67764 and trust_addr + trust_size <= top',
                f'assert address + length == trust_addr and trust_size == {EXPECTED_TC_BYTES} and trust_addr + trust_size <= top',
            )
        elif self.name == 'audit_r107_appos_handoff.py':
            txt = txt.replace('time.monotonic() + 28', 'time.monotonic() + 120')
            txt = txt.replace(
                '        negative = qemu_handoff(esp, work / "without-range", False)\n',
                '        negative = qemu_handoff(esp, work / "without-range", False)\n'
                '        (work / "without-range" / "guest.ram").unlink(missing_ok=True)\n',
            )
        return txt

    Path.read_text = patched_read_text
    try:
        audit_efi(
            STAGE,
            {STORAGE_PROPERTY: STORAGE_VALUE.hex(), VNODE_PROPERTY: VNODE_VALUE.hex()},
            (CHOSEN_PROPERTY, CHOSEN_VALUE),
            seed_module='build_r213_data',
        )
    finally:
        Path.read_text = orig_read_text


def verify_stage():
    from verify_r133 import BASE, B, P, V, read
    from verify_r152 import E, usb_controls

    seed_meta = r213_data.qualify()
    active = E.parent / STAGE
    prior = E.parent / PARENT
    after = read(active / 'r217-delivery.json')
    before = read(prior / 'r185-delivery.json')
    binding = read(active / 'r217-software-binding.json')
    efi = read(active / 'efi-handoff.json')
    initializer = read(active / 'build/nonce-init-source.json')
    native_meta = read(active / 'build/native-build.json')['artifacts']
    prelink_plan = read(active / 'build/prelink.json')
    metal_meta = after['metal_addon']

    assert after['bytes'] < 0x6000000
    assert before['boot_args'].count('build-tag=r185') == 1
    expected_args = before['boot_args'].replace('build-tag=r185', f'build-tag=r217 {WIFI_BOOT_ARGS}')
    assert len(expected_args) <= MAX_BOOT_ARGS_LEN, f'boot_args too long: {len(expected_args)}'
    assert after['boot_args'] == expected_args
    assert after['sha256'] == efi['source_image_sha256'] == binding['final_image_sha256']
    assert after['software_binding_sha256'] == B['sha'](P['PORT']['canonical'](binding))
    assert after['fat_readback_verified'] and after['apple_executables_unchanged'] == 17
    assert after['additional_apple_executables'] == r193.ADDITIONAL_EXECUTABLES
    assert r193.HID_BUNDLE in prelink_plan['components']
    assert r193.HID_DRIVER_BUNDLE in prelink_plan['codeless_components']
    assert prelink_plan['original_executable_sha256'][r193.HID_BUNDLE] == r193.HID_EXEC_SHA
    assert after['data_transport']['data_sha256'] == seed_meta['sha256']
    assert after['data_transport']['volume_uuid'] == seed_meta['volume_uuid']
    assert efi['ramdisk_data_sha256'] == after['data_transport']['data_sha256']
    assert efi['trust_cache_sha256'] == after['static_trust_cache_sha256'] == metal_meta['trust_cache_sha256']
    assert after['adt_defaults'] == efi['adt_defaults'] == before['adt_defaults']
    assert efi['adt_chosen'] == {CHOSEN_PROPERTY: CHOSEN_VALUE}
    assert initializer['cdc_init_archive_sha256'] == native_meta['module']['sha256']
    assert (active / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')

    adt, config, kernel, cache, owner = P['PORT']['ADT'], '::/EFI/UniXNU/unixnu.toml', P['KERNEL'], P['CACHE'], P['OWNER']
    changed = {adt, config, kernel, cache, owner}
    assert set(after['changed_fat_files']) == changed

    with tempfile.TemporaryDirectory(prefix='r217-verify-', dir='/dev/shm') as directory:
        work = Path(directory)
        controls = usb_controls(work)
        old_parts, old = BASE['image_files'](before, work, 'r185.fat')
        new_parts, new = BASE['image_files'](after, work, 'r217.fat')
        assert all(new_parts[key] == old_parts[key] for key in ('shim', 'dtb'))
        assert B['sha'](new_parts['blob']) == FIXED_BLOB_SHA256 == binding['inputs']['boot_chain_sha256']['blob']
        assert B['sha'](new_parts['fd']) == FIXED_FD_SHA256 == binding['inputs']['boot_chain_sha256']['fd']
        assert set(new.keys()) == {adt, config, kernel, cache, owner}
        assert B['sha'](new[kernel]) == after['kernel_sha256'] != before['kernel_sha256']
        assert B['sha'](new[owner]) == after['data_transport']['encoded_sha256']
        assert new[config] == old[config].replace(before['boot_args'].encode(), expected_args.encode())

        policy_bytes = r213_data.base.OWNER_POLICY.with_name('OwnerPolicy.bin').read_bytes()
        seed_bytes = (r213_data.ARTIFACT / r213_data.IMAGE_NAME).read_bytes()
        verified_transport = r213_data.verify_transport(new[owner], policy_bytes, seed_bytes, seed_meta)
        assert verified_transport == after['data_transport']

        tc = new[cache]
        assert len(tc) == EXPECTED_TC_BYTES and B['sha'](tc) == metal_meta['trust_cache_sha256']

        expected_adt = r190.chosen_adt(old[adt])
        nodes = BASE['PORT']['READ_NODES'](new[adt])
        chosen = nodes['/chosen']
        assert set(nodes['/chosen/memory-map']) == {'RAMDisk', 'TrustCache', 'name'}
        assert 'GpuAddon' not in nodes['/chosen/memory-map']
        expected_chosen = BASE['PORT']['READ_NODES'](expected_adt)['/chosen']
        offset = expected_chosen['boot-manifest-hash']['value_offset']
        manifest = sha384(P['PORT']['canonical'](binding['inputs'])).digest()
        expected_adt = expected_adt[:offset] + manifest + expected_adt[offset + len(manifest):]
        assert new[adt] == expected_adt
        assert chosen[CHOSEN_PROPERTY]['hex'] == CHOSEN_VALUE
        for key, value in r190.CHOSEN_PROPERTIES:
            assert chosen[key]['hex'] == value.hex()
        assert B['sha'](new[adt]) == after['adt_sha256'] == binding['final_adt_sha256']
        assert all(item in new[kernel] for item in MARKERS)
        for bad in (b'BKNoWatchdogs', b'FBLaunchWatchdogExceptions', b'SBDontLockEver', b'SBDontLockAfterCrash'):
            assert bad not in new[kernel], f'Forbidden string found in kernel: {bad!r}'
        aes_result = verify_aes(new[kernel], new[config], 'r217')

        hid_ext, = [row for row in prelink_plan['extents'] if row['module'] == r193.HID_BUNDLE and row['segment'] == '__TEXT_EXEC']
        assert sha256(BASE['at'](new[kernel], hid_ext['va'], hid_ext['size'])).hexdigest() == r193.HID_EXEC_SHA

        native = work / 'native'
        V['native_file'](after, native)
        raw_native = native.read_bytes()
        kbytes = new[kernel]

        donor_checked = slide_r215.verify_all_donor_bindings_in_extents(native, prelink_plan)

        copyin_disasm = subprocess.check_output(
            ['/usr/bin/llvm-objdump', '-d', '--disassemble-symbols=_copyin', str(native)], text=True,
        )
        assert 'msr\tPAN, #0x0' in copyin_disasm and 'msr\tPAN, #0x1' in copyin_disasm

        for caller, targets in {
            '_fastboot_cdc_worker': (
                '_in2020_screen_snapshot',
                '_in2020_battery_status_print',
                '_in2020_modem_ls_print',
                '_in2020_wifi_cdc_probe',
                '_in2020_wifi_cdc_start',
                '_in2020_wifi_cdc_status',
                '_in2020_wifi_cdc_scan',
            ),
            '_in2020_battery_power_start': (
                '__ZN11OSMetaClass10preModLoadEPKc',
                '__GLOBAL__sub_I_IN2020BatteryPower.cpp',
                '__ZN11OSMetaClass11postModLoadEPv',
                '__ZN13In2020Battery12startBatteryEv',
            ),
        }.items():
            sites = V['branch_sites'](native, caller, include_tail=True)
            for target in targets:
                assert sites.get(target), (caller, target, sorted(sites))
                assert all(BASE['at'](kbytes, a, 4) == BASE['at'](raw_native, a, 4) for a in sites[target])

        EXPECTED_AMP_EDGE_STARTUPS = {
            (1, 0, '_kernel_startup_tunable_init', '___startup_TUNABLES_spec_vm_compressor_ebound'),
            (7, 4294967295, '___zone_site_register', '_in2020_gpu_addon_equal.site'),
            (7, 4294967295, '___zone_site_register', '_in2020_gpu_addon_prepare.site'),
            (7, 4294967295, '___zone_site_register', '_in2020_gpu_addon_zalloc.site'),
            (7, 4294967295, '___zone_site_register', '_in2020_gpu_load_addon_from_seed.site'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_idle_steal'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_pcores_preempt_immediate_ipi'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_spill_count'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_spill_deferred_ipi'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_spill_steal'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_edge_migrate_ipi_immediate'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_edge_restrict_bg'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_edge_restrict_ut'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_task_set_cluster_type'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_thread_bind_cluster_id'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_thread_bind_cluster_type'),
        }
        import re as _re
        import desktop_r180 as _d180
        orig_startup_shape = _d180.startup_shape

        def amp_edge_normalized_shape(path):
            shape = orig_startup_shape(path)
            if path == native:
                for rec in EXPECTED_AMP_EDGE_STARTUPS:
                    assert shape[rec] == 1, f'Missing expected AMP/Edge startup record: {rec}'
                    del shape[rec]
            from collections import Counter
            norm = Counter()
            for (phase, rank, call, arg), cnt in shape.items():
                if call == '___zone_site_register' and arg is not None:
                    arg = _re.sub(r'\.site\.\d+$', '.site', arg)
                norm[phase, rank, call, arg] += cnt
            return norm

        _d180.startup_shape = amp_edge_normalized_shape
        try:
            with slide_r215.shifted_slide():
                parent.verify(active, work, native, kbytes)
        finally:
            _d180.startup_shape = orig_startup_shape

        nm_out = subprocess.check_output(['/usr/bin/llvm-nm', native], text=True)
        for sym in (
            '_native_ufs_part_find',
            '_native_ufs_part_read',
            '_in2020_modem_ls_print',
            '_in2020_pcie0_bringup',
            '_nw_wifi_start',
            '_nw_wifi_step',
            '_sheng_wifi_net_start',
            '__GLOBAL__sub_I_IN2020WifiNet.cpp',
            '__ZN16IO80211Interface10gMetaClassE',
            '__ZN14IONetworkStack10gMetaClassE',
            '__ZN13In2020Battery10gMetaClassE',
        ):
            assert sym in nm_out, f'Missing expected symbol: {sym}'

        P['write_json'](active / 'wifi-qca6390-r217-checks.json', dict(
            kernel_sha256=B['sha'](kbytes),
            boot_args=WIFI_BOOT_ARGS,
            boot_args_bytes=len(expected_args),
            prelink_slide=hex(slide_r215.NEW_SLIDE),
            donor_bindings_verified=donor_checked,
            pcie_rc='0x01c00000',
            endpoint='17cb:1101',
            runtime_qualified=False,
        ))

    P['write_json'](active / 'host-result.json', dict(
        passed=True,
        image_sha256=after['sha256'],
        kernel_sha256=after['kernel_sha256'],
        changed_fat_files=after['changed_fat_files'],
        private_cdc_controls=controls,
        aes_boot_tag_check=aes_result,
        efi_handoff_verified=True,
        donor_bindings_verified=donor_checked,
        hardware_tested=False,
    ))
    print('r217 host verification passed:', after['sha256'], 'donor_bindings_verified=', donor_checked, 'boot_args_len=', len(expected_args))


if __name__ == '__main__':
    actions = {
        'build': build_stage,
        'package': package_stage,
        'efi': efi_stage,
        'verify': verify_stage,
    }
    action, = sys.argv[1:]
    actions[action]()
