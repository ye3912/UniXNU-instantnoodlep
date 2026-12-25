"""Order 4 (Input): Port IN2020 Samsung s6sy791@48 Touch + Physical Keys onto 4-core SMP iOS 16.7.16."""
import difflib
from functools import partial
from hashlib import sha256, sha384
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from build_r183_data import DATA_BYTES, qualify
from compile_r134 import once
from compile_r136 import SLIDE
import fast_desktop_home_r190 as r190
import fast_desktop_r189 as r189
from finalize_r152 import finalize
from identity_r160 import verify_aes
import in2020_backlight_r192 as r192
import migration_r157 as migration
import qsee_dma_r185 as parent
import sm8250_smp_r191 as r191


HERE = Path(__file__).resolve().parent
STAGE = 'r193-in2020-input'
PARENT = parent.STAGE
DATE = '2026-11-29'
SCREEN = parent.SCREEN
DATA = parent.data

BETA_ROOT = Path('/home/ye3912/unixnu-work/UniXNU-instantnoodlep-beta')
BETA_PATCHES = BETA_ROOT / 'patches/xnu'
BETA_PACKAGE = BETA_ROOT / 'package'
DONOR_KC = Path('/home/ye3912/unixnu-out-ios16/ipsw/20H392/kernelcache.decompressed')

HID_BUNDLE = 'com.apple.iokit.IOHIDFamily'
HID_DRIVER_BUNDLE = 'com.apple.iokit.IOHIDEventDriver'
HID_EXEC_SHA = 'bb044497e1fe4153f33094011868beb000378a744109c890af9a8d63fa7d3145'
ADDITIONAL_EXECUTABLES = {
    **SCREEN.fairplay.EXECUTABLES,
    HID_BUNDLE: HID_EXEC_SHA,
}

# Verified 20H392 unslid donor addresses for unmodified com.apple.iokit.IOHIDFamily.
DONOR_HID_DEVICE_VPTR = 0xfffffff006cbe2d0
DONOR_HID_DEVICE_SLOTS = 207
DONOR_HID_DEVICE_SIZE = 0xd0
DONOR_HID_DEVICE_C2 = 0xfffffff005726b9c
DONOR_HID_DEVICE_D2 = 0xfffffff005726bbc
DONOR_HID_DEVICE_META = 0xfffffff007a128e0
DONOR_HID_DEVICE_START_HANDLE = 0xfffffff005727190
DONOR_HID_DEVICE_HANDLE_REPORT = 0xfffffff00572a730
DONOR_HID_DRIVER_VPTR = 0xfffffff006cc0770
DONOR_HID_DRIVER_SLOTS = 219
DONOR_HID_DRIVER_SLOT7 = 0xfffffff00573e094
DONOR_HID_DRIVER_DISPATCH = 0xfffffff005747ff8
DONOR_HID_DRIVER_LAST = 0xfffffff0057444e8
DONOR_HID_EVENT_VPTR = 0xfffffff006cc1018
DONOR_HID_EVENT_SLOTS = 37
DONOR_HID_EVENT_APPEND_LDR = 0xfffffff00574a17c

INPUT_PATCHES = (
    'sm8250-touch-probe-r38.patch',
    'sm8250-touch-power-r39.patch',
    'sm8250-touch-cmddb-r40.patch',
    'sm8250-touch-rails-r41.patch',
    'sm8250-touch-events-r42.patch',
    'sm8250-touch-hid-r43.patch',
    'sm8250-physical-keys-r46.patch',
    'sm8250-p6-gpio7-pull.patch',
)

INPUT_C_SOURCES = (
    'GeniI2c.c',
    'KebabRpmhVrm.c',
    'Sm8250TouchProbe.c',
    'Sm8250TouchPower.c',
    'Sm8250TouchBoard.c',
    'Sm8250TouchEvents.c',
    'KebabKeys.c',
    'Sm8250Keys.c',
)

INPUT_BOOT_ARGS = r191.SMP_BOOT_ARGS + ' sm8250-touch-probe=4 sheng-touch-hid=1 sheng-buttons=1'

MARKERS = tuple(
    marker.replace(b'r192\0', b'r193\0')
          .replace(b'SMUI192', b'SMUI193')
          .replace(b'SMFB192', b'SMFB193')
          .replace(b'SMSKIP192', b'SMSKIP193')
          .replace(b'SMSMP192', b'SMSMP193')
    for marker in r192.MARKERS
) + (
    b'TOUCH41 clocks ready=%u',
    b'TOUCH42 result=%d',
    b'TOUCH44 HID ready\n',
    b'TOUCH-EDGE 20H392 installed\n',
    b'KEY46 ready gpio6=%u gpio7=%u',
    b'KEY46 report mask=%x status=%x\n',
)


def restore_source(source):
    return r190.restore_source(source).replace('SMSKIP190 PREFS', 'SMSKIP193 PREFS')


def bsd_for_stage(source):
    return (r191.bsd_for_stage(source.replace('SMUI193', 'SMUI191'))
            .replace('SMUI191', 'SMUI193')
            .replace('SMSMP191 STATE', 'SMSMP193 STATE'))


def input_framebuffer_source(source):
    source = (r192.backlight_framebuffer_source(source)
              .replace('SMFB192 SHADOW', 'SMFB193 SHADOW')
              .replace('SMFB192 PRESENT', 'SMFB193 PRESENT'))
    source = once(
        source,
        'namespace { void startIn2020Backlight(); }\n',
        'namespace { void startIn2020Backlight(); }\n'
        'extern "C" void sm8250_touch_probe_start(void);\n',
    )
    source = once(
        source,
        '\tstartIn2020Backlight();\n'
        '\treturn 0;',
        '\tstartIn2020Backlight();\n'
        '\tsm8250_touch_probe_start();\n'
        '\treturn 0;',
    )
    return source


def _extract_dev_files(dest_root):
    """Apply IN2020 touch + physical keys patches into dest_root (excluding old SPMI files)."""
    (dest_root / 'bsd/dev').mkdir(parents=True, exist_ok=True)
    for pname in INPUT_PATCHES:
        raw = (BETA_PATCHES / pname).read_text()
        parts, cur = [], []
        for line in raw.splitlines(True):
            if line.startswith('diff --git ') or (
                line.startswith('--- ') and (not cur or not cur[-1].startswith('diff --git '))
            ):
                if cur:
                    parts.append(''.join(cur))
                cur = [line]
            else:
                cur.append(line)
        if cur:
            parts.append(''.join(cur))
        selected = []
        for part in parts:
            if '+++ b/bsd/dev/' not in part:
                continue
            if '+++ b/bsd/dev/kebab_spmi_bus.' in part:
                continue
            selected.append(part)
        patch_blob = ''.join(selected)
        if patch_blob:
            res = subprocess.run(
                ['patch', '-p1', '--batch', '--fuzz=0', '-d', str(dest_root)],
                input=patch_blob, text=True, capture_output=True,
            )
            assert res.returncode == 0, f'{pname} failed:\n{res.stdout}\n{res.stderr}'


def _adapt_touch_power_for_r178_spmi(source):
    """Route Sm8250TouchPower.c through r178's shared locked kebab_spmi_bus.c."""
    source = once(
        source,
        '#include "kebab_spmi_bus.h"',
        '#include "kebab_spmi_bus.h"\n'
        'static inline uint32_t touch_mmio_rd(vm_offset_t base, uint32_t off) {\n'
        '    uint32_t v = *(volatile uint32_t *)(base + off);\n'
        '    __asm__ volatile("dmb sy" ::: "memory");\n'
        '    return v;\n'
        '}\n'
        'static inline void touch_mmio_wr(vm_offset_t base, uint32_t off, uint32_t v) {\n'
        '    *(volatile uint32_t *)(base + off) = v;\n'
        '    __asm__ volatile("dsb sy" ::: "memory");\n'
        '}',
    )
    source = once(source, '*value = kebab_spmi_rd((vm_offset_t)ctx, offset);',
                  '*value = touch_mmio_rd((vm_offset_t)ctx, offset);')
    source = once(source, 'kebab_spmi_wr((vm_offset_t)ctx, offset, value);',
                  'touch_mmio_wr((vm_offset_t)ctx, offset, value);')
    source = once(source, 'uint32_t version = kebab_spmi_rd(spmi.core, KEBAB_SPMI_VERSION);',
                  'uint32_t version = kebab_spmi_bus_version();')
    source = once(source, 'uint32_t parent = kebab_spmi_rd(rsc, RscParentChild);',
                  'uint32_t parent = touch_mmio_rd(rsc, RscParentChild);')
    source = once(source, 'uint32_t irq_enable = kebab_spmi_rd(rsc + RscTcsBase, 0);',
                  'uint32_t irq_enable = touch_mmio_rd(rsc + RscTcsBase, 0);')
    source = once(source, 'uint32_t irq_status = kebab_spmi_rd(rsc + RscTcsBase, 4);',
                  'uint32_t irq_status = touch_mmio_rd(rsc + RscTcsBase, 4);')
    source = once(
        source,
        'CommandDbPa, CommandDbSize, kebab_spmi_rd(db, 0), kebab_spmi_rd(db, 4), kebab_spmi_rd(db, 136));',
        'CommandDbPa, CommandDbSize, touch_mmio_rd(db, 0), touch_mmio_rd(db, 4), touch_mmio_rd(db, 136));',
    )
    old_fn = source[source.index('bool\nsm8250_touch_power_on(void)'):]
    new_fn = '''bool
sm8250_touch_power_on(void)
{
    if (!kebab_spmi_bus_ready() && !kebab_spmi_bus_init()) {
        printf("TOUCH41 power mapping failed spmi-bus-init\\n");
        return false;
    }
    kebab_spmi_bus_lock();
    vm_offset_t rsc = ml_io_map_unmappable(RscDrv2Pa, RscSize, VM_WIMG_IO);
    vm_offset_t db = ml_io_map_unmappable(CommandDbPa, CommandDbSize, VM_WIMG_IO);
    bool ok = false;
    if (kebab_spmi_bus_ready() && rsc) {
        ok = power_on(db, rsc);
    } else {
        printf("TOUCH41 power mapping failed rsc=%u\\n", rsc != 0);
    }
    if (db) {
        ml_io_unmap(db, CommandDbSize);
    }
    if (rsc) {
        ml_io_unmap(rsc, RscSize);
    }
    kebab_spmi_bus_unlock();
    return ok;
}
'''
    return source[:source.index('bool\nsm8250_touch_power_on(void)')] + new_fn


def _adapt_keys_for_r178_spmi(source):
    """Route Sm8250Keys.c through r178's shared locked kebab_spmi_bus.c without disturbing PON chnl."""
    source = once(
        source,
        '#include "kebab_spmi_bus.h"',
        '#include "kebab_spmi_bus.h"\n'
        '#include "kebab_spmi_clients.h"\n'
        '#include "kebab_pmic_regs.h"\n'
        '#ifndef KEBAB_SPMI_PON_PPID\n'
        '#define KEBAB_SPMI_PON_PPID 0x008u\n'
        '#endif\n'
        '#ifndef KEBAB_SPMI_PON_SUBTYPE\n'
        '#define KEBAB_SPMI_PON_SUBTYPE 0x0805u\n'
        '#endif\n'
        '#include <machine/machine_routines.h>\n'
        'static inline uint32_t keys_mmio_rd(vm_offset_t base, uint32_t off) {\n'
        '    uint32_t v = *(volatile uint32_t *)(base + off);\n'
        '    __asm__ volatile("dmb sy" ::: "memory");\n'
        '    return v;\n'
        '}\n'
        'static inline void keys_mmio_wr(vm_offset_t base, uint32_t off, uint32_t v) {\n'
        '    *(volatile uint32_t *)(base + off) = v;\n'
        '    __asm__ volatile("dsb sy" ::: "memory");\n'
        '}',
    )
    source = once(
        source,
        'static bool\n'
        'key_read(uint32_t apid, uint32_t reg, uint8_t *value)\n'
        '{\n'
        '    return kebab_spmi_obs_read_ex(apid, 0, reg, 1, false, true, value) == 0;\n'
        '}',
        'static bool\n'
        'key_read(uint32_t apid, uint32_t reg, uint8_t *value)\n'
        '{\n'
        '    kebab_spmi_bus_lock();\n'
        '    int rc = kebab_spmi_obs_read_ex(apid, 0, reg, 1, false, true, value);\n'
        '    kebab_spmi_bus_unlock();\n'
        '    return rc == 0;\n'
        '}',
    )
    old_gpio7 = source[source.index('static bool\ngpio7_restore_pull('):source.index('\nstatic bool\ngpio_ready(')]
    new_gpio7 = '''static bool
gpio7_restore_pull(uint32_t apid, uint32_t base, uint8_t *pull)
{
    uint8_t vin = 0;
    struct kebab_spmi_match match;
    if (base != 0xc600 || (*pull & 7u) != 4u ||
        !key_read(apid, base + 0x41, &vin) || (vin & 7u) != 1u) {
        printf("KEY46 gpio7 pull unchanged: configuration mismatch vin=%x\\n", vin);
        return false;
    }
    kebab_spmi_bus_lock();
    const uint32_t count = kebab_spmi_scan(base >> 8, &match, 1);
    if (count != 1 || match.apid != apid || match.write_ee != KEBAB_SPMI_EE) {
        kebab_spmi_bus_unlock();
        printf("KEY46 gpio7 pull unchanged: write owner mismatch vin=%x\\n", vin);
        return false;
    }
    const vm_offset_t channel = ml_io_map_unmappable(
        (vm_offset_t)kebab_spmi_bus_channel_physical(apid), 0x1000u, VM_WIMG_IO);
    if (!channel) {
        kebab_spmi_bus_unlock();
        return false;
    }
    /* PMIC_GPIO_PULL_UP_30 is the vendor driver's bias-pull-up encoding. */
    const uint8_t wanted = *pull & ~7u;
    const uint32_t reg = base + 0x42u;
    const uint32_t cmd = ((reg & 0xffu) << 4);
    keys_mmio_wr(channel, 0x10u, wanted);
    keys_mmio_wr(channel, 0x00u, cmd);
    uint32_t status = 0;
    for (uint32_t polls = 0; polls < 1000u; ++polls) {
        status = keys_mmio_rd(channel, 0x08u);
        if (status & 1u) {
            break;
        }
        delay(1);
    }
    ml_io_unmap(channel, 0x1000u);
    kebab_spmi_bus_unlock();
    const bool written = (status & 1u) && !(status & 0xeu);
    const bool confirmed = key_read(apid, base + 0x42, pull) && *pull == wanted;
    printf("KEY46 gpio7 pull target=%x readback=%x status=%u\\n", wanted, *pull, written && confirmed);
    return written && confirmed;
}
'''
    source = source[:source.index('static bool\ngpio7_restore_pull(')] + new_gpio7 + source[source.index('\nstatic bool\ngpio_ready('):]

    old_thread = source[source.index('static void\nkeys_thread('):source.index('\nvoid\nsm8250_keys_start(')]
    new_thread = '''static void
keys_thread(void *unused, wait_result_t result)
{
    (void)unused;
    (void)result;
    if (!kebab_spmi_bus_ready() && !kebab_spmi_bus_init()) {
        printf("KEY46 failed stage=spmi-init\\n");
        thread_terminate_self();
        return;
    }
    struct key_sources keys = {0};
    uint8_t subtype = 0;
    kebab_spmi_bus_lock();
    const bool ids_ok = kebab_spmi_bus_ready() &&
        kebab_spmi_version_known(kebab_spmi_bus_version()) &&
        kebab_spmi_reader(KEBAB_SPMI_PON_PPID, &keys.pon) == 0 &&
        kebab_spmi_reader(KEBAB_KEYS_GPIO_UP_RT_STS >> 8, &keys.up) == 0 &&
        kebab_spmi_reader(KEBAB_KEYS_GPIO_DOWN_RT_STS >> 8, &keys.down) == 0;
    kebab_spmi_bus_unlock();
    if (!ids_ok || !key_read(keys.pon, KEBAB_SPMI_PON_SUBTYPE, &subtype) || subtype != 4) {
        printf("KEY46 failed stage=identity pon=%x up=%x down=%x subtype=%x\\n",
            keys.pon, keys.up, keys.down, subtype);
    } else {
        keys.up_enabled = gpio_ready(keys.up, KEBAB_KEYS_GPIO_UP_RT_STS & ~0xffu);
        keys.down_enabled = gpio_ready(keys.down, KEBAB_KEYS_GPIO_DOWN_RT_STS & ~0xffu);
        sample_keys(&keys);
    }
    thread_terminate_self();
}
'''
    source = source[:source.index('static void\nkeys_thread(')] + new_thread + source[source.index('\nvoid\nsm8250_keys_start('):]
    return source


def _qualify_donor_20h392_hid():
    """Verify exact 20H392 IOHIDDevice, IOHIDEventDriver, IOHIDEvent ABI from donor kernelcache."""
    prelink_tools = str(SCREEN.fairplay.PRELINK_TOOLS)
    if prelink_tools not in sys.path:
        sys.path.insert(0, prelink_tools)
    from native_prelink import macho, backed_offset, exports, unserialize_xml

    data = DONOR_KC.read_bytes()
    img = macho(data)
    segs = img['segments']

    def read(va, n):
        at = backed_offset(segs, va, n, len(data))
        return data[at:at + n]

    info = next(s for s in segs if s['name'] == '__PRELINK_INFO')
    entries = {e['CFBundleIdentifier']: e for e in unserialize_xml(read(info['va'], info['filesize']))['_PrelinkInfoDictionary']}
    hid_entry = entries[HID_BUNDLE]
    hid_mod = macho(data, backed_offset(segs, hid_entry['_PrelinkExecutableLoadAddr'], 32, len(data)))
    hid_te = next(s for s in hid_mod['segments'] if s['name'] == '__TEXT_EXEC')
    assert sha256(read(hid_te['va'], hid_te['filesize'])).hexdigest() == HID_EXEC_SHA

    orig_syms = {n: a for a, ns in exports(data, img).items() for n in ns}
    iosvc_base = struct.unpack('<168Q', read(orig_syms['__ZTV9IOService'] + 16, 168 * 8))
    methods = struct.unpack(f'<{DONOR_HID_DEVICE_SLOTS}Q', read(DONOR_HID_DEVICE_VPTR, DONOR_HID_DEVICE_SLOTS * 8))
    changed = [i for i in range(168) if methods[i] != iosvc_base[i]]
    assert changed == [0, 1, 7, 12, 14, 21, 23, 76, 81, 82, 86, 87, 91, 92, 93, 101, 132, 140], changed
    assert [i for i, a in enumerate(methods) if a == orig_syms['___cxa_pure_virtual']] == [180]
    assert all(methods) and read(DONOR_HID_DEVICE_VPTR + DONOR_HID_DEVICE_SLOTS * 8, 16) == bytes(16)
    assert methods[181] == DONOR_HID_DEVICE_HANDLE_REPORT
    # Verify C2 stores vptr into [x0] and D2 tail-calls IOService::D2
    assert read(DONOR_HID_DEVICE_C2, 0x24) == bytes.fromhex(
        'fd7bbfa9fd030091c2d60094c8ac009008410b91080000f9fd7bc1a8c0035fd6bfd60014'
    )
    # Verify IOHIDDevice::start calls slot 168 (#1344) then slot 180 (#1440)
    assert read(DONOR_HID_DEVICE_START_HANDLE, 0x34) == bytes.fromhex(
        '680240f908a142f9e00313aae10314aa00013fd6803d0036680240f908d142f9e1630091e00313aa00013fd6a02d0035e00f40f9'
    )
    # Verify IOHIDEventDriver (219 slots) & IOHIDEvent (37 slots) + _children at +24
    drv_entries = struct.unpack(
        f'<{DONOR_HID_DRIVER_SLOTS + 3}Q',
        read(DONOR_HID_DRIVER_VPTR - 16, (DONOR_HID_DRIVER_SLOTS + 3) * 8),
    )
    assert drv_entries[:2] == (0, 0) and all(drv_entries[2:-1]) and drv_entries[-1] == 0
    assert drv_entries[7 + 2] == DONOR_HID_DRIVER_SLOT7
    assert drv_entries[198 + 2] == DONOR_HID_DRIVER_DISPATCH
    assert drv_entries[DONOR_HID_DRIVER_SLOTS - 1 + 2] == DONOR_HID_DRIVER_LAST
    ev_entries = struct.unpack(
        f'<{DONOR_HID_EVENT_SLOTS + 3}Q',
        read(DONOR_HID_EVENT_VPTR - 16, (DONOR_HID_EVENT_SLOTS + 3) * 8),
    )
    assert ev_entries[:2] == (0, 0) and all(ev_entries[2:-1]) and ev_entries[-1] == 0
    assert read(DONOR_HID_EVENT_APPEND_LDR, 4) == bytes.fromhex('000c40f9')
    return methods


def _generate_hid_abi_header():
    lines = [
        '// Generated from verified 20H392 original IOHIDFamily; opaque private storage only.',
        '#pragma once',
        '#include <IOKit/IOService.h>',
        '#include <IOKit/IOMemoryDescriptor.h>',
        'class IOHIDDevice : public IOService {',
        ' OSDeclareAbstractStructors(IOHIDDevice)',
        ' unsigned char originalPrivate[0xd0-sizeof(IOService)];',
        'public:',
        ' using IOService::setProperty;',
        ' IOReturn Dispatch(IORPC) override;',
        ' void free() override;',
        ' bool init(OSDictionary *properties=nullptr) override;',
        ' bool setProperty(const OSSymbol *,OSObject *) override;',
        ' bool willTerminate(IOService *,IOOptionBits) override;',
        ' IOReturn configureReport(IOReportChannelList *,IOReportConfigureAction,void *,void *) override;',
        ' IOReturn updateReport(IOReportChannelList *,IOReportUpdateAction,void *,void *) override;',
        ' bool start(IOService *) override;',
        ' void stop(IOService *) override;',
        ' bool handleOpen(IOService *,IOOptionBits,void *) override;',
        ' void handleClose(IOService *,IOOptionBits) override;',
        ' bool handleIsOpen(const IOService *) const override;',
        ' bool matchPropertyTable(OSDictionary *,SInt32 *) override;',
        ' IOReturn message(UInt32,IOService *,void *) override;',
        ' IOReturn newUserClient(task_t,void *,UInt32,OSDictionary *,IOUserClient **) override;',
    ]
    for i in range(168, DONOR_HID_DEVICE_SLOTS):
        if i == 171:
            lines.append(' virtual OSString *newTransportString() const;')
        elif i == 173:
            lines.append(' virtual OSString *newProductString() const;')
        elif i == 180:
            lines.append(' virtual IOReturn newReportDescriptor(IOMemoryDescriptor **) const=0;')
        elif i == 181:
            lines.append(' virtual IOReturn handleReport(IOMemoryDescriptor *,unsigned,IOOptionBits);')
        else:
            lines.append(
                f' virtual __attribute__((deprecated("Unqualified prototype: never call from source"))) void opaque{i}();'
            )
    lines.append('};')
    lines.append('static_assert(sizeof(IOHIDDevice)==0xd0,"Original 20H392 IOHIDDevice instance size");')
    return '\n'.join(lines) + '\n'


def _adapt_native_hid_input(text):
    """Adapt NativeHidInput.cpp for IN2020 panel geometry and exact 20H392 IOHIDEventDriver ABI."""
    off_slot7 = DONOR_HID_DRIVER_VPTR - DONOR_HID_DRIVER_SLOT7
    off_dispatch = DONOR_HID_DRIVER_VPTR - DONOR_HID_DRIVER_DISPATCH
    ev_delta = DONOR_HID_EVENT_VPTR - DONOR_HID_DRIVER_VPTR
    assert off_slot7 == 0x15826dc and off_dispatch == 0x1578778 and ev_delta == 0x8a8

    text = once(text, 'transformCoordinate(xs[i],30480),y=transformCoordinate(ys[i],20320)',
                'transformCoordinate(xs[i],SmTouchMaxX+1),y=transformCoordinate(ys[i],SmTouchMaxY+1)')
    text = once(text, '#include "OriginalHidDeviceABI.h"',
                '#include "OriginalHidDeviceABI.h"\n#include "Sm8250TouchFrame.h"')
    text = once(text, 'touchOnly?"SPI":"Virtual"', '(touchOnly||touchEnabled)?"I2C":"Virtual"')
    text = once(text, 'extern "C" void native_hid_input_observed(unsigned,int);',
                'extern "C" void native_hid_input_observed(unsigned,int);\n'
                'extern "C" void native_hid_buttons_observed(uint32_t,int);')
    text = once(text, 'native_hid_input_observed(4,result);',
                'native_hid_buttons_observed(self->buttons,result);')
    text = once(text, 'kSlots=256,kDispatch=198', f'kSlots={DONOR_HID_DRIVER_SLOTS},kDispatch=198')
    text = once(text, 'kEdgeX=48*65536/3048,kEdgeY=48*65536/2032',
                'kEdgeX=48*65536/1080,kEdgeY=48*65536/2376')
    text = once(text, 'static uintptr_t originalDispatch;',
                'static uintptr_t originalDispatch;\nstatic uintptr_t eventVptr;')
    text = once(text, 'if(event && call<uint32_t,IOOptionBits>(event,kGetType,0)==kDigitizer)',
                'if(event && *reinterpret_cast<uintptr_t *>(event)==eventVptr && '
                'call<uint32_t,IOOptionBits>(event,kGetType,0)==kDigitizer)')
    text = once(text, 'if(child && child->metaCast("IOHIDEvent"))any|=mark(child);',
                'if(child && *reinterpret_cast<uintptr_t *>(child)==eventVptr)any|=mark(child);')
    text = once(
        text,
        '    uintptr_t *copy=static_cast<uintptr_t *>(IOMalloc(kSlots*sizeof(uintptr_t)));\n'
        '    if(!copy)return;\n'
        '    memcpy(copy,table,kSlots*sizeof(uintptr_t));',
        f'    const uintptr_t address=reinterpret_cast<uintptr_t>(table);\n'
        f'    if(table[7]!=address-{off_slot7:#x} || table[kDispatch]!=address-{off_dispatch:#x}) {{\n'
        f'        printf("TOUCH-EDGE 20H392 driver ABI refused\\n");return;\n'
        f'    }}\n'
        f'    uintptr_t *storage=static_cast<uintptr_t *>(IOMalloc((kSlots+2)*sizeof(uintptr_t)));\n'
        f'    if(!storage)return;\n'
        f'    memcpy(storage,table-2,(kSlots+2)*sizeof(uintptr_t));\n'
        f'    uintptr_t *copy=storage+2;\n'
        f'    eventVptr=address+{ev_delta:#x};',
    )
    text = once(
        text,
        '    native_touch_edge_stats[0]=1;',
        '    native_touch_edge_stats[0]=1;\n'
        '    printf("TOUCH-EDGE 20H392 installed\\n");',
    )
    text = once(
        text,
        'if(!self->hasEventDriverCached())return;\n        uint32_t before',
        'if(!self->eventDriverFound)native_hid_live_checkpoint(self);\n'
        '        if(!self->hasEventDriverCached())return;\n        uint32_t before',
    )
    text = once(text, '        self->lastSeq=before;\n', '')
    before = text.index('        for(unsigned j=0;j<TOUCH_FINGERS;++j) {\n            self->prevIds[j]=')
    after = text.index('        if(!slot)return;', before)
    commit_state = text[before:after]
    text = text[:before] + text[after:]
    text = once(text, '        if(!slot)return;', '        if(!slot){self->lastSeq=before;return;}')
    text = once(
        text,
        '        native_hid_input_observed(6,result);',
        '        if(!result) {\n            self->lastSeq=before;\n'
        + ''.join('    ' + line for line in commit_state.splitlines(keepends=True))
        + '        }\n        native_hid_input_observed(6,result);',
    )
    text = once(
        text,
        'if(self->touchOnly){source->setTimeoutMS(1000);return;}',
        'if(self->touchOnly||self->touchEnabled)self->touchSend();\n'
        '        if(self->touchOnly){source->setTimeoutMS(1000);return;}',
    )
    return text


def _adapt_touch_hid_cpp(text):
    """Remove unused sm_gop_status synthetic home-once helper; keep real touch + physical keys."""
    start = text.index('extern "C" unsigned native_sm_gop_status(unsigned field);')
    end = text.index('extern "C" void native_hid_live_checkpoint(IOService *device)')
    replacement = (
        'extern "C" bool native_hid_input_requested(void)\n'
        '{\n'
        '    return false;\n'
        '}\n\n'
    )
    return text[:start] + replacement + text[end:]


def compile_input_stack(scope):
    """Compile IN2020 touch + physical keys C drivers and 20H392 HID C++ service + bindings."""
    methods = _qualify_donor_20h392_hid()
    work = scope['w'] / 'in2020-input'
    _extract_dev_files(work)
    dev_dir = work / 'bsd/dev'
    spmi_headers = scope['w'] / 'fastboot-cdc'

    # Adapt TouchPower and Keys to r178's shared locked kebab_spmi_bus.c
    tp_path = dev_dir / 'Sm8250TouchPower.c'
    tp_before = tp_path.read_text()
    tp_after = _adapt_touch_power_for_r178_spmi(tp_before)
    tp_path.write_text(tp_after)

    keys_path = dev_dir / 'Sm8250Keys.c'
    keys_before = keys_path.read_text()
    keys_after = _adapt_keys_for_r178_spmi(keys_before)
    keys_path.write_text(keys_after)

    # Record audit patches
    (scope['E'] / 'in2020-input-spmi-adapt.patch').write_text(
        ''.join(difflib.unified_diff(
            tp_before.splitlines(True), tp_after.splitlines(True),
            'a/bsd/dev/Sm8250TouchPower.c', 'b/bsd/dev/Sm8250TouchPower.c',
        )) + ''.join(difflib.unified_diff(
            keys_before.splitlines(True), keys_after.splitlines(True),
            'a/bsd/dev/Sm8250Keys.c', 'b/bsd/dev/Sm8250Keys.c',
        ))
    )

    # Compile all C drivers
    c_record = scope['OBJ'] / 'bsd/DEVELOPMENT/kern_exec.o.json'
    c_flags, c_cwd = scope['mb'].compile_flags(json.loads(c_record.read_text().strip().rstrip(',')))
    c_base = [f for f in c_flags if not f.startswith('-W')]
    c_objs = {}
    replacements = {
        'KebabRpmhVrm.c': scope['OBJ'] / 'bsd/DEVELOPMENT/kebab_rpmh_vrm.o',
        'KebabKeys.c': scope['OBJ'] / 'bsd/DEVELOPMENT/kebab_keys_core.o',
    }
    for name in INPUT_C_SOURCES:
        src = dev_dir / name
        obj = src.with_suffix('.o')
        scope['run'](
            'compile-r193-' + src.stem,
            c_base + ['-I', dev_dir, '-I', spmi_headers, '-Wno-everything', '-mgeneral-regs-only',
                      '-c', src, '-o', obj],
            c_cwd,
        )
        if name in replacements:
            orig_obj = replacements[name]
            assert orig_obj in scope['inputs'] and orig_obj not in scope['compiled'], orig_obj
            scope['compiled'][orig_obj] = obj
        else:
            scope['inputs'].append(obj)
        c_objs[name] = scope['sha'](obj.read_bytes())

    # Compile C++ HID driver + deferred metaclass + exact 20H392 bindings
    hid_dir = work / 'hid'
    hid_dir.mkdir()
    abi_header = _generate_hid_abi_header()
    (hid_dir / 'OriginalHidDeviceABI.h').write_text(abi_header)
    (hid_dir / 'Sm8250TouchFrame.h').write_bytes((BETA_PACKAGE / 'Sm8250TouchFrame.h').read_bytes())

    raw_native_hid = (BETA_PACKAGE / 'NativeHidInput.cpp').read_text()
    adapted_hid = _adapt_native_hid_input(raw_native_hid)
    native_hid_src = hid_dir / 'NativeHidInput.cpp'
    native_hid_src.write_text(adapted_hid)

    raw_touch_hid = (BETA_PACKAGE / 'Sm8250TouchHid.cpp').read_text()
    adapted_touch_hid = _adapt_touch_hid_cpp(raw_touch_hid)
    touch_hid_src = hid_dir / 'Sm8250TouchHid.cpp'
    touch_hid_src.write_text(adapted_touch_hid)

    cxx_record = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    cxx_flags, cxx_cwd = scope['mb'].compile_flags(json.loads(cxx_record.read_text().strip().rstrip(',')))
    cxx_base = [f for f in cxx_flags if not f.startswith('-W')]

    native_hid_obj = hid_dir / 'NativeHidInput.o'
    scope['run'](
        'compile-r193-NativeHidInput',
        cxx_base + ['-I', hid_dir, '-mgeneral-regs-only', '-Wno-everything', '-c', native_hid_src, '-o', native_hid_obj],
        cxx_cwd,
    )

    # Audit exact compiled 207-slot vtable of NativeHidInput & emit exact 20H392 bindings!
    from native_prelink import macho
    obj_bytes = native_hid_obj.read_bytes()
    om = macho(obj_bytes)
    st = next(p for c, p, _ in om['commands'] if c == 2)
    sy, count, strings, _ = struct.unpack_from('<4I', obj_bytes, st + 8)
    symbols = []
    for i in range(count):
        ix, kind, section, _, va = struct.unpack_from('<IBBHQ', obj_bytes, sy + i * 16)
        symbols.append((obj_bytes[strings + ix:obj_bytes.index(b'\0', strings + ix)].decode(), va, kind))
    vt = next(va for name, va, _ in symbols if name == '__ZTV14NativeHidInput')
    relocations = {}
    for seg in om['segments']:
        for sec in seg['sections']:
            if sec['va'] <= vt < sec['va'] + sec['size']:
                ro, rc = struct.unpack_from('<2I', obj_bytes, sec['command_offset'] + 56)
                for i in range(rc):
                    offset, bits = struct.unpack_from('<2I', obj_bytes, ro + i * 8)
                    if (bits >> 27) & 1 and (bits >> 28) == 0 and ((bits >> 25) & 3) == 3:
                        relocations[sec['va'] + offset] = symbols[bits & 0xffffff][0]
    compiled = [relocations.get(vt + 16 + i * 8) for i in range(DONOR_HID_DEVICE_SLOTS)]
    assert all(compiled) and (vt + 16 + DONOR_HID_DEVICE_SLOTS * 8) not in relocations, 'Compiled vtable must be 207 slots'

    donor_bindings = {
        '__ZN11IOHIDDeviceC2EPK11OSMetaClass': DONOR_HID_DEVICE_C2,
        '__ZN11IOHIDDeviceD2Ev': DONOR_HID_DEVICE_D2,
        '__ZN11IOHIDDevice10gMetaClassE': DONOR_HID_DEVICE_META,
        '__ZTV11IOHIDDevice': DONOR_HID_DEVICE_VPTR - 16,
    }
    owned = []
    for i, name in enumerate(compiled):
        if name.startswith(('__ZN14NativeHidInput', '__ZNK14NativeHidInput')):
            owned.append(i)
        elif '11IOHIDDevice' in name:
            donor_bindings[name] = methods[i]
    assert owned == [0, 1, 7, 14, 86, 87, 111, 171, 173, 180], owned
    undefined = {n for n, _, k in symbols if k == 1 and '11IOHIDDevice' in n}
    assert undefined == set(donor_bindings), (sorted(undefined - set(donor_bindings)), sorted(set(donor_bindings) - undefined))

    slid_bindings = {name: va + SLIDE for name, va in donor_bindings.items()}
    bindings_asm = hid_dir / 'hid-bindings.S'
    bindings_asm.write_text(''.join(f'.globl {n}\n.set {n}, {a:#x}\n' for n, a in sorted(slid_bindings.items())))
    bindings_obj = hid_dir / 'hid-bindings.o'
    scope['run'](
        'compile-r193-hid-bindings',
        [cxx_flags[0], '-target', 'arm64-apple-ios16.0', '-c', bindings_asm, '-o', bindings_obj],
        cxx_cwd,
    )

    native_hid_late = hid_dir / 'NativeHidInput.late.o'
    scope['run'](
        'late-r193-NativeHidInput',
        ['llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
         '--globalize-symbol=__GLOBAL__sub_I_NativeHidInput.cpp', native_hid_obj, native_hid_late],
        cxx_cwd,
    )
    sections = subprocess.check_output(['llvm-objdump', '--section-headers', native_hid_late], env=scope['ENV'], text=True)
    assert '__mod_init_func' not in sections

    touch_hid_obj = hid_dir / 'Sm8250TouchHid.o'
    scope['run'](
        'compile-r193-Sm8250TouchHid',
        cxx_base + ['-I', hid_dir, '-mgeneral-regs-only', '-Wno-everything', '-c', touch_hid_src, '-o', touch_hid_obj],
        cxx_cwd,
    )

    scope['inputs'].extend((native_hid_late, bindings_obj, touch_hid_obj))
    scope['new'](scope['E'] / 'in2020-input-abi.json', dict(
        hid_bundle=HID_BUNDLE,
        hid_driver_bundle=HID_DRIVER_BUNDLE,
        hid_exec_sha256=HID_EXEC_SHA,
        slide=SLIDE,
        device_slots=DONOR_HID_DEVICE_SLOTS,
        device_size=DONOR_HID_DEVICE_SIZE,
        driver_slots=DONOR_HID_DRIVER_SLOTS,
        event_slots=DONOR_HID_EVENT_SLOTS,
        owned_slots=owned,
        donor_bindings={k: hex(v) for k, v in sorted(donor_bindings.items())},
        slid_bindings={k: hex(v) for k, v in sorted(slid_bindings.items())},
        c_objects=c_objs,
        native_hid_late_sha256=scope['sha'](native_hid_late.read_bytes()),
        touch_hid_sha256=scope['sha'](touch_hid_obj.read_bytes()),
        bindings_obj_sha256=scope['sha'](bindings_obj.read_bytes()),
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
        return source + '\n' + shell

    SCREEN.parent.reboot.configure(
        scope, stage=stage, defer_locks=True,
        bsd_transform=bsd_for_stage,
        mach_transform=mach_for_stage,
        adapter_transform=SCREEN.cdc_source,
    )

    # Chain prelink_command_transform to include unmodified 20H392 IOHIDFamily + IOHIDEventDriver!
    orig_prelink = scope['prelink_command_transform']

    def hid_prelink_command(command, roots):
        roots.extend((HID_BUNDLE, HID_DRIVER_BUNDLE))
        return orig_prelink(command, roots)

    scope['prelink_command_transform'] = hid_prelink_command

    # Hook build_20h392_aes so compile_input_stack runs right after fastboot-cdc (which creates fastboot-cdc/ headers)!
    prev_build = scope['build_20h392_aes']

    def build_with_input(config):
        prev_build(config)
        compile_input_stack(config)

    scope['build_20h392_aes'] = build_with_input

    gop = scope['postprocess_gop']
    panel = (HERE / 'IN2020PanelSnapshot.inc').read_text()
    scope['postprocess_gop'] = lambda source: input_framebuffer_source(gop(source)) + '\n' + panel
    r189.compile_ufs_fast(scope)
    r191.compile_smp_objects(scope)
    r192.install_sandbox_grant_hook(scope)


def package_stage():
    from package_r127 import once as p_once
    from package_r132 import read_plan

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
    recipe = recipe.replace("'build-tag=r118'", repr(f'build-tag={revision} {INPUT_BOOT_ARGS}'))
    recipe = recipe.replace("P['TRUST_SHA256']", "parent['static_trust_cache_sha256']")
    recipe = p_once(recipe, "b'SMEXEC116 RESULT'", ', '.join(map(repr, MARKERS)))
    recipe = p_once(recipe, "read(ROOT / 'evidence/r116-trust-cache/build/prelink.json')",
                    f"READ_PLAN(ROOT / 'evidence/{PARENT}/build/prelink.json')")
    recipe = p_once(recipe, "assert B['sha'](files[OWNER]) == binding['inputs']['owner_policy_sha256']",
                    "assert B['sha'](files[OWNER]) == parent['data_transport']['encoded_sha256']")
    recipe = p_once(recipe, "        nodes = READ(actual[ADT])",
                    """        nodes = READ(actual[ADT])
        assert {key: nodes['/defaults'][key]['hex'] for key in parent['adt_defaults']} == parent['adt_defaults']""")
    recipe = p_once(recipe, "changed_fat_files=list(updated),",
                    "changed_fat_files=list(updated), data_transport=parent['data_transport'],"
                    " adt_defaults=parent['adt_defaults'],")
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
    exec(compile(recipe, str(path), 'exec'), {
        '__file__': __file__, '__name__': '__main__',
        'ADDITIONAL': ADDITIONAL_EXECUTABLES,
        'TREE_TRANSFORM': r190.chosen_adt,
        'READ_PLAN': read_plan,
    })


def verify_stage():
    from verify_r133 import BASE, B, P, V, read
    from verify_r152 import E, usb_controls
    from package_r151 import PROPERTY as CHOSEN_PROP, VALUE as CHOSEN_VAL

    active = E.parent / STAGE
    prior = E.parent / PARENT
    after = read(active / 'r193-delivery.json')
    before = read(prior / 'r185-delivery.json')
    binding = read(active / 'r193-software-binding.json')
    efi = read(active / 'efi-handoff.json')
    initializer = read(active / 'build/nonce-init-source.json')
    native_meta = read(active / 'build/native-build.json')['artifacts']
    prelink_plan = read(active / 'build/prelink.json')

    assert after['bytes'] < 0x6000000
    assert before['boot_args'].count('build-tag=r185') == 1
    expected_args = before['boot_args'].replace('build-tag=r185', f'build-tag=r193 {INPUT_BOOT_ARGS}')
    assert after['boot_args'] == expected_args
    assert after['sha256'] == efi['source_image_sha256'] == binding['final_image_sha256']
    assert after['software_binding_sha256'] == B['sha'](P['PORT']['canonical'](binding))
    assert after['fat_readback_verified'] and after['apple_executables_unchanged'] == 17
    assert after['additional_apple_executables'] == ADDITIONAL_EXECUTABLES
    assert HID_BUNDLE in prelink_plan['components']
    assert HID_DRIVER_BUNDLE in prelink_plan['codeless_components']
    assert prelink_plan['original_executable_sha256'][HID_BUNDLE] == HID_EXEC_SHA
    assert after['data_transport'] == before['data_transport']
    assert efi['ramdisk_data_sha256'] == after['data_transport']['data_sha256']
    assert efi['trust_cache_sha256'] == before['static_trust_cache_sha256']
    assert after['adt_defaults'] == efi['adt_defaults'] == before['adt_defaults']
    assert efi['adt_chosen'] == {CHOSEN_PROP: CHOSEN_VAL}
    assert initializer['cdc_init_archive_sha256'] == native_meta['module']['sha256']
    assert (active / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')

    adt, config, kernel = P['PORT']['ADT'], '::/EFI/UniXNU/unixnu.toml', P['KERNEL']
    changed = {adt, config, kernel}
    assert set(after['changed_fat_files']) == changed

    with tempfile.TemporaryDirectory(prefix='r193-verify-', dir='/dev/shm') as directory:
        work = Path(directory)
        controls = usb_controls(work)
        old_parts, old = BASE['image_files'](before, work, 'r185.fat')
        new_parts, new = BASE['image_files'](after, work, 'r193.fat')
        assert all(new_parts[key] == old_parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))
        assert new.keys() == old.keys()
        assert all(new[key] == old[key] for key in old.keys() - changed)
        assert B['sha'](new[kernel]) == after['kernel_sha256'] != before['kernel_sha256']
        assert new[config] == old[config].replace(before['boot_args'].encode(), expected_args.encode())

        expected_adt = r190.chosen_adt(old[adt])
        chosen = BASE['PORT']['READ_NODES'](new[adt])['/chosen']
        expected_chosen = BASE['PORT']['READ_NODES'](expected_adt)['/chosen']
        offset = expected_chosen['boot-manifest-hash']['value_offset']
        manifest = sha384(P['PORT']['canonical'](binding['inputs'])).digest()
        expected_adt = expected_adt[:offset] + manifest + expected_adt[offset + len(manifest):]
        assert new[adt] == expected_adt
        assert chosen[CHOSEN_PROP]['hex'] == CHOSEN_VAL
        for key, value in r190.CHOSEN_PROPERTIES:
            assert chosen[key]['hex'] == value.hex()
        assert B['sha'](new[adt]) == after['adt_sha256'] == binding['final_adt_sha256']
        assert all(item in new[kernel] for item in MARKERS)
        for bad in (b'BKNoWatchdogs', b'FBLaunchWatchdogExceptions'):
            assert bad not in new[kernel], f'Forbidden string found in kernel: {bad!r}'
        aes_result = verify_aes(new[kernel], new[config], 'r193')

        # Verify unmodified 20H392 IOHIDFamily __TEXT_EXEC bytes inside emitted kernel!
        hid_ext, = [row for row in prelink_plan['extents'] if row['module'] == HID_BUNDLE and row['segment'] == '__TEXT_EXEC']
        assert sha256(BASE['at'](new[kernel], hid_ext['va'], hid_ext['size'])).hexdigest() == HID_EXEC_SHA

        native = work / 'native'
        V['native_file'](after, native)
        raw_native = native.read_bytes()
        kbytes = new[kernel]

        rv_disasm = subprocess.check_output(
            ['/usr/bin/llvm-objdump', '-d', '--disassemble-symbols=_reset_vector', str(native)],
            text=True,
        )
        assert 'and\tx0, x15, #0xffff' in rv_disasm, rv_disasm
        assert 'and\tx0, x15, #0xff\n' not in rv_disasm, rv_disasm

        for caller, targets in {
            '_in2020_cga_opmode': ('_sysctl_handle_int', '_in2020_cga_event'),
            '_sysctl_cga_parameters': ('_in2020_cga_event', '_in2020_original_parameters'),
            '_proc_prepareexit': ('_in2020_cga_event', '_in2020_configd_exit'),
            '_mach_msg_trap_send': ('_in2020_watchdog_wire', '_ipc_kmsg_send', '_in2020_configd_watchdog_sample'),
            '_in2020_watchdog_wire': ('_proc_selfname', '_ikm_udata'),
            '_in2020_configd_watchdog_sample': ('_thread_call_enter1',),
            '_in2020_configd_watchdog_report': ('_proc_find', '_proc_rele', '_in2020_launchservices_task_report'),
            '_in2020_restore_data': ('_in2020_write_skip_prefs',),
            '_in2020_write_skip_prefs': ('_vn_rdwr', '_vnode_setattr', '_VFS_SYNC'),
            '__ZN9AppleCLCD5startEP9IOService': ('__ZN24IOBufferMemoryDescriptor17inTaskWithOptionsEP4taskjmm',),
            '_sm8250_touch_probe_start': ('_kernel_thread_start',),
            '_sm8250_keys_start': ('_kernel_thread_start',),
        }.items():
            sites = V['branch_sites'](native, caller, include_tail=True)
            for target in targets:
                assert sites.get(target), (caller, target, sorted(sites))
                assert all(BASE['at'](kbytes, a, 4) == BASE['at'](raw_native, a, 4) for a in sites[target])

        parent.verify(active, work, native, kbytes)

        nm_out = subprocess.check_output(['/usr/bin/llvm-nm', native], text=True)
        for sym in (
            'In2020Backlight',
            '_armcpu_core_timer',
            '_armcpu_core_sgi',
            '_sm8250_touch_probe_start',
            '_sm8250_touch_hid_start',
            '_sm8250_keys_start',
            '__ZTV14NativeHidInput',
            '__GLOBAL__sub_I_NativeHidInput.cpp',
        ):
            assert sym in nm_out, f'Missing expected symbol: {sym}'

        P['write_json'](active / 'input-checks.json', dict(
            kernel_sha256=B['sha'](kbytes),
            boot_args=INPUT_BOOT_ARGS,
            hid_bundle=HID_BUNDLE,
            hid_driver_bundle=HID_DRIVER_BUNDLE,
            hid_exec_sha256=HID_EXEC_SHA,
            touch_sensor='sec-s6sy791@48',
            touch_bus='qupv3_se13_i2c (0x00a94000)',
            touch_rails={'digital': 'ldoc1 1800mV', 'analog': 'ldoa13 3008mV'},
            touch_coords='1440x3168',
            physical_keys=['power (PM8150 PON 0x0810)', 'vol_up (PM8150 GPIO6 0x0c510)', 'vol_down (PM8150 GPIO7 0x0c610)'],
            edge_gesture_abi='20H392 IOHIDEventDriver 219 slots, dispatchEvent slot 198',
            watchdog_intact=True,
            migration_retained=True,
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
        hardware_tested=False,
    ))
    print('r193 host verification passed:', after['sha256'])


if __name__ == '__main__':
    actions = {
        'build': partial(
            SCREEN.base.build_restore, STAGE, partial(configure, stage=STAGE),
            SCREEN.parent.launch_source, SCREEN.base.cga.exit_source,
            restore_transform=restore_source,
            provider_transform=SCREEN.base.quiet.provider_source,
            nonce_transform=parent.qsee_source,
            data_bytes=DATA_BYTES, qualify_data=qualify,
        ),
        'package': package_stage,
        'efi': partial(DATA.efi, STAGE),
        'verify': verify_stage,
        'finish': partial(
            finalize, STAGE, 'r191-sm8250-smp4',
            ('r185-qsee-dma', 'r192-in2020-backlight', STAGE),
            output_date=DATE,
        ),
    }
    action, = sys.argv[1:]
    actions[action]()
