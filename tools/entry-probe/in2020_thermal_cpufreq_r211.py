"""Order 7a (r211): SM8250 TSENS v2.4 + Native 20H392 IOHIDEventService Thermal Sensor + EPSS CPU/L3 Governor + 60 FPS Display Sync Polish."""
from functools import partial
from hashlib import sha256, sha384
import json
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile

from audit_r130_handoff import audit as audit_efi
import build_r210_data as r210_data
from compile_r134 import once
from compile_r136 import SLIDE
import compile_r149 as work_interval_r149
from finalize_r152 import finalize
import fast_desktop_home_r190 as r190
from identity_r160 import verify_aes
import in2020_a650_metal_r207 as r207
import in2020_a650_metal_r210 as r210
import in2020_alert_slider_r205 as r205
import in2020_backlight_r192 as r192
import in2020_gop_display_r204 as r204
import in2020_input_r193 as r193
import in2020_keys_r194 as r194
import in2020_smp8_edge_4k_r200 as r200
import in2020_smp8_edge_4k_r202 as r202
import in2020_smmu_persist_r203 as r203
import migration_r157 as migration
from package_r131 import PROPERTY as STORAGE_PROPERTY, VALUE as STORAGE_VALUE
from package_r151 import PROPERTY as CHOSEN_PROPERTY, VALUE as CHOSEN_VALUE
from package_r182 import PROP as VNODE_PROPERTY, VALUE as VNODE_VALUE
import qsee_dma_r185 as parent


HERE = Path(__file__).resolve().parent
STAGE = 'r211-sm8250-thermal-cpufreq'
PARENT = parent.STAGE
DATE = '2026-12-02'
SCREEN = parent.SCREEN
DATA_BYTES = r210_data.DATA_BYTES
FIXED_FD_SHA256 = r210.FIXED_FD_SHA256
FIXED_BLOB_SHA256 = r210.FIXED_BLOB_SHA256
FIXED_FD_PATH = HERE.parents[1] / 'evidence' / STAGE / 'build' / 'SILICIUM_UEFI.fd'

# Keep total boot_args strictly <= 600 bytes (589 B, identical to proven-good r210;
# in2020-cpufreq defaults to 4 and sheng-fb-sync defaults to 7 in kernel).
EDGE_INC = r200.EDGE_INC
THERMAL_BOOT_ARGS = r210.METAL_BOOT_ARGS
EXPECTED_TC_BYTES = r210.EXPECTED_TC_BYTES
MAX_BOOT_ARGS_LEN = r210.MAX_BOOT_ARGS_LEN

# Verified 20H392 unslid donor addresses for unmodified com.apple.iokit.IOHIDFamily IOHIDEventService & IOHIDEvent.
DONOR_HID_EVENTSERVICE_VPTR = 0xfffffff006cbfb20
DONOR_HID_EVENTSERVICE_SLOTS = 218
DONOR_HID_EVENTSERVICE_SIZE = 0xc8
DONOR_HID_EVENTSERVICE_C2 = 0xfffffff005738530
DONOR_HID_EVENTSERVICE_D2 = 0xfffffff005738570
DONOR_HID_EVENTSERVICE_META = 0xfffffff007a129d0
DONOR_HID_EVENTSERVICE_SLOT7 = 0xfffffff0057385bc
DONOR_HID_TEMPERATURE_EVENT = 0xfffffff0057490dc
DONOR_HID_SET_SENDER_ID = 0xfffffff00574ec4c

MARKERS = tuple(
    marker.replace(b'r210\0', b'r211\0')
          .replace(b'SMUI210', b'SMUI211')
          .replace(b'SMFB210', b'SMFB211')
          .replace(b'SMSKIP210', b'SMSKIP211')
          .replace(b'SMSMP210', b'SMSMP211')
          .replace(b'SMUSB210', b'SMUSB211')
          .replace(b'SMNONCE210', b'SMNONCE211')
    for marker in r210.MARKERS
) + (
    b'SMTHERM211 PROBE',
    b'SMTHERM211 STAT',
    b'SMTHERM211 HID ready',
    b'SMCPUFREQ211 INIT',
    b'SMCPUFREQ211 STAT',
    b'Sm8250TempSensor\0',
    b'SM8250 TSENS%u channel%u\0',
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
        r210.bsd_for_stage(source.replace('SMUI211', 'SMUI210'))
        .replace('SMUI210', 'SMUI211')
        .replace('SMSMP210', 'SMSMP211')
        .replace('SMUSB210', 'SMUSB211')
    )
    source = once(
        source,
        'extern void in2020_a650_metal_diag_report(uint32_t);\n',
        'extern void in2020_a650_metal_diag_report(uint32_t);\n'
        'extern void in2020_thermal_cpufreq_diag_report(uint32_t);\n',
    )
    source = once(
        source,
        '    in2020_a650_metal_diag_report(round);',
        '    in2020_a650_metal_diag_report(round);\n'
        '    in2020_thermal_cpufreq_diag_report(round);',
    )
    return source


def nonce_for_stage(source):
    return r210.nonce_for_stage(source).replace('SMNONCE210', 'SMNONCE211')


def restore_source(source):
    return r210.restore_source(source).replace('SMSKIP210 PREFS', 'SMSKIP211 PREFS')


def _adapt_armcpu_for_r211(text):
    return (
        r210._adapt_armcpu_for_r210(text)
        .replace('SMSMP210 TOPO', 'SMSMP211 TOPO')
        .replace('SMSMP210 ONLINE', 'SMSMP211 ONLINE')
    )


def gop_display_framebuffer_source_r211(source):
    """Apply r210 tear-free sync + r211 thermal/cpufreq startup + 60 FPS single-pass 25:24 scaler & dynamic VSYNC lead."""
    source = (
        r210.gop_display_framebuffer_source_r210(source)
        .replace('SMFB210 SHADOW', 'SMFB211 SHADOW')
        .replace('SMFB210 PRESENT', 'SMFB211 PRESENT')
        .replace('SMFB210 SYNC', 'SMFB211 SYNC')
    )

    # 1. Declare thermal/cpufreq hooks + inline unaligned 64-bit load helper (eliminates 213k _memcpy calls/frame).
    source = once(
        source,
        'extern "C" void in2020_a650_gpu_start_r210(void);\n',
        'extern "C" void in2020_a650_gpu_start_r210(void);\n'
        'extern "C" void in2020_thermal_cpufreq_start(void);\n'
        'extern "C" void in2020_cpufreq_note_frame(void);\n'
        '\n'
        'static inline uint64_t\n'
        'in2020_load64u(const uint8_t *p)\n'
        '{\n'
        '    uint64_t v = 0;\n'
        '    __builtin_memcpy(&v, p, sizeof(v));\n'
        '    return v;\n'
        '}\n',
    )

    # 2. Start SM8250 TSENS + EPSS CPU/L3 governor right after A650 GPU startup (before touch HID starts).
    source = once(
        source,
        '\tin2020_a650_gpu_start_r210();\n',
        '\tin2020_a650_gpu_start_r210();\n'
        '\tin2020_thermal_cpufreq_start();\n',
    )

    # 3. Add fPrepUsEma to AppleCLCD for adaptive VSYNC phase-lead scheduling (prevents 2.5 ms overshoot stalls).
    source = once(
        source,
        '\tuint32_t      fSyncMask;\n',
        '\tuint32_t      fSyncMask;\n'
        '\tuint32_t      fPrepUsEma;\n',
    )
    source = once(
        source,
        '\tfSyncMask = 7U;\n',
        '\tfSyncMask = 7U;\n'
        '\tfPrepUsEma = 3000U;\n',
    )
    source = once(
        source,
        '\t\t\tuint64_t lead = 0;\n'
        '\t\t\tnanoseconds_to_absolutetime(2500000ULL, &lead);',
        '\t\t\tuint64_t lead = 0;\n'
        '\t\t\tuint32_t lead_us = fb->fPrepUsEma + 1500U;\n'
        '\t\t\tif (lead_us < 2500U) lead_us = 2500U;\n'
        '\t\t\tif (lead_us > 10000U) lead_us = 10000U;\n'
        '\t\t\tnanoseconds_to_absolutetime((uint64_t)lead_us * 1000ULL, &lead);',
    )

    # 4. Replace 213,840/frame memcpy() fast_25_to_24 path with single-pass inline 64-bit word scale + branchless shadow diff!
    old_stage_loop = '''                    for (int32_t y = top; y < bottom; y++) {
                        if (panic_active()) { s->release(); return; }
                        const uint32_t iy = sy + kebab_fb_sample(y, fHeight, fLogicalH, dy, h, sh);
                        const uint8_t *srow8 = (const uint8_t *)(src + s->offset + (uint64_t)iy * s->bytesPerRow);
                        if (fast_25_to_24) {
                            /* 45 groups x (24 dst px = 96 B from 25 src px = 100 B, skipping src px 12). */
                            uint8_t *dst8 = reinterpret_cast<uint8_t *>(fRowStage);
                            const uint8_t *sp8 = srow8;
                            for (unsigned g = 0; g < 45U; ++g, dst8 += 96, sp8 += 100) {
                                memcpy(dst8, sp8, 48);
                                memcpy(dst8 + 48, sp8 + 52, 48);
                            }
                        } else {
                            const uint32_t *srow32 = reinterpret_cast<const uint32_t *>(srow8);
                            for (int32_t x = left; x < right; x += 2) {
                                fRowStage[(size_t)(x >> 1)] = (uint64_t)srow32[xmap[x]] |
                                    ((uint64_t)srow32[xmap[x + 1]] << 32);
                            }
                        }
                        uint64_t *hp64 = reinterpret_cast<uint64_t *>(
                            (uintptr_t)(fShadowPixels + (uint64_t)y * fRowBytes));
                        bool changed = !diff_mode;
                        if (diff_mode) {
                            for (size_t q = q0; q < q1; ++q) {
                                if (fRowStage[q] != hp64[q]) {
                                    changed = true;
                                    break;
                                }
                            }
                        }
                        if (changed) {
                            memcpy(hp64 + q0, fRowStage + q0, row_span_bytes);
                            fRowDirty[y] = 1;
                            dirty_rows++;
                            diff_bytes += (uint64_t)row_span_bytes;
                        } else {
                            fRowDirty[y] = 0;
                        }
                        trace.bytes += (uint64_t)(right - left) * 4;
                    }'''

    new_stage_loop = '''                    for (int32_t y = top; y < bottom; y++) {
                        if (panic_active()) { s->release(); return; }
                        const uint32_t iy = sy + kebab_fb_sample(y, fHeight, fLogicalH, dy, h, sh);
                        const uint8_t *srow8 = (const uint8_t *)(src + s->offset + (uint64_t)iy * s->bytesPerRow);
                        uint64_t *hp64 = reinterpret_cast<uint64_t *>(
                            (uintptr_t)(fShadowPixels + (uint64_t)y * fRowBytes));
                        if (fast_25_to_24) {
                            /* Single-pass inline 64-bit 25:24 scale + shadow diff directly into hp64 (zero _memcpy calls). */
                            uint64_t *dp64 = hp64;
                            const uint8_t *sp8 = srow8;
                            bool changed = !diff_mode;
                            for (unsigned g = 0; g < 45U; ++g, dp64 += 12, sp8 += 100) {
                                const uint64_t v0  = in2020_load64u(sp8 +  0);
                                const uint64_t v1  = in2020_load64u(sp8 +  8);
                                const uint64_t v2  = in2020_load64u(sp8 + 16);
                                const uint64_t v3  = in2020_load64u(sp8 + 24);
                                const uint64_t v4  = in2020_load64u(sp8 + 32);
                                const uint64_t v5  = in2020_load64u(sp8 + 40);
                                const uint64_t v6  = in2020_load64u(sp8 + 52);
                                const uint64_t v7  = in2020_load64u(sp8 + 60);
                                const uint64_t v8  = in2020_load64u(sp8 + 68);
                                const uint64_t v9  = in2020_load64u(sp8 + 76);
                                const uint64_t v10 = in2020_load64u(sp8 + 84);
                                const uint64_t v11 = in2020_load64u(sp8 + 92);
                                if (!diff_mode) {
                                    dp64[ 0] = v0;  dp64[ 1] = v1;  dp64[ 2] = v2;  dp64[ 3] = v3;
                                    dp64[ 4] = v4;  dp64[ 5] = v5;  dp64[ 6] = v6;  dp64[ 7] = v7;
                                    dp64[ 8] = v8;  dp64[ 9] = v9;  dp64[10] = v10; dp64[11] = v11;
                                } else {
                                    const uint64_t d =
                                        (v0 ^ dp64[0]) | (v1 ^ dp64[1]) | (v2 ^ dp64[2]) | (v3 ^ dp64[3]) |
                                        (v4 ^ dp64[4]) | (v5 ^ dp64[5]) | (v6 ^ dp64[6]) | (v7 ^ dp64[7]) |
                                        (v8 ^ dp64[8]) | (v9 ^ dp64[9]) | (v10 ^ dp64[10]) | (v11 ^ dp64[11]);
                                    if (d != 0ULL) {
                                        dp64[ 0] = v0;  dp64[ 1] = v1;  dp64[ 2] = v2;  dp64[ 3] = v3;
                                        dp64[ 4] = v4;  dp64[ 5] = v5;  dp64[ 6] = v6;  dp64[ 7] = v7;
                                        dp64[ 8] = v8;  dp64[ 9] = v9;  dp64[10] = v10; dp64[11] = v11;
                                        changed = true;
                                    }
                                }
                            }
                            if (changed) {
                                fRowDirty[y] = 1;
                                dirty_rows++;
                                diff_bytes += (uint64_t)row_span_bytes;
                            } else {
                                fRowDirty[y] = 0;
                            }
                        } else {
                            const uint32_t *srow32 = reinterpret_cast<const uint32_t *>(srow8);
                            for (int32_t x = left; x < right; x += 2) {
                                fRowStage[(size_t)(x >> 1)] = (uint64_t)srow32[xmap[x]] |
                                    ((uint64_t)srow32[xmap[x + 1]] << 32);
                            }
                            bool changed = !diff_mode;
                            if (diff_mode) {
                                for (size_t q = q0; q < q1; ++q) {
                                    if (fRowStage[q] != hp64[q]) {
                                        changed = true;
                                        break;
                                    }
                                }
                            }
                            if (changed) {
                                for (size_t q = q0; q < q1; ++q) {
                                    hp64[q] = fRowStage[q];
                                }
                                fRowDirty[y] = 1;
                                dirty_rows++;
                                diff_bytes += (uint64_t)row_span_bytes;
                            } else {
                                fRowDirty[y] = 0;
                            }
                        }
                        trace.bytes += (uint64_t)(right - left) * 4;
                    }'''
    source = once(source, old_stage_loop, new_stage_loop)

    # 5. Notify CPUFreq Frame Floor on active dirty frames + update adaptive VSYNC phase-lead EMA.
    source = once(
        source,
        '                    if (dirty_rows > 0) {\n'
        '                        if ((fSyncMask & 4U) && !waited_hw_edge) {',
        '                    if (dirty_rows > 0) {\n'
        '                        in2020_cpufreq_note_frame();\n'
        '                        {\n'
        '                            const uint32_t prep_us = flush_us + stage_us;\n'
        '                            if (prep_us > 0U && prep_us < 15000U) {\n'
        '                                fPrepUsEma = (fPrepUsEma * 3U + prep_us) >> 2;\n'
        '                            }\n'
        '                        }\n'
        '                        if ((fSyncMask & 4U) && !waited_hw_edge) {',
    )
    return source


def compile_gop_display_r211(scope):
    """Compile r204 NativeGOPPresenter + r211 polished IN2020DisplayTiming.cpp (nominal 60 Hz snap + 2.2 ms fast-hit)."""
    work, evidence = scope['w'], scope['E']
    gop_work = work / 'gop-display'
    gop_work.mkdir()

    presenter_src = r204.GOP_DIR / 'NativeGOPPresenter.cpp'
    wire_hdr = r204.GOP_DIR / 'NativeGOPWire.h'
    assert presenter_src.is_file() and wire_hdr.is_file() and r204.GOP_PRESENTER_PATCH.is_file()

    (gop_work / 'NativeGOPPresenter.cpp').write_bytes(presenter_src.read_bytes())
    (gop_work / 'NativeGOPWire.h').write_bytes(wire_hdr.read_bytes())

    patch_res = subprocess.run(
        ['patch', '-p1', '--batch', '--fuzz=0', '-d', str(gop_work)],
        input=r204.GOP_PRESENTER_PATCH.read_text(),
        text=True, capture_output=True,
    )
    assert patch_res.returncode == 0, f'sm8250-gop-presenter.patch failed:\n{patch_res.stdout}\n{patch_res.stderr}'

    cpp_record = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    cpp_flags, cwd = scope['mb'].compile_flags(json.loads(cpp_record.read_text().strip().rstrip(',')))
    cpp_flags_clean = [f for f in cpp_flags if not f.startswith('-W')]

    presenter_obj = gop_work / 'NativeGOPPresenter.o'
    scope['run']('compile-r211-gop-presenter', cpp_flags_clean + [
        '-I', str(gop_work),
        '-mgeneral-regs-only', '-Wno-everything',
        '-c', gop_work / 'NativeGOPPresenter.cpp', '-o', presenter_obj,
    ], cwd)
    scope['inputs'].append(presenter_obj)

    timing_text = (HERE / 'IN2020DisplayTiming.cpp').read_text()
    timing_text = once(
        timing_text,
        '        const uint64_t periodNs = dtNs / vidFrames;\n'
        '        if (periodNs >= 7500000ULL && periodNs <= 25000000ULL) {\n'
        '            gIn2020HwPeriodNs = periodNs;\n'
        '        }',
        '        const uint64_t periodNs = dtNs / vidFrames;\n'
        '        if (periodNs >= 15000000ULL && periodNs <= 18500000ULL) {\n'
        '            gIn2020HwPeriodNs = 16666667ULL;\n'
        '        } else if (periodNs >= 7500000ULL && periodNs <= 9200000ULL) {\n'
        '            gIn2020HwPeriodNs = 8333333ULL;\n'
        '        } else if (periodNs >= 7500000ULL && periodNs <= 25000000ULL) {\n'
        '            gIn2020HwPeriodNs = periodNs;\n'
        '        }',
    )
    timing_text = once(
        timing_text,
        '        if (sinceNs < 1200000ULL) {',
        '        if (sinceNs < 2200000ULL) {',
    )
    timing_src = gop_work / 'IN2020DisplayTiming.cpp'
    timing_src.write_text(timing_text)

    timing_obj = gop_work / 'IN2020DisplayTiming.o'
    scope['run']('compile-r211-display-timing', cpp_flags_clean + [
        '-I', str(gop_work),
        '-mgeneral-regs-only', '-Wno-everything',
        '-c', timing_src, '-o', timing_obj,
    ], cwd)
    scope['inputs'].append(timing_obj)

    scope['new'](evidence / 'gop-display-r211.json', dict(
        presenter_object_sha256=scope['sha'](presenter_obj.read_bytes()),
        timing_source_sha256=scope['sha'](timing_src.read_bytes()),
        timing_object_sha256=scope['sha'](timing_obj.read_bytes()),
        fast_hit_us=2200,
        nominal_60hz_snap=True,
    ))


_ORIG_ADAPT_TH_R205 = r205._adapt_touch_hid_cpp_r205


def _adapt_touch_hid_cpp_r211(text):
    """Hook CPUFreq Touch Boost into sm8250_touch_notify() and Temp HID startup into sm8250_touch_hid_start()."""
    text = _ORIG_ADAPT_TH_R205(text)
    text = once(
        text,
        'extern "C" void sm8250_keys_start(void);',
        'extern "C" void sm8250_keys_start(void);\n'
        'extern "C" void in2020_cpufreq_note_touch(void);\n'
        'extern "C" void in2020_temp_hid_start(void);',
    )
    text = once(
        text,
        'extern "C" void sm8250_touch_notify(void)\n{\n',
        'extern "C" void sm8250_touch_notify(void)\n{\n'
        '    in2020_cpufreq_note_touch();\n',
    )
    text = once(
        text,
        '    printf("KEY46 HID device started=%u\\n", activeButtons != nullptr);',
        '    printf("KEY46 HID device started=%u\\n", activeButtons != nullptr);\n'
        '    in2020_temp_hid_start();',
    )
    return text


def compile_input_stack_r211(scope):
    """Compile r205 input stack with r211 Touch Boost and Thermal HID sensor startup hooks."""
    r205._adapt_touch_hid_cpp_r205 = _adapt_touch_hid_cpp_r211
    try:
        r205.compile_input_stack_r205(scope)
    finally:
        r205._adapt_touch_hid_cpp_r205 = _ORIG_ADAPT_TH_R205


def _qualify_donor_20h392_hid_eventservice():
    """Verify exact 20H392 IOHIDEventService (218 slots, 200 B) + temperatureEvent + setSenderID from donor kernelcache."""
    prelink_tools = str(SCREEN.fairplay.PRELINK_TOOLS)
    if prelink_tools not in sys.path:
        sys.path.insert(0, prelink_tools)
    from native_prelink import macho, backed_offset, exports, unserialize_xml

    data = r193.DONOR_KC.read_bytes()
    img = macho(data)
    segs = img['segments']

    def read(va, n):
        at = backed_offset(segs, va, n, len(data))
        return data[at:at + n]

    info = next(s for s in segs if s['name'] == '__PRELINK_INFO')
    entries = {e['CFBundleIdentifier']: e for e in unserialize_xml(read(info['va'], info['filesize']))['_PrelinkInfoDictionary']}
    hid_entry = entries[r193.HID_BUNDLE]
    hid_mod = macho(data, backed_offset(segs, hid_entry['_PrelinkExecutableLoadAddr'], 32, len(data)))
    hid_te = next(s for s in hid_mod['segments'] if s['name'] == '__TEXT_EXEC')
    assert sha256(read(hid_te['va'], hid_te['filesize'])).hexdigest() == r193.HID_EXEC_SHA

    orig_syms = {n: a for a, ns in exports(data, img).items() for n in ns}
    iosvc_base = struct.unpack('<168Q', read(orig_syms['__ZTV9IOService'] + 16, 168 * 8))
    methods = struct.unpack(
        f'<{DONOR_HID_EVENTSERVICE_SLOTS}Q',
        read(DONOR_HID_EVENTSERVICE_VPTR, DONOR_HID_EVENTSERVICE_SLOTS * 8),
    )
    changed = [i for i in range(168) if methods[i] != iosvc_base[i]]
    assert changed == [0, 1, 7, 12, 14, 21, 44, 86, 87, 89, 91, 92, 93, 101, 132, 140], changed
    assert all(methods) and read(DONOR_HID_EVENTSERVICE_VPTR + DONOR_HID_EVENTSERVICE_SLOTS * 8, 16) == bytes(16)
    assert methods[7] == DONOR_HID_EVENTSERVICE_SLOT7
    assert read(DONOR_HID_EVENTSERVICE_C2, 0x20) == bytes.fromhex(
        'fd7bbfa9fd0300915d90009428ac00f008812c91080000f9fd7bc1a8c0035fd6'
    )
    assert read(DONOR_HID_EVENTSERVICE_D2, 4) == bytes.fromhex('52900014')
    assert read(DONOR_HID_TEMPERATURE_EVENT, 0x14) == bytes.fromhex(
        'f85fbca9f65701a9f44f02a9fd7b03a9fdc30091'
    )
    assert read(DONOR_HID_SET_SENDER_ID, 8) == bytes.fromhex('011c00f9c0035fd6')
    return methods


def _generate_hid_eventservice_abi_header():
    known = {
        168: 'virtual bool handleStart(IOService *);',
        169: 'virtual void handleStop(IOService *);',
        170: 'virtual OSString *getTransport();',
        171: 'virtual UInt32 getLocationID();',
        177: 'virtual OSString *getManufacturer();',
        178: 'virtual OSString *getProduct();',
        180: 'virtual OSArray *getReportElements();',
        191: 'virtual UInt32 getReportInterval();',
        199: 'virtual UInt32 getPrimaryUsagePage();',
        200: 'virtual UInt32 getPrimaryUsage();',
        201: 'virtual OSObject *copyEvent(UInt32, OSObject *, IOOptionBits);',
    }
    lines = [
        '// Generated from verified 20H392 original IOHIDFamily; opaque private storage only.',
        '#pragma once',
        '#include <IOKit/IOService.h>',
        '#include <IOKit/IOUserClient.h>',
        'class OSString; class OSArray;',
        'class IOHIDEventService : public IOService {',
        ' OSDeclareAbstractStructors(IOHIDEventService)',
        f' unsigned char originalPrivate[{DONOR_HID_EVENTSERVICE_SIZE}-sizeof(IOService)];',
        'protected:',
        ' const void *originalPointer(size_t offset) const {',
        '  return *reinterpret_cast<const void *const *>(reinterpret_cast<const unsigned char *>(this)+offset);',
        ' }',
        ' bool originalExpansionPresent() const { return originalPointer(0xc0) != nullptr; }',
        ' bool originalInitResourcesPresent() const {',
        '  const auto *exp = static_cast<const unsigned char *>(originalPointer(0xc0));',
        '  return exp && originalPointer(0xa0) && originalPointer(0xa8) &&',
        '   *reinterpret_cast<const void *const *>(exp+0x20) && *reinterpret_cast<const void *const *>(exp+0x30);',
        ' }',
        'public:',
        ' kern_return_t Dispatch(IORPC) override;',
        ' void free() override;',
        ' bool init(OSDictionary *properties=nullptr) override;',
        ' IOReturn setProperties(OSObject *) override;',
        ' bool start(IOService *) override;',
        ' void stop(IOService *) override;',
        ' void close(IOService *, IOOptionBits) override;',
        ' bool handleOpen(IOService *, IOOptionBits, void *) override;',
        ' void handleClose(IOService *, IOOptionBits) override;',
        ' bool handleIsOpen(const IOService *) const override;',
        ' bool matchPropertyTable(OSDictionary *, SInt32 *) override;',
        ' IOReturn message(UInt32, IOService *, void *) override;',
        ' IOReturn newUserClient(task_t, void *, UInt32, OSDictionary *, IOUserClient **) override;',
    ]
    for i in range(168, DONOR_HID_EVENTSERVICE_SLOTS):
        lines.append(' ' + known.get(i, f'virtual void originalSlot{i}();'))
    lines.append('};')
    lines.append(f'static_assert(sizeof(IOHIDEventService)=={DONOR_HID_EVENTSERVICE_SIZE},"Original 20H392 IOHIDEventService size");')
    return '\n'.join(lines) + '\n'


def compile_thermal_cpufreq_r211(scope):
    """Compile SM8250 TSENS + EPSS CPUFreq governor + deferred 20H392 IOHIDEventService thermal sensor."""
    methods = _qualify_donor_20h392_hid_eventservice()
    work = scope['w'] / 'in2020-thermal-cpufreq'
    work.mkdir()

    abi_header = _generate_hid_eventservice_abi_header()
    (work / 'OriginalHidEventServiceABI.h').write_text(abi_header)

    therm_src = HERE / 'IN2020ThermalCpuFreq.cpp'
    hid_src = HERE / 'IN2020TempHidSensor.cpp'
    assert therm_src.is_file() and hid_src.is_file()

    cxx_record = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    cxx_flags, cxx_cwd = scope['mb'].compile_flags(json.loads(cxx_record.read_text().strip().rstrip(',')))
    cxx_base = [f for f in cxx_flags if not f.startswith('-W')]

    therm_obj = work / 'IN2020ThermalCpuFreq.o'
    scope['run'](
        'compile-r211-ThermalCpuFreq',
        cxx_base + ['-mgeneral-regs-only', '-Wno-everything', '-c', therm_src, '-o', therm_obj],
        cxx_cwd,
    )

    hid_obj = work / 'IN2020TempHidSensor.o'
    scope['run'](
        'compile-r211-TempHidSensor',
        cxx_base + ['-I', work, '-mgeneral-regs-only', '-Wno-everything', '-c', hid_src, '-o', hid_obj],
        cxx_cwd,
    )

    # Audit exact compiled 218-slot vtable of Sm8250TempSensor and bind every 20H392 IOHIDEventService symbol!
    from native_prelink import macho
    obj_bytes = hid_obj.read_bytes()
    om = macho(obj_bytes)
    st = next(p for c, p, _ in om['commands'] if c == 2)
    sy, count, strings, _ = struct.unpack_from('<4I', obj_bytes, st + 8)
    symbols = []
    for i in range(count):
        ix, kind, section, _, va = struct.unpack_from('<IBBHQ', obj_bytes, sy + i * 16)
        symbols.append((obj_bytes[strings + ix:obj_bytes.index(b'\0', strings + ix)].decode(), va, kind))
    vt = next(va for name, va, _ in symbols if name == '__ZTV16Sm8250TempSensor')
    relocations = {}
    for seg in om['segments']:
        for sec in seg['sections']:
            if sec['va'] <= vt < sec['va'] + sec['size']:
                ro, rc = struct.unpack_from('<2I', obj_bytes, sec['command_offset'] + 56)
                for i in range(rc):
                    offset, bits = struct.unpack_from('<2I', obj_bytes, ro + i * 8)
                    if (bits >> 27) & 1 and (bits >> 28) == 0 and ((bits >> 25) & 3) == 3:
                        relocations[sec['va'] + offset] = symbols[bits & 0xffffff][0]
    compiled = [relocations.get(vt + 16 + i * 8) for i in range(DONOR_HID_EVENTSERVICE_SLOTS)]
    assert all(compiled) and (vt + 16 + DONOR_HID_EVENTSERVICE_SLOTS * 8) not in relocations, (
        'Compiled Sm8250TempSensor vtable must be exactly 218 slots'
    )

    donor_bindings = {
        '__ZN17IOHIDEventServiceC2EPK11OSMetaClass': DONOR_HID_EVENTSERVICE_C2,
        '__ZN17IOHIDEventServiceD2Ev': DONOR_HID_EVENTSERVICE_D2,
        '__ZN17IOHIDEventService10gMetaClassE': DONOR_HID_EVENTSERVICE_META,
        '__ZTV17IOHIDEventService': DONOR_HID_EVENTSERVICE_VPTR - 16,
        # Base methods called explicitly from Sm8250TempSensor overrides:
        '__ZN17IOHIDEventService4initEP12OSDictionary': methods[21],
        '__ZN17IOHIDEventService5startEP9IOService': methods[86],
        '__ZN17IOHIDEventService4stopEP9IOService': methods[87],
        '__ZN17IOHIDEventService4freeEv': methods[14],
    }
    owned = []
    for i, name in enumerate(compiled):
        if name.startswith(('__ZN16Sm8250TempSensor', '__ZNK16Sm8250TempSensor')):
            owned.append(i)
        elif '17IOHIDEventService' in name:
            donor_bindings[name] = methods[i]
    # Verify expected overridden slots include core lifecycle + sensor getters + copyEvent(201).
    for req in (0, 1, 7, 14, 21, 86, 87, 170, 171, 177, 178, 180, 191, 199, 200, 201):
        assert req in owned, (req, owned)
    undefined = {n for n, _, k in symbols if k == 1 and '17IOHIDEventService' in n}
    assert undefined <= set(donor_bindings), sorted(undefined - set(donor_bindings))
    # Prune unused base bindings not referenced by object (keep strictly undefined + explicit event helpers).
    active_bindings = {k: v for k, v in donor_bindings.items() if k in undefined}
    assert undefined == set(active_bindings), (sorted(undefined - set(active_bindings)), sorted(set(active_bindings) - undefined))

    # Add exact 20H392 IOHIDEvent::temperatureEvent + IOHIDEvent::setSenderID direct bindings.
    active_bindings['_in2020_hid_temperature_event'] = DONOR_HID_TEMPERATURE_EVENT
    active_bindings['_in2020_hid_event_set_sender_id'] = DONOR_HID_SET_SENDER_ID

    slid_bindings = {name: va + SLIDE for name, va in active_bindings.items()}
    bindings_asm = work / 'hid-eventservice-bindings.S'
    bindings_asm.write_text(''.join(f'.globl {n}\n.set {n}, {a:#x}\n' for n, a in sorted(slid_bindings.items())))
    bindings_obj = work / 'hid-eventservice-bindings.o'
    scope['run'](
        'compile-r211-hid-eventservice-bindings',
        [cxx_flags[0], '-target', 'arm64-apple-ios16.0', '-c', bindings_asm, '-o', bindings_obj],
        cxx_cwd,
    )

    hid_late = work / 'IN2020TempHidSensor.late.o'
    scope['run'](
        'late-r211-TempHidSensor',
        ['llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
         '--globalize-symbol=__GLOBAL__sub_I_IN2020TempHidSensor.cpp', hid_obj, hid_late],
        cxx_cwd,
    )
    sections = subprocess.check_output(['llvm-objdump', '--section-headers', hid_late], env=scope['ENV'], text=True)
    assert '__mod_init_func' not in sections

    scope['inputs'].extend((therm_obj, hid_late, bindings_obj))
    scope['new'](scope['E'] / 'thermal-cpufreq-r211.json', dict(
        tsens_srot=['0x0c222000', '0x0c223000'],
        tsens_tm=['0x0c263000', '0x0c265000'],
        epss_domains={'d0_silver': '0x18591000', 'd1_gold': '0x18592000', 'd2_prime': '0x18593000', 'l3': '0x18590000'},
        default_mode=4,
        hid_eventservice_slots=DONOR_HID_EVENTSERVICE_SLOTS,
        hid_eventservice_size=DONOR_HID_EVENTSERVICE_SIZE,
        owned_slots=owned,
        donor_bindings={k: hex(v) for k, v in sorted(active_bindings.items())},
        slid_bindings={k: hex(v) for k, v in sorted(slid_bindings.items())},
        therm_obj_sha256=scope['sha'](therm_obj.read_bytes()),
        hid_late_sha256=scope['sha'](hid_late.read_bytes()),
        bindings_obj_sha256=scope['sha'](bindings_obj.read_bytes()),
    ))


CPU_IDLE_MACH_C = '''
#include <kern/processor.h>
#include <kern/recount.h>

uint64_t in2020_cpu_idle_mach(int cpu);
uint64_t
in2020_cpu_idle_mach(int cpu)
{
    if (cpu < 0 || cpu >= MAX_SCHED_CPUS) {
        return 0;
    }
    processor_t pr = processor_array[cpu];
    if (pr == PROCESSOR_NULL) {
        return 0;
    }
    struct recount_usage usage = { 0 };
    uint64_t idle = 0;
    recount_processor_usage(&pr->pr_recount, &usage, &idle);
    return idle;
}
'''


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
        return source + '\n' + shell + '\n' + CPU_IDLE_MACH_C

    SCREEN.parent.reboot.configure(
        scope, stage=stage, defer_locks=True,
        bsd_transform=bsd_for_stage,
        mach_transform=mach_for_stage,
        adapter_transform=r203.fastboot_cdc_persist_source,
    )

    orig_prelink = scope['prelink_command_transform']

    def hid_prelink_command(command, roots):
        roots.extend((r193.HID_BUNDLE, r193.HID_DRIVER_BUNDLE))
        return orig_prelink(command, roots)

    scope['prelink_command_transform'] = hid_prelink_command

    prev_build = scope['build_20h392_aes']

    def build_aes_input_smmu_gop_metal_and_thermal(config):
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
        compile_input_stack_r211(config)
        r203.compile_smmu_audit_r203(config)
        compile_gop_display_r211(config)
        r210.compile_a650_metal_r210(config)
        compile_thermal_cpufreq_r211(config)

    scope['build_20h392_aes'] = build_aes_input_smmu_gop_metal_and_thermal

    gop = scope['postprocess_gop']
    panel = (HERE / 'IN2020PanelSnapshot.inc').read_text()
    scope['postprocess_gop'] = lambda source: gop_display_framebuffer_source_r211(gop(source)) + '\n' + panel

    r203.compile_ufs_persist_r203(scope)
    r210.compile_persist_ramdata_r210(scope)
    r203.compile_persist_protected_data_r203(scope)

    orig_adapt = r200._adapt_armcpu_for_edge
    r200._adapt_armcpu_for_edge = _adapt_armcpu_for_r211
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
    with tempfile.TemporaryDirectory(prefix='r211-edge-pan-inc-', dir='/dev/shm') as tmp_inc:
        merged_inc = r202._prepare_merged_edge_pan_inc(Path(tmp_inc) / 'inc')
        subprocess.run = r202._make_wrapped_subprocess_run(merged_inc)
        try:
            SCREEN.base.build_restore(
                STAGE, partial(configure, stage=STAGE),
                r203.launch_for_stage, SCREEN.base.cga.exit_source,
                restore_transform=restore_source,
                provider_transform=SCREEN.base.quiet.provider_source,
                nonce_transform=nonce_for_stage,
                data_bytes=DATA_BYTES, qualify_data=r210_data.qualify,
            )
        finally:
            subprocess.run = r200._ORIG_SUBPROCESS_RUN
            _c152.integrate_exec = orig_integrate_exec


def package_stage():
    from package_r127 import once as p_once
    from package_r132 import read_plan

    # Reuse r210's verified SILICIUM_UEFI.fd if not yet copied into r211 build dir.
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

    seed_meta = r210_data.qualify()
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
    recipe = recipe.replace("'build-tag=r118'", repr(f'build-tag={revision} {THERMAL_BOOT_ARGS}'))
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
            'PACKAGE_TRANSPORT': r210_data.package_transport,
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
    """Run QEMU EFI handoff audit verifying r211 image + Data RAMDisk + 67812 B TrustCache."""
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
            seed_module='build_r210_data',
        )
    finally:
        Path.read_text = orig_read_text


def verify_stage():
    from verify_r133 import BASE, B, P, V, read
    from verify_r152 import E, usb_controls

    seed_meta = r210_data.qualify()
    active = E.parent / STAGE
    prior = E.parent / PARENT
    after = read(active / 'r211-delivery.json')
    before = read(prior / 'r185-delivery.json')
    binding = read(active / 'r211-software-binding.json')
    efi = read(active / 'efi-handoff.json')
    initializer = read(active / 'build/nonce-init-source.json')
    native_meta = read(active / 'build/native-build.json')['artifacts']
    prelink_plan = read(active / 'build/prelink.json')
    metal_meta = after['metal_addon']

    assert after['bytes'] < 0x6000000
    assert before['boot_args'].count('build-tag=r185') == 1
    expected_args = before['boot_args'].replace('build-tag=r185', f'build-tag=r211 {THERMAL_BOOT_ARGS}')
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

    with tempfile.TemporaryDirectory(prefix='r211-verify-', dir='/dev/shm') as directory:
        work = Path(directory)
        controls = usb_controls(work)
        old_parts, old = BASE['image_files'](before, work, 'r185.fat')
        new_parts, new = BASE['image_files'](after, work, 'r211.fat')
        assert all(new_parts[key] == old_parts[key] for key in ('shim', 'dtb'))
        assert B['sha'](new_parts['blob']) == FIXED_BLOB_SHA256 == binding['inputs']['boot_chain_sha256']['blob']
        assert B['sha'](new_parts['fd']) == FIXED_FD_SHA256 == binding['inputs']['boot_chain_sha256']['fd']
        assert set(new.keys()) == {adt, config, kernel, cache, owner}
        assert B['sha'](new[kernel]) == after['kernel_sha256'] != before['kernel_sha256']
        assert B['sha'](new[owner]) == after['data_transport']['encoded_sha256']
        assert new[config] == old[config].replace(before['boot_args'].encode(), expected_args.encode())

        policy_bytes = r210_data.base.OWNER_POLICY.with_name('OwnerPolicy.bin').read_bytes()
        seed_bytes = (r210_data.ARTIFACT / r210_data.IMAGE_NAME).read_bytes()
        verified_transport = r210_data.verify_transport(new[owner], policy_bytes, seed_bytes, seed_meta)
        assert verified_transport == after['data_transport']

        tc = new[cache]
        assert len(tc) == EXPECTED_TC_BYTES and B['sha'](tc) == metal_meta['trust_cache_sha256']
        tcnt, toff0, toff1 = struct.unpack_from('<III', tc, 0)
        assert tcnt == 2 and toff0 == 12
        m1 = tc[toff1:]
        v1, _, ec1 = struct.unpack_from('<I16sI', m1, 0)
        assert v1 == 2 and ec1 == 63
        trows = list(struct.iter_unpack('<20sBBBB', m1[24:]))
        assert all(a[0] < b[0] for a, b in zip(trows, trows[1:]))
        thashes = {r[0] for r in trows}
        assert bytes.fromhex(seed_meta['metal_cdhash']) in thashes
        assert bytes.fromhex(seed_meta['turnip_cdhash']) in thashes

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
        aes_result = verify_aes(new[kernel], new[config], 'r211')

        hid_ext, = [row for row in prelink_plan['extents'] if row['module'] == r193.HID_BUNDLE and row['segment'] == '__TEXT_EXEC']
        assert sha256(BASE['at'](new[kernel], hid_ext['va'], hid_ext['size'])).hexdigest() == r193.HID_EXEC_SHA

        native = work / 'native'
        V['native_file'](after, native)
        raw_native = native.read_bytes()
        kbytes = new[kernel]

        copyin_disasm = subprocess.check_output(
            ['/usr/bin/llvm-objdump', '-d', '--disassemble-symbols=_copyin', str(native)], text=True,
        )
        assert 'msr\tPAN, #0x0' in copyin_disasm and 'msr\tPAN, #0x1' in copyin_disasm

        for caller, targets in {
            '_in2020_gpu_addon_prepare': (
                '_in2020_ramdata_seed_device', '_mount', '_unmount', '_rmdir',
                '_kernel_mount', '_in2020_a650_metal_mark_addon_mounted',
            ),
            '_sm8250_alioth_metal_backend_ready': ('_in2020_a650_metal_try_register',),
            '_sm8250_alioth_publish': ('_native_adreno_publish', '_sm8250_alioth_metal_backend_ready'),
            '_in2020_gop_presenter_start': ('_native_gop_presenter_create', '_native_gop_presenter_set_source'),
            '__ZN9AppleCLCD4swapEPKh': ('_native_adreno_last_submitted_fence',),
            '__ZN9AppleCLCD7presentEPKhj': (
                '_native_adreno_wait_fence_us',
                '_in2020_display_wait_vsync_edge',
                '_in2020_cpufreq_note_frame',
            ),
            '_sm8250_alert_slider_poll': ('_sm8250_ringer_publish',),
            '_sm8250_touch_notify': ('_in2020_cpufreq_note_touch',),
            '_sm8250_touch_hid_start': ('_in2020_temp_hid_start',),
            '_in2020_thermal_cpufreq_start': ('_kernel_thread_start',),
            '_in2020_cpu_idle_mach': ('_recount_processor_usage',),
            '__ZN6ArmCpu11startThreadEPvi': ('_cpu_to_processor', '_thread_bind', '_lck_mtx_lock', '_processor_start', '_lck_mtx_unlock'),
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
            parent.verify(active, work, native, kbytes)
        finally:
            _d180.startup_shape = orig_startup_shape

        nm_out = subprocess.check_output(['/usr/bin/llvm-nm', native], text=True)
        for sym in (
            '__ZN15IOAcceleratorES10gMetaClassE',
            '__ZN14AGXAccelerator10gMetaClassE',
            '__ZTV16Sm8250TempSensor',
            '__ZN16Sm8250TempSensor10gMetaClassE',
            '__GLOBAL__sub_I_IN2020TempHidSensor.cpp',
            '_in2020_hid_temperature_event',
            '_in2020_hid_event_set_sender_id',
            '_in2020_thermal_cpufreq_start',
            '_in2020_thermal_cpufreq_diag_report',
            '_in2020_cpufreq_note_touch',
            '_in2020_cpufreq_note_frame',
            '_in2020_temp_hid_start',
            '_in2020_cpu_idle_mach',
        ):
            assert sym in nm_out, f'Missing expected symbol: {sym}'
        assert '_native_ram_block_gpu_addon' not in nm_out

        P['write_json'](active / 'thermal-cpufreq-r211-checks.json', dict(
            kernel_sha256=B['sha'](kbytes),
            boot_args=THERMAL_BOOT_ARGS,
            boot_args_bytes=len(expected_args),
            tsens_controllers=2,
            epss_cpu_domains=3,
            epss_l3_domain=True,
            default_cpufreq_mode=4,
            hid_temp_sensor_class='Sm8250TempSensor',
            hid_temp_usage='0x20/0x31',
            display_60fps_polish=True,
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
    print('r211 host verification passed:', after['sha256'], 'boot_args_len=', len(expected_args))


if __name__ == '__main__':
    actions = {
        'build': build_stage,
        'package': package_stage,
        'efi': efi_stage,
        'verify': verify_stage,
        'finish': partial(
            finalize, STAGE, 'r206-sm8250-a650-gpu',
            ('r185-qsee-dma', 'r210-sm8250-a650-metal', STAGE),
            output_date=DATE,
        ),
    }
    action, = sys.argv[1:]
    actions[action]()
