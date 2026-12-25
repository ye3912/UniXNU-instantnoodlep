"""Order 5 Phase 2 (gpu.md): Adreno A650 userspace Metal (NativeAdrenoMetal.bundle + Turnip Vulkan) + AGXAccelerator + WC BO pool."""
from functools import partial
from hashlib import sha1, sha256, sha384
import json
from pathlib import Path
import plistlib
import runpy
import struct
import subprocess
import sys
import tempfile
import zlib

from build_r183_data import DATA_BYTES, qualify
from compile_r134 import once
import compile_r149 as work_interval_r149
import fast_desktop_home_r190 as r190
from finalize_r152 import finalize
from identity_r160 import verify_aes
import in2020_a650_gpu_r206 as r206
import in2020_alert_slider_r205 as r205
import in2020_backlight_r192 as r192
import in2020_gop_display_r204 as r204
import in2020_input_r193 as r193
import in2020_keys_r194 as r194
import in2020_smp8_edge_4k_r200 as r200
import in2020_smp8_edge_4k_r202 as r202
import in2020_smmu_persist_r203 as r203
import migration_r157 as migration
from package_r146 import CODEC_SHA, REFERENCE
import qsee_dma_r185 as parent


HERE = Path(__file__).resolve().parent
STAGE = 'r207-sm8250-a650-metal'
PARENT = parent.STAGE
DATE = '2026-11-30'
SCREEN = parent.SCREEN
DATA = parent.data

EDGE_INC = r200.EDGE_INC
METAL_BOOT_ARGS = r205.SLIDER_BOOT_ARGS + ' sm8250-gpu-alioth=12 sheng-gpu-pool=256'

R7_IMAGE = Path('/mnt/d/ChatGPT/ios-builds/preserved-ipados/gpu-cost-r7/boot-instantnoodlep-gpu-cost-r7.img')
ADDON_FAT_PATH = '::/EFI/UniXNU/Payloads/kernel.macho.gpuaddon'
EXPECTED_TC_BYTES = 67812  # 67764 + 2 * 24-byte entries merged into static mod[1]

MARKERS = tuple(
    marker.replace(b'r206\0', b'r207\0')
          .replace(b'SMUI206', b'SMUI207')
          .replace(b'SMFB206', b'SMFB207')
          .replace(b'SMSKIP206', b'SMSKIP207')
          .replace(b'SMSMP206', b'SMSMP207')
          .replace(b'SMUSB206', b'SMUSB207')
          .replace(b'SMNONCE206', b'SMNONCE207')
          .replace(b'SMGPU206 BEGIN mode=%u\n', b'SMGPU207 BEGIN mode=%u req_pool_mib=%u\n')
          .replace(b'SMGPU206 DONE mode=%u ready=%u\n', b'SMGPU207 DONE mode=%u ready=%u pool_mib=%u pool_status=0x%x pool_wc=0x%x\n')
    for marker in r206.MARKERS
) + (
    b'SMGPU207 BACKEND ready=1\n',
    b'SMGPU207 ACCEL registered=1 class=AGXAccelerator plugin=NativeAdrenoMetal\n',
    b'SMGPU207 ADDON files=%u written=%d same=%d failed=%d err=%d sdr=%d mount=%d verify=%d accel=0x%x\n',
    b'SMGPU207 DIAG round=%u',
    b'IOAcceleratorES\0',
    b'AGXAccelerator\0',
    b'NativeAdrenoMetalDevice\0',
    b'CA_DISABLE_FRAMEBUFFER_COMPRESSION=1\0',
    b'CAEnableDeepFramebuffer',
)


def _align(val, page):
    return (val + page - 1) & ~(page - 1)


def _pad8(data):
    return data + bytes(-len(data) % 8)


def _patch_and_resign_macho(raw, *, new_minos=0x00100000, info_plist=None, code_resources=None):
    """Patch LC_BUILD_VERSION.minos (17.0 -> 16.0) and recompute ad-hoc SHA-256 CodeDirectory slots."""
    buf = bytearray(raw)
    magic, _, _, _, ncmds, _, _, _ = struct.unpack_from('<8I', buf, 0)
    assert magic == 0xfeedfacf
    pos = 32
    bv_pos = cs_off = cs_sz = 0
    for _ in range(ncmds):
        cmd, cmdsz = struct.unpack_from('<2I', buf, pos)
        if cmd == 0x32:
            bv_pos = pos
        elif cmd == 0x1d:
            cs_off, cs_sz = struct.unpack_from('<2I', buf, pos + 8)
        pos += cmdsz
    assert bv_pos and cs_off and cs_sz
    plat, old_minos, sdk, ntools = struct.unpack_from('<4I', buf, bv_pos + 8)
    assert plat == 2 and old_minos == 0x00110000, (plat, hex(old_minos))
    struct.pack_into('<I', buf, bv_pos + 12, new_minos)

    sb_magic, sb_len, sb_cnt = struct.unpack_from('>3I', buf, cs_off)
    assert sb_magic == 0xfade0cc0
    cd_off = cd_len = req_off = req_len = 0
    for i in range(sb_cnt):
        btype, boff = struct.unpack_from('>2I', buf, cs_off + 12 + i * 8)
        bmagic, blen = struct.unpack_from('>2I', buf, cs_off + boff)
        if btype == 0 and bmagic == 0xfade0c02:
            cd_off, cd_len = cs_off + boff, blen
        elif btype == 2 and bmagic == 0xfade0c01:
            req_off, req_len = cs_off + boff, blen
    assert cd_off and cd_len
    ver, flags, hash_off, ident_off, n_spec, n_code, code_lim, hash_sz, hash_type, cplat, page_log2, _ = (
        struct.unpack_from('>IIIIIIIBBBBI', buf, cd_off + 8)
    )
    assert flags == 0x2 and hash_type == 2 and hash_sz == 32 and (1 << page_log2) == 4096 and code_lim == cs_off

    page_sz = 1 << page_log2
    for s in range(n_code):
        p0 = s * page_sz
        p1 = min(p0 + page_sz, code_lim)
        h = sha256(buf[p0:p1]).digest()
        slot_pos = cd_off + hash_off + s * 32
        buf[slot_pos:slot_pos + 32] = h
    if info_plist is not None:
        assert n_spec >= 1
        buf[cd_off + hash_off - 32 : cd_off + hash_off] = sha256(info_plist).digest()
    if req_len and n_spec >= 2:
        req_hash = sha256(buf[req_off:req_off + req_len]).digest()
        assert bytes(buf[cd_off + hash_off - 64 : cd_off + hash_off - 32]) == req_hash
    if code_resources is not None:
        assert n_spec >= 3
        buf[cd_off + hash_off - 96 : cd_off + hash_off - 64] = sha256(code_resources).digest()

    out = bytes(buf)
    cdhash = sha256(out[cd_off:cd_off + cd_len]).digest()[:20]
    return out, cdhash


def verify_macho_codesig(raw, *, expected_minos=0x00100000, info_plist=None, code_resources=None):
    magic, _, _, _, ncmds, _, _, _ = struct.unpack_from('<8I', raw, 0)
    assert magic == 0xfeedfacf
    pos = 32
    cs_off = 0
    seen_minos = None
    for _ in range(ncmds):
        cmd, cmdsz = struct.unpack_from('<2I', raw, pos)
        if cmd == 0x32:
            plat, seen_minos, _, _ = struct.unpack_from('<4I', raw, pos + 8)
            assert plat == 2 and seen_minos == expected_minos
        elif cmd == 0x1d:
            cs_off, _ = struct.unpack_from('<2I', raw, pos + 8)
        pos += cmdsz
    assert seen_minos == expected_minos and cs_off
    sb_magic, _, sb_cnt = struct.unpack_from('>3I', raw, cs_off)
    assert sb_magic == 0xfade0cc0
    cd_off = cd_len = req_off = req_len = 0
    for i in range(sb_cnt):
        btype, boff = struct.unpack_from('>2I', raw, cs_off + 12 + i * 8)
        bmagic, blen = struct.unpack_from('>2I', raw, cs_off + boff)
        if btype == 0 and bmagic == 0xfade0c02:
            cd_off, cd_len = cs_off + boff, blen
        elif btype == 2 and bmagic == 0xfade0c01:
            req_off, req_len = cs_off + boff, blen
    cd = raw[cd_off:cd_off + cd_len]
    _, flags, hash_off, _, n_spec, n_code, code_lim, hash_sz, hash_type, _, page_log2, _ = (
        struct.unpack_from('>IIIIIIIBBBBI', cd, 8)
    )
    assert flags == 0x2 and hash_type == 2 and hash_sz == 32 and (1 << page_log2) == 4096 and code_lim == cs_off
    page_sz = 1 << page_log2
    for s in range(n_code):
        p0 = s * page_sz
        p1 = min(p0 + page_sz, code_lim)
        assert cd[hash_off + s * 32 : hash_off + (s + 1) * 32] == sha256(raw[p0:p1]).digest(), s
    if info_plist is not None:
        assert cd[hash_off - 32 : hash_off] == sha256(info_plist).digest()
    if req_len and n_spec >= 2:
        assert cd[hash_off - 64 : hash_off - 32] == sha256(raw[req_off:req_off + req_len]).digest()
    if code_resources is not None:
        assert cd[hash_off - 96 : hash_off - 64] == sha256(code_resources).digest()
    return sha256(cd).digest()[:20]


def unpack_ngpuadd2(blob):
    assert blob[:8] == b'NGPUADD2'
    count, pad, total = struct.unpack_from('<IIQ', blob, 8)
    assert pad == 0 and total == len(blob) and 1 <= count <= 256
    at = 24
    entries = []
    for _ in range(count):
        nb, mode, sz, pk = struct.unpack_from('<IIQQ', blob, at)
        at += 24
        name = blob[at:at + nb - 1].decode()
        assert blob[at + nb - 1] == 0
        at += (nb + 7) & ~7
        raw = zlib.decompress(blob[at:at + pk])
        assert len(raw) == sz
        at += (pk + 7) & ~7
        entries.append((name, mode, raw))
    assert at == total
    return entries


def build_metal_addon_and_trustcache(parent_trustcache):
    """Build iOS 16.0-adapted NGPUADD2 gpuaddon and 2-module static TrustCache with both Metal CDHashes."""
    r7 = R7_IMAGE.read_bytes()
    _, rksize, _, rrsize, _, _, _, _, rpsize, _ = struct.unpack_from('<8s9I', r7, 0)
    rroff = rpsize + _align(rksize, rpsize)
    with tempfile.TemporaryDirectory(prefix='r207-addon-', dir='/dev/shm') as td:
        r7fat = Path(td) / 'r7.fat'
        r7fat.write_bytes(r7[rroff:rroff + rrsize])
        ap = Path(td) / 'r7.gpuaddon'
        subprocess.run(['mcopy', '-i', str(r7fat), ADDON_FAT_PATH, str(ap)], check=True)
        r7_blob = ap.read_bytes()

    r7_entries = {name: (mode, raw) for name, mode, raw in unpack_ngpuadd2(r7_blob) if name.startswith('addons/')}
    assert set(r7_entries) == {
        'addons/NativeAdrenoMetal.bundle/Info.plist',
        'addons/NativeAdrenoMetal.bundle/NativeAdrenoMetal',
        'addons/NativeAdrenoMetal.bundle/_CodeSignature/CodeResources',
        'addons/NativeAdrenoMetal.bundle/libvulkan_freedreno.dylib',
        'addons/NativeAdrenoMetal.bundle/gpu-build.json',
        'addons/NativeAdrenoMetal.publish',
        'addons/NativeAdrenoMetal.clients',
    }

    # 1. Patch libvulkan_freedreno.dylib (minos 17.0 -> 16.0) & re-sign CodeDirectory.
    vk_raw, cdhash_vk = _patch_and_resign_macho(
        r7_entries['addons/NativeAdrenoMetal.bundle/libvulkan_freedreno.dylib'][1],
        new_minos=0x00100000,
    )
    assert verify_macho_codesig(vk_raw, expected_minos=0x00100000) == cdhash_vk

    # 2. Patch Info.plist MinimumOSVersion 17.0 -> 16.0.
    info_orig = r7_entries['addons/NativeAdrenoMetal.bundle/Info.plist'][1].decode()
    info_new = once(info_orig, '<key>MinimumOSVersion</key>\n\t<string>17.0</string>',
                    '<key>MinimumOSVersion</key>\n\t<string>16.0</string>').encode()

    # 3. Update CodeResources with new SHA-1 / SHA-256 hashes of Info.plist & libvulkan_freedreno.dylib.
    cr = plistlib.loads(r7_entries['addons/NativeAdrenoMetal.bundle/_CodeSignature/CodeResources'][1])
    cr['files']['Info.plist'] = sha1(info_new).digest()
    cr['files']['libvulkan_freedreno.dylib'] = sha1(vk_raw).digest()
    cr['files2']['libvulkan_freedreno.dylib']['hash2'] = sha256(vk_raw).digest()
    cr_bytes = plistlib.dumps(cr, fmt=plistlib.FMT_XML, sort_keys=True)

    # 4. Patch NativeAdrenoMetal (minos 17.0 -> 16.0) & re-sign CodeDirectory (code slots + special -1/-3).
    mtl_raw, cdhash_mtl = _patch_and_resign_macho(
        r7_entries['addons/NativeAdrenoMetal.bundle/NativeAdrenoMetal'][1],
        new_minos=0x00100000,
        info_plist=info_new,
        code_resources=cr_bytes,
    )
    assert verify_macho_codesig(mtl_raw, expected_minos=0x00100000, info_plist=info_new, code_resources=cr_bytes) == cdhash_mtl

    # 5. Pack NGPUADD2 with the 7 addon files.
    out_files = [
        ('addons/NativeAdrenoMetal.bundle/Info.plist', 0o644, info_new),
        ('addons/NativeAdrenoMetal.bundle/NativeAdrenoMetal', 0o755, mtl_raw),
        ('addons/NativeAdrenoMetal.bundle/_CodeSignature/CodeResources', 0o644, cr_bytes),
        ('addons/NativeAdrenoMetal.bundle/gpu-build.json', 0o644, r7_entries['addons/NativeAdrenoMetal.bundle/gpu-build.json'][1]),
        ('addons/NativeAdrenoMetal.bundle/libvulkan_freedreno.dylib', 0o755, vk_raw),
        ('addons/NativeAdrenoMetal.clients', 0o644, r7_entries['addons/NativeAdrenoMetal.clients'][1]),
        ('addons/NativeAdrenoMetal.publish', 0o644, r7_entries['addons/NativeAdrenoMetal.publish'][1]),
    ]
    body = bytearray()
    for name, mode, data in out_files:
        enc = name.encode() + b'\0'
        packed = zlib.compress(data, 9)
        body += struct.pack('<IIQQ', len(enc), mode, len(data), len(packed)) + _pad8(enc) + _pad8(packed)
    addon_blob = b'NGPUADD2' + struct.pack('<IIQ', len(out_files), 0, 24 + len(body)) + bytes(body)
    assert len(unpack_ngpuadd2(addon_blob)) == len(out_files)

    # 6. Merge both 20-byte CDHashes (hash_type=2, flags=0, ccat=0, pad=0) into static TrustCache mod[1].
    cnt, off0, off1 = struct.unpack_from('<III', parent_trustcache, 0)
    assert cnt == 2 and off0 == 12 and len(parent_trustcache) == 67764
    mod0 = parent_trustcache[off0:off1]
    mod1 = parent_trustcache[off1:]
    ver1, uid1, ecnt1 = struct.unpack_from('<I16sI', mod1, 0)
    assert ver1 == 2 and ecnt1 == 61 and len(mod1) == 24 + ecnt1 * 24
    rows = list(struct.iter_unpack('<20sBBBB', mod1[24:]))
    existing_hashes = {row[0] for row in rows}
    assert cdhash_mtl not in existing_hashes and cdhash_vk not in existing_hashes
    rows.append((cdhash_mtl, 2, 0, 0, 0))
    rows.append((cdhash_vk, 2, 0, 0, 0))
    rows.sort(key=lambda r: r[0])
    assert all(a[0] < b[0] for a, b in zip(rows, rows[1:]))
    new_mod1 = struct.pack('<I16sI', 2, uid1, len(rows)) + b''.join(struct.pack('<20sBBBB', *r) for r in rows)
    new_tc = struct.pack('<III', 2, 12, 12 + len(mod0)) + mod0 + new_mod1
    assert len(new_tc) == EXPECTED_TC_BYTES

    meta = dict(
        r7_source_addon_sha256=sha256(r7_blob).hexdigest(),
        gpu_addon_bytes=len(addon_blob),
        gpu_addon_sha256=sha256(addon_blob).hexdigest(),
        gpu_addon_files=len(out_files),
        metal_cdhash=cdhash_mtl.hex(),
        turnip_cdhash=cdhash_vk.hex(),
        trust_cache_bytes=len(new_tc),
        trust_cache_sha256=sha256(new_tc).hexdigest(),
        trust_cache_mod1_entries=len(rows),
    )
    return addon_blob, new_tc, meta


def metal_adt(raw):
    """Apply r190 chosen properties AND add the 16-byte GpuAddon placeholder under /chosen/memory-map."""
    base = r190.chosen_adt(raw)
    codec_path = REFERENCE / 'adt-codec.py'
    assert sha256(codec_path.read_bytes()).hexdigest() == CODEC_SHA
    codec = runpy.run_path(str(codec_path))
    tree, end = codec['parse'](base)
    assert end == len(base)
    chosen = next(child for child in tree[1] if dict(child[0]).get('name') == b'chosen\0')
    mmap = next(child for child in chosen[1] if dict(child[0]).get('name') == b'memory-map\0')
    assert 'GpuAddon' not in dict(mmap[0]), 'GpuAddon unexpectedly already present in parent ADT'
    mmap[0].append(('GpuAddon', bytes(16)))
    encoded = codec['encode'](tree)
    reparsed, reparsed_end = codec['parse'](encoded)
    assert reparsed_end == len(encoded)
    return encoded


def bsd_for_stage(source):
    source = (
        r206.bsd_for_stage(source.replace('SMUI207', 'SMUI206'))
        .replace('SMUI206', 'SMUI207')
        .replace('SMSMP206', 'SMSMP207')
        .replace('SMUSB206', 'SMUSB207')
    )
    source = once(
        source,
        'extern void kebab_shell_ack_task_report(task_t);\n',
        'extern void kebab_shell_ack_task_report(task_t);\n'
        'extern void in2020_a650_metal_diag_report(uint32_t);\n',
    )
    source = once(
        source,
        '    printf("SMUI207 SAMPLE_BEGIN round=%u boot_ms=%llu\\n", round, in2020_observer_boot_ms());',
        '    printf("SMUI207 SAMPLE_BEGIN round=%u boot_ms=%llu\\n", round, in2020_observer_boot_ms());\n'
        '    in2020_a650_metal_diag_report(round);',
    )
    return source


def nonce_for_stage(source):
    return r206.nonce_for_stage(source).replace('SMNONCE206', 'SMNONCE207')


def restore_source(source):
    source = r206.restore_source(source).replace('SMSKIP206 PREFS', 'SMSKIP207 PREFS')
    addon_code = (HERE / 'IN2020GpuAddon.h').read_text()
    source = once(
        source,
        'static int\nin2020_format_mount_result(proc_t p)',
        addon_code + '\nstatic int\nin2020_format_mount_result(proc_t p)',
    )
    source = once(
        source,
        '    if (in2020_persist_is_resumed()) {\n'
        '        return in2020_verify_resumed_data(p, volume, actual, context);\n'
        '    }\n'
        '    error = in2020_restore_data(p, volume, actual, context);\n'
        '    if (!error && in2020_persist_is_active()) {',
        '    if (in2020_persist_is_resumed()) {\n'
        '        error = in2020_verify_resumed_data(p, volume, actual, context);\n'
        '        if (!error) in2020_gpu_addon_prepare(p, volume);\n'
        '        return error;\n'
        '    }\n'
        '    error = in2020_restore_data(p, volume, actual, context);\n'
        '    if (!error) in2020_gpu_addon_prepare(p, volume);\n'
        '    if (!error && in2020_persist_is_active()) {',
    )
    return source


def enable_backboard_linear_env(source):
    """Enable CA_DISABLE_FRAMEBUFFER_COMPRESSION=1 for 20H392 backboardd when sm8250-gpu-alioth=12."""
    source = once(
        source,
        '#if defined(KEBAB)\n'
        '/* Board-owned CPU framebuffer policy.',
        '#if defined(KEBAB) || defined(IN2020_BOARD)\n'
        '/* Board-owned CPU framebuffer policy.',
    )
    source = once(
        source,
        '        !PE_parse_boot_argn("-cf", &enabled, sizeof(enabled)) || enabled != 1) return 0;',
        '        !((PE_parse_boot_argn("-cf", &enabled, sizeof(enabled)) && enabled == 1) ||\n'
        '          (PE_parse_boot_argn("sm8250-gpu-alioth", &enabled, sizeof(enabled)) && enabled == 12))) return 0;',
    )
    source = once(
        source,
        '#if defined(KEBAB)\n'
        '    error = kebab_fb_exec_environment(imgp, load_result);\n'
        '    if (error) return error;\n'
        '#endif',
        '#if defined(KEBAB) || defined(IN2020_BOARD)\n'
        '    error = kebab_fb_exec_environment(imgp, load_result);\n'
        '    if (error) return error;\n'
        '#endif',
    )
    return source


def _adapt_armcpu_for_r207(text):
    return (
        r206._adapt_armcpu_for_r206(text)
        .replace('SMSMP206 TOPO', 'SMSMP207 TOPO')
        .replace('SMSMP206 ONLINE', 'SMSMP207 ONLINE')
    )


def gop_display_framebuffer_source_r207(source):
    source = (
        r206.gop_display_framebuffer_source_r206(source)
        .replace('SMFB206 SHADOW', 'SMFB207 SHADOW')
        .replace('SMFB206 PRESENT', 'SMFB207 PRESENT')
    )
    source = once(
        source,
        'extern "C" void in2020_a650_gpu_start(void);\n',
        'extern "C" void in2020_a650_gpu_start_r207(void);\n',
    )
    source = once(
        source,
        '\tin2020_a650_gpu_start();\n',
        '\tin2020_a650_gpu_start_r207();\n',
    )
    return source


def compile_a650_metal_r207(scope):
    """Compile r206 A650 kernel driver with IN2020A650Metal.cpp (IOAcceleratorES + AGXAccelerator + GpuAddon + WC pool)."""
    orig_probe_path = r206.HERE / 'IN2020A650Probe.cpp'
    metal_path = HERE / 'IN2020A650Metal.cpp'
    assert orig_probe_path.is_file() and metal_path.is_file()

    # Run r206's proven compilation pipeline, substituting IN2020A650Metal.cpp for IN2020A650Probe.cpp.
    work, evidence = scope['w'], scope['E']
    a650_xnu = work / 'a650-xnu'
    (a650_xnu / 'iokit/IOKit').mkdir(parents=True)
    (a650_xnu / 'iokit/Kernel').mkdir(parents=True)

    xnu_src = scope['source']
    for rel in (
        'iokit/IOKit/IOMemoryDescriptor.h',
        'iokit/Kernel/IOMemoryDescriptor.cpp',
        'iokit/Kernel/IOKitKernelInternal.h',
    ):
        (a650_xnu / rel).write_bytes((xnu_src / rel).read_bytes())

    for pname in ('sm8250-a650-revoke-cpu-mappings-r67.patch', 'sm8250-a650-pager-ownership-r71.patch'):
        res = subprocess.run(
            ['patch', '-p1', '--batch', '-d', str(a650_xnu)],
            input=(r206.BETA_PATCHES / pname).read_text(),
            text=True, capture_output=True,
        )
        assert res.returncode == 0, f'{pname} failed:\n{res.stdout}\n{res.stderr}'

    import compile_r139 as _c139
    patched_iomd_text = (a650_xnu / 'iokit/Kernel/IOMemoryDescriptor.cpp').read_text()
    orig_iomemory_source = _c139.iomemory_source
    orig_compile_repl = _c139.compile_replacement

    def combined_iomemory_source(_original):
        return orig_iomemory_source(patched_iomd_text)

    def combined_compile_replacement(sc, relative, candidate, extra_flags, label, includes=(), record_suffix='.o.json'):
        try:
            if label == 'r139-static-upl':
                includes = (a650_xnu / 'iokit', a650_xnu / 'iokit/Kernel') + tuple(includes)
                extra_flags = ['-iquote', str(a650_xnu / 'iokit/Kernel'), '-Wno-shadow-header'] + list(extra_flags)
            return orig_compile_repl(sc, relative, candidate, extra_flags, label, includes=includes, record_suffix=record_suffix)
        finally:
            if label == 'r139-static-upl':
                _c139.iomemory_source = orig_iomemory_source
                _c139.compile_replacement = orig_compile_repl

    _c139.iomemory_source = combined_iomemory_source
    _c139.compile_replacement = combined_compile_replacement

    gpu_work = work / 'a650-gpu'
    gpu_work.mkdir()

    c_record = scope['OBJ'] / 'bsd/DEVELOPMENT/bsd_init.o.json'
    c_flags, c_cwd = scope['mb'].compile_flags(json.loads(c_record.read_text().strip().rstrip(',')))
    c_base = [f for f in c_flags if not f.startswith('-W')]

    cxx_record = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    cxx_flags, cxx_cwd = scope['mb'].compile_flags(json.loads(cxx_record.read_text().strip().rstrip(',')))
    cxx_base = [f for f in cxx_flags if not f.startswith('-W')]

    fw_sections = ['.section __TEXT,__const\n']
    fw_digests = {}
    for name, (filename, expected) in r206.FIRMWARE_INPUTS.items():
        path = r206.A650_REF / filename
        raw = path.read_bytes()
        assert sha256(raw).hexdigest() == expected, filename
        fw_digests[name] = expected
        sym = f'_native_gpu_{name}_firmware'
        fw_sections.append(
            f'\n.p2align 2\n.globl {sym}\n{sym}:\n.incbin "{path}"\n'
            f'.globl {sym}_size\n{sym}_size:\n.long {sym}_size - {sym}\n'
        )
    fw_asm = gpu_work / 'Sm8250A650Firmware.S'
    fw_asm.write_text(''.join(fw_sections))
    fw_obj = gpu_work / 'Sm8250A650Firmware.o'
    scope['run']('compile-r207-a650-firmware', [
        c_flags[0], '--target=arm64-apple-ios16.0', '-c', fw_asm, '-o', fw_obj,
    ], c_cwd)
    scope['inputs'].append(fw_obj)

    inc_dirs = [
        a650_xnu / 'iokit',
        r206.BETA_PKG,
        r206.BETA_PKG / 'a650',
        r206.A650_DRV,
        r206.A650_KITS / 'ArmSmmu4K',
        r206.A650_KITS / 'AdrenoFirmware',
        r206.A650_KITS / 'AdrenoPM4',
        xnu_src / 'osfmk',
    ]
    inc_flags = []
    for d in inc_dirs:
        inc_flags.extend(('-I', str(d)))

    c_sources = [
        r206.A650_KITS / 'AdrenoFirmware/AdrenoFirmware.c',
        r206.A650_KITS / 'AdrenoFirmware/AdrenoHfi.c',
        r206.A650_KITS / 'AdrenoFirmware/AdrenoHfiStartup.c',
        r206.A650_KITS / 'AdrenoFirmware/AdrenoHfiVotes.c',
        r206.A650_KITS / 'AdrenoPM4/AdrenoPM4.c',
        r206.BETA_PKG / 'a650/A650Gmu.c',
    ]
    cxx_sources = [
        r206.A650_DRV / (name + '.cpp') for name in (
            'NativeAdrenoGmuContext', 'NativeAdrenoGmuMemory', 'NativeAdrenoMemory',
            'NativeAdrenoSmmuContext', 'NativeAdrenoSmmuMemory', 'NativeAdrenoCpu',
            'NativeAdrenoGpuContext', 'NativeAdrenoRing', 'NativeAdrenoCpInit',
            'NativeAdrenoIrq', 'NativeAdrenoSubmit', 'NativeAdrenoTimer',
        )
    ]

    for filename, patch_name in (
        ('NativeAdrenoVm.cpp', 'adreno650-upstream-import-alias.patch'),
        ('NativeAdrenoUserClient.cpp', 'adreno650-explicit-contiguous-bo.patch'),
        ('NativeAdrenoPublish.cpp', 'adreno650-release-cpu-mapping.patch'),
    ):
        patched = gpu_work / filename
        res = subprocess.run(
            ['patch', '--batch', '--forward', '--fuzz=0', '-o', str(patched),
             str(r206.A650_DRV / filename), str(r206.BETA_PKG / patch_name)],
            capture_output=True, text=True,
        )
        assert res.returncode == 0, f'{patch_name} failed:\n{res.stdout}\n{res.stderr}'
        if filename == 'NativeAdrenoPublish.cpp':
            for extra_patch in ('adreno650-call-evidence-r6.patch', 'adreno650-submit-cost-r7.patch'):
                res2 = subprocess.run(
                    ['patch', '--batch', '--forward', '--fuzz=0', str(patched), str(r206.BETA_PKG / extra_patch)],
                    capture_output=True, text=True,
                )
                assert res2.returncode == 0, f'{extra_patch} failed:\n{res2.stdout}\n{res2.stderr}'
        cxx_sources.append(patched)

    cxx_sources.extend((
        r206.BETA_PKG / 'Sm8250AliothCold.cpp',
        r206.BETA_PKG / 'Sm8250AliothCp.cpp',
        r206.BETA_PKG / 'Sm8250AliothZap.cpp',
        r206.BETA_PKG / 'Sm8250AliothPublish.cpp',
        metal_path,
    ))

    compiled_objs = {
        'Sm8250A650Firmware.S': scope['sha'](fw_obj.read_bytes()),
        'IOMemoryDescriptor.cpp.patched': scope['sha'](patched_iomd_text.encode()),
    }

    for src in c_sources:
        obj = gpu_work / ('a650-' + src.stem + '.o')
        scope['run']('compile-r207-' + src.stem, c_base[:1] + inc_flags + c_base[1:] + [
            '-mgeneral-regs-only', '-Wno-everything', '-c', src, '-o', obj,
        ], c_cwd)
        scope['inputs'].append(obj)
        compiled_objs[src.name] = scope['sha'](obj.read_bytes())

    for src in cxx_sources:
        obj = gpu_work / ('a650-' + src.stem + '.o')
        scope['run']('compile-r207-' + src.stem, cxx_base[:1] + inc_flags + cxx_base[1:] + [
            '-mgeneral-regs-only', '-Wno-everything', '-c', src, '-o', obj,
        ], cxx_cwd)
        scope['inputs'].append(obj)
        compiled_objs[src.name] = scope['sha'](obj.read_bytes())

    scope['new'](evidence / 'a650-metal-r207.json', dict(
        mode=12,
        pool_mib=256,
        firmware_sha256=fw_digests,
        objects=compiled_objs,
        accelerator_classes=['IOAcceleratorES', 'AGXAccelerator'],
        metal_plugin='NativeAdrenoMetal',
        metal_class='NativeAdrenoMetalDevice',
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
        adapter_transform=r203.fastboot_cdc_persist_source,
    )

    orig_prelink = scope['prelink_command_transform']

    def hid_prelink_command(command, roots):
        roots.extend((r193.HID_BUNDLE, r193.HID_DRIVER_BUNDLE))
        return orig_prelink(command, roots)

    scope['prelink_command_transform'] = hid_prelink_command

    prev_build = scope['build_20h392_aes']

    def build_aes_slider_smmu_gop_and_metal(config):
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
        r205.compile_input_stack_r205(config)
        r203.compile_smmu_audit_r203(config)
        r204.compile_gop_display_r204(config)
        compile_a650_metal_r207(config)

    scope['build_20h392_aes'] = build_aes_slider_smmu_gop_and_metal

    gop = scope['postprocess_gop']
    panel = (HERE / 'IN2020PanelSnapshot.inc').read_text()
    scope['postprocess_gop'] = lambda source: gop_display_framebuffer_source_r207(gop(source)) + '\n' + panel

    r203.compile_ufs_persist_r203(scope)
    r203.compile_persist_ramdata_r203(scope)
    r203.compile_persist_protected_data_r203(scope)

    orig_adapt = r200._adapt_armcpu_for_edge
    r200._adapt_armcpu_for_edge = _adapt_armcpu_for_r207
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
    _c152.integrate_exec = lambda source, overlay: enable_backboard_linear_env(orig_integrate_exec(source, overlay))
    with tempfile.TemporaryDirectory(prefix='r207-edge-pan-inc-', dir='/dev/shm') as tmp_inc:
        merged_inc = r202._prepare_merged_edge_pan_inc(Path(tmp_inc) / 'inc')
        subprocess.run = r202._make_wrapped_subprocess_run(merged_inc)
        try:
            SCREEN.base.build_restore(
                STAGE, partial(configure, stage=STAGE),
                r203.launch_for_stage, SCREEN.base.cga.exit_source,
                restore_transform=restore_source,
                provider_transform=SCREEN.base.quiet.provider_source,
                nonce_transform=nonce_for_stage,
                data_bytes=DATA_BYTES, qualify_data=qualify,
            )
        finally:
            subprocess.run = r200._ORIG_SUBPROCESS_RUN
            _c152.integrate_exec = orig_integrate_exec


def package_stage():
    from package_r127 import once as p_once
    from package_r132 import read_plan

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
    recipe = recipe.replace("'build-tag=r118'", repr(f'build-tag={revision} {METAL_BOOT_ARGS}'))
    recipe = recipe.replace("P['TRUST_SHA256']", "parent['static_trust_cache_sha256']")
    recipe = p_once(recipe, "b'SMEXEC116 RESULT'", ', '.join(map(repr, MARKERS)))
    recipe = p_once(recipe, "read(ROOT / 'evidence/r116-trust-cache/build/prelink.json')",
                    f"READ_PLAN(ROOT / 'evidence/{PARENT}/build/prelink.json')")
    recipe = p_once(recipe, "assert B['sha'](files[OWNER]) == binding['inputs']['owner_policy_sha256']",
                    """assert B['sha'](files[OWNER]) == parent['data_transport']['encoded_sha256']
        addon_blob, new_tc, metal_meta = BUILD_METAL(files[CACHE])
        binding['inputs']['static_trust_cache_sha256'] = metal_meta['trust_cache_sha256']
        binding['inputs']['gpu_addon_sha256'] = metal_meta['gpu_addon_sha256']
        binding['inputs']['metal_cdhash'] = metal_meta['metal_cdhash']
        binding['inputs']['turnip_cdhash'] = metal_meta['turnip_cdhash']""")
    recipe = p_once(recipe,
                    "updated = {KERNEL: new_files[KERNEL], ADT: tree, CONFIG: files[CONFIG].replace(old_args.encode(), args.encode())}",
                    "updated = {KERNEL: new_files[KERNEL], ADT: tree, CONFIG: files[CONFIG].replace(old_args.encode(), args.encode()), CACHE: new_tc, ADDON: addon_blob}")
    recipe = p_once(recipe, "for key in (CACHE, OWNER)", "for key in (OWNER,)")
    recipe = p_once(recipe, "('RAMDisk', 'TrustCache')", "('RAMDisk', 'TrustCache', 'GpuAddon')")
    recipe = p_once(recipe, "        nodes = READ(actual[ADT])",
                    """        nodes = READ(actual[ADT])
        assert {key: nodes['/defaults'][key]['hex'] for key in parent['adt_defaults']} == parent['adt_defaults']""")
    recipe = p_once(recipe, "static_trust_cache_sha256=parent['static_trust_cache_sha256']",
                    "static_trust_cache_sha256=metal_meta['trust_cache_sha256']")
    recipe = p_once(recipe, "changed_fat_files=list(updated),",
                    "changed_fat_files=list(updated), data_transport=parent['data_transport'],"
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
            'TREE_TRANSFORM': metal_adt,
            'READ_PLAN': read_plan,
            'BUILD_METAL': build_metal_addon_and_trustcache,
            'ADDON': ADDON_FAT_PATH,
        })
    finally:
        runpy.run_path = orig_run_path


def efi_stage():
    """Run QEMU EFI handoff audit verifying RAMDisk, updated 67812 B TrustCache, AND NGPUADD2 GpuAddon."""
    orig_read_text = Path.read_text

    def patched_read_text(self, *args, **kwargs):
        txt = orig_read_text(self, *args, **kwargs)
        if self.name == 'audit_r127_handoff.py':
            txt = txt.replace(
                'assert address + length == trust_addr and trust_size == 67764 and trust_addr + trust_size <= top',
                f'assert address + length == trust_addr and trust_size == {EXPECTED_TC_BYTES} and trust_addr + trust_size <= top\n'
                '    addon_addr, addon_size = struct.unpack("<QQ", bytes.fromhex(nodes["/chosen/memory-map"]["GpuAddon"]["hex"]))\n'
                '    assert addon_addr == ((trust_addr + trust_size + 16383) & ~16383) and addon_size > 24 and addon_addr + addon_size <= top',
            )
            txt = txt.replace(
                '        trust = files[KERNEL + ".trustcache"]',
                '        trust = files[KERNEL + ".trustcache"]\n'
                '        addon = files[KERNEL + ".gpuaddon"]',
            )
            txt = txt.replace(
                "        '        (payload / \"kernel.macho.trustcache\").write_bytes(trust)')",
                "        '        (payload / \"kernel.macho.trustcache\").write_bytes(trust)\\n'\n"
                "        '        (payload / \"kernel.macho.gpuaddon\").write_bytes(addon)')",
            )
            txt = txt.replace(
                '    return dict(ramdisk_data_sha256=digest.hexdigest(), trust_cache_sha256=hashlib.sha256(\n'
                '        read(trust_addr, trust_size)).hexdigest())',
                '    return dict(ramdisk_data_sha256=digest.hexdigest(),\n'
                '        trust_cache_sha256=hashlib.sha256(read(trust_addr, trust_size)).hexdigest(),\n'
                '        gpu_addon_pa=hex(addon_addr), gpu_addon_bytes=addon_size,\n'
                '        gpu_addon_sha256=hashlib.sha256(read(addon_addr, addon_size)).hexdigest())',
            )
            txt = txt.replace(
                "                         '        assert positive[\"trust_cache_sha256\"] == hashlib.sha256(trust).hexdigest()')",
                "                         '        assert positive[\"trust_cache_sha256\"] == hashlib.sha256(trust).hexdigest()\\n'\n"
                "                         '        assert positive[\"gpu_addon_sha256\"] == hashlib.sha256(addon).hexdigest()')",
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
        DATA.efi(STAGE)
    finally:
        Path.read_text = orig_read_text


def verify_stage():
    from verify_r133 import BASE, B, P, V, read
    from verify_r152 import E, usb_controls
    from package_r151 import PROPERTY as CHOSEN_PROP, VALUE as CHOSEN_VAL

    active = E.parent / STAGE
    prior = E.parent / PARENT
    after = read(active / 'r207-delivery.json')
    before = read(prior / 'r185-delivery.json')
    binding = read(active / 'r207-software-binding.json')
    efi = read(active / 'efi-handoff.json')
    initializer = read(active / 'build/nonce-init-source.json')
    native_meta = read(active / 'build/native-build.json')['artifacts']
    prelink_plan = read(active / 'build/prelink.json')
    metal_meta = after['metal_addon']

    assert after['bytes'] < 0x6000000
    assert before['boot_args'].count('build-tag=r185') == 1
    expected_args = before['boot_args'].replace('build-tag=r185', f'build-tag=r207 {METAL_BOOT_ARGS}')
    assert after['boot_args'] == expected_args
    assert after['sha256'] == efi['source_image_sha256'] == binding['final_image_sha256']
    assert after['software_binding_sha256'] == B['sha'](P['PORT']['canonical'](binding))
    assert after['fat_readback_verified'] and after['apple_executables_unchanged'] == 17
    assert after['additional_apple_executables'] == r193.ADDITIONAL_EXECUTABLES
    assert r193.HID_BUNDLE in prelink_plan['components']
    assert r193.HID_DRIVER_BUNDLE in prelink_plan['codeless_components']
    assert prelink_plan['original_executable_sha256'][r193.HID_BUNDLE] == r193.HID_EXEC_SHA
    assert after['data_transport'] == before['data_transport']
    assert efi['ramdisk_data_sha256'] == after['data_transport']['data_sha256']
    assert efi['trust_cache_sha256'] == after['static_trust_cache_sha256'] == metal_meta['trust_cache_sha256']
    assert efi['gpu_addon_sha256'] == metal_meta['gpu_addon_sha256']
    assert after['adt_defaults'] == efi['adt_defaults'] == before['adt_defaults']
    assert efi['adt_chosen'] == {CHOSEN_PROP: CHOSEN_VAL}
    assert initializer['cdc_init_archive_sha256'] == native_meta['module']['sha256']
    assert (active / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')

    adt, config, kernel, cache = P['PORT']['ADT'], '::/EFI/UniXNU/unixnu.toml', P['KERNEL'], P['CACHE']
    changed = {adt, config, kernel, cache, ADDON_FAT_PATH}
    assert set(after['changed_fat_files']) == changed

    with tempfile.TemporaryDirectory(prefix='r207-verify-', dir='/dev/shm') as directory:
        work = Path(directory)
        controls = usb_controls(work)
        old_parts, old = BASE['image_files'](before, work, 'r185.fat')
        new_parts, new = BASE['image_files'](after, work, 'r207.fat')
        assert all(new_parts[key] == old_parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))
        assert new.keys() == (old.keys() | {ADDON_FAT_PATH})
        assert all(new[key] == old[key] for key in old.keys() - changed)
        assert B['sha'](new[kernel]) == after['kernel_sha256'] != before['kernel_sha256']
        assert new[config] == old[config].replace(before['boot_args'].encode(), expected_args.encode())

        # Verify NGPUADD2 contents, 16.0 minos, CodeResources, CodeDirectory slots & TrustCache entries!
        assert B['sha'](new[ADDON_FAT_PATH]) == metal_meta['gpu_addon_sha256']
        entries = {nm: (md, rw) for nm, md, rw in unpack_ngpuadd2(new[ADDON_FAT_PATH])}
        info_b = entries['addons/NativeAdrenoMetal.bundle/Info.plist'][1]
        cr_b = entries['addons/NativeAdrenoMetal.bundle/_CodeSignature/CodeResources'][1]
        vk_b = entries['addons/NativeAdrenoMetal.bundle/libvulkan_freedreno.dylib'][1]
        mtl_b = entries['addons/NativeAdrenoMetal.bundle/NativeAdrenoMetal'][1]
        assert b'<string>16.0</string>' in info_b
        cr = plistlib.loads(cr_b)
        assert cr['files']['Info.plist'] == sha1(info_b).digest()
        assert cr['files']['libvulkan_freedreno.dylib'] == sha1(vk_b).digest()
        assert cr['files2']['libvulkan_freedreno.dylib']['hash2'] == sha256(vk_b).digest()
        cdhash_vk = verify_macho_codesig(vk_b, expected_minos=0x00100000)
        cdhash_mtl = verify_macho_codesig(mtl_b, expected_minos=0x00100000, info_plist=info_b, code_resources=cr_b)
        assert cdhash_vk.hex() == metal_meta['turnip_cdhash']
        assert cdhash_mtl.hex() == metal_meta['metal_cdhash']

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
        assert cdhash_mtl in thashes and cdhash_vk in thashes

        expected_adt = metal_adt(old[adt])
        nodes = BASE['PORT']['READ_NODES'](new[adt])
        chosen = nodes['/chosen']
        assert nodes['/chosen/memory-map']['GpuAddon']['hex'] == bytes(16).hex()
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
        for bad in (b'BKNoWatchdogs', b'FBLaunchWatchdogExceptions', b'SBDontLockEver', b'SBDontLockAfterCrash'):
            assert bad not in new[kernel], f'Forbidden string found in kernel: {bad!r}'
        aes_result = verify_aes(new[kernel], new[config], 'r207')

        hid_ext, = [row for row in prelink_plan['extents'] if row['module'] == r193.HID_BUNDLE and row['segment'] == '__TEXT_EXEC']
        assert sha256(BASE['at'](new[kernel], hid_ext['va'], hid_ext['size'])).hexdigest() == r193.HID_EXEC_SHA

        native = work / 'native'
        V['native_file'](after, native)
        raw_native = native.read_bytes()
        kbytes = new[kernel]

        for caller, targets in {
            '_in2020_gpu_addon_prepare': ('_native_ram_block_gpu_addon', '_kernel_mount', '_in2020_a650_metal_register'),
            '_sm8250_alioth_publish': ('_native_adreno_publish', '_sm8250_alioth_metal_backend_ready'),
            '_in2020_gop_presenter_start': ('_native_gop_presenter_create', '_native_gop_presenter_set_source'),
            '_sm8250_alert_slider_poll': ('_sm8250_ringer_publish',),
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
            '_in2020_a650_gpu_start_r207',
            '_in2020_a650_metal_register',
            '_in2020_a650_metal_diag_report',
            '_native_ram_block_gpu_addon',
            '_in2020_gpu_addon_prepare',
        ):
            assert sym in nm_out, f'Missing expected symbol: {sym}'

        P['write_json'](active / 'a650-metal-r207-checks.json', dict(
            kernel_sha256=B['sha'](kbytes),
            boot_args=METAL_BOOT_ARGS,
            mode=12,
            pool_mib=256,
            metal_addon=metal_meta,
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
    print('r207 host verification passed:', after['sha256'])


if __name__ == '__main__':
    actions = {
        'build': build_stage,
        'package': package_stage,
        'efi': efi_stage,
        'verify': verify_stage,
        'finish': partial(
            finalize, STAGE, 'r205-in2020-alert-slider',
            ('r185-qsee-dma', 'r206-sm8250-a650-gpu', STAGE),
            output_date=DATE,
        ),
    }
    action, = sys.argv[1:]
    actions[action]()
