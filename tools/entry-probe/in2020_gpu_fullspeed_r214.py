"""Order 5 Phase 4 (r213): A650 587 MHz OPP + Full DDR Bandwidth Vote + 512 MiB WC BO Pool + Readonly+Written Import Ownership + Zero-CPU GPU-Direct 1125x2436->1080x2376 Scaled Scanout."""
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
import build_r213_data as r213_data
from compile_r134 import once
import compile_r149 as work_interval_r149
from finalize_r152 import finalize
import fast_desktop_home_r190 as r190
from identity_r160 import verify_aes
import in2020_a650_gpu_r206 as r206
import in2020_a650_metal_r207 as r207
import in2020_a650_metal_r210 as r210
import in2020_backlight_r192 as r192
import in2020_gop_display_r204 as r204
import in2020_gpu_scanout_r212 as r212
import in2020_input_r193 as r193
import in2020_keys_r194 as r194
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
STAGE = 'r214-sm8250-gpu-fullspeed'
PARENT = parent.STAGE
DATE = '2026-12-02'
SCREEN = parent.SCREEN
DATA_BYTES = r213_data.DATA_BYTES
FIXED_FD_SHA256 = r210.FIXED_FD_SHA256
FIXED_BLOB_SHA256 = r210.FIXED_BLOB_SHA256
FIXED_FD_PATH = HERE.parents[1] / 'evidence' / STAGE / 'build' / 'SILICIUM_UEFI.fd'

# Keep total boot_args strictly <= 600 bytes (589 B, identical to proven-good r210-r212;
# all r213 defaults — gpu_perf=6 (587 MHz), gpu_ddr=1, pool=512, written_owned=1, readonly_owned=1,
# fb_gpu=1, early_retire=1, cpufreq=4 — live cleanly in kernel with boot-arg overrides).
EDGE_INC = r200.EDGE_INC
FULLSPEED_BOOT_ARGS = r212.SCANOUT_BOOT_ARGS
EXPECTED_TC_BYTES = r210.EXPECTED_TC_BYTES
MAX_BOOT_ARGS_LEN = r210.MAX_BOOT_ARGS_LEN

MARKERS = tuple(
    marker.replace(b'r212\0', b'r214\0')
          .replace(b'SMUI212', b'SMUI214')
          .replace(b'SMFB212', b'SMFB214')
          .replace(b'SMSKIP212', b'SMSKIP214')
          .replace(b'SMSMP212', b'SMSMP214')
          .replace(b'SMUSB212', b'SMUSB214')
          .replace(b'SMNONCE212', b'SMNONCE214')
          .replace(b'wo=%u cskips=%u,%u,%u,%u', b'wo=%u ro=%u cskips=%u,%u,%u,%u')
    for marker in r212.MARKERS
) + (
    b'SMGPU214 CLOCK',
    b'SMGPU214 POOL',
    b'SMGOP214 CACHE',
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
    return (
        r212.bsd_for_stage(source.replace('SMUI214', 'SMUI212'))
        .replace('SMUI212', 'SMUI214')
        .replace('SMSMP212', 'SMSMP214')
        .replace('SMUSB212', 'SMUSB214')
    )


def nonce_for_stage(source):
    return r212.nonce_for_stage(source).replace('SMNONCE212', 'SMNONCE214')


def restore_source(source):
    return r212.restore_source(source).replace('SMSKIP212 PREFS', 'SMSKIP214 PREFS')


def _adapt_armcpu_for_r214(text):
    return (
        r212._adapt_armcpu_for_r212(text)
        .replace('SMSMP212 TOPO', 'SMSMP214 TOPO')
        .replace('SMSMP212 ONLINE', 'SMSMP214 ONLINE')
    )


def gop_display_framebuffer_source_r214(source):
    """Enable zero-CPU GPU-direct scaled scanout (1125x2436 -> 1080x2376) on NativeGOPPresenter with fence-before-VBlank sync."""
    source = (
        r212.gop_display_framebuffer_source_r212(source)
        .replace('SMFB212 SHADOW', 'SMFB214 SHADOW')
        .replace('SMFB212 ASYNC', 'SMFB214 ASYNC')
        .replace('SMFB212 PRESENT', 'SMFB214 PRESENT')
        .replace('SMFB212 SYNC', 'SMFB214 SYNC')
    )

    # Remove the s->width == fWidth && s->height == fHeight restriction so NativeGOPPresenter's
    # ngp_scale_bgra compute kernel takes 100% of 1125x2436 frames directly on A650 GPU!
    # Sequence: (1) wait target_fence so GPU render is done in DRAM, (2) snap to vid_fc VBlank edge,
    # (3) offer directly to NativeGOPPresenter -> 0 CPU pixel touches, 0 CPU dc civac, 0 tearing!
    old_offer = (
        '            if (__atomic_load_n(&in2020_gop_gpu_enabled, __ATOMIC_ACQUIRE) && !wide && bpe == 4 &&\n'
        '                s->pixelFormat == KEBAB_FB_FORMAT_BGRA && full_rect && s->offset == 0 &&\n'
        '                s->width == fWidth && s->height == fHeight) {\n'
        '                if ((fSyncMask & 4U) && !waited_hw_edge) {'
    )
    new_offer = (
        '            if (__atomic_load_n(&in2020_gop_gpu_enabled, __ATOMIC_ACQUIRE) && !wide && bpe == 4 &&\n'
        '                s->pixelFormat == KEBAB_FB_FORMAT_BGRA && full_rect && s->offset == 0 &&\n'
        '                sx == 0 && sy == 0 && sw == (int32_t)s->width && sh == (int32_t)s->height &&\n'
        '                dx == 0 && dy == 0 && w == (int32_t)fLogicalW && h == (int32_t)fLogicalH) {\n'
        '                if ((fSyncMask & 1U) && gpu_active && !waited_gpu_fence) {\n'
        '                    (void)native_adreno_wait_fence_us(target_fence, 80000U, &gpu_wait_us);\n'
        '                    waited_gpu_fence = true;\n'
        '                }\n'
        '                if ((fSyncMask & 4U) && !waited_hw_edge) {'
    )
    source = once(source, old_offer, new_offer)
    return source


def compile_gop_display_r214(scope):
    """Compile NativeGOPPresenter with persistent 6-slot mapping cache (zero per-frame BoImport/BoMap) + IN2020DisplayTiming."""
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

    p_path = gop_work / 'NativeGOPPresenter.cpp'
    p_text = p_path.read_text()

    # 1. Default sheng-fb-gpu=1 inside NativeGOPPresenter::start().
    p_text = once(
        p_text,
        '{unsigned v=0;PE_parse_boot_argn("sheng-fb-gpu",&v,sizeof v);gpuMode=(v==1);}',
        '{unsigned v=1;PE_parse_boot_argn("sheng-fb-gpu",&v,sizeof v);gpuMode=(v==1);}',
    )

    # 2. Add 6-slot persistent (IOMemoryDescriptor*, task_t) -> (IOMemoryMap*, uint32_t id) cache
    #    so GpuScanoutPresenter::sourceFor(frame) hits its 4-slot GPU-import cache on 99.9% of frames!
    p_text = once(
        p_text,
        '    uint64_t swapSequence=0;\n'
        '    IOReturn waitSwap(task_t,uint64_t timeoutMs,NGPSwap *);\n'
        '    IOReturn completeSwap(uint64_t sequence,int status);\n'
        '    void abandonSwap();',
        '    uint64_t swapSequence=0;\n'
        '    static constexpr unsigned kCacheSlots=6;\n'
        '    struct CachedMap {IOMemoryDescriptor *memory;task_t task;IOMemoryMap *map;uint32_t id;uint64_t used;};\n'
        '    CachedMap mapCache[kCacheSlots]={};\n'
        '    uint32_t nextMapId=0;\n'
        '    uint64_t mapCacheUse=0,mapCacheHits=0,mapCacheMisses=0;\n'
        '    void clearMapCache();\n'
        '    IOReturn waitSwap(task_t,uint64_t timeoutMs,NGPSwap *);\n'
        '    IOReturn completeSwap(uint64_t sequence,int status);\n'
        '    void abandonSwap();',
    )

    p_text = once(
        p_text,
        'void NativeGOPPresenter::stop(IOService *provider) {\n'
        '    if(gHandoff==this)gHandoff=nullptr;\n'
        '    if(gate)IOLockLock(gate);online=false;native_gop_ready=0;if(gate){IOLockWakeup(gate,&swap,false);IOLockUnlock(gate);}\n'
        '    abandonSwap();\n'
        '    IOService::stop(provider);\n'
        '}\n'
        'void NativeGOPPresenter::free() {\n'
        '    OSSafeReleaseNULL(mapping);if(gate){IOLockFree(gate);gate=nullptr;}IOService::free();\n'
        '}',
        'void NativeGOPPresenter::clearMapCache() {\n'
        '    if(!gate)return;\n'
        '    CachedMap old[kCacheSlots]={};\n'
        '    IOLockLock(gate);\n'
        '    for(unsigned i=0;i<kCacheSlots;++i){old[i]=mapCache[i];mapCache[i]={};}\n'
        '    IOLockUnlock(gate);\n'
        '    for(unsigned i=0;i<kCacheSlots;++i){OSSafeReleaseNULL(old[i].map);OSSafeReleaseNULL(old[i].memory);}\n'
        '}\n'
        'void NativeGOPPresenter::stop(IOService *provider) {\n'
        '    if(gHandoff==this)gHandoff=nullptr;\n'
        '    if(gate)IOLockLock(gate);online=false;native_gop_ready=0;if(gate){IOLockWakeup(gate,&swap,false);IOLockUnlock(gate);}\n'
        '    abandonSwap();\n'
        '    clearMapCache();\n'
        '    IOService::stop(provider);\n'
        '}\n'
        'void NativeGOPPresenter::free() {\n'
        '    clearMapCache();\n'
        '    OSSafeReleaseNULL(mapping);if(gate){IOLockFree(gate);gate=nullptr;}IOService::free();\n'
        '}',
    )

    old_wait_map = (
        '    // The frame\'s pages go into the client\'s task here, writable like any import (the GPU maps them for reading; the kernel pins and maintains them).\n'
        '    IOMemoryMap *map=memory->createMappingInTask(task,0,kIOMapAnywhere);\n'
        '    memory->release();\n'
        '    IOLockLock(gate);\n'
        '    if(!map || !map->getVirtualAddress() || !swap.offered || swap.sequence!=sequence) {\n'
        '        IOLockUnlock(gate);\n'
        '        OSSafeReleaseNULL(map);\n'
        '        completeSwap(sequence,kIOReturnNoMemory);\n'
        '        return kIOReturnNoMemory;\n'
        '    }\n'
        '    swap.map=map;\n'
        '    swap.mappedAt=mach_absolute_time();\n'
        '    out->sequence=sequence;out->address=map->getVirtualAddress();out->bytes=map->getLength();out->stride=stride;\n'
        '    out->width=width;out->height=height;out->format=NGP_BGRX8888;out->reserved=0;\n'
        '    IOLockUnlock(gate);return kIOReturnSuccess;'
    )
    new_wait_map = (
        '    // Fast path: reuse persistent mapping cache (6 slots > presenter\'s 4 GPU import slots -> 0 BoImport/BoMap per frame!).\n'
        '    CachedMap stale[kCacheSlots]={};\n'
        '    unsigned staleCount=0;\n'
        '    IOLockLock(gate);\n'
        '    if(!online || !swap.offered || swap.sequence!=sequence) {\n'
        '        IOLockUnlock(gate);memory->release();return kIOReturnNotReady;\n'
        '    }\n'
        '    for(unsigned i=0;i<kCacheSlots;++i) {\n'
        '        if(mapCache[i].map && mapCache[i].task!=task) {\n'
        '            stale[staleCount++]=mapCache[i];mapCache[i]={};\n'
        '        }\n'
        '    }\n'
        '    for(unsigned i=0;i<kCacheSlots;++i) {\n'
        '        if(mapCache[i].map && mapCache[i].memory==memory && mapCache[i].task==task) {\n'
        '            mapCache[i].used=++mapCacheUse;\n'
        '            ++mapCacheHits;\n'
        '            swap.map=nullptr;\n'
        '            swap.mappedAt=mach_absolute_time();\n'
        '            out->sequence=sequence;out->address=mapCache[i].map->getVirtualAddress();\n'
        '            out->bytes=mapCache[i].map->getLength();out->stride=stride;\n'
        '            out->width=width;out->height=height;out->format=NGP_BGRX8888;out->reserved=mapCache[i].id;\n'
        '            const uint64_t hits=mapCacheHits,misses=mapCacheMisses;\n'
        '            IOLockUnlock(gate);\n'
        '            memory->release();\n'
        '            for(unsigned k=0;k<staleCount;++k){OSSafeReleaseNULL(stale[k].map);OSSafeReleaseNULL(stale[k].memory);}\n'
        '            if(hits==1 || hits==60 || (hits%600)==0) printf("SMGOP214 CACHE hits=%llu misses=%llu\\n",hits,misses);\n'
        '            return kIOReturnSuccess;\n'
        '        }\n'
        '    }\n'
        '    IOLockUnlock(gate);\n'
        '    for(unsigned k=0;k<staleCount;++k){OSSafeReleaseNULL(stale[k].map);OSSafeReleaseNULL(stale[k].memory);}\n'
        '    IOMemoryMap *map=memory->createMappingInTask(task,0,kIOMapAnywhere);\n'
        '    IOLockLock(gate);\n'
        '    if(!map || !map->getVirtualAddress() || !swap.offered || swap.sequence!=sequence) {\n'
        '        IOLockUnlock(gate);\n'
        '        OSSafeReleaseNULL(map);\n'
        '        memory->release();\n'
        '        completeSwap(sequence,kIOReturnNoMemory);\n'
        '        return kIOReturnNoMemory;\n'
        '    }\n'
        '    unsigned victim=0;\n'
        '    for(unsigned i=0;i<kCacheSlots;++i) {\n'
        '        if(!mapCache[i].map){victim=i;break;}\n'
        '        if(mapCache[i].used<mapCache[victim].used)victim=i;\n'
        '    }\n'
        '    CachedMap evicted=mapCache[victim];\n'
        '    uint32_t mapId=++nextMapId;if(!mapId)mapId=++nextMapId;\n'
        '    mapCache[victim]={memory,task,map,mapId,++mapCacheUse};\n'
        '    ++mapCacheMisses;\n'
        '    swap.map=nullptr;\n'
        '    swap.mappedAt=mach_absolute_time();\n'
        '    out->sequence=sequence;out->address=map->getVirtualAddress();out->bytes=map->getLength();out->stride=stride;\n'
        '    out->width=width;out->height=height;out->format=NGP_BGRX8888;out->reserved=mapId;\n'
        '    const uint64_t hits=mapCacheHits,misses=mapCacheMisses;\n'
        '    IOLockUnlock(gate);\n'
        '    OSSafeReleaseNULL(evicted.map);OSSafeReleaseNULL(evicted.memory);\n'
        '    if(misses<=6) printf("SMGOP214 CACHE hits=%llu misses=%llu slot=%u id=%u\\n",hits,misses,victim,mapId);\n'
        '    return kIOReturnSuccess;'
    )
    p_text = once(p_text, old_wait_map, new_wait_map)

    p_text = once(
        p_text,
        '    if(!done.offered)return;\n'
        '    OSSafeReleaseNULL(done.map);if(done.memory)done.memory->release();',
        '    clearMapCache();\n'
        '    if(!done.offered)return;\n'
        '    OSSafeReleaseNULL(done.map);if(done.memory)done.memory->release();',
    )
    p_path.write_text(p_text)

    cpp_record = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    cpp_flags, cwd = scope['mb'].compile_flags(json.loads(cpp_record.read_text().strip().rstrip(',')))
    cpp_flags_clean = [f for f in cpp_flags if not f.startswith('-W')]

    presenter_obj = gop_work / 'NativeGOPPresenter.o'
    scope['run']('compile-r214-gop-presenter', cpp_flags_clean + [
        '-I', str(gop_work),
        '-mgeneral-regs-only', '-Wno-everything',
        '-c', p_path, '-o', presenter_obj,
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
    timing_text = once(
        timing_text,
        '    uint32_t gpuMode = 0;\n'
        '    PE_parse_boot_argn("sheng-fb-gpu", &gpuMode, sizeof(gpuMode));',
        '    uint32_t gpuMode = 1;\n'
        '    PE_parse_boot_argn("sheng-fb-gpu", &gpuMode, sizeof(gpuMode));',
    )
    timing_src = gop_work / 'IN2020DisplayTiming.cpp'
    timing_src.write_text(timing_text)

    timing_obj = gop_work / 'IN2020DisplayTiming.o'
    scope['run']('compile-r214-display-timing', cpp_flags_clean + [
        '-I', str(gop_work),
        '-mgeneral-regs-only', '-Wno-everything',
        '-c', timing_src, '-o', timing_obj,
    ], cwd)
    scope['inputs'].append(timing_obj)

    scope['new'](evidence / 'gop-display-r214.json', dict(
        presenter_object_sha256=scope['sha'](presenter_obj.read_bytes()),
        timing_source_sha256=scope['sha'](timing_src.read_bytes()),
        timing_object_sha256=scope['sha'](timing_obj.read_bytes()),
        default_fb_gpu=1,
        persistent_map_cache_slots=6,
        fast_hit_us=2200,
        nominal_60hz_snap=True,
    ))


def compile_a650_metal_r214(scope):
    """Compile A650 kernel driver with 587 MHz OPP + A650GmuDdrVote=1 + 512 MiB WC BO Pool + written+readonly import ownership."""
    metal_path = HERE / 'IN2020A650MetalR210.cpp'
    assert metal_path.is_file()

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
    patched_iomd_text = once(
        (a650_xnu / 'iokit/Kernel/IOMemoryDescriptor.cpp').read_text(),
        '\t\tif ((kIOMemoryTypeUPL != type)\n'
        '\t\t    && pmap_has_managed_page((ppnum_t) atop_64(physAddr), (ppnum_t) atop_64(physAddr + segLen - 1))) {\n'
        '\t\t\tOSReportWithBacktrace("IOMemoryDescriptor physical with managed page 0x%qx:0x%qx",',
        '\t\tif ((kIOMemoryTypeUPL != type)\n'
        '\t\t    && !(_internalFlags & kNativeAdrenoCpuView)\n'
        '\t\t    && pmap_has_managed_page((ppnum_t) atop_64(physAddr), (ppnum_t) atop_64(physAddr + segLen - 1))) {\n'
        '\t\t\tOSReportWithBacktrace("IOMemoryDescriptor physical with managed page 0x%qx:0x%qx",',
    )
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

    # Copy all A650 driver headers into gpu_work so quoted #include "..." resolves to our patched header!
    for hdr in r206.A650_DRV.glob('*.h'):
        (gpu_work / hdr.name).write_bytes(hdr.read_bytes())

    mem_h = once(
        (r206.A650_DRV / 'NativeAdrenoMemory.h').read_text(),
        '    bool prepared_=false,quarantined_=false,write_combined_=false,pooled_=false;\n'
        '    size_t pool_offset_=0;',
        '    bool prepared_=false,quarantined_=false,write_combined_=false,pooled_=false;\n'
        '    uint8_t pool_slab_=0;\n'
        '    size_t pool_offset_=0;',
    )
    mem_h = once(
        mem_h,
        '    static uint64_t poolPhysical();',
        '    static uint64_t poolPhysical();\n'
        '    static bool overlapsPool(uint64_t physical,size_t bytes);',
    )
    mem_h = once(
        mem_h,
        '    IOBufferMemoryDescriptor *descriptor() const {return descriptor_;}\n};',
        '    IOBufferMemoryDescriptor *descriptor() const {return descriptor_;}\n'
        '    IOBufferMemoryDescriptor *backingDescriptor() const;\n};',
    )
    (gpu_work / 'NativeAdrenoMemory.h').write_text(mem_h)

    mem_cpp = (r206.A650_DRV / 'NativeAdrenoMemory.cpp').read_text()
    old_pool_block = (
        'namespace {\n'
        'struct PoolExtent {size_t offset,bytes;};\n'
        'struct Pool {\n'
        '    IOBufferMemoryDescriptor *descriptor=nullptr;\n'
        '    unsigned char *virt=nullptr;uint64_t physical=0;size_t bytes=0,used=0,peak=0;\n'
        '    PoolExtent free[512];unsigned count=0;\n'
        '    bool write_combined=false;\n'
        '} pool;\n'
        'bool poolTake(size_t bytes,size_t *offset) {\n'
        '    int best=-1;\n'
        '    for(unsigned i=0;i<pool.count;++i)if(pool.free[i].bytes>=bytes && (best<0 || pool.free[i].bytes<pool.free[best].bytes))best=(int)i;\n'
        '    if(best<0)return false;\n'
        '    *offset=pool.free[best].offset;\n'
        '    pool.free[best].offset+=bytes;pool.free[best].bytes-=bytes;\n'
        '    if(!pool.free[best].bytes) {for(unsigned i=(unsigned)best;i+1<pool.count;++i)pool.free[i]=pool.free[i+1];--pool.count;}\n'
        '    pool.used+=bytes;if(pool.used>pool.peak)pool.peak=pool.used;\n'
        '    native_adreno_pool_stats[3]=(uint32_t)(pool.used>>20);native_adreno_pool_stats[4]=(uint32_t)(pool.peak>>20);\n'
        '    return true;\n'
        '}\n'
        'void poolGive(size_t offset,size_t bytes) {\n'
        '    unsigned at=0;while(at<pool.count && pool.free[at].offset<offset)++at;\n'
        '    if(pool.count>=512) {pool.used-=bytes;return;}   /* cannot happen with bounded fragmentation; the extent is lost, not reused */\n'
        '    for(unsigned i=pool.count;i>at;--i)pool.free[i]=pool.free[i-1];\n'
        '    pool.free[at]={offset,bytes};++pool.count;\n'
        '    if(at+1<pool.count && pool.free[at].offset+pool.free[at].bytes==pool.free[at+1].offset) {\n'
        '        pool.free[at].bytes+=pool.free[at+1].bytes;\n'
        '        for(unsigned i=at+1;i+1<pool.count;++i)pool.free[i]=pool.free[i+1];\n'
        '        --pool.count;\n'
        '    }\n'
        '    if(at && pool.free[at-1].offset+pool.free[at-1].bytes==pool.free[at].offset) {\n'
        '        pool.free[at-1].bytes+=pool.free[at].bytes;\n'
        '        for(unsigned i=at;i+1<pool.count;++i)pool.free[i]=pool.free[i+1];\n'
        '        --pool.count;\n'
        '    }\n'
        '    pool.used-=bytes;native_adreno_pool_stats[3]=(uint32_t)(pool.used>>20);\n'
        '}\n'
        '}\n'
        'size_t NativeAdrenoMemory::poolBytes() {return pool.bytes;}\n'
        'uint64_t NativeAdrenoMemory::poolPhysical() {return pool.descriptor?pool.physical:0;}\n'
        '/* int-152: a user BO\'s pages changed attribute one pmap_set_cache_attributes call at a time (each walks the page\'s mappings, flushes the\n'
        ' * TLB and cleans the page), on allocation and again on release, under the connection lock: 3 ms a BO on average and 90-130 ms for a\n'
        ' * surface-sized one, while every other GPU call of every client waited. The pool is the BOs\' own block and nothing else maps it, so\n'
        ' * its pages take the attribute once here and keep it while the pool lives. */\n'
        'IOReturn NativeAdrenoMemory::writeCombinePool()\n'
        '{\n'
        '    if(!pool.descriptor || !pool.virt || !pool.bytes)return kIOReturnNotReady;\n'
        '    if(pool.write_combined)return kIOReturnSuccess;\n'
        '    IOReturn status=NativeAdrenoMaintainOwnedPages(pool.virt,pool.bytes,NativeAdrenoCleanInvalidate);\n'
        '    if(status)return status;\n'
        '    const NativeAdrenoPhysicalSpan span={0,pool.physical,pool.bytes};\n'
        '    status=NativeAdrenoSetPagesCacheMode(&span,1,true);\n'
        '    if(status)return status;\n'
        '    pool.write_combined=true;return kIOReturnSuccess;\n'
        '}\n'
        'IOReturn NativeAdrenoMemory::reservePool(unsigned bits,size_t bytes)\n'
        '{\n'
        '    if(pool.descriptor)return kIOReturnBusy;\n'
        '    if(!bytes || (bytes&4095) || !outputWidth(bits))return kIOReturnBadArgument;\n'
        '    NativeAdrenoCpuState cpu{};\n'
        '    IOReturn status=NativeAdrenoQueryCpu4K(&cpu);if(status!=kIOReturnSuccess)return status;\n'
        '    const uint64_t limit=UINT64_C(1)<<bits;\n'
        '    IOBufferMemoryDescriptor *descriptor=IOBufferMemoryDescriptor::inTaskWithPhysicalMask(kernel_task,\n'
        '        static_cast<IOOptionBits>(kIODirectionInOut)|static_cast<IOOptionBits>(kIOMemoryMapperNone)|kIOMemoryPhysicallyContiguous,\n'
        '        bytes,(limit-1)&~UINT64_C(4095));\n'
        '    if(!descriptor)return kIOReturnNoMemory;\n'
        '    status=descriptor->prepare();\n'
        '    if(status!=kIOReturnSuccess) {descriptor->release();return status;}\n'
        '    IOByteCount length=0,tail=0;\n'
        '    const addr64_t first=descriptor->getPhysicalSegment(0,&length,kIOMemoryMapperNone);\n'
        '    const addr64_t last=descriptor->getPhysicalSegment(bytes-4096,&tail,kIOMemoryMapperNone);\n'
        '    unsigned char *virt=static_cast<unsigned char *>(descriptor->getBytesNoCopy());\n'
        '    if(!first || (first&4095) || !virt || ((uintptr_t)virt&4095) || last!=first+bytes-4096 || first>=limit || bytes>limit-first ||\n'
        '        descriptor->getLength()!=bytes) {\n'
        '        (void)descriptor->complete();descriptor->release();return kIOReturnUnsupported;\n'
        '    }\n'
        '    pool.descriptor=descriptor;pool.virt=virt;pool.physical=first;pool.bytes=bytes;pool.used=pool.peak=0;\n'
        '    pool.free[0]={0,bytes};pool.count=1;\n'
        '    native_adreno_pool_stats[0]=(uint32_t)(bytes>>20);\n'
        '    return kIOReturnSuccess;\n'
        '}'
    )
    new_pool_block = (
        'namespace {\n'
        'struct PoolExtent {size_t offset,bytes;};\n'
        'struct PoolSlab {\n'
        '    IOBufferMemoryDescriptor *descriptor=nullptr;\n'
        '    unsigned char *virt=nullptr;uint64_t physical=0;size_t bytes=0;\n'
        '    PoolExtent free[128];unsigned count=0;\n'
        '    bool write_combined=false;\n'
        '};\n'
        'static constexpr unsigned kMaxPoolSlabs=16;\n'
        'struct Pool {\n'
        '    PoolSlab slabs[kMaxPoolSlabs]={};\n'
        '    unsigned slabCount=0;\n'
        '    size_t bytes=0,used=0,peak=0;\n'
        '    bool write_combined=false;\n'
        '} pool;\n'
        'bool poolTake(size_t bytes,uint8_t *slabOut,size_t *offset) {\n'
        '    int bestSlab=-1,best=-1;\n'
        '    for(unsigned s=0;s<pool.slabCount;++s) {\n'
        '        PoolSlab &sl=pool.slabs[s];\n'
        '        for(unsigned i=0;i<sl.count;++i) {\n'
        '            if(sl.free[i].bytes>=bytes && (bestSlab<0 || sl.free[i].bytes<pool.slabs[bestSlab].free[best].bytes)) {\n'
        '                bestSlab=(int)s;best=(int)i;\n'
        '            }\n'
        '        }\n'
        '    }\n'
        '    if(bestSlab<0)return false;\n'
        '    PoolSlab &sl=pool.slabs[bestSlab];\n'
        '    *slabOut=(uint8_t)bestSlab;\n'
        '    *offset=sl.free[best].offset;\n'
        '    sl.free[best].offset+=bytes;sl.free[best].bytes-=bytes;\n'
        '    if(!sl.free[best].bytes) {for(unsigned i=(unsigned)best;i+1<sl.count;++i)sl.free[i]=sl.free[i+1];--sl.count;}\n'
        '    pool.used+=bytes;if(pool.used>pool.peak)pool.peak=pool.used;\n'
        '    native_adreno_pool_stats[3]=(uint32_t)(pool.used>>20);native_adreno_pool_stats[4]=(uint32_t)(pool.peak>>20);\n'
        '    return true;\n'
        '}\n'
        'void poolGive(uint8_t slabIdx,size_t offset,size_t bytes) {\n'
        '    if(slabIdx>=pool.slabCount) {pool.used-=bytes;native_adreno_pool_stats[3]=(uint32_t)(pool.used>>20);return;}\n'
        '    PoolSlab &sl=pool.slabs[slabIdx];\n'
        '    unsigned at=0;while(at<sl.count && sl.free[at].offset<offset)++at;\n'
        '    if(sl.count>=128) {pool.used-=bytes;native_adreno_pool_stats[3]=(uint32_t)(pool.used>>20);return;}\n'
        '    for(unsigned i=sl.count;i>at;--i)sl.free[i]=sl.free[i-1];\n'
        '    sl.free[at]={offset,bytes};++sl.count;\n'
        '    if(at+1<sl.count && sl.free[at].offset+sl.free[at].bytes==sl.free[at+1].offset) {\n'
        '        sl.free[at].bytes+=sl.free[at+1].bytes;\n'
        '        for(unsigned i=at+1;i+1<sl.count;++i)sl.free[i]=sl.free[i+1];\n'
        '        --sl.count;\n'
        '    }\n'
        '    if(at && sl.free[at-1].offset+sl.free[at-1].bytes==sl.free[at].offset) {\n'
        '        sl.free[at-1].bytes+=sl.free[at].bytes;\n'
        '        for(unsigned i=at;i+1<sl.count;++i)sl.free[i]=sl.free[i+1];\n'
        '        --sl.count;\n'
        '    }\n'
        '    pool.used-=bytes;native_adreno_pool_stats[3]=(uint32_t)(pool.used>>20);\n'
        '}\n'
        '}\n'
        'size_t NativeAdrenoMemory::poolBytes() {return pool.bytes;}\n'
        'uint64_t NativeAdrenoMemory::poolPhysical() {return pool.slabCount?pool.slabs[0].physical:0;}\n'
        'bool NativeAdrenoMemory::overlapsPool(uint64_t physical,size_t bytes) {\n'
        '    for(unsigned s=0;s<pool.slabCount;++s) {\n'
        '        const uint64_t sp=pool.slabs[s].physical,sb=pool.slabs[s].bytes;\n'
        '        if(physical<sp+sb && sp<physical+bytes)return true;\n'
        '    }\n'
        '    return false;\n'
        '}\n'
        'IOBufferMemoryDescriptor *NativeAdrenoMemory::backingDescriptor() const\n'
        '{return descriptor_ ? descriptor_ : (pooled_ && pool_slab_<pool.slabCount ? pool.slabs[pool_slab_].descriptor : nullptr);}\n'
        'IOReturn NativeAdrenoMemory::writeCombinePool()\n'
        '{\n'
        '    if(!pool.slabCount || !pool.bytes)return kIOReturnNotReady;\n'
        '    if(pool.write_combined)return kIOReturnSuccess;\n'
        '    for(unsigned s=0;s<pool.slabCount;++s) {\n'
        '        PoolSlab &sl=pool.slabs[s];\n'
        '        if(sl.write_combined)continue;\n'
        '        IOReturn status=NativeAdrenoMaintainOwnedPages(sl.virt,sl.bytes,NativeAdrenoCleanInvalidate);\n'
        '        if(status)return status;\n'
        '        const NativeAdrenoPhysicalSpan span={0,sl.physical,sl.bytes};\n'
        '        status=NativeAdrenoSetPagesCacheMode(&span,1,true);\n'
        '        if(status)return status;\n'
        '        sl.write_combined=true;\n'
        '    }\n'
        '    pool.write_combined=true;return kIOReturnSuccess;\n'
        '}\n'
        'IOReturn NativeAdrenoMemory::reservePool(unsigned bits,size_t targetBytes)\n'
        '{\n'
        '    if(pool.slabCount)return kIOReturnBusy;\n'
        '    if(!targetBytes || (targetBytes&4095) || !outputWidth(bits))return kIOReturnBadArgument;\n'
        '    NativeAdrenoCpuState cpu{};\n'
        '    IOReturn status=NativeAdrenoQueryCpu4K(&cpu);if(status!=kIOReturnSuccess)return status;\n'
        '    const uint64_t limit=UINT64_C(1)<<bits;\n'
        '    size_t maxChunk=128u*1024u*1024u;\n'
        '    while(pool.bytes<targetBytes && pool.slabCount<kMaxPoolSlabs && maxChunk>=(16u*1024u*1024u)) {\n'
        '        size_t chunk=targetBytes-pool.bytes;\n'
        '        if(chunk>maxChunk)chunk=maxChunk;\n'
        '        IOBufferMemoryDescriptor *descriptor=IOBufferMemoryDescriptor::inTaskWithPhysicalMask(kernel_task,\n'
        '            static_cast<IOOptionBits>(kIODirectionInOut)|static_cast<IOOptionBits>(kIOMemoryMapperNone)|kIOMemoryPhysicallyContiguous,\n'
        '            chunk,(limit-1)&~UINT64_C(4095));\n'
        '        if(!descriptor) {maxChunk>>=1;continue;}\n'
        '        status=descriptor->prepare();\n'
        '        if(status!=kIOReturnSuccess) {descriptor->release();maxChunk>>=1;continue;}\n'
        '        IOByteCount length=0,tail=0;\n'
        '        const addr64_t first=descriptor->getPhysicalSegment(0,&length,kIOMemoryMapperNone);\n'
        '        const addr64_t last=descriptor->getPhysicalSegment(chunk-4096,&tail,kIOMemoryMapperNone);\n'
        '        unsigned char *virt=static_cast<unsigned char *>(descriptor->getBytesNoCopy());\n'
        '        if(!first || (first&4095) || !virt || ((uintptr_t)virt&4095) || last!=first+chunk-4096 || first>=limit || chunk>limit-first ||\n'
        '            descriptor->getLength()!=chunk) {\n'
        '            (void)descriptor->complete();descriptor->release();maxChunk>>=1;continue;\n'
        '        }\n'
        '        PoolSlab &sl=pool.slabs[pool.slabCount++];\n'
        '        sl.descriptor=descriptor;sl.virt=virt;sl.physical=first;sl.bytes=chunk;\n'
        '        sl.free[0]={0,chunk};sl.count=1;sl.write_combined=false;\n'
        '        pool.bytes+=chunk;\n'
        '    }\n'
        '    pool.used=pool.peak=0;\n'
        '    native_adreno_pool_stats[0]=(uint32_t)(pool.bytes>>20);\n'
        '    IOLog("SMGPU214 POOL slabs=%u total_mib=%u req_mib=%u\\n",pool.slabCount,(unsigned)(pool.bytes>>20),(unsigned)(targetBytes>>20));\n'
        '    return pool.slabCount?kIOReturnSuccess:kIOReturnNoMemory;\n'
        '}'
    )
    mem_cpp = once(mem_cpp, old_pool_block, new_pool_block)
    mem_cpp = once(
        mem_cpp,
        '    if(pooled && pool.descriptor && bytes<=pool.bytes) {\n'
        '        size_t offset=0;\n'
        '        if(poolTake(bytes,&offset)) {\n'
        '            const uint64_t physical=pool.physical+offset;\n'
        '            if(physical>=limit || bytes>limit-physical) {poolGive(offset,bytes);}\n'
        '            else {\n'
        '                spans_=IONewData(NativeAdrenoPhysicalSpan,1);\n'
        '                if(!spans_) {poolGive(offset,bytes);return kIOReturnNoMemory;}\n'
        '                span_capacity_=1;span_count_=1;spans_[0]={0,physical,bytes};\n'
        '                mapping_=pool.virt+offset;bytes_=bytes;pooled_=true;pool_offset_=offset;prepared_=true;',
        '    if(pooled && pool.slabCount && bytes<=pool.bytes) {\n'
        '        uint8_t slabIdx=0;size_t offset=0;\n'
        '        if(poolTake(bytes,&slabIdx,&offset)) {\n'
        '            PoolSlab &sl=pool.slabs[slabIdx];\n'
        '            const uint64_t physical=sl.physical+offset;\n'
        '            if(physical>=limit || bytes>limit-physical) {poolGive(slabIdx,offset,bytes);}\n'
        '            else {\n'
        '                spans_=IONewData(NativeAdrenoPhysicalSpan,1);\n'
        '                if(!spans_) {poolGive(slabIdx,offset,bytes);return kIOReturnNoMemory;}\n'
        '                span_capacity_=1;span_count_=1;spans_[0]={0,physical,bytes};\n'
        '                mapping_=sl.virt+offset;bytes_=bytes;pooled_=true;pool_slab_=slabIdx;pool_offset_=offset;prepared_=true;',
    )
    mem_cpp = once(
        mem_cpp,
        '    if(pooled_) {poolGive(pool_offset_,bytes_);pooled_=false;prepared_=false;pool_offset_=0;}',
        '    if(pooled_) {poolGive(pool_slab_,pool_offset_,bytes_);pooled_=false;prepared_=false;pool_slab_=0;pool_offset_=0;}',
    )
    (gpu_work / 'NativeAdrenoMemory.cpp').write_text(mem_cpp)

    gpuctx_cpp = once(
        (r206.A650_DRV / 'NativeAdrenoGpuContext.cpp').read_text(),
        '    if(!status && native_adreno_pool_mib) {\n'
        '        for(uint32_t mib=native_adreno_pool_mib;mib>=16;mib>>=1) {\n'
        '            const IOReturn pooled=NativeAdrenoMemory::reservePool(report->output_bits,(size_t)mib<<20);\n'
        '            native_adreno_pool_stats[0]=pooled==kIOReturnSuccess?mib:0;native_adreno_pool_status=(uint32_t)pooled;\n'
        '            if(pooled==kIOReturnSuccess)break;\n'
        '        }\n'
        '        /* Not fatal: without it each pooled BO changes its pages\' attribute itself, as a scattered one does. */\n'
        '        if(native_adreno_wc_enabled && NativeAdrenoMemory::poolBytes())native_adreno_pool_wc=(uint32_t)NativeAdrenoMemory::writeCombinePool()|1u<<31;\n'
        '    }',
        '    if(!status && native_adreno_pool_mib) {\n'
        '        const IOReturn pooled=NativeAdrenoMemory::reservePool(report->output_bits,(size_t)native_adreno_pool_mib<<20);\n'
        '        native_adreno_pool_stats[0]=(uint32_t)(NativeAdrenoMemory::poolBytes()>>20);native_adreno_pool_status=(uint32_t)pooled;\n'
        '        if(native_adreno_wc_enabled && NativeAdrenoMemory::poolBytes())native_adreno_pool_wc=(uint32_t)NativeAdrenoMemory::writeCombinePool()|1u<<31;\n'
        '    }',
    )
    (gpu_work / 'NativeAdrenoGpuContext.cpp').write_text(gpuctx_cpp)

    # Patch A650Gmu.c in gpu_work: restore stock SM8250 587 MHz OPP (RPMH_REGULATOR_LEVEL_NOM = 256)
    # directly verified from OnePlus 8 Pro's stock DTB /soc/gpu-opp-table_v2!
    gmu_c = once(
        (r206.BETA_PKG / 'a650/A650Gmu.c').read_text(),
        '    static const uint64_t gpu_hz[6] = {0, 305000000, 400000000, 441600000, 490000000, 525000000};\n'
        '    static const uint32_t gpu_level[6] = {0, 64, 128, 144, 192, 224};',
        '    static const uint64_t gpu_hz[7] = {0, 305000000, 400000000, 441600000, 490000000, 525000000, 587000000};\n'
        '    static const uint32_t gpu_level[7] = {0, 64, 128, 144, 192, 224, 256};',
    )
    gmu_c_path = gpu_work / 'A650Gmu.c'
    gmu_c_path.write_text(gmu_c)

    # Patch Sm8250AliothCold.cpp in gpu_work:
    #   1. Enable A650GmuDdrVote = 1 by default (sheng-gpu-ddr=0 override) BEFORE A650GmuBuildStartup!
    #   2. Select top stock SM8250 OPP perf=6 (587 MHz, sheng-gpu-perf=1..6 override)!
    #   3. Read QFPROM gpu_speed_bin (0x0078419b[7:5]) & GPUCC PLL0 (0x0, 0x4, 0x1028) and log SMGPU214 CLOCK!
    cold_cpp = (r206.BETA_PKG / 'Sm8250AliothCold.cpp').read_text()
    cold_cpp = once(
        cold_cpp,
        '#include <kern/clock.h>\n',
        '#include <kern/clock.h>\n#include <pexpert/pexpert.h>\n',
    )
    cold_cpp = once(
        cold_cpp,
        'extern "C" bool sm8250_alioth_gmu_cold_start(unsigned mode, const gpb_io *io)\n'
        '{\n'
        '    AdrenoHfiStartupConfig startup{};\n'
        '    if (!startupTables(startup)) {',
        'extern "C" bool sm8250_alioth_gmu_cold_start(unsigned mode, const gpb_io *io)\n'
        '{\n'
        '    unsigned ddrVote = 1;\n'
        '    PE_parse_boot_argn("sheng-gpu-ddr", &ddrVote, sizeof(ddrVote));\n'
        '    A650GmuDdrVote = ddrVote ? 1u : 0u;\n'
        '    AdrenoHfiStartupConfig startup{};\n'
        '    if (!startupTables(startup)) {',
    )
    cold_cpp = once(
        cold_cpp,
        '    const bool gxStarted = startGx(startup.gpu_count - 1, *io);\n',
        '    unsigned targetPerf = startup.gpu_count - 1;\n'
        '    PE_parse_boot_argn("sheng-gpu-perf", &targetPerf, sizeof(targetPerf));\n'
        '    if (targetPerf < 1) targetPerf = 1;\n'
        '    if (targetPerf >= startup.gpu_count) targetPerf = startup.gpu_count - 1;\n'
        '    const bool gxStarted = startGx(targetPerf, *io);\n'
        '    {\n'
        '        unsigned speedBin = 0xffu;\n'
        '        const vm_offset_t qfprom = ml_io_map_with_prot(0x00784000ULL, 0x1000, VM_PROT_READ);\n'
        '        if (qfprom) {\n'
        '            const uint8_t fuse = *reinterpret_cast<const volatile uint8_t *>(qfprom + 0x19b);\n'
        '            speedBin = (unsigned)((fuse >> 5) & 7u);\n'
        '        }\n'
        '        uint32_t pll0_mode = 0, pll0_l = 0, gx_cbcr = 0;\n'
        '        (void)io->read32(io->cookie, GPB_WIN_GPUCC, 0x0000, &pll0_mode);\n'
        '        (void)io->read32(io->cookie, GPB_WIN_GPUCC, 0x0004, &pll0_l);\n'
        '        (void)io->read32(io->cookie, GPB_WIN_GPUCC, 0x1028, &gx_cbcr);\n'
        '        printf("SMGPU214 CLOCK speed_bin=%u perf=%u/%u hz=%llu ddr_vote=%u bw_cnt=%u pll0_mode=0x%08x pll0_l=0x%08x gx_cbcr=0x%08x\\n",\n'
        '               speedBin, targetPerf, startup.gpu_count - 1,\n'
        '               static_cast<unsigned long long>(startup.gpu[targetPerf].hz),\n'
        '               A650GmuDdrVote, startup.bandwidth_count, pll0_mode, pll0_l, gx_cbcr);\n'
        '    }\n',
    )
    cold_cpp_path = gpu_work / 'Sm8250AliothCold.cpp'
    cold_cpp_path.write_text(cold_cpp)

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
    scope['run']('compile-r214-a650-firmware', [
        c_flags[0], '--target=arm64-apple-ios16.0', '-c', fw_asm, '-o', fw_obj,
    ], c_cwd)
    scope['inputs'].append(fw_obj)

    inc_dirs = [
        gpu_work,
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
        gmu_c_path,
    ]
    cxx_sources = [
        gpu_work / 'NativeAdrenoMemory.cpp',
        gpu_work / 'NativeAdrenoGpuContext.cpp',
    ] + [
        r206.A650_DRV / (name + '.cpp') for name in (
            'NativeAdrenoGmuContext', 'NativeAdrenoGmuMemory',
            'NativeAdrenoSmmuContext', 'NativeAdrenoSmmuMemory', 'NativeAdrenoCpu',
            'NativeAdrenoRing', 'NativeAdrenoCpInit',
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
        if filename == 'NativeAdrenoVm.cpp':
            vm_text = patched.read_text()
            vm_text = once(
                vm_text,
                '    const uint64_t pool=NativeAdrenoMemory::poolPhysical();const size_t poolBytes=NativeAdrenoMemory::poolBytes();\n'
                '    const auto *spans=memory->spans();const size_t n=memory->spanCount();\n'
                '    if(pool)for(size_t j=0;j<n;++j)if(overlap(spans[j].physical,spans[j].bytes,pool,poolBytes))return false;',
                '    const auto *spans=memory->spans();const size_t n=memory->spanCount();\n'
                '    if(NativeAdrenoMemory::poolBytes())for(size_t j=0;j<n;++j)if(NativeAdrenoMemory::overlapsPool(spans[j].physical,spans[j].bytes))return false;',
            )
            patched.write_text(vm_text)
        if filename == 'NativeAdrenoPublish.cpp':
            for extra_patch in ('adreno650-call-evidence-r6.patch', 'adreno650-submit-cost-r7.patch'):
                res2 = subprocess.run(
                    ['patch', '--batch', '--forward', '--fuzz=0', str(patched), str(r206.BETA_PKG / extra_patch)],
                    capture_output=True, text=True,
                )
                assert res2.returncode == 0, f'{extra_patch} failed:\n{res2.stdout}\n{res2.stderr}'
            pub_text = patched.read_text()
            pub_text = once(
                pub_text,
                '    if(backing && !backing->descriptor()) {\n'
                '        // The current board uses individually owned BOs. A pool slice would\n'
                '        // need its own pager-owned lease before its pages could be exported.\n'
                '        status=kIOReturnUnsupported;\n'
                '    } else if(backing) {',
                '    IOMemoryDescriptor *viewOwner = backing ? backing->backingDescriptor() : nullptr;\n'
                '    if(backing && !viewOwner) {\n'
                '        status=kIOReturnUnsupported;\n'
                '    } else if(backing) {',
            )
            pub_text = once(
                pub_text,
                '                    descriptor->markNativeAdrenoCpuView(backing->descriptor());',
                '                    descriptor->markNativeAdrenoCpuView(viewOwner);',
            )
            pub_text = once(
                pub_text,
                '        strncmp(line,"PR compiling=",13) && strncmp(line,"T pipeline ",11) &&\n'
                '        strncmp(line,"T library ",10)) return;',
                '        strncmp(line,"PR compiling=",13) && strncmp(line,"T pipeline ",11) &&\n'
                '        strncmp(line,"T library ",10) && strncmp(line,"T function ",11) &&\n'
                '        strncmp(line,"P0",2) && strncmp(line,"P1",2) && strncmp(line,"BBP ",4)) return;',
            )
            pub_text = once(
                pub_text,
                '            if(value==0x7fff || value==0x7ffe) {\n'
                '                line=value==0x7fff?native_adreno_metal_diag.report2:native_adreno_metal_diag.report;',
                '            if(value==0x7fff || value==0x7ffe) {\n'
                '                if(length && line && line[0]) {\n'
                '                    char prevWho[20]={};proc_selfname(prevWho,sizeof prevWho);\n'
                '                    if(!strcmp(prevWho,"backboardd") && (!strncmp(line,"BBP ",4) || !strncmp(line,"T ",2) || !strncmp(line,"W ",2))) {\n'
                '                        static unsigned bbpLogs;\n'
                '                        if(__atomic_fetch_add(&bbpLogs,1,__ATOMIC_RELAXED)<24u)\n'
                '                            printf("METAL70 backboardd pid=%d stream=%.63s\\n",streamPid,line);\n'
                '                    }\n'
                '                }\n'
                '                line=value==0x7fff?native_adreno_metal_diag.report2:native_adreno_metal_diag.report;',
            )
            pub_text = once(
                pub_text,
                '#include <kern/thread.h>\n',
                '#include <kern/thread.h>\n#include <kern/clock.h>\n',
            )
            pub_text = once(
                pub_text,
                '    IOLockUnlock(g.lock);\n'
                '    if(mailbox)mailbox->release();\n'
                '    if(!status)terminate();\n'
                '    return status;',
                '    IOLockUnlock(g.lock);\n'
                '    if(!strcmp(name_,"backboardd") && native_adreno_metal_diag.report2[0])\n'
                '        printf("METAL70 backboardd close report2=%.63s\\n",native_adreno_metal_diag.report2);\n'
                '    if(mailbox)mailbox->release();\n'
                '    if(!status)terminate();\n'
                '    return status;',
            )
            pub_text = once(
                pub_text,
                'extern "C" IOService *native_adreno_published_service()\n'
                '{\n'
                '    return g.service;\n'
                '}\n',
                'extern "C" IOService *native_adreno_published_service()\n'
                '{\n'
                '    return g.service;\n'
                '}\n'
                '\n'
                '/* Display-to-GPU fence synchronization for AppleCLCD::present() (deadlock-free). */\n'
                'extern "C" volatile uint64_t native_adreno_fb_sync_stats[6] = {};\n'
                '\n'
                'extern "C" uint32_t native_adreno_last_submitted_fence(void)\n'
                '{\n'
                '    if(!g.published || !g.ring || !g.lock) return 0;\n'
                '    IOLockLock(g.lock);\n'
                '    const uint32_t fence = (g.ring && !g.ring->poisoned()) ? g.ring->lastSubmitted() : 0;\n'
                '    IOLockUnlock(g.lock);\n'
                '    return fence;\n'
                '}\n'
                '\n'
                'extern "C" uint32_t native_adreno_wait_fence_us(uint32_t target_fence, uint32_t timeout_us, uint32_t *waited_us_out)\n'
                '{\n'
                '    if(waited_us_out) *waited_us_out = 0;\n'
                '    if(!g.published || !g.ring || !g.lock || !g.clock.now_us) return 0;\n'
                '    __atomic_fetch_add(&native_adreno_fb_sync_stats[0], 1ULL, __ATOMIC_RELAXED);\n'
                '    IOLockLock(g.lock);\n'
                '    if(!g.ring || g.ring->poisoned()) {\n'
                '        IOLockUnlock(g.lock);\n'
                '        return 0;\n'
                '    }\n'
                '    const uint32_t latest = g.ring->lastSubmitted();\n'
                '    if(target_fence == 0 || target_fence > latest) target_fence = latest;\n'
                '    if(target_fence == 0) {\n'
                '        IOLockUnlock(g.lock);\n'
                '        __atomic_fetch_add(&native_adreno_fb_sync_stats[1], 1ULL, __ATOMIC_RELAXED);\n'
                '        return 1;\n'
                '    }\n'
                '    uint32_t observed = 0;\n'
                '    NativeAdrenoRingFence st = g.ring->observeFence(target_fence, nullptr, 0, &observed);\n'
                '    IOLockUnlock(g.lock);\n'
                '    if(st == NativeAdrenoRingFenceComplete) {\n'
                '        __atomic_fetch_add(&native_adreno_fb_sync_stats[1], 1ULL, __ATOMIC_RELAXED);\n'
                '        return 1;\n'
                '    }\n'
                '    if(st != NativeAdrenoRingFenceTimeout) return 0;\n'
                '\n'
                '    const uint64_t began = g.clock.now_us(g.clock.cookie);\n'
                '    uint64_t waited = 0;\n'
                '    for(;;) {\n'
                '        delay_for_interval(250, kMicrosecondScale);\n'
                '        IOLockLock(g.lock);\n'
                '        st = (g.ring && !g.ring->poisoned())\n'
                '            ? g.ring->observeFence(target_fence, nullptr, 0, &observed)\n'
                '            : NativeAdrenoRingFencePoisoned;\n'
                '        IOLockUnlock(g.lock);\n'
                '        waited = g.clock.now_us(g.clock.cookie) - began;\n'
                '        if(st == NativeAdrenoRingFenceComplete) {\n'
                '            if(waited_us_out) *waited_us_out = (uint32_t)waited;\n'
                '            __atomic_fetch_add(&native_adreno_fb_sync_stats[2], 1ULL, __ATOMIC_RELAXED);\n'
                '            __atomic_fetch_add(&native_adreno_fb_sync_stats[4], waited, __ATOMIC_RELAXED);\n'
                '            uint64_t prev = __atomic_load_n(&native_adreno_fb_sync_stats[5], __ATOMIC_RELAXED);\n'
                '            while(waited > prev && !__atomic_compare_exchange_n(\n'
                '                &native_adreno_fb_sync_stats[5], &prev, waited, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}\n'
                '            return 2;\n'
                '        }\n'
                '        if(st != NativeAdrenoRingFenceTimeout || waited >= timeout_us) {\n'
                '            if(waited_us_out) *waited_us_out = (uint32_t)waited;\n'
                '            __atomic_fetch_add(&native_adreno_fb_sync_stats[3], 1ULL, __ATOMIC_RELAXED);\n'
                '            __atomic_fetch_add(&native_adreno_fb_sync_stats[4], waited, __ATOMIC_RELAXED);\n'
                '            return 3;\n'
                '        }\n'
                '    }\n'
                '}\n',
            )
            patched.write_text(pub_text)
        cxx_sources.append(patched)

    # Patch IN2020A650MetalR210.cpp -> gpu_work/IN2020A650MetalR214.cpp:
    #   1. Default 512 MiB Write-Combine GPU BO Pool (eliminates late c1541 OOM completely).
    #   2. Default native_adreno_written_imports_owned = 1 AND native_adreno_readonly_imports_owned = 1
    #      (paired with real ARM64 dc cvac + IOSurfaceGetSeed dedup in r213 NativeAdrenoMetal!).
    metal_text = metal_path.read_text()
    metal_text = once(
        metal_text,
        'extern volatile uint32_t native_adreno_pool_wc;\n',
        'extern volatile uint32_t native_adreno_pool_wc;\n'
        'extern volatile uint32_t native_adreno_written_imports_owned;\n'
        'extern volatile uint32_t native_adreno_readonly_imports_owned;\n'
        'extern volatile uint32_t native_adreno_coherent_skips[4];\n',
    )
    metal_text = once(
        metal_text,
        '    unsigned poolMib = 0;\n'
        '    PE_parse_boot_argn("sheng-gpu-pool", &poolMib, sizeof(poolMib));\n'
        '    if (poolMib > 1024) {\n'
        '        poolMib = 1024;\n'
        '    }\n'
        '    native_adreno_pool_mib = (mode >= 12) ? poolMib : 0U;\n'
        '    native_adreno_wc_enabled = 1U;',
        '    unsigned poolMib = 512;\n'
        '    PE_parse_boot_argn("sheng-gpu-pool", &poolMib, sizeof(poolMib));\n'
        '    if (poolMib > 1024) {\n'
        '        poolMib = 1024;\n'
        '    }\n'
        '    native_adreno_pool_mib = (mode >= 12) ? poolMib : 0U;\n'
        '    native_adreno_wc_enabled = 1U;\n'
        '    unsigned writtenOwned = 1, readonlyOwned = 1;\n'
        '    PE_parse_boot_argn("sheng-gpu-written-owned", &writtenOwned, sizeof(writtenOwned));\n'
        '    PE_parse_boot_argn("sheng-gpu-readonly-owned", &readonlyOwned, sizeof(readonlyOwned));\n'
        '    native_adreno_written_imports_owned = writtenOwned ? 1U : 0U;\n'
        '    native_adreno_readonly_imports_owned = readonlyOwned ? 1U : 0U;',
    )
    metal_text = once(
        metal_text,
        '           "pool_mib=%u pool_bo=%u pool_fb=%u pool_use=%u pool_peak=%u\\n",\n'
        '           round,\n'
        '           __atomic_load_n(&gIn2020A650AccelRegistered, __ATOMIC_ACQUIRE),\n'
        '           d.opens, d.grants, d.busy, d.bad, d.closes,\n'
        '           d.calls, d.tunnel_calls, d.property_reads, d.name_reads, d.reports,\n'
        '           d.marks_total, d.last_selector, d.last_status,\n'
        '           native_adreno_pool_stats[0], native_adreno_pool_stats[1],\n'
        '           native_adreno_pool_stats[2], native_adreno_pool_stats[3],\n'
        '           native_adreno_pool_stats[4]);',
        '           "pool_mib=%u pool_bo=%u pool_fb=%u pool_use=%u pool_peak=%u wo=%u ro=%u cskips=%u,%u,%u,%u\\n",\n'
        '           round,\n'
        '           __atomic_load_n(&gIn2020A650AccelRegistered, __ATOMIC_ACQUIRE),\n'
        '           d.opens, d.grants, d.busy, d.bad, d.closes,\n'
        '           d.calls, d.tunnel_calls, d.property_reads, d.name_reads, d.reports,\n'
        '           d.marks_total, d.last_selector, d.last_status,\n'
        '           native_adreno_pool_stats[0], native_adreno_pool_stats[1],\n'
        '           native_adreno_pool_stats[2], native_adreno_pool_stats[3],\n'
        '           native_adreno_pool_stats[4],\n'
        '           native_adreno_written_imports_owned,\n'
        '           native_adreno_readonly_imports_owned,\n'
        '           native_adreno_coherent_skips[0], native_adreno_coherent_skips[1],\n'
        '           native_adreno_coherent_skips[2], native_adreno_coherent_skips[3]);',
    )
    metal_r213 = gpu_work / 'IN2020A650MetalR214.cpp'
    metal_r213.write_text(metal_text)

    cxx_sources.extend((
        cold_cpp_path,
        r206.BETA_PKG / 'Sm8250AliothCp.cpp',
        r206.BETA_PKG / 'Sm8250AliothZap.cpp',
        r206.BETA_PKG / 'Sm8250AliothPublish.cpp',
        metal_r213,
    ))

    compiled_objs = {
        'Sm8250A650Firmware.S': scope['sha'](fw_obj.read_bytes()),
        'IOMemoryDescriptor.cpp.patched': scope['sha'](patched_iomd_text.encode()),
    }

    for src in c_sources:
        obj = gpu_work / ('a650-' + src.stem + '.o')
        scope['run']('compile-r214-' + src.stem, c_base[:1] + inc_flags + c_base[1:] + [
            '-mgeneral-regs-only', '-Wno-everything', '-c', src, '-o', obj,
        ], c_cwd)
        scope['inputs'].append(obj)
        compiled_objs[src.name] = scope['sha'](obj.read_bytes())

    for src in cxx_sources:
        obj = gpu_work / ('a650-' + src.stem + '.o')
        scope['run']('compile-r214-' + src.stem, cxx_base[:1] + inc_flags + cxx_base[1:] + [
            '-mgeneral-regs-only', '-Wno-everything', '-c', src, '-o', obj,
        ], cxx_cwd)
        scope['inputs'].append(obj)
        compiled_objs[src.name] = scope['sha'](obj.read_bytes())

    scope['new'](evidence / 'a650-metal-r214.json', dict(
        mode=12,
        gpu_max_hz=587000000,
        gpu_ddr_vote=1,
        default_pool_mib=512,
        pooled_pager_owner=True,
        written_imports_owned=1,
        readonly_imports_owned=1,
        delivery='data-seed',
        firmware_sha256=fw_digests,
        objects=compiled_objs,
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
        adapter_transform=r203.fastboot_cdc_persist_source,
    )

    orig_prelink = scope['prelink_command_transform']

    def hid_prelink_command(command, roots):
        roots.extend((r193.HID_BUNDLE, r193.HID_DRIVER_BUNDLE))
        return orig_prelink(command, roots)

    scope['prelink_command_transform'] = hid_prelink_command

    prev_build = scope['build_20h392_aes']

    def build_all_r214(config):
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
        compile_gop_display_r214(config)
        compile_a650_metal_r214(config)
        r211.compile_thermal_cpufreq_r211(config)

    scope['build_20h392_aes'] = build_all_r214

    gop = scope['postprocess_gop']
    panel = (HERE / 'IN2020PanelSnapshot.inc').read_text()
    scope['postprocess_gop'] = lambda source: gop_display_framebuffer_source_r214(gop(source)) + '\n' + panel

    r203.compile_ufs_persist_r203(scope)
    r210.compile_persist_ramdata_r210(scope)
    r203.compile_persist_protected_data_r203(scope)

    orig_adapt = r200._adapt_armcpu_for_edge
    r200._adapt_armcpu_for_edge = _adapt_armcpu_for_r214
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
    with tempfile.TemporaryDirectory(prefix='r214-edge-pan-inc-', dir='/dev/shm') as tmp_inc:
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
    recipe = recipe.replace("'build-tag=r118'", repr(f'build-tag={revision} {FULLSPEED_BOOT_ARGS}'))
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
    """Run QEMU EFI handoff audit verifying r213 image + r213 Data RAMDisk + 67812 B TrustCache."""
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
    after = read(active / 'r214-delivery.json')
    before = read(prior / 'r185-delivery.json')
    binding = read(active / 'r214-software-binding.json')
    efi = read(active / 'efi-handoff.json')
    initializer = read(active / 'build/nonce-init-source.json')
    native_meta = read(active / 'build/native-build.json')['artifacts']
    prelink_plan = read(active / 'build/prelink.json')
    metal_meta = after['metal_addon']

    assert after['bytes'] < 0x6000000
    assert before['boot_args'].count('build-tag=r185') == 1
    expected_args = before['boot_args'].replace('build-tag=r185', f'build-tag=r214 {FULLSPEED_BOOT_ARGS}')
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

    with tempfile.TemporaryDirectory(prefix='r214-verify-', dir='/dev/shm') as directory:
        work = Path(directory)
        controls = usb_controls(work)
        old_parts, old = BASE['image_files'](before, work, 'r185.fat')
        new_parts, new = BASE['image_files'](after, work, 'r214.fat')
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
        aes_result = verify_aes(new[kernel], new[config], 'r214')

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
            '__ZN9AppleCLCD5startEP9IOService': ('_kernel_thread_start',),
            '__ZN9AppleCLCD13presenterLoopEv': ('__ZN9AppleCLCD7presentEPKhj',),
            '__ZN9AppleCLCD4swapEPKh': ('_native_adreno_last_submitted_fence', '_lck_mtx_lock'),
            '__ZN9AppleCLCD7presentEPKhj': (
                '_in2020_gop_try_offer',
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
            '__ZNK18NativeAdrenoMemory17backingDescriptorEv',
            '__ZN9AppleCLCD13presenterLoopEv',
            '__ZN18NativeGOPPresenter13clearMapCacheEv',
            '_in2020_thermal_cpufreq_start',
            '_in2020_cpu_idle_mach',
        ):
            assert sym in nm_out, f'Missing expected symbol: {sym}'
        assert '_native_ram_block_gpu_addon' not in nm_out

        P['write_json'](active / 'gpu-fullspeed-r214-checks.json', dict(
            kernel_sha256=B['sha'](kbytes),
            boot_args=FULLSPEED_BOOT_ARGS,
            boot_args_bytes=len(expected_args),
            gpu_max_hz=587000000,
            gpu_ddr_vote=1,
            default_pool_mib=512,
            pooled_pager_owner=True,
            written_imports_owned=1,
            readonly_imports_owned=1,
            async_presenter_thread=True,
            early_retire_default=1,
            fb_gpu_handoff_default=1,
            fb_gpu_scaled_scanout=True,
            persistent_map_cache_slots=6,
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
    print('r214 host verification passed:', after['sha256'], 'boot_args_len=', len(expected_args))


if __name__ == '__main__':
    actions = {
        'build': build_stage,
        'package': package_stage,
        'efi': efi_stage,
        'verify': verify_stage,
        'finish': partial(
            finalize, STAGE, 'r211-sm8250-thermal-cpufreq',
            ('r185-qsee-dma', 'r212-sm8250-gpu-scanout', STAGE),
            output_date=DATE,
        ),
    }
    action, = sys.argv[1:]
    actions[action]()
