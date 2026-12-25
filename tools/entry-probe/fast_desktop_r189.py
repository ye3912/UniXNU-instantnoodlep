"""Eliminate CPU-0 framebuffer & UFS bottlenecks and boot 20H392 directly to SpringBoard."""
import difflib
from functools import partial
from hashlib import sha256, sha384
import json
from pathlib import Path
import plistlib
import runpy
import struct
import subprocess
import sys
import tempfile

from build_r183_data import DATA_BYTES, qualify
from compile_r134 import once
from finalize_r152 import finalize
from identity_r160 import verify_aes
import migration_r157 as migration
from package_r146 import CODEC_SHA, REFERENCE
import qsee_dma_r185 as parent


HERE = Path(__file__).resolve().parent
UFS_SOURCE = Path('/home/ye3912/unixnu-work/UniXNU-instantnoodlep-beta/drivers/Sm8250Ufs')
STAGE = 'r189-fast-desktop'
PARENT = parent.STAGE
DATE = '2026-11-28'
SCREEN = parent.SCREEN
DATA = parent.data
ACTIVATION_CHOSEN = (
    ('certificate-production-status', struct.pack('<I', 0)),
    ('effective-production-status-ap', struct.pack('<I', 0)),
    ('certificate-security-mode', struct.pack('<I', 1)),
    ('effective-security-mode-sep', struct.pack('<I', 1)),
)
SKIP_PREFS = (
    (
        'purplebuddy',
        '/private/var/mobile/Library/Preferences/com.apple.purplebuddy.plist',
        {
            'SetupDone': True,
            'SetupFinishedAllSteps': True,
            'SetupVersion': 11,
            'daemonizeNeedsToRun': False,
        },
    ),
    (
        'purplebuddy_notbackedup',
        '/private/var/mobile/Library/Preferences/com.apple.purplebuddy.notbackedup.plist',
        {
            'ShouldRunDiagnosticsMiniBuddy': False,
            'ShouldRunHSA2MiniBuddy': False,
            'ShouldRunKeychainSyncMiniBuddy': False,
            'ShouldRunMesaMiniBuddy': False,
            'ShouldRunPaymentMiniBuddy': False,
            'ShouldRunStandardMiniBuddy': False,
            'SilentICDPUpgrade': False,
        },
    ),
    (
        'managedconfiguration_notbackedup',
        '/private/var/mobile/Library/Preferences/com.apple.managedconfiguration.notbackedup.plist',
        {
            'LockdownActivationIndicatesCloudConfigurationAvailable': False,
        },
    ),
    (
        'springboard',
        '/private/var/mobile/Library/Preferences/com.apple.springboard.plist',
        {
            'MCForceShowCloudConfigurationUI': False,
            'SBDisableAutoDim': True,
            'SBDontDimOrLockOnAC': True,
            'SBDisableIdleSleep': True,
        },
    ),
)
FORBIDDEN_SKIP_BYTES = (
    b'BKNoWatchdogs',
    b'FBLaunchWatchdogExceptions',
    b'com.apple.migration.plist',
)
MARKERS = tuple(
    marker.replace(b'r185\0', b'r189\0')
          .replace(b'SMUI185', b'SMUI189')
          .replace(b'SMUI189 NEXT delay=90', b'SMUI189 NEXT delay=60')
    for marker in parent.MARKERS
) + (
    b'SMFB189 SHADOW',
    b'SMFB189 PRESENT',
    b'SMSKIP189 PREFS',
    b'containermanagerd\0',
    b'runningboardd\0',
)


def encoded_skip_prefs():
    rows = []
    for name, path, values in SKIP_PREFS:
        payload = plistlib.dumps(values, fmt=plistlib.FMT_BINARY)
        assert all(bad not in payload and bad not in path.encode() for bad in FORBIDDEN_SKIP_BYTES), name
        assert len(payload) <= 4096, name
        rows.append((name, path, payload))
    return rows


def skip_prefs_c_code():
    lines = [
        '/* Official 20H392 Skip Setup binary plists; real migration & original watchdog retained. */',
        'struct in2020_skip_pref { const char *path; const uint8_t *data; size_t len; };',
    ]
    for name, _, payload in encoded_skip_prefs():
        hex_bytes = ', '.join(f'0x{b:02x}' for b in payload)
        lines.append(f'static const uint8_t in2020_skip_plist_{name}[{len(payload)}] = {{{hex_bytes}}};')
    lines.append('static const struct in2020_skip_pref in2020_skip_prefs[] = {')
    for name, path, payload in encoded_skip_prefs():
        lines.append(f'    {{"{path}", in2020_skip_plist_{name}, sizeof(in2020_skip_plist_{name})}},')
    lines.append('};')
    lines.append(r'''
static uint64_t
in2020_restore_boot_ms(void)
{
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
    return ns / 1000000ULL;
}

static int __attribute__((noinline))
in2020_write_skip_prefs(proc_t p, user_addr_t scratch, mount_t data, uint8_t *readback)
{
    static const char prefs_dir[] = "/private/var/mobile/Library/Preferences";
    static const char stage_path[] = "/private/var/mobile/Library/Preferences/.in2020-skip-stage";
    vfs_context_t ctx = vfs_context_current();
    vnode_t dir = NULLVP;
    int error = kdi_lookup(prefs_dir, &dir, data, false);
    if (!error) {
        if (vnode_vtype(dir) != VDIR) error = ENOTDIR;
        vnode_put(dir);
    }
    unsigned written = 0;
    for (unsigned i = 0; !error && i < sizeof(in2020_skip_prefs) / sizeof(in2020_skip_prefs[0]); ++i) {
        const struct in2020_skip_pref *entry = &in2020_skip_prefs[i];
        if (!readback || entry->len == 0 || entry->len > KCM_CHUNK) { error = EINVAL; break; }
        vnode_t existing = NULLVP;
        int lookup_err = kdi_lookup(entry->path, &existing, data, false);
        if (!lookup_err) { vnode_put(existing); error = EEXIST; break; }
        if (lookup_err != ENOENT) { error = lookup_err; break; }

        vnode_t file = NULLVP;
        error = kdi_new(stage_path, &file);
        if (!error) {
            if (vnode_mount(file) != data) error = EAUTH;
            int residual = 0;
            if (!error) {
                error = vn_rdwr(UIO_WRITE, file, (caddr_t)(uintptr_t)entry->data, (int)entry->len,
                    0, UIO_SYSSPACE, IO_SYNC | IO_NOCACHE, vfs_context_ucred(ctx), &residual, NULL);
                if (!error && residual) error = EIO;
            }
            if (!error) {
                struct vnode_attr a;
                VATTR_INIT(&a);
                VATTR_SET(&a, va_uid, 501);
                VATTR_SET(&a, va_gid, 501);
                VATTR_SET(&a, va_mode, 0600);
                error = vnode_setattr(file, &a, ctx);
            }
            if (!error) error = VNOP_FSYNC(file, MNT_WAIT, ctx);
            int closed = vnode_close(file, FREAD | FWRITE, ctx);
            if (!error) error = closed;
        }
        if (!error) {
            error = kdi_path(scratch, stage_path, 0x100);
            if (!error) error = kdi_path(scratch, entry->path, 0x600);
            if (!error) {
                struct rename_args ra = {.from = scratch + 0x100, .to = scratch + 0x600};
                int32_t result = 0;
                error = rename(p, &ra, &result);
            }
        }
        if (!error) {
            vnode_t check = NULLVP;
            error = kdi_lookup(entry->path, &check, data, false);
            if (!error) {
                struct vnode_attr a;
                VATTR_INIT(&a);
                VATTR_WANTED(&a, va_uid);
                VATTR_WANTED(&a, va_gid);
                VATTR_WANTED(&a, va_mode);
                VATTR_WANTED(&a, va_nlink);
                VATTR_WANTED(&a, va_data_size);
                VATTR_WANTED(&a, va_dataprotect_class);
                error = vnode_getattr(check, &a, ctx);
                if (!error && (!VATTR_IS_SUPPORTED(&a, va_uid) || !VATTR_IS_SUPPORTED(&a, va_gid) ||
                    !VATTR_IS_SUPPORTED(&a, va_mode) || !VATTR_IS_SUPPORTED(&a, va_nlink) ||
                    !VATTR_IS_SUPPORTED(&a, va_data_size) || !VATTR_IS_SUPPORTED(&a, va_dataprotect_class) ||
                    a.va_uid != 501 || a.va_gid != 501 || (a.va_mode & 07777) != 0600 ||
                    a.va_nlink != 1 || a.va_data_size != entry->len || a.va_dataprotect_class != 4)) {
                    error = EAUTH;
                }
                if (!error) {
                    error = VNOP_OPEN(check, FREAD, ctx);
                    if (!error) {
                        int residual = 0;
                        error = vn_rdwr(UIO_READ, check, (caddr_t)readback, (int)entry->len,
                            0, UIO_SYSSPACE, IO_NOCACHE, vfs_context_ucred(ctx), &residual, NULL);
                        if (!error && (residual || memcmp(readback, entry->data, entry->len))) error = EAUTH;
                        int closed = VNOP_CLOSE(check, FREAD, ctx);
                        if (!error) error = closed;
                    }
                }
                vnode_put(check);
            }
        }
        if (!error) written++;
    }
    if (!error) error = VFS_SYNC(data, MNT_WAIT, ctx);
    printf("SMSKIP189 PREFS errno=%d count=%u boot_ms=%llu\n", error, written, in2020_restore_boot_ms());
    return error;
}
''')
    return '\n'.join(lines) + '\n'


def restore_source(source):
    source = SCREEN.base.repair.restore_source(source)
    anchor = 'static int\nin2020_restore_data('
    source = once(source, anchor, skip_prefs_c_code() + '\n' + anchor)
    source = once(
        source,
        '    printf("SMDATA133 CAPACITY errno=%d free=%llu required=%llu\\n",\n'
        '        error, free_bytes, IN2020_RESTORE_BYTES);',
        '    printf("SMDATA133 CAPACITY errno=%d free=%llu required=%llu boot_ms=%llu\\n",\n'
        '        error, free_bytes, IN2020_RESTORE_BYTES, in2020_restore_boot_ms());',
    )
    source = once(
        source,
        '    printf("SMDATA133 TEMPLATE errno=%d entries=%u bytes=%llu writes=%llu reads=%llu\\n",\n'
        '        error, completed, bytes, writes, reads);',
        '    printf("SMDATA133 TEMPLATE errno=%d entries=%u bytes=%llu writes=%llu reads=%llu boot_ms=%llu\\n",\n'
        '        error, completed, bytes, writes, reads, in2020_restore_boot_ms());',
    )
    sysbag = '    printf("SMDATA133 SYSTEMBAG errno=%d bytes=%u\\n", error, error ? 0 : KSI_BYTES);'
    source = once(
        source,
        sysbag,
        '    printf("SMDATA133 SYSTEMBAG errno=%d bytes=%u boot_ms=%llu\\n", error, error ? 0 : KSI_BYTES, in2020_restore_boot_ms());\n'
        '    if (!error) error = in2020_write_skip_prefs(p, scratch, data, work->scan.buffer);\n'
        '    if (!error) error = in2020_restore_identity(p, data, device);',
    )
    return source


def fast_framebuffer_source(source):
    source = once(
        source,
        '#include <IOKit/IOService.h>\n',
        '#include <IOKit/IOService.h>\n#include <IOKit/IOBufferMemoryDescriptor.h>\n',
    )
    source = once(
        source,
        '\tuint32_t      fLayerSurface[KEBAB_FB_LAYERS]; /* displayed per layer */\n',
        '\tuint32_t      fLayerSurface[KEBAB_FB_LAYERS]; /* displayed per layer */\n'
        '\tIOBufferMemoryDescriptor *fShadow;\n'
        '\tuint8_t      *fShadowPixels;\n'
        '\tsize_t        fShadowBytes;\n'
        '\tbool          fShadowValid;\n'
        '\tuint64_t      fPresentCount;\n',
    )
    source = once(
        source,
        '\tfConsolePaused = false;\n\treturn true;',
        '\tfConsolePaused = false;\n'
        '\tfShadow = NULL;\n'
        '\tfShadowPixels = NULL;\n'
        '\tfShadowBytes = 0;\n'
        '\tfShadowValid = false;\n'
        '\tfPresentCount = 0;\n'
        '\treturn true;',
    )
    source = once(
        source,
        '\tfPixels = 0;\n\tif (fLock != NULL) {',
        '\tfPixels = 0;\n'
        '\tfShadowPixels = NULL;\n'
        '\tfShadowBytes = 0;\n'
        '\tfShadowValid = false;\n'
        '\tOSSafeReleaseNULL(fShadow);\n'
        '\tif (fLock != NULL) {',
    )
    source = once(
        source,
        '\tfPixels = fSurface != NULL ? fSurface->kernelAddress() : 0;\n',
        '\tfPixels = fSurface != NULL ? fSurface->kernelAddress() : 0;\n'
        '\tfShadowBytes = (size_t)fRowBytes * fHeight;\n'
        '\tfShadow = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, kIODirectionInOut, fShadowBytes, PAGE_SIZE);\n'
        '\tfShadowPixels = fShadow != NULL ? static_cast<uint8_t *>(fShadow->getBytesNoCopy()) : NULL;\n'
        '\tfShadowValid = false;\n'
        '\tfPresentCount = 0;\n'
        '\tIOLog("SMFB189 SHADOW bytes=%zu ready=%u\\n", fShadowBytes, (unsigned)(fShadowPixels != NULL));\n',
    )
    source = once(
        source,
        '\tmemset((void *)fPixels, 0, (size_t)fRowBytes * fHeight);\n}',
        '\tmemset((void *)fPixels, 0, (size_t)fRowBytes * fHeight);\n'
        '\tfShadowValid = false;\n}',
    )
    source = once(
        source,
        '\t/* Never overwrite the panic screen with a subsequent queued GUI frame. */\n'
        '\tif (panic_active()) return;\n',
        '\t/* Never overwrite the panic screen with a subsequent queued GUI frame. */\n'
        '\tif (panic_active()) return;\n'
        '\tconst uint64_t present_start = mach_absolute_time();\n'
        '\tuint64_t diff_bytes = 0;\n'
        '\tbool used_fast = false;\n',
    )
    old_loop = '''            for (int32_t y = top; y < bottom; y++) {
                if (panic_active()) { s->release(); return; }
                uint32_t iy = sy + kebab_fb_sample(y, fHeight, fLogicalH, dy, h, sh);
                volatile uint32_t *to = (volatile uint32_t *)(fPixels + (uint64_t)y * fRowBytes);
                const uint8_t *row = (const uint8_t *)(src + s->offset + (uint64_t)iy * s->bytesPerRow);
                for (int32_t x = left; x < right; x++) {
                    uint32_t ix = sx + kebab_fb_sample(x, fWidth, fLogicalW, dx, w, sw);
                    const uint8_t *pixel = row + (uint64_t)ix * bpe;
                    /* GOP may be Device memory. Keep individual aligned
                     * 32-bit volatile stores, including the BGRA path. */
                    to[x] = wide ? kpf_gop_pixel(pixel) :
                        ((uint32_t)pixel[0] | (uint32_t)pixel[1] << 8 |
                         (uint32_t)pixel[2] << 16 | (uint32_t)pixel[3] << 24);
                }
                trace.bytes += (uint64_t)(right - left) * 4;
            }'''
    fast_loop = '''            const bool full_rect = left == 0 && top == 0 &&
                right == (int32_t)fWidth && bottom == (int32_t)fHeight;
            const bool fast1to1 = !wide && bpe == 4 && s->pixelFormat == KEBAB_FB_FORMAT_BGRA &&
                fLogicalW == fWidth && fLogicalH == fHeight &&
                w == sw && h == sh &&
                left >= dx && right <= dx + w && top >= dy && bottom <= dy + h;
            if (fast1to1) {
                used_fast = true;
                const bool has_shadow = fShadowPixels != NULL && fShadowBytes >= (size_t)fRowBytes * fHeight;
                const bool diff_mode = has_shadow && fShadowValid;
                const size_t row_bytes = (size_t)(right - left) * 4;
                for (int32_t y = top; y < bottom; y++) {
                    if (panic_active()) { s->release(); return; }
                    const uint8_t *srow = (const uint8_t *)(src + s->offset +
                        (uint64_t)(sy + (y - dy)) * s->bytesPerRow) + (uint64_t)(sx + (left - dx)) * 4;
                    uint8_t *drow = (uint8_t *)(fPixels + (uint64_t)y * fRowBytes) + (uint64_t)left * 4;
                    uint8_t *hrow = has_shadow ?
                        (fShadowPixels + (uint64_t)y * fRowBytes + (uint64_t)left * 4) : NULL;
                    const bool aligned8 = (((uintptr_t)drow | (uintptr_t)srow |
                        (uintptr_t)hrow | row_bytes) & 7u) == 0;
                    if (aligned8) {
                        const uint64_t *sp = reinterpret_cast<const uint64_t *>((uintptr_t)srow);
                        volatile uint64_t *dp = reinterpret_cast<volatile uint64_t *>((uintptr_t)drow);
                        const size_t qcount = row_bytes >> 3;
                        if (diff_mode) {
                            uint64_t *hp = reinterpret_cast<uint64_t *>((uintptr_t)hrow);
                            size_t q = 0;
                            for (; q + 8 <= qcount; q += 8) {
                                uint64_t v0 = sp[q], v1 = sp[q + 1], v2 = sp[q + 2], v3 = sp[q + 3];
                                uint64_t v4 = sp[q + 4], v5 = sp[q + 5], v6 = sp[q + 6], v7 = sp[q + 7];
                                if (((v0 ^ hp[q]) | (v1 ^ hp[q + 1]) | (v2 ^ hp[q + 2]) | (v3 ^ hp[q + 3]) |
                                     (v4 ^ hp[q + 4]) | (v5 ^ hp[q + 5]) | (v6 ^ hp[q + 6]) | (v7 ^ hp[q + 7])) == 0) {
                                    continue;
                                }
                                hp[q] = v0; hp[q + 1] = v1; hp[q + 2] = v2; hp[q + 3] = v3;
                                hp[q + 4] = v4; hp[q + 5] = v5; hp[q + 6] = v6; hp[q + 7] = v7;
                                dp[q] = v0; dp[q + 1] = v1; dp[q + 2] = v2; dp[q + 3] = v3;
                                dp[q + 4] = v4; dp[q + 5] = v5; dp[q + 6] = v6; dp[q + 7] = v7;
                                diff_bytes += 64;
                            }
                            for (; q < qcount; q++) {
                                uint64_t v = sp[q];
                                if (v != hp[q]) {
                                    hp[q] = v;
                                    dp[q] = v;
                                    diff_bytes += 8;
                                }
                            }
                        } else if (has_shadow) {
                            uint64_t *hp = reinterpret_cast<uint64_t *>((uintptr_t)hrow);
                            for (size_t q = 0; q < qcount; q++) {
                                uint64_t v = sp[q];
                                hp[q] = v;
                                dp[q] = v;
                            }
                            diff_bytes += row_bytes;
                        } else {
                            for (size_t q = 0; q < qcount; q++) {
                                dp[q] = sp[q];
                            }
                            diff_bytes += row_bytes;
                        }
                    } else {
                        const uint32_t *sp32 = reinterpret_cast<const uint32_t *>((uintptr_t)srow);
                        volatile uint32_t *dp32 = reinterpret_cast<volatile uint32_t *>((uintptr_t)drow);
                        uint32_t *hp32 = has_shadow ? reinterpret_cast<uint32_t *>((uintptr_t)hrow) : NULL;
                        const size_t pcount = row_bytes >> 2;
                        for (size_t p = 0; p < pcount; p++) {
                            uint32_t v = sp32[p];
                            if (hp32) hp32[p] = v;
                            dp32[p] = v;
                        }
                        diff_bytes += row_bytes;
                    }
                    trace.bytes += (uint64_t)row_bytes;
                }
                if (has_shadow && !diff_mode && full_rect) {
                    fShadowValid = true;
                }
            } else {
                fShadowValid = false;
                for (int32_t y = top; y < bottom; y++) {
                    if (panic_active()) { s->release(); return; }
                    uint32_t iy = sy + kebab_fb_sample(y, fHeight, fLogicalH, dy, h, sh);
                    volatile uint32_t *to = (volatile uint32_t *)(fPixels + (uint64_t)y * fRowBytes);
                    const uint8_t *row = (const uint8_t *)(src + s->offset + (uint64_t)iy * s->bytesPerRow);
                    for (int32_t x = left; x < right; x++) {
                        uint32_t ix = sx + kebab_fb_sample(x, fWidth, fLogicalW, dx, w, sw);
                        const uint8_t *pixel = row + (uint64_t)ix * bpe;
                        to[x] = wide ? kpf_gop_pixel(pixel) :
                            ((uint32_t)pixel[0] | (uint32_t)pixel[1] << 8 |
                             (uint32_t)pixel[2] << 16 | (uint32_t)pixel[3] << 24);
                    }
                    trace.bytes += (uint64_t)(right - left) * 4;
                }
                diff_bytes += trace.bytes;
            }'''
    source = once(source, old_loop, fast_loop)
    source = once(
        source,
        '\tIOLockLock(fLock);\n\tfTracePresented++;fTraceLast = trace;',
        '\tif (diff_bytes > 0) {\n'
        '\t\t__asm__ volatile("dsb oshst" ::: "memory");\n'
        '\t}\n'
        '\tfPresentCount++;\n'
        '\tif (fPresentCount <= 3 || fPresentCount == 10 || fPresentCount == 60 || (fPresentCount % 600) == 0) {\n'
        '\t\tconst uint64_t present_end = mach_absolute_time();\n'
        '\t\tuint64_t dt_ns = 0, boot_ns = 0;\n'
        '\t\tabsolutetime_to_nanoseconds(present_end - present_start, &dt_ns);\n'
        '\t\tabsolutetime_to_nanoseconds(present_end, &boot_ns);\n'
        '\t\tIOLog("SMFB189 PRESENT count=%llu swap=%u boot_ms=%llu us=%llu diff=%llu bytes=%llu shadow=%u fast=%u\\n",\n'
        '\t\t    fPresentCount, swapID, boot_ns / 1000000ULL, dt_ns / 1000ULL,\n'
        '\t\t    diff_bytes, trace.bytes, fShadowValid ? 1u : 0u, used_fast ? 1u : 0u);\n'
        '\t}\n'
        '\tIOLockLock(fLock);\n\tfTracePresented++;fTraceLast = trace;',
    )
    return source


def patch_ufs_transport(source):
    assert 'command == Command::WriteStore || command == Command::SyncStore' in source
    source = once(
        source,
        '\tResult submit(Port &port, Command command, uint32_t lba = 0, const uint8_t *source = nullptr)\n',
        '\tResult submit(Port &port, Command command, uint32_t lba = 0, const uint8_t *source = nullptr, bool computeDiag = true)\n',
    )
    source = once(
        source,
        '\t\t\t\t\tconst volatile uint8_t *data = port.bytes + kData;\n'
        '\t\t\t\t\tfor (unsigned i = 0; i < sizeof(r.data); i++) r.data[i] = data[i];\n'
        '\t\t\t\t\tif (command == Command::ReadBlock) {\n',
        '\t\t\t\t\tconst volatile uint8_t *data = port.bytes + kData;\n'
        '\t\t\t\t\tif (computeDiag || command != Command::ReadBlock) {\n'
        '\t\t\t\t\t\tfor (unsigned i = 0; i < sizeof(r.data); i++) r.data[i] = data[i];\n'
        '\t\t\t\t\t}\n'
        '\t\t\t\t\tif (computeDiag && command == Command::ReadBlock) {\n',
    )
    return source


def patch_ufs_block(source):
    source = once(
        source,
        '\t\tlast = transport.submit(port, SmUfsProbe59::Command::ReadBlock, lba);\n',
        '\t\tlast = transport.submit(port, SmUfsProbe59::Command::ReadBlock, lba, nullptr, false);\n',
    )
    source = once(
        source,
        '\t\tconst volatile uint8_t *in = port.bytes + SmUfsProbe59::kData;\n'
        '\t\tfor (unsigned i = 0; i < 4096; i++) out[i] = in[i];\n',
        '\t\tmemcpy(out, reinterpret_cast<const void *>(reinterpret_cast<uintptr_t>(port.bytes) + SmUfsProbe59::kData), 4096);\n',
    )
    return source


def compile_ufs_fast(scope):
    work, evidence = scope['w'], scope['E']
    old_obj = work / 'UfsPartitions.o'
    assert old_obj.is_file() and old_obj not in scope['compiled']
    ufs_partitions = work / 'ufs-partitions'
    userdata_headers = work / 'userdata-headers'
    assert (ufs_partitions / 'NativeUfs.cpp').is_file()
    assert (ufs_partitions / 'Probe59Transport.h').is_file()
    assert userdata_headers.is_dir()

    fast_dir = work / 'ufs-fast'
    fast_dir.mkdir()
    (fast_dir / 'NativeUfs.cpp').write_bytes((ufs_partitions / 'NativeUfs.cpp').read_bytes())
    (fast_dir / 'Probe59Runner.h').write_bytes((ufs_partitions / 'Probe59Runner.h').read_bytes())
    transport_before = (ufs_partitions / 'Probe59Transport.h').read_text()
    transport_after = patch_ufs_transport(transport_before)
    (fast_dir / 'Probe59Transport.h').write_text(transport_after)

    block_before = (UFS_SOURCE / 'Probe65Block.h').read_text()
    block_after = patch_ufs_block(block_before)
    (fast_dir / 'Probe65Block.h').write_text(block_after)

    changes = []
    changes.extend(difflib.unified_diff(
        transport_before.splitlines(True), transport_after.splitlines(True),
        'a/Probe59Transport.h', 'b/Probe59Transport.h',
    ))
    changes.extend(difflib.unified_diff(
        block_before.splitlines(True), block_after.splitlines(True),
        'a/Probe65Block.h', 'b/Probe65Block.h',
    ))
    (evidence / 'ufs-fast.patch').write_text(''.join(changes))

    record_path = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    flags, cwd = scope['mb'].compile_flags(json.loads(record_path.read_text().strip().rstrip(',')))
    new_obj = fast_dir / 'UfsPartitions.o'
    command = [flag for flag in flags if not flag.startswith('-W')] + [
        '-I', str(fast_dir),
        '-I', str(userdata_headers),
        '-I', str(ufs_partitions),
        '-I', str(UFS_SOURCE),
        '-I', str(UFS_SOURCE.parents[1] / 'package'),
        '-I', str(scope['B']['TREE'] / 'build/storage-abi/include'),
        '-mgeneral-regs-only', '-Wno-everything',
        '-c', fast_dir / 'NativeUfs.cpp', '-o', new_obj,
    ]
    scope['run']('compile-r189-ufs-fast', command, cwd)

    ufs_meta = json.loads((evidence / 'ufs-source.json').read_bytes())
    pinned = ufs_meta['bindings']
    deps = subprocess.check_output(['llvm-nm', '-uj', new_obj], env=scope['ENV'], text=True).splitlines()
    names = ('IOBlockStorageDevice', 'IOBlockStorageDriver', 'IOMedia', 'IOStorage',
             'IOPartitionScheme', 'IOGUIDPartitionScheme')
    imports = sorted(name for name in deps if any(cls in name for cls in names))
    assert imports and set(imports) <= set(pinned), set(imports) - set(pinned)

    scope['compiled'][old_obj] = new_obj
    scope['new'](evidence / 'ufs-fast.json', dict(
        previous_object_sha256=scope['sha'](old_obj.read_bytes()),
        object_sha256=scope['sha'](new_obj.read_bytes()),
        transport_before_sha256=scope['sha'](transport_before.encode()),
        transport_after_sha256=scope['sha'](transport_after.encode()),
        block_before_sha256=scope['sha'](block_before.encode()),
        block_after_sha256=scope['sha'](block_after.encode()),
        storage_imports=imports,
        production_crc_skipped=True,
        diagnostic_crc_default_preserved=True,
        write_and_sync_guard_preserved=True,
    ))


def bsd_for_stage(source):
    source = SCREEN.parent.bsd_source(source.replace('SMUI189', 'SMUI180')).replace('SMUI180', 'SMUI189')
    source = once(source, '{"installd", "INSTALLD", -1},', '{"containermanagerd", "INSTALLD", -1},')
    source = once(source, '{"MobileGestaltHelper", "MG-HELPER", 501},', '{"runningboardd", "MG-HELPER", -1},')
    source = once(source, '    if (round <= 2) {', '    if (round <= 4) {')
    source = once(
        source,
        'static void __attribute__((noinline))\nin2020_migration_core_report(',
        '''static uint64_t
in2020_observer_boot_ms(void)
{
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
    return ns / 1000000ULL;
}

static void __attribute__((noinline))
in2020_migration_core_report(''',
    )
    source = once(
        source,
        '    printf("SMUI189 SAMPLE_BEGIN round=%u\\n", round);',
        '    printf("SMUI189 SAMPLE_BEGIN round=%u boot_ms=%llu\\n", round, in2020_observer_boot_ms());',
    )
    source = once(
        source,
        '    printf("SMUI189 SAMPLE_END round=%u\\n", round);',
        '    printf("SMUI189 SAMPLE_END round=%u boot_ms=%llu\\n", round, in2020_observer_boot_ms());',
    )
    source = once(
        source,
        ''' else if (round == 2 && !panic_active()) {
        uint64_t next;
        clock_interval_to_deadline(90, NSEC_PER_SEC, &next);
        thread_call_enter_delayed(migration_callout, next);
        printf("SMUI189 NEXT delay=90\\n");
    }''',
        ''' else if (round >= 2 && round < 16 && !panic_active()) {
        uint64_t next;
        clock_interval_to_deadline(60, NSEC_PER_SEC, &next);
        thread_call_enter_delayed(migration_callout, next);
        printf("SMUI189 NEXT delay=60 round=%u\\n", round + 1);
    }''',
    )
    source = once(
        source,
        '    kebab_mgs_file(5, "/private/var/mobile/Library/Preferences/com.apple.purplebuddy.plist", false);',
        '    kebab_mgs_file(5, "/private/var/mobile/Library/Preferences/com.apple.purplebuddy.plist", false);\n'
        '    kebab_mgs_file(6, "/private/var/mobile/Library/Preferences/com.apple.springboard.plist", false);',
    )
    return source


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
    gop = scope['postprocess_gop']
    panel = (HERE / 'IN2020PanelSnapshot.inc').read_text()
    scope['postprocess_gop'] = lambda source: fast_framebuffer_source(gop(source)) + '\n' + panel
    compile_ufs_fast(scope)


def activation_adt(raw):
    codec_path = REFERENCE / 'adt-codec.py'
    assert sha256(codec_path.read_bytes()).hexdigest() == CODEC_SHA
    codec = runpy.run_path(str(codec_path))
    tree, end = codec['parse'](raw)
    assert end == len(raw)
    chosen = next(child for child in tree[1] if dict(child[0]).get('name') == b'chosen\0')
    existing = dict(chosen[0])
    for key, value in ACTIVATION_CHOSEN:
        assert key not in existing, f'Expected {key} absent in parent ADT'
        chosen[0].append((key, value))
    encoded = codec['encode'](tree)
    reparsed, reparsed_end = codec['parse'](encoded)
    assert reparsed_end == len(encoded)
    return encoded


def verify_stage():
    from verify_r133 import BASE, B, P, V, read
    from verify_r152 import E, usb_controls
    from package_r151 import PROPERTY as CHOSEN_PROP, VALUE as CHOSEN_VAL

    active = E.parent / STAGE
    prior = E.parent / PARENT
    after = read(active / 'r189-delivery.json')
    before = read(prior / 'r185-delivery.json')
    binding = read(active / 'r189-software-binding.json')
    efi = read(active / 'efi-handoff.json')
    initializer = read(active / 'build/nonce-init-source.json')
    native_meta = read(active / 'build/native-build.json')['artifacts']

    assert after['bytes'] < 0x6000000
    assert before['boot_args'].count('build-tag=r185') == 1
    expected_args = before['boot_args'].replace('build-tag=r185', 'build-tag=r189')
    assert after['boot_args'] == expected_args
    assert after['sha256'] == efi['source_image_sha256'] == binding['final_image_sha256']
    assert after['software_binding_sha256'] == B['sha'](P['PORT']['canonical'](binding))
    assert after['fat_readback_verified'] and after['apple_executables_unchanged'] == 17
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

    with tempfile.TemporaryDirectory(prefix='r189-verify-', dir='/dev/shm') as directory:
        work = Path(directory)
        controls = usb_controls(work)
        old_parts, old = BASE['image_files'](before, work, 'r185.fat')
        new_parts, new = BASE['image_files'](after, work, 'r189.fat')
        assert all(new_parts[key] == old_parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))
        assert new.keys() == old.keys()
        assert all(new[key] == old[key] for key in old.keys() - changed)
        assert B['sha'](new[kernel]) == after['kernel_sha256'] != before['kernel_sha256']
        assert new[config] == old[config].replace(before['boot_args'].encode(), expected_args.encode())

        # Verify exact ADT transform (only the 4 GF 0535/0536 /chosen properties + updated boot-manifest-hash).
        expected_adt = activation_adt(old[adt])
        chosen = BASE['PORT']['READ_NODES'](new[adt])['/chosen']
        expected_chosen = BASE['PORT']['READ_NODES'](expected_adt)['/chosen']
        offset = expected_chosen['boot-manifest-hash']['value_offset']
        manifest = sha384(P['PORT']['canonical'](binding['inputs'])).digest()
        expected_adt = expected_adt[:offset] + manifest + expected_adt[offset + len(manifest):]
        assert new[adt] == expected_adt
        assert chosen[CHOSEN_PROP]['hex'] == CHOSEN_VAL
        for key, value in ACTIVATION_CHOSEN:
            assert chosen[key]['hex'] == value.hex()
        assert B['sha'](new[adt]) == after['adt_sha256'] == binding['final_adt_sha256']
        assert all(item in new[kernel] for item in MARKERS)
        for bad in (b'BKNoWatchdogs', b'FBLaunchWatchdogExceptions'):
            assert bad not in new[kernel], f'Forbidden string found in kernel: {bad!r}'
        aes_result = verify_aes(new[kernel], new[config], 'r189')

        # Run full native symbol / callsite / QSEE DMA32 / startup shape / r189 fast-path checks.
        native = work / 'native'
        V['native_file'](after, native)
        raw_native = native.read_bytes()
        kbytes = new[kernel]

        # Inherited r166/r170/r177/r178/r179/r180/r181/r185 checks.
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
        }.items():
            sites = V['branch_sites'](native, caller, include_tail=True)
            for target in targets:
                assert sites.get(target), (caller, target, sorted(sites))
                assert all(BASE['at'](kbytes, a, 4) == BASE['at'](raw_native, a, 4) for a in sites[target])

        # Verify r185 QSEE DMA32 scratch alignment and all r181/r180/r179/r178/r177/r175 invariants.
        parent.verify(active, work, native, kbytes)

        # Verify UFS fast submit symbol exists in native (5-arg submit with bool computeDiag).
        nm_out = subprocess.check_output(['/usr/bin/llvm-nm', native], text=True)
        assert '__ZN12SmUfsProbe599Transport6submitI11Probe59PortEENS_6ResultERT_NS_7CommandEjPKhb' in nm_out

        # Verify r189 skip prefs receipt (exact 4 plists, no watchdog bypass, no fake migration).
        skip_receipt = [
            dict(name=n, path=p, bytes=len(b), sha256=sha256(b).hexdigest())
            for n, p, b in encoded_skip_prefs()
        ]
        P['write_json'](active / 'fast-desktop-checks.json', dict(
            kernel_sha256=B['sha'](kbytes),
            activation_chosen={k: v.hex() for k, v in ACTIVATION_CHOSEN},
            skip_prefs=skip_receipt,
            watchdog_intact=True,
            migration_retained=True,
            ufs_fast_submit_present=True,
            framebuffer_shadow_fastpath_present=True,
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
    print('r189 host verification passed:', after['sha256'])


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
        'package': partial(
            SCREEN.base.build_image, STAGE, PARENT, PARENT, MARKERS, __file__,
            additional_executables=SCREEN.fairplay.EXECUTABLES, expected_executables=17,
            tree_transform=activation_adt, output_date=DATE,
        ),
        'efi': partial(DATA.efi, STAGE),
        'verify': verify_stage,
        'finish': partial(
            finalize, STAGE, 'r185-observer-cost',
            ('r185-qsee-dma', 'r185-ipc-peers', STAGE),
            output_date=DATE,
        ),
    }
    action, = sys.argv[1:]
    actions[action]()
