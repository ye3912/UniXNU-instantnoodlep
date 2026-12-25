/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Order 5 Phase 2 (r210): Official Data-seed delivery of iOS 16.7.16 source-built
 * NativeAdrenoMetal.bundle + libvulkan_freedreno.dylib (zero DarwinBoot .gpuaddon!).
 * Mounts OwnerData (diskXs1) read-only at /private/var/.ngpu-seed, reads /ngpu/gpuaddon.bin
 * (NGPUADD2 zlib stream), inflates addons/* into /private/var/ngpu/addons/* on encrypted
 * Data (/private/var), writes SDR/no-compression backboardd preferences, mounts read-only
 * union bindfs over /System/Library/Extensions, and triggers order-independent AGXAccelerator. */
#include <libkern/zlib.h>

extern bool in2020_ramdata_seed_device(char *, size_t);
extern int in2020_a650_metal_mark_addon_mounted(void);

static voidpf
in2020_gpu_addon_zalloc(voidpf opaque __unused, uInt items, uInt size)
{
    size_t bytes = (size_t)items * size + 16;
    uint8_t *block = kalloc_data(bytes, Z_WAITOK | Z_ZERO);
    if (!block) {
        return Z_NULL;
    }
    memcpy(block, &bytes, sizeof(bytes));
    return block + 16;
}

static void
in2020_gpu_addon_zfree(voidpf opaque __unused, voidpf address)
{
    uint8_t *block = (uint8_t *)address - 16;
    size_t bytes = 0;
    memcpy(&bytes, block, sizeof(bytes));
    kfree_data(block, bytes);
}

static int
in2020_gpu_addon_inflate(const uint8_t *packed, uint64_t packed_size, uint8_t *data, uint64_t size)
{
    z_stream stream;
    memset(&stream, 0, sizeof(stream));
    stream.zalloc = in2020_gpu_addon_zalloc;
    stream.zfree = in2020_gpu_addon_zfree;
    stream.next_in = (Bytef *)(uintptr_t)packed;
    stream.avail_in = (uInt)packed_size;
    stream.next_out = data;
    stream.avail_out = (uInt)size;
    if (inflateInit(&stream) != Z_OK) {
        return ENOMEM;
    }
    int result = inflate(&stream, Z_FINISH);
    inflateEnd(&stream);
    return (result == Z_STREAM_END && stream.total_out == size && stream.avail_in == 0) ? 0 : EINVAL;
}

static int
in2020_gpu_addon_equal(vnode_t vp, const uint8_t *data, uint64_t size, uint32_t mode, vfs_context_t ctx)
{
    struct vnode_attr va;
    VATTR_INIT(&va);
    VATTR_WANTED(&va, va_data_size);
    VATTR_WANTED(&va, va_mode);
    if (vnode_getattr(vp, &va, ctx) || va.va_data_size != size || (va.va_mode & 07777) != mode) {
        return 0;
    }
    const uint32_t chunk = 1024 * 1024;
    uint8_t *buffer = kalloc_data(chunk, Z_WAITOK);
    if (!buffer) {
        return 0;
    }
    int equal = 1;
    for (uint64_t at = 0; equal && at < size; at += chunk) {
        int length = (int)(size - at < chunk ? size - at : chunk);
        int resid = 0;
        if (vn_rdwr(UIO_READ, vp, (caddr_t)buffer, length, (off_t)at, UIO_SYSSPACE, IO_NOAUTH,
                vfs_context_ucred(ctx), &resid, vfs_context_proc(ctx)) ||
            resid || memcmp(buffer, data + at, (size_t)length)) {
            equal = 0;
        }
    }
    kfree_data(buffer, chunk);
    return equal;
}

static int
in2020_gpu_addon_parents(proc_t p, user_addr_t scratch, const char *path)
{
    char parent[192];
    strlcpy(parent, path, sizeof(parent));
    for (size_t i = sizeof("/private/var/ngpu") - 1; parent[i]; ++i) {
        if (parent[i] != '/') {
            continue;
        }
        parent[i] = '\0';
        struct mkdir_args request = { .path = scratch + 0xc00, .mode = 0755 };
        int32_t result = 0;
        int error = copyout(parent, request.path, i + 1);
        if (!error) {
            error = mkdir(p, &request, &result);
        }
        parent[i] = '/';
        if (error && error != EEXIST) {
            return error;
        }
    }
    return 0;
}

static int
in2020_gpu_addon_write(const char *path, const uint8_t *data, uint64_t size, uint32_t mode, vfs_context_t ctx)
{
    vnode_t vp = NULLVP;
    int error = vnode_open(path, FREAD | O_NOFOLLOW, 0, 0, &vp, ctx);
    if (!error) {
        int equal = in2020_gpu_addon_equal(vp, data, size, mode, ctx);
        vnode_close(vp, FREAD, ctx);
        vp = NULLVP;
        if (equal) {
            return -1;
        }
    }
    error = vnode_open(path, O_CREAT | O_TRUNC | FWRITE | O_NOFOLLOW, (int)mode, 0, &vp, ctx);
    if (error) {
        return error;
    }
    const uint32_t chunk = 1024 * 1024;
    for (uint64_t at = 0; !error && at < size; at += chunk) {
        int len = (int)(size - at < chunk ? size - at : chunk);
        int resid = 0;
        error = vn_rdwr(UIO_WRITE, vp, (caddr_t)(uintptr_t)(data + at), len, (off_t)at, UIO_SYSSPACE,
            IO_NOAUTH | IO_UNIT, vfs_context_ucred(ctx), &resid, vfs_context_proc(ctx));
        if (!error && resid) {
            error = EIO;
        }
    }
    if (!error) {
        struct vnode_attr va;
        VATTR_INIT(&va);
        VATTR_SET(&va, va_mode, mode);
        error = vnode_setattr(vp, &va, ctx);
    }
    if (!error) {
        error = VNOP_FSYNC(vp, MNT_WAIT, ctx);
    }
    int close_error = vnode_close(vp, FWRITE, ctx);
    return error ? error : close_error;
}

static int
in2020_gpu_write_pref_file(const char *path, uid_t uid, gid_t gid, vfs_context_t ctx)
{
    static const char plist[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">"
        "<plist version=\"1.0\"><dict>"
        "<key>CAEnableDeepFramebuffer</key><false/>"
        "<key>CAEnableFramebufferCompression</key><false/>"
        "<key>CAEnableIOSurfaceCompression</key><false/>"
        "</dict></plist>\n";
    vnode_t file = NULLVP;
    int error = vnode_open(path, FWRITE | O_CREAT | O_TRUNC | O_NOFOLLOW, 0644,
        VNODE_LOOKUP_NOFOLLOW, &file, ctx);
    if (error) {
        return error;
    }
    struct vnode_attr attr;
    VATTR_INIT(&attr);
    VATTR_SET(&attr, va_uid, uid);
    VATTR_SET(&attr, va_gid, gid);
    VATTR_SET(&attr, va_mode, 0644);
    error = vnode_setattr(file, &attr, ctx);
    int residual = 0;
    if (!error) {
        error = vn_rdwr(UIO_WRITE, file, (caddr_t)(uintptr_t)plist, sizeof(plist) - 1,
            0, UIO_SYSSPACE, IO_UNIT, vfs_context_ucred(ctx), &residual, vfs_context_proc(ctx));
        if (!error && residual) {
            error = EIO;
        }
    }
    if (!error) {
        error = VNOP_FSYNC(file, MNT_WAIT, ctx);
    }
    int closed = vnode_close(file, FWRITE, ctx);
    return error ? error : closed;
}

static int
in2020_gpu_backboard_sdr_pref(vfs_context_t ctx)
{
    int e1 = in2020_gpu_write_pref_file("/private/var/mobile/Library/Preferences/com.apple.backboardd.plist", 501, 501, ctx);
    int e2 = in2020_gpu_write_pref_file("/private/var/mobile/Library/Preferences/backboardd.plist", 501, 501, ctx);
    (void)in2020_gpu_write_pref_file("/private/var/root/Library/Preferences/com.apple.backboardd.plist", 0, 0, ctx);
    (void)in2020_gpu_write_pref_file("/private/var/root/Library/Preferences/backboardd.plist", 0, 0, ctx);
    return e1 ? e1 : e2;
}

static int
in2020_gpu_load_addon_from_seed(proc_t p, user_addr_t scratch, vfs_context_t ctx,
    uint8_t **out_buf, uint64_t *out_len)
{
    *out_buf = NULL;
    *out_len = 0;
    char seed_bsd[32] = {};
    char seed_dev[64] = {};
    if (!in2020_ramdata_seed_device(seed_bsd, sizeof(seed_bsd)) || !seed_bsd[0]) {
        return ENODEV;
    }
    snprintf(seed_dev, sizeof(seed_dev), "/dev/%s", seed_bsd);

    static const char mnt_point[] = "/private/var/.ngpu-seed";
    struct mkdir_args mk = { .path = scratch + 0x120, .mode = 0755 };
    int32_t res = 0;
    int err = copyout(mnt_point, mk.path, sizeof(mnt_point));
    if (!err) {
        err = mkdir(p, &mk, &res);
        if (err == EEXIST) err = 0;
    }
    if (err) {
        return err;
    }

    const user64_addr_t spec = scratch + 0x180;
    const uint16_t normal = 1;
    const uint32_t anonymous = UINT32_MAX;
    uint8_t payload[0x150] = {0};
    memcpy(payload, &spec, sizeof(spec));
    memcpy(payload + 16, &normal, sizeof(normal));
    memcpy(payload + 0x144, &anonymous, sizeof(anonymous));
    memcpy(payload + 0x148, &anonymous, sizeof(anonymous));

    struct mount_args mreq = {
        .type = scratch + 0x100,
        .path = scratch + 0x120,
        .flags = MNT_RDONLY,
        .data = scratch + 0x200,
    };
    if ((err = copyout("apfs", mreq.type, sizeof("apfs"))) ||
        (err = copyout(mnt_point, mreq.path, sizeof(mnt_point))) ||
        (err = copyout(seed_dev, spec, strlen(seed_dev) + 1)) ||
        (err = copyout(payload, mreq.data, sizeof(payload)))) {
        return err;
    }
    err = mount(p, &mreq, &res);
    if (err) {
        printf("SMGPU210 SEED_MOUNT dev=%s errno=%d\n", seed_dev, err);
        return err;
    }

    static const char addon_path[] = "/private/var/.ngpu-seed/ngpu/gpuaddon.bin";
    vnode_t vp = NULLVP;
    uint8_t *buf = NULL;
    uint64_t fsize = 0;
    err = vnode_open(addon_path, FREAD | O_NOFOLLOW, 0, 0, &vp, ctx);
    if (!err) {
        struct vnode_attr va;
        VATTR_INIT(&va);
        VATTR_WANTED(&va, va_data_size);
        err = vnode_getattr(vp, &va, ctx);
        if (!err) {
            fsize = va.va_data_size;
            if (fsize < 24 || fsize > 24ULL * 1024ULL * 1024ULL) {
                err = EFBIG;
            }
        }
        if (!err) {
            buf = kalloc_data((size_t)fsize, Z_WAITOK);
            if (!buf) {
                err = ENOMEM;
            }
        }
        if (!err) {
            const uint32_t chunk = 1024 * 1024;
            for (uint64_t at = 0; !err && at < fsize; at += chunk) {
                int len = (int)(fsize - at < chunk ? fsize - at : chunk);
                int resid = 0;
                err = vn_rdwr(UIO_READ, vp, (caddr_t)(buf + at), len, (off_t)at,
                    UIO_SYSSPACE, IO_NOAUTH, vfs_context_ucred(ctx), &resid, vfs_context_proc(ctx));
                if (!err && resid) err = EIO;
            }
        }
        (void)vnode_close(vp, FREAD, ctx);
    }

    struct unmount_args ureq = { .path = scratch + 0x120, .flags = 0 };
    int uerr = unmount(p, &ureq, &res);
    if (uerr) {
        ureq.flags = MNT_FORCE;
        uerr = unmount(p, &ureq, &res);
    }
    struct rmdir_args rm = { .path = scratch + 0x120 };
    (void)rmdir(p, &rm, &res);

    printf("SMGPU210 SEED_READ dev=%s bytes=%llu err=%d umount=%d\n",
           seed_dev, (unsigned long long)fsize, err, uerr);
    if (err) {
        if (buf) kfree_data(buf, (size_t)fsize);
        return err;
    }
    *out_buf = buf;
    *out_len = fsize;
    return 0;
}

static void __attribute__((noinline))
in2020_gpu_addon_prepare(proc_t p, mount_t data_volume)
{
    unsigned mode = 0;
    PE_parse_boot_argn("sm8250-gpu-alioth", &mode, sizeof(mode));
    if (mode != 12U) {
        return;
    }

    vm_map_t map = get_task_map(proc_task(p));
    const mach_vm_size_t page = vm_map_page_size(map);
    mach_vm_address_t scratch = 0;
    if (page < 4096 || mach_vm_allocate_kernel(map, &scratch, page, VM_FLAGS_ANYWHERE,
            VM_KERN_MEMORY_NONE) != KERN_SUCCESS) {
        printf("SMGPU210 ADDON status=no_scratch\n");
        return;
    }

    vfs_context_t cur_ctx = vfs_context_current();
    vfs_context_t kctx = vfs_context_kernel();

    uint8_t *addon = NULL;
    uint64_t bytes = 0;
    int load_err = in2020_gpu_load_addon_from_seed(p, scratch, cur_ctx, &addon, &bytes);
    if (load_err || !addon) {
        (void)mach_vm_deallocate(map, scratch, page);
        printf("SMGPU210 ADDON status=seed_load_failed err=%d\n", load_err);
        return;
    }

    uint32_t count = 0;
    uint64_t total = 0;
    if (bytes < 24 || memcmp(addon, "NGPUADD2", 8) != 0) {
        kfree_data(addon, (size_t)bytes);
        (void)mach_vm_deallocate(map, scratch, page);
        printf("SMGPU210 ADDON status=bad_magic bytes=%llu\n", (unsigned long long)bytes);
        return;
    }
    memcpy(&count, addon + 8, 4);
    memcpy(&total, addon + 16, 8);
    if (total != bytes || !count || count > 256) {
        kfree_data(addon, (size_t)bytes);
        (void)mach_vm_deallocate(map, scratch, page);
        printf("SMGPU210 ADDON status=bad_header count=%u total=%llu bytes=%llu\n",
               count, (unsigned long long)total, (unsigned long long)bytes);
        return;
    }

    uint64_t at = 24;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t name_bytes = 0, fmode = 0;
        uint64_t size = 0, packed = 0;
        if (bytes - at < 24) {
            kfree_data(addon, (size_t)bytes);
            (void)mach_vm_deallocate(map, scratch, page);
            printf("SMGPU210 ADDON status=truncated idx=%u\n", i);
            return;
        }
        memcpy(&name_bytes, addon + at, 4);
        memcpy(&fmode, addon + at + 4, 4);
        memcpy(&size, addon + at + 8, 8);
        memcpy(&packed, addon + at + 16, 8);
        at += 24;
        uint64_t name_padded = (name_bytes + 7ULL) & ~7ULL;
        uint64_t size_padded = (packed + 7ULL) & ~7ULL;
        const char *name = (const char *)(addon + at);
        if (name_bytes < 2 || name_bytes > 160 || bytes - at < name_padded ||
            name[name_bytes - 1] != '\0' || strnlen(name, name_bytes) != name_bytes - 1 ||
            name[0] == '/' || (fmode & ~0777U) || size > INT32_MAX || !packed ||
            packed > INT32_MAX || bytes - at - name_padded < size_padded) {
            kfree_data(addon, (size_t)bytes);
            (void)mach_vm_deallocate(map, scratch, page);
            printf("SMGPU210 ADDON status=bad_entry idx=%u\n", i);
            return;
        }
        for (uint32_t k = 0; k + 1 < name_bytes - 1; ++k) {
            if (name[k] == '.' && name[k + 1] == '.') {
                kfree_data(addon, (size_t)bytes);
                (void)mach_vm_deallocate(map, scratch, page);
                printf("SMGPU210 ADDON status=bad_path idx=%u\n", i);
                return;
            }
        }
        at += name_padded + size_padded;
    }
    if (at != bytes) {
        kfree_data(addon, (size_t)bytes);
        (void)mach_vm_deallocate(map, scratch, page);
        printf("SMGPU210 ADDON status=tail_mismatch at=%llu bytes=%llu\n",
               (unsigned long long)at, (unsigned long long)bytes);
        return;
    }

    int target_files = 0, written = 0, same = 0, failed = 0, last_err = 0;
    char path[192];
    at = 24;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t name_bytes = 0, fmode = 0;
        uint64_t size = 0, packed = 0;
        memcpy(&name_bytes, addon + at, 4);
        memcpy(&fmode, addon + at + 4, 4);
        memcpy(&size, addon + at + 8, 8);
        memcpy(&packed, addon + at + 16, 8);
        at += 24;
        const char *name = (const char *)(addon + at);
        at += (name_bytes + 7ULL) & ~7ULL;
        if (strncmp(name, "addons/", 7) == 0) {
            target_files++;
            snprintf(path, sizeof(path), "/private/var/ngpu/%s", name);
            uint8_t *buf = kalloc_data(size ? size : 1, Z_WAITOK);
            int err = buf ? in2020_gpu_addon_inflate(addon + at, packed, buf, size) : ENOMEM;
            if (!err) {
                err = in2020_gpu_addon_write(path, buf, size, fmode, cur_ctx);
                if (err == ENOENT && !(err = in2020_gpu_addon_parents(p, scratch, path))) {
                    err = in2020_gpu_addon_write(path, buf, size, fmode, cur_ctx);
                }
            }
            if (buf) {
                kfree_data(buf, size ? size : 1);
            }
            if (err < 0) {
                same++;
            } else if (err) {
                failed++;
                last_err = err;
            } else {
                written++;
            }
        }
        at += (packed + 7ULL) & ~7ULL;
    }
    kfree_data(addon, (size_t)bytes);

    const int sdr_err = in2020_gpu_backboard_sdr_pref(cur_ctx);
    if (written > 0 && data_volume) {
        (void)VFS_SYNC(data_volume, MNT_WAIT, cur_ctx);
    }

    int mount_err = -1, verify_err = -1, accel_err = -1;
    if (failed == 0 && target_files >= 5 && written + same == target_files) {
        static const char source[] = "/private/var/ngpu/addons";
        static const char target[] = "/System/Library/Extensions";
        static const char *const checks[] = {
            "/System/Library/Extensions/AGXMetalA11.bundle",
            "/System/Library/Extensions/NativeAdrenoMetal.bundle/Info.plist",
            "/System/Library/Extensions/NativeAdrenoMetal.bundle/NativeAdrenoMetal",
            "/System/Library/Extensions/NativeAdrenoMetal.bundle/libvulkan_freedreno.dylib",
        };
        mount_err = kernel_mount("bindfs", NULLVP, NULLVP, target, (void *)source, sizeof(source),
            MNT_RDONLY | MNT_UNION | MNT_NOSUID | MNT_NODEV, 0, kctx);
        if (!mount_err) {
            verify_err = 0;
            for (unsigned i = 0; !verify_err && i < sizeof(checks) / sizeof(checks[0]); ++i) {
                vnode_t vp = NULLVP;
                verify_err = vnode_lookup(checks[i], VNODE_LOOKUP_NOFOLLOW, &vp, kctx);
                if (!verify_err) {
                    vnode_put(vp);
                }
            }
            if (!verify_err) {
                accel_err = in2020_a650_metal_mark_addon_mounted();
            }
        }
    }

    (void)mach_vm_deallocate(map, scratch, page);
    printf("SMGPU210 ADDON files=%d written=%d same=%d failed=%d err=%d sdr=%d mount=%d verify=%d accel=0x%x\n",
           target_files, written, same, failed, last_err, sdr_err, mount_err, verify_err, accel_err);
}
