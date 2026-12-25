/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* r234: Expose 20H392 SystemOS (mounted RO at /private/preboot) at /private/preboot/Cryptexes/OS/{System,usr}
 * so /System/Cryptexes/OS -> ../../private/preboot/Cryptexes/OS resolves WebKit.framework, SafariShared.framework,
 * SafariSharedUI.framework/default.metallib, SafariCore.framework, and SafariServices.framework.
 * Also performs a one-time LaunchServices .csstore cache drop (gated by /private/var/ngpu/ls-store-rebuilt-234)
 * so lsd re-registers WebKit XPCServices with /System/Cryptexes/OS live. Never fatal to boot. */
#include <sys/dirent.h>

extern int unlink1(vfs_context_t, vnode_t, user_addr_t, enum uio_seg, int);

static int __attribute__((noinline))
in2020_cryptex_lookup_ok(const char *path, vfs_context_t ctx)
{
    vnode_t vp = NULLVP;
    int err = vnode_lookup(path, 0, &vp, ctx);
    if (!err && vp != NULLVP) {
        vnode_put(vp);
    }
    return err;
}

static int __attribute__((noinline))
in2020_cryptex_os_view_r234(proc_t p)
{
    vm_map_t map = get_task_map(proc_task(p));
    const mach_vm_size_t page = vm_map_page_size(map);
    mach_vm_address_t scratch = 0;
    if (page < 4096 || mach_vm_allocate_kernel(map, &scratch, page, VM_FLAGS_ANYWHERE,
            VM_KERN_MEMORY_NONE) != KERN_SUCCESS) {
        printf("SMCRYPTEX234 STAGE=0 status=no_scratch\n");
        return ENOMEM;
    }

    vfs_context_t kctx = vfs_context_kernel();
    static const char *const kDirs[] = {
        "/private/var/ngpu/preboot/Cryptexes/OS/System/",
        "/private/var/ngpu/preboot/Cryptexes/OS/usr/",
    };
    int err = 0;
    for (unsigned i = 0; i < sizeof(kDirs) / sizeof(kDirs[0]) && !err; ++i) {
        err = in2020_gpu_addon_parents(p, scratch, kDirs[i]);
    }
    if (err) {
        printf("SMCRYPTEX234 STAGE=1 err=%d\n", err);
        (void)mach_vm_deallocate(map, scratch, page);
        return err;
    }

    /* Stage 2: union-mount /private/var/ngpu/preboot over /private/preboot (SystemOS disk2s1).
     * Because /private/var/ngpu/preboot only contains Cryptexes/, /private/preboot/{System,usr}
     * fall straight through the union to disk2s1 (keeping dyld_shared_cache untouched). */
    static const char kPrebootSrc[] = "/private/var/ngpu/preboot";
    static const char kPrebootDst[] = "/private/preboot";
    err = kernel_mount("bindfs", NULLVP, NULLVP, kPrebootDst, (void *)kPrebootSrc,
        sizeof(kPrebootSrc), MNT_RDONLY | MNT_UNION | MNT_NOSUID | MNT_NODEV, 0, kctx);
    if (err) {
        printf("SMCRYPTEX234 STAGE=2 err=%d\n", err);
        (void)mach_vm_deallocate(map, scratch, page);
        return err;
    }

    /* Verify dyld_shared_cache is still visible through /private/preboot before proceeding. */
    int dyld_err = in2020_cryptex_lookup_ok(
        "/private/preboot/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64", kctx);
    if (dyld_err) {
        /* Failsafe: immediately unmount our preboot union overlay so dyld can never break. */
        int32_t ures = 0;
        if (copyout(kPrebootDst, scratch + 0x100, sizeof(kPrebootDst)) == 0) {
            struct unmount_args ureq = { .path = scratch + 0x100, .flags = MNT_FORCE };
            (void)unmount(p, &ureq, &ures);
        }
        printf("SMCRYPTEX234 STAGE=2 dyld_failsafe=%d reverted=1\n", dyld_err);
        (void)mach_vm_deallocate(map, scratch, page);
        return dyld_err;
    }

    /* Stage 3: non-union RO bind /private/preboot/System -> /private/preboot/Cryptexes/OS/System. */
    static const char kSysSrc[] = "/private/preboot/System";
    static const char kSysDst[] = "/private/preboot/Cryptexes/OS/System";
    err = kernel_mount("bindfs", NULLVP, NULLVP, kSysDst, (void *)kSysSrc,
        sizeof(kSysSrc), MNT_RDONLY | MNT_NOSUID | MNT_NODEV, 0, kctx);
    if (err) {
        printf("SMCRYPTEX234 STAGE=3 err=%d\n", err);
        (void)mach_vm_deallocate(map, scratch, page);
        return err;
    }

    /* Stage 4: non-union RO bind /private/preboot/usr -> /private/preboot/Cryptexes/OS/usr. */
    static const char kUsrSrc[] = "/private/preboot/usr";
    static const char kUsrDst[] = "/private/preboot/Cryptexes/OS/usr";
    err = kernel_mount("bindfs", NULLVP, NULLVP, kUsrDst, (void *)kUsrSrc,
        sizeof(kUsrSrc), MNT_RDONLY | MNT_NOSUID | MNT_NODEV, 0, kctx);
    if (err) {
        printf("SMCRYPTEX234 STAGE=4 err=%d\n", err);
        (void)mach_vm_deallocate(map, scratch, page);
        return err;
    }

    /* Stage 5: verify real symlink resolution through /System/Cryptexes/OS for Safari & WebKit. */
    const int wk_web = in2020_cryptex_lookup_ok(
        "/System/Library/Frameworks/WebKit.framework/XPCServices/com.apple.WebKit.WebContent.xpc/Info.plist", kctx);
    const int wk_gpu = in2020_cryptex_lookup_ok(
        "/System/Library/Frameworks/WebKit.framework/XPCServices/com.apple.WebKit.GPU.xpc/Info.plist", kctx);
    const int wk_net = in2020_cryptex_lookup_ok(
        "/System/Library/Frameworks/WebKit.framework/XPCServices/com.apple.WebKit.Networking.xpc/Info.plist", kctx);
    const int saf_pl = in2020_cryptex_lookup_ok(
        "/System/Library/PrivateFrameworks/SafariShared.framework/UserAgentQuirks.plist", kctx);
    const int saf_ml = in2020_cryptex_lookup_ok(
        "/System/Library/PrivateFrameworks/SafariSharedUI.framework/default.metallib", kctx);
    const int saf_cr = in2020_cryptex_lookup_ok(
        "/System/Library/PrivateFrameworks/SafariCore.framework/WBSAutoFillQuirks.plist", kctx);
    const int all_ok = (dyld_err == 0 && wk_web == 0 && wk_gpu == 0 && wk_net == 0 &&
                        saf_pl == 0 && saf_ml == 0 && saf_cr == 0);
    printf("SMCRYPTEX234 STAGE=%d dyld=%d wk=%d/%d/%d safari=%d/%d/%d\n",
           all_ok ? 5 : 4, dyld_err, wk_web, wk_gpu, wk_net, saf_pl, saf_ml, saf_cr);
    (void)mach_vm_deallocate(map, scratch, page);
    return all_ok ? 0 : (wk_web ? wk_web : (saf_pl ? saf_pl : saf_ml));
}

static uint8_t s_ls234_buf[4096];
static char s_ls234_names[16][96];
static char s_ls234_uuids[64][64];

static int __attribute__((noinline))
in2020_ls_drop_in_dir(mount_t data_vol, vfs_context_t ctx, const char *dir_path)
{
    vnode_t dvp = NULLVP;
    if (vnode_lookup(dir_path, VNODE_LOOKUP_NOFOLLOW, &dvp, ctx) != 0 || dvp == NULLVP) {
        return 0;
    }
    if (!vnode_isdir(dvp) || (data_vol && vnode_mount(dvp) != data_vol)) {
        vnode_put(dvp);
        return 0;
    }
    if (VNOP_OPEN(dvp, FREAD, ctx) != 0) {
        vnode_put(dvp);
        return 0;
    }
    unsigned found = 0;
    uio_t uio = uio_create(1, 0, UIO_SYSSPACE, UIO_READ);
    if (uio) {
        int eof = 0;
        off_t off = 0;
        while (!eof && found < 16) {
            const off_t prev = off;
            int count = 0;
            uio_reset(uio, off, UIO_SYSSPACE, UIO_READ);
            if (uio_addiov(uio, CAST_USER_ADDR_T(s_ls234_buf), sizeof(s_ls234_buf)) != 0) break;
            if (VNOP_READDIR(dvp, uio, 0, &eof, &count, ctx) != 0) break;
            const user_ssize_t resid = uio_resid(uio);
            if (resid < 0 || (size_t)resid > sizeof(s_ls234_buf)) break;
            const size_t used = sizeof(s_ls234_buf) - (size_t)resid;
            off = uio_offset(uio);
            if (!eof && (used == 0 || off == prev)) break;
            const size_t hdr = offsetof(struct dirent, d_name);
            for (size_t at = 0; at + hdr <= used && found < 16; ) {
                struct dirent de;
                memcpy(&de, s_ls234_buf + at, hdr);
                if (de.d_reclen < hdr || de.d_reclen > used - at) break;
                const char *name = (const char *)(s_ls234_buf + at + hdr);
                const size_t maxn = de.d_reclen - hdr;
                size_t nlen = de.d_namlen < maxn ? de.d_namlen : (maxn ? maxn - 1 : 0);
                while (nlen > 0 && name[nlen - 1] == '\0') --nlen;
                static const char kPfx[] = "com.apple.LaunchServices-";
                if (nlen >= sizeof(kPfx) - 1 && nlen < sizeof(s_ls234_names[0]) &&
                    memcmp(name, kPfx, sizeof(kPfx) - 1) == 0) {
                    memcpy(s_ls234_names[found], name, nlen);
                    s_ls234_names[found][nlen] = '\0';
                    ++found;
                }
                at += de.d_reclen;
            }
        }
        uio_free(uio);
    }
    (void)VNOP_CLOSE(dvp, FREAD, ctx);
    vnode_put(dvp);

    int removed = 0;
    for (unsigned i = 0; i < found; ++i) {
        char path[384];
        const int n = snprintf(path, sizeof(path), "%s/%s", dir_path, s_ls234_names[i]);
        if (n > 0 && (size_t)n < sizeof(path)) {
            if (unlink1(ctx, NULLVP, CAST_USER_ADDR_T(path), UIO_SYSSPACE, 0) == 0) {
                ++removed;
            }
        }
    }
    return removed;
}

static void __attribute__((noinline))
in2020_ls_store_drop_r234(mount_t data_vol)
{
    static const char kMarker[] = "/private/var/ngpu/ls-store-rebuilt-234";
    vfs_context_t ctx = vfs_context_current();
    vnode_t vp = NULLVP;
    if (vnode_lookup(kMarker, VNODE_LOOKUP_NOFOLLOW, &vp, ctx) == 0 && vp != NULLVP) {
        vnode_put(vp);
        printf("SMLS234 DROP status=already_done\n");
        return;
    }

    int removed = 0;
    removed += in2020_ls_drop_in_dir(data_vol, ctx, "/private/var/mobile/Library/Caches");

    static const char *const kParents[] = {
        "/private/var/mobile/Containers/Data/InternalDaemon",
        "/private/var/containers/Shared/SystemGroup",
    };
    for (unsigned pi = 0; pi < sizeof(kParents) / sizeof(kParents[0]); ++pi) {
        vnode_t dvp = NULLVP;
        if (vnode_lookup(kParents[pi], VNODE_LOOKUP_NOFOLLOW, &dvp, ctx) != 0 || dvp == NULLVP) {
            continue;
        }
        if (!vnode_isdir(dvp) || (data_vol && vnode_mount(dvp) != data_vol) || VNOP_OPEN(dvp, FREAD, ctx) != 0) {
            vnode_put(dvp);
            continue;
        }
        unsigned ucnt = 0;
        uio_t uio = uio_create(1, 0, UIO_SYSSPACE, UIO_READ);
        if (uio) {
            int eof = 0;
            off_t off = 0;
            while (!eof && ucnt < 64) {
                const off_t prev = off;
                int count = 0;
                uio_reset(uio, off, UIO_SYSSPACE, UIO_READ);
                if (uio_addiov(uio, CAST_USER_ADDR_T(s_ls234_buf), sizeof(s_ls234_buf)) != 0) break;
                if (VNOP_READDIR(dvp, uio, 0, &eof, &count, ctx) != 0) break;
                const user_ssize_t resid = uio_resid(uio);
                if (resid < 0 || (size_t)resid > sizeof(s_ls234_buf)) break;
                const size_t used = sizeof(s_ls234_buf) - (size_t)resid;
                off = uio_offset(uio);
                if (!eof && (used == 0 || off == prev)) break;
                const size_t hdr = offsetof(struct dirent, d_name);
                for (size_t at = 0; at + hdr <= used && ucnt < 64; ) {
                    struct dirent de;
                    memcpy(&de, s_ls234_buf + at, hdr);
                    if (de.d_reclen < hdr || de.d_reclen > used - at) break;
                    const char *name = (const char *)(s_ls234_buf + at + hdr);
                    const size_t maxn = de.d_reclen - hdr;
                    size_t nlen = de.d_namlen < maxn ? de.d_namlen : (maxn ? maxn - 1 : 0);
                    while (nlen > 0 && name[nlen - 1] == '\0') --nlen;
                    if (de.d_type == DT_DIR && nlen > 2 && nlen < sizeof(s_ls234_uuids[0]) && name[0] != '.') {
                        memcpy(s_ls234_uuids[ucnt], name, nlen);
                        s_ls234_uuids[ucnt][nlen] = '\0';
                        ++ucnt;
                    }
                    at += de.d_reclen;
                }
            }
            uio_free(uio);
        }
        (void)VNOP_CLOSE(dvp, FREAD, ctx);
        vnode_put(dvp);

        for (unsigned ui = 0; ui < ucnt; ++ui) {
            char cdir[320];
            const int cn = snprintf(cdir, sizeof(cdir), "%s/%s/Library/Caches", kParents[pi], s_ls234_uuids[ui]);
            if (cn > 0 && (size_t)cn < sizeof(cdir)) {
                removed += in2020_ls_drop_in_dir(data_vol, ctx, cdir);
            }
        }
    }

    static const uint8_t kOne[2] = { '1', '\n' };
    const int merr = in2020_gpu_addon_write(kMarker, kOne, sizeof(kOne), 0644, ctx);
    if (data_vol) {
        (void)VFS_SYNC(data_vol, MNT_WAIT, ctx);
    }
    printf("SMLS234 DROP removed=%d marker=%d\n", removed, merr);
}
