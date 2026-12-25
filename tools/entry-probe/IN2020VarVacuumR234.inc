/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* r234: Deep disposable log/crash/cache vacuum (depth <= 5) for persistent /private/var (disk5s2).
 * Eliminates APFS ENOSPC (28) SpringBoard respring loops without touching Keybag, Buddy prefs,
 * Wi-Fi/Keychain user data, or /private/var/ngpu firmware/Metal addons. */
#include <sys/dirent.h>

extern int unlink1(vfs_context_t, vnode_t, user_addr_t, enum uio_seg, int);

#define IN2020_VAR_MAX_DEPTH 5U
#define IN2020_VAR_MAX_SUBS  48U

static uint8_t s_var_vac_buf[8192];
static char s_var_vac_names[64][128];
static char s_var_vac_subdirs[IN2020_VAR_MAX_DEPTH][IN2020_VAR_MAX_SUBS][96];
static char s_var_vac_path[512];

static void __attribute__((noinline))
in2020_var_purge_dir(mount_t volume, vfs_context_t context, const char *dir_path,
                     unsigned depth, uint32_t *out_files, uint64_t *out_bytes)
{
    if (!volume || !dir_path || depth > IN2020_VAR_MAX_DEPTH) return;

    unsigned sub_count = 0;
    for (unsigned pass = 0; pass < 64; ++pass) {
        vnode_t dvp = NULLVP;
        if (vnode_lookup(dir_path, VNODE_LOOKUP_NOFOLLOW, &dvp, context) != 0 || dvp == NULLVP) {
            return;
        }
        if (!vnode_isdir(dvp) || vnode_mount(dvp) != volume) {
            vnode_put(dvp);
            return;
        }
        if (VNOP_OPEN(dvp, FREAD, context) != 0) {
            vnode_put(dvp);
            return;
        }

        uio_t uio = uio_create(1, 0, UIO_SYSSPACE, UIO_READ);
        unsigned batch = 0;
        if (uio) {
            int eof = 0;
            off_t off = 0;
            while (!eof && batch < 64) {
                const off_t prev = off;
                int count = 0;
                uio_reset(uio, off, UIO_SYSSPACE, UIO_READ);
                if (uio_addiov(uio, CAST_USER_ADDR_T(s_var_vac_buf), sizeof(s_var_vac_buf)) != 0) break;
                if (VNOP_READDIR(dvp, uio, 0, &eof, &count, context) != 0) break;
                const user_ssize_t resid = uio_resid(uio);
                if (resid < 0 || (size_t)resid > sizeof(s_var_vac_buf)) break;
                const size_t used = sizeof(s_var_vac_buf) - (size_t)resid;
                off = uio_offset(uio);
                if (!eof && (used == 0 || off == prev)) break;
                const size_t hdr = offsetof(struct dirent, d_name);
                for (size_t at = 0; at + hdr <= used; ) {
                    struct dirent de;
                    memcpy(&de, s_var_vac_buf + at, hdr);
                    if (de.d_reclen < hdr || de.d_reclen > used - at) break;
                    const char *name = (const char *)(s_var_vac_buf + at + hdr);
                    const size_t maxn = de.d_reclen - hdr;
                    size_t nlen = de.d_namlen < maxn ? de.d_namlen : (maxn ? maxn - 1 : 0);
                    while (nlen > 0 && name[nlen - 1] == '\0') --nlen;
                    if (nlen > 0 && nlen < sizeof(s_var_vac_names[0]) &&
                        !(nlen == 1 && name[0] == '.') &&
                        !(nlen == 2 && name[0] == '.' && name[1] == '.')) {
                        if (de.d_type == DT_DIR) {
                            if (pass == 0 && depth < IN2020_VAR_MAX_DEPTH && sub_count < IN2020_VAR_MAX_SUBS &&
                                nlen < sizeof(s_var_vac_subdirs[0][0])) {
                                memcpy(s_var_vac_subdirs[depth][sub_count], name, nlen);
                                s_var_vac_subdirs[depth][sub_count][nlen] = '\0';
                                ++sub_count;
                            }
                        } else if (de.d_type == DT_REG || de.d_type == DT_UNKNOWN) {
                            if (batch < 64) {
                                memcpy(s_var_vac_names[batch], name, nlen);
                                s_var_vac_names[batch][nlen] = '\0';
                                ++batch;
                            }
                        }
                    }
                    at += de.d_reclen;
                }
            }
            uio_free(uio);
        }
        (void)VNOP_CLOSE(dvp, FREAD, context);
        vnode_put(dvp);

        unsigned unlinked_in_pass = 0;
        for (unsigned i = 0; i < batch; ++i) {
            const int pn = snprintf(s_var_vac_path, sizeof(s_var_vac_path), "%s/%s",
                                    dir_path, s_var_vac_names[i]);
            if (pn <= 0 || (size_t)pn >= sizeof(s_var_vac_path)) continue;
            vnode_t vp = NULLVP;
            if (vnode_lookup(s_var_vac_path, VNODE_LOOKUP_NOFOLLOW, &vp, context) != 0 || vp == NULLVP) {
                continue;
            }
            const bool is_reg = (vnode_mount(vp) == volume && vnode_isreg(vp));
            uint64_t fsz = 0;
            if (is_reg) {
                struct vnode_attr va;
                VATTR_INIT(&va);
                VATTR_WANTED(&va, va_data_size);
                if (vnode_getattr(vp, &va, context) == 0 && VATTR_IS_SUPPORTED(&va, va_data_size)) {
                    fsz = va.va_data_size;
                }
            }
            vnode_put(vp);
            if (!is_reg) continue;
            if (unlink1(context, NULLVP, CAST_USER_ADDR_T(s_var_vac_path), UIO_SYSSPACE, 0) == 0) {
                ++unlinked_in_pass;
                ++(*out_files);
                *out_bytes += fsz;
            }
        }
        if (unlinked_in_pass == 0) break;
    }

    if (depth < IN2020_VAR_MAX_DEPTH) {
        for (unsigned s = 0; s < sub_count; ++s) {
            char child[448];
            const int cn = snprintf(child, sizeof(child), "%s/%s",
                                    dir_path, s_var_vac_subdirs[depth][s]);
            if (cn > 0 && (size_t)cn < sizeof(child)) {
                in2020_var_purge_dir(volume, context, child, depth + 1, out_files, out_bytes);
            }
        }
    }
}

static void __attribute__((noinline))
in2020_var_vacuum(mount_t volume, vfs_context_t context)
{
    if (!volume) return;
    (void)vfs_update_vfsstat(volume, context, 1);
    struct vfsstatfs *st = vfs_statfs(volume);
    if (!st) return;
    const uint64_t bsize = st->f_bsize ? (uint64_t)st->f_bsize : 4096ULL;
    const uint64_t before_blk = st->f_bavail;
    const uint64_t before_mb = (before_blk * bsize) >> 20;
    const uint64_t total_mb = ((uint64_t)st->f_blocks * bsize) >> 20;
    printf("SMVAR234 SPACE before_blk=%llu before_mb=%llu total_mb=%llu\n",
           (unsigned long long)before_blk, (unsigned long long)before_mb, (unsigned long long)total_mb);
    if (before_mb >= 384ULL) {
        return;
    }

    static const char *const kPhase1Dirs[] = {
        "/private/var/db/diagnostics",
        "/private/var/logs/CrashReporter",
        "/private/var/mobile/Library/Logs",
        "/private/var/log",
        "/private/var/tmp",
        "/private/var/vm",
        "/private/var/db/coresymbolication",
        "/private/var/db/analyticsd",
        "/private/var/db/Biome",
        "/private/var/mobile/Library/Caches/com.apple.SpringBoard.SceneSnapshots",
        "/private/var/mobile/Library/Caches/Snapshots",
        "/private/var/mobile/Library/Caches/com.apple.coresymbolicationd",
        "/private/var/root/Library/Caches/com.apple.coresymbolicationd",
    };
    uint32_t total_files = 0;
    uint64_t total_bytes = 0;
    for (unsigned i = 0; i < sizeof(kPhase1Dirs) / sizeof(kPhase1Dirs[0]); ++i) {
        uint32_t df = 0;
        uint64_t db = 0;
        in2020_var_purge_dir(volume, context, kPhase1Dirs[i], 0, &df, &db);
        if (df > 0) {
            printf("SMVAR234 DIR phase=1 path=%s files=%u kb=%llu\n",
                   kPhase1Dirs[i], df, (unsigned long long)(db >> 10));
        }
        total_files += df;
        total_bytes += db;
    }
    (void)VFS_SYNC(volume, MNT_WAIT, context);
    (void)vfs_update_vfsstat(volume, context, 1);

    uint64_t mid_mb = ((uint64_t)st->f_bavail * bsize) >> 20;
    if (mid_mb < 384ULL) {
        static const char *const kPhase2Dirs[] = {
            "/private/var/db/uuidtext",
            "/private/var/mobile/Library/Caches",
            "/private/var/root/Library/Caches",
            "/private/var/mobile/Media/Downloads",
            "/private/var/mobile/Library/Spotlight",
            "/private/var/MobileAsset/AssetsV2",
            "/private/var/db/CoreDuet",
            "/private/var/mobile/Library/Caches/GeoServices",
        };
        for (unsigned i = 0; i < sizeof(kPhase2Dirs) / sizeof(kPhase2Dirs[0]); ++i) {
            uint32_t df = 0;
            uint64_t db = 0;
            in2020_var_purge_dir(volume, context, kPhase2Dirs[i], 0, &df, &db);
            if (df > 0) {
                printf("SMVAR234 DIR phase=2 path=%s files=%u kb=%llu\n",
                       kPhase2Dirs[i], df, (unsigned long long)(db >> 10));
            }
            total_files += df;
            total_bytes += db;
        }
        (void)VFS_SYNC(volume, MNT_WAIT, context);
        (void)vfs_update_vfsstat(volume, context, 1);
    }

    const uint64_t after_blk = st->f_bavail;
    const uint64_t after_mb = (after_blk * bsize) >> 20;
    printf("SMVAR234 VACUUM removed=%u freed_mb=%llu after_blk=%llu after_mb=%llu\n",
           total_files, (unsigned long long)(total_bytes >> 20),
           (unsigned long long)after_blk, (unsigned long long)after_mb);
}
