/* SPDX-License-Identifier: MIT */
#include <libkern/crypto/sha2.h>
#include "IN2020UserdataIdentity.h"
bool in2020_userdata_select(const char *, dev_t *, char *, size_t);
int in2020_mount_appos_readonly(dev_t, const char *, mount_t *);
volatile uint32_t in2020_userdata_mount_stage;
volatile int in2020_userdata_mount_errno;
volatile uint32_t in2020_userdata_files_verified;

static int
in2020_userdata_read_file(mount_t mp, const struct in2020_userdata_sample *sample)
{
    vfs_context_t ctx = vfs_context_kernel();
    vnode_t file = NULLVP;
    int error = VFS_ROOT(mp, &file, ctx);
    const char *path = sample->path;
    if (error) return error;
    while (*path) {
        const char *slash = strchr(path, '/');
        const size_t length = slash ? (size_t)(slash - path) : strlen(path);
        struct componentname name = {.cn_nameiop = LOOKUP, .cn_flags = ISLASTCN,
            .cn_context = ctx, .cn_nameptr = (char *)path, .cn_namelen = (int)length};
        vnode_t child = NULLVP;
        error = vnode_isdir(file) && vnode_mount(file) == mp ?
            vnode_authorize(file, NULLVP, KAUTH_VNODE_SEARCH, ctx) : ENOTDIR;
        if (!error) error = VNOP_LOOKUP(file, &child, &name, ctx);
        vnode_put(file);
        if (error) return error;
        file = child; path += length + (slash != NULL);
    }
    if (!vnode_isreg(file) || vnode_mount(file) != mp) { vnode_put(file); return EINVAL; }
    SHA256_CTX hash; SHA256_Init(&hash);
    uint8_t data[4096];
    uint64_t offset = 0;
    while (offset < sample->size) {
        const int amount = (int)MIN(sizeof(data), sample->size - offset);
        int residual = amount;
        error = vn_rdwr(UIO_READ, file, (char *)data, amount, offset, UIO_SYSSPACE, 0,
                        vfs_context_ucred(ctx), &residual, vfs_context_proc(ctx));
        if (error || residual) { if (!error) error = EIO; break; }
        SHA256_Update(&hash, data, amount); offset += amount;
    }
    if (!error) {
        int residual = 1;
        error = vn_rdwr(UIO_READ, file, (char *)data, 1, offset, UIO_SYSSPACE, 0,
                        vfs_context_ucred(ctx), &residual, vfs_context_proc(ctx));
        if (!error && residual != 1) error = EIO;
    }
    vnode_put(file);
    uint8_t digest[32]; SHA256_Final(digest, &hash);
    if (!error && memcmp(digest, sample->digest, 32)) error = EIO;
    if (!error) {
        ++in2020_userdata_files_verified;
        printf("SMROOT112 FILE VERIFIED path=%s bytes=%llu\n", sample->path,
               (unsigned long long)sample->size);
    }
    return error;
}

static int
in2020_userdata_mount_volume(const char *uuid, const char *label, mount_t *mp)
{
    dev_t selected = NODEV;
    char name[DEVMAXNAMESIZE];
    if (!in2020_userdata_select(uuid, &selected, name, sizeof(name))) return ENODEV;
    printf("SMROOT112 selected window=%s uuid=%s bsd=%s dev=0x%x\n", label, uuid, name, selected);
    int error = in2020_mount_appos_readonly(selected, name, mp);
    if (error) return error;
    if (!(vfs_flags(*mp) & MNT_RDONLY)) return EROFS;
    vnode_t device = vfs_devvp(*mp);
    if (!device) return ENODEV;
    const dev_t actual = vnode_specrdev(device);
    vnode_put(device);
    if (actual != selected) return ENODEV;
    printf("SMROOT112 MOUNTED window=%s readonly=1\n", label);
    return 0;
}

static void
in2020_run_userdata_probe(void)
{
    uint32_t enabled = 0;
    if (!PE_parse_boot_argn("in2020-userdata-probe", &enabled, sizeof(enabled)) || enabled != 1) return;
    in2020_userdata_mount_stage = 1;
    mount_t os = NULL, system = NULL;
    int error = in2020_userdata_mount_volume(IN2020_OS_UUID, "OS", &os);
    if (!error) {
        in2020_userdata_mount_stage = 2;
        for (unsigned i = 0; i < 3 && !error; ++i) error = in2020_userdata_read_file(os, &in2020_userdata_samples[i]);
    }
    if (!error) {
        in2020_userdata_mount_stage = 3;
        error = in2020_userdata_mount_volume(IN2020_SYSTEM_UUID, "SystemOS", &system);
    }
    if (!error) in2020_userdata_mount_stage = 4;
    in2020_userdata_mount_errno = error;
    printf("SMROOT112 %s stage=%u errno=%d files=%u\n", !error ? "READONLY VOLUMES VERIFIED" : "STOP",
           in2020_userdata_mount_stage, error, in2020_userdata_files_verified);
}
