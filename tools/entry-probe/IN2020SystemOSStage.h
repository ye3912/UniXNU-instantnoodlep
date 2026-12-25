/* SPDX-License-Identifier: MIT */
#include <libkern/crypto/sha2.h>
#include <miscfs/devfs/devfsdefs.h>
#include <os/atomic_private.h>

extern bool in2020_userdata_select(const char *, dev_t *, char *, size_t);
extern volatile uint32_t in2020_native_owner_accepted;
extern volatile uint32_t in2020_native_root_mounted;
dev_t in2020_systemos_carrier_device = NODEV;

static int
in2020_systemos_check_file(const struct in2020_cache_member *member, mount_t volume,
    uint8_t *header, vfs_context_t context)
{
    vnode_t file = NULLVP;
    int error = vnode_lookup(member->path, VNODE_LOOKUP_NOFOLLOW, &file, context);
    if (error) {
        return error;
    }
    if (!vnode_isreg(file) || vnode_mount(file) != volume) {
        vnode_put(file);
        return EAUTH;
    }
    off_t size = 0;
    error = vnode_size(file, &size, context);
    if (!error && size != member->size) {
        error = EIO;
    }
    if (!error) {
        int residual = IN2020_CACHE_PREFIX;
        error = vn_rdwr(UIO_READ, file, (char *)header, IN2020_CACHE_PREFIX, 0,
            UIO_SYSSPACE, 0, vfs_context_ucred(context), &residual, vfs_context_proc(context));
        if (!error && residual) {
            error = EIO;
        }
    }
    vnode_put(file);
    if (!error) {
        SHA256_CTX sha;
        uint8_t actual[SHA256_DIGEST_LENGTH];
        SHA256_Init(&sha);
        SHA256_Update(&sha, header, IN2020_CACHE_PREFIX);
        SHA256_Final(actual, &sha);
        if (memcmp(actual, member->sha256, sizeof(actual))) {
            error = EILSEQ;
        }
    }
    return error;
}

static int
in2020_systemos_prepare(proc_t p, mach_vm_address_t scratch, mach_vm_size_t length)
{
    vfs_context_t context = vfs_context_current();
    vnode_t os_root = rootvnode, covered = NULLVP;
    if (!in2020_native_owner_accepted || !os_root || !proc_is64bit(p) ||
        !scratch || length < 4096) {
        return EAUTH;
    }
    mount_t os_volume = vnode_mount(os_root);
    int error = vnode_lookup(IN2020_SYSTEMOS_MOUNT, VNODE_LOOKUP_NOFOLLOW, &covered, context);
    if (error) {
        return error;
    }
    const bool mountpoint_ready = vnode_isdir(covered) && vnode_mount(covered) == os_volume &&
        (vfs_flags(os_volume) & MNT_RDONLY);
    vnode_put(covered);
    if (!mountpoint_ready) {
        return EAUTH;
    }

    dev_t selected = NODEV;
    char name[DEVMAXNAMESIZE], device[64];
    if (!in2020_userdata_select(IN2020_SYSTEMOS_UUID, &selected, name, sizeof(name)) ||
        selected == NODEV || selected == in2020_native_root_mounted) {
        return ENODEV;
    }
    if (snprintf(device, sizeof(device), "/dev/%s", name) >= sizeof(device)) {
        return ENAMETOOLONG;
    }
    printf("SMSYS118 SELECT dev=0x%x path=%s uuid=%s\n", selected, device, IN2020_SYSTEMOS_UUID);

    /* Mirror the iPadOS native mount syscall and the audited 20H392 APFS payload. */
    const user64_addr_t spec = scratch + 0x180;
    const uint64_t flags = MNT_RDONLY | MNT_NODEV | MNT_NOSUID;
    const uint16_t normal_mount = 1;
    const uint32_t default_owner = UINT32_MAX;
    uint8_t data[0x150] = {0};
    memcpy(data, &spec, sizeof(spec));
    memcpy(data + 8, &flags, sizeof(flags));
    memcpy(data + 16, &normal_mount, sizeof(normal_mount));
    memcpy(data + 0x144, &default_owner, sizeof(default_owner));
    memcpy(data + 0x148, &default_owner, sizeof(default_owner));
    struct mount_args request = {.type = scratch + 0x100, .path = scratch + 0x120,
        .flags = (int)flags, .data = scratch + 0x200};
    if ((error = copyout("apfs", request.type, sizeof("apfs"))) ||
        (error = copyout(IN2020_SYSTEMOS_MOUNT, request.path, sizeof(IN2020_SYSTEMOS_MOUNT))) ||
        (error = copyout(device, spec, strlen(device) + 1)) ||
        (error = copyout(data, request.data, sizeof(data)))) {
        return error;
    }
    int32_t retval = 0;
    error = mount(p, &request, &retval);
    printf("SMSYS118 MOUNT errno=%d\n", error);
    if (error) {
        return error;
    }
    vnode_t root = NULLVP;
    error = vnode_lookup(IN2020_SYSTEMOS_MOUNT, VNODE_LOOKUP_NOFOLLOW, &root, context);
    if (error) {
        return error;
    }
    mount_t volume = vnode_mount(root);
    vnode_t block = vfs_devvp(volume);
    dev_t mounted = block ? vnode_specrdev(block) : NODEV;
    if (block) {
        vnode_put(block);
    }
    const bool bound = vnode_isdir(root) && volume != os_volume && mounted == selected &&
        rootvnode == os_root && (vfs_flags(volume) & MNT_RDONLY) &&
        strcmp(vfs_statfs(volume)->f_fstypename, "apfs") == 0;
    vnode_put(root);
    printf("SMSYS118 BIND mounted=0x%x selected=0x%x ok=%d\n", mounted, selected, bound);
    if (!bound) {
        return EAUTH;
    }

    uint8_t *header = kalloc_data(IN2020_CACHE_PREFIX, Z_WAITOK);
    if (!header) {
        return ENOMEM;
    }
    unsigned passed = 0;
    for (unsigned i = 0; i < sizeof(in2020_cache_members) / sizeof(in2020_cache_members[0]); ++i) {
        const struct in2020_cache_member *member = &in2020_cache_members[i];
        error = in2020_systemos_check_file(member, volume, header, context);
        if (error) {
            printf("SMSYS118 FILE index=%u path=%s compression=%u errno=%d\n",
                i, member->path, member->compression, error);
            break;
        }
        ++passed;
    }
    kfree_data(header, IN2020_CACHE_PREFIX);
    if (!error) {
        os_atomic_store(&in2020_systemos_carrier_device, mounted, release);
        printf("SMCARRIER125 BIND dev=0x%x files=%u\n", mounted, passed);
    }
    printf("SMSYS118 CACHE headers=%u required=%u errno=%d\n", passed,
        (unsigned)(sizeof(in2020_cache_members) / sizeof(in2020_cache_members[0])), error);
    return error;
}
