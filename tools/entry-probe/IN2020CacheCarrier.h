/* SPDX-License-Identifier: MIT */

extern dev_t in2020_systemos_carrier_device;
extern volatile uint32_t in2020_native_owner_accepted;
extern volatile uint32_t in2020_native_root_selected;
extern volatile uint32_t in2020_native_root_mounted;
extern volatile int in2020_native_root_auth_error;
extern uint32_t smufs_owner_root_accept(uint32_t, uint32_t, uint32_t, int32_t);

enum in2020_cache_carrier_result {
    IN2020_CARRIER_OK,
    IN2020_CARRIER_NOT_READY,
    IN2020_CARRIER_ROOT,
    IN2020_CARRIER_MOUNT,
    IN2020_CARRIER_DEVICE,
    IN2020_CARRIER_DIRECTORY,
    IN2020_CARRIER_FILE,
    IN2020_CARRIER_SIGNATURE,
};

static dev_t
in2020_carrier_mount_device(mount_t mount)
{
    vnode_t dev = vfs_devvp(mount);
    if (dev == NULLVP) {
        return NODEV;
    }
    dev_t id = vnode_specrdev(dev);
    vnode_put(dev);
    return id;
}

static enum in2020_cache_carrier_result
in2020_carrier_check(vnode_t process_root, vnode_t file, bool driverkit)
{
    const dev_t published = os_atomic_load(&in2020_systemos_carrier_device, acquire);
    if (driverkit || !in2020_native_owner_accepted || published == NODEV ||
        !cs_system_enforcement()) {
        return IN2020_CARRIER_NOT_READY;
    }
    if (process_root == NULLVP || process_root != rootvnode ||
        file == NULLVP || !vnode_isreg(file)) {
        return IN2020_CARRIER_ROOT;
    }
    mount_t os = vnode_mount(process_root);
    mount_t cache = vnode_mount(file);
    if (!os || !cache || os == cache || !(vfs_flags(os) & MNT_RDONLY) ||
        !(vfs_flags(cache) & MNT_RDONLY) ||
        strcmp(vfs_statfs(os)->f_fstypename, "apfs") ||
        strcmp(vfs_statfs(cache)->f_fstypename, "apfs")) {
        return IN2020_CARRIER_MOUNT;
    }
    const dev_t root_device = in2020_carrier_mount_device(os);
    if (root_device == NODEV || root_device != (dev_t)in2020_native_root_mounted ||
        root_device == published || in2020_carrier_mount_device(cache) != published ||
        !smufs_owner_root_accept(in2020_native_root_selected, (uint32_t)root_device, 1,
        in2020_native_root_auth_error)) {
        return IN2020_CARRIER_DEVICE;
    }

    vfs_context_t ctx = vfs_context_current();
    vnode_t dir = NULLVP;
    if (vnode_lookup(IN2020_CARRIER_DIRECTORY_PATH, VNODE_LOOKUP_NOFOLLOW, &dir, ctx)) {
        return IN2020_CARRIER_DIRECTORY;
    }
    const bool parent_matches = vnode_isdir(dir) && vnode_mount(dir) == cache &&
        vnode_parent(file) == dir;
    vnode_put(dir);
    if (!parent_matches) {
        return IN2020_CARRIER_DIRECTORY;
    }

    const struct in2020_carrier_member *member = NULL;
    const char *name = vnode_getname(file);
    if (name) {
        for (unsigned int i = 0; i < sizeof(in2020_carrier_members) / sizeof(in2020_carrier_members[0]); ++i) {
            const struct in2020_carrier_member *entry = &in2020_carrier_members[i];
            if (strcmp(name, entry->name) == 0) {
                member = entry;
                break;
            }
        }
        vnode_putname(name);
    }
    off_t size;
    if (!member || vnode_size(file, &size, ctx) || size != member->bytes) {
        return IN2020_CARRIER_FILE;
    }

    /* The trusted 16 KiB CodeDirectory and its derived hashes belong to this vnode. */
    const struct cs_blob *blob = csvnode_get_blob(file, 0);
    if (!blob || !(blob->csb_flags & CS_VALID) ||
        blob->csb_base_offset != 0 || blob->csb_hash_pageshift != 14 ||
        blob->csb_native4k_hashes == NULL ||
        blob->csb_native4k_hash_count != member->signed_bytes / 4096 ||
        memcmp(blob->csb_cdhash, member->cdhash, sizeof(member->cdhash))) {
        return IN2020_CARRIER_SIGNATURE;
    }
    return IN2020_CARRIER_OK;
}
