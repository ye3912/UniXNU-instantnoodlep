/* SPDX-License-Identifier: MIT */
/* Run the native APFS mount for the verified, volatile Data device before PID 1 exec. */
extern bool in2020_ramdata_select(dev_t *, char *, size_t);

static int
in2020_data_prepare(proc_t p, mach_vm_address_t scratch, mach_vm_size_t length)
{
    static const char target[] = "/private/var";
    vfs_context_t context = vfs_context_current();
    vnode_t os_root = rootvnode, directory = NULLVP;
    if (!os_root || !in2020_native_owner_accepted || !proc_is64bit(p) ||
        !scratch || length < 4096 || in2020_systemos_carrier_device == NODEV) {
        return EAUTH;
    }
    mount_t os = vnode_mount(os_root);
    int error = vnode_lookup(target, VNODE_LOOKUP_NOFOLLOW, &directory, context);
    if (error) {
        return error;
    }
    bool covered = vnode_isdir(directory) && vnode_mount(directory) == os &&
        (vfs_flags(os) & MNT_RDONLY);
    vnode_put(directory);
    if (!covered) {
        return EAUTH;
    }

    dev_t selected = NODEV;
    char name[DEVMAXNAMESIZE], device[64];
    if (!in2020_ramdata_select(&selected, name, sizeof(name)) ||
        selected == NODEV || selected == in2020_native_root_mounted ||
        selected == in2020_systemos_carrier_device) {
        return ENODEV;
    }
    if (snprintf(device, sizeof(device), "/dev/%s", name) >= sizeof(device)) {
        return ENAMETOOLONG;
    }

    /* Writable mount arguments used by the iPadOS native Data mount. */
    const user64_addr_t spec = scratch + 0x180;
    const uint16_t normal_mount = 1;
    const uint32_t anonymous = 99;
    uint8_t data[0x150] = {0};
    memcpy(data, &spec, sizeof(spec));
    memcpy(data + 16, &normal_mount, sizeof(normal_mount));
    memcpy(data + 0x144, &anonymous, sizeof(anonymous));
    memcpy(data + 0x148, &anonymous, sizeof(anonymous));
    struct mount_args request = {.type = scratch + 0x100, .path = scratch + 0x120,
        .flags = 0, .data = scratch + 0x200};
    if ((error = copyout("apfs", request.type, sizeof("apfs"))) ||
        (error = copyout(target, request.path, sizeof(target))) ||
        (error = copyout(device, spec, strlen(device) + 1)) ||
        (error = copyout(data, request.data, sizeof(data)))) {
        return error;
    }
    int32_t retval = 0;
    printf("SMDATA127 SELECT dev=0x%x path=%s\n", selected, device);
    error = mount(p, &request, &retval);
    printf("SMDATA127 MOUNT errno=%d\n", error);
    if (error) {
        return error;
    }
    error = vnode_lookup(target, VNODE_LOOKUP_NOFOLLOW, &directory, context);
    if (error) {
        return error;
    }
    mount_t volume = vnode_mount(directory);
    vnode_t block = vfs_devvp(volume);
    const dev_t mounted = block ? vnode_specrdev(block) : NODEV;
    if (block) {
        vnode_put(block);
    }
    const bool bound = vnode_isdir(directory) && volume != os && mounted == selected &&
        rootvnode == os_root && (vfs_flags(os) & MNT_RDONLY) &&
        !(vfs_flags(volume) & MNT_RDONLY) && !strcmp(vfs_statfs(volume)->f_fstypename, "apfs");
    vnode_put(directory);
    if (!bound) {
        return EAUTH;
    }
    error = vnode_lookup("/private/var/keybags", VNODE_LOOKUP_NOFOLLOW, &directory, context);
    if (error) {
        return error;
    }
    const bool keybag_directory = vnode_isdir(directory) && vnode_mount(directory) == volume;
    vnode_put(directory);
    printf("SMDATA127 BIND dev=0x%x writable=1 volatile=1 keybag_directory=%d\n",
        mounted, keybag_directory);
    return keybag_directory ? 0 : EAUTH;
}
