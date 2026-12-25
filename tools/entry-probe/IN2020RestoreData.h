/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* The existing template and plist writers are inserted before this caller. */
static int
in2020_restore_identity(proc_t p, mount_t data, dev_t selected)
{
    if (!p || proc_getpid(p) != 1 || !data || koos_identity() ||
        data == vnode_mount(rootvnode) || selected == in2020_native_root_mounted ||
        selected == in2020_systemos_carrier_device ||
        (vfs_flags(data) & (MNT_RDONLY | MNT_CPROTECT)) != MNT_CPROTECT ||
        strcmp(vfs_statfs(data)->f_fstypename, "apfs")) {
        return EAUTH;
    }
    vnode_t block = vfs_devvp(data);
    const dev_t mounted = block ? vnode_specrdev(block) : NODEV;
    if (block) vnode_put(block);
    uint8_t uuid[16];
    return mounted != NODEV && mounted == selected &&
        in2020_ramdata_factory_identity(mounted, uuid) &&
        kebab_volume_class_available(uuid, 4) ? 0 : EAUTH;
}

static int
in2020_restore_data(proc_t p, mount_t data, dev_t device, vfs_context_t context)
{
    int error = in2020_restore_identity(p, data, device);
    struct vfs_attr capacity;
    VFSATTR_INIT(&capacity);
    VFSATTR_WANTED(&capacity, f_bsize);
    VFSATTR_WANTED(&capacity, f_bavail);
    if (!error) error = vfs_getattr(data, &capacity, context);
    uint64_t free_bytes = 0;
    if (!error && (!VFSATTR_IS_SUPPORTED(&capacity, f_bsize) ||
        !VFSATTR_IS_SUPPORTED(&capacity, f_bavail) ||
        capacity.f_bsize != 4096 || capacity.f_bavail > UINT64_MAX / capacity.f_bsize)) {
        error = EAUTH;
    }
    if (!error) {
        free_bytes = capacity.f_bavail * capacity.f_bsize;
        if (free_bytes < IN2020_RESTORE_BYTES) error = ENOSPC;
    }
    printf("SMDATA133 CAPACITY errno=%d free=%llu required=%llu\n",
        error, free_bytes, IN2020_RESTORE_BYTES);
    if (error) return error;

    vm_map_t map = get_task_map(proc_task(p));
    const mach_vm_size_t page = vm_map_page_size(map);
    mach_vm_address_t scratch = 0;
    if (page < 4096 || mach_vm_allocate_kernel(map, &scratch, page, VM_FLAGS_ANYWHERE,
            VM_KERN_MEMORY_NONE) != KERN_SUCCESS) {
        printf("SMDATA133 SCRATCH errno=%d\n", ENOMEM);
        return ENOMEM;
    }
    struct kdi_work *work = kalloc_data(sizeof(*work), Z_WAITOK | Z_ZERO);
    if (!work) {
        (void)mach_vm_deallocate(map, scratch, page);
        return ENOMEM;
    }
    work->scan.buffer = kalloc_data(KCM_CHUNK, Z_WAITOK | Z_ZERO);
    work->scan.uio = uio_create(1, 0, UIO_SYSSPACE, UIO_READ);
    if (!work->scan.buffer || !work->scan.uio) error = ENOMEM;
    uint64_t bytes = 0;
    unsigned completed = 0;
    const uint64_t before_write = in2020_ramdata_class_d_ios(true);
    const uint64_t before_read = in2020_ramdata_class_d_ios(false);
    for (unsigned i = 0; !error && i < KDI_COUNT; ++i) {
        const struct kdi_entry *entry = &kdi_entries[i];
        error = kdi_copy(work, p, scratch, data, entry);
        if (!error) {
            ++completed;
            if (entry->kind == 2) bytes += entry->bytes;
            if (completed % 256 == 0) {
                printf("SMDATA133 PROGRESS entries=%u/%u bytes=%llu\n", completed, KDI_COUNT, bytes);
            }
        }
    }
    if (!error) error = VFS_SYNC(data, MNT_WAIT, context);
    const uint64_t writes = in2020_ramdata_class_d_ios(true) - before_write;
    const uint64_t reads = in2020_ramdata_class_d_ios(false) - before_read;
    if (!error && (completed != KDI_COUNT || bytes != KDI_BYTES || !writes || !reads)) error = EAUTH;
    if (!error) error = in2020_restore_identity(p, data, device);
    printf("SMDATA133 TEMPLATE errno=%d entries=%u bytes=%llu writes=%llu reads=%llu\n",
        error, completed, bytes, writes, reads);
    if (!error) error = in2020_make_systembag(p, scratch, data);
    if (!error) error = in2020_restore_identity(p, data, device);
    printf("SMDATA133 SYSTEMBAG errno=%d bytes=%u\n", error, error ? 0 : KSI_BYTES);
    if (work->scan.uio) uio_free(work->scan.uio);
    if (work->scan.buffer) {
        bzero(work->scan.buffer, KCM_CHUNK);
        kfree_data(work->scan.buffer, KCM_CHUNK);
    }
    kfree_data(work, sizeof(*work));
    (void)mach_vm_deallocate(map, scratch, page);
    return error;
}
