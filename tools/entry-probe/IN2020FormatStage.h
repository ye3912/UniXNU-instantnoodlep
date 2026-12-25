/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Boot-time enrollment on a separately identified, volatile RAM block provider. */
#include <sys/param.h>

#define IN2020_FORMATTER "/System/Library/Filesystems/apfs.fs/newfs_apfs"

extern int in2020_protected_data_start(const uint8_t[16]);
extern bool in2020_ramdata_format_target(dev_t *, char *, size_t, uint8_t[16]);
extern bool in2020_ramdata_new_volume(dev_t *, char *, size_t);
extern uint64_t in2020_ramdata_protected_ios(void);
static dev_t in2020_format_device = NODEV;
static char in2020_format_path[64];
static bool in2020_formatter_armed;

static int
in2020_format_target(struct proc *p, const char *path, dev_t expected)
{
    vnode_t device = NULLVP;
    int error = vnode_lookup(path, VNODE_LOOKUP_NOFOLLOW, &device, vfs_context_current());
    if (!error) {
        if (!vnode_isblk(device) || vnode_specrdev(device) != expected ||
            strcmp(vfs_statfs(vnode_mount(device))->f_fstypename, "devfs")) {
            error = EAUTH;
        }
        vnode_put(device);
    }
    if (proc_getpid(p) != 1) {
        return EPERM;
    }
    return error;
}

static int
in2020_format_prepare(proc_t p, user_addr_t scratch)
{
    unsigned enabled = 0;
    char reject[32];
    if (!in2020_native_owner_accepted || !in2020_first_exec_armed || proc_getpid(p) != 1 ||
        !scratch || !PE_parse_boot_argn("in2020-protected-data", &enabled, sizeof(enabled)) ||
        enabled != 1 || PE_parse_boot_argn("data-persist", reject, sizeof(reject)) ||
        !rootvnode || !(vfs_flags(vnode_mount(rootvnode)) & MNT_RDONLY)) {
        return EPERM;
    }
    dev_t selected = NODEV;
    char name[DEVMAXNAMESIZE];
    uint8_t container[16];
    if (!in2020_ramdata_format_target(&selected, name, sizeof(name), container) ||
        selected == NODEV || selected == in2020_native_root_mounted ||
        selected == in2020_systemos_carrier_device) {
        return ENODEV;
    }
    if (snprintf(in2020_format_path, sizeof(in2020_format_path), "/dev/%s", name) >=
        sizeof(in2020_format_path)) {
        return ENAMETOOLONG;
    }
    int error = in2020_format_target(p, in2020_format_path, selected);
    if (error) {
        return error;
    }
    error = in2020_protected_data_start(container);
    if (error) {
        return error;
    }
    in2020_format_device = selected;
    printf("SMPROT129 FORMAT_TARGET path=%s dev=0x%x provider=ram\n", in2020_format_path, selected);
    return 0;
}

static int
in2020_formatter_exec(proc_t p, user_addr_t scratch)
{
    if (in2020_format_device == NODEV || in2020_format_target(p, in2020_format_path, in2020_format_device)) {
        return EAUTH;
    }
    const char *const strings[] = {
        IN2020_FORMATTER, "-A", "-E", "-W", "-R", "d", "-e", "-v", "Data", "-w", in2020_format_path,
    };
    user64_addr_t argv[sizeof(strings) / sizeof(strings[0]) + 1] = {0};
    user_addr_t cursor = scratch;
    for (size_t i = 0; i < sizeof(strings) / sizeof(strings[0]); ++i) {
        const size_t length = strlen(strings[i]) + 1;
        if (cursor > scratch + 0x500 - length) {
            return E2BIG;
        }
        int error = copyout(strings[i], cursor, length);
        if (error) {
            return error;
        }
        argv[i] = cursor;
        cursor = USER_ADDR_ALIGN(cursor + length, sizeof(user64_addr_t));
    }
    int error = copyout(argv, scratch + 0x600, sizeof(argv));
    if (error) {
        return error;
    }
    error = copyout("/dev/console", scratch + 0x800, sizeof("/dev/console"));
    if (error) {
        return error;
    }
    for (int expected = 0; expected < 3; ++expected) {
        struct open_args open_console = {
            .path = scratch + 0x800, .flags = O_RDWR | O_NOCTTY | O_NONBLOCK,
        };
        int32_t fd = -1;
        error = open(p, &open_console, &fd);
        if (error || fd != expected) {
            return error ? error : EBADF;
        }
    }
    static const char cache[] = "DYLD_SHARED_CACHE_DIR=/private/preboot/System/Library/Caches/com.apple.dyld";
    const user64_addr_t env[] = {scratch + 0x980, USER_ADDR_NULL};
    if ((error = copyout(cache, env[0], sizeof(cache))) ||
        (error = copyout(env, scratch + 0x900, sizeof(env)))) {
        return error;
    }
    struct execve_args args = {
        .fname = argv[0], .argp = scratch + 0x600, .envp = scratch + 0x900,
    };
    int32_t result = 0;
    set_security_token(p);
    in2020_formatter_armed = true;
    error = execve(p, &args, &result);
    if (error) {
        in2020_formatter_armed = false;
    }
    return error;
}

static int
in2020_format_test_file(mount_t volume, vfs_context_t context)
{
    static const char path[] = "/private/var/.in2020-protected-probe";
    const size_t length = 8192;
    struct nameidata *nd = kalloc_type(struct nameidata, Z_WAITOK | Z_ZERO);
    uint8_t *data = kalloc_data(length, Z_WAITOK);
    if (!nd || !data) {
        if (nd) kfree_type(struct nameidata, nd);
        if (data) kfree_data(data, length);
        return ENOMEM;
    }
    struct vnode_attr attr;
    VATTR_INIT(&attr);
    VATTR_SET(&attr, va_mode, 0600);
    VATTR_SET(&attr, va_dataprotect_class, 4);
    int flags = O_CREAT | O_EXCL | O_NOFOLLOW | FREAD | FWRITE;
    NDINIT(nd, LOOKUP, OP_OPEN, NOFOLLOW, UIO_SYSSPACE, CAST_USER_ADDR_T(path), context);
    int error = vn_open_auth(nd, &flags, &attr, NULLVP);
    vnode_t file = error ? NULLVP : nd->ni_vp;
    kfree_type(struct nameidata, nd);
    const uint64_t before = in2020_ramdata_protected_ios();
    if (!error && (!vnode_isreg(file) || vnode_mount(file) != volume)) {
        error = EAUTH;
    }
    if (!error) {
        for (size_t i = 0; i < length; ++i) data[i] = (uint8_t)(i * 17 + (i >> 7));
        int residual = 0;
        error = vn_rdwr(UIO_WRITE, file, (char *)data, length, 0, UIO_SYSSPACE,
            IO_SYNC | IO_NOCACHE, vfs_context_ucred(context), &residual, NULL);
        if (!error && residual) error = EIO;
        if (!error) error = VNOP_FSYNC(file, MNT_WAIT, context);
    }
    if (file) {
        int close_error = vnode_close(file, FREAD | FWRITE, context);
        if (!error) error = close_error;
        file = NULLVP;
    }
    if (!error) {
        error = vnode_open(path, O_NOFOLLOW | FREAD, 0, 0, &file, context);
    }
    if (!error) {
        VATTR_INIT(&attr);
        VATTR_WANTED(&attr, va_dataprotect_class);
        error = vnode_getattr(file, &attr, context);
        if (!error && (!VATTR_IS_SUPPORTED(&attr, va_dataprotect_class) || attr.va_dataprotect_class != 4 ||
            vnode_mount(file) != volume || !vnode_isreg(file))) {
            error = EAUTH;
        }
    }
    if (!error) {
        int residual = 0;
        memset(data, 0, length);
        error = vn_rdwr(UIO_READ, file, (char *)data, length, 0, UIO_SYSSPACE, IO_NOCACHE,
            vfs_context_ucred(context), &residual, NULL);
        if (!error && residual) error = EIO;
        for (size_t i = 0; !error && i < length; ++i) {
            if (data[i] != (uint8_t)(i * 17 + (i >> 7))) error = EIO;
        }
    }
    if (file) {
        int close_error = vnode_close(file, FREAD, context);
        if (!error) error = close_error;
    }
    kfree_data(data, length);
    const uint64_t processed = in2020_ramdata_protected_ios() - before;
    if (!error && processed == 0) error = EAUTH;
    printf("SMPROT129 CLASS_D errno=%d bytes=%zu cpx_ios=%llu\n", error, length, processed);
    return error;
}

static int
in2020_format_mount_result(proc_t p)
{
    dev_t selected = NODEV;
    char name[DEVMAXNAMESIZE], device[64];
    if (!in2020_ramdata_new_volume(&selected, name, sizeof(name)) ||
        selected == NODEV || selected == in2020_format_device ||
        selected == in2020_native_root_mounted || selected == in2020_systemos_carrier_device) {
        return ENODEV;
    }
    if (snprintf(device, sizeof(device), "/dev/%s", name) >= sizeof(device)) {
        return ENAMETOOLONG;
    }
    int error = in2020_format_target(p, device, selected);
    if (error) {
        return error;
    }
    static const char path[] = "/private/var";
    vfs_context_t context = vfs_context_current();
    vnode_t covered = NULLVP;
    mount_t os = vnode_mount(rootvnode);
    error = vnode_lookup(path, VNODE_LOOKUP_NOFOLLOW, &covered, context);
    if (error) {
        return error;
    }
    bool verified = vnode_isdir(covered) && vnode_mount(covered) == os &&
        (vfs_flags(os) & MNT_RDONLY);
    vnode_put(covered);
    if (!verified) {
        return EAUTH;
    }

    vm_map_t map = get_task_map(proc_task(p));
    const mach_vm_size_t page = vm_map_page_size(map);
    mach_vm_address_t scratch = 0;
    if (page < 4096 || mach_vm_allocate_kernel(map, &scratch, page, VM_FLAGS_ANYWHERE,
            VM_KERN_MEMORY_NONE) != KERN_SUCCESS) {
        return ENOMEM;
    }
    const user64_addr_t spec = scratch + 0x180;
    const uint16_t normal = 1;
    const uint32_t anonymous = UINT32_MAX;
    uint8_t payload[0x150] = {0};
    memcpy(payload, &spec, sizeof(spec));
    memcpy(payload + 16, &normal, sizeof(normal));
    memcpy(payload + 0x144, &anonymous, sizeof(anonymous));
    memcpy(payload + 0x148, &anonymous, sizeof(anonymous));
    struct mount_args mount_request = {.type = scratch + 0x100, .path = scratch + 0x120,
        .flags = 0, .data = scratch + 0x200};
    if (!(error = copyout("apfs", mount_request.type, sizeof("apfs"))) &&
        !(error = copyout(path, mount_request.path, sizeof(path))) &&
        !(error = copyout(device, spec, strlen(device) + 1)) &&
        !(error = copyout(payload, mount_request.data, sizeof(payload)))) {
        int32_t result = 0;
        error = mount(p, &mount_request, &result);
        printf("SMPROT129 MOUNT errno=%d path=%s\n", error, device);
    }
    (void)mach_vm_deallocate(map, scratch, page);
    if (error) {
        return error;
    }
    vnode_t volume_root = NULLVP;
    error = vnode_lookup(path, VNODE_LOOKUP_NOFOLLOW, &volume_root, context);
    if (error) {
        return error;
    }
    mount_t volume = vnode_mount(volume_root);
    vnode_t block = vfs_devvp(volume);
    const dev_t actual = block ? vnode_specrdev(block) : NODEV;
    if (block) {
        vnode_put(block);
    }
    uint64_t flags = vfs_flags(volume);
    verified = vnode_isdir(volume_root) && volume != os && actual == selected &&
        vnode_mount(rootvnode) == os && (vfs_flags(os) & MNT_RDONLY) &&
        !(flags & MNT_RDONLY) && (flags & MNT_CPROTECT) &&
        !strcmp(vfs_statfs(volume)->f_fstypename, "apfs");
    vnode_put(volume_root);
    printf("SMPROT129 BIND dev=0x%x writable=%d cprotect=%d ok=%d\n",
        actual, !(flags & MNT_RDONLY), !!(flags & MNT_CPROTECT), verified);
    return verified ? in2020_format_test_file(volume, context) : EAUTH;
}

/* The original formatter is still PID 1 here. Prove the new volume using its
 * current map before exit1 destroys it, then hold this provisioning boot. */
void
in2020_formatter_exit(proc_t p, int status)
{
    if (!in2020_formatter_armed || proc_getpid(p) != 1 || strcmp(p->p_comm, "newfs_apfs")) {
        return;
    }
    in2020_formatter_armed = false;
    printf("SMPROT129 FORMAT_EXIT status=%d\n", status);
    if (status) {
        in2020_first_exec_stop(EIO);
    }
    int error = in2020_format_mount_result(p);
    printf("SMPROT129 RESULT errno=%d cpx_ios=%llu\n", error, in2020_ramdata_protected_ios());
    in2020_first_exec_stop(error);
}
