/* SPDX-License-Identifier: MIT */

static bool
in2020_first_exec_requested(void)
{
    uint32_t enabled = 0;
    return in2020_native_root_requested() &&
        PE_parse_boot_argn("in2020-first-exec", &enabled, sizeof(enabled)) && enabled == 1;
}

bool in2020_first_exec_armed;

static void
in2020_first_exec_preflight(void)
{
    mount_t root;
    vnode_t device = NULLVP;
    vfs_context_t context = vfs_context_kernel();

    in2020_native_root_stage = 6;
    if (in2020_native_devfs_error || !rootvnode ||
        (in2020_native_root_auth_error != 0 && !in2020_native_owner_accepted)) {
        in2020_native_root_stop("exec-root-unqualified", EAUTH);
    }
    root = vnode_mount(rootvnode);
    if (root != mountlist.tqh_first || !(vfs_flags(root) & MNT_RDONLY)) {
        in2020_native_root_stop("exec-root-changed", EROFS);
    }
    int error = vnode_lookup("/dev/null", VNODE_LOOKUP_NOFOLLOW, &device, context);
    if (!error) {
        if (vnode_vtype(device) != VCHR ||
            strcmp(vfs_statfs(vnode_mount(device))->f_fstypename, "devfs")) {
            error = ENODEV;
        }
        vnode_put(device);
    }
    printf("SMEXEC115 DEVNULL errno=%d\n", error);
    if (error) {
        in2020_native_root_stop("exec-devnull", error);
    }
    /* Reuse signed OS reads and whole-file identities from the userdata check. */
    for (unsigned i = 0; i < 2; ++i) {
        error = in2020_userdata_read_file(root, &in2020_userdata_samples[i]);
        if (error) {
            printf("SMEXEC115 FILE path=%s errno=%d\n", in2020_userdata_samples[i].path, error);
            in2020_native_root_stop("exec-file-identity", error);
        }
    }
    printf("SMEXEC115 PREFLIGHT errno=0 files=2\n");
}

void __attribute__((noreturn))
in2020_first_exec_stop(int error)
{
    in2020_native_root_stage = 7;
    in2020_native_root_stop(error ? "exec-rejected" : "exec-before-thread-release", error);
}
