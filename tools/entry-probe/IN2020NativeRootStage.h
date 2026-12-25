/* SPDX-License-Identifier: MIT */
/* Observe the native 8796 root path. Authentication results are never rewritten. */
extern void smcdc92_pre_root_hold(void) __attribute__((noreturn));
volatile uint32_t in2020_native_root_stage;
volatile int in2020_native_root_error = -1;
volatile int in2020_native_root_auth_error = -1;
volatile uint32_t in2020_native_root_selected = (uint32_t)NODEV;
volatile uint32_t in2020_native_root_mounted = (uint32_t)NODEV;

static bool in2020_native_root_requested(void)
{
    uint32_t enabled = 0;
    return PE_parse_boot_argn("in2020-native-root-probe", &enabled, sizeof(enabled)) && enabled == 1;
}

static void __attribute__((noreturn))
in2020_native_root_stop(const char *reason, int error)
{
    in2020_native_root_error = error;
    printf("SMROOT113 STOP reason=%s stage=%u errno=%d auth=%d selected=0x%x mounted=0x%x\n",
           reason, in2020_native_root_stage, error, in2020_native_root_auth_error,
           in2020_native_root_selected, in2020_native_root_mounted);
    smcdc92_pre_root_hold();
}

static void
in2020_native_root_selected_check(void)
{
    in2020_native_root_stage = 1;
    in2020_native_root_selected = (uint32_t)rootdev;
    dev_t checked = NODEV;
    char name[DEVMAXNAMESIZE];
    const bool typed = in2020_userdata_select(IN2020_OS_UUID, &checked, name, sizeof(name));
    printf("SMROOT113 SELECT root=%s dev=0x%x typed=%u expected=0x%x\n",
           rootdevice, rootdev, typed, checked);
    if (!typed || checked != rootdev || rootdev == NODEV || !TAILQ_EMPTY(&mountlist) || rootvnode != NULLVP)
        in2020_native_root_stop("selected-identity", ENODEV);
}

static void
in2020_native_root_after_mount(int error)
{
    in2020_native_root_stage = 2;
    printf("SMROOT113 MOUNT errno=%d rootdev=0x%x\n", error, rootdev);
    if (error) in2020_native_root_stop("vfs_mountroot", error);
    mount_t mp = mountlist.tqh_first;
    if (!mp || !(vfs_flags(mp) & MNT_RDONLY) ||
        strncmp(vfs_statfs(mp)->f_fstypename, "apfs", MFSNAMELEN))
        in2020_native_root_stop("root-mount-policy", EROFS);
    vnode_t device = vfs_devvp(mp);
    if (!device) in2020_native_root_stop("root-device", ENODEV);
    in2020_native_root_mounted = (uint32_t)vnode_specrdev(device);
    vnode_put(device);
    printf("SMROOT113 MOUNTED readonly=1 selected=0x%x mounted=0x%x\n",
           in2020_native_root_selected, in2020_native_root_mounted);
    if (in2020_native_root_mounted != in2020_native_root_selected)
        in2020_native_root_stop("mounted-identity", ENODEV);
}

static void
in2020_native_root_vnode_published(void)
{
    if (rootvnode == NULLVP || !vnode_isdir(rootvnode) || vnode_mount(rootvnode) != mountlist.tqh_first)
        in2020_native_root_stop("root-vnode", ENODEV);
    in2020_native_root_stage = 3;
    printf("SMROOT113 ROOT VNODE PUBLISHED readonly=1 dev=0x%x\n", in2020_native_root_mounted);
}

static void __attribute__((noreturn))
in2020_native_root_auth_result(int autherr)
{
    in2020_native_root_auth_error = autherr;
    in2020_native_root_stage = 4;
    printf("SMROOT113 NATIVE AUTH RESULT errno=%d readonly=1 selected=0x%x mounted=0x%x\n",
           autherr, in2020_native_root_selected, in2020_native_root_mounted);
    /* Both acceptance and rejection remain terminal diagnostics. No user process. */
    in2020_native_root_stop(autherr ? "native-auth-rejected" : "native-auth-accepted", autherr);
}
